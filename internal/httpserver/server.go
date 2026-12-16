// Package httpserver provides the mTLS-authenticated HTTP control plane
// for the capture sidecar: starting/stopping captures, polling status,
// and downloading completed PCAPNG files.
package httpserver

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/GameplanePanel/gameplane/capture-sidecar/internal/capture"
)

const (
	// captureInterface is the network interface the sidecar captures from.
	// Game pods have exactly one pod-network interface, so this is fixed
	// rather than request-configurable; the PCAPNG file's interface block
	// documents it under this name (see capture.NewWriter).
	captureInterface = "eth0"

	// stopDrainTimeout bounds how long HandleStop waits for the packet-reading
	// goroutine to exit. WriteTimeout is deliberately unset on this server so
	// multi-GiB downloads can stream, which means an unbounded wait here would
	// hang the request forever with no diagnostic if the read loop ever failed
	// to observe cancellation.
	stopDrainTimeout = 5 * time.Second

	// stillFinalizingMessage is the 503 body of a stop that found another
	// path still flushing the capture file after stopDrainTimeout. The
	// operator matches it (operator/internal/controller, isCaptureStillFinalizingError)
	// to retry the stop instead of completing the capture.
	stillFinalizingMessage = "capture is still finalizing"

	// stopRetryAfterSeconds is the Retry-After of that 503.
	stopRetryAfterSeconds = 1

	// maxCompletedRetained bounds the number of finished captures whose
	// terminal state is kept in memory for status/stop replay. Only one
	// capture runs at a time and the retention reconciler deletes the files,
	// so a small ring is ample; it exists purely so a long-lived pod cannot
	// accumulate state without bound.
	maxCompletedRetained = 16
)

// Capture status values reported in the `status` field of every response.
// The operator's NetworkCapture reconciler switches on exactly these strings,
// so they must not drift.
const (
	statusRunning   = "running"
	statusCompleted = "completed"
	statusFailed    = "failed"
)

// Stopping reasons reported in `stoppingReason`. The size- and duration-limit
// reasons are produced by capture.Writer itself and read back through
// LimitReason, so they are deliberately not duplicated here.
const (
	reasonUserRequested = "user_requested"
	reasonMaxDuration   = "max_duration_reached"
	reasonDiskFull      = "disk_full"
	reasonError         = "error"
)

// captureIDPattern bounds a capture id to a conservative charset before it is
// ever used to build a filesystem path. Ids are operator-generated
// (`cap-<hex>`), so nothing exotic has any business reaching the filesystem.
var captureIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Server manages the capture control plane.
type Server struct {
	mu               sync.Mutex
	currentCapture   *captureState
	finishingCapture *captureState
	completed        map[string]*captureState
	completedOrder   []string

	captureDataDir string
	serverUID      string

	// budgetBytes is the maximum total bytes (already-retained capture files
	// on captureDataDir, plus one new capture's own maxSizeBytes) HandleStart
	// will allow before refusing to start (F-187: the volume this directory
	// lives on is a size-limited emptyDir, and retained files that are never
	// counted here can silently push total usage past that limit and get the
	// whole pod evicted). Zero disables the check - used by tests that don't
	// exercise it and don't want retained on-disk fixtures from a previous
	// case to affect an unrelated one. Production always sets it: see
	// cmd/main.go's CAPTURE_VOLUME_BUDGET_BYTES handling, which the operator
	// derives from the "captures" emptyDir's own SizeLimit (see
	// operator/internal/controller/gameserver_controller.go's
	// captureVolumeBudgetBytes) so the two limits can never drift apart.
	budgetBytes int64

	// newSource opens the live packet source for a capture. It is a field
	// rather than a direct call to capture.NewAFPacketSource so tests can
	// inject a synthetic source - and a failing one - without root, a NIC, or
	// CAP_NET_RAW. Production always uses the AF_PACKET implementation wired
	// up in NewServer.
	newSource func(iface, filterExpr string) (capture.PacketSource, error)

	// baseCtx is the parent for every capture goroutine's context. It is
	// deliberately NOT derived from the HTTP request that starts a capture:
	// a capture is meant to keep running, independent of that request, until
	// it hits its own duration/size limit, is explicitly stopped, or the
	// process itself is shutting down. Deriving from r.Context() instead
	// would cancel the capture the instant the "started" response finished
	// sending, which would silently truncate every capture to ~nothing. Tying
	// it to baseCtx instead means process shutdown (see cmd/main.go, which
	// passes its signal.NotifyContext here) cancels any still-running capture
	// cleanly, rather than leaking its goroutine past server exit.
	baseCtx context.Context
}

// NewServer creates a new capture server. ctx is the parent context for every
// capture goroutine the server starts; cancelling it (e.g. on process
// shutdown) stops all in-flight captures. Pass a context that outlives the
// server's HTTP handling, not a per-request one. budgetBytes is the volume
// budget HandleStart enforces (see the Server.budgetBytes field doc); pass 0
// to disable the check.
func NewServer(ctx context.Context, captureDataDir string, budgetBytes int64, serverUID ...string) *Server {
	s := &Server{
		captureDataDir: filepath.Clean(captureDataDir),
		budgetBytes:    budgetBytes,
		completed:      make(map[string]*captureState),
		baseCtx:        ctx,
	}
	if len(serverUID) > 0 {
		s.serverUID = serverUID[0]
	}
	s.newSource = func(iface, filterExpr string) (capture.PacketSource, error) {
		src, err := capture.NewAFPacketSource(iface, 0, filterExpr)
		if err != nil {
			return nil, err
		}
		return src, nil
	}
	return s
}

// Routes builds the sidecar's HTTP router, wrapping every capture endpoint in
// mw (the mTLS middleware in production; nil means "no wrapper", for tests).
//
// This lives here rather than in cmd/main.go so a test can exercise the real
// patterns. net/http.ServeMux validates patterns at registration time and
// panics on a bad one - a wildcard segment must be exactly `{name}`, so the
// chi-style `{id}:start` suffix used elsewhere in this project is invalid
// here - and no test that calls the handler functions directly can catch it.
func (s *Server) Routes(mw func(http.Handler) http.Handler) *http.ServeMux {
	mw = orPassthrough(mw)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", HandleHealthz)
	mux.Handle("POST /captures/{id}/start", mw(http.HandlerFunc(s.HandleStart)))
	mux.Handle("POST /captures/{id}/stop", mw(http.HandlerFunc(s.HandleStop)))
	mux.Handle("GET /captures/{id}/status", mw(http.HandlerFunc(s.HandleStatus)))
	mux.Handle("GET /captures/{id}/file", mw(http.HandlerFunc(s.HandleDownload)))
	mux.Handle("DELETE /captures/{id}", mw(http.HandlerFunc(s.HandleDelete)))
	mux.Handle("GET /v1/targets/{serverUID}/captures/{id}/uids/{captureUID}/file", mw(http.HandlerFunc(s.HandleBoundDownload)))
	mux.Handle("DELETE /v1/targets/{serverUID}/captures/{id}/uids/{captureUID}/file", mw(http.HandlerFunc(s.HandleBoundDelete)))
	return mux
}

// HandleHealthz answers a liveness check that reports nothing about the pod,
// the cluster, or any capture.
//
// It is not wrapped in the mTLS auth middleware here (unlike every other
// route), but that does not make it reachable without a client certificate:
// cmd/main.go serves every route, including this one, over the same
// ListenAndServeTLS listener whose TLSConfig requires and verifies a client
// certificate at the TLS handshake, before any request reaches this mux at
// all. Nothing calls this route today - the Kubernetes API does not support
// probes on ephemeral containers, which is what the sidecar always is - so
// it is unauthenticated only in the sense that this file's own middleware
// wrapping does not gate it a second time (F-193).
func HandleHealthz(w http.ResponseWriter, _ *http.Request) {
	if _, err := fmt.Fprint(w, "ok"); err != nil {
		slog.Error("failed to write healthz response", "err", err)
	}
}

// validCaptureID reports whether id is safe to use as a filesystem path
// component. Every handler validates the {id} path value with this before
// using it to build a path under captureDataDir.
func validCaptureID(id string) bool {
	return captureIDPattern.MatchString(id)
}

// captureIDFromPath returns the request's {id} path value. When it is not a
// valid capture id it answers 400 itself and returns ok == false.
func captureIDFromPath(w http.ResponseWriter, r *http.Request) (id string, ok bool) {
	id = r.PathValue("id")
	if !validCaptureID(id) {
		http.Error(w, "capture id required", http.StatusBadRequest)
		return "", false
	}
	return id, true
}

// orPassthrough returns mw, or a middleware that changes nothing when mw is
// nil (tests build the routers without the mTLS middleware).
func orPassthrough(mw func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	if mw == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return mw
}

// maxControlBody bounds the JSON body of a start or stop control request.
// Control requests are small JSON, so anything larger is refused rather than
// decoded.
const maxControlBody = 64 << 10
