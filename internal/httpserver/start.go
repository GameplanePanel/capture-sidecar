package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/GameplanePanel/gameplane/capture-sidecar/internal/capture"
)

// retainedCaptureBytes sums the size of every capture PCAPNG file currently
// on dir. A file only exists here while it is "retained": expiry is
// deletion in this system (the operator's NetworkCapture reconciler deletes
// a capture's file via HandleDelete once its retention window elapses, see
// expireCapture in operator/internal/controller/networkcapture_controller.go),
// so a file this glob finds is by definition not yet expired, and a file
// that has expired and been deleted is by definition absent from this sum -
// no separate age check is needed here.
//
// A file left over from an earlier capture that reused the same id (for
// example after a pod restart and retry of a start that was interrupted
// mid-write) is counted the same as any other retained file: it is real,
// unexpired bytes on the volume, so counting it is harmless and correct,
// even though it will be overwritten rather than accumulate once the retry
// succeeds.
func retainedCaptureBytes(dir string) (int64, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "capture-*.pcapng"))
	if err != nil {
		return 0, fmt.Errorf("glob capture files in %s: %w", dir, err)
	}
	var total int64
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// Deleted between the glob and the stat (e.g. a concurrent
				// expiry) - it no longer occupies space, so it correctly
				// drops out of the sum rather than failing the whole start.
				continue
			}
			return 0, fmt.Errorf("stat %s: %w", path, err)
		}
		total += info.Size()
	}
	return total, nil
}

// newCaptureContext derives the context that will govern one capture
// goroutine's lifetime. It deliberately returns a child of s.baseCtx (the
// server's own lifetime - see the baseCtx field doc), not of the caller's
// request context: a capture must keep running after the "started" response
// has been sent, and must only stop on its own duration/size limit, an
// explicit stop, or process shutdown.
//
// The unused context.Context parameter (the caller passes r.Context()) exists
// purely so contextcheck's static analysis has a validated context.Context
// value to anchor this function's return to. Without it, the linter's
// whole-program walk cannot see that s.baseCtx already traces back to a
// legitimately inherited context (the one NewServer was constructed with,
// itself signal.NotifyContext wrapping the process's root context in
// cmd/main.go) and independently
// re-flags both the WithCancel call here and every downstream call site
// (including the `go` statement that spawns runCapture) as a "non-inherited
// new context" - even though the break from the request context is
// deliberate, not accidental. This is the pattern the analyzer's own docs
// recommend for exactly this case: https://github.com/kkHAIKE/contextcheck#example.
func (s *Server) newCaptureContext(_ context.Context) (context.Context, context.CancelFunc) {
	return context.WithCancel(s.baseCtx)
}

// HandleStart handles POST /captures/{id}/start requests to begin capturing.
func (s *Server) HandleStart(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validCaptureID(id) {
		http.Error(w, "capture id required", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxControlBody)
	var req startRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.MaxDurationSeconds <= 0 || req.MaxDurationSeconds > capture.MaxCaptureDurationSeconds {
		http.Error(w, "maxDurationSeconds out of range", http.StatusBadRequest)
		return
	}
	if req.MaxSizeBytes <= 0 {
		http.Error(w, "maxSizeBytes out of range", http.StatusBadRequest)
		return
	}
	if !s.validStartIdentity(req) {
		http.Error(w, "capture identity does not match this server", http.StatusBadRequest)
		return
	}

	// FR-003 makes the filter optional at the *API* boundary, where an omitted
	// filter means "restrict the capture to the game server's own advertised
	// ports". Only the control plane knows those ports, so it must materialise
	// that default before calling here. The sidecar cannot reconstruct it, and
	// must never fall back to "no filter": that records every packet on the pod
	// network - the agent's and the API's mTLS traffic, RCON, any plaintext
	// protocol - into a file the requester can download, and silently voids the
	// contract's guarantee that 100% of packets in the file match the filter.
	if req.Filter == "" {
		http.Error(w, "filter is required: the control plane must supply the default port filter", http.StatusBadRequest)
		return
	}
	// Validate up front (defense-in-depth; the API tier already validated it)
	// so a malformed expression is rejected before any capture resource is
	// opened (FR-003).
	if _, err := capture.CompileFilter(req.Filter); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	if s.currentCapture != nil || s.finishingCapture != nil {
		// Name the capture that is actually running (s.currentCapture.id),
		// not the rejected request's id: they differ whenever a second,
		// different capture id is requested while one is already in
		// progress, and naming the rejected id here would describe a
		// capture that never started as "in progress" (F-192).
		active := s.currentCapture
		if active == nil {
			active = s.finishingCapture
		}
		runningID := active.id
		s.mu.Unlock()
		http.Error(w, fmt.Sprintf("capture '%s' already in progress", runningID), http.StatusConflict)
		return
	}

	// F-187: refuse a start that would push the volume past its budget,
	// before opening any socket or file. Bytes already on disk from
	// retained (not-yet-expired) captures count against the same budget as
	// this new capture's own ceiling - counting only the new capture's
	// maxSizeBytes, as the check used to, lets retained files accumulate
	// past the "captures" emptyDir's real SizeLimit and get the pod evicted
	// (see captureVolumeBudgetBytes in
	// operator/internal/controller/gameserver_controller.go).
	if s.budgetBytes > 0 {
		retained, err := retainedCaptureBytes(s.captureDataDir)
		if err != nil {
			s.mu.Unlock()
			slog.Error("failed to compute retained capture bytes", "id", id, "err", err)
			http.Error(w, fmt.Sprintf("failed to check capture volume budget: %v", err), http.StatusInternalServerError)
			return
		}
		// Compare without adding: retained is always >= 0 (it is a sum of
		// non-negative file sizes) and s.budgetBytes is always > 0 (checked
		// above), so budgetBytes-retained cannot overflow. req.MaxSizeBytes
		// is attacker/operator controlled and can be as large as
		// math.MaxInt64 (a NetworkCapture CR applied directly, bypassing the
		// API tier's DefaultMaxSizeBytes clamp, reaches here unclamped via
		// nc.Spec.MaxSize.Value()); retained+req.MaxSizeBytes would wrap
		// negative in that case and silently defeat this check.
		if req.MaxSizeBytes > s.budgetBytes-retained {
			s.mu.Unlock()
			http.Error(w, fmt.Sprintf(
				"capture volume budget exceeded: %d bytes retained + %d bytes requested would exceed the %d byte budget; wait for retained captures to expire or request a smaller maxSizeBytes",
				retained, req.MaxSizeBytes, s.budgetBytes,
			), http.StatusInsufficientStorage)
			return
		}
	}

	// Open the live packet source synchronously, before the capture file and
	// before the 200. An AF_PACKET open can fail (no CAP_NET_RAW, no such
	// interface), and a capture that answered "running" but never opened a
	// socket finalises to a valid, empty PCAPNG that the user cannot tell apart
	// from "your filter matched nothing" - which the contract's Guarantee 6
	// forbids: a capture that cannot start must return a clear error.
	source, err := s.newSource(captureInterface, req.Filter)
	if err != nil {
		s.mu.Unlock()
		slog.Error("failed to open packet source", "id", id, "iface", captureInterface, "err", err)
		http.Error(w, fmt.Sprintf("failed to start capture: %v", err), http.StatusInternalServerError)
		return
	}

	bound, err := s.prepareCaptureBinding(id, req)
	if err != nil {
		_ = source.Close()
		s.mu.Unlock()
		if errors.Is(err, fs.ErrExist) {
			http.Error(w, "capture name is retained; delete it before reuse", http.StatusConflict)
		} else if errors.Is(err, errCaptureIdentityBudget) {
			http.Error(w, "capture identity retention budget reached", http.StatusInsufficientStorage)
		} else {
			slog.Error("failed to bind capture identity", "id", id, "err", err)
			http.Error(w, "failed to bind capture identity", http.StatusInternalServerError)
		}
		return
	}
	filePath := s.captureFilePath(id)
	writer, err := capture.NewWriter(filePath, req.MaxDurationSeconds, req.MaxSizeBytes, 0, req.Filter)
	if err != nil {
		if bound {
			_ = os.Remove(s.captureIdentityPath(id))
		}
		_ = source.Close()
		s.mu.Unlock()
		http.Error(w, fmt.Sprintf("failed to open capture file: %v", err), http.StatusInternalServerError)
		return
	}

	now := time.Now()
	// Derived from s.baseCtx (the server's own lifetime), not r.Context(): see
	// the baseCtx field doc for why this must outlive the HTTP request.
	ctx, cancel := s.newCaptureContext(r.Context())
	state := &captureState{
		id:              id,
		serverUID:       req.ServerUID,
		captureUID:      req.CaptureUID,
		startedAt:       now,
		maxDurationSecs: req.MaxDurationSeconds,
		maxSizeBytes:    req.MaxSizeBytes,
		filePath:        filePath,
		writer:          writer,
		cancel:          cancel,
		done:            make(chan struct{}),
		status:          statusRunning,
	}
	s.currentCapture = state

	// Hard duration cap, independent of the writer's own per-packet duration
	// check: a quiet capture that never receives a matching packet must still
	// stop on time. It is armed only once the capture is published as current,
	// and matches on pointer identity, so a stale timer can never terminate a
	// successor capture that happens to reuse the same id.
	state.timer = time.AfterFunc(time.Duration(req.MaxDurationSeconds)*time.Second, func() {
		s.finish("", state, reasonMaxDuration, nil)
	})
	s.mu.Unlock()

	go s.runCapture(ctx, state, source)

	slog.Info("capture started", "id", id, "filter", req.Filter)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(startResponse{
		Status:         statusRunning,
		CaptureID:      id,
		StartedAt:      now.Format(time.RFC3339),
		BytesWritten:   0,
		PacketsWritten: 0,
	}); err != nil {
		slog.Error("failed to encode start response", "id", id, "err", err)
	}
}

// runCapture drives one capture session's packet loop. The source is already
// open (HandleStart opens it synchronously so a failure is reported to the
// caller), so this only reads until ctx is canceled - by finish, via an
// explicit stop or the duration timer - or a limit or a real I/O failure ends
// it. It always runs in its own goroutine and always closes state.done.
func (s *Server) runCapture(ctx context.Context, state *captureState, source capture.PacketSource) {
	defer close(state.done)

	capturer := capture.NewCapturer(source)
	defer func() { _ = capturer.Stop() }()

	if err := capturer.Start(ctx); err != nil {
		s.finish("", state, reasonError, err)
		return
	}

	readErr := capturer.ReadPackets(ctx, func(pkt *capture.RawPacket) error {
		return state.writer.WritePacket(pkt)
	})

	switch {
	case ctx.Err() != nil:
		// finish canceled us; it owns the terminal state.
	case errors.Is(readErr, capture.ErrLimitReached):
		s.finish("", state, state.writer.LimitReason(), nil)
	default:
		// A genuine mid-capture failure: link down, socket closed, write
		// error. The file already holds real packets and stays downloadable,
		// but the capture must not be reported as a clean completion.
		// When ENOSPC surfaces from WritePacket (rare, since Close normally
		// catches it during flush), check both the error and the writer's
		// LimitReason to distinguish disk-full from other errors.
		reason := reasonError
		if errors.Is(readErr, syscall.ENOSPC) || state.writer.LimitReason() == capture.LimitReasonDiskFull {
			reason = reasonDiskFull
		}
		s.finish("", state, reason, readErr)
	}
}
