// Package nodecapture runs one bounded capture against an operator-selected
// containerd game process. It never accepts a host PID or filesystem path.
package nodecapture

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/GameplanePanel/gameplane/capture-sidecar/internal/capture"
	"github.com/GameplanePanel/gameplane/capture-sidecar/internal/capturefile"
	"golang.org/x/sys/unix"
)

var identityPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
var podPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var containerPattern = regexp.MustCompile(`^containerd://[0-9a-f]{64}$`)

// The separate artifact server reads finalized files through the dedicated PVC group.
const artifactMode os.FileMode = 0o640

// Limits a node capture request must stay within (see Config.Validate).
const (
	maxFilterLength    = 1024
	maxDurationSeconds = 3600
	maxSizeBytes       = 900 * 1024 * 1024
)

// procDir is where the host's processes are listed.
const procDir = "/proc"

const (
	// captureInterface is the interface captured inside the target pod's
	// network namespace: game pods have exactly one pod-network interface.
	captureInterface = capture.InterfaceName

	// identityCheckInterval is how often a running capture re-checks that the
	// target process still belongs to the selected pod and container.
	identityCheckInterval = 250 * time.Millisecond
)

// Result status values. The artifact server serves a capture file only when
// its result reads StatusCompleted.
const (
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

// Messages a failed Result carries. They are fixed strings on purpose: the
// result is served to the dashboard, so it never echoes raw error text.
const (
	msgSourceFailed    = "packet source failed"
	msgWriteFailed     = "capture write failed"
	msgIdentityChanged = "target container identity changed"
	msgFinalizeFailed  = "capture finalization failed"
)

// Config contains immutable identities copied from live Kubernetes objects.
type Config struct {
	ServerUID       string `json:"serverUID"`
	CaptureUID      string `json:"captureUID"`
	CaptureID       string `json:"captureID"`
	PodUID          string `json:"podUID"`
	ContainerID     string `json:"containerID"`
	Node            string `json:"node"`
	Filter          string `json:"filter"`
	DurationSeconds int64  `json:"durationSeconds"`
	MaxSizeBytes    int64  `json:"maxSizeBytes"`
}

// Validate rejects unsupported runtimes, unconstrained captures and paths.
func (c Config) Validate() error {
	if !c.validIdentity() || !c.validLimits() {
		return errors.New("invalid node capture identity, runtime, filter or limits")
	}
	return nil
}

// validIdentity checks every UID and runtime identity against its pattern.
func (c Config) validIdentity() bool {
	return identityPattern.MatchString(c.ServerUID) &&
		identityPattern.MatchString(c.CaptureUID) &&
		capturefile.ValidID(c.CaptureID) &&
		podPattern.MatchString(c.PodUID) &&
		containerPattern.MatchString(c.ContainerID) &&
		c.Node != ""
}

// validLimits checks the filter and the duration and size bounds.
func (c Config) validLimits() bool {
	return c.Filter != "" && len(c.Filter) <= maxFilterLength &&
		c.DurationSeconds >= 1 && c.DurationSeconds <= maxDurationSeconds &&
		c.MaxSizeBytes >= 1 && c.MaxSizeBytes <= maxSizeBytes
}

// Result is written atomically only after the PCAP has been closed.
type Result struct {
	ServerUID      string `json:"serverUID"`
	CaptureUID     string `json:"captureUID"`
	CaptureID      string `json:"captureId"`
	Status         string `json:"status"`
	PacketsWritten int64  `json:"packetsWritten"`
	BytesWritten   int64  `json:"bytesWritten"`
	Message        string `json:"message"`
}

// matchesCgroup reports whether a /proc/<pid>/cgroup body places the process
// in the given pod's container, for both the cgroupfs and systemd layouts.
func matchesCgroup(body, pod, id string) bool {
	for _, line := range strings.Split(body, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		p := parts[2]
		podMatch := strings.Contains(p, "/pod"+pod+"/") || strings.Contains(p, "-pod"+strings.ReplaceAll(pod, "-", "_")+".slice/")
		containerMatch := strings.HasSuffix(p, "/"+id) || strings.HasSuffix(p, "/cri-containerd-"+id+".scope")
		if podMatch && containerMatch {
			return true
		}
	}
	return false
}

// targetProcess pins one host process of the target container: its /proc
// directory and its network namespace, kept open for the capture's lifetime.
// The container's oldest process is pinned, which is its main process: a
// short-lived exec probe or `kubectl exec` child would end the capture when it
// exits. "PID 1" cannot identify it, because game pods share one PID namespace
// whose PID 1 is the pause container.
type targetProcess struct {
	root      *os.Root
	namespace *os.File
	pid       string // host PID of the pinned process, for logs and tests
	pod, id   string
}

func (t *targetProcess) close() { _ = t.namespace.Close(); _ = t.root.Close() }

// verify re-reads the pinned process's cgroup and fails when it no longer
// belongs to the target pod and container (the PID was reused).
func (t *targetProcess) verify() error {
	body, err := t.root.ReadFile("cgroup")
	if err != nil || !matchesCgroup(string(body), t.pod, t.id) {
		return errors.New(msgIdentityChanged)
	}
	return nil
}

// candidate is one process of the target container found by the /proc scan.
type candidate struct {
	pid   int
	start uint64 // start time in clock ticks since boot
	known bool   // whether start could be read
}

// compareCandidates orders processes with a known start time first, then by
// start time, then by PID.
func compareCandidates(a, b candidate) int {
	if a.known != b.known {
		if a.known {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.pid, b.pid))
}

// processStartTime returns field 22 of a /proc/<pid>/stat body, the process's
// start time. The process controls its own name (field 2, in parentheses),
// which may contain spaces and ')', so fields are counted after the last ')'.
func processStartTime(stat string) (uint64, bool) {
	const startIndex = 19 // field 3, the state, is index 0
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) <= startIndex {
		return 0, false
	}
	start, err := strconv.ParseUint(fields[startIndex], 10, 64)
	if err != nil {
		return 0, false
	}
	return start, true
}

// findTarget pins the oldest process of the configured container found in
// /proc; see findTargetIn.
func findTarget(c Config) (*targetProcess, error) {
	return findTargetIn(procDir, c)
}

// findTargetIn is findTarget on the given proc directory. It pins the matching
// process with the earliest start time (lowest PID on a tie), which is the
// container's main process: an exec probe or `kubectl exec` child always starts
// later. The shared PID namespace of a game pod makes "PID 1" the pause
// container, and the text order of /proc could pick a short-lived exec child.
// Processes with an unreadable start time come last. A process that cannot be
// pinned, for example because it exited, is skipped.
func findTargetIn(dir string, c Config) (*targetProcess, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read host processes: %w", err)
	}
	id := strings.TrimPrefix(c.ContainerID, "containerd://")
	var candidates []candidate
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		root, err := os.OpenRoot(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		body, err := root.ReadFile("cgroup")
		if err != nil || !matchesCgroup(string(body), c.PodUID, id) {
			_ = root.Close()
			continue
		}
		found := candidate{pid: pid}
		if stat, err := root.ReadFile("stat"); err == nil {
			found.start, found.known = processStartTime(string(stat))
		}
		_ = root.Close()
		candidates = append(candidates, found)
	}
	slices.SortFunc(candidates, compareCandidates)

	var lastErr error
	for _, found := range candidates {
		t, err := pinTarget(dir, strconv.Itoa(found.pid), c, id)
		if err != nil {
			lastErr = err
			continue
		}
		return t, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("pin containerd target process: %w", lastErr)
	}
	return nil, errors.New("containerd target process not found on selected node")
}

// pinTarget opens the process's /proc directory and network namespace and
// checks that it still belongs to the container.
func pinTarget(dir, pid string, c Config, id string) (*targetProcess, error) {
	root, err := os.OpenRoot(filepath.Join(dir, pid))
	if err != nil {
		return nil, fmt.Errorf("open target process: %w", err)
	}
	// The PID can have been reused since the scan.
	body, err := root.ReadFile("cgroup")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("read target cgroup: %w", err)
	}
	if !matchesCgroup(string(body), c.PodUID, id) {
		_ = root.Close()
		return nil, errors.New(msgIdentityChanged)
	}
	// /proc namespace descriptors are magic symlinks, so os.Root correctly
	// refuses Open on them. Open through this already-verified numeric PID,
	// then verify the pinned proc directory again before and after setns.
	ns, err := os.Open(filepath.Clean(filepath.Join(dir, pid, "ns/net")))
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open target network namespace: %w", err)
	}
	t := &targetProcess{root: root, namespace: ns, pid: pid, pod: c.PodUID, id: id}
	if err := t.verify(); err != nil {
		t.close()
		return nil, fmt.Errorf("verify target process: %w", err)
	}
	return t, nil
}

// source opens the AF_PACKET source inside the target's network namespace,
// on a dedicated OS thread that is never handed back to the Go scheduler.
func (t *targetProcess) source(filter string) (capture.PacketSource, error) {
	type opened struct {
		s   capture.PacketSource
		err error
	}
	done := make(chan opened, 1)
	go func() {
		// Never return a thread in the target netns to Go's thread pool.
		// A goroutine exiting with its OS thread locked terminates that thread;
		// the AF_PACKET descriptor remains bound to the original target netns.
		runtime.LockOSThread()
		if err := t.verify(); err != nil {
			done <- opened{err: err}
			return
		}
		if err := unix.Setns(int(t.namespace.Fd()), unix.CLONE_NEWNET); err != nil {
			done <- opened{err: fmt.Errorf("enter target network namespace: %w", err)}
			return
		}
		if err := t.verify(); err != nil {
			done <- opened{err: err}
			return
		}
		s, err := capture.NewAFPacketSource(captureInterface, 0, filter)
		done <- opened{s: s, err: err}
	}()
	r := <-done
	return r.s, r.err
}

// Run captures once and exits. SIGTERM cancels ctx and finalizes the file;
// controller completion waits for worker Pods to disappear before publishing.
func Run(ctx context.Context, c Config, dir string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	target, err := findTarget(c)
	if err != nil {
		return err
	}
	defer target.close()
	source, err := target.source(c.Filter)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	return runCapture(ctx, c, dir, source, target.verify)
}

// runCapture reserves the capture's identity file, records packets until the
// duration, size limit, cancellation or an identity change ends the capture,
// then publishes the result file atomically.
func runCapture(ctx context.Context, c Config, dir string, source capture.PacketSource, verify func() error) error {
	identity, err := json.Marshal(map[string]string{"serverUID": c.ServerUID, "captureUID": c.CaptureUID})
	if err != nil {
		return err
	}
	output, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open capture output directory: %w", err)
	}
	defer func() { _ = output.Close() }()
	identityName := capturefile.IdentityName(c.CaptureID)
	f, err := output.OpenFile(identityName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("reserve capture identity: %w", err)
	}
	if _, err = f.Write(identity); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// fsGroup grants the nonroot artifact server access after the worker exits.
	if err = output.Chmod(identityName, artifactMode); err != nil {
		return err
	}
	writer, err := capture.NewWriter(filepath.Join(dir, capturefile.PCAPName(c.CaptureID)), c.DurationSeconds, c.MaxSizeBytes, 0, c.Filter)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.DurationSeconds)*time.Second)
	defer cancel()
	identityChanged := make(chan struct{}, 1)
	go func() {
		ticker := time.NewTicker(identityCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if verify() != nil {
					identityChanged <- struct{}{}
					cancel()
					return
				}
			}
		}
	}()
	result := Result{ServerUID: c.ServerUID, CaptureUID: c.CaptureUID, CaptureID: c.CaptureID, Status: StatusCompleted}
	for {
		packet, err := source.ReadPacket(ctx)
		if err != nil {
			if ctx.Err() == nil {
				result.Status = StatusFailed
				result.Message = msgSourceFailed
			}
			break
		}
		if err := writer.WritePacket(packet); err != nil {
			if !errors.Is(err, capture.ErrLimitReached) {
				result.Status = StatusFailed
				result.Message = msgWriteFailed
			}
			break
		}
	}
	select {
	case <-identityChanged:
		result.Status = StatusFailed
		result.Message = msgIdentityChanged
	default:
	}
	if verify() != nil {
		result.Status = StatusFailed
		result.Message = msgIdentityChanged
	}
	if err := writer.Close(); err != nil {
		result.Status = StatusFailed
		result.Message = msgFinalizeFailed
	}
	result.PacketsWritten = writer.PacketsWritten()
	result.BytesWritten = writer.BytesWritten()
	if err := output.Chmod(capturefile.PCAPName(c.CaptureID), artifactMode); err != nil {
		return err
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	path := capturefile.ResultName(c.CaptureID)
	if err := output.WriteFile(path+".tmp", raw, artifactMode); err != nil {
		return err
	}
	return output.Rename(path+".tmp", path)
}
