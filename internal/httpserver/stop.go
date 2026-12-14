package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"syscall"
	"time"
)

// finish finalizes a capture and moves it into the completed set so its
// terminal state remains observable: it cancels the capture's context, stops
// its duration timer, and closes the PCAPNG writer so the file is always left
// valid and readable.
//
// Exactly one of target and id selects the capture. target matches on pointer
// identity (used by the timer and the packet goroutine, which must never touch
// a successor capture that reuses the same id); id matches the current
// capture's id (used by HandleStop). finish is idempotent: a capture that has
// already finished, or never existed, returns ok == false without touching
// anything, so a duplicate stop or timeout never double-closes the writer.
//
// failure, when non-nil, marks the capture failed rather than completed.
func (s *Server) finish(id string, target *captureState, reason string, failure error) (*captureState, bool) {
	s.mu.Lock()
	state := s.currentCapture
	matched := state != nil
	if matched {
		if target != nil {
			matched = state == target
		} else {
			matched = state.id == id
		}
	}
	if !matched {
		s.mu.Unlock()
		return nil, false
	}
	s.currentCapture = nil
	s.finishingCapture = state
	s.rememberCompletedLocked(state)
	if state.timer != nil {
		state.timer.Stop()
	}
	s.mu.Unlock()

	state.cancel()

	if reason == "" {
		reason = reasonUserRequested
	}
	status := statusCompleted
	message := ""
	if failure != nil {
		status = statusFailed
		message = failure.Error()
	}

	// Close before the terminal state is published, so that any observer who
	// sees a status other than "running" is guaranteed a fully flushed, closed
	// file on disk. Close is also where a full disk actually surfaces:
	// pcapgo.NgWriter buffers through a bufio.Writer, so ENOSPC normally
	// appears at this final flush rather than at WritePacket, and a capture
	// whose file could not be finalized has a truncated tail and must not be
	// reported as "completed".
	if err := state.writer.Close(); err != nil {
		slog.Error("failed to finalize capture file", "id", state.id, "err", err)
		status = statusFailed
		if errors.Is(err, syscall.ENOSPC) {
			reason = reasonDiskFull
		}
		message = fmt.Sprintf("finalize capture file: %v", err)
	}

	state.mu.Lock()
	state.status = status
	state.completedAt = time.Now()
	state.stoppingReason = reason
	state.message = message
	state.mu.Unlock()
	s.mu.Lock()
	if s.finishingCapture == state {
		s.finishingCapture = nil
	}
	s.mu.Unlock()

	return state, true
}

// HandleStop handles POST /captures/{id}/stop requests to end a capture.
func (s *Server) HandleStop(w http.ResponseWriter, r *http.Request) {
	id, ok := captureIDFromPath(w, r)
	if !ok {
		return
	}

	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxControlBody)
	}
	var req stopRequest
	// The body is optional. A client that builds the request without an
	// explicit ContentLength sends it chunked (ContentLength == -1), so test
	// for "not empty" rather than "> 0", and tolerate an empty stream.
	if r.ContentLength != 0 && r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
	}

	var target *captureState
	if hasControlIdentity(r) {
		target = s.lookup(id)
		if !s.controlIdentityMatches(r, target) {
			http.NotFound(w, r)
			return
		}
	}
	state, ok := s.finish(id, target, req.Reason, nil)
	if !ok {
		// Already finished - by the duration timer, the size limit, or an
		// earlier stop. Replay its stored terminal result instead of a 404, so
		// the final counters and stopping reason are never lost.
		state = s.lookup(id)
		if state == nil || !s.controlIdentityMatches(r, state) {
			http.Error(w, fmt.Sprintf("capture '%s' not found", id), http.StatusNotFound)
			return
		}
		writeStopResponse(w, state)
		return
	}

	// Bounded wait for the capture goroutine to exit, so a client that stops
	// and immediately polls never observes a terminal response while a packet
	// write is still in flight. Bounded, because WriteTimeout is unset on this
	// server: an unbounded wait on a stuck read loop would hang forever.
	waitForCaptureExit(state, "capture goroutine did not exit before the stop deadline")

	snap := state.snapshot()
	slog.Info("capture stopped", "id", id, "reason", snap.stoppingReason, "status", snap.status)
	writeStopResponse(w, state)
}

// writeStopResponse encodes a capture's terminal state as a stop response.
func writeStopResponse(w http.ResponseWriter, state *captureState) {
	snap := state.snapshot()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(stopResponse{
		Status:         snap.status,
		CaptureID:      state.id,
		StartedAt:      state.startedAt.Format(time.RFC3339),
		CompletedAt:    snap.completedAt.Format(time.RFC3339),
		StoppingReason: snap.stoppingReason,
		Message:        snap.message,
		BytesWritten:   state.writer.BytesWritten(),
		PacketsWritten: state.writer.PacketsWritten(),
		File:           state.filePath,
	}); err != nil {
		slog.Error("failed to encode stop response", "id", state.id, "err", err)
	}
}

// FinalizeCurrentCapture finalizes an in-flight capture on server shutdown.
// If there is a currently-running capture, it stops the capture, closes the
// writer to finalize the PCAPNG file, and moves it into the completed set.
// Called after server.Shutdown to ensure the capture is properly finalized
// instead of leaving the PCAPNG file truncated and unreadable.
func (s *Server) FinalizeCurrentCapture() {
	s.mu.Lock()
	state := s.currentCapture
	s.mu.Unlock()

	if state != nil {
		s.finish("", state, reasonUserRequested, nil)
		// Wait for the capture goroutine to fully exit, honoring the stop drain
		// timeout to avoid hanging if the goroutine is stuck. Log if it times out
		// so the operator knows the capture may be truncated.
		waitForCaptureExit(state, "capture goroutine did not exit before finalization deadline")
	}
}

// waitForCaptureExit waits for a finished capture's packet goroutine to exit,
// for at most stopDrainTimeout, and logs warning (with the capture id) when it
// does not. The bound matters because WriteTimeout is unset on this server: an
// unbounded wait on a stuck read loop would hang its caller forever.
func waitForCaptureExit(state *captureState, warning string) {
	select {
	case <-state.done:
	case <-time.After(stopDrainTimeout):
		slog.Warn(warning, "id", state.id, "timeout", stopDrainTimeout)
	}
}
