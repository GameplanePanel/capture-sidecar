package httpserver

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

// HandleStatus handles GET /captures/{id}/status requests for capture state.
func (s *Server) HandleStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validCaptureID(id) {
		http.Error(w, "capture id required", http.StatusBadRequest)
		return
	}

	state := s.lookup(id)
	if state == nil || !s.controlIdentityMatches(r, state) {
		http.Error(w, fmt.Sprintf("capture '%s' not found", id), http.StatusNotFound)
		return
	}

	snap := state.snapshot()
	w.Header().Set("Content-Type", "application/json")

	if snap.status == statusRunning {
		elapsed := time.Since(state.startedAt).Seconds()
		remaining := float64(state.maxDurationSecs) - elapsed
		if remaining < 0 {
			remaining = 0
		}
		bytesWritten := state.writer.BytesWritten()
		if err := json.NewEncoder(w).Encode(statusResponseRunning{
			CaptureID:                     id,
			Status:                        statusRunning,
			StartedAt:                     state.startedAt.Format(time.RFC3339),
			CompletedAt:                   nil,
			StoppingReason:                nil,
			BytesWritten:                  bytesWritten,
			PacketsWritten:                state.writer.PacketsWritten(),
			EstimatedTimeRemainingSeconds: int64(remaining),
			EstimatedBytesRemaining:       state.maxSizeBytes - bytesWritten,
		}); err != nil {
			slog.Error("failed to encode status response", "id", id, "err", err)
		}
		return
	}

	if err := json.NewEncoder(w).Encode(statusResponseCompleted{
		CaptureID:      id,
		Status:         snap.status,
		StartedAt:      state.startedAt.Format(time.RFC3339),
		CompletedAt:    snap.completedAt.Format(time.RFC3339),
		StoppingReason: snap.stoppingReason,
		Message:        snap.message,
		BytesWritten:   state.writer.BytesWritten(),
		PacketsWritten: state.writer.PacketsWritten(),
		File:           state.filePath,
	}); err != nil {
		slog.Error("failed to encode status response", "id", id, "err", err)
	}
}
