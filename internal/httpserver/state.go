package httpserver

import (
	"context"
	"sync"
	"time"

	"github.com/GameplanePanel/gameplane/capture-sidecar/internal/capture"
)

// captureState holds the state of a single capture session.
// BytesWritten/PacketsWritten are deliberately not duplicated here: the
// underlying capture.Writer already tracks them under its own mutex, and is
// the single source of truth read by HandleStatus/HandleStop.
type captureState struct {
	// Immutable after construction; safe to read without the mutex.
	id              string
	serverUID       string
	captureUID      string
	startedAt       time.Time
	maxDurationSecs int64
	maxSizeBytes    int64
	filePath        string

	writer capture.PacketWriter
	cancel context.CancelFunc
	// done is closed when the packet goroutine exits.
	done chan struct{}
	// finished is closed by finish once the writer is closed and the terminal
	// state is published, so a second stop or a shutdown that loses the race
	// to another finish path can wait for that path instead of returning
	// while the file is still being flushed.
	finished chan struct{}
	timer    *time.Timer

	// mu guards the mutable fields below. finish writes them from whichever
	// path ends the capture (the duration timer, the packet-reading goroutine,
	// or a stop request) while status and stop responses read them, so both
	// sides must hold it: CI runs `go test -race`.
	mu             sync.Mutex
	status         string
	completedAt    time.Time
	stoppingReason string
	message        string
}

// captureSnapshot is a value copy of the mutable half of captureState, taken
// under its mutex so a single response is always internally consistent.
type captureSnapshot struct {
	status         string
	completedAt    time.Time
	stoppingReason string
	message        string
}

// snapshot copies the mutable fields under the capture's mutex. Every read of
// those fields goes through it, so no handler ever touches them unguarded.
func (c *captureState) snapshot() captureSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return captureSnapshot{
		status:         c.status,
		completedAt:    c.completedAt,
		stoppingReason: c.stoppingReason,
		message:        c.message,
	}
}

// rememberCompletedLocked records a finished capture so its terminal state can
// still be served after it stops being the current one. Callers must hold s.mu.
func (s *Server) rememberCompletedLocked(state *captureState) {
	if _, dup := s.completed[state.id]; !dup {
		s.completedOrder = append(s.completedOrder, state.id)
	}
	s.completed[state.id] = state
	for len(s.completedOrder) > maxCompletedRetained {
		delete(s.completed, s.completedOrder[0])
		s.completedOrder = s.completedOrder[1:]
	}
}

// lookup returns the capture with the given id, current or finished.
func (s *Server) lookup(id string) *captureState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.currentCapture != nil && s.currentCapture.id == id {
		return s.currentCapture
	}
	return s.completed[id]
}
