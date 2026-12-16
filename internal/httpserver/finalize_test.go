package httpserver

import (
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/GameplanePanel/gameplane/capture-sidecar/internal/capture"
)

// slowCloseWriter wraps a real writer and holds Close until released, so a
// test can observe a capture while its file is still being flushed.
type slowCloseWriter struct {
	capture.PacketWriter
	closing chan struct{}
	release chan struct{}
	once    sync.Once
}

func newSlowCloseWriter(inner capture.PacketWriter) *slowCloseWriter {
	return &slowCloseWriter{PacketWriter: inner, closing: make(chan struct{}), release: make(chan struct{})}
}

func (w *slowCloseWriter) Close() error {
	w.once.Do(func() { close(w.closing) })
	<-w.release
	return w.PacketWriter.Close()
}

// startSlowClose starts a capture and swaps in a writer whose Close blocks.
// No packet is fed, so the packet goroutine never reads the writer field.
func startSlowClose(t *testing.T, id string) (*Server, *captureState, *slowCloseWriter) {
	t.Helper()
	srv, _ := newTestServer(t)
	if rr := doStart(t, srv, id, startBody("tcp port 25565", 60, 1<<20)); rr.Code != 200 {
		t.Fatalf("start = %d: %s", rr.Code, rr.Body)
	}
	srv.mu.Lock()
	state := srv.currentCapture
	srv.mu.Unlock()
	slow := newSlowCloseWriter(state.writer)
	state.mu.Lock()
	state.writer = slow
	state.mu.Unlock()
	return srv, state, slow
}

// assertBlocked fails when done is closed within a short grace period.
func assertBlocked(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
		t.Fatalf("%s returned while the capture file was still being flushed", what)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestSecondStopWaitsForFirstStopToFinalize(t *testing.T) {
	srv, _, slow := startSlowClose(t, "cap-twice")

	// The goroutines only record responses: t.Fatal must run on the test
	// goroutine, so decoding happens below.
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- doStop(t, srv, "cap-twice", "") }()
	<-slow.closing

	second := make(chan *httptest.ResponseRecorder, 1)
	secondDone := make(chan struct{})
	go func() {
		second <- doStop(t, srv, "cap-twice", "")
		close(secondDone)
	}()
	assertBlocked(t, secondDone, "second stop")

	close(slow.release)
	for i, rr := range []*httptest.ResponseRecorder{<-first, <-second} {
		resp := decodeStop(t, rr)
		if resp.Status != statusCompleted {
			t.Fatalf("stop %d status = %q, want %q", i+1, resp.Status, statusCompleted)
		}
		if resp.CompletedAt == "" || resp.StoppingReason != reasonUserRequested {
			t.Fatalf("stop %d = %+v, want terminal state", i+1, resp)
		}
	}
}

func TestFinalizeWaitsForCaptureAlreadyFinishing(t *testing.T) {
	srv, state, slow := startSlowClose(t, "cap-shutdown")

	// Another path (here standing in for the duration timer) owns the finish
	// and is still flushing when shutdown begins.
	go srv.finish("", state, reasonMaxDuration, nil)
	<-slow.closing

	finalized := make(chan struct{})
	go func() {
		srv.FinalizeCurrentCapture()
		close(finalized)
	}()
	assertBlocked(t, finalized, "FinalizeCurrentCapture")

	close(slow.release)
	select {
	case <-finalized:
	case <-time.After(2 * stopDrainTimeout):
		t.Fatal("FinalizeCurrentCapture did not return after the flush finished")
	}
	snap := state.snapshot()
	if snap.status != statusCompleted || snap.stoppingReason != reasonMaxDuration {
		t.Fatalf("terminal state = %+v, want completed by %s", snap, reasonMaxDuration)
	}
	select {
	case <-state.done:
	default:
		t.Fatal("packet goroutine still running after FinalizeCurrentCapture returned")
	}
}
