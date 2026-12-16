package httpserver

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A stop that finds another path still flushing the file after
// stopDrainTimeout must not answer 200 with "running": the operator would
// take that as a closed file. It answers 503 so the caller retries.
func TestConcurrentStopPastDrainTimeoutAnswers503(t *testing.T) {
	srv, state, slow := startSlowClose(t, "cap-slow-stop")
	defer close(slow.release)

	go srv.finish("", state, reasonMaxDuration, nil)
	<-slow.closing

	rr := doStop(t, srv, "cap-slow-stop", "")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("stop while flushing = %d %q, want 503", rr.Code, rr.Body)
	}
	if !strings.Contains(rr.Body.String(), stillFinalizingMessage) {
		t.Fatalf("body = %q, want it to contain %q", rr.Body, stillFinalizingMessage)
	}
	if got := rr.Header().Get("Retry-After"); got == "" {
		t.Fatal("503 has no Retry-After header")
	}
}

// Shutdown keeps waiting for a flush that outlasts stopDrainTimeout, so the
// process never exits with a truncated file.
func TestFinalizeWaitsPastDrainTimeout(t *testing.T) {
	srv, state, slow := startSlowClose(t, "cap-slow-shutdown")

	go srv.finish("", state, reasonMaxDuration, nil)
	<-slow.closing

	finalized := make(chan struct{})
	go func() {
		srv.FinalizeCurrentCapture()
		close(finalized)
	}()
	select {
	case <-finalized:
		t.Fatal("FinalizeCurrentCapture returned while the capture file was still being flushed")
	case <-time.After(stopDrainTimeout + time.Second):
	}

	close(slow.release)
	select {
	case <-finalized:
	case <-time.After(2 * stopDrainTimeout):
		t.Fatal("FinalizeCurrentCapture did not return after the flush finished")
	}
	if snap := state.snapshot(); snap.status != statusCompleted {
		t.Fatalf("status = %q, want %q", snap.status, statusCompleted)
	}
}
