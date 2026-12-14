package httpserver

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCaptureFileNames(t *testing.T) {
	for _, test := range []struct {
		got, want string
	}{
		{captureFileName("cap-1"), "capture-cap-1.pcapng"},
		{identityFileName("cap-1"), "capture-cap-1.identity.json"},
		{resultFileName("cap-1"), "capture-cap-1.result.json"},
		{captureFileName("*"), "capture-*.pcapng"},
		{identityFileName("*"), "capture-*.identity.json"},
	} {
		if test.got != test.want {
			t.Errorf("file name = %q, want %q", test.got, test.want)
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestReadLimited(t *testing.T) {
	t.Run("at the limit", func(t *testing.T) {
		raw, err := readLimited(strings.NewReader("abcd"), 4)
		if err != nil || string(raw) != "abcd" {
			t.Fatalf("readLimited = %q, %v; want %q, nil", raw, err, "abcd")
		}
	})
	t.Run("one byte over", func(t *testing.T) {
		if _, err := readLimited(strings.NewReader("abcde"), 4); !errors.Is(err, errFileTooLarge) {
			t.Fatalf("readLimited error = %v, want errFileTooLarge", err)
		}
	})
	t.Run("read error", func(t *testing.T) {
		if _, err := readLimited(errReader{}, 4); err == nil || errors.Is(err, errFileTooLarge) {
			t.Fatalf("readLimited error = %v, want the read error", err)
		}
	})
}

func TestCaptureIDFromPath(t *testing.T) {
	for _, test := range []struct {
		id     string
		wantOK bool
	}{
		{"cap-abc_1", true},
		{"", false},
		{"..", false},
		{"a.b", false},
		{strings.Repeat("a", 65), false},
	} {
		t.Run(test.id, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/captures/x/status", nil)
			r.SetPathValue("id", test.id)
			rr := httptest.NewRecorder()
			id, ok := captureIDFromPath(rr, r)
			if ok != test.wantOK {
				t.Fatalf("ok = %t, want %t", ok, test.wantOK)
			}
			if ok && (id != test.id || rr.Code != http.StatusOK) {
				t.Fatalf("id = %q code = %d, want %q and no response written", id, rr.Code, test.id)
			}
			if !ok && (id != "" || rr.Code != http.StatusBadRequest) {
				t.Fatalf("id = %q code = %d, want empty id and 400", id, rr.Code)
			}
		})
	}
}

func TestOrPassthrough(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })

	rr := httptest.NewRecorder()
	orPassthrough(nil)(inner).ServeHTTP(rr, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if rr.Code != http.StatusTeapot {
		t.Fatalf("nil middleware: code = %d, want the inner handler's %d", rr.Code, http.StatusTeapot)
	}

	deny := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	}
	rr = httptest.NewRecorder()
	orPassthrough(deny)(inner).ServeHTTP(rr, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("given middleware: code = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestBindIdentityFromHeaders(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/captures/cap-1/file", nil)
	r.Header.Set(headerServerUID, "server-uid")
	r.Header.Set(headerCaptureUID, "capture-uid")
	bindIdentityFromHeaders(r)
	if got := r.PathValue("serverUID"); got != "server-uid" {
		t.Errorf("serverUID path value = %q, want %q", got, "server-uid")
	}
	if got := r.PathValue("captureUID"); got != "capture-uid" {
		t.Errorf("captureUID path value = %q, want %q", got, "capture-uid")
	}
}

func TestHasControlIdentity(t *testing.T) {
	for _, header := range []string{headerServerUID, headerCaptureUID} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.Header.Set(header, "")
		if !hasControlIdentity(r) {
			t.Errorf("hasControlIdentity with only %s (empty) = false, want true", header)
		}
	}
	if hasControlIdentity(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)) {
		t.Error("hasControlIdentity without headers = true, want false")
	}
}

func TestWaitForCaptureExitReturnsOnceDone(t *testing.T) {
	state := &captureState{id: "cap-1", done: make(chan struct{})}
	close(state.done)
	start := time.Now()
	waitForCaptureExit(state, "unused")
	if elapsed := time.Since(start); elapsed >= stopDrainTimeout {
		t.Fatalf("waitForCaptureExit took %s for a finished goroutine", elapsed)
	}
}
