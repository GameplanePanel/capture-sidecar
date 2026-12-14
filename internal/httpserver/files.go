package httpserver

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// captureFilePath returns the on-disk path for a capture's PCAPNG file.
//
// Every caller of this method has already rejected id with validCaptureID
// (letters, digits, '_', '-' only - no '.', so no ".." segment is even
// expressible), so the join below cannot escape captureDataDir today. It is
// still defensively re-verified here, mirroring the containment check in
// agent/internal/files: filepath.Join + Clean the candidate path, then
// require it to fall strictly under captureDataDir (or equal it) by prefix
// comparison on the *cleaned* forms, so that check can never be fooled by a
// literal ".." that made it past validCaptureID some other way (e.g. a
// future caller that forgets to validate). captureDataDir itself is cleaned
// once in NewServer, so both sides of the comparison are in the same form.
func (s *Server) captureFilePath(id string) string {
	candidate := filepath.Clean(filepath.Join(s.captureDataDir, fmt.Sprintf("capture-%s.pcapng", id)))
	if candidate != s.captureDataDir && !strings.HasPrefix(candidate, s.captureDataDir+string(os.PathSeparator)) {
		// Every id reaching here was already validated by validCaptureID, so
		// this is unreachable in practice; treat it as a programmer error
		// rather than silently falling back to some other path.
		panic(fmt.Sprintf("capture id %q resolved outside capture directory", id))
	}
	return candidate
}

// HandleDownload handles GET /captures/{id}/file requests to download PCAPNG.
func (s *Server) HandleDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validCaptureID(id) {
		http.Error(w, "capture id required", http.StatusBadRequest)
		return
	}
	// A caller that sends identity headers gets the same identity check as the
	// bound route. This mirrors HandleDelete.
	if hasControlIdentity(r) {
		r.SetPathValue("serverUID", r.Header.Get("X-Gameplane-Server-UID"))
		r.SetPathValue("captureUID", r.Header.Get("X-Gameplane-Capture-UID"))
		s.HandleBoundDownload(w, r)
		return
	}

	s.mu.Lock()
	running := s.captureBusyLocked(id)
	s.mu.Unlock()

	if running {
		http.Error(w, "capture is still running", http.StatusConflict)
		return
	}

	filePath := s.captureFilePath(id)
	file, err := os.Open(filepath.Clean(filePath))
	if err != nil {
		// 410 is reserved for a capture this sidecar knows about whose file is
		// genuinely gone (retention deleted it). Any other open failure -
		// EACCES, EIO, EINVAL - is a real server-side fault and must not be
		// dressed up as "deleted", which sends an operator down the wrong
		// diagnostic path.
		if os.IsNotExist(err) {
			if s.lookup(id) != nil {
				http.Error(w, "capture file has been deleted", http.StatusGone)
				return
			}
			http.Error(w, fmt.Sprintf("capture '%s' not found", id), http.StatusNotFound)
			return
		}
		slog.Error("failed to open capture file", "id", id, "err", err)
		http.Error(w, fmt.Sprintf("failed to open capture file: %v", err), http.StatusInternalServerError)
		return
	}
	defer func() { _ = file.Close() }()

	stat, err := file.Stat()
	if err != nil {
		http.Error(w, "failed to read capture file", http.StatusInternalServerError)
		return
	}

	servePCAP(w, r, id, stat.ModTime(), file)
}

// servePCAP sends a finished capture file as a download named
// capture-<id>.pcapng.
func servePCAP(w http.ResponseWriter, r *http.Request, id string, modTime time.Time, file io.ReadSeeker) {
	name := fmt.Sprintf("capture-%s.pcapng", id)
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))

	// ServeContent streams the file without buffering (a capture can be
	// multi-GiB), sets Content-Length and Accept-Ranges, and - unlike a bare
	// io.Copy - actually honours a Range header with 206/416 instead of
	// silently resending from byte 0 and corrupting a resumed download.
	http.ServeContent(w, r, name, modTime, file)
}

// HandleDelete handles DELETE /captures/{id} requests to delete a capture file.
func (s *Server) HandleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validCaptureID(id) {
		http.Error(w, "capture id required", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if hasControlIdentity(r) {
		r.SetPathValue("serverUID", r.Header.Get("X-Gameplane-Server-UID"))
		r.SetPathValue("captureUID", r.Header.Get("X-Gameplane-Capture-UID"))
		if !s.matchCaptureIdentity(r) {
			http.NotFound(w, r)
			return
		}
	}
	running := s.captureBusyLocked(id)

	if running {
		http.Error(w, "capture is still running", http.StatusConflict)
		return
	}

	filePath := s.captureFilePath(id)
	err := os.Remove(filepath.Clean(filePath))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("failed to delete capture file", "id", id, "err", err)
		http.Error(w, fmt.Sprintf("failed to delete capture file: %v", err), http.StatusInternalServerError)
		return
	}

	slog.Info("capture file deleted", "id", id)
	if err := os.Remove(s.captureIdentityPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("failed to delete capture identity", "id", id, "err", err)
		http.Error(w, "failed to delete capture identity", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
