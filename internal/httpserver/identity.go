package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// captureUIDPattern bounds a Kubernetes UID (GameServer or NetworkCapture)
// before it is compared with, or written into, a capture's identity file.
var captureUIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)

var errCaptureIdentityBudget = errors.New("capture identity retention budget reached")

// Headers that bind a legacy stop, status, download or delete request on
// /captures/{id} to one GameServer and one NetworkCapture, the same pair the
// /v1/targets routes carry in their path. A start carries the pair in its
// JSON body instead.
const (
	headerServerUID  = "X-Gameplane-Server-UID"
	headerCaptureUID = "X-Gameplane-Capture-UID"
)

const (
	// maxIdentityFileBytes bounds how much of an identity file is read. The
	// file holds two UIDs as JSON, so anything larger is not ours.
	maxIdentityFileBytes = 1024

	// tombstoneMaxAge is how long a file-less identity (a tombstone left by
	// HandleBoundDelete) is kept: seven days, the CRD's maximum retention.
	tombstoneMaxAge = 7 * 24 * time.Hour

	// maxIdentityFiles caps the identity files kept on the capture volume, so
	// a long-lived pod cannot exhaust its inodes with tiny metadata files.
	maxIdentityFiles = 4096
)

// Every file on the capture volume is named capture-<id><suffix>.
const (
	captureFilePrefix  = "capture-"
	pcapFileSuffix     = ".pcapng"
	identityFileSuffix = ".identity.json"
	resultFileSuffix   = ".result.json"
)

// captureFileName is the basename of a capture's PCAPNG file. It is also the
// file name a download is offered under.
func captureFileName(id string) string { return captureFilePrefix + id + pcapFileSuffix }

// identityFileName is the basename of a capture's identity file: the
// GameServer and NetworkCapture UIDs the capture was started for.
func identityFileName(id string) string { return captureFilePrefix + id + identityFileSuffix }

// resultFileName is the basename of a node worker's result file, written
// once the worker has closed its PCAPNG (see nodecapture.Result).
func resultFileName(id string) string { return captureFilePrefix + id + resultFileSuffix }

var errFileTooLarge = errors.New("file exceeds its size limit")

// readLimited reads all of r, failing when it holds more than limit bytes.
// It reads one byte past the limit to tell "exactly limit" from "larger".
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if int64(len(raw)) > limit {
		return nil, errFileTooLarge
	}
	return raw, nil
}

// captureIdentity is the JSON body of a capture's identity file.
type captureIdentity struct {
	ServerUID  string `json:"serverUID"`
	CaptureUID string `json:"captureUID"`
}

func (s *Server) captureIdentityPath(id string) string {
	return filepath.Join(s.captureDataDir, identityFileName(id))
}

func (s *Server) validStartIdentity(req startRequest) bool {
	if req.ServerUID == "" && req.CaptureUID == "" {
		return true // Legacy local clients cannot use the bound file routes.
	}
	return captureUIDPattern.MatchString(req.ServerUID) && captureUIDPattern.MatchString(req.CaptureUID) && req.ServerUID == s.serverUID
}

// prepareCaptureBinding runs under s.mu before opening the writer. Linking a
// fully written temporary file publishes the identity atomically without ever
// replacing another capture's binding. A retained bound name cannot be reused,
// even by a legacy start, because the writer would truncate its PCAP.
func (s *Server) prepareCaptureBinding(id string, req startRequest) (bool, error) {
	if err := s.pruneCaptureTombstones(); err != nil {
		return false, err
	}
	path := s.captureIdentityPath(id)
	if _, err := os.Lstat(path); err == nil {
		return false, fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if req.CaptureUID == "" {
		return false, nil
	}
	if _, err := os.Lstat(s.captureFilePath(id)); err == nil {
		return false, fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	raw, err := json.Marshal(captureIdentity{ServerUID: req.ServerUID, CaptureUID: req.CaptureUID})
	if err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(s.captureDataDir, ".capture-identity-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		return false, err
	}
	return true, nil
}

// openCaptureRegular anchors access to the capture directory, rejecting symlinks
// and replacement between Lstat and Open. Callers supply a validated basename.
func (s *Server) openCaptureRegular(name string) (*os.File, error) {
	if name != filepath.Base(name) {
		return nil, fs.ErrInvalid
	}
	root, err := os.OpenRoot(s.captureDataDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		_ = file.Close()
		return nil, fs.ErrInvalid
	}
	return file, nil
}

func (s *Server) validCaptureTarget(r *http.Request) bool {
	id, serverUID, captureUID := r.PathValue("id"), r.PathValue("serverUID"), r.PathValue("captureUID")
	return validCaptureID(id) && captureUIDPattern.MatchString(serverUID) && captureUIDPattern.MatchString(captureUID) && serverUID == s.serverUID && r.URL.RawQuery == "" && r.URL.RawPath == ""
}

// matchCaptureIdentity reads durable metadata, not the bounded status cache.
// Old sidecars' unbound files intentionally have no remote download path.
func (s *Server) matchCaptureIdentity(r *http.Request) bool {
	if !s.validCaptureTarget(r) {
		return false
	}
	id, serverUID, captureUID := r.PathValue("id"), r.PathValue("serverUID"), r.PathValue("captureUID")
	file, err := s.openCaptureRegular(identityFileName(id))
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	raw, err := readLimited(file, maxIdentityFileBytes)
	if err != nil {
		return false
	}
	var identity captureIdentity
	return json.Unmarshal(raw, &identity) == nil && identity.ServerUID == serverUID && identity.CaptureUID == captureUID
}

// captureDataAbsent runs under s.mu after target validation and the busy check.
// Lstat counts even dangling symlinks as present. An inaccessible directory or
// any error other than a missing entry cannot acknowledge cleanup.
func (s *Server) captureDataAbsent(id string) bool {
	root, err := os.OpenRoot(s.captureDataDir)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{identityFileName(id), captureFileName(id)} {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

// HandleBoundDownload opens the immutable pair while locked; a later deletion
// cannot switch an existing stream to a same-name replacement.
func (s *Server) HandleBoundDownload(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if !s.matchCaptureIdentity(r) {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	id := r.PathValue("id")
	if s.captureBusyLocked(id) {
		s.mu.Unlock()
		http.Error(w, "capture is still running", http.StatusConflict)
		return
	}
	file, err := s.openCaptureRegular(captureFileName(id))
	s.mu.Unlock()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, "capture file has been deleted", http.StatusGone)
		} else {
			http.Error(w, "capture file unavailable", http.StatusInternalServerError)
		}
		return
	}
	defer func() { _ = file.Close() }()
	stat, err := file.Stat()
	if err != nil {
		http.Error(w, "capture file unavailable", http.StatusInternalServerError)
		return
	}
	servePCAP(w, r, id, stat.ModTime(), file)
}

// HandleBoundDelete never removes a file whose persisted identities differ.
func (s *Server) HandleBoundDelete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validCaptureTarget(r) {
		http.NotFound(w, r)
		return
	}
	id := r.PathValue("id")
	if s.captureBusyLocked(id) {
		http.Error(w, "capture is still running", http.StatusConflict)
		return
	}
	if s.captureDataAbsent(id) {
		http.Error(w, "capture data already absent", http.StatusGone)
		return
	}
	if !s.matchCaptureIdentity(r) {
		http.NotFound(w, r)
		return
	}
	if err := os.Remove(s.captureFilePath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		http.Error(w, "capture file cleanup failed", http.StatusInternalServerError)
		return
	}
	// Keep this exact identity as a tombstone so retries after a lost response
	// or failed CR deletion still acknowledge cleanup without trusting a 404.
	now := time.Now()
	if err := os.Chtimes(s.captureIdentityPath(id), now, now); err != nil {
		http.Error(w, "capture cleanup acknowledgement unavailable", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// hasControlIdentity reports whether a legacy control request carries either
// identity header. A request that sends one must pass the identity check.
func hasControlIdentity(r *http.Request) bool {
	return len(r.Header.Values(headerServerUID)) > 0 || len(r.Header.Values(headerCaptureUID)) > 0
}

// bindIdentityFromHeaders copies a legacy request's identity headers into the
// path values the bound /v1/targets handlers read, so a legacy download or
// delete that sends them gets exactly the bound route's identity check.
func bindIdentityFromHeaders(r *http.Request) {
	r.SetPathValue("serverUID", r.Header.Get(headerServerUID))
	r.SetPathValue("captureUID", r.Header.Get(headerCaptureUID))
}

// controlIdentityMatches reports whether state is the capture a legacy
// control request names. Without identity headers any known capture matches;
// with them, both UIDs must be valid and equal the capture's own.
func (s *Server) controlIdentityMatches(r *http.Request, state *captureState) bool {
	if !hasControlIdentity(r) {
		return state != nil
	}
	serverUID, captureUID := r.Header.Get(headerServerUID), r.Header.Get(headerCaptureUID)
	return state != nil && captureUIDPattern.MatchString(serverUID) && captureUIDPattern.MatchString(captureUID) && serverUID == s.serverUID && state.serverUID == serverUID && state.captureUID == captureUID
}

// finish publishes a completed-cache entry before flushing. Its state remains
// running until Close finishes, so it must continue to block file operations.
func (s *Server) captureBusyLocked(id string) bool {
	if s.currentCapture != nil && s.currentCapture.id == id {
		return true
	}
	if s.finishingCapture != nil && s.finishingCapture.id == id {
		return true
	}
	state := s.completed[id]
	return state != nil && state.snapshot().status == statusRunning
}

// pruneCaptureTombstones reclaims file-less identity tombstones older than
// tombstoneMaxAge; live PCAP bindings remain immutable. It then refuses a new
// binding once maxIdentityFiles identity files remain.
func (s *Server) pruneCaptureTombstones() error {
	paths, err := filepath.Glob(filepath.Join(s.captureDataDir, identityFileName("*")))
	if err != nil {
		return err
	}
	remaining := 0
	for _, path := range paths {
		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), captureFilePrefix), identityFileSuffix)
		if !validCaptureID(id) {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		_, fileErr := os.Lstat(s.captureFilePath(id))
		if info.Mode().IsRegular() && time.Since(info.ModTime()) > tombstoneMaxAge && errors.Is(fileErr, fs.ErrNotExist) {
			if err := os.Remove(path); err != nil {
				return err
			}
		} else {
			remaining++
		}
	}
	if remaining >= maxIdentityFiles {
		return errCaptureIdentityBudget
	}
	return nil
}
