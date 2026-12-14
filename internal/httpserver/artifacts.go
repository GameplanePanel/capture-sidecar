package httpserver

import (
	"encoding/json"
	"net/http"

	"github.com/GameplanePanel/gameplane/capture-sidecar/internal/nodecapture"
)

// ArtifactRoutes exposes retained node-worker results without any operation
// that can open a raw socket or start privileged work. The Pod is Restricted.
func (s *Server) ArtifactRoutes(mw func(http.Handler) http.Handler) *http.ServeMux {
	mw = orPassthrough(mw)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", HandleHealthz)
	mux.Handle("GET /captures/{id}/status", mw(http.HandlerFunc(s.handleArtifactStatus)))
	mux.Handle("GET /v1/targets/{serverUID}/captures/{id}/uids/{captureUID}/file", mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result, ok := s.artifactResult(r.PathValue("id"))
		if !ok || result.Status != nodecapture.StatusCompleted {
			http.NotFound(w, r)
			return
		}
		s.HandleBoundDownload(w, r)
	})))
	mux.Handle("DELETE /v1/targets/{serverUID}/captures/{id}/uids/{captureUID}/file", mw(http.HandlerFunc(s.HandleBoundDelete)))
	return mux
}

// maxResultFileBytes bounds how much of a node worker's result file is read.
const maxResultFileBytes = 4096

// artifactResult reads and checks a node worker's result file: it must name
// this capture id and this server, and carry a valid capture UID.
func (s *Server) artifactResult(id string) (nodecapture.Result, bool) {
	var result nodecapture.Result
	if !validCaptureID(id) {
		return result, false
	}
	f, err := s.openCaptureRegular(resultFileName(id))
	if err != nil {
		return result, false
	}
	defer func() { _ = f.Close() }()
	raw, err := readLimited(f, maxResultFileBytes)
	if err != nil || json.Unmarshal(raw, &result) != nil || result.CaptureID != id || result.ServerUID != s.serverUID || !captureUIDPattern.MatchString(result.CaptureUID) {
		return result, false
	}
	return result, true
}

// handleArtifactStatus serves a node worker's result to the caller whose
// identity headers match the UIDs recorded in it; anyone else gets 404.
func (s *Server) handleArtifactStatus(w http.ResponseWriter, r *http.Request) {
	result, ok := s.artifactResult(r.PathValue("id"))
	if !ok || r.Header.Get(headerServerUID) != result.ServerUID || r.Header.Get(headerCaptureUID) != result.CaptureUID {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
