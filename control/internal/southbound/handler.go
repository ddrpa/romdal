package southbound

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"romdal/control/internal/auth"
	"romdal/control/internal/scheduler"
	"romdal/control/internal/store"
	"romdal/pkg/protocol"
)

// Handler serves /agent/v1/* endpoints for romdal-agent.
type Handler struct {
	store     *store.Store
	scheduler *scheduler.Scheduler
}

// NewHandler creates a southbound HTTP handler.
func NewHandler(st *store.Store, sched *scheduler.Scheduler) *Handler {
	return &Handler{store: st, scheduler: sched}
}

// RegisterRoutes mounts all southbound endpoints onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /agent/v1/enroll", h.handleEnroll)
	mux.Handle("POST /agent/v1/poll", auth.NodeMiddleware(h.store, http.HandlerFunc(h.handlePoll)))
	mux.Handle("POST /agent/v1/ack", auth.NodeMiddleware(h.store, http.HandlerFunc(h.handleAck)))
	mux.Handle("GET /agent/v1/releases/{version}", auth.NodeMiddleware(h.store, http.HandlerFunc(h.handleGetRelease)))
	mux.Handle("GET /agent/v1/releases/{version}/bundle", auth.NodeMiddleware(h.store, http.HandlerFunc(h.handleDownloadBundle)))
}

func (h *Handler) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.BootstrapToken == "" || req.Hostname == "" {
		writeError(w, http.StatusBadRequest, "bootstrap_token and hostname are required")
		return
	}
	nodeID, nodeToken, err := h.store.EnrollNode(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidBootstrapTok), errors.Is(err, store.ErrInvalidNodeCreds):
			writeError(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, store.ErrNodeRevoked), errors.Is(err, protocol.ErrPolicyConflict):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, protocol.EnrollResponse{
		NodeID:    nodeID,
		NodeToken: nodeToken,
	})
}

func (h *Handler) handlePoll(w http.ResponseWriter, r *http.Request) {
	node, ok := auth.NodeFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req protocol.PollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	task, desiredMode, err := h.scheduler.PollNextTask(r.Context(), node.NodeID, req.Capabilities)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, protocol.PollResponse{
		Task:        task,
		DesiredMode: desiredMode,
		ServerTime:  time.Now().UTC(),
	})
}

func (h *Handler) handleAck(w http.ResponseWriter, r *http.Request) {
	node, ok := auth.NodeFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req protocol.AckRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.TaskID == "" || req.Status == "" {
		writeError(w, http.StatusBadRequest, "task_id and status are required")
		return
	}
	if err := h.scheduler.AckTask(r.Context(), node.NodeID, req); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) handleGetRelease(w http.ResponseWriter, r *http.Request) {
	ver := strings.TrimSpace(r.PathValue("version"))
	rel, err := h.store.GetRelease(r.Context(), ver)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "release not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	bundleURL := rel.BundleURL
	if bundleURL == "" && rel.BundlePath != "" {
		bundleURL = "/agent/v1/releases/" + rel.Version + "/bundle"
	}
	writeJSON(w, http.StatusOK, protocol.ReleaseMetadata{
		Version:      rel.Version,
		BundleURL:    bundleURL,
		BundleSHA256: rel.BundleSHA256,
		ManifestJSON: rel.ManifestJSON,
		SignaturePEM: rel.SignaturePEM,
	})
}

func (h *Handler) handleDownloadBundle(w http.ResponseWriter, r *http.Request) {
	ver := strings.TrimSpace(r.PathValue("version"))
	rel, err := h.store.GetRelease(r.Context(), ver)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "release not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rel.BundlePath == "" {
		writeError(w, http.StatusNotFound, "no local bundle hosted for this release")
		return
	}
	if _, err := os.Stat(rel.BundlePath); err != nil {
		writeError(w, http.StatusNotFound, "bundle file missing")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	http.ServeFile(w, r, rel.BundlePath)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
