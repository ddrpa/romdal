package northbound

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"romdal/control/internal/auth"
	"romdal/control/internal/bootstrap"
	"romdal/control/internal/scheduler"
	"romdal/control/internal/store"
	"romdal/pkg/protocol"
)

// Handler serves /api/v1/* management endpoints and /healthz.
type Handler struct {
	store         *store.Store
	scheduler     *scheduler.Scheduler
	adminAPIKey   string
	bootstrapOpts bootstrap.Options
}

// NewHandler creates a northbound HTTP handler.
func NewHandler(st *store.Store, sched *scheduler.Scheduler, adminAPIKey string) *Handler {
	return &Handler{
		store:       st,
		scheduler:   sched,
		adminAPIKey: adminAPIKey,
	}
}

// SetBootstrapOptions configures global bootstrap options (public URL, allowed_signers, CA PEM).
func (h *Handler) SetBootstrapOptions(opts bootstrap.Options) *Handler {
	opts.PublicURL = strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/")
	h.bootstrapOpts = opts
	return h
}

// RegisterRoutes mounts /healthz and authenticated /api/v1/* endpoints.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("POST /api/v1/bootstrap-tokens", h.handleCreateBootstrapToken)
	apiMux.HandleFunc("GET /api/v1/nodes", h.handleListNodes)
	apiMux.HandleFunc("GET /api/v1/nodes/{node_id}", h.handleGetNode)
	apiMux.HandleFunc("POST /api/v1/nodes/{node_id}/reenroll-tokens", h.handleCreateReenrollToken)
	apiMux.HandleFunc("POST /api/v1/nodes/{node_id}/revoke", h.handleRevokeNode)
	apiMux.HandleFunc("POST /api/v1/nodes/{node_id}/mode", h.handleNodeMode)
	apiMux.HandleFunc("POST /api/v1/tasks", h.handleSubmitTask)
	apiMux.HandleFunc("GET /api/v1/tasks/{task_id}", h.handleGetTask)
	apiMux.HandleFunc("POST /api/v1/tasks/{task_id}/cancel", h.handleCancelTask)
	apiMux.HandleFunc("GET /api/v1/task-chains/{chain_id}", h.handleGetTaskChain)
	apiMux.HandleFunc("POST /api/v1/releases", h.handleCreateRelease)

	mux.Handle("/api/v1/", auth.AdminMiddleware(h.adminAPIKey, apiMux))
}

func (h *Handler) handleCreateBootstrapToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TTLSeconds int                      `json:"ttl_seconds"`
		Tags       map[string]string        `json:"tags"`
		Config     protocol.BootstrapConfig `json:"config"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := bootstrap.ValidateInstallConfig(req.Config); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	baseURL := bootstrap.ResolveBaseURL(h.bootstrapOpts.PublicURL, r)
	if err := bootstrap.ValidateControlURLForDebug(baseURL, req.Config.DebugMode); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(h.bootstrapOpts.AllowedSigners) == "" {
		writeError(w, http.StatusServiceUnavailable, "control plane allowed_signers is not configured")
		return
	}
	if req.Config.ReleaseVersion != "" {
		if _, err := h.store.GetRelease(r.Context(), req.Config.ReleaseVersion); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "release_version not found: "+req.Config.ReleaseVersion)
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	ttl := 15 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	tok, exp, err := h.store.CreateBootstrapTokenWithSpec(r.Context(), store.CreateBootstrapTokenInput{
		Action: protocol.BootstrapActionInstall,
		Tags:   req.Tags,
		Config: req.Config,
		TTL:    ttl,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	scriptURL := h.buildScriptURL(r, "/bootstrap/v1/install.sh", tok)
	writeJSON(w, http.StatusCreated, map[string]any{
		"bootstrap_token": tok,
		"action":          protocol.BootstrapActionInstall,
		"expires_at":      exp,
		"script_url":      scriptURL,
		"command":         `curl -fsSL "` + scriptURL + `" | sudo bash`,
	})
}

func (h *Handler) handleListNodes(w http.ResponseWriter, r *http.Request) {
	rawDomain := strings.TrimSpace(r.URL.Query().Get("domain"))
	var normDomain string
	if rawDomain != "" {
		var err error
		normDomain, err = protocol.ValidateDomain(rawDomain)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid domain query parameter: "+err.Error())
			return
		}
	}
	rawAction := strings.TrimSpace(r.URL.Query().Get("action"))
	if rawAction != "" {
		if err := protocol.ValidateActionName(rawAction); err != nil {
			writeError(w, http.StatusBadRequest, "invalid action query parameter: "+err.Error())
			return
		}
	}

	nodes, err := h.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if normDomain != "" || rawAction != "" {
		filtered := make([]store.NodeRecord, 0)
		for _, n := range nodes {
			if n.Status != protocol.NodeStatusActive {
				continue
			}
			if normDomain != "" {
				if !protocol.HasActionPrefix(n.Capabilities.EnabledActions, "cert.") {
					continue
				}
				if matched, _ := protocol.MatchDomainInList(normDomain, n.Capabilities.Resources["cert"]); matched == "" {
					continue
				}
			}
			if rawAction != "" && !protocol.IsSysAction(rawAction) {
				if !protocol.HasAction(n.Capabilities.EnabledActions, rawAction) {
					continue
				}
			}
			filtered = append(filtered, n)
		}
		nodes = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (h *Handler) handleGetNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("node_id")
	n, err := h.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (h *Handler) handleCreateReenrollToken(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("node_id")
	var req struct {
		TTLSeconds     int                      `json:"ttl_seconds"`
		RevokeExisting *bool                    `json:"revoke_existing"`
		Tags           map[string]string        `json:"tags"`
		Config         protocol.BootstrapConfig `json:"config"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := bootstrap.ValidateConfig(req.Config); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	baseURL := bootstrap.ResolveBaseURL(h.bootstrapOpts.PublicURL, r)
	if req.Config.DebugMode != nil {
		if err := bootstrap.ValidateControlURLForDebug(baseURL, req.Config.DebugMode); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	revokeExisting := true
	if req.RevokeExisting != nil {
		revokeExisting = *req.RevokeExisting
	}
	ttl := 15 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	tok, exp, err := h.store.CreateBootstrapTokenWithSpec(r.Context(), store.CreateBootstrapTokenInput{
		Action:         protocol.BootstrapActionReenroll,
		TargetNodeID:   nodeID,
		Tags:           req.Tags,
		Config:         req.Config,
		TTL:            ttl,
		RevokeExisting: revokeExisting,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	scriptURL := h.buildScriptURL(r, "/bootstrap/v1/reenroll.sh", tok)
	writeJSON(w, http.StatusCreated, map[string]any{
		"node_id":         nodeID,
		"bootstrap_token": tok,
		"action":          protocol.BootstrapActionReenroll,
		"expires_at":      exp,
		"script_url":      scriptURL,
		"command":         `curl -fsSL "` + scriptURL + `" | sudo bash`,
	})
}

func (h *Handler) handleRevokeNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("node_id")
	var req struct {
		Mode       string `json:"mode"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	action := protocol.BootstrapActionRevoke
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "", "revoke":
		action = protocol.BootstrapActionRevoke
	case "uninstall":
		action = protocol.BootstrapActionUninstall
	default:
		writeError(w, http.StatusBadRequest, "invalid mode: must be 'revoke' or 'uninstall'")
		return
	}
	ttl := 15 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	tok, exp, err := h.store.RevokeNodeWithToken(r.Context(), nodeID, action, ttl)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	scriptURL := h.buildScriptURL(r, "/bootstrap/v1/revoke.sh", tok)
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":         nodeID,
		"status":          protocol.NodeStatusRevoked,
		"mode":            action,
		"bootstrap_token": tok,
		"expires_at":      exp,
		"script_url":      scriptURL,
		"command":         `curl -fsSL "` + scriptURL + `" | sudo bash`,
	})
}

func (h *Handler) handleNodeMode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("node_id")
	var req struct {
		Mode protocol.NodeMode `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	task, err := h.scheduler.QueueModeChange(r.Context(), nodeID, req.Mode)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, store.ErrNodeRevoked) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"task": task})
}

func (h *Handler) handleSubmitTask(w http.ResponseWriter, r *http.Request) {
	var req scheduler.SubmitTaskRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	res, err := h.scheduler.SubmitTaskGraph(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, store.ErrNotFound):
			status = http.StatusNotFound
		case errors.Is(err, store.ErrNodeRevoked):
			status = http.StatusConflict
		case errors.Is(err, scheduler.ErrCapabilityDenied):
			status = http.StatusUnprocessableEntity
		}
		writeError(w, status, err.Error())
		return
	}
	resp := map[string]any{"task": res.Task}
	if res.ChainID != "" {
		resp["chain_id"] = res.ChainID
		resp["tasks"] = res.Tasks
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) handleGetTaskChain(w http.ResponseWriter, r *http.Request) {
	chainID := r.PathValue("chain_id")
	tasks, err := h.store.ListChainTasks(r.Context(), chainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "task chain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"chain_id": chainID,
		"tasks":    tasks,
	})
}

func (h *Handler) handleGetTask(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("task_id")
	task, err := h.store.GetTask(r.Context(), taskID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (h *Handler) handleCancelTask(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("task_id")
	if err := h.store.CancelTask(r.Context(), taskID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "task already in terminal state")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID, "status": protocol.TaskStatusCancelled})
}

func (h *Handler) handleCreateRelease(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version      string          `json:"version"`
		BundleURL    string          `json:"bundle_url"`
		BundlePath   string          `json:"bundle_path"`
		BundleSHA256 string          `json:"bundle_sha256"`
		ManifestJSON json.RawMessage `json:"manifest_json"`
		SignaturePEM string          `json:"signature_pem"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Version == "" || req.BundleSHA256 == "" || len(req.ManifestJSON) == 0 || req.SignaturePEM == "" {
		writeError(w, http.StatusBadRequest, "version, bundle_sha256, manifest_json, and signature_pem are required")
		return
	}
	if err := h.store.UpsertRelease(r.Context(), store.ReleaseRecord{
		Version:      req.Version,
		BundleURL:    req.BundleURL,
		BundlePath:   req.BundlePath,
		BundleSHA256: req.BundleSHA256,
		ManifestJSON: req.ManifestJSON,
		SignaturePEM: req.SignaturePEM,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"version": req.Version, "ok": true})
}

func (h *Handler) buildScriptURL(r *http.Request, path, tok string) string {
	base := bootstrap.ResolveBaseURL(h.bootstrapOpts.PublicURL, r)
	return base + path + "?token=" + url.QueryEscape(tok)
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
