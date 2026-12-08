package bootstrap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"romdal/control/internal/store"
	"romdal/pkg/protocol"
)

var policyNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Options configures global bootstrap settings on romdal-control:
// public URL, fallback binary artifact directory, global allowed_signers, and optional CA PEM.
type Options struct {
	PublicURL      string
	ArtifactsDir   string
	AllowedSigners string
	CACertPEM      string
}

// Handler serves /bootstrap/v1/* endpoints for curl|sudo bash install, re-enroll, and revoke.
type Handler struct {
	store *store.Store
	opts  Options
}

// NewHandler creates a bootstrap HTTP handler.
func NewHandler(st *store.Store, opts Options) *Handler {
	return &Handler{store: st, opts: opts}
}

// RegisterRoutes mounts all /bootstrap/v1/* endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /bootstrap/v1/install.sh", h.handleInstallScript)
	mux.HandleFunc("GET /bootstrap/v1/reenroll.sh", h.handleReenrollScript)
	mux.HandleFunc("GET /bootstrap/v1/revoke.sh", h.handleRevokeScript)
	mux.HandleFunc("GET /bootstrap/v1/bundle", h.handleBundle)
	mux.HandleFunc("POST /bootstrap/v1/revoke-ack", h.handleRevokeAck)
}

// ValidateOptions validates control-plane global bootstrap options at startup.
func ValidateOptions(opts Options) error {
	if s := strings.TrimSpace(opts.PublicURL); s != "" {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid public_url %q", opts.PublicURL)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "http" {
			return fmt.Errorf("public_url %q must use https:// or http://", opts.PublicURL)
		}
	}
	if strings.TrimSpace(opts.CACertPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(opts.CACertPEM)) {
			return fmt.Errorf("ca_cert_pem does not contain a valid PEM certificate")
		}
	}
	return nil
}

type bootstrapPolicyDoc struct {
	Cert []map[string]any `yaml:"cert"`
}

// ValidateConfig checks per-node BootstrapConfig fields (used for re-enroll optional overrides).
func ValidateConfig(cfg protocol.BootstrapConfig) error {
	if _, err := protocol.NormalizeEnabledActions(cfg.EnabledActions); err != nil {
		return fmt.Errorf("invalid enabled_actions: %w", err)
	}
	for _, d := range []struct {
		name string
		val  string
	}{
		{"cruise_interval", cfg.CruiseInterval},
		{"cruise_jitter", cfg.CruiseJitter},
		{"burst_ttl", cfg.BurstTTL},
		{"task_timeout", cfg.TaskTimeout},
		{"http_timeout", cfg.HTTPTimeout},
	} {
		if d.val == "" {
			continue
		}
		parsed, err := time.ParseDuration(d.val)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("invalid %s duration %q", d.name, d.val)
		}
	}

	policyNames := make([]string, 0, len(cfg.Policies))
	for name := range cfg.Policies {
		policyNames = append(policyNames, name)
	}
	sort.Strings(policyNames)

	seenCertDomains := make(map[string]string)
	for _, name := range policyNames {
		val := cfg.Policies[name]
		if !policyNamePattern.MatchString(name) {
			return fmt.Errorf("invalid policy name %q", name)
		}
		rendered, err := renderPolicyYAML(val)
		if err != nil {
			return fmt.Errorf("invalid policy %q: %w", name, err)
		}
		if strings.TrimSpace(rendered) == "" {
			return fmt.Errorf("policy %q must not be empty", name)
		}
		var doc bootstrapPolicyDoc
		if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil {
			return fmt.Errorf("invalid policy %q cert schema (cert must be a list of domain policies): %w", name, err)
		}
		for idx, entry := range doc.Cert {
			if entry == nil {
				return fmt.Errorf("policy %q cert[%d] must not be null", name, idx)
			}
			domains, err := extractPolicyDomains(entry["domains"])
			if err != nil {
				return fmt.Errorf("policy %q cert[%d]: %w", name, idx, err)
			}
			for _, d := range domains {
				if prevPolicy, exists := seenCertDomains[d]; exists {
					return fmt.Errorf("duplicate cert domain %q in policy %q (already defined in %q)", d, name, prevPolicy)
				}
				seenCertDomains[d] = name
			}
		}
	}
	return nil
}

func extractPolicyDomains(raw any) ([]string, error) {
	if raw == nil {
		return nil, fmt.Errorf("missing required domains list")
	}
	var items []string
	switch v := raw.(type) {
	case []string:
		items = v
	case []any:
		items = make([]string, len(v))
		for i, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, fmt.Errorf("domains[%d] must be a string, got %T", i, elem)
			}
			items[i] = s
		}
	default:
		return nil, fmt.Errorf("domains must be a list of strings, got %T", raw)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("domains list must not be empty")
	}
	seen := make(map[string]struct{}, len(items))
	norm := make([]string, 0, len(items))
	for i, item := range items {
		d, err := protocol.ValidateDomain(item)
		if err != nil {
			return nil, fmt.Errorf("domains[%d]: %w", i, err)
		}
		if _, dup := seen[d]; dup {
			return nil, fmt.Errorf("duplicate domain %q in domains list", d)
		}
		seen[d] = struct{}{}
		norm = append(norm, d)
	}
	return norm, nil
}

// ValidateInstallConfig enforces required per-node fields for initial install bootstrap tokens.
func ValidateInstallConfig(cfg protocol.BootstrapConfig) error {
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	if protocol.HasActionPrefix(cfg.EnabledActions, "cert.") && len(cfg.Policies) == 0 {
		return fmt.Errorf("config.policies must contain at least one site policy when cert actions are enabled")
	}
	return nil
}

// ValidateControlURLForDebug ensures plaintext http:// control plane URLs require config.debug_mode: true.
func ValidateControlURLForDebug(baseURL string, debugMode *bool) error {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid control plane URL %q", baseURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if debugMode == nil || !*debugMode {
			return fmt.Errorf("control plane URL %q uses http:// which requires config.debug_mode: true", baseURL)
		}
		return nil
	default:
		return fmt.Errorf("control plane URL %q must use https:// or http://", baseURL)
	}
}

// ResolveBaseURL determines the externally reachable base URL for romdal-control.
func ResolveBaseURL(publicURL string, r *http.Request) string {
	if s := strings.TrimRight(strings.TrimSpace(publicURL), "/"); s != "" {
		return s
	}
	if r == nil {
		return ""
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

type resolvedBundle struct {
	bundleURL    string
	bundlePath   string
	bundleBytes  []byte
	bundleSHA256 string
}

func (h *Handler) resolveBundle(ctx context.Context, baseURL, releaseVersion string) (*resolvedBundle, error) {
	var (
		rel *store.ReleaseRecord
		err error
	)
	if releaseVersion != "" {
		rel, err = h.store.GetRelease(ctx, releaseVersion)
		if err != nil {
			return nil, fmt.Errorf("release %q not found: %w", releaseVersion, err)
		}
	} else {
		rel, err = h.store.GetLatestRelease(ctx)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}

	if rel != nil {
		if rel.BundlePath != "" {
			if _, statErr := os.Stat(rel.BundlePath); statErr != nil {
				return nil, fmt.Errorf("release bundle file missing: %w", statErr)
			}
			return &resolvedBundle{
				bundleURL:    baseURL + "/bootstrap/v1/bundle",
				bundlePath:   rel.BundlePath,
				bundleSHA256: rel.BundleSHA256,
			}, nil
		}
		if rel.BundleURL != "" {
			target := rel.BundleURL
			if strings.HasPrefix(target, "/") {
				target = baseURL + target
			}
			return &resolvedBundle{
				bundleURL:    target,
				bundleSHA256: rel.BundleSHA256,
			}, nil
		}
	}

	if h.opts.ArtifactsDir != "" {
		b, sum, err := packArtifactsDir(h.opts.ArtifactsDir)
		if err != nil {
			return nil, err
		}
		return &resolvedBundle{
			bundleURL:    baseURL + "/bootstrap/v1/bundle",
			bundleBytes:  b,
			bundleSHA256: sum,
		}, nil
	}

	return nil, fmt.Errorf("no release bundle or install_artifacts_dir configured")
}

func packArtifactsDir(dir string) ([]byte, string, error) {
	agentPath := filepath.Join(dir, "romdal-agent")
	helperPath := filepath.Join(dir, "romdal-helper")
	if _, err := os.Stat(agentPath); err != nil {
		return nil, "", fmt.Errorf("missing romdal-agent in install_artifacts_dir %q: %w", dir, err)
	}
	if _, err := os.Stat(helperPath); err != nil {
		return nil, "", fmt.Errorf("missing romdal-helper in install_artifacts_dir %q: %w", dir, err)
	}

	files := map[string]string{
		"romdal-agent":  agentPath,
		"romdal-helper": helperPath,
	}

	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range names {
		data, err := os.ReadFile(files[name])
		if err != nil {
			return nil, "", err
		}
		mode := int64(0644)
		if name == "romdal-agent" || name == "romdal-helper" {
			mode = 0755
		}
		hdr := &tar.Header{
			Name: name,
			Mode: mode,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, "", err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	if err := gw.Close(); err != nil {
		return nil, "", err
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

func (h *Handler) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	tok := extractToken(r)
	rec, err := h.store.InspectBootstrapToken(r.Context(), tok, protocol.BootstrapActionInstall)
	if err != nil {
		writeBootstrapError(w, err)
		return
	}
	baseURL := ResolveBaseURL(h.opts.PublicURL, r)
	bundle, err := h.resolveBundle(r.Context(), baseURL, rec.Config.ReleaseVersion)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	script, err := renderInstallScript(tok, baseURL, h.opts, rec.Config, bundle)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, script)
}

func (h *Handler) handleReenrollScript(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	tok := extractToken(r)
	rec, err := h.store.InspectBootstrapToken(r.Context(), tok, protocol.BootstrapActionReenroll)
	if err != nil {
		writeBootstrapError(w, err)
		return
	}
	node, err := h.store.GetNode(r.Context(), rec.TargetNodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "target node not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	baseURL := ResolveBaseURL(h.opts.PublicURL, r)
	effectiveCfg := protocol.MergeBootstrapConfig(node.Config, rec.Config)
	script, err := renderReenrollScript(tok, rec.TargetNodeID, baseURL, h.opts, effectiveCfg, rec.Config)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, script)
}

func (h *Handler) handleRevokeScript(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	tok := extractToken(r)
	rec, err := h.store.InspectBootstrapToken(r.Context(), tok, protocol.BootstrapActionRevoke, protocol.BootstrapActionUninstall)
	if err != nil {
		writeBootstrapError(w, err)
		return
	}
	baseURL := ResolveBaseURL(h.opts.PublicURL, r)
	script := renderRevokeScript(tok, rec.TargetNodeID, baseURL, rec.Action)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, script)
}

func (h *Handler) handleBundle(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	tok := extractToken(r)
	rec, err := h.store.InspectBootstrapToken(r.Context(), tok, protocol.BootstrapActionInstall, protocol.BootstrapActionReenroll)
	if err != nil {
		writeBootstrapError(w, err)
		return
	}
	baseURL := ResolveBaseURL(h.opts.PublicURL, r)
	bundle, err := h.resolveBundle(r.Context(), baseURL, rec.Config.ReleaseVersion)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	if bundle.bundlePath != "" {
		http.ServeFile(w, r, bundle.bundlePath)
		return
	}
	if len(bundle.bundleBytes) > 0 {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bundle.bundleBytes)
		return
	}
	http.Error(w, "bundle hosted externally", http.StatusNotFound)
}

func (h *Handler) handleRevokeAck(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	var req protocol.RevokeAckRequest
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	}
	tok := extractToken(r)
	if tok == "" {
		tok = strings.TrimSpace(req.BootstrapToken)
	}
	nodeID, action, err := h.store.ConfirmHostRevoke(r.Context(), tok, strings.TrimSpace(req.Hostname))
	if err != nil {
		writeBootstrapError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      true,
		"node_id": nodeID,
		"mode":    action,
	})
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func extractToken(r *http.Request) string {
	if hdr := strings.TrimSpace(r.Header.Get("Authorization")); hdr != "" {
		parts := strings.SplitN(hdr, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return strings.TrimSpace(parts[1])
		}
	}
	return strings.TrimSpace(r.URL.Query().Get("token"))
}

func writeBootstrapError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, store.ErrInvalidBootstrapTok) {
		status = http.StatusUnauthorized
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func renderPolicyYAML(val any) (string, error) {
	if s, ok := val.(string); ok {
		var parsed any
		if err := yaml.Unmarshal([]byte(s), &parsed); err != nil {
			return "", err
		}
		if !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		return s, nil
	}
	b, err := yaml.Marshal(val)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
