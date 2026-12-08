package protocol

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// MaxIPCRequestBytes is the maximum Stdin JSON payload accepted by romdal-helper (2MB).
const MaxIPCRequestBytes = 2 << 20

var taskIDRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

// ValidateTaskID enforces strict path-traversal protection and safe character matching for task IDs.
func ValidateTaskID(id string) error {
	if id == "" || id == "." || id == ".." {
		return fmt.Errorf("task_id must not be empty or dot segment")
	}
	if strings.ContainsRune(id, '/') || strings.ContainsRune(id, '\\') || strings.ContainsRune(id, 0) {
		return fmt.Errorf("task_id contains illegal path separator or NUL")
	}
	if filepath.Base(id) != id {
		return fmt.Errorf("task_id must be a bare identifier")
	}
	if !taskIDRegex.MatchString(id) {
		return fmt.Errorf("task_id %q does not match allowed pattern", id)
	}
	return nil
}

// Built-in IPC actions between romdal-agent and romdal-helper.
const (
	ActionCertChallengeMount   = "cert.challenge.mount"
	ActionCertDeploy           = "cert.deploy"
	ActionCertChallengeCleanup = "cert.challenge.cleanup"
	ActionSysCapabilities      = "sys.capabilities"
	ActionSysSelfUpdate        = "sys.self_update"
	ActionSysVerifyHealth      = "sys.verify_health"
)

// IPCRequest is sent from romdal-agent to romdal-helper over anonymous Stdin.
type IPCRequest struct {
	RequestID    string          `json:"request_id"`
	TaskID       string          `json:"task_id,omitempty"`
	Action       string          `json:"action"`
	RemoteParams json.RawMessage `json:"remote_params,omitempty"`
}

// IPCResponse is returned from romdal-helper to romdal-agent over Stdout.
type IPCResponse struct {
	RequestID    string          `json:"request_id"`
	OK           bool            `json:"ok"`
	ErrorCode    string          `json:"error_code,omitempty"`
	ErrorMessage string          `json:"error_message,omitempty"`
	Data         json.RawMessage `json:"data,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
}

// CapabilitiesResponse is returned by romdal-helper for sys.capabilities.
// It exposes ONLY non-sensitive logical resource keys (module -> []key, e.g. cert -> []domain).
type CapabilitiesResponse struct {
	Resources map[string][]string `json:"resources"`
}

// SelfUpdateIPCParams is passed to romdal-helper for sys.self_update.
// Filenames are bare names resolved strictly inside romdal-helper's configured staging directory.
type SelfUpdateIPCParams struct {
	BundleFile   string `json:"bundle_file"`
	ManifestFile string `json:"manifest_file"`
	SigFile      string `json:"sig_file"`
}

// VerifyHealthResponse is returned by romdal-helper for sys.verify_health.
type VerifyHealthResponse struct {
	Healthy   bool   `json:"healthy"`
	Committed bool   `json:"committed"`
	Version   string `json:"version"`
}
