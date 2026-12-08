package protocol

import (
	"encoding/json"
	"time"
)

// NodeMode represents the agent polling cadence mode.
type NodeMode string

const (
	ModeCruise NodeMode = "cruise"
	ModeBurst  NodeMode = "burst"
)

// NodeStatus represents the lifecycle status of a node in romdal-control.
type NodeStatus string

const (
	NodeStatusActive  NodeStatus = "ACTIVE"
	NodeStatusRevoked NodeStatus = "REVOKED"
)

// TaskStatus represents the state machine status of a task in romdal-control.
type TaskStatus string

const (
	TaskStatusWaiting    TaskStatus = "WAITING"
	TaskStatusPending    TaskStatus = "PENDING"
	TaskStatusDispatched TaskStatus = "DISPATCHED"
	TaskStatusAcked      TaskStatus = "ACKED"
	TaskStatusDeadLetter TaskStatus = "DEAD_LETTER"
	TaskStatusCancelled  TaskStatus = "CANCELLED"
)

// TaskTrigger defines the parent terminal outcome that activates a chained task.
type TaskTrigger string

const (
	TriggerOnSuccess TaskTrigger = "on_success"
	TriggerOnFailure TaskTrigger = "on_failure"
)

// AckStatus represents the agent execution outcome reported back to romdal-control.
type AckStatus string

const (
	AckSucceeded      AckStatus = "SUCCEEDED"
	AckRetrying       AckStatus = "RETRYING"
	AckTerminalFailed AckStatus = "TERMINAL_FAILED"
)

// Standard error codes shared across control, agent, and helper.
const (
	ErrIllegalRemoteParam = "ERR_ILLEGAL_REMOTE_PARAM"
	ErrPolicyNotFound     = "ERR_POLICY_NOT_FOUND"
	ErrInvalidFilename    = "ERR_INVALID_FILENAME"
	ErrSymlinkRejected    = "ERR_SYMLINK_REJECTED"
	ErrCertKeyMismatch     = "ERR_CERT_KEY_MISMATCH"
	ErrCertDomainMismatch  = "ERR_CERT_DOMAIN_MISMATCH"
	ErrNginxReloadFailed   = "ERR_NGINX_RELOAD_FAILED"
	ErrRollbackUnavailable = "ERR_ROLLBACK_UNAVAILABLE"
	ErrSigInvalid         = "ERR_SIG_INVALID"
	ErrDowngradeRejected  = "ERR_DOWNGRADE_REJECTED"
	ErrHashMismatch       = "ERR_HASH_MISMATCH"
	ErrPreflightFailed    = "ERR_PREFLIGHT_FAILED"
	ErrIPCFailed          = "ERR_IPC_FAILED"
	ErrInvalidRequest     = "ERR_INVALID_REQUEST"
	ErrActionDisabled     = "ERR_ACTION_DISABLED"
	ErrInternal           = "ERR_INTERNAL"
)

// NodeCapabilities describes the enabled business actions and non-sensitive local resource keys (e.g. cert domains) of a node.
type NodeCapabilities struct {
	EnabledActions []string            `json:"enabled_actions"`
	Resources      map[string][]string `json:"resources"`
	AgentVersion   string              `json:"agent_version"`
	Hostname       string              `json:"hostname"`
	CurrentMode    NodeMode            `json:"current_mode"`
}

// TaskEnvelope is the task payload dispatched from romdal-control to romdal-agent.
type TaskEnvelope struct {
	TaskID       string          `json:"task_id"`
	TaskType     string          `json:"task_type"`
	RemoteParams json.RawMessage `json:"remote_params"`
	CreatedAt    time.Time       `json:"created_at"`
}

// EnrollRequest is sent by romdal-agent to POST /agent/v1/enroll.
type EnrollRequest struct {
	BootstrapToken string           `json:"bootstrap_token"`
	Hostname       string           `json:"hostname"`
	Capabilities   NodeCapabilities `json:"capabilities"`
}

// EnrollResponse is returned by POST /agent/v1/enroll.
type EnrollResponse struct {
	NodeID    string `json:"node_id"`
	NodeToken string `json:"node_token"`
}

// PollRequest is sent by romdal-agent to POST /agent/v1/poll.
type PollRequest struct {
	Capabilities NodeCapabilities `json:"capabilities"`
}

// PollResponse is returned by POST /agent/v1/poll.
type PollResponse struct {
	Task        *TaskEnvelope `json:"task,omitempty"`
	DesiredMode NodeMode      `json:"desired_mode,omitempty"`
	ServerTime  time.Time     `json:"server_time"`
}

// AckRequest is sent by romdal-agent to POST /agent/v1/ack.
type AckRequest struct {
	TaskID       string          `json:"task_id"`
	Status       AckStatus       `json:"status"`
	Attempts     int             `json:"attempts,omitempty"`
	ErrorCode    string          `json:"error_code,omitempty"`
	ErrorMessage string          `json:"error_message,omitempty"`
	Result       json.RawMessage `json:"result,omitempty"`
	DurationMS   int64           `json:"duration_ms,omitempty"`
}

// AckResponse is returned by POST /agent/v1/ack.
type AckResponse struct {
	OK          bool     `json:"ok"`
	DesiredMode NodeMode `json:"desired_mode,omitempty"`
}

// ReleaseManifest describes a signed release bundle.
type ReleaseManifest struct {
	Version      string            `json:"version"`
	BundleSHA256 string            `json:"bundle_sha256"`
	Files        map[string]string `json:"files"`
	CreatedAt    string            `json:"created_at"`
}

// ReleaseMetadata is returned by GET /agent/v1/releases/{version}.
type ReleaseMetadata struct {
	Version      string          `json:"version"`
	BundleURL    string          `json:"bundle_url,omitempty"`
	BundleSHA256 string          `json:"bundle_sha256"`
	ManifestJSON json.RawMessage `json:"manifest_json"`
	SignaturePEM string          `json:"signature_pem"`
}

// SysModeParams is the remote parameter payload for sys.mode.
type SysModeParams struct {
	Mode NodeMode `json:"mode" source:"remote" required:"true"`
}

// SysUpgradeParams is the remote parameter payload for sys.upgrade.
type SysUpgradeParams struct {
	Version string `json:"version" source:"remote" required:"true"`
}

// ScrubSensitiveParams redacts sensitive fields (e.g. private_key_pem) from task remote_params_json
// before long-term persistence after a task reaches a terminal state.
func ScrubSensitiveParams(taskType string, raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw
	}
	changed := false
	for _, key := range []string{"private_key_pem", "node_token", "bootstrap_token"} {
		if _, ok := m[key]; ok {
			m[key] = "[REDACTED]"
			changed = true
		}
	}
	if !changed {
		return raw
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return b
}
