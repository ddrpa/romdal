package protocol

// BootstrapAction defines the lifecycle operation bound to a one-time bootstrap token.
type BootstrapAction string

const (
	BootstrapActionInstall   BootstrapAction = "install"
	BootstrapActionReenroll  BootstrapAction = "reenroll"
	BootstrapActionRevoke    BootstrapAction = "revoke"
	BootstrapActionUninstall BootstrapAction = "uninstall"
)

// BootstrapConfig holds operator-supplied per-node initialization and policy configuration
// delivered to romdal-control and persisted in nodes.config_json.
type BootstrapConfig struct {
	DebugMode          *bool          `json:"debug_mode,omitempty"`
	EnabledActions     []string       `json:"enabled_actions,omitempty"`
	CruiseInterval     string         `json:"cruise_interval,omitempty"`
	CruiseJitter       string         `json:"cruise_jitter,omitempty"`
	BurstTTL           string         `json:"burst_ttl,omitempty"`
	MaxTaskRetries int            `json:"max_task_retries,omitempty"`
	TaskTimeout    string         `json:"task_timeout,omitempty"`
	HTTPTimeout    string         `json:"http_timeout,omitempty"`
	ReleaseVersion     string         `json:"release_version,omitempty"`
	Policies           map[string]any `json:"policies,omitempty"`
}

// MergeBootstrapConfig merges override onto base, preserving base fields not specified in override.
// When override.Policies is non-empty, it replaces base.Policies as a whole (full-sync semantics).
func MergeBootstrapConfig(base, override BootstrapConfig) BootstrapConfig {
	out := base
	if base.DebugMode != nil {
		v := *base.DebugMode
		out.DebugMode = &v
	}
	if len(base.EnabledActions) > 0 {
		out.EnabledActions = append([]string(nil), base.EnabledActions...)
	}
	if len(base.Policies) > 0 {
		out.Policies = make(map[string]any, len(base.Policies))
		for k, v := range base.Policies {
			out.Policies[k] = v
		}
	}

	if override.DebugMode != nil {
		v := *override.DebugMode
		out.DebugMode = &v
	}
	if len(override.EnabledActions) > 0 {
		out.EnabledActions = append([]string(nil), override.EnabledActions...)
	}
	if override.CruiseInterval != "" {
		out.CruiseInterval = override.CruiseInterval
	}
	if override.CruiseJitter != "" {
		out.CruiseJitter = override.CruiseJitter
	}
	if override.BurstTTL != "" {
		out.BurstTTL = override.BurstTTL
	}
	if override.MaxTaskRetries > 0 {
		out.MaxTaskRetries = override.MaxTaskRetries
	}
	if override.TaskTimeout != "" {
		out.TaskTimeout = override.TaskTimeout
	}
	if override.HTTPTimeout != "" {
		out.HTTPTimeout = override.HTTPTimeout
	}
	if override.ReleaseVersion != "" {
		out.ReleaseVersion = override.ReleaseVersion
	}
	if len(override.Policies) > 0 {
		out.Policies = make(map[string]any, len(override.Policies))
		for k, v := range override.Policies {
			out.Policies[k] = v
		}
	}
	return out
}

// RevokeAckRequest is sent by revoke.sh / uninstall.sh after host cleanup completes.
type RevokeAckRequest struct {
	BootstrapToken string `json:"bootstrap_token,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	Mode           string `json:"mode,omitempty"`
}
