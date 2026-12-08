package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"romdal/pkg/protocol"
	"romdal/pkg/version"
)

const (
	DefaultPoliciesDir     = "/etc/romdal-helper/policies.d"
	DefaultCredentialsPath = "/var/lib/romdal/identity/credentials.json"
	DefaultHelperBinPath   = "/usr/local/libexec/romdal-helper"
)

// IncomingBootstrapPayload is written by install.sh and consumed by `romdal-agent apply-bootstrap`.
type IncomingBootstrapPayload struct {
	ControlURL string                   `json:"control_url"`
	HasCA      bool                     `json:"has_ca"`
	Config     protocol.BootstrapConfig `json:"config"`
}

// ApplyBootstrapOptions configures host-side fresh or incremental bootstrap config application.
type ApplyBootstrapOptions struct {
	IncomingPath    string
	AgentConfigPath string
	PoliciesDir     string
	CredentialsPath string
	StateDir        string
	HelperBinPath   string
	NoSudo          bool
	SkipChown       bool
}

type rawAgentYAML struct {
	ControlURL     string   `yaml:"control_url"`
	CACertPath     string   `yaml:"ca_cert_path"`
	DebugMode      bool     `yaml:"debug_mode"`
	EnabledActions []string `yaml:"enabled_actions"`
	StateDir       string   `yaml:"state_dir"`
	HelperBinPath  string   `yaml:"helper_bin_path"`
	UseSudo        *bool    `yaml:"use_sudo,omitempty"`
	CruiseInterval string   `yaml:"cruise_interval"`
	CruiseJitter   string   `yaml:"cruise_jitter"`
	BurstTTL       string   `yaml:"burst_ttl"`
	MaxTaskRetries int      `yaml:"max_task_retries"`
	TaskTimeout    string   `yaml:"task_timeout"`
	HTTPTimeout    string   `yaml:"http_timeout"`
}

// ApplyBootstrapConfig applies incoming bootstrap config onto the host:
//   - If credentials.json does not exist: fresh install (clears old policies.d, writes agent.yaml & policies).
//   - If credentials.json exists: incremental merge (verifies control_url, merges enabled_actions & policies,
//     preserves existing state_dir/helper_bin_path/use_sudo and non-overridden scalar settings).
func ApplyBootstrapConfig(opts ApplyBootstrapOptions) (bool, error) {
	if strings.TrimSpace(opts.IncomingPath) == "" {
		return false, fmt.Errorf("incoming payload path is required")
	}
	if opts.AgentConfigPath == "" {
		opts.AgentConfigPath = DefaultAgentConfigPath
	}
	if opts.PoliciesDir == "" {
		opts.PoliciesDir = DefaultPoliciesDir
	}
	if opts.CredentialsPath == "" {
		opts.CredentialsPath = DefaultCredentialsPath
	}
	if opts.StateDir == "" {
		opts.StateDir = "/var/lib/romdal"
	}
	if opts.HelperBinPath == "" {
		opts.HelperBinPath = DefaultHelperBinPath
	}

	rawIncoming, err := os.ReadFile(opts.IncomingPath)
	if err != nil {
		return false, fmt.Errorf("read incoming bootstrap payload: %w", err)
	}
	var payload IncomingBootstrapPayload
	if err := json.Unmarshal(rawIncoming, &payload); err != nil {
		return false, fmt.Errorf("parse incoming bootstrap payload: %w", err)
	}
	controlURL := strings.TrimRight(strings.TrimSpace(payload.ControlURL), "/")
	if controlURL == "" {
		return false, fmt.Errorf("incoming bootstrap payload missing control_url")
	}

	_, credStatErr := os.Stat(opts.CredentialsPath)
	if credStatErr != nil && !os.IsNotExist(credStatErr) {
		return false, fmt.Errorf("stat credentials %q: %w", opts.CredentialsPath, credStatErr)
	}
	incremental := credStatErr == nil

	var existingCfg protocol.BootstrapConfig
	stateDir := opts.StateDir
	helperBinPath := opts.HelperBinPath
	var useSudo *bool
	if opts.NoSudo {
		f := false
		useSudo = &f
	}
	var obsoleteYML []string

	if incremental {
		creds, err := loadCredentialsFile(opts.CredentialsPath)
		if err != nil {
			return true, fmt.Errorf("load existing credentials %q: %w", opts.CredentialsPath, err)
		}
		existingURL := strings.TrimRight(strings.TrimSpace(creds.ControlURL), "/")
		if existingURL != "" && existingURL != controlURL {
			return true, fmt.Errorf("existing credentials belong to different control_url %q (incoming %q)", existingURL, controlURL)
		}

		if rawAgent, err := loadRawAgentYAML(opts.AgentConfigPath); err == nil {
			dbg := rawAgent.DebugMode
			existingCfg = protocol.BootstrapConfig{
				DebugMode:      &dbg,
				EnabledActions: rawAgent.EnabledActions,
				CruiseInterval: rawAgent.CruiseInterval,
				CruiseJitter:   rawAgent.CruiseJitter,
				BurstTTL:       rawAgent.BurstTTL,
				MaxTaskRetries: rawAgent.MaxTaskRetries,
				TaskTimeout:    rawAgent.TaskTimeout,
				HTTPTimeout:    rawAgent.HTTPTimeout,
			}
			if strings.TrimSpace(rawAgent.StateDir) != "" {
				stateDir = rawAgent.StateDir
			}
			if strings.TrimSpace(rawAgent.HelperBinPath) != "" {
				helperBinPath = rawAgent.HelperBinPath
			}
			if rawAgent.UseSudo != nil {
				v := *rawAgent.UseSudo
				useSudo = &v
			}
		} else if !os.IsNotExist(err) {
			return true, err
		}

		existingPolicies, ymlNames, err := loadExistingPoliciesDir(opts.PoliciesDir)
		if err != nil {
			return true, err
		}
		existingCfg.Policies = existingPolicies
		obsoleteYML = ymlNames
	}

	mergedCfg, err := protocol.MergeBootstrapConfigIncremental(existingCfg, payload.Config)
	if err != nil {
		return incremental, err
	}

	agentYAML, err := RenderAgentYAML(controlURL, payload.HasCA, mergedCfg, stateDir, helperBinPath, useSudo)
	if err != nil {
		return incremental, err
	}

	// Render all policy YAML contents in memory before touching disk.
	renderedPolicies := make(map[string][]byte, len(mergedCfg.Policies))
	for name, val := range mergedCfg.Policies {
		b, err := yaml.Marshal(val)
		if err != nil {
			return incremental, fmt.Errorf("marshal policy %q: %w", name, err)
		}
		renderedPolicies[name] = b
	}

	if err := os.MkdirAll(opts.PoliciesDir, 0700); err != nil {
		return incremental, fmt.Errorf("create policies dir %q: %w", opts.PoliciesDir, err)
	}
	if !incremental {
		if err := clearPolicyFiles(opts.PoliciesDir); err != nil {
			return false, err
		}
	}

	policyNames := make([]string, 0, len(renderedPolicies))
	for name := range renderedPolicies {
		policyNames = append(policyNames, name)
	}
	sort.Strings(policyNames)

	for _, name := range policyNames {
		dest := filepath.Join(opts.PoliciesDir, name+".yaml")
		if err := atomicWriteFile(dest, renderedPolicies[name], 0600); err != nil {
			return incremental, fmt.Errorf("write policy %q: %w", dest, err)
		}
		if !opts.SkipChown {
			_ = chownByName(dest, "root", "root")
		}
	}
	for _, ymlName := range obsoleteYML {
		stem := strings.TrimSuffix(ymlName, ".yml")
		if _, replaced := renderedPolicies[stem]; replaced {
			_ = os.Remove(filepath.Join(opts.PoliciesDir, ymlName))
		}
	}

	if err := os.MkdirAll(filepath.Dir(opts.AgentConfigPath), 0750); err != nil {
		return incremental, fmt.Errorf("create agent config dir: %w", err)
	}
	if err := atomicWriteFile(opts.AgentConfigPath, []byte(agentYAML), 0640); err != nil {
		return incremental, fmt.Errorf("write agent config %q: %w", opts.AgentConfigPath, err)
	}
	if !opts.SkipChown {
		_ = chownByName(opts.AgentConfigPath, "root", "romdal")
	}

	return incremental, nil
}

// AllowInstallOver returns false only when installedVer is strictly greater than candidateVer
// according to SemVer comparison (preventing accidental binary downgrade during incremental install).
func AllowInstallOver(installedVer, candidateVer string) bool {
	cmp, err := version.CompareSemVer(installedVer, candidateVer)
	if err != nil {
		return true
	}
	return cmp <= 0
}

// RenderAgentYAML renders agent.yaml consistently for fresh and incremental installs.
func RenderAgentYAML(controlURL string, hasCA bool, cfg protocol.BootstrapConfig, stateDir, helperBinPath string, useSudo *bool) (string, error) {
	actions, err := protocol.NormalizeEnabledActions(cfg.EnabledActions)
	if err != nil {
		return "", fmt.Errorf("invalid enabled_actions: %w", err)
	}
	if stateDir == "" {
		stateDir = "/var/lib/romdal"
	}
	if helperBinPath == "" {
		helperBinPath = DefaultHelperBinPath
	}
	cruiseInterval := nonEmptyString(cfg.CruiseInterval, "1h")
	cruiseJitter := nonEmptyString(cfg.CruiseJitter, "5m")
	burstTTL := nonEmptyString(cfg.BurstTTL, "6h")
	maxRetries := cfg.MaxTaskRetries
	if maxRetries <= 0 {
		maxRetries = 5
	}
	debugMode := cfg.DebugMode != nil && *cfg.DebugMode

	doc := map[string]any{
		"control_url":      strings.TrimRight(strings.TrimSpace(controlURL), "/"),
		"debug_mode":       debugMode,
		"enabled_actions":  actions,
		"state_dir":        stateDir,
		"helper_bin_path":  helperBinPath,
		"cruise_interval":  cruiseInterval,
		"cruise_jitter":    cruiseJitter,
		"burst_ttl":        burstTTL,
		"max_task_retries": maxRetries,
	}
	if hasCA {
		doc["ca_cert_path"] = "/etc/romdal/ca.crt"
	} else {
		doc["ca_cert_path"] = ""
	}
	if useSudo != nil {
		doc["use_sudo"] = *useSudo
	}
	if cfg.TaskTimeout != "" {
		doc["task_timeout"] = cfg.TaskTimeout
	}
	if cfg.HTTPTimeout != "" {
		doc["http_timeout"] = cfg.HTTPTimeout
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func loadCredentialsFile(path string) (Credentials, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil {
		return Credentials{}, fmt.Errorf("parse credentials: %w", err)
	}
	if c.NodeID == "" || c.NodeToken == "" {
		return Credentials{}, fmt.Errorf("credentials missing node_id or node_token")
	}
	return c, nil
}

func loadRawAgentYAML(path string) (rawAgentYAML, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return rawAgentYAML{}, err
	}
	var cfg rawAgentYAML
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return rawAgentYAML{}, fmt.Errorf("parse existing agent.yaml %q: %w", path, err)
	}
	return cfg, nil
}

func loadExistingPoliciesDir(dir string) (map[string]any, []string, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("stat policies dir %q: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, nil, fmt.Errorf("%q must be a real directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read policies dir %q: %w", dir, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	policies := make(map[string]any)
	var ymlFiles []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		var stem string
		switch {
		case strings.HasSuffix(name, ".yaml"):
			stem = strings.TrimSuffix(name, ".yaml")
		case strings.HasSuffix(name, ".yml"):
			stem = strings.TrimSuffix(name, ".yml")
			ymlFiles = append(ymlFiles, name)
		default:
			continue
		}
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("policy file %q must be a regular non-symlink file", p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		doc, err := protocol.ParsePolicyDoc(string(data))
		if err != nil {
			return nil, nil, fmt.Errorf("parse existing policy %q: %w", p, err)
		}
		if prev, exists := policies[stem]; exists {
			// Merge same-stem .yaml and .yml if both somehow existed.
			prevDoc := prev.(*protocol.PolicyDoc)
			prevDoc.Cert = append(prevDoc.Cert, doc.Cert...)
		} else {
			policies[stem] = doc
		}
	}
	return policies, ymlFiles, nil
}

func clearPolicyFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func chownByName(path, userName, groupName string) error {
	uid := -1
	gid := -1
	if userName != "" {
		u, err := user.Lookup(userName)
		if err != nil {
			return err
		}
		v, err := strconv.Atoi(u.Uid)
		if err != nil {
			return err
		}
		uid = v
	}
	if groupName != "" {
		g, err := user.LookupGroup(groupName)
		if err != nil {
			return err
		}
		v, err := strconv.Atoi(g.Gid)
		if err != nil {
			return err
		}
		gid = v
	}
	return os.Chown(path, uid, gid)
}

func nonEmptyString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}
