package helper

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"romdal/agent/pkg/sdk"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
)

// Default production paths for romdal-helper per DESIGN.md Section 3.
const (
	DefaultPoliciesDir        = "/etc/romdal-helper/policies.d"
	DefaultAllowedSignersPath = "/etc/romdal-helper/allowed_signers"
	DefaultRollbackDir        = "/var/lib/romdal-helper/rollback"
	DefaultPendingVerifyPath  = "/var/lib/romdal-helper/pending_verify.json"
	DefaultChallengesDir      = "/var/lib/romdal-helper/challenges"
	DefaultStagingDir         = "/var/lib/romdal/staging"
	DefaultAgentBinPath       = "/usr/local/bin/romdal-agent"
	DefaultHelperBinPath      = "/usr/local/libexec/romdal-helper"
)

// Config holds filesystem paths and injectable OS hooks for romdal-helper.
type Config struct {
	PoliciesDir        string
	AllowedSignersPath string
	RollbackDir        string
	PendingVerifyPath  string
	ChallengesDir      string
	StagingDir         string
	AgentBinPath       string
	HelperBinPath      string
	AgentConfigPath    string

	// Injectable hooks for deterministic rootless testing.
	ChownFunc         func(f *os.File, owner string) error
	NginxReloadRunner func() error
	PreflightRunner   func(newHelperPath, newAgentPath string) error
	NowFunc           func() time.Time
	Logger            *logging.Logger
}

// DefaultConfig returns the production Config for romdal-helper.
func DefaultConfig() Config {
	return Config{
		PoliciesDir:        DefaultPoliciesDir,
		AllowedSignersPath: DefaultAllowedSignersPath,
		RollbackDir:        DefaultRollbackDir,
		PendingVerifyPath:  DefaultPendingVerifyPath,
		ChallengesDir:      DefaultChallengesDir,
		StagingDir:         DefaultStagingDir,
		AgentBinPath:       DefaultAgentBinPath,
		HelperBinPath:      DefaultHelperBinPath,
		AgentConfigPath:    "/etc/romdal/agent.yaml",
		ChownFunc:         defaultChownFile,
		NginxReloadRunner: defaultReloadNginx,
		PreflightRunner:   defaultRunPreflight,
		NowFunc:            time.Now,
		Logger:             logging.New("romdal-helper"),
	}
}

func (c *Config) normalize() {
	if c.PoliciesDir == "" {
		c.PoliciesDir = DefaultPoliciesDir
	}
	if c.AllowedSignersPath == "" {
		c.AllowedSignersPath = DefaultAllowedSignersPath
	}
	if c.RollbackDir == "" {
		c.RollbackDir = DefaultRollbackDir
	}
	if c.PendingVerifyPath == "" {
		c.PendingVerifyPath = DefaultPendingVerifyPath
	}
	if c.ChallengesDir == "" {
		c.ChallengesDir = DefaultChallengesDir
	}
	if c.StagingDir == "" {
		c.StagingDir = DefaultStagingDir
	}
	if c.AgentBinPath == "" {
		c.AgentBinPath = DefaultAgentBinPath
	}
	if c.HelperBinPath == "" {
		c.HelperBinPath = DefaultHelperBinPath
	}
	if c.ChownFunc == nil {
		c.ChownFunc = defaultChownFile
	}
	if c.NginxReloadRunner == nil {
		c.NginxReloadRunner = defaultReloadNginx
	}
	if c.PreflightRunner == nil {
		c.PreflightRunner = defaultRunPreflight
	}
	if c.NowFunc == nil {
		c.NowFunc = time.Now
	}
	if c.Logger == nil {
		c.Logger = logging.New("romdal-helper")
	}
}

type policyFile struct {
	Cert []map[string]any `yaml:"cert"`
}

// PolicyStore holds site-specific local cert policies.
type PolicyStore struct {
	certSites map[string]map[string]any
}

// LoadPolicies reads site policies from PoliciesDir.
func LoadPolicies(cfg Config) (*PolicyStore, error) {
	cfg.normalize()
	ps := &PolicyStore{
		certSites: make(map[string]map[string]any),
	}

	if err := loadYAMLDir(cfg.PoliciesDir, func(pf policyFile) error {
		for idx, fields := range pf.Cert {
			if err := ps.addCertPolicy(fields); err != nil {
				return fmt.Errorf("cert[%d]: %w", idx, err)
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("load policies.d: %w", err)
	}

	return ps, nil
}

func (ps *PolicyStore) addCertPolicy(fields map[string]any) error {
	if fields == nil {
		return fmt.Errorf("cert policy entry must not be null")
	}
	rawDomains, ok := fields["domains"]
	if !ok || rawDomains == nil {
		return fmt.Errorf("cert policy missing required domains list")
	}
	normDomains, err := parsePolicyDomains(rawDomains)
	if err != nil {
		return err
	}

	for _, d := range normDomains {
		if _, exists := ps.certSites[d]; exists {
			return fmt.Errorf("duplicate cert domain %q across policies", d)
		}
	}

	merged := make(map[string]any, len(fields))
	for k, v := range fields {
		merged[k] = v
	}
	merged["domains"] = normDomains

	for _, d := range normDomains {
		ps.certSites[d] = merged
	}
	return nil
}

func parsePolicyDomains(raw any) ([]string, error) {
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

// LookupCert resolves a cert policy by domain with exact-match priority and single-level wildcard fallback.
func (ps *PolicyStore) LookupCert(rawDomain string) (map[string]any, string, error) {
	normDomain, err := protocol.ValidateDomain(rawDomain)
	if err != nil {
		return nil, "", sdk.NewError(protocol.ErrInvalidRequest, err.Error())
	}
	if ps == nil {
		return nil, normDomain, sdk.NewError(protocol.ErrPolicyNotFound, "policy store not loaded")
	}
	if len(ps.certSites) == 0 {
		return nil, normDomain, sdk.NewError(protocol.ErrPolicyNotFound, "no policies configured for module \"cert\"")
	}
	if fields, ok := ps.certSites[normDomain]; ok {
		return fields, normDomain, nil
	}
	if wc, ok := protocol.WildcardFallback(normDomain); ok {
		if fields, ok := ps.certSites[wc]; ok {
			return fields, normDomain, nil
		}
	}
	return nil, normDomain, sdk.NewError(protocol.ErrPolicyNotFound, fmt.Sprintf("policy not found for cert domain %q", normDomain))
}

// ListCapabilities returns a sorted map of module -> []key (e.g. cert -> []domain)
// containing ONLY non-sensitive logical keys.
func (ps *PolicyStore) ListCapabilities() map[string][]string {
	out := make(map[string][]string)
	if ps == nil || len(ps.certSites) == 0 {
		return out
	}
	keys := make([]string, 0, len(ps.certSites))
	for k := range ps.certSites {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out["cert"] = keys
	return out
}

func loadYAMLDir(dir string, fn func(policyFile) error) error {
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%q must be a real directory", dir)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("policy file %q must be a regular non-symlink file", p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var pf policyFile
		if err := yaml.Unmarshal(data, &pf); err != nil {
			return fmt.Errorf("parse %q: %w", p, err)
		}
		if err := fn(pf); err != nil {
			return fmt.Errorf("%q: %w", p, err)
		}
	}
	return nil
}

func defaultChownFile(f *os.File, owner string) error {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return nil
	}
	parts := strings.SplitN(owner, ":", 2)
	uName := strings.TrimSpace(parts[0])
	uid := -1
	gid := -1
	if uName != "" {
		u, err := user.Lookup(uName)
		if err != nil {
			return fmt.Errorf("lookup user %q: %w", uName, err)
		}
		parsedUID, err := strconv.Atoi(u.Uid)
		if err != nil {
			return err
		}
		uid = parsedUID
		if len(parts) == 1 || strings.TrimSpace(parts[1]) == "" {
			if parsedGID, err := strconv.Atoi(u.Gid); err == nil {
				gid = parsedGID
			}
		}
	}
	if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		g, err := user.LookupGroup(strings.TrimSpace(parts[1]))
		if err != nil {
			return fmt.Errorf("lookup group %q: %w", parts[1], err)
		}
		parsedGID, err := strconv.Atoi(g.Gid)
		if err != nil {
			return err
		}
		gid = parsedGID
	}
	return f.Chown(uid, gid)
}
