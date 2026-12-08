package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"romdal/pkg/protocol"
)

const DefaultAgentConfigPath = "/etc/romdal/agent.yaml"

// Config holds the read-only configuration loaded from /etc/romdal/agent.yaml.
type Config struct {
	ControlURL     string        `yaml:"control_url"`
	DebugMode      bool          `yaml:"debug_mode"`
	EnabledActions []string      `yaml:"enabled_actions"`
	StateDir          string        `yaml:"state_dir"`
	HelperBinPath     string        `yaml:"helper_bin_path"`
	UseSudo           *bool         `yaml:"use_sudo"`
	CruiseInterval    time.Duration `yaml:"cruise_interval"`
	CruiseJitter      time.Duration `yaml:"cruise_jitter"`
	BurstTTL          time.Duration `yaml:"burst_ttl"`
	MaxTaskRetries    int           `yaml:"max_task_retries"`
	TaskTimeout       time.Duration `yaml:"task_timeout"`
	HTTPTimeout       time.Duration `yaml:"http_timeout"`
}

// LoadOptions allows CLI flags to override config fields prior to validation.
type LoadOptions struct {
	DebugMode bool
}

// LoadConfig reads and validates agent.yaml.
func LoadConfig(path string) (Config, error) {
	return LoadConfigWithOptions(path, LoadOptions{})
}

// LoadConfigWithOptions reads agent.yaml, applies CLI overrides, and validates it.
func LoadConfigWithOptions(path string, opts LoadOptions) (Config, error) {
	if path == "" {
		path = DefaultAgentConfigPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read agent config %q: %w", path, err)
	}
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse agent config %q: %w", path, err)
	}
	if opts.DebugMode {
		cfg.DebugMode = true
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ApplyDefaults fills default values for omitted config fields.
func (c *Config) ApplyDefaults() {
	c.ControlURL = strings.TrimRight(strings.TrimSpace(c.ControlURL), "/")
	if c.StateDir == "" {
		c.StateDir = "/var/lib/romdal"
	}
	if c.HelperBinPath == "" {
		c.HelperBinPath = "/usr/local/libexec/romdal-helper"
	}
	if c.CruiseInterval <= 0 {
		c.CruiseInterval = time.Hour
	}
	if c.CruiseJitter < 0 {
		c.CruiseJitter = 0
	}
	if c.CruiseJitter == 0 {
		c.CruiseJitter = 5 * time.Minute
	}
	if c.BurstTTL <= 0 {
		c.BurstTTL = time.Hour
	}
	if c.MaxTaskRetries <= 0 {
		c.MaxTaskRetries = 5
	}
	if c.TaskTimeout <= 0 {
		c.TaskTimeout = 2 * time.Minute
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = 30 * time.Second
	}
	if norm, err := protocol.NormalizeEnabledActions(c.EnabledActions); err == nil {
		c.EnabledActions = norm
	}
}

// UsesPlainHTTP returns whether control_url uses the http:// scheme.
func (c Config) UsesPlainHTTP() bool {
	u, err := url.Parse(c.ControlURL)
	return err == nil && strings.EqualFold(u.Scheme, "http")
}

// Validate checks mandatory configuration fields, enabled_actions syntax, and HTTPS enforcement.
func (c Config) Validate() error {
	if _, err := protocol.NormalizeEnabledActions(c.EnabledActions); err != nil {
		return fmt.Errorf("enabled_actions: %w", err)
	}
	if c.ControlURL == "" {
		return fmt.Errorf("control_url is required")
	}
	u, err := url.Parse(c.ControlURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("control_url %q is invalid: must include scheme and host", c.ControlURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if !c.DebugMode {
			return fmt.Errorf("control_url %q uses http:// which is disabled by default; use https:// or enable debug_mode: true (--debug) for debugging", c.ControlURL)
		}
		return nil
	default:
		return fmt.Errorf("control_url %q must use https:// (or http:// when debug_mode is enabled)", c.ControlURL)
	}
}

// ShouldUseSudo returns whether ExecBridge should invoke sudo -n.
func (c Config) ShouldUseSudo() bool {
	if c.UseSudo == nil {
		return true
	}
	return *c.UseSudo
}
