package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"romdal/control/internal/bootstrap"
)

func decodeStrictControlYAML(t *testing.T, relPath string) controlConfig {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(relPath))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	var cfg controlConfig
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("strict decode %s: %v", relPath, err)
	}
	return cfg
}

func TestDeployExampleControlConfigs(t *testing.T) {
	minCfg := decodeStrictControlYAML(t, "../../../deploy/examples/minimal/control.yaml")
	if minCfg.ListenAddr == "" || minCfg.AdminAPIKey == "" || minCfg.PublicURL == "" {
		t.Fatalf("minimal control.yaml missing required/core fields: %+v", minCfg)
	}
	if minCfg.WebhookURL != "" || minCfg.WebhookSecret != "" {
		t.Fatalf("minimal control.yaml must omit webhook settings, got url=%q", minCfg.WebhookURL)
	}
	if err := bootstrap.ValidateOptions(bootstrap.Options{
		PublicURL:      minCfg.PublicURL,
		AllowedSigners: minCfg.AllowedSigners,
	}); err != nil {
		t.Fatalf("minimal bootstrap.ValidateOptions failed: %v", err)
	}

	fullCfg := decodeStrictControlYAML(t, "../../../deploy/examples/full/control.yaml")
	if fullCfg.ListenAddr == "" || fullCfg.DBPath == "" || fullCfg.AdminAPIKey == "" ||
		fullCfg.WebhookURL == "" || fullCfg.WebhookSecret == "" ||
		fullCfg.PublicURL == "" || fullCfg.AllowedSignersFile == "" {
		t.Fatalf("full control.yaml missing expected fields: %+v", fullCfg)
	}
	if err := bootstrap.ValidateOptions(bootstrap.Options{
		PublicURL:      fullCfg.PublicURL,
		AllowedSigners: fullCfg.AllowedSigners,
	}); err != nil {
		t.Fatalf("full bootstrap.ValidateOptions failed: %v", err)
	}
}
