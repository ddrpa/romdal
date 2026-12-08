package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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

func TestDeploySystemdControlService(t *testing.T) {
	const relPath = "../../../deploy/systemd/romdal-control.service"
	b, err := os.ReadFile(filepath.Clean(relPath))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}

	activeLines := make(map[string]struct{})
	var activeList []string
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		activeLines[line] = struct{}{}
		activeList = append(activeList, line)
	}

	required := []string{
		"Type=simple",
		"User=romdal-control",
		"Group=romdal-control",
		"WorkingDirectory=/var/lib/romdal-control",
		"ExecStart=/usr/local/bin/romdal-control --config /etc/romdal-control/control.yaml",
		"NoNewPrivileges=true",
		"ProtectSystem=full",
		"ProtectHome=true",
		"PrivateTmp=true",
		"PrivateDevices=true",
		"UMask=0077",
	}
	for _, want := range required {
		if _, ok := activeLines[want]; !ok {
			t.Fatalf("romdal-control.service missing required directive %q", want)
		}
	}

	forbiddenPrefixes := []string{
		"ProtectSystem=strict",
		"ReadWritePaths=",
		"DynamicUser=",
		"StateDirectory=",
		"LoadCredential=",
	}
	for _, line := range activeList {
		for _, prefix := range forbiddenPrefixes {
			if strings.HasPrefix(line, prefix) {
				t.Fatalf("romdal-control.service contains directive incompatible with Systemd 219: %q", line)
			}
		}
	}
}
