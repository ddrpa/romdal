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
	if minCfg.ListenAddr == "" || minCfg.AdminAPIKey == "" || minCfg.PublicURL == "" || minCfg.InstallArtifactsDir == "" {
		t.Fatalf("minimal control.yaml missing required/core fields: %+v", minCfg)
	}
	if minCfg.TLSCertFile != "" || minCfg.TLSKeyFile != "" {
		t.Fatalf("minimal control.yaml must omit tls_cert_file and tls_key_file, got cert=%q key=%q", minCfg.TLSCertFile, minCfg.TLSKeyFile)
	}
	if minCfg.CACertFile != "" || minCfg.CACertPEM != "" {
		t.Fatalf("minimal control.yaml must omit ca_cert_file and ca_cert_pem, got file=%q pem=%q", minCfg.CACertFile, minCfg.CACertPEM)
	}
	if minCfg.WebhookURL != "" || minCfg.WebhookSecret != "" {
		t.Fatalf("minimal control.yaml must omit webhook settings, got url=%q", minCfg.WebhookURL)
	}
	if err := bootstrap.ValidateOptions(bootstrap.Options{
		PublicURL:      minCfg.PublicURL,
		ArtifactsDir:   minCfg.InstallArtifactsDir,
		AllowedSigners: minCfg.AllowedSigners,
		CACertPEM:      minCfg.CACertPEM,
	}); err != nil {
		t.Fatalf("minimal bootstrap.ValidateOptions failed: %v", err)
	}

	fullCfg := decodeStrictControlYAML(t, "../../../deploy/examples/full/control.yaml")
	if fullCfg.ListenAddr == "" || fullCfg.DBPath == "" || fullCfg.AdminAPIKey == "" ||
		fullCfg.WebhookURL == "" || fullCfg.WebhookSecret == "" ||
		fullCfg.TLSCertFile == "" || fullCfg.TLSKeyFile == "" ||
		fullCfg.PublicURL == "" || fullCfg.InstallArtifactsDir == "" ||
		fullCfg.AllowedSignersFile == "" || fullCfg.CACertFile == "" {
		t.Fatalf("full control.yaml missing expected fields: %+v", fullCfg)
	}
	if err := bootstrap.ValidateOptions(bootstrap.Options{
		PublicURL:      fullCfg.PublicURL,
		ArtifactsDir:   fullCfg.InstallArtifactsDir,
		AllowedSigners: fullCfg.AllowedSigners,
		CACertPEM:      fullCfg.CACertPEM,
	}); err != nil {
		t.Fatalf("full bootstrap.ValidateOptions failed: %v", err)
	}
}
