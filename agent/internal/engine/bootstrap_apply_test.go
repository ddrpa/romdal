package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"romdal/pkg/protocol"
)

func TestApplyBootstrapConfigFreshAndIncremental(t *testing.T) {
	root := t.TempDir()
	agentCfgPath := filepath.Join(root, "etc-romdal", "agent.yaml")
	policiesDir := filepath.Join(root, "etc-helper", "policies.d")
	credsPath := filepath.Join(root, "var-romdal", "identity", "credentials.json")
	incomingPath := filepath.Join(root, "incoming.json")

	writeIncoming := func(payload IncomingBootstrapPayload) {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(incomingPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Fresh install with empty enabled_actions renders fail-closed enabled_actions: [].
	writeIncoming(IncomingBootstrapPayload{
		ControlURL: "https://control.example.com:8443",
		Config: protocol.BootstrapConfig{
			EnabledActions: []string{protocol.ActionCertDeploy},
			CruiseInterval: "30m",
			Policies: map[string]any{
				"default": map[string]any{
					"cert": []map[string]any{
						{
							"domains":    []string{"a.example.com"},
							"cert_dir":   "/etc/nginx/ssl/a.example.com",
							"cert_owner": "root:nginx",
						},
					},
				},
			},
		},
	})
	inc, err := ApplyBootstrapConfig(ApplyBootstrapOptions{
		IncomingPath:    incomingPath,
		AgentConfigPath: agentCfgPath,
		PoliciesDir:     policiesDir,
		CredentialsPath: credsPath,
		StateDir:        filepath.Join(root, "var-romdal"),
		HelperBinPath:   "/custom/helper",
		NoSudo:          true,
		SkipChown:       true,
	})
	if err != nil || inc {
		t.Fatalf("expected fresh install inc=false err=nil, got inc=%v err=%v", inc, err)
	}
	cfg1, err := LoadConfig(agentCfgPath)
	if err != nil {
		t.Fatalf("load fresh agent.yaml: %v", err)
	}
	if cfg1.CruiseInterval != 30*time.Minute || cfg1.HelperBinPath != "/custom/helper" || cfg1.ShouldUseSudo() {
		t.Fatalf("unexpected fresh agent.yaml config: %+v", cfg1)
	}

	// Simulate credentials.json written by enroll.
	if err := SaveCredentials(filepath.Join(root, "var-romdal"), Credentials{
		NodeID:     "node-abc",
		NodeToken:  "tok-1",
		ControlURL: "https://control.example.com:8443",
	}); err != nil {
		t.Fatal(err)
	}

	// Also add an obsolete .yml file to verify .yml -> .yaml migration without duplicate domain.
	if err := os.WriteFile(filepath.Join(policiesDir, "legacy.yml"), []byte("cert:\n  - domains: [\"legacy.example.com\"]\n    cert_dir: /etc/nginx/ssl/legacy\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 2. Incremental install: Domain B under same "default" key + unioned actions + Upsert legacy.
	writeIncoming(IncomingBootstrapPayload{
		ControlURL: "https://control.example.com:8443/",
		Config: protocol.BootstrapConfig{
			EnabledActions: []string{protocol.ActionCertChallengeMount, protocol.ActionCertDeploy, protocol.ActionCertChallengeCleanup},
			Policies: map[string]any{
				"default": map[string]any{
					"cert": []map[string]any{
						{
							"domains":       []string{"b.example.com"},
							"challenge_dir": "/var/www/b/.well-known/acme-challenge",
							"cert_dir":      "/etc/nginx/ssl/b.example.com",
						},
					},
				},
				"legacy": map[string]any{
					"cert": []map[string]any{
						{
							"domains":  []string{"LEGACY.EXAMPLE.COM."},
							"cert_dir": "/etc/nginx/ssl/legacy-v2",
						},
					},
				},
			},
		},
	})
	inc, err = ApplyBootstrapConfig(ApplyBootstrapOptions{
		IncomingPath:    incomingPath,
		AgentConfigPath: agentCfgPath,
		PoliciesDir:     policiesDir,
		CredentialsPath: credsPath,
		SkipChown:       true,
	})
	if err != nil || !inc {
		t.Fatalf("expected incremental inc=true err=nil, got inc=%v err=%v", inc, err)
	}
	cfg2, err := LoadConfig(agentCfgPath)
	if err != nil {
		t.Fatalf("load merged agent.yaml: %v", err)
	}
	wantActions := []string{protocol.ActionCertChallengeCleanup, protocol.ActionCertChallengeMount, protocol.ActionCertDeploy}
	if !reflect.DeepEqual(cfg2.EnabledActions, wantActions) {
		t.Fatalf("expected unioned actions %v, got %v", wantActions, cfg2.EnabledActions)
	}
	if cfg2.CruiseInterval != 30*time.Minute || cfg2.HelperBinPath != "/custom/helper" || cfg2.ShouldUseSudo() {
		t.Fatalf("expected existing cruise_interval/helper_bin_path/use_sudo preserved, got %+v", cfg2)
	}
	if _, err := os.Stat(filepath.Join(policiesDir, "legacy.yml")); !os.IsNotExist(err) {
		t.Fatalf("expected legacy.yml to be removed after migration to legacy.yaml, got err=%v", err)
	}
	defBytes, err := os.ReadFile(filepath.Join(policiesDir, "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(defBytes), "a.example.com") || !strings.Contains(string(defBytes), "b.example.com") {
		t.Fatalf("expected default.yaml to contain both a.example.com and b.example.com, got:\n%s", string(defBytes))
	}

	// 3. Partial SAN overlap fails and leaves existing files untouched.
	writeIncoming(IncomingBootstrapPayload{
		ControlURL: "https://control.example.com:8443",
		Config: protocol.BootstrapConfig{
			EnabledActions: []string{"custom.extra"},
			Policies: map[string]any{
				"conflict": map[string]any{
					"cert": []map[string]any{
						{"domains": []string{"a.example.com", "extra.example.com"}, "cert_dir": "/tmp/x"},
					},
				},
			},
		},
	})
	if _, err := ApplyBootstrapConfig(ApplyBootstrapOptions{
		IncomingPath:    incomingPath,
		AgentConfigPath: agentCfgPath,
		PoliciesDir:     policiesDir,
		CredentialsPath: credsPath,
		SkipChown:       true,
	}); !errors.Is(err, protocol.ErrPolicyConflict) {
		t.Fatalf("expected ErrPolicyConflict, got %v", err)
	}
	cfgAfterConflict, _ := LoadConfig(agentCfgPath)
	if !reflect.DeepEqual(cfgAfterConflict.EnabledActions, wantActions) {
		t.Fatalf("expected agent.yaml untouched after conflict, got %v", cfgAfterConflict.EnabledActions)
	}

	// 4. Mismatched control_url is rejected.
	writeIncoming(IncomingBootstrapPayload{
		ControlURL: "https://other-control.example.com:8443",
		Config:     protocol.BootstrapConfig{},
	})
	if _, err := ApplyBootstrapConfig(ApplyBootstrapOptions{
		IncomingPath:    incomingPath,
		AgentConfigPath: agentCfgPath,
		PoliciesDir:     policiesDir,
		CredentialsPath: credsPath,
		SkipChown:       true,
	}); err == nil {
		t.Fatal("expected mismatched control_url to be rejected")
	}

	// 5. RenderAgentYAML with empty actions outputs fail-closed enabled_actions: [] and omits ca_cert_path.
	emptyYAML, err := RenderAgentYAML("https://control.example.com", protocol.BootstrapConfig{}, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(emptyYAML, "enabled_actions: []") {
		t.Fatalf("expected fail-closed enabled_actions: [], got:\n%s", emptyYAML)
	}
	if !strings.Contains(emptyYAML, "burst_ttl: 1h") {
		t.Fatalf("expected default burst_ttl: 1h, got:\n%s", emptyYAML)
	}
	if strings.Contains(emptyYAML, "ca_cert_path") {
		t.Fatalf("expected RenderAgentYAML not to contain ca_cert_path, got:\n%s", emptyYAML)
	}
}

func TestAllowInstallOver(t *testing.T) {
	if !AllowInstallOver("0.1.0", "0.2.0") {
		t.Fatal("expected upgrade 0.1.0 -> 0.2.0 to be allowed")
	}
	if !AllowInstallOver("0.2.0", "0.2.0") {
		t.Fatal("expected same-version 0.2.0 -> 0.2.0 to be allowed")
	}
	if AllowInstallOver("0.3.0", "0.2.0") {
		t.Fatal("expected downgrade 0.3.0 -> 0.2.0 to be blocked")
	}
	if !AllowInstallOver("invalid", "0.2.0") {
		t.Fatal("expected unparseable installed version to allow install")
	}
}
