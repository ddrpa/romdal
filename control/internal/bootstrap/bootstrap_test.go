package bootstrap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"romdal/control/internal/store"
	"romdal/pkg/protocol"
)

func TestValidateConfigAndOptions(t *testing.T) {
	if err := ValidateOptions(Options{PublicURL: "ftp://control.example.com"}); err == nil {
		t.Fatal("expected invalid public_url scheme to be rejected")
	}
	if err := ValidateOptions(Options{CACertPEM: "not-a-pem"}); err == nil {
		t.Fatal("expected invalid PEM CA cert to be rejected")
	}
	if err := ValidateOptions(Options{PublicURL: "https://control.example.com:8443"}); err != nil {
		t.Fatalf("expected valid options to pass, got %v", err)
	}

	if err := ValidateControlURLForDebug("http://control.example.com:8443", nil); err == nil {
		t.Fatal("expected http:// without debug_mode to be rejected")
	}
	dbg := true
	if err := ValidateControlURLForDebug("http://control.example.com:8443", &dbg); err != nil {
		t.Fatalf("expected http:// with debug_mode=true to pass, got %v", err)
	}

	if err := ValidateConfig(protocol.BootstrapConfig{
		CruiseInterval: "invalid",
	}); err == nil {
		t.Fatal("expected invalid duration to be rejected")
	}

	if err := ValidateConfig(protocol.BootstrapConfig{
		Policies: map[string]any{"../evil": "cert: {}"},
	}); err == nil {
		t.Fatal("expected path traversal policy name to be rejected")
	}

	// Empty config (fail-closed enabled_actions: []) is valid without policies.
	if err := ValidateInstallConfig(protocol.BootstrapConfig{}); err != nil {
		t.Fatalf("expected empty ValidateInstallConfig (fail-closed) to pass, got %v", err)
	}
	// Cert actions require non-empty policies.
	if err := ValidateInstallConfig(protocol.BootstrapConfig{
		EnabledActions: []string{protocol.ActionCertDeploy},
	}); err == nil {
		t.Fatal("expected ValidateInstallConfig with cert action and no policies to fail")
	}
	// Bare module name or wildcard in enabled_actions is rejected.
	if err := ValidateInstallConfig(protocol.BootstrapConfig{
		EnabledActions: []string{"cert"},
	}); err == nil {
		t.Fatal("expected ValidateInstallConfig with bare module name to fail")
	}
	if err := ValidateInstallConfig(protocol.BootstrapConfig{
		EnabledActions: []string{"cert.*"},
	}); err == nil {
		t.Fatal("expected ValidateInstallConfig with wildcard action to fail")
	}
	if err := ValidateInstallConfig(protocol.BootstrapConfig{
		EnabledActions: []string{protocol.ActionCertChallengeMount, protocol.ActionCertDeploy},
		Policies: map[string]any{
			"site-a": map[string]any{
				"cert": []map[string]any{
					{"domains": []string{"site-a.example.com"}, "challenge_dir": "/var/www/a"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("expected valid install config to pass, got %v", err)
	}

	if err := ValidateInstallConfig(protocol.BootstrapConfig{
		EnabledActions: []string{"custom.noop"},
	}); err != nil {
		t.Fatalf("expected non-cert install config without policies to pass, got %v", err)
	}

	// Reject non-list cert schema, missing/empty domains, invalid domain, and cross-file duplicate domains.
	for _, bad := range []struct {
		name string
		pols map[string]any
	}{
		{
			name: "non-list-cert-schema",
			pols: map[string]any{"site-a": map[string]any{"cert": map[string]any{"site-a": map[string]any{"challenge_dir": "/var/www/a"}}}},
		},
		{
			name: "missing-domains",
			pols: map[string]any{"site-a": map[string]any{"cert": []map[string]any{{"challenge_dir": "/var/www/a"}}}},
		},
		{
			name: "empty-domains",
			pols: map[string]any{"site-a": map[string]any{"cert": []map[string]any{{"domains": []string{}, "challenge_dir": "/var/www/a"}}}},
		},
		{
			name: "invalid-domain",
			pols: map[string]any{"site-a": map[string]any{"cert": []map[string]any{{"domains": []string{"*.com"}, "challenge_dir": "/var/www/a"}}}},
		},
		{
			name: "duplicate-across-files",
			pols: map[string]any{
				"site-a": map[string]any{"cert": []map[string]any{{"domains": []string{"a.example.com"}}}},
				"site-b": map[string]any{"cert": []map[string]any{{"domains": []string{"A.EXAMPLE.COM."}}}},
			},
		},
	} {
		if err := ValidateConfig(protocol.BootstrapConfig{Policies: bad.pols}); err == nil {
			t.Fatalf("%s: expected ValidateConfig to fail", bad.name)
		}
	}
}

func TestBootstrapScriptsAndBundle(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "romdal.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	h := NewHandler(st, Options{
		PublicURL:      "https://control.example.com:8443",
		AllowedSigners: "ops@romdal ssh-ed25519 AAAA # $(id)",
	})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	ctx := context.Background()
	installTok, _, err := st.CreateBootstrapTokenWithSpec(ctx, store.CreateBootstrapTokenInput{
		Action: protocol.BootstrapActionInstall,
		Config: protocol.BootstrapConfig{
			EnabledActions: []string{protocol.ActionCertChallengeMount, protocol.ActionCertDeploy},
			Policies: map[string]any{
				"site-a": map[string]any{
					"cert": []map[string]any{
						{
							"domains":       []string{"site-a.example.com"},
							"challenge_dir": "/var/www/a",
						},
					},
				},
			},
		},
		TTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 0. Without any registered release, install.sh must fail with 503.
	noRelReq := httptest.NewRequest(http.MethodGet, "/bootstrap/v1/install.sh?token="+installTok, nil)
	noRelRec := httptest.NewRecorder()
	mux.ServeHTTP(noRelRec, noRelReq)
	if noRelRec.Code != http.StatusServiceUnavailable || !strings.Contains(noRelRec.Body.String(), "no release bundle configured") {
		t.Fatalf("expected 503 no release bundle configured, got %d %s", noRelRec.Code, noRelRec.Body.String())
	}

	// Register a release bundle for bootstrap install.
	var bundleBuf bytes.Buffer
	gw := gzip.NewWriter(&bundleBuf)
	tw := tar.NewWriter(gw)
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"romdal-agent", []byte("agent-bin")},
		{"romdal-helper", []byte("helper-bin")},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0755, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(root, "romdal-bundle-v0.2.0.tar.gz")
	if err := os.WriteFile(bundlePath, bundleBuf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	bundleSum := sha256.Sum256(bundleBuf.Bytes())
	if err := st.UpsertRelease(ctx, store.ReleaseRecord{
		Version:      "0.2.0",
		BundlePath:   bundlePath,
		BundleSHA256: hex.EncodeToString(bundleSum[:]),
		ManifestJSON: json.RawMessage(`{"version":"0.2.0"}`),
		SignaturePEM: "-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----\n",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Fetch install.sh and validate syntax, headers, global control_url & allowed_signers.
	req := httptest.NewRequest(http.MethodGet, "/bootstrap/v1/install.sh?token="+installTok, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("install.sh failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
	}
	installScript := rec.Body.String()
	assertBashSyntax(t, installScript)
	if !strings.Contains(installScript, "<<'__ROMDAL_EOF_") || !strings.Contains(installScript, "main \"$@\"") {
		t.Fatal("expected single-quoted heredoc and main wrapper in install.sh")
	}
	if !strings.Contains(installScript, "control_url: https://control.example.com:8443") {
		t.Fatal("expected global public_url rendered as control_url in install.sh")
	}
	if !strings.Contains(installScript, "ops@romdal ssh-ed25519 AAAA # $(id)") {
		t.Fatal("expected global allowed_signers in install.sh")
	}

	// 2. Fetch bundle and verify SHA-256 matches embedded BUNDLE_SHA256 in install.sh.
	bReq := httptest.NewRequest(http.MethodGet, "/bootstrap/v1/bundle", nil)
	bReq.Header.Set("Authorization", "Bearer "+installTok)
	bRec := httptest.NewRecorder()
	mux.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("bundle failed: %d %s", bRec.Code, bRec.Body.String())
	}
	sum := sha256.Sum256(bRec.Body.Bytes())
	hexSum := hex.EncodeToString(sum[:])
	if !strings.Contains(installScript, hexSum) {
		t.Fatalf("expected install.sh to contain bundle sha256 %s", hexSum)
	}

	// 3. Enroll node, then verify reenroll.sh (without policies keeps existing; with policies clears & replaces).
	nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: installTok,
		Hostname:       "web-01",
	})
	if err != nil {
		t.Fatal(err)
	}

	reTok, _, err := st.CreateBootstrapTokenWithSpec(ctx, store.CreateBootstrapTokenInput{
		Action:         protocol.BootstrapActionReenroll,
		TargetNodeID:   nodeID,
		TTL:            time.Minute,
		RevokeExisting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	reReq := httptest.NewRequest(http.MethodGet, "/bootstrap/v1/reenroll.sh?token="+reTok, nil)
	reRec := httptest.NewRecorder()
	mux.ServeHTTP(reRec, reReq)
	if reRec.Code != http.StatusOK {
		t.Fatalf("reenroll.sh failed: %d %s", reRec.Code, reRec.Body.String())
	}
	reScript := reRec.Body.String()
	assertBashSyntax(t, reScript)
	if !strings.Contains(reScript, "TARGET_NODE_ID='"+nodeID+"'") {
		t.Fatal("expected TARGET_NODE_ID guard in reenroll.sh")
	}
	if strings.Contains(reScript, "rm -f /etc/romdal-helper/policies.d/*.yaml") {
		t.Fatal("expected reenroll.sh without policies NOT to clear policies.d")
	}

	// Reenroll with new policies + cruise_interval -> clears old policies.d, writes new policy, preserves enabled_actions.
	reTok2, _, err := st.CreateBootstrapTokenWithSpec(ctx, store.CreateBootstrapTokenInput{
		Action:       protocol.BootstrapActionReenroll,
		TargetNodeID: nodeID,
		Config: protocol.BootstrapConfig{
			CruiseInterval: "15m",
			Policies: map[string]any{
				"site-b": map[string]any{
					"cert": []map[string]any{
						{"domains": []string{"site-b.example.com"}, "challenge_dir": "/var/www/b"},
					},
				},
			},
		},
		TTL:            time.Minute,
		RevokeExisting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	reReq2 := httptest.NewRequest(http.MethodGet, "/bootstrap/v1/reenroll.sh?token="+reTok2, nil)
	reRec2 := httptest.NewRecorder()
	mux.ServeHTTP(reRec2, reReq2)
	if reRec2.Code != http.StatusOK {
		t.Fatalf("reenroll.sh (with policies) failed: %d %s", reRec2.Code, reRec2.Body.String())
	}
	reScript2 := reRec2.Body.String()
	assertBashSyntax(t, reScript2)
	if !strings.Contains(reScript2, "rm -f /etc/romdal-helper/policies.d/*.yaml /etc/romdal-helper/policies.d/*.yml") {
		t.Fatal("expected reenroll.sh with policies to clear old policies.d/*.yaml")
	}
	if !strings.Contains(reScript2, "/etc/romdal-helper/policies.d/site-b.yaml") {
		t.Fatal("expected reenroll.sh to write new site-b.yaml")
	}
	if !strings.Contains(reScript2, "cruise_interval: 15m") || !strings.Contains(reScript2, "- cert.deploy") {
		t.Fatal("expected reenroll.sh agent.yaml to merge cruise_interval while preserving enabled_actions")
	}

	// Verify empty enabled_actions renders fail-closed enabled_actions: [] (no implicit cert).
	emptyYAML, err := renderAgentYAML("https://control.example.com", false, protocol.BootstrapConfig{})
	if err != nil {
		t.Fatalf("renderAgentYAML empty failed: %v", err)
	}
	if !strings.Contains(emptyYAML, "enabled_actions: []") {
		t.Fatalf("expected fail-closed enabled_actions: [] in rendered YAML, got:\n%s", emptyYAML)
	}

	revTok, _, err := st.RevokeNodeWithToken(ctx, nodeID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	revReq := httptest.NewRequest(http.MethodGet, "/bootstrap/v1/revoke.sh?token="+revTok, nil)
	revRec := httptest.NewRecorder()
	mux.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke.sh failed: %d %s", revRec.Code, revRec.Body.String())
	}
	script := revRec.Body.String()
	assertBashSyntax(t, script)
	if !strings.Contains(script, "TARGET_NODE_ID='"+nodeID+"'") {
		t.Fatal("expected TARGET_NODE_ID guard in revoke.sh")
	}
	if !strings.Contains(script, "userdel romdal") || !strings.Contains(script, "/usr/local/bin/romdal-agent") {
		t.Fatal("expected revoke.sh to execute full host uninstallation")
	}
	if strings.Contains(script, "rm -f /var/lib/romdal/identity/credentials.json") {
		t.Fatal("expected revoke.sh not to use partial credential-only cleanup")
	}
}

func assertBashSyntax(t *testing.T, script string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n failed: %v\n%s", err, string(out))
	}
}
