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
	for _, want := range []string{
		"cleanup_and_rollback",
		"--allow-install-over",
		"apply-bootstrap",
		"incoming.json",
		"/usr/local/bin/romdal-agent --self-check\n",
		"/usr/local/bin/romdal-agent enroll --token ",
		"mv -f \"/usr/local/bin/.romdal-agent.new.$$\" /usr/local/bin/romdal-agent",
		`"control_url": "https://control.example.com:8443"`,
		"ops@romdal ssh-ed25519 AAAA # $(id)",
	} {
		if !strings.Contains(installScript, want) {
			t.Fatalf("expected %q in install.sh", want)
		}
	}
	if strings.Contains(installScript, "--config /etc/romdal/agent.yaml") {
		t.Fatal("expected install.sh not to pass --config /etc/romdal/agent.yaml to romdal-agent")
	}
	for _, forbidden := range []string{"ca.crt", "--cacert", `"has_ca"`} {
		if strings.Contains(installScript, forbidden) {
			t.Fatalf("expected install.sh not to contain %q", forbidden)
		}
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

	// 3. Verify /bootstrap/v1/reenroll.sh is removed (404), and enroll + revoke.sh work.
	reReq := httptest.NewRequest(http.MethodGet, "/bootstrap/v1/reenroll.sh?token="+installTok, nil)
	reRec := httptest.NewRecorder()
	mux.ServeHTTP(reRec, reReq)
	if reRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for removed reenroll.sh, got %d", reRec.Code)
	}

	nodeID, _, err := st.EnrollNode(ctx, protocol.EnrollRequest{
		BootstrapToken: installTok,
		Hostname:       "web-01",
	})
	if err != nil {
		t.Fatal(err)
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
	for _, forbidden := range []string{"ca.crt", "--cacert"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("expected revoke.sh not to contain %q", forbidden)
		}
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
