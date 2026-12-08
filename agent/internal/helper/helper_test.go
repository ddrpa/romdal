package helper

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"romdal/agent/modules/cert"
	"romdal/agent/pkg/sdk"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
)

func setupTestHelperConfig(t *testing.T) (Config, string) {
	t.Helper()
	root := t.TempDir()
	policiesDir := filepath.Join(root, "policies.d")
	stagingDir := filepath.Join(root, "staging")
	rollbackDir := filepath.Join(root, "rollback")
	binDir := filepath.Join(root, "bin")
	challengeDir := filepath.Join(root, "www", "acme")
	sslDir := filepath.Join(root, "ssl")

	for _, d := range []string{policiesDir, stagingDir, rollbackDir, binDir, challengeDir, sslDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	siteYAML := "cert:\n  - domains:\n      - site-a.example.com\n" +
		"    challenge_dir: " + challengeDir + "\n" +
		"    file_mode: \"0644\"\n" +
		"    challenge_owner: root:www-data\n" +
		"    cert_dir: " + filepath.Join(sslDir, "site-a") + "\n" +
		"    cert_owner: root:nginx\n"
	if err := os.WriteFile(filepath.Join(policiesDir, "site-a.yaml"), []byte(siteYAML), 0600); err != nil {
		t.Fatal(err)
	}

	agentBin := filepath.Join(binDir, "romdal-agent")
	helperBin := filepath.Join(binDir, "romdal-helper")
	_ = os.WriteFile(agentBin, []byte("old-agent-v0.1.0"), 0755)
	_ = os.WriteFile(helperBin, []byte("old-helper-v0.1.0"), 0755)

	cfg := Config{
		PoliciesDir:        policiesDir,
		AllowedSignersPath: filepath.Join(root, "allowed_signers"),
		RollbackDir:        rollbackDir,
		PendingVerifyPath:  filepath.Join(root, "pending_verify.json"),
		ChallengesDir:      filepath.Join(root, "challenges"),
		StagingDir:         stagingDir,
		AgentBinPath:       agentBin,
		HelperBinPath:      helperBin,
		ChownFunc:         func(_ *os.File, _ string) error { return nil },
		NginxReloadRunner: func() error { return nil },
		PreflightRunner:   func(_, _ string) error { return nil },
		NowFunc:            time.Now,
		Logger:             logging.NewWithWriter("test-helper", io.Discard),
	}
	return cfg, root
}

func generateTestCertAndKey(t *testing.T, domains ...string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cn := ""
	if len(domains) > 0 {
		cn = domains[0]
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     domains,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return string(certPEM), string(keyPEM)
}

func generateTestCertCNOnly(t *testing.T, cn string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return string(certPEM), string(keyPEM)
}

func callIPC(cfg Config, action string, params any) protocol.IPCResponse {
	return callIPCWithTask(cfg, "task-1", action, params)
}

func callIPCWithTask(cfg Config, taskID, action string, params any) protocol.IPCResponse {
	var rawParams json.RawMessage
	if params != nil {
		b, _ := json.Marshal(params)
		rawParams = b
	}
	reqBytes, _ := json.Marshal(protocol.IPCRequest{
		RequestID:    "req-" + taskID,
		TaskID:       taskID,
		Action:       action,
		RemoteParams: rawParams,
	})
	return ExecuteIPC(cfg, bytes.NewReader(reqBytes))
}

func TestCapabilitiesAndCertMountCleanup(t *testing.T) {
	cfg, root := setupTestHelperConfig(t)

	// 1. sys.capabilities returns ONLY logical keys, never paths.
	capResp := callIPC(cfg, protocol.ActionSysCapabilities, nil)
	if !capResp.OK {
		t.Fatalf("sys.capabilities failed: %s %s", capResp.ErrorCode, capResp.ErrorMessage)
	}
	if strings.Contains(string(capResp.Data), root) {
		t.Fatalf("sys.capabilities leaked filesystem path: %s", string(capResp.Data))
	}
	var caps protocol.CapabilitiesResponse
	if err := json.Unmarshal(capResp.Data, &caps); err != nil {
		t.Fatal(err)
	}
	if len(caps.Resources["cert"]) != 1 || caps.Resources["cert"][0] != "site-a.example.com" {
		t.Fatalf("unexpected capabilities: %+v", caps.Resources)
	}

	// 2. Reject remote attempt to inject local challenge_dir or challenge_owner.
	illegalResp := callIPC(cfg, protocol.ActionCertChallengeMount, map[string]any{
		"domain":        "site-a.example.com",
		"file_name":     "token12345",
		"token_body":    "abc",
		"challenge_dir": "/etc/cron.d",
	})
	if illegalResp.OK || illegalResp.ErrorCode != protocol.ErrIllegalRemoteParam {
		t.Fatalf("expected ERR_ILLEGAL_REMOTE_PARAM, got %+v", illegalResp)
	}
	illegalOwnerResp := callIPC(cfg, protocol.ActionCertChallengeMount, map[string]any{
		"domain":          "site-a.example.com",
		"file_name":       "token12345",
		"token_body":      "abc",
		"challenge_owner": "root:root",
	})
	if illegalOwnerResp.OK || illegalOwnerResp.ErrorCode != protocol.ErrIllegalRemoteParam {
		t.Fatalf("expected ERR_ILLEGAL_REMOTE_PARAM for challenge_owner, got %+v", illegalOwnerResp)
	}

	// 3. Reject path traversal in file_name.
	travResp := callIPC(cfg, protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "site-a.example.com",
		"file_name":  "../evil",
		"token_body": "abc",
	})
	if travResp.OK || travResp.ErrorCode != protocol.ErrInvalidFilename {
		t.Fatalf("expected ERR_INVALID_FILENAME, got %+v", travResp)
	}

	// 4. Valid mount (verify challenge_owner is passed to ChownFunc).
	var mountOwners []string
	cfgMount := cfg
	cfgMount.ChownFunc = func(_ *os.File, owner string) error {
		mountOwners = append(mountOwners, owner)
		return nil
	}
	mountResp := callIPCWithTask(cfgMount, "task-mount-1", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "SITE-A.EXAMPLE.COM.",
		"file_name":  "acmeToken_01",
		"token_body": "key-auth-value",
	})
	if !mountResp.OK {
		t.Fatalf("mount failed: %+v", mountResp)
	}
	if len(mountOwners) != 1 || mountOwners[0] != "root:www-data" {
		t.Fatalf("expected challenge_owner root:www-data, got %v", mountOwners)
	}
	mountedPath := filepath.Join(root, "www", "acme", "acmeToken_01")
	got, err := os.ReadFile(mountedPath)
	if err != nil || string(got) != "key-auth-value" {
		t.Fatalf("mounted file mismatch: %v, %q", err, string(got))
	}
	ledgerPath := filepath.Join(cfgMount.ChallengesDir, "task-mount-1.json")
	if lfi, err := os.Stat(ledgerPath); err != nil || lfi.Mode().Perm() != 0600 {
		t.Fatalf("expected ledger file %s with mode 0600, err=%v", ledgerPath, err)
	}

	// 4b. Reject legacy domain+file_name and traversal mount_task_id on cleanup.
	legacyCleanup := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"domain":    "site-a.example.com",
		"file_name": "acmeToken_01",
	})
	if legacyCleanup.OK || legacyCleanup.ErrorCode != protocol.ErrInvalidRequest {
		t.Fatalf("expected ERR_INVALID_REQUEST for legacy cleanup params, got %+v", legacyCleanup)
	}
	travCleanup := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "../evil",
	})
	if travCleanup.OK || travCleanup.ErrorCode != protocol.ErrInvalidRequest {
		t.Fatalf("expected ERR_INVALID_REQUEST for traversal mount_task_id, got %+v", travCleanup)
	}

	// 4c. Unknown mount_task_id is idempotent and does not touch existing files.
	unknownCleanup := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-unknown-999",
	})
	if !unknownCleanup.OK {
		t.Fatalf("expected unknown mount_task_id cleanup to succeed idempotently, got %+v", unknownCleanup)
	}
	var unknownOut struct {
		MountTaskID string `json:"mount_task_id"`
		Removed     bool   `json:"removed"`
	}
	_ = json.Unmarshal(unknownCleanup.Data, &unknownOut)
	if unknownOut.MountTaskID != "task-unknown-999" || unknownOut.Removed {
		t.Fatalf("unexpected unknown cleanup output: %+v", unknownOut)
	}
	if _, err := os.Stat(mountedPath); err != nil {
		t.Fatalf("unknown cleanup must not remove mountedPath: %v", err)
	}

	// 5. Reject symlink on cleanup and preserve ledger record.
	symMount := callIPCWithTask(cfg, "task-sym-1", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "site-a.example.com",
		"file_name":  "symlink_01",
		"token_body": "temp",
	})
	if !symMount.OK {
		t.Fatalf("mount for symlink test failed: %+v", symMount)
	}
	symPath := filepath.Join(root, "www", "acme", "symlink_01")
	_ = os.Remove(symPath)
	if err := os.Symlink("/etc/passwd", symPath); err != nil {
		t.Fatal(err)
	}
	symCleanup := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-sym-1",
	})
	if symCleanup.OK || symCleanup.ErrorCode != protocol.ErrSymlinkRejected {
		t.Fatalf("expected ERR_SYMLINK_REJECTED, got %+v", symCleanup)
	}
	if _, err := os.Stat(filepath.Join(cfg.ChallengesDir, "task-sym-1.json")); err != nil {
		t.Fatalf("expected task-sym-1.json ledger to be preserved on symlink rejection: %v", err)
	}
	_ = os.Remove(symPath)
	_ = os.Remove(filepath.Join(cfg.ChallengesDir, "task-sym-1.json"))

	// 6. Valid cleanup removes both mounted file and ledger record; repeated cleanup is idempotent.
	cleanResp := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-mount-1",
	})
	if !cleanResp.OK {
		t.Fatalf("cleanup failed: %+v", cleanResp)
	}
	var cleanOut struct {
		MountTaskID string `json:"mount_task_id"`
		Domain      string `json:"domain"`
		Path        string `json:"path"`
		Removed     bool   `json:"removed"`
	}
	_ = json.Unmarshal(cleanResp.Data, &cleanOut)
	if cleanOut.MountTaskID != "task-mount-1" || cleanOut.Domain != "site-a.example.com" || cleanOut.Path != mountedPath || !cleanOut.Removed {
		t.Fatalf("unexpected cleanup output: %+v", cleanOut)
	}
	if _, err := os.Stat(mountedPath); !os.IsNotExist(err) {
		t.Fatalf("expected mounted file to be removed")
	}
	if _, err := os.Stat(ledgerPath); !os.IsNotExist(err) {
		t.Fatalf("expected ledger file to be removed")
	}

	repeatResp := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-mount-1",
	})
	if !repeatResp.OK {
		t.Fatalf("repeat cleanup failed: %+v", repeatResp)
	}
	var repeatOut struct {
		Removed bool `json:"removed"`
	}
	_ = json.Unmarshal(repeatResp.Data, &repeatOut)
	if repeatOut.Removed {
		t.Fatalf("expected repeat cleanup removed=false, got true")
	}
}

func TestCertChallengeCleanupOverlapAndPolicyRemoval(t *testing.T) {
	cfg, root := setupTestHelperConfig(t)

	// 1. Overlapping mounts targeting the same challenge path.
	m1 := callIPCWithTask(cfg, "task-ov-1", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "site-a.example.com",
		"file_name":  "sameToken01",
		"token_body": "v1",
	})
	m2 := callIPCWithTask(cfg, "task-ov-2", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "site-a.example.com",
		"file_name":  "sameToken01",
		"token_body": "v2",
	})
	if !m1.OK || !m2.OK {
		t.Fatalf("overlapping mounts failed: m1=%+v m2=%+v", m1, m2)
	}

	sharedPath := filepath.Join(root, "www", "acme", "sameToken01")
	c1 := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-ov-1",
	})
	if !c1.OK {
		t.Fatalf("cleanup 1 failed: %+v", c1)
	}
	var c1Out struct {
		Removed               bool `json:"removed"`
		RetainedByActiveMount bool `json:"retained_by_active_mount"`
	}
	_ = json.Unmarshal(c1.Data, &c1Out)
	if c1Out.Removed || !c1Out.RetainedByActiveMount {
		t.Fatalf("expected retained_by_active_mount=true and removed=false, got %+v", c1Out)
	}
	if _, err := os.Stat(sharedPath); err != nil {
		t.Fatalf("expected sharedPath to remain while task-ov-2 is active: %v", err)
	}

	c2 := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-ov-2",
	})
	if !c2.OK {
		t.Fatalf("cleanup 2 failed: %+v", c2)
	}
	var c2Out struct {
		Removed bool `json:"removed"`
	}
	_ = json.Unmarshal(c2.Data, &c2Out)
	if !c2Out.Removed {
		t.Fatalf("expected second cleanup to remove file, got %+v", c2Out)
	}
	if _, err := os.Stat(sharedPath); !os.IsNotExist(err) {
		t.Fatalf("expected sharedPath to be removed after final cleanup")
	}

	// 2. Cleanup succeeds even after the site policy is removed from policies.d.
	mPol := callIPCWithTask(cfg, "task-pol-1", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "site-a.example.com",
		"file_name":  "polToken_01",
		"token_body": "body",
	})
	if !mPol.OK {
		t.Fatalf("mount before policy removal failed: %+v", mPol)
	}
	if err := os.Remove(filepath.Join(cfg.PoliciesDir, "site-a.yaml")); err != nil {
		t.Fatal(err)
	}
	cPol := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-pol-1",
	})
	if !cPol.OK {
		t.Fatalf("cleanup after policy removal failed: %+v", cPol)
	}
	if _, err := os.Stat(filepath.Join(root, "www", "acme", "polToken_01")); !os.IsNotExist(err) {
		t.Fatalf("expected polToken_01 to be removed after policy deletion")
	}
}

func TestValidateFilenameBuiltInOnly(t *testing.T) {
	validCases := []string{
		"acmeToken_01",
		"12345678",
		"a",
		"fileauth.txt",
		"gsdv.txt",
		"E2F3A4B5C6D7E8F90123456789ABCDEF.txt",
		strings.Repeat("a", 128),
		strings.Repeat("a", 124) + ".txt",
	}
	for _, valid := range validCases {
		if err := ValidateFilename(valid); err != nil {
			t.Fatalf("expected valid filename %q to pass, got %v", valid, err)
		}
	}
	invalidCases := []string{
		"",
		".",
		"..",
		".txt",
		"..txt",
		".hidden.txt",
		"foo..txt",
		"foo.txt.txt",
		"shell.php",
		"shell.php.txt",
		"index.html",
		"xss.svg",
		".htaccess",
		"../evil",
		"../fileauth.txt",
		"a/b",
		"a/fileauth.txt",
		"fileauth.TXT",
		strings.Repeat("a", 129),
		strings.Repeat("a", 125) + ".txt",
	}
	for _, invalid := range invalidCases {
		if err := ValidateFilename(invalid); err == nil {
			t.Fatalf("expected invalid filename %q to be rejected", invalid)
		}
	}

	cfg, root := setupTestHelperConfig(t)
	overrideDir := filepath.Join(root, "www", "override")
	if err := os.MkdirAll(overrideDir, 0755); err != nil {
		t.Fatal(err)
	}
	overrideYAML := "cert:\n  - domains: [override.example.com]\n" +
		"    challenge_dir: " + overrideDir + "\n" +
		"    allowed_filename_regex: \".*\"\n" +
		"    cert_dir: " + filepath.Join(root, "ssl", "override") + "\n"
	if err := os.WriteFile(filepath.Join(cfg.PoliciesDir, "override.yaml"), []byte(overrideYAML), 0600); err != nil {
		t.Fatal(err)
	}

	resp := callIPC(cfg, protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "override.example.com",
		"file_name":  "index.html",
		"token_body": "evil",
	})
	if resp.OK || resp.ErrorCode != protocol.ErrInvalidFilename {
		t.Fatalf("expected ERR_INVALID_FILENAME even when policy sets allowed_filename_regex, got %+v", resp)
	}
}

func TestCertChallengeMountAndCleanupTxtExtension(t *testing.T) {
	cfg, root := setupTestHelperConfig(t)

	mountResp := callIPCWithTask(cfg, "task-txt-1", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "site-a.example.com",
		"file_name":  "fileauth.txt",
		"token_body": "20261208000000abcdef",
	})
	if !mountResp.OK {
		t.Fatalf("mount fileauth.txt failed: %+v", mountResp)
	}

	mountedPath := filepath.Join(root, "www", "acme", "fileauth.txt")
	got, err := os.ReadFile(mountedPath)
	if err != nil || string(got) != "20261208000000abcdef" {
		t.Fatalf("mounted file mismatch: %v, %q", err, string(got))
	}
	ledgerPath := filepath.Join(cfg.ChallengesDir, "task-txt-1.json")
	if lfi, err := os.Stat(ledgerPath); err != nil || lfi.Mode().Perm() != 0600 {
		t.Fatalf("expected ledger file %s with mode 0600, err=%v", ledgerPath, err)
	}

	cleanResp := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-txt-1",
	})
	if !cleanResp.OK {
		t.Fatalf("cleanup fileauth.txt failed: %+v", cleanResp)
	}
	var cleanOut struct {
		MountTaskID string `json:"mount_task_id"`
		Domain      string `json:"domain"`
		Path        string `json:"path"`
		Removed     bool   `json:"removed"`
	}
	if err := json.Unmarshal(cleanResp.Data, &cleanOut); err != nil {
		t.Fatal(err)
	}
	if cleanOut.MountTaskID != "task-txt-1" || cleanOut.Domain != "site-a.example.com" || cleanOut.Path != mountedPath || !cleanOut.Removed {
		t.Fatalf("unexpected cleanup output: %+v", cleanOut)
	}
	if _, err := os.Stat(mountedPath); !os.IsNotExist(err) {
		t.Fatalf("expected mounted fileauth.txt to be removed")
	}
	if _, err := os.Stat(ledgerPath); !os.IsNotExist(err) {
		t.Fatalf("expected ledger file to be removed")
	}
}

func TestCertDeployWithReloadAndAutoRollback(t *testing.T) {
	cfg, root := setupTestHelperConfig(t)
	cert1, key1 := generateTestCertAndKey(t, "site-a.example.com")
	cert2, key2 := generateTestCertAndKey(t, "site-a.example.com")
	cert3, key3 := generateTestCertAndKey(t, "site-a.example.com")
	cert4, key4 := generateTestCertAndKey(t, "site-a.example.com")

	certDir := filepath.Join(root, "ssl", "site-a")
	versionsDir := filepath.Join(certDir, "versions")
	currentLink := filepath.Join(versionsDir, "current")
	rootCertLink := filepath.Join(certDir, "fullchain.pem")
	rootKeyLink := filepath.Join(certDir, "privkey.pem")

	// 1. Reject mismatched cert & key and remote injection of local-only fields before touching disk or reloading.
	reloadCalls := 0
	cfgCount := cfg
	cfgCount.NginxReloadRunner = func() error {
		reloadCalls++
		return nil
	}
	mismatch := callIPC(cfgCount, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-a.example.com",
		"fullchain_pem":   cert1,
		"private_key_pem": key2,
	})
	if mismatch.OK || mismatch.ErrorCode != protocol.ErrCertKeyMismatch || reloadCalls != 0 {
		t.Fatalf("expected ERR_CERT_KEY_MISMATCH with 0 reload calls, got %+v (calls=%d)", mismatch, reloadCalls)
	}
	if _, err := os.Stat(versionsDir); !os.IsNotExist(err) {
		t.Fatalf("expected versionsDir not to exist on cert/key mismatch")
	}

	for _, illegalField := range []string{"domains", "cert_dir", "cert_owner"} {
		illegal := callIPC(cfgCount, protocol.ActionCertDeploy, map[string]any{
			"domain":          "site-a.example.com",
			"fullchain_pem":   cert1,
			"private_key_pem": key1,
			illegalField:      "/evil",
		})
		if illegal.OK || illegal.ErrorCode != protocol.ErrIllegalRemoteParam {
			t.Fatalf("expected ERR_ILLEGAL_REMOTE_PARAM for %s, got %+v", illegalField, illegal)
		}
	}

	// 2. First deploy fails on nginx reload -> auto-cleans versions/1, current, and root symlinks.
	cfgFailFirst := cfg
	cfgFailFirst.NginxReloadRunner = func() error {
		return errors.New("nginx -t failed: syntax error")
	}
	firstFail := callIPC(cfgFailFirst, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-a.example.com",
		"fullchain_pem":   cert1,
		"private_key_pem": key1,
	})
	if firstFail.OK || firstFail.ErrorCode != protocol.ErrNginxReloadFailed {
		t.Fatalf("expected ERR_NGINX_RELOAD_FAILED on first deploy reload failure, got %+v", firstFail)
	}
	for _, p := range []string{filepath.Join(versionsDir, "1"), currentLink, rootCertLink, rootKeyLink} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be rolled back/removed after initial reload failure, err=%v", p, err)
		}
	}

	// 3. Deploy v1, v2, v3 sequentially; verify reload invoked each time and all 3 versions retained.
	var deployChownPaths []string
	var deployChownOwners []string
	reloadCalls = 0
	cfgDeploy := cfg
	cfgDeploy.ChownFunc = func(f *os.File, owner string) error {
		deployChownPaths = append(deployChownPaths, f.Name())
		deployChownOwners = append(deployChownOwners, owner)
		return nil
	}
	cfgDeploy.NginxReloadRunner = func() error {
		reloadCalls++
		return nil
	}

	for _, p := range []struct {
		ver  int
		prev int
		cert string
		key  string
	}{
		{1, 0, cert1, key1},
		{2, 1, cert2, key2},
		{3, 2, cert3, key3},
	} {
		resp := callIPC(cfgDeploy, protocol.ActionCertDeploy, map[string]any{
			"domain":          "site-a.example.com",
			"fullchain_pem":   p.cert,
			"private_key_pem": p.key,
		})
		if !resp.OK {
			t.Fatalf("deploy v%d failed: %+v", p.ver, resp)
		}
		var out struct {
			Domain          string   `json:"domain"`
			MatchedDomains  []string `json:"matched_domains"`
			CertDir         string   `json:"cert_dir"`
			Version         int      `json:"version"`
			PreviousVersion int      `json:"previous_version"`
			CurrentLink     string   `json:"current_link"`
			VersionDir      string   `json:"version_dir"`
			CertPath        string   `json:"cert_path"`
			KeyPath         string   `json:"key_path"`
			Reloaded        bool     `json:"reloaded"`
		}
		if err := json.Unmarshal(resp.Data, &out); err != nil {
			t.Fatalf("unmarshal response v%d: %v", p.ver, err)
		}
		if out.Domain != "site-a.example.com" || len(out.MatchedDomains) != 1 || out.MatchedDomains[0] != "site-a.example.com" ||
			out.Version != p.ver || out.PreviousVersion != p.prev || out.CertDir != certDir || out.CurrentLink != currentLink ||
			out.VersionDir != filepath.Join(versionsDir, fmt.Sprintf("%d", p.ver)) || out.CertPath != rootCertLink || out.KeyPath != rootKeyLink || !out.Reloaded {
			t.Fatalf("unexpected deploy output for v%d: %+v", p.ver, out)
		}
	}
	if reloadCalls != 3 {
		t.Fatalf("expected 3 reload calls for 3 deploys, got %d", reloadCalls)
	}

	for _, o := range deployChownOwners {
		if o != "root:nginx" {
			t.Fatalf("expected cert_owner root:nginx, got %q", o)
		}
	}
	if len(deployChownPaths) == 0 {
		t.Fatal("expected ChownFunc to be invoked")
	}

	for _, p := range []struct {
		ver  int
		cert string
		key  string
	}{
		{1, cert1, key1},
		{2, cert2, key2},
		{3, cert3, key3},
	} {
		vDir := filepath.Join(versionsDir, fmt.Sprintf("%d", p.ver))
		vInfo, err := os.Stat(vDir)
		if err != nil || vInfo.Mode().Perm() != 0750 {
			t.Fatalf("expected version dir %s mode 0750, got %v (err=%v)", vDir, vInfo.Mode().Perm(), err)
		}
		gotC, _ := os.ReadFile(filepath.Join(vDir, "fullchain.pem"))
		gotK, _ := os.ReadFile(filepath.Join(vDir, "privkey.pem"))
		if string(gotC) != p.cert || string(gotK) != p.key {
			t.Fatalf("retained version %d content mismatch", p.ver)
		}
	}

	// 4. Subsequent deploy (v3 -> v4) fails on nginx reload -> rolls back current -> 3 and deletes failed v4.
	cfgFailNext := cfgDeploy
	cfgFailNext.NginxReloadRunner = func() error {
		return errors.New("nginx -t failed on v4")
	}
	failV4 := callIPC(cfgFailNext, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-a.example.com",
		"fullchain_pem":   cert4,
		"private_key_pem": key4,
	})
	if failV4.OK || failV4.ErrorCode != protocol.ErrNginxReloadFailed {
		t.Fatalf("expected ERR_NGINX_RELOAD_FAILED on v4 reload failure, got %+v", failV4)
	}
	if target, err := os.Readlink(currentLink); err != nil || target != "3" {
		t.Fatalf("expected versions/current -> 3 after rollback, got %q (err=%v)", target, err)
	}
	if got, _ := os.ReadFile(rootCertLink); string(got) != cert3 {
		t.Fatal("reading via root cert symlink did not return v3 cert after auto-rollback")
	}
	if _, err := os.Lstat(filepath.Join(versionsDir, "4")); !os.IsNotExist(err) {
		t.Fatalf("expected failed version 4 dir to be removed after rollback, err=%v", err)
	}

	// 5. Next successful deploy after rollback allocates version 4 and resolves to cert4.
	ok4 := callIPC(cfgDeploy, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-a.example.com",
		"fullchain_pem":   cert4,
		"private_key_pem": key4,
	})
	if !ok4.OK {
		t.Fatalf("deploy v4 after rollback failed: %+v", ok4)
	}
	if target, err := os.Readlink(currentLink); err != nil || target != "4" {
		t.Fatalf("expected versions/current -> 4, got %q (err=%v)", target, err)
	}
	if got, _ := os.ReadFile(rootCertLink); string(got) != cert4 {
		t.Fatal("expected root cert symlink to resolve to v4")
	}

	// 6. Removed IPC actions cert.rollback and nginx.reload return ERR_INVALID_REQUEST.
	for _, removed := range []string{"cert.rollback", "nginx.reload"} {
		resp := callIPC(cfg, removed, map[string]any{})
		if resp.OK || resp.ErrorCode != protocol.ErrInvalidRequest {
			t.Fatalf("expected ERR_INVALID_REQUEST for removed action %q, got %+v", removed, resp)
		}
	}
}

func TestCertDeployEdgeCasesAndConcurrency(t *testing.T) {
	cfg, root := setupTestHelperConfig(t)
	cert1, key1 := generateTestCertAndKey(t, "site-a.example.com", "site-reg.example.com", "site-tamper.example.com", "site-sym.example.com", "site-bad.example.com")
	cert2, key2 := generateTestCertAndKey(t, "site-a.example.com", "site-custom.example.com")

	// 1. Pre-existing regular file at root cert path is rejected before mutating versions/.
	regDir := filepath.Join(root, "ssl", "site-reg")
	if err := os.MkdirAll(regDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regDir, "fullchain.pem"), []byte("manual-cert"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.PoliciesDir, "site-reg.yaml"), []byte("cert:\n  - domains: [site-reg.example.com]\n    cert_dir: "+regDir+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	regResp := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-reg.example.com",
		"fullchain_pem":   cert1,
		"private_key_pem": key1,
	})
	if regResp.OK || regResp.ErrorCode != protocol.ErrSymlinkRejected {
		t.Fatalf("expected ERR_SYMLINK_REJECTED for pre-existing regular file, got %+v", regResp)
	}
	if entries, _ := os.ReadDir(filepath.Join(regDir, "versions")); len(entries) != 0 {
		t.Fatalf("expected no versions created when root file check fails, got %d entries", len(entries))
	}

	// 2. Tampered versions/current pointing outside or to non-existent version is rejected.
	tamperDir := filepath.Join(root, "ssl", "site-tamper")
	if err := os.MkdirAll(filepath.Join(tamperDir, "versions"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../etc", filepath.Join(tamperDir, "versions", "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.PoliciesDir, "site-tamper.yaml"), []byte("cert:\n  - domains: [site-tamper.example.com]\n    cert_dir: "+tamperDir+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tamperResp := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-tamper.example.com",
		"fullchain_pem":   cert1,
		"private_key_pem": key1,
	})
	if tamperResp.OK || tamperResp.ErrorCode != protocol.ErrSymlinkRejected {
		t.Fatalf("expected ERR_SYMLINK_REJECTED for tampered current symlink, got %+v", tamperResp)
	}

	// 3. cert_dir as symlink is rejected.
	symTarget := filepath.Join(root, "ssl", "real-target")
	symCertDir := filepath.Join(root, "ssl", "site-sym")
	_ = os.MkdirAll(symTarget, 0755)
	if err := os.Symlink(symTarget, symCertDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.PoliciesDir, "site-sym.yaml"), []byte("cert:\n  - domains: [site-sym.example.com]\n    cert_dir: "+symCertDir+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	symResp := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-sym.example.com",
		"fullchain_pem":   cert1,
		"private_key_pem": key1,
	})
	if symResp.OK || symResp.ErrorCode != protocol.ErrSymlinkRejected {
		t.Fatalf("expected ERR_SYMLINK_REJECTED for symlink cert_dir, got %+v", symResp)
	}

	// 4. Deploy without cert_owner uses 0755 dir mode and fixed filenames (fullchain.pem / privkey.pem).
	customDir := filepath.Join(root, "ssl", "site-custom")
	if err := os.WriteFile(filepath.Join(cfg.PoliciesDir, "site-custom.yaml"), []byte("cert:\n  - domains: [site-custom.example.com]\n    cert_dir: "+customDir+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	customResp := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-custom.example.com",
		"fullchain_pem":   cert2,
		"private_key_pem": key2,
	})
	if !customResp.OK {
		t.Fatalf("deploy without cert_owner failed: %+v", customResp)
	}
	v1Info, err := os.Stat(filepath.Join(customDir, "versions", "1"))
	if err != nil || v1Info.Mode().Perm() != 0755 {
		t.Fatalf("expected 0755 version dir when cert_owner is empty, got %v (err=%v)", v1Info.Mode().Perm(), err)
	}
	if got, _ := os.ReadFile(filepath.Join(customDir, "fullchain.pem")); string(got) != cert2 {
		t.Fatal("fixed fullchain.pem symlink read mismatch")
	}
	if got, _ := os.ReadFile(filepath.Join(customDir, "privkey.pem")); string(got) != key2 {
		t.Fatal("fixed privkey.pem symlink read mismatch")
	}

	// 5. Concurrent deploys serialize via flock and produce sequential versions 1..5.
	const workers = 5
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, k := cert1, key1
			if idx%2 == 1 {
				c, k = cert2, key2
			}
			resp := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
				"domain":          "site-a.example.com",
				"fullchain_pem":   c,
				"private_key_pem": k,
			})
			if !resp.OK {
				errs <- fmt.Errorf("worker %d failed: %s %s", idx, resp.ErrorCode, resp.ErrorMessage)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	siteADir := filepath.Join(root, "ssl", "site-a", "versions")
	for v := 1; v <= workers; v++ {
		if _, err := os.Stat(filepath.Join(siteADir, fmt.Sprintf("%d", v), "fullchain.pem")); err != nil {
			t.Fatalf("expected concurrent version %d to exist: %v", v, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(siteADir, "current")); err != nil || target != fmt.Sprintf("%d", workers) {
		t.Fatalf("expected versions/current -> %d after concurrent deploys, got %q (err=%v)", workers, target, err)
	}
}

func buildSignedBundle(t *testing.T, cfg Config, ver string, agentContent, helperContent string) (string, string, string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}

	keyDir := t.TempDir()
	privKey := filepath.Join(keyDir, "rel_ed25519")
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", privKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen failed: %v\n%s", err, string(out))
	}
	pubBytes, _ := os.ReadFile(privKey + ".pub")
	if err := os.WriteFile(cfg.AllowedSignersPath, []byte("ops@romdal namespaces=\"romdal-release\" "+string(pubBytes)), 0600); err != nil {
		t.Fatal(err)
	}

	files := map[string]string{}
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	addFile := func(name string, data []byte) {
		sum := sha256.Sum256(data)
		files[name] = hex.EncodeToString(sum[:])
		_ = tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0755,
			Size: int64(len(data)),
		})
		_, _ = tw.Write(data)
	}
	addFile("romdal-agent", []byte(agentContent))
	addFile("romdal-helper", []byte(helperContent))

	_ = tw.Close()
	_ = gzw.Close()

	bundleBytes := buf.Bytes()
	bundleSum := sha256.Sum256(bundleBytes)
	manifest := protocol.ReleaseManifest{
		Version:      ver,
		BundleSHA256: hex.EncodeToString(bundleSum[:]),
		Files:        files,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")

	bundleName := "bundle.tar.gz"
	manifestName := "manifest.json"
	sigName := "manifest.json.sig"

	if err := os.WriteFile(filepath.Join(cfg.StagingDir, bundleName), bundleBytes, 0600); err != nil {
		t.Fatal(err)
	}
	manifestStage := filepath.Join(cfg.StagingDir, manifestName)
	_ = os.Remove(manifestStage + ".sig")
	if err := os.WriteFile(manifestStage, manifestBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-f", privKey, "-n", "romdal-release", manifestStage).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign failed: %v\n%s", err, string(out))
	}
	return bundleName, manifestName, sigName
}

func TestSelfUpdateVerifyAndRollback(t *testing.T) {
	cfg, _ := setupTestHelperConfig(t)
	bundleName, manifestName, sigName := buildSignedBundle(t, cfg, "0.2.0", "new-agent-v0.2.0", "new-helper-v0.2.0")

	// 1. Downgrade rejected (version 0.0.1 < 0.1.0).
	bDown, mDown, sDown := buildSignedBundle(t, cfg, "0.0.1", "old", "old")
	downResp := callIPC(cfg, protocol.ActionSysSelfUpdate, protocol.SelfUpdateIPCParams{
		BundleFile:   bDown,
		ManifestFile: mDown,
		SigFile:      sDown,
	})
	if downResp.OK || downResp.ErrorCode != protocol.ErrDowngradeRejected {
		t.Fatalf("expected ERR_DOWNGRADE_REJECTED, got %+v", downResp)
	}

	// Re-write 0.2.0 signer & files (since buildSignedBundle overwrote allowed_signers).
	bundleName, manifestName, sigName = buildSignedBundle(t, cfg, "0.2.0", "new-agent-v0.2.0", "new-helper-v0.2.0")

	// 2. Preflight failure aborts update cleanly without touching binaries.
	cfgPreflightFail := cfg
	cfgPreflightFail.PreflightRunner = func(_, _ string) error { return errors.New("broken config") }
	preResp := callIPC(cfgPreflightFail, protocol.ActionSysSelfUpdate, protocol.SelfUpdateIPCParams{
		BundleFile:   bundleName,
		ManifestFile: manifestName,
		SigFile:      sigName,
	})
	if preResp.OK || preResp.ErrorCode != protocol.ErrPreflightFailed {
		t.Fatalf("expected ERR_PREFLIGHT_FAILED, got %+v", preResp)
	}
	gotAgent, _ := os.ReadFile(cfg.AgentBinPath)
	if string(gotAgent) != "old-agent-v0.1.0" {
		t.Fatalf("binary modified despite preflight failure")
	}

	// 3. Valid self-update succeeds and creates pending_verify.json.
	updResp := callIPC(cfg, protocol.ActionSysSelfUpdate, protocol.SelfUpdateIPCParams{
		BundleFile:   bundleName,
		ManifestFile: manifestName,
		SigFile:      sigName,
	})
	if !updResp.OK {
		t.Fatalf("self-update failed: %+v", updResp)
	}
	gotAgent, _ = os.ReadFile(cfg.AgentBinPath)
	if string(gotAgent) != "new-agent-v0.2.0" {
		t.Fatalf("expected new agent binary, got %q", string(gotAgent))
	}
	if _, err := os.Stat(cfg.PendingVerifyPath); err != nil {
		t.Fatalf("expected pending_verify.json to exist: %v", err)
	}

	// 4. Unhealthy VerifyHealth fails without mutating boot_attempts; romdal-boot-guard.sh owns attempt counting & rollback.
	badPolicy := filepath.Join(cfg.PoliciesDir, "broken.yaml")
	_ = os.WriteFile(badPolicy, []byte("invalid: [yaml"), 0600)
	vhFail := callIPC(cfg, protocol.ActionSysVerifyHealth, nil)
	if vhFail.OK {
		t.Fatalf("expected verify_health to fail on broken policy")
	}
	pvData, err := os.ReadFile(cfg.PendingVerifyPath)
	if err != nil {
		t.Fatalf("expected pending_verify.json to remain after failed verify_health: %v", err)
	}
	var pvState PendingVerifyState
	if err := json.Unmarshal(pvData, &pvState); err != nil || pvState.BootAttempts != 0 {
		t.Fatalf("expected VerifyHealth not to mutate boot_attempts, got %+v err=%v", pvState, err)
	}
	_ = os.Remove(badPolicy)

	// Simulate 3 failed boot guard runs (0->1->2->3) then 4th run triggers rollback!
	guardScript := filepath.Clean("../../../deploy/scripts/romdal-boot-guard.sh")
	for attempt := 1; attempt <= 4; attempt++ {
		cmd := exec.Command("/bin/sh", guardScript)
		cmd.Env = append(os.Environ(),
			"ROMDAL_PENDING_VERIFY="+cfg.PendingVerifyPath,
			"ROMDAL_ROLLBACK_DIR="+cfg.RollbackDir,
			"ROMDAL_AGENT_BIN="+cfg.AgentBinPath,
			"ROMDAL_HELPER_BIN="+cfg.HelperBinPath,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("boot guard attempt %d failed: %v\n%s", attempt, err, string(out))
		}
		if attempt < 4 {
			if _, err := os.Stat(cfg.PendingVerifyPath); err != nil {
				t.Fatalf("expected pending_verify.json to still exist on attempt %d: %v", attempt, err)
			}
		}
	}

	// Verify binaries rolled back to v0.1.0 and pending_verify.json removed.
	gotAgentAfterRB, _ := os.ReadFile(cfg.AgentBinPath)
	if string(gotAgentAfterRB) != "old-agent-v0.1.0" {
		t.Fatalf("expected rollback to old-agent-v0.1.0, got %q", string(gotAgentAfterRB))
	}
	if _, err := os.Stat(cfg.PendingVerifyPath); !os.IsNotExist(err) {
		t.Fatal("expected pending_verify.json to be removed after rollback")
	}

	// 5. Re-apply update and verify healthy commit removes pending_verify.json.
	updResp2 := callIPC(cfg, protocol.ActionSysSelfUpdate, protocol.SelfUpdateIPCParams{
		BundleFile:   bundleName,
		ManifestFile: manifestName,
		SigFile:      sigName,
	})
	if !updResp2.OK {
		t.Fatalf("re-update failed: %+v", updResp2)
	}
	vhOK := callIPC(cfg, protocol.ActionSysVerifyHealth, nil)
	if !vhOK.OK {
		t.Fatalf("verify_health healthy failed: %+v", vhOK)
	}
	if _, err := os.Stat(cfg.PendingVerifyPath); !os.IsNotExist(err) {
		t.Fatal("expected pending_verify.json to be committed and removed")
	}
}

func TestDeployExampleSitePolicies(t *testing.T) {
	cases := []struct {
		name          string
		rel           string
		wantCertOwner string
		wantChalOwner string
		wantFileMode  os.FileMode
	}{
		{
			name:          "minimal",
			rel:           "../../../deploy/examples/minimal/site-example.yaml",
			wantCertOwner: "",
			wantChalOwner: "",
			wantFileMode:  0,
		},
		{
			name:          "full",
			rel:           "../../../deploy/examples/full/site-example.yaml",
			wantCertOwner: "root:nginx",
			wantChalOwner: "root:nginx",
			wantFileMode:  0644,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Clean(tc.rel))
			if err != nil {
				t.Fatalf("read %s: %v", tc.rel, err)
			}
			tmp := t.TempDir()
			polDir := filepath.Join(tmp, "policies.d")
			if err := os.MkdirAll(polDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(polDir, "site-example.yaml"), raw, 0600); err != nil {
				t.Fatal(err)
			}

			ps, err := LoadPolicies(Config{PoliciesDir: polDir})
			if err != nil {
				t.Fatalf("LoadPolicies(%s): %v", tc.rel, err)
			}

			mountRaw, _ := json.Marshal(map[string]any{
				"domain":     "www.example.com",
				"file_name":  "acme-token-01",
				"token_body": "acme-token-01.thumbprint",
			})
			mountParams, resolvedDomain, err := sdk.Assemble[cert.ChallengeMountParams](mountRaw, func(key string) (map[string]any, error) {
				fields, _, lerr := ps.LookupCert(key)
				return fields, lerr
			})
			if err != nil || resolvedDomain != "www.example.com" {
				t.Fatalf("Assemble[ChallengeMountParams] failed: domain=%q err=%v", resolvedDomain, err)
			}
			if mountParams.ChallengeOwner != tc.wantChalOwner || mountParams.FileMode != tc.wantFileMode {
				t.Fatalf("unexpected mount params: %+v", mountParams)
			}

			deployRaw, _ := json.Marshal(map[string]any{
				"domain":          "example.com",
				"fullchain_pem":   "cert-pem",
				"private_key_pem": "key-pem",
			})
			deployParams, _, err := sdk.Assemble[cert.CertDeployParams](deployRaw, func(key string) (map[string]any, error) {
				fields, _, lerr := ps.LookupCert(key)
				return fields, lerr
			})
			if err != nil {
				t.Fatalf("Assemble[CertDeployParams] failed: %v", err)
			}
			if deployParams.CertDir != "/etc/nginx/ssl/example.com" ||
				len(deployParams.Domains) != 2 ||
				deployParams.CertOwner != tc.wantCertOwner {
				t.Fatalf("unexpected deploy params: %+v", deployParams)
			}

			cleanRaw, _ := json.Marshal(map[string]any{
				"mount_task_id": "task-0123456789abcdef",
			})
			if _, err := sdk.ParseRemoteParams[cert.ChallengeCleanupParams](cleanRaw); err != nil {
				t.Fatalf("ParseRemoteParams[ChallengeCleanupParams] failed: %v", err)
			}
		})
	}
}

func TestCertMultiDomainWildcardAndConflicts(t *testing.T) {
	cfg, root := setupTestHelperConfig(t)
	sanDir := filepath.Join(root, "ssl", "san-site")
	sanChal := filepath.Join(root, "www", "san")
	wildDir := filepath.Join(root, "ssl", "wild-site")
	wildChal := filepath.Join(root, "www", "wild")
	apiDir := filepath.Join(root, "ssl", "api-site")
	apiChal := filepath.Join(root, "www", "api")
	for _, d := range []string{sanChal, wildChal, apiChal} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	multiYAML := "cert:\n" +
		"  - domains: [Example.COM., www.example.com]\n" +
		"    challenge_dir: " + sanChal + "\n" +
		"    cert_dir: " + sanDir + "\n" +
		"  - domains: [\"*.wild.example.com\"]\n" +
		"    challenge_dir: " + wildChal + "\n" +
		"    cert_dir: " + wildDir + "\n" +
		"  - domains: [api.wild.example.com]\n" +
		"    challenge_dir: " + apiChal + "\n" +
		"    cert_dir: " + apiDir + "\n"
	if err := os.WriteFile(filepath.Join(cfg.PoliciesDir, "multi.yaml"), []byte(multiYAML), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Multi-domain SAN: mount via www.example.com, deploy via example.com.
	mResp := callIPCWithTask(cfg, "task-multi-san", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "www.example.com",
		"file_name":  "token_01",
		"token_body": "body",
	})
	if !mResp.OK {
		t.Fatalf("multi-domain mount failed: %+v", mResp)
	}
	if _, err := os.Stat(filepath.Join(sanChal, "token_01")); err != nil {
		t.Fatalf("expected challenge in sanChal: %v", err)
	}

	sanCert, sanKey := generateTestCertAndKey(t, "example.com", "www.example.com", "m.example.com")
	dResp := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "example.com",
		"fullchain_pem":   sanCert,
		"private_key_pem": sanKey,
	})
	if !dResp.OK {
		t.Fatalf("superset SAN deploy failed: %+v", dResp)
	}

	// 2. Exact policy beats wildcard policy: api.wild.example.com -> apiChal, blog.wild.example.com -> wildChal.
	apiResp := callIPCWithTask(cfg, "task-multi-api", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "api.wild.example.com",
		"file_name":  "token_api",
		"token_body": "api",
	})
	if !apiResp.OK {
		t.Fatalf("exact precedence mount failed: %+v", apiResp)
	}
	if _, err := os.Stat(filepath.Join(apiChal, "token_api")); err != nil {
		t.Fatalf("expected api.wild.example.com to hit apiChal: %v", err)
	}

	blogResp := callIPCWithTask(cfg, "task-multi-blog", protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "blog.wild.example.com",
		"file_name":  "token_blog",
		"token_body": "blog",
	})
	if !blogResp.OK {
		t.Fatalf("wildcard fallback mount failed: %+v", blogResp)
	}
	if _, err := os.Stat(filepath.Join(wildChal, "token_blog")); err != nil {
		t.Fatalf("expected blog.wild.example.com to hit wildChal: %v", err)
	}

	// 3. Multi-level subdomain does not match single-level wildcard.
	deepResp := callIPC(cfg, protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "a.b.wild.example.com",
		"file_name":  "token_deep",
		"token_body": "deep",
	})
	if deepResp.OK || deepResp.ErrorCode != protocol.ErrPolicyNotFound {
		t.Fatalf("expected ERR_POLICY_NOT_FOUND for a.b.wild.example.com, got %+v", deepResp)
	}

	// 4. Literal wildcard is rejected for HTTP challenge mount; legacy cleanup params rejected.
	wcMount := callIPC(cfg, protocol.ActionCertChallengeMount, map[string]any{
		"domain":     "*.wild.example.com",
		"file_name":  "token_wc",
		"token_body": "wc",
	})
	if wcMount.OK || wcMount.ErrorCode != protocol.ErrInvalidRequest {
		t.Fatalf("expected ERR_INVALID_REQUEST for wildcard challenge mount, got %+v", wcMount)
	}
	wcClean := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"domain":    "*.wild.example.com",
		"file_name": "token_wc",
	})
	if wcClean.OK || wcClean.ErrorCode != protocol.ErrInvalidRequest {
		t.Fatalf("expected ERR_INVALID_REQUEST for legacy challenge cleanup, got %+v", wcClean)
	}
	if cResp := callIPC(cfg, protocol.ActionCertChallengeCleanup, map[string]any{
		"mount_task_id": "task-multi-san",
	}); !cResp.OK {
		t.Fatalf("cleanup of task-multi-san failed: %+v", cResp)
	}

	// 5. Wildcard SAN cert deployed to both wildcard policy and exact subdomain policy passes.
	wildCert, wildKey := generateTestCertAndKey(t, "*.wild.example.com")
	if r := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "*.wild.example.com",
		"fullchain_pem":   wildCert,
		"private_key_pem": wildKey,
	}); !r.OK {
		t.Fatalf("wildcard cert deploy to wildcard policy failed: %+v", r)
	}
	if r := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "api.wild.example.com",
		"fullchain_pem":   wildCert,
		"private_key_pem": wildKey,
	}); !r.OK {
		t.Fatalf("wildcard cert deploy to exact subdomain policy failed: %+v", r)
	}

	// 6. SAN mismatch checks: partial SAN, wrong domain, exact cert on wildcard policy, CN-only cert.
	partialCert, partialKey := generateTestCertAndKey(t, "example.com")
	if r := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "example.com",
		"fullchain_pem":   partialCert,
		"private_key_pem": partialKey,
	}); r.OK || r.ErrorCode != protocol.ErrCertDomainMismatch {
		t.Fatalf("expected ERR_CERT_DOMAIN_MISMATCH for partial SAN, got %+v", r)
	}

	otherCert, otherKey := generateTestCertAndKey(t, "evil.example.net")
	if r := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-a.example.com",
		"fullchain_pem":   otherCert,
		"private_key_pem": otherKey,
	}); r.OK || r.ErrorCode != protocol.ErrCertDomainMismatch {
		t.Fatalf("expected ERR_CERT_DOMAIN_MISMATCH for wrong domain, got %+v", r)
	}

	exactSubCert, exactSubKey := generateTestCertAndKey(t, "blog.wild.example.com")
	if r := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "*.wild.example.com",
		"fullchain_pem":   exactSubCert,
		"private_key_pem": exactSubKey,
	}); r.OK || r.ErrorCode != protocol.ErrCertDomainMismatch {
		t.Fatalf("expected ERR_CERT_DOMAIN_MISMATCH for exact cert on wildcard policy, got %+v", r)
	}

	cnOnlyCert, cnOnlyKey := generateTestCertCNOnly(t, "site-a.example.com")
	if r := callIPC(cfg, protocol.ActionCertDeploy, map[string]any{
		"domain":          "site-a.example.com",
		"fullchain_pem":   cnOnlyCert,
		"private_key_pem": cnOnlyKey,
	}); r.OK || r.ErrorCode != protocol.ErrCertDomainMismatch {
		t.Fatalf("expected ERR_CERT_DOMAIN_MISMATCH for CN-only cert, got %+v", r)
	}

	// 7. Duplicate domain across policy files fails LoadPolicies.
	dupFile := filepath.Join(cfg.PoliciesDir, "dup.yaml")
	if err := os.WriteFile(dupFile, []byte("cert:\n  - domains: [WWW.EXAMPLE.COM]\n    cert_dir: "+filepath.Join(root, "ssl", "dup")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicies(cfg); err == nil {
		t.Fatal("expected LoadPolicies to reject duplicate domain across files")
	}
	_ = os.Remove(dupFile)
}
