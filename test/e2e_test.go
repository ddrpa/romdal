package test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"romdal/pkg/protocol"
)

func TestEndToEndBinariesOverHTTPS(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}

	controlBin := filepath.Join(binDir, "romdal-control")
	agentBin := filepath.Join(binDir, "romdal-agent")
	helperBin := filepath.Join(binDir, "romdal-helper")

	for _, b := range []struct {
		out string
		pkg string
	}{
		{controlBin, "../control/cmd/romdal-control"},
		{agentBin, "../agent/cmd/romdal-agent"},
		{helperBin, "../agent/cmd/romdal-helper"},
	} {
		cmd := exec.Command("go", "build", "-o", b.out, b.pkg)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", b.pkg, err, string(out))
		}
	}

	// Verify romdal-helper rejects CLI args in IPC mode.
	badHelper := exec.Command(helperBin, "--unexpected-arg")
	if err := badHelper.Run(); err == nil {
		t.Fatal("expected romdal-helper to reject unexpected CLI args")
	}

	// 1. Start mock webhook receiver verifying HMAC-SHA256.
	whSecret := "e2e-webhook-secret"
	var whMu sync.Mutex
	var whEvents []string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Romdal-Timestamp")
		sig := r.Header.Get("X-Romdal-Signature")
		mac := hmac.New(sha256.New, []byte(whSecret))
		mac.Write([]byte(ts + "."))
		mac.Write(body)
		expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(expected), []byte(sig)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		whMu.Lock()
		whEvents = append(whEvents, r.Header.Get("X-Romdal-Event-Type"))
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// 2. Generate self-signed TLS cert for romdal-control.
	tlsCertPath, tlsKeyPath := generateTLSCert(t, root)
	caBytes, _ := os.ReadFile(tlsCertPath)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caBytes)
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}

	// Pick free port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	adminKey := "e2e-admin-secret"
	dbPath := filepath.Join(root, "romdal.db")
	baseURL := "https://" + addr
	signersPath := filepath.Join(root, "allowed_signers")
	_ = os.WriteFile(signersPath, []byte("ops@romdal namespaces=\"romdal-release\" ssh-ed25519 AAAA\n"), 0600)
	ctrlCmd := exec.Command(controlBin,
		"--listen", addr,
		"--db", dbPath,
		"--admin-key", adminKey,
		"--webhook-url", whSrv.URL,
		"--webhook-secret", whSecret,
		"--tls-cert", tlsCertPath,
		"--tls-key", tlsKeyPath,
		"--public-url", baseURL,
		"--allowed-signers-file", signersPath,
		"--ca-cert-file", tlsCertPath,
	)
	if err := ctrlCmd.Start(); err != nil {
		t.Fatalf("start romdal-control: %v", err)
	}
	defer func() {
		_ = ctrlCmd.Process.Signal(os.Interrupt)
		_ = ctrlCmd.Wait()
	}()

	waitForHealth(t, httpClient, baseURL+"/healthz")

	// 3. Create bootstrap token via Northbound API (with required policies).
	bootBody := `{"ttl_seconds":120,"config":{"enabled_actions":["cert.challenge.mount","cert.deploy","cert.challenge.cleanup"],"policies":{"e2e":{"cert":[{"domains":["e2e.example.com"],"challenge_dir":"/var/www/e2e"}]}}}}`
	tokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/bootstrap-tokens", strings.NewReader(bootBody))
	tokReq.Header.Set("Authorization", "Bearer "+adminKey)
	tokResp, err := httpClient.Do(tokReq)
	if err != nil || tokResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bootstrap token failed: err=%v resp=%+v", err, tokResp)
	}
	var tokData struct {
		BootstrapToken string `json:"bootstrap_token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokData)
	tokResp.Body.Close()

	// 4. Create rootless test helper shim script (implements IPC JSON protocol on stdin/stdout).
	shimHelper := filepath.Join(root, "shim-helper.sh")
	shimScript := `#!/bin/sh
req="$(cat)"
action="$(printf '%s' "$req" | sed -n 's/.*"action":"\([^"]*\)".*/\1/p')"
req_id="$(printf '%s' "$req" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')"
case "$action" in
  sys.verify_health)
    printf '{"request_id":"%s","ok":true,"data":{"healthy":true,"version":"0.1.0"},"duration_ms":1}\n' "$req_id"
    ;;
  sys.capabilities)
    printf '{"request_id":"%s","ok":true,"data":{"resources":{"cert":["e2e.example.com"]}},"duration_ms":1}\n' "$req_id"
    ;;
  cert.challenge.mount|cert.deploy|cert.challenge.cleanup)
    printf '{"request_id":"%s","ok":true,"data":{"domain":"e2e.example.com"},"duration_ms":1}\n' "$req_id"
    ;;
  *)
    printf '{"request_id":"%s","ok":false,"error_code":"ERR_INVALID_REQUEST","error_message":"unknown action"}\n' "$req_id"
    exit 1
    ;;
esac
`
	if err := os.WriteFile(shimHelper, []byte(shimScript), 0755); err != nil {
		t.Fatal(err)
	}

	// 5. Write agent.yaml and run `romdal-agent enroll`.
	stateDir := filepath.Join(root, "agent-state")
	agentCfgPath := filepath.Join(root, "agent.yaml")
	agentYAML := fmt.Sprintf(`control_url: "%s"
ca_cert_path: "%s"
enabled_actions:
  - cert.challenge.mount
  - cert.deploy
  - cert.challenge.cleanup
state_dir: "%s"
helper_bin_path: "%s"
use_sudo: false
cruise_interval: 1h
burst_ttl: 1h
`, baseURL, tlsCertPath, stateDir, shimHelper)
	if err := os.WriteFile(agentCfgPath, []byte(agentYAML), 0644); err != nil {
		t.Fatal(err)
	}

	enrollOut, err := exec.Command(agentBin, "enroll", "--config", agentCfgPath, "--token", tokData.BootstrapToken).CombinedOutput()
	if err != nil {
		t.Fatalf("romdal-agent enroll failed: %v\n%s", err, string(enrollOut))
	}
	parts := strings.Split(strings.TrimSpace(string(enrollOut)), "node_id=")
	if len(parts) != 2 {
		t.Fatalf("unexpected enroll output: %q", string(enrollOut))
	}
	nodeID := strings.TrimSpace(parts[1])

	// First pulse registers capabilities with control plane.
	if out, err := exec.Command(agentBin, "--config", agentCfgPath).CombinedOutput(); err != nil {
		t.Fatalf("first agent pulse failed: %v\n%s", err, string(out))
	}

	// 5b. Verify GET /api/v1/nodes?domain=e2e.example.com discovers the enrolled node.
	discReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/nodes?domain=e2e.example.com", nil)
	discReq.Header.Set("Authorization", "Bearer "+adminKey)
	discResp, err := httpClient.Do(discReq)
	if err != nil || discResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes?domain=e2e.example.com failed: err=%v resp=%+v", err, discResp)
	}
	var discBody struct {
		Nodes []struct {
			NodeID string `json:"node_id"`
		} `json:"nodes"`
	}
	_ = json.NewDecoder(discResp.Body).Decode(&discBody)
	discResp.Body.Close()
	if len(discBody.Nodes) != 1 || discBody.Nodes[0].NodeID != nodeID {
		t.Fatalf("expected domain discovery to return [%s], got %+v", nodeID, discBody.Nodes)
	}

	// 6. Submit cert.challenge.mount task with auto_burst=true.
	taskPayload, _ := json.Marshal(map[string]any{
		"node_id":    nodeID,
		"task_type":  protocol.ActionCertChallengeMount,
		"auto_burst": true,
		"remote_params": map[string]any{
			"domain":     "e2e.example.com",
			"file_name":  "token12345",
			"token_body": "abc",
		},
	})
	tReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/tasks", bytes.NewReader(taskPayload))
	tReq.Header.Set("Authorization", "Bearer "+adminKey)
	tReq.Header.Set("Content-Type", "application/json")
	tResp, err := httpClient.Do(tReq)
	if err != nil || tResp.StatusCode != http.StatusCreated {
		t.Fatalf("submit task failed: err=%v resp=%+v", err, tResp)
	}
	var taskOut struct {
		Task struct {
			TaskID string `json:"task_id"`
		} `json:"task"`
	}
	_ = json.NewDecoder(tResp.Body).Decode(&taskOut)
	tResp.Body.Close()

	// Reset next_poll_at in state.db to trigger next poll immediately, then run 2 pulses (sys.mode + cert.challenge.mount).
	statePath := filepath.Join(stateDir, "state.db")
	stBytes, _ := os.ReadFile(statePath)
	var stMap map[string]any
	_ = json.Unmarshal(stBytes, &stMap)
	stMap["next_poll_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	patched, _ := json.Marshal(stMap)
	_ = os.WriteFile(statePath, patched, 0600)

	for i := 0; i < 2; i++ {
		if out, err := exec.Command(agentBin, "--config", agentCfgPath).CombinedOutput(); err != nil {
			t.Fatalf("agent pulse %d failed: %v\n%s", i+1, err, string(out))
		}
	}

	// Verify task reached ACKED via Northbound API.
	getReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/tasks/"+taskOut.Task.TaskID, nil)
	getReq.Header.Set("Authorization", "Bearer "+adminKey)
	getResp, err := httpClient.Do(getReq)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("get task failed: err=%v resp=%+v", err, getResp)
	}
	var gotTask struct {
		Status protocol.TaskStatus `json:"status"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&gotTask)
	getResp.Body.Close()
	if gotTask.Status != protocol.TaskStatusAcked {
		t.Fatalf("expected task status ACKED, got %s", gotTask.Status)
	}

	// 7. Wait briefly for webhook dispatcher (runs every 2s) and verify signed events arrived.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		whMu.Lock()
		n := len(whEvents)
		whMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	whMu.Lock()
	evCount := len(whEvents)
	whMu.Unlock()
	if evCount < 2 {
		t.Fatalf("expected at least 2 HMAC-verified webhook events, got %d (%v)", evCount, whEvents)
	}

	// 8. Revoke node and verify agent pulse fails with 401.
	revReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/nodes/"+nodeID+"/revoke", nil)
	revReq.Header.Set("Authorization", "Bearer "+adminKey)
	revResp, err := httpClient.Do(revReq)
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed: %v", err)
	}
	revResp.Body.Close()

	if out, err := exec.Command(agentBin, "--config", agentCfgPath).CombinedOutput(); err == nil {
		t.Fatalf("expected agent pulse to fail after revoke, output=%s", string(out))
	}
}

func TestEndToEndDebugModeOverHTTP(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}

	controlBin := filepath.Join(binDir, "romdal-control")
	agentBin := filepath.Join(binDir, "romdal-agent")
	for _, b := range []struct {
		out string
		pkg string
	}{
		{controlBin, "../control/cmd/romdal-control"},
		{agentBin, "../agent/cmd/romdal-agent"},
	} {
		cmd := exec.Command("go", "build", "-o", b.out, b.pkg)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", b.pkg, err, string(out))
		}
	}

	// 1. romdal-control must reject partial TLS configuration (--tls-cert without --tls-key).
	badCtrl := exec.Command(controlBin, "--admin-key", "secret", "--tls-cert", "/tmp/nonexistent.crt")
	if out, err := badCtrl.CombinedOutput(); err == nil {
		t.Fatalf("expected romdal-control to reject partial TLS config, output=%s", string(out))
	}

	// 2. Start romdal-control without TLS (plain HTTP, e.g. behind Nginx or local debug).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	adminKey := "e2e-http-admin-secret"
	dbPath := filepath.Join(root, "romdal-http.db")
	baseURL := "http://" + addr
	signersPath := filepath.Join(root, "allowed_signers")
	_ = os.WriteFile(signersPath, []byte("ops@romdal namespaces=\"romdal-release\" ssh-ed25519 AAAA\n"), 0600)
	ctrlCmd := exec.Command(controlBin,
		"--listen", addr,
		"--db", dbPath,
		"--admin-key", adminKey,
		"--public-url", baseURL,
		"--allowed-signers-file", signersPath,
	)
	if err := ctrlCmd.Start(); err != nil {
		t.Fatalf("start romdal-control: %v", err)
	}
	defer func() {
		_ = ctrlCmd.Process.Signal(os.Interrupt)
		_ = ctrlCmd.Wait()
	}()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	waitForHealth(t, httpClient, baseURL+"/healthz")

	// Create bootstrap token (http:// requires debug_mode: true).
	httpBootBody := `{"ttl_seconds":120,"config":{"debug_mode":true,"enabled_actions":["cert.challenge.mount"],"policies":{"http":{"cert":[{"domains":["http.example.com"],"challenge_dir":"/var/www/http"}]}}}}`
	tokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/bootstrap-tokens", strings.NewReader(httpBootBody))
	tokReq.Header.Set("Authorization", "Bearer "+adminKey)
	tokResp, err := httpClient.Do(tokReq)
	if err != nil || tokResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bootstrap token failed: err=%v resp=%+v", err, tokResp)
	}
	var tokData struct {
		BootstrapToken string `json:"bootstrap_token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokData)
	tokResp.Body.Close()

	// Create rootless test helper shim script.
	shimHelper := filepath.Join(root, "shim-helper.sh")
	shimScript := `#!/bin/sh
req="$(cat)"
action="$(printf '%s' "$req" | sed -n 's/.*"action":"\([^"]*\)".*/\1/p')"
req_id="$(printf '%s' "$req" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')"
case "$action" in
  sys.verify_health)
    printf '{"request_id":"%s","ok":true,"data":{"healthy":true,"version":"0.1.0"},"duration_ms":1}\n' "$req_id"
    ;;
  sys.capabilities)
    printf '{"request_id":"%s","ok":true,"data":{"resources":{"cert":["http.example.com"]}},"duration_ms":1}\n' "$req_id"
    ;;
  cert.challenge.mount)
    printf '{"request_id":"%s","ok":true,"data":{"domain":"http.example.com"},"duration_ms":1}\n' "$req_id"
    ;;
  *)
    printf '{"request_id":"%s","ok":false,"error_code":"ERR_INVALID_REQUEST","error_message":"unknown action"}\n' "$req_id"
    exit 1
    ;;
esac
`
	if err := os.WriteFile(shimHelper, []byte(shimScript), 0755); err != nil {
		t.Fatal(err)
	}

	// 3. Write agent.yaml with http:// and NO debug_mode -> enroll and --self-check must fail.
	stateDir := filepath.Join(root, "agent-state")
	agentCfgPath := filepath.Join(root, "agent.yaml")
	strictYAML := fmt.Sprintf(`control_url: "%s"
enabled_actions:
  - cert.challenge.mount
state_dir: "%s"
helper_bin_path: "%s"
use_sudo: false
cruise_interval: 1h
burst_ttl: 1h
`, baseURL, stateDir, shimHelper)
	if err := os.WriteFile(agentCfgPath, []byte(strictYAML), 0644); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.Command(agentBin, "--self-check", "--config", agentCfgPath).CombinedOutput(); err == nil {
		t.Fatalf("expected --self-check to reject http:// without debug_mode, output=%s", string(out))
	}
	if out, err := exec.Command(agentBin, "enroll", "--config", agentCfgPath, "--token", tokData.BootstrapToken).CombinedOutput(); err == nil {
		t.Fatalf("expected enroll to reject http:// without --debug, output=%s", string(out))
	}

	// 4. Run enroll with --debug: stdout has node_id, stderr has WARN INSECURE_HTTP audit log.
	enrollCmd := exec.Command(agentBin, "enroll", "--config", agentCfgPath, "--token", tokData.BootstrapToken, "--debug")
	var enrollStdout, enrollStderr bytes.Buffer
	enrollCmd.Stdout = &enrollStdout
	enrollCmd.Stderr = &enrollStderr
	if err := enrollCmd.Run(); err != nil {
		t.Fatalf("enroll --debug failed: %v\nstdout=%s\nstderr=%s", err, enrollStdout.String(), enrollStderr.String())
	}
	if !strings.Contains(enrollStderr.String(), `"level":"WARN"`) || !strings.Contains(enrollStderr.String(), `"result":"INSECURE_HTTP"`) {
		t.Fatalf("expected WARN INSECURE_HTTP log on stderr, got: %s", enrollStderr.String())
	}
	parts := strings.Split(strings.TrimSpace(enrollStdout.String()), "node_id=")
	if len(parts) != 2 {
		t.Fatalf("unexpected enroll stdout: %q", enrollStdout.String())
	}
	nodeID := strings.TrimSpace(parts[1])

	// 5. Enable debug_mode: true in agent.yaml, verify --self-check & full poll->task->ack flow.
	debugYAML := strictYAML + "debug_mode: true\n"
	if err := os.WriteFile(agentCfgPath, []byte(debugYAML), 0644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(agentBin, "--self-check", "--config", agentCfgPath).CombinedOutput(); err != nil {
		t.Fatalf("--self-check with debug_mode: true failed: %v\n%s", err, string(out))
	}

	pulseCmd := exec.Command(agentBin, "--config", agentCfgPath)
	var pulseStderr bytes.Buffer
	pulseCmd.Stderr = &pulseStderr
	if err := pulseCmd.Run(); err != nil {
		t.Fatalf("first debug agent pulse failed: %v\nstderr=%s", err, pulseStderr.String())
	}
	if !strings.Contains(pulseStderr.String(), `"result":"INSECURE_HTTP"`) {
		t.Fatalf("expected INSECURE_HTTP warning on agent pulse stderr, got: %s", pulseStderr.String())
	}

	// Submit a task and verify it reaches ACKED over plain HTTP.
	taskPayload, _ := json.Marshal(map[string]any{
		"node_id":    nodeID,
		"task_type":  protocol.ActionCertChallengeMount,
		"auto_burst": true,
		"remote_params": map[string]any{
			"domain":     "http.example.com",
			"file_name":  "token12345",
			"token_body": "abc",
		},
	})
	tReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/tasks", bytes.NewReader(taskPayload))
	tReq.Header.Set("Authorization", "Bearer "+adminKey)
	tReq.Header.Set("Content-Type", "application/json")
	tResp, err := httpClient.Do(tReq)
	if err != nil || tResp.StatusCode != http.StatusCreated {
		t.Fatalf("submit task failed: err=%v resp=%+v", err, tResp)
	}
	var taskOut struct {
		Task struct {
			TaskID string `json:"task_id"`
		} `json:"task"`
	}
	_ = json.NewDecoder(tResp.Body).Decode(&taskOut)
	tResp.Body.Close()

	statePath := filepath.Join(stateDir, "state.db")
	stBytes, _ := os.ReadFile(statePath)
	var stMap map[string]any
	_ = json.Unmarshal(stBytes, &stMap)
	stMap["next_poll_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	patched, _ := json.Marshal(stMap)
	_ = os.WriteFile(statePath, patched, 0600)

	for i := 0; i < 2; i++ {
		if out, err := exec.Command(agentBin, "--config", agentCfgPath).CombinedOutput(); err != nil {
			t.Fatalf("debug agent pulse %d failed: %v\n%s", i+1, err, string(out))
		}
	}

	getReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/tasks/"+taskOut.Task.TaskID, nil)
	getReq.Header.Set("Authorization", "Bearer "+adminKey)
	getResp, err := httpClient.Do(getReq)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("get task failed: err=%v resp=%+v", err, getResp)
	}
	var gotTask struct {
		Status protocol.TaskStatus `json:"status"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&gotTask)
	getResp.Body.Close()
	if gotTask.Status != protocol.TaskStatusAcked {
		t.Fatalf("expected task status ACKED, got %s", gotTask.Status)
	}
}

func TestEndToEndBootstrapReenrollAndRevoke(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}

	controlBin := filepath.Join(binDir, "romdal-control")
	agentBin := filepath.Join(binDir, "romdal-agent")
	helperBin := filepath.Join(binDir, "romdal-helper")
	for _, b := range []struct {
		out string
		pkg string
	}{
		{controlBin, "../control/cmd/romdal-control"},
		{agentBin, "../agent/cmd/romdal-agent"},
		{helperBin, "../agent/cmd/romdal-helper"},
	} {
		cmd := exec.Command("go", "build", "-o", b.out, b.pkg)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", b.pkg, err, string(out))
		}
	}

	whSecret := "e2e-bootstrap-wh-secret"
	var whMu sync.Mutex
	var whEvents []string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Romdal-Timestamp")
		sig := r.Header.Get("X-Romdal-Signature")
		mac := hmac.New(sha256.New, []byte(whSecret))
		mac.Write([]byte(ts + "."))
		mac.Write(body)
		expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(expected), []byte(sig)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		whMu.Lock()
		whEvents = append(whEvents, r.Header.Get("X-Romdal-Event-Type"))
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	tlsCertPath, tlsKeyPath := generateTLSCert(t, root)
	caBytes, _ := os.ReadFile(tlsCertPath)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caBytes)
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	baseURL := "https://" + addr

	adminKey := "e2e-bootstrap-admin-secret"
	dbPath := filepath.Join(root, "romdal-boot.db")
	signersPath := filepath.Join(root, "allowed_signers")
	_ = os.WriteFile(signersPath, []byte("ops@romdal namespaces=\"romdal-release\" ssh-ed25519 AAAA\n"), 0600)
	ctrlCmd := exec.Command(controlBin,
		"--listen", addr,
		"--db", dbPath,
		"--admin-key", adminKey,
		"--webhook-url", whSrv.URL,
		"--webhook-secret", whSecret,
		"--tls-cert", tlsCertPath,
		"--tls-key", tlsKeyPath,
		"--public-url", baseURL,
		"--install-artifacts-dir", binDir,
		"--allowed-signers-file", signersPath,
		"--ca-cert-file", tlsCertPath,
	)
	if err := ctrlCmd.Start(); err != nil {
		t.Fatalf("start romdal-control: %v", err)
	}
	defer func() {
		_ = ctrlCmd.Process.Signal(os.Interrupt)
		_ = ctrlCmd.Wait()
	}()
	waitForHealth(t, httpClient, baseURL+"/healthz")

	// 0. Bootstrap-tokens request enabling cert actions without policies must be rejected with 400.
	badTokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/bootstrap-tokens", strings.NewReader(`{"ttl_seconds":120,"config":{"enabled_actions":["cert.deploy"]}}`))
	badTokReq.Header.Set("Authorization", "Bearer "+adminKey)
	badTokResp, err := httpClient.Do(badTokReq)
	if err != nil || badTokResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bootstrap-tokens with cert action and no policies, got err=%v resp=%+v", err, badTokResp)
	}
	badTokResp.Body.Close()

	// 1. Stateless SpringBoot console submits per-node config (policies) to Northbound API.
	bootPayload, _ := json.Marshal(map[string]any{
		"ttl_seconds": 300,
		"tags":        map[string]string{"env": "prod"},
		"config": map[string]any{
			"enabled_actions": []string{"cert.challenge.mount", "cert.deploy"},
			"policies": map[string]any{
				"site-e2e": map[string]any{
					"cert": []map[string]any{
						{
							"domains":       []string{"e2e.example.com"},
							"challenge_dir": "/var/www/e2e",
						},
					},
				},
			},
		},
	})
	tokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/bootstrap-tokens", bytes.NewReader(bootPayload))
	tokReq.Header.Set("Authorization", "Bearer "+adminKey)
	tokReq.Header.Set("Content-Type", "application/json")
	tokResp, err := httpClient.Do(tokReq)
	if err != nil || tokResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bootstrap token failed: err=%v resp=%+v", err, tokResp)
	}
	var tokOut struct {
		BootstrapToken string `json:"bootstrap_token"`
		ScriptURL      string `json:"script_url"`
		Command        string `json:"command"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
	tokResp.Body.Close()
	if tokOut.ScriptURL == "" || !strings.Contains(tokOut.Command, "sudo bash") {
		t.Fatalf("expected script_url and command, got %+v", tokOut)
	}

	// 2. Fetch install.sh & bundle, verify SHA-256 and bash syntax.
	scResp, err := httpClient.Get(tokOut.ScriptURL)
	if err != nil || scResp.StatusCode != http.StatusOK {
		t.Fatalf("GET install.sh failed: err=%v resp=%+v", err, scResp)
	}
	scBytes, _ := io.ReadAll(scResp.Body)
	scResp.Body.Close()
	assertBashSyntaxE2E(t, string(scBytes))

	bReq, _ := http.NewRequest(http.MethodGet, baseURL+"/bootstrap/v1/bundle", nil)
	bReq.Header.Set("Authorization", "Bearer "+tokOut.BootstrapToken)
	bResp, err := httpClient.Do(bReq)
	if err != nil || bResp.StatusCode != http.StatusOK {
		t.Fatalf("GET bundle failed: err=%v resp=%+v", err, bResp)
	}
	bBytes, _ := io.ReadAll(bResp.Body)
	bResp.Body.Close()
	bSum := sha256.Sum256(bBytes)
	if !strings.Contains(string(scBytes), hex.EncodeToString(bSum[:])) {
		t.Fatalf("install.sh missing bundle sha256 %s", hex.EncodeToString(bSum[:]))
	}

	// 3. Enroll agent using bootstrap token, then verify token is consumed (401 on replay).
	shimHelper := filepath.Join(root, "shim-helper.sh")
	_ = os.WriteFile(shimHelper, []byte(`#!/bin/sh
req="$(cat)"
req_id="$(printf '%s' "$req" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')"
action="$(printf '%s' "$req" | sed -n 's/.*"action":"\([^"]*\)".*/\1/p')"
if [ "$action" = "sys.verify_health" ]; then
  printf '{"request_id":"%s","ok":true,"data":{"healthy":true},"duration_ms":1}\n' "$req_id"
else
  printf '{"request_id":"%s","ok":true,"data":{"resources":{"cert":["e2e.example.com"]}},"duration_ms":1}\n' "$req_id"
fi
`), 0755)
	stateDir := filepath.Join(root, "agent-state")
	agentCfgPath := filepath.Join(root, "agent.yaml")
	_ = os.WriteFile(agentCfgPath, []byte(fmt.Sprintf(`control_url: "%s"
ca_cert_path: "%s"
enabled_actions:
  - cert.challenge.mount
  - cert.deploy
  - cert.challenge.cleanup
state_dir: "%s"
helper_bin_path: "%s"
use_sudo: false
`, baseURL, tlsCertPath, stateDir, shimHelper)), 0644)

	enrollOut, err := exec.Command(agentBin, "enroll", "--config", agentCfgPath, "--token", tokOut.BootstrapToken).CombinedOutput()
	if err != nil {
		t.Fatalf("enroll failed: %v\n%s", err, string(enrollOut))
	}
	nodeID := strings.TrimSpace(strings.Split(string(enrollOut), "node_id=")[1])

	replayResp, err := httpClient.Get(tokOut.ScriptURL)
	if err != nil || replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after token consumption, got err=%v resp=%+v", err, replayResp)
	}
	replayResp.Body.Close()

	// 3b. Verify GET /api/v1/nodes/{node_id} returns persisted config & policies.
	getNodeReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/nodes/"+nodeID, nil)
	getNodeReq.Header.Set("Authorization", "Bearer "+adminKey)
	getNodeResp, err := httpClient.Do(getNodeReq)
	if err != nil || getNodeResp.StatusCode != http.StatusOK {
		t.Fatalf("GET node failed: err=%v resp=%+v", err, getNodeResp)
	}
	var nodeView struct {
		Config protocol.BootstrapConfig `json:"config"`
	}
	_ = json.NewDecoder(getNodeResp.Body).Decode(&nodeView)
	getNodeResp.Body.Close()
	if len(nodeView.Config.Policies) != 1 || nodeView.Config.Policies["site-e2e"] == nil {
		t.Fatalf("expected persisted site-e2e policy on node, got %+v", nodeView.Config)
	}

	// 4. Issue re-enroll token -> old credential immediately rejected -> re-enroll keeps same node_id.
	reReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/nodes/"+nodeID+"/reenroll-tokens", strings.NewReader(`{"ttl_seconds":300}`))
	reReq.Header.Set("Authorization", "Bearer "+adminKey)
	reReq.Header.Set("Content-Type", "application/json")
	reResp, err := httpClient.Do(reReq)
	if err != nil || reResp.StatusCode != http.StatusCreated {
		t.Fatalf("reenroll-tokens failed: err=%v resp=%+v", err, reResp)
	}
	var reOut struct {
		BootstrapToken string `json:"bootstrap_token"`
		ScriptURL      string `json:"script_url"`
	}
	_ = json.NewDecoder(reResp.Body).Decode(&reOut)
	reResp.Body.Close()

	if out, err := exec.Command(agentBin, "--config", agentCfgPath).CombinedOutput(); err == nil {
		t.Fatalf("expected old credential to fail after reenroll-tokens, output=%s", string(out))
	}

	reScResp, err := httpClient.Get(reOut.ScriptURL)
	if err != nil || reScResp.StatusCode != http.StatusOK {
		t.Fatalf("GET reenroll.sh failed: err=%v resp=%+v", err, reScResp)
	}
	reScBytes, _ := io.ReadAll(reScResp.Body)
	reScResp.Body.Close()
	assertBashSyntaxE2E(t, string(reScBytes))
	if strings.Contains(string(reScBytes), "rm -f /etc/romdal-helper/policies.d/*.yaml") {
		t.Fatal("expected reenroll without policies NOT to clear policies.d")
	}

	reEnrollOut, err := exec.Command(agentBin, "enroll", "--config", agentCfgPath, "--token", reOut.BootstrapToken, "--force").CombinedOutput()
	if err != nil {
		t.Fatalf("force re-enroll failed: %v\n%s", err, string(reEnrollOut))
	}
	reNodeID := strings.TrimSpace(strings.Split(string(reEnrollOut), "node_id=")[1])
	if reNodeID != nodeID {
		t.Fatalf("expected re-enroll to preserve node_id %s, got %s", nodeID, reNodeID)
	}
	if out, err := exec.Command(agentBin, "--config", agentCfgPath).CombinedOutput(); err != nil {
		t.Fatalf("agent pulse after re-enroll failed: %v\n%s", err, string(out))
	}

	// 4b. Issue re-enroll token WITH new policies -> reenroll.sh clears old policies.d, and node config updates on enroll.
	re2Body := `{"ttl_seconds":300,"config":{"policies":{"site-v2":{"cert":[{"domains":["v2.example.com"],"challenge_dir":"/var/www/v2"}]}}}}`
	re2Req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/nodes/"+nodeID+"/reenroll-tokens", strings.NewReader(re2Body))
	re2Req.Header.Set("Authorization", "Bearer "+adminKey)
	re2Req.Header.Set("Content-Type", "application/json")
	re2Resp, err := httpClient.Do(re2Req)
	if err != nil || re2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("reenroll-tokens (with policies) failed: err=%v resp=%+v", err, re2Resp)
	}
	var re2Out struct {
		BootstrapToken string `json:"bootstrap_token"`
		ScriptURL      string `json:"script_url"`
	}
	_ = json.NewDecoder(re2Resp.Body).Decode(&re2Out)
	re2Resp.Body.Close()

	re2ScResp, err := httpClient.Get(re2Out.ScriptURL)
	if err != nil || re2ScResp.StatusCode != http.StatusOK {
		t.Fatalf("GET reenroll.sh (with policies) failed: err=%v resp=%+v", err, re2ScResp)
	}
	re2ScBytes, _ := io.ReadAll(re2ScResp.Body)
	re2ScResp.Body.Close()
	assertBashSyntaxE2E(t, string(re2ScBytes))
	if !strings.Contains(string(re2ScBytes), "rm -f /etc/romdal-helper/policies.d/*.yaml /etc/romdal-helper/policies.d/*.yml") {
		t.Fatal("expected reenroll.sh with policies to clear old policies.d")
	}
	if out, err := exec.Command(agentBin, "enroll", "--config", agentCfgPath, "--token", re2Out.BootstrapToken, "--force").CombinedOutput(); err != nil {
		t.Fatalf("second force re-enroll failed: %v\n%s", err, string(out))
	}
	getNodeReq2, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/nodes/"+nodeID, nil)
	getNodeReq2.Header.Set("Authorization", "Bearer "+adminKey)
	getNodeResp2, err := httpClient.Do(getNodeReq2)
	if err != nil || getNodeResp2.StatusCode != http.StatusOK {
		t.Fatalf("GET node after second reenroll failed: err=%v resp=%+v", err, getNodeResp2)
	}
	var nodeView2 struct {
		Config protocol.BootstrapConfig `json:"config"`
	}
	_ = json.NewDecoder(getNodeResp2.Body).Decode(&nodeView2)
	getNodeResp2.Body.Close()
	if nodeView2.Config.Policies["site-v2"] == nil || nodeView2.Config.Policies["site-e2e"] != nil || len(nodeView2.Config.EnabledActions) != 2 {
		t.Fatalf("expected updated site-v2 policy and preserved enabled_actions, got %+v", nodeView2.Config)
	}

	// 5. Revoke in both modes ('revoke' and 'uninstall') + revoke-ack.
	for _, mode := range []string{"revoke", "uninstall"} {
		revReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/nodes/"+nodeID+"/revoke", strings.NewReader(`{"mode":"`+mode+`"}`))
		revReq.Header.Set("Authorization", "Bearer "+adminKey)
		revReq.Header.Set("Content-Type", "application/json")
		revResp, err := httpClient.Do(revReq)
		if err != nil || revResp.StatusCode != http.StatusOK {
			t.Fatalf("revoke (%s) failed: err=%v resp=%+v", mode, err, revResp)
		}
		var revOut struct {
			BootstrapToken string `json:"bootstrap_token"`
			ScriptURL      string `json:"script_url"`
		}
		_ = json.NewDecoder(revResp.Body).Decode(&revOut)
		revResp.Body.Close()

		revScResp, err := httpClient.Get(revOut.ScriptURL)
		if err != nil || revScResp.StatusCode != http.StatusOK {
			t.Fatalf("GET revoke.sh (%s) failed: err=%v resp=%+v", mode, err, revScResp)
		}
		revScBytes, _ := io.ReadAll(revScResp.Body)
		revScResp.Body.Close()
		assertBashSyntaxE2E(t, string(revScBytes))

		ackReq, _ := http.NewRequest(http.MethodPost, baseURL+"/bootstrap/v1/revoke-ack", strings.NewReader(`{"hostname":"e2e-host","mode":"`+mode+`"}`))
		ackReq.Header.Set("Authorization", "Bearer "+revOut.BootstrapToken)
		ackReq.Header.Set("Content-Type", "application/json")
		ackResp, err := httpClient.Do(ackReq)
		if err != nil || ackResp.StatusCode != http.StatusOK {
			t.Fatalf("revoke-ack (%s) failed: err=%v resp=%+v", mode, err, ackResp)
		}
		ackResp.Body.Close()

		// Replay revoke-ack must return 401.
		ackReplay, _ := http.NewRequest(http.MethodPost, baseURL+"/bootstrap/v1/revoke-ack", strings.NewReader(`{}`))
		ackReplay.Header.Set("Authorization", "Bearer "+revOut.BootstrapToken)
		ackReplayResp, err := httpClient.Do(ackReplay)
		if err != nil || ackReplayResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on revoke-ack replay (%s), got err=%v resp=%+v", mode, err, ackReplayResp)
		}
		ackReplayResp.Body.Close()
	}

	// 6. Wait for webhook events: node.enrolled, node.reenrolled, node.revoked, node.host_revoked, node.uninstalled.
	deadline := time.Now().Add(5 * time.Second)
	wantEvents := []string{"node.enrolled", "node.reenrolled", "node.revoked", "node.host_revoked", "node.uninstalled"}
	for time.Now().Before(deadline) {
		whMu.Lock()
		joined := strings.Join(whEvents, ",")
		whMu.Unlock()
		allPresent := true
		for _, w := range wantEvents {
			if !strings.Contains(joined, w) {
				allPresent = false
				break
			}
		}
		if allPresent {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	whMu.Lock()
	joined := strings.Join(whEvents, ",")
	whMu.Unlock()
	for _, w := range wantEvents {
		if !strings.Contains(joined, w) {
			t.Fatalf("expected webhook event %q in %v", w, whEvents)
		}
	}
}

func assertBashSyntaxE2E(t *testing.T, script string) {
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

func generateTLSCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
	kb, _ := x509.MarshalECPrivateKey(priv)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600)
	return certPath, keyPath
}

func waitForHealth(t *testing.T, client *http.Client, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("romdal-control did not become healthy at %s", url)
}

func TestMinimalControlExampleStartsAndServesHealth(t *testing.T) {
	root := t.TempDir()
	controlBin := filepath.Join(root, "romdal-control")
	buildCmd := exec.Command("go", "build", "-o", controlBin, "../control/cmd/romdal-control")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build romdal-control: %v\n%s", err, string(out))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	raw, err := os.ReadFile("../deploy/examples/minimal/control.yaml")
	if err != nil {
		t.Fatalf("read minimal control.yaml: %v", err)
	}
	patched := strings.Replace(string(raw), `listen_addr: "127.0.0.1:8080"`, fmt.Sprintf(`listen_addr: %q`, addr), 1)
	if patched == string(raw) {
		t.Fatal("expected minimal/control.yaml to contain listen_addr: \"127.0.0.1:8080\"")
	}
	cfgPath := filepath.Join(root, "control.yaml")
	if err := os.WriteFile(cfgPath, []byte(patched), 0600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "romdal.db")

	cmd := exec.Command(controlBin, "--config", cfgPath, "--db", dbPath)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start romdal-control: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	waitForHealth(t, &http.Client{Timeout: 2 * time.Second}, "http://"+addr+"/healthz")
}

func TestE2EControlChainedCertDeployNginxReloadAndRollback(t *testing.T) {
	root := t.TempDir()
	controlBin := filepath.Join(root, "romdal-control")
	agentBin := filepath.Join(root, "romdal-agent")

	for _, b := range []struct {
		pkg string
		out string
	}{
		{"../control/cmd/romdal-control", controlBin},
		{"../agent/cmd/romdal-agent", agentBin},
	} {
		cmd := exec.Command("go", "build", "-o", b.out, b.pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b.pkg, err, string(out))
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	baseURL := "http://" + addr

	dbPath := filepath.Join(root, "romdal.db")
	adminKey := "e2e-chain-admin-key"
	ctrlCmd := exec.Command(controlBin,
		"--listen", addr,
		"--db", dbPath,
		"--admin-key", adminKey,
		"--allowed-signers", "ops@romdal ssh-ed25519 AAAA",
	)
	var ctrlOut bytes.Buffer
	ctrlCmd.Stdout = &ctrlOut
	ctrlCmd.Stderr = &ctrlOut
	if err := ctrlCmd.Start(); err != nil {
		t.Fatalf("start romdal-control: %v", err)
	}
	defer func() {
		_ = ctrlCmd.Process.Kill()
		_ = ctrlCmd.Wait()
	}()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	waitForHealth(t, httpClient, baseURL+"/healthz")

	bootBody := `{"ttl_seconds":120,"config":{"debug_mode":true,"enabled_actions":["cert.deploy","cert.rollback","nginx.reload"],"policies":{"chain":{"cert":[{"domains":["chain.example.com"],"challenge_dir":"/var/www/chain"}]}}}}`
	bootReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/bootstrap-tokens", bytes.NewReader([]byte(bootBody)))
	bootReq.Header.Set("Authorization", "Bearer "+adminKey)
	bootReq.Header.Set("Content-Type", "application/json")
	bootResp, err := httpClient.Do(bootReq)
	if err != nil || bootResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bootstrap token failed: err=%v resp=%+v", err, bootResp)
	}
	var tokData struct {
		BootstrapToken string `json:"bootstrap_token"`
	}
	_ = json.NewDecoder(bootResp.Body).Decode(&tokData)
	bootResp.Body.Close()

	failMarker := filepath.Join(root, "fail_nginx")
	shimHelper := filepath.Join(root, "shim-helper.sh")
	shimScript := fmt.Sprintf(`#!/bin/sh
req="$(cat)"
action="$(printf '%%s' "$req" | sed -n 's/.*"action":"\([^"]*\)".*/\1/p')"
req_id="$(printf '%%s' "$req" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')"
case "$action" in
  sys.verify_health)
    printf '{"request_id":"%%s","ok":true,"data":{"healthy":true,"version":"0.2.0"},"duration_ms":1}\n' "$req_id"
    ;;
  sys.capabilities)
    printf '{"request_id":"%%s","ok":true,"data":{"resources":{"cert":["chain.example.com"]}},"duration_ms":1}\n' "$req_id"
    ;;
  cert.deploy)
    printf '{"request_id":"%%s","ok":true,"data":{"domain":"chain.example.com","version":2},"duration_ms":1}\n' "$req_id"
    ;;
  cert.rollback)
    printf '{"request_id":"%%s","ok":true,"data":{"domain":"chain.example.com","version":1},"duration_ms":1}\n' "$req_id"
    ;;
  nginx.reload)
    if [ -f %q ]; then
      printf '{"request_id":"%%s","ok":false,"error_code":"ERR_NGINX_RELOAD_FAILED","error_message":"nginx -t failed","duration_ms":1}\n' "$req_id"
      exit 1
    fi
    printf '{"request_id":"%%s","ok":true,"data":{"service":"nginx","reloaded":true},"duration_ms":1}\n' "$req_id"
    ;;
  *)
    printf '{"request_id":"%%s","ok":false,"error_code":"ERR_INVALID_REQUEST","error_message":"unknown action"}\n' "$req_id"
    exit 1
    ;;
esac
`, failMarker)
	if err := os.WriteFile(shimHelper, []byte(shimScript), 0755); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(root, "agent-state")
	agentCfgPath := filepath.Join(root, "agent.yaml")
	agentYAML := fmt.Sprintf(`control_url: "%s"
debug_mode: true
enabled_actions:
  - cert.deploy
  - cert.rollback
  - nginx.reload
state_dir: "%s"
helper_bin_path: "%s"
use_sudo: false
max_task_retries: 1
cruise_interval: 1h
burst_ttl: 1h
`, baseURL, stateDir, shimHelper)
	if err := os.WriteFile(agentCfgPath, []byte(agentYAML), 0644); err != nil {
		t.Fatal(err)
	}

	enrollOut, err := exec.Command(agentBin, "enroll", "--config", agentCfgPath, "--token", tokData.BootstrapToken, "--debug").CombinedOutput()
	if err != nil {
		t.Fatalf("enroll failed: %v\n%s", err, string(enrollOut))
	}
	nodeID := strings.TrimSpace(strings.Split(string(enrollOut), "node_id=")[1])

	submitChain := func() string {
		payload, _ := json.Marshal(map[string]any{
			"node_id":    nodeID,
			"task_type":  protocol.ActionCertDeploy,
			"auto_burst": true,
			"remote_params": map[string]any{
				"domain":          "chain.example.com",
				"fullchain_pem":   "CERT",
				"private_key_pem": "KEY",
			},
			"on_success": map[string]any{
				"task_type": protocol.ActionNginxReload,
				"on_failure": map[string]any{
					"task_type": protocol.ActionCertRollback,
					"remote_params": map[string]any{
						"domain": "chain.example.com",
					},
				},
			},
		})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/tasks", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+adminKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("submit chain failed: err=%v resp=%+v", err, resp)
		}
		var out struct {
			ChainID string `json:"chain_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return out.ChainID
	}

	getChain := func(chainID string) []struct {
		TaskType string              `json:"task_type"`
		Status   protocol.TaskStatus `json:"status"`
	} {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/task-chains/"+chainID, nil)
		req.Header.Set("Authorization", "Bearer "+adminKey)
		resp, err := httpClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("get chain failed: err=%v resp=%+v", err, resp)
		}
		var out struct {
			Tasks []struct {
				TaskType string              `json:"task_type"`
				Status   protocol.TaskStatus `json:"status"`
			} `json:"tasks"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return out.Tasks
	}

	// 1. Happy path: cert.deploy (ACKED) -> nginx.reload (ACKED) -> cert.rollback (CANCELLED).
	chain1 := submitChain()
	for i := 0; i < 4; i++ {
		if out, err := exec.Command(agentBin, "--config", agentCfgPath, "--debug").CombinedOutput(); err != nil {
			t.Fatalf("agent pulse %d failed: %v\n%s", i, err, string(out))
		}
	}
	tasks1 := getChain(chain1)
	if len(tasks1) != 3 ||
		tasks1[0].Status != protocol.TaskStatusAcked ||
		tasks1[1].Status != protocol.TaskStatusAcked ||
		tasks1[2].Status != protocol.TaskStatusCancelled {
		t.Fatalf("unexpected happy chain statuses: %+v", tasks1)
	}

	// 2. Failure compensation path: nginx.reload fails -> AckResponse.desired_mode=burst -> agent runs cert.rollback immediately!
	if err := os.WriteFile(failMarker, []byte("1"), 0644); err != nil {
		t.Fatal(err)
	}
	chain2 := submitChain()
	for i := 0; i < 3; i++ {
		if out, err := exec.Command(agentBin, "--config", agentCfgPath, "--debug").CombinedOutput(); err != nil {
			t.Fatalf("compensation agent pulse %d failed: %v\n%s", i, err, string(out))
		}
	}
	tasks2 := getChain(chain2)
	if len(tasks2) != 3 ||
		tasks2[0].Status != protocol.TaskStatusAcked ||
		tasks2[1].Status != protocol.TaskStatusDeadLetter ||
		tasks2[2].Status != protocol.TaskStatusAcked {
		t.Fatalf("unexpected failure compensation chain statuses: %+v", tasks2)
	}
}
