package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"romdal/pkg/protocol"
)

type sampleParams struct {
	Domain       string      `json:"domain" source:"remote" role:"lookup_key" required:"true"`
	FileName     string      `json:"file_name" source:"remote" required:"true"`
	Domains      []string    `json:"domains" source:"local" required:"true"`
	ChallengeDir string      `json:"challenge_dir" source:"local" required:"true"`
	FileMode     os.FileMode `json:"file_mode" source:"local"`
}

func TestOrthogonalAssemble(t *testing.T) {
	raw := []byte(`{"domain":"site-a.example.com","file_name":"token123"}`)
	p, key, err := Assemble[sampleParams](raw, func(k string) (map[string]any, error) {
		if k != "site-a.example.com" {
			return nil, nil
		}
		return map[string]any{
			"domains":       []any{"site-a.example.com", "www.site-a.example.com"},
			"challenge_dir": "/var/www/acme",
			"file_mode":     "0644",
		}, nil
	})
	if err != nil {
		t.Fatalf("Assemble failed: %v", err)
	}
	if key != "site-a.example.com" || p.ChallengeDir != "/var/www/acme" || p.FileMode != 0644 {
		t.Fatalf("unexpected assembled params: key=%q, %+v", key, p)
	}
	if len(p.Domains) != 2 || p.Domains[0] != "site-a.example.com" || p.Domains[1] != "www.site-a.example.com" {
		t.Fatalf("unexpected assembled domains: %+v", p.Domains)
	}

	// Empty local slice should fail required check with ERR_POLICY_NOT_FOUND.
	_, _, err = Assemble[sampleParams](raw, func(_ string) (map[string]any, error) {
		return map[string]any{
			"domains":       []string{},
			"challenge_dir": "/var/www/acme",
		}, nil
	})
	var sdkErr *Error
	if !errors.As(err, &sdkErr) || sdkErr.Code != protocol.ErrPolicyNotFound {
		t.Fatalf("expected ERR_POLICY_NOT_FOUND for empty domains, got %v", err)
	}
}

func TestRejectIllegalRemoteLocalParam(t *testing.T) {
	raw := []byte(`{"domain":"site-a.example.com","file_name":"token123","challenge_dir":"/etc/cron.d"}`)
	_, err := ValidateRemoteParams[sampleParams](raw)
	var sdkErr *Error
	if !errors.As(err, &sdkErr) || sdkErr.Code != protocol.ErrIllegalRemoteParam {
		t.Fatalf("expected ERR_ILLEGAL_REMOTE_PARAM, got %v", err)
	}

	rawDomains := []byte(`{"domain":"site-a.example.com","file_name":"token123","domains":["evil.com"]}`)
	_, err = ValidateRemoteParams[sampleParams](rawDomains)
	if !errors.As(err, &sdkErr) || sdkErr.Code != protocol.ErrIllegalRemoteParam {
		t.Fatalf("expected ERR_ILLEGAL_REMOTE_PARAM for domains, got %v", err)
	}
}

func TestRejectTrailingJSON(t *testing.T) {
	raw := []byte(`{"domain":"site-a.example.com","file_name":"token123"}{"extra":1}`)
	_, err := ValidateRemoteParams[sampleParams](raw)
	if err == nil {
		t.Fatal("expected error for trailing json")
	}
}

type testModule struct {
	name    string
	actions []string
}

func (m *testModule) Name() string { return m.name }
func (m *testModule) Actions() map[string]HandlerFunc {
	out := make(map[string]HandlerFunc, len(m.actions))
	for _, a := range m.actions {
		out[a] = func(_ context.Context, _ TaskContext, _ json.RawMessage) (any, error) {
			return map[string]any{"ok": true}, nil
		}
	}
	return out
}

func TestRegistryActionLevelFilteringAndForce(t *testing.T) {
	reg := NewRegistry([]string{"cert.deploy"})
	sysMod := &testModule{name: "sys", actions: []string{"sys.mode", "sys.upgrade"}}
	certMod := &testModule{name: "cert", actions: []string{"cert.challenge.mount", "cert.deploy", "cert.challenge.cleanup"}}

	if err := reg.RegisterModule(sysMod, true); err != nil {
		t.Fatalf("RegisterModule(sys, force=true) failed: %v", err)
	}
	if err := reg.RegisterModule(certMod, false); err != nil {
		t.Fatalf("RegisterModule(cert, force=false) failed: %v", err)
	}

	if _, ok := reg.Lookup("sys.mode"); !ok {
		t.Fatal("expected sys.mode to be registered when force=true")
	}
	if _, ok := reg.Lookup("sys.upgrade"); !ok {
		t.Fatal("expected sys.upgrade to be registered when force=true")
	}
	if _, ok := reg.Lookup("cert.deploy"); !ok {
		t.Fatal("expected enabled cert.deploy to be registered")
	}
	if _, ok := reg.Lookup("cert.challenge.mount"); ok {
		t.Fatal("expected disabled cert.challenge.mount NOT to be registered")
	}
	if _, ok := reg.Lookup("cert.challenge.cleanup"); ok {
		t.Fatal("expected disabled cert.challenge.cleanup NOT to be registered")
	}

	got := reg.RegisteredBusinessActions()
	want := []string{"cert.deploy"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RegisteredBusinessActions() = %v, want %v", got, want)
	}

	emptyReg := NewRegistry(nil)
	_ = emptyReg.RegisterModule(sysMod, true)
	_ = emptyReg.RegisterModule(certMod, false)
	if biz := emptyReg.RegisteredBusinessActions(); biz == nil || len(biz) != 0 {
		t.Fatalf("expected non-nil empty slice for RegisteredBusinessActions(), got %#v", biz)
	}
}

type stubBridge struct {
	resp *protocol.IPCResponse
	err  error
}

func (s *stubBridge) Call(_ context.Context, _ protocol.IPCRequest) (*protocol.IPCResponse, error) {
	return s.resp, s.err
}

func TestCallHelper(t *testing.T) {
	if _, err := CallHelper(context.Background(), TaskContext{TaskID: "t1"}, "cert.deploy", nil); err == nil {
		t.Fatal("expected error when bridge is nil")
	}
	if _, err := CallHelper(context.Background(), TaskContext{
		TaskID: "t1",
		Bridge: &stubBridge{err: errors.New("pipe broken")},
	}, "cert.deploy", nil); err == nil {
		t.Fatal("expected error when bridge fails")
	}
	if _, err := CallHelper(context.Background(), TaskContext{
		TaskID: "t1",
		Bridge: &stubBridge{resp: &protocol.IPCResponse{OK: false, ErrorCode: protocol.ErrNginxReloadFailed, ErrorMessage: "bad"}},
	}, "cert.deploy", nil); err == nil {
		t.Fatal("expected error when IPCResponse.OK is false")
	}
	out, err := CallHelper(context.Background(), TaskContext{
		TaskID: "t1",
		Bridge: &stubBridge{resp: &protocol.IPCResponse{OK: true, Data: json.RawMessage(`{"reloaded":true}`)}},
	}, "cert.deploy", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	m, ok := out.(map[string]any)
	if !ok || m["reloaded"] != true {
		t.Fatalf("unexpected decoded output: %#v", out)
	}
}

type remoteOnlyTestParams struct {
	MountTaskID string `json:"mount_task_id" source:"remote" required:"true"`
	LocalDir    string `json:"local_dir" source:"local"`
}

func TestParseRemoteParams(t *testing.T) {
	p, err := ParseRemoteParams[remoteOnlyTestParams]([]byte(`{"mount_task_id":"task-123"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.MountTaskID != "task-123" {
		t.Fatalf("unexpected MountTaskID: %q", p.MountTaskID)
	}

	if _, err := ParseRemoteParams[remoteOnlyTestParams]([]byte(`{}`)); err == nil {
		t.Fatal("expected error for missing required field")
	}
	if _, err := ParseRemoteParams[remoteOnlyTestParams]([]byte(`{"mount_task_id":"task-123","extra":"x"}`)); err == nil {
		t.Fatal("expected error for unknown field")
	}
	if _, err := ParseRemoteParams[remoteOnlyTestParams]([]byte(`{"mount_task_id":"task-123","local_dir":"/etc"}`)); err == nil {
		t.Fatal("expected error for local field injection")
	}
}
