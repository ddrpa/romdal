package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"romdal/agent/pkg/sdk"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
)

type mockControlAPI struct {
	polls      int32
	acks       []protocol.AckRequest
	enrollReqs []protocol.EnrollRequest
	task       *protocol.TaskEnvelope
	ackErr     error
}

func (m *mockControlAPI) Enroll(_ context.Context, req protocol.EnrollRequest) (*protocol.EnrollResponse, error) {
	m.enrollReqs = append(m.enrollReqs, req)
	return &protocol.EnrollResponse{NodeID: "node-1", NodeToken: "tok-1"}, nil
}

func (m *mockControlAPI) Poll(_ context.Context, _ Credentials, _ protocol.PollRequest) (*protocol.PollResponse, error) {
	atomic.AddInt32(&m.polls, 1)
	return &protocol.PollResponse{Task: m.task, ServerTime: time.Now().UTC()}, nil
}

func (m *mockControlAPI) Ack(_ context.Context, _ Credentials, req protocol.AckRequest) error {
	if m.ackErr != nil {
		return m.ackErr
	}
	m.acks = append(m.acks, req)
	return nil
}

func (m *mockControlAPI) GetRelease(_ context.Context, _ Credentials, _ string) (*protocol.ReleaseMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *mockControlAPI) DownloadReleaseBundle(_ context.Context, _ Credentials, _, _, _ string) error {
	return errors.New("not implemented")
}

type mockBridge struct {
	calls []string
}

func (b *mockBridge) Call(_ context.Context, req protocol.IPCRequest) (*protocol.IPCResponse, error) {
	b.calls = append(b.calls, req.Action)
	if req.Action == protocol.ActionSysCapabilities {
		data, _ := json.Marshal(protocol.CapabilitiesResponse{Resources: map[string][]string{"cert": {"site-a"}}})
		return &protocol.IPCResponse{RequestID: req.RequestID, OK: true, Data: data}, nil
	}
	return &protocol.IPCResponse{RequestID: req.RequestID, OK: true}, nil
}

type workModule struct {
	runs int
}

func (c *workModule) Name() string { return "work" }
func (c *workModule) Actions() map[string]sdk.HandlerFunc {
	return map[string]sdk.HandlerFunc{
		"work.run": func(_ context.Context, _ sdk.TaskContext, _ json.RawMessage) (any, error) {
			c.runs++
			return map[string]any{"completed": true}, nil
		},
		"work.fail": func(_ context.Context, _ sdk.TaskContext, _ json.RawMessage) (any, error) {
			return nil, sdk.NewError(protocol.ErrInternal, "boom")
		},
	}
}

func TestEngineCruiseBurstJournalChunkAndCircuitBreaker(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	cfg := Config{
		ControlURL:     "https://control.local",
		StateDir:       stateDir,
		EnabledActions: []string{"work.run", "work.fail"},
		CruiseInterval: time.Hour,
		CruiseJitter:   time.Millisecond,
		BurstTTL:       6 * time.Hour,
		MaxTaskRetries: 5,
		TaskTimeout:    5 * time.Second,
	}
	cfg.ApplyDefaults()

	api := &mockControlAPI{}
	br := &mockBridge{}
	eng, err := NewEngine(cfg, api, br, logging.NewWithWriter("test-agent", io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	wm := &workModule{}
	_ = eng.RegisterModule(wm, false)
	eng.nowFunc = func() time.Time { return now }

	if _, err := eng.Enroll(context.Background(), "boot-tok", false); err != nil {
		t.Fatal(err)
	}

	// 1. First cruise wake polls once and schedules next_poll_at ~1h later.
	if err := eng.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&api.polls) != 1 {
		t.Fatalf("expected 1 poll, got %d", api.polls)
	}

	// 2. Second wake 1 minute later in cruise mode -> silent exit (zero network call).
	now = now.Add(time.Minute)
	if err := eng.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&api.polls) != 1 {
		t.Fatalf("expected silent cruise skip, got %d polls", api.polls)
	}

	// 3. Advance 2 hours -> polls and executes work.run synchronously -> sends Ack.
	now = now.Add(2 * time.Hour)
	api.task = &protocol.TaskEnvelope{TaskID: "t-work", TaskType: "work.run", RemoteParams: json.RawMessage(`{}`)}
	if err := eng.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if wm.runs != 1 || len(api.acks) != 1 || api.acks[0].Status != protocol.AckSucceeded {
		t.Fatalf("expected synchronous completion & SUCCEEDED ack, got runs=%d acks=%+v", wm.runs, api.acks)
	}

	// 4. Re-delivering the same task_id hits ExecutedJournal -> re-sends Ack without re-running handler.
	now = now.Add(time.Minute)
	if err := eng.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if wm.runs != 1 || len(api.acks) != 2 {
		t.Fatalf("expected journal replay ack without re-run, got runs=%d acks=%d", wm.runs, len(api.acks))
	}

	// 6. Attempts 1..4 send RETRYING; 5th consecutive failure triggers TERMINAL_FAILED and drops back to cruise.
	api.acks = nil
	api.task = &protocol.TaskEnvelope{TaskID: "t-fail", TaskType: "work.fail", RemoteParams: json.RawMessage(`{}`)}
	for i := 1; i <= 5; i++ {
		now = now.Add(time.Minute)
		if err := eng.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(api.acks) != 5 {
		t.Fatalf("expected 5 acks, got %+v", api.acks)
	}
	for i := 0; i < 4; i++ {
		if api.acks[i].Status != protocol.AckRetrying || api.acks[i].Attempts != i+1 {
			t.Fatalf("expected attempt %d to send RETRYING with attempts=%d, got %+v", i+1, i+1, api.acks[i])
		}
	}
	if api.acks[4].Status != protocol.AckTerminalFailed || api.acks[4].Attempts != 5 {
		t.Fatalf("expected 5th ack to be TERMINAL_FAILED with attempts=5, got %+v", api.acks[4])
	}
	st, _ := LoadState(stateDir)
	if st.Mode != protocol.ModeCruise {
		t.Fatalf("expected fallback to cruise after circuit breaker, got %s", st.Mode)
	}
}

func TestEngineAckFailureStaysBurstAndReplays(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	cfg := Config{
		ControlURL:     "https://control.local",
		StateDir:       stateDir,
		EnabledActions: []string{"work.run", "work.fail"},
		CruiseInterval: time.Hour,
		CruiseJitter:   time.Millisecond,
		BurstTTL:       6 * time.Hour,
		MaxTaskRetries: 2,
		TaskTimeout:    5 * time.Second,
	}
	cfg.ApplyDefaults()

	api := &mockControlAPI{}
	br := &mockBridge{}
	eng, err := NewEngine(cfg, api, br, logging.NewWithWriter("test-agent", io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	wm := &workModule{}
	_ = eng.RegisterModule(wm, false)
	eng.nowFunc = func() time.Time { return now }

	if _, err := eng.Enroll(context.Background(), "boot-tok", false); err != nil {
		t.Fatal(err)
	}

	// 1. SUCCEEDED ack fails on network -> stays in burst and replays from ExecutedJournal without re-running handler.
	api.task = &protocol.TaskEnvelope{TaskID: "t-ok-drop", TaskType: "work.run", RemoteParams: json.RawMessage(`{}`)}
	api.ackErr = errors.New("network timeout")
	if err := eng.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if wm.runs != 1 || len(api.acks) != 0 {
		t.Fatalf("expected 1 run and 0 delivered acks, got runs=%d acks=%d", wm.runs, len(api.acks))
	}
	st, _ := LoadState(stateDir)
	if st.Mode != protocol.ModeBurst {
		t.Fatalf("expected agent to remain in burst when SUCCEEDED ack fails, got %s", st.Mode)
	}

	api.ackErr = nil
	now = now.Add(time.Minute)
	if err := eng.RunOnce(context.Background()); err != nil { // immediate replay via ExecutedJournal
		t.Fatal(err)
	}
	if wm.runs != 1 || len(api.acks) != 1 || api.acks[0].Status != protocol.AckSucceeded || api.acks[0].Attempts != 1 {
		t.Fatalf("expected replayed SUCCEEDED ack without re-run, got runs=%d acks=%+v", wm.runs, api.acks)
	}

	// 2. TERMINAL_FAILED ack fails on network -> stays in burst; replays from ExecutedJournal and drops to cruise once delivered.
	api.acks = nil
	api.task = &protocol.TaskEnvelope{TaskID: "t-term-drop", TaskType: "work.fail", RemoteParams: json.RawMessage(`{}`)}
	now = now.Add(time.Minute)
	if err := eng.RunOnce(context.Background()); err != nil { // attempt 1 -> RETRYING
		t.Fatal(err)
	}
	api.ackErr = errors.New("network timeout")
	now = now.Add(time.Minute)
	if err := eng.RunOnce(context.Background()); err != nil { // attempt 2 -> TERMINAL_FAILED, ack fails
		t.Fatal(err)
	}
	st, _ = LoadState(stateDir)
	if st.Mode != protocol.ModeBurst {
		t.Fatalf("expected agent to stay in burst when TERMINAL_FAILED ack fails, got %s", st.Mode)
	}

	api.ackErr = nil
	now = now.Add(time.Minute)
	if err := eng.RunOnce(context.Background()); err != nil { // replays TERMINAL_FAILED and transitions to cruise
		t.Fatal(err)
	}
	if len(api.acks) != 2 || api.acks[1].Status != protocol.AckTerminalFailed || api.acks[1].Attempts != 2 {
		t.Fatalf("expected replayed TERMINAL_FAILED ack with attempts=2, got %+v", api.acks)
	}
	st, _ = LoadState(stateDir)
	if st.Mode != protocol.ModeCruise {
		t.Fatalf("expected transition to cruise after replayed TERMINAL_FAILED succeeds, got %s", st.Mode)
	}
}

func TestEngineActionLevelAllowlistAndSysDefault(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cfg := Config{
		ControlURL:     "https://control.local",
		StateDir:       stateDir,
		EnabledActions: []string{"work.run"}, // chunk.fail is intentionally omitted
		CruiseInterval: time.Hour,
		CruiseJitter:   time.Millisecond,
		BurstTTL:       6 * time.Hour,
		MaxTaskRetries: 5,
		TaskTimeout:    5 * time.Second,
	}
	cfg.ApplyDefaults()

	api := &mockControlAPI{}
	br := &mockBridge{}
	eng, err := NewEngine(cfg, api, br, logging.NewWithWriter("test-agent", io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	_ = eng.RegisterModule(&workModule{}, false)
	eng.nowFunc = func() time.Time { return now }

	caps := eng.queryCapabilities(context.Background(), protocol.ModeCruise)
	if len(caps.EnabledActions) != 1 || caps.EnabledActions[0] != "work.run" {
		t.Fatalf("expected EnabledActions=[chunk.work], got %v", caps.EnabledActions)
	}

	if _, err := eng.Enroll(context.Background(), "boot-tok", false); err != nil {
		t.Fatal(err)
	}

	// Disabled action in an otherwise partially-enabled module fails immediately with ERR_ACTION_DISABLED.
	api.task = &protocol.TaskEnvelope{TaskID: "t-disabled", TaskType: "work.fail", RemoteParams: json.RawMessage(`{}`)}
	if err := eng.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.acks) != 1 || api.acks[0].Status != protocol.AckTerminalFailed || api.acks[0].ErrorCode != protocol.ErrActionDisabled {
		t.Fatalf("expected immediate TERMINAL_FAILED with ERR_ACTION_DISABLED, got %+v", api.acks)
	}

	// Empty EnabledActions still allows sys.mode by default and reports non-nil empty EnabledActions.
	emptyCfg := Config{
		ControlURL:     "https://control.local",
		StateDir:       t.TempDir(),
		CruiseInterval: time.Hour,
		CruiseJitter:   time.Millisecond,
		BurstTTL:       6 * time.Hour,
		MaxTaskRetries: 3,
		TaskTimeout:    5 * time.Second,
	}
	emptyCfg.ApplyDefaults()
	apiEmpty := &mockControlAPI{}
	engEmpty, err := NewEngine(emptyCfg, apiEmpty, br, logging.NewWithWriter("test-agent", io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	emptyCaps := engEmpty.queryCapabilities(context.Background(), protocol.ModeCruise)
	if emptyCaps.EnabledActions == nil || len(emptyCaps.EnabledActions) != 0 {
		t.Fatalf("expected non-nil empty EnabledActions, got %#v", emptyCaps.EnabledActions)
	}
	if _, err := engEmpty.Enroll(context.Background(), "boot-tok", false); err != nil {
		t.Fatal(err)
	}
	apiEmpty.task = &protocol.TaskEnvelope{TaskID: "t-sys-mode", TaskType: "sys.mode", RemoteParams: json.RawMessage(`{"mode":"cruise"}`)}
	if err := engEmpty.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(apiEmpty.acks) != 1 || apiEmpty.acks[0].Status != protocol.AckSucceeded {
		t.Fatalf("expected sys.mode to succeed with empty EnabledActions, got %+v", apiEmpty.acks)
	}
}

func TestEngineIncrementalEnrollCredentials(t *testing.T) {
	stateDir := t.TempDir()
	cfg := Config{
		ControlURL: "https://control.local",
		StateDir:   stateDir,
	}
	cfg.ApplyDefaults()

	api := &mockControlAPI{}
	eng, err := NewEngine(cfg, api, &mockBridge{}, logging.NewWithWriter("test-agent", io.Discard))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh enroll has empty ExistingNodeID / ExistingNodeToken.
	if _, err := eng.Enroll(context.Background(), "tok-fresh", false); err != nil {
		t.Fatal(err)
	}
	if len(api.enrollReqs) != 1 || api.enrollReqs[0].ExistingNodeID != "" || api.enrollReqs[0].ExistingNodeToken != "" {
		t.Fatalf("expected fresh enroll without existing creds, got %+v", api.enrollReqs)
	}

	// 2. Subsequent enroll without --force sends existing node_id and node_token.
	if _, err := eng.Enroll(context.Background(), "tok-inc", false); err != nil {
		t.Fatal(err)
	}
	if len(api.enrollReqs) != 2 || api.enrollReqs[1].ExistingNodeID != "node-1" || api.enrollReqs[1].ExistingNodeToken != "tok-1" {
		t.Fatalf("expected incremental enroll with existing creds, got %+v", api.enrollReqs[1])
	}

	// 3. --force omits existing creds (fresh enroll).
	if _, err := eng.Enroll(context.Background(), "tok-force", true); err != nil {
		t.Fatal(err)
	}
	if len(api.enrollReqs) != 3 || api.enrollReqs[2].ExistingNodeID != "" || api.enrollReqs[2].ExistingNodeToken != "" {
		t.Fatalf("expected force enroll to omit existing creds, got %+v", api.enrollReqs[2])
	}

	// 4. Mismatched control_url in existing credentials is rejected when force=false.
	otherCfg := Config{
		ControlURL: "https://other.control.local",
		StateDir:   stateDir,
	}
	otherCfg.ApplyDefaults()
	engOther, err := NewEngine(otherCfg, api, &mockBridge{}, logging.NewWithWriter("test-agent", io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engOther.Enroll(context.Background(), "tok-mismatch", false); err == nil {
		t.Fatal("expected mismatched control_url in existing credentials to fail")
	}
}
