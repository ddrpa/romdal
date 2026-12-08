package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"romdal/agent/internal/sysmod"
	"romdal/agent/modules/cert"
	"romdal/agent/pkg/sdk"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
	"romdal/pkg/version"
)

// ControlAPI abstracts romdal-control endpoints for unit testing and production HTTP client.
type ControlAPI interface {
	Enroll(ctx context.Context, req protocol.EnrollRequest) (*protocol.EnrollResponse, error)
	Poll(ctx context.Context, creds Credentials, req protocol.PollRequest) (*protocol.PollResponse, error)
	Ack(ctx context.Context, creds Credentials, req protocol.AckRequest) error
	GetRelease(ctx context.Context, creds Credentials, version string) (*protocol.ReleaseMetadata, error)
	DownloadReleaseBundle(ctx context.Context, creds Credentials, version, bundleURL, destPath string) error
}

// Engine is the single-process state machine for romdal-agent.
type Engine struct {
	cfg      Config
	api      ControlAPI
	bridge   sdk.BridgeCaller
	registry *sdk.Registry
	logger   *logging.Logger
	nowFunc  func() time.Time
	hostname string
	state    AgentState
}

// NewEngine constructs a configured Engine with built-in sys and enabled business modules.
func NewEngine(cfg Config, api ControlAPI, br sdk.BridgeCaller, logger *logging.Logger) (*Engine, error) {
	cfg.ApplyDefaults()
	if logger == nil {
		logger = logging.New("romdal-agent")
	}
	hn, _ := os.Hostname()
	if hn == "" {
		hn = "unknown"
	}

	e := &Engine{
		cfg:      cfg,
		api:      api,
		bridge:   br,
		registry: sdk.NewRegistry(cfg.EnabledActions),
		logger:   logger,
		nowFunc:  time.Now,
		hostname: hn,
	}

	// Register built-in system module (always active).
	sysMod := sysmod.NewModule(cfg.StateDir, func(m protocol.NodeMode) {
		e.applyMode(m)
	}, e)
	if err := e.registry.RegisterModule(sysMod, true); err != nil {
		return nil, err
	}

	// Register optional business modules gated per action by enabled_actions.
	if err := e.registry.RegisterModule(cert.NewModule(), false); err != nil {
		return nil, err
	}

	return e, nil
}

// RegisterModule allows tests or extensions to register custom modules into the engine.
func (e *Engine) RegisterModule(m sdk.Module, force bool) error {
	return e.registry.RegisterModule(m, force)
}

// FetchRelease implements sysmod.ReleaseFetcher using ControlAPI.
func (e *Engine) FetchRelease(ctx context.Context, ver, stagingDir string) (string, string, string, error) {
	creds, err := LoadCredentials(e.cfg.StateDir)
	if err != nil {
		return "", "", "", err
	}
	meta, err := e.api.GetRelease(ctx, creds, ver)
	if err != nil {
		return "", "", "", err
	}

	bundleFile := fmt.Sprintf("romdal-bundle-v%s.tar.gz", ver)
	manifestFile := "manifest.json"
	sigFile := "manifest.json.sig"

	if err := os.WriteFile(filepath.Join(stagingDir, manifestFile), meta.ManifestJSON, 0600); err != nil {
		return "", "", "", err
	}
	if err := os.WriteFile(filepath.Join(stagingDir, sigFile), []byte(meta.SignaturePEM), 0600); err != nil {
		return "", "", "", err
	}
	if err := e.api.DownloadReleaseBundle(ctx, creds, ver, meta.BundleURL, filepath.Join(stagingDir, bundleFile)); err != nil {
		return "", "", "", err
	}
	return bundleFile, manifestFile, sigFile, nil
}

// Enroll performs zero-trust bootstrap registration (fresh or incremental) and writes identity/credentials.json (0600).
// It acquires a blocking flock on agent.lock so any in-flight RunOnce timer pulse completes before credentials rotate.
func (e *Engine) Enroll(ctx context.Context, bootstrapToken string, force bool) (*Credentials, error) {
	if err := os.MkdirAll(e.cfg.StateDir, 0700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(e.cfg.StateDir, "agent.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	req := protocol.EnrollRequest{
		BootstrapToken: bootstrapToken,
		Hostname:       e.hostname,
	}

	if !force {
		existing, loadErr := LoadCredentials(e.cfg.StateDir)
		if loadErr == nil {
			existingURL := strings.TrimRight(strings.TrimSpace(existing.ControlURL), "/")
			if existingURL != "" && existingURL != e.cfg.ControlURL {
				return nil, fmt.Errorf("existing credentials belong to different control_url %q (current %q)", existingURL, e.cfg.ControlURL)
			}
			req.ExistingNodeID = existing.NodeID
			req.ExistingNodeToken = existing.NodeToken
		} else if !os.IsNotExist(loadErr) {
			return nil, fmt.Errorf("load existing credentials: %w", loadErr)
		}
	}

	req.Capabilities = e.queryCapabilities(ctx, protocol.ModeCruise)
	resp, err := e.api.Enroll(ctx, req)
	if err != nil {
		return nil, err
	}
	creds := Credentials{
		NodeID:     resp.NodeID,
		NodeToken:  resp.NodeToken,
		ControlURL: e.cfg.ControlURL,
	}
	if err := SaveCredentials(e.cfg.StateDir, creds); err != nil {
		return nil, err
	}
	return &creds, nil
}

// RunOnce executes a single Systemd timer pulse.
func (e *Engine) RunOnce(ctx context.Context) error {
	if err := os.MkdirAll(e.cfg.StateDir, 0700); err != nil {
		return err
	}

	// 1. Non-blocking flock to prevent concurrent execution.
	lockPath := filepath.Join(e.cfg.StateDir, "agent.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			e.logger.Log(logging.Entry{Level: logging.LevelInfo, Action: "engine.lock", Result: "SKIPPED", Msg: "another agent instance is running"})
			return nil
		}
		return fmt.Errorf("flock %s: %w", lockPath, err)
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	// 2. Startup health verification gate (commits pending self-update if healthy).
	if e.bridge != nil {
		if resp, err := e.bridge.Call(ctx, protocol.IPCRequest{
			RequestID: fmt.Sprintf("health-%d", e.nowFunc().UnixNano()),
			Action:    protocol.ActionSysVerifyHealth,
		}); err != nil || !resp.OK {
			e.logger.Log(logging.Entry{
				Level:     logging.LevelError,
				Action:    protocol.ActionSysVerifyHealth,
				Result:    "FAILED",
				ErrorCode: protocol.ErrIPCFailed,
				Msg:       fmt.Sprintf("health verification failed: err=%v resp=%+v", err, resp),
			})
			return fmt.Errorf("startup health verification failed")
		}
	}

	// 3. Load credentials and state.db.
	creds, err := LoadCredentials(e.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("load credentials: %w", err)
	}
	st, err := LoadState(e.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("load state: %w", err)
	}
	now := e.nowFunc().UTC()
	st.PruneJournal(now, 7*24*time.Hour)
	e.state = st

	// 4. Dual-mode backoff check (cruise vs burst + burst_ttl fallback).
	if e.state.Mode == protocol.ModeBurst && !e.state.BurstExpiresAt.IsZero() && !now.Before(e.state.BurstExpiresAt) {
		e.logger.Log(logging.Entry{
			Level:  logging.LevelWarn,
			Action: "engine.mode",
			Result: "CRUISE",
			Msg:    "burst_ttl expired; degrading to cruise mode",
		})
		e.applyMode(protocol.ModeCruise)
	}
	if e.state.Mode == protocol.ModeCruise && !e.state.NextPollAt.IsZero() && now.Before(e.state.NextPollAt) {
		// Silent exit (zero network traffic).
		return SaveState(e.cfg.StateDir, e.state)
	}

	// 6. Query local non-sensitive capabilities and poll control plane.
	caps := e.queryCapabilities(ctx, e.state.Mode)
	pollResp, err := e.api.Poll(ctx, creds, protocol.PollRequest{Capabilities: caps})
	if err != nil {
		// Advance cruise next_poll_at even on error? No, retry on next wake if cruise poll failed,
		// or keep burst bounded by burst_ttl.
		_ = SaveState(e.cfg.StateDir, e.state)
		return err
	}

	if pollResp.DesiredMode != "" && pollResp.DesiredMode != e.state.Mode {
		e.applyMode(pollResp.DesiredMode)
	}

	if pollResp.Task == nil {
		if e.state.Mode == protocol.ModeCruise {
			e.scheduleNextCruisePoll(now)
		}
		return SaveState(e.cfg.StateDir, e.state)
	}

	task := *pollResp.Task

	// 7. Executed Journal idempotency check (7-day window).
	if rec, ok := e.state.ExecutedJournal[task.TaskID]; ok {
		e.logger.Log(logging.Entry{
			Level:  logging.LevelInfo,
			TaskID: task.TaskID,
			Action: task.TaskType,
			Result: "REPLAY_ACK",
			Msg:    "task already in executed journal; re-sending ack",
		})
		if err := e.api.Ack(ctx, creds, rec.Ack); err != nil {
			_ = SaveState(e.cfg.StateDir, e.state)
			return err
		}
		if rec.Ack.Status == protocol.AckTerminalFailed {
			e.applyMode(protocol.ModeCruise)
		}
		return SaveState(e.cfg.StateDir, e.state)
	}

	// Entering task execution switches to burst mode unless task explicitly sets mode later.
	e.applyMode(protocol.ModeBurst)
	e.executeTask(ctx, creds, task)
	return SaveState(e.cfg.StateDir, e.state)
}

func (e *Engine) executeTask(ctx context.Context, creds Credentials, task protocol.TaskEnvelope) {
	start := e.nowFunc()
	handler, ok := e.registry.Lookup(task.TaskType)
	if !ok {
		e.recordFailureAndAck(ctx, creds, task, protocol.ErrActionDisabled, fmt.Sprintf("action %q not enabled on node", task.TaskType), start, true)
		return
	}

	taskCtx, cancel := context.WithTimeout(ctx, e.cfg.TaskTimeout)
	defer cancel()

	output, err := handler(taskCtx, sdk.TaskContext{
		TaskID: task.TaskID,
		Bridge: e.bridge,
	}, task.RemoteParams)
	if err != nil {
		code := protocol.ErrInternal
		var sdkErr *sdk.Error
		if errors.As(err, &sdkErr) && sdkErr.Code != "" {
			code = sdkErr.Code
		}
		e.recordFailureAndAck(ctx, creds, task, code, err.Error(), start, false)
		return
	}

	// Completed! Clear failure count, record in ExecutedJournal, and send Ack.
	attempts := e.state.FailureCounts[task.TaskID] + 1
	delete(e.state.FailureCounts, task.TaskID)

	var resultJSON json.RawMessage
	if output != nil {
		resultJSON, _ = json.Marshal(output)
	}
	ackReq := protocol.AckRequest{
		TaskID:     task.TaskID,
		Status:     protocol.AckSucceeded,
		Attempts:   attempts,
		Result:     resultJSON,
		DurationMS: e.nowFunc().Sub(start).Milliseconds(),
	}
	e.state.ExecutedJournal[task.TaskID] = JournalRecord{
		TaskID:      task.TaskID,
		Ack:         ackReq,
		CompletedAt: e.nowFunc().UTC(),
	}

	if err := e.api.Ack(ctx, creds, ackReq); err != nil {
		e.logger.Log(logging.Entry{
			Level:     logging.LevelWarn,
			TaskID:    task.TaskID,
			Action:    task.TaskType,
			Result:    "ACK_RETRY_PENDING",
			ErrorCode: protocol.ErrInternal,
			Msg:       fmt.Sprintf("ack delivery failed (cached in journal): %v", err),
		})
	}
}

func (e *Engine) recordFailureAndAck(ctx context.Context, creds Credentials, task protocol.TaskEnvelope, errCode, errMsg string, start time.Time, immediateTerminal bool) {
	e.state.FailureCounts[task.TaskID]++
	failures := e.state.FailureCounts[task.TaskID]

	ackStatus := protocol.AckRetrying
	if immediateTerminal || failures >= e.cfg.MaxTaskRetries {
		ackStatus = protocol.AckTerminalFailed
		delete(e.state.FailureCounts, task.TaskID)
	}

	ackReq := protocol.AckRequest{
		TaskID:       task.TaskID,
		Status:       ackStatus,
		Attempts:     failures,
		ErrorCode:    errCode,
		ErrorMessage: errMsg,
		DurationMS:   e.nowFunc().Sub(start).Milliseconds(),
	}
	if ackStatus == protocol.AckTerminalFailed {
		e.state.ExecutedJournal[task.TaskID] = JournalRecord{
			TaskID:      task.TaskID,
			Ack:         ackReq,
			CompletedAt: e.nowFunc().UTC(),
		}
	}

	e.logger.Log(logging.Entry{
		Level:      logging.LevelError,
		TaskID:     task.TaskID,
		Action:     task.TaskType,
		Result:     string(ackStatus),
		DurationMS: ackReq.DurationMS,
		ErrorCode:  errCode,
		Msg:        errMsg,
	})
	if err := e.api.Ack(ctx, creds, ackReq); err != nil {
		e.logger.Log(logging.Entry{
			Level:     logging.LevelWarn,
			TaskID:    task.TaskID,
			Action:    task.TaskType,
			Result:    "ACK_RETRY_PENDING",
			ErrorCode: protocol.ErrInternal,
			Msg:       fmt.Sprintf("ack delivery failed: %v", err),
		})
		return
	}
	if ackStatus == protocol.AckTerminalFailed {
		e.applyMode(protocol.ModeCruise)
	}
}

func (e *Engine) applyMode(mode protocol.NodeMode) {
	now := e.nowFunc().UTC()
	e.state.Mode = mode
	if mode == protocol.ModeBurst {
		e.state.BurstExpiresAt = now.Add(e.cfg.BurstTTL)
		e.state.NextPollAt = time.Time{}
	} else {
		e.state.BurstExpiresAt = time.Time{}
		e.scheduleNextCruisePoll(now)
	}
}

func (e *Engine) scheduleNextCruisePoll(now time.Time) {
	var jitter time.Duration
	if e.cfg.CruiseJitter > 0 {
		var b [8]byte
		_, _ = rand.Read(b[:])
		v := binary.BigEndian.Uint64(b[:])
		jitter = time.Duration(v % uint64(e.cfg.CruiseJitter))
	}
	e.state.NextPollAt = now.Add(e.cfg.CruiseInterval + jitter)
}

func (e *Engine) queryCapabilities(ctx context.Context, mode protocol.NodeMode) protocol.NodeCapabilities {
	resources := make(map[string][]string)
	if e.bridge != nil {
		resp, err := e.bridge.Call(ctx, protocol.IPCRequest{
			RequestID: fmt.Sprintf("caps-%d", e.nowFunc().UnixNano()),
			Action:    protocol.ActionSysCapabilities,
		})
		if err == nil && resp.OK && len(resp.Data) > 0 {
			var capResp protocol.CapabilitiesResponse
			if err := json.Unmarshal(resp.Data, &capResp); err == nil && capResp.Resources != nil {
				resources = capResp.Resources
			}
		}
	}
	return protocol.NodeCapabilities{
		EnabledActions: e.registry.RegisteredBusinessActions(),
		Resources:      resources,
		AgentVersion:   version.Version,
		Hostname:       e.hostname,
		CurrentMode:    mode,
	}
}
