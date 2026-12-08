package helper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"romdal/agent/pkg/sdk"
	"romdal/pkg/logging"
	"romdal/pkg/protocol"
)

// ExecuteIPC decodes a single IPCRequest from stdin (bounded by MaxIPCRequestBytes),
// dispatches the requested privileged action, and returns a structured IPCResponse.
func ExecuteIPC(cfg Config, stdin io.Reader) protocol.IPCResponse {
	cfg.normalize()
	start := time.Now()

	limited := io.LimitReader(stdin, protocol.MaxIPCRequestBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return errResp("", protocol.ErrInvalidRequest, fmt.Sprintf("read stdin: %v", err), start)
	}
	if len(raw) > protocol.MaxIPCRequestBytes {
		return errResp("", protocol.ErrInvalidRequest, "ipc request exceeds 2MB limit", start)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req protocol.IPCRequest
	if err := dec.Decode(&req); err != nil {
		return errResp("", protocol.ErrInvalidRequest, fmt.Sprintf("invalid ipc json: %v", err), start)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errResp(req.RequestID, protocol.ErrInvalidRequest, "unexpected trailing json data", start)
	}
	if req.RequestID == "" || req.Action == "" {
		return errResp(req.RequestID, protocol.ErrInvalidRequest, "request_id and action are required", start)
	}

	var (
		data      any
		targetKey string
		execErr   error
	)

	switch req.Action {
	case protocol.ActionSysCapabilities:
		ps, loadErr := LoadPolicies(cfg)
		if loadErr != nil {
			execErr = sdk.NewError(protocol.ErrInternal, loadErr.Error())
		} else {
			data = protocol.CapabilitiesResponse{Resources: ps.ListCapabilities()}
		}
	case protocol.ActionSysSelfUpdate:
		data, execErr = SelfUpdate(cfg, req.RemoteParams)
	case protocol.ActionSysVerifyHealth:
		data, execErr = VerifyHealth(cfg)
	case protocol.ActionCertChallengeMount:
		ps, loadErr := LoadPolicies(cfg)
		if loadErr != nil {
			execErr = sdk.NewError(protocol.ErrInternal, loadErr.Error())
		} else {
			data, targetKey, execErr = CertChallengeMount(cfg, ps, req.RemoteParams)
		}
	case protocol.ActionCertDeploy:
		ps, loadErr := LoadPolicies(cfg)
		if loadErr != nil {
			execErr = sdk.NewError(protocol.ErrInternal, loadErr.Error())
		} else {
			data, targetKey, execErr = CertDeploy(cfg, ps, req.RemoteParams)
		}
	case protocol.ActionCertRollback:
		ps, loadErr := LoadPolicies(cfg)
		if loadErr != nil {
			execErr = sdk.NewError(protocol.ErrInternal, loadErr.Error())
		} else {
			data, targetKey, execErr = CertRollback(cfg, ps, req.RemoteParams)
		}
	case protocol.ActionCertChallengeCleanup:
		ps, loadErr := LoadPolicies(cfg)
		if loadErr != nil {
			execErr = sdk.NewError(protocol.ErrInternal, loadErr.Error())
		} else {
			data, targetKey, execErr = CertChallengeCleanup(cfg, ps, req.RemoteParams)
		}
	case protocol.ActionNginxReload:
		data, targetKey, execErr = NginxReload(cfg, req.RemoteParams)
	default:
		execErr = sdk.NewError(protocol.ErrInvalidRequest, fmt.Sprintf("unknown action %q", req.Action))
	}

	durMS := time.Since(start).Milliseconds()
	if execErr != nil {
		code := protocol.ErrInternal
		var sdkErr *sdk.Error
		if errors.As(execErr, &sdkErr) && sdkErr.Code != "" {
			code = sdkErr.Code
		}
		cfg.Logger.Log(logging.Entry{
			Level:      logging.LevelError,
			RequestID:  req.RequestID,
			TaskID:     req.TaskID,
			Action:     req.Action,
			TargetKey:  targetKey,
			Result:     "FAILED",
			DurationMS: durMS,
			ErrorCode:  code,
			Msg:        execErr.Error(),
		})
		return protocol.IPCResponse{
			RequestID:    req.RequestID,
			OK:           false,
			ErrorCode:    code,
			ErrorMessage: execErr.Error(),
			DurationMS:   durMS,
		}
	}

	var dataJSON json.RawMessage
	if data != nil {
		dataJSON, _ = json.Marshal(data)
	}

	cfg.Logger.Log(logging.Entry{
		Level:      logging.LevelInfo,
		RequestID:  req.RequestID,
		TaskID:     req.TaskID,
		Action:     req.Action,
		TargetKey:  targetKey,
		Result:     "OK",
		DurationMS: durMS,
		Msg:        "privileged action completed",
	})

	return protocol.IPCResponse{
		RequestID:  req.RequestID,
		OK:         true,
		Data:       dataJSON,
		DurationMS: durMS,
	}
}

func errResp(reqID, code, msg string, start time.Time) protocol.IPCResponse {
	return protocol.IPCResponse{
		RequestID:    reqID,
		OK:           false,
		ErrorCode:    code,
		ErrorMessage: msg,
		DurationMS:   time.Since(start).Milliseconds(),
	}
}
