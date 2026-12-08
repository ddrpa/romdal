package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"

	"romdal/pkg/protocol"
)

// ExecBridge invokes romdal-helper via `sudo -n /usr/local/libexec/romdal-helper` (zero CLI args)
// using anonymous Stdin/Stdout pipes. In rootless tests UseSudo can be set to false.
type ExecBridge struct {
	HelperPath string
	UseSudo    bool
	Stderr     io.Writer
}

// NewExecBridge creates a production ExecBridge using sudo -n with zero CLI arguments.
func NewExecBridge(helperPath string) *ExecBridge {
	if helperPath == "" {
		helperPath = "/usr/local/libexec/romdal-helper"
	}
	return &ExecBridge{
		HelperPath: helperPath,
		UseSudo:    true,
		Stderr:     os.Stderr,
	}
}

// Call sends an IPCRequest over Stdin and decodes the IPCResponse from Stdout.
func (b *ExecBridge) Call(ctx context.Context, req protocol.IPCRequest) (*protocol.IPCResponse, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal ipc request: %w", err)
	}
	if len(payload) > protocol.MaxIPCRequestBytes {
		return nil, fmt.Errorf("ipc request exceeds %d bytes", protocol.MaxIPCRequestBytes)
	}

	var cmd *exec.Cmd
	if b.UseSudo {
		// Strictly zero arguments passed to romdal-helper (matches sudoers NOPASSWD: /usr/local/libexec/romdal-helper "").
		cmd = exec.CommandContext(ctx, "sudo", "-n", b.HelperPath)
	} else {
		cmd = exec.CommandContext(ctx, b.HelperPath)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if stderr.Len() > 0 && b.Stderr != nil {
		_, _ = b.Stderr.Write(stderr.Bytes())
	}

	var resp protocol.IPCResponse
	if stdout.Len() > 0 {
		if decErr := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); decErr == nil {
			return &resp, nil
		}
	}

	if runErr != nil {
		return nil, fmt.Errorf("helper execution failed: %w (stderr: %s)", runErr, stderr.String())
	}
	return nil, fmt.Errorf("invalid helper stdout: %s", stdout.String())
}
