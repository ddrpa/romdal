package helper

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"romdal/agent/modules/nginx"
	"romdal/agent/pkg/sdk"
	"romdal/pkg/protocol"
)

const nginxReloadTimeout = 30 * time.Second

// NginxReload reloads the nginx service via systemd.
func NginxReload(cfg Config, rawParams json.RawMessage) (map[string]any, string, error) {
	cfg.normalize()
	if _, err := sdk.ValidateRemoteParams[nginx.ReloadParams](rawParams); err != nil {
		return nil, "nginx", err
	}
	if err := cfg.NginxReloadRunner(); err != nil {
		return nil, "nginx", sdk.NewError(protocol.ErrNginxReloadFailed, err.Error())
	}
	return map[string]any{
		"service":  "nginx",
		"action":   "reload",
		"reloaded": true,
	}, "nginx", nil
}

// defaultReloadNginx executes hardcoded absolute systemctl reload without invoking any shell.
func defaultReloadNginx() error {
	ctx, cancel := context.WithTimeout(context.Background(), nginxReloadTimeout)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "reload", "nginx").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl reload nginx failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
