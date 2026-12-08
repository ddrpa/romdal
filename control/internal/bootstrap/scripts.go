package bootstrap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"romdal/deploy"
	"romdal/pkg/protocol"
)

func renderInstallScript(tok, baseURL string, opts Options, cfg protocol.BootstrapConfig, bundle *resolvedBundle) (string, error) {
	controlURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	hasCA := strings.TrimSpace(opts.CACertPEM) != ""
	agentYAML, err := renderAgentYAML(controlURL, hasCA, cfg)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	b.WriteString("main() {\n")
	b.WriteString("    if [[ ${EUID} -ne 0 ]]; then\n")
	b.WriteString("        echo 'install.sh must be run as root' >&2\n")
	b.WriteString("        exit 1\n")
	b.WriteString("    fi\n\n")
	b.WriteString("    local BOOTSTRAP_TOKEN=" + shellQuote(tok) + "\n")
	b.WriteString("    local BUNDLE_URL=" + shellQuote(bundle.bundleURL) + "\n")
	b.WriteString("    local BUNDLE_SHA256=" + shellQuote(bundle.bundleSHA256) + "\n")
	b.WriteString("    local TMPDIR_WORK\n")
	b.WriteString("    TMPDIR_WORK=\"$(mktemp -d)\"\n")
	b.WriteString("    chmod 0700 \"$TMPDIR_WORK\"\n")
	b.WriteString("    trap 'rm -rf \"$TMPDIR_WORK\"' EXIT\n\n")

	b.WriteString("    if ! id -u romdal >/dev/null 2>&1; then\n")
	b.WriteString("        useradd --system --shell /sbin/nologin --home-dir /var/lib/romdal --no-create-home romdal\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    install -d -m 0755 -o root -g root /usr/local/bin /usr/local/libexec\n")
	b.WriteString("    install -d -m 0750 -o root -g romdal /etc/romdal\n")
	b.WriteString("    install -d -m 0700 -o romdal -g romdal /var/lib/romdal /var/lib/romdal/identity /var/lib/romdal/staging\n")
	b.WriteString("    install -d -m 0700 -o root -g root /etc/romdal-helper /etc/romdal-helper/policies.d /var/lib/romdal-helper /var/lib/romdal-helper/rollback\n\n")

	if hasCA {
		writeHeredoc(&b, "/etc/romdal/ca.crt", opts.CACertPEM, "0640", "root:romdal")
	}

	b.WriteString("    local CURL_ARGS=(-fsSL)\n")
	b.WriteString("    if [[ -f /etc/romdal/ca.crt ]]; then\n")
	b.WriteString("        CURL_ARGS+=(--cacert /etc/romdal/ca.crt)\n")
	b.WriteString("    fi\n")
	b.WriteString("    curl \"${CURL_ARGS[@]}\" --config - -o \"$TMPDIR_WORK/bundle.tar.gz\" \"$BUNDLE_URL\" <<EOF\n")
	b.WriteString("header = \"Authorization: Bearer ${BOOTSTRAP_TOKEN}\"\n")
	b.WriteString("EOF\n\n")

	b.WriteString("    local ACTUAL_SHA\n")
	b.WriteString("    if command -v sha256sum >/dev/null 2>&1; then\n")
	b.WriteString("        ACTUAL_SHA=\"$(sha256sum \"$TMPDIR_WORK/bundle.tar.gz\" | awk '{print $1}')\"\n")
	b.WriteString("    else\n")
	b.WriteString("        ACTUAL_SHA=\"$(openssl dgst -sha256 \"$TMPDIR_WORK/bundle.tar.gz\" | awk '{print $NF}')\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ \"$ACTUAL_SHA\" != \"$BUNDLE_SHA256\" ]]; then\n")
	b.WriteString("        echo \"Bundle SHA-256 mismatch: expected $BUNDLE_SHA256, got $ACTUAL_SHA\" >&2\n")
	b.WriteString("        exit 1\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    mkdir -p \"$TMPDIR_WORK/unpack\"\n")
	b.WriteString("    tar -xzf \"$TMPDIR_WORK/bundle.tar.gz\" -C \"$TMPDIR_WORK/unpack\" --no-same-owner --no-same-permissions\n")
	b.WriteString("    if [[ -L \"$TMPDIR_WORK/unpack/romdal-agent\" || ! -f \"$TMPDIR_WORK/unpack/romdal-agent\" ]]; then\n")
	b.WriteString("        echo 'Invalid bundle: romdal-agent missing or symlink' >&2; exit 1\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ -L \"$TMPDIR_WORK/unpack/romdal-helper\" || ! -f \"$TMPDIR_WORK/unpack/romdal-helper\" ]]; then\n")
	b.WriteString("        echo 'Invalid bundle: romdal-helper missing or symlink' >&2; exit 1\n")
	b.WriteString("    fi\n")
	b.WriteString("    install -m 0755 -o root -g root \"$TMPDIR_WORK/unpack/romdal-agent\" /usr/local/bin/romdal-agent\n")
	b.WriteString("    install -m 0755 -o root -g root \"$TMPDIR_WORK/unpack/romdal-helper\" /usr/local/libexec/romdal-helper\n")

	writeHeredoc(&b, "/usr/local/libexec/romdal-boot-guard.sh", deploy.BootGuardScript, "0755", "root:root")
	writeHeredoc(&b, "/etc/sudoers.d/romdal-agent", deploy.SudoersRule, "0440", "root:root")
	b.WriteString("    if command -v visudo >/dev/null 2>&1; then\n")
	b.WriteString("        visudo -cf /etc/sudoers.d/romdal-agent\n")
	b.WriteString("    fi\n\n")

	writeHeredoc(&b, "/etc/systemd/system/romdal-agent.service", deploy.SystemdService, "0644", "root:root")
	writeHeredoc(&b, "/etc/systemd/system/romdal-agent.timer", deploy.SystemdTimer, "0644", "root:root")
	writeHeredoc(&b, "/etc/romdal/agent.yaml", agentYAML, "0640", "root:romdal")
	writeHeredoc(&b, "/etc/romdal-helper/allowed_signers", opts.AllowedSigners, "0600", "root:root")

	if err := writePolicies(&b, cfg.Policies, true); err != nil {
		return "", err
	}

	b.WriteString("    /usr/local/libexec/romdal-helper --self-check\n")
	b.WriteString("    /usr/local/bin/romdal-agent --self-check --config /etc/romdal/agent.yaml\n")
	b.WriteString("    su -s /bin/sh romdal -c " + shellQuote("/usr/local/bin/romdal-agent enroll --config /etc/romdal/agent.yaml --token "+shellQuote(tok)) + "\n")
	b.WriteString("    systemctl daemon-reload\n")
	b.WriteString("    systemctl enable --now romdal-agent.timer\n")
	b.WriteString("    echo 'Römdal agent installed and enrolled successfully.'\n")
	b.WriteString("}\n\n")
	b.WriteString("main \"$@\"\n")
	return b.String(), nil
}

func renderReenrollScript(tok, targetNodeID, baseURL string, opts Options, effectiveCfg, overrideCfg protocol.BootstrapConfig) (string, error) {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	b.WriteString("main() {\n")
	b.WriteString("    if [[ ${EUID} -ne 0 ]]; then\n")
	b.WriteString("        echo 'reenroll.sh must be run as root' >&2\n")
	b.WriteString("        exit 1\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ ! -x /usr/local/bin/romdal-agent ]]; then\n")
	b.WriteString("        echo 'romdal-agent is not installed; run install.sh instead' >&2\n")
	b.WriteString("        exit 1\n")
	b.WriteString("    fi\n\n")

	writeNodeIDGuard(&b, targetNodeID)

	hasCA := strings.TrimSpace(opts.CACertPEM) != ""
	if hasCA {
		writeHeredoc(&b, "/etc/romdal/ca.crt", opts.CACertPEM, "0640", "root:romdal")
	}
	controlURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	agentYAML, err := renderAgentYAML(controlURL, hasCA, effectiveCfg)
	if err != nil {
		return "", err
	}
	writeHeredoc(&b, "/etc/romdal/agent.yaml", agentYAML, "0640", "root:romdal")

	if strings.TrimSpace(opts.AllowedSigners) != "" {
		writeHeredoc(&b, "/etc/romdal-helper/allowed_signers", opts.AllowedSigners, "0600", "root:root")
	}
	if len(overrideCfg.Policies) > 0 {
		if err := writePolicies(&b, overrideCfg.Policies, true); err != nil {
			return "", err
		}
	}

	b.WriteString("    /usr/local/libexec/romdal-helper --self-check\n")
	b.WriteString("    /usr/local/bin/romdal-agent --self-check --config /etc/romdal/agent.yaml\n")
	b.WriteString("    su -s /bin/sh romdal -c " + shellQuote("/usr/local/bin/romdal-agent enroll --config /etc/romdal/agent.yaml --force --token "+shellQuote(tok)) + "\n")
	b.WriteString("    systemctl daemon-reload\n")
	b.WriteString("    systemctl enable --now romdal-agent.timer\n")
	b.WriteString("    echo 'Römdal agent re-enrolled successfully.'\n")
	b.WriteString("}\n\n")
	b.WriteString("main \"$@\"\n")
	return b.String(), nil
}

func renderRevokeScript(tok, targetNodeID, baseURL string, action protocol.BootstrapAction) string {
	ackURL := strings.TrimRight(baseURL, "/") + "/bootstrap/v1/revoke-ack"
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	b.WriteString("main() {\n")
	b.WriteString("    if [[ ${EUID} -ne 0 ]]; then\n")
	b.WriteString("        echo 'revoke.sh must be run as root' >&2\n")
	b.WriteString("        exit 1\n")
	b.WriteString("    fi\n\n")

	writeNodeIDGuard(&b, targetNodeID)

	b.WriteString("    local BOOTSTRAP_TOKEN=" + shellQuote(tok) + "\n")
	b.WriteString("    local ACK_URL=" + shellQuote(ackURL) + "\n")
	b.WriteString("    local MODE=" + shellQuote(string(action)) + "\n")
	b.WriteString("    local TMP_CA=''\n")
	b.WriteString("    trap '[[ -n \"$TMP_CA\" ]] && rm -f \"$TMP_CA\"' EXIT\n")
	b.WriteString("    if [[ -f /etc/romdal/ca.crt ]]; then\n")
	b.WriteString("        TMP_CA=\"$(mktemp)\"\n")
	b.WriteString("        cp -f /etc/romdal/ca.crt \"$TMP_CA\"\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    systemctl disable --now romdal-agent.timer romdal-agent.service 2>/dev/null || true\n")
	if action == protocol.BootstrapActionUninstall {
		b.WriteString("    rm -f /etc/systemd/system/romdal-agent.timer /etc/systemd/system/romdal-agent.service\n")
		b.WriteString("    systemctl daemon-reload 2>/dev/null || true\n")
		b.WriteString("    rm -f /etc/sudoers.d/romdal-agent /usr/local/bin/romdal-agent /usr/local/libexec/romdal-helper /usr/local/libexec/romdal-boot-guard.sh\n")
		b.WriteString("    rm -rf /var/lib/romdal /etc/romdal /etc/romdal-helper /var/lib/romdal-helper /usr/share/romdal-helper\n")
		b.WriteString("    userdel romdal 2>/dev/null || true\n")
	} else {
		b.WriteString("    rm -f /var/lib/romdal/identity/credentials.json /var/lib/romdal/state.db /var/lib/romdal/agent.lock\n")
	}

	b.WriteString("\n    local CURL_ARGS=(-fsSL -X POST -H 'Content-Type: application/json')\n")
	b.WriteString("    if [[ -n \"$TMP_CA\" ]]; then\n")
	b.WriteString("        CURL_ARGS+=(--cacert \"$TMP_CA\")\n")
	b.WriteString("    fi\n")
	b.WriteString("    local HOST_NAME\n")
	b.WriteString("    HOST_NAME=\"$(hostname 2>/dev/null || echo unknown)\"\n")
	b.WriteString("    curl \"${CURL_ARGS[@]}\" --config - -d \"{\\\"hostname\\\":\\\"${HOST_NAME}\\\",\\\"mode\\\":\\\"${MODE}\\\"}\" \"$ACK_URL\" <<EOF\n")
	b.WriteString("header = \"Authorization: Bearer ${BOOTSTRAP_TOKEN}\"\n")
	b.WriteString("EOF\n")
	b.WriteString("    echo \"Römdal host ${MODE} completed.\"\n")
	b.WriteString("}\n\n")
	b.WriteString("main \"$@\"\n")
	return b.String()
}

func writeNodeIDGuard(b *strings.Builder, targetNodeID string) {
	b.WriteString("    local TARGET_NODE_ID=" + shellQuote(targetNodeID) + "\n")
	b.WriteString("    local CREDS_FILE='/var/lib/romdal/identity/credentials.json'\n")
	b.WriteString("    if [[ -f \"$CREDS_FILE\" && \"${ROMDAL_FORCE:-0}\" != '1' ]]; then\n")
	b.WriteString("        local LOCAL_NODE_ID\n")
	b.WriteString("        LOCAL_NODE_ID=\"$(sed -n 's/.*\"node_id\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p' \"$CREDS_FILE\" | head -n 1)\"\n")
	b.WriteString("        if [[ -n \"$LOCAL_NODE_ID\" && \"$LOCAL_NODE_ID\" != \"$TARGET_NODE_ID\" ]]; then\n")
	b.WriteString("            echo \"Refusing to run: local node_id ($LOCAL_NODE_ID) != target ($TARGET_NODE_ID). Set ROMDAL_FORCE=1 to override.\" >&2\n")
	b.WriteString("            exit 1\n")
	b.WriteString("        fi\n")
	b.WriteString("    fi\n\n")
}

func renderAgentYAML(controlURL string, hasCA bool, cfg protocol.BootstrapConfig) (string, error) {
	actions, err := protocol.NormalizeEnabledActions(cfg.EnabledActions)
	if err != nil {
		return "", fmt.Errorf("invalid enabled_actions: %w", err)
	}
	cruiseInterval := nonEmptyOr(cfg.CruiseInterval, "1h")
	cruiseJitter := nonEmptyOr(cfg.CruiseJitter, "5m")
	burstTTL := nonEmptyOr(cfg.BurstTTL, "6h")
	maxRetries := cfg.MaxTaskRetries
	if maxRetries <= 0 {
		maxRetries = 5
	}
	debugMode := cfg.DebugMode != nil && *cfg.DebugMode

	doc := map[string]any{
		"control_url":      controlURL,
		"debug_mode":       debugMode,
		"enabled_actions":  actions,
		"state_dir":        "/var/lib/romdal",
		"helper_bin_path":  "/usr/local/libexec/romdal-helper",
		"cruise_interval":  cruiseInterval,
		"cruise_jitter":    cruiseJitter,
		"burst_ttl":        burstTTL,
		"max_task_retries": maxRetries,
	}
	if hasCA {
		doc["ca_cert_path"] = "/etc/romdal/ca.crt"
	} else {
		doc["ca_cert_path"] = ""
	}
	if cfg.TaskTimeout != "" {
		doc["task_timeout"] = cfg.TaskTimeout
	}
	if cfg.HTTPTimeout != "" {
		doc["http_timeout"] = cfg.HTTPTimeout
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func writePolicies(b *strings.Builder, policies map[string]any, cleanExisting bool) error {
	if len(policies) == 0 {
		return nil
	}
	if cleanExisting {
		b.WriteString("    rm -f /etc/romdal-helper/policies.d/*.yaml /etc/romdal-helper/policies.d/*.yml\n\n")
	}
	keys := make([]string, 0, len(policies))
	for k := range policies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		content, err := renderPolicyYAML(policies[k])
		if err != nil {
			return err
		}
		writeHeredoc(b, "/etc/romdal-helper/policies.d/"+k+".yaml", content, "0600", "root:root")
	}
	return nil
}

func writeHeredoc(b *strings.Builder, dest, content, mode, owner string) {
	delim := randomDelimiter()
	tmpExpr := dest + ".tmp.$$"
	b.WriteString("    cat > " + shellQuote(tmpExpr) + " <<'" + delim + "'\n")
	b.WriteString(content)
	if content != "" && !strings.HasSuffix(content, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(delim + "\n")
	b.WriteString("    chown " + owner + " " + shellQuote(tmpExpr) + "\n")
	b.WriteString("    chmod " + mode + " " + shellQuote(tmpExpr) + "\n")
	b.WriteString("    mv -f " + shellQuote(tmpExpr) + " " + shellQuote(dest) + "\n\n")
}

func randomDelimiter() string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("__ROMDAL_EOF_%s__", hex.EncodeToString(buf[:]))
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func nonEmptyOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}
