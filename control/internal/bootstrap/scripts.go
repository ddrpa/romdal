package bootstrap

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"romdal/deploy"
	"romdal/pkg/protocol"
)

func renderInstallScript(tok, baseURL string, opts Options, cfg protocol.BootstrapConfig, bundle *resolvedBundle) (string, error) {
	controlURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	hasCA := strings.TrimSpace(opts.CACertPEM) != ""

	incomingPayload := struct {
		ControlURL string                   `json:"control_url"`
		HasCA      bool                     `json:"has_ca"`
		Config     protocol.BootstrapConfig `json:"config"`
	}{
		ControlURL: controlURL,
		HasCA:      hasCA,
		Config:     cfg,
	}
	incomingBytes, err := json.MarshalIndent(incomingPayload, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal incoming bootstrap payload: %w", err)
	}

	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	b.WriteString("_ROMDAL_TMPDIR=\"\"\n")
	b.WriteString("_ROMDAL_COMMITTED=0\n\n")
	b.WriteString("cleanup_and_rollback() {\n")
	b.WriteString("    if [[ \"${_ROMDAL_COMMITTED}\" -eq 0 && -n \"${_ROMDAL_TMPDIR}\" && -d \"${_ROMDAL_TMPDIR}/backup\" ]]; then\n")
	b.WriteString("        if [[ -f \"${_ROMDAL_TMPDIR}/backup/agent.yaml\" ]]; then\n")
	b.WriteString("            cp -a \"${_ROMDAL_TMPDIR}/backup/agent.yaml\" /etc/romdal/agent.yaml 2>/dev/null || true\n")
	b.WriteString("        fi\n")
	b.WriteString("        if [[ -f \"${_ROMDAL_TMPDIR}/backup/ca.crt\" ]]; then\n")
	b.WriteString("            cp -a \"${_ROMDAL_TMPDIR}/backup/ca.crt\" /etc/romdal/ca.crt 2>/dev/null || true\n")
	b.WriteString("        fi\n")
	b.WriteString("        if [[ -d \"${_ROMDAL_TMPDIR}/backup/policies.d\" ]]; then\n")
	b.WriteString("            rm -f /etc/romdal-helper/policies.d/*.yaml /etc/romdal-helper/policies.d/*.yml 2>/dev/null || true\n")
	b.WriteString("            cp -a \"${_ROMDAL_TMPDIR}/backup/policies.d/.\" /etc/romdal-helper/policies.d/ 2>/dev/null || true\n")
	b.WriteString("        fi\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ -n \"${_ROMDAL_TMPDIR}\" ]]; then\n")
	b.WriteString("        rm -rf \"${_ROMDAL_TMPDIR}\"\n")
	b.WriteString("    fi\n")
	b.WriteString("}\n\n")

	b.WriteString("main() {\n")
	b.WriteString("    if [[ ${EUID} -ne 0 ]]; then\n")
	b.WriteString("        echo 'install.sh must be run as root' >&2\n")
	b.WriteString("        exit 1\n")
	b.WriteString("    fi\n\n")
	b.WriteString("    local BOOTSTRAP_TOKEN=" + shellQuote(tok) + "\n")
	b.WriteString("    local BUNDLE_URL=" + shellQuote(bundle.bundleURL) + "\n")
	b.WriteString("    local BUNDLE_SHA256=" + shellQuote(bundle.bundleSHA256) + "\n")
	b.WriteString("    _ROMDAL_TMPDIR=\"$(mktemp -d)\"\n")
	b.WriteString("    chmod 0700 \"$_ROMDAL_TMPDIR\"\n")
	b.WriteString("    trap cleanup_and_rollback EXIT\n\n")

	b.WriteString("    mkdir -p \"$_ROMDAL_TMPDIR/backup\"\n")
	b.WriteString("    if [[ -f /etc/romdal/agent.yaml ]]; then\n")
	b.WriteString("        cp -a /etc/romdal/agent.yaml \"$_ROMDAL_TMPDIR/backup/agent.yaml\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ -f /etc/romdal/ca.crt ]]; then\n")
	b.WriteString("        cp -a /etc/romdal/ca.crt \"$_ROMDAL_TMPDIR/backup/ca.crt\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ -d /etc/romdal-helper/policies.d ]]; then\n")
	b.WriteString("        mkdir -p \"$_ROMDAL_TMPDIR/backup/policies.d\"\n")
	b.WriteString("        cp -a /etc/romdal-helper/policies.d/. \"$_ROMDAL_TMPDIR/backup/policies.d/\"\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    if ! id -u romdal >/dev/null 2>&1; then\n")
	b.WriteString("        useradd --system --shell /sbin/nologin --home-dir /var/lib/romdal --no-create-home romdal\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    install -d -m 0755 -o root -g root /usr/local/bin /usr/local/libexec\n")
	b.WriteString("    install -d -m 0750 -o root -g romdal /etc/romdal\n")
	b.WriteString("    install -d -m 0700 -o romdal -g romdal /var/lib/romdal /var/lib/romdal/identity /var/lib/romdal/staging\n")
	b.WriteString("    install -d -m 0700 -o root -g root /etc/romdal-helper /etc/romdal-helper/policies.d /var/lib/romdal-helper /var/lib/romdal-helper/rollback /var/lib/romdal-helper/challenges\n\n")

	if hasCA {
		writeHeredoc(&b, "/etc/romdal/ca.crt", opts.CACertPEM, "0640", "root:romdal")
	}

	b.WriteString("    local CURL_ARGS=(-fsSL)\n")
	b.WriteString("    if [[ -f /etc/romdal/ca.crt ]]; then\n")
	b.WriteString("        CURL_ARGS+=(--cacert /etc/romdal/ca.crt)\n")
	b.WriteString("    fi\n")
	b.WriteString("    curl \"${CURL_ARGS[@]}\" --config - -o \"$_ROMDAL_TMPDIR/bundle.tar.gz\" \"$BUNDLE_URL\" <<EOF\n")
	b.WriteString("header = \"Authorization: Bearer ${BOOTSTRAP_TOKEN}\"\n")
	b.WriteString("EOF\n\n")

	b.WriteString("    local ACTUAL_SHA\n")
	b.WriteString("    if command -v sha256sum >/dev/null 2>&1; then\n")
	b.WriteString("        ACTUAL_SHA=\"$(sha256sum \"$_ROMDAL_TMPDIR/bundle.tar.gz\" | awk '{print $1}')\"\n")
	b.WriteString("    else\n")
	b.WriteString("        ACTUAL_SHA=\"$(openssl dgst -sha256 \"$_ROMDAL_TMPDIR/bundle.tar.gz\" | awk '{print $NF}')\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ \"$ACTUAL_SHA\" != \"$BUNDLE_SHA256\" ]]; then\n")
	b.WriteString("        echo \"Bundle SHA-256 mismatch: expected $BUNDLE_SHA256, got $ACTUAL_SHA\" >&2\n")
	b.WriteString("        exit 1\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    mkdir -p \"$_ROMDAL_TMPDIR/unpack\"\n")
	b.WriteString("    tar -xzf \"$_ROMDAL_TMPDIR/bundle.tar.gz\" -C \"$_ROMDAL_TMPDIR/unpack\" --no-same-owner --no-same-permissions\n")
	b.WriteString("    if [[ -L \"$_ROMDAL_TMPDIR/unpack/romdal-agent\" || ! -f \"$_ROMDAL_TMPDIR/unpack/romdal-agent\" ]]; then\n")
	b.WriteString("        echo 'Invalid bundle: romdal-agent missing or symlink' >&2; exit 1\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ -L \"$_ROMDAL_TMPDIR/unpack/romdal-helper\" || ! -f \"$_ROMDAL_TMPDIR/unpack/romdal-helper\" ]]; then\n")
	b.WriteString("        echo 'Invalid bundle: romdal-helper missing or symlink' >&2; exit 1\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    local SKIP_BIN_INSTALL=0\n")
	b.WriteString("    if [[ -x /usr/local/bin/romdal-agent && -x /usr/local/libexec/romdal-helper ]]; then\n")
	b.WriteString("        local INSTALLED_VER\n")
	b.WriteString("        INSTALLED_VER=\"$(/usr/local/bin/romdal-agent --version 2>/dev/null || true)\"\n")
	b.WriteString("        chmod 0755 \"$_ROMDAL_TMPDIR/unpack/romdal-agent\"\n")
	b.WriteString("        if [[ -n \"$INSTALLED_VER\" ]] && ! \"$_ROMDAL_TMPDIR/unpack/romdal-agent\" --allow-install-over \"$INSTALLED_VER\"; then\n")
	b.WriteString("            echo \"Existing romdal-agent ($INSTALLED_VER) is newer than bundle; keeping installed binaries.\"\n")
	b.WriteString("            SKIP_BIN_INSTALL=1\n")
	b.WriteString("        fi\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [[ \"$SKIP_BIN_INSTALL\" -eq 0 ]]; then\n")
	b.WriteString("        install -m 0755 -o root -g root \"$_ROMDAL_TMPDIR/unpack/romdal-agent\" \"/usr/local/bin/.romdal-agent.new.$$\"\n")
	b.WriteString("        mv -f \"/usr/local/bin/.romdal-agent.new.$$\" /usr/local/bin/romdal-agent\n")
	b.WriteString("        install -m 0755 -o root -g root \"$_ROMDAL_TMPDIR/unpack/romdal-helper\" \"/usr/local/libexec/.romdal-helper.new.$$\"\n")
	b.WriteString("        mv -f \"/usr/local/libexec/.romdal-helper.new.$$\" /usr/local/libexec/romdal-helper\n")
	b.WriteString("    fi\n\n")

	writeHeredoc(&b, "/usr/local/libexec/romdal-boot-guard.sh", deploy.BootGuardScript, "0755", "root:root")
	writeHeredoc(&b, "/etc/sudoers.d/romdal-agent", deploy.SudoersRule, "0440", "root:root")
	b.WriteString("    if command -v visudo >/dev/null 2>&1; then\n")
	b.WriteString("        visudo -cf /etc/sudoers.d/romdal-agent\n")
	b.WriteString("    fi\n\n")

	writeHeredoc(&b, "/etc/systemd/system/romdal-agent.service", deploy.SystemdService, "0644", "root:root")
	writeHeredoc(&b, "/etc/systemd/system/romdal-agent.timer", deploy.SystemdTimer, "0644", "root:root")
	writeHeredoc(&b, "/etc/romdal-helper/allowed_signers", opts.AllowedSigners, "0600", "root:root")

	writeHeredocExpr(&b, "\"$_ROMDAL_TMPDIR/incoming.json\"", string(incomingBytes), "0600", "root:root")

	b.WriteString("    /usr/local/bin/romdal-agent apply-bootstrap --incoming \"$_ROMDAL_TMPDIR/incoming.json\"\n")
	b.WriteString("    chown root:romdal /etc/romdal/agent.yaml\n")
	b.WriteString("    chmod 0640 /etc/romdal/agent.yaml\n")
	b.WriteString("    if compgen -G '/etc/romdal-helper/policies.d/*.yaml' >/dev/null; then\n")
	b.WriteString("        chown root:root /etc/romdal-helper/policies.d/*.yaml\n")
	b.WriteString("        chmod 0600 /etc/romdal-helper/policies.d/*.yaml\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    /usr/local/libexec/romdal-helper --self-check\n")
	b.WriteString("    /usr/local/bin/romdal-agent --self-check\n")
	b.WriteString("    su -s /bin/sh romdal -c " + shellQuote("/usr/local/bin/romdal-agent enroll --token "+shellQuote(tok)) + "\n")
	b.WriteString("    _ROMDAL_COMMITTED=1\n")
	b.WriteString("    systemctl daemon-reload\n")
	b.WriteString("    systemctl enable --now romdal-agent.timer\n")
	b.WriteString("    echo 'Römdal agent installed and enrolled successfully.'\n")
	b.WriteString("}\n\n")
	b.WriteString("main \"$@\"\n")
	return b.String(), nil
}

func renderRevokeScript(tok, targetNodeID, baseURL string) string {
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
	b.WriteString("    local TMP_CA=''\n")
	b.WriteString("    trap '[[ -n \"$TMP_CA\" ]] && rm -f \"$TMP_CA\"' EXIT\n")
	b.WriteString("    if [[ -f /etc/romdal/ca.crt ]]; then\n")
	b.WriteString("        TMP_CA=\"$(mktemp)\"\n")
	b.WriteString("        cp -f /etc/romdal/ca.crt \"$TMP_CA\"\n")
	b.WriteString("    fi\n\n")

	b.WriteString("    systemctl disable --now romdal-agent.timer romdal-agent.service 2>/dev/null || true\n")
	b.WriteString("    rm -f /etc/systemd/system/romdal-agent.timer /etc/systemd/system/romdal-agent.service\n")
	b.WriteString("    systemctl daemon-reload 2>/dev/null || true\n")
	b.WriteString("    rm -f /etc/sudoers.d/romdal-agent /usr/local/bin/romdal-agent /usr/local/libexec/romdal-helper /usr/local/libexec/romdal-boot-guard.sh\n")
	b.WriteString("    rm -rf /var/lib/romdal /etc/romdal /etc/romdal-helper /var/lib/romdal-helper /usr/share/romdal-helper\n")
	b.WriteString("    userdel romdal 2>/dev/null || true\n")

	b.WriteString("\n    local CURL_ARGS=(-fsSL -X POST -H 'Content-Type: application/json')\n")
	b.WriteString("    if [[ -n \"$TMP_CA\" ]]; then\n")
	b.WriteString("        CURL_ARGS+=(--cacert \"$TMP_CA\")\n")
	b.WriteString("    fi\n")
	b.WriteString("    local HOST_NAME\n")
	b.WriteString("    HOST_NAME=\"$(hostname 2>/dev/null || echo unknown)\"\n")
	b.WriteString("    curl \"${CURL_ARGS[@]}\" --config - -d \"{\\\"hostname\\\":\\\"${HOST_NAME}\\\"}\" \"$ACK_URL\" <<EOF\n")
	b.WriteString("header = \"Authorization: Bearer ${BOOTSTRAP_TOKEN}\"\n")
	b.WriteString("EOF\n")
	b.WriteString("    echo 'Römdal host uninstalled and revoked successfully.'\n")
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

func writeHeredoc(b *strings.Builder, dest, content, mode, owner string) {
	writeHeredocExpr(b, shellQuote(dest), content, mode, owner)
}

func writeHeredocExpr(b *strings.Builder, destExpr, content, mode, owner string) {
	delim := randomDelimiter()
	tmpExpr := "\"${_ROMDAL_TMPDIR}/hd.$$." + randomHex(4) + "\""
	b.WriteString("    cat > " + tmpExpr + " <<'" + delim + "'\n")
	b.WriteString(content)
	if content != "" && !strings.HasSuffix(content, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(delim + "\n")
	b.WriteString("    chown " + owner + " " + tmpExpr + "\n")
	b.WriteString("    chmod " + mode + " " + tmpExpr + "\n")
	b.WriteString("    mv -f " + tmpExpr + " " + destExpr + "\n\n")
}

func randomDelimiter() string {
	return fmt.Sprintf("__ROMDAL_EOF_%s__", randomHex(4))
}

func randomHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
