#!/bin/sh
# Static POSIX Shell Boot Guard for romdal-agent (runs as root via Systemd ExecStartPre).
# Prevents self-update startup crash deadlocks by rolling back after 3 failed boot attempts.
set -eu

PENDING="${ROMDAL_PENDING_VERIFY:-/var/lib/romdal-helper/pending_verify.json}"
ROLLBACK="${ROMDAL_ROLLBACK_DIR:-/var/lib/romdal-helper/rollback}"
AGENT_BIN="${ROMDAL_AGENT_BIN:-/usr/local/bin/romdal-agent}"
HELPER_BIN="${ROMDAL_HELPER_BIN:-/usr/local/libexec/romdal-helper}"

if [ ! -f "$PENDING" ]; then
    exit 0
fi

# Extract integer boot_attempts without requiring jq or python.
attempts="$(sed -n 's/.*"boot_attempts"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$PENDING" | head -n 1)"
if [ -z "$attempts" ]; then
    attempts=0
fi

if [ "$attempts" -ge 3 ]; then
    if [ -f "$ROLLBACK/romdal-agent" ]; then
        cp -f "$ROLLBACK/romdal-agent" "$AGENT_BIN.rb.tmp"
        chmod 0755 "$AGENT_BIN.rb.tmp"
        mv -f "$AGENT_BIN.rb.tmp" "$AGENT_BIN"
    fi
    if [ -f "$ROLLBACK/romdal-helper" ]; then
        cp -f "$ROLLBACK/romdal-helper" "$HELPER_BIN.rb.tmp"
        chmod 0755 "$HELPER_BIN.rb.tmp"
        mv -f "$HELPER_BIN.rb.tmp" "$HELPER_BIN"
    fi
    rm -f "$PENDING"
    printf '{"level":"CRITICAL","component":"romdal-boot-guard","action":"sys.rollback","result":"ROLLED_BACK","msg":"boot_attempts reached %d; restored rollback snapshot"}\n' "$attempts" >&2
    exit 0
fi

attempts=$((attempts + 1))

# Persist incremented boot_attempts atomically.
tmp_pending="${PENDING}.tmp.$$"
if grep -q '"boot_attempts"' "$PENDING"; then
    sed "s/\"boot_attempts\"[[:space:]]*:[[:space:]]*[0-9][0-9]*/\"boot_attempts\": ${attempts}/" "$PENDING" > "$tmp_pending"
else
    printf '{"boot_attempts": %d}\n' "$attempts" > "$tmp_pending"
fi
chmod 0600 "$tmp_pending"
mv -f "$tmp_pending" "$PENDING"
