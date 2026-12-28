#!/bin/sh
# Checks adapters/openclaw without installing anything, root or network:
# the scripts parse, the config template is JSON with the hardened values,
# the units pass systemd's own check, and openclaw-status answers right for a
# running unit, a stopped one, a missing one and an old backup (systemctl is
# a stand-in). Run: sh adapters/openclaw/test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

for f in install.sh connect.sh openclaw openclaw-phone openclaw-status; do sh -n "$here/$f" || fail "$f does not parse"; done
bash -n "$here/export-snippet.sh" || fail "export-snippet.sh does not parse"
if command -v shellcheck >/dev/null 2>&1; then
	shellcheck -s sh "$here/connect.sh" "$here/install.sh" "$here/openclaw" "$here/openclaw-phone" "$here/openclaw-status" || fail shellcheck
fi

python3 -I - "$here/openclaw.json.in" <<'EOF' || fail "openclaw.json.in"
import json, sys
c = json.load(open(sys.argv[1]))
g = c["gateway"]
assert g["bind"] == "loopback" and g["port"] == 18789, g
assert g["auth"]["mode"] == "token" and g["auth"]["allowTailscale"] is False, g["auth"]
assert g["auth"]["token"] == "@GATEWAY_TOKEN@"
assert g["trustedProxies"] == ["127.0.0.1"]
assert not c["browser"]["enabled"] and not g["controlUi"]["enabled"]
assert c["agents"]["defaults"]["model"]["primary"] == "openai/gpt-6-luna"
nodes = g["nodes"]
assert not nodes["pairing"]["sshVerify"] and not nodes["pluginTools"]["enabled"]
assert nodes["commands"]["allow"] == ["reminders.add"]
assert {"contacts.search", "system.run", "calendar.add", "photos.latest", "location.get"} <= set(nodes["commands"]["deny"])
t = c["tools"]
assert {"message","conversations_turn","conversations_send"} <= set(t["deny"])
assert c["memory"]["search"] == {"provider": "none", "rememberAcrossConversations": True}
assert t["profile"] == "messaging"
assert set(t["alsoAllow"]) == {"memory_search", "memory_get", "web_fetch", "nodes"}
assert {"group:automation", "group:runtime", "group:fs"} <= set(t["deny"])
assert t["web"]["fetch"]["enabled"] is True
assert t["web"]["fetch"]["ssrfPolicy"] == {"dangerouslyAllowPrivateNetwork": False}
assert t["exec"]["security"] == "deny" and t["elevated"]["enabled"] is False
assert t["agentToAgent"]["enabled"] is False and t["fs"]["workspaceOnly"] is True
assert c["update"]["checkOnStart"] is False and c["telemetry"]["enabled"] is False
EOF

if command -v systemd-analyze >/dev/null 2>&1; then
	# Verified as copies: the account and /opt do not exist here, so only
	# the units' own syntax is judged (unknown users are not an error there).
	for u in lmice-openclaw.service lmice-openclaw-backup.service lmice-openclaw-backup.timer; do
		cp "$here/$u" "$work/$u"
	done
	out=$(systemd-analyze verify "$work/lmice-openclaw.service" "$work/lmice-openclaw-backup.service" "$work/lmice-openclaw-backup.timer" 2>&1 || true)
	if printf '%s\n' "$out" | grep -E "Unknown (key|section)|Failed to parse|Invalid" >/dev/null; then
		fail "systemd-analyze: $out"
	fi
fi

# openclaw-status with a stand-in systemctl.
mkdir -p "$work/bin" "$work/release" "$work/backups"
echo 2026.9.36 >"$work/release/VERSION"
cat >"$work/bin/systemctl" <<'EOF'
#!/bin/sh
case "$*" in
cat*) [ "$UNIT_STATE" != missing ] ;;
*ActiveState*) [ "$UNIT_STATE" = missing ] && echo inactive || echo "$UNIT_STATE" ;;
*MemoryCurrent*) echo 432013312 ;;
*ActiveEnterTimestamp*) echo "Fri 2026-11-13 14:02:00 CET" ;;
esac
EOF
chmod 0755 "$work/bin/systemctl"
status() {
	UNIT_STATE=$1 PATH="$work/bin:$PATH" OPENCLAW_STATUS_RELEASE="$work/release" OPENCLAW_STATUS_BACKUPS="$work/backups" \
		sh "$here/openclaw-status" status
}
touch "$work/backups/openclaw-backup-a.tar.gz"
line=$(status active) || fail "a running unit with a fresh backup is not healthy: $line"
case "$line" in "OpenClaw 2026.9.36: running since Fri 2026-11-13 14:02:00 CET, 412 MiB in use, backup 0 h ago") ;; *) fail "running: $line" ;; esac
if line=$(status failed); then fail "a stopped unit is healthy: $line"; fi
case "$line" in *"failed (systemctl status lmice-openclaw.service)"*) ;; *) fail "stopped: $line" ;; esac
if line=$(status missing); then fail "a missing unit is healthy: $line"; fi
case "$line" in *"not installed"*) ;; *) fail "missing: $line" ;; esac
touch -d '3 days ago' "$work/backups/openclaw-backup-a.tar.gz"
if line=$(status active); then fail "an old backup is healthy: $line"; fi
case "$line" in *"backup stale: newest 7"*" h old") ;; *) fail "stale: $line" ;; esac
rm "$work/backups/openclaw-backup-a.tar.gz"
if line=$(status active); then fail "no backup is healthy: $line"; fi
case "$line" in *"backup stale: none yet") ;; *) fail "none: $line" ;; esac

# The wrapper refuses any account but the assistant's.
if out=$(sh "$here/openclaw" --version 2>&1); then fail "the wrapper ran as $(id -un)"; fi
case "$out" in *"sudo -u lmassist"*) ;; *) fail "wrapper: $out" ;; esac

# GHSA-pw3x-g8v8-fvj2. Reject affected releases on either supported line.
python3 - "$here/install.sh" <<'PYTHON'
import pathlib, re, sys
pin = re.search(r"^VERSION=([0-9.]+)$", pathlib.Path(sys.argv[1]).read_text(), re.M)[1]
def fixed(version):
    v = tuple(map(int, version.split(".")))
    return (2026, 10, 33) <= v < (2026, 11, 0) or v >= (2026, 11, 4)
assert not fixed("2026.9.36") and not fixed("2026.11.3")
assert fixed("2026.10.33") and fixed("2026.11.4")
assert fixed(pin), pin
PYTHON

# Exercise the same lock check as stage and root-install, offline.
sed '/^case ".*:-plan}/,$d' "$here/install.sh" >"$work/check"
cat >>"$work/check" <<'EOF'
INTEGRITY=test
LOCK_SHA256=$1
check_lock "$2"
EOF
echo '{"packages":{"node_modules/openclaw":{"integrity":"test"}}}' >"$work/package-lock.json"
digest=$(sha256sum "$work/package-lock.json" | cut -d' ' -f1)
sh "$work/check" "$digest" "$work" || fail "matching lock refused"
echo ' ' >>"$work/package-lock.json"
if sh "$work/check" "$digest" "$work" >/dev/null 2>&1; then fail "modified lock accepted"; fi

# Pair only through a healthy tailnet endpoint, never request admin.
cat >"$work/bin/tailscale" <<'EOF'
#!/bin/sh
echo '{"Self":{"DNSName":"test.example.invalid."}}'
EOF
echo '#!/bin/sh
exit "$HEALTH"' >"$work/bin/curl"
echo '#!/bin/sh
echo "$*"' >"$work/bin/sudo"
chmod +x "$work/bin/"*
phone() { HEALTH=$1 PATH="$work/bin:$PATH" sh "$here/openclaw-phone" "$2"; }
if phone 1 pair; then fail "pair accepted an unavailable gateway"; fi
[ "$(phone 0 pair)" = "-u lmassist /opt/openclaw/openclaw qr --limited --url=wss://test.example.invalid:8450 --setup-code-only" ] || fail "pair"
[ "$(phone 0 login)" = "-u lmassist /opt/openclaw/openclaw models auth login --provider openai --method device-code" ] || fail "login"

# Recovery uses stand-ins for every service operation and readiness probe.
cat >"$work/bin/systemctl" <<'EOF'
#!/bin/sh
[ "$1" = is-active ] && [ "$SOCKET_ACTIVE" = yes ]
EOF
cat >"$work/bin/curl" <<'EOF'
#!/bin/sh
echo probe >>"$RECOVERY_DIR/probes"
n=$(wc -l <"$RECOVERY_DIR/probes")
case "$READY_CASE:$n" in
healthy:*|race:2|race:3|restart:[3-9]* ) echo '{"ready":true}' ;;
*) exit 7 ;;
esac
EOF
cat >"$work/bin/sudo" <<'EOF'
#!/bin/sh
echo "$*" >>"$RECOVERY_DIR/actions"
case "$*" in
*-u\ lmassist*)
  cat >/dev/null
  [ "$RELAY_CASE" != failed ] || exit 1
  echo "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"$RELAY_CASE\"}]}}" ;;
esac
EOF
cat >"$work/bin/sleep" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$work/bin/"*
recovery() {
	: >"$work/probes"
	: >"$work/actions"
	RECOVERY_DIR=$work READY_CASE=$1 SOCKET_ACTIVE=$2 RELAY_CASE=$3 PATH="$work/bin:$PATH" \
		sh "$here/openclaw-phone" recover >"$work/output" 2>&1
}
recovery healthy yes coding_slot || fail "healthy recovery"
! grep -q 'systemctl' "$work/actions" || fail "healthy recovery changed a service"
recovery race yes coding_slot || fail "gateway recovered on recheck"
! grep -q 'restart' "$work/actions" || fail "restarted a recovered gateway"
recovery restart no coding_slot || fail "unavailable gateway recovery"
grep -q 'systemctl start lmice-assistant.socket' "$work/actions" || fail "socket not started"
grep -q 'systemctl restart lmice-openclaw.service' "$work/actions" || fail "gateway not restarted"
if recovery never yes coding_slot; then fail "unready gateway accepted"; fi
[ "$(wc -l <"$work/probes")" -eq 32 ] || fail "readiness wait is not bounded"
if recovery healthy yes other; then fail "missing coding_slot accepted"; fi
if recovery healthy yes failed; then fail "relay failure accepted"; fi

# The relay keeps idle clients off the socket and reports failures.
python3 "$here/test-relay.py" "$here/lmice-assistant-relay" "$work" || fail "relay"

# Managed guidance preserves owner text, is idempotent and only rolls back unchanged writes.
mkdir "$work/guidance"
printf 'Owner rules\n' >"$work/guidance/AGENTS.md"
guidance() { python3 "$here/workspace-guidance.py" "$1" "$work/guidance/AGENTS.md" "$work/guidance/$2.bak" "$work/guidance/$2.installed" "$here/workspace/coding-delegate-guidance.md"; }
guidance update first
grep -q 'Owner rules' "$work/guidance/AGENTS.md" || fail "owner guidance lost"
guidance update second
cmp "$work/guidance/first.installed" "$work/guidance/second.installed" || fail "guidance not idempotent"
guidance rollback second
printf 'owner edit\n' >>"$work/guidance/AGENTS.md"
if guidance rollback first 2>/dev/null; then fail "rollback overwrote owner edit"; fi

# Test a slot-specific override without touching real units or the gateway.
sed -n '/^if .* = --slot /,/^fi$/p' "$here/connect.sh" | sed "s|dir=/etc/systemd/system/|dir=$work/|" >"$work/slot"
slot_override() (
 set -eu
 systemctl() { [ "$*" = daemon-reload ]; }
 . "$work/slot"
)
slot_override --slot d "$work"
grep -Fx "Environment=LMICE_ASSISTANT_SLOT_D=$work" "$work/lmice-assistant@.service.d/slot-d.conf" >/dev/null || fail "slot project"
if slot_override --slot ../a "$work"; then fail "slot traversal"; fi

# Exercise the installer restart window without a gateway or root privileges.
sed -n '/^rollback() {/,$p' "$here/connect.sh" >"$work/activate"
activate() (
	set -eu
	unit="$work/unit"
	touch "$unit"
	config=unused stamp=test patch='{}' project='' workspace=unused guidance_backup=unused guidance_installed=unused guidance_updated=no
	systemctl() { echo "$1" >>"$work/actions"; }
	runuser() {
        case "$*" in
        *lmice-assistant-guidance*) : ;;
        *lmice-assistant-relay*) cat >/dev/null; echo '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"alert_counts"},{"name":"backup_status"},{"name":"fleet_status"}]}}' ;;
        *) echo restore >>"$work/actions" ;;
        esac
    }
	claw() {
		case "$1" in
		config) cat >/dev/null ;;
		security) echo '{"summary":{"critical":0}}' ;;
		mcp) [ "$(tail -1 "$work/actions")" = stop ] && [ "$probe" = ok ] ;;
		esac
	}
	curl() { echo '{"ready":true}'; }
	. "$work/activate"
)
probe=ok
: >"$work/actions"
activate >/dev/null
[ "$(xargs <"$work/actions")" = "stop start" ] || fail "offline probe"
: >"$work/actions"
probe=failed
set +e
activate >/dev/null
code=$?
set -e
[ "$code" != 0 ] && [ "$(xargs <"$work/actions")" = "stop restore restart" ] || fail "probe rollback"

echo "adapters/openclaw: ok"
