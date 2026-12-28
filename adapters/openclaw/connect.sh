#!/bin/sh
# Install the optional local bridge after upgrading the controller's lmice.
set -eu
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || exit 2
here=$(cd "$(dirname "$0")" && pwd)
home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
# A slot override changes only the project allowed for that shared slot.
# Socket activation picks it up on the next request.
if [ "${1:-}" = --slot ]; then
 [ "$#" = 3 ] || exit 2
 case "$2" in [a-j]) letter=$(printf %s "$2" | tr a-j A-J);; *) exit 2;; esac
 folder=$(realpath -e "$3")
 [ -d "$folder" ] || exit 2
 case "$folder" in *[!A-Za-z0-9_./-]*) echo "unsupported path" >&2; exit 2;; esac
 dir=/etc/systemd/system/lmice-assistant@.service.d
 file="$dir/slot-$2.conf"
 install -d -m 0755 "$dir"
 if [ -e "$file" ]; then cp -p "$file" "$file.bak-$(date +%Y%m%d-%H%M%S)"; fi
 printf '[Service]\nEnvironment=LMICE_ASSISTANT_SLOT_%s=%s\n' "$letter" "$folder" >"$file"
 systemctl daemon-reload
 exit 0
fi
project=${1:-}
[ -z "$project" ] || project=$(realpath -e "$project")
case "$home$project" in *[!A-Za-z0-9_./-]*) echo "unsupported path" >&2; exit 2 ;; esac
[ -z "$project" ] || [ -d "$project" ]
[ -x /usr/bin/python3 ] && [ -x "$home/.local/bin/lmice" ] || exit 3
cd /
claw() { runuser -u lmassist -- /opt/openclaw/openclaw "$@"; }
# Keep pre-existing provider and authentication settings out of the patch.
current=$(claw config get tools.deny --json)
patch=$(jq --argjson existing "$current" '{memory,gateway:{nodes:.gateway.nodes},tools:{alsoAllow:.tools.alsoAllow,web:.tools.web,deny:((.tools.deny+$existing)|unique)},
 mcp:{servers:{lmice:{command:"/usr/local/libexec/lmice-assistant-relay",args:[],transport:"stdio",enabled:true}}}}' "$here/openclaw.json.in")
printf '%s\n' "$patch" | claw config patch --stdin --dry-run >/dev/null
stamp=$(date +%Y%m%d-%H%M%S)
put() {
 if [ -e "$2" ]; then cp -p "$2" "$2.bak-$stamp"; fi
 install -m 0644 "$1" "$2"
}
unit=$(mktemp)
trap 'rm "$unit"' EXIT
sed -e "s|@USER@|$SUDO_USER|g;s|@UID@|$SUDO_UID|g;s|@HOME@|$home|g;s|@PROJECT@|$project|g" "$here/lmice-assistant@.service" >"$unit"
put "$unit" /etc/systemd/system/lmice-assistant@.service
put "$here/lmice-assistant.socket" /etc/systemd/system/lmice-assistant.socket
install -d -m 0755 /usr/local/libexec
[ ! -e /usr/local/libexec/lmice-assistant-relay ] || cp -p /usr/local/libexec/lmice-assistant-relay "/usr/local/libexec/lmice-assistant-relay.bak-$stamp"
install -o root -g root -m 0755 "$here/lmice-assistant-relay" /usr/local/libexec/lmice-assistant-relay
install -o root -g root -m 0755 "$here/workspace-guidance.py" /usr/local/libexec/lmice-assistant-guidance
install -d -m 0755 /usr/local/share/lmice
install -m 0644 "$here/workspace/coding-delegate-guidance.md" /usr/local/share/lmice/coding-delegate-guidance.md
sed "s|@USER@|$SUDO_USER|g" "$here/lmice-assistant-verify.socket" >"$unit"
put "$unit" /etc/systemd/system/lmice-assistant-verify.socket
put "$here/lmice-assistant-verify@.service" /etc/systemd/system/lmice-assistant-verify@.service
systemd-analyze verify /etc/systemd/system/lmice-assistant.socket /etc/systemd/system/lmice-assistant@.service
systemctl daemon-reload
systemctl enable --now lmice-assistant.socket lmice-assistant-verify.socket
config=/var/lib/lmassist/openclaw/openclaw.json
runuser -u lmassist -- cp -p "$config" "$config.bak-$stamp"
workspace=/var/lib/lmassist/openclaw/workspace/AGENTS.md
guidance_backup="$workspace.bak-$stamp"
guidance_installed="$workspace.lmice-installed-$stamp"
guidance_updated=no
rollback() {
 if [ "$guidance_updated" = yes ]; then
  runuser -u lmassist -- /usr/local/libexec/lmice-assistant-guidance rollback "$workspace" "$guidance_backup" "$guidance_installed" /usr/local/share/lmice/coding-delegate-guidance.md || echo "Workspace changed; restore guidance manually from $guidance_backup" >&2
 fi
 runuser -u lmassist -- cp -p "$config.bak-$stamp" "$config"
 systemctl restart lmice-openclaw.service
 rm "$unit"
}
trap rollback EXIT
# Stop old persistent clients before probing; all four socket slots can be busy.
systemctl stop lmice-openclaw.service
runuser -u lmassist -- /usr/local/libexec/lmice-assistant-guidance update "$workspace" "$guidance_backup" "$guidance_installed" /usr/local/share/lmice/coding-delegate-guidance.md
guidance_updated=yes
# Fail closed on old builds or any extra exposed tools.
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' |
 runuser -u lmassist -- /usr/local/libexec/lmice-assistant-relay |
 jq -es --arg project "$project" 'length==1 and
 (.[0].result.tools | map(.name) | sort) ==
 (["alert_counts","backup_status","fleet_status"] + (if $project=="" then [] else ["coding_status","start_coding","coding_slot","coding_handoff","coding_delegate"] end)|sort)' >/dev/null
# The vendor probe takes an exclusive state lock, so keep the gateway stopped.
printf '%s\n' "$patch" | claw config patch --stdin
claw security audit --json | jq -es 'length==1 and .[0].summary.critical==0' >/dev/null
claw mcp probe lmice --json
systemctl start lmice-openclaw.service
curl -fs --retry 30 --retry-connrefused --retry-delay 2 http://127.0.0.1:18789/readyz | jq -es '.[0].ready==true'
trap 'rm "$unit"' EXIT
