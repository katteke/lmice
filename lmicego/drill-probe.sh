# lmice drill's read on the machine a rebuild drill runs on (ADR 0068's
# addendum). Set above it: MODE (begin or read); for begin also
# ROLE and FROM; and plans, a function calling plan once for each
# integration that runs services (lmice-go writes it from the components:
# plan ID COMMAND STATE WORDS..., its services.plan words). LMICE_NGINX_CONF
# stands in for /etc/nginx/conf.d in tests, and LMICE_DRILL_ROOT goes before
# each integration's state folder.
#
# begin writes the machine's state before the drill to the record, once (a
# record that is there is the state before the first drill, and is kept):
# the units enabled, the containers running, the firewall's added rules,
# the lmice https sites served and the tailscale serve configuration. Each
# part says it was read (read=PART); a part that could not be read is never
# compared later, so nothing the machine had before is taken for the
# drill's. The drill's restore adds restored=PLACE|ASIDE lines to it.
#
# read prints the record (was.KEY=VALUE), the same state now (now.KEY=VALUE)
# and, where a record is there, each integration that runs here (its
# command installed and its state folder there: runs=ID) with the units it
# puts in place, from its own plan (read=plan|ID, planned=SCOPE|UNIT). It
# changes nothing. It also names each timer the drill's first step turned
# off (timeroff=SCOPE|UNIT, from drill.timers-off), which end leaves off,
# and each unit the drill's steps enabled (drillenabled=SCOPE|UNIT, from
# drill.enabled, which begin starts empty: enabledlist=1).
LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; export XDG_RUNTIME_DIR
f="$HOME/.local/state/linuxmice/drill.record"
conf="${LMICE_NGINX_CONF:-/etc/nginx/conf.d}"
root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi; }
# plan ID COMMAND STATE WORDS...: one integration, when it runs here.
plan() {
  p_id=$1; p_cmd=$2; p_state=${LMICE_DRILL_ROOT:-}$3; shift 3
  command -v "$p_cmd" >/dev/null 2>&1 && [ -d "$p_state" ] || return 0
  echo "runs=$p_id"
  if out=$(root "$p_cmd" "$@" 2>/dev/null </dev/null); then
    echo "read=plan|$p_id"
    printf '%s\n' "$out" | sed -n \
      -e 's/^would write system unit \(..*\)$/planned=system|\1/p' \
      -e 's/^would write user unit \(..*\)$/planned=user|\1/p' \
      -e 's#^would copy file .* -> /etc/systemd/system/\([^/]*\.service\)$#planned=system|\1#p' \
      -e 's#^would copy file .* -> /etc/systemd/system/\([^/]*\.timer\)$#planned=system|\1#p'
  fi
}
state() {
  if out=$(systemctl list-unit-files --no-legend --no-pager --state=enabled 2>/dev/null </dev/null); then
    echo "read=units-system"
    printf '%s\n' "$out" | awk 'NF { print "unit=system|" $1 }'
  fi
  if out=$(systemctl --user list-unit-files --no-legend --no-pager --state=enabled 2>/dev/null </dev/null); then
    echo "read=units-user"
    printf '%s\n' "$out" | awk 'NF { print "unit=user|" $1 }'
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "read=containers"
  elif out=$(root docker ps --format '{{.Names}}' 2>/dev/null </dev/null); then
    echo "read=containers"
    printf '%s\n' "$out" | sed -n 's/^\(..*\)$/container=\1/p'
  fi
  if ! command -v ufw >/dev/null 2>&1; then
    echo "read=ufw"
  elif out=$(root ufw show added 2>/dev/null </dev/null); then
    echo "read=ufw"
    printf '%s\n' "$out" | sed -n 's/^\(ufw .*\)$/ufw=\1/p'
  fi
  echo "read=sites"
  for c in "$conf"/lmice-*.conf; do
    [ -f "$c" ] || continue
    n=${c##*/lmice-}; n=${n%.conf}
    [ "$n" = upgrade ] || echo "site=$n"
  done
  if ! command -v tailscale >/dev/null 2>&1; then
    echo "read=serve"
  elif out=$(root tailscale serve status --json 2>/dev/null </dev/null); then
    echo "read=serve"
    printf 'serve=%s\n' "$(printf '%s' "$out" | tr -d '\n')"
  fi
}
case "$MODE" in
begin)
  root true 2>/dev/null </dev/null || { echo "error=a drill's record needs passwordless sudo on $(hostname) (the firewall's rules and the containers are root's to read)"; exit 1; }
  if [ -f "$f" ]; then
    echo "kept=$(sed -n 's/^role=//p' "$f" | head -n 1)|$(sed -n 's/^began=//p' "$f" | head -n 1)|$(sed -n 's/^kept=//p' "$f" | head -n 1)"
    exit 0
  fi
  mkdir -p "${f%/*}" || { echo "error=could not make ${f%/*}"; exit 1; }
  { printf 'role=%s\nfrom=%s\nbegan=%s\n' "$ROLE" "$FROM" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"; state; } >"$f.new" && mv "$f.new" "$f" || { echo "error=could not write $f"; exit 1; }
  # The units the drill's steps enable go here, so end turns off only those.
  : >"${f%.record}.enabled" || { echo "error=could not write ${f%.record}.enabled"; exit 1; }
  echo "recorded=$f"
  ;;
read)
  [ -f "$f" ] && sed 's/^/was./' "$f"
  [ -f "${f%.record}.timers-off" ] && sed 's/^/timeroff=/' "${f%.record}.timers-off"
  [ -f "${f%.record}.enabled" ] && { echo enabledlist=1; sed 's/^/drillenabled=/' "${f%.record}.enabled"; }
  state | sed 's/^/now./'
  if [ -f "$f" ]; then plans; fi
  echo "done=ok"
  ;;
esac
