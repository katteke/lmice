# lmice drill end's teardown on the machine a rebuild drill ran on (ADR
# 0068's addendum). Set above it, by lmice-go from its plan, one
# item per line: STOP (an integration's command and the words that stop
# every service of it, plain words), UNITS (SCOPE|UNIT), CONTAINERS, RULES
# (ufw rules as ufw show added prints them, checked to carry no shell),
# PORTS (tailscale serve HTTPS ports), RESTORED (PLACE|ASIDE, the last
# restored first) and STAMP. Each step looks first and says what it did;
# what is already gone is said as already=, so a second run finishes what a
# first could not. The record is moved aside only when every step went,
# and with it the list of timers the drill turned off (drill.timers-off),
# which end leaves off, and the list of units it enabled (drill.enabled).
LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; export XDG_RUNTIME_DIR
f="$HOME/.local/state/linuxmice/drill.record"
root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi; }
root true 2>/dev/null </dev/null || { echo "error=tearing a drill down needs passwordless sudo on $(hostname)"; exit 1; }
bad=0
fail() { echo "failed=$1"; bad=1; }
# each LIST FUNC: FUNC for every line of LIST, in this shell (so bad stays).
each() {
  _list=$1; _f=$2; _old=$IFS
  set -f; IFS='
'
  for _x in $_list; do
    IFS=$_old
    [ -n "$_x" ] && "$_f" "$_x"
    IFS='
'
  done
  IFS=$_old; set +f
}
sc() { if [ "$1" = user ]; then shift; systemctl --user "$@"; else shift; root systemctl "$@"; fi; }
unit_off() {
  scope=${1%%|*}; u=${1#*|}
  if sc "$scope" is-enabled --quiet "$u" 2>/dev/null </dev/null || sc "$scope" is-active --quiet "$u" 2>/dev/null </dev/null; then
    if sc "$scope" disable --now "$u" >/dev/null 2>&1 </dev/null; then echo "disabled=$scope|$u"; else fail "disable $scope unit $u"; fi
  else
    echo "already=unit $scope|$u"
  fi
}
container_off() {
  if ! root docker ps --format '{{.Names}}' 2>/dev/null </dev/null | grep -qxF -- "$1"; then echo "already=container $1"; return 0; fi
  if root docker stop "$1" >/dev/null 2>&1 </dev/null; then echo "stopped=container $1"; else fail "docker stop $1"; fi
}
rule_off() {
  if ! root ufw show added 2>/dev/null </dev/null | grep -qxF -- "$1"; then echo "already=rule $1"; return 0; fi
  # A forwarding rule is deleted as `ufw route delete RULE`.
  case "$1" in "ufw route "*) del="route delete ${1#ufw route }" ;; *) del="delete ${1#ufw }" ;; esac
  if eval "root ufw $del" >/dev/null 2>&1 </dev/null; then echo "deleted=$1"; else fail "ufw $del"; fi
}
serve_off() {
  if root tailscale serve --https="$1" off >/dev/null 2>&1 </dev/null; then echo "serveoff=$1"; else fail "tailscale serve --https=$1 off"; fi
}
there() { root test -e "$1" </dev/null || root test -L "$1" </dev/null; }
# A place whose aside is gone has what was there before back already (an
# earlier run, or the newer drill's line before it): it is left alone.
restored_off() {
  d=${1%%|*}; a=${1#*|}
  if [ -n "$a" ] && ! there "$a"; then echo "already=restored $d (what was there before is back)"; return 0; fi
  if there "$d"; then
    if root rm -rf -- "$d" </dev/null; then echo "removed=$d"; else fail "remove $d"; return 0; fi
  else
    echo "already=restored $d"
  fi
  if [ -n "$a" ]; then
    if root mv -- "$a" "$d" </dev/null; then echo "putback=$d"; else fail "put $a back as $d"; fi
  fi
}
services_off() {
  # shellcheck disable=SC2086 # plain words, globbing off (each)
  set -- $1
  command -v "$1" >/dev/null 2>&1 || { echo "already=services of $1 (not installed)"; return 0; }
  # Its exit may say a service has no stop (a boot unit, a timer): those
  # are disabled below.
  root "$@" >/dev/null 2>&1 </dev/null
  echo "down=$*"
}
each "$STOP" services_off
each "$UNITS" unit_off
each "$CONTAINERS" container_off
each "$RULES" rule_off
each "$PORTS" serve_off
each "$RESTORED" restored_off
if [ "$bad" = 0 ] && [ -f "$f" ]; then
  if mv "$f" "$f.ended-$STAMP"; then echo "ended=$f.ended-$STAMP"; else fail "move $f aside"; fi
  t="${f%.record}.timers-off"
  if [ -f "$t" ]; then mv "$t" "$t.ended-$STAMP" || fail "move $t aside"; fi
  e="${f%.record}.enabled"
  if [ -f "$e" ]; then mv "$e" "$e.ended-$STAMP" || fail "move $e aside"; fi
fi
echo "done=$bad"
