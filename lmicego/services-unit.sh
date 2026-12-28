export LC_ALL=C
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d=docker; command -v docker >/dev/null 2>&1 && { docker ps >/dev/null 2>&1 || d="sudo -n docker"; }
if command -v docker >/dev/null 2>&1 && $d container inspect "$n" >/dev/null 2>&1; then k=container
elif systemctl --user cat "$n" >/dev/null 2>&1; then k=user
elif systemctl cat "$n" >/dev/null 2>&1; then k=system
elif [ "$(uname -s)" = Darwin ] && [ -f "$HOME/Library/LaunchAgents/$n.plist" ]; then k=launchd
else echo "error=no service, timer or container called $n on $(hostname) (lmice services lists them)"; exit 3; fi
# A system service's restarts first (lmice services logs): restart_history is
# actors.sh and restarts.sh for logs, nothing for a restart.
[ "$action:$k" = logs:system ] && restart_history
echo "kind=$k"
case "$action:$k" in
  logs:container) $d logs --tail "$lines" "$n" 2>&1 ;;
  logs:user) journalctl --user -u "$n" -n "$lines" --no-pager -o short-iso 2>&1 ;;
  logs:system) sudo -n journalctl -u "$n" -n "$lines" --no-pager -o short-iso 2>/dev/null || journalctl -u "$n" -n "$lines" --no-pager -o short-iso 2>&1 ;;
  logs:launchd) log show --last 1h --style compact --predicate "subsystem CONTAINS '$n' OR process CONTAINS '$n'" 2>/dev/null | tail -n "$lines" ;;
  restart:container) $d restart "$n" >/dev/null && echo "restarted=$n" ;;
  restart:user) systemctl --user restart "$n" && echo "restarted=$n" ;;
  # lmice-root where it is installed (ADR 0108); what it refuses (exit 2: a
  # stopped or a protected unit) goes the old way, which needs sudo.
  restart:system) r=/usr/libexec/linuxmice/lmice-root; c=2
    [ -x "$r" ] && { sudo -n "$r" restart "$n" >/dev/null; c=$?; }
    [ "$c" = 2 ] && { sudo -n systemctl restart "$n"; c=$?; }
    [ "$c" = 0 ] && echo "restarted=$n" ;;
  restart:launchd) launchctl kickstart -k "gui/$(id -u)/$n" && echo "restarted=$n" ;;
esac
