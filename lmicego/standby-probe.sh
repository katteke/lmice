c="$HOME/.config/linuxmice/standby.json"
s="$HOME/.local/state/linuxmice/standby/state.json"
printf 'config='; [ -f "$c" ] && tr -d '\n' <"$c"; echo
printf 'state='; [ -f "$s" ] && tr -d '\n' <"$s"; echo
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
printf 'timer=%s\n' "$(systemctl --user is-enabled lmice-standby.timer 2>/dev/null)"
[ -x "$HOME/.local/bin/micedale" ] && echo micedale=yes
o=$(tailscale debug prefs 2>/dev/null | sed -n 's/^ *"OperatorUser": *"\([^"]*\)".*/\1/p')
[ -n "$o" ] && [ "$o" = "$(id -un)" ] && echo operator=yes
printf 'serve='; tailscale serve status --json 2>/dev/null | tr -d '\n'; echo
echo user=$(id -un)
