export LC_ALL=C
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
[ -d /run/systemd/system ] || [ "$(uname -s)" = Darwin ] || echo "note=systemd is not running here (a container?), so its units cannot be listed"
if command -v systemctl >/dev/null 2>&1; then
  for f in /etc/systemd/system/*.service /etc/systemd/system/*.timer; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue; u=$(basename "$f")
    echo "svc=system|$u|$(systemctl is-active "$u" 2>/dev/null)|$(systemctl is-enabled "$u" 2>/dev/null)"
  done
  for f in "$HOME"/.config/systemd/user/*.service "$HOME"/.config/systemd/user/*.timer; do
    [ -f "$f" ] || continue; u=$(basename "$f")
    echo "svc=user|$u|$(systemctl --user is-active "$u" 2>/dev/null)|$(systemctl --user is-enabled "$u" 2>/dev/null)"
  done
  systemctl --failed --no-legend --plain 2>/dev/null | awk '{print "svc=system|"$1"|failed|"}'
  systemctl --user --failed --no-legend --plain 2>/dev/null | awk '{print "svc=user|"$1"|failed|"}'
fi
if [ "$(uname -s)" = Darwin ]; then
  for p in "$HOME"/Library/LaunchAgents/*.plist; do
    [ -e "$p" ] || continue; l=$(basename "$p" .plist)
    s=$(launchctl list 2>/dev/null | awk -v l="$l" '$3==l{print ($1=="-" ? "loaded" : "active")}')
    echo "svc=launchd|$l|${s:-not loaded}|"
  done
fi
if command -v docker >/dev/null 2>&1; then
  d=docker; docker ps >/dev/null 2>&1 || { sudo -n true 2>/dev/null && d="sudo -n docker"; }
  $d ps -a --format '{{.Names}}|{{.State}}|{{.Image}}' 2>/dev/null | sed 's/@sha256:[^|]*//; s/^/svc=container|/'
fi
