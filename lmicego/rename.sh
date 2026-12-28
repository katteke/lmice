# lmice fleet rename on Linux or a Mac. On the machine being renamed
# (rename=1) it reads the machine's name and its name on the tailnet; with
# apply=1 it renames both (hostnamectl, or scutil on a Mac, and tailscale
# set --hostname), each through sudo -n: where sudo asks for a password it
# says so, with the command for the person. On every machine, with apply=1,
# this account's own device list (~/.config/linuxmice/fleet.toml) names the
# device NEW, a .bak-DATE kept beside it, and so do the host keys the fleet
# pinned (~/.local/state/linuxmice/fleet/known_hosts), which ssh looks up by
# that name. key=value lines, as
# rename-windows.ps1 prints them.
apply=@APPLY@
rename=@RENAME@
old='@OLD@'
new='@NEW@'
date='@DATE@'
ts=$(command -v tailscale 2>/dev/null || true)
[ -z "$ts" ] && [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ] && ts=/Applications/Tailscale.app/Contents/MacOS/Tailscale
if [ "$rename" = 1 ]; then
  if [ "$(uname)" = Darwin ]; then now=$(scutil --get LocalHostName 2>/dev/null); else now=$(uname -n); fi
  echo "computer=$now"
  tailnet=''
  if [ -n "$ts" ]; then
    tailnet=$("$ts" status --self --peers=false --json 2>/dev/null | sed -n 's/^.*"DNSName": *"\([^".]*\).*$/\1/p' | head -n 1)
    echo "tailnet=$tailnet"
  fi
  if [ "$apply" = 1 ]; then
    if [ "$now" = "$new" ]; then
      echo "computer-now=$new"
    elif [ "$(uname)" = Darwin ]; then
      if sudo -n scutil --set LocalHostName "$new" 2>/dev/null && sudo -n scutil --set ComputerName "$new" 2>/dev/null && sudo -n scutil --set HostName "$new" 2>/dev/null; then echo "computer-now=$new"; else echo "computer-now=denied|sudo scutil --set LocalHostName $new && sudo scutil --set ComputerName $new && sudo scutil --set HostName $new"; fi
    else
      if sudo -n hostnamectl set-hostname "$new" 2>/dev/null; then echo "computer-now=$new"; else echo "computer-now=denied|sudo hostnamectl set-hostname $new"; fi
    fi
    if [ -n "$ts" ]; then
      if [ "$tailnet" = "$new" ]; then
        echo "tailnet-now=$new"
      elif "$ts" set --hostname="$new" 2>/dev/null || sudo -n "$ts" set --hostname="$new" 2>/dev/null; then
        echo "tailnet-now=$new"
      else
        echo "tailnet-now=denied|sudo tailscale set --hostname=$new"
      fi
    fi
  fi
fi
if [ "$apply" = 1 ] && [ "$old" != "$new" ]; then
  f="$HOME/.config/linuxmice/fleet.toml"
  if [ -f "$f" ] && grep -Fqx "id = \"$old\"" "$f"; then
    b="$f.bak-$date"
    n=1
    while [ -e "$b" ]; do n=$((n + 1)); b="$f.bak-$date-$n"; done
    cp -p "$f" "$b" &&
      awk -v o="id = \"$old\"" -v n="id = \"$new\"" '{ if ($0 == o) print n; else print }' "$b" > "$f.tmp-rename" &&
      cat "$f.tmp-rename" > "$f" && rm -f "$f.tmp-rename" && echo "list=renamed|$b" || echo "list=skipped|could not write $f"
  else
    echo "list=none"
  fi
  k="${XDG_STATE_HOME:-$HOME/.local/state}/linuxmice/fleet/known_hosts"
  if [ -f "$k" ] && awk -v o="$old" '{ split($1, h, ","); for (i in h) if (h[i] == o || index(h[i], "[" o "]:") == 1) f = 1 } END { exit !f }' "$k"; then
    b="$k.bak-$date"
    n=1
    while [ -e "$b" ]; do n=$((n + 1)); b="$k.bak-$date-$n"; done
    cp -p "$k" "$b" &&
      awk -v o="$old" -v n="$new" '/^[#|]/ { print; next } { c = split($1, h, ","); s = ""; for (i = 1; i <= c; i++) { x = h[i]; if (x == o) x = n; else if (index(x, "[" o "]:") == 1) x = "[" n "]:" substr(x, length(o) + 4); s = s (i > 1 ? "," : "") x } if (s != $1) $1 = s; print }' "$b" > "$k.tmp-rename" &&
      cat "$k.tmp-rename" > "$k" && rm -f "$k.tmp-rename" && echo "known=renamed|$b" || echo "known=skipped|could not write $k"
  fi
fi
