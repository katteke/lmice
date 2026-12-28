# What did not come back, and what will not (healthboot.go): read without
# root and without the network, judged by lmice health. The Go probe runs
# this same text, so both probes read it the same way. LMICE_BOOT_ROOT
# stands in for / in the tests, so they never read this machine's settings.
br=${LMICE_BOOT_ROOT:-}
# Units, system and user, in one systemctl call each: every failed one, and
# every enabled service the boot's own targets want that has not started
# since the boot, with the last line it (or systemd about it) logged since
# the boot; and what any of them needs from a place that is wiped: its
# program, its environment file, its working folder or a folder it may
# write.
if command -v systemctl >/dev/null 2>&1 && [ -d "$br/run/systemd/system" ]; then
  [ -n "${XDG_RUNTIME_DIR:-}" ] || export XDG_RUNTIME_DIR=/run/user/$(id -u)
  for scope in system user; do
    if [ "$scope" = user ]; then sc="systemctl --user"; jc="journalctl --user"; field=_SYSTEMD_USER_UNIT
    else sc=systemctl; jc=journalctl; field=_SYSTEMD_UNIT; fi
    booting=0; [ "$($sc is-system-running 2>/dev/null)" = starting ] && booting=1
    $sc show '*' -p Id,UnitFileState,ActiveState,Result,ConditionTimestampMonotonic,InactiveExitTimestampMonotonic,WantedBy,RequiredBy,ExecStart,EnvironmentFiles,WorkingDirectory,ReadWritePaths 2>/dev/null | awk -v booting="$booting" -v scope="$scope" '
      # /run/user/N is wiped for a system unit; a user unit runs only in its
      # user manager, which has that folder (a session writes its files there).
      function wiped(p) { sub(/^[-+!~@]+/, "", p); return p ~ /^\/(private\/)?tmp(\/|$)/ || p ~ /^\/var\/tmp(\/|$)/ || scope == "system" && p ~ /^\/run\/user\/[0-9]+(\/|$)/ ? p : "" }
      # Bare /tmp or /var/tmp in ReadWritePaths is a systemd sandbox allowance
      # (e.g. ProtectSystem=strict units like usbguard.service), not persistent
      # state that breaks at reboot; subdirectories inside /tmp still flag.
      function note(f, p) { p = wiped(p); if (p != "") { if (f == "ReadWritePaths" && (p == "/tmp" || p == "/var/tmp")) return; notes[++n] = f "|" p } }
      function emit(i) {
        if (id != "") {
          if (state == "failed") print "down|" id "|failed|" result
          else if (state == "inactive" && file == "enabled" && id ~ /\.service$/ && cond == "0" && left == "0" && booting == 0 && (" " by " ") ~ / (default|multi-user|graphical)\.target /) print "down|" id "|not-started|"
          for (i = 1; i <= n; i++) print "wiped=unit|" scope ":" id "|" notes[i]
        }
        id = ""; file = ""; state = ""; result = ""; cond = ""; left = ""; by = ""; n = 0
      }
      /^$/ { emit(); next }
      { k = $0; sub(/=.*/, "", k); v = substr($0, length(k) + 2) }
      k == "Id" { id = v }
      k == "UnitFileState" { file = v }
      k == "ActiveState" { state = v }
      k == "Result" { result = v }
      k == "ConditionTimestampMonotonic" { cond = v }
      k == "InactiveExitTimestampMonotonic" { left = v }
      k == "WantedBy" || k == "RequiredBy" { by = by " " v }
      k == "ExecStart" { m = split(v, w, " "); for (j = 1; j <= m; j++) if (w[j] ~ /^path=/) note("ExecStart", substr(w[j], 6)) }
      k == "EnvironmentFiles" { split(v, w, " "); note("EnvironmentFile", w[1]) }
      k == "WorkingDirectory" { note("WorkingDirectory", v) }
      k == "ReadWritePaths" { m = split(v, w, " "); for (j = 1; j <= m; j++) note("ReadWritePaths", w[j]) }
      END { emit() }' | while IFS= read -r l; do
        case $l in
          down\|*) ;;
          *) echo "$l"; continue ;;
        esac
        rest=${l#down|}; unit=${rest%%|*}; rest=${rest#*|}; how=${rest%%|*}; result=${rest#*|}
        line=$($jc -b "$field=$unit" -n 1 -o cat --no-pager -q 2>/dev/null)
        [ -n "$line" ] || line=$($jc -b -u "$unit" -n 1 -o cat --no-pager -q 2>/dev/null)
        echo "unit_down=$scope|$unit|$how|$result|$(printf '%s' "$line" | tr -d '\r' | tr '|' '/' | sed 's/^[[:space:]]*//' | cut -c 1-300)"
      done
  done
fi
# Containers whose restart policy says they run: their state, their error,
# and the folders and files they mount from the host.
if command -v docker >/dev/null 2>&1; then
  if ids=$(docker ps -aq 2>/dev/null); then
    [ -z "$ids" ] || docker inspect -f '{{if and .HostConfig.RestartPolicy.Name (ne .HostConfig.RestartPolicy.Name "no")}}container={{.Name}}|{{.HostConfig.RestartPolicy.Name}}|{{.State.Status}}|{{.State.ExitCode}}|{{.State.FinishedAt}}|{{.State.Error}}
{{range .Mounts}}{{if eq .Type "bind"}}container_bind={{$.Name}}|{{.Source}}
{{end}}{{end}}{{end}}' $ids 2>/dev/null | grep -v '^$'
  else
    echo "containers_unread=docker did not answer this account (no daemon, or it needs root), so its containers were not checked"
  fi
fi
# The login keyring on a desktop that logs in by itself: autologin never
# unlocks it, so what keeps a sign-in there fails after every restart until
# someone types the password at the desktop. Read only where something here
# keeps one in it: gh's sign-in (no oauth_token in its hosts.yml).
if [ "$(uname -s)" = Linux ]; then
  me=$(id -un); auto=
  for f in "$br"/etc/lightdm/lightdm.conf "$br"/etc/lightdm/lightdm.conf.d/*.conf "$br"/usr/share/lightdm/lightdm.conf.d/*.conf; do
    [ -r "$f" ] && sed -n 's/^[[:space:]]*autologin-user[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*/\1/p' "$f" | grep -qx "$me" && auto=LightDM
  done
  for f in "$br"/etc/gdm3/custom.conf "$br"/etc/gdm/custom.conf; do
    [ -r "$f" ] && grep -qi '^[[:space:]]*AutomaticLoginEnable[[:space:]]*=[[:space:]]*true' "$f" && grep -q "^[[:space:]]*AutomaticLogin[[:space:]]*=[[:space:]]*$me[[:space:]]*$" "$f" && auto=GDM
  done
  for f in "$br"/etc/sddm.conf "$br"/etc/sddm.conf.d/*.conf; do
    [ -r "$f" ] && grep -q "^[[:space:]]*User[[:space:]]*=[[:space:]]*$me[[:space:]]*$" "$f" && grep -q '^\[Autologin\]' "$f" && auto=SDDM
  done
  gh="${GH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/gh}/hosts.yml"
  users=
  [ -r "$gh" ] && grep -q '^[[:space:]]*user:' "$gh" && ! grep -q '^[[:space:]]*oauth_token:' "$gh" && users=gh
  if [ -n "$auto" ] && [ -n "$users" ]; then
    rt=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
    [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] || [ ! -S "$rt/bus" ] || export DBUS_SESSION_BUS_ADDRESS="unix:path=$rt/bus"
    case $(busctl --user --auto-start=no get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked 2>/dev/null) in
      *true*) state=locked ;; *false*) state=unlocked ;; *) state=unknown ;;
    esac
    echo "keyring=$state|$auto|$users"
  fi
fi
