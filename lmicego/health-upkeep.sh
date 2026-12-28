# Upkeep readers (healthupkeep.go): what keeps this device current and
# safe, read without root and without the network, judged by lmice health.
# Releases lmice installed: each ~/.local/bin link into ~/.local/opt/NAME/
# names its version folder, or `current` with its .version (a Mac, ADR 0128).
for l in "$HOME"/.local/bin/*; do
  [ -L "$l" ] || continue
  t=$(readlink "$l")
  case "$t" in "$HOME"/.local/opt/*/*/*) ;; *) continue ;; esac
  r=${t#"$HOME"/.local/opt/}; n=${r%%/*}; v=${r#*/}; v=${v%%/*}
  [ "$v" = current ] && v=$(head -n 1 "$HOME/.local/opt/$n/current/.version" 2>/dev/null)
  [ -n "$v" ] && echo "release=$n|$v"
done | sort -u
# Each coding agent's global instructions: a link (to what) or a file (of when).
for a in .claude/CLAUDE.md .codex/AGENTS.md .config/opencode/AGENTS.md .pi/agent/AGENTS.md; do
  f="$HOME/$a"
  if [ -L "$f" ]; then echo "agent_file=~/$a|link|$(readlink "$f" | sed "s|^$HOME/|~/|")"
  elif [ -f "$f" ]; then echo "agent_file=~/$a|file|$(stat -c %Y "$f" 2>/dev/null || stat -f %m "$f" 2>/dev/null)"; fi
done
if [ "$os" = Darwin ]; then
  # lmice's launchd jobs: PID while running (and for how long), the last
  # exit status, and the log their plist names.
  jobs=$(launchctl list 2>/dev/null)
  for f in "$HOME"/Library/LaunchAgents/com.linuxmice.*.plist; do
    [ -e "$f" ] || continue
    l=$(basename "$f" .plist)
    set -- $(printf '%s\n' "$jobs" | awk -v l="$l" '$3 == l {print $1, $2}') - -
    secs=
    [ "$1" != - ] && secs=$(ps -o etime= -p "$1" 2>/dev/null | awk '{n=split($1,a,/[-:]/); s=a[n]+a[n-1]*60; if (n>2) s+=a[n-2]*3600; if (n>3) s+=a[1]*86400; print s}')
    echo "job=$l|$1|$2|$secs|$(grep -o 'Library/Logs/[A-Za-z0-9._-]*\.log' "$f" | head -n 1)"
  done
  # Whether lmice's own code-signing identity is trusted (ADR 0128): without
  # it every update is a new program to macOS, which asks again.
  if ls -d "$HOME"/.local/opt/*/current >/dev/null 2>&1; then
    s="$HOME/.config/linuxmice/macos-signing"; kc="$HOME/Library/Keychains/lmice-signing.keychain-db"; st=none
    if [ -s "$s/identity" ] && [ -f "$kc" ]; then
      st=untrusted; security find-identity -v -p codesigning "$kc" 2>/dev/null | grep "$(cat "$s/identity")" | grep -qv CSSMERR && st=trusted
      # The outcome: lmice's own program signed with it, or still ad hoc
      # (a failed signing step once said nothing).
      if [ "$st" = trusted ] && codesign -dv "$HOME/.local/opt/lmice/current/bin/lmice" 2>&1 | grep -q '^Signature=adhoc'; then st=unsigned; fi
    fi
    echo "mac_signing=$st"
  fi
  # macOS updates as its own daily check left them (no network): the running
  # version, what it offers, since when each version was offered, and
  # whether it installs them by itself.
  p=/Library/Preferences/com.apple.SoftwareUpdate
  echo "mac_version=$(sw_vers -productVersion 2>/dev/null)"
  defaults read "$p" RecommendedUpdates 2>/dev/null | awk -F' = ' '/"Display Name"/ {n=$2} /"Display Version"/ {v=$2} /Identifier/ {i=$2; gsub(/[";]/, "", n); gsub(/[";]/, "", v); gsub(/[";]/, "", i); print "mac_update=" n "|" v "|" i}'
  defaults read "$p" FirstOfferDateDictionary 2>/dev/null | sed -n 's/^ *"MSU_UPDATE_[^_]*_[a-z]*_\([0-9.]*\)_[a-z]*" = "\([0-9-]*\) .*/mac_update_offered=\1|\2/p'
  echo "mac_update_auto=$(defaults read "$p" AutomaticallyInstallMacOSUpdates 2>/dev/null)"
  case "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)" in
    *enabled*) echo "firewall=on" ;;
    *disabled*) echo "firewall=off" ;;
  esac
  # Memory by app (Quiet Impact's reading): a browser's or an Electron app's
  # helpers summed under the .app they belong to, biggest first.
  ps -axo rss=,comm= 2>/dev/null | awk '{k=$1; $1=""; c=substr($0, 2); a=c; if (match(c, /\/[^\/]+\.app\//)) a=substr(c, RSTART+1, RLENGTH-6); else {n=split(c, p, "/"); a=p[n]} s[a]+=k; m[a]++} END {for (a in s) print s[a] "|" m[a] "|" a}' | sort -t '|' -k1,1 -rn | head -n 5 | sed 's/^/app_memory=/'
fi
