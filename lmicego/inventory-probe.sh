export LC_ALL=C
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
# The distribution by name (system= is the package family below).
if [ "$(uname -s)" = Darwin ]; then echo "os=macOS $(sw_vers -productVersion 2>/dev/null)"
elif [ -r /etc/os-release ]; then echo "os=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')"; fi
if command -v dpkg-query >/dev/null 2>&1; then
  echo system=debian
  t=$(mktemp)
  if [ -r /var/log/installer/initial-status.gz ]; then zcat /var/log/installer/initial-status.gz | sed -n 's/^Package: //p' | sort -u > "$t"; fi
  dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' | awk '$1=="ii"{print $2" "$3}' | sort > "$t.v"
  echo "total=$(wc -l < "$t.v")"
  apt-mark showmanual | sort -u | comm -23 - "$t" | join - "$t.v" | awk '{print "packages="$1"|"$2}'
  rm -f "$t" "$t.v"
elif command -v pacman >/dev/null 2>&1; then
  echo system=arch
  echo "total=$(pacman -Qq | wc -l)"
  pacman -Qe | awk '{print "packages="$1"|"$2}'
elif [ "$(uname -s)" = Darwin ]; then
  echo system=macos
  brew=$(command -v brew || echo /opt/homebrew/bin/brew)
  if [ -x "$brew" ]; then
    t=$(mktemp "${TMPDIR:-/tmp}/lmice-inv.XXXXXX")
    "$brew" list --versions --formula > "$t" 2>/dev/null
    echo "total=$(wc -l < "$t")"
    "$brew" leaves --installed-on-request 2>/dev/null | while read -r p; do v=$(awk -v p="$p" '$1==p{print $NF}' "$t"); echo "packages=$p|$v"; done
    rm -f "$t"
    "$brew" list --cask --versions 2>/dev/null | awk '{print "apps=cask:"$1"|"$NF}'
  fi
  for a in /Applications/*.app; do [ -e "$a" ] && echo "apps=mac:$(basename "$a" .app)|"; done
  for p in "$HOME"/Library/LaunchAgents/*.plist; do [ -e "$p" ] && echo "services=user:$(basename "$p" .plist)|"; done
fi
if command -v flatpak >/dev/null 2>&1; then flatpak list --app --columns=application,version 2>/dev/null | awk -F'\t' 'NF{print "apps=flatpak:"$1"|"$2}'; fi
if command -v snap >/dev/null 2>&1; then snap list 2>/dev/null | awk 'NR>1 && $1 !~ /^(core|core[0-9]+|snapd|bare|gtk-common-themes|gnome-[0-9-]+|mesa-.*)$/ {print "apps=snap:"$1"|"$2}'; fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-unit-files --type=service,timer --state=enabled --no-legend 2>/dev/null | awk '{print "services=system:"$1"|"}'
  systemctl --user list-unit-files --type=service,timer --state=enabled --no-legend 2>/dev/null | awk '{print "services=user:"$1"|"}'
fi
if command -v docker >/dev/null 2>&1; then
  d=docker; docker ps >/dev/null 2>&1 || { sudo -n true 2>/dev/null && d="sudo -n docker"; }
  $d ps -a --format '{{.Names}}|{{.Image}}' 2>/dev/null | sed 's/@sha256:.*//; s/^/containers=/'
fi
# runtimes: what each name runs on PATH (as a login shell would see it), every
# other copy in the usual places and inside running containers. Versions are
# the first number in --version.
export PATH="$HOME/.local/bin:$HOME/.bun/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/local/go/bin:$PATH"
tmo() { if command -v timeout >/dev/null 2>&1; then timeout "$@"; else shift; "$@"; fi; }
rtflag() { case "$1" in java) echo -version ;; go) echo version ;; *) echo --version ;; esac; }
rtver() { f=$(rtflag "$1"); out=$(tmo 5 "$2" "$f" 2>/dev/null); [ -n "$out" ] || out=$(tmo 5 "$2" "$f" 2>&1); printf '%s' "$out" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)*' | head -n1; }
seen=" "
uname_s=$(uname -s)
rt() {
  p=$2; r=$(readlink -f "$p" 2>/dev/null)
  case "$r" in "") return 0 ;; */mise/shims/*|*/bin/mise|*/bin/rustup) ;; *) p=$r ;; esac
  [ -x "$p" ] || return 0
  case "$seen" in *" $1:$r "*) return 0 ;; esac; seen="$seen$1:$r "
  v=$(rtver "$1" "$p"); [ -n "$v" ] || return 0
  # macOS's own copy in /usr/bin is named by its place even on PATH: only
  # Apple's updates replace it (lmice eol says so).
  if [ "$3" = path ] && { [ "$uname_s" != Darwin ] || case "$p" in /usr/bin/*) false ;; *) true ;; esac; }; then echo "runtimes=$1|$v"; return 0; fi
  where=$(dirname "$p"); where=${where%/bin}; case "$where" in "$HOME"*) where="~${where#"$HOME"}" ;; esac
  echo "runtimes=$1 @$where|$v"
}
names="node bun deno python3 php go rustc java ruby dotnet"
for n in $names; do w=$(command -v "$n" 2>/dev/null) && rt "$n" "$w" path; done
for dir in "$HOME"/.nvm/versions/node/*/bin "$HOME"/.local/share/mise/installs/*/*/bin "$HOME"/.bun/bin "$HOME"/.cargo/bin /usr/bin /usr/local/bin /usr/local/go/bin /opt/homebrew/bin; do
  [ -d "$dir" ] || continue
  for n in $names; do [ -e "$dir/$n" ] && rt "$n" "$dir/$n"; done
done
tmo 10 find "$HOME/.local/share" "$HOME/.local/opt" -maxdepth 5 -type f \( -name node -o -name bun -o -name php \) -perm -u+x -not -path '*/node_modules/*' -not -path '*/mise/*' 2>/dev/null | while IFS= read -r f; do rt "$(basename "$f")" "$f"; done
# Chromium builds that tools download for themselves (Playwright, Puppeteer):
# they get security fixes only when that tool updates. Playwright lists the
# installs that use its builds in ROOT/.links; a build none of them lists no
# longer runs (lmice space and lmice clean deal with it), so it is left out.
for root in "${PLAYWRIGHT_BROWSERS_PATH:-}" "$HOME/.cache/ms-playwright" "$HOME/Library/Caches/ms-playwright" "$HOME/.cache/puppeteer"; do
  [ -n "$root" ] && [ -d "$root" ] || continue
  revs=""
  [ -d "$root/.links" ] && revs=" $(for l in "$root"/.links/*; do p=$(cat "$l" 2>/dev/null) && [ -f "$p/browsers.json" ] && grep -oE '"[0-9]+"' "$p/browsers.json" | tr -d '"'; done | tr '\n' ' ') "
  tmo 10 find "$root" -maxdepth 6 -type f -perm -u+x \( -name chrome -o -name chrome-headless-shell -o -name 'Google Chrome for Testing' -o -name Chromium \) 2>/dev/null | while IFS= read -r f; do
    if [ -n "$revs" ]; then build=${f#"$root"/}; build=${build%%/*}; case "$revs" in *" ${build##*-} "*) ;; *) continue ;; esac; fi
    rt chromium "$f"
  done
done
# Electron apps carry their own Chromium and get its fixes only when the app
# itself updates. An app folder has Chromium's V8 snapshot and an app bundle
# under resources/; its Electron version is in its `version` file, the
# framework's Info.plist (macOS) or the Electron/X.Y.Z string in its binary.
# The app is never started to ask.
evv() { tmo 15 grep -a -o -m1 -E 'Electron/[0-9]+\.[0-9]+\.[0-9]+' "$1" 2>/dev/null | head -n1 | cut -d/ -f2; }
for app in /opt/* /opt/*/* /usr/lib/* /usr/share/* "$HOME"/.local/share/* "$HOME"/.local/opt/* "$HOME"/Applications/* /snap/*/current /snap/*/current/opt/* /snap/*/current/usr/lib/* /var/lib/flatpak/app/*/current/active/files/* /var/lib/flatpak/app/*/current/active/files/lib/* "$HOME"/.local/share/flatpak/app/*/current/active/files/*; do
  [ -f "$app/v8_context_snapshot.bin" ] || [ -f "$app/snapshot_blob.bin" ] || continue
  [ -f "$app/resources/app.asar" ] || [ -f "$app/resources/app/package.json" ] || continue
  r=$(readlink -f "$app" 2>/dev/null); case "$seen" in *" electron:$r "*) continue ;; esac; seen="$seen electron:$r "
  v=$(head -c 32 "$app/version" 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
  if [ -z "$v" ]; then
    v=$(find "$app" -maxdepth 1 -type f -perm -u+x -size +40M 2>/dev/null | while IFS= read -r b; do e=$(evv "$b"); [ -n "$e" ] && { echo "$e"; break; }; done)
  fi
  [ -n "$v" ] || continue
  where=$app; case "$where" in "$HOME"*) where="~${where#"$HOME"}" ;; esac
  echo "runtimes=electron @$where|$v"
done
for app in /Applications/*.app "$HOME"/Applications/*.app; do
  f="$app/Contents/Frameworks/Electron Framework.framework/Resources/Info.plist"
  [ -f "$f" ] || continue
  v=$(plutil -extract CFBundleVersion raw "$f" 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+')
  [ -n "$v" ] || continue
  where=$app; case "$where" in "$HOME"*) where="~${where#"$HOME"}" ;; esac
  echo "runtimes=electron @$where|$v"
done
if [ -n "${d:-}" ]; then
  for c in $($d ps --format '{{.Names}}' 2>/dev/null); do
    tmo 5 $d exec "$c" sh -c 'for n in node bun deno php python3; do command -v "$n" >/dev/null 2>&1 || continue; printf "%s|%s\n" "$n" "$("$n" --version 2>&1 | head -n1)"; done; for f in /ms-playwright/*/*/chrome /ms-playwright/*/*/chrome-headless-shell; do [ -x "$f" ] && printf "chromium|%s\n" "$("$f" --version 2>&1 | head -n1)"; done; true' 2>/dev/null | while IFS='|' read -r n v; do
      v=$(printf '%s' "$v" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)*' | head -n1); [ -n "$v" ] && echo "runtimes=$n @container:$c|$v"
    done
  done
fi
for f in "$HOME"/.local/bin/*; do
  [ -f "$f" ] && [ -x "$f" ] || continue
  n=$(basename "$f")
  case "$n" in *.bak*|*.linuxmice|*.stale*|*.pre-*|*.previous*|*.new|*.old|*.orig|__pycache__) continue ;; esac
  c=$(cut -c1-10 "$HOME/.local/state/linuxmice/tools/$n.commit" 2>/dev/null || true)
  echo "programs=$n|$c"
done
# mise's shims: the programs mise installed (bun, go, node ...), which a
# shell that activates mise finds; a name ~/.local/bin has is counted once.
for f in "${MISE_DATA_DIR:-$HOME/.local/share/mise}"/shims/*; do
  [ -f "$f" ] && [ -x "$f" ] || continue
  n=$(basename "$f")
  [ -e "$HOME/.local/bin/$n" ] && continue
  echo "programs=$n|"
done
# Programs put in /usr/local by hand, by full path. What the install image
# put there (Linux Mint's own wrappers) is older than /etc/machine-id, as
# describe counts it.
if [ "$(uname -s)" = Linux ]; then
  first=$(stat -c %Y /etc/machine-id 2>/dev/null || echo 0)
  for f in /usr/local/bin/* /usr/local/sbin/*; do
    [ -f "$f" ] || [ -L "$f" ] || continue
    case "$f" in *.bak*|*.pre-*|*.orig|*~) continue ;; esac
    [ "$(stat -c %Y "$f" 2>/dev/null || echo 0)" -ge "$first" ] && echo "programs=$f|"
  done
fi
# Every other program a login shell finds by name, by name only: cargo's,
# Go's, Bun's and Deno's in the home, and the system packages'. A compare
# counts a program the other device lists as there when this one has it
# here (rustup's cargo in ~/.cargo/bin, a distribution's mise).
for f in "$HOME"/bin/* "$HOME"/.cargo/bin/* "$HOME"/go/bin/* "$HOME"/.bun/bin/* "$HOME"/.deno/bin/* /usr/local/bin/* /usr/local/sbin/* /usr/bin/* /usr/sbin/* /opt/homebrew/bin/* /snap/bin/*; do
  [ -f "$f" ] && [ -x "$f" ] || continue
  echo "onpath=${f##*/}"
done
# Not where the device's data stays on it (data = "local", ADR 0120).
# The checkouts' folder as the controller names it (LMICE_CHECKOUTS).
[ "${LMICE_DATA:-}" = local ] || for d in "${LMICE_CHECKOUTS:-$HOME/Documents/github}"/*/; do [ -e "${d}.git" ] && echo "repos=$(basename "$d")|$(git -C "$d" rev-parse HEAD 2>/dev/null | cut -c1-10)"; done
