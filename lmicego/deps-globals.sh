# lmice deps globals: the tools the account installed globally, one line
# each, read only:
#   tool=KIND|NAME|VERSION|PREFIX|BINS|SCRIPT
# KIND is npm, bun, uv, pipx or cargo; PREFIX the home-relative folder of an
# npm --prefix install (empty for a Node's own global folder); BINS the
# links in ~/.local/bin that lead into it (for cargo, the programs its
# record names in ~/.cargo/bin), comma separated, each as
# LINK=BIN when the link's name is not the name npm gave it (a link
# renamed to make room for a wrapper of the same name). npm and corepack
# come with Node and are left out. SCRIPT is install-script when an npm
# package has its own preinstall, install or postinstall script (one that
# fetches or copies its program into place), else empty.
H=$HOME
PATH="$H/.local/bin:$H/.local/share/mise/shims:$H/.cargo/bin:$H/.bun/bin:$PATH"
pkgver() { sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" 2>/dev/null | head -n 1; }
links=$(for b in "$H"/.local/bin/*; do
  [ -L "$b" ] || continue
  t=$(readlink -f "$b" 2>/dev/null) || continue
  case "$t" in */lib/node_modules/*) ;; *) continue ;; esac
  n=${b##*/}
  d=${t%%/lib/node_modules/*}/bin
  # The name npm gave it: the link in its install's own bin folder that
  # leads to the same file, when that is not the link's own name.
  if [ "$(readlink -f "$d/$n" 2>/dev/null)" != "$t" ]; then
    for s in "$d"/*; do
      [ -L "$s" ] && [ "$(readlink -f "$s" 2>/dev/null)" = "$t" ] || continue
      n="$n=${s##*/}"
      break
    done
  fi
  printf '%s %s\n' "$n" "$t"
done)
npmroot() {
  for d in "$1"/* "$1"/@*/*; do
    [ -f "$d/package.json" ] || continue
    n=${d#"$1"/}
    case "$n" in npm | corepack) continue ;; esac
    bins=$(printf '%s\n' "$links" | awk -v p="$(readlink -f "$d")/" 'index($2, p) == 1 { print $1 }' | paste -sd, -)
    # In a --prefix folder, only what a link leads to was asked for; the
    # rest are its dependencies npm put beside it.
    [ -n "$2" ] && [ -z "$bins" ] && continue
    s=
    sed -n '/"scripts"[[:space:]]*:/,/}/p' "$d/package.json" 2>/dev/null | grep -Eq '"(pre|post)?install"[[:space:]]*:' && s=install-script
    echo "tool=npm|$n|$(pkgver "$d/package.json")|$2|$bins|$s"
  done
}
seen=" "
for r in $(npm root -g 2>/dev/null) "$H"/.local/share/mise/installs/node/*/lib/node_modules "$H"/.nvm/versions/node/*/lib/node_modules "$H"/.npm-global/lib/node_modules; do
  [ -d "$r" ] || continue
  rr=$(readlink -f "$r")
  case "$seen" in *" $rr "*) continue ;; esac
  seen="$seen$rr "
  npmroot "$r" ""
done
# An npm --prefix install under the home folder, found by the links into it.
printf '%s\n' "$links" | while read -r b t; do
  [ -n "$t" ] || continue
  root=${t%%/lib/node_modules/*}/lib/node_modules
  case "$seen" in *" $root "*) continue ;; esac
  seen="$seen$root "
  prefix=${root%/lib/node_modules}
  case "$prefix" in "$H"/*) npmroot "$root" "${prefix#"$H"/}" ;; esac
done
g="$H/.bun/install/global"
if [ -f "$g/package.json" ]; then
  sed -n '/"dependencies"/,/}/s/^[[:space:]]*"\([^"]*\)"[[:space:]]*:[[:space:]]*".*/\1/p' "$g/package.json" | while read -r n; do
    echo "tool=bun|$n|$(pkgver "$g/node_modules/$n/package.json")|||"
  done
fi
for v in "$H"/.local/share/uv/tools/*/ "$H"/.local/share/pipx/venvs/*/ "$H"/.local/pipx/venvs/*/; do
  [ -d "$v" ] || continue
  case "$v" in */pipx/*) k=pipx ;; *) k=uv ;; esac
  n=${v%/}
  n=${n##*/}
  want=$(printf '%s' "$n" | tr 'A-Z.-' 'a-z__')
  ver=
  for d in "$v"lib/python*/site-packages/*.dist-info; do
    [ -d "$d" ] || continue
    b=${d##*/}
    b=${b%.dist-info}
    [ "$(printf '%s' "${b%%-*}" | tr 'A-Z.-' 'a-z__')" = "$want" ] && ver=${b#*-} && break
  done
  # Its programs: the links in ~/.local/bin uv or pipx made into it.
  bins=$(for b in "$H"/.local/bin/*; do
    [ -L "$b" ] || continue
    case "$(readlink "$b")" in "$v"*) printf '%s\n' "${b##*/}" ;; esac
  done | paste -sd, -)
  echo "tool=$k|$n|$ver||$bins|"
done
# cargo's own record names each crate's programs (in ~/.cargo/bin).
if [ -r "$H/.cargo/.crates.toml" ]; then
  sed -n 's/^"\([^ ]*\) \([^ ]*\) (registry+[^"]*" = \[\(.*\)\]$/\1 \2 \3/p' "$H/.cargo/.crates.toml" | while read -r n v b; do
    echo "tool=cargo|$n|$v||$(printf '%s' "$b" | tr -d '" ')|"
  done
fi
