# lmice deps probe (read-only, POSIX sh): the third-party packages on this
# machine, read as the account LinuxMice logs in with. Nothing is changed,
# nothing is installed or built, and no file content leaves the machine:
# only package names, versions, the paths of the files they were read from,
# and the values of a few named settings (never a whole .npmrc, which can
# hold a token).
#
# Output, one per line (fields split by |):
#   user=NAME   home=PATH   unsupported=WHY
#   tool=NAME                   a package tool found here (npm, bun, pnpm, uv, pipx, cargo, go, pip)
#   setting=TOOL|KEY|VALUE      a release-age or install-script setting, by key only
#   source=KIND|WHERE           where the p= lines after it were read:
#                               cargo npm bun pnpm uv pip pub gomod (a lockfile, by path),
#                               npm-global bun-global pnpm-global pipx uv-tool pip-user
#                               cargo-install go-binary (global installs)
#   p=NAME|VERSION              a package of the last source
#   built=BINARY|NAME|VERSION   a crate compiled into an installed binary
#                               (cargo tree of the workspace package it comes from)
#   worktree=TOP|MAIN           a linked git worktree among the projects (TOP/.git a
#                               file) and the main checkout of its repository, so a
#                               mark on the repository covers it (depsunused.go)
#   unread=WHAT                 something this account could not read, said
#   os=ID|VERSION_ID|ID_LIKE|UBUNTU_CODENAME|DEBIAN_CODENAME|NAME|BASE
#                               the system's release (os-release); BASE the Ubuntu or
#                               Debian release a derivative is built on (its distro-info)
#   source=dpkg|PATH, source=apk|PATH, then p=SOURCE|VERSION|BINARY
#                               the system's packages: the source package (as
#                               advisories name it), its version, the binary package
#   runtime=docker|N            a container runtime this account may ask, N running
#   runtime=docker|error|WHY    one it may not ask, with its first line of error
#   container=NAME|IMAGE        the lines after it, to the next, are that container's:
#                               os=, its packages, and
#   source=go-binary|PATH, goinfo=BASE64   a Go program's build info (the bytes
#                               from Go's buildinf mark on; lmice parses them)
#   source=dotnet|PATH, source=runtime-env|WHERE, then p=NAME|VERSION
#                               .NET's runtimes, the runtimes its image declares
#   program=PATH|WHY            a program it runs whose dependencies were not read
#   blind=WHAT                  a layer that could not be read (the containers, or a container's)
#   rt=MANAGER|TOOL|VERSION|PATH   a language runtime mise or nvm installed (deps_runtimes.go)
#   pin=global|TOOL|VERSION|FILE, pin=project|...   a version the account's own mise
#                               settings or a project's pin file names; pin=lock|...
#                               the version mise's lock file beside those settings names
#                               (a project's mise.lock: pin=project|...|DIR/mise.lock)
#   active=TOOL|COMMAND|TARGET  what a runtime's command on PATH leads to
#   link=LINK|TARGET, owned=PATH   a link in ~/.local/bin into a mise install, and a
#                               lock or link LinuxMice's bootstrap owns (PATH.linuxmice)
#   truststore=KIND|ROOTS|CONTAINER|PATH   a trust store and how many roots it holds:
#                               system (the machine's), container, node, certifi
#   trustcert=BASE64            a root of the last store that the system's does not hold (its DER)
#   trustuses=KIND|PATH|WHY     a copy that reads the system's store, so it is not compared
#   trustunread=WHAT            a trust store that could not be read
#   distrust=deselected|ENTRY, distrust=blocked|NAME|WHY   what the system distrusts
#                               (deps_trust.go)
#   done=ok
#
# DEPS_CANDIDATES (lmice deps fix) reads only the containers it lists,
# ID|NAME|IMAGE[|RUNNING] a line, created and never started, instead of the
# running ones: their programs from the image's entrypoint and command, as
# nothing runs in them, and those the running container RUNNING runs; the
# machine's own installs and system are not read then.
# DEPS_CONTAINER (lmice deps fix --container NAME) reads only the running
# container of that name, with what judging it needs (the system's trust
# store and what it distrusts): no project, global install, system package
# or other trust store of the machine.
# DEPS_ROOTS (tests only) stands in for the folders searched for projects,
# DEPS_SYSROOT for / where the system's release and packages are read, and
# DEPS_RUNTIMES for the container runtimes asked (docker podman);
# LMICE_DATA=local leaves every project out (ADR 0120: the work stays on it).
LC_ALL=C; export LC_ALL
# Linux and macOS: what follows keeps to what both systems' tools take
# (sed -E, never \| in a basic expression; no find -printf, stat -c or
# grep -P).
os=$(uname -s)
case $os in
  Linux)
    grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null &&
      echo "unread=the Windows this WSL distribution runs on (its packages are read where that PC is a fleet device of its own)" ;;
  Darwin)
    # A Mac's SSH shell has no Homebrew on PATH. Homebrew's formulae have
    # no advisory list in OSV: said, not matched.
    PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
    for b in /opt/homebrew /usr/local; do
      [ -d "$b/Cellar" ] && echo "unread=Homebrew's $(ls "$b/Cellar" | wc -l | tr -d ' ') formulae in $b (OSV has no advisory list for Homebrew, so they are not matched)"
    done ;;
  *) echo "unsupported=$os is not read, so none of its packages are checked (lmice deps reads Linux, macOS and Windows)"; exit 0 ;;
esac
echo "user=$(id -un)"
echo "home=$HOME"
PATH="$HOME/.cargo/bin:$HOME/go/bin:/usr/local/go/bin:$HOME/.local/bin:$HOME/.bun/bin:$PATH"
for t in npm bun pnpm uv pipx cargo go pip; do
  command -v "$t" >/dev/null 2>&1 && echo "tool=$t"
done

# Settings, by key: npm's in ~/.npmrc, pnpm's in its config.yaml (pnpm
# config set --global writes it there; rc before pnpm 11), bun's in
# ~/.bunfig.toml, uv's in its uv.toml. Only these keys are printed.
c=${XDG_CONFIG_HOME:-$HOME/.config}
[ -r "$HOME/.npmrc" ] && sed -n -E 's/^[[:space:]]*(ignore-scripts|min-release-age)[[:space:]]*=[[:space:]]*([^[:space:];#|]*).*/setting=npm|\1|\2/p' "$HOME/.npmrc"
# pnpm on a Mac reads ~/Library/Preferences/pnpm unless XDG_CONFIG_HOME is set.
pc=$c/pnpm
[ "$os" = Darwin ] && [ -z "${XDG_CONFIG_HOME:-}" ] && pc=$HOME/Library/Preferences/pnpm
[ -r "$pc/config.yaml" ] && sed -n 's/^minimumReleaseAge:[[:space:]]*\([0-9]*\).*/setting=pnpm|minimumReleaseAge|\1/p' "$pc/config.yaml"
[ -r "$pc/rc" ] && sed -n 's/^[[:space:]]*minimum-release-age[[:space:]]*=[[:space:]]*\([0-9]*\).*/setting=pnpm|minimumReleaseAge|\1/p' "$pc/rc"
[ -r "$HOME/.bunfig.toml" ] && sed -n 's/^[[:space:]]*minimumReleaseAge[[:space:]]*=[[:space:]]*\([0-9]*\).*/setting=bun|minimumReleaseAge|\1/p' "$HOME/.bunfig.toml"
[ -r "$c/uv/uv.toml" ] && sed -n 's/^[[:space:]]*exclude-newer[[:space:]]*=[[:space:]]*"\([^"|]*\)".*/setting=uv|exclude-newer|\1/p' "$c/uv/uv.toml"

# One parser per lockfile format, each printing p=NAME|VERSION for packages
# from a registry (a workspace's own, path and git packages are left out).
cargo_lock() {
  awk '/^\[\[package\]\]/ { if (n != "" && s) print "p=" n "|" v; n = v = ""; s = 0; next }
    /^name = "/ { n = $3; gsub(/"/, "", n) }
    /^version = "/ { v = $3; gsub(/"/, "", v) }
    /^source = "registry\+/ { s = 1 }
    END { if (n != "" && s) print "p=" n "|" v }' "$1"
}
uv_lock() {
  awk '/^\[\[package\]\]/ { if (n != "" && s) print "p=" n "|" v; n = v = ""; s = 0; next }
    /^\[/ { if (n != "" && s) print "p=" n "|" v; n = v = ""; s = 0; next }
    /^name = "/ { n = $3; gsub(/"/, "", n) }
    /^version = "/ { v = $3; gsub(/"/, "", v) }
    /^source = \{ *registry = / { s = 1 }
    END { if (n != "" && s) print "p=" n "|" v }' "$1"
}
# go.mod: its require lines as its replace directives turn them. A replace
# to another module@version names what is built; one to a local path (no
# version on its right) is the owner's own copy: not read against advisories,
# said as a plain not-read line with its path. A replace with a version on
# its left covers that version only.
go_mod() {
  awk 'function req() { if (NF >= 2) { n++; rn[n] = $1; rv[n] = $2 } }
    function rep(   i, k, nl, nr) {
      i = index($0, "=>"); if (!i) return
      nl = split(substr($0, 1, i - 1), lf, " "); nr = split(substr($0, i + 2), rf, " ")
      if (nl < 1 || nr < 1) return
      k = lf[1]; if (nl >= 2) k = k "@" lf[2]
      to[k] = nr >= 2 ? rf[1] "|" rf[2] : "=" rf[1]
    }
    { sub(/\/\/.*/, "") }
    /^require[[:space:]]*\(/ { b = "r"; next }
    /^replace[[:space:]]*\(/ { b = "x"; next }
    b != "" && /^[[:space:]]*\)/ { b = ""; next }
    /^require[[:space:]]+[^([:space:]]/ { sub(/^require[[:space:]]+/, ""); req(); next }
    /^replace[[:space:]]+[^([:space:]]/ { sub(/^replace[[:space:]]+/, ""); rep(); next }
    b == "r" { req(); next }
    b == "x" { rep(); next }
    END { for (i = 1; i <= n; i++) {
      k = rn[i] "@" rv[i]
      t = (k in to) ? to[k] : ((rn[i] in to) ? to[rn[i]] : rn[i] "|" rv[i])
      if (substr(t, 1, 1) == "=") print "unread=" rn[i] " is a local copy at " substr(t, 2) " (replaced in " FILENAME "), not checked against advisories"
      else print "p=" t } }' "$1"
}
# npm writes package-lock.json with two spaces per level: a package is a
# key under "packages" ending in node_modules/NAME, its version the first
# "version" in its block. lockfileVersion 1 (npm 6) is not read.
npm_lock() {
  if grep -q '^  "lockfileVersion": 1,' "$1"; then echo "unread=$1 is an npm 6 lockfile (lockfileVersion 1), not read; npm install --package-lock-only renews it"; return; fi
  awk '/^  "packages": \{/ { p = 1; next }
    p && /^  \}/ { p = 0 }
    p && /^    "[^"]*node_modules\/[^"]*": \{/ { k = $0; sub(/^    "/, "", k); sub(/": \{.*/, "", k); sub(/.*node_modules\//, "", k); cur = k; next }
    p && cur != "" && /^      "version": "/ { v = $0; sub(/^      "version": "/, "", v); sub(/".*/, "", v); print "p=" cur "|" v; cur = "" }
    p && /^    \}/ { cur = "" }' "$1"
}
# bun.lock: under "packages", each key holds ["NAME@VERSION", ...].
bun_lock() {
  awk '/^  "packages": \{/ { p = 1; next }
    p && /^  \}/ { p = 0 }
    p && /^    "[^"]+": \["/ { s = $0; sub(/^    "[^"]+": \["/, "", s); sub(/".*/, "", s); i = match(substr(s, 2), /@[^@]*$/); if (!i) next
      n = substr(s, 1, i); v = substr(s, i + 2); if (v ~ /^[0-9]/) print "p=" n "|" v }' "$1"
}
# pnpm-lock.yaml 6 and 9: keys under packages: like /NAME@VERSION or
# 'NAME@VERSION(peer)'.
pnpm_lock() {
  awk '/^packages:/ { p = 1; next }
    /^[a-zA-Z]/ { p = 0 }
    p && /^  [^ ]/ { k = $0; sub(/^  /, "", k); gsub(/["\047]/, "", k); sub(/:$/, "", k); sub(/^\//, "", k); sub(/\(.*/, "", k)
      i = match(substr(k, 2), /@[^@]*$/); if (!i) next
      n = substr(k, 1, i); v = substr(k, i + 2); if (v ~ /^[0-9]/) print "p=" n "|" v }' "$1"
}
# requirements files: only exact pins (NAME==VERSION) are read; an index
# URL or any other line, which can hold a password, is never printed.
pip_req() {
  sed -n 's/^[[:space:]]*\([A-Za-z0-9][A-Za-z0-9._-]*\)\(\[[^]]*\]\)\{0,1\}[[:space:]]*==[[:space:]]*\([0-9][^[:space:];#,]*\).*/p=\1|\3/p' "$1"
}
pub_lock() {
  awk '/^packages:/ { p = 1; next }
    /^[a-z]/ { p = 0 }
    p && /^  [a-zA-Z0-9_]+:$/ { n = $1; sub(/:$/, "", n); h = 0; next }
    p && /^    source: hosted/ { h = 1 }
    p && h && /^    version: / { v = $2; gsub(/"/, "", v); print "p=" n "|" v; h = 0 }' "$1"
}

# pins WHO FILE: pin=WHO|TOOL|VERSION|FILE for each version a mise
# settings file's [tools], a .tool-versions or a one-tool file (.nvmrc,
# .node-version, .ruby-version, .python-version) names; nothing else of it.
pins() {
  case "$2" in
    *.toml) awk -v w="$1" -v f="$2" '
      /^[[:space:]]*\[/ { s = ($0 ~ /^[[:space:]]*\[tools\][[:space:]]*(#.*)?$/); next }
      !s || !/=/ || /^[[:space:]]*#/ { next }
      { t = $0; sub(/=.*/, "", t); gsub(/[[:space:]"\047|]/, "", t)
        v = $0; sub(/^[^=]*=/, "", v); sub(/#.*/, "", v)
        if (v ~ /version[[:space:]]*=/) sub(/.*version[[:space:]]*=[[:space:]]*/, "", v)
        while (t != "" && match(v, /["\047][^"\047|]*["\047]/)) { print "pin=" w "|" t "|" substr(v, RSTART + 1, RLENGTH - 2) "|" f; v = substr(v, RSTART + RLENGTH) } }' "$2" ;;
    */.tool-versions) awk -v w="$1" -v f="$2" '!/^[[:space:]]*#/ && NF >= 2 { for (i = 2; i <= NF && $i !~ /^#/; i++) { v = $i; gsub(/\|/, "", v); print "pin=" w "|" $1 "|" v "|" f } }' "$2" ;;
    *) t=node
      case "$2" in */.ruby-version) t=ruby ;; */.python-version) t=python ;; esac
      awk -v w="$1" -v f="$2" -v t="$t" '!/^[[:space:]]*#/ && NF { v = $1; sub(/^v/, "", v); gsub(/\|/, "", v); print "pin=" w "|" t "|" v "|" f }' "$2" ;;
  esac
}

# lockpins WHO FILE: pin=WHO|TOOL|VERSION|FILE for each tool mise's lock
# file FILE names (one [[tools.NAME]] with its version), unless the
# account's mise settings say lockfile = false.
lockpins() {
  [ -r "$2" ] || return 0
  lkd=${MISE_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/mise}
  cat "$lkd/config.toml" "$lkd"/conf.d/*.toml 2>/dev/null | grep -Eq '^[[:space:]]*lockfile[[:space:]]*=[[:space:]]*false' && return 0
  awk -v w="$1" -v f="$2" '
    /^[[:space:]]*\[/ { t = ""; if (match($0, /^[[:space:]]*\[\[?tools\.("[^"]*"|[^]."]+)\]\]?[[:space:]]*(#.*)?$/)) { t = $0; sub(/^[[:space:]]*\[\[?tools\./, "", t); sub(/\].*/, "", t); gsub(/["\047|]/, "", t) } next }
    t != "" && /^[[:space:]]*version[[:space:]]*=/ { v = $0; sub(/^[^=]*=/, "", v); sub(/#.*/, "", v); gsub(/["\047|[:space:]]/, "", v); if (v != "") print "pin=" w "|" t "|" v "|" f; t = "" }' "$2"
}

# git_main TOP: the main checkout of the repository TOP is a linked worktree
# of (TOP/.git a file): git's common folder without its /.git, from git, or
# where there is no git from the .git file's gitdir (MAIN/.git/worktrees/NAME).
# Nothing for a submodule (its common folder is not a .git) or what cannot
# be read.
git_main() {
  wc=$(cd "$1" 2>/dev/null && wg=$(git rev-parse --git-common-dir 2>/dev/null) && cd "$wg" 2>/dev/null && pwd -P) || wc=
  if [ -z "$wc" ]; then
    wg=$(sed -n '1s/^gitdir: //p' "$1/.git" 2>/dev/null)
    case "$wg" in /?*/.git/worktrees/?*) wc=${wg%/worktrees/*} ;; esac
  fi
  case "$wc" in /?*/.git) printf '%s\n' "${wc%/.git}" ;; *) return 1 ;; esac
}

# Projects: every folder in the checkouts' folder (LMICE_CHECKOUTS, as the
# controller names it), /srv and /opt (a deployed
# copy without git counts as much as a checkout), four levels deep, past
# installed and built folders and hidden ones (worktrees, caches). A .git
# file there marks a linked worktree (worktree=TOP|MAIN).
host=$(uname -m)-unknown-linux-gnu
[ "$os" = Darwin ] && host=$(uname -m | sed 's/^arm64$/aarch64/')-apple-darwin
installed=" $(ls "$HOME/.local/bin" "$HOME/.cargo/bin" 2>/dev/null | tr '\n' ' ') "
L=$(mktemp 2>/dev/null || echo "/tmp/lmice-deps.$$")
if [ "${LMICE_DATA:-}" != local ] && [ -z "${DEPS_CONTAINER:-}" ]; then
  c=${LMICE_CHECKOUTS:-$HOME/Documents/github}
  for root in ${DEPS_ROOTS:-"$c"/*/ /srv/*/ /opt/*/}; do
    [ -d "$root" ] || continue
    # Homebrew's own folder holds its tooling's lockfiles, not a project.
    [ "$root" = /opt/homebrew/ ] && continue
    find "$root" -maxdepth 4 \( -name node_modules -o -name target -o -name vendor -o -name venv -o -name dist -o -name build -o \( -type d -name '.?*' \) \) -prune -o \
      -type f \( -name Cargo.lock -o -name go.mod -o -name package-lock.json -o -name bun.lock -o -name pnpm-lock.yaml -o -name uv.lock -o -name 'requirements*.txt' -o -name pubspec.lock \
        -o -name mise.toml -o -name .mise.toml -o -name .tool-versions -o -name .nvmrc -o -name .node-version -o -name .ruby-version -o -name .python-version -o -name .git \) -print 2>>"$L.err"
  done | sort -u >"$L"
  # A folder this account may not look into is named, not skipped quietly.
  sed -n "s/^find: '\(.*\)': Permission denied$/unread=\1 (this account may not look in)/p" "$L.err" 2>/dev/null
fi
rm -f "$L.err"
while IFS= read -r f; do
  [ -r "$f" ] || { echo "unread=$f"; continue; }
  case "$f" in
    */.git) wt=${f%/.git}
      case "$wt" in *'|'*) continue ;; esac
      wm=$(git_main "$wt") && echo "worktree=$wt|$wm" ;;
    */Cargo.lock) echo "source=cargo|$f"; cargo_lock "$f" | sort -u
      # The crates compiled into a binary installed from this workspace:
      # a package (or a [[bin]] of it) whose name is in ~/.local/bin or
      # ~/.cargo/bin. Offline only (--frozen), so nothing is fetched.
      d=${f%/Cargo.lock}
      command -v cargo >/dev/null 2>&1 || continue
      find "$d" -maxdepth 3 \( -name target -o -name '.?*' \) -prune -o -name Cargo.toml -print 2>/dev/null |
        while IFS= read -r t; do
          awk '/^\[package\]/ { s = "p"; next } /^\[\[bin\]\]/ { s = "b"; next } /^\[/ { s = ""; next }
            s == "p" && /^name[[:space:]]*=/ && pkg == "" { pkg = $0; sub(/^[^"]*"/, "", pkg); sub(/".*/, "", pkg); print pkg "|" pkg }
            s == "b" && /^name[[:space:]]*=/ { b = $0; sub(/^[^"]*"/, "", b); sub(/".*/, "", b); if (pkg != "") print pkg "|" b }' "$t"
        done | sort -u | while IFS='|' read -r pkg bin; do
          case "$installed" in *" $bin "*) ;; *) continue ;; esac
          # A Go program of the same name is not built from here.
          for b in "$HOME/.local/bin/$bin" "$HOME/.cargo/bin/$bin"; do
            [ -f "$b" ] && command -v go >/dev/null 2>&1 && go version "$b" >/dev/null 2>&1 && continue 2
          done
          if out=$(cd "$d" && cargo tree -p "$pkg" -e normal,build --target "$host" --prefix none --frozen -f '{p}' 2>/dev/null); then
            printf '%s\n' "$out" | awk -v b="$bin" '$2 ~ /^v[0-9]/ { v = $2; sub(/^v/, "", v); print "built=" b "|" $1 "|" v }' | sort -u
          else
            echo "unread=what $bin is built from in $d (cargo tree --frozen could not read it offline)"
          fi
        done ;;
    */go.mod) echo "source=gomod|$f"; go_mod "$f" | sort -u ;;
    */package-lock.json) echo "source=npm|$f"; npm_lock "$f" | sort -u ;;
    */bun.lock) echo "source=bun|$f"; bun_lock "$f" | sort -u ;;
    */pnpm-lock.yaml) echo "source=pnpm|$f"; pnpm_lock "$f" | sort -u ;;
    */uv.lock) echo "source=uv|$f"; uv_lock "$f" | sort -u ;;
    */requirements*.txt) echo "source=pip|$f"; pip_req "$f" | sort -u ;;
    */pubspec.lock) echo "source=pub|$f"; pub_lock "$f" | sort -u ;;
    */mise.toml|*/.mise.toml) pins project "$f"; lockpins project "${f%/*}/mise.lock" ;;
    */.tool-versions|*/.nvmrc|*/.node-version|*/.ruby-version|*/.python-version) pins project "$f" ;;
  esac
done <"$L"
rm -f "$L"

if [ -z "${DEPS_CANDIDATES:-}${DEPS_CONTAINER:-}" ]; then
# Global installs. npm: every package under each Node's global
# node_modules (npm's own and what npm -g added, with their dependencies).
for r in $(npm root -g 2>/dev/null) "$HOME"/.local/share/mise/installs/node/*/lib/node_modules "$HOME"/.nvm/versions/node/*/lib/node_modules \
  "$HOME"/.npm-global/lib/node_modules /usr/local/lib/node_modules /usr/lib/node_modules; do
  [ -d "$r" ] || continue
  case " $seen " in *" $(readlink -f "$r") "*) continue ;; esac
  seen="$seen $(readlink -f "$r")"
  echo "source=npm-global|$r"
  # One awk for every package.json: its folder is its name, its first
  # "version" its version.
  find "$r" -name package.json -path '*/node_modules/*' 2>/dev/null | grep -E 'node_modules/(@[^/]+/)?[^/@.][^/]*/package\.json$' | tr '\n' '\0' |
    xargs -0 -r awk 'FNR == 1 { done = 0 }
      !done && /^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"/ { v = $0; sub(/^[^:]*:[[:space:]]*"/, "", v); sub(/".*/, "", v)
        n = FILENAME; sub(/\/package\.json$/, "", n); sub(/.*\/node_modules\//, "", n); print "p=" n "|" v; done = 1 }' | sort -u
done
[ -r "$HOME/.bun/install/global/bun.lock" ] && { echo "source=bun-global|$HOME/.bun/install/global"; bun_lock "$HOME/.bun/install/global/bun.lock" | sort -u; }
for f in "$HOME"/.local/share/pnpm/global/*/pnpm-lock.yaml "$HOME"/Library/pnpm/global/*/pnpm-lock.yaml; do
  [ -r "$f" ] && { echo "source=pnpm-global|${f%/pnpm-lock.yaml}"; pnpm_lock "$f" | sort -u; }
done
# Python: the packages in each pipx and uv tool environment, and pip
# install --user, from their .dist-info folders (NAME-VERSION.dist-info).
dist() { for d in "$@"; do [ -d "$d" ] && b=${d##*/} && b=${b%.dist-info} && echo "p=${b%%-*}|${b#*-}"; done | sort -u; }
for v in "$HOME"/.local/share/pipx/venvs/*/ "$HOME/Library/Application Support/pipx"/venvs/*/ "$HOME"/.local/pipx/venvs/*/ "$HOME"/.local/share/uv/tools/*/; do
  [ -d "$v" ] || continue
  case "$v" in */pipx/*) k=pipx ;; *) k=uv-tool ;; esac
  echo "source=$k|${v%/}"
  dist "$v"lib/python*/site-packages/*.dist-info
done
for s in "$HOME"/.local/lib/python3*/site-packages "$HOME"/Library/Python/*/lib/python/site-packages; do
  [ -d "$s" ] && { echo "source=pip-user|$s"; dist "$s"/*.dist-info; }
done
# cargo install: the crates installed from crates.io (their own
# dependencies are not recorded by cargo, so only the crate is matched).
if [ -r "$HOME/.cargo/.crates.toml" ]; then
  echo "source=cargo-install|$HOME/.cargo/.crates.toml"
  sed -n 's/^"\([^ ]*\) \([^ ]*\) (registry+[^"]*" = .*/p=\1|\2/p' "$HOME/.cargo/.crates.toml" | sort -u
fi
# Go programs in ~/go/bin and ~/.local/bin: the modules each was built
# with, and the Go it was built with (as the stdlib), from the binary.
if command -v go >/dev/null 2>&1; then
  for b in "$HOME"/go/bin/* "$HOME"/.local/bin/*; do
    case "$b" in *.bak*|*.new|*.linuxmice|*.old) continue ;; esac
    [ -f "$b" ] && [ -x "$b" ] && printf '%s\n' "$b"
  done | tr '\n' '\0' | xargs -0 -r go version -m 2>/dev/null | awk '
    /^\// { b = $1; sub(/:$/, "", b); g = $2; sub(/^go/, "", g); print "source=go-binary|" b; if (g ~ /^[0-9]/) print "p=stdlib|" g; next }
    $1 == "dep" || $1 == "=>" { if ($3 ~ /^v/) print "p=" $2 "|" $3 }'
elif [ -d "$HOME/go/bin" ]; then
  echo "unread=the Go programs' modules (no go here to read them with)"
fi
# Language runtimes mise or nvm installed for the account: one folder per
# version (mise's links, such as 3.4 or latest, are not versions of their
# own), and the versions the account's own mise settings pin.
md=${MISE_DATA_DIR:-$HOME/.local/share/mise}
for v in "$md"/installs/*/*; do
  [ -d "$v" ] && [ ! -L "$v" ] || continue
  t=${v%/*}
  echo "rt=mise|${t##*/}|${v##*/}|$v"
done
for v in "$HOME"/.nvm/versions/node/v*; do
  [ -d "$v" ] && [ ! -L "$v" ] && echo "rt=nvm|node|${v##*/v}|$v"
done
mc=${MISE_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/mise}
for f in "$mc/config.toml" "$mc"/conf.d/*.toml "$HOME/.tool-versions"; do
  [ -r "$f" ] && pins global "$f"
done
# What the account runs of them: the lock file beside its settings, whose
# version mise runs for a pin it takes (pin=lock|TOOL|VERSION|FILE; not
# where its settings say lockfile = false), what each runtime's command on
# PATH leads to (active=TOOL|COMMAND|TARGET), every link in ~/.local/bin
# into a mise install (link=LINK|TARGET), and which of these LinuxMice's
# bootstrap owns (a PATH.linuxmice beside it: owned=PATH).
lockpins lock "$mc/mise.lock"
[ -r "$mc/mise.lock" ] && [ -e "$mc/mise.lock.linuxmice" ] && echo "owned=$mc/mise.lock"
for t in "$md"/installs/*; do
  [ -d "$t" ] || continue
  t=${t##*/}
  case $t in python) c=python3 ;; nodejs) c=node ;; golang) c=go ;; rust) c=rustc ;; *) c=$t ;; esac
  p=$(command -v "$c" 2>/dev/null) || p=
  [ -z "$p" ] && [ -x "$HOME/.local/bin/$c" ] && p=$HOME/.local/bin/$c
  case $p in /*) ;; *) continue ;; esac
  echo "active=$t|$p|$(readlink -f "$p" 2>/dev/null || echo "$p")"
done
for l in "$HOME"/.local/bin/*; do
  [ -L "$l" ] || continue
  r=$(readlink -f "$l" 2>/dev/null) || continue
  case $r in "$md"/installs/*) echo "link=$l|$r"; [ -e "$l.linuxmice" ] && echo "owned=$l" ;; esac
done
fi

# The system's own packages, from dpkg's or apk's database: each as its
# source package (the name advisories use) and version, with the binary
# package it was read from. os= names the release they are matched
# against; BASE, for a derivative, is the Ubuntu or Debian release it is
# built on, from the system's own distro-info (Linux Mint's noble: 24.04).
os_release() {
  awk '{ k = $0; sub(/=.*/, "", k); v = $0; sub(/^[^=]*=/, "", v); gsub(/\r/, "", v); gsub(/^["\047]|["\047]$/, "", v); gsub(/\|/, "", v); r[k] = v }
    END { if (r["ID"] != "") print r["ID"] "|" r["VERSION_ID"] "|" r["ID_LIKE"] "|" r["UBUNTU_CODENAME"] "|" r["DEBIAN_CODENAME"] "|" r["PRETTY_NAME"] }'
}
os_base() {
  b=
  [ -n "$1" ] && [ -r "$R/usr/share/distro-info/ubuntu.csv" ] && b=$(awk -F, -v s="$1" '$3 == s { sub(/ .*/, "", $1); print $1; exit }' "$R/usr/share/distro-info/ubuntu.csv")
  [ -z "$b" ] && [ -n "$2" ] && [ -r "$R/usr/share/distro-info/debian.csv" ] && b=$(awk -F, -v s="$2" '$3 == s { print $1; exit }' "$R/usr/share/distro-info/debian.csv")
  printf '%s' "$b"
}
# dpkg's status (or distroless' status.d, one file per package, read as
# one): installed packages only; Source: may carry its own version.
dpkg_status() {
  awk 'function out() { if (p != "" && (st == "" || st ~ / installed$/)) { s = src; sv = v
          if (s == "") s = p; else if (match(s, / \(.*\)$/)) { sv = substr(s, RSTART + 2, RLENGTH - 3); s = substr(s, 1, RSTART - 1) }
          if (sv != "") print "p=" s "|" sv "|" p }
        p = st = src = v = "" }
    /^Package:/ { out(); p = $2; next }
    /^Status:/ { st = $0; next }
    /^Source:/ { src = substr($0, 9); next }
    /^Version:/ { v = $2; next }
    /^[[:space:]]*$/ { out() }
    END { out() }'
}
# apk's installed database: P: name, V: version, o: origin (the source).
apk_installed() {
  awk 'function out() { if (p != "" && v != "") print "p=" (o != "" ? o : p) "|" v "|" p; p = v = o = "" }
    /^$/ { out(); next }
    /^P:/ { p = substr($0, 3) } /^V:/ { v = substr($0, 3) } /^o:/ { o = substr($0, 3) }
    END { out() }'
}
R=${DEPS_SYSROOT:-}
osf=$R/etc/os-release
[ -r "$osf" ] || osf=$R/usr/lib/os-release
if [ -z "${DEPS_CANDIDATES:-}${DEPS_CONTAINER:-}" ] && [ -r "$osf" ]; then
  o=$(os_release <"$osf")
  echo "os=$o|$(os_base "$(printf '%s' "$o" | cut -d'|' -f4)" "$(printf '%s' "$o" | cut -d'|' -f5)")"
  if [ -r "$R/var/lib/dpkg/status" ]; then
    echo "source=dpkg|/var/lib/dpkg/status"; dpkg_status <"$R/var/lib/dpkg/status" | sort -u
  elif [ -r "$R/lib/apk/db/installed" ]; then
    echo "source=apk|/lib/apk/db/installed"; apk_installed <"$R/lib/apk/db/installed" | sort -u
  fi
fi

# Trust stores. The system's (Debian's and Ubuntu's bundle), what it
# distrusts (the ! lines of /etc/ca-certificates.conf, and what its
# package's changelog says it blocks), then each copy a program uses
# instead of it, compared here: how many roots it holds, and each root the
# system's bundle does not hold (its DER, at most 300). A certificate is
# public; nothing else of a store leaves the machine.
# pemlines: each certificate of a PEM stream (or of a binary's text, cut
# at what PEM does not use) as one line of base64.
pemlines() {
  awk '/-----BEGIN CERTIFICATE-----/ { b = ""; p = 1; next }
    /-----END CERTIFICATE-----/ { if (p && b != "") print b; p = 0; next }
    p { gsub(/[^A-Za-z0-9+\/=]/, ""); b = b $0 }'
}
# trustdiff KIND CONTAINER PATH: the store on stdin against the system's
# ($TU, a file of the caller's own, else $TT/u).
trustdiff() {
  pemlines | LC_ALL=C sort -u >"${TU:-$TT/u}"
  echo "truststore=$1|$(wc -l <"${TU:-$TT/u}" | tr -d ' ')|$2|$3"
  LC_ALL=C comm -23 "${TU:-$TT/u}" "$TT/sys" | head -n 300 | sed 's/^/trustcert=/'
}
# certspan FILE: the part of a program from its first PEM certificate's
# BEGIN line to the end of its last one's END line, which holds every
# certificate pemlines finds in it; grep finds the two in a fraction of a
# second, where tr and awk over a whole 100 MB program take seconds. No
# certificate: nothing; a grep without -b: the whole program.
certspan() {
  cso=$(LC_ALL=C grep -a -b -o -e '-----BEGIN CERTIFICATE-----' -e '-----END CERTIFICATE-----' "$1" 2>/dev/null)
  case $? in
    0) set -- "$1" $(printf '%s\n' "$cso" | awk -F: 'NR == 1 { a = $1 } { z = $1 } END { print a + 0, z + 25 }')
      if [ "$3" -gt "$2" ] 2>/dev/null; then tail -c +$(($2 + 1)) "$1" | head -c $(($3 - $2)); fi ;;
    1) ;;
    *) cat "$1" ;;
  esac
}
TT=
tc=${XDG_CACHE_HOME:-$HOME/.cache}/linuxmice
if [ -z "${DEPS_CANDIDATES:-}" ]; then
  if [ ! -r "$R/etc/ssl/certs/ca-certificates.crt" ]; then
    echo "trustunread=the system's trust store (no /etc/ssl/certs/ca-certificates.crt; a Mac's is its Keychain, which lmice does not read), so no copy was compared with it"
  elif mkdir -p "$tc" 2>/dev/null && TT=$(mktemp -d "$tc/deps-read.XXXXXX" 2>/dev/null); then
    pemlines <"$R/etc/ssl/certs/ca-certificates.crt" | LC_ALL=C sort -u >"$TT/sys"
    echo "truststore=system|$(wc -l <"$TT/sys" | tr -d ' ')||/etc/ssl/certs/ca-certificates.crt"
    [ -r "$R/etc/ca-certificates.conf" ] && sed -n 's/^!//p' "$R/etc/ca-certificates.conf" | tr -d '|' | sed 's/^/distrust=deselected|/'
    for cl in "$R/usr/share/doc/ca-certificates/changelog.gz" "$R/usr/share/doc/ca-certificates/changelog.Debian.gz"; do
      [ -r "$cl" ] || continue
      # A bullet that says it blocks ("Blacklist the following CA cert due
      # to ...", "Blacklist expired root certificate "X"") and the quoted
      # names on it or listed (+) right under it; a name blocked once and
      # added back later is in the bundle again, so never compared.
      gzip -dc "$cl" 2>/dev/null | awk 'function out(s) { n = s; sub(/^[^"]*"/, "", n); sub(/".*/, "", n); gsub(/\|/, "", n); if (n != "") print "distrust=blocked|" n "|" w }
        /^  \* / { w = $0; sub(/^  \* /, "", w); b = (w ~ /^([Bb]lack|[Bb]lock)list|^[Dd]istrust/); if (!b) next
          if (match(w, /due to /)) w = substr(w, RSTART + 7); else sub(/ *".*/, "", w); sub(/[[:space:]]*\(.*$/, "", w); gsub(/\|/, "", w)
          if ($0 ~ /"/) out($0); next }
        b && /^ +\(/ { next }
        b && /^ +\+ *"/ { out($0); next }
        { b = 0 }' | sort -u
      break
    done
    # Node's own store, compiled into each Node found (it uses it unless
    # built or started to use OpenSSL's, the system's). With DEPS_SYSROOT
    # (tests) the system's places are under it and PATH's node is not asked.
    tseen=" "
    [ -n "${DEPS_CONTAINER:-}" ] && skipown=1 || skipown=
    pn=
    [ -z "$R" ] && pn=$(command -v node 2>/dev/null)
    [ -n "$skipown" ] || for n in "$md"/installs/node/*/bin/node "$HOME"/.nvm/versions/node/*/bin/node "$pn" "$R/usr/bin/node" "$R/usr/local/bin/node" "$R/opt/homebrew/bin/node"; do
      [ -f "$n" ] && [ -x "$n" ] || continue
      r=$(readlink -f "$n" 2>/dev/null) || r=$n
      case "$r" in */mise) continue ;; esac
      case "$tseen" in *" $r "*) continue ;; esac
      tseen="$tseen$r "
      if LC_ALL=C grep -a -q -E '"(node_use_openssl_ca|openssl_use_def_ca_store)": *(true|1)' "$r" 2>/dev/null; then
        echo "trustuses=node|$r|built to use OpenSSL's store, the system's"
      else
        certspan "$r" | LC_ALL=C tr -c 'A-Za-z0-9+/=\n -' '\n' | trustdiff node "" "$r"
      fi
    done
    # certifi in the Python environments deps reads, and in the system's and
    # mise's Pythons: its own cacert.pem when its where() names that file
    # (judged from core.py, never by running it); Debian's and Ubuntu's
    # return the system's bundle instead.
    [ -n "$skipown" ] || for cf in "$HOME"/.local/share/pipx/venvs/*/lib/python*/site-packages/certifi "$HOME/Library/Application Support/pipx"/venvs/*/lib/python*/site-packages/certifi \
      "$HOME"/.local/pipx/venvs/*/lib/python*/site-packages/certifi "$HOME"/.local/share/uv/tools/*/lib/python*/site-packages/certifi \
      "$HOME"/.local/lib/python3*/site-packages/certifi "$HOME"/Library/Python/*/lib/python/site-packages/certifi \
      "$md"/installs/python/*/lib/python*/site-packages/certifi "$R/usr/lib/python3/dist-packages/certifi" "$R"/usr/local/lib/python3*/dist-packages/certifi "$R"/usr/local/lib/python3*/site-packages/certifi; do
      [ -r "$cf/core.py" ] || continue
      r=$(readlink -f "$cf" 2>/dev/null) || r=$cf
      case "$tseen" in *" $r "*) continue ;; esac
      tseen="$tseen$r "
      if grep -q 'cacert\.pem' "$cf/core.py" && [ -r "$cf/cacert.pem" ]; then
        trustdiff certifi "" "$cf/cacert.pem" <"$cf/cacert.pem"
      else
        echo "trustuses=certifi|$cf|its where() names no cacert.pem of its own (its core.py read)"
      fi
    done
  else
    echo "trustunread=the trust stores (no folder to compare them in under $tc)"
  fi
fi

# Containers: each running one, read from outside with docker cp (or
# podman's), never by running anything in it. Read: its release and
# packages, as above; the programs its processes run (the first word of
# each command line, never the rest; for a wrapper script, the programs
# it names): a Go program's build info, a .NET program's runtimes (its
# runtimeconfig.json); and the runtime versions its image declares. Of
# its environment, which can hold a secret, only PATH (to find a program)
# and those version values are read, and only the version values printed.
# A file is copied whole only after its first 10 KB say it is a regular
# file (a directory, such as a data volume, is never copied), into a
# folder of this account's that is removed at the end.
cache=${XDG_CACHE_HOME:-$HOME/.cache}/linuxmice
T=
gomark=$(printf '\377 Go buildinf:')
# cis PATH: PATH in the container is a regular file (links followed) of at
# most 1 GB. cget PATH: its content, if so.
cis() {
  "$rt" cp -L "$id:$1" - 2>/dev/null </dev/null | head -c 10240 >"$T/h"
  set -- $(tar -tvf "$T/h" 2>/dev/null | head -n 1)
  # GNU's and busybox's tar list MODE OWNER/GROUP SIZE ..., bsdtar's (a
  # Mac's) MODE LINKS OWNER GROUP SIZE ....
  case "${2:-}" in */*) size=${3:-x} ;; *) size=${5:-x} ;; esac
  case "${1:-}" in -*) [ "$size" -le 1073741824 ] 2>/dev/null ;; *) return 1 ;; esac
}
cget() { cis "$1" && "$rt" cp -L "$id:$1" - 2>/dev/null </dev/null | tar -xOf - 2>/dev/null; }
dotnet_frameworks() {
  awk '/"includedFrameworks"/ { f = 1; next }
    f && /\]/ { f = 0 }
    f && /"name"/ { n = $0; sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", n); sub(/".*/, "", n) }
    f && /"version"/ { v = $0; sub(/.*"version"[[:space:]]*:[[:space:]]*"/, "", v); sub(/".*/, "", v); if (n != "" && v ~ /^[0-9]/) print "p=" n "|" v; n = "" }'
}
# one PATH [named]: what a program of the container is built from, if it
# can be read; named: a path a wrapper script names, left alone unless it
# is a program.
one() {
  case "$1" in
    *.dll) ;;
    *) cget "$1" >"$T/prog" || return 0
      if [ "$(head -c 2 "$T/prog")" = "#!" ]; then
        # A wrapper script (exec -a "$0" /app/real "$@"): the programs it names.
        [ -z "${2:-}" ] && LC_ALL=C grep -ao '/[A-Za-z0-9._/+-]*[A-Za-z0-9_+-]' "$T/prog" | sort -u | head -n 32 >>"$T/named"
        return 0
      fi
      if [ "$(head -c 4 "$T/prog" | tr -d '\177')" != ELF ]; then
        [ -n "${2:-}" ] && return 0
      else
        off=$(LC_ALL=C grep -abo "$gomark" "$T/prog" 2>/dev/null | cut -d: -f1 | awk '$1 % 16 == 0 { print; exit }')
        if [ -n "$off" ]; then
          # Its 32-byte header, then the Go version and the module list,
          # each after its length (a varint): only that much is sent.
          n=$(od -An -tu1 -j $((off + 32)) -N 48 "$T/prog" | awk '{ for (i = 1; i <= NF; i++) b[k++] = $i }
            END { if (b[0] >= 128) { print 65536; exit } i = 1 + b[0]; m = 0; s = 1
              for (; i < k; i++) { m += (b[i] % 128) * s; s *= 128; if (b[i] < 128) break }
              n = 32 + i + 1 + m; print (n > 65536 ? 65536 : n) }')
          echo "source=go-binary|$1"
          echo "goinfo=$(tail -c +$((off + 1)) "$T/prog" | head -c "${n:-65536}" | base64 | tr -d '\n')"
          return 0
        fi
      fi ;;
  esac
  rc="${1%.dll}.runtimeconfig.json"
  if cget "$rc" >"$T/rc" && [ -s "$T/rc" ]; then
    echo "source=dotnet|$rc"
    dotnet_frameworks <"$T/rc"
    grep -q includedFrameworks "$T/rc" || echo "program=$1|a .NET program on a shared runtime, read from its image's DOTNET_VERSION when that names one"
  else
    echo "program=$1|it carries no list of what it is built from that lmice reads (Go's build info, .NET's runtimeconfig.json)"
  fi
}
# ctop ID: what a running container runs, PID ARGS a line after a header.
ctop() {
  if [ "$rtn" = docker ]; then "$rt" top "$1" -o pid,args 2>/dev/null </dev/null; else "$rt" top "$1" pid args 2>/dev/null </dev/null; fi
}
# container: one container's read ($id, $name, $image, $rt, $rtn), into
# $T, a folder of its own.
container() {
  echo "container=$name|$image"
  if o=$(cget /etc/os-release || cget /usr/lib/os-release) && [ -n "$o" ]; then
    echo "os=$(printf '%s\n' "$o" | os_release)|"
  fi
  if cget /var/lib/dpkg/status >"$T/db" && [ -s "$T/db" ]; then
    echo "source=dpkg|/var/lib/dpkg/status"; dpkg_status <"$T/db" | sort -u
  elif { cget /lib/apk/db/installed || cget /usr/lib/apk/db/installed; } >"$T/db" && [ -s "$T/db" ]; then
    echo "source=apk|/lib/apk/db/installed"; apk_installed <"$T/db" | sort -u
  elif "$rt" cp -L "$id:/var/lib/dpkg/status.d" - 2>/dev/null </dev/null | head -c 8388608 | tar -xOf - >"$T/db" 2>/dev/null; [ -s "$T/db" ]; then
    echo "source=dpkg|/var/lib/dpkg/status.d"; dpkg_status <"$T/db" | sort -u
  elif cis /var/lib/rpm/rpmdb.sqlite || cis /usr/lib/sysimage/rpm/rpmdb.sqlite || cis /var/lib/rpm/Packages; then
    echo "blind=its rpm database (lmice reads dpkg's and apk's)"
  fi
  # Its own trust store, against the machine's.
  if [ -n "$TT" ]; then
    ca=
    for p in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
      if cget "$p" >"$T/ca" && [ -s "$T/ca" ]; then ca=$p; break; fi
    done
    if [ -n "$ca" ]; then trustdiff container "$name" "$ca" <"$T/ca"; else echo "trustunread=container $name: no trust store of its own at the usual places (/etc/ssl/certs/ca-certificates.crt, /etc/pki/tls/certs/ca-bundle.crt, /etc/ssl/cert.pem)"; fi
  fi
  env=$("$rt" inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$id" 2>/dev/null </dev/null)
  cpath=$(printf '%s\n' "$env" | sed -n 's/^PATH=//p' | head -n 1)
  [ -n "$cpath" ] || cpath=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  if [ -n "${DEPS_CANDIDATES:-}" ]; then
    # Created, not started: what it would run, from its image, and what
    # the running container it would replace runs (a supervisor's
    # children, which no entrypoint names), each looked for in it.
    top=$(printf 'PID COMMAND\n'; "$rt" inspect -f '0 {{range .Config.Entrypoint}}{{.}} {{end}}{{range .Config.Cmd}}{{.}} {{end}}' "$id" 2>/dev/null </dev/null
      [ -n "$like" ] && ctop "$like" | awk 'NR > 1')
  else top=$(ctop "$id"); fi
  : >"$T/named"
  printf '%s\n' "$top" | awk 'NR > 1 { print $2; if ($3 ~ /\.dll$/) print $3 }' | sort -u | head -n 16 |
    while IFS= read -r p; do
      case "$p" in
        *:) ;;
        /*) cis "$p" && echo "$p" ;;
        */*) ;;
        *) for d in $(printf '%s' "$cpath" | tr ':' ' '); do cis "$d/$p" && { echo "$d/$p"; break; }; done ;;
      esac
    done >"$T/exes"
  while IFS= read -r p; do one "$p"; done <"$T/exes"
  # The programs the wrapper scripts named, once.
  sort -u "$T/named" | while IFS= read -r p; do
    grep -qxF "$p" "$T/exes" || one "$p" named
  done
  printf '%s\n' "$env" | sed -n -E 's/^(NODE_VERSION|PYTHON_VERSION|DOTNET_VERSION|ASPNET_VERSION|RUBY_VERSION|PHP_VERSION)=([0-9][0-9A-Za-z.+~-]*)$/p=\1|\2/p' >"$T/rt"
  [ -s "$T/rt" ] && { echo "source=runtime-env|its image's environment"; cat "$T/rt"; }
}
for rt in ${DEPS_RUNTIMES-docker podman}; do
  command -v "$rt" >/dev/null 2>&1 || continue
  rtn=${rt##*/}
  # podman's docker stand-in answers for the same containers.
  [ "$rtn" = podman ] && docker --version 2>/dev/null | grep -qi podman && continue
  if [ -n "${DEPS_CANDIDATES:-}" ]; then
    list=$DEPS_CANDIDATES
  elif ! list=$("$rt" ps --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>&1 </dev/null); then
    echo "runtime=$rtn|error|$(printf '%s\n' "$list" | head -n 1 | tr -d '|')"
    continue
  fi
  [ -n "${DEPS_CONTAINER:-}" ] && list=$(printf '%s\n' "$list" | awk -F'|' -v n="$DEPS_CONTAINER" '$2 == n')
  echo "runtime=$rtn|$(printf '%s\n' "$list" | grep -c '|')"
  [ -n "$list" ] || continue
  if [ -z "$T" ]; then
    mkdir -p "$cache" 2>/dev/null
    # What a run cut short left behind.
    find "$cache" -maxdepth 1 -name 'deps-read.*' -mmin +120 -exec rm -rf {} + 2>/dev/null
    T=$(mktemp -d "$cache/deps-read.XXXXXX" 2>/dev/null) || { echo "blind=the containers ($rtn): no folder to read them into in $cache"; break; }
  fi
  printf '%s\n' "$list" >"$T/list"
  # Four containers are read at once, each into a folder and an answer of
  # its own, and the answers printed in the list's order: each read is
  # mostly waiting on the runtime's cp (ten containers took 11 s one by
  # one).
  cn=0
  while IFS='|' read -r id name image like; do
    [ -n "$id" ] || continue
    cn=$((cn + 1))
    (T=$T/$rtn.$cn; TU=$T/u; mkdir "$T" && container) </dev/null >"$T/$rtn.$cn.out" &
    [ $((cn % 4)) -ne 0 ] || wait
  done <"$T/list"
  wait
  ci=1
  while [ "$ci" -le "$cn" ]; do cat "$T/$rtn.$ci.out"; ci=$((ci + 1)); done
done
[ -n "$T" ] && rm -rf "$T"
[ -n "$TT" ] && rm -rf "$TT"
echo "done=ok"
