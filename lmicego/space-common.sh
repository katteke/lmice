kind_of() {
  d=$1; n=${d##*/}; p=${d%/*}
  [ -L "$d" ] && return 1
  # One incremental-compilation session inside a Cargo target
  # (target/PROFILE/incremental/NAME): Cargo never removes old ones.
  case "$p" in
    */target/*/incremental) t=${p%/incremental}; t=${t%/*}
      { [ -f "${t%/*}/Cargo.toml" ] || [ -f "$t/CACHEDIR.TAG" ]; } && echo cargo-inc && return 0
      return 1 ;;
  esac
  case "$n" in
    target) { [ -f "$p/Cargo.toml" ] || [ -f "$d/CACHEDIR.TAG" ]; } && echo cargo && return 0 ;;
    node_modules) [ -f "$p/package.json" ] && echo node && return 0 ;;
    .venv|venv) [ -f "$d/pyvenv.cfg" ] && echo python && return 0 ;;
    .next|.turbo) [ -f "$p/package.json" ] && echo node && return 0 ;;
    .dart_tool) [ -f "$p/pubspec.yaml" ] && echo dart && return 0 ;;
    build) [ -f "$p/pubspec.yaml" ] && echo flutter && return 0 ;;
  esac
  return 1
}
# GNU or BSD stat, chosen once: retrying a failed GNU call with `-f` would
# print filesystem text for every path. ctime is the status-change time,
# which moving a folder sets (when it went into retired/).
if stat -c %Y / >/dev/null 2>&1; then
  mtime() { stat -c %Y "$@" 2>/dev/null; }
  ctime() { stat -c %Z "$@" 2>/dev/null; }
else
  mtime() { stat -f %m "$@" 2>/dev/null; }
  ctime() { stat -f %c "$@" 2>/dev/null; }
fi
# lmice's retired folder, where what lmice or a person replaced is moved
# aside. has_elf DIR: DIR holds an ELF executable, a regular file with an
# execute bit whose first four bytes are 7f 45 4c 46 (find never follows a
# link; a script with an execute bit does not count).
retired="$HOME/.local/share/linuxmice/retired"
has_elf() {
  find "$1" -type f \( -perm -u+x -o -perm -g+x -o -perm -o+x \) -print 2>/dev/null |
    while IFS= read -r f; do
      [ "$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d ' \n')" = 7f454c46 ] && { echo elf; break; }
    done | grep -q elf
}
# Working directories of running processes (/proc on Linux, lsof on macOS);
# a project a process runs in is in use whatever its timestamps say.
if [ -d /proc/self ]; then
  cwds=$(for p in /proc/[0-9]*; do readlink "$p/cwd"; done 2>/dev/null | sort -u)
else
  cwds=$(lsof -a -d cwd -u "$(id -u)" -Fn 2>/dev/null | sed -n 's/^n//p' | sort -u)
fi
# A running compiler may be using any incremental session (rustc is what
# reads and writes them; tests set LMICE_SPACE_IGNORE_BUILDS).
building() { [ -z "${LMICE_SPACE_IGNORE_BUILDS:-}" ] && pgrep -x rustc >/dev/null 2>&1; }
in_use() { [ -n "$cwds" ] && printf '%s\n' "$cwds" | grep -qxF -e "${1%/*}" -e "$1" && return 0; printf '%s\n' "$cwds" | grep -qF -- "${1%/*}/" ; }
# works_in DIR: a process works in DIR itself or below it (a copy in
# retired/ has no project beside it: a process elsewhere in retired/ does
# not hold it).
works_in() { [ -n "$cwds" ] && printf '%s\n' "$cwds" | grep -qxF -e "$1" && return 0; printf '%s\n' "$cwds" | grep -qF -- "$1/" ; }
# pw_used ROOT prints the browser revisions that the Playwright installs
# registered in ROOT/.links still list (every quoted number in their
# browsers.json, platform overrides included). Playwright itself removes the
# other builds the next time it installs one; until then they lie unused,
# with no updates. `lmice inventory runtimes` uses the same rule.
pw_used() {
  for l in "$1"/.links/*; do
    p=$(cat "$l" 2>/dev/null) && [ -f "$p/browsers.json" ] && grep -oE '"[0-9]+"' "$p/browsers.json" | tr -d '"'
  done | tr '\n' ' '
}
# journal_kib: the systemd journal's size in KiB, as journalctl
# --disk-usage says it ("... take up 3.6G in the file system.").
journal_kib() {
  journalctl --disk-usage 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "up") { v = $(i + 1); u = substr(v, length(v)); n = v + 0; m = 1 / 1024; if (u == "K") m = 1; else if (u == "M") m = 1024; else if (u == "G") m = 1048576; else if (u == "T") m = 1073741824; printf "%d\n", n * m; exit } }'
}
# LMICE_SPACE_ROOT puts /tmp, /etc, /var and /usr under a test's own folder.
sys_root=${LMICE_SPACE_ROOT:-}
# held_reads reads once what this account's processes hold: their open
# files and programs (Linux; a Mac's ps names each program's path) and
# their command lines. held P: a process works in P, has it or a file in it
# open, runs a program in it, or names it on its command line.
held_reads() {
  [ -z "${sys_read:-}" ] || return 0
  sys_read=1
  if [ -d /proc/self ]; then
    sys_open=$(find /proc/[0-9]*/fd -mindepth 1 -maxdepth 1 -type l -printf '%l\n' 2>/dev/null | sort -u)
    sys_exes=$(find /proc/[0-9]*/exe -maxdepth 0 -type l -printf '%l\n' 2>/dev/null | sort -u)
  else
    sys_open=; sys_exes=$(ps -axo comm= 2>/dev/null | sort -u)
  fi
  sys_args=$(ps -eo args= 2>/dev/null || ps -axo command= 2>/dev/null)
}
held() {
  held_reads
  printf '%s\n%s\n' "$sys_open" "$sys_exes" | grep -qxF -- "$1" && return 0
  printf '%s\n%s\n' "$sys_open" "$sys_exes" | grep -qF -- "$1/" && return 0
  printf '%s\n' "$sys_args" | grep -qF -- "$1" && return 0
  works_in "$1"
}
kib_of() { du -sk -- "$1" 2>/dev/null | cut -f1 | tail -n 1; }
is_uuid() { printf '%s\n' "$1" | grep -qxE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'; }
# scratch_busy DIR NAME: an agent's session scratchpad is in use while a
# process holds it or names its session, or something in it changed in the
# last 30 minutes.
scratch_busy() {
  held "$1" && return 0
  printf '%s\n' "$sys_args" | grep -qF -- "$2" && return 0
  [ -n "$(find "$1" -mmin -30 -print -quit 2>/dev/null)" ]
}
# version_links prints each version in use of a tool that keeps its
# versions side by side in a folder named versions: what a link in
# ~/.local/bin points at, up to the folder's own entry.
version_links() {
  for l in "$HOME"/.local/bin/*; do
    [ -L "$l" ] || continue
    t=$(readlink -f -- "$l" 2>/dev/null) || continue
    d=$t
    while [ -n "$d" ] && [ "$d" != / ]; do
      p=${d%/*}
      if [ "${p##*/}" = versions ]; then printf '%s\n' "$d"; break; fi
      d=$p
    done
  done | sort -u
}
# version_old VERSIONS IN_USE prints the superseded versions in VERSIONS,
# newest first: each named by a version number (starts with a digit),
# not a link, not in use, and not the newest of the others (kept to go
# back to).
version_old() {
  prev=
  for n in $(ls -t "$1" 2>/dev/null); do
    case "$n" in [0-9]*) ;; *) continue ;; esac
    [ -L "$1/$n" ] && continue
    printf '%s\n' "$2" | grep -qxF -- "$1/$n" && continue
    if [ -z "$prev" ]; then prev=$n; continue; fi
    printf '%s\n' "$1/$n"
  done
}
# vm_copy DIR: a VM disk image lmice clean --vm-image moved aside into
# retired/ (a folder vm-image-STAMP-NAME).
vm_copy() { case "${1##*/}" in vm-image-?*) return 0 ;; esac; return 1; }
