# `lmice space` also measures the disk the home folder is on (used, size,
# free in KiB) and each file and folder directly in the home folder: build
# output is often only part of what fills a disk. Links are not followed and
# other filesystems are not counted. clean and upkeep leave this out: it
# walks the whole home folder. It is the long part (most of 52 s on a Mac
# with 8 GB), so it starts first, in the background, four du at a
# time, while the rest runs; awk flushes each line, so no line is cut by
# another's.
if [ -n "${whole_disk:-}" ]; then
  df -kP "$HOME" 2>/dev/null | awk 'NR == 2 { print "disk=" $3 "|" $2 "|" $4 }'
  for d in "$HOME"/* "$HOME"/.[!.]*; do
    [ -e "$d" ] && [ ! -L "$d" ] && printf '%s\0' "$d"
  done | xargs -r -0 -n 1 -P 4 du -xsk 2>/dev/null |
    awk -v h="$HOME/" '{ t = index($0, "\t"); p = substr($0, t + 1); if (index(p, h) == 1) p = substr(p, length(h) + 1); print "home=" substr($0, 1, t - 1) "|" p; fflush() }' &
fi
# Tool caches and superseded app versions, which grow quietly: old Codex
# releases (all but the current and the previous one), the npm, Go, pnpm, uv,
# pip and Homebrew caches and Brave's cache. A cache's last use is its
# folder's change time, so a cache in use is never stale. They are measured
# beside the build output, one after another: on an 8 GB Mac their du (pnpm's
# store, Brave's cache) took as long as the walk of ~/Documents (7.6 s and
# 7.5 s).
{
  for pkg in "$HOME"/.codex/packages/*/; do
    pkg=${pkg%/}; rel="$pkg/releases"; [ -d "$rel" ] || continue
    cur=$(basename "$(readlink "$pkg/current" 2>/dev/null)")
    [ -n "$cur" ] || continue
    prev=$(ls "$rel" | grep -vxF "$cur" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
    for r in "$rel"/*; do
      n=${r##*/}
      { [ "$n" = "$cur" ] || [ "$n" = "$prev" ]; } && continue
      printf 'entry=codex|%s|0|%s\n' "$(du -sk "$r" 2>/dev/null | cut -f1)" "${r#$HOME/}"
    done
  done
  cache() { [ -d "$HOME/$2" ] && printf 'entry=%s|%s|%s|%s\n' "$1" "$(du -sk "$HOME/$2" 2>/dev/null | cut -f1)" "$(mtime "$HOME/$2" "$HOME/$2"/* | sort -n | tail -n 1)" "$2"; }
  cache npm-cache .npm/_cacache
  cache go-cache Library/Caches/go-build
  cache go-cache .cache/go-build
  cache pnpm-store Library/pnpm/store
  cache pnpm-store .local/share/pnpm/store
  cache uv-cache .cache/uv
  cache pip-cache .cache/pip
  cache pip-cache Library/Caches/pip
  cache homebrew-cache Library/Caches/Homebrew
  cache homebrew-cache .cache/Homebrew
  cache brave-cache Library/Caches/BraveSoftware
  cache brave-cache .cache/BraveSoftware
} &
# Rebuildable build output under ~/Documents: only folders a build tool
# recreates, each beside its project file (kind_of), four measured at a
# time (each printf is one line, written whole).
build_entry() {
  d=$1
  kind=$(kind_of "$d") || return 0
  size=$(du -sk "$d" 2>/dev/null | cut -f1)
  used=$(mtime "$d" "$d"/* 2>/dev/null | sort -n | tail -n 1)
  if in_use "$d"; then used=$(date +%s); fi
  if [ "$kind" = cargo ]; then
    b=0; building && b=1
    for inc in "$d"/*/incremental/*; do
      [ -d "$inc" ] && [ ! -L "$inc" ] || continue
      s=$(du -sk "$inc" 2>/dev/null | cut -f1); s=${s:-0}
      m=$(mtime "$inc"); [ "$b" = 1 ] && m=$(date +%s)
      printf 'entry=cargo-inc|%s|%s|%s\n' "$s" "${m:-0}" "${inc#$HOME/}"
      size=$((${size:-0} - s))
    done
  fi
  printf 'entry=%s|%s|%s|%s\n' "$kind" "${size:-0}" "${used:-0}" "${d#$HOME/}"
}
root="$HOME/Documents"
find "$root" -type d \( -name target -o -name node_modules -o -name .venv -o -name venv -o -name .next -o -name .turbo -o -name .dart_tool -o -name build \) -prune -print 2>/dev/null | {
  n=0
  while IFS= read -r d; do
    build_entry "$d" &
    n=$((n + 1)); [ $((n % 4)) -ne 0 ] || wait
  done
  wait
}
# Playwright browser builds that no installed Playwright lists (garbage at
# any age; a listed one is in use).
for root in .cache/ms-playwright Library/Caches/ms-playwright; do
  [ -d "$HOME/$root/.links" ] || continue
  revs=" $(pw_used "$HOME/$root") "
  for b in "$HOME/$root"/*-[0-9]*; do
    [ -d "$b" ] && [ ! -L "$b" ] || continue
    case "$revs" in *" ${b##*-} "*) u=$(date +%s) ;; *) u=0 ;; esac
    printf 'entry=browser-build|%s|%s|%s\n' "$(du -sk "$b" 2>/dev/null | cut -f1)" "$u" "${b#$HOME/}"
  done
done
# Docker Desktop's disk (macOS, or Docker Desktop on Linux): its images,
# containers and volumes in one file. Data, not a cache: shown, never
# cleaned (Docker's own `docker system prune` frees what is unused).
for f in Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw .docker/desktop/vms/0/data/Docker.raw; do
  [ -f "$HOME/$f" ] && [ ! -L "$HOME/$f" ] && printf 'docker_disk=%s|%s\n' "$(du -k "$HOME/$f" 2>/dev/null | cut -f1)" "$f"
done
# Old program copies in lmice's retired folder (clean takes one after 30
# days there): a folder directly in it, neither it nor the folder a link and
# not a handover's copy (only lmice handover purge deletes those), holding
# an ELF executable. Its last use is when it was moved there: its
# status-change time (a move keeps the modification time).
if [ -d "$retired" ] && [ ! -L "$retired" ]; then
  for d in "$retired"/*; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    case "${d##*/}" in handover-*) continue ;; esac
    vm_copy "$d" || has_elf "$d" || continue
    used=$(ctime "$d"); works_in "$d" && used=$(date +%s)
    printf 'entry=retired|%s|%s|%s\n' "$(du -sk "$d" 2>/dev/null | cut -f1)" "${used:-0}" "${d#$HOME/}"
  done
fi
# macOS: Chromium browsers (Brave, Chrome, Edge) copy their whole app (about
# 600 MB) into the per-user temp area on every start and remove it on a clean
# quit; a killed or crashed browser leaves it behind (18 copies, 10 GB, were
# seen). A copy no process has open is garbage at any age; the one a running
# browser uses is in use.
# A browser copy is in use when a process has it open, or when it was made
# within two minutes of the start of an app that is still running (browsers
# open their copy only now and then, so "open right now" is not enough).
# What is open and the apps' ages are read once, and only when there is a
# copy: lsof of every process takes 10 s on an 8 GB Mac.
copy_in_use() {
  [ -n "$opened" ] || opened=$(lsof -Fn 2>/dev/null | sed -n 's/^n//p'; echo .)
  printf '%s\n' "$opened" | grep -qF -- "$1/" && return 0
  [ -n "$ages" ] || ages=$(ps -axo etime=,command= | awk '/\.app\/Contents\/MacOS\// { n=split($1,t,/[-:]/); s=t[n]+60*t[n-1]; if (n>=3) s+=3600*t[n-2]; if (n>=4) s+=86400*t[n-3]; print s }'; echo .)
  m=$(mtime "$1"); now=$(date +%s)
  for e in $ages; do
    [ "$e" = . ] && continue
    d=$(( m - (now - e) )); [ "${d#-}" -le 120 ] && return 0
  done
  return 1
}
opened=; ages=
x=$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null)
if [ -z "${LMICE_SPACE_NO_BROWSER_COPIES:-}" ] && [ -n "$x" ] && x=$(cd "$x/.." 2>/dev/null && pwd -P) && [ -d "$x/X" ]; then
  for c in "$x"/X/*.code_sign_clone/code_sign_clone.*; do
    [ -d "$c" ] && [ ! -L "$c" ] || continue
    if copy_in_use "$c"; then used=$(date +%s); else used=0; fi
    printf 'entry=browser-copy|%s|%s|%s\n' "$(du -sk "$c" 2>/dev/null | cut -f1)" "$used" "$c"
  done
fi
# The home folder's sizes and the caches, started first.
wait
true
