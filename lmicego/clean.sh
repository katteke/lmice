# A browser copy is in use when a process has it open, or when it was made
# within two minutes of the start of an app that is still running (browsers
# open their copy only now and then, so "open right now" is not enough).
copy_in_use() {
  lsof -Fn 2>/dev/null | sed -n 's/^n//p' | grep -qF -- "$1/" && return 0
  m=$(mtime "$1"); now=$(date +%s)
  for e in $(ps -axo etime=,command= | awk '/\.app\/Contents\/MacOS\// { n=split($1,t,/[-:]/); s=t[n]+60*t[n-1]; if (n>=3) s+=3600*t[n-2]; if (n>=4) s+=86400*t[n-3]; print s }'); do
    d=$(( m - (now - e) )); [ "${d#-}" -le 120 ] && return 0
  done
  return 1
}
# The PATH a cache's tool is looked for on: the account's own tool folders
# first (a non-login shell, ssh HOST CMD, does not have them), then PATH,
# then the system's other places for Go and Homebrew.
tool_path="$HOME/.local/bin:$HOME/bin:$HOME/go/bin:$HOME/.cargo/bin:$HOME/.local/share/mise/shims:$HOME/.bun/bin:$HOME/.local/share/pnpm:$HOME/Library/pnpm:$PATH:/usr/local/go/bin:/usr/local/bin:/opt/homebrew/bin"
# has_tool NAME: NAME is installed for this account, on tool_path.
has_tool() { ( PATH=$tool_path; command -v "$1" ) >/dev/null 2>&1; }
# A cache whose tool is gone from this account (a store left behind when
# the tool was uninstalled): nothing clears it any more, so the folder
# goes, as Brave's does (the tool rebuilds it should it come back). Never
# through a link.
orphaned() {
  [ -L "$d" ] && { echo "skipped=$rel"; return 1; }
  rm -rf -- "$d"
}
# own TOOL ARGS: the cache's own tool when it is installed, else orphaned.
own() { if has_tool "$1"; then tool "$@"; else orphaned; fi; }
# Runs a cache's own tool quietly, found on tool_path;
# when it fails, why says so in one line (a tool that is not there, or one
# whose shim points at nothing, is exit 127), for the failed= line.
tool() {
  why=; out=$(PATH=$tool_path; "$@" 2>&1) && return 0
  c=$?
  case $c in
    126|127) why="$1 cannot run here (exit $c)" ;;
    *) why="$1 ended with exit $c: $(printf '%s\n' "$out" | tail -n 1 | cut -c1-160)" ;;
  esac
  return $c
}
# Clears one cache space lists with its own tool (never by deleting a path
# it does not know), printing what clean reports.
clean_cache() {
  rel=$1; d="$HOME/$rel"; why=
  case "$rel" in docker:*|journal:*|/tmp/*|*/versions/*) system_clean "$rel"; return ;; esac
  case "$rel" in /*) d=$rel ;; esac
  [ -d "$d" ] || { echo "skipped=$rel"; return; }
  before=$(du -sk "$d" 2>/dev/null | cut -f1)
  case "$rel" in
    .npm/_cacache) own npm cache clean --force ;;
    Library/Caches/go-build|.cache/go-build) own go clean -cache ;;
    */pkg/mod)
      # The Go module cache, emptied by go itself (its files are read-only),
      # pinned to this folder.
      GOMODCACHE=$d GOFLAGS= tool go clean -modcache ;;
    Library/pnpm/store|.local/share/pnpm/store) own pnpm store prune ;;
    .cache/uv) own uv cache prune ;;
    .cache/pip|Library/Caches/pip) tool python3 -m pip cache purge || tool pip cache purge ;;
    Library/Caches/Homebrew|.cache/Homebrew)
      # Homebrew's own cleanup: its downloads and the old versions of what it
      # installed.
      b=$(command -v brew || for b in /opt/homebrew/bin/brew /usr/local/bin/brew /home/linuxbrew/.linuxbrew/bin/brew; do [ -x "$b" ] && echo "$b" && break; done)
      [ -n "$b" ] || { echo "skipped=$rel"; return; }
      HOMEBREW_NO_AUTO_UPDATE=1 "$b" cleanup -s --prune=all >/dev/null 2>&1 ;;
    Library/Caches/BraveSoftware|.cache/BraveSoftware)
      # Brave has no command for its cache: the folder goes, only while no
      # Brave runs (it rebuilds it on its next start).
      if [ -L "$d" ] || pgrep -x 'Brave Browser' >/dev/null 2>&1 || pgrep -x brave >/dev/null 2>&1; then echo "skipped=$rel"; return; fi
      rm -rf -- "$d" ;;
    .cache/ms-playwright/*|Library/Caches/ms-playwright/*)
      root=${d%/*}
      if [ -L "$d" ] || [ ! -d "$root/.links" ]; then echo "skipped=$rel"; return; fi
      case " $(pw_used "$root") " in *" ${d##*-} "*) echo "skipped=$rel"; return ;; esac
      rm -rf -- "$d" ;;
    .codex/packages/*/releases/*)
      pkg=${d%/releases/*}
      [ "$(basename "$(readlink "$pkg/current")")" = "${d##*/}" ] && { echo "skipped=$rel"; return; }
      rm -rf -- "$d" ;;
    .local/share/linuxmice/retired/*/*|.local/share/linuxmice/retired/handover-*) echo "skipped=$rel"; return ;;
    .local/share/linuxmice/retired/vm-image-*)
      # A VM disk image clean --vm-image moved aside, re-checked as the
      # probe found it: moved there 30+ days ago, no link, nothing holds it.
      c=$(ctime "$d")
      if [ -L "$retired" ] || [ -L "$d" ] || [ -z "$c" ] || [ "$c" -gt "$retired_before" ] || held "$d"; then echo "skipped=$rel"; return; fi
      rm -rf -- "$d" ;;
    .local/share/linuxmice/retired/*)
      # An old program copy, re-checked as the probe found it: a folder
      # directly in retired/ (the -d above), neither it nor retired/ a
      # link, moved there at least 30 days ago (its status-change time, at
      # or before retired_before), still holding an ELF executable, no
      # process working in it. rm -rf removes a link inside it, never what
      # the link points to.
      c=$(ctime "$d")
      if [ -L "$retired" ] || [ -L "$d" ] || [ -z "$c" ] || [ "$c" -gt "$retired_before" ] || ! has_elf "$d" || works_in "$d"; then echo "skipped=$rel"; return; fi
      rm -rf -- "$d" ;;
    /*/X/*.code_sign_clone/code_sign_clone.*)
      if [ -L "$rel" ] || copy_in_use "$rel"; then echo "skipped=$rel"; return; fi
      before=$(du -sk "$rel" 2>/dev/null | cut -f1)
      rm -rf -- "$rel" && echo "removed=${before:-0}|$rel" || echo "failed=$rel"
      return ;;
    *) echo "skipped=$rel"; return ;;
  esac || { echo "failed=$rel${why:+|$why}"; return; }
  after=$(du -sk "$d" 2>/dev/null | cut -f1)
  echo "removed=$(( ${before:-0} - ${after:-0} ))|$rel"
}
# docker as this account, or as root where it may not (sudo -n).
dk() { docker "$@" 2>/dev/null || sudo -n docker "$@" 2>/dev/null; }
# The free space, in KiB, on the disk Docker keeps its data on.
docker_free() {
  r=$(dk info --format '{{.DockerRootDir}}' | sed '/^$/d' | tail -n 1)
  df -kP "${r:-/var/lib}" 2>/dev/null | awk 'NR == 2 { print $4 }'
}
freed() { [ "${2:-0}" -gt "${1:-0}" ] && echo $(( $2 - $1 )) || echo 0; }
# system_clean REL: what space-system.sh lists, each re-checked right
# before it goes and cleared by its own tool: an unused Docker image
# (docker image rm, never -f: Docker refuses one a container uses), the
# build cache no build uses (docker builder prune), a Docker volume named
# with --docker-volume (docker volume rm, refused while a container has
# it), the journal above its cap (journalctl --vacuum-size, as root), a
# finished session's scratchpad in /tmp, and a superseded version.
system_clean() {
  rel=$1; why=
  case "$rel" in
    docker:image/*)
      id=${rel#docker:image/}; id=${id%%/*}
      case "$id" in ????????????) ;; *) echo "skipped=$rel"; return ;; esac
      case "$id" in *[!0-9a-f]*) echo "skipped=$rel"; return ;; esac
      dk image inspect "$id" >/dev/null || { echo "skipped=$rel"; return; }
      [ -z "$(dk ps -aq --filter "ancestor=$id")" ] || { echo "skipped=$rel"; return; }
      tags=$(dk image inspect --format '{{join .RepoTags " "}}' "$id" | sed '/^$/d' | tail -n 1)
      b=$(docker_free)
      # Its tags, or its ID when it has none: never --force.
      # shellcheck disable=SC2086
      dk image rm ${tags:-$id} >/dev/null || { echo "failed=$rel|docker image rm refused it"; return; }
      echo "removed=$(freed "$b" "$(docker_free)")|$rel" ;;
    docker:build-cache)
      b=$(docker_free)
      if [ "${min_age_days:-0}" -gt 0 ]; then
        dk builder prune --all --force --filter "until=$((min_age_days * 24))h" >/dev/null
      else
        dk builder prune --all --force >/dev/null
      fi || { echo "failed=$rel|docker builder prune failed"; return; }
      echo "removed=$(freed "$b" "$(docker_free)")|$rel" ;;
    docker:volume/*)
      v=${rel#docker:volume/}
      case "$v" in ''|*/*|-*) echo "skipped=$rel"; return ;; esac
      dk volume inspect "$v" >/dev/null || { echo "skipped=$rel"; return; }
      [ -z "$(dk ps -aq --filter "volume=$v")" ] || { echo "skipped=$rel"; return; }
      b=$(docker_free)
      dk volume rm "$v" >/dev/null || { echo "failed=$rel|docker volume rm refused it"; return; }
      echo "removed=$(freed "$b" "$(docker_free)")|$rel" ;;
    journal:*M)
      cap=${rel#journal:}
      case "${cap%M}" in ''|*[!0-9]*) echo "skipped=$rel"; return ;; esac
      s=; [ "$(id -u)" = 0 ] || s="sudo -n"
      if [ -n "$s" ] && ! sudo -n true 2>/dev/null; then echo "failed=$rel|journalctl --vacuum-size needs root, and sudo -n asks for a password here"; return; fi
      b=$(journal_kib)
      $s journalctl --vacuum-size="$cap" >/dev/null 2>&1 || { echo "failed=$rel|journalctl --vacuum-size failed"; return; }
      echo "removed=$(freed "$(journal_kib)" "$b")|$rel" ;;
    /tmp/*)
      # /tmp/NAME-UID/PROJECT/SESSION: this account's, a session named by a
      # UUID, no link on the way, not in use (scratch_busy).
      d=$sys_root$rel; n=${rel##*/}; top=${d%/*/*}
      case "$rel" in /tmp/*/*/*/*|*/./*|*/../*) echo "skipped=$rel"; return ;; /tmp/*/*/*) ;; *) echo "skipped=$rel"; return ;; esac
      if ! is_uuid "$n" || [ "${top##*-}" != "$(id -u)" ] || [ -L "$top" ] || [ ! -O "$top" ] || [ -L "${d%/*}" ] || [ -L "$d" ] || [ ! -d "$d" ] || scratch_busy "$d" "$n"; then echo "skipped=$rel"; return; fi
      size=$(kib_of "$d")
      if rm -rf -- "$d"; then echo "removed=${size:-0}|$rel"; else echo "failed=$rel"; fi ;;
    */versions/*)
      # Still superseded: in a folder a link in ~/.local/bin points into,
      # not what one points at nor the newest other, not a link, not run.
      v="$HOME/$rel"; vd=${v%/*}
      case "$rel" in */versions/*/*|*..*|-*) echo "skipped=$rel"; return ;; esac
      cur=$(version_links)
      if [ -L "$v" ] || [ ! -e "$v" ] || [ -L "$vd" ] || ! printf '%s\n' "$cur" | sed 's#/[^/]*$##' | grep -qxF -- "$vd" ||
        ! version_old "$vd" "$cur" | grep -qxF -- "$v" || held "$v"; then echo "skipped=$rel"; return; fi
      size=$(kib_of "$v")
      if rm -rf -- "$v"; then echo "removed=${size:-0}|$rel"; else echo "failed=$rel"; fi ;;
    *) echo "skipped=$rel" ;;
  esac
}
# fs_id P: the file system P is on.
fs_id() { stat -c %d -- "$1" 2>/dev/null || stat -f %d -- "$1" 2>/dev/null; }
# explicit ACTION PATH: what a person named (lmice clean --docker-volume,
# --vm-image): volume removes a Docker volume; retire moves a VM disk
# image into retired/vm-image-STAMP-NAME (clean takes it 30 days later),
# on the same disk only; delete removes it. A VM disk is re-checked: a
# file (no link) with a VM disk's name that no running program holds.
explicit() {
  a=$1; p=$2
  if [ "$a" = volume ]; then system_clean "docker:volume/$p"; return; fi
  case "$p" in ''|*..*) echo "skipped=$p"; return ;; /*) f=$p ;; *) f="$HOME/$p" ;; esac
  case "$(printf '%s' "${f##*.}" | tr 'A-Z' 'a-z')" in qcow2|raw|vmdk|vdi) ;; *) echo "skipped=$p"; return ;; esac
  if [ -L "$f" ] || [ ! -f "$f" ] || held "$f"; then echo "skipped=$p"; return; fi
  size=$(du -k -- "$f" 2>/dev/null | cut -f1)
  if [ "$a" = delete ]; then
    if rm -f -- "$f"; then echo "removed=${size:-0}|$p"; else echo "failed=$p"; fi
    return
  fi
  mkdir -p "$retired" 2>/dev/null
  if [ -L "$retired" ] || [ "$(fs_id "$retired")" != "$(fs_id "${f%/*}")" ]; then echo "failed=$p|on another disk than ~/.local/share/linuxmice/retired, so moving it there frees nothing: --delete removes it"; return; fi
  dest="$retired/vm-image-$(date +%Y%m%d-%H%M%S)-${f##*/}"
  if mkdir -- "$dest" && mv -- "$f" "$dest/"; then echo "moved=$p|${dest#"$HOME"/}/${f##*/}"; else echo "failed=$p"; fi
}
# The free space on the home folder's disk, in KiB, as df counts it. An
# emergency clean (stop_kib above 0) measures it before each folder and
# stops once that much is free.
free_kib() { df -kP "$HOME" 2>/dev/null | awk 'NR == 2 { print $4 }'; }
enough() { [ "${stop_kib:-0}" -gt 0 ] && f=$(free_kib) && [ "${f:-0}" -ge "$stop_kib" ]; }
# A Rust target goes with cargo's own command, pinned to that folder (a
# CARGO_TARGET_DIR or a target-dir setting would point cargo elsewhere) and
# never installing a toolchain a project pins; where cargo cannot (none
# here, a broken manifest), the re-checked folder is removed as before.
cargo_clean() {
  [ -f "${1%/*}/Cargo.toml" ] || return 1
  ( unset CARGO_TARGET_DIR; export RUSTUP_AUTO_INSTALL=0 PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
    cargo clean --quiet --offline --manifest-path "${1%/*}/Cargo.toml" --target-dir "$1" ) </dev/null >/dev/null 2>&1 && [ ! -e "$1" ]
}
# in_main DIR TIP MAIN: TIP's changes are in MAIN, as lmice-go decides
# (inmain.go: its commits, or a squash merge of them); without an lmice-go
# that answers, only when TIP is one of MAIN's commits.
in_main() {
  GIT_OPTIONAL_LOCKS=0 git -C "$1" merge-base --is-ancestor "$2" "$3" 2>/dev/null && return 0
  lg="$HOME/.local/bin/lmice-go"
  [ -x "$lg" ] || lg=$(command -v lmice-go 2>/dev/null) || return 1
  "$lg" probe in-main "$1" "$2" "$3" >/dev/null 2>&1
}
# branch_remove NAME HASH REL: a local branch goes with git branch -d (-D
# only for one merged with git merge --squash, which -d refuses, after
# in_main's check), re-checked right before: REL a main checkout under
# ~/Documents (.git a folder, neither a link), NAME not main or master and
# still at HASH, HASH's changes in main (master where there is none) and a
# day old or more, and no worktree with NAME checked out.
branch_remove() {
  b=$1; h=$2; rel=$3
  case "$rel" in Documents/?*) ;; *) echo "skipped=$rel branch $b"; return ;; esac
  case "$rel$b" in *..*|-*) echo "skipped=$rel branch $b"; return ;; esac
  case "$b" in main|master|-*) echo "skipped=$rel branch $b"; return ;; esac
  d="$HOME/$rel"
  if [ -L "$d" ] || [ -L "$d/.git" ] || [ ! -d "$d/.git" ]; then echo "skipped=$rel branch $b"; return; fi
  docs=$(cd "$HOME/Documents" 2>/dev/null && pwd -P) || { echo "skipped=$rel branch $b"; return; }
  top=$(cd "$d" 2>/dev/null && pwd -P) || { echo "skipped=$rel branch $b"; return; }
  case "$top" in "$docs"/?*) ;; *) echo "skipped=$rel branch $b"; return ;; esac
  g() { GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 git -C "$top" -c core.fsmonitor=false "$@" 2>/dev/null; }
  [ "$(g rev-parse --verify --quiet "refs/heads/$b")" = "$h" ] || { echo "skipped=$rel branch $b"; return; }
  m=
  for x in main master; do g rev-parse --verify --quiet "refs/heads/$x" >/dev/null && { m=$x; break; }; done
  if [ -z "$m" ] || ! in_main "$top" "$h" "refs/heads/$m"; then echo "skipped=$rel branch $b"; return; fi
  del=-d
  g merge-base --is-ancestor "$h" "refs/heads/$m" || del=-D
  at=$(g log -1 --format=%ct "$h") || { echo "skipped=$rel branch $b"; return; }
  [ "${at:-0}" -le $(( $(date +%s) - 86400 )) ] || { echo "skipped=$rel branch $b"; return; }
  list=$(g worktree list --porcelain) || { echo "skipped=$rel branch $b"; return; }
  if printf '%s\n' "$list" | grep -qxF "branch refs/heads/$b"; then echo "skipped=$rel branch $b"; return; fi
  if GIT_TERMINAL_PROMPT=0 git -C "$top" branch "$del" "$b" >/dev/null 2>&1; then
    echo "branch_removed=$rel|$b"
  else
    echo "failed=$rel branch $b"
  fi
}
# worktree_prune REL: the worktree records of a repository whose folder is
# gone go with git worktree prune, which removes records only, never a
# folder, and leaves a locked record. Re-checked right before: REL a main
# checkout under ~/Documents (as branch_remove checks), git worktree list
# marking a record prunable and not locked, and no such record's folder
# there (git also marks one whose .git file points elsewhere): then the
# repository is left alone. Prints worktree_pruned=REL|PATH for each record
# that went.
stale_records() {
  GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 git -C "$1" -c core.fsmonitor=false worktree list --porcelain 2>/dev/null |
    awk 'BEGIN { RS = ""; FS = "\n" } { p = ""; s = 0; l = 0; for (i = 1; i <= NF; i++) { if ($i ~ /^worktree /) p = substr($i, 10); else if ($i ~ /^prunable( |$)/) s = 1; else if ($i ~ /^locked( |$)/) l = 1 } if (s && !l && p != "") print p }'
}
worktree_prune() {
  rel=$1
  case "$rel" in Documents/?*) ;; *) echo "skipped=$rel worktree prune"; return ;; esac
  case "$rel" in *..*|-*) echo "skipped=$rel worktree prune"; return ;; esac
  d="$HOME/$rel"
  if [ -L "$d" ] || [ -L "$d/.git" ] || [ ! -d "$d/.git" ]; then echo "skipped=$rel worktree prune"; return; fi
  docs=$(cd "$HOME/Documents" 2>/dev/null && pwd -P) || { echo "skipped=$rel worktree prune"; return; }
  top=$(cd "$d" 2>/dev/null && pwd -P) || { echo "skipped=$rel worktree prune"; return; }
  case "$top" in "$docs"/?*) ;; *) echo "skipped=$rel worktree prune"; return ;; esac
  before=$(stale_records "$top")
  [ -n "$before" ] || { echo "skipped=$rel worktree prune"; return; }
  while IFS= read -r p; do
    case "$p" in /?*) ;; *) echo "skipped=$rel worktree prune"; return ;; esac
    if [ -e "$p" ] || [ -L "$p" ]; then echo "skipped=$rel worktree prune"; return; fi
  done <<LINUXMICE_STALE
$before
LINUXMICE_STALE
  GIT_TERMINAL_PROMPT=0 git -C "$top" worktree prune >/dev/null 2>&1 || { echo "failed=$rel worktree prune"; return; }
  after=$(stale_records "$top")
  while IFS= read -r p; do
    if printf '%s\n' "$after" | grep -qxF -- "$p"; then echo "failed=$rel worktree $p"; else echo "worktree_pruned=$rel|$p"; fi
  done <<LINUXMICE_STALE
$before
LINUXMICE_STALE
}
# worktree_remove BRANCH REL: a git worktree's checkout goes as git
# worktree remove does (never --force: git itself refuses one with changes),
# re-checked right before: a linked worktree (REL in the
# home folder, or an absolute path anywhere) of a repository whose main
# checkout is under ~/Documents, not moved aside into retired/, neither it
# nor its .git a link, BRANCH
# checked out, HEAD's changes in main (master where there is none, in_main),
# git status empty
# (untracked files count, and an ignored file that is no build output:
# rebuildable_re, space.go's rebuildableIgnored), named by git worktree list
# and not locked there nor the main checkout, no process working in it,
# nothing in it or its index and HEAD changed in the last 30 minutes. git is
# run from the main checkout.
worktree_remove() {
  b=$1; rel=$2
  case "$rel" in ''|*..*|-*|/|.local/share/linuxmice/retired/*|"$HOME"/.local/share/linuxmice/retired/*) echo "skipped=$rel"; return ;; /*) d=$rel ;; *) d="$HOME/$rel" ;; esac
  if [ -L "$d" ] || [ ! -d "$d" ] || [ -L "$d/.git" ] || [ ! -f "$d/.git" ]; then echo "skipped=$rel"; return; fi
  docs=$(cd "$HOME/Documents" 2>/dev/null && pwd -P) || { echo "skipped=$rel"; return; }
  top=$(cd "$d" 2>/dev/null && pwd -P) || { echo "skipped=$rel"; return; }
  case "$top" in "$(cd "$HOME" && pwd -P)"/.local/share/linuxmice/retired/*) echo "skipped=$rel"; return ;; esac
  if works_in "$d" || works_in "$top"; then echo "skipped=$rel"; return; fi
  g() { GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 git -C "$top" -c core.fsmonitor=false "$@" 2>/dev/null; }
  [ "$(g symbolic-ref --quiet --short HEAD)" = "$b" ] || { echo "skipped=$rel"; return; }
  m=
  for x in main master; do g rev-parse --verify --quiet "refs/heads/$x" >/dev/null && { m=$x; break; }; done
  if [ -z "$m" ] || ! in_main "$top" HEAD "refs/heads/$m"; then echo "skipped=$rel"; return; fi
  s=$(g status --porcelain --untracked-files=normal) && [ -z "$s" ] || { echo "skipped=$rel"; return; }
  # A file git ignores goes with the checkout: only build output may (the
  # same folders as space.go's rebuildableIgnored), never a copied .env.
  ign=$(g status --porcelain --untracked-files=normal --ignored=matching) || { echo "skipped=$rel"; return; }
  if printf '%s\n' "$ign" | sed -n 's/^!! //p' | sed 's/^"//; s/"$//; s#/$##' | grep -v -E "$rebuildable_re" | grep -q .; then echo "skipped=$rel"; return; fi
  gd=$(g rev-parse --absolute-git-dir) || { echo "skipped=$rel"; return; }
  if [ -n "$(find "$top" "$gd/index" "$gd/HEAD" -mmin -30 2>/dev/null | head -n 1)" ]; then echo "skipped=$rel"; return; fi
  list=$(g worktree list --porcelain) || { echo "skipped=$rel"; return; }
  main=$(printf '%s\n' "$list" | sed -n '1s/^worktree //p')
  st=$(printf '%s\n' "$list" | W="$top" awk 'NR > 1 && $0 == "worktree " ENVIRON["W"] { f = 1; seen = 1; next } /^worktree / { f = 0 } f && /^locked/ { l = 1 } END { print (seen ? (l ? "locked" : "ok") : "none") }')
  if [ "$st" != ok ] || [ -z "$main" ] || [ "$main" = "$top" ]; then echo "skipped=$rel"; return; fi
  case "$main" in "$docs"/?*) ;; *) echo "skipped=$rel"; return ;; esac
  size=$(du -sk "$top" 2>/dev/null | cut -f1)
  if GIT_TERMINAL_PROMPT=0 git -C "$main" -c core.fsmonitor=false worktree remove "$top" >/dev/null 2>&1 && [ ! -e "$d" ]; then
    echo "checkout_removed=${size:-0}|$rel"
  else
    echo "failed=$rel"
  fi
}
# Each path is re-checked right before it goes: still a folder, still
# beside its project file and not a symbolic link (kind_of), no process
# working in it, and for an incremental session no rustc running.
while IFS= read -r rel; do
  [ -n "$rel" ] || continue
  if enough; then echo "enough=$rel"; continue; fi
  case "$rel" in Documents/*) ;; *) clean_cache "$rel"; continue ;; esac
  d="$HOME/$rel"
  if [ ! -d "$d" ] || ! k=$(kind_of "$d") || in_use "$d" || { [ "$k" = cargo-inc ] && building; }; then echo "skipped=$rel"; continue; fi
  size=$(du -sk "$d" 2>/dev/null | cut -f1)
  if [ "$k" = cargo ] && cargo_clean "$d"; then echo "removed=${size:-0}|$rel"; continue; fi
  if rm -rf -- "$d"; then echo "removed=${size:-0}|$rel"; else echo "failed=$rel"; fi
done <<'LINUXMICE_CLEAN'
