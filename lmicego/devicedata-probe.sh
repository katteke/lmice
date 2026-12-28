# lmice space data's probe (devicedata.go): the home folder in places, each
# measured with du, read-only. Before it, lmice sets split (home-relative
# folders measured child by child, one a line), state (NAME|/PATH, the
# state folders the integrations' components name, one a line) and system
# (1: also ask sudo -n and Docker; empty in the tests, which never reach
# the machine's own).
#
# A folder is one place unless it is in split, or it is not a git
# repository but holds one up to three folders down (then each child is a
# place, down to four folders below the home folder). A git repository is
# one place with what no remote has: its remotes, its commits on no remote
# (every commit when it has no remote), its stashes, the files git status
# lists, and the files it ignores (lmice judges which are rebuildable).
#
# Lines: file=KIB|REL, folder=KIB|REL, link=REL,
# repo=KIB|REMOTES|AHEAD|STASHES|CHANGED|REL, ignored=REPO|PATH,
# volume=SIZE|NAME (a Docker volume, Docker's own size text),
# volume_label=NAME|PROJECT|KEY (the compose project and volume key a
# volume carries), compose=JSON (docker compose ls -a: each project's
# name, status and compose files), docker_root=DIR, state=KIB|NAME|PATH,
# sudo=yes|no, home_dir=HOME.
export LC_ALL=C
printf 'home_dir=%s\n' "$HOME"
in_split() { printf '%s\n' "$split" | grep -qxF -- "$1"; }
kib() { du -skx -- "$1" 2>/dev/null | cut -f1 | tail -n 1; }
has_repo() { find "$1" -mindepth 2 -maxdepth 4 -name .git -print 2>/dev/null | head -n 1 | grep -q .; }
repo() {
  p="$HOME/$1"
  remotes=$(git -C "$p" remote 2>/dev/null | wc -l | tr -d ' ')
  if [ "${remotes:-0}" -gt 0 ]; then
    ahead=$(git -C "$p" rev-list --count --branches --tags --not --remotes 2>/dev/null)
  else
    ahead=$(git -C "$p" rev-list --count --all 2>/dev/null)
  fi
  stashes=$(git -C "$p" stash list 2>/dev/null | wc -l | tr -d ' ')
  changed=$(git -C "$p" status --porcelain 2>/dev/null | wc -l | tr -d ' ')
  printf 'repo=%s|%s|%s|%s|%s|%s\n' "$(kib "$p")" "${remotes:-0}" "${ahead:-0}" "${stashes:-0}" "${changed:-0}" "$1"
  git -C "$p" status --porcelain --ignored 2>/dev/null | sed -n 's/^!! //p' | head -n 300 |
    while IFS= read -r f; do printf 'ignored=%s|%s\n' "$1" "$f"; done
}
# place REL: sh has no local variables, so nothing here is used after the
# loop's calls, and the depth comes from REL itself.
place() {
  rel=$1; p="$HOME/$rel"; depth=$(printf '%s' "$rel" | tr -cd / | wc -c)
  case "$rel" in *'
'*) return ;; esac
  if [ -L "$p" ]; then printf 'link=%s\n' "$rel"; return; fi
  if [ -d "$p" ]; then
    if [ -e "$p/.git" ]; then repo "$rel"; return; fi
    if in_split "$rel" || { [ "$depth" -lt 3 ] && has_repo "$p"; }; then
      for c in "$p"/* "$p"/.[!.]* "$p"/..?*; do
        { [ -e "$c" ] || [ -L "$c" ]; } || continue
        place "${c#"$HOME"/}"
      done
      return
    fi
    printf 'folder=%s|%s\n' "$(kib "$p")" "$rel"
  elif [ -f "$p" ]; then
    printf 'file=%s|%s\n' "$(kib "$p")" "$rel"
  fi
}
for c in "$HOME"/* "$HOME"/.[!.]* "$HOME"/..?*; do
  { [ -e "$c" ] || [ -L "$c" ]; } || continue
  place "${c#"$HOME"/}"
done
sudo_ok=no
[ -n "$system" ] && sudo -n true 2>/dev/null && sudo_ok=yes
printf 'sudo=%s\n' "$sudo_ok"
printf '%s\n' "$state" | while IFS='|' read -r name path; do
  [ -n "$path" ] && [ -e "$path" ] || continue
  if [ "$sudo_ok" = yes ]; then k=$(sudo -n du -skx -- "$path" 2>/dev/null | cut -f1); else k=$(kib "$path"); fi
  printf 'state=%s|%s|%s\n' "${k:-0}" "$name" "$path"
done
if [ -n "$system" ] && command -v docker >/dev/null 2>&1; then
  dk() { docker "$@" 2>/dev/null || { [ "$sudo_ok" = yes ] && sudo -n docker "$@" 2>/dev/null; }; }
  dk system df -v --format '{{range .Volumes}}{{.Size}}|{{.Name}}{{println}}{{end}}' |
    while IFS= read -r v; do [ -n "$v" ] && printf 'volume=%s\n' "$v"; done
  dk volume ls --format '{{.Name}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.volume"}}' |
    while IFS= read -r v; do [ -n "$v" ] && printf 'volume_label=%s\n' "$v"; done
  c=$(dk compose ls -a --format json | sed '/^$/d' | tail -n 1)
  [ -n "$c" ] && printf 'compose=%s\n' "$c"
  # A refused docker prints an empty line before sudo's answer.
  root=$(dk info --format '{{.DockerRootDir}}' | sed '/^$/d' | tail -n 1)
  [ -n "$root" ] && printf 'docker_root=%s\n' "$root"
fi
