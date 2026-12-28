# lmice space's read of what fills a machine outside its build output,
# run by both probes (space-probe.sh, and space_probe_linux.go through sh):
# the Go module cache, superseded versions of a tool that keeps its
# versions side by side, disk images (VM disks and installer images), and
# with the system parts (not LMICE_SPACE_NO_SYSTEM, which the tests set)
# Docker's images, build cache and volumes, the systemd journal and the
# scratchpads agents keep in /tmp. Read-only. LMICE_SPACE_ROOT puts /tmp,
# /etc, /var and /usr under a test's own folder. Lines:
#   entry=go-mod|KIB|USED|REL
#   entry=old-version|KIB|USED|REL      (USED 0: superseded; now: running)
#   entry=scratchpad|KIB|USED|/tmp/NAME-UID/PROJECT/SESSION
#   image=KIND|KIB|ATIME|INUSE|PATH     (KIND vm or installer)
#   docker_image=ID|CONTAINERS|UNIQUESIZE|CREATED|REPOSITORY:TAG
#   docker_cache=SIZE|LASTUSED|INUSE
#   docker_volume=NAME|LINKS|SIZE
#   journal=KIB|DISKKIB|SYSTEMMAXUSE
sys_on=; [ -z "${LMICE_SPACE_NO_SYSTEM:-}" ] && sys_on=1
held_reads

# The Go module cache: GOMODCACHE, else the first GOPATH's pkg/mod, else
# ~/go/pkg/mod; listed only inside the home folder. go clean -modcache
# empties it; a build downloads what it needs again.
m=${GOMODCACHE:-}
[ -n "$m" ] || { g=${GOPATH:-$HOME/go}; m=${g%%:*}/pkg/mod; }
case "$m" in
  "$HOME"/?*/pkg/mod)
    if [ -d "$m" ] && [ ! -L "$m" ]; then
      printf 'entry=go-mod|%s|%s|%s\n' "$(kib_of "$m")" "$(mtime "$m" "$m"/* "$m"/cache/download "$m"/cache/download/* 2>/dev/null | sort -n | tail -n 1)" "${m#"$HOME"/}"
    fi ;;
esac

# Superseded versions of a tool that keeps its versions side by side in a
# folder named versions (each version a file or a folder named by its
# version), the tool's command in ~/.local/bin a link to the one in use. Every
# version a link points at stays, and the newest other one (to go back to);
# the others are superseded. One a process runs is in use.
cur=$(version_links)
if [ -n "$cur" ]; then
  printf '%s\n' "$cur" | sed 's#/[^/]*$##' | sort -u | while IFS= read -r vd; do
    case "$vd" in "$HOME"/?*) ;; *) continue ;; esac
    [ -d "$vd" ] && [ ! -L "$vd" ] || continue
    version_old "$vd" "$cur" | while IFS= read -r v; do
      used=0; held "$v" && used=$(date +%s)
      printf 'entry=old-version|%s|%s|%s\n' "$(kib_of "$v")" "$used" "${v#"$HOME"/}"
    done
  done
fi

# The rest reads the system, not the home folder (disk images last).
if [ -n "$sys_on" ]; then
# Scratchpads agents keep per session in /tmp/NAME-UID/PROJECT/SESSION (a
# session folder named by a UUID, under a folder of this account's): one no
# process holds or names and nothing in changed for 30 minutes is a
# finished session's (USED 0); otherwise in use. Linux only (/proc).
if [ -d /proc/self ]; then
  uid=$(id -u)
  for top in "$sys_root"/tmp/*-"$uid"; do
    [ -d "$top" ] && [ ! -L "$top" ] && [ -O "$top" ] || continue
    for s in "$top"/*/*; do
      n=${s##*/}
      is_uuid "$n" || continue
      [ -d "$s" ] && [ ! -L "$s" ] && [ ! -L "${s%/*}" ] || continue
      used=0; scratch_busy "$s" "$n" && used=$(date +%s)
      printf 'entry=scratchpad|%s|%s|%s\n' "$(kib_of "$s")" "$used" "${s#"$sys_root"}"
    done
  done
fi

# Docker: its images (Containers 0: no container, running or stopped,
# uses it), its build cache and its volumes (Links 0: attached to no
# container), as docker system df -v reports them, as root where this
# account may not (sudo -n).
if command -v docker >/dev/null 2>&1; then
  f='{{range .Images}}docker_image={{.ID}}|{{.Containers}}|{{.UniqueSize}}|{{.CreatedAt}}|{{.Repository}}:{{.Tag}}{{println}}{{end}}{{range .BuildCache}}docker_cache={{.Size}}|{{.LastUsedAt}}|{{.InUse}}{{println}}{{end}}{{range .Volumes}}docker_volume={{.Name}}|{{.Links}}|{{.Size}}{{println}}{{end}}'
  out=$(docker system df -v --format "$f" 2>/dev/null) || out=$(sudo -n docker system df -v --format "$f" 2>/dev/null) || out=
  printf '%s\n' "$out" | grep -E '^docker_(image|cache|volume)='
fi

# The systemd journal: its size, the size of the disk it is on, and the cap
# journald.conf and its drop-ins set (SystemMaxUse, the last one read).
if command -v journalctl >/dev/null 2>&1; then
  k=$(journal_kib)
  if [ -n "$k" ]; then
    fs=$(df -kP "$sys_root/var/log" 2>/dev/null | awk 'NR == 2 { print $2 }')
    cap=$(cat "$sys_root"/usr/lib/systemd/journald.conf.d/*.conf "$sys_root"/etc/systemd/journald.conf "$sys_root"/etc/systemd/journald.conf.d/*.conf 2>/dev/null |
      sed -n 's/^[[:space:]]*SystemMaxUse[[:space:]]*=[[:space:]]*//p' | tail -n 1)
    printf 'journal=%s|%s|%s\n' "$k" "${fs:-0}" "$cap"
  fi
fi
fi

# Disk images in the home folder (and libvirt's own folder): VM disks
# (qcow2, raw, vmdk, vdi) and installer images (iso, dmg), 50 MB or more,
# with their last access and whether a running program holds them. Docker
# Desktop's disk is its own line (docker_disk). Listed, never cleaned:
# lmice clean --vm-image PATH moves one aside. The Go probe walks the home
# folder anyway: with LMICE_SPACE_HOME_IMAGES_FD3 set it hands the images
# that walk found on file descriptor 3 (a path a line, once the walk ends)
# instead of a second walk with find, and this part comes last so the rest
# runs beside the walk.
image_line() {
  f=$1
  case "${f##*/}" in Docker.raw) return ;; esac
  case "$f" in *.[iI][sS][oO]|*.[dD][mM][gG]) k=installer ;; *) k=vm ;; esac
  a=$(stat -c %X -- "$f" 2>/dev/null || stat -f %a -- "$f" 2>/dev/null)
  u=0; held "$f" && u=1
  p=${f#"$sys_root"}
  case "$p" in "$HOME"/*) p=${p#"$HOME"/} ;; esac
  printf 'image=%s|%s|%s|%s|%s\n' "$k" "$(du -k -- "$f" 2>/dev/null | cut -f1)" "${a:-0}" "$u" "$p"
}
images_in() {
  find "$@" -xdev \( -name node_modules -o -name .git -o -name target -o -name .cache -o -name .rustup -o -name .cargo -o -name .npm -o -name go \) -prune -o \
    -type f -size +50M \( -iname '*.qcow2' -o -iname '*.vmdk' -o -iname '*.vdi' -o -iname '*.raw' -o -iname '*.iso' -o -iname '*.dmg' \) -print 2>/dev/null
}
{
  if [ -n "${LMICE_SPACE_HOME_IMAGES_FD3:-}" ] && [ -p /dev/fd/3 ]; then cat <&3; else images_in "$HOME"; fi
  [ -n "$sys_on" ] && [ -d "$sys_root/var/lib/libvirt/images" ] && images_in "$sys_root/var/lib/libvirt/images"
} | while IFS= read -r f; do image_line "$f"; done
