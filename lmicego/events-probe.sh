# lmice events probe (read-only, POSIX sh): what happened on this machine
# in the last HOURS hours, counted here from the journal it already keeps
# and from RustDesk's own log. Only counts leave the machine: a rule, a short
# key (a unit, a program, an interface, a disk), how often, the first and
# the last time. Never a log line. lmice-go sets HOURS above this line.
#
# Output, one per line:
#   now=EPOCH  since=EPOCH  user=NAME
#   journal=ok | no-access | none
#   unsupported=WHY
#   event=RULE|KEY|COUNT|FIRST_EPOCH|LAST_EPOCH
LC_ALL=C; export LC_ALL
case "$HOURS" in ''|*[!0-9]*) HOURS=24 ;; esac
if [ "$(uname -s)" != Linux ]; then
  echo "unsupported=$(uname -s) keeps its log elsewhere; only Linux journals are read so far"
  exit 0
fi
now=$(date +%s)
since=$((now - HOURS * 3600))
echo "now=$now"
echo "since=$since"
echo "user=$(id -un)"

# A key: no separators, long numbers (PIDs, scope ids) folded, at most 60 bytes.
KEYFIX='function key(k) { gsub(/[|=]/, "/", k); gsub(/[0-9][0-9][0-9][0-9]+/, "N", k); return substr(k, 1, 60) }'

# The lines worth counting. Continuation lines of multi-line messages (stack
# traces) do not start with a time and are dropped.
PATTERN='lmice-container-crash|as default for IPv4|LinkChange: major|udp=false|: Scheduled restart job|: Failed with result|dumped core|\]: segfault at |Out of memory: Killed process|Killed .* due to memory|temperature above threshold|I/O error|EXT4-fs error|BTRFS error|XFS .*error|failed command|exception Emask|nvme.*(timeout|reset)|Link is Down|Link is Up .*Half Duplex|Failed password for|Invalid user '
pick() { grep -E '^[0-9]' | grep -E "$PATTERN"; }

# The network adapters on USB, as "USB-INTERFACE=NAME" words (2-4:1.0=wlx0):
# a firmware-hang line counts only when it names one of them, so a PCI
# card's or another USB device's firmware is never taken for an adapter's.
# lmice-go sets ADAPTER_HANG above (adapter-hang.txt's words); EVENTS_SYS
# (tests only) stands in for /sys.
USBNETS=
for n in "${EVENTS_SYS:-/sys}"/class/net/*; do
  [ -e "$n/device" ] || continue
  d=$(readlink -f "$n/device")
  case "$d" in */usb[0-9]*) USBNETS="$USBNETS ${d##*/}=${n##*/}" ;; esac
done
export USBNETS
# Tagged lines: a kernel line in a firmware hang's words, and the adapter
# part's own line for each reset it made (lmice-netreset, lmice power
# recover), each with a tag as its second word for the counting below.
adapters() {
  [ -n "$USBNETS" ] || return 0
  if [ -n "${ADAPTER_HANG:-}" ]; then
    "$@" _TRANSPORT=kernel | adapter_hang
  fi
  "$@" SYSLOG_IDENTIFIER=lmice-netreset | grep -E '^[0-9]' | grep -F 'resetting its USB device' | sed 's/^\([0-9.]*\) /\1 lmice-adapter-reset /'
}
# The kernel lines (stdin) in a firmware hang's words, tagged.
adapter_hang() {
  grep -E '^[0-9]' | grep -iE "$ADAPTER_HANG" | sed 's/^\([0-9.]*\) /\1 lmice-adapter-hang /'
}
fixture() {
  case "$1" in
    _TRANSPORT=kernel) grep -F ' kernel: ' ;;
    *) grep -F " ${1#SYSLOG_IDENTIFIER=}[" ;;
  esac <"$EVENTS_FIXTURE"
}

# Indexed matches (the kernel, six programs and systemd's two messages),
# each read on its own and all at once, into a file each: one journalctl
# with them joined by + took 5.8 s for a day on a server, this 1.6 s.
# systemd's lines are read by their message ids (a restart
# job scheduled, a unit failed), not as all of systemd's 9,000 lines a day:
# 1.2 s of CPU less on a server, the same lines over 7 days.
# The lines come out by match, not by time; the counting below does not mind.
# EVENTS_FIXTURE (tests only) stands in for the journal.
journal() {
  if [ -n "$EVENTS_FIXTURE" ]; then pick <"$EVENTS_FIXTURE"; adapters fixture; return; fi
  J=$(mktemp -d 2>/dev/null || echo /tmp/lmice-events.$$)
  mkdir -p "$J"
  i=0
  # The kernel's lines are read once, for the lines worth counting and for
  # an adapter's firmware hang both (two reads were 0.25 s of CPU a run).
  journalctl -S "@$since" -q -o short-unix --no-hostname _TRANSPORT=kernel >"$J/kernel" 2>/dev/null &
  for m in SYSLOG_IDENTIFIER=NetworkManager SYSLOG_IDENTIFIER=tailscaled \
    MESSAGE_ID=5eb03494b6584870a536b337290809b3 MESSAGE_ID=d9b373ed55a64feb8242e02dbe79a49c \
    SYSLOG_IDENTIFIER=systemd-coredump SYSLOG_IDENTIFIER=systemd-oomd \
    SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session; do
    i=$((i + 1))
    journalctl -S "@$since" -q -o short-unix --no-hostname "$m" 2>/dev/null | pick >"$J/$i" &
  done
  if [ -n "$USBNETS" ]; then
    journalctl -S "@$since" -q -o short-unix --no-hostname SYSLOG_IDENTIFIER=lmice-netreset 2>/dev/null | grep -E '^[0-9]' | grep -F 'resetting its USB device' | sed 's/^\([0-9.]*\) /\1 lmice-adapter-reset /' >"$J/a" &
  fi
  wait
  pick <"$J/kernel" >"$J/k"
  if [ -n "$USBNETS" ] && [ -n "${ADAPTER_HANG:-}" ]; then
    adapter_hang <"$J/kernel" >"$J/h"
  fi
  rm -f "$J/kernel"
  # Crashes inside a container (a test's own desktop in Docker, say) are
  # the container's, not the machine's: their process IDs first, as
  # "0 lmice-container-crash PID" lines, so the counting below skips them.
  journalctl -S "@$since" -q -o json --output-fields=COREDUMP_PID,COREDUMP_CGROUP SYSLOG_IDENTIFIER=systemd-coredump 2>/dev/null |
    grep -E '"COREDUMP_CGROUP":"[^"]*(docker-|/docker/|libpod-|containerd|/lxc|machine\.slice)' |
    sed -n 's/.*"COREDUMP_PID":"\([0-9][0-9]*\)".*/0 lmice-container-crash \1/p' >"$J/0"
  cat "$J"/* 2>/dev/null
  rm -rf "$J"
}

# Stops without a shutdown (a power cut, a hard reset, a kernel crash): for
# each boot that began in the window, the boot before it either reached
# systemd-shutdown (the program PID 1 becomes after every unit stopped, on a
# poweroff, reboot, halt or kexec; journald logs its lines before it is told
# to stop) or it did not. "Journal stopped" is no marker: journald also says
# it when it restarts within a boot. Three indexed reads of a few lines per
# boot, about 20 ms each; no boot in the window, nothing read. A boot the
# journal no longer holds (a journal kept in memory only, or rotated away)
# says nothing. At most 100 boots back (a reboot loop's older stops are not
# counted). EVENTS_BOOTS (tests only): a folder with one file per boot, 0 the
# current, 1 the one before, in short-unix lines; a test with only
# EVENTS_FIXTURE reads no boots.
bootline() {
  if [ -n "$EVENTS_BOOTS" ]; then
    [ -f "$EVENTS_BOOTS/$1" ] || return 0
    case $2 in
      first) head -n1 "$EVENTS_BOOTS/$1" ;;
      last) tail -n1 "$EVENTS_BOOTS/$1" ;;
      shutdown) grep -m1 ' systemd-shutdown\[' "$EVENTS_BOOTS/$1" ;;
    esac
    return 0
  fi
  case $2 in
    first) journalctl -b "-$1" -q -o short-unix --no-hostname 2>/dev/null | head -n1 ;;
    last) journalctl -b "-$1" -q -n1 -o short-unix --no-hostname 2>/dev/null ;;
    shutdown) journalctl -b "-$1" -q -n1 -o short-unix --no-hostname SYSLOG_IDENTIFIER=systemd-shutdown 2>/dev/null ;;
  esac
}
unclean_stops() {
  [ -n "$EVENTS_FIXTURE" ] && [ -z "$EVENTS_BOOTS" ] && return 0
  b=0
  while [ "$b" -lt 100 ]; do
    back=$(bootline "$b" first | cut -d. -f1)
    case "$back" in ''|*[!0-9]*) return 0 ;; esac
    [ "$back" -ge "$since" ] || return 0
    b=$((b + 1))
    heard=$(bootline "$b" last | cut -d. -f1)
    case "$heard" in ''|*[!0-9]*) return 0 ;; esac
    [ -n "$(bootline "$b" shutdown)" ] || echo "event=unclean-stop||1|$heard|$back"
  done
}

if [ -z "$EVENTS_FIXTURE" ] && ! command -v journalctl >/dev/null 2>&1; then
  echo "journal=none"
elif [ -n "$EVENTS_FIXTURE" ] || [ -n "$(journalctl -q -n1 -o cat _PID=1 2>/dev/null)" ]; then
  echo "journal=ok"
  journal |
  awk "$KEYFIX"'
  {
    t = $1; sub(/\..*/, "", t); r = ""; k = ""
    if ($2 == "lmice-container-crash") { incontainer[$3] = 1; next }
    if ($2 == "lmice-adapter-hang") {
      # Counted for the adapter it names (its USB interface or its name),
      # keyed by its interface name; a line naming no adapter is not.
      r = "adapter-hang"
      n = split(ENVIRON["USBNETS"], usbnet, / /)
      for (j = 1; j <= n; j++) {
        if (split(usbnet[j], pair, /=/) != 2) continue
        if (index($0, " " pair[1] ": ") || index($0, " " pair[2] ": ") || index($0, " " pair[2] " ")) { k = pair[2]; break }
      }
      if (k == "") next
    } else if ($2 == "lmice-adapter-reset") {
      r = "adapter-reset"; k = $4; sub(/:$/, "", k)
    } else if ($0 ~ /as default for IPv4/) {
      r = "route-change"
      if (match($0, /\([^)]*\) as default/)) k = substr($0, RSTART + 1, RLENGTH - 13)
    } else if ($0 ~ /LinkChange: major/) {
      # A container or VM network coming or going (a Docker bridge br-*,
      # docker0, a veth pair; a VM tap device lmvmtapN or tapN, a libvirt
      # bridge virbrN or its vnetN) also makes tailscaled rebind, with the
      # default route and the real links unchanged: not counted. A line
      # whose diff names the default route or any other interface is.
      r = "tailscale-relink"
      if (match($0, / diff: .*/)) {
        d = substr($0, RSTART + 7); sub(/ rebind-reason=.*/, "", d)
        n = split(d, part, /; /); other = 0
        for (j = 1; j <= n; j++) {
          if (part[j] ~ /^(numInterfaces|numInterfaceIPs|HaveV6|HaveV4):/) continue
          if (part[j] ~ /^(if|ips) (br-[0-9a-f]+|docker[0-9]+|veth[0-9a-f]+|lmvmtap[0-9]+|tap[0-9a-z]+|virbr[0-9]+(-nic)?|vnet[0-9]+)[: ]/) continue
          other = 1
        }
        if (!other) next
      }
    } else if ($0 ~ /udp=false/) {
      r = "udp-blocked"
    } else if ($0 ~ /: Scheduled restart job/) {
      r = "unit-restart"; k = $3; sub(/:$/, "", k)
    } else if ($0 ~ /: Failed with result/) {
      r = "unit-failed"; k = $3; sub(/:$/, "", k)
    } else if ($0 ~ /dumped core/) {
      r = "crash"
      if (match($0, /Process [0-9]+ /) && (substr($0, RSTART + 8, RLENGTH - 9) in incontainer)) next
      if (match($0, /\(.*\) of user/)) k = substr($0, RSTART + 1, RLENGTH - 10)
    } else if ($0 ~ /\]: segfault at /) {
      r = "segfault"; k = $0
      sub(/^[^ ]+ kernel: /, "", k); sub(/\[[0-9]+\]: segfault at .*/, "", k)
    } else if ($0 ~ /Out of memory: Killed process/) {
      r = "oom"
      if (match($0, /\([^)]*\)/)) k = substr($0, RSTART + 1, RLENGTH - 2)
    } else if ($0 ~ /Killed .* due to memory/) {
      r = "oom"; k = "systemd-oomd"
    } else if ($0 ~ /temperature above threshold/) {
      r = "thermal"
    } else if ($0 ~ /Link is Down/) {
      r = "link-down"
      if (match($0, /[A-Za-z0-9._-]+: (NIC )?Link is Down/)) { k = substr($0, RSTART, RLENGTH); sub(/: .*/, "", k) }
    } else if ($0 ~ /Link is Up .*Half Duplex/) {
      r = "half-duplex"
      if (match($0, /[A-Za-z0-9._-]+: (NIC )?Link is Up/)) { k = substr($0, RSTART, RLENGTH); sub(/: .*/, "", k) }
    } else if ($0 ~ /Failed password for|Invalid user /) {
      r = "ssh-failed"
    } else if ($0 !~ /dev (loop|sr|fd|ram|zram)[0-9]/) {
      r = "storage"
      if (match($0, /dev [a-z]+[0-9a-z]*/)) k = substr($0, RSTART + 4, RLENGTH - 4)
    }
    if (r == "") next
    id = r "|" key(k); c[id]++; t = t + 0
    if (!(id in f) || t < f[id]) f[id] = t
    if (!(id in l) || t > l[id]) l[id] = t
  }
  END { for (id in c) print "event=" id "|" c[id] "|" f[id] "|" l[id] }'
  unclean_stops
elif journalctl -n1 2>&1 | grep -qi 'not seeing messages\|permission'; then
  echo "journal=no-access"
else
  echo "journal=none"
fi

# RustDesk's own log (the user's, when RustDesk runs in this account):
# sessions closed by a timeout or a reset, not by a person ending them.
dir="$HOME/.local/share/logs/RustDesk/server"
from=$(date -d "@$since" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
if [ -d "$dir" ] && [ -n "$from" ]; then
  find "$dir" -maxdepth 1 -name '*.log' -mmin "-$((HOURS * 60 + 60))" -exec grep -h 'Connection closed: ' {} + 2>/dev/null |
  awk -v from="$from" "$KEYFIX"'
  substr($0, 2, 19) >= from && /Connection closed: (Timeout|Connection reset)/ {
    k = ($0 ~ /Timeout/) ? "timeout" : "reset"
    t = substr($0, 2, 19) " " substr($0, 29, 6)
    id = "remote-desktop-drop|" key(k); c[id]++
    if (!(id in f) || t < f[id]) f[id] = t
    if (!(id in l) || t > l[id]) l[id] = t
  }
  END { for (id in c) print id "|" c[id] "|" f[id] "|" l[id] }' |
  while IFS='|' read -r rule k count first last; do
    a=$(date -d "$first" +%s 2>/dev/null) || continue
    b=$(date -d "$last" +%s 2>/dev/null) || continue
    echo "event=$rule|$k|$count|$a|$b"
  done
fi
