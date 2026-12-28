package lmiceroot

import _ "embed"

// The files `lmice harden` writes, in one place for its three writers: the
// root helper (harden.go), the fallback through sudo -n (lmicego's
// hardennet.go) and lmice server setup's harden step
// (lmicego/server-setup.sh), which lmice.exe on Windows sends too. No build
// constraint, so Windows builds them.

// HardenRules are the nft tables: incoming TCP packets with IPv4 options
// (ip lmice_harden) and incoming IPv6 fragments (ip6 lmice_harden6, all
// but loopback's) dropped before connection tracking.
//
//go:embed harden.nft
var HardenRules string

// HardenSysctlText keeps multipath TCP off at boot.
const HardenSysctlText = "# lmice harden (LinuxMice ADR 0101): no multipath TCP; nothing here uses it.\nnet.mptcp.enabled = 0\n"

// HardenModprobeText keeps SCTP from loading: any program, one in a
// container too, loads it by opening an SCTP socket, and a flaw in it gave
// nginx2root root from the nginx worker.
const HardenModprobeText = "# lmice harden (LinuxMice ADR 0101): SCTP never loads; nothing here uses it.\ninstall sctp /bin/false\n"

// HardenUnitText is the unit that loads the tables at boot, with nft at
// the path nft has on that machine; stopping it deletes both (a table
// already gone is no failure).
func HardenUnitText(nft string) string {
	return "[Unit]\nDescription=LinuxMice hardening: drop TCP packets with IPv4 options and incoming IPv6 fragments (lmice harden)\nDefaultDependencies=no\nBefore=network-pre.target\nWants=network-pre.target\nAfter=local-fs.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=" + nft + " -f /etc/linuxmice/harden.nft\nExecStop=-" + nft + " delete table ip lmice_harden\nExecStop=-" + nft + " delete table ip6 lmice_harden6\n\n[Install]\nWantedBy=sysinit.target\n"
}

// HardenProbe is lmice harden's read, after the caller (CallerScript, with
// SnapshotReadOnly before it for a report): the root half through
// `lmice-root harden status` where it is installed (ADR 0108), else through
// sudo -n (or as root itself). Its table and its multipath listeners come
// through `lmroot`, so lmice-probe.service's fresh snapshot answers them
// (ADR 0123 part a), and each container's own namespace comes from
// lmice-netns.service's read (`netns`, at most 20 minutes old): with both
// fresh it asks sudo nothing. A container that read lacks (started since)
// is read live through sudo -n (nsenter).
const HardenProbe = `export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
echo "os=$(uname -s)"
echo "sudo=$([ -n "$lmr" ] && echo yes || echo no)"
echo "kernel=$(uname -r)"
echo "mptcp=$(sysctl -n net.mptcp.enabled 2>/dev/null || echo absent)"
echo "boot=$(systemctl is-enabled lmice-harden.service 2>/dev/null || echo absent)"
echo "sctp=$(if grep -qs '/sctp\.ko' "/lib/modules/$(uname -r)/modules.builtin"; then echo builtin; elif [ -d /sys/module/sctp ]; then echo loaded; elif modprobe -n -v sctp 2>/dev/null | grep -q '^install /bin/false'; then echo blocked; elif modprobe -n sctp >/dev/null 2>&1; then echo loadable; else echo absent; fi)"
if [ "$lmr" = helper ]; then $lmr_run harden status 2>/dev/null; else
s=; case "$lmr" in sudo | snapshot) s='sudo -n' ;; esac
# lmice-netns.service's read of the namespaces, when at most 20 minutes
# old, for a report (after a change harden reads live).
nsf=$lmr_snap/netns; nst=$(sed -n '1s/^taken //p' "$nsf" 2>/dev/null)
[ "$lmr" = snapshot ] || nst=
case "$nst" in "" | *[!0-9]*) nsf= ;; *) [ $(($(date +%s) - nst)) -le 1200 ] || nsf= ;; esac
if ! command -v nft >/dev/null 2>&1; then echo "options=no-nft"
elif [ -z "$lmr" ]; then echo "options=unknown"
else
if t=$(lmroot firewall nft-table ip lmice_harden 2>/dev/null); then
  echo "options=on"
  echo "dropped=$(printf '%s\n' "$t" | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | head -n1)"
else echo "options=off"; fi
if t=$(lmroot firewall nft-table ip6 lmice_harden6 2>/dev/null); then
  echo "fragments=on"
  echo "fragments_dropped=$(printf '%s\n' "$t" | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | head -n1)"
else echo "fragments=off"; fi
fi
lmroot listeners --mptcp 2>/dev/null | awk '{p=$NF; sub(/^users:\(\("/,"",p); sub(/".*/,"",p); print "listener="$4"|"p}'
# Every container has its own network namespace, which starts with
# multipath TCP on whatever the host says: read each one.
if [ -n "$lmr" ] && command -v docker >/dev/null 2>&1 && command -v nsenter >/dev/null 2>&1; then
  # Docker itself is asked as this account where it may (the docker group),
  # as the services probe does; only entering a namespace needs root.
  d=docker; docker ps -q >/dev/null 2>&1 || d="$s docker"
  for c in $($d ps -q 2>/dev/null); do
    pid=$($d inspect -f '{{.State.Pid}}' "$c" 2>/dev/null); name=$($d inspect -f '{{.Name}}' "$c" 2>/dev/null | tr -d /)
    [ -n "$pid" ] && [ "$pid" != 0 ] || continue
    # A container on the host's network is in the host's namespace, whose
    # setting and listeners this read has without entering it (the netns
    # read lists the other namespaces only).
    if [ "$($d inspect -f '{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null)" = host ]; then
      echo "container=$name|$(sysctl -n net.mptcp.enabled 2>/dev/null || echo absent)"
      lmroot listeners --mptcp 2>/dev/null | awk -v n="$name" '{print "listener="$4"|container "n}'
      continue
    fi
    ns=; [ -n "$nsf" ] && ns=$(awk -v p="$pid" '$1 == "pid" && $2 == p { print $3; exit }' "$nsf")
    if [ -n "$ns" ]; then
      echo "container=$name|$(awk -v n="$ns" '$1 == "mptcp" && $2 == n { print $3; exit }' "$nsf")"
      awk -v n="$ns" -v c="$name" '$1 == "listener" && $2 == n { print "listener=" $3 "|container " c }' "$nsf"
      continue
    fi
    echo "container=$name|$($s nsenter -t "$pid" -n sysctl -n net.mptcp.enabled 2>/dev/null || echo absent)"
    $s nsenter -t "$pid" -n ss -H -Mln 2>/dev/null | awk -v n="$name" '{print "listener="$4"|container "n}'
  done
fi
fi
true
`
