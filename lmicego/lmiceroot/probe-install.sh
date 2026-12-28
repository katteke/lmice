# Installs lmice-probe.service on this machine (ADR 0123 part a), as root:
#   sh probe-install.sh SOURCE GROUP
# SOURCE is the lmice-root build lmice brought beside lmice-go; it becomes
# the service's program, /usr/libexec/linuxmice/lmice-probe (never
# lmice-root: no sudoers line names it, and none is written). The service
# runs it as root inside systemd's sandbox every 15 minutes and keeps every
# fixed root read in /var/lib/lmice-probe, which GROUP may read; lmice's
# commands read it there instead of calling sudo. Beside it,
# lmice-disk-wear.service reads every disk's wear (SMART, through smartctl)
# once a day into the same folder, in a sandbox of its own that reaches
# the disks and nothing else; lmice-netns.service reads each network
# namespace's multipath TCP (lmice harden's containers) every 15 minutes, in
# a sandbox of its own that may enter a namespace and nothing else. What it
# replaces is kept as .bak-DATE; run
# twice, it changes nothing the second time.
set -eu
export LC_ALL=C PATH="/usr/sbin:/usr/bin:/sbin:/bin"
src=${1:-}
group=${2:-}
[ "$(id -u)" = 0 ] || { echo "error=installing the probe service needs root"; exit 3; }
[ "$(uname -s)" = Linux ] || { echo "error=the probe service is for Linux"; exit 3; }
command -v systemctl >/dev/null 2>&1 || { echo "error=systemd is not running here"; exit 3; }
case "$group" in "" | -* | *[!a-z0-9_-]*) echo "error=not a group name: $group"; exit 2 ;; esac
getent group "$group" >/dev/null || { echo "error=there is no group $group here"; exit 2; }
[ -f "$src" ] && [ ! -L "$src" ] || { echo "error=no lmice-root build at $src (lmice tools roll lmice puts one beside lmice-go)"; exit 3; }
day=$(date +%Y%m%d)
bin=/usr/libexec/linuxmice/lmice-probe
unit=/etc/systemd/system/lmice-probe.service
timer=/etc/systemd/system/lmice-probe.timer
wunit=/etc/systemd/system/lmice-disk-wear.service
wtimer=/etc/systemd/system/lmice-disk-wear.timer
nunit=/etc/systemd/system/lmice-netns.service
ntimer=/etc/systemd/system/lmice-netns.timer
# keep FILE: FILE.new takes its place; a different old one stays as .bak-DATE.
keep() {
	if [ -e "$1" ] && ! cmp -s "$1.new" "$1"; then cp -p "$1" "$1.bak-$day"; fi
	mv -f "$1.new" "$1"
}
install -d -m 755 -o root -g root /usr/libexec/linuxmice
install -m 755 -o root -g root "$src" "$bin.new"
keep "$bin"
cat >"$unit.new" <<EOF
# lmice's root reads (ADR 0123 part a): what listens, the firewall, the
# memory slots and the SSH server's settings, taken as root in this sandbox
# and kept in /var/lib/lmice-probe for the group $group, so lmice's commands
# read them without sudo. Written by lmice root install --probe; no input from any
# account, no network.
[Unit]
Description=lmice's root reads for its commands (ADR 0123)

[Service]
Type=oneshot
ExecStart=$bin snapshot
User=root
Group=$group
UMask=0027
StateDirectory=lmice-probe
StateDirectoryMode=0750
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_PTRACE
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@debug process_vm_readv process_vm_writev
TimeoutStartSec=5min
EOF
cat >"$timer.new" <<EOF
# Written by lmice root install --probe (ADR 0123 part a).
[Unit]
Description=lmice's root reads every 15 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=15min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF
# The disks' wear: SMART's commands go to the disk itself, which needs
# CAP_SYS_RAWIO (SATA and SAS pass-through) and CAP_SYS_ADMIN (NVMe's admin
# commands), and the disks open read-write (smartctl opens a SCSI or SATA
# disk so for its pass-through; it writes nothing to a disk). Only the
# disks are reachable: no network, none of the snapshot's capabilities.
cat >"$wunit.new" <<EOF
# lmice's read of every disk's wear (SMART, smartctl -j -a, a disk in
# standby not woken), kept in /var/lib/lmice-probe/disk-wear for the group
# $group: lmice health and lmice hardware judge it. Written by lmice root
# install --probe; no input from any account, no network.
[Unit]
Description=lmice's read of the disks' wear (SMART)

[Service]
Type=oneshot
ExecStart=$bin disk-wear
User=root
Group=$group
UMask=0027
StateDirectory=lmice-probe
StateDirectoryMode=0750
CapabilityBoundingSet=CAP_SYS_RAWIO CAP_SYS_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
DevicePolicy=closed
DeviceAllow=block-sd r
DeviceAllow=char-nvme r
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@debug
Nice=19
IOSchedulingClass=idle
TimeoutStartSec=10min
EOF
cat >"$wtimer.new" <<EOF
# Written by lmice root install --probe.
[Unit]
Description=lmice's read of the disks' wear once a day

[Timer]
OnBootSec=5min
OnUnitActiveSec=1d
AccuracySec=5min

[Install]
WantedBy=timers.target
EOF
# Each network namespace's multipath TCP and listeners (lmice harden reads
# every container's): entering a namespace needs CAP_SYS_ADMIN, and opening
# another process's namespace CAP_SYS_PTRACE; nothing else. setns is the
# one namespace call allowed (RestrictNamespaces=net), no address family
# but netlink (ss) and local sockets, no network.
cat >"$nunit.new" <<EOF
# lmice's read of each network namespace's multipath TCP (a container's
# net.mptcp.enabled and its multipath listeners), kept in
# /var/lib/lmice-probe/netns for the group $group: lmice harden reads it.
# Written by lmice root install --probe; no input from any account, no
# network, Docker not asked.
[Unit]
Description=lmice's read of the network namespaces' multipath TCP

[Service]
Type=oneshot
ExecStart=$bin netns
User=root
Group=$group
UMask=0027
StateDirectory=lmice-probe
StateDirectoryMode=0750
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=net
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@debug process_vm_readv process_vm_writev
TimeoutStartSec=5min
EOF
cat >"$ntimer.new" <<EOF
# Written by lmice root install --probe.
[Unit]
Description=lmice's read of the network namespaces every 15 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF
chmod 644 "$unit.new" "$timer.new" "$wunit.new" "$wtimer.new" "$nunit.new" "$ntimer.new"
keep "$unit"
keep "$timer"
keep "$wunit"
keep "$wtimer"
keep "$nunit"
keep "$ntimer"
if ! out=$(systemd-analyze verify "$unit" "$timer" "$wunit" "$wtimer" "$nunit" "$ntimer" 2>&1); then
	echo "error=systemd-analyze verify refused the unit: $(printf '%s' "$out" | grep -E 'lmice-(probe|disk-wear|netns)' | head -n 3 | tr '\n' ' ')"
	exit 1
fi
systemctl daemon-reload
systemctl enable --now lmice-probe.timer >/dev/null 2>&1
if ! systemctl start lmice-probe.service; then
	echo "error=the first snapshot failed: $(journalctl -u lmice-probe.service -n 5 --no-pager -o cat 2>/dev/null | tr '\n' ' ')"
	exit 1
fi
systemctl enable --now lmice-disk-wear.timer >/dev/null 2>&1
systemctl enable --now lmice-netns.timer >/dev/null 2>&1
# A namespace that cannot be read does not stop the install: harden falls
# back to sudo -n for it, as before.
systemctl start lmice-netns.service || echo "netns_error=$(journalctl -u lmice-netns.service -n 5 --no-pager -o cat 2>/dev/null | tr '\n' ' ')"
# A disk that cannot be read does not stop the install: health says so.
systemctl start lmice-disk-wear.service || echo "disk_wear_error=$(journalctl -u lmice-disk-wear.service -n 5 --no-pager -o cat 2>/dev/null | tr '\n' ' ')"
echo "installed=$bin"
echo "sha256=$(sha256sum "$bin" | cut -d' ' -f1)"
echo "taken=$(cat /var/lib/lmice-probe/taken)"
journalctl -u lmice-probe.service -n 20 --no-pager -o cat 2>/dev/null | sed -n 's/^not taken: /not_taken=/p'
journalctl -u lmice-disk-wear.service -n 20 --no-pager -o cat 2>/dev/null | sed -n 's/^not read: /disk_not_read=/p'
for f in /var/lib/lmice-probe/*; do echo "file=$(basename "$f")"; done
