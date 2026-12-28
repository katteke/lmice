# lmice vpn's read of a Linux machine (vpn.go): one KEY=VALUE a line, never
# a key or a secret. Read-only; root only for what only root may read: the
# WireGuard configs, handshakes and peers, nftables. caller.sh comes before
# it: a report (lmr_reads=1) reads lmice-probe.service's snapshot of them
# while it is fresh and asks sudo nothing (ADR 0123 part a); lmice vpn on
# and off read live through sudo -n before and after their change. A
# handshake from the snapshot is as old as the snapshot allows, so the
# probe says too whether the link received anything since (answered_;
# LMICE_VPN_SYS and LMICE_VPN_PROC, tests only, stand for /sys/class/net
# and /proc). 192.0.2.1 and its neighbours stand for the internet (a
# documentation network: only a default route covers it). With
# LMICE_VPN_EXIT=1 it asks an outside address service which address the
# internet sees, through the default route and through the physical
# interface.
PATH="$PATH:/usr/sbin:/sbin"; export PATH
echo "os=$(uname -s)"
s=; case "$lmr" in sudo | snapshot | helper) s="sudo -n" ;; esac
if [ -n "$lmr" ]; then echo root=1; else echo root=0; s=false; fi
# The snapshot's WireGuard read: conf, handshake, endpoint and rx lines.
wgs=; [ "$lmr" = snapshot ] && lmr_fresh && [ -r "$lmr_snap/wireguard" ] && wgs=$lmr_snap/wireguard
for tool in wg wg-quick nft resolvectl curl; do command -v "$tool" >/dev/null 2>&1 && echo "tool=$tool"; done
dev_of() { ip route get "$@" 2>&1 | awk '/unreachable|No route|prohibit|blackhole|Invalid/ {print "none"; exit} {for (i = 1; i < NF; i++) if ($i == "dev") {print $(i+1); exit}}'; }
phys=$(ip -4 route show default table main 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i+1); exit}}')
gw=$(ip -4 route show default table main 2>/dev/null | awk '$2 == "via" {print $3; exit}')
echo "phys=$phys"
echo "gateway=$gw"
[ -n "$gw" ] && echo "route_lan=$(dev_of "$gw")"
echo "route_internet=$(dev_of 192.0.2.1)"
echo "route_marked=$(dev_of 192.0.2.1 mark 0x20000000)"
ip -4 rule show 2>/dev/null | awk -F: '{print "rule=" $1}' | sort -u
ip -6 rule show 2>/dev/null | awk -F: '$1 == 5290 {print "rule6=" $1}'
# lmice's own configs: the ones its hook runs in. /etc/wireguard is root's
# alone (0700), so it is listed as root too; a glob would see nothing.
if [ -n "$wgs" ]; then
	awk '$1 == "conf" && $3 == 1 { print $2, $4 }' "$wgs"
else
	for c in $($s find /etc/wireguard -maxdepth 1 -name '*.conf' 2>/dev/null </dev/null); do
		$s grep -q 'lmice-vpn-beside' "$c" 2>/dev/null </dev/null || continue
		k=0; $s grep -q -- '--kill-switch' "$c" 2>/dev/null </dev/null && k=1
		echo "$(basename "$c" .conf) $k"
	done
fi | while read -r i k; do
	echo "conf=$i"
	[ "$k" = 1 ] && echo "kill_switch=$i"
	echo "active_$i=$(systemctl is-active "wg-quick@$i" 2>/dev/null)"
	echo "enabled_$i=$(systemctl is-enabled "wg-quick@$i" 2>/dev/null)"
	echo "dns_$i=$(resolvectl domain "$i" 2>/dev/null | sed 's/^[^:]*: *//')"
done
systemctl is-enabled lmice-vpn-guard.service >/dev/null 2>&1 && echo guard=1
echo "guard_state=$(systemctl is-enabled lmice-vpn-guard.service 2>/dev/null)"
lmroot firewall nft-table inet lmice_vpn >/dev/null 2>&1 && echo mark_table=1
# The saved configs (lmice vpn use NAME: ~/.config/linuxmice/vpn/NAME.conf),
# by name, and each one's peers kept in $peers (NAME publickey|endpoint
# VALUE, the [Peer] lines only) to name the server a link uses: by the
# peer's public key where wg was read live, else by its endpoint. Only a
# config's name is printed; its own key is never read out.
peers=
for c in "$HOME"/.config/linuxmice/vpn/*.conf; do
	[ -r "$c" ] || continue
	n=$(basename "$c" .conf)
	echo "saved=$n"
	peers="$peers
$(awk -v n="$n" '/^[ \t]*\[/ { peer = tolower($0) ~ /^[ \t]*\[peer\]/ } peer && tolower($0) ~ /^[ \t]*(publickey|endpoint)[ \t]*=/ { k = tolower($0); sub(/[ \t]*=.*/, "", k); gsub(/[ \t]/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); print n, k, v }' "$c" 2>/dev/null)"
done
# Every WireGuard link: its newest handshake (seconds ago) and its peers.
now=$(date +%s)
for l in $(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1); do
	echo "wg=$l"
	if [ -n "$wgs" ]; then
		hs=$(awk -v l="$l" '$1 == "handshake" && $2 == l { print $3 }' "$wgs")
		rx=$(awk -v l="$l" '$1 == "rx" && $2 == l { print $3 }' "$wgs")
		rxn=$(cat "${LMICE_VPN_SYS:-/sys/class/net}/$l/statistics/rx_bytes" 2>/dev/null)
		# A counter below the snapshot's: the link was made again since
		# (wg-quick restarted it, lmice vpn use or on), so the snapshot's
		# handshake is the old link's, and what it received came after.
		case "$rx,$rxn" in
		*[!0-9,]* | ,* | *,) ;;
		*) if [ "$rxn" -lt "$rx" ]; then
			echo "remade_$l=1"
			[ "$rxn" -gt 0 ] && echo "answered_$l=1"
		elif [ "$rxn" -gt "$rx" ]; then echo "answered_$l=1"; fi ;;
		esac
	else
		hs=$($s wg show "$l" latest-handshakes 2>/dev/null </dev/null | awk 'BEGIN {m = 0} $2 > m {m = $2} END {print m}')
	fi
	[ -n "$hs" ] && [ "$hs" != 0 ] && echo "handshake_$l=$((now - hs))"
	# Each peer as KEY HOST:PORT (live), or - HOST:PORT (the snapshot keeps
	# no key).
	if [ -n "$wgs" ]; then eps=$(awk -v l="$l" '$1 == "endpoint" && $2 == l { print "-", $3 }' "$wgs"); else eps=$($s wg show "$l" endpoints 2>/dev/null </dev/null); fi
	printf '%s\n' "$eps" | awk -v l="$l" 'NF >= 2 {e = $2; sub(/:[0-9]+$/, "", e); gsub(/[][]/, "", e); if (e != "(none)") print "ep_" l "=" e}' | while IFS== read -r key host; do
		echo "$key=$host"
		echo "route_$key=$(dev_of "$host")"
	done
	printf '%s\n' "$eps" | awk -v l="$l" 'NF >= 2 && $2 != "(none)" { print "endpoint_" l "=" $2; exit }'
	[ -n "$peers" ] && printf '%s\n' "$peers" | awk -v eps="$eps" 'BEGIN { m = split(eps, e, "\n"); for (i = 1; i <= m; i++) { split(e[i], f, /[ \t]+/); if (f[1] != "-" && f[1] != "") key[f[1]] = 1; if (f[2] != "" && f[2] != "(none)") ep[f[2]] = 1 } } $2 == "publickey" && ($3 in key) && bykey == "" { bykey = $1 } $2 == "endpoint" && ($3 in ep) && byep == "" { byep = $1 } END { if (bykey != "") print bykey, "key"; else if (byep != "") print byep, "endpoint" }' | while read -r n how; do
		echo "server_$l=$n $how"
	done
	net=$(ip -4 route show dev "$l" table main 2>/dev/null | awk '$1 ~ /\// {print $1; exit}')
	[ -n "$net" ] && echo "net_$l=$net" && echo "route_net_$l=$(dev_of "${net%/*}")"
done
# The tailnet: Tailscale's rules and a peer of its table 52.
if ip link show tailscale0 >/dev/null 2>&1; then
	echo tailscale=1
	peer=$(ip -4 route show table 52 2>/dev/null | awk '$1 ~ /^100\./ && $1 != "100.100.100.100" {print $1; exit}')
	[ -n "$peer" ] && echo "tailnet_peer=$peer" && echo "route_tailnet=$(dev_of "$peer")"
	ip -4 route show table 52 2>/dev/null | grep -q '^default' && echo exit_node=1
	echo "dns_tailscale0=$(resolvectl domain tailscale0 2>/dev/null | sed 's/^[^:]*: *//')"
fi
# Named network namespaces (ip netns): a VPN that carries only some
# programs (a P2P client) holds one of its own. Each is read through
# /proc/PID/net of a process in it, which needs no root: the main process
# of a unit joined to it (NetworkNamespacePath=/run/netns/NS), else one
# lmice-netns.service listed for its inode. Its routes (IPv4: IFACE DEST
# GATEWAY FLAGS MASK in the kernel's hex; IPv6: IFACE DEST/LEN NEXTHOP,
# without its own addresses' local routes and multicast),
# each link's received bytes, the units joined to it, and for a unit
# whose name says NAT-PMP the port it last logged and how long ago, and
# its last failure. Each WireGuard link's newest handshake (IFACE AGE)
# only where this shell is root or sudo -n lets it in: entering a
# namespace needs root.
nsr=; [ "$(id -u)" = 0 ] && nsr=" "; [ "$lmr" = sudo ] && nsr="sudo -n"
nsu=$(systemctl show --state=running -p Id,MainPID,NetworkNamespacePath '*.service' 2>/dev/null | awk -F= '$1 == "Id" { id = $2 } $1 == "MainPID" { pid = $2 } $1 == "NetworkNamespacePath" { ns = $2 } NF == 0 { if (ns != "" && pid > 0) print id, pid, ns; id = pid = ns = "" } END { if (ns != "" && pid > 0) print id, pid, ns }')
for ns in $(ip netns list 2>/dev/null | awk '{print $1}'); do
	case "$ns" in *[!A-Za-z0-9._-]*) continue ;; esac
	echo "ns=$ns"
	printf '%s\n' "$nsu" | awk -v p="/run/netns/$ns" -v n="$ns" '$3 == p { print "ns_unit_" n "=" $1 }'
	pid=$(printf '%s\n' "$nsu" | awk -v p="/run/netns/$ns" '$3 == p { print $2; exit }')
	if [ -z "$pid" ] && [ -r "$lmr_snap/netns" ]; then
		ino=$(stat -L -c %i "/run/netns/$ns" 2>/dev/null)
		pid=$(awk -v i="$ino" '$1 == "pid" && $3 == i { print $2; exit }' "$lmr_snap/netns")
	fi
	if [ -n "$pid" ] && [ -r "${LMICE_VPN_PROC:-/proc}/$pid/net/route" ]; then
		awk -v n="$ns" 'NR > 1 && NF >= 8 { print "ns_route_" n "=" $1, $2, $3, $4, $8 }' "${LMICE_VPN_PROC:-/proc}/$pid/net/route"
		awk -v n="$ns" 'NF >= 10 && $10 != "lo" && $1 !~ /^ff/ && substr($9, 1, 1) !~ /[89a-fA-F]/ { print "ns_route6_" n "=" $10, $1 "/" $2, $5 }' "${LMICE_VPN_PROC:-/proc}/$pid/net/ipv6_route" 2>/dev/null
		awk -v n="$ns" -F'[: \t]+' 'NR > 2 { i = 1; if ($1 == "") i = 2; if ($i != "lo") print "ns_rx_" n "=" $i, $(i + 1) }' "${LMICE_VPN_PROC:-/proc}/$pid/net/dev"
	fi
	if [ -n "$nsr" ]; then
		$nsr ip netns exec "$ns" wg show all latest-handshakes 2>/dev/null </dev/null | awk -v n="$ns" -v now="$now" '$3 > 0 && $3 > m[$1] { m[$1] = $3 } END { for (l in m) print "ns_handshake_" n "=" l, now - m[l] }'
		$nsr ip netns exec "$ns" ip -o link show type wireguard 2>/dev/null </dev/null | awk -F': ' -v n="$ns" '{ split($2, a, "@"); print "ns_wg_" n "=" a[1] }'
	fi
	for u in $(printf '%s\n' "$nsu" | awk -v p="/run/netns/$ns" '$3 == p && tolower($1) ~ /nat-?pmp/ { print $1 }'); do
		echo "ns_natpmp_$ns=$u"
		journalctl -u "$u" -n 200 -o short-unix --no-pager 2>/dev/null | awk -v n="$ns" -v now="$now" '
			{ t = int($1) }
			tolower($0) ~ /fail|error|errno/ { failed = t; next }
			match($0, /[Pp]ort[ :=]+[0-9]+/) { s = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", s); port = s; at = t }
			END { if (port != "") print "ns_port_" n "=" port, now - at; if (failed != "") print "ns_port_failed_" n "=" now - failed }'
	done
done
exit_marked='import socket
a = socket.getaddrinfo("icanhazip.com", 80, socket.AF_INET, socket.SOCK_STREAM)[0][4]
c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
c.setsockopt(socket.SOL_SOCKET, 36, 0x20000000)
c.settimeout(8)
c.connect(a)
c.sendall(b"GET / HTTP/1.0\r\nHost: icanhazip.com\r\nUser-Agent: lmice\r\n\r\n")
r = b""
while True:
    b = c.recv(4096)
    if not b:
        break
    r += b
print(r.split(b"\r\n\r\n", 1)[-1].strip().decode())'
if [ "${LMICE_VPN_EXIT:-}" = 1 ] && command -v curl >/dev/null 2>&1; then
	echo "exit=$(curl -s -4 -m 8 https://icanhazip.com 2>/dev/null | tr -cd '0-9.')"
	# Without the VPN: one plain request carrying the mark lmice's rule 5280
	# sends through the main table (as the VPN's own packets go). A socket
	# bound to the physical interface (curl --interface) found no route
	# while the VPN was up: the rest goes to the VPN's table, which has no
	# way out there. Setting a mark needs root, so it runs through $s.
	[ -n "$phys" ] && command -v python3 >/dev/null 2>&1 && echo "exit_phys=$($s python3 -I -c "$exit_marked" 2>/dev/null </dev/null | tr -cd '0-9.')"
fi
