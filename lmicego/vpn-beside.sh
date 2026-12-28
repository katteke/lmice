#!/bin/sh
# lmice vpn: a full-tunnel WireGuard VPN beside the tailnet (ADR 0135).
# wg-quick runs this as the interface's PostUp and PreDown, with Table = off
# in its config, so wg-quick itself adds no route and no rule:
#
#   up IFACE [--dns ADDR,...] [--kill-switch]    after the interface is up
#   down IFACE [--kill-switch]                   before it goes
#   guard IFACE                                  at boot, with the kill switch
#   clear IFACE                                  lmice vpn off: every part gone
#
# The rules, after Tailscale's (5210-5270, table 52) and before the main
# table's (32766), in both families, and one before Tailscale's:
#
#   5205  to RESOLVER lookup TABLE         each public DNS server the tailnet
#                                          gives Tailscale: Tailscale's own
#                                          packets keep the physical way
#                                          (5210), and with "override local
#                                          DNS" it asks these servers every
#                                          name, which would show them the
#                                          physical address
#   5280  fwmark MARK/MARK lookup main     the VPN's own packets and replies
#                                          to connections that came in on
#                                          another interface
#   5281  lookup main suppress_prefixlength 0
#                                          every route of main but its
#                                          default: the LAN, Docker's
#                                          bridges, another WireGuard link
#   5282  to ENDPOINT lookup main          each other WireGuard link's peer
#   5290  lookup TABLE                     the rest: default dev IFACE, and
#                                          unreachable behind it
#
# A connection that comes in to this machine on any interface but the
# VPN's and the tailnet's gets MARK in conntrack (nftables table
# inet lmice_vpn); its packets carry it, so its replies leave the way it
# came. The same script runs in lmice's tests, in a network namespace.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

MARK=0x20000000
TABLE=5290
NFT=lmice_vpn
STATE=${LMICE_VPN_STATE:-/run/lmice-vpn}

act=${1:-}
iface=${2:-}
shift 2 2>/dev/null || { echo "usage: $0 up|down|guard|clear IFACE [--dns ADDR,...] [--kill-switch]" >&2; exit 2; }
case "$iface" in
"" | *[!A-Za-z0-9_.-]*) echo "not an interface name: $iface" >&2; exit 2 ;;
esac
dns= kill=
while [ $# -gt 0 ]; do
	case "$1" in
	--dns) dns=${2:-}; shift 2 || exit 2 ;;
	--kill-switch) kill=1; shift ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
done
case "$dns" in
*[!0-9A-Fa-f.:,]*) echo "not a list of addresses: $dns" >&2; exit 2 ;;
esac

# rules_off removes this script's rules (every one at its priorities).
rules_off() {
	for fam in -4 -6; do
		for pref in 5205 5280 5281 5282 5290; do
			while ip "$fam" rule del pref "$pref" 2>/dev/null; do :; done
		done
	done
}

# rules_on adds them, once: the ones there are taken away first.
rules_on() {
	rules_off
	for fam in -4 -6; do
		ip "$fam" rule add pref 5280 fwmark "$MARK/$MARK" lookup main
		ip "$fam" rule add pref 5281 lookup main suppress_prefixlength 0
		ip "$fam" rule add pref 5290 lookup "$TABLE"
	done
	# Another WireGuard link's peer (a fleet's own network) stays on the
	# physical way, as it was before the VPN.
	wg show all endpoints 2>/dev/null | while read -r link _ endpoint; do
		[ "$link" = "$iface" ] && continue
		host=${endpoint%:*}
		host=${host#[}
		host=${host%]}
		case "$host" in
		*:*) ip -6 rule add pref 5282 to "$host" lookup main ;;
		*.*) ip -4 rule add pref 5282 to "$host" lookup main ;;
		esac
	done
	for host in $(tailnet_resolvers); do
		case "$host" in
		*:*) ip -6 rule add pref 5205 to "$host" lookup "$TABLE" ;;
		*) ip -4 rule add pref 5205 to "$host" lookup "$TABLE" ;;
		esac
	done
}

# tailnet_resolvers prints the public DNS servers the tailnet gives
# Tailscale (its resolvers and split-DNS servers), one per line: an
# address in the tailnet, the LAN, link-local or loopback is left out, and
# a server named by URL (DNS over HTTPS) is not an address and is skipped.
# LMICE_VPN_TS_DNS stands for `tailscale dns status --json` in tests.
tailnet_resolvers() {
	if [ -n "${LMICE_VPN_TS_DNS:-}" ]; then
		cat "$LMICE_VPN_TS_DNS"
	else
		command -v tailscale >/dev/null 2>&1 || return 0
		timeout 5 tailscale dns status --json 2>/dev/null
	fi | grep -o '"Addr": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/' | while read -r a; do
		case "$a" in
		*[!0-9A-Fa-f.:]* | '') continue ;;
		10.* | 127.* | 169.254.* | 192.168.* | 0.*) continue ;;
		172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) continue ;;
		100.6[4-9].* | 100.[7-9][0-9].* | 100.1[01][0-9].* | 100.12[0-7].*) continue ;;
		[Ff][Dd]7[Aa]:115[Cc]:[Aa]1[Ee]0:* | [Ff][CcDd]* | [Ff][Ee][89AaBb]* | ::1) continue ;;
		*.*.*.* | *:*) echo "$a" ;;
		esac
	done | sort -u
}

# table_on: what stays when the interface is gone, so the internet never
# goes the physical way by mistake: unreachable, behind the interface's own
# default route.
table_on() {
	for fam in -4 -6; do
		ip "$fam" route replace unreachable default metric 4096 table "$TABLE"
	done
}

# kernel_on: a reply's reverse-path check reads the packet's mark
# (src_valid_mark), and a TCP connection that came in marked answers
# marked from its first packet (tcp_fwmark_accept): its SYN-ACK is routed
# before any hook could mark it, and would find the VPN's table. The values
# found are kept in STATE and put back by kernel_off.
kernel_on() {
	mkdir -p "$STATE"
	for key in net.ipv4.conf.all.src_valid_mark net.ipv4.tcp_fwmark_accept; do
		[ -e "$STATE/$key" ] || sysctl -n "$key" >"$STATE/$key"
		sysctl -q -w "$key=1"
	done
}

kernel_off() {
	for key in net.ipv4.conf.all.src_valid_mark net.ipv4.tcp_fwmark_accept; do
		[ -s "$STATE/$key" ] || continue
		sysctl -q -w "$key=$(cat "$STATE/$key")" && rm -f "$STATE/$key"
	done
}

table_off() {
	for fam in -4 -6; do
		ip "$fam" route flush table "$TABLE" 2>/dev/null
	done
}

mark_on() {
	nft delete table inet "$NFT" 2>/dev/null
	nft -f - <<EOF
table inet $NFT {
	chain pre {
		type filter hook prerouting priority mangle; policy accept;
		ct state new iifname != { "$iface", "tailscale0", "lo" } fib daddr type local ct mark set ct mark | $MARK
		ct mark & $MARK == $MARK meta mark set meta mark | $MARK
	}
	chain out {
		type route hook output priority mangle; policy accept;
		ct mark & $MARK == $MARK meta mark set meta mark | $MARK
	}
}
EOF
}

mark_off() {
	nft delete table inet "$NFT" 2>/dev/null
	return 0
}

case "$act" in
up)
	kernel_on
	wg set "$iface" fwmark "$MARK"
	mark_on
	table_on
	for fam in -4 -6; do
		# Only a family the interface has an address in goes through it;
		# the other stays unreachable (no leak past the VPN).
		if [ -n "$(ip "$fam" -o addr show dev "$iface" scope global 2>/dev/null)" ]; then
			ip "$fam" route replace default dev "$iface" table "$TABLE"
		fi
	done
	rules_on
	if [ -n "$dns" ] && command -v resolvectl >/dev/null 2>&1; then
		# shellcheck disable=SC2046 # one address per word
		resolvectl dns "$iface" $(printf '%s' "$dns" | tr ',' ' ')
		resolvectl domain "$iface" '~.'
		resolvectl default-route "$iface" true
	fi
	echo "vpn-beside: up $iface"
	;;
down)
	if [ -n "$kill" ]; then
		table_on
		rules_on
		echo "vpn-beside: down $iface, the kill switch holds the internet off"
	else
		rules_off
		table_off
		mark_off
		kernel_off
		echo "vpn-beside: down $iface"
	fi
	;;
guard)
	kernel_on
	table_on
	rules_on
	mark_on
	echo "vpn-beside: guard for $iface"
	;;
clear)
	rules_off
	table_off
	mark_off
	kernel_off
	echo "vpn-beside: cleared $iface"
	;;
*)
	echo "usage: $0 up|down|guard|clear IFACE [--dns ADDR,...] [--kill-switch]" >&2
	exit 2
	;;
esac
