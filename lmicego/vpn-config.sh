#!/bin/sh
# lmice vpn: reads a VPN provider's WireGuard config on standard input.
#
#   facts                      what it holds, one KEY=VALUE a line, never a key:
#                              private_key=1, address=, dns=, allowed_ips=,
#                              endpoint=, hooks= (its own PreUp/PostUp/...),
#                              table= (its own Table), peers=N
#   write HOOK [--kill-switch] the config wg-quick reads: the provider's lines
#                              as they are, but DNS and Table, which lmice's
#                              lines after [Interface] replace (Table = off,
#                              FwMark, PostUp and PreDown run HOOK)
#
# The keys never leave the device: facts prints none, write writes them to
# standard output, which the caller sends to a root-only file.
set -eu
act=${1:-}
case "$act" in
facts)
	exec awk '
	function value(line) { sub(/^[^=]*=[ \t]*/, "", line); sub(/[ \t]+$/, "", line); return line }
	function add(list, v) { return list == "" ? v : list "," v }
	{ sub(/\r$/, "") }
	/^[ \t]*\[/ { section = tolower($0); gsub(/[ \t\[\]]/, "", section); if (section == "peer") peers++; next }
	/^[ \t]*(#|$)/ { next }
	{
		key = tolower($0); sub(/[ \t]*=.*/, "", key); gsub(/[ \t]/, "", key)
		v = value($0); gsub(/[ \t]/, "", v)
		if (section == "interface") {
			if (key == "privatekey" && v != "") private = 1
			else if (key == "address") address = add(address, v)
			else if (key == "dns") dns = add(dns, v)
			else if (key == "table") table = v
			else if (key ~ /^(preup|postup|predown|postdown|saveconfig)$/) hooks = add(hooks, key)
		} else if (section == "peer") {
			if (key == "allowedips") allowed = add(allowed, v)
			else if (key == "endpoint") endpoint = add(endpoint, v)
		}
	}
	END {
		print "private_key=" (private ? 1 : 0)
		print "address=" address
		print "dns=" dns
		print "allowed_ips=" allowed
		print "endpoint=" endpoint
		print "hooks=" hooks
		print "table=" table
		print "peers=" (peers + 0)
	}'
	;;
write)
	hook=${2:-}
	kill=${3:-}
	case "$hook" in
	/*) ;;
	*) echo "usage: $0 write /PATH/TO/HOOK [--kill-switch]" >&2; exit 2 ;;
	esac
	case "$kill" in
	"" | --kill-switch) ;;
	*) echo "unknown option: $kill" >&2; exit 2 ;;
	esac
	exec awk -v hook="$hook" -v kill="$kill" '
	function value(line) { sub(/^[^=]*=[ \t]*/, "", line); sub(/[ \t]+$/, "", line); return line }
	{ sub(/\r$/, "") }
	/^[ \t]*\[/ { section = tolower($0); gsub(/[ \t\[\]]/, "", section) }
	{
		key = tolower($0); sub(/[ \t]*=.*/, "", key); gsub(/[ \t]/, "", key)
		# lmice'"'"'s own lines, when the config is lmice'"'"'s already: written anew,
		# the DNS servers its hook line gave kept.
		if ($0 ~ /^# lmice vpn/) next
		if (section == "interface" && $0 ~ /lmice-vpn-beside/) {
			if (match($0, /--dns [0-9A-Fa-f.:,]+/)) dns = substr($0, RSTART + 6, RLENGTH - 6)
			next
		}
		if (section == "interface" && key == "dns") { v = value($0); gsub(/[ \t]/, "", v); dns = (dns == "" ? v : dns "," v); next }
		if (section == "interface" && (key == "table" || key == "fwmark")) next
		lines[++n] = $0
		if (section == "interface" && $0 ~ /^[ \t]*\[/) at = n
	}
	END {
		for (i = 1; i <= n; i++) {
			print lines[i]
			if (i != at) continue
			print "# lmice vpn (lmice help vpn): no route of wg-quick'"'"'s own; the hook keeps"
			print "# lmice vpn: the tailnet, the LAN, other WireGuard links and incoming"
			print "# lmice vpn: connections beside the VPN. lmice vpn off stops it; this file stays."
			print "Table = off"
			print "FwMark = 0x20000000"
			print "PostUp = " hook " up %i" (dns != "" ? " --dns " dns : "") (kill != "" ? " " kill : "")
			print "PreDown = " hook " down %i" (kill != "" ? " " kill : "")
		}
	}'
	;;
*)
	echo "usage: $0 facts | write HOOK [--kill-switch]" >&2
	exit 2
	;;
esac
