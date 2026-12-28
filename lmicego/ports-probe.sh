export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"
# The root reads go through lmroot (lmiceroot/caller.sh, which ports.go puts
# first): lmice-root where it is installed (ADR 0108), else sudo -n.
if command -v ss >/dev/null 2>&1; then
  lmroot listeners 2>/dev/null | awk '{p=$7; sub(/^users:\(\("/,"",p); sub(/".*/,"",p); print "port="$1"|"$5"|"p}'
elif command -v lsof >/dev/null 2>&1; then
  lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print "port=tcp|"$9"|"$1}'
else
  echo "missing=ss"
fi
# Docker's published ports skip ufw; its DOCKER-USER chain decides.
if [ -n "$lmr" ] && command -v iptables >/dev/null 2>&1; then
  lmroot firewall iptables DOCKER-USER 2>/dev/null | grep -v '^-N ' | sed 's/^/docker_user=/'
  for c in $(lmroot firewall iptables DOCKER-USER 2>/dev/null | sed -n 's/.* -j \([A-Za-z0-9_-]*\)$/\1/p' | grep -v -x 'ACCEPT\|DROP\|RETURN\|REJECT' | sort -u); do
    lmroot firewall iptables "$c" 2>/dev/null | grep -v '^-N ' | sed 's/^/docker_user=/'
  done
  if command -v docker >/dev/null 2>&1; then
    n=$(lmroot firewall ip6tables DOCKER-USER 2>/dev/null | grep -vc '^-N ')
    for c in $(lmroot firewall ip6tables DOCKER-USER 2>/dev/null | sed -n 's/.* -j \([A-Za-z0-9_-]*\)$/\1/p' | grep -v -x 'ACCEPT\|DROP\|RETURN\|REJECT' | sort -u); do
      n=$((n + $(lmroot firewall ip6tables "$c" 2>/dev/null | grep -vc '^-N ')))
    done
    echo "docker_user6=$n"
    # The ports Docker forwards over IPv6 (DNAT in ip6tables' nat table) pass
    # DOCKER-USER; one it does not forward reaches docker-proxy through
    # INPUT, where ufw decides. Nothing when the nat table cannot be read.
    nat=$(lmroot firewall ip6tables-nat 2>/dev/null)
    [ -n "$nat" ] && echo "docker_nat6=$(printf '%s\n' "$nat" | awk '$1 == "-A" && $2 == "DOCKER" && / -j DNAT/ { p = ""; d = ""; for (i = 3; i < NF; i++) { if ($i == "-p") p = $(i + 1); if ($i == "--dport") d = $(i + 1) } if (p != "" && d != "" && !s[d "/" p]++) o = o (o == "" ? "" : ",") d "/" p } END { print o }')"
  fi
fi
# nftables tables of their own (an SSH allowlist, lmice harden): they filter
# before ufw, so a port ufw allows may still be closed.
[ -n "$lmr" ] && command -v nft >/dev/null 2>&1 && lmroot firewall nft-tables 2>/dev/null | awk '{print "nft_table="$2" "$3}' | grep -v ' \(filter\|nat\|mangle\|raw\|security\|ufw\)$'
# Public IPv6 addresses: a listener on [::] is reachable over them. Then
# the global IPv4 addresses: lmice ports outside tries the public ones.
command -v ip >/dev/null 2>&1 && ip -o -6 addr show scope global 2>/dev/null | awk '{print "ipv6="$2" "$4}'
command -v ip >/dev/null 2>&1 && ip -o -4 addr show scope global 2>/dev/null | awk '{print "ipv4="$2" "$4}'
# Each link's state (UP, DOWN, UNKNOWN for a tunnel) and the link of the
# main table's IPv4 default route: ufw's rules bound to a link are judged
# against the link in use (portslinks.go).
command -v ip >/dev/null 2>&1 && ip -o link show 2>/dev/null | awk '{n = $2; sub(/:$/, "", n); sub(/@.*/, "", n); s = "UNKNOWN"; for (i = 3; i < NF; i++) if ($i == "state") { s = $(i + 1); break } print "link=" n " " s " " $3}'
command -v ip >/dev/null 2>&1 && ip -4 route show default table main 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print "default_route=" $(i + 1); exit }}'
# macOS's application firewall, read without root: its state (0 off, 1 on,
# 2 blocking all but essential services), stealth mode, block all, and
# whether signed apps (built-in, downloaded) are let in by themselves.
f=/usr/libexec/ApplicationFirewall/socketfilterfw
if [ -x "$f" ]; then
  signed=$("$f" --getallowsigned 2>/dev/null)
  echo "macos_firewall=$("$f" --getglobalstate 2>/dev/null | sed -n 's/.*(State = \([0-9]*\)).*/\1/p')|$("$f" --getstealthmode 2>/dev/null | sed -n 's/.*stealth mode is \([a-z]*\).*/\1/p')|$("$f" --getblockall 2>/dev/null | sed -n 's/.*block all state set to \([a-z]*\).*/\1/p')|$(printf '%s\n' "$signed" | sed -n 's/.*built-in signed software \([A-Z]*\).*/\1/p')|$(printf '%s\n' "$signed" | sed -n 's/.*downloaded signed software \([A-Z]*\).*/\1/p')"
fi
if command -v ufw >/dev/null 2>&1; then
  st=$(lmroot firewall ufw 2>/dev/null)
  if [ -z "$st" ]; then echo "ufw=present, its state needs sudo to read"; else
  echo "ufw=$(printf '%s\n' "$st" | sed -n 's/^Status: //p')"
  echo "incoming=$(printf '%s\n' "$st" | sed -n 's/^Default: \([a-z]*\) (incoming).*/\1/p')"
  lmroot firewall ufw-rules 2>/dev/null | awk 'NR>4 && NF{print "rule="$0}'
  fi
fi
