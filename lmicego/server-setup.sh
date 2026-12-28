# lmice server and lmice server setup on a Linux server (server.go). Set
# above it by lmice-go: MODE (check, apply, members, member-add,
# member-phone, member-psk, member-psk-confirm, member-move or member-remove), PRIVATE (the private network's interface;
# empty: tailscale0 when it is here, else lmice0 when its file is), DATE
# (for .bak-DATE), and for apply STEPS (admin, updates, harden, docker,
# wireguard, firewall: the approved ones, in that order), ADMIN (the account
# to add), HARDEN_NFT, HARDEN_UNIT (@NFT@ for nft's path), HARDEN_SYSCTL and
# HARDEN_MODPROBE (the harden step's files, lmice harden's own, in base64),
# DOCKER_JSON (daemon.json as lmice-go merged it, in base64), REMOVE (the
# ufw rules that let SSH in from anywhere, one per line as ufw show added
# prints them without "ufw ", chosen by lmice-go), SSH_PORTS (the ports
# sshd listens on, from lmice ssh's read), HUB and WG_PORT (the wireguard
# step's address/prefix and port), WG=1 and WG_ADMINS (the firewall of a
# WireGuard hub: the admin members' addresses). check also takes ADMIN, to
# say whether that account exists. With HEAD set, server-head.sh's
# functions come above this script: check adds the head step's facts and
# apply runs its head-* steps (serverhead.go).
# The member modes (serverwg.go) change the hub's members: MEMBER, ADDR,
# KEY (a public key; member-phone makes its own), PSK (member-add and
# member-phone: yes for a preshared key made here), PSK_GIVEN (member-psk:
# the member's own preshared key, read by lmice from its standard input and
# never printed back; empty: one made here), REVERT (member-psk: seconds
# after which a systemd timer puts the old key back unless the member made
# a handshake with the new one; revert_arm), BLOCK (the member's lines
# in base64, @KEY@ for the key), ADMINFLAG (yes: SSH too), ENDPOINT and
# PHONE_ALLOWED (the phone tunnel AllowedIPs: the hub and the sites it
# reaches), PEER_IPS (the member AllowedIPs on the hub), ROUTES (member-add
# and member-move: route rules to add, "from A to N" or "to N", one per
# line), DROP (member-add, member-remove and member-move: firewall rules to
# remove, one per line), SERVICES_NET and SERVICES (member-add: on a hub
# with sites, the WireGuard network refused the server's own ports and the
# admins' addresses given them), SERVICES_ALL
# (member-remove: yes when the last site leaves, so every member reaches
# the server's own ports again), CT_FORGET (member-add and member-move: conntrack -D
# filters, "-s A", "-d N" or "-s A -d N", one per line: the open
# connections the changed rules no longer allow), CONF and SUM
# (member-remove and member-move: the file as
# lmice-go rewrote it, in base64, and the sha256 of the file it was made
# from). The firewall step also takes WG_ROUTES (the same form as ROUTES:
# every route to a site), WG_DROP (route rules to remove, as DROP),
# WG_FORGET (as CT_FORGET, for WG_DROP), WG_NET (the WireGuard network,
# refused the server's own ports on a hub with sites) and WG_SERVICES_DROP
# (lmice's own rules for the server's own ports of the shape the hub no
# longer holds).
# check prints facts, one KEY=VALUE per line, and changes nothing;
# apply does each approved step, safe to run twice, keeps every file it
# replaces as .bak-DATE and says done=STEP or failed=STEP|WHY. SSH's own
# settings are lmice ssh's read and drop-ins (ssh.go), not this script's.
# shellcheck disable=SC2015,SC2016
LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
echo "as=$(id -un)"
echo "uid=$(id -u)"
# A read-only members read (lmice intrusion, lmice ports kex: lmr_reads=1 and
# caller.sh above this) with lmice-probe.service's fresh snapshot reads the
# hub's root facts there and asks sudo nothing (ADR 0123 part a): the
# file's and the link's from wireguard-confs (lmiceroot/wireguardconfs.go),
# ufw's and iptables' from the firewall reads.
snap=
if [ "$MODE" = members ] && [ "${lmr:-}" = snapshot ] && [ -r "${lmr_snap:-}/wireguard-confs" ]; then
  case "$PRIVATE" in [A-Za-z0-9]*) case "$PRIVATE" in *[!A-Za-z0-9_-]*) ;; *) [ "${#PRIVATE}" -le 15 ] && snap=1 ;; esac ;; esac
fi
if [ -n "$snap" ]; then echo "root=snapshot"
elif $s true 2>/dev/null </dev/null; then echo "root=yes"; else
  echo "root=no"
  # Without root (the fleet's head, setup's head step), members reads the
  # list any account may read: names, roles and addresses, no key.
  l=/etc/linuxmice/${PRIVATE:-lmice0}.members
  if [ "$MODE" = members ] && [ -r "$l" ]; then echo "wg_list=$l"; sed 's/^/wg_conf=/' "$l"; fi
  exit 0
fi
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "os=${ID:-}|${VERSION_ID:-}|${PRETTY_NAME:-}"
fi
command -v apt-get >/dev/null 2>&1 && echo "apt=yes"
# The address lmice came in on (this server's end of the SSH connection).
# shellcheck disable=SC2086
via=$(set -- $SSH_CONNECTION; echo "${3:-}")
[ -n "$via" ] && echo "ssh_via=$via"
# And the address it came from (on a WireGuard hub: an admin member's).
# shellcheck disable=SC2086
from=$(set -- $SSH_CONNECTION; echo "${1:-}")
[ -n "$from" ] && echo "ssh_from=$from"
if [ -z "$PRIVATE" ]; then
  # lmice0 up says so to any account; its file only to root (/etc/wireguard
  # is root's alone), so the head's read without root named tailscale0.
  PRIVATE=tailscale0
  ip link show tailscale0 >/dev/null 2>&1 </dev/null || { { ip link show lmice0 >/dev/null 2>&1 </dev/null || $s test -f /etc/wireguard/lmice0.conf; } && PRIVATE=lmice0; }
fi

# aside FILE: a copy kept as FILE.bak-DATE (FILE.bak-DATE-2, -3, ... when
# that is taken) before FILE is replaced.
aside() {
  $s test -e "$1" || return 0
  b="$1.bak-$DATE"; n=2
  while $s test -e "$b"; do b="$1.bak-$DATE-$n"; n=$((n + 1)); done
  # A copy that could not be written whole (a full disk) is never left as
  # if it were one.
  $s cp -p "$1" "$b" </dev/null || { $s rm -f "$b" </dev/null; return 1; }
  echo "aside=$1|$b"
}
# has_rule RULE: ufw holds exactly RULE (as ufw show added prints it, its
# comment left out), in $added.
has_rule() {
  printf '%s\n' "$added" | sed "s/ comment '.*'\$//" | grep -qxF -- "ufw $1"
}
# fw_here: the firewall step was here (its refusal of SSH to members, or
# the members' rule of a hub without sites), in $added.
fw_here() {
  has_rule "allow in on $PRIVATE" || printf '%s\n' "$added" | grep -q "^ufw deny in on $PRIVATE to any port [0-9]* proto tcp"
}
# add_services NET ADDRS: on a hub with sites the server's own ports are the
# admins' alone (people reach the sites): the refusal from the WireGuard
# network NET first in ufw's list, so a rule added later on PRIVATE (lmice
# https's port) comes after it, and each admin's rule above it (moved
# there when the refusal is new). IPv4 alone, as every member's address is.
add_services() {
  case "$1" in ''|*[!0-9./]*) echo "error=not a network: $1"; return 1 ;; esac
  fresh=
  if ! has_rule "deny in on $PRIVATE from $1"; then
    $s ufw insert 1 deny in on "$PRIVATE" from "$1" comment 'lmice: on a hub with sites only admins reach the server' >/dev/null </dev/null || { echo "error=ufw did not take the refusal of the server's ports to $1"; return 1; }
    echo "rule=deny in on $PRIVATE from $1"
    fresh=yes
  fi
  for a in $2; do
    case "$a" in *[!0-9.]*) echo "error=not an address: $a"; return 1 ;; esac
    if has_rule "allow in on $PRIVATE from $a"; then
      [ -n "$fresh" ] || continue
      $s ufw --force delete allow in on "$PRIVATE" from "$a" >/dev/null </dev/null || { echo "error=ufw did not move the server's ports for $a above the refusal"; return 1; }
    fi
    $s ufw insert 1 allow in on "$PRIVATE" from "$a" comment 'lmice: an admin member reaches the server services' >/dev/null </dev/null || { echo "error=ufw did not take the server's ports for $a"; return 1; }
    echo "rule=allow in on $PRIVATE from $a"
  done
}
# add_routes LINES: each "from A to N" or "to N" as a route rule on PRIVATE
# to PRIVATE, appended (after the sites' refusals, which go first), unless
# ufw holds it; prints rule= for each, error= and returns 1 on a refusal.
add_routes() {
  old_ifs=$IFS; IFS='
'
  for r in $1; do
    IFS=$old_ifs
    case "$r" in "from "*" to "*|"to "*) ;; *) echo "error=not a route: $r"; return 1 ;; esac
    case "$r" in *[!a-z0-9\ ./]*) echo "error=not a route: $r"; return 1 ;; esac
    has_rule "route allow in on $PRIVATE out on $PRIVATE $r" && continue
    # shellcheck disable=SC2086
    $s ufw route allow in on "$PRIVATE" out on "$PRIVATE" $r comment 'lmice: a person reaches a site' >/dev/null </dev/null || { echo "error=ufw did not take the route $r"; return 1; }
    echo "rule=route allow in on $PRIVATE out on $PRIVATE $r"
  done
  IFS=$old_ifs
}
# drop_rules LINES: each rule (as ufw show added prints it, without "ufw ")
# deleted from ufw.
drop_rules() {
  old_ifs=$IFS; IFS='
'
  for rule in $1; do
    IFS=$old_ifs
    case "$rule" in *[!A-Za-z0-9\ ./_-]*) echo "error=a rule that cannot be removed safely: $rule"; continue ;; esac
    # A route rule is deleted as ufw route delete RULE.
    case "$rule" in route\ *) del="route delete ${rule#route }" ;; *) del="delete $rule" ;; esac
    # shellcheck disable=SC2086
    if $s ufw --force $del >/dev/null 2>&1 </dev/null; then echo "removed=ufw $rule"; else echo "error=ufw did not remove: ufw $rule"; fi
  done
  IFS=$old_ifs
}
# ct_forget LINES: the connection tracking entries each "-s A", "-d N" or
# "-s A -d N" matches, deleted, so an open connection the changed rules no
# longer allow ends now (ufw's before.rules and lmice-forward accept an
# established one ahead of the route rules). conntrack is installed when it
# is not here (as qrencode is); when that fails it says so (warn=), never
# silently.
ct_forget() {
  [ -n "$1" ] || return 0
  if ! command -v conntrack >/dev/null 2>&1; then
    if apt_install conntrack; then echo "installed=conntrack"; else
      echo "warn=conntrack is not here (apt-get install conntrack failed), so open connections the old rules allowed stay up until they close: sudo apt install conntrack, then lmice server setup -y"
      return 0
    fi
  fi
  old_ifs=$IFS; IFS='
'
  for c in $1; do
    IFS=$old_ifs
    case "$c" in "-s "*|"-d "*) ;; *) echo "error=not a connection filter: $c"; continue ;; esac
    case "$c" in *[!a-z0-9\ ./-]*) echo "error=not a connection filter: $c"; continue ;; esac
    # conntrack exits 1 when nothing matched; its count is on stderr.
    # shellcheck disable=SC2086
    n=$($s conntrack -D $c 2>&1 >/dev/null </dev/null | sed -n 's/.* \([0-9][0-9]*\) flow entries.*/\1/p')
    echo "forgot=${n:-0}|$c"
  done
  IFS=$old_ifs
}
# The hub's own iptables rules (lmice-go writes them, WG_RULES in base64):
# lmice-forward, which every ICMP packet forwarded from PRIVATE passes
# (ufw's before.rules accepts ping ahead of its route rules),
# lmice-docker, which Docker's published ports pass (Docker's DNAT goes
# around ufw's own rules), and lmice-out, which what the hub itself sends
# out on PRIVATE passes (only the head starts a connection to a site, to
# its own address's SSH; root none). WG_POSTUP (lmice-go's serverWGPostUp, set above
# the script) loads them whenever PRIVATE starts; wg_rules_load loads them
# now.
wg_rules_load() {
  r=/etc/wireguard/$PRIVATE.rules
  $s iptables-restore -n "$r" </dev/null || return 1
  $s iptables -C FORWARD -i "$PRIVATE" -p icmp -j lmice-forward 2>/dev/null </dev/null || $s iptables -I FORWARD 1 -i "$PRIVATE" -p icmp -j lmice-forward </dev/null || return 1
  $s iptables -C OUTPUT -o "$PRIVATE" -j lmice-out 2>/dev/null </dev/null || $s iptables -I OUTPUT 1 -o "$PRIVATE" -j lmice-out </dev/null || return 1
  # DOCKER-USER even before Docker is here: Docker keeps a chain it finds,
  # so a Docker installed later starts behind lmice-docker.
  $s iptables -N DOCKER-USER 2>/dev/null </dev/null
  $s iptables -C DOCKER-USER -j lmice-docker 2>/dev/null </dev/null || $s iptables -I DOCKER-USER 1 -j lmice-docker </dev/null || return 1
}
# wg_rules_write: WG_RULES into /etc/wireguard/PRIVATE.rules when it says
# something else (checked by iptables-restore --test first), loaded now.
wg_rules_write() {
  r=/etc/wireguard/$PRIVATE.rules
  [ -n "$WG_RULES" ] || return 0
  printf '%s' "$WG_RULES" | base64 -d | $s tee "$r.new" >/dev/null || return 1
  $s iptables-restore --test -n "$r.new" </dev/null >/dev/null 2>&1 || { $s rm -f "$r.new"; echo "error=iptables-restore --test refused the hub's rules"; return 1; }
  if $s cmp -s "$r.new" "$r" </dev/null; then
    $s rm -f "$r.new"
  else
    aside "$r"
    $s chmod 600 "$r.new" && $s mv -f "$r.new" "$r" && echo "wrote=$r"
  fi
  wg_rules_load
}
# The hub's members as the head's account may read them without root (a
# head without sudo, micedale's reach): the hub file's comments, sections,
# Address, ListenPort
# and AllowedIPs lines, never a line that names a key or a PostUp; and per
# live [Peer] a line "Preshared = yes" or "no", whether it has a preshared
# key (lmice ports kex reads it on a head without root), never the key.
# members_list_awk prints them; a peer's Preshared line comes at the start
# of the next section (after the next member's comment), still in its own.
members_list_awk='
function flush() { if (peer) print "Preshared = " (p ? "yes" : "no"); peer = 0; p = 0 }
{ l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t\r]+$/, "", l); t = tolower(l) }
t ~ /^\[/ { flush(); peer = (t == "[peer]") }
t ~ /^presharedkey[ \t]*=/ { p = 1; next }
t ~ /key|postup|postdown/ { next }
t ~ /^(#|\[(interface|peer)\]|address[ \t]*=|listenport[ \t]*=|allowedips[ \t]*=)/ { print }
END { flush() }'
wg_members_text() {
  printf '# lmice server: the members of %s (names, roles, addresses and whether each has a preshared key; no key), from /etc/wireguard/%s.conf.\n' "$PRIVATE" "$PRIVATE"
  $s awk "$members_list_awk" "/etc/wireguard/$PRIVATE.conf" </dev/null
}
# wg_members_group: the group of the account lmice runs as on the head
# (HEAD, else the one /etc/linuxmice/head names), the one account besides
# root that reads the members list; nothing when there is none.
wg_members_group() {
  wm_a=${HEAD:-}
  [ -n "$wm_a" ] || wm_a=$($s head -n 1 /etc/linuxmice/head 2>/dev/null </dev/null)
  case "$wm_a" in ''|root|*[!a-z0-9_-]*) return 0 ;; esac
  wm_g=$(id -gn "$wm_a" 2>/dev/null </dev/null) || return 0
  case "$wm_g" in ''|root|*[!a-z0-9_-]*) return 0 ;; esac
  printf '%s\n' "$wm_g"
}
# wg_members_write: /etc/linuxmice/PRIVATE.members when the hub file is
# there and the list says something else or has other rights: root:GROUP
# 0640, GROUP the head account's (wg_members_group), as the list says which
# members have no preshared key; root:root 0644 on a hub with no head.
wg_members_write() {
  l=/etc/linuxmice/$PRIVATE.members
  $s test -f "/etc/wireguard/$PRIVATE.conf" || return 0
  new=$(wg_members_text) || return 1
  wm_grp=$(wg_members_group); wm_mode=640
  [ -n "$wm_grp" ] || { wm_grp=root; wm_mode=644; }
  [ "$new" = "$($s cat "$l" 2>/dev/null </dev/null)" ] && [ "$($s stat -c '%a %U:%G' "$l" 2>/dev/null </dev/null)" = "$wm_mode root:$wm_grp" ] && return 0
  $s install -d -m 755 -o root -g root /etc/linuxmice </dev/null || return 1
  printf '%s\n' "$new" | $s tee "$l.new" >/dev/null && $s chown "root:$wm_grp" "$l.new" && $s chmod "$wm_mode" "$l.new" && $s mv -f "$l.new" "$l" || { $s rm -f "$l.new"; return 1; }
  echo "wrote=$l"
}
fail() { echo "failed=$1|$2"; }
# A member's preshared key (WireGuard's PresharedKey, the post-quantum
# layer) is a line in its [Peer] section of the hub's file, as wg-quick
# reads it; lmice-go never reads one. psk_list_awk prints the public key of
# each live [Peer] that has one. psk_keep_awk reads the hub's file, then
# the file as lmice-go rewrote it (without key lines), and prints the
# rewrite with each live member's PresharedKey line back under its
# PublicKey. psk_put_awk reads a file holding a new preshared key, then the
# hub's file, and prints the hub's file with that key in the live [Peer]
# whose PublicKey is k, in place of any it had (an empty line: no key, the
# line taken out). psk_get_awk prints the key of the live [Peer] whose
# PublicKey is k, an empty line when it has none (members psk's way back).
psk_list_awk='
function flush() { if (k != "" && p) print k; k = ""; p = 0 }
{ l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t\r]+$/, "", l) }
l ~ /^\[/ { flush(); next }
tolower(l) ~ /^publickey[ \t]*=/ { k = l; sub(/^[^=]*=[ \t]*/, "", k) }
tolower(l) ~ /^presharedkey[ \t]*=/ { p = 1 }
END { flush() }'
psk_keep_awk='
function flush() { if (k != "" && v != "") psk[k] = v; k = ""; v = "" }
{ l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t\r]+$/, "", l) }
FNR == NR {
  if (l ~ /^\[/) flush()
  else if (tolower(l) ~ /^publickey[ \t]*=/) { k = l; sub(/^[^=]*=[ \t]*/, "", k) }
  else if (tolower(l) ~ /^presharedkey[ \t]*=/) { v = l; sub(/^[^=]*=[ \t]*/, "", v) }
  next
}
!second { flush(); second = 1 }
tolower(l) ~ /^presharedkey[ \t]*=/ { next }
{ print }
tolower(l) ~ /^publickey[ \t]*=/ { x = l; sub(/^[^=]*=[ \t]*/, "", x); if (x in psk) print "PresharedKey = " psk[x] }'
psk_put_awk='
function flush(   i, t) {
  for (i = 1; i <= n; i++) {
    t = s[i]; sub(/^[ \t]+/, "", t)
    if (at && tolower(t) ~ /^presharedkey[ \t]*=/) continue
    print s[i]
    if (i == at && p != "") print "PresharedKey = " p
  }
  n = 0; at = 0
}
FNR == NR { p = $0; next }
{ l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t\r]+$/, "", l) }
l ~ /^\[/ { flush() }
{ s[++n] = $0 }
tolower(l) ~ /^publickey[ \t]*=/ { x = l; sub(/^[^=]*=[ \t]*/, "", x); if (x == k) { at = n; done = 1 } }
END { flush(); exit !done }'
psk_get_awk='
function flush() { if (key == k && !done) { print v; done = 1 } key = ""; v = "" }
{ l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t\r]+$/, "", l) }
l ~ /^\[/ { flush(); next }
tolower(l) ~ /^publickey[ \t]*=/ { key = l; sub(/^[^=]*=[ \t]*/, "", key) }
tolower(l) ~ /^presharedkey[ \t]*=/ { v = l; sub(/^[^=]*=[ \t]*/, "", v) }
END { flush(); exit !done }'
# The way back of members psk --revert-after (REVERT, seconds): the
# member's preshared key as it was (an empty line for none) kept in
# /etc/wireguard/.lmice-revert/PRIVATE.MEMBER.old (root's alone, as
# /etc/wireguard is), the script revert_body below beside it, and a
# transient systemd timer (systemd-run --on-active) that runs it once. The
# script keeps the new key when the member made a handshake after the
# change (wg show's latest handshake later than PRIVATE.MEMBER.at, written
# once the key is live: with another key no handshake succeeds), and
# otherwise puts the old one back, in the hub's file and live. members psk
# NAME --confirm stops the timer once the member's handshake is seen. A
# second run before then keeps the first one's old key, so the way back is
# always to the state before either; its new timer replaces the old one.
# A kept old key with no timer waiting is stale (systemd-run's timers do
# not outlive a reboot of the hub): the next run replaces it (revert_arm),
# as the member may no longer have it. The script and --confirm take the
# lock PRIVATE.MEMBER.lock in turn, so at the deadline one of them decides
# and the other sees what it did: PRIVATE.MEMBER.done says kept or
# reverted.
revert_body='
set -u
umask 077
d=/etc/wireguard/.lmice-revert; rv=$d/$PRIVATE.$MEMBER; c=/etc/wireguard/$PRIVATE.conf
exec 9>>"$rv.lock"
flock -w 60 9 || { logger -t lmice "members psk: $MEMBER on $PRIVATE: the lock $rv.lock was held for a minute: nothing was changed"; exit 1; }
[ -f "$rv.old" ] || { rm -f "$rv.at" "$rv.sh"; exit 0; }
at=$(cat "$rv.at" 2>/dev/null)
hs=$(wg show "$PRIVATE" latest-handshakes 2>/dev/null | awk -v k="$KEY" "\$1 == k { print \$2 }")
case "$at" in ""|*[!0-9]*) at= ;; esac
case "$hs" in ""|*[!0-9]*) hs=0 ;; esac
if [ -n "$at" ] && [ "$hs" -gt "$at" ]; then
  logger -t lmice "members psk: $MEMBER made a handshake with its new preshared key on $PRIVATE; kept"
  echo "kept $(date +%s)" >"$rv.done"
  rm -f "$rv.old" "$rv.at" "$rv.sh"
  exit 0
fi
cp -p "$c" "$c.bak-revert-$(date +%Y-%m-%d-%H%M%S)" || exit 1
# These copies are this script'"'"'s own, one per revert, each with the
# hub'"'"'s private key and every member'"'"'s preshared key: the 5 newest
# stay, older ones go (their names sort by time). The .bak-DATE copies
# aside() keeps of every file lmice replaces stay as they are: they are
# the way back of each change, and lmice removes none of them.
ls -1d "$c".bak-revert-* 2>/dev/null | sort -r | tail -n +6 | while IFS= read -r f; do rm -f -- "$f"; done
if ! { awk -v k="$KEY" "$put" "$rv.old" "$c" >"$c.new" && chmod 600 "$c.new" && mv -f "$c.new" "$c"; }; then
  rm -f "$c.new"
  logger -t lmice "members psk: $MEMBER on $PRIVATE: its preshared key from before did not go back into $c (kept in $rv.old)"
  exit 1
fi
if ip link show "$PRIVATE" >/dev/null 2>&1; then
  if [ -n "$(cat "$rv.old")" ]; then wg set "$PRIVATE" peer "$KEY" preshared-key "$rv.old"; else wg set "$PRIVATE" peer "$KEY" preshared-key /dev/null; fi
fi
echo "reverted $(date +%s)" >"$rv.done"
rm -f "$rv.old" "$rv.at" "$rv.sh"
logger -t lmice "members psk: no handshake with $MEMBER'"'"'s new preshared key on $PRIVATE in time: the one from before is back"
'
# revert_arm: the way back, before the change; rv names its files.
revert_arm() {
  case "${REVERT:-}" in ''|*[!0-9]*) return 1 ;; esac
  rd=/etc/wireguard/.lmice-revert; rv=$rd/$PRIVATE.$MEMBER
  $s install -d -m 700 -o root -g root "$rd" </dev/null || return 1
  # Whether an earlier run's timer still waits is read first; then its
  # timers stop, so none fires during this change, and the lock is taken
  # once, so a revert script already running ends before anything here is
  # read (the script and --confirm hold it while they decide).
  live=no
  if revert_live; then live=yes; fi
  revert_stop
  $s flock -w 60 "$rv.lock" true </dev/null || return 1
  # A kept old key whose timer no longer waited is stale (a reboot ended
  # it): it is never reverted to, the key the member has now is.
  if $s test -f "$rv.old" </dev/null && [ "$live" = no ]; then
    $s rm -f "$rv.old" "$rv.at" </dev/null || return 1
    echo "revert_stale=$MEMBER"
  fi
  if ! $s test -f "$rv.old" </dev/null; then
    old=$($s awk -v k="$KEY" "$psk_get_awk" "$c" </dev/null) || return 1
    printf '%s\n' "$old" | $s tee "$rv.new" >/dev/null && $s chmod 600 "$rv.new" </dev/null && $s mv -f "$rv.new" "$rv.old" </dev/null || { old=; $s rm -f "$rv.new" </dev/null; return 1; }
    old=
  fi
  $s rm -f "$rv.at" "$rv.done" </dev/null
  { printf '#!/bin/sh\n# lmice server members psk --revert-after: %s'"'"'s preshared key on %s back unless a handshake with the new one came.\n' "$MEMBER" "$PRIVATE"
    printf "PRIVATE='%s' MEMBER='%s' KEY='%s'\nput='%s'\n%s\n" "$PRIVATE" "$MEMBER" "$KEY" "$psk_put_awk" "$revert_body"
  } | $s tee "$rv.sh" >/dev/null && $s chmod 700 "$rv.sh" </dev/null || return 1
  u=lmice-psk-revert-$PRIVATE-$MEMBER-$(date +%s)
  $s systemd-run --quiet --collect --unit="$u" --description="lmice: $MEMBER's preshared key on $PRIVATE back unless a handshake with the new one came" --on-active="$REVERT" /bin/sh "$rv.sh" </dev/null >/dev/null || return 1
  revert_stop "$u.timer"
  echo "revert=$u|$REVERT"
}
# revert_units_awk: of systemctl list-units' lines, this member's revert
# timers (p is lmice-psk-revert-PRIVATE-MEMBER-), each with its state
# (ACTIVE SUB): the name exactly p, the seconds and .timer, so member pc's
# never takes pc-2's (lmice-psk-revert-lmice0-pc-2-1765000000.timer).
revert_units_awk='index($1, p) == 1 && substr($1, length(p) + 1) ~ /^[0-9]+\.timer$/ { print $1, $3, $4 }'
revert_units() {
  $s systemctl list-units --all --plain --no-legend "lmice-psk-revert-$PRIVATE-$MEMBER-*.timer" </dev/null | awk -v p="lmice-psk-revert-$PRIVATE-$MEMBER-" "$revert_units_awk"
}
# revert_stop [KEEP]: stops this member's revert timers but KEEP.
revert_stop() {
  for t in $(revert_units | awk '{ print $1 }'); do
    [ "$t" = "${1:-}" ] || $s systemctl stop "$t" </dev/null
  done
}
# revert_live: a revert timer of this member's waits or runs.
revert_live() {
  revert_units | awk '$2 == "active" && ($3 == "waiting" || $3 == "running") { f = 1 } END { exit !f }'
}
# psk_new: a new preshared key, made here by wg genpsk, in $psk and in a
# root-only file $pskf (wg set reads it from there); psk_drop removes the
# file. The key passes no command line.
psk_new() {
  if [ -n "${PSK_GIVEN:-}" ]; then psk=$PSK_GIVEN; else psk=$(wg genpsk); fi
  # A key: 44 characters of base64, the last =.
  case "$psk" in *[!A-Za-z0-9+/=]*|*[!=]) psk=; return 1 ;; esac
  [ ${#psk} -eq 44 ] || { psk=; return 1; }
  pskf=$($s mktemp "/etc/wireguard/.$PRIVATE.psk.XXXXXX" </dev/null) || { psk=; return 1; }
  printf '%s\n' "$psk" | $s tee "$pskf" >/dev/null || { psk_drop; return 1; }
}
psk_drop() {
  [ -z "${pskf:-}" ] || $s rm -f "$pskf" </dev/null
  pskf=
}
# What lmice harden reads (lmicego/hardennet.go, ADR 0101):
# the IPv4 options and IPv6 fragments tables and their boot unit, multipath
# TCP, and whether SCTP can load.
harden_facts() {
  if ! command -v nft >/dev/null 2>&1; then echo "harden_options=no-nft"
  elif $s nft list table ip lmice_harden >/dev/null 2>&1 </dev/null; then echo "harden_options=on"
  else echo "harden_options=off"; fi
  if command -v nft >/dev/null 2>&1 && $s nft list table ip6 lmice_harden6 >/dev/null 2>&1 </dev/null; then echo "harden_fragments=on"
  else echo "harden_fragments=off"; fi
  echo "harden_boot=$(systemctl is-enabled lmice-harden.service 2>/dev/null </dev/null)"
  echo "mptcp=$(sysctl -n net.mptcp.enabled 2>/dev/null </dev/null || echo absent)"
  if grep -qs '/sctp\.ko' "/lib/modules/$(uname -r)/modules.builtin"; then echo "sctp=builtin"
  elif [ -d /sys/module/sctp ]; then echo "sctp=loaded"
  elif modprobe -n -v sctp 2>/dev/null </dev/null | grep -q '^install /bin/false'; then echo "sctp=blocked"
  elif modprobe -n sctp >/dev/null 2>&1 </dev/null; then echo "sctp=loadable"
  else echo "sctp=absent"; fi
}
# surface_record: after a change of lmice's to who may log in or
# become root, the record lmice intrusion compares the probe's snapshot with
# on a fleet's head (lmice-root's login-surface verb, as root): only where
# the record is there, or with surface_new=1 (head-watch makes it).
# lmice-go sends this function with its other root scripts too (ssh.go).
# SURFACE_PROBE and SURFACE_RECORD (tests only) stand in for the paths.
surface_record() {
  p=${SURFACE_PROBE:-/usr/libexec/linuxmice/lmice-probe}
  [ "${surface_new:-}" = 1 ] || [ -f "${SURFACE_RECORD:-/etc/linuxmice/login-surface}" ] || return 0
  [ -x "$p" ] || { echo "surface=no-probe"; return 0; }
  if $s "$p" login-surface record >/dev/null 2>&1 </dev/null; then echo "surface=recorded"; else echo "surface=not-recorded"; fi
}
apt_install() {
  # A new server's first unattended-upgrades run holds dpkg's lock: wait for it.
  $s env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -q "$@" >/dev/null 2>&1 </dev/null && return 0
  $s env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 update -q >/dev/null 2>&1 </dev/null
  $s env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -q "$@" >/dev/null 2>&1 </dev/null
}
# The private interface's addresses, one per line.
private_addrs() {
  ip -o addr show dev "$PRIVATE" 2>/dev/null </dev/null | awk '{ sub("/.*", "", $4); print $4 }'
}
# The interfaces the default routes leave by.
public_if() {
  echo "public_if=$( { ip route show default; ip -6 route show default; } 2>/dev/null </dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }' | sort -u | tr '\n' ' ')"
}
# ufw's state and its rules in their order (ufw show added keeps it).
ufw_facts() {
  if command -v ufw >/dev/null 2>&1; then
    if [ -n "$snap" ]; then st=$(lmroot firewall ufw 2>/dev/null); else st=$($s ufw status verbose 2>/dev/null </dev/null); fi
    case "$st" in *"Status: active"*) echo "ufw=active" ;; *) echo "ufw=inactive" ;; esac
    printf '%s\n' "$st" | sed -n 's/^Default: \([a-z]*\) (incoming).*/ufw_default=\1/p'
    printf '%s\n' "$st" | sed -n 's/^Default: .* \([a-z]*\) (routed).*/ufw_routed=\1/p'
    if [ -n "$snap" ]; then lmroot firewall ufw-added 2>/dev/null; else $s ufw show added 2>/dev/null </dev/null; fi | sed -n 's/^\(ufw .*\)/ufw_rule=\1/p'
    echo "ufw_ipv6=$(sed -n 's/^IPV6=//p' /etc/default/ufw 2>/dev/null | tr -d '"' | tail -n 1)"
  else
    echo "ufw=missing"
  fi
}
# The hub of the server's own WireGuard network (a PRIVATE other than
# tailscale0): its file without key lines (lmice net's format), its running
# peers, and the address members reach it at.
wg_facts() {
  c=/etc/wireguard/$PRIVATE.conf
  command -v wg >/dev/null 2>&1 && echo "wg_tools=yes"
  if [ -d /run/systemd/system ]; then
    echo "wg_unit=$(systemctl is-enabled "wg-quick@$PRIVATE" 2>/dev/null </dev/null)"
  fi
  if [ -n "$snap" ]; then
    # wg_file, wg_secret, wg_conf, wg_psk, wg_sum, wg_pub, wg_live and
    # wg_rules, as the lines below print them, from the snapshot.
    sed -n "s/^$PRIVATE //p" "${lmr_snap:-}/wireguard-confs"
    command -v wg >/dev/null 2>&1 && ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null && echo "wg_up=yes"
    fw=$(lmroot firewall iptables 2>/dev/null)
    echo "wg_rules_live=$(printf '%s\n' "$fw" | grep -cE '^-A lmice-(forward|docker|out) ')"
    printf '%s\n' "$fw" | grep -qxF -- "-A FORWARD -i $PRIVATE -p icmp -j lmice-forward" && echo "wg_fwd_jump=yes"
    printf '%s\n' "$fw" | grep -qxF -- "-A OUTPUT -o $PRIVATE -j lmice-out" && echo "wg_out_jump=yes"
  else
    if $s test -f "$c"; then
      echo "wg_file=yes"
      $s grep -qiE '^[[:space:]]*PrivateKey' "$c" </dev/null && echo "wg_secret=yes"
      $s grep -viE '^[[:space:]]*(PrivateKey|PresharedKey)' "$c" </dev/null | sed 's/^/wg_conf=/'
      $s awk "$psk_list_awk" "$c" </dev/null | sed 's/^/wg_psk=/'
      echo "wg_sum=$($s sha256sum "$c" </dev/null | cut -d' ' -f1)"
    fi
    if command -v wg >/dev/null 2>&1; then
      if ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null; then
        echo "wg_up=yes"
        echo "wg_pub=$($s wg show "$PRIVATE" public-key 2>/dev/null </dev/null)"
        $s wg show "$PRIVATE" dump 2>/dev/null </dev/null | tail -n +2 | awk -F '\t' '{ print "wg_live=" $1 "|" $3 "|" $4 "|" $5 "|" $6 "|" $7 }'
      elif $s test -s "/etc/wireguard/$PRIVATE.key"; then
        echo "wg_pub=$($s sh -c 'wg pubkey < "$1"' sh "/etc/wireguard/$PRIVATE.key" </dev/null)"
      fi
    fi
    $s test -f "/etc/wireguard/$PRIVATE.rules" && $s sed 's/^/wg_rules=/' "/etc/wireguard/$PRIVATE.rules" </dev/null
    echo "wg_rules_live=$( { $s iptables -S lmice-forward; $s iptables -S lmice-docker; $s iptables -S lmice-out; } 2>/dev/null </dev/null | grep -c '^-A')"
    $s iptables -C FORWARD -i "$PRIVATE" -p icmp -j lmice-forward 2>/dev/null </dev/null && echo "wg_fwd_jump=yes"
    $s iptables -C OUTPUT -o "$PRIVATE" -j lmice-out 2>/dev/null </dev/null && echo "wg_out_jump=yes"
  fi
  # The fleet's head (setup's head step records it), when its account is here.
  hd=$(head -n 1 /etc/linuxmice/head 2>/dev/null)
  # And its fleet key's public half, which a site's read-only account lets
  # in (lmice server site): "ssh-ed25519 KEY", its comment left out.
  case "$hd" in ''|root|*[!a-z0-9_-]*) ;; *) id -u "$hd" >/dev/null 2>&1 </dev/null && {
    echo "wg_head=$hd"
    hh=$(getent passwd "$hd" | cut -d: -f6)
    [ -z "$hh" ] || $s awk 'NR == 1 && $1 == "ssh-ed25519" { print "wg_head_key=" $1 " " $2 }' "$hh/.local/state/linuxmice/fleet/id_ed25519.pub" 2>/dev/null </dev/null
  } ;; esac
  command -v conntrack >/dev/null 2>&1 && echo "conntrack=yes"
  if [ -n "$snap" ]; then
    if printf '%s\n' "$fw" | grep -qxF -- "-N DOCKER-USER"; then
      if printf '%s\n' "$fw" | grep -qxF -- "-A DOCKER-USER -j lmice-docker"; then echo "docker_user=jump"; else echo "docker_user=chain"; fi
    else
      echo "docker_user=none"
    fi
  elif $s iptables -n -L DOCKER-USER >/dev/null 2>&1 </dev/null; then
    if $s iptables -C DOCKER-USER -j lmice-docker 2>/dev/null </dev/null; then echo "docker_user=jump"; else echo "docker_user=chain"; fi
  else
    echo "docker_user=none"
  fi
  # The server's own IPv4 networks (its addresses' and its routes', not
  # PRIVATE's), which neither the WireGuard network nor a site's may overlap.
  ip -4 -o addr show 2>/dev/null </dev/null | awk -v p="$PRIVATE" '$2 != p { print "net4=" $4 "|" $2 }'
  ip -4 route show 2>/dev/null </dev/null | awk -v p="$PRIVATE" '$1 != "default" { d = ""; for (i = 1; i < NF; i++) if ($i == "dev") d = $(i + 1); if (d != p) print "net4=" $1 "|" d }'
  echo "now=$(date +%s)"
  echo "public_addr=$(ip -4 route get 1.1.1.1 2>/dev/null </dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1) }' | head -n 1)"
  echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
}

if [ "$MODE" = check ]; then
  if [ -n "$PRIVATE" ] && ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null; then
    echo "private=$PRIVATE|$(private_addrs | tr '\n' ' ')"
  else
    echo "private=$PRIVATE|missing"
  fi
  # A firewall rule that accepts everything on it already (Tailscale's own
  # ts-input chain does), and the interfaces the default routes leave by.
  $s iptables -S 2>/dev/null </dev/null | grep -qE -- "-i $PRIVATE -j ACCEPT\$" && echo "private_accept=yes"
  $s iptables -S 2>/dev/null </dev/null | grep -qE -- "--dport 41641 -j ACCEPT\$" && echo "tailscale_port=open"
  # The server's own node in Tailscale (its tags and key expiry), for the
  # private-network step.
  if [ "$PRIVATE" = tailscale0 ] && command -v tailscale >/dev/null 2>&1; then
    ts=$(tailscale status --json --peers=false 2>/dev/null </dev/null | base64 -w0)
    if [ -n "$ts" ]; then echo "tailscale_json=$ts"; fi
  fi
  # The --admin account, when it exists already: its uid and shell.
  case "$ADMIN" in ''|*[!a-z0-9_-]*) ;; *)
    acct=$(getent passwd "$ADMIN" 2>/dev/null | awk -F: '{ print $3 "|" $7 }')
    if [ -n "$acct" ]; then echo "account=$acct"; fi ;;
  esac
  public_if
  # Accounts other than root with sudo (the sudo, admin or wheel group, or
  # a rule in /etc/sudoers.d), each with its count of SSH keys.
  admins=$( { for g in sudo admin wheel; do getent group "$g" 2>/dev/null | cut -d: -f4 | tr ',' '\n'; done
    $s sh -c 'cat /etc/sudoers.d/* 2>/dev/null' </dev/null | awk '$1 !~ /^[#%@]/ && $1 !~ /^Defaults/ && $2 ~ /^ALL=/ { print $1 }'; } | sort -u)
  for a in $admins; do
    [ "$a" = root ] && continue
    h=$(getent passwd "$a" | cut -d: -f6)
    [ -n "$h" ] || continue
    k=$($s sh -c 'grep -cE "^[^#]*(ssh-|ecdsa-|sk-)" "$1" 2>/dev/null' sh "$h/.ssh/authorized_keys" </dev/null)
    # Or root's file for it, where the head step moves sshd's reading.
    k2=$($s sh -c 'grep -cE "^[^#]*(ssh-|ecdsa-|sk-)" "$1" 2>/dev/null' sh "/etc/ssh/authorized_keys/$a" </dev/null)
    [ "${k2:-0}" -gt "${k:-0}" ] && k=$k2
    echo "admin=$a|${k:-0}"
  done
  ufw_facts
  [ "$PRIVATE" = tailscale0 ] || wg_facts
  if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed'; then
    if apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | grep -q '"1"'; then echo "upgrades=on"; else echo "upgrades=off"; fi
    apt-config dump 2>/dev/null | grep -E 'Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)' | grep -q -- '-security\|Security' && echo "upgrades_security=yes"
  else
    echo "upgrades=missing"
  fi
  [ -e /var/run/reboot-required ] && echo "reboot=$(date -r /var/run/reboot-required +%Y-%m-%d)"
  harden_facts
  if command -v docker >/dev/null 2>&1; then
    if $s docker info >/dev/null 2>&1 </dev/null; then
      echo "docker=active"
      echo "docker_live=$($s docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null </dev/null)"
      # Docker's firewall backend (nftables has no DOCKER-USER): docker info
      # names it from 28.2, the running dockerd's flag before that.
      echo "docker_fw=$($s docker info --format '{{with .FirewallBackend}}{{.Driver}}{{end}}' 2>/dev/null </dev/null)"
      pgrep -ax dockerd 2>/dev/null | grep -Eq -- '--firewall-backend[= ]nftables' && echo "docker_flag=nftables"
      # Every published port (Docker's DNAT passes ufw); lmice-go leaves out
      # the ones on loopback.
      $s docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null </dev/null | grep -F -- '->' | sed 's/^/docker_ports=/'
      # Each container's own log driver and size cap (a project's compose
      # file may cap them where daemon.json does not).
      ids=$($s docker ps -aq 2>/dev/null </dev/null)
      echo "docker_logs_read=yes"
      # shellcheck disable=SC2086 # container ids, hex, one word each
      [ -z "$ids" ] || $s docker inspect --format '{{.Name}}|{{.HostConfig.LogConfig.Type}}|{{index .HostConfig.LogConfig.Config "max-size"}}' $ids 2>/dev/null </dev/null | sed 's|^/||; s/^/docker_log=/'
    else
      echo "docker=inactive"
    fi
    if $s test -e /etc/docker/daemon.json; then
      echo "docker_json=$($s base64 -w0 /etc/docker/daemon.json </dev/null)"
    fi
  fi
  # The head step's facts (server-head.sh, sent above this script).
  [ -z "$HEAD" ] || head_facts
  exit 0
fi

# The members of the server's WireGuard network, read: the hub's file, its
# running peers, and the firewall's rules (which members SSH may reach).
if [ "$MODE" = members ]; then
  public_if
  ufw_facts
  wg_facts
  exit 0
fi

# member-add and member-phone: a member's lines appended to the hub's file
# (the old one kept), its key in the running interface at once, and for an
# admin SSH from its address when the firewall refuses it to the others.
# member-phone makes the key pair here, in memory: its private key goes
# only into the QR code (qr= lines), never into a file.
member_add() {
  c=/etc/wireguard/$PRIVATE.conf
  $s test -f "$c" || { echo "error=$c is not here: lmice server setup --private $PRIVATE -y makes it"; return; }
  case "$ADDR" in ''|*[!0-9.]*) echo "error=not an address: $ADDR"; return ;; esac
  case "$MEMBER" in ''|*[!A-Za-z0-9-]*) echo "error=not a member's name: $MEMBER"; return ;; esac
  hubkey=$($s wg show "$PRIVATE" public-key 2>/dev/null </dev/null)
  [ -n "$hubkey" ] || { echo "error=$PRIVATE is not running: lmice server setup --private $PRIVATE -y starts it"; return; }
  priv=
  if [ "$MODE" = member-phone ]; then
    case "$ENDPOINT" in ''|*[!A-Za-z0-9.:\[\]-]*) echo "error=not an endpoint: $ENDPOINT"; return ;; esac
    if ! command -v qrencode >/dev/null 2>&1; then
      apt_install qrencode || { echo "error=apt-get install qrencode failed"; return; }
      echo "installed=qrencode"
    fi
    priv=$(wg genkey) && KEY=$(printf '%s\n' "$priv" | wg pubkey) || { echo "error=wg genkey made no key"; return; }
  fi
  # PSK=yes: a preshared key made here, in the member's [Peer] and live;
  # lmice-go shows it once (psk=), or puts it in the phone's QR code.
  psk=; pskf=
  if [ "${PSK:-}" = yes ]; then psk_new || { echo "error=wg genpsk made no preshared key: nothing was changed"; return; }; fi
  case "$KEY" in ''|*[!A-Za-z0-9+/=]*) echo "error=not a public key"; return ;; esac
  # A removed member's commented-out lines may hold the key: only a live line counts.
  if $s awk -v k="$KEY" '{ l = $0; sub(/^[ \t]+/, "", l) } l !~ /^#/ && index(l, k) { f = 1 } END { exit !f }' "$c" </dev/null; then echo "error=that key is in $c already"; return; fi
  aside "$c" || { echo "error=could not keep $c aside (a full disk?): nothing was changed"; return; }
  { printf '%s' "$BLOCK" | base64 -d | sed "s|@KEY@|$KEY|"; [ -z "$psk" ] || printf 'PresharedKey = %s\n' "$psk"; } | $s tee -a "$c" >/dev/null || { echo "error=could not add to $c"; return; }
  wg_members_write || echo "error=the members list /etc/linuxmice/$PRIVATE.members could not be written"
  case "$PEER_IPS" in ''|*[!0-9./,]*) echo "error=not a member's addresses: $PEER_IPS"; return ;; esac
  # A site's refusals (and the hub's rules) before its key goes live, so a
  # failure later never leaves it in without them.
  added=$($s ufw show added 2>/dev/null </dev/null)
  if [ "$SITEFLAG" = yes ] && fw_here; then
    # The firewall step was here: the site starts no connection from now,
    # not from setup's next run (its address and network refused first).
    for n in $SITE_NETS; do
      case "$n" in *[!0-9./]*) echo "error=not a site's network: $n"; return ;; esac
      has_rule "deny in on $PRIVATE from $n" || { $s ufw insert 1 deny in on "$PRIVATE" from "$n" comment 'lmice: a site starts no connection' >/dev/null </dev/null || { echo "error=ufw did not take the refusal of $n"; return; }; }
      has_rule "route deny in on $PRIVATE out on $PRIVATE from $n" || { $s ufw route insert 1 deny in on "$PRIVATE" out on "$PRIVATE" from "$n" comment 'lmice: a site starts no connection' >/dev/null 2>&1 </dev/null ||
        $s ufw route deny in on "$PRIVATE" out on "$PRIVATE" from "$n" comment 'lmice: a site starts no connection' >/dev/null </dev/null || { echo "error=ufw did not take the route refusal of $n"; return; }; }
      echo "rule=deny in on $PRIVATE from $n"
    done
  fi
  if $s test -f "/etc/wireguard/$PRIVATE.rules"; then
    wg_rules_write || { echo "error=the hub's iptables rules did not load"; return; }
  fi
  # The route rules as the hub is after the add (the firewall step was
  # here): those that no longer hold out (DROP), the new ones in, and the
  # open connections the dropped ones let through ended. On a hub with
  # sites the admins' rules to the server's own ports (SERVICES) go in
  # before the members' rule leaves with DROP.
  if fw_here; then
    if [ -n "$SERVICES_NET" ]; then add_services "$SERVICES_NET" "${SERVICES:-}" || return; fi
    drop_rules "$DROP"
    added=$($s ufw show added 2>/dev/null </dev/null)
    if [ -n "$ROUTES" ]; then add_routes "$ROUTES" || return; fi
    ct_forget "$CT_FORGET"
  fi
  if [ -n "$pskf" ]; then
    $s wg set "$PRIVATE" peer "$KEY" allowed-ips "$PEER_IPS" preshared-key "$pskf" </dev/null || { echo "error=wg set refused the key (its lines are in $c: lmice server members remove $MEMBER)"; return; }
  else
    $s wg set "$PRIVATE" peer "$KEY" allowed-ips "$PEER_IPS" </dev/null || { echo "error=wg set refused the key (its lines are in $c: lmice server members remove $MEMBER)"; return; }
  fi
  echo "public_key=$KEY"
  # A site's network: wg set adds no route (wg-quick does, at its next
  # start), so the kernel's route to it now.
  for n in $LANS; do
    case "$n" in *[!0-9./]*) echo "error=not a site's network: $n"; return ;; esac
    $s ip -4 route replace "$n" dev "$PRIVATE" </dev/null || { echo "error=its key is in and its refusals hold, but ip route replace $n dev $PRIVATE refused: wg-quick down and up $PRIVATE adds the route, or lmice server members remove $MEMBER"; return; }
    echo "route=$n dev $PRIVATE"
  done
  if [ "$ADMINFLAG" = yes ]; then
    # The ports the firewall refuses to members: SSH's (the firewall step's
    # deny rules); none before that step, which then lets admins in itself.
    for p in $(printf '%s\n' "$added" | sed -n "s/^ufw deny in on $PRIVATE to any port \([0-9]*\) proto tcp.*/\1/p"); do
      $s ufw insert 1 allow in on "$PRIVATE" from "$ADDR" to any port "$p" proto tcp comment "lmice: SSH for admin member $MEMBER" >/dev/null </dev/null || { echo "error=ufw did not take SSH for $ADDR port $p"; return; }
      echo "rule=allow in on $PRIVATE from $ADDR to any port $p proto tcp"
    done
  fi
  if [ -n "$priv" ]; then
    { printf '[Interface]\nPrivateKey = %s\nAddress = %s/32\n\n[Peer]\nPublicKey = %s\n' "$priv" "$ADDR" "$hubkey"
      [ -z "$psk" ] || printf 'PresharedKey = %s\n' "$psk"
      printf 'Endpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n' "$ENDPOINT" "$PHONE_ALLOWED"; } | qrencode -t ansiutf8 | sed 's/^/qr=/'
    priv=
  elif [ -n "$psk" ]; then
    echo "psk=$psk"
  fi
  psk=
  echo "added=$MEMBER"
}

# member-remove: the hub's file as lmice-go rewrote it (the member's lines
# commented out), when the file is still the one it read; its key out of the
# running interface; its SSH rules out of ufw.
member_remove() {
  c=/etc/wireguard/$PRIVATE.conf
  $s test -f "$c" || { echo "error=$c is not here"; return; }
  case "$ADDR" in ''|*[!0-9.]*) echo "error=not an address: $ADDR"; return ;; esac
  case "$KEY" in ''|*[!A-Za-z0-9+/=]*) echo "error=not a public key"; return ;; esac
  [ "$($s sha256sum "$c" </dev/null | cut -d' ' -f1)" = "$SUM" ] || { echo "error=$c changed since lmice read it: run it again"; return; }
  aside "$c"
  printf '%s' "$CONF" | base64 -d | $s awk "$psk_keep_awk" "$c" - | $s tee "$c.new" >/dev/null && $s chmod 600 "$c.new" && $s mv -f "$c.new" "$c" || { echo "error=could not write $c"; return; }
  wg_members_write || echo "error=the members list /etc/linuxmice/$PRIVATE.members could not be written"
  $s wg set "$PRIVATE" peer "$KEY" remove </dev/null || echo "error=wg set did not drop the key from the running $PRIVATE"
  # The last site gone: every member reaches the server's own ports again,
  # in before the admins' own rules leave with DROP.
  added=$($s ufw show added 2>/dev/null </dev/null)
  if [ "$SERVICES_ALL" = yes ] && fw_here && ! has_rule "allow in on $PRIVATE"; then
    $s ufw allow in on "$PRIVATE" comment 'lmice: members reach the server services' >/dev/null </dev/null && echo "rule=allow in on $PRIVATE" || echo "error=ufw did not take the members' rule on $PRIVATE"
  fi
  drop_rules "$DROP"
  for n in $LANS; do
    case "$n" in *[!0-9./]*) continue ;; esac
    $s ip -4 route del "$n" dev "$PRIVATE" 2>/dev/null </dev/null && echo "removed=route $n dev $PRIVATE"
  done
  if $s test -f "/etc/wireguard/$PRIVATE.rules"; then
    wg_rules_write || echo "error=the hub's iptables rules did not load"
  fi
  echo "removed_member=$MEMBER"
}

# member-move: the hub's file as lmice-go rewrote it (the member's line
# naming its new location), when the file is still the one it read; its
# route rules that no longer hold out of ufw, the new ones in, the ICMP
# chain rewritten, its open connections ended. Its key and address stay.
member_move() {
  c=/etc/wireguard/$PRIVATE.conf
  $s test -f "$c" || { echo "error=$c is not here"; return; }
  [ "$($s sha256sum "$c" </dev/null | cut -d' ' -f1)" = "$SUM" ] || { echo "error=$c changed since lmice read it: run it again"; return; }
  aside "$c"
  printf '%s' "$CONF" | base64 -d | $s awk "$psk_keep_awk" "$c" - | $s tee "$c.new" >/dev/null && $s chmod 600 "$c.new" && $s mv -f "$c.new" "$c" || { echo "error=could not write $c"; return; }
  wg_members_write || echo "error=the members list /etc/linuxmice/$PRIVATE.members could not be written"
  drop_rules "$DROP"
  added=$($s ufw show added 2>/dev/null </dev/null)
  if [ -n "$ROUTES" ] && fw_here; then
    add_routes "$ROUTES" || return
  fi
  if $s test -f "/etc/wireguard/$PRIVATE.rules"; then
    wg_rules_write || { echo "error=the hub's iptables rules did not load"; return; }
  fi
  # Its open connections (and those the dropped rules let through) end
  # now: an established one would outlive the rules.
  ct_forget "$CT_FORGET"
  echo "moved=$MEMBER"
}

# member-psk: a new preshared key for the member whose key is KEY, in place
# of any it had: in its [Peer] of the hub's file (the old file kept) and in
# the running interface, shown once (psk=) for its own tunnel; a key the
# member made (PSK_GIVEN) is put in place and not shown.
member_psk() {
  c=/etc/wireguard/$PRIVATE.conf
  $s test -f "$c" || { echo "error=$c is not here"; return; }
  case "$MEMBER" in ''|*[!A-Za-z0-9-]*) echo "error=not a member's name: $MEMBER"; return ;; esac
  case "$KEY" in ''|*[!A-Za-z0-9+/=]*) echo "error=not a public key"; return ;; esac
  psk_new || { echo "error=no preshared key (wg genpsk made none, or the one given is not a key): nothing was changed"; return; }
  $s awk -v k="$KEY" "$psk_put_awk" "$pskf" "$c" </dev/null | $s tee "$c.new" >/dev/null || { $s rm -f "$c.new" </dev/null; echo "error=could not write $c.new: nothing was changed"; return; }
  # awk's exit is lost in the pipe: the new file has the line, or nothing changes.
  [ "$($s awk "$psk_list_awk" "$c.new" </dev/null | grep -cxF -- "$KEY")" = 1 ] || { $s rm -f "$c.new" </dev/null; echo "error=$MEMBER's [Peer] with its key was not found in $c: nothing was changed"; return; }
  # --revert-after: the way back is armed before anything changes.
  if [ -n "${REVERT:-}" ]; then
    revert_arm || { $s rm -f "$c.new" </dev/null; echo "error=the way back (a systemd timer that puts the old preshared key back) could not be set up: nothing was changed"; return; }
  fi
  aside "$c" || { $s rm -f "$c.new" </dev/null; echo "error=could not keep $c aside (a full disk?): nothing was changed"; return; }
  $s chmod 600 "$c.new" </dev/null && $s mv -f "$c.new" "$c" </dev/null || { echo "error=could not write $c"; return; }
  if ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null; then
    $s wg set "$PRIVATE" peer "$KEY" preshared-key "$pskf" </dev/null || { echo "error=wg set refused the preshared key; it is in $c, so wg-quick down and up $PRIVATE loads it"; return; }
  fi
  # A handshake later than this is the new key's.
  [ -z "${REVERT:-}" ] || date +%s | $s tee "$rv.at" >/dev/null || echo "error=$rv.at was not written: the timer puts the old key back even after a handshake"
  [ -n "${PSK_GIVEN:-}" ] || echo "psk=$psk"
  psk=
  echo "psk_set=$MEMBER"
  # The members list says who has one; the key is set either way, so a list
  # not written is no error (the head's setup reports it stale).
  wg_members_write || echo "list_unwritten=/etc/linuxmice/$PRIVATE.members"
}

# member-psk-confirm: the member made its handshake with its new key (wg
# show's latest handshake after the change): its revert timer stops and
# the old key is forgotten. It runs under the revert script's lock
# (psk_confirm_body, as root), so near the deadline either the timer ran
# first and this says what it did (confirm=kept or confirm=reverted), or
# this stops it first.
member_psk_confirm() {
  case "$MEMBER" in ''|*[!A-Za-z0-9-]*) echo "error=not a member's name: $MEMBER"; return ;; esac
  case "$KEY" in ''|*[!A-Za-z0-9+/=]*) echo "error=not a public key"; return ;; esac
  rd=/etc/wireguard/.lmice-revert
  $s test -d "$rd" </dev/null || { revert_stop; echo "confirm=none"; return; }
  $s flock -w 60 "$rd/$PRIVATE.$MEMBER.lock" sh -c "$psk_confirm_body" sh "$PRIVATE" "$MEMBER" "$KEY" "$revert_units_awk" </dev/null ||
    echo "error=$MEMBER's revert timer held its lock for a minute (or the lock could not be taken): nothing was changed; run it again"
}
psk_confirm_body='
P=$1 M=$2 K=$3 units=$4
rv=/etc/wireguard/.lmice-revert/$P.$M
stop() {
  for t in $(systemctl list-units --all --plain --no-legend "lmice-psk-revert-$P-$M-*.timer" </dev/null | awk -v p="lmice-psk-revert-$P-$M-" "$units" | awk "{ print \$1 }"); do
    systemctl stop "$t" </dev/null
  done
}
if [ ! -f "$rv.old" ]; then
  stop
  case "$(cat "$rv.done" 2>/dev/null)" in
  kept*) echo "confirm=kept" ;;
  reverted*) echo "confirm=reverted" ;;
  *) echo "confirm=none" ;;
  esac
  exit 0
fi
at=$(cat "$rv.at" 2>/dev/null)
hs=$(wg show "$P" latest-handshakes 2>/dev/null </dev/null | awk -v k="$K" "\$1 == k { print \$2 }")
case "$at" in ""|*[!0-9]*) echo "error=the change'"'"'s time was not kept ($rv.at): the timer decides; nothing was changed"; exit 0 ;; esac
case "$hs" in ""|*[!0-9]*) hs=0 ;; esac
[ "$hs" -gt "$at" ] || { echo "error=no handshake with $M'"'"'s new preshared key yet: the timer stays; nothing was changed"; exit 0; }
stop
rm -f "$rv.old" "$rv.at" "$rv.sh"
echo "kept $(date +%s)" >"$rv.done"
echo "confirmed=$M"
'

# A change on a full disk left the hub's file changed, its .bak empty and
# the members list behind it: none starts
# unless 1 MiB can be written where /etc is, as root. A real write, as ext4
# keeps clusters back that even root cannot use, which statfs counts free.
case "$MODE" in
member-*|apply)
  t=/etc/.lmice-space-check
  if ! $s dd if=/dev/zero of="$t" bs=64k count=16 conv=fsync >/dev/null 2>&1 </dev/null; then
    $s rm -f "$t" </dev/null
    full="the disk is full (1 MiB could not be written where /etc is): nothing was changed; free space first (lmice space shows what fills it), then run it again"
    if [ "$MODE" = apply ]; then
      for step in $STEPS; do fail "$step" "$full"; done
    else
      echo "error=$full"
    fi
    exit 0
  fi
  $s rm -f "$t" </dev/null
  ;;
esac

case "$MODE" in
member-add|member-phone) member_add; surface_record; psk_drop; exit 0 ;;
member-psk) member_psk; psk_drop; exit 0 ;;
member-psk-confirm) member_psk_confirm; exit 0 ;;
member-remove) member_remove; surface_record; exit 0 ;;
member-move) member_move; surface_record; exit 0 ;;
esac

[ "$MODE" = apply ] || { echo "error=MODE is check, apply, members or a member mode"; exit 2; }

step_admin() {
  case "$ADMIN" in ''|root|*[!a-z0-9_-]*) fail admin "no account name"; return ;; esac
  if id "$ADMIN" >/dev/null 2>&1 </dev/null; then
    # A system account (a service's) never gets sudo or root's keys: what
    # runs as it would be root.
    u=$(id -u "$ADMIN" </dev/null); login=$(getent passwd "$ADMIN" | cut -d: -f7)
    case "$login" in */nologin|*/false) fail admin "$ADMIN is a system account (shell $login)"; return ;; esac
    [ "$u" -ge 1000 ] || { fail admin "$ADMIN is a system account (uid $u)"; return; }
    echo "already=account $ADMIN"
  else
    $s useradd -m -s /bin/bash "$ADMIN" </dev/null || { fail admin "useradd $ADMIN refused"; return; }
    # No password at all (not a locked one, which sshd may refuse): it logs
    # in with a key only.
    $s usermod -p '*' "$ADMIN" </dev/null
    echo "added=$ADMIN"
  fi
  g=sudo; getent group sudo >/dev/null 2>&1 || g=wheel
  $s usermod -aG "$g" "$ADMIN" </dev/null || { fail admin "usermod -aG $g $ADMIN refused"; return; }
  # The journal too: keys-only reads who logs in by password there, as
  # this account (a fresh head showed it).
  if getent group systemd-journal >/dev/null 2>&1; then
    $s usermod -aG systemd-journal "$ADMIN" </dev/null || { fail admin "usermod -aG systemd-journal $ADMIN refused"; return; }
  fi
  f=/etc/sudoers.d/90-lmice-$ADMIN
  # sudo without a password: lmice runs sudo -n, and the account has none.
  if printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$ADMIN" | $s tee "$f.new" >/dev/null && $s chmod 440 "$f.new" && $s visudo -cf "$f.new" >/dev/null 2>&1 </dev/null; then
    $s mv -f "$f.new" "$f" && echo "wrote=$f"
  else
    $s rm -f "$f.new"; fail admin "the sudo rule did not pass visudo -c"; return
  fi
  h=$(getent passwd "$ADMIN" | cut -d: -f6)
  k=$h/.ssh/authorized_keys
  if $s test -s "$k"; then
    echo "already=keys $k"
  else
    # Root's keys: the same people who log in as root now log in as it.
    $s test -s /root/.ssh/authorized_keys || { fail admin "root has no authorized_keys to give $ADMIN"; return; }
    $s install -d -m 700 -o "$ADMIN" -g "$ADMIN" "$h/.ssh" </dev/null && $s install -m 600 -o "$ADMIN" -g "$ADMIN" /root/.ssh/authorized_keys "$k" </dev/null || { fail admin "could not copy root's keys to $k"; return; }
    echo "wrote=$k"
  fi
  echo "done=admin"
}

step_updates() {
  if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed'; then
    apt_install unattended-upgrades || { fail updates "apt-get install unattended-upgrades failed"; return; }
    echo "installed=unattended-upgrades"
  fi
  f=/etc/apt/apt.conf.d/20auto-upgrades
  aside "$f"
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | $s tee "$f" >/dev/null || { fail updates "could not write $f"; return; }
  echo "wrote=$f"
  apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | grep -q '"1"' || { fail updates "apt-config still says Unattended-Upgrade is off: a later file in /etc/apt/apt.conf.d sets it"; return; }
  echo "done=updates"
}

# step_harden: what lmice harden apply does (ADR 0101), from the same files:
# TCP with IPv4 options and incoming IPv6 fragments (loopback's excepted)
# dropped now and at every boot, multipath TCP off on
# the server and in its running containers, SCTP kept from loading (and
# unloaded when loaded and unused). lmice harden is Rust and lmice.exe, which
# sets up a company's server from Windows, has none, so this step writes
# them itself.
step_harden() {
  if ! command -v nft >/dev/null 2>&1; then
    apt_install nftables || { fail harden "apt-get install nftables failed"; return; }
    echo "installed=nftables"
  fi
  nft=$(command -v nft) || { fail harden "nft is missing after installing nftables"; return; }
  f=/etc/linuxmice/harden.nft
  $s mkdir -p /etc/linuxmice
  printf '%s' "$HARDEN_NFT" | base64 -d | $s tee "$f.new" >/dev/null || { fail harden "could not write $f.new"; return; }
  $s "$nft" -c -f "$f.new" >/dev/null 2>&1 </dev/null || { $s rm -f "$f.new"; fail harden "nft refused the rules"; return; }
  aside "$f"
  $s mv -f "$f.new" "$f" && echo "wrote=$f"
  u=/etc/systemd/system/lmice-harden.service
  aside "$u"
  printf '%s' "$HARDEN_UNIT" | base64 -d | sed "s|@NFT@|$nft|g" | $s tee "$u" >/dev/null || { fail harden "could not write $u"; return; }
  echo "wrote=$u"
  $s systemctl daemon-reload </dev/null && $s systemctl enable lmice-harden.service >/dev/null 2>&1 </dev/null || { fail harden "systemctl did not enable lmice-harden.service"; return; }
  $s "$nft" -f "$f" </dev/null || { fail harden "nft did not load $f"; return; }
  if [ -e /proc/sys/net/mptcp/enabled ]; then
    c=/etc/sysctl.d/90-lmice-harden.conf
    aside "$c"
    printf '%s' "$HARDEN_SYSCTL" | base64 -d | $s tee "$c" >/dev/null || { fail harden "could not write $c"; return; }
    echo "wrote=$c"
    $s sysctl -q -w net.mptcp.enabled=0 </dev/null || { fail harden "sysctl did not turn multipath TCP off"; return; }
    if command -v docker >/dev/null 2>&1 && command -v nsenter >/dev/null 2>&1; then
      for k in $($s docker ps -q 2>/dev/null </dev/null); do
        pid=$($s docker inspect -f '{{.State.Pid}}' "$k" 2>/dev/null </dev/null)
        [ -n "$pid" ] && [ "$pid" != 0 ] && $s nsenter -t "$pid" -n sysctl -q -w net.mptcp.enabled=0 2>/dev/null </dev/null || true
      done
    fi
  fi
  m=/etc/modprobe.d/lmice-harden.conf
  $s mkdir -p /etc/modprobe.d
  aside "$m"
  printf '%s' "$HARDEN_MODPROBE" | base64 -d | $s tee "$m" >/dev/null || { fail harden "could not write $m"; return; }
  echo "wrote=$m"
  [ -d /sys/module/sctp ] && $s modprobe -r sctp 2>/dev/null </dev/null || true
  $s nft list table ip lmice_harden >/dev/null 2>&1 </dev/null || { fail harden "nft does not list the table lmice_harden after loading it"; return; }
  $s nft list table ip6 lmice_harden6 >/dev/null 2>&1 </dev/null || { fail harden "nft does not list the table lmice_harden6 after loading it"; return; }
  [ "$(sysctl -n net.mptcp.enabled 2>/dev/null </dev/null)" != 1 ] || { fail harden "multipath TCP is still on"; return; }
  modprobe -n -v sctp 2>/dev/null </dev/null | grep -q '^install /bin/false' || [ ! -e "/lib/modules/$(uname -r)" ] || { fail harden "modprobe does not read $m"; return; }
  echo "done=harden"
}

step_docker() {
  f=/etc/docker/daemon.json
  [ -n "$DOCKER_JSON" ] || { fail docker "no daemon.json given"; return; }
  $s mkdir -p /etc/docker
  printf '%s' "$DOCKER_JSON" | base64 -d | $s tee "$f.new" >/dev/null || { fail docker "could not write $f.new"; return; }
  if dockerd --help 2>/dev/null | grep -q -- '--validate'; then
    $s dockerd --validate --config-file "$f.new" >/dev/null 2>&1 </dev/null || { $s rm -f "$f.new"; fail docker "dockerd --validate refused the merged daemon.json"; return; }
  fi
  aside "$f"
  $s mv -f "$f.new" "$f" && echo "wrote=$f"
  # With no container running a restart costs nothing and reads every
  # setting; otherwise a reload reads live-restore now, the log limits at
  # Docker's next restart (which live-restore lets containers live through).
  if [ -z "$($s docker ps -q 2>/dev/null </dev/null)" ]; then
    $s systemctl restart docker </dev/null && echo "restarted=docker"
  else
    $s systemctl reload docker </dev/null && echo "reloaded=docker"
  fi
  live=$($s docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null </dev/null)
  [ "$live" = true ] || { fail docker "docker info says live-restore is ${live:-not known} after the change"; return; }
  echo "done=docker"
}

# The server as the hub of its own WireGuard network, in lmice net's format:
# the key made here (never printed, 0600, loaded by PostUp), the hub's file
# with its address and port and no key, wg-quick@PRIVATE now and at boot.
# IP forwarding is left as it is here (the firewall step turns it on once a
# site joins, for PRIVATE to PRIVATE only).
step_wireguard() {
  case "$HUB" in ''|*[!0-9./]*) fail wireguard "no hub address"; return ;; esac
  case "$WG_PORT" in ''|*[!0-9]*) fail wireguard "no port"; return ;; esac
  if ! command -v wg >/dev/null 2>&1; then
    apt_install wireguard-tools || { fail wireguard "apt-get install wireguard-tools failed"; return; }
    echo "installed=wireguard-tools"
  fi
  $s install -d -m 700 /etc/wireguard </dev/null || { fail wireguard "could not make /etc/wireguard"; return; }
  k=/etc/wireguard/$PRIVATE.key
  if ! $s test -s "$k"; then
    $s sh -c 'umask 077; wg genkey > "$1"' sh "$k" </dev/null || { fail wireguard "wg genkey made no key"; return; }
    echo "wrote=$k"
  fi
  $s chmod 600 "$k"
  c=/etc/wireguard/$PRIVATE.conf
  if $s test -e "$c"; then
    echo "already=$c"
  else
    printf '# lmice server setup (%s): this server is the hub of its own WireGuard network.\n# Its private key is in %s and never leaves it. Members reach this server\n# only, never each other; each is a "# NAME (admin, lmice server members add,\n# DATE)" line above its [Peer] (lmice server members).\n[Interface]\nAddress = %s\nListenPort = %s\nPostUp = wg set %%i private-key /etc/wireguard/%%i.key\n%s\n' "$DATE" "$k" "$HUB" "$WG_PORT" "$WG_POSTUP" | $s tee "$c.new" >/dev/null && $s chmod 600 "$c.new" && $s mv -f "$c.new" "$c" || { fail wireguard "could not write $c"; return; }
    echo "wrote=$c"
  fi
  if [ -d /run/systemd/system ]; then
    $s systemctl enable "wg-quick@$PRIVATE" >/dev/null 2>&1 </dev/null || { fail wireguard "systemctl enable wg-quick@$PRIVATE refused"; return; }
    if ! ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null; then
      $s systemctl start "wg-quick@$PRIVATE" >/dev/null 2>&1 </dev/null || { fail wireguard "wg-quick@$PRIVATE did not start: journalctl -u wg-quick@$PRIVATE"; return; }
    fi
    echo "unit=wg-quick@$PRIVATE"
  elif ! ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null; then
    $s wg-quick up "$PRIVATE" >/dev/null 2>&1 </dev/null || { fail wireguard "wg-quick up $PRIVATE failed"; return; }
    echo "started=wg-quick up $PRIVATE (no systemd here: not at boot)"
  fi
  [ -n "$($s wg show "$PRIVATE" public-key 2>/dev/null </dev/null)" ] || { fail wireguard "$PRIVATE runs without its key"; return; }
  echo "wg=$PRIVATE $HUB udp $WG_PORT"
  wg_members_write || { fail wireguard "the members list /etc/linuxmice/$PRIVATE.members could not be written"; return; }
  echo "done=wireguard"
}

step_firewall() {
  ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null || { fail firewall "$PRIVATE is not here"; return; }
  # The connection lmice came in on must be the private network's, else the
  # firewall would close it out.
  if [ -n "$via" ] && ! private_addrs | grep -qxF -- "$via"; then
    fail firewall "lmice came in over $via, not over $PRIVATE"; return
  fi
  if ! command -v ufw >/dev/null 2>&1; then
    apt_install ufw || { fail firewall "apt-get install ufw failed"; return; }
    echo "installed=ufw"
  fi
  case "$SSH_PORTS" in ''|*[!0-9\ ]*) fail firewall "sshd's ports are not known"; return ;; esac
  for f in /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/ufw.conf /etc/default/ufw; do aside "$f"; done
  if [ "$WG" = 1 ]; then
    # The server's own WireGuard network: its port the one public one; on
    # it SSH from admin members only, then everything else to every member
    # (ufw filters a WireGuard interface; Tailscale's own chain accepts on
    # tailscale0 before ufw). An admin's rule goes first, so the refusal
    # below never shadows it.
    case "$WG_PORT" in ''|*[!0-9]*) fail firewall "no WireGuard port"; return ;; esac
    $s ufw allow "$WG_PORT/udp" comment 'lmice: WireGuard' >/dev/null </dev/null || { fail firewall "ufw did not take WireGuard's port $WG_PORT/udp"; return; }
    echo "rule=allow $WG_PORT/udp"
    added=$($s ufw show added 2>/dev/null </dev/null)
    for a in $WG_ADMINS; do
      case "$a" in *[!0-9.]*) fail firewall "not an address: $a"; return ;; esac
      for p in $SSH_PORTS; do
        has_rule "allow in on $PRIVATE from $a to any port $p proto tcp" && continue
        $s ufw insert 1 allow in on "$PRIVATE" from "$a" to any port "$p" proto tcp comment 'lmice: SSH for an admin member' >/dev/null </dev/null || { fail firewall "ufw did not take SSH from $a"; return; }
        echo "rule=allow in on $PRIVATE from $a to any port $p proto tcp"
      done
    done
    for p in $SSH_PORTS; do
      $s ufw deny in on "$PRIVATE" to any port "$p" proto tcp comment 'lmice: no SSH for members that are not admins' >/dev/null </dev/null || { fail firewall "ufw did not take the refusal of SSH on $PRIVATE port $p"; return; }
      echo "rule=deny in on $PRIVATE to any port $p proto tcp"
    done
    # A site starts no connection to the server: refused before the
    # members' rule (ufw answers its replies by connection tracking).
    for n in $WG_SITES; do
      case "$n" in *[!0-9./]*) fail firewall "not a site's network: $n"; return ;; esac
      has_rule "deny in on $PRIVATE from $n" && continue
      $s ufw insert 1 deny in on "$PRIVATE" from "$n" comment 'lmice: a site starts no connection' >/dev/null </dev/null || { fail firewall "ufw did not take the refusal of $n"; return; }
      echo "rule=deny in on $PRIVATE from $n"
    done
    # The server's own ports: every member's on a hub without sites; on a
    # hub with sites the admins' alone (people reach the sites they are
    # routed to): the refusal to the WireGuard network first, each admin's
    # rule above it, before lmice's rules of the other shape leave
    # (WG_SERVICES_DROP: the members' rule, IPv4 and IPv6, or the admins'
    # and the refusal once the last site left).
    if [ -z "$WG_SITES" ]; then
      $s ufw allow in on "$PRIVATE" comment 'lmice: members reach the server services' >/dev/null </dev/null || { fail firewall "ufw did not take the members' rule on $PRIVATE"; return; }
      echo "rule=allow in on $PRIVATE"
    else
      added=$($s ufw show added 2>/dev/null </dev/null)
      services=$(add_services "$WG_NET" "$WG_ADMINS")
      printf '%s\n' "$services" | grep -v '^$' | sed 's/^error=/failed=firewall|/'
      case "$services" in *error=*) return ;; esac
    fi
    drops=$(drop_rules "$WG_SERVICES_DROP")
    printf '%s\n' "$drops" | grep -v '^$' | sed 's/^error=/failed=firewall|/'
    case "$drops" in *error=*) return ;; esac
    if [ -n "$WG_SITES" ]; then
      # Forwarding lmice0 to lmice0 only: every site's own connections
      # refused first, then people to each site (each person to its own
      # location's sites, when the hub keeps locations apart: WG_ROUTES;
      # the routes that no longer hold, WG_DROP, out first); ufw's routed default
      # (deny) refuses the rest: person to person, anything to or from the
      # public interface. Nothing is masqueraded. conntrack ends the open
      # connections a route that no longer holds let through.
      if ! command -v conntrack >/dev/null 2>&1; then
        apt_install conntrack || { fail firewall "apt-get install conntrack failed"; return; }
        echo "installed=conntrack"
      fi
      for n in $WG_SITES; do
        has_rule "route deny in on $PRIVATE out on $PRIVATE from $n" && continue
        $s ufw route insert 1 deny in on "$PRIVATE" out on "$PRIVATE" from "$n" comment 'lmice: a site starts no connection' >/dev/null 2>&1 </dev/null ||
          $s ufw route deny in on "$PRIVATE" out on "$PRIVATE" from "$n" comment 'lmice: a site starts no connection' >/dev/null </dev/null || { fail firewall "ufw did not take the route refusal of $n"; return; }
        echo "rule=route deny in on $PRIVATE out on $PRIVATE from $n"
      done
      drops=$(drop_rules "$WG_DROP")
      printf '%s\n' "$drops" | grep -v '^$' | sed 's/^error=/failed=firewall|/'
      case "$drops" in *error=*) return ;; esac
      added=$($s ufw show added 2>/dev/null </dev/null)
      # shellcheck disable=SC2153 # WG_ROUTES is set above the script
      routes=$(add_routes "$WG_ROUTES")
      printf '%s\n' "$routes" | grep -v '^$' | sed 's/^error=/failed=firewall|/'
      case "$routes" in *error=*) return ;; esac
      ct_forget "$WG_FORGET" | sed 's/^error=/failed=firewall|/; s/^warn=/failed=firewall|/'
      $s ufw default deny routed >/dev/null </dev/null || { fail firewall "ufw default deny routed refused"; return; }
      f=/etc/sysctl.d/90-lmice-wireguard.conf
      if ! $s test -e "$f"; then
        printf '# lmice server setup: the WireGuard hub forwards between its members (%s to %s only;\n# ufw refuses every other route).\nnet.ipv4.ip_forward = 1\n' "$PRIVATE" "$PRIVATE" | $s tee "$f" >/dev/null || { fail firewall "could not write $f"; return; }
        echo "wrote=$f"
      fi
      [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ] || $s sysctl -q -p "$f" >/dev/null 2>&1 </dev/null || $s sysctl -q -w net.ipv4.ip_forward=1 >/dev/null </dev/null || { fail firewall "IP forwarding could not be turned on"; return; }
    fi
    # The hub's own iptables rules (forwarded ICMP, Docker's published
    # ports), loaded now and at every start of PRIVATE by its PostUp line.
    c=/etc/wireguard/$PRIVATE.conf
    # An older lmice's line for them is replaced (one with lmice-forward in it).
    [ -n "$WG_POSTUP" ] || { fail firewall "no PostUp line given"; return; }
    if ! $s grep -qxF -- "$WG_POSTUP" "$c" </dev/null; then
      aside "$c"
      $s awk -v l="$WG_POSTUP" '/^PostUp = .*lmice-forward/ { next } { print } /^PostUp = wg set %i private-key/ && !d { print l; d = 1 }' "$c" </dev/null | $s tee "$c.new" >/dev/null
      $s grep -qxF -- "$WG_POSTUP" "$c.new" </dev/null && $s chmod 600 "$c.new" && $s mv -f "$c.new" "$c" || { $s rm -f "$c.new"; fail firewall "$c has no PostUp = wg set %i private-key line to put the rules' PostUp under: add it by hand"; return; }
      echo "wrote=$c"
    fi
    wg_rules_write || { fail firewall "the hub's iptables rules (/etc/wireguard/$PRIVATE.rules) did not load"; return; }
    echo "rule=iptables lmice-forward and lmice-docker"
  else
    for p in $SSH_PORTS; do
      $s ufw allow in on "$PRIVATE" to any port "$p" proto tcp comment 'lmice: SSH over the private network' >/dev/null </dev/null || { fail firewall "ufw did not take the rule for SSH on $PRIVATE port $p"; return; }
      echo "rule=allow in on $PRIVATE to any port $p proto tcp"
    done
  fi
  if [ "$PRIVATE" = tailscale0 ] && ! $s iptables -S 2>/dev/null </dev/null | grep -qE -- "--dport 41641 -j ACCEPT\$"; then
    # Tailscale's own port, so devices connect directly instead of through
    # a relay; WireGuard answers nobody without a key.
    $s ufw allow 41641/udp comment 'lmice: Tailscale direct connections' >/dev/null </dev/null && echo "rule=allow 41641/udp"
  fi
  old=$IFS; IFS='
'
  for rule in $REMOVE; do
    IFS=$old
    case "$rule" in allow\ *|limit\ *) ;; *) fail firewall "not an allow rule: $rule"; continue ;; esac
    case "$rule" in *[!A-Za-z0-9\ ./:_-]*) fail firewall "a rule that cannot be removed safely: $rule"; continue ;; esac
    # shellcheck disable=SC2086
    if $s ufw --force delete $rule >/dev/null 2>&1 </dev/null; then echo "removed=ufw $rule"; else fail firewall "ufw did not remove: ufw $rule"; fi
  done
  IFS=$old
  $s ufw default deny incoming >/dev/null </dev/null && $s ufw default allow outgoing >/dev/null </dev/null || { fail firewall "ufw default refused"; return; }
  $s ufw --force enable >/dev/null </dev/null || { fail firewall "ufw enable refused"; return; }
  st=$($s ufw status verbose 2>/dev/null </dev/null)
  case "$st" in *"Status: active"*"deny (incoming)"*) echo "done=firewall" ;; *) fail firewall "ufw status does not say active with incoming denied" ;; esac
}

for step in $STEPS; do
  case "$step" in
  admin) step_admin ;;
  updates) step_updates ;;
  harden) step_harden ;;
  docker) step_docker ;;
  wireguard) step_wireguard ;;
  firewall) step_firewall ;;
  head-*) head_step "$step" ;;
  *) fail "$step" "not a step" ;;
  esac
done
# What these steps changed is lmice's own change: recorded (head-sudo
# records inside its own sudo, as after it this account has none).
case " $STEPS " in *" head-sudo "*) ;; *) surface_record ;; esac
