# lmice server site on a company site's own Linux device (serversite.go):
# its tunnel to the company's hub from a key made here, forwarding to the
# office network behind it, its firewall, and the fleet's head's read-only
# account. Set above it by lmice-go: MODE (read, key or apply), PRIVATE
# (the tunnel's interface, lmice0), DATE (for .bak-DATE), and for apply
# CONF, RULES, SYSCTL, DROPIN and SITEMARK (the files' text, in base64;
# SYSCTL empty without a network behind the site), KEYLINE (the head's line for
# lmice-reader, in base64, or empty), HUBADDR (the hub's address), PUB (the
# public key the hub has for this site), GATE_SRC (the lmice-go to copy as
# the forced command), PROBE_SRC (the lmice-root build for the probe
# service, or empty) and PROBE_INSTALL (probe-install.sh, in base64).
# read prints facts, one KEY=VALUE per line, and changes nothing; key makes
# the site's WireGuard key when it has none (never printed); apply does each
# step, safe to run twice, keeps every file it replaces as .bak-DATE and
# says done=STEP or failed=STEP|WHY.
# shellcheck disable=SC2015,SC2016
LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
echo "as=$(id -un)"
echo "uid=$(id -u)"
if $s true 2>/dev/null </dev/null; then echo "root=yes"; else echo "root=no"; exit 0; fi
k=/etc/wireguard/$PRIVATE.key
c=/etc/wireguard/$PRIVATE.conf
r=/etc/wireguard/$PRIVATE.rules
reader=lmice-reader
keydir=/etc/ssh/authorized_keys
dropin=/etc/ssh/sshd_config.d/10-lmice-site.conf
sysctl_file=/etc/sysctl.d/90-lmice-site.conf
gate=/usr/libexec/linuxmice/lmice-go

aside() {
  $s test -e "$1" || return 0
  b="$1.bak-$DATE"; n=2
  while $s test -e "$b"; do b="$1.bak-$DATE-$n"; n=$((n + 1)); done
  $s cp -p "$1" "$b" </dev/null || { $s rm -f "$b" </dev/null; return 1; }
  echo "aside=$1|$b"
}
# put FILE MODE B64: FILE holds B64's text (mode MODE, root's); the old one
# kept aside when it said something else. Prints wrote=FILE when it changed.
put() {
  printf '%s' "$3" | base64 -d | $s tee "$1.new" >/dev/null || { $s rm -f "$1.new"; return 1; }
  if $s cmp -s "$1.new" "$1" </dev/null; then $s rm -f "$1.new"; return 0; fi
  aside "$1" || { $s rm -f "$1.new"; return 1; }
  $s chown root:root "$1.new" && $s chmod "$2" "$1.new" && $s mv -f "$1.new" "$1" || { $s rm -f "$1.new"; return 1; }
  echo "wrote=$1"
}
fail() { echo "failed=$1|$2"; }
up() { ip link show "$PRIVATE" >/dev/null 2>&1 </dev/null; }

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "os=${ID:-}|${VERSION_ID:-}|${PRETTY_NAME:-}"
fi
echo "hostname=$(hostname 2>/dev/null)"
[ -d /run/systemd/system ] && echo "systemd=yes"
command -v wg >/dev/null 2>&1 && echo "wg_tools=yes"
command -v iptables >/dev/null 2>&1 && echo "iptables=yes"
if command -v sshd >/dev/null 2>&1; then
  echo "sshd=yes"
  $s sshd -T 2>/dev/null </dev/null | awk '$1 == "port" { print "ssh_port=" $2 }'
fi
if $s test -s "$k"; then
  echo "key=yes"
  command -v wg >/dev/null 2>&1 && echo "pub=$($s sh -c 'wg pubkey < "$1"' sh "$k" </dev/null)"
fi
$s test -f "$c" && echo "conf=yes"
up && echo "up=yes"
id -u "$reader" >/dev/null 2>&1 && echo "reader=yes"
[ -r /var/lib/lmice-probe/taken ] && echo "probe=on"
# The office network: the IPv4 network of the interface the default route
# leaves from, and every address this machine has (not the tunnel's).
dev=$(ip -4 route show default 2>/dev/null </dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
[ -n "$dev" ] && ip -4 -o addr show dev "$dev" 2>/dev/null </dev/null | awk '{ print "lan_guess=" $4; exit }'
ip -4 -o addr show 2>/dev/null </dev/null | awk -v p="$PRIVATE" '$2 != p && $2 != "lo" { print "net4=" $4 "|" $2 }'
[ "$MODE" = read ] && exit 0

# The packages the site needs: wireguard-tools and iptables.
packages() {
  need=
  command -v wg >/dev/null 2>&1 || need="$need wireguard-tools"
  command -v iptables >/dev/null 2>&1 || need="$need iptables"
  [ -n "$need" ] || return 0
  command -v apt-get >/dev/null 2>&1 || { echo "error=$need missing and no apt-get here: install them with the system's package manager"; return 1; }
  # shellcheck disable=SC2086
  $s env DEBIAN_FRONTEND=noninteractive apt-get install -y -q $need >/dev/null 2>&1 </dev/null ||
    { $s apt-get update -q >/dev/null 2>&1 </dev/null && $s env DEBIAN_FRONTEND=noninteractive apt-get install -y -q $need >/dev/null 2>&1 </dev/null; } ||
    { echo "error=apt-get install$need failed"; return 1; }
  echo "installed=$need"
}

if [ "$MODE" = key ]; then
  packages || exit 1
  $s install -d -m 700 -o root -g root /etc/wireguard </dev/null || { echo "error=could not make /etc/wireguard"; exit 1; }
  if $s test -s "$k"; then
    echo "already=$k"
  else
    $s sh -c 'umask 077; wg genkey > "$1"' sh "$k" </dev/null && $s test -s "$k" || { echo "error=wg genkey made no key"; exit 1; }
    echo "wrote=$k"
  fi
  $s chmod 600 "$k" </dev/null
  echo "pub=$($s sh -c 'wg pubkey < "$1"' sh "$k" </dev/null)"
  exit 0
fi
[ "$MODE" = apply ] || { echo "error=MODE is read, key or apply"; exit 2; }

step_tunnel() {
  packages || { fail tunnel "the packages it needs are not here"; return; }
  $s test -s "$k" || { fail tunnel "no key in $k: lmice server site -y makes it first"; return; }
  [ "$($s sh -c 'wg pubkey < "$1"' sh "$k" </dev/null)" = "$PUB" ] || { fail tunnel "the hub's line names another site's key: this site's is $($s sh -c 'wg pubkey < "$1"' sh "$k" </dev/null)"; return; }
  $s chmod 600 "$k" </dev/null
  printf '%s' "$RULES" | base64 -d | $s tee "$r.test" >/dev/null && $s iptables-restore --test -n "$r.test" </dev/null >/dev/null 2>&1 || { $s rm -f "$r.test"; fail tunnel "iptables-restore --test refused the site's rules"; return; }
  $s rm -f "$r.test"
  changed=
  out=$(put "$r" 600 "$RULES") || { fail tunnel "could not write $r"; return; }
  [ -n "$out" ] && { echo "$out"; changed=yes; }
  out=$(put "$c" 600 "$CONF") || { fail tunnel "could not write $c"; return; }
  [ -n "$out" ] && { echo "$out"; changed=yes; }
  # A firewall reload (iptables -F, ufw or nftables) that took the site's
  # chains or jumps away: the tunnel's PreUp loads them again.
  up && ! loaded && changed=yes
  if [ -d /run/systemd/system ]; then
    $s systemctl enable "wg-quick@$PRIVATE" >/dev/null 2>&1 </dev/null || { fail tunnel "systemctl enable wg-quick@$PRIVATE refused"; return; }
    if ! up; then
      $s systemctl start "wg-quick@$PRIVATE" >/dev/null 2>&1 </dev/null || { fail tunnel "wg-quick@$PRIVATE did not start: journalctl -u wg-quick@$PRIVATE"; return; }
    elif [ -n "$changed" ]; then
      $s systemctl restart "wg-quick@$PRIVATE" >/dev/null 2>&1 </dev/null || { fail tunnel "wg-quick@$PRIVATE did not restart: journalctl -u wg-quick@$PRIVATE"; return; }
    fi
    echo "unit=wg-quick@$PRIVATE"
  else
    if up && [ -n "$changed" ]; then $s wg-quick down "$PRIVATE" >/dev/null 2>&1 </dev/null; fi
    if ! up; then
      $s wg-quick up "$PRIVATE" >/dev/null 2>&1 </dev/null || { fail tunnel "wg-quick up $PRIVATE failed"; return; }
      echo "started=wg-quick up $PRIVATE (no systemd here: not at boot)"
    fi
  fi
  up || { fail tunnel "$PRIVATE is not up"; return; }
  # The rules hold now: each chain there and its jump in place.
  loaded || { fail tunnel "the rule $why is not loaded"; return; }
  [ "$($s wg show "$PRIVATE" public-key 2>/dev/null </dev/null)" = "$PUB" ] || { fail tunnel "$PRIVATE runs without its key"; return; }
  # The site's mark, which its health read and lmice lan read (readable by
  # every account, lmice-reader's too).
  $s install -d -m 755 -o root -g root /etc/linuxmice </dev/null || { fail tunnel "could not make /etc/linuxmice"; return; }
  out=$(put /etc/linuxmice/site 644 "$SITEMARK") || { fail tunnel "could not write /etc/linuxmice/site"; return; }
  [ -n "$out" ] && echo "$out"
  echo "wg=$PRIVATE"
  echo "done=tunnel"
}

# loaded: each of the site's jumps is in place (why: the first that is not).
loaded() {
  for j in "INPUT -i $PRIVATE -j lmice-site-in" "FORWARD -i $PRIVATE -j lmice-site-fwd" "FORWARD -o $PRIVATE -j lmice-site-fwd" "OUTPUT -o $PRIVATE -j lmice-site-out"; do
    why=$j
    # shellcheck disable=SC2086
    $s iptables -C $j 2>/dev/null </dev/null || return 1
  done
  why="-t nat POSTROUTING -j lmice-site-nat"
  $s iptables -t nat -C POSTROUTING -j lmice-site-nat 2>/dev/null </dev/null
}

step_forwarding() {
  [ -n "$SYSCTL" ] || return 0
  out=$(put "$sysctl_file" 644 "$SYSCTL") || { fail forwarding "could not write $sysctl_file"; return; }
  [ -n "$out" ] && echo "$out"
  $s sysctl -q -w net.ipv4.ip_forward=1 >/dev/null 2>&1 </dev/null || { fail forwarding "sysctl -w net.ipv4.ip_forward=1 refused"; return; }
  [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ] || { fail forwarding "IPv4 forwarding is still off"; return; }
  echo "done=forwarding"
}

step_reader() {
  command -v sshd >/dev/null 2>&1 || { fail reader "no SSH server here (openssh-server)"; return; }
  if ! id -u "$reader" >/dev/null 2>&1; then
    why=$($s useradd --system --user-group --create-home --home-dir "/var/lib/$reader" --shell /bin/sh --comment "lmice, the fleet's head reads this site (lmice server site)" "$reader" </dev/null 2>&1) || { fail reader "useradd $reader refused: $(echo "$why" | head -n 1)"; return; }
    echo "added=account $reader"
  fi
  # No password (a key logs in), and in no group but its own.
  $s usermod -p '*' "$reader" </dev/null || { fail reader "usermod -p '*' $reader refused"; return; }
  groups=$(id -Gn "$reader" 2>/dev/null)
  [ "$groups" = "$reader" ] || { fail reader "$reader is in other groups ($groups): it reads only, in its own group alone"; return; }
  $s test -e "/etc/sudoers.d/90-lmice-$reader" && { fail reader "a sudo rule names $reader"; return; }
  $s chmod 750 "/var/lib/$reader" </dev/null
  # Root's copy of lmice-go that sshd runs as the forced command.
  case "$GATE_SRC" in /*) ;; *) fail reader "no lmice-go to copy"; return ;; esac
  $s install -d -m 755 -o root -g root /usr/libexec/linuxmice </dev/null || { fail reader "could not make /usr/libexec/linuxmice"; return; }
  if ! $s cmp -s "$GATE_SRC" "$gate" </dev/null; then
    $s install -m 755 -o root -g root "$GATE_SRC" "$gate.new" </dev/null || { fail reader "could not copy $GATE_SRC"; return; }
    aside "$gate" || { $s rm -f "$gate.new"; fail reader "could not keep $gate aside"; return; }
    $s mv -f "$gate.new" "$gate" && echo "wrote=$gate" || { fail reader "could not write $gate"; return; }
  fi
  $s install -d -m 755 -o root -g root "$keydir" </dev/null || { fail reader "could not make $keydir"; return; }
  if [ -n "$KEYLINE" ]; then
    out=$(put "$keydir/$reader" 644 "$KEYLINE") || { fail reader "could not write $keydir/$reader"; return; }
    [ -n "$out" ] && echo "$out"
  fi
  out=$(put "$dropin" 644 "$DROPIN") || { fail reader "could not write $dropin"; return; }
  if [ -n "$out" ]; then
    echo "$out"
    if ! $s sshd -t </dev/null >/dev/null 2>&1; then
      # The old one back: sshd never reloads a file it refuses.
      b=$(printf '%s\n' "$out" | sed -n 's/^aside=[^|]*|//p' | tail -n 1)
      if [ -n "$b" ]; then $s cp -p "$b" "$dropin"; else $s mv -f "$dropin" "$dropin.refused-$DATE"; fi
      fail reader "sshd -t refused $dropin; it was put back"; return
    fi
    if [ -d /run/systemd/system ]; then
      $s systemctl try-reload-or-restart ssh.service sshd.service >/dev/null 2>&1 </dev/null
    elif $s test -s /run/sshd.pid; then
      $s kill -HUP "$($s cat /run/sshd.pid </dev/null)" </dev/null
    fi
  fi
  # What sshd says now for the hub's address: the reader only, its keys in
  # root's file.
  t=$($s sshd -T -C "user=$reader,host=hub,addr=$HUBADDR" 2>/dev/null </dev/null)
  printf '%s\n' "$t" | grep -qx "allowusers $reader" || { fail reader "sshd does not hold the hub's address to $reader"; return; }
  printf '%s\n' "$t" | grep -q "^authorizedkeysfile $keydir/%u" || { fail reader "sshd does not read $reader's keys from $keydir"; return; }
  echo "done=reader"
}

step_probe() {
  case "$PROBE_SRC" in /*) ;; *) echo "warn=no lmice-root build beside lmice-go, so root's reads (what listens, the firewall) are not taken for $reader: lmice tools roll lmice brings one, then this line again"; return ;; esac
  [ -d /run/systemd/system ] || { echo "warn=no systemd here, so the probe service that takes root's reads for $reader is not installed"; return; }
  out=$($s sh -c "$(printf '%s' "$PROBE_INSTALL" | base64 -d)" sh "$PROBE_SRC" "$reader" 2>&1 </dev/null)
  case "$out" in *error=*) fail probe "$(printf '%s\n' "$out" | sed -n 's/^error=//p' | head -n 1)"; return ;; esac
  [ "$(stat -c %G /var/lib/lmice-probe 2>/dev/null)" = "$reader" ] || { fail probe "/var/lib/lmice-probe is not the group $reader's after the install"; return; }
  echo "wrote=/usr/libexec/linuxmice/lmice-probe"
  echo "wrote=/etc/systemd/system/lmice-probe.service"
  echo "wrote=/etc/systemd/system/lmice-probe.timer"
  echo "done=probe"
}

# The reader first: the tunnel then comes up with its way in ready.
step_reader
step_tunnel
step_forwarding
step_probe
