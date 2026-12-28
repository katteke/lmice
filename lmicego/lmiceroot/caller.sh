# lmice-root (ADR 0108): a script's root reads and LinuxMice's routine root
# steps go through /usr/libexec/linuxmice/lmice-root where it is installed
# and this account may run it, else through sudo -n as before.
#   $lmr        helper, sudo, root (this shell is root, no lmice-root),
#               snapshot (below) or empty: no root here
#   $lmr_run    runs lmice-root: `$lmr_run VERB ...` (when $lmr is helper)
#   lmroot VERB one of lmice-root's reads, or the same command as before:
#               through sudo -n, or as this account, which then sees less
#               (as `$s CMD` with an empty $s did). Reads only: a change
#               runs `$lmr_run VERB` itself, with its own fallback.
# A script that only reads sets lmr_reads=1 before this: with a fresh
# snapshot $lmr is then "snapshot" and nothing asks sudo first; lmroot reads
# the snapshot and sends a read it lacks through sudo -n.
# lmice-probe.service's snapshot of the same reads (ADR 0123 part a), when
# it is there and at most 20 minutes old: read instead of calling sudo.
lmr_snap=/var/lib/lmice-probe
lmr_fresh() {
	lmr_t=$(cat "$lmr_snap/taken" 2>/dev/null) || return 1
	case "$lmr_t" in "" | *[!0-9]*) return 1 ;; esac
	[ $(($(date +%s) - lmr_t)) -le 1200 ]
}
lmr_bin=/usr/libexec/linuxmice/lmice-root
lmr=; lmr_run=
if [ "$(id -u)" = 0 ]; then
	lmr=root
	[ -x "$lmr_bin" ] && { lmr=helper; lmr_run=$lmr_bin; }
elif [ "${lmr_reads:-}" = 1 ] && lmr_fresh; then
	lmr=snapshot
elif [ -x "$lmr_bin" ] && sudo -n "$lmr_bin" check >/dev/null 2>&1 </dev/null; then
	lmr=helper; lmr_run="sudo -n $lmr_bin"
elif sudo -n true 2>/dev/null </dev/null; then
	lmr=sudo
fi
lmroot() {
	lmr_f=
	case "$*" in
	"listeners" | "memory-slots" | "sshd-config") lmr_f=$1 ;;
	"listeners --mptcp") lmr_f=listeners-mptcp ;;
	"firewall ufw" | "firewall ufw-rules" | "firewall ufw-added" | "firewall nft-tables" | "firewall nft-ruleset" | "firewall iptables" | "firewall iptables-nat" | "firewall ip6tables" | "firewall ip6tables-nat") lmr_f="firewall-$2" ;;
	"firewall iptables "* | "firewall ip6tables "*)
		if [ "$#" = 3 ] && lmr_fresh && [ -r "$lmr_snap/firewall-$2" ]; then
			awk -v c="$3" '($1 == "-P" || $1 == "-N" || $1 == "-A") && $2 == c { print; n++ } END { exit n ? 0 : 1 }' "$lmr_snap/firewall-$2"
			return
		fi ;;
	"firewall nft-table "*)
		# One table's block of the ruleset, as nft list table prints it.
		if [ "$#" = 4 ] && lmr_fresh && [ -r "$lmr_snap/firewall-nft-ruleset" ]; then
			awk -v h="table $3 $4 {" '$0 == h { p = 1 } p { print } p && $0 == "}" { f = 1; exit } END { exit f ? 0 : 1 }' "$lmr_snap/firewall-nft-ruleset"
			return
		fi ;;
	esac
	if [ -n "$lmr_f" ] && lmr_fresh && [ -r "$lmr_snap/$lmr_f" ]; then cat "$lmr_snap/$lmr_f"; return; fi
	if [ "$lmr" = helper ]; then $lmr_run "$@" </dev/null; return; fi
	lmr_s=; case "$lmr" in sudo | snapshot) lmr_s="sudo -n" ;; esac
	case "$*" in
	"listeners") $lmr_s ss -H -ltnup ;;
	"listeners --mptcp") $lmr_s ss -H -Mlnp ;;
	"firewall ufw") $lmr_s ufw status verbose ;;
	"firewall ufw-rules") $lmr_s ufw status ;;
	"firewall ufw-added") $lmr_s ufw show added ;;
	"firewall nft-tables") $lmr_s nft list tables ;;
	"firewall nft-ruleset") $lmr_s nft list ruleset ;;
	"firewall nft-table "*) $lmr_s nft list table "$3" "$4" ;;
	"firewall iptables" | "firewall ip6tables") $lmr_s "$2" -S ;;
	"firewall iptables-nat") $lmr_s iptables -t nat -S ;;
	"firewall ip6tables-nat") $lmr_s ip6tables -t nat -S ;;
	"firewall iptables "* | "firewall ip6tables "*) $lmr_s "$2" -S "$3" ;;
	"memory-slots") $lmr_s dmidecode -t memory ;;
	"sshd-config") $lmr_s sshd -T ;;
	"cpu-watts")
		# Two seconds of the counter, live: never asked of sudo by a
		# read-only caller with a fresh snapshot, whose CPU power is the
		# snapshot's readings over a day and a week (lmice hardware's
		# measured power).
		lmr_f=/sys/class/powercap/intel-rapl:0/energy_uj
		if [ "$lmr" != snapshot ] && $lmr_s test -r "$lmr_f"; then
			lmr_a=$($lmr_s cat "$lmr_f"); sleep 2; lmr_b=$($lmr_s cat "$lmr_f")
			[ "$lmr_b" -gt "$lmr_a" ] && echo "cpu_watts=$(( (lmr_b - lmr_a + 1000000) / 2000000 ))"
		fi
		true ;;
	*) echo "lmroot: no read $*" >&2; return 2 ;;
	esac </dev/null
}
