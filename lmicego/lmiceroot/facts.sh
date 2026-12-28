# The root-only half of lmice describe (describe-probe.sh has the rest),
# one fact per line: PART<TAB>KEY<TAB>VALUE. Run as root by `lmice-root
# facts` (ADR 0108), else through sudo -n, else as the account itself,
# which then sees less. Secret files are counted, never read; names and
# dates leave, values never do. It takes no input but the machine.
#
# $1, when given, is facts-user.sh: then each account's own files are read
# here too, as this shell is (lmice-root reads them as that account).
exec </dev/null
export LC_ALL=C PATH="/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
t() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }
T=$(mktemp -d 2>/dev/null || echo /tmp/lmice-facts.$$)
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
[ "$(uname -s)" = Linux ] || exit 0

# --- access: sudo rules, sshd and Tailscale SSH settings
for name in $(ls /etc/sudoers.d 2>/dev/null); do
	f=/etc/sudoers.d/$name
	case "$name" in README | *~ | *.*) continue ;; esac
	grep -vE '^[[:space:]]*(#|$|Defaults|Cmnd_Alias|User_Alias|Host_Alias|Runas_Alias)' "$f" 2>/dev/null >"$T/s"
	if [ -s "$T/s" ]; then
		who=$(awk '{print $1}' "$T/s" | sort -u | paste -sd, -)
		t access sudoers "${f##*/}	$who	$(grep -c . "$T/s")	$(grep -c NOPASSWD "$T/s")"
	else
		# Settings only, no rule (Linux Mint's 0pwfeedback): their names, not values.
		grep -E '^[[:space:]]*Defaults' "$f" 2>/dev/null | sed -E 's/^[[:space:]]*Defaults[^[:space:]]*[[:space:]]+//; s/[+-]?=("[^"]*"|[^,]*)//g' |
			tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep . | sort -u | paste -sd' ' - |
			while read -r d; do t access sudo_defaults "${f##*/}	$d"; done
	fi
done
sshd -T 2>/dev/null | awk '$1 ~ /^(port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|allowusers|allowgroups|allowtcpforwarding|x11forwarding)$/ {printf "%s=%s ", $1, $2}' >"$T/sshd"
[ -s "$T/sshd" ] && t access sshd "$(cat "$T/sshd")"
if command -v tailscale >/dev/null 2>&1; then
	ts=$(tailscale debug prefs 2>/dev/null | sed -n 's/.*"RunSSH": *\([a-z]*\).*/\1/p')
	[ -n "$ts" ] && t access tailscale_ssh "$ts"
fi

# --- network: the firewall and what listens
if command -v ufw >/dev/null 2>&1; then
	ufw status verbose 2>/dev/null >"$T/ufw"
	t network ufw_status "$(sed -n 's/^Status: //p' "$T/ufw")"
	t network ufw_default "$(sed -n 's/^Default: //p' "$T/ufw")"
	awk '/^--/{r=1; next} r && NF {gsub(/  +/, " "); print}' "$T/ufw" | while read -r rule; do t network ufw "$rule"; done
fi
nft list tables 2>/dev/null | grep -vE '^table (ip|ip6|inet|bridge) (filter|nat|mangle|raw|security|firewalld)$' | while read -r _ fam name; do t network nft "$fam $name"; done
# Ports Docker publishes skip ufw; DOCKER-USER is what filters them.
for v in iptables ip6tables; do
	command -v "$v" >/dev/null 2>&1 || continue
	"$v" -S DOCKER-USER 2>/dev/null | sed -n 's/^-A DOCKER-USER //p' >"$T/du"
	while read -r rule; do
		chain=$(printf '%s\n' "$rule" | sed -n 's/.*-j \([A-Za-z0-9_-]*\).*/\1/p')
		detail=""
		case "$chain" in "" | ACCEPT | DROP | RETURN | REJECT | LOG) ;; *) detail=$("$v" -S "$chain" 2>/dev/null | awk '/^-A/ {n[$NF]++} END {for (k in n) printf "%s%s %d", (c++ ? ", " : ""), k, n[k]}') ;; esac
		t network docker_user "${v%tables}	$rule	$detail"
	done <"$T/du"
done
ss -Htulnp 2>/dev/null | awk '{ p=$7; sub(/.*\(\("/, "", p); sub(/".*/, "", p); print $1 "\t" $5 "\t" p }' | sort -u | while IFS='	' read -r proto addr proc; do t network listen "$proto	$addr	$proc"; done

# --- runs: containers
if command -v docker >/dev/null 2>&1; then
	docker ps -a --format '{{.Names}}	{{.Image}}	{{.Status}}	{{.Label "com.docker.compose.project"}}' 2>/dev/null | while IFS= read -r c; do t runs container "$c"; done
fi

# --- custom: changed config files, files no package installed, crontabs
# dpkg's conffiles, or pacman's backup files (an Arch family system): each
# with the sum its package installed it with.
P=/var/lib/pacman/local
pkgdb=
: >"$T/conf"
if [ -s /var/lib/dpkg/status ]; then
	pkgdb=dpkg
	awk '/^Conffiles:/{c=1; next} /^[^ ]/{c=0} c && NF >= 2 && $3 != "obsolete" && $3 != "remove-on-upgrade" {print $2 "  " $1}' /var/lib/dpkg/status 2>/dev/null >"$T/conf"
elif [ -d "$P" ]; then
	pkgdb=pacman
	lm_pacman_backup "$P" >"$T/conf"
fi
if [ -n "$pkgdb" ]; then
	# A file md5sum cannot open is removed only when it is not there: read
	# without root (a company head's own lmice), /etc/sudoers is unreadable.
	md5sum -c --quiet "$T/conf" 2>/dev/null | sed -n 's/: FAILED$//p; s/: FAILED open or read$/ (removed)/p' | while read -r f; do
		case "$f" in *' (removed)') [ -e "${f% (removed)}" ] && continue ;; esac
		t custom changed_conffile "$f"
	done
	if [ "$pkgdb" = dpkg ]; then
		cat /var/lib/dpkg/info/*.list 2>/dev/null | sort -u >"$T/owned"
	else
		lm_pacman_owned "$P" | sort -u >"$T/owned"
	fi
	# Files tools regenerate, backups and empty stubs are not customisations.
	find /etc -xdev -type f ! -empty 2>/dev/null | grep -vE '^/etc/(ssl/certs/|alternatives/|ld\.so\.cache$|machine-id$|hostname$|hosts$|fstab$|mtab$|resolv\.conf$|\.resolv\.conf|subuid|subgid|group-?$|gshadow-?$|passwd-?$|shadow-?$|\.updated$|apparmor\.d/cache/|cloud/|udev/hwdb\.bin$|console-setup/|xml/|python3[^/]*/|locale\.gen$|ca-certificates\.conf|pam\.d/common-|default/(keyboard|console-setup|locale)$|shells$|netplan/.*cloud-init|ssh/ssh_host_|pacman\.d/gnupg/|ca-certificates/extracted/|.*\.pac(new|save)$|.*\.dpkg-|.*\.ucf-|.*\.bak-|.*\.old$|.*-$|.*~$|.*\.(bak|backup|orig|save)([.-][^/]*)?$|cups/subscriptions\.conf|netplan/90-NM-|mailcap$)' | sort >"$T/etc"
	comm -23 "$T/etc" "$T/owned" >"$T/unowned"
	# What the install image and first boot left (up to a day after
	# /etc/machine-id was made) is the stock machine; later files are changes.
	first=$(stat -c %Y /etc/machine-id 2>/dev/null || echo 0)
	if [ -s "$T/unowned" ]; then
		# shellcheck disable=SC2046 # one word per path (no spaces under /etc)
		stat -c '%Y %n' $(cat "$T/unowned") 2>/dev/null >"$T/dated"
	fi
	awk -v c=$((first + 86400)) '$1 < c {n++} END {print n + 0}' "$T/dated" 2>/dev/null | while read -r n; do [ "$n" -gt 0 ] && t custom etc_from_install "$n"; done
	awk -v c=$((first + 86400)) '$1 >= c' "$T/dated" 2>/dev/null >"$T/later"
	cut -d' ' -f2- "$T/later" | awk '{
		n = split($0, a, "/"); dir = ""; secret = 0
		for (i = 2; i < n; i++) { dir = dir "/" a[i]; if (a[i] ~ /secret|private/) { secret = 1; break } }
		count[dir]++; is_secret[dir] = secret
		if (!secret) names[dir] = names[dir] (names[dir] ? "," : "") a[n]
	} END { for (d in count) print count[d] "\t" d "\t" (is_secret[d] ? "(secrets, not read)" : (count[d] <= 4 ? names[d] : "")) }' | sort -rn | head -40 |
		while IFS='	' read -r n dir what; do t custom etc_unowned "$dir	$n	$what"; done
	# Each of those files on its own, for lmice tweaks (ADR 0112); folders
	# with secret or private in their name are left out, as above.
	grep -vE '/[^/]*(secret|private)[^/]*/' "$T/later" 2>/dev/null | sort -k2 | head -600 |
		while read -r ts f; do t custom etc_file "$f	$(date -d "@$ts" +%Y-%m-%d 2>/dev/null)"; done
fi
ls /var/spool/cron/crontabs 2>/dev/null | while read -r u; do t custom crontab "$u"; done

# --- changes: what changed lately on the machine itself
since=$(($(date +%s) - 14 * 86400))
# An app installed under /opt/NAME (or /usr/local/lib/NAME ...) is one line
# with its file count and newest time: one Electron app's 800 files filled
# the list before.
{
	awk -v s="$since" '$1 >= s' "$T/later" 2>/dev/null
	find /usr/local /opt -xdev -type f -newermt '14 days ago' -printf '%T@ %p\n' 2>/dev/null | sed 's/\.[0-9]* / /' | grep -vE '/secrets?/' | awk '{
		ts = $1; p = substr($0, length($1) + 2); n = split(p, a, "/"); key = p
		if (a[2] == "opt" && n > 3) key = "/opt/" a[3]
		else if (a[2] == "usr" && a[3] == "local" && a[4] ~ /^(lib|share|include|src|etc|opt)$/ && n > 5) key = "/usr/local/" a[4] "/" a[5]
		c[key]++; f[key] = p; if (ts > t[key]) t[key] = ts
	} END { for (k in c) print t[k], (c[k] > 1 ? k " (" c[k] " files)" : f[k]) }'
} | grep -vE '/secrets?/' | sort -rn | head -20 | while read -r ts f; do t changes file "$(date -d "@$ts" '+%Y-%m-%d %H:%M' 2>/dev/null)	$f"; done

# --- each account's own files, when facts-user.sh came along
if [ -n "${1:-}" ]; then
	awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1 ":" $3 ":" $6 ":" $7}' /etc/passwd | while IFS=: read -r u uid home shell; do
		sh -c "$1" sh "$u" "$uid" "$home" "$shell"
	done
fi
true
