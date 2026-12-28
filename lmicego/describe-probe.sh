# lmice describe: what one Linux (or macOS) machine is, read live from it.
# Read-only. Prints one fact per line: PART<TAB>KEY<TAB>VALUE. Secret files are
# counted, never read. The root-only facts are lmiceroot/facts.sh and
# lmiceroot/facts-user.sh, which describe.go puts into FACTS and USER_FACTS:
# lmice-root runs them where it is installed (ADR 0108; the users' own files
# as each user), else they run through sudo -n as before, else as this
# account, which then sees less.
#
# The script arrives on stdin (`sh -s`), and sudo with use_pty reads stdin
# while it runs, so it ate parts of the script now and then.
# One { } block is parsed whole before it runs; inside it stdin is /dev/null.
{
exec </dev/null
export LC_ALL=C
t() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }
T=$(mktemp -d 2>/dev/null || echo /tmp/lmice-describe.$$)
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
OS=$(uname -s)
FACTS=@FACTS@
USER_FACTS=@USER_FACTS@
@PACMAN@

# --- the root-only facts (access, firewall, what listens, containers,
# changed and unowned config files, crontabs, recent file changes, each
# account's keys, shell start files and scripts), Linux's: they take the
# longest, so they start here, beside the rest, into $T/root; their lines
# are printed where they always were, after the system part.
# lm_sudo: sudo's answer, for what lmice tweaks adds after this block (its
# presence look and copies.sh), so it is asked once, not three times.
if [ "$OS" = Linux ]; then
	R=/usr/libexec/linuxmice/lmice-root
	if [ "$(id -u)" = 0 ]; then
		lm_root() { sh -c "$FACTS" sh "$USER_FACTS"; }
	elif [ -x "$R" ] && sudo -n "$R" check >/dev/null 2>&1; then
		lm_root() { sudo -n "$R" facts; }
	elif sudo -n true 2>/dev/null; then
		lm_sudo=yes
		lm_root() { sudo -n sh -c "$FACTS" sh "$USER_FACTS"; }
	else
		lm_sudo=no
		lm_root() { t meta sudo no; sh -c "$FACTS" sh "$USER_FACTS"; }
	fi
	lm_root >"$T/root" &
	lm_root_pid=$!
fi

# --- system
if [ -r /etc/os-release ]; then . /etc/os-release; fi
if [ "$OS" = Darwin ]; then
	t system os "macOS $(sw_vers -productVersion 2>/dev/null)"
	t system memory_mb "$(($(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1048576))"
	t system cpus "$(sysctl -n hw.ncpu 2>/dev/null)"
else
	t system os "${PRETTY_NAME:-$OS}"
	t system memory_mb "$(awk '/^MemTotal/{print int($2/1024)}' /proc/meminfo 2>/dev/null)"
	t system cpus "$(nproc 2>/dev/null)"
	t system virt "$(systemd-detect-virt 2>/dev/null)"
	t system up_since "$(uptime -s 2>/dev/null)"
	t system timezone "$(cat /etc/timezone 2>/dev/null || timedatectl show -p Timezone --value 2>/dev/null)"
	[ -f /var/run/reboot-required ] && t system reboot_required yes
	# Arch and Omarchy: an updated kernel removed the running one's modules,
	# or Omarchy's own marker asks for one.
	if [ -d /var/lib/pacman/local ]; then
		{ [ -n "$(lm_arch_reboot /usr/lib/modules "$(uname -r)")" ] || [ -f "$HOME/.local/state/omarchy/reboot-required" ]; } && t system reboot_required yes
		lm_omarchy && t system omarchy yes
	fi
fi
t system host "$(hostname)"
t system arch "$(uname -m)"
t system kernel "$(uname -r)"
# macOS's / is the sealed system snapshot (27% on a Mac while
# the disk was 84% full): the data volume is what fills.
D=/; [ "$OS" = Darwin ] && [ -d /System/Volumes/Data ] && D=/System/Volumes/Data
t system disk "$(df -Pk "$D" | awk 'NR==2{printf "%d%% of %.0f GB used, %.0f GB free", $5, $2/1048576, $4/1048576}')"
if [ "$OS" = Darwin ]; then
@MAC@
fi
# The rest is Linux's. Not an exit: what lmice tweaks adds after this
# block (whether its tweaks' items are there) runs on a Mac too.
if [ "$OS" = Linux ]; then

# What follows runs beside the root-only facts into $T/after, and is
# printed after them (below), in the order it always was.
{

# --- network: addresses, WireGuard, what is missing
ip -br addr 2>/dev/null | awk '$1 != "lo" && NF > 2 {
	if ($1 ~ /^(docker[0-9]|br-|veth|virbr)/) { bridges++; next }
	a = ""; for (i = 3; i <= NF; i++) if ($i ~ /\// && $i !~ /^fe80/) a = a (a ? " " : "") $i
	if (a) print $1 "\t" a
} END { if (bridges) print "container bridges\t" bridges }' | while IFS='	' read -r dev addrs; do t network addr "$dev	$addrs"; done
ip -br link show type wireguard 2>/dev/null | awk '{print $1}' | while read -r wg; do t network wireguard "$wg"; done
command -v ss >/dev/null 2>&1 || t meta missing "ss (iproute2): what listens is not shown"
[ -d /run/systemd/system ] || t meta missing "a running systemd: units and services are not shown"

# --- runs: own units, services beyond the OS's own
for f in /etc/systemd/system/*.service /etc/systemd/system/*.timer /etc/systemd/system/*.path /etc/systemd/system/*.socket; do
	[ -f "$f" ] && [ ! -L "$f" ] || continue
	u=${f##*/}
	# key=value pairs: with --value systemctl prints in its own order.
	p=$(systemctl show "$u" -p Description -p ActiveState -p SubState -p Result -p UnitFileState -p NextElapseUSecRealtime -p LastTriggerUSec -p ExecMainExitTimestamp -p ExecMainStatus 2>/dev/null | paste -sd'	' -)
	t runs unit "$u	$p"
done
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
for f in "$HOME"/.config/systemd/user/*.service "$HOME"/.config/systemd/user/*.timer; do
	[ -f "$f" ] && [ ! -L "$f" ] || continue
	u=${f##*/}
	t runs user_unit "$u	$(systemctl --user show "$u" -p ActiveState --value 2>/dev/null)"
done
systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}' |
	grep -vE '^(systemd-|user@|getty@|serial-getty@|dbus|polkit|rsyslog|cron|udisks2|ModemManager|multipathd|networkd-dispatcher|irqbalance|qemu-guest-agent|chrony|atd|packagekit|accounts-daemon|rtkit-daemon|upower|colord|switcheroo|thermald|wpa_supplicant|avahi-daemon|cups|power-profiles-daemon|NetworkManager|kerneloops|bolt|fwupd|gdm|lightdm|sddm|snapd)' |
	sed 's/\.service$//' | paste -sd' ' - | while read -r s; do t runs services "$s"; done

# --- custom: what differs from a stock install
if [ -s /var/lib/dpkg/status ]; then
	sed -n 's/^Commandline: //p' /var/log/apt/history.log 2>/dev/null >"$T/cmd"
	for z in /var/log/apt/history.log.*.gz; do [ -f "$z" ] && zcat "$z" 2>/dev/null | sed -n 's/^Commandline: //p' >>"$T/cmd"; done
	awk '{ for (i=1; i<=NF; i++) if ($i == "install") { for (j=i+1; j<=NF; j++) if ($j !~ /^-/ && $j !~ /[=\/]/) print $j; break } }' "$T/cmd" | sed 's/:.*//' | sort -u >"$T/asked"
	if [ -s "$T/asked" ]; then
		# shellcheck disable=SC2046 # one word per package name
		dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' $(cat "$T/asked") 2>/dev/null | awk '$1 == "ii" {print $2}' | sort -u | paste -sd' ' - | while read -r p; do t custom installed "$p"; done
	fi
	apt-mark showhold 2>/dev/null | while read -r p; do t custom apt_hold "$p"; done
elif [ -d /var/lib/pacman/local ] && [ -r /etc/pacman.conf ]; then
	# Arch family: names given to `pacman -S` after the machine was made
	# (pacman.log; what its installer put there is the stock machine) and
	# still installed by name, packages built here or from the AUR,
	# IgnorePkg, and repositories beyond Arch's own.
	since=$(date -d "@$(($(stat -c %Y /etc/machine-id 2>/dev/null || echo 0) + 86400))" +%Y-%m-%dT%H:%M 2>/dev/null)
	for z in /var/log/pacman.log; do [ -r "$z" ] && lm_pacman_asked "$z" "${since:-0000}"; done | sort -u >"$T/asked"
	pacman -Qqe 2>/dev/null | sort -u >"$T/explicit"
	comm -12 "$T/asked" "$T/explicit" | paste -sd' ' - | while read -r p; do [ -n "$p" ] && t custom installed "$p"; done
	pacman -Qqm 2>/dev/null | paste -sd' ' - | while read -r p; do [ -n "$p" ] && t custom foreign "$p"; done
	lm_pacman_ignored /etc/pacman.conf | while read -r p; do t custom pacman_hold "$p"; done
	lm_pacman_repos /etc/pacman.conf | while read -r r; do t custom pacman_repo "$r"; done
fi
ls /etc/apt/sources.list.d 2>/dev/null | while read -r f; do t custom apt_source "$f"; done
# Programs the install image put there (Linux Mint's own wrappers, months
# older than the machine) are the stock machine: only ones made after the
# machine was (its /etc/machine-id) count.
first=$(stat -c %Y /etc/machine-id 2>/dev/null || echo 0)
find /usr/local/bin /usr/local/sbin /usr/local/libexec -maxdepth 1 \( -type f -o -type l \) -printf '%T@ %p\n' 2>/dev/null | sort -k2 |
	while read -r ts f; do
		case "$f" in *.bak* | *.pre-* | *.orig | *~) continue ;; esac
		[ "${ts%.*}" -ge "$first" ] && t custom program "$f"
	done
ls /opt 2>/dev/null | while read -r d; do t custom opt "/opt/$d"; done
ls /srv 2>/dev/null | while read -r d; do t custom srv "/srv/$d"; done
# The kernel command line beyond the boot loader's own words, and beyond
# what the boot loader's settings already said when the machine was made (a
# cloud image's console= lines).
stock=""
for g in /etc/default/grub /etc/default/grub.d/*.cfg; do
	[ -f "$g" ] && [ "$(stat -c %Y "$g" 2>/dev/null || echo 0)" -lt "$((${first:-0} + 86400))" ] &&
		stock="$stock $(sed -n 's/^GRUB_CMDLINE_LINUX[A-Z_]*="\(.*\)"/\1/p' "$g" | tr '\n' ' ')"
done
for a in $(cat /proc/cmdline 2>/dev/null); do
	case "$a" in BOOT_IMAGE=* | root=* | ro | rw | quiet | splash | initrd=* | vt.handoff=* | '$vt_handoff') continue ;; esac
	case " $stock " in *" $a "*) continue ;; esac
	t custom kernel_arg "$a"
done
command -v snap >/dev/null 2>&1 && snap list 2>/dev/null | awk 'NR > 1 && $1 !~ /^(core[0-9]*|snapd|bare|gnome-.*|gtk-common-themes|mesa-.*)$/ {print $1}' | paste -sd' ' - | while read -r s; do [ -n "$s" ] && t custom snap "$s"; done

# --- changes: the package manager's recent runs (files: the root half)
for z in /var/log/apt/history.log /var/log/apt/history.log.1.gz; do [ -f "$z" ] && zcat -f "$z" 2>/dev/null; done | awk '
	/^Start-Date:/ {d = $2 " " substr($3, 1, 5); c = ""; n = 0}
	/^Commandline:/ {c = substr($0, 14); if (length(c) > 120) c = substr(c, 1, 117) "..."}
	/^(Install|Upgrade|Remove|Purge):/ {k = $1; sub(/:/, "", k); m = gsub(/\),/, "&") + 1; a = a (a ? ", " : "") tolower(k) " " m}
	/^End-Date:/ {print d "\t" (c ? c : "automatic") "\t" a; a = ""}' | sort -r | head -6 | while IFS= read -r line; do t changes apt "$line"; done
[ -r /var/log/pacman.log ] && lm_pacman_runs /var/log/pacman.log | sort -r | head -6 | while IFS= read -r line; do t changes pacman "$line"; done
} >"$T/after"
# The root-only facts first, then the rest, as when they ran one by one.
wait "$lm_root_pid"
cat "$T/root" "$T/after"
fi
}
