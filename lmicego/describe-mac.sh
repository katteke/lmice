	# --- macOS (describe-mac.sh, in describe-probe.sh's block): read as the
	# account, without root, with macOS's own tools and in well under a second
	# on an 8 GB Mac. What only root can read (other accounts' keys, sshd -T,
	# login items: sfltool dumpbtm) is said, not guessed.
	# access: the people's accounts (uid 501 up), each one's keys and shell
	# start files as far as this account can read them, sshd, and MDM.
	me=$(id -un)
	dscl . -list /Users UniqueID 2>/dev/null | awk '$2 >= 500 && $1 !~ /^_/ {print $1, $2}' | while read -r u uid; do
		sh_=$(dscl . -read "/Users/$u" UserShell 2>/dev/null | awk '{print $2}')
		home_=$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
		if [ "$u" = "$me" ]; then
			FIRST_UID=501 sh -c "$USER_FACTS" sh "$u" "$uid" "$home_" "$sh_"
		else
			t access user "$u	$uid	${sh_##*/}	?	$(id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -xE 'admin|wheel' | paste -sd, -)	(another account's keys need root)"
		fi
	done
	ls /etc/sudoers.d 2>/dev/null | while read -r f; do t custom etc_file "/etc/sudoers.d/$f	sudo rules (read with root)"; done
	# Remote Login is sshd on port 22, started by launchd for each login; the
	# first PasswordAuthentication in its drop-ins (read in order before
	# sshd_config) is the one that counts.
	if netstat -anp tcp 2>/dev/null | awk '$6 == "LISTEN" && $4 ~ /[.]22$/ {f = 1} END {exit !f}'; then
		pw=$(for f in /etc/ssh/sshd_config.d/* /etc/ssh/sshd_config; do [ -r "$f" ] && awk -v f="$f" 'tolower($1) == "passwordauthentication" {print $2 " (" f ")"; exit}' "$f"; done 2>/dev/null | head -n 1)
		[ -n "$pw" ] || pw="yes (OpenSSH's default)"
		t access sshd "Remote Login on (launchd's sshd, port 22); PasswordAuthentication $pw"
	else
		t access sshd "Remote Login off"
	fi
	t access mdm "$(profiles status -type enrollment 2>/dev/null | paste -sd';' - | sed 's/;/; /g')"
	for f in "/Library/Managed Preferences"/*.plist "/Library/Managed Preferences/$me"/*.plist; do
		[ -f "$f" ] && t custom managed "${f##*/}"
	done
	ls /etc/ssh/sshd_config.d 2>/dev/null | grep -vx '100-macos.conf' | while read -r f; do t custom etc_file "/etc/ssh/sshd_config.d/$f	sshd settings"; done
	ls /etc/resolver 2>/dev/null | while read -r f; do t custom etc_file "/etc/resolver/$f	a DNS resolver for one domain"; done
	# lmice's own block (`lmice https names`, between its two marker lines)
	# is lmice's, not an unexplained change.
	n=$(awk '/^# lmice https names/{skip=1} /^# end lmice https names/{skip=0; next} skip{next} {print}' /etc/hosts 2>/dev/null | grep -cvE '^[[:space:]]*(#|$)|^127\.0\.0\.1[[:space:]]+localhost[[:space:]]*$|^255\.255\.255\.255[[:space:]]+broadcasthost[[:space:]]*$|^::1[[:space:]]+localhost[[:space:]]*$')
	[ "${n:-0}" -gt 0 ] && t custom etc_file "/etc/hosts	$n line(s) added"
	# network: addresses (the netmask as a prefix), the application firewall,
	# and what listens: every socket from netstat, with its program where it
	# is this account's (lsof); launchd's and root's show as "(root's)".
	ifconfig 2>/dev/null | awk '
		/^[a-z]/ {i = $1; sub(/:$/, "", i)}
		$1 == "inet" && i != "lo0" {
			m = ""; for (k = 2; k < NF; k++) if ($k == "netmask") m = $(k + 1)
			b = 0; h = "0123456789abcdef"; m = tolower(substr(m, 3))
			for (k = 1; k <= length(m); k++) { d = index(h, substr(m, k, 1)) - 1; while (d) { b += d % 2; d = int(d / 2) } }
			a[i] = a[i] (a[i] ? " " : "") $2 "/" b
		}
		END {for (i in a) print i "\t" a[i]}' | sort | while IFS='	' read -r dev addrs; do t network addr "$dev	$addrs"; done
	f=/usr/libexec/ApplicationFirewall/socketfilterfw
	if [ -x "$f" ]; then
		signed=$("$f" --getallowsigned 2>/dev/null)
		t network macos_firewall "$("$f" --getglobalstate 2>/dev/null | sed -n 's/.*(State = \([0-9]*\)).*/\1/p')|$("$f" --getstealthmode 2>/dev/null | sed -n 's/.*stealth mode is \([a-z]*\).*/\1/p')|$("$f" --getblockall 2>/dev/null | sed -n 's/.*block all state set to \([a-z]*\).*/\1/p')|$(printf '%s\n' "$signed" | sed -n 's/.*built-in signed software \([A-Z]*\).*/\1/p')|$(printf '%s\n' "$signed" | sed -n 's/.*downloaded signed software \([A-Z]*\).*/\1/p')"
	fi
	lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 {print $9 "\t" $1}' | sort -u >"$T/own"
	netstat -anp tcp 2>/dev/null | awk '$6 == "LISTEN" {a = $4; n = split(a, p, "."); port = p[n]; host = substr(a, 1, length(a) - length(port) - 1); if (index(host, ":")) host = "[" host "]"; print host ":" port}' | sort -u |
		while read -r a; do
			p=$(awk -F'\t' -v a="$a" '$1 == a {print $2; exit}' "$T/own")
			[ -n "$p" ] || p="(root's)"
			t network listen "tcp	$a	$p"
		done
	# runs: launchd jobs outside Apple's own (Apple's live in /System), with
	# their state and program; Homebrew's services are among them
	# (homebrew.mxcl.NAME).
	for f in /Library/LaunchDaemons/*.plist /Library/LaunchAgents/*.plist "$HOME"/Library/LaunchAgents/*.plist; do
		[ -f "$f" ] || continue
		l=${f##*/}; l=${l%.plist}
		prog=$(plutil -extract Program raw -o - "$f" 2>/dev/null || plutil -extract ProgramArguments.0 raw -o - "$f" 2>/dev/null)
		case "$f" in
		/Library/LaunchDaemons/*)
			scope=daemon
			st=$(launchctl print "system/$l" 2>/dev/null | awk '$1 == "state" {print $3; exit}') ;;
		*)
			scope=agent; case "$f" in "$HOME"/*) scope="user agent" ;; esac
			st=$(launchctl list 2>/dev/null | awk -v l="$l" '$3 == l {print ($1 == "-" ? "loaded, exit " $2 : "running"); exit}') ;;
		esac
		t runs launchd "$scope	$l	${st:-not loaded}	$prog	$f"
	done
	t meta note "login items are not read: they need root (sudo sfltool dumpbtm)"
	# custom: what Homebrew installed by name (its own receipts, without
	# starting brew) and its casks; programs in /usr/local/bin that are not an
	# app's own link; sleep off altogether (pmset).
	for p in /opt/homebrew /usr/local; do
		[ -d "$p/Cellar" ] || [ -d "$p/Caskroom" ] || continue
		b=$(grep -lE '"installed_on_request": *true' "$p"/Cellar/*/*/INSTALL_RECEIPT.json 2>/dev/null | awk -F/ '{print $(NF-2)}' | sort -u | paste -sd' ' -)
		[ -n "$b" ] && t custom brew "$b"
		c=$(ls "$p/Caskroom" 2>/dev/null | paste -sd' ' -)
		[ -n "$c" ] && t custom cask "$c"
	done
	for f in /usr/local/bin/* /usr/local/sbin/*; do
		[ -e "$f" ] || [ -L "$f" ] || continue
		case "$(readlink "$f" 2>/dev/null)" in /Applications/*.app/* | ../Cellar/* | /usr/local/Cellar/*) continue ;; esac
		t custom program "$f"
	done
	ioreg -r -n IOPMrootDomain -d 1 2>/dev/null | grep -q '"SleepDisabled" = Yes' && t custom pmset "disablesleep	1	sleep off altogether: it stays on with the lid closed, on battery too"
	# Low Power Mode on for a power source (macOS's default is off).
	pmset -g custom 2>/dev/null | grep -qE '^ *lowpowermode +1' && t custom pmset "lowpowermode	1	Low Power Mode on for at least one power source"
