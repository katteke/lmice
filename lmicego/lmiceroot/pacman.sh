# pacman.sh: readers of pacman's own files, for the probes of an Arch
# family system (Arch Linux, Omarchy). POSIX sh and awk; each function only
# reads the files it is given, so a test hands it sample files. Put before
# a probe that uses it (lmiceroot.PacmanLib).

# lm_pacman_backup DBDIR: each package's backup files (pacman's config
# files) with the MD5 sum it installed them with, as `md5sum -c` reads them,
# from the %BACKUP% part of each package's `files` (an entry without a sum,
# `(null)`, is left out).
# DBDIR is pacman's local database, /var/lib/pacman/local.
lm_pacman_backup() {
	for lm_f in "$1"/*/files; do [ -f "$lm_f" ] && cat "$lm_f"; done | awk '
		/^%/ { s = $0; next }
		s == "%BACKUP%" && NF {
			n = split($0, a, "\t")
			if (n == 2 && length(a[2]) == 32 && a[2] !~ /[^0-9a-f]/) print a[2] "  /" a[1]
		}'
}

# lm_pacman_owned DBDIR: every file a package installed, one absolute path
# a line (folders left out).
lm_pacman_owned() {
	for lm_f in "$1"/*/files; do [ -f "$lm_f" ] && cat "$lm_f"; done | awk '
		/^%/ { s = $0; next }
		s == "%FILES%" && NF && $0 !~ /\/$/ { print "/" $0 }'
}

# lm_pacman_asked LOG SINCE [UNTIL]: the package names given on a
# `pacman -S` line in pacman's log (LOG, /var/log/pacman.log) at or after
# SINCE and, when given, before UNTIL (YYYY-MM-DDTHH:MM), one a line.
# Options and their values, files and repository prefixes (extra/NAME) are
# left out.
lm_pacman_asked() {
	awk -v since="$2" -v until="${3:-}" '
		/\] \[PACMAN\] Running / {
			t = substr($0, 2, index($0, "]") - 2); sub(/ /, "T", t)
			if (substr(t, 1, 16) < since || until != "" && substr(t, 1, 16) >= until) next
			c = substr($0, index($0, "\047") + 1); sub(/\047[^\047]*$/, "", c)
			n = split(c, w, " ")
			if (w[1] !~ /(^|\/)pacman$/) next
			sync = 0; skip = 0
			for (i = 2; i <= n; i++) {
				if (skip) { skip = 0; continue }
				if (w[i] ~ /^--(sync)$/ || w[i] ~ /^-S[a-zA-Z]*$/) { sync = 1; continue }
				if (w[i] ~ /^(-r|-b|--root|--dbpath|--cachedir|--config|--logfile|--gpgdir|--hookdir|--arch|--sysroot|--ignore|--ignoregroup|--assume-installed|--overwrite|--print-format|--color)$/) { skip = 1; continue }
				if (w[i] ~ /^-/) continue
				p = w[i]; sub(/^[a-z0-9-]+\//, "", p)
				if (p ~ /\// || p !~ /^[a-z0-9@._+-]+$/) continue
				names[++k] = p
			}
			if (sync) for (j = 1; j <= k; j++) print names[j]
			k = 0
		}' "$1"
}

# lm_pacman_runs LOG: pacman's transactions in its log, one a line as
# TIME<TAB>COMMAND<TAB>WHAT (2026-11-02 10:15<TAB>pacman -Syu<TAB>upgrade 12,
# install 1), oldest first. COMMAND is the `pacman` line that started it,
# "automatic" when the log names none.
lm_pacman_runs() {
	awk '
		{ t = substr($0, 2, index($0, "]") - 2); sub(/T/, " ", t); t = substr(t, 1, 16) }
		/\] \[PACMAN\] Running / {
			c = substr($0, index($0, "\047") + 1); sub(/\047[^\047]*$/, "", c)
			if (length(c) > 120) c = substr(c, 1, 117) "..."
			next
		}
		/\] \[ALPM\] transaction started/ { open = 1; st = t; ni = nu = nr = nd = nre = 0; next }
		open && /\] \[ALPM\] installed / { ni++ }
		open && /\] \[ALPM\] upgraded / { nu++ }
		open && /\] \[ALPM\] removed / { nr++ }
		open && /\] \[ALPM\] downgraded / { nd++ }
		open && /\] \[ALPM\] reinstalled / { nre++ }
		open && /\] \[ALPM\] transaction (completed|failed|interrupted)/ {
			a = ""
			if (nu) a = a (a ? ", " : "") "upgrade " nu
			if (ni) a = a (a ? ", " : "") "install " ni
			if (nr) a = a (a ? ", " : "") "remove " nr
			if (nd) a = a (a ? ", " : "") "downgrade " nd
			if (nre) a = a (a ? ", " : "") "reinstall " nre
			if (/transaction failed/) a = a (a ? ", " : "") "failed"
			if (a != "") print st "\t" (c != "" ? c : "automatic") "\t" a
			open = 0; c = ""
		}' "$1"
}

# lm_pacman_times LOG: the time of each change pacman's log records, as
# `YYYY-MM-DD HH:MM:SS` a line (local time, as dpkg.log writes it).
lm_pacman_times() {
	awk '/\] \[ALPM\] (installed|upgraded|removed|downgraded|reinstalled) / {
		t = substr($0, 2, index($0, "]") - 2)
		d = substr(t, 1, 10); h = substr(t, 12, 8)
		if (h !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) h = substr(h, 1, 5) ":00"
		if (d ~ /^[0-9]+-[0-9][0-9]-[0-9][0-9]$/ && h ~ /^[0-9][0-9]:[0-9][0-9]:00$|^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) print d " " h
	}' "$1"
}

# lm_pacman_mismatch: of `pacman -Qkk`'s answer on stdin, each file whose
# contents differ from what its package was built with, as
# pkgfile=PACKAGE|PATH. Backup files (configuration), a changed time or
# owner alone and a file this account cannot read are left out.
lm_pacman_mismatch() {
	awk '/^warning: [^ ]+: \/.* \((Size|MD5 checksum|SHA256 checksum) mismatch\)$/ {
		p = $2; sub(/:$/, "", p)
		f = substr($0, index($0, ": /") + 2); sub(/ \([^(]*\)$/, "", f)
		print "pkgfile=" p "|" f
	}'
}

# lm_pacman_ignored CONF: the packages pacman's settings never upgrade
# (IgnorePkg, and IgnoreGroup as @GROUP), from pacman.conf and the files
# its [options] Include.
lm_pacman_ignored() {
	awk '
		/^[ \t]*\[/ { s = $0; gsub(/[][ \t]/, "", s); next }
		s == "options" && /^[ \t]*Ignore(Pkg|Group)[ \t]*=/ {
			g = ($0 ~ /IgnoreGroup/)
			v = $0; sub(/^[^=]*=/, "", v); sub(/#.*/, "", v)
			n = split(v, w, /[ \t]+/)
			for (i = 1; i <= n; i++) if (w[i] != "") print (g ? "@" : "") w[i]
		}' "$1"
}

# lm_pacman_repos CONF: the repositories pacman.conf names beyond Arch's
# own (core, extra, multilib and their testing ones) and Arch Linux ARM's.
lm_pacman_repos() {
	awk '
		/^[ \t]*\[/ { s = $0; gsub(/[][ \t]/, "", s)
			if (s !~ /^(options|core|extra|multilib|core-testing|extra-testing|multilib-testing|gnome-unstable|kde-unstable|testing|community|community-testing|alarm|aur)$/) print s }' "$1"
}

# lm_arch_reboot MODDIR RELEASE: an Arch kernel's update removes the
# running kernel's modules, so a reboot is due when no kernel installed in
# MODDIR (/usr/lib/modules) is RELEASE (uname -r). Prints the newest
# installed kernel's modules.builtin when one is due, else nothing.
lm_arch_reboot() {
	[ -n "$2" ] && [ -f "$1/$2/modules.builtin" ] && return 0
	ls -t "$1"/*/modules.builtin 2>/dev/null | head -n 1
}

# lm_omarchy: whether this Arch system is Omarchy (its own package, its
# command or its os-release ID).
lm_omarchy() {
	[ -r /etc/os-release ] && grep -Eq '^ID="?omarchy"?$' /etc/os-release && return 0
	command -v omarchy >/dev/null 2>&1 || [ -x "$HOME/.local/share/omarchy/bin/omarchy" ]
}
