# --- actors (lmice describe, tweaks, events, services logs): what the units a
# person added act on. Read-only, POSIX sh and awk. For each own unit (the
# system's in /etc/systemd/system, files of their own and drop-ins, and this
# user's in ~/.config/systemd/user) its Exec lines and the scripts they run (a
# local text file: read, never run) are searched for commands that act on
# something else: systemctl restart|stop|start|kill|try-restart, service X
# restart, nmcli connect|disconnect|up|down|reapply (and wpa_cli, iw,
# rfkill), ip link set, reboot and shutdown, docker restart|stop|kill|start,
# kill, pkill and killall, tailscale up|down, modprobe -r and rmmod. Only
# what matched leaves the machine (the action and its target, a plain name
# or "?"), never a line of a script: a script may hold a secret.
#
# Prints, in describe's PART<TAB>KEY<TAB>FIELDS format:
#   runs acts UNIT SCOPE VERB TARGET VIA   SCOPE system or user; VIA the script, or "unit"
#   runs logs_as UNIT SCOPE NAME,...       the names its lines carry in the journal
#   runs triggers UNIT SCOPE UNIT          a timer, path or socket and the unit it starts
# and keeps the acts and names in $ACTS for restarts.sh: one
# "UNIT<TAB>SCOPE<TAB>NAME" line per name. ACTORS_ROOT (tests only) goes
# before every system path, and its home/ is the home.
# A script this account cannot read (a root-only one) comes from
# lmice-probe.service's snapshot (ADR 0123 part a) while it is fresh: the
# probe runs this same script as root over the system's units
# (ACTORS_SCOPE=system, lmice-root's snapshot) and keeps its acts lines,
# which are taken here for the scripts this account could not read. Without
# a fresh snapshot such a script is read once through sudo -n, as before.
# ACTORS_SNAP (tests only) is the snapshot's folder.
{
AR=${ACTORS_ROOT:-}
AS=${ACTORS_SCOPE:-}
AS_SNAP=
if [ -z "$AS" ] && [ "$(id -u)" != 0 ] && { [ -z "$AR" ] || [ -n "${ACTORS_SNAP:-}" ]; }; then
	as_d=${ACTORS_SNAP:-/var/lib/lmice-probe}
	as_t=$(cat "$as_d/taken" 2>/dev/null)
	case "$as_t" in "" | *[!0-9]*) ;; *) [ $(($(date +%s) - as_t)) -le 1200 ] && [ -r "$as_d/actors" ] && AS_SNAP=$as_d/actors ;; esac
fi
# This user's home (in tests the fixture's home folder).
UH=$HOME
[ -n "$AR" ] && UH="$AR/home"
# In describe's own temporary folder when there is one (it is removed on
# exit); restarts.sh removes $ACTS after reading it.
if [ -n "$T" ] && [ -d "$T" ]; then ACTS="$T/acts" AW="$T/actw"; else
	ACTS=$(mktemp 2>/dev/null || echo "/tmp/lmice-acts.$$")
	AW=$(mktemp 2>/dev/null || echo "/tmp/lmice-actw.$$")
fi
: >"$ACTS"
: >"$AW"
# A file the account cannot read (a root-only script) is read with sudo -n
# where that needs no password, as describe does; never in tests, never
# where describe found sudo closed (lm_sudo), and never a file the account
# can tell is not there (ar_gone): units naming programs that were removed
# cost four sudo commands in every Attention run. It is read once.
ar_read() {
	[ -r "$AR$1" ] && { cat -- "$AR$1" 2>/dev/null; return 0; }
	[ -z "$AR" ] && [ "$(id -u)" != 0 ] && [ "${lm_sudo:-}" != no ] && ! ar_gone "$1" && sudo -n cat -- "$1" 2>/dev/null </dev/null
}
# ar_gone: $1 is not there, and this account can tell: the nearest folder
# above it that exists is one it may look into (a symbolic link counts as
# there, wherever it points).
ar_gone() {
	if [ -e "$1" ] || [ -L "$1" ]; then return 1; fi
	# Each step drops one slash; a word with none left ends the walk.
	ar_d=$1
	while case "$ar_d" in */*) ar_d=${ar_d%/*} ;; *) ar_d= ;; esac; [ -n "$ar_d" ] && [ ! -e "$ar_d" ]; do :; done
	[ -x "${ar_d:-/}" ]
}
# The unit files, then one awk over all of them (a sed or three per unit
# took seconds on a busy machine): UNIT SCOPE KEY VALUE lines for Unit=,
# SyslogIdentifier= and the Exec lines.
# The probe (ACTORS_SCOPE=system) reads the system's units alone.
[ "$AS" = system ] && UH=/nonexistent
for f in "$AR"/etc/systemd/system/*.service "$AR"/etc/systemd/system/*.timer "$AR"/etc/systemd/system/*.path \
	"$AR"/etc/systemd/system/*.socket "$AR"/etc/systemd/system/*.service.d/*.conf \
	"$UH"/.config/systemd/user/*.service "$UH"/.config/systemd/user/*.timer; do
	[ -f "$f" ] && [ ! -L "$f" ] || continue
	case "$f" in "$UH"/.config/*) scope=user ;; *) scope=system ;; esac
	case "$f" in */*.d/*.conf) u=${f%/*}; u=${u##*/}; u=${u%.d} ;; *) u=${f##*/} ;; esac
	case "$u" in *[!A-Za-z0-9_.@:-]*) continue ;; esac
	printf '%s\t%s\t%s\n' "$u" "$scope" "$f"
done | head -n 300 | awk -F '\t' '{
	u = $1; s = $2; f = $3; n = 0
	if (u ~ /\.(timer|path|socket)$/) { t = u; sub(/\.[a-z]+$/, ".service", t) }
	while ((getline l < f) > 0) {
		sub(/^[ \t]+/, "", l)
		if (l ~ /^Unit[ \t]*=/ && u ~ /\.(timer|path|socket)$/) { sub(/^Unit[ \t]*=[ \t]*/, "", l); t = l }
		else if (l ~ /^SyslogIdentifier[ \t]*=/) { sub(/^SyslogIdentifier[ \t]*=[ \t]*/, "", l); print u "\t" s "\tname\t" l }
		else if (l ~ /^Exec[A-Za-z]*[ \t]*=/ && n++ < 50) { sub(/^Exec[A-Za-z]*[ \t]*=[ \t]*/, "", l); print u "\t" s "\texec\t" l }
	}
	close(f)
	if (u ~ /\.(timer|path|socket)$/) print u "\t" s "\ttrigger\t" t
	else print u "\t" s "\tname\t" substr(u, 1, length(u) - (u ~ /\.service$/ ? 8 : 0))
}' >"$AW.units"
awk -F '\t' '$3 == "trigger" && $4 ~ /^[A-Za-z0-9_.@:-]+$/ { print "runs\ttriggers\t" $1 "\t" $2 "\t" $4 }' "$AW.units"
awk -F '\t' '$3 == "exec" { print $1 "\t" $2 "\tunit\t" $4 }' "$AW.units" >"$AW"
awk -F '\t' '$3 == "name" && $4 ~ /^[A-Za-z0-9_.@:-]+$/ { print $1 "\t" $2 "\t" $4 }' "$AW.units" >"$ACTS.names"
# Every absolute path in an Exec line that is a script (#! first, or after
# sh, bash, python ...), at most 1 MB, read once whichever units run it.
awk -F '\t' '$3 == "exec" {
	n = split($4, w, /[ \t]+/); prev = ""
	for (i = 1; i <= n; i++) {
		p = w[i]; sub(/^[-@:+!]+/, "", p); gsub(/^["\047]|["\047;]$/, "", p)
		if (p ~ /^\/[A-Za-z0-9_.\/@:+-]+$/) print p "\t" (prev ~ /^(sh|bash|dash|zsh|ksh|python3?|perl|ruby|node)$/ ? "interp" : "") "\t" $1 "\t" $2
		b = p; sub(/.*\//, "", b); prev = b
	}
}' "$AW.units" | sort -u >"$AW.paths"
: >"$AW.snap"
cut -f 1 "$AW.paths" | sort -u | head -n 200 | while IFS= read -r p; do
	interp=$(awk -F '\t' -v p="$p" '$1 == p && $2 == "interp" { print "yes"; exit }' "$AW.paths")
	src=$AR$p
	if [ ! -r "$src" ]; then
		# Root's alone: the probe's acts for it, else one read through sudo.
		if [ -n "$AS_SNAP" ]; then printf '%s\n' "$p" >>"$AW.snap"; continue; fi
		ar_read "$p" | head -c 1048577 >"$AW.raw"
		src=$AW.raw
	fi
	head2=$(head -c 2 "$src" 2>/dev/null)
	[ "$head2" = '#!' ] || [ -n "$interp" ] || continue
	size=$(head -c 1048577 "$src" 2>/dev/null | wc -c)
	[ "$size" -gt 0 ] && [ "$size" -le 1048576 ] || continue
	head -n 5000 "$src" 2>/dev/null | tr -d '\r' >"$AW.script"
	awk -F '\t' -v p="$p" '$1 == p { print $3 "\t" $4 }' "$AW.paths" | sort -u | while IFS='	' read -r u scope; do
		awk -v u="$u" -v s="$scope" -v p="$p" '{ print u "\t" s "\t" p "\t" $0 }' "$AW.script" >>"$AW"
		printf '%s\t%s\t%s\n' "$u" "$scope" "${p##*/}" >>"$ACTS.names"
	done
done
awk -F '\t' '
function base(w) { sub(/.*\//, "", w); return w }
# A target: a plain name, else "?" (a variable, a pattern, text in quotes).
function clean(w) {
	if (w == "" || w ~ /\$/ || w !~ /^[A-Za-z0-9_.@:+\/-]+$/ || length(w) > 64) return "?"
	return w
}
function unitname(w) { w = clean(w); if (w != "?") sub(/\.service$/, "", w); return w }
function emit(verb, target,    k) {
	k = U "\t" SC "\t" verb "\t" target
	if (k in seen) return
	seen[k] = 1
	print "runs\tacts\t" U "\t" SC "\t" verb "\t" target "\t" VIA
}
function isprefix(a, full) { return a != "" && index(full, a) == 1 }
# One simple command: its wrappers (sudo, timeout 30s, env, nice ...) and
# keywords skipped, then what it acts on.
function act(cmd,    w, nw, i, v, j, verb, n, obj, sub2, last, found) {
	nw = split(cmd, w, /[ \t]+/)
	i = 1
	while (i <= nw) {
		v = w[i]
		if (v == "" || v ~ /^(if|then|else|elif|do|while|until|!|time|exec|command|builtin|nohup|setsid|stdbuf)$/ || v ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { i++; continue }
		if (v ~ /^(sudo|doas|env|nice|ionice|chrt|flock)$/) {
			i++
			# Options that take a word: sudo -u USER, nice -n 10, ionice -c 2, env -u VAR.
			while (i <= nw && w[i] ~ /^-/) { if ((v ~ /^(sudo|doas)$/ && w[i] ~ /^-[ugpCDhrtTU]$/) || (v == "nice" && w[i] == "-n") || (v == "ionice" && w[i] ~ /^-[cnp]$/) || (v == "env" && w[i] ~ /^-[uSC]$/)) i++; i++ }
			continue
		}
		if (v == "timeout") {
			i++
			while (i <= nw && w[i] ~ /^-/) { if (w[i] ~ /^-[sk]$/) i++; i++ }
			i++
			continue
		}
		break
	}
	if (i > nw) return
	v = base(w[i]); i++
	if (v == "systemctl") {
		verb = ""
		for (; i <= nw; i++) {
			if (w[i] == "") continue
			if (w[i] ~ /^-/) { if (w[i] ~ /^(-[HMtpson]|--(host|machine|type|property|signal|kill-whom|lines|output|job-mode|state))$/) i++; continue }
			if (verb == "") {
				verb = w[i]
				if (verb ~ /^(reboot|poweroff|halt|kexec|soft-reboot)$/) { emit("reboot", "the machine"); return }
				if (verb ~ /^(restart|try-restart|reload-or-restart|try-reload-or-restart|condrestart|force-reload)$/) verb = "restart"
				else if (verb !~ /^(stop|start|kill)$/) return
				continue
			}
			emit(verb, unitname(w[i]))
		}
		return
	}
	if (v == "service" || v == "invoke-rc.d" || v == "rc-service") {
		n = ""
		for (; i <= nw; i++) {
			if (w[i] == "" || w[i] ~ /^-/) continue
			if (n == "") { n = w[i]; continue }
			verb = w[i]
			if (verb ~ /^(restart|try-restart|condrestart|force-reload|force-restart)$/) emit("restart", unitname(n))
			else if (verb ~ /^(stop|start)$/) emit(verb, unitname(n))
			return
		}
		return
	}
	if (v == "nmcli") {
		obj = ""; verb = ""
		for (; i <= nw; i++) {
			if (w[i] == "") continue
			if (w[i] ~ /^-/) { if (w[i] ~ /^(-[gfwmce]|--(get-values|fields|wait|mode|colors|escape))$/) i++; continue }
			if (obj == "") { obj = w[i]; continue }
			verb = w[i]; break
		}
		# nmcli device wifi connect NAME connects too.
		if ((isprefix(obj, "connection") && verb ~ /^(up|down)$/) ||
			(isprefix(obj, "device") && (verb ~ /^(connect|disconnect|reapply|up|down)$/ || verb == "wifi" && cmd ~ /[ \t]connect([ \t]|$)/)) ||
			(isprefix(obj, "networking") && verb ~ /^(on|off)$/) ||
			(isprefix(obj, "radio") && cmd ~ /[ \t](on|off)([ \t]|$)/))
			emit("network", "the network connection")
		return
	}
	# Wi-Fi by hand: wpa_cli reconnect, iw dev X disconnect, rfkill block.
	if ((v == "wpa_cli" && cmd ~ /[ \t](reconnect|reassociate|disconnect|reattach)([ \t]|$)/) ||
		(v == "iw" && cmd ~ /[ \t](connect|disconnect)([ \t]|$)/) ||
		(v == "rfkill" && cmd ~ /[ \t](block|unblock)([ \t]|$)/)) {
		emit("network", "the network connection")
		return
	}
	# A driver taken out (and put back): modprobe -r NAME, rmmod NAME.
	if ((v == "modprobe" && cmd ~ /[ \t](-r|--remove)([ \t]|$)/) || v == "rmmod") {
		for (j = nw; j >= i; j--) if (w[j] != "" && w[j] !~ /^-/) { emit("module", clean(w[j])); return }
		return
	}
	if (v == "ip") {
		while (i <= nw && (w[i] == "" || w[i] ~ /^-/)) i++
		if (!isprefix(w[i], "link")) return
		i++
		if (!isprefix(w[i], "set")) return
		i++
		if (w[i] == "dev") i++
		n = w[i]
		for (j = i + 1; j <= nw; j++) if (w[j] == "up" || w[j] == "down") { emit("link", clean(n)); return }
		return
	}
	if (v == "ifup" || v == "ifdown") {
		for (; i <= nw; i++) if (w[i] != "" && w[i] !~ /^-/) { emit("link", clean(w[i])); return }
		return
	}
	if (v ~ /^(reboot|poweroff|halt)$/) { emit("reboot", "the machine"); return }
	if (v == "shutdown") { if (cmd !~ /[ \t]-c([ \t]|$)/) emit("reboot", "the machine"); return }
	if (v == "docker" || v == "podman") {
		sub2 = ""
		for (; i <= nw; i++) {
			if (w[i] == "") continue
			if (w[i] ~ /^-/) { if (w[i] ~ /^(-[Hcl]|--(host|context|config|log-level))$/) i++; continue }
			if (sub2 == "" && w[i] == "container") continue
			if (sub2 == "") {
				sub2 = w[i]
				if (sub2 == "compose") {
					for (i++; i <= nw; i++) {
						if (w[i] == "" ) continue
						if (w[i] ~ /^-/) { if (w[i] ~ /^(-[fp]|--(file|project-name|env-file|profile))$/) i++; continue }
						if (w[i] ~ /^(restart|stop|kill|start|down)$/) emit("container-" (w[i] == "down" ? "stop" : w[i]), "a compose project")
						return
					}
					return
				}
				if (sub2 !~ /^(restart|stop|kill|start)$/) return
				continue
			}
			emit("container-" sub2, clean(w[i]))
		}
		return
	}
	if (v == "kill") {
		found = 0
		for (; i <= nw; i++) {
			if (w[i] == "") continue
			if (w[i] ~ /^-(0|l|L|s[ \t]*0)$/ || w[i] == "-SIG0") return
			if (w[i] ~ /^-[sn]$/) { if (w[i + 1] == "0") return; i++; continue }
			if (w[i] ~ /^-/) continue
			found = 1
		}
		if (found) emit("kill-process", "?")
		return
	}
	if (v == "pkill" || v == "killall") {
		last = ""
		for (; i <= nw; i++) {
			if (w[i] == "") continue
			if (w[i] == "-0") return
			if (w[i] ~ /^(-[sugGPtFUe]|--(signal|euid|uid|group|pgroup|parent|terminal|pidfile|session|ns|nslist|user))$/) { if (w[i + 1] == "0") return; i++; continue }
			if (w[i] ~ /^-/) continue
			last = w[i]
		}
		if (last != "") emit("kill-process", clean(base(last)))
		return
	}
	if (v == "tailscale") {
		for (; i <= nw; i++) {
			if (w[i] == "" || w[i] ~ /^-/) continue
			if (w[i] == "up" || w[i] == "down") emit("tailscale", w[i])
			return
		}
	}
}
{
	U = $1; SC = $2; VIA = $3; line = $0
	sub(/^[^\t]*\t[^\t]*\t[^\t]*\t/, "", line)
	if (line ~ /^[ \t]*#/) next
	sub(/[ \t]#.*/, "", line)
	if (VIA == "unit") sub(/^[-@:+!]+/, "", line)
	# Text in quotes: one plain word keeps its text, the script of sh -c (or
	# an Exec line) is read as commands, anything else becomes one "?".
	out = ""
	while (match(line, /"[^"]*"|\047[^\047]*\047/)) {
		q = substr(line, RSTART + 1, RLENGTH - 2)
		before = substr(line, 1, RSTART - 1)
		if (before ~ /-c[ \t]*$/ || (VIA == "unit" && before !~ /(echo|printf|logger)[ \t]/)) q = ";" q ";"
		else if (q !~ /^[A-Za-z0-9_.@:\/$+-]*$/) q = "?"
		out = out before q
		line = substr(line, RSTART + RLENGTH)
	}
	line = out line
	# Redirections are not words of the command (2>&1 is no separator).
	gsub(/[0-9]*>&[0-9-]+/, " ", line)
	gsub(/[0-9&]*>>?[ \t]*[^ \t;|&()]+/, " ", line)
	gsub(/<[ \t]*[^ \t;|&()<]+/, " ", line)
	gsub(/\$\(|`|\)/, ";", line)
	gsub(/&&|\|\||[;|&({}]/, "\n", line)
	n = split(line, cmds, "\n")
	for (c = 1; c <= n; c++) act(cmds[c])
}' "$AW" 2>/dev/null | head -n 400 | tee "$AW.acts"
# The probe's acts for the scripts this account could not read: those of
# the units that name them, each once.
if [ -s "$AW.snap" ]; then
	awk -F '\t' 'FILENAME == ARGV[1] { want[$1] = 1; next }
		FILENAME == ARGV[2] { if ($1 in want) use[$1 "\t" $3 "\t" $4] = 1; next }
		FILENAME == ARGV[3] { seen[$3 "\t" $4 "\t" $5 "\t" $6] = 1; next }
		$1 == "runs" && $2 == "acts" && (($7 "\t" $3 "\t" $4) in use) && !(($3 "\t" $4 "\t" $5 "\t" $6) in seen) { seen[$3 "\t" $4 "\t" $5 "\t" $6] = 1; print }' \
		"$AW.snap" "$AW.paths" "$AW.acts" "$AS_SNAP" >"$AW.snapacts"
	cat "$AW.snapacts"
	cat "$AW.snapacts" >>"$AW.acts"
	awk -F '\t' 'NR == FNR { want[$1] = 1; next } $1 in want { b = $1; sub(/.*\//, "", b); print $3 "\t" $4 "\t" b }' "$AW.snap" "$AW.paths" >>"$ACTS.names"
fi
# Names for the journal: only units that act on something.
if [ -s "$AW.acts" ] && [ -f "$ACTS.names" ]; then
	cut -f 3,4 "$AW.acts" | sort -u >"$AW.actors"
	sort -u "$ACTS.names" | awk -F '\t' 'NR == FNR { a[$1 "\t" $2] = 1; next } ($1 "\t" $2) in a' "$AW.actors" - >"$ACTS"
	awk -F '\t' '{ k = $1 "\t" $2; if (k in v) v[k] = v[k] "," $3; else v[k] = $3 } END { for (k in v) print "runs\tlogs_as\t" k "\t" v[k] }' "$ACTS"
fi
rm -f "$AW" "$AW.units" "$AW.paths" "$AW.script" "$AW.raw" "$AW.snap" "$AW.snapacts" "$AW.acts" "$AW.actors" "$ACTS.names"
} </dev/null
