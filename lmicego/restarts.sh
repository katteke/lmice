# --- restarts (lmice events, services logs, tweaks): when each system service
# was restarted in the last RESTART_DAYS days, and when the units actors.sh
# found ($ACTS) logged, from one journal read (its matches read side by side),
# the newest 20000 entries a match. Read-only, POSIX sh and awk. Only times and names leave the
# machine, never a log line. Restarts in the first 5 minutes after a boot are
# left out here; package runs (dpkg.log, pacman.log) are named, and lmice-go leaves out
# the restarts during them.
#
# Prints, one per line:
#   rjournal=ok | no-access | none
#   rwin=SINCE|NOW|OLDEST|ENTRIES   the window, its oldest entry read, how many
#   rcut=1                          a read reached its cap: its oldest days are missing
#   rst=EPOCH|UNIT|job              a restart job (systemctl restart, try-restart, one that spread)
#   rst=EPOCH|UNIT|auto             systemd's own restart after the unit stopped (Restart=)
#   rst=EPOCH|UNIT|stop             a stop job (not a restart: only to see who stopped it)
#   rdeploy=EPOCH|UNIT             a root installer confirmed this instance answered
#   ract=EPOCH|UNIT|SCOPE           a unit in $ACTS logged (at most one line a 10 s)
#   rnet=EPOCH|OP                   NetworkManager took a device or connection down or up on request
#   rpkg=START|END                  the package manager ran (dpkg.log, pacman.log)
#   rdep=UNIT|UNIT,UNIT             what a restarted unit is part of, binds to or requires
# RESTARTS_FIXTURE, RESTARTS_DPKG, RESTARTS_PACMAN and RESTARTS_DEPS (tests
# only) stand in for the journal's JSON lines, dpkg.log, pacman.log and systemctl show.
{
case "$RESTART_DAYS" in '' | *[!0-9]*) RESTART_DAYS=7 ;; esac
[ "$RESTART_DAYS" -ge 1 ] && [ "$RESTART_DAYS" -le 31 ] || RESTART_DAYS=7
rnow=$(date +%s)
rsince=$((rnow - RESTART_DAYS * 86400))
# Parallel reads contain journal text. Keep every file inside a private directory.
if ! rdir=$(mktemp -d 2>/dev/null); then
	echo "rjournal=no-access"
elif [ -z "$RESTARTS_FIXTURE" ] && ! command -v journalctl >/dev/null 2>&1; then
	echo "rjournal=none"
elif [ -z "$RESTARTS_FIXTURE" ] && [ -z "$(journalctl -q -n1 -o cat _PID=1 2>/dev/null)" ]; then
	echo "rjournal=no-access"
else
	RJ=$rdir/journal
	echo "rjournal=ok"
	# The journal's matches, each read on its own and all at once (as lmice
	# events does: one journalctl with them joined by + is several times
	# slower): systemd's restart lines (its "Stopped" of a restart job, its
	# "Scheduled restart job"), NetworkManager's audit lines, and each
	# actor's own lines by unit and by name. Names are plain words. Each read
	# keeps at most its newest 20000 entries (journalctl -n walks back from the
	# end and took ten times as long).
	if [ -n "$RESTARTS_FIXTURE" ]; then
		cat "$RESTARTS_FIXTURE" >"$RJ"
	else
		rj() { journalctl -S "@$rsince" -q -o json --output-fields=MESSAGE_ID,UNIT,JOB_TYPE,_UID,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,MESSAGE "$@" 2>/dev/null | tail -n 20000; }
		rj _PID=1 MESSAGE_ID=9d1aaa27d60140bd96365438aad20286 MESSAGE_ID=5eb03494b6584870a536b337290809b3 >"$RJ.1" &
		rj SYSLOG_IDENTIFIER=NetworkManager NM_LOG_DOMAINS=AUDIT >"$RJ.2" &
		# Only read successful instance checks. Older journals without
		# --grep leave the jobs counted as before.
		rj _UID=0 -u '*-install.service' --grep='^install[.]sh: .* answers on ' >"$RJ.6" &
		if [ -n "$ACTS" ] && [ -s "$ACTS" ]; then
			# A read without a match would read everything: each runs only
			# with its words.
			m3=$(awk -F '\t' '$2 == "system" && $1 ~ /^[A-Za-z0-9_.@:-]+$/ { print "_SYSTEMD_UNIT=" $1 }' "$ACTS" | sort -u | head -n 50)
			m4=$(awk -F '\t' '$2 == "user" && $1 ~ /^[A-Za-z0-9_.@:-]+$/ { print "_SYSTEMD_USER_UNIT=" $1 }' "$ACTS" | sort -u | head -n 50)
			m5=$(awk -F '\t' '$3 ~ /^[A-Za-z0-9_.@:-]+$/ { print "SYSLOG_IDENTIFIER=" $3 }' "$ACTS" | sort -u | head -n 100)
			set -f
			# shellcheck disable=SC2086 # one match per word
			[ -n "$m3" ] && rj $m3 >"$RJ.3" &
			# shellcheck disable=SC2086
			[ -n "$m4" ] && rj $m4 >"$RJ.4" &
			# shellcheck disable=SC2086
			[ -n "$m5" ] && rj $m5 >"$RJ.5" &
			set +f
		fi
		wait
		for f in "$RJ".[0-9]; do
			[ -f "$f" ] && [ "$(wc -l <"$f")" -ge 20000 ] && echo "rcut=1"
		done
		cat "$RJ".[0-9] >"$RJ" 2>/dev/null
		rm -f "$RJ".[0-9]
	fi
	awk -v since="$rsince" -v now="$rnow" -v acts="${ACTS:-/dev/null}" '
	function field(name,    p) {
		p = "\"" name "\":\""
		if (!(i = index($0, p))) return ""
		rest = substr($0, i + length(p))
		return substr(rest, 1, index(rest, "\"") - 1)
	}
	BEGIN {
		FS = "\t"
		while ((getline l < acts) > 0) {
			split(l, a, "\t")
			if (a[2] == "user") uunit[a[1]] = a[1]; else sunit[a[1]] = a[1]
			name[a[3]] = a[1]; scope[a[1]] = a[2]
		}
		FS = " "
	}
	{
		ts = field("__REALTIME_TIMESTAMP")
		if (length(ts) < 7) next
		t = substr(ts, 1, length(ts) - 6) + 0
		if (t < since) next
		n++
		if (oldest == 0 || t < oldest) oldest = t
		id = field("MESSAGE_ID"); u = field("UNIT")
		if (id == "9d1aaa27d60140bd96365438aad20286" || id == "5eb03494b6584870a536b337290809b3") {
			if (u !~ /^[A-Za-z0-9_.@:-]+\.service$/) next
			mono = field("__MONOTONIC_TIMESTAMP")
			if (length(mono) < 9 || substr(mono, 1, length(mono) - 6) + 0 < 300) next
			if (id == "5eb03494b6584870a536b337290809b3") { print "rst=" t "|" u "|auto"; next }
			if (field("JOB_TYPE") == "restart") print "rst=" t "|" u "|job"
			else if (field("JOB_TYPE") == "stop") print "rst=" t "|" u "|stop"
			next
		}
		who = ""
		su = field("_SYSTEMD_UNIT"); uu = field("_SYSTEMD_USER_UNIT"); ident = field("SYSLOG_IDENTIFIER")
		if (su ~ /-install[.]service$/ && field("_UID") == "0") {
			msg = field("MESSAGE")
			if (msg ~ /^install[.]sh: [A-Za-z0-9_.:-]+@[A-Za-z0-9_.:-]+ answers on /) {
				split(msg, words, " ")
				split(words[2], instance, "@")
				if (su == instance[1] "-install.service") print "rdeploy=" t "|" words[2] ".service"
			}
		}
		if (su in sunit) who = su
		else if (uu in uunit) who = uu
		else if (ident in name) who = name[ident]
		if (who != "") {
			k = who "|" int(t / 10)
			if (!(k in seen)) { seen[k] = 1; print "ract=" t "|" who "|" scope[who] }
			next
		}
		if (ident == "NetworkManager" && match($0, /audit: op=\\"[a-z-]+\\"/)) {
			op = substr($0, RSTART + 12, RLENGTH - 14)
			if (op ~ /^(device-disconnect|device-connect|connection-activate|connection-deactivate|device-reapply|networking-control|radio-control)$/) print "rnet=" t "|" op
		}
	}
	END { print "rwin=" since "|" now "|" oldest + 0 "|" n + 0 }' "$RJ" | head -n 6000 >"$RJ.out"
	cat "$RJ.out"
	# Package runs: dpkg.log lines (or pacman.log's changes, as the same
	# times) no more than 5 minutes apart are one run.
	from=$(date -d "@$rsince" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
	if [ -n "$from" ]; then
		if [ -n "$RESTARTS_FIXTURE" ]; then
			cat "${RESTARTS_DPKG:-/dev/null}"
			[ -n "$RESTARTS_PACMAN" ] && lm_pacman_times "$RESTARTS_PACMAN"
		else
			for f in /var/log/dpkg.log.1 /var/log/dpkg.log; do [ -r "$f" ] && cat "$f"; done
			[ -r /var/log/pacman.log ] && lm_pacman_times /var/log/pacman.log
		fi | awk -v from="$from" '
		($1 " " $2) >= from && $2 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ {
			s = substr($2, 1, 2) * 3600 + substr($2, 4, 2) * 60 + substr($2, 7, 2)
			if ($1 != d || s - last > 300) { if (d != "") print d " " st "|" d " " lt; d = $1; st = $2 }
			last = s; lt = $2
		}
		END { if (d != "") print d " " st "|" d " " lt }' | tail -n 200 | while IFS='|' read -r a b; do
			x=$(date -d "$a" +%s 2>/dev/null) && y=$(date -d "$b" +%s 2>/dev/null) && echo "rpkg=$x|$y"
		done
	fi
	# What each restarted unit is part of: a restart spreads to them (PartOf,
	# BindsTo, Requires).
	units=$(sed -n 's/^rst=[0-9]*|\([A-Za-z0-9_.@:-]*\)|.*/\1/p' "$RJ.out" | sort -u | head -n 100)
	if [ -n "$units" ]; then
		if [ -n "$RESTARTS_FIXTURE" ]; then cat "${RESTARTS_DEPS:-/dev/null}"; else
			# shellcheck disable=SC2086 # one word per unit name
			systemctl show -p Id -p PartOf -p BindsTo -p Requires -- $units 2>/dev/null
		fi | awk -F= '
		function flush() { if (id != "" && deps != "") print "rdep=" id "|" deps; id = ""; deps = "" }
		$0 == "" { flush(); next }
		$1 == "Id" { id = $2; next }
		$1 ~ /^(PartOf|BindsTo|Requires)$/ { n = split($2, a, " "); for (i = 1; i <= n; i++) if (a[i] ~ /\.service$/) deps = deps (deps == "" ? "" : ",") a[i] }
		END { flush() }'
	fi
	rm -f "$RJ" "$RJ.out"
fi
[ -z "$rdir" ] || rmdir "$rdir"
rm -f "$ACTS"
} </dev/null
