# --- installed copies (lmice tweaks): files an integration put on the
# machine from a copy kept there, compared with that copy. Read-only, POSIX
# sh and awk.
#
# An integration whose component answers services.plan and has a code
# folder and [bridge.copies] installs from a source on the machine: the
# files it copies and the units it writes (from a file a manifest names,
# else from the copy it generated). Its own plan names them (would copy
# file SOURCE -> DESTINATION, would write SCOPE unit NAME), so lmice does
# not work out its rules a second time; only the file a unit is written
# from, which the plan does not print, is read from the manifest files its
# component names, in their order (a later service with the same id
# replaces an earlier one; a value with a variable in it is left out). The
# plan runs as this account, never through sudo: its code folder is the
# account's to write, so the integration run as root would give root to
# whoever can write there.
#
# Each pair is compared by SHA-256, read through sudo -n only where this
# account cannot read a file (a root-only one), as describe reads. Only the
# verdict and the two files' times leave the machine, never a hash or a line:
# a pair can be a secrets file.
#
# lmice-go (copiesProbe) sets, for each such integration, cp_id, cp_code
# (its code folder), cp_prog (its program in it), cp_plan (its services.plan
# words), cp_dstate (its state folder), cp_mans (its manifests), cp_table,
# cp_ukey and cp_skey (a service's table, unit key and unit source key),
# cp_gen (its generated units' folder), each a plain word or plain words,
# then calls cp_installer.
#
# Prints:
#   copy STATE INSTALLER SOURCE INSTALLED SOURCE_TIME INSTALLED_TIME
#     STATE: same, differs, no-source, not-installed or unreadable; a time is
#     seconds since 1970, empty for a file that is not there or not read
#   copies INSTALLER unchecked ACCOUNT REASON   its pairs could not all be read
# COPIES_ROOT (tests only) goes before every absolute path, and turns sudo off.
CR=${COPIES_ROOT:-}
cp_me=$(id -un 2>/dev/null)
cp_see=no
# lm_sudo: describe's probe asked sudo already, when it ran before this.
if [ -n "$CR" ] || [ "$(id -u)" = 0 ] || [ "${lm_sudo:-}" = yes ] || { [ -z "${lm_sudo:-}" ] && sudo -n true 2>/dev/null </dev/null; }; then cp_see=yes; fi
# A root read where this account cannot read: never in tests, never as root.
cp_s() { [ -z "$CR" ] && [ "$(id -u)" != 0 ] && sudo -n "$@" 2>/dev/null </dev/null; }
cp_time() { stat -c %Y -- "$1" 2>/dev/null || cp_s stat -c %Y -- "$1"; }
cp_sum() {
	if [ -r "$1" ]; then sha256sum -- "$1" 2>/dev/null; else cp_s sha256sum -- "$1"; fi | cut -d ' ' -f 1
}
# Without root or sudo a file in a folder this account may not look in is
# not known to be missing.
cp_hidden() { [ "$cp_see" = no ] && [ -d "${1%/*}" ] && [ ! -x "${1%/*}" ]; }
cp_pair() { # INSTALLER SOURCE INSTALLED
	cp_st=$(cp_time "$2")
	cp_it=$(cp_time "$3")
	if [ -n "$cp_st" ] && [ -n "$cp_it" ]; then
		cp_a=$(cp_sum "$2")
		cp_b=$(cp_sum "$3")
		if [ -z "$cp_a" ] || [ -z "$cp_b" ]; then
			cp_v=unreadable
		elif [ "$cp_a" = "$cp_b" ]; then
			cp_v=same
		else
			cp_v=differs
		fi
	elif { [ -z "$cp_st" ] && cp_hidden "$2"; } || { [ -z "$cp_it" ] && cp_hidden "$3"; }; then
		cp_v=unreadable
	elif [ -z "$cp_st" ]; then
		cp_v=no-source
	else
		cp_v=not-installed
	fi
	printf 'copy\t%s\t%s\t%s\t%s\t%s\t%s\n' "$cp_v" "$1" "$2" "$3" "$cp_st" "$cp_it"
}
# cp_place PATH: {state}/... in the state root, /... as it is, anything
# else in the code folder.
cp_place() {
	case $1 in
	"{state}"/*) printf '%s\n' "$CR$cp_state/${1#"{state}"/}" ;;
	/*) printf '%s\n' "$CR$1" ;;
	*) printf '%s\n' "$cp_code/$1" ;;
	esac
}
# cp_manifests: the manifests, placed, one per line.
cp_manifests() {
	for cp_m in $cp_mans; do cp_place "$cp_m"; done
}
# UNIT<TAB>UNIT_SOURCE for the services that have both, from the manifests
# given in the integration's order.
cp_sources() {
	set -- $(for f in "$@"; do [ -r "$f" ] && printf '%s\n' "$f"; done)
	[ $# -gt 0 ] || return 0
	awk -v table="$cp_table" -v ukey="$cp_ukey" -v skey="$cp_skey" '
	function keep() {
		if (id != "") { if (!(id in seen)) { seen[id] = 1; ids[++n] = id }; u[id] = unit; s[id] = src }
		id = ""; unit = ""; src = ""
	}
	FNR == 1 { keep(); svc = 0 }
	/^[ \t]*\[/ { keep(); h = $0; sub(/#.*/, "", h); gsub(/[ \t]/, "", h); svc = (h == "[[" table "]]"); next }
	svc && /^[ \t]*[A-Za-z0-9_-]+[ \t]*=/ {
		k = $0; sub(/^[ \t]*/, "", k); sub(/[ \t]*=.*/, "", k)
		if (k != "id" && k != ukey && k != skey) next
		v = $0; sub(/^[^=]*=[ \t]*/, "", v)
		q = substr(v, 1, 1)
		if (q != "\"" && q != "\047") next
		v = substr(v, 2); e = index(v, q); if (e == 0) next
		v = substr(v, 1, e - 1)
		if (k == "id") id = v; else if (k == ukey) unit = v; else src = v
	}
	END {
		keep()
		for (i = 1; i <= n; i++) if (u[ids[i]] != "" && s[ids[i]] != "" && s[ids[i]] !~ /\$/) print u[ids[i]] "\t" s[ids[i]]
	}' "$@"
}
cp_installer() {
	cp_code=$CR$cp_code
	cp_bin=$cp_code/$cp_prog
	[ -x "$cp_bin" ] || return 0
	# shellcheck disable=SC2086 # its plan's words, plain words
	cp_out=$("$cp_bin" --root "$cp_code" $cp_plan 2>&1 </dev/null; echo "exit=$?")
	cp_state=$(printf '%s\n' "$cp_out" | sed -n 's/^state root: //p' | head -n 1)
	[ -n "$cp_state" ] || cp_state=$cp_dstate
	# shellcheck disable=SC2046 # the placed manifests, plain paths
	cp_map=$(cp_sources $(cp_manifests))
	printf '%s\n' "$cp_out" | sed -n 's/^would copy file //p' | while IFS= read -r cp_l; do
		cp_src=${cp_l%% -> *}
		cp_dst=${cp_l#* -> }
		case "$cp_src" in /*) cp_src=$CR$cp_src ;; *) cp_src=$cp_code/$cp_src ;; esac
		cp_pair "$cp_id" "$cp_src" "$CR$cp_dst"
	done
	printf '%s\n' "$cp_out" | awk '$1 == "would" && $2 == "write" && $4 == "unit" && ($3 == "system" || $3 == "user") { print $3 "\t" $5 }' |
		while IFS='	' read -r cp_scope cp_unit; do
			cp_src=$(printf '%s\n' "$cp_map" | awk -F '\t' -v u="$cp_unit" '$1 == u { s = $2 } END { print s }')
			case "$cp_src" in
			"") cp_src=$(cp_place "$cp_gen")/$cp_scope/$cp_unit ;;
			/*) cp_src=$CR$cp_src ;;
			*) cp_src=$cp_code/$cp_src ;;
			esac
			if [ "$cp_scope" = system ]; then
				cp_pair "$cp_id" "$cp_src" "$CR/etc/systemd/system/$cp_unit"
				continue
			fi
			# A user unit goes to its user's home: each home that has it.
			cp_n=0
			for cp_h in "$CR"/home/* "$CR/root"; do
				[ -n "$(cp_time "$cp_h/.config/systemd/user/$cp_unit")" ] || continue
				cp_n=1
				cp_pair "$cp_id" "$cp_src" "$cp_h/.config/systemd/user/$cp_unit"
			done
			[ "$cp_n" = 1 ] || cp_pair "$cp_id" "$cp_src" "~/.config/systemd/user/$cp_unit"
		done
	case "$cp_out" in
	*"
exit=0") ;;
	*)
		cp_why=$(printf '%s\n' "$cp_out" | grep -v '^exit=' | tail -n 1 | tr '\t' ' ')
		# Which of its manifests this account cannot read, if any.
		for cp_f in $(cp_manifests); do
			[ -e "$cp_f" ] && [ ! -r "$cp_f" ] && cp_why="$cp_why; $cp_f is not readable by $cp_me"
		done
		printf 'copies\t%s\tunchecked\t%s\t%s\n' "$cp_id" "$cp_me" "$cp_why"
		;;
	esac
}
