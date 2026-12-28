#!/bin/sh
# lmice off a Linux machine (Debian, Ubuntu, WSL) or a Mac: everything lmice
# put there, found from its record and its own names. One script for every
# way in:
#
#   lmice uninstall -n                               the plan: every item, nothing changed
#   lmice uninstall -y                               lmice runs this same script (built in)
#   curl -fsSL BASE/uninstall.sh | sh                from the install site
#   curl -fsSL BASE/uninstall.sh | sh -s -- -n       the plan, from there
#
# What it removes, each only where it is:
#   - lmice's jobs: the systemd user units named lmice-*, linuxmice-* and
#     micedale* (on a Mac the launchd agents com.linuxmice.*), and any user
#     unit or agent that runs a program this removes: stopped and turned
#     off, their files kept (below)
#   - the programs lmice placed: ~/.local/opt/lmice and each product lmice
#     installed from its release beside it (~/.local/opt/NAME, named by
#     lmice's record and ~/.local/state/linuxmice/tools), their links in
#     ~/.local/bin, and lmice's own files there (lmice, lmice-go and their
#     earlier copies); a product's own settings and data stay, and a file
#     of yours a link replaced (kept then as NAME.bak-DATE) goes back
#   - the SSH keys lmice let in, out of ~/.ssh/authorized_keys (the file
#     before kept beside it as authorized_keys.bak-DATE): the ones its record
#     names and the ones with lmice's comments (linuxmice-fleet@...,
#     lmice-reach@...)
#   - on a Mac, lmice's code-signing keychain, off the keychain list
#   - lmice's cache (~/.cache/linuxmice) and its own bookkeeping (the record
#     added.txt and tools/NAME.commit), which hold nothing of yours
# What it keeps, moved into one folder, ~/lmice-removed-DATE: your settings
# and the fleet folder (~/.config/linuxmice), keys, holds and the change log
# (~/.local/state/linuxmice), lmice's data (~/.local/share/linuxmice), on a
# Mac its change log and update log and the keychain, and the files of the
# jobs it stopped. Delete that folder when you no longer need it; the
# command is printed.
# What it leaves, and says so: what needs root (lmice's root helper, with the
# one command that takes it off, and the settings lmice made at your command,
# such as lmice harden or lmice ssh keys-only, which lmice tweaks lists),
# lmice from the system package, a deploy key on a GitHub repository, and on
# a Mac the trust setting for lmice's signing certificate.
#
# lmice's record of what it added is ~/.local/state/linuxmice/added.txt, one
# line each, written by the install line, lmice tools install and lmice fleet
# join: "program NAME" (~/.local/opt/NAME) and "key LINE" (an
# authorized_keys line). lmice's jobs carry its name and are found by it, as
# lmice schedules finds them; installs from before the record are found by
# lmice's names and tools/NAME.commit.
#
# Run again, it finds nothing and says so. --lines prints one line per item
# for lmice uninstall to read. Exit codes: 0 done (or nothing there), 1
# stopped, 2 a usage error. (lmicego/uninstall.sh in lmice's repository.)

set -u

# home_path PATH: PATH as a person reads it, ~ for the home folder.
# shellcheck disable=SC2088 # a ~ shown, not expanded
home_path() {
	case $1 in
	"$HOME") printf '~' ;;
	"$HOME"/*) printf '~/%s' "${1#"$HOME"/}" ;;
	*) printf '%s' "$1" ;;
	esac
}

# xdg VALUE DEFAULT: VALUE when it is an absolute folder, else DEFAULT (an
# empty or relative XDG_* is ignored, as lmice reads them).
xdg() {
	case $1 in /*) printf '%s' "$1" ;; *) printf '%s' "$2" ;; esac
}

# plan KIND PATH DETAIL: one item found.
plan() {
	printf '%s|%s|%s\n' "$1" "$2" "$3" >>"$tmp/plan"
}

# shown KIND STATE PATH DETAIL: one item, planned or done, as it is said.
shown() {
	sh_what=$(home_path "$3")
	case $1 in key | left) sh_what=$3 ;; esac
	if [ -n "$lines" ]; then
		printf 'item=%s|%s|%s|%s\n' "$2" "$1" "$sh_what" "$4"
		return
	fi
	printf '  - %s: %s%s\n' "$2" "$sh_what" "${4:+ ($4)}"
}

# planned KIND: what a plan says it does with the item.
planned() {
	case $1 in
	job) printf 'stop, turn off and keep its file' ;;
	key) printf 'take out of %s' "$(home_path "$keys")" ;;
	keep) printf 'keep, in %s' "$(home_path "$kept")" ;;
	keychain) printf 'take off the keychain list and keep, in %s' "$(home_path "$kept")" ;;
	restore) printf 'put back' ;;
	bak) printf 'leave as it is' ;;
	left) printf 'leave' ;;
	*) printf 'remove' ;;
	esac
}

# done_word KIND: what is said once the step is done.
done_word() {
	case $1 in
	job) printf 'stopped, turned off, its file kept in %s' "$(home_path "$kept/jobs")" ;;
	key) printf 'taken out of %s' "$(home_path "$keys")" ;;
	keep) printf 'kept in %s' "$(home_path "$kept")" ;;
	keychain) printf 'off the keychain list, kept in %s' "$(home_path "$kept/keychain")" ;;
	restore) printf 'put back' ;;
	bak) printf 'left as it is' ;;
	left) printf 'left' ;;
	*) printf 'removed' ;;
	esac
}

# in_list WORD LIST: WORD is one of LIST's words.
in_list() {
	case " $2 " in *" $1 "*) return 0 ;; esac
	return 1
}

# tool_name NAME: a program folder's name as lmice gives one.
tool_name() {
	case $1 in '' | [!a-z0-9]* | *[!a-z0-9._-]*) return 1 ;; esac
	return 0
}

# find_programs: the programs lmice placed (~/.local/opt/NAME): lmice, the
# ones its record names and the ones lmice tools install keeps a commit for.
find_programs() {
	progs=
	[ -d "$opt/lmice" ] && progs=lmice
	if [ -f "$record" ]; then
		while IFS= read -r fp_line || [ -n "$fp_line" ]; do
			case $fp_line in "program "*) ;; *) continue ;; esac
			fp_name=${fp_line#program }
			tool_name "$fp_name" && [ -d "$opt/$fp_name" ] && ! in_list "$fp_name" "$progs" && progs="$progs $fp_name"
		done <"$record"
	fi
	for fp_commit in "$book/tools"/*.commit; do
		[ -f "$fp_commit" ] || continue
		fp_name=${fp_commit##*/}
		fp_name=${fp_name%.commit}
		tool_name "$fp_name" && [ -d "$opt/$fp_name" ] && ! in_list "$fp_name" "$progs" && progs="$progs $fp_name"
	done
	progs=${progs# }
}

# lmice_file NAME: a file of lmice's own in ~/.local/bin, whatever it points
# to (lmice fleet join copies lmice there; installs kept a replaced copy).
lmice_file() {
	case $1 in
	lmice | lmice-go | lmice-rust | lmice.bak-* | lmice-go.bak-* | lmice-rust.bak-* | lmice.join-new | lmice.lmice-new | lmice-go.lmice-new | lmice-rust.lmice-new | lmice-go.new | lmice-rust.new | lmice.go-new) return 0 ;;
	esac
	return 1
}

# find_links: the links in ~/.local/bin into a program this removes, and
# lmice's own files there; $links names them, for the jobs that run them.
find_links() {
	links=
	[ -d "$bin" ] || return 0
	for fl_path in "$bin"/*; do
		[ -e "$fl_path" ] || [ -L "$fl_path" ] || continue
		fl_name=${fl_path##*/}
		fl_to=
		[ -L "$fl_path" ] && fl_to=$(readlink "$fl_path" 2>/dev/null)
		fl_of=
		for fl_prog in $progs; do
			case $fl_to in "$opt/$fl_prog/"* | "$opt/$fl_prog") fl_of=$fl_prog ;; esac
		done
		if [ -n "$fl_of" ]; then
			plan link "$fl_path" "a link into $(home_path "$opt/$fl_of")"
			links="$links $fl_name"
		elif lmice_file "$fl_name"; then
			fl_what="lmice's own program"
			[ -n "$fl_to" ] && fl_what="lmice's own, a link to $(home_path "$fl_to")"
			plan file "$fl_path" "$fl_what"
			links="$links $fl_name"
		fi
	done
	# The file a product's link replaced, which lmice kept beside it
	# (NAME.bak-DATE): the newest goes back as NAME once the link is gone,
	# older ones stay where they are.
	for fl_name in $links; do
		lmice_file "$fl_name" && continue
		fl_newest=
		for fl_bak in "$bin/$fl_name".bak-*; do
			[ -e "$fl_bak" ] || continue
			[ -z "$fl_newest" ] || plan bak "$fl_newest" "an earlier file of yours there, left in place"
			fl_newest=$fl_bak
		done
		[ -z "$fl_newest" ] || plan restore "$fl_newest" "as $(home_path "$bin/$fl_name"): the file there before lmice linked $fl_name"
	done
	links=${links# }
}

# runs_removed FILE: a unit or launchd agent that starts a program this
# removes (from ~/.local/opt/NAME, or one of the links).
runs_removed() {
	[ -f "$1" ] || return 1
	for rr_prog in $progs; do
		grep -qF -e "/.local/opt/$rr_prog/" "$1" 2>/dev/null && return 0
	done
	for rr_link in $links; do
		rr_re=$(printf '%s' "$rr_link" | sed 's/[.]/[.]/g')
		grep -qE "/\.local/bin/$rr_re([[:space:]\"<']|$)" "$1" 2>/dev/null && return 0
	done
	return 1
}

# find_jobs: lmice's systemd user units, on a Mac its launchd agents, and
# the ones that run a program this removes.
find_jobs() {
	if [ "$system" = darwin ]; then
		[ -d "$agents" ] || return 0
		for fj_file in "$agents"/*.plist; do
			[ -f "$fj_file" ] || continue
			fj_label=${fj_file##*/}
			fj_label=${fj_label%.plist}
			case $fj_label in
			com.linuxmice.*) plan job "$fj_file" "launchd agent $fj_label" ;;
			*) runs_removed "$fj_file" && plan job "$fj_file" "launchd agent $fj_label, which runs a program this removes" ;;
			esac
		done
		return 0
	fi
	[ -d "$units" ] || return 0
	# What starts a service first (a timer, path or socket), so none starts
	# one while it goes.
	for fj_ext in timer path socket service; do
		for fj_file in "$units"/*."$fj_ext"; do
			[ -f "$fj_file" ] || continue
			fj_unit=${fj_file##*/}
			case $fj_unit in
			lmice-* | linuxmice-* | micedale*) plan job "$fj_file" "systemd user unit" ;;
			*) runs_removed "$fj_file" && plan job "$fj_file" "systemd user unit, which runs a program this removes" ;;
			esac
		done
	done
}

# lmice_key LINE: an authorized_keys line lmice let in: its record names its
# key, or its comment is lmice's.
lmice_key() {
	set -f
	# shellcheck disable=SC2086 # the line's words
	set -- $1
	set +f
	lk_last=
	for lk_word; do
		in_list "$lk_word" "$blobs" && return 0
		lk_last=$lk_word
	done
	case $lk_last in linuxmice-fleet@* | lmice-reach@*) return 0 ;; esac
	return 1
}

# find_keys: the lines of ~/.ssh/authorized_keys lmice let in.
find_keys() {
	blobs=
	if [ -f "$record" ]; then
		while IFS= read -r fk_line || [ -n "$fk_line" ]; do
			case $fk_line in "key "*) ;; *) continue ;; esac
			set -f
			# shellcheck disable=SC2086 # the key line's words
			set -- ${fk_line#key }
			set +f
			for fk_word; do
				case $fk_word in AAAA*) blobs="$blobs $fk_word" ;; esac
			done
		done <"$record"
	fi
	[ -f "$keys" ] || return 0
	while IFS= read -r fk_line || [ -n "$fk_line" ]; do
		case $fk_line in '' | '#'*) continue ;; esac
		if lmice_key "$fk_line"; then
			fk_comment=$(printf '%s' "$fk_line" | awk '{print $NF}')
			case $fk_comment in AAAA*) fk_comment="a key without a comment, ...${fk_comment#"${fk_comment%????????}"}" ;; esac
			plan key "$fk_comment" "an SSH key lmice let in"
		fi
	done <"$keys"
}

# state_kept DIR: a state folder holds more than lmice's bookkeeping (its
# record, and the commits of the programs this removes).
state_kept() {
	for sk_path in "$1"/* "$1"/.[!.]*; do
		[ -e "$sk_path" ] || [ -L "$sk_path" ] || continue
		case ${sk_path##*/} in
		added.txt) continue ;;
		tools)
			for sk_file in "$sk_path"/* "$sk_path"/.[!.]*; do
				[ -e "$sk_file" ] || [ -L "$sk_file" ] || continue
				sk_name=${sk_file##*/}
				case $sk_name in *.commit) in_list "${sk_name%.commit}" "$progs" && continue ;; esac
				return 0
			done
			continue
			;;
		esac
		return 0
	done
	return 1
}

# find_record: lmice's bookkeeping, which holds nothing of yours.
find_record() {
	[ -f "$record" ] && plan record "$record" "lmice's record of what it added here"
	for fr_prog in $progs; do
		[ -f "$book/tools/$fr_prog.commit" ] && plan record "$book/tools/$fr_prog.commit" "the commit $fr_prog was built from"
	done
	return 0
}

# find_kept: lmice's folders with your settings, keys and logs, kept.
find_kept() {
	[ -e "$config/linuxmice" ] && plan keep "$config/linuxmice" "your settings and the fleet folder"
	state_kept "$state" && plan keep "$state" "keys, holds and the change log"
	[ "$book" = "$state" ] || ! state_kept "$book" || plan keep "$book" "lmice's state in ~/.local/state"
	[ -e "$data/linuxmice" ] && plan keep "$data/linuxmice" "lmice's data"
	if [ "$system" = darwin ]; then
		[ -e "$HOME/Library/Application Support/LinuxMice" ] && plan keep "$HOME/Library/Application Support/LinuxMice" "its change log"
		[ -e "$HOME/Library/Logs/lmice-tools.log" ] && plan keep "$HOME/Library/Logs/lmice-tools.log" "its daily update's log"
		[ -f "$keychain" ] && plan keychain "$keychain" "lmice's code-signing identity, made on this Mac"
	fi
	[ -e "$cache/linuxmice" ] && plan cache "$cache/linuxmice" "lmice's cache, made again when needed"
	return 0
}

# find_left: what this leaves (it needs root, or lives elsewhere), and the
# one command that takes lmice's root helper off.
find_left() {
	fl_root=
	for fl_path in "$sys/usr/libexec/linuxmice" "$sys/etc/systemd/system/lmice-probe.timer" "$sys/etc/systemd/system/lmice-probe.service" "$sys/var/lib/lmice-probe" "$sys/var/log/linuxmice" "$sys"/etc/sudoers.d/linuxmice-*; do
		[ -e "$fl_path" ] || continue
		fl_root="$fl_root ${fl_path#"$sys"}"
		plan left "${fl_path#"$sys"}" "lmice's root helper (lmice root install); it needs root to take off: the command is below"
	done
	for fl_path in "$sys"/etc/systemd/system/lmice-* "$sys"/etc/sysctl.d/*lmice* "$sys"/etc/ssh/sshd_config.d/*lmice* "$sys"/etc/ssh/sshd_config.d/*linuxmice* "$sys"/etc/sudoers.d/90-lmice-* "$sys/etc/linuxmice" "$sys/etc/lmice"; do
		[ -e "$fl_path" ] || continue
		in_list "${fl_path#"$sys"}" "$fl_root" && continue
		plan left "${fl_path#"$sys"}" "a setting of this machine lmice made at your command (lmice harden, lmice ssh keys-only, lmice server setup); lmice tweaks names it with how to take it back"
	done
	if [ -x "$sys/usr/bin/lmice" ]; then
		fl_how="its package manager removes it"
		command -v apt-get >/dev/null 2>&1 && fl_how="sudo apt remove lmice"
		plan left /usr/bin/lmice "lmice from the system package: $fl_how"
	fi
	if [ -f "$state/standalone/id_ed25519.pub" ]; then
		plan left "a deploy key on GitHub" "lmice fleet standalone --repo let this machine's key write the fleet folder's repository: remove it there (Settings, Deploy keys); its key files are kept with the state"
	fi
	if [ "$system" = darwin ] && [ -f "$config/linuxmice/macos-signing/cert.pem" ]; then
		plan left "the trust setting for lmice's signing certificate" "macOS asks your password to change it, at the Mac: security remove-trusted-cert $(home_path "$kept")/config/macos-signing/cert.pem"
	fi
	root_command=
	if [ -n "$fl_root" ]; then
		root_command="sudo sh -c 'systemctl disable --now lmice-probe.timer lmice-probe.service 2>/dev/null; mkdir -p /var/backups/lmice-removed-$stamp && mv$fl_root /var/backups/lmice-removed-$stamp/ && systemctl daemon-reload'"
	fi
}

# The steps, one kind of item each.

stop_job() {
	sj_name=${1##*/}
	mkdir -p "$kept/jobs" || return 1
	if [ "$system" = darwin ]; then
		launchctl bootout "gui/$(id -u)/${sj_name%.plist}" >/dev/null 2>&1 || true
		mv -f "$1" "$kept/jobs/"
		return
	fi
	[ -z "$systemd" ] || systemctl --user disable --now "$sj_name" >/dev/null 2>&1 || true
	mv -f "$1" "$kept/jobs/" || return 1
	[ ! -d "$1.d" ] || mv -f "$1.d" "$kept/jobs/"
	# The links that started it (WantedBy=), where systemd could not take
	# them out itself.
	for sj_want in "$units"/*.wants/"$sj_name" "$units"/*.requires/"$sj_name"; do
		[ -L "$sj_want" ] || continue
		rm -f "$sj_want"
		rmdir "${sj_want%/*}" 2>/dev/null
	done
	return 0
}

remove_keys() {
	cp -p "$keys" "$keys.bak-$stamp" || return 1
	rk_new=$keys.lmice-new
	(umask 077 && : >"$rk_new") || return 1
	while IFS= read -r rk_line || [ -n "$rk_line" ]; do
		case $rk_line in
		'' | '#'*) ;;
		*) lmice_key "$rk_line" && continue ;;
		esac
		printf '%s\n' "$rk_line" >>"$rk_new"
	done <"$keys"
	mv -f "$rk_new" "$keys"
}

remove_keychain() {
	# Off the list macOS searches (the others kept, in their order), then
	# kept with the rest.
	rkc_list=$tmp/keychains
	rkc_path=$1
	security list-keychains -d user 2>/dev/null | sed 's/^[[:space:]]*"//; s/"[[:space:]]*$//' >"$rkc_list"
	if grep -qxF "$rkc_path" "$rkc_list"; then
		(
			set --
			while IFS= read -r rkc_k; do
				[ -n "$rkc_k" ] && [ "$rkc_k" != "$rkc_path" ] && set -- "$@" "$rkc_k"
			done <"$rkc_list"
			security list-keychains -d user -s "$@"
		) || return 1
	fi
	mkdir -p "$kept/keychain" && mv -f "$1" "$kept/keychain/"
}

keep_path() {
	case $1 in
	*/lmice-tools.log)
		mkdir -p "$kept/logs" && mv -f "$1" "$kept/logs/"
		return
		;;
	"$config/linuxmice") kp_to=config ;;
	"$state") kp_to=state ;;
	"$book") kp_to='state-home' ;;
	"$data/linuxmice") kp_to=data ;;
	*"/Application Support/LinuxMice") kp_to=support ;;
	*) kp_to=other ;;
	esac
	mkdir -p "$kept" && mv "$1" "$kept/$kp_to"
}

# empty_parents: the folders the install made, now empty.
empty_parents() {
	rmdir "$book/tools" "$state/tools" 2>/dev/null
	rmdir "$book" "$state" 2>/dev/null
	for ep_dir in "$opt" "$bin" "$units" "$config/systemd" "$HOME/.local/state" "$HOME/.local/share" "$cache" "$config" "$HOME/.local"; do
		case $ep_dir in "$HOME"/*) rmdir "$ep_dir" 2>/dev/null ;; esac
	done
	return 0
}

# act KIND PATH: the step for one item; 0 when it was done.
act() {
	case $1 in
	job) stop_job "$2" ;;
	link | file | record) rm -f "$2" ;;
	restore)
		# Only where lmice's link is gone and nothing else took its place.
		[ ! -e "${2%.bak-*}" ] && [ ! -L "${2%.bak-*}" ] && mv "$2" "${2%.bak-*}"
		;;
	program | cache) rm -rf "$2" ;;
	keychain) remove_keychain "$2" ;;
	keep) keep_path "$2" ;;
	*) return 0 ;;
	esac
}

# The kinds, in the order they are done: the jobs first, so nothing starts
# a program while it goes.
kinds='job key link file restore program record keychain cache keep bak left'

main() {
	mode=remove
	lines=
	while [ $# -gt 0 ]; do
		case $1 in
		-n | --plan | --dry-run) mode=plan ;;
		-y | --yes) mode=remove ;;
		--lines) lines=yes ;;
		*)
			printf 'lmice uninstall: unknown argument %s (it takes -n, the plan only)\n' "$1" >&2
			exit 2
			;;
		esac
		shift
	done
	[ "$(id -u)" != 0 ] || {
		printf '%s\n' "lmice uninstall: run this as the account lmice was installed for, not as root: lmice lives in that account's home folder" >&2
		exit 1
	}
	if [ -z "${HOME:-}" ] || [ ! -d "$HOME" ]; then
		printf '%s\n' "lmice uninstall: HOME names no folder" >&2
		exit 1
	fi
	case $(uname -s 2>/dev/null) in
	Darwin) system=darwin ;;
	*) system=linux ;;
	esac
	# The system's own folders: / unless LMICE_UNINSTALL_ROOT names another
	# root (a test points it at a folder of its own).
	sys=${LMICE_UNINSTALL_ROOT:-}
	sys=${sys%/}
	config=$(xdg "${XDG_CONFIG_HOME:-}" "$HOME/.config")
	state=$(xdg "${XDG_STATE_HOME:-}" "$HOME/.local/state")/linuxmice
	data=$(xdg "${XDG_DATA_HOME:-}" "$HOME/.local/share")
	cache=$(xdg "${XDG_CACHE_HOME:-}" "$HOME/.cache")
	bin=$HOME/.local/bin
	opt=$HOME/.local/opt
	units=$config/systemd/user
	agents=$HOME/Library/LaunchAgents
	keys=$HOME/.ssh/authorized_keys
	keychain=$HOME/Library/Keychains/lmice-signing.keychain-db
	# Where the installs keep their bookkeeping, whatever XDG_STATE_HOME says
	# (install.sh and lmice tools install write it there).
	book=$HOME/.local/state/linuxmice
	record=$book/added.txt
	stamp=$(date +%Y-%m-%d-%H%M%S)
	kept=$HOME/lmice-removed-$stamp
	systemd=
	if [ "$system" = linux ] && command -v systemctl >/dev/null 2>&1; then
		systemd=yes
		XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
		export XDG_RUNTIME_DIR
	fi

	tmp=$(mktemp -d "${TMPDIR:-/tmp}/lmice-uninstall.XXXXXX") || exit 1
	trap 'rm -rf "$tmp"' 0
	trap 'exit 1' INT TERM
	: >"$tmp/plan"

	find_programs
	find_links
	find_jobs
	find_keys
	for mp_prog in $progs; do
		mp_what="lmice's programs"
		[ "$mp_prog" = lmice ] || mp_what="$mp_prog, a product lmice installed from its release; its own settings and data stay"
		plan program "$opt/$mp_prog" "$mp_what"
	done
	find_record
	find_kept
	find_left

	if [ -n "$lines" ]; then
		if [ "$system" = darwin ]; then printf 'system=macos\n'; else printf 'system=linux\n'; fi
	fi
	if [ ! -s "$tmp/plan" ]; then
		if [ -n "$lines" ]; then printf 'nothing=yes\n'; else
			printf '%s\n' "lmice is not on this machine: nothing of it was found, nothing changed."
		fi
		exit 0
	fi

	if [ "$mode" = plan ]; then
		[ -n "$lines" ] || printf '%s\n' "lmice uninstall would, on this machine ($(id -un)):"
		for mp_kind in $kinds; do
			while IFS='|' read -r mp_k mp_path mp_detail; do
				[ "$mp_k" = "$mp_kind" ] && shown "$mp_k" "$(planned "$mp_k")" "$mp_path" "$mp_detail"
			done <"$tmp/plan"
		done
		if [ -n "$lines" ]; then
			! grep -q '^\(keep\|job\|keychain\)|' "$tmp/plan" || printf 'kept=%s\n' "$(home_path "$kept")"
			[ -z "$root_command" ] || printf 'root=%s\n' "$root_command"
		else
			[ -z "$root_command" ] || printf '\n%s\n  %s\n' "lmice's root helper goes with one command, as root (its files kept in /var/backups/lmice-removed-$stamp):" "$root_command"
			printf '\n%s\n' "Nothing changed. lmice uninstall -y takes it off (or this script without -n)."
		fi
		exit 0
	fi

	[ -n "$lines" ] || printf '%s\n' "lmice uninstall: taking lmice off this machine ($(id -un))"
	failed=0
	keys_failed=
	if grep -q '^key|' "$tmp/plan"; then
		if remove_keys; then
			[ -z "$lines" ] || printf 'bak=%s\n' "$(home_path "$keys.bak-$stamp")"
		else
			failed=1 keys_failed=yes
		fi
	fi
	for mp_kind in $kinds; do
		while IFS='|' read -r mp_k mp_path mp_detail; do
			[ "$mp_k" = "$mp_kind" ] || continue
			if [ "$mp_k" = key ] && [ -n "$keys_failed" ]; then
				shown key failed "$mp_path" "$(home_path "$keys") could not be rewritten; it is as it was"
			elif [ "$mp_k" = key ] || act "$mp_k" "$mp_path"; then
				shown "$mp_k" "$(done_word "$mp_k")" "$mp_path" "$mp_detail"
			else
				failed=1
				shown "$mp_k" failed "$mp_path" "it stayed; run this again once nothing uses it"
			fi
		done <"$tmp/plan"
	done
	if [ -n "$systemd" ] && grep -q '^job|' "$tmp/plan"; then systemctl --user daemon-reload >/dev/null 2>&1; fi
	empty_parents

	if [ -n "$lines" ]; then
		[ ! -d "$kept" ] || printf 'kept=%s\n' "$(home_path "$kept")"
		[ -z "$root_command" ] || printf 'root=%s\n' "$root_command"
		exit "$failed"
	fi
	if [ -d "$kept" ]; then
		printf '\n%s\n  %s\n' "Kept in $(home_path "$kept"): your settings, keys and logs, and the files of the jobs it stopped. Delete them when you no longer need them:" "rm -rf $(home_path "$kept")"
	fi
	[ -z "$root_command" ] || printf '\n%s\n  %s\n' "lmice's root helper is still here; it goes with one command, as root (its files kept in /var/backups/lmice-removed-$stamp):" "$root_command"
	if [ "$failed" != 0 ]; then
		printf '\n%s\n' "lmice is off this machine, except what failed above."
		exit 1
	fi
	if grep -q '^left|' "$tmp/plan"; then printf '\n%s\n' "lmice is off this machine, except what is left above."; else printf '\n%s\n' "lmice is off this machine."; fi
	exit 0
}

# lmice uninstall sends this script to sh on stdin with its words in
# LMICE_UNINSTALL; a person names them after sh -s --.
if [ $# = 0 ] && [ -n "${LMICE_UNINSTALL:-}" ]; then
	# shellcheck disable=SC2086 # plain flags
	set -- $LMICE_UNINSTALL
fi
main "$@"
