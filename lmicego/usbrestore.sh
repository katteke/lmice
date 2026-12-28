#!/bin/sh
# RESTORE.sh: @ROLE@ back on this machine from this USB stick, written by
# lmice backups usb on @ROLE@. On any Linux machine (Linux Mint, Ubuntu,
# Debian) with the internet, as your own user, in a terminal:
#
#   sh RESTORE.sh --check   a drill: checks the stick and that your key opens
#                           the backup; changes nothing
#   sh RESTORE.sh           puts @ROLE@ back: its essentials first (lmice and
#                           its fleet folder, the GUI with sign-in, the
#                           service the fleet file starts first), then the
#                           rest with lmice fleet apply
#
# It says what this machine lacks before it changes anything, asks for sudo's
# password once and for the backup key once. The key (AGE-SECRET-KEY-1...)
# is held in memory only: never written to this stick or to a disk, so
# whoever finds the stick gets nothing. What a run replaces is kept aside
# (.pre-restore-*, .bak-*), so running it again is safe.
set -eu
umask 077

role='@ROLE@'
source_home='@SOURCE_HOME@'
# The services integration @ROLE@ runs, as its component says (empty: none
# was on @ROLE@): its name and command, its code and state folders, its
# program in that code folder, where its command is installed, and the
# words that start, stop and show the logs of its services. first: the
# service the fleet file starts before the rest (restore_first); marker:
# the folder the backup holds (backup_marker).
service_name='@NAME@'
command='@COMMAND@'
program='@PROGRAM@'
start='@START@'
stop='@STOP@'
logs='@LOGS@'
first='@FIRST@'
marker='@MARKER@'
# A folder in place of / for the integration's places (the tests); empty: /.
root=${LMICE_RESTORE_ROOT:-}
code=$root'@CODE@'
state=$root'@STATE@'
wrapper='@WRAPPER@'
[ -z "$wrapper" ] || wrapper=$root$wrapper

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
# stop CODE MESSAGE: 1 failed, 2 wrong use, 3 something to do first.
stop() {
	rc=$1
	shift
	printf 'RESTORE.sh: %s\n' "$*" >&2
	exit "$rc"
}
# ask QUESTION: yes when the person types y.
ask() {
	printf '%s' "$1"
	answer=
	if [ -t 0 ]; then IFS= read -r answer || true; elif [ -r /dev/tty ]; then IFS= read -r answer </dev/tty || true; fi
	case $answer in y | Y | yes) return 0 ;; esac
	return 1
}

mode=restore
for a in "$@"; do
	case $a in
	--check) mode=check ;;
	-h | --help)
		sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*) stop 2 "unexpected $a (sh RESTORE.sh [--check])" ;;
	esac
done

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
kit=$here/restore-kit
stamp=$(date +%Y%m%d-%H%M%S)

[ "$(uname -s)" = Linux ] || stop 2 "this restores onto Linux, and this is $(uname -s)"
[ "$(id -u)" != 0 ] || stop 2 "run it as your own user, not as root (sh RESTORE.sh): it asks for sudo's password when it needs it"
for t in sha256sum tar mkfifo gzip; do
	command -v "$t" >/dev/null 2>&1 || stop 2 "$t is missing here; install it and run sh RESTORE.sh again"
done

# Its private folder in memory (tmpfs): the key's pipe, age, lists.
base=${XDG_RUNTIME_DIR:-}
{ [ -n "$base" ] && [ -d "$base" ] && [ -w "$base" ]; } || base=/dev/shm
tmp=$(mktemp -d "$base/lmice-restore.XXXXXX")
echo_off=
cleanup() {
	[ -z "$echo_off" ] || stty echo 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup 0
trap 'exit 130' INT TERM HUP

step "The stick"
backup=
# shellcheck disable=SC2043 # lmice writes the backups' pattern here: a glob
for f in "$here"/@PATTERN@; do [ -f "$f" ] && backup=$f; done
[ -n "$backup" ] || stop 1 "no backup (@PATTERN@) next to this script in $here"
name=${backup##*/}
(cd "$here" && sha256sum -c --status -- "$name.sha256") 2>/dev/null ||
	stop 1 "$name does not match its checksum: this copy is damaged; use another copy of the backup"
[ -f "$kit/SHA256SUMS" ] || stop 1 "the restore kit is missing ($kit): lmice backups usb -y on $role writes it"
(cd "$kit" && sha256sum -c --status SHA256SUMS) 2>/dev/null ||
	stop 1 "the restore kit on the stick does not match its checksums: copy it again from $role (lmice backups usb -y) or use another stick"
say "$name and the restore kit match their checksums."

if command -v age >/dev/null 2>&1; then
	age=age
elif [ -f "$kit/age" ]; then
	cp "$kit/age" "$tmp/age"
	chmod 700 "$tmp/age"
	age=$tmp/age
else
	stop 2 "age is missing here: sudo apt install age"
fi

# has_code: the integration's program is in its code folder here.
has_code() { [ -n "$program" ] && [ -x "$code/$program" ]; }
pr() { sudo "$code/$program" --root "$code" "$@"; }

if [ "$mode" = restore ]; then
	step "This machine"
	pkgs=
	for c in sudo git rsync sqlite3 curl systemctl; do
		command -v "$c" >/dev/null 2>&1 || pkgs="$pkgs $c"
	done
	command -v docker >/dev/null 2>&1 || pkgs="$pkgs docker.io"
	if ! docker compose version >/dev/null 2>&1; then
		if command -v apt-cache >/dev/null 2>&1 && apt-cache show docker-compose-v2 >/dev/null 2>&1; then
			pkgs="$pkgs docker-compose-v2"
		else
			pkgs="$pkgs docker-compose"
		fi
	fi
	if [ -n "$pkgs" ]; then
		say "Missing here:$pkgs"
		command -v apt-get >/dev/null 2>&1 ||
			stop 3 "install them with this system's package manager, then sh RESTORE.sh again; nothing was changed"
		ask "Install them now (sudo apt-get install$pkgs)? [y/N] " ||
			stop 3 "install them (sudo apt-get install -y$pkgs), then sh RESTORE.sh again; nothing was changed"
		# shellcheck disable=SC2086 # package names, one word each
		sudo apt-get install -y $pkgs
		sudo systemctl enable --now docker >/dev/null 2>&1 || true
	fi
	this=$(hostname -s 2>/dev/null || hostname)
	if [ "$this" != "$role" ]; then
		say "This machine is called $this; the restore makes it $role (the fleet file, the sign-in service's address and the tailnet know it by that name)."
		ask "Rename it to $role now (sudo hostnamectl set-hostname $role)? [y/N] " ||
			stop 3 "rename it (sudo hostnamectl set-hostname $role), then sh RESTORE.sh again; nothing was changed"
		sudo hostnamectl set-hostname "$role"
	fi
	if ! command -v tailscale >/dev/null 2>&1 || ! tailscale ip -4 >/dev/null 2>&1; then
		say "Tailscale is not up here, and $role's services listen on its tailnet address. First, by hand:"
		say "  1. In Tailscale's admin console, remove the old $role (when it is gone for good), so this machine gets its name"
		say "  2. curl -fsSL https://tailscale.com/install.sh | sh"
		say "  3. sudo tailscale up"
		say "  4. With Tailnet Lock on: on a signing device, tailscale lock sign this machine's key (sudo tailscale lock status here shows it)"
		stop 3 "then sh RESTORE.sh again; nothing was changed"
	fi
	say "$this, Tailscale up, Docker, git and the rest are here."
fi

step "Unlock the backup"
say "Checksums passed. Recovery still needs the private age key for this backup."
say "Look on the device that decrypts your backups or in a separate recovery copy."
say "Keep the key off this stick and out of chat. Press Ctrl+C to stop."
# The key line, or the whole key file as kept in the password manager (its
# "# created" and "# public key" lines are passed over).
read_key() {
	key=
	while IFS= read -r line; do
		line=$(printf '%s' "$line" | tr -d ' \t\r')
		case $line in
		'#'*) continue ;;
		*) key=$line; break ;;
		esac
	done
}
if [ -t 0 ]; then
	stty -echo
	echo_off=yes
	printf 'Paste the key (AGE-SECRET-KEY-1...) or its file contents, then press Enter. Input is hidden: '
	read_key
	stty echo
	echo_off=
	printf '\n'
else
	read_key
fi
case $key in
'') stop 2 "No key entered. The backup has not been decrypted or tested." ;;
AGE-SECRET-KEY-1*) ;;
*) stop 2 "that is not an age key (its line starts with AGE-SECRET-KEY-1); nothing was changed" ;;
esac
case $key in *[!A-Z0-9-]*) stop 2 "that key holds characters an age key has not; nothing was changed" ;; esac

# decrypt: the backup's tar on standard output; age's exit code in
# $tmp/age.status. The key reaches age through a pipe in memory.
decrypt() {
	rm -f "$tmp/key"
	mkfifo -m 600 "$tmp/key"
	printf '%s\n' "$key" >"$tmp/key" &
	writer=$!
	st=0
	"$age" -d -i "$tmp/key" "$backup" 2>"$tmp/age.err" || st=$?
	kill "$writer" 2>/dev/null || true
	wait "$writer" 2>/dev/null || true
	rm -f "$tmp/key"
	echo "$st" >"$tmp/age.status"
}
age_ok() {
	[ "$(cat "$tmp/age.status" 2>/dev/null)" = 0 ] ||
		stop 1 "the key does not open $name ($(head -n 1 "$tmp/age.err" 2>/dev/null)); nothing was changed"
}

say "Reading $name with it (about a minute; nothing is written)..."
decrypt | gzip -cdf | tar -tf - >"$tmp/list" 2>/dev/null || true
age_ok
[ -s "$tmp/list" ] || stop 1 "$name opens, but holds no files"
has() { grep -q "^\\./$1" "$tmp/list"; }
say "  in it: $(sed -n 's#^\./\([^/][^/]*\)/.*#\1/#p' "$tmp/list" | sort -u | tr '\n' ' ')"
if [ -n "$marker" ] && ! has "$marker/"; then
	say "  NOT in it: $marker/, which the fleet file says a backup holds (backup_marker)"
fi
say "The key opens it: $(wc -l <"$tmp/list") entries."

if [ "$mode" = check ]; then
	step "The drill passed"
	say "The stick, its restore kit (lmice $(sed -n 1p "$kit/install/lmice/latest" 2>/dev/null)) and your key are good. Nothing was changed."
	exit 0
fi

step "sudo"
say "sudo asks for your password once; the steps below use it."
sudo -v || stop 3 "sudo is needed for the restore; nothing was changed"

step "1/6 lmice"
mkdir -p "$tmp/install"
cp -R "$kit/install/." "$tmp/install/"
LMICE_BASE="file://$tmp/install" sh "$tmp/install/install.sh" || stop 1 "installing lmice from the stick failed (above)"
lmice=$HOME/.local/bin/lmice

step "2/6 ${service_name:-The services}"
if [ -z "$program" ]; then
	say "No services integration on the stick: $role's services are left out."
elif has_code; then
	say "$service_name's code is here already ($code): kept."
elif [ -f "$kit/services/code.tar.gz" ]; then
	sudo mkdir -p "${code%/*}"
	sudo tar -xzf "$kit/services/code.tar.gz" -C "${code%/*}"
	say "$service_name's code put in $code."
else
	say "No code of $service_name on the stick: $role's services are left out."
fi
if [ -n "$wrapper" ] && [ -f "$kit/services/command" ]; then
	if [ ! -e "$wrapper" ]; then
		sudo mkdir -p "${wrapper%/*}"
		sudo install -m 0755 "$kit/services/command" "$wrapper"
	elif ! cmp -s "$kit/services/command" "$wrapper"; then
		sudo cp -p "$wrapper" "$wrapper.bak-$stamp"
		sudo install -m 0755 "$kit/services/command" "$wrapper"
	fi
fi
# A second run: what an earlier run started stops before its data is put
# back again.
if [ -n "$stop" ] && [ -d "$state" ] && has_code; then
	say "Stopping the services an earlier run started, before their data is put back."
	# shellcheck disable=SC2086 # its words, plain words
	pr $stop all >/dev/null 2>&1 || true
fi
for u in "$kit"/units/*.service; do
	[ -f "$u" ] && { systemctl --user stop "${u##*/}" 2>/dev/null || true; }
done

step "3/6 $role's backup, put in place"
sudo -v
decrypt | gzip -cdf | { sh "$kit/restore-backup.sh" || echo "status=$?"; } >"$tmp/placed" 2>&1 || true
age_ok
if grep -q '^error=' "$tmp/placed"; then
	stop 1 "$(sed -n 's/^error=//p' "$tmp/placed" | head -n 1)"
fi
if grep -q '^status=' "$tmp/placed"; then
	tail -n 5 "$tmp/placed" >&2
	stop 1 "putting the backup in place failed (above); what was already moved aside is kept as *.pre-restore-$stamp"
fi
say "$(grep -c '^placed=' "$tmp/placed" || true) part(s) put in place; what was there is kept as *.pre-restore-*."
sed -n 's/^absent=/  not in the backup: /p' "$tmp/placed"

step "4/6 The fleet folder"
link=$HOME/.config/linuxmice/fleet
if [ -L "$link" ]; then
	target=$(readlink "$link")
	case $target in "$source_home"/*) target=$HOME${target#"$source_home"} ;; esac
	if [ -d "$target/.git" ]; then
		say "$target is here already: kept."
	else
		# The fleet folder's repository as the restored git host keeps it
		# (NAME.git somewhere in the services' state).
		repo=
		[ -z "$program" ] || repo=$(sudo find "$state" -maxdepth 8 -type d -name "${target##*/}.git" 2>/dev/null | head -n 1)
		if [ -n "$repo" ]; then
			mkdir -p "${target%/*}"
			sudo git -c safe.directory='*' clone -q "$repo" "$target"
			sudo chown -R "$(id -u):$(id -g)" "$target"
			say "$target cloned from the restored $repo (its origin is that copy on this disk)."
		else
			say "No repository ${target##*/}.git in the restored services' state: clone the fleet folder to $target by hand."
		fi
	fi
	[ "$(readlink "$link")" = "$target" ] || ln -sfn "$target" "$link"
elif [ -d "$link" ]; then
	say "The fleet folder is in place."
else
	say "The backup holds no fleet folder: lmice fleet apply below has nothing to read."
fi

step "5/6 The GUI and the sign-in service"
mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user"
for t in "$kit"/programs/*.tar.gz; do
	[ -f "$t" ] || continue
	b=${t##*/}
	b=${b%.tar.gz}
	p=${b%%-[0-9]*}
	v=${b#"$p"-}
	dest=$HOME/.local/opt/$p/$v
	if [ ! -x "$dest/bin/$p" ]; then
		rm -rf "$dest.new"
		mkdir -p "$dest.new"
		tar -xzf "$t" -C "$dest.new"
		rm -rf "$dest"
		mv "$dest.new" "$dest"
	fi
	ln -sfn "$dest/bin/$p" "$HOME/.local/bin/$p"
	say "$p $v"
done
for u in "$kit"/units/*.service; do
	[ -f "$u" ] || continue
	d=$HOME/.config/systemd/user/${u##*/}
	if [ -f "$d" ] && ! cmp -s "$u" "$d"; then cp -p "$d" "$d.bak-$stamp"; fi
	cp "$u" "$d"
done
sudo loginctl enable-linger "$(id -un)" >/dev/null 2>&1 || true
systemctl --user daemon-reload >/dev/null 2>&1 || true
for u in "$kit"/units/*.service; do
	[ -f "$u" ] || continue
	if systemctl --user enable --now "${u##*/}" >/dev/null 2>&1; then
		say "started ${u##*/}"
	else
		say "${u##*/} did not start: systemctl --user status ${u##*/}"
	fi
done

step "6/6 ${first:+$first first, then }the rest of $role"
if [ -n "$first" ] && [ -n "$start" ] && has_code; then
	sudo -v
	# shellcheck disable=SC2086 # its words, plain words
	if pr $start "$first"; then
		say "$first is starting (Docker fetches its image the first time)."
	else
		say "$first did not start: sudo $command $logs $first"
	fi
fi
if [ -x "$lmice" ]; then
	"$lmice" fleet apply -d "$role" -y ||
		say "lmice fleet apply ended with failures (above): fix those and run it again: lmice fleet apply -d $role -y"
fi

step "Done"
say "$role's essentials are back on this machine. Left by hand:"
say "  - lmice attention: what still needs looking at"
say "  - the programs that were not on the stick: if this machine builds the fleet's releases, lmice tools publish NAME -y, then lmice tools roll NAME -y"
say "  - devices that pull backups from $role or reach it find it by its name on the tailnet"
say "Running sh RESTORE.sh again is safe: what it replaces is kept aside."
