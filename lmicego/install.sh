#!/bin/sh
# lmice in one line, on Linux (Debian, Ubuntu, WSL) and macOS:
#
#   curl -fsSL BASE/install.sh | sh
#
# It finds this machine's system and processor, downloads the newest signed
# lmice build for it from BASE, checks its signature against the release key
# below and its checksum, installs it in your home folder
# (~/.local/opt/lmice/VERSION, linked from ~/.local/bin; no root), runs it
# once, and says how to join a fleet or keep this machine on its own. Run it
# again to update; when the newest build is already here it changes nothing.
# On a Mac (Apple silicon) the build is lmice's Go part alone, one static
# binary (ADR 0122's addendum); checking its signature there
# needs minisign (brew install minisign), as macOS's LibreSSL cannot.
#
#
# Products beside lmice: the site may offer others (each its own product,
# with its own signed release); in a terminal the line asks once which to
# add, none by default, and
#
#   curl -fsSL BASE/install.sh | sh -s -- --with NAME,NAME
#
# adds those without asking (LMICE_WITH=NAME,NAME does the same). Each is
# downloaded for this machine's system only, checked exactly as lmice is
# and installed the same way (~/.local/opt/NAME/VERSION).
#
# Joining with a code (lmice fleet code, the GUI's Devices page, Add a
# device): the GUI serves this script at BASE/join/CODE.sh with the code
# written into LMICE_JOIN below, so the line is
#
#   curl -fsSL BASE/join/CODE.sh | sh
#
# After lmice is installed it checks that the fleet can log in here (Linux:
# an SSH server listening; macOS: Remote Login on), asks the GUI it came
# from to join (POST /install/join, once: the code, this machine's system
# and user; the GUI takes it only from an address of the fleet's network, under the
# name the tailnet or the fleet's WireGuard hub gives it),
# and lets the fleet's public key it answers with into
# ~/.ssh/authorized_keys (added, never a line removed). Then it waits: a
# person lets it in on the GUI's Devices page. The code works once.
#
# Nothing runs by itself afterwards: no timer, service or login item, and no
# SSH server (the join only checks that one listens). What it added is
# named in ~/.local/state/linuxmice/added.txt, and one line takes it all off
# again, your settings kept in one folder:
#
#   lmice uninstall -y        (or: curl -fsSL BASE/uninstall.sh | sh)
#
# Made by `lmice installer build` (lmicego/install.sh in lmice's repository),
# which writes BASE and the products into it. LMICE_BASE=URL overrides BASE.
#
# From a private GitHub releases repository instead (a fleet head with no
# install site to reach): LMICE_GITHUB_RELEASES=OWNER/NAME. lmice tools
# publish keeps this script in that repository and every release there (one
# per tool and version, tagged NAME-VERSION, its files as assets); the token
# is ~/.config/linuxmice/github-releases-token (0600), or LMICE_GITHUB_TOKEN,
# which is written there once for the updates and never shown. Only lmice is
# installed that way; products come with lmice tools install NAME after it.
#
# A site served on a certificate of the fleet's own authority (lmice https,
# a fleet without Tailscale): the line lmice tools installer prints for it
# first takes BASE/ca.crt, keeps it only when its SHA-256 is the one the line
# names, and hands it over as LMICE_CACERT=FILE, with which every request to
# the site is checked (lmicego/fleetca.go).
#
# Run as root on a new Linux server (a provider hands over only root), it
# first makes the owner's own account, as lmice server setup's admin step
# does: no password (a key logs in), the groups sudo and systemd-journal,
# sudo without a password in /etc/sudoers.d/90-lmice-NAME (lmice server
# setup --head later turns it to sudo by NAME's password), root's SSH keys,
# and git; then installs lmice as that account, never as root:
#
#   curl -fsSL BASE/install.sh | sh -s -- --admin NAME
#
# In a terminal it shows those steps and asks first (and asks the name when
# --admin is left out); without one, --admin NAME is the answer, and each
# step is said as it is done. LMICE_ADMIN=NAME does the same as --admin.
#
# Exit codes: 0 done (or nothing to do), 1 stopped, with one sentence saying
# why and what to do.

# Where the builds are: BASE/lmice/latest names the newest version and its
# targets, BASE/lmice/VERSION/ holds lmice-VERSION-TARGET.tar.gz with its
# .sha256 and .sha256.minisig (the files `lmice tools publish` makes).
LMICE_DEFAULT_BASE='@LMICE_BASE@'

# The products the site offers beside lmice, by name; each laid out as
# lmice is, in BASE/NAME/latest and BASE/NAME/VERSION/.
LMICE_PRODUCTS='@LMICE_PRODUCTS@'

# A join code (lmice fleet code), written in by the GUI when it serves this
# script at /install/join/CODE.sh; LMICE_JOIN=CODE does the same.
LMICE_JOIN=${LMICE_JOIN:-}

# The minisign public key lmice's releases are signed with: the same key as
# lmicego/release-signing.pub, built into lmice (ADR 0060).
LMICE_KEY='RWTRwYXo5Cn3wlPNCldXWnkNV9rfGYkSD69a7oTj/51aNJ/TO9XgyP1B'

# What a refusal leaves installed; a product's refusal says lmice is.
nothing='nothing was installed'

# The fleet's own authority (LMICE_CACERT, set in main), for a site served
# on a certificate it signed.
cacert=

set -eu

say() { printf '%s\n' "$*"; }
stop() {
	printf 'lmice install: %s\n' "$*" >&2
	exit 1
}

fetch() {
	if [ -n "$cacert" ]; then
		curl -fsSL --retry 2 --cacert "$cacert" -o "$2" "$1"
	else
		curl -fsSL --retry 2 -o "$2" "$1"
	fi
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		openssl dgst -sha256 -r "$1" | cut -d' ' -f1
	fi
}

hex_bytes() { od -An -tx1 | tr -d ' \n'; }

# OpenSSL 3 and newer (Arch Linux has OpenSSL 4) check Ed25519 and make
# BLAKE2b-512, which is all a minisign signature needs; OpenSSL 1.1 and
# LibreSSL (macOS) do neither.
openssl_can_verify() {
	command -v openssl >/dev/null 2>&1 || return 1
	case $(openssl version 2>/dev/null) in "OpenSSL "[3-9].* | "OpenSSL "[1-9][0-9].*) return 0 ;; esac
	return 1
}

# verify_minisig DATA SIG COMMENT: SIG is a valid minisign signature of DATA
# by LMICE_KEY and its trusted comment is COMMENT; anything else stops.
verify_minisig() {
	vm_name=${1##*/}
	if command -v minisign >/dev/null 2>&1; then
		if ! vm_out=$(minisign -V -P "$LMICE_KEY" -m "$1" -x "$2" 2>&1); then
			case $vm_out in *"key id"*) stop "$vm_name is signed with another key than lmice's release key; $nothing" ;; esac
			stop "the signature of $vm_name is not valid (minisign: $(printf '%s' "$vm_out" | tail -n 1)); $nothing"
		fi
		vm_comment=$(printf '%s\n' "$vm_out" | sed -n 's/^Trusted comment: //p')
	elif openssl_can_verify; then
		verify_with_openssl "$1" "$2"
		vm_comment=$(sed -n '3s/^trusted comment: //p' "$2")
	else
		stop "checking the signature needs minisign or OpenSSL 3 or newer, and this machine has neither: install one (Debian, Ubuntu: sudo apt install minisign; Arch: sudo pacman -S minisign; macOS: brew install minisign) and run the line again"
	fi
	[ "$vm_comment" = "$3" ] ||
		stop "the signature is for \"$vm_comment\", not \"$3\"; $nothing"
}

# The same check as minisign's, with OpenSSL: the key id matches, the
# signature (Ed25519 over the BLAKE2b-512 of the file for "ED", over the file
# itself for the legacy "Ed") verifies, and so does the global signature over
# the signature and its trusted comment.
verify_with_openssl() {
	vo=$tmp/verify
	mkdir -p "$vo"
	printf '%s' "$LMICE_KEY" | openssl base64 -d -A >"$vo/key"
	sed -n 2p "$2" | tr -d '\r\n' | openssl base64 -d -A >"$vo/sig"
	sed -n 4p "$2" | tr -d '\r\n' | openssl base64 -d -A >"$vo/global"
	sed -n '3s/^trusted comment: //p' "$2" | tr -d '\r\n' >"$vo/comment"
	if [ "$(wc -c <"$vo/key" | tr -d ' ')" != 42 ] || [ "$(wc -c <"$vo/sig" | tr -d ' ')" != 74 ] ||
		[ "$(wc -c <"$vo/global" | tr -d ' ')" != 64 ]; then
		stop "the signature of ${1##*/} is not a minisign signature; $nothing"
	fi
	[ "$(head -c 2 "$vo/key")" = Ed ] || stop "the built-in key is not a minisign Ed25519 key"
	[ "$(head -c 10 "$vo/key" | tail -c 8 | hex_bytes)" = "$(head -c 10 "$vo/sig" | tail -c 8 | hex_bytes)" ] ||
		stop "${1##*/} is signed with another key than lmice's release key; $nothing"
	# The key as DER: Ed25519's SubjectPublicKeyInfo header, then its 32 bytes.
	{
		printf '\060\052\060\005\006\003\053\145\160\003\041\000'
		tail -c 32 "$vo/key"
	} >"$vo/key.der"
	openssl pkey -pubin -inform DER -in "$vo/key.der" -out "$vo/key.pem" 2>/dev/null ||
		stop "OpenSSL could not read the release key"
	tail -c 64 "$vo/sig" >"$vo/sig.bin"
	case $(head -c 2 "$vo/sig") in
	ED) openssl dgst -blake2b512 -binary "$1" >"$vo/message" ;;
	Ed) cp "$1" "$vo/message" ;;
	*) stop "the signature of ${1##*/} uses an algorithm minisign does not; $nothing" ;;
	esac
	openssl pkeyutl -verify -pubin -inkey "$vo/key.pem" -rawin -in "$vo/message" -sigfile "$vo/sig.bin" >/dev/null 2>&1 ||
		stop "the signature of ${1##*/} is not valid; $nothing"
	cat "$vo/sig.bin" "$vo/comment" >"$vo/covered"
	openssl pkeyutl -verify -pubin -inkey "$vo/key.pem" -rawin -in "$vo/covered" -sigfile "$vo/global" >/dev/null 2>&1 ||
		stop "the trusted comment of ${1##*/}'s signature was changed; $nothing"
}

# short_host: this machine's name without its domain. uname -n, as Arch
# Linux has no hostname command unless inetutils is installed.
short_host() {
	sh_name=$(uname -n)
	printf '%s\n' "${sh_name%%.*}"
}

# The closing lines: this machine is a fleet of one; how to join a fleet,
# or keep it on its own with its settings in a private repository.
next_steps() {
	ns_name=$(short_host)
	# A Mac's name is its LocalHostName, as lmice reads it (the host name is
	# often the router's, such as Mac.home).
	[ "$os" != darwin ] || ns_name=$(scutil --get LocalHostName 2>/dev/null || printf '%s' "$ns_name")
	ns_user=${owner:-$(id -un)}
	ns_address=$ns_name
	if command -v tailscale >/dev/null 2>&1; then
		ns_ip=$(tailscale ip -4 2>/dev/null | head -n 1 || true)
		[ -n "$ns_ip" ] && ns_address=$ns_ip
	fi
	say ""
	say "This machine is a fleet of one. Start with: lmice guide"
	say ""
	say "To add it to a fleet you already run, on that fleet's controller run:"
	if [ -n "$wsl" ]; then
		say "  lmice setup windows DIR"
		say "and run \"Join the fleet.cmd\" from that folder on this laptop (WSL joins as its own distribution)."
	else
		say "  lmice fleet join $ns_name --target $ns_user@$ns_address"
		if [ "$os" = darwin ]; then
			say "(this Mac needs Remote Login on, in System Settings, General, Sharing; in the fleet, every lmice command it does not run itself runs with a fleet device's whole lmice)"
		else
			say "(this machine needs an SSH server the controller can reach; Debian, Ubuntu: sudo apt install openssh-server; Arch: sudo pacman -S openssh, then sudo systemctl enable --now sshd)"
		fi
	fi
	say ""
	say "Or keep it on its own, its settings in a git repository on this machine (its data staying on it too):"
	say "  lmice fleet standalone --local -y"
	say "(a private GitHub backup besides: add --repo OWNER/NAME, naming the account or organization it belongs to)"
	if [ -n "$gh_repo" ]; then
		say ""
		say "lmice's updates come from $gh_repo with the token in ~/.config/linuxmice/github-releases-token: lmice fleet standalone writes github_releases = \"$gh_repo\" and release_host = \"$ns_name\" into this machine's fleet file, then: lmice schedules on tools -y"
	fi
	path_hint
}

# as_owner CMD...: CMD as the account lmice is installed for (the one the
# root run made, or this one).
as_owner() {
	if [ -n "$owner" ]; then
		runuser -u "$owner" -- env HOME="$HOME" USER="$owner" LOGNAME="$owner" PATH="$bin:/usr/local/bin:/usr/bin:/bin" "$@"
	else
		"$@"
	fi
}

# owner_files: what the root run wrote into the owner's home becomes the
# owner's (on every exit, so a stop leaves nothing of root's there).
owner_files() {
	[ -n "$owner" ] || return 0
	for of in "$HOME/.local" "$HOME/.config"; do
		[ ! -e "$of" ] || chown -hR "$owner:" "$of" 2>/dev/null || true
	done
}

# is_terminal: a person answers on /dev/tty.
is_terminal() {
	[ -t 1 ] && (exec </dev/tty) 2>/dev/null
}

# root_admin: the line run as root (a new server, where a provider hands
# over only root). The owner's account $admin is made as lmice server
# setup's admin step makes it (server-setup.sh, step_admin: the same
# sudoers rule, so its head step finds lmice's own rule), with git, after a
# yes in a terminal or with --admin given; then HOME and $owner name that
# account, and the rest of the line installs lmice into its home, every
# file of it its own (owner_files), lmice run as it (as_owner).
root_admin() {
	case $os-$wsl in
	linux-) ;;
	*) stop "run this as your own user, not as root: lmice installs into your home folder (on WSL, open the distribution once from the Start menu to make your user)" ;;
	esac
	[ -z "$LMICE_JOIN" ] || stop "run as root, the line makes your own account first, then installs lmice as it; a join code goes with the line run as that account: run it as root with --admin NAME and no code, then the join line as NAME; $nothing"
	# A provider's minimal image may come without sudo (visudo is sudo's)
	# or curl: installed with apt-get (or pacman on an Arch family system),
	# as git is, never asked for by hand.
	ra_pkgs=
	ra_apt=
	ra_how=
	if command -v apt-get >/dev/null 2>&1; then ra_apt=yes; ra_how="apt-get install"; elif command -v pacman >/dev/null 2>&1; then ra_apt=yes; ra_how="pacman -S --needed"; fi
	for tool in useradd usermod getent visudo runuser install chown; do
		command -v "$tool" >/dev/null 2>&1 && continue
		if [ "$tool" = visudo ] && [ -n "$ra_apt" ]; then
			ra_pkgs=sudo
			continue
		fi
		stop "$tool is missing here, which making your own account as root needs; make the account by hand and run the line as it; $nothing"
	done
	command -v curl >/dev/null 2>&1 || ra_pkgs="$ra_pkgs curl"
	if [ -z "$admin" ]; then
		is_terminal ||
			stop "run as root, this line first makes your own account and installs lmice as it, never as root: run the line again with your account's name at its end, | sh -s -- --admin NAME (lowercase letters, digits, - and _); $nothing"
		printf 'Run as root, this line first makes your own account (sudo, root'"'"'s SSH keys) and installs lmice as it. Its name (lowercase): '
		read -r admin </dev/tty || admin=
	fi
	case $admin in
	root | '' | [!a-z_]* | *[!a-z0-9_-]*) stop "--admin takes an account's name: lowercase letters, digits, - and _, starting with a letter, not root: $admin; $nothing" ;;
	esac
	[ "${#admin}" -le 32 ] || stop "--admin $admin: an account's name is at most 32 characters; $nothing"
	ra_entry=$(getent passwd "$admin" || true)
	ra_new=yes
	if [ -n "$ra_entry" ]; then
		ra_new=
		ra_uid=$(printf '%s' "$ra_entry" | cut -d: -f3)
		ra_shell=$(printf '%s' "$ra_entry" | cut -d: -f7)
		case $ra_shell in */nologin | */false) stop "$admin is a system account (shell $ra_shell): sudo and root's keys there would make whatever runs as it root; name another; $nothing" ;; esac
		[ "$ra_uid" -ge 1000 ] || stop "$admin is a system account (uid $ra_uid): sudo and root's keys there would make whatever runs as it root; name another; $nothing"
	fi
	ra_group=sudo
	getent group sudo >/dev/null 2>&1 || ra_group=wheel
	ra_rule=/etc/sudoers.d/90-lmice-$admin
	say "Run as root, this line makes your own account first, as lmice server setup's admin step does, and installs lmice as it (never as root):"
	if [ -n "$ra_new" ]; then
		say "  - the account $admin, with no password (it logs in with a key)"
	else
		say "  - the account $admin is there and kept"
	fi
	say "  - the groups $ra_group and systemd-journal (lmice reads the SSH log)"
	say "  - sudo without a password, $ra_rule (checked with visudo; lmice server setup --head turns it to sudo by $admin's password)"
	ra_home=$(getent passwd "$admin" | cut -d: -f6)
	[ -n "$ra_home" ] || ra_home=/home/$admin
	ra_keys=
	if [ -s "$ra_home/.ssh/authorized_keys" ]; then
		say "  - its SSH keys as they are ($ra_home/.ssh/authorized_keys)"
	else
		[ -s /root/.ssh/authorized_keys ] || stop "root has no SSH keys here (/root/.ssh/authorized_keys) to give $admin, so it could not log in; $nothing"
		ra_keys=yes
		say "  - root's SSH keys, so whoever logs in as root logs in as $admin ($ra_home/.ssh/authorized_keys)"
	fi
	for ra_p in $ra_pkgs; do
		say "  - $ra_p ($ra_how $ra_p), which this line and lmice need"
	done
	ra_git=
	if ! command -v git >/dev/null 2>&1 && [ -n "$ra_apt" ]; then
		ra_git=yes
		say "  - git ($ra_how git), which the fleet folder is kept in"
	fi
	if is_terminal; then
		printf 'Go ahead? [y/N] '
		ra_answer=
		read -r ra_answer </dev/tty || ra_answer=
		case $ra_answer in y | Y | yes | YES) ;; *) stop "nothing was changed" ;; esac
	else
		say "(--admin $admin given: going ahead)"
	fi
	if [ -n "$ra_pkgs" ]; then
		# shellcheck disable=SC2086 # one package a word
		ra_install $ra_pkgs || stop "$ra_how$ra_pkgs failed ($ra_why); $nothing"
		say "Installed$ra_pkgs."
	fi
	if [ -n "$ra_new" ]; then
		useradd -m -s /bin/bash "$admin" </dev/null || stop "useradd $admin refused; $nothing"
		usermod -p '*' "$admin" </dev/null
		say "Made the account $admin."
		nothing="lmice was not installed (the account $admin is made; the line run again goes on from there)"
		ra_home=$(getent passwd "$admin" | cut -d: -f6)
	fi
	usermod -aG "$ra_group" "$admin" </dev/null || stop "usermod -aG $ra_group $admin refused; $nothing"
	if getent group systemd-journal >/dev/null 2>&1; then
		usermod -aG systemd-journal "$admin" </dev/null || stop "usermod -aG systemd-journal $admin refused; $nothing"
	fi
	if printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$admin" >"$ra_rule.new" && chmod 440 "$ra_rule.new" && visudo -cf "$ra_rule.new" >/dev/null 2>&1 </dev/null; then
		mv -f "$ra_rule.new" "$ra_rule"
	else
		rm -f "$ra_rule.new"
		stop "the sudo rule for $admin did not pass visudo -c; $nothing"
	fi
	say "Gave $admin the groups $ra_group and systemd-journal and sudo ($ra_rule)."
	if [ -n "$ra_keys" ]; then
		if ! { install -d -m 700 -o "$admin" -g "$admin" "$ra_home/.ssh" </dev/null &&
			install -m 600 -o "$admin" -g "$admin" /root/.ssh/authorized_keys "$ra_home/.ssh/authorized_keys" </dev/null; }; then
			stop "could not copy root's keys to $ra_home/.ssh/authorized_keys; $nothing"
		fi
		say "Copied root's SSH keys to $admin."
	fi
	if [ -n "$ra_git" ]; then
		if ra_install git; then
			say "Installed git."
		else
			say "git could not be installed ($ra_how git); lmice fleet standalone needs it, so install it before that"
		fi
	fi
	owner=$admin
	HOME=$ra_home
	export HOME
	say "Installing lmice as $admin, into $ra_home."
}

# ra_install PACKAGE...: apt-get install, after apt-get update when the
# lists are stale. A new server's first unattended-upgrades run holds
# dpkg's lock for minutes, so it waits up to 5 minutes for it (as lmice
# server setup's apt_install does). With pacman (an Arch family system) it
# installs from the package lists as they are: refreshing them alone and
# then installing is a partial upgrade, which Arch does not support, so a
# stale list is the person's pacman -Syu first.
ra_install() {
	if [ "$ra_how" = "pacman -S --needed" ]; then
		ra_why="pacman -Syu first brings the package lists and the system up to date; then the line again"
		pacman -S --needed --noconfirm "$@" >/dev/null 2>&1 </dev/null
		return
	fi
	ra_why="apt-get update, then apt-get install $*, shows why"
	DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -q "$@" >/dev/null 2>&1 </dev/null ||
		{ DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 update -q >/dev/null 2>&1 </dev/null &&
			DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -q "$@" >/dev/null 2>&1 </dev/null; }
}

# path_hint: how to reach lmice when ~/.local/bin is not on PATH yet. Run
# as root for a new server's owner: how that account reaches it, as a
# command over SSH reads no ~/.profile, which puts ~/.local/bin on PATH (the
# runbook's test run: ssh NAME@SERVER lmice was not found).
path_hint() {
	if [ "$(id -u)" = 0 ] && [ -n "$owner" ]; then
		say ""
		say "From now on log in as $owner, never as root: lmice runs as $owner. A terminal there finds lmice; a command over SSH without one reads no ~/.profile, so name it whole:"
		# shellcheck disable=SC2088 # shown as typed
		say "  ssh $owner@$(short_host) '~/.local/bin/lmice server'"
		return
	fi
	case :$PATH: in
	*":$HOME/.local/bin:"*) ;;
	*)
		say ""
		# shellcheck disable=SC2088 # shown as typed
		say "~/.local/bin is not on your PATH yet: open a new terminal, or run: export PATH=\"\$HOME/.local/bin:\$PATH\""
		;;
	esac
}

# ssh_listening: something listens for SSH (port 22) here; 2 when this
# machine has nothing to tell with.
ssh_listening() {
	if [ "$os" = darwin ]; then
		# Remote Login on: launchd listens on 22 for sshd.
		command -v netstat >/dev/null 2>&1 || return 2
		netstat -anp tcp 2>/dev/null | awk '$NF == "LISTEN" && $4 ~ /[.:]22$/ { found = 1 } END { exit !found }'
	elif command -v ss >/dev/null 2>&1; then
		ss -ltn 2>/dev/null | awk '$4 ~ /:22$/ { found = 1 } END { exit !found }'
	elif command -v netstat >/dev/null 2>&1; then
		netstat -ltn 2>/dev/null | awk '$4 ~ /:22$/ { found = 1 } END { exit !found }'
	else
		return 2
	fi
}

# join_fleet: with a join code, after lmice is installed: the fleet can log
# in here, the GUI this script came from takes the ask, and the fleet's key
# it answers with may log in (~/.ssh/authorized_keys, added once).
join_fleet() {
	jf_done="lmice is installed; this machine did not ask to join"
	[ -z "$wsl" ] ||
		stop "$jf_done: a WSL distribution joins through its Windows, not with a join code (on the fleet's controller: lmice setup windows DIR)"
	case $base in
	https://* | http://*) ;;
	*) stop "$jf_done: a join code goes to the GUI that served this line, and $base is no web address" ;;
	esac
	jf_rest=${base#*://}
	jf_origin=${base%%://*}://${jf_rest%%/*}
	jf_user=$(id -un)
	jf_os=linux
	[ "$os" != darwin ] || jf_os=macos
	case $jf_user in '' | [!a-z_]* | *[!a-z0-9_-]*) stop "$jf_done: the account $jf_user is not one the fleet logs in as (lower-case letters, digits, _ and -)" ;; esac
	[ "${#jf_user}" -le 32 ] || stop "$jf_done: the account name $jf_user is longer than 32 characters"
	rc=0
	ssh_listening || rc=$?
	if [ "$rc" = 1 ]; then
		[ "$os" = darwin ] &&
			stop "$jf_done: the fleet logs in to this Mac over SSH, and Remote Login is off. Turn it on in System Settings, General, Sharing, Remote Login (or: sudo systemsetup -setremotelogin on), then run the line again"
		stop "$jf_done: the fleet logs in over SSH, and no SSH server listens here. Install one (Debian, Ubuntu: sudo apt install openssh-server; Arch: sudo pacman -S openssh, then sudo systemctl enable --now sshd), then run the line again"
	fi
	[ "$rc" = 0 ] || say "(could not check for an SSH server here: no ss or netstat; the fleet logs in over SSH)"
	say ""
	# Its name in the fleet is the one its network gives it: the GUI asks
	# Tailscale or the fleet's WireGuard hub and answers with it. Sent once:
	# the code works once.
	say "Asking $jf_origin to join ($jf_os, account $jf_user)"
	jf_status=$(curl -sS ${cacert:+--cacert} ${cacert:+"$cacert"} -o "$tmp/join.json" -w '%{http_code}' -H 'Content-Type: application/json' \
		--data "{\"code\":\"$LMICE_JOIN\",\"os\":\"$jf_os\",\"user\":\"$jf_user\"}" "$jf_origin/install/join") ||
		stop "$jf_done: $jf_origin did not answer (curl -fsSI $jf_origin/install/join shows why)"
	case $jf_status in
	200) ;;
	403) stop "$jf_done: $jf_origin did not take the ask. A line works once and for its minutes, from the machine itself while it is on the fleet's network: make a new one on the GUI's Devices page and run it here" ;;
	409) stop "$jf_done: $(sed -n 's/^.*"error": *"\([^"]*\)".*$/\1/p' "$tmp/join.json" | head -n 1 | tr -cd "A-Za-z0-9 .,:;@/()_='-" | cut -c1-400)" ;;
	429) stop "$jf_done: too many tries at $jf_origin from this address; wait a minute and run the line again" ;;
	*) stop "$jf_done: $jf_origin answered $jf_status: $(head -c 200 "$tmp/join.json" | tr -d '\r' | tr '\n' ' ')" ;;
	esac
	jf_key=$(sed -n 's/^.*"fleet_key": *"\([^"]*\)".*$/\1/p' "$tmp/join.json" | head -n 1)
	jf_name=$(sed -n 's/^.*"name": *"\([a-z0-9-]*\)".*$/\1/p' "$tmp/join.json" | head -n 1)
	[ -n "$jf_name" ] || jf_name=NAME
	case $jf_key in "ssh-ed25519 "*) ;; *) jf_key= ;; esac
	case $jf_key in *[!A-Za-z0-9\ +/=@._-]*) jf_key= ;; esac
	if [ -z "$jf_key" ] || [ "${#jf_key}" -ge 200 ]; then
		stop "$jf_done: $jf_origin took the ask but answered no fleet key lmice takes; let it in from there anyway, or ask again with a new line"
	fi
	jf_blob=$(printf '%s' "$jf_key" | cut -d' ' -f2)
	jf_keys=$HOME/.ssh/authorized_keys
	[ -d "$HOME/.ssh" ] || mkdir -m 700 "$HOME/.ssh"
	[ -e "$jf_keys" ] || (umask 077 && : >"$jf_keys")
	if grep -v '^[[:space:]]*#' "$jf_keys" 2>/dev/null | grep -qF " $jf_blob"; then
		say "The fleet's key may already log in here ($jf_keys)."
	else
		# A last line without its newline gets one first.
		if [ -s "$jf_keys" ] && [ -n "$(tail -c 1 "$jf_keys")" ]; then printf '\n' >>"$jf_keys"; fi
		printf '%s\n' "$jf_key" >>"$jf_keys"
		added "key $jf_key"
		say "The fleet's key may log in here now ($jf_keys, one line added)."
	fi
	say ""
	say "Asked to join as $jf_name (its name on the fleet's network). Let it in on the GUI's Devices page ($jf_origin/fleet#devices/add), or there: lmice fleet asked let-in $jf_name -y"
	path_hint
}

# fetch_release PATH DEST: a published file, BASE/PATH, or from GitHub the
# asset named as PATH's last part (github_latest listed them).
fetch_release() {
	if [ -z "$gh_repo" ]; then
		fetch "$base/$1" "$2"
		return
	fi
	fr_url=$(awk -v n="${1##*/}" '$1 == n { print $2; exit }' "$tmp/assets")
	[ -n "$fr_url" ] || return 1
	curl -fsSL --retry 2 -H @"$gh_header" -H 'Accept: application/octet-stream' -o "$2" "$fr_url"
}

# github_setup: the GitHub releases repository's token, from
# LMICE_GITHUB_TOKEN (kept for the updates in a 0600 file, never shown) or
# that file, as a header in $tmp only.
github_setup() {
	case $gh_repo in
	*/*/* | /* | */ | *[!A-Za-z0-9._/-]*) stop "LMICE_GITHUB_RELEASES is not OWNER/NAME: $gh_repo" ;;
	*/*) ;;
	*) stop "LMICE_GITHUB_RELEASES is not OWNER/NAME: $gh_repo" ;;
	esac
	gh_api=${LMICE_GITHUB_API:-https://api.github.com}
	gh_api=${gh_api%/}
	case $gh_api in http://* | https://*) ;; *) stop "LMICE_GITHUB_API is not a web address: $gh_api" ;; esac
	case $gh_api in *[!A-Za-z0-9._~:/%+@=-]*) stop "LMICE_GITHUB_API is not a plain URL: $gh_api" ;; esac
	gs_file=$HOME/.config/linuxmice/github-releases-token
	# The token from what is piped in (a copy of this script run as a file:
	# sh install.sh --token-stdin < FILE; with curl | sh the pipe is the
	# script itself), or asked for, not shown, when a person is at a terminal
	# and none is given or kept. Never on a command line.
	if [ "$token_stdin" = yes ]; then
		[ ! -t 0 ] || stop "--token-stdin reads the token from what is piped in, not from a terminal: sh install.sh --token-stdin < FILE; $nothing"
		IFS= read -r LMICE_GITHUB_TOKEN || true
		LMICE_GITHUB_TOKEN=$(printf '%s' "$LMICE_GITHUB_TOKEN" | tr -d '\r')
		[ -n "$LMICE_GITHUB_TOKEN" ] || stop "--token-stdin: no token came on stdin (its first line is empty: copy the token alone, then run the line again); $nothing"
	elif [ -z "${LMICE_GITHUB_TOKEN:-}" ] && [ ! -s "$gs_file" ] && is_terminal; then
		printf 'The token for %s (Contents read-only; not shown as you type it; Enter alone for a public repository): ' "$gh_repo" >/dev/tty
		stty -echo </dev/tty 2>/dev/null || true
		IFS= read -r LMICE_GITHUB_TOKEN </dev/tty || LMICE_GITHUB_TOKEN=
		stty echo </dev/tty 2>/dev/null || true
		printf '\n' >/dev/tty
	fi
	case ${LMICE_GITHUB_TOKEN:-} in
	*[!A-Za-z0-9_.-]*) stop "that is not a GitHub token (letters, digits, _ . and - only); nothing of it was kept; $nothing" ;;
	esac
	# A token given now is kept only once GitHub has answered with it
	# (github_latest): something else pasted (a password of letters and
	# digits passes the check above) is never left on the server.
	gs_new=
	gs_token=
	if [ -n "${LMICE_GITHUB_TOKEN:-}" ]; then
		gs_new=yes
		gs_token=$LMICE_GITHUB_TOKEN
	elif [ -s "$gs_file" ]; then
		gs_token=$(head -n 1 "$gs_file" | tr -d '\r')
	fi
	gh_header=$tmp/github-header
	# No token: a public repository (lmice's own releases since it went open
	# source), read as anyone reads it; a private one answers 404
	# (github_refused says a token is what it lacks).
	if [ -n "$gs_token" ]; then
		(umask 077 && printf 'Authorization: Bearer %s\n' "$gs_token" >"$gh_header")
	else
		(umask 077 && printf 'X-GitHub-Api-Version: 2022-11-28\n' >"$gh_header")
	fi
	where="GitHub $gh_repo"
}

# github_keep: after GitHub answered with it, the token given now in
# ~/.config/linuxmice/github-releases-token (0600; the head's updates read
# it), and the repository it came from beside it, for lmice fleet
# standalone, which writes it into the fleet file (github_releases).
github_keep() {
	mkdir -p "${gs_file%/*}"
	if [ -n "$gs_new" ]; then
		(umask 077 && printf '%s\n' "$gs_token" >"$gs_file.new" && mv -f "$gs_file.new" "$gs_file")
	fi
	(umask 077 && printf '%s\n' "$gh_repo" >"${gs_file%/*}/github-releases.new" && mv -f "${gs_file%/*}/github-releases.new" "${gs_file%/*}/github-releases") 2>/dev/null || true
}

# github_refused CODE: why GitHub's answer CODE stopped the line, and the
# next step.
github_refused() {
	gr_kept="the token in ~/.config/linuxmice/github-releases-token"
	[ -z "$gs_new" ] || gr_kept="the token given (nothing of it was kept)"
	if [ -z "$gs_token" ]; then
		case $1 in
		401 | 404) stop "GitHub answered $1 for $gh_repo without a token: it is private, or not there. A private releases repository needs a token with read access to its contents: put it in ~/.config/linuxmice/github-releases-token (chmod 600) or LMICE_GITHUB_TOKEN, then run the line again; $nothing" ;;
		403 | 429) stop "GitHub answered $1 for $gh_repo without a token: the rate limit for reading without one (60 an hour from one address); wait an hour, or give a token; $nothing" ;;
		esac
	fi
	case $1 in
	401) stop "GitHub refused $gr_kept: 401 Bad credentials (mistyped, expired or revoked). Make a new fine-grained token for $gh_repo alone (Contents: Read-only) and run the line again with it; $nothing" ;;
	403) stop "GitHub answered 403 for $gh_repo with $gr_kept: its rate limit (wait an hour) or a token without Contents read access to that repository (its permissions on github.com, Settings, Developer settings); $nothing" ;;
	404) stop "GitHub answered 404 for $gh_repo with $gr_kept: the token cannot see that repository. A fine-grained token names it under Repository access, made with the account that owns it as Resource owner; $nothing" ;;
	000) stop "this machine did not reach $gh_api (no answer: its DNS, a firewall, or a server with IPv6 only: GitHub has no IPv6 address); curl -sSI $gh_api shows why; $nothing" ;;
	*) stop "GitHub answered HTTP $1 for the releases of $gh_repo; try again later (www.githubstatus.com); $nothing" ;;
	esac
}

# github_latest: the repository's release files ($tmp/assets, "NAME URL PUBLISHED"
# each, only its own asset addresses, which alone get the token) and the
# newest lmice with a build for this machine ($version; by published_at,
# or by day when GitHub gives none).
github_latest() {
	: >"$tmp/assets"
	gl_page=1
	while [ "$gl_page" -le 10 ]; do
		gl_code=$(curl -sSL --retry 2 --connect-timeout 20 --max-time 120 -w '%{http_code}' -H @"$gh_header" -H 'Accept: application/vnd.github+json' -o "$tmp/releases.json" "$gh_api/repos/$gh_repo/releases?per_page=100&page=$gl_page" 2>"$tmp/curl.err") || gl_code=000
		[ "$gl_code" = 200 ] || github_refused "$gl_code"
		[ "$gl_page" != 1 ] || github_keep
		[ "$(tr -d ' \t\r\n' <"$tmp/releases.json")" != '[]' ] || break
		# One JSON field a line; an asset's address and its file's name, in
		# whichever order, make one line, after its release's published_at
		# (the order: created_at is the tag's commit date, one date for every
		# release of a builds-only repository).
		tr ',' '\n' <"$tmp/releases.json" | awk -v prefix="$gh_api/repos/$gh_repo/releases/assets/" '
			function value(line, key,   v) {
				if (!match(line, "\"" key "\" *: *\"[^\"]*\"")) return ""
				v = substr(line, RSTART, RLENGTH)
				sub("^\"" key "\" *: *\"", "", v)
				sub("\"$", "", v)
				return v
			}
			{
				v = value($0, "published_at")
				if (v != "") p = v
				v = value($0, "url")
				if (v != "" && index(v, prefix) == 1 && substr(v, length(prefix) + 1) ~ /^[0-9]+$/) u = v
				v = value($0, "name")
				if (v ~ /^[a-z0-9][a-z0-9-]*-([0-9][0-9][0-9][0-9]\.[0-9][0-9]\.[0-9][0-9]-[0-9a-f]+|[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?)-[a-z0-9]+-[a-z0-9_]+\.tar\.gz(\.sha256(\.minisig)?)?$/) n = v
				if (u != "" && n != "") { print n, u, (p == "" ? "-" : p); u = ""; n = "" }
			}' >>"$tmp/assets"
		gl_page=$((gl_page + 1))
	done
	version=$(awk -v tgt="$target" '
		$1 ~ "^lmice-([0-9][0-9][0-9][0-9]\\.[0-9][0-9]\\.[0-9][0-9]-[0-9a-f]+|[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?)-" tgt "\\.tar\\.gz$" {
			v = $1
			sub(/^lmice-/, "", v)
			sub("-" tgt "\\.tar\\.gz$", "", v)
			key = $3
			if (key == "-") {
				if (v ~ /^[0-9][0-9][0-9][0-9]\.[0-9][0-9]\.[0-9][0-9]-/) {
					split(v, d, "-")
					key = d[1]
				} else {
					split(v, s, /[.-]/)
					key = sprintf("%010d.%010d.%010d", s[1] + 0, s[2] + 0, s[3] + 0)
				}
			}
			print key, v
		}' "$tmp/assets" | sort -s -r -k1,1 | head -n 1 | cut -d' ' -f2)
	[ -n "$version" ] || stop "$gh_repo holds no lmice build for $target; $nothing"
	targets=$target
}

# fetch_checked NAME VERSION: NAME's build for this machine from BASE into
# $tmp/$file, its signature checked against the release key and the archive
# against the signed checksum; anything else stops, saying $nothing.
fetch_checked() {
	file=$1-$2-$target.tar.gz
	say "Downloading $1 $2 for $target from $where"
	for part in "" .sha256 .sha256.minisig; do
		fetch_release "$1/$2/$file$part" "$tmp/$file$part" || stop "could not download $file$part from $where; $nothing"
	done

	verify_minisig "$tmp/$file.sha256" "$tmp/$file.sha256.minisig" "lmice release $file"
	read -r sum named rest <"$tmp/$file.sha256" || true
	if [ "${named:-}" != "$file" ] || [ -n "${rest:-}" ]; then
		stop "the checksum file names another file than $file; $nothing"
	fi
	case ${sum:-} in *[!0-9a-f]* | '') stop "the checksum file of $file holds no checksum; $nothing" ;; esac
	[ "${#sum}" = 64 ] || stop "the checksum file of $file holds no checksum; $nothing"
	[ "$(sha256_of "$tmp/$file")" = "$sum" ] ||
		stop "$file does not match its signed checksum; $nothing"
	say "Signature and checksum checked (lmice's release key)."
}

# added LINE: one line of lmice's record of what it added here,
# ~/.local/state/linuxmice/added.txt ("program NAME", "key LINE"), once;
# lmice uninstall (uninstall.sh) reads it to take exactly that off again.
added() {
	ad_file=$HOME/.local/state/linuxmice/added.txt
	mkdir -p "${ad_file%/*}" &&
		{ grep -qxF -- "$1" "$ad_file" 2>/dev/null || printf '%s\n' "$1" >>"$ad_file"; }
}

# place NAME VERSION: ~/.local/opt/NAME/VERSION.new, unpacked and checked,
# becomes VERSION, its programs linked from ~/.local/bin (a file there that
# is no link kept as .bak-DATE); as `lmice tools install` leaves it: the
# commit, and three versions kept.
place() {
	pl_opt=$HOME/.local/opt/$1
	pl_dest=$pl_opt/$2
	rm -rf "$pl_dest"
	mv "$pl_dest.new" "$pl_dest"
	for b in "$pl_dest"/bin/*; do
		n=${b##*/}
		link=$bin/$n
		if [ -e "$link" ] && [ ! -L "$link" ]; then cp -p "$link" "$link.bak-$(date +%Y%m%d-%H%M%S)"; fi
		ln -sfn "$b" "$link.lmice-new"
		mv -f "$link.lmice-new" "$link"
	done
	mkdir -p "$HOME/.local/state/linuxmice/tools"
	printf '%s\n' "${2##*-}" >"$HOME/.local/state/linuxmice/tools/$1.commit"
	added "program $1"
	# shellcheck disable=SC2012 # version folders, plain names
	ls -1dt "$pl_opt"/*/ 2>/dev/null | tail -n +4 | while IFS= read -r old; do
		[ "${old%/}" = "$pl_dest" ] || rm -rf -- "${old%/}"
	done
}

# product_here NAME: reads BASE/NAME/latest; 0 when it names a version with
# a build for this machine ($pv, with its targets in $pt), 2 when it has
# none for it, 1 when it cannot be read.
product_here() {
	pv='' pt=''
	fetch "$base/$1/latest" "$tmp/$1.latest" 2>/dev/null || return 1
	pv=$(sed -n 1p "$tmp/$1.latest" | tr -d '\r')
	case $pv in '' | [!A-Za-z0-9]* | *[!A-Za-z0-9._-]*) return 1 ;; esac
	pt=$(sed -n '2,$p' "$tmp/$1.latest" | tr -d '\r' | tr '\n' ' ')
	pt=${pt% }
	case " $pt " in *" $target "*) return 0 ;; esac
	return 2
}

# pick_products: $picked, the products to add: those --with names, or, in a
# terminal, those picked from what the site offers for this machine. None
# otherwise, and then nothing is read from the site for them.
pick_products() {
	picked=
	if [ -n "$with_given" ]; then
		for p in $with; do
			case " $offer " in
			*" $p "*) ;;
			*)
				say "$p is not offered on this install site (it offers: ${offer:-nothing beside lmice}); skipped"
				continue
				;;
			esac
			case " $picked " in *" $p "*) continue ;; esac
			rc=0
			product_here "$p" || rc=$?
			case $rc in
			0) picked="$picked $p" ;;
			2) say "$p has no build for $target, only for: $pt; skipped" ;;
			*) say "could not read $base/$p/latest; $p skipped" ;;
			esac
		done
		return 0
	fi
	[ -n "$offer" ] && [ -t 1 ] && (exec </dev/tty) 2>/dev/null || return 0
	here=
	for p in $offer; do
		rc=0
		product_here "$p" || rc=$?
		[ "$rc" != 0 ] || here="$here $p"
	done
	[ -n "$here" ] || return 0
	say "This site also offers, each a product of its own with its own signed release for $target:"
	say " $here"
	printf 'Add which of them beside lmice? Their names, or Enter for none: '
	answer=
	read -r answer </dev/tty || answer=
	answer=$(printf '%s' "$answer" | tr ',' ' ')
	case $answer in
	*[!a-z0-9\ -]*)
		say "only the names above are taken; nothing added"
		return 0
		;;
	esac
	for p in $answer; do
		case " $here " in
		*" $p "*) case " $picked " in *" $p "*) ;; *) picked="$picked $p" ;; esac ;;
		*) say "$p is not offered here; skipped" ;;
		esac
	done
}

# linked_all DIR: every program in DIR is what ~/.local/bin links to.
linked_all() {
	for b in "$1"/*; do
		[ -e "$b" ] && [ "$(readlink "$bin/${b##*/}" 2>/dev/null || true)" = "$b" ] || return 1
	done
}

# install_product NAME: the product installed as lmice is, after the same
# checks (run in a subshell: its refusal stops this product only).
install_product() {
	p=$1
	pv=$(sed -n 1p "$tmp/$p.latest" | tr -d '\r')
	popt=$HOME/.local/opt/$p
	pdest=$popt/$pv
	if [ -d "$pdest/bin" ] && linked_all "$pdest/bin"; then
		say "$p $pv is already installed here ($target); nothing changed."
		return 0
	fi
	nothing="$p was not installed (lmice is)"
	fetch_checked "$p" "$pv"
	mkdir -p "$popt" "$bin"
	rm -rf "$pdest.new"
	mkdir -p "$pdest.new"
	tar -xzf "$tmp/$file" -C "$pdest.new"
	for b in "$pdest.new"/bin/*; do
		if [ ! -f "$b" ]; then
			rm -rf "$pdest.new"
			stop "the build of $p has no programs in bin/; $nothing"
		fi
		n=${b##*/}
		was=$(readlink "$bin/$n" 2>/dev/null || true)
		case $was in
		"$popt/"* | '') ;;
		"$HOME/.local/opt/"*)
			rm -rf "$pdest.new"
			stop "$bin/$n is another program's ($was); $nothing"
			;;
		esac
		if [ ! -e "$bin/$n" ] && [ ! -L "$bin/$n" ] && [ -x "/usr/bin/$n" ]; then
			rm -rf "$pdest.new"
			stop "$n is installed here from the system package (/usr/bin/$n), which the package manager updates; lmice puts no second copy into ~/.local/bin beside it; $nothing"
		fi
	done
	place "$p" "$pv"
	say "Installed: $p $pv (~/.local/opt/$p/$pv, linked from ~/.local/bin)"
}

# add_products: each product picked, in a subshell of its own, so that a
# refusal stops that product only; $failed names the ones refused.
add_products() {
	failed=
	for p in $picked; do
		say ""
		set +e
		(
			set -e
			install_product "$p"
		)
		rc=$?
		set -e
		[ "$rc" = 0 ] || failed="$failed $p"
	done
}

main() {
	with='' with_given='' admin=${LMICE_ADMIN:-} owner='' token_stdin=''
	while [ $# -gt 0 ]; do
		case $1 in
		--with)
			[ $# -ge 2 ] || stop "--with needs the products' names: --with NAME,NAME"
			with=$2 with_given=yes
			shift 2
			;;
		--with=*)
			with=${1#--with=} with_given=yes
			shift
			;;
		--admin)
			[ $# -ge 2 ] || stop "--admin needs your account's name: --admin NAME"
			admin=$2
			shift 2
			;;
		--admin=*)
			admin=${1#--admin=}
			shift
			;;
		--token-stdin)
			token_stdin=yes
			shift
			;;
		*) stop "unknown argument: $1 (the line takes --with NAME,NAME, the products to add beside lmice: curl -fsSL BASE/install.sh | sh -s -- --with NAME; and run as root on a new server, --admin NAME, your own account to make and install lmice as; with LMICE_GITHUB_RELEASES, --token-stdin reads the repository's token from what is piped in)" ;;
		esac
	done
	if [ -z "$with_given" ] && [ -n "${LMICE_WITH:-}" ]; then with=$LMICE_WITH with_given=yes; fi
	case $with in *[!a-z0-9,\ -]*) stop "--with takes products' names (a-z, 0-9 and -) separated by commas, not: $with" ;; esac
	case $LMICE_JOIN in
	'') ;;
	[A-HJKMNP-Z2-9][A-HJKMNP-Z2-9][A-HJKMNP-Z2-9][A-HJKMNP-Z2-9]-[A-HJKMNP-Z2-9][A-HJKMNP-Z2-9][A-HJKMNP-Z2-9][A-HJKMNP-Z2-9]) ;;
	*) stop "LMICE_JOIN is not a join code (8 characters like K7QM-X2PA, from lmice fleet code); $nothing" ;;
	esac
	with=$(printf '%s' "$with" | tr ',' ' ')
	# The products this copy offers; none where the site wrote none in.
	offer=
	case $LMICE_PRODUCTS in *[!a-z0-9\ -]*) ;; *) offer=$LMICE_PRODUCTS ;; esac

	# The fleet's own authority, when the site is served on a certificate it
	# signed: the line took it from the site and checked its SHA-256 first
	# (lmice tools installer prints that line), and every request to the
	# site is checked against it.
	cacert=${LMICE_CACERT:-}
	if [ -n "$cacert" ]; then
		case $cacert in /*) ;; *) cacert=$PWD/$cacert ;; esac
		[ -f "$cacert" ] && [ -r "$cacert" ] || stop "LMICE_CACERT is not a file this account reads: $cacert; $nothing"
	fi
	gh_repo=${LMICE_GITHUB_RELEASES:-}
	base=${LMICE_BASE:-$LMICE_DEFAULT_BASE}
	base=${base%/}
	where=$base
	if [ -n "$gh_repo" ]; then
		[ -z "$LMICE_JOIN" ] || stop "a join code goes to the GUI that served the line, not with LMICE_GITHUB_RELEASES; $nothing"
		offer=
	elif [ "$token_stdin" = yes ]; then
		stop "--token-stdin is for a GitHub releases repository's token: run it as LMICE_GITHUB_RELEASES=OWNER/NAME sh install.sh --token-stdin < FILE; $nothing"
	else
		case $base in
		https://* | http://* | file://*) ;;
		*) stop "this copy of install.sh does not know where lmice's builds are; run it as: LMICE_BASE=URL sh install.sh (or, from a GitHub releases repository: LMICE_GITHUB_RELEASES=OWNER/NAME)" ;;
		esac
		case $base in *[!A-Za-z0-9._~:/%+@=-]*) stop "LMICE_BASE is not a plain URL: $base" ;; esac
	fi

	for tool in curl tar od head tail; do
		# Run as root where apt-get or pacman is, root_admin installs curl first.
		if [ "$tool" = curl ] && [ "$(id -u)" = 0 ] && { command -v apt-get >/dev/null 2>&1 || command -v pacman >/dev/null 2>&1; }; then continue; fi
		command -v "$tool" >/dev/null 2>&1 || stop "$tool is missing here; install it (Debian, Ubuntu: sudo apt install $tool; Arch: sudo pacman -S $tool) and run the line again"
	done

	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) stop "lmice runs on Linux (Debian, Ubuntu, WSL) and macOS, not on $(uname -s)" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=x86_64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) stop "there is no lmice build for $(uname -m) processors" ;;
	esac
	target=$os-$arch
	wsl=
	if [ "$os" = linux ] && grep -qi microsoft /proc/version 2>/dev/null; then wsl=yes; fi

	[ "$(id -u)" != 0 ] || root_admin
	[ -z "$admin" ] || [ -n "$owner" ] || stop "--admin makes your own account when the line runs as root; run as $(id -un), it installs lmice for $(id -un) itself: leave --admin out"

	bin=$HOME/.local/bin
	opt=$HOME/.local/opt/lmice
	if [ ! -e "$bin/lmice" ] && [ ! -L "$bin/lmice" ] && [ -x /usr/bin/lmice ]; then
		stop "lmice is installed here from the system package (/usr/bin/lmice), which the package manager updates; lmice puts no second copy into ~/.local/bin beside it, so nothing was changed"
	fi

	tmp=$(mktemp -d "${TMPDIR:-/tmp}/lmice-install.XXXXXX")
	trap 'rm -rf "$tmp"; owner_files' 0
	trap 'exit 1' INT TERM

	if [ -n "$gh_repo" ]; then
		github_setup
		github_latest
	else
		fetch "$base/lmice/latest" "$tmp/latest" ||
			stop "could not read $base/lmice/latest: check that this machine reaches that address (curl -fsSI $base/lmice/latest)"
		version=$(sed -n 1p "$tmp/latest" | tr -d '\r')
		targets=$(sed -n '2,$p' "$tmp/latest" | tr -d '\r' | tr '\n' ' ')
	fi
	case $version in '' | [!A-Za-z0-9]* | *[!A-Za-z0-9._-]*) stop "$where does not name a version of lmice" ;; esac
	case " $targets " in
	*" $target "*) ;;
	*)
		[ "$os" = darwin ] && stop "there is no lmice build for macOS ($target) yet, only for: $targets"
		stop "there is no lmice build for $target yet, only for: $targets"
		;;
	esac

	# Which products to add, asked before anything is downloaded.
	pick_products

	dest=$opt/$version
	fresh=yes
	if [ "$(readlink "$bin/lmice" 2>/dev/null || true)" = "$dest/bin/lmice" ] && [ -x "$dest/bin/lmice" ]; then
		say "lmice $version is already installed here ($target); nothing changed."
		fresh=
	else
		fetch_checked lmice "$version"
		mkdir -p "$opt" "$bin"
		rm -rf "$dest.new"
		mkdir -p "$dest.new"
		tar -xzf "$tmp/$file" -C "$dest.new"
		[ -x "$dest.new/bin/lmice" ] || {
			rm -rf "$dest.new"
			stop "the build has no bin/lmice; $nothing"
		}
		# A build made on a newer system than this one does not start (an older
		# C library); say so before anything is linked.
		if ! "$dest.new/bin/lmice" --version >/dev/null 2>"$tmp/run.err"; then
			rm -rf "$dest.new"
			built_for="Debian 13 and Ubuntu 24.04 or newer"
			[ "$os" != darwin ] || built_for="macOS 12 or newer on Apple silicon"
			stop "this build of lmice does not run on this system ($(head -n 1 "$tmp/run.err")); it is built for $built_for; $nothing"
		fi
		place lmice "$version"
		say "Installed: ~/.local/bin/lmice -> ~/.local/opt/lmice/$version"
	fi

	add_products
	owner_files
	if [ -n "$fresh" ]; then
		say ""
		as_owner "$bin/lmice" --version
		# The first run: a fresh install is a fleet of one, this machine (ADR 0106).
		as_owner "$bin/lmice" health || true
	fi
	if [ -n "$LMICE_JOIN" ]; then join_fleet; else next_steps; fi
	[ -z "$failed" ] || stop "lmice is installed; not installed:$failed (why: above)"
}

main "$@"
