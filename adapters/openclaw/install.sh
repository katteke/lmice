#!/bin/sh
# OpenClaw on the fleet's controller, the owner's assistant (README.md
# here). Three modes:
#
#   sh install.sh plan            read-only: what is there, what each step does
#   sh install.sh stage           as the person's account: fetch the pinned
#                                 release, check npm's sha512, build it in a
#                                 private folder, try it; prints the root step
#   sudo sh install.sh root-install STAGE [--voice FILE]
#                                 as root, once (the person's command): the account,
#                                 the release in /opt, the config with a token
#                                 made here and never shown, the workspace's
#                                 first files, the units; checks, then starts
#
# A newer release is a reviewed change to the pin below (the version npm
# publishes on its extended-stable line, with its sha512 from the registry),
# never an automatic update. Security releases need not age for 14 days.
set -eu
export LC_ALL=C

VERSION=2026.11.33
INTEGRITY=sha512-+sVnzkt0KOSlOreJHSgRexi5Xju++4YlmKo6My0rCF2pSw1/JedKGYbCK2ULjOp8lODwneemkX17rgnpjQi8qQ==
# npm resolves every dependency as it was at this time, so a later
# publication of one cannot slip in (the package has no shrinkwrap).
BEFORE=2026-11-30T00:00:00Z
LOCK_SHA256=5c4a5555bf5fa805cfa0c3ef3598a07ae078b444e4806f0ad094693eda928cdd
NODE_MIN=24.22.1
ACCOUNT=lmassist
STATE=/var/lib/$ACCOUNT
OPT=/opt/openclaw
PORT=18789
SERVE_PORT=8450

here=$(cd "$(dirname "$0")" && pwd)
day=$(date +%Y%m%d)

usage() {
	sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
}

# node_ok VERSION: at least NODE_MIN and below 25 (the package's engines:
# ">=24.16.0 <25 || >=26.1.0"; 24.22.1 is the security baseline).
node_ok() {
	case "$1" in v*) set -- "${1#v}" ;; esac
	major=${1%%.*}
	rest=${1#*.}
	minor=${rest%%.*}
	patch=${rest#*.}
	patch=${patch%%[!0-9]*}
	[ "$major" = 24 ] || return 1
	[ "$minor" -gt 22 ] || { [ "$minor" -eq 22 ] && [ "$patch" -ge 1 ]; }
}

stage_dir() {
	echo "${XDG_DATA_HOME:-$HOME/.local/share}/linuxmice/openclaw/stage/$VERSION"
}

plan() {
	echo "OpenClaw $VERSION (npm, extended-stable line; sha512 pinned; base dependencies as of $BEFORE)"
	echo "  security fixes pinned by lock digest, registry signatures and runtime audit required"
	if command -v node >/dev/null 2>&1; then
		v=$(node --version)
		if node_ok "$v"; then echo "  node: $v (ok, copied into the release)"; else echo "  node: $v (needs $NODE_MIN or newer 24.x)"; fi
	else
		echo "  node: missing (needs $NODE_MIN or newer 24.x)"
	fi
	s=$(stage_dir)
	if [ -f "$s/VERSION" ]; then echo "  staged: $s"; else echo "  staged: no (sh $here/install.sh stage)"; fi
	if getent passwd "$ACCOUNT" >/dev/null 2>&1; then echo "  account $ACCOUNT: there"; else echo "  account $ACCOUNT: not yet"; fi
	if [ -L "$OPT/current" ]; then echo "  release: $(readlink "$OPT/current")"; else echo "  release: not installed"; fi
	if systemctl cat lmice-openclaw.service >/dev/null 2>&1; then
		echo "  unit: $(systemctl show -p ActiveState --value lmice-openclaw.service)"
	else
		echo "  unit: not installed"
	fi
	if command -v tailscale >/dev/null 2>&1 && tailscale serve status 2>/dev/null | grep -q ":$SERVE_PORT "; then
		echo "  tailnet: published on :$SERVE_PORT"
	else
		echo "  tailnet: not published (port $SERVE_PORT)"
	fi
	cat <<EOF

Steps:
 1. stage (yours or an agent's, as this account; it downloads the release):
      sh $here/install.sh stage
 2. root-install (the person's, once):
      sudo sh $here/install.sh root-install $s
    makes the account $ACCOUNT (no login, no sudo, no groups), puts the release
    in $OPT/$VERSION, writes $STATE/openclaw/openclaw.json from openclaw.json.in
    with a token made there and never shown, the workspace's first files
    (AGENTS.md, skills/write-as-owner, VOICE.md), the units
    lmice-openclaw.service and lmice-openclaw-backup.timer; runs OpenClaw's
    own security audit and starts it only when the audit has no critical
    finding.
 3. tailnet only (as this account, the Tailscale operator; no root):
      tailscale serve --bg --https=$SERVE_PORT http://127.0.0.1:$PORT
    then: lmice tweaks note openclaw-serve --what ... --why ... -y
 4. what it may reach: add the entries of $here/egress.toml to the fleet
    folder's privacy/egress.toml (lmice egress judges them).
 5. backup: insert $here/export-snippet.sh into the nightly export (root).
 6. the person: the model provider's sign-in, as the assistant's account:
      openclaw-phone login
 7. the person: OpenClaw's phone app, Tailscale on, then
      openclaw-phone pair   (paste the setup code on the phone)
EOF
}

# signins DIR: the release's files against lmice's one list of other tools'
# sign-in files (lmicego/signins.toml); one not allowed for openclaw by name
# stops here, exit 40, before the root step is offered, unless the unit it
# runs under (lmice-openclaw.service, the one root-install puts in place)
# makes that file unreachable: lmice then reports it fenced.
signins() {
	code=0
	if [ "$(id -u)" = 0 ]; then
		# root-install: as the person who staged it, with their lmice (sudo's
		# PATH does not hold ~/.local/bin).
		[ -n "${SUDO_USER:-}" ] || { echo "root-install runs through sudo, so the sign-in file check can run as the person" >&2; exit 3; }
		lm=$(getent passwd "$SUDO_USER" | cut -d: -f6)/.local/bin/lmice
		[ -x "$lm" ] || { echo "lmice is missing at $lm: the sign-in file check needs lmice signins" >&2; exit 3; }
		runuser -u "$SUDO_USER" -- "$lm" signins scan --program openclaw --unit "$here/lmice-openclaw.service" "$1" >&2 || code=$?
	else
		command -v lmice >/dev/null 2>&1 || { echo "lmice is missing: the sign-in file check needs lmice signins" >&2; exit 3; }
		lmice signins scan --program openclaw --unit "$here/lmice-openclaw.service" "$1" >&2 || code=$?
	fi
	case $code in
	0) ;;
	4) echo "refused: $1 names other tools' sign-in files (lines above); allow each only by name in lmicego/signins.toml" >&2; exit 40 ;;
	*) echo "the sign-in file check could not run (lmice signins exit $code)" >&2; exit 1 ;;
	esac
}

check_lock() {
	(cd "$1" && printf '%s  package-lock.json\n' "$LOCK_SHA256" | sha256sum --quiet -c - &&
		jq -e --arg pin "$INTEGRITY" '.packages["node_modules/openclaw"].integrity == $pin' package-lock.json >/dev/null) ||
		{ echo "refused: unreviewed OpenClaw dependency graph" >&2; exit 1; }
}

dependencies() (
	cd "$1"
	# Resolve the aged baseline without downloading or running its code.
	echo '{"name":"openclaw-review","private":true,"version":"1.0.0"}' >package.json
	npm install --ignore-scripts --package-lock-only --no-fund --no-audit --before="$BEFORE" --save-exact openclaw@2026.11.12
	# Only the security release, its matching AI library and patched dependencies
	# may differ. Keep unrelated ranges at their reviewed baseline.
	cat >package.json <<EOF
{"name":"openclaw-review","private":true,"version":"1.0.0",
 "dependencies":{"openclaw":"$VERSION"},
 "overrides":{"tar":"8.1.8","ws":"8.23.2","minimatch":"11.0.13","css-what":"8.1.0",
 "@babel/runtime":"7.29.16","brace-expansion":"5.1.0","express-rate-limit":"8.7.5",
 "qs":"6.17.1","standardwebhooks":"1.3.0"}}
EOF
	npm install --ignore-scripts --package-lock-only --no-fund --no-audit --min-release-age=0 --before=2026-12-14T23:00:00Z
	check_lock .
	npm ci --no-fund --ignore-scripts --no-audit
	npm audit signatures
	# No plugin installation. Remove npm and its vulnerable bundled tree.
	mv node_modules/npm "$work/unused-npm"
	mv node_modules/.bin/npm node_modules/.bin/npx "$work/"
	mkdir "$work/runtime"
	cp package.json "$work/runtime/"
	jq 'del(.packages["node_modules/openclaw"].dependencies.npm) |
	    .packages |= with_entries(select(.key|test("^node_modules/npm(/|$)")|not))' \
	    package-lock.json >"$work/runtime/package-lock.json"
	(cd "$work/runtime" && npm audit)
)

verify_stage() {
	check_lock "$1/lib"
	[ ! -e "$1/lib/node_modules/npm" ] || { echo "unexpected bundled npm" >&2; exit 1; }
	(cd "$1" && sha256sum --quiet -c MANIFEST.sha256) || { echo "refused: $1 changed since it was staged" >&2; exit 1; }
	signins "$1"
}

stage() {
	[ "$(id -u)" != 0 ] || { echo "stage runs as the person's account, not root" >&2; exit 2; }
	command -v npm >/dev/null 2>&1 || { echo "npm is missing" >&2; exit 3; }
	command -v openssl >/dev/null 2>&1 || { echo "openssl is missing" >&2; exit 3; }
	v=$(node --version)
	node_ok "$v" || { echo "node $v: OpenClaw $VERSION needs $NODE_MIN or a newer 24.x" >&2; exit 3; }
	s=$(stage_dir)
	if [ -f "$s/VERSION" ]; then echo "already staged: $s"; verify_stage "$s"; root_hint "$s"; return 0; fi
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	new=$(mktemp -d "$work/release.XXXXXXXX")
	mkdir "$new/lib"
	dependencies "$new/lib"
	install -D -m 0755 "$(readlink -f "$(command -v node)")" "$new/node/bin/node"
	# The upstream launcher finishes package setup on first invocation.
	# Give it a writable release, no network, credentials or user files.
	got=$(bwrap --unshare-all --die-with-parent --clearenv --ro-bind /usr /usr \
		--symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
		--dev /dev --proc /proc --tmpfs /tmp --bind "$new" /app --chdir /tmp \
		--setenv HOME /tmp --setenv PATH /app/node/bin:/usr/bin \
		/app/node/bin/node /app/lib/node_modules/openclaw/openclaw.mjs --version)
	case "$got" in
	*"$VERSION"*) echo "it runs: $got" ;;
	*) echo "refused: the staged release answers \"$got\", not $VERSION" >&2; exit 1 ;;
	esac
	signins "$new"
	echo "$VERSION" >"$new/VERSION"
	(cd "$new" && find . -type f ! -name MANIFEST.sha256 -print | sort | xargs -d '\n' sha256sum) >"$new/MANIFEST.sha256"
	mkdir -p "$(dirname "$s")"
	mv -T "$new" "$s"
	echo "staged: $s ($(du -sh "$s" | cut -f1))"
	root_hint "$s"
}

root_hint() {
	echo "next, the person's (once): sudo sh $here/install.sh root-install $1"
}

# keep FILE: FILE.new takes its place; a different old one stays as .bak-DATE.
keep() {
	if [ -e "$1" ] && ! cmp -s "$1.new" "$1"; then cp -p "$1" "$1.bak-$day"; fi
	mv -f "$1.new" "$1"
}

root_install() {
	[ "$(id -u)" = 0 ] || { echo "root-install runs as root: sudo sh $0 root-install STAGE" >&2; exit 3; }
	s=${1:-}
	shift || true
	voice=
	while [ $# -gt 0 ]; do
		case "$1" in
		--voice) voice=${2:-}; shift 2 ;;
		*) echo "unexpected $1" >&2; exit 2 ;;
		esac
	done
	if [ -z "$s" ] || [ ! -d "$s" ]; then echo "no staged release at '$s' (sh install.sh stage first)" >&2; exit 2; fi
	[ "$(cat "$s/VERSION" 2>/dev/null)" = "$VERSION" ] || { echo "$s is not OpenClaw $VERSION" >&2; exit 2; }
	verify_stage "$s"

	if ! getent passwd "$ACCOUNT" >/dev/null; then
		useradd --system --user-group --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$ACCOUNT"
		echo "account $ACCOUNT: made (no login, no sudo, no other groups)"
	fi
	if id -Gn "$ACCOUNT" | tr ' ' '\n' | grep -q -v -x "$ACCOUNT"; then
		echo "refused: $ACCOUNT is in other groups ($(id -Gn "$ACCOUNT")); it must have none" >&2
		exit 1
	fi

	install -d -o root -g root -m 0755 "$OPT"
	if [ ! -d "$OPT/$VERSION" ]; then
		cp -a "$s" "$OPT/$VERSION.new"
		chown -R root:root "$OPT/$VERSION.new"
		chmod -R go-w "$OPT/$VERSION.new"
		chmod 0755 "$OPT/$VERSION.new"
		mv "$OPT/$VERSION.new" "$OPT/$VERSION"
	fi
	ln -sfn "$VERSION" "$OPT/current.new"
	mv -T "$OPT/current.new" "$OPT/current"
	for f in openclaw openclaw-status; do
		install -o root -g root -m 0755 "$here/$f" "$OPT/$f.new"
		keep "$OPT/$f"
	done
	ln -sfn "$OPT/openclaw-status" /usr/local/bin/openclaw-status
	install -o root -g root -m 0755 "$here/openclaw-phone" /usr/local/bin/openclaw-phone
	echo "release: $OPT/current -> $VERSION"

	install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0711 "$STATE"
	install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$STATE/openclaw" "$STATE/openclaw/workspace"
	install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0755 "$STATE/backups"
	config="$STATE/openclaw/openclaw.json"
	if [ ! -e "$config" ]; then
		# The token is made here and goes only into the file (0600, the
		# account's); it is in no command line and is never printed.
		umask 077
		GATEWAY_TOKEN=$(openssl rand -hex 32) awk '{ gsub("@GATEWAY_TOKEN@", ENVIRON["GATEWAY_TOKEN"]); print }' \
			"$here/openclaw.json.in" >"$config.new"
		chown "$ACCOUNT:$ACCOUNT" "$config.new"
		chmod 0600 "$config.new"
		mv "$config.new" "$config"
		echo "config: $config (a new gateway token, not shown)"
	else
		echo "config: $config kept as it is"
	fi

	ws="$STATE/openclaw/workspace"
	seed() { # seed SOURCE TARGET: only when the target is not there yet
		[ -e "$2" ] && return 0
		install -D -o "$ACCOUNT" -g "$ACCOUNT" -m 0600 "$1" "$2"
		echo "workspace: ${2#"$ws"/}"
	}
	seed "$here/workspace/AGENTS.md" "$ws/AGENTS.md"
	seed "$here/workspace/skills/write-as-owner/SKILL.md" "$ws/skills/write-as-owner/SKILL.md"
	if [ -n "$voice" ]; then
		if [ -f "$voice" ]; then seed "$voice" "$ws/VOICE.md"; else echo "no VOICE.md at $voice: the write-as-owner skill uses its own rules until one is there"; fi
	fi
	chown -R "$ACCOUNT:$ACCOUNT" "$ws"
	find "$ws" -type d -exec chmod 0700 {} +

	for f in lmice-openclaw.service lmice-openclaw-backup.service lmice-openclaw-backup.timer; do
		install -o root -g root -m 0644 "$here/$f" "/etc/systemd/system/$f.new"
		keep "/etc/systemd/system/$f"
	done
	systemd-analyze verify /etc/systemd/system/lmice-openclaw.service /etc/systemd/system/lmice-openclaw-backup.service /etc/systemd/system/lmice-openclaw-backup.timer
	systemctl daemon-reload
	echo "units: lmice-openclaw.service, lmice-openclaw-backup.timer"

	# OpenClaw's own checks, as its account, before it runs.
	if ! runuser -u "$ACCOUNT" -- "$OPT/openclaw" security audit --json >"$STATE/security-audit.json" 2>&1; then
		echo "OpenClaw's security audit did not pass: $STATE/security-audit.json; it is not started" >&2
		exit 1
	fi
	if grep -q '"severity": *"critical"' "$STATE/security-audit.json"; then
		echo "OpenClaw's security audit names a critical finding: $STATE/security-audit.json; it is not started" >&2
		exit 1
	fi
	systemctl enable --now lmice-openclaw.service lmice-openclaw-backup.timer
	echo "started: $(openclaw-status || true)"
	echo "next: tailscale serve --bg --https=$SERVE_PORT http://127.0.0.1:$PORT (as the operator account), then the sign-in and the phone app (sh $here/install.sh plan)"
}

case "${1:-plan}" in
plan) plan ;;
stage) stage ;;
root-install) shift; root_install "$@" ;;
-h | --help | help) usage ;;
*) usage ;;
esac
