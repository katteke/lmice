#!/bin/sh
# lmice sso's switch (lmicego/sso.go starts it; not meant to be run by hand):
# moves one app the services integration runs (for example a web app) from an older build
# to its Go build, signing in through this device's sign-in service
# instead of a local password, and back. It asks for nothing:
# the app's client secret goes from the service straight into the app's
# settings file through a pipe, never printed or kept in another file.
#
#   sso-switch.sh switch [--dry-run]
#   sso-switch.sh rollback PREVIOUS ENV_BACKUP [--dry-run]
#   sso-switch.sh gui [--dry-run]
#
# gui is lmice's own GUI (micedale, lmice sso gui): its client registered at
# the sign-in service (or given the callbacks it lacks), a new secret when its
# settings file has none, and the MICEDALE_OIDC_* lines set, through the same
# pipe into the same rewrite as a switch; lmice restarts micedale after it.
#
# Steps of switch: check, stop, sign-in settings (the settings file is copied
# to .bak-DATE first; the password hash line is commented out with a dated
# note, not deleted), copy and import the SQLite database read-only, install
# the Go build as a new release and flip `current`, start, check, HTTPS
# through Tailscale Serve. On a failure it stops, names the step and says how
# to undo what was done. rollback is the exact reverse and safe to repeat.
#
# It runs as the user the service runs as; root steps go through $ROOT
# ("sudo -n" by default: no password is asked, LinuxMice ADR 0123 says what
# replaces it). lmice sets every SSO_* value below; SSO_STATE is the state
# root every path is in (the [bridge] state of the component that runs the
# apps). Tests set ROOT empty and put
# stand-ins for systemctl, journalctl and tailscale first on PATH.
set -u

APP=${SSO_APP:?}
NAME=${SSO_NAME:?}
UNIT=${SSO_UNIT:?}
PREFIX=${SSO_PREFIX:?}
LISTENING=${SSO_LISTENING:?}
MODULE=${SSO_MODULE:?}
SOURCE=${SSO_SOURCE:-}
ISSUER=${SSO_ISSUER:-}
URL=${SSO_URL:-}
SERVE_PORT=${SSO_SERVE_PORT:-}
SUBJECTS=${SSO_SUBJECTS:-}
# The sign-in service's program and the words of what is asked of it (its
# component's, ADR 0114: the access report, an app's registration).
DAEMON=${SSO_DAEMON:-}
ACCESS=${SSO_ACCESS:-}
CLIENT_ADD=${SSO_CLIENT_ADD:-}
CLIENT_REDIRECT=${SSO_CLIENT_REDIRECT:-}
CLIENT_ROTATE=${SSO_CLIENT_ROTATE:-}
RECORD=${SSO_RECORD:-}
# gui: every callback (comma-separated), and new or kept for the secret.
CALLBACKS=${SSO_CALLBACKS:-}
SECRET_MODE=${SSO_SECRET:-new}
ROOT=${ROOT-sudo -n}
STATE=${SSO_STATE:-}
ENV_FILE=${SSO_ENV_FILE:-$STATE/.env}
DATA=$STATE/services/$APP
DB=$DATA/${SSO_DB:?}
STORE=$DATA/${SSO_STORE:?}
BLOBS=
if [ -n "${SSO_BLOBS:-}" ]; then BLOBS=$DATA/$SSO_BLOBS; fi
REL=$STATE/releases/$APP
KEY=${PREFIX}_PASSWORD_HASH
SECRET_KEY=${PREFIX}_OIDC_CLIENT_SECRET
CALLBACK=$URL/auth/oidc/callback
TODAY=$(date +%Y-%m-%d)
NOW=$(date +%Y%m%d-%H%M%S)
NOTE="# lmice sso switch $TODAY: commented out, $NAME signs in through LinuxMice's sign-in service; lmice sso rollback $APP brings it back"

# SET (awk, as root): the first file holds KEY=VALUE lines to set, the
# second is the settings file. Each KEY's line is replaced (a second one is
# commented out), a missing KEY is added at the end, and the password hash
# line is commented out under NOTE. The values never reach the screen.
SET='NR == FNR { if (index($0, "=") > 1) { k = substr($0, 1, index($0, "=") - 1); want[k] = $0; order[++n] = k } next }
{ k = (index($0, "=") > 1) ? substr($0, 1, index($0, "=") - 1) : "" }
k == hash { print note; print "#" $0; next }
(k in want) { if (k in done) { print "#" $0 } else { print want[k]; done[k] = 1 } next }
{ print }
END { for (i = 1; i <= n; i++) if (!(order[i] in done)) print want[order[i]] }'

# REVERT (awk, as root): the reverse of SET for rollback. The commented-out
# hash line under a NOTE line is in use again (the note goes), and each
# ${PREFIX}_OIDC_ line is commented out under a dated note.
REVERT='/^# lmice sso switch / { held = $0; next }
held != "" { if (index($0, "#" hash "=") == 1) { print substr($0, 2); held = ""; next } print held; held = "" }
index($0, prefix "_OIDC_") == 1 { if (!noted) { print "# lmice sso rollback " today ": sign-in through LinuxMice off, the local password back"; noted = 1 } print "#" $0; next }
{ print }
END { if (held != "") print held }'

DRY=
MODE=switch
STEP=start
DONE=
PREVIOUS=
ENV_BACKUP=-
WORK=
STAMP=

say() { printf '%s\n' "$*"; }

step() {
	STEP=$1
	printf '\n== %s\n' "$1"
}

# run prints a command line and runs it in this shell (with --dry-run it
# only prints it). Values set by an earlier command show as variables.
run() {
	printf '+ %s\n' "$1"
	[ -n "$DRY" ] && return 0
	eval "$1" || fail "${2:-the command above failed}"
}

undo_hint() {
	if [ "$MODE" = gui ]; then
		case " $DONE " in
		*" env "*) say "To undo what was done: cp -p $ENV_BACKUP $ENV_FILE (the settings as they were); the GUI reads them at its next start" ;;
		*) say "Nothing was changed." ;;
		esac
		return
	fi
	if [ "$MODE" = rollback ]; then
		say "Fix the cause and run the same rollback again (lmice sso rollback $APP): every step is safe to repeat."
		return
	fi
	case " $DONE " in
	*" env "* | *" flipped "*)
		say "To undo what was done: lmice sso rollback $APP (release ${PREVIOUS:-PREVIOUS}, settings $ENV_BACKUP)"
		;;
	*" stopped "*)
		say "To undo what was done: start $UNIT again (lmice services restart $APP)"
		;;
	*)
		say "Nothing was changed."
		;;
	esac
	case " $DONE " in
	*" imported "*)
		say "The Go store ($STORE${BLOBS:+ and $BLOBS}) stays; the Rust build ignores it. Before another switch, move it aside: mv $STORE $STORE.bak-$NOW${BLOBS:+ && mv $BLOBS $BLOBS.bak-$NOW}"
		;;
	esac
}

fail() {
	printf '\nFAILED at step "%s": %s\n' "$STEP" "$1" >&2
	undo_hint >&2
	exit 1
}

cleanup() {
	if [ -n "$WORK" ] && [ -z "$DRY" ]; then rm -rf "$WORK"; fi
}
trap cleanup EXIT
trap 'printf "\nInterrupted.\n" >&2; undo_hint >&2; exit 130' INT TERM HUP

# rewrite PROGRAM INPUT: the settings file through an awk program, as root,
# into a new file with the old one's owner and mode, renamed over it.
rewrite() {
	run "$ROOT install -m 600 /dev/null $ENV_FILE.new"
	run "$2 | $ROOT sh -c 'awk -v hash=\"\$1\" -v note=\"\$2\" -v prefix=\"\$3\" -v today=\"\$4\" \"\$5\" \$6 \"\$7\" > \"\$8\"' sh $KEY \"\$NOTE\" $PREFIX $TODAY \"\$$1\" $3 $ENV_FILE $ENV_FILE.new" \
		"the settings could not be written"
	run "$ROOT chown --reference=$ENV_FILE $ENV_FILE.new && $ROOT chmod --reference=$ENV_FILE $ENV_FILE.new"
	run "$ROOT mv -f $ENV_FILE.new $ENV_FILE"
}

# record_switch STATE: what lmice sso rollback needs (the release before,
# the settings' backup, the HTTPS port), written once the settings change,
# so a switch that fails half way can be undone with the same command.
record_switch() {
	if [ -z "$RECORD" ] || [ -n "$DRY" ]; then return 0; fi
	mkdir -p "$(dirname "$RECORD")"
	printf '{"app":"%s","state":"%s","switched_at":"%s","previous":"%s","release":"%s","env_backup":"%s","url":"%s","serve_port":"%s"}\n' \
		"$APP" "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PREVIOUS" "$STAMP" "$ENV_BACKUP" "$URL" "$SERVE_PORT" > "$RECORD"
}

check_started() {
	run "sleep 2"
	run "systemctl is-active --quiet $UNIT" "$UNIT is not running"
	run "$ROOT journalctl -u $UNIT --since @\"\$SINCE\" -o cat --no-pager > \"\$WORK/journal\""
	run "! grep -q 'Error:' \"\$WORK/journal\"" "the journal shows an Error: line (lmice services logs $APP)"
	run "grep '$LISTENING' \"\$WORK/journal\"" "no '$LISTENING' line in the journal"
	run "LOCAL=\$(sed -n 's/^$LISTENING \\(http:[^ ]*\\)\$/\\1/p' \"\$WORK/journal\" | tail -n 1) && test -n \"\$LOCAL\""
}

switch() {
	step "check"
	run 'test "$(id -u)" -ne 0' "run it as the service's user, not as root (root steps go through \$ROOT)"
	run "test \"\$(systemctl show -p User --value $UNIT)\" = \"\$(id -un)\"" "run it as the user $UNIT runs as"
	run '(for tool in go sqlite3 curl awk; do command -v $tool >/dev/null || exit 1; done)' \
		"one of go, sqlite3, curl, awk is missing"
	run "systemctl cat $UNIT > /dev/null" "$UNIT does not exist"
	run "systemctl cat $UNIT | grep -qF '$REL/current/$APP serve'" "$UNIT does not run $REL/current/$APP"
	run "systemctl cat $UNIT | grep -qF '${PREFIX}_DB=\"$DB\"'" "$UNIT does not keep its data in $DB"
	run "systemctl cat $UNIT | grep -qF 'EnvironmentFile=$ENV_FILE'" "$UNIT does not read $ENV_FILE"
	run "test -n '$ISSUER' && test -n '$URL' && test -n '$SUBJECTS' && test -x '$DAEMON' && test -n '$ACCESS' && test -n '$CLIENT_ADD' && test -n '$CLIENT_REDIRECT' && test -n '$CLIENT_ROTATE'" \
		"lmice did not find the sign-in service here (issuer, address, subjects, its program and words)"
	run "curl -fsS -m 5 '$ISSUER/.well-known/openid-configuration' | grep -qF '\"issuer\"'" "the sign-in service does not answer at $ISSUER"
	run "test -d '$SOURCE' && test \"\$(cd '$SOURCE' && go list -m all)\" = $MODULE" "$SOURCE is not $MODULE alone (no third-party modules)"
	run "(cd '$SOURCE' && go vet ./... && go test ./...)" "the Go checks failed"
	run 'WORK=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/sso-'$APP'.XXXXXX")'
	run "(cd '$SOURCE' && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o \"\$WORK/$APP\" .)" "the Go build failed"
	run "PREVIOUS=\$(readlink $REL/current) && test -x $REL/\"\$PREVIOUS\"/$APP" "$REL/current is not a release"
	run "test -f $DB" "$DB is missing"
	run "test ! -e $STORE${BLOBS:+ && test ! -e $BLOBS}" "a Go store is already there: move $STORE${BLOBS:+ and $BLOBS} aside first"
	run "$ROOT true" "root steps need sudo without a password here (\$ROOT)"
	run "$ROOT test -f $ENV_FILE && $ROOT test ! -L $ENV_FILE" "$ENV_FILE is missing or a symlink"
	run "HASHES=\$($ROOT grep -c '^$KEY=' $ENV_FILE || true) && test \"\$HASHES\" -le 1" "$ENV_FILE has more than one $KEY line"

	step "stop"
	run "$ROOT systemctl stop $UNIT"
	DONE="$DONE stopped"

	step "sign-in settings"
	run "$ROOT cp -p $ENV_FILE $ENV_FILE.bak-$NOW-$APP"
	ENV_BACKUP=$ENV_FILE.bak-$NOW-$APP
	DONE="$DONE env"
	record_switch partial
	run "$DAEMON $CLIENT_REDIRECT --client-id $APP --redirect-uri '$CALLBACK' > /dev/null 2>&1 || true"
	run "ACTION=client-add && $DAEMON $ACCESS --hours 1 | grep -qF '\"client_id\": \"$APP\"' && ACTION=client-secret-rotate; true"
	# The new secret leaves the service on a pipe into the root awk below:
	# with --env-file - it writes KEY=VALUE to standard output only when
	# that is not a terminal, and its report to standard error.
	run 'COOKIE=$('"$ROOT"' grep -c "^'"$PREFIX"'_COOKIE_SECRET=." '"$ENV_FILE"' || true)'
	run "LINES=\$(printf '%s\\n' '${PREFIX}_OIDC_ISSUER=$ISSUER' '${PREFIX}_OIDC_CLIENT_ID=$APP' '${PREFIX}_OIDC_REDIRECT_URL=$CALLBACK' '${PREFIX}_OIDC_ALLOWED_SUBJECTS=$SUBJECTS')"
	run "secrets() { printf '%s\\n' \"\$LINES\"; [ \"\$COOKIE\" -ge 1 ] || printf '${PREFIX}_COOKIE_SECRET=%s\\n' \"\$(od -An -N32 -tx1 /dev/urandom | tr -d ' \\n')\"; if [ \"\$ACTION\" = client-add ]; then $DAEMON $CLIENT_ADD --client-id $APP --display-name '$NAME' --redirect-uri '$CALLBACK' --confidential --env-file - --env-key $SECRET_KEY; else $DAEMON $CLIENT_ROTATE --client-id $APP --env-file - --env-key $SECRET_KEY; fi 2> \"\$WORK/identity.json\" || echo \"\$?\" > \"\$WORK/identity.failed\"; }"
	rewrite SET secrets -
	run "test ! -e \"\$WORK/identity.failed\"" "the sign-in service did not register $APP: \$(grep -o '\"message\": \"[^\"]*\"' \"\$WORK/identity.json\" 2>/dev/null)"
	run "test \"\$($ROOT grep -c '^$SECRET_KEY=.' $ENV_FILE)\" = 1 && test \"\$($ROOT grep -c '^${PREFIX}_OIDC_ISSUER=' $ENV_FILE)\" = 1" "the sign-in settings are not in place"
	run "test \"\$($ROOT grep -c '^$KEY=' $ENV_FILE)\" = 0" "the $KEY line is still in use"

	step "copy and import"
	run "sqlite3 -readonly $DB \".backup \$WORK/copy.sqlite\""
	run "${PREFIX}_DB=$DB \"\$WORK/$APP\" import-sqlite --from \"\$WORK/copy.sqlite\""
	DONE="$DONE imported"
	run "test \"\$(stat -c %a $STORE)\" = 600${BLOBS:+ && test -d $BLOBS}" "the store is not an owner-only file"

	step "install the Go release"
	run 'STAMP=$(date -u +%Y%m%d%H%M%S)'
	run "$ROOT install -d -m 755 $REL/\"\$STAMP\""
	run "$ROOT install -m 755 \"\$WORK/$APP\" $REL/\"\$STAMP\"/$APP"
	run "$ROOT ln -sfn \"\$STAMP\" $REL/current.new && $ROOT mv -T $REL/current.new $REL/current"
	DONE="$DONE flipped"

	step "start"
	run 'SINCE=$(date +%s)'
	run "$ROOT systemctl start $UNIT"
	DONE="$DONE started"

	step "check"
	check_started
	run "curl -s -m 5 -A lmice-sso \"\$LOCAL/.well-known/linuxmice/component\" | grep -q '\"identity_mode\":\"oidc\"'" \
		"$NAME does not say identity_mode oidc"

	if [ -n "$SERVE_PORT" ]; then
		step "HTTPS"
		run "$ROOT tailscale serve --bg --https=$SERVE_PORT \"\$LOCAL\" > /dev/null" "Tailscale Serve did not take https port $SERVE_PORT"
		DONE="$DONE served"
		run "curl -s -m 10 -A lmice-sso '$URL/.well-known/linuxmice/component' | grep -q '\"identity_mode\":\"oidc\"'" \
			"$URL does not answer with identity_mode oidc"
	fi

	record_switch done
	printf '\nDone: %s runs the Go build (%s/%s) and signs in through lmice at %s.\n' "$NAME" "$REL" "${STAMP:-STAMP}" "$URL"
	say "What is added from now on lives only in $STORE; the Rust build does not see it."
	say "Back to the Rust build and the local password: lmice sso rollback $APP"
}

rollback() {
	MODE=rollback
	PREVIOUS=$1
	ENV_BACKUP=$2
	case "$PREVIOUS" in '' | *[!0-9]*) fail "PREVIOUS must be a release name such as 20261023094627" ;; esac
	step "check"
	run "test -x $REL/$PREVIOUS/$APP" "$REL/$PREVIOUS/$APP is missing"
	run 'WORK=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/sso-rollback-'$APP'.XXXXXX")'
	run "$ROOT true" "root steps need sudo without a password here (\$ROOT)"
	run "$ROOT test -f $ENV_FILE && $ROOT test ! -L $ENV_FILE" "$ENV_FILE is missing or a symlink"
	step "stop"
	run "$ROOT systemctl stop $UNIT"
	step "back to the Rust release"
	run "$ROOT ln -sfn $PREVIOUS $REL/current.new && $ROOT mv -T $REL/current.new $REL/current"
	step "the local password back"
	run "$ROOT cp -p $ENV_FILE $ENV_FILE.bak-$NOW-$APP-rollback"
	run "nothing() { :; }"
	rewrite REVERT nothing /dev/null
	run "test \"\$($ROOT grep -c '^${PREFIX}_OIDC_' $ENV_FILE)\" = 0" "a ${PREFIX}_OIDC_ line is still in use"
	if [ "$ENV_BACKUP" != - ]; then
		run "test \"\$($ROOT grep -c '^$KEY=' $ENV_FILE)\" = \"\$($ROOT grep -c '^$KEY=' $ENV_BACKUP)\"" "the $KEY line is not as it was before the switch ($ENV_BACKUP)"
	fi
	if [ -n "$SERVE_PORT" ]; then
		step "HTTPS off"
		run "$ROOT tailscale serve --https=$SERVE_PORT off > /dev/null 2>&1 || true"
	fi
	step "start"
	run 'SINCE=$(date +%s)'
	run "$ROOT systemctl start $UNIT"
	step "check"
	check_started
	if [ -n "$RECORD" ] && [ -z "$DRY" ]; then rm -f "$RECORD"; fi
	printf '\nDone: %s runs the Rust build again (%s/%s) with its local password. The Go store stays in %s.\n' "$NAME" "$REL" "$PREVIOUS" "$DATA"
}

gui() {
	MODE=gui
	step "check"
	run 'test "$(id -u)" -ne 0' "run it as the GUI's user, not as root"
	run "test -n '$ISSUER' && test -n '$CALLBACKS' && test -n '$SUBJECTS' && test -x '$DAEMON' && test -n '$ACCESS' && test -n '$CLIENT_ADD' && test -n '$CLIENT_REDIRECT' && test -n '$CLIENT_ROTATE'" \
		"lmice did not find the sign-in service here (issuer, the GUI's addresses, subjects, its program and words)"
	run "curl -fsS -m 5 '$ISSUER/.well-known/openid-configuration' | grep -qF '\"issuer\"'" "the sign-in service does not answer at $ISSUER"
	run "$ROOT test -f $ENV_FILE && $ROOT test ! -L $ENV_FILE" "$ENV_FILE is missing or a symlink"
	run 'WORK=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/sso-gui.XXXXXX")'

	step "sign-in settings"
	run "$ROOT cp -p $ENV_FILE $ENV_FILE.bak-$NOW-gui"
	ENV_BACKUP=$ENV_FILE.bak-$NOW-gui
	DONE="$DONE env"
	REDIRECTS=
	for cb in $(printf '%s' "$CALLBACKS" | tr ',' ' '); do
		run "$DAEMON $CLIENT_REDIRECT --client-id $APP --redirect-uri '$cb' > /dev/null 2>&1 || true"
		REDIRECTS="$REDIRECTS --redirect-uri '$cb'"
	done
	run "ACTION=client-add && $DAEMON $ACCESS --hours 1 | grep -qF '\"client_id\": \"$APP\"' && ACTION=client-secret-rotate; true"
	if [ "$SECRET_MODE" = kept ]; then
		run "[ \"\$ACTION\" = client-add ] || ACTION=kept"
	fi
	run "LINES=\$(printf '%s\\n' '${PREFIX}_OIDC_ISSUER=$ISSUER' '${PREFIX}_OIDC_CLIENT_ID=$APP' '${PREFIX}_OIDC_REDIRECT_URL=$CALLBACKS' '${PREFIX}_OIDC_ALLOWED_SUBJECTS=$SUBJECTS')"
	# As in a switch: the new secret leaves the service on a pipe into the
	# rewrite, never printed; a kept one stays on its line untouched.
	run "secrets() { printf '%s\\n' \"\$LINES\"; case \"\$ACTION\" in client-add) $DAEMON $CLIENT_ADD --client-id $APP --display-name '$NAME'$REDIRECTS --confidential --env-file - --env-key $SECRET_KEY ;; client-secret-rotate) $DAEMON $CLIENT_ROTATE --client-id $APP --env-file - --env-key $SECRET_KEY ;; *) true ;; esac 2> \"\$WORK/identity.json\" || echo \"\$?\" > \"\$WORK/identity.failed\"; }"
	rewrite SET secrets -
	run "test ! -e \"\$WORK/identity.failed\"" "the sign-in service did not register $APP: \$(grep -o '\"message\": \"[^\"]*\"' \"\$WORK/identity.json\" 2>/dev/null)"
	run "test \"\$($ROOT grep -c '^$SECRET_KEY=.' $ENV_FILE)\" = 1 && test \"\$($ROOT grep -c '^${PREFIX}_OIDC_ISSUER=' $ENV_FILE)\" = 1" "the sign-in settings are not in place"
	printf '\nDone: %s signs people in through %s (client %s); its settings as they were: %s.\n' "$NAME" "$ISSUER" "$APP" "$ENV_BACKUP"
}

ARGS=
for arg in "$@"; do
	case "$arg" in
	--dry-run) DRY=1 ;;
	*) ARGS="$ARGS $arg" ;;
	esac
done
# shellcheck disable=SC2086
set -- $ARGS
if [ -n "$DRY" ]; then
	say "Dry run: nothing is run. WORK, PREVIOUS, STAMP, SINCE, LOCAL and the settings are set by the commands that print them."
fi
case "${1:-}" in switch | rollback) [ -n "$STATE" ] || fail "no state root for $APP (SSO_STATE: the [bridge] state of the component that runs the apps)" ;; esac
case "${1:-}" in
switch) switch ;;
gui) gui ;;
rollback)
	[ $# -eq 3 ] || fail "usage: sso-switch.sh rollback PREVIOUS ENV_BACKUP|- [--dry-run]"
	rollback "$2" "$3"
	;;
*) fail "usage: sso-switch.sh switch | rollback PREVIOUS ENV_BACKUP|- | gui [--dry-run]" ;;
esac
