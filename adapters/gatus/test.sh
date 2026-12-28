#!/bin/sh
# Checks gatusctl and compose.yaml without touching the host:
# sh adapters/gatus/test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }

sh -n "$here/gatusctl" || fail "gatusctl does not parse"
if command -v shellcheck >/dev/null 2>&1; then shellcheck -s sh -S warning "$here/gatusctl" || fail "shellcheck"; fi

grep -Eq '^    image: twinproduction/gatus:(v[0-9.]+|latest)@sha256:[0-9a-f]{64}$' "$here/compose.yaml" || fail "the image is not pinned by digest"
for want in 'read_only: true' 'no-new-privileges:true' '- ALL' 'mem_limit:' './config:/config:ro'; do
	grep -q -- "$want" "$here/compose.yaml" || fail "compose.yaml lacks $want"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_CONFIG_HOME="$work/xdg"
mkdir -p "$work/checks" "$HOME"
printf 'endpoints:\n  - {name: a, url: "https://example.org", conditions: ["[STATUS] == 200"]}\n' >"$work/checks/a.yaml"

expect() { # expect CODE COMMAND...: the exit code of a command
	want=$1; shift
	set +e; "$@" >"$work/out" 2>&1; got=$?; set -e
	[ "$got" = "$want" ] || { cat "$work/out" >&2; fail "$* exited $got, want $want"; }
}

g=$here/gatusctl
expect 2 "$g"
expect 2 "$g" install "$work/g" --url http://plain.example --checks "$work/checks" --no-sign-in -n
expect 2 "$g" install "$work/g" --url https://ok.example --checks "$work/checks" -n
expect 2 "$g" install "$work/g" --url https://ok.example --checks "$work/checks" --issuer http://plain.example --client-id gatus -n
expect 2 "$g" install relative --url https://ok.example --checks "$work/checks" --no-sign-in -n
expect 0 "$g" install "$work/g" --url https://ok.example:8451 --checks "$work/checks" --issuer https://id.example --client-id gatus -n
grep -q 'sign-in: oidc at https://id.example' "$work/out" || fail "the plan does not name the sign-in"
expect 3 "$g" install "$work/g" --url https://ok.example:8451 --checks "$work/checks" --no-sign-in
[ ! -e "$work/g" ] || fail "a plan wrote files"
printf 'web:\n  port: 1\n' >"$work/checks/b.yaml"
expect 1 "$g" install "$work/g" --url https://ok.example --checks "$work/checks" --no-sign-in -n
rm "$work/checks/b.yaml"
mkdir -p "$work/more"
printf 'endpoints:\n  - {name: b, url: "https://example.net", conditions: ["[STATUS] == 200"]}\n' >"$work/more/b.yaml"
expect 0 "$g" install "$work/g" --url https://ok.example --checks "$work/checks" --checks "$work/more" --no-sign-in -n
grep -q 'a.yaml b.yaml' "$work/out" || fail "two checks folders are not both copied"
cp "$work/checks/a.yaml" "$work/more/a.yaml"
expect 1 "$g" install "$work/g" --url https://ok.example --checks "$work/checks" --checks "$work/more" --no-sign-in -n
grep -q 'more than one checks folder' "$work/out" || fail "a name in two folders was not refused"
expect 2 "$g" set lower_case -n
expect 2 "$g" status --format
echo "ok: gatusctl and compose.yaml"
