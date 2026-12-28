#!/bin/sh
# Checks adapters/vaultwarden without touching the host's Docker or network:
# the script parses, refuses wrong input, plans without changing anything,
# installs into a temporary folder (docker and curl are stand-ins that log
# their calls), keeps a changed file as .bak, invites through a container
# with no network, and status answers in JSON for the bridge. Where Docker
# Compose is installed, compose.yaml is rendered with a sample .env and its
# hardened values are checked. Run: sh adapters/vaultwarden/test.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ctl=$here/vaultwardenctl

sh -n "$ctl" || fail "vaultwardenctl does not parse"
if command -v shellcheck >/dev/null 2>&1; then shellcheck -s sh "$ctl" "$0" || fail shellcheck; fi

# Stand-ins for docker and curl, first on PATH.
mkdir -p "$work/bin" "$work/home"
cat >"$work/bin/docker" <<'EOF'
#!/bin/sh
echo "docker $*" >>"$LOG"
case "$*" in
inspect*) echo running ;;
*"-w %{http_code}"*) printf 200 ;;
"run "*) echo 0123abcd ;;
esac
exit 0
EOF
cat >"$work/bin/curl" <<'EOF'
#!/bin/sh
echo "curl $*" >>"$LOG"
[ -z "${CURL_FAIL:-}" ] || exit 7
printf '"1.37.4"'
EOF
chmod +x "$work/bin/docker" "$work/bin/curl"
real_path=$PATH
export PATH="$work/bin:$PATH" HOME="$work/home" XDG_CONFIG_HOME="$work/home/.config" LOG="$work/log"
: >"$LOG"
run() { set +e; out=$("$@" 2>&1); code=$?; set -e; }

run "$ctl"
[ "$code" = 2 ] || fail "no command: exit $code"
run "$ctl" install
[ "$code" = 2 ] || fail "install without a folder: exit $code"
run "$ctl" install "$work/vw" --domain http://plain.example
[ "$code" = 2 ] || fail "a plain-HTTP domain was taken: $out"
run "$ctl" install "$work/vw" --domain 'https://x.example;rm'
[ "$code" = 2 ] || fail "a domain with a shell character was taken: $out"
run "$ctl" install relative/dir --domain https://x.example
[ "$code" = 2 ] || fail "a relative folder was taken: $out"
run "$ctl" install "$work/vw" --domain https://x.example --port 70000
[ "$code" = 2 ] || fail "port 70000 was taken: $out"
run "$ctl" invite 'not an address'
[ "$code" = 2 ] || fail "a wrong address was taken: $out"

dir=$work/vw
run "$ctl" install "$dir" --domain https://vault.example.test:8449
[ "$code" = 3 ] || fail "install without -y: exit $code ($out)"
[ ! -e "$dir" ] || fail "install without -y made the folder"
run "$ctl" install "$dir" --domain https://vault.example.test:8449 -n
[ "$code" = 0 ] || fail "install -n: exit $code ($out)"
{ [ ! -e "$dir" ] && [ ! -s "$LOG" ]; } || fail "install -n changed something"
printf '%s\n' "$out" | grep -q "compose.yaml new, .env new" || fail "the plan does not say what is new: $out"

run "$ctl" install "$dir" --domain https://vault.example.test:8449 --name vw-test -y
[ "$code" = 0 ] || fail "install -y: exit $code ($out)"
grep -qx "VAULTWARDEN_DOMAIN=https://vault.example.test:8449" "$dir/.env" || fail ".env lacks the domain"
grep -qx "VAULTWARDEN_PORT=8449" "$dir/.env" || fail ".env lacks the default port"
grep -qx "VAULTWARDEN_DATA=$dir/data" "$dir/.env" || fail ".env lacks the data folder"
grep -qx "VAULTWARDEN_ORG_CREATION_USERS=none" "$dir/.env" || fail "organizations are not off by default"
grep -qx "PUID=$(id -u)" "$dir/.env" || fail ".env lacks PUID"
cmp -s "$dir/compose.yaml" "$here/compose.yaml" || fail "compose.yaml is not the adapter's"
[ "$(stat -c %a "$dir/data")" = 700 ] || fail "the data folder is not 700"
[ "$(stat -c %a "$dir/.env")" = 600 ] || fail ".env is not 600"
cmp -s "$HOME/.local/bin/vaultwardenctl" "$ctl" || fail "the script was not installed"
[ "$(cat "$XDG_CONFIG_HOME/vaultwardenctl/folder")" = "$dir" ] || fail "the folder was not recorded"
grep -q "docker compose --project-directory $dir -f $dir/compose.yaml up -d" "$LOG" || fail "the service was not started"
printf '%s\n' "$out" | grep -q "tailscale serve --bg --https=8449 http://127.0.0.1:8449" || fail "no HTTPS front line: $out"

# Again with no folder: the recorded one and the same values, nothing kept aside.
run "$ctl" install -y
[ "$code" = 0 ] || fail "a second install: exit $code ($out)"
ls "$dir"/.env.bak-* >/dev/null 2>&1 && fail "an unchanged .env was kept aside"
run "$ctl" install --port 9449 -y
[ "$code" = 0 ] || fail "install --port: exit $code ($out)"
grep -qx "VAULTWARDEN_PORT=9449" "$dir/.env" || fail "the new port is not in .env"
grep -qx "VAULTWARDEN_PORT=8449" "$dir"/.env.bak-* || fail "the old .env was not kept"
grep -qx "VAULTWARDEN_NAME=vw-test" "$dir/.env" || fail "the name was not kept"

run "$ctl" status --format json
[ "$code" = 0 ] || fail "status: exit $code ($out)"
printf '%s' "$out" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["version"]=="1.37.4" and d["state"]=="running" and "answers" in d["detail"], d' || fail "status JSON: $out"
CURL_FAIL=1 run "$ctl" status
[ "$code" = 1 ] || fail "status of a server that does not answer: exit $code ($out)"
printf '%s\n' "$out" | grep -q "does not answer" || fail "status does not say it does not answer: $out"
XDG_CONFIG_HOME=$work/none run "$ctl" status --format json
{ [ "$code" = 1 ] && printf '%s\n' "$out" | grep -q '"not set up'; } || fail "status without an install: $code $out"

: >"$LOG"
run "$ctl" invite person@example.test
{ [ "$code" = 3 ] && [ ! -s "$LOG" ]; } || fail "invite without -y: exit $code"
run "$ctl" invite person@example.test -y
[ "$code" = 0 ] || fail "invite -y: exit $code ($out)"
printf '%s\n' "$out" | grep -q "invited person@example.test" || fail "invite said: $out"
grep -q "docker run -d --rm --name vw-test-invite --network none" "$LOG" || fail "the one-off server had a network"
{ grep -q "compose .* stop" "$LOG" && grep -q "compose .* start" "$LOG"; } || fail "the service was not stopped and started again"

# Backup and restore: nothing without -y; the copy is the data folder whole,
# readable by this account only, made with the service stopped and started
# again; restore refuses links, .. names and another service's data, and
# keeps the data it replaces.
data=$(sed -n 's/^VAULTWARDEN_DATA=//p' "$dir/.env" | tail -n 1)
[ -e "$data/db.sqlite3" ] || echo stand-in >"$data/db.sqlite3"
echo first >"$data/sentinel"
: >"$LOG"
run "$ctl" backup
{ [ "$code" = 3 ] && [ ! -s "$LOG" ] && [ ! -e "$dir/backups" ]; } || fail "backup without -y: exit $code ($out)"
run "$ctl" backup "$data/inside" -y
[ "$code" = 2 ] || fail "a copy inside the data folder was taken: $out"
run "$ctl" backup -y
[ "$code" = 0 ] || fail "backup -y: exit $code ($out)"
copy=$(ls "$dir"/backups/*.tar.gz)
[ "$(stat -c %a "$copy")" = 600 ] || fail "the copy is not 600"
[ "$(stat -c %a "$dir/backups")" = 700 ] || fail "the copies' folder is not 700"
tar -tzf "$copy" | grep -qx './sentinel' || fail "the copy lacks the data"
stopped=$(grep -n ' stop$' "$LOG" | cut -d: -f1)
started=$(grep -n ' start$' "$LOG" | cut -d: -f1)
{ [ -n "$stopped" ] && [ -n "$started" ] && [ "$stopped" -lt "$started" ]; } || fail "backup did not stop, then start: $(cat "$LOG")"

mkdir -p "$work/linked" "$work/other"
ln -s /etc/passwd "$work/linked/db.sqlite3"
tar -C "$work/linked" -czf "$work/linked.tar.gz" .
run "$ctl" restore "$work/linked.tar.gz" -y
{ [ "$code" = 1 ] && printf '%s\n' "$out" | grep -q "links"; } || fail "an archive with a link was taken: $code $out"
echo x >"$work/other/something"
tar -C "$work/other" -czf "$work/other.tar.gz" .
run "$ctl" restore "$work/other.tar.gz" -y
{ [ "$code" = 1 ] && printf '%s\n' "$out" | grep -q "not a copy"; } || fail "another service's data was taken: $code $out"
python3 -I - "$work/dots.tar.gz" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as t:
    for n in ("./db.sqlite3", "./../escaped"):
        i = tarfile.TarInfo(n); i.size = 1; t.addfile(i, io.BytesIO(b"x"))
PY
run "$ctl" restore "$work/dots.tar.gz" -y
{ [ "$code" = 1 ] && printf '%s\n' "$out" | grep -q '\.\.'; } || fail "an archive with a .. name was taken: $code $out"
{ [ ! -e "$work/escaped" ] && [ "$(cat "$data/sentinel")" = first ]; } || fail "a refused restore changed something"

echo second >"$data/sentinel"
run "$ctl" restore "$copy"
{ [ "$code" = 3 ] && [ "$(cat "$data/sentinel")" = second ]; } || fail "restore without -y: exit $code ($out)"
: >"$LOG"
run "$ctl" restore "$copy" -y
[ "$code" = 0 ] || fail "restore -y: exit $code ($out)"
[ "$(cat "$data/sentinel")" = first ] || fail "the copy was not unpacked"
[ "$(cat "$data".bak-*/sentinel)" = second ] || fail "the data it replaced was not kept"
[ "$(stat -c %a "$data")" = 700 ] || fail "the restored data folder is not 700"
stopped=$(grep -n ' stop$' "$LOG" | cut -d: -f1)
started=$(grep -n ' start$' "$LOG" | cut -d: -f1)
{ [ -n "$stopped" ] && [ -n "$started" ] && [ "$stopped" -lt "$started" ]; } || fail "restore did not stop, then start: $(cat "$LOG")"

# Never as root: PUID 0 in .env is refused, and nothing changes.
cp "$dir/.env" "$work/env.kept"
sed -i 's/^PUID=.*/PUID=0/' "$dir/.env"
run "$ctl" install -y
{ [ "$code" = 1 ] && printf '%s\n' "$out" | grep -q "as root"; } || fail "PUID 0 was taken: $code $out"
cp "$work/env.kept" "$dir/.env"

# The real compose file with a sample .env, where Docker Compose exists.
if PATH=$real_path docker compose version >/dev/null 2>&1; then
	mkdir -p "$work/render"
	cp "$here/compose.yaml" "$work/render/compose.yaml"
	printf 'VAULTWARDEN_DOMAIN=https://vault.example.test\nVAULTWARDEN_DATA=/srv/vw\nPUID=1000\nPGID=1000\n' >"$work/render/.env"
	PATH=$real_path docker compose --project-directory "$work/render" -f "$work/render/compose.yaml" config --format json >"$work/render.json" 2>"$work/render.err" || fail "compose config: $(cat "$work/render.err")"
	python3 -I - "$work/render.json" <<'EOF' || fail "the rendered compose.yaml"
import json, sys
c = json.load(open(sys.argv[1]))
assert c["name"] == "vaultwarden", c["name"]
s = c["services"]["vaultwarden"]
e = s["environment"]
assert e["DOMAIN"] == "https://vault.example.test" and e["SIGNUPS_ALLOWED"] == "false"
assert e["ORG_CREATION_USERS"] == "none" and e["INVITATIONS_ALLOWED"] == "false"
assert e["SENDS_ALLOWED"] == "false" and e["EMERGENCY_ACCESS_ALLOWED"] == "false" and e["PUSH_ENABLED"] == "false"
assert e["TZ"] == "UTC", e["TZ"]
assert s["read_only"] is True and s["cap_drop"] == ["ALL"] and s["user"] == "1000:1000"
assert "no-new-privileges:true" in s["security_opt"]
p = s["ports"][0]
assert p["host_ip"] == "127.0.0.1" and p["published"] == "8449" and p["target"] == 8080, p
assert s["volumes"][0]["source"] == "/srv/vw" and s["volumes"][0]["target"] == "/data"
assert "@sha256:" in s["image"]
EOF
	printf 'VAULTWARDEN_DATA=/srv/vw\nPUID=1000\nPGID=1000\n' >"$work/render/.env"
	if PATH=$real_path docker compose --project-directory "$work/render" -f "$work/render/compose.yaml" config >/dev/null 2>&1; then
		fail "compose.yaml rendered without a domain"
	fi
else
	echo "skipped: docker compose is not installed, compose.yaml not rendered"
fi
echo "ok: adapters/vaultwarden"
