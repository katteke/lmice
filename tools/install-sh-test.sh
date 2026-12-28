#!/usr/bin/env bash
# The one-line install (lmice tools installer) in clean containers: a build
# of this checkout, signed with a key made for the test, served by micedale's
# own /install/ route from a container of its own, and installed with
#
#   curl -fsSL http://site:7347/install/install.sh | sh
#
# in clean Ubuntu 24.04 and Debian 13 containers as an ordinary user. Ubuntu
# has no minisign, so its check runs through OpenSSL; Debian gets minisign,
# so its check runs through minisign. One line per check:
#
#   the full path        download, signature and checksum checked, installed
#                        without root, lmice runs, a fleet of one, the join
#                        and standalone lines printed
#   second run           nothing changed (every file under ~/.local the same)
#   product              a product the site offers beside lmice, named with
#                        sh -s -- --with: installed beside lmice, checked the
#                        same way (the full path, with nothing named, adds none)
#   go commands          lmice tools installer and lmice fleet standalone reach
#                        lmice-go beside the installed lmice
#   real key             the script as published (the release key) refuses
#                        the test build: it is signed with another key
#   bad signature        a build signed with another key than the script's
#   swapped build        an archive that does not match its signed checksum
#   root                 refused as root
#   packaged             refused beside a packaged /usr/bin/lmice
#   join, no ssh         a join code's line (curl .../install/join/CODE.sh | sh,
#                        served by micedale with the code written in) installs
#                        lmice, then stops: no SSH server listens, it says how
#                        to install one, and asks nothing
#   join                 with sshd running: the ask goes to the GUI it came
#                        from (a stand-in for POST /install/join in front of
#                        micedale), once, with the code, linux and the user; the
#                        fleet key it answers with is in ~/.ssh/authorized_keys
#                        (0600, ~/.ssh 0700), and the name it answers with (the
#                        tailnet's) is the one printed
#   join again           the key is not added twice
#   join, fleet name     the GUI answers that the tailnet name is a fleet
#                        device's (409): its words shown, no key let in
#   join refused         an ask with a code micedale does not know: refused
#                        (micedale's own 403), said, no key let in
#   join bad code        LMICE_JOIN that is no code: refused before installing
#   nothing runs         after the install and lmice's first run: no user
#                        unit, no crontab, no process of the user left
#   uninstall plan       lmice uninstall -n on the joined machine: its link,
#                        programs and the fleet key listed, nothing changed
#   uninstall            lmice uninstall -y: the home as the account began
#                        (but for ~/.ssh, which the join made, the keys
#                        file's .bak and the kept folder), the fleet key out,
#                        the settings in ~/lmice-removed-DATE
#   uninstall line       curl -fsSL .../install/uninstall.sh | sh for lmice
#                        with a product: the home as the account began
#   uninstall again      nothing found, nothing changed
#
# Then install.ps1 (lmice.exe on Windows, natively) in PowerShell 7.4 on
# Linux, in full and Constrained Language Mode, when that image is here
# already (tools/install-ps1-check.sh): its own logic against sites micedale
# serves, with this machine's minisign mounted for the signature and
# stand-ins for what only Windows has; not Windows PowerShell 5.1.
#
#   tools/install-sh-test.sh                 build here, test both
#   tools/install-sh-test.sh debian:13       one distribution
#   tools/install-sh-test.sh --bin DIR       lmice and lmice-go built before
#
# Exit 0 when every check passed, 1 when one failed, 2 on a usage error.
# Needs docker, go and minisign. Nothing leaves this machine but the
# containers' package downloads; the containers run with --rm on a network
# of their own and are removed at the end; each run's output stays in the
# printed folder.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
images=()
bin=""
while (($#)); do
    case $1 in
        --bin) bin=$(cd -- "${2:?--bin needs a folder}" && pwd -P); shift 2 ;;
        -h | --help) sed -n '2,70s/^# \{0,1\}//p' "$0"; exit 0 ;;
        -*) echo "unknown argument: $1" >&2; exit 2 ;;
        *) images+=("$1"); shift ;;
    esac
done
((${#images[@]})) || images=(ubuntu:24.04 debian:13)
for tool in docker go minisign; do
    command -v "$tool" >/dev/null || { echo "install-sh-test needs $tool" >&2; exit 2; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/lmice-install-sh-test.XXXXXX")
run=lmice-ish-$$
failed=0
cleanup() {
    docker ps -aq --filter "name=^$run-" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker network ls -q --filter "name=^$run" | xargs -r docker network rm >/dev/null 2>&1 || true
}
trap cleanup EXIT
echo "output: $work"

report() { # STATUS IMAGE CHECK DETAIL
    printf '%-4s %-13s %-16s %s\n' "$1" "$2" "$3" "$4"
    [[ $1 == PASS ]] || failed=1
}

# The build: lmice and lmice-go (symlink) as `lmice tools publish` packs them (bin/).
stamp=$(git -C "$repo_root" log -1 --format=%cd --date=format:%Y.%m.%d)-$(git -C "$repo_root" rev-parse --short=10 HEAD)
mkdir -p "$work/stage/bin"
if [[ -z $bin ]]; then
    (cd "$repo_root/lmicego" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=$stamp" -o "$work/stage/bin/lmice" .)
    ln -s lmice "$work/stage/bin/lmice-go"
else
    cp "$bin/lmice" "$work/stage/bin/lmice"
    ln -s lmice "$work/stage/bin/lmice-go"
fi
(cd "$repo_root/micedale" && CGO_ENABLED=0 go build -trimpath -o "$work/micedale" .)

# A key made for the test; the real release key never signs test builds.
minisign -G -W -p "$work/test.pub" -s "$work/test.key" >/dev/null
minisign -G -W -p "$work/other.pub" -s "$work/other.key" >/dev/null
test_key=$(sed -n 2p "$work/test.pub")
base=http://site:7347/install

# site DIR KEY_FILE [swap]: the folder `lmice tools installer build` writes,
# for linux-x86_64, signed with KEY_FILE; swap replaces the archive after
# signing. install.sh carries the test key; install-real.sh is the script as
# published, with the release key.
site() {
    local dir=$1 key=$2 swap=${3:-}
    local file=lmice-$stamp-linux-x86_64.tar.gz
    mkdir -p "$dir/lmice/$stamp"
    tar -czf "$dir/lmice/$stamp/$file" -C "$work/stage" .
    (cd "$dir/lmice/$stamp" && sha256sum "$file" >"$file.sha256")
    minisign -S -s "$key" -m "$dir/lmice/$stamp/$file.sha256" -t "lmice release $file" -x "$dir/lmice/$stamp/$file.sha256.minisig" </dev/null >/dev/null
    if [[ -n $swap ]]; then printf 'swapped' | gzip >"$dir/lmice/$stamp/$file"; fi
    printf '%s\nlinux-x86_64\n' "$stamp" >"$dir/lmice/latest"
    sed -e "s|@LMICE_BASE@|$base|" -e "s|@LMICE_PRODUCTS@|widget|" "$repo_root/lmicego/install.sh" >"$dir/install-real.sh"
    sed "s|^LMICE_KEY=.*|LMICE_KEY='$test_key'|" "$dir/install-real.sh" >"$dir/install.sh"
    sed "s|@LMICE_BASE@|$base|" "$repo_root/lmicego/install.ps1" >"$dir/install.ps1"
    cp "$repo_root/lmicego/uninstall.sh" "$dir/uninstall.sh"
}
# product DIR NAME KEY_FILE [TARGET [PROGRAM]]: a product beside lmice as
# `lmice tools installer build --with NAME` carries it, one program that says
# it runs, signed like lmice.
product() {
    local dir=$1 name=$2 key=$3 target=${4:-linux-x86_64} program=${5:-$2}
    local file=$name-$stamp-$target.tar.gz
    rm -rf "$work/stage-$name" && mkdir -p "$work/stage-$name/bin" "$dir/$name/$stamp"
    printf '#!/bin/sh\necho "%s runs"\n' "$name" >"$work/stage-$name/bin/$program"
    chmod 755 "$work/stage-$name/bin/$program"
    tar -czf "$dir/$name/$stamp/$file" -C "$work/stage-$name" .
    (cd "$dir/$name/$stamp" && sha256sum "$file" >"$file.sha256")
    minisign -S -s "$key" -m "$dir/$name/$stamp/$file.sha256" -t "lmice release $file" -x "$dir/$name/$stamp/$file.sha256.minisig" </dev/null >/dev/null
    printf '%s\n%s\n' "$stamp" "$target" >"$dir/$name/latest"
}
site "$work/good" "$work/test.key"
product "$work/good" widget "$work/test.key"
site "$work/other" "$work/other.key"
site "$work/swapped" "$work/test.key" swap

# The join path (lmice fleet code): micedale serves the good site's
# install.sh at /install/join/CODE.sh with the code written in, for a code
# in its state folder. POST /install/join takes an ask only from a tailnet
# machine, which a container is not, so a stand-in in front of micedale
# answers the ask with the test's code as micedale answers one it takes (and
# writes it down); every other request, an ask with another code included,
# goes through to micedale. Built here, from the source below.
join_code=K7QM-X2PA
# A code the stand-in answers as micedale answers a fleet device's name.
taken_code=TAKN-NAME
join_key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N lmice-fleet@gui'
mkdir -p "$work/standin-src" "$work/join-state/linuxmice/join-codes" "$work/asks"
printf '{"code":"%s","created":"%s","expires":"%s"}\n' "$join_code" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ)" >"$work/join-state/linuxmice/join-codes/$join_code.json"
: >"$work/asks/asks.jsonl"
cat >"$work/standin-src/main.go" <<'GO'
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
)

// standin LISTEN UPSTREAM CODE KEY RECORD NAME TAKEN: POST /install/join with
// CODE is answered {"fleet_key": KEY, "name": NAME} and its body appended to
// RECORD; with TAKEN, the 409 micedale gives a fleet device's name; the rest
// goes to UPSTREAM (micedale).
func main() {
	listen, upstream, code, key, record, name, taken := os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], os.Args[7]
	target, err := url.Parse(upstream)
	if err != nil {
		panic(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/install/join" {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			var ask struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(body, &ask) == nil && ask.Code == taken {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				enc.Encode(map[string]string{"error": "homeserver is a fleet device's name already, and a join line never takes over a fleet device"})
				return
			}
			if json.Unmarshal(body, &ask) == nil && ask.Code == code && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				if f, err := os.OpenFile(record, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
					f.Write(append(bytes.TrimSpace(body), '\n'))
					f.Close()
				}
				w.Header().Set("Content-Type", "application/json")
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				enc.Encode(map[string]string{"fleet_key": key, "name": name})
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		proxy.ServeHTTP(w, r)
	})
	panic(http.ListenAndServe(listen, nil))
}
GO
printf 'module standin\n\ngo 1.24\n' >"$work/standin-src/go.mod"
(cd "$work/standin-src" && CGO_ENABLED=0 go build -trimpath -o "$work/standin" .) || { echo "the stand-in did not build" >&2; exit 1; }

# The sites, each served by micedale's own /install/ route. micedale runs
# unprivileged and needs no lmice for this.
docker network create "$run" >/dev/null
for name in good other swapped; do
    docker run -d --rm --name "$run-$name" --network "$run" --network-alias "$name" --user 65534:65534 \
        -e HOME=/tmp -e MICEDALE_INSTALL_DIR=/site -e MICEDALE_LISTEN=0.0.0.0:7347 \
        -v "$work/$name:/site:ro" -v "$work/micedale:/micedale:ro" debian:13 /micedale serve >/dev/null
done
# The join site: micedale with the code in its state folder (as this user,
# who made the folder), and the stand-in in front of it.
docker run -d --rm --name "$run-joinsite" --network "$run" --network-alias joinsite --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e XDG_STATE_HOME=/state -e MICEDALE_INSTALL_DIR=/site -e MICEDALE_LISTEN=0.0.0.0:7347 \
    -v "$work/good:/site:ro" -v "$work/join-state:/state" -v "$work/micedale:/micedale:ro" debian:13 /micedale serve >/dev/null
docker run -d --rm --name "$run-standin" --network "$run" --network-alias standin --user "$(id -u):$(id -g)" \
    -v "$work/standin:/standin:ro" -v "$work/asks:/asks" debian:13 /standin 0.0.0.0:7347 http://joinsite:7347 "$join_code" "$join_key" /asks/asks.jsonl standin-box "$taken_code" >/dev/null
sleep 1

# The checks, inside one clean container per distribution. ALIAS is the
# site that answers to the name `site`.
cat >"$work/inside.sh" <<'INSIDE'
set -u
image=$1 join_code=$2 fleet_key=$3
line() { printf '%s|%s|%s\n' "$1" "$2" "$3"; }
as() { # USER SITE COMMAND...: a login shell of USER, `site` pointing at SITE
    u=$1 s=$2; shift 2
    getent hosts "$s" | awk '{print $1" site"}' >/etc/hosts.site
    cat /etc/hosts.orig /etc/hosts.site >/etc/hosts
    su - "$u" -c "$*"
}
cp /etc/hosts /etc/hosts.orig
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
extra=; case $image in debian*) extra=minisign ;; esac
apt-get install -y -qq curl ca-certificates $extra >/dev/null || { line FAIL setup "apt-get install failed"; exit 0; }
for u in tester fresh other swapped packaged product; do useradd -m -s /bin/bash "$u"; done
way=openssl; command -v minisign >/dev/null && way=minisign
one='curl -fsSL http://site:7347/install/install.sh | sh'

out=$(as tester good "$one" 2>&1); code=$?
printf '%s\n' "$out" >/out/full.log
if [ $code = 0 ] && printf '%s' "$out" | grep -q 'Signature and checksum checked' && printf '%s' "$out" | grep -q 'This machine is a fleet of one' &&
    printf '%s' "$out" | grep -q 'lmice fleet join' && printf '%s' "$out" | grep -q 'lmice fleet standalone --local -y' &&
    [ -L /home/tester/.local/bin/lmice ] && [ ! -e /home/tester/.local/bin/widget ] && as tester good '~/.local/bin/lmice --version' >/dev/null 2>&1; then
    line PASS "full path" "installed without root, checked with $way: $(as tester good '~/.local/bin/lmice --version' 2>&1 | head -1)"
else
    line FAIL "full path" "exit $code: $(printf '%s' "$out" | tail -n 1)"
fi

before=$(find /home/tester/.local -printf '%p %s %T@ %l\n' | sort)
out=$(as tester good "$one" 2>&1); code=$?
after=$(find /home/tester/.local -printf '%p %s %T@ %l\n' | sort)
if [ $code = 0 ] && [ "$before" = "$after" ] && printf '%s' "$out" | grep -q 'nothing changed'; then
    line PASS "second run" "nothing changed ($(printf '%s\n' "$after" | wc -l) entries the same)"
else
    line FAIL "second run" "exit $code, the files $( [ "$before" = "$after" ] && echo stayed || echo changed): $(printf '%s' "$out" | tail -n 1)"
fi

out=$(as product good "$one -s -- --with widget" 2>&1); code=$?
printf '%s\n' "$out" >/out/product.log
if [ $code = 0 ] && printf '%s' "$out" | grep -q 'Installed: widget' && [ -L /home/product/.local/bin/widget ] && [ -L /home/product/.local/bin/lmice ] &&
    [ "$(as product good '~/.local/bin/widget' 2>&1)" = "widget runs" ]; then
    line PASS "product" "lmice and widget installed with --with widget, widget checked with $way"
else
    line FAIL "product" "exit $code: $(printf '%s' "$out" | tail -n 1)"
fi

a=$(as tester good 'PATH=$HOME/.local/bin:$PATH lmice tools installer -o json' 2>&1)
b=$(as tester good 'PATH=$HOME/.local/bin:$PATH lmice fleet standalone -o json' 2>&1)
if printf '%s' "$a" | grep -q '"schema_version": "linuxmice.tools.installer.v1"' && printf '%s' "$b" | grep -q '"schema_version": "linuxmice.fleet.standalone.v1"' && printf '%s' "$b" | grep -q 'a fleet of one'; then
    line PASS "go commands" "lmice tools installer and lmice fleet standalone answer from lmice-go"
else
    line FAIL "go commands" "$(printf '%s %s' "$a" "$b" | tr '\n' ' ' | cut -c1-200)"
fi

out=$(as fresh good "sh /good/install-real.sh" 2>&1); code=$?
if [ $code != 0 ] && printf '%s' "$out" | grep -qiE 'another key|key id|not valid' && [ ! -e /home/fresh/.local/bin/lmice ]; then
    line PASS "real key" "refused: $(printf '%s' "$out" | tail -n 1 | cut -c1-120)"
else
    line FAIL "real key" "exit $code: $(printf '%s' "$out" | tail -n 1)"
fi

out=$(as other other "$one" 2>&1); code=$?
if [ $code != 0 ] && printf '%s' "$out" | grep -q 'nothing was installed' && [ ! -e /home/other/.local/bin/lmice ]; then
    line PASS "bad signature" "refused: $(printf '%s' "$out" | tail -n 1 | cut -c1-120)"
else
    line FAIL "bad signature" "exit $code: $(printf '%s' "$out" | tail -n 1)"
fi

out=$(as swapped swapped "$one" 2>&1); code=$?
if [ $code != 0 ] && printf '%s' "$out" | grep -q 'does not match its signed checksum' && [ ! -e /home/swapped/.local/bin/lmice ]; then
    line PASS "swapped build" "refused: $(printf '%s' "$out" | tail -n 1 | cut -c1-120)"
else
    line FAIL "swapped build" "exit $code: $(printf '%s' "$out" | tail -n 1)"
fi

out=$(sh -c "$one" 2>&1); code=$?
if [ $code != 0 ] && printf '%s' "$out" | grep -q 'not as root'; then
    line PASS "root" "refused"
else
    line FAIL "root" "exit $code: $(printf '%s' "$out" | tail -n 1)"
fi

printf '#!/bin/sh\necho packaged\n' >/usr/bin/lmice; chmod 755 /usr/bin/lmice
out=$(as packaged good "$one" 2>&1); code=$?
rm -f /usr/bin/lmice
if [ $code != 0 ] && printf '%s' "$out" | grep -q 'system package' && [ ! -e /home/packaged/.local/bin/lmice ]; then
    line PASS "packaged" "refused, nothing changed"
else
    line FAIL "packaged" "exit $code: $(printf '%s' "$out" | tail -n 1)"
fi

# The join path: an SSH server to find (not started yet), ss to find it with.
apt-get install -y -qq openssh-server iproute2 >/dev/null 2>&1 || { line FAIL "join" "apt-get install openssh-server iproute2 failed"; exit 0; }
pkill -x sshd 2>/dev/null; [ -f /run/sshd.pid ] && kill "$(cat /run/sshd.pid)" 2>/dev/null
for u in joiner refused badcode; do useradd -m -s /bin/bash "$u"; done
join="curl -fsSL http://site:7347/install/join/$join_code.sh | sh"
asks=$(wc -l </asks/asks.jsonl)
out=$(as joiner standin "$join" 2>&1); rc=$?
printf '%s\n' "$out" >/out/join-no-ssh.log
if [ $rc != 0 ] && [ -L /home/joiner/.local/bin/lmice ] && printf '%s' "$out" | grep -q 'no SSH server listens here' && printf '%s' "$out" | grep -q 'sudo apt install openssh-server' &&
    [ ! -e /home/joiner/.ssh/authorized_keys ] && [ "$(wc -l </asks/asks.jsonl)" = "$asks" ]; then
    line PASS "join, no ssh" "lmice installed, then stopped: $(printf '%s' "$out" | tail -n 1 | cut -c1-110)"
else
    line FAIL "join, no ssh" "exit $rc: $(printf '%s' "$out" | tail -n 1)"
fi

mkdir -p /run/sshd && /usr/sbin/sshd
out=$(as joiner standin "$join" 2>&1); rc=$?
printf '%s\n' "$out" >/out/join.log
want="{\"code\":\"$join_code\",\"os\":\"linux\",\"user\":\"joiner\"}"
keys=/home/joiner/.ssh/authorized_keys
if [ $rc = 0 ] && printf '%s' "$out" | grep -q "Asked to join as standin-box" && printf '%s' "$out" | grep -q "lmice fleet asked let-in standin-box -y" &&
    [ "$(tail -n 1 /asks/asks.jsonl)" = "$want" ] && grep -qxF "$fleet_key" "$keys" &&
    [ "$(stat -c %a "$keys")" = 600 ] && [ "$(stat -c %a /home/joiner/.ssh)" = 700 ] && [ "$(stat -c %U "$keys")" = joiner ]; then
    line PASS "join" "asked once with the code (linux, joiner); the fleet key in ~/.ssh/authorized_keys (0600, ~/.ssh 0700); the GUI's name for it printed"
else
    line FAIL "join" "exit $rc, ask $(tail -n 1 /asks/asks.jsonl): $(printf '%s' "$out" | tail -n 1)"
fi

out=$(as joiner standin "$join" 2>&1); rc=$?
if [ $rc = 0 ] && [ "$(grep -cF "$fleet_key" "$keys")" = 1 ] && printf '%s' "$out" | grep -q 'may already log in'; then
    line PASS "join again" "the key is in once"
else
    line FAIL "join again" "exit $rc, $(grep -cF "$fleet_key" "$keys") lines: $(printf '%s' "$out" | tail -n 1)"
fi

out=$(as refused standin "curl -fsSL http://site:7347/install/install.sh | LMICE_JOIN=TAKN-NAME sh" 2>&1); rc=$?
if [ $rc != 0 ] && printf '%s' "$out" | grep -q "homeserver is a fleet device's name already" && [ ! -e /home/refused/.ssh/authorized_keys ]; then
    line PASS "join, fleet name" "the GUI's words shown: $(printf '%s' "$out" | tail -n 1 | cut -c1-90)"
else
    line FAIL "join, fleet name" "exit $rc: $(printf '%s' "$out" | tail -n 1)"
fi

out=$(as refused standin "curl -fsSL http://site:7347/install/install.sh | LMICE_JOIN=ZZZZ-ZZZZ sh" 2>&1); rc=$?
printf '%s\n' "$out" >/out/join-refused.log
if [ $rc != 0 ] && printf '%s' "$out" | grep -q 'did not take the ask' && [ ! -e /home/refused/.ssh/authorized_keys ]; then
    line PASS "join refused" "micedale refused an unknown code; said, no key let in"
else
    line FAIL "join refused" "exit $rc: $(printf '%s' "$out" | tail -n 1)"
fi

out=$(as badcode standin "curl -fsSL http://site:7347/install/install.sh | LMICE_JOIN='x;id' sh" 2>&1); rc=$?
if [ $rc != 0 ] && printf '%s' "$out" | grep -q 'not a join code' && [ ! -e /home/badcode/.local/bin/lmice ]; then
    line PASS "join bad code" "refused before anything was installed"
else
    line FAIL "join bad code" "exit $rc: $(printf '%s' "$out" | tail -n 1)"
fi

# Nothing in the background: the install line and lmice's first commands
# leave no unit, crontab or process behind.
as tester good 'PATH=$HOME/.local/bin:$PATH; lmice health; lmice guide; lmice attention; lmice schedules' >/out/first-run.log 2>&1
procs=$(find /proc -mindepth 1 -maxdepth 1 -name '[0-9]*' -user tester 2>/dev/null | wc -l)
if [ ! -e /home/tester/.config/systemd ] && [ ! -e /var/spool/cron/crontabs/tester ] && [ "$procs" = 0 ]; then
    line PASS "nothing runs" "no user unit, crontab or process after the install and the first commands"
else
    line FAIL "nothing runs" "units: $(ls /home/tester/.config/systemd/user 2>/dev/null | tr '\n' ' '); processes: $procs"
fi

# The removal. home_left USER: the home's entries, as the account began
# them (/etc/skel), the kept folder and the keys file's .bak left out.
home_left() { (cd "/home/$1" && find . -mindepth 1 | grep -v -e '^\./lmice-removed-' -e '^\./\.ssh/authorized_keys\.bak-' | sort); }
skel=$(cd /etc/skel && find . -mindepth 1 | sort)
joined=$(home_left joiner)
out=$(as joiner standin 'PATH=$HOME/.local/bin:$PATH lmice uninstall -n -o json' 2>&1); rc=$?
printf '%s\n' "$out" >/out/uninstall-plan.json
if [ $rc = 0 ] && printf '%s' "$out" | grep -q '"schema": "linuxmice.uninstall.v1"' && printf '%s' "$out" | grep -q '"what": "lmice-fleet@gui"' &&
    printf '%s' "$out" | grep -q '"what": "~/.local/opt/lmice"' && printf '%s' "$out" | grep -q '"what": "~/.local/bin/lmice"' && [ "$(home_left joiner)" = "$joined" ]; then
    line PASS "uninstall plan" "$(printf '%s' "$out" | grep -c '"kind"') items listed (link, programs, the fleet key, settings kept), nothing changed"
else
    line FAIL "uninstall plan" "exit $rc: $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-200)"
fi
out=$(as joiner standin 'PATH=$HOME/.local/bin:$PATH lmice uninstall -y' 2>&1); rc=$?
printf '%s\n' "$out" >/out/uninstall.log
want=$(printf '%s\n./.ssh\n./.ssh/authorized_keys\n' "$skel" | sort)
kept=$(ls -d /home/joiner/lmice-removed-* 2>/dev/null | head -n 1)
if [ $rc = 0 ] && [ "$(home_left joiner)" = "$want" ] && ! grep -qF "$fleet_key" "$keys" && [ -d "$kept" ] && printf '%s' "$out" | grep -q 'lmice is off this machine'; then
    line PASS "uninstall" "the home as the account began (but for the join's ~/.ssh), the fleet key out, settings kept in ${kept##*/}"
else
    line FAIL "uninstall" "exit $rc; left: $(home_left joiner | tr '\n' ' ' | cut -c1-200)"
fi
out=$(as product good 'curl -fsSL http://site:7347/install/uninstall.sh | sh' 2>&1); rc=$?
printf '%s\n' "$out" >/out/uninstall-line.log
if [ $rc = 0 ] && [ "$(home_left product)" = "$skel" ] && printf '%s' "$out" | grep -q 'removed: ~/.local/opt/widget'; then
    line PASS "uninstall line" "lmice and widget off with the site's line, the home as the account began"
else
    line FAIL "uninstall line" "exit $rc; left: $(home_left product | tr '\n' ' ' | cut -c1-200): $(printf '%s' "$out" | tail -n 1)"
fi
out=$(as product good 'curl -fsSL http://site:7347/install/uninstall.sh | sh' 2>&1); rc=$?
if [ $rc = 0 ] && printf '%s' "$out" | grep -q 'lmice is not on this machine' && [ "$(home_left product)" = "$skel" ]; then
    line PASS "uninstall again" "nothing found, nothing changed"
else
    line FAIL "uninstall again" "exit $rc: $(printf '%s' "$out" | tail -n 1)"
fi
INSIDE

for image in "${images[@]}"; do
    tag=${image//[:.]/-}
    mkdir -p "$work/$tag"
    docker run --rm --name "$run-$tag" --network "$run" -v "$work/inside.sh:/inside.sh:ro" -v "$work/good:/good:ro" -v "$work/$tag:/out" -v "$work/asks:/asks:ro" \
        "$image" sh /inside.sh "$image" "$join_code" "$join_key" >"$work/$tag/checks" 2>"$work/$tag/stderr" || true
    if [[ ! -s $work/$tag/checks ]]; then
        report FAIL "$image" setup "no answer: $(tail -n 1 "$work/$tag/stderr")"
        continue
    fi
    while IFS='|' read -r status check detail; do
        report "$status" "$image" "$check" "$detail"
    done <"$work/$tag/checks"
done

# install.ps1's own logic in PowerShell 7.4 on Linux (tools/install-ps1-check.sh),
# when that image is here already; never pulled, and no network. Three sites,
# each the folder `lmice tools installer build` writes for a windows-x86_64
# build: good (signed with the test key, with fleet.pub), swapped (an
# archive that does not match its checksum) and real (install.ps1 with
# lmice's release key). lmice.exe is a stand-in that answers --version and
# health. Windows PowerShell 5.1 itself is not tested.
pwsh_image=mcr.microsoft.com/powershell:7.4-ubuntu-22.04
if docker image inspect "$pwsh_image" >/dev/null 2>&1; then
    ps_base=http://127.0.0.1:7347/install
    win=lmice-$stamp-windows-x86_64.tar.gz
    mkdir -p "$work/win/bin"
    printf '#!/bin/sh\ncase "$1" in --version) echo "lmice %s" ;; health) echo "stand-in lmice health: ok" ;; esac\n' "$stamp" >"$work/win/bin/lmice.exe"
    chmod 755 "$work/win/bin/lmice.exe"
    # The integrations' data every lmice archive carries, which install.ps1
    # puts beside lmice.exe.
    mkdir -p "$work/win/share/linuxmice/components"
    printf 'id = "example.viewer"\n' >"$work/win/share/linuxmice/components/exampleviewer.toml"
    # render KEY PORT: install.ps1 as lmice tools installer build writes it.
    render() {
        awk -v steps="$repo_root/lmicego/windows-ssh.ps1" '$0 == "@LMICE_SSH_STEPS@" { while ((getline l < steps) > 0) print l; next } { print }' "$repo_root/lmicego/install.ps1" |
            sed -e "s|@LMICE_BASE@|http://127.0.0.1:$2/install|" -e "s|@LMICE_KEY@|$1|" -e "s|@LMICE_CONTROLLER@|homeserver|" \
                -e "s|@LMICE_REACH@|homeserver alex@100.64.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N|" \
                -e "s|@LMICE_PRODUCTS@|widget gadget odd|"
    }
    real_key=$(sed -n "s/^LMICE_KEY='\(.*\)'$/\1/p" "$repo_root/lmicego/install.sh")
    for s in good swapped real join; do
        d=$work/pwsh/$s
        mkdir -p "$d/lmice/$stamp"
        tar -czf "$d/lmice/$stamp/$win" -C "$work/win" .
        (cd "$d/lmice/$stamp" && sha256sum "$win" >"$win.sha256")
        minisign -S -s "$work/test.key" -m "$d/lmice/$stamp/$win.sha256" -t "lmice release $win" -x "$d/lmice/$stamp/$win.sha256.minisig" </dev/null >/dev/null
        printf '%s\nlinux-x86_64\nwindows-x86_64\n' "$stamp" >"$d/lmice/latest"
        printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0 linuxmice-fleet@device\n' >"$d/fleet.pub"
        printf '#!/bin/sh\n' >"$d/install.sh"
    done
    # The products the good site offers: widget with a Windows build, gadget
    # with a Linux one only, odd signed with another key.
    product "$work/pwsh/good" widget "$work/test.key" windows-x86_64 widget.exe
    product "$work/pwsh/good" gadget "$work/test.key"
    product "$work/pwsh/good" odd "$work/other.key" windows-x86_64 odd.exe
    render "$test_key" 7347 >"$work/pwsh/good/install.ps1"
    render "$test_key" 7348 >"$work/pwsh/swapped/install.ps1"
    printf 'swapped' | gzip >"$work/pwsh/swapped/lmice/$stamp/$win"
    render "$real_key" 7349 >"$work/pwsh/real/install.ps1"
    # The join site: micedale on 7350, the stand-in in front of it on 7351,
    # the address install.ps1 is built with.
    render "$test_key" 7351 >"$work/pwsh/join/install.ps1"
    # The host's minisign and what it loads, read-only, for the signature.
    mounts=()
    if [ -x /usr/bin/minisign ]; then
        mounts+=(-v /usr/bin/minisign:/hostbin/minisign:ro)
        for lib in ld-linux-x86-64.so.2 libc.so.6 libsodium.so.23; do
            [ -e "/lib/x86_64-linux-gnu/$lib" ] && mounts+=(-v "/lib/x86_64-linux-gnu/$lib:/hostlib/$lib:ro")
        done
    fi
    docker run --rm --name "$run-pwsh" --network none -v "$work/pwsh:/sites:ro" -v "$work/micedale:/micedale:ro" "${mounts[@]}" \
        -v "$repo_root/lmicego/space-windows.ps1:/space-windows.ps1:ro" -v "$repo_root/tools/install-ps1-check.sh:/check.sh:ro" -v "$work/standin:/standin:ro" "$pwsh_image" sh /check.sh /sites /micedale /standin "$join_code" "$taken_code" >"$work/pwsh.checks" 2>"$work/pwsh.stderr" || true
    [[ -s $work/pwsh.checks ]] || report FAIL pwsh-7.4 setup "no answer: $(tail -n 1 "$work/pwsh.stderr")"
    while IFS='|' read -r status check detail; do
        [[ $status == SKIP ]] && { printf '%-4s %-13s %-16s %s\n' SKIP pwsh-7.4 "$check" "$detail"; continue; }
        report "$status" pwsh-7.4 "$check" "$detail"
    done <"$work/pwsh.checks"
else
    echo "skip pwsh-7.4: $pwsh_image is not on this machine (install.ps1 is then checked by its unit tests only)"
fi
exit "$failed"
