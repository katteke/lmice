#!/usr/bin/env bash
# The stranger's install (ADR 0106: the gate of every milestone and of v1):
# build the .deb packages, install them in clean Debian 13 and Ubuntu 24.04
# containers, two per distribution so one can join the other, and run the
# first hour there as an ordinary user. One line per check; the owner's names
# are a separate check at the end of each distribution.
#
#   tools/install-test.sh                  build on this machine, test both
#   tools/install-test.sh ubuntu:24.04     one distribution
#   tools/install-test.sh --debs DIR       test packages built before
#   tools/install-test.sh --from-source    build inside a clean container of
#                                          each distribution with the commands
#                                          of docs/install.md (slower)
#
# Exit 0 when every check passed, 4 when only the names check found the
# owner's names, 1 when a first-hour check failed, 2 on a usage error.
# Needs docker. The containers run with --rm on a network of their own and
# are removed at the end; each run's output stays in the printed folder.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
images=()
debs=""
from_source=0
while (($#)); do
    case $1 in
        --debs) debs=$(cd -- "${2:?--debs needs a folder}" && pwd -P); shift 2 ;;
        --from-source) from_source=1; shift ;;
        -h | --help) sed -n '2,18s/^# \{0,1\}//p' "$0"; exit 0 ;;
        -*) echo "unknown argument: $1" >&2; exit 2 ;;
        *) images+=("$1"); shift ;;
    esac
done
((${#images[@]})) || images=(debian:13 ubuntu:24.04)
command -v docker >/dev/null || { echo "install-test needs docker" >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/lmice-install-test.XXXXXX")
run=lmice-test-$$
failed=0
names_found=0
cleanup() {
    docker ps -aq --filter "name=^$run-" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker network ls -q --filter "name=^$run-" | xargs -r docker network rm >/dev/null 2>&1 || true
}
trap cleanup EXIT

# The owner's devices, companies, people and home folder: what a stranger's
# install must not show (help, guide, MCP and GUI text, ADR 0106). They are
# the owner's, never in this repository: owner-words.txt in the fleet folder,
# or after lmice config move its counts in lmice's state, the list the
# release check counts (lmicego/cmd/owner-words), one `WORD = COUNT` per line
# and `#` comment lines; matched as whole words.
owner_words=${LMICE_FLEET:-$HOME/.config/linuxmice/fleet}/owner-words.txt
if [[ ! -f $owner_words && -z ${LMICE_FLEET:-} ]]; then
    owner_words=${XDG_STATE_HOME:-$HOME/.local/state}/linuxmice/owner-words-counts.txt
fi
if [[ -f $owner_words ]]; then
    { grep -v '^[[:space:]]*#' "$owner_words" || true; } |
        sed -E 's/[[:space:]]*=[^=]*$//; s/^[[:space:]]+//; s/[[:space:]]+$//; /^$/d' > "$work/owner-words"
else
    echo "no owner words at $owner_words: the names check is skipped"
fi

# One line per check: PASS or FAIL, the distribution, the check, and on a
# failure the last line of what it printed. $log holds the full output.
report() { # STATUS IMAGE CHECK DETAIL
    printf '%-4s %-13s %-22s %s\n' "$1" "$2" "$3" "$4"
    [[ $1 == PASS ]] || failed=1
}

# check IMAGE NODE CHECK 'shell' [PATTERN...]: passes when the shell exits 0
# and its output matches every PATTERN (grep -E). It runs as the user
# tester with what a login sets (HOME, USER, LOGNAME).
check() {
    local image=$1 node=$2 name=$3 script=$4 log="$work/${1//[:\/]/-}/$3.log"
    shift 4
    local started=$SECONDS status=0 pattern
    timeout 600 docker exec -u tester -e HOME=/home/tester -e USER=tester -e LOGNAME=tester \
        -w /home/tester "$node" sh -c "$script" > "$log" 2>&1 || status=$?
    for pattern in "$@"; do
        if [[ $status == 0 ]] && ! grep -qE "$pattern" "$log"; then status="ok, but no line matches $pattern"; fi
    done
    if [[ $status == 0 ]]; then
        report PASS "$image" "$name" "$((SECONDS - started)) s"
    else
        report FAIL "$image" "$name" "exit $status: $(grep -v '^[[:space:]]*$' "$log" | tail -n 1 | cut -c1-100)"
    fi
}

# The build commands of docs/install.md, for one distribution, run as root
# in a clean container of it; the packages land in /out. Keep them equal.
from_source_script() {
    local go_package=golang-go go_path=""
    if [[ $1 == ubuntu:24.04 ]]; then go_package=golang-1.24-go go_path='export PATH="/usr/lib/go-1.24/bin:$PATH"'; fi
    cat <<SCRIPT
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq build-essential ca-certificates curl git $go_package >/dev/null
$go_path
git clone -q /linuxmice.bundle linuxmice && cd linuxmice
packaging/debian/build-debs.sh --build --output-dir /out linuxmice-cli linuxmice-gui
chown -R $(id -u):$(id -g) /out
SCRIPT
}

if ((!from_source)) && [[ -z $debs ]]; then
    echo "building the packages: packaging/debian/build-debs.sh --build linuxmice-cli linuxmice-gui"
    debs="$work/debs"
    "$repo_root/packaging/debian/build-debs.sh" --build --output-dir "$debs" \
        linuxmice-cli linuxmice-gui > "$work/build.log" 2>&1 ||
        { echo "the package build failed: $work/build.log" >&2; exit 1; }
fi

for image in "${images[@]}"; do
    tag=${image//[:\/]/-}
    mkdir -p "$work/$tag"
    docker pull -q "$image" >/dev/null
    echo "image $image: $(docker image ls "$image" --format '{{.Size}}') on disk, $(($(docker image inspect -f '{{.Size}}' "$image") / 1000000)) MB to download"
    image_debs=$debs
    if ((from_source)); then
        image_debs="$work/$tag/debs"
        mkdir -p "$image_debs"
        # The tree to clone: this checkout's HEAD, or, in a copy without git
        # history (the public export as a stranger has it), the files as
        # they are, committed once into a repository of the test's own.
        if [[ ! -f $work/linuxmice.bundle ]]; then
            if git -C "$repo_root" rev-parse -q --verify HEAD >/dev/null 2>&1 &&
                [[ $(git -C "$repo_root" rev-parse --show-toplevel) == "$repo_root" ]]; then
                git -C "$repo_root" bundle create -q "$work/linuxmice.bundle" HEAD
            else
                tar -C "$repo_root" --exclude=./target --exclude=./dist -cf - . | (mkdir -p "$work/tree" && tar -C "$work/tree" -xf -)
                git -C "$work/tree" init -q
                git -C "$work/tree" add -A
                git -C "$work/tree" -c user.name=install-test -c user.email=install-test@localhost commit -qm tree
                git -C "$work/tree" bundle create -q "$work/linuxmice.bundle" HEAD
            fi
        fi
        started=$SECONDS
        if docker run --rm --name "$run-$tag-build" --memory "${LMICE_TEST_MEMORY:-4g}" \
            --memory-swap "${LMICE_TEST_MEMORY:-4g}" -v "$work/linuxmice.bundle:/linuxmice.bundle:ro" \
            -v "$image_debs:/out" -w /root "$image" bash -c "$(from_source_script "$image")" \
            > "$work/$tag/build.log" 2>&1; then
            report PASS "$image" build-from-source "$((SECONDS - started)) s"
        else
            report FAIL "$image" build-from-source "$(tail -n 1 "$work/$tag/build.log" | cut -c1-120)"
            continue
        fi
    fi

    docker network create "$run-$tag" >/dev/null
    alpha="$run-$tag-alpha" beta="$run-$tag-beta"
    for node in alpha beta; do
        docker run -d --rm --name "$run-$tag-$node" --hostname "$node" --network "$run-$tag" \
            -v "$image_debs:/debs:ro" "$image" sleep infinity >/dev/null
    done
    # As a stranger would: the packages with what they depend on, a user,
    # and an SSH server so the other machine can be joined.
    started=$SECONDS
    install_ok=1
    for node in "$alpha" "$beta"; do
        docker exec -e DEBIAN_FRONTEND=noninteractive "$node" sh -c '
            set -e
            apt-get update -qq
            apt-get install -y -qq /debs/linuxmice-cli_*.deb /debs/linuxmice-gui_*.deb openssh-server
            useradd -m -s /bin/bash -p "*" tester
            ssh-keygen -A >/dev/null; mkdir -p /run/sshd; /usr/sbin/sshd' \
            >> "$work/$tag/install.log" 2>&1 || install_ok=0
    done
    if ((install_ok)); then
        report PASS "$image" install "$((SECONDS - started)) s, $(du -k "$image_debs"/linuxmice-cli_*.deb "$image_debs"/linuxmice-gui_*.deb | awk '{k += $1} END {print int(k / 1024)}') MB of packages"
    else
        report FAIL "$image" install "$(tail -n 1 "$work/$tag/install.log" | cut -c1-120)"
        continue
    fi

    # Pure Go lmice (ADR 0132): lmice is the Go binary, lmice-go a link to it.
    check "$image" "$alpha" front-door-layout \
        'test "$(readlink /usr/bin/lmice-go)" = lmice && lmice-go commands -o json >/dev/null && echo layout-ok' '^layout-ok$'
    check "$image" "$alpha" version 'lmice --version && lmice-go version && micedale version' \
        '^lmice [0-9]{4}\.[0-9]{2}\.[0-9]{2}-' '^committed [0-9]+$'
    # The guide lists tasks, commands, and integration words in one list.
    # Modules handle plans and approval.
    check "$image" "$alpha" guide 'lmice guide' 'lmice tools roll NAME' 'lmice hold -d D --until'
    check "$image" "$alpha" front-door-go \
        'f=$(mktemp -d) && printf "[fleet]\nname = \"t\"\n\n[[device]]\nname = \"alpha\"\n" > "$f/t.toml" && LMICE_FLEET=$f lmice fleet file -o json' \
        '"schema_version": "linuxmice.fleet.file.v1"' '"name": "alpha"'
    check "$image" "$alpha" front-door-flows 'lmice -o json flows' '"schema_version": "linuxmice.flows.v1"'
    check "$image" "$alpha" front-door-plan 'lmice modules on vault -n' 'dry run, would: Switch module vault on here'
    check "$image" "$alpha" front-door-approval \
        'lmice modules on vault </dev/null; test $? -eq 3' 'needs approval: Switch module vault on here'
    check "$image" "$alpha" front-door-unknown \
        'lmice nosuchcommand; test $? -eq 2' 'unknown command "nosuchcommand"'
    check "$image" "$alpha" help 'lmice --help'
    # What an agent's MCP client reads first: the handshake and the tools.
    check "$image" "$alpha" mcp-tools "printf '%s\n' \
        '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"install-test\",\"version\":\"1\"}}}' \
        '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}' \
        '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}' | lmice mcp" '"tools":\['
    check "$image" "$alpha" describe 'lmice describe'
    check "$image" "$alpha" health 'lmice health'
    check "$image" "$alpha" attention 'lmice attention'
    # The first join cannot sign in yet: its message must name LinuxMice's
    # own key. The test then authorizes that key on beta, as ssh-copy-id
    # would after a password, and joins again.
    check "$image" "$alpha" join-explains-key \
        'lmice fleet join beta --target tester@beta -y; test $? -ne 0' 'ssh-copy-id -i .*id_ed25519.pub'
    docker exec "$alpha" cat /home/tester/.local/state/linuxmice/fleet/id_ed25519.pub 2>/dev/null |
        docker exec -i "$beta" sh -c 'install -d -m 700 -o tester -g tester /home/tester/.ssh
            cat >> /home/tester/.ssh/authorized_keys
            chown tester:tester /home/tester/.ssh/authorized_keys; chmod 600 /home/tester/.ssh/authorized_keys' || true
    # The join keeps beta's packaged lmice (no second copy in ~/.local/bin)
    # and does not call this machine unreachable: it is not a peer of itself.
    check "$image" "$alpha" fleet-join 'lmice fleet join beta --target tester@beta -y' 'Verdict: READY' \
        'lmice: a working lmice is at /usr/bin/lmice; left as is' \
        "mesh: beta has the fleet's keys; this device \\(alpha\\) reaches it with its own key"
    check "$image" "$beta" no-second-lmice \
        'test ! -e "$HOME/.local/bin/lmice" && test ! -e "$HOME/.local/bin/lmice-go" && command -v lmice' '^/usr/bin/lmice$'
    # A remote probe runs the machine's own lmice-go, the package's /usr/bin one.
    check "$image" "$alpha" remote-go-probe 'lmice health -d beta -o json' '"probe": "go"' '"lmice": "[0-9]'
    check "$image" "$alpha" health-fleet 'lmice health --fleet' '^alpha: ' '^beta: '
    # Inventory is a module, off on a fresh install (docs/install.md): the
    # first use names the switch, and the switch turns it on.
    check "$image" "$alpha" inventory-off \
        'lmice inventory; test $? -ne 0' 'lmice modules on inventory'
    check "$image" "$alpha" inventory-on 'lmice modules on inventory -y'
    check "$image" "$alpha" inventory-compare 'lmice inventory compare alpha beta'
    check "$image" "$alpha" fleet-exec 'lmice fleet exec beta -y -- true'
    # A device whose data stays on it (ADR 0120): alpha's fleet file marks
    # beta data = "local". A copy off it and a sync with it are refused with
    # the setting named and nothing copied; it still answers health,
    # inventory (without its repositories) and describe.
    check "$image" "$alpha" data-local-marked \
        'mkdir -p "$HOME/.config/linuxmice/fleet" && printf "[fleet]\nname = \"test\"\n\n[[device]]\nname = \"beta\"\ndata = \"local\"\n" > "$HOME/.config/linuxmice/fleet/test.toml" && lmice fleet file' \
        'data = "local": its data stays on it'
    check "$image" "$alpha" data-refuses-fetch \
        'lmice fleet fetch /etc/hostname "$HOME/from-beta" -d beta; s=$?; test "$s" -eq 1 && test ! -e "$HOME/from-beta"' \
        'beta keeps its data on it \(data = "local" in the fleet file\): `lmice fleet fetch`'
    # A module that is off is refused before the data boundary (lmice-go):
    # sync's module is switched on so the boundary itself answers.
    check "$image" "$alpha" data-refuses-sync \
        'lmice modules on workspace -y >/dev/null; lmice sync -d beta -y; test $? -eq 1' 'beta keeps its data on it .*`lmice sync`'
    check "$image" "$alpha" data-still-health 'lmice health -d beta -o json' '"device": "beta"'
    check "$image" "$alpha" data-still-inventory 'lmice inventory -d beta -o json' \
        '"device": "beta"' 'its repositories are left out'
    check "$image" "$alpha" data-describe 'lmice describe -d beta' 'data: stays on it'
    check "$image" "$alpha" data-guide 'lmice guide' 'Data on beta stays there'
    # The device carries its own boundary (ADR 0120): Attention warns while
    # beta has no mark, `fleet apply` writes it (mode 0600, no fleet file
    # there), and beta then refuses sync and fetch typed on itself.
    check "$image" "$alpha" data-mark-missing 'lmice attention -o json' '"data:beta:mark-missing"'
    check "$image" "$alpha" data-mark-written 'lmice fleet apply -d beta -y' 'carries its data boundary now'
    check "$image" "$beta" data-mark-on-device \
        'f="$HOME/.config/linuxmice/data.toml"; grep -qx "data = \"local\"" "$f" && test "$(stat -c %a "$f")" = 600 && test ! -e "$HOME/.config/linuxmice/fleet" && echo marked-without-fleet-file' \
        '^marked-without-fleet-file$'
    check "$image" "$beta" data-local-refuses-sync \
        'lmice modules on workspace -y >/dev/null; lmice sync -d alpha -y; test $? -eq 1' \
        'beta keeps its data on it \(data = "local" in this device.s ~/.config/linuxmice/data.toml\)'
    check "$image" "$beta" data-local-refuses-fetch \
        'lmice fleet fetch /etc/hostname "$HOME/from-alpha" -d alpha; s=$?; test "$s" -eq 1 && test ! -e "$HOME/from-alpha"' \
        'beta keeps its data on it .*`lmice fleet fetch`'
    # A data-local device: fleet exec is off for it; a copy onto
    # it shows its exact plan and needs a yes (exit 3 without one); its own
    # vault answers there.
    check "$image" "$alpha" data-refuses-exec \
        'lmice fleet exec beta -- true; test $? -eq 1' 'runs any command there'
    check "$image" "$alpha" data-send-planned \
        'lmice fleet send /etc/os-release "~/from-alpha" -d beta -n; lmice fleet send /etc/os-release "~/from-alpha" -d beta; test $? -eq 3' \
        'Copy onto beta:~/from-alpha' 'os-release'
    check "$image" "$alpha" data-send-approved \
        'lmice fleet send /etc/os-release "~/from-alpha" -d beta -y' 'copied .* to beta:~/from-alpha'
    check "$image" "$alpha" data-copy-plan \
        'lmice files copy /etc/hostname beta:~/Downloads -n -o json' \
        '"schema_version": "linuxmice.copy.plan.v1"' '"to_path": "~/Downloads/hostname"'
    check "$image" "$alpha" data-copy-approved \
        'lmice files copy /etc/hostname beta:~/Downloads -y -o json' '"copied": true'
    check "$image" "$beta" data-copies-arrived \
        'test -f "$HOME/from-alpha" && test -f "$HOME/Downloads/hostname" && echo arrived' '^arrived$'
    check "$image" "$beta" data-own-vault \
        'lmice modules on vault -y >/dev/null; out=$(lmice vault 2>&1); echo "$out"; ! echo "$out" | grep -q "keeps its data on it"' \
        'vault'
    # A change made by hand, recorded as docs/install.md says: without the
    # fleet folder, tweaks still reads the machine and note names the one
    # command that makes the folder; after it, the note is kept and shown.
    check "$image" "$beta" tweaks-without-folder 'lmice tweaks' '^beta: '
    check "$image" "$beta" tweak-needs-folder \
        'lmice tweaks note motd -d beta --what "A welcome line" --path /etc/motd -y; test $? -eq 1' \
        'lmice fleet standalone --local -y'
    check "$image" "$beta" fleet-standalone 'lmice fleet standalone --local -y' 'is a fleet of its own'
    check "$image" "$beta" tweak-noted \
        'lmice tweaks note motd -d beta --what "A welcome line" --why "A login shows the machine" --path /etc/motd -y && lmice tweaks' \
        'noted in .*tweaks/beta.toml' 'motd: A welcome line'
    # The GUI on the container's own network, as on a LAN without Tailscale
    # (docs/install.md): its sign-in page answers here and from beta, and a
    # view without signing in is refused.
    docker exec -d -u tester -e HOME=/home/tester -e USER=tester -e MICEDALE_LISTEN=0.0.0.0:7347 \
        "$alpha" micedale serve
    check "$image" "$alpha" micedale-signin \
        'for i in 1 2 3 4 5 6 7 8 9 10; do curl -fsS http://127.0.0.1:7347/healthz >/dev/null 2>&1 && break; sleep 1; done; curl -fsS http://127.0.0.1:7347/signin' \
        '<title>([^<]* · )?Sign in to lmice</title>'
    check "$image" "$beta" micedale-from-lan \
        'curl -fsS http://alpha:7347/signin >/dev/null && curl -s -o /dev/null -w "%{http_code}\n" http://alpha:7347/v1/linuxmice/health' \
        '^401$'

    # The owner's names in anything the first hour printed.
    if [[ ! -f $work/owner-words ]]; then
        printf '%-4s %-13s %-22s %s\n' SKIP "$image" owner-names "no owner words at $owner_words"
    elif grep -inwF -f "$work/owner-words" "$work/$tag"/*.log --exclude=install.log --exclude=build.log \
        > "$work/$tag/names.txt"; then
        names_found=1
        printf '%-4s %-13s %-22s %s\n' NAME "$image" owner-names \
            "$(wc -l < "$work/$tag/names.txt") lines name the owner ($(cut -d: -f1 "$work/$tag/names.txt" | sort -u | xargs -n1 basename | sed 's/\.log$//' | paste -sd, -)); see names.txt"
    else
        printf '%-4s %-13s %-22s %s\n' PASS "$image" owner-names "none in any output"
    fi
    docker rm -f "$alpha" "$beta" >/dev/null 2>&1 || true
    docker network rm "$run-$tag" >/dev/null 2>&1 || true
done

echo "output: $work"
if ((failed)); then exit 1; fi
if ((names_found)); then exit 4; fi
echo "every check passed"
