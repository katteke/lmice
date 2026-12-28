#!/usr/bin/env bash
# lmice-root end to end (ADR 0108 phase 1): build it, install it in a clean
# Debian 13 container the way `lmice root install` does (lmiceroot/install.sh
# as root), then run every verb as the account it names and prove that the
# account, and one it does not name, can run nothing else as root through
# it. One line per check; exit 0 when every check passed, 1 when one failed,
# 2 on a usage error.
#
#   tools/root-test.sh               debian:13
#   tools/root-test.sh ubuntu:24.04  another base
#
# Needs docker and go. The container runs systemd (so restart, updates,
# harden's boot unit and nginx are the real ones), privileged so systemd and
# nft work inside it, on its own network namespace; it and its image are
# removed at the end, the output stays in the printed folder.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
base=${1:-debian:13}
[[ $base =~ ^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+$ ]] || { echo "usage: tools/root-test.sh [IMAGE:TAG]" >&2; exit 2; }
command -v docker >/dev/null || { echo "root-test needs docker" >&2; exit 2; }
command -v go >/dev/null || { echo "root-test needs go" >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/lmice-root-test.XXXXXX")
name=lmice-root-test-$$
image=lmice-root-test:$$
failed=0
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker rmi "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "output: $work"
mkdir -p "$work/in"
(cd "$repo_root/lmicego" && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.Version=root-test" -o "$work/in/lmice-root" ./cmd/lmice-root)
cp "$repo_root/lmicego/lmiceroot/install.sh" "$repo_root/lmicego/lmiceroot/caller.sh" "$work/in/"

# A clean base with systemd as its first process and the programs the
# verbs run; nginx is not there, so https apply installs it as on a new
# machine.
docker build -q -t "$image" - >"$work/build.log" 2>&1 <<EOF
FROM $base
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus sudo nftables iptables iproute2 procps util-linux dmidecode openssl ca-certificates curl ufw tar && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
docker run -d --name "$name" --hostname box --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v "$work/in:/in:ro" "$image" >/dev/null
for _ in $(seq 60); do
    state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
    [[ $state == running || $state == degraded ]] && break
    sleep 1
done

report() { # STATUS CHECK DETAIL
    printf '%-4s %-40s %s\n' "$1" "$2" "$3"
    [[ $1 == PASS ]] || failed=1
}

# as USER CHECK 'shell' [PATTERN...]: passes when the shell exits 0 and its
# output matches every PATTERN (grep -E).
as() {
    local user=$1 check=$2 script=$3 log="$work/${2//[^A-Za-z0-9_-]/_}.log" status=0 pattern
    shift 3
    docker exec -u "$user" -w / "$name" sh -c "$script" >"$log" 2>&1 || status=$?
    for pattern in "$@"; do
        if [[ $status == 0 ]] && ! grep -qE -- "$pattern" "$log"; then status="ok, but no line matches $pattern"; fi
    done
    if [[ $status == 0 ]]; then report PASS "$check" ""; else report FAIL "$check" "exit $status: $(grep -v '^[[:space:]]*$' "$log" | tail -n 1 | cut -c1-90)"; fi
}

# refused USER CHECK 'shell' CODE: passes when the shell exits with CODE
# (lmice-root's 2, sudo's 1) and nothing ran as root.
refused() {
    local user=$1 check=$2 script=$3 want=$4 log="$work/${2//[^A-Za-z0-9_-]/_}.log" status=0
    docker exec -u "$user" -w / "$name" sh -c "$script" >"$log" 2>&1 || status=$?
    if [[ $status == "$want" ]] && ! docker exec "$name" test -e /tmp/pwned; then report PASS "$check" "refused, exit $status"; else report FAIL "$check" "exit $status, want $want: $(tail -n 1 "$log" | cut -c1-90)"; fi
}

R=/usr/libexec/linuxmice/lmice-root
S="sudo -n $R"

# --- install, as lmice root install runs it (as root), and twice
as root "accounts" 'useradd -m -s /bin/bash tester && useradd -m -s /bin/bash other && echo ok' ok
as root "install" "sh /in/install.sh /in/lmice-root tester" "installed=$R" "for=tester"
as root "install is root's" "stat -c '%U %a' $R /usr/libexec/linuxmice; stat -c '%U %a' /etc/sudoers.d/linuxmice-root" "^root 755" "^root 440"
as root "the rule names only it" "grep -v '^#' /etc/sudoers.d/linuxmice-root" "^tester ALL=\\(root\\) NOPASSWD: $R\$"
as root "install twice changes nothing" "sh /in/install.sh /in/lmice-root tester >/dev/null && ls /usr/libexec/linuxmice /etc/sudoers.d | grep -c bak- || true" "^0\$"

# --- every verb, as the account the rule names
as tester "check" "$S check" "^lmice-root root-test" "restart UNIT"
as tester "version (no root)" "$R version" "^lmice-root root-test"
as tester "caller.sh sees the helper" ". /in/caller.sh; echo lmr=\$lmr" "^lmr=helper"
as other "caller.sh without it" ". /in/caller.sh; echo lmr=\$lmr" "^lmr=\$"
as tester "listeners" "$S listeners"
as tester "listeners --mptcp" "$S listeners --mptcp"
as tester "firewall ufw" "$S firewall ufw" "Status: inactive"
as tester "firewall ufw-rules" "$S firewall ufw-rules" "Status"
as tester "firewall ufw-added" "$S firewall ufw-added" "Added user rules|no rules"
as tester "firewall nft-tables" "$S firewall nft-tables"
as tester "firewall nft-ruleset" "$S firewall nft-ruleset"
as tester "firewall iptables" "$S firewall iptables" "^-P INPUT"
as tester "firewall ip6tables INPUT" "$S firewall ip6tables INPUT" "^-P INPUT"
as tester "firewall ip6tables-nat" "$S firewall ip6tables-nat" "^-P PREROUTING"
as tester "memory-slots" "$S memory-slots; true"
as tester "cpu-watts" "$S cpu-watts"
as tester "harden status" "$S harden status" "^options=(off|on)"
as tester "harden apply" "$S harden apply" "^applied=yes"
as tester "harden took" "$S firewall nft-table ip lmice_harden && systemctl is-enabled lmice-harden.service && cat /proc/sys/net/mptcp/enabled" "hdrlength (gt|>) 5" "^enabled" "^0"
as tester "harden status after" "$S harden status" "^options=on" "^dropped=[0-9]+"
as tester "harden off" "$S harden off && ls /etc/linuxmice" "^off=yes" "harden.nft.bak-"
as root "a service to restart" "for u in lmtest lmstopped; do printf '[Service]\nExecStart=/bin/sleep infinity\n' > /etc/systemd/system/\$u.service; done && systemctl daemon-reload && systemctl start lmtest && echo ok" ok
as tester "restart" "$S restart lmtest" "^restarted=lmtest.service"
refused tester "restart a stopped unit" "$S restart lmstopped" 2
refused tester "restart a target" "$S restart reboot.target" 2
refused tester "restart systemd's own" "$S restart systemd-journald" 2
refused tester "restart dbus" "$S restart dbus" 2
refused tester "restart an option" "$S restart --help" 2
refused tester "restart with a shell word" "$S restart 'x;touch /tmp/pwned'" 2
# A bundle as lmice https apply sends it: the CA's and the device's own
# certificate made by the account, the sites as a list.
as tester "https bundle" 'set -e; d=$(mktemp -d); cd "$d"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 30 -subj /CN=ca -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj /CN=box.fleet.internal 2>/dev/null
printf "subjectAltName=DNS:box.fleet.internal,IP:127.0.0.1\n" > ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out server.crt 2>/dev/null
printf "DNS:box.fleet.internal,IP:127.0.0.1" > san
printf "host box.fleet.internal\nsite web 8443 http://127.0.0.1:8080 16\n" > sites
tar -cf /tmp/bundle.tar sites ca.crt server.key server.crt san; echo ok' ok
as tester "https apply (installs nginx)" "$S https apply < /tmp/bundle.tar" "^installed=nginx" "^issued=box.fleet.internal" "^applied=2"
as tester "nginx serves the site" "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/; echo" "^502"
as tester "https files" "stat -c '%n %U %a' /etc/lmice/tls/server.key /etc/lmice/tls/server.crt /etc/nginx/conf.d/lmice-web.conf" "server.key root 600" "lmice-web.conf root 644"
as tester "https apply again" "$S https apply < /tmp/bundle.tar" "^applied=2"
refused tester "https with nginx text" 'd=$(mktemp -d); printf "server { access_log /tmp/pwned; }\n" > "$d/lmice-x.conf"; tar -cf - -C "$d" lmice-x.conf | '"$S"' https apply' 2
refused tester "https to a public upstream" 'd=$(mktemp -d); tar -xf /tmp/bundle.tar -C "$d"; printf "host box.fleet.internal\nsite web 8443 http://8.8.8.8:80 16\n" > "$d/sites"; tar -cf - -C "$d" sites ca.crt | '"$S"' https apply' 2
as tester "updates" "$S updates" "^started=lmice-update"
as tester "updates finish" 'for i in $(seq 300); do systemctl is-active -q lmice-update || break; sleep 1; done; systemctl show lmice-update -p Result --value 2>/dev/null; echo done' "done"
refused tester "wsl-interop off WSL" "$S wsl-interop" 1
as tester "facts" "$S facts" "^access	user	tester	" "^access	sudoers	linuxmice-root	tester	1	1" "^network	ufw_status	inactive"

# --- a link in one's own home reads as that account, never as root
as tester "plant links and a pipe" 'mkdir -p ~/.ssh ~/.local/bin && ln -sf /etc/shadow ~/.ssh/authorized_keys && ln -sf /etc/shadow ~/.bashrc && ln -sf /etc/sudoers ~/.local/bin/x && rm -f ~/.profile && mkfifo ~/.profile && echo ok' ok
as tester "facts read links as the account" "$S facts | grep -E '^(access	user	tester|custom	(shell|user_program)	tester)'" "^access	user	tester	[0-9]+	bash	0	"
refused tester "no shadow line in facts" "$S facts | grep -q 'root:' && exit 0 || exit 9" 9

# --- the change log: every change, chained, root's
as tester "change log" "cat /var/log/linuxmice/root.jsonl" '"action":"root.harden.apply"' '"action":"root.restart"' '"action":"root.https.apply"' '"action":"root.updates"' '"user":"tester"'
as tester "change log chain" 'prev=; n=0; while IFS= read -r line; do if [ -n "$prev" ]; then want=$(printf "%s" "$prev" | sha256sum | cut -c1-16); printf "%s" "$line" | grep -q "\"prev\":\"$want\"" || { echo "broken at $n"; exit 1; }; fi; prev=$line; n=$((n+1)); done < /var/log/linuxmice/root.jsonl; echo "chain of $n"' "^chain of [0-9]+"
refused tester "the log is root's" "echo x >> /var/log/linuxmice/root.jsonl" 2

# --- nothing else as root through it
refused tester "sudo a shell" "sudo -n /bin/sh -c 'touch /tmp/pwned'" 1
refused tester "sudo another program" "sudo -n /usr/bin/id" 1
refused tester "sudo with environment" "sudo -n LD_PRELOAD=/tmp/x.so $R check" 1
refused tester "sudo keeping the environment" "sudo -n -E $R check" 1
refused tester "sudo as another account" "sudo -n -u other $R check" 1
refused tester "sudo a copy elsewhere" "cp $R /tmp/lmice-root && sudo -n /tmp/lmice-root check" 1
refused tester "replace the binary" "cp /bin/sh $R" 1
refused tester "a verb that runs commands" "$S sh -c 'touch /tmp/pwned'" 2
refused tester "an option where a chain goes" "$S firewall iptables -F" 2
refused tester "a path where a family goes" "$S firewall nft-table /tmp/x y" 2
refused other "an account the rule does not name" "sudo -n $R check" 1

echo
if ((failed)); then echo "lmice-root test: a check failed (output in $work)"; exit 1; fi
echo "lmice-root test: every check passed ($base)"
