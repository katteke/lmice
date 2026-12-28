# lmice ssh: the SSH servers on this machine and in its running containers,
# read-only. lmice-go puts ssh-server.sh into SERVER above this line and runs
# this as root where sudo lets in without a password ($1 = root: sshd -T
# needs the host keys), as the account with sshd -T's answer in the file $2
# where the probe service's snapshot has it ($1 = snapshot, ADR 0123 part a;
# without $2 sshd -T did not answer), else as the account ($1 = account),
# which then reads only the config files it may. A container is read when
# one of its processes is sshd: ssh-server.sh runs inside it (docker exec, as
# the container's own user), as `lmice inventory runtimes` reads containers;
# from the snapshot, Docker goes through sudo -n only where this account may
# not ask it, as lmice services does.
#
# Output, one per line (fields split by |), besides ssh-server.sh's:
#   ssh_as=root|snapshot|account
#   ssh_containers=no-access            docker is here and would not answer
#   ssh_container_unread=NAME|WHY       a container with sshd that was not read
#   ssh_publish=container NAME|PORT/PROTO|HOSTADDRESS:HOSTPORT
LC_ALL=C
export LC_ALL
echo "ssh_as=${1:-account}"
sh -c "$SERVER" sh host ${2:+"$2"}
if command -v docker >/dev/null 2>&1; then
  d=docker
  if ! docker ps -q >/dev/null 2>&1; then
    d=
    [ "${1:-}" = snapshot ] && sudo -n docker ps -q >/dev/null 2>&1 </dev/null && d="sudo -n docker"
  fi
  if [ -z "$d" ]; then
    echo "ssh_containers=no-access"
  else
    for c in $($d ps --format '{{.Names}}' 2>/dev/null </dev/null); do
      $d top "$c" -eo pid,comm 2>/dev/null </dev/null | awk 'NR > 1 && $2 == "sshd" { f = 1 } END { exit !f }' || continue
      $d exec "$c" sh -c "$SERVER" sh "container $c" 2>/dev/null </dev/null ||
        echo "ssh_container_unread=$c|docker exec could not run sh in it"
      $d port "$c" 2>/dev/null </dev/null | awk -v w="container $c" 'NF >= 3 { print "ssh_publish=" w "|" $1 "|" $3 }'
    done
  fi
fi
true
