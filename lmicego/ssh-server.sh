# lmice ssh: one SSH server's settings, read-only (POSIX sh, BusyBox too: it
# also runs inside containers). $1 says where it runs: host, or container
# NAME; $2, for host, a file with sshd -T's answer (below). As root it reads
# `sshd -T`, the settings sshd itself would use; as another account sshd -T
# cannot load the host keys, so only the config files are read, as far as
# this account may. Either way the config files'
# setting lines are printed, so lmice can say which file sets a value. No
# key and no file other than sshd's config leaves the machine.
#
# Output, one per line (fields split by |):
#   ssh_none=WHERE                      no sshd here
#   ssh_server=WHERE|BINARY|VERSION|INTERPRETER (the binary's ELF interpreter:
#                                       ld-linux is glibc, ld-musl is musl)
#   ssh_unit=WHERE|UNIT                 the systemd unit that runs it (host)
#   ssh_t=WHERE|KEYWORD|VALUE           sshd -T, the effective settings
#   ssh_t_error=WHERE|WHY               why sshd -T did not answer
#   ssh_conf=WHERE|FILE|LINE|TEXT       a setting line of a config file
#   ssh_include=WHERE|FILE|LINE|READ    a file an Include line reads, in order
#   ssh_unread=WHERE|FILE               a config file this account cannot read
W=${1:-host}
LC_ALL=C
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
export LC_ALL PATH
bin=$(command -v sshd 2>/dev/null)
if [ -z "$bin" ]; then
  echo "ssh_none=$W"
  exit 0
fi
ver=$("$bin" -V 2>&1 </dev/null | sed -n 's/^\(OpenSSH_[^,]*\).*/\1/p' | head -n 1 | tr -d '|')
interp=$(head -c 4096 "$bin" 2>/dev/null | tr -c 'A-Za-z0-9/._-' '\n' | grep '^/lib[A-Za-z0-9/._-]*/ld-' | head -n 1)
echo "ssh_server=$W|$bin|$ver|$interp"
if [ "$W" = host ] && command -v systemctl >/dev/null 2>&1; then
  for u in ssh.service sshd.service; do
    if [ "$(systemctl show -p LoadState --value "$u" 2>/dev/null)" = loaded ]; then
      echo "ssh_unit=$W|$u"
      break
    fi
  done
elif [ "$W" = host ] && [ -f /System/Library/LaunchDaemons/ssh.plist ]; then
  # macOS: launchd starts a new sshd for every connection (inetd style), so
  # the next login reads a changed config; there is nothing to reload.
  echo "ssh_unit=$W|launchd:com.openssh.sshd"
fi

T=$(mktemp 2>/dev/null || echo "/tmp/lmice-ssh.$$")
# $2, given for the machine's own sshd only, is a file that holds sshd -T's
# answer already (the probe service's snapshot, ADR 0123 part a): read
# instead of running sshd -T, which needs root for the host keys.
TF=${2:-}
sshd_t() { if [ -n "$TF" ]; then cat -- "$TF"; else "$bin" -T; fi; }
if sshd_t >"$T" 2>"$T.err" </dev/null; then
  awk -v w="$W" '$1 ~ /^(port|listenaddress|passwordauthentication|kbdinteractiveauthentication|permitrootlogin|permitemptypasswords|usepam|authenticationmethods|pubkeyauthentication)$/ {
    v = $2; for (i = 3; i <= NF; i++) v = v " " $i
    gsub(/\|/, "/", v); print "ssh_t=" w "|" $1 "|" v }' "$T"
else
  echo "ssh_t_error=$W|$(head -n 1 "$T.err" | tr -d '|\r' | cut -c1-200)"
fi
rm -f "$T" "$T.err"

# The config files as sshd reads them: the main file, and every file an
# Include line names, in its place and in sorted order (sshd's glob), at most
# 16 deep as sshd allows. Only the lines of the settings lmice judges, the
# Include lines and the Match lines leave; the rest of a file stays.
dump() {
  if [ ! -r "$1" ]; then
    [ -e "$1" ] && echo "ssh_unread=$W|$1"
    return 0
  fi
  awk -v w="$W" -v f="$1" '
    { l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t\r]+$/, "", l) }
    l == "" || substr(l, 1, 1) == "#" { next }
    { k = tolower(l); sub(/[ \t=].*/, "", k) }
    k ~ /^(include|match|port|listenaddress|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitrootlogin|permitemptypasswords|usepam|authenticationmethods)$/ {
      gsub(/[|\t]/, " ", l); print "ssh_conf=" w "|" f "|" NR "|" substr(l, 1, 300)
    }' "$1"
  [ "${2:-0}" -lt 16 ] || return 0
  awk '{ l = $0; sub(/^[ \t]+/, "", l); k = tolower(l); sub(/[ \t=].*/, "", k) }
    k == "include" { sub(/^[^ \t=]+[ \t=]+/, "", l); sub(/[ \t]#.*/, "", l); gsub(/"/, "", l); print NR "\t" l }' "$1" |
    while IFS='	' read -r n pats; do
      set -f
      for p in $pats; do
        set +f
        case "$p" in /*) ;; *) p="/etc/ssh/$p" ;; esac
        for m in $p; do
          [ -e "$m" ] || continue
          echo "ssh_include=$W|$1|$n|$m"
          (dump "$m" $((${2:-0} + 1)))
        done
        set -f
      done
      set +f
    done
}
dump "${SSHD_CONFIG:-/etc/ssh/sshd_config}" 0
