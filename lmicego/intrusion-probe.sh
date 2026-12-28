# lmice intrusion probe (read-only, POSIX sh): the signs a break-in leaves
# on this machine, Linux or macOS, read as the account LinuxMice logs in
# with. Nothing is changed (but its own cache of the logins read, below)
# and no file content leaves the machine: only key
# fingerprints and comments, account and program names, paths, login sources
# and counts. lmice-go sets DAYS above this line (and SSH_ONLY for lmice ssh,
# which stops after the logins and the keys). Windows has its own reader,
# intrusion-windows.ps1, with the same lines.
#
# Output, one per line (fields split by |):
#   os=macos                    on a Mac (Linux prints no os line)
#   now=EPOCH  since=EPOCH  user=NAME
#   unsupported=WHY
#   journal=ok | no-access | none | slow
#                               (Linux: the journal; macOS: the unified log,
#                               slow when log show did not answer in 50 s)
#   login=METHOD|USER|SOURCE|KEY_FINGERPRINT|COUNT|FIRST_EPOCH|LAST_EPOCH
#                               (METHOD as sshd logs it: publickey, password,
#                               keyboard-interactive/pam)
#   key=FILE|FINGERPRINT|COMMENT|TYPE|FILE_MTIME_EPOCH
#   keys-unread=HOME            a home whose keys this account cannot read
#   keys-unread-tool=WHY        no ssh-keygen, so no key is listed
#   own=FINGERPRINT|PATH        this machine's own public keys (who it is)
#   uid0=NAME                   an account with user id 0 besides root (Linux)
#   admin=GROUP|NAME            Linux: members of sudo, admin, wheel and
#                               docker; macOS: of admin
#   preload=PATH|ENTRIES        /etc/ld.so.preload with entries (Linux)
#   proc=PID|USER|PATH          a program running from /tmp, /var/tmp or
#                               /dev/shm (macOS: /tmp, /var/tmp)
#   miner=PID|USER|NAME         a process named as a known coin miner
#   pool=PEER                   an open connection to a coin-mining pool port (Linux)
#   pkg=ok|none  pkgfile=PACKAGE|PATH   a system program differing from its package (Linux)
#   start=FILE|WHAT             a start-up file holding a reverse shell, a
#                               download piped into a shell, or a program in /tmp;
#                               on macOS also a launch agent or daemon that starts
#                               a program from a temporary folder, Downloads or
#                               /Users/Shared
#   suid=PATH                   a set-user-id or set-group-id program in no package (Linux)
#   done=ok
LC_ALL=C; export LC_ALL
case "$DAYS" in ''|*[!0-9]*) DAYS=7 ;; esac
# INTRUSION_OS (tests only) stands in for uname.
OS=${INTRUSION_OS:-$(uname -s)}
case "$OS" in
  Linux) ;;
  Darwin) echo "os=macos" ;;
  *) echo "unsupported=$OS is not read yet; Linux, macOS and Windows are"; exit 0 ;;
esac
now=$(date +%s)
since=$((now - DAYS * 86400))
echo "now=$now"
echo "since=$since"
echo "user=$(id -un)"
clean() { tr -d '|\r' | tr '\n\t' '  ' | cut -c1-160; }

# This machine's own keys (a public key whose private key is beside it):
# who this machine is when it logs in elsewhere.
for f in "${XDG_STATE_HOME:-$HOME/.local/state}/linuxmice/fleet/id_ed25519.pub" "$HOME"/.ssh/*.pub; do
  [ -r "$f" ] && [ -e "${f%.pub}" ] || continue
  ssh-keygen -lf "$f" 2>/dev/null | awk -v f="$f" '{ print "own=" $2 "|" f }'
done | sort -u
# OWN_ONLY: a run on other machines asks this one only who it is.
if [ -n "$OWN_ONLY" ]; then echo "done=ok"; exit 0; fi

# Logins that worked, from sshd's lines (the journal on Linux, the unified
# log on macOS): method, user, source and the key's fingerprint (sshd names
# it), counted per those four.
L=
if [ -n "$INTRUSION_FIXTURE" ]; then
  echo "journal=ok"
  logins() { cat "$INTRUSION_FIXTURE"; }
elif [ "$OS" = Darwin ]; then
  if ! command -v log >/dev/null 2>&1; then
    echo "journal=none"
    logins() { :; }
  else
    # log show reads every day of the window from disk: it gets 50 s, and
    # says so when that was not enough rather than give half an answer.
    L=$(mktemp 2>/dev/null || echo "/tmp/lmice-intrusion-log.$$")
    log show --style default --info --last "${DAYS}d" \
      --predicate '(process == "sshd" OR process == "sshd-session") AND eventMessage CONTAINS "Accepted "' >"$L" 2>/dev/null &
    lp=$!; i=0
    while kill -0 "$lp" 2>/dev/null && [ "$i" -lt 50 ]; do sleep 1; i=$((i + 1)); done
    if kill -0 "$lp" 2>/dev/null; then
      kill "$lp" 2>/dev/null
      echo "journal=slow"
      logins() { :; }
    elif wait "$lp"; then
      echo "journal=ok"
      logins() { cat "$L"; }
    else
      echo "journal=no-access"
      logins() { :; }
    fi
  fi
elif ! command -v journalctl >/dev/null 2>&1; then
  echo "journal=none"
  logins() { :; }
elif [ -n "$(journalctl -q -n1 -o cat _PID=1 2>/dev/null)" ]; then
  echo "journal=ok"
  # sshd's lines, from $1 (--since=@EPOCH or --after-cursor=C), and the
  # journal's cursor after them (-- cursor: C).
  sshd_journal() {
    journalctl "$1" -q -o short-unix --no-hostname --show-cursor SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session 2>/dev/null
  }
  accepted() { grep -E '^[0-9].*: Accepted [a-z/-]+ for '; }
  # The journal reads sshd's lines slowly where it is big (19 s for 90
  # days of a busy server's), so the logins read are kept in this account's
  # cache (LOGINS_CACHE, tests only, stands in for it), mode 0600, with the
  # journal's cursor after them: a later run reads only what came since.
  # The kept file starts with from=EPOCH (the earliest time it holds, at
  # most a year back) and cursor=C; a cursor the journal no longer knows,
  # or a window earlier than from, is a whole read again.
  logins() {
    jc=${LOGINS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/linuxmice/sshd-logins}
    if ! { mkdir -p "${jc%/*}" && jt=$(mktemp "$jc.XXXXXX"); } 2>/dev/null; then
      sshd_journal "--since=@$since" | accepted
      return
    fi
    # One copy, read once: another run may replace the file meanwhile.
    cat "$jc" >"$jt.kept" 2>/dev/null
    jfrom=$(sed -n '1s/^from=//p' "$jt.kept")
    jcur=$(sed -n '2s/^cursor=//p' "$jt.kept")
    if [ -n "$jcur" ] && [ "$jfrom" -le "$since" ] 2>/dev/null && sshd_journal "--after-cursor=$jcur" >"$jt.new"; then
      sed '1,2d' "$jt.kept" >"$jt.old"
    else
      sshd_journal "--since=@$since" >"$jt.new"
      jfrom=$since
      : >"$jt.old"
    fi
    jcur=$(sed -n 's/^-- cursor: //p' "$jt.new" | tail -n 1)
    [ "$jfrom" -ge $((now - 366 * 86400)) ] || jfrom=$((now - 366 * 86400))
    { cat "$jt.old"; accepted <"$jt.new"; } | awk -v s="$jfrom" '$1 + 0 >= s' >"$jt.all"
    if [ -n "$jcur" ] && { echo "from=$jfrom"; echo "cursor=$jcur"; cat "$jt.all"; } >"$jt"; then
      mv -f "$jt" "$jc"
    fi
    awk -v s="$since" '$1 + 0 >= s' "$jt.all"
    rm -f "$jt" "$jt.kept" "$jt.new" "$jt.old" "$jt.all"
  }
else
  echo "journal=no-access"
  logins() { :; }
fi
# log show starts each line with its ISO 8601 time and offset
# (2026-11-08 10:15:19.123456+0100); as epoch seconds it reads like the
# journal's lines (days from 1970 by the civil calendar: no date -d on macOS).
macstamp() {
  awk 'function days(y, m, d,   era, yoe, doy, doe) {
    y -= (m <= 2); era = int(y / 400); yoe = y - era * 400
    doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1
    doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
    return era * 146097 + doe - 719468
  }
  /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]/ {
    off = 0
    if (match($2, /[+-][0-9][0-9][0-9][0-9]$/)) {
      z = substr($2, RSTART, 5)
      off = (substr(z, 2, 2) * 3600 + substr(z, 4, 2) * 60) * (substr(z, 1, 1) == "-" ? -1 : 1)
    }
    t = days(substr($0, 1, 4) + 0, substr($0, 6, 2) + 0, substr($0, 9, 2) + 0) * 86400 + substr($0, 12, 2) * 3600 + substr($0, 15, 2) * 60 + substr($0, 18, 2) - off
    printf "%.0f %s\n", t, $0
  }'
}
logins | if [ "$OS" = Darwin ]; then macstamp; else cat; fi | awk '
{
  t = $1; sub(/\..*/, "", t)
  if (!match($0, /Accepted [a-z\/-]+ for [^ ]+ from [^ ]+/)) next
  split(substr($0, RSTART, RLENGTH), f, " ")
  fp = ""
  if (match($0, /SHA256:[A-Za-z0-9+\/]+/)) fp = substr($0, RSTART, RLENGTH)
  k = f[2] "|" f[4] "|" f[6] "|" fp
  n[k]++
  if (!(k in first) || t < first[k]) first[k] = t
  if (t > last[k]) last[k] = t
}
END { for (k in n) print "login=" k "|" n[k] "|" first[k] "|" last[k] }'
[ -n "$L" ] && rm -f "$L"

command -v ssh-keygen >/dev/null 2>&1 || echo "keys-unread-tool=ssh-keygen is not installed here, so they are not listed"
# Keys that may log in: every account home this account can read, the
# second file sshd also reads by default, and root's. A home or key file
# this account cannot look into is named (keys-unread), never skipped quietly.
# HOMES (tests only) stands in for the list.
if [ -n "$HOMES" ]; then homes=$HOMES
elif [ "$OS" = Darwin ]; then homes="$HOME /var/root $(ls -d /Users/*/ 2>/dev/null | sed 's|/$||' | grep -vx /Users/Shared)"
else homes="$HOME /root $(awk -F: '$3 >= 1000 && $3 < 60000 { print $6 }' /etc/passwd 2>/dev/null)"
fi
keys_in() {
  [ -r "$1" ] || return 0
  # GNU stat, else macOS's.
  m=$(stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null)
  # BITS FINGERPRINT COMMENT (TYPE): the comment cleaned as clean does, in
  # one awk for the file (four processes a key were 100 a run).
  ssh-keygen -lf "$1" 2>/dev/null | awk -v f="$1" -v m="$m" '{
    rest = $0; sub(/^[ \t]+/, "", rest); sub(/[ \t]+$/, "", rest)
    sub(/^[^ \t]+[ \t]+/, "", rest); fp = rest; sub(/[ \t].*/, "", fp)
    if (!sub(/^[^ \t]+[ \t]+/, "", rest)) rest = ""
    type = rest; sub(/.*\(/, "", type); sub(/\)$/, "", type)
    comment = ""
    if (match(rest, /.* \(/)) comment = substr(rest, 1, RLENGTH - 2)
    gsub(/[|\r]/, "", comment); gsub(/[\n\t]/, " ", comment)
    print "key=" f "|" fp "|" substr(comment, 1, 160) "|" type "|" m
  }'
}
# And root's own file for each account, where sshd reads them after lmice
# server setup's head step (AuthorizedKeysFile /etc/ssh/authorized_keys/%u;
# root:root 0644). ROOTKEYS (tests only) stands in for that list.
if [ -n "$HOMES" ]; then rootkeys=$ROOTKEYS; else rootkeys=$(ls -d /etc/ssh/authorized_keys/* 2>/dev/null); fi
{
for home in $homes; do
  [ -d "$home" ] || continue
  if [ ! -x "$home" ] || { [ -d "$home/.ssh" ] && [ ! -x "$home/.ssh" ]; } || { [ -e "$home/.ssh/authorized_keys" ] && [ ! -r "$home/.ssh/authorized_keys" ]; }; then
    echo "keys-unread=$home"
    continue
  fi
  for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    keys_in "$f"
  done
done
for f in $rootkeys; do
  # sshd reads /etc/ssh/authorized_keys/%u; a kept copy (.bak-DATE, .new)
  # has a dot and is never read, as the login surface record skips it too.
  case "${f##*/}" in *.*) continue ;; esac
  keys_in "$f"
done
} | sort -u
# SSH_ONLY (lmice ssh): the logins and the keys are all it needs.
if [ -n "$SSH_ONLY" ]; then echo "done=ok"; exit 0; fi

if [ "$OS" = Darwin ]; then
  # Who may administer this Mac: the admin group (dscl, Apple's directory
  # tool). ADMINS (tests only) stands in for its answer.
  for a in ${ADMINS-$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership://')}; do
    echo "admin=admin|$a"
  done
  # Programs running from a temporary folder (ps names the program's path).
  ps -axo pid=,user=,comm= 2>/dev/null | awk '
    { p = $3; for (i = 4; i <= NF; i++) p = p " " $i }
    p ~ /^(\/private)?\/(tmp|var\/tmp)\// { gsub(/\|/, "/", p); print "proc=" $1 "|" $2 "|" substr(p, 1, 160) }'
else
# Accounts: a second root, and who may become root.
awk -F: '$3 == 0 && $1 != "root" { print "uid0=" $1 }' /etc/passwd 2>/dev/null
awk -F: '$1 ~ /^(sudo|admin|wheel|docker)$/ && $4 != "" { n = split($4, m, ","); for (i = 1; i <= n; i++) print "admin=" $1 "|" m[i] }' /etc/group 2>/dev/null

# The login surface of a fleet's head (lmice-root's surface.go): the record
# lmice's root steps or the owner wrote as root, and the probe service's
# snapshot of how it is now, both as PART|SHA256 with their times. Only
# where the record is there. SURFACE_DIR (tests only) holds both files.
srec=${SURFACE_DIR:-/etc/linuxmice}/login-surface
snow=${SURFACE_DIR:-/var/lib/lmice-probe}/login-surface
[ -n "$SURFACE_DIR" ] && snow=$SURFACE_DIR/snapshot
if [ -f "$srec" ]; then
  echo "surface_rec_at=$(stat -c %Y "$srec" 2>/dev/null)"
  while read -r part sum; do [ -n "$sum" ] && echo "surface_rec=$part|$sum"; done <"$srec"
  if [ -r "$snow" ]; then
    echo "surface_now_at=$(stat -c %Y "$snow" 2>/dev/null)"
    while read -r part sum; do [ -n "$sum" ] && echo "surface_now=$part|$sum"; done <"$snow"
  else
    echo "surface_now_at=unread"
  fi
fi

# A library every program loads first: the classic hiding place.
if [ -s /etc/ld.so.preload ]; then
  echo "preload=/etc/ld.so.preload|$(grep -v '^[[:space:]]*#' /etc/ld.so.preload | clean)"
fi

# Programs running from a temporary folder (an AppImage's own mount, Go's
# test builds and this probe's own callers aside).
mine=" $$ "; q=$$
while [ "$q" -gt 1 ] 2>/dev/null; do
  q=$(sed 's/.*) //' "/proc/$q/stat" 2>/dev/null | cut -d' ' -f2)
  [ -n "$q" ] || break
  mine="$mine$q "
done
# One read of every process instead of two programs per process (about 800
# program starts for a server's 400 processes): find reads each
# program path it may read, ps adds the command of a process it may not.
{ find /proc -mindepth 2 -maxdepth 2 -path '/proc/[0-9]*/exe' -printf '%h|%u|%l\n' 2>/dev/null
  ps -eo pid=,user=,args= 2>/dev/null | awk '{ print "/proc/" $1 "|" $2 "|" $3 }'; } |
awk -F'|' -v mine="$mine" '
  { pid = substr($1, 7) }
  index(mine, " " pid " ") || seen[pid]++ { next }
  $3 ~ /^\/tmp\/\.mount_/ || $3 ~ /^\/tmp\/go-build[0-9]/ { next }
  $3 ~ /^(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/ { print pid "|" $2 "|" $3 }' |
while IFS='|' read -r pid user exe; do echo "proc=$pid|$user|$(printf %s "$exe" | clean)"; done
fi
# Coin miners by name (a Mac's ps names the whole path), or by the pool
# port they talk to. networkservice must match the whole name: macOS ships
# an unrelated Apple-signed networkserviceproxy.
ps -eo pid=,user=,comm= 2>/dev/null | awk '
  { n = $3; for (i = 4; i <= NF; i++) n = n " " $i; if (n ~ /^\//) sub(/.*\//, "", n) }
  tolower(n) ~ /^(xmrig|xmr-stak|kinsing|kdevtmpfsi|minerd|cpuminer|ccminer|nbminer|t-rex|lolminer|phoenixminer|ethminer|nanominer|srbminer|teamredminer|gminer|bminer|kworkerds|watchbog|sysupdate|networkservice$)/ { print "miner=" $1 "|" $2 "|" n }'
# Only connections this machine opened count: one whose local port is a
# port it listens on came in to that listener, and the peer's port is the
# caller's own (a web server's visitor from port 9999).
if command -v ss >/dev/null 2>&1; then
  { ss -Htln 2>/dev/null | awk '{ n = split($4, a, ":"); print "listen " a[n] }'
    ss -Htn state established 2>/dev/null | awk '{ print "conn " $3 " " $4 }'; } | awk '
    $1 == "listen" { listen[$2] = 1; next }
    { n = split($2, l, ":"); m = split($3, p, ":") }
    l[n] in listen { next }
    p[m] ~ /^(3333|3334|4444|5555|5556|7777|8888|9999|14433|14444|45560|45700|20580|10128|10343)$/ { print "pool=" $3 }' | sort -u
fi

# System programs that differ from their package (a replaced ssh, sudo or
# ps is how a break-in hides). Configuration files are expected to differ
# and are not counted; a file this account cannot read is not either.
# (A test's fixture skips the two system-wide reads: dpkg and the search.)
if [ "$OS" = Darwin ]; then :
elif [ -n "$INTRUSION_FIXTURE" ]; then
  echo "pkg=ok"
elif command -v dpkg >/dev/null 2>&1; then
  echo "pkg=ok"
  # The checksums are worked out again only when one of these programs'
  # files or the package list has changed since the last run: any write
  # changes a file's ctime, which cannot be set back without the clock
  # (1.9 s of CPU a run on a server before).
  V="${XDG_CACHE_HOME:-$HOME/.cache}/linuxmice/intrusion-verify"
  pkgs="openssh-server openssh-client openssh-sftp-server sudo passwd login coreutils procps util-linux libpam-modules libpam-modules-bin libpam-runtime libc-bin bash dash findutils grep sed tar iproute2 net-tools cron systemd lsof psmisc kmod"
  stamp="$(dpkg-query -L $pkgs 2>/dev/null | grep '^/' | xargs -r stat -c '%F %Z' 2>/dev/null | awk '$1 == "regular" { if ($NF > m) m = $NF } END { print m + 0 }') $(stat -c %Z /var/lib/dpkg/status 2>/dev/null)"
  if [ -z "$INTRUSION_FIXTURE" ] && [ -e "$V" ] && [ "$(head -n1 "$V")" = "$stamp" ]; then
    tail -n +2 "$V"
  else
    VT=$(mktemp 2>/dev/null || echo "/tmp/lmice-verify.$$")
    for pkg in $pkgs; do
      dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null | grep -qx installed || continue
      dpkg --verify "$pkg" 2>/dev/null | awk -v p="$pkg" 'substr($1, 3, 1) == "5" && $2 != "c" { print "pkgfile=" p "|" $NF }'
    done >"$VT"
    [ -n "$INTRUSION_FIXTURE" ] || { mkdir -p "${V%/*}" 2>/dev/null && { echo "$stamp"; cat "$VT"; } >"$V" 2>/dev/null; }
    cat "$VT"; rm -f "$VT"
  fi
elif command -v pacman >/dev/null 2>&1; then
  # An Arch family system: pacman -Qkk checks each file against the sums
  # its package was built with. Backup files (configuration) are expected
  # to differ, and a file this account cannot read is not counted.
  echo "pkg=ok"
  V="${XDG_CACHE_HOME:-$HOME/.cache}/linuxmice/intrusion-verify"
  pkgs="openssh sudo shadow util-linux coreutils procps-ng pam bash findutils grep sed tar iproute2 net-tools cronie systemd lsof psmisc kmod glibc"
  # shellcheck disable=SC2086 # one word per package name
  stamp="$(pacman -Qlq $pkgs 2>/dev/null | grep -v '/$' | xargs -r stat -c '%F %Z' 2>/dev/null | awk '$1 == "regular" { if ($NF > m) m = $NF } END { print m + 0 }') $(stat -c %Z /var/lib/pacman/local 2>/dev/null)"
  if [ -e "$V" ] && [ "$(head -n1 "$V")" = "$stamp" ]; then
    tail -n +2 "$V"
  else
    VT=$(mktemp 2>/dev/null || echo "/tmp/lmice-verify.$$")
    for pkg in $pkgs; do
      pacman -Qq "$pkg" >/dev/null 2>&1 || continue
      pacman -Qkk "$pkg" 2>&1 | lm_pacman_mismatch
    done >"$VT"
    mkdir -p "${V%/*}" 2>/dev/null && { echo "$stamp"; cat "$VT"; } >"$V" 2>/dev/null
    cat "$VT"; rm -f "$VT"
  fi
else
  echo "pkg=none"
fi

# Start-up places (cron, system and user units, shell start files, the
# message of the day, desktop autostart; on macOS launch agents and daemons
# and the shell start files): a reverse shell, a download piped into a
# shell, decoded text run as a shell, a preload, or a program that starts
# from a temporary folder (on macOS also Downloads and /Users/Shared).
# A launch agent's or daemon's program and arguments (Program, else
# ProgramArguments; plutil turns a binary property list into XML) are one
# line, PLIST:PROGRAM ARGUMENTS. START_FILES and LAUNCHD_FILES (tests only)
# stand in for the lists.
launchd() {
  for f in ${LAUNCHD_FILES:-/Library/LaunchDaemons/*.plist /Library/LaunchAgents/*.plist "$HOME"/Library/LaunchAgents/*.plist}; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    { plutil -convert xml1 -o - "$f" 2>/dev/null || cat "$f"; } | awk -v f="$f" '
      function take(s) {
        sub(/.*<string>/, "", s); sub(/<\/string>.*/, "", s); gsub(/\n/, " ", s)
        gsub(/&lt;/, "<", s); gsub(/&gt;/, ">", s); gsub(/&quot;/, "\"", s); gsub(/&apos;/, "'\''", s); gsub(/&amp;/, "\\&", s)
        if (want == "p") { prog = s; want = "" } else args = args (args == "" ? "" : " ") s
      }
      inside { buf = buf "\n" $0; if ($0 ~ /<\/string>/) { inside = 0; take(buf) }; next }
      /<key>Program<\/key>/ { want = "p"; next }
      /<key>ProgramArguments<\/key>/ { want = "a"; next }
      want == "a" && /<\/array>/ { want = ""; next }
      want != "" && /<string>/ { if ($0 ~ /<\/string>/) take($0); else { inside = 1; buf = $0 }; next }
      want == "p" && /<(key|true|false|integer|dict)/ { want = "" }
      END { out = prog; if (out == "") out = args; else if (args != "") out = out " " args; if (out != "") print f ":" out }'
  done
}
{
[ -n "$START_FILES" ] || crontab -l 2>/dev/null | sed 's|^|crontab -l:|'
if [ "$OS" = Darwin ]; then
  launchd
  starts="/etc/zshrc /etc/zprofile /etc/profile /etc/bashrc $HOME/.zshrc $HOME/.zprofile $HOME/.zshenv $HOME/.bash_profile $HOME/.bashrc $HOME/.profile"
else
  starts="/etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/rc.local \
  /etc/systemd/system/*.service /etc/systemd/system/*/*.service $HOME/.config/systemd/user/*.service \
  /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc /etc/environment /etc/update-motd.d/* \
  $HOME/.bashrc $HOME/.profile $HOME/.bash_profile $HOME/.zshrc \
  $HOME/.config/autostart/*.desktop /etc/xdg/autostart/*.desktop"
fi
# One grep for all of them (one a file was 200 processes on a desktop).
set --
for f in ${START_FILES:-$starts}; do
  [ -f "$f" ] && [ -r "$f" ] && set -- "$@" "$f"
done
[ $# -eq 0 ] || grep -H '' "$@" 2>/dev/null
} | awk '
  {
    i = index($0, ":"); f = substr($0, 1, i - 1); l = substr($0, i + 1)
    if (l ~ /^[[:space:]]*#/) next
    w = ""
    # A /dev/tcp to this machine itself (a unit waiting for its own port)
    # reaches nothing outside; any other host on the line is still caught.
    o = l; gsub(/\/dev\/(tcp|udp)\/(127\.[0-9.]+|localhost|::1)\//, "", o)
    if (o ~ /\/dev\/(tcp|udp)\//) w = "a reverse shell (/dev/tcp)"
    else if (l ~ /(^|[^a-z])(nc|ncat|netcat)([[:space:]].*)?[[:space:]](-[a-z]*e|--(sh-)?exec)[[:space:]]/ || l ~ /socat[[:space:]].*exec:/) w = "a reverse shell (nc or socat running a shell)"
    else if (l ~ /(curl|wget)[^|;#]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|da|z)?sh([[:space:]]|$)/) w = "a download piped into a shell"
    else if (l ~ /base64[[:space:]]+(-d|--decode|-D)[^|]*\|[[:space:]]*(ba|da|z)?sh([[:space:]]|$)/) w = "decoded text run as a shell"
    else if (l ~ /python[0-9.]*[[:space:]]+-c.*socket/) w = "a reverse shell (python socket)"
    else if (l ~ /LD_PRELOAD=/) w = "a preloaded library (LD_PRELOAD)"
    else if (l ~ /DYLD_INSERT_LIBRARIES/) w = "a preloaded library (DYLD_INSERT_LIBRARIES)"
    else if (f ~ /\.plist$/) {
      p = l; sub(/[[:space:]].*/, "", p)
      if (p ~ /^((\/private)?\/(tmp|var\/tmp|var\/folders)|\/Users\/Shared|\/Users\/[^\/]+\/Downloads)\//) w = "a program started from a temporary folder, Downloads or /Users/Shared (" p ")"
      else {
        # A file there counts in an interpreter'\''s arguments only (a log
        # file in /tmp is not a sign).
        sub(/.*\//, "", p)
        if (p ~ /^(sh|bash|zsh|dash|ksh|env|python[0-9.]*|perl|ruby|osascript|node)$/ && l ~ /[[:space:]]((\/private)?\/(tmp|var\/tmp|var\/folders)|\/Users\/Shared|\/Users\/[^\/]+\/Downloads)\//) w = p " started with a file in a temporary folder, Downloads or /Users/Shared"
      }
    }
    else if (l ~ /^Exec(Start|StartPre|StartPost)?=[-@+!]*(\/tmp|\/var\/tmp|\/dev\/shm)\//) w = "a program started from a temporary folder"
    else if (f ~ /cron/ && l ~ /^[^=]*[[:space:]](\/tmp|\/var\/tmp|\/dev\/shm)\/[^[:space:]]+([[:space:]]|$)/ && l !~ /(find|rm|tmpreaper|tmpwatch)[[:space:]]/) w = "a program started from a temporary folder"
    if (w != "") { gsub(/\|/, "/", f); gsub(/\|/, "/", w); print "start=" f "|" w }
  }' | sort -u

# Set-user-id and set-group-id programs (they run with their owner's rights)
# that no package installed. Searched where programs live, where a break-in
# drops them, and four folders deep in each home (a whole home took 23 s on
# a server, four deep 0.6 s); other disks are not crossed. Linux only (a
# Mac has no package list to hold them against).
S=$(mktemp 2>/dev/null || echo "/tmp/lmice-intrusion.$$")
# The walk is the costly part (about 9 s of CPU on a server:
# 457,000 files under /usr and /opt, 465,000 in /tmp), so it runs at most once
# a day, and again at once when the package list changes; in between, the last
# list is reused. Logins and keys are still read every run (96% CPU at
# every run was far too much).
C="${XDG_CACHE_HOME:-$HOME/.cache}/linuxmice/intrusion-setuid"
if [ -z "$INTRUSION_FIXTURE" ] && [ "$OS" != Darwin ]; then
  if [ -e "$C" ] && [ -z "$(find "$C" -mmin +1440 2>/dev/null)" ] && { [ ! -e /var/lib/dpkg/status ] || [ "$C" -nt /var/lib/dpkg/status ]; } && { [ ! -e /var/lib/pacman/local ] || [ "$C" -nt /var/lib/pacman/local ]; }; then
    cp "$C" "$S" 2>/dev/null
  else
    { find /usr /opt /tmp /var/tmp /dev/shm -xdev -type f \( -perm -4000 -o -perm -2000 \)
      find /home -xdev -maxdepth 5 -type f \( -perm -4000 -o -perm -2000 \); } 2>/dev/null >"$S"
    mkdir -p "${C%/*}" 2>/dev/null && cp "$S" "$C" 2>/dev/null
  fi
fi
if [ -s "$S" ] && [ -d /var/lib/dpkg/info ]; then
  # Packages may list /bin/x where merged /usr holds /usr/bin/x.
  sed -e 's|^/usr/bin/|/bin/|' -e 's|^/usr/sbin/|/sbin/|' "$S" >"$S.alt"
  # One pass over the package lists for just these names (sorting every
  # list took 8 s on a server).
  cat "$S" "$S.alt" >"$S.pat"
  grep -hFx -f "$S.pat" /var/lib/dpkg/info/*.list 2>/dev/null >"$S.pkg"
  awk 'FILENAME == ARGV[1] { known[$0] = 1; next } FILENAME == ARGV[2] { alt[FNR] = $0; next } !($0 in known) && !(alt[FNR] in known) { print "suid=" $0 }' "$S.pkg" "$S.alt" "$S"
  rm -f "$S.alt" "$S.pat" "$S.pkg"
elif [ -s "$S" ] && [ -d /var/lib/pacman/local ]; then
  # pacman's file lists, the same way (they name /usr/bin/x).
  lm_pacman_owned /var/lib/pacman/local | grep -Fx -f "$S" >"$S.pkg"
  awk 'FILENAME == ARGV[1] { known[$0] = 1; next } !($0 in known) { print "suid=" $0 }' "$S.pkg" "$S"
  rm -f "$S.pkg"
fi
rm -f "$S"
echo "done=ok"
