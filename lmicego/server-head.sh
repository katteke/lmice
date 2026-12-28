# lmice server setup's head step (serverhead.go): functions only, sent
# above server-setup.sh, which calls head_facts in its check and head_step
# in its apply when HEAD is set. Set above it by lmice-go: HEAD (the head's
# account, lmice's own on the server, no sudo), HEAD_KEY (its reach key, one
# public key line, or empty), SUDOER (the owner's admin account whose sudo
# goes to asking for its password, or empty: the account lmice logs in as),
# POLKIT (the polkit rules file's text in base64, or empty), PROBE_SRC (the
# lmice-root build the probe service is installed from), AKF_DROPIN and
# AKF_UNIT (head-keys' sshd drop-in and sshd's unit, for its guard).
# shellcheck shell=sh disable=SC2154,SC2016,SC2015

# The file every account's keys are in once the head step is done: root's,
# so no account changes who logs in as it.
head_keydir=/etc/ssh/authorized_keys
head_sudo_file() { echo "/etc/sudoers.d/90-lmice-$1"; }

# head_keyfiles USER HOME: the files sshd reads USER's keys from now, from
# sshd -T's AuthorizedKeysFile (%% %u %h expanded, a relative one under HOME).
head_keyfiles() {
  for t in $head_akf; do
    t=$(printf '%s' "$t" | sed "s|%h|$2|g; s|%u|$1|g; s|%%|%|g")
    case "$t" in /*) echo "$t" ;; *) echo "$2/$t" ;; esac
  done
}
# head_keylines USER FILE...: the key lines in USER's files (no comment, no
# blank), read as USER, as sshd reads them: never root following a link the
# account planted (~/.ssh/authorized_keys to /etc/shadow) into a file
# everyone can read.
head_keylines() {
  hu_=$1; shift
  hg_=$(id -g "$hu_" 2>/dev/null </dev/null) || return 0
  for k in "$@"; do $s setpriv --reuid="$hu_" --regid="$hg_" --init-groups cat "$k" 2>/dev/null </dev/null; done | grep -vE '^[[:space:]]*(#|$)'
}
# head_password USER: P when USER has a password sudo can ask for.
head_password() {
  $s passwd -S "$1" 2>/dev/null </dev/null | awk '{ print $2 }'
}

# head_owner: the owner's account (SUDOER, else the account lmice runs as
# when that is not root); head_owner_home: its home.
head_owner() {
  ho=$SUDOER
  [ -n "$ho" ] || { [ "$(id -u)" = 0 ] || ho=$(id -un); }
  case "$ho" in ''|root|*[!a-z0-9_-]*) return ;; esac
  echo "$ho"
}
head_owner_home() {
  ho=$(head_owner)
  [ -n "$ho" ] || return
  getent passwd "$ho" | cut -d: -f6
}
# head_opt_build HOME PATH: PATH when it is a program of a build the install
# line placed, HOME/.local/opt/NAME/VERSION/bin/PROGRAM; else nothing.
head_opt_build() {
  case "$2" in "$1/.local/opt/"*/*/bin/*) ;; *) return ;; esac
  hb=${2#"$1/.local/opt/"}
  case "$hb" in *[!A-Za-z0-9._/-]*|*..*) return ;; esac
  echo "$2"
}

head_facts() {
  case "$HEAD" in ''|root|*[!a-z0-9_-]*) echo "head_error=not an account name: $HEAD"; return ;; esac
  # The head's account: uid, shell, its groups.
  acct=$(getent passwd "$HEAD" 2>/dev/null | awk -F: '{ print $3 "|" $7 }')
  if [ -n "$acct" ]; then
    echo "head_account=$acct|$(id -nG "$HEAD" 2>/dev/null | tr ' ' ',')"
  else
    echo "head_account=missing"
  fi
  echo "head_record=$(head -n 1 /etc/linuxmice/head 2>/dev/null)"
  # A sudoers file naming it (it may have none).
  $s sh -c 'grep -lE "^[[:space:]]*$1[[:space:]]" /etc/sudoers /etc/sudoers.d/* 2>/dev/null' sh "$HEAD" </dev/null | sed 's/^/head_sudoers=/'
  if [ -n "$HEAD_KEY" ]; then
    blob=$(printf '%s\n' "$HEAD_KEY" | awk '{ for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) { print $(i + 1); exit } }')
    if [ -n "$blob" ] && $s grep -qF -- "$blob" "$head_keydir/$HEAD" 2>/dev/null </dev/null; then echo "head_key=in"; else echo "head_key=out"; fi
  fi
  # sshd's AuthorizedKeysFile now, and each account's keys: how many lines
  # its files hold and how many of them root's file holds already.
  head_akf=$($s sshd -T 2>/dev/null </dev/null | awk '$1 == "authorizedkeysfile" { $1 = ""; sub(/^ /, ""); print }')
  echo "akf=$head_akf"
  getent passwd | while IFS=: read -r u _ _ _ _ h _; do
    [ -n "$h" ] || continue
    # shellcheck disable=SC2046 # the paths have no spaces (sshd splits on them too)
    lines=$(head_keylines "$u" $(head_keyfiles "$u" "$h") | sort -u)
    [ -n "$lines" ] || continue
    n=$(printf '%s\n' "$lines" | grep -c .)
    m=0
    if $s test -f "$head_keydir/$u"; then
      m=$(printf '%s\n' "$lines" | while IFS= read -r l; do $s grep -qxF -- "$l" "$head_keydir/$u" </dev/null && echo x; done | grep -c .)
    fi
    echo "keys_user=$u|$n|$m"
  done
  # The probe service (ADR 0123 part a) and the group its snapshot is for.
  systemctl is-enabled lmice-probe.timer >/dev/null 2>&1 </dev/null && echo "probe_timer=yes"
  [ -d /var/lib/lmice-probe ] && echo "probe_group=$(stat -c %G /var/lib/lmice-probe 2>/dev/null)"
  [ -d /run/systemd/system ] && echo "systemd=yes"
  # A build of lmice-root to install it from, run as root: beside the
  # owner's or the login account's lmice-go and inside that home, else the
  # probe's own program (root's). Never the head's: a head taken over would
  # put its own program there for root to run.
  hh=$(getent passwd "$HEAD" | cut -d: -f6)
  for h in "$(head_owner_home)" "$HOME"; do
    case "$h" in /*) ;; *) continue ;; esac
    [ "$h" != / ] && [ "$h" != "$hh" ] || continue
    g=$($s readlink -f "$h/.local/bin/lmice-go" 2>/dev/null </dev/null) || continue
    b=$($s readlink -f "$(dirname "$g")/../libexec/lmice-root" 2>/dev/null </dev/null) || continue
    case "$b" in "$h"/*) ;; *) continue ;; esac
    [ -z "$hh" ] || case "$b" in "$hh"/*) continue ;; esac
    if $s test -f "$b"; then echo "probe_src=$b"; break; fi
  done
  [ -f /usr/libexec/linuxmice/lmice-probe ] && echo "probe_src=/usr/libexec/linuxmice/lmice-probe"
  # The hub's members list (server-setup.sh's wg_members_write), which the
  # head reads without root: the same as the hub file says, with its rights
  # (root and the head's group), or not.
  if [ "$PRIVATE" != tailscale0 ] && $s test -f "/etc/wireguard/$PRIVATE.conf"; then
    wm_grp=$(wg_members_group); wm_mode=640
    [ -n "$wm_grp" ] || { wm_grp=root; wm_mode=644; }
    if [ "$(wg_members_text)" = "$($s cat "/etc/linuxmice/$PRIVATE.members" 2>/dev/null </dev/null)" ] && [ "$($s stat -c '%a %U:%G' "/etc/linuxmice/$PRIVATE.members" 2>/dev/null </dev/null)" = "$wm_mode root:$wm_grp" ]; then echo "members_list=ok"; else echo "members_list=stale"; fi
  fi
  # The login surface's record (head-watch) and the backup's recipient
  # and age (head-backup).
  [ -f /etc/linuxmice/login-surface ] && echo "surface_record=yes"
  [ -f /etc/linuxmice/backup-recipient ] && echo "backup_to=$(head -n 1 /etc/linuxmice/backup-recipient)"
  [ -f /etc/linuxmice/backup-owner ] && grep -q '/\.config/linuxmice/https\.toml' /etc/systemd/system/lmice-probe.service.d/backup-owner.conf 2>/dev/null && echo "backup_owner=$(head -n 1 /etc/linuxmice/backup-owner)"
  command -v age >/dev/null 2>&1 && echo "age=yes"
  # The head's own lmice (head-lmice): its program, fleet folder, linger,
  # Attention's timer and the GUI as its service; and the owner's lmice,
  # from its install line, that it is copied from.
  hh=$(getent passwd "$HEAD" | cut -d: -f6)
  if [ -n "$hh" ]; then
    echo "head_lmice=$($s readlink -f "$hh/.local/bin/lmice" 2>/dev/null </dev/null)"
    $s test -d "$hh/.config/linuxmice/fleet/.git" </dev/null && echo "head_fleet=yes"
    # Its fleet key, which a site's lmice-reader trusts (wg_head_key).
    $s test -s "$hh/.local/state/linuxmice/fleet/id_ed25519.pub" </dev/null && echo "head_fleetkey=yes"
    [ -e "/var/lib/systemd/linger/$HEAD" ] && echo "head_linger=yes"
    $s test -e "$hh/.config/systemd/user/timers.target.wants/lmice-attention.timer" </dev/null && echo "head_attention=yes"
    $s test -e "$hh/.local/bin/micedale" </dev/null && echo "head_micedale=yes"
    $s test -e "$hh/.config/systemd/user/default.target.wants/micedale.service" </dev/null && echo "head_gui=yes"
    # The daily update, which a head must not have (head-lmice turns it off).
    $s test -e "$hh/.config/systemd/user/timers.target.wants/lmice-tools.timer" </dev/null && echo "head_tools=yes"
  fi
  oh=$(head_owner_home)
  if [ -n "$oh" ]; then
    echo "owner_lmice=$(head_opt_build "$oh" "$($s readlink -f "$oh/.local/bin/lmice" 2>/dev/null </dev/null)")"
    $s test -e "$oh/.local/bin/micedale" </dev/null && echo "owner_micedale=yes"
  fi
  command -v git >/dev/null 2>&1 && echo "git=yes"
  # polkit: whether it is here, and the head's rules file.
  { command -v pkaction || [ -x /usr/lib/polkit-1/polkitd ]; } >/dev/null 2>&1 && echo "polkit=yes"
  [ -f /etc/polkit-1/rules.d/50-lmice-head.rules ] && echo "polkit_sum=$($s sha256sum /etc/polkit-1/rules.d/50-lmice-head.rules </dev/null | cut -d' ' -f1)"
  # The owner's sudo: the account (SUDOER, else the one lmice logs in as),
  # whether it has a password, and every rule that names it or its groups,
  # with lmice's own file told apart (written by the admin step: lmice-
  # nopasswd; by this step: lmice-password).
  a=$SUDOER
  [ -n "$a" ] || { [ "$(id -u)" = 0 ] || a=$(id -un); }
  case "$a" in ''|*[!a-z0-9_-]*) return ;; esac
  echo "sudoer=$a|$(head_password "$a")|$(id -nG "$a" 2>/dev/null | tr ' ' ',')"
  own=$(head_sudo_file "$a")
  # sudoers.d is root's alone (0750): the names come from root, or an
  # account's own no-password rule would not be seen.
  for f in /etc/sudoers $($s sh -c 'for f in /etc/sudoers.d/*; do printf "%s\n" "$f"; done' </dev/null 2>/dev/null); do
    # sudo skips a name in sudoers.d with a dot or a trailing ~ (a kept copy).
    case "${f#/etc/sudoers.d/}" in *.*|*~) [ "$f" = /etc/sudoers ] || continue ;; esac
    $s test -f "$f" || continue
    body=$($s grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null </dev/null)
    if [ "$f" = "$own" ]; then
      if [ "$body" = "$a ALL=(ALL:ALL) NOPASSWD: ALL" ]; then echo "sudo_rule=$f|lmice-nopasswd"; continue; fi
      if [ "$body" = "$(printf 'Defaults:%s timestamp_type=tty\n%s ALL=(ALL:ALL) ALL' "$a" "$a")" ]; then echo "sudo_rule=$f|lmice-password"; continue; fi
    fi
    for who in "$a" $(id -nG "$a" 2>/dev/null | sed 's/[^ ]*/%&/g'); do
      printf '%s\n' "$body" | awk -v w="$who" '$1 == w' | grep -q NOPASSWD && { echo "sudo_rule=$f|nopasswd"; break; }
    done
  done
}

# head-account: the head's own account, a login shell, no password, no sudo,
# not in docker; its reach key (HEAD_KEY) in root's file for it.
head_account() {
  case "$HEAD" in ''|root|*[!a-z0-9_-]*) fail head-account "not an account name: $HEAD"; return ;; esac
  if id "$HEAD" >/dev/null 2>&1 </dev/null; then
    echo "already=account $HEAD"
  else
    $s useradd -m -s /bin/bash "$HEAD" </dev/null || { fail head-account "useradd $HEAD refused"; return; }
    $s usermod -p '*' "$HEAD" </dev/null
    echo "added=$HEAD"
  fi
  for g in $(id -nG "$HEAD" </dev/null); do
    case "$g" in sudo|admin|wheel|docker|root|adm|disk|lxd|incus-admin|libvirt) fail head-account "$HEAD is in the group $g, which is root or near it: sudo gpasswd -d $HEAD $g"; return ;; esac
  done
  if [ -n "$HEAD_KEY" ]; then
    case "$HEAD_KEY" in *"
"*) fail head-account "the key is more than one line"; return ;; esac
    f=$head_keydir/$HEAD
    $s install -d -m 755 -o root -g root "$head_keydir" </dev/null || { fail head-account "could not make $head_keydir"; return; }
    blob=$(printf '%s\n' "$HEAD_KEY" | awk '{ for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) { print $(i + 1); exit } }')
    if [ -n "$blob" ] && $s grep -qF -- "$blob" "$f" 2>/dev/null </dev/null; then
      echo "already=key in $f"
    else
      aside "$f"
      { $s cat "$f" 2>/dev/null </dev/null; printf '%s\n' "$HEAD_KEY"; } | $s tee "$f.new" >/dev/null &&
        $s chown root:root "$f.new" && $s chmod 644 "$f.new" && $s mv -f "$f.new" "$f" || { $s rm -f "$f.new"; fail head-account "could not write $f"; return; }
      echo "wrote=$f"
    fi
  fi
  # The head's name for the hub (lmice-out lets root and it alone open
  # connections to the sites), and the hub's rules with it (WG_RULES, when
  # the hub has sites), as the account may be new in this run.
  f=/etc/linuxmice/head
  if [ "$($s head -n 1 "$f" 2>/dev/null </dev/null)" != "$HEAD" ]; then
    $s install -d -m 755 -o root -g root /etc/linuxmice </dev/null || { fail head-account "could not make /etc/linuxmice"; return; }
    aside "$f"
    printf '%s\n' "$HEAD" | $s tee "$f.new" >/dev/null && $s chown root:root "$f.new" && $s chmod 644 "$f.new" && $s mv -f "$f.new" "$f" || { $s rm -f "$f.new"; fail head-account "could not write $f"; return; }
    echo "wrote=$f"
  fi
  if [ -n "$WG_RULES" ] && $s test -f "/etc/wireguard/$PRIVATE.rules" </dev/null; then
    wg_rules_write || { fail head-account "the hub's iptables rules with $HEAD did not load"; return; }
  fi
  echo "done=head-account"
}

# head-keys, before sshd reads them: every account's keys copied into
# root's file for it (root:root 0644; what is there is kept and added to),
# each checked, and a guard that puts sshd's drop-in aside in 3 minutes
# unless lmice-go comes back with a fresh login and stops it (GUARD=1).
head_keys() {
  head_akf=$($s sshd -T 2>/dev/null </dev/null | awk '$1 == "authorizedkeysfile" { $1 = ""; sub(/^ /, ""); print }')
  [ -n "$head_akf" ] || { fail head-keys "sshd -T named no AuthorizedKeysFile"; return; }
  $s install -d -m 755 -o root -g root "$head_keydir" </dev/null || { fail head-keys "could not make $head_keydir"; return; }
  bad=
  users=$(getent passwd | cut -d: -f1,6)
  for e in $users; do
    u=${e%%:*}; h=${e#*:}
    [ -n "$h" ] || continue
    # shellcheck disable=SC2046
    lines=$(head_keylines "$u" $(head_keyfiles "$u" "$h") | sort -u)
    [ -n "$lines" ] || continue
    f=$head_keydir/$u
    new=$( { $s cat "$f" 2>/dev/null </dev/null; printf '%s\n' "$lines"; } | awk 'NF && !seen[$0]++')
    if $s test -f "$f" && [ "$new" = "$($s cat "$f" </dev/null)" ]; then
      echo "already=keys $f"
    else
      aside "$f"
      printf '%s\n' "$new" | $s tee "$f.new" >/dev/null && $s chown root:root "$f.new" && $s chmod 644 "$f.new" && $s mv -f "$f.new" "$f" || { $s rm -f "$f.new"; fail head-keys "could not write $f"; return; }
      echo "wrote=$f"
    fi
    # Every line the old files hold is in the new one.
    printf '%s\n' "$lines" | while IFS= read -r l; do $s grep -qxF -- "$l" "$f" </dev/null || echo x; done | grep -q x && bad="$bad $u"
  done
  [ -z "$bad" ] || { fail head-keys "keys missing from $head_keydir for:$bad"; return; }
  if [ "$GUARD" = 1 ]; then
    case "$AKF_DROPIN" in /etc/ssh/*.conf) ;; *) fail head-keys "no drop-in to guard"; return ;; esac
    case "$AKF_UNIT" in ''|*[!A-Za-z0-9@_.-]*) fail head-keys "no sshd unit to guard"; return ;; esac
    command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ] || { fail head-keys "no systemd-run here, so the change could not be put back on its own if a fresh login failed"; return; }
    $s systemctl stop lmice-keys-guard.timer lmice-keys-guard.service >/dev/null 2>&1 </dev/null
    $s systemctl reset-failed lmice-keys-guard.service >/dev/null 2>&1 </dev/null
    $s systemd-run --quiet --unit=lmice-keys-guard --on-active=180 --timer-property=AccuracySec=1s \
      --description="lmice server setup: AuthorizedKeysFile put back unless a fresh login stops this" \
      /bin/sh -c 'f=$1; [ -e "$f" ] && mv -f "$f" "$f.guard-$(date +%Y%m%d%H%M%S)"; systemctl try-reload-or-restart "$2"; p=/usr/libexec/linuxmice/lmice-probe; [ -f /etc/linuxmice/login-surface ] && [ -x "$p" ] && "$p" login-surface record >/dev/null 2>&1; true' sh "$AKF_DROPIN" "$AKF_UNIT" </dev/null ||
      { fail head-keys "systemd-run did not arm the guard"; return; }
    echo "guard=lmice-keys-guard.timer"
  fi
  echo "carried=head-keys"
}

# head-probe: lmice-probe.service (ADR 0123 part a) for the head's group,
# from PROBE_SRC; no sudoers line.
head_probe() {
  case "$PROBE_SRC" in /*) ;; *) fail head-probe "no lmice-root build to install it from"; return ;; esac
  # Root runs what it installs: never a build in the head's home.
  hh=$(getent passwd "$HEAD" | cut -d: -f6)
  src=$($s readlink -f "$PROBE_SRC" 2>/dev/null </dev/null)
  case "$src" in /*) ;; *) fail head-probe "$PROBE_SRC is not there"; return ;; esac
  if [ -n "$hh" ]; then
    case "$src/" in "$hh"/*) fail head-probe "$PROBE_SRC is in $HEAD's home, which root does not run a program from: install lmice as the owner's account (the install line), then this again"; return ;; esac
  fi
  g=$(id -gn "$HEAD" 2>/dev/null </dev/null) || { fail head-probe "no account $HEAD"; return; }
  out=$($s sh -c "$(printf '%s' "$PROBE_INSTALL" | base64 -d)" sh "$src" "$g" 2>&1 </dev/null)
  case "$out" in *error=*) fail head-probe "$(printf '%s\n' "$out" | sed -n 's/^error=//p' | head -n 1)"; return ;; esac
  [ "$(stat -c %G /var/lib/lmice-probe 2>/dev/null)" = "$g" ] || { fail head-probe "/var/lib/lmice-probe is not the group $g's after the install"; return; }
  echo "wrote=/usr/libexec/linuxmice/lmice-probe"
  echo "wrote=/etc/systemd/system/lmice-probe.service"
  echo "wrote=/etc/systemd/system/lmice-probe.timer"
  echo "done=head-probe"
}

# head-polkit: the head may restart the units named, nothing else.
head_polkit() {
  f=/etc/polkit-1/rules.d/50-lmice-head.rules
  [ -n "$POLKIT" ] || { fail head-polkit "no rules given"; return; }
  $s install -d -m 755 /etc/polkit-1/rules.d </dev/null
  aside "$f"
  printf '%s' "$POLKIT" | base64 -d | $s tee "$f.new" >/dev/null && $s chmod 644 "$f.new" && $s mv -f "$f.new" "$f" || { $s rm -f "$f.new"; fail head-polkit "could not write $f"; return; }
  echo "wrote=$f"
  echo "done=head-polkit"
}

# head-sudo: the owner's sudo asks for the owner's password, per terminal,
# in place of the NOPASSWD rule lmice's admin step wrote (kept aside);
# never a file lmice did not write, never for an account without a password.
head_sudo() {
  a=$SUDOER
  case "$a" in ''|root|*[!a-z0-9_-]*) fail head-sudo "no account named"; return ;; esac
  [ "$(head_password "$a")" = P ] || { fail head-sudo "$a has no password, so sudo by password would leave it no root: sudo passwd $a in your own terminal first"; return; }
  f=$(head_sudo_file "$a")
  body=$($s grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null </dev/null)
  [ "$body" = "$a ALL=(ALL:ALL) NOPASSWD: ALL" ] || { fail head-sudo "$f is not the rule lmice's admin step wrote, so it is left as it is"; return; }
  printf '# lmice server setup (%s): %s'"'"'s sudo asks for %s'"'"'s password, once per terminal\n# (the head step; the NOPASSWD rule before it is kept beside as .bak-%s).\nDefaults:%s timestamp_type=tty\n%s ALL=(ALL:ALL) ALL\n' "$DATE" "$a" "$a" "$DATE" "$a" "$a" | $s tee "$f.new" >/dev/null &&
    $s chmod 440 "$f.new" && $s visudo -cf "$f.new" >/dev/null 2>&1 </dev/null || { $s rm -f "$f.new"; fail head-sudo "the rule did not pass visudo -c"; return; }
  aside "$f"
  # The kept copy has a dot in its name, which sudo skips. The move and the
  # check of the whole of sudoers are one sudo: after the move this account's
  # sudo -n is gone. The old rule goes back when the check refuses.
  # The login surface's record follows in the same sudo (surface_record's
  # work, which this account cannot do after the move), and so does this
  # step's note in the head's own fleet folder (HEAD_SUDO_NOTE, lmice-go's
  # headNoteScript), which needs root to run as the head.
  r=$($s sh -c 'mv -f "$1.new" "$1" || exit 1; if visudo -c >/dev/null 2>&1; then p=/usr/libexec/linuxmice/lmice-probe; [ -f /etc/linuxmice/login-surface ] && [ -x "$p" ] && "$p" login-surface record >/dev/null 2>&1; [ -z "$3" ] || sh -c "$3" | sed -n "s/^noted=/head_noted=/p; s/^failed=/head_note_failed=/p"; exit 0; fi; cp -p "$2" "$1"; exit 2' sh "$f" "$b" "${HEAD_SUDO_NOTE:-}" </dev/null; echo $?)
  printf '%s\n' "$r" | grep -E '^head_note(d|_failed)='
  r=$(printf '%s\n' "$r" | tail -n 1)
  case "$r" in
  0) echo "wrote=$f"; echo "done=head-sudo" ;;
  2) fail head-sudo "visudo -c refused the whole of sudoers after the change, so the old rule is back" ;;
  *) fail head-sudo "could not put $f in place" ;;
  esac
}

# head-watch: the login surface's first record (lmice intrusion's
# login-surface watch compares the probe's snapshot with it), made by the
# probe's own program as root.
head_watch() {
  # shellcheck disable=SC2034 # surface_record (server-setup.sh) reads it
  out=$(surface_new=1; surface_record)
  case "$out" in
  *surface=recorded*)
    # The probe's snapshots again, after the head steps changed sshd: until
    # its next run (15 minutes) they named the home key files.
    $s systemctl start --no-block lmice-probe.service >/dev/null 2>&1 </dev/null
    echo "wrote=/etc/linuxmice/login-surface"; echo "done=head-watch" ;;
  *surface=no-probe*) fail head-watch "the probe service is not installed (head-probe first)" ;;
  *) fail head-watch "lmice-probe login-surface record did not answer" ;;
  esac
}

# head-backup: the owner's age recipient (BACKUP_TO, one age1... line, else
# the one already there) in /etc/linuxmice/backup-recipient (root:root 0644),
# which the head's backup and the probe's root parts are encrypted to; the
# owner's account in /etc/linuxmice/backup-owner (root:root 0644), whose
# fleet authority (~/.config/linuxmice/ca) and https site list
# (~/.config/linuxmice/https.toml) the probe takes into the root parts; and
# age itself.
head_backup() {
  [ -n "$BACKUP_TO" ] || BACKUP_TO=$($s head -n 1 /etc/linuxmice/backup-recipient 2>/dev/null </dev/null)
  case "$BACKUP_TO" in age1*) ;; *) fail head-backup "not an age recipient: $BACKUP_TO"; return ;; esac
  case "$BACKUP_TO" in *[!a-z0-9]*) fail head-backup "not an age recipient: $BACKUP_TO"; return ;; esac
  command -v age >/dev/null 2>&1 || apt_install age || { fail head-backup "apt-get install age refused"; return; }
  # A post-quantum recipient (age1pq1) needs age 1.3 or later, which the
  # probe finds as root does (/usr/local/bin first): tried on a few bytes.
  case "$BACKUP_TO" in age1pq1*)
    printf x | $s env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin age -r "$BACKUP_TO" >/dev/null 2>&1 ||
      { fail head-backup "the age here cannot encrypt to a post-quantum recipient (age1pq1): age 1.3 or later goes in /usr/local/bin by hand (company-fleet.md, the head's backup), as Debian 13 has 1.2.1"; return; } ;;
  esac
  f=/etc/linuxmice/backup-recipient
  if [ "$($s cat "$f" 2>/dev/null </dev/null)" = "$BACKUP_TO" ]; then
    echo "already=$f"
  else
    $s install -d -m 755 -o root -g root /etc/linuxmice </dev/null || { fail head-backup "could not make /etc/linuxmice"; return; }
    aside "$f"
    printf '%s\n' "$BACKUP_TO" | $s tee "$f.new" >/dev/null && $s chown root:root "$f.new" && $s chmod 644 "$f.new" && $s mv -f "$f.new" "$f" || { $s rm -f "$f.new"; fail head-backup "could not write $f"; return; }
    echo "wrote=$f"
  fi
  o=$(head_owner)
  [ -n "$o" ] || { fail head-backup "no owner's account named (--admin NAME)"; return; }
  f=/etc/linuxmice/backup-owner
  if [ "$($s cat "$f" 2>/dev/null </dev/null)" != "$o" ]; then
    aside "$f"
    printf '%s\n' "$o" | $s tee "$f.new" >/dev/null && $s chown root:root "$f.new" && $s chmod 644 "$f.new" && $s mv -f "$f.new" "$f" || { $s rm -f "$f.new"; fail head-backup "could not write $f"; return; }
    echo "wrote=$f"
  fi
  # The probe sees no home (ProtectHome); this drop-in shows it the owner's
  # authority folder and site list alone, read-only (a missing one is skipped), and keeps
  # through a reinstall of the probe's unit.
  oh=$(head_owner_home)
  case "$oh" in /*) ;; *) fail head-backup "no home for $o"; return ;; esac
  case "$oh" in *[!A-Za-z0-9._/-]*) fail head-backup "$o's home has a character a unit file cannot name: $oh"; return ;; esac
  d=/etc/systemd/system/lmice-probe.service.d
  f=$d/backup-owner.conf
  body=$(printf '# lmice server setup (%s): the head'"'"'s backup takes %s'"'"'s fleet authority and https site list\n# (/etc/linuxmice/backup-owner); the probe sees those alone of any home.\n[Service]\nProtectHome=tmpfs\nBindReadOnlyPaths=-%s/.config/linuxmice/ca -%s/.config/linuxmice/https.toml\n' "$DATE" "$o" "$oh" "$oh")
  if [ "$($s cat "$f" 2>/dev/null </dev/null | tail -n +3)" != "$(printf '%s\n' "$body" | tail -n +3)" ]; then
    $s install -d -m 755 -o root -g root "$d" </dev/null || { fail head-backup "could not make $d"; return; }
    aside "$f"
    printf '%s\n' "$body" | $s tee "$f.new" >/dev/null && $s chmod 644 "$f.new" && $s mv -f "$f.new" "$f" || { $s rm -f "$f.new"; fail head-backup "could not write $f"; return; }
    $s systemctl daemon-reload </dev/null
    echo "wrote=$f"
  fi
  # The probe takes the root parts now, so the first backup has them.
  $s systemctl start lmice-probe.service >/dev/null 2>&1 </dev/null
  echo "done=head-backup"
}

# head-lmice: lmice for the head, in its own home, as the owner's install
# line left it: git when missing; each build the owner's ~/.local/bin links
# into ~/.local/opt (lmice, micedale, ...) copied, the head's own from then
# on, and linked; the GitHub releases token and its repository beside it
# (0600, never shown); the owner's fleet folder carried (its record so far,
# without a remote) when the head has none; linger on; then, as the head:
# micedale from the fleet's releases when there was none to copy, lmice
# fleet standalone --gui -y once (the fleet file, micedale as its service),
# Attention's and the fleet's schedules, and the daily update when the fleet
# file names a release source.
head_lmice() {
  hh=$(getent passwd "$HEAD" | cut -d: -f6)
  hg=$(id -gn "$HEAD" 2>/dev/null </dev/null)
  hu=$(id -u "$HEAD" 2>/dev/null </dev/null)
  [ -n "$hh" ] && [ -n "$hg" ] && [ -n "$hu" ] || { fail head-lmice "no account $HEAD"; return; }
  oh=$(head_owner_home)
  [ -n "$oh" ] || { fail head-lmice "no owner's account to copy lmice from"; return; }
  if ! command -v git >/dev/null 2>&1; then
    apt_install git || { fail head-lmice "apt-get install git refused"; return; }
    echo "installed=git"
  fi
  # Root never creates, writes, copies into or changes the owner of a path
  # in the head's home: the head may have planted a link there (~/.local/bin
  # to /usr/local/bin, a .commit file to /etc/shadow) for root to follow.
  # Root only reads the owner's files and streams them (tar, cat) to a
  # process running as the head, which writes them with its own rights.
  # hrun CMD: CMD as the head (stdin /dev/null); hrun_in: CMD as the head
  # reading this shell's stdin, for what root streams to it.
  hrun() {
    # shellcheck disable=SC2016 # expanded by the head's own shell
    $s runuser -u "$HEAD" -- env -i HOME="$hh" USER="$HEAD" LOGNAME="$HEAD" LANG=C.UTF-8 PATH="$hh/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
      XDG_RUNTIME_DIR="/run/user/$hu" sh -c 'cd "$HOME" && "$@"' sh "$@" </dev/null 2>&1
  }
  hrun_in() {
    # shellcheck disable=SC2016 # expanded by the head's own shell
    $s runuser -u "$HEAD" -- env -i HOME="$hh" USER="$HEAD" LOGNAME="$HEAD" LANG=C.UTF-8 PATH="/usr/bin:/bin" \
      sh -c 'cd "$HOME" && "$@"' sh "$@" 2>&1
  }
  # shellcheck disable=SC2016
  o=$(hrun sh -c 'umask 077 && mkdir -p .local/opt .local/bin .local/state/linuxmice/tools .config/linuxmice && chmod 700 .local .local/state .local/state/linuxmice .local/state/linuxmice/tools .config .config/linuxmice && chmod 755 .local/opt .local/bin') ||
    { fail head-lmice "could not make $HEAD's folders, as $HEAD: $(printf '%s\n' "$o" | tail -n 1)"; return; }
  copied=
  for l in $($s sh -c 'ls -1 "$1"/.local/bin/' sh "$oh" </dev/null); do
    case "$l" in *[!A-Za-z0-9._-]*) continue ;; esac
    t=$(head_opt_build "$oh" "$($s readlink -f "$oh/.local/bin/$l" </dev/null)")
    [ -n "$t" ] || continue
    rel=${t#"$oh/.local/opt/"}; name=${rel%%/*}; rest=${rel#*/}; ver=${rest%%/*}
    d=$hh/.local/opt/$name/$ver
    if ! hrun test -d "$d" >/dev/null; then
      # The owner's build, read by root (a link kept a link), written by the head.
      # shellcheck disable=SC2016
      o=$($s tar -C "$oh/.local/opt/$name" -cf - -- "$ver" </dev/null | hrun_in sh -c 'set -e; mkdir -p "$1"; chmod 755 "$1"; rm -rf "$2.new"; mkdir "$2.new"; tar -C "$2.new" --strip-components=1 --no-same-owner -xpf -; test -d "$2.new/bin"; mv "$2.new" "$2"' sh "$hh/.local/opt/$name" "$d") ||
        { fail head-lmice "could not copy $name $ver for $HEAD: $(printf '%s\n' "$o" | tail -n 1)"; return; }
      echo "wrote=$d"
    fi
    case " $copied " in *" $name "*) ;; *)
      copied="$copied $name"
      # shellcheck disable=SC2016
      hrun sh -c 'printf "%s\n" "$2" > ".local/state/linuxmice/tools/$1.commit" && { grep -qxF "program $1" .local/state/linuxmice/added.txt 2>/dev/null || printf "program %s\n" "$1" >> .local/state/linuxmice/added.txt; }' sh "$name" "${ver##*-}" >/dev/null
      ;;
    esac
    o=$(hrun ln -sfn "$d/bin/$l" "$hh/.local/bin/$l") || { fail head-lmice "could not link $l for $HEAD: $(printf '%s\n' "$o" | tail -n 1)"; return; }
  done
  hrun test -x "$hh/.local/bin/lmice" >/dev/null || { fail head-lmice "the owner's lmice is not a build its install line placed ($oh/.local/opt/lmice), so there is none to copy"; return; }
  for f in github-releases-token github-releases; do
    src=$oh/.config/linuxmice/$f; dst=$hh/.config/linuxmice/$f
    $s test -s "$src" </dev/null || continue
    # Exit 3: the head's copy is the same already.
    # shellcheck disable=SC2016
    $s cat "$src" </dev/null | hrun_in sh -c 'umask 077; rm -f "$1.new"; cat > "$1.new" || exit 1; if cmp -s "$1.new" "$1"; then rm -f "$1.new"; exit 3; fi; chmod 600 "$1.new" && mv -f "$1.new" "$1"' sh "$dst" >/dev/null
    case $? in
    0) echo "wrote=$dst" ;;
    3) ;;
    *) fail head-lmice "could not give $HEAD $f"; return ;;
    esac
  done
  hf=$hh/.config/linuxmice/fleet
  if ! hrun test -e "$hf" >/dev/null && ! hrun test -L "$hf" >/dev/null && $s test -d "$oh/.config/linuxmice/fleet/.git" </dev/null; then
    # shellcheck disable=SC2016
    o=$($s tar -C "$oh/.config/linuxmice" -cf - fleet </dev/null | hrun_in sh -c 'set -e; rm -rf "$1.new"; mkdir "$1.new"; tar -C "$1.new" --strip-components=1 --no-same-owner -xpf -; test -d "$1.new/.git"; mv "$1.new" "$1"' sh "$hf") ||
      { fail head-lmice "could not carry the owner's fleet folder: $(printf '%s\n' "$o" | tail -n 1)"; return; }
    echo "wrote=$hf"
    carried=yes
  fi
  if [ ! -e "/var/lib/systemd/linger/$HEAD" ]; then
    $s loginctl enable-linger "$HEAD" </dev/null || { fail head-lmice "loginctl enable-linger $HEAD refused"; return; }
    echo "wrote=/var/lib/systemd/linger/$HEAD"
  fi
  n=0
  # The head's user manager, started by linger: systemctl --user reaches it
  # through its private socket (a server may have no session bus).
  while ! $s test -S "/run/user/$hu/systemd/private" </dev/null && [ "$n" -lt 30 ]; do sleep 1; n=$((n + 1)); done
  if [ -n "${carried:-}" ]; then
    # A carried folder keeps no remote or push key of the owner's.
    hrun git -C "$hf" remote remove origin >/dev/null 2>&1
    hrun git -C "$hf" config --unset core.sshCommand >/dev/null 2>&1
    echo "head_said=carried the owner's fleet folder (its record so far), without its remote"
  fi
  # head_as CMD: CMD as the head, its output said; a failure stops the step.
  head_as() {
    o=$(hrun "$@") || { fail head-lmice "$*, as $HEAD: $(printf '%s\n' "$o" | grep -v '^[[:space:]]*$' | tail -n 1)"; return 1; }
    printf '%s\n' "$o" | grep -v '^[[:space:]]*$' | sed "s|^|head_said=$*: |"
  }
  rs=$(HEAD_READ=hrun head_source "$hf" "$hh/.config/linuxmice/github-releases")
  source=${rs:+yes} repo='' rhost=''
  [ "$rs" = fleet ] || repo=$rs
  # tools install reads releases on release_host, which standalone writes
  # only after it (this machine, as lmice names it): without it a fresh
  # head got no GUI.
  [ -z "$repo" ] || rhost=$(hostname 2>/dev/null </dev/null | cut -d. -f1)
  # The GUI from the fleet's releases, when the owner had none to copy,
  # before standalone --gui, which then makes it the head's service in one
  # run (and says nothing of a GUI about to come).
  if ! $s test -e "$hh/.local/bin/micedale" </dev/null; then
    o=
    if [ -n "$source" ] && o=$(hrun env ${repo:+LMICE_GITHUB_RELEASES=$repo} ${rhost:+LMICE_RELEASE_HOST=$rhost} lmice tools install micedale -y); then
      printf '%s\n' "$o" | grep -v '^[[:space:]]*$' | sed 's|^|head_said=lmice tools install micedale -y: |'
    else
      echo "head_said=the GUI is not installed for $HEAD: $(printf '%s\n' "${o:-the fleet file names no release source (github_releases)}" | grep -v '^[[:space:]]*$' | tail -n 1)"
    fi
  fi
  head_as lmice fleet standalone --gui -y || return
  head_as lmice schedules on attention -y || return
  head_as lmice schedules on fleet -y || return
  # The head's fleet key, which a site's lmice-reader trusts (lmice server
  # members add prints it as --head-key): made as the head, as lmice fleet
  # join makes it, when it has none, so the head reads its sites without
  # the install site of step 8.
  fk=.local/state/linuxmice/fleet/id_ed25519
  if ! hrun test -e "$hh/$fk" >/dev/null && ! hrun test -e "$hh/$fk.pub" >/dev/null; then
    hn=$(hostname -s 2>/dev/null </dev/null)
    # shellcheck disable=SC2016 # expanded by the head's own shell
    o=$(hrun sh -c 'umask 077 && mkdir -p "${1%/*}" && chmod 700 "${1%/*}" && ssh-keygen -q -t ed25519 -N "" -C "linuxmice-fleet@$2" -f "$1"' sh "$hh/$fk" "${hn:-head}") ||
      { fail head-lmice "could not make $HEAD's fleet key: $(printf '%s\n' "$o" | tail -n 1)"; return; }
    echo "wrote=$hh/$fk.pub"
    echo "head_said=its fleet key made (~/$fk), the key a site's lmice-reader trusts"
  fi
  # A head never updates itself (Attention says a new version exists, and
  # the owner approves it with one line; lmice-go's headupdates.go): no
  # daily update, and one turned on before goes off.
  # systemd's own off, as the head, so any lmice the head has does it.
  tw=.config/systemd/user/timers.target.wants/lmice-tools.timer
  if hrun test -e "$hh/$tw" >/dev/null; then
    # shellcheck disable=SC2016 # expanded by the head's own shell
    o=$(hrun sh -c 'systemctl --user disable --now lmice-tools.timer >/dev/null 2>&1; rm -f "$1"; ! test -e "$1"' sh "$tw") ||
      { fail head-lmice "could not turn $HEAD's daily update off (lmice-tools.timer), as $HEAD: $(printf '%s\n' "$o" | tail -n 1)"; return; }
    echo "head_said=the daily update (lmice-tools.timer) turned off"
  fi
  echo "head_said=no daily update: a fleet's head takes a new release on your yes; its Attention names a newer signed release with the line that installs it"
  echo "done=head-lmice"
}

# head_source FLEETDIR RECORD: "fleet" when the head's fleet file names a
# release source, else the GitHub releases repository (OWNER/NAME) the
# install line recorded, else nothing. A fresh head has no fleet file yet
# (standalone writes one, its github_releases from that record), so the
# record decides then (without it a fresh head got no GUI and no daily
# update).
# Both are the head's files, so they are read as the head (HEAD_READ, its
# runner in head-lmice), never by root through a link it may have planted.
head_source() {
  hr=${HEAD_READ:-$s}
  # The glob is the head's folder's, so it is expanded where $hr can read it.
  # shellcheck disable=SC2016 # expanded by the shell $hr runs
  if $hr sh -c 'grep -qE "^[[:space:]]*(github_releases|forgejo_url)[[:space:]]*=" "$1"/*.toml 2>/dev/null' sh "$1" 2>/dev/null </dev/null; then
    echo fleet
    return
  fi
  # shellcheck disable=SC2016
  r=$($hr sh -c 'head -n 1 "$1" 2>/dev/null' sh "$2" 2>/dev/null </dev/null | tr -d '[:space:]')
  case "$r" in */*/* | *[!A-Za-z0-9._/-]*) ;; ?*/?*) echo "$r" ;; esac
}

head_step() {
  case "$1" in
  head-watch) head_watch ;;
  head-backup) head_backup ;;
  head-account) head_account ;;
  head-keys) head_keys ;;
  head-probe) head_probe ;;
  head-polkit) head_polkit ;;
  head-lmice) head_lmice ;;
  head-members)
    if wg_members_write; then echo "done=head-members"; else fail head-members "could not write /etc/linuxmice/$PRIVATE.members"; fi ;;
  head-sudo) head_sudo ;;
  *) fail "$1" "not a step" ;;
  esac
}
