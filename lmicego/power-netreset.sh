#!/bin/sh
# lmice power recover, the adapter part (tweak recover-adapter): a USB
# network adapter whose firmware hangs stays hung until it is plugged in
# again. Run every minute by lmice-netreset.timer, this resets such an
# adapter on its USB port (its USB device unbound and bound again, as
# unplugging it would), and logs each decision in one line (journalctl -t
# lmice-netreset). Two rules:
#   not connected   NetworkManager failed to connect it 3 times in the
#                   last 20 minutes; at most one reset every 15 minutes.
#   cannot send     it is connected with a default route through it, but
#                   its gateway does not answer a ping through it on 2
#                   checks in a row, or on 1 check when the kernel logged
#                   a firmware hang for it since the last run, or when
#                   it is the second run in 15 minutes that saw one (a
#                   first kernel line while the gateway answers is 1
#                   failed check); at most one reset every 10 minutes. No default route
#                   through it, or the interface not up: no check, no
#                   reset.
# Either rule: at most 3 resets an hour per adapter. After a reset it waits
# up to 90 s for the gateway to answer through the adapter again and logs
# whether it did. Nothing else is touched: no other interface, not
# NetworkManager, never the machine.
# State in /run/lmice-netreset: IF (the last reset's time), IF.why (its
# rule and reason), IF.resets (one line per reset, the last 20: TIME RULE
# back|down SECONDS REASON), IF.check (the last gateway check), IF.fails
# (failed checks in a row), .lastrun, .kcursor (where the last run's
# reading of the kernel's journal stopped).
# lmice-netreset version @VERSION@
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
sys=/sys state=/run/lmice-netreset
# The kernel's words for a firmware hang (lmice's adapter-hang.txt).
hang='@HANG@'
# A test runs it against its own folder: sys/ and run/ there, its stand-ins
# for nmcli, journalctl, ip, ping, sleep and logger in bin/.
if [ -n "${LMICE_NETRESET_TEST:-}" ]; then
  t=$LMICE_NETRESET_TEST sys=$t/sys state=$t/run PATH=$t/bin:$PATH
fi
now=$(date +%s)
since=$(cat "$state/.lastrun" 2>/dev/null || echo 0)
case "$since" in ''|*[!0-9]*) since=0 ;; esac
# The kernel's journal is read on from where the last run stopped (its
# cursor in .kcursor), so each line is read once: --since has whole
# seconds, and a line in the second a run started would be read twice.
# No cursor, one the journal no longer has, or a last run over 30 minutes
# ago: the last 3 minutes.
cur=
if [ "$since" -gt $((now - 1800)) ]; then cur=$(cat "$state/.kcursor" 2>/dev/null) || cur=; else since=$((now - 180)); fi
echo "$now" > "$state/.lastrun"
log=$(journalctl -q -u NetworkManager --since "20 min ago" -o cat --no-pager 2>/dev/null) || exit 0
kout=
if [ -n "$cur" ]; then kout=$(journalctl -q -k --after-cursor "$cur" --show-cursor -o cat --no-pager 2>/dev/null) || cur=; fi
[ -n "$cur" ] || kout=$(journalctl -q -k --since "@$since" --show-cursor -o cat --no-pager 2>/dev/null) || kout=
cur=$(printf '%s\n' "$kout" | sed -n 's/^-- cursor: //p' | tail -n 1)
if [ -n "$cur" ]; then echo "$cur" > "$state/.kcursor"; fi
# The kernel's new lines in those words. A line counts for an adapter
# when it names its USB device (" 2-4:1.0: ") or its interface.
klog=$(printf '%s\n' "$kout" | grep -v '^-- cursor: ' | grep -iE "$hang") || klog=
say() { logger -t lmice-netreset "$*"; }
gateway() { ip -4 route show default dev "$1" 2>/dev/null | sed -n '1s/^default via \([0-9.]*\).*/\1/p'; }
reset() { # interface, USB device, rule, reason
  hour=$(awk -v t=$((now - 3600)) '$1 > t' "$state/$1.resets" 2>/dev/null | wc -l)
  if [ "$hour" -ge 3 ]; then
    say "$1: $4; no reset: $hour resets in the last hour already (at most 3 an hour); plug the adapter in again"
    return
  fi
  echo "$now" > "$state/$1"
  say "$1: $4; resetting its USB device $2 automatically"
  echo "$2" > "$sys/bus/usb/drivers/usb/unbind" 2>/dev/null
  sleep 2
  echo "$2" > "$sys/bus/usb/drivers/usb/bind" 2>/dev/null || { sleep 3; echo "$2" > "$sys/bus/usb/drivers/usb/bind"; } ||
    say "$1: USB device $2 did not come back; plug the adapter in again"
  # Back: NetworkManager connects it again and its gateway answers through
  # it, within 90 s.
  waited=0 result=down g=
  while [ "$waited" -lt 90 ]; do
    sleep 5
    waited=$((waited + 5))
    g=$(gateway "$1")
    if [ -n "$g" ] && ping -c 1 -W 2 -I "$1" "$g" >/dev/null 2>&1; then
      result=back
      break
    fi
  done
  if [ "$result" = back ]; then
    after="back: its gateway $g answered through it $waited s after the reset"
  else
    after="not back: no gateway answered through it within 90 s of the reset; plug the adapter in again"
  fi
  say "$1: $after"
  echo "$now $3 $4; $after" > "$state/$1.why"
  echo "$now $3 $result $waited $4" >> "$state/$1.resets"
  tail -n 20 "$state/$1.resets" > "$state/$1.resets.new" && mv "$state/$1.resets.new" "$state/$1.resets"
}
for n in "$sys"/class/net/*; do
  [ -e "$n/device" ] || continue
  d=$(readlink -f "$n/device")
  case "$d" in */usb[0-9]*) ;; *) continue ;; esac
  i=${n##*/}
  u=$(basename "$(dirname "$d")")
  case "$u" in [0-9]*-[0-9]*) ;; *) continue ;; esac
  case "$u" in *[!0-9.-]*) continue ;; esac
  last=$(cat "$state/$i" 2>/dev/null || echo 0)
  case "$last" in ''|*[!0-9]*) last=0 ;; esac
  case "$(nmcli -g GENERAL.STATE device show "$i" 2>/dev/null)" in
  100*)
    gw=$(gateway "$i")
    if [ -z "$gw" ] || [ "$(cat "$n/operstate" 2>/dev/null)" != up ]; then
      echo "$now skip - no default route through it, or it is not up" > "$state/$i.check"
      rm -f "$state/$i.fails"
      continue
    fi
    why= silent=
    ping -c 2 -W 2 -I "$i" "$gw" >/dev/null 2>&1 || { why="its gateway $gw does not answer through it"; silent=1; }
    k=$(printf '%s\n' "$klog" | grep -F -e " $u:" -e " $i:" -e " $i " | tail -n 1)
    [ -z "$k" ] || why="${why:+$why, and }the kernel logged: $k"
    # Runs that saw a firmware hang for it, the last 15 minutes: a second
    # one is hung even while small pings to the gateway still pass (its
    # sending stalls between them, and so does every lookup through it).
    if [ -n "$k" ]; then echo "$now" >> "$state/$i.hangs"; fi
    hangs=$(awk -v t=$((now - 900)) '$1 > t' "$state/$i.hangs" 2>/dev/null | wc -l)
    if [ "$hangs" -gt 0 ]; then
      awk -v t=$((now - 900)) '$1 > t' "$state/$i.hangs" > "$state/$i.hangs.new" 2>/dev/null && mv -f "$state/$i.hangs.new" "$state/$i.hangs"
    else
      rm -f "$state/$i.hangs"
    fi
    fails=$(cat "$state/$i.fails" 2>/dev/null || echo 0)
    case "$fails" in ''|*[!0-9]*) fails=0 ;; esac
    if [ -z "$why" ]; then
      echo "$now ok $gw its gateway answers" > "$state/$i.check"
      [ "$fails" -eq 0 ] || say "$i: its gateway $gw answers again; no reset"
      rm -f "$state/$i.fails"
      continue
    fi
    fails=$((fails + 1))
    # A firmware hang the kernel logged, with the gateway silent: hung
    # now, no second check needed.
    if [ -n "$k" ] && [ -n "$silent" ] && [ "$fails" -lt 2 ]; then fails=2; fi
    # A second firmware hang within 15 minutes: hung now too.
    if [ -n "$k" ] && [ "$hangs" -ge 2 ] && [ "$fails" -lt 2 ]; then fails=2; why="$why ($hangs firmware hangs in 15 minutes)"; fi
    echo "$now fail $gw $why" > "$state/$i.check"
    if [ "$fails" -lt 2 ]; then
      echo "$fails" > "$state/$i.fails"
      say "$i: $why; 1 failed check, a reset follows a second in a row"
    elif [ $((now - last)) -lt 600 ]; then
      echo "$fails" > "$state/$i.fails"
      say "$i: $why; $fails failed checks in a row, but no reset: the last was $(((now - last) / 60)) minutes ago (at most one every 10 minutes)"
    else
      rm -f "$state/$i.fails"
      reset "$i" "$u" gateway "connected but cannot send, $fails failed checks in a row: $why"
    fi
    ;;
  *)
    rm -f "$state/$i.fails" "$state/$i.check"
    fails=$(printf '%s\n' "$log" | grep -cF "device ($i): Activation: failed for connection")
    [ "$fails" -ge 3 ] || continue
    [ $((now - last)) -ge 900 ] || continue
    reset "$i" "$u" connect "NetworkManager failed to connect it $fails times in 20 minutes"
    ;;
  esac
done
exit 0
