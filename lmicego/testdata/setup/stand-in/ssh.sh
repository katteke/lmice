#!/bin/sh
# A stand-in for ssh: answers lmice setup's scripts by their content, from
# canned answers; logs what it was asked (its last argument and stdin).
W=$(dirname "$(dirname "$0")")
F=$W/fixtures
for a; do last=$a; done
target=""; prev=""
for a; do [ "$a" = "$last" ] && target=$prev; prev=$a; done
in=$(cat)
mkdir -p "$W/log"; n=$LOGCASE-$(ls "$W/log" | grep -c "^$LOGCASE-")
n=$(printf '%s-%03d' "$LOGCASE" "$(ls "$W/log" | grep -c "^$LOGCASE-")")
{ printf 'TARGET: %s\n' "${target##*@}"; printf 'LAST:\n%s\n' "$last"; printf 'STDIN:\n%s\n' "$in"; } > "$W/log/$n.txt"
script=$last
case "$last" in "sh -c "*|"'sh' '-c' "*) eval "set -- $last"; script=$3 ;; esac
printf '%s' "$script" > "$W/log/$n.script"
text="$script
$in"
dev=""
case "$target" in
*100.64.0.20) dev=box1 ;; *100.64.0.31) dev=dev1 ;; *100.64.0.32) dev=dev2 ;; *100.64.0.33) dev=dev3 ;; *100.64.0.34) dev=hub1 ;;
esac
case " ${FAKE_DOWN:-} " in *" $dev "*) echo "ssh: connect to host ${target##*@} port 22: Connection timed out" >&2; exit 255 ;; esac
case "$text" in
*'; cat "$f"; fi'*)
  case "$dev:$text" in
  dev1:*".config/linuxmice/setup.toml"*) echo LMICE_SETUP_END; cat "$F/dev1.toml" ;;
  dev3:*".config/linuxmice/setup.toml"*) [ -n "${FAKE_BAD:-}" ] && { echo LMICE_SETUP_END; printf 'device = "dev3"\nsystem = "arch"\nextra = 1\n'; } ;;
  hub1:*"setups'/'gone1.toml"*|hub1:*"setups/gone1.toml"*) echo LMICE_SETUP_END; cat "$F/gone1.toml" ;;
  hub1:*"setups'/'dev1.toml"*|hub1:*"setups/dev1.toml"*) echo LMICE_SETUP_END; cat "$F/dev1.toml" ;;
  esac
  exit 0 ;;
*'mv "$f.new" "$f"; echo saved'*)
  if [ "${FAKE_WRITE:-}" = "$dev" ]; then echo 'mkdir: cannot create directory: Read-only file system'; exit 1; fi
  echo saved; exit 0 ;;
*'echo "date=$(date +%F)"'*) cat "$F/observe-$dev.txt" 2>/dev/null || { echo 'sh: 1: pacman: not found'; }; exit 0 ;;
*'echo "tool='*) echo "tool=lmice|/home/alice/.local/bin/lmice|1700000000||||0|0|0|0|0|0|"; exit 0 ;;
*'pf=$p|$f'*) printf '%s\n' 'pf=git|/usr/bin/git' 'pf=git|/usr/bin/git' 'pf=ripgrep|/usr/bin/rg' 'pf=fd-find|/usr/bin/fdfind' 'pf=python3-requests|/usr/lib/python3/dist-packages/requests/__init__.py' 'pf=localpkg|/usr/bin/localpkg' 'pf=bad name|/usr/bin/x'; exit 0 ;;
*'files=there'*) echo "${FAKE_FILES:-files=there}"; exit 0 ;;
*'echo lookup=done'*)
  case "$text" in *'pacman -Si'*) cat "$F/avail-arch.txt" ;; *) cat "$F/avail-debian.txt" ;; esac; exit 0 ;;
*'trimmed='*)
  printf '%s\n' "$text" | sed -n "s/^awk -v names=' \(.*\) ' -v note.*/\1/p" | tr ' ' '\n' | sed 's/^/trimmed=/'; exit 0 ;;
*'tar -cf -'*) exit 0 ;;
*'tar --skip-old-files'*) exit 0 ;;
esac
# An install: done= for what it names, but FAKE_FAIL's names.
{
  printf '%s\n' "$text" | sed -n 's/.*for n in \([^;]*\); do .*done=\$n.*/\1/p' | tr ' ' '\n'
  printf '%s\n' "$text" | sed -n 's/.*for id in \([^;]*\); do .*/\1/p' | tr ' ' '\n'
  printf '%s\n' "$text" | grep -o "echo 'done=[^']*'" | sed "s/echo 'done=//; s/'\$//"
  printf '%s\n' "$text" | sed -n "s/^export LC_ALL=C; n='\([^']*\)'; t=.*/\1/p"
  printf '%s\n' "$text" | grep -q 'echo done=mise' && echo mise
} | while IFS= read -r x; do
  [ -n "$x" ] || continue
  case ",${FAKE_FAIL:-}," in *",$x,"*) continue ;; esac
  echo "done=$x"
done
printf '%s\n' "$text" | sed -n "s/^mise install --yes '\([^']*\)'.*/\1/p" | while IFS= read -r x; do
  case ",${FAKE_FAIL:-}," in *",$x,"*) echo "failed: $x"; continue ;; esac
  echo "runtime=$x"
done
case "$text" in *'log=$(mktemp)'*) echo 'last line of the log' ;; esac
case "$text" in *"fail=\$n|"*) case ",${FAKE_FAIL:-}," in *",release,"*) echo "fail=x|its sha256 is not the one its vendor published: not installed" ;; esac ;; esac
exit 0
