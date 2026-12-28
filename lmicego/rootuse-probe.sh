# lmice rootuse probe (read-only, POSIX sh): which commands sudo ran on this
# machine over the last DAYS days, counted from sudo's own lines in the
# journal. Nothing is changed. Only program names, words from LinuxMice's
# fixed list (status, list, -S ...), unit names, account names and counts
# leave the machine: never a command line, an argument outside that list or
# a working folder, which can hold secrets.
# lmice-go sets DAYS, PROGRAMS, WRAPPERS and WORDS above this line.
#
# Output, one per line (fields split by |):
#   now=EPOCH  since=EPOCH  user=NAME
#   unsupported=WHY
#   journal=ok | no-access | none
#   ran=PROGRAM|INNER|WORDS|TTY|UNIT|BY|AS|COUNT|LAST_EPOCH
#       INNER: the program a wrapper (env, nsenter, timeout ...) ran, when it
#       is one LinuxMice knows; WORDS: the listed words among its arguments;
#       TTY: 1 from a terminal, 0 without
#   refused=PROGRAM|TTY|UNIT|BY|REASON|COUNT|LAST_EPOCH
#   unread=COUNT                a sudo line whose text is not plain text
#   done=ok
LC_ALL=C; export LC_ALL
case "$DAYS" in ''|*[!0-9]*) DAYS=7 ;; esac
if [ "$(uname -s)" != Linux ]; then
  echo "unsupported=$(uname -s) keeps sudo's lines elsewhere (macOS: the unified log); only Linux is read"
  exit 0
fi
now=$(date +%s)
since=$((now - DAYS * 86400))
echo "now=$now"
echo "since=$since"
echo "user=$(id -un)"

if [ -n "$ROOTUSE_FIXTURE" ]; then
  echo "journal=ok"
  lines() { cat "$ROOTUSE_FIXTURE"; }
elif ! command -v journalctl >/dev/null 2>&1; then
  echo "journal=none"
  lines() { :; }
elif [ -n "$(journalctl -q -n1 -o cat _PID=1 2>/dev/null)" ]; then
  echo "journal=ok"
  lines() {
    journalctl -S "@$since" -q _COMM=sudo -o json \
      --output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT 2>/dev/null
  }
else
  echo "journal=no-access"
  lines() { :; }
fi

lines | awk -v programs=" $PROGRAMS " -v wrappers=" $WRAPPERS " -v words=" $WORDS " '
# value of a string field in one line of journalctl -o json, escapes gone
function field(s, name,   i, rest) {
  i = index(s, "\"" name "\":\"")
  if (!i) return ""
  rest = substr(s, i + length(name) + 4)
  return substr(rest, 1, index(rest, "\"") - 1)
}
function base(p) { sub(/.*\//, "", p); return p }
function listed(list, w) { return w != "" && index(list, " " w " ") > 0 }
function keep(w) {
  if (listed(words, w) && !(w in seen)) { seen[w] = 1; found = found (found == "" ? "" : " ") w }
}
function clean(s, allowed, n) { gsub(allowed, "?", s); return substr(s, 1, n) }
{
  line = $0
  if (index(line, "\"MESSAGE\":[")) { unread++; next }
  gsub(/\\./, "_", line)
  msg = field(line, "MESSAGE")
  c = index(msg, " ; COMMAND=")
  if (!c) next
  unit = field(line, "_SYSTEMD_USER_UNIT")
  if (unit == "") unit = field(line, "_SYSTEMD_UNIT")
  if (unit == "") unit = "-"
  gsub(/[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]+(-[0-9a-f]+)*/, "*", unit)
  gsub(/[0-9]+/, "N", unit)
  unit = clean(unit, "[^A-Za-z0-9@._*:+-]", 80)
  t = field(line, "__REALTIME_TIMESTAMP"); t = substr(t, 1, length(t) - 6) + 0

  sub(/^ +/, "", msg)
  s = index(msg, " : ")
  by = clean(substr(msg, 1, s - 1), "[^A-Za-z0-9._-]", 32)
  head = substr(msg, s + 3, c - s - 3)
  cmd = substr(msg, c + 11)
  tty = 0
  if (match(head, /TTY=[^ ;]+/)) { v = substr(head, RSTART + 4, RLENGTH - 4); if (v != "unknown") tty = 1 }
  as = "root"
  if (match("; " head, /; USER=[^ ;]+/)) { v = substr("; " head, RSTART + 7, RLENGTH - 7); as = clean(v, "[^A-Za-z0-9._-]", 32) }

  n = split(cmd, w, " ")
  prog = base(w[1])
  if (w[1] == "list") prog = "sudo -l"
  else if (w[1] == "validate") prog = "sudo -v"
  else prog = clean(prog, "[^A-Za-z0-9._+@-]", 40)

  # refused: the first part of what sudo wrote holds no NAME=VALUE
  first = head; sub(/ ; .*/, "", first)
  if (index(first, "=") == 0) {
    why = first; gsub(/[^A-Za-z0-9 ,.-]/, "", why); why = substr(why, 1, 60)
    k = prog "|" tty "|" unit "|" by "|" why
    rn[k]++; if (t > rl[k]) rl[k] = t
    next
  }

  inner = ""; from = 2
  if (listed(wrappers, prog)) {
    for (i = 2; i <= n; i++) if (w[i] !~ /^-/ && listed(programs, base(w[i]))) { inner = base(w[i]); from = i + 1; break }
  }
  found = ""; split("", seen)
  for (i = from; i <= n; i++) {
    a = w[i]
    if (a ~ /^--/) { sub(/=.*/, "", a); keep(a); continue }
    if (a ~ /^-[A-Za-z]+$/) { keep(a); for (j = 2; j <= length(a); j++) keep("-" substr(a, j, 1)); continue }
    if (a ~ /^-[A-Za-z]/) { keep(substr(a, 1, 2)); continue }
    if (a ~ /^-/) continue
    if (index(a, "=")) { keep("="); continue }
    keep(a)
  }
  k = prog "|" inner "|" found "|" tty "|" unit "|" by "|" as
  rc[k]++; if (t > last[k]) last[k] = t
}
END {
  for (k in rc) print "ran=" k "|" rc[k] "|" last[k]
  for (k in rn) print "refused=" k "|" rn[k] "|" rl[k]
  if (unread) print "unread=" unread
}'
echo "done=ok"
