# lmice heat --now on a Mac: what uses the CPU right now, by process, from
# macOS's own ps read twice $secs seconds apart (each process's CPU time, to
# the hundredth of a second); lmice groups them by the app each belongs to.
# Read-only, no root. macOS gives the CPU's temperature to no reader without
# root, so none is read. lmice sets $secs before this.
echo "os=darwin"
echo "cpus=$(sysctl -n hw.ncpu 2>/dev/null)"
echo "temp-none=macOS shows the CPU's temperature to no reader without root"
echo "--a"
LC_ALL=C ps -A -o pid=,time=,comm=
sleep "$secs"
echo "--b"
LC_ALL=C ps -A -o pid=,time=,comm=
