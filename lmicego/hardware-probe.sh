export LC_ALL=C
echo "arch=$(uname -m)"
if [ "$(uname -s)" = Darwin ]; then
  echo os=macos
  echo "product=$(sysctl -n hw.model)"
  echo "vendor=Apple"
  echo "cpu=$(sysctl -n machdep.cpu.brand_string)"
  echo "cores=$(sysctl -n hw.physicalcpu)"
  echo "threads=$(sysctl -n hw.logicalcpu)"
  echo "memory_bytes=$(sysctl -n hw.memsize)"
  for d in $(diskutil list physical 2>/dev/null | awk '/^\/dev\/disk/{print $1}'); do
    diskutil info "$d" | awk -F: -v d="${d#/dev/}" '
      /Device \/ Media Name/{sub(/^ +/,"",$2); m=$2}
      /Disk Size/{split($2,a,"[()]"); split(a[2],b," "); s=b[1]}
      /Solid State/{ss=($2 ~ /Yes/)}
      /Protocol/{sub(/^ +/,"",$2); p=$2}
      END{print "disk=" d "|" s "|" (ss?0:1) "|" p "|" m}'
  done
  system_profiler SPDisplaysDataType -detailLevel basic 2>/dev/null | awk -F': ' '/Chipset Model/{print "gpu=" $2}'
  exit 0
fi
echo os=linux
if [ ! -r /sys/class/dmi/id/product_name ] && grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
  # WSL: the hardware is Windows'; ask Windows (ADR 0072).
  echo wsl=1
  # lmice's way to run Windows' PowerShell from WSL (WIN_FN in transport.rs).
  pw=powershell.exe; command -v "$pw" >/dev/null 2>&1 || pw=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
  b=/proc/sys/fs/binfmt_misc
  if [ -d "$b" ] && [ ! -e "$b/WSLInterop" ] && [ ! -e "$b/WSLInterop-late" ]; then
    # Another WSL distribution's systemd can drop this when it stops; put
    # back by lmice-root where it is installed (ADR 0108).
    if [ -x /usr/libexec/linuxmice/lmice-root ]; then sudo -n /usr/libexec/linuxmice/lmice-root wsl-interop >/dev/null 2>&1
    else sudo -n sh -c "echo ':WSLInterop:M::MZ::/init:PF' > $b/register" 2>/dev/null; fi
  fi
  if [ -z "${WSL_INTEROP:-}" ]; then
    for s in $(ls -t /run/WSL/*_interop 2>/dev/null); do export WSL_INTEROP="$s"; break; done
  fi
  # hardware.ps1 on Windows' PowerShell, as plain text on its stdin
  # (hardwareScript fills it in: wslPowerShellLine).
@WINDOWS@
  grep -qw avx2 /proc/cpuinfo && echo avx2=1
  exit 0
fi
for f in sys_vendor product_name product_version product_family board_name; do
  [ -r /sys/class/dmi/id/$f ] && echo "dmi_$f=$(cat /sys/class/dmi/id/$f)"
done
lscpu | awk -F: '
  /^Model name/{sub(/^ +/,"",$2); print "cpu=" $2}
  $1 == "CPU(s)" {gsub(/ /,"",$2); print "threads=" $2}
  /^Core\(s\) per socket/{gsub(/ /,"",$2); c=$2}
  /^Socket\(s\)/{gsub(/ /,"",$2); s=$2}
  END{if (c && s) print "cores=" c*s}'
grep -qw avx2 /proc/cpuinfo && echo avx2=1
grep -qw avx /proc/cpuinfo && echo avx=1
awk '/^MemTotal/{print "memory_bytes=" $2*1024}' /proc/meminfo
lsblk -dn -b -e 7,11,251,252 -o NAME,SIZE,ROTA,TRAN,MODEL 2>/dev/null | awk '{n=$1; s=$2; r=$3; t=$4; $1=$2=$3=$4=""; sub(/^ +/,""); print "disk=" n "|" s "|" r "|" t "|" $0}'
command -v lspci >/dev/null && lspci | grep -Ei 'vga|3d controller|display' | sed 's/^[^ ]* [^:]*: */gpu=/'
# The root reads through lmroot (lmiceroot/caller.sh, which hardware.go puts
# first): lmice-root where it is installed (ADR 0108), else sudo -n.
if [ -n "$lmr" ]; then
  lmroot memory-slots 2>/dev/null | awk -F': ' '
    function flush() { if (loc != "") print "slot=" loc "|" size "|" type "|" speed; loc = size = type = speed = "" }
    /^Memory Device/{flush()}
    /Maximum Capacity/{print "memory_max=" $2}
    /^\tSize:/{size=$2}
    /^\tType:/{type=$2}
    /^\tSpeed:/{speed=$2}
    /^\tLocator:/{loc=$2}
    END{flush()}'
  lmroot cpu-watts 2>/dev/null
fi
# The CPU's measured power (cpupower.go): whether the counter, the probe
# service's snapshot and lmice heat's record are here, then the counter's
# readings lmice heat recorded in its last 8 day files.
[ -e /sys/class/powercap/intel-rapl:0/energy_uj ] && echo rapl=1
[ -r "$lmr_snap/taken" ] && echo probe=1
# Each disk's wear, as lmice-disk-wear.service read it (diskwear.go).
[ -r "$lmr_snap/disk-wear" ] && echo "disk_wear_read=$(cat "$lmr_snap/disk-wear")"
h="$HOME/.local/state/linuxmice/heat"
if [ -n "$(find "$h" -maxdepth 1 -name '*.jsonl' -mmin -120 2>/dev/null | head -n 1)" ]; then
  echo heat=1
fi
ls "$h"/*.jsonl 2>/dev/null | tail -n 8 | while read -r f; do
  grep -o '"cpu_energy":{[^}]*}' "$f" | sed 's/^"cpu_energy":/energy=/'
done
