export LC_ALL=C
os=$(uname -s)
echo "os=$os"
# lmice in ~/.local/bin, where LinuxMice installs it, else on PATH (the package's).
l="$HOME/.local/bin/lmice"; [ -x "$l" ] || l=$(command -v lmice 2>/dev/null) || l=
if [ -n "$l" ]; then "$l" --version 2>/dev/null | awk 'NR==1{print "lmice=" $2} /^committed /{print "lmice_committed=" $2}'; fi
echo "kernel=$(uname -r)"
echo "arch=$(uname -m)"
if [ "$os" = Linux ]; then
  echo "cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc)"
  read l1 l5 l15 rest < /proc/loadavg; echo "load=$l1|$l5|$l15"
  read up rest < /proc/uptime; echo "uptime_seconds=${up%.*}"
  # CPU busy over half a second: two reads of /proc/stat's first line.
  read c u n s i w q sq st rest < /proc/stat; b1=$((u+n+s+q+sq+st)); t1=$((b1+i+w))
  sleep 0.5
  read c u n s i w q sq st rest < /proc/stat; b2=$((u+n+s+q+sq+st)); t2=$((b2+i+w))
  [ "$t2" -gt "$t1" ] && echo "cpu_percent=$(( (b2-b1)*100/(t2-t1) ))"
  awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^SwapTotal:/{st=$2} /^SwapFree:/{sf=$2} END{print "memory="t"|"a; print "swap="st"|"sf}' /proc/meminfo
  fans=0
  for h in /sys/class/hwmon/hwmon*; do
    [ -d "$h" ] || continue
    name=$(cat "$h/name" 2>/dev/null)
    for t in "$h"/temp*_input; do
      [ -r "$t" ] || continue
      b=${t%_input}
      label=$(cat "${b}_label" 2>/dev/null || echo "${b##*/}")
      high=$(cat "${b}_max" 2>/dev/null || cat "${b}_crit" 2>/dev/null)
      echo "temp=$name $label|$(cat "$t" 2>/dev/null)|$high"
    done
    for f in "$h"/fan*_input; do
      [ -r "$f" ] || continue
      b=${f%_input}; fans=1
      echo "fan=$name ${b##*/}|$(cat "$f" 2>/dev/null)|$(cat "${b}_max" 2>/dev/null)"
    done
  done
  if [ "$fans" = 0 ]; then
    for f in /sys/devices/platform/applesmc.768/fan*_input; do
      [ -r "$f" ] || continue
      b=${f%_input}
      echo "fan=applesmc ${b##*/}|$(cat "$f" 2>/dev/null)|$(cat "${b}_max" 2>/dev/null)"
    done
  fi
  for p in /sys/class/power_supply/BAT*; do
    [ -r "$p/capacity" ] && echo "battery=$(cat "$p/capacity")|$(cat "$p/status" 2>/dev/null)"
  done
  case "$(cat /proc/sys/kernel/osrelease 2>/dev/null)" in *[Mm]icrosoft*) wsl=1 ;; *) wsl= ;; esac
  if [ -n "$wsl" ]; then
    # WSL: its own disk, and C:, where Windows keeps that disk's file.
    echo wsl=1
    df -kP / 2>/dev/null | awk 'NR==2 {print "disk=/|"$2"|"$4}'
    df -kP /mnt/c 2>/dev/null | awk 'NR==2 {print "disk=C:|"$2"|"$4}'
    # Running Windows programs: another WSL distribution's systemd can drop
    # the registration for the whole WSL machine when it stops.
    b=/proc/sys/fs/binfmt_misc
    [ -d "$b" ] && [ ! -e "$b/WSLInterop" ] && [ ! -e "$b/WSLInterop-late" ] && echo interop=off
    [ -n "${WSL_INTEROP:-}" ] || for s in $(ls -t /run/WSL/*_interop 2>/dev/null); do export WSL_INTEROP="$s"; break; done
    # Windows boot loggers (trace sessions that start at every boot) that
    # write into a user's folder: one left on by a diagnosis fills C: unseen.
    timeout 15 /mnt/c/Windows/System32/reg.exe query 'HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger' /s 2>/dev/null | tr -d '\r' | awk '
      function emit() { if (name != "" && start == "0x1" && tolower(file) ~ /^(c:|%systemdrive%)\\users\\/) print name "|" file }
      /^HKEY/ { emit(); n = split($0, part, "\\"); name = (n == 7) ? part[7] : ""; start = ""; file = ""; next }
      $1 == "Start" && $2 == "REG_DWORD" { start = $3 }
      $1 == "FileName" { sub(/^[ \t]*FileName[ \t]+REG_(EXPAND_)?SZ[ \t]+/, ""); file = $0 }
      END { emit() }' | while IFS='|' read -r name file; do
        path=/mnt/c/$(printf '%s' "$file" | sed 's/^[^\\]*\\//; s/\\/\//g')
        echo "boot_logger=$name|$file|$(stat -c %s "$path" 2>/dev/null || echo 0)"
      done
    # WSL's disk is a file on C:: whether C: is encrypted (BitLocker or
    # Windows Home's device encryption, read without administrator), and
    # whether Windows has a battery (a laptop). The line goes as plain text
    # on PowerShell's stdin (an empty line ends it), as every script lmice
    # runs on Windows.
    v=$(printf '%s\n\n' "\$b = (New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection'); \$p = [int][bool](Get-CimInstance Win32_Battery); \"\$b \$p\"" | timeout 25 /mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe -NoProfile -NonInteractive -Command - 2>/dev/null | tr -d '\r')
    set -- $v
    [ "${2:-}" = 1 ] && echo portable=1
    case "${1:-}" in
      1|6) echo "encryption=on|C: BitLocker; WSL's disk is a file on C:" ;;
      3) echo "encryption=encrypting|C: BitLocker encrypting; WSL's disk is a file on C:" ;;
      2|0) echo "encryption=off|C: not encrypted; WSL's disk is a file on C:" ;;
      4) echo "encryption=decrypting|C: BitLocker decrypting; WSL's disk is a file on C:" ;;
      5) echo "encryption=suspended|C: BitLocker suspended; WSL's disk is a file on C:" ;;
      8) echo "encryption=waiting|C: device encryption waiting for activation (sign in with a Microsoft account to protect its key); WSL's disk is a file on C:" ;;
      '') ;;
      *) echo "encryption=unknown|C: BitLocker state $1" ;;
    esac
  else
    # A device mounted at several places (btrfs subvolumes) counts once;
    # read-only media (an install stick, an image) are full by design.
    df -kPl 2>/dev/null | awk -v mounts="$(cat /proc/mounts 2>/dev/null)" 'BEGIN { n = split(mounts, m, "\n"); for (i = 1; i <= n; i++) { split(m[i], f, " "); type[f[2]] = f[3] } }
      NR>1 && $1 ~ /^\/dev\// && $1 !~ /^\/dev\/loop/ && $6 !~ /^\/(boot|snap)/ && !seen[$1]++ && type[$6] !~ /^(iso9660|udf|squashfs|erofs)$/ {print "disk="$6"|"$2"|"$4}'
  fi
  ps -eo pcpu=,rss=,comm= --sort=-pcpu 2>/dev/null | head -n 12 | awk '{c=$3; for(i=4;i<=NF;i++) c=c" "$i; print "process="$1"|"$2"|"c}'
  # Wired or wireless cards with a link but no IPv4: a lost DHCP lease or an
  # address conflict, which breaks services bound to that address.
  if [ -z "$wsl" ] && command -v ip >/dev/null 2>&1; then
    for n in /sys/class/net/*; do
      [ -e "$n/device" ] && [ "$(cat "$n/carrier" 2>/dev/null)" = 1 ] || continue
      ip -4 -o addr show dev "${n##*/}" 2>/dev/null | grep -q inet || echo "link_no_address=${n##*/}"
    done
  fi
  # No default route, IPv4 or IPv6: no way to the internet. With the
  # network service that brings the network up, whose restart is the fix.
  if [ -z "$wsl" ] && [ -r /proc/net/route ]; then
    if ! awk 'NR > 1 && $2 == "00000000" && $8 == "00000000" {f = 1} END {exit !f}' /proc/net/route &&
      ! awk '$1 ~ /^0+$/ && $2 == "00" && $10 != "lo" {f = 1} END {exit !f}' /proc/net/ipv6_route 2>/dev/null; then
      s=
      for u in NetworkManager systemd-networkd; do
        [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && { s=$u; break; }
      done
      echo "no_default_route=$s"
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    echo "failed_units=$(systemctl --failed --plain --no-legend 2>/dev/null | awk '{printf "%s%s", s, $1; s="|"}')"
    echo "failed_user_units=$(XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)} systemctl --user --failed --plain --no-legend 2>/dev/null | awk '{printf "%s%s", s, $1; s="|"}')"
  fi
  # Whether the clock is kept right (timedatectl, no root): "yes|yes".
  if [ -z "$wsl" ] && command -v timedatectl >/dev/null 2>&1; then
    cs=$(timedatectl show -p NTPSynchronized --value 2>/dev/null) && echo "clock_sync=$cs|$(timedatectl show -p NTP --value 2>/dev/null)"
  fi
  # Debian, Ubuntu and Mint leave this file when an update needs a reboot;
  # its age says since when.
  r=/var/run/reboot-required
  if [ -e "$r" ]; then
    echo "reboot_required=$(( $(date +%s) - $(stat -c %Y "$r") ))|$(date -r "$r" +%F)"
    echo "reboot_packages=$(sort -u "$r.pkgs" 2>/dev/null | head -n 20 | awk '{printf "%s%s", s, $1; s="|"}')"
  fi
  # Packages that never update by themselves: held in apt, or excluded from
  # unattended-upgrades. Both only read dpkg's and apt's settings.
  if command -v apt-mark >/dev/null 2>&1; then
    echo "held_packages=$(apt-mark showhold 2>/dev/null | head -n 50 | awk '{printf "%s%s", s, $1; s="|"}')"
    ex=$(apt-config dump Unattended-Upgrade::Package-Blacklist 2>/dev/null | awk -F'"' '/^Unattended-Upgrade::Package-Blacklist:: / && $2 != "" {print $2}')
    echo "update_excluded=$(printf '%s\n' "$ex" | awk 'NF {printf "%s%s", s, $1; s="|"}')"
    # Which of them has a newer version waiting, from apt's lists as they
    # are (nothing is downloaded): with none, holding them costs nothing yet.
    up=$(apt list --upgradable 2>/dev/null | sed -n 's|^\([^/]*\)/.*|\1|p')
    echo "held_waiting=$( { apt-mark showhold 2>/dev/null; printf '%s\n' "$ex"; } | awk -v up="$up" 'BEGIN { n = split(up, u, "\n"); for (i = 1; i <= n; i++) w[u[i]] = 1 } NF && ($1 in w) && !seen[$1]++ {printf "%s%s", s, $1; s="|"}')"
  elif command -v pacman >/dev/null 2>&1; then
    # An Arch family system: an update removes the running kernel's modules,
    # so a reboot is due when none installed is the running one (or
    # Omarchy's update left its marker); pacman.conf's IgnorePkg never
    # upgrades. lmiceroot/pacman.sh reads both.
    k=$(lm_arch_reboot /usr/lib/modules "$(uname -r)")
    m=$HOME/.local/state/omarchy/reboot-required
    if [ -n "$k" ]; then
      echo "reboot_required=$(( $(date +%s) - $(stat -c %Y "$k") ))|$(date -r "$k" +%F)"
      echo "reboot_packages=$(pacman -Qqo "$k" 2>/dev/null | head -n 20 | awk '{printf "%s%s", s, $1; s="|"}')"
    elif [ -e "$m" ]; then
      echo "reboot_required=$(( $(date +%s) - $(stat -c %Y "$m") ))|$(date -r "$m" +%F)"
      echo "reboot_packages="
    fi
    [ -r /etc/pacman.conf ] && echo "held_packages=$(lm_pacman_ignored /etc/pacman.conf | head -n 50 | awk '{printf "%s%s", s, $1; s="|"}')"
    # Packages from no repository (the AUR's, or ones a repository
    # dropped), whether each was installed explicitly, and the repository
    # that has its name now: pacman's own databases, nothing downloaded.
    fe=$(pacman -Qqem 2>/dev/null)
    pacman -Qm 2>/dev/null | head -n 50 | while read -r n v; do
      x=0; printf '%s\n' "$fe" | grep -qxF -- "$n" && x=1
      echo "foreign_package=$n|$v|$x|$(pacman -Si -- "$n" 2>/dev/null | awk -F' *: ' '$1 == "Repository" {print $2; exit}')"
    done
  fi
elif [ "$os" = Darwin ]; then
  echo "cores=$(sysctl -n hw.ncpu)"
  sysctl -n vm.loadavg | awk '{print "load="$2"|"$3"|"$4}'
  boot=$(sysctl -n kern.boottime | sed 's/^{ sec = \([0-9]*\).*/\1/')
  echo "uptime_seconds=$(( $(date +%s) - boot ))"
  page=$(sysctl -n hw.pagesize)
  total=$(sysctl -n hw.memsize)
  # The kernel's own "memory free" level counts compressed memory correctly;
  # the vm_stat sum is the fallback and reads far fuller on a busy Mac.
  level=$(sysctl -n kern.memorystatus_level 2>/dev/null)
  if [ -n "$level" ]; then
    free=$(( total / 1024 * level / 100 ))
  else
    free=$(vm_stat | awk -v p="$page" '/Pages free|Pages inactive|Pages speculative|Pages purgeable/ {gsub("\\.","",$NF); s+=$NF} END{print int(s*p/1024)}')
  fi
  echo "memory=$((total / 1024))|$free"
  # macOS's own pressure level (1 normal, 2 warn, 4 critical), the Mac's
  # real memory warning, and what its compressor holds.
  echo "memory_pressure=$(sysctl -n kern.memorystatus_vm_pressure_level 2>/dev/null)"
  vm_stat 2>/dev/null | awk -v p="$page" '/^Pages occupied by compressor:/ {gsub("\\.","",$NF); print "compressed="int($NF*p/1024)}'
  ps -A -o %cpu= 2>/dev/null | awk -v n="$(sysctl -n hw.ncpu)" '{s+=$1} END{if (n>0) {c=int(s/n); if (c>100) c=100; print "cpu_percent="c}}'
  # "total = 2048.00M  used = 1536.25M  free = 511.75M"; G past 1024M.
  sysctl -n vm.swapusage | awk 'function kib(v) { u = substr(v, length(v)); v += 0; return int(u == "G" ? v * 1048576 : v * 1024) } {print "swap="kib($3)"|"kib($9)}'
  pmset -g batt 2>/dev/null | awk -F'\t' '/InternalBattery/ {split($2,a,"; "); sub("%","",a[1]); print "battery="a[1]"|"a[2]}'
  case "$(fdesetup status 2>/dev/null)" in
    *"FileVault is On"*) echo "encryption=on|FileVault" ;;
    *"FileVault is Off"*) echo "encryption=off|FileVault is off" ;;
  esac
  df -kP / 2>/dev/null | awk 'NR>1 {print "disk=/|"$2"|"$4}'
  ps -Ao pcpu=,rss=,comm= -r 2>/dev/null | head -n 12 | awk '{c=$3; for(i=4;i<=NF;i++) c=c" "$i; n=split(c,parts,"/"); print "process="$1"|"$2"|"parts[n]}'
fi
ts=$(command -v tailscale 2>/dev/null || { [ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ] && echo /Applications/Tailscale.app/Contents/MacOS/Tailscale; })
if [ -n "$ts" ]; then
  case $("$ts" lock status 2>/dev/null | head -n 1 | tr 'A-Z' 'a-z') in
    *"not enabled"*) echo "tailnet_lock=off" ;;
    *"is enabled"*) echo "tailnet_lock=on" ;;
  esac
fi
# The power profile (power-profiles-daemon) and the ones this machine offers.
if command -v powerprofilesctl >/dev/null 2>&1; then
  p=$(powerprofilesctl get 2>/dev/null)
  [ -n "$p" ] && echo "power=$p|$(powerprofilesctl list 2>/dev/null | sed -n 's/^[* ] *\([a-z-]*\):$/\1/p' | paste -sd, -)"
fi
# Whether / sits on an encrypted volume (a crypt from it down to the disk):
# last, where the Go probe has it.
if [ "$os" = Linux ] && [ -z "$wsl" ] && command -v findmnt >/dev/null 2>&1 && command -v lsblk >/dev/null 2>&1; then
  src=$(findmnt -no SOURCE / 2>/dev/null); src=${src%%\[*}
  if [ -n "$src" ]; then
    if [ "$(findmnt -no FSTYPE / 2>/dev/null)" = zfs ]; then echo "encryption=unknown|/ on ZFS (its own encryption is not read)"
    elif lsblk -nso TYPE "$src" 2>/dev/null | grep -qx crypt; then echo "encryption=on|/ on an encrypted volume (LUKS)"
    else echo "encryption=off|/ on $src, not encrypted"; fi
  fi
fi
