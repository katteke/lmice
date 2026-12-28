package main

// `lmice setup windows DIR`: writes a folder that sets up WSL for development
// on a Windows laptop (ADR 0062), and optionally joins the fleet (ADR 0072).
// Reuses windowsSSHSteps (windows-ssh.ps1) and windowsScope (windowsdoor.go)
// so the Windows SSH setup steps never drift apart.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const setupKitSchema = "linuxmice.setup.windows.v1"

// setupKitPackages are development basics; everything else is added per project.
var setupKitPackages = []string{
	"build-essential",
	"curl",
	"gh",
	"git",
	"jq",
	"python3-venv",
	"ripgrep",
	"rsync",
	"tmux",
	"unattended-upgrades",
	"unzip",
}

const setupKitInstallSet = `opt="$HOME/.local/opt/lmice"; bin="$HOME/.local/bin"; mkdir -p "$bin"
same=yes
for n in lmice; do
  [ -e "$stage/bin/$n" ] || continue
  chmod 755 "$stage/bin/$n"
  cmp -s "$stage/bin/$n" "$bin/$n" || same=no
done
ln -sfn lmice "$stage/bin/lmice-go"
if [ "$same" = yes ] && [ "$(readlink -f "$bin/lmice-go" 2>/dev/null)" = "$(readlink -f "$bin/lmice" 2>/dev/null)" ]; then
  rm -rf "$stage"; echo unchanged
else
  v=$("$stage/bin/lmice" version 2>/dev/null | sed -n '1s/^lmice-go //p') || v=
  case "$v" in "" | *[!A-Za-z0-9._-]*) v="joined-$(date +%Y%m%d-%H%M%S)" ;; esac
  stamp=$(date +%Y%m%d); dest="$opt/$v"
  if [ -e "$dest" ]; then
    old="$dest.bak-$stamp"; i=1
    while [ -e "$old" ]; do old="$dest.bak-$stamp-$i"; i=$((i + 1)); done
    mv "$dest" "$old"; echo "archived ~/.local/opt/lmice/${old##*/}"
  fi
  mv "$stage" "$dest"
  for b in "$dest"/bin/*; do
    n=${b##*/}; link="$bin/$n"
    if [ -e "$link" ] && [ ! -L "$link" ]; then
      backup="$link.bak-$stamp"; i=1
      while [ -e "$backup" ]; do backup="$link.bak-$stamp-$i"; i=$((i + 1)); done
      mv "$link" "$backup"; echo "archived ~/.local/bin/${backup##*/}"
    fi
    ln -sfn "$b" "$link.lmice-new" && mv -f "$link.lmice-new" "$link"
  done
  echo "installed ~/.local/opt/lmice/$v ($(cd "$dest/bin" && echo *)), linked from ~/.local/bin"
fi
`

const setupKitCmd = "@echo off\r\n" +
	"powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0setup-wsl.ps1\"\r\n" +
	"pause\r\n"

const setupKitPS1 = `# Sets up WSL for development on this laptop. Made by ` + "`lmice setup windows`" + `.
# Run it again any time: every step checks first and only adds. Nothing in
# Windows is removed.
$ErrorActionPreference = "Continue"
$env:WSL_UTF8 = "1"
$distro = "Ubuntu-24.04"
$name = "@NAME@"
$kit = $PSScriptRoot
function Step($text) { Write-Host ""; Write-Host "== $text" -ForegroundColor Cyan }

Step "WSL"
& wsl.exe --status *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "Installing WSL; Windows asks for permission."
  Start-Process wsl.exe -ArgumentList "--install", "--no-distribution" -Verb RunAs -Wait
  Write-Host "Restart Windows, then run 'Set up WSL' again." -ForegroundColor Yellow
  exit 0
}
Write-Host "WSL is installed."

Step "WSL settings"
$config = Join-Path $env:USERPROFILE ".wslconfig"
$suggested = Join-Path $kit "wslconfig"
$restart = $false
if (-not (Test-Path $config)) {
  Copy-Item $suggested $config
  $restart = $true
  Write-Host "Wrote $config"
} elseif ((Get-Content $config -Raw) -ne (Get-Content $suggested -Raw)) {
  Copy-Item $suggested "$config.lmice-suggested" -Force
  Write-Host "Kept your $config; the suggested one is next to it as .wslconfig.lmice-suggested."
} else {
  Write-Host "$config is as suggested."
}

Step "Ubuntu"
$installed = (& wsl.exe --list --quiet) | ForEach-Object { ($_ -replace "` + "`0" + `", "").Trim() }
if ($installed -notcontains $distro) {
  Write-Host "Installing $distro. It asks for a new Linux user name and password."
  Write-Host "When you get a prompt like you@laptop:~$, type exit to come back here." -ForegroundColor Yellow
  & wsl.exe --install -d $distro
  if ($LASTEXITCODE -ne 0) { Write-Host "Installing $distro failed; run this again."; exit 1 }
} else {
  Write-Host "$distro is installed."
}
if ($restart) { & wsl.exe --shutdown }

Step "Inside Ubuntu"
$inside = (& wsl.exe -d $distro --exec wslpath -a "$kit" | Out-String).Trim()
& wsl.exe -d $distro --exec sh "$inside/inside-wsl.sh" $name
if ($LASTEXITCODE -ne 0) { Write-Host "The Ubuntu part stopped early; run this again." -ForegroundColor Yellow; exit 1 }

Step "Done"
if (Get-Command tailscale.exe -ErrorAction SilentlyContinue) {
  Write-Host "Tailscale is on Windows; with mirrored networking Ubuntu uses it too."
}
Write-Host "Open Ubuntu from the Start menu or type wsl. Keep code in your Ubuntu home (~), not under C:."
`

const setupKitInside = `#!/bin/sh
# Runs inside Ubuntu on WSL; started by setup-wsl.ps1 (` + "`lmice setup windows`" + `).
# Only adds; safe to run again.
set -eu
kit=$(cd "$(dirname "$0")" && pwd)
name=${1:-laptop}
bin="$HOME/.local/bin"
step() { printf '\n== %s\n' "$1"; }

step "systemd (timers for security updates)"
if grep -qs '^ *systemd *= *true' /etc/wsl.conf; then echo "on"
elif grep -qs '^ *\[boot\]' /etc/wsl.conf; then echo "/etc/wsl.conf has a [boot] section without systemd=true; add it there"
else
  sudo sh -c 'if [ -f /etc/wsl.conf ]; then cp -p /etc/wsl.conf /etc/wsl.conf.bak-$(date +%Y%m%d); fi; printf "\n[boot]\nsystemd=true\n" >> /etc/wsl.conf'
  echo "turned on; it starts with WSL next time (wsl --shutdown in Windows)"
fi

step "lmice"
if [ ! -e "$bin/lmice" ] && [ -x /usr/bin/lmice ]; then
  # The package's lmice: the package manager updates it, and a copy in
  # ~/.local/bin would shadow it.
  echo "lmice is installed from a package here (/usr/bin/lmice); the kit's copy is not added beside it"
elif [ "$(uname -m)" = x86_64 ]; then
  (cd "$kit" && sha256sum -c --quiet lmice.sha256) || { echo "the kit's lmice does not match lmice.sha256; stopping"; exit 1; }
  # A release's programs, where a release install puts them: lmice in
  # ~/.local/opt/lmice/VERSION/bin and lmice-go linked to lmice, both linked
  # from ~/.local/bin.
  stage="$HOME/.local/opt/lmice/kit-new"; mkdir -p "$stage/bin"
  cp -f "$kit/lmice" "$stage/bin/"
@INSTALL_SET@else
  echo "this laptop is $(uname -m); the kit's lmice is for x86_64, skipped"
fi

step "setup file"
mkdir -p "$HOME/.config/linuxmice"
if [ -e "$HOME/.config/linuxmice/setup.toml" ]; then echo "kept your ~/.config/linuxmice/setup.toml"
else sed "s/^device = .*/device = \"$name\"/" "$kit/setup.toml" > "$HOME/.config/linuxmice/setup.toml"; echo "wrote ~/.config/linuxmice/setup.toml"; fi

step "packages (sudo asks for your Ubuntu password)"
sudo apt-get update -qq
if [ -x "$bin/lmice" ]; then
  "$bin/lmice" setup apply --yes || echo "some packages were not added; run: lmice setup"
else
  # shellcheck disable=SC2046
  sudo apt-get install -y $(sed -n '/^packages = \[/,/^\]/p' "$HOME/.config/linuxmice/setup.toml" | grep -o '"[^"]*"' | tr -d '"')
fi

step "Claude Code"
if command -v claude >/dev/null 2>&1 || [ -x "$bin/claude" ]; then echo "installed"
else
  printf 'Install Claude Code in Ubuntu? [y/N] '; read -r answer || answer=
  case "$answer" in
    [yY]*) curl -fsSL https://claude.ai/install.sh | bash ;;
    *) echo "skipped; later: curl -fsSL https://claude.ai/install.sh | bash" ;;
  esac
fi

step "ready"
echo "lmice health   this Ubuntu's health (memory, disk, C: drive)"
echo "lmice setup    what the setup file has and Ubuntu lacks"
`

const setupKitLetInCmd = "@echo off\r\n" +
	"powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0let-linuxmice-in.ps1\"\r\n"

const setupKitLetInStart = "$identity = [Security.Principal.WindowsIdentity]::GetCurrent()\r\n" +
	"if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {\r\n" +
	"  Start-Process powershell.exe -Verb RunAs -ArgumentList \"-NoProfile -ExecutionPolicy Bypass -File `\"$PSCommandPath`\"\"\r\n" +
	"  exit 0\r\n" +
	"}\r\n"

const setupKitLetInEnd = "\r\n$result = Get-Content $status\r\n" +
	"if ($result -like 'ok=*') { 'lmice can now manage this PC over SSH (tailnet only). Tell the fleet: lmice fleet add NAME=' + $env:USERNAME + '@THIS-PC-TAILNET-ADDRESS' } else { $result }\r\n" +
	"Read-Host 'Press Enter to close'\r\n"

const setupKitJoinCmd = "@echo off\r\n" +
	"powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0join-wsl.ps1\"\r\n"

const setupKitJoinPS1 = `# Makes this laptop's WSL a LinuxMice device. Made by ` + "`lmice setup windows`" + `.
# Needs an administrator PowerShell: it creates a startup task. Run it again
# any time: every step checks first and only adds. Windows itself, your
# other WSL distributions, .wslconfig and your files are not changed.
param([string]$Kit = $PSScriptRoot)
# Continue, not Stop: Windows PowerShell stops on any line a program writes
# to stderr. Each step checks its own result instead.
$ErrorActionPreference = "Continue"
$env:WSL_UTF8 = "1"
$name = "@NAME@"
$user = "@USER@"
# lmice: LinuxMice's own WireGuard network (no account, no approval click);
# tailscale: its own Tailscale node, approved in a browser.
$network = "@NETWORK@"
$address = "@ADDRESS@"
$interface = "@INTERFACE@"
$distro = "LinuxMice"
$task = "LinuxMice WSL"
function Step($text) { Write-Output ""; Write-Output "== $text" }
function Wsl([string[]]$arguments) {
  $out = & wsl.exe @arguments 2>&1 | Out-String
  [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -replace "` + "`0" + `", "").Trim() }
}

Step "checks"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Output "Asking Windows for administrator rights (needed for the startup task)."
  Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File ` + "`\"$PSCommandPath`\"" + `"
  exit 0
}
if ((Wsl @("--status")).Code -ne 0) { Write-Output "WSL is not installed; run 'Set up WSL.cmd' first."; exit 2 }
if (-not (Test-Path (Join-Path $Kit "fleet-key.pub"))) { Write-Output "fleet-key.pub is missing from the kit."; exit 2 }
Write-Output "Windows user $($identity.Name); WSL distributions are per user, so this one belongs to it."
$config = Join-Path $env:USERPROFILE ".wslconfig"
if ((Test-Path $config) -and ((Get-Content $config -Raw) -match "(?m)^\s*networkingMode\s*=\s*mirrored")) {
  Write-Output "Note: .wslconfig uses mirrored networking; $distro brings its own Tailscale, which expects the default (NAT)."
}

Step "distribution $distro (Ubuntu 24.04)"
$list = (Wsl @("--list", "--quiet")).Out -split "` + "`r?`n" + `" | ForEach-Object { $_.Trim() }
if ($list -notcontains $distro) {
  $result = Wsl @("--install", "Ubuntu-24.04", "--name", $distro, "--no-launch")
  Write-Output $result.Out
  if ($result.Code -ne 0) { Write-Output "Installing failed; run this again."; exit 1 }
} else {
  Write-Output "installed"
}

Step "inside $distro"
$inside = (Wsl @("-d", $distro, "-u", "root", "--exec", "wslpath", "-a", $Kit)).Out
& wsl.exe -d $distro -u root --exec sh "$inside/join-inside.sh" $name $user $network $interface 2>&1 | ForEach-Object { "$_" -replace "` + "`0" + `", "" } | Tee-Object -Variable insideLines
if ($LASTEXITCODE -ne 0) { Write-Output "The Linux part stopped early; run this again."; exit 1 }

Step "startup task \LinuxMice\$task"
# Keeps the distribution running from boot, before anyone signs in (S4U: no
# password is stored). Windows itself checks every 5 minutes and starts it
# again if it stopped; no script or extra process stays running.
$action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\wsl.exe" -Argument "-d $distro -u root --exec /bin/sleep infinity"
# Two triggers: at every boot, and every 5 minutes from now on (a repeat on
# the boot trigger alone only starts after a real boot).
$trigger = @(
  (New-ScheduledTaskTrigger -AtStartup),
  (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5))
)
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType S4U -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
$existing = Get-ScheduledTask -TaskPath "\LinuxMice\" -TaskName $task -ErrorAction SilentlyContinue
if ($existing) { Stop-ScheduledTask -TaskPath "\LinuxMice\" -TaskName $task -ErrorAction SilentlyContinue }
Register-ScheduledTask -TaskPath "\LinuxMice\" -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
Write-Output "registered; it runs at every start of Windows"
& wsl.exe --terminate $distro 2>&1 | Out-Null
Start-ScheduledTask -TaskPath "\LinuxMice\" -TaskName $task
Start-Sleep -Seconds 8
Write-Output "started"

if ($network -eq "tailscale") {
  Step "Tailscale sign-in"
  $status = (Wsl @("-d", $distro, "-u", "root", "--exec", "tailscale", "status", "--peers=false")).Out
  $waiting = [regex]::Match($status, "https://login\.tailscale\.com/\S+").Value
  if ($waiting) {
    Write-Output "Approve this device in your browser: $waiting"
  } elseif ($status -match "Logged out|NeedsLogin|not logged in" -or $status -eq "") {
    $up = Wsl @("-d", $distro, "-u", "root", "--exec", "tailscale", "up", "--hostname=$name", "--accept-dns=false", "--timeout=20s")
    $url = [regex]::Match($up.Out, "https://login\.tailscale\.com/\S+").Value
    if ($url) { Write-Output "Approve this device in your browser: $url" } else { Write-Output $up.Out }
  } else {
    Write-Output $status
  }
}
$netKey = ($insideLines | Select-String -Pattern '^net_key=(\S+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Select-Object -First 1)
$hibernate = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -ErrorAction SilentlyContinue).HiberbootEnabled
if ($hibernate -eq 1) {
  Write-Output "Note: Windows Fast Startup is on, so 'Shut down' then power on may not run startup tasks; 'Restart' always does."
}

Step "next"
if ($network -eq "tailscale") {
  Write-Output "On the device that made this kit: lmice fleet join $name --target $user@$name"
} else {
  Write-Output "On the device that made this kit (no browser, no approval):"
  Write-Output "  lmice net add $name --key $netKey --address $address"
  Write-Output "  lmice fleet join $name --target $user@$address --via MEMBER"
  Write-Output "(MEMBER: a fleet device on lmice's network; leave --via out if the device that made this kit is on it.)"
}
`

const setupKitJoinInside = `#!/bin/sh
# Runs as root inside the LinuxMice WSL distribution; started by
# join-wsl.ps1 (` + "`lmice setup windows`" + `). Only adds; replaced files are kept
# as .bak-DATE. Safe to run again.
set -eu
name=$1
user=$2
network=${3:-tailscale}
interface=${4:-lmice0}
kit=$(cd "$(dirname "$0")" && pwd)
stamp=$(date +%Y%m%d-%H%M%S)
step() { printf '\n== %s\n' "$1"; }
keep() { if [ -e "$1" ]; then cp -p "$1" "$1.bak-$stamp"; fi; }
export DEBIAN_FRONTEND=noninteractive

step "user $user"
if id "$user" >/dev/null 2>&1; then echo "exists"
else useradd -m -s /bin/bash -G sudo "$user"; echo "added, without a password: sign-in is by key only"; fi
rule=/etc/sudoers.d/linuxmice-$user
if [ ! -e "$rule" ]; then
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$user" > "$rule.new"
  chmod 440 "$rule.new"
  visudo -cf "$rule.new" >/dev/null
  mv "$rule.new" "$rule"
  echo "sudo without a password, like the other managed devices"
fi

step "WSL settings (/etc/wsl.conf)"
conf=/etc/wsl.conf
if ! grep -qs '^ *systemd *= *true' "$conf"; then
  if grep -qs '^ *\[boot\]' "$conf"; then echo "$conf has a [boot] section without systemd=true; add it there"; exit 1; fi
  keep "$conf"; printf '\n[boot]\nsystemd=true\n' >> "$conf"; echo "systemd on"
fi
if ! grep -qs '^ *\[user\]' "$conf"; then keep "$conf"; printf '\n[user]\ndefault=%s\n' "$user" >> "$conf"; echo "default user $user"; fi
if ! grep -qs '^ *\[network\]' "$conf"; then keep "$conf"; printf '\n[network]\nhostname=%s\n' "$name" >> "$conf"; echo "host name $name"; fi
if [ ! -d /run/systemd/system ]; then echo "systemd starts with the distribution next time"; fi

step "packages"
need=
for package in openssh-server curl ca-certificates git rsync; do
  dpkg -s "$package" >/dev/null 2>&1 || need="$need $package"
done
if [ -n "$need" ]; then
  apt-get update -qq
  # shellcheck disable=SC2086
  apt-get install -y -qq $need >/dev/null
  echo "added:$need"
else echo "present"; fi

step "SSH: key only, user $user only"
drop=/etc/ssh/sshd_config.d/10-linuxmice.conf
printf '# LinuxMice (lmice setup windows): sign-in by key only.\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers %s\n' "$user" > "$drop.new"
if cmp -s "$drop.new" "$drop"; then rm -f "$drop.new"; else keep "$drop"; mv "$drop.new" "$drop"; fi
install -d -m 755 /run/sshd
sshd -t
home=$(getent passwd "$user" | cut -d: -f6)
install -d -m 700 -o "$user" -g "$user" "$home/.ssh"
keys="$home/.ssh/authorized_keys"
touch "$keys"; chown "$user:$user" "$keys"; chmod 600 "$keys"
tr -d '\r' < "$kit/fleet-key.pub" | while IFS= read -r key; do
  [ -n "$key" ] || continue
  if grep -qxF "$key" "$keys"; then echo "key already there: ${key##* }"
  else printf '%s\n' "$key" >> "$keys"; echo "key added: ${key##* }"; fi
done
if [ -d /run/systemd/system ]; then systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now ssh.socket >/dev/null; fi
echo "ok"

if [ "$network" = lmice ]; then
step "lmice network ($interface: WireGuard, no Tailscale)"
if ! command -v wg >/dev/null 2>&1; then apt-get install -y -qq wireguard-tools >/dev/null; echo "installed wireguard-tools"; fi
install -d -m 700 /etc/wireguard
key=/etc/wireguard/$interface.key
if [ ! -s "$key" ]; then (umask 077; wg genkey > "$key"); echo "made this device's key (it never leaves it)"; fi
conf=/etc/wireguard/$interface.conf
if ! cmp -s "$kit/net.conf" "$conf"; then keep "$conf"; install -m 600 "$kit/net.conf" "$conf"; fi
# WSL keeps one virtual machine for all distributions, so the interface
# outlives a restart of this one; remove a leftover before each start.
drop=/etc/systemd/system/wg-quick@$interface.service.d
mkdir -p "$drop"
printf '[Service]\nExecStartPre=-/usr/sbin/ip link delete %%i\n' > "$drop/wsl.conf"
if [ -d /run/systemd/system ]; then systemctl daemon-reload; systemctl enable wg-quick@"$interface" >/dev/null 2>&1; systemctl restart wg-quick@"$interface"; fi
if systemctl is-enabled tailscaled >/dev/null 2>&1; then
  systemctl disable --now tailscaled >/dev/null 2>&1
  echo "stopped the Tailscale an earlier join started here (still installed)"
fi
echo "net_key=$(wg pubkey < "$key")"
else
step "Tailscale (its own node, separate from Windows' Tailscale)"
if ! command -v tailscale >/dev/null 2>&1; then
  . /etc/os-release
  curl -fsSL "https://pkgs.tailscale.com/stable/ubuntu/$VERSION_CODENAME.noarmor.gpg" -o /usr/share/keyrings/tailscale-archive-keyring.gpg
  curl -fsSL "https://pkgs.tailscale.com/stable/ubuntu/$VERSION_CODENAME.tailscale-keyring.list" -o /etc/apt/sources.list.d/tailscale.list
  apt-get update -qq
  apt-get install -y -qq tailscale >/dev/null
  echo "installed from pkgs.tailscale.com"
else echo "installed"; fi
# WSL's eth0 can come up with a small MTU (1200 seen on a laptop);
# Tailscale's 1280 then no longer fits and SSH hangs at its key exchange.
# Fit tailscale0 inside eth0 at every start.
mkdir -p /etc/systemd/system/tailscaled.service.d
cat > /etc/systemd/system/tailscaled.service.d/linuxmice-mtu.conf <<'MTU'
[Service]
ExecStartPost=/bin/sh -c 'for i in 1 2 3 4 5; do [ -e /sys/class/net/tailscale0 ] && break; sleep 1; done; m=$(cat /sys/class/net/eth0/mtu); if [ "$m" -lt 1360 ]; then ip link set tailscale0 mtu $((m - 80)); fi'
MTU
if [ -d /run/systemd/system ]; then systemctl daemon-reload; systemctl enable tailscaled >/dev/null 2>&1; systemctl restart tailscaled; fi
echo "ok"
fi
`

const setupKitWSLConfig = "# Suggested by LinuxMice (`lmice setup windows`). WSL reads this when it\r\n" +
	"# starts; `wsl --shutdown` applies a change.\r\n" +
	"[wsl2]\r\n" +
	"# Share Windows' network: Tailscale, VPNs and localhost work both ways\r\n" +
	"# (Windows 11 22H2 or newer).\r\n" +
	"networkingMode=mirrored\r\n" +
	"\r\n" +
	"[experimental]\r\n" +
	"# Hand memory WSL no longer uses back to Windows, and shrink its disk file\r\n" +
	"# when files are deleted.\r\n" +
	"autoMemoryReclaim=gradual\r\n" +
	"sparseVhd=true\r\n"

const setupKitReadme = "Windows setup, made by lmice (`lmice setup windows`) on @DATE@.\r\n" +
	"\r\n" +
	"To let lmice manage this PC: double-click \"Let LinuxMice in.cmd\" and\r\n" +
	"click Yes when Windows asks. It turns on Windows' own SSH server (started\r\n" +
	"with Windows, reachable only from the tailnet, keys only, no passwords) and\r\n" +
	"adds the fleet's key (fleet-key.pub). Nothing else is installed: no Linux,\r\n" +
	"no virtual machine. Then, from a fleet device:\r\n" +
	"  lmice fleet join NAME --target WINDOWS-USER@THIS-PC-TAILNET-ADDRESS -y\r\n" +
	"\r\n" +
	"Only if this PC needs Linux for its own work (most do not):\r\n" +
	"Double-click \"Set up WSL.cmd\". Run it again after the restart it may ask for.\r\n" +
	"\r\n" +
	"What it does, and only adds:\r\n" +
	"- installs WSL and Ubuntu 24.04 (Ubuntu asks for a new user name and password);\r\n" +
	"- writes %UserProfile%\\.wslconfig if you have none (otherwise it leaves yours\r\n" +
	"  and puts its suggestion next to it): Windows' network is shared with Ubuntu,\r\n" +
	"  and memory Ubuntu no longer uses goes back to Windows;\r\n" +
	"- inside Ubuntu: turns on systemd, installs lmice (checked against\r\n" +
	"  lmice.sha256) and the development basics in setup.toml, and offers\r\n" +
	"  Claude Code.\r\n" +
	"\r\n" +
	"\"Set up WSL\" does not join a fleet or install Tailscale. On a laptop managed\r\n" +
	"by an employer, ask their IT first whether WSL is allowed.\r\n" +
	"\r\n" +
	"Joining is separate: \"Join the fleet.cmd\" (asks for administrator rights)\r\n" +
	"adds a WSL distribution called LinuxMice (Ubuntu 24.04) that the fleet\r\n" +
	"manages: its own Tailscale node, SSH by key only (fleet-key.pub), and a\r\n" +
	"startup task (Task Scheduler, LinuxMice folder) that starts it when Windows\r\n" +
	"starts, before anyone signs in. Your other distributions are not touched.\r\n" +
	"To stop it: disable that task. The NVIDIA driver comes from Windows; never\r\n" +
	"install one inside WSL.\r\n" +
	"\r\n" +
	"Edit setup.toml before running to add packages. Keep code inside Ubuntu (~),\r\n" +
	"not under C:, which is much slower from Linux.\r\n" +
	"\r\n" +
	"To remove it all: copy your work out of Ubuntu first, then in PowerShell\r\n" +
	"`wsl --unregister Ubuntu-24.04` (this deletes Ubuntu and everything in it).\r\n"

// SetupKitReport is `lmice setup windows`'s JSON report.
type SetupKitReport struct {
	SchemaVersion string   `json:"schema_version"`
	Dir           string   `json:"dir"`
	Name          string   `json:"name"`
	Files         []string `json:"files"`
	LmiceFrom     string   `json:"lmice_from"`
	Packages      []string `json:"packages"`
	Join          bool     `json:"join"`
	User          string   `json:"user"`
	Network       string   `json:"network"`
	Address       string   `json:"address"`
}

func validSetupKitUser(user string) bool {
	if user == "" || len(user) > 32 {
		return false
	}
	if user[0] < 'a' || user[0] > 'z' {
		return false
	}
	for i := 0; i < len(user); i++ {
		c := user[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func validSetupKitName(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func setupKitProfile(name, date string) string {
	var pkgs strings.Builder
	for _, p := range setupKitPackages {
		fmt.Fprintf(&pkgs, "  %s,\n", toml.Quote(p))
	}
	return fmt.Sprintf(`# LinuxMice setup of %s, saved %s.
# `+"`lmice setup apply --like %s`"+` rebuilds it on another device. Apply only
# adds: it installs, clones and copies, and never removes or overwrites.
# Edit freely; `+"`lmice setup save`"+` refreshes the lists and keeps skip, files
# and rename.

device = %s
saved = %s
# The system the package names are written for; others get translations.
system = "debian"

# Installed on purpose (not part of the base system).
packages = [
%s]

# Never installed by apply (drivers, things only this device needs).
skip = []

# Programming languages; Omarchy installs them with omarchy-install-dev-env.
languages = []

# Flathub apps.
flatpaks = []

# Your own tools (lmice tools); from a release when one is published.
tools = []

# Copied from the source device when missing. Never secrets.
files = []

# Checkouts in ~/Documents/github: folder = clone URL.
[repos]

# Your own package names per target system ("" skips it there;
# lmice installs nothing from the AUR, ADR 0143), e.g.
# [rename.arch]
# "intel-gpu-tools" = ""
`, name, date, name, toml.Quote(name), toml.Quote(date), pkgs.String())
}

func setupKitInsideScript() string {
	return strings.ReplaceAll(setupKitInside, "@INSTALL_SET@", setupKitInstallSet)
}

func checkSetupKit(dir, name, user string) error {
	if !validSetupKitName(name) {
		return errors.New("the laptop name may hold only letters, digits and dashes")
	}
	if !validSetupKitUser(user) {
		return errors.New("the Linux user name may hold only lowercase letters, digits, - and _")
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s already has files; give an empty or new folder", dir)
	}
	return nil
}

func setupKitPlan(dir, name, user, network string) (string, error) {
	if err := checkSetupKit(dir, name, user); err != nil {
		return "", err
	}
	netPart := ""
	if network != "" {
		netPart = ", network " + network
	}
	return fmt.Sprintf(
		"Write a WSL setup kit for the Windows laptop %s (Linux user %s%s) into %s: lmice's Linux programs with their sums (lmice.sha256), Set up WSL.cmd, setup-wsl.ps1, inside-wsl.sh, wslconfig, setup.toml and README.txt?",
		name, user, netPart, dir,
	), nil
}

func sha256FileHex(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func copyFileTo(src, dst string) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, raw, info.Mode().Perm())
}

// setupKitGather copies Linux x86_64 lmice into dir and
// returns where it came from (a variable so tests never touch SSH).
var setupKitGather = func(config, dir string) (string, error) {
	set := []string{"lmice"}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("locate this lmice binary: %w", err)
		}
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		srcDir := filepath.Dir(exe)
		for _, n := range set {
			info, err := os.Stat(filepath.Join(srcDir, n))
			if err != nil || info.IsDir() {
				return "", fmt.Errorf("%s has no %s: install a release here first (lmice tools install lmice)", srcDir, n)
			}
		}
		for _, n := range set {
			if err := copyFileTo(filepath.Join(srcDir, n), filepath.Join(dir, n)); err != nil {
				return "", fmt.Errorf("copy %s: %w", n, err)
			}
		}
		return "this device", nil
	}
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return "", errors.New("no reachable fleet device has a Linux x86_64 lmice")
	}
	probe := `echo "uname=$(uname -sm)"
for f in "$(command -v lmice 2>/dev/null)" "$HOME/.local/bin/lmice" /usr/bin/lmice; do
  if [ -n "$f" ] && [ -x "$f" ]; then
    d=$(dirname "$(readlink -f "$f" 2>/dev/null || echo "$f")")
    if [ -f "$d/lmice" ]; then echo "dir=$d"; break; fi
  fi
done`
	for _, m := range machines {
		if m.ID == this || m.Windows {
			continue
		}
		stdout, _, r, err := commandOn(m, this, []string{"sh", "-s"}, probe, 20*time.Second)
		if err != nil || r.Code != 0 {
			continue
		}
		if !strings.Contains(stdout, "uname=Linux x86_64") {
			continue
		}
		var remoteDir string
		for _, line := range strings.Split(stdout, "\n") {
			if d, ok := strings.CutPrefix(strings.TrimSpace(line), "dir="); ok && strings.HasPrefix(d, "/") {
				remoteDir = d
				break
			}
		}
		if remoteDir == "" {
			continue
		}
		for _, n := range set {
			if err := pagesCopy(m.ID, remoteDir+"/"+n, filepath.Join(dir, n)); err != nil {
				return "", fmt.Errorf("copy %s from %s: %w", n, m.ID, err)
			}
		}
		return m.ID, nil
	}
	return "", errors.New("no reachable fleet device has a Linux x86_64 lmice")
}

// setupKitNetConf returns the member WireGuard config for name when this
// device has a net hub configured (a variable for tests).
var setupKitNetConf = func(config, name string) (address, iface, conf string, err error) {
	fleet := netNewFleet(config)
	hub, addr, err := netReserve(fleet, name)
	if err != nil {
		return "", "", "", err
	}
	return addr, hub.Interface, netMemberConf(hub, addr), nil
}

// setupKitHasNet reports whether this device has a net hub table configured.
var setupKitHasNet = func() bool {
	_, _, ok, err := netHubFile()
	return err == nil && ok
}

// setupKitFleetKey returns this device's public fleet key when present.
var setupKitFleetKey = func() string {
	path := fleetKeyPath()
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path + ".pub")
	if err != nil {
		return ""
	}
	key := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(key, "ssh-") {
		return ""
	}
	return key
}

func buildSetupKit(config, dir, name, user, network string) (SetupKitReport, error) {
	if err := checkSetupKit(dir, name, user); err != nil {
		return SetupKitReport{}, err
	}
	switch network {
	case "lmice", "tailscale":
	case "":
		if setupKitHasNet() {
			network = "lmice"
		} else {
			network = "tailscale"
		}
	default:
		return SetupKitReport{}, fmt.Errorf("--network must be lmice or tailscale, not %s", network)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return SetupKitReport{}, err
	}
	date := time.Now().Format("2006-01-02")
	lmiceFrom, err := setupKitGather(config, dir)
	if err != nil {
		return SetupKitReport{}, err
	}
	set := []string{"lmice"}
	var sums strings.Builder
	for _, n := range set {
		sum, err := sha256FileHex(filepath.Join(dir, n))
		if err != nil {
			return SetupKitReport{}, err
		}
		fmt.Fprintf(&sums, "%s  %s\n", sum, n)
	}
	baseFiles := []struct{ name, content string }{
		{"Set up WSL.cmd", setupKitCmd},
		{"setup-wsl.ps1", strings.ReplaceAll(setupKitPS1, "@NAME@", name)},
		{"inside-wsl.sh", setupKitInsideScript()},
		{"wslconfig", setupKitWSLConfig},
		{"setup.toml", setupKitProfile(name, date)},
		{"lmice.sha256", sums.String()},
		{"README.txt", strings.ReplaceAll(setupKitReadme, "@DATE@", date)},
	}
	var written []string
	for _, f := range baseFiles {
		if err := os.WriteFile(filepath.Join(dir, f.name), []byte(f.content), 0o644); err != nil {
			return SetupKitReport{}, fmt.Errorf("write %s: %w", f.name, err)
		}
		written = append(written, f.name)
	}
	written = append(written, set...)

	key := setupKitFleetKey()
	var netAddress string
	iface := "lmice0"
	if key != "" && network == "lmice" {
		addr, netIface, conf, err := setupKitNetConf(config, name)
		if err != nil {
			return SetupKitReport{}, err
		}
		if err := os.WriteFile(filepath.Join(dir, "net.conf"), []byte(conf), 0o644); err != nil {
			return SetupKitReport{}, fmt.Errorf("write net.conf: %w", err)
		}
		written = append(written, "net.conf")
		netAddress = addr
		iface = netIface
	}
	if key != "" {
		networks := parseFleetTable(listFleetFile())["networks"]
		sshScript := strings.ReplaceAll(windowsSSHSteps, windowsKeysMark, "'"+key+"'")
		sshScript = strings.ReplaceAll(sshScript, windowsNetworksMark, windowsScope(networks))
		sshScript = strings.ReplaceAll(sshScript, "\n", "\r\n")
		joinFiles := []struct{ name, content string }{
			{"Let LinuxMice in.cmd", setupKitLetInCmd},
			{"let-linuxmice-in.ps1", setupKitLetInStart + sshScript + setupKitLetInEnd},
			{"Join the fleet.cmd", setupKitJoinCmd},
			{"join-wsl.ps1", strings.NewReplacer(
				"@NAME@", name,
				"@USER@", user,
				"@NETWORK@", network,
				"@ADDRESS@", netAddress,
				"@INTERFACE@", iface,
			).Replace(setupKitJoinPS1)},
			{"join-inside.sh", setupKitJoinInside},
			{"fleet-key.pub", key + "\n"},
		}
		for _, f := range joinFiles {
			if err := os.WriteFile(filepath.Join(dir, f.name), []byte(f.content), 0o644); err != nil {
				return SetupKitReport{}, fmt.Errorf("write %s: %w", f.name, err)
			}
			written = append(written, f.name)
		}
	}
	pkgs := make([]string, len(setupKitPackages))
	copy(pkgs, setupKitPackages)
	return SetupKitReport{
		SchemaVersion: setupKitSchema,
		Dir:           dir,
		Name:          name,
		Files:         written,
		LmiceFrom:     lmiceFrom,
		Packages:      pkgs,
		Join:          key != "",
		User:          user,
		Network:       network,
		Address:       netAddress,
	}, nil
}

func setupKitText(r SetupKitReport) string {
	text := fmt.Sprintf(
		"Windows kit for %s in %s\n  %s\n  lmice: Linux x86_64, from %s\n  packages: %s\nCopy the folder to the PC. To let lmice manage it, double-click \"Let LinuxMice in.cmd\" (no WSL). Only if it needs Linux too: \"Set up WSL.cmd\".",
		r.Name, r.Dir, strings.Join(r.Files, ", "), r.LmiceFrom, strings.Join(r.Packages, " "),
	)
	switch {
	case r.Join && r.Network == "lmice":
		text += fmt.Sprintf(
			"\nTo manage it from here: \"Join the fleet.cmd\" (administrator); it joins lmice's network as %s and prints its key. Then: lmice net add %s --key KEY --address %s, and lmice fleet join %s --target %s@%s (with --via a member if this device is not on the network)",
			r.Address, r.Name, r.Address, r.Name, r.User, r.Address,
		)
	case r.Join:
		text += fmt.Sprintf(
			"\nTo manage it from here: \"Join the fleet.cmd\" (administrator), approve the Tailscale link it shows, then: lmice fleet join %s --target %s@%s",
			r.Name, r.User, r.Name,
		)
	default:
		text += "\nNo fleet key on this device yet, so the folder cannot join the fleet (lmice fleet enroll makes one)."
	}
	return text + "\n"
}

func parseSetupKitArgs(words []string) (dir, name, user, network string, err error) {
	name = "laptop"
	user = "lmice"
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case w == "--name":
			if i+1 >= len(words) {
				return "", "", "", "", cli.UsageError("lmice setup windows: --name needs a value")
			}
			i++
			name = words[i]
		case strings.HasPrefix(w, "--name="):
			name = strings.TrimPrefix(w, "--name=")
		case w == "--user":
			if i+1 >= len(words) {
				return "", "", "", "", cli.UsageError("lmice setup windows: --user needs a value")
			}
			i++
			user = words[i]
		case strings.HasPrefix(w, "--user="):
			user = strings.TrimPrefix(w, "--user=")
		case w == "--network":
			if i+1 >= len(words) {
				return "", "", "", "", cli.UsageError("lmice setup windows: --network needs a value")
			}
			i++
			network = words[i]
		case strings.HasPrefix(w, "--network="):
			network = strings.TrimPrefix(w, "--network=")
		case strings.HasPrefix(w, "-"):
			return "", "", "", "", cli.UsageError(fmt.Sprintf("lmice setup windows: unknown option %q", w))
		case dir == "":
			dir = w
		default:
			return "", "", "", "", cli.UsageError("lmice setup windows DIR [--name NAME] [--user USER] [--network lmice|tailscale]")
		}
	}
	if dir == "" {
		return "", "", "", "", cli.UsageError("lmice setup windows DIR [--name NAME] [--user USER] [--network lmice|tailscale]")
	}
	return dir, name, user, network, nil
}

func runSetupKit(opts cli.Options, words []string, out io.Writer) error {
	dir, name, user, network, err := parseSetupKitArgs(words)
	if err != nil {
		return err
	}
	if opts.DryRun {
		plan, err := setupKitPlan(dir, name, user, network)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, plan)
		return err
	}
	var report SetupKitReport
	defer func() {
		changes.Record("setup.windows", changes.Command(os.Args[1:]), fmt.Sprintf("write Windows setup kit for %s into %s", name, dir), "", err)
	}()
	report, err = buildSetupKit(opts.Config, dir, name, user, network)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, setupKitText(report))
	return err
}
