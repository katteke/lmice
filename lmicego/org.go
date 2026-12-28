package main

// `lmice org`: the organization LinuxMice manages (ADR 0060).
//
// ~/.config/linuxmice/org.toml names the organization, its people, its devices
// and servers, the policies every device must meet and the exceptions to them,
// each with its reason. `lmice org` checks every policy on every device
// (read-only, in parallel); `lmice org fix POLICY -d DEVICE` fixes what is
// safe to fix remotely (a Linux screen lock, automatic security updates); the
// rest say how.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
)

const (
	orgSchema       = "linuxmice.org.v1"
	orgFixSchema    = "linuxmice.org.fix.v1"
	orgSettingsRel  = ".config/linuxmice/org.toml"
	orgTimeout      = 30 * time.Second
	orgAURPolicy    = "aur"
	orgDeniedAlert  = 5
	orgDeviceCutDay = "2026-12-06"
)

var orgKnownPolicies = []string{
	"disk-encryption",
	"screen-lock",
	"security-updates",
	"firewall",
	"tailnet-lock",
}

// orgAURProbe reports every package pacman knows from no repository (`pacman -Qqm`).
const orgAURProbe = `if [ "$(uname -s)" != Darwin ] && ! grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null && command -v pacman >/dev/null 2>&1; then
  f=$(pacman -Qqm 2>/dev/null | tr '\n' ' ')
  if [ -z "$f" ]; then say aur pass "no foreign package (nothing from the AUR)"
  else say aur fail "foreign packages (from the AUR, or left behind by a repository): ${f% }"; fi
else say aur n/a "not an Arch family system"; fi
`

// orgProbe prints `policy=state:detail` lines on macOS, WSL and Linux.
const orgProbe = `export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin:$HOME/.local/bin"
say() { printf '%s=%s:%s\n' "$1" "$2" "$3"; }
if [ "$(uname -s)" = Darwin ]; then
  echo "os=macos"
  if [ "$(fdesetup isactive 2>/dev/null)" = true ]; then say disk-encryption pass "FileVault on"; else say disk-encryption fail "FileVault off"; fi
  s=$(sysadminctl -screenLock status 2>&1 | tail -n 1); s=${s##*] }
  case "$s" in *"is off"*) say screen-lock fail "$s" ;; *"delay is"*) say screen-lock pass "$s" ;; *) say screen-lock unknown "$s" ;; esac
  c=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall 2>/dev/null)
  if [ "$c" = 0 ]; then say security-updates fail "security responses are not installed automatically"; else say security-updates pass "security responses install automatically"; fi
  case "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1)" in *enabled*) say firewall pass "macOS firewall on" ;; *) say firewall fail "macOS firewall off" ;; esac
  ts=tailscale; command -v tailscale >/dev/null 2>&1 || ts=/Applications/Tailscale.app/Contents/MacOS/Tailscale
elif grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
  # Linux inside WSL: the disk, the screen and the firewall are Windows'.
  echo "os=wsl"
  pw=powershell.exe; command -v "$pw" >/dev/null 2>&1 || pw=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
  # A one-line read, as plain text on PowerShell's stdin (an empty line ends it).
  win() { printf '%s\n\n' "$1" | timeout 30 "$pw" -NoProfile -NonInteractive -Command - 2>/dev/null | tr -d '\r'; }
  case "$(win "(New-Object -ComObject Shell.Application).NameSpace('C:').Self.ExtendedProperty('System.Volume.BitLockerProtection')")" in
    1|3|6) say disk-encryption pass "BitLocker on C:" ;;
    2|4) say disk-encryption fail "C: is not encrypted (BitLocker or Device encryption is off)" ;;
    5) say disk-encryption fail "BitLocker on C: is suspended" ;;
    *) say disk-encryption unknown "Windows did not report BitLocker for C:" ;;
  esac
  say screen-lock unknown "Windows locks the screen; check Settings > Accounts > Sign-in options"
  if command -v apt-config >/dev/null 2>&1 && dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed' && apt-config dump APT::Periodic::Unattended-Upgrade | grep -q '"1"'; then
    say security-updates pass "unattended-upgrades on in WSL (Windows Update covers Windows)"
  else say security-updates fail "unattended-upgrades is off in WSL"; fi
  off=$(win "(Get-NetFirewallProfile | Where-Object { -not \$_.Enabled } | ForEach-Object Name) -join ','")
  on=$(win "(Get-NetFirewallProfile | Measure-Object).Count")
  if [ -n "$off" ]; then say firewall fail "Windows Firewall is off for: $off"
  elif [ -n "$on" ] && [ "$on" != 0 ]; then say firewall pass "Windows Firewall on for every network"
  else say firewall unknown "Windows did not report its firewall"; fi
  ts=tailscale; command -v tailscale >/dev/null 2>&1 || ts=tailscale.exe
else
  echo "os=linux"
  if lsblk -s -no TYPE "$(findmnt -no SOURCE /)" 2>/dev/null | grep -qx crypt; then say disk-encryption pass "LUKS"; else say disk-encryption fail "the system disk is not encrypted"; fi
  if [ -d /usr/share/xsessions ] || [ -d /usr/share/wayland-sessions ]; then
    v=""; for schema in org.cinnamon.desktop.screensaver org.gnome.desktop.screensaver; do
      v=$(gsettings get "$schema" lock-enabled 2>/dev/null) && [ -n "$v" ] && break
    done
    # Hyprland (Omarchy): hypridle locks the screen when idle.
    if [ -z "$v" ] && pgrep -x hypridle >/dev/null 2>&1; then v=true; fi
    case "$v" in true) say screen-lock pass "locks when idle" ;; false) say screen-lock fail "the screen never locks" ;; *) say screen-lock unknown "no GNOME or Cinnamon screen lock setting" ;; esac
  else say screen-lock n/a "no desktop"; fi
  if command -v apt-config >/dev/null 2>&1; then
    # Ubuntu derivatives (Linux Mint) report a different distro_id and
    # lowercase origin=linuxmint, so stock 50unattended-upgrades skips
    # Ubuntu's security/updates pockets, Mint's own browser packages, and
    # vendor-signed browser/messaging repos unless added explicitly.
    os_rel="${LMICE_ROOT:-}/etc/os-release"
    os_id=$(. "$os_rel" 2>/dev/null; printf '%s' "${ID:-}")
    os_vc=$(. "$os_rel" 2>/dev/null; printf '%s' "${VERSION_CODENAME:-}")
    uc=$(. "$os_rel" 2>/dev/null; [ "${ID:-}" != ubuntu ] && printf '%s' "${UBUNTU_CODENAME:-}")
    uu_cfg=$(apt-config dump 2>/dev/null | grep -E 'Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)' || true)
    miss=""
    if command -v apt-cache >/dev/null 2>&1; then
      pol=$(LC_ALL=C apt-cache policy 2>/dev/null || true)
      for spec in \
        "brave-browser-apt-release.s3.brave.com|Brave Software" \
        "repo.librewolf.net|LibreWolf" \
        "updates.signal.org|updates.signal.org" \
        "packages.mozilla.org|origin=Mozilla" \
        "dl.google.com|Google LLC" \
        "repo.vivaldi.com|Vivaldi" \
        "packages.element.io|Element"
      do
        site=${spec%%|*}; pat=${spec#*|}
        if printf '%s\n' "$pol" | grep -qF "$site" && ! printf '%s\n' "$uu_cfg" | grep -qE "$site|$pat"; then
          miss="${miss:+$miss, }$site"
        fi
      done
    fi
    if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed' || ! apt-config dump APT::Periodic::Unattended-Upgrade | grep -q '"1"'; then
      say security-updates fail "unattended-upgrades is off"
    elif [ -n "$uc" ] && ! printf '%s\n' "$uu_cfg" | grep -q "$uc-security"; then
      say security-updates fail "unattended-upgrades skips Ubuntu's $uc-security fixes"
    elif [ -n "$uc" ] && ! printf '%s\n' "$uu_cfg" | grep -q "$uc-updates"; then
      say security-updates fail "unattended-upgrades skips Ubuntu's $uc-updates fixes"
    elif [ "$os_id" = linuxmint ] && [ -n "$os_vc" ] && ! printf '%s\n' "$uu_cfg" | grep -q 'origin=linuxmint'; then
      say security-updates fail "unattended-upgrades skips Linux Mint's $os_vc packages (browsers and system fixes)"
    elif [ -n "$miss" ]; then
      say security-updates fail "unattended-upgrades skips signed browser/messaging repos: $miss"
    else say security-updates pass "unattended-upgrades on"; fi
  elif command -v pacman >/dev/null 2>&1 && systemctl is-enabled -q lmice-omarchy-update.timer 2>/dev/null; then say security-updates pass "Omarchy's own update runs daily (lmice-omarchy-update.timer), a snapshot before each"
  elif command -v pacman >/dev/null 2>&1; then say security-updates fail "Arch and Omarchy update only when someone runs it (omarchy update -y on Omarchy, sudo pacman -Syu on Arch, lmice servers update -d NAME for a server); nothing updates by itself"
  else say security-updates unknown "unknown package manager"; fi
  if grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then say firewall pass "ufw on"
  elif systemctl is-active -q firewalld 2>/dev/null; then say firewall pass "firewalld on"
  elif { r=/usr/libexec/linuxmice/lmice-root; if [ -x "$r" ]; then sudo -n "$r" firewall nft-ruleset; else sudo -n nft list ruleset; fi; } 2>/dev/null | grep -q 'hook input'; then say firewall pass "nftables input rules"
  else say firewall fail "no firewall on"; fi
  ts=tailscale
fi
case "$($ts lock status 2>&1 | head -n 1)" in
  *"is ENABLED"*|*"is enabled"*) say tailnet-lock pass "Tailnet Lock on" ;;
  *"NOT enabled"*) say tailnet-lock fail "Tailnet Lock is off for the tailnet" ;;
  *) say tailnet-lock unknown "tailscale lock status gave no answer" ;;
esac
`

// orgOmarchyUpdateRun matches servers.rs's omarchy_update_run! (ADR 0143).
const orgOmarchyUpdateRun = `sudo -n true 2>/dev/null || { echo "no passwordless sudo now (a timed grant Omarchy revoked?): no update ran, none waits at a prompt"; exit 3; }
log=${LMICE_PACMAN_LOG:-/var/log/pacman.log}
n0=$(sudo -n snapper -c root --csvout list --columns number 2>/dev/null | tail -n 1)
l0=$(wc -l < "$log" 2>/dev/null || echo 0)
g=$(mktemp -d) || exit 1
printf "%s\n" "#!/bin/sh" "# lmice: Omarchy update mise step under a 14-day release age, ADR 0143" "command -v mise >/dev/null 2>&1 || exit 0" "echo \"lmice: mise up, releases younger than 14 days held back (ADR 0143)\"" "MISE_MINIMUM_RELEASE_AGE=14d exec mise up" > "$g/omarchy-update-mise"
printf "%s\n" "#!/bin/sh" "# lmice: no AUR step in Omarchy update, ADR 0143" "echo \"lmice: Omarchy AUR step skipped, yay not run (ADR 0143); lmice attention lists each foreign package\"" > "$g/omarchy-update-aur-pkgs"
chmod 755 "$g/omarchy-update-mise" "$g/omarchy-update-aur-pkgs"
f=$(pacman -Qqm 2>/dev/null | tr "\n" " ")
f=${f% }
echo "lmice: foreign packages: ${f:-none}; the AUR step runs no yay either way (ADR 0143)"
PATH="$g:$PATH" "$1" update -y </dev/null
r=$?
rm -rf "$g"
case $n0 in "" | *[!0-9]*) exit "$r" ;; esac
tail -n +"$((l0 + 1))" "$log" 2>/dev/null | grep -q "\[ALPM\] transaction started" && exit "$r"
for n in $(sudo -n snapper -c root --csvout list --columns number 2>/dev/null | awk -F, -v n0="$n0" "NR > 1 && \$1 ~ /^[0-9]+\$/ && \$1 + 0 > n0 + 0 { print \$1 }"); do
  sudo -n snapper -c root delete "$n" && echo "the update changed no package: deleted its snapshot $n"
done
exit "$r"`

var cmdOrg = Command{
	Name:    "org",
	About:   "The organization: people, devices, and the policies every device meets",
	Details: "The organization in ~/.config/linuxmice/org.toml (on the device that keeps it): its people, devices and servers, the policies every device must meet (disk encryption, screen lock, automatic security updates, firewall, Tailnet Lock) and the exceptions, each with its reason. `lmice org` checks every policy on every device; failures also show on the Attention page. `fix POLICY -d DEVICE` fixes what is safe to fix remotely (a Linux screen lock, automatic security updates); the rest say how.",
	Example: "lmice org; lmice org fix screen-lock -d laptop",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Subcommands:\n  fix POLICY -d DEVICE    fix a policy on a device where that is safe remotely (screen-lock, security-updates)\nOptions: --config PATH, -y, -n, -o json\n",
	run:     runOrg,
}

type orgFile struct {
	Name      string         `toml:"name"`
	Kind      string         `toml:"kind"`
	Policies  []string       `toml:"policies"`
	Person    []orgPerson    `toml:"person"`
	Device    []orgDevice    `toml:"device"`
	Exception []orgException `toml:"exception"`
	AUR       string         `toml:"aur"`
	Identity  string         `toml:"identity"`
}

type orgPerson struct {
	Name     string   `toml:"name" json:"name"`
	Role     string   `toml:"role" json:"role"`
	Accounts []string `toml:"accounts" json:"accounts,omitempty"`
}

type orgDevice struct {
	Name    string `toml:"name"`
	Person  string `toml:"person"`
	Purpose string `toml:"purpose"`
	SSH     string `toml:"ssh"`
	Server  bool   `toml:"server"`
}

type orgException struct {
	Device string `toml:"device"`
	Policy string `toml:"policy"`
	Reason string `toml:"reason"`
}

type orgAccount struct {
	Username  string `json:"username"`
	Email     string `json:"email"`
	Person    string `json:"person"`
	Admin     bool   `json:"admin"`
	Enabled   bool   `json:"enabled"`
	LastLogin string `json:"last_login"`
}

type orgSignIn struct {
	At       string `json:"at"`
	Event    string `json:"event"`
	Outcome  string `json:"outcome"`
	Email    string `json:"email"`
	SourceIP string `json:"source_ip"`
}

type orgAccess struct {
	Status    string       `json:"status"`
	Detail    string       `json:"detail"`
	Accounts  []orgAccount `json:"accounts"`
	Unknown   []string     `json:"unknown"`
	Denied24h uint64       `json:"denied_24h"`
	Recent    []orgSignIn  `json:"recent"`
}

type orgCheck struct {
	Policy  string `json:"policy"`
	State   string `json:"state"`
	Detail  string `json:"detail"`
	Fix     string `json:"fix,omitempty"`
	Fixable bool   `json:"fixable"`
}

type orgDeviceCompliance struct {
	Name    string     `json:"name"`
	Person  string     `json:"person"`
	Purpose string     `json:"purpose"`
	Server  bool       `json:"server"`
	Status  string     `json:"status"`
	Detail  string     `json:"detail"`
	OS      string     `json:"os"`
	Checks  []orgCheck `json:"checks"`
}

type orgReport struct {
	SchemaVersion string                `json:"schema_version"`
	Name          string                `json:"name"`
	Kind          string                `json:"kind"`
	File          string                `json:"file"`
	People        []orgPerson           `json:"people"`
	Policies      []string              `json:"policies"`
	TailnetLock   *bool                 `json:"tailnet_lock"`
	Status        string                `json:"status"`
	Detail        string                `json:"detail"`
	Devices       []orgDeviceCompliance `json:"devices"`
	Access        orgAccess             `json:"access"`
}

type orgFixResult struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	Policy        string `json:"policy"`
	Success       bool   `json:"success"`
	Output        string `json:"output"`
	Now           string `json:"now"`
}

// Replaced by tests so they never reach real machines or SSH aliases.
var (
	orgRunOnFleetFunc = orgRunOnFleet
	orgRunSSHFunc     = orgRunSSHAlias
	orgNowFunc        = time.Now
)

func orgFilePath() string {
	return filepath.Join(os.Getenv("HOME"), orgSettingsRel)
}

func orgPlainWord(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

func parseOrgFile(text string) (orgFile, error) {
	raw, err := toml.Parse(text)
	if err != nil {
		return orgFile{}, err
	}
	if _, ok := raw["name"]; !ok {
		return orgFile{}, errors.New("missing field \"name\"")
	}
	var org orgFile
	unknown, err := toml.Decode(raw, &org)
	if err != nil {
		return orgFile{}, err
	}
	if len(unknown) > 0 {
		return orgFile{}, fmt.Errorf("unknown field %q", unknown[0])
	}
	if org.Policies == nil {
		org.Policies = []string{}
	}
	if org.Person == nil {
		org.Person = []orgPerson{}
	}
	if org.Device == nil {
		org.Device = []orgDevice{}
	}
	if org.Exception == nil {
		org.Exception = []orgException{}
	}
	for _, d := range org.Device {
		if !orgPlainWord(d.Name) || (d.SSH != "" && !orgPlainWord(d.SSH)) {
			return orgFile{}, errors.New("org.toml: device names and ssh aliases are plain words")
		}
	}
	if org.AUR != "" && org.AUR != "none" && org.AUR != "any" {
		return orgFile{}, fmt.Errorf("org.toml: aur is \"none\" or \"any\", not %q", org.AUR)
	}
	for _, p := range org.Policies {
		if !slices.Contains(orgKnownPolicies, p) {
			return orgFile{}, fmt.Errorf("org.toml: unknown policy %q; known: %s (and aur = \"none\")", p, strings.Join(orgKnownPolicies, ", "))
		}
	}
	for _, ex := range org.Exception {
		if ex.Policy == orgAURPolicy {
			continue
		}
		if !slices.Contains(orgKnownPolicies, ex.Policy) {
			return orgFile{}, fmt.Errorf("org.toml: unknown policy %q; known: %s (and aur = \"none\")", ex.Policy, strings.Join(orgKnownPolicies, ", "))
		}
	}
	return org, nil
}

func loadOrgFile() (*orgFile, error) {
	p := orgFilePath()
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	org, err := parseOrgFile(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	return &org, nil
}

func orgDevicePolicies(org *orgFile, device orgDevice) []string {
	policies := append([]string{}, org.Policies...)
	if org.AUR == "none" || (org.AUR == "" && device.Server) {
		policies = append(policies, orgAURPolicy)
	}
	return policies
}

func orgFixText(policy, osName string) (string, bool) {
	switch {
	case policy == "disk-encryption" && osName == "macos":
		return "System Settings → Privacy & Security → FileVault → Turn On (keep the recovery key in the password manager)", false
	case policy == "disk-encryption" && osName == "wsl":
		return "on Windows: Settings > Privacy & security > Device encryption (or BitLocker on C:) > On; keep the recovery key in the password manager", false
	case policy == "firewall" && osName == "wsl":
		return "on Windows: Windows Security > Firewall & network protection > on for every network", false
	case policy == "disk-encryption":
		return "only at install time: reinstall with full-disk encryption (LUKS), or record an exception with its reason in org.toml", false
	case policy == "screen-lock" && osName == "macos":
		return "System Settings → Lock Screen → require password immediately after the screen saver or display turns off", false
	case policy == "screen-lock":
		return "lmice org fix screen-lock -d DEVICE", true
	case policy == "security-updates" && osName == "macos":
		return "System Settings → General → Software Update → Automatic Updates → Install Security Responses and system files", false
	case policy == "security-updates":
		return "lmice org fix security-updates -d DEVICE", true
	case policy == "firewall" && osName == "macos":
		return "System Settings → Network → Firewall → on (needs an administrator)", false
	case policy == "firewall":
		return "sudo ufw allow ssh && sudo ufw enable (allow SSH first, or the next SSH session is cut off)", false
	case policy == "aur":
		return "lmice attention names each foreign package with its official package or its removal (lmice fleet exec DEVICE -- sudo pacman -Rns NAME); lmice installs nothing from the AUR (ADR 0143)", false
	case policy == "tailnet-lock":
		return "tailscale lock init from a trusted device; keep the disablement secrets in the password manager (recovery.md)", false
	default:
		return "", false
	}
}

func orgFixScript(policy string) (string, bool) {
	switch policy {
	case "screen-lock":
		return `export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}"
done=""
for schema in org.cinnamon.desktop.screensaver org.gnome.desktop.screensaver; do
  if gsettings get "$schema" lock-enabled >/dev/null 2>&1; then
    gsettings set "$schema" lock-enabled true && done="$done $schema"
  fi
done
[ -n "$done" ] && echo "screen lock on:$done" || { echo "no GNOME or Cinnamon screen lock setting here"; exit 1; }
`, true
	case "security-updates":
		return `set -e
root=${LMICE_ROOT:-}
if ! command -v apt-get >/dev/null 2>&1 && o=$(command -v omarchy 2>/dev/null); then
  # Omarchy: its own update (a snapshot first, bootable from the boot
  # menu) daily from a timer, as this account, in Omarchy's environment.
  sudo -n true || { echo "passwordless sudo is needed"; exit 3; }
  # A timed grant (omarchy-sudo-passwordless MINUTES) is revoked at boot
  # and before every omarchy-settings update, so the nightly run needs a
  # standing NOPASSWD rule (sudo -l lists a timed one with NOTAFTER).
  sudo -n -l 2>/dev/null | grep -Eq '^[[:space:]]*[(]ALL( ?: ?ALL)?[)] NOPASSWD: ALL$' || { echo "passwordless sudo is only a timed grant here, which Omarchy revokes at boot and before a settings update: make it standing (omarchy-sudo-passwordless permanent), then run this again"; exit 3; }
  b=/usr/share/omarchy/default/bash/env-bootstrap
  if [ -r "$b" ]; then . "$b"; else OMARCHY_PATH=${OMARCHY_PATH:-/usr/share/omarchy}; fi
  w='` + orgOmarchyUpdateRun + `'
  sudo -n mkdir -p "$root/usr/local/libexec" "$root/etc/systemd/system"
  printf '#!/bin/sh\n# Omarchy update for lmice-omarchy-update.service (lmice org fix security-updates)\n%s\n' "$w" | sudo -n tee "$root/usr/local/libexec/lmice-omarchy-update" >/dev/null
  sudo -n chmod 755 "$root/usr/local/libexec/lmice-omarchy-update"
  printf '[Unit]\nDescription=Omarchy update, unattended (lmice org fix security-updates)\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nUser=%s\nEnvironment="HOME=%s" "PATH=%s" "OMARCHY_PATH=%s" OMARCHY_UPDATE_UNATTENDED=1\nStandardInput=null\nTimeoutStartSec=3h\nExecStart=/usr/local/libexec/lmice-omarchy-update %s\n' "$(id -un)" "$HOME" "$PATH" "$OMARCHY_PATH" "$o" | sudo -n tee "$root/etc/systemd/system/lmice-omarchy-update.service" >/dev/null
  printf '[Unit]\nDescription=Omarchy update every night (lmice org fix security-updates)\n\n[Timer]\nOnCalendar=*-*-* 04:30\nRandomizedDelaySec=30min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' | sudo -n tee "$root/etc/systemd/system/lmice-omarchy-update.timer" >/dev/null
  sudo -n systemctl daemon-reload
  if [ -n "${LMICE_TIMERS_OFF:-}" ]; then
    # A drill: a timer the base image or an earlier install turned on
    # would update the machine during the drill, so it is turned off;
    # lmice drill end only takes down, so it stays off after the drill.
    t=lmice-omarchy-update.timer
    if sudo -n systemctl is-enabled --quiet "$t" 2>/dev/null || sudo -n systemctl is-active --quiet "$t" 2>/dev/null; then
      sudo -n systemctl disable --now "$t" >/dev/null
      echo "the update script and lmice-omarchy-update.service and .timer are installed; the timer was on before the drill (a base image's or an earlier install's): stopped and turned off, as a drill turns on no timers, and lmice drill end leaves it off (lmice org fix security-updates turns it on)"
    else
      echo "the update script and lmice-omarchy-update.service and .timer are installed; the timer is left off (a drill turns on no timers)"
    fi
    exit 0
  fi
  sudo -n systemctl enable --now lmice-omarchy-update.timer >/dev/null
  echo "Omarchy's own update runs every night at 04:30 (lmice-omarchy-update.timer), a snapshot before each, deleted again when the run changed no package; a reboot it needs is left to you (lmice servers reboot)"
  exit 0
fi
if ! command -v apt-get >/dev/null 2>&1; then
  # Plain Arch has no snapshot before an update to go back to, so a
  # timer that upgrades it unattended is not a fix lmice makes by itself.
  echo "no automatic updates on this system: update it with sudo pacman -Syu (Arch), or lmice servers update -d NAME for a server"
  exit 1
fi
sudo -n true || { echo "passwordless sudo is needed"; exit 3; }
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -q unattended-upgrades >/dev/null
if [ -n "${LMICE_TIMERS_OFF:-}" ]; then
  echo "unattended-upgrades is installed; its daily run is left off (a drill turns on no timers)"
  exit 0
fi
sudo -n mkdir -p "$root/etc/apt/apt.conf.d" "$root/var/backups"
f="$root/etc/apt/apt.conf.d/20auto-upgrades"
# Kept outside apt.conf.d, where apt would warn about it on every run.
[ -f "$f" ] && sudo -n cp -p "$f" "$root/var/backups/$(basename "$f").bak-lmice-$(date +%Y%m%d%H%M%S)"
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | sudo -n tee "$f" >/dev/null
echo "unattended-upgrades on (old $f kept in $root/var/backups)"
os_rel="$root/etc/os-release"
os_id=$(. "$os_rel" 2>/dev/null && printf '%s' "${ID:-}" || true)
os_vc=$(. "$os_rel" 2>/dev/null && printf '%s' "${VERSION_CODENAME:-}" || true)
uc=$(. "$os_rel" 2>/dev/null && [ "${ID:-}" != ubuntu ] && printf '%s' "${UBUNTU_CODENAME:-}" || true)
# Dedicated drop-in so any existing 51unattended-upgrades-* (including
# Package-Blacklist entries) stays intact while APT merges Origins-Pattern.
o="$root/etc/apt/apt.conf.d/52unattended-upgrades-lmice-security"
[ -f "$o" ] && sudo -n cp -p "$o" "$root/var/backups/$(basename "$o").bak-lmice-$(date +%Y%m%d%H%M%S)"
{
  printf '// Managed by lmice org fix security-updates.\n'
  printf 'Unattended-Upgrade::Origins-Pattern {\n'
  if [ -n "$uc" ]; then
    printf '  "origin=Ubuntu,archive=%s-security";\n' "$uc"
    printf '  "origin=Ubuntu,archive=%s-updates";\n' "$uc"
  fi
  if [ "$os_id" = linuxmint ] && [ -n "$os_vc" ]; then
    printf '  "origin=linuxmint,archive=%s";\n' "$os_vc"
  fi
  printf '  "origin=Brave Software,site=brave-browser-apt-release.s3.brave.com";\n'
  printf '  "origin=LibreWolf Software Repository,site=repo.librewolf.net";\n'
  printf '  "site=updates.signal.org";\n'
  printf '  "origin=Mozilla,site=packages.mozilla.org";\n'
  printf '  "origin=Google LLC,site=dl.google.com";\n'
  printf '  "site=repo.vivaldi.com";\n'
  printf '  "site=packages.element.io";\n'
  printf '};\n'
} | sudo -n tee "$o" >/dev/null
echo "security and browser/messaging origins written to $o"
`, true
	default:
		return "", false
	}
}

func orgWantsSecurityUpdates(org *orgFile, device string) bool {
	if !slices.Contains(org.Policies, "security-updates") {
		return false
	}
	if !slices.ContainsFunc(org.Device, func(d orgDevice) bool { return d.Name == device }) {
		return false
	}
	return !slices.ContainsFunc(org.Exception, func(ex orgException) bool {
		return ex.Device == device && ex.Policy == "security-updates"
	})
}

// orgSecurityUpdatesFor returns the security-updates script for a rebuilt
// device if org.toml holds it to security-updates without an exception.
func orgSecurityUpdatesFor(device string) string {
	org, err := loadOrgFile()
	if err != nil || org == nil {
		return ""
	}
	if !orgWantsSecurityUpdates(org, device) {
		return ""
	}
	script, _ := orgFixScript("security-updates")
	return script
}

func orgRunSSHAlias(alias, script string, timeout time.Duration) (string, error) {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return "", fmt.Errorf("%q is not an SSH alias", alias)
	}
	argv := append(append([]string{}, aliasSSH()...), alias, "sh", "-s")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(script)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = 64*1024, 64*1024
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := runSSHClient(cmd)
	text := stdout.String() + stderr.String()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("%s: timed out", alias)
	}
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 255 {
		detail := strings.TrimSpace(text)
		if detail == "" {
			detail = sshDropped
		}
		return "", errors.New(detail)
	}
	if err != nil && cmd.Process == nil {
		return "", err
	}
	return text, nil
}

func orgRunOnFleet(config, device, script string, timeout time.Duration) (string, error) {
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return "", err
	}
	m, err := findMachine(machines, device)
	if err != nil {
		return "", err
	}
	r := runOn(m, this, []string{"sh", "-s"}, shellBlock(script), timeout)
	if !r.Started {
		return "", r.Err
	}
	if r.TimedOut {
		return "", fmt.Errorf("%s: timed out", device)
	}
	if m.ID != this && r.Code == 255 {
		detail := strings.TrimSpace(quietSSH(r.Stderr))
		if detail == "" {
			detail = sshDropped
		}
		return "", errors.New(detail)
	}
	return r.Stdout + r.Stderr, nil
}

func orgRunScript(config string, device orgDevice, script string) (string, error) {
	if device.SSH == "" {
		return orgRunOnFleetFunc(config, device.Name, script, orgTimeout)
	}
	return orgRunSSHFunc(device.SSH, script, orgTimeout)
}

func orgCheckDevice(config string, org *orgFile, device orgDevice) orgDeviceCompliance {
	res := orgDeviceCompliance{
		Name:    device.Name,
		Person:  device.Person,
		Purpose: device.Purpose,
		Server:  device.Server,
		Status:  "ok",
		Checks:  []orgCheck{},
	}
	output, err := orgRunScript(config, device, orgProbe+orgAURProbe)
	if err != nil {
		res.Status = "unreachable"
		res.Detail = err.Error()
		return res
	}
	values := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	res.OS = values["os"]
	for _, policy := range orgDevicePolicies(org, device) {
		state, detail := "unknown", "no answer"
		if raw, ok := values[policy]; ok {
			if s, d, ok := strings.Cut(raw, ":"); ok {
				state, detail = s, d
			}
		}
		var ex *orgException
		for i := range org.Exception {
			if org.Exception[i].Device == device.Name && org.Exception[i].Policy == policy {
				ex = &org.Exception[i]
				break
			}
		}
		if device.Server && policy == "screen-lock" {
			state, detail = "n/a", "a server has no screen"
		} else if ex != nil && state != "pass" {
			state = "excepted"
			detail = fmt.Sprintf("%s; %s", detail, ex.Reason)
		}
		fix, fixable := "", false
		if state == "fail" {
			text, f := orgFixText(policy, res.OS)
			fix = strings.ReplaceAll(text, "DEVICE", device.Name)
			fixable = f
		}
		res.Checks = append(res.Checks, orgCheck{
			Policy:  policy,
			State:   state,
			Detail:  detail,
			Fix:     fix,
			Fixable: fixable,
		})
	}
	var failing []string
	for _, c := range res.Checks {
		if c.State == "fail" && c.Policy != "tailnet-lock" {
			failing = append(failing, c.Policy)
		}
	}
	if len(failing) == 0 {
		res.Detail = "meets every policy"
	} else {
		res.Status = "failing"
		res.Detail = "fails " + strings.Join(failing, ", ")
	}
	return res
}

func orgReadAccess(config string, org *orgFile) orgAccess {
	acc := orgAccess{
		Status:   "none",
		Accounts: []orgAccount{},
		Unknown:  []string{},
		Recent:   []orgSignIn{},
	}
	if org.Identity == "" {
		acc.Detail = "no identity device in org.toml"
		return acc
	}
	inv, err := identityInvocation(os.Getenv("HOME"), "identity.access")
	if err != nil {
		acc.Status = "unavailable"
		acc.Detail = err.Error()
		return acc
	}
	script := fmt.Sprintf("%sexec %s --hours 168\n", identitySettings, inv)
	output, err := orgRunOnFleetFunc(config, org.Identity, script, orgTimeout)
	if err != nil {
		acc.Status = "unavailable"
		acc.Detail = orgTruncate(err.Error(), 300)
		return acc
	}
	start := strings.IndexByte(output, '{')
	if start < 0 {
		start = 0
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(output[start:]), &raw); err != nil {
		acc.Status = "unavailable"
		acc.Detail = orgTruncate("the sign-in service's access report did not come: "+strings.TrimSpace(output), 300)
		return acc
	}
	if data, ok := raw["data"].(map[string]any); ok {
		raw = data
	}
	strOf := func(m map[string]any, key string) string {
		s, _ := m[key].(string)
		return s
	}
	boolOf := func(m map[string]any, key string) bool {
		b, _ := m[key].(bool)
		return b
	}
	if users, ok := raw["users"].([]any); ok {
		for _, item := range users {
			u, ok := item.(map[string]any)
			if !ok {
				continue
			}
			email := strOf(u, "email")
			username := strOf(u, "username")
			names := []string{}
			if username != "" {
				names = append(names, username)
			}
			if email != "" {
				names = append(names, email)
			}
			if aliases, ok := u["aliases"].([]any); ok {
				for _, al := range aliases {
					if s, ok := al.(string); ok && s != "" {
						names = append(names, s)
					}
				}
			}
			personName := ""
			for _, p := range org.Person {
				matched := false
				for _, a := range p.Accounts {
					for _, n := range names {
						if strings.EqualFold(a, n) {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
				if matched {
					personName = p.Name
					break
				}
			}
			enabled := boolOf(u, "enabled")
			if enabled && personName == "" {
				if username != "" {
					acc.Unknown = append(acc.Unknown, username)
				} else {
					acc.Unknown = append(acc.Unknown, email)
				}
			}
			acc.Accounts = append(acc.Accounts, orgAccount{
				Username:  username,
				Email:     email,
				Person:    personName,
				Admin:     boolOf(u, "is_admin"),
				Enabled:   enabled,
				LastLogin: strOf(u, "last_login"),
			})
		}
	}
	dayAgo := uint64(max(orgNowFunc().Unix()-86_400, 0))
	if events, ok := raw["events"].([]any); ok {
		for _, item := range events {
			ev, ok := item.(map[string]any)
			if !ok {
				continue
			}
			at := strOf(ev, "at")
			evType := strOf(ev, "event")
			outcome := strOf(ev, "outcome")
			if evType == "login" && outcome == "denied" && orgISOSeconds(at) >= dayAgo {
				acc.Denied24h++
			}
			if len(acc.Recent) < 30 {
				acc.Recent = append(acc.Recent, orgSignIn{
					At:       at,
					Event:    evType,
					Outcome:  outcome,
					Email:    strOf(ev, "email"),
					SourceIP: strOf(ev, "source_ip"),
				})
			}
		}
	}
	admins := 0
	for _, a := range acc.Accounts {
		if a.Admin {
			admins++
		}
	}
	if len(acc.Unknown) == 0 && acc.Denied24h < orgDeniedAlert {
		acc.Status = "ok"
	} else {
		acc.Status = "warn"
	}
	unknownNote := ""
	if len(acc.Unknown) > 0 {
		unknownNote = "; not a known person: " + strings.Join(acc.Unknown, ", ")
	}
	acc.Detail = fmt.Sprintf("%d account(s) on %s (%d admin), %d failed sign-in(s) in 24 h%s",
		len(acc.Accounts), org.Identity, admins, acc.Denied24h, unknownNote)
	return acc
}

func orgTruncate(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) > maxRunes {
		return string(r[:maxRunes])
	}
	return s
}

func orgISOSeconds(at string) uint64 {
	num := func(start, end int) int64 {
		if len(at) < end {
			return 0
		}
		v, err := strconv.ParseInt(at[start:end], 10, 64)
		if err != nil {
			return 0
		}
		return v
	}
	year, month, day := num(0, 4), num(5, 7), num(8, 10)
	if year < 1970 || month < 1 || month > 12 {
		return 0
	}
	y := year
	if month <= 2 {
		y--
	}
	era := y / 400
	if y < 0 && y%400 != 0 {
		era--
	}
	yoe := y - era*400
	mp := (month + 9) % 12
	doy := (153*mp+2)/5 + day - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	days := era*146_097 + doe - 719_468
	secs := days*86_400 + num(11, 13)*3600 + num(14, 16)*60 + num(17, 19)
	if secs < 0 {
		return 0
	}
	return uint64(secs)
}

func buildOrgReport(config string) (orgReport, error) {
	org, err := loadOrgFile()
	if err != nil {
		return orgReport{}, err
	}
	if org == nil {
		return orgReport{
			SchemaVersion: orgSchema,
			File:          orgFilePath(),
			People:        []orgPerson{},
			Policies:      []string{},
			Status:        "none",
			Detail:        fmt.Sprintf("no organization file here (~/%s); run lmice org on the device that has one, or use the GUI's Organization page", orgSettingsRel),
			Devices:       []orgDeviceCompliance{},
			Access: orgAccess{
				Accounts: []orgAccount{},
				Unknown:  []string{},
				Recent:   []orgSignIn{},
			},
		}, nil
	}
	devices := make([]orgDeviceCompliance, len(org.Device))
	var acc orgAccess
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		acc = orgReadAccess(config, org)
	}()
	for i, dev := range org.Device {
		wg.Add(1)
		go func(idx int, d orgDevice) {
			defer wg.Done()
			devices[idx] = orgCheckDevice(config, org, d)
		}(i, dev)
	}
	wg.Wait()

	failing, unreachable := 0, 0
	var tailnetLock *bool
	for _, d := range devices {
		switch d.Status {
		case "failing":
			failing++
		case "unreachable":
			unreachable++
		}
		if tailnetLock == nil {
			for _, c := range d.Checks {
				if c.Policy == "tailnet-lock" && c.State != "unknown" {
					v := c.State == "pass"
					tailnetLock = &v
					break
				}
			}
		}
	}
	status := "ok"
	if failing > 0 {
		status = "failing"
	}
	lockNote := ""
	if tailnetLock != nil && !*tailnetLock && slices.Contains(org.Policies, "tailnet-lock") {
		lockNote = "; Tailnet Lock is off"
	}
	return orgReport{
		SchemaVersion: orgSchema,
		Name:          org.Name,
		Kind:          org.Kind,
		File:          orgFilePath(),
		People:        org.Person,
		Policies:      org.Policies,
		TailnetLock:   tailnetLock,
		Status:        status,
		Detail:        fmt.Sprintf("%d device(s): %d meet every policy, %d failing, %d unreachable%s", len(devices), len(devices)-failing-unreachable, failing, unreachable, lockNote),
		Devices:       devices,
		Access:        acc,
	}, nil
}

func orgFixDoes(policy string) string {
	switch policy {
	case "screen-lock":
		return "turn on the GNOME or Cinnamon screen lock (gsettings lock-enabled true) in the person's session"
	case "security-updates":
		return "install unattended-upgrades, turn on daily automatic updates in /etc/apt/apt.conf.d/20auto-upgrades, and enable Ubuntu derivative security/updates, Linux Mint, and signed browser/messaging origins in /etc/apt/apt.conf.d/52unattended-upgrades-lmice-security (old files kept in /var/backups), with sudo; on Omarchy, a nightly timer that runs its own update (a snapshot first, deleted again when the run changed no package)"
	default:
		return ""
	}
}

func orgFixTarget(config, device, policy string) (*orgFile, orgDevice, string, string, error) {
	org, err := loadOrgFile()
	if err != nil {
		return nil, orgDevice{}, "", "", err
	}
	if org == nil {
		return nil, orgDevice{}, "", "", fmt.Errorf("no organization file (~/%s) here", orgSettingsRel)
	}
	var target *orgDevice
	for i := range org.Device {
		if org.Device[i].Name == device {
			target = &org.Device[i]
			break
		}
	}
	if target == nil {
		return nil, orgDevice{}, "", "", fmt.Errorf("%s is not a device in org.toml", device)
	}
	if !slices.Contains(org.Policies, policy) {
		return nil, orgDevice{}, "", "", fmt.Errorf("%s is not one of the organization's policies", policy)
	}
	for _, ex := range org.Exception {
		if ex.Device == device && ex.Policy == policy {
			return nil, orgDevice{}, "", "", fmt.Errorf("%s has a recorded exception for %s in org.toml (%s), so lmice leaves it as it is; take the exception out of org.toml first to fix it", device, policy, ex.Reason)
		}
	}
	before := orgCheckDevice(config, org, *target)
	script, ok := orgFixScript(policy)
	if !ok {
		msg, _ := orgFixText(policy, before.OS)
		return nil, orgDevice{}, "", "", fmt.Errorf("%s is not fixed remotely; %s", policy, msg)
	}
	if before.OS != "linux" {
		osDesc := before.OS
		if osDesc == "" {
			osDesc = before.Detail
		}
		msg, _ := orgFixText(policy, before.OS)
		return nil, orgDevice{}, "", "", fmt.Errorf("%s is not Linux (%s); %s", device, osDesc, msg)
	}
	nothing := ""
	for _, c := range before.Checks {
		if c.Policy == policy && (c.State == "pass" || c.State == "n/a") {
			nothing = fmt.Sprintf("%s meets %s already (%s): nothing to fix", device, policy, c.Detail)
			break
		}
	}
	return org, *target, script, nothing, nil
}

func runOrgFixTarget(config string, org *orgFile, target orgDevice, device, policy, script string) orgFixResult {
	output, err := orgRunScript(config, target, script)
	if err != nil {
		output = err.Error()
	}
	after := orgCheckDevice(config, org, target)
	success := false
	now := ""
	for _, c := range after.Checks {
		if c.Policy == policy {
			success = c.State == "pass"
			now = fmt.Sprintf("%s: %s", c.State, c.Detail)
			break
		}
	}
	return orgFixResult{
		SchemaVersion: orgFixSchema,
		Device:        device,
		Policy:        policy,
		Success:       success,
		Output:        strings.TrimSpace(output),
		Now:           now,
	}
}

func textOrgReport(r *orgReport) string {
	if r.Status == "none" {
		return r.Detail
	}
	lines := []string{fmt.Sprintf("%s (%s): %s", r.Name, r.Kind, r.Detail)}
	people := make([]string, 0, len(r.People))
	for _, p := range r.People {
		people = append(people, fmt.Sprintf("%s (%s)", p.Name, p.Role))
	}
	lines = append(lines, "  people: "+strings.Join(people, ", "))
	for _, d := range r.Devices {
		purpose := ""
		if d.Purpose != "" {
			purpose = fmt.Sprintf(" (%s)", d.Purpose)
		}
		lines = append(lines, fmt.Sprintf("\n%s%s: %s", d.Name, purpose, d.Detail))
		for _, c := range d.Checks {
			if c.Policy == "tailnet-lock" {
				continue
			}
			mark := "?   "
			switch c.State {
			case "pass":
				mark = "ok  "
			case "fail":
				mark = "FAIL"
			case "excepted":
				mark = "exc "
			case "n/a":
				mark = "n/a "
			}
			lines = append(lines, fmt.Sprintf("  %s %s: %s", mark, c.Policy, c.Detail))
			if c.Fix != "" {
				lines = append(lines, "       fix: "+c.Fix)
			}
		}
	}
	for _, d := range r.Devices {
		found := false
		for _, c := range d.Checks {
			if c.Policy == "tailnet-lock" && c.State != "unknown" {
				lines = append(lines, "\nTailnet: "+c.Detail)
				if c.Fix != "" {
					lines = append(lines, "  fix: "+c.Fix)
				}
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	if r.Access.Status != "none" {
		lines = append(lines, fmt.Sprintf("\nSign-in (lmice): %s - %s", r.Access.Status, r.Access.Detail))
		for _, a := range r.Access.Accounts {
			person := " (UNKNOWN)"
			if a.Person != "" {
				person = fmt.Sprintf(" (%s)", a.Person)
			}
			admin := ""
			if a.Admin {
				admin = ", admin"
			}
			disabled := ""
			if !a.Enabled {
				disabled = ", disabled"
			}
			last := "never"
			if a.LastLogin != "" {
				if len(a.LastLogin) > 16 {
					last = a.LastLogin[:16]
				} else {
					last = a.LastLogin
				}
			}
			lines = append(lines, fmt.Sprintf("  %s <%s>%s%s%s - last sign-in %s", a.Username, a.Email, person, admin, disabled, last))
		}
	}
	lines = append(lines, "\nOrganization file: "+r.File)
	return strings.Join(lines, "\n")
}

func textOrgFix(f *orgFixResult) string {
	status := "not fixed"
	if f.Success {
		status = "fixed"
	}
	return fmt.Sprintf("%s %s: %s\n%s\nnow %s", f.Device, f.Policy, status, f.Output, f.Now)
}

func runOrg(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 {
		report, err := buildOrgReport(opts.Config)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, textOrgReport(&report))
		return err
	}
	if opts.Rest[0] != "fix" {
		return cli.UsageError(fmt.Sprintf("lmice org: unexpected %q (only `lmice org` or `lmice org fix POLICY -d DEVICE`)", opts.Rest[0]))
	}
	rest := opts.Rest[1:]
	for _, arg := range rest {
		if strings.HasPrefix(arg, "-") {
			return cli.UsageError(fmt.Sprintf("lmice org fix: unknown flag %q", arg))
		}
	}
	if len(rest) == 0 || len(rest) > 2 {
		return cli.UsageError("usage: lmice org fix POLICY -d DEVICE")
	}
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice org fix takes one device (-d DEVICE)")
	}
	policy := rest[0]
	var olderDevice string
	if len(rest) == 2 {
		// Older form: `lmice org fix DEVICE POLICY`, read only to refuse it.
		olderDevice, policy = rest[0], rest[1]
	}
	if olderDevice != "" {
		return cli.UsageError(fmt.Sprintf(
			"the device goes after -d: `lmice org fix POLICY -d %s` (the older form with the device as a word was taken out on %s, ADR 0111)",
			olderDevice, orgDeviceCutDay,
		))
	}
	if len(opts.Devices) == 0 {
		return cli.UsageError("name the device: lmice org fix POLICY -d D")
	}
	device := opts.Devices[0]
	org, target, script, nothing, err := orgFixTarget(opts.Config, device, policy)
	if err != nil {
		return err
	}
	if nothing != "" {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]string{
				"schema_version": "linuxmice.message.v1",
				"detail":         nothing,
			})
		}
		_, err := fmt.Fprintln(out, nothing)
		return err
	}
	question := fmt.Sprintf("Fix %s on %s: %s?", policy, device, orgFixDoes(policy))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	var runErr error
	defer func() { changes.RecordApproved("org.fix", question, runErr) }()
	fix := runOrgFixTarget(opts.Config, org, target, device, policy, script)
	if opts.JSON {
		if err := cli.WriteJSON(out, fix); err != nil {
			runErr = err
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, textOrgFix(&fix)); err != nil {
			runErr = err
			return err
		}
	}
	if !fix.Success {
		runErr = errors.New("the policy is still not met")
		return cli.Answered{Err: runErr}
	}
	return nil
}
