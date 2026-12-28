// lmice display for Linux (ADR 0072): a virtual screen so remote desktop
// works on a machine with no monitor plugged in, without a dummy plug.
//
// The graphics driver is told that a free connector (an unused HDMI or
// DisplayPort output) has a monitor on it: LinuxMice writes a small EDID it
// makes itself into the kernel's EDID override for that connector and forces
// the connector on. Nothing about the boot changes (no kernel parameters, no
// bootloader edit): a small root-owned script and a systemd unit apply it at
// each boot before the login screen, and `off` stops the unit and hands the
// connector back to normal detection. Needs a kernel driver with
// `edid_override` in debugfs (Intel i915, AMD, nouveau) and passwordless sudo.
//
// While a real screen is connected the virtual one leaves the desktop:
// otherwise the desktop extends onto a screen nobody sees and windows get
// lost there. With no real screen left it comes back. An XDG autostart entry
// does this at login and follows monitors coming and going (udev `drm` events)
// for the rest of the session; the virtual output is found by its EDID name
// "LinuxMice". On X11 it uses `xrandr`; on Hyprland (Wayland) `hyprctl`.
package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

const (
	displayLinuxSchema  = "linuxmice.display.v1"
	displayLinuxTimeout = 60 * time.Second
	displayLinuxUnit    = "lmice-virtual-display.service"
	displayMsgSchema    = "linuxmice.message.v1"
)

type displayTiming struct {
	width, height uint16
	refresh       uint8
	clockKHz      uint32
	hFront, hSync uint16
	hBlank        uint16
	vFront, vSync uint16
	vBlank        uint16
}

// Standard timings (CEA-861 and CVT reduced blanking) that every driver
// accepts; 4K at 30 Hz stays under HDMI 1.4's 300 MHz.
var displayLinuxTimings = []displayTiming{
	{1280, 720, 60, 74_250, 110, 40, 370, 5, 5, 30},
	{1920, 1080, 60, 148_500, 88, 44, 280, 4, 5, 45},
	{2560, 1440, 60, 241_500, 48, 32, 160, 3, 5, 41},
	{3840, 2160, 30, 297_000, 176, 88, 560, 8, 10, 90},
}

func displayLinuxSizes() []string {
	out := make([]string, len(displayLinuxTimings))
	for i, t := range displayLinuxTimings {
		out[i] = fmt.Sprintf("%dx%d", t.width, t.height)
	}
	return out
}

func displayLinuxFindTiming(size string) (displayTiming, bool) {
	for _, t := range displayLinuxTimings {
		if fmt.Sprintf("%dx%d", t.width, t.height) == size {
			return t, true
		}
	}
	return displayTiming{}, false
}

// displayEDID builds a 128-byte EDID 1.3 for one screen of this size, named
// "LinuxMice".
func displayEDID(timing displayTiming) [128]byte {
	var e [128]byte
	copy(e[:8], []byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00})
	// Maker "LMC" (three 5-bit letters), product 1, made 2026.
	var maker uint16 = (12 << 10) | (13 << 5) | 3
	binary.BigEndian.PutUint16(e[8:10], maker)
	e[10] = 1
	e[17] = 36
	e[18] = 1
	e[19] = 3
	e[20] = 0x80 // digital input
	e[21] = 53   // 53 x 30 cm, a 24-inch screen
	e[22] = 30
	e[23] = 120  // gamma 2.2
	e[24] = 0x02 // the first timing below is the preferred one
	copy(e[25:35], []byte{0xEE, 0x91, 0xA3, 0x54, 0x4C, 0x99, 0x26, 0x0F, 0x50, 0x54})
	e[35] = 0x21 // 640x480 and 800x600
	e[36] = 0x08 // 1024x768
	// Standard timings: 1920x1080, 1600x900, 1280x720 (16:9), 1680x1050
	// (16:10), 1280x1024 (5:4), all 60 Hz; the rest unused.
	copy(e[38:54], []byte{
		0xD1, 0xC0, 0xA9, 0xC0, 0x81, 0xC0, 0xB3, 0x00, 0x81, 0x80, 1, 1, 1, 1, 1, 1,
	})
	d := e[54:72]
	binary.LittleEndian.PutUint16(d[0:2], uint16(timing.clockKHz/10))
	d[2] = byte(timing.width)
	d[3] = byte(timing.hBlank)
	d[4] = (byte(timing.width>>8) << 4) | byte(timing.hBlank>>8)
	d[5] = byte(timing.height)
	d[6] = byte(timing.vBlank)
	d[7] = (byte(timing.height>>8) << 4) | byte(timing.vBlank>>8)
	d[8] = byte(timing.hFront)
	d[9] = byte(timing.hSync)
	d[10] = (byte(timing.vFront&0xF) << 4) | byte(timing.vSync&0xF)
	d[11] = (byte(timing.hFront>>8) << 6) |
		(byte(timing.hSync>>8) << 4) |
		(byte(timing.vFront>>4) << 2) |
		byte(timing.vSync>>4)
	const widthMM, heightMM uint16 = 530, 300
	d[12] = byte(widthMM & 0xFF)
	d[13] = byte(heightMM & 0xFF)
	d[14] = (byte(widthMM>>8) << 4) | byte(heightMM>>8)
	d[17] = 0x1E // digital separate sync, both positive
	// Range limits: 24-75 Hz, 15-140 kHz, up to 300 MHz.
	copy(e[72:90], []byte{
		0, 0, 0, 0xFD, 0, 24, 75, 15, 140, 30, 0, 0x0A, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
	})
	var name [13]byte
	for i := range name {
		name[i] = 0x20
	}
	copy(name[:10], "LinuxMice\n")
	copy(e[90:95], []byte{0, 0, 0, 0xFC, 0})
	copy(e[95:108], name[:])
	copy(e[108:113], []byte{0, 0, 0, 0x10, 0})
	var sum byte
	for _, b := range e[:127] {
		sum += b
	}
	e[127] = -sum
	return e
}

type displayConnector struct {
	Name          string `json:"name"`
	Status        string `json:"status"`
	Enabled       bool   `json:"enabled"`
	VirtualScreen bool   `json:"virtual_screen"`
}

type displayLinuxReport struct {
	SchemaVersion    string             `json:"schema_version"`
	Device           string             `json:"device"`
	Connectors       []displayConnector `json:"connectors"`
	VirtualConnector *string            `json:"virtual_connector"`
	VirtualSize      *string            `json:"virtual_size"`
	AtBoot           bool               `json:"at_boot"`
	Supported        bool               `json:"supported"`
	Mirrors          *string            `json:"mirrors"`
	AsideFor         *string            `json:"aside_for"`
	ExtendsNextTo    *string            `json:"extends_next_to"`
	Desktop          *string            `json:"desktop"`
	Detail           string             `json:"detail"`
}

// Shell functions shared by the login script and the status probe.
const displayXRandrFunctions = `lmice_virt() {
  xrandr --props 2>/dev/null | awk '/^[^ \t]/ { out = $1; next }
    /^\t\t[0-9a-f]+$/ { edid[out] = edid[out] $1 }
    END { for (o in edid) if (index(edid[o], "4c696e75784d696365")) print o }' | head -n 1
}
lmice_real() {
  xrandr --query 2>/dev/null | awk -v v="$1" '$2 == "connected" && $1 != v {
    if ($3 == "primary") { print $1; found = 1; exit } else if (!first) first = $1 }
    END { if (!found && first) print first }'
}
lmice_rest() {
  xrandr --query 2>/dev/null | awk -v v="$1" -v p="$2" '$2 == "connected" && $1 != v {
    for (i = 3; i <= NF; i++) if ($i ~ /^[0-9]+x[0-9]+\+[0-9]+\+[0-9]+$/) {
      split($i, g, /[x+]/); n++; name[n] = $1; x[n] = g[3]; y[n] = g[4]; break } }
    END { if (!n) exit
      mx = x[1]; my = y[1]; l = 1
      for (k = 2; k <= n; k++) { if (x[k] < mx) mx = x[k]; if (y[k] < my) my = y[k]
        if (x[k] < x[l] || (x[k] == x[l] && y[k] < y[l])) l = k }
      for (k = 1; k <= n; k++) { printf " --output %s --pos %dx%d", name[k], x[k] - mx, y[k] - my
        if (p != "" && k == l) printf " --primary" } }'
}
lmice_ghosts() {
  xrandr --query 2>/dev/null | awk '$2 == "disconnected" { for (i = 3; i <= 4; i++)
    if ($i ~ /^[0-9]+x[0-9]+\+[0-9]+\+[0-9]+$/) { print $1; break } }'
}
lmice_pos() {
  xrandr --query 2>/dev/null | awk -v o="$1" '$1 == o { for (i = 3; i <= NF; i++)
    if ($i ~ /^[0-9]+x[0-9]+\+[0-9]+\+[0-9]+$/) { sub(/^[0-9]+x[0-9]+/, "", $i); print $i; exit } }'
}
`

const displayHyprFunctions = `lmice_hypr() {
  command -v hyprctl >/dev/null 2>&1 || return 1
  if [ -z "${HYPRLAND_INSTANCE_SIGNATURE:-}" ]; then
    lmice_run="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    lmice_sig=$(ls -t "$lmice_run/hypr" 2>/dev/null | head -n 1)
    [ -n "$lmice_sig" ] || return 1
    export XDG_RUNTIME_DIR="$lmice_run" HYPRLAND_INSTANCE_SIGNATURE="$lmice_sig"
  fi
  hyprctl monitors all 2>/dev/null | grep -q '^Monitor '
}
lmice_hmon() {
  hyprctl monitors all 2>/dev/null | awk '
    function put() { if (n != "") print n "|" v "|" d "|" m }
    /^Monitor / { put(); n = $2; v = 0; d = "no"; m = "none"; next }
    /^[ \t]+(model|description):/ && index($0, "LinuxMice") { v = 1 }
    /^[ \t]+disabled:/ { d = ($2 == "true") ? "yes" : "no" }
    /^[ \t]+mirrorOf:/ { m = $2 }
    END { put() }'
}
lmice_hpick() {
  virt=$(printf '%s\n' "$1" | awk -F'|' '$2 == 1 { print $1; exit }')
  vdis=$(printf '%s\n' "$1" | awk -F'|' '$2 == 1 { print $3; exit }')
  vmir=$(printf '%s\n' "$1" | awk -F'|' '$2 == 1 { print $4; exit }')
  real=$(printf '%s\n' "$1" | awk -F'|' '$2 == 0 && $3 == "no" { print $1; exit }')
}
`

const displayMirrorScript = `set -u
case "${1:-}" in now | follow) ;; *) sleep 5 ;; esac # let the desktop apply its own saved layout first
lmice_hypr || { [ -n "${DISPLAY:-}" ] && command -v xrandr >/dev/null 2>&1; } || exit 0
# Hyprland: the virtual monitor is disabled while an enabled real one is
# there, and enabled again (preferred mode, placed automatically) when none
# is. Hyprland has no primary screen, drops a monitor once it is unplugged
# and places monitors itself, so the X11 steps for those have no counterpart.
lmice_hadapt() {
  lmice_hpick "$(lmice_hmon)"
  [ -n "$virt" ] || return 0
  if [ -n "$real" ]; then
    [ "$vdis" = yes ] || hyprctl keyword monitor "$virt,disable" >/dev/null
  elif [ "$vdis" = yes ]; then
    hyprctl keyword monitor "$virt,preferred,auto,1" >/dev/null
  fi
}
lmice_adapt() {
  if lmice_hypr; then lmice_hadapt; return 0; fi
  xrandr --query >/dev/null 2>&1 || exit 0
  virt=$(lmice_virt)
  [ -n "$virt" ] || return 0
  # Screens still on after their monitor left (a dock's DisplayLink screens
  # once it is unplugged): off, or the desktop keeps a screen nobody sees.
  off=""
  for ghost in $(lmice_ghosts); do off="$off --output $ghost --off"; done
  primary=$(xrandr --query | awk '$2 ~ /connected$/ && $3 == "primary" { print $1 }')
  real=$(lmice_real "$virt")
  if [ -n "$real" ]; then
    [ -n "$(lmice_pos "$virt")$off" ] || return 0
    if [ -n "$(lmice_pos "$virt")" ]; then off="$off --output $virt --off"; fi
    # The real screens that show something, moved up to where the others
    # were (no gap left); the leftmost becomes primary if no real one was.
    case " $(xrandr --query | awk '$2 == "connected" { print $1 }' | tr '\n' ' ') " in
      *" $primary "*) [ "$primary" != "$virt" ] && need="" || need=1 ;;
      *) need=1 ;;
    esac
    rest=$(lmice_rest "$virt" "$need")
    [ -n "$rest" ] || return 0 # never leave no screen at all
    # shellcheck disable=SC2086
    xrandr $off $rest
  elif [ -n "$off" ] || [ "$(lmice_pos "$virt")" != "+0+0" ]; then
    # No real screen left: the virtual one alone, at the origin, primary.
    # shellcheck disable=SC2086
    xrandr $off --output "$virt" --auto --pos 0x0 --primary
  fi
}
if [ "${1:-}" = now ]; then lmice_adapt; exit 0; fi
# Monitors coming and going (a dock) are udev drm events; the desktop reacts
# first, then this. The newest follower wins: an older one (an earlier login,
# an earlier ` + "`on`" + `) sees another PID here at its next event and stops.
current="${XDG_RUNTIME_DIR:-/tmp/lmice-$(id -u)}/lmice-virtual-display.pid"
mkdir -p "$(dirname "$current")" && echo $$ > "$current"
lmice_adapt
command -v udevadm >/dev/null 2>&1 || exit 0
udevadm monitor --udev --subsystem-match=drm 2>/dev/null | while read -r line; do
  [ "$(cat "$current" 2>/dev/null)" = $$ ] || exit 0
  case "$line" in UDEV*) sleep 3; lmice_adapt ;; esac
done
`

const displayAutostartDesktop = `[Desktop Entry]
Type=Application
Name=LinuxMice virtual screen
Comment=Keep LinuxMice's virtual screen out of the desktop while a real screen is connected (lmice display)
Exec=/etc/linuxmice/virtual-display-mirror.sh
NoDisplay=true
X-GNOME-Autostart-enabled=true
`

const displayLayoutProbe = `if lmice_hypr; then
  echo "desktop=hyprland"
  lmice_hpick "$(lmice_hmon)"
  if [ -n "$virt" ] && [ -n "$real" ]; then
    if [ "$vdis" = yes ]; then echo "layout=aside|$real"
    elif [ -n "$vmir" ] && [ "$vmir" != none ]; then echo "layout=mirrors|$vmir"
    else echo "layout=extends|$real"; fi
  fi
elif command -v xrandr >/dev/null 2>&1; then
  export DISPLAY="${DISPLAY:-:0}"
  if xrandr --query 2>/dev/null | grep -q '^XWAYLAND'; then echo "desktop=wayland"
  elif xrandr --query >/dev/null 2>&1; then echo "desktop=x11"; fi
  virt=$(lmice_virt)
  if [ -n "$virt" ]; then
    real=$(lmice_real "$virt")
    if [ -n "$real" ]; then
      vp=$(lmice_pos "$virt"); rp=$(lmice_pos "$real")
      if [ -z "$vp" ]; then echo "layout=aside|$real"
      elif [ "$vp" = "$rp" ]; then echo "layout=mirrors|$real"
      else echo "layout=extends|$real"; fi
    fi
  fi
fi
`

const displayStatusProbe = `export LC_ALL=C
for c in /sys/class/drm/card*-*; do
  [ -e "$c/status" ] || continue
  echo "connector=${c##*/card[0-9]-}|$(cat "$c/status")|$(cat "$c/enabled")"
done
[ -f /etc/linuxmice/virtual-display.conf ] && sed 's/^/conf_/' /etc/linuxmice/virtual-display.conf
systemctl is-enabled lmice-virtual-display.service >/dev/null 2>&1 && echo "at_boot=1"
if sudo -n true 2>/dev/null; then
  sudo -n sh -c 'ls -d /sys/kernel/debug/dri/*/*/edid_override 2>/dev/null | head -n 1' | grep -q . && echo "supported=1"
else echo "supported=unknown"; fi
`

const displayApplyScript = `#!/bin/sh
# LinuxMice virtual screen (lmice display, ADR 0072): tells the graphics
# driver a monitor is on the connector in virtual-display.conf.
set -eu
. /etc/linuxmice/virtual-display.conf
dir= state=
for _ in $(seq 1 30); do
  dir=$(ls -d /sys/kernel/debug/dri/*/"$connector" 2>/dev/null | head -n 1)
  state=$(ls -d /sys/class/drm/card*-"$connector" 2>/dev/null | head -n 1)
  [ -n "$dir" ] && [ -n "$state" ] && break
  sleep 1
done
[ -n "$dir" ] && [ -n "$state" ] || { echo "no connector $connector"; exit 1; }
if [ "${1:-on}" = off ]; then
  echo reset > "$dir/edid_override"
  echo detect > "$state/status"
else
  cat /etc/linuxmice/virtual-display.edid > "$dir/edid_override"
  echo on > "$state/status"
fi
`

const displayUnitFile = `[Unit]
Description=LinuxMice virtual screen (lmice display)
After=systemd-modules-load.service sys-kernel-debug.mount
Before=display-manager.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/etc/linuxmice/virtual-display.sh on
ExecStop=/etc/linuxmice/virtual-display.sh off

[Install]
WantedBy=graphical.target
`

const displayOffScript = `set -eu
sudo -n true 2>/dev/null || { echo "error=this needs passwordless sudo on $(hostname)"; exit 3; }
[ -f /etc/linuxmice/virtual-display.conf ] || { echo "error=no virtual screen here"; exit 4; }
sudo -n systemctl disable --now lmice-virtual-display.service >/dev/null 2>&1 || true
sudo -n /etc/linuxmice/virtual-display.sh off || true
echo "off=1"
`

func displayOnScript(connector, size string, edid []byte) string {
	return fmt.Sprintf(`set -eu
sudo -n true 2>/dev/null || { echo "error=this needs passwordless sudo on $(hostname)"; exit 3; }
ls /sys/class/drm/card*-%[1]s/status >/dev/null 2>&1 || { echo "error=no connector %[1]s"; exit 4; }
sudo -n sh -c 'ls -d /sys/kernel/debug/dri/*/%[1]s/edid_override' >/dev/null 2>&1 || { echo "error=the graphics driver offers no EDID override for %[1]s"; exit 5; }
w=$(mktemp -d)
printf '%%s' '%[3]s' | base64 -d > "$w/edid"
cat > "$w/conf" <<'LMICE_CONF'
# lmice display virtual on (ADR 0072)
connector=%[1]s
size=%[2]s
LMICE_CONF
cat > "$w/script" <<'LMICE_SCRIPT'
%[4]sLMICE_SCRIPT
cat > "$w/unit" <<'LMICE_UNIT'
%[5]sLMICE_UNIT
cat > "$w/mirror" <<'LMICE_MIRROR'
#!/bin/sh
# LinuxMice virtual screen (lmice display, ADR 0072): out of the desktop while
# a real screen is connected, back when none is; follows a dock coming and going.
%[6]s%[7]s%[8]sLMICE_MIRROR
cat > "$w/autostart" <<'LMICE_AUTOSTART'
%[9]sLMICE_AUTOSTART
sudo -n mkdir -p /etc/linuxmice /etc/xdg/autostart
stamp=$(date +%%Y%%m%%d-%%H%%M%%S)
for f in virtual-display.conf virtual-display.edid virtual-display.sh virtual-display-mirror.sh; do
  [ -f /etc/linuxmice/$f ] && sudo -n cp -p /etc/linuxmice/$f /etc/linuxmice/$f.bak-$stamp
done
if [ -f /etc/linuxmice/virtual-display.conf ]; then
  old=$(sed -n 's/^connector=//p' /etc/linuxmice/virtual-display.conf)
  [ -n "$old" ] && [ "$old" != %[1]s ] && sudo -n /etc/linuxmice/virtual-display.sh off || true
fi
sudo -n install -m 644 -o root -g root "$w/edid" /etc/linuxmice/virtual-display.edid
sudo -n install -m 644 -o root -g root "$w/conf" /etc/linuxmice/virtual-display.conf
sudo -n install -m 755 -o root -g root "$w/script" /etc/linuxmice/virtual-display.sh
sudo -n install -m 644 -o root -g root "$w/unit" /etc/systemd/system/%[10]s
sudo -n install -m 755 -o root -g root "$w/mirror" /etc/linuxmice/virtual-display-mirror.sh
sudo -n install -m 644 -o root -g root "$w/autostart" /etc/xdg/autostart/lmice-virtual-display.desktop
rm -rf "$w"
sudo -n systemctl daemon-reload
sudo -n systemctl enable %[10]s >/dev/null 2>&1
sudo -n /etc/linuxmice/virtual-display.sh on
sudo -n systemctl start %[10]s
sleep 2
echo "connector=%[1]s"
echo "status=$(cat /sys/class/drm/card*-%[1]s/status | head -n 1)"
# Adjust a running desktop now (it reacts to the new screen first), and
# follow monitors coming and going in it; the login entry does this from the
# next login on.
sleep 3
DISPLAY="${DISPLAY:-:0}" /etc/linuxmice/virtual-display-mirror.sh now >/dev/null 2>&1 || true
systemd-run --user --quiet --collect --setenv=DISPLAY="${DISPLAY:-:0}" /etc/linuxmice/virtual-display-mirror.sh follow >/dev/null 2>&1 \
  || DISPLAY="${DISPLAY:-:0}" setsid -f /etc/linuxmice/virtual-display-mirror.sh follow </dev/null >/dev/null 2>&1 || true
`,
		connector,
		size,
		base64.StdEncoding.EncodeToString(edid),
		displayApplyScript,
		displayUnitFile,
		displayXRandrFunctions,
		displayHyprFunctions,
		displayMirrorScript,
		displayAutostartDesktop,
		displayLinuxUnit,
	)
}

func displayStrPtr(s string) *string { return &s }

// displayKernelName maps an X11 output name (HDMI-3 or HDMI3) to the kernel's
// connector name (HDMI-A-3) when a single connector matches.
func displayKernelName(name string, connectors []displayConnector) string {
	for _, c := range connectors {
		if c.Name == name {
			return name
		}
	}
	kind := strings.TrimRight(name, "0123456789-")
	number := strings.TrimLeft(name[len(kind):], "-")
	if kind == "" || number == "" || strings.Contains(kind, "-") {
		return name
	}
	var match string
	matches := 0
	for _, c := range connectors {
		words := strings.Split(c.Name, "-")
		if len(words) > 1 && words[0] == kind && words[len(words)-1] == number {
			match = c.Name
			matches++
		}
	}
	if matches == 1 {
		return match
	}
	return name
}

func displayValidConnector(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-'
		if !ok {
			return false
		}
	}
	return true
}

func parseDisplayLinux(device, output string) displayLinuxReport {
	report := displayLinuxReport{
		SchemaVersion: displayLinuxSchema,
		Device:        device,
		Connectors:    []displayConnector{},
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, "connector="):
			parts := strings.Split(strings.TrimPrefix(line, "connector="), "|")
			if len(parts) == 3 {
				report.Connectors = append(report.Connectors, displayConnector{
					Name:    parts[0],
					Status:  parts[1],
					Enabled: parts[2] == "enabled",
				})
			}
		case strings.HasPrefix(line, "conf_connector="):
			report.VirtualConnector = displayStrPtr(strings.TrimPrefix(line, "conf_connector="))
		case strings.HasPrefix(line, "conf_size="):
			report.VirtualSize = displayStrPtr(strings.TrimPrefix(line, "conf_size="))
		case line == "at_boot=1":
			report.AtBoot = true
		case line == "supported=1":
			report.Supported = true
		case strings.HasPrefix(line, "layout=mirrors|"):
			report.Mirrors = displayStrPtr(strings.TrimPrefix(line, "layout=mirrors|"))
		case strings.HasPrefix(line, "layout=aside|"):
			report.AsideFor = displayStrPtr(strings.TrimPrefix(line, "layout=aside|"))
		case strings.HasPrefix(line, "layout=extends|"):
			report.ExtendsNextTo = displayStrPtr(strings.TrimPrefix(line, "layout=extends|"))
		case strings.HasPrefix(line, "desktop="):
			report.Desktop = displayStrPtr(strings.TrimPrefix(line, "desktop="))
		}
	}
	for _, real := range []*string{report.Mirrors, report.AsideFor, report.ExtendsNextTo} {
		if real != nil {
			*real = displayKernelName(*real, report.Connectors)
		}
	}
	var active *string
	if report.VirtualConnector != nil && report.AtBoot {
		active = report.VirtualConnector
	}
	for i := range report.Connectors {
		report.Connectors[i].VirtualScreen = active != nil && report.Connectors[i].Name == *active
	}
	switch {
	case active != nil:
		size := "?"
		if report.VirtualSize != nil {
			size = *report.VirtualSize
		}
		switch {
		case report.AsideFor != nil:
			report.Detail = fmt.Sprintf("virtual screen on %s (%s), out of the desktop while %s is connected", *active, size, *report.AsideFor)
		case report.Mirrors != nil:
			report.Detail = fmt.Sprintf("virtual screen on %s (%s), mirroring %s", *active, size, *report.Mirrors)
		case report.ExtendsNextTo != nil:
			report.Detail = fmt.Sprintf("virtual screen on %s (%s) extends the desktop next to %s, where windows get lost; take it out while real screens are connected: lmice display virtual on --device %s", *active, size, *report.ExtendsNextTo, device)
		default:
			report.Detail = fmt.Sprintf("virtual screen on %s (%s)", *active, size)
		}
	case report.Supported:
		report.Detail = "no virtual screen; lmice display virtual on adds one"
	default:
		report.Detail = "no virtual screen"
	}
	if active != nil && report.Desktop != nil && *report.Desktop == "wayland" {
		report.Detail += "; this Wayland desktop is neither X11 nor Hyprland, so nothing takes the virtual screen out while a real one is connected"
	}
	return report
}

func textDisplayLinux(report displayLinuxReport) string {
	lines := []string{fmt.Sprintf("%s: %s", report.Device, report.Detail)}
	for _, c := range report.Connectors {
		used := ""
		if c.Enabled {
			used = "in use"
		}
		virt := ""
		if c.VirtualScreen {
			virt = "  (virtual)"
		}
		lines = append(lines, fmt.Sprintf("  %-10s %-12s %s%s", c.Name, c.Status, used, virt))
	}
	if !report.Supported && report.VirtualConnector == nil {
		lines = append(lines, "  the driver's EDID override was not found (or sudo is needed)")
	}
	return strings.Join(lines, "\n")
}

func displayLinuxArgs(rest []string) (action, connector, size string, err error) {
	size = "1920x1080"
	sizes := displayLinuxSizes()
	usage := cli.UsageError("usage: lmice display [-d DEVICE] | lmice display virtual on [--connector C] [--size " + strings.Join(sizes, "|") + "] [-d DEVICE] | lmice display virtual off [-d DEVICE]")
	if len(rest) == 0 {
		return "status", "", size, nil
	}
	if len(rest) < 2 || rest[0] != "virtual" || (rest[1] != "on" && rest[1] != "off") {
		return "", "", "", usage
	}
	action = rest[1]
	for i := 2; i < len(rest); i++ {
		switch word := rest[i]; {
		case word == "--size" && i+1 < len(rest):
			size = rest[i+1]
			i++
		case strings.HasPrefix(word, "--size="):
			size = strings.TrimPrefix(word, "--size=")
		case word == "--connector" && i+1 < len(rest):
			connector = rest[i+1]
			i++
		case strings.HasPrefix(word, "--connector="):
			connector = strings.TrimPrefix(word, "--connector=")
		default:
			return "", "", "", usage
		}
	}
	if action == "on" && !slices.Contains(sizes, size) {
		return "", "", "", cli.UsageError("size must be one of " + strings.Join(sizes, ", "))
	}
	return action, connector, size, nil
}

func displayLinuxStatus(m Machine, this string) (displayLinuxReport, error) {
	probe := displayStatusProbe + displayXRandrFunctions + displayHyprFunctions + displayLayoutProbe
	out, r, err := scriptOn(m, this, probe, "", displayLinuxTimeout)
	if err != nil {
		return displayLinuxReport{}, err
	}
	if r.Code != 0 {
		return displayLinuxReport{}, fmt.Errorf("%s: %s", m.ID, strings.TrimSpace(out))
	}
	return parseDisplayLinux(m.ID, out), nil
}

func writeDisplayMessage(opts cli.Options, out io.Writer, detail string) error {
	if opts.JSON {
		return cli.WriteJSON(out, map[string]string{
			"schema_version": displayMsgSchema,
			"detail":         detail,
		})
	}
	fmt.Fprintln(out, detail)
	return nil
}

func displayLineValue(output, prefix string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		if val, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), prefix); ok {
			return val, true
		}
	}
	return "", false
}

func runDisplayLinux(opts cli.Options, m Machine, this string, out io.Writer) (err error) {
	action, connector, size, err := displayLinuxArgs(opts.Rest)
	if err != nil {
		return err
	}
	if action == "status" {
		report, err := displayLinuxStatus(m, this)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		fmt.Fprintln(out, textDisplayLinux(report))
		return nil
	}
	if action == "off" {
		question := fmt.Sprintf("Remove the virtual screen on %s (files are kept)?", m.ID)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("display.virtual", question, err) }()
		answer, r, err := scriptOn(m, this, displayOffScript, "", displayLinuxTimeout)
		if err != nil {
			return err
		}
		if msg, ok := displayLineValue(answer, "error="); ok {
			return fmt.Errorf("%s: %s", m.ID, msg)
		}
		if r.Code != 0 {
			return fmt.Errorf("%s: %s", m.ID, strings.TrimSpace(answer))
		}
		return writeDisplayMessage(opts, out, fmt.Sprintf("%s: virtual screen off; the connector is back to normal detection", m.ID))
	}
	timing, ok := displayLinuxFindTiming(size)
	if !ok {
		return cli.UsageError("size must be one of " + strings.Join(displayLinuxSizes(), ", "))
	}
	current, err := displayLinuxStatus(m, this)
	if err != nil {
		return err
	}
	if connector == "" {
		if current.VirtualConnector != nil {
			connector = *current.VirtualConnector
		} else {
			// A free connector: HDMI first (no link training), then DP.
			for _, kind := range []string{"HDMI", "DP"} {
				for _, c := range current.Connectors {
					if c.Status == "disconnected" && strings.HasPrefix(c.Name, kind) {
						connector = c.Name
						break
					}
				}
				if connector != "" {
					break
				}
			}
		}
		if connector == "" {
			return fmt.Errorf("%s: no free display connector", m.ID)
		}
	}
	if !displayValidConnector(connector) {
		return cli.UsageError("not a connector name: " + connector)
	}
	for _, c := range current.Connectors {
		if c.Name == connector && c.Status == "connected" && !c.VirtualScreen {
			return fmt.Errorf("%s: %s has a real monitor; pick a free connector with --connector", m.ID, c.Name)
		}
	}
	question := fmt.Sprintf("Give %s a virtual %s screen on %s, also after every restart (adds a small systemd unit; the desktop uses it while no real monitor is connected)?", m.ID, size, connector)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("display.virtual", question, err) }()
	edid := displayEDID(timing)
	answer, r, err := scriptOn(m, this, displayOnScript(connector, size, edid[:]), "", displayLinuxTimeout)
	if err != nil {
		return err
	}
	if msg, ok := displayLineValue(answer, "error="); ok {
		return fmt.Errorf("%s: %s", m.ID, msg)
	}
	state, ok := displayLineValue(answer, "status=")
	if !ok {
		state = "unknown"
	}
	if r.Code != 0 || state != "connected" {
		return fmt.Errorf("%s: the virtual screen did not come up (%s): %s", m.ID, state, lastLine(answer))
	}
	layout := ""
	if report, statusErr := displayLinuxStatus(m, this); statusErr == nil {
		switch {
		case report.Mirrors != nil:
			layout = fmt.Sprintf(" It mirrors %s.", *report.Mirrors)
		case report.ExtendsNextTo != nil:
			layout = fmt.Sprintf(" It still extends the desktop next to %s; sign out and in once to take it out.", *report.ExtendsNextTo)
		case report.AsideFor != nil:
			layout = fmt.Sprintf(" It is out of the desktop while %s is connected.", *report.AsideFor)
		}
	}
	done := fmt.Sprintf("%s: virtual %s screen on %s; it stays after restarts.%s Turn it off with: lmice display virtual off --device %s", m.ID, size, connector, layout, m.ID)
	return writeDisplayMessage(opts, out, done)
}
