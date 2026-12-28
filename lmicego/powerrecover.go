// lmice power recover: whether a Linux machine comes back by itself, with
// nobody there to press its power button, and `recover on` to make it so.
// Four parts, each the platform's own mechanism:
//
//	freeze     the kernel's lockup detectors panic a stuck kernel
//	           (kernel.softlockup_panic, kernel.hardlockup_panic) and
//	           kernel.panic restarts it after 10 s
//	hang       a hardware watchdog that systemd resets (RuntimeWatchdogSec):
//	           when nothing runs any more, the chipset restarts the machine
//	power-cut  the firmware's "After Power Loss" (AC recovery) set to power
//	           on, written from Linux through the firmware-attributes class
//	           (Lenovo's thinklmi, Dell's dell-wmi-sysman, HP's hp-bioscfg)
//	adapter    a USB network adapter whose firmware hangs is reset on its USB
//	           port, as unplugging it would, when NetworkManager fails to
//	           connect it again and again, or when it is connected but its
//	           gateway does not answer through it, at once when the kernel
//	           logged a firmware hang for it (lmice-netreset.timer, every
//	           minute; at most 3 resets an hour; the kernel's words in
//	           adapter-hang.txt). Attention records each reset in the change
//	           log and pushes it; `recover off adapter` is the owner's way
//	           to have it stop.
//
// The read runs over the fleet's SSH like the other power reads; `on`
// writes lmice's own files (what they replace kept as .bak-DATE), reads the
// machine again and records each part it turned on as a tweak. A part lmice
// cannot set from Linux (no watchdog hardware, a BIOS password, no firmware
// attribute) says what a person does instead. Linux only: a Windows PC and
// a Mac answer that it is not built for them yet.
package main

import (
	"cmp"
	_ "embed"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"linuxmice/lmicego/lmiceroot"
)

// The files `recover on` writes.
const (
	recoverSysctl  = "/etc/sysctl.d/60-lmice-recover.conf"
	recoverManager = "/etc/systemd/system.conf.d/60-lmice-watchdog.conf"
	recoverUnit    = "/etc/systemd/system/lmice-watchdog.service"
	recoverNetProg = "/usr/local/sbin/lmice-netreset"
	recoverNetUnit = "/etc/systemd/system/lmice-netreset.service"
	recoverNetTime = "/etc/systemd/system/lmice-netreset.timer"
)

// adapterHangList is adapter-hang.txt: the kernel's words for a USB network
// adapter whose firmware hangs, one extended regular expression per line.
//
//go:embed adapter-hang.txt
var adapterHangList string

// adapterHang is adapter-hang.txt as one extended regular expression, its
// lines joined by |, for grep -iE and awk in the adapter part's program,
// the recover probe and lmice events' probe.
var adapterHang = func() string {
	var words []string
	for _, line := range strings.Split(adapterHangList, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			words = append(words, line)
		}
	}
	return strings.Join(words, "|")
}()

// recoverNetScript is the adapter part's program. NetworkManager's own
// words for a failed connection, a ping to the gateway through the adapter
// and the kernel's words for a firmware hang (adapter-hang.txt) are what it
// counts, so it works for any maker's adapter; a reset is what unplugging
// the adapter and plugging it in again does. The version line tells the
// probe an older program that `recover on` replaces. It is
// power-netreset.sh with adapter-hang.txt (@HANG@) and recoverNetVersion
// (@VERSION@) filled in.
var recoverNetScript = strings.Replace(strings.Replace(recoverNetTemplate, "@HANG@", adapterHang, 1), "@VERSION@", recoverNetVersion, 1)

// recoverNetVersion is the version line of recoverNetScript: an installed
// program with an older one is replaced by `recover on`.
const recoverNetVersion = "5"

//go:embed power-netreset.sh
var recoverNetTemplate string

// The service runs as root with only what it needs: CAP_NET_RAW for a
// ping through one interface; root owns the USB driver's bind and unbind
// files and the journal, so no capability is needed for them. /sys stays
// writable (ProtectSystem=strict leaves the API file systems), the rest of
// the file system is read-only but its own folder in /run.
const recoverNetService = `[Unit]
Description=lmice power recover: reset a USB network adapter that cannot connect or cannot send
After=NetworkManager.service

[Service]
Type=oneshot
ExecStart=` + recoverNetProg + `
TimeoutStartSec=5min
RuntimeDirectory=lmice-netreset
RuntimeDirectoryPreserve=yes
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
`

const recoverNetTimer = `[Unit]
Description=lmice power recover: check the USB network adapters every minute

[Timer]
OnBootSec=3min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
`

// Watchdog drivers lmice loads when no watchdog device is there: Intel's
// and AMD's chipset timers, which Ubuntu deny-lists (so modules-load.d does
// not load them; a oneshot unit's modprobe does).
var recoverModules = []string{"iTCO_wdt", "sp5100_tco"}

// recoverProbe is what the machine said.
type recoverProbe struct {
	OS          string
	Root        bool
	Soft, Hard  string // kernel.softlockup_panic, hardlockup_panic ("" when the kernel has none)
	Panic       string // kernel.panic, seconds
	Runtime     string // systemd's RuntimeWatchdogUSec
	Devices     []string
	Modules     []string
	BiosAttr    string // the attribute's folder
	BiosName    string
	BiosValues  []string
	BiosValue   string
	BiosLocked  bool     // a BIOS administrator password is set
	BiosPending bool     // a change waits for the next boot
	NM          string   // NetworkManager: active, inactive
	USBNets     []string // "INTERFACE USB-DEVICE" for each network adapter on USB
	NetReset    string   // lmice-netreset.timer: active, inactive
	NetEnabled  string   // lmice-netreset.timer: enabled, disabled, not-found
	NetLast     string   // its last line in the journal
	NetVersion  string   // the installed program's version line ("" before version 2)
	DefRoute    string   // the interface of the first default route
	Now         int64    // the machine's clock, for the state's ages
	// NetState is the program's state per interface: its file's suffix
	// (check, why, fails) and line.
	NetState map[string]map[string]string
	// NetHang is the kernel's firmware-hang lines of the last 15 minutes
	// per interface; NetHist the program's resets per interface, oldest
	// first ("TIME RULE back|down SECONDS REASON").
	NetHang map[string]int
	NetHist map[string][]string
}

// recoverAdapter is one USB network adapter as the adapter part sees it:
// its last gateway check and its last reset, read from the program's state.
type recoverAdapter struct {
	Interface    string `json:"interface"`
	USB          string `json:"usb"`
	DefaultRoute bool   `json:"default_route"`
	// LastCheck is the program's last gateway check (none while the adapter
	// is not connected, or before version 2).
	LastCheck *recoverCheck `json:"last_check,omitempty"`
	// Failures is failed checks in a row; 2 reset the adapter.
	Failures  int           `json:"failures_in_a_row"`
	LastReset *recoverReset `json:"last_reset,omitempty"`
	// Resets is the program's resets since the machine started, the last
	// 20, oldest first (version 3 on).
	Resets []recoverReset `json:"resets,omitempty"`
	// KernelHang is the kernel's firmware-hang lines for it in the last 15
	// minutes (adapter-hang.txt's words).
	KernelHang int `json:"kernel_hang_lines,omitempty"`
	// Hung: it looks hung now, for HungWhy: the kernel logged a firmware
	// hang for it, or its gateway did not answer at the last check.
	Hung    bool   `json:"hung"`
	HungWhy string `json:"hung_why,omitempty"`
}

type recoverCheck struct {
	At         int64  `json:"at"`
	AgeSeconds int64  `json:"age_seconds"`
	Result     string `json:"result"` // ok, fail, skip
	Gateway    string `json:"gateway,omitempty"`
	Detail     string `json:"detail"`
}

type recoverReset struct {
	At         int64  `json:"at"`
	AgeSeconds int64  `json:"age_seconds"`
	Rule       string `json:"rule"` // connect (NetworkManager failed), gateway (cannot send)
	Why        string `json:"why"`
	// Outcome: back (its gateway answered through it again within 90 s),
	// down (it did not), "" from an older program; Seconds until it did.
	Outcome string `json:"outcome,omitempty"`
	Seconds int    `json:"seconds,omitempty"`
}

// recoverPart is one way back, judged.
type recoverPart struct {
	Name  string `json:"name"`  // freeze, hang, power-cut, adapter
	State string `json:"state"` // on, off, unknown, n/a
	Now   string `json:"now"`
	// Fix is what `recover on` would do; ByHand what a person does when
	// lmice cannot.
	Fix    string `json:"fix,omitempty"`
	ByHand string `json:"by_hand,omitempty"`
	// Adapters is the adapter part's USB network adapters.
	Adapters []recoverAdapter `json:"adapters,omitempty"`
}

type recoverRow struct {
	Device string        `json:"device"`
	Status string        `json:"status"` // ok, missing, n/a, offline, error
	Detail string        `json:"detail,omitempty"`
	Parts  []recoverPart `json:"parts,omitempty"`
}

// recoverProbeScript reads the four parts; root only for the firmware's
// current value, which the kernel shows to root alone, and the kernel's
// journal where the account cannot read it (it is in none of adm,
// systemd-journal and wheel). caller.sh comes before it: a report
// (lmr_reads=1) takes the firmware's value from lmice-probe.service's
// snapshot while it is fresh and asks sudo nothing (ADR 0123 part a); on
// and off read live through sudo -n before and after their change.
// LMICE_FIRMWARE_ATTRS (tests only) stands for /sys/class/firmware-attributes.
var recoverProbeScript = `PATH="$PATH:/usr/sbin:/sbin"; export PATH
echo "os=$(uname -s)"
s=; case "$lmr" in sudo | snapshot | helper) s="sudo -n" ;; esac
if [ -n "$lmr" ]; then echo root=1; else echo root=0; fi
pl=; [ "$lmr" = snapshot ] && lmr_fresh && [ -r "$lmr_snap/power-loss" ] && pl=$lmr_snap/power-loss
echo "soft=$(cat /proc/sys/kernel/softlockup_panic 2>/dev/null)"
echo "hard=$(cat /proc/sys/kernel/hardlockup_panic 2>/dev/null)"
echo "panic=$(cat /proc/sys/kernel/panic 2>/dev/null)"
echo "runtime=$(systemctl show -p RuntimeWatchdogUSec --value 2>/dev/null)"
for w in /sys/class/watchdog/watchdog*; do [ -e "$w" ] && echo "device=$(cat "$w/identity" 2>/dev/null)"; done
for m in ` + "iTCO_wdt sp5100_tco" + `; do modinfo -n "$m" >/dev/null 2>&1 && echo "module=$m"; done
for a in "${LMICE_FIRMWARE_ATTRS:-/sys/class/firmware-attributes}"/*/attributes/*; do
  [ -d "$a" ] || continue
  n=$(basename "$a")
  case "$(printf '%s' "$n" | tr 'A-Z' 'a-z' | tr -d ' _-')" in
    *afterpowerloss*|*acrecovery*|*acpwrrcvry*|*acpowerrecovery*|*restoreonacpowerloss*|*afterpowerfailure*) ;;
    *) continue ;;
  esac
  d=${a%/attributes/*}
  echo "bios_attr=$a"
  echo "bios_name=$n"
  echo "bios_values=$(cat "$a/possible_values" 2>/dev/null)"
  if [ -n "$pl" ] && [ "$(sed -n 's/^attr //p' "$pl")" = "$a" ]; then echo "bios_value=$(sed -n 's/^value //p' "$pl")"
  else echo "bios_value=$($s cat "$a/current_value" 2>/dev/null </dev/null)"; fi
  echo "bios_locked=$(cat "$d/authentication/Admin/is_enabled" 2>/dev/null)"
  echo "bios_pending=$(cat "$d/attributes/pending_reboot" 2>/dev/null)"
  break
done
echo "nm=$(systemctl is-active NetworkManager 2>/dev/null)"
# The kernel's firmware-hang lines (adapter-hang.txt) of the last 15
# minutes, counted per USB network adapter; reading the kernel's journal
# may need root.
hang='` + adapterHang + `'
j=$s; id -nG 2>/dev/null | tr ' ' '\n' | grep -qxE 'adm|systemd-journal|wheel' && j=
klog=$($j journalctl -q -k --since "15 min ago" -o cat --no-pager 2>/dev/null </dev/null | grep -iE "$hang")
for n in /sys/class/net/*; do
  [ -e "$n/device" ] || continue
  d=$(readlink -f "$n/device")
  case "$d" in */usb[0-9]*) ;; *) continue ;; esac
  i=${n##*/} u=$(basename "$(dirname "$d")")
  echo "usbnet=$i $u"
  [ -z "$klog" ] || echo "nethang=$i $(printf '%s\n' "$klog" | grep -cF -e " $u:" -e " $i:" -e " $i ")"
done
echo "netreset=$(systemctl is-active lmice-netreset.timer 2>/dev/null)"
echo "netreset_enabled=$(systemctl is-enabled lmice-netreset.timer 2>/dev/null)"
echo "netreset_last=$(journalctl -q -t lmice-netreset -n 1 -o short-iso --no-pager 2>/dev/null | tail -n 1)"
echo "netreset_version=$(sed -n 's/^# lmice-netreset version //p' ` + recoverNetProg + ` 2>/dev/null | head -n 1)"
echo "defroute=$(ip -4 route show default 2>/dev/null | sed -n '1s/.* dev \([^ ]*\).*/\1/p')"
echo "now=$(date +%s)"
for f in /run/lmice-netreset/*.check /run/lmice-netreset/*.why /run/lmice-netreset/*.fails; do
  [ -f "$f" ] || continue
  b=${f##*/}
  echo "netstate=${b%.*} ${b##*.} $(head -n 1 "$f" | cut -c 1-400)"
done
for f in /run/lmice-netreset/*.resets; do
  [ -f "$f" ] || continue
  b=${f##*/}
  tail -n 20 "$f" | cut -c 1-400 | while IFS= read -r l; do echo "netreset_hist=${b%.resets} $l"; done
done
`

// A network interface's name and a USB device's (2-4, 1-2.3), as the
// machine reports them: checked before a judgment or a script uses them.
var (
	recoverIfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	recoverUSBPattern   = regexp.MustCompile(`^[0-9]+-[0-9]+(\.[0-9]+)*$`)
)

// recoverRun runs a script on a machine (a variable: tests answer for it).
var recoverRun = func(m Machine, this, sh string) (string, error) {
	out, r, err := scriptOn(m, this, sh, "", 90*time.Second)
	if err == nil && r.Code != 0 {
		err = fmt.Errorf("%s: exit %d: %s", m.ID, r.Code, strings.TrimSpace(lastLine(out)))
	}
	return out, err
}

func parseRecoverProbe(out string) recoverProbe {
	var p recoverProbe
	for _, kv := range probe.TrimmedLines(out) {
		value := strings.TrimSpace(kv.Value)
		switch kv.Key {
		case "os":
			p.OS = value
		case "root":
			p.Root = value == "1"
		case "soft":
			p.Soft = value
		case "hard":
			p.Hard = value
		case "panic":
			p.Panic = value
		case "runtime":
			p.Runtime = value
		case "device":
			if value != "" {
				p.Devices = append(p.Devices, value)
			}
		case "module":
			if slices.Contains(recoverModules, value) {
				p.Modules = append(p.Modules, value)
			}
		case "bios_attr":
			p.BiosAttr = value
		case "bios_name":
			p.BiosName = value
		case "bios_values":
			for _, v := range strings.FieldsFunc(value, func(r rune) bool { return r == ';' || r == ',' }) {
				if v = strings.TrimSpace(v); v != "" {
					p.BiosValues = append(p.BiosValues, v)
				}
			}
		case "bios_value":
			p.BiosValue = value
		case "bios_locked":
			p.BiosLocked = value == "1"
		case "bios_pending":
			p.BiosPending = value == "1"
		case "nm":
			p.NM = value
		case "usbnet":
			iface, usb, _ := strings.Cut(value, " ")
			if recoverIfacePattern.MatchString(iface) && recoverUSBPattern.MatchString(usb) {
				p.USBNets = append(p.USBNets, iface+" "+usb)
			}
		case "netreset":
			p.NetReset = value
		case "netreset_enabled":
			p.NetEnabled = value
		case "nethang":
			iface, count, _ := strings.Cut(value, " ")
			if n, err := strconv.Atoi(count); err == nil && n > 0 && recoverIfacePattern.MatchString(iface) {
				if p.NetHang == nil {
					p.NetHang = map[string]int{}
				}
				p.NetHang[iface] = n
			}
		case "netreset_hist":
			iface, line, _ := strings.Cut(value, " ")
			if recoverIfacePattern.MatchString(iface) && line != "" {
				if p.NetHist == nil {
					p.NetHist = map[string][]string{}
				}
				p.NetHist[iface] = append(p.NetHist[iface], line)
			}
		case "netreset_last":
			p.NetLast = value
		case "netreset_version":
			p.NetVersion = value
		case "defroute":
			if recoverIfacePattern.MatchString(value) {
				p.DefRoute = value
			}
		case "now":
			p.Now, _ = strconv.ParseInt(value, 10, 64)
		case "netstate":
			iface, rest, _ := strings.Cut(value, " ")
			kind, line, _ := strings.Cut(rest, " ")
			if !recoverIfacePattern.MatchString(iface) || (kind != "check" && kind != "why" && kind != "fails") {
				continue
			}
			if p.NetState == nil {
				p.NetState = map[string]map[string]string{}
			}
			if p.NetState[iface] == nil {
				p.NetState[iface] = map[string]string{}
			}
			p.NetState[iface][kind] = line
		}
	}
	return p
}

// powerOnChoice is the firmware's word for "always power on" among its
// choices ("Power On" on a Lenovo, "On" on a Dell), "" when none.
func powerOnChoice(values []string) string {
	for _, v := range values {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "power on", "poweron", "power-on", "on", "always on", "alwayson":
			return v
		}
	}
	return ""
}

// watchdogOn says systemd resets the watchdog (RuntimeWatchdogUSec set).
func watchdogOn(runtime string) bool {
	return runtime != "" && runtime != "0" && runtime != "infinity"
}

// judgeRecover turns what the machine said into the four parts.
func judgeRecover(p recoverProbe) []recoverPart {
	panicSecs, _ := strconv.Atoi(p.Panic)
	freeze := recoverPart{Name: "freeze", Now: fmt.Sprintf("softlockup_panic=%s, hardlockup_panic=%s, panic=%s", cmp.Or(p.Soft, "-"), cmp.Or(p.Hard, "-"), cmp.Or(p.Panic, "-"))}
	if p.Soft == "1" && (p.Hard == "1" || p.Hard == "") && panicSecs > 0 {
		freeze.State = "on"
		freeze.Now += fmt.Sprintf(": a stuck kernel crashes and restarts after %d s", panicSecs)
	} else {
		freeze.State = "off"
		freeze.Fix = "write " + recoverSysctl + " (softlockup_panic=1, hardlockup_panic=1, panic=10) and load it"
	}

	hang := recoverPart{Name: "hang"}
	device := len(p.Devices) > 0
	switch {
	case device && watchdogOn(p.Runtime):
		hang.State = "on"
		hang.Now = fmt.Sprintf("watchdog %s, reset by systemd every %s: a machine where nothing runs restarts", strings.Join(p.Devices, ", "), p.Runtime)
	case !device && len(p.Modules) == 0:
		hang.State = "unknown"
		hang.Now = "no hardware watchdog here (a virtual machine, or a chipset lmice knows no driver for)"
		hang.ByHand = "nothing to set: the freeze part still restarts a stuck kernel"
	default:
		hang.State = "off"
		var fix []string
		if !device {
			hang.Now = "no watchdog device: its driver " + p.Modules[0] + " is not loaded (Ubuntu deny-lists it)"
			fix = append(fix, "load "+p.Modules[0]+" at boot ("+recoverUnit+")")
		} else {
			hang.Now = "watchdog " + strings.Join(p.Devices, ", ") + ", but systemd does not reset it (RuntimeWatchdogSec off)"
		}
		if !watchdogOn(p.Runtime) {
			fix = append(fix, "have systemd reset it every 30 s ("+recoverManager+")")
		}
		hang.Fix = strings.Join(fix, ", then ")
	}

	cut := recoverPart{Name: "power-cut"}
	on := powerOnChoice(p.BiosValues)
	switch {
	case p.BiosAttr == "":
		cut.State = "unknown"
		cut.Now = "the firmware's power-loss setting cannot be read from Linux here"
		cut.ByHand = "in the BIOS setup: After Power Loss (or AC Recovery, Restore on AC Power Loss) to Power On"
	case p.BiosValue == "":
		cut.State = "unknown"
		cut.Now = fmt.Sprintf("BIOS %q: reading it needs root (sudo -n)", p.BiosName)
	case on != "" && p.BiosValue == on:
		cut.State = "on"
		cut.Now = fmt.Sprintf("BIOS %q: %s", p.BiosName, p.BiosValue)
		if p.BiosPending {
			cut.Now += " (from the next boot)"
		}
	default:
		cut.State = "off"
		cut.Now = fmt.Sprintf("BIOS %q: %s (choices: %s)", p.BiosName, p.BiosValue, strings.Join(p.BiosValues, ", "))
		switch {
		case on == "":
			cut.ByHand = "the firmware offers no power-on choice lmice knows; pick it in the BIOS setup"
		case p.BiosLocked:
			cut.ByHand = fmt.Sprintf("a BIOS password is set: in the BIOS setup, %s to %s", p.BiosName, on)
		case !p.Root:
			cut.ByHand = "writing it needs root (sudo -n)"
		default:
			cut.Fix = fmt.Sprintf("set BIOS %q from %s to %s (from the next boot)", p.BiosName, p.BiosValue, on)
		}
	}
	return []recoverPart{freeze, hang, cut, judgeAdapter(p)}
}

// recoverNetRules is the adapter part in one line, for its text, its plan
// and its tweak.
const recoverNetRules = "reset on its USB port when NetworkManager fails to connect it 3 times in 20 minutes (at most every 15 minutes), or when it is connected but its gateway does not answer through it on 2 checks in a row, or on 1 right after the kernel logged a firmware hang for it, or on a second firmware hang within 15 minutes while its gateway still answers (at most every 10 minutes); at most 3 resets an hour, each followed by a check that its gateway answers again within 90 s, recorded and pushed by Attention"

// judgeAdapter is the adapter part: a USB network adapter that hangs.
func judgeAdapter(p recoverProbe) recoverPart {
	part := recoverPart{Name: "adapter"}
	var names []string
	for _, n := range p.USBNets {
		iface, usb, _ := strings.Cut(n, " ")
		names = append(names, iface)
		part.Adapters = append(part.Adapters, readAdapterState(p, iface, usb))
	}
	which := "USB network adapter " + strings.Join(names, ", ")
	version, _ := strconv.Atoi(p.NetVersion)
	current, _ := strconv.Atoi(recoverNetVersion)
	switch {
	case len(names) == 0:
		part.State, part.Now = "n/a", "no network adapter on USB"
	case p.NM != "active":
		part.State = "unknown"
		part.Now = which + ": the reset follows NetworkManager's state, and NetworkManager does not run here"
		part.ByHand = "a hung adapter: plug it in again"
	case p.NetReset == "active" && version < current:
		part.State = "off"
		part.Now = which + ": an older " + recoverNetProg + " (version " + cmp.Or(p.NetVersion, "1") + ") watches it, without the limit of 3 resets an hour and the check after each reset"
		part.Fix = "replace " + recoverNetProg + " with version " + recoverNetVersion + " (every minute: a USB network adapter is " + recoverNetRules + ")"
	case p.NetReset == "active":
		part.State = "on"
		part.Now = which + ": " + recoverNetRules
		for _, a := range part.Adapters {
			if a.LastCheck != nil && a.LastCheck.Result != "skip" {
				part.Now += fmt.Sprintf("; %s: gateway %s %s %s ago", a.Interface, a.LastCheck.Gateway, map[bool]string{true: "answered", false: "did not answer"}[a.LastCheck.Result == "ok"], recoverAge(a.LastCheck.AgeSeconds))
			}
			if a.LastReset != nil {
				part.Now += fmt.Sprintf("; %s reset %s ago: %s", a.Interface, recoverAge(a.LastReset.AgeSeconds), a.LastReset.Why)
			}
		}
		if p.NetLast != "" {
			part.Now += "; last: " + p.NetLast
		}
	case p.NetEnabled == "disabled":
		// Installed, then turned off by its owner (recover off adapter):
		// not missing, and `recover on` alone leaves it off.
		part.State = "declined"
		part.Now = which + ": turned off (lmice power recover off adapter); one whose firmware hangs stays off the network until it is plugged in again"
	default:
		part.State = "off"
		part.Now = which + ": one whose firmware hangs stays off the network until it is plugged in again"
		part.Fix = recoverAdapterFix
	}
	for _, a := range part.Adapters {
		if a.Hung {
			part.Now += "; " + a.Interface + " looks hung: " + a.HungWhy
		}
	}
	return part
}

// recoverAdapterFix is the adapter part's fix when it is not installed.
const recoverAdapterFix = "install " + recoverNetProg + " and lmice-netreset.timer (every minute: a USB network adapter is " + recoverNetRules + ")"

// readAdapterState is one adapter's state as the program left it in
// /run/lmice-netreset (lines "TIME RESULT GATEWAY DETAIL" and "TIME RULE
// WHY"), with ages by the machine's own clock.
func readAdapterState(p recoverProbe, iface, usb string) recoverAdapter {
	a := recoverAdapter{Interface: iface, USB: usb, DefaultRoute: iface == p.DefRoute}
	st := p.NetState[iface]
	age := func(at int64) int64 {
		if p.Now == 0 || at > p.Now {
			return 0
		}
		return p.Now - at
	}
	if f := strings.SplitN(st["check"], " ", 4); len(f) == 4 {
		if at, err := strconv.ParseInt(f[0], 10, 64); err == nil {
			c := &recoverCheck{At: at, AgeSeconds: age(at), Result: f[1], Detail: f[3]}
			if f[2] != "-" {
				c.Gateway = f[2]
			}
			a.LastCheck = c
		}
	}
	a.Failures, _ = strconv.Atoi(st["fails"])
	if f := strings.SplitN(st["why"], " ", 3); len(f) == 3 {
		if at, err := strconv.ParseInt(f[0], 10, 64); err == nil {
			a.LastReset = &recoverReset{At: at, AgeSeconds: age(at), Rule: f[1], Why: f[2]}
		}
	}
	for _, line := range p.NetHist[iface] {
		f := strings.SplitN(line, " ", 5)
		if len(f) != 5 || (f[1] != "gateway" && f[1] != "connect") || (f[2] != "back" && f[2] != "down") {
			continue
		}
		at, err := strconv.ParseInt(f[0], 10, 64)
		secs, err2 := strconv.Atoi(f[3])
		if err != nil || err2 != nil {
			continue
		}
		a.Resets = append(a.Resets, recoverReset{At: at, AgeSeconds: age(at), Rule: f[1], Why: f[4], Outcome: f[2], Seconds: secs})
	}
	a.KernelHang = p.NetHang[iface]
	switch c := a.LastCheck; {
	case a.KernelHang > 0:
		a.Hung, a.HungWhy = true, fmt.Sprintf("the kernel logged %d firmware-hang line(s) for it in the last 15 minutes", a.KernelHang)
	case c != nil && c.Result == "fail" && c.AgeSeconds <= 300:
		a.Hung, a.HungWhy = true, fmt.Sprintf("%s (%d failed check(s) in a row)", c.Detail, a.Failures)
	}
	return a
}

// recoverAge is seconds in a short word: 40 s, 12 min, 3 h, 2 days.
func recoverAge(s int64) string {
	switch {
	case s < 120:
		return fmt.Sprintf("%d s", s)
	case s < 2*3600:
		return fmt.Sprintf("%d min", s/60)
	case s < 2*86400:
		return fmt.Sprintf("%d h", s/3600)
	}
	return fmt.Sprintf("%d days", s/86400)
}

// recoverStatus is a row's word: missing when a part is off.
func recoverStatus(parts []recoverPart) string {
	for _, p := range parts {
		if p.State == "off" {
			return "missing"
		}
	}
	return "ok"
}

// readRecover reads one machine: a report from lmice-probe.service's
// snapshot where it is fresh, live (through sudo -n) when live.
func readRecover(m Machine, this string, live bool) recoverRow {
	row, _ := probeRecover(m, this, live)
	return row
}

// recoverProbeFor is the probe with caller.sh before it, read-only (the
// snapshot first) unless live.
func recoverProbeFor(live bool) string {
	if live {
		return lmiceroot.CallerScript + recoverProbeScript
	}
	return lmiceroot.SnapshotReadOnly + lmiceroot.CallerScript + recoverProbeScript
}

// probeRecover is readRecover with what the machine said.
func probeRecover(m Machine, this string, live bool) (recoverRow, recoverProbe) {
	row := recoverRow{Device: m.ID}
	if m.Windows {
		row.Status, row.Detail = "n/a", "a Windows PC: not built for Windows yet"
		return row, recoverProbe{}
	}
	out, err := recoverRun(m, this, recoverProbeFor(live))
	if err != nil {
		row.Status, row.Detail = "error", err.Error()
		if m.ID != this && m.leftAlone() != "" {
			row.Status, row.Detail = "offline", m.leftAlone()
		}
		return row, recoverProbe{}
	}
	p := parseRecoverProbe(out)
	if p.OS != "Linux" {
		row.Status, row.Detail = "n/a", cmp.Or(p.OS, "this system")+": not built for it yet (Linux only)"
		return row, p
	}
	row.Parts = judgeRecover(p)
	if m.Kind == "server" && row.Parts[2].State == "unknown" {
		// A rented server: its power and firmware are its provider's.
		row.Parts[2].Now, row.Parts[2].ByHand = "a rented server: its power and firmware are the provider's", ""
	}
	row.Status = recoverStatus(row.Parts)
	return row, p
}

func runPowerRecover(opts cli.Options, words []string, out io.Writer) error {
	words, why, err := macPowerArgs(words)
	if err != nil {
		return err
	}
	switch {
	case len(words) == 1:
		return showRecover(opts, out)
	case len(words) == 2 && words[1] == "on":
		return recoverOn(opts, "", why, out)
	case len(words) == 3 && words[1] == "on" && slices.Contains(recoverPartNames, words[2]):
		return recoverOn(opts, words[2], why, out)
	case len(words) == 3 && words[1] == "off" && slices.Contains(recoverOffParts, words[2]):
		return recoverOff(opts, words[2], why, out)
	}
	return cli.UsageError("usage: lmice power recover [-d D]... [--fleet] | lmice power recover on [" + strings.Join(recoverPartNames, "|") + "] -d D [--why TEXT] [-n|-y] | lmice power recover off " + strings.Join(recoverOffParts, "|") + " -d D [--why TEXT] [-n|-y]")
}

// recoverPartNames are the parts, as `recover on PART` names one.
var recoverPartNames = []string{"freeze", "hang", "power-cut", "adapter"}

func showRecover(opts cli.Options, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	rows := make([]recoverRow, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows[i] = readRecover(m, this, false)
		}()
	}
	wg.Wait()
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"schema_version": "lmice.power.recover.v1", "devices": rows}); err != nil {
			return err
		}
	} else {
		for _, row := range rows {
			fmt.Fprint(out, textRecover(row))
		}
	}
	for _, row := range rows {
		if row.Status == "missing" {
			return cli.ErrFound
		}
	}
	return nil
}

var recoverTitles = map[string]string{"freeze": "kernel freeze", "hang": "full hang", "power-cut": "power cut", "adapter": "adapter hang"}

func textRecover(row recoverRow) string {
	var b strings.Builder
	switch row.Status {
	case "ok":
		fmt.Fprintf(&b, "%s: comes back by itself\n", row.Device)
	case "missing":
		fmt.Fprintf(&b, "%s: does not always come back by itself (lmice power recover on -d %s -y)\n", row.Device, row.Device)
	default:
		fmt.Fprintf(&b, "%s: %s\n", row.Device, row.Detail)
	}
	for _, p := range row.Parts {
		fmt.Fprintf(&b, "  %-13s %-7s %s\n", recoverTitles[p.Name], p.State, p.Now)
		if p.Fix != "" {
			fmt.Fprintf(&b, "  %-13s %-7s recover on: %s\n", "", "", p.Fix)
		}
		if p.ByHand != "" {
			fmt.Fprintf(&b, "  %-13s %-7s %s\n", "", "", p.ByHand)
		}
	}
	return b.String()
}

// Safe words for the script: the attribute's folder and the firmware's
// value come from the machine and go into sh, so they are checked first.
var (
	recoverAttrPattern  = regexp.MustCompile(`^/sys/class/firmware-attributes/[A-Za-z0-9_.-]+/attributes/[A-Za-z0-9 _.()-]+$`)
	recoverValuePattern = regexp.MustCompile(`^[A-Za-z0-9 _.-]{1,40}$`)
)

// recoverScript is the root script for the parts that are off: lmice's own
// files written (an existing one kept as .bak-DATE), loaded now, and a line
// done_PART for each step that worked.
func recoverScript(p recoverProbe, parts []recoverPart, date string) (string, error) {
	var b strings.Builder
	b.WriteString("set -u\nPATH=\"$PATH:/usr/sbin:/sbin\"; export PATH\n")
	b.WriteString(`keep() { [ -e "$1" ] || return 0; b="$1.bak-` + date + `"; n=1; while [ -e "$b" ]; do n=$((n+1)); b="$1.bak-` + date + `-$n"; done; cp -p "$1" "$b"; }` + "\n")
	for _, part := range parts {
		if part.State != "off" || part.Fix == "" {
			continue
		}
		switch part.Name {
		case "freeze":
			b.WriteString("f=" + recoverSysctl + "\nkeep \"$f\"\n")
			b.WriteString("printf '%s\\n' '# lmice power recover: a stuck kernel crashes and restarts after 10 s' 'kernel.softlockup_panic = 1' 'kernel.hardlockup_panic = 1' 'kernel.panic = 10' > \"$f\"\n")
			b.WriteString("sysctl -q -e -p \"$f\" && echo done_freeze=1\n")
		case "hang":
			if len(p.Devices) == 0 {
				mod := p.Modules[0]
				if !slices.Contains(recoverModules, mod) {
					return "", fmt.Errorf("unknown watchdog driver %q", mod)
				}
				b.WriteString("u=" + recoverUnit + "\nb=; keep \"$u\"\n")
				b.WriteString("printf '%s\\n' '[Unit]' 'Description=lmice power recover: load the hardware watchdog driver " + mod + " (deny-listed, so modules-load.d would not)' 'DefaultDependencies=no' 'After=systemd-modules-load.service' 'Before=sysinit.target' '' '[Service]' 'Type=oneshot' 'ExecStart=/sbin/modprobe " + mod + "' 'RemainAfterExit=yes' '' '[Install]' 'WantedBy=sysinit.target' > \"$u\"\n")
				b.WriteString("systemctl daemon-reload && systemctl enable --now lmice-watchdog.service >/dev/null 2>&1\n")
				// A driver that finds no watchdog hardware (a virtual
				// machine) makes no device: everything this step did is
				// undone, and systemd is not told to reset a watchdog that
				// is not there.
				b.WriteString("if ls /dev/watchdog* >/dev/null 2>&1; then echo done_module=1; else systemctl disable --now lmice-watchdog.service >/dev/null 2>&1; if [ -n \"$b\" ]; then mv \"$b\" \"$u\"; else rm -f \"$u\"; fi; systemctl daemon-reload; modprobe -r " + mod + " 2>/dev/null; echo none_watchdog=1; fi\n")
			}
			if !watchdogOn(p.Runtime) {
				b.WriteString("if ls /dev/watchdog* >/dev/null 2>&1; then\n")
				b.WriteString("c=" + recoverManager + "\nmkdir -p \"${c%/*}\"\nkeep \"$c\"\n")
				b.WriteString("printf '%s\\n' '# lmice power recover: systemd resets the hardware watchdog; a machine where nothing runs restarts after 30 s' '[Manager]' 'RuntimeWatchdogSec=30s' 'RebootWatchdogSec=10min' > \"$c\"\n")
				b.WriteString("systemctl daemon-reexec && echo done_runtime=1\nfi\n")
			}
		case "power-cut":
			on := powerOnChoice(p.BiosValues)
			if !recoverAttrPattern.MatchString(p.BiosAttr) || !recoverValuePattern.MatchString(on) {
				return "", fmt.Errorf("the firmware attribute %q or its value %q is not one lmice writes", p.BiosAttr, on)
			}
			b.WriteString("printf '%s' " + shellQuote(on) + " > " + shellQuote(p.BiosAttr+"/current_value") + " && echo done_bios=1\n")
		case "adapter":
			for _, f := range []struct{ path, body, mode string }{
				{recoverNetProg, recoverNetScript, "0755"},
				{recoverNetUnit, recoverNetService, "0644"},
				{recoverNetTime, recoverNetTimer, "0644"},
			} {
				b.WriteString("f=" + f.path + "\nkeep \"$f\"\ncat > \"$f\" <<'LMICE_RECOVER_EOF'\n" + f.body + "LMICE_RECOVER_EOF\nchmod " + f.mode + " \"$f\"\n")
			}
			b.WriteString("systemctl daemon-reload && systemctl enable --now lmice-netreset.timer >/dev/null 2>&1 && echo done_adapter=1\n")
		}
	}
	return b.String(), nil
}

// recoverOn turns the parts that are off on, or only the part `only`
// names. A part its owner turned off (declined) is turned on again only
// when named.
func recoverOn(opts cli.Options, only, why string, out io.Writer) (err error) {
	if len(opts.Devices) != 1 || opts.Fleet {
		return cli.UsageError("lmice power recover on changes one device: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	row, probe := probeRecover(m, this, true)
	if row.Status != "ok" && row.Status != "missing" {
		return fmt.Errorf("%s: %s", row.Device, row.Detail)
	}
	row.Parts = recoverChosen(row.Parts, only)
	var plan []string
	for _, p := range row.Parts {
		if p.State == "off" && p.Fix != "" {
			plan = append(plan, recoverTitles[p.Name]+": "+p.Fix)
		}
	}
	if len(plan) == 0 {
		fmt.Fprint(out, textRecover(row))
		if recoverMissing(row, only) {
			return cli.ErrFound
		}
		return nil
	}
	if !probe.Root {
		return fmt.Errorf("%s: lmice's account there needs root without a password (sudo -n) for this", m.ID)
	}
	question := fmt.Sprintf("On %s: %s?", m.ID, strings.Join(plan, "; "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("power.recover", question, err) }()
	script, err := recoverScript(probe, row.Parts, backupDate())
	if err != nil {
		return err
	}
	said, runErr := recoverRun(m, this, `s=; [ "$(id -u)" = 0 ] || s="sudo -n"; $s sh -c `+shellQuote(script))
	// Read the machine again: what it says now is the result.
	after := readRecover(m, this, true)
	tweaks := recordRecover(m.ID, row.Parts, after.Parts, probe, why, said)
	note := ""
	if strings.Contains(said, "none_watchdog=1") {
		note = "hang: the watchdog driver found no watchdog hardware here (a virtual machine, or a chipset without one), so what it loaded was undone and systemd resets no watchdog"
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"schema_version": "lmice.power.recover.v1", "device": after, "tweaks": tweaks, "note": note}); err != nil {
			return err
		}
	} else {
		fmt.Fprint(out, textRecover(after))
		if note != "" {
			fmt.Fprintln(out, "  "+note)
		}
		for _, t := range tweaks {
			fmt.Fprintln(out, "  tweak "+t)
		}
	}
	if runErr != nil {
		return fmt.Errorf("%s: %v %s", m.ID, runErr, strings.TrimSpace(said))
	}
	if recoverMissing(after, only) {
		return cli.ErrFound
	}
	return nil
}

// recoverChosen is the parts with only the part `only` names to turn on
// (every part that is off when only is ""): the others keep their state
// but lose their fix, so a plan and a script leave them alone and the
// parts keep their order. A part its owner turned off (declined) is
// planned again when named.
func recoverChosen(parts []recoverPart, only string) []recoverPart {
	if only == "" {
		return parts
	}
	chosen := slices.Clone(parts)
	for i, p := range chosen {
		switch {
		case p.Name != only:
			chosen[i].Fix = ""
		case p.Name == "adapter" && p.State == "declined":
			chosen[i].State, chosen[i].Fix = "off", recoverAdapterFix
		}
	}
	return chosen
}

// recoverMissing says the device misses a part: the part `only` names is
// off, or with no part named, any part is.
func recoverMissing(row recoverRow, only string) bool {
	if only == "" {
		return row.Status == "missing"
	}
	for _, p := range row.Parts {
		if p.Name == only {
			return p.State == "off"
		}
	}
	return false
}

// recoverOffParts are the parts `recover off PART` turns off: each one
// `recover on` turns on with files and units of lmice's own.
var recoverOffParts = []string{"freeze", "hang", "adapter"}

// recoverOffScript is the root script that turns part off: lmice's own
// settings file moved aside (kept as .bak-DATE, never deleted), its unit
// disabled, the running state set back; done_off=1 when it worked. A unit
// file stays where it is, for `recover on PART`.
func recoverOffScript(part, date string) string {
	head := "PATH=\"$PATH:/usr/sbin:/sbin\"; export PATH\n" +
		`aside() { [ -e "$1" ] || return 0; b="$1.bak-` + date + `"; n=1; while [ -e "$b" ]; do n=$((n+1)); b="$1.bak-` + date + `-$n"; done; mv "$1" "$b"; }` + "\n"
	switch part {
	case "freeze":
		return head + "aside " + recoverSysctl + " && sysctl -q -w kernel.softlockup_panic=0 kernel.hardlockup_panic=0 kernel.panic=0 >/dev/null && echo done_off=1\n"
	case "hang":
		return head + "systemctl disable --now lmice-watchdog.service >/dev/null 2>&1\n" +
			"if [ -e " + recoverManager + " ]; then aside " + recoverManager + " && systemctl daemon-reexec && echo done_off=1; else echo done_off=1; fi\n"
	}
	return head + "systemctl disable --now lmice-netreset.timer >/dev/null 2>&1 && echo done_off=1\n"
}

// recoverOffPlan is the question `recover off PART` asks.
func recoverOffPlan(device, part string) string {
	switch part {
	case "freeze":
		return fmt.Sprintf("On %s: kernel freeze: move %s aside (kept as .bak-DATE) and set kernel.softlockup_panic, hardlockup_panic and panic back to 0 now (a stuck kernel then stays stuck until someone restarts it)?", device, recoverSysctl)
	case "hang":
		return fmt.Sprintf("On %s: full hang: disable lmice-watchdog.service and move %s aside (kept as .bak-DATE), then systemctl daemon-reexec (systemd no longer resets the hardware watchdog; the driver stays loaded until the next restart); %s stays, for lmice power recover on hang?", device, recoverManager, recoverUnit)
	}
	return fmt.Sprintf("On %s: adapter hang: stop lmice-netreset.timer and keep it from starting at boot (a USB network adapter whose firmware hangs then stays off the network until it is plugged in again); %s and its units stay, for lmice power recover on adapter?", device, recoverNetProg)
}

// recoverOffNeeded: part has something of lmice's to turn off on the
// machine probe describes.
func recoverOffNeeded(part string, p recoverProbe, row recoverRow) bool {
	switch part {
	case "freeze":
		return p.Soft == "1" || p.Hard == "1"
	case "hang":
		return watchdogOn(p.Runtime) || slices.ContainsFunc(row.Parts, func(r recoverPart) bool { return r.Name == "hang" && r.State == "on" })
	}
	return p.NetReset == "active" || p.NetEnabled == "enabled"
}

// recoverOff is `recover off PART`: the owner's choice to take back what
// `recover on` turned on. Nothing is deleted: a settings file is moved
// aside as .bak-DATE, a unit and its program stay, so `recover on PART`
// turns it on again, and the part's tweak is retired.
func recoverOff(opts cli.Options, part, why string, out io.Writer) (err error) {
	if len(opts.Devices) != 1 || opts.Fleet {
		return cli.UsageError("lmice power recover off changes one device: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	row, probe := probeRecover(m, this, true)
	if row.Status != "ok" && row.Status != "missing" {
		return fmt.Errorf("%s: %s", row.Device, row.Detail)
	}
	if !recoverOffNeeded(part, probe, row) {
		fmt.Fprint(out, textRecover(row))
		return nil
	}
	if !probe.Root {
		return fmt.Errorf("%s: lmice's account there needs root without a password (sudo -n) for this", m.ID)
	}
	question := recoverOffPlan(m.ID, part)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("power.recover.off", question, err) }()
	said, runErr := recoverRun(m, this, `s=; [ "$(id -u)" = 0 ] || s="sudo -n"; $s sh -c `+shellQuote(recoverOffScript(part, backupDate())))
	after := readRecover(m, this, true)
	retired := ""
	if strings.Contains(said, "done_off=1") {
		note := "lmice power recover off " + part + " on " + backupDate()
		if why != "" {
			note += ": " + why
		}
		retired = retireTweak(m.ID, "recover-"+part, note, "lmice power recover off")
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"schema_version": "lmice.power.recover.v1", "device": after, "tweak": retired}); err != nil {
			return err
		}
	} else {
		fmt.Fprint(out, textRecover(after))
		if retired != "" {
			fmt.Fprintln(out, "  tweak recover-"+part+" retired: "+retired)
		}
	}
	if runErr != nil {
		return fmt.Errorf("%s: %v %s", m.ID, runErr, strings.TrimSpace(said))
	}
	return nil
}

// recoverDone are the lines the script says for each part's steps that
// worked.
var recoverDone = map[string][]string{
	"freeze":    {"done_freeze=1"},
	"hang":      {"done_module=1", "done_runtime=1"},
	"power-cut": {"done_bios=1"},
	"adapter":   {"done_adapter=1"},
}

// recordRecover records each part `on` changed as a tweak, with the way
// back: one the machine now says is on, and one whose step said it worked
// (said) though the part is not on yet, so nothing it changed goes
// unrecorded.
func recordRecover(device string, before, after []recoverPart, p recoverProbe, why, said string) []string {
	var saved []string
	for i, b := range before {
		if b.State != "off" || b.Fix == "" || i >= len(after) {
			continue
		}
		done := slices.ContainsFunc(recoverDone[b.Name], func(line string) bool { return strings.Contains(said, line) })
		if after[i].State != "on" && !done {
			continue
		}
		t := Tweak{Why: why, Since: backupDate()}
		switch b.Name {
		case "freeze":
			t.Name, t.What = "recover-freeze", "a stuck kernel crashes and restarts after 10 s (lmice power recover on): kernel.softlockup_panic=1, hardlockup_panic=1, panic=10; before: "+b.Now
			t.Paths = []string{recoverSysctl}
			t.Undo = "lmice power recover off freeze -d " + device + " -y (by hand: move " + recoverSysctl + " aside and sysctl kernel.softlockup_panic=0 kernel.hardlockup_panic=0 kernel.panic=0)"
		case "hang":
			t.Name, t.What = "recover-hang", "the hardware watchdog, reset by systemd every 30 s, restarts a machine where nothing runs (lmice power recover on); before: "+b.Now
			if strings.Contains(said, "done_module=1") {
				t.Paths, t.Units = append(t.Paths, recoverUnit), []string{"lmice-watchdog.service"}
			}
			if strings.Contains(said, "done_runtime=1") {
				t.Paths = append(t.Paths, recoverManager)
			}
			if after[i].State != "on" {
				t.What += "; not on yet: " + after[i].Now
			}
			t.Undo = "lmice power recover off hang -d " + device + " -y (by hand: systemctl disable lmice-watchdog.service, move " + recoverManager + " aside, systemctl daemon-reexec)"
		case "adapter":
			t.Name = "recover-adapter"
			t.What = "a USB network adapter is " + recoverNetRules + " (lmice power recover on, " + recoverNetProg + " version " + recoverNetVersion + "); before: " + b.Now
			t.Paths = []string{recoverNetProg, recoverNetUnit, recoverNetTime}
			t.Units = []string{"lmice-netreset.timer"}
			t.Undo = "lmice power recover off adapter -d " + device + " -y (by hand: systemctl disable --now lmice-netreset.timer; the files may stay or go)"
		case "power-cut":
			t.Name = "recover-power-cut"
			t.What = fmt.Sprintf("BIOS %q set to %s (was %s) through the firmware-attributes class (lmice power recover on); from the next boot", p.BiosName, powerOnChoice(p.BiosValues), p.BiosValue)
			t.Paths = []string{p.BiosAttr}
			t.Undo = fmt.Sprintf("as root: printf %s > %s", shellQuote(p.BiosValue), shellQuote(p.BiosAttr+"/current_value"))
		default:
			continue
		}
		saved = append(saved, t.Name+" "+saveTweak(device, t, "lmice power recover", true))
	}
	return saved
}
