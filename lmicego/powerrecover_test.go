package main

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A laptop as Ubuntu installs it: nothing restarts it, its watchdog driver
// deny-listed, the BIOS on Last State and no BIOS password.
const recoverStockLaptop = `os=Linux
root=1
soft=0
hard=0
panic=0
runtime=0
module=iTCO_wdt
bios_attr=/sys/class/firmware-attributes/thinklmi/attributes/After Power Loss
bios_name=After Power Loss
bios_values=Power On;Power Off;Last State
bios_value=Last State
bios_locked=0
bios_pending=0
nm=active
usbnet=wlx001122334455 2-4
netreset=inactive
`

func TestRecoverSaysAMachineThatHasAllThreeComesBack(t *testing.T) {
	p := parseRecoverProbe(`os=Linux
root=1
soft=1
hard=1
panic=10
runtime=30s
device=iTCO_wdt
module=iTCO_wdt
bios_attr=/sys/class/firmware-attributes/thinklmi/attributes/After Power Loss
bios_name=After Power Loss
bios_values=Power On;Power Off;Last State
bios_value=Power On
bios_locked=0
bios_pending=1
nm=active
usbnet=wlx001122334455 2-4
netreset=active
netreset_version=5
netreset_last=2026-12-02T09:20:00+01:00 server lmice-netreset[1]: wlx001122334455: reset
`)
	parts := judgeRecover(p)
	if recoverStatus(parts) != "ok" {
		t.Fatalf("%+v", parts)
	}
	for _, part := range parts {
		if part.State != "on" || part.Fix != "" {
			t.Fatalf("%+v", part)
		}
	}
	if !strings.Contains(parts[2].Now, "from the next boot") {
		t.Fatalf("a change waiting for the next boot is said: %q", parts[2].Now)
	}
}

func TestRecoverPlansEachMissingPartAndWritesOnlyItsOwnFiles(t *testing.T) {
	p := parseRecoverProbe(recoverStockLaptop)
	parts := judgeRecover(p)
	if recoverStatus(parts) != "missing" {
		t.Fatalf("%+v", parts)
	}
	for _, part := range parts {
		if part.State != "off" || part.Fix == "" {
			t.Fatalf("every part is off and fixable here: %+v", part)
		}
	}
	script, err := recoverScript(p, parts, "2026-12-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		recoverSysctl, "kernel.panic = 10", "sysctl -q -e -p",
		recoverUnit, "ExecStart=/sbin/modprobe iTCO_wdt", "enable --now lmice-watchdog.service",
		recoverManager, "RuntimeWatchdogSec=30s", "daemon-reexec",
		`printf '%s' 'Power On' > '/sys/class/firmware-attributes/thinklmi/attributes/After Power Loss/current_value'`,
		`.bak-2026-12-01`,
		recoverNetProg, recoverNetUnit, recoverNetTime, "<<'LMICE_RECOVER_EOF'",
		"enable --now lmice-netreset.timer", "OnUnitActiveSec=1min", "CapabilityBoundingSet=CAP_NET_RAW",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("the script lacks %q:\n%s", want, script)
		}
	}
	// A watchdog that is there and reset already: only the other parts.
	p.Devices, p.Runtime = []string{"iTCO_wdt"}, "30s"
	script, err = recoverScript(p, judgeRecover(p), "2026-12-01")
	if err != nil || strings.Contains(script, "modprobe") || strings.Contains(script, recoverManager) {
		t.Fatalf("a watchdog that works is left alone: %v\n%s", err, script)
	}
}

func TestRecoverLeavesTheBIOSToAPersonWhereLmiceCannotWriteIt(t *testing.T) {
	locked := parseRecoverProbe(strings.Replace(recoverStockLaptop, "bios_locked=0", "bios_locked=1", 1))
	cut := judgeRecover(locked)[2]
	if cut.State != "off" || cut.Fix != "" || !strings.Contains(cut.ByHand, "BIOS password") {
		t.Fatalf("a BIOS password: %+v", cut)
	}
	script, _ := recoverScript(locked, judgeRecover(locked), "2026-12-01")
	if strings.Contains(script, "current_value") {
		t.Fatalf("the script writes a locked BIOS:\n%s", script)
	}
	none := parseRecoverProbe("os=Linux\nroot=1\nsoft=1\nhard=1\npanic=10\nruntime=0\n")
	parts := judgeRecover(none)
	if parts[1].State != "unknown" || parts[2].State != "unknown" || recoverStatus(parts) != "ok" {
		t.Fatalf("a virtual machine with nothing to set is not counted missing: %+v", parts)
	}
}

func TestRecoverKnowsEachMakersWordForPowerOn(t *testing.T) {
	for values, want := range map[string]string{
		"Power On;Power Off;Last State": "Power On", // Lenovo
		"Off;On;Last":                   "On",       // Dell's AcPwrRcvry
		"Power Off,Always On,Last":      "Always On",
		"Off;Last":                      "",
	} {
		p := parseRecoverProbe("bios_values=" + values)
		if got := powerOnChoice(p.BiosValues); got != want {
			t.Fatalf("%q: got %q, want %q", values, got, want)
		}
	}
}

func TestRecoverRefusesAFirmwareAttributeThatWouldReachTheShell(t *testing.T) {
	for _, attr := range []string{
		"/sys/class/firmware-attributes/thinklmi/attributes/x$(reboot)",
		"/sys/class/firmware-attributes/thinklmi/attributes/a'b",
		"/sys/class/firmware-attributes/../../etc/attributes/x",
		"/etc/passwd",
	} {
		p := parseRecoverProbe(recoverStockLaptop)
		p.BiosAttr = attr
		if _, err := recoverScript(p, judgeRecover(p), "2026-12-01"); err == nil {
			t.Fatalf("%q reached the script", attr)
		}
	}
	p := parseRecoverProbe(recoverStockLaptop)
	p.BiosValues = []string{"On`reboot`", "Off"}
	p.BiosValue = "Off"
	if _, err := recoverScript(p, judgeRecover(p), "2026-12-01"); err != nil {
		t.Fatal(err) // no power-on word lmice knows: nothing written, no error
	}
	if p.Modules = []string{"evil"}; len(parseRecoverProbe("module=evil").Modules) != 0 {
		t.Fatal("a module lmice does not know was taken from the machine")
	}
}

func TestRecoverAnswersForASystemItIsNotBuiltFor(t *testing.T) {
	old := recoverRun
	defer func() { recoverRun = old }()
	recoverRun = func(Machine, string, string) (string, error) { return "os=Darwin\nroot=0\n", nil }
	if row := readRecover(Machine{ID: "macbox"}, "macbox", false); row.Status != "n/a" || !strings.Contains(row.Detail, "Linux only") {
		t.Fatalf("a Mac: %+v", row)
	}
	if row := readRecover(Machine{ID: "pc", Windows: true}, "server", false); row.Status != "n/a" {
		t.Fatalf("a Windows PC: %+v", row)
	}
	recoverRun = func(Machine, string, string) (string, error) {
		return "os=Linux\nroot=1\nsoft=1\nhard=1\npanic=10\n", nil
	}
	row := readRecover(Machine{ID: "web-vps", Kind: "server"}, "laptop", false)
	if !strings.Contains(row.Parts[2].Now, "provider") || row.Parts[2].ByHand != "" {
		t.Fatalf("a rented server's power cut is its provider's: %+v", row.Parts[2])
	}
}

func TestRecoverOnChangesOneDevice(t *testing.T) {
	for _, opts := range []cli.Options{{Yes: true}, {Yes: true, Fleet: true}, {Yes: true, Devices: []string{"a", "b"}}} {
		if err := runPowerRecover(opts, []string{"recover", "on"}, io.Discard); err == nil || !strings.Contains(err.Error(), "one device") {
			t.Fatalf("%+v: %v", opts, err)
		}
	}
	if err := runPowerRecover(cli.Options{}, []string{"recover", "sideways"}, io.Discard); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("a wrong word: %v", err)
	}
}

func TestRecoverRecordsOnlyWhatItTurnedOn(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	p := parseRecoverProbe(recoverStockLaptop)
	before := judgeRecover(p)
	after := judgeRecover(parseRecoverProbe(`os=Linux
root=1
soft=1
hard=1
panic=10
runtime=0
module=iTCO_wdt
bios_attr=/sys/class/firmware-attributes/thinklmi/attributes/After Power Loss
bios_name=After Power Loss
bios_values=Power On;Power Off;Last State
bios_value=Power On
bios_pending=1
`))
	saved := recordRecover("laptop", before, after, p, "", "done_freeze=1\ndone_bios=1\n")
	if len(saved) != 2 || !strings.HasPrefix(saved[0], "recover-freeze ") || !strings.HasPrefix(saved[1], "recover-power-cut ") {
		t.Fatalf("the hang part stayed off and is not recorded: %q", saved)
	}
	// The hang part's step wrote the runtime file, though no watchdog came
	// up: what it changed is still recorded, with what is not on yet.
	newControllerBox(t, "")
	saved = recordRecover("laptop2", before, before, p, "", "done_runtime=1\n")
	if len(saved) != 1 || !strings.HasPrefix(saved[0], "recover-hang ") {
		t.Fatalf("a step that worked is recorded though the part is not on: %q", saved)
	}
	fleetFile, _ := fleetFilePath()
	tweaks, _ := loadTweaks(fleetFile, "laptop2")
	var tw Tweak
	for _, one := range tweaks {
		if one.Name == "recover-hang" {
			tw = one
		}
	}
	if tw.Name == "" || !strings.Contains(tw.What, "not on yet") || !slices.Contains(tw.Paths, recoverManager) || slices.Contains(tw.Paths, recoverUnit) || !strings.Contains(tw.Undo, "recover off hang") {
		t.Fatalf("the hang tweak names only what it changed and the way back: %+v", tw)
	}
}

// The hang part on a machine where no watchdog device appears: the unit is
// taken back and the runtime file is written only when one exists, so a
// machine is never left with systemd's watchdog set and nothing to reset.
func TestRecoverHangTakesBackAWatchdogThatDoesNotAppear(t *testing.T) {
	sh, err := recoverScript(parseRecoverProbe(recoverStockLaptop), []recoverPart{{Name: "hang", State: "off", Fix: "x"}}, "2026-12-06")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"none_watchdog=1", "systemctl disable --now lmice-watchdog.service", "ls /dev/watchdog"} {
		if !strings.Contains(sh, want) {
			t.Fatalf("the hang script lacks %q:\n%s", want, sh)
		}
	}
	if i, j := strings.Index(sh, "ls /dev/watchdog"), strings.Index(sh, recoverManager); j >= 0 && j < i {
		t.Fatalf("the runtime file is written before the watchdog is seen:\n%s", sh)
	}
}

func TestRecoverJudgesTheAdapterPart(t *testing.T) {
	for probe, want := range map[string]string{
		"os=Linux\nnm=active\n":                                                         "n/a",
		"os=Linux\nnm=inactive\nusbnet=wlx0 2-4\n":                                      "unknown",
		"os=Linux\nnm=active\nusbnet=wlx0 2-4\nnetreset=inactive\n":                     "off",
		"os=Linux\nnm=active\nusbnet=wlx0 1-2.3\nnetreset=active\nnetreset_version=5\n": "on",
		"os=Linux\nnm=active\nusbnet=wlx0 usb2\nnetreset=inactive\n":                    "n/a", // a root hub is no adapter
		"os=Linux\nnm=active\nusbnet=a$(b) 2-4\nnetreset=inactive\n":                    "n/a", // a name that would reach a shell
		"os=Linux\nnm=active\nusbnet=wlx0 2-4;x\nnetreset=inactive\n":                   "n/a",
	} {
		part := judgeRecover(parseRecoverProbe(probe))[3]
		if part.Name != "adapter" || part.State != want {
			t.Fatalf("%q: got %+v, want %s", probe, part, want)
		}
		if (part.State == "off") != (part.Fix != "") {
			t.Fatalf("%q: only an off part has a fix: %+v", probe, part)
		}
	}
	if recoverStatus(judgeRecover(parseRecoverProbe("os=Linux\nroot=1\nsoft=1\nhard=1\npanic=10\nruntime=0\n"))) != "ok" {
		t.Fatal("a machine with no USB adapter is not counted missing for it")
	}
}

// netresetCase is one machine as the reset program sees it: the USB
// adapter's NetworkManager state, its routes, whether its gateway answers
// a ping, NetworkManager's and the kernel's journal, and the program's
// state from earlier runs.
type netresetCase struct {
	state    string            // nmcli's GENERAL.STATE for the USB adapter
	failures int               // NetworkManager's failed activations, per interface
	route    string            // `ip -4 route show default dev wlxusb`
	operup   bool              // its operstate is up
	pingOK   bool              // its gateway answers
	kernel   string            // the kernel's journal since the last run
	runState map[string]string // files in run/ before the run
	back     bool              // its gateway answers once its USB device was bound again
	dir      *string           // set to the run's folder, for a test that reads more of it
}

// runNetreset runs the program once against a folder of its own: a fake
// /sys with one USB adapter (wlxusb on 2-4) and one PCI card (wlppci), and
// stand-ins for every command it runs that reads the machine. It gives
// what was written to unbind, the journal lines and the run/ folder after.
func runNetreset(t *testing.T, c netresetCase) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	mk := func(p string) string {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	usb := mk("sys/devices/pci0000:00/0000:00:14.0/usb2/2-4/2-4:1.0")
	pci := mk("sys/devices/pci0000:00/0000:01:00.0")
	net := mk("sys/class/net")
	for name, target := range map[string]string{"wlxusb": usb, "wlppci": pci} {
		mk("sys/class/net/" + name)
		if err := os.Symlink(target, filepath.Join(net, name, "device")); err != nil {
			t.Fatal(err)
		}
	}
	oper := "down"
	if c.operup {
		oper = "up"
	}
	os.WriteFile(filepath.Join(net, "wlxusb", "operstate"), []byte(oper+"\n"), 0o644)
	drv := mk("sys/bus/usb/drivers/usb")
	run := mk("run")
	for name, body := range c.runState {
		os.WriteFile(filepath.Join(run, name), []byte(body), 0o644)
	}
	var log strings.Builder
	for i := 0; i < c.failures; i++ {
		for _, iface := range []string{"wlxusb", "wlppci"} {
			fmt.Fprintf(&log, "<warn> device (%s): Activation: failed for connection 'Home'\n", iface)
		}
	}
	os.WriteFile(filepath.Join(dir, "journal"), []byte(log.String()), 0o644)
	os.WriteFile(filepath.Join(dir, "kernel"), []byte(c.kernel), 0o644)
	os.WriteFile(filepath.Join(dir, "route"), []byte(c.route), 0o644)
	ping := "exit 1"
	switch {
	case c.pingOK:
		ping = "exit 0"
	case c.back:
		ping = "[ -s " + filepath.Join(dir, "sys/bus/usb/drivers/usb/bind") + " ] || exit 1"
	}
	if c.dir != nil {
		*c.dir = dir
	}
	bin := mk("bin")
	for name, body := range map[string]string{
		// The kernel's journal: a cursor is a line number, --after-cursor
		// gives the lines after it, --show-cursor ends with the last's.
		"journalctl": `k=` + filepath.Join(dir, "kernel") + `
case " $* " in *" -k "*)
  after=0 prev=
  for a in "$@"; do [ "$prev" = --after-cursor ] && after=$a; prev=$a; done
  case "$after" in ''|*[!0-9]*) echo "Failed to seek to cursor: Invalid argument" >&2; exit 1 ;; esac
  tail -n +$((after + 1)) "$k"
  case " $* " in *" --show-cursor "*) echo "-- cursor: $(wc -l < "$k" | tr -d ' ')" ;; esac ;;
*) cat ` + filepath.Join(dir, "journal") + ` ;; esac`,
		"nmcli":  "echo '" + c.state + "'",
		"ip":     `case "$*" in *"dev wlxusb"*) cat ` + filepath.Join(dir, "route") + ` ;; esac`,
		"ping":   `echo "$*" >> ` + filepath.Join(dir, "pinged") + "\n" + ping,
		"logger": `echo "$*" >> ` + filepath.Join(dir, "logged"),
		"sleep":  "true",
	} {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	cmd := exec.Command("sh", "-c", recoverNetScript)
	cmd.Env = append(os.Environ(), "LMICE_NETRESET_TEST="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	unbind, _ := os.ReadFile(filepath.Join(drv, "unbind"))
	logged, _ := os.ReadFile(filepath.Join(dir, "logged"))
	var after strings.Builder
	entries, _ := os.ReadDir(run)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(run, e.Name()))
		fmt.Fprintf(&after, "%s=%s", e.Name(), b)
	}
	return string(unbind), string(logged), after.String()
}

func skipWithoutShell(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	if runtime.GOOS == "windows" {
		t.Skip("a Linux /sys tree: its folder names (pci0000:00) hold a colon, which Windows refuses")
	}
}

// The not-connected rule: NetworkManager's failures reset a USB adapter,
// never the PCI card, at most every 15 minutes.
func TestRecoverResetProgramResetsOnlyAHungUSBAdapter(t *testing.T) {
	skipWithoutShell(t)
	ago := func(s int64) string { return strconv.FormatInt(time.Now().Unix()-s, 10) }
	if unbind, logged, _ := runNetreset(t, netresetCase{state: "30 (disconnected)", failures: 3}); unbind != "2-4\n" || !strings.Contains(logged, "wlxusb") || strings.Contains(logged, "wlppci") {
		t.Fatalf("a hung USB adapter is reset, the PCI card never: unbind %q, logged %q", unbind, logged)
	}
	for name, c := range map[string]netresetCase{
		"connected":           {state: "100 (connected)", failures: 5, route: "default via 192.0.2.1 proto dhcp metric 600\n", operup: true, pingOK: true},
		"two failures":        {state: "30 (disconnected)", failures: 2},
		"reset 5 minutes ago": {state: "30 (disconnected)", failures: 5, runState: map[string]string{"wlxusb": ago(300)}},
	} {
		if unbind, _, _ := runNetreset(t, c); unbind != "" {
			t.Fatalf("%s: reset anyway (%q)", name, unbind)
		}
	}
	if unbind, _, _ := runNetreset(t, netresetCase{state: "30 (disconnected)", failures: 3, runState: map[string]string{"wlxusb": ago(1000)}}); unbind != "2-4\n" {
		t.Fatalf("a reset 16 minutes ago allows the next: %q", unbind)
	}
}

// The cannot-send rule: an adapter NetworkManager calls connected whose
// gateway does not answer through it, or whose driver logged a transmit
// failure, is reset on the second failed check in a row, never the first,
// never within 10 minutes of the last reset, and never when there is no
// gateway to check.
func TestRecoverResetProgramResetsAConnectedAdapterThatCannotSend(t *testing.T) {
	skipWithoutShell(t)
	now := time.Now().Unix()
	ago := func(s int64) string { return strconv.FormatInt(now-s, 10) }
	route := "default via 192.0.2.1 proto dhcp src 192.0.2.20 metric 600\n"
	connected := func(ping bool, kernel string, state map[string]string) netresetCase {
		return netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: ping, kernel: kernel, runState: state}
	}
	oneFail := map[string]string{"wlxusb.fails": "1\n"}

	// The gateway answers: nothing, and nothing logged.
	unbind, logged, after := runNetreset(t, connected(true, "", nil))
	if unbind != "" || logged != "" || !strings.Contains(after, "wlxusb.check="+strconv.FormatInt(now, 10)[:5]) || !strings.Contains(after, " ok 192.0.2.1 ") {
		t.Fatalf("an adapter that answers: unbind %q, logged %q, state %q", unbind, logged, after)
	}
	// One failed check: counted and said, no reset.
	unbind, logged, after = runNetreset(t, connected(false, "", nil))
	if unbind != "" || !strings.Contains(logged, "wlxusb: its gateway 192.0.2.1 does not answer through it; 1 failed check") || !strings.Contains(after, "wlxusb.fails=1") {
		t.Fatalf("one failed check: unbind %q, logged %q, state %q", unbind, logged, after)
	}
	// The second in a row: reset, with its rule and reason kept.
	unbind, logged, after = runNetreset(t, connected(false, "", oneFail))
	if unbind != "2-4\n" || !strings.Contains(logged, "connected but cannot send, 2 failed checks in a row") || !strings.Contains(after, "wlxusb.why=") || !strings.Contains(after, " gateway connected but cannot send") || strings.Contains(after, "wlxusb.fails") {
		t.Fatalf("two failed checks: unbind %q, logged %q, state %q", unbind, logged, after)
	}
	// A firmware line for its USB device counts as a failed check, even
	// while the gateway answers; one for another device does not.
	firmware := "rtw88_8822bu 2-4:1.0: failed to get tx report from firmware\n"
	if unbind, logged, _ = runNetreset(t, connected(true, firmware, oneFail)); unbind != "2-4\n" || !strings.Contains(logged, "the kernel logged: rtw88_8822bu 2-4:1.0: failed to get tx report") {
		t.Fatalf("a firmware line: unbind %q, logged %q", unbind, logged)
	}
	if unbind, _, _ = runNetreset(t, connected(true, "rtw88_8822bu 3-1:1.0: failed to get tx report from firmware\nrtw88_8822bu 2-4:1.0: Firmware version 27.2.0\n", oneFail)); unbind != "" {
		t.Fatalf("another device's line, or a firmware version, is no failure: %q", unbind)
	}
	// A reset 5 minutes ago: no second one yet, and it says why.
	recent := map[string]string{"wlxusb.fails": "1\n", "wlxusb": ago(300)}
	if unbind, logged, after = runNetreset(t, connected(false, "", recent)); unbind != "" || !strings.Contains(logged, "no reset: the last was 5 minutes ago") || !strings.Contains(after, "wlxusb.fails=2") {
		t.Fatalf("the gap: unbind %q, logged %q, state %q", unbind, logged, after)
	}
	recent["wlxusb"] = ago(700)
	if unbind, _, _ = runNetreset(t, connected(false, "", recent)); unbind != "2-4\n" {
		t.Fatalf("a reset 11 minutes ago allows the next: %q", unbind)
	}
	// No gateway through it, or the interface not up: no check, no reset,
	// and the count starts again.
	for name, c := range map[string]netresetCase{
		"no default route": {state: "100 (connected)", route: "", operup: true, kernel: firmware, runState: oneFail},
		"not up":           {state: "100 (connected)", route: route, operup: false, kernel: firmware, runState: oneFail},
	} {
		unbind, _, after := runNetreset(t, c)
		if unbind != "" || strings.Contains(after, "wlxusb.fails") || !strings.Contains(after, " skip - ") {
			t.Fatalf("%s: unbind %q, state %q", name, unbind, after)
		}
	}
}

// The probe reads the program's state into each adapter's last check and
// last reset, aged by the machine's clock, and an older program is a part
// to replace.
func TestRecoverReadsTheAdaptersState(t *testing.T) {
	p := parseRecoverProbe(`os=Linux
nm=active
usbnet=wlxusb 2-4
netreset=active
netreset_version=5
defroute=wlxusb
now=1000
netstate=wlxusb check 940 fail 192.0.2.1 its gateway 192.0.2.1 does not answer through it
netstate=wlxusb fails 1
netstate=wlxusb why 400 gateway connected but cannot send, 2 failed checks in a row: its gateway 192.0.2.1 does not answer through it
netstate=a$(b) check 940 ok 192.0.2.1 x
`)
	part := judgeAdapter(p)
	if part.State != "on" || len(part.Adapters) != 1 {
		t.Fatalf("%+v", part)
	}
	a := part.Adapters[0]
	if !a.DefaultRoute || a.Failures != 1 || a.LastCheck == nil || a.LastCheck.Result != "fail" || a.LastCheck.AgeSeconds != 60 || a.LastCheck.Gateway != "192.0.2.1" {
		t.Fatalf("%+v %+v", a, a.LastCheck)
	}
	if a.LastReset == nil || a.LastReset.Rule != "gateway" || a.LastReset.AgeSeconds != 600 || !strings.HasPrefix(a.LastReset.Why, "connected but cannot send") {
		t.Fatalf("%+v", a.LastReset)
	}
	if !strings.Contains(part.Now, "did not answer 60 s ago") || !strings.Contains(part.Now, "reset 10 min ago") {
		t.Fatalf("%q", part.Now)
	}
	if len(p.NetState) != 1 {
		t.Fatalf("a name that would reach a shell is dropped: %v", p.NetState)
	}
	if _, err := exec.LookPath("sh"); err == nil {
		if out, err := exec.Command("sh", "-n", "-c", recoverProbeScript).CombinedOutput(); err != nil {
			t.Fatalf("the probe is not valid sh: %v %s", err, out)
		}
	}
	old := parseRecoverProbe("os=Linux\nnm=active\nusbnet=wlxusb 2-4\nnetreset=active\n")
	if part := judgeAdapter(old); part.State != "off" || !strings.Contains(part.Fix, "replace "+recoverNetProg) {
		t.Fatalf("an older program is replaced: %+v", part)
	}
}

// Attention: the adapter with the default route that cannot reach its
// gateway is critical while the check is fresh; each reset in the last day,
// by either rule, is an item of its own, marked a repair.
func TestAttentionSaysAnAdapterThatCannotSend(t *testing.T) {
	var report attRecoverReport
	srcDecode(t, `{"devices": [{"device": "server", "parts": [{"name": "freeze"}, {"name": "adapter", "adapters": [
		{"interface": "wlxusb", "usb": "2-4", "default_route": true, "failures_in_a_row": 1,
		 "last_check": {"at": 940, "age_seconds": 60, "result": "fail", "gateway": "192.0.2.1", "detail": "its gateway 192.0.2.1 does not answer through it"},
		 "last_reset": {"at": 400, "age_seconds": 3600, "rule": "gateway", "why": "connected but cannot send"}},
		{"interface": "wlxspare", "usb": "1-2", "default_route": false,
		 "last_check": {"at": 940, "age_seconds": 60, "result": "fail", "gateway": "192.0.2.1", "detail": "x"},
		 "last_reset": {"at": 400, "age_seconds": 3600, "rule": "connect", "why": "NetworkManager failed"}},
		{"interface": "wlxold", "usb": "1-3", "default_route": true,
		 "last_check": {"at": 100, "age_seconds": 900, "result": "fail", "gateway": "192.0.2.1", "detail": "x"},
		 "last_reset": {"at": 1, "age_seconds": 90000, "rule": "gateway", "why": "x"}}]}]}]}`, &report)
	items, sources := attentionRecoverFrom(report)
	var got []string
	for _, it := range items {
		got = append(got, fmt.Sprintf("%s %s %v", it.ID, it.Severity, it.Network))
	}
	want := "recover:server/wlxusb:gateway critical true,recover:server/wlxusb:reset-400 info false,recover:server/wlxspare:reset-400 info false"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if len(sources) != 1 || !strings.Contains(sources[0].Detail, "3 USB network adapter(s)") {
		t.Fatalf("%+v", sources)
	}
}

// The installed program names its version, and the probe reads that line to
// decide whether recover on replaces it: the two must be the same.
func TestRecoverNetScriptNamesItsOwnVersion(t *testing.T) {
	want := "\n# lmice-netreset version " + recoverNetVersion + "\n"
	if !strings.Contains(recoverNetScript, want) {
		t.Fatalf("recoverNetScript lacks %q", strings.TrimSpace(want))
	}
	if strings.Contains(recoverNetScript, "@VERSION@") || strings.Contains(recoverNetScript, "@HANG@") {
		t.Fatal("recoverNetScript keeps a placeholder")
	}
}
