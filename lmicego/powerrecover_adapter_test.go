package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

// adapter-hang.txt is data the scripts take in single quotes: no quote,
// every line a valid expression, and the program and both probes carry it.
func TestAdapterHangWordsReachEveryScript(t *testing.T) {
	if strings.Contains(adapterHang, "'") || adapterHang == "" || strings.Contains(adapterHang, "#") {
		t.Fatalf("adapter-hang.txt: %q", adapterHang)
	}
	if strings.Contains(recoverNetScript, "@HANG@") || !strings.Contains(recoverNetScript, "hang='"+adapterHang+"'") {
		t.Fatal("the program lacks the words")
	}
	if !strings.Contains(recoverProbeScript, "hang='"+adapterHang+"'") || !strings.Contains(eventsHeader(24), "ADAPTER_HANG='"+adapterHang+"'") {
		t.Fatal("a probe lacks the words")
	}
	if _, err := exec.LookPath("grep"); err != nil {
		t.Skip("no grep")
	}
	for line, want := range map[string]bool{
		"rtw88_8822bu 2-4:1.0: failed to get tx report from firmware":       true,
		"rtw88_8822bu 2-4:1.0: failed to send h2c command":                  true,
		"mt76x2u 1-2:1.0: Firmware Error, restarting":                       true,
		"NETDEV WATCHDOG: wlx0 (r8152): transmit queue 0 timed out 5000 ms": true,
		"rtw88_8822bu 2-4:1.0: Firmware version 27.2.0, H2C version 13":     false,
		"usb 2-4: new high-speed USB device number 3 using xhci_hcd":        false,
		"wlx0: authenticated": false,
	} {
		cmd := exec.Command("grep", "-qiE", adapterHang)
		cmd.Stdin = strings.NewReader(line + "\n")
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatalf("%q: matched %v, want %v", line, err == nil, want)
		}
	}
	for i, f := range []string{recoverNetScript, recoverProbeScript} {
		// From a file: Windows' command line does not carry a script's
		// quotes to Git for Windows' sh as they are.
		path := filepath.Join(t.TempDir(), fmt.Sprintf("script%d.sh", i))
		if err := os.WriteFile(path, []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
			t.Fatalf("not valid sh: %v %s", err, out)
		}
	}
}

// A connected adapter whose driver logged a firmware hang and whose
// gateway is silent is hung now: reset on the first check, both re-bind
// writes going to the USB driver's files with its USB device, and a check
// after that waits for its gateway.
func TestRecoverResetProgramResetsAtOnceOnAFirmwareHang(t *testing.T) {
	skipWithoutShell(t)
	route := "default via 192.0.2.1 proto dhcp src 192.0.2.20 metric 600\n"
	firmware := "rtw88_8822bu 2-4:1.0: failed to get tx report from firmware\n"
	var dir string
	unbind, logged, after := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, kernel: firmware, back: true, dir: &dir})
	bind, _ := os.ReadFile(filepath.Join(dir, "sys/bus/usb/drivers/usb/bind"))
	if unbind != "2-4\n" || string(bind) != "2-4\n" {
		t.Fatalf("unbind %q, bind %q", unbind, bind)
	}
	if !strings.Contains(logged, "resetting its USB device 2-4 automatically") || !strings.Contains(logged, "back: its gateway 192.0.2.1 answered through it 5 s after the reset") {
		t.Fatalf("logged %q", logged)
	}
	if !strings.Contains(after, "wlxusb.resets="+strconv.FormatInt(time.Now().Unix(), 10)[:5]) || !strings.Contains(after, " gateway back 5 connected but cannot send") {
		t.Fatalf("state %q", after)
	}
	if strings.Contains(after, "wlppci") {
		t.Fatalf("the PCI card has no state: %q", after)
	}
	// Not back: the 90 s pass, and the log says to plug it in again.
	unbind, logged, after = runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, kernel: firmware})
	if unbind != "2-4\n" || !strings.Contains(logged, "not back: no gateway answered through it within 90 s") || !strings.Contains(after, " gateway down 90 ") {
		t.Fatalf("not back: unbind %q, logged %q, state %q", unbind, logged, after)
	}
}

// A second firmware hang within 15 minutes resets the adapter even while
// small pings to its gateway pass: its sending stalls between them, and
// every lookup through it with it. One alone, or one after an old one, is
// a single failed check.
func TestRecoverResetProgramResetsOnASecondFirmwareHangWhileTheGatewayAnswers(t *testing.T) {
	skipWithoutShell(t)
	route := "default via 192.0.2.1 proto dhcp src 192.0.2.20 metric 600\n"
	firmware := "rtw88_8822bu 2-4:1.0: failed to get tx report from firmware\n"
	now := time.Now().Unix()
	unbind, logged, after := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: firmware})
	if unbind != "" || !strings.Contains(logged, "1 failed check, a reset follows") || !strings.Contains(after, "wlxusb.hangs=") {
		t.Fatalf("a first hang: unbind %q, logged %q, state %q", unbind, logged, after)
	}
	old := map[string]string{"wlxusb.hangs": strconv.FormatInt(now-1200, 10) + "\n"}
	if unbind, logged, _ := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: firmware, runState: old}); unbind != "" {
		t.Fatalf("a hang 20 minutes ago counts no more: unbind %q, logged %q", unbind, logged)
	}
	recent := map[string]string{"wlxusb.hangs": strconv.FormatInt(now-300, 10) + "\n"}
	unbind, logged, _ = runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: firmware, runState: recent})
	if unbind != "2-4\n" || !strings.Contains(logged, "2 firmware hangs in 15 minutes") || !strings.Contains(logged, "resetting its USB device 2-4 automatically") {
		t.Fatalf("a second hang in 15 minutes: unbind %q, logged %q", unbind, logged)
	}
	// No new hang while the gateway answers: nothing to do, whatever was kept.
	if unbind, logged, _ := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, runState: recent}); unbind != "" {
		t.Fatalf("no new hang: unbind %q, logged %q", unbind, logged)
	}
}

// Each run reads the kernel's journal on from the last run's cursor, so a
// firmware-hang line is counted once: read again it would be a second hang
// in 15 minutes and reset an adapter that hung once. A cursor the journal
// no longer has falls back to the time of the last run.
func TestRecoverResetProgramReadsEachKernelLineOnce(t *testing.T) {
	skipWithoutShell(t)
	route := "default via 192.0.2.1 proto dhcp src 192.0.2.20 metric 600\n"
	firmware := "rtw88_8822bu 2-4:1.0: failed to get tx report from firmware\n"
	now := time.Now().Unix()
	lastrun := strconv.FormatInt(now-60, 10) + "\n"
	hung := strconv.FormatInt(now-60, 10) + "\n"
	_, _, after := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: firmware, runState: map[string]string{".lastrun": lastrun}})
	if !strings.Contains(after, ".kcursor=1\n") {
		t.Fatalf("the cursor after the run is kept: %q", after)
	}
	// The same line, read by the previous run (cursor 1): no second hang.
	read := map[string]string{".lastrun": lastrun, ".kcursor": "1\n", "wlxusb.hangs": hung}
	if unbind, logged, _ := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: firmware, runState: read}); unbind != "" || strings.Contains(logged, "firmware hangs in 15 minutes") {
		t.Fatalf("a line read twice: unbind %q, logged %q", unbind, logged)
	}
	// A new line after the cursor is a second hang.
	if unbind, logged, _ := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: firmware + firmware, runState: read}); unbind != "2-4\n" || !strings.Contains(logged, "2 firmware hangs in 15 minutes") {
		t.Fatalf("a new line: unbind %q, logged %q", unbind, logged)
	}
	// A cursor the journal does not know: read since the last run.
	gone := map[string]string{".lastrun": lastrun, ".kcursor": "gone\n"}
	if _, logged, after := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: firmware, runState: gone}); !strings.Contains(logged, "the kernel logged") || !strings.Contains(after, ".kcursor=1\n") {
		t.Fatalf("a lost cursor: logged %q, state %q", logged, after)
	}
}

// A firmware-hang line for a card that is not on USB, or for another USB
// device, resets nothing, however silent the gateway.
func TestRecoverResetProgramLeavesAnInterfaceNotOnUSBAlone(t *testing.T) {
	skipWithoutShell(t)
	route := "default via 192.0.2.1 proto dhcp metric 600\n"
	for _, kernel := range []string{
		"iwlwifi 0000:01:00.0 wlppci: firmware error, restarting\n",
		"rtw88_8822bu 3-1:1.0: failed to get tx report from firmware\n",
	} {
		unbind, logged, _ := runNetreset(t, netresetCase{state: "100 (connected)", route: route, operup: true, pingOK: true, kernel: kernel})
		if unbind != "" || logged != "" {
			t.Fatalf("%q: unbind %q, logged %q", kernel, unbind, logged)
		}
	}
}

// At most 3 resets an hour per adapter, whatever the rule: a fourth waits,
// and says so; one older than an hour does not count.
func TestRecoverResetProgramResetsAtMostThreeTimesAnHour(t *testing.T) {
	skipWithoutShell(t)
	now := time.Now().Unix()
	ago := func(s int64) string { return strconv.FormatInt(now-s, 10) }
	history := func(ages ...int64) string {
		var b strings.Builder
		for _, a := range ages {
			fmt.Fprintf(&b, "%s gateway back 10 connected but cannot send\n", ago(a))
		}
		return b.String()
	}
	route := "default via 192.0.2.1 proto dhcp metric 600\n"
	hung := func(resets string) netresetCase {
		return netresetCase{state: "100 (connected)", route: route, operup: true,
			runState: map[string]string{"wlxusb.fails": "1\n", "wlxusb": ago(900), "wlxusb.resets": resets}}
	}
	unbind, logged, after := runNetreset(t, hung(history(3000, 2000, 900)))
	if unbind != "" || !strings.Contains(logged, "no reset: 3 resets in the last hour already (at most 3 an hour)") {
		t.Fatalf("a fourth in the hour: unbind %q, logged %q", unbind, logged)
	}
	if strings.Count(after, "connected but cannot send\n") != 3 {
		t.Fatalf("the history is kept as it was: %q", after)
	}
	if unbind, _, _ = runNetreset(t, hung(history(4000, 2000, 900))); unbind != "2-4\n" {
		t.Fatalf("one older than an hour does not count: %q", unbind)
	}
	// The not-connected rule is held by the same limit.
	c := netresetCase{state: "30 (disconnected)", failures: 3, runState: map[string]string{"wlxusb": ago(1000), "wlxusb.resets": history(3000, 2000, 1000)}}
	if unbind, _, _ = runNetreset(t, c); unbind != "" {
		t.Fatalf("the connect rule past the limit: %q", unbind)
	}
}

// The read: a kernel hang line counted by the probe, or a fresh failed
// check, says an adapter looks hung; the reset history is each reset with
// its outcome; a part its owner turned off is declined, not missing.
func TestRecoverReadsAHungAdapterAndItsResets(t *testing.T) {
	p := parseRecoverProbe(`os=Linux
nm=active
usbnet=wlxusb 2-4
usbnet=wlxtwo 1-3
nethang=wlxusb 2
nethang=a$(b) 4
netreset=active
netreset_version=5
now=5000
netreset_hist=wlxusb 1000 gateway back 25 connected but cannot send, 2 failed checks in a row: x
netreset_hist=wlxusb 4000 connect down 90 NetworkManager failed to connect it 3 times in 20 minutes
netreset_hist=wlxusb 4100 sideways back 1 not a line the program writes
`)
	part := judgeAdapter(p)
	a := part.Adapters[0]
	if !a.Hung || a.KernelHang != 2 || !strings.Contains(part.Now, "wlxusb looks hung: the kernel logged 2 firmware-hang line(s)") {
		t.Fatalf("%+v\n%s", a, part.Now)
	}
	if len(a.Resets) != 2 || a.Resets[0].Outcome != "back" || a.Resets[0].Seconds != 25 || a.Resets[0].AgeSeconds != 4000 || a.Resets[1].Rule != "connect" || a.Resets[1].Outcome != "down" {
		t.Fatalf("%+v", a.Resets)
	}
	if part.Adapters[1].Hung {
		t.Fatalf("the other adapter is not hung: %+v", part.Adapters[1])
	}
	declined := judgeAdapter(parseRecoverProbe("os=Linux\nnm=active\nusbnet=wlxusb 2-4\nnetreset=inactive\nnetreset_enabled=disabled\n"))
	if declined.State != "declined" || declined.Fix != "" || recoverStatus([]recoverPart{declined}) != "ok" {
		t.Fatalf("%+v", declined)
	}
	chosen := recoverChosen([]recoverPart{{Name: "freeze", State: "off", Fix: "x"}, declined}, "adapter")
	if chosen[0].Fix != "" || chosen[1].State != "off" || chosen[1].Fix != recoverAdapterFix {
		t.Fatalf("on adapter plans the adapter alone, declined or not: %+v", chosen)
	}
	if all := recoverChosen([]recoverPart{{Name: "freeze", State: "off", Fix: "x"}, declined}, ""); all[0].Fix != "x" || all[1].State != "declined" {
		t.Fatalf("on alone leaves a declined part off: %+v", all)
	}
}

// recover on adapter and recover off adapter on a device of the test's:
// the plan with -n names only the adapter part, -y installs or stops it,
// and off leaves the program and its units where they are.
func TestRecoverOnAndOffAdapterPlans(t *testing.T) {
	newControllerBox(t, "")
	old := recoverRun
	t.Cleanup(func() { recoverRun = old })
	state := "inactive\nnetreset_enabled=not-found"
	var scripts []string
	recoverRun = func(m Machine, this, sh string) (string, error) {
		switch {
		case strings.Contains(sh, "disable --now lmice-netreset.timer"):
			scripts = append(scripts, sh)
			state = "inactive\nnetreset_enabled=disabled"
			return "done_off=1\n", nil
		case strings.Contains(sh, "LMICE_RECOVER_EOF"):
			scripts = append(scripts, sh)
			state = "active\nnetreset_enabled=enabled\nnetreset_version=" + recoverNetVersion
			return "done_adapter=1\n", nil
		}
		return strings.Replace(recoverStockLaptop, "netreset=inactive", "netreset="+state, 1), nil
	}
	run := func(words ...string) (string, string, error) {
		var out bytes.Buffer
		var err error
		_, opts, perr := cli.Parse(append([]string{"power"}, words...))
		if perr != nil {
			t.Fatal(perr)
		}
		plan := captureStderr(t, func() { err = runPowerRecover(opts, opts.Rest, &out) })
		return plan, out.String(), err
	}
	plan, _, err := run("recover", "on", "adapter", "-d", "box1", "-n")
	if !errors.Is(err, cli.ErrPlanned) || len(scripts) != 0 {
		t.Fatalf("-n: %v %q", err, scripts)
	}
	if !strings.Contains(plan, "On box1: adapter hang: install "+recoverNetProg+" and lmice-netreset.timer (every minute") || strings.Contains(plan, "kernel freeze") || strings.Contains(plan, "power cut") {
		t.Fatalf("the plan names the adapter part alone: %q", plan)
	}
	if _, out, err := run("recover", "on", "adapter", "-d", "box1", "-y"); err != nil || len(scripts) != 1 || strings.Contains(scripts[0], recoverSysctl) || !strings.Contains(out, "adapter hang  on") {
		t.Fatalf("-y: %v %q\n%s", err, scripts, out)
	}
	plan, _, err = run("recover", "off", "adapter", "-d", "box1", "-n")
	if !errors.Is(err, cli.ErrPlanned) || len(scripts) != 1 || !strings.Contains(plan, "On box1: adapter hang: stop lmice-netreset.timer and keep it from starting at boot") || !strings.Contains(plan, recoverNetProg+" and its units stay") {
		t.Fatalf("off -n: %v %q", err, plan)
	}
	if _, out, err := run("recover", "off", "adapter", "-d", "box1", "-y"); err != nil || len(scripts) != 2 || strings.Contains(scripts[1], "rm ") || !strings.Contains(out, "adapter hang  declined") {
		t.Fatalf("off -y: %v %q\n%s", err, scripts, out)
	}
	if _, _, err := run("recover", "off", "power-cut", "-d", "box1", "-y"); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("off takes the parts lmice turns on with its own files: %v", err)
	}
}

// recover off freeze and recover off hang: the way back from what recover
// on turned on, planned with -n, its files moved aside (never deleted) on
// -y, and a part that is not on is said, not planned.
func TestRecoverOffFreezeAndHang(t *testing.T) {
	newControllerBox(t, "")
	old := recoverRun
	t.Cleanup(func() { recoverRun = old })
	probe := strings.NewReplacer("soft=0", "soft=1", "hard=0", "hard=1", "panic=0", "panic=10", "runtime=0", "runtime=30s").Replace(recoverStockLaptop)
	var scripts []string
	recoverRun = func(m Machine, this, sh string) (string, error) {
		if strings.Contains(sh, "done_off=1") {
			scripts = append(scripts, sh)
			return "done_off=1\n", nil
		}
		return probe, nil
	}
	run := func(words ...string) (string, string, error) {
		var out bytes.Buffer
		var err error
		_, opts, perr := cli.Parse(append([]string{"power"}, words...))
		if perr != nil {
			t.Fatal(perr)
		}
		plan := captureStderr(t, func() { err = runPowerRecover(opts, opts.Rest, &out) })
		return plan, out.String(), err
	}
	plan, _, err := run("recover", "off", "freeze", "-d", "box1", "-n")
	if !errors.Is(err, cli.ErrPlanned) || len(scripts) != 0 || !strings.Contains(plan, "On box1: kernel freeze: move "+recoverSysctl+" aside") {
		t.Fatalf("off freeze -n: %v %q", err, plan)
	}
	if _, _, err := run("recover", "off", "freeze", "-d", "box1", "-y"); err != nil || len(scripts) != 1 || !strings.Contains(scripts[0], "kernel.softlockup_panic=0") || strings.Contains(scripts[0], "rm ") {
		t.Fatalf("off freeze -y: %v %q", err, scripts)
	}
	plan, _, err = run("recover", "off", "hang", "-d", "box1", "-n")
	if !errors.Is(err, cli.ErrPlanned) || !strings.Contains(plan, "disable lmice-watchdog.service and move "+recoverManager+" aside") {
		t.Fatalf("off hang -n: %v %q", err, plan)
	}
	if _, _, err := run("recover", "off", "hang", "-d", "box1", "-y"); err != nil || len(scripts) != 2 || !strings.Contains(scripts[1], "daemon-reexec") || strings.Contains(scripts[1], "rm ") {
		t.Fatalf("off hang -y: %v %q", err, scripts)
	}
	probe = recoverStockLaptop
	if _, _, err := run("recover", "off", "freeze", "-d", "box1", "-y"); err != nil || len(scripts) != 2 {
		t.Fatalf("a part that is not on is said, not changed: %v %q", err, scripts)
	}
}

// Attention's regular run: a reset it sees for the first time is written
// to the change log as a change lmice made by itself, and pushes nothing
// (a repair is no danger); one it saw before is not written again.
func TestAttentionRecordsAnAutomaticResetAndPushesNothing(t *testing.T) {
	r := recoverReset{At: 400, AgeSeconds: 60, Rule: "gateway", Why: "connected but cannot send", Outcome: "back", Seconds: 25}
	it := attentionRepairItem("server", "wlxusb", r)
	if !it.Repair || it.Severity != "info" || it.ID != "recover:server/wlxusb:reset-400" || !strings.Contains(it.Title, "reset automatically 60 s ago") || !strings.Contains(it.Title, "back after 25 s") {
		t.Fatalf("%+v", it)
	}
	other := attentionItem("health", "server", "disk", "warn", "server: disk", "", "")
	current := map[string]AttentionItem{it.ID: it, other.ID: other}
	events := []attentionEvent{{Kind: "new", ID: it.ID, Severity: "info", Title: it.Title}, {Kind: "new", ID: other.ID, Severity: "warn"}}
	if found, _ := attention.Notices(events, current, map[string]AttentionItem{}, 1000, everyCritical); len(found) != 0 {
		t.Fatalf("a repair was pushed: %+v", found)
	}
	log := filepath.Join(t.TempDir(), "events.jsonl")
	attentionRecordRepairs(log, attentionNewRepairs(events, current), time.Unix(1000, 0))
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var e changes.Event
	if err := json.Unmarshal(raw, &e); err != nil || strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("%v %s", err, raw)
	}
	if e.Action != "power.recover.adapter-reset" || e.Target == nil || *e.Target != "server" || e.Outcome != "success" || e.Details["via"] != "automatic" || !strings.Contains(e.Details["change"], "lmice-netreset") {
		t.Fatalf("%+v", e)
	}
	down := attentionRepairItem("server", "wlxusb", recoverReset{At: 500, Rule: "connect", Outcome: "down", Seconds: 90})
	if down.ID == it.ID {
		t.Fatal("each reset is an item of its own")
	}
	if down.Severity != "warn" || !strings.Contains(down.Title, "not back within 90 s") || !strings.Contains(down.Fix, "plug the adapter in again") {
		t.Fatalf("%+v", down)
	}
}

// lmice events: a firmware-hang line counts for the USB network adapter it
// names, keyed by its interface; one for a PCI card, or for a USB device
// that is no network adapter, is not counted; each reset lmice-netreset
// made is counted too, and only a reset, not a decision to wait.
func TestEventsCountAHungUSBAdapterAndItsResets(t *testing.T) {
	skipWithoutShell(t)
	dir := t.TempDir()
	for name, target := range map[string]string{
		"wlxusb": "sys/devices/pci0000:00/0000:00:14.0/usb2/2-4/2-4:1.0",
		"wlppci": "sys/devices/pci0000:00/0000:01:00.0",
	} {
		if err := os.MkdirAll(filepath.Join(dir, target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "sys/class/net", name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, target), filepath.Join(dir, "sys/class/net", name, "device")); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	at := func(m int64) string { return fmt.Sprintf("%d.123456", now-m*60) }
	journal := []string{
		at(90) + " kernel: rtw88_8822bu 2-4:1.0: failed to get tx report from firmware",
		at(89) + " kernel: rtw88_8822bu 2-4:1.0: failed to get tx report from firmware",
		at(80) + " kernel: iwlwifi 0000:01:00.0 wlppci: Microcode SW error detected, firmware error",
		at(70) + " kernel: btusb 1-10:1.0: firmware load failed",
		at(60) + " kernel: rtw88_8822bu 2-4:1.0: Firmware version 27.2.0, H2C version 13",
		at(88) + " lmice-netreset[42]: wlxusb: its gateway 192.0.2.1 does not answer through it, and the kernel logged: rtw88_8822bu 2-4:1.0: failed to get tx report from firmware; 1 failed check, a reset follows a second in a row",
		at(87) + " lmice-netreset[43]: wlxusb: connected but cannot send, 2 failed checks in a row: x; resetting its USB device 2-4 automatically",
	}
	fixture := filepath.Join(dir, "journal.txt")
	if err := os.WriteFile(fixture, []byte(strings.Join(journal, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(eventsHeader(24) + eventsProbe)
	cmd.Env = append(os.Environ(), "EVENTS_FIXTURE="+fixture, "EVENTS_SYS="+filepath.Join(dir, "sys"), "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	d := parseEvents("box", string(out), 24)
	got := map[string]Event{}
	for _, e := range d.Events {
		got[e.Rule+" "+e.Key] = e
	}
	if e := got["adapter-hang wlxusb"]; e.Count != 2 || !e.Attention || !strings.Contains(e.Title, "the USB network adapter wlxusb hung 2 time(s)") {
		t.Fatalf("%+v\n%s", got, out)
	}
	if e := got["adapter-reset wlxusb"]; e.Count != 1 || e.Attention {
		t.Fatalf("one reset, below its threshold: %+v\n%s", got, out)
	}
	if len(got) != 2 {
		t.Fatalf("a PCI card's, another USB device's, a firmware version line and a decision to wait are not counted: %+v\n%s", got, out)
	}
}
