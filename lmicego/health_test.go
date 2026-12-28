package main

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// The tests ported from the Rust health (once crates/lmice/src/features/
// health.rs), case by case, then the Go probe's, the reach's and the
// refused inputs'.

func judged(facts string) HealthReport {
	r := parseHealth(facts)
	r.Device = "box"
	evaluateHealth(&r)
	return r
}

func codes(r HealthReport) []string {
	var c []string
	for _, f := range r.Findings {
		c = append(c, f.Code)
	}
	return c
}

func hasCode(r HealthReport, code string) bool { return slices.Contains(codes(r), code) }

const busyWarmBox = "os=Linux\nkernel=6.8.0\narch=x86_64\ncores=4\nload=8.21|7.26|6.09\nuptime_seconds=234000\nmemory=16277000|11880000\nswap=2097148|1455000\ntemp=coretemp Package id 0|79000|87000\ntemp=coretemp Core 0|77000|87000\nfan=applesmc fan1|3921|5500\ndisk=/|244506940|38334064\nprocess=146.2|992496|brave\nprocess=46.2|35100|mintreport-tray\n"

func TestABusyWarmMachineIsExplained(t *testing.T) {
	r := judged(busyWarmBox)
	if r.Status != "warn" {
		t.Fatalf("status %s", r.Status)
	}
	if got := strings.Join(codes(r), ","); got != "disk-filling,warm,fan-loud,busy" {
		t.Fatalf("codes %s", got)
	}
	if !strings.Contains(r.Detail, "busiest: brave at 146% CPU") {
		t.Fatalf("detail %q", r.Detail)
	}
	if *r.Fans[0].MaxRPM != 5500 || *r.Temperatures[0].HighCelsius != 87 {
		t.Fatalf("fan %+v temp %+v", r.Fans[0], r.Temperatures[0])
	}
}

func TestAQuietMacIsOkAndNotesMissingSensors(t *testing.T) {
	r := judged("os=Darwin\ncores=8\nload=1.2|1.1|1.0\nmemory=8388608|3000000\nswap=3145728|1256000\ndisk=/|239311296|120000000\nbattery=99|discharging\n")
	if r.Status != "ok" || len(r.Notes) != 1 || r.Battery == nil || r.Battery.Percent != 99 {
		t.Fatalf("%+v", r)
	}
}

func TestWSLReportsItsDiskAndCDriveWithoutSensorWarnings(t *testing.T) {
	r := judged("os=Linux\nkernel=5.15.167.4-microsoft-standard-WSL2\nwsl=1\nmemory=8000000|6000000\ndisk=/|1000000000|900000000\ndisk=C:|500000000|20000000\n")
	if !r.WSL || !strings.HasPrefix(r.Notes[0], "WSL") {
		t.Fatalf("%+v", r)
	}
	if got := strings.Join(codes(r), ","); got != "disk-full" || !strings.Contains(r.Detail, "C:") {
		t.Fatalf("codes %s, detail %q", got, r.Detail)
	}
}

func TestPlainWindowsReportsItsDrivesAndSecurity(t *testing.T) {
	r := judged("os=Windows\nkernel=10.0.26100\ncores=4\ncpu_percent=5\nmemory=8354764|2400000\ndisk=C:|244000000|77000000\ndisk=D:|488000000|167000000\nsecurity=the firewall is off for Public\nprocess=1.5|200000|steamwebhelper\n")
	if r.OS != "Windows" || len(r.Disks) != 2 || r.WSL || r.Status != "warn" {
		t.Fatalf("%+v", r)
	}
	if got := strings.Join(codes(r), ","); got != "windows-security" {
		t.Fatalf("codes %s", got)
	}
}

func TestFullDisksAndMissingReadingsAreReported(t *testing.T) {
	if r := judged("os=Linux\ndisk=/|1000|50\n"); r.Status != "critical" {
		t.Fatalf("a full disk: %s", r.Status)
	}
	if r := judged("garbage\n"); r.Status != "error" || r.Detail != "the probe returned no readings" {
		t.Fatalf("no readings: %s %q", r.Status, r.Detail)
	}
}

func TestWSLFlagsBootLoggersAndLostWindowsInterop(t *testing.T) {
	r := judged("os=Linux\nwsl=1\ninterop=off\ndisk=/|1000000000|900000000\nboot_logger=WPR System Collector|C:\\Users\\someone\\AppData\\Local\\Temp\\t.etl|56000000000\n")
	if len(r.BootLoggers) != 1 || r.BootLoggers[0].Bytes != 56_000_000_000 {
		t.Fatalf("%+v", r.BootLoggers)
	}
	var logger string
	for _, f := range r.Findings {
		if f.Code == "boot-logger" {
			logger = f.Detail
		}
	}
	if !strings.Contains(logger, `"WPR System Collector"`) || !strings.Contains(logger, "t.etl") || !hasCode(r, "windows-unreachable") {
		t.Fatalf("%q %v", logger, codes(r))
	}
}

func TestAWaitingRebootAndHeldPackagesAreFlagged(t *testing.T) {
	r := judged("os=Linux\ndisk=/|1000000000|900000000\nreboot_required=400000|2026-10-15\nreboot_packages=linux-image-7.0|libc6|linux-base|openssl\nheld_packages=\nupdate_excluded=docker.io|containerd|runc\n")
	var reboot, held string
	for _, f := range r.Findings {
		switch f.Code {
		case "reboot-pending":
			reboot = f.Detail
		case "packages-held":
			held = f.Detail
		}
	}
	if !strings.Contains(reboot, "since 2026-10-15") || !strings.Contains(reboot, "and 1 more") {
		t.Fatalf("reboot %q", reboot)
	}
	if !strings.Contains(held, "docker.io, containerd, runc") {
		t.Fatalf("held %q", held)
	}
	severity := func(raw string) string {
		for _, f := range judged(raw).Findings {
			if f.Code == "packages-held" {
				return f.Severity + ": " + f.Detail
			}
		}
		return ""
	}
	if got := severity("os=Linux\nheld_packages=\nupdate_excluded=docker.io|runc\nheld_waiting=\n"); !strings.HasPrefix(got, "info: ") || !strings.Contains(got, "none has an update waiting") {
		t.Errorf("held and up to date: %q", got)
	}
	if got := severity("os=Linux\nheld_packages=\nupdate_excluded=docker.io|runc\nheld_waiting=runc\n"); !strings.HasPrefix(got, "warn: ") || !strings.Contains(got, "an update waits for runc") {
		t.Errorf("held with an update waiting: %q", got)
	}
	fresh := judged("os=Linux\ndisk=/|1000000000|900000000\nreboot_required=3600|2026-10-18\nheld_packages=\nupdate_excluded=\n")
	if len(fresh.Findings) != 0 {
		t.Fatalf("a fresh reboot request and nothing held is fine: %v", codes(fresh))
	}
}

func TestABigDiskWithRoomLeftIsNotFlaggedAndWSLConsolesAreIgnored(t *testing.T) {
	// 88% of ~1 TB with 115 GB free: plenty of room.
	if r := judged("os=Linux\ndisk=/|975000000|120586240\n"); len(r.Findings) != 0 {
		t.Fatalf("roomy: %v", codes(r))
	}
	// 81% of 256 GB with 44 GB free: short, so a warning.
	if r := judged("os=Linux\ndisk=/|250000000|45875200\n"); !hasCode(r, "disk-filling") {
		t.Fatalf("small: %v", codes(r))
	}
	wsl := judged("os=Linux\nwsl=1\nfailed_units=getty@tty1.service\ndisk=/|1000000000|900000000\n")
	if strings.Join(wsl.FailedUnits, ",") != "getty@tty1.service" || hasCode(wsl, "units-failed") {
		t.Fatalf("wsl: %+v", wsl)
	}
	// A command run once with systemd-run is no service down; a named one is.
	if r := judged("os=Linux\nfailed_units=run-p2974431-i2971894.service|run-u7.service|run-r0a1b2c.service\ndisk=/|1000000000|900000000\n"); hasCode(r, "units-failed") {
		t.Fatalf("one-off runs: %v", codes(r))
	}
	if r := judged("os=Linux\nfailed_units=run-p1-i2.service|runner.service\ndisk=/|1000000000|900000000\n"); !hasCode(r, "units-failed") || !strings.Contains(r.Findings[0].Detail, "failed: runner.service") {
		t.Fatalf("runner: %+v", r.Findings)
	}
	// The same failure outside WSL, or another unit in WSL, still counts.
	if r := judged("os=Linux\nfailed_units=getty@tty1.service\ndisk=/|1000000000|900000000\n"); !hasCode(r, "units-failed") {
		t.Fatal("linux getty")
	}
	if r := judged("os=Linux\nwsl=1\nfailed_units=ssh.service\ndisk=/|1000000000|900000000\n"); !hasCode(r, "units-failed") {
		t.Fatal("wsl ssh")
	}
}

func TestCPUAndAddresslessLinksAreRead(t *testing.T) {
	r := judged("os=Linux\ncpu_percent=37\nlink_no_address=eno1\ndisk=/|1000000000|900000000\n")
	if r.CPUPercent == nil || *r.CPUPercent != 37 || strings.Join(r.LinksWithoutAddress, ",") != "eno1" || !hasCode(r, "link-no-address") || r.Status != "warn" {
		t.Fatalf("%+v", r)
	}
}

func TestTheProbesOnlyRead(t *testing.T) {
	for name, script := range map[string]string{"shell": healthShellProbe, "remote": healthRemoteScript(), "powershell": healthWindowsProbe} {
		for _, word := range []string{"rm ", "kill", "tee ", "> /", "mv ", "dd ", "Remove-", "Set-", "Stop-"} {
			if strings.Contains(script, word) {
				t.Errorf("the %s probe contains %q", name, word)
			}
		}
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(shellBlock(healthRemoteScript()))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
}

func TestTheShellProbeRunsHere(t *testing.T) {
	t.Parallel()
	needsPOSIXShell(t)
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(healthShellProbe), healthTimeout)
	report := judged(r.Stdout)
	if report.Status == "error" || report.Cores == nil || report.Memory == nil && runtime.GOOS != "windows" || len(report.Disks) == 0 {
		t.Fatalf("%+v (%s)", report, r.Stderr)
	}
}

// The Go probe reads what the shell probe reads: the same facts in the same
// order, and the same values where they do not move by the second.
func TestTheGoProbeReadsWhatTheShellProbeReads(t *testing.T) {
	t.Parallel()
	// Compare complete readings. Under load either probe can reach its
	// production deadline before the final apt facts arrive.
	const comparisonLimit = 6 * healthTimeout
	facts, err := healthFacts(comparisonLimit)
	if err != nil {
		t.Skip(err)
	}
	shell := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(healthShellProbe), comparisonLimit).Stdout
	keys := func(lines []string) string {
		var k []string
		for _, line := range lines {
			if key, _, ok := strings.Cut(line, "="); ok && key != "process" {
				k = append(k, key)
			}
		}
		return strings.Join(k, " ")
	}
	if g, s := keys(facts), keys(strings.Split(strings.TrimSpace(shell), "\n")); g != s {
		t.Fatalf("keys differ:\ngo    %s\nshell %s", g, s)
	}
	g, s := parseHealth(strings.Join(facts, "\n")), parseHealth(shell)
	stable := func(r HealthReport) string {
		var disks, temps, fans []string
		for _, d := range r.Disks {
			disks = append(disks, d.Mount, strconvU(d.TotalKiB))
		}
		for _, t := range r.Temperatures {
			temps = append(temps, t.Sensor)
		}
		for _, f := range r.Fans {
			fans = append(fans, f.Sensor)
		}
		raw, _ := json.Marshal([]any{r.OS, r.Lmice, r.LmiceCommitted, r.Kernel, r.Arch, r.Cores, r.Memory.TotalKiB, r.Swap.TotalKiB, disks, temps, fans, r.Battery != nil, r.FailedUnits, r.LinksWithoutAddress, r.TailnetLock, r.Power, r.RebootPending != nil, r.HeldPackages, r.UpdateExcluded})
		return string(raw)
	}
	if stable(g) != stable(s) {
		t.Fatalf("readings differ:\ngo    %s\nshell %s", stable(g), stable(s))
	}
}

func strconvU(n uint64) string { raw, _ := json.Marshal(n); return string(raw) }

// A fleet device is asked over SSH; here `env HOME=DIR PATH=...` stands in
// for SSH, so the remote script runs with a home that has no lmice-go, one
// older than the probe, and one that has it, and on a machine whose only
// lmice-go is the package's on its PATH.
func TestTheRemoteScriptUsesLmiceGoWhereItCanAndTheShellProbeElsewhere(t *testing.T) {
	t.Parallel()
	home, system := t.TempDir(), t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	box := Machine{ID: "box", Kind: "device", SSH: []string{"env", "HOME=" + home, "PATH=" + system + ":/usr/bin:/bin"}}
	shellAnswer := func() {
		t.Helper()
		answer, status, detail := healthAnswer(box, "here")
		if status != "" || !strings.HasPrefix(answer, "os=") {
			t.Fatalf("the shell probe did not answer: %q %s %s", answer[:min(len(answer), 80)], status, detail)
		}
		if r := readHealth(box, "here"); r.Probe != "shell" {
			t.Fatalf("probe %q", r.Probe)
		}
	}
	shellAnswer()
	fake := filepath.Join(bin, "lmice-go")
	older := "#!/bin/sh\necho '{\"error\": {\"code\": \"usage\", \"exit\": 2, \"message\": \"unknown command \\\"probe\\\"\"}}'\nexit 2\n"
	if err := os.WriteFile(fake, []byte(older), 0o700); err != nil {
		t.Fatal(err)
	}
	shellAnswer()
	answer, _ := json.Marshal(parseHealth("os=Linux\ncores=2\nmemory=1000|500\ndisk=/|1000000000|900000000\n"))
	current := "#!/bin/sh\n[ \"$*\" = 'probe health -o json' ] || exit 9\ncat <<'EOF'\n" + string(answer) + "\nEOF\n"
	if err := os.WriteFile(fake, []byte(current), 0o700); err != nil {
		t.Fatal(err)
	}
	r := readHealth(box, "here")
	if r.Device != "box" || r.Status != "ok" || *r.Cores != 2 || r.Memory.UsedPercent != 50 || r.Probe != "go" {
		t.Fatalf("the Go probe's answer: %+v", r)
	}
	// The package's lmice-go (/usr/bin, on PATH), with none in ~/.local/bin.
	if err := os.Rename(fake, filepath.Join(system, "lmice-go")); err != nil {
		t.Fatal(err)
	}
	if r := readHealth(box, "here"); r.Status != "ok" || *r.Cores != 2 || r.Probe != "go" {
		t.Fatalf("the package's lmice-go did not answer: %+v", r)
	}
	// This device reads itself with the Go probe where there is one.
	if r := readHealth(Machine{ID: "here", Kind: "device"}, "here"); runtime.GOOS == "linux" && !r.WSL && r.Probe != "go" {
		t.Fatalf("this device: probe %q", r.Probe)
	}
}

func TestAnUnreachableMachineSaysWhyWithoutBeingTried(t *testing.T) {
	start := time.Now()
	gone := Machine{ID: "laptop", Kind: "device", SSH: []string{"sleep", "30"}, Offline: "laptop is offline (Tailscale; last seen 2026-10-06)"}
	if r := readHealth(gone, "here"); r.Status != "offline" || r.Detail != gone.Offline {
		t.Fatalf("%s %q", r.Status, r.Detail)
	}
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{"sleep", "30"}, Offline: "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"}
	if r := readHealth(pc, "here"); r.Status != "offline" || r.Detail != "pc: DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)" {
		t.Fatalf("%s %q", r.Status, r.Detail)
	}
	if time.Since(start) > time.Second {
		t.Fatal("an offline machine was tried")
	}
	cases := []struct {
		r              ran
		status, detail string
	}{
		{ran{Started: true, Code: 255, Stderr: "\nssh: connect to host 10.0.0.9 port 22: No route to host\n"}, "offline", "ssh: connect to host 10.0.0.9 port 22: No route to host"},
		{ran{Started: true, Code: 1, Err: io.EOF}, "error", "no output"},
		{ran{Started: true, Code: -1, TimedOut: true, Err: io.EOF}, "error", "lmice stopped the remote command after its time limit."},
		{ran{Started: true, Code: 255, Stderr: "** WARNING: connection is not using a post-quantum key exchange algorithm.\n** This session may be vulnerable.\nConnection closed\n"}, "offline", "Connection closed"},
		{ran{Code: -1, Err: exec.ErrNotFound}, "offline", exec.ErrNotFound.Error()},
	}
	for _, c := range cases {
		if _, status, detail := deviceAnswer(c.r); status != c.status || detail != c.detail {
			t.Errorf("%+v: %s %q", c.r, status, detail)
		}
	}
	// A partial answer from a probe that ran out of time is still read.
	if answer, status, _ := deviceAnswer(ran{Started: true, Code: -1, TimedOut: true, Stdout: "os=Linux\n"}); status != "" || answer != "os=Linux\n" {
		t.Fatalf("partial: %q %s", answer, status)
	}
}

func TestAServerOrAWindowsPCThatFailsSaysHow(t *testing.T) {
	vps := Machine{ID: "vps", Kind: "server"}
	if _, status, detail := serverAnswer(vps, ran{Started: true, Code: -1, TimedOut: true, Err: io.EOF}); status != "offline" || detail != "vps: timed out" {
		t.Fatalf("%s %q", status, detail)
	}
	if _, status, detail := serverAnswer(vps, ran{Started: true, Code: 255, Err: io.EOF, Stderr: "ssh: Could not resolve hostname vps-admin\n"}); status != "offline" || detail != "ssh: Could not resolve hostname vps-admin" {
		t.Fatalf("%s %q", status, detail)
	}
	pc := Machine{ID: "pc", Windows: true}
	if _, status, detail := windowsAnswer(pc, ran{Started: true, Stdout: "\r\nlocked: LinuxMice access is off\r\n"}); status != "locked" || !strings.Contains(detail, "lmice windows ssh on --device pc") {
		t.Fatalf("%s %q", status, detail)
	}
	if _, status, detail := windowsAnswer(pc, ran{Started: true, Code: 255, Stderr: "ssh: connect to host pc port 22: Connection refused\r\n"}); status != "offline" || detail != "pc: ssh: connect to host pc port 22: Connection refused" {
		t.Fatalf("%s %q", status, detail)
	}
	// A probe stopped at its limit is an error, not a partial "ok".
	if answer, status, detail := windowsAnswer(pc, ran{Started: true, TimedOut: true, Stdout: "os=Windows\r\n"}); answer != "" || status != "error" || !strings.Contains(detail, "did not finish within 1m0s") {
		t.Fatalf("timed out: %q %q %q", answer, status, detail)
	}
	answer, status, _ := windowsAnswer(pc, ran{Started: true, Stdout: "os=Windows\r\ndisk=C:|244000000|77000000\r\n"})
	if r := judged(answer); status != "" || r.OS != "Windows" || r.Disks[0].Mount != "C:" {
		t.Fatalf("%q %s %+v", answer, status, r)
	}
}

// What a Windows PC's PowerShell wrote to stderr for a missing path,
// as text again; stderr without CLIXML is left alone.
func TestPowerShellErrorsAreReadFromCLIXML(t *testing.T) {
	raw := "** WARNING: connection is not using a post-quantum key exchange algorithm.\n#< CLIXML\r\n" +
		`<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN></Obj>` +
		`<S S="Error">Get-Item : Cannot find path 'C:\nope' because it does not exist._x000D__x000A_</S>` +
		`<S S="Error">+ Get-Item C:\nope; &amp; x 2&gt;&amp;1 _x005F_x0041_ end_x000D__x000A_</S></Objs>`
	want := "** WARNING: connection is not using a post-quantum key exchange algorithm.\nGet-Item : Cannot find path 'C:\\nope' because it does not exist.\n+ Get-Item C:\\nope; & x 2>&1 _x0041_ end\n"
	if got := plainCLIXML(raw); got != want {
		t.Fatalf("%q", got)
	}
	for _, plain := range []string{"", "Permission denied (publickey).\n", "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">cut short"} {
		if got := plainCLIXML(plain); got != plain {
			t.Errorf("%q became %q", plain, got)
		}
	}
}

// The JSON is the Rust side's, byte for byte: the same keys in the same
// order, null where nothing was read, [] for an empty list, 0.0 for a
// whole number.
func TestTheJSONIsWrittenAsBefore(t *testing.T) {
	var out strings.Builder
	if err := cli.WriteJSON(&out, newHealth("mac", "offline", "mac is offline (Tailscale; last seen 2026-10-31)")); err != nil {
		t.Fatal(err)
	}
	want := `{
  "schema_version": "linuxmice.health.v1",
  "device": "mac",
  "status": "offline",
  "detail": "mac is offline (Tailscale; last seen 2026-10-31)",
  "os": "",
  "lmice": "",
  "lmice_committed": 0,
  "kernel": "",
  "arch": "",
  "cores": null,
  "load": null,
  "uptime_seconds": null,
  "memory": null,
  "swap": null,
  "disks": [],
  "temperatures": [],
  "fans": [],
  "battery": null,
  "failed_units": [],
  "links_without_address": [],
  "cpu_percent": null,
  "tailnet_lock": null,
  "power": null,
  "wsl": false,
  "windows_security": [],
  "windows_interop": "",
  "boot_loggers": [],
  "reboot_pending": null,
  "held_packages": [],
  "update_excluded": [],
  "top_processes": [],
  "findings": [],
  "notes": [],
  "probe": ""
}
`
	if out.String() != want {
		t.Fatalf("got\n%s", out.String())
	}
	raw, _ := json.Marshal(judged("os=Linux\nswap=2097148|2097148\ntemp=coretemp Core 0|53000|87000\nload=0.5|1|2\nprocess=1|10|x\n"))
	for _, part := range []string{`"used_percent":0.0`, `"celsius":53.0,"high_celsius":87.0`, `"load":[0.5,1.0,2.0]`, `"cpu_percent":1.0,"rss_kib":10`} {
		if !strings.Contains(string(raw), part) {
			t.Errorf("no %s in %s", part, raw)
		}
	}
	// < > & stay as they are, as serde_json writes them.
	out.Reset()
	_ = cli.WriteJSON(&out, map[string]string{"a": "x < y & z"})
	if !strings.Contains(out.String(), `"x < y & z"`) {
		t.Fatalf("%s", out.String())
	}
}

// The text is the Rust side's: these lines are what its text_health printed
// for the same readings.
func TestTheTextIsWrittenAsBefore(t *testing.T) {
	var r HealthReport
	raw := `{"schema_version":"linuxmice.health.v1","device":"box","status":"warn","detail":"/ is 82% full (42.9 GB free)","os":"Linux","lmice":"2026.11.04-384416b85b","lmice_committed":1793812979,"kernel":"7.0.0-38-generic","arch":"x86_64","cores":4,"load":[0.11,0.26,0.47],"uptime_seconds":193842,"memory":{"total_kib":16277032,"available_kib":13806336,"used_percent":15.2},"swap":{"total_kib":2097148,"available_kib":2097136,"used_percent":0.0},"disks":[{"mount":"/","total_kib":244506940,"available_kib":44964828,"used_percent":81.6}],"temperatures":[{"sensor":"coretemp Package id 0","celsius":53.0,"high_celsius":87.0},{"sensor":"coretemp Core 0","celsius":50.0,"high_celsius":87.0},{"sensor":"coretemp Core 1","celsius":53.0,"high_celsius":87.0}],"fans":[{"sensor":"applesmc fan1","rpm":1798,"max_rpm":5500}],"battery":null,"failed_units":[],"links_without_address":[],"cpu_percent":6,"tailnet_lock":true,"power":{"profile":"balanced","available":["balanced","power-saver"]},"wsl":false,"windows_security":[],"windows_interop":"","boot_loggers":[],"reboot_pending":{"since":"2026-11-03","waiting_seconds":149491,"packages":["linux-image-7.0.0-42-generic"]},"held_packages":[],"update_excluded":[],"top_processes":[{"cpu_percent":3.5,"rss_kib":45820,"command":"ffmpeg"},{"cpu_percent":1.6,"rss_kib":48916,"command":"rustdesk"},{"cpu_percent":1.2,"rss_kib":47900,"command":"tailscaled"},{"cpu_percent":1.0,"rss_kib":29744,"command":"pipewire-pulse"}],"findings":[{"severity":"warn","code":"disk-filling","detail":"/ is 82% full (42.9 GB free)"}],"notes":[]}`
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	want := `box: warn - / is 82% full (42.9 GB free)
  cpu      6% busy, load 0.11 0.26 0.47 on 4 cores, up 2d 5h
  memory   15% used, 13.2 GB free; swap 0% used
  disk     / 82% used, 42.9 GB free
  temp     53 °C hottest (coretemp Core 1), limit 87 °C
  fan      1798 rpm of 5500 (applesmc fan1)
  tailnet  lock on
  power    balanced (lmice power set power-saver --device box)
  busiest  ffmpeg 4%, rustdesk 2%, tailscaled 1% (of one core)`
	if got := textHealth(r); got != want {
		t.Fatalf("got\n%s", got)
	}
	off, gone := false, newHealth("mac", "offline", "mac is offline")
	r.TailnetLock = &off
	fleet := textFleetHealth(FleetHealthReport{Devices: []HealthReport{r, gone}})
	if !strings.Contains(fleet, "  tailnet  lock off: Tailscale's servers could add a device;") || !strings.Contains(fleet, "\n\nmac: offline - mac is offline\n\nTailnet Lock is off.") {
		t.Fatalf("%s", fleet)
	}
}

func TestHealthRefusesWhatItCannotRead(t *testing.T) {
	for _, args := range [][]string{
		{"health", "extra"},
		{"health", "--hours", "5"},
		{"health", "-d", "bad name"},
		{"health", "-d"},
		{"probe"},
		{"probe", "events"},
		{"probe", "health", "extra"},
	} {
		if code := cli.ExitCode(run(args, io.Discard)); code != 2 {
			t.Errorf("%v exits %d, want 2", args, code)
		}
	}
	machines := []Machine{{ID: "box"}, {ID: "vps", Kind: "server"}}
	if _, err := machinesFor("box", machines, cli.Options{Devices: []string{"nosuch"}}); err == nil || !strings.Contains(err.Error(), "lmice knows: box, vps") {
		t.Fatalf("an unknown device: %v", err)
	}
	// This device answers even when the fleet file lacks it; --fleet with
	// devices reads only those, as before.
	if got, err := machinesFor("here", machines, cli.Options{}); err != nil || got[0].ID != "here" {
		t.Fatalf("%v %v", got, err)
	}
	if got, _ := machinesFor("box", machines, cli.Options{Fleet: true, Devices: []string{"vps"}}); len(got) != 1 || got[0].ID != "vps" {
		t.Fatalf("%v", got)
	}
	if got, _ := machinesFor("box", machines, cli.Options{Fleet: true}); len(got) != 2 {
		t.Fatalf("%v", got)
	}
	_, opts, err := cli.Parse([]string{"health", "--config", "/tmp/fleet.toml", "-d", "box"})
	if err != nil || opts.Config != "/tmp/fleet.toml" || len(opts.Rest) != 0 {
		t.Fatalf("--config: %+v %v", opts, err)
	}
}

func TestTheGoProbeAnswersAsJSON(t *testing.T) {
	if _, err := healthFacts(healthProbeLimit); err != nil {
		t.Skip(err)
	}
	var out strings.Builder
	if err := run([]string{"probe", "health", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	r, err := healthFromAnswer(out.String())
	if err != nil || r.OS != runtimeOS() || r.Cores == nil || len(r.Disks) == 0 {
		t.Fatalf("%+v %v", r, err)
	}
	// The probe's own process is never among the busiest.
	if r := judged("os=Linux\nprocess=9.0|100|lmice-go\nprocess=1.0|100|sshd-session\nprocess=0.5|100|cron\n"); len(r.TopProcesses) != 1 || r.TopProcesses[0].Command != "cron" {
		t.Fatalf("%+v", r.TopProcesses)
	}
}

func runtimeOS() string {
	if runtime.GOOS == "darwin" {
		return "Darwin"
	}
	return strings.ToUpper(runtime.GOOS[:1]) + runtime.GOOS[1:]
}

// Disk encryption: shown for every machine, a warning for a laptop (a
// battery here, or on a WSL device's Windows side) whose disk is readable
// by whoever holds it.
func TestAnUnencryptedLaptopIsAWarning(t *testing.T) {
	base := "os=Linux\ncores=2\nmemory=1000|500\n"
	laptop := judged(base + "battery=80|Discharging\nencryption=off|/ on /dev/nvme0n1p2, not encrypted\n")
	if !hasCode(laptop, "disk-unencrypted") || laptop.Encryption != "off" || !strings.Contains(textHealth(laptop), "disk     not encrypted (/ on /dev/nvme0n1p2, not encrypted)") {
		t.Errorf("%v %+v", codes(laptop), laptop)
	}
	if server := judged(base + "encryption=off|/ on /dev/sda2, not encrypted\n"); hasCode(server, "disk-unencrypted") {
		t.Errorf("a machine without a battery was warned: %v", codes(server))
	}
	if wsl := judged(base + "wsl=1\nportable=1\nencryption=waiting|C: device encryption waiting for activation\n"); !hasCode(wsl, "disk-unencrypted") || !wsl.Portable {
		t.Errorf("a WSL laptop whose key is not protected: %v", codes(wsl))
	}
	if on := judged(base + "battery=80|Charging\nencryption=on|/ on an encrypted volume (LUKS)\n"); hasCode(on, "disk-unencrypted") {
		t.Errorf("an encrypted laptop was warned: %v", codes(on))
	}
}

// A clock nobody keeps right is said, with the step that fixes it; a kept
// one or one not read says nothing.
func TestHealthSaysAClockNotKeptRight(t *testing.T) {
	base := "os=Linux\ndisk=/|1000000000|900000000\n"
	r := judged(base + "clock_sync=no|no\n")
	if !hasCode(r, "clock-not-synced") {
		t.Fatalf("NTP off: %v", codes(r))
	}
	for _, f := range r.Findings {
		if f.Code == "clock-not-synced" && (!strings.Contains(f.Detail, "NTP is off") || !strings.Contains(f.Detail, "timedatectl set-ntp true")) {
			t.Errorf("detail: %s", f.Detail)
		}
	}
	if r := judged(base + "clock_sync=no|yes\n"); !hasCode(r, "clock-not-synced") {
		t.Error("NTP on, not synchronised: no finding")
	}
	for _, facts := range []string{base + "clock_sync=yes|yes\n", base} {
		if r := judged(facts); hasCode(r, "clock-not-synced") {
			t.Errorf("%q: a finding", facts)
		}
	}
}

// A Windows PC's ACPI thermal zone is the board's own value (often fixed),
// so the text never calls it the hottest sensor.
func TestHealthTextSaysAnACPIZoneIsNotTheCPU(t *testing.T) {
	text := textHealth(HealthReport{Device: "pc", Status: "ok", Detail: "fine", OS: "windows", Temperatures: []Temperature{{Sensor: `ACPI\ThermalZone\TZ01_0`, Celsius: 30}}})
	if !strings.Contains(text, "30 °C the board's ACPI zone, not the CPU's sensor; (ACPI\\ThermalZone\\TZ01_0)") || strings.Contains(text, "hottest") {
		t.Fatalf("%s", text)
	}
}

// A Linux machine with no default route has no way to the internet: a
// critical finding whose fix restarts the service that brings its network
// up; the probes read the kernel's tables the same way.
func TestNoDefaultRouteIsCriticalWithItsFix(t *testing.T) {
	r := judged("os=Linux\nno_default_route=NetworkManager\ndisk=/|1000000000|900000000\n")
	if !r.NoDefaultRoute || r.NetworkService != "NetworkManager" || !hasCode(r, "no-default-route") || r.Status != "critical" {
		t.Fatalf("%+v", r)
	}
	for _, f := range r.Findings {
		if f.Code == "no-default-route" && !strings.HasPrefix(f.Fix, "lmice services restart NetworkManager --device box") {
			t.Errorf("fix: %s", f.Fix)
		}
	}
	if r := judged("os=Linux\ndisk=/|1000000000|900000000\n"); r.NoDefaultRoute || hasCode(r, "no-default-route") {
		t.Fatalf("a machine with its route: %+v", r)
	}
	if r := judged("os=Linux\nno_default_route=\ndisk=/|1000000000|900000000\n"); !hasCode(r, "no-default-route") || strings.Contains(r.Findings[0].Fix, "services restart") {
		t.Fatalf("without a network service: %+v", r.Findings)
	}
	route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	lo6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"
	if hasDefaultRoute(route, lo6) {
		t.Error("a LAN route and lo's unreachable IPv6 entry count as a default route")
	}
	if !hasDefaultRoute(route+"eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n", "") {
		t.Error("an IPv4 default route was not read")
	}
	if !hasDefaultRoute("", strings.Replace(lo6, " lo", " eth0", 1)) {
		t.Error("an IPv6 default route was not read")
	}
}

// A company site whose firewall a reload took away is critical, with the
// fix on the site; one whose firewall could not be read a warning; a whole
// one, and any machine that is no site, nothing. Attention raises it with
// its fix, as the head reads the site.
func TestASiteWithoutItsFirewallIsCritical(t *testing.T) {
	const base = "os=Linux\ncores=4\ndisk=/|1000000000|900000000\n"
	r := judged(base + "site=lmice0\nsite_firewall_missing=the jump INPUT -i lmice0 -j lmice-site-in\nsite_firewall_missing=the jump FORWARD -i lmice0 -j lmice-site-fwd\n")
	if r.Status != "critical" || len(r.Findings) != 1 || r.Findings[0].Code != "site-firewall-missing" ||
		!strings.Contains(r.Findings[0].Detail, "the site's firewall is missing (the jump INPUT -i lmice0 -j lmice-site-in, the jump FORWARD -i lmice0 -j lmice-site-fwd)") ||
		!strings.Contains(r.Findings[0].Fix, "on box, as its admin: sudo systemctl restart wg-quick@lmice0") {
		t.Fatalf("%+v", r.Findings)
	}
	if text := textHealth(r); !strings.Contains(text, "  site     a company site on lmice0; its firewall MISSING: the jump INPUT") {
		t.Errorf("%s", text)
	}
	raw, _ := json.Marshal(FleetHealthReport{Devices: []HealthReport{r}})
	var fleet attHealthFleet
	if err := json.Unmarshal(raw, &fleet); err != nil {
		t.Fatal(err)
	}
	items, _ := attentionHealthReportItems(fleet)
	if len(items) != 1 || items[0].Severity != "critical" || items[0].Title != "box: site firewall missing" || !strings.HasPrefix(items[0].Fix, "on box, as its admin: sudo systemctl restart wg-quick@lmice0") {
		t.Fatalf("attention: %+v", items)
	}
	r = judged(base + "site=lmice0\nsite_firewall_unread=iptables gave nothing\n")
	if r.Status != "warn" || !hasCode(r, "site-firewall-unread") || r.Findings[0].Fix == "" {
		t.Errorf("unread: %+v", r.Findings)
	}
	// What is missing wins over what could not be read.
	r = judged(base + "site=lmice0\nsite_firewall_missing=the chain lmice-site-in\nsite_firewall_unread=its nat table\n")
	if len(r.Findings) != 1 || !hasCode(r, "site-firewall-missing") {
		t.Errorf("both: %+v", r.Findings)
	}
	for _, facts := range []string{base + "site=lmice0\n", base, base + "site_firewall_missing=the chain lmice-site-in\n"} {
		if r := judged(facts); r.Status != "ok" || len(r.Findings) != 0 {
			t.Errorf("%q: %+v", facts, r.Findings)
		}
	}
}

// A Mac whose sleep the owner turned off (tweak power-lid) is worth
// knowing about with its lid closed on battery, not a thing to do.
func TestALidClosedAwakeChosenOnPurposeIsInfo(t *testing.T) {
	saved := attentionTweakNamed
	defer func() { attentionTweakNamed = saved }()
	raw, _ := json.Marshal(FleetHealthReport{Devices: []HealthReport{{Device: "mac", Status: "warn",
		Findings: []Finding{{Severity: "warn", Code: "lid-closed-awake", Detail: "the lid is closed on battery"}}}}})
	var fleet attHealthFleet
	if err := json.Unmarshal(raw, &fleet); err != nil {
		t.Fatal(err)
	}
	for _, chosen := range []bool{false, true} {
		attentionTweakNamed = func(device, name string) bool { return chosen && device == "mac" && name == "power-lid" }
		items, _ := attentionHealthReportItems(fleet)
		want := map[bool]string{false: "warn", true: "info"}[chosen]
		if len(items) != 1 || items[0].Severity != want || chosen != strings.Contains(items[0].Detail, "tweak power-lid") {
			t.Errorf("chosen %v: %+v", chosen, items)
		}
	}
}
