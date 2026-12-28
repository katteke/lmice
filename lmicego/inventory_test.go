package main

import (
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The tests ported from the Rust inventory (once crates/lmice/src/features/
// inventory.rs), then the JSON and text as they were, the
// runtimes view, compare with both sides and with one side unreachable,
// the reach of every kind of machine (the device's own lmice-go or the
// shell probe, a server, a Windows PC answering, locked or offline, an
// answer cut short) and the command line. The Go probe beside the shell one
// is in inventory_probe_linux_test.go.

// reportMachines gives the fleet list the machines (JSON), this device
// being "here", and a temporary HOME.
func reportMachines(t *testing.T, machines string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	useFleetList(t, `{"this_device": "here", "machines": `+machines+`}`)
	setTestHome(t, t.TempDir())
}

// sshStub is an SSH command that answers with body, a sh script; the
// script lmice sends on stdin is read and dropped.
func sshStub(t *testing.T, body string) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ssh")
	writeText(t, path, "#!/bin/sh\ncat >/dev/null\n"+body+"\n")
	os.Chmod(path, 0o700)
	return []string{path}
}

// machinesJSON is a fleet list's machines.
func machinesJSON(t *testing.T, machines ...Machine) string {
	t.Helper()
	raw, err := json.Marshal(machines)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestTheProbeOutputIsReadPerCategory(t *testing.T) {
	r := parseInventory("a", "system=debian\ntotal=1800\npackages=git|1:2.43\npackages=jq|1.7\napps=flatpak:org.signal.Signal|7.1\nservices=user:lmice-fleet.timer|\ncontainers=selfhost-ntfy|binwiederhier/ntfy:v2.11.0\nprograms=lmice|ffb4b35\nrepos=linuxmice|ffb4b35\nruntimes=node|24.22.1\nruntimes=node @~/.nvm/versions/node/v22.23.4|22.23.4\nruntimes=node @container:web|24.21.0\nnoise\n")
	if r.PackagesTotal != 1800 || r.Items["runtimes"]["node"] != "24.22.1" || r.Items["runtimes"]["node @container:web"] != "24.21.0" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(textInventory(r), "node 24.22.1") || r.Items["packages"]["git"] != "1:2.43" || r.Items["containers"]["selfhost-ntfy"] != "binwiederhier/ntfy:v2.11.0" {
		t.Fatalf("%+v\n%s", r, textInventory(r))
	}
	if !strings.HasPrefix(r.Detail, "2 packages, 1 apps") {
		t.Fatal(r.Detail)
	}
}

// A Windows PC's packaged apps (Claude, Teams, Windows Terminal) are its
// apps, each with its version and, marked packaged, its publisher; the
// probe no longer leaves out a Microsoft app or one signed outside the
// Store, only frameworks, resource packages and Windows' own.
func TestAWindowsPCsPackagedAppsAreListedWithTheirPublisher(t *testing.T) {
	r := parseInventory("pc", "system=windows\r\napps=Claude|18.35363.2.0\r\npackaged=Claude|Anthropic, PBC\r\napps=MSTeams|26304.1215.5447.8183\r\npackaged=MSTeams|Microsoft\r\napps=Microsoft.WindowsTerminal|1.25.3131.0\r\npackaged=Microsoft.WindowsTerminal|Microsoft Corporation\r\npackaged=|nobody\r\n")
	if r.Items["apps"]["Claude"] != "18.35363.2.0" || r.Items["apps"]["Microsoft.WindowsTerminal"] != "1.25.3131.0" || len(r.Items["apps"]) != 3 {
		t.Fatalf("%+v", r.Items["apps"])
	}
	if len(r.Packaged) != 3 || r.Packaged["Claude"] != "Anthropic, PBC" || r.Packaged["MSTeams"] != "Microsoft" {
		t.Fatalf("%+v", r.Packaged)
	}
	if text := textInventory(r); !strings.Contains(text, "Claude (Anthropic, PBC), MSTeams (Microsoft), Microsoft.WindowsTerminal (Microsoft Corporation)") {
		t.Errorf("%s", text)
	}
	if b, err := json.Marshal(r); err != nil || !strings.Contains(string(b), `"packaged":{"Claude":"Anthropic, PBC"`) {
		t.Errorf("%v %s", err, b)
	}
	// A Linux machine's JSON has no packaged field.
	if b, _ := json.Marshal(parseInventory("a", "system=debian\napps=flatpak:x|1\n")); strings.Contains(string(b), "packaged") {
		t.Errorf("%s", b)
	}
	for _, want := range []string{"-not $_.IsFramework", "-not $_.IsResourcePackage", "$_.SignatureKind -ne 'System'", "PublisherDisplayName", `"packaged=$($_.Name)|`} {
		if !strings.Contains(inventoryWindowsProbe, want) {
			t.Errorf("inventory.ps1 lacks %q", want)
		}
	}
	if strings.Contains(inventoryWindowsProbe, "-notlike 'Microsoft.*'") {
		t.Error("inventory.ps1 still leaves out Microsoft's packaged apps")
	}
}

// A VPS read as "debian" and "0 programs" where describe saw Ubuntu and
// /usr/local.
func TestTheDistributionIsNamedAndHandMadeUsrLocalProgramsCount(t *testing.T) {
	r := parseInventory("vps", "os=Ubuntu 24.04.3 LTS\nsystem=debian\ntotal=660\nprograms=/usr/local/bin/codex|\n")
	if r.System != "debian" || r.OS != "Ubuntu 24.04.3 LTS" || !strings.HasPrefix(textInventory(r), "vps (Ubuntu 24.04.3 LTS, 660 packages in all)") {
		t.Fatalf("%+v", r)
	}
	if _, ok := r.Items["programs"]["/usr/local/bin/codex"]; !ok {
		t.Fatal(r.Items)
	}
	if older := parseInventory("old", "system=debian\ntotal=1\n"); !strings.HasPrefix(textInventory(older), "old (debian, 1 packages in all)") {
		t.Fatal(textInventory(older))
	}
	// The probe names the distribution and reads /usr/local by its age.
	if runtime.GOOS != "windows" {
		head := strings.Join(strings.Split(inventoryShellProbe, "\n")[:5], "\n")
		out, _ := exec.Command("sh", "-c", head).Output()
		if _, err := os.Stat("/etc/os-release"); err == nil {
			found := false
			for _, line := range strings.Split(string(out), "\n") {
				found = found || len(line) > 3 && strings.HasPrefix(line, "os=")
			}
			if !found {
				t.Fatalf("%q", out)
			}
		}
	}
	if !strings.Contains(inventoryShellProbe, "/usr/local/bin/* /usr/local/sbin/*") || !strings.Contains(inventoryShellProbe, "/etc/machine-id") {
		t.Fatal("the probe no longer reads /usr/local by its age")
	}
}

func TestComparisonsCountWhatIsSharedAndWhatIsMissing(t *testing.T) {
	a := parseInventory("a", "packages=git|1\npackages=jq|1\npackages=nginx|1\nrepos=x|\n")
	b := parseInventory("b", "packages=git|2\npackages=jq|1\nrepos=x|\nrepos=y|\n")
	c := compareInventories(a, b)
	packages := c.Categories[0]
	if packages.Both != 2 || strings.Join(packages.OnlyA, ",") != "nginx" || packages.AlikePct != 67 || packages.BHasOfAPct != 67 {
		t.Fatalf("%+v", packages)
	}
	if len(packages.VersionsDiffer) != 1 || packages.VersionsDiffer[0] != [3]string{"git", "1", "2"} {
		t.Fatalf("%+v", packages.VersionsDiffer)
	}
	// a has 4 items, b has 4, 3 shared: 3 of 5 distinct are shared.
	if c.AlikePct != 60 || c.BHasOfAPct != 75 || c.AHasOfBPct != 75 {
		t.Fatalf("%+v", c)
	}
	// Nothing on either side is 100% alike; a version only one side knows
	// is no difference.
	empty := compareInventories(parseInventory("a", ""), parseInventory("b", "runtimes=node|\n"))
	if empty.Categories[0].AlikePct != 100 || empty.Categories[6].BHasOfAPct != 100 || empty.Categories[6].AlikePct != 0 || len(empty.Categories[6].VersionsDiffer) != 0 {
		t.Fatalf("%+v", empty.Categories)
	}
}

// A program the other device lists is there when this one has it on its
// login PATH: rustup's cargo in ~/.cargo/bin and a distribution's mise
// were once counted as misses. One it has nowhere stays a miss, and so
// does one named by a full path it does not have there.
func TestAProgramOnTheLoginPathIsThere(t *testing.T) {
	a := parseInventory("a", "programs=cargo|\nprograms=rustc|\nprograms=mise|\nprograms=cargo-sometool|\nprograms=/usr/local/bin/age|\nprograms=tool|abc\nonpath=lock\n")
	b := parseInventory("b", "programs=tool|abc\nprograms=lock|\nonpath=cargo\nonpath=rustc\nonpath=mise\nonpath=age\nonpath=tool\n")
	if !b.OnPath["mise"] || len(b.Items["programs"]) != 2 {
		t.Fatalf("%+v", b)
	}
	c := compareInventories(a, b)
	programs := c.Categories[4]
	if programs.Category != "programs" || strings.Join(programs.OnlyA, ",") != "/usr/local/bin/age,cargo-sometool" || len(programs.OnlyB) != 0 || programs.Both != 5 {
		t.Fatalf("%+v", programs)
	}
	// Reports read without it (an older probe) compare as before.
	old := compareInventories(parseInventory("a", "programs=cargo|\n"), parseInventory("b", ""))
	if strings.Join(old.Categories[4].OnlyA, ",") != "cargo" {
		t.Fatalf("%+v", old.Categories[4])
	}
	// The report's JSON leaves the list out.
	if raw, _ := json.Marshal(b); strings.Contains(string(raw), "onpath") || strings.Contains(string(raw), "on_path") || strings.Contains(string(raw), "OnPath") {
		t.Fatal(string(raw))
	}
}

// Lines read as lmice read them: \r\n line ends, a name too long or empty,
// a later line for the same name wins, spaces around a name and version.
func TestTheFactsAreReadAsBefore(t *testing.T) {
	long := strings.Repeat("x", 201)
	r := parseInventory("a", "packages= git | 1 \r\npackages="+long+"|1\npackages=|2\npackages=jq|1\npackages=jq|2\nwhat=ever|1\ntotal=lots\nos= Mint \n")
	if len(r.Items["packages"]) != 2 || r.Items["packages"]["git"] != "1" || r.Items["packages"]["jq"] != "2" || r.PackagesTotal != 0 || r.OS != "Mint" {
		t.Fatalf("%+v", r)
	}
	if len(r.Items) != 7 || r.Detail != "2 packages, 0 apps, 0 services, 0 containers, 0 programs, 0 repos, 0 runtimes" {
		t.Fatalf("%+v", r)
	}
}

func TestTheInventoryJSONIsWrittenAsBefore(t *testing.T) {
	var b strings.Builder
	cli.WriteJSON(&b, parseInventory("sparebox", "os=Linux Mint 22.3\nsystem=debian\ntotal=2\npackages=git|1\nruntimes=node|24.1.0\n"))
	want := `{
  "schema_version": "linuxmice.inventory.v1",
  "device": "sparebox",
  "status": "ok",
  "detail": "1 packages, 0 apps, 0 services, 0 containers, 0 programs, 0 repos, 1 runtimes",
  "system": "debian",
  "os": "Linux Mint 22.3",
  "packages_total": 2,
  "items": {
    "apps": {},
    "containers": {},
    "packages": {
      "git": "1"
    },
    "programs": {},
    "repos": {},
    "runtimes": {
      "node": "24.1.0"
    },
    "services": {}
  }
}
`
	if b.String() != want {
		t.Fatalf("%s", b.String())
	}
	b.Reset()
	cli.WriteJSON(&b, InventoryReport{Schema: inventorySchema, Device: "pc", Status: "offline", Detail: "pc: DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)", Items: map[string]map[string]string{}})
	if want := "{\n  \"schema_version\": \"linuxmice.inventory.v1\",\n  \"device\": \"pc\",\n  \"status\": \"offline\",\n  \"detail\": \"pc: DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)\",\n  \"system\": \"\",\n  \"os\": \"\",\n  \"packages_total\": 0,\n  \"items\": {}\n}\n"; b.String() != want {
		t.Fatalf("%s", b.String())
	}
	b.Reset()
	c := compareInventories(parseInventory("a", "packages=git|1\n"), parseInventory("b", "packages=git|2\npackages=jq|1\n"))
	cli.WriteJSON(&b, c)
	var back map[string]any
	if err := json.Unmarshal([]byte(b.String()), &back); err != nil {
		t.Fatal(err)
	}
	keys := []string{`"schema_version"`, `"a"`, `"b"`, `"alike_pct"`, `"b_has_of_a_pct"`, `"a_has_of_b_pct"`, `"categories"`, `"category"`, `"a_count"`, `"b_count"`, `"both"`, `"alike_pct"`, `"b_has_of_a_pct"`, `"only_a"`, `"only_b"`, `"versions_differ"`, `"detail"`}
	at := 0
	for _, key := range keys {
		i := strings.Index(b.String()[at:], key)
		if i < 0 {
			t.Fatalf("%s out of order in\n%s", key, b.String())
		}
		at += i
	}
	if !strings.Contains(b.String(), "\"only_a\": [],\n      \"only_b\": [\n        \"jq\"\n      ],\n      \"versions_differ\": [\n        [\n          \"git\",\n          \"1\",\n          \"2\"\n        ]\n      ]") {
		t.Fatalf("%s", b.String())
	}
}

func TestTheInventoryTextIsWrittenAsBefore(t *testing.T) {
	facts := "system=debian\ntotal=9\nruntimes=node|24.1.0\nruntimes=bun|\n"
	for i := range 14 {
		facts += "packages=p" + string(rune('a'+i)) + "|1\n"
	}
	r := parseInventory("box", facts)
	want := "box (debian, 9 packages in all): 14 packages, 0 apps, 0 services, 0 containers, 0 programs, 0 repos, 2 runtimes\n" +
		"  packages    pa, pb, pc, pd, pe, pf, pg, ph, pi, pj, pk, pl (+2 more)\n" +
		"  runtimes    bun, node 24.1.0"
	if got := textInventory(r); got != want {
		t.Fatalf("%q", got)
	}
	off := InventoryReport{Device: "laptop", Status: "offline", Detail: "laptop is offline (Tailscale; last seen 2026-10-06)"}
	if got := textFleetInventory(FleetInventory{Devices: []InventoryReport{off, r}}); got != "laptop: offline - laptop is offline (Tailscale; last seen 2026-10-06)\n\n"+want {
		t.Fatalf("%q", got)
	}
	runtimes := FleetInventory{Devices: []InventoryReport{
		{Device: "box", Status: "ok", Detail: "2 runtime(s)", Items: map[string]map[string]string{"runtimes": {"node": "24.1.0", "chromium @~/.cache/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-linux64": "156.0.8078.4"}}},
		{Device: "empty", Status: "ok", Detail: "0 runtime(s)", Items: map[string]map[string]string{"runtimes": {}}},
		off,
	}}
	if got := textRuntimes(runtimes); got != "box (2 runtime(s))\n"+
		"  chromium @~/.cache/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-linux64 156.0.8078.4\n"+
		"  node                                                 24.1.0\n"+
		"empty (0 runtime(s))\n  none found\n"+
		"laptop: offline - laptop is offline (Tailscale; last seen 2026-10-06)" {
		t.Fatalf("%q", got)
	}
	var a, b strings.Builder
	for i := range 17 {
		a.WriteString("packages=only" + string(rune('a'+i)) + "|1\n")
	}
	for i := range 9 {
		a.WriteString("repos=r" + string(rune('a'+i)) + "|1\n")
		b.WriteString("repos=r" + string(rune('a'+i)) + "|2\n")
	}
	c := compareInventories(parseInventory("homeserver", a.String()), parseInventory("sparebox", b.String()))
	lines := strings.Split(textInventoryComparison(c), "\n")
	if lines[0] != "homeserver and sparebox are 35% alike; sparebox has 35% of what homeserver has, homeserver has 100% of sparebox's" ||
		lines[1] != "              homeserver sparebox  both  alike b has a  lmice  hand  sign-in workbench no miss unknown" ||
		lines[2] != "  packages       17     0     0     0%      0%     17     0        0         0       0       0" ||
		lines[3] != "  apps            0     0     0   100%    100%      0     0        0         0       0       0" ||
		lines[9] != "  only on homeserver (packages): onlya, onlyb, onlyc, onlyd, onlye, onlyf, onlyg, onlyh, onlyi, onlyj, onlyk, onlyl, onlym, onlyn, onlyo (+2 more)" ||
		lines[10] != "  other versions (repos, 9): ra 1 vs 2, rb 1 vs 2, rc 1 vs 2, rd 1 vs 2, re 1 vs 2, rf 1 vs 2, rg 1 vs 2, rh 1 vs 2" ||
		lines[11] != "  lmice's miss (packages, 17): onlya, onlyb, onlyc, onlyd, onlye, onlyf, onlyg, onlyh, onlyi, onlyj, onlyk, onlyl, onlym, onlyn, onlyo, onlyp, onlyq" ||
		!strings.HasPrefix(lines[12], "  move: the move from homeserver to sparebox fails: 17 lmice miss(es), 0 unknown; 0 by hand") || len(lines) != 13 {
		t.Fatalf("%q", lines)
	}
}

// Each kind of machine is reached as lmice reached it, and what fails says
// how, in lmice's words, as a report, never an error.
func TestEveryKindOfMachineIsReadAsBefore(t *testing.T) {
	reportMachines(t, "[]")
	answer := func(m Machine) (string, string, string) {
		t.Helper()
		return reportAnswer(m, "here", inventoryProbe())
	}
	start := time.Now()
	if _, status, detail := answer(Machine{ID: "laptop", Kind: "device", SSH: []string{"sleep", "30"}, Offline: "laptop is offline (Tailscale; last seen 2026-10-06)"}); status != "offline" || detail != "laptop is offline (Tailscale; last seen 2026-10-06)" {
		t.Error(status, detail)
	}
	if _, status, detail := answer(Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{"sleep", "30"}, Offline: "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"}); status != "offline" || detail != "pc: DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)" {
		t.Error(status, detail)
	}
	if time.Since(start) > time.Second {
		t.Fatal("an offline machine was tried")
	}
	// A device: what it printed on stdout; 255 or nothing at all is
	// offline with SSH's first line; an answer cut short is an error.
	for _, c := range []struct{ body, status, detail, answer string }{
		{"echo 'system=debian'; echo 'a warning' >&2", "", "", "system=debian\n"},
		{"echo 'ssh: connect to host sparebox port 22: No route to host' >&2; echo second >&2; exit 255", "offline", "ssh: connect to host sparebox port 22: No route to host", ""},
		{"exit 255", "offline", "no answer", ""},
		{"echo '** WARNING: connection is not using a post-quantum key exchange algorithm.' >&2; echo 'sh: 1: oops' >&2", "offline", "sh: 1: oops", ""},
		{"yes 'packages=git|1' | head -c 3000000", "error", "lmice truncated remote command output at its safety limit.", ""},
	} {
		got, status, detail := answer(Machine{ID: "sparebox", Kind: "device", SSH: sshStub(t, c.body)})
		if got != c.answer || status != c.status || detail != c.detail {
			t.Errorf("%s: %q %q %q", c.body, got, status, detail)
		}
	}
	// A server: stdout and stderr; a failure is offline with all it said.
	if got, status, _ := answer(Machine{ID: "vps", Kind: "server", SSH: sshStub(t, "echo 'system=debian'; echo 'dpkg: warning' >&2")}); status != "" || got != "system=debian\ndpkg: warning\n" {
		t.Errorf("%q %q", got, status)
	}
	if _, status, detail := answer(Machine{ID: "vps", Kind: "server", SSH: sshStub(t, "echo 'ssh: Could not resolve hostname vps-admin' >&2; exit 255")}); status != "offline" || detail != "ssh: Could not resolve hostname vps-admin" {
		t.Error(status, detail)
	}
	// A Windows PC: its PowerShell on stdin; \r\n line ends; locked or 255
	// is offline.
	_, input := windowsCommand(inventoryWindowsProbe)
	piped := filepath.Join(t.TempDir(), "stdin")
	pc := filepath.Join(t.TempDir(), "ssh")
	writeText(t, pc, `#!/bin/sh
cat >'`+piped+`'
[ "$1 $2 $7 $8 $9" = "powershell -NoProfile Text -Command -" ] || exit 9
printf 'system=windows\r\npackages=Steam|2.10.91.91\r\n'`)
	os.Chmod(pc, 0o700)
	if got, status, _ := answer(Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{pc}}); status != "" || got != "system=windows\npackages=Steam|2.10.91.91\n" {
		t.Errorf("%q %q", got, status)
	}
	if raw, _ := os.ReadFile(piped); string(raw) != input {
		t.Errorf("stdin: %.80q", raw)
	}
	if _, status, detail := answer(Machine{ID: "pc", Kind: "device", Windows: true, SSH: sshStub(t, `printf '\r\nlocked: LinuxMice access is off\r\n'`)}); status != "offline" || detail != "pc is locked (lmice access off); unlock it: lmice windows ssh on --device pc" {
		t.Error(status, detail)
	}
	if _, status, detail := answer(Machine{ID: "pc", Kind: "device", Windows: true, SSH: sshStub(t, `printf 'ssh: connect to host pc port 22: Connection refused\r\n' >&2; exit 255`)}); status != "offline" || detail != "pc: ssh: connect to host pc port 22: Connection refused" {
		t.Error(status, detail)
	}
	// An answer cut short by its time limit is an error, not a short list.
	slow := reportProbe{remote: "true", timeout: 300 * time.Millisecond}
	if _, status, detail := reportAnswer(Machine{ID: "sparebox", Kind: "device", SSH: sshStub(t, "echo 'packages=git|1'; sleep 5")}, "here", slow); status != "error" || detail != "lmice stopped the remote command after its time limit." {
		t.Error(status, detail)
	}
}

// A fleet device is asked over SSH; `env HOME=DIR` stands in for SSH, so
// the remote script runs with a home that has no lmice-go, one older than
// the probe, and one that has it.
func TestInventoryAsksTheDevicesLmiceGoWhereItCanAndTheShellProbeElsewhere(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	dir := t.TempDir()
	mkdir(t, filepath.Join(dir, ".local/bin"))
	box := Machine{ID: "box", Kind: "device", SSH: []string{"env", "HOME=" + dir, "PATH=/usr/bin:/bin"}}
	// The shell probe: its first lines name the distribution, then it reads
	// this machine's packages and the rest; only that it answered matters.
	if got, status, _ := reportAnswer(box, "here", inventoryProbe()); status != "" || !strings.Contains(got, "\nrepos=") && !strings.Contains(got, "programs=") && !strings.Contains(got, "services=") {
		t.Fatalf("the shell probe did not answer: %q %s", firstLine(got), status)
	}
	fake := filepath.Join(dir, ".local/bin/lmice-go")
	writeText(t, fake, "#!/bin/sh\necho 'usage: lmice-go probe health|space|services|ports' >&2\nexit 2\n")
	os.Chmod(fake, 0o700)
	if got, _, _ := reportAnswer(box, "here", reportProbe{remote: inventoryRemoteScript(), timeout: time.Minute}); strings.Contains(got, "lmice-go probe") || !strings.Contains(got, "\nonpath=") {
		t.Fatalf("an older lmice-go: %q", firstLine(got))
	}
	writeText(t, fake, "#!/bin/sh\n[ \"$*\" = 'probe inventory' ] || exit 9\necho 'system=fake'\necho 'packages=only|1'\n")
	if got, status, _ := reportAnswer(box, "here", inventoryProbe()); status != "" || got != "system=fake\npackages=only|1\n" {
		t.Fatalf("the Go probe's answer: %q", got)
	}
}

// The probes only read, and the remote script is sh.
func TestTheInventoryProbesOnlyRead(t *testing.T) {
	for name, script := range map[string]string{"shell": inventoryShellProbe, "remote": inventoryRemoteScript(), "powershell": inventoryWindowsProbe} {
		for _, word := range []string{"mv ", "kill", "tee ", ">> ", "chmod", "chown", "apt-get", "apt install", "Remove-", "Set-", "Stop-", "Restart-", "New-Item", "docker rm", "docker stop", "docker start", "systemctl start", "systemctl stop", "systemctl restart", "enable --now"} {
			if strings.Contains(script, word) {
				t.Errorf("the %s probe contains %q", name, word)
			}
		}
	}
	// The only files it writes are its own temporary ones (mktemp), which it
	// removes itself.
	for _, target := range regexp.MustCompile(`[0-9]*>&?\s*[^\s;|)]*`).FindAllString(inventoryShellProbe, -1) {
		switch strings.Join(strings.Fields(target), "") {
		case ">/dev/null", "2>/dev/null", "2>&1", `>"$t"`, `>"$t.v"`, ">1":
		default:
			t.Errorf("the shell probe writes to %q", target)
		}
	}
	if len(regexp.MustCompile(`(^|[\s;&|])rm\s`).FindAllString(inventoryShellProbe, -1)) != 2 || !strings.Contains(inventoryShellProbe, `rm -f "$t" "$t.v"`) || !strings.Contains(inventoryShellProbe, `t=$(mktemp "${TMPDIR:-/tmp}/lmice-inv.XXXXXX")`) || strings.Contains(inventoryShellProbe, "$$") {
		t.Error("the shell probe removes something besides its own files")
	}
	if runtime.GOOS != "windows" {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(shellBlock(inventoryRemoteScript()))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
	}
}

// lmice inventory reads this device, the ones -d names or with --fleet
// every fleet device, as lmice's clap took its words: anything else is a
// usage error (exit 2), an unknown name an error with the names there are
// (exit 1); an unreachable device is a report.
func TestInventoryReadsItsWordsAsBefore(t *testing.T) {
	box := Machine{ID: "box", Kind: "device", SSH: sshStub(t, "printf 'system=debian\\ntotal=3\\npackages=git|1\\nruntimes=node|24.1.0\\nrepos=x|\\n'")}
	sparebox := Machine{ID: "sparebox", Kind: "device", SSH: sshStub(t, "printf 'system=debian\\ntotal=4\\npackages=git|2\\npackages=jq|1\\nruntimes=node|22.1.0\\n'")}
	laptop := Machine{ID: "laptop", Kind: "device", SSH: []string{"false"}, Offline: "laptop is offline (Tailscale; last seen 2026-10-06)"}
	vps := Machine{ID: "vps", Kind: "server", SSH: sshStub(t, "printf 'system=debian\\nruntimes=python3|3.12.3\\n'")}
	reportMachines(t, machinesJSON(t, box, sparebox, laptop, vps))
	for _, args := range [][]string{{"inventory", "extra"}, {"inventory", "compare", "box"}, {"inventory", "compare", "box", "sparebox", "vps"}, {"inventory", "compare", "box", "-x"}, {"inventory", "runtimes", "extra"}, {"inventory", "--price", "1"}, {"inventory", "-d"}} {
		if err := run(args, new(strings.Builder)); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := run([]string{"inventory", "-d", "nosuch"}, new(strings.Builder)); cli.ExitCode(err) != 1 || err.Error() != `no machine called "nosuch"; lmice knows: box, laptop, sparebox, vps` {
		t.Fatal(err)
	}
	jsonOf := func(args ...string) map[string]any {
		t.Helper()
		var out strings.Builder
		if err := run(append(args, "-o", "json"), &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var answer map[string]any
		if err := json.Unmarshal([]byte(out.String()), &answer); err != nil {
			t.Fatalf("%v: %v %s", args, err, out.String())
		}
		return answer
	}
	textOf := func(args ...string) string {
		t.Helper()
		var out strings.Builder
		if err := run(args, &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	devices := func(answer map[string]any) string {
		var names []string
		for _, d := range answer["devices"].([]any) {
			names = append(names, d.(map[string]any)["device"].(string))
		}
		return strings.Join(names, " ")
	}
	if one := jsonOf("inventory", "-d", "box"); one["device"] != "box" || one["packages_total"] != 3.0 {
		t.Fatal(one)
	}
	if got := textOf("inventory", "-d", "laptop"); got != "laptop: offline - laptop is offline (Tailscale; last seen 2026-10-06)\n" {
		t.Fatalf("%q", got)
	}
	// --fleet is every fleet device, not the servers, whatever -d says.
	if got := devices(jsonOf("inventory", "--fleet", "-d", "vps")); got != "box sparebox laptop" {
		t.Fatal(got)
	}
	if got := devices(jsonOf("inventory", "-d", "vps", "-d", "box")); got != "vps box" {
		t.Fatal(got)
	}
	// runtimes: the servers too with --fleet, only the runtimes.
	rt := jsonOf("inventory", "runtimes", "--fleet")
	if got := devices(rt); got != "box sparebox laptop vps" {
		t.Fatal(got)
	}
	first := rt["devices"].([]any)[0].(map[string]any)
	if items := first["items"].(map[string]any); len(items) != 1 || first["detail"] != "1 runtime(s)" || items["runtimes"].(map[string]any)["node"] != "24.1.0" {
		t.Fatal(first)
	}
	if off := rt["devices"].([]any)[2].(map[string]any); off["detail"] != "laptop is offline (Tailscale; last seen 2026-10-06)" || len(off["items"].(map[string]any)) != 0 {
		t.Fatal(off)
	}
	if got := textOf("inventory", "runtimes", "-d", "vps"); got != "vps (1 runtime(s))\n  python3                                              3.12.3\n" {
		t.Fatalf("%q", got)
	}
	// compare: both sides read at once; one that cannot be read is an error.
	c := jsonOf("inventory", "compare", "box", "sparebox")
	if c["a"] != "box" || c["b"] != "sparebox" || c["detail"] != "box and sparebox are 50% alike; sparebox has 67% of what box has, box has 67% of sparebox's" {
		t.Fatal(c)
	}
	if err := run([]string{"inventory", "compare", "box", "laptop"}, new(strings.Builder)); cli.ExitCode(err) != 1 || err.Error() != "laptop: offline (laptop is offline (Tailscale; last seen 2026-10-06))" {
		t.Fatal(err)
	}
	if err := run([]string{"inventory", "compare", "laptop", "nosuch"}, new(strings.Builder)); cli.ExitCode(err) != 1 || !strings.HasPrefix(err.Error(), `no machine called "nosuch"`) {
		t.Fatal(err)
	}
	var help strings.Builder
	if err := run([]string{"inventory", "compare", "--help"}, &help); err != nil || !strings.Contains(help.String(), "  compare A B ") || !strings.Contains(help.String(), "  -d, --device D ") || !strings.HasPrefix(help.String(), "lmice inventory compare:\n") {
		t.Fatalf("%v %s", err, help.String())
	}
}

// lmice eol judges what inventory runtimes lists, read in this process.
func TestEOLReadsTheRuntimesInThisProcess(t *testing.T) {
	box := Machine{ID: "box", Kind: "device", SSH: sshStub(t, "printf 'system=debian\\npackages=git|1\\nruntimes=node|24.1.0\\nruntimes=node @/usr|18.19.1\\n'")}
	reportMachines(t, machinesJSON(t, box))
	inv, err := inventoryRuntimes(cli.Options{Devices: []string{"box"}})
	if err != nil || len(inv.Devices) != 1 {
		t.Fatal(err, inv)
	}
	report := judge(inv, func(string) []Cycle { return nil }, time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC))
	if d := report.Devices[0]; d.Device != "box" || len(d.Runtimes) != 2 || d.Runtimes[1].Where != "/usr" {
		t.Fatalf("%+v", report)
	}
	if err := run([]string{"eol", "-d", "nosuch"}, new(strings.Builder)); cli.ExitCode(err) != 1 {
		t.Fatal(err)
	}
}

// Runtimes are compared as a rebuild brings them back: nvm's and mise's
// copies of a runtime are one item with their versions, whichever manager
// holds them; a browser a tool downloaded, a runtime bundled with an agent
// CLI and a copy lmice moved aside are not counted, each named with why.
// A spare rebuilt from a source device came out 35% alike on these alone.
func TestRuntimesKeptByOtherToolsAreNotCounted(t *testing.T) {
	a := parseInventory("source", strings.Join([]string{
		"runtimes=node|24.22.1",
		"runtimes=node @~/.nvm/versions/node/v24.22.1|24.22.1",
		"runtimes=node @~/.local/share/mise/installs/node/24.23.0|24.23.0",
		"runtimes=python3 @~/.local/share/mise/installs/python/3.11.16|3.11.16",
		"runtimes=python3 @~/.local/share/mise/installs/python/3.11.18|3.11.18",
		"runtimes=chromium @~/.cache/ms-playwright/chromium-1234/chrome-linux64|150.0.1",
		"runtimes=node @~/.local/share/coder-agent/versions/2026.10.22|22.1.0",
		"runtimes=node @~/.local/share/linuxmice/retired/coder-agent/2026.07.23|20.1.0",
		"runtimes=electron @/opt/Chat|42.1.0",
		"runtimes=node @container:web|22.0.0",
	}, "\n"))
	b := parseInventory("spare", strings.Join([]string{
		"runtimes=node|24.23.0",
		"runtimes=node @~/.local/share/mise/installs/node/24.23.0|24.23.0",
		"runtimes=python3 @~/.local/share/mise/installs/python/3.11.18|3.11.18",
		"runtimes=python3 @~/.local/share/mise/installs/python/3.11.16|3.11.16",
		"runtimes=electron @/opt/Chat|42.1.0",
	}, "\n"))
	d := compareInventories(a, b).Categories[6]
	if d.Category != "runtimes" || d.ACount != 5 || d.BCount != 4 || d.Both != 4 || strings.Join(d.OnlyA, ",") != "node @container:web" {
		t.Fatalf("%+v", d)
	}
	want := [][3]string{{"node", "24.22.1", "24.23.0"}, {"node (version manager)", "24.22.1, 24.23.0", "24.23.0"}}
	if fmt.Sprint(d.VersionsDiffer) != fmt.Sprint(want) {
		t.Fatalf("versions: %+v", d.VersionsDiffer)
	}
	if len(d.LeftOut) != 3 || !strings.HasPrefix(d.LeftOut[0], "source: chromium @~/.cache/ms-playwright/chromium-1234/chrome-linux64: a browser build a tool downloaded") ||
		!strings.Contains(d.LeftOut[1], "coder-agent/versions/2026.10.22: bundled with a program") ||
		!strings.Contains(d.LeftOut[2], "retired/coder-agent/2026.07.23: in a folder lmice moved aside") {
		t.Fatalf("left out: %q", d.LeftOut)
	}
	if text := textInventoryComparison(compareInventories(a, b)); !strings.Contains(text, "  not counted (runtimes, 3): source: chromium @") {
		t.Fatalf("%s", text)
	}
}
