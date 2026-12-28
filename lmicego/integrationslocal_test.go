package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A product of a test, in a component file of its own: the reader knows
// products only as data.
const fakeComponent = `schema_version = "linuxmice.component.v1"
id = "example.fakeproduct"
display_name = "Fakeproduct"
platforms = ["linux", "macos", "windows"] # every one

[health]
kind = "command"
timeout_ms = 5000

[health.command]
executable = "/usr/bin/fakeproduct"
args = ["health", "-o", "json"]

[bridge]
command = "fakeproduct"
install_windows = "lmice tools roll fakeproduct -d {device}"
setup = "lmice tools install fakeproduct --device D"
config = [".config/fakeproduct/list.txt"]
purpose = "a product of a test"
agent = "fakeproduct health -o json, read-only"
`

// integrationsBox is a components folder with the fake product (and one of
// another platform alone) and a home that may have the program.
func integrationsBox(t *testing.T, installed bool) (dir, home string) {
	t.Helper()
	dir, home = t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(dir, "fakeproduct.toml"), []byte(fakeComponent), 0o644)
	other := strings.NewReplacer(`"linux", "macos", "windows"`, `"linux"`, "fakeproduct", "otherproduct").Replace(fakeComponent)
	os.WriteFile(filepath.Join(dir, "otherproduct.toml"), []byte(other), 0o644)
	if installed {
		bin := filepath.Join(home, ".local", "bin")
		os.MkdirAll(bin, 0o755)
		os.WriteFile(filepath.Join(bin, "fakeproduct"), []byte("#!/bin/sh\n"), 0o755)
		os.WriteFile(filepath.Join(bin, "fakeproduct.exe"), []byte("MZ"), 0o755)
	}
	return dir, home
}

func fakeHealth(t *testing.T, answer string, err error) *[]string {
	t.Helper()
	return fakeHealthAnswer(t, healthOutput{stdout: []byte(answer)}, err)
}

func fakeHealthAnswer(t *testing.T, a healthOutput, err error) *[]string {
	t.Helper()
	var asked []string
	old := integrationsHealth
	integrationsHealth = func(program string, args []string, timeout time.Duration) (healthOutput, error) {
		asked = append(asked, filepath.Base(program)+" "+strings.Join(args, " ")+" "+timeout.String())
		return a, err
	}
	t.Cleanup(func() { integrationsHealth = old })
	return &asked
}

func TestIntegrationsHereReadOnlyStdoutAsTheAnswer(t *testing.T) {
	dir, home := integrationsBox(t, true)
	// A warning on stderr beside a good answer leaves the answer as it is.
	fakeHealthAnswer(t, healthOutput{stdout: []byte(`{"detail":"1 vault(s)","findings":[]}`), stderr: "warning: old config\n"}, nil)
	if s := localIntegrations(dir, home, "pc").Integrations[0]; s.State != "active" || s.Detail != "1 vault(s)" {
		t.Fatalf("%+v", s)
	}
	// A failure: stdout's first line, then stderr, one line, at most 300
	// characters.
	long := strings.Repeat("e", 400)
	fakeHealthAnswer(t, healthOutput{stdout: []byte("partial\n"), stderr: "fatal:\n  " + long}, errors.New("exit status 1"))
	s := localIntegrations(dir, home, "pc").Integrations[0]
	if s.State != "unhealthy" || !strings.HasPrefix(s.Detail, "partial; stderr: fatal: eee") || !strings.HasSuffix(s.Detail, "...") || len(s.Detail) > len("partial; stderr: ")+healthErrShown+3 {
		t.Fatalf("%+v", s)
	}
	// An answer cut off at its limit is said, and not taken for a good one.
	fakeHealthAnswer(t, healthOutput{stdout: []byte(`{"detail":"x","findings":[`), cut: true}, nil)
	if s := localIntegrations(dir, home, "pc").Integrations[0]; s.State != "unhealthy" || !strings.Contains(s.Detail, "cut off at 64 KB") {
		t.Fatalf("%+v", s)
	}
}

// TestHealthCommandHelper is the health command the test below runs (this
// test binary again): a line on stderr, then more than healthOutMax on
// stdout.
func TestHealthCommandHelper(t *testing.T) {
	if os.Getenv("LMICE_HEALTH_HELPER") != "1" {
		t.Skip("run by TestIntegrationsHealthCapsStdoutAndKeepsStderrApart")
	}
	os.Stderr.WriteString("oops\n")
	os.Stdout.WriteString(strings.Repeat("x", 3*healthOutMax))
	helperExit(0)
}

func TestIntegrationsHealthCapsStdoutAndKeepsStderrApart(t *testing.T) {
	t.Setenv("LMICE_HEALTH_HELPER", "1")
	a, err := integrationsHealth(os.Args[0], []string{"-test.run=^TestHealthCommandHelper$"}, 30*time.Second)
	if err != nil || !a.cut || len(a.stdout) != healthOutMax || strings.Trim(string(a.stdout), "x") != "" || strings.TrimSpace(a.stderr) != "oops" {
		t.Fatalf("%v cut %v, %d bytes, stderr %q", err, a.cut, len(a.stdout), a.stderr)
	}
}

// healthGone waits a moment for the process pid to be gone (or a zombie
// left for init) and says whether it went.
func healthGone(t *testing.T, pidFile string) bool {
	t.Helper()
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the background pid: %v", err)
	}
	pid := strings.TrimSpace(string(raw))
	for range 100 {
		stat, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			return true
		}
		if _, rest, ok := strings.Cut(string(stat), ") "); ok && strings.HasPrefix(rest, "Z") {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	exec.Command("kill", "-9", pid).Run()
	return false
}

// A health command that answers and exits while something it started in
// the background still runs (and holds its stdout) is healthy, and what it
// started ends with it, as the Rust lmice's run_bounded_command killed the
// whole process group.
func TestIntegrationsHealthEndsWhatTheCommandLeftRunning(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	started := time.Now()
	a, err := integrationsHealth("/bin/sh", []string{"-c", "sleep 308 & echo $! > " + pidFile + "; echo running fine"}, 30*time.Second)
	if err != nil || a.timedOut || strings.TrimSpace(string(a.stdout)) != "running fine" {
		t.Fatalf("%v timed out %v, %q %q", err, a.timedOut, a.stdout, a.stderr)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
	if !healthGone(t, pidFile) {
		t.Error("the background sleep still runs")
	}
}

// At its timeout the whole group ends, the command and what it started.
func TestIntegrationsHealthTimeoutEndsTheWholeGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	started := time.Now()
	a, err := integrationsHealth("/bin/sh", []string{"-c", "sleep 309 & echo $! > " + pidFile + "; sleep 310"}, 300*time.Millisecond)
	if err == nil || !a.timedOut {
		t.Fatalf("%v timed out %v", err, a.timedOut)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
	if !healthGone(t, pidFile) {
		t.Error("the background sleep still runs")
	}
}

// Up to 64 KB of stderr is kept, as the Rust lmice kept.
func TestIntegrationsHealthKeeps64KBOfStderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh")
	}
	a, err := integrationsHealth("/bin/sh", []string{"-c", "head -c 70000 /dev/zero | tr '\\0' e >&2"}, 30*time.Second)
	if err != nil || len(a.stderr) != 64*1024+1 && len(a.stderr) != 64*1024 {
		t.Fatalf("%v: %d bytes of stderr", err, len(a.stderr))
	}
}

func TestFindProgramLooksBesideLmice(t *testing.T) {
	beside, home := t.TempDir(), t.TempDir()
	old := besideLmice
	t.Cleanup(func() { besideLmice = old })
	besideLmice = func() string { return beside }
	name := "lmice-test-beside-program"
	if findProgram(home, name) != "" {
		t.Fatal("found before it is there")
	}
	file := filepath.Join(beside, name+exeSuffix())
	os.WriteFile(file, []byte("#!/bin/sh\n"), 0o755)
	if got := findProgram(home, name); got != file {
		t.Fatalf("%q, want %q", got, file)
	}
}

func TestIntegrationsHereListThisPlatformsAndSayNotInstalled(t *testing.T) {
	dir, home := integrationsBox(t, false)
	asked := fakeHealth(t, "", nil)
	r := localIntegrations(dir, home, "pc")
	if r.SchemaVersion != integrationsSchema || len(r.Integrations) != 1 {
		t.Fatalf("%+v", r)
	}
	s := r.Integrations[0]
	if s.ID != "example.fakeproduct" || s.State != "not-installed" || s.Configured || s.Binary != nil || !strings.Contains(s.Hint, "fakeproduct") {
		t.Fatalf("%+v", s)
	}
	if len(*asked) != 0 {
		t.Fatalf("a product not installed was run: %v", *asked)
	}
	items, _, err := integrationItems(reportJSON(t, r))
	if err != nil || len(items) != 0 {
		t.Fatalf("not installed is no item: %v %+v", err, items)
	}
}

func TestIntegrationsHereRaiseAHealthCommandsFindings(t *testing.T) {
	dir, home := integrationsBox(t, true)
	asked := fakeHealth(t, `{"action":"health","detail":"2 vault(s), 1 closed; 2 finding(s)","findings":[
		{"code":"open","severity":"warn","subject":"/v/one","title":"the vault /v/one is open","fix":"fakeproduct lock -y"},
		{"rule":"missing","severity":"critical","key":"/v/two","title":"the vault /v/two has lost its archive","detail":"x","fix":"fakeproduct status"}],"exit":0}`, nil)
	r := localIntegrations(dir, home, "pc")
	s := r.Integrations[0]
	if s.State != "active" || s.Detail != "2 vault(s), 1 closed; 2 finding(s)" || len(s.Findings) != 2 || s.Findings[1].Code != "missing" || s.Findings[1].Subject != "/v/two" {
		t.Fatalf("%+v", s)
	}
	if strings.Join(*asked, ",") != "fakeproduct"+exeSuffix()+" health -o json 5s" {
		t.Fatalf("asked %v", *asked)
	}
	items, detail, err := integrationItems(reportJSON(t, r))
	if err != nil || len(items) != 2 || detail != "1 installed on pc, 0 not working" {
		t.Fatalf("%v %q %+v", err, detail, items)
	}
	if items[0].Severity != "warn" || items[0].Title != "pc: the vault /v/one is open" || items[0].Fix != "fakeproduct lock -y" || items[1].Severity != "critical" {
		t.Fatalf("%+v", items)
	}
	if items[0].ID == items[1].ID {
		t.Fatal("two findings share an id")
	}
}

func TestIntegrationsHereCallAFailingHealthCommandUnhealthy(t *testing.T) {
	dir, home := integrationsBox(t, true)
	fakeHealth(t, "fakeproduct: unknown command health\n", errors.New("exit status 2"))
	s := localIntegrations(dir, home, "pc").Integrations[0]
	if s.State != "unhealthy" || s.Detail != "fakeproduct: unknown command health" || !strings.HasPrefix(s.Hint, "run ") {
		t.Fatalf("%+v", s)
	}
	items, _, _ := integrationItems(reportJSON(t, localIntegrations(dir, home, "pc")))
	// A warning, not info: a desktop tool without its image stayed unseen as info.
	if len(items) != 1 || items[0].Severity != "warn" || !strings.Contains(items[0].Title, "Fakeproduct is installed but does not work") {
		t.Fatalf("%+v", items)
	}
}

func TestIntegrationHealthJSONReadsChecksAndErrorTrailer(t *testing.T) {
	raw := "{\n  \"checks\": [\n    {\"name\": \"docker\", \"ok\": true, \"detail\": \"ok\"},\n    {\"name\": \"image\", \"ok\": false, \"detail\": \"not built yet\"}\n  ],\n  \"ok\": false\n}\n{\"error\":{\"code\":\"found\",\"message\":\"1 check(s) need attention\"}}\n"
	detail, _, ok := integrationHealthJSON(raw)
	if !ok || detail != "image: not built yet" {
		t.Fatalf("checks trailer: ok=%v detail=%q", ok, detail)
	}
	trailerOnly := "{\"ok\":false}\n{\"error\":{\"code\":\"found\",\"message\":\"something failed\"}}\n"
	detail, _, ok = integrationHealthJSON(trailerOnly)
	if !ok || detail != "something failed" {
		t.Fatalf("error trailer: ok=%v detail=%q", ok, detail)
	}
}

func TestIntegrationsHereLeaveADisabledOneAlone(t *testing.T) {
	dir, home := integrationsBox(t, true)
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o755)
	os.WriteFile(filepath.Join(home, ".config", "linuxmice", "integrations.toml"), []byte("disabled = [\"fakeproduct\"]\n"), 0o644)
	asked := fakeHealth(t, `{"findings":[{"code":"x","title":"y"}]}`, nil)
	s := localIntegrations(dir, home, "pc").Integrations[0]
	if s.State != "disabled" || len(*asked) != 0 || len(s.Findings) != 0 {
		t.Fatalf("%+v %v", s, *asked)
	}
}

func TestAttentionHereReadsTheIntegrations(t *testing.T) {
	for _, s := range attentionSources("pc") {
		if s.name == "integrations" && strings.Join(s.args, " ") == "integrations" {
			return
		}
	}
	t.Fatal("Attention here does not read lmice integrations")
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func reportJSON(t *testing.T, v any) []byte {
	t.Helper()
	var b strings.Builder
	if err := cli.WriteJSON(&b, v); err != nil {
		t.Fatal(err)
	}
	return []byte(b.String())
}
