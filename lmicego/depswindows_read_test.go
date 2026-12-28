package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// depsCanonical is a deps answer as the two readers are compared: the Go
// reader's probe=go line out, every path with one kind of separator
// (PowerShell for Linux keeps the script's backslashes in the paths it
// composes), and each source's packages in byte order (Sort-Object sorts by
// the culture's rules; parseDeps reads them in any order).
func depsCanonical(answer string) string {
	var out, run []string
	flush := func() {
		sort.Strings(run)
		out, run = append(out, run...), nil
	}
	for _, line := range strings.Split(strings.TrimSpace(strings.ReplaceAll(answer, `\`, "/")), "\n") {
		switch {
		case line == "probe=go":
		case strings.HasPrefix(line, "p="):
			run = append(run, line)
		default:
			flush()
			out = append(out, line)
		}
	}
	flush()
	return strings.Join(out, "\n")
}

// The fixture of the script's own test, and more for the walk: a package
// 24 folders deep (read) and one 25 deep (not, as -Depth 24), a hidden
// folder (left out by both without -Force), a folder that cannot be read
// (skipped silently) and a scoped package's inner node_modules.
func depsReaderFixture(t *testing.T) (dir string, env []string) {
	t.Helper()
	dir, env = windowsDepsFixture(t)
	write := func(rel, text string) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	nm := "nodeglobal/node_modules/"
	deep := func(levels int, name string) string {
		// node_modules/x/node_modules/x/... so the last folder is a package.
		parts := []string{}
		for len(parts) < levels-2 {
			parts = append(parts, "d")
		}
		return nm + strings.Join(parts, "/") + "/node_modules/" + name + "/package.json"
	}
	write(deep(24, "deep24"), "{\n  \"version\": \"24.0.0\"\n}\n")
	write(deep(25, "deep25"), "{\n  \"version\": \"25.0.0\"\n}\n")
	write(nm+".hidden/node_modules/h/package.json", "{\n  \"version\": \"0.0.1\"\n}\n")
	write(nm+"@scope/pkg/node_modules/inner/package.json", "\xef\xbb\xbf{\r\n  \"version\": \"4.5.6\"\r\n}\r\n")
	write(nm+"locked/node_modules/l/package.json", "{\n  \"version\": \"7.7.7\"\n}\n")
	locked := filepath.Join(dir, nm, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	write("local/mise/installs/node/22.1.0/node_modules/corepack/package.json", "{\n  \"version\": \"0.30.0\"\n}\n")
	write("local/lmice/lmice.exe", "MZ")
	write("local/lmice/lmice.exe.old", "MZ")
	return dir, env
}

// lmice.exe's Go reader and deps-probe.ps1 give the same answer on the
// same PC, so the fallback and lmice.exe never disagree about what is there.
func TestTheGoDepsReaderAnswersAsTheScript(t *testing.T) {
	pwsh := pwshForTests(t)
	dir, env := depsReaderFixture(t)
	probe := filepath.Join(dir, "deps-probe.ps1")
	if err := os.WriteFile(probe, []byte(depsWindowsProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := pwshQuiet(t, exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", probe))
	cmd.Env = env
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	facts := depsWindowsFacts()
	if facts[0] != "probe=go" {
		t.Fatalf("the Go reader does not say it answered: %q", facts[0])
	}
	got, want := depsCanonical(strings.Join(facts, "\n")), depsCanonical(string(raw))
	if got != want {
		t.Fatalf("the Go reader and the script differ:\n--- go\n%s\n--- script\n%s", got, want)
	}
	for _, line := range []string{"p=deep24|24.0.0", "p=inner|4.5.6", "p=corepack|0.30.0", "source=go-binary|"} {
		if !strings.Contains(got, line) {
			t.Errorf("neither read %q:\n%s", line, got)
		}
	}
	never := []string{"deep25", "p=h|", "SECRET", "lmice.exe.old"}
	if os.Geteuid() != 0 {
		// root reads a folder whatever its mode.
		never = append(never, "p=l|")
	}
	for _, line := range never {
		if strings.Contains(got, line) {
			t.Errorf("both read %q:\n%s", line, got)
		}
	}
}

// probe deps is lmice.exe's: refused elsewhere (a usage error, exit 2),
// and on a PC the answer whole, ending done=ok; a probe an older lmice.exe
// does not know prints nothing on stdout and exits 2, which is what sends
// the remote line to the PowerShell fallback.
func TestProbeDepsIsLmiceExes(t *testing.T) {
	_, env := depsReaderFixture(t)
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	var out bytes.Buffer
	if err := run([]string{"probe", "deps"}, &out); cli.ExitCode(err) != 2 || out.Len() != 0 {
		t.Fatalf("outside Windows: %v %q", err, out.String())
	}
	old := platform.NativeWindows
	platform.NativeWindows = true
	t.Cleanup(func() { platform.NativeWindows = old })
	if err := run([]string{"probe", "deps"}, &out); err != nil || !strings.HasPrefix(out.String(), "probe=go\nuser=alex\n") || !strings.HasSuffix(out.String(), "done=ok\n") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	out.Reset()
	if err := run([]string{"probe", "deps", "-o", "json"}, &out); err != nil || !strings.Contains(out.String(), `"probe": "go"`) {
		t.Fatalf("%v\n%s", err, out.String())
	}
	out.Reset()
	if err := run([]string{"probe", "deps-of-a-newer-release"}, &out); cli.ExitCode(err) != 2 || out.Len() != 0 {
		t.Fatalf("an unknown probe: %v %q", err, out.String())
	}
}

// The remote line: lmice.exe first, PowerShell's stdin reader after ||, in
// one login, with nothing cmd.exe or PowerShell (as the default shell)
// would read otherwise inside its quotes. The folders are tried with &, not
// "A || B && C", which cmd reads as A || (B && C): with lmice.exe in
// USERPROFILE\.lmice that line ran nothing and the read came back empty.
func TestDepsRemoteLineTriesLmiceExeFirst(t *testing.T) {
	argv, _ := exeFirstCommand("deps", depsWindowsProbe)
	line := argv[3]
	if strings.Join(argv[:3], " ") != "cmd /d /c" || !strings.HasPrefix(line, `"cd /d %LOCALAPPDATA%\lmice 2>nul & cd /d %USERPROFILE%\.lmice 2>nul & .\lmice.exe probe deps || `) || strings.Contains(line, "&&") || !strings.HasSuffix(line, strings.Join(powershellArgv(), " ")+`"`) {
		t.Fatalf("%q", argv)
	}
	if strings.Count(line, `"`) != 2 || strings.ContainsAny(line, "$`'") {
		t.Fatalf("a quote or a character PowerShell expands inside the line: %q", line)
	}
}

// The controller over a PC's SSH: lmice.exe's answer when it gives one
// (probe go, the script still sent for the fallback), PowerShell's when it
// does not, the reason in probe_note and nothing of it in the answer: no
// lmice.exe, one Windows refuses, and one older than probe deps.
func TestDepsOnAPCFallsBackToPowerShell(t *testing.T) {
	needsPOSIXShell(t)
	isolatedHome(t)
	ps := "user=alex\nsource=dotnet-runtime|C:\\Program Files\\dotnet\\shared\np=Microsoft.NETCore.App.Runtime.win-x64|8.0.14\nunread=projects' lockfiles\ndone=ok\n"
	for _, c := range []struct{ name, stdout, stderr, probe, note string }{
		{"answers", "probe=go\n" + ps, "", "go", ""},
		{"missing", ps, "The system cannot find the path specified.\n", "powershell", "The system cannot find the path specified."},
		{"refused", ps, "This program is blocked by group policy. For more information, contact your system administrator.\n", "powershell", "blocked by group policy"},
		{"older", ps, "error: usage: lmice-go probe health|space [--disk]|services|ports|inventory [-o json]|heat-now SECONDS\n", "powershell", "error: usage: lmice-go probe"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			ssh := filepath.Join(dir, "ssh")
			writeText(t, filepath.Join(dir, "out"), c.stdout)
			writeText(t, filepath.Join(dir, "err"), c.stderr)
			// The PC's side: the command line kept, stdin kept, the answer.
			writeText(t, ssh, "#!/bin/sh\nprintf '%s\\n' \"$*\" > '"+dir+"/argv'\ncat > '"+dir+"/stdin'\ncat '"+dir+"/out'\ncat '"+dir+"/err' >&2\n")
			if err := os.Chmod(ssh, 0o700); err != nil {
				t.Fatal(err)
			}
			d := readDeps(Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{ssh}}, "controller", "")
			if d.Status != "ok" || d.Packages != 1 || d.Probe != c.probe || !strings.Contains(d.ProbeNote, c.note) || (c.note == "") != (d.ProbeNote == "") {
				t.Fatalf("%+v", d)
			}
			for _, u := range d.Unread {
				if strings.Contains(u, "group policy") || strings.Contains(u, "usage") {
					t.Fatalf("the fallback's reason reached the answer: %q", u)
				}
			}
			argv, _ := os.ReadFile(filepath.Join(dir, "argv"))
			if strings.TrimSpace(string(argv)) != strings.Join(depsArgv(), " ") {
				t.Fatalf("%s", argv)
			}
			stdin, _ := os.ReadFile(filepath.Join(dir, "stdin"))
			if !strings.Contains(string(stdin), "source=dotnet-runtime|") || !strings.Contains(string(stdin), powershellReadPriority) {
				t.Fatal("the fallback's script did not go on stdin as a read")
			}
		})
	}
}

// depsArgv is the remote line of a PC's deps read.
func depsArgv() []string { argv, _ := exeFirstCommand("deps", depsWindowsProbe); return argv }

// lmice.exe reading its own PC starts itself for the read; when that fails
// (refused, or a build without probe deps), its own PowerShell reads it.
func TestDepsOnThisPCStartsItself(t *testing.T) {
	_, log := asWindows(t, "user=alex\nunread=projects' lockfiles\ndone=ok\n")
	self := standIn(t, t.TempDir(), "lmice.exe", standInSpec{Answers: []standInAnswer{
		{When: "probe deps", Stdout: "probe=go\nuser=alex\ndone=ok\n"},
		{Exit: 2},
	}})
	old := probeSelf
	t.Cleanup(func() { probeSelf = old })
	probeSelf = func() (string, error) { return self, nil }
	if d := readDeps(Machine{ID: "pc", Windows: true}, "pc", ""); d.Status != "ok" || d.Probe != "go" {
		t.Fatalf("%+v", d)
	}
	if _, err := os.Stat(log); err == nil {
		t.Fatal("PowerShell ran though lmice.exe answered")
	}
	probeSelf = func() (string, error) { return "", errors.New("refused") }
	if d := readDeps(Machine{ID: "pc", Windows: true}, "pc", ""); d.Status != "ok" || d.Probe != "powershell" || !strings.Contains(d.ProbeNote, "refused") {
		t.Fatalf("%+v", d)
	}
	if script := handed(t, log); !strings.Contains(script, "source=dotnet-runtime|") {
		t.Fatal("the fallback was not the deps probe")
	}
}
