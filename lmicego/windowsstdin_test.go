package main

import (
	"bytes"
	"encoding/base64"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A Windows PC gets lmice's PowerShell on stdin (powershellStdin), never as
// -EncodedCommand. These shapes are what that has to carry: statements
// that span lines, blank lines, here-strings, exit codes and errors as
// -EncodedCommand gave them, and scripts past every command-line limit.
// PowerShell for Linux runs each here; tools/windows-stdin-check.ps1,
// written from the same list, runs each on a real Windows PowerShell 5.1.
type stdinShape struct {
	name, script string
	// want is what it prints on stdout (lines joined by \n), code its exit.
	want string
	code int
	// full: only in Full Language Mode (Constrained Language Mode refuses
	// the prelude's UTF-8 output, so é comes out in the console's code page).
	full bool
}

// asRead: the shapes are sent as reads (powershellReadPriority), whatever
// an earlier test's approved change left in cli.ChangeApproved.
func asRead(t *testing.T) {
	t.Helper()
	old := cli.ChangeApproved
	cli.ChangeApproved = false
	t.Cleanup(func() { cli.ChangeApproved = old })
}

func stdinShapes() []stdinShape {
	var long strings.Builder
	long.WriteString("$n = 0\n")
	for i := 0; i < 3000; i++ {
		long.WriteString("$n++   # padding, so the script is past Windows' 32,767 characters\n")
	}
	long.WriteString("\"n=$n\"\n")
	return []stdinShape{
		{name: "one-line", script: "'hello'", want: "hello"},
		{name: "if-elseif-else", script: "if ($false) {\n  'a'\n}\nelseif ($false) {\n  'b'\n}\nelse {\n  'c'\n}", want: "c"},
		{name: "try-catch-finally", script: "try {\n  throw 'boom'\n}\ncatch {\n  \"caught $_\"\n}\nfinally {\n  'finally'\n}", want: "caught boom\nfinally"},
		{name: "function-and-blank-lines", script: "function Twice($x) {\n\n  $x * 2\n\n}\n\n\n   \nTwice 21\n", want: "42"},
		{name: "here-strings", script: "$t = @'\n  kept as it is: } else {\n'@\n$t\n$u = @\"\nn=$(1+1)\n\"@\n$u", want: "  kept as it is: } else {\nn=2"},
		{name: "at-sign-in-quotes", script: "'x@y' -split '@'\n'after'", want: "x\ny\nafter"},
		{name: "scope", script: "$x = 1\nif ($true) { $x = 2 }\n\"x=$x\"", want: "x=2"},
		{name: "exit-code", script: "'before'\nexit 3\n'never'", want: "before", code: 3},
		{name: "exit-in-function", script: "function Stop-Here { exit 4 }\nif ($true) {\n  Stop-Here\n}\n'never'", code: 4},
		{name: "last-statement-fails", script: "'out'\nWrite-Error 'boom'", want: "out", code: 1},
		{name: "error-then-success", script: "Write-Error 'boom'\n'ok'", want: "ok"},
		{name: "stop-preference", script: "$ErrorActionPreference = 'Stop'\nWrite-Error 'boom'\n'never'", code: 1},
		{name: "native-exit-last", script: "if ($IsWindows -eq $false) { sh -c 'exit 5' } else { cmd.exe /c exit 5 }", code: 1},
		{name: "piped-input", script: "@('a', 'b') | & {\n$input | ForEach-Object { \"got $_\" }\n}", want: "got a\ngot b"},
		{name: "long-script", script: long.String(), want: "n=3000"},
		{name: "long-line", script: "$s = '" + strings.Repeat("x", 20000) + "'\n$s.Length", want: "20000"},
		{name: "utf8-output", script: "'caf' + [char]0x00E9", want: "caf\u00e9", full: true},
		{name: "beyond-ascii-refused", script: "'caf\u00e9'", code: 1},
		// A read lowers its own priority (powershellReadPriority); in
		// Constrained Language Mode every other shape shows it is silent.
		{name: "read-below-normal", script: "\"$((Get-Process -Id $PID).PriorityClass)\"", want: "BelowNormal", full: true},
		// lmice.exe first in PowerShell (lmiceFirstScript: health's reader
		// and the batch's parts): the call that fails (a stand-in that
		// exits 1 or 2 with a line on stderr: where.exe on Windows), the
		// call that throws (a file that is no program), and no lmice.exe.
		// Each ends in the fallback with probe=powershell and a reason.
		{name: "lmice-first-fails", script: lmiceFirstShape("if ($IsWindows -eq $false) { Set-Content -Path $exe -Value @('#!/bin/sh', 'echo older >&2', 'exit 2'); chmod 700 $exe } else { Copy-Item (Join-Path $env:SystemRoot 'System32\\where.exe') $exe }\n"), want: lmiceFirstShapeWant},
		{name: "lmice-first-throws", script: lmiceFirstShape("Set-Content -Path $exe -Value 'not a program'\n"), want: lmiceFirstShapeWant},
		{name: "lmice-first-missing", script: lmiceFirstShape(""), want: lmiceFirstShapeWant},
	}
}

// lmiceFirstShape runs lmiceFirstScript in a folder of its own under HOME,
// as LOCALAPPDATA, after setup (which may put a stand-in at $exe), and
// prints the probe line, the note up to its reason (which differs by
// system) and the fallback's line; the folder goes.
func lmiceFirstShape(setup string) string {
	return "$d = Join-Path $HOME ('lmice-stdin-check-' + $PID)\n" +
		"New-Item -ItemType Directory -Force -Path (Join-Path $d 'lmice') | Out-Null\n" +
		"Set-Location $d\n" +
		"$exe = Join-Path $d 'lmice\\lmice.exe'\n" +
		setup +
		"$env:LOCALAPPDATA = $d\n" +
		"$r = @(& {\n" + lmiceFirstScript("health", "'whole script ran'", "'extra ran'") + "})\n" +
		"Set-Location $HOME\n" +
		"Remove-Item -Recurse -Force $d\n" +
		"$r[0]\n" +
		"($r[1] -split '\\): ')[0]\n" +
		"$r[2]\n"
}

var lmiceFirstShapeWant = "probe=powershell\nprobe_note=" + strings.TrimSuffix(exeFallbackPrefix("health"), ")") + "\nwhole script ran"

func TestStdinShapesRunAsBeforeInPowerShell(t *testing.T) {
	asRead(t)
	pwsh := pwshForTests(t)
	home := t.TempDir()
	for _, s := range stdinShapes() {
		_, input := windowsCommand(s.script)
		cmd := exec.Command(pwsh, powershellArgv()[1:]...)
		cmd.Stdin = strings.NewReader(input)
		// PowerShell keeps its caches under HOME; TERM=dumb keeps its
		// terminal codes out of the output.
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "TERM=dumb", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off"}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			code = -1
			if exit, ok := err.(*exec.ExitError); ok {
				code = exit.ExitCode()
			}
		}
		got := strings.TrimRight(strings.ReplaceAll(stdout.String(), "\r\n", "\n"), "\n")
		if got != s.want || code != s.code {
			t.Errorf("%s: got %q exit %d, want %q exit %d (stderr %.300q)", s.name, got, code, s.want, s.code, stderr.String())
		}
	}
}

// The shapes' wrapped scripts are what the shapes test: blank lines go,
// except inside a here-string; '@' in quotes opens none; the long one is
// past every command-line limit; beyond ASCII is never sent.
func TestPowerShellStdinIsOneStatement(t *testing.T) {
	got := powershellStdin("if ($x) {\r\n\r\n  'a'\n}\n   \nelse { 'b' -split '@' }\n$t = @'\n line\n'@\n")
	if want := "& {\nif ($x) {\n  'a'\n}\nelse { 'b' -split '@' }\n$t = @'\n line\n'@\nif (-not $?) { exit 1 }\n}\n\n"; got != want {
		t.Fatalf("%q", got)
	}
	if got := powershellStdin("'caf\u00e9'"); got != "& {\nWrite-Error 'lmice did not send this script: byte 4 is U+00E9, beyond ASCII, which Windows PowerShell reads from stdin in the console''s code page'\nexit 1\n}\n\n" {
		t.Fatalf("%q", got)
	}
	if got := powershellStdin("$t = @\"\na\n\nb\n\"@"); !strings.Contains(got, "line 3 is a blank line inside a here-string") {
		t.Fatalf("%q", got)
	}
	if why := powershellStdinRefusal("$t = @'\nopen"); why != "a here-string is not closed" {
		t.Fatal(why)
	}
	for _, s := range stdinShapes() {
		if s.name == "long-script" {
			if _, input := windowsCommand(s.script); len(input) < 32767 {
				t.Fatalf("the long script is %d characters, not past Windows' command line", len(input))
			}
		}
	}
}

// The same bytes as the Rust side sends (windows_remote in
// fleet_access.rs): the command, and the prelude and script on stdin.
func TestPowerShellIsSentAsLmiceSendsIt(t *testing.T) {
	// An approved change's, at normal priority (a read's below normal is
	// TestAReadRunsBelowNormalAndAChangeDoesNot's); whatever an earlier test
	// left.
	old := cli.ChangeApproved
	cli.ChangeApproved = true
	t.Cleanup(func() { cli.ChangeApproved = old })
	argv, stdin := windowsCommand("Get-Date")
	if strings.Join(argv, " ") != "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -Command -" {
		t.Fatalf("%v", argv)
	}
	if want := "& {\nif ([Environment]::SystemDirectory) { $env:PSModulePath = [Environment]::SystemDirectory + '\\WindowsPowerShell\\v1.0\\Modules' }\n$ProgressPreference = 'SilentlyContinue'\ntry { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }\nGet-Date\nif (-not $?) { exit 1 }\n}\n\n"; stdin != want {
		t.Fatalf("%q", stdin)
	}
	for _, a := range argv {
		if strings.EqualFold(a, "-EncodedCommand") {
			t.Fatal("-EncodedCommand is back")
		}
	}
}

// A WSL device's Windows gets the same command and the same bytes on stdin,
// through a here-document in sh: a stand-in powershell.exe prints what it
// was given.
func TestAWSLDeviceSendsPowerShellAsAPCGetsIt(t *testing.T) {
	needsPOSIXShell(t) // the sh a WSL device runs
	asRead(t)
	pw := filepath.Join(t.TempDir(), "powershell.exe")
	writeText(t, pw, "#!/bin/sh\necho \"$*\"\ncat\n")
	if err := os.Chmod(pw, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "if ($x) { 'it''s' }\n\nelse { \"$env:USERNAME `$ $(Get-Date)\" }\n$t = @'\n LMICE\n'@\n"
	out, err := exec.Command("sh", "-c", "pw="+pw+"\n"+wslPowerShellLine(script, 5)).Output()
	if err != nil {
		t.Fatal(err)
	}
	argv, stdin := windowsCommand(script)
	if want := strings.Join(argv[1:], " ") + "\n" + stdin; string(out) != want {
		t.Fatalf("got %q\nwant %q", out, want)
	}
	if strings.Contains(wslPowerShellLine(script, 5), "EncodedCommand") {
		t.Fatal("-EncodedCommand is back")
	}
}

func TestValuesBeyondASCIIAreSpelledFromTheirCodePoints(t *testing.T) {
	for in, want := range map[string]string{
		"it's":             "'it''s'",
		"Jos\u00e9's":      "('Jos' + [char]0x00E9 + '''s')",
		"\u00e9\U0001F600": "('' + [char]0x00E9 + [char]0xD83D + [char]0xDE00)",
	} {
		if got := psQuoted(in); got != want {
			t.Errorf("%q: %s", in, got)
		}
	}
}

// What PowerShell would expand or end elsewhere ($, a backtick, ", a new
// line) stays plain text in single quotes: each value is written as
// expected and read back by PowerShell as it was, the empty one too.
func TestPowerShellQuotingKeepsEveryValueAsItIs(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "''"},
		{"''", "''''''"},
		{"$env:PATH $(Get-Date)", "'$env:PATH $(Get-Date)'"},
		{"a`nb`", "'a`nb`'"},
		{`say "hi"; exit`, `'say "hi"; exit'`},
		{"one\ntwo\r\n", "'one\ntwo\r\n'"},
		{"“quoted”", "('' + [char]0x201C + 'quoted' + [char]0x201D)"},
		{"café 日", "('caf' + [char]0x00E9 + ' ' + [char]0x65E5)"},
	}
	var script strings.Builder
	for _, c := range cases {
		if got := psQuoted(c.in); got != c.want {
			t.Errorf("%q: %s, want %s", c.in, got, c.want)
		}
		script.WriteString("[Console]::Out.Write('<' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(" + psQuoted(c.in) + ")) + '>')\n")
	}
	pwsh := pwshForTests(t)
	out, err := pwshRun(t, func() *exec.Cmd {
		return exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", script.String())
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	back := strings.Split(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(string(out)), "<"), ">"), "><")
	if len(back) != len(cases) {
		t.Fatalf("%d values back: %s", len(back), out)
	}
	for i, c := range cases {
		if raw, _ := base64.StdEncoding.DecodeString(back[i]); string(raw) != c.in {
			t.Errorf("%q came back as %q", c.in, raw)
		}
	}
}

// PowerShell ends a single-quoted string at ‘ ’ ‚ ‛ (U+2018 to U+201B) as
// at ': a value holding one stays one value, read back by PowerShell
// itself (doubling ' alone would end the string there).
func TestTypographicQuotesStayInsideTheQuotedValue(t *testing.T) {
	values := []string{"a‘b", "x’; Write-Output pwned; ’", "‚‛'", "O'Neil"}
	for _, v := range values {
		got := psQuoted(v)
		if strings.ContainsAny(got, "‘’‚‛") {
			t.Errorf("%q: a typographic quote is left in %s", v, got)
		}
	}
	pwsh := pwshForTests(t)
	var script strings.Builder
	for _, v := range values {
		script.WriteString("[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(" + psQuoted(v) + ")) + \"`n\")\n")
	}
	out, err := pwshRun(t, func() *exec.Cmd {
		return exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", script.String())
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	lines := strings.Fields(string(out))
	if len(lines) != len(values) {
		t.Fatalf("%d values back: %s", len(lines), out)
	}
	for i, v := range values {
		if raw, _ := base64.StdEncoding.DecodeString(lines[i]); string(raw) != v {
			t.Errorf("%q came back as %q", v, raw)
		}
	}
}

// Every script lmice-go writes for a Windows PC in Go (beside the listed
// .ps1 files, which TestEveryWindowsScriptIsASCII reads) goes on stdin as
// it is: plain ASCII, no blank line inside a here-string.
func TestEveryInlineWindowsScriptGoesOnStdin(t *testing.T) {
	files := []FixFile{{Name: "dotnet-runtime-win-x64.exe", URL: "https://builds.dotnet.microsoft.com/x.exe", SHA512: "ab"}}
	scripts := map[string]string{
		"prelude":         powershellPrelude,
		"read-priority":   powershellReadPriority,
		"batch":           batchScript(windowsBatchScripts()),
		"wsl-stop":        wslStopFor(true, []string{"LinuxMice"}),
		"dotnet-fix":      dotnetFixFor(true, files, "2026-11-21"),
		"checkouts-on":    checkoutsTaskFor(true, "gitdcy", []string{"pull"}, []string{`C:\Users\alex\Documents\github\x`}),
		"checkouts-off":   checkoutsTaskFor(false, "gitdcy", nil, nil),
		"reach-key":       reachKeyFor(true, "pc"),
		"intrusion":       windowsIntrusionReader(7),
		"hardware":        hardwareWindowsScript(),
		"desktop":         desktopWindowsProbe("rustopviewer"),
		"unit-logs":       windowsUnitScript("Spooler", "logs", 20),
		"unit-restart":    windowsUnitScript("Spooler", "restart", 1),
		"uninstall-plan":  "& {\n" + uninstallPs1 + "\n} plan lines",
		"controller-copy": controllerCopyScript([]controllerFile{{Path: `.config\linuxmice\fleet\a.toml`, Data: []byte("x = 1\n\n[b]\nname = 'Jos\u00e9'\n")}}, "2026-11-21"),
		"update":          renderPowerShellFrom("https://box.example:7346/install", "owner/releases", "", nil, nil, nil, "update"),
	}
	for name, script := range scripts {
		if why := powershellStdinRefusal(powershellPrelude + script); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
}

// fleet exec on a Windows PC: a command beyond ASCII is refused before
// anything is sent; stdin reaches a command that reads $input, inside its
// script; a command that does not read it is not held up by an open pipe.
// fleet exec refuses to hand a Windows PC an encoded command or code made
// from a string (the ClickFix shapes), before anything is sent, and says
// the plain ways instead; a plain script goes as it is.
func TestFleetExecRefusesClickFixShapesForAWindowsPC(t *testing.T) {
	for _, bad := range []string{
		"powershell -NoProfile -EncodedCommand JABhAD0AMQA=",
		"powershell -enc JABhAD0AMQA=",
		"[IO.File]::WriteAllBytes('a.exe', [Convert]::FromBase64String($b))",
		"iex (Get-Content -Raw x.ps1)",
		"Invoke-Expression $s",
		"& ([ScriptBlock]::Create($s))",
	} {
		_, err := windowsExecCommand(bad, false, nil)
		if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "ClickFix") || !strings.Contains(err.Error(), "lmice fleet send FILE.ps1") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	for _, good := range []string{"Get-MpThreatDetection | Select-Object -First 3", "powershell -NoProfile -ExecutionPolicy Bypass -File $env:USERPROFILE\\check.ps1", "Get-Process -Name explorer"} {
		if got, err := windowsExecCommand(good, false, nil); err != nil || got != good {
			t.Errorf("%s: %q %v", good, got, err)
		}
	}
}

func TestFleetExecHandsAWindowsPCItsStdinAsInput(t *testing.T) {
	if _, err := windowsExecCommand("Get-ChildItem C:\\Donn\u00e9es", false, nil); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "[char]0x00E9") {
		t.Fatal(err)
	}
	got, err := windowsExecCommand("$input | Measure-Object", true, strings.NewReader("one\r\nit's\n"))
	if err != nil || got != "@('one', 'it''s') | & {\n$input | Measure-Object\n}" {
		t.Fatalf("%q %v", got, err)
	}
	blocking := blockingReader{}
	if got, err := windowsExecCommand("Get-Date", true, blocking); err != nil || got != "Get-Date" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := windowsExecCommand("$input", true, strings.NewReader(strings.Repeat("x", execInputLimit+1))); cli.ExitCode(err) != 2 {
		t.Fatal(err)
	}
}

type blockingReader struct{}

func (blockingReader) Read([]byte) (int, error) {
	panic("stdin was read for a command that does not read it")
}

// tools/windows-stdin-check.ps1 is written from stdinShapes, so a real
// Windows PowerShell runs exactly the bytes lmice sends.
// LMICE_WRITE_STDIN_CHECK=1 writes it again.
func TestTheWindowsStdinCheckIsCurrent(t *testing.T) {
	asRead(t)
	path := filepath.Join("..", "tools", "windows-stdin-check.ps1")
	want := windowsStdinCheck()
	if os.Getenv("LMICE_WRITE_STDIN_CHECK") != "" {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != want {
		t.Fatalf("%s is not written from stdinShapes (%v): LMICE_WRITE_STDIN_CHECK=1 go test -run TestTheWindowsStdinCheckIsCurrent writes it", path, err)
	}
	for i, r := range want {
		if r > 127 {
			t.Fatalf("byte %d is %q, beyond ASCII", i, r)
		}
	}
	// It parses, and as PowerShell holds it each shape's text is the one
	// lmice sends.
	pwsh := pwshForTests(t)
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	read := `$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('` + abs + `', [ref]$tokens, [ref]$errors)
foreach ($e in $errors) { "parse error line $($e.Extent.StartLineNumber): $($e.Message)" }
if ($errors.Count) { exit 1 }
$assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$shapes' }, $true)
$shapes = & ([ScriptBlock]::Create($assign.Right.Extent.Text))
foreach ($s in $shapes) { "$($s.Name)=$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($s.Input -join [string][char]10))))" }
`
	out, err := pwshRun(t, func() *exec.Cmd {
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", read)
		cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "TERM=dumb", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off"}
		return cmd
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name, b64, _ := strings.Cut(strings.TrimSpace(line), "=")
		text, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		got[name] = string(text)
	}
	for _, s := range stdinShapes() {
		if _, input := windowsCommand(s.script); got[s.name] != input {
			t.Errorf("%s: the check's text is not what lmice sends", s.name)
		}
	}
}

// windowsStdinCheck is tools/windows-stdin-check.ps1.
func windowsStdinCheck() string {
	var b strings.Builder
	b.WriteString(`# windows-stdin-check.ps1: does Windows PowerShell 5.1 on this PC run
# lmice's scripts the way lmice now sends them, on stdin
# (powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass
# -OutputFormat Text -Command -)? Each shape below is the exact text lmice
# sends for one script (lmicego/windowsstdin_test.go writes this file from
# stdinShapes; do not edit it by hand). It runs each shape in Full Language
# Mode and, unless -SkipConstrained, again in Constrained Language Mode
# (__PSLockdownPolicy=4 in the child's environment), and prints PASS or
# FAIL per shape and pass. Exit: the number of failures.
#
# On the PC (as lmice.exe reads its own PC):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-stdin-check.ps1
# Over the fleet's SSH (as a controller reads a PC), after
# lmice fleet send tools/windows-stdin-check.ps1 windows-stdin-check.ps1 -d PC:
#   lmice fleet exec PC -- 'powershell -NoProfile -ExecutionPolicy Bypass -File $env:USERPROFILE\windows-stdin-check.ps1'
param([switch]$SkipConstrained)
$ErrorActionPreference = 'Stop'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$nl = [string][char]10
$shapes = @(
`)
	for i, s := range stdinShapes() {
		_, input := windowsCommand(s.script)
		var lines []string
		for _, l := range strings.Split(input, "\n") {
			lines = append(lines, psQuoted(l))
		}
		var want []string
		if s.want != "" {
			for _, l := range strings.Split(s.want, "\n") {
				want = append(want, psQuoted(l))
			}
		}
		full := "$false"
		if s.full {
			full = "$true"
		}
		sep := ","
		if i == len(stdinShapes())-1 {
			sep = ""
		}
		b.WriteString("  @{ Name = " + psQuoted(s.name) + "; Code = " + strconv.Itoa(s.code) + "; FullOnly = " + full + "; Want = @(" + strings.Join(want, ", ") + "); Input = @(\n    " + strings.Join(lines, ",\n    ") + "\n  ) }" + sep + "\n")
	}
	b.WriteString(`)
# Run: the shape's text on the child's stdin as bytes (ASCII, as lmice
# sends it), its stdout read as UTF-8 (the prelude's output encoding).
function Run($text, $constrained) {
  $info = New-Object System.Diagnostics.ProcessStartInfo
  $info.FileName = $ps
  $info.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -Command -'
  $info.UseShellExecute = $false
  $info.RedirectStandardInput = $true
  $info.RedirectStandardOutput = $true
  $info.RedirectStandardError = $true
  $info.StandardOutputEncoding = New-Object System.Text.UTF8Encoding $false
  if ($constrained) { $info.EnvironmentVariables['__PSLockdownPolicy'] = '4' }
  elseif ($info.EnvironmentVariables.ContainsKey('__PSLockdownPolicy')) { $info.EnvironmentVariables.Remove('__PSLockdownPolicy') }
  $p = [System.Diagnostics.Process]::Start($info)
  $out = $p.StandardOutput.ReadToEndAsync()
  $err = $p.StandardError.ReadToEndAsync()
  $bytes = [System.Text.Encoding]::ASCII.GetBytes($text)
  $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
  $p.StandardInput.Close()
  if (-not $p.WaitForExit(120000)) { $p.Kill(); return @{ Out = ''; Err = 'timed out after 120 s'; Code = -1 } }
  $p.WaitForExit()
  @{ Out = $out.Result; Err = $err.Result; Code = $p.ExitCode }
}
"PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString), input code page $([Console]::InputEncoding.CodePage)"
$passes = @($false)
if (-not $SkipConstrained) {
  $mode = Run ('& {' + $nl + '$ExecutionContext.SessionState.LanguageMode' + $nl + '}' + $nl + $nl) $true
  if ($mode.Out.Trim() -eq 'ConstrainedLanguage') { $passes += $true }
  else { "Constrained pass skipped: this PC ignores __PSLockdownPolicy (the child ran in $($mode.Out.Trim())), so Constrained Language Mode is not tested here" }
}
$failed = 0
foreach ($constrained in $passes) {
  $label = 'FullLanguage'
  if ($constrained) { $label = 'ConstrainedLanguage' }
  foreach ($s in $shapes) {
    if ($constrained -and $s.FullOnly) { continue }
    $r = Run ($s.Input -join $nl) $constrained
    $got = $r.Out.Replace([string][char]13 + $nl, $nl).TrimEnd([char]10)
    $want = $s.Want -join $nl
    if ($got -ceq $want -and $r.Code -eq $s.Code) { "PASS $($s.Name) ($label)" }
    else {
      $failed++
      "FAIL $($s.Name) ($label): exit $($r.Code), want $($s.Code)"
      "  stdout: $got"
      "  want:   $want"
      if ($r.Err) { "  stderr: $($r.Err.Trim())" }
    }
  }
}
"$failed failed"
exit $failed
`)
	return b.String()
}
