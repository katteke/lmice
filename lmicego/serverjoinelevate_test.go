package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/platform"
)

const testElevateSum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// The elevated script holds its values as PowerShell literals, refuses a
// value with a line break or a sum that is not one, uses no cmdlet, and
// has none of the shapes Defender takes for ClickFix.
func TestServerJoinElevateScript(t *testing.T) {
	script, err := serverJoinElevateScript(`C:\ProgramData`, `C:\Users\o'neil\.lmice\lmice.exe`, testElevateSum, `server join --elevated C:\ProgramData\lmice-join-00 --request "{\"name\":\"pc\"}"`, serverJoinAdministrators, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`$source = 'C:\Users\o''neil\.lmice\lmice.exe'`,
		`$want = '` + testElevateSum + `'`,
		`$arguments = 'server join --elevated C:\ProgramData\lmice-join-00 --request "{\"name\":\"pc\"}"'`,
		`$owner = 'S-1-5-32-544'`,
		"'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;' + $owner + ')'",
		"AreAccessRulesProtected", "ReparsePoint", "exit 120", "exit 121", "exit 122",
		"[IO.File]::Delete($copy)",
		// ProgramData from Windows' own system folder, never the
		// environment, and the folder checked to be in it.
		"$programData = " + serverJoinProgramDataScript,
		`$named = 'C:\ProgramData'`,
		"for ($up = [IO.DirectoryInfo]::new($programData); $up; $up = $up.Parent)",
		"(Guarded $programData $strongHere)", "(Guarded $root $strongRoot)",
		"$root = ''", "if (-not $root) { $root = [IO.Path]::GetPathRoot($programData) }",
		// Delete counts on ProgramData, not on the root, which can be
		// neither renamed nor removed.
		"$strongHere = 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000",
		"$strongRoot = 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000",
		// check: the checks alone, before anything is made.
		"$checkOnly = ($args.Count -eq 1 -and $args[0] -eq 'check')",
		"if ($checkOnly) { exit 0 }\n  $dir = ",
		"$installer = '" + serverJoinTrustedInstaller + "'",
		// A folder of this run's, removed after: the copy, then the folder
		// alone, never a tree.
		"[IO.Path]::Combine($programData, 'lmice-elevated-' + [Guid]::NewGuid().ToString('N'))",
		"[IO.Directory]::CreateDirectory($dir, $made)",
		"if ($ours) { try { [IO.Directory]::Delete($dir) } catch { } }",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("no %s in:\n%s", want, script)
		}
	}
	for _, gone := range []string{"Delete($dir, $true)", ".refused-", "Move("} {
		if strings.Contains(script, gone) {
			t.Errorf("the elevated script holds %s", gone)
		}
	}
	// Only .NET: a cmdlet would load its module from the owner's own
	// PSModulePath.
	for _, cmdlet := range []string{"Get-", "Set-", "New-", "Start-Process", "Copy-Item", "Join-Path", "Write-", "Test-Path", "Remove-Item"} {
		if strings.Contains(script, cmdlet) {
			t.Errorf("the elevated script uses %s", cmdlet)
		}
	}
	if found := clickFixScan("elevated.ps1", script); len(found) != 0 {
		t.Errorf("%v", found)
	}
	for _, bad := range [][]string{
		{"C:\\x\nexit 0", `C:\a.exe`, testElevateSum, "server", serverJoinAdministrators, ""},
		{`C:\x`, `C:\a.exe`, "abc", "server", serverJoinAdministrators, ""},
		{`C:\x`, `C:\a.exe`, strings.ToUpper(testElevateSum), "server", serverJoinAdministrators, ""},
		{`C:\x`, `C:\a.exe`, testElevateSum, "server\r\njoin", serverJoinAdministrators, ""},
		{`C:\x`, `C:\a.exe`, testElevateSum, "server", "BA", ""},
		{`C:\x`, `C:\a.exe`, testElevateSum, "server", serverJoinAdministrators, "C:\\y\nexit 0", ""},
		{`C:\x`, `C:\a.exe`, testElevateSum, "server", serverJoinAdministrators, "", "C:\\\nexit 0"},
	} {
		if len(bad) == 6 {
			bad = append(bad, "")
		}
		if _, err := serverJoinElevateScript(bad[0], bad[1], bad[2], bad[3], bad[4], bad[5], bad[6]); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
	// The asking side's text has none of the shapes either.
	src, err := os.ReadFile("serverjoinelevate.go")
	if err != nil {
		t.Fatal(err)
	}
	if found := clickFixScan("serverjoinelevate.go", string(src)); len(found) != 0 {
		t.Errorf("%v", found)
	}
}

// The script's own exit codes are refusals, said as such; another is the
// copy's, whose result file says what it did.
func TestServerJoinElevateAnswer(t *testing.T) {
	for out, want := range map[string]string{
		"declined=The operation was canceled by the user.\r\n": "was not approved",
		"exit=120\r\n": "is not the lmice.exe that asked",
		"exit=121\r\n": "was not made the Administrators group's alone",
		"exit=122\r\n": "was not copied",
		"":             "said nothing",
		"exit=0\r\n":   "",
		"exit=1\r\n":   "",
	} {
		err := serverJoinElevateAnswer(out)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v", out, err)
		}
	}
}

// wg.exe, wireguard.exe and sc.exe of the administrator's step get the
// join's small fixed environment, not the owner's own variables.
func TestServerJoinProgramsGetTheFixedEnvironment(t *testing.T) {
	t.Setenv("PSModulePath", `C:\Users\someone\Documents\WindowsPowerShell\Modules`)
	t.Setenv("GODEBUG", "x=1")
	cmd := serverJoinProgram(`C:\Program Files\WireGuard\wg.exe`, "show")
	if !slices.Equal(cmd.Env, serverJoinSSHEnv()) {
		t.Errorf("%q", cmd.Env)
	}
	for _, e := range cmd.Env {
		if strings.Contains(e, "someone") || strings.HasPrefix(e, "GODEBUG=") {
			t.Errorf("%s", e)
		}
	}
	if cmd.Path != `C:\Program Files\WireGuard\wg.exe` && filepath.Base(cmd.Path) != "wg.exe" {
		t.Errorf("%s", cmd.Path)
	}
}

// A file written and held reads back as written; its hash is of what it
// holds.
func TestServerJoinWriteHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "elevated.ps1")
	f, err := serverJoinWriteHeld(path, "exit 0\n")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	want := sha256.Sum256([]byte("exit 0\n"))
	if sum, err := serverJoinHash(f); err != nil || sum != hex.EncodeToString(want[:]) {
		t.Errorf("%s %v", sum, err)
	}
}

// ProgramData is on the drive of Windows' own system folder; HKLM's
// ProfileList, read as stored, must name that one.
func TestProgramDataOf(t *testing.T) {
	for _, c := range []struct{ system, listed, want string }{
		{`C:\Windows\system32`, `%SystemDrive%\ProgramData`, `C:\ProgramData`},
		{`D:\Windows\System32`, `%SYSTEMDRIVE%\ProgramData\`, `D:\ProgramData`},
		{`C:\Windows\system32`, `C:\ProgramData`, `C:\ProgramData`},
		{`C:\Windows\system32`, "", `C:\ProgramData`},
		{`C:\Windows\system32`, `%SystemDrive%\Users\x\ProgramData`, ""},
		{`C:\Windows\system32`, `%ALLUSERSPROFILE%`, ""},
		{`C:\Windows\system32`, `D:\ProgramData`, ""},
		{`\server\share\system32`, "", ""},
		{"", "", ""},
	} {
		got, err := programDataOf(c.system, c.listed)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%q %q: %q %v", c.system, c.listed, got, err)
		}
	}
	// A ProfileList that names another ProgramData is an error naming
	// both, never Windows' default in its place.
	_, err := programDataOf(`C:\Windows\system32`, `D:\Data`)
	if err == nil || !strings.Contains(err.Error(), `"D:\\Data"`) || !strings.Contains(err.Error(), `C:\ProgramData`) {
		t.Errorf("%v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	// Outside Windows only a test reaches it, even one that plays Windows
	// (platform.NativeWindows): ProgramData is then the test's own (windowsFolder).
	was, wasFolder := platform.NativeWindows, windowsFolder
	t.Cleanup(func() { platform.NativeWindows, windowsFolder = was, wasFolder })
	platform.NativeWindows = true
	windowsFolder = func(name string) string { return "/test/" + name }
	if got, err := serverJoinProgramData(); err != nil || got != "/test/ProgramData" {
		t.Errorf("outside Windows: %q %v", got, err)
	}
}

// A value of the owner's own environment that Windows would give the
// administrator's PowerShell is refused when it names a .NET setting,
// Windows' own folders or settings, or a variable of Windows' own
// environment; PATH, TEMP, TMP, PATHEXT and Windows' own values of a
// logon are not.
func TestServerJoinRefusedVariables(t *testing.T) {
	system := []string{"ComSpec", "Path", "PATHEXT", "TEMP", "TMP", "USERNAME", "windir", "OS", "NUMBER_OF_PROCESSORS"}
	got := serverJoinRefusedVariables(map[string][]string{
		"Environment": {"Path", "TEMP", "tmp", "OneDrive", "GOPATH", "PATHEXT", "SystemRoot", "WINDIR", "cor_profiler", "COR_ENABLE_PROFILING",
			"CORECLR_PROFILER_PATH", "COMPlus_AltJit", "DOTNET_EnableEventPipe", "__PSLockdownPolicy", "PSModulePath", "OS", "USERNAME", "ProgramFiles(x86)", "ComSpec"},
		"Volatile Environment":   {"LOGONSERVER", "USERNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "SystemDrive"},
		`Volatile Environment\1`: {"SESSIONNAME", "CLIENTNAME", "COR_PROFILER"},
	}, system)
	want := []string{
		`HKCU\Environment\COMPlus_AltJit`, `HKCU\Environment\CORECLR_PROFILER_PATH`, `HKCU\Environment\COR_ENABLE_PROFILING`,
		`HKCU\Environment\ComSpec`, `HKCU\Environment\DOTNET_EnableEventPipe`, `HKCU\Environment\OS`,
		`HKCU\Environment\PSModulePath`, `HKCU\Environment\ProgramFiles(x86)`, `HKCU\Environment\SystemRoot`, `HKCU\Environment\USERNAME`,
		`HKCU\Environment\WINDIR`, `HKCU\Environment\__PSLockdownPolicy`, `HKCU\Environment\cor_profiler`,
		`HKCU\Volatile Environment\1\COR_PROFILER`, `HKCU\Volatile Environment\SystemDrive`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := serverJoinRefusedVariables(map[string][]string{"Environment": {"Path", "TEMP", "TMP", "OneDrive", "PATHEXT"}, "Volatile Environment": {"USERNAME", "APPDATA"}}, system); len(got) != 0 {
		t.Errorf("an account's own taken for Windows': %q", got)
	}
}

// The check reads both environments and names each value it refuses with
// the command that removes it, before Windows' prompt.
func TestServerJoinCheckUserEnvironment(t *testing.T) {
	user, system := serverJoinUserEnvironment, serverJoinSystemEnvironment
	t.Cleanup(func() { serverJoinUserEnvironment, serverJoinSystemEnvironment = user, system })
	serverJoinSystemEnvironment = func() []string { return []string{"windir", "Path"} }
	serverJoinUserEnvironment = func() map[string][]string {
		return map[string][]string{"Environment": {"Path", "TEMP", "TMP"}, "Volatile Environment": {"USERNAME"}}
	}
	if err := serverJoinCheckUserEnvironment(); err != nil {
		t.Errorf("none there: %v", err)
	}
	serverJoinUserEnvironment = func() map[string][]string {
		return map[string][]string{"Environment": {"Path", "windir", "COR_PROFILER_PATH"}, `Volatile Environment\1`: {"COR_ENABLE_PROFILING"}}
	}
	err := serverJoinCheckUserEnvironment()
	if err == nil {
		t.Fatal("taken")
	}
	for _, want := range []string{
		`HKCU\Environment\COR_PROFILER_PATH`, `HKCU\Environment\windir`,
		`reg delete "HKCU\Environment" /v COR_PROFILER_PATH /f`,
		`reg delete "HKCU\Environment" /v windir /f`,
		`reg delete "HKCU\Volatile Environment\1" /v COR_ENABLE_PROFILING /f`,
		"nothing was run as administrator",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %s in: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), `\Path`) {
		t.Errorf("PATH refused: %v", err)
	}
	if found := clickFixScan("message", err.Error()); len(found) != 0 {
		t.Errorf("%v", found)
	}
}

// The reach script on a Windows PC uses .NET alone (it runs as an
// administrator, whose PSModulePath is the account's own) and ProgramData
// as Windows names it.
func TestReachWindowsScriptUsesNoCmdlet(t *testing.T) {
	s := reachWindowsScript(`ssh-ed25519 AAAA lmice-reach@pc1`, "AAAA", "2026-11-20")
	for _, cmdlet := range []string{"Join-Path", "Get-", "Set-", "New-", "Add-", "Copy-Item", "Test-Path", "Split-Path", "Out-Null", "Where-Object", "Remove-Item", "Write-"} {
		if strings.Contains(s, cmdlet) {
			t.Errorf("the reach script uses %s", cmdlet)
		}
	}
	if found := clickFixScan("reach.ps1", s); len(found) != 0 {
		t.Errorf("%v", found)
	}
}
