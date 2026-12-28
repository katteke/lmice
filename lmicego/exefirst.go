package main

// A read of a Windows PC by the PC's own lmice.exe (`lmice probe NAME`, in
// Go), with the reader's PowerShell script as the fallback in the same
// login: deps and services. Starting Windows PowerShell 5.1 costs
// about a second of CPU before a script runs, on a PC that may be running a
// game; lmice.exe reads the same facts without it.
//
// Over SSH the PC gets one command line (exeFirstCommand): lmice.exe first,
// and when it does not answer (no lmice.exe, Smart App Control or an
// application control policy refusing it, or one older than the probe,
// which a roll that skipped a held or offline PC leaves) PowerShell reads
// the script from stdin. lmice.exe reads nothing from stdin and prints its
// answer only when it is whole, so the two never mix. On the PC itself
// lmice.exe starts itself for the read (exeFirstLocal), so the read, not
// the run that asked, goes below normal priority. That is deps' and
// services' way.
//
// A read that needs PowerShell in any case goes the other way round
// (lmiceFirstScript): health, whose Defender, BitLocker, firewall and
// temperature lines only WMI and COM tell, and every part of Attention's
// batch, whose PowerShell starts for intrusion. PowerShell starts lmice.exe
// and runs only what lmice.exe does not read, or the whole script when it
// does not answer.

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// exeFirstCommand is the remote command line and its stdin for probe NAME
// on a PC. Windows' OpenSSH runs a command with cmd.exe unless DefaultShell
// names another, and lmice does not set one; cmd /d /c makes the line mean
// the same under PowerShell as the default shell (no $, backtick or inner
// quote in it). The cost when lmice.exe answers: two cmd.exe and no
// PowerShell. The folders are tried one after the other with &, the
// USERPROFILE one last so it wins: cmd reads A || B && C as A || (B && C),
// so with lmice.exe in USERPROFILE\.lmice the probe never ran and the read
// came back empty.
func exeFirstCommand(probe, script string) ([]string, string) {
	argv, stdin := windowsCommand(script)
	return []string{"cmd", "/d", "/c", `"cd /d %LOCALAPPDATA%\lmice 2>nul & cd /d %USERPROFILE%\.lmice 2>nul & .\lmice.exe probe ` + probe + ` || ` + strings.Join(argv, " ") + `"`}, stdin
}

// probeSelf is the program a PC's own read starts: this lmice.exe.
var probeSelf = os.Executable

// exeFirstRun is a PC's read: lmice.exe's probe NAME first, the script on
// PowerShell the fallback; the PC's own when this is it, else over its SSH.
func exeFirstRun(m Machine, this, probe, script string, timeout time.Duration) ran {
	if m.ID == this {
		return exeFirstLocal(m, probe, script, timeout)
	}
	argv, stdin := exeFirstCommand(probe, script)
	return runOn(m, this, argv, stdin, timeout)
}

// exeFirstLocal is the read of the PC lmice.exe runs on: this program's
// probe NAME, else the script on Windows' own PowerShell, with why lmice.exe
// did not answer first on stderr.
func exeFirstLocal(m Machine, probe, script string, timeout time.Duration) ran {
	self, err := probeSelf()
	why := ""
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, self, "probe", probe)
		cmd.WaitDelay = 2 * time.Second
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		if err = cmd.Run(); err == nil && out.Len() > 0 {
			return ran{Started: true, Stdout: out.String(), Stderr: errs.String()}
		}
		why = strings.TrimSpace(errs.String())
	}
	if why == "" && err != nil {
		why = err.Error()
	}
	argv, stdin := windowsCommandOn(m, m.ID, script)
	r := runOn(m, m.ID, argv, stdin, timeout)
	r.Stderr = why + "\n" + r.Stderr
	return r
}

// answeredByExe: lmice.exe's answer, which says probe=go on a line of its
// own.
func answeredByExe(stdout string) bool {
	for _, line := range rustLines(strings.ReplaceAll(stdout, "\r\n", "\n")) {
		if strings.TrimSpace(line) == "probe=go" {
			return true
		}
	}
	return false
}

// exeFallbackPrefix is the start of probe_note when PowerShell answered
// probe NAME instead of lmice.exe.
func exeFallbackPrefix(probe string) string {
	return "lmice.exe on the PC did not answer probe " + probe + " (missing, refused by Windows, or older than this read)"
}

// exeFallbackNote says why PowerShell answered probe NAME instead of
// lmice.exe, with the first line the PC printed on stderr.
func exeFallbackNote(probe, stderr string) string {
	note := exeFallbackPrefix(probe)
	if first := firstLine(strings.TrimSpace(stderr)); first != "" {
		note += ": " + first
	}
	return note
}

// exeFallbackFacts are the facts a reader adds to PowerShell's answer:
// probe=powershell and probe_note=why; nothing when lmice.exe answered or
// the answer already says which reader it is (lmiceFirstScript's).
func exeFallbackFacts(probe, stdout, stderr string) string {
	if answeredByExe(stdout) || strings.Contains("\n"+strings.ReplaceAll(stdout, "\r\n", "\n"), "\nprobe=") {
		return ""
	}
	return "probe=powershell\nprobe_note=" + strings.ReplaceAll(exeFallbackNote(probe, stderr), "\n", " ") + "\n"
}

// lmiceExeInstalled is lmiceFirstScript's first line: the lmice.exe the
// install line put in. Over SSH that is the PC's lmice.exe; on the PC
// itself the read starts the lmice.exe that asks (withOwnExe), as
// exeFirstLocal does, so a copy run from another folder (a try-out, a
// release not yet put in place) reads with itself, not with an older
// installed one (on a PC a new lmice.exe's health
// fell back to the whole script because the installed one had no probe
// health).
// The install line's place: %USERPROFILE%\.lmice, else %LOCALAPPDATA%\lmice,
// where it went before (lmiceInstallDirs); "" when neither has one.
const lmiceExeInstalled = `$lmiceExe = ''
foreach ($lmiceDir in @("$env:USERPROFILE\.lmice", "$env:LOCALAPPDATA\lmice")) { if (-not $lmiceExe -and $lmiceDir -notlike '\*' -and (Test-Path -LiteralPath "$lmiceDir\lmice.exe")) { $lmiceExe = "$lmiceDir\lmice.exe" } }`

// withOwnExe is a script for the PC this lmice.exe runs on: its
// lmiceFirstScript starts this program instead of the installed one.
// Unchanged when the script has no such line or this program's path is
// not known.
func withOwnExe(script string) string {
	if !strings.Contains(script, lmiceExeInstalled) {
		return script
	}
	self, err := probeSelf()
	if err != nil || self == "" {
		return script
	}
	return strings.Replace(script, lmiceExeInstalled, "$lmiceExe = "+psQuoted(self), 1)
}

// lmiceFirstScript is lmice.exe first, the other way round: a PowerShell
// script that starts the PC's own lmice.exe (probe NAME) and, when it
// answers, prints its answer and runs extra, the part lmice.exe does not
// read (health's WMI and COM, health-security.ps1); when it does not
// answer (missing, refused, an exit other than 0 or no output) it prints
// probe=powershell and probe_note=why, then runs the whole script. For a
// read that needs PowerShell in any case: health alone or in the batch,
// and every part of the batch, whose PowerShell starts for intrusion.
// probe is lmice's own word, never input.
func lmiceFirstScript(probe, script, extra string) string {
	return lmiceExeInstalled + `
$lmiceWhy = ''
$lmiceSaid = @()
if ($lmiceExe -and (Test-Path -LiteralPath $lmiceExe)) {
  $lmiceOut = @()
  $global:LASTEXITCODE = 1
  try { $lmiceOut = @(& $lmiceExe probe ` + probe + ` 2>&1) } catch { $lmiceWhy = "$_" }
  $lmiceSaid = @($lmiceOut | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
  if (-not $lmiceWhy -and ($global:LASTEXITCODE -ne 0 -or -not $lmiceSaid.Count)) {
    $lmiceWhy = "$(@($lmiceOut | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }) | Select-Object -First 1)"
    if (-not $lmiceWhy) { $lmiceWhy = "lmice.exe probe ` + probe + ` ended with exit $($global:LASTEXITCODE)" }
  }
}
else { $lmiceWhy = 'no lmice.exe in USERPROFILE\.lmice or LOCALAPPDATA\lmice' }
if (-not $lmiceWhy) {
  $lmiceSaid
  & {
` + strings.TrimSuffix(extra, "\n") + `
  }
}
else {
  'probe=powershell'
  'probe_note=' + ` + psQuoted(exeFallbackPrefix(probe)) + ` + ': ' + (@("$lmiceWhy" -split '\r?\n') | Where-Object { $_ } | Select-Object -First 1)
  & {
` + strings.TrimSuffix(script, "\n") + `
  }
}
`
}
