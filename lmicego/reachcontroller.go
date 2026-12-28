package main

// `lmice fleet reach PC --controller -y`: a member PC of the fleet made a
// second controller of it (controller.go, ADR 0122's fourth addendum). It
// extends fleet reach, which let a PC outside the fleet in on the fleet
// file's reach devices: here the PC is a fleet device itself, its key goes
// onto every device of the fleet (a Windows PC's administrators_authorized_keys
// too), and the controller writes onto the PC what lmice.exe needs to run
// the fleet's read commands with that key alone: a copy of the fleet file
// naming it in [fleet] controllers, the fleet's keys and tweaks, the
// controller's device list and the host keys it pinned.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"linuxmice/lmicego/internal/config"
)

// reachResult is one device's answer to fleet reach.
type reachResult struct {
	Device string `json:"device"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// controllerTargets are the devices a controller PC's key goes onto: every
// device of the fleet but the PC itself; a server (reached by an SSH alias
// of this controller's alone), a device whose data stays on it and one that
// is offline are skipped and said, and fleet reach --controller again adds
// them once they can be reached ("already" for the rest).
func controllerTargets(machines []Machine, pc, this string) (targets []Machine, skipped []reachResult) {
	for _, m := range machines {
		switch {
		case strings.EqualFold(m.ID, pc):
		case m.Kind == "server":
			skipped = append(skipped, reachResult{m.ID, "skipped", "a server, reached by its SSH alias on " + this + " alone: run lmice for it there"})
		case m.Refused != "":
			skipped = append(skipped, reachResult{m.ID, "skipped", m.Refused})
		case m.ID != this && m.leftAlone() != "":
			skipped = append(skipped, reachResult{m.ID, "skipped", m.leftAlone() + "; once it is on: lmice fleet reach " + pc + " --controller -y again"})
		default:
			targets = append(targets, m)
		}
	}
	return targets, skipped
}

// psQuoted is s as a PowerShell single-quoted string, in ASCII, for a
// script lmice runs and for a line a person pastes alike: a script
// reaches Windows PowerShell on stdin (powershellStdin), read in the
// console's code page, so a character beyond ASCII (a name with é) is
// spelled from its code point, ('Jos' + [char]0x00E9), which Constrained
// Language Mode allows. Plain ASCII stays one quoted string. PowerShell
// also ends a quoted string at the typographic quotes U+2018 to U+201B,
// which are beyond ASCII and so spelled as [char] too: only ' is doubled.
func psQuoted(s string) string {
	var parts []string
	var run strings.Builder
	for _, r := range s {
		if r < 128 {
			if r == '\'' {
				run.WriteByte('\'')
			}
			run.WriteRune(r)
			continue
		}
		if run.Len() > 0 {
			parts = append(parts, "'"+run.String()+"'")
			run.Reset()
		}
		for _, u := range utf16.Encode([]rune{r}) {
			parts = append(parts, fmt.Sprintf("[char]0x%04X", u))
		}
	}
	if len(parts) == 0 {
		return "'" + run.String() + "'"
	}
	if run.Len() > 0 {
		parts = append(parts, "'"+run.String()+"'")
	}
	if !strings.HasPrefix(parts[0], "'") {
		// [char] + [char] would add numbers; a string first makes it text.
		parts = append([]string{"''"}, parts...)
	}
	return "(" + strings.Join(parts, " + ") + ")"
}

// reachWindowsScript lets the PC's key line in on a Windows PC of the fleet,
// where Windows' SSH server reads an administrator's keys:
// %ProgramData%\ssh\administrators_authorized_keys, as lmice's join put the
// fleet key there (windows-ssh.ps1). The file is kept as .bak-DATE first,
// the line recorded in lmice's record (%ProgramData%\LinuxMice\added.txt) so
// lmice's uninstall takes it out again, and the same key in another line
// stops it, as on Linux (reachCheckScript). It runs as an administrator
// over SSH, whose environment the account's own programs set
// (HKCU\Environment), so ProgramData and icacls.exe are found as Windows
// names their folders (serverJoinProgramDataScript), never through
// %ProgramData% or PATH, and it uses .NET alone, no cmdlet, whose module
// would load from the account's own PSModulePath.
func reachWindowsScript(entry, blob, date string) string {
	return reachWindowsScriptIn(entry, blob, date, serverJoinProgramDataScript)
}

// reachWindowsScriptIn is reachWindowsScript with ProgramData as the
// PowerShell expression programData names it (a test's own folder).
func reachWindowsScriptIn(entry, blob, date, programData string) string {
	return `$ErrorActionPreference = 'Stop'
try {
  $programData = ` + programData + `
  $f = [IO.Path]::Combine($programData, 'ssh', 'administrators_authorized_keys')
  $line = ` + psQuoted(entry) + `
  $blob = ` + psQuoted(blob) + `
  $lines = @()
  if ([IO.File]::Exists($f)) { $lines = @([IO.File]::ReadAllLines($f)) }
  if ($lines -contains $line) { "already=$f"; exit 0 }
  foreach ($l in $lines) {
    if ($l.Contains($blob)) { "error=this key is in $f already, with another address or other options: take that line out first, then fleet reach again"; exit 0 }
  }
  $nl = [Environment]::NewLine
  $b = ''
  $before = ''
  if ([IO.File]::Exists($f)) {
    $b = $f + '.bak-` + strings.ReplaceAll(date, "'", "''") + `'
    if ([IO.File]::Exists($b)) { $b = $b + '-' + [DateTime]::Now.ToString('HHmmss') }
    [IO.File]::Copy($f, $b)
    $text = [IO.File]::ReadAllText($f)
    if ($text.Length -gt 0 -and -not $text.EndsWith([string][char]10)) { $before = $nl }
  }
  [IO.File]::AppendAllText($f, $before + $line + $nl)
  $null = & ([IO.Path]::Combine([Environment]::SystemDirectory, 'icacls.exe')) $f /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F'
  $rec = [IO.Path]::Combine($programData, 'LinuxMice', 'added.txt')
  $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($rec))
  $recorded = @()
  if ([IO.File]::Exists($rec)) { $recorded = @([IO.File]::ReadAllLines($rec)) }
  if ($recorded -notcontains "key $line") { [IO.File]::AppendAllText($rec, "key $line" + $nl) }
  "added=$f|$b"
} catch { "error=$($_.Exception.Message)" }
`
}

// withController is a fleet file's text with pc named in [fleet]
// controllers (added to the names there, or a new line after [fleet]), and
// whether it changed.
func withController(text, pc string) (string, bool) {
	if namesController(text, pc) {
		return text, false
	}
	lines := strings.Split(text, "\n")
	in := false
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			if in {
				break
			}
			in = t == "[fleet]"
			if in {
				continue
			}
		}
		if in {
			key, value, ok := strings.Cut(t, "=")
			if ok && strings.TrimSpace(key) == "controllers" {
				names := append(splitNames(strings.Trim(strings.TrimSpace(value), `"`)), pc)
				lines[i] = fmt.Sprintf("controllers = %q", strings.Join(names, ", "))
				return strings.Join(lines, "\n"), true
			}
		}
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "[fleet]" {
			added := append([]string{}, lines[:i+1]...)
			added = append(added, fmt.Sprintf("controllers = %q", pc))
			return strings.Join(append(added, lines[i+1:]...), "\n"), true
		}
	}
	return "[fleet]\n" + fmt.Sprintf("controllers = %q\n", pc) + text, true
}

// controllerFile is one file written onto the controller PC: its path under
// the account's home folder, with / between the parts, and its content.
type controllerFile struct {
	Path string
	Data []byte
}

// controllerCopy is what a controller PC needs, read on this controller:
// the fleet file (marked as a copy), keys.toml, the tweaks, this device's
// own device list and the host keys it pinned, with this machine's own host
// key added (it never pinned itself).
func controllerCopy(fleetFile, fleetText, this, date string) ([]controllerFile, error) {
	folder := filepath.Dir(fleetFile)
	// A fleet lmice.toml holds is shared by lmice alone, never by a
	// repository: the mark says so, and the PC then takes no checkout's
	// fleet file over it (fleetcheckout.go).
	from := ""
	if _, _, ok, _ := fleetFromSettings(folder); ok {
		from = ", " + controllerFromSettings
	}
	mark := fmt.Sprintf("%s%s (lmice fleet reach --controller, %s%s): change the fleet file there, never here; the next fleet reach --controller writes this again\n", controllerCopyMark, this, date, from)
	files := []controllerFile{{".config/linuxmice/fleet/" + filepath.Base(fleetFile), []byte(mark + fleetText)}}
	if raw, err := os.ReadFile(filepath.Join(folder, "keys.toml")); err == nil {
		files = append(files, controllerFile{".config/linuxmice/fleet/keys.toml", raw})
	}
	// The coding agents' skills settings, which `lmice agents setup` on the
	// PC reads (agentssetup.go).
	if text, ok := controllerSkillsSettings(); ok {
		files = append(files, controllerFile{".config/linuxmice/skills.toml", []byte(text)})
	}
	tweaks, _ := filepath.Glob(filepath.Join(folder, "tweaks", "*.toml"))
	sort.Strings(tweaks)
	for _, t := range tweaks {
		if raw, err := os.ReadFile(t); err == nil {
			files = append(files, controllerFile{".config/linuxmice/fleet/tweaks/" + filepath.Base(t), raw})
		}
	}
	list, err := os.ReadFile(fleetConfigPath(""))
	if err != nil {
		return nil, fmt.Errorf("this device's own device list: %w", err)
	}
	files = append(files, controllerFile{".config/linuxmice/fleet.toml", list})
	// This controller's holds, the PC's first copy (controllerholds.go):
	// each command there reads them again from here when it answers.
	holds, err := os.ReadFile(holdsPath())
	if err != nil {
		holds = []byte(fmt.Sprintf("{\"schema_version\": %q, \"holds\": []}\n", holdsSchema))
	}
	files = append(files, controllerFile{".local/state/linuxmice/holds-controller.json", holds})
	known, _ := os.ReadFile(fleetKnownHosts(fleetKeyPath()))
	text := strings.TrimRight(string(known), "\n")
	if host := thisHostKey(); host != "" && !strings.Contains("\n"+text, "\n"+this+" ") {
		text += "\n" + this + " " + host
	}
	// The host keys of the fleet file's ssh:// sources, as this controller
	// trusts them (sourcehosts.go), so the PC's clones check them.
	sources, _ := sourceHostLines(fleetText)
	for _, l := range sources {
		if !pinnedHost(text, strings.Fields(l)[0]) {
			text += "\n" + l
		}
	}
	files = append(files, controllerFile{".local/state/linuxmice/fleet/known_hosts", []byte(strings.TrimLeft(text, "\n") + "\n")})
	return files, nil
}

// controllerCopyScript writes files under the PC's home folder (each file
// there before kept as .bak-DATE when it differs). It refuses, writing
// nothing, when the PC's fleet folder holds a fleet file of its own (not a
// controller's copy): its own fleet stays as it is.
func controllerCopyScript(files []controllerFile, date string) string {
	// Each file goes in as the text it is, a line at a time (psQuoted
	// spells a character beyond ASCII from its code point), never as Base64
	// decoded and written (a dropper's shape, which Defender looks for).
	var list []string
	for _, f := range files {
		var lines []string
		for _, line := range strings.Split(string(f.Data), "\n") {
			lines = append(lines, psQuoted(strings.TrimSuffix(line, "\r")))
		}
		list = append(list, "@{ Rel = "+psQuoted(f.Path)+"; Text = (@("+strings.Join(lines, ", ")+") -join \"`n\") }")
	}
	return `$ErrorActionPreference = 'Stop'
try {
  $folder = Join-Path $env:USERPROFILE '.config\linuxmice\fleet'
  foreach ($o in @(Get-ChildItem -LiteralPath $folder -Filter *.toml -File -ErrorAction SilentlyContinue)) {
    if (@('hardware.toml', 'net.toml', 'repos.toml', 'keys.toml') -contains $o.Name) { continue }
    if (-not ("$(Get-Content -LiteralPath $o.FullName -TotalCount 1)".StartsWith(` + psQuoted(controllerCopyMark) + `))) {
      "error=$($o.FullName) is a fleet file of this PC's own, not a copy: nothing was written"; exit 0
    }
  }
  foreach ($p in @(` + strings.Join(list, ", ") + `)) {
    $rel = $p.Rel
    $f = Join-Path $env:USERPROFILE $rel
    New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null
    if (Test-Path -LiteralPath $f) {
      if ([IO.File]::ReadAllText($f) -ceq $p.Text) { "same=$rel"; continue }
      $b = "$f.bak-` + date + `"
      if (Test-Path -LiteralPath $b) { $b = "$b-" + (Get-Date -Format HHmmss) }
      Copy-Item -LiteralPath $f -Destination $b
    }
    [IO.File]::WriteAllText($f, $p.Text)
    "wrote=$rel"
  }
} catch { "error=$($_.Exception.Message)" }
`
}

// makeController names pc in the fleet file's [fleet] controllers
// (committed in the fleet folder) and writes the copy onto it.
func makeController(pcMachine Machine, this, date string) reachResult {
	path, err := fleetFilePath()
	if err != nil {
		return reachResult{pcMachine.ID, "failed", "the fleet file: " + err.Error()}
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return reachResult{pcMachine.ID, "failed", err.Error()}
	}
	text, changed := withController(string(raw), pcMachine.ID)
	if changed {
		if err := writeCommitted(path, text, 0o644, "fleet reach: "+pcMachine.ID+" a controller of the fleet"); err != nil {
			return reachResult{pcMachine.ID, "failed", "the fleet file: " + err.Error()}
		}
	}
	files, err := controllerCopy(path, text, this, date)
	if err != nil {
		return reachResult{pcMachine.ID, "failed", err.Error()}
	}
	output, _, err := scriptOn(pcMachine, this, "", controllerCopyScript(files, date), 120*time.Second)
	answer := lineValues(output)
	switch {
	case err != nil:
		return reachResult{pcMachine.ID, "failed", err.Error()}
	case answer["error"] != "":
		return reachResult{pcMachine.ID, "failed", answer["error"]}
	}
	wrote := 0
	for _, l := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "wrote=") {
			wrote++
		}
	}
	if wrote == 0 && !strings.Contains(output, "same=") {
		return reachResult{pcMachine.ID, "failed", "the copy was not confirmed written: " + cmp.Or(lastLine(output), "no answer")}
	}
	named := "named in [fleet] controllers of " + filepath.Base(path)
	if !changed {
		named = "named in [fleet] controllers already"
	}
	detail := fmt.Sprintf("%s; %d of %d files of the copy written (fleet file, keys, tweaks, device list, pinned host keys), the rest unchanged", named, wrote, len(files))
	if _, missing := sourceHostLines(text); len(missing) > 0 {
		detail += fmt.Sprintf("; no ed25519 host key for %s in this controller's ~/.ssh/known_hosts, so lmice agents setup on %s does not clone from it: pull from it here once (ssh pins its key then), then fleet reach --controller again", strings.Join(missing, ", "), pcMachine.ID)
	}
	return reachResult{pcMachine.ID, "controller", detail}
}

// controllerSkillsSettings are the coding agents' skills settings on this
// controller: the integration that provides agents.skills answers them
// (`lmice skills settings`, its content; ADR 0114: lmice names no
// integrated product), else lmice's own fallback file. A variable, so a
// test reaches neither.
var controllerSkillsSettings = func() (string, bool) {
	if raw, err := lmiceJSON("skills", "settings"); err == nil {
		var answer struct {
			Devices []struct {
				Content string `json:"content"`
				Exists  bool   `json:"exists"`
			} `json:"devices"`
		}
		if json.Unmarshal(raw, &answer) == nil && len(answer.Devices) > 0 && answer.Devices[0].Exists && strings.TrimSpace(answer.Devices[0].Content) != "" {
			return answer.Devices[0].Content, true
		}
	}
	raw, err := config.PartText(fleetHome(), "skills", filepath.Join(fleetHome(), ".config", "linuxmice", "skills.toml"))
	return string(raw), err == nil
}
