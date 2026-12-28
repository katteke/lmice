package main

// The ClickFix shapes, one list for every part of lmice that asks: the
// shapes Microsoft names in ClickFix attacks ("nested execution chains,
// proxy command abuse, encoding schemes such as Base64",
// docs/reference/microsoft-defender.md), for which Defender stopped one
// script of ours as Trojan:Win32/ClickFix.PM!MTB on 2026-11-21. Three
// parts ask it: lmice's own code (TestNothingWeRunOnWindowsLooksLikeClickFix),
// fleet exec before it hands a Windows PC a command (windowsExecCommand),
// and intrusion's read of a Windows machine's own start-up places
// (intrusion-windows.ps1: scheduled tasks, Run and RunOnce keys, Startup
// folders, services and WMI event subscriptions), judged below. A shape
// missed is added here, never in one caller's own copy.

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/probe"
)

// clickFixShape is one shape: its name as lmice says it, and the pattern
// that finds it on one line of a command or script.
type clickFixShape struct {
	name string
	re   *regexp.Regexp
	// codeOnly: refused in lmice's own code only. Encoding to Base64 runs
	// nothing; lmice's code goes without it all the same.
	codeOnly bool
	// covers: the wider shape this one names more precisely, left out of
	// a list that holds this one.
	covers string
}

// The -Command shape: PowerShell takes any prefix of -Command (-c, -com).
const psCommand = `\s-c(o(m(m(a(n(d)?)?)?)?)?)?\s+[^-\s]`

var clickFixShapes = []clickFixShape{
	{name: "-EncodedCommand", re: regexp.MustCompile(`(?i)-enc(odedcommand)?\b|-ec\s+[A-Za-z0-9+/=]{8,}|\b(powershell|pwsh)(\.exe)?["']?\s([^\n]*\s)?-e[a-z]*\s+[A-Za-z0-9+/=]{20,}`)},
	{name: "Base64 decoded", re: regexp.MustCompile(`(?i)FromBase64String`)},
	{name: "Base64 encoded", re: regexp.MustCompile(`(?i)ToBase64String`), codeOnly: true},
	{name: "Invoke-Expression", re: regexp.MustCompile(`(?i)Invoke-Expression|\biex\b`)},
	{name: "a script block from a string", re: regexp.MustCompile(`(?i)\[ScriptBlock\]::Create`)},
	{name: "a download run as code", re: regexp.MustCompile(`(?i)(DownloadString|DownloadData|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Net\.WebClient)[^\n]*(\biex\b|Invoke-Expression|\[ScriptBlock\]::Create)|(\biex\b|Invoke-Expression)[^\n]*(DownloadString|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b)`), covers: "Invoke-Expression"},
	{name: "a hidden PowerShell with its script inline", re: regexp.MustCompile(`(?i)\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-w[a-z]*\s+["']?hidden\b[^\n]*` + psCommand), covers: "PowerShell -Command in a command line"},
	// -Command - (stdin) is how lmice runs a script; -Command with the
	// script in the command line is a PowerShell nested in a command line.
	{name: "PowerShell -Command in a command line", re: regexp.MustCompile(`(?i)(\b(powershell|pwsh)(\.exe)?\b|-Argument\b)[^\n]*` + psCommand)},
	{name: "mshta or rundll32 with a web address", re: regexp.MustCompile(`(?i)\b(mshta|rundll32)(\.exe)?["']?\s[^\n]*\b(https?|javascript|vbscript):`)},
	{name: "a download by certutil or bitsadmin", re: regexp.MustCompile(`(?i)\bcertutil(\.exe)?["']?\s[^\n]*[-/]urlcache|\bbitsadmin(\.exe)?["']?\s[^\n]*/transfer`)},
	{name: "regsvr32 loading a script from the web", re: regexp.MustCompile(`(?i)\bregsvr32(\.exe)?["']?\s[^\n]*/i:\s*["']?https?:`)},
	{name: "a command interpreter nested in another", re: regexp.MustCompile(`(?i)\bcmd(\.exe)?["']?(\s+/[a-z]\S*)*\s+/[ck]\s[^\n]*\b(cmd(\.exe)?["']?(\s+/[a-z]\S*)*\s+/[ck]\s|powershell|pwsh)`)},
}

// clickFixShapesOf names the shapes in text that no Windows machine should
// run (all but the codeOnly ones), a precise one in place of the wider one
// it covers.
func clickFixShapesOf(text string) []string {
	var names []string
	for _, s := range clickFixShapes {
		if !s.codeOnly && s.re.MatchString(text) {
			names = append(names, s.name)
		}
	}
	for _, s := range clickFixShapes {
		if s.covers != "" && slices.Contains(names, s.name) {
			names = removeName(names, s.covers)
		}
	}
	return names
}

func removeName(names []string, name string) []string {
	var out []string
	for _, n := range names {
		if n != name {
			out = append(out, n)
		}
	}
	return out
}

// ClickFixStart is one start-up place on a Windows machine whose command
// has a ClickFix shape, as intrusion reports it.
type ClickFixStart struct {
	// Kind: task, run key, startup (a Startup folder's file), service, wmi.
	Kind  string `json:"kind"`
	Where string `json:"where"`
	// Author and Created: the task's author, and when the task or file
	// was made (a task's registration date, else its file's); empty when
	// Windows does not say.
	Author  string   `json:"author,omitempty"`
	Created string   `json:"created,omitempty"`
	RunAs   string   `json:"run_as,omitempty"`
	Shapes  []string `json:"shapes"`
	// Action: what it runs, at most clickFixActionMax characters, each
	// Base64 payload replaced by what kind it is and secret-looking values
	// withheld.
	Action  string   `json:"action"`
	Payload []string `json:"payload,omitempty"`
	// Known: the recorded tweak or the change log record that explains
	// it; New: made in the last 7 days and nothing explains it.
	Known string `json:"known,omitempty"`
	New   bool   `json:"new,omitempty"`
	// Plain: the same job without a shape; Fix: the commands that replace
	// or remove it, Admin when they need an administrator.
	Plain   string `json:"plain"`
	Fix     string `json:"fix"`
	Admin   bool   `json:"admin,omitempty"`
	created int64
}

// clickFixActionMax is the most of a command intrusion shows.
const clickFixActionMax = 200

// clickFixNewDays: an entry made this recently that nothing explains is
// critical.
const clickFixNewDays = 7

// clickFixExpected are start-up entries Windows or a PC's maker ships with
// a shape: each by its exact place and exact command (case and runs of
// spaces aside), never by folder, so a task added beside one is still
// read. Empty: on the Windows 11 PC read on 2026-12-07, none of Microsoft's
// tasks had a shape (its rundll32 tasks name no web address; its
// \Microsoft\Windows\Hotpatch\Monitoring runs cmd /d /c with a .cmd file,
// no second interpreter). An entry comes from a real machine's read, with
// why.
var clickFixExpected = []struct{ where, command, why string }{}

func clickFixIsExpected(where, command string) bool {
	norm := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }
	for _, e := range clickFixExpected {
		if strings.EqualFold(e.where, where) && norm(e.command) == norm(command) {
			return true
		}
	}
	return false
}

// readClickFixStarts reads the reader's run= lines (a start-up place that
// runs a script host: run=KIND|WHERE|AUTHOR|CREATED|RUNAS|COMMAND, the
// command last, as it may hold |) and run-unread= lines. Only an entry
// with a shape is kept, and of its command only the shortened form.
func readClickFixStarts(d *IntrusionDevice, raw string) {
	for _, kv := range probe.Lines(raw) {
		name, value := kv.Key, strings.TrimRight(kv.Value, "\r")
		switch {
		case name == "run-unread":
			d.Unread = append(d.Unread, value)
		case name == "run":
			if s, ok := clickFixStart(value, d.Device, d.User); ok {
				d.ClickFix = append(d.ClickFix, s)
			}
		}
	}
}

func clickFixStart(value, device, user string) (ClickFixStart, bool) {
	f := strings.SplitN(value, "|", 6)
	if len(f) != 6 {
		return ClickFixStart{}, false
	}
	command := f[5]
	shapes := clickFixShapesOf(command)
	if len(shapes) == 0 || clickFixIsExpected(f[1], command) {
		return ClickFixStart{}, false
	}
	s := ClickFixStart{Kind: f[0], Where: f[1], Author: f[2], RunAs: f[4], Shapes: shapes}
	if at, err := strconv.ParseInt(f[3], 10, 64); err == nil && at > 0 {
		s.created, s.Created = at, stamp(at)
	}
	s.Action, s.Payload = clickFixShown(command)
	s.Admin = clickFixNeedsAdmin(s.Kind, s.Where, s.RunAs, user)
	s.Plain, s.Fix = clickFixRepair(s, command, device)
	return s, true
}

var (
	// base64Run is a run long enough to be a payload rather than a word.
	base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)
	// secretArg is a value given to a parameter or key named as a secret
	// (-Password X, token=X, Authorization: Bearer X, ConvertTo-SecureString
	// 'X'): withheld from what is shown, whatever its shape; a variable or
	// the next parameter is no value. redact.go withholds the secrets
	// unambiguous by their own shape.
	secretArg = regexp.MustCompile(`(?i)((?:^|[^a-z0-9])(?:pass(?:word|wd)?|pwd|token|secret|api[-_]?key|apikey|credential|authorization(?:\s*:\s*bearer)?|bearer|convertto-securestring)["']?\s*[:= ]\s*["']?)([^\s"';,|()$-][^\s"';,|)]{3,})`)
	webURL    = regexp.MustCompile(`(?i)\b(https?|ftp)://`)
	psLike    = regexp.MustCompile(`\$\w|\b[A-Z][a-z]+-[A-Z]\w+`)
)

// clickFixShown is a command as intrusion shows it: each Base64 payload
// replaced by what kind it is, secrets withheld, spaces collapsed, cut at
// clickFixActionMax; and the payloads' kinds.
func clickFixShown(command string) (string, []string) {
	var kinds []string
	shown := base64Run.ReplaceAllStringFunc(programName(command), func(b string) string {
		kind := payloadKind(b)
		if kind == "" {
			return b
		}
		kinds = append(kinds, kind)
		return fmt.Sprintf("<Base64, %d chars: %s>", len(b), kind)
	})
	shown, _ = withholdSecrets(shown)
	shown = secretArg.ReplaceAllString(shown, "${1}<withheld>")
	shown = strings.Join(strings.Fields(shown), " ")
	if utf8.RuneCountInString(shown) > clickFixActionMax {
		shown = string([]rune(shown)[:clickFixActionMax-3]) + "..."
	}
	return shown, kinds
}

// programName is a command with its program, first, by its file name
// rather than its whole path, so the shortened form keeps the arguments.
func programName(command string) string {
	program, rest := command, ""
	if strings.HasPrefix(command, `"`) {
		if i := strings.Index(command[1:], `"`); i >= 0 {
			program, rest = command[1:i+1], command[i+2:]
		}
	} else if i := strings.IndexByte(command, ' '); i >= 0 {
		program, rest = command[:i], command[i:]
	}
	return program[strings.LastIndex(program, `\`)+1:] + rest
}

// payloadKind says what a Base64 run decodes to, never what it says: a
// program, an archive, compressed data, or text (PowerShell or not, its
// lines, the shapes in it, whether it holds a web address or a
// secret-looking value). "" when it does not decode.
func payloadKind(b string) string {
	raw, err := base64.StdEncoding.DecodeString(b)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(b, "="))
	}
	if err != nil || len(raw) < 16 {
		return ""
	}
	var text string
	switch {
	case bytes.HasPrefix(raw, []byte("MZ")):
		return "a Windows program"
	case bytes.HasPrefix(raw, []byte("PK\x03\x04")):
		return "a zip archive"
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		return "gzip-compressed data, unpacked when it runs"
	case utf16Text(raw):
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
		}
		text = string(utf16.Decode(units))
	case utf8.Valid(raw) && printable(string(raw)):
		text = string(raw)
	default:
		return "binary data"
	}
	kind := "text"
	if psLike.MatchString(text) {
		kind = "PowerShell"
	}
	kind += fmt.Sprintf(", %d line(s)", strings.Count(strings.TrimSpace(text), "\n")+1)
	if shapes := clickFixShapesOf(text); len(shapes) > 0 {
		kind += ", holding " + strings.Join(shapes, ", ")
	}
	if webURL.MatchString(text) {
		kind += ", with a web address"
	}
	if holdsSecret(text) || secretArg.MatchString(text) {
		kind += ", with a secret-looking value"
	}
	return kind
}

// utf16Text: text as PowerShell's -EncodedCommand holds it, UTF-16LE,
// mostly ASCII (most high bytes zero).
func utf16Text(raw []byte) bool {
	if len(raw)%2 != 0 {
		return false
	}
	zero := 0
	for i := 1; i < len(raw); i += 2 {
		if raw[i] == 0 {
			zero++
		}
	}
	return zero*10 >= len(raw)/2*8
}

func printable(s string) bool {
	bad := 0
	for _, r := range s {
		if r < 32 && r != '\n' && r != '\r' && r != '\t' {
			bad++
		}
	}
	return bad*20 <= len(s)
}

// clickFixNeedsAdmin: a task that runs as another account, a machine-wide
// Run key or Startup folder, a service or a WMI subscription is an
// administrator's to change.
func clickFixNeedsAdmin(kind, where, runAs, user string) bool {
	switch kind {
	case "task":
		account := runAs[strings.LastIndex(runAs, `\`)+1:]
		return account == "" || !strings.EqualFold(account, user)
	case "run key":
		return !strings.HasPrefix(strings.ToUpper(where), "HKCU")
	case "startup":
		return strings.Contains(strings.ToLower(where), `\programdata\`)
	}
	return true
}

// scriptFile is a script or program named in a command, the last one: what
// a chain of interpreters ends in.
var scriptFile = regexp.MustCompile(`(?i)[a-z]:\\[^"'<>|*?\r\n]*?\.(cmd|bat|ps1|exe)\b`)

// clickFixRepair is the same job in the plain form, and the commands that
// put it in place or take the entry away (keeping a copy).
func clickFixRepair(s ClickFixStart, command, device string) (string, string) {
	parent, leaf := s.Where, s.Where
	if i := strings.LastIndex(s.Where, `\`); i >= 0 {
		parent, leaf = s.Where[:i+1], s.Where[i+1:]
	}
	file := strings.Map(func(r rune) rune {
		if r < 128 && (r == ' ' || r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return r
		}
		return '-'
	}, leaf)
	script := `$f = "$env:USERPROFILE\Scripts\` + file + `.ps1"`
	plainPS := `powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "SCRIPT.ps1"`
	nestedOnly := len(s.Shapes) == 1 && s.Shapes[0] == "a command interpreter nested in another"
	web := false
	for _, n := range s.Shapes {
		web = web || strings.Contains(n, "web") || strings.Contains(n, "download")
	}
	end := ""
	if m := scriptFile.FindAllString(command, -1); len(m) > 0 {
		end = m[len(m)-1]
	}
	plain := "the script it runs, saved as a .ps1 file, run with -File: " + plainPS
	save := "save the script it runs (the text the Base64 or -Command holds) as " + `$env:USERPROFILE\Scripts\` + file + ".ps1, then "
	args := ""
	switch {
	case web:
		plain = "nothing fetched and run at start: what it fetches saved as a file, read, and run with -File: " + plainPS
		save = "save what it fetches, once read and found right, as " + `$env:USERPROFILE\Scripts\` + file + ".ps1, then "
	case nestedOnly && end != "":
		plain = "the file the chain ends in as the action itself, with no cmd /c start around it: " + end
		save, script = "", ""
	case nestedOnly:
		plain = "the program or .cmd the chain ends in as the action itself, with no cmd /c start around it"
	case strings.HasSuffix(strings.ToLower(end), ".ps1"):
		// A script file already, given what it decodes as arguments.
		plain = `the script it already runs, with -File and its arguments as plain text, none decoded from Base64: powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "` + end + `" ARGUMENTS`
		save, script, args = "write the arguments it decodes as plain text in place of ARGUMENTS, then ", "$f = "+psQuoted(end), " ARGUMENTS"
	}
	who := "in PowerShell on " + device
	if s.Admin {
		who = "in an administrator PowerShell on " + device + " (an administrator's step)"
	}
	newAction := `(New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $f + '"` + args + `'))`
	value := `('powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $f + '"` + args + `')`
	if nestedOnly && end != "" {
		newAction = "(New-ScheduledTaskAction -Execute " + psQuoted(end) + ")"
		value = psQuoted(end)
	}
	if script != "" {
		script += "; "
	}
	switch s.Kind {
	case "task":
		at := "-TaskPath " + psQuoted(parent) + " -TaskName " + psQuoted(leaf)
		return plain, fmt.Sprintf("%s: %sreplace its action: %sSet-ScheduledTask %s -Action %s; or, if it is not needed, keep a copy and remove it: Export-ScheduledTask %s | Out-File %s; Unregister-ScheduledTask %s -Confirm:$false",
			who, save, script, at, newAction, at, `"$HOME\`+file+`.xml"`, at)
	case "run key":
		key := strings.Replace(strings.TrimSuffix(parent, `\`), `\`, `:\`, 1)
		at := "-Path " + psQuoted(key) + " -Name " + psQuoted(leaf)
		return plain, fmt.Sprintf("%s: %sreplace its value: %sSet-ItemProperty %s -Value %s; or keep a copy and remove it: reg export %s %s; Remove-ItemProperty %s",
			who, save, script, at, value, psQuoted(strings.TrimSuffix(parent, `\`)), `"$HOME\`+file+`.reg"`, at)
	case "startup":
		return plain, fmt.Sprintf("%s: %sput a shortcut to %s in its place; or move it out of the Startup folder, kept: Move-Item -LiteralPath %s -Destination $HOME", who, save, plainPS, psQuoted(s.Where))
	case "service":
		return plain, fmt.Sprintf("%s: look at it (Get-CimInstance Win32_Service -Filter \"Name='%s'\" | Format-List *); if nobody made it, stop it from starting: Set-Service -Name %s -StartupType Disabled", who, strings.ReplaceAll(leaf, "'", ""), psQuoted(leaf))
	}
	return plain, fmt.Sprintf("%s: look at its binding (Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding); if nobody made it, remove the binding that names %s (| Remove-CimInstance)", who, psQuoted(leaf))
}

// clickFixChangeLog is this machine's change log (lmice changes), read once
// a run (a variable for tests).
var clickFixChangeLog = sync.OnceValue(func() []LoggedChange {
	raw, err := os.ReadFile(changes.Path())
	if err != nil {
		return nil
	}
	lines := changeLines(string(raw))
	records, _ := parseChangeLines("", lines, len(lines)+1, true)
	return records
})

// tweakKind is the kind lmice tweaks names a start-up place by.
var tweakKind = map[string]string{"task": "task", "run key": "startup", "startup": "startup", "service": "service"}

// clickFixKnown is what explains an entry: a recorded tweak that names it,
// or a record of lmice's change log whose command or change names it.
func clickFixKnown(s ClickFixStart, tweaks []Tweak) string {
	if kind := tweakKind[s.Kind]; kind != "" {
		for _, t := range tweaks {
			if windowsCovers(t, Change{Kind: kind, Item: s.Where}) {
				return "tweak " + t.Name
			}
		}
	}
	leaf := strings.ToLower(s.Where[strings.LastIndex(s.Where, `\`)+1:])
	if len(leaf) < 4 {
		return ""
	}
	for _, c := range clickFixChangeLog() {
		if strings.Contains(strings.ToLower(c.Command+" "+c.Change), leaf) {
			return fmt.Sprintf("lmice's change log, %s: %s", stamp(c.At), c.Command)
		}
	}
	return ""
}

// judgeClickFixStarts raises the start-up places with a shape: critical
// for those made in the last clickFixNewDays days that nothing explains, a
// warning for the rest (the fleet's rule is that nothing on Windows looks
// like this, recorded or not).
func judgeClickFixStarts(d *IntrusionDevice, tweaks []Tweak) {
	now := intrusionNow()
	var fresh, rest []ClickFixStart
	for i := range d.ClickFix {
		s := &d.ClickFix[i]
		s.Known = clickFixKnown(*s, tweaks)
		s.New = s.Known == "" && s.created > 0 && now.Sub(time.Unix(s.created, 0)) < clickFixNewDays*24*time.Hour
		if s.New {
			fresh = append(fresh, *s)
		} else {
			rest = append(rest, *s)
		}
	}
	why := "Microsoft Defender stops a command of this shape as Trojan:Win32/ClickFix, and it is how a pasted attack stays on a machine; lmice runs PowerShell only as a .ps1 file with -File or as text on standard input. "
	if len(fresh) > 0 {
		d.add("startup-clickfix-new", fmt.Sprintf("%d start-up place(s) made in the last %d days, unknown to lmice's change log and tweaks, run code in a ClickFix shape: %s", len(fresh), clickFixNewDays, clickFixNames(fresh)),
			why+clickFixDetail(fresh, d.Device), clickFixFix(fresh, d.Device, "if nobody you know made it, treat the machine as broken into (lmice intrusion's other signs, Windows Security's Protection history); "), "")
	}
	if len(rest) > 0 {
		d.add("startup-clickfix", fmt.Sprintf("%d start-up place(s) run code in a shape Defender's ClickFix detection looks for: %s", len(rest), clickFixNames(rest)),
			why+clickFixDetail(rest, d.Device), clickFixFix(rest, d.Device, ""), "")
	}
}

func clickFixNames(starts []ClickFixStart) string {
	var names []string
	for _, s := range starts {
		names = append(names, s.Where)
	}
	return listOf(names, 3, nil)
}

// clickFixDetail is each entry in a sentence, the first four whole.
func clickFixDetail(starts []ClickFixStart, device string) string {
	var parts []string
	for i, s := range starts {
		if i == 4 {
			parts = append(parts, fmt.Sprintf("And %d more (lmice intrusion -d %s -o json lists each, under clickfix).", len(starts)-i, threatDevice(device)))
			break
		}
		made := "made " + cmp.Or(s.Created, "at a time Windows does not say")
		made += ", by " + cmp.Or(s.Author, "an author not recorded")
		if s.RunAs != "" {
			made += ", runs as " + s.RunAs
		}
		if s.Known != "" {
			made += "; known: " + s.Known
		}
		parts = append(parts, fmt.Sprintf("%s %s (%s): %s; runs: %s.", s.Kind, s.Where, made, strings.Join(s.Shapes, ", "), s.Action))
	}
	return strings.Join(parts, " ")
}

// clickFixFix is the first entry's fix, and where the others' are.
func clickFixFix(starts []ClickFixStart, device, first string) string {
	fix := first + "the plain form: " + starts[0].Plain + "; " + starts[0].Fix
	if len(starts) > 1 {
		fix += fmt.Sprintf("; the others alike (each one's own fix: lmice intrusion -d %s -o json, under clickfix)", threatDevice(device))
	}
	return fix
}
