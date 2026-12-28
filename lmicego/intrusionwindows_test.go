package main

import (
	"regexp"
	"strings"
	"testing"
)

// What intrusion-windows.ps1 prints on a Windows PC (its lines as the
// reader writes them; Defender's numbers as Microsoft's classes define
// them: ThreatStatusID 3 Quarantined, 5 Allowed; SeverityID 4 Severe).
var windowsIntrusionSample = strings.Join([]string{
	"os=windows", "now=1794142971", "since=1793538171", "user=jane",
	`own=` + fpOld + `|C:\Users\jane\.ssh\id_ed25519.pub`,
	"journal=ok", "logons=ok",
	"login=publickey|jane|100.64.0.10|" + fpFleet + "|12|1793600000|1794100000",
	`login=rdp|DESKTOP-EXAMPLE1\jane|203.0.113.50||2|1793700000|1793800000`,
	`login=rdp|DESKTOP-EXAMPLE1\jane|192.168.1.20||5|1793700000|1793800000`,
	`key=C:\ProgramData\ssh\administrators_authorized_keys|` + fpFleet + `|linuxmice-fleet@homeserver|ED25519|1792482879`,
	`key=C:\Users\jane\.ssh\authorized_keys|` + fpOther + `|someone@laptop|ED25519|1794000000`,
	`keys-unread=C:\Users\guest`,
	"admin=Administrators|Administrator", "admin=Administrators|jane", "admin=Administrators|helper",
	"defender=Normal|True|True|0",
	"threats=ok",
	`threat=1793900000|Trojan:Win32/Wacatac.B!ml|C:\Users\jane\Downloads\crack.exe|3|4|False`,
	`threat=1794000000|HackTool:Win32/AutoKMS|C:\Users\jane\AppData\Local\Temp\kms.exe|5|2|True`,
	`start=scheduled task \Microsoft\Windows\Update\Helper|decoded text run as a shell (powershell -EncodedCommand)`,
	`start=Run key HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\updater|a program started from a temporary folder, Downloads or the Public folder (C:\Users\jane\AppData\Local\Temp\u.exe)`,
	`envload=HKU\S-1-5-21-1-2-3-1001\Environment|COR_ENABLE_PROFILING|1`,
	`envload=HKU\S-1-5-21-1-2-3-1001\Environment|COR_PROFILER_PATH|C:\Users\jane\AppData\Local\p.dll`,
	`envload=HKU\S-1-5-21-1-2-3-1001\Volatile Environment\1|DOTNET_gcServer|1`,
	`envload=odd line`,
	"done=ok",
}, "\r\n")

func TestOnlyTheDocumentedTelemetryOptOutIsQuiet(t *testing.T) {
	for name, want := range map[string]int{
		"DOTNET_CLI_TELEMETRY_OPTOUT|1":       0,
		"dotnet_cli_telemetry_optout|true":    0,
		"DOTNET_CLI_TELEMETRY_OPTOUT|0":       1,
		"DOTNET_CLI_TELEMETRY_OPTOUT_EXTRA|1": 1,
		"DOTNET_STARTUP_HOOKS|1":              1,
	} {
		var d IntrusionDevice
		judgeEnvLoad(&d, `HKU\example\Environment|`+name)
		if len(d.Findings) != want {
			t.Errorf("%s: got %d findings, want %d", name, len(d.Findings), want)
		}
	}
}

func TestWindowsIntrusionIsReadAndJudged(t *testing.T) {
	d := parseIntrusion("tvpc", strings.ReplaceAll(windowsIntrusionSample, "\r\n", "\n"))
	if d.Status != "ok" || d.System != "windows" || len(d.Logins) != 3 || len(d.Keys) != 2 || len(d.Admins) != 3 || d.Defender == nil || len(d.Threats) != 2 {
		t.Fatalf("%+v", d)
	}
	if !d.Defender.RealTime || d.Defender.Mode != "Normal" || d.Threats[0].Status != "Quarantined" || !d.Threats[0].Handled || d.Threats[1].Handled || !d.Threats[1].Executed || d.Threats[0].Level != "Severe" {
		t.Fatalf("defender %+v threats %+v", d.Defender, d.Threats)
	}
	homeserver := IntrusionDevice{Device: "homeserver", Status: "ok", own: map[string]string{fpFleet: "~/.ssh/x.pub"}}
	seen := map[string]map[string]string{"tvpc": {fpFleet: "2026-11-01"}, "tvpc" + adminsSeen: {"Administrator": "2026-11-01", "jane": "2026-11-01"}}
	got := judgeFleet([]IntrusionDevice{d}, []IntrusionDevice{homeserver}, nil, seen)[0]
	judgeAdmins(&got, nil, seen["tvpc"+adminsSeen])
	rules := map[string][]IntrusionFinding{}
	for _, f := range got.Findings {
		rules[f.Rule] = append(rules[f.Rule], f)
	}
	for rule, n := range map[string]int{"login-outside": 1, "key-new": 1, "admin-new": 1, "defender-threat": 1, "defender-caught": 1, "startup-shell": 2, "env-loader": 2, "env-dotnet": 1} {
		if len(rules[rule]) != n {
			t.Errorf("%d %s finding(s), want %d: %+v", len(rules[rule]), rule, n, got.Findings)
		}
	}
	for _, none := range []string{"login-password", "login-unknown-key"} {
		if len(rules[none]) > 0 {
			t.Errorf("a Remote Desktop logon or a known key raised %s: %+v", none, rules[none])
		}
	}
	if f := rules["login-outside"]; len(f) == 1 && (f[0].Severity != "critical" || !strings.Contains(f[0].Title, "from the internet 2 time(s) over Remote Desktop") || !strings.Contains(f[0].Fix, "Remote Desktop off")) {
		t.Errorf("%+v", f[0])
	}
	if f := rules["defender-threat"]; len(f) == 1 && (f[0].Severity != "critical" || !strings.Contains(f[0].Title, "HackTool:Win32/AutoKMS") || !strings.Contains(f[0].Detail, "Allowed, Moderate, it ran") || strings.Contains(f[0].Title, "Wacatac")) {
		t.Errorf("%+v", f[0])
	}
	if f := rules["defender-caught"]; len(f) == 1 && (f[0].Severity != "warn" || !strings.Contains(f[0].Detail, `in C:\Users\jane\Downloads\crack.exe: Quarantined, Severe`)) {
		t.Errorf("%+v", f[0])
	}
	if f := rules["admin-new"]; len(f) == 1 && (f[0].Severity != "critical" || !strings.Contains(f[0].Title, "helper (Administrators)") || !strings.Contains(f[0].Fix, "lmice intrusion known --admin 'helper' -d tvpc --holder") || !strings.Contains(f[0].Fix, "Remove-LocalGroupMember -SID S-1-5-32-544")) {
		t.Errorf("%+v", f[0])
	}
	// One item a value, each with the line that removes it.
	if f := rules["env-loader"]; len(f) == 2 && (f[1].Severity != "critical" || f[1].Key != `HKU\S-1-5-21-1-2-3-1001\Environment\COR_PROFILER_PATH` || !strings.Contains(f[1].Detail, `p.dll`) || !strings.Contains(f[1].Fix, `reg delete "HKU\S-1-5-21-1-2-3-1001\Environment" /v COR_PROFILER_PATH /f`)) {
		t.Errorf("%+v", f[1])
	}
	if f := rules["env-dotnet"]; len(f) == 1 && (f[0].Severity != "warn" || !strings.Contains(f[0].Fix, `reg delete "HKU\S-1-5-21-1-2-3-1001\Volatile Environment\1" /v DOTNET_gcServer /f`)) {
		t.Errorf("%+v", f[0])
	}
	for _, f := range rules["startup-shell"] {
		if strings.Contains(f.Fix, "grep") || !strings.Contains(f.Title, " runs ") {
			t.Errorf("a Windows start-up place judged as a Linux file: %+v", f)
		}
	}
	text := textIntrusion(IntrusionReport{Days: 7, KnownFile: "keys.toml", Devices: []IntrusionDevice{got}})
	for _, want := range []string{
		`DESKTOP-EXAMPLE1\jane from 203.0.113.50 2x (Remote Desktop)`,
		"jane from 100.64.0.10 12x (homeserver's own key)",
		"may administer it: Administrator (Administrators); jane (Administrators); helper (Administrators; new, nobody said whose)",
		"Windows Defender: Normal, antivirus on, real-time protection on, definitions 0 day(s) old; detections in the window: 2",
		`not read: the keys in C:\Users\guest`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	// The first read of its administrators: their starting point, none new.
	first := parseIntrusion("tvpc", strings.ReplaceAll(windowsIntrusionSample, "\r\n", "\n"))
	judgeAdmins(&first, nil, nil)
	if len(first.Findings) != 0 || first.Admins[2].New {
		t.Errorf("a first read raised %+v", first.Findings)
	}
	// Recorded as known, on this machine only.
	again := parseIntrusion("tvpc", strings.ReplaceAll(windowsIntrusionSample, "\r\n", "\n"))
	judgeAdmins(&again, []KnownAdmin{{Machine: "tvpc", Account: "HELPER", Holder: "Jane's backup account"}}, seen["tvpc"+adminsSeen])
	if len(again.Findings) != 0 || again.Admins[2].Holder != "Jane's backup account" {
		t.Errorf("a recorded administrator was raised: %+v", again.Findings)
	}
	other := parseIntrusion("tvpc", strings.ReplaceAll(windowsIntrusionSample, "\r\n", "\n"))
	judgeAdmins(&other, []KnownAdmin{{Machine: "gamepc-wsl/windows", Account: "helper", Holder: "x"}}, seen["tvpc"+adminsSeen])
	if len(other.Findings) != 1 {
		t.Errorf("an administrator recorded on another machine counted here: %+v", other.Findings)
	}
}

// Windows' built-in Administrator is listed as it is: disabled, as on a
// stock Windows, it is no finding and is not remembered, so turning it on
// later is a new administrator; turned on since the first read, it is
// raised until someone records why.
func TestTheBuiltInAdministratorIsListedAsItIs(t *testing.T) {
	read := func(marks string) IntrusionDevice {
		return parseIntrusion("pc", "os=windows\nuser=jane\nadmin=Administrators|Administrator|"+marks+"\nadmin=Administrators|jane|\ndone=ok\n")
	}
	off := read("builtin,disabled")
	if len(off.Admins) != 2 || !off.Admins[0].Builtin || !off.Admins[0].Disabled || off.Admins[1].Builtin || off.Admins[1].Disabled {
		t.Fatalf("%+v", off.Admins)
	}
	judgeAdmins(&off, nil, map[string]string{"jane": "2026-11-01"})
	if len(off.Findings) != 0 || off.Admins[0].New {
		t.Errorf("a disabled built-in Administrator raised: %+v", off.Findings)
	}
	if text := adminsText(off.Admins); !strings.Contains(text, "Administrator (Administrators; the built-in Administrator; disabled)") {
		t.Errorf("%s", text)
	}
	seen := rememberKeys(map[string]map[string]string{}, []IntrusionDevice{off}, "2026-12-08")
	if _, kept := seen["pc"+adminsSeen]["Administrator"]; kept || seen["pc"+adminsSeen]["jane"] == "" {
		t.Errorf("remembered %v", seen)
	}
	// Turned on after that: new, and nobody said whose.
	on := read("builtin")
	judgeAdmins(&on, nil, seen["pc"+adminsSeen])
	if len(on.Findings) != 1 || on.Findings[0].Rule != "admin-new" || !strings.Contains(on.Findings[0].Title, "Administrator (Administrators)") {
		t.Errorf("turned on: %+v", on.Findings)
	}
	// On since the first read: its own warning, until it is recorded.
	there := read("builtin")
	judgeAdmins(&there, nil, map[string]string{"Administrator": "2026-11-01", "jane": "2026-11-01"})
	if len(there.Findings) != 1 || there.Findings[0].Rule != "admin-builtin" || there.Findings[0].Severity != "warn" ||
		!strings.Contains(there.Findings[0].Title, "built-in Administrator (Administrator) is turned on") ||
		!strings.Contains(there.Findings[0].Fix, "lmice intrusion known --admin 'Administrator' -d pc --holder") || !strings.Contains(there.Findings[0].Fix, "Disable-LocalUser -Name 'Administrator'") {
		t.Errorf("on since the first read: %+v", there.Findings)
	}
	recorded := read("builtin")
	judgeAdmins(&recorded, []KnownAdmin{{Machine: "pc", Account: "Administrator", Holder: "Windows LAPS"}}, map[string]string{"Administrator": "2026-11-01", "jane": "2026-11-01"})
	if len(recorded.Findings) != 0 {
		t.Errorf("a recorded built-in Administrator raised: %+v", recorded.Findings)
	}
	// The reader marks them by the SID, not the name.
	if !strings.Contains(intrusionWindowsProbe, "-500$") || !strings.Contains(intrusionWindowsProbe, "'disabled'") {
		t.Error("the reader does not mark the built-in Administrator")
	}
}

// What a Windows account may not read without an administrator is said,
// with the step that would let it; an Administrators group not read is
// never taken as empty (its starting point would make every member new).
func TestWindowsIntrusionSaysWhatItCouldNotRead(t *testing.T) {
	raw := "os=windows\nuser=jane\njournal=no-access\nlogons=no-access\nadmins-unread=Failed to compare two elements in the array.\ndefender-unread=Invalid class\nthreats=no-access\ndone=ok\n"
	d := parseIntrusion("gamepc-wsl/windows", raw)
	joined := strings.Join(d.Unread, "\n")
	for _, want := range []string{"OpenSSH/Operational", "Add-LocalGroupMember -SID S-1-5-32-573 -Member jane", "Remote Desktop logons", "Administrators group: Failed to compare", "Windows Defender's state (Invalid class)", "Get-MpThreatDetection was refused"} {
		if !strings.Contains(joined, want) {
			t.Errorf("unread lacks %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "usermod") {
		t.Errorf("a Linux step for Windows:\n%s", joined)
	}
	seen := rememberKeys(map[string]map[string]string{}, []IntrusionDevice{d}, "2026-11-08")
	if _, ok := seen["gamepc-wsl/windows"+adminsSeen]; ok {
		t.Errorf("an unread Administrators group became a starting point: %v", seen)
	}
	judgeAdmins(&d, nil, nil)
	if len(d.Findings) != 0 {
		t.Errorf("%+v", d.Findings)
	}
}

// A WSL device answers for its Linux and, after the mark, for its Windows.
func TestAWSLDeviceAnswersForItsWindows(t *testing.T) {
	linux := "user=jane\njournal=ok\npkg=ok\nadmin=sudo|jane\ndone=ok\n"
	got := intrusionAnswer("gamepc-wsl", linux+intrusionWindowsMark+"\n"+strings.ReplaceAll(windowsIntrusionSample, "\r\n", "\n"))
	if len(got) != 2 || got[0].Device != "gamepc-wsl" || got[0].System != "linux" || got[1].Device != "gamepc-wsl/windows" || got[1].System != "windows" || len(got[1].Threats) != 2 {
		t.Fatalf("%+v", got)
	}
	if got[0].Admins[0].Account != "jane" || len(got[0].Threats) != 0 {
		t.Errorf("the Linux part took the Windows lines: %+v", got[0])
	}
	cut := intrusionAnswer("gamepc-wsl", linux+intrusionWindowsMark+"\nos=windows\nuser=jane\n")
	if cut[1].Status != "error" || !strings.Contains(cut[1].Detail, "WSL interop") {
		t.Errorf("a Windows part cut short: %+v", cut[1])
	}
	if only := intrusionAnswer("sparebox", linux); len(only) != 1 {
		t.Errorf("a machine without WSL: %+v", only)
	}
	script := wslPowerShell(intrusionWindowsMark, intrusionWindowsScript(7), wslIntrusionSeconds)
	if !strings.Contains(script, "echo '"+intrusionWindowsMark+"'") || !strings.Contains(script, wslPowerShellLine(intrusionWindowsScript(7), 45)) {
		t.Errorf("the WSL part does not print the mark or run the reader on stdin:\n%.400s", script)
	}
}

// The reader goes on stdin as it is (no blank line in a here-string, ASCII
// only), runs where PowerShell is held to Constrained Language Mode,
// changes nothing, and prints only lines intrusion reads.
func TestTheWindowsIntrusionReaderStaysRunnable(t *testing.T) {
	script := intrusionWindowsScript(31)
	if why := powershellStdinRefusal(script); why != "" {
		t.Errorf("the reader cannot go on stdin: %s", why)
	}
	if !strings.HasPrefix(script, "$days = 31\n") || strings.Contains(script, "\n#") {
		t.Errorf("the window or the comments:\n%.300s", script)
	}
	// [Environment] is one of the types Constrained Language Mode allows:
	// the reader's first lines take Windows' own folders from it.
	for _, bad := range regexp.MustCompile(`\[[A-Za-z][\w.]*\]::|New-Object|Add-Type|Invoke-Expression`).FindAllString(intrusionWindowsProbe, -1) {
		if bad != "[Environment]::" {
			t.Errorf("the reader uses %q, which Constrained Language Mode refuses", bad)
		}
	}
	for _, write := range []string{"Set-", "New-Item", "Remove-", "Add-LocalGroupMember", "Register-", "Unregister-", "Disable-", "Enable-", "reg add", "Stop-", "Start-", "Out-File", "> "} {
		if strings.Contains(intrusionWindowsProbe, write) {
			t.Errorf("the read-only reader holds %q", write)
		}
	}
	known := map[string]bool{}
	for _, k := range []string{"os", "now", "since", "user", "own", "journal", "logons", "login", "key", "keys-unread", "keys-unread-tool", "admin", "admins-unread", "defender", "defender-unread", "threats", "threat", "start", "run", "run-unread", "envload", "error", "done"} {
		known[k] = true
	}
	for _, m := range regexp.MustCompile(`(?m)["']([a-z-]+)=`).FindAllStringSubmatch(intrusionWindowsProbe, -1) {
		if !known[m[1]] {
			t.Errorf("the reader prints %s=, which intrusion does not read", m[1])
		}
	}
	for _, k := range []string{"journal", "logons", "login", "key", "admin", "defender", "threats", "threat", "start", "run", "done"} {
		if !strings.Contains(intrusionWindowsProbe, k+"=") {
			t.Errorf("the reader never prints %s=", k)
		}
	}
}
