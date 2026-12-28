package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// What the Windows reader prints on an Intune laptop (shape as
// tweaks-windows.ps1 writes it; values made up).
const windowsSample = "intune=enrolled\r\n" +
	"change\tpolicy\tdevice/Defender/AllowRealtimeMonitoring\t1\tintune\tdevice/Defender\r\n" +
	"change\tpolicy\tdevice/Defender/AllowCloudProtection\t1\tintune\tdevice/Defender\r\n" +
	"change\tpolicy\tdevice/Update/ActiveHoursStart\t8\tintune\tdevice/Update\r\n" +
	"change\tpolicy\tdevice/Browser/HomePages\tx\tmdm\tdevice/Browser\r\n" +
	"change\tpolicy\tdevice/DataProtection/RevokeOnUnenroll\t1\twindows\tdevice/DataProtection\r\n" +
	"change\tpolicy\tHKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\HideFirstRunExperience\t1\tregistry\tHKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\r\n" +
	"change\tservice\tnssm-thing\tAuto: C:\\tools\\nssm.exe\t\t\r\n" +
	"change\ttask\t\\LinuxMice\\Restart sshd\tReady: powershell.exe -NoProfile\t\t\\LinuxMice\\\r\n" +
	"change\ttask\t\\usb-guard\tReady: powershell.exe -File C:\\guard.ps1\t\t\\\r\n" +
	"change\tfeature\tMicrosoft-Windows-Subsystem-Linux\ton\t\tfeatures\r\n" +
	"change\tbogus\tx\ty\t\t\r\n" +
	"programs=41\r\n" +
	"windows=ok\r\n"

func TestTheWindowsReaderIsReadAsChanges(t *testing.T) {
	w := parseWindowsTweaks(windowsSample)
	if !w.OK || !w.Intune || w.Programs != 41 || len(w.Changes) != 10 {
		t.Fatalf("ok %v intune %v programs %d changes %d", w.OK, w.Intune, w.Programs, len(w.Changes))
	}
	owners := map[string]string{}
	groups := map[string]string{}
	for _, c := range w.Changes {
		owners[c.Item], groups[c.Item] = c.Owner, c.Group
		if !c.windows {
			t.Errorf("%s is not marked as read on Windows", c.Item)
		}
	}
	if owners["device/Defender/AllowRealtimeMonitoring"] != "Intune" || owners[`\LinuxMice\Restart sshd`] != "linuxmice" || owners["device/Browser/HomePages"] != "" || owners["device/DataProtection/RevokeOnUnenroll"] != "Windows" {
		t.Errorf("owners %v", owners)
	}
	if groups["device/Browser/HomePages"] != "device/Browser (another MDM's)" || groups["nssm-thing"] != "services" {
		t.Errorf("groups %v", groups)
	}
	// Cut short: no last line, not OK.
	if parseWindowsTweaks(strings.TrimSuffix(windowsSample, "windows=ok\r\n")).OK {
		t.Error("an answer without its last line counted as whole")
	}
}

func TestAWindowsSideIsExplainedByItsWindowsItems(t *testing.T) {
	tweaks := []Tweak{
		{Name: "usb-guard", What: "blocks new USB devices while locked", Windows: []string{`task:\usb-guard`, "service:gone-service"}},
		{Name: "edge-policies", What: "Edge set up", Why: "set by Intune's ADMX", Windows: []string{`policy:HKLM\SOFTWARE\Policies\Microsoft\Edge\*`}},
		{Name: "linux-only", What: "an alias", Shell: []string{"ll"}},
	}
	mt := windowsSide("laptop/windows", "tweaks/laptop.toml", windowsTweaksOf(tweaks), parseWindowsTweaks(windowsSample))
	if mt.State != "ok" || !mt.Windows || mt.Packages != 41 || len(mt.Tweaks) != 2 {
		t.Fatalf("%+v", mt)
	}
	if mt.Owned["Intune"] != 3 || mt.Owned["linuxmice"] != 1 || mt.Owned["Windows"] != 1 {
		t.Errorf("owned %v", mt.Owned)
	}
	if strings.Join(mt.IntuneAreas, "; ") != "Defender (2); Update (1)" {
		t.Errorf("areas %v", mt.IntuneAreas)
	}
	var left []string
	for _, c := range mt.Unexplained {
		left = append(left, c.Item)
	}
	// Another MDM's policy on an enrolled PC is the organization's.
	if strings.Join(left, ",") != "Microsoft-Windows-Subsystem-Linux,nssm-thing" || mt.Owned["the organization"] != 1 {
		t.Errorf("unexplained %v, owned %v", left, mt.Owned)
	}
	guard := mt.Tweaks[0]
	if guard.Covers != 1 || guard.Missing != 1 || !guard.Items[0].Present || guard.Items[1].Present {
		t.Errorf("usb-guard %+v", guard)
	}
	text := textTweaks(TweaksReport{Machines: []MachineTweaks{mt}})
	for _, want := range []string{"41 programs installed", "1 Windows',", "Intune manages this Windows: 3 setting(s) are Intune's (Defender (2), Update (1))", "--windows KIND:PATTERN", "-d laptop "} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	if bad := windowsSide("x", "f", nil, windowsTweakAnswer{}); bad.State != "error" {
		t.Errorf("a reader that did not finish: %+v", bad)
	}
}

// A Windows PC has no Linux side, so a tweak noted without --windows (lmice
// power's lid setting) is shown on its Windows one, not dropped.
func TestAWindowsPCShowsEveryTweakItHas(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	fleetFile := filepath.Join(dir, "fleet.toml")
	if err := os.Mkdir(filepath.Join(dir, "tweaks"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeText(t, filepath.Join(dir, "tweaks", "pc.toml"), "[[tweak]]\nname = \"power-lid\"\nwhat = \"stays on with its lid closed\"\nwhy = \"\"\n\n[[tweak]]\nname = \"usb-guard\"\nwhat = \"a task\"\nwhy = \"\"\nwindows = [\"task:\\\\usb-guard\"]\n")
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: sshStub(t, "printf '"+strings.ReplaceAll(windowsSample, "\\", "\\\\")+"'")}
	out := machineTweaks(pc, "box", fleetFile, nil)
	if len(out) != 1 || out[0].State != "ok" || len(out[0].Tweaks) != 2 {
		t.Fatalf("%+v", out)
	}
	if lid := out[0].Tweaks[0]; lid.Name != "power-lid" || len(lid.Items) != 0 || lid.Missing != 0 {
		t.Errorf("%+v", lid)
	}
	if !strings.Contains(textTweaks(TweaksReport{Machines: out}), "power-lid") {
		t.Error("the text leaves the tweak out")
	}
}

func TestAWSLDevicesTweaksSplitIntoItsTwoSides(t *testing.T) {
	linux, win, wsl := splitWindows("system\tos\tUbuntu\n" + windowsMark + "\n" + windowsSample)
	if !wsl || !strings.HasPrefix(linux, "system\tos") || !strings.Contains(win, "windows=ok") {
		t.Errorf("%q %q %v", linux, win, wsl)
	}
	if _, _, wsl := splitWindows("system\tos\tDebian\n"); wsl {
		t.Error("a machine without the mark has a Windows side")
	}
	tweaks := []Tweak{{Name: "a", Windows: []string{"service:x"}}, {Name: "b", Shell: []string{"ll"}}, {Name: "c"}, {Name: "d", Paths: []string{"/etc/x"}, Windows: []string{"file:y"}}}
	names := func(ts []Tweak) string {
		var n []string
		for _, t := range ts {
			n = append(n, t.Name)
		}
		return strings.Join(n, "")
	}
	if names(linuxTweaksOf(tweaks)) != "bcd" || names(windowsTweaksOf(tweaks)) != "ad" {
		t.Errorf("linux %s windows %s", names(linuxTweaksOf(tweaks)), names(windowsTweaksOf(tweaks)))
	}
}

func TestWindowsItemsInTheTweaksFile(t *testing.T) {
	for _, bad := range []string{"service", "unit:x", "policy:*", `task:\*`, "service:a\x07b", ":x"} {
		if checkWindowsItem(bad) == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	for _, good := range []string{"service:RustDesk", `task:\LinuxMice\*`, `policy:HKLM\SOFTWARE\Policies\Microsoft\Edge\*`, "file:%USERPROFILE%\\.wslconfig", "feature:OpenSSH.Server"} {
		if err := checkWindowsItem(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	text := "[[tweak]]\nname = \"usb-guard\"\nwhat = \"x\"\nwhy = \"\"\nwindows = [\"task:\\\\usb-guard\", \"policy:HKLM\\\\SOFTWARE\\\\Policies\\\\X\\\\*\"]\n"
	tweaks, err := parseTweaks(text)
	if err != nil || len(tweaks) != 1 || strings.Join(tweaks[0].Windows, " ") != `task:\usb-guard policy:HKLM\SOFTWARE\Policies\X\*` {
		t.Fatalf("%v %+v", err, tweaks)
	}
	if back := renderTweak(tweaks[0], nil); !strings.Contains(back, `windows = ["task:\\usb-guard", "policy:HKLM\\SOFTWARE\\Policies\\X\\*"]`) {
		t.Errorf("written back as:\n%s", back)
	}
	if _, err := parseTweaks("[[tweak]]\nname = \"a\"\nwindows = [\"policy:*\"]\n"); err == nil {
		t.Error("a windows item covering every policy was read")
	}
	// Case does not matter on Windows; * crosses \.
	c := Change{Kind: "policy", Item: `HKLM\SOFTWARE\Policies\Microsoft\Edge\Sub\Value`, windows: true}
	if !covers(Tweak{Windows: []string{`policy:hklm\software\policies\microsoft\edge\*`}}, c) || covers(Tweak{Windows: []string{`service:hklm\*`}}, c) || covers(Tweak{Paths: []string{`HKLM\SOFTWARE\Policies\Microsoft\Edge\Sub\Value`}}, c) {
		t.Error("windows covering")
	}
}

// The reader runs where PowerShell is held to Constrained Language Mode
// (an Intune laptop with App Control) and goes on stdin as it is.
func TestTheWindowsReaderStaysRunnableEverywhere(t *testing.T) {
	if why := powershellStdinRefusal(tweaksWindowsProbe); why != "" {
		t.Errorf("the reader cannot go on stdin: %s", why)
	}
	if bad := regexp.MustCompile(`\[[A-Za-z][\w.]*\]::|New-Object|Add-Type|Invoke-Expression|\biex\b`).FindString(tweaksWindowsProbe); bad != "" {
		t.Errorf("the reader uses %q, which Constrained Language Mode refuses", bad)
	}
	for _, write := range []string{"Set-Item", "New-Item", "Remove-Item", "Set-Service", "Register-ScheduledTask", "reg add", "Stop-", "Start-"} {
		if strings.Contains(tweaksWindowsProbe, write) {
			t.Errorf("the read-only reader holds %q", write)
		}
	}
	if !strings.Contains(tweaksWSLScript(), windowsMark) || !strings.Contains(tweaksWSLScript(), wslPowerShellLine(tweaksWindowsProbe, 60)) {
		t.Error("the WSL part does not print the mark or run the reader")
	}
}

// A tweak naming an installed program's service (a driver's) finds it on the
// reader's has lines, never a change to explain (a tablet driver's service
// showed as gone while it ran).
func TestATweakFindsAnInstalledProgramsService(t *testing.T) {
	raw := "has\tservice\tWTabletServicePro\r\nhas\ttask\t\\Vendor\\Update\r\nhas\tbogus\tx\r\nwindows=ok\r\n"
	w := parseWindowsTweaks(raw)
	if len(w.Has) != 2 || len(w.Changes) != 0 {
		t.Fatalf("has %v changes %v", w.Has, w.Changes)
	}
	tweaks := []Tweak{{Name: "tablet", What: "a driver", Windows: []string{"service:wtabletservicepro", "service:gone-service", `task:\Vendor\*`}}}
	mt := windowsSide("pc", "", tweaks, w)
	items := mt.Tweaks[0].Items
	if !items[0].Present || items[1].Present || !items[2].Present || mt.Tweaks[0].Missing != 1 || len(mt.Unexplained) != 0 {
		t.Errorf("%+v, unexplained %v", mt.Tweaks[0], mt.Unexplained)
	}
}

// A PC's tweak's Windows paths are looked for on the PC: one that is gone
// is gone (an install the tweak records was removed), a Linux path is not
// looked for there, and a path Git Bash rewrote when it was noted says
// what it was meant to be and how to fix the record. A WSL device's
// Windows side leaves the paths to its Linux side.
func TestAPCsTweakPathsAreLookedForOnThePC(t *testing.T) {
	tweaks := []Tweak{
		{Name: "openssh-pq", What: "x", Paths: []string{"C:/Program Files/OpenSSH", "C:/Program Files/Git/Program Files/OpenSSH"}},
		{Name: "dotfile", What: "y", Paths: []string{"~/.wslconfig", "/etc/hosts", "C:/Tools/*.exe"}},
	}
	script := windowsPathsScript(tweaks)
	for _, want := range []string{
		"'path' + \"`t\" + 'C:/Program Files/OpenSSH' + \"`t\" + [int](Test-Path -Path 'C:\\Program Files\\OpenSSH' -ErrorAction SilentlyContinue)\n",
		"[int](Test-Path -Path (Join-Path $HOME '.wslconfig') -ErrorAction SilentlyContinue)\n",
		"Test-Path -Path 'C:\\Tools\\*.exe'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "/etc/hosts") {
		t.Errorf("a Linux path is looked for on Windows:\n%s", script)
	}
	if windowsPathsScript([]Tweak{{Name: "n", Paths: []string{"/etc/x"}}}) != "" {
		t.Error("no Windows path, yet a script")
	}
	raw := "path\tC:/Program Files/OpenSSH\t1\r\npath\tC:/Program Files/Git/Program Files/OpenSSH\t0\r\npath\t~/.wslconfig\t0\r\npath\tC:/Tools/*.exe\t1\r\npath\tbad\t2\r\nwindows=ok\r\n"
	w := parseWindowsTweaks(raw)
	if len(w.Paths) != 4 || !w.Paths["C:/Program Files/OpenSSH"] || w.Paths["~/.wslconfig"] {
		t.Fatalf("%v", w.Paths)
	}
	mt := windowsSide("pc", "", tweaks, w)
	ssh, dot := mt.Tweaks[0], mt.Tweaks[1]
	if len(ssh.Items) != 2 || !ssh.Items[0].Present || !ssh.Items[0].Checked || ssh.Items[1].Present || !ssh.Items[1].Checked || ssh.Missing != 1 {
		t.Fatalf("%+v", ssh)
	}
	if h := ssh.Items[1].Hint; !strings.Contains(h, "Git Bash rewrote") || !strings.Contains(h, "lmice tweaks note openssh-pq -d pc --drop-path 'C:/Program Files/Git/Program Files/OpenSSH' --path 'C:/Program Files/OpenSSH' -y") || ssh.Items[0].Hint != "" {
		t.Errorf("hint %q", h)
	}
	if dot.Missing != 1 || dot.Items[0].Present || dot.Items[1].Checked || !dot.Items[2].Present {
		t.Errorf("%+v", dot)
	}
	text := textTweaks(TweaksReport{Machines: []MachineTweaks{mt}})
	for _, want := range []string{"gone: path C:/Program Files/Git/Program Files/OpenSSH", "! path C:/Program Files/Git/Program Files/OpenSSH: Git Bash rewrote", "could not check: path /etc/hosts"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	// A WSL device's Windows side was not asked for paths: none shown.
	if mt := windowsSide("laptop/windows", "", tweaks, parseWindowsTweaks("windows=ok\r\n")); len(mt.Tweaks[0].Items) != 0 {
		t.Errorf("%+v", mt.Tweaks[0])
	}
}

// Git Bash's rewrites are told from real paths under Git's folder.
func TestMsysRewriteFindsOnlyRewrittenPaths(t *testing.T) {
	for in, want := range map[string]string{
		"C:/Program Files/Git/Program Files/OpenSSH":              "C:/Program Files/OpenSSH",
		"c:/program files/git/ProgramData/x":                      "c:/ProgramData/x",
		"D:/Users/me/AppData/Local/Programs/Git/Windows/System32": "D:/Windows/System32",
		"C:/Program Files/Git/Users/jane/.ssh":                    "C:/Users/jane/.ssh",
	} {
		if got, ok := msysRewrite(in); !ok || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, ok, want)
		}
	}
	for _, real := range []string{"C:/Program Files/Git/usr/bin", "C:/Program Files/Git/etc/gitconfig", "C:/Program Files/OpenSSH", "~/Documents/x", "/etc/x"} {
		if got, ok := msysRewrite(real); ok {
			t.Errorf("%s: a real path taken as rewritten, %q", real, got)
		}
	}
	// And a home path Git Bash expanded from an unquoted ~.
	for _, c := range []struct{ p, home, rest string }{
		{`C:/Users/Jane/.wslconfig`, `C:\Users\Jane`, "/.wslconfig"},
		{`c:/users/jane`, `C:\Users\Jane`, ""},
		{`/home/jane/x`, `/home/jane`, "/x"},
	} {
		if rest, ok := underHome(c.p, c.home); !ok || rest != c.rest {
			t.Errorf("%s under %s: %q %v", c.p, c.home, rest, ok)
		}
	}
	for _, c := range [][2]string{{`C:/Users/JaneDoe/x`, `C:\Users\Jane`}, {`/home/janedoe`, `/home/jane`}, {`D:/data`, `C:\Users\Jane`}} {
		if _, ok := underHome(c[0], c[1]); ok {
			t.Errorf("%s is not under %s", c[0], c[1])
		}
	}
}

// A startup entry an installed app made is that app's (an app's
// own "start at sign-in" is not asked a reason); one no app names stays a
// person's.
func TestAnAppsOwnStartupEntryIsTheApps(t *testing.T) {
	raw := "change\tstartup\tC:\\Users\\x\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Tray.lnk\tC:\\Program Files\\Remote\\remote.exe\tapp:Remote Desk 1.4\tStartup folders\r\n" +
		"change\tstartup\tHKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\GameClient\t\"C:\\Games\\Client\\client.exe\" --background\tapp:Game Client\tRun keys\r\n" +
		"change\tstartup\tHKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\mine\tC:\\tools\\mine.exe\t\tRun keys\r\n" +
		"change\tstartup\tHKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\odd\tC:\\x.exe\tapp:\tRun keys\r\n" +
		"windows=ok\r\n"
	w := parseWindowsTweaks(raw)
	mt := windowsSide("pc", "", nil, w)
	if len(mt.Unexplained) != 2 || mt.Owned["Remote Desk 1.4"] != 1 || mt.Owned["Game Client"] != 1 {
		t.Fatalf("unexplained %v, owned %v", mt.Unexplained, mt.Owned)
	}
	for _, c := range mt.Unexplained {
		if !strings.HasSuffix(c.Item, `\mine`) && !strings.HasSuffix(c.Item, `\odd`) {
			t.Errorf("%s came with an app but is asked a reason", c.Item)
		}
	}
}

func TestAnEnrolledPCsPoliciesAreTheOrganizations(t *testing.T) {
	raw := "change\tpolicy\tHKLM\\SOFTWARE\\Policies\\HP\\Consent\\x\t1\tregistry\tHKLM\\SOFTWARE\\Policies\\HP\\Consent\n" +
		"change\tpolicy\tdevice/Update/x\t1\tmdm\tdevice/Update\n" +
		"change\tpolicy\tdevice/Defender/y\t1\tintune\tdevice/Defender\n" +
		"change\ttask\t\\Reminders\\one\tReady\tregistry\ttasks\n" +
		"intune=enrolled\nwindows=ok\n"
	w := parseWindowsTweaks(raw)
	mt := windowsSide("pc1/windows", "tweaks/pc1.toml", windowsTweaksOf([]Tweak{{Name: "hp-consent", What: "HP's consent set", Windows: []string{`policy:HKLM\SOFTWARE\Policies\HP\Consent\y`}}}), w)
	owners := map[string]string{}
	for _, c := range w.Changes {
		owners[c.Item] = c.Owner
	}
	for _, c := range mt.Unexplained {
		owners[c.Item] = "(unexplained)"
	}
	if mt.Owned["the organization"] != 2 {
		t.Errorf("owned %v", mt.Owned)
	}
	if owners[`\Reminders\one`] != "(unexplained)" {
		t.Errorf("a task is the person's to explain: %v", owners)
	}
	if owners["device/Defender/y"] != "Intune" {
		t.Errorf("Intune's stays Intune's, a task stays the person's: %v", owners)
	}
	w = parseWindowsTweaks(strings.Replace(raw, "intune=enrolled\n", "", 1))
	if mt := windowsSide("pc1/windows", "tweaks/pc1.toml", nil, w); mt.Owned["the organization"] != 0 {
		t.Errorf("a PC no organization manages gives policies to the organization: %v", mt.Owned)
	}
}

// A tweak that names an organization's policy explains it: the person's
// own word comes before the organization's.
func TestATweakExplainsAnOrganizationsPolicyFirst(t *testing.T) {
	raw := "change\tpolicy\tHKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\X\t1\tregistry\tEdge\nintune=enrolled\nwindows=ok\n"
	tweaks := []Tweak{{Name: "edge-policies", What: "Edge set up", Windows: []string{`policy:HKLM\SOFTWARE\Policies\Microsoft\Edge\*`}}}
	mt := windowsSide("pc1/windows", "tweaks/pc1.toml", windowsTweaksOf(tweaks), parseWindowsTweaks(raw))
	if mt.Tweaks[0].Covers != 1 || mt.Owned["the organization"] != 0 {
		t.Errorf("the tweak covers %d, the organization owns %d", mt.Tweaks[0].Covers, mt.Owned["the organization"])
	}
}
