package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fakePC is a Windows PC as debloat-windows.ps1 answers for it: the steps
// lmice handed the script are read back from the script text (data lines,
// as psQuoted wrote them), set when the script applies, and every one
// answered with its value. Nothing reaches a real machine.
type fakePC struct {
	now    map[string]string // KIND:TARGET -> value as the script prints it
	admin  bool
	mdm    string
	refuse map[string]bool // keys Windows does not take
	runs   int
	sets   []string
	// lastScript is the script of the last run.
	lastScript string
}

var fakeStep = regexp.MustCompile(`(?m)^\$steps \+= ,@\('(\d+)', '((?:[^']|'')*)', '((?:[^']|'')*)', '((?:[^']|'')*)', '((?:[^']|'')*)'\)$`)

// stock is what a fresh Windows holds for a key the test did not set.
func (f *fakePC) value(kind, target string) string {
	if v, ok := f.now[kind+":"+target]; ok {
		return v
	}
	switch kind {
	case "service":
		return "auto"
	case "appx":
		if !f.admin {
			return "unread"
		}
		return "installed,provisioned"
	case "task":
		return "enabled"
	case "feature":
		return "on"
	}
	return "absent"
}

// raw is a value as the script prints it (a registry value as reg.exe does).
func raw(kind, v string) string {
	if kind != "reg" && kind != "policy" || v == "absent" {
		return v
	}
	typ, data, _ := strings.Cut(v, ":")
	switch typ {
	case "dword":
		return "REG_DWORD 0x" + hexOf(data) // reg.exe prints hex
	case "sz":
		return "REG_SZ " + data
	}
	return v
}

func hexOf(decimal string) string {
	var n uint64
	for _, c := range decimal {
		n = n*10 + uint64(c-'0')
	}
	const digits = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 16 {
		s = string(digits[n%16]) + s
	}
	return s
}

func (f *fakePC) run(m Machine, this, script string, _ time.Duration) (string, error) {
	f.runs++
	f.lastScript = script
	apply := strings.Contains(script, "$apply = $true")
	un := func(s string) string { return strings.ReplaceAll(s, "''", "'") }
	var b strings.Builder
	b.WriteString("admin=")
	if f.admin {
		b.WriteString("yes\n")
	} else {
		b.WriteString("no\n")
	}
	b.WriteString("user=PC\\alex\n")
	if f.mdm != "" {
		b.WriteString("mdm=" + f.mdm + "\n")
	}
	steps := fakeStep.FindAllStringSubmatch(script, -1)
	if apply {
		for _, s := range steps {
			kind, target, set := un(s[2]), un(s[3]), un(s[4])
			if set == "" {
				continue
			}
			if f.refuse[kind+":"+target] {
				b.WriteString("error=" + s[1] + "|Access is denied\n")
				continue
			}
			f.sets = append(f.sets, kind+":"+target+"="+set)
			f.now[kind+":"+target] = set
		}
	}
	for _, s := range steps {
		kind, target := un(s[2]), un(s[3])
		b.WriteString("now=" + s[1] + "|" + raw(kind, f.value(kind, target)) + "\n")
	}
	b.WriteString("debloat=ok\n")
	return b.String(), nil
}

// asDebloatPC is this PC (lmice.exe's own) as a fake one, with a fleet
// folder for its tweaks, its own HOME.
func asDebloatPC(t *testing.T) (*fakePC, string) {
	t.Helper()
	home, _ := asWindows(t, "")
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	if err := os.MkdirAll(fleet, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleet, "test.toml"), []byte("[fleet]\nname = \"test\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pc := &fakePC{now: map[string]string{}, admin: true, refuse: map[string]bool{}}
	old := debloatRunner
	debloatRunner = pc.run
	t.Cleanup(func() { debloatRunner = old })
	return pc, fleet
}

func debloatTweakFile(t *testing.T, fleet string) string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(fleet, "tweaks", "*.toml"))
	if len(files) != 1 {
		t.Fatalf("tweak files: %v", files)
	}
	raw, _ := os.ReadFile(files[0])
	if _, err := parseTweaks(string(raw)); err != nil {
		t.Fatalf("the tweaks file lmice wrote does not read: %v\n%s", err, raw)
	}
	return string(raw)
}

func TestTheDebloatCatalogueReadsAndHoldsNothingRefused(t *testing.T) {
	items := debloatCatalogue()
	if len(items) != 14 {
		t.Fatalf("%d items, want the 11 kept from WinUtil's Essential tweaks, Edge and OneDrive turned off, and OneDrive uninstalled", len(items))
	}
	for _, it := range items {
		// OneDrive's removal alone is in extra, which a fleet's join does
		// not apply.
		if want := map[bool]string{true: "extra", false: "essential"}[it.ID == "onedrive-removed"]; it.Level != want || !strings.Contains(it.Source, "WinUtil") && !strings.Contains(it.Source, "learn.microsoft.com") {
			t.Errorf("%s: level %q, source %q", it.ID, it.Level, it.Source)
		}
		for _, a := range it.Actions {
			low := strings.ToLower(a.String())
			for _, never := range []string{"defender", "windefend", "wuauserv", "windowsupdate", "bitlocker", "fvevol", "enablelua", "mpssvc", "firewall", "smartscreen", "securityhealth", "wscsvc", "edgeupdate", "update task"} {
				if strings.Contains(low, never) {
					t.Errorf("%s: %s touches %s, which the catalogue never does (ADR 0131)", it.ID, a, never)
				}
			}
			// Edge is turned off, never removed; OneDrive is removed only by
			// its own uninstaller, in onedrive-removed.
			onedriveGone := it.ID == "onedrive-removed" && a.String() == "uninstall:OneDriveSetup.exe=absent"
			if (strings.Contains(low, "edge") || strings.Contains(low, "onedrive")) && a.Kind != "reg" && !onedriveGone {
				t.Errorf("%s: %s: Edge and OneDrive are turned off by registry values only", it.ID, a)
			}
		}
	}
	if !strings.Contains(debloatCatalogueText, "Copyright (c) 2022 CT Tech Group LLC") {
		t.Fatal("WinUtil's MIT notice is gone from the catalogue")
	}
}

func TestTheDebloatCatalogueRefusesWhatItDoesNotTake(t *testing.T) {
	head := "[[item]]\nid = \"x\"\ntitle = \"X\"\nlevel = \"essential\"\nwhy = \"y\"\nsource = \"s\"\n"
	for name, body := range map[string]string{
		"a script":               "script = [\"Remove-Item C:\\\\\"]\n",
		"an unknown root":        "reg = [\"HKU\\\\S-1\\\\X\\\\Y=dword:1\"]\n",
		"a bad dword":            "reg = [\"HKLM\\\\SOFTWARE\\\\X\\\\Y=dword:-1\"]\n",
		"a service type":         "service = [\"DiagTrack=stopped\"]\n",
		"a task value":           "task = [\"\\\\Microsoft\\\\X=gone\"]\n",
		"a feature value":        "feature = [\"Recall=removed\"]\n",
		"a store without app":    "reg = [\"HKLM\\\\SOFTWARE\\\\X\\\\Y=dword:1\"]\nstore = [\"Microsoft.X=9NBLGGH4R32N\"]\n",
		"Edge removed":           "appx = [\"Microsoft.MicrosoftEdge.Stable\"]\n",
		"OneDrive removed":       "appx = [\"Microsoft.OneDriveSync\"]\n",
		"Edge's updates off":     "service = [\"edgeupdate=disabled\"]\n",
		"Edge's update task":     "task = [\"\\\\MicrosoftEdgeUpdateTaskMachineCore=disabled\"]\n",
		"Edge's update policy":   "reg = [\"HKLM\\\\SOFTWARE\\\\Policies\\\\Microsoft\\\\EdgeUpdate\\\\UpdateDefault=dword:0\"]\n",
		"OneDrive's update task": "task = [\"\\\\OneDrive Standalone Update Task-S-1-5-21-1=disabled\"]\n",
		"Edge uninstalled":       "uninstall = [\"MicrosoftEdge.exe\"]\n",
		"another uninstaller":    "uninstall = [\"Teams.exe\"]\n",
		"a command line":         "uninstall = [\"OneDriveSetup.exe /uninstall & calc\"]\n",
		"an uninstall reinstall": "uninstall = [\"OneDriveSetup.exe=installed\"]\n",
		"nothing":                "",
	} {
		if _, err := parseDebloatCatalogue(head + body); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	twice := head + "reg = [\"HKLM\\\\SOFTWARE\\\\X\\\\Y=dword:1\"]\n" + strings.Replace(head, `"x"`, `"z"`, 1) + "reg = [\"HKLM\\\\SOFTWARE\\\\X\\\\Y=dword:0\"]\n"
	if _, err := parseDebloatCatalogue(twice); err == nil || !strings.Contains(err.Error(), "in both") {
		t.Fatalf("one value in two items: %v", err)
	}
	if items, err := parseDebloatCatalogue(head + "appx = [\"Microsoft.BingNews\"]\nstore = [\"Microsoft.BingNews=9WZDNCRFHVFW\"]\n"); err != nil || items[0].Actions[0].Value != "absent" || items[0].Store["Microsoft.BingNews"] == "" {
		t.Fatalf("an app with its Store id: %+v %v", items, err)
	}
}

func TestTheReadersValuesAreLmices(t *testing.T) {
	for raw, want := range map[string]string{"REG_DWORD 0x1": "dword:1", "REG_DWORD 0xffffffff": "dword:4294967295", "REG_SZ Deny": "sz:Deny", "REG_SZ ": "sz:", "REG_SZ a|b c": "sz:a|b c",
		"REG_QWORD 0x10": "qword:16", "REG_EXPAND_SZ %X%": "expandsz:%X%", "REG_BINARY 00ff": "other:REG_BINARY", "absent": "absent"} {
		if got := debloatValue("reg", raw); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
	}
	// A line the PC did not finish is an error, never a half answer.
	if _, err := parseDebloatRead("admin=yes\nnow=0|absent\n", []debloatStep{{Kind: "reg", Target: `HKLM\A\B`}}); err == nil {
		t.Fatal("an answer without its last line was taken")
	}
}

// The script gets its steps as data: a value with a quote stays a string.
func TestTheDebloatScriptGetsItsStepsAsData(t *testing.T) {
	script := debloatScriptFor(true, []debloatStep{{Kind: "reg", Target: `HKCU\X\Y`, Set: "sz:it's'; Remove-Item C:\\"}})
	if !strings.Contains(script, `$steps += ,@('0', 'reg', 'HKCU\X\Y', 'sz:it''s''; Remove-Item C:\', '')`) || !strings.Contains(script, "$apply = $true") || strings.Contains(script, "@STEPS@") {
		t.Fatalf("the steps:\n%s", script)
	}
	if strings.Contains(script, "EncodedCommand") || strings.Contains(script, "ScriptBlock") || strings.Contains(script, "Invoke-Expression") {
		t.Fatal("the script builds code at run time")
	}
}

func TestDebloatApplyShowsThePlanAndAsksFirst(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	pc.now["service:DiagTrack"] = "delayed-auto"
	var out strings.Builder
	err := run([]string{"debloat", "apply", "telemetry"}, &out)
	if !errors.Is(err, cli.ErrNeedsApproval) || cli.ExitCode(err) != 3 {
		t.Fatalf("no -y and no terminal: %v", err)
	}
	for _, want := range []string{`reg:HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection\AllowTelemetry: absent -> dword:0`, "service:DiagTrack: delayed-auto -> disabled", `HKCU is PC\alex's`} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in the plan:\n%s", want, out.String())
		}
	}
	if len(pc.sets) != 0 {
		t.Fatalf("set before it was approved: %v", pc.sets)
	}
	out.Reset()
	if err := run([]string{"debloat", "apply", "telemetry", "-n", "-o", "json"}, &out); cli.ExitCode(err) != 0 || len(pc.sets) != 0 {
		t.Fatalf("-n: %v %v", err, pc.sets)
	}
	var plan struct {
		Plan []debloatState `json:"plan"`
	}
	if json.Unmarshal([]byte(out.String()), &plan) != nil || len(plan.Plan) != 1 || len(plan.Plan[0].Changes) != 14 {
		t.Fatalf("the plan as JSON:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(fleet, "tweaks")); err == nil {
		t.Fatal("a plan recorded a tweak")
	}
}

// A PC with no fleet folder has nowhere to record a change's value before,
// so debloat undo could never put it back: the apply is refused before
// anything changes, naming the command that makes the folder.
func TestDebloatApplyIsRefusedWithoutAFleetFolderToRecordIn(t *testing.T) {
	home, _ := asWindows(t, "")
	pc := &fakePC{now: map[string]string{"service:DiagTrack": "delayed-auto"}, admin: true, refuse: map[string]bool{}}
	old := debloatRunner
	debloatRunner = pc.run
	t.Cleanup(func() { debloatRunner = old })
	for _, args := range [][]string{{"-y"}, {"-n"}, {"-y", "-o", "json"}} {
		var out strings.Builder
		err := run(append([]string{"debloat", "apply", "telemetry"}, args...), &out)
		if err == nil || cli.ExitCode(err) == 0 || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "lmice fleet standalone") {
			t.Fatalf("%v: %v\n%s", args, err, out.String())
		}
		if len(pc.sets) != 0 || strings.Contains(pc.lastScript, "$apply = $true") {
			t.Fatalf("%v: Windows changed: %v", args, pc.sets)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "linuxmice", "fleet")); !os.IsNotExist(err) {
		t.Fatalf("a fleet folder was made: %v", err)
	}
}

func TestDebloatApplySetsReadsBackAndRecordsTheValueBefore(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	pc.now["service:DiagTrack"] = "delayed-auto"
	pc.now[`reg:HKCU\Software\Microsoft\Siuf\Rules\NumberOfSIUFInPeriod`] = "dword:0" // already so: not lmice's change
	var out strings.Builder
	if err := run([]string{"debloat", "apply", "telemetry", "activity-history", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if pc.value("service", "DiagTrack") != "disabled" || pc.value("reg", `HKLM\SOFTWARE\Policies\Microsoft\Windows\System\PublishUserActivities`) != "dword:0" {
		t.Fatalf("not set: %v", pc.sets)
	}
	file := debloatTweakFile(t, fleet)
	tweaks, _ := parseTweaks(file)
	var tel Tweak
	for _, tw := range tweaks {
		if tw.Name == "debloat-telemetry" {
			tel = tw
		}
	}
	if tel.Source != "lmice debloat" || !strings.HasPrefix(tel.Undo, "lmice debloat undo telemetry -d ") {
		t.Fatalf("the tweak: %+v", tel)
	}
	before, _ := parseDebloatState(tel.Before)
	after, _ := parseDebloatState(tel.After)
	if before["service:DiagTrack"] != "delayed-auto" || after["service:DiagTrack"] != "disabled" || before[`reg:HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection\AllowTelemetry`] != "absent" {
		t.Fatalf("before %v after %v", before, after)
	}
	if _, ok := before[`reg:HKCU\Software\Microsoft\Siuf\Rules\NumberOfSIUFInPeriod`]; ok {
		t.Fatal("a value that was already so is recorded as lmice's change")
	}
	if !strings.Contains(file, `policy:HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System\\PublishUserActivities`) {
		t.Fatalf("lmice tweaks would call a value under Policies unexplained:\n%s", file)
	}
	record, _ := os.ReadFile(filepath.Join(os.Getenv("HOME"), "changes.jsonl"))
	if !strings.Contains(string(record), "debloat.apply") {
		t.Fatalf("not in the change log: %s", record)
	}
	// Applied, then nothing to do.
	out.Reset()
	sets := len(pc.sets)
	if err := run([]string{"debloat", "apply", "telemetry", "-y"}, &out); err != nil || len(pc.sets) != sets || !strings.Contains(out.String(), "nothing to change") {
		t.Fatalf("again: %v %v\n%s", err, pc.sets, out.String())
	}
}

func TestDebloatApplyReportsAValueWindowsDidNotTake(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	pc.refuse["service:WerSvc"] = true
	var out strings.Builder
	err := run([]string{"debloat", "apply", "telemetry", "-y"}, &out)
	if err == nil || !strings.Contains(err.Error(), "service:WerSvc is auto, not disabled (Access is denied)") {
		t.Fatalf("%v", err)
	}
	// What did take is recorded; what did not is not lmice's change.
	file := debloatTweakFile(t, fleet)
	if strings.Contains(file, "WerSvc") || !strings.Contains(file, "service:DiagTrack=disabled") {
		t.Fatalf("the record:\n%s", file)
	}
}

func TestDebloatRefusesAnMDMPCAndAPolicysValue(t *testing.T) {
	pc, _ := asDebloatPC(t)
	pc.mdm = "MS DM Server"
	err := run([]string{"debloat", "apply", "--level", "essential", "-y"}, new(strings.Builder))
	if err == nil || !strings.Contains(err.Error(), "enrolled in an MDM") || len(pc.sets) != 0 {
		t.Fatalf("an Intune PC: %v %v", err, pc.sets)
	}
	pc.mdm = ""
	// An MDM's telemetry setting (its provider named) and a Group Policy's
	// delivery optimization value.
	pc.now[`policy:HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\System\AllowTelemetry`] = "dword:1"
	pc.now[`reg:HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode`] = "dword:1"
	var out strings.Builder
	if err := run([]string{"debloat", "apply", "telemetry", "delivery-optimization", "consumer-features", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, s := range pc.sets {
		if strings.Contains(s, "DiagTrack") || strings.Contains(s, "DODownloadMode") {
			t.Fatalf("changed what a policy holds: %v", pc.sets)
		}
	}
	if !strings.Contains(out.String(), "telemetry") || !strings.Contains(out.String(), "held by a policy") || !strings.Contains(pc.value("reg", `HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent\DisableWindowsConsumerFeatures`), "dword:1") {
		t.Fatalf("held items said, the rest applied:\n%s\n%v", out.String(), pc.sets)
	}
}

func TestDebloatSaysTheNextStepWithoutAnAdministrator(t *testing.T) {
	pc, _ := asDebloatPC(t)
	pc.admin = false
	err := run([]string{"debloat", "apply", "location", "-y"}, new(strings.Builder))
	if err == nil || !strings.Contains(err.Error(), "not an administrator") || !strings.Contains(err.Error(), "net localgroup Administrators alex /add") || !strings.Contains(err.Error(), "lmice debloat apply location -d ") || len(pc.sets) != 0 {
		t.Fatalf("%v %v", err, pc.sets)
	}
	// An app is read by an administrator only: that needs one too.
	if err := run([]string{"debloat", "apply", "widgets", "-y"}, new(strings.Builder)); err == nil || !strings.Contains(err.Error(), "not an administrator") {
		t.Fatalf("widgets without an administrator: %v", err)
	}
	// HKCU alone does not.
	if err := run([]string{"debloat", "apply", "end-task", "-y"}, new(strings.Builder)); err != nil || len(pc.sets) != 1 {
		t.Fatalf("an HKCU value: %v %v", err, pc.sets)
	}
}

func TestDebloatUndoPutsBackOnlyWhatIsStillLmices(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	pc.now["service:MapsBroker"] = "delayed-auto"
	if err := run([]string{"debloat", "apply", "services-manual", "location", "-y"}, new(strings.Builder)); err != nil {
		t.Fatal(err)
	}
	// Someone set the location service by hand since.
	pc.now["service:lfsvc"] = "manual"
	var out strings.Builder
	if err := run([]string{"debloat", "undo", "--all", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if pc.value("service", "MapsBroker") != "delayed-auto" || pc.value("service", "SharedAccess") != "auto" {
		t.Fatalf("not put back as recorded: %v", pc.now)
	}
	if pc.value("reg", `HKLM\SYSTEM\Maps\AutoUpdateEnabled`) != "dword:0" || pc.value("service", "lfsvc") != "manual" {
		t.Fatalf("an item changed since was touched: %v", pc.now)
	}
	if !strings.Contains(out.String(), "service:lfsvc is now manual, lmice set disabled") {
		t.Fatalf("the skip is not said:\n%s", out.String())
	}
	file := debloatTweakFile(t, fleet)
	tweaks, _ := parseTweaks(file)
	if len(tweaks) != 1 || tweaks[0].Name != "debloat-location" || !strings.Contains(file, "# undone on ") || !strings.Contains(file, `# name = "debloat-services-manual"`) {
		t.Fatalf("the undone record is not kept as a comment, or the skipped one went:\n%s", file)
	}
	record, _ := os.ReadFile(filepath.Join(os.Getenv("HOME"), "changes.jsonl"))
	if !strings.Contains(string(record), "debloat.undo") {
		t.Fatalf("not in the change log: %s", record)
	}
}

// OneDrive's Run entry holds a quoted path with a space: taken away, then
// written back by the undo exactly as it was, through the tweaks file.
func TestDebloatUndoPutsOneDrivesQuotedRunEntryBackWhole(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	key := `reg:HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive`
	was := `sz:"C:\Users\a b\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background`
	pc.now[key] = was
	var out strings.Builder
	if err := run([]string{"debloat", "apply", "onedrive-autostart", "-y"}, &out); err != nil || pc.now[key] != "absent" {
		t.Fatalf("%v %v\n%s", err, pc.now, out.String())
	}
	if _, err := parseTweaks(debloatTweakFile(t, fleet)); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"debloat", "undo", "onedrive-autostart", "-y"}, &out); err != nil || pc.now[key] != was {
		t.Fatalf("not put back whole: %v %q\n%s", err, pc.now[key], out.String())
	}
}

func TestDebloatUndoOfAnAppWithoutAStoreIDSaysSo(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	var out strings.Builder
	if err := run([]string{"debloat", "apply", "widgets", "-n"}, &out); cli.ExitCode(err) != 0 || !strings.Contains(out.String(), "one-way: no Store id is known for Microsoft.WidgetsPlatformRuntime") {
		t.Fatalf("the plan does not say it is one-way: %v\n%s", err, out.String())
	}
	if err := run([]string{"debloat", "apply", "widgets", "-y"}, new(strings.Builder)); err != nil || pc.value("appx", "MicrosoftWindows.Client.WebExperience") != "absent" {
		t.Fatalf("%v %v", err, pc.now)
	}
	out.Reset()
	if err := run([]string{"debloat", "undo", "widgets", "-y"}, &out); err != nil || !strings.Contains(out.String(), "cannot be reinstalled by lmice") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if tweaks, _ := parseTweaks(debloatTweakFile(t, fleet)); len(tweaks) != 1 {
		t.Fatal("the record of an app still removed went")
	}
}

func TestDebloatSeesAnItemThatWentBack(t *testing.T) {
	pc, _ := asDebloatPC(t)
	if err := run([]string{"debloat", "apply", "wpbt", "end-task", "-y"}, new(strings.Builder)); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := run([]string{"debloat"}, &out); err != nil || !strings.Contains(out.String(), "applied      wpbt") {
		t.Fatalf("applied: %v\n%s", err, out.String())
	}
	// A feature update put a value back.
	delete(pc.now, `reg:HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\DisableWpbtExecution`)
	sets := len(pc.sets)
	out.Reset()
	err := run([]string{"debloat", "-o", "json"}, &out)
	if !errors.Is(err, cli.ErrFound) || cli.ExitCode(err) != 4 {
		t.Fatalf("drift is exit 4: %v", err)
	}
	var report struct {
		Devices   []debloatDevice    `json:"devices"`
		Attention []debloatAttention `json:"attention"`
	}
	if json.Unmarshal([]byte(out.String()), &report) != nil || len(report.Attention) != 1 || !strings.Contains(report.Attention[0].Fix, "lmice debloat apply wpbt -d ") || !strings.Contains(report.Attention[0].Detail, "is absent again, lmice set dword:1") {
		t.Fatalf("the Attention item:\n%s", out.String())
	}
	if len(pc.sets) != sets {
		t.Fatal("the drift check set something: it only warns")
	}
}

// A tweaks file written by hand or before debloat reads as it did; a
// before or after line lmice does not know is refused with its line.
func TestTweaksWithAndWithoutBeforeRead(t *testing.T) {
	old := "[[tweak]]\nname = \"ssh\"\nwhat = \"x\"\nwhy = \"\"\nwindows = [\"service:sshd\"]\n"
	if tw, err := parseTweaks(old); err != nil || len(tw) != 1 || tw[0].Before != nil {
		t.Fatalf("%+v %v", tw, err)
	}
	for _, bad := range []string{`before = ["sh:rm -rf /=x"]`, `after = ["reg:HKLM\\A=dword:1"]`, `before = ["service:Diag Track=auto"]`} {
		if _, err := parseTweaks(old + bad + "\n"); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
	good := old + "before = [\"reg:HKLM\\\\SOFTWARE\\\\X\\\\Y=absent\", \"service:DiagTrack=boot\"]\nafter = [\"reg:HKLM\\\\SOFTWARE\\\\X\\\\Y=dword:0\", \"service:DiagTrack=disabled\"]\n"
	tw, err := parseTweaks(good)
	if err != nil || len(tw[0].After) != 2 {
		t.Fatalf("%v", err)
	}
	if again, err := parseTweaks(writeTweaks("pc", tw)); err != nil || len(again[0].Before) != 2 {
		t.Fatalf("written and read again: %v", err)
	}
}

func TestDebloatWordsAreRefusedBeforeAnythingRuns(t *testing.T) {
	pc, _ := asDebloatPC(t)
	for _, args := range [][]string{{"debloat", "apply"}, {"debloat", "apply", "nosuch"}, {"debloat", "apply", "--level", "everything"}, {"debloat", "apply", "telemetry", "--level", "essential"}, {"debloat", "undo"}, {"debloat", "undo", "--force"}, {"debloat", "remove"}} {
		if err := run(args, new(strings.Builder)); cli.ExitCode(err) != 2 {
			t.Errorf("%q: %v", args, err)
		}
	}
	if pc.runs != 0 {
		t.Fatalf("the PC was asked %d times for refused words", pc.runs)
	}
}

// Defender, Windows Update, BitLocker, the firewall, UAC and Windows Security
// are refused in code: a catalogue line touching one does not load.
func TestDebloatNeverTouchesWhatProtectsThePC(t *testing.T) {
	for _, c := range []struct{ kind, target string }{
		{"service", "WinDefend"}, {"service", "wuauserv"}, {"service", "MpsSvc"}, {"service", "BDESVC"}, {"service", "SecurityHealthService"},
		{"reg", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`},
		{"reg", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet\SubmitSamplesConsent`},
		{"reg", `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate`},
		{"reg", `HKLM\SOFTWARE\Policies\Microsoft\FVE\EnableBDEWithNoTPM`},
		{"reg", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`},
		{"reg", `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall`},
		{"task", `\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan`},
		{"task", `\Microsoft\Windows\UpdateOrchestrator\Schedule Scan`},
		{"appx", "Microsoft.SecHealthUI"},
		{"feature", "Windows-Defender-Default-Definitions"},
	} {
		if err := checkDebloatTarget(c.kind, c.target); err == nil {
			t.Fatalf("%s:%s was accepted", c.kind, c.target)
		}
	}
	// The shipped catalogue still loads with the guard in place.
	if len(debloatCatalogue()) == 0 {
		t.Fatal("the catalogue did not load")
	}
	for _, ok := range []struct{ kind, target string }{
		{"service", "DiagTrack"}, {"service", "SharedAccess"},
		{"reg", `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection\AllowTelemetry`},
	} {
		if err := checkDebloatTarget(ok.kind, ok.target); err != nil {
			t.Fatalf("%s:%s refused: %v", ok.kind, ok.target, err)
		}
	}
}

// OneDrive uninstalled (level extra): the plan says the undo's winget and
// asks; apply runs only the registered uninstaller and records it was
// installed; undo hands the script lmice's own winget id. An account that is
// not an administrator may do it (OneDrive is installed for the account).
func TestDebloatUninstallsOneDriveAndPutsItBackWithWinget(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	pc.admin = false
	key := "uninstall:OneDriveSetup.exe"
	pc.now[key] = "installed"
	var scripts []string
	run1 := debloatRunner
	debloatRunner = func(m Machine, this, script string, d time.Duration) (string, error) {
		scripts = append(scripts, script)
		return run1(m, this, script, d)
	}
	var out strings.Builder
	if err := run([]string{"debloat", "apply", "onedrive-removed", "-n"}, &out); cli.ExitCode(err) != 0 || len(pc.sets) != 0 {
		t.Fatalf("-n: %v %v", err, pc.sets)
	}
	for _, want := range []string{"uninstall:OneDriveSetup.exe: installed -> absent", "undo: lmice debloat undo runs winget install --id Microsoft.OneDrive --exact --source winget", "over SSH winget often does not run"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in the plan:\n%s", want, out.String())
		}
	}
	if err := run([]string{"debloat", "apply", "onedrive-removed", "-y"}, new(strings.Builder)); err != nil || pc.now[key] != "absent" {
		t.Fatalf("apply: %v %v", err, pc.now)
	}
	file := debloatTweakFile(t, fleet)
	if !strings.Contains(file, `"uninstall:OneDriveSetup.exe=installed"`) || !strings.Contains(file, `"uninstall:OneDriveSetup.exe=absent"`) {
		t.Fatalf("the record:\n%s", file)
	}
	out.Reset()
	scripts = nil
	if err := run([]string{"debloat", "undo", "onedrive-removed", "-y"}, &out); err != nil || pc.now[key] != "installed" {
		t.Fatalf("undo: %v %v\n%s", err, pc.now, out.String())
	}
	if !strings.Contains(scripts[len(scripts)-1], "'uninstall', 'OneDriveSetup.exe', 'installed', 'Microsoft.OneDrive'") {
		t.Fatalf("the undo's step:\n%s", scripts[len(scripts)-1])
	}
	if tweaks, _ := parseTweaks(debloatTweakFile(t, fleet)); len(tweaks) != 0 {
		t.Fatalf("the record was not closed: %+v", tweaks)
	}
}

// When winget does not run (over SSH), the undo says the command to type at
// the PC and keeps the record.
func TestDebloatUndoOfOneDriveKeepsTheRecordWhenWingetFails(t *testing.T) {
	pc, fleet := asDebloatPC(t)
	pc.now["uninstall:OneDriveSetup.exe"] = "installed"
	if err := run([]string{"debloat", "apply", "onedrive-removed", "-y"}, new(strings.Builder)); err != nil {
		t.Fatal(err)
	}
	pc.refuse["uninstall:OneDriveSetup.exe"] = true
	err := run([]string{"debloat", "undo", "onedrive-removed", "-y"}, new(strings.Builder))
	if err == nil || !strings.Contains(err.Error(), "uninstall:OneDriveSetup.exe is absent, not installed") {
		t.Fatalf("%v", err)
	}
	if tweaks, _ := parseTweaks(debloatTweakFile(t, fleet)); len(tweaks) != 1 {
		t.Fatal("the record of OneDrive still uninstalled went")
	}
}

// The essential level, which a fleet's join applies, never uninstalls
// OneDrive; --level extra does.
func TestDebloatEssentialLevelLeavesOneDriveInstalled(t *testing.T) {
	pc, _ := asDebloatPC(t)
	pc.now["uninstall:OneDriveSetup.exe"] = "installed"
	if err := run([]string{"debloat", "apply", "--level", "essential", "-y"}, new(strings.Builder)); err != nil {
		t.Fatal(err)
	}
	if pc.now["uninstall:OneDriveSetup.exe"] != "installed" {
		t.Fatalf("essential uninstalled OneDrive: %v", pc.sets)
	}
	if err := run([]string{"debloat", "apply", "--level", "extra", "-y"}, new(strings.Builder)); err != nil || pc.now["uninstall:OneDriveSetup.exe"] != "absent" {
		t.Fatalf("extra: %v %v", err, pc.now)
	}
}

// Only OneDrive's own uninstaller is allowed; Edge's removal stays refused,
// as does OneDrive as a Store package or its update task.
func TestDebloatUninstallsNothingButOneDrive(t *testing.T) {
	if err := checkDebloatTarget("uninstall", "OneDriveSetup.exe"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ kind, target string }{
		{"uninstall", "MicrosoftEdge"}, {"uninstall", "Microsoft Edge"}, {"uninstall", "Teams.exe"}, {"uninstall", `..\OneDriveSetup.exe`},
		{"appx", "Microsoft.MicrosoftEdge.Stable"}, {"appx", "Microsoft.OneDriveSync"},
		{"task", `\OneDrive Standalone Update Task-S-1-5-21-1`}, {"service", "edgeupdate"},
	} {
		if err := checkDebloatTarget(c.kind, c.target); err == nil {
			t.Errorf("%s:%s was accepted", c.kind, c.target)
		}
	}
	// A record naming another uninstaller does not read either.
	if err := checkStateItem("uninstall:Teams.exe=installed"); err == nil {
		t.Fatal("a record with another uninstaller was taken")
	}
}
