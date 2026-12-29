package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const checkoutsFleet = `[fleet]
checkouts = "linuxmice, skills-repo"

[[device]]
name = "box"
ssh = "alex@100.64.0.1"
checkouts = [
  "~/Documents/forgejo/game-one",  # a comment
  "~/Documents/forgejo/game two",
]

[[device]]
name = "pc"
ssh = "Alex@100.64.0.2"
os = "windows"
checkouts = ["~/Documents/forgejo/game-one"]

[[device]]
name = "wsl"
checkouts = ["windows:~/Documents/github/x"]

[[device]]
name = "bare"
`

func TestFleetCheckoutsReadsEachDevicesOwnList(t *testing.T) {
	got, err := fleetCheckouts(checkoutsFleet, "box")
	if err != nil || strings.Join(got, "|") != "~/Documents/forgejo/game-one|~/Documents/forgejo/game two" {
		t.Fatalf("box: %q %v", got, err)
	}
	if got, err := fleetCheckouts(checkoutsFleet, "pc"); err != nil || len(got) != 1 {
		t.Fatalf("pc: %q %v", got, err)
	}
	// [fleet] checkouts (a controller PC's clones) is not a device's list.
	if got, err := fleetCheckouts(checkoutsFleet, "bare"); err != nil || len(got) != 0 {
		t.Fatalf("bare: %q %v", got, err)
	}
	if got, err := fleetCheckouts(checkoutsFleet, "nobody"); err != nil || len(got) != 0 {
		t.Fatalf("nobody: %q %v", got, err)
	}
	// A WSL device's Windows side is not pulled by this job.
	if _, err := fleetCheckouts(checkoutsFleet, "wsl"); err == nil || !strings.Contains(err.Error(), "windows:") {
		t.Fatalf("wsl: %v", err)
	}
}

func TestCheckoutPathRefusesAnythingButAPlainHomePath(t *testing.T) {
	for _, good := range []string{"~/a", "~/Documents/forgejo/demo-game", "~/a b/c.d_e-f"} {
		if _, ok := checkoutPath(good); !ok {
			t.Errorf("%q refused", good)
		}
	}
	for _, bad := range []string{"/etc/x", "~/", "~/../x", "~/a//b", "~/a;rm", "~/a'b", `~/a"b`, "~/a&b", "~/$HOME", "windows:~/x", "~/a\nb", "x"} {
		if _, ok := checkoutPath(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	// A list holding one refused entry is refused whole, never pulled in part.
	text := "[[device]]\nname = \"box\"\ncheckouts = [\"~/ok\", \"~/a;rm -rf ~\"]\n"
	if _, err := fleetCheckouts(text, "box"); err == nil {
		t.Fatal("a list with a refused entry was read")
	}
}

func TestCheckoutsJobIsAnHourlyTimerThatPulls(t *testing.T) {
	dir := t.TempDir()
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	text := strings.Replace(checkoutsFleet, `name = "box"`, `name = "`+host+`"`, 1)
	if err := os.WriteFile(filepath.Join(dir, "fleet.toml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_FLEET", dir)
	j, err := checkoutsJob(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := j.check(); err != nil {
		t.Fatal(err)
	}
	units := j.units("/home/a/.local/bin/lmice-go")
	timer, service := units["lmice-checkouts.timer"], units["lmice-checkouts.service"]
	for _, want := range []string{"OnCalendar=hourly\n", "RandomizedDelaySec=10min\n", "Persistent=true\n"} {
		if !strings.Contains(timer, want) {
			t.Errorf("timer lacks %q:\n%s", want, timer)
		}
	}
	if !strings.Contains(service, "ExecStart=/home/a/.local/bin/lmice-go checkouts pull\n") {
		t.Errorf("service:\n%s", service)
	}
	if !strings.Contains(j.Ask, "2 checkout(s)") {
		t.Errorf("ask: %s", j.Ask)
	}
	// A device the fleet file lists nothing for gets no job.
	t.Setenv("LMICE_FLEET", t.TempDir())
	if _, err := checkoutsJob(t.TempDir()); err == nil {
		t.Fatal("a job without a fleet file")
	}
}

func TestCheckoutsTaskXMLIsAWholeTaskForTheSignedInUser(t *testing.T) {
	text := checkoutsTaskXML([]string{"checkouts", "update"}, []string{"~/Documents/forgejo/game-one", "~/Documents/forgejo/game two"})
	filled := strings.NewReplacer("__USER__", `PC\Alex`, "__CONHOST__", `C:\Windows\System32\conhost.exe`, "__PROGRAM__", `C:\Users\Alex\AppData\Local\lmice\gitdcy.exe`, "__START__", "2026-11-21T14:30:00").Replace(text)
	var task struct {
		Trigger struct {
			Interval string `xml:"Repetition>Interval"`
			User     string `xml:"UserId"`
			Delay    string `xml:"Delay"`
		} `xml:"Triggers>LogonTrigger"`
		// The hourly repeat from registration on, not from a sign-in.
		Hourly struct {
			Interval string `xml:"Repetition>Interval"`
			Start    string `xml:"StartBoundary"`
		} `xml:"Triggers>TimeTrigger"`
		Logon   string `xml:"Principals>Principal>LogonType"`
		Level   string `xml:"Principals>Principal>RunLevel"`
		Command string `xml:"Actions>Exec>Command"`
		Args    string `xml:"Actions>Exec>Arguments"`
	}
	// The declaration names UTF-16, as Task Scheduler reads it; the text
	// itself is checked here.
	dec := xml.NewDecoder(strings.NewReader(filled))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&task); err != nil {
		t.Fatalf("%v\n%s", err, filled)
	}
	if task.Trigger.Interval != "" || task.Trigger.Delay != "PT2M" || task.Trigger.User != `PC\Alex` {
		t.Errorf("sign-in trigger: %+v", task.Trigger)
	}
	if task.Hourly.Interval != "PT1H" || task.Hourly.Start != "2026-11-21T14:30:00" {
		t.Errorf("hourly trigger: %+v", task.Hourly)
	}
	if task.Logon != "InteractiveToken" || task.Level != "LeastPrivilege" {
		t.Errorf("principal: %s %s", task.Logon, task.Level)
	}
	want := `--headless "C:\Users\Alex\AppData\Local\lmice\gitdcy.exe" checkouts update "~/Documents/forgejo/game-one" "~/Documents/forgejo/game two"`
	if task.Command != `C:\Windows\System32\conhost.exe` || task.Args != want {
		t.Errorf("action: %q %q", task.Command, task.Args)
	}
}

func TestCheckoutsTaskScriptIsFilledInBothWays(t *testing.T) {
	on := checkoutsTaskFor(true, "gitdcy", []string{"checkouts", "update"}, []string{"~/a"})
	for _, want := range []string{"$on = $true", "$command = 'gitdcy'", "<Task version=", "\"~/a\"", "\n'@\n", "Register-ScheduledTask"} {
		if !strings.Contains(on, want) {
			t.Errorf("on lacks %q", want)
		}
	}
	off := checkoutsTaskFor(false, "gitdcy", nil, nil)
	if !strings.Contains(off, "$on = $false") || strings.Contains(off, "<Task") || strings.Contains(off, "@XML@") {
		t.Errorf("off:\n%s", off)
	}
	for _, s := range []string{on, off} {
		if strings.Contains(s, "@ON@") || strings.Contains(s, "@COMMAND@") || strings.Contains(s, "\n#") {
			t.Errorf("not filled in, or a comment line sent:\n%s", s)
		}
	}
}

// Seen on a PC: in an SSH session USERDOMAIN is WORKGROUP, so the
// task's user did not map to an account, and the refused registration went
// on to print ok, as ScheduledTasks cmdlets do not take the script's
// $ErrorActionPreference.
func TestCheckoutsTaskScriptSaysOkOnlyForARegisteredTask(t *testing.T) {
	on := checkoutsTaskFor(true, "gitdcy", []string{"checkouts", "update"}, []string{"~/a"})
	if strings.Contains(on, "USERDOMAIN") || !strings.Contains(on, "whoami.exe /user") {
		t.Errorf("the task's user is not its SID:\n%s", on)
	}
	reg := strings.Index(on, "Register-ScheduledTask -TaskName $task -Xml $xml -Force -ErrorAction Stop")
	back := strings.Index(on, "Get-ScheduledTask -TaskName $task -ErrorAction Stop")
	ok := strings.Index(on, `"ok=$b"`)
	if reg < 0 || back < reg || ok < back {
		t.Errorf("ok is not said after the task is registered and read back (register %d, read %d, ok %d)", reg, back, ok)
	}
	off := checkoutsTaskFor(false, "gitdcy", nil, nil)
	if !strings.Contains(off, "Disable-ScheduledTask -TaskName $task -ErrorAction Stop") {
		t.Errorf("off's disable does not stop on an error:\n%s", off)
	}
}

func TestCheckoutsTaskAnswerSaysEachEnding(t *testing.T) {
	a := bridgeAnswer{Command: "gitdcy", InstallWindows: "lmice tools roll gitdcy -d {device}"}
	var out bytes.Buffer
	if err := checkoutsTaskAnswer(&out, "pc", a, true, "ok=C:\\x\\gitdcy.exe\r\n"); err != nil || !strings.Contains(out.String(), "checkouts on: pc") {
		t.Fatalf("%v %q", err, out.String())
	}
	out.Reset()
	if err := checkoutsTaskAnswer(&out, "pc", a, false, "absent\n"); err != nil || !strings.Contains(out.String(), "no task") {
		t.Fatalf("%v %q", err, out.String())
	}
	if err := checkoutsTaskAnswer(&out, "pc", a, true, "missing\n"); err == nil || !strings.Contains(err.Error(), "lmice tools roll gitdcy -d pc") {
		t.Fatalf("missing: %v", err)
	}
	if err := checkoutsTaskAnswer(&out, "pc", a, true, "error=Access is denied.\n"); err == nil || !strings.Contains(err.Error(), "Access is denied.") {
		t.Fatalf("error: %v", err)
	}
	if err := checkoutsTaskAnswer(&out, "pc", a, true, "something else\n"); err == nil {
		t.Fatal("an unreadable answer was taken")
	}
}

func TestRunCheckoutsRefusesWhatItDoesNotDo(t *testing.T) {
	for _, opts := range []cli.Options{
		{Rest: []string{"schedule"}},
		{Rest: []string{"schedule", "maybe"}},
		{Rest: []string{"pull"}, Devices: []string{"box"}},
		{Rest: []string{"pull"}, Fleet: true},
		{Rest: []string{"schedule", "on"}, Fleet: true},
		{Rest: []string{"schedule", "on"}, Devices: []string{"a", "b"}},
		{Rest: nil, Fleet: true},
		{Rest: []string{"update"}, Devices: []string{"a", "b"}},
	} {
		var usage cli.UsageError
		if err := runCheckouts(opts, &bytes.Buffer{}); !errors.As(err, &usage) {
			t.Errorf("%+v: %v", opts, err)
		}
	}
}

func TestCheckoutsAgentPlistIsValidHourlyLaunchAgent(t *testing.T) {
	home := "/Users/jane"
	prog := home + "/.local/opt/gitdcy/current/bin/gitdcy"
	plist := checkoutsAgentPlist(prog, home, []string{"checkouts", "update"}, []string{"~/Documents/forgejo/game-one", "~/Documents/forgejo/game two"})
	if strings.Contains(plist, "/bin/sh") || strings.Contains(plist, "KeepAlive") {
		t.Errorf("unexpected wrapper or KeepAlive in plist:\n%s", plist)
	}
	// Parse XML and verify the plist key-value pairs structurally.
	dec := xml.NewDecoder(strings.NewReader(plist))
	dict := map[string]any{}
	inRootDict := false
	depth := 0
	var curKey string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("invalid XML: %v\n%s", err, plist)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if el.Name.Local == "dict" && !inRootDict {
				inRootDict = true
				depth = 1
				continue
			}
			if !inRootDict {
				continue
			}
			if depth == 1 && el.Name.Local == "key" {
				var k string
				if err := dec.DecodeElement(&k, &el); err != nil {
					t.Fatal(err)
				}
				curKey = k
			} else if depth == 1 && curKey == "ProgramArguments" && el.Name.Local == "array" {
				var arr struct {
					Items []string `xml:"string"`
				}
				if err := dec.DecodeElement(&arr, &el); err != nil {
					t.Fatal(err)
				}
				dict[curKey] = arr.Items
				curKey = ""
			} else if depth == 1 && curKey == "EnvironmentVariables" && el.Name.Local == "dict" {
				var env struct {
					Keys   []string `xml:"key"`
					Values []string `xml:"string"`
				}
				if err := dec.DecodeElement(&env, &el); err != nil {
					t.Fatal(err)
				}
				m := map[string]string{}
				for i := range env.Keys {
					m[env.Keys[i]] = env.Values[i]
				}
				dict[curKey] = m
				curKey = ""
			} else if depth == 1 && (el.Name.Local == "string" || el.Name.Local == "integer") {
				var v string
				if err := dec.DecodeElement(&v, &el); err != nil {
					t.Fatal(err)
				}
				dict[curKey] = v
				curKey = ""
			} else if depth == 1 && (el.Name.Local == "true" || el.Name.Local == "false") {
				dict[curKey] = el.Name.Local
				curKey = ""
			} else {
				depth++
			}
		case xml.EndElement:
			if inRootDict && el.Name.Local == "dict" {
				depth--
			}
		}
	}
	wantArgs := []string{
		prog,
		"checkouts",
		"update",
		home + "/Documents/forgejo/game-one",
		home + "/Documents/forgejo/game two",
	}
	if got, _ := dict["ProgramArguments"].([]string); !reflect.DeepEqual(got, wantArgs) {
		t.Errorf("ProgramArguments = %#v, want %#v", got, wantArgs)
	}
	if got, _ := dict["ProgramArguments"].([]string); len(got) == 0 || got[0] == "/bin/sh" {
		t.Errorf("ProgramArguments[0] must invoke binary directly, got %#v", got)
	}
	wantEnv := map[string]string{
		"PATH": home + "/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
	}
	if got, _ := dict["EnvironmentVariables"].(map[string]string); !reflect.DeepEqual(got, wantEnv) {
		t.Errorf("EnvironmentVariables = %#v, want %#v", got, wantEnv)
	}
	wantLog := home + "/Library/Logs/lmice-checkouts.log"
	for k, want := range map[string]string{
		"Label":             "com.linuxmice.checkouts",
		"StandardOutPath":   wantLog,
		"StandardErrorPath": wantLog,
		"StartInterval":     "3600",
		"RunAtLoad":         "true",
		"ProcessType":       "Background",
		"LowPriorityIO":     "true",
		"Nice":              "10",
	} {
		if got, _ := dict[k].(string); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestCheckoutsAgentScriptsOnAndOff(t *testing.T) {
	on := checkoutsAgentScript(true, "gitdcy", []string{"checkouts", "update"}, []string{"~/src/app", "~/src/my app"}, "2026-12-25")
	if strings.Contains(on, "<string>/bin/sh</string>") {
		t.Errorf("on script plist must not wrap in /bin/sh:\n%s", on)
	}
	for _, want := range []string{
		`[ "$(uname -s)" = Darwin ]`,
		`mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"`,
		`<string>__PROGRAM__</string>`,
		`<string>__HOME__/src/app</string>`,
		`<string>__HOME__/src/my app</string>`,
		`<key>EnvironmentVariables</key>`,
		`<key>StandardOutPath</key>`,
		`<key>StandardErrorPath</key>`,
		`.bak-2026-12-25`,
		`cmp -s "$p.new" "$p"`,
		`launchctl bootout "gui/$u/com.linuxmice.checkouts"`,
		`launchctl enable "gui/$u/com.linuxmice.checkouts"`,
		`launchctl bootstrap "gui/$u" "$p"`,
		`echo "loaded"`,
		`echo "saved"`,
		`echo "current"`,
		`echo "missing"`,
	} {
		if !strings.Contains(on, want) {
			t.Errorf("on script lacks %q:\n%s", want, on)
		}
	}
	// Run the generated plist-writing snippet against a fake HOME with a
	// symlinked binary inside ~/.local/opt to verify expansion and XML validity.
	needsPOSIXShell(t)
	fakeHome := t.TempDir()
	optBin := filepath.Join(fakeHome, ".local", "opt", "gitdcy", "current", "bin", "gitdcy")
	if err := os.MkdirAll(filepath.Dir(optBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(optBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(fakeHome, ".local", "bin")
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(optBin, filepath.Join(linkDir, "gitdcy")); err != nil {
		t.Fatal(err)
	}
	// Stub uname and launchctl in fakeHome/bin so the real script runs cleanly.
	stubBin := filepath.Join(fakeHome, "stubbin")
	if err := os.MkdirAll(stubBin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"uname":     "#!/bin/sh\necho Darwin\n",
		"launchctl": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(stubBin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", on)
	cmd.Env = []string{
		"HOME=" + fakeHome,
		"PATH=" + stubBin + ":/usr/bin:/bin",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "loaded") {
		t.Fatalf("expected loaded, got %q", out)
	}
	plistPath := filepath.Join(fakeHome, "Library", "LaunchAgents", "com.linuxmice.checkouts.plist")
	gotBytes, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	gotPlist := string(gotBytes)
	if strings.Contains(gotPlist, "/bin/sh") || strings.Contains(gotPlist, "__PROGRAM__") || strings.Contains(gotPlist, "__HOME__") {
		t.Fatalf("generated plist has wrapper or unsubstituted placeholder:\n%s", gotPlist)
	}
	for _, want := range []string{
		"<string>" + optBin + "</string>",
		"<string>" + fakeHome + "/src/app</string>",
		"<string>" + fakeHome + "/src/my app</string>",
		"<string>" + fakeHome + "/Library/Logs/lmice-checkouts.log</string>",
	} {
		if !strings.Contains(gotPlist, want) {
			t.Errorf("generated plist lacks %q:\n%s", want, gotPlist)
		}
	}
	var parsed struct {
		XMLName xml.Name `xml:"plist"`
	}
	if err := xml.Unmarshal(gotBytes, &parsed); err != nil {
		t.Fatalf("generated plist is invalid XML: %v\n%s", err, gotPlist)
	}

	off := checkoutsAgentScript(false, "gitdcy", nil, nil, "")
	for _, want := range []string{
		`[ "$(uname -s)" = Darwin ]`,
		`if [ ! -f "$p" ]; then echo "absent"; exit 0; fi`,
		`launchctl bootout "gui/$u/com.linuxmice.checkouts"`,
		`launchctl disable "gui/$u/com.linuxmice.checkouts"`,
		`echo "off"`,
	} {
		if !strings.Contains(off, want) {
			t.Errorf("off script lacks %q:\n%s", want, off)
		}
	}
	if strings.Contains(off, "rm ") {
		t.Errorf("off script should keep plist file, got:\n%s", off)
	}
}

func TestCheckoutsMacAnswerSaysEachEnding(t *testing.T) {
	a := bridgeAnswer{Command: "gitdcy", Install: "lmice tools roll gitdcy -d {device}"}
	for _, c := range []struct {
		on   bool
		out  string
		want string
	}{
		{true, "loaded\n", "at login and every hour (launchd: com.linuxmice.checkouts"},
		{true, "saved\n", "saved (nobody is signed in"},
		{true, "current\n", "is current"},
		{false, "off\n", "is disabled"},
		{false, "absent\n", "no launchd agent"},
	} {
		var buf bytes.Buffer
		if err := checkoutsMacAnswer(&buf, "macbox", a, c.on, c.out); err != nil || !strings.Contains(buf.String(), c.want) {
			t.Errorf("on=%v out=%q: %v %q (want %q)", c.on, c.out, err, buf.String(), c.want)
		}
	}
	if err := checkoutsMacAnswer(&bytes.Buffer{}, "macbox", a, true, "missing\n"); err == nil || !strings.Contains(err.Error(), "lmice tools roll gitdcy -d macbox") {
		t.Errorf("missing: %v", err)
	}
	if err := checkoutsMacAnswer(&bytes.Buffer{}, "macbox", a, true, "error=no launchctl here\n"); err == nil || !strings.Contains(err.Error(), "no launchctl here") {
		t.Errorf("error: %v", err)
	}
}

func TestCheckoutsScheduleDetectsMacAndDryRuns(t *testing.T) {
	dir := t.TempDir()
	fleet := `[[device]]
name = "macbox"
ssh = "alex@100.64.0.9"
os = "macos"
checkouts = ["~/Documents/github/demo"]

[[device]]
name = "machome"
ssh = "jane@100.64.0.11"
home = "/Users/jane"
checkouts = ["~/Documents/github/demo"]

[[device]]
name = "linuxbox"
ssh = "jane@100.64.0.10"
checkouts = ["~/Documents/github/demo"]
`
	if err := os.WriteFile(filepath.Join(dir, "fleet.toml"), []byte(fleet), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_FLEET", dir)
	if !machineIsMac(Machine{ID: "macbox"}, "ctrl") {
		t.Fatal("macbox was not detected as macOS")
	}
	if !machineIsMac(Machine{ID: "machome"}, "ctrl") {
		t.Fatal("machome (home=/Users/jane) was not detected as macOS")
	}
	if machineIsMac(Machine{ID: "linuxbox"}, "ctrl") {
		t.Fatal("linuxbox was falsely detected as macOS")
	}
	// Dry-run against macbox returns ErrPlanned with a LaunchAgent question.
	oldPlan, oldComp := cli.PendingPlan, componentsDir
	t.Cleanup(func() { cli.PendingPlan, componentsDir = oldPlan, oldComp })
	cli.PendingPlan = nil
	comp := t.TempDir()
	if err := os.WriteFile(filepath.Join(comp, "git.toml"), []byte(`id = "test.git"
[bridge]
command = "gitdcy"
[bridge.capabilities]
"git.checkouts.update" = ["checkouts", "update"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	componentsDir = func() string { return comp }
	err := checkoutsMacSwitch(cli.Options{DryRun: true, JSON: true, Devices: []string{"macbox"}}, &bytes.Buffer{}, Machine{ID: "macbox"}, "ctrl", true)
	if !errors.Is(err, cli.ErrPlanned) || cli.PendingPlan == nil || !strings.Contains(cli.PendingPlan.Question, "com.linuxmice.checkouts") || !strings.Contains(cli.PendingPlan.Question, "1 checkout(s)") {
		t.Fatalf("mac on dry-run: err=%v plan=%+v", err, cli.PendingPlan)
	}
	cli.PendingPlan = nil
	err = checkoutsMacSwitch(cli.Options{DryRun: true, JSON: true, Devices: []string{"macbox"}}, &bytes.Buffer{}, Machine{ID: "macbox"}, "ctrl", false)
	if !errors.Is(err, cli.ErrPlanned) || cli.PendingPlan == nil || !strings.Contains(cli.PendingPlan.Question, "com.linuxmice.checkouts") || !strings.Contains(cli.PendingPlan.Question, "disabled") {
		t.Fatalf("mac off dry-run: err=%v plan=%+v", err, cli.PendingPlan)
	}
	// Verify checkoutsSchedule routes macbox (os = "macos") to checkoutsMacSwitch via fleet.toml.
	cfgDir := t.TempDir()
	setTestHome(t, cfgDir)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	cli.PendingPlan = nil
	err = checkoutsSchedule(cli.Options{DryRun: true, JSON: true, Devices: []string{"macbox"}}, &bytes.Buffer{}, true)
	if !errors.Is(err, cli.ErrPlanned) || cli.PendingPlan == nil || !strings.Contains(cli.PendingPlan.Question, "com.linuxmice.checkouts") {
		t.Fatalf("checkoutsSchedule mac dry-run: err=%v plan=%+v", err, cli.PendingPlan)
	}
}
