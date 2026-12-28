package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// browsersPC writes a PC's AppData with Chrome (two profiles, a store
// extension with a __MSG_ name, an unpacked one, one switched off) and
// Firefox (one profile, one extension).
func browsersPC(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	local, roaming := filepath.Join(dir, "Local"), filepath.Join(dir, "Roaming")
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("APPDATA", roaming)
	chrome := filepath.Join(local, "Google", "Chrome", "User Data")
	writeAt(t, filepath.Join(chrome, "Local State"), `{"profile":{"info_cache":{"Default":{"name":"Work"},"Profile 1":{"name":"Home"}}}}`)
	writeAt(t, filepath.Join(chrome, "Default", "Secure Preferences"), `{"extensions":{"settings":{
		"aaaa":{"location":1,"state":1},
		"bbbb":{"location":4,"path":"C:\\dev\\my-ext","manifest":{"name":"Mine","version":"0.1"}},
		"cccc":{"location":2,"disable_reasons":[1],"manifest":{"name":"Docs Offline","version":"1.0"}},
		"dddd":{"location":5}
	}}}`)
	writeAt(t, filepath.Join(chrome, "Default", "Preferences"), `{"extensions":{"ui":{"developer_mode":true},"settings":{"aaaa":{"location":1}}}}`)
	ext := filepath.Join(chrome, "Default", "Extensions", "aaaa")
	writeAt(t, filepath.Join(ext, "1.2.0_0", "manifest.json"), `{"name":"__MSG_appName__","version":"1.2.0","default_locale":"en"}`)
	writeAt(t, filepath.Join(ext, "1.10.0_0", "manifest.json"), `{"name":"__MSG_appName__","version":"1.10.0","default_locale":"en"}`)
	writeAt(t, filepath.Join(ext, "1.10.0_0", "_locales", "en", "messages.json"), `{"APPNAME":{"message":"Password Keeper"}}`)
	writeAt(t, filepath.Join(chrome, "Profile 1", "Preferences"), `{}`)
	fox := filepath.Join(roaming, "Mozilla", "Firefox")
	writeAt(t, filepath.Join(fox, "profiles.ini"), "[General]\r\nStartWithLastProfile=1\r\n\r\n[Profile0]\r\nName=default-release\r\nIsRelative=1\r\nPath=Profiles/ab12.default-release\r\n")
	writeAt(t, filepath.Join(fox, "Profiles", "ab12.default-release", "extensions.json"), `{"addons":[
		{"id":"ublock@example","type":"extension","location":"app-profile","version":"1.60","active":true,"defaultLocale":{"name":"uBlock"}},
		{"id":"theme@example","type":"theme","location":"app-profile"},
		{"id":"system@example","type":"extension","location":"app-builtin"}
	]}`)
}

func TestBrowsersReadsChromiumAndFirefoxProfiles(t *testing.T) {
	browsersPC(t)
	d := readBrowsersHere()
	if d.Status != "ok" || len(d.Browsers) != 2 {
		t.Fatalf("%+v", d)
	}
	chrome := d.Browsers[0]
	if chrome.ID != "chrome" || len(chrome.Profiles) != 2 || chrome.Profiles[0].Name != "Work" || !chrome.Profiles[0].DeveloperMode {
		t.Fatalf("chrome %+v", chrome)
	}
	got := map[string]Extension{}
	for _, e := range chrome.Profiles[0].Extensions {
		got[e.ID] = e
	}
	if len(got) != 3 {
		t.Fatalf("extensions %+v (a location lmice does not name is left out, one in both files once)", got)
	}
	if e := got["aaaa"]; e.Name != "Password Keeper" || e.Version != "1.10.0" || e.Kind != "store" || !e.Enabled {
		t.Errorf("store extension, its newest version and its message name: %+v", e)
	}
	if e := got["bbbb"]; e.Kind != "unpacked" || e.Path != `C:\dev\my-ext` || e.Name != "Mine" {
		t.Errorf("unpacked: %+v", e)
	}
	if e := got["cccc"]; e.Kind != "external" || e.Enabled {
		t.Errorf("external, off: %+v", e)
	}
	fox := d.Browsers[1]
	if fox.ID != "firefox" || len(fox.Profiles) != 1 || fox.Profiles[0].ID != "ab12.default-release" || len(fox.Profiles[0].Extensions) != 1 || fox.Profiles[0].Extensions[0].Name != "uBlock" || fox.Profiles[0].Extensions[0].Kind != "profile" {
		t.Errorf("firefox %+v", fox)
	}
}

func TestBrowsersTextMarksWhatIsNotFromAStore(t *testing.T) {
	browsersPC(t)
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	var out bytes.Buffer
	if err := runBrowsers(cli.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{`"Work" (Default): 3 extension(s); Developer mode on`, "Password Keeper 1.10.0\n", `Mine 0.1 (not from a store: unpacked, from C:\dev\my-ext)`, "Docs Offline 1.0 (not from a store: external, off)", "uBlock 1.60\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	out.Reset()
	if err := runBrowsers(cli.Options{JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var r BrowsersReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.SchemaVersion != "linuxmice.browsers.v1" || len(r.Devices) != 1 || r.Devices[0].OS != "windows" {
		t.Errorf("json %v %+v", err, r)
	}
}

func TestBrowsersWithoutAppDataSaysSo(t *testing.T) {
	t.Setenv("LOCALAPPDATA", "")
	if d := readBrowsersHere(); d.Status != "error" || !strings.Contains(d.Detail, "LOCALAPPDATA") {
		t.Errorf("%+v", d)
	}
}

// The Linux lmice's guide lists lmice-go's commands: lmice.exe's own for its
// machine (appdata, changes, schedules) are left out there, where the Linux
// lmice has its own or none; lmice.exe lists them. browsers is both's.
func TestTheLinuxGuideLeavesOutLmiceExesOwnCommands(t *testing.T) {
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	for _, windows := range []bool{false, true} {
		platform.NativeWindows = windows
		var out bytes.Buffer
		if err := run([]string{"commands", "--format", "json"}, &out); err != nil {
			t.Fatal(err)
		}
		if listed := strings.Contains(out.String(), `"name": "appdata"`); listed != windows {
			t.Errorf("on Windows %v: appdata listed %v", windows, listed)
		}
		for _, both := range []string{"hold", "browsers"} {
			if !strings.Contains(out.String(), `"name": "`+both+`"`) {
				t.Errorf("on Windows %v: %s, a command of both, is left out", windows, both)
			}
		}
	}
}

// browsersHomeFixture writes a Linux home with browsers and extensions of
// every kind lmice tells apart: Brave (four profiles: a store extension
// with a __MSG_ name and two versions, lmice's staged copy loaded
// unpacked, one switched off, one of the browser's own; one loaded from a
// checkout; one with none; one with no name), a flatpak Chrome (a policy
// extension with state 0), Firefox (yours at the source's version, a
// temporary one, a profile whose folder is gone) and LibreWolf (LinuxMice
// Passwords and yours, both older). Your extensions: LinuxMice Passwords,
// level-meter (staged on this device, older than its source) and
// notes-helper, whose source is missing.
func browsersHomeFixture(t *testing.T, home string) {
	t.Helper()
	at := func(rel, text string) {
		writeAt(t, filepath.Join(home, filepath.FromSlash(rel)), strings.ReplaceAll(text, "@HOME@", home))
	}
	at(".config/linuxmice/browsers.toml", "# Your own browser extensions\n\n[[extension]]\nname = \"level-meter\"\nsource = \"~/src/level-meter\"\n\n[[extension]]\nname = \"notes-helper\"\nsource = \"~/src/notes-helper\"\n")
	at("src/level-meter/manifest.json", `{"manifest_version": 3, "name": "LevelMeter", "version": "2.6", "browser_specific_settings": {"gecko": {"id": "level-meter@example.org"}}}`)
	at("src/level-meter/popup.js", "console.log('level');\n")
	at("src/level-meter/icons/icon-48.png", "png")
	at("src/level-meter/icons-extra.txt", "extra")
	at("src/level-meter/.git/HEAD", "ref: refs/heads/main\n")
	at("src/level-meter/node_modules/x/index.js", "x")
	at("src/level-meter/signing.pem", "not a key")
	at("src/level-meter/.env.local", "TOKEN=none")
	at("Documents/github/linuxmice/extensions/linuxmice-passwords/manifest.json", `{"manifest_version": 3, "name": "LinuxMice Passwords", "version": "0.3.1", "content_security_policy": {"extension_pages": "connect-src https://lmice-gui.invalid:7346"}, "browser_specific_settings": {"gecko": {"id": "passwords@linuxmice.example"}}}`)
	at("Documents/github/linuxmice/extensions/linuxmice-passwords/api.js", "const DEFAULT_ADDRESS = \"https://lmice-gui.invalid:7346\";\n")
	at(".local/share/linuxmice/extensions/level-meter/manifest.json", `{"manifest_version": 3, "name": "LevelMeter", "version": "2.5"}`)
	at(".local/share/linuxmice/extensions/level-meter/.linuxmice-stage.json", `{"extension":"level-meter","hash":"0011223344556677","source":"box1:~/src/level-meter","staged_at_unix_seconds":1765000000,"version":"2.5"}`)
	brave := ".config/BraveSoftware/Brave-Browser/"
	at(brave+"Local State", `{"profile":{"info_cache":{"Profile 10":{"name":"Ten"},"Default":{"name":"Personal"},"Profile 2":{"name":"Work"},"Guest Profile":{}}}}`)
	at(brave+"Default/Secure Preferences", `{"extensions":{"settings":{
		"storeext":{"location":1,"state":1,"path":"storeext/1.2_0"},
		"unpackedext":{"location":4,"path":"@HOME@/.local/share/linuxmice/extensions/level-meter"},
		"offext":{"location":2,"disable_reasons":[1],"manifest":{"name":"Docs Offline","version":"1.0"}},
		"ownpart":{"location":5}
	}}}`)
	at(brave+"Default/Preferences", `{"extensions":{"ui":{"developer_mode":true},"settings":{"storeext":{"location":1}}}}`)
	at(brave+"Default/Extensions/storeext/1.2_0/manifest.json", `{"name":"__MSG_appName__","default_locale":"en","version":"1.2"}`)
	at(brave+"Default/Extensions/storeext/1.10_0/manifest.json", `{"name":"__MSG_appName__","default_locale":"en","version":"1.10"}`)
	at(brave+"Default/Extensions/storeext/1.10_0/_locales/en/messages.json", `{"APPNAME":{"message":"Password Keeper"}}`)
	at(brave+"Profile 2/Preferences", `{"extensions":{"settings":{"checkoutext":{"location":4,"path":"@HOME@/src/level-meter"}}}}`)
	at(brave+"Profile 10/Preferences", `{}`)
	chrome := ".var/app/com.google.Chrome/config/google-chrome/"
	at(chrome+"Local State", `{"profile":{"info_cache":{"Default":{"name":"Person 1"}}}}`)
	at(chrome+"Default/Preferences", `{"extensions":{"settings":{"corpext":{"location":7,"state":0,"manifest":{"name":"Corp Policy","version":"3.0"}}}}}`)
	fox := ".mozilla/firefox/"
	at(fox+"profiles.ini", "[Install4F96D1932A9F858E]\nDefault=abcd.default-release\n\n[Profile1]\nName=old\nIsRelative=1\nPath=gone.old\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=abcd.default-release\nDefault=1\n\n[General]\nStartWithLastProfile=1\n")
	at(fox+"abcd.default-release/extensions.json", `{"addons":[
		{"id":"ublock@example.org","type":"extension","location":"app-profile","version":"1.60","active":true,"defaultLocale":{"name":"uBlock"}},
		{"id":"level-meter@example.org","type":"extension","location":"app-profile","version":"2.6","active":true,"defaultLocale":{"name":"LevelMeter"}},
		{"id":"try@example.org","type":"extension","location":"app-temporary","path":"/tmp/try","version":"0.1","active":true,"defaultLocale":{"name":"Try"}},
		{"id":"theme@example.org","type":"theme","location":"app-profile"},
		{"id":"builtin@example.org","type":"extension","location":"app-builtin"}
	]}`)
	wolf := ".librewolf/"
	at(wolf+"profiles.ini", "[Profile0]\nName=default\nIsRelative=1\nPath=wxyz.default\n")
	at(wolf+"wxyz.default/extensions.json", `{"addons":[
		{"id":"passwords@linuxmice.example","type":"extension","location":"app-profile","version":"0.1.0","active":true,"defaultLocale":{"name":"LinuxMice Passwords"}},
		{"id":"level-meter@example.org","type":"extension","location":"app-profile","version":"2.4","active":true,"defaultLocale":{"name":"LevelMeter"}}
	]}`)
}

// browsersHere makes a throwaway home with browsersHomeFixture's browsers
// this device's (box1), asked by a program (no terminal, no agent named),
// and gives the home.
func browsersHere(t *testing.T) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	browsersHomeFixture(t, home)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("CLAUDECODE", "")
	os.Unsetenv("CLAUDECODE")
	oldThis, oldPerson, oldMachines := browsersThisDevice, browsersAskedByPerson, browsersMachines
	t.Cleanup(func() {
		browsersThisDevice, browsersAskedByPerson, browsersMachines = oldThis, oldPerson, oldMachines
		cli.ChangeApproved = false
	})
	browsersThisDevice = func() string { return "box1" }
	browsersAskedByPerson = func() bool { return false }
	browsersMachines = func(string) (string, []Machine, error) {
		return "box1", []Machine{{ID: "box1"}, {ID: "box2"}, {ID: "pc1", Windows: true}, {ID: "vps1", Kind: "server"}}, nil
	}
	return home
}

// The lines the Rust lmice's browsers.rs answered, run on the same home:
// testdata/browsers holds its output, its errors and its exit codes, with
// the home as /home/NAME and the time as 0. lmice-go gives them byte for
// byte.
func TestBrowsersAnswersAsTheRustLmiceDid(t *testing.T) {
	needsPOSIXShell(t)
	home := browsersHere(t)
	lines := map[string][]string{
		"status":          {"browsers"},
		"status-json":     {"browsers", "-o", "json"},
		"local":           {"browsers", "--local", "--format", "json"},
		"update":          {"browsers", "update", "-n"},
		"update-json":     {"browsers", "update", "-n", "-o", "json"},
		"stage":           {"browsers", "stage", "level-meter", "-n"},
		"stage-json":      {"browsers", "stage", "level-meter", "-n", "-o", "json"},
		"stage-missing":   {"browsers", "stage", "notes-helper", "-n"},
		"stage-passwords": {"browsers", "stage", "linuxmice-passwords", "-n"},
		"add-all":         {"browsers", "add", "level-meter", "--all-profiles", "-n"},
		"add-all-json":    {"browsers", "add", "level-meter", "--all-profiles", "-n", "-o", "json"},
		"add-wolf":        {"browsers", "add", "level-meter", "--browser", "librewolf", "--all-profiles", "-n"},
		"add-work":        {"browsers", "add", "level-meter", "--profile", "work", "-n"},
		"add-noprofile":   {"browsers", "add", "level-meter", "-n"},
		"add-nosuch":      {"browsers", "add", "nosuch", "-n"},
		"add-badprofile":  {"browsers", "add", "level-meter", "--profile", "Nope", "-n"},
		"add-ambiguous":   {"browsers", "add", "level-meter", "--profile", "Default", "-n"},
		"add-nobrowser":   {"browsers", "add", "level-meter", "--browser", "vivaldi", "--all-profiles", "-n"},
		"add-passwords":   {"browsers", "add", "linuxmice-passwords", "--all-profiles", "-n"},
	}
	exits, err := os.ReadFile(filepath.Join("testdata", "browsers", "exits.txt"))
	if err != nil {
		t.Fatal(err)
	}
	observed := regexp.MustCompile(`"observed_at_unix_seconds": [0-9]+`)
	for _, line := range strings.Split(strings.TrimSpace(string(exits)), "\n") {
		name, code, _ := strings.Cut(line, " ")
		args, ok := lines[name]
		if !ok {
			t.Fatalf("no command line for %s", name)
		}
		var out bytes.Buffer
		err := run(args, &out)
		got := observed.ReplaceAllString(strings.ReplaceAll(out.String(), home, "/home/NAME"), `"observed_at_unix_seconds": 0`)
		said := ""
		if err != nil {
			said = strings.ReplaceAll(err.Error(), home, "/home/NAME") + "\n"
		}
		for _, f := range []struct{ ext, got string }{{".out", got}, {".err", said}} {
			want, _ := os.ReadFile(filepath.Join("testdata", "browsers", name+f.ext))
			if f.got != string(want) {
				t.Errorf("%s%s (lmice %s):\ngot:\n%s\nwant:\n%s", name, f.ext, strings.Join(args, " "), f.got, want)
			}
		}
		if got := strconv.Itoa(cli.ExitCode(err)); got != code {
			t.Errorf("%s: exit %s, want %s", name, got, code)
		}
	}
}

// --browser=B and --profile=NAME are --browser B and --profile NAME, as
// clap took both: the same answer as the spaced form's golden.
func TestBrowsersAddTakesFlagEqualsValue(t *testing.T) {
	needsPOSIXShell(t)
	home := browsersHere(t)
	for golden, args := range map[string][]string{
		"add-wolf":      {"browsers", "add", "level-meter", "--browser=librewolf", "--all-profiles", "-n"},
		"add-work":      {"browsers", "add", "level-meter", "--profile=work", "-n"},
		"add-nobrowser": {"browsers", "add", "level-meter", "--browser=vivaldi", "--all-profiles", "-n"},
	} {
		var out bytes.Buffer
		err := run(args, &out)
		want, _ := os.ReadFile(filepath.Join("testdata", "browsers", golden+".out"))
		if got := strings.ReplaceAll(out.String(), home, "/home/NAME"); got != string(want) {
			t.Errorf("%s: %v\ngot:\n%s\nwant:\n%s", strings.Join(args, " "), err, got, want)
		}
	}
}

// stage and update with -y in a throwaway home: the copy staged on this
// device without .git, keys or dependencies, the copy before kept in
// .previous, LibreWolf's older copy replaced by a packed one with its
// profile set to keep it, LinuxMice Passwords left as it is; read again,
// your extension is installed everywhere it was outdated.
func TestBrowsersStageAndUpdateWriteOnThisDevice(t *testing.T) {
	needsPOSIXShell(t)
	home := browsersHere(t)
	var out bytes.Buffer
	if err := run([]string{"browsers", "update", "-y", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r UpdateReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range r.Results {
		got = append(got, s.Extension+" "+s.Result)
	}
	if want := []string{"level-meter staged", "linuxmice-passwords kept", "level-meter staged"}; !slices.Equal(got, want) || !r.Executed {
		t.Fatalf("%v, want %v:\n%s", got, want, out.String())
	}
	staged := filepath.Join(home, ".local/share/linuxmice/extensions/level-meter")
	if r.Results[0].Path != staged {
		t.Errorf("staged at %s", r.Results[0].Path)
	}
	for _, f := range []string{"manifest.json", "popup.js", "icons/icon-48.png", "icons-extra.txt", browsersStageFile} {
		if _, err := os.Stat(filepath.Join(staged, f)); err != nil {
			t.Errorf("%s was not staged: %v", f, err)
		}
	}
	for _, f := range []string{".git", "node_modules", "signing.pem", ".env.local"} {
		if _, err := os.Stat(filepath.Join(staged, f)); err == nil {
			t.Errorf("%s was staged", f)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(staged, "..", ".previous", "level-meter", "manifest.json")); err != nil || !strings.Contains(string(raw), `"2.5"`) {
		t.Errorf("the copy before is not kept: %v %s", err, raw)
	}
	profile := filepath.Join(home, ".librewolf/wxyz.default")
	userJS, _ := os.ReadFile(filepath.Join(profile, "user.js"))
	if !strings.Contains(string(userJS), `user_pref("xpinstall.signatures.required", false);`) || strings.Count(string(userJS), browsersUserJSMark) != 1 {
		t.Errorf("user.js:\n%s", userJS)
	}
	xpi, err := zip.OpenReader(filepath.Join(profile, "extensions", "level-meter@example.org.xpi"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range xpi.File {
		names = append(names, f.Name)
	}
	xpi.Close()
	if want := []string{"icons/icon-48.png", "icons-extra.txt", "manifest.json", "popup.js"}; !slices.Equal(names, want) {
		t.Errorf("the package holds %v, want %v", names, want)
	}
	// The browsers have not loaded the new copies yet; what lmice reads
	// of its staged copy is current now.
	out.Reset()
	if err := run([]string{"browsers"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"Personal" (Default): 3 extensions; linuxmice-passwords missing, level-meter installed`) {
		t.Errorf("after update:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"browsers", "stage", "level-meter", "-y"}, &out); err != nil || !strings.Contains(out.String(), "current (level-meter 2.6 is staged already)") {
		t.Errorf("stage again: %v %s", err, out.String())
	}
}

// Without -y and without a terminal nothing changes: the plan, and exit 3.
func TestBrowsersChangeWithoutApprovalShowsThePlan(t *testing.T) {
	home := browsersHere(t)
	var out bytes.Buffer
	err := run([]string{"browsers", "stage", "level-meter"}, &out)
	if cli.ExitCode(err) != 3 || !strings.Contains(out.String(), "planned (would copy level-meter 2.6") {
		t.Errorf("%v %s", err, out.String())
	}
	if raw, _ := os.ReadFile(filepath.Join(home, ".local/share/linuxmice/extensions/level-meter", browsersStageFile)); !strings.Contains(string(raw), "0011223344556677") {
		t.Errorf("the staged copy changed: %s", raw)
	}
}

// Finding 7 of a security audit: LinuxMice Passwords types passwords into
// pages and its source is a folder agents write, so an agent never stages
// or adds it; a person does, and the copy gets the GUI's address.
func TestAnAgentNeverPutsLinuxMicePasswordsOnADevice(t *testing.T) {
	home := browsersHere(t)
	browsersAskedByPerson = oldBrowsersAskedByPerson
	t.Setenv("CLAUDECODE", "1")
	for _, verb := range []string{"stage", "add"} {
		err := run([]string{"browsers", verb, "linuxmice-passwords", "-n"}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "only you put it on a device") {
			t.Errorf("%s: %v", verb, err)
		}
	}
	browsersAskedByPerson = func() bool { return true }
	oldAddress := browsersGUIAddress
	t.Cleanup(func() { browsersGUIAddress = oldAddress })
	browsersGUIAddress = func() string { return "" }
	var out bytes.Buffer
	if err := run([]string{"browsers", "stage", "linuxmice-passwords", "-y"}, &out); err != nil || !strings.Contains(out.String(), "failed (LinuxMice Passwords reaches the GUI over HTTPS") {
		t.Errorf("without a tailnet name: %v %s", err, out.String())
	}
	needsPOSIXShell(t)
	browsersGUIAddress = func() string { return "https://box1.example.ts.net:7346" }
	out.Reset()
	if err := run([]string{"browsers", "stage", "linuxmice-passwords", "-y"}, &out); err != nil || !strings.Contains(out.String(), ": staged (") {
		t.Fatalf("%v %s", err, out.String())
	}
	api, _ := os.ReadFile(filepath.Join(home, ".local/share/linuxmice/extensions/linuxmice-passwords/api.js"))
	if string(api) != "const DEFAULT_ADDRESS = \"https://box1.example.ts.net:7346\";\n" {
		t.Errorf("api.js: %s", api)
	}
}

// A change refused after its yes is recorded as the failure it was, not
// as a success (the record once took the approval's own nil error).
func TestARefusedBrowsersChangeIsRecordedAsAFailure(t *testing.T) {
	home := browsersHere(t)
	browsersAskedByPerson = oldBrowsersAskedByPerson
	t.Setenv("CLAUDECODE", "1")
	log := filepath.Join(home, "changes.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", log)
	err := run([]string{"browsers", "stage", "linuxmice-passwords", "-y"}, io.Discard)
	if err == nil {
		t.Fatal("an agent staged LinuxMice Passwords")
	}
	record, _ := os.ReadFile(log)
	if !strings.Contains(string(record), `"browsers.stage"`) || !strings.Contains(string(record), `"failure"`) || !strings.Contains(string(record), "only you put it on a device") {
		t.Errorf("record: %s", record)
	}
}

// An .xpi is byte for byte the one the Rust lmice's browsers.rs zip() made
// of the same files: stored, UTF-8 names, dated 1980-01-01, each file's
// CRC and sizes in its local header (no data descriptor). The bytes are
// that zip()'s, built from the deleted code and run on these three files.
func TestBrowsersXPIIsTheRustLmicesZip(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"manifest.json": `{"manifest_version": 3, "name": "Level Meter", "version": "2.6"}` + "\n",
		"background.js": `console.log("level");` + "\n",
		"icons/48.png":  "PNGDATA",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644)
	}
	got, err := browsersXPI(dir, []string{"manifest.json", "background.js", "icons/48.png"})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("504b0304140000080000000021009d0fb47841000000410000000d0000006d616e69666573742e6a736f6e7b226d616e" +
		"69666573745f76657273696f6e223a20332c20226e616d65223a20224c6576656c204d65746572222c20227665727369" +
		"6f6e223a2022322e36227d0a504b030414000008000000002100ebfb762c16000000160000000d0000006261636b6772" +
		"6f756e642e6a73636f6e736f6c652e6c6f6728226c6576656c22293b0a504b03041400000800000000210047181adb07" +
		"000000070000000c00000069636f6e732f34382e706e67504e4744415441504b01021400140000080000000021009d0f" +
		"b47841000000410000000d00000000000000000000000000000000006d616e69666573742e6a736f6e504b0102140014" +
		"000008000000002100ebfb762c16000000160000000d000000000000000000000000006c0000006261636b67726f756e" +
		"642e6a73504b010214001400000800000000210047181adb07000000070000000c00000000000000000000000000ad00" +
		"000069636f6e732f34382e706e67504b05060000000003000300b0000000de0000000000")
	if !bytes.Equal(got, want) {
		t.Errorf("got\n%x\nwant\n%x", got, want)
	}
}

var oldBrowsersAskedByPerson = browsersAskedByPerson

func TestThePasswordsExtensionGetsTheGUIsAddressOnly(t *testing.T) {
	placeholder := []byte(browsersPasswordsPlaceholder)
	files := func() map[string][]byte {
		return map[string][]byte{"api.js": append([]byte("const A = \""), append(placeholder, '"')...), "manifest.json": append([]byte("connect-src "), placeholder...)}
	}
	f := files()
	if err := withGUIAddress(f, "https://box.example.ts.net:7346"); err != nil || string(f["manifest.json"]) != "connect-src https://box.example.ts.net:7346" {
		t.Errorf("%v %s", err, f["manifest.json"])
	}
	for _, bad := range []string{"", "http://box.example:7346", "https://", "https://box.example/path", "https://box.example:7346; script-src *", "https://-box:7346", "https://box:123456"} {
		f := files()
		if err := withGUIAddress(f, bad); err == nil || !bytes.Contains(f["api.js"], placeholder) {
			t.Errorf("%q was written", bad)
		}
	}
	f = map[string][]byte{"api.js": []byte(`const A = "https://elsewhere.example";`), "manifest.json": placeholder}
	if err := withGUIAddress(f, "https://box.example.ts.net:7346"); err == nil {
		t.Error("a source without the placeholder was written")
	}
}

// The GUI's proof: LMICE_VIA=gui and the proof micedale wrote, in a file
// of this account's that nobody else may read.
func TestTheGUIIsKnownByItsProof(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	proof := strings.Repeat("p", 40)
	path := filepath.Join(state, "linuxmice", "gui-proof")
	writeAt(t, path, proof+"\n")
	t.Setenv("LMICE_VIA", "gui")
	t.Setenv("LMICE_GUI_PROOF", proof)
	if !guiProven() {
		t.Error("the GUI's proof was not taken")
	}
	t.Setenv("LMICE_GUI_PROOF", strings.Repeat("q", 40))
	if guiProven() {
		t.Error("another proof was taken")
	}
	if runtime.GOOS != "windows" {
		t.Setenv("LMICE_GUI_PROOF", proof)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if guiProven() {
			t.Error("a proof others may read was taken")
		}
	}
	short := filepath.Join(t.TempDir(), "s")
	t.Setenv("XDG_STATE_HOME", short)
	writeAt(t, filepath.Join(short, "linuxmice", "gui-proof"), "short")
	t.Setenv("LMICE_GUI_PROOF", "short")
	if guiProven() {
		t.Error("a short proof was taken")
	}
}

// Another device: a Linux one answers with its own lmice browsers --local
// (an older one that has no browsers says so), a Windows PC with the
// PowerShell reader's json= line. Staging there goes as a tar on stdin:
// sh -c with its script quoted for SSH, or Windows' own tar between two
// PowerShell steps.
func TestBrowsersOnOtherDevices(t *testing.T) {
	browsersHere(t)
	local := browsersLocal()
	local.Device = "elsewhere"
	linuxAnswer, _ := json.Marshal(local)
	const windowsAnswer = `json={"os":"windows","status":"ok","browsers":[{"id":"brave","name":"Brave","engine":"chromium","variant":"windows","data_dir":"C:\\x","profiles":[{"id":"Default","name":"Person 1","path":"C:\\x\\Default","developer_mode":true,"extensions":[{"id":"abc","name":"LevelMeter","version":"2.6","enabled":true,"kind":"unpacked","path":"C:\\Users\\alice\\AppData\\Local\\LinuxMice\\extensions\\level-meter","gecko_id":""}]}]}],"staged":[{"extension":"level-meter","version":"2.6","hash":"h","staged_at_unix_seconds":1,"path":"C:\\Users\\alice\\AppData\\Local\\LinuxMice\\extensions\\level-meter"}]}`
	type call struct {
		device string
		argv   []string
		stdin  string
	}
	var calls []call
	var mu sync.Mutex
	oldRun := browsersRun
	t.Cleanup(func() { browsersRun = oldRun })
	answer := map[string]string{"box2": "lmice 1.0\n" + string(linuxAnswer), "pc1": windowsAnswer, "old": "error: unrecognized subcommand 'browsers'\n"}
	browsersRun = func(m Machine, this string, argv []string, stdin string) (string, bool, error) {
		mu.Lock()
		calls = append(calls, call{m.ID, argv, stdin})
		mu.Unlock()
		switch {
		case strings.Contains(stdin, "browsers --local") || strings.Contains(stdin, "json=' +"):
			return answer[m.ID], true, nil
		case slices.Contains(argv, "tar"):
			return "", true, nil
		case strings.Contains(stdin, "Move-Item"):
			return "path=C:\\Users\\alice\\AppData\\Local\\LinuxMice\\extensions\\level-meter\r\n", true, nil
		case strings.Contains(stdin, "New-Item"):
			return "ok\r\n", true, nil
		case argv[0] == "sh" && strings.Contains(argv[2], "tar -xf"):
			return "path=/home/u/.local/share/linuxmice/extensions/level-meter\n", true, nil
		}
		return "", false, fmt.Errorf("no answer for %v", argv)
	}
	// The read itself goes through scriptOn's argv: stand in for it there.
	oldScript := browsersScriptOn
	t.Cleanup(func() { browsersScriptOn = oldScript })
	browsersScriptOn = func(m Machine, this, sh, ps string, _ time.Duration) (string, ran, error) {
		stdin := sh
		if m.Windows {
			stdin = ps
		}
		out, _, err := browsersRun(m, this, nil, stdin)
		return out, ran{}, err
	}
	browsersMachines = func(string) (string, []Machine, error) {
		return "box1", []Machine{{ID: "box1"}, {ID: "box2"}, {ID: "pc1", Windows: true}, {ID: "old"}}, nil
	}
	report, err := browsersStatus(cli.Options{}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range report.Devices {
		got = append(got, d.Device+" "+d.OS+" "+d.Status)
	}
	if want := []string{"box1 linux ok", "box2 linux ok", "pc1 windows ok", "old  old-lmice"}; !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
	pc := report.Devices[2]
	if p := pc.Browsers[0].Profiles[0]; len(p.Catalog) != 3 || p.Catalog[1].State != "outdated" || p.Extensions[0].GeckoID != "" {
		t.Errorf("the PC's profile: %+v", p)
	}
	if !strings.Contains(browsersStatusText(report), "\nold: old-lmice (its lmice doesn't know browsers yet: lmice tools install lmice --device old)\n") {
		t.Errorf("%s", browsersStatusText(report))
	}
	calls = nil
	var out bytes.Buffer
	if err := run([]string{"browsers", "stage", "level-meter", "-d", "pc1", "-y"}, &out); err != nil || !strings.Contains(out.String(), `level-meter on pc1: staged (level-meter 2.6 copied) C:\Users\alice\AppData\Local\LinuxMice\extensions\level-meter`) {
		t.Fatalf("%v %s", err, out.String())
	}
	if len(calls) != 4 || !slices.Equal(calls[2].argv[:4], []string{"tar", "-xf", "-", "-C"}) || !strings.HasPrefix(calls[2].argv[4], "AppData/Local/LinuxMice/extensions/.incoming-level-meter-") {
		t.Fatalf("the PC's steps: %v", calls)
	}
	files := stagedTarNames(t, calls[2].stdin)
	if want := []string{"icons/icon-48.png", "icons-extra.txt", "manifest.json", "popup.js", browsersStageFile}; !slices.Equal(files, want) {
		t.Errorf("the copy holds %v, want %v", files, want)
	}
	calls = nil
	out.Reset()
	if err := run([]string{"browsers", "stage", "level-meter", "-d", "box2", "-y"}, &out); err != nil || !strings.Contains(out.String(), "staged (level-meter 2.6 copied) /home/u/.local/share/linuxmice/extensions/level-meter") {
		t.Fatalf("%v %s", err, out.String())
	}
	if c := calls[1]; c.device != "box2" || c.argv[0] != "sh" || c.argv[1] != "-c" || !strings.HasPrefix(c.argv[2], "'set -e\n") || len(stagedTarNames(t, c.stdin)) != 5 {
		t.Errorf("box2's step: %v", c.argv)
	}
}

func stagedTarNames(t *testing.T, data string) []string {
	t.Helper()
	r := tar.NewReader(strings.NewReader(data))
	var names []string
	for {
		h, err := r.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
}

// The sweep (2026-12-06): browsers called LinuxMice Passwords 0.1.0
// outdated in LibreWolf, and update said every copy was current. Every
// packed copy the view calls outdated gets a line.
func TestBrowsersUpdateNamesEveryPackedCopyTheViewCallsOutdated(t *testing.T) {
	var catalog []CatalogExtension
	for _, name := range []string{"linuxmice-passwords", "level-meter"} {
		catalog = append(catalog, CatalogExtension{Name: name, Version: "0.3.1", GeckoID: name + "@example", Status: "ok"})
	}
	outdated := []CatalogState{{Extension: "linuxmice-passwords", State: "outdated", Version: "0.1.0"}, {Extension: "level-meter", State: "outdated", Version: "0.1.0"}}
	browser := func(id string) Browser {
		return Browser{ID: id, Name: id, Engine: "firefox", Profiles: []Profile{{Name: "default", Catalog: outdated}}}
	}
	d := DeviceBrowsers{Device: "box", OS: "linux", Status: "ok", Browsers: []Browser{browser("librewolf"), browser("firefox")}}
	results := browsersPackedUpdates(&browsersFleet{}, d, catalog, false)
	var got []string
	for _, r := range results {
		got = append(got, r.Extension+" "+r.Result)
	}
	if want := []string{"linuxmice-passwords kept", "level-meter planned", "linuxmice-passwords kept", "level-meter kept"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if !strings.Contains(results[0].Detail, "0.1.0") || !strings.Contains(results[0].Detail, "0.3.1") || strings.Contains(browsersUpdateText(UpdateReport{Results: results}), "current") {
		t.Errorf("%+v", results)
	}
	if browsersUpdateText(UpdateReport{}) != "Every copy of your extensions is current.\n" {
		t.Error("nothing to do is not said")
	}
}

// Firefox's profiles.ini: [ProfileN] sections only, in their order.
func TestFirefoxProfilesIniIsRead(t *testing.T) {
	text := "[Install4F96D1932A9F858E]\r\nDefault=n70y0vlp.default\r\n\r\n[Profile1]\r\nName=default\r\nIsRelative=1\r\nPath=n70y0vlp.default\r\n\r\n[Profile0]\r\nName=default-release\r\nIsRelative=0\r\nPath=/x/6klxyrlk.default-release\r\n\r\n[General]\r\nStartWithLastProfile=1\r\n"
	got := firefoxProfileList(text)
	want := []firefoxProfileEntry{{"default", "n70y0vlp.default", true}, {"default-release", "/x/6klxyrlk.default-release", false}}
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}
