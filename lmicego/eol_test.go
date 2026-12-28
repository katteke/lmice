package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// An answer that cannot be kept is still used, and a warning says it was
// not kept.
func TestAnAnswerNotKeptIsSaid(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `[]`) }))
	defer site.Close()
	// The cache folder cannot be made: a file holds its parent's name.
	blocker := filepath.Join(t.TempDir(), "cache")
	os.WriteFile(blocker, nil, 0o600)
	t.Setenv("XDG_CACHE_HOME", blocker)
	r, w, _ := os.Pipe()
	stderr := os.Stderr
	os.Stderr = w
	body, err := cachedGet("x.json", site.URL, func([]byte) bool { return true })
	os.Stderr = stderr
	w.Close()
	said, _ := io.ReadAll(r)
	if err != nil || string(body) != `[]` {
		t.Fatalf("%q %v", body, err)
	}
	if !strings.Contains(string(said), "was not kept") {
		t.Fatalf("not said: %q", said)
	}
}

func fakeCatalog(t *testing.T) catalog {
	t.Helper()
	data := map[string]string{
		"nodejs": `[{"cycle":"24","eol":"2028-04-30","latest":"24.22.1"},{"cycle":"18","eol":"2025-04-30","latest":"18.20.8"}]`,
		"go":     `[{"cycle":"1.26","eol":false,"latest":"1.26.10"},{"cycle":"1.24","eol":"2026-02-11","latest":"1.24.13"}]`,
		"bun":    `[{"cycle":"1","eol":false,"latest":"1.4.4"}]`,
		"python": `[{"cycle":"3.8","eol":true,"latest":"3.8.20"}]`,
	}
	return func(product string) []Cycle {
		var lines []Cycle
		if raw, ok := data[product]; ok {
			if err := json.Unmarshal([]byte(raw), &lines); err != nil {
				t.Fatal(err)
			}
		}
		return lines
	}
}

func TestRuntimesGetTheirVerdict(t *testing.T) {
	inv := FleetInventory{}
	if err := json.Unmarshal([]byte(`{"devices":[
	  {"device":"homeserver","status":"ok","items":{"runtimes":{
	    "node":"24.22.1","node @/usr":"18.19.1","go @/usr/lib/go-1.24":"1.24.13",
	    "go @~/.local/share/mise/installs/go/1.26.5":"1.26.5","bun":"1.4.4",
	    "python3 @container:db":"3.8.10","java":"21.0.12","python3 @/usr":"3.12.3"}}},
	  {"device":"sparebox","status":"offline","detail":"sparebox is offline"}]}`), &inv); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	report := judge(inv, fakeCatalog(t), now)
	by := map[string]Runtime{}
	for _, r := range report.Devices[0].Runtimes {
		by[r.Name+" "+r.Version] = r
	}
	for key, want := range map[string]string{
		"node 24.22.1": "ok", "node 18.19.1": "end-of-life", "go 1.24.13": "end-of-life",
		"go 1.26.5": "behind", "bun 1.4.4": "ok", "python3 3.8.10": "end-of-life", "java 21.0.12": "unknown",
	} {
		if got := by[key].Status; got != want {
			t.Errorf("%s: %s, want %s (%+v)", key, got, want, by[key])
		}
	}
	if by["python3 3.12.3"].Status != "unknown" && by["python3 3.12.3"].Status != "ok" {
		t.Errorf("a distribution package is not behind for its version number alone: %+v", by["python3 3.12.3"])
	}
	if !strings.Contains(by["node 18.19.1"].Note, "distribution package") {
		t.Errorf("a /usr runtime is a distribution package: %+v", by["node 18.19.1"])
	}
	if !strings.Contains(by["python3 3.8.10"].Note, "container db") || by["python3 3.8.10"].EOL != "ended" {
		t.Errorf("container and an end without a date: %+v", by["python3 3.8.10"])
	}
	if report.Devices[1].Status != "offline" || len(report.Devices[1].Runtimes) != 0 {
		t.Errorf("an offline device is passed on: %+v", report.Devices[1])
	}
	if raw, _ := json.Marshal(report.Devices[1]); !strings.Contains(string(raw), `"runtimes":[]`) {
		t.Errorf("an offline device has an empty list, not null: %s", raw)
	}
	text := textEOL(report)
	if !strings.Contains(text, "END OF LIFE node 18.19.1 (/usr): its line 18 ended 2025-04-30") || strings.Contains(text, "24.22.1") {
		t.Errorf("text lists only what needs doing:\n%s", text)
	}
}

func TestVersionsCompareByNumber(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"1.26.5", "1.26.10", true}, {"1.26.10", "1.26.5", false}, {"18.19.1", "18.19.1", false}, {"3.12.3", "3.12.10", true}, {"2.0.0-rc1", "2.0.0", false}}
	for _, c := range cases {
		if older(c.a, c.b) != c.want {
			t.Errorf("older(%s, %s) != %v", c.a, c.b, c.want)
		}
	}
	lines := []Cycle{{Cycle: "1"}, {Cycle: "1.2"}, {Cycle: "1.24"}}
	if got := matchCycle(lines, "1.24.13"); got == nil || got.Cycle != "1.24" {
		t.Errorf("longest dotted prefix wins: %+v", got)
	}
	if matchCycle(lines, "2.0") != nil {
		t.Error("no line, no match")
	}
}

func TestGlobalFlagsAndCommands(t *testing.T) {
	name, opts, err := cli.Parse([]string{"--format", "json", "eol", "--device", "homeserver", "--fleet", "--yes"})
	if err != nil || name != "eol" || !opts.JSON || !opts.Fleet || !opts.Yes || opts.Devices[0] != "homeserver" {
		t.Fatalf("parse: %q %+v %v", name, opts, err)
	}
	if _, _, err := cli.Parse([]string{"eol", "--device", "x;rm"}); err == nil {
		t.Fatal("a device name is checked")
	}
	var out bytes.Buffer
	if err := run([]string{"commands", "--format", "json"}, &out); err != nil || !strings.Contains(out.String(), `"name": "eol"`) {
		t.Fatalf("commands: %v %s", err, out.String())
	}
	if err := run([]string{"nonsense"}, &out); err == nil {
		t.Fatal("an unknown command is an error")
	}
	if err := run([]string{"eol", "extra"}, &out); err == nil {
		t.Fatal("unexpected words are refused")
	}
}

func TestDownloadedChromiumIsJudgedAgainstChrome(t *testing.T) {
	var lines []Cycle
	if err := json.Unmarshal([]byte(`[{"cycle":"156","releaseDate":"2026-10-20","eol":"2026-11-03"},
	  {"cycle":"155","eol":"2026-10-20"},{"cycle":"154","eol":"2026-10-06"},{"cycle":"148","eol":"2026-06-30"}]`), &lines); err != nil {
		t.Fatal(err)
	}
	lines = withChromeStable(lines, "156.0.8078.79")
	cycles := func(product string) []Cycle {
		if product == "chrome" {
			return lines
		}
		return nil
	}
	inv := FleetInventory{}
	if err := json.Unmarshal([]byte(`{"devices":[{"device":"homeserver","status":"ok","items":{"runtimes":{
	  "chromium @~/.cache/ms-playwright/chromium-1248/chrome-linux64":"156.0.8078.4",
	  "chromium @~/.cache/ms-playwright/chromium-1249/chrome-linux64":"156.0.8078.79",
	  "chromium @~/.cache/ms-playwright/chromium-1247/chrome-linux64":"155.0.8059.12",
	  "chromium @~/.cache/ms-playwright/chromium-1223/chrome-linux64":"148.0.7778.96",
	  "chromium @container:qa":"154.0.7900.1"}}}]}`), &inv); err != nil {
		t.Fatal(err)
	}
	report := judge(inv, cycles, time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC))
	by := map[string]Runtime{}
	for _, r := range report.Devices[0].Runtimes {
		by[r.Version] = r
	}
	for version, want := range map[string]string{
		// The post's case: a Playwright build of the current line, stable is newer.
		"156.0.8078.4": "behind", "156.0.8078.79": "ok",
		// One line behind: the tool's next release brings the new line.
		"155.0.8059.12": "behind",
		// Two or more lines behind: end of life, an Attention warning.
		"148.0.7778.96": "end-of-life", "154.0.7900.1": "end-of-life",
	} {
		if got := by[version].Status; got != want {
			t.Errorf("%s: %s, want %s (%+v)", version, got, want, by[version])
		}
	}
	if by["155.0.8059.12"].Latest != "156.0.8078.79" || by["156.0.8078.4"].Latest != "156.0.8078.79" {
		t.Errorf("behind names the stable version: %+v %+v", by["155.0.8059.12"], by["156.0.8078.4"])
	}
	if !strings.Contains(by["148.0.7778.96"].Note, "Playwright") || !strings.Contains(by["154.0.7900.1"].Note, "container qa") {
		t.Errorf("notes say where a newer build comes from: %+v %+v", by["148.0.7778.96"], by["154.0.7900.1"])
	}
	// On the day the newest listed line "ends" (the next one is due but not
	// listed yet) it is still the newest: behind by patch, not end of life.
	report = judge(inv, cycles, time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC))
	by = map[string]Runtime{}
	for _, r := range report.Devices[0].Runtimes {
		by[r.Version] = r
	}
	if by["156.0.8078.4"].Status != "behind" || by["156.0.8078.79"].Status != "ok" || by["155.0.8059.12"].Status != "behind" {
		t.Errorf("the newest listed line never ends: %+v %+v %+v", by["156.0.8078.4"], by["156.0.8078.79"], by["155.0.8059.12"])
	}
	if withChromeStable(lines, "157.0.1.2")[0].Latest != "156.0.8078.79" {
		t.Error("a stable version of another line changes nothing")
	}
}

func TestElectronAppsAreJudgedAgainstElectron(t *testing.T) {
	var lines []Cycle
	// endoflife.date's electron lines as of 2026-11-03.
	if err := json.Unmarshal([]byte(`[{"cycle":"45","latest":"45.2.1","eol":"2027-04-27"},
	  {"cycle":"44","latest":"44.10.1","eol":"2027-03-02"},{"cycle":"43","latest":"43.8.6","eol":"2027-01-05"},
	  {"cycle":"42","latest":"42.11.18","eol":"2026-10-20"}]`), &lines); err != nil {
		t.Fatal(err)
	}
	cycles := func(product string) []Cycle {
		if product == "electron" {
			return lines
		}
		return nil
	}
	inv := FleetInventory{}
	if err := json.Unmarshal([]byte(`{"devices":[{"device":"homeserver","status":"ok","items":{"runtimes":{
	  "electron @/opt/Grok Bot":"42.11.16",
	  "electron @/opt/Signal":"44.9.1",
	  "electron @/usr/lib/claude-desktop":"44.9.3",
	  "electron @~/.local/share/app":"45.2.1"}}}]}`), &inv); err != nil {
		t.Fatal(err)
	}
	report := judge(inv, cycles, time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC))
	by := map[string]Runtime{}
	for _, r := range report.Devices[0].Runtimes {
		by[r.Where] = r
	}
	for where, want := range map[string]string{
		"/opt/Grok Bot": "end-of-life", "/opt/Signal": "behind",
		// An app's own package under /usr/lib is not a distribution's Electron.
		"/usr/lib/claude-desktop": "behind",
		"~/.local/share/app":      "ok",
	} {
		if got := by[where].Status; got != want {
			t.Errorf("%s: %s, want %s (%+v)", where, got, want, by[where])
		}
	}
	if by["/usr/lib/claude-desktop"].Latest != "44.10.1" || !strings.Contains(by["/opt/Signal"].Note, "update the app") {
		t.Errorf("behind names the line's newest patch and how to get it: %+v %+v", by["/usr/lib/claude-desktop"], by["/opt/Signal"])
	}
}

// macOS's own python3 (Xcode's) and ruby in /usr are the system's: lmice
// eol shows them past their end of life, as the system's own, and
// Attention leaves them to the system's updates; a Linux /usr copy and a
// Mac's Homebrew copy are not.
func TestMacSystemRuntimesAreTheSystems(t *testing.T) {
	var lines []Cycle
	if err := json.Unmarshal([]byte(`[{"cycle":"3.9","latest":"3.9.25","eol":"2025-10-31"},{"cycle":"2.6","latest":"2.6.10","eol":"2022-03-31"}]`), &lines); err != nil {
		t.Fatal(err)
	}
	cycles := func(product string) []Cycle { return lines }
	inv := FleetInventory{}
	if err := json.Unmarshal([]byte(`{"devices":[
	  {"device":"mac","status":"ok","system":"macos","items":{"runtimes":{"python3 @/usr":"3.9.6","ruby @/usr":"2.6.10","python3 @/opt/homebrew":"3.9.6"}}},
	  {"device":"server","status":"ok","system":"debian","items":{"runtimes":{"ruby @/usr":"2.6.10"}}}]}`), &inv); err != nil {
		t.Fatal(err)
	}
	report := judge(inv, cycles, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	for _, d := range report.Devices {
		for _, r := range d.Runtimes {
			want := d.Device == "mac" && r.Where == "/usr"
			if r.Status != "end-of-life" || r.System != want {
				t.Errorf("%s %s %s: %+v", d.Device, r.Name, r.Where, r)
			}
			if want && !strings.Contains(r.Note, "only Apple's updates") {
				t.Errorf("the note says whose it is: %+v", r)
			}
		}
	}
	if got := eolSourceDetail(1, 2); got != "1 runtime(s) past end of life, 2 more the system's own (its updates replace them)" {
		t.Errorf("%q", got)
	}
}
