package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// upkeepFixture makes lmice upkeep's world out of testdata/upkeep (made-up
// answers): the parts' answers (health, tools, tools update, clean), the
// device's builders and catalog files and a made-up lmice for the app
// update step. Every script runs here with sh, whatever device it names.
// It returns the fixture folder and the parts asked, in order.
func upkeepFixture(t *testing.T) (string, *[]string) {
	t.Helper()
	fix, err := filepath.Abs(filepath.Join("testdata", "upkeep"))
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(home, "holds.json"))
	t.Setenv("USER", "jane")
	t.Setenv("LMICE_VIA", "")
	os.Unsetenv("LMICE_VIA")
	if old, ok := os.LookupEnv("CLAUDECODE"); ok {
		os.Unsetenv("CLAUDECODE")
		t.Cleanup(func() { os.Setenv("CLAUDECODE", old) })
	}
	raw, err := os.ReadFile(filepath.Join(fix, "lmice"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".local", "bin", "lmice"), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	oldRun := toolsRunVar
	t.Cleanup(func() { toolsRunVar = oldRun })
	toolsRunVar = func(_ *toolsFleet, _ string, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, "/usr/share/linuxmice/applications.d", filepath.Join(fix, "applications.d")))
		cmd.Env = append(os.Environ(), "LINUXMICE_REPO="+filepath.Join(fix, "repo"))
		out, err := cmd.CombinedOutput()
		return err == nil, string(out), nil
	}
	var asked []string
	oldPart := upkeepPart
	t.Cleanup(func() { upkeepPart = oldPart })
	upkeepPart = func(args []string, _ time.Duration) ([]byte, error) {
		asked = append(asked, strings.Join(args, " "))
		answer := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(fix, name)) }
		switch {
		case args[0] == "health" && slices.Contains(args, "nosuch"):
			return nil, errors.New(`lmice-go health --device nosuch --format json: no machine called "nosuch"`)
		case args[0] == "health":
			return answer("health.json")
		case args[0] == "tools" && args[1] == "update" && args[2] == "tool-e":
			return nil, errors.New("lmice-go " + strings.Join(args, " ") + ": the build of tool-e failed")
		case args[0] == "tools" && args[1] == "update":
			return answer("update-" + args[2] + ".json")
		case args[0] == "tools":
			return answer("tools.json")
		case args[0] == "clean" && slices.Contains(args, "--yes"):
			return answer("clean-done.json")
		case args[0] == "clean":
			return answer("clean-plan.json")
		}
		return nil, errors.New("not a part of upkeep")
	}
	return fix, &asked
}

// lmice upkeep answers as the Linux lmice's Rust part did: the goldens in
// testdata/upkeep/golden are its output for the same answers (a plan, the
// work done with -y, and a device that does not answer), and its change
// log record of the work.
func TestUpkeepAnswersAsTheRustPartDid(t *testing.T) {
	needsPOSIXShell(t)
	for _, c := range []struct {
		golden string
		args   []string
		code   int
	}{
		{"plan.txt", []string{"-d", "pc1", "-n"}, 0},
		{"plan.json", []string{"-d", "pc1", "-n", "-o", "json"}, 0},
		{"plan.txt", []string{"-d", "pc1"}, 3},
		{"done.txt", []string{"-d", "pc1", "-y"}, 0},
		{"done.json", []string{"-d", "pc1", "-y", "-o", "json"}, 0},
		{"unknown.txt", []string{"-d", "pc1", "-d", "nosuch", "-n"}, 0},
		{"unknown.json", []string{"-d", "pc1", "-d", "nosuch", "-n", "-o", "json"}, 0},
	} {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			asRead(t)
			fix, asked := upkeepFixture(t)
			audit := filepath.Join(t.TempDir(), "events.jsonl")
			t.Setenv("LINUXMICE_AUDIT_LOG", audit)
			args := append([]string{"upkeep"}, c.args...)
			oldArgs := os.Args
			os.Args = append([]string{"lmice"}, args...)
			t.Cleanup(func() { os.Args = oldArgs })
			var out bytes.Buffer
			err := run(args, &out)
			if code := cli.ExitCode(err); code != c.code {
				t.Fatalf("exit %d (%v), want %d", code, err, c.code)
			}
			want, err := os.ReadFile(filepath.Join(fix, "golden", c.golden))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.ReplaceAll(out.String(), fix, "@FIX@"); got != string(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			if c.golden != "done.txt" {
				return
			}
			parts, _ := os.ReadFile(filepath.Join(fix, "golden", "done.args"))
			if got := strings.Join(*asked, "\n") + "\n"; got != string(parts) {
				t.Errorf("asked:\n%s\nwant:\n%s", got, parts)
			}
			log, err := os.ReadFile(audit)
			if err != nil {
				t.Fatal(err)
			}
			var got, record map[string]any
			masked := regexp.MustCompile(`"id":"[^"]*"|"unix_seconds":[0-9]+`).ReplaceAllString(string(log), `"x":0`)
			wantLog, _ := os.ReadFile(filepath.Join(fix, "golden", "done.log"))
			wantMasked := regexp.MustCompile(`"id":"[^"]*"|"unix_seconds":[0-9]+`).ReplaceAllString(string(wantLog), `"x":0`)
			if json.Unmarshal([]byte(masked), &got) != nil || json.Unmarshal([]byte(wantMasked), &record) != nil {
				t.Fatalf("%s", log)
			}
			if g, w := got["details"].(map[string]any), record["details"].(map[string]any); g["command"] != w["command"] || g["change"] != w["change"] || got["action"] != record["action"] || got["outcome"] != record["outcome"] {
				t.Errorf("recorded %s, want %s", log, wantLog)
			}
		})
	}
}

// A release is newer by its dotted numbers; an installed release whose
// overlay changed is due at the same upstream release.
func TestUpkeepKnowsANewerRelease(t *testing.T) {
	for _, c := range []struct {
		latest, installed string
		newer             bool
	}{
		{"1.10.0", "1.2.0", true},
		{"1.2.0", "1.2.0", false},
		{"1.2", "1.2.0", false},
		{"1.2.0.1", "1.2.0", true},
		{"2.0.0", "2.0.0+overlay", true},
		{"1.9.0", "2.0.0+overlay", false},
		{"1.0.0", "none", true},
		{"v1.0.0", "none", false},
		{"+3.0", "2.9", true},
	} {
		if got := upkeepNewer(c.latest, c.installed); got != c.newer {
			t.Errorf("%s over %s: %v", c.latest, c.installed, got)
		}
	}
}
