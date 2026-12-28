package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// apt-cache policy of a derivative distribution whose own build is pinned
// over the base's security build, and of a package whose fix is in no
// source yet.
const aptPolicyPinned = `viewer-gtk:
  Installed: 4.0.5-1build5deriv2
  Candidate: 4.0.5-1build5deriv2
  Version table:
 *** 4.0.5-1build5deriv2 700
        700 http://packages.example.org stable/upstream amd64 Packages
        100 /var/lib/dpkg/status
     4.0.5-1ubuntu0.1 500
        500 http://archive.example.org/ubuntu noble-updates/universe amd64 Packages
     4.0.5-1build5 500
        500 http://archive.example.org/ubuntu noble/universe amd64 Packages
`

const aptPolicyUnpublished = `libgfx1:
  Installed: 25.2.8-0ubuntu0.24.04.1
  Candidate: 25.2.8-0ubuntu0.24.04.1
  Version table:
 *** 25.2.8-0ubuntu0.24.04.1 500
        500 http://archive.example.org/ubuntu noble-updates/main amd64 Packages
        100 /var/lib/dpkg/status
`

// The look asks apt-cache policy of each binary and says its candidate and
// each published version with its source's priority, the dpkg status file
// left out.
func TestAptLookReadsThePolicy(t *testing.T) {
	needsPOSIXShell(t)
	bin := t.TempDir()
	fake := "#!/bin/sh\nshift; shift\ncase \"$1\" in viewer-gtk) cat <<'EOF'\n" + aptPolicyPinned + "EOF\n;; libgfx1) cat <<'EOF'\n" + aptPolicyUnpublished + "EOF\n;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "apt-cache"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	st := &FixStep{Kind: "system", pkgs: []fixPkg{
		{Eco: "Ubuntu:24.04:LTS", Name: "viewer", Version: "4.0.5-1build5deriv2", Fixed: "4.0.5-1ubuntu0.1", bins: []string{"viewer-gtk"}},
		{Eco: "Ubuntu:24.04:LTS", Name: "gfx", Version: "25.2.8-0ubuntu0.24.04.1", Fixed: "25.2.8-0ubuntu0.24.04.2", bins: []string{"libgfx1"}},
	}}
	cmd := exec.Command("sh", "-c", fixLookScript([]*FixStep{st}, nil))
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, want := range []string{
		"aptcand=viewer-gtk|4.0.5-1build5deriv2",
		"aptver=viewer-gtk|4.0.5-1build5deriv2|700|http://packages.example.org",
		"aptver=viewer-gtk|4.0.5-1ubuntu0.1|500|http://archive.example.org/ubuntu",
		"aptcand=libgfx1|25.2.8-0ubuntu0.24.04.1",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "dpkg/status") {
		t.Errorf("the status file read as a source:\n%s", out)
	}
	facts := parseLook(string(out))
	planSystem(&FixDevice{Device: "box"}, st, facts)
	if st.Action != "plan" || st.Command != "sudo apt-get update && sudo apt-get install viewer-gtk=4.0.5-1ubuntu0.1" {
		t.Errorf("command %q", st.Command)
	}
	if !strings.Contains(st.Why, "4.0.5-1ubuntu0.1 is published at priority 500, but 4.0.5-1build5deriv2 at priority 700 wins") ||
		!strings.Contains(st.Why, "the fix is not published in the archive yet") || !strings.Contains(st.Why, "libgfx1 25.2.8-0ubuntu0.24.04.2") {
		t.Errorf("why %q", st.Why)
	}
}

// A plan for packages: --only-upgrade only for what the archive's candidate
// fixes; nothing at all when no source has the fix.
func TestPlanSystemAsksTheArchive(t *testing.T) {
	pkg := func(name, fixed string) fixPkg {
		return fixPkg{Eco: "Ubuntu:24.04:LTS", Name: name, Version: "1.0-1", Fixed: fixed, bins: []string{name}}
	}
	facts := lookFacts{
		"aptcand": {{"ready", "1.0-1ubuntu0.1"}, {"waiting", "1.0-1"}},
		"aptver":  {{"ready", "1.0-1ubuntu0.1", "500", "http://archive"}, {"waiting", "1.0-1", "500", "http://archive"}},
	}
	st := &FixStep{pkgs: []fixPkg{pkg("ready", "1.0-1ubuntu0.1"), pkg("waiting", "1.0-1ubuntu0.2")}}
	planSystem(&FixDevice{Device: "box"}, st, facts)
	if st.Command != "sudo apt-get update && sudo apt-get install --only-upgrade ready" || !strings.Contains(st.Why, "waiting 1.0-1ubuntu0.2 (the archive's newest is 1.0-1)") {
		t.Errorf("command %q, why %q", st.Command, st.Why)
	}
	st = &FixStep{pkgs: []fixPkg{pkg("waiting", "1.0-1ubuntu0.2")}}
	planSystem(&FixDevice{Device: "box"}, st, facts)
	if st.Action != "none" || st.Command != "" || !strings.HasPrefix(st.Why, "the fix is not published in the archive yet") {
		t.Errorf("action %q, command %q, why %q", st.Action, st.Command, st.Why)
	}
	// Not asked (no apt-cache): the upgrade, as before.
	st = &FixStep{pkgs: []fixPkg{pkg("waiting", "1.0-1ubuntu0.2")}}
	planSystem(&FixDevice{Device: "box"}, st, nil)
	if st.Command != "sudo apt-get update && sudo apt-get install --only-upgrade waiting" {
		t.Errorf("not asked: %q", st.Command)
	}
}
