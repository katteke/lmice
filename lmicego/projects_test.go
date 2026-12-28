package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func testProjectState(id, status string) ProjectState {
	return ProjectState{
		Project: Project{
			ID:       id,
			Name:     id,
			Repo:     id,
			Status:   status,
			Binaries: []string{id},
			Units:    []string{"user:" + id + ".timer"},
		},
		Found:     []ProjectFound{},
		Attention: []string{},
	}
}

func TestOwnProjectsFromFleetFolderWithPlainNames(t *testing.T) {
	builtIn := "[[project]]\nid = \"tool\"\nname = \"Tool\"\nrepo = \"tool\"\nstatus = \"core\"\nsummary = \"x\"\n"
	own := "[[project]]\nid = \"tool\"\nname = \"Tool, the owner's\"\nrepo = \"tool\"\nstatus = \"alive\"\nsummary = \"y\"\nbinaries = [\"tool\"]\nunits = [\"user:tool.service\", \"system:tool@1.service\"]\n\n[[project]]\nid = \"notes\"\nname = \"Notes\"\nrepo = \"notes\"\nstatus = \"parked\"\nsummary = \"z\"\n"
	merged, err := withOwnProjects(builtIn, "/f/projects.toml", own, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 2 || merged[0].ID != "tool" || merged[0].Status != "alive" || merged[1].ID != "notes" || merged[1].Status != "parked" {
		t.Fatalf("unexpected merged catalog: %+v", merged)
	}
	base, err := withOwnProjects(builtIn, "", "", false)
	if err != nil || len(base) != 1 {
		t.Fatalf("base catalog: %+v, err=%v", base, err)
	}
	for _, bad := range []string{
		`units = ["user:x\"; reboot"]`,
		`units = ["tool.service"]`,
		`binaries = ["../bin/x"]`,
		`binaries = ["$(id)"]`,
	} {
		text := "[[project]]\nid = \"x\"\nname = \"X\"\nrepo = \"x\"\nstatus = \"alive\"\nsummary = \"s\"\n" + bad + "\n"
		if _, err := withOwnProjects(builtIn, "/f/projects.toml", text, true); err == nil || !strings.Contains(err.Error(), "/f/projects.toml") {
			t.Errorf("%s: expected error naming /f/projects.toml, got %v", bad, err)
		}
	}
}

func TestProjectsCatalogValidAndUnique(t *testing.T) {
	catalog, err := parseProjectsTOML(projectsCatalogTOML)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range catalog {
		if seen[p.ID] {
			t.Fatalf("duplicate id %q", p.ID)
		}
		seen[p.ID] = true
		switch p.Status {
		case "core", "alive", "parked", "retired":
		default:
			t.Fatalf("bad status %q for %s", p.Status, p.ID)
		}
		if p.Status == "retired" && p.ReplacedBy == "" {
			t.Fatalf("retired project %s missing replaced_by", p.ID)
		}
		for _, u := range p.Units {
			if !strings.HasPrefix(u, "user:") && !strings.HasPrefix(u, "system:") {
				t.Fatalf("bad unit %q", u)
			}
		}
	}
}

func TestProjectsProbeFindsBinariesAndLiveUnitsOnly(t *testing.T) {
	projects := []ProjectState{testProjectState("repo-tidy", "retired"), testProjectState("gitpriv", "alive")}
	output := "bin repo-tidy /home/s/.local/bin/repo-tidy\nunit repo-tidy user:repo-tidy.timer inactive disabled\nunit gitpriv user:gitpriv.timer inactive absent\nnoise\nbin unknown /x\n"
	found := parseProjectsProbe("homeserver", output, projects)
	if len(found) != 1 || found[0].id != "repo-tidy" {
		t.Fatalf("unexpected found: %+v", found)
	}
	if len(found[0].found.Binaries) != 1 || found[0].found.Binaries[0] != "/home/s/.local/bin/repo-tidy" || len(found[0].found.Units) != 0 {
		t.Fatalf("unexpected entry: %+v", found[0])
	}
}

func TestProjectsRetiredLeftoversAndFailedServices(t *testing.T) {
	retired := testProjectState("acmefleet", "retired")
	retired.Found = append(retired.Found, ProjectFound{
		Device:   "sparebox",
		Binaries: []string{"/home/c/.local/bin/acmefleet"},
		Units:    []FoundUnit{},
	})
	judgeProject(&retired)
	if len(retired.Attention) != 1 || !strings.Contains(retired.Attention[0], "retired but still on sparebox") {
		t.Fatalf("unexpected retired attention: %+v", retired.Attention)
	}

	alive := testProjectState("plugroot", "alive")
	alive.Found = append(alive.Found, ProjectFound{
		Device:   "homeserver",
		Binaries: []string{},
		Units:    []FoundUnit{{Unit: "system:plugroot.timer", Active: "failed", Enabled: "enabled"}},
	})
	judgeProject(&alive)
	if len(alive.Attention) != 1 || alive.Attention[0] != "system:plugroot.timer failed on homeserver" {
		t.Fatalf("unexpected alive attention: %+v", alive.Attention)
	}
}

func TestProjectsTidyScriptMovesAsideAndTurnsUnitsOff(t *testing.T) {
	f := ProjectFound{
		Device:   "homeserver",
		Binaries: []string{"/home/s/.local/bin/repo-tidy"},
		Units:    []FoundUnit{{Unit: "user:repo-tidy-sync.timer", Active: "inactive", Enabled: "enabled"}},
	}
	plan, script := projectTidyScript("repo-tidy", f)
	if len(plan) != 2 {
		t.Fatalf("expected 2 plan lines, got %+v", plan)
	}
	if !strings.Contains(script, "systemctl --user disable --now 'repo-tidy-sync.timer'") {
		t.Fatalf("missing disable command: %s", script)
	}
	if !strings.Contains(script, `retired/"'repo-tidy'`) {
		t.Fatalf("missing retired dir: %s", script)
	}
	if strings.Contains(script, "rm ") {
		t.Fatalf("tidy script must not contain rm: %s", script)
	}
}

func TestProjectsProbeScriptRunsAndReportsBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "lmice-probe-test-bin")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := testProjectState("probe-test", "alive").Project
	p.Binaries = []string{"lmice-probe-test-bin"}
	p.Units = nil
	cmd := exec.Command("sh", "-c", projectsProbeScript([]Project{p}))
	cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "bin probe-test ") {
		t.Fatalf("expected binary hit, got %q", string(out))
	}
}

func TestRunProjectsJSONAndTidyPlan(t *testing.T) {
	oldOwn, oldExec, oldDevs := projectsOwn, projectsExec, projectsDevices
	t.Cleanup(func() { projectsOwn, projectsExec, projectsDevices = oldOwn, oldExec, oldDevs })

	projectsOwn = func() (string, string, bool, error) {
		return "/f/projects.toml", "[[project]]\nid = \"oldtool\"\nname = \"Old\"\nrepo = \"oldtool\"\nstatus = \"retired\"\nsummary = \"retired\"\nreplaced_by = \"lmice\"\nbinaries = [\"oldtool\"]\n", true, nil
	}
	projectsDevices = func(string) ([]string, error) { return []string{"box1"}, nil }
	projectsExec = func(_, device, script string, _ time.Duration) (bool, string, string, string) {
		if strings.Contains(script, "find_bin") {
			return true, "bin oldtool /home/u/.local/bin/oldtool\n", "ok", ""
		}
		return true, "moved /home/u/.local/bin/oldtool\n", "ok", ""
	}

	var buf bytes.Buffer
	_, opts, err := cli.Parse([]string{"projects", "-o", "json"})
	if err != nil {
		t.Fatal(err)
	}
	if err := runProjects(opts, &buf); err != nil {
		t.Fatal(err)
	}
	var rep ProjectsReport
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != projectsSchema || rep.Leftovers != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	buf.Reset()
	_, tidyOpts, err := cli.Parse([]string{"projects", "tidy", "-n", "-o", "json"})
	if err != nil {
		t.Fatal(err)
	}
	err = runProjects(tidyOpts, &buf)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("expected ErrPlanned, got %v", err)
	}
	var plan ProjectsTidyReport
	if err := json.Unmarshal(buf.Bytes(), &plan); err != nil {
		t.Fatalf("invalid tidy JSON %q: %v", buf.String(), err)
	}
	if plan.SchemaVersion != projectsTidySchema || plan.Executed || len(plan.Actions) != 1 {
		t.Fatalf("unexpected tidy plan: %+v", plan)
	}
}
