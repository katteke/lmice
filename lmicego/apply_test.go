package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// applyStandIns is a home of its own with lmice.toml in it, and stand-ins
// for the commands lmice apply reuses: [setup]'s plans what *setupPlan
// holds, [skills]'s nothing; runs counts each run.
type applyStandIns struct {
	home      string
	setupPlan *[]string
	runs      map[string]int
}

const applyTestToml = `# lmice.toml of a test
[setup]
device = "pc1"
packages = ["Git.Git"]

[skills]
collections = ["~/skills"]

[vault]
vaults = ["work"]

[https]
sites = ["box.example"]
`

func applyHome(t *testing.T, text string) applyStandIns {
	t.Helper()
	asRead(t)
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LMICE_FLEET", filepath.Join(home, ".config", "linuxmice", "fleet"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	if text != "" {
		writeAt(t, filepath.Join(home, ".config", "linuxmice", "lmice.toml"), text)
	}
	s := applyStandIns{home: home, setupPlan: &[]string{"install program GoLang.Go (winget)"}, runs: map[string]int{}}
	old := applyAppliers
	t.Cleanup(func() { applyAppliers = old })
	applyAppliers = func() map[string]applier {
		return map[string]applier{
			"setup": {command: "lmice setup apply", plan: func() ([]string, error) { return *s.setupPlan, nil },
				run: func(out io.Writer) error { s.runs["setup"]++; io.WriteString(out, "installed GoLang.Go"); return nil }},
			"skills": {command: "lmice agents setup", plan: func() ([]string, error) { return nil, nil },
				run: func(io.Writer) error { s.runs["skills"]++; return nil }},
		}
	}
	return s
}

func applyJSON(t *testing.T, args ...string) (ApplyReport, error) {
	t.Helper()
	asRead(t)
	var out bytes.Buffer
	err := run(append(args, "-o", "json"), &out)
	var r ApplyReport
	if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
		t.Fatalf("%v: %v\n%s", err, jerr, out.String())
	}
	return r, err
}

func partStep(r ApplyReport, part string) ApplyStep {
	for _, s := range r.Steps {
		if s.Part == part {
			return s
		}
	}
	return ApplyStep{}
}

func generationFiles(t *testing.T, home string) []string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(generationsDir(home), "*"))
	return files
}

// The plans of the commands that apply each part are one plan; a part read
// where it is used and a part nothing applies yet are named; without -y it
// stops with exit 3, and -n changes nothing and writes no generation.
func TestApplyMergesThePlansAndAsksFirst(t *testing.T) {
	s := applyHome(t, applyTestToml)
	r, err := applyJSON(t, "apply")
	if cli.ExitCode(err) != 3 {
		t.Fatalf("exit %d: %v", cli.ExitCode(err), err)
	}
	if r.Schema != applySchema || !r.Exists || len(r.SHA256) != 64 || r.Executed {
		t.Fatalf("%+v", r)
	}
	if st := partStep(r, "setup"); st.Status != "change" || st.Command != "lmice setup apply" || len(st.Changes) != 1 {
		t.Errorf("setup: %+v", st)
	}
	if st := partStep(r, "skills"); st.Status != "ok" {
		t.Errorf("skills: %+v", st)
	}
	if st := partStep(r, "vault"); st.Status != "read" {
		t.Errorf("vault: %+v", st)
	}
	if st := partStep(r, "https"); st.Status != "not-applied" || !strings.Contains(st.Why, "not applied yet") {
		t.Errorf("a part without an applier is not named: %+v", st)
	}
	if _, err := applyJSON(t, "apply", "-n"); cli.ExitCode(err) != 0 {
		t.Fatalf("-n: %v", err)
	}
	if len(s.runs) != 0 || len(generationFiles(t, s.home)) != 0 {
		t.Fatalf("a plan changed something: runs %v, generations %v", s.runs, generationFiles(t, s.home))
	}
}

// -y runs each command that has something to change, writes a generation
// (the file byte for byte, its record) and records the change; a run with
// nothing to change writes none.
func TestApplyWritesAGenerationAndListsIt(t *testing.T) {
	s := applyHome(t, applyTestToml)
	r, err := applyJSON(t, "apply", "-y")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Executed || r.Generation != 1 || s.runs["setup"] != 1 || s.runs["skills"] != 0 {
		t.Fatalf("%+v runs %v", r, s.runs)
	}
	if st := partStep(r, "setup"); st.Status != "applied" || st.Output != "installed GoLang.Go" {
		t.Errorf("%+v", st)
	}
	kept, _ := os.ReadFile(filepath.Join(generationsDir(s.home), "1.toml"))
	if string(kept) != applyTestToml {
		t.Fatalf("generation 1 is not the file applied:\n%s", kept)
	}
	if log, _ := os.ReadFile(filepath.Join(s.home, "changes.jsonl")); !strings.Contains(string(log), `"apply"`) {
		t.Errorf("not in the change log:\n%s", log)
	}
	*s.setupPlan = nil
	r, err = applyJSON(t, "apply", "-y")
	if err != nil || r.Generation != 0 || !strings.Contains(r.Detail, "nothing to apply") {
		t.Fatalf("%v %+v", err, r)
	}
	var out bytes.Buffer
	if err := run([]string{"apply", "--list", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var l ApplyList
	if err := json.Unmarshal(out.Bytes(), &l); err != nil {
		t.Fatal(err)
	}
	if l.Schema != applyListSchema || l.Current != 1 || len(l.Generations) != 1 || l.Generations[0].Exit != 0 || l.Generations[0].Parts[0].Part != "setup" || l.Generations[0].SHA256 != r.SHA256 {
		t.Fatalf("%+v", l)
	}
}

// --rollback puts the generation before back, the current file kept as
// .bak-DATE, applies it, and names what a later generation added that stays.
func TestApplyRollbackPutsTheFileBackAndKeepsTheCurrent(t *testing.T) {
	s := applyHome(t, applyTestToml)
	if _, err := applyJSON(t, "apply", "-y"); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(applyTestToml, `"Git.Git"`, `"Git.Git", "GoLang.Go"`, 1)
	file := filepath.Join(s.home, ".config", "linuxmice", "lmice.toml")
	writeAt(t, file, changed)
	if _, err := applyJSON(t, "apply", "-y"); err != nil {
		t.Fatal(err)
	}
	r, err := applyJSON(t, "apply", "--rollback", "-n")
	if cli.ExitCode(err) != 0 || r.Rollback == nil || r.Rollback.To != 1 || strings.Join(r.Rollback.Differs, ",") != "setup" || len(r.Rollback.Stays) != 1 {
		t.Fatalf("%v %+v", err, r.Rollback)
	}
	if now, _ := os.ReadFile(file); string(now) != changed {
		t.Fatal("-n put the file back")
	}
	if _, err := applyJSON(t, "apply", "--rollback"); cli.ExitCode(err) != 3 {
		t.Fatalf("exit %d without -y", cli.ExitCode(err))
	}
	r, err = applyJSON(t, "apply", "--rollback", "-y")
	if err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(file); string(now) != applyTestToml {
		t.Fatalf("not put back:\n%s", now)
	}
	if kept, _ := os.ReadFile(r.Rollback.Kept); r.Rollback.Kept == "" || string(kept) != changed {
		t.Fatalf("the current one is not kept: %q", r.Rollback.Kept)
	}
	gens, _ := readGenerations(s.home)
	if len(gens) != 3 || gens[2].RollbackOf != 1 || gens[2].SHA256 != gens[0].SHA256 {
		t.Fatalf("%+v", gens)
	}
	if err := run([]string{"apply", "--rollback", "9", "-n"}, io.Discard); cli.ExitCode(err) != 2 {
		t.Fatalf("a generation that is not there: exit %d", cli.ExitCode(err))
	}
}

// No lmice.toml, nothing to apply and no Attention item; another device is
// refused, as no command apply runs reaches one.
func TestApplyWithoutLmiceTomlAndOnAnotherDevice(t *testing.T) {
	applyHome(t, "")
	r, err := applyJSON(t, "apply", "-y")
	if err != nil || r.Exists || len(r.Steps) != 0 {
		t.Fatalf("%v %+v", err, r)
	}
	raw, _ := json.Marshal(r)
	if items, _, err := applyDriftItems(raw); err != nil || len(items) != 0 {
		t.Fatalf("%v %+v", err, items)
	}
	if err := run([]string{"apply", "-d", "other-box", "-n"}, io.Discard); cli.ExitCode(err) != 2 {
		t.Fatalf("another device: exit %d", cli.ExitCode(err))
	}
}

// Attention names a machine that differs from lmice.toml, its fix lmice
// apply -n; a plan with no change is no item.
func TestAttentionNamesDriftFromLmiceToml(t *testing.T) {
	applyHome(t, applyTestToml)
	var out bytes.Buffer
	if err := run([]string{"apply", "-n", "-o", "json"}, &out); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	items, detail, err := applyDriftItems(out.Bytes())
	if err != nil || len(items) != 1 || detail != "1 part(s) of lmice.toml differ here" {
		t.Fatalf("%v %q %+v", err, detail, items)
	}
	if it := items[0]; it.Severity != "info" || !strings.Contains(it.Title, "differs from lmice.toml: setup (1)") || !strings.Contains(it.Fix, "lmice apply -n") {
		t.Fatalf("%+v", it)
	}
	ok, _ := json.Marshal(ApplyReport{Exists: true, Steps: []ApplyStep{{Part: "setup", Status: "ok"}}})
	if items, _, _ := applyDriftItems(ok); len(items) != 0 {
		t.Fatalf("%+v", items)
	}
}

// A plan that cannot be read is said, with exit 1, never taken for "matches".
func TestApplySaysAPlanItCouldNotRead(t *testing.T) {
	applyHome(t, applyTestToml)
	applyAppliers = func() map[string]applier {
		return map[string]applier{"setup": {command: "lmice setup apply", plan: func() ([]string, error) { return nil, errors.New("winget export: no answer") }}}
	}
	r, err := applyJSON(t, "apply", "-n")
	if cli.ExitCode(err) != 1 || partStep(r, "setup").Status != "error" {
		t.Fatalf("exit %d %+v", cli.ExitCode(err), r)
	}
}

// The skills settings' without leaves agents setup's kinds out, as
// --without does; a kind that is none is refused.
func TestSkillsSettingsWithout(t *testing.T) {
	got, err := skillsWithout("collections = [\"~/s\"]\nwithout = [\"hook\"] # the checkouts check their own pushes\n")
	if err != nil || !got["hook"] || !got["push-check"] || !got["setting"] || got["skill"] {
		t.Fatalf("%v %v", err, got)
	}
	if got, err := skillsWithout("collections = []\n"); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", err, got)
	}
	if _, err := skillsWithout("without = [\"hooks\"]\n"); err == nil {
		t.Fatal("an unknown kind was taken")
	}
}

// lmice.exe and lmice on a Mac have lmice apply (their command lists).
func TestApplyIsLmiceExesAndAMacs(t *testing.T) {
	asWindows(t, "")
	applyHome(t, applyTestToml)
	if _, err := applyJSON(t, "apply", "-n"); cli.ExitCode(err) != 0 {
		t.Fatalf("exit %d: %v", cli.ExitCode(err), err)
	}
	if !slices.Contains(macCommands, "apply") {
		t.Fatal("lmice on a Mac has no apply")
	}
}
