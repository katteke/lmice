package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

// Old program copies in retired/ (retired.go): the rule by what
// a folder holds, the age by when it was moved there, the removal's
// re-checks and refusals, and the clean job's daily run. Every scan runs
// both probes (scans), every removal happens in a temporary home.

// elfFile writes a small file that starts like a Linux program.
func elfFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	mkdir(t, filepath.Dir(path))
	if err := os.WriteFile(path, append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 4096)...), mode); err != nil {
		t.Fatal(err)
	}
}

// symlink makes link point at target. Windows lets an account make one
// only with Developer Mode or as an administrator (ERROR_PRIVILEGE_NOT_HELD,
// 1314); without that the test is skipped, not failed.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	mkdir(t, filepath.Dir(link))
	if err := os.Symlink(target, link); err != nil {
		var errno syscall.Errno
		if runtime.GOOS == "windows" && errors.As(err, &errno) && errno == 1314 {
			t.Skip("this Windows account may not make symbolic links (Developer Mode is off)")
		}
		t.Fatal(err)
	}
}

// retiredEntries are the scan's old program copies, by folder name.
func retiredEntries(r SpaceReport) map[string]SpaceEntry {
	found := map[string]SpaceEntry{}
	for _, e := range r.Entries {
		if e.Kind == "retired" {
			found[filepath.Base(e.Path)] = e
		}
	}
	return found
}

// A folder in retired/ is a program copy only when it holds an ELF
// executable of its own: not a script with an execute bit, not a library
// without one, not a link to a program elsewhere, not a link out of
// retired/, never a handover's copy, and only a folder.
func TestAProgramCopyIsAFolderHoldingAnELFExecutable(t *testing.T) {
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	retired := filepath.Join(dir, retiredRel)
	outside := filepath.Join(dir, "outside")
	elfFile(t, filepath.Join(outside, "bin/prog"), 0o755)

	elfFile(t, filepath.Join(retired, "node-2026-10-22/nvm/v24/bin/node"), 0o755)
	// A link inside a program copy goes with it and is never followed.
	symlink(t, filepath.Join(outside, "bin/prog"), filepath.Join(retired, "node-2026-10-22/nvm/v24/bin/bun"))
	write(t, filepath.Join(retired, "skills-2026-11-01/qa/SKILL.md"), 200)
	script := filepath.Join(retired, "repo-tidy/repo-tidy")
	write(t, script, 900)
	os.Chmod(script, 0o755)
	elfFile(t, filepath.Join(retired, "libs/reflink.node"), 0o644)
	symlink(t, filepath.Join(outside, "bin/prog"), filepath.Join(retired, "linked/prog"))
	symlink(t, outside, filepath.Join(retired, "link-out"))
	elfFile(t, filepath.Join(retired, "handover-werklaptop-20261103-120000/bin/tool"), 0o755)
	elfFile(t, filepath.Join(retired, "loose-binary"), 0o755)

	r := scans(t, false, 14, nowSeconds())
	found := retiredEntries(r)
	e, ok := found["node-2026-10-22"]
	if len(found) != 1 || !ok || e.Path != retiredRel+"/node-2026-10-22" || e.Stale || e.AgeDays != 0 || e.KiB == 0 {
		t.Fatalf("%+v", found)
	}
	// lmice space says why it stays.
	if text := textSpace(r); !strings.Contains(text, "~/"+retiredRel+"/node-2026-10-22  (old program copy, kept until 30 days)") {
		t.Fatalf("%s", text)
	}
}

// The age is when the folder was moved into retired/ (its status-change
// time), not the modification time the program brought with it: a copy
// whose files say 400 days is new. At 30 days it goes, at 29 it stays,
// whatever --older-than says, and the emergency clean never takes one.
func TestAProgramCopyGoesThirtyDaysAfterItWasMoved(t *testing.T) {
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	retired := filepath.Join(dir, retiredRel)
	old := filepath.Join(retired, "old")
	elfFile(t, filepath.Join(old, "bin/prog"), 0o755)
	for _, path := range []string{filepath.Join(old, "bin/prog"), filepath.Join(old, "bin"), old} {
		setOld(t, path, 400)
	}
	// One second later by the status-change clock.
	time.Sleep(1100 * time.Millisecond)
	elfFile(t, filepath.Join(retired, "young/bin/prog"), 0o755)

	now := scans(t, false, 14, nowSeconds())
	found := retiredEntries(now)
	if len(found) != 2 || found["old"].Stale || found["old"].AgeDays != 0 || found["young"].LastUsed <= found["old"].LastUsed {
		t.Fatalf("the modification time counted: %+v", found)
	}
	// Exactly 30 days after the first was moved: it goes, the other (30
	// days less a second) stays.
	at := found["old"].LastUsed + 30*86400
	later := scans(t, false, 14, at)
	if found := retiredEntries(later); !found["old"].Stale || found["young"].Stale || found["young"].AgeDays != 29 {
		t.Fatalf("%+v", found)
	}
	for _, minAge := range []uint64{0, 14} {
		plan, err := planFrom(scans(t, false, minAge, at), minAge, nil)
		if err != nil || len(plan.Planned) != 1 || plan.Planned[0].Path != retiredRel+"/old" || plan.Planned[0].Why != "holds a program, moved there 30 day(s) ago" {
			t.Fatalf("--older-than %d: %+v %v", minAge, plan, err)
		}
		if q := cleanQuestion(plan); !strings.HasPrefix(q, "Remove 1 old program copy (") || !strings.Contains(q, " from ~/"+retiredRel+" on here? Each has been there 30+ days.") {
			t.Fatal(q)
		}
	}
	// A disk short of room does not make an old program copy rebuildable.
	r := emergencyPlan(later, DiskUse{SizeKiB: 100 * gib, FreeKiB: gib}, at)
	if len(r.Planned) != 0 || len(r.Emergency.LeftAlone) != 0 {
		t.Fatalf("%+v", r)
	}
}

// clean.sh takes a copy only as the probe found it, re-checked on the
// device: a program copy moved there 30+ days ago, directly in retired/,
// neither it nor retired/ a link. A link inside goes, what it points to
// stays.
func TestTheRemovalTakesOnlyOldProgramCopiesAndNeverLeavesRetired(t *testing.T) {
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	retired := filepath.Join(dir, retiredRel)
	outside := filepath.Join(dir, "outside")
	elfFile(t, filepath.Join(outside, "bin/prog"), 0o755)
	write(t, filepath.Join(outside, "data.txt"), 10)
	elfFile(t, filepath.Join(retired, "old/bin/prog"), 0o755)
	symlink(t, filepath.Join(outside, "data.txt"), filepath.Join(retired, "old/bin/data"))
	symlink(t, outside, filepath.Join(retired, "old/share"))
	write(t, filepath.Join(retired, "settings/config.toml"), 10)
	symlink(t, outside, filepath.Join(retired, "link-out"))

	// Moved there just now: by the real rule nothing is old enough.
	rel := func(name string) string { return retiredRel + "/" + name }
	if text := cleans(t, rel("old")); !strings.Contains(text, "skipped="+rel("old")+"\n") || !exists(filepath.Join(retired, "old/bin/prog")) {
		t.Fatalf("a copy moved there today went: %s", text)
	}
	// A process working in a copy holds that copy only: one working in
	// the settings copy holds no program copy.
	elfFile(t, filepath.Join(retired, "busy/bin/prog"), 0o755)
	for _, folder := range []string{"busy/bin", "settings"} {
		worker := exec.Command("sleep", "30")
		worker.Dir = filepath.Join(retired, folder)
		if err := worker.Start(); err != nil {
			t.Fatal(err)
		}
		defer worker.Process.Kill()
	}
	// With the 30 days passed (here: none needed), only the program copy
	// goes; the settings copy, the link out and the busy copy stay.
	defer func(days uint64) { retiredDays = days }(retiredDays)
	retiredDays = 0
	text := cleans(t, rel("old"), rel("settings"), rel("link-out"), rel("busy"))
	if !strings.Contains(text, "removed=") || exists(filepath.Join(retired, "old")) || !exists(filepath.Join(retired, "busy/bin/prog")) {
		t.Fatalf("%s", text)
	}
	for _, name := range []string{"settings", "link-out", "busy"} {
		if !strings.Contains(text, "skipped="+rel(name)+"\n") {
			t.Errorf("%s was not skipped: %s", name, text)
		}
	}
	if !exists(filepath.Join(outside, "bin/prog")) || !exists(filepath.Join(outside, "data.txt")) || !exists(filepath.Join(retired, "settings/config.toml")) || !exists(filepath.Join(retired, "link-out")) {
		t.Fatal("something outside the program copy went")
	}
	// Never a path deeper in retired/, outside it or a handover's copy.
	for _, bad := range []string{rel("old/bin"), rel("handover-werklaptop-20261103-120000"), rel(".hidden"), rel(""), ".local/share/linuxmice/state", rel("a/../../../.ssh")} {
		if _, err := cleanScript([]string{bad}, 0); err == nil {
			t.Errorf("%q was not refused", bad)
		}
	}
	// A retired folder that is itself a link is neither read nor emptied.
	other := home(t)
	shellEnv(t, other, true)
	elsewhere := filepath.Join(other, "elsewhere")
	elfFile(t, filepath.Join(elsewhere, "old/bin/prog"), 0o755)
	symlink(t, elsewhere, filepath.Join(other, retiredRel))
	if found := retiredEntries(scans(t, false, 14, nowSeconds())); len(found) != 0 {
		t.Fatalf("%+v", found)
	}
	if text := cleans(t, rel("old")); !strings.Contains(text, "skipped=") || !exists(filepath.Join(elsewhere, "old/bin/prog")) {
		t.Fatalf("%s", text)
	}
}

// The clean job's own run removes the old program copies at most once a
// day: -n only shows them, -y removes them and records each with its size
// in lmice changes, and the next run the same day does nothing.
func TestTheCleanJobRemovesOldProgramCopiesOnceADay(t *testing.T) {
	needsPOSIXShell(t)
	dir := home(t)
	shellEnv(t, dir, true)
	log := filepath.Join(dir, "audit.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", log)
	defer func(days uint64) { retiredDays = days }(retiredDays)
	retiredDays = 0
	retired := filepath.Join(dir, retiredRel)
	elfFile(t, filepath.Join(retired, "cursor-agent-2026-10-26/cursor-agent"), 0o755)
	write(t, filepath.Join(retired, "instructions-2026-11-01/AGENTS.md"), 100)
	here := Machine{ID: "here"}
	at := time.Now()
	stamp := stampPath("retired-clean", "here")

	var out strings.Builder
	if err := retiredDaily(cli.Options{DryRun: true}, &out, here, "here", at); err != nil || !strings.Contains(out.String(), "here: would remove 1 folder(s)") || !strings.Contains(out.String(), "--kind retired -y") || !exists(filepath.Join(retired, "cursor-agent-2026-10-26")) || exists(stamp) || exists(log) {
		t.Fatalf("-n: %v %s", err, out.String())
	}
	out.Reset()
	if err := retiredDaily(cli.Options{Yes: true, JSON: true}, &out, here, "here", at); err != nil || !strings.HasPrefix(out.String(), "here: removed 1 folder(s), freed ") || exists(filepath.Join(retired, "cursor-agent-2026-10-26")) || !exists(filepath.Join(retired, "instructions-2026-11-01/AGENTS.md")) || !exists(stamp) {
		t.Fatalf("-y: %v %s", err, out.String())
	}
	raw, _ := os.ReadFile(log)
	var record changes.Event
	if json.Unmarshal(raw, &record) != nil || record.Action != "clean.retired" || record.Outcome != "success" || record.Details["device"] != "here" ||
		!strings.HasPrefix(record.Details["change"], "Remove 1 old program copy (") || !strings.Contains(record.Details["change"], " Removed: ~/"+retiredRel+"/cursor-agent-2026-10-26 (") {
		t.Fatalf("%s", raw)
	}
	// Later the same day: nothing, even with a new copy there.
	elfFile(t, filepath.Join(retired, "node-2026-11-08/bin/node"), 0o755)
	out.Reset()
	if err := retiredDaily(cli.Options{Yes: true}, &out, here, "here", at.Add(time.Hour)); err != nil || out.String() != "" || !exists(filepath.Join(retired, "node-2026-11-08")) {
		t.Fatalf("the same day: %v %s", err, out.String())
	}
	// A day later it runs again.
	out.Reset()
	if err := retiredDaily(cli.Options{Yes: true}, &out, here, "here", at.Add(25*time.Hour)); err != nil || exists(filepath.Join(retired, "node-2026-11-08")) {
		t.Fatalf("a day later: %v %s", err, out.String())
	}
	// Nothing left: it says so and records nothing.
	out.Reset()
	if err := retiredDaily(cli.Options{Yes: true}, &out, here, "here", at.Add(50*time.Hour)); err != nil || out.String() != "here: no old program copy in ~/"+retiredRel+" for 0+ days.\n" {
		t.Fatalf("nothing left: %v %q", err, out.String())
	}
	if raw, _ := os.ReadFile(log); strings.Count(string(raw), `"action":"clean.retired"`) != 2 {
		t.Fatalf("%s", raw)
	}
}
