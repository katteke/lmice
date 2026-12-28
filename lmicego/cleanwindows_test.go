package main

import (
	"linuxmice/lmicego/internal/fileops"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cleanPC is a profile with two caches and a checkout holding a
// node_modules (with its package.json), a Rust target (with Cargo.toml) and
// a target without one, all last changed days ago.
func cleanPC(t *testing.T) (home, local string) {
	t.Helper()
	home = t.TempDir()
	local = filepath.Join(home, "AppData", "Local")
	old := time.Now().Add(-20 * 24 * time.Hour)
	for _, f := range []string{
		filepath.Join(local, "go-build", "aa", "file"),
		filepath.Join(local, "npm-cache", "_cacache", "x"),
		filepath.Join(home, "dev", "app", "package.json"),
		filepath.Join(home, "dev", "app", "node_modules", "left-pad", "index.js"),
		filepath.Join(home, "dev", "app", "crates", "tool", "Cargo.toml"),
		filepath.Join(home, "dev", "app", "crates", "tool", "target", "debug", "tool.exe"),
		filepath.Join(home, "dev", "app", "notes", "target", "keep.txt"),
	} {
		writeAt(t, f, strings.Repeat("x", 2048))
		_ = os.Chtimes(f, old, old)
	}
	_ = filepath.Walk(home, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() {
			_ = os.Chtimes(p, old, old)
		}
		return nil
	})
	return home, local
}

func TestCleanFindsWindowsCachesAndBuildOutput(t *testing.T) {
	home, local := cleanPC(t)
	got := map[string]SpaceEntry{}
	for _, e := range windowsCleanable(home, local, []string{"~/dev/app"}) {
		got[e.Path] = e
	}
	for path, kind := range map[string]string{
		"AppData/Local/go-build":     "go-cache",
		"AppData/Local/npm-cache":    "npm-cache",
		"dev/app/node_modules":       "node",
		"dev/app/crates/tool/target": "cargo",
	} {
		if e, ok := got[path]; !ok || e.Kind != kind || e.KiB < 2 {
			t.Errorf("%s: %+v (want %s)", path, e, kind)
		}
	}
	if _, ok := got["dev/app/notes/target"]; ok {
		t.Error("a target without its Cargo.toml was found")
	}
	space := judgeSpace("pc1", windowsCleanable(home, local, []string{"~/dev/app"}), nil, nil, nil, 14, uint64(time.Now().Unix()))
	plan, err := planFrom(space, 14, nil)
	if err != nil || len(plan.Planned) != 4 {
		t.Fatalf("plan %v %+v", err, plan.Planned)
	}
}

func TestCleanRemovesOnlyWhatItFindsAndWhatStayedUnused(t *testing.T) {
	home, local := cleanPC(t)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LOCALAPPDATA", local)
	was := packagedHere
	t.Cleanup(func() { packagedHere = was })
	packagedHere = func() string { return "" }
	space := judgeSpace("pc1", windowsCleanable(home, local, []string{"~/dev/app"}), nil, nil, nil, 14, uint64(time.Now().Unix()))
	plan, _ := planFrom(space, 14, nil)
	// Used again after the plan: kept.
	writeAt(t, filepath.Join(home, "dev", "app", "node_modules", "new.js"), "x")
	// Not one clean finds: refused, whatever the plan says.
	plan.Planned = append(plan.Planned, SpaceEntry{Path: "Documents/thesis", Kind: "node"}, SpaceEntry{Path: "../outside", Kind: "node"})
	if err := removeWindows(&plan); err != nil {
		t.Fatal(err)
	}
	if strings.Join(plan.Removed, ",") != "AppData/Local/go-build,AppData/Local/npm-cache,dev/app/crates/tool/target" {
		t.Errorf("removed %v", plan.Removed)
	}
	if strings.Join(plan.Skipped, ",") != "dev/app/node_modules,Documents/thesis,../outside" {
		t.Errorf("skipped %v", plan.Skipped)
	}
	if fileops.IsDir(filepath.Join(local, "go-build")) || !fileops.IsDir(filepath.Join(home, "dev", "app", "node_modules")) || !fileops.IsDir(filepath.Join(home, "dev", "app", "notes", "target")) {
		t.Error("the folders on disk do not match the answer")
	}
}

// Inside a packaged app clean measures as outside: Windows shows the app
// AppData merged, each file once, and allows deletes there.
func TestCleanMeasuresInsideAPackagedApp(t *testing.T) {
	home, local := cleanPC(t)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LOCALAPPDATA", local)
	was := packagedHere
	t.Cleanup(func() { packagedHere = was })
	packagedHere = func() string { return "Agent_abc123" }
	if s := windowsCleanSpace("pc1", 14); s.Status == "error" || s.TotalKiB == 0 {
		t.Errorf("%+v", s)
	}
}

// lmice space on a Windows PC counts clean's rebuildable folders and the
// whole drive, inside a packaged app too, saying so.
func TestSpaceCountsWindowsBuildOutput(t *testing.T) {
	home, local := cleanPC(t)
	writeAt(t, filepath.Join(fakeDrive(t, 100, 60), "Users", "pc", "f"), "x")
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	t.Setenv("LOCALAPPDATA", local)
	was := packagedHere
	t.Cleanup(func() { packagedHere = was })
	packagedHere = func() string { return "" }
	base := SpaceReport{Device: "pc1", Status: "ok", Disk: &DiskUse{UsedKiB: 10, FreeKiB: 90, SizeKiB: 100}}
	r := withWindowsBuildOutput(base, 14)
	if r.TotalKiB == 0 || r.ReclaimableKiB == 0 || r.Disk == nil || !strings.Contains(r.Detail, "rebuildable in 2 folder(s)") {
		t.Errorf("not counted: %+v", r)
	}
	packagedHere = func() string { return "Agent_abc123" }
	r = withWindowsBuildOutput(base, 14)
	if r.TotalKiB == 0 || r.Whole == nil || r.Whole.Packaged != "Agent_abc123" || strings.Contains(r.Detail, "not measured") || !strings.Contains(r.Detail, "read inside the packaged app Agent_abc123") {
		t.Errorf("packaged: %+v", r)
	}
	if kept := readDiskTrend(); kept.TreeAt == 0 {
		t.Error("lmice space kept no measurement of the drive for the trend")
	}
}
