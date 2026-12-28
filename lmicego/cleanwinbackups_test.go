package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Clean takes a settings file's old copies and nothing else: not a recent
// one, not a file's newest, not one whose file is gone or empty, not a
// vault's or the fleet folder's.
func TestCleanTakesOnlyOldSettingsBackups(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "linuxmice")
	now := time.Now()
	day := func(ago int) string { return now.AddDate(0, 0, -ago).Format("2006-01-02") }
	put := func(name, text string, ago int) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(name))
		writeAt(t, path, text)
		at := now.AddDate(0, 0, -ago)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	put("lmice.toml", "x", 0)
	put("lmice.toml.bak-"+day(40), "x", 40)
	put("lmice.toml.bak-"+day(40)+"-2", "x", 40)
	put("lmice.toml.bak-"+day(3), "x", 60) // made 3 days ago of an older file
	put("lmice.toml.bak-"+day(1), "x", 1)
	put("reach.toml", "x", 0)
	put("reach.toml.bak-"+now.AddDate(0, 0, -50).Format("20060102-150405"), "x", 50) // its newest
	put("gone.toml.bak-"+day(40), "x", 40)
	put("gone.toml.bak-"+day(30), "x", 30)
	put("empty.toml", "", 0)
	put("empty.toml.bak-"+day(40), "x", 40)
	put("empty.toml.bak-"+day(30), "x", 30)
	put("notes.bak-old", "x", 90)
	put("vault/work/key.age", "x", 0)
	put("vault/work/key.age.bak-"+day(40), "x", 40)
	put("vault/work/key.age.bak-"+day(30), "x", 30)
	put("fleet/a.toml", "x", 0)
	put("fleet/a.toml.bak-"+day(40), "x", 40)
	put("fleet/a.toml.bak-"+day(30), "x", 30)

	want := []string{".config/linuxmice/lmice.toml.bak-" + day(40), ".config/linuxmice/lmice.toml.bak-" + day(40) + "-2"}
	// --older-than 0 takes no more.
	plan, err := planFrom(judgeSpace("pc1", windowsCleanable(home, "", nil), nil, nil, nil, 0, uint64(now.Unix())), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range plan.Planned {
		got = append(got, e.Path)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("planned %v, want %v", got, want)
	}

	// The file it is a copy of goes after the plan: its copies stay.
	if err := os.Rename(filepath.Join(dir, "lmice.toml"), filepath.Join(dir, "away")); err != nil {
		t.Fatal(err)
	}
	kept := plan
	removeWindowsFolders(&kept, home, "")
	if len(kept.Removed) != 0 || len(kept.Skipped) != 2 {
		t.Fatalf("the file gone: removed %v, skipped %v", kept.Removed, kept.Skipped)
	}
	if err := os.Rename(filepath.Join(dir, "away"), filepath.Join(dir, "lmice.toml")); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadDir(dir)
	removeWindowsFolders(&plan, home, "")
	after, _ := os.ReadDir(dir)
	if len(plan.Removed) != 2 || len(plan.Failed) != 0 || len(before)-len(after) != 2 {
		t.Fatalf("removed %v, failed %v, %d files before and %d after", plan.Removed, plan.Failed, len(before), len(after))
	}
}
