package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestJunkAnswerIsCheckedBeforeItIsUsed(t *testing.T) {
	j := newJunk()
	if err := j.Take("w", `{"schema_version":"t.other.v1","junk":[]}`); err == nil {
		t.Fatal("accepted wrong schema_version")
	}
	if err := j.Take("w", "not json"); err == nil {
		t.Fatal("accepted non-json")
	}
	if err := j.Take("w", ""); err == nil {
		t.Fatal("accepted empty")
	}
	for _, bad := range []string{"../x", "/etc", "a//b", "a/./b", "a/..", ""} {
		said := `{"schema_version":"t.classify.v1","junk":[{"path":"` + bad + `","rule":"r"}]}`
		if err := j.Take("w", said); err == nil {
			t.Errorf("accepted bad path %q", bad)
		}
	}
	// A good folder before a bad entry leaves nothing behind.
	if err := j.Take("w", `{"schema_version":"t.classify.v1","junk":[{"path":"a","rule":"r","dir":true},{"path":"../x","rule":"r"}]}`); err == nil {
		t.Fatal("accepted partial bad entry")
	}
	if len(j.Judged) != 0 || len(j.Paths) != 0 || len(j.Dirs) != 0 {
		t.Fatalf("partial state leaked: %+v", j)
	}
	// The home folder is never junk, whatever is asked.
	if err := j.Take("", `{"schema_version":"t.classify.v1","junk":[{"path":".","rule":"r","dir":true}]}`); err == nil {
		t.Fatal("accepted whole home folder as junk")
	}
	if err := j.Take("w", `{"schema_version":"t.classify.v1","junk":[{"path":".","rule":"r"}]}`); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !j.LeftOut("w", "w") || j.LeftOut("v", "w") {
		t.Fatalf("LeftOut wrong: %+v", j)
	}
}

func TestJunkFoldersUnderJudgedPath(t *testing.T) {
	j := newJunk()
	if err := j.Take("w", `{"schema_version":"t.classify.v1","junk":[
		{"path":"app/node_modules","rule":"r","dir":true},
		{"path":"x.log","rule":"r"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := j.Take("", `{"schema_version":"t.classify.v1","junk":[{"path":"wx/dist","rule":"r","dir":true}]}`); err != nil {
		t.Fatal(err)
	}
	under := j.FoldersUnder("w")
	if !slices.Equal(under, []string{"w/app/node_modules"}) {
		t.Fatalf("under w: %v", under)
	}
	if got := j.FoldersUnder(""); len(got) != 2 {
		t.Fatalf("under home: %v", got)
	}
	if got := j.FoldersUnder("v"); len(got) != 0 {
		t.Fatalf("under v: %v", got)
	}
}

func TestJunkByLine(t *testing.T) {
	j := newJunk()
	if !strings.HasPrefix(j.ByLine(), "lmice's own list (no integration") {
		t.Fatalf("no provider: %s", j.ByLine())
	}
	j.By = "tool"
	if j.ByLine() != "tool" {
		t.Fatalf("all judged: %s", j.ByLine())
	}
	j.Unjudged = append(j.Unjudged, junkUnjudged{Rel: "a", Why: "too old"}, junkUnjudged{Rel: "b", Why: "too old"})
	if got := j.ByLine(); got != "lmice's own list (tool could not judge ~/a, ~/b: too old)" {
		t.Fatalf("none judged: %s", got)
	}
	j.Judged["c"] = true
	if got := j.ByLine(); got != "tool, and lmice's own list where it could not (~/a, ~/b: too old)" {
		t.Fatalf("some judged: %s", got)
	}
}

func TestJunkHereRunsFakeProvider(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake tool")
	}
	home := t.TempDir()
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeTool := filepath.Join(home, "fake-junk")
	script := "#!/bin/sh\necho '{\"schema_version\":\"test.classify.v1\",\"junk\":[{\"path\":\"target\",\"rule\":\"rust\",\"dir\":true}]}'\n"
	if err := os.WriteFile(fakeTool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_JUNK_TOOL", fakeTool)

	oldProducts := bridgeProducts
	t.Cleanup(func() { bridgeProducts = oldProducts })
	bridgeProducts = func() []bridgeProduct {
		return []bridgeProduct{{
			ID:       "fakejunk",
			Name:     "FakeJunk",
			Provides: []string{junkCapability},
			Bridge: bridgeSpec{
				Command: "fake-junk",
				Off:     "junk classification",
				Install: "install fakejunk",
				Update:  "update fakejunk",
				Setup:   "setup fakejunk",
				Capabilities: map[string][]string{
					junkCapability: {"classify"},
				},
			},
		}}
	}

	j := junkHere(home, []string{"work", "missing"}, 1<<20, 5*time.Second)
	if j.By != "FakeJunk" {
		t.Fatalf("by: %q", j.By)
	}
	if !j.LeftOut("work", "work/target") {
		t.Fatalf("expected work/target to be left out: %+v", j)
	}
	if !slices.Equal(j.FoldersUnder("work"), []string{"work/target"}) {
		t.Fatalf("folders: %v", j.FoldersUnder("work"))
	}

	// Empty LMICE_JUNK_TOOL means absent.
	t.Setenv("LMICE_JUNK_TOOL", "")
	jAbsent := junkHere(home, []string{"work"}, 1<<20, 5*time.Second)
	if jAbsent.Absent == "" || !strings.Contains(jAbsent.ByLine(), "FakeJunk is not installed") {
		t.Fatalf("expected absent message: %+v (%s)", jAbsent, jAbsent.ByLine())
	}
}
