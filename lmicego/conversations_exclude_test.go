package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The integration's own made-up history (fluttAIrbar's test fixture): a
// Claude project and a Codex session of a work project and of an own one,
// and the history files naming both.
const (
	workID      = "11111111-2222-3333-4444-555555555555"
	ownID       = "66666666-7777-8888-9999-000000000000"
	workSession = ".codex/sessions/2026/11/01/rollout-2026-11-01T10-00-00-" + workID + ".jsonl"
	ownSession  = ".codex/sessions/2026/11/01/rollout-2026-11-01T11-00-00-" + ownID + ".jsonl"
)

func writeExcludeHistory(t *testing.T, home string) {
	t.Helper()
	writeHistory(t, home, map[string]string{
		".claude/projects/-home-u-Documents-acme-app/c1.jsonl":             `{"text":"work words"}` + "\n",
		".claude/projects/-home-u-Documents-acme-app/c1/subagents/a.jsonl": `{"text":"work words of a subagent"}` + "\n",
		".claude/projects/-home-u-own/c2.jsonl":                            `{"text":"own words"}` + "\n",
		".claude/history.jsonl": `{"display":"work prompt","project":"/home/u/Documents/acme-app"}` + "\n" +
			`{"display":"own prompt","project":"/home/u/own"}` + "\n",
		workSession: `{"type":"session_meta","payload":{"id":"` + workID + `","instructions":"say \"cwd\":\"/elsewhere\"","cwd":"/home/u/Documents/acme-app"}}` + "\n" +
			`{"type":"message","text":"work words"}` + "\n",
		ownSession: `{"type":"session_meta","payload":{"id":"` + ownID + `","cwd":"/home/u/own"}}` + "\n",
		".codex/history.jsonl": `{"session_id":"` + workID + `","ts":1,"text":"work prompt"}` + "\n" +
			`{"session_id":"` + ownID + `","ts":2,"text":"own prompt"}` + "\n",
		".codex/session_index.jsonl": `{"id":"` + workID + `","thread_name":"work thread"}` + "\n" +
			`{"id":"` + ownID + `","thread_name":"own thread"}` + "\n",
	})
}

func excludeHome(t *testing.T) (home, folder string) {
	t.Helper()
	home = t.TempDir()
	writeExcludeHistory(t, home)
	return home, filepath.Join(home, "Backups", "conversations", "testbox")
}

func packExcluding(t *testing.T, home, folder string, exclude ...string) PackReport {
	t.Helper()
	r, err := packConversations(home, folder, "testbox", exclude)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Failed) > 0 {
		t.Fatalf("failed: %v", r.Failed)
	}
	return r
}

// The settings and --exclude name parts of a path; `/` alone would leave
// out everything and is refused.
func TestExcludeEntriesNamePartsOfAPath(t *testing.T) {
	if merged := unique([]string{"/Documents/acme", "acme-intern", "/Documents/acme", "x1", "acme-intern"}); !reflect.DeepEqual(merged, []string{"/Documents/acme", "acme-intern", "x1"}) {
		t.Fatalf("merged: %v", merged)
	}
	if got, err := packExclude([]string{"--exclude", "acme", "--exclude", "-Documents-x"}); err != nil || !reflect.DeepEqual(got, []string{"acme", "-Documents-x"}) {
		t.Fatalf("--exclude: %v %v", got, err)
	}
	for _, words := range [][]string{{"--exclude", "//"}, {"--exclude"}, {"extra"}, {"--exclude", "a", "b"}, {"--exclude=acme"}} {
		if _, err := packExclude(words); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", words, err)
		}
	}
}

// Paths are compared as Claude Code spells a project's folder: `/ . _ -`
// and any other character alike, one `-` per UTF-16 code unit, case
// ignored.
func TestPathsAreComparedAsClaudeSpellsThem(t *testing.T) {
	if got := claudeName("/home/u/Documents/acme.app_x"); got != "-home-u-Documents-acme-app-x" {
		t.Errorf("%q", got)
	}
	if got := claudeName("é😀a1"); got != "---a1" {
		t.Errorf("%q", got)
	}
	l := newLeftOut([]string{"ACME_App", "/own/"})
	for path, want := range map[string]string{
		"/home/u/documents/acme-app": "ACME_App",
		"-home-u-acme-app-2":         "ACME_App",
		"/home/u/acme.app":           "ACME_App",
		"/home/u/acmeapp":            "",
		"/home/u/own/x":              "/own/",
		"-home-u-own":                "",
	} {
		if got, _ := l.matchOf(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	// A history line is read as the integration reads a record.
	l = newLeftOut([]string{"acme"})
	l.codexIDs[workID] = true
	for line, want := range map[string]bool{
		`{"project":"/home/u/acme"}`:                              true,
		`{"project":"/home/u/acme"}` + "\r":                       true,
		`{"Project":"/home/u/acme"}`:                              false,
		`{"project":["/home/u/acme"]}`:                            false,
		`{"project":"/home/u/own","session_id":"` + workID + `"}`: true,
		`{"id":"` + strings.ToUpper(workID) + `"}`:                true,
		`{"id":"` + ownID + `"}`:                                  false,
		`[{"project":"/home/u/acme"}]`:                            false,
		`not json, says acme`:                                     false,
		"{\"project\":\"/home/u/acme\xff\"}":                      false,
		``:                                                        false,
	} {
		if got := l.dropsLine(io.NewSectionReader(strings.NewReader(line), 0, int64(len(line)))); got != want {
			t.Errorf("%q: %v, want %v", line, got, want)
		}
	}
}

// A Claude project is never packed, nor its history lines.
func TestAnExcludedClaudeProjectIsNeverPackedNorItsHistoryLines(t *testing.T) {
	needsPOSIXShell(t)
	home, folder := excludeHome(t)
	before := snapshot(t, filepath.Join(home, ".claude"))
	r := packExcluding(t, home, folder, "/Documents/acme")
	if exists(filepath.Join(folder, "claude/projects/-home-u-Documents-acme-app")) {
		t.Error("the work project was packed")
	}
	if !regularFile(filepath.Join(folder, "claude/projects/-home-u-own/c2.jsonl.gz")) {
		t.Error("the own project was not packed")
	}
	history := gunzip(t, filepath.Join(folder, "claude/history.jsonl.gz"))
	if !strings.Contains(history, "own prompt") || strings.Contains(history, "work prompt") {
		t.Errorf("history: %q", history)
	}
	if !slices.Contains(r.ExcludedPaths, "claude/projects/-home-u-Documents-acme-app/") || !reflect.DeepEqual(r.Exclude, []string{"/Documents/acme"}) {
		t.Errorf("%+v", r)
	}
	// The originals stay as they were.
	if after := snapshot(t, filepath.Join(home, ".claude")); !equalMaps(before, after) {
		t.Error("the history changed")
	}
}

// A Codex session is left out by the folder it ran in, and its lines in
// Codex's history and index go with it.
func TestACodexSessionIsLeftOutByTheFolderItRanIn(t *testing.T) {
	home, folder := excludeHome(t)
	r := packExcluding(t, home, folder, "acme-app")
	copies := filepath.Join(folder, "codex/sessions/2026/11/01")
	if exists(filepath.Join(copies, "rollout-2026-11-01T10-00-00-"+workID+".jsonl.gz")) {
		t.Error("the work session was packed")
	}
	if !regularFile(filepath.Join(copies, "rollout-2026-11-01T11-00-00-"+ownID+".jsonl.gz")) {
		t.Error("the own session was not packed")
	}
	for _, name := range []string{"history", "session_index"} {
		text := gunzip(t, filepath.Join(folder, "codex", name+".jsonl.gz"))
		if !strings.Contains(text, "own") || strings.Contains(text, "work") {
			t.Errorf("%s: %q", name, text)
		}
	}
	// Claude's history line, Codex's history line and its index line.
	if r.HistoryLinesLeftOut != 3 {
		t.Errorf("history lines left out: %d", r.HistoryLinesLeftOut)
	}
	if got := sessionCwd(filepath.Join(home, workSession)); got != "/home/u/Documents/acme-app" {
		t.Errorf("cwd: %q", got)
	}
	if !strings.Contains(textPack(r), "left out: 3 history lines of those projects") {
		t.Errorf("text: %s", textPack(r))
	}
	// Sessions counts what is packed, as the integration's.
	if r.Sessions != 5 {
		t.Errorf("sessions: %d", r.Sessions)
	}
}

// A copy made before the entry stays, is not packed again, and is named so
// the copy leaves it where it is; also once its session is gone here.
func TestACopyMadeBeforeStaysAndIsNamedToStay(t *testing.T) {
	home, folder := excludeHome(t)
	packExcluding(t, home, folder)
	copy := filepath.Join(folder, strings.TrimPrefix(workSession, ".")+".gz")
	if !regularFile(copy) {
		t.Fatal("no earlier copy")
	}
	f, err := os.OpenFile(filepath.Join(home, workSession), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"text":"later work"}` + "\n")
	f.Close()
	r := packExcluding(t, home, folder, "/Documents/acme")
	if !regularFile(copy) || strings.Contains(gunzip(t, copy), "later work") {
		t.Fatal("the earlier copy was removed or packed again")
	}
	named := strings.TrimPrefix(workSession, ".") + ".gz"
	if !slices.Contains(r.ExcludedPaths, named) {
		t.Fatalf("not named: %v", r.ExcludedPaths)
	}
	// Its session gone here, the copy itself says where it ran.
	if err := os.Remove(filepath.Join(home, workSession)); err != nil {
		t.Fatal(err)
	}
	if r := packExcluding(t, home, folder, "/Documents/acme"); !slices.Contains(r.ExcludedPaths, named) {
		t.Fatalf("not named once gone: %v", r.ExcludedPaths)
	}
}

// A Codex session names its folder, also in older forms, across two reads
// and through gzip.
func TestACodexSessionNamesItsFolderAlsoInOlderForms(t *testing.T) {
	dir := t.TempDir()
	cwdOf := func(text string, zipped bool) string {
		path := filepath.Join(dir, "cwd-test.jsonl")
		raw := []byte(text)
		if zipped {
			path += ".gz"
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			z.Write(raw)
			z.Close()
			raw = b.Bytes()
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return sessionCwd(path)
	}
	// Before session_meta named it: the environment context.
	if got := cwdOf(`{"type":"message","content":[{"text":"<environment_context>\n  <cwd>/home/u/old\\acme</cwd>\n</environment_context>"}]}`+"\n", false); got != `/home/u/old\acme` {
		t.Errorf("environment context: %q", got)
	}
	// The key cut by the end of the first read, and through gzip.
	head := `{"payload":{"instructions":"`
	far := head + strings.Repeat("x", 65536-3-len(head)-2) + `","cwd":"/home/u/far"}}` + "\n"
	if got := cwdOf(far, false); got != "/home/u/far" {
		t.Errorf("cut: %q", got)
	}
	if got := cwdOf(far, true); got != "/home/u/far" {
		t.Errorf("gzip: %q", got)
	}
	// The name itself across two reads.
	long := head + strings.Repeat("x", 65536-20) + `","cwd":"/home/u/` + strings.Repeat("n", 100) + `"}}` + "\n"
	if got := cwdOf(long, false); got != "/home/u/"+strings.Repeat("n", 100) {
		t.Errorf("name across reads: %q", got)
	}
	for _, none := range []string{`{"type":"message","text":"no folder"}` + "\n", `{"cwd":""}`, "{\"cwd\":\"/a\xff\"}", `{"cwd":"/a\q"}`, ""} {
		if got := cwdOf(none, false); got != "" {
			t.Errorf("%q: %q", none, got)
		}
	}
	if got := sessionCwd(filepath.Join(dir, "missing.jsonl")); got != "" {
		t.Errorf("missing: %q", got)
	}
}

// With an empty list nothing is left out, and the report says so.
func TestNothingIsLeftOutWithAnEmptyList(t *testing.T) {
	home, folder := excludeHome(t)
	r := packExcluding(t, home, folder)
	if len(r.Exclude) != 0 || len(r.Excluded) != 0 || len(r.ExcludedPaths) != 0 || r.HistoryLinesLeftOut != 0 {
		t.Errorf("%+v", r)
	}
	if !regularFile(filepath.Join(folder, "claude/projects/-home-u-Documents-acme-app/c1.jsonl.gz")) {
		t.Error("the work project was not packed")
	}
	if !strings.Contains(gunzip(t, filepath.Join(folder, "codex/history.jsonl.gz")), "work prompt") {
		t.Error("a history line was left out")
	}
	// Empty lists, never null: the copy reads them as lists.
	raw, _ := json.Marshal(r)
	for _, field := range []string{`"exclude":[]`, `"excluded":[]`, `"excluded_paths":[]`, `"history_lines_left_out":0`} {
		if !bytes.Contains(raw, []byte(field)) {
			t.Errorf("no %s in %s", field, raw)
		}
	}
	// Unchanged history files are not packed again without a list.
	if r := packExcluding(t, home, folder); r.Packed != 0 {
		t.Errorf("packed again: %+v", r)
	}
}

// Each entry counts the projects and sessions it leaves out: the Claude
// project and the Codex session are one project (two Claude transcripts
// and one Codex session); case does not matter; an entry that names
// nothing counts 0.
func TestEachEntryCountsWhatItLeavesOut(t *testing.T) {
	home, folder := excludeHome(t)
	r := packExcluding(t, home, folder, "/documents/ACME", "nothing-here")
	want := []ExcludedEntry{{"/documents/ACME", 1, 3}, {"nothing-here", 0, 0}}
	if !reflect.DeepEqual(r.Excluded, want) {
		t.Fatalf("%+v", r.Excluded)
	}
	if !strings.Contains(textPack(r), `left out: 1 project (3 sessions) whose path contains "/documents/ACME" (exclude)`) ||
		!strings.Contains(textPack(r), `left out: 0 projects (0 sessions) whose path contains "nothing-here" (exclude)`) {
		t.Errorf("text: %s", textPack(r))
	}
	// A history file is written again at each pack with a list.
	if r := packExcluding(t, home, folder, "/documents/ACME"); r.Packed != 3 || r.HistoryLinesLeftOut != 3 {
		t.Errorf("second: %+v", r)
	}
}

// A project left out is not opened: an unreadable file in it fails nothing.
func TestAProjectLeftOutIsNotOpened(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	home, folder := excludeHome(t)
	shut := filepath.Join(home, ".claude/projects/-home-u-Documents-acme-app/c1.jsonl")
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shut, 0o600) })
	if r, _ := packConversations(home, folder, "testbox", []string{"acme"}); len(r.Failed) != 0 {
		t.Fatalf("opened: %v", r.Failed)
	}
}

// lmice's own: a copy kept aside when its file shrank (NAME.bak-STAMP)
// holds what its file held, so one of a session left out, and one of a
// history file (lines from before the list), stay where they are too.
func TestKeptCopiesOfWhatIsLeftOutStay(t *testing.T) {
	home, folder := excludeHome(t)
	packExcluding(t, home, folder)
	work := strings.TrimPrefix(workSession, ".") + ".gz"
	own := strings.TrimPrefix(ownSession, ".") + ".gz"
	kept := []string{work + ".bak-20261101-101010", own + ".bak-20261101-101010", "codex/history.jsonl.gz.bak-20261101-101010-2", "claude/history.jsonl.gz.bak-20261101-101010", "codex/session_index.jsonl.gz.bak-20261101-101010"}
	for _, k := range kept {
		raw, _ := os.ReadFile(filepath.Join(folder, strings.Split(k, ".bak-")[0]))
		if err := os.WriteFile(filepath.Join(folder, k), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := packExcluding(t, home, folder, "acme")
	for _, k := range kept {
		if want := k != kept[1]; slices.Contains(r.ExcludedPaths, k) != want {
			t.Errorf("%s named: %v, want %v (%v)", k, !want, want, r.ExcludedPaths)
		}
	}
	if r := packExcluding(t, home, folder); len(r.ExcludedPaths) != 0 {
		t.Errorf("without a list: %v", r.ExcludedPaths)
	}
}

// copyReads reads a pack report as the integration's copy reads the other
// side's (fluttAIrbar lib/agents/conversations.dart, `_report`,
// `_notApplied`, `_excludedPaths`): the whole output is one JSON object
// with a schema_version; every entry of the copy's own list must be in its
// `exclude`, or nothing is copied from that side; `excluded_paths`, its
// strings, are left where they are.
func copyReads(out string, exclude []string) ([]string, error) {
	var report map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &report) != nil || report["schema_version"] == nil {
		return nil, fmt.Errorf("packing on other: no answer")
	}
	applied, _ := report["exclude"].([]any)
	var missing []string
	for _, text := range exclude {
		found := false
		for _, a := range applied {
			found = found || a == text
		}
		if !found {
			missing = append(missing, `"`+text+`"`)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("packing on other did not apply exclude %s (its packer is older than exclude): nothing copied from other; update it", strings.Join(missing, ", "))
	}
	var paths []string
	if list, ok := report["excluded_paths"]; ok && list != nil {
		items, ok := list.([]any)
		if !ok {
			return nil, fmt.Errorf("excluded_paths is not a list: %v", list)
		}
		for _, p := range items {
			if s, ok := p.(string); ok {
				paths = append(paths, s)
			}
		}
	}
	return paths, nil
}

// The round trip: a Mac's `lmice conversations pack --format json
// --exclude TEXT`, as the copy on the other device runs it over SSH, prints
// one report the copy accepts, with the copy's list applied (the pack reads
// no settings of its own); the integration's own fake reports read the same.
func TestTheMacsPackReportIsOneTheCopyAccepts(t *testing.T) {
	// fluttAIrbar's test: a packer that applied the list, and an older one.
	if paths, err := copyReads(`{"schema_version":"x","exclude":["acme"],"excluded_paths":["claude/projects/-x-acme/"]}`+"\n", []string{"acme"}); err != nil || !reflect.DeepEqual(paths, []string{"claude/projects/-x-acme/"}) {
		t.Fatalf("new packer: %v %v", paths, err)
	}
	if _, err := copyReads(`{"schema_version":"x","packed":1}`+"\n", []string{"acme"}); err == nil || !strings.Contains(err.Error(), `did not apply exclude "acme"`) {
		t.Fatalf("old packer: %v", err)
	}

	home, _, calls := macHome(t)
	this := platform.DeviceName("")
	writeExcludeHistory(t, home)
	t.Setenv("SSH_CONNECTION", "100.64.0.1 50000 100.64.0.2 22")
	// As remoteCli's otherwise runs lmice's own pack: the copy's list
	// appended, one --exclude per entry.
	var out strings.Builder
	if err := run([]string{"conversations", "pack", "--format", "json", "--exclude", "/Documents/acme", "--exclude", "acme-app"}, &out); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 {
		t.Fatalf("passed on: %v", *calls)
	}
	paths, err := copyReads(out.String(), []string{"acme-app", "/Documents/acme"})
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	folder := filepath.Join(home, "Backups", "conversations", this)
	for _, want := range []string{"claude/projects/-home-u-Documents-acme-app/", strings.TrimPrefix(workSession, ".") + ".gz"} {
		if !slices.Contains(paths, want) {
			t.Errorf("%s not named: %v", want, paths)
		}
	}
	if exists(filepath.Join(folder, "claude/projects/-home-u-Documents-acme-app")) || strings.Contains(gunzip(t, filepath.Join(folder, "codex/history.jsonl.gz")), "work") {
		t.Error("work packed")
	}
	// The report's fields and their kinds, as the integration writes them.
	var report map[string]any
	_ = json.Unmarshal([]byte(out.String()), &report)
	if !reflect.DeepEqual(report["exclude"], []any{"/Documents/acme", "acme-app"}) {
		t.Errorf("exclude: in the order given: %v", report["exclude"])
	}
	if !reflect.DeepEqual(report["excluded"], []any{
		map[string]any{"match": "/Documents/acme", "projects": float64(1), "sessions": float64(3)},
		map[string]any{"match": "acme-app", "projects": float64(0), "sessions": float64(0)},
	}) {
		t.Errorf("excluded: %v", report["excluded"])
	}
	if report["history_lines_left_out"] != float64(3) {
		t.Errorf("history_lines_left_out: %v", report["history_lines_left_out"])
	}
	// An entry it refuses: nothing packed, and no report the copy could take
	// for one.
	out.Reset()
	if err := run([]string{"conversations", "pack", "--format", "json", "--exclude", "//"}, &out); cli.ExitCode(err) != 2 || out.Len() != 0 {
		t.Fatalf("refused entry: %v %q", err, out.String())
	}
}
