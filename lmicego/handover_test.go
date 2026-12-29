package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func writeHandoverFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runHandoverCmd(t *testing.T, args []string) (stdout string, err error) {
	t.Helper()
	var buf bytes.Buffer
	err = run(args, &buf)
	return buf.String(), err
}

func withHandoverDevice(t *testing.T, name string) {
	t.Helper()
	old := handoverDeviceName
	handoverDeviceName = func() string { return name }
	t.Cleanup(func() { handoverDeviceName = old })
}

func withHandoverHome(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, ".local", "state", "linuxmice", "audit", "events.jsonl"))
	t.Setenv("LINUXMICE_MODULES_CONFIG", filepath.Join(home, ".config", "linuxmice", "modules.toml"))
	t.Setenv("LINUXMICE_DATA_CONFIG", filepath.Join(home, ".config", "linuxmice", "data.toml"))
	t.Setenv("LINUXMICE_WORKSTATION_PROFILE", filepath.Join(home, ".config", "linuxmice", "workstation.profile"))
	t.Setenv("LMICE_JUNK_TOOL", "")
	// Ensure handover module is enabled for tests.
	writeHandoverFile(t, filepath.Join(home, ".config", "linuxmice", "modules.toml"), "on = [\"handover\"]\n")
}

// ---------------------------------------------------------------- unit tests (handover.go)

func TestHandoverPurgeQuestionCountsExtrasStillThere(t *testing.T) {
	state := handoverFailed("box", "move", "ok", "")
	state.Extras = []HandoverExtra{
		handoverItem("file", "~/.config/x.bak", "present", ""),
		handoverItem("unit", "old.service", "gone", ""),
		handoverItem("image", "app:1", "gone", ""),
	}
	q := handoverPurgeQuestion("move", "box", &state)
	if !strings.Contains(q, "the 1 extra(s) of [handover.purge] still there (file ~/.config/x.bak)") {
		t.Fatalf("unexpected question: %s", q)
	}
	if strings.Contains(q, "old.service") || strings.Contains(q, "app:1") {
		t.Fatalf("gone extras mentioned: %s", q)
	}
	state.Extras = nil
	if !strings.Contains(handoverPurgeQuestion("move", "box", &state), "none is still there") {
		t.Fatal("expected none is still there")
	}
}

func TestHandoverSystemAnswerErrorAndUnansweredFailed(t *testing.T) {
	var answer handoverSystemAnswer
	if err := json.Unmarshal([]byte(`{"error": {"code": "failed", "message": "the handover module is off"}}`), &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Error == nil || answer.Error.Message != "the handover module is off" || len(answer.Extras) != 0 {
		t.Fatalf("unexpected answer: %+v", answer)
	}
	deleted := handoverItem("unit", "old.service", "present", "")
	deleted.Result = "deleted"
	done := handoverUnansweredFailed([]HandoverExtra{
		handoverItem("unit", "left.service", "present", ""),
		deleted,
		handoverItem("image", "gone:1", "gone", ""),
	})
	if !strings.HasPrefix(done[0].Result, "failed") || done[1].Result != "deleted" || done[2].Result != "" {
		t.Fatalf("unexpected done: %+v", done)
	}
}

func TestHandoverServiceRunningFromPathIsFound(t *testing.T) {
	rels := []string{"project-a-stack", "Documents/work"}
	stack := "[Service]\nType=simple\nUser=u\nWorkingDirectory=/home/u/project-a-stack/web\nExecStart=/home/u/project-a-stack/bin/app serve\n"
	if got, ok := handoverUnitUses(stack, "/home/u", rels); !ok || got != "project-a-stack" {
		t.Fatalf("got %q %v", got, ok)
	}
	user := "[Service]\nExecStart=%h/Documents/work/run.sh --x\n"
	if got, ok := handoverUnitUses(user, "/home/u/", rels); !ok || got != "Documents/work" {
		t.Fatalf("got %q %v", got, ok)
	}
	for _, other := range []string{
		"[Service]\nWorkingDirectory=/home/u/project-a-stack-old\n",
		"[Unit]\nDescription=runs from /home/u/project-a-stack\n",
		"[Service]\nExecStart=/srv/other/home/u/project-a-stack/x\n",
		"[Service]\nExecStart=/home/u/Documents/workshop/x\n",
	} {
		if got, ok := handoverUnitUses(other, "/home/u", rels); ok {
			t.Errorf("unexpected match %q for %s", got, other)
		}
	}
}

func TestHandoverEmptyChecklistKeepsSectionsInOrder(t *testing.T) {
	def := HandoverDefinition{Name: "sample"}
	text := handoverChecklistText(&def, nil, "sender", "at")
	sections := []string{
		"HANDOVER CHECKLIST: sample",
		"HOW TO CHECK ",
		"THE SENDER'S DEVICES",
		"PACKAGES (",
		"FOLDERS AND FILES (",
		"REPOSITORIES (",
		"LEFT OUT ON PURPOSE (",
		"THE LIST (",
	}
	prev := -1
	for _, sec := range sections {
		at := strings.Index(text, sec)
		if at <= prev {
			t.Fatalf("section %q out of order (at %d <= %d)", sec, at, prev)
		}
		prev = at
	}
	if strings.Contains(text, "Not in this list") {
		t.Fatal("unexpected Not in this list")
	}
}

func TestHandoverChecklistListsOneLinePerThing(t *testing.T) {
	def := HandoverDefinition{
		Name:    "work-laptop",
		To:      "the employer's laptop",
		Devices: []string{"desk", "travel"},
		Paths:   []string{"~/Documents/work"},
		Skip:    []string{"hf"},
	}
	state := handoverFailed("desk", "work-laptop", "not-received", "")
	state.Packs = append(state.Packs, HandoverPack{
		ID:      "work-laptop-desk-20261103-120000",
		At:      "20261103-120000",
		Files:   2,
		Bytes:   10,
		Dir:     "/home/me/handover/work-laptop/x",
		Present: true,
	})
	sha := strings.Repeat("ab", 32)
	part := &HandoverPart{
		SchemaVersion: handoverPartSchema,
		State:         state,
		Files: []HandoverListed{{
			SHA:    sha,
			Size:   10,
			Status: "confirmed",
			Path:   "~/Documents/work/a file.txt",
		}},
		Repositories: []HandoverRepository{{
			Path:   "~/Documents/work/site",
			Branch: "main",
			Head:   strings.Repeat("1", 40),
			Remote: true,
			LocalOnly: []HandoverCommit{{
				ID:        strings.Repeat("2", 40),
				Confirmed: false,
			}},
		}},
	}
	failed := handoverFailed("travel", "work-laptop", "offline", "ssh: connect to host 100.64.0.9 port 22: timed out")
	parts := []handoverPartResult{{part: part}, {failed: &failed}}
	text := handoverChecklistText(&def, parts, "desk", "2026-11-03 12:00 CET")
	var listed [][]string
	for _, line := range strings.Split(text, "\n") {
		if len(line) > 1 && (line[0] == 'F' || line[0] == 'H' || line[0] == 'C') && line[1] == '\t' {
			listed = append(listed, strings.Split(line, "\t"))
		}
	}
	if len(listed) != 3 {
		t.Fatalf("expected 3 listed lines, got %d:\n%s", len(listed), text)
	}
	for _, f := range listed {
		if len(f) != 6 {
			t.Fatalf("expected 6 fields, got %v", f)
		}
	}
	if !slices.Equal(listed[0], []string{"F", sha, "confirmed", "10", "desk", "~/Documents/work/a file.txt"}) {
		t.Fatalf("line 0: %v", listed[0])
	}
	if listed[1][0] != "H" || !slices.Equal(listed[2][:3], []string{"C", strings.Repeat("2", 40), "unconfirmed"}) {
		t.Fatalf("lines 1/2: %v / %v", listed[1], listed[2])
	}
	if !strings.Contains(text, "travel (offline)") || strings.Contains(text, "100.64.0.9") {
		t.Fatalf("offline handling wrong:\n%s", text)
	}
	if !strings.Contains(text, "work-laptop-desk-20261103-120000") || !strings.Contains(text, "folders named hf") {
		t.Fatalf("missing pack/skip info:\n%s", text)
	}
}

func TestHandoverOlderLmiceOutdated(t *testing.T) {
	st := handoverUnanswered("sparebox", "work-laptop", "", "Error: unknown handover action \"checklist\"\n")
	if st.Verdict != "endpoint-outdated" || !strings.Contains(st.Detail, "lmice tools roll lmice") {
		t.Fatalf("unexpected state: %+v", st)
	}
	if got := handoverUnanswered("sparebox", "work-laptop", "", "disk full\n").Verdict; got != "error" {
		t.Fatalf("got %q", got)
	}
}

func TestHandoverJunkIntegrationDecides(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	oldComp := componentsDir
	componentsDir = func() string { return filepath.Join("..", "components") }
	t.Cleanup(func() { componentsDir = oldComp })
	home := t.TempDir()
	withHandoverHome(t, home)
	project := filepath.Join(home, "Documents", "project")
	for _, f := range []string{
		"qa/DerivedData/b/c.o",
		"node_modules/x/index.js",
		"hf/cache/w",
		"src/main.py",
		"x.log",
		"venv-x/lib.py",
	} {
		writeHandoverFile(t, filepath.Join(project, f), "x")
	}
	b, ok := handoverJunkProvider(home)
	if !ok {
		t.Fatal("no files.junk provider in ../components")
	}
	tool := filepath.Join(home, ".local", "bin", b.Command)
	writeHandoverFile(t, tool, "#!/bin/sh\necho '{\"schema_version\":\"t.classify.v1\",\"junk\":[{\"path\":\"qa/DerivedData\",\"dir\":true,\"rule\":\"**/DerivedData/**\"},{\"path\":\"x.log\",\"dir\":false,\"rule\":\"**/*.log\"}]}'\n")
	if err := os.Chmod(tool, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_JUNK_TOOL", tool)
	rels := []string{"Documents/project"}
	junk := handoverJunkHere(home, rels)
	wantName := b.Name
	if wantName == "" {
		wantName = b.Command
	}
	if junk.byLine() != wantName {
		t.Fatalf("byLine = %q, want %q", junk.byLine(), wantName)
	}
	entries, _, _, err := handoverWalk(home, rels, []string{"hf"}, &junk)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		files = append(files, e.rel)
	}
	want := []string{"Documents/project/node_modules/x/index.js", "Documents/project/src/main.py", "Documents/project/venv-x/lib.py"}
	if !slices.Equal(files, want) {
		t.Fatalf("files = %v, want %v", files, want)
	}
	// Too old to classify: falls back to lmice's own list.
	writeHandoverFile(t, tool, "#!/bin/sh\necho usage >&2\nexit 2\n")
	if err := os.Chmod(tool, 0o755); err != nil {
		t.Fatal(err)
	}
	junk = handoverJunkHere(home, rels)
	if len(junk.judged) != 0 || !strings.HasPrefix(junk.byLine(), "lmice's own list") {
		t.Fatalf("expected fallback, got judged=%v byLine=%q", junk.judged, junk.byLine())
	}
	entries, _, _, err = handoverWalk(home, rels, nil, &junk)
	if err != nil {
		t.Fatal(err)
	}
	hasDerived := false
	for _, e := range entries {
		if strings.Contains(e.rel, "node_modules") {
			t.Fatalf("node_modules should be skipped: %s", e.rel)
		}
		if strings.Contains(e.rel, "DerivedData") {
			hasDerived = true
		}
	}
	if !hasDerived {
		t.Fatal("expected DerivedData to stay under fallback list")
	}
}

func TestHandoverJunkSampleNamesFoldersFirst(t *testing.T) {
	j := newHandoverJunk()
	j.by = "junktool"
	if err := j.take("w", `{"schema_version":"t.classify.v1","junk":[
		{"path":".DS_Store","rule":"**/.DS_Store"},
		{"path":"a/.DS_Store","rule":"**/.DS_Store"},
		{"path":"qa/DerivedData","rule":"**/DerivedData/**","dir":true},
		{"path":"app/node_modules","rule":"**/node_modules/**","dir":true}]}`); err != nil {
		t.Fatal(err)
	}
	state := handoverFailed("d", "h", "not-received", "")
	j.fill(&state)
	want := []string{
		"~/w/app/node_modules (**/node_modules/**)",
		"~/w/qa/DerivedData (**/DerivedData/**)",
		"~/w/.DS_Store (**/.DS_Store)",
		"~/w/a/.DS_Store (**/.DS_Store)",
	}
	if state.JunkLeftOut != 4 || !slices.Equal(state.JunkSample, want) {
		t.Fatalf("got %d %v, want %v", state.JunkLeftOut, state.JunkSample, want)
	}
}

func TestHandoverBiggestFolders(t *testing.T) {
	var files []string
	for i := 0; i < 60; i++ {
		files = append(files, fmt.Sprintf("w/qa/DerivedData/Build/Intermediates.noindex/o%d", i))
	}
	for i := 0; i < 30; i++ {
		files = append(files, fmt.Sprintf("w/app/src/f%d", i))
		files = append(files, fmt.Sprintf("w/app/lib/g%d", i))
	}
	files = append(files, "w/readme", "other")
	found := handoverBiggest([]string{"w"}, files)
	want := []HandoverFolder{
		{Path: "~/w/app", Files: 60},
		{Path: "~/w/qa/DerivedData/Build/Intermediates.noindex", Files: 60},
	}
	if !slices.Equal(found, want) {
		t.Fatalf("got %+v, want %+v", found, want)
	}
	files = nil
	for i := 0; i < 380; i++ {
		files = append(files, fmt.Sprintf("s/report/qa/DerivedData/o%d", i))
	}
	for i := 0; i < 620; i++ {
		files = append(files, fmt.Sprintf("s/web/d%d/f%d", i%62, i))
	}
	cache := handoverBiggest([]string{"s"}, files)
	want2 := []HandoverFolder{
		{Path: "~/s/web", Files: 620},
		{Path: "~/s/report/qa/DerivedData", Files: 380},
	}
	if !slices.Equal(cache, want2) {
		t.Fatalf("got %+v, want %+v", cache, want2)
	}
}

func handoverTarUp(t *testing.T, dir, tarName string, entries ...string) {
	t.Helper()
	args := append([]string{"-cf", tarName}, entries...)
	cmd := exec.Command("tar", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("tar %v: %v\n%s", args, err, out)
	}
}

func TestHandoverRebuildableFoldersLeftOut(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	project := filepath.Join(home, "Documents", "project")
	writeHandoverFile(t, filepath.Join(project, ".venv-vision/pyvenv.cfg"), "home = /usr/bin\n")
	writeHandoverFile(t, filepath.Join(project, ".venv-vision/lib/site-packages/torch.py"), "x")
	writeHandoverFile(t, filepath.Join(project, "node_modules/x/index.js"), "x")
	writeHandoverFile(t, filepath.Join(project, "target/CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55")
	writeHandoverFile(t, filepath.Join(project, "target/debug/app"), "x")
	writeHandoverFile(t, filepath.Join(project, "src/main.py"), "x")
	pkg := filepath.Join(project, "work-laptop-desk-20261116-120000")
	for _, f := range handoverPackageFiles {
		writeHandoverFile(t, filepath.Join(pkg, f), "x")
	}
	writeHandoverFile(t, filepath.Join(project, "checklist-work-laptop-20261116-120000.txt"), "x")
	writeHandoverFile(t, filepath.Join(project, "checklist-of-mine.txt"), "x")
	other := filepath.Join(project, "pkg-two")
	for _, f := range handoverPackageFiles {
		writeHandoverFile(t, filepath.Join(other, f), "x")
	}
	handoverTarUp(t, project, "work-laptop-desk-20261116-120000.tar", "work-laptop-desk-20261116-120000")
	handoverTarUp(t, project, "pkg-two.tar", "pkg-two", "checklist-of-mine.txt")

	j := newHandoverJunk()
	entries, _, _, err := handoverWalk(home, []string{"Documents/project"}, nil, &j)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		files = append(files, e.rel)
	}
	want := []string{
		"Documents/project/checklist-of-mine.txt",
		"Documents/project/pkg-two.tar",
		"Documents/project/src/main.py",
	}
	if !slices.Equal(files, want) {
		t.Fatalf("got %v, want %v", files, want)
	}
}

func TestHandoverPackageTarListsOnlyFolderAndThreeFiles(t *testing.T) {
	if !handoverPackageTarLists("p-1", []string{"p-1/", "p-1/README.txt", "p-1/files.tar", "p-1/SHA256SUMS"}) {
		t.Fatal("valid tar rejected")
	}
	if !handoverPackageTarLists("p-1", []string{"p-1/SHA256SUMS", "p-1/files.tar", "p-1", "p-1/README.txt"}) {
		t.Fatal("valid tar without trailing slash rejected")
	}
	for _, bad := range [][]string{
		{"p-1/README.txt", "p-1/files.tar", "p-1/SHA256SUMS"},
		{"p-1/", "p-1/README.txt", "p-1/files.tar"},
		{"p-1/", "p-1/README.txt", "p-1/files.tar", "p-1/SHA256SUMS", "p-1/notes.txt"},
		{"p-1/", "p-1/README.txt", "p-1/files.tar", "p-1/SHA256SUMS", "p-1/files.tar"},
		{"p-1/", "p-1/x/README.txt", "p-1/files.tar", "p-1/SHA256SUMS"},
		{"./p-1/", "./p-1/README.txt", "./p-1/files.tar", "./p-1/SHA256SUMS"},
		{"p-2/", "p-2/README.txt", "p-2/files.tar", "p-2/SHA256SUMS"},
		{},
	} {
		if handoverPackageTarLists("p-1", bad) {
			t.Errorf("should refuse %v", bad)
		}
	}
}

func TestHandoverGitFolderWithoutHeadIsNoRepository(t *testing.T) {
	home := t.TempDir()
	writeHandoverFile(t, filepath.Join(home, "Documents/pointers/site/.git/worktrees/feature/gitdir"), "/gone/feature/.git\n")
	writeHandoverFile(t, filepath.Join(home, "Documents/pointers/repo/.git/HEAD"), "ref: refs/heads/main\n")
	j := newHandoverJunk()
	_, _, repos, err := handoverWalk(home, []string{"Documents/pointers"}, nil, &j)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(repos, []string{"Documents/pointers/repo"}) {
		t.Fatalf("repos = %v", repos)
	}
}

func TestHandoverBuildOutputCountsOnlyWhenGitDoesNotIgnore(t *testing.T) {
	home := t.TempDir()
	site := filepath.Join(home, "Documents/site")
	for _, d := range []string{"dist", "build", "src"} {
		writeHandoverFile(t, filepath.Join(site, d, "page.html"), "x")
	}
	writeHandoverFile(t, filepath.Join(home, "Documents/loose/dist/report.pdf"), "x")
	writeHandoverFile(t, filepath.Join(site, ".gitignore"), "dist/\n")
	handoverSandboxGit(t, site, "init", "-q")
	j := newHandoverJunk()
	entries, _, _, err := handoverWalk(home, []string{"Documents"}, nil, &j)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		if !e.git {
			files = append(files, e.rel)
		}
	}
	sort.Strings(files)
	want := []string{
		"Documents/loose/dist/report.pdf",
		"Documents/site/.gitignore",
		"Documents/site/build/page.html",
		"Documents/site/src/page.html",
	}
	if !slices.Equal(files, want) {
		t.Fatalf("got %v, want %v", files, want)
	}
}

func TestHandoverExtrasTypedAndChecked(t *testing.T) {
	good := HandoverExtras{
		Folders:          []string{"~/move-kit"},
		Containers:       []string{"db_site-web"},
		Volumes:          []string{"db_site-web"},
		Forgejo:          []string{"github-me/logo.flow"},
		ForgejoTokenFile: "~/.config/linuxmice/forgejo-token",
	}
	if err := handoverCheckExtras(&good); err != nil {
		t.Fatal(err)
	}
	badCases := []func(*HandoverExtras){
		func(e *HandoverExtras) { e.Folders = []string{"/etc"} },
		func(e *HandoverExtras) { e.Folders = []string{"~/a/../../etc"} },
		func(e *HandoverExtras) { e.Containers = []string{"db; rm -rf ~"} },
		func(e *HandoverExtras) { e.Containers = []string{"-f"} },
		func(e *HandoverExtras) { e.Volumes = []string{""} },
		func(e *HandoverExtras) { e.Forgejo = []string{"owner"} },
		func(e *HandoverExtras) { e.Forgejo = []string{"owner/a/b"} },
		func(e *HandoverExtras) { e.Forgejo = []string{"../admin"} },
		func(e *HandoverExtras) { e.Forgejo = []string{"o/x?y"} },
		func(e *HandoverExtras) { e.ForgejoTokenFile = "" },
		func(e *HandoverExtras) { e.ForgejoTokenFile = "/root/token" },
	}
	for i, fn := range badCases {
		cp := good
		fn(&cp)
		if err := handoverCheckExtras(&cp); err == nil {
			t.Errorf("case %d should have failed", i)
		}
	}
	if _, err := handoverParseFile("[[handover]]\nname = \"x\"\ndevices = [\"d\"]\npaths = [\"~/a\"]\n[handover.purge]\nfolder = [\"~/b\"]\n"); err == nil {
		t.Fatal("misspelt key in [handover.purge] must fail")
	}
}

func TestHandoverRuleCoversForgejoRepository(t *testing.T) {
	if got, ok := handoverRemoteRepository("ssh://git@forge.example:2222/team/App-One.git"); !ok || got != "team/app-one" {
		t.Fatalf("got %q %v", got, ok)
	}
	if got, ok := handoverRemoteRepository("git@forge.example:owner/app-two.git"); !ok || got != "owner/app-two" {
		t.Fatalf("got %q %v", got, ok)
	}
	if got, ok := handoverRemoteRepository("https://forge.example/sub/owner/repo/"); !ok || got != "owner/repo" {
		t.Fatalf("got %q %v", got, ok)
	}
	if _, ok := handoverRemoteRepository("https://forge.example/"); ok {
		t.Fatal("bare host should not match")
	}
	rules := []handoverRule{
		{Name: "app-one", Remotes: []string{"ssh://git@forge.example:2222/team/app-one.git"}},
		{Name: "site", Remotes: []string{"https://forge.example/team/the-site.git"}},
	}
	for _, covered := range []string{"team/app-one", "TEAM/App-One", "mirror/app-one", "team/the-site", "other/site"} {
		if handoverCoveringRule(rules, covered) == nil {
			t.Errorf("%s should be covered", covered)
		}
	}
	for _, free := range []string{"github-me/logoflow", "team/the-site-old"} {
		if handoverCoveringRule(rules, free) != nil {
			t.Errorf("%s should not be covered", free)
		}
	}
	moved := []handoverRule{
		{Name: "a", Push: "selfhosted"},
		{Name: "b", Push: "nowhere"},
		{Name: "c", Push: []any{"forge.example/team/"}},
		{Name: "d", Push: nil},
	}
	got := []bool{moved[0].movedOff(), moved[1].movedOff(), moved[2].movedOff(), moved[3].movedOff()}
	if !slices.Equal(got, []bool{false, true, false, false}) {
		t.Fatalf("movedOff = %v", got)
	}
}

func TestHandoverSystemExtrasReadAndAsked(t *testing.T) {
	file, err := handoverParseFile(`
[[handover]]
name = "w"
devices = ["d"]
paths = ["~/a"]
[handover.purge]
units = ["old-app.service"]
files = ["/usr/local/sbin/old-app", "~/x.bak"]
images = ["registry.example/app:1"]
`)
	if err != nil {
		t.Fatal(err)
	}
	extras := &file.Handover[0].Purge
	if !extras.hasSystem() || (HandoverExtras{}).hasSystem() {
		t.Fatal("hasSystem mismatch")
	}
	if got := strings.Join(handoverSystemWords("look", extras, func(string, string) bool { return true }), " "); got != "handover-system look --unit old-app.service --file /usr/local/sbin/old-app --file ~/x.bak --image registry.example/app:1" {
		t.Fatalf("look words: %s", got)
	}
	isHome := func(kind, name string) bool { return kind == "file" && strings.HasPrefix(name, "~/") }
	if got := strings.Join(handoverSystemWords("delete", extras, func(k, n string) bool { return !isHome(k, n) }), " "); got != "handover-system delete --unit old-app.service --file /usr/local/sbin/old-app --image registry.example/app:1" {
		t.Fatalf("root delete words: %s", got)
	}
	if got := strings.Join(handoverSystemWords("delete", extras, isHome), " "); got != "handover-system delete --file ~/x.bak" {
		t.Fatalf("home delete words: %s", got)
	}
	if line := handoverExtrasLine(extras); !strings.Contains(line, "units old-app.service; files /usr/local/sbin/old-app, ~/x.bak; images registry.example/app:1") {
		t.Fatalf("extrasLine: %s", line)
	}
	if _, err := handoverParseFile("[[handover]]\nname = \"w\"\ndevices = [\"d\"]\npaths = [\"~/a\"]\n[handover.purge]\nunit = [\"x.service\"]\n"); err == nil {
		t.Fatal("unknown key unit should fail")
	}
}

func TestHandoverExtrasTravelOnlyWhereLookedAt(t *testing.T) {
	def := HandoverDefinition{
		Name:    "w",
		Devices: []string{"d"},
		Paths:   []string{"~/a"},
		Purge: HandoverExtras{
			Folders:          []string{"~/kit"},
			Containers:       []string{"db"},
			Volumes:          []string{"data"},
			Forgejo:          []string{"o/r"},
			ForgejoTokenFile: "~/t",
			Units:            []string{"old-app.service"},
			Files:            []string{"/usr/local/sbin/old-app", "~/x.bak"},
			Images:           []string{"registry.example/app:1"},
		},
	}
	purge := strings.Join(handoverWords("purge", &def, ""), " ")
	if strings.Contains(purge, "--unit") || strings.Contains(purge, "--image") {
		t.Fatalf("system extras leaked to remote here purge: %s", purge)
	}
	if !strings.Contains(purge, "--folder ~/kit --container db --volume data --forgejo o/r --forgejo-token-file ~/t") {
		t.Fatalf("purge words missing extras: %s", purge)
	}
	if !slices.Contains(handoverWords("status", &def, ""), "--folder") {
		t.Fatal("status should carry --folder")
	}
	checklist := strings.Join(handoverWords("checklist", &def, ""), " ")
	if !strings.Contains(checklist, "--forgejo o/r --forgejo-token-file ~/t") || strings.Contains(checklist, "--folder") {
		t.Fatalf("checklist words: %s", checklist)
	}
	for _, action := range []string{"pack", "clear"} {
		w := handoverWords(action, &def, "")
		if slices.Contains(w, "--folder") || slices.Contains(w, "--forgejo") {
			t.Fatalf("%s should not carry extras: %v", action, w)
		}
	}
	if st := handoverUnanswered("sparebox", "w", "", "error: unexpected argument '--folder' found\n"); st.Verdict != "endpoint-outdated" {
		t.Fatalf("got %+v", st)
	}
}

func TestHandoverProfileMentions(t *testing.T) {
	text := "schema 1\n" +
		"repo-root /home/someone/src\n" +
		"# repo forgejo/acme/demo-repo\n" +
		"repo acme/demo-repo\n" +
		"repo forgejo/ACME/Demo-Repo\n" +
		"repo forgejo/acme/demo-repo-two\n" +
		"repo github/acme/tool\n" +
		"repo gitlab/acme/inside\n"
	got := handoverProfileMentions(text, "/home/someone", nil, []string{"acme/demo-repo"})
	if !slices.Equal(got, []handoverProfileHit{{5, "forgejo/acme/demo-repo"}}) {
		t.Fatalf("forgejo mentions: %+v", got)
	}
	got = handoverProfileMentions(text, "/home/someone", []string{"src/tool", "Documents/gitlab"}, nil)
	if !slices.Equal(got, []handoverProfileHit{{7, "~/src/tool"}, {8, "~/Documents/gitlab"}}) {
		t.Fatalf("path mentions: %+v", got)
	}
	if got := handoverProfileMentions(text, "/home/someone", []string{"src/too"}, nil); len(got) != 0 {
		t.Fatalf("prefix false match: %+v", got)
	}
}

func TestHandoverNamesAndPathsChecked(t *testing.T) {
	if err := handoverCheckName("work-laptop"); err != nil {
		t.Fatal(err)
	}
	if handoverCheckName("Work") == nil || handoverCheckName("../x") == nil {
		t.Fatal("invalid names accepted")
	}
	if got, err := handoverRelative("~/Documents/work/"); err != nil || got != "Documents/work" {
		t.Fatalf("got %q %v", got, err)
	}
	for _, bad := range []string{"/etc", "~/", "~/a/../b", "~/a//b", "Documents"} {
		if _, err := handoverRelative(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestHandoverPlainLookFindsWhatDeviceHolds(t *testing.T) {
	home := t.TempDir()
	writeHandoverFile(t, filepath.Join(home, "Documents/two words/a.txt"), "x")
	writeHandoverFile(t, filepath.Join(home, "Documents/two words/b.txt"), "y")
	paths := []string{"~/Documents/two words", "~/Documents/gone", "~/it's here?"}
	cmd := exec.Command("sh", "-c", handoverPlainScript(paths))
	cmd.Env = append(os.Environ(), "HOME="+home)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := handoverPlainPaths(paths, string(out))
	if len(got) != 3 || !got[0].Exists || got[0].Files != 2 || got[0].Bytes == 0 || got[0].Path != "~/Documents/two words" {
		t.Fatalf("got %+v", got)
	}
	if got[1].Exists || got[2].Exists {
		t.Fatalf("missing paths marked present: %+v", got)
	}
	if len(handoverPlainPaths(paths, "noise\n9\t1\t1\t1\n0\t1\tx\t2\n")) != 1 {
		t.Fatal("malformed plain lines not filtered")
	}
}

func TestHandoverDevicesJSONErrorShownByMessage(t *testing.T) {
	said := "{\n  \"error\": {\n    \"code\": \"failed\",\n    \"message\": \"lmice handover is not in lmice on macOS\"\n  }\n}\n"
	st := handoverUnanswered("mac", "work", said, "")
	if st.Verdict != "error" || st.Detail != "lmice handover is not in lmice on macOS" {
		t.Fatalf("got %+v", st)
	}
}

func TestHandoverReceiptsParsedFromAllFormats(t *testing.T) {
	text := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ./a.txt\n" +
		"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B856\n" +
		"\"SHA256\",\"0000000000000000000000000000000000000000000000000000000000000001\"\n" +
		"96b00fe42837333d41d87d9366774776da6f57bf\n" +
		"not a hash\n"
	files, commits := handoverParseReceipt(text)
	if len(files) != 2 || !slices.Contains(files, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b856") {
		t.Fatalf("files: %v", files)
	}
	if !slices.Equal(commits, []string{"96b00fe42837333d41d87d9366774776da6f57bf"}) {
		t.Fatalf("commits: %v", commits)
	}
	// UTF-16 LE BOM from PowerShell
	home := t.TempDir()
	withHandoverHome(t, home)
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/handover.toml"),
		"[[handover]]\nname = \"qa\"\ndevices = [\"box\"]\npaths = [\"~/w\"]\n")
	utf16Path := filepath.Join(home, "ps-receipt.txt")
	sha := strings.Repeat("a", 64) + "\r\n"
	raw := []byte{0xff, 0xfe}
	for _, r := range sha {
		raw = append(raw, byte(r), byte(r>>8))
	}
	if err := os.WriteFile(utf16Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, rfiles, _, err := handoverReadReceipt("qa", utf16Path)
	if err != nil || !slices.Equal(rfiles, []string{strings.Repeat("a", 64)}) {
		t.Fatalf("utf16 receipt: %v %v", rfiles, err)
	}
}

func TestHandoverReadmeTellsReceiverEveryStep(t *testing.T) {
	text := handoverReadme("work", "work-dev-1", 3, 2048, []string{"Documents/work"})
	for _, needle := range []string{"tar -xf files.tar", "sha256sum -c", "Get-FileHash", "rev-list --all", "lmice handover receipt work"} {
		if !strings.Contains(text, needle) {
			t.Errorf("README lacks %q", needle)
		}
	}
}

func TestHandoverCaseClashesNamedForWindowsReceiver(t *testing.T) {
	entry := func(rel string) handoverEntry {
		return handoverEntry{rel: rel, size: 1, sha: strings.Repeat("0", 64)}
	}
	entries := []handoverEntry{
		entry("data/TRAIN/leaf.JPG"),
		entry("data/TRAIN/leaf.jpg"),
		entry("data/TRAIN/other.jpg"),
	}
	clashes := handoverCaseClashes(entries)
	if !slices.Equal(clashes, []string{"data/TRAIN/leaf.JPG", "data/TRAIN/leaf.jpg"}) {
		t.Fatalf("clashes = %v", clashes)
	}
	note := handoverCaseNote(clashes)
	if !strings.Contains(note, "2 file(s)") || !strings.Contains(note, "  data/TRAIN/leaf.jpg") {
		t.Fatalf("note: %s", note)
	}
	if len(handoverCaseClashes(entries[2:])) != 0 {
		t.Fatal("expected no clashes")
	}
}

// ---------------------------------------------------------------- unit tests (handoverfind.go)

func findTestDef(keep ...string) HandoverDefinition {
	return HandoverDefinition{
		Name:    "acme-move",
		Devices: []string{"box"},
		Paths:   []string{"~/Documents/zorblat"},
		Markers: []string{"Zorblat", "quindle co"},
		Keep:    keep,
	}
}

func findTestFixture(t *testing.T) (home, etc string) {
	t.Helper()
	dir := t.TempDir()
	home = filepath.Join(dir, "home")
	etc = filepath.Join(dir, "etc")
	writeHandoverFile(t, filepath.Join(home, "Documents/zorblat/a.txt"), "x")
	writeHandoverFile(t, filepath.Join(home, ".local/state/linuxmice/handover/acme-move/zorblat-cache"), "x")
	writeHandoverFile(t, filepath.Join(home, "handover/acme-move/zorblat.txt"), "x")
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/handover.toml"), "markers = [\"zorblat\"]\n")
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/handover.toml.bak-2026-11-16-zorblat"), "markers = [\"zorblat\"]\n")
	writeHandoverFile(t, filepath.Join(home, ".local/share/linuxmice/retired/handover-acme-move-20261116-1/zorblat/x"), "x")
	usb := filepath.Join(home, "exports/pack1")
	writeHandoverFile(t, filepath.Join(usb, "files.tar"), "x")
	writeHandoverFile(t, filepath.Join(usb, "ZORBLAT-notes"), "x")
	writeHandoverFile(t, filepath.Join(home, ".local/state/linuxmice/handover/acme-move/packs.tsv"), fmt.Sprintf("id\t20261103\t1\t1\t%s\n", usb))
	writeHandoverFile(t, filepath.Join(home, "old-stuff/Quindle Co reports/q1.txt"), "x")
	writeHandoverFile(t, filepath.Join(home, "unrelated/notes.txt"), "zorblat in the text is not a name hit")
	src := filepath.Join(dir, "src")
	writeHandoverFile(t, filepath.Join(src, "extra/zorblat-site/index.html"), "x")
	writeHandoverFile(t, filepath.Join(src, "extra/zorblat-site/app.js"), "x")
	writeHandoverFile(t, filepath.Join(src, "extra/other/readme"), "x")
	if err := os.MkdirAll(filepath.Join(home, "move"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("tar", "-czf", filepath.Join(home, "move/extra.tar.gz"), "-C", src, "extra").CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, out)
	}
	plainSrc := filepath.Join(dir, "plain")
	writeHandoverFile(t, filepath.Join(plainSrc, "p/readme"), "x")
	if out, err := exec.Command("tar", "-cf", filepath.Join(home, "plain.tar"), "-C", plainSrc, "p").CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, out)
	}
	writeHandoverFile(t, filepath.Join(home, "broken.tar.zst"), "not an archive")
	writeHandoverFile(t, filepath.Join(etc, "systemd/system/zorblat-web.service.disabled"), "[Service]\n")
	writeHandoverFile(t, filepath.Join(etc, "systemd/system/stack.service"), "[Service]\nExecStart=/srv/x/run --site zorblat\n")
	writeHandoverFile(t, filepath.Join(etc, "systemd/system/fine.service"), "[Service]\nExecStart=/bin/true\n")
	return home, etc
}

func runFindScriptIn(t *testing.T, home, etc string, def *HandoverDefinition) HandoverFindDevice {
	t.Helper()
	roots := handoverFindRoots{
		names:   []string{filepath.Join(etc, "systemd")},
		content: []string{filepath.Join(etc, "systemd")},
		system:  false,
	}
	cmd := exec.Command("sh", "-c", handoverFindScript(def, roots))
	env := []string{}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_STATE_HOME=") || strings.HasPrefix(kv, "XDG_CONFIG_HOME=") {
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = append(env, "HOME="+home)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("find script: %v", err)
	}
	return handoverFindJudged("box", def, string(out))
}

func TestHandoverFindUnreadableArchiveInPackageStoreIsNoHit(t *testing.T) {
	said := "home\t/h\nunread\t/h/go/pkg/mod/x/testdata/bad.zip\t0\twhy\nunread\t/h/.cache/y.tgz\t0\twhy\nunread\t/h/Library/Caches/t/b.tar\t0\twhy\nunread\t/h/Documents/z.tar\t0\twhy\narchive\t/h/.cache/w.tar\t2\tZorblat/\n"
	def := findTestDef()
	found, total, _ := handoverFindParse(said, &def)
	paths := make([]string, len(found))
	for i, h := range found {
		paths[i] = h.Path
	}
	if !slices.Equal(paths, []string{"~/Documents/z.tar", "~/.cache/w.tar"}) || total != 2 {
		t.Fatalf("got %v total=%d", paths, total)
	}
}

func TestHandoverFindLooksInsideArchivesAndEtc(t *testing.T) {
	needsPOSIXShell(t)
	home, etc := findTestFixture(t)
	def := findTestDef()
	dev := runFindScriptIn(t, home, etc, &def)
	if dev.Status != "found" {
		t.Fatalf("expected found: %+v", dev)
	}
	byPath := func(p string) *HandoverFound {
		for i := range dev.Found {
			if dev.Found[i].Path == p {
				return &dev.Found[i]
			}
		}
		return nil
	}
	if f := byPath("~/old-stuff/Quindle Co reports"); f == nil || f.Kind != "name" {
		t.Fatalf("missing folder hit: %+v", dev.Found)
	}
	if a := byPath("~/move/extra.tar.gz"); a == nil || a.Kind != "archive" || a.Count != 3 || !strings.Contains(a.Sample, "zorblat-site") {
		t.Fatalf("bad archive hit: %+v", a)
	}
	if u := byPath("~/broken.tar.zst"); u == nil || u.Kind != "unread" {
		t.Fatalf("bad unread hit: %+v", u)
	}
	unit := filepath.Join(etc, "systemd/system/zorblat-web.service.disabled")
	if u := byPath(unit); u == nil || u.Kind != "name" {
		t.Fatalf("missing unit name hit: %+v", dev.Found)
	}
	runs := filepath.Join(etc, "systemd/system/stack.service")
	if r := byPath(runs); r == nil || r.Kind != "content" || !strings.Contains(r.Sample, "--site zorblat") {
		t.Fatalf("missing unit content hit: %+v", r)
	}
	for _, hit := range dev.Found {
		for _, never := range []string{
			"~/Documents/zorblat",
			"~/.local/state/linuxmice/handover",
			"~/handover/acme-move",
			"~/.config/linuxmice/handover.toml",
			"~/.local/share/linuxmice/retired",
			"exports/pack1",
			"plain.tar",
			"unrelated",
			"fine.service",
		} {
			if strings.Contains(hit.Path, never) {
				t.Errorf("unexpected hit %+v matching %s", hit, never)
			}
		}
	}
	if len(dev.Found) != 5 {
		t.Fatalf("expected 5 hits, got %d: %+v", len(dev.Found), dev.Found)
	}
}

func TestHandoverFindSiblingRoundSkipped(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	etc := filepath.Join(dir, "etc")
	writeHandoverFile(t, filepath.Join(home, "old-round/zorblat-notes.txt"), "x")
	writeHandoverFile(t, filepath.Join(home, "handover/acme-move-1/zorblat.txt"), "x")
	writeHandoverFile(t, filepath.Join(home, ".local/share/linuxmice/retired/handover-acme-move-1-20261125-1/zorblat/x"), "x")
	if err := os.MkdirAll(filepath.Join(etc, "systemd"), 0o755); err != nil {
		t.Fatal(err)
	}
	def := findTestDef()
	if alone := runFindScriptIn(t, home, etc, &def); alone.Status != "found" {
		t.Fatalf("without sibling should find: %+v", alone)
	}
	def.Siblings = []handoverSibl{{name: "acme-move-1", paths: []string{"~/old-round"}}}
	if found := runFindScriptIn(t, home, etc, &def); found.Status != "clean" {
		t.Fatalf("with sibling should be clean: %+v", found)
	}
}

func TestHandoverFindSingleFilePathSkipped(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	etc := filepath.Join(dir, "etc")
	for _, f := range []string{
		"Downloads/Zorblat offer.pdf",
		"Downloads/old.zip",
		"Downloads/zorblat-other.txt",
		"Downloads/zorblat [1].txt",
		"Downloads/zorblat 1.txt",
	} {
		writeHandoverFile(t, filepath.Join(home, f), "x")
	}
	if err := os.MkdirAll(filepath.Join(etc, "systemd"), 0o755); err != nil {
		t.Fatal(err)
	}
	def := findTestDef()
	def.Paths = []string{"~/Downloads/Zorblat offer.pdf", "~/Downloads/old.zip", "~/Downloads/zorblat [1].txt"}
	dev := runFindScriptIn(t, home, etc, &def)
	paths := make([]string, len(dev.Found))
	for i, h := range dev.Found {
		paths[i] = h.Path
	}
	sort.Strings(paths)
	if !slices.Equal(paths, []string{"~/Downloads/zorblat 1.txt", "~/Downloads/zorblat-other.txt"}) {
		t.Fatalf("paths = %v", paths)
	}
}

func TestHandoverFindKeptPathLeftOut(t *testing.T) {
	needsPOSIXShell(t)
	home, etc := findTestFixture(t)
	def := findTestDef("~/old-stuff", "~/move/extra.tar.gz", "~/broken.tar.zst", filepath.Join(etc, "systemd/system"))
	dev := runFindScriptIn(t, home, etc, &def)
	if dev.Status != "clean" || len(dev.Found) != 0 || !strings.HasPrefix(dev.Detail, "none of Zorblat, quindle co") {
		t.Fatalf("expected clean: %+v", dev)
	}
}

func TestHandoverFindMarkersAndKeepChecked(t *testing.T) {
	if err := handoverCheckMarkers([]string{"zorblat", "quindle co"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"ab", "a*b", "x'y", "a\nb", "$(id)"} {
		if handoverCheckMarkers([]string{bad}) == nil {
			t.Errorf("marker %q should fail", bad)
		}
	}
	if err := handoverCheckKeep([]string{"~/x", "/etc/systemd/system/x.service"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"x", "~/../y", "/a/*", "/", "~/"} {
		if handoverCheckKeep([]string{bad}) == nil {
			t.Errorf("keep %q should fail", bad)
		}
	}
}

func TestHandoverFindApplyStatusTransitions(t *testing.T) {
	st := handoverFailed("box", "acme-move", "nothing-here", "none of the paths")
	handoverFindApply(&st, handoverFindUnsearched("box", "clean", "none"))
	if st.Verdict != "nothing-here" {
		t.Fatalf("got %s", st.Verdict)
	}
	hit := handoverFindUnsearched("box", "found", "1 thing(s)")
	hit.Found = []HandoverFound{{Kind: "archive", Path: "~/x.tar", Count: 2, Sample: "zorblat/a"}}
	handoverFindApply(&st, hit)
	if st.Verdict != "found-elsewhere" || len(st.Found) != 1 || !strings.Contains(st.Detail, "lmice handover find acme-move -d box") {
		t.Fatalf("got %+v", st)
	}
	st2 := handoverFailed("box", "acme-move", "nothing-here", "")
	handoverFindApply(&st2, handoverFindUnsearched("box", "offline", "no route"))
	if st2.Verdict != "unsearched" {
		t.Fatalf("got %s", st2.Verdict)
	}
	st3 := handoverFailed("box", "acme-move", "cleared", "moved aside")
	hit2 := handoverFindUnsearched("box", "found", "1 thing(s)")
	hit2.Found = []HandoverFound{{Kind: "name", Path: "~/z", Count: 1}}
	handoverFindApply(&st3, hit2)
	if st3.Verdict != "cleared" || !strings.Contains(st3.Detail, "outside its paths") {
		t.Fatalf("got %+v", st3)
	}
}

func TestHandoverFindReportJSONAndText(t *testing.T) {
	hit := handoverFindUnsearched("box", "found", "1 thing(s)")
	hit.Found = []HandoverFound{{Kind: "volume", Path: "zorblat_db", Count: 1}}
	report := HandoverFindReport{
		SchemaVersion: handoverFindSchema,
		Settings:      "/h/.config/linuxmice/handover.toml",
		Handovers: []HandoverFindHandover{{
			Name:    "acme-move",
			Markers: []string{"zorblat"},
			Keep:    []string{},
			Devices: []HandoverFindDevice{hit, handoverFindUnsearched("other", "offline", "no route")},
		}},
	}
	if !report.found() || !report.unsearched() {
		t.Fatal("expected found and unsearched")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), handoverFindSchema) || !strings.Contains(handoverTextFind(&report), "volume    zorblat_db") {
		t.Fatalf("json/text mismatch: %s", raw)
	}
}

// ---------------------------------------------------------------- unit tests (handoverplain.go)

func TestHandoverPlainListingKeptByRules(t *testing.T) {
	said := "H /Users/me\nS Darwin\nP 0 1\nF 5 100 work/a.txt\nF 3 100 work/.DS_Store\nF 1 100 work/._a.txt\nF 2 100 work/venv-x/pyvenv.cfg\nF 9 100 work/venv-x/lib.py\nF 4 100 work/repo/dist/out.js\nF 4 100 work/repo/build/keep.js\nF 7 100 work/repo/.git/HEAD\nF 6 100 work/name with  two spaces.txt\nL work/link\nT a.txt\nD work/closed\nI work/repo/dist\nG work/repo\nB main\nC 1111111111111111111111111111111111111111\nO \nV 1111111111111111111111111111111111111111\nW 0\nP 1 0\nX abc\t5\t100\twork/a.txt\nR r1\nQ ab\nQ 2222222222222222222222222222222222222222\nU 0 /Users/me/Library/LaunchAgents/x.plist\nu <string>/Users/me/work/run.sh</string>\nE 0 present 3 12 0\nEND\n"
	raw := handoverPlainParse(said, 2)
	if !raw.ended || !raw.darwin || !slices.Equal(raw.exists, []bool{true, false}) {
		t.Fatalf("raw header: %+v", raw)
	}
	j := newHandoverJunk()
	paths, entries, repos := handoverPlainKept(&raw, []string{"work", "gone"}, &j)
	rels := make([]string, len(entries))
	for i, e := range entries {
		rels[i] = e.rel
	}
	want := []string{"work/a.txt", "work/closed/", "work/link", "work/name with  two spaces.txt", "work/repo/.git/HEAD", "work/repo/build/keep.js"}
	if !slices.Equal(rels, want) {
		t.Fatalf("rels = %v, want %v", rels, want)
	}
	if !entries[4].git || entries[5].git || !entries[1].unreadable || !entries[2].link {
		t.Fatalf("entry flags wrong: %+v", entries)
	}
	if paths[0].Files != 6 || paths[1].Exists || len(repos) != 1 || len(repos[0].localOnly) != 1 || repos[0].remote {
		t.Fatalf("paths/repos wrong: %+v %+v", paths, repos)
	}
	if raw.cache["work/a.txt"].sha != "abc" || !raw.receipts.commits[strings.Repeat("2", 40)] {
		t.Fatal("cache or receipts wrong")
	}
	if !handoverPlainNamesPath(raw.services[0].lines[0], "/Users/me/work") || handoverPlainNamesPath("<string>/Users/me/work-old/x</string>", "/Users/me/work") {
		t.Fatal("namesPath wrong")
	}
	if handoverPlainLookFolderThere("~/kit", raw.folders[0]).State != "present" {
		t.Fatal("expected ~/kit present")
	}
	if handoverPlainLookFolderThere("~/.local/share/linuxmice", []string{"present"}).State != "refused" {
		t.Fatal("expected lmice own folder refused")
	}
}

func TestHandoverPlainJunkIntegrationJudged(t *testing.T) {
	oldComp := componentsDir
	componentsDir = func() string { return filepath.Join("..", "components") }
	t.Cleanup(func() { componentsDir = oldComp })
	home := t.TempDir()
	withHandoverHome(t, home)
	if _, ok := handoverJunkProvider(home); !ok {
		t.Fatal("no files.junk provider in ../components")
	}
	answer := `{"schema_version":"x.classify.v1","path":"/Users/me/work","junk":[{"path":"qa/DerivedData","dir":true,"rule":"**/DerivedData/**","source":"default"}]}`
	said := fmt.Sprintf("H /Users/me\nS Darwin\nM /Users/me/.local/bin/tool\nP 0 1\nN 0 %s\nF 1 1 work/a.txt\nF 1 1 work/qa/DerivedData/b/c.o\nF 1 1 work/venv-x/pyvenv.cfg\nF 1 1 work/venv-x/lib.py\nP 1 1\nn 1 2\nF 1 1 old/venv-y/pyvenv.cfg\nF 1 1 old/keep.txt\nEND\n", answer)
	raw := handoverPlainParse(said, 2)
	rels := []string{"work", "old"}
	junk := handoverPlainJunkThere(&raw, rels, "d")
	if !junk.judged["work"] || junk.judged["old"] || len(junk.unjudged) != 1 {
		t.Fatalf("junk = %+v", junk)
	}
	_, entries, _ := handoverPlainKept(&raw, rels, &junk)
	got := make([]string, len(entries))
	for i, e := range entries {
		got[i] = e.rel
	}
	if !slices.Equal(got, []string{"work/a.txt", "work/venv-x/lib.py", "work/venv-x/pyvenv.cfg", "old/keep.txt"}) {
		t.Fatalf("kept = %v", got)
	}
	raw2 := handoverPlainParse("H /Users/me\nM \nP 0 1\nF 1 1 work/a.txt\nEND\n", 1)
	if handoverPlainJunkThere(&raw2, rels[:1], "d").by != "" {
		t.Fatal("expected no tool")
	}
}

func TestHandoverPlainPrunedListingMatchesUnpruned(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	work := filepath.Join(home, "work")
	for file, text := range map[string]string{
		"app/node_modules/pkg/lib/index.js":  "x",
		"app/node_modules/pkg/package.json":  "x",
		"app/node_modules/dep/.git/HEAD":     "ref: refs/heads/main\n",
		"it's a [glob]*/node_modules/x/y.js": "x",
		"it's a [glob]*/keep me.txt":         "x",
		"qa/DerivedData/Build/o.o":           "x",
		"src/main.rs":                        "x",
		"x.log":                              "x",
		"name with  two spaces.txt":          "x",
		"src/line\nbreak.txt":                "x",
	} {
		writeHandoverFile(t, filepath.Join(work, file), text)
	}
	def := HandoverDefinition{Name: "desk", Devices: []string{"d"}, Paths: []string{"~/work", "~/old"}}
	there := handoverThere{device: "d", definition: &def}
	rels := []string{"work", "old"}
	junk := newHandoverJunk()
	if err := junk.take("work", `{"schema_version":"t.classify.v1","junk":[
		{"path":"app/node_modules","dir":true,"rule":"**/node_modules/**"},
		{"path":"it's a [glob]*/node_modules","dir":true,"rule":"**/node_modules/**"},
		{"path":"qa/DerivedData","dir":true,"rule":"**/DerivedData/**"},
		{"path":"x.log","rule":"**/*.log"}]}`); err != nil {
		t.Fatal(err)
	}
	unpruned := newHandoverJunk()
	for k, v := range junk.paths {
		unpruned.paths[k] = v
	}
	for k, v := range junk.judged {
		unpruned.judged[k] = v
	}
	walkThere := func(j *handoverJunk) (int, handoverPlainRaw) {
		script := there.listingScript(rels, j)
		walk := strings.Split(script, "# A package sent as one file")[0] + "printf 'END\\n'\n"
		cmd := exec.Command("sh", "-c", walk)
		cmd.Env = append(os.Environ(), "HOME="+home, "TMPDIR="+home)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		said := string(out)
		return len(strings.Split(said, "\n")), handoverPlainParse(said, len(rels))
	}
	prunedLines, pruned := walkThere(&junk)
	unprunedLines, whole := walkThere(&unpruned)
	if prunedLines >= unprunedLines {
		t.Fatalf("pruned %d >= unpruned %d", prunedLines, unprunedLines)
	}
	paths1, entries1, repos1 := handoverPlainKept(&pruned, rels, &junk)
	paths2, entries2, repos2 := handoverPlainKept(&whole, rels, &junk)
	if len(entries1) != len(entries2) || len(repos1) != 0 || len(repos2) != 0 || paths1[0].Files != paths2[0].Files {
		t.Fatalf("pruned mismatch: %+v vs %+v", entries1, entries2)
	}
	got := make([]string, len(entries1))
	for i, e := range entries1 {
		got[i] = e.rel
	}
	want := []string{"work/it's a [glob]*/keep me.txt", "work/name with  two spaces.txt", "work/src/main.rs"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestHandoverPlainSumsAndFindNames(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("B", 64)
	said := fmt.Sprintf("%s  work/x y.txt\n\\%s  work/back\\\\slash\n%s *bin\nnoise\n", a, b, a)
	sums := handoverPlainParseSums(said)
	if sums["work/x y.txt"] != a || sums[`work/back\slash`] != strings.Repeat("b", 64) || sums["bin"] != a || len(sums) != 3 {
		t.Fatalf("sums = %v", sums)
	}
	if handoverPlainFindName("hf") != "'hf'" || handoverPlainFindName("a*[b]") != `'a\*\[b\]'` {
		t.Fatal("findName escaping mismatch")
	}
	if !handoverWithoutHandover(`{"error":{"message":"lmice handover is not in lmice on macOS (its Go part alone) yet"}}`, "") {
		t.Fatal("expected withoutHandover true")
	}
	if handoverWithoutHandover("", "error: unexpected argument '--folder' found") {
		t.Fatal("expected withoutHandover false")
	}
}

// ---------------------------------------------------------------- integration tests (ported from cli.rs)

func TestHandoverReceiptThatDoesNotReadIsNoPlan(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	withHandoverHome(t, home)
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/handover.toml"),
		"[[handover]]\nname = \"qa\"\nto = \"elsewhere\"\ndevices = [\"box\"]\npaths = [\"~/work\"]\n")
	missing := filepath.Join(root, "no-such-receipt.txt")
	_, err := runHandoverCmd(t, []string{"handover", "receipt", "qa", missing, "-n"})
	if err == nil || cli.ExitCode(err) != 1 || !strings.Contains(err.Error(), "no-such-receipt.txt") {
		t.Fatalf("got err=%v (exit %d)", err, cli.ExitCode(err))
	}
}

func TestHandoverPurgeDeletesOnlyOwnCopiesAndPackages(t *testing.T) {
	needsPOSIXShell(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	state := filepath.Join(root, "state")
	outside := filepath.Join(root, "outside")
	withHandoverHome(t, home)
	t.Setenv("XDG_STATE_HOME", state)

	retired := filepath.Join(home, ".local/share/linuxmice/retired")
	copyDir := filepath.Join(retired, "handover-qa-20261104-101010")
	writeHandoverFile(t, filepath.Join(outside, "precious.txt"), "precious")
	writeHandoverFile(t, filepath.Join(outside, "dir/keep.txt"), "keep")
	writeHandoverFile(t, filepath.Join(copyDir, "data/deep/file.txt"), "x")
	if err := os.Symlink(filepath.Join(outside, "precious.txt"), filepath.Join(copyDir, "link-to-precious")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "dir"), filepath.Join(copyDir, "link-to-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(copyDir, "link-to-root")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(copyDir, "data/loop")); err != nil {
		t.Fatal(err)
	}
	writeHandoverFile(t, filepath.Join(retired, "handover-qa-old-20261104-101010/keep.txt"), "x")
	writeHandoverFile(t, filepath.Join(retired, "other-thing/keep.txt"), "x")
	writeHandoverFile(t, filepath.Join(home, "handover/qa/not-ours/README.txt"), "no package here")
	for _, p := range [][2]string{
		{"qa-pkg-1", "package P1 of handover qa"},
		{"qa-pkg-5", "package P5 of handover qa"},
	} {
		dir := filepath.Join(home, "handover/qa", p[0])
		writeHandoverFile(t, filepath.Join(dir, "README.txt"), p[1])
		writeHandoverFile(t, filepath.Join(dir, "files.tar"), "files")
		writeHandoverFile(t, filepath.Join(dir, "SHA256SUMS"), "sums")
	}
	writeHandoverFile(t, filepath.Join(home, "handover/qa/mine.txt"), "mine")
	handoverTarUp(t, filepath.Join(home, "handover/qa"), "qa-pkg-1.tar", "qa-pkg-1")
	handoverTarUp(t, filepath.Join(home, "handover/qa"), "qa-pkg-5.tar", "qa-pkg-5", "mine.txt")
	writeHandoverFile(t, filepath.Join(state, "linuxmice/handover/qa/packs.tsv"), fmt.Sprintf(
		"P1\t2026\t1\t2\t%s\nP2\t2026\t1\t2\t%s\nP3\t2026\t1\t2\t/\nP4\t2026\t1\t2\t%s\nP5\t2026\t1\t2\t%s\n",
		filepath.Join(home, "handover/qa/qa-pkg-1"),
		filepath.Join(home, "handover/qa/not-ours"),
		outside,
		filepath.Join(home, "handover/qa/qa-pkg-5"),
	))

	if out, err := runHandoverCmd(t, []string{"handover", "here", "purge", "qa", "--path", "~/qa-data", "-y"}); err != nil {
		t.Fatalf("purge failed: %v\n%s", err, out)
	}
	for _, kept := range []string{
		filepath.Join(outside, "precious.txt"),
		filepath.Join(outside, "dir/keep.txt"),
		filepath.Join(retired, "handover-qa-old-20261104-101010/keep.txt"),
		filepath.Join(retired, "other-thing/keep.txt"),
		filepath.Join(home, "handover/qa/not-ours/README.txt"),
		filepath.Join(home, "handover/qa/qa-pkg-5.tar"),
		filepath.Join(home, "handover/qa/mine.txt"),
	} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("lost %s", kept)
		}
	}
	for _, gone := range []string{
		copyDir,
		filepath.Join(home, "handover/qa/qa-pkg-1"),
		filepath.Join(home, "handover/qa/qa-pkg-1.tar"),
		filepath.Join(home, "handover/qa/qa-pkg-5"),
		filepath.Join(state, "linuxmice/handover/qa"),
	} {
		if _, err := os.Lstat(gone); err == nil {
			t.Errorf("still there: %s", gone)
		}
	}
}

func TestHandoverPurgeRemovesSettingsLinesNamingMovedRepo(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	withHandoverHome(t, home)
	cfg := filepath.Join(home, ".config/linuxmice")
	workstation := filepath.Join(cfg, "workstation.profile")
	other := filepath.Join(cfg, "other.profile")
	writeHandoverFile(t, workstation, "schema 1\nrepo-root ~/code\nrepo acme/kept-tool\nrepo acme/moved-tool\nforgejo-url ssh://git@forge.example\nrepo forgejo/acme/demo-repo\nrepo forgejo/acme/demo-repo-two\n")
	writeHandoverFile(t, other, "schema 1\n# repo forgejo/acme/demo-repo\nrepo forgejo/acme/demo-repo\n")
	today := handoverToday()
	earlier := filepath.Join(cfg, "other.profile.bak-"+today)
	writeHandoverFile(t, earlier, "an earlier backup")

	hereJSON := func(action string) HandoverDeviceState {
		args := []string{"handover", "here", action, "qa", "--path", "~/Documents/forgejo/demo-repo", "--path", "~/code/moved-tool", "--format", "json"}
		if action == "purge" {
			args = append(args, "-y")
		}
		out, err := runHandoverCmd(t, args)
		if err != nil {
			t.Fatalf("%s failed: %v\n%s", action, err, out)
		}
		var st HandoverDeviceState
		if err := json.Unmarshal([]byte(out), &st); err != nil {
			t.Fatalf("json: %v\n%s", err, out)
		}
		return st
	}

	status := hereJSON("status")
	var named []string
	for _, m := range status.Settings {
		named = append(named, fmt.Sprintf("%s:%d %s", filepath.Base(m.File), m.Line, m.Repository))
	}
	want := []string{
		"other.profile:3 ~/Documents/forgejo/demo-repo",
		"workstation.profile:4 ~/code/moved-tool",
		"workstation.profile:6 ~/Documents/forgejo/demo-repo",
	}
	if !slices.Equal(named, want) {
		t.Fatalf("settings = %v, want %v", named, want)
	}

	purged := hereJSON("purge")
	for _, m := range purged.Settings {
		if !strings.HasPrefix(m.Result, "removed, kept ") {
			t.Fatalf("mention not removed: %+v", m)
		}
	}
	wsAfter, _ := os.ReadFile(workstation)
	if string(wsAfter) != "schema 1\nrepo-root ~/code\nrepo acme/kept-tool\nforgejo-url ssh://git@forge.example\nrepo forgejo/acme/demo-repo-two\n" {
		t.Fatalf("workstation after:\n%s", wsAfter)
	}
	otherAfter, _ := os.ReadFile(other)
	if string(otherAfter) != "schema 1\n# repo forgejo/acme/demo-repo\n" {
		t.Fatalf("other after:\n%s", otherAfter)
	}
	if b, _ := os.ReadFile(earlier); string(b) != "an earlier backup" {
		t.Fatal("earlier backup overwritten")
	}
	if b, _ := os.ReadFile(filepath.Join(cfg, "other.profile.bak-"+today+"-2")); !strings.Contains(string(b), "repo forgejo/acme/demo-repo") {
		t.Fatalf("second backup missing: %s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(cfg, "workstation.profile.bak-"+today)); !strings.Contains(string(b), "repo acme/moved-tool") {
		t.Fatalf("workstation backup missing: %s", b)
	}
	again := hereJSON("purge")
	if len(again.Settings) != 0 {
		t.Fatalf("second purge found mentions: %+v", again.Settings)
	}
	if _, err := os.Stat(filepath.Join(cfg, "other.profile.bak-"+today+"-3")); err == nil {
		t.Fatal("second purge wrote a backup")
	}
}

// ---------------------------------------------------------------- extras & Forgejo sandbox

const testFakeDocker = `#!/bin/sh
D="$FAKE_DOCKER"
echo "$*" >> "$D/log"
case "$1 $2" in
  "container inspect")
    name="$5"
    if [ -f "$D/containers/$name" ]; then
      read id status mounts < "$D/containers/$name"; echo "$id /$name $status"; exit 0
    fi
    for f in "$D"/containers/*; do
      [ -f "$f" ] || continue; read id status mounts < "$f"
      case "$id" in "$name"*) echo "$id /$(basename "$f") $status"; exit 0;; esac
    done
    echo "Error: No such container: $name" >&2; exit 1 ;;
  "volume inspect")
    [ -f "$D/volumes/$5" ] && { echo "$5"; exit 0; }
    echo "Error: No such volume: $5" >&2; exit 1 ;;
  "volume rm")
    for f in "$D"/containers/*; do
      [ -f "$f" ] || continue; read id status mounts < "$f"
      case ",$mounts," in *",$3,"*) echo "Error response from daemon: remove $3: volume is in use" >&2; exit 1;; esac
    done
    rm "$D/volumes/$3" && echo "$3"; exit 0 ;;
esac
case "$1" in
  ps)
    want="${5#volume=}"
    for f in "$D"/containers/*; do
      [ -f "$f" ] || continue; read id status mounts < "$f"
      case "$mounts" in *"$want"*) echo "$(basename "$f") $mounts";; esac
    done; exit 0 ;;
  rm)
    for f in "$D"/containers/*; do
      [ -f "$f" ] || continue; read id status mounts < "$f"
      [ "$id" = "$3" ] && { rm "$f"; echo "$3"; exit 0; }
    done
    echo "Error: No such container: $3" >&2; exit 1 ;;
esac
echo "fake docker: unexpected $*" >&2; exit 2
`

const testForgejoToken = "f0rgejotoken0123456789"

type fakeForgejoHead struct {
	repo, kind, name, commit string
}

type handoverExtrasSandbox struct {
	t       *testing.T
	root    string
	home    string
	docker  string
	fleet   string
	forgejo string
	mu      sync.Mutex
	present map[string]bool
	seen    []string
	heads   []fakeForgejoHead
}

func newHandoverExtrasSandbox(t *testing.T, purge string, repos []string) *handoverExtrasSandbox {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	bin := filepath.Join(root, "bin")
	dockerDir := filepath.Join(root, "docker")
	fleet := filepath.Join(root, "fleet")
	for _, d := range []string{
		bin,
		filepath.Join(dockerDir, "containers"),
		filepath.Join(dockerDir, "volumes"),
		fleet,
		filepath.Join(home, ".local/share/linuxmice/retired/handover-qa-20261104-101010/qa-data"),
		filepath.Join(home, ".local/state/linuxmice/handover/qa"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	withHandoverHome(t, home)
	withHandoverDevice(t, "testbox")
	writeScript := func(name, content string) {
		p := filepath.Join(bin, name)
		writeHandoverFile(t, p, content)
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeScript("docker", testFakeDocker)
	writeScript("sudo", fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %s/sudo-log\nexit 1\n", root))
	writeHandoverFile(t, filepath.Join(home, ".local/share/linuxmice/retired/handover-qa-20261104-101010/qa-data/a.txt"), "x")
	writeHandoverFile(t, filepath.Join(fleet, "repos.toml"),
		"selfhosted = [\"forge.example\"]\n\n[[repo]]\nname = \"app-one\"\nfirst_commit = \"0123456789abcdef0123456789abcdef01234567\"\nremotes = [\"ssh://git@forge.example:2222/team/app-one.git\"]\npush = \"selfhosted\"\nnote = \"self-hosted only\"\n\n[[repo]]\nname = \"app-two\"\nremotes = [\"git@forge.example:owner/app-two.git\"]\npush = \"selfhosted\"\n")
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/forgejo-token"), testForgejoToken+"\n")
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/handover.toml"),
		fmt.Sprintf("[[handover]]\nname = \"qa\"\ndevices = [\"testbox\"]\npaths = [\"~/qa-data\"]\n\n[handover.purge]\n%sforgejo_token_file = \"~/.config/linuxmice/forgejo-token\"\n", purge))

	sb := &handoverExtrasSandbox{
		t:       t,
		root:    root,
		home:    home,
		docker:  dockerDir,
		fleet:   fleet,
		present: map[string]bool{},
	}
	for _, r := range repos {
		sb.present[r] = true
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization") == "token "+testForgejoToken
		path := r.URL.RequestURI()
		rest := strings.TrimPrefix(r.URL.Path, "/api/v1/repos/")
		parts := strings.SplitN(rest, "/", 3)
		repo := strings.Join(parts[:min(len(parts), 2)], "/")
		list := ""
		if len(parts) == 3 {
			list = parts[2]
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page <= 0 {
			page = 1
		}
		sb.mu.Lock()
		tokLabel := "no-token"
		if token {
			tokLabel = "token"
		}
		sb.seen = append(sb.seen, fmt.Sprintf("%s %s %s", r.Method, path, tokLabel))
		var ofRepo []fakeForgejoHead
		for _, h := range sb.heads {
			if h.repo == repo {
				ofRepo = append(ofRepo, h)
			}
		}
		hasRepo := sb.present[repo]
		code := http.StatusNotFound
		body := ""
		switch {
		case !token:
			code = http.StatusUnauthorized
		case r.Method == http.MethodGet && list == "" && hasRepo:
			code = http.StatusOK
			body = fmt.Sprintf(`{"empty": %v}`, len(ofRepo) == 0)
		case r.Method == http.MethodGet && (list == "branches" || list == "tags") && hasRepo:
			kind := "branch"
			if list == "tags" {
				kind = "tag"
			}
			var matching []fakeForgejoHead
			for _, h := range ofRepo {
				if h.kind == kind {
					matching = append(matching, h)
				}
			}
			start := (page - 1) * 2
			end := min(start+2, len(matching))
			var items []string
			if start < len(matching) {
				for _, h := range matching[start:end] {
					if kind == "tag" {
						items = append(items, fmt.Sprintf(`{"name":%q,"id":%q,"commit":{"sha":%q}}`, h.name, strings.Repeat("9", 40), h.commit))
					} else {
						items = append(items, fmt.Sprintf(`{"name":%q,"commit":{"id":%q}}`, h.name, h.commit))
					}
				}
			}
			code = http.StatusOK
			body = "[" + strings.Join(items, ",") + "]"
		case r.Method == http.MethodDelete && list == "" && hasRepo:
			delete(sb.present, repo)
			code = http.StatusNoContent
		}
		sb.mu.Unlock()
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	sb.forgejo = srv.URL

	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_DOCKER", dockerDir)
	t.Setenv("LMICE_FLEET", fleet)
	t.Setenv("LMICE_FORGEJO_URL", sb.forgejo)
	return sb
}

func (s *handoverExtrasSandbox) container(name, line string) {
	writeHandoverFile(s.t, filepath.Join(s.docker, "containers", name), line+"\n")
}

func (s *handoverExtrasSandbox) volume(name string) {
	writeHandoverFile(s.t, filepath.Join(s.docker, "volumes", name), "")
}

func (s *handoverExtrasSandbox) head(repo, kind, name, commit string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.heads = append(s.heads, fakeForgejoHead{repo: repo, kind: kind, name: name, commit: commit})
}

func (s *handoverExtrasSandbox) receipt(file string, commits []string) {
	p := filepath.Join(s.root, file)
	writeHandoverFile(s.t, p, strings.Join(commits, "\n")+"\n")
	if out, err := runHandoverCmd(s.t, []string{"handover", "receipt", "qa", p, "-y"}); err != nil {
		s.t.Fatalf("receipt failed: %v\n%s", err, out)
	}
}

func (s *handoverExtrasSandbox) dockerLog() string {
	b, _ := os.ReadFile(filepath.Join(s.docker, "log"))
	return string(b)
}

func (s *handoverExtrasSandbox) forgejoCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

func (s *handoverExtrasSandbox) extrasFromJSON(out string) []HandoverExtra {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &top); err != nil {
		s.t.Fatalf("parse json: %v\n%s", err, out)
	}
	if _, ok := top["handovers"]; ok {
		var rep HandoverReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			s.t.Fatal(err)
		}
		return rep.Handovers[0].Devices[0].Extras
	}
	var dev HandoverDeviceState
	if err := json.Unmarshal([]byte(out), &dev); err != nil {
		s.t.Fatal(err)
	}
	return dev.Extras
}

func findExtra(t *testing.T, extras []HandoverExtra, kind, name string) HandoverExtra {
	t.Helper()
	for _, ex := range extras {
		if ex.Kind == kind && ex.Name == name {
			return ex
		}
	}
	t.Fatalf("no %s %s in %+v", kind, name, extras)
	return HandoverExtra{}
}

func TestHandoverPurgeDeletesExtrasByExactNameAndNeverFollowsLink(t *testing.T) {
	needsPOSIXShell(t)
	sb := newHandoverExtrasSandbox(t,
		"folders = [\"~/kit\", \"~/Mirrors/github/logo.git\", \"~/locked\", \"~/not-here\"]\ncontainers = [\"supa_db\", \"abc\"]\nvolumes = [\"supa_data\"]\nforgejo = [\"mirrors/logo\", \"mirrors/gone\"]\n",
		[]string{"mirrors/logo"},
	)
	outside := filepath.Join(sb.root, "outside")
	writeHandoverFile(t, filepath.Join(outside, "precious.txt"), "precious")
	writeHandoverFile(t, filepath.Join(sb.home, "kit/deep/b.txt"), "b")
	_ = os.Symlink("/", filepath.Join(sb.home, "kit/link-to-root"))
	_ = os.Symlink(filepath.Join(outside, "precious.txt"), filepath.Join(sb.home, "kit/link-out"))
	_ = os.Symlink(outside, filepath.Join(sb.home, "kit/dir-out"))
	writeHandoverFile(t, filepath.Join(sb.home, "Mirrors/github/logo.git/HEAD"), "ref: refs/heads/main\n")
	writeHandoverFile(t, filepath.Join(sb.home, "locked/sub/root-file"), "x")
	_ = os.Chmod(filepath.Join(sb.home, "locked/sub"), 0o500)
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(sb.home, "locked/sub"), 0o700) })

	dbID := strings.Repeat("a", 64)
	otherID := "abc" + strings.Repeat("0", 61)
	sb.container("supa_db", dbID+" exited supa_data")
	sb.container("keep_me", otherID+" running other_data")
	sb.volume("supa_data")
	sb.volume("other_data")

	statusOut, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatalf("status: %v\n%s", err, statusOut)
	}
	looked := sb.extrasFromJSON(statusOut)
	for _, tc := range [][3]string{
		{"container", "supa_db", "present"},
		{"container", "abc", "gone"},
		{"volume", "supa_data", "present"},
		{"folder", "~/kit", "present"},
		{"folder", "~/Mirrors/github/logo.git", "present"},
		{"folder", "~/locked", "present"},
		{"folder", "~/not-here", "gone"},
		{"forgejo", "mirrors/logo", "present"},
		{"forgejo", "mirrors/gone", "gone"},
	} {
		if got := findExtra(t, looked, tc[0], tc[1]); got.State != tc[2] {
			t.Errorf("%s %s: state %q, want %q (%+v)", tc[0], tc[1], got.State, tc[2], got)
		}
	}
	if got := findExtra(t, looked, "volume", "supa_data"); !strings.Contains(got.Detail, "used by supa_db, deleted first") {
		t.Fatalf("volume detail: %+v", got)
	}

	planOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-n"})
	if cli.ExitCode(err) != 0 {
		t.Fatalf("purge -n failed: %v\n%s", err, planOut)
	}
	for _, needle := range []string{
		"would delete",
		"moved-aside copy",
		"container supa_db (exited)",
		"volume supa_data",
		"folder ~/kit (",
		"forgejo mirrors/logo",
		"Not on this device: container abc, folder ~/not-here, forgejo mirrors/gone",
	} {
		if !strings.Contains(planOut, needle) {
			t.Errorf("plan lacks %q:\n%s", needle, planOut)
		}
	}
	for _, call := range sb.forgejoCalls() {
		if !strings.HasPrefix(call, "GET ") {
			t.Fatalf("dry-run called %s", call)
		}
	}

	purgedOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y", "--format", "json"})
	if cli.ExitCode(err) != 1 || !strings.Contains(err.Error(), "not all purged") || !strings.Contains(err.Error(), "folder ~/locked") {
		t.Fatalf("expected locked failure, got err=%v out=%s", err, purgedOut)
	}
	done := sb.extrasFromJSON(purgedOut)
	for _, tc := range [][3]string{
		{"container", "supa_db", "deleted"},
		{"container", "abc", "already gone"},
		{"volume", "supa_data", "deleted"},
		{"folder", "~/kit", "deleted"},
		{"folder", "~/Mirrors/github/logo.git", "deleted"},
		{"folder", "~/not-here", "already gone"},
		{"forgejo", "mirrors/logo", "deleted"},
		{"forgejo", "mirrors/gone", "already gone"},
	} {
		if got := findExtra(t, done, tc[0], tc[1]); got.Result != tc[2] {
			t.Errorf("%s %s: result %q, want %q", tc[0], tc[1], got.Result, tc[2])
		}
	}
	if !strings.HasPrefix(findExtra(t, done, "folder", "~/locked").Result, "failed:") {
		t.Fatal("locked folder should report failed")
	}
	_ = os.Chmod(filepath.Join(sb.home, "locked/sub"), 0o700)
	for _, kept := range []string{
		filepath.Join(outside, "precious.txt"),
		filepath.Join(sb.home, "locked/sub/root-file"),
		filepath.Join(sb.docker, "containers/keep_me"),
		filepath.Join(sb.docker, "volumes/other_data"),
		filepath.Join(sb.home, ".local/state/linuxmice/handover/qa"),
	} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("lost %s", kept)
		}
	}
	for _, gone := range []string{
		filepath.Join(sb.home, "kit"),
		filepath.Join(sb.home, "Mirrors/github/logo.git"),
		filepath.Join(sb.home, ".local/share/linuxmice/retired/handover-qa-20261104-101010"),
		filepath.Join(sb.docker, "containers/supa_db"),
		filepath.Join(sb.docker, "volumes/supa_data"),
	} {
		if _, err := os.Lstat(gone); err == nil {
			t.Errorf("still there: %s", gone)
		}
	}
	dlog := sb.dockerLog()
	if !strings.Contains(dlog, "rm --force "+dbID) || strings.Contains(dlog, otherID[:12]) {
		t.Fatalf("docker log wrong:\n%s", dlog)
	}
	if _, err := os.Stat(filepath.Join(sb.root, "sudo-log")); err == nil {
		t.Fatal("sudo was asked")
	}
	calls := sb.forgejoCalls()
	if !slices.Contains(calls, "DELETE /api/v1/repos/mirrors/logo token") {
		t.Fatalf("missing DELETE call: %v", calls)
	}
	for _, out := range []string{statusOut, planOut, purgedOut} {
		if strings.Contains(out, testForgejoToken) {
			t.Fatal("token was printed")
		}
	}
}

func TestHandoverPurgeRefusesEveryTrapAndDeletesNothing(t *testing.T) {
	needsPOSIXShell(t)
	sb := newHandoverExtrasSandbox(t,
		"folders = [\"~/kit\", \"~/to-root\", \"~/via/inside\", \"~/repo/sub\", \"~/Documents\", \"~/.config\", \"~/.config/linuxmice/ca\", \"~/afile\"]\ncontainers = [\"supa_db\"]\nvolumes = [\"shared\"]\nforgejo = [\"mirrors/logo\", \"team/app-one\", \"someone/app-two\"]\n",
		[]string{"mirrors/logo", "team/app-one", "someone/app-two"},
	)
	outside := filepath.Join(sb.root, "outside")
	writeHandoverFile(t, filepath.Join(outside, "inside/precious.txt"), "precious")
	writeHandoverFile(t, filepath.Join(sb.home, "kit/a.txt"), "a")
	_ = os.Symlink("/", filepath.Join(sb.home, "to-root"))
	_ = os.Symlink(outside, filepath.Join(sb.home, "via"))
	_ = os.MkdirAll(filepath.Join(sb.home, "repo/.git"), 0o755)
	_ = os.MkdirAll(filepath.Join(sb.home, "repo/sub"), 0o755)
	_ = os.MkdirAll(filepath.Join(sb.home, "Documents/site/.git"), 0o755)
	writeHandoverFile(t, filepath.Join(sb.home, "afile"), "x")
	writeHandoverFile(t, filepath.Join(sb.home, ".config/linuxmice/ca/ca.key"), "secret")
	sb.container("supa_db", strings.Repeat("a", 64)+" exited supa_data")
	sb.container("web", strings.Repeat("b", 64)+" running shared")
	sb.volume("shared")

	statusOut, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatalf("status: %v\n%s", err, statusOut)
	}
	looked := sb.extrasFromJSON(statusOut)
	for _, tc := range [][3]string{
		{"folder", "~/to-root", "is a link"},
		{"folder", "~/via/inside", "~/via is a link"},
		{"folder", "~/repo/sub", "~/repo is a git checkout"},
		{"folder", "~/Documents", "holds the git checkout ~/Documents/site"},
		{"folder", "~/.config", "holds lmice's own"},
		{"folder", "~/.config/linuxmice/ca", "is in or holds lmice's own"},
		{"folder", "~/afile", "not a folder"},
		{"volume", "shared", "in use by web"},
		{"forgejo", "team/app-one", "rule for it (app-one: self-hosted only)"},
		{"forgejo", "someone/app-two", "rule for it (app-two)"},
	} {
		got := findExtra(t, looked, tc[0], tc[1])
		if got.State != "refused" || !strings.Contains(got.Detail, tc[2]) {
			t.Errorf("%s %s: got %+v, want refused with %q", tc[0], tc[1], got, tc[2])
		}
	}
	if findExtra(t, looked, "folder", "~/kit").State != "present" || findExtra(t, looked, "forgejo", "mirrors/logo").State != "present" {
		t.Fatal("valid extras should still be present")
	}

	purgedOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y", "--format", "json"})
	if cli.ExitCode(err) != 1 {
		t.Fatalf("expected exit 1, got %v\n%s", err, purgedOut)
	}
	var dev HandoverDeviceState
	if err := json.Unmarshal([]byte(purgedOut), &dev); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dev.Result, "not purged, nothing was deleted: 10 extra(s) refused") {
		t.Fatalf("unexpected result: %s", dev.Result)
	}
	for _, kept := range []string{
		filepath.Join(sb.home, "kit/a.txt"),
		filepath.Join(sb.home, "repo/sub"),
		filepath.Join(sb.home, "Documents/site/.git"),
		filepath.Join(sb.home, ".config/linuxmice/handover.toml"),
		filepath.Join(sb.home, ".config/linuxmice/ca/ca.key"),
		filepath.Join(outside, "inside/precious.txt"),
		filepath.Join(sb.home, ".local/share/linuxmice/retired/handover-qa-20261104-101010/qa-data/a.txt"),
		filepath.Join(sb.home, ".local/state/linuxmice/handover/qa"),
		filepath.Join(sb.docker, "containers/supa_db"),
		filepath.Join(sb.docker, "volumes/shared"),
	} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("lost %s", kept)
		}
	}
	if strings.Contains(sb.dockerLog(), " rm") {
		t.Fatalf("docker rm ran on refused purge: %s", sb.dockerLog())
	}
	for _, call := range sb.forgejoCalls() {
		if !strings.HasPrefix(call, "GET /api/v1/repos/mirrors/logo ") && !strings.HasPrefix(call, "GET /api/v1/repos/mirrors/logo/") {
			t.Errorf("covered repo asked on Forgejo: %s", call)
		}
	}
	settings := filepath.Join(sb.home, ".config/linuxmice/handover.toml")
	for _, tc := range [][2]string{
		{"folders = [\"/etc\"]\n", "start with ~/"},
		{"folders = [\"~/../outside\"]\n", "without .."},
		{"containers = [\"db;rm -rf ~\"]\n", "not a Docker name"},
		{"forgejo = [\"owner/../x\"]\n", "not a Forgejo repository"},
		{"folder = [\"~/kit\"]\n", "unknown field"},
	} {
		writeHandoverFile(t, settings, fmt.Sprintf("[[handover]]\nname = \"qa\"\ndevices = [\"testbox\"]\npaths = [\"~/qa-data\"]\n\n[handover.purge]\n%sforgejo_token_file = \"~/.config/linuxmice/forgejo-token\"\n", tc[0]))
		_, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y"})
		if err == nil || !strings.Contains(err.Error(), tc[1]) {
			t.Errorf("%q: got %v, want %q", tc[0], err, tc[1])
		}
	}
}

func handoverSandboxGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func handoverChecklistCommand(t *testing.T, text, start string, repl [][2]string) string {
	t.Helper()
	line := ""
	for _, raw := range strings.Split(text, "\n") {
		tr := strings.TrimSpace(raw)
		if strings.HasPrefix(tr, start) {
			line = tr
			break
		}
	}
	if line == "" {
		t.Fatalf("no line starting with %q in checklist", start)
	}
	for _, r := range repl {
		line = strings.ReplaceAll(line, r[0], r[1])
	}
	cmd := exec.Command("sh", "-c", line)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("checklist command %q: %v\n%s", line, err, out)
	}
	return string(out)
}

func TestHandoverForgejoRepositoryGoesOnceReceiptHoldsEveryBranchAndTag(t *testing.T) {
	needsPOSIXShell(t)
	sb := newHandoverExtrasSandbox(t, "forgejo = [\"crew/stage\"]\n", []string{"crew/stage"})
	origin := filepath.Join(sb.root, "origin")
	_ = os.MkdirAll(origin, 0o755)
	handoverSandboxGit(t, origin, "init", "-q", "-b", "main")
	for _, step := range [][2]string{{"a.txt", "one"}, {"b.txt", "two"}, {"c.txt", "three"}} {
		switch step[1] {
		case "two":
			handoverSandboxGit(t, origin, "tag", "-a", "v1", "-m", "first")
			handoverSandboxGit(t, origin, "checkout", "-q", "-b", "feature")
		case "three":
			handoverSandboxGit(t, origin, "checkout", "-q", "--detach")
		}
		writeHandoverFile(t, filepath.Join(origin, step[0]), step[1])
		handoverSandboxGit(t, origin, "add", ".")
		handoverSandboxGit(t, origin, "commit", "-q", "-m", step[1])
	}
	handoverSandboxGit(t, origin, "tag", "loose")
	handoverSandboxGit(t, origin, "checkout", "-q", "main")
	for _, h := range [][3]string{
		{"branch", "main", "main"},
		{"branch", "feature", "feature"},
		{"tag", "v1", "v1^{commit}"},
		{"tag", "loose", "loose"},
	} {
		sb.head("crew/stage", h[0], h[1], handoverSandboxGit(t, origin, "rev-parse", h[2]))
	}

	statusOut, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	stage := findExtra(t, sb.extrasFromJSON(statusOut), "forgejo", "crew/stage")
	if stage.State != "refused" || !strings.HasPrefix(stage.Detail, "not received: no receipt holds 4 of its 2 branches and 2 tags: branch main (") || len(stage.Heads) != 4 {
		t.Fatalf("unexpected stage: %+v", stage)
	}

	listedOut, err := runHandoverCmd(t, []string{"handover", "checklist", "qa", "--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	var report HandoverChecklistReport
	if err := json.Unmarshal([]byte(listedOut), &report); err != nil {
		t.Fatal(err)
	}
	textBytes, err := os.ReadFile(report.File)
	if err != nil {
		t.Fatal(err)
	}
	text := string(textBytes)
	if strings.Contains(text, testForgejoToken) {
		t.Fatal("token in checklist")
	}
	btCount := 0
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "B\t") || strings.HasPrefix(l, "T\t") {
			btCount++
		}
	}
	if btCount != 4 || !strings.Contains(text, "clone: "+sb.forgejo+"/crew/stage.git") {
		t.Fatalf("checklist B/T count=%d", btCount)
	}

	receiver := filepath.Join(sb.root, "receiver")
	_ = os.MkdirAll(receiver, 0o755)
	have := filepath.Join(sb.root, "have.txt")
	lacking := func() string {
		writeHandoverFile(t, have, "")
		for _, start := range []string{"find FOLDER... -type f", "find FOLDER... -name .git"} {
			handoverChecklistCommand(t, text, start, [][2]string{{"FOLDER...", receiver}, {"have.txt", have}})
		}
		return handoverChecklistCommand(t, text, "awk -F'\\t' 'FILENAME==ARGV[1]", [][2]string{{"have.txt", have}, {"CHECKLIST.txt", report.File}})
	}
	if before := strings.TrimSpace(lacking()); len(strings.Split(before, "\n")) != 4 {
		t.Fatalf("expected 4 lacking before clone:\n%s", before)
	}
	clone := filepath.Join(receiver, "stage")
	handoverSandboxGit(t, receiver, "clone", "-q", origin, "stage")
	handoverSandboxGit(t, clone, "fetch", "-q", "origin", "--tags")
	if got := lacking(); got != "" {
		t.Fatalf("clone lacks heads:\n%s", got)
	}
	if got := handoverChecklistCommand(t, text, "awk -F'\\t' '/^[BT]", [][2]string{{"OWNER/NAME", "crew/stage"}, {"CHECKLIST.txt", report.File}, {"CLONE", clone}}); got != "" {
		t.Fatalf("one-clone check failed:\n%s", got)
	}
	if out, err := runHandoverCmd(t, []string{"handover", "receipt", "qa", have, "-y"}); err != nil {
		t.Fatalf("receipt: %v\n%s", err, out)
	}
	status2, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	stage = findExtra(t, sb.extrasFromJSON(status2), "forgejo", "crew/stage")
	if stage.State != "present" || !strings.Contains(stage.Detail, "received: a receipt holds the commit of each of its 2 branches and 2 tags") {
		t.Fatalf("after receipt: %+v", stage)
	}
	planOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-n"})
	if cli.ExitCode(err) != 0 || !strings.Contains(planOut, "  forgejo crew/stage (on http://") || !strings.Contains(planOut, "; received: a receipt holds") {
		t.Fatalf("purge -n: %v\n%s", err, planOut)
	}
	purgedOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y", "--format", "json"})
	if err != nil {
		t.Fatalf("purge -y: %v\n%s", err, purgedOut)
	}
	if findExtra(t, sb.extrasFromJSON(purgedOut), "forgejo", "crew/stage").Result != "deleted" {
		t.Fatal("expected crew/stage deleted")
	}
	if !slices.Contains(sb.forgejoCalls(), "DELETE /api/v1/repos/crew/stage token") {
		t.Fatal("DELETE call missing")
	}
	for _, out := range []string{statusOut, listedOut, status2, planOut, purgedOut} {
		if strings.Contains(out, testForgejoToken) {
			t.Fatal("token leaked")
		}
	}
}

func TestHandoverPurgeNamesBranchOrTagReceiptLacksAndDeletesNothing(t *testing.T) {
	sb := newHandoverExtrasSandbox(t, "folders = [\"~/kit\"]\nforgejo = [\"mirrors/app\", \"mirrors/site\"]\n", []string{"mirrors/app", "mirrors/site"})
	writeHandoverFile(t, filepath.Join(sb.home, "kit/a.txt"), "a")
	id := func(ch string) string { return strings.Repeat(ch, 40) }
	for _, h := range [][4]string{
		{"mirrors/app", "branch", "main", "1"},
		{"mirrors/app", "branch", "dev", "2"},
		{"mirrors/app", "tag", "v1", "3"},
		{"mirrors/site", "branch", "main", "4"},
		{"mirrors/site", "branch", "b1", "6"},
		{"mirrors/site", "branch", "b2", "7"},
		{"mirrors/site", "branch", "b3", "8"},
		{"mirrors/site", "tag", "v2", "5"},
	} {
		sb.head(h[0], h[1], h[2], id(h[3]))
	}
	sb.receipt("r1.txt", []string{id("1"), id("3"), id("4"), id("6"), id("7"), id("8")})

	statusOut, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	looked := sb.extrasFromJSON(statusOut)
	app := findExtra(t, looked, "forgejo", "mirrors/app")
	site := findExtra(t, looked, "forgejo", "mirrors/site")
	if app.State != "refused" || !strings.Contains(app.Detail, "no receipt holds 1 of its 2 branches and 1 tag: branch dev (222222222222)") || strings.Contains(app.Detail, "branch main") {
		t.Fatalf("app: %+v", app)
	}
	if site.State != "refused" || !strings.Contains(site.Detail, "no receipt holds 1 of its 4 branches and 1 tag: tag v2 (555555555555)") || len(site.Heads) != 5 {
		t.Fatalf("site: %+v", site)
	}
	if !slices.Contains(sb.forgejoCalls(), "GET /api/v1/repos/mirrors/site/branches?limit=50&page=3 token") {
		t.Fatalf("pagination missed page 3: %v", sb.forgejoCalls())
	}

	planOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-n"})
	if cli.ExitCode(err) != 0 || !strings.Contains(planOut, "would delete nothing: 2 extra(s) refused") {
		t.Fatalf("plan: %v\n%s", err, planOut)
	}
	purgedOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y", "--format", "json"})
	if cli.ExitCode(err) != 1 || !strings.Contains(purgedOut, "not purged, nothing was deleted: 2 extra(s) refused") {
		t.Fatalf("expected exit 1 refused, got %v\n%s", err, purgedOut)
	}
	if _, err := os.Stat(filepath.Join(sb.home, "kit/a.txt")); err != nil {
		t.Fatal("refused purge deleted kit")
	}

	// Remaining receipts arrive, then a late branch is pushed after receipt.
	sb.receipt("r2.txt", []string{id("2"), id("5")})
	sb.head("mirrors/app", "branch", "late", id("a"))
	status2, _ := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	looked2 := sb.extrasFromJSON(status2)
	if findExtra(t, looked2, "forgejo", "mirrors/site").State != "present" {
		t.Fatal("site should be present")
	}
	if !strings.Contains(findExtra(t, looked2, "forgejo", "mirrors/app").Detail, "branch late (aaaaaaaaaaaa)") {
		t.Fatal("late branch not named")
	}
	sb.receipt("r3.txt", []string{id("a")})
	purged2, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y", "--format", "json"})
	if err != nil {
		t.Fatalf("final purge failed: %v\n%s", err, purged2)
	}
	done := sb.extrasFromJSON(purged2)
	if findExtra(t, done, "forgejo", "mirrors/app").Result != "deleted" || findExtra(t, done, "forgejo", "mirrors/site").Result != "deleted" {
		t.Fatalf("done: %+v", done)
	}
	if _, err := os.Stat(filepath.Join(sb.home, "kit")); err == nil {
		t.Fatal("kit still exists")
	}
}

func TestHandoverOnlyRuleWithPushNowhereLetsForgejoRepositoryGo(t *testing.T) {
	sb := newHandoverExtrasSandbox(t, "forgejo = [\"team/app-one\", \"crew/stage\", \"team/lib\"]\n", []string{"team/app-one", "crew/stage", "team/lib"})
	writeHandoverFile(t, filepath.Join(sb.fleet, "repos.toml"),
		"selfhosted = [\"forge.example\"]\n\n[[repo]]\nname = \"app-one\"\nremotes = [\"ssh://git@forge.example:2222/team/app-one.git\"]\npush = \"selfhosted\"\n\n[[repo]]\nname = \"stage\"\nremotes = [\"ssh://git@forge.example:2222/crew/stage.git\"]\npush = \"nowhere\"\nnote = \"moved to the receiver\"\n\n[[repo]]\nname = \"lib\"\nremotes = [\"https://forge.example/team/lib.git\"]\npush = [\"forge.example/team/\"]\n")
	id := func(ch string) string { return strings.Repeat(ch, 40) }
	sb.head("team/app-one", "branch", "main", id("1"))
	sb.head("crew/stage", "branch", "main", id("2"))
	sb.head("team/lib", "branch", "main", id("3"))
	sb.receipt("all.txt", []string{id("1"), id("2"), id("3")})

	statusOut, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatal(err)
	}
	looked := sb.extrasFromJSON(statusOut)
	for _, tc := range [][2]string{{"team/app-one", "app-one"}, {"team/lib", "lib"}} {
		got := findExtra(t, looked, "forgejo", tc[0])
		if got.State != "refused" || !strings.Contains(got.Detail, fmt.Sprintf("has a rule for it (%s", tc[1])) {
			t.Fatalf("%s: %+v", tc[0], got)
		}
	}
	stage := findExtra(t, looked, "forgejo", "crew/stage")
	if stage.State != "present" || !strings.Contains(stage.Detail, `push = "nowhere": the owner moved it off this fleet's servers`) {
		t.Fatalf("stage: %+v", stage)
	}
	for _, call := range sb.forgejoCalls() {
		if !strings.Contains(call, "/repos/crew/stage") {
			t.Fatalf("covered repo asked on Forgejo: %s", call)
		}
	}
	if _, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y", "--format", "json"}); cli.ExitCode(err) != 1 {
		t.Fatalf("expected refusal, got %v", err)
	}

	writeHandoverFile(t, filepath.Join(sb.home, ".config/linuxmice/handover.toml"),
		"[[handover]]\nname = \"qa\"\ndevices = [\"testbox\"]\npaths = [\"~/qa-data\"]\n\n[handover.purge]\nforgejo = [\"crew/stage\"]\nforgejo_token_file = \"~/.config/linuxmice/forgejo-token\"\n")
	planOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-n"})
	if cli.ExitCode(err) != 0 || !strings.Contains(planOut, `push = "nowhere"`) {
		t.Fatalf("plan: %v\n%s", err, planOut)
	}
	purgedOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "-y", "--format", "json"})
	if err != nil {
		t.Fatalf("purge: %v\n%s", err, purgedOut)
	}
	if findExtra(t, sb.extrasFromJSON(purgedOut), "forgejo", "crew/stage").Result != "deleted" {
		t.Fatal("crew/stage not deleted")
	}
}

// ---------------------------------------------------------------- plain-mode remote Mac sandbox

func TestHandoverDeviceWithoutHandoverInLmiceIsHandedOverFromHere(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX SSH/Mac tool sandbox")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	remote := filepath.Join(root, "remote")
	bin := filepath.Join(root, "bin")
	mac := filepath.Join(root, "macbin")
	tmpDir := filepath.Join(root, "tmp")
	for _, d := range []string{filepath.Join(home, ".config/linuxmice"), filepath.Join(remote, ".local/bin"), bin, mac, tmpDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	withHandoverHome(t, home)
	withHandoverDevice(t, "testbox")

	writeExec := func(p, content string) {
		writeHandoverFile(t, p, content)
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	realTool := func(name string) string {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("missing tool %s", name)
		}
		return p
	}
	writeExec(filepath.Join(bin, "tailscale"), "#!/bin/sh\nexit 1\n")
	writeExec(filepath.Join(bin, "ssh"), "#!/bin/sh\nfor last do :; done\ncd \"$PLAIN_HOME\" || exit 255\nexec env -i HOME=\"$PLAIN_HOME\" PATH=\"$PLAIN_PATH\" TMPDIR=\"$PLAIN_TMP\" PLAIN_LOG=\"$PLAIN_LOG\" GIT_CONFIG_NOSYSTEM=1 sh -c \"$last\"\n")
	writeExec(filepath.Join(bin, "scp"), "#!/bin/sh\nr=\nfor a do [ \"$a\" = -r ] && r=-r; done\nn=$#\neval \"src=\\${$((n - 1))}\"\neval \"dst=\\${$n}\"\ncase $src in *@*:*) src=$PLAIN_HOME/${src#*:} ;; esac\ncase $dst in *@*:*) dst=$PLAIN_HOME/${dst#*:} ;; esac\nexec cp $r \"$src\" \"$dst\"\n")
	writeExec(filepath.Join(remote, ".local/bin/lmice"), "#!/bin/sh\nprintf '%s\\n' '{\"error\":{\"code\":\"usage\",\"message\":\"lmice handover is not in lmice on macOS (its Go part alone) yet; here: guide, health (lmice guide)\",\"hint\":\"\"}}'\nexit 2\n")

	for _, tool := range []string{
		"sh", "find", "xargs", "awk", "git", "tar", "mkdir", "mv", "rm", "chmod", "cat", "head",
		"tr", "df", "dirname", "basename", "mktemp", "grep", "readlink", "wc", "du", "cut", "env",
		"sed", "cp", "ls", "sort",
	} {
		_ = os.Symlink(realTool(tool), filepath.Join(mac, tool))
	}
	writeExec(filepath.Join(mac, "stat"), fmt.Sprintf("#!/bin/sh\nprintf 'stat\\n' >> \"$PLAIN_LOG\"\nif [ \"$1\" != -f ]; then echo \"stat: illegal option -- ${1#-}\" >&2; exit 1; fi\nfmt=$(printf '%%s' \"$2\" | sed -e 's/%%z/%%s/g' -e 's/%%m/%%Y/g' -e 's/%%N/%%n/g')\nshift 2\n[ \"$1\" = -- ] && shift\nexec %s --printf \"$fmt\\n\" -- \"$@\"\n", realTool("stat")))
	writeExec(filepath.Join(mac, "shasum"), fmt.Sprintf("#!/bin/sh\nprintf 'shasum\\n' >> \"$PLAIN_LOG\"\n[ \"$1\" = -a ] && [ \"$2\" = 256 ] || { echo 'shasum: -a 256 only here' >&2; exit 2; }\nshift 2\nexec %s \"$@\"\n", realTool("sha256sum")))
	writeExec(filepath.Join(mac, "uname"), "#!/bin/sh\necho Darwin\n")

	cfgPath := filepath.Join(root, "fleet.toml")
	writeHandoverFile(t, cfgPath, "schema_version = 1\n\n[[devices]]\nid = \"plainmac\"\ntarget = \"tester@plainmac.invalid\"\n")
	_ = os.Chmod(cfgPath, 0o600)
	keyPath := filepath.Join(root, "id_ed25519")
	writeHandoverFile(t, keyPath, "private")
	_ = os.Chmod(keyPath, 0o600)
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/handover.toml"),
		"[[handover]]\nname = \"qa\"\ndevices = [\"testbox\", \"plainmac\"]\npaths = [\"~/work\", \"~/notes.txt\", \"~/gone\", \"~/handover/qa\"]\nskip = [\"hf\"]\n\n[handover.purge]\nfolders = [\"~/kit\"]\n")

	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LINUXMICE_SSH_BIN", filepath.Join(bin, "ssh"))
	t.Setenv("LINUXMICE_SCP_BIN", filepath.Join(bin, "scp"))
	t.Setenv("LINUXMICE_FLEET_CONFIG", cfgPath)
	t.Setenv("LINUXMICE_FLEET_KEY", keyPath)
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(root, "holds.json"))
	t.Setenv("PLAIN_HOME", remote)
	t.Setenv("PLAIN_TMP", tmpDir)
	t.Setenv("PLAIN_LOG", filepath.Join(root, "mac-tools.log"))

	for f, text := range map[string]string{
		"work/a.txt":             "alpha",
		"work/sub/b.txt":         "beta",
		"work/empty.txt":         "",
		"work/.DS_Store":         "litter",
		"work/node_modules/m.js": "module",
		"work/venv-x/pyvenv.cfg": "home = /usr",
		"work/venv-x/lib.py":     "lib",
		"work/hf/data.bin":       "public",
		"work/repo/.gitignore":   "dist/\n",
		"work/repo/r.txt":        "r",
		"notes.txt":              "notes",
		"kit/k.txt":              "kit",
		"handover/qa/voice.md":   "voice",
		"handover/qa/checklist-qa-20261116-120000.txt": "a checklist",
	} {
		writeHandoverFile(t, filepath.Join(remote, f), text)
	}
	repo := filepath.Join(remote, "work/repo")
	handoverSandboxGit(t, repo, "init", "-q", "-b", "main")
	handoverSandboxGit(t, repo, "add", ".")
	handoverSandboxGit(t, repo, "commit", "-q", "-m", "one")
	commit := handoverSandboxGit(t, repo, "rev-parse", "HEAD")
	writeHandoverFile(t, filepath.Join(repo, "dist/out.js"), "built")
	writeHandoverFile(t, filepath.Join(repo, "build/keep.js"), "keep")
	_ = os.Symlink("a.txt", filepath.Join(remote, "work/link"))

	shaOf := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	macState := func(out string) HandoverDeviceState {
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(out), &top); err != nil {
			t.Fatalf("json: %v\n%s", err, out)
		}
		if _, ok := top["handovers"]; ok {
			var rep HandoverReport
			if err := json.Unmarshal([]byte(out), &rep); err != nil {
				t.Fatal(err)
			}
			for _, d := range rep.Handovers[0].Devices {
				if d.Device == "plainmac" {
					return d
				}
			}
			t.Fatalf("no plainmac in %+v", rep)
		}
		var dev HandoverDeviceState
		if err := json.Unmarshal([]byte(out), &dev); err != nil {
			t.Fatal(err)
		}
		return dev
	}
	stateFile := func(f string) string {
		return filepath.Join(remote, ".local/state/linuxmice/handover/qa", f)
	}

	// Linux tools first, then macOS tools: identical cache.
	t.Setenv("PLAIN_PATH", "/usr/bin:/bin")
	linuxOut, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatalf("linux status: %v\n%s", err, linuxOut)
	}
	if macState(linuxOut).Verdict != "not-received" {
		t.Fatalf("expected not-received: %s", linuxOut)
	}
	cacheBytes, err := os.ReadFile(stateFile("hashes.tsv"))
	if err != nil || !strings.Contains(string(cacheBytes), shaOf("alpha")+"\t5\t") {
		t.Fatalf("cache: %v %s", err, cacheBytes)
	}
	_ = os.Remove(stateFile("hashes.tsv"))

	t.Setenv("PLAIN_PATH", mac)
	macOut, err := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if err != nil {
		t.Fatalf("mac status: %v\n%s", err, macOut)
	}
	macCache, _ := os.ReadFile(stateFile("hashes.tsv"))
	if string(macCache) != string(cacheBytes) {
		t.Fatalf("mac cache differed:\n%s\nvs\n%s", macCache, cacheBytes)
	}
	toolsLog, _ := os.ReadFile(filepath.Join(root, "mac-tools.log"))
	if !strings.Contains(string(toolsLog), "stat") || !strings.Contains(string(toolsLog), "shasum") {
		t.Fatalf("mac tools log: %s", toolsLog)
	}
	st := macState(macOut)
	if st.Verdict != "not-received" || st.Missing != 7 {
		t.Fatalf("mac status: %+v", st)
	}
	if len(st.CommitsMissing) == 0 || st.CommitsMissing[0] != "~/work/repo "+commit {
		t.Fatalf("commits missing: %v", st.CommitsMissing)
	}
	if len(st.Extras) == 0 || st.Extras[0].State != "present" {
		t.Fatalf("extras: %+v", st.Extras)
	}

	// Checklist
	listOut, err := runHandoverCmd(t, []string{"handover", "checklist", "qa", "--format", "json"})
	if err != nil {
		t.Fatalf("checklist: %v\n%s", err, listOut)
	}
	var chk HandoverChecklistReport
	if err := json.Unmarshal([]byte(listOut), &chk); err != nil {
		t.Fatal(err)
	}
	chkText, _ := os.ReadFile(chk.File)
	if !strings.Contains(string(chkText), fmt.Sprintf("F\t%s\tnot-sent\t5\tplainmac\t~/work/a.txt", shaOf("alpha"))) {
		t.Fatalf("checklist missing alpha:\n%s", chkText)
	}

	// Pack on Mac
	packOut, err := runHandoverCmd(t, []string{"handover", "pack", "qa", "--device", "plainmac", "-y", "--format", "json"})
	if err != nil {
		t.Fatalf("pack: %v\n%s", err, packOut)
	}
	st = macState(packOut)
	if !strings.HasPrefix(st.Result, "packed ") || st.Missing != 0 || st.Sent != 7 {
		t.Fatalf("after pack: %+v", st)
	}
	var pkgDir string
	entries, _ := os.ReadDir(filepath.Join(remote, "handover/qa"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "qa-plainmac-") {
			pkgDir = filepath.Join(remote, "handover/qa", e.Name())
			break
		}
	}
	if pkgDir == "" {
		t.Fatal("package folder missing on Mac")
	}
	receiver := filepath.Join(root, "receiver")
	_ = os.MkdirAll(receiver, 0o755)
	cmd := exec.Command("tar", "-xf", filepath.Join(pkgDir, "files.tar"))
	cmd.Dir = receiver
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("unpack: %v\n%s", err, out)
	}
	sumsData, _ := os.ReadFile(filepath.Join(pkgDir, "SHA256SUMS"))
	writeHandoverFile(t, filepath.Join(receiver, "SHA256SUMS"), string(sumsData))
	chkCmd := exec.Command("sha256sum", "-c", "SHA256SUMS")
	chkCmd.Dir = receiver
	if out, err := chkCmd.CombinedOutput(); err != nil {
		t.Fatalf("sha256sum -c: %v\n%s", err, out)
	}
	// One-file tar beside package folder
	pkgName := filepath.Base(pkgDir)
	oneFile := pkgName + ".tar"
	handoverTarUp(t, filepath.Join(remote, "handover/qa"), oneFile, pkgName, "voice.md")
	stExtra, _ := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if macState(stExtra).Missing != 1 {
		t.Fatalf("tar with extra file should count as missing: %+v", macState(stExtra))
	}
	handoverTarUp(t, filepath.Join(remote, "handover/qa"), oneFile, pkgName)
	stClean, _ := runHandoverCmd(t, []string{"handover", "status", "qa", "--format", "json"})
	if macState(stClean).Missing != 0 {
		t.Fatalf("pure package tar should be skipped: %+v", macState(stClean))
	}

	// Stick not mounted -> refused; stick exists -> packs
	writeHandoverFile(t, filepath.Join(remote, "work/late.txt"), "late")
	if _, err := runHandoverCmd(t, []string{"handover", "pack", "qa", "--device", "plainmac", "--to", "~/stick", "-y", "--format", "json"}); err == nil || !strings.Contains(err.Error(), "no folder") {
		t.Fatalf("missing stick should fail: %v", err)
	}
	_ = os.MkdirAll(filepath.Join(remote, "stick"), 0o755)
	if out, err := runHandoverCmd(t, []string{"handover", "pack", "qa", "--device", "plainmac", "--to", "~/stick", "-y", "--format", "json"}); err != nil {
		t.Fatalf("stick pack: %v\n%s", err, out)
	}
	stickEntries, _ := os.ReadDir(filepath.Join(remote, "stick"))
	stickDir := filepath.Join(remote, "stick", stickEntries[0].Name())
	stickTar := stickDir + ".tar"
	handoverTarUp(t, filepath.Join(remote, "stick"), filepath.Base(stickTar), filepath.Base(stickDir))
	unpackLate := exec.Command("tar", "-xf", filepath.Join(stickDir, "files.tar"))
	unpackLate.Dir = receiver
	if out, err := unpackLate.CombinedOutput(); err != nil {
		t.Fatalf("unpack late: %v\n%s", err, out)
	}

	// Clear refused before receipt
	planClear, err := runHandoverCmd(t, []string{"handover", "clear", "qa", "--device", "plainmac", "-n"})
	if cli.ExitCode(err) != 0 || !strings.Contains(planClear, "Clear of handover qa on plainmac would refuse: not-received") {
		t.Fatalf("clear -n before receipt: %v\n%s", err, planClear)
	}
	// Make receipt from receiver
	receiptPath := filepath.Join(root, "receipt.txt")
	mkReceipt := exec.Command("sh", "-c", `find work notes.txt handover -type f -not -path '*/.git/*' -exec sha256sum {} + > "$1" && git -C work/repo rev-list --all >> "$1"`, "sh", receiptPath)
	mkReceipt.Dir = receiver
	mkReceipt.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := mkReceipt.CombinedOutput(); err != nil {
		t.Fatalf("make receipt: %v\n%s", err, out)
	}
	if out, err := runHandoverCmd(t, []string{"handover", "receipt", "qa", receiptPath, "-y", "--format", "json"}); err != nil {
		t.Fatalf("receipt: %v\n%s", err, out)
	}
	// LaunchAgent naming path blocks clear
	plist := filepath.Join(remote, "Library/LaunchAgents/x.plist")
	writeHandoverFile(t, plist, fmt.Sprintf("<string>%s/work/run.sh</string>\n", remote))
	if _, err := runHandoverCmd(t, []string{"handover", "clear", "qa", "--device", "plainmac", "-y"}); err == nil || !strings.Contains(err.Error(), "x.plist names ~/work") {
		t.Fatalf("expected launchd block, got %v", err)
	}
	_ = os.Remove(plist)

	// Clear succeeds
	clearOut, err := runHandoverCmd(t, []string{"handover", "clear", "qa", "--device", "plainmac", "-y", "--format", "json"})
	if err != nil {
		t.Fatalf("clear: %v\n%s", err, clearOut)
	}
	if macState(clearOut).Verdict != "cleared" {
		t.Fatalf("after clear: %s", clearOut)
	}

	// Purge -n and -y
	purgePlan, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "--device", "plainmac", "-n"})
	if cli.ExitCode(err) != 0 || !strings.Contains(purgePlan, "Purge of handover qa on plainmac would delete:") || !strings.Contains(purgePlan, "folder ~/kit (1 file(s)") {
		t.Fatalf("purge plan: %v\n%s", err, purgePlan)
	}
	purgeOut, err := runHandoverCmd(t, []string{"handover", "purge", "qa", "--device", "plainmac", "-y", "--format", "json"})
	if err != nil {
		t.Fatalf("purge: %v\n%s", err, purgeOut)
	}
	stFinal := macState(purgeOut)
	if stFinal.Verdict != "nothing-here" || stFinal.Extras[0].Result != "deleted" {
		t.Fatalf("final state: %+v", stFinal)
	}
	for _, gone := range []string{stickDir, stickTar, filepath.Join(remote, "kit"), filepath.Join(remote, ".local/state/linuxmice/handover/qa")} {
		if _, err := os.Lstat(gone); err == nil {
			t.Errorf("still exists: %s", gone)
		}
	}
}

func TestHandoverDataBoundary(t *testing.T) {
	home := t.TempDir()
	withHandoverHome(t, home)
	mark := filepath.Join(home, ".config/linuxmice/data.toml")
	writeHandoverFile(t, mark, "data = \"local\"\n")
	for _, tc := range []struct {
		rest    []string
		want    string
		refused bool
	}{
		{nil, dataShows, false},
		{[]string{"status"}, dataShows, false},
		{[]string{"find"}, dataShows, false},
		{[]string{"checklist", "qa"}, dataShows, false},
		{[]string{"pack", "qa"}, dataMoves, true},
		{[]string{"receipt", "qa", "f"}, dataSettings, false},
		{[]string{"clear", "qa"}, dataMachine, false},
		{[]string{"purge", "qa"}, dataMachine, false},
		{[]string{"here", "status", "qa"}, dataShows, false},
		{[]string{"here", "pack", "qa"}, dataMoves, true},
		{[]string{"here", "clear", "qa"}, dataMachine, false},
		{[]string{"here", "purge", "qa"}, dataMachine, false},
	} {
		got := commandData(cmdHandover, tc.rest)
		if got != tc.want {
			t.Errorf("handover %v: data %q, want %q", tc.rest, got, tc.want)
		}
		c := cmdHandover
		c.Data = got
		err := moveGuard(c)
		if (err != nil) != tc.refused {
			t.Errorf("handover %v: refused=%v (%v), want %v", tc.rest, err != nil, err, tc.refused)
		}
	}
	// Module gate: when handover module is off, frontDoor refuses it.
	linuxFrontDoor(t)
	writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/modules.toml"), modulesFreshFile())
	if _, err := frontDoor([]string{"handover", "status"}); err == nil || !strings.Contains(err.Error(), "the handover module") {
		t.Fatalf("expected module refusal, got %v", err)
	}
}

func init() {
	// Keep time import used in tests if needed.
	_ = time.Second
}

func TestHandoverPackSafeguards(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"marked", []string{"here", "--path", "~/fixture", "pack", "qa"}, "data = \"local\""},
		{"preview", []string{"here", "pack", "qa", "--path", "~/fixture", "-n"}, "plan"},
		{"empty", []string{"here", "pack", "qa", "--path", "~/fixture", "--to="}, "--to"},
		{"outer", []string{"pack", "qa", "--to", ""}, "--to"},
		{"duplicate", []string{"pack", "qa", "--to", "~/one", "--to=~/two"}, "--to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			withHandoverHome(t, home)
			withHandoverDevice(t, "testbox")
			t.Setenv("LINUXMICE_FLEET_CONFIG", filepath.Join(home, "missing.toml"))
			writeHandoverFile(t, filepath.Join(home, "fixture", "file.txt"), "example")
			if tc.name == "marked" {
				writeHandoverFile(t, filepath.Join(home, ".config/linuxmice/data.toml"), "data = \"local\"\n")
			}
			out, err := runHandoverCmd(t, append([]string{"handover"}, tc.args...))
			if tc.want == "plan" {
				if cli.ExitCode(err) != 0 {
					t.Errorf("preview: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want %q, got %v, %s", tc.want, err, out)
			}
			if _, err := os.Stat(filepath.Join(home, "handover")); !os.IsNotExist(err) {
				t.Errorf("unexpected package directory: %v", err)
			}
		})
	}
}
