package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func wsStrPtr(s string) *string { return &s }

func u64Ptr(v uint64) *uint64 { return &v }

func withRepoComponents(t *testing.T) {
	t.Helper()
	old := componentsDir
	componentsDir = func() string { return filepath.Join("..", "components") }
	t.Cleanup(func() { componentsDir = old })
}

// --- Identity & Path Tests (identity.rs, handoff.rs, collect.rs) ---

func TestWorkspaceIdentityRemotesAndPaths(t *testing.T) {
	canonical := wsNormalizeRemote("https://github.com/owner/linuxmice.git")
	if canonical != "owner/linuxmice" {
		t.Fatalf("canonical = %q", canonical)
	}
	for _, r := range []string{
		"git@github.com:owner/linuxmice.git",
		"git@github-work:owner/linuxmice",
		"https://github.com/OWNER/LinuxMice/",
	} {
		if got := wsNormalizeRemote(r); got != canonical {
			t.Errorf("wsNormalizeRemote(%q) = %q, want %q", r, got, canonical)
		}
	}
	if got := wsNormalizeRemote("ssh://git@forgejo.example.org:2222/oldlaptop/example-site.git"); got != "oldlaptop/example-site" {
		t.Errorf("forgejo ssh = %q", got)
	}
	if got := wsNormalizeRemote("https://forgejo.example/oldlaptop/example-site"); got != "oldlaptop/example-site" {
		t.Errorf("forgejo https = %q", got)
	}

	// Local-path remotes name no repository.
	for _, local := range []string{".", "../app", "/srv/git/app.git", "file:///srv/git/app.git"} {
		if id, ok := wsRemoteIdentity(local); ok || id != "" {
			t.Errorf("wsRemoteIdentity(%q) = (%q, %v), want false", local, id, ok)
		}
	}
	if id, ok := wsRemoteIdentity("git@github.com:me/app.git"); !ok || id != "me/app" {
		t.Errorf("wsRemoteIdentity github = (%q, %v)", id, ok)
	}

	// Home-relative paths work whether or not the shell expanded ~.
	home := "/Users/jane"
	if rel, ok := wsHomeRelative("~/Documents/x/", home); !ok || rel != "Documents/x" {
		t.Errorf("tilde: (%q, %v)", rel, ok)
	}
	if rel, ok := wsHomeRelative("/Users/jane/Documents/x", home); !ok || rel != "Documents/x" {
		t.Errorf("abs: (%q, %v)", rel, ok)
	}
	for _, bad := range []string{"/etc/passwd", "~/", "~/../other"} {
		if rel, ok := wsHomeRelative(bad, home); ok {
			t.Errorf("wsHomeRelative(%q) = (%q, true), want false", bad, rel)
		}
	}

	// Human bytes formatting.
	if got := wsHumanBytes(512); got != "512 B" {
		t.Errorf("512 = %q", got)
	}
	if got := wsHumanBytes(2048); got != "2.0 KB" {
		t.Errorf("2048 = %q", got)
	}
	if got := wsHumanBytes(5 * 1024 * 1024); got != "5.0 MB" {
		t.Errorf("5MB = %q", got)
	}
}

func TestWorkspaceSanitizeRemoteAndPathValidation(t *testing.T) {
	cases := [][2]string{
		{"https://github.com/owner/linuxmice.git", "https://github.com/owner/linuxmice.git"},
		{"https://user:tok@github.com/a/b.git", "https://github.com/a/b.git"},
		{"ssh://git@example.org:2222/a/b", "ssh://example.org:2222/a/b"},
		{"http://server.example.ts.net:3000/owner/x", "http://server.example.ts.net:3000/owner/x"},
		{"file:///srv/git/x.git", "file:///srv/git/x.git"},
		{"git@github.com:owner/x.git", "git@github.com:owner/x.git"},
	}
	for _, tc := range cases {
		if got, ok := wsSanitizeRemote(tc[0]); !ok || got != tc[1] {
			t.Errorf("wsSanitizeRemote(%q) = (%q, %v), want %q", tc[0], got, ok, tc[1])
		}
	}
	for _, bad := range []string{"user:pw@host:x", "https://a b"} {
		if _, ok := wsSanitizeRemote(bad); ok {
			t.Errorf("wsSanitizeRemote(%q) should fail", bad)
		}
	}

	// Path validation rejects escape and home root.
	home := "/home/test"
	if _, err := wsExpandPath("~/Documents", home); err != nil {
		t.Errorf("expand ~/Documents: %v", err)
	}
	for _, bad := range []string{"~/../etc", "~", "/etc"} {
		if _, err := wsExpandPath(bad, home); err == nil {
			t.Errorf("expand(%q) should fail", bad)
		}
	}

	// Package names are bounded and safe.
	if !wsValidPackageName("linuxmice-test") || !wsValidPackageName("libc6:amd64") {
		t.Error("valid package names rejected")
	}
	if wsValidPackageName("apt;rm -rf /") {
		t.Error("unsafe package name accepted")
	}

	// Root repository owns all worktree entries.
	repo := GitRepository{RootID: "workspace:repo", Path: "", Head: wsStrPtr(strings.Repeat("a", 40)), Branch: wsStrPtr("main")}
	if !wsIsInsideRepository("workspace:repo", "src/main.rs", []GitRepository{repo}) {
		t.Error("root repo should own src/main.rs")
	}

	// Private file created with 0600 mode.
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		p := filepath.Join(dir, "profile")
		if err := wsWritePrivateFile(p, []byte("data ~/Documents\n")); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %o, want 0600", info.Mode().Perm())
		}
	}
}

// --- Workstation Profile Tests (linuxmice-core/src/continuity.rs) ---

func TestWorkspaceWorkstationProfileParser(t *testing.T) {
	prof, err := wsParseWorkstationProfile(
		"schema 1\nrole workstation\nexternal mise\nexternal hermes\nrepo owner/project\ncomponent linuxmice\ndata ~/.config/tool\npanel-height 64\ngroup-windows false\nwindow-title-display application\npanel-icon-size 48\nautostart-disabled sample.desktop\n",
	)
	if err != nil {
		t.Fatalf("parse valid profile: %v", err)
	}
	if prof.SchemaVersion != 1 || !slices.Equal(prof.Roles, []string{"workstation"}) ||
		!slices.Equal(prof.Repositories, []string{"owner/project"}) ||
		!slices.Equal(prof.Externals, []string{"mise", "hermes"}) ||
		!slices.Equal(prof.DataPaths, []string{"~/.config/tool"}) ||
		prof.PanelHeight == nil || *prof.PanelHeight != 64 ||
		prof.GroupWindows == nil || *prof.GroupWindows != false ||
		prof.WindowTitleDisplay != "application" || prof.PanelIconSize != "48" {
		t.Fatalf("unexpected profile: %+v", prof)
	}

	// External plain names.
	if p2, err := wsParseWorkstationProfile("schema 1\nrole workstation\nexternal mise\nexternal some-tool2\n"); err != nil || !slices.Equal(p2.Externals, []string{"mise", "some-tool2"}) {
		t.Fatalf("plain external: %+v %v", p2, err)
	}
	for _, bad := range []string{"a;b", "$(id)", "Upper", "-x", "a b"} {
		if _, err := wsParseWorkstationProfile("schema 1\nrole workstation\nexternal mise\nexternal " + bad + "\n"); err == nil {
			t.Errorf("external %q should fail", bad)
		}
	}

	// Shell & GTK settings.
	p3, err := wsParseWorkstationProfile("schema 1\nrole workstation\nshell-path ~/.local/bin\nshell-path ~/.bun/bin\nshell-path ~/.grok/bin\ngtk-theme Adwaita\ngtk-icon-theme Mint-Y\n")
	if err != nil || len(p3.ShellPaths) != 3 || p3.GTKTheme != "Adwaita" || p3.GTKIconTheme != "Mint-Y" {
		t.Fatalf("shell/gtk: %+v %v", p3, err)
	}

	// Pins and forgejo-url.
	p4, err := wsParseWorkstationProfile("schema 1\nrole workstation\npin org.gnome.Terminal.desktop\npin my_app-2.desktop\nrepo forgejo/owner/project\nforgejo-url ssh://git@forgejo.example.org:2222\n")
	if err != nil || len(p4.Pins) != 2 || p4.ForgeURL != "ssh://git@forgejo.example.org:2222" {
		t.Fatalf("pins/forge: %+v %v", p4, err)
	}
	for _, bad := range []string{
		"schema 1\nrole workstation\nsecret token\n",
		"schema 1\nrole workstation extra\n",
		"schema 1\nrole workstation\nautostart a.desktop\nautostart-disabled a.desktop\n",
		"schema 1\nrole workstation\nrepo github/owner/repo/extra\n",
		"schema 1\nrole workstation\ncomponent linuxmice\n",
		"schema 1\nrole workstation\ndata /etc/passwd\n",
		"schema 1\nrole workstation\ndata ~\n",
		"schema 1\nrole workstation\npanel-height +64\n",
		"schema 1\nrole workstation\nrepo forgejo/owner/project\n",
	} {
		if _, err := wsParseWorkstationProfile(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

// --- Junk Integration Tests (junk.rs) ---

func TestWorkspaceJunkValidationAndFolders(t *testing.T) {
	j := wsNewJunk()
	if err := j.take("w", `{"schema_version":"t.other.v1","junk":[]}`); err == nil {
		t.Error("other schema should fail")
	}
	if err := j.take("w", "not json"); err == nil {
		t.Error("invalid json should fail")
	}
	for _, bad := range []string{"../x", "/etc", "a//b", "a/./b", "a/..", ""} {
		if err := j.take("w", `{"schema_version":"t.classify.v1","junk":[{"path":"`+bad+`","rule":"r"}]}`); err == nil {
			t.Errorf("bad path %q should fail", bad)
		}
	}
	if err := j.take("w", `{"schema_version":"t.classify.v1","junk":[{"path":"a","rule":"r","dir":true},{"path":"../x","rule":"r"}]}`); err == nil {
		t.Error("mixed valid+invalid should fail")
	}
	if len(j.Judged) != 0 || len(j.Paths) != 0 || len(j.Dirs) != 0 {
		t.Error("failed take left partial state")
	}
	if err := j.take("", `{"schema_version":"t.classify.v1","junk":[{"path":".","rule":"r","dir":true}]}`); err == nil {
		t.Error("whole home as junk should fail")
	}
	if err := j.take("w", `{"schema_version":"t.classify.v1","junk":[{"path":".","rule":"r"}]}`); err != nil {
		t.Fatalf("dot under w: %v", err)
	}
	if !j.leftOut("w", "w") || j.leftOut("v", "w") {
		t.Error("leftOut mismatch")
	}

	j2 := wsNewJunk()
	if err := j2.take("w", `{"schema_version":"t.classify.v1","junk":[{"path":"app/node_modules","rule":"r","dir":true},{"path":"x.log","rule":"r"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := j2.take("", `{"schema_version":"t.classify.v1","junk":[{"path":"wx/dist","rule":"r","dir":true}]}`); err != nil {
		t.Fatal(err)
	}
	if got := j2.foldersUnder("w"); !slices.Equal(got, []string{"w/app/node_modules"}) {
		t.Errorf("foldersUnder(w) = %v", got)
	}
	if len(j2.foldersUnder("")) != 2 || len(j2.foldersUnder("v")) != 0 {
		t.Errorf("foldersUnder root/v mismatch")
	}

	j3 := wsNewJunk()
	if !strings.HasPrefix(j3.byLine(), "lmice's own list (no integration") {
		t.Errorf("byLine empty = %q", j3.byLine())
	}
	j3.By = "tool"
	if j3.byLine() != "tool" {
		t.Errorf("byLine clean = %q", j3.byLine())
	}
	j3.Unjudged = append(j3.Unjudged, [2]string{"a", "too old"})
	if !strings.Contains(j3.byLine(), "~/a: too old") {
		t.Errorf("byLine unjudged = %q", j3.byLine())
	}
}

// --- Relate Tests (relate.rs) ---

func TestWorkspaceRelateLinesAndAnswers(t *testing.T) {
	a := strings.Repeat("a", 40)
	text, asked := wsRelateLines([]wsRelateQuestion{
		{"~/Documents/my app", a, "HEAD"},
		{"~/x\ty", "a", "b"},
		{"/abs", "--all", "b"},
		{"/abs", "c", "d"},
	})
	want := "~/Documents/my app\t" + a + "\tHEAD\n/abs\tc\td\n"
	if text != want || !slices.Equal(asked, []int{0, 3}) {
		t.Fatalf("lines = %q, asked = %v", text, asked)
	}

	var data struct {
		Relations []wsRelation `json:"relations"`
	}
	raw := `{"relations":[{"relation":"behind","ahead":0,"behind":2,"only_a":[],"only_b":[{"id":"1","subject":"s"}]},{"relation":"missing"}]}`
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatal(err)
	}
	behind, missing := data.Relations[0], data.Relations[1]
	if !behind.holdsBoth() || !behind.aInB() || behind.Ahead != 0 || behind.Behind != 2 || behind.OnlyB[0].Subject != "s" {
		t.Fatalf("behind = %+v", behind)
	}
	if missing.holdsBoth() || missing.aInB() {
		t.Fatalf("missing = %+v", missing)
	}
	for rel, wantIn := range map[string]bool{"equal": true, "ahead": false, "diverged": false, "unrelated": false} {
		if (wsRelation{Relation: rel}).aInB() != wantIn {
			t.Errorf("%s aInB mismatch", rel)
		}
	}

	// Nothing to ask asks nothing.
	ans, err := wsRelate("", "nowhere", false, nil, 0)
	if err != nil || len(ans) != 0 {
		t.Fatalf("empty relate: %v %v", ans, err)
	}
	ans, err = wsRelate("", "nowhere", false, []wsRelateQuestion{{"~/x\ny", "a", "b"}}, 0)
	if err != nil || len(ans) != 1 || ans[0].Relation != "missing" {
		t.Fatalf("odd relate: %v %v", ans, err)
	}
}

// --- Git Facts Tests (git_facts.rs) ---

func TestWorkspaceGitFactsParsingAndBatching(t *testing.T) {
	withRepoComponents(t)
	id := func(ch string) string { return strings.Repeat(ch, 40) }
	f := &wsGitFactsEntry{
		Head:            wsStrPtr(id("a")),
		Branch:          wsStrPtr("main"),
		Upstream:        wsStrPtr("origin/main"),
		Ahead:           2,
		Behind:          1,
		Origin:          wsStrPtr("ssh://example.org:2222/o/x"),
		Changed:         3,
		Untracked:       1,
		Stashes:         []string{id("b")},
		UnpushedCommits: 2,
		UnpushedTips:    []string{id("c")},
		IgnoredState:    []string{".env"},
		Fingerprints:    []string{"sha256:" + strings.Repeat("d", 64) + " a.txt"},
		Tree:            wsStrPtr(id("e")),
		CarryTrees:      []string{id("f")},
	}
	repo, ok := wsRepoFromFacts("data:Documents", "x", wsGitFactsAnswer{Path: "/home/u/Documents/github/x", State: "ahead", Facts: f})
	if !ok || repo.Error != nil || !repo.Dirty || repo.ChangedEntries != 3 || repo.UntrackedEntries != 1 ||
		repo.Ahead != 2 || repo.Behind != 1 || repo.StashEntries != 1 || len(repo.StashCommits) != 1 ||
		repo.LocalOnlyCommits != 2 || repo.DirtyTree == nil || *repo.DirtyTree != id("e") || !slices.Equal(repo.CarryTrees, []string{id("f")}) {
		t.Fatalf("filled repo = %+v (ok=%v)", repo, ok)
	}

	// Clean checkout.
	clean, ok := wsRepoFromFacts("data:Documents", "y", wsGitFactsAnswer{Path: "/home/u/y", State: "current", Facts: &wsGitFactsEntry{}})
	if !ok || clean.Dirty || clean.DirtyFingerprints != nil {
		t.Fatalf("clean = %+v", clean)
	}

	// Limits: >64 stashes keep count without ids; unpushed_tips capped at 64.
	var manyStashes, manyTips []string
	for i := 0; i < 65; i++ {
		manyStashes = append(manyStashes, strings.Repeat("a", 38)+string([]byte{'0' + byte(i/10), '0' + byte(i%10)}))
	}
	for i := 0; i < 70; i++ {
		manyTips = append(manyTips, strings.Repeat("b", 38)+string([]byte{'0' + byte(i/10), '0' + byte(i%10)}))
	}
	many, _ := wsRepoFromFacts("data:Documents", "z", wsGitFactsAnswer{State: "current", Facts: &wsGitFactsEntry{Stashes: manyStashes, UnpushedTips: manyTips}})
	if many.StashEntries != 65 || len(many.StashCommits) != 0 || len(many.LocalOnlyTips) != wsMaxRepositoryFacts {
		t.Fatalf("many limits: stashes=%d/%d tips=%d", many.StashEntries, len(many.StashCommits), len(many.LocalOnlyTips))
	}

	// Missing / old / status_error / invalid facts.
	if _, ok := wsRepoFromFacts("r", "x", wsGitFactsAnswer{State: "missing"}); ok {
		t.Error("missing should return false")
	}
	old, _ := wsRepoFromFacts("r", "x", wsGitFactsAnswer{State: "current", Facts: nil})
	if old.Error == nil || !strings.HasPrefix(*old.Error, wsGitOffPrefix) || !old.Dirty {
		t.Fatalf("old = %+v", old)
	}
	bad, _ := wsRepoFromFacts("r", "x", wsGitFactsAnswer{State: "current", Facts: &wsGitFactsEntry{Head: wsStrPtr("not-a-commit"), Origin: wsStrPtr("https://user:secret@example.org/x")}})
	if bad.Error == nil || !strings.HasPrefix(*bad.Error, "the answer had facts lmice cannot use") || bad.Head != nil || bad.Remote != nil {
		t.Fatalf("bad = %+v", bad)
	}

	// Off error populates every repository and warns once.
	var warnings []string
	offMsg := "git management is off: tool not installed"
	found := []wsFoundRepo{
		{RootID: "workspace:Documents/github", Path: "a", Dir: "/home/u/Documents/github/a"},
		{RootID: "workspace:Documents/github", Path: "b", Dir: "/home/u/Documents/github/b"},
	}
	list := wsReadGitReposWith(nil, offMsg, found, &warnings)
	if len(list) != 2 || len(warnings) != 1 || warnings[0] != offMsg {
		t.Fatalf("off: list=%d warnings=%v", len(list), warnings)
	}

	if runtime.GOOS != "windows" {
		// Batched tool call with clean environment.
		dir := t.TempDir()
		askedFile := filepath.Join(dir, "asked")
		fake := filepath.Join(dir, "fake-git")
		head := strings.Repeat("a", 40)
		script := "#!/bin/sh\necho \"$PATH $*\" > " + shellQuote(askedFile) + "\n" +
			"printf '{\"component\":\"example.git\",\"data\":{\"checkouts\":['\n" +
			"sep=''; seen=''\n" +
			"for a in \"$@\"; do\n" +
			"  if [ \"$seen\" = 1 ]; then printf '%s{\"path\":\"%s\",\"state\":\"current\",\"facts\":{\"head\":\"" + head + "\"}}' \"$sep\" \"$a\"; sep=','; fi\n" +
			"  [ \"$a\" = -- ] && seen=1\n" +
			"done\necho ']}}'\n"
		if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		a, ok := bridgeFor(componentsDir(), wsGitFactsCapability, nil)
		if !ok {
			t.Fatal("missing git.checkouts.facts provider in components/")
		}
		tool := &wsBridgeLocalTool{Program: fake, Words: append(slices.Clone(a.Words), a.JSON...), Bridge: a}
		warnings = nil
		res := wsReadGitReposWith(tool, "", []wsFoundRepo{
			{RootID: "workspace:Documents/github", Path: "a", Dir: "/home/u/Documents/github/a"},
			{RootID: "workspace:Documents/github", Path: "b c", Dir: "/home/u/Documents/github/b c"},
		}, &warnings)
		if len(warnings) != 0 || len(res) != 2 || res[0].Head == nil || *res[0].Head != head {
			t.Fatalf("batched: warnings=%v res=%+v", warnings, res)
		}
		askedRaw, err := os.ReadFile(askedFile)
		if err != nil {
			t.Fatal(err)
		}
		wantAsked := "/usr/local/bin:/usr/bin:/bin checkouts --no-fetch --facts --format json -- /home/u/Documents/github/a /home/u/Documents/github/b c"
		if strings.TrimSpace(string(askedRaw)) != wantAsked {
			t.Errorf("asked = %q, want %q", strings.TrimSpace(string(askedRaw)), wantAsked)
		}
	}
}

// --- Manifest Integration Tests (ported from crates/lmice/tests/cli.rs + handoff.rs) ---

func TestWorkspaceManifestBoundedEndpointLocalAndHashesOnce(t *testing.T) {
	withRepoComponents(t)
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_JUNK_TOOL", "")
	root := filepath.Join(home, "docs")
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "file.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("nested/file.txt", filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
	}

	// Detailed JSON via CLI.
	var detBuf bytes.Buffer
	if err := runWorkspace(cli.Options{JSON: true, Rest: []string{"manifest", "--root", root, "--details"}}, &detBuf); err != nil {
		t.Fatalf("manifest --details: %v", err)
	}
	var details WorkspaceManifest
	if err := json.Unmarshal(detBuf.Bytes(), &details); err != nil {
		t.Fatalf("unmarshal details: %v\n%s", err, detBuf.String())
	}
	if details.SchemaVersion != wsManifestSchema || len(details.Roots) != 1 || !details.Roots[0].Present || !details.Complete {
		t.Fatalf("details header: %+v", details)
	}
	wantDigest := "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	foundFile, foundLink := false, false
	for _, e := range details.Entries {
		if e.Path == "nested/file.txt" && e.Kind == "file" && e.Digest != nil && *e.Digest == wantDigest {
			foundFile = true
		}
		if e.Path == "link" && e.Kind == "symlink" {
			foundLink = true
		}
	}
	if !foundFile {
		t.Fatalf("hashed nested/file.txt not found in %+v", details.Entries)
	}
	if runtime.GOOS != "windows" && !foundLink {
		t.Fatalf("symlink not recorded without following in %+v", details.Entries)
	}

	// Summary JSON hides paths and entries.
	var sumBuf bytes.Buffer
	if err := runWorkspace(cli.Options{JSON: true, Rest: []string{"manifest", "--root", root}}, &sumBuf); err != nil {
		t.Fatalf("manifest summary: %v", err)
	}
	var summary WorkspaceManifest
	if err := json.Unmarshal(sumBuf.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Home != "<endpoint-home>" || summary.Roots[0].Path != "<endpoint-local>" || strings.Contains(sumBuf.String(), root) {
		t.Fatalf("summary leaked local path: %s", sumBuf.String())
	}
	if len(summary.Entries) != 0 || summary.FileCount != 1 {
		t.Fatalf("summary counts: entries=%d files=%d", len(summary.Entries), summary.FileCount)
	}

	// Text format includes key fields.
	var txtBuf bytes.Buffer
	if err := runWorkspace(cli.Options{Rest: []string{"manifest", "--root", root}}, &txtBuf); err != nil {
		t.Fatalf("manifest text: %v", err)
	}
	if !strings.Contains(txtBuf.String(), "lmice workspace manifest: linuxmice.workspace.manifest.v1") {
		t.Errorf("text output = %q", txtBuf.String())
	}
}

func TestWorkspaceManifestLeavesOutJunkIntegrationJudged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell script test")
	}
	withRepoComponents(t)
	home := t.TempDir()
	setTestHome(t, home)
	root := filepath.Join(home, "junkroot")
	for file, text := range map[string]string{
		"vendor/lib/real.go":      "package lib",
		"build/notes.txt":         "real notes",
		"app/node_modules/x/i.js": "x",
		"app/dist/out.js":         "x",
		"app/src/main.js":         "x",
		"run.log":                 "x",
	} {
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tool := filepath.Join(home, "junk-tool")
	runManifest := func(answer string) WorkspaceManifest {
		if err := os.WriteFile(tool, []byte("#!/bin/sh\n"+answer+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("LMICE_JUNK_TOOL", tool)
		var buf bytes.Buffer
		if err := runWorkspace(cli.Options{JSON: true, Rest: []string{"manifest", "--root", root, "--details"}}, &buf); err != nil {
			t.Fatalf("manifest: %v", err)
		}
		var m WorkspaceManifest
		if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	filePaths := func(m WorkspaceManifest) []string {
		var out []string
		for _, e := range m.Entries {
			if e.Kind == "file" {
				out = append(out, e.Path)
			}
		}
		slices.Sort(out)
		return out
	}

	judged := runManifest(`echo '{"schema_version":"t.classify.v1","junk":[{"path":"app/node_modules","dir":true,"rule":"r"},{"path":"app/dist","dir":true,"rule":"r"},{"path":"run.log","dir":false,"rule":"r"}]}'`)
	if got := filePaths(judged); !slices.Equal(got, []string{"app/src/main.js", "build/notes.txt", "vendor/lib/real.go"}) {
		t.Fatalf("judged paths = %v", got)
	}
	if !slices.Contains(judged.Capabilities, wsJunkCapability) || !judged.Complete {
		t.Fatalf("judged caps/complete = %v %v", judged.Capabilities, judged.Complete)
	}

	for _, answer := range []string{
		"echo usage >&2; exit 2",
		`echo '{"schema_version":"t.classify.v1","junk":[{"path":"../x"}]}'`,
	} {
		fb := runManifest(answer)
		if got := filePaths(fb); !slices.Equal(got, []string{"app/src/main.js", "run.log"}) {
			t.Fatalf("fallback (%s) paths = %v", answer, got)
		}
		if slices.Contains(fb.Capabilities, wsJunkCapability) {
			t.Fatalf("fallback (%s) should not claim files.junk", answer)
		}
		hasWarn := false
		for _, w := range fb.Warnings {
			if strings.Contains(w, "lmice's own list of rebuildable folders was used") {
				hasWarn = true
			}
		}
		if !hasWarn {
			t.Fatalf("fallback (%s) missing warning: %v", answer, fb.Warnings)
		}
	}
}

func TestWorkspaceManifestReadsRepositoriesThroughIntegrationOrSaysOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell script test")
	}
	withRepoComponents(t)
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_JUNK_TOOL", "")
	root := filepath.Join(home, "repos")
	repoDir := filepath.Join(root, "app")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	initCmd := exec.Command("git", "init", "-q", repoDir)
	initCmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}

	// Empty PATH without integration binary -> git management is off.
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)
	var offBuf bytes.Buffer
	if err := runWorkspace(cli.Options{JSON: true, Rest: []string{"manifest", "--root", root, "--details"}}, &offBuf); err != nil {
		t.Fatalf("manifest off: %v", err)
	}
	var off WorkspaceManifest
	if err := json.Unmarshal(offBuf.Bytes(), &off); err != nil {
		t.Fatal(err)
	}
	if len(off.Repositories) != 1 || off.Repositories[0].Path != "app" || !off.Repositories[0].Dirty || off.Repositories[0].Head != nil {
		t.Fatalf("off repo = %+v", off.Repositories)
	}
	if off.Repositories[0].Error == nil || !strings.HasPrefix(*off.Repositories[0].Error, wsGitOffPrefix) {
		t.Fatalf("off error = %v", off.Repositories[0].Error)
	}

	// Stand-in provider binary in PATH.
	prov, ok := bridgeFor(componentsDir(), wsGitFactsCapability, nil)
	if !ok {
		t.Fatal("missing git.checkouts.facts provider")
	}
	head := strings.Repeat("a", 40)
	standIn := filepath.Join(emptyBin, prov.Command)
	script := "#!/bin/sh\n" +
		"printf '{\"component\":\"example.git\",\"data\":{\"checkouts\":['\n" +
		"sep=''; seen=''\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$seen\" = 1 ]; then printf '%s{\"path\":\"%s\",\"state\":\"ahead\",\"facts\":{\"head\":\"" + head + "\",\"branch\":\"main\",\"ahead\":1,\"unpushed_commits\":1,\"unpushed_tips\":[\"" + head + "\"]}}' \"$sep\" \"$a\"; sep=','; fi\n" +
		"  [ \"$a\" = -- ] && seen=1\n" +
		"done\necho ']}}'\n"
	if err := os.WriteFile(standIn, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	var readBuf bytes.Buffer
	if err := runWorkspace(cli.Options{JSON: true, Rest: []string{"manifest", "--root", root, "--details"}}, &readBuf); err != nil {
		t.Fatalf("manifest read: %v", err)
	}
	var read WorkspaceManifest
	if err := json.Unmarshal(readBuf.Bytes(), &read); err != nil {
		t.Fatal(err)
	}
	r := read.Repositories[0]
	if r.Error != nil || r.Head == nil || *r.Head != head || r.Branch == nil || *r.Branch != "main" || r.Dirty || r.LocalOnlyCommits != 1 || read.RepositoryCount != 1 {
		t.Fatalf("read repo = %+v", r)
	}
}

// --- Retire Tests (retire.rs) ---

func makeTestManifest(device string, entries []struct {
	path string
	size uint64
	mod  uint64
}, repos []GitRepository) WorkspaceManifest {
	home := "/home/" + device
	var ents []ManifestEntry
	for _, e := range entries {
		kind := "file"
		sz := e.size
		if e.size == ^uint64(0) {
			kind = "directory"
			sz = 0
		}
		d := "meta:" + strings.TrimSpace(string(rune('0')))
		_ = d
		meta := "meta:" + u64Str(sz) + ":" + u64Str(e.mod)
		var dig *string
		if kind == "file" {
			dig = &meta
		}
		m := e.mod
		ents = append(ents, ManifestEntry{
			RootID:                "data:Documents",
			Path:                  e.path,
			Kind:                  kind,
			Size:                  sz,
			Digest:                dig,
			ModifiedAtUnixSeconds: &m,
		})
	}
	return WorkspaceManifest{
		SchemaVersion: wsManifestSchema,
		Device:        device,
		Home:          home,
		Capabilities:  []string{wsRetireFactsCapability, wsFastManifestCapability},
		Roots: []ContinuityRoot{{
			ID:           "data:Documents",
			Path:         filepath.Join(home, "Documents"),
			RelativeHome: "Documents",
			Kind:         "data",
			Present:      true,
		}},
		Entries:         ents,
		EntryCount:      uint64(len(ents)),
		FileCount:       uint64(len(ents)),
		Repositories:    repos,
		RepositoryCount: uint64(len(repos)),
		Warnings:        []string{},
		Complete:        true,
	}
}

func u64Str(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestWorkspaceRetireLogic(t *testing.T) {
	withRepoComponents(t)
	if got := wsUnreadWarnings([]string{"unreadable directory a", "unreadable directory b", "c"}); got != "unreadable directory a; unreadable directory b; and 1 more" {
		t.Errorf("unread = %q", got)
	}
	if got := wsUnreadWarnings(nil); got != "no warning says why" {
		t.Errorf("unread empty = %q", got)
	}

	// Junk judged apart.
	dev := makeTestManifest("sparebox", nil, nil)
	succ := makeTestManifest("homeserver", nil, nil)
	if _, ok := wsJunkJudgedApart(&dev, &succ); ok {
		t.Error("neither judged should not warn")
	}
	dev.Capabilities = append(dev.Capabilities, wsJunkCapability)
	finding, ok := wsJunkJudgedApart(&dev, &succ)
	if !ok || finding.Severity != "warning" || finding.Code != "junk-judged-apart" || finding.Location != "homeserver" {
		t.Fatalf("junk apart = %+v %v", finding, ok)
	}
	if finding.Suggestion == nil || !strings.Contains(*finding.Suggestion, "--device homeserver") {
		t.Fatalf("junk apart suggestion = %v", finding.Suggestion)
	}
	succ.Capabilities = append(succ.Capabilities, wsJunkCapability)
	if _, ok := wsJunkJudgedApart(&dev, &succ); ok {
		t.Error("both judged should not warn")
	}

	// File comparison blocks only when missing or newer on device.
	devFiles := makeTestManifest("sparebox", []struct {
		path string
		size uint64
		mod  uint64
	}{
		{"same.txt", 10, 100},
		{"scans/only-here.pdf", 2048, 100},
		{"notes/edited.md", 12, 500},
		{"notes/stale.md", 12, 100},
	}, nil)
	succFiles := makeTestManifest("homeserver", []struct {
		path string
		size uint64
		mod  uint64
	}{
		{"same.txt", 10, 100},
		{"notes/edited.md", 11, 400},
		{"notes/stale.md", 14, 900},
		{"only-on-successor.txt", 1, 1},
	}, nil)
	var findings []RetireFinding
	var gaps []wsGap
	var counts RetireCounts
	wsCheckFiles(&devFiles, &succFiles, true, &findings, &gaps, &counts)
	if counts.FilesOnlyOnDevice != 1 || counts.FilesNewerOnDevice != 1 || counts.FilesOlderOnDevice != 1 {
		t.Fatalf("counts = %+v", counts)
	}
	if len(gaps) != 2 || gaps[0].Kind != wsGapFilesOnly || gaps[1].Kind != wsGapNewerOnDevice {
		t.Fatalf("gaps = %+v", gaps)
	}
	if len(findings) != 2 || findings[0].Code != "files-only-on-device" || findings[1].Code != "newer-on-device" {
		t.Fatalf("findings = %+v", findings)
	}

	// Dirty tree & stashes carried checks.
	dirtyRepo := func(h string, fps []string) GitRepository {
		return GitRepository{
			RootID:            "data:Documents",
			Path:              "work/app",
			Head:              wsStrPtr(strings.Repeat(h, 40)),
			Branch:            wsStrPtr("main"),
			Dirty:             true,
			ChangedEntries:    2,
			UntrackedEntries:  1,
			DirtyFingerprints: fps,
		}
	}
	ours := dirtyRepo("a", []string{"sha256:1 src/lib.rs", "dir notes/"})
	superset := dirtyRepo("a", []string{"sha256:1 src/lib.rs", "dir notes/", "sha256:9 extra.txt"})
	edited := dirtyRepo("a", []string{"sha256:2 src/lib.rs", "dir notes/"})
	otherCommit := dirtyRepo("b", []string{"sha256:1 src/lib.rs", "dir notes/"})
	unknown := dirtyRepo("a", nil)
	if !wsDirtyTreeCarried(&ours, &superset) || wsDirtyTreeCarried(&ours, &edited) || wsDirtyTreeCarried(&ours, &otherCommit) ||
		wsDirtyTreeCarried(&ours, &unknown) || wsDirtyTreeCarried(&unknown, &superset) || wsDirtyTreeCarried(&ours, nil) {
		t.Error("wsDirtyTreeCarried logic failed")
	}

	// Stashes carried.
	ours.StashEntries = 1
	ours.StashCommits = []string{strings.Repeat("c", 40)}
	theirs := dirtyRepo("a", nil)
	if wsStashesCarried(&ours, &theirs) {
		t.Error("empty stashes should not be carried")
	}
	theirs.StashCommits = []string{strings.Repeat("d", 40), strings.Repeat("c", 40)}
	if !wsStashesCarried(&ours, &theirs) {
		t.Error("matching stashes should be carried")
	}
	ours.StashEntries = 2
	if wsStashesCarried(&ours, &theirs) || wsStashesCarried(&ours, nil) {
		t.Error("partial stashes should not be carried")
	}

	// Incomplete scans pass only when every gap is skipped.
	inc := makeTestManifest("sparebox", nil, nil)
	inc.Complete = false
	inc.Warnings = []string{
		"unreadable directory data:Documents/app/.caddy/data: permission denied",
		"package inventory unavailable",
	}
	skip := []string{"Documents/app/.caddy"}
	if !wsIncompletenessSkipped(&inc, skip) || wsIncompletenessSkipped(&inc, nil) {
		t.Error("wsIncompletenessSkipped basic")
	}
	inc.Warnings = append(inc.Warnings, "unreadable directory data:Documents/other: permission denied")
	if wsIncompletenessSkipped(&inc, skip) {
		t.Error("unskipped unreadable dir should fail")
	}
	inc.Warnings = []string{"manifest exceeded the 10 entry safety limit"}
	if wsIncompletenessSkipped(&inc, skip) {
		t.Error("safety limit should fail")
	}

	// Skipped paths dropped by prefix only.
	skipDev := makeTestManifest("sparebox", []struct {
		path string
		size uint64
		mod  uint64
	}{
		{"old/a.md", 1, 1},
		{"old/deep/b.md", 1, 1},
		{"older.md", 1, 1},
		{"keep.md", 1, 1},
	}, nil)
	if n := wsApplySkip(&skipDev, []string{"Documents/old"}); n != 2 || len(skipDev.Entries) != 2 {
		t.Fatalf("applySkip = %d, left=%d", n, len(skipDev.Entries))
	}

	// Carried sibling names & dirty tree preserved.
	ours.DirtyTree = wsStrPtr(strings.Repeat("e", 40))
	if wsDirtyTreePreserved(&ours, &theirs) {
		t.Error("unpreserved dirty tree matched")
	}
	theirs.CarryTrees = []string{strings.Repeat("e", 40)}
	if !wsDirtyTreePreserved(&ours, &theirs) || wsDirtyTreePreserved(&ours, nil) {
		t.Error("preserved dirty tree check failed")
	}
	for in, want := range map[string]string{
		"notes/todo.md":    "notes/todo.from-sparebox.md",
		"Makefile":         "Makefile.from-sparebox",
		".env":             ".env.from-sparebox",
		"a/archive.tar.gz": "a/archive.tar.from-sparebox.gz",
	} {
		if got := wsCarriedSiblingName(in, "sparebox"); got != want {
			t.Errorf("sibling(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- Carry Tests (carry.rs) ---

func TestWorkspaceCarryPlanAndExcludes(t *testing.T) {
	withRepoComponents(t)
	tr := wsTransport{
		Device:          "sparebox",
		Successor:       "homeserver",
		SuccessorTarget: "u@100.64.0.10",
		Operation:       "op1",
		LeaveOut:        wsLeaveOut{Junk: wsNewJunk()},
	}
	workGap := func(p string) wsGap {
		return wsGap{
			Kind:       wsGapRepositoryWork,
			Repository: wsRepoPair{DevicePath: p, SuccessorPath: p, DeviceHead: wsStrPtr(strings.Repeat("a", 40))},
			Dirty:      true,
			Stashes:    []string{strings.Repeat("b", 40)},
			Ignored:    []string{".env"},
		}
	}

	gaps := []wsGap{
		{Kind: wsGapFilesOnly, Root: "Documents", Paths: []string{"notes.md", "lost/repo/readme.md"}},
		workGap("Documents/lost/repo/inner"),
		workGap("Documents/app"),
		{Kind: wsGapMissingRepository, Path: "Documents/lost/repo"},
		{Kind: wsGapMissingRepository, Path: "Documents/lost/repo/inner"},
		{Kind: wsGapNewerOnDevice, Root: "Documents", Paths: []string{"todo.txt"}},
	}
	steps, err := wsPlanScoped(gaps, &tr, wsPlanScopeCarry)
	if err != nil {
		t.Fatal(err)
	}
	wantActions := []string{"copy-repository", "carry-git-work", "copy-ignored-state", "copy-files", "place-newer-copies"}
	if len(steps) != len(wantActions) {
		t.Fatalf("steps len=%d: %+v", len(steps), steps)
	}
	for i, w := range wantActions {
		if steps[i].Action != w {
			t.Errorf("step[%d] = %s, want %s", i, steps[i].Action, w)
		}
	}
	if !strings.HasPrefix(steps[3].Detail, "1 file(s)") {
		t.Errorf("copy-files detail = %q", steps[3].Detail)
	}

	// Refuses unsafe paths.
	if _, err := wsPlanScoped([]wsGap{{Kind: wsGapFilesOnly, Root: "Documents", Paths: []string{"../escape"}}}, &tr, wsPlanScopeCarry); err == nil {
		t.Error("expected error on ../escape")
	}
	if _, err := wsPlanScoped([]wsGap{{Kind: wsGapMissingRepository, Path: ""}}, &tr, wsPlanScopeCarry); err == nil {
		t.Error("expected error on empty repo path")
	}

	// Scripts never delete or force and delegate to integration.
	for _, s := range steps {
		for _, script := range []string{s.DeviceScript, s.SuccessorScript} {
			for _, bad := range []string{"--delete", "--force", "$G reset", "$G checkout", "$G switch", "$G clean", "$G stash drop", "$G stash pop", "+refs"} {
				if strings.Contains(script, bad) {
					t.Errorf("%q found in %s", bad, s.Action)
				}
			}
		}
	}
	carryStep := steps[1]
	if !strings.Contains(carryStep.DeviceScript, "'carry' 'send' 'u@100.64.0.10:Documents/app' '--from' 'sparebox' '--operation' 'op1'") ||
		!strings.Contains(carryStep.DeviceScript, "GIT_SSH_COMMAND=\"sh $LINUXMICE_SSH\"; export GIT_SSH_COMMAND") ||
		!strings.Contains(carryStep.SuccessorScript, "'carry' 'place' '--from' 'sparebox' '--operation' 'op1' '--message' 'carried from sparebox by lmice'") ||
		!strings.Contains(carryStep.SuccessorScript, "is not installed there; install it with") ||
		!strings.Contains(carryStep.SuccessorScript, "is too old for this; update it with") {
		t.Fatalf("carry scripts mismatch:\ndev=%s\nsucc=%s", carryStep.DeviceScript, carryStep.SuccessorScript)
	}

	// Fast-forward step.
	ffSteps, err := wsPlanScoped([]wsGap{{
		Kind:       wsGapHeadDiffers,
		Repository: wsRepoPair{DevicePath: "Documents/site", SuccessorPath: "Documents/site", DeviceHead: wsStrPtr(strings.Repeat("c", 40))},
		Branch:     "main",
	}}, &tr, wsPlanScopeCarry)
	if err != nil || len(ffSteps) != 1 || ffSteps[0].Action != "fast-forward" ||
		!strings.Contains(ffSteps[0].DeviceScript, "'--head' '"+strings.Repeat("c", 40)+"'") ||
		!strings.Contains(ffSteps[0].SuccessorScript, "'--operation' 'op1' '--fast-forward' 'main'") {
		t.Fatalf("ff step = %+v %v", ffSteps, err)
	}

	// Judged tree leaves out exactly its junk folders.
	junk := wsNewJunk()
	junk.By = "tool"
	if err := junk.take("Documents/app", `{"schema_version":"t.classify.v1","junk":[
		{"path":"web/node_modules","rule":"r","dir":true},
		{"path":"build","rule":"r","dir":true},
		{"path":"odd[1]","rule":"r","dir":true},
		{"path":"vendored/.git/objects","rule":"r","dir":true},
		{"path":"run.log","rule":"r"}]}`); err != nil {
		t.Fatal(err)
	}
	lo := wsLeaveOut{Junk: junk, Listed: true}
	words := lo.excludes("Documents/app", true)
	if !strings.Contains(words, "--exclude='/build/'") || !strings.Contains(words, "--exclude='/web/node_modules/'") ||
		strings.Contains(words, "odd[1]") || strings.Contains(words, ".git/objects") {
		t.Fatalf("judged excludes = %s", words)
	}
	if lo.says("Documents/app") != "junk left out as tool judged it" || lo.says("Documents/other") != "rebuildable folders left out by name" {
		t.Error("leaveOut.says mismatch")
	}

	// Whole trees calculation.
	wtGaps := []wsGap{
		{Kind: wsGapMissingRepository, Path: "Documents/lost"},
		{Kind: wsGapMissingRepository, Path: "Documents/lost/inner"},
		{Kind: wsGapCloneNeeded, Path: "Documents/pushed"},
		workGap("Documents/app"),
		workGap("Documents/lost/inner"),
	}
	if got := wsWholeTrees(wtGaps, wsPlanScopeCarry); !slices.Equal(got, []string{"Documents/app", "Documents/lost"}) {
		t.Errorf("wholeTrees carry = %v", got)
	}
	if got := wsWholeTrees(wtGaps, wsPlanScope{GitWork: false, PushedRepositories: true}); !slices.Equal(got, []string{"Documents/app", "Documents/lost", "Documents/pushed"}) {
		t.Errorf("wholeTrees sync = %v", got)
	}
}

// --- Map Tests (map.rs) ---

func TestWorkspaceMapGroupingVerdictsAndFolders(t *testing.T) {
	// Windows PC is reported as "not for Windows", not offline.
	dir := t.TempDir()
	setTestHome(t, dir)
	fleetPath := filepath.Join(dir, "fleet.toml")
	if err := os.WriteFile(fleetPath, []byte("schema_version = 1\n\n[[devices]]\nid = \"pc1\"\ntarget = \"pat@pc1\"\nwindows = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	readWin := wsCollectDevice(fleetPath, "pc1", false, nil)
	if readWin.Status.Status != "not for Windows" || !strings.Contains(readWin.Status.Detail, "lmice checkouts -d pc1") || readWin.Manifest != nil {
		t.Fatalf("windows pc = %+v", readWin.Status)
	}

	// Repository grouping by remote identity, then path.
	repo := func(p string, rem *string, head string, dirty uint64) GitRepository {
		return GitRepository{
			RootID:         "data:Documents",
			Path:           p,
			Head:           wsStrPtr(strings.Repeat(head, 40)),
			Branch:         wsStrPtr("main"),
			Dirty:          dirty > 0,
			ChangedEntries: dirty,
			Upstream:       wsStrPtr("origin/main"),
			Remote:         rem,
		}
	}
	mac := makeTestManifest("macbox", nil, []GitRepository{
		repo("github/app", wsStrPtr("git@github.com:me/App.git"), "a", 0),
		repo("github/notes", nil, "b", 0),
		repo("github/local-only", nil, "c", 0),
		repo("runs/one", wsStrPtr("."), "d", 0),
	})
	srv := makeTestManifest("homeserver", nil, []GitRepository{
		repo("src/app", wsStrPtr("https://github.com/me/app"), "a", 0),
		repo("github/notes", wsStrPtr("ssh://git@forgejo:2222/me/notes.git"), "b", 0),
		repo("backup/app", wsStrPtr("git@github.com:me/app.git"), "a", 0),
	})
	groups := wsGroupRepositories([]*WorkspaceManifest{&mac, &srv})
	var keys []string
	for _, g := range groups {
		keys = append(keys, g.Key)
	}
	wantKeys := []string{
		"remote:me/app",
		"remote:me/app@Documents/backup/app",
		"remote:me/notes",
		"path:Documents/github/local-only",
		"path:Documents/runs/one",
	}
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("groups = %v, want %v", keys, wantKeys)
	}

	// Verdicts.
	co := func(dev, h string, dirty uint64) MapCheckout {
		return MapCheckout{Device: dev, Path: "~/Documents/github/app", Branch: wsStrPtr("main"), Head: wsStrPtr(strings.Repeat(h, 40)), DirtyEntries: dirty}
	}
	none := wsRelations{}
	if v := wsRepositoryVerdict([]MapCheckout{co("a", "a", 0), co("b", "a", 0)}, none, 2); v.Code != "same" {
		t.Errorf("same = %+v", v)
	}
	if v := wsRepositoryVerdict([]MapCheckout{co("a", "a", 0), co("b", "a", 3)}, none, 2); v.Code != "dirty" || !strings.Contains(v.Detail, "b (3 entries)") {
		t.Errorf("dirty = %+v", v)
	}
	if v := wsRepositoryVerdict([]MapCheckout{co("a", "a", 0)}, none, 2); v.Code != "only-on" || v.Detail != "only on a" {
		t.Errorf("only-on = %+v", v)
	}
	relEF := wsRelations{{strings.Repeat("e", 40), strings.Repeat("f", 40)}: {0, 2}}
	if v := wsRepositoryVerdict([]MapCheckout{co("a", "f", 1), co("b", "e", 0)}, relEF, 2); v.Code != "behind" || v.Detail != "b behind a by 2 commits; uncommitted work on a" {
		t.Errorf("behind = %+v", v)
	}
	relDiv := wsRelations{{strings.Repeat("e", 40), strings.Repeat("f", 40)}: {1, 4}}
	if v := wsRepositoryVerdict([]MapCheckout{co("a", "e", 0), co("b", "f", 0)}, relDiv, 2); v.Code != "diverged" || !strings.Contains(v.Detail, "1 and 4") {
		t.Errorf("diverged = %+v", v)
	}
	if v := wsRepositoryVerdict([]MapCheckout{co("a", "e", 0), co("b", "f", 0)}, none, 2); v.Code != "unknown" {
		t.Errorf("unknown = %+v", v)
	}
	relChain := wsRelations{
		{strings.Repeat("e", 40), strings.Repeat("f", 40)}: {0, 1},
		{strings.Repeat("d", 40), strings.Repeat("f", 40)}: {0, 3},
		{strings.Repeat("d", 40), strings.Repeat("e", 40)}: {0, 2},
	}
	if v := wsRepositoryVerdict([]MapCheckout{co("a", "f", 0), co("b", "e", 0), co("c", "d", 0)}, relChain, 3); v.Code != "behind" || v.Detail != "b, c behind a by 1 (b), 3 (c)" {
		t.Errorf("chain = %+v", v)
	}

	// Folder rows skip checkouts and compare by size/time.
	dirSize := ^uint64(0)
	fMac := makeTestManifest("macbox", []struct {
		path string
		size uint64
		mod  uint64
	}{
		{"notes", dirSize, 0},
		{"notes/same.md", 10, 100},
		{"notes/edited.md", 12, 500},
		{"notes/only-here.md", 1, 1},
		{"scans", dirSize, 0},
		{"scans/a.pdf", 2048, 100},
		{"github", dirSize, 0},
		{"github/app/src/main.rs", 50, 100},
		{"github/README.md", 5, 100},
		{"todo.txt", 3, 100},
	}, []GitRepository{repo("github/app", wsStrPtr("git@github.com:me/app.git"), "a", 0)})
	fSrv := makeTestManifest("homeserver", []struct {
		path string
		size uint64
		mod  uint64
	}{
		{"notes", dirSize, 0},
		{"notes/same.md", 10, 101},
		{"notes/edited.md", 11, 400},
		{"notes/elsewhere.md", 1, 1},
		{"github", dirSize, 0},
		{"github/README.md", 5, 100},
		{"todo.txt", 3, 100},
	}, nil)
	rows := wsFolderRows([]*WorkspaceManifest{&fMac, &fSrv})
	if len(rows) != 4 ||
		rows[0].Path != "~/Documents/(files)" || rows[0].Verdict.Code != "same" ||
		rows[1].Path != "~/Documents/github" || rows[1].Devices[0].Repositories != 1 || rows[1].Devices[0].Files != 1 ||
		rows[2].Path != "~/Documents/notes" || rows[2].Verdict.Detail != "1 only on macbox, 1 only on homeserver, 1 newer on macbox" ||
		rows[3].Path != "~/Documents/scans" || rows[3].Verdict.Code != "only-on" {
		t.Fatalf("folder rows = %+v", rows)
	}

	// Ancestry questions deduplicate and sort pairs.
	a, b, c := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	qs := wsAncestryQuestions([]wsAncestryEntry{
		{Group: 3, Dir: "/home/x/it's", Heads: []string{b, a, "not-hex;rm", a}},
		{Group: 5, Dir: "/home/x/other", Heads: []string{c, a}},
		{Group: 6, Dir: "/home/x/alone", Heads: []string{a}},
	})
	if len(qs) != 2 || qs[0].Group != 3 || qs[0].Question.A != a || qs[0].Question.B != b || qs[1].Group != 5 || qs[1].Question.B != c {
		t.Fatalf("ancestry questions = %+v", qs)
	}
}

// --- Location Diff Tests (location_diff.rs) ---

func TestWorkspaceLocationDiffScriptsPatchesAndRelations(t *testing.T) {
	head := strings.Repeat("a", 40)
	script := wsSideScript(wsSideRequest{Directory: "/home/x/app", Head: &head, Upstream: wsStrPtr("origin/main"), Patch: true})
	for _, bad := range []string{"fetch", " push ", "checkout", "reset", "clean", "commit ", "add ", "rm ", "stash push", "stash pop", "stash drop", "> ", "rev-list", "merge-base", "cat-file"} {
		if strings.Contains(script, bad) {
			t.Errorf("forbidden %q in side script", bad)
		}
	}
	if !strings.Contains(script, "':(exclude,icase,glob)**/.env*'") || !strings.Contains(script, "--not 'origin/main' --") {
		t.Fatalf("side script missing filters: %s", script)
	}

	// Parse side output and withhold secrets from patches.
	out := wsSectionMark + "unpushed\n" +
		wsSectionMark + "status\n M src/main.rs\n?? .env.local\n" +
		wsSectionMark + "stashes\nstash@{0} On main: wip\n" +
		wsSectionMark + "patch\ndiff --git a/src/main.rs b/src/main.rs\n+fn main() {}\n" +
		"diff --git a/config/.env b/config/.env\n+TOKEN=secret\n"
	parsed := wsParseSide(out)
	if len(parsed.DirtyFiles) != 2 || parsed.DirtyFiles[0].Status != " M" || parsed.DirtyFiles[1].Path != ".env.local" || len(parsed.Stashes) != 1 {
		t.Fatalf("parsed = %+v", parsed)
	}
	patch, truncated, withheld := wsBoundPatch(parsed.Patch)
	if truncated || !strings.Contains(patch, "fn main") || strings.Contains(patch, "TOKEN") || !slices.Equal(withheld, []string{"config/.env"}) {
		t.Fatalf("boundPatch: trunc=%v withheld=%v patch=%q", truncated, withheld, patch)
	}
	longPatch, longTrunc, _ := wsBoundPatch(strings.Repeat("x", wsPatchLimit+10))
	if !longTrunc || len(longPatch) != wsPatchLimit {
		t.Fatalf("long boundPatch: trunc=%v len=%d", longTrunc, len(longPatch))
	}

	// Withheld secret detection.
	for _, secret := range []string{".env", "apps/web/.env.local", "services/api/pb_data", "data/app.sqlite3", "WIFI.private.md", "node_modules/pkg/.env", "target/debug/app.db"} {
		if !wsIsNotableIgnoredPath(secret) || !wsIsWithheld(secret) {
			t.Errorf("%q should be withheld", secret)
		}
	}
	for _, okPath := range []string{".env.example", "macos/Flutter/ephemeral", ".DS_Store", "dist"} {
		if wsIsNotableIgnoredPath(okPath) {
			t.Errorf("%q should NOT be withheld", okPath)
		}
	}

	// Repository relation.
	side := func(dev, h string, only, dirty uint64) RepositorySide {
		return RepositorySide{Device: dev, Present: true, Head: wsStrPtr(strings.Repeat(h, 40)), DirtyEntries: dirty, CommitsOnlyHereCount: u64Ptr(only)}
	}
	if r := wsRepositoryRelation([]RepositorySide{side("macbox", "a", 3, 0), side("homeserver", "b", 0, 0)}, "ancestry"); r.Code != "behind" || r.Detail != "homeserver is behind macbox by 3 commits" {
		t.Errorf("behind = %+v", r)
	}
	if r := wsRepositoryRelation([]RepositorySide{side("macbox", "a", 2, 0), side("homeserver", "b", 5, 0)}, "ancestry"); r.Code != "diverged" {
		t.Errorf("diverged = %+v", r)
	}
	if r := wsRepositoryRelation([]RepositorySide{side("macbox", "a", 2, 0), side("homeserver", "b", 5, 0)}, "upstream"); r.Code != "unknown" {
		t.Errorf("upstream = %+v", r)
	}
	if r := wsRepositoryRelation([]RepositorySide{side("macbox", "a", 0, 1), side("homeserver", "a", 0, 0)}, "none"); r.Code != "dirty" {
		t.Errorf("dirty = %+v", r)
	}

	// Folder diff.
	f1 := makeTestManifest("macbox", []struct {
		path string
		size uint64
		mod  uint64
	}{
		{"same.md", 1, 100}, {"edited.md", 5, 900}, {"mine.md", 1, 1}, {"tie.md", 1, 50},
	}, nil)
	f2 := makeTestManifest("homeserver", []struct {
		path string
		size uint64
		mod  uint64
	}{
		{"same.md", 1, 101}, {"edited.md", 4, 100}, {"theirs.md", 1, 1}, {"tie.md", 2, 50},
	}, nil)
	comp := wsCompareFolderDiff([]*WorkspaceManifest{&f1, &f2})
	rel := wsFolderDiffRelation(&comp)
	if comp.IdenticalCount != 1 || comp.DifferingCount != 2 || rel.Code != "differs" ||
		rel.Detail != "1 only on macbox, 1 only on homeserver, 1 newer on macbox, 1 differ at the same time" {
		t.Fatalf("folder diff = %+v rel=%+v", comp, rel)
	}
}

// --- Sync & Baseline Tests (sync.rs) ---

func TestWorkspaceSyncConflictsFilteringBaselinesAndPairs(t *testing.T) {
	withRepoComponents(t)
	// code-only keeps fast-forwards only.
	kept := wsCodeOnlySteps([]wsCarryStep{
		{Action: "copy-repository"},
		{Action: "fast-forward"},
		{Action: "copy-ignored-state"},
		{Action: "copy-files"},
		{Action: "fast-forward"},
	})
	if len(kept) != 2 || kept[0].Action != "fast-forward" || kept[1].Action != "fast-forward" {
		t.Fatalf("code-only = %+v", kept)
	}

	// Conflicts need changes on both sides (or older side changed while unchanged is newer).
	base := &wsBaseline{
		Conflicts:     []string{},
		SchemaVersion: wsBaselineSchema,
		Devices: map[string]wsFileStates{
			"macbox":     {"Documents/both.md": {10, 100}, "Documents/one.md": {10, 100}, "Documents/old-wins.md": {10, 100}},
			"homeserver": {"Documents/both.md": {10, 100}, "Documents/one.md": {10, 100}, "Documents/old-wins.md": {10, 900}},
		},
	}
	ours := wsFileStates{
		"Documents/both.md":     {11, 200},
		"Documents/one.md":      {12, 300},
		"Documents/old-wins.md": {14, 400},
		"Documents/new-both.md": {1, 50},
		"Documents/same.md":     {5, 5},
	}
	theirs := wsFileStates{
		"Documents/both.md":     {13, 250},
		"Documents/one.md":      {10, 100},
		"Documents/old-wins.md": {10, 900},
		"Documents/new-both.md": {2, 60},
		"Documents/same.md":     {5, 6},
	}
	conflicts := wsConflictsBetween("macbox", ours, "homeserver", theirs, base)
	if got := wsSortedMapKeys(conflicts); !slices.Equal(got, []string{"Documents/both.md", "Documents/new-both.md", "Documents/old-wins.md"}) {
		t.Fatalf("conflicts = %v", got)
	}

	// Recorded conflicts persist until a .from- copy is removed.
	cOurs := wsFileStates{"Documents/x.md": {11, 200}, "Documents/x.from-homeserver.md": {13, 250}}
	cTheirs := wsFileStates{"Documents/x.md": {13, 250}, "Documents/x.from-macbox.md": {11, 200}}
	cBase := &wsBaseline{SchemaVersion: wsBaselineSchema, Devices: map[string]wsFileStates{"macbox": cOurs, "homeserver": cTheirs}}
	if len(wsConflictsBetween("macbox", cOurs, "homeserver", cTheirs, cBase)) != 0 {
		t.Error("unmarked conflict should be empty")
	}
	cBase.Conflicts = []string{"Documents/x.md"}
	if len(wsConflictsBetween("macbox", cOurs, "homeserver", cTheirs, cBase)) != 1 {
		t.Error("marked conflict should persist")
	}
	delete(cTheirs, "Documents/x.from-macbox.md")
	if len(wsConflictsBetween("macbox", cOurs, "homeserver", cTheirs, cBase)) != 0 {
		t.Error("resolved conflict should clear")
	}

	// Sibling recognition and baseline path ordering.
	if !wsIsSiblingFor("a/notes.from-macbox.md", "macbox") || !wsIsSiblingFor("Makefile.from-macbox", "macbox") ||
		wsIsSiblingFor("notes.from-macbox-old.md", "macbox") || wsIsSiblingFor("notes.from-sparebox.md", "macbox") {
		t.Error("wsIsSiblingFor mismatch")
	}
	if wsBaselinePath("b", "a") != wsBaselinePath("a", "b") || !strings.HasSuffix(wsBaselinePath("macbox", "homeserver"), filepath.Join("sync", "homeserver--macbox.json")) {
		t.Errorf("baselinePath = %s", wsBaselinePath("macbox", "homeserver"))
	}

	// Pair settings match either order and reject unknown fields.
	pair, err := wsParseSyncPairSettings("[[pair]]\ndevices = [\"macbox\", \"homeserver\"]\nroots = [\"~/Documents\"]\nskip = [\"~/Documents/migration-backups\"]\n", "homeserver", "macbox", "sync.toml")
	if err != nil || pair == nil || !slices.Equal(pair.Roots, []string{"~/Documents"}) || !slices.Equal(pair.Skip, []string{"~/Documents/migration-backups"}) {
		t.Fatalf("pair = %+v %v", pair, err)
	}
	if _, err := wsParseSyncPairSettings("[[pair]]\ndevices = [\"a\", \"b\"]\nroot = []\n", "a", "b", "sync.toml"); err == nil {
		t.Error("unknown field root should fail")
	}

	// Shared roots intersect and note exclusive folders.
	shared := wsSharedFromListings(
		"macbox", map[string]bool{"github": true, "acme": true, "ChatGPT": true},
		"homeserver", map[string]bool{"github": true, "acme": true, "homeserver": true, "scratch": true},
		[]string{"~/Documents/scratch"},
	)
	if !slices.Equal(shared.Roots, []string{"~/Documents/acme", "~/Documents/github"}) {
		t.Fatalf("shared roots = %v", shared.Roots)
	}
	if !slices.Contains(shared.Notes, "only on macbox, not synced: ~/Documents/ChatGPT") ||
		!slices.Contains(shared.Notes, "only on homeserver, not synced: ~/Documents/homeserver") {
		t.Fatalf("shared notes = %v", shared.Notes)
	}

	// Baseline load/save roundtrip & root replacement.
	tmp := t.TempDir()
	bPath := filepath.Join(tmp, "sync", "a--b.json")
	if loaded, err := wsLoadBaseline(bPath); err != nil || loaded != nil {
		t.Fatalf("missing baseline: %v %v", loaded, err)
	}
	raw, _ := json.MarshalIndent(base, "", "  ")
	if err := wsWritePrivateFile(bPath, raw); err != nil {
		t.Fatal(err)
	}
	loaded, err := wsLoadBaseline(bPath)
	if err != nil || loaded == nil || loaded.SchemaVersion != wsBaselineSchema {
		t.Fatalf("loaded baseline = %+v %v", loaded, err)
	}
}

// --- CLI Flags, Approvals, Data Boundary & Presentation Tests ---

func TestWorkspaceCLIDataBoundaryAndApprovals(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	t.Setenv("LINUXMICE_DATA_CONFIG", filepath.Join(home, "data.toml"))
	fleetDir := filepath.Join(home, "fleet")
	if err := os.MkdirAll(fleetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Fleet file (home.toml) marks laptop as data = "local"; inventory (fleet.toml) lists SSH targets.
	if err := os.WriteFile(filepath.Join(fleetDir, "home.toml"), []byte("[[device]]\nname = \"laptop\"\ndata = \"local\"\n\n[[device]]\nname = \"other\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	invPath := filepath.Join(home, "inventory.toml")
	if err := os.WriteFile(invPath, []byte("schema_version = 1\n\n[[devices]]\nid = \"laptop\"\ntarget = \"u@laptop\"\n\n[[devices]]\nid = \"other\"\ntarget = \"u@other\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_FLEET", fleetDir)

	// data = "local" device refused for workspace sync / retire / carry / diff / switch.
	for _, args := range [][]string{
		{"workspace", "sync", "other", "laptop", "-n", "--config", invPath},
		{"workspace", "retire", "-d", "other", "--to", "laptop", "--config", invPath},
		{"workspace", "carry", "-d", "other", "--to", "laptop", "-n", "--config", invPath},
		{"workspace", "diff", "~/Documents", "--between", "other", "laptop", "--config", invPath},
		{"workspace", "switch", "laptop", "--from", "other", "-n", "--config", invPath},
	} {
		err := run(args, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "keeps its data on it") || !strings.Contains(err.Error(), "Nothing was read or copied") {
			t.Errorf("%v: got err=%v, want data boundary refusal", args, err)
		}
	}

	// Own data.toml mark refuses `workspace sync` via moveGuard and `workspace manifest` over SSH.
	if err := os.WriteFile(filepath.Join(home, "data.toml"), []byte("data = \"local\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"workspace", "sync", "other", "server1", "-y"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "keeps its data on it") {
		t.Errorf("data.toml moveGuard: %v", err)
	}
	t.Setenv("SSH_CONNECTION", "1.2.3.4 1234 5.6.7.8 22")
	if err := run([]string{"workspace", "manifest", "--root", "~/Documents"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "keeps its data on it") {
		t.Errorf("data.toml manifest over SSH: %v", err)
	}
	t.Setenv("SSH_CONNECTION", "")
	_ = os.Remove(filepath.Join(home, "data.toml"))

	// Positional device on retire / carry rejected with ADR 0111 hint (exit 2).
	if err := runWorkspace(cli.Options{Rest: []string{"retire", "server2", "--to", "server1"}}, &bytes.Buffer{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "lmice workspace retire -d server2 --to D2") {
		t.Errorf("retire positional: %v", err)
	}
	if err := runWorkspace(cli.Options{Rest: []string{"carry", "server2", "--to", "server1"}}, &bytes.Buffer{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "lmice workspace carry -d server2 --to D2") {
		t.Errorf("carry positional: %v", err)
	}

	// Text formatters produce expected headings.
	retireTxt := formatWorkspaceRetire(&RetireReport{
		SchemaVersion: wsRetireReportSchema,
		Device:        "laptop",
		Successor:     "server1",
		Ready:         false,
		Roots:         []string{"~/Documents"},
		Counts:        RetireCounts{Blockers: 1, FilesChecked: 3, FilesOnlyOnDevice: 1, BytesOnlyOnDevice: 42},
		Findings:      []RetireFinding{{Severity: "blocker", Code: "files-only-on-device", Location: "~/Documents", Detail: "1 file missing"}},
	})
	if !strings.Contains(retireTxt, "NOT READY - 1 blocker(s)") || !strings.Contains(retireTxt, "[files-only-on-device]") {
		t.Errorf("retire text = %q", retireTxt)
	}
	syncTxt := formatWorkspaceSync(&SyncReport{
		Devices: [2]string{"laptop", "server1"},
		Roots:   []string{"~/Documents"},
		Notes:   []string{wsDeletionsNote},
	})
	if !strings.Contains(syncTxt, "lmice sync: laptop <-> server1 (plan only; add -y to sync)") {
		t.Errorf("sync text = %q", syncTxt)
	}
	readyTrue := true
	carryTxt := formatWorkspaceCarry(&CarryReport{
		Device: "laptop", Successor: "server1", Operation: "op1", Executed: true,
		ReadyAfter: &readyTrue, BlockersAfter: u64Ptr(0),
	})
	if !strings.Contains(carryTxt, "Verdict: READY - laptop can be shut down") {
		t.Errorf("carry text = %q", carryTxt)
	}
	_ = time.Second
}

// A missing list is not an empty inventory. The Rust endpoint decoder required
// these fields and rejected trailing input before issuing a retirement verdict.
func TestWorkspaceRetireRejectsIncompleteManifest(t *testing.T) {
	setTestHome(t, t.TempDir())
	oldLocal, oldExec := wsIsLocalDeviceFunc, wsFleetExecBoundedFunc
	t.Cleanup(func() { wsIsLocalDeviceFunc, wsFleetExecBoundedFunc = oldLocal, oldExec })
	wsIsLocalDeviceFunc = func(string, string) (bool, error) { return false, nil }
	m := makeTestManifest("old", nil, []GitRepository{})
	m.Entries = []ManifestEntry{}
	m.DeclaredPackages, m.InstalledPackages = []string{}, []string{}
	buf, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	valid := string(buf)
	source, target := valid, valid
	wsFleetExecBoundedFunc = func(_, device string, _ []string, _ string, _ int, _ time.Duration) (wsExecResult, error) {
		raw := target
		if device == "old" {
			raw = source
		}
		return wsExecResult{success: true, stdout: raw}, nil
	}
	opts := RetireOptions{Device: "old", Successor: "new", Roots: []string{"~/Documents"}}
	if report, err := wsRetireReadiness(opts); err != nil || !report.Ready {
		t.Fatalf("valid empty manifest: %+v %v", report, err)
	}
	for name, raw := range map[string]string{
		"missing entries":        strings.Replace(valid, `"entries":[],`, "", 1),
		"null repositories":      strings.Replace(valid, `"repositories":[]`, `"repositories":null`, 1),
		"wrong entry count":      strings.Replace(valid, `"entry_count":0`, `"entry_count":1`, 1),
		"wrong repository count": strings.Replace(valid, `"repository_count":0`, `"repository_count":1`, 1),
		"trailing output":        valid + "\n{}",
	} {
		source = raw
		if report, err := wsRetireReadiness(opts); err == nil || report.Ready {
			t.Errorf("%s: ready=%v, err=%v", name, report.Ready, err)
		}
	}

	// Both endpoints must report every requested root, even absent ones.
	desktop := ContinuityRoot{ID: "data:Desktop", Path: filepath.Join(m.Home, "Desktop"), RelativeHome: "Desktop", Kind: "data", Present: false}
	manifest := func(roots ...ContinuityRoot) string {
		fixture := m
		fixture.Roots = append([]ContinuityRoot{}, roots...)
		data, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	full := manifest(desktop, m.Roots[0])
	source, target = full, full
	opts.Roots = []string{"~/Documents/sub", "~/Desktop", "~/Documents", "~/Documents"}
	if report, err := wsRetireReadiness(opts); err != nil || !report.Ready {
		t.Fatalf("nested, repeated and absent roots: %+v %v", report, err)
	}
	opts.Roots = nil // Defaults to Documents and Desktop.
	for _, endpoint := range []string{"old", "new"} {
		for name, raw := range map[string]string{
			"empty":       manifest(),
			"partial":     valid,
			"extra":       manifest(m.Roots[0], desktop, ContinuityRoot{ID: "data:Other", Path: filepath.Join(m.Home, "Other"), RelativeHome: "Other", Kind: "data"}),
			"substituted": manifest(m.Roots[0], ContinuityRoot{ID: "data:Other", Path: filepath.Join(m.Home, "Other"), RelativeHome: "Other", Kind: "data"}),
		} {
			source, target = full, full
			if endpoint == "old" {
				source = raw
			} else {
				target = raw
			}
			if report, err := wsRetireReadiness(opts); err == nil || report.Ready || !strings.Contains(err.Error(), endpoint) {
				t.Errorf("%s %s roots: ready=%v, err=%v", endpoint, name, report.Ready, err)
			}
		}
	}
}

func TestWorkspaceSyncRejectsMalformedBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pair.json")
	for _, states := range []string{`null`, `[1]`, `[1,2,3]`, `[1,null]`} {
		body := `{"schema_version":"` + wsBaselineSchema + `","updated_at_unix_seconds":1,"devices":{"left":{"Documents/a":` + states + `}},"conflicts":[]}`
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := wsLoadBaseline(path); err == nil {
			t.Errorf("accepted corrupt size/mtime pair %s", states)
		}
	}
}
