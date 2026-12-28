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

func stubGuardSSH(t *testing.T) {
	t.Helper()
	old := guardSSHHostname
	t.Cleanup(func() { guardSSHHostname = old })
	guardSSHHostname = func(alias string) string {
		switch alias {
		case "gh-push":
			return "github.com"
		case "elsewhere":
			return "evil.example"
		case "forge-alias":
			return "forge"
		default:
			return alias
		}
	}
}

func TestGuardURLNormalizeAndFolderRemotes(t *testing.T) {
	stubGuardSSH(t)
	for in, want := range map[string]string{
		"git@github.com:Org/repo.git":           "github.com/Org/repo.git",
		"ssh://git@forge.example:2222/org/repo": "forge.example:2222/org/repo",
		"https://github.com/Org/repo":           "github.com/Org/repo",
		"github-work:Org/repo.git":              "github-work/Org/repo.git",
	} {
		if got := pushURL(in); got != want {
			t.Errorf("pushURL(%q) = %q, want %q", in, got, want)
		}
	}

	fleet := map[string]bool{}
	f := &guardFolder{Path: "~/x", Remotes: []string{"github.com/Org/"}}
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"git@github.com:Org/repo.git", true},
		{"https://github.com/org/repo", true},
		{"git@github.com:Other/repo.git", false},
		{"git@gh-push:Org/repo.git", true},
		{"ssh://git@gh-push:22/org/repo", true},
		{"git@gh-push:Other/repo.git", false},
		{"git@elsewhere:Org/repo.git", false},
		{"https://gh-push/Org/repo", false},
		{"https://github.com/org-other/repo", false},
		{"https://evil.example/github.com/Org/repo", false},
	} {
		u := tc.url
		if got := guardRemoteAllowed(f, &u, fleet); got != tc.want {
			t.Errorf("guardRemoteAllowed(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
	nowhere := &guardFolder{Path: "~/x"}
	u := "https://github.com/Org/repo"
	if guardRemoteAllowed(nowhere, &u, fleet) {
		t.Error("empty remotes should refuse")
	}
	if !guardRemoteAllowed(nil, &u, fleet) {
		t.Error("no folder should allow")
	}
}

func TestGuardSelfhostedAndProtectedBranches(t *testing.T) {
	stubGuardSSH(t)
	fleet := map[string]bool{"forge": true, "100.64.0.1": true}
	tagSelf := "selfhosted"
	tagNowhere := "nowhere"
	f := &guardFolder{Path: "~/x", Tag: &tagSelf}
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"ssh://git@100.64.0.1:2222/me/repo.git", true},
		{"git@forge:me/repo.git", true},
		{"git@forge-alias:me/repo.git", true},
		{"/srv/git/repo.git", true},
		{"https://github.com/me/repo", false},
		{"git@github.com:me/repo.git", false},
	} {
		u := tc.url
		if got := guardRemoteAllowed(f, &u, fleet); got != tc.want {
			t.Errorf("selfhosted(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
	listed := &guardFolder{Path: "~/x", Tag: &tagSelf, Remotes: []string{"gitlab.example/me/"}}
	u := "https://gitlab.example/me/repo"
	if !guardRemoteAllowed(listed, &u, fleet) {
		t.Error("listed remote on selfhosted folder should be allowed")
	}
	nw := &guardFolder{Path: "~/x", Tag: &tagNowhere}
	localPath := "/srv/git/repo.git"
	if guardRemoteAllowed(nw, &localPath, fleet) {
		t.Error("nowhere tag should refuse local path")
	}

	prot := &guardFolder{Path: "~/x", Protected: []string{"main", "development"}}
	if got := guardProtectedIn(prot, []string{"feat/x", "development"}); !slices.Equal(got, []string{"development"}) {
		t.Fatalf("protected: %v", got)
	}
	if guardHostOf("forge:2222/me/repo.git") != "forge" {
		t.Fatalf("host_of failed")
	}
}

func TestGuardConsumerAddressesAndWords(t *testing.T) {
	at := func(local, domain string) string { return local + "@" + domain }
	me, someone, proton := at("me", "gmail.com"), at("Someone", "Gmail.com"), at("x", "proton.me")
	allowed := map[string]bool{me: true}
	words := []string{"Jane Doe"}
	got := guardPersonalIn("signed in as "+someone+", plan on "+proton+".", words, allowed)
	if !slices.Equal(got, []string{strings.ToLower(someone), proton}) {
		t.Fatalf("personal_in: %v", got)
	}
	if len(guardPersonalIn("author "+me, words, allowed)) != 0 {
		t.Fatal("own identity should be allowed")
	}
	if len(guardPersonalIn(at("info", "company.com")+" and "+at("noreply", "github.com"), words, allowed)) != 0 {
		t.Fatal("company addresses should be allowed")
	}
	if got := guardPersonalIn("met jane doe gisteren", words, allowed); !slices.Equal(got, []string{"jane doe"}) {
		t.Fatalf("word match: %v", got)
	}
	if len(guardPersonalIn("a lone @ sign and @handle", words, allowed)) != 0 {
		t.Fatal("lone @ should not match")
	}
}

func TestGuardToplevelBareRepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := filepath.Join(t.TempDir(), "bare.git")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", "--bare", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v %s", err, out)
	}
	found, err := guardToplevel(dir)
	if err != nil {
		t.Fatal(err)
	}
	if guardCanonical(found) != guardCanonical(dir) {
		t.Fatalf("found %q != %q", found, dir)
	}
	plain := filepath.Join(dir, "hooks")
	_ = os.MkdirAll(plain, 0o755)
	if _, err := guardToplevel(plain); err != nil {
		t.Fatalf("inside bare repo: %v", err)
	}
	outside := t.TempDir()
	if _, err := guardToplevel(outside); err == nil {
		t.Fatal("outside repo should fail")
	}
}

func TestGuardUnlockedWorkflowRefusesPush(t *testing.T) {
	report := guardCheckReport{RemoteAllowed: true}
	if guardApplyActions(&report, nil) || guardApplyActions(&report, &guardActionsAnswer{Refused: false}) {
		t.Fatal("clean actions should not refuse")
	}
	var ans guardActionsAnswer
	if err := json.Unmarshal([]byte(`{"schema_version":"linuxmice.guard.actions.v1","refused":true,"lines":[".github/workflows/ci.yml:7 uses actions/cache@v4: a tag or branch, not in actions.lock"],"fix":"gh actions-lock"}`), &ans); err != nil {
		t.Fatal(err)
	}
	if !guardApplyActions(&report, &ans) || !report.Refused {
		t.Fatal("unlocked actions should refuse")
	}
	text := guardTextCheck(&report)
	if !strings.Contains(text, "ci.yml:7 uses actions/cache@v4") || !strings.Contains(text, "fix: gh actions-lock") || !strings.Contains(text, "REFUSED: lock the workflow's actions") {
		t.Fatalf("text:\n%s", text)
	}
	if !strings.Contains(guardRefusalSummary(&report, nil), "workflow actions not locked") {
		t.Fatalf("summary: %s", guardRefusalSummary(&report, nil))
	}
}

func TestGuardHeldScanAndCheckReports(t *testing.T) {
	const heldScanJSON = `{
      "rules_file": "/fleet/repos.toml", "rules_file_found": true, "since": "7 days ago",
      "hygiene": {"branch_days": 3}, "personal_words": 0, "message_words": 2, "allowed_addresses": 1,
      "allowed_identities": ["Jane Doe <jane@example.com>", "noreply@example.com"],
      "checkouts": [
        {"path": "~/stage", "state": "ok", "repository": "/home/u/stage", "rule": "stage",
         "push": "self-hosted hosts only: forge", "conflicts": [],
         "remotes": [{"name": "origin", "url": "forge/u/stage", "allowed": true},
                     {"name": "github", "url": "github.com/u/stage", "allowed": false}],
         "forbidden": [{"name": "github", "url": "github.com/u/stage", "allowed": false}],
         "hook": {"runs": false, "hooks_path": "/home/u/stage/.husky"},
         "pushed_commits": 2, "pushed_findings": [{"commit": "abc", "place": "a:1", "kind": "consumer-address", "shown": "s…@gmail.com"}],
         "hygiene": {"reminders": [{"kind": "dirty", "text": "1 file(s) changed and not committed", "fix": "commit"}]}},
        {"path": "~/plain", "state": "ok", "repository": "/home/u/plain", "rule": null,
         "remotes": [{"name": "origin", "url": "github.com/u/plain", "allowed": true}],
         "forbidden": [], "hook": null, "pushed_commits": 3, "pushed_findings": [], "hygiene": null},
        {"path": "/gone", "state": "missing", "detail": "no folder at that path"},
        {"path": "~/broken", "state": "error", "detail": "not a repository"}
      ]
    }`
	var raw any
	if err := json.Unmarshal([]byte(heldScanJSON), &raw); err != nil {
		t.Fatal(err)
	}
	held, err := guardReadHeldScan(raw)
	if err != nil {
		t.Fatal(err)
	}
	scan := guardScanReportFromHeld("sparebox", held, false)
	if scan.Repositories != 2 || scan.Commits != 5 || len(scan.WrongRemotes) != 1 || len(scan.Unhooked) != 1 || len(scan.Findings) != 1 || len(scan.Reminders) != 1 {
		t.Fatalf("scan report mismatch: %+v", scan)
	}
	text := guardTextScan(&scan)
	for _, want := range []string{"its rule does not allow", "Left lying around:", "against /fleet/repos.toml"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	view := guardRulesView(held)
	if view.Checkouts != 2 || len(view.Repositories) != 1 || view.Repositories[0].Checked || !view.RemindersOn || view.MessageWords != 2 {
		t.Fatalf("rules view: %+v", view)
	}
	hookPath := "~/.config/git/hooks/pre-push"
	st := guardStatusReport{
		SchemaVersion: guardSchema,
		Device:        "sparebox",
		Settings:      "~/.config/linuxmice/guard.toml",
		Hook:          &hookPath,
		HookInstalled: true,
		HookCurrent:   true,
		Rules:         view,
	}
	stText := guardTextStatus(&st)
	for _, want := range []string{
		"rules are ",
		"github -> github.com/u/stage REFUSED",
		"guard.toml",
		"consumer mail addresses, commit messages for 2 word(s), 1 allowed address(es)",
		"only these identities may author and commit a push (a rule may hold its own): Jane Doe <jane@example.com>, noreply@example.com",
	} {
		if !strings.Contains(stText, want) {
			t.Errorf("missing %q in:\n%s", want, stText)
		}
	}
}

func TestGuardGitStateAndMergeCheckouts(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	gitRun := func(at string, args ...string) {
		t.Helper()
		full := append([]string{"-C", at, "-c", "user.name=T", "-c", "user.email=t@example.com"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	gitRun(dir, "init", "-q", "-b", "work", "repo")
	_ = os.WriteFile(filepath.Join(repo, "a"), []byte("a\n"), 0o644)
	gitRun(repo, "add", "a")
	gitRun(repo, "commit", "-qm", "a")
	first := guardStampFiles(guardGitState(repo))
	_ = os.WriteFile(filepath.Join(repo, "a"), []byte("b\n"), 0o644)
	if guardStampFiles(guardGitState(repo)) != first {
		t.Fatal("uncommitted edit should not change git state stamp")
	}
	time.Sleep(50 * time.Millisecond)
	gitRun(repo, "commit", "-qam", "b")
	if guardStampFiles(guardGitState(repo)) == first {
		t.Fatal("commit should change git state stamp")
	}

	read := map[string]string{"~/a": "1", "~/b": "1", "~/c": "1"}
	now := map[string]string{"~/a": "1", "~/b": "2", "~/c": "1"}
	if got := guardChangedCheckouts(read, now); !slices.Equal(got, []string{"~/b"}) {
		t.Fatalf("changed: %v", got)
	}
	var scan, some any
	_ = json.Unmarshal([]byte(`{"since":"7 days ago","checkouts":[{"path":"~/a","state":"ok","pushed_commits":1},{"path":"~/b","state":"ok","pushed_commits":1}]}`), &scan)
	_ = json.Unmarshal([]byte(`{"since":"7 days ago","checkouts":[{"path":"~/b","state":"ok","pushed_commits":3},{"path":"~/new","state":"ok","pushed_commits":0}]}`), &some)
	guardMergeCheckouts(scan, some)
	held, err := guardReadHeldScan(scan)
	if err != nil || len(held.Checkouts) != 3 || held.Checkouts[1].PushedCommits != 3 || held.Checkouts[2].Path != "~/new" {
		t.Fatalf("merged: %+v %v", held, err)
	}
}

func TestGuardHookMatchesInstalledExact(t *testing.T) {
	oldFiles := toolComponentFiles
	t.Cleanup(func() { toolComponentFiles = oldFiles })
	files, err := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	toolComponentFiles = func() []string { return files }
	got := guardHook()
	const want = `#!/usr/bin/env bash
# lmice guard: every push is read for personal data first, and a repository in a
# guarded folder only goes to the remotes allowed for it (lmice guard --help).
# LMICE_GUARD=allow git push ... passes once, on purpose. Written by lmice guard install.
input="$(cat)"
# gitdcy holds each repository's rules and the personal-data check (ADR 0113):
# lmice guard asks it and records a refusal in lmice changes; without lmice,
# gitdcy checks on its own.
if command -v lmice >/dev/null 2>&1; then
  printf '%s\n' "$input" | lmice guard push "$1" "$2" || exit 1
elif command -v gitdcy >/dev/null 2>&1 && gitdcy rules --help >/dev/null 2>&1; then
  if ! printf '%s\n' "$input" | gitdcy rules check --stdin "$1" "$2"; then
    if [ "${LMICE_GUARD:-}" = allow ]; then
      echo "lmice guard: refused by gitdcy, passed on purpose (LMICE_GUARD=allow)" >&2
    else
      exit 1
    fi
  fi
else
  echo "lmice guard: neither lmice nor gitdcy is installed here, so this push was not read" >&2
fi
GIT_DIR="$(git rev-parse --git-dir 2>/dev/null || true)"
if [ -n "$GIT_DIR" ]; then
  for candidate in "$(dirname "$0")/pre-push.before-lmice-guard" "$GIT_DIR/hooks/pre-push" "$(git rev-parse --show-toplevel 2>/dev/null)/.husky/pre-push"; do
    # A checkout's own gitdcy hook ran its check above already.
    if [ -f "$candidate" ] && grep -q '^# gitdcy rules check: before every push' "$candidate" 2>/dev/null; then continue; fi
    if [ -x "$candidate" ]; then printf '%s\n' "$input" | "$candidate" "$@" || exit 1
    elif [ -f "$candidate" ]; then printf '%s\n' "$input" | bash "$candidate" "$@" || exit 1
    fi
  done
fi
exit 0
`
	if got != want {
		t.Fatalf("guardHook mismatch:\nGOT:\n%s\nWANT:\n%s", got, want)
	}
}

func TestGuardCLIInstallDryRunAndHelp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux guard CLI test")
	}
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	oldProducts := bridgeProducts
	t.Cleanup(func() { bridgeProducts = oldProducts })
	bridgeProducts = func() []bridgeProduct { return nil }

	// Help says lmice writes no rules and includes examples.
	var out bytes.Buffer
	if err := run([]string{"help", "guard"}, &out); err != nil {
		t.Fatalf("help guard: %v", err)
	}
	if !strings.Contains(out.String(), "lmice has no command that writes them") || !strings.Contains(out.String(), "Examples:\n  lmice guard\n") {
		t.Fatalf("help guard:\n%s", out.String())
	}

	// Old subcommands refused.
	for _, old := range [][]string{
		{"guard", "add", "~/x"},
		{"guard", "remove", "~/x"},
		{"guard", "personal", "Jane"},
		{"guard", "allow", "a@example.com"},
	} {
		if err := run(old, &bytes.Buffer{}); cli.ExitCode(err) != 2 {
			t.Errorf("%v: expected usage exit 2, got %v", old, err)
		}
	}

	// Dry run plan JSON.
	out.Reset()
	err := run([]string{"guard", "install", "-n", "-o", "json"}, &out)
	if cli.ExitCode(err) != 0 {
		t.Fatalf("install -n -o json: %v", err)
	}
	var plan map[string]any
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil || plan["schema_version"] != "linuxmice.plan.v1" || plan["dry_run"] != true {
		t.Fatalf("plan json: %s %v", out.String(), err)
	}

	// Install with -y writes hook in isolated HOME.
	out.Reset()
	if err := run([]string{"guard", "install", "-y", "-o", "json"}, &out); err != nil {
		t.Fatalf("install -y: %v", err)
	}
	var status guardStatusReport
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || !status.HookInstalled || !status.HookCurrent {
		t.Fatalf("status after install: %s %v", out.String(), err)
	}

	// Probe guard-attention returns valid JSON with hook state.
	out.Reset()
	if err := runProbes(cli.Options{Rest: []string{"guard-attention", "--every", "0"}}, &out); err != nil {
		t.Fatalf("probe guard-attention: %v", err)
	}
	var att guardAttentionReport
	if err := json.Unmarshal(out.Bytes(), &att); err != nil || !att.HookInstalled || !att.HookCurrent || !att.SetUp || len(att.Scans) == 0 {
		t.Fatalf("attention probe: %s %v", out.String(), err)
	}
}
