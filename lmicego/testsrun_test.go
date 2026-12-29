package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func TestTestsFolderWithoutGitHasNoCommitAndNoGitError(t *testing.T) {
	dir := t.TempDir()
	res := testsRunOne(testsEntry{
		Name:    "notes",
		Repo:    dir,
		Command: "echo listed; exit 1",
	})
	if res.Commit != "" {
		t.Fatalf("commit=%q, want empty", res.Commit)
	}
	if strings.Contains(res.Tail, "not a git repository") {
		t.Fatalf("tail leaked git error: %q", res.Tail)
	}
	if testsAtCommit("") != "" || testsAtCommit("abc1234567") != " at abc1234567" {
		t.Fatalf("testsAtCommit mismatch")
	}
	report := testsReport{
		RanAt:   uint64(time.Now().Unix()),
		Results: []testsResult{res},
	}
	text := textTests(report)
	if !strings.Contains(text, "notes"+testsNotGit) {
		t.Fatalf("text missing not-git note: %q", text)
	}
}

func TestTestsFlakyNoticeFailedAndCargoSummary(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "seen")
	entry := func(cmd string) testsEntry {
		return testsEntry{Name: "x", Repo: dir, Command: cmd}
	}
	flaky := testsRunOne(entry("if [ -e '" + marker + "' ]; then echo ok; else touch '" + marker + "'; echo boom; exit 1; fi"))
	if flaky.State != "flaky" || !strings.Contains(flaky.Tail, "boom") {
		t.Fatalf("flaky=%+v", flaky)
	}
	if got := testsRunOne(entry("true")); got.State != "passed" {
		t.Fatalf("passed=%+v", got)
	}
	notice := testsRunOne(entry("echo due; exit 4"))
	if notice.State != "notice" || !strings.Contains(notice.Tail, "due") {
		t.Fatalf("notice=%+v", notice)
	}
	failed := testsRunOne(entry("echo broken; exit 3"))
	if failed.State != "failed" || !strings.Contains(failed.Tail, "broken") {
		t.Fatalf("failed=%+v", failed)
	}
	cargo := testsRunOne(entry("printf 'test a::b ... ok\\ntest a::c ... FAILED\\n\\nfailures:\\n\\n---- a::c stdout ----\\n\\nthread '\\''a::c'\\'' (1108459) panicked at src/a.rs:12:5:\\nassertion `left == right` failed\\n  left: 1\\n right: 2\\nnote: run with `RUST_BACKTRACE=1`\\n\\nerror: test failed, to rerun pass `-p lmice --bin lmice`\\n'; exit 101"))
	want := "1 test(s) failed:\n  a::c: assertion `left == right` failed (src/a.rs:12:5)"
	if cargo.Tail != want {
		t.Fatalf("cargo tail=%q, want %q", cargo.Tail, want)
	}
	if !strings.Contains(cargo.Output, "RUST_BACKTRACE") {
		t.Fatalf("raw output lost: %q", cargo.Output)
	}
}

func TestTestsGoFailuresAndBuildErrorsReadPlainly(t *testing.T) {
	goOut := "=== RUN   TestX\n    x_test.go:12: got 1, want 2\n--- FAIL: TestX (0.00s)\n    x_test.go:12: got 1, want 2\nFAIL\nFAIL\tgithub.com/x/y\t0.01s\n"
	got, ok := testsSummary(goOut)
	if !ok || got != "1 test(s) failed:\n  TestX: x_test.go:12: got 1, want 2" {
		t.Fatalf("go summary=%q ok=%v", got, ok)
	}
	buildOut := "   Compiling lmice v0.1.0\nerror[E0308]: mismatched types\n   --> crates/lmice/src/x.rs:12:5\n    |\nerror: could not compile `lmice` (bin \"lmice\") due to 1 previous error\n"
	got, ok = testsSummary(buildOut)
	if !ok || got != "does not compile:\n  error[E0308]: mismatched types (crates/lmice/src/x.rs:12:5)" {
		t.Fatalf("build summary=%q ok=%v", got, ok)
	}
	if _, ok := testsSummary("all good\n"); ok {
		t.Fatal("unexpected summary for passing output")
	}
}

func TestTestsLoadRefusesUnknownFieldsAndBadNames(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := filepath.Join(home, testsConfigRel)
	if err := os.MkdirAll(filepath.Dir(cfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("[[test]]\nname = \"bad name\"\nrepo = \"~\"\ncommand = \"true\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := testsLoad(); err == nil || !strings.Contains(err.Error(), "plain words") {
		t.Fatalf("bad name err=%v", err)
	}
	if err := os.WriteFile(cfg, []byte("[[test]]\nname = \"ok\"\nrepo = \"~\"\ncommand = \"true\"\nextra = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := testsLoad(); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown field err=%v", err)
	}
}

func TestTestsRunCLIFlowsAndRefusedInputs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	oldReset := testsResetFailed
	resetCalls := 0
	testsResetFailed = func() { resetCalls++ }
	t.Cleanup(func() { testsResetFailed = oldReset })

	var out bytes.Buffer
	if err := runTests(cli.Options{Fleet: true}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("--fleet exit=%d", cli.ExitCode(err))
	}
	if err := runTests(cli.Options{Rest: []string{"schedule", "maybe"}}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("bad schedule exit=%d", cli.ExitCode(err))
	}
	if err := runTests(cli.Options{}, &out); err != nil || !strings.Contains(out.String(), "have not run") {
		t.Fatalf("empty last: out=%q err=%v", out.String(), err)
	}

	repo := filepath.ToSlash(t.TempDir())
	cfg := filepath.Join(home, testsConfigRel)
	if err := os.MkdirAll(filepath.Dir(cfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("[[test]]\nname = \"demo\"\nrepo = \""+repo+"\"\ncommand = \"true\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dry run plans without executing.
	out.Reset()
	if err := runTests(cli.Options{Rest: []string{"run"}, DryRun: true}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("dry-run err=%v", err)
	}

	// Passing run writes state JSON and calls reset-failed.
	out.Reset()
	if err := runTests(cli.Options{Rest: []string{"run"}, JSON: true}, &out); err != nil {
		t.Fatalf("run err=%v", err)
	}
	var report testsReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Results) != 1 || report.Results[0].State != "passed" {
		t.Fatalf("bad json: %s (%v)", out.String(), err)
	}
	if resetCalls != 1 {
		t.Fatalf("resetCalls=%d, want 1", resetCalls)
	}
	if last, ok := testsLast(); !ok || len(last.Results) != 1 {
		t.Fatalf("testsLast failed: ok=%v", ok)
	}
}
