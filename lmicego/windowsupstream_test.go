package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitAt(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	out, err := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commitAt adds a file to dir's repository and commits it.
func commitAt(t *testing.T, dir, name string) {
	t.Helper()
	writeAt(t, filepath.Join(dir, "components", name), "id = \"x\"\n")
	gitAt(t, dir, "add", ".")
	gitAt(t, dir, "commit", "-q", "-m", name)
}

// A clone one commit behind its upstream: the daily update builds the commit
// checked out, never moves the checkout, and names the upstream's newer
// commit as not built; a clone with a commit of its own builds what it has
// and says why.
func TestTheUpdateBuildsOnlyWhatIsMergedHere(t *testing.T) {
	inCall(t, "", true)
	upstream := lmiceCheckoutAt(t)
	dir := filepath.Join(t.TempDir(), "clone")
	gitAt(t, "", "clone", "-q", upstream, dir)
	commitAt(t, upstream, "second.toml")
	want, _, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	writeAt(t, filepath.Join(home, ".lmice", "lmice.exe"), "installed")
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	wasSays, wasGo := installedSays, goRun
	t.Cleanup(func() { installedSays, goRun = wasSays, wasGo })
	installedSays = func(string) string { return "lmice 2026.01.01-0000000000" }
	stop := errors.New("the build was reached")
	built := ""
	goRun = func(string, []string, ...string) error { built = gitAt(t, dir, "rev-parse", "HEAD"); return stop }
	before := gitAt(t, dir, "rev-parse", "HEAD")

	var out bytes.Buffer
	if err := windowsUpdateFromSource(cli.Options{DryRun: true}, home, dir, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("plan: %v", err)
	}
	if got := gitAt(t, dir, "rev-parse", "HEAD"); got != before {
		t.Fatal("a plan moved the checkout")
	}

	if err := windowsUpdateFromSource(cli.Options{Yes: true}, home, dir, &out); !errors.Is(err, stop) {
		t.Fatalf("update: %v", err)
	}
	if built != before || gitAt(t, dir, "rev-parse", "HEAD") != before {
		t.Fatalf("built %s, the checkout now at %s, want both %s (the upstream's commit not taken)", built, gitAt(t, dir, "rev-parse", "HEAD"), before)
	}

	installedSays = func(string) string { return "lmice " + want }
	out.Reset()
	if err := windowsUpdateFromSource(cli.Options{Yes: true}, home, dir, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "current already "+want+", the commit checked out in") || !strings.Contains(out.String(), "1 newer commit(s), not built") {
		t.Errorf("current: %q", out.String())
	}

	// A commit of its own: built as it is, and the answer says why.
	commitAt(t, dir, "own.toml")
	commitAt(t, upstream, "third.toml")
	own, _, err := checkoutVersion(dir)
	if err != nil {
		t.Fatal(err)
	}
	installedSays = func(string) string { return "lmice " + own }
	out.Reset()
	if err := windowsUpdateFromSource(cli.Options{Yes: true}, home, dir, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "already "+own) || !strings.Contains(out.String(), "commits its upstream lacks") {
		t.Errorf("diverged: %q", out.String())
	}
}

// A checkout without an upstream builds what it has, as before.
func TestACheckoutWithoutUpstreamIsBuiltAsItIs(t *testing.T) {
	dir := lmiceCheckoutAt(t)
	if up, _, note := upstreamAhead(dir); up != "" || note != "" {
		t.Fatalf("%q %q", up, note)
	}
}
