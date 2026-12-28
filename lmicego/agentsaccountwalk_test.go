package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The access walk gives the agents' account nothing the owner closed or
// listed as private: a 0700 folder and all below it, a 0600 file, every path
// on the private list (a ~ path, a name with a quote), and never what a link
// points to. Real setfacl and getfacl on a temporary tree; the existing
// account nobody stands in for the agents' account.
func TestAgentAccessWalkLeavesWhatTheOwnerKeptToHimself(t *testing.T) {
	// A Linux device's ACL walk: Git for Windows' setfacl and getfacl are
	// not Linux's, and Windows makes no link without a privilege.
	needsPOSIXShell(t)
	for _, tool := range []string{"setfacl", "getfacl", "find", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	home := t.TempDir()
	src := filepath.Join(home, "notes")
	outside := filepath.Join(home, "outside")
	files := map[string]os.FileMode{
		"open/a.md":            0o644,
		"closed/secret.md":     0o600,
		"closedfile.md":        0o600,
		"listed/plan.md":       0o644,
		"it's listed/x.md":     0o644,
		"open/deeper/b.md":     0o644,
		"../outside/target.md": 0o644,
	}
	for name, mode := range files {
		path := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(src, "closed"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "open", "link")); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(home, "private-paths.txt")
	if err := os.WriteFile(list, []byte("# private\n~/notes/listed\n\n"+filepath.Join(src, "it's listed")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", agentAccessWalk(src, "u:nobody:rwX,d:u:nobody:rwX", "me"))
	cmd.Env = append(os.Environ(), "HOME="+home, "LMICE_PRIVATE_PATHS="+list)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	has := func(path string) bool {
		out, err := exec.Command("getfacl", "-pc", path).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(out), "user:nobody:")
	}
	for _, name := range []string{"open", "open/a.md", "open/deeper", "open/deeper/b.md"} {
		if !has(filepath.Join(src, name)) {
			t.Errorf("%s: the agents' account was not given it", name)
		}
	}
	for _, name := range []string{"closed", "closed/secret.md", "closedfile.md", "listed", "listed/plan.md", "it's listed", "it's listed/x.md"} {
		if has(filepath.Join(src, name)) {
			t.Errorf("%s: given to the agents' account though the owner kept it", name)
		}
	}
	// A listed file anyone could read is closed to other accounts.
	if info, err := os.Stat(filepath.Join(src, "listed", "plan.md")); err != nil || info.Mode().Perm()&0o007 != 0 {
		t.Errorf("listed/plan.md stays readable by others: %v", info.Mode())
	}
	if info, _ := os.Stat(filepath.Join(src, "open", "a.md")); info.Mode().Perm()&0o004 == 0 {
		t.Errorf("open/a.md lost its other bits: %v", info.Mode())
	}
	// Folders carry the default entry too, so what is made in them later is
	// the agents' account's as well.
	if out, _ := exec.Command("getfacl", "-pc", filepath.Join(src, "open")).Output(); !strings.Contains(string(out), "default:user:nobody:rwx") {
		t.Errorf("open: no default entry: %s", out)
	}
	if has(filepath.Join(outside, "target.md")) || has(outside) {
		t.Error("the walk followed a link out of the tree")
	}
}

// A listed folder closed to others counts as closed even when it holds a
// link (whose own mode is always 0777); a file others may read counts as open.
func TestAgentPrivateOpenIgnoresLinks(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	listed := filepath.Join(home, "kept")
	if err := os.MkdirAll(listed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(listed, "a.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.md", filepath.Join(listed, "link")); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(home, "private-paths.txt")
	if err := os.WriteFile(list, []byte("~/kept\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	count := func() string {
		cmd := exec.Command("sh", "-c", agentPrivateOpen)
		cmd.Env = append(os.Environ(), "HOME="+home, "LMICE_PRIVATE_PATHS="+list)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := count(); got != "private_open=0" {
		t.Fatalf("closed folder with a link: %s", got)
	}
	if err := os.Chmod(filepath.Join(listed, "a.md"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != "private_open=1" {
		t.Fatalf("a file others may read: %s", got)
	}
}
