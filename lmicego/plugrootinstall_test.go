package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// plugrootInstall is the shipped plugroot.toml's install script with its
// fixed places moved into the test's own folder.
func plugrootInstall(t *testing.T, root string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "components", "plugroot.toml"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "install = '''")
	script, _, ok2 := strings.Cut(rest, "'''")
	if !ok || !ok2 {
		t.Fatal("plugroot.toml has no install script")
	}
	return strings.NewReplacer(
		"/usr/local/go/bin/go", filepath.Join(root, "nogo"),
		"/usr/local/bin/plugroot", filepath.Join(root, "wrapper"),
		"/opt/plugroot", filepath.Join(root, "code"),
	).Replace(script)
}

// A fresh Arch device has no Go when Plugroot is built, before setup adds
// the languages: the script takes Go from pacman and builds.
func TestPlugrootInstallTakesGoFromPacmanOnAFreshArchDevice(t *testing.T) {
	linuxDeviceOnly(t, "Plugroot's install script (sh with pacman, sudo and chown stand-ins, its tools linked into a PATH of its own)")
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	code := filepath.Join(root, "code")
	for _, d := range []string{bin, filepath.Join(code, ".git"), filepath.Join(code, "scripts")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(code, "go.mod"):              "module example.com/plugroot\n",
		filepath.Join(code, "scripts", "plugroot"): "#!/bin/sh\n",
	}
	fakes := map[string]string{
		"git":      "#!/bin/sh\ncase \"$1\" in rev-parse) echo old;; esac\nexit 0\n",
		"sudo":     "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n",
		"pacman":   "#!/bin/sh\necho \"pacman $*\" >> \"$CALLS\"\nprintf '#!/bin/sh\\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && echo built > \"$2\"; shift; done\\n' > \"$BIN/go\"\nchmod 755 \"$BIN/go\"\n",
		"hostname": "#!/bin/sh\necho box\n",
	}
	for name, text := range fakes {
		files[filepath.Join(bin, name)] = text
	}
	for path, text := range files {
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"sh", "mkdir", "chown", "id", "cp", "install", "mktemp", "date", "chmod", "cat"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(tool + " is not here")
		}
		if err := os.Symlink(real, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(root, "calls")
	cmd := exec.Command(filepath.Join(bin, "sh"), "-c", plugrootInstall(t, root))
	cmd.Env = []string{"PATH=" + bin, "HOME=" + root, "BIN=" + bin, "CALLS=" + calls, "SOURCE=https://example.com/plugroot.git", "COMMIT=" + strings.Repeat("a", 40)}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "done=built aaaaaaa") {
		t.Fatalf("%v: %s", err, out)
	}
	said, _ := os.ReadFile(calls)
	if !strings.Contains(string(said), "pacman -S --needed --noconfirm go") {
		t.Fatalf("pacman was not asked for Go: %q", said)
	}
	if got, _ := os.ReadFile(filepath.Join(code, "bin", "plugroot")); string(got) != "built\n" {
		t.Fatalf("bin/plugroot is %q", got)
	}
}

// plugrootConverge is the shipped plugroot.toml's converge script.
func plugrootConverge(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "components", "plugroot.toml"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "converge = '''")
	script, _, ok2 := strings.Cut(rest, "'''")
	if !ok || !ok2 {
		t.Fatal("plugroot.toml has no converge script")
	}
	return script
}

// Plugroot starts its units with systemctl start, and one ordered after
// tailscale-online.target waits there until tailscale up: on a new device
// the rebuild's Plugroot services step held for ever. Each start is now
// queued (--no-block) and the units still queued are named.
func TestPlugrootConvergeQueuesStartsThatWaitForTheTailnet(t *testing.T) {
	linuxDeviceOnly(t, "Plugroot's converge script (sh with systemctl and sudo stand-ins, its tools linked into a PATH of its own)")
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakes := map[string]string{
		"sudo": "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n",
		// Plugroot's own up: a start through whatever systemctl its PATH finds.
		"plugroot": "#!/bin/sh\n[ \"$1\" = up ] || exit 0\nsystemctl start web.service\necho 'web: started'\n",
		// A start without --no-block waits for its job, here for ever.
		"systemctl": "#!/bin/sh\necho \"systemctl $*\" >> \"$CALLS\"\ncase \" $* \" in\n" +
			"  *' list-jobs '*) printf '7 web.service start waiting\\n8 tailscale-online.target start waiting\\n9 tailscale-wait-online.service start running\\n' ;;\n" +
			"  *' --no-block '*) ;;\n  *' start '*) sleep 600 ;;\nesac\n",
	}
	for name, text := range fakes {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"sh", "env", "mktemp", "chmod", "cat", "rm", "tail", "awk", "sleep"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(tool + " is not here")
		}
		if err := os.Symlink(real, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(root, "calls")
	cmd := exec.Command(filepath.Join(bin, "sh"), "-c", plugrootConverge(t))
	cmd.Env = []string{"PATH=" + bin, "HOME=" + root, "TMPDIR=" + root, "CALLS=" + calls}
	cmd.WaitDelay = time.Second
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the converge script waited on a start job")
	}
	if err != nil || !strings.Contains(string(out), "done=plugroot; queued until what they are ordered after is up (the tailnet: tailscale up): web.service\n") {
		t.Fatalf("%v: %s", err, out)
	}
	said, _ := os.ReadFile(calls)
	if !strings.Contains(string(said), "systemctl --no-block start web.service") {
		t.Fatalf("the start was not queued: %q", said)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "tmp.*")); len(left) > 0 {
		t.Fatalf("its PATH folder was left: %v", left)
	}
}
