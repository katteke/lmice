package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// RESTORE.sh on a fresh machine, end to end, with a real age key made for
// the test and a backup in the export's own format: the drill changes
// nothing; a wrong key, a key of the wrong form and a machine without
// Tailscale are refused before anything changes; the restore puts lmice,
// the services integration's code, the backup, the fleet folder (cloned from the restored
// Forgejo), the GUI and sign-in in place, starts Forgejo before handing the
// rest to lmice fleet apply; and a second run is safe. sudo, Tailscale,
// systemd and Docker are stand-ins: nothing reaches this machine's own.
func TestRestoreShOnAFreshMachine(t *testing.T) {
	if runtime.GOOS == "windows" {
		// restore.sh is a fresh Linux machine's; its fixture's links need
		// Windows' Developer Mode.
		t.Skip("restore.sh runs on Linux")
	}
	for _, tool := range []string{"age", "age-keygen", "git", "tar", "sha256sum", "mkfifo"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed here")
		}
	}
	home, _, folder := kitFixture(t)
	// The restore decrypts with the kit's age: the real one, found above.
	usbAgePath = func() (string, error) { return exec.LookPath("age") }
	run := func(dir string, name string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_GLOBAL=/dev/null")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v", name, args, err)
		}
		return out
	}
	// The backup, as plugroot-backup-export makes it: tar -C STAGING . , age.
	staging := t.TempDir()
	for path, content := range map[string]string{
		"host/exported-at.txt":            "2026-11-13T03:49:58+00:00\n",
		"linuxmice/config/settings":       "lmice's settings\n",
		"linuxmice-identity/config/x":     "sign-in\n",
		"plugroot-private/env":            "PUID=1000\n",
		"services/navidrome/data/db.file": "music\n",
	} {
		os.MkdirAll(filepath.Join(staging, filepath.Dir(path)), 0o755)
		os.WriteFile(filepath.Join(staging, path), []byte(content), 0o600)
	}
	work := t.TempDir()
	run(work, "git", "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(work, "example.toml"), []byte("# the fleet file\n"), 0o644)
	run(work, "git", "add", ".")
	run(work, "git", "commit", "-q", "-m", "fleet")
	bare := filepath.Join(staging, "services", "forgejo", "data", "git", "repositories", "org", "fleet.git")
	run(work, "git", "clone", "-q", "--bare", work, bare)
	keys := t.TempDir()
	run(keys, "age-keygen", "-o", "right")
	run(keys, "age-keygen", "-o", "wrong")
	keyOf := func(name string) string {
		raw, _ := os.ReadFile(filepath.Join(keys, name))
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "AGE-SECRET-KEY-1") {
				return line
			}
		}
		t.Fatal("no key in " + name)
		return ""
	}
	recipient := strings.TrimSpace(string(run(keys, "age-keygen", "-y", "right")))
	plain := filepath.Join(t.TempDir(), "backup.tar")
	run(staging, "tar", "-cf", plain, ".")
	name := "backup-20261113T030000Z.tar.age"
	run(folder, "age", "-r", recipient, "-o", name, plain)
	os.WriteFile(filepath.Join(folder, name+".sha256"), run(folder, "sha256sum", name), 0o644)
	kit, top, info, err := buildKit(home, "server1", "backup-*.tar.age")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeKit(folder, kit, top, &info); err != nil {
		t.Fatal(err)
	}

	// The fresh machine.
	fresh, newHome := t.TempDir(), filepath.Join(t.TempDir(), "alex")
	os.MkdirAll(newHome, 0o755)
	stubs := t.TempDir()
	log := filepath.Join(t.TempDir(), "log")
	for tool, body := range map[string]string{
		"sudo":        "case \"${1:-}\" in -v) exit 0 ;; -n) shift ;; esac\nexec \"$@\"",
		"hostname":    "echo server1",
		"hostnamectl": "echo \"hostnamectl $*\" >>\"$RESTORE_LOG\"",
		"tailscale":   "[ -n \"${TS_UP:-}\" ] || exit 1\necho 100.64.0.9",
		"systemctl":   "echo \"systemctl $*\" >>\"$RESTORE_LOG\"",
		"loginctl":    "echo \"loginctl $*\" >>\"$RESTORE_LOG\"",
		"docker":      "[ \"$1 $2\" = 'compose version' ] && exit 0\necho \"docker $*\" >>\"$RESTORE_LOG\"",
		"rsync":       "exit 0",
		"sqlite3":     "exit 0",
		"curl":        "exit 0",
	} {
		os.WriteFile(filepath.Join(stubs, tool), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	restore := func(key string, tsUp bool, args ...string) (string, int) {
		t.Helper()
		cmd := exec.Command("sh", append([]string{filepath.Join(folder, usbRestoreSh)}, args...)...)
		env := []string{"HOME=" + newHome, "PATH=" + stubs + ":/usr/bin:/bin", "LMICE_RESTORE_ROOT=" + fresh, "RESTORE_LOG=" + log, "XDG_RUNTIME_DIR=" + t.TempDir(), "GIT_CONFIG_GLOBAL=/dev/null"}
		if tsUp {
			env = append(env, "TS_UP=1")
		}
		cmd.Env = env
		cmd.Stdin = strings.NewReader(key + "\n")
		out, err := cmd.CombinedOutput()
		code := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), code
	}
	untouched := func(what string) {
		t.Helper()
		if entries, _ := os.ReadDir(newHome); len(entries) != 0 {
			t.Fatalf("%s wrote into the home folder: %v", what, entries)
		}
		if entries, _ := os.ReadDir(fresh); len(entries) != 0 {
			t.Fatalf("%s wrote into the machine: %v", what, entries)
		}
	}

	if out, code := restore("", false, "--check"); code != 2 || !strings.Contains(out, "No key entered") || !strings.Contains(out, "device that decrypts") || strings.Contains(out, "The drill passed") {
		t.Fatalf("missing key: %d\n%s", code, out)
	}
	untouched("missing key")
	// The whole key file, as kept in a password manager's note.
	whole, _ := os.ReadFile(filepath.Join(keys, "right"))
	out, code := restore(string(whole), false, "--check")
	if code != 0 || !strings.Contains(out, "The drill passed") || !strings.Contains(out, "in it: host/ linuxmice-identity/ linuxmice/ plugroot-private/ services/") || strings.Contains(out, "NOT in it") || !strings.Contains(out, "lmice 2026.11.13-abcdef0123") {
		t.Fatalf("the drill: %d\n%s", code, out)
	}
	untouched("the drill")
	if out, code := restore("hello", true); code != 2 || !strings.Contains(out, "not an age key") {
		t.Fatalf("a key of the wrong form: %d\n%s", code, out)
	}
	if out, code := restore(keyOf("wrong"), true, "--check"); code != 1 || !strings.Contains(out, "the key does not open") {
		t.Fatalf("a wrong key: %d\n%s", code, out)
	}
	if out, code := restore(keyOf("right"), false); code != 3 || !strings.Contains(out, "sudo tailscale up") || !strings.Contains(out, "tailscale lock sign") {
		t.Fatalf("no Tailscale: %d\n%s", code, out)
	}
	untouched("the refusals")

	out, code = restore(keyOf("right"), true)
	if code != 0 || !strings.Contains(out, "Done") {
		t.Fatalf("the restore: %d\n%s", code, out)
	}
	// Step 2 names the integration by its display name, not the backup's
	// file (both were once one variable).
	if !strings.Contains(out, "== 2/6 Plugroot") || !strings.Contains(out, "Plugroot's code put in") || strings.Contains(out, ".tar.age's code") {
		t.Fatalf("step 2's words:\n%s", out)
	}
	logged, _ := os.ReadFile(log)
	steps := string(logged)
	at := -1
	for _, s := range []string{"install from file://", "restore server1", "systemctl --user enable --now linuxmice-identity.service", "plugroot --root " + filepath.Join(fresh, "opt", "plugroot") + " up forgejo", "lmice fleet apply -d server1 -y"} {
		i := strings.Index(steps, s)
		if i < 0 || i < at {
			t.Fatalf("%q missing or out of order in:\n%s\n%s", s, steps, out)
		}
		at = i
	}
	for path, why := range map[string]string{
		filepath.Join(fresh, "opt", "plugroot", "bin", "plugroot"):                                      "the integration's code",
		filepath.Join(fresh, "usr", "local", "bin", "plugroot"):                                         "the integration's command",
		filepath.Join(fresh, "opt", "plugroot-state", "services", "forgejo"):                            "the backup's services",
		filepath.Join(newHome, "Documents", "github", "fleet", "example.toml"):                          "the fleet folder, cloned from the restored Forgejo",
		filepath.Join(newHome, ".local", "opt", "micedale", "2026.11.12-0123456789", "bin", "micedale"): "the GUI",
		filepath.Join(newHome, ".config", "systemd", "user", "linuxmice-identity.service"):              "the sign-in unit",
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s: %v", why, err)
		}
	}
	if link, _ := os.Readlink(filepath.Join(newHome, ".config", "linuxmice", "fleet")); link != filepath.Join(newHome, "Documents", "github", "fleet") {
		t.Errorf("the fleet folder's link is %q (rehomed from %s)", link, home)
	}
	if link, _ := os.Readlink(filepath.Join(newHome, ".local", "bin", "lmidentityd")); !strings.HasSuffix(link, "lmidentityd/2026.11.12-0123456789/bin/lmidentityd") {
		t.Errorf("lmidentityd's link is %q", link)
	}

	// Again: what the first run started stops, what it placed is kept aside.
	os.WriteFile(log, nil, 0o644)
	out, code = restore(keyOf("right"), true)
	if code != 0 {
		t.Fatalf("a second run: %d\n%s", code, out)
	}
	logged, _ = os.ReadFile(log)
	if !strings.Contains(string(logged), "up forgejo") || !strings.Contains(string(logged), " down all") || !strings.Contains(out, "is here already: kept") {
		t.Fatalf("a second run:\n%s\n%s", logged, out)
	}
	if aside, _ := filepath.Glob(filepath.Join(fresh, "opt", "plugroot-state", "services.pre-restore-*")); len(aside) != 1 {
		t.Fatalf("what the first run placed is not kept aside: %v", aside)
	}
	// A stick whose kit was changed is refused before the key is asked for.
	os.WriteFile(filepath.Join(folder, usbKitDir, "units", "micedale.service"), []byte("changed by someone"), 0o644)
	if out, code := restore(keyOf("right"), true, "--check"); code != 1 || !strings.Contains(out, "does not match its checksums") {
		t.Fatalf("a changed kit: %d\n%s", code, out)
	}
}

func TestRestoreShReadsGzippedBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("restore.sh runs on Linux")
	}
	for _, tool := range []string{"age", "age-keygen", "git", "tar", "gzip", "sha256sum", "mkfifo"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed here")
		}
	}
	home, _, folder := kitFixture(t)
	usbAgePath = func() (string, error) { return exec.LookPath("age") }
	run := func(dir, name string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_GLOBAL=/dev/null")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v", name, args, err)
		}
		return out
	}
	staging := t.TempDir()
	for path, content := range map[string]string{
		"host/exported-at.txt":            "2026-12-25T03:49:58+00:00\n",
		"linuxmice/config/settings":       "lmice's settings\n",
		"services/navidrome/data/db.file": "music\n",
	} {
		os.MkdirAll(filepath.Join(staging, filepath.Dir(path)), 0o755)
		os.WriteFile(filepath.Join(staging, path), []byte(content), 0o600)
	}
	keys := t.TempDir()
	run(keys, "age-keygen", "-o", "right")
	raw, _ := os.ReadFile(filepath.Join(keys, "right"))
	var key string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "AGE-SECRET-KEY-1") {
			key = line
		}
	}
	recipient := strings.TrimSpace(string(run(keys, "age-keygen", "-y", "right")))
	plain := filepath.Join(t.TempDir(), "backup.tar.gz")
	run(staging, "tar", "-czf", plain, ".")
	name := "backup-20261225T030000Z.tar.age"
	run(folder, "age", "-r", recipient, "-o", name, plain)
	os.WriteFile(filepath.Join(folder, name+".sha256"), run(folder, "sha256sum", name), 0o644)
	kit, top, info, err := buildKit(home, "server1", "backup-*.tar.age")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeKit(folder, kit, top, &info); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", filepath.Join(folder, "RESTORE.sh"), "--check")
	cmd.Stdin = strings.NewReader(key + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "The drill passed") || !strings.Contains(string(out), "services/") {
		t.Fatalf("gzip --check: %v\n%s", err, out)
	}
}
