package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The deps probe on a Mac (a stand-in uname says Darwin): macOS's own
// places for pip install --user, pipx, pnpm's settings and global installs,
// and Cargo's Mac target; ~/.config/pnpm, where pnpm on a Mac does not look,
// is not taken for its setting.
func TestTheDepsProbeOnAMac(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write := func(rel, text string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("bin/uname", "#!/bin/sh\ncase \"$1\" in -s) echo Darwin ;; -m) echo arm64 ;; *) echo Darwin ;; esac\n", 0o755)
	write("home/.npmrc", "//registry.npmjs.org/:_authToken=npm_SECRET\nignore-scripts=true\nmin-release-age=14\n", 0o600)
	write("home/.config/pnpm/config.yaml", "minimumReleaseAge: 99999\n", 0o644)
	write("home/Library/Preferences/pnpm/config.yaml", "minimumReleaseAge: 20160\n", 0o644)
	mkdir("home/Library/Python/3.9/lib/python/site-packages/pillow-11.3.0.dist-info")
	mkdir("home/Library/Application Support/pipx/venvs/httpie/lib/python3.12/site-packages/requests-2.32.3.dist-info")
	write("home/Library/pnpm/global/5/pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  typescript@5.9.2:\n    resolution: {integrity: sha512-x}\n", 0o644)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "HOME=" + filepath.Join(dir, "home"), "DEPS_ROOTS=" + filepath.Join(dir, "none") + "/", "DEPS_SYSROOT=" + filepath.Join(dir, "none"), "DEPS_RUNTIMES="}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	for _, want := range []string{
		"setting=npm|ignore-scripts|true\n", "setting=npm|min-release-age|14\n", "setting=pnpm|minimumReleaseAge|20160\n",
		"source=pip-user|" + filepath.Join(dir, "home/Library/Python/3.9/lib/python/site-packages") + "\np=pillow|11.3.0\n",
		"source=pipx|" + filepath.Join(dir, "home/Library/Application Support/pipx/venvs/httpie") + "\np=requests|2.32.3\n",
		"source=pnpm-global|" + filepath.Join(dir, "home/Library/pnpm/global/5") + "\np=typescript|5.9.2\n",
		"done=ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"unsupported=", "SECRET", "99999"} {
		if strings.Contains(out, never) {
			t.Errorf("the probe printed %q:\n%s", never, out)
		}
	}
	// Another system is said to be read not at all, never as clean.
	write("bin/uname", "#!/bin/sh\necho FreeBSD\n", 0o755)
	cmd = exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "HOME=" + filepath.Join(dir, "home")}
	raw, _ = cmd.Output()
	if d := parseDeps("box", string(raw)); d.Status != "unsupported" || !strings.Contains(d.Detail, "none of its packages are checked") {
		t.Errorf("%+v", d)
	}
}

// The probe runs on macOS's BSD sed, awk, find and grep as on Linux's GNU
// ones: a GNU-only form read nothing on a Mac (npm's settings).
func TestTheDepsProbeUsesWhatMacOSHasToo(t *testing.T) {
	// The commands only: a comment line is kept as an empty one.
	code := regexp.MustCompile(`(?m)^[ \t]*#.*$`).ReplaceAllString(depsProbe, "")
	for _, gnu := range []struct{ re, why string }{
		{`sed -n '[^']*\\\|`, `\| in a basic sed expression (BSD sed takes it literally; use sed -E and |)`},
		{`-printf`, `find -printf (BSD find has none)`},
		{`stat -c`, `stat -c (BSD stat takes -f)`},
		{`grep -[a-zA-Z]*P`, `grep -P (BSD grep has no Perl expressions)`},
		{`sed -i`, `sed -i (BSD sed wants a suffix; and the probe changes nothing)`},
	} {
		if loc := regexp.MustCompile(gnu.re).FindStringIndex(code); loc != nil {
			line := strings.Count(code[:loc[0]], "\n") + 1
			t.Errorf("deps-probe.sh line %d: %s", line, gnu.why)
		}
	}
}
