//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shellInventory is what inventory-probe.sh prints here, run as lmice runs
// it on this device.
func shellInventory(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(inventoryShellProbe))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func goInventory(t *testing.T) string {
	t.Helper()
	facts, err := inventoryFacts(time.Minute)
	if err != nil {
		t.Skip(err)
	}
	return strings.Join(facts, "\n") + "\n"
}

// script writes an executable sh script.
func script(t *testing.T, path, body string) {
	t.Helper()
	mkdir(t, filepath.Dir(path))
	writeText(t, path, "#!/bin/sh\n"+body+"\n")
	os.Chmod(path, 0o755)
}

// inventoryHome is a home folder with something for every rule of the
// probe, and stub dpkg-query, apt-mark, flatpak, snap, systemctl, docker
// and git first on PATH. The rest of the machine (/usr, /opt, the
// installer's list) is this machine's, read by both probes alike.
func inventoryHome(t *testing.T) string {
	t.Helper()
	home, stubs := t.TempDir(), t.TempDir()
	setTestHome(t, home)
	t.Setenv("PATH", stubs+":"+os.Getenv("PATH"))
	t.Setenv("PLAYWRIGHT_BROWSERS_PATH", "")
	for name, body := range map[string]string{
		"dpkg-query": `printf 'ii  zzgit 1:2.43\nii  zzjq 1.7\nrc  zzold 1\nii  zzmulti 2.39\nii  zzmulti 2.39b\niU  zzhalf 1\n'`,
		"apt-mark":   `printf 'zzjq\nzzgit\nzzgit\nzzmulti\nzznotinstalled\nzzold\n'`,
		"flatpak":    `printf 'org.signal.Signal\t7.1\n\norg.x.Y\n'`,
		"snap":       `printf 'Name Version Rev\ncore22 1 2\nfirefox 130.0 1\ngnome-42-2204 1 1\n'`,
		"systemctl":  `[ "$1" = --user ] && { printf 'u.service enabled enabled\n'; exit 0; }; printf 'a.service enabled enabled\nb.timer enabled enabled\n'`,
		"docker": `case "$*" in
  "ps") exit 0 ;;
  "ps -a --format {{.Names}}|{{.Image}}") printf 'web|nginx:1@sha256:abc\ndb|postgres:16\n' ;;
  "ps --format {{.Names}}") printf 'web\ndb\n' ;;
  "exec web sh -c "*) printf 'node|v20.11.1\npython3|Python 3.12.1\nbun|\n' ;;
  "exec db sh -c "*) printf 'php|PHP 8.3.6 (cli)' ;;
esac`,
		"git": `[ "$3 $4" = "rev-parse HEAD" ] && echo abcdef0123456789`,
	} {
		script(t, filepath.Join(stubs, name), body)
	}
	// A mise shim on PATH stays itself: its name picks what it runs.
	script(t, filepath.Join(home, ".local/share/mise/bin/mise"), `echo "v24.2.0"`)
	os.Symlink(filepath.Join(home, ".local/share/mise/bin/mise"), filepath.Join(stubs, "node"))
	script(t, filepath.Join(home, ".nvm/versions/node/v22.1.0/bin/node"), `echo v22.1.0`)
	mkdir(t, filepath.Join(home, ".nvm/versions/node/v20.0.0/bin"))
	os.Symlink(filepath.Join(home, ".nvm/versions/node/v22.1.0/bin/node"), filepath.Join(home, ".nvm/versions/node/v20.0.0/bin/node"))
	script(t, filepath.Join(home, ".nvm/versions/node/.hidden/bin/node"), `echo v1.0.0`)
	script(t, filepath.Join(home, ".local/share/mise/installs/python/3.11.16/bin/python3"), `echo Python 3.11.16`)
	script(t, filepath.Join(home, ".bun/bin/bun"), `echo 1.4.4`)
	script(t, filepath.Join(home, ".local/share/agent/versions/1/node"), `echo v24.5.0`)
	script(t, filepath.Join(home, ".local/share/agent/node_modules/x/node"), `echo v9.0.0`)
	script(t, filepath.Join(home, ".local/opt/tool/bin/php"), `echo "PHP 8.4.1 (cli)" >&2`)
	script(t, filepath.Join(home, ".local/opt/quiet/node"), `exit 0`)
	// Playwright: a build its installs list, one none lists, and Puppeteer.
	pw := filepath.Join(home, ".cache/ms-playwright")
	script(t, filepath.Join(pw, "chromium-1247/chrome-linux64/chrome"), `echo "Chromium 155.0.8059.12"`)
	script(t, filepath.Join(pw, "chromium-1100/chrome-linux64/chrome"), `echo "Chromium 140.0.1.1"`)
	install := filepath.Join(home, "project/node_modules/playwright-core")
	mkdir(t, install)
	writeText(t, filepath.Join(install, "browsers.json"), `{"browsers": [{"name": "chromium", "revision": "1247"}, {"name": "firefox", "revision": "1490"}]}`)
	mkdir(t, filepath.Join(pw, ".links"))
	writeText(t, filepath.Join(pw, ".links/one"), install+"\n")
	script(t, filepath.Join(home, ".cache/puppeteer/chrome/linux-131/chrome-linux64/chrome"), `echo "Google Chrome for Testing 131.0.6778.85"`)
	// Electron apps: one with its version file, one whose program says it.
	app := filepath.Join(home, ".local/share/App")
	mkdir(t, filepath.Join(app, "resources"))
	writeText(t, filepath.Join(app, "v8_context_snapshot.bin"), "")
	writeText(t, filepath.Join(app, "resources/app.asar"), "")
	writeText(t, filepath.Join(app, "version"), "30.1.2\n")
	other := filepath.Join(home, ".local/opt/App2")
	mkdir(t, filepath.Join(other, "resources/app"))
	writeText(t, filepath.Join(other, "snapshot_blob.bin"), "")
	writeText(t, filepath.Join(other, "resources/app/package.json"), "{}")
	writeText(t, filepath.Join(other, "version"), "nope\n")
	program, err := os.OpenFile(filepath.Join(other, "app2"), os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	program.WriteAt([]byte("Electron/3x Electron/31.0.1.4 Electron/32.0.0"), 5<<20)
	program.Truncate(41 << 20)
	program.Close()
	// Programs: a tool with its commit, kept copies, one it may not run, a
	// hidden one.
	script(t, filepath.Join(home, ".local/bin/lmice"), "true")
	mkdir(t, filepath.Join(home, ".local/state/linuxmice/tools"))
	writeText(t, filepath.Join(home, ".local/state/linuxmice/tools/lmice.commit"), "0123456789abcdef\n")
	for _, name := range []string{"old.bak-2026-11-01", "tool.linuxmice", "x.new", "__pycache__", ".hidden", "other"} {
		script(t, filepath.Join(home, ".local/bin", name), "true")
	}
	writeText(t, filepath.Join(home, ".local/bin/notes.txt"), "")
	// mise's shims: one ~/.local/bin does not have counts, one it has is
	// counted once, a file that is not a program is not one.
	t.Setenv("MISE_DATA_DIR", "")
	mkdir(t, filepath.Join(home, ".local/share/mise/shims"))
	os.Symlink(filepath.Join(home, ".local/share/mise/bin/mise"), filepath.Join(home, ".local/share/mise/shims/go"))
	os.Symlink(filepath.Join(home, ".local/share/mise/bin/mise"), filepath.Join(home, ".local/share/mise/shims/lmice"))
	writeText(t, filepath.Join(home, ".local/share/mise/shims/readme"), "")
	// Programs a login shell finds by name: rustup's in ~/.cargo/bin, Go's,
	// and a file there that is not a program.
	script(t, filepath.Join(home, ".cargo/bin/cargo"), "true")
	script(t, filepath.Join(home, ".cargo/bin/rustc"), "true")
	writeText(t, filepath.Join(home, ".cargo/bin/zzreadme"), "")
	script(t, filepath.Join(home, "go/bin/gopls"), "true")
	// Checkouts: sh sorts a/ after a-b/.
	for _, name := range []string{"a", "a-b", "b"} {
		mkdir(t, filepath.Join(home, "Documents/github", name, ".git"))
	}
	mkdir(t, filepath.Join(home, "Documents/github/notrepo"))
	return home
}

// withoutMachineRuntimes drops the runtimes this machine has of its own
// (/usr/bin/java, a ruby on PATH): each probe asks them their version
// within 5 seconds, so under load one probe may list one the other timed
// out on. What is left are the home's and the stubs' own.
func withoutMachineRuntimes(out string) string {
	var keep []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "runtimes=") && !strings.Contains(line, " @~/") && !strings.Contains(line, " @container:") &&
			!strings.HasPrefix(line, "runtimes=node|") && !strings.HasPrefix(line, "runtimes=bun|") {
			continue
		}
		keep = append(keep, line)
	}
	return strings.Join(keep, "\n")
}

// The Go probe answers what the shell probe answers, line for line, for a
// home with something for every rule; the machine's own runtimes, whose
// answer depends on the machine's load, are left out of the comparison.
func TestTheGoInventoryProbeAnswersAsTheShellProbe(t *testing.T) {
	inventoryHome(t)
	full := goInventory(t)
	shell, mine := withoutMachineRuntimes(shellInventory(t)), withoutMachineRuntimes(full)
	if shell != mine {
		a, b := strings.Split(shell, "\n"), strings.Split(mine, "\n")
		for i := range max(len(a), len(b)) {
			if i >= len(a) || i >= len(b) || a[i] != b[i] {
				t.Fatalf("line %d differs:\nshell %q\ngo    %q", i+1, a[min(i, len(a)-1)], b[min(i, len(b)-1)])
			}
		}
	}
	for _, want := range []string{
		"\nsystem=debian\ntotal=4\npackages=zzgit|1:2.43\npackages=zzjq|1.7\npackages=zzmulti|2.39\npackages=zzmulti|2.39b\n",
		"\napps=flatpak:org.signal.Signal|7.1\napps=flatpak:org.x.Y|\napps=snap:firefox|130.0\nservices=system:a.service|\nservices=system:b.timer|\nservices=user:u.service|\ncontainers=web|nginx:1\ncontainers=db|postgres:16\n",
		"\nruntimes=node|24.2.0\n",
		"\nruntimes=node @~/.nvm/versions/node/v22.1.0|22.1.0\n",
		"\nruntimes=python3 @~/.local/share/mise/installs/python/3.11.16|3.11.16\n",
		// ~/.bun/bin is on the runtimes' PATH: its bun is the one bun runs.
		"\nruntimes=bun|1.4.4\n",
		"\nruntimes=node @~/.local/share/agent/versions/1|24.5.0\n",
		"\nruntimes=php @~/.local/opt/tool|8.4.1\n",
		"\nruntimes=chromium @~/.cache/ms-playwright/chromium-1247/chrome-linux64|155.0.8059.12\n",
		"\nruntimes=chromium @~/.cache/puppeteer/chrome/linux-131/chrome-linux64|131.0.6778.85\n",
		"\nruntimes=electron @~/.local/share/App|30.1.2\n",
		"\nruntimes=electron @~/.local/opt/App2|31.0.1\n",
		"\nruntimes=node @container:web|20.11.1\nruntimes=python3 @container:web|3.12.1\nprograms=lmice|0123456789\nprograms=other|\nprograms=go|\n",
		"\nrepos=a-b|abcdef0123\nrepos=a|abcdef0123\nrepos=b|abcdef0123\n",
		"\nonpath=cargo\nonpath=rustc\nonpath=gopls\n",
	} {
		if !strings.Contains(mine, want) {
			t.Errorf("no %q in\n%s", want, mine)
		}
	}
	for _, unwanted := range []string{"v20.0.0", "hidden", "node_modules", "1100", "@container:db", "quiet", "old.bak", "notes.txt", "notrepo", "zzold", "zzhalf", "programs=readme", "programs=lmice|\n", "onpath=zzreadme", "programs=cargo"} {
		if strings.Contains(mine, unwanted) {
			t.Errorf("%q in\n%s", unwanted, mine)
		}
	}
}

// On this machine as it is, the Go probe answers what the shell probe
// answers, line for line. It reads the real machine, whose containers and
// packages change while it runs, so it runs only when asked for
// (LMICE_LIVE_TESTS=1), never in the release's checks; the test above
// covers every rule with a home of its own.
func TestTheGoInventoryProbeReadsThisMachineAsTheShellProbe(t *testing.T) {
	t.Parallel()
	if os.Getenv("LMICE_LIVE_TESTS") != "1" {
		t.Skip("reads the real machine: LMICE_LIVE_TESTS=1 runs it")
	}
	if testing.Short() {
		t.Skip("reads the whole machine twice")
	}
	if shell, mine := shellInventory(t), goInventory(t); shell != mine {
		a, b := strings.Split(shell, "\n"), strings.Split(mine, "\n")
		for i := range max(len(a), len(b)) {
			if i >= len(a) || i >= len(b) || a[i] != b[i] {
				t.Fatalf("line %d differs:\nshell %q\ngo    %q", i+1, a[min(i, len(a)-1)], b[min(i, len(b)-1)])
			}
		}
	}
}

// A probe its time limit stopped says so instead of answering in part.
func TestAnInventoryProbeCutShortIsAnError(t *testing.T) {
	notWSL(t)
	inventoryHome(t)
	if _, err := inventoryFacts(time.Millisecond); err == nil || err.Error() != "the inventory probe stopped at its time limit (1ms)" {
		t.Fatal(err)
	}
}

func TestGlobsExpandAsShDoesThem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x[1]")
	for _, name := range []string{"B", "c", ".h", "a-b/x", "a/x", ".d/x"} {
		mkdir(t, filepath.Dir(filepath.Join(dir, name)))
		writeText(t, filepath.Join(dir, name), "")
	}
	q := globQuote(dir)
	if got := strings.Join(shellGlob(q+"/*"), " "); got != dir+"/B "+dir+"/a "+dir+"/a-b "+dir+"/c" {
		t.Fatal(got)
	}
	if got := strings.Join(shellGlob(q+"/*/x"), " "); got != dir+"/a-b/x "+dir+"/a/x" {
		t.Fatal(got)
	}
	if got := strings.Join(shellGlob(q+"/.*/x"), " "); got != dir+"/.d/x" {
		t.Fatal(got)
	}
	if got := shellGlob(q + "/none*"); len(got) != 1 || got[0] != q+"/none*" {
		t.Fatal(got)
	}
}

// The Electron version is found wherever it lies in a program, also across
// the chunks it is read in, and a number that goes on is read whole.
func TestTheElectronVersionIsFoundInAProgram(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		at   int64
		text string
		want string
	}{
		{0, "Electron/31.0.1", "31.0.1"},
		{4<<20 - 5, "Electron/31.0.12", "31.0.12"},
		{4<<20 - 12, "Electron/31.0.12x", "31.0.12"},
		{4<<20 - 3, "Electron/2.3 Electron/x Electron/4.5.6.7", "4.5.6"},
		{100, "Electron/1.2", ""},
	} {
		path := filepath.Join(dir, "p")
		f, _ := os.Create(path)
		f.WriteAt([]byte(c.text), c.at)
		f.Close()
		if got := electronIn(context.Background(), path); got != c.want {
			t.Errorf("%d %q: %q", c.at, c.text, got)
		}
	}
	if v, done := versionAt([]byte("1.2."), false); done || v != "" {
		t.Error("a version cut at a chunk's end is not done")
	}
	if v, done := versionAt([]byte("1.2.3"), true); !done || v != "1.2.3" {
		t.Error(v, done)
	}
}

// find's tests: a regular file the owner may run, within the depth, links
// not followed.
func TestFindTakesWhatFindTakes(t *testing.T) {
	dir := t.TempDir()
	script(t, filepath.Join(dir, "a/b/c/node"), "true")
	script(t, filepath.Join(dir, "a/node"), "true")
	writeText(t, filepath.Join(dir, "a/b/node"), "")
	os.Symlink(filepath.Join(dir, "a"), filepath.Join(dir, "link"))
	os.Symlink(filepath.Join(dir, "a/node"), filepath.Join(dir, "node"))
	got := findExecutables(context.Background(), 0, []string{dir, filepath.Join(dir, "none")}, 3, func(_ string, info os.FileInfo) bool { return info.Name() == "node" })
	if strings.Join(got, " ") != filepath.Join(dir, "a/node") {
		t.Fatal(got)
	}
	if got := findExecutables(context.Background(), 0, []string{dir}, 4, func(string, os.FileInfo) bool { return true }); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestCutAndGrepReadAsTheirTools(t *testing.T) {
	if got := cutColumns("0123456789abc\nshort\n\n", 10); got != "0123456789\nshort" {
		t.Fatalf("%q", got)
	}
	if got := grepFirst(versionNumber, "go version go1.26.10 linux/amd64\n"); got != "1.26.10" {
		t.Fatal(got)
	}
	if got := grepFirst(electronVersion, "x 1.2.3\n31.0.1\n"); got != "31.0.1" {
		t.Fatal(got)
	}
	if got := grepFirst(versionNumber, "1.2\x00"); got != "" {
		t.Fatal(got)
	}
	if lookPath("sh", "/nonexistent::/bin") == "" || lookPath("nosuchprogram", os.Getenv("PATH")) != "" {
		t.Fatal("lookPath")
	}
}

// Told that the device's data stays on it (ADR 0120), the Go probe lists no
// repositories, as the shell probe.
func TestTheGoProbeLeavesRepositoriesOutWhereDataStays(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, "Documents/github/work/.git"), 0o755)
	s := &inventoryScan{ctx: context.Background(), home: home}
	t.Setenv("LMICE_DATA", "local")
	if got := s.repos(); got != nil {
		t.Errorf("listed %v", got)
	}
}
