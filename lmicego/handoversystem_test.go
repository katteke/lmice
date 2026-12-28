package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const handoverFakeSystemctl = `#!/bin/sh
for a; do n=$a; done
case "$n" in
  pkg.service) printf 'LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nFragmentPath=/usr/lib/systemd/system/pkg.service\n';;
  run.service) printf 'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nFragmentPath=/etc/systemd/system/run.service\n';;
  old.service) printf 'LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nFragmentPath=/etc/systemd/system/old.service\n';;
  *) printf 'LoadState=not-found\nActiveState=inactive\nUnitFileState=\nFragmentPath=\n';;
esac
`

const handoverFakeDocker = `#!/bin/sh
case "$1 $2" in
  "ps -q") exit 0;;
  "ps -a") echo c1;;
  "inspect --format") echo "/app sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";;
  "image inspect")
    for a; do r=$a; done
    case "$r" in
      registry.example/used:1) echo "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa registry.example/used:1";;
      registry.example/free:1) echo "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb registry.example/free:1";;
      *) echo "Error: No such image: $r" >&2; exit 1;;
    esac;;
esac
`

// systemFixture is a machine of the test's own: a root folder with
// /etc/systemd and /usr/local, a HOME, and stand-ins for systemctl and
// docker. Every owner check expects the test's own account.
func systemFixture(t *testing.T) string {
	t.Helper()
	linuxDeviceOnly(t, "handover-system's look and delete (a sh probe with systemctl and docker, root's uid, symbolic links it refuses)")
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{"home/.config", "bin", "etc/systemd/system/old.service.d", "etc/systemd/system.control/old.service.d", "etc/systemd/system/other.service.d", "usr/local/sbin", "usr/local/real", "elsewhere"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(rel, text string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("bin/systemctl", handoverFakeSystemctl, 0o755)
	write("bin/docker", handoverFakeDocker, 0o755)
	write("etc/systemd/system/old.service", "[Service]\n", 0o644)
	write("etc/systemd/system/old.service.bak-2026-01-01", "[Service]\n", 0o644)
	write("etc/systemd/system/old.service.d/10-x.conf", "[Service]\n", 0o644)
	write("etc/systemd/system.control/old.service.d/50-MemoryMax.conf", "[Service]\n", 0o644)
	write("etc/systemd/system/run.service", "[Service]\n", 0o644)
	write("etc/systemd/system/other.service.d/10-work.conf", "[Service]\n", 0o644)
	write("usr/local/sbin/old-firewall", "#!/bin/sh\n", 0o755)
	write("usr/local/real/tool", "#!/bin/sh\n", 0o755)
	write("elsewhere/target", "x\n", 0o644)
	write("home/.config/app.json.bak", "{}\n", 0o644)
	if err := os.Symlink(filepath.Join(root, "elsewhere/target"), filepath.Join(root, "usr/local/sbin/link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "usr/local/real"), filepath.Join(root, "usr/local/via")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	oldRoot, oldOwner, oldEUID, oldRun := systemRoot, systemOwner, systemEUID, systemRun
	systemRoot, systemOwner = root, os.Getuid()
	t.Cleanup(func() { systemRoot, systemOwner, systemEUID, systemRun = oldRoot, oldOwner, oldEUID, oldRun })
	return root
}

func lookHere(want systemWanted) map[string]SystemExtra {
	got := map[string]SystemExtra{}
	for _, e := range lookSystem(Machine{ID: "box", Kind: "device"}, "box", want) {
		got[e.Kind+" "+e.Name] = e
	}
	return got
}

func TestHandoverSystemInputsAreCheckedBeforeTheyReachAShell(t *testing.T) {
	for _, bad := range []string{"a/b.service", "../x.service", "x", "-x.service", "x.service\n", "x;rm.service", ""} {
		if checkUnitName(bad) == "" {
			t.Errorf("unit %q passed", bad)
		}
	}
	for _, good := range []string{"old-web.service", "app@1.service", "x.timer", "dev-sda.mount"} {
		if why := checkUnitName(good); why != "" {
			t.Errorf("unit %q refused: %s", good, why)
		}
	}
	for _, bad := range []string{"/etc/passwd", "/usr/local", "/usr/local/", "/usr/localx/y", "/usr/local/../etc/shadow", "usr/local/x", "/etc/systemd", "~/../x", "~/", "~/a/../../b", "~root/x"} {
		if checkSystemFile(bad) == "" {
			t.Errorf("file %q passed", bad)
		}
	}
	// A home folder's file by its whole path is refused for what it is, a
	// home file, with its ~/ name; never as outside the home folder.
	for path, want := range map[string]string{
		"/home/jane/.config/x/y.toml": "--file ~/.config/x/y.toml",
		"/Users/jane/Library/x":       "--file ~/Library/x",
		"/root/.config/x":             "--file ~/.config/x",
	} {
		if why := checkSystemFile(path); !strings.Contains(why, want) || strings.Contains(why, "outside") {
			t.Errorf("%s: %q", path, why)
		}
	}
	for _, good := range []string{"/usr/local/sbin/x", "/etc/systemd/system/a.service.d/10-x.conf", "~/.config/x.bak"} {
		if why := checkSystemFile(good); why != "" {
			t.Errorf("file %q refused: %s", good, why)
		}
	}
	for _, bad := range []string{"repo", "sha256:abcd", "repo@sha256:abcd", "Repo:1", "repo:", "host:5000/repo", "repo:tag;x", "-repo:1"} {
		if checkImageRef(bad) == "" {
			t.Errorf("image %q passed", bad)
		}
	}
	for _, good := range []string{"registry.example/team/app:1.0", "host:5000/app:v2", "postgres:17.6.1.156", "registry.example/vector:0.53.0-alpine"} {
		if why := checkImageRef(good); why != "" {
			t.Errorf("image %q refused: %s", good, why)
		}
	}
}

func TestHandoverSystemLooksAndRefuses(t *testing.T) {
	systemFixture(t)
	got := lookHere(systemWanted{
		units:  []string{"old.service", "pkg.service", "gone.service", "a/b.service", "run.service"},
		files:  []string{"/usr/local/sbin/old-firewall", "/usr/local/sbin/link", "/usr/local/sbin", "/etc/passwd", "/usr/local/via/tool", "/etc/systemd/system/other.service.d/10-work.conf", "/usr/local/sbin/none", "~/.config/app.json.bak", "~/.config"},
		images: []string{"registry.example/used:1", "registry.example/free:1", "registry.example/none:1"},
	})
	want := map[string]string{
		"unit old.service":                                      "present",
		"unit pkg.service":                                      "refused",
		"unit gone.service":                                     "gone",
		"unit a/b.service":                                      "refused",
		"unit run.service":                                      "present",
		"file /usr/local/sbin/old-firewall":                     "present",
		"file /usr/local/sbin/link":                             "refused",
		"file /usr/local/sbin":                                  "refused",
		"file /etc/passwd":                                      "refused",
		"file /usr/local/via/tool":                              "refused",
		"file /usr/local/sbin/none":                             "gone",
		"file ~/.config/app.json.bak":                           "present",
		"file ~/.config":                                        "refused",
		"image registry.example/used:1":                         "refused",
		"image registry.example/free:1":                         "present",
		"image registry.example/none:1":                         "gone",
		"file /etc/systemd/system/other.service.d/10-work.conf": "present",
	}
	for key, state := range want {
		if got[key].State != state {
			t.Errorf("%s: %s (%s), want %s", key, got[key].State, got[key].Detail, state)
		}
	}
	old := got["unit old.service"]
	for _, part := range []string{"/etc/systemd/system/old.service,", "old.service.bak-2026-01-01", "drop-in /etc/systemd/system/old.service.d (1 file(s))", "drop-in /etc/systemd/system.control/old.service.d (1 file(s))"} {
		if !strings.Contains(old.Detail, part) {
			t.Errorf("old.service's detail lacks %q: %s", part, old.Detail)
		}
	}
	if len(old.paths) != 6 || !old.paths[0].inside || old.paths[5].Type != "file" {
		t.Errorf("old.service's paths are not deepest first: %+v", old.paths)
	}
	if run := got["unit run.service"]; !run.stop || !run.disable {
		t.Errorf("a running, enabled unit is stopped and disabled first: %+v", run)
	}
	for key, part := range map[string]string{"file /usr/local/sbin/link": "link", "image registry.example/used:1": "container app", "unit pkg.service": "package"} {
		if !strings.Contains(got[key].Detail, part) {
			t.Errorf("%s says %q, not why (%s)", key, got[key].Detail, part)
		}
	}
}

func TestHandoverSystemDeleteDeletesNothingWhileOneIsRefused(t *testing.T) {
	root := systemFixture(t)
	var calls []string
	systemRun = func(name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	systemEUID = func() int { return 0 }
	var out strings.Builder
	err := handoverSystemDelete(cli.Options{Yes: true, JSON: true}, systemWanted{
		units:  []string{"old.service"},
		files:  []string{"/usr/local/sbin/old-firewall"},
		images: []string{"registry.example/used:1"},
	}, &out)
	if err == nil || !strings.Contains(out.String(), "nothing deleted") {
		t.Fatalf("an image in use let the delete go ahead: %v\n%s", err, out.String())
	}
	if len(calls) > 0 {
		t.Errorf("ran %v", calls)
	}
	for _, rel := range []string{"etc/systemd/system/old.service", "usr/local/sbin/old-firewall"} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("%s went: %v", rel, err)
		}
	}
}

func TestHandoverSystemDeleteDeletesWhatItChecked(t *testing.T) {
	root := systemFixture(t)
	var calls []string
	systemRun = func(name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	systemEUID = func() int { return 0 }
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(root, "audit.jsonl"))
	var out strings.Builder
	err := handoverSystemDelete(cli.Options{Yes: true, JSON: true}, systemWanted{
		units:  []string{"old.service", "run.service", "gone.service"},
		files:  []string{"/usr/local/sbin/old-firewall", "/etc/systemd/system/other.service.d/10-work.conf"},
		images: []string{"registry.example/free:1"},
	}, &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, rel := range []string{"etc/systemd/system/old.service", "etc/systemd/system/old.service.bak-2026-01-01", "etc/systemd/system/old.service.d", "etc/systemd/system.control/old.service.d", "etc/systemd/system/run.service", "usr/local/sbin/old-firewall", "etc/systemd/system/other.service.d/10-work.conf"} {
		if _, err := os.Lstat(filepath.Join(root, rel)); !os.IsNotExist(err) {
			t.Errorf("%s is still there", rel)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/system/other.service.d")); err != nil {
		t.Errorf("another unit's drop-in folder went with its one file: %v", err)
	}
	said := strings.Join(calls, "\n")
	for _, call := range []string{"systemctl stop -- run.service", "systemctl disable -- run.service", "docker image rm -- registry.example/free:1", "systemctl daemon-reload"} {
		if !strings.Contains(said, call) {
			t.Errorf("no %q in\n%s", call, said)
		}
	}
	if strings.Contains(said, "stop -- old.service") || strings.Contains(said, "--force") {
		t.Errorf("stopped a stopped unit or forced docker:\n%s", said)
	}
	if !strings.HasSuffix(said, "systemctl daemon-reload") {
		t.Errorf("systemd reloads last:\n%s", said)
	}
}

func TestHandoverSystemDeleteKeepsRootAndHomeApart(t *testing.T) {
	root := systemFixture(t)
	systemRun = func(name string, args ...string) (string, error) { return "", nil }
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(root, "audit.jsonl"))
	systemEUID = func() int { return 0 }
	var out strings.Builder
	if err := handoverSystemDelete(cli.Options{Yes: true}, systemWanted{files: []string{"~/.config/app.json.bak"}}, &out); err == nil {
		t.Error("root deleted a home file")
	}
	systemEUID = os.Getuid
	if os.Getuid() == 0 {
		t.Skip("the rest runs as an account other than root")
	}
	if err := handoverSystemDelete(cli.Options{Yes: true}, systemWanted{units: []string{"old.service"}}, &out); err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Errorf("a unit went without root: %v", err)
	}
	if err := handoverSystemDelete(cli.Options{Yes: true}, systemWanted{files: []string{"~/.config/app.json.bak"}}, &out); err != nil {
		t.Fatalf("the account's own file: %v\n%s", err, out.String())
	}
	if _, err := os.Lstat(filepath.Join(root, "home/.config/app.json.bak")); !os.IsNotExist(err) {
		t.Error("the home file is still there")
	}
}

func TestHandoverSystemPlanChangesNothing(t *testing.T) {
	root := systemFixture(t)
	systemRun = func(name string, args ...string) (string, error) {
		t.Errorf("ran %s %v under -n", name, args)
		return "", nil
	}
	systemEUID = func() int { return 0 }
	var out strings.Builder
	err := handoverSystemDelete(cli.Options{DryRun: true, JSON: true}, systemWanted{units: []string{"old.service"}}, &out)
	if err != nil && err != cli.ErrPlanned {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"state": "present"`) {
		t.Errorf("the plan does not list it:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/system/old.service")); err != nil {
		t.Error("-n deleted it")
	}
}
