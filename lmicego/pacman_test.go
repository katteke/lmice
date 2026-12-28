package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPacmanIgnoredReadsOptionsOnly(t *testing.T) {
	raw, err := os.ReadFile("lmiceroot/testdata/pacman/pacman.conf")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pacmanIgnored(string(raw)), []string{"linux-lts", "nginx", "@gnome", "docker"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestArchRebootDueNamesTheNewestKernel(t *testing.T) {
	dir := t.TempDir()
	newest, _ := time.Parse(time.RFC3339, "2026-11-03T08:00:00Z")
	for name, at := range map[string]time.Time{"7.2.14-arch1-1": newest, "6.18.60-1-lts": newest.AddDate(0, -1, 0)} {
		path := filepath.Join(dir, name, "modules.builtin")
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, nil, 0o644)
		os.Chtimes(path, at, at)
	}
	if _, _, due := archRebootDue(dir, "6.18.60-1-lts"); due {
		t.Error("the running kernel is installed: no reboot is due")
	}
	kernel, since, due := archRebootDue(dir, "7.2.10-arch1-1")
	if !due || kernel != "7.2.14-arch1-1" || !since.Equal(newest) {
		t.Errorf("got %q %v %v", kernel, since, due)
	}
	if _, _, due := archRebootDue(t.TempDir(), "7.2.10-arch1-1"); due {
		t.Error("no kernel installed (a container): no reboot is due")
	}
}

// On an Arch family system the package runs come from pacman.log: its
// changes no more than 5 minutes apart are one run, as dpkg.log's are.
func TestRestartsReadPacmansRuns(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	at := time.Now().Add(-26 * time.Hour).Truncate(time.Second)
	stamp := func(d time.Duration) string { return at.Add(d).Format("2006-01-02T15:04:05-0700") }
	log := "[" + stamp(0) + "] [PACMAN] Running 'pacman -Syu'\n" +
		"[" + stamp(time.Second) + "] [ALPM] transaction started\n" +
		"[" + stamp(2*time.Second) + "] [ALPM] upgraded tailscale (1.88.0-1 -> 1.90.0-1)\n" +
		"[" + stamp(40*time.Second) + "] [ALPM] upgraded openssh (10.1p1-1 -> 10.2p1-1)\n" +
		"[" + stamp(41*time.Second) + "] [ALPM] transaction completed\n"
	writeFiles(t, dir, map[string]string{"journal.json": "", "pacman.log": log})
	out := runScripts(t, restartScript(7), "RESTARTS_FIXTURE="+filepath.Join(dir, "journal.json"), "RESTARTS_PACMAN="+filepath.Join(dir, "pacman.log"))
	want := fmt.Sprintf("rpkg=%d|%d", at.Add(2*time.Second).Unix(), at.Add(40*time.Second).Unix())
	if !strings.Contains(out, want) {
		t.Fatalf("want %s in\n%s", want, out)
	}
}

func TestArchFamilyFromOSRelease(t *testing.T) {
	for text, want := range map[string]bool{
		"NAME=\"Arch Linux\"\nID=arch\n":                    true,
		"ID=omarchy\nID_LIKE=arch\n":                        true,
		"ID=endeavouros\nID_LIKE=\"arch\"\n":                true,
		"ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n":         false,
		"ID=archlike-but-not\nID_LIKE=\"archive debian\"\n": false,
	} {
		if got := archFamily(osRelease(text)); got != want {
			t.Errorf("%q: got %v", text, got)
		}
	}
}
