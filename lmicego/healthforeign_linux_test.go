//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A foreign package (an AUR build) is read the same by the Go probe and
// the shell probe: its version, whether it was installed explicitly, and
// the repository that has its name now. Each is a critical finding of its
// own, with its fix. pacman is a stand-in.
func TestForeignPackagesReadAlikeInGoAndShell(t *testing.T) {
	dir := t.TempDir()
	fake := "#!/bin/sh\ncase \"$1\" in\n" +
		"  -Qm) printf 'foo-bin 1.2-1\\nbar 0.3-2\\n' ;;\n" +
		"  -Qqem) printf 'foo-bin\\n' ;;\n" +
		"  -Si) [ \"$3\" = bar ] && printf 'Repository      : extra\\nName            : bar\\n' || exit 1 ;;\n" +
		"esac\n"
	if err := os.WriteFile(filepath.Join(dir, "pacman"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	want := []string{"foreign_package=foo-bin|1.2-1|1|", "foreign_package=bar|0.3-2|0|extra"}
	if got := foreignFacts(t.Context(), probeEnv()); !reflect.DeepEqual(got, want) {
		t.Fatalf("Go probe: got %q, want %q", got, want)
	}
	start := strings.Index(healthProbeText, "    fe=$(pacman -Qqem")
	if start < 0 {
		t.Fatal("the shell probe's foreign package lines are gone")
	}
	end := strings.Index(healthProbeText[start:], "    done\n")
	out, err := exec.Command("sh", "-c", healthProbeText[start:start+end+len("    done\n")]).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(out)); !reflect.DeepEqual(got, want) {
		t.Fatalf("shell probe: got %q, want %q", got, want)
	}
	r := parseHealth("os=Linux\n" + strings.Join(want, "\n") + "\n")
	r.Device = "box"
	evaluateHealth(&r)
	var found []string
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Code, foreignCode) {
			if f.Severity != "critical" {
				t.Fatalf("%s: %s", f.Code, f.Severity)
			}
			found = append(found, f.Code+" "+f.Fix)
		}
	}
	if len(found) != 2 || !strings.Contains(found[0], "lmice fleet exec box -- sudo pacman -Rns foo-bin") || !strings.Contains(found[1], "sudo pacman -S extra/bar") {
		t.Fatalf("findings: %q", found)
	}
	if r.Status != "critical" {
		t.Fatalf("status %s, want critical", r.Status)
	}
}
