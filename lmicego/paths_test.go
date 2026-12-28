package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The checkouts' folder is the fleet file's checkout_root (a ~/... or /...
// folder), else ~/Documents/github; a probe gets it in front of its script
// and lists the repositories there, a probe without it lists the default.
func TestTheCheckoutsFolderIsTheFleetsSetting(t *testing.T) {
	needsPOSIXShell(t)
	fleet := t.TempDir()
	t.Setenv("LMICE_FLEET", fleet)
	write := func(root string) string {
		t.Helper()
		text := "[fleet]\nname = \"x\"\n"
		if root != "" {
			text += "checkout_root = \"" + root + "\"\n"
		}
		if err := os.WriteFile(filepath.Join(fleet, "x.toml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return text
	}
	write("")
	if got := checkoutsSetting(); got != "~/Documents/github" {
		t.Fatalf("unset: %q", got)
	}
	for root, want := range map[string]string{"~/code": "~/code", "/srv/code/": "/srv/code", "relative": "~/Documents/github", "~/a/../b": "~/Documents/github", "~/a b": "~/Documents/github"} {
		text := write(root)
		if got := checkoutsRootIn(text, "home"); got != homePath("home", want) {
			t.Errorf("agent setup for %q: %q, want %q", root, got, homePath("home", want))
		}
		if got := checkoutsSetting(); got != want {
			t.Errorf("%q: %q, want %q", root, got, want)
		}
	}
	write("~/code")
	if line := checkoutsLine(); line != `LMICE_CHECKOUTS="$HOME"/'code'; export LMICE_CHECKOUTS`+"\n" {
		t.Errorf("line %q", line)
	}
	home := t.TempDir()
	t.Setenv("LMICE_CHECKOUTS", "")
	if got := checkoutsFolder(home); got != filepath.Join(home, "code") {
		t.Errorf("here: %q", got)
	}
	t.Setenv("LMICE_CHECKOUTS", "/elsewhere")
	if got := checkoutsFolder(home); got != "/elsewhere" {
		t.Errorf("given: %q", got)
	}
	// The shell probe's repositories, on a real shell, in each folder.
	for root, app := range map[string]string{"code": "mine", "Documents/github": "default"} {
		if err := os.MkdirAll(filepath.Join(home, root, app, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(prefix string) string {
		t.Helper()
		loop := inventoryShellProbe[strings.Index(inventoryShellProbe, `[ "${LMICE_DATA:-}" = local ] ||`):]
		loop = loop[:strings.Index(loop, "\n")]
		cmd := exec.Command("sh", "-c", prefix+loop)
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		out, _ := cmd.Output()
		return string(out)
	}
	if got := run(`LMICE_CHECKOUTS="$HOME"/'code'; export LMICE_CHECKOUTS` + "\n"); !strings.Contains(got, "repos=mine|") || strings.Contains(got, "default") {
		t.Errorf("with the line: %q", got)
	}
	if got := run(""); !strings.Contains(got, "repos=default|") || strings.Contains(got, "mine") {
		t.Errorf("without it: %q", got)
	}
}
