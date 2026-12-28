package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakePlugroot is the shipped services integration's program, answering
// `--root R apply --dry-run` (its services.plan) the way the real one
// prints, logging every call and refusing anything else, so a test sees
// lmice never asks it for more.
func fakePlugroot(dryRun string, code int) string {
	return `#!/bin/sh
echo "$*" >> "$(dirname "$0")/calls"
[ "$3 $4" = "apply --dry-run" ] || { echo "refused: $*" >&2; exit 9; }
echo "code root: $2"
cat <<'EOF'
` + dryRun + `
EOF
exit ` + strconv.Itoa(code) + `
`
}

// copiesProbeHere is the probe as tweaks builds it from the shipped
// components, with a home of the test's own (no integration turned off).
func copiesProbeHere(t *testing.T) string {
	t.Helper()
	shippedComponents(t)
	setTestHome(t, t.TempDir())
	return copiesProbe()
}

// The probe compares each pair the integration's plan names, by content,
// and lets only the verdict and the times out: never a line of either file.
func TestCopiesProbeComparesWhatAnIntegrationInstalls(t *testing.T) {
	root := t.TempDir()
	dry := `state root: /opt/plugroot-state
would create directory /opt/plugroot-state/media
would copy file scripts/plugroot -> /usr/local/bin/plugroot
would copy file /opt/plugroot-state/.plugroot/local/bin/export -> /usr/local/sbin/export
would copy file /opt/plugroot-state/.plugroot/local/bin/gone -> /usr/local/sbin/gone
would copy file /opt/plugroot-state/.plugroot/local/bin/new -> /usr/local/sbin/new
would write system unit web.service
would write system unit gen.service
would write user unit me.service`
	writeFiles(t, root, map[string]string{
		"opt/plugroot/bin/plugroot":     fakePlugroot(dry, 0),
		"opt/plugroot/scripts/plugroot": "#!/bin/sh\nexec plugroot\n",
		"usr/local/bin/plugroot":        "#!/bin/sh\nexec plugroot\n",
		// The hand edit that lived only in the installed file.
		"opt/plugroot-state/.plugroot/local/bin/export": "#!/bin/sh\nkeep=20\n",
		"usr/local/sbin/export":                         "#!/bin/sh\nkeep=1\nTOKEN=secretvalue\n",
		"usr/local/sbin/gone":                           "#!/bin/sh\n",
		"opt/plugroot-state/.plugroot/local/bin/new":    "#!/bin/sh\n",
		// unit_source: the state root's overlay replaces the code root's
		// service with the same id, as Plugroot merges them.
		"opt/plugroot/plugroot.toml": "[[service]]\nid = \"web\"\nunit = \"web.service\"\nunit_source = \"/wrong/web.service\"\n",
		"opt/plugroot-state/plugroot.local.toml": "[[file]]\nsource = \"/x\"\ntarget = \"/y\"\n\n[[service]]\nid = \"web\"\nkind = \"systemd\"\nunit = \"web.service\"\nunit_source = \"/opt/plugroot-state/.plugroot/local/systemd/web.service\" # the overlay's\n\n" +
			"[[service]]\nid = \"gen\"\nkind = \"systemd\"\nunit = \"gen.service\"\ncommand = [\"/bin/true\"]\n\n[[service]]\nid = \"var\"\nunit = \"var.service\"\nunit_source = \"${HOME}/var.service\"\n",
		"opt/plugroot-state/.plugroot/local/systemd/web.service":            "[Service]\nExecStart=/bin/web\n",
		"etc/systemd/system/web.service":                                    "[Service]\nExecStart=/bin/web\n",
		"opt/plugroot-state/.plugroot/generated/systemd/system/gen.service": "[Service]\nExecStart=/bin/true\n",
		"etc/systemd/system/gen.service":                                    "[Service]\nExecStart=/bin/true\nRestart=always\n",
		"opt/plugroot-state/.plugroot/generated/systemd/user/me.service":    "[Service]\nExecStart=/bin/me\n",
		"home/alex/.config/systemd/user/me.service":                         "[Service]\nExecStart=/bin/me\n",
	})
	old, recent := time.Date(2026, 9, 8, 10, 33, 0, 0, time.Local), time.Date(2026, 10, 20, 14, 2, 0, 0, time.Local)
	if err := os.Chtimes(filepath.Join(root, "opt/plugroot-state/.plugroot/local/bin/export"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(root, "usr/local/sbin/export"), recent, recent); err != nil {
		t.Fatal(err)
	}
	// sudo is never asked in a test (COPIES_ROOT), and must not be: a
	// function of that name says so if it is.
	out := runScripts(t, "sudo() { echo SUDO-ASKED; return 1; }\n"+copiesProbeHere(t), "COPIES_ROOT="+root)
	for _, leak := range []string{"SUDO-ASKED", "secretvalue", "keep=", "ExecStart"} {
		if strings.Contains(out, leak) {
			t.Fatalf("the probe let %q out:\n%s", leak, out)
		}
	}
	calls, _ := os.ReadFile(filepath.Join(root, "opt/plugroot/bin/calls"))
	if got := strings.TrimSpace(string(calls)); got != "--root "+root+"/opt/plugroot apply --dry-run" {
		t.Fatalf("Plugroot was asked:\n%s", got)
	}
	copies, unchecked := installedCopies("server1", strings.ReplaceAll(out, root, ""), time.Date(2026, 11, 8, 0, 0, 0, 0, time.Local))
	if len(unchecked) != 0 {
		t.Fatalf("unchecked: %v", unchecked)
	}
	got := map[string]InstalledCopy{}
	for _, c := range copies {
		got[c.Installed] = c
	}
	want := map[string][2]string{
		"/usr/local/bin/plugroot":                    {"same", "/opt/plugroot/scripts/plugroot"},
		"/usr/local/sbin/export":                     {"differs", "/opt/plugroot-state/.plugroot/local/bin/export"},
		"/usr/local/sbin/gone":                       {"no source", "/opt/plugroot-state/.plugroot/local/bin/gone"},
		"/usr/local/sbin/new":                        {"not installed", "/opt/plugroot-state/.plugroot/local/bin/new"},
		"/etc/systemd/system/web.service":            {"same", "/opt/plugroot-state/.plugroot/local/systemd/web.service"},
		"/etc/systemd/system/gen.service":            {"differs", "/opt/plugroot-state/.plugroot/generated/systemd/system/gen.service"},
		"/home/alex/.config/systemd/user/me.service": {"same", "/opt/plugroot-state/.plugroot/generated/systemd/user/me.service"},
	}
	if len(copies) != len(want) {
		t.Fatalf("%d pairs, want %d:\n%s", len(copies), len(want), out)
	}
	for installed, w := range want {
		c, ok := got[installed]
		if !ok || c.State != w[0] || c.Source != w[1] || c.Installer != "plugroot" {
			t.Errorf("%s: %+v, want %s from %s", installed, c, w[0], w[1])
		}
	}
	export := got["/usr/local/sbin/export"]
	if export.Newer != "installed" || export.InstalledTime != "2026-10-20 14:02" || export.SourceTime != "2026-09-08 10:33" || !export.Warn {
		t.Errorf("export: %+v", export)
	}
	if !got["/usr/local/sbin/gone"].Warn || got["/usr/local/sbin/new"].Warn || got["/usr/local/bin/plugroot"].Warn {
		t.Errorf("warnings: only a difference and a missing source: %+v", copies)
	}
}

// An integration that cannot read its manifest as this account says so,
// with the file, and nothing is compared; lmice does not retry it through
// sudo.
func TestCopiesProbeSaysWhyAnIntegrationCouldNotAnswer(t *testing.T) {
	needsPOSIXShell(t)
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"opt/plugroot/bin/plugroot":              fakePlugroot("plugroot: Permission denied (os error 13)", 1),
		"opt/plugroot-state/plugroot.local.toml": "[[file]]\n",
	})
	manifest := filepath.Join(root, "opt/plugroot-state/plugroot.local.toml")
	if err := os.Chmod(manifest, 0); err != nil {
		t.Fatal(err)
	}
	out := runScripts(t, "sudo() { echo SUDO-ASKED; return 1; }\n"+copiesProbeHere(t), "COPIES_ROOT="+root)
	copies, unchecked := installedCopies("server1", out, time.Now())
	if len(copies) != 0 || len(unchecked) != 1 || strings.Contains(out, "SUDO-ASKED") {
		t.Fatalf("copies %v, unchecked %v:\n%s", copies, unchecked, out)
	}
	if !strings.Contains(unchecked[0], "Permission denied (os error 13)") || !strings.Contains(unchecked[0], "never through sudo") {
		t.Errorf("unchecked: %s", unchecked[0])
	}
	if os.Getuid() != 0 && !strings.Contains(unchecked[0], manifest+" is not readable by") {
		t.Errorf("the unreadable manifest is not named: %s", unchecked[0])
	}
}

// Only an integration whose component answers services.plan and names its
// copies is run, and only with its plan's words; without its program on
// the machine nothing is said, and one turned off here is not run.
func TestCopiesProbeRunsOnlyAnIntegrationsPlan(t *testing.T) {
	probe := copiesProbeHere(t)
	for _, want := range []string{"cp_id='plugroot'\n", "cp_code='/opt/plugroot'\n", "cp_prog='bin/plugroot'\n", "cp_plan='apply --dry-run'\n", "cp_mans='plugroot.toml plugroot.local.toml {state}/plugroot.local.toml'\n", "cp_skey='unit_source'\n", "cp_installer\n"} {
		if !strings.Contains(probe, want) {
			t.Errorf("the probe lacks %q", want)
		}
	}
	if strings.Count(probe, "cp_installer\n") != 1 {
		t.Errorf("one integration names its copies, the probe calls %d", strings.Count(probe, "cp_installer\n"))
	}
	// No program on the machine, nothing said.
	if out := runScripts(t, probe, "COPIES_ROOT="+t.TempDir()); strings.TrimSpace(out) != "" {
		t.Fatalf("without its program: %q", out)
	}
	os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".config", "linuxmice"), 0o755)
	os.WriteFile(filepath.Join(os.Getenv("HOME"), ".config", "linuxmice", "integrations.toml"), []byte("disabled = [\"plugroot\"]\n"), 0o600)
	if strings.Contains(copiesProbe(), "cp_installer\n") {
		t.Error("an integration turned off here is run")
	}
}

// A difference names both files, their times and which is newer, and gives
// both ways back to one file with a .bak copy; lmice never picks one.
func TestJudgeCopyGivesBothDirections(t *testing.T) {
	shippedComponents(t)
	today := time.Date(2026, 11, 8, 9, 0, 0, 0, time.Local)
	c := InstalledCopy{Installer: "plugroot", Source: "/opt/plugroot-state/.plugroot/local/systemd/x.service", Installed: "/etc/systemd/system/x.service", State: "differs", SourceTime: "2026-09-08 10:33", InstalledTime: "2026-10-20 14:02", Newer: "installed"}
	judgeCopy("server1", &c, today)
	for _, want := range []string{"server1: /etc/systemd/system/x.service differs from the copy Plugroot installs it from"} {
		if c.Title != want {
			t.Errorf("title %q", c.Title)
		}
	}
	for _, want := range []string{"changed 2026-10-20 14:02", "changed 2026-09-08 10:33", "the installed file is newer", "lmice fleet diff --device server1"} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, c.Detail)
		}
	}
	for _, want := range []string{
		"lmice does not choose",
		"keep the installed version (a hand fix): lmice fleet exec server1 -- sudo -n cp -p /opt/plugroot-state/.plugroot/local/systemd/x.service /opt/plugroot-state/.plugroot/local/systemd/x.service.bak-2026-11-08, then lmice fleet exec server1 -- sudo -n cp /etc/systemd/system/x.service /opt/plugroot-state/.plugroot/local/systemd/x.service, then lmice fleet capture --device server1 --commit",
		"drop it (a stray edit): lmice fleet exec server1 -- sudo -n cp -p /etc/systemd/system/x.service /etc/systemd/system/x.service.bak-2026-11-08, then lmice fleet exec server1 -- sudo -n cp /opt/plugroot-state/.plugroot/local/systemd/x.service /etc/systemd/system/x.service; lmice fleet exec server1 -- sudo -n systemctl daemon-reload",
		"lmice tweaks note NAME --device server1",
	} {
		if !strings.Contains(c.Fix, want) {
			t.Errorf("fix lacks %q:\n%s", want, c.Fix)
		}
	}
	if !c.Warn {
		t.Error("a difference is a warning")
	}
	// A path with a space is one quoted word.
	odd := InstalledCopy{Installer: "plugroot", Source: "/opt/my files/a", Installed: "/usr/local/bin/a", State: "differs", Newer: "source"}
	judgeCopy("server1", &odd, today)
	if !strings.Contains(odd.Fix, "'/opt/my files/a'") || !strings.Contains(odd.Detail, "the copy it is installed from is newer") || strings.Contains(odd.Fix, "daemon-reload") {
		t.Errorf("odd: %s / %s", odd.Detail, odd.Fix)
	}
	same := InstalledCopy{Installer: "plugroot", State: "same"}
	judgeCopy("server1", &same, today)
	if same.Warn || same.Fix != "" {
		t.Errorf("same: %+v", same)
	}
}

// tweaks' path items are looked at again (when describe's sudo helper moved
// out of its shell, every path read "could not check"):
// a file and a folder that are there say so; one that is not, without root
// or sudo, is unknown, never "gone".
func TestPresenceScriptLooksAtPaths(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "a.conf")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "nothing")
	script := "sudo() { return 1; }\n" + presenceScript([]Tweak{{Name: "t", Paths: []string{file, dir, missing}}})
	present := presence(runScripts(t, script))
	if a := present["path\t"+file]; !a.yes || !a.checked || !a.file {
		t.Errorf("%s: %+v", file, a)
	}
	if a := present["path\t"+dir]; !a.yes || !a.checked || a.file {
		t.Errorf("%s: %+v", dir, a)
	}
	if a := present["path\t"+missing]; a.yes || (a.checked && os.Getuid() != 0) {
		t.Errorf("%s: %+v", missing, a)
	}
}

// Attention (attentionsources.go, attentionTweaks) reads these names from
// `lmice tweaks --fleet -o json`; renaming one silences its warnings.
func TestInstalledCopiesJSONIsWhatAttentionReads(t *testing.T) {
	c := InstalledCopy{Installer: "plugroot", Source: "/a", Installed: "/b", State: "differs", Newer: "installed"}
	judgeCopy("server1", &c, time.Now())
	raw, err := json.Marshal(MachineTweaks{Machine: "server1", State: "ok", InstalledCopies: []InstalledCopy{c}})
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Copies []map[string]any `json:"installed_copies"`
	}
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Copies) != 1 {
		t.Fatalf("%s: %v", raw, err)
	}
	for _, key := range []string{"installed", "source", "state", "warn", "title", "detail", "fix"} {
		if _, ok := back.Copies[0][key]; !ok {
			t.Errorf("no %q in %s", key, raw)
		}
	}
}
