package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeBin writes stand-ins for the programs the boot readers ask, so the
// test never reads this machine's units, containers or keyring.
func fakeBin(t *testing.T, programs map[string]string) string {
	t.Helper()
	bin := t.TempDir()
	for name, body := range programs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// A machine after a restart: a failed unit with its own last line, an
// enabled one the boot wanted that never started, one the boot does not
// want (left alone), a unit whose program lives in a scratchpad, a
// container that could not start for want of a scratchpad file, the login
// keyring left locked by autologin while gh's sign-in is in it. All from
// stand-ins; the made-up account is kim.
func TestTheBootReadersSayWhatDidNotComeBackAndWhy(t *testing.T) {
	needsPOSIXShell(t)
	root, home, runtime := t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{"run/systemd/system", "etc/lightdm"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(root, "etc/lightdm/lightdm.conf"): "[Seat:*]\n#autologin-user=someone\nautologin-user=kim\n",
		filepath.Join(home, ".config/gh/hosts.yml"):     "example.org:\n    users:\n        kim:\n    user: kim\n",
	}
	for path, text := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := fakeBin(t, map[string]string{
		"id": `case "$1" in -un) echo kim ;; -u) echo 1000 ;; esac`,
		"systemctl": `if [ "$1" = --user ]; then
  # A desktop session's own unit reads a file its session writes in /run/user.
  [ "$2" = show ] && printf 'Id=wayland-wm-app-daemon.service\nUnitFileState=static\nActiveState=active\nEnvironmentFiles=/run/user/1000/uwsm/env_session.conf (ignore_errors=no)\nWorkingDirectory=/tmp/user-job\n\n'
  exit 0
fi
case "$1 $2" in
  "is-system-running "*) echo running ;;
  "show *")
    printf 'Id=web.service\nUnitFileState=enabled\nActiveState=failed\nResult=exit-code\nConditionTimestampMonotonic=9\nInactiveExitTimestampMonotonic=9\nWantedBy=multi-user.target\nRequiredBy=\nExecStart={ path=/opt/web/run ; argv[]=/opt/web/run --cache=/tmp/x ; ignore_errors=no }\nEnvironmentFiles=/tmp/claude-1000/project/scratchpad/web.env (ignore_errors=no)\nWorkingDirectory=/srv/web\nReadWritePaths=/var/lib/web -/var/tmp/web\n\n'
    printf 'Id=booted.service\nUnitFileState=enabled\nActiveState=inactive\nResult=success\nConditionTimestampMonotonic=0\nInactiveExitTimestampMonotonic=0\nWantedBy=multi-user.target\nRequiredBy=\n\n'
    printf 'Id=static.service\nUnitFileState=static\nActiveState=inactive\nResult=success\nConditionTimestampMonotonic=0\nInactiveExitTimestampMonotonic=0\nWantedBy=multi-user.target\nRequiredBy=\n\n'
    printf 'Id=late.service\nUnitFileState=enabled\nActiveState=inactive\nResult=success\nConditionTimestampMonotonic=0\nInactiveExitTimestampMonotonic=0\nWantedBy=final.target\nRequiredBy=\n\n'
    printf 'Id=ok.service\nUnitFileState=enabled\nActiveState=active\nExecStart={ path=/usr/bin/ok ; argv[]=/usr/bin/ok ; ignore_errors=no }\nWorkingDirectory=!/run/user/1000/ok\n' ;;
esac`,
		"journalctl": `case "$*" in
  *_SYSTEMD_UNIT=web.service*) echo '  listen tcp :8080: bind | address already in use' ;;
  *"-u booted.service"*) echo 'Dependency failed for booted.service - Booted.' ;;
esac`,
		"docker": `case "$1" in
  ps) echo abc; echo def ;;
  inspect) printf 'container=/notes-1|unless-stopped|exited|127|2026-11-16T20:47:10.131599481Z|failed to create task: open /tmp/claude-1000/project/scratchpad/secrets/notes.env: no such file or directory\ncontainer_bind=/notes-1|/srv/notes/data\ncontainer_bind=/notes-1|/tmp/claude-1000/project/scratchpad/secrets/notes.env\ncontainer=/stopped|unless-stopped|exited|0|2026-11-10T08:00:00Z|\ncontainer=/web-db|always|running|0|0001-01-01T00:00:00Z|\n' ;;
esac`,
		"busctl": `echo 'b true'`,
	})
	cmd := exec.Command("sh", "-c", healthBootProbe)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + home, "XDG_RUNTIME_DIR=" + runtime, "LMICE_BOOT_ROOT=" + root, "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	facts := string(out)
	for _, want := range []string{
		"unit_down=system|web.service|failed|exit-code|listen tcp :8080: bind / address already in use\n",
		"unit_down=system|booted.service|not-started||Dependency failed for booted.service - Booted.\n",
		"wiped=unit|system:web.service|EnvironmentFile|/tmp/claude-1000/project/scratchpad/web.env\n",
		"wiped=unit|system:web.service|ReadWritePaths|/var/tmp/web\n",
		"wiped=unit|system:ok.service|WorkingDirectory|/run/user/1000/ok\n",
		"wiped=unit|user:wayland-wm-app-daemon.service|WorkingDirectory|/tmp/user-job\n",
		"keyring=locked|LightDM|gh\n",
	} {
		if !strings.Contains(facts, want) {
			t.Errorf("no %q in\n%s", want, facts)
		}
	}
	for _, never := range []string{"late.service", "static.service", "/opt/web/run", "/tmp/x", "env_session.conf"} {
		if strings.Contains(facts, never) {
			t.Errorf("%q in\n%s", never, facts)
		}
	}

	r := parseHealth("os=Linux\nfailed_units=web.service\n" + facts)
	r.Device = "box"
	evaluateHealth(&r)
	found := map[string]Finding{}
	for _, f := range r.Findings {
		found[f.Code] = f
	}
	if f := found["units-failed"]; f.Detail != "failed: web.service; web.service: listen tcp :8080: bind / address already in use" {
		t.Errorf("units-failed: %q", f.Detail)
	}
	if f := found["unit-not-started"]; !strings.Contains(f.Detail, "booted.service") || !strings.Contains(f.Detail, "Dependency failed") || f.Fix != "why: lmice services logs booted -d box; once fixed: lmice services restart booted -d box" {
		t.Errorf("unit-not-started: %+v", f)
	}
	if f := found["containers-down"]; f.Severity != "warn" || !strings.Contains(f.Detail, "notes-1 (restart unless-stopped) exited with code 127 at 2026-11-16 20:47:10 UTC: failed to create task") || strings.Contains(f.Detail, "stopped (") || !strings.HasPrefix(f.Fix, "why: lmice services logs notes-1 -d box") {
		t.Errorf("containers-down: %+v", f)
	}
	if f := found["keyring-locked"]; f.Severity != "warn" || !strings.Contains(f.Detail, "LightDM logs in by itself") || !strings.Contains(f.Fix, "box's desktop") {
		t.Errorf("keyring-locked: %+v", f)
	}
	if f := found["wiped-path"]; !strings.Contains(f.Detail, "container notes-1 mounts /tmp/claude-1000/project/scratchpad/secrets/notes.env, in an agent's scratchpad") ||
		!strings.Contains(f.Detail, "unit system:web.service's EnvironmentFile is /tmp/claude-1000/project/scratchpad/web.env") ||
		!strings.Contains(f.Detail, "a secret never belongs in a scratchpad") || strings.Contains(f.Detail, "/srv/notes") {
		t.Errorf("wiped-path: %+v", f)
	}
	if r.Status != "warn" {
		t.Errorf("status %s", r.Status)
	}
	// Bare ReadWritePaths=/tmp (e.g. stock Debian usbguard.service under
	// ProtectSystem=strict) is a sandbox allowance, not a wiped-path warning.
	usb := parseHealth("os=Linux\nwiped=unit|system:usbguard.service|ReadWritePaths|/tmp\nwiped=unit|system:usbguard.service|ReadWritePaths|/var/tmp\n")
	usb.Device = "box"
	evaluateHealth(&usb)
	if len(usb.WipedPaths) != 0 || usb.Status != "ok" {
		t.Errorf("bare ReadWritePaths=/tmp should not flag: %+v", usb.Findings)
	}

	// On a production server what did not come back is live: critical.
	r.Server, r.Findings = true, nil
	evaluateHealth(&r)
	if r.Status != "critical" {
		t.Errorf("a server's status %s", r.Status)
	}
}

// Unlocked, the keyring is information only: it says what the next restart
// does, and leaves a healthy device ok.
func TestAnUnlockedKeyringOnAnAutologinDesktopIsInformationOnly(t *testing.T) {
	r := judged("os=Linux\nkeyring=unlocked|LightDM|gh\n")
	if r.Status != "ok" || len(r.Findings) != 1 || r.Findings[0].Code != "keyring-locks-at-boot" || r.Findings[0].Severity != "info" {
		t.Fatalf("%s %+v", r.Status, r.Findings)
	}
	// Unknown (no session bus over SSH) says nothing.
	if r := judged("os=Linux\nkeyring=unknown|LightDM|gh\n"); len(r.Findings) != 0 {
		t.Fatalf("%+v", r.Findings)
	}
}

func TestWhichContainersShouldHaveComeBack(t *testing.T) {
	for _, c := range []struct {
		c    ContainerDown
		down bool
	}{
		{ContainerDown{Policy: "unless-stopped", Status: "exited", ExitCode: 127, Error: "mount failed"}, true},
		{ContainerDown{Policy: "unless-stopped", Status: "exited", ExitCode: 1}, true},
		{ContainerDown{Policy: "always", Status: "restarting", ExitCode: 1}, true},
		{ContainerDown{Policy: "on-failure", Status: "exited", ExitCode: 0, Error: "no such file"}, true},
		// A person's stop, a clean end, a container that runs.
		{ContainerDown{Policy: "unless-stopped", Status: "exited", ExitCode: 137}, false},
		{ContainerDown{Policy: "always", Status: "exited", ExitCode: 0}, false},
		{ContainerDown{Policy: "on-failure", Status: "exited", ExitCode: 2}, false},
		{ContainerDown{Policy: "always", Status: "running"}, false},
		{ContainerDown{Policy: "no", Status: "exited", ExitCode: 1, Error: "x"}, false},
	} {
		if got := containerDown(c.c); got != c.down {
			t.Errorf("%+v: %v", c.c, got)
		}
	}
	for path, wiped := range map[string]bool{"/tmp": true, "/tmp/a": true, "/private/tmp/a": true, "/var/tmp/b": true, "/run/user/1000/bus": true, "/tmpfiles/a": false, "/srv/tmp/a": false, "/run/lock": false, "/home/kim/scratchpad/a": false} {
		if got := wipedPlace(path) != ""; got != wiped {
			t.Errorf("%s: %v", path, got)
		}
	}
	if wipedPlace("/tmp/claude-1000/p/scratchpad/a") != "an agent's scratchpad, which the boot clears" {
		t.Error("a scratchpad is named as one")
	}
}

// Without docker access the probe says so in a note, never a finding.
func TestContainersDockerDoesNotShowAreANote(t *testing.T) {
	r := judged("os=Linux\ncontainers_unread=docker did not answer this account (no daemon, or it needs root), so its containers were not checked\n")
	if len(r.Findings) != 0 || len(r.Notes) != 1 || !strings.HasPrefix(r.Notes[0], "docker did not answer") {
		t.Fatalf("%+v %q", r.Findings, r.Notes)
	}
}
