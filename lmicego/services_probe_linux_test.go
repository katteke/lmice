//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Go probe prints what the shell probe prints, line for line: the
// same unit files (services, then timers; links only in the user's
// folder; no hidden names, no folders), their states, the failed units
// and the containers without their digests, whether systemctl answers
// every unit in one call or one at a time, and docker directly or through
// sudo -n.
func TestTheGoProbePrintsWhatTheShellProbePrints(t *testing.T) {
	serviceStubs(t)
	etc, dir, systemd := t.TempDir(), t.TempDir(), t.TempDir()
	user := filepath.Join(dir, ".config/systemd/user")
	mkdir(t, user)
	mkdir(t, filepath.Join(etc, "dir.service"))
	for _, name := range []string{"b.service", "a.service", "bad.service", "z.timer", ".hidden.service", "notes.txt"} {
		writeText(t, filepath.Join(etc, name), "[Unit]\n")
	}
	for _, name := range []string{"u.service", "t.timer"} {
		writeText(t, filepath.Join(user, name), "[Unit]\n")
	}
	for link, to := range map[string]string{filepath.Join(etc, "link.service"): filepath.Join(etc, "a.service"), filepath.Join(user, "ln.service"): filepath.Join(user, "u.service"), filepath.Join(user, "dangling.service"): filepath.Join(user, "gone")} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	setTestHome(t, dir)
	t.Setenv("DOCKER_PS", "web|running|caddy@sha256:abc|x\ndb|exited|postgres:16@sha256:def\n\nold|created|e641e1b8a3eb")
	shell := strings.NewReplacer("/etc/systemd/system", etc, "/run/systemd/system", systemd).Replace(servicesShellProbe)
	compare := func(what string) {
		t.Helper()
		got := strings.Join(servicesScan{ctx: t.Context(), etc: etc, home: dir, systemd: systemd}.facts(), "\n") + "\n"
		r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(shell), servicesTimeout)
		if got != r.Stdout {
			t.Fatalf("%s:\ngo:\n%s\nshell:\n%s%s", what, got, r.Stdout, r.Stderr)
		}
	}
	compare("one call per list")
	want := "svc=system|a.service|inactive|static\nsvc=system|b.service|inactive|static\nsvc=system|bad.service|failed|static\nsvc=system|z.timer|active|enabled\nsvc=user|ln.service|inactive|static\nsvc=user|u.service|inactive|static\nsvc=user|t.timer|active|enabled\nsvc=system|bad.service|failed|\nsvc=system||failed|\nsvc=system|gone.timer|failed|\nsvc=container|web|running|caddy|x\nsvc=container|db|exited|postgres:16\nsvc=container|\nsvc=container|old|created|e641e1b8a3eb\n"
	if got := strings.Join(servicesScan{ctx: t.Context(), etc: etc, home: dir, systemd: systemd}.facts(), "\n") + "\n"; got != want {
		t.Fatalf("%s", got)
	}
	t.Setenv("NO_BATCH", "1")
	compare("one unit per call")
	t.Setenv("DOCKER_REFUSES", "1")
	compare("docker through sudo")
	os.Remove(systemd)
	compare("no systemd")
	if facts := (servicesScan{ctx: t.Context(), etc: etc, home: dir, systemd: systemd}).facts(); !strings.HasPrefix(facts[0], "note=systemd is not running here") {
		t.Fatalf("%q", facts[0])
	}
}

// journalctl -n1 -o short-unix and docker logs -n1 -t, as they answered on
// a real machine: the newest line's seconds, never when there is none
// (for a unit, unitsUsed makes that "none since" the journal's start), and
// unknown (no used= line) when the journal could not be read or docker
// failed.
func TestLastUsedIsReadFromTheJournalAndTheContainerLog(t *testing.T) {
	hint := "Hint: You are currently not seeing messages from other users and the system.\n      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
	for _, c := range []struct {
		stdout, stderr string
		ok             bool
		want           string
	}{
		{"1797059940.393882 box systemd[1]: Finished watchdog.service - Keep the relay running.\n", "", true, "1797059940"},
		{"-- Boot 4f2e --\n1797043524.676753 box systemd[1044]: Started x.service.\n", "", true, "1797043524"},
		{"-- No entries --\n", "", true, "never"},
		{"-- No entries --\n", hint, true, ""},
		{"", "No journal files were found.\n", false, ""},
		{"2026-11-05T10:00:00+0100 here unit[1]: started\n", "", true, ""},
	} {
		if c.want != "" && c.want != "never" && journalSeconds(strings.SplitN(c.stdout, "\n", 2)[0]) != c.want && !strings.HasPrefix(c.stdout, "--") {
			t.Errorf("journalSeconds %q", c.stdout)
		}
		if got := journalUsed(c.stdout, c.stderr, c.ok); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.stdout, c.stderr, got, c.want)
		}
	}
	for _, c := range []struct {
		out  string
		ok   bool
		want string
	}{
		{"2026-12-12T07:15:48.122778281Z 2026/12/12 08:15:48 router: completed GET / 200 OK\n", true, "1797059748"},
		{"2026-11-08T01:24:50.570217641Z {\"msg\":\"shutdown complete\"}\n2026-11-08T01:24:51.100547859Z NOTICE: exiting, bye-bye!\n", true, "1794101091"},
		{"", true, "never"},
		{"Error response from daemon: No such container: gone\n", false, ""},
		{"log without a time\n", true, ""},
	} {
		if got := dockerUsed(c.out, c.ok); got != c.want {
			t.Errorf("%q: %q, want %q", c.out, got, c.want)
		}
	}
}

// unitsUsed asks the journal once per unit (a timer with its service) and
// says "none since" the journal's oldest line for a unit it has nothing
// about; a unit the journal cannot show stays unknown.
func TestUnitsUsedAsksTheJournalPerUnit(t *testing.T) {
	dir := t.TempDir()
	writeText(t, filepath.Join(dir, "journalctl"), `#!/bin/sh
echo "$*" >> "$STUB_LOG"
case "$*" in
  *"-u a.service "*) echo "1797059940.393882 here systemd[1]: Finished a.service." ;;
  *"-u t.timer -u t.service "*) printf -- '-- No entries --\n' ;;
  *"--user -u u.service "*) echo "Hint: You are currently not seeing messages from other users and the system." >&2; printf -- '-- No entries --\n' ;;
  "--user -q -o short-unix --no-pager") echo "1796949639.782994 here x[1]: first" ;;
  "-q -o short-unix --no-pager") printf -- '-- Boot 1 --\n1796906050.936014 here x[1]: first\n1796906051.0 here x[1]: second\n' ;;
  *) exit 1 ;;
esac
`)
	if err := os.Chmod(filepath.Join(dir, "journalctl"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("STUB_LOG", filepath.Join(dir, "calls.log"))
	units := []string{"svc=system|a.service|active|enabled", "svc=system|t.timer|active|enabled", "svc=user|u.service|active|enabled", "svc=system|a.service|failed|", "svc=system||failed|"}
	got := strings.Join(servicesScan{ctx: t.Context()}.unitsUsed(probeEnv(), units), "\n")
	if want := "used=system|a.service|1797059940\nused=system|t.timer|none since 1796906050"; got != want {
		t.Fatalf("%s", got)
	}
}
