package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReaderSite(t *testing.T) {
	for _, c := range []struct {
		ssh  []string
		want bool
	}{
		{[]string{"ssh", "-i", "k", "--", "lmice-reader@10.78.0.3"}, true},
		{[]string{"ssh", "--", "ops@10.78.0.3"}, false},
		{[]string{"ssh", "--", "lmice-readerx@10.78.0.3"}, false},
		{nil, false},
	} {
		if got := readerSite(Machine{SSH: c.ssh}); got != c.want {
			t.Errorf("%q: %v", c.ssh, got)
		}
	}
}

// The head sends a site the read's name, never its script; a script that is
// not one of the reads is refused before anything is sent.
func TestReaderRequest(t *testing.T) {
	m := Machine{ID: "north"}
	for _, c := range []struct {
		script, want string
	}{
		{healthRemoteScript(), "health"},
		{servicesRemoteScript(), "services"},
		{describeScript(), "describe"},
		{hardwareScript(), "hardware"},
		{checkoutsLine() + depsProbe, "deps"},
		{workWithheld + checkoutsLine() + depsProbe, "deps"},
	} {
		argv, stdin, err := readerRequest(m, []string{"sh", "-s"}, shellBlock(c.script))
		if err != nil || strings.Join(argv, " ") != "lmice-read "+c.want || stdin != "" {
			t.Errorf("%s: %q %q %v", c.want, argv, stdin, err)
		}
	}
	for _, script := range []string{"id", "rm -rf /tmp/x\n" + depsProbe, healthRemoteScript() + "\nid", checkoutsLine() + "id\n" + depsProbe} {
		if _, _, err := readerRequest(m, []string{"sh", "-s"}, shellBlock(script)); err == nil || !strings.Contains(err.Error(), "answers only") {
			t.Errorf("%q passed: %v", script, err)
		}
	}
	if _, _, err := readerRequest(m, []string{"sh", "-c", "id"}, ""); err == nil {
		t.Error("sh -c passed")
	}
	if argv, _, err := readerRequest(m, []string{"lmice-read", "version"}, ""); err != nil || argv[1] != "version" {
		t.Errorf("%q %v", argv, err)
	}
}

// The gate answers the named reads with its own scripts and refuses
// anything else, whatever words follow.
func TestReaderScript(t *testing.T) {
	for _, words := range [][]string{
		nil, {"sh", "-s"}, {"lmice-read"}, {"lmice-read", "health;", "id"}, {"lmice-read", "health", "x"},
		{"lmice-read", "tweaks"}, {"lmice-read", "tweaks", "0"}, {"lmice-read", "tweaks", "07"}, {"lmice-read", "tweaks", "7;id"},
		{"lmice-read", "shell"}, {"cat", "/etc/shadow"},
	} {
		if _, err := readerScript(words, strings.NewReader("")); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%q: %v", words, err)
		}
	}
	got, err := readerScript([]string{"lmice-read", "health"}, nil)
	if err != nil || got != healthRemoteScript() {
		t.Errorf("health: %v", err)
	}
	got, err = readerScript([]string{"lmice-read", "deps"}, nil)
	if err != nil || !strings.HasPrefix(got, workWithheld) || !strings.HasSuffix(got, depsProbe) {
		t.Errorf("deps: %v", err)
	}
	// Tweaks' items are data: quoted into the presence lines, an item that
	// could break out is never run.
	argv, items := readerTweaksRequest(7, []Tweak{{Paths: []string{"/etc/wireguard/lmice0.conf", "/x'; id; '"}, Units: []string{"wg-quick@lmice0"}}})
	if strings.Join(argv, " ") != "lmice-read tweaks 7" {
		t.Fatalf("%q", argv)
	}
	got, err = readerScript(argv, strings.NewReader(items))
	if err != nil || !strings.HasPrefix(got, describeScript()+restartScript(7)) {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(got, `have path '/etc/wireguard/lmice0.conf'`) || !strings.Contains(got, "have unit 'wg-quick@lmice0'") || !strings.Contains(got, `have path '/x'\''; id; '\''' unknown`) {
		t.Errorf("%s", got[strings.Index(got, "# --- lmice tweaks"):])
	}
	if _, err := readerScript(argv, strings.NewReader(strings.Repeat("x", readerItemsLimit+1))); err == nil {
		t.Error("too many items passed")
	}
}

// The forced command end to end: a named read answers, anything else is
// refused with exit 1 and runs nothing.
func TestRunSiteRead(t *testing.T) {
	needsPOSIXShell(t)
	setTestHome(t, t.TempDir())
	t.Setenv("SSH_ORIGINAL_COMMAND", "lmice-read version")
	var out, errb bytes.Buffer
	if code := runSiteRead(strings.NewReader(""), &out, &errb); code != 0 || strings.TrimSpace(out.String()) != "lmice "+Version {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
	mark := filepath.Join(t.TempDir(), "ran")
	t.Setenv("SSH_ORIGINAL_COMMAND", "touch "+mark)
	out.Reset()
	errb.Reset()
	if code := runSiteRead(strings.NewReader("touch "+mark), &out, &errb); code != 1 || !strings.Contains(errb.String(), "refused") || out.Len() != 0 {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("a refused command ran")
	}
}

// runOn sends a site reached as lmice-reader the read's name; tweaks send
// their items on stdin; a read not on the list never reaches SSH.
func TestRunOnSendsAReaderSiteNamedReads(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	stub := filepath.Join(dir, "ssh")
	writeText(t, stub, "#!/bin/sh\nfor a in \"$@\"; do last=$a; done\necho \"$*\" >> "+log+"\ncat >> "+log+".in\necho answered\n")
	os.Chmod(stub, 0o700)
	m := Machine{ID: "north", SSH: []string{stub, "--", "lmice-reader@10.78.0.3"}}
	if raw, err := runProbe(m, "head", describeScript(), 10*time.Second); err != nil || !strings.Contains(raw, "answered") {
		t.Fatalf("%q %v", raw, err)
	}
	raw, err := readerTweaks(m, "head", 7, []Tweak{{Paths: []string{"/etc/x"}}})
	if err != nil || !strings.Contains(raw, "answered") {
		t.Fatalf("%q %v", raw, err)
	}
	if _, err := runProbe(m, "head", "cat /etc/shadow", 10*time.Second); err == nil || !strings.Contains(err.Error(), "answers only") {
		t.Errorf("%v", err)
	}
	b, _ := os.ReadFile(log)
	in, _ := os.ReadFile(log + ".in")
	if string(b) != "-- lmice-reader@10.78.0.3 lmice-read describe\n-- lmice-reader@10.78.0.3 lmice-read tweaks 7\n" || string(in) != "path\t/etc/x\n" {
		t.Errorf("%q %q", b, in)
	}
}

// lmice fleet status probes a site reached as lmice-reader with
// `lmice-read version`, which its forced command accepts, rather than `true`.
func TestProbeDeviceUsesLmiceReadVersionForSiteReader(t *testing.T) {
	orig := fleetRun
	t.Cleanup(func() { fleetRun = orig })
	var got []string
	fleetRun = func(argv []string, _ io.Reader, _ time.Duration) (string, string, int, error) {
		got = append([]string{}, argv...)
		return "2026.12.18\n", "", 0, nil
	}
	d := fleetDevice{ID: "sitebox", Target: "lmice-reader@10.78.0.3"}
	m := listMachine{ID: "sitebox", Kind: "device", SSH: []string{"ssh", "--", "lmice-reader@10.78.0.3"}}
	line := probeDevice(d, m, "head", nil)
	if line.State != "online" || line.Detail != "lmice-reader answered" {
		t.Fatalf("line = %+v", line)
	}
	if strings.Join(got, " ") != "ssh -- lmice-reader@10.78.0.3 lmice-read version" {
		t.Fatalf("argv = %q", got)
	}
}
