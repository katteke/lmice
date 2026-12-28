package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A fleet file as a Mac in the fleet keeps it: [fleet] reach names the Mac
// too, one device is reached through another, one is Windows.
func macFleet(this string) string {
	return `[fleet]
name = "test"
release_host = "srv1"
reach = "` + this + `, srv1, srv2, box, pc" # the Mac is left out

[[device]]
name = "srv1"
ssh = "ops@100.64.0.1"
files = [
  "~/.config/x=y",
]

[[device]]
name = "` + this + `"
ssh = "mac@100.64.0.2"

[[device]]
name = "srv2"
ssh = "sam@100.64.0.3"

[[device]]
name = "box"
ssh = "u@100.64.0.4"
via = "srv1"

[[device]]
name = "pc"
ssh = "u@100.64.0.5"
os = "windows"
`
}

// macHome is a Mac's home in the fleet: its fleet folder and fleet key
// (never a real one), lmice on macOS's paths on, ssh replaced.
func macHome(t *testing.T) (home string, probes, calls *[][]string) {
	t.Helper()
	goOnlyAs(t, "mac")
	home = t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("LMICE_REACHED", "")
	// Nor the settings in the real home (the pack reads its exclude list).
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	folder := filepath.Join(home, ".config", "linuxmice", "fleet")
	_, key, _ := reachFiles(home)
	for _, dir := range []string{folder, filepath.Dir(key)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(folder, "test.toml"), []byte(macFleet(platform.DeviceName(""))), 0o600)
	_ = os.WriteFile(key, []byte("PRIVATE"), 0o600)
	stubReach(t)
	probes, calls = &[][]string{}, &[][]string{}
	reachProbe = func(args []string) (int, string) { *probes = append(*probes, args); return 0, "" }
	reachExec = func(args []string) (int, error) { *calls = append(*calls, args); return 0, nil }
	return home, probes, calls
}

func TestAMacReachesTheDevicesOfItsFleetFile(t *testing.T) {
	got := fleetReachList(macFleet("macbox"), "macbox")
	if len(got) != 2 || got[0] != (reachDevice{"srv1", "ops@100.64.0.1"}) || got[1] != (reachDevice{"srv2", "sam@100.64.0.3"}) {
		t.Fatalf("reach: %v", got)
	}
	// No [fleet] reach: the release host.
	text := strings.Replace(macFleet("macbox"), `reach = "macbox, srv1, srv2, box, pc" # the Mac is left out`, "", 1)
	if got := fleetReachList(text, "macbox"); len(got) != 1 || got[0].Name != "srv1" {
		t.Fatalf("release host: %v", got)
	}
	// Nothing that is not a plain user@host goes to ssh.
	bad := "[fleet]\nreach = \"a, b\"\n[[device]]\nname = \"a\"\nssh = \"-oProxyCommand=x@y\"\n[[device]]\nname = \"b\"\nssh = \"u@h; id\"\n"
	if got := fleetReachList(bad, "macbox"); len(got) != 0 {
		t.Fatalf("taken: %v", got)
	}
}

func TestAMacRunsWhatItHasAndPassesOnTheRest(t *testing.T) {
	goOnlyAs(t, "mac")
	this := platform.DeviceName("")
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"health"}, false},
		{[]string{"ssh"}, false},
		{[]string{"describe"}, false},
		{[]string{"power", "lid"}, false},
		{[]string{"health", "-d", this}, false},
		{[]string{"health", "-d", "srv1"}, true},
		{[]string{"services", "--fleet"}, true},
		{[]string{"attention"}, true},
		{[]string{"tools", "install", "lmice", "--update", "-d", this}, true},
		{[]string{"backups"}, true},
		{[]string{"backups", "verify"}, false},
		{[]string{"backups", "usb"}, false},
		{[]string{"guard", "push", "origin", "u"}, false},
		{[]string{"guard"}, true},
		// A Mac in a fleet shows the fleet's guide.
		{[]string{"guide"}, true},
		{[]string{"version"}, false},
	} {
		name, opts, err := cli.Parse(c.args)
		if err != nil {
			t.Fatal(err)
		}
		if got := reachWanted(name, opts); got != c.want {
			t.Errorf("%v: reach %v, want %v", c.args, got, c.want)
		}
	}
}

// The command goes to the first reach device, as typed, with the Mac's own fleet
// key and its pinned host key; never to the Mac itself, a device
// behind another or a Windows PC.
func TestAMacRunsTheFleetsCommandsWithTheServersLmice(t *testing.T) {
	home, probes, calls := macHome(t)
	if err := run([]string{"--yes", "tools", "install", "lmice", "--update", "-d", platform.DeviceName("")}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || len(*probes) != 1 {
		t.Fatalf("calls %v, probes %v", *calls, *probes)
	}
	args := (*calls)[0]
	_, key, _ := reachFiles(home)
	if args[len(args)-2] != "ops@100.64.0.1" || !slices.Contains(args, "HostKeyAlias=srv1") || !slices.Contains(args, key) || !strings.HasSuffix(args[len(args)-1], `exec lmice '--yes' 'tools' 'install' 'lmice' '--update' '-d' '`+platform.DeviceName("")+`'`) {
		t.Fatalf("ssh: %v", args)
	}
	// The first does not answer: the next.
	*calls, *probes = nil, nil
	reachProbe = func(args []string) (int, string) {
		*probes = append(*probes, args)
		if args[len(args)-2] == "ops@100.64.0.1" {
			return 255, ""
		}
		return 0, ""
	}
	if err := run([]string{"attention"}, &strings.Builder{}); err != nil || len(*calls) != 1 || (*calls)[0][len((*calls)[0])-2] != "sam@100.64.0.3" {
		t.Fatalf("err %v, calls %v", err, *calls)
	}
	// The version is lmice's, as install.sh and tools install read it.
	var out strings.Builder
	if err := run([]string{"--version"}, &out); err != nil || !strings.HasPrefix(out.String(), "lmice ") {
		t.Fatalf("version %q %v", out.String(), err)
	}
}

// One hop at most, and nothing that works on the Mac's own folders is
// answered by another machine.
func TestAMacNeverPassesOnWhatIsItsOwnOrCameOverSSH(t *testing.T) {
	_, _, calls := macHome(t)
	for _, args := range [][]string{
		{"guard"},
		{"guard", "install"},
		{"sync"},
		{"workspace", "manifest", "--fast"},
		{"fleet", "send", "x", "srv1"},
	} {
		err := run(args, &strings.Builder{})
		if err == nil || !strings.Contains(err.Error(), "works on the machine it runs on") {
			t.Errorf("%v: %v", args, err)
		}
	}
	// Another machine's lmice asking this one over SSH, without a terminal.
	t.Setenv("SSH_CONNECTION", "100.64.0.1 50000 100.64.0.2 22")
	for _, args := range [][]string{{"attention"}, {"health", "--fleet"}, {"workspace", "manifest"}} {
		err := run(args, &strings.Builder{})
		if err == nil || !strings.Contains(err.Error(), "answers for this machine or not at all") {
			t.Errorf("%v over SSH: %v", args, err)
		}
	}
	// A command another machine passed on, even with a terminal.
	reachTTY = func() bool { return true }
	t.Setenv("LMICE_REACHED", "1")
	if err := run([]string{"attention"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "one hop at most") {
		t.Errorf("passed on twice: %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("passed on: %v", *calls)
	}
	// A person in an SSH session on the Mac, with a terminal: served.
	t.Setenv("LMICE_REACHED", "")
	// Nor the settings in the real home (the pack reads its exclude list).
	t.Setenv("XDG_CONFIG_HOME", "")
	if err := run([]string{"attention"}, &strings.Builder{}); err != nil || len(*calls) != 1 || !slices.Contains((*calls)[0], "-t") {
		t.Fatalf("err %v, calls %v", err, *calls)
	}
}

// guard push on a Mac asks the integration that answers the push check, as
// the hook does where lmice is missing, and records a refusal.
func TestAMacChecksAPushWithTheGitIntegration(t *testing.T) {
	home, _, _ := macHome(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.toml"), []byte("id = \"test.other\"\n[bridge]\ncommand = \"other\"\n[bridge.capabilities]\n\"git.status.read\" = [\"status\"]\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "b.toml"), []byte("id = \"test.rules\"\n# a comment\n[bridge]\ncommand = \"rulestool\"\nhook_mark = \"# not a comment\"\n[bridge.capabilities]\n\"git.rules.check\" = [\"rules\", \"check\", \"--stdin\"] # its words\n"), 0o644)
	oldDir, oldRun, oldIn := componentsDir, pushCheckRun, guardStdin
	t.Cleanup(func() { componentsDir, pushCheckRun, guardStdin = oldDir, oldRun, oldIn })
	componentsDir = func() string { return dir }
	guardStdin = strings.NewReader("refs/heads/main abc refs/heads/main def\n")
	var ran []string
	var input string
	code := 0
	pushCheckRun = func(command string, args []string, stdin io.Reader) (int, error) {
		ran = append([]string{command}, args...)
		raw, _ := io.ReadAll(stdin)
		input = string(raw)
		return code, nil
	}
	if err := run([]string{"guard", "push", "origin", "git@example.org:a/b.git"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ran, " ") != "rulestool rules check --stdin origin git@example.org:a/b.git" || !strings.HasPrefix(input, "refs/heads/main") {
		t.Fatalf("ran %v with %q", ran, input)
	}
	code = 1
	err := run([]string{"guard", "push", "origin", "https://alex:tok3n@github.com/a/b.git"}, &strings.Builder{})
	if cli.ExitCode(err) != 1 {
		t.Fatalf("refused: %v", err)
	}
	t.Setenv("LMICE_GUARD", "allow")
	if err := run([]string{"guard", "push", "origin", "u"}, &strings.Builder{}); err != nil {
		t.Fatalf("allow: %v", err)
	}
	t.Setenv("LMICE_GUARD", "")
	// Turned off in integrations.toml, or none at all: refused, unread.
	_ = os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".config", "linuxmice", "integrations.toml"), []byte("disabled = [\"test.rules\"]\n"), 0o600)
	ran, code = nil, 0
	if err := run([]string{"guard", "push", "origin", "u"}, &strings.Builder{}); err == nil || ran != nil {
		t.Fatalf("disabled: %v, ran %v", err, ran)
	}
	log, _ := os.ReadFile(filepath.Join(home, "audit.jsonl"))
	if strings.Contains(string(log), "tok3n") || !strings.Contains(string(log), "git push origin github.com/a/b.git") || strings.Count(string(log), `"guard.refused"`) != 2 || strings.Count(string(log), `"guard.passed"`) != 1 {
		t.Fatalf("log: %s", log)
	}
	// The integrations' own data names a push check, as lmice's bridge reads it.
	if a, ok := bridgeFor(filepath.Join("..", "components"), pushCheck, nil); !ok || strings.Join(a.Words, " ") != "rules check --stdin" {
		t.Fatalf("components: %v %v", a, ok)
	}
}

// backups verify on a Mac: the newest copy here opens with the backup key,
// with the system's age; another key's copy is reported, exit 1.
func TestAMacProvesTheBackupsOpenWithItsKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Git's GNU tar reads C:\... as a remote host; the check is a Mac's.
		t.Skip("a Mac's and Linux's backup check, with their tar")
	}
	keygen, err := exec.LookPath("age-keygen")
	if err != nil {
		t.Skip("no age here")
	}
	if _, err := exec.LookPath("age"); err != nil {
		t.Skip("no age here")
	}
	home, _, _ := macHome(t)
	keyFile := filepath.Join(home, verifyKey)
	_ = os.MkdirAll(filepath.Dir(keyFile), 0o700)
	other := filepath.Join(t.TempDir(), "other.age")
	for _, f := range []string{keyFile, other} {
		if out, err := exec.Command(keygen, "-o", f).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	recipient := func(f string) string {
		out, _ := exec.Command(keygen, "-y", f).Output()
		return strings.TrimSpace(string(out))
	}
	// A tar archive of 200 KB, so only its start is read.
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "data"), bytes.Repeat([]byte("x"), 200_000), 0o644)
	tarball := filepath.Join(t.TempDir(), "b.tar")
	if out, err := exec.Command("tar", "-cf", tarball, "-C", src, "data").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	copies := filepath.Join(home, "Backups")
	_ = os.MkdirAll(copies, 0o700)
	encrypt := func(to, name string) {
		if out, err := exec.Command("age", "-r", recipient(to), "-o", filepath.Join(copies, name), tarball).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	encrypt(keyFile, "ours-1.tar.age")
	encrypt(other, "theirs-1.tar.age")
	settings := "# copies this Mac proves readable\n[[verify]]\nname = \"ours\"\npath = \"~/Backups\"\npattern = \"ours-*.tar.age\"\n"
	_ = os.WriteFile(filepath.Join(home, ".config", "linuxmice", "backups.toml"), []byte(settings), 0o600)
	oldCopy := verifyCopy
	t.Cleanup(func() { verifyCopy = oldCopy })
	copied := ""
	verifyCopy = func(host, this string, report []byte) error { copied = host; return nil }
	var out strings.Builder
	if err := run([]string{"backups", "verify", "-o", "json"}, &out); err != nil {
		t.Fatalf("%v %s", err, out.String())
	}
	var report VerifyReport
	if err := json.Unmarshal([]byte(out.String()), &report); err != nil || report.Schema != "linuxmice.backups.verify.v1" || report.Status != "ok" || report.Backups[0].Detail != "opens with the backup key; holds a tar archive" || report.Backups[0].File != "ours-1.tar.age" {
		t.Fatalf("%v %s", err, out.String())
	}
	// Kept here, and sent to the release host for Attention.
	if saved, _ := os.ReadFile(filepath.Join(home, verifyState)); !strings.Contains(string(saved), `"status": "ok"`) || copied != "srv1" {
		t.Fatalf("saved %s, copied to %q", saved, copied)
	}
	// Another key's copy, and one on another device (here a stand-in).
	settings += "[[verify]]\nname = \"theirs\"\ndevice = \"srv1\"\npath = \"~/Backups\"\npattern = \"theirs-*.tar.age\"\n"
	_ = os.WriteFile(filepath.Join(home, ".config", "linuxmice", "backups.toml"), []byte(settings), 0o600)
	oldMachine := verifyMachine
	t.Cleanup(func() { verifyMachine = oldMachine })
	verifyMachine = func(name, this string) (Machine, error) {
		if name == this {
			return Machine{ID: this}, nil
		}
		return Machine{ID: name, SSH: []string{"env"}}, nil
	}
	out.Reset()
	err = run([]string{"backups", "verify"}, &out)
	if cli.ExitCode(err) != 1 || !strings.Contains(out.String(), "1 of 2 backup(s) can't be read") || !strings.Contains(out.String(), "FAIL theirs on srv1: theirs-1.tar.age") || !strings.Contains(out.String(), "this key does not open it") {
		t.Fatalf("%v %s", err, out.String())
	}
	var answer cli.Answered
	if !errors.As(err, &answer) {
		t.Fatalf("err %T", err)
	}
	// What backups.toml may hold.
	for _, bad := range []string{"[[verify]]\nname = \"x\"\npath = \"~/a\"\n", "[[verify]]\nname = \"x\"\npath = \"~/a\"\npattern = \"*\"\ndevice = \"a b\"\n", "[[verify]]\nname = \"x\"\nowner = \"y\"\n"} {
		if _, err := parseVerify(bad); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
}
