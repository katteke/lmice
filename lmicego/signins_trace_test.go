package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A log as strace -f -y -qq -e trace=%file,connect,sendto writes it, for a
// program run with HOME=/work/home from /work/app.
const signinTraceFixture = `100 execve("/work/app/bin/prog", ["prog"], 0x7ffd /* 3 vars */) = 0
100 openat(AT_FDCWD</work/app>, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>
100 openat(AT_FDCWD</work/app>, "/work/home/.claude.json", O_RDONLY|O_CLOEXEC) = 3</work/home/.claude.json>
100 newfstatat(AT_FDCWD</work/app>, "/work/home/.codex/auth.json", {st_mode=S_IFREG|0600, st_size=93, ...}, 0) = 0
[pid 101] openat(AT_FDCWD</work/app>, "/work/home/.codex/auth.json", O_RDONLY <unfinished ...>
100 connect(3<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = 0
[pid 101] <... openat resumed>) = 4</work/home/.codex/auth.json>
101 statx(AT_FDCWD</work/home>, ".aws/credentials", AT_STATX_SYNC_AS_STAT, STATX_ALL, 0x7ffd) = -1 ENOENT (No such file or directory)
101 access("/work/home/.ssh/id_rsa", R_OK) = -1 ENOENT (No such file or directory)
101 openat(AT_FDCWD</work/app>, "/work/app/config.yaml", O_RDONLY) = 5</work/app/config.yaml>
101 openat(AT_FDCWD</work/app>, "/usr/share/zoneinfo/Europe/A\"b", O_RDONLY) = -1 ENOENT (No such file or directory)
101 stat("relative.txt", 0x7ffd) = -1 ENOENT (No such file or directory)
101 sendto(3<socket:[1]>, "/work/home/.netrc", 17, 0, NULL, 0) = 17
101 +++ exited with 0 +++
`

func signinTraceRun(t *testing.T, allow string, calls string) signinTrace {
	t.Helper()
	got, unparsed, err := parseSigninTrace(strings.NewReader(calls))
	if err != nil {
		t.Fatal(err)
	}
	return traceSignins(signinsTestList(t, allow), "demo", "trace.log", "/work/home", []string{"/work/app"}, got, unparsed, nil, signinOwner{})
}

// The fixture: a refused open, an allowed one (opened, after a stat), a
// failed probe through a folder argument and one of a file in a folder
// entry (both looked for, both refused), an unrelated file, and no
// sign-in found in a network call's data.
func TestSigninsTraceFixture(t *testing.T) {
	needsPOSIXShell(t)
	signinsHome(t)
	allow := "\n[[allow]]\nprogram = \"demo\"\nfile = \"codex-auth\"\nwhy = \"\"\nsince = \"2026-11-25\"\n"
	r := signinTraceRun(t, allow, signinTraceFixture)
	by := map[string]signinTouch{}
	for _, x := range r.Touches {
		by[x.Signin] = x
	}
	if len(r.Touches) != 4 || r.Refused != 3 {
		t.Fatalf("want 4 touches, 3 refused: %+v", r.Touches)
	}
	if c := by["claude-json"]; c.How != "opened" || c.Allowed || c.Result != "ok" {
		t.Fatalf("claude-json: %+v", c)
	}
	if c := by["codex-auth"]; c.How != "opened" || !c.Allowed || c.Calls != 2 || c.Call != "openat" {
		t.Fatalf("codex-auth, the resumed open beats the stat: %+v", c)
	}
	if c := by["aws-credentials"]; c.How != "looked for" || c.Result != "ENOENT" || c.File != "/work/home/.aws/credentials" || c.Allowed {
		t.Fatalf("aws-credentials: %+v", c)
	}
	if c := by["ssh"]; c.How != "looked for" || c.Allowed {
		t.Fatalf("ssh: %+v", c)
	}
	if _, ok := by["netrc"]; ok {
		t.Fatal("a network call's data is no file call")
	}
	if r.Touches[len(r.Touches)-1].Signin != "codex-auth" {
		t.Fatalf("the allowed one comes last: %+v", r.Touches)
	}
	dirs := map[string]signinTraceDir{}
	for _, d := range r.Other {
		dirs[d.Dir] = d
	}
	if len(r.Other) != 2 || dirs["/etc"].Opened != 1 || dirs["/usr/share/zoneinfo/Europe"].LookedFor != 1 {
		t.Fatalf("other: want /etc and the zone folder, not its own /work/app: %+v", r.Other)
	}
	if len(r.Relative) != 1 || r.Relative[0] != "relative.txt" || len(r.Unparsed) != 0 {
		t.Fatalf("relative %v, unparsed %v", r.Relative, r.Unparsed)
	}
	text := textSigninTrace(r)
	for _, want := range []string{
		"refused: looked for ~/.aws/credentials (aws-credentials): statx /work/home/.aws/credentials = ENOENT, 1 call(s)",
		"refused: opened ~/.claude.json (claude-json)",
		"allowed: opened ~/.codex/auth.json (codex-auth)",
		"What it read outside its own folders: 2 file(s) in 2 folder(s)",
		"  /etc: 1 opened",
		"demo: touched 3 sign-in file(s) it is not allowed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// strace's quoting: escapes, octal and hex.
func TestSigninsTraceUnquote(t *testing.T) {
	for in, want := range map[string]string{
		`"/a\"b", 0`:   `/a"b`,
		`"/x\\y"`:      `/x\y`,
		`"/\303\251"`:  "/\u00e9",
		`"/\x2e\x73"`:  "/.s",
		`"/tab\there"`: "/tab\there",
	} {
		got, ok := signinTraceUnquote(in)
		if !ok || got != want {
			t.Errorf("%s: got %q %v, want %q", in, got, ok, want)
		}
	}
	if _, ok := signinTraceUnquote(`"/no end`); ok {
		t.Error("a string without its end quote was read")
	}
}

// A clean run passes; a file call lmice cannot read is reported, not
// passed over.
func TestSigninsTraceCleanAndUnparsed(t *testing.T) {
	signinsHome(t)
	r := signinTraceRun(t, "", `1 openat(AT_FDCWD</w>, "/etc/hosts", O_RDONLY) = 3</etc/hosts>
1 openat(AT_FDCWD, 0x1234, O_RDONLY) = -1 EFAULT (Bad address)
`)
	if r.Refused != 0 || len(r.Touches) != 0 || len(r.Unparsed) != 1 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("detail: %s", r.Detail)
	}
}

// The command: exit 4 on a refused touch, JSON with the touches, and its
// refused inputs.
func TestSigninsTraceCommand(t *testing.T) {
	needsPOSIXShell(t)
	home := signinsHome(t)
	log := filepath.Join(home, "trace.log")
	writeSigninFile(t, log, signinTraceFixture, 0o644)
	var out bytes.Buffer
	err := run([]string{"signins", "trace", "--program", "demo", "--home", "/work/home", "--own", "/work/app", log, "-o", "json"}, &out)
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("want exit 4, got %v", err)
	}
	var r signinTrace
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Schema != signinsTraceSchema || r.Refused != 4 {
		t.Fatalf("json: %v %+v", err, r)
	}
	empty := filepath.Join(home, "empty.log")
	writeSigninFile(t, empty, "1 connect(3, {sa_family=AF_UNIX}, 2) = 0\n", 0o644)
	if err := run([]string{"signins", "trace", "--program", "demo", "--home", "/work/home", empty}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "holds no file call") {
		t.Fatalf("a log without file calls: %v", err)
	}
	for _, args := range [][]string{
		{"--home", "/work/home", log},
		{"--program", "a b", "--home", "/work/home", log},
		{"--program", "demo", log},
		{"--program", "demo", "--home", "relative", log},
		{"--program", "demo", "--home", "/", log},
		{"--program", "demo", "--home", "/work/home", "--own", "/work", log},
		{"--program", "demo", "--home", "/work/home", "--own", "/", log},
		{"--program", "demo", "--home", "/work/home"},
		{"--program", "demo", "--home", "/work/home", log, log},
		{"--program", "demo", "--home", "/work/home", "--bogus", log},
		{"--program", "demo", "--home", "/work/home", filepath.Join(home, "missing.log")},
		{"--program"},
	} {
		err := run(append([]string{"signins", "trace"}, args...), &bytes.Buffer{})
		if cli.ExitCode(err) != 2 {
			t.Errorf("%v: want a usage error, got %v", args, err)
		}
	}
}

// Decoys: one fake file per entry under a throwaway HOME, never the
// account's own HOME, never over a file that holds anything else, and
// running twice is the same.
func TestSigninsDecoys(t *testing.T) {
	needsPOSIXShell(t)
	home := signinsHome(t)
	fake := filepath.Join(home, "fake")
	var out bytes.Buffer
	if err := run([]string{"signins", "decoys", fake, "-y", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r signinDecoys
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	l, _ := signinsList()
	if len(r.Files) != len(l.Files) {
		t.Fatalf("want %d decoys, got %v", len(l.Files), r.Files)
	}
	for _, p := range []string{".ssh/id_ed25519", ".codex/auth.json", ".claude.json", ".config/gcloud/application_default_credentials.json"} {
		b, err := os.ReadFile(filepath.Join(fake, p))
		if err != nil || string(b) != signinDecoyText {
			t.Errorf("%s: %v %q", p, err, b)
		}
		if info, err := os.Stat(filepath.Join(fake, p)); err == nil && info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", p, info.Mode())
		}
	}
	if err := run([]string{"signins", "decoys", fake, "-y"}, &bytes.Buffer{}); err != nil {
		t.Fatalf("a second run: %v", err)
	}
	writeSigninFile(t, filepath.Join(fake, ".netrc"), "machine x login y\n", 0o600)
	if err := run([]string{"signins", "decoys", fake, "-y"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no decoy") {
		t.Fatalf("over a real file: %v", err)
	}
	for _, args := range [][]string{{home, "-y"}, {"/", "-y"}, {}, {fake, fake, "-y"}} {
		if err := run(append([]string{"signins", "decoys"}, args...), &bytes.Buffer{}); cli.ExitCode(err) != 2 {
			t.Errorf("%v: want a usage error, got %v", args, err)
		}
	}
	other := filepath.Join(home, "other")
	if err := run([]string{"signins", "decoys", other}, &bytes.Buffer{}); cli.ExitCode(err) != 3 {
		t.Fatalf("without -y: want exit 3, got %v", err)
	}
	if _, err := os.Stat(other); err == nil {
		t.Fatal("without -y something was written")
	}
}

// A folder entry needs a decoy in it; a file entry takes none.
func TestSigninsDecoyKey(t *testing.T) {
	for _, bad := range []string{
		"[[file]]\nid = \"a\"\npath = \"~/.a/\"\ntokens = [\".a\"]\nwhy = \"x\"\n",
		"[[file]]\nid = \"a\"\npath = \"~/.a/\"\ndecoy = \"~/.b/k\"\ntokens = [\".a\"]\nwhy = \"x\"\n",
		"[[file]]\nid = \"a\"\npath = \"~/.a/\"\ndecoy = \"~/.a/../k\"\ntokens = [\".a\"]\nwhy = \"x\"\n",
		"[[file]]\nid = \"a\"\npath = \"~/.a\"\ndecoy = \"~/.a\"\ntokens = [\".a\"]\nwhy = \"x\"\n",
		"[[file]]\nid = \"a\"\npath = \"/etc/a\"\ntokens = [\".a\"]\nwhy = \"x\"\n",
	} {
		if _, err := parseSignins(bad); err == nil {
			t.Errorf("parsed: %s", bad)
		}
	}
}
