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

// signinsHome gives the test its own HOME, so nothing reads the real one.
func signinsHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	return home
}

func writeSigninFile(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

// The built-in list parses, and holds the files the postmortem named.
func TestSigninsBuiltInList(t *testing.T) {
	l, err := signinsList()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, f := range l.Files {
		have[f.Path] = true
	}
	for _, p := range []string{"~/.claude.json", "~/.claude/.credentials.json", "~/.codex/auth.json", "~/.config/gh/hosts.yml", "~/.ssh/"} {
		if !have[p] {
			t.Errorf("the list lacks %s", p)
		}
	}
}

func signinsTestList(t *testing.T, allow string) signinList {
	t.Helper()
	l, err := parseSignins(signinsText + allow)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// A bundle that joins the path itself is a refused hit.
func TestSigninsScanHit(t *testing.T) {
	home := signinsHome(t)
	dir := filepath.Join(home, "stage")
	writeSigninFile(t, filepath.Join(dir, "dist", "server.mjs"), `const p = path.join(os.homedir(), ".codex", "auth.json"); readFile(p)`, 0o644)
	writeSigninFile(t, filepath.Join(dir, "README.md"), `see ~/.claude.json`, 0o644)
	r, err := scanSignins(signinsTestList(t, ""), "demo", []string{dir}, nil, signinOwner{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Refused != 1 || len(r.Hits) != 1 {
		t.Fatalf("want one refused hit (the README is no built file), got %+v", r.Hits)
	}
	h := r.Hits[0]
	if h.Signin != "codex-auth" || h.Path != "~/.codex/auth.json" || !strings.Contains(h.Matched, `.codex", "auth.json`) || h.Allowed {
		t.Fatalf("hit: %+v", h)
	}
	text := textSigninScan(r)
	if !strings.Contains(text, "refused: "+filepath.Join(dir, "dist", "server.mjs")+" names ~/.codex/auth.json (codex-auth)") {
		t.Fatalf("message: %s", text)
	}
}

// The same file, allowed for this program by name, passes; for another
// program it is still refused.
func TestSigninsScanAllowed(t *testing.T) {
	home := signinsHome(t)
	dir := filepath.Join(home, "stage")
	writeSigninFile(t, filepath.Join(dir, "bin", "tool"), "\x7fELF\x00\x00~/.claude.json\x00", 0o755)
	l := signinsTestList(t, "\n[[allow]]\nprogram = \"demo\"\nfile = \"claude-json\"\nwhy = \"\"\nsince = \"2026-11-25\"\n")
	r, err := scanSignins(l, "demo", []string{dir}, nil, signinOwner{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Refused != 0 || len(r.Hits) != 1 || !r.Hits[0].Allowed {
		t.Fatalf("want one allowed hit, got %+v", r)
	}
	if r, _ := scanSignins(l, "other", []string{dir}, nil, signinOwner{}); r.Refused != 1 {
		t.Fatalf("another program is not allowed: %+v", r.Hits)
	}
}

// Names that only contain a token, or tokens far apart, are no hit.
func TestSigninsScanNoHit(t *testing.T) {
	home := signinsHome(t)
	dir := filepath.Join(home, "stage")
	far := `".codex"` + strings.Repeat(" ", 2000) + `"auth.json"`
	writeSigninFile(t, filepath.Join(dir, "a.js"), `x.sshd; my.claude.jsonx; `+far+`; "credentials.json"`, 0o644)
	r, err := scanSignins(signinsTestList(t, ""), "demo", []string{dir}, nil, signinOwner{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Hits) != 0 || r.FilesRead != 1 {
		t.Fatalf("want no hit in one file read, got %+v", r)
	}
}

// A name at the end of a sentence, or before filler dots, is still whole.
func TestSigninsWholeBeforeDot(t *testing.T) {
	for _, s := range []string{"reads ~/.codex/auth.json.", "~/.codex/auth.json..x"} {
		if _, ok := signinMatch([]byte(s), []string{".codex", "auth.json"}, 160); !ok {
			t.Errorf("%q: not found", s)
		}
	}
	if _, ok := signinMatch([]byte("~/.claude.json"), []string{".claude", ".credentials.json"}, 160); ok {
		t.Error(".claude in .claude.json taken for .claude")
	}
}

// A match across a chunk's seam is found.
func TestSigninsScanSeam(t *testing.T) {
	home := signinsHome(t)
	path := filepath.Join(home, "big.js")
	pad := strings.Repeat("x", signinChunk-10)
	writeSigninFile(t, path, pad+` ".codex", "auth.json"`, 0o644)
	r, err := scanSignins(signinsTestList(t, ""), "demo", []string{path}, nil, signinOwner{})
	if err != nil || r.Refused != 1 {
		t.Fatalf("seam: %v %+v", err, r.Hits)
	}
}

// Odd inputs are refused before anything is read.
func TestSigninsScanRefusedInputs(t *testing.T) {
	needsPOSIXShell(t)
	home := signinsHome(t)
	dir := filepath.Join(home, "stage")
	writeSigninFile(t, filepath.Join(dir, "a.js"), "", 0o644)
	link := filepath.Join(home, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{dir},                                   // no program
		{"--program", "../x", dir},              // not a plain name
		{"--program", "demo"},                   // no path
		{"--program", "demo", dir + "\n/etc"},   // a control character
		{"--program", "demo", home + "/absent"}, // not there
		{"--program", "demo", link},             // a symbolic link
		{"--program", "demo", "--follow", dir},  // an option it has not
	} {
		_, _, _, err := signinsScanArgs(args)
		var usage cli.UsageError
		if !errors.As(err, &usage) {
			t.Errorf("%q: want a usage error, got %v", args, err)
		}
	}
	if _, _, paths, err := signinsScanArgs([]string{"--program=demo", dir}); err != nil || paths[0] != dir {
		t.Fatalf("a good one: %v %v", paths, err)
	}
}

// The command: exit 4 (cli.ErrFound) after its whole JSON answer on a refused
// hit, and a list that names a missing file id is refused.
func TestSigninsCommand(t *testing.T) {
	home := signinsHome(t)
	dir := filepath.Join(home, "stage")
	writeSigninFile(t, filepath.Join(dir, "x.json"), `{"p":"~/.config/gh/hosts.yml"}`, 0o644)
	var out bytes.Buffer
	err := runSignins(cli.Options{JSON: true, Rest: []string{"scan", "--program", "demo", dir}}, &out)
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("want cli.ErrFound, got %v", err)
	}
	var r signinScan
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Schema != signinsScanSchema || r.Refused != 1 || r.Hits[0].Signin != "gh-hosts" {
		t.Fatalf("answer: %v %s", err, out.String())
	}
	out.Reset()
	if err := runSignins(cli.Options{JSON: true}, &out); err != nil || !strings.Contains(out.String(), `"codex-auth"`) {
		t.Fatalf("list: %v %s", err, out.String())
	}
	if _, err := parseSignins(signinsText + "\n[[allow]]\nprogram = \"demo\"\nfile = \"nothing\"\nwhy = \"\"\nsince = \"2026-11-25\"\n"); err == nil {
		t.Fatal("an [[allow]] of a file the list lacks parsed")
	}
}

// signinsUnitStage is a stage naming Claude Code's ~/.claude.json and
// Codex's ~/.codex/auth.json, and a unit file beside it.
func signinsUnitStage(t *testing.T, unit string) (dir, unitPath string) {
	t.Helper()
	home := signinsHome(t)
	dir = filepath.Join(home, "stage")
	writeSigninFile(t, filepath.Join(dir, "dist", "a.mjs"), `read("~/.claude.json"); read("~/.codex/auth.json")`, 0o644)
	unitPath = filepath.Join(home, "units", "demo.service")
	writeSigninFile(t, unitPath, unit, 0o644)
	return dir, unitPath
}

// signinsAllowCodex allows codex-auth for demo for the test's length.
func signinsAllowCodex(t *testing.T) {
	t.Helper()
	allow := "\n[[allow]]\nprogram = \"demo\"\nfile = \"codex-auth\"\nwhy = \"\"\nsince = \"2026-11-25\"\n"
	if strings.HasSuffix(signinsText, allow) {
		return
	}
	saved := signinsText
	t.Cleanup(func() { signinsText = saved })
	signinsText += allow
}

// runSigninsUnit runs the command with --unit and reads its JSON answer.
func runSigninsUnit(t *testing.T, dir, unitPath string) (signinScan, error) {
	t.Helper()
	signinsAllowCodex(t)
	var out bytes.Buffer
	err := runSignins(cli.Options{JSON: true, Rest: []string{"scan", "--program", "demo", "--unit", unitPath, dir}}, &out)
	var r signinScan
	if out.Len() > 0 {
		if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
			t.Fatalf("answer: %v %s", jerr, out.String())
		}
	}
	return r, err
}

func signinsHitOf(r signinScan, id string) signinHit {
	for _, h := range r.Hits {
		if h.Signin == id {
			return h
		}
	}
	return signinHit{}
}

// The unit's verdict on ~/.claude.json, with codex-auth allowed throughout.
func TestSigninsUnitFence(t *testing.T) {
	needsPOSIXShell(t)
	sys := "[Unit]\nDescription=x\n[Service]\nExecStart=/opt/x/bin/x\n"
	for _, c := range []struct {
		name, unit string
		fenced     bool
		by         string
	}{
		{"own account, ProtectHome=yes", sys + "User=lmdemo\nProtectHome=yes\n", true, "User=lmdemo, ProtectHome=yes"},
		{"DynamicUser, ProtectHome=tmpfs", sys + "DynamicUser=yes\nProtectHome=tmpfs\n", true, "DynamicUser=yes, ProtectHome=tmpfs"},
		{"own account, read-only", sys + "User=lmdemo\nProtectHome=read-only\n", false, ""},
		{"no User=, no ProtectHome=", sys, false, ""},
		{"no User=, ProtectHome=yes alone", sys + "ProtectHome=yes\n", false, ""},
		{"user unit, tmpfs, bus open", sys + "ProtectHome=tmpfs\nBindPaths=%h/.local/state/demo\nPrivateUsers=yes\nInaccessiblePaths=-%t/keyring -%t/gnupg\n", false, ""},
		{"user unit, tmpfs, bus closed", sys + "ProtectHome=tmpfs\nBindPaths=%h/.local/state/demo\nPrivateUsers=yes\nInaccessiblePaths=-/run/user/%U/bus -/run/user/%U/systemd -%t/keyring -%t/gnupg\n", true, "ProtectHome=tmpfs"},
		{"user unit, closed but no PrivateUsers", sys + "ProtectHome=tmpfs\nInaccessiblePaths=-%t\n", false, ""},
		{"user unit, a bind of the home", sys + "ProtectHome=tmpfs\nPrivateUsers=yes\nInaccessiblePaths=-%t\nBindReadOnlyPaths=%h\n", false, ""},
		{"own account, + on ExecStartPre", sys + "User=lmdemo\nProtectHome=yes\nExecStartPre=+/bin/true\n", false, ""},
		{"User=root", sys + "User=root\nProtectHome=yes\n", false, ""},
		{"later ProtectHome= wins", sys + "User=lmdemo\nProtectHome=yes\nProtectHome=read-only\n", false, ""},
		{"ProtectHome= outside [Service]", "[Unit]\nProtectHome=yes\n[Service]\nUser=lmdemo\n", false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, unitPath := signinsUnitStage(t, c.unit)
			r, err := runSigninsUnit(t, dir, unitPath)
			h := signinsHitOf(r, "claude-json")
			if h.Fenced != c.fenced || (c.fenced && !strings.HasPrefix(h.FencedBy, c.by)) {
				t.Fatalf("fenced %v by %q (not: %q), want %v by %q", h.Fenced, h.FencedBy, h.NotFenced, c.fenced, c.by)
			}
			if c.fenced && (err != nil || r.Fenced != 1 || r.Refused != 0) {
				t.Fatalf("fenced: want exit 0, one fenced, none refused; got %v %+v", err, r)
			}
			if !c.fenced && (!errors.Is(err, cli.ErrFound) || r.Refused != 1 || h.NotFenced == "") {
				t.Fatalf("refused: want exit 4 with a reason; got %v %+v", err, r)
			}
			// The allowed hit stays allowed, never counted fenced.
			if a := signinsHitOf(r, "codex-auth"); !a.Allowed || a.Fenced {
				t.Fatalf("codex-auth: %+v", a)
			}
		})
	}
}

// InaccessiblePaths= naming exactly the file fences it, for an own account;
// for the person's own unit only with a read-only home, the bus closed and
// PrivateUsers=yes.
func TestSigninsUnitInaccessibleExact(t *testing.T) {
	needsPOSIXShell(t)
	home := signinsHome(t)
	file := filepath.Join(home, ".claude.json")
	sys := "[Service]\nExecStart=/opt/x/bin/x\n"
	for _, c := range []struct {
		unit   string
		fenced bool
	}{
		{sys + "User=lmdemo\nInaccessiblePaths=-" + file + "\n", true},
		{sys + "User=lmdemo\nInaccessiblePaths=-" + file + "x\n", false},
		{sys + "User=lmdemo\nInaccessiblePaths=-" + file + "\nInaccessiblePaths=\n", false},
		{sys + "InaccessiblePaths=-" + file + " -%t\nPrivateUsers=yes\n", false},
		{sys + "InaccessiblePaths=-" + file + " -%t\nPrivateUsers=yes\nProtectHome=read-only\n", true},
	} {
		o := signinOwner{uid: "1000", name: "owner", home: home}
		by, not := parseSigninUnit(c.unit, o).fence(signinTarget("~/.claude.json", o), o)
		if (by != "") != c.fenced {
			t.Errorf("%q: by %q, not %q, want fenced %v", c.unit, by, not, c.fenced)
		}
		if c.fenced && !strings.Contains(by, "InaccessiblePaths="+file) {
			t.Errorf("%q: by %q does not name the entry", c.unit, by)
		}
	}
}

// A unit file that is missing or unreadable is a usage error (exit 2).
func TestSigninsUnitMissing(t *testing.T) {
	needsPOSIXShell(t)
	dir, unitPath := signinsUnitStage(t, "[Service]\n")
	for _, p := range []string{unitPath + ".absent", filepath.Dir(unitPath)} {
		_, err := runSigninsUnit(t, dir, p)
		var usage cli.UsageError
		if !errors.As(err, &usage) {
			t.Errorf("%s: want a usage error, got %v", p, err)
		}
	}
	if os.Getuid() != 0 {
		if err := os.Chmod(unitPath, 0); err != nil {
			t.Fatal(err)
		}
		_, err := runSigninsUnit(t, dir, unitPath)
		var usage cli.UsageError
		if !errors.As(err, &usage) {
			t.Errorf("unreadable: want a usage error, got %v", err)
		}
	}
}

// The text names each fenced hit and its directives.
func TestSigninsUnitText(t *testing.T) {
	needsPOSIXShell(t)
	dir, unitPath := signinsUnitStage(t, "[Service]\nUser=lmdemo\nProtectHome=yes\n")
	signinsAllowCodex(t)
	var out bytes.Buffer
	if err := runSignins(cli.Options{Rest: []string{"scan", "--program", "demo", "--unit=" + unitPath, dir}}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fenced: " + filepath.Join(dir, "dist", "a.mjs") + " names ~/.claude.json (claude-json); " + unitPath + " makes it unreachable: User=lmdemo, ProtectHome=yes", "allowed: "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %q in:\n%s", want, out.String())
		}
	}
}
