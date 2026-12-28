package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/testhome"
)

// No test reads the person's home (the owner's words beside lmice.toml):
// the tests get one of their own (testhome.Throwaway), as main's TestMain
// gives its tests.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lmice-owner-words-test-")
	if err != nil {
		panic(err)
	}
	testhome.Throwaway(dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestAWordCountsOnlyWhereItStandsAsAWord(t *testing.T) {
	for _, c := range []struct {
		word, text string
		lines      int
	}{
		{"box", "the box; ssh box.example.ts.net", 1},
		{"box", "boxing mailbox inbox", 0},
		{"backup", "backupHost := fakeBackup()", 1},
		{"backup", "BACKUP\nbackup_x\n-d backup", 3},
		{"ann", "Ann's words\nplanned annual ANNOUNCE", 1},
		{"/home/tester", "HOME=/home/tester/x", 1},
		{"192.0.2.10", "192.0.2.100 or 1192.0.2.10", 0},
		{"192.0.2.10", "at 192.0.2.10:22", 1},
		{"acme corp", "Acme Corp and ACME CORP\nacme corpus", 1},
		{"zürich", "zürich-wsl\nzürichx", 1},
		{"box", `printf 'a\nbox b\tbox\rbox'`, 1},
		{"box", `"\nboxing" and anbox`, 0},
	} {
		if got := len(namingLines(c.text, asciiLower(c.text), asciiLower(c.word))); got != c.lines {
			t.Errorf("%q in %q: %d lines, want %d", c.word, c.text, got, c.lines)
		}
	}
}

func TestTheWordsFileIsReadStrictly(t *testing.T) {
	entries, err := parseWords("# devices\nserver1 = 12\n\n  Acme Corp =  \nlaptop1\n")
	if err != nil || len(entries) != 3 || entries[0] != (entry{"server1", 12, 1}) || entries[1] != (entry{"Acme Corp", -1, 3}) || entries[2] != (entry{"laptop1", -1, 4}) {
		t.Fatalf("%+v %v", entries, err)
	}
	for text, says := range map[string]string{
		"= 3\n":            "a word",
		"a = -1\n":         "not a count",
		"a = x\n":          "not a count",
		"backup\nBackup\n": "on line 1 already",
	} {
		if _, err := parseWords(text); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// A checkout of its own (git, no commit needed: ls-files reads the index)
// and a words file of its own: nothing of this machine is read.
func checkout(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	setTestHome(t, t.TempDir())
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := func(args ...string) {
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	for path, text := range files {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "-A")
	return root
}

func runWords(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut strings.Builder
	code := run(args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestACountOnlyGoesDown(t *testing.T) {
	root := checkout(t, map[string]string{
		"lmicego/a.go":       "// server1\nx := \"server1\" // server1 twice on a line\n",
		"micedale/b.go":      "mac1\n",
		"docs/fleet.md":      "server1 and acme: docs are not product\n",
		"lmicego/blob.bin":   "server1\x00acme",
		"elsewhere/notes.md": "server1\n",
	})
	fleet := t.TempDir()
	t.Setenv("LMICE_FLEET", fleet)
	words := filepath.Join(fleet, "owner-words.txt")

	// No list: it says where it belongs, and fails.
	if code, out := runWords(t, root); code != 1 || !strings.Contains(out, "no owner words at "+words) {
		t.Fatalf("%d %s", code, out)
	}
	if err := os.WriteFile(words, []byte("# the owner's words\nserver1 = 2\nacme = 0\nmac1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A word without a count fails the check until it is recorded.
	if code, out := runWords(t, root); code != 4 || !strings.Contains(out, "NO COUNT: mac1") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := runWords(t, "--record", root); code != 0 || !strings.Contains(out, "0 lowered, 1 new") {
		t.Fatalf("%d %s", code, out)
	}
	if raw, _ := os.ReadFile(words); string(raw) != "# the owner's words\nserver1 = 2\nacme = 0\nmac1 = 1\n" {
		t.Fatalf("%q", raw)
	}
	if baks, _ := filepath.Glob(words + ".bak-*"); len(baks) != 1 {
		t.Fatalf("the file before was not kept: %v", baks)
	}
	if code, out := runWords(t, root); code != 0 || !strings.Contains(out, "No count rose") {
		t.Fatalf("%d %s", code, out)
	}

	// The product gains a company's name: the check fails and names it,
	// and --record will not raise the count.
	if err := os.WriteFile(filepath.Join(root, "micedale/b.go"), []byte("mac1\nAcme's stack\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(words)
	for _, args := range [][]string{{root}, {"--record", root}} {
		if code, out := runWords(t, args...); code != 4 || !strings.Contains(out, "ROSE: acme 1 lines, recorded 0") {
			t.Fatalf("%v: %d %s", args, code, out)
		}
	}
	if after, _ := os.ReadFile(words); string(after) != string(before) {
		t.Fatalf("a risen count was written: %s", after)
	}
	if code, out := runWords(t, "--show", "ACME", root); code != 0 || out != "micedale/b.go:2: Acme's stack\n" {
		t.Fatalf("%d %q", code, out)
	}

	// Taken out, and a line of server1 too: it passes, and --record
	// keeps the lower count.
	if err := os.WriteFile(filepath.Join(root, "micedale/b.go"), []byte("mac1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lmicego/a.go"), []byte("x := 1\n// server1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runWords(t, root); code != 0 || !strings.Contains(out, "Lower than recorded: server1") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := runWords(t, "--record", root); code != 0 || !strings.Contains(out, "1 lowered, 0 new") {
		t.Fatalf("%d %s", code, out)
	}
	if raw, _ := os.ReadFile(words); !strings.Contains(string(raw), "server1 = 1\n") {
		t.Fatalf("%s", raw)
	}

	// A new file counts before it is added to git; one git ignores does not.
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("lmicego/out/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "lmicego/out"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lmicego/out/build.txt"), []byte("acme\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runWords(t, root); code != 0 {
		t.Fatalf("an ignored file was counted: %d %s", code, out)
	}
	if err := os.WriteFile(filepath.Join(root, "micedale/new.go"), []byte("// acme\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runWords(t, root); code != 4 || !strings.Contains(out, "ROSE: acme 1 lines, recorded 0") {
		t.Fatalf("a new file was not counted: %d %s", code, out)
	}
}

func TestABinaryIsReadForItsText(t *testing.T) {
	if got := printableRuns([]byte("ab\x00server1\x01\x02 x \tz\xffacme")); got != "server1\n x \tz\nacme\n" {
		t.Fatalf("%q", got)
	}
}

// What goes public, as it leaves: a folder (its .git and links not), a
// binary's text, a release archive's entries; every word at none.
func TestWhatGoesPublicNamesNone(t *testing.T) {
	setTestHome(t, t.TempDir())
	export := t.TempDir()
	write := func(path, text string) {
		full := filepath.Join(export, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", "lmice for everyone\n")
	write("docs/how.md", "ssh server1 for a start\n")
	write(".git/config", "server1 acme\n")
	write("bin/tool", "\x7fELF\x00\x01go\x00# a comment from server1's scripts\x00")
	// Windows lets an account make a symbolic link only with Developer
	// Mode or as an administrator: without it the rest is checked, the
	// link on Linux.
	if err := os.Symlink("/etc/hostname", filepath.Join(export, "link")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	var tgz bytes.Buffer
	zw := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(zw)
	for name, text := range map[string]string{"./bin/lmice": "Acme Corp\x00built", "./share/a.toml": "x = 1\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(text)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "lmice-1-linux-x86_64.tar.gz")
	if err := os.WriteFile(archive, tgz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	words := filepath.Join(t.TempDir(), "owner-words.txt")
	// The counts recorded for the private checkout do not apply here.
	if err := os.WriteFile(words, []byte("server1 = 40\nacme corp = 3\nmac1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := runWords(t, "--public", "--words", words, export, archive)
	if code != 4 || !strings.Contains(out, "in 5 file(s) to publish") || !strings.Contains(out, "NAMED: server1, acme corp.") {
		t.Fatalf("%d %s", code, out)
	}
	for _, says := range []string{"server1                       2  " + filepath.Join(export, "bin/tool") + ", " + filepath.Join(export, "docs/how.md") + "\n", "acme corp                     1  lmice-1-linux-x86_64.tar.gz:bin/lmice\n"} {
		if !strings.Contains(out, says) {
			t.Errorf("no %q in\n%s", says, out)
		}
	}
	if strings.Contains(out, ".git") || strings.Contains(out, "mac1  ") {
		t.Errorf(".git read, or an unnamed word listed:\n%s", out)
	}
	if code, out := runWords(t, "--public", "--show", "ACME CORP", "--words", words, archive); code != 0 || out != "lmice-1-linux-x86_64.tar.gz:bin/lmice:1: Acme Corp\n" {
		t.Fatalf("%d %q", code, out)
	}

	// Taken out: none named.
	write("docs/how.md", "ssh HOST for a start\n")
	write("bin/tool", "\x7fELF\x00\x01go\x00")
	if code, out := runWords(t, "--public", "--words", words, export); code != 0 || !strings.Contains(out, "None: nothing here names the owner.") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := runWords(t, "--public", "--words", words, filepath.Join(export, "missing")); code != 1 || !strings.Contains(out, "missing") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestUsageAndADefaultOutsideTheFleetFolder(t *testing.T) {
	for _, args := range [][]string{{"a", "b"}, {"--public"}, {"--public", "--record", "a"}} {
		if code, _ := runWords(t, args...); code != 2 {
			t.Fatalf("%v: %d", args, code)
		}
	}
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("XDG_STATE_HOME", "")
	// Neither lmice.toml nor counts: the fleet folder's file, where the
	// words go on a machine with none.
	file := filepath.Join(home, ".config", "linuxmice", "fleet", "owner-words.txt")
	if path, err := defaultWordsPath(); err != nil || path != file {
		t.Fatalf("with nothing: %s %v", path, err)
	}
	// lmice.toml and no owner-words.txt: the counts are lmice's state.
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "lmice.toml"), []byte("[private]\nwords = []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(home, ".local", "state", "linuxmice", "owner-words-counts.txt")
	if path, err := defaultWordsPath(); err != nil || path != state {
		t.Fatalf("with lmice.toml: %s %v", path, err)
	}
	// While owner-words.txt is in the fleet folder, it is the one.
	if err := os.WriteFile(file, []byte("Word = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if path, err := defaultWordsPath(); err != nil || path != file {
		t.Fatalf("with the file: %s %v", path, err)
	}
}

func TestPublicSkipsACacheFolder(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "target"), 0o755)
	os.WriteFile(filepath.Join(root, "target", "CACHEDIR.TAG"), []byte("Signature: 8a477f597d28d172789f06886806bc55\n"), 0o644)
	os.WriteFile(filepath.Join(root, "target", "built.txt"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "kept.txt"), []byte("x"), 0o644)
	files, err := publicFiles([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || !strings.HasSuffix(files[0].path, "kept.txt") {
		t.Fatalf("want only kept.txt, got %v", files)
	}
}

// setTestHome points HOME and USERPROFILE (which os.UserHomeDir reads on
// Windows) at dir, so no test reaches the person's own fleet folder there.
func setTestHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// The words come from lmice.toml's [private] words and owner-words.txt
// together: what goes public naming a word of either is refused, and
// --record gives lmice.toml's words their counts in the file.
func TestWordsOfLmiceTomlAndTheFileAreBothRefused(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", "")
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	if err := os.MkdirAll(fleet, 0o700); err != nil {
		t.Fatal(err)
	}
	lmiceToml := filepath.Join(home, ".config", "linuxmice", "lmice.toml")
	if err := os.WriteFile(lmiceToml, []byte("[private]\nwords = [\n  # the employer\n  \"Acme Corp\",\n  \"server1\",\n]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	export := t.TempDir()
	for name, text := range map[string]string{"a.txt": "made by Acme Corp\n", "b.txt": "runs on mac1\n", "c.txt": "nothing\n"} {
		if err := os.WriteFile(filepath.Join(export, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// lmice.toml alone.
	if code, out := runWords(t, "--public", export); code != 4 || !strings.Contains(out, "NAMED: Acme Corp.") || !strings.Contains(out, lmiceToml) {
		t.Fatalf("%d %s", code, out)
	}
	// And the file: a word only the file holds is refused as well.
	words := filepath.Join(fleet, "owner-words.txt")
	if err := os.WriteFile(words, []byte("# mine\nmac1 = 0\nserver1 = 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runWords(t, "--public", export)
	if code != 4 || !strings.Contains(out, "NAMED: ") || !strings.Contains(out, "Acme Corp") || !strings.Contains(out, "mac1") {
		t.Fatalf("%d %s", code, out)
	}
	if !strings.Contains(out, "3 word(s)") {
		t.Fatalf("a word counted twice or lost: %s", out)
	}
	// --record: Acme Corp, lmice.toml's alone, gets its line in the file.
	root := checkout(t, map[string]string{"lmicego/a.go": "// nothing of anyone's\n"})
	setTestHome(t, home) // checkout gave a home of its own
	if code, out := runWords(t, "--record", root); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	if raw, _ := os.ReadFile(words); string(raw) != "# mine\nmac1 = 0\nserver1 = 0\nAcme Corp = 0\n" {
		t.Fatalf("%q", raw)
	}
	if code, out := runWords(t, root); code != 0 || !strings.Contains(out, "No count rose") {
		t.Fatalf("%d %s", code, out)
	}
}

// lmice.toml's [private] words without owner-words.txt (the one settings
// file, 2026-11-30): --record writes the counts into lmice's state folder,
// the check reads them there, and a count still only goes down.
func TestTheCountsAreStateWithoutTheFile(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("XDG_STATE_HOME", "")
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "lmice.toml"), []byte("[private]\nwords = [\"Acme Corp\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := checkout(t, map[string]string{"lmicego/a.go": "// made by Acme Corp\n"})
	setTestHome(t, home) // checkout gave a home of its own
	if code, out := runWords(t, "--record", root); code != 0 {
		t.Fatalf("record: %d %s", code, out)
	}
	counts := filepath.Join(home, ".local", "state", "linuxmice", "owner-words-counts.txt")
	if raw, err := os.ReadFile(counts); err != nil || strings.TrimSpace(string(raw)) != "Acme Corp = 1" {
		t.Fatalf("the counts: %q %v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "linuxmice", "fleet", "owner-words.txt")); err == nil {
		t.Fatal("owner-words.txt was made again")
	}
	if code, out := runWords(t, root); code != 0 || !strings.Contains(out, "No count rose") {
		t.Fatalf("check: %d %s", code, out)
	}
	if err := os.WriteFile(filepath.Join(root, "lmicego", "b.go"), []byte("// Acme Corp again\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", root, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}
	if code, out := runWords(t, root); code != 4 || !strings.Contains(out, "ROSE") {
		t.Fatalf("a count that rose: %d %s", code, out)
	}
}

// An except phrase hides the word only inside that exact phrase, in any case;
// the word anywhere else on the same line or another still counts.
func TestAnExceptPhraseHidesTheWordOnlyThere(t *testing.T) {
	old := excepts
	t.Cleanup(func() { excepts = old })
	excepts = []string{"install.box"}
	for _, c := range []struct {
		text  string
		lines int
	}{
		{"copy install.box to the stick", 0},
		{"INSTALL.BOX and Install.Box", 0},
		{"install.box, then ask Box", 1},
		{"the box\ninstall.box", 1},
		{"reinstall.box", 0},
		{"install.boxes", 0},
		{"box.install", 1},
	} {
		if got := len(namingLines(c.text, asciiLower(c.text), "box")); got != c.lines {
			t.Errorf("%q: %d lines, want %d", c.text, got, c.lines)
		}
	}
}

// lmice.toml's [private] except: what goes public holding the phrase passes,
// the word alone is still refused.
func TestLmiceTomlExceptLetsThePhrasePass(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", "")
	old := excepts
	t.Cleanup(func() { excepts = old })
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice", "fleet"), 0o700); err != nil {
		t.Fatal(err)
	}
	settings := "[private]\nwords = [\"Box\"]\n# a file name, not the word\nexcept = [\"install.box\"]\n"
	if err := os.WriteFile(filepath.Join(home, ".config", "linuxmice", "lmice.toml"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	export := t.TempDir()
	if err := os.WriteFile(filepath.Join(export, "a.md"), []byte("The `install.box` is over 4 GB.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runWords(t, "--public", export); code != 0 {
		t.Fatalf("the phrase alone: %d %s", code, out)
	}
	if err := os.WriteFile(filepath.Join(export, "b.md"), []byte("ask Box first\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runWords(t, "--public", export); code != 4 || !strings.Contains(out, "Box") {
		t.Fatalf("the word alone: %d %s", code, out)
	}
}
