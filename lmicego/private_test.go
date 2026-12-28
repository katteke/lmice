package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/vault"
)

const privateTestPass = "correct horse battery staple"

// privateTestStore is a home of its own with a store made by init, a
// person at the terminal typing privateTestPass, and the RAM folder and
// its timer stood in for by a temporary folder and a note.
type privateTestStore struct {
	home, ram string
	scheduled []string
	cancelled []string
}

func newPrivateTestStore(t *testing.T) *privateTestStore {
	t.Helper()
	s := &privateTestStore{home: t.TempDir()}
	setTestHome(t, s.home)
	s.ram = filepath.Join(t.TempDir(), "lmice-private")
	logN, ask, person := privateScryptLogN, privateAskPassphrase, vault.Person
	find, mk, rel, sched, cancel := privateRAMFind, privateRAMMake, privateRAMRelease, privateScheduleClose, privateCancelClose
	t.Cleanup(func() {
		privateScryptLogN, privateAskPassphrase, vault.Person = logN, ask, person
		privateRAMFind, privateRAMMake, privateRAMRelease, privateScheduleClose, privateCancelClose = find, mk, rel, sched, cancel
	})
	privateScryptLogN = 10
	privateAskPassphrase = func(string) (string, error) { return privateTestPass, nil }
	vault.Person = func() bool { return true }
	privateRAMFind = func() (string, bool) { return s.ram, fileops.IsDir(s.ram) }
	privateRAMMake = func(int64) (string, string, error) { return s.ram, "", os.Mkdir(s.ram, 0o700) }
	privateRAMRelease = func(folder, _ string) error { return os.RemoveAll(folder) }
	privateScheduleClose = func(d time.Duration) (string, error) {
		s.scheduled = append(s.scheduled, d.String())
		return "test:1", nil
	}
	privateCancelClose = func(h string) { s.cancelled = append(s.cancelled, h) }
	return s
}

func (s *privateTestStore) init(t *testing.T) {
	t.Helper()
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"init"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
}

// identity opens the store's key as a test, with the passphrase.
func (s *privateTestStore) identity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	sealed, err := os.ReadFile(privateIdentityPath())
	if err != nil {
		t.Fatal(err)
	}
	id, err := privateUnseal(sealed, privateTestPass)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// contents is an item's tar, opened with the test's identity: name ->
// contents (folders "/").
func (s *privateTestStore) contents(t *testing.T, name string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := privateDecryptItem(name, s.identity(t), func(h *tar.Header, r io.Reader) error {
		b, err := io.ReadAll(r)
		if h.Typeflag == tar.TypeDir {
			b = []byte("/")
		}
		got[strings.TrimSuffix(h.Name, "/")] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func writeTree(t *testing.T, files map[string]string) {
	t.Helper()
	for p, body := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

// asAgent: an agent's shell, no person at a terminal.
func asAgent(t *testing.T) {
	t.Helper()
	person := vault.Person
	t.Cleanup(func() { vault.Person = person })
	vault.Person = func() bool { return false }
}

// init is the owner's: an agent is refused, and so is a run with no
// terminal (the real check, with an agent's mark taken away), and nothing
// is written either way. With a person it makes the two files, the key
// never in plain text on disk, and a second init is refused.
func TestPrivateInitIsTheOwnersAtATerminal(t *testing.T) {
	s := newPrivateTestStore(t)
	asAgent(t)
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"init"}}, io.Discard); err == nil || !strings.Contains(err.Error(), "owner's") {
		t.Errorf("an agent's init: %v", err)
	}
	vault.Person = func() bool { return cli.AgentShell() == "" && cli.Terminal(os.Stdin) }
	for _, e := range cli.AgentEnv {
		if v, ok := os.LookupEnv(e.Name); ok {
			t.Setenv(e.Name, v)
			os.Unsetenv(e.Name)
		}
	}
	devnull, _ := os.Open(os.DevNull)
	stdin := os.Stdin
	os.Stdin = devnull
	err := runPrivate(cli.Options{Yes: true, Rest: []string{"init"}}, io.Discard)
	os.Stdin = stdin
	devnull.Close()
	if err == nil || !strings.Contains(err.Error(), "without a terminal") {
		t.Errorf("init without a terminal: %v", err)
	}
	t.Setenv("CLAUDECODE", "1")
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"init"}}, io.Discard); err == nil || !strings.Contains(err.Error(), "Claude Code") {
		t.Errorf("init in an agent's shell: %v", err)
	}
	if vault.Exists(privateDir()) {
		t.Fatal("a refused init wrote the store")
	}
	vault.Person = func() bool { return true }
	s.init(t)
	sealed, _ := os.ReadFile(privateIdentityPath())
	if bytes.Contains(sealed, []byte("AGE-SECRET-KEY")) || !bytes.HasPrefix(sealed, []byte("age-encryption.org/v1\n-> scrypt ")) {
		t.Errorf("identity.age is not sealed with the passphrase: %.60q", sealed)
	}
	rec, _ := os.ReadFile(privateRecipientsPath())
	if got := strings.TrimSpace(string(rec)); got != s.identity(t).Recipient().String() || !strings.HasPrefix(got, "age1pq1") {
		t.Errorf("recipients.txt %q is not the key's post-quantum public half", got)
	}
	if info, _ := os.Stat(privateDir()); runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Errorf("store mode %v", info.Mode().Perm())
	}
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"init"}}, io.Discard); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("a second init: %v", err)
	}
	privateAskPassphrase = func(string) (string, error) { return "short", nil }
	os.RemoveAll(privateDir())
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"init"}}, io.Discard); err == nil || vault.Exists(privateIdentityPath()) {
		t.Errorf("a short passphrase made a store: %v", err)
	}
}

// An agent adds a file and a folder: each item opens with the owner's key
// as the same bytes, the originals are moved aside, a second add of the
// same name gets its own item, and nothing printed names a file inside.
func TestPrivateAddAsAnAgent(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	asAgent(t)
	work := filepath.Join(s.home, "notes")
	file := filepath.Join(work, "plans.md")
	folder := filepath.Join(work, "letters")
	writeTree(t, map[string]string{
		file: "day one: the museum\n",
		filepath.Join(folder, "inner-secret.txt"): "dear someone\n",
		filepath.Join(folder, "sub", "deep.txt"):  strings.Repeat("x", 200000),
	})
	if err := os.Symlink("inner-secret.txt", filepath.Join(folder, "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("Windows makes no symbolic link without a privilege: " + err.Error())
		}
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", file, folder}}, &out); err != nil {
		t.Fatal(err)
	}
	var js bytes.Buffer
	writeTree(t, map[string]string{file: "day two\n"})
	if err := runPrivate(cli.Options{Yes: true, JSON: true, Rest: []string{"add", file}}, &js); err != nil {
		t.Fatal(err)
	}
	for _, printed := range []string{out.String(), js.String()} {
		for _, inner := range []string{"inner-secret", "deep.txt", "museum", "dear someone"} {
			if strings.Contains(printed, inner) {
				t.Errorf("add printed %q:\n%s", inner, printed)
			}
		}
	}
	day := time.Now().Format("2006-01-02")
	first, second, dir := "plans.md-"+day, "plans.md-"+day+"-2", "letters-"+day
	if !strings.Contains(out.String(), first) || !strings.Contains(out.String(), dir) || !strings.Contains(js.String(), second) {
		t.Fatalf("item names: %s %s", out.String(), js.String())
	}
	if got := s.contents(t, first); got["plans.md"] != "day one: the museum\n" || len(got) != 1 {
		t.Errorf("first item: %q", got)
	}
	if got := s.contents(t, second); got["plans.md"] != "day two\n" {
		t.Errorf("second item (never over the first): %q", got)
	}
	got := s.contents(t, dir)
	if got["letters/inner-secret.txt"] != "dear someone\n" || got["letters/sub/deep.txt"] != strings.Repeat("x", 200000) || got["letters/sub"] != "/" || got["letters/link"] != "" {
		t.Errorf("folder item: %d entries", len(got))
	}
	for _, p := range []string{file, folder} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is still in place", p)
		}
	}
	if b, err := os.ReadFile(filepath.Join(privatePlainDir(), dir, "letters", "inner-secret.txt")); err != nil || string(b) != "dear someone\n" {
		t.Errorf("the folder was not moved aside: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(privatePlainDir(), first+".from")); strings.TrimSpace(string(b)) != file {
		t.Errorf("where it was: %q", b)
	}
	// Text on standard input.
	if err := privateAddRun(cli.Options{Yes: true}, []string{"--text", "note"}, strings.NewReader("a text\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := s.contents(t, "note"); got["note.txt"] != "a text\n" {
		t.Errorf("text item: %q", got)
	}
	// Without -y and without a terminal: nothing.
	writeTree(t, map[string]string{file: "three\n"})
	if err := runPrivate(cli.Options{Rest: []string{"add", file}}, io.Discard); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Errorf("add without -y: %v", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Error("an add without approval moved the file")
	}
	// Refused: the home, the store, a link.
	for _, p := range []string{s.home, privateDir(), filepath.Join(privatePlainDir(), dir, "letters", "link")} {
		if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", p}}, io.Discard); err == nil {
			t.Errorf("add %s was taken", p)
		}
	}
}

// A cut item is caught before the original moves.
func TestPrivateCheckItemCatchesACutFile(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	rec, _ := privateRecipient()
	body := []byte(strings.Repeat("y", 70000))
	name, err := privateSealItem(rec, "x", func(tw *tar.Writer) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "x", Mode: 0o600, Size: int64(len(body))})
	}, body)
	if err != nil {
		t.Fatal(err)
	}
	p := privateItemPath(name)
	info, _ := os.Stat(p)
	tarSize := int64(512 + 70144 + 1024)
	if err := privateCheckItem(p, tarSize); err != nil {
		t.Fatalf("a whole item: %v", err)
	}
	os.Truncate(p, info.Size()-1)
	if err := privateCheckItem(p, tarSize); err == nil {
		t.Error("a cut item passed")
	}
	os.WriteFile(p, []byte("not age"), 0o600)
	if err := privateCheckItem(p, tarSize); err == nil {
		t.Error("a file that is not age passed")
	}
}

// verify is the owner's, removes only the plain copies that match, and
// keeps one that differs.
func TestPrivateVerifyRemovesOnlyWhatMatches(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	a, b := filepath.Join(s.home, "a.txt"), filepath.Join(s.home, "b")
	writeTree(t, map[string]string{a: "alpha\n", filepath.Join(b, "one"): "1\n"})
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", a, "--name", "alpha"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", b, "--name", "beta"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	writeTree(t, map[string]string{filepath.Join(privatePlainDir(), "beta", "b", "one"): "changed\n"})
	asAgent(t)
	if err := runPrivate(cli.Options{Rest: []string{"verify"}}, io.Discard); err == nil || !strings.Contains(err.Error(), "owner's") {
		t.Errorf("an agent's verify: %v", err)
	}
	vault.Person = func() bool { return true }
	var out bytes.Buffer
	if err := runPrivate(cli.Options{DryRun: true, Rest: []string{"verify"}}, &out); err == nil || !strings.Contains(out.String(), "Matching originals: 1. Preview only, nothing removed.") {
		t.Fatalf("preview must report a match and the changed copy: %v %s", err, out.String())
	}
	if data, err := os.ReadFile(filepath.Join(privatePlainDir(), "alpha", "a.txt")); err != nil || string(data) != "alpha\n" {
		t.Fatalf("preview changed a matching original: %v", err)
	}
	out.Reset()
	err := runPrivate(cli.Options{Rest: []string{"verify"}}, &out)
	if err == nil {
		t.Error("verify with a copy that differs said nothing")
	}
	if vault.Exists(filepath.Join(privatePlainDir(), "alpha")) || vault.Exists(filepath.Join(privatePlainDir(), "alpha.from")) {
		t.Error("the matching copy stayed")
	}
	if !vault.Exists(filepath.Join(privatePlainDir(), "beta", "b", "one")) {
		t.Error("the copy that differs was removed")
	}
	if !strings.Contains(out.String(), "1 plain copies proven the same and removed") || !strings.Contains(out.String(), "beta: 1 entries differ") {
		t.Errorf("verify said: %s", out.String())
	}
	// A wrong passphrase opens nothing and removes nothing.
	privateAskPassphrase = func(string) (string, error) { return "wrong passphrase!", nil }
	if err := runPrivate(cli.Options{Rest: []string{"verify"}}, io.Discard); err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Errorf("a wrong passphrase: %v", err)
	}
	// recipients.txt swapped for another key is caught.
	privateAskPassphrase = func(string) (string, error) { return privateTestPass, nil }
	other, _ := age.GenerateHybridIdentity()
	os.WriteFile(privateRecipientsPath(), []byte(other.Recipient().String()+"\n"), 0o600)
	if err := runPrivate(cli.Options{Rest: []string{"verify"}}, io.Discard); err == nil || !strings.Contains(err.Error(), "not your key's public half") {
		t.Errorf("a swapped recipients.txt: %v", err)
	}
}

// open decrypts into the folder in memory and sets the close; close
// without --save asks when something changed and wipes; --save encrypts a
// changed item again and keeps the old one.
func TestPrivateOpenAndClose(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	src := filepath.Join(s.home, "docs")
	writeTree(t, map[string]string{filepath.Join(src, "a.txt"): "first\n"})
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", src, "--name", "docs"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	asAgent(t)
	if err := runPrivate(cli.Options{Rest: []string{"open"}}, io.Discard); err == nil || fileops.IsDir(s.ram) {
		t.Errorf("an agent's open: %v", err)
	}
	vault.Person = func() bool { return true }
	if err := runPrivate(cli.Options{Rest: []string{"open", "--for", "2h"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	opened := filepath.Join(s.ram, "docs", "docs", "a.txt")
	if b, err := os.ReadFile(opened); err != nil || string(b) != "first\n" {
		t.Fatalf("opened: %q %v", b, err)
	}
	if len(s.scheduled) != 1 || s.scheduled[0] != "2h0m0s" {
		t.Errorf("close set: %v", s.scheduled)
	}
	var st PrivateReport
	var js bytes.Buffer
	runPrivate(cli.Options{JSON: true}, &js)
	json.Unmarshal(js.Bytes(), &st)
	if !st.Open || st.Folder != s.ram {
		t.Errorf("status while open: %+v", st)
	}
	if err := runPrivate(cli.Options{Rest: []string{"open"}}, io.Discard); err == nil {
		t.Error("a second open while open")
	}
	// Unchanged: close wipes without asking more than -y.
	os.WriteFile(opened, []byte("second\n"), 0o640)
	if err := runPrivate(cli.Options{Rest: []string{"close"}}, io.Discard); !errors.Is(err, cli.ErrNeedsApproval) || !fileops.IsDir(s.ram) {
		t.Errorf("close with an edit, no -y: %v", err)
	}
	asAgent(t)
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"close", "--save"}}, io.Discard); err == nil {
		t.Error("an agent's close --save")
	}
	vault.Person = func() bool { return true }
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"close", "--save"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if fileops.IsDir(s.ram) {
		t.Error("close left the folder")
	}
	if len(s.cancelled) != 1 {
		t.Errorf("the timer was not stopped: %v", s.cancelled)
	}
	if got := s.contents(t, "docs"); got["docs/a.txt"] != "second\n" {
		t.Errorf("saved: %q", got)
	}
	baks, _ := filepath.Glob(privateItemPath("docs") + ".bak-*")
	if len(baks) != 1 {
		t.Errorf("old item kept: %v", baks)
	}
	// Opened again and closed with no edits: the item stays as it was.
	if err := runPrivate(cli.Options{Rest: []string{"open", "docs"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(privateItemPath("docs"))
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"close"}}, io.Discard); err != nil || fileops.IsDir(s.ram) {
		t.Fatalf("close: %v", err)
	}
	if after, _ := os.Stat(privateItemPath("docs")); !after.ModTime().Equal(before.ModTime()) {
		t.Error("a close without --save wrote the item")
	}
}

// An item whose tar names a place outside its folder opens nothing there.
func TestPrivateExtractStaysInItsFolder(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	rec, _ := privateRecipient()
	if _, err := privateSealItem(rec, "evil", func(tw *tar.Writer) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "../escaped", Mode: 0o600, Size: 1})
	}, []byte("x")); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "evil")
	if err := privateExtract("evil", s.identity(t), dest); err == nil {
		t.Error("an entry outside its folder was taken")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "escaped")); err == nil {
		t.Error("a file was written outside the folder")
	}
}

// status and list name the items, with size and date, in text and JSON.
func TestPrivateStatusCountsWithoutNames(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	writeTree(t, map[string]string{filepath.Join(privateItemsDir(), "synthetic-secret.age"): "ciphertext"})
	if err := os.MkdirAll(filepath.Join(privatePlainDir(), "synthetic-secret"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(privatePlainDir(), "orphan-original"), 0700); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, []byte("# test\n~/synthetic-secret\r\n\n/other\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_PRIVATE_PATHS", policy)
	for _, rest := range [][]string{nil, {"status"}} {
		for _, jsonOutput := range []bool{false, true} {
			var out bytes.Buffer
			if err := runPrivate(cli.Options{Rest: rest, JSON: jsonOutput}, &out); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "synthetic-secret") || strings.Contains(out.String(), "orphan-original") {
				t.Fatalf("status disclosed a name: %s", out.String())
			}
			if !strings.Contains(out.String(), "keep them and check the missing encrypted items before verification") || strings.Contains(out.String(), "the owner can run lmice private verify") {
				t.Fatalf("status lacks orphan warning: %s", out.String())
			}
			if jsonOutput {
				var r PrivateReport
				if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.PathRules == nil || *r.PathRules != 2 || r.ItemCount != 1 || r.PlainCount != 2 || r.UnmatchedPlainCount != 1 || len(r.Items) != 0 {
					t.Fatalf("status counts: %+v, %v", r, err)
				}
			} else if !strings.Contains(out.String(), "encrypted items: 1; pending plaintext originals: 2") {
				t.Fatalf("status counts: %s", out.String())
			}
		}
	}
	if err := os.Remove(filepath.Join(privatePlainDir(), "orphan-original")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runPrivate(cli.Options{}, &out); err != nil || !strings.Contains(out.String(), "the owner can run lmice private verify") {
		t.Fatalf("matched original next step: %v %s", err, out.String())
	}
}

func TestPrivateListAndJSON(t *testing.T) {
	s := newPrivateTestStore(t)
	var out bytes.Buffer
	if err := runPrivate(cli.Options{}, &out); err != nil || !strings.Contains(out.String(), "lmice private init") {
		t.Errorf("no store: %v %s", err, out.String())
	}
	s.init(t)
	writeTree(t, map[string]string{filepath.Join(s.home, "x.txt"): "x"})
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", filepath.Join(s.home, "x.txt"), "--name", "ex"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runPrivate(cli.Options{JSON: true, Rest: []string{"list"}}, &out); err != nil {
		t.Fatal(err)
	}
	var r PrivateReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Schema != privateSchema || !r.Exists || r.Open || len(r.Items) != 1 || r.Items[0].Name != "ex" || r.Items[0].Bytes == 0 || !r.Items[0].PlainAside {
		t.Errorf("list: %+v", r)
	}
	out.Reset()
	runPrivate(cli.Options{Rest: []string{"list"}}, &out)
	if !strings.Contains(out.String(), "ex") || !strings.Contains(out.String(), time.Now().UTC().Format("2006-01-02")) {
		t.Errorf("list text: %s", out.String())
	}
	if err := runPrivate(cli.Options{Devices: []string{"other"}}, io.Discard); err == nil {
		t.Error("lmice private -d other was taken")
	}
}

func TestPrivateTextBound(t *testing.T) {
	got, err := privateReadText(strings.NewReader("abcd"), 4)
	if err != nil || string(got) != "abcd" {
		t.Fatal("exact limit rejected", err)
	}
	if b, err := privateReadText(strings.NewReader("abcde"), 4); err == nil || b != nil {
		t.Fatal("partial text returned")
	}
}

func TestPrivateLinksStayLocal(t *testing.T) {
	for _, target := range []string{"sibling", "./sub/file"} {
		if err := privateLinkTarget(target); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"../outside", "sub/../../outside", "/absolute", `..\outside`, `C:\outside`, `\\remote\file`} {
		if privateLinkTarget(target) == nil {
			t.Errorf("accepted %q", target)
		}
	}
	s := newPrivateTestStore(t)
	s.init(t)
	rec, err := privateRecipient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := privateSealItem(rec, "linked", func(tw *tar.Writer) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: "link", Linkname: "../outside"})
	}, nil); err != nil {
		t.Fatal(err)
	}
	id := s.identity(t)
	if _, err := privateTreeOfItem("linked", id); err == nil {
		t.Fatal("verify accepted an external link")
	}
	dest := filepath.Join(t.TempDir(), "opened")
	if err := privateExtract("linked", id, dest); err == nil {
		t.Fatal("opened an external link")
	}
	if _, err := os.Lstat(filepath.Join(dest, "link")); !os.IsNotExist(err) {
		t.Fatal("link created")
	}
	if runtime.GOOS == "windows" {
		return
	}
	folder := filepath.Join(s.home, "folder")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(folder, "link")); err != nil {
		t.Fatal(err)
	}
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", folder, "--name", "badlink"}}, io.Discard); err == nil || !fileops.IsDir(folder) || vault.Exists(privateItemPath("badlink")) {
		t.Fatal("unsafe import did not leave the original in place")
	}
}

func TestPrivateEncryptedOnlyRestore(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	file := filepath.Join(s.home, "sample.txt")
	writeTree(t, map[string]string{file: "synthetic restore probe"})
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"add", file, "--name", "probe"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !fileops.IsDir(privatePlainDir()) {
		t.Fatal("missing pending folder")
	}
	saved := map[string]string{}
	for _, p := range []string{privateIdentityPath(), privateRecipientsPath(), privateItemPath("probe")} {
		data, err := os.ReadFile(p)
		if err != nil || bytes.Contains(data, []byte("synthetic restore probe")) {
			t.Fatal(p, err)
		}
		saved[p] = string(data)
	}
	if !strings.HasPrefix(privateDir(), s.home+string(os.PathSeparator)) {
		t.Fatal("wrong test home")
	}
	if err := os.Rename(privateDir(), filepath.Join(s.home, "aside")); err != nil {
		t.Fatal(err)
	}
	writeTree(t, saved)
	if fileops.IsDir(privatePlainDir()) {
		t.Fatal("plaintext restored")
	}
	if s.contents(t, "probe")["sample.txt"] != "synthetic restore probe" {
		t.Fatal("wrong restored bytes")
	}
	if err := os.Rename(privateIdentityPath(), privateIdentityPath()+".missing"); err != nil {
		t.Fatal(err)
	}
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"open", "probe"}}, io.Discard); err == nil {
		t.Fatal("missing identity undetected")
	}
}

func TestPrivateMigratePreviewAndVerifiedMove(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	doc := filepath.Join(s.home, "Documents", "report.pdf")
	secret := filepath.Join(s.home, "Documents", "credentials.txt")
	writeTree(t, map[string]string{doc: "document", secret: "secret"})
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, []byte(doc+"\n"+secret+"\n"+filepath.Dir(doc)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_PRIVATE_PATHS", policy)
	var out bytes.Buffer
	if err := privateMigrate(cli.Options{DryRun: true}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Eligible documents: 1; skipped entries: 2") || strings.Contains(out.String(), doc) {
		t.Fatalf("preview: %q", out.String())
	}
	if _, err := os.Stat(doc); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := privateMigrate(cli.Options{Yes: true}, strings.NewReader("1\nyes\n"), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(doc); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original not moved: %v", err)
	}
	items := privateItems()
	if len(items) != 1 || !items[0].PlainAside || !strings.HasPrefix(items[0].Name, "document-") {
		t.Fatalf("items: %+v", items)
	}
	if got := s.contents(t, items[0].Name)["report.pdf"]; got != "document" {
		t.Fatalf("contents %q", got)
	}
	if b, err := os.ReadFile(secret); err != nil || string(b) != "secret" {
		t.Fatal("secret changed")
	}
}

func TestPrivateMigrateRejectsUnsafeSourcesAndDecline(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	doc := filepath.Join(s.home, "Documents", "report.pdf")
	writeTree(t, map[string]string{doc: "document", filepath.Join(s.home, ".hidden", "report.pdf"): "hidden", filepath.Join(s.home, "profile", "report.pdf"): "profile", filepath.Join(s.home, "repo", "report.pdf"): "repository"})
	if err := os.Mkdir(filepath.Join(s.home, "repo", ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Dir(doc), filepath.Join(s.home, "linked"))
	for _, p := range []string{filepath.Join(s.home, ".hidden", "report.pdf"), filepath.Join(s.home, "profile", "report.pdf"), filepath.Join(s.home, "repo", "report.pdf"), filepath.Join(s.home, "linked", "report.pdf"), filepath.Dir(doc)} {
		if _, ok := privateMigrationFile(s.home, p); ok {
			t.Fatalf("accepted unsafe source")
		}
	}
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, []byte(doc+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_PRIVATE_PATHS", policy)
	if err := privateMigrate(cli.Options{Yes: true}, strings.NewReader("1\nno\n"), io.Discard); err == nil {
		t.Fatal("decline accepted")
	}
	if _, err := os.Stat(doc); err != nil {
		t.Fatal(err)
	}
	if len(privateItems()) != 0 {
		t.Fatal("declined migration wrote an item")
	}
}

func TestPrivateMigrateDiscoveryAndCancel(t *testing.T) {
	s := newPrivateTestStore(t)
	doc := filepath.Join(s.home, "Documents", "report.pdf")
	excluded := filepath.Join(s.home, "Desktop", "excluded.pdf")
	nested := filepath.Join(s.home, "Documents", "nested", "nested.pdf")
	writeTree(t, map[string]string{doc: "document", excluded: "excluded", nested: "nested", filepath.Join(s.home, "Documents", "credentials.txt"): "secret"})
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, []byte(filepath.Dir(excluded)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_PRIVATE_PATHS", policy)
	var out bytes.Buffer
	if err := privateMigrate(cli.Options{DryRun: true}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Eligible documents: 1") || strings.Contains(out.String(), "report.pdf") {
		t.Fatalf("preview: %q", out.String())
	}
	out.Reset()
	if err := privateMigrate(cli.Options{}, strings.NewReader("\n"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "report.pdf") || strings.Contains(out.String(), "excluded.pdf") || strings.Contains(out.String(), "nested.pdf") || strings.Contains(out.String(), "credentials.txt") {
		t.Fatalf("selection: %q", out.String())
	}
	if _, err := os.Stat(doc); err != nil {
		t.Fatal(err)
	}
	if len(privateItems()) != 0 {
		t.Fatal("cancel wrote an item")
	}
}

func TestPrivateMigrateEmptyDiscovery(t *testing.T) {
	s := newPrivateTestStore(t)
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_PRIVATE_PATHS", policy)
	var out bytes.Buffer
	if err := privateMigrate(cli.Options{}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No eligible documents") || strings.Contains(out.String(), s.home) {
		t.Fatalf("empty: %q", out.String())
	}
}
