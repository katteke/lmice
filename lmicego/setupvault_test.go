package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Fake age files, built here: headers as age writes them, bodies that are
// no secret. Nothing is encrypted, opened or decrypted.
const (
	fakeSealedKey = "age-encryption.org/v1\n-> scrypt c2FsdHNhbHRzYWx0c2FsdA 18\nAAAA\n--- mac\n\x01\x02sealed"
	fakeEntry     = "age-encryption.org/v1\n-> mlkem768x25519 abc\nAAAA\n--- mac\n\x01\x02entry"
	// fakeX25519Entry is an entry encrypted to an X25519 recipient, as
	// every entry was before lmice's vault keys were post-quantum.
	fakeX25519Entry = "age-encryption.org/v1\n-> X25519 abc\nAAAA\n--- mac\n\x01\x02entry"
)

// fakePQPub is a post-quantum public half, as age-keygen -pq makes one:
// age1pq1 and 1952 more Bech32 characters.
var fakePQPub = "age1pq1" + strings.Repeat("q", 1952)

// sealedVaultHere makes vault v as protect leaves it: V.key.age, V.pub and
// its entries, with a .bak- copy and a .removed/ folder that stay out.
func sealedVaultHere(t *testing.T, v string, names ...string) {
	t.Helper()
	writeAt(t, vault.WrappedPath(v), fakeSealedKey)
	writeAt(t, filepath.Join(vault.KeyDir(), v+".pub"), fakePQPub+"\n")
	for _, n := range names {
		age, meta := vault.Files(v, n)
		writeAt(t, age, fakeEntry+n)
		writeAt(t, meta, "kind = \"login\"\nuser = \"someone\"\n")
		writeAt(t, age+".bak-2026-12-01", fakeEntry)
	}
	writeAt(t, filepath.Join(vault.DataDir(v), ".removed", "old.age"), fakeEntry)
}

func setupVaultTest(t *testing.T) (home, copyDir string) {
	t.Helper()
	home = vaultTestSetup(t, false)
	if vault.Org() == "plainv" {
		t.Fatal("the agents' vault is plainv here")
	}
	return home, filepath.Join(t.TempDir(), "lmice", "pc1")
}

func TestSetupCopyCarriesASealedVaultWholeAndKeepsAPlainOneOut(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "personal", "github", "bank")
	writeAt(t, vault.KeyPath("plainv"), "AGE-SECRET-KEY-1PLAIN\n")
	writeAt(t, filepath.Join(vault.DataDir("plainv"), "x.age"), fakeEntry)
	said, size, err := writeVaultCopy(dir, setupCopyLimit)
	if err != nil || size == 0 {
		t.Fatal(err, size)
	}
	text := strings.Join(said, "\n")
	for _, want := range []string{"vault personal: its sealed key and 2 entries copied, still encrypted", "vault plainv: its key is not sealed, kept out of the copy; seal it with lmice vault protect plainv"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	root := filepath.Join(dir, "vault")
	for _, rel := range []string{"personal/personal.key.age", "personal/personal.pub", "personal/data/github.age", "personal/data/github.toml", "personal/data/bank.age", "personal/data/bank.toml"} {
		if !fileThere(filepath.Join(root, filepath.FromSlash(rel))) {
			t.Errorf("the copy lacks %s", rel)
		}
	}
	got, _ := os.ReadFile(filepath.Join(root, "personal", "data", "github.age"))
	if want, _ := os.ReadFile(func() string { a, _ := vault.Files("personal", "github"); return a }()); !bytes.Equal(got, want) {
		t.Error("an entry in the copy is not the entry as it is on disk")
	}
	for _, rel := range []string{"personal/data/github.age.bak-2026-12-01", "personal/data/.removed", "plainv"} {
		if vault.Exists(filepath.Join(root, filepath.FromSlash(rel))) {
			t.Errorf("%s is in the copy", rel)
		}
	}
	// The vault that is on no disk any more stays in the copy.
	if err := os.RemoveAll(vault.DataDir("personal")); err != nil {
		t.Fatal(err)
	}
	os.Remove(vault.WrappedPath("personal"))
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil || !fileThere(filepath.Join(root, "personal", "personal.key.age")) {
		t.Errorf("a vault gone from this PC left the copy: %v", err)
	}
}

func TestSetupCopyRefusesWhatIsNotSealed(t *testing.T) {
	_, dir := setupVaultTest(t)
	// A key "sealed" to a recipient, not a passphrase; an "age" file that is
	// no age file; a plain part holding a key.
	writeAt(t, vault.WrappedPath("recip"), "age-encryption.org/v1\n-> X25519 abc\nAAAA\n--- mac\nx")
	sealedVaultHere(t, "broken", "a")
	writeAt(t, filepath.Join(vault.DataDir("broken"), "b.age"), "AGE-SECRET-KEY-1NOTENCRYPTED\n")
	sealedVaultHere(t, "leaky", "a")
	writeAt(t, filepath.Join(vault.DataDir("leaky"), "a.toml"), "note = \"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\"\n")
	writeAt(t, vault.WrappedPath("headless"), "age-encryption.org/v1\nno stanza\n")
	said, _, err := writeVaultCopy(dir, setupCopyLimit)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(said, "\n")
	for _, want := range []string{"vault recip: refused", "recip.key.age is not an age file sealed with a passphrase alone", "vault broken: refused", "b.age is not an age file", "vault headless: refused"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "vault leaky: refused, kept out of the copy: a.toml holds a secret's shape") {
		t.Errorf("a plain part holding a key was not refused:\n%s", text)
	}
	for _, v := range []string{"recip", "broken", "headless", "leaky"} {
		if vault.Exists(filepath.Join(dir, "vault", v)) {
			t.Errorf("the refused vault %s is in the copy", v)
		}
	}
}

func TestAnInterruptedSaveKeepsTheEarlierVaultCopy(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "personal", "github")
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "vault")
	// A save that stops part way: the earlier copy stays whole.
	sealedVaultHere(t, "personal", "github", "big")
	writeAt(t, filepath.Join(vault.DataDir("personal"), "big.age"), fakeEntry+strings.Repeat("x", 4096))
	if _, _, err := writeVaultCopy(dir, 1024); err == nil || !strings.Contains(err.Error(), "earlier copy stays") {
		t.Fatalf("a save past its room: %v", err)
	}
	if !fileThere(filepath.Join(root, "personal", "data", "github.age")) || vault.Exists(filepath.Join(root, "personal", "data", "big.age")) || vault.Exists(filepath.Join(root, ".personal.new")) {
		t.Error("the earlier copy did not stay as it was")
	}
	// A save that stopped between its two renames: the earlier copy is
	// .personal.old; it is read, and the next save puts it right.
	if err := os.Rename(filepath.Join(root, "personal"), filepath.Join(root, ".personal.old")); err != nil {
		t.Fatal(err)
	}
	if got := vaultsInCopy(root); len(got) != 1 || got[0] != "personal" || vaultCopyOf(root, "personal") != filepath.Join(root, ".personal.old") {
		t.Errorf("the earlier copy is not read: %v", got)
	}
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	if !fileThere(filepath.Join(root, "personal", "data", "big.age")) || vault.Exists(filepath.Join(root, ".personal.old")) {
		t.Error("the next save did not put the copy right")
	}
}

func TestRestoreVaultPutsItBackNeverOverOne(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "personal", "github")
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	// A new PC: a home of its own.
	fresh := t.TempDir()
	setTestHome(t, fresh)
	var out bytes.Buffer
	if err := setupRestoreVault(cli.Options{DryRun: true}, []string{"--from", dir}, &out); !errors.Is(err, cli.ErrPlanned) || vault.Exists(vault.WrappedPath("personal")) {
		t.Fatalf("-n: %v", err)
	}
	if err := setupRestoreVault(cli.Options{Yes: true}, []string{"--from", dir}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if !strings.Contains(out.String(), "Open it once with lmice vault show personal/github to prove the passphrase") {
		t.Errorf("no proof step in:\n%s", out.String())
	}
	a, _ := vault.Files("personal", "github")
	if !fileThere(vault.WrappedPath("personal")) || !fileThere(a) || !vault.Protected("personal") {
		t.Error("the vault is not back")
	}
	if c, err := vault.ReadConfig(); err != nil || c.Agents["personal"] != "never" || len(c.Vaults) != 1 {
		t.Errorf("the vault settings: %+v %v", c, err)
	}
	// Again: the vault is here now, so nothing is put over it.
	out.Reset()
	writeAt(t, a, "changed here")
	err := setupRestoreVault(cli.Options{Yes: true}, []string{"--from", dir}, &out)
	if err == nil || !strings.Contains(out.String(), "already on this PC") {
		t.Errorf("a restore over a vault: %v\n%s", err, out.String())
	}
	if raw, _ := os.ReadFile(a); string(raw) != "changed here" {
		t.Error("an entry here was overwritten")
	}
	// A plain key here refuses it too.
	other := t.TempDir()
	setTestHome(t, other)
	writeAt(t, vault.KeyPath("personal"), "AGE-SECRET-KEY-1X\n")
	out.Reset()
	if err := setupRestoreVault(cli.Options{Yes: true}, []string{"--from", dir}, &out); err == nil || vault.Exists(vault.WrappedPath("personal")) {
		t.Errorf("a restore beside a plain key: %v", err)
	}
	if err := setupRestoreVault(cli.Options{Yes: true}, nil, &out); err == nil {
		t.Error("restore-vault without --from ran")
	}
}

// linkFolderAt makes link point to the folder target: a junction on Windows
// (mklink /J needs no administrator), a symbolic link elsewhere.
func linkFolderAt(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "mklink", "/J", link, target).CombinedOutput()
		if err != nil {
			t.Fatalf("mklink /J: %v %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// savedVaultCopy saves sealed vault personal into a copy and gives the
// copy's folder and the vault's folder in it, the home a new PC's.
func savedVaultCopy(t *testing.T) (dir, vdir string) {
	t.Helper()
	_, dir = setupVaultTest(t)
	sealedVaultHere(t, "personal", "github")
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	setTestHome(t, t.TempDir())
	return dir, filepath.Join(dir, "vault", "personal")
}

// restoreRefused runs restore-vault and wants personal refused for want,
// with nothing of it put back.
func restoreRefused(t *testing.T, dir, want string) {
	t.Helper()
	var out bytes.Buffer
	err := setupRestoreVault(cli.Options{Yes: true}, []string{"--from", dir}, &out)
	if err == nil || !strings.Contains(out.String()+err.Error(), want) {
		t.Errorf("want %q refused: %v\n%s", want, err, out.String())
	}
	if vault.Exists(vault.WrappedPath("personal")) || vault.Exists(vault.PubPath("personal")) || vault.Exists(vault.DataDir("personal")) {
		t.Errorf("something of the refused vault was put back (%s)", want)
	}
}

// Restore takes only what save writes: anything else in the vault's
// folder, a public half that is not one recipient, a plain part holding a
// secret, refuses the vault, named; so does a public half on this PC.
func TestRestoreVaultTakesOnlyWhatSaveWrites(t *testing.T) {
	dir, vdir := savedVaultCopy(t)
	for _, c := range []struct{ rel, text, want string }{
		{"run-me.cmd", "@echo off\n", "run-me.cmd is no part of a vault"},
		{"data/notes.txt", "hello\n", "data/notes.txt is no part of a vault"},
		{"data/.hidden.age", fakeEntry, "data/.hidden.age is no part of a vault"},
		{"data/leak.toml", "note = \"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\"\n", "leak.toml holds a secret's shape"},
		{"data/fake.age", "AGE-SECRET-KEY-1NOTENCRYPTED\n", "fake.age is not an age file"},
	} {
		p := filepath.Join(vdir, filepath.FromSlash(c.rel))
		writeAt(t, p, c.text)
		restoreRefused(t, dir, c.want)
		os.Remove(p)
	}
	if err := os.Mkdir(filepath.Join(vdir, "data", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	restoreRefused(t, dir, "data/sub is no part of a vault")
	os.Remove(filepath.Join(vdir, "data", "sub"))
	pub := filepath.Join(vdir, "personal.pub")
	good, _ := os.ReadFile(pub)
	for _, bad := range []string{"age1one\nage1two\n", "ssh-ed25519 AAAA\n", "age1 with spaces\n"} {
		writeAt(t, pub, bad)
		restoreRefused(t, dir, "personal.pub is not one age public key")
	}
	writeAt(t, pub, string(good))
	// A public half on this PC: never put over or beside.
	writeAt(t, vault.PubPath("personal"), "age1mine\n")
	var out bytes.Buffer
	if err := setupRestoreVault(cli.Options{Yes: true}, []string{"--from", dir}, &out); err == nil || !strings.Contains(out.String(), "already on this PC") || vault.Exists(vault.WrappedPath("personal")) {
		t.Errorf("a restore beside a public half here: %v\n%s", err, out.String())
	}
	if raw, _ := os.ReadFile(vault.PubPath("personal")); string(raw) != "age1mine\n" {
		t.Error("the public half here was overwritten")
	}
	// Whole again, it is put back, byte for byte.
	os.Remove(vault.PubPath("personal"))
	out.Reset()
	if err := setupRestoreVault(cli.Options{Yes: true}, []string{"--from", dir}, &out); err != nil || !strings.Contains(out.String(), "checks personal.pub belongs to its key") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if raw, _ := os.ReadFile(vault.PubPath("personal")); !bytes.Equal(raw, good) {
		t.Errorf("personal.pub put back as %q", raw)
	}
}

// No link or junction is followed: not the vault's folder in the copy, not
// its data folder, not a file; and save follows none on this PC.
func TestRestoreVaultFollowsNoLinkOrJunction(t *testing.T) {
	dir, vdir := savedVaultCopy(t)
	data := filepath.Join(vdir, "data")
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Rename(data, elsewhere); err != nil {
		t.Fatal(err)
	}
	linkFolderAt(t, data, elsewhere)
	restoreRefused(t, dir, "a link, a junction or no folder")
	if err := os.Remove(data); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(elsewhere, data); err != nil {
		t.Fatal(err)
	}
	// The vault's folder itself a junction: the .personal.old beside it is
	// not taken instead.
	whole := filepath.Join(t.TempDir(), "whole")
	if err := os.Rename(vdir, whole); err != nil {
		t.Fatal(err)
	}
	linkFolderAt(t, vdir, whole)
	restoreRefused(t, dir, "a link, a junction or no folder")
	os.Remove(vdir)
	if err := os.Rename(whole, vdir); err != nil {
		t.Fatal(err)
	}
	// A file that is a link (Windows lets an account make one only in
	// developer mode).
	entry := filepath.Join(data, "github.age")
	target := filepath.Join(t.TempDir(), "github.age")
	if err := os.Rename(entry, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, entry); err == nil {
		restoreRefused(t, dir, "github.age: github.age is a link")
		os.Remove(entry)
	} else {
		t.Logf("no file link here (%v): that part is not tried", err)
	}
	// On the PC: a data folder that is a junction refuses the vault's save.
	_, copyDir := setupVaultTest(t)
	sealedVaultHere(t, "linked", "a")
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Rename(vault.DataDir("linked"), moved); err != nil {
		t.Fatal(err)
	}
	linkFolderAt(t, vault.DataDir("linked"), moved)
	said, _, err := writeVaultCopy(copyDir, setupCopyLimit)
	if err != nil || !strings.Contains(strings.Join(said, "\n"), "vault linked: refused") || vault.Exists(filepath.Join(copyDir, "vault", "linked")) {
		t.Errorf("a junction on the PC: %v %v", said, err)
	}
}

// A sealed key below age's own work factor is refused by save and by
// restore.
func TestSetupCopyRefusesALowWorkFactor(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "weak", "a")
	writeAt(t, vault.WrappedPath("weak"), strings.Replace(fakeSealedKey, " 18\n", " 10\n", 1))
	sealedVaultHere(t, "odd", "a")
	writeAt(t, vault.WrappedPath("odd"), strings.Replace(fakeSealedKey, " 18\n", " x\n", 1))
	said, _, err := writeVaultCopy(dir, setupCopyLimit)
	text := strings.Join(said, "\n")
	if err != nil || !strings.Contains(text, "vault weak: refused, kept out of the copy: weak.key.age is sealed with a scrypt work factor of 10, below 18") || !strings.Contains(text, "odd.key.age has a scrypt work factor that is no number") {
		t.Errorf("%v\n%s", err, text)
	}
	if want := "costs 256 times less"; !strings.Contains(text, want) {
		t.Errorf("missing %q:\n%s", want, text)
	}
	// 18 and more pass.
	if sealedKeyRefused("k", []byte(strings.Replace(fakeSealedKey, " 18\n", " 20\n", 1))) != "" || sealedKeyRefused("k", []byte(fakeSealedKey)) != "" {
		t.Error("age's own work factor refused")
	}
	// A copy whose key was sealed again lower in the cloud.
	dir2, vdir := savedVaultCopy(t)
	writeAt(t, filepath.Join(vdir, "personal.key.age"), strings.Replace(fakeSealedKey, " 18\n", " 17\n", 1))
	restoreRefused(t, dir2, "work factor of 17, below 18")
}

// Save writes the bytes it read and checked, not the file read again: a
// file changed after the check does not reach the copy.
func TestSetupCopyWritesTheBytesItChecked(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "personal", "github")
	files, err := sealedVaultFiles("personal")
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := vault.Files("personal", "github")
	checked, _ := os.ReadFile(entry)
	writeAt(t, entry, "AGE-SECRET-KEY-1SWAPPEDINAFTERTHECHECK\n")
	root := filepath.Join(dir, "vault")
	if _, err := writeOneVault(root, "personal", files, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "personal", "data", "github.age")); !bytes.Equal(got, checked) {
		t.Errorf("the copy holds %q, not the bytes checked", got)
	}
}

// A .V.old OneDrive holds stops that vault alone: the other vaults are
// saved, the save names the one not refreshed, and its copy shows older.
// A .V.new that cannot be removed is never built on.
func TestAHeldOldCopyStopsOnlyItsVault(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "personal", "github")
	sealedVaultHere(t, "work", "mail")
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "vault")
	writeAt(t, filepath.Join(root, ".personal.old", "personal.key.age"), fakeSealedKey)
	held := ".personal.old"
	was := vaultCopyRemoveAll
	t.Cleanup(func() { vaultCopyRemoveAll = was })
	vaultCopyRemoveAll = func(p string) error {
		if filepath.Base(p) == held {
			return errors.New("The process cannot access the file because it is being used by another process.")
		}
		return was(p)
	}
	sealedVaultHere(t, "personal", "github", "bank")
	sealedVaultHere(t, "work", "mail", "chat")
	said, _, err := writeVaultCopy(dir, setupCopyLimit)
	text := strings.Join(said, "\n")
	if err == nil || !strings.Contains(err.Error(), "vault personal not refreshed") {
		t.Errorf("the save's error: %v", err)
	}
	if !strings.Contains(text, "vault personal: not refreshed") || !strings.Contains(text, "could not be removed") || !strings.Contains(text, "the copy keeps its earlier one") || !strings.Contains(text, "vault work: its sealed key and 2 entries copied") {
		t.Errorf("said:\n%s", text)
	}
	if !fileThere(filepath.Join(root, "work", "data", "chat.age")) {
		t.Error("the other vault was not saved")
	}
	if vault.Exists(filepath.Join(root, "personal", "data", "bank.age")) || !fileThere(filepath.Join(root, "personal", "data", "github.age")) {
		t.Error("the held vault's earlier copy did not stay as it was")
	}
	// A part-written .work.new that will not go: work is not built on it.
	held = ".work.new"
	writeAt(t, filepath.Join(root, ".work.new", "work.key.age"), "half")
	sealedVaultHere(t, "work", "mail", "chat", "more")
	said, _, err = writeVaultCopy(dir, setupCopyLimit)
	text = strings.Join(said, "\n")
	if err == nil || !strings.Contains(err.Error(), "vault work not refreshed") || !strings.Contains(text, "nothing is built on it") || vault.Exists(filepath.Join(root, "work", "data", "more.age")) {
		t.Errorf("a .work.new held: %v\n%s", err, text)
	}
	if !fileThere(filepath.Join(root, "personal", "data", "bank.age")) {
		t.Errorf("personal, no longer held, was not saved:\n%s", text)
	}
}

func TestSetupCopyListsTheVaults(t *testing.T) {
	home := vaultTestSetup(t, false)
	od := t.TempDir()
	t.Setenv("OneDriveCommercial", od)
	dir := filepath.Join(od, "lmice", "pc1")
	sealedVaultHere(t, "personal", "github", "bank")
	sealedVaultHere(t, "older", "x")
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	writeAt(t, filepath.Join(dir, setupSaveName), setupText(WindowsSetup{Device: "pc1", Saved: now.Add(-time.Hour).Format("2006-01-02 15:04"), System: "windows"}))
	// A later save refused the older vault: its copy is older than the rest.
	earlier := now.Add(-30 * time.Hour)
	os.Chtimes(filepath.Join(dir, "vault", "older", "older.key.age"), earlier, earlier)
	// A vault sealed since the copy.
	sealedVaultHere(t, "since", "y")
	r := setupCopyNow(home, "pc1", now)
	states := map[string]string{}
	for _, v := range r.Vaults {
		states[v.Name] = v.State
	}
	if states["personal"] != "copied" || states["older"] != "older" || states["since"] != "missing" {
		t.Errorf("vaults: %+v", r.Vaults)
	}
	for _, v := range r.Vaults {
		if v.Name == "personal" && (v.Entries != 2 || v.AgeHours != 0) {
			t.Errorf("personal: %+v", v)
		}
	}
	items, _, _ := setupCopyItemsOf(r)
	ids := map[string]bool{}
	for _, it := range items {
		ids[it.ID] = true
	}
	if !ids["setup:pc1:vault-older"] || !ids["setup:pc1:vault-since"] || ids["setup:pc1:vault-personal"] {
		t.Errorf("items: %+v", items)
	}
}

// setup save keeps a sealed X25519 vault out of the copy, named with the
// fix; one with an X25519 entry under a post-quantum public half too; setup
// copy and Attention say so.
func TestSetupSaveRefusesAClassicalVault(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "personal", "github")
	writeAt(t, vault.PubPath("personal"), "age1"+strings.Repeat("q", 58)+"\n")
	sealedVaultHere(t, "work", "mail", "bank")
	bank, _ := vault.Files("work", "bank")
	writeAt(t, bank, fakeX25519Entry)
	sealedVaultHere(t, "since", "x")
	sealedVaultHere(t, "nopub", "y")
	if err := os.Remove(vault.PubPath("nopub")); err != nil {
		t.Fatal(err)
	}
	said, _, err := writeVaultCopy(dir, setupCopyLimit)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(said, "\n")
	for _, want := range []string{"vault personal: kept out of the copy: its key is X25519, not post-quantum", "lmice vault rekey personal --pq -y", "lmice vault rekey work --pq -y", "vault since: its sealed key and 1 entry copied", "nopub.pub is missing", "lmice vault fix-pub nopub -y"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	root := filepath.Join(dir, "vault")
	if vault.Exists(filepath.Join(root, "personal")) || vault.Exists(filepath.Join(root, "work")) || vault.Exists(filepath.Join(root, "nopub")) {
		t.Error("an X25519 vault is in the copy")
	}
	list := setupCopyVaults(dir, time.Time{}, time.Now())
	states := map[string]string{}
	for _, v := range list {
		states[v.Name] = v.State
	}
	// work's key is post-quantum, its bank entry X25519: classical too,
	// as rekey judges it, so both are named in one rekey.
	if states["personal"] != "classical" || states["work"] != "classical" || states["since"] != "copied" {
		t.Errorf("setup copy's states: %v", states)
	}
	if why := vaultClassicalWhy("work"); !strings.Contains(why, "its key is post-quantum, but 1 of its entries carry an X25519 stanza") {
		t.Errorf("work's reason: %s", why)
	}
	items, _, _ := setupCopyItemsOf(SetupCopyReport{Device: "pc1", Copy: dir, CopyAgeHours: 1, Vaults: list})
	found := 0
	for _, it := range items {
		if (strings.Contains(it.Title, "personal vault is not post-quantum (its key or an entry is X25519)") || strings.Contains(it.Title, "work vault is not post-quantum")) && strings.Contains(it.Fix, "lmice vault rekey personal work --pq --generate -y") {
			found++
		}
	}
	if found != 2 {
		t.Errorf("not one item each for the X25519 vaults: %+v", items)
	}
}

// Two sealed vaults on a classical key: each item's fix is one rekey for
// both, with one new passphrase; one alone keeps its own.
func TestSetupCopyClassicalVaultsOneRekey(t *testing.T) {
	r := SetupCopyReport{Device: "pc1", Copy: "C:\\copy", CopyAgeHours: 1, Vaults: []SetupCopyVault{{Name: "work", State: "classical"}, {Name: "personal", State: "classical"}, {Name: "since", State: "copied"}}}
	items, _, _ := setupCopyItemsOf(r)
	n := 0
	for _, it := range items {
		if strings.Contains(it.Title, "is not post-quantum (its key or an entry is X25519)") {
			n++
			if !strings.Contains(it.Fix, "lmice vault rekey work personal --pq --generate -y") || !strings.Contains(it.Fix, "for all of them") {
				t.Errorf("%s: %s", it.Title, it.Fix)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d classical items: %+v", n, items)
	}
	r.Vaults = r.Vaults[:1]
	items, _, _ = setupCopyItemsOf(r)
	for _, it := range items {
		if strings.Contains(it.Title, "is not post-quantum (its key or an entry is X25519)") && !strings.Contains(it.Fix, "lmice vault rekey work --pq --generate -y, at your terminal (two prompts") {
			t.Errorf("one vault: %s", it.Fix)
		}
	}
}

// A vault refused as classical has its earlier copy removed, with where the
// cloud may still keep it: the provider's own words when the copy is in a
// cloud folder lmice knows, generic words elsewhere.
func TestSetupSaveRemovesAClassicalVaultsEarlierCopy(t *testing.T) {
	home, plainDir := setupVaultTest(t)
	cloudDir := filepath.Join(home, "OneDrive - Test", "lmice", "pc1")
	for _, c := range []struct{ dir, hint string }{
		{plainDir, "(the provider's version history and its recycle bin)"},
		{cloudDir, "(OneDrive: the file's version history and the recycle bin)"},
	} {
		sealedVaultHere(t, "personal", "github")
		if _, _, err := writeVaultCopy(c.dir, setupCopyLimit); err != nil {
			t.Fatal(err)
		}
		root := filepath.Join(c.dir, "vault")
		if !vault.Exists(filepath.Join(root, "personal")) {
			t.Fatal("the post-quantum vault was not copied")
		}
		// What an interrupted save kept aside goes too.
		writeAt(t, filepath.Join(root, ".personal.old", "personal.pub"), "x")
		// Now classical (a vault restored from before its rekey).
		writeAt(t, vault.PubPath("personal"), "age1"+strings.Repeat("q", 58)+"\n")
		said, _, err := writeVaultCopy(c.dir, setupCopyLimit)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(said, "\n")
		for _, want := range []string{"vault personal: kept out of the copy: its key is X25519", "removed its earlier classical copy; the cloud's version history may still keep it: delete it there too " + c.hint} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: missing %q in:\n%s", c.dir, want, text)
			}
		}
		if vault.Exists(filepath.Join(root, "personal")) || vault.Exists(filepath.Join(root, ".personal.old")) {
			t.Errorf("%s: the earlier classical copy stayed", c.dir)
		}
		// Nothing to remove the next time: nothing said of it.
		said, _, _ = writeVaultCopy(c.dir, setupCopyLimit)
		if text := strings.Join(said, "\n"); strings.Contains(text, "earlier classical copy") {
			t.Errorf("said again with no copy there: %s", text)
		}
	}
}

// restore-vault takes a post-quantum vault back, its 1959-character public
// half as it was.
func TestRestoreVaultTakesAPostQuantumVault(t *testing.T) {
	_, dir := setupVaultTest(t)
	sealedVaultHere(t, "personal", "github")
	if _, _, err := writeVaultCopy(dir, setupCopyLimit); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{vault.WrappedPath("personal"), vault.PubPath("personal")} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(vault.DataDir("personal")); err != nil {
		t.Fatal(err)
	}
	opts := cli.Options{Yes: true}
	var out bytes.Buffer
	if err := setupRestoreVault(opts, []string{"--from", dir}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if pub, _ := os.ReadFile(vault.PubPath("personal")); strings.TrimSpace(string(pub)) != fakePQPub {
		t.Errorf("the public half put back: %d characters", len(strings.TrimSpace(string(pub))))
	}
	if strings.Contains(out.String(), "not post-quantum") {
		t.Errorf("a post-quantum vault called X25519: %s", out.String())
	}
	if pq, err := vault.PostQuantum("personal"); err != nil || !pq {
		t.Errorf("after the restore: %v %v", pq, err)
	}
}
