// The vaults in lmice setup save's copy, and putting one back on a new PC.
//
// Until 2026-12-07 the vault stayed out of the copy (decided 2026-11-27,
// with the copy itself). Since the owner's decision of 2026-12-07 the copy
// carries every vault whose key is sealed with its passphrase (lmice vault
// protect), so the vault survives a dead disk, a theft or a wipe: the copy
// holds it as it is on disk, still encrypted, and only the owner's
// passphrase opens it.
//
// What the copy never holds: a vault whose key is plain on disk (V.key; the
// agents' vault, by design), which save names; a key that is not an age file
// sealed with a passphrase alone (one scrypt stanza), an entry that is not an
// age file, or a plain part (NAME.toml) holding a secret's shape, each of
// which refuses its vault, named; a key sealed at a scrypt work factor below
// age's own 18; a link or a junction, never followed; a .bak- copy. Nothing
// is opened or decrypted: save reads the age headers only. Each file is read
// once, and the bytes checked are the bytes written.
//
// restore-vault checks the copy as save does and takes only what save
// writes: anything else in a vault's folder, or a link or a junction
// anywhere in it, refuses that vault, named. It never puts a vault back
// beside a key, a public half or an entry of it on this PC. V.pub is
// checked against the key at its first opening (vaultCheckPub, vault.go).
//
// Layout, in the copy's folder:
//
//	vault/V/V.key.age         the key, sealed with the passphrase
//	vault/V/V.pub             its public half, when there is one
//	vault/V/data/NAME.age     each entry, encrypted
//	vault/V/data/NAME.toml    its plain part (kind, user, sites)
//
// A vault's folder is written whole beside it (vault/.V.new), then put in
// its place by a rename, the earlier one kept as vault/.V.old until then, so
// an interrupted save leaves the earlier complete copy and a reader takes
// .V.old where V is missing. A vault gone from this PC stays in the copy
// (a dying disk must not take its backup with it); lmice setup copy names
// it.
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/vault"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// setupVaultFolder is the vaults' folder in the copy.
const setupVaultFolder = "vault"

// ageScryptLeast is the least scrypt work factor (log2 of N) a sealed key
// may have: age's own, which age -p uses.
const ageScryptLeast = 18

// sealedKeyRefused checks a sealed key by its bytes: why it is refused, ""
// when it is an age file sealed with a passphrase alone (one scrypt stanza)
// at age's own work factor or more.
func sealedKeyRefused(name string, raw []byte) string {
	stanzas, err := agefile.Header(raw)
	if err != nil || len(stanzas) != 1 || stanzas[0][0] != "scrypt" {
		return name + " is not an age file sealed with a passphrase alone (one scrypt stanza)"
	}
	if len(stanzas[0]) != 3 {
		return name + " has a scrypt stanza that is not age's (salt and work factor)"
	}
	n, err := strconv.Atoi(stanzas[0][2])
	if err != nil {
		return name + " has a scrypt work factor that is no number"
	}
	if n < ageScryptLeast {
		return fmt.Sprintf("%s is sealed with a scrypt work factor of %d, below %d, the factor age -p uses: each guess at the passphrase costs %d times less than it should; it was not sealed by age, so it is not taken", name, n, ageScryptLeast, 1<<(ageScryptLeast-max(n, 0)))
	}
	return ""
}

// Sizes a vault's part may have, read whole.
const (
	vaultKeyMax   = 64 << 10
	vaultPubMax   = 4 << 10
	vaultEntryMax = 16 << 20
	vaultMetaMax  = 1 << 20
)

// vaultPartRefused checks one part of a sealed vault by its bytes, as save
// and restore-vault both do: why it is refused, "" when it passes. rel is
// its path in the vault's folder of the copy (V.key.age, V.pub,
// data/NAME.age, data/NAME.toml); any other is no part of a vault.
func vaultPartRefused(v, rel string, raw []byte) string {
	name := path.Base(rel)
	switch {
	case rel == v+".key.age":
		return sealedKeyRefused(name, raw)
	case rel == v+".pub":
		if _, ok := agefile.RecipientText(raw); !ok {
			return name + " is not one age public key (a single age1... line)"
		}
	case vaultDataPart(rel, ".age"):
		if stanzas, err := agefile.Header(raw); err != nil || len(stanzas) == 0 {
			return name + " is not an age file"
		}
	case vaultDataPart(rel, ".toml"):
		if len(raw) > vaultMetaMax {
			return name + " is too large for a secret's plain part"
		}
		if holdsSecret(string(raw)) {
			return name + " holds a secret's shape in plain text"
		}
	default:
		return fmt.Sprintf("%s is no part of a vault (a vault's copy holds %s.key.age, %s.pub, data/NAME.age and data/NAME.toml alone)", rel, v, v)
	}
	return ""
}

// vaultDataPart: rel is data/NAME plus ext, NAME a secret's name.
func vaultDataPart(rel, ext string) bool {
	rest, ok := strings.CutPrefix(rel, "data/")
	n, isExt := strings.CutSuffix(rest, ext)
	return ok && isExt && vault.Plain(n)
}

// vaultPartKnown: rel is a path a vault's copy holds.
func vaultPartKnown(v, rel string) bool {
	return rel == v+".key.age" || rel == v+".pub" || vaultDataPart(rel, ".age") || vaultDataPart(rel, ".toml")
}

// plainEntry: what an Lstat saw is a plain file or folder, not a link, a
// junction or another reparse point, a device or a pipe.
func plainEntry(info fs.FileInfo, dir bool) bool {
	if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 || infoReparse(info) {
		return false
	}
	return info.IsDir() == dir && (dir || info.Mode().IsRegular())
}

// realDir checks a folder is one, not a link or a junction to one.
func realDir(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !plainEntry(info, true) {
		return fmt.Errorf("%s is a link, a junction or no folder; lmice follows none here", p)
	}
	return nil
}

// readNoLink reads a plain file once, whole, at most max bytes: never what
// a link or a junction points to, and never a file swapped in between the
// look and the read.
func readNoLink(p string, max int64) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !plainEntry(info, false) {
		return nil, fmt.Errorf("%s is a link, a junction or no plain file; lmice follows none here", filepath.Base(p))
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s changed while it was read", filepath.Base(p))
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s is larger than %s", filepath.Base(p), humanBytes(max))
	}
	return raw, nil
}

// errVaultKeyPlain: the vault's key is on disk unsealed.
var errVaultKeyPlain = errors.New("its key is not sealed")

// vaultClassicalWhy is the one line save, setup copy and Attention give for
// a vault kept out as X25519: the reason and the fix.
func vaultClassicalWhy(v string) string {
	what := "its key is X25519, not post-quantum"
	if pq, err := vault.PostQuantum(v); err == nil && pq {
		what = "its key is post-quantum, but an entry is not post-quantum throughout"
		if n := vault.LocalClassical(v); n > 0 {
			what = fmt.Sprintf("its key is post-quantum, but %d of its entries carry an X25519 stanza", n)
		}
	}
	return fmt.Sprintf("%s, so a copy taken now could be opened by a quantum computer later without the passphrase; make it post-quantum at your terminal: lmice vault rekey %s --pq -y", what, v)
}

// agePQStanzas are the recipient stanza types of a post-quantum age file:
// the hybrid ML-KEM-768 + X25519 recipient (age1pq1...) and its hardware
// tag form (age1tagpq1...).
var agePQStanzas = []string{"mlkem768x25519", "mlkem768p256tag"}

// ageEntryPQ: every recipient stanza of an age file's header is
// post-quantum, so no recipient of it can be opened by a quantum computer.
func ageEntryPQ(raw []byte) bool {
	stanzas, err := agefile.Header(raw)
	if err != nil || len(stanzas) == 0 {
		return false
	}
	for _, s := range stanzas {
		if !slices.Contains(agePQStanzas, s[0]) {
			return false
		}
	}
	return true
}

// sealedVaultPQ: what save read of a sealed vault is post-quantum
// throughout: its public half age1pq1... and every entry's recipients.
func sealedVaultPQ(v string, files map[string][]byte) bool {
	pub, ok := agefile.RecipientText(files[v+".pub"])
	if !ok || !agefile.RecipientPQ(pub) {
		return false
	}
	for rel, raw := range files {
		if strings.HasPrefix(rel, "data/") && strings.HasSuffix(rel, ".age") && !ageEntryPQ(raw) {
			return false
		}
	}
	return true
}

// errVaultNotPostQuantum: the vault's key or an entry is classical (X25519,
// age1...), so it stays out of a copy that leaves the machine.
var errVaultNotPostQuantum = errors.New("its key is classical (age1...), not post-quantum (age1pq1...): a copy off this machine could be opened by a future quantum computer; move it to a post-quantum key first (lmice vault rekey VAULT --pq)")

// sealedVaultFiles are what of vault v the copy holds, its path in the copy
// to its bytes, each read once and checked as it is read; errVaultKeyPlain
// for a vault whose key is plain, errVaultNotPostQuantum for one that is
// classical, another error naming the file that refuses it.
func sealedVaultFiles(v string) (map[string][]byte, error) {
	if !vault.Protected(v) {
		return nil, errVaultKeyPlain
	}
	files := map[string][]byte{}
	take := func(rel, p string, max int64) error {
		raw, err := readNoLink(p, max)
		if err != nil {
			return err
		}
		if why := vaultPartRefused(v, rel, raw); why != "" {
			return errors.New(why)
		}
		files[rel] = raw
		return nil
	}
	if err := take(v+".key.age", vault.WrappedPath(v), vaultKeyMax); err != nil {
		return nil, err
	}
	// A public half that is missing or not one recipient refuses the vault
	// below: whether it is post-quantum is read from it (lmice vault fix-pub
	// writes it again from the sealed key).
	if _, err := os.Lstat(vault.PubPath(v)); err != nil {
		return nil, fmt.Errorf("its public half %s.pub is missing, so whether it is post-quantum is not known; write it again from the sealed key at your terminal: lmice vault fix-pub %s -y", v, v)
	}
	// A vault leaves this machine only on a post-quantum key: from a
	// classical V.pub (age1...) in a copy, a future quantum computer derives
	// the private key and opens every entry without the passphrase, and a
	// cloud folder keeps old versions (harvest now, decrypt later). The
	// entries' own headers are checked below (sealedVaultPQCheck).
	if pub, err := vault.OwnRecipient(v); err != nil || !strings.HasPrefix(strings.TrimSpace(pub), "age1pq1") {
		return nil, errVaultNotPostQuantum
	}
	_ = take(v+".pub", filepath.Join(vault.KeyDir(), v+".pub"), vaultPubMax)
	dir := vault.DataDir(v)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := sealedVaultPQCheck(v, files); err != nil {
			return nil, err
		}
		return files, nil
	}
	if err := realDir(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.Contains(name, ".bak-") {
			continue
		}
		max := int64(vaultEntryMax)
		if n, ok := strings.CutSuffix(name, ".toml"); ok && vault.Plain(n) {
			max = vaultMetaMax
		} else if n, ok := strings.CutSuffix(name, ".age"); !ok || !vault.Plain(n) {
			continue
		}
		if err := take("data/"+name, filepath.Join(dir, name), max); err != nil {
			return nil, err
		}
	}
	if err := sealedVaultPQCheck(v, files); err != nil {
		return nil, err
	}
	return files, nil
}

// sealedVaultPQCheck: nil when what save read of vault v is post-quantum
// throughout; errVaultNotPostQuantum when it is X25519; another error when its
// public half is missing or no key, so its kind is not known.
func sealedVaultPQCheck(v string, files map[string][]byte) error {
	if _, ok := files[v+".pub"]; !ok {
		return fmt.Errorf("its public half %s.pub is missing or not one age key, so whether it is post-quantum is not known; write it again from the sealed key at your terminal: lmice vault fix-pub %s -y", v, v)
	}
	if !sealedVaultPQ(v, files) {
		return errVaultNotPostQuantum
	}
	return nil
}

// vaultsOnThisPC are the vaults this account has: the vault settings' and
// those with a key in the key folder.
func vaultsOnThisPC() []string {
	set := map[string]bool{}
	if c, err := vault.ReadConfig(); err == nil {
		for _, v := range c.Vaults {
			set[v] = true
		}
	}
	entries, _ := os.ReadDir(vault.KeyDir())
	for _, e := range entries {
		v, ok := strings.CutSuffix(e.Name(), ".key.age")
		if !ok {
			v, ok = strings.CutSuffix(e.Name(), ".key")
		}
		if ok && vault.Plain(v) {
			set[v] = true
		}
	}
	var names []string
	for v := range set {
		if vault.Exists(vault.KeyPath(v)) || vault.Exists(vault.WrappedPath(v)) {
			names = append(names, v)
		}
	}
	sort.Strings(names)
	return names
}

// vaultCopyOf is vault v's folder in the copy's vault folder: V, else the
// .V.old an interrupted save left, else "".
func vaultCopyOf(root, v string) string {
	for _, p := range []string{filepath.Join(root, v), filepath.Join(root, "."+v+".old")} {
		if fileops.IsDir(p) {
			return p
		}
	}
	return ""
}

// vaultsInCopy are the vaults the copy's vault folder holds, a link or a
// junction to a folder among them (restore-vault names it as refused).
func vaultsInCopy(root string) []string {
	entries, _ := os.ReadDir(root)
	var names []string
	for _, e := range entries {
		v := e.Name()
		if old, ok := strings.CutSuffix(strings.TrimPrefix(v, "."), ".old"); ok && strings.HasPrefix(v, ".") {
			v = old
		}
		if vault.Plain(v) && !slices.Contains(names, v) && vaultCopyOf(root, v) != "" {
			names = append(names, v)
		}
	}
	sort.Strings(names)
	return names
}

// vaultCopyRemoveAll removes a folder of the copy (a variable: a test makes
// OneDrive's hold on one).
var vaultCopyRemoveAll = os.RemoveAll

// vaultRoomError: the copy would pass its room.
type vaultRoomError struct{}

func (vaultRoomError) Error() string {
	return fmt.Sprintf("the copy would pass %s; its earlier copy stays", humanBytes(setupCopyLimit))
}

// writeVaultCopy puts each sealed vault of this PC into dir's vault folder,
// at most room bytes in all, and says per vault what it did. A vault kept
// out or refused leaves its earlier copy as it is; past room, the save
// stops with the earlier copy of that vault in place. A vault whose folder
// in the copy cannot be cleared or swapped (OneDrive or a scanner holding
// it) is not refreshed: the others are still saved, and the error at the
// end names it (its copy then shows older in lmice setup copy).
func writeVaultCopy(dir string, room int64) (said []string, size int64, err error) {
	root := filepath.Join(dir, setupVaultFolder)
	var stale []string
	defer func() {
		if err == nil && len(stale) > 0 {
			err = fmt.Errorf("vault %s not refreshed (said above); the other vaults were saved", strings.Join(stale, ", "))
		}
	}()
	for _, v := range vaultsOnThisPC() {
		files, err := sealedVaultFiles(v)
		switch {
		case errors.Is(err, errVaultKeyPlain) && v == vault.Org():
			said = append(said, fmt.Sprintf("vault %s: the agents' vault, its key plain by design, kept out of the copy", v))
			continue
		case errors.Is(err, errVaultKeyPlain):
			said = append(said, fmt.Sprintf("vault %s: its key is not sealed, kept out of the copy; seal it with lmice vault protect %s", v, v))
			continue
		case errors.Is(err, errVaultNotPostQuantum):
			// An earlier copy is classical too, or older than the vault:
			// left there, it is what a quantum computer could open later.
			earlier := ""
			if vaultCopyOf(root, v) != "" {
				earlier = "; " + removeClassicalCopy(root, v)
			}
			said = append(said, fmt.Sprintf("vault %s: kept out of the copy: %s%s", v, vaultClassicalWhy(v), earlier))
			continue
		case err != nil:
			earlier := ""
			if vaultCopyOf(root, v) != "" {
				earlier = "; the copy keeps its earlier one"
			}
			said = append(said, fmt.Sprintf("vault %s: refused, kept out of the copy: %v%s", v, err, earlier))
			continue
		}
		n, err := writeOneVault(root, v, files, room-size)
		size += n
		var full vaultRoomError
		switch {
		case errors.As(err, &full):
			return said, size, fmt.Errorf("vault %s: %w", v, err)
		case err != nil:
			earlier := ""
			if vaultCopyOf(root, v) != "" {
				earlier = "; the copy keeps its earlier one"
			}
			said = append(said, fmt.Sprintf("vault %s: not refreshed: %v%s", v, err, earlier))
			stale = append(stale, v)
			continue
		}
		entries := 0
		for rel := range files {
			if strings.HasPrefix(rel, "data/") && strings.HasSuffix(rel, ".age") {
				entries++
			}
		}
		said = append(said, fmt.Sprintf("vault %s: its sealed key and %d entr%s copied, still encrypted", v, entries, plural(entries, "y", "ies")))
	}
	return said, size, nil
}

// removeClassicalCopy removes vault v's earlier copy from the copy's vault
// folder root (its folder, and what an interrupted save kept aside), and
// says so with where else the cloud keeps it.
func removeClassicalCopy(root, v string) string {
	var held []string
	for _, p := range []string{filepath.Join(root, v), filepath.Join(root, "."+v+".old"), filepath.Join(root, "."+v+".new")} {
		if err := vaultCopyRemoveAll(p); err != nil {
			held = append(held, fmt.Sprintf("%s (%v)", p, err))
		}
	}
	if len(held) > 0 {
		return fmt.Sprintf("its earlier classical copy could not be removed (the sync client or a scanner may hold it): %s; remove it by hand", strings.Join(held, ", "))
	}
	return "removed its earlier classical copy; the cloud's version history may still keep it: delete it there too (" + cloudHistoryHint(root) + ")"
}

// cloudHistoryHint is where the cloud-synced folder that holds path keeps a
// removed file's earlier versions, by its provider when lmice knows it.
func cloudHistoryHint(path string) string {
	provider := ""
	for _, c := range cloudFolders(vault.Home()) {
		if rel, err := filepath.Rel(c.path, path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			provider = c.name
			break
		}
	}
	switch {
	case strings.HasPrefix(provider, "OneDrive"):
		return "OneDrive: the file's version history and the recycle bin"
	case provider == "Dropbox":
		return "Dropbox: the file's version history and deleted files"
	case strings.HasPrefix(provider, "Google"):
		return "Google Drive: the file's versions and the bin"
	case strings.HasPrefix(provider, "iCloud"):
		return "iCloud Drive: Recently Deleted"
	case provider != "":
		return provider + ": its version history and its bin"
	}
	return "the provider's version history and its recycle bin"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// writeOneVault writes vault v whole beside its place, the bytes save read
// and checked, then swaps it in. It builds on nothing a save before left: a
// .V.old or .V.new it cannot remove stops this vault, with the earlier copy
// in place. The size is what it added to the copy.
func writeOneVault(root, v string, files map[string][]byte, room int64) (int64, error) {
	final, old, fresh := filepath.Join(root, v), filepath.Join(root, "."+v+".old"), filepath.Join(root, "."+v+".new")
	// What an interrupted save left: its earlier copy back in place.
	if !fileops.IsDir(final) && fileops.IsDir(old) {
		if err := fileops.RenameSoon(old, final); err != nil {
			return 0, fmt.Errorf("its earlier copy %s could not be put back in place (OneDrive or a scanner may hold it): %v", old, err)
		}
	}
	if err := vaultCopyRemoveAll(old); err != nil {
		return 0, fmt.Errorf("%s, the earlier copy a save kept aside, could not be removed (OneDrive or a scanner may hold it): %v", old, err)
	}
	if err := vaultCopyRemoveAll(fresh); err != nil {
		return 0, fmt.Errorf("%s, a save's part-written folder, could not be removed, and nothing is built on it: %v", fresh, err)
	}
	var size int64
	rels := make([]string, 0, len(files))
	for rel, raw := range files {
		rels = append(rels, rel)
		size += int64(len(raw))
	}
	if size > room {
		return 0, vaultRoomError{}
	}
	sort.Strings(rels)
	for _, rel := range rels {
		p := filepath.Join(fresh, filepath.FromSlash(rel))
		err := os.MkdirAll(filepath.Dir(p), 0o700)
		if err == nil {
			err = os.WriteFile(p, files[rel], 0o600)
		}
		if err != nil {
			_ = vaultCopyRemoveAll(fresh)
			return 0, err
		}
	}
	if fileops.IsDir(final) {
		if err := fileops.RenameSoon(final, old); err != nil {
			_ = vaultCopyRemoveAll(fresh)
			return 0, fmt.Errorf("its earlier copy %s could not be moved aside (OneDrive or a scanner may hold it): %v", final, err)
		}
	}
	if err := fileops.RenameSoon(fresh, final); err != nil {
		_ = fileops.RenameSoon(old, final)
		_ = vaultCopyRemoveAll(fresh)
		return 0, err
	}
	// Left when held: the next save removes it before it builds, or names
	// this vault as not refreshed.
	_ = vaultCopyRemoveAll(old)
	return size, nil
}

// SetupCopyVault is one vault in lmice setup copy's answer. State: copied
// (in the copy, as new as its other parts), missing (sealed here, not in
// the copy), older (its copy older than the copy's setup.toml: a save
// refused it since), not-here (in the copy, no key of it on this PC),
// classical (sealed here with an X25519 key or an entry with an X25519
// stanza, which save keeps out: lmice vault rekey V --pq).
type SetupCopyVault struct {
	Name     string `json:"name"`
	Entries  int    `json:"entries"`
	Saved    string `json:"saved"`
	AgeHours int    `json:"age_hours"`
	State    string `json:"state"`
}

// vaultSealedClassical: a sealed vault here is X25519 by its public half,
// or an entry of it carries an X25519 stanza though its key is post-quantum
// (the rule rekey uses: vaultDonePQ). A vault with no public half, or one
// that is no key, is not known to be: save's output names why it is kept
// out.
func vaultSealedClassical(v string) bool {
	pq, err := vault.PostQuantum(v)
	return err == nil && (!pq || vault.LocalClassical(v) > 0)
}

// setupCopyVaults reads the copy's vaults against this PC's sealed ones.
// copySaved is the copy's setup.toml's time (zero when unknown).
func setupCopyVaults(copyDir string, copySaved, now time.Time) []SetupCopyVault {
	root := filepath.Join(copyDir, setupVaultFolder)
	var list []SetupCopyVault
	inCopy := vaultsInCopy(root)
	for _, v := range inCopy {
		dir := vaultCopyOf(root, v)
		cv := SetupCopyVault{Name: v, AgeHours: -1, State: "copied"}
		entries, _ := os.ReadDir(filepath.Join(dir, "data"))
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".age") {
				cv.Entries++
			}
		}
		if info, err := os.Stat(filepath.Join(dir, v+".key.age")); err == nil {
			cv.Saved = info.ModTime().Format(time.RFC3339)
			cv.AgeHours = int(now.Sub(info.ModTime()).Hours())
			if !copySaved.IsZero() && info.ModTime().Before(copySaved) {
				cv.State = "older"
			}
		}
		if !vault.Exists(vault.WrappedPath(v)) && !vault.Exists(vault.KeyPath(v)) {
			cv.State = "not-here"
		} else if vault.Protected(v) && vaultSealedClassical(v) {
			cv.State = "classical"
		}
		list = append(list, cv)
	}
	for _, v := range vaultsOnThisPC() {
		if vault.Protected(v) && !slices.Contains(inCopy, v) {
			state := "missing"
			if vaultSealedClassical(v) {
				state = "classical"
			}
			list = append(list, SetupCopyVault{Name: v, AgeHours: -1, State: state})
		}
	}
	return list
}

// setupRestoreVault is lmice setup restore-vault --from COPYDIR: each vault
// of the copy put back where this PC keeps its vaults, never over a vault
// that is here.
func setupRestoreVault(opts cli.Options, args []string, out io.Writer) (err error) {
	from := ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--from" && i+1 < len(args):
			from = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--from="):
			from = strings.TrimPrefix(args[i], "--from=")
		default:
			return cli.UsageError("lmice setup restore-vault --from COPYDIR -n|-y (COPYDIR: the copy's folder, e.g. %OneDriveCommercial%\\lmice\\DEVICE)")
		}
	}
	if from == "" {
		return cli.UsageError("lmice setup restore-vault --from COPYDIR -n|-y (COPYDIR: the copy's folder, e.g. %OneDriveCommercial%\\lmice\\DEVICE)")
	}
	root := filepath.Join(from, setupVaultFolder)
	names := vaultsInCopy(root)
	if len(names) == 0 {
		return fmt.Errorf("no vault in %s", root)
	}
	if err := realDir(root); err != nil {
		return err
	}
	type restore struct {
		v       string
		files   map[string][]byte
		entries []string
	}
	var todo []restore
	var refused []string
	for _, v := range names {
		files, err := vaultCopyFiles(vaultCopyOf(root, v), v)
		if err != nil {
			refused = append(refused, fmt.Sprintf("%s (%v)", v, err))
			continue
		}
		if here := vaultHereAt(v); here != "" {
			refused = append(refused, fmt.Sprintf("%s (already on this PC: %s; nothing is put over it)", v, here))
			continue
		}
		r := restore{v: v, files: files}
		for rel := range files {
			if n, ok := strings.CutSuffix(strings.TrimPrefix(rel, "data/"), ".age"); ok && strings.HasPrefix(rel, "data/") {
				r.entries = append(r.entries, n)
			}
		}
		sort.Strings(r.entries)
		todo = append(todo, r)
	}
	for _, r := range refused {
		fmt.Fprintf(out, "Not put back: vault %s.\n", r)
	}
	if len(todo) == 0 {
		return errors.New("no vault of the copy can be put back")
	}
	var plan []string
	for _, r := range todo {
		plan = append(plan, fmt.Sprintf("%s (%d entr%s)", r.v, len(r.entries), plural(len(r.entries), "y", "ies")))
	}
	question := fmt.Sprintf("Put back from %s the vault(s) %s: each sealed key into %s and its entries into %s, still encrypted, never over a file that is there, each vault added to the vault settings with agents never?", from, strings.Join(plan, ", "), vault.KeyDir(), filepath.Dir(vault.DataDir("V")))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("setup.restore-vault", question, err) }()
	for _, r := range todo {
		if err := restoreOneVault(r.v, r.files); err != nil {
			return fmt.Errorf("vault %s: %w", r.v, err)
		}
		open := "VAULT/NAME"
		if len(r.entries) > 0 {
			open = r.v + "/" + r.entries[0]
		}
		fmt.Fprintf(out, "Put back the %s vault: %d entr%s. Open it once with lmice vault show %s to prove the passphrase; that also checks %s.pub belongs to its key.\n", r.v, len(r.entries), plural(len(r.entries), "y", "ies"), open, r.v)
		if !sealedVaultPQ(r.v, r.files) {
			fmt.Fprintf(out, "The %s vault is not post-quantum throughout: %s.\n", r.v, vaultClassicalWhy(r.v))
		}
	}
	return nil
}

// vaultCopyFiles reads vault v's folder in the copy as save wrote it, each
// file read once and checked as save checks it: its path in the folder to
// its bytes. Anything else in the folder refuses the vault, named, and so
// does a link or a junction anywhere in it (the folder, data\, a file).
func vaultCopyFiles(dir, v string) (map[string][]byte, error) {
	if err := realDir(dir); err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	take := func(rel, p string) error {
		max := int64(vaultEntryMax)
		switch {
		case rel == v+".key.age":
			max = vaultKeyMax
		case rel == v+".pub":
			max = vaultPubMax
		case strings.HasSuffix(rel, ".toml"):
			max = vaultMetaMax
		}
		if !vaultPartKnown(v, rel) {
			return errors.New(vaultPartRefused(v, rel, nil))
		}
		raw, err := readNoLink(p, max)
		if err != nil {
			return fmt.Errorf("%s: %v", rel, err)
		}
		if why := vaultPartRefused(v, rel, raw); why != "" {
			return errors.New(why)
		}
		files[rel] = raw
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Name() != "data" {
			if err := take(e.Name(), filepath.Join(dir, e.Name())); err != nil {
				return nil, err
			}
			continue
		}
		data := filepath.Join(dir, "data")
		if err := realDir(data); err != nil {
			return nil, err
		}
		inside, err := os.ReadDir(data)
		if err != nil {
			return nil, err
		}
		for _, d := range inside {
			if err := take("data/"+d.Name(), filepath.Join(data, d.Name())); err != nil {
				return nil, err
			}
		}
	}
	if files[v+".key.age"] == nil {
		return nil, fmt.Errorf("%s.key.age is not in it", v)
	}
	return files, nil
}

// vaultHereAt names what this PC has of vault v already, "" for nothing:
// a key, plain or sealed, its public half, or an entry in its data folder.
func vaultHereAt(v string) string {
	for _, p := range []string{vault.KeyPath(v), vault.WrappedPath(v), filepath.Join(vault.KeyDir(), v+".pub")} {
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	entries, _ := os.ReadDir(vault.DataDir(v))
	if len(entries) > 0 {
		return vault.DataDir(v)
	}
	return ""
}

// writeNewFile writes bytes to a path that is not there (O_EXCL), never
// over a file or through a link.
func writeNewFile(p string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// restoreOneVault puts one vault back from the bytes read and checked: its
// entries into a folder beside its place, renamed into place, then its
// public half and its sealed key, none over a file (O_EXCL); then the vault
// settings name it, agents never.
func restoreOneVault(v string, files map[string][]byte) error {
	data := vault.DataDir(v)
	fresh := data + ".restore-new"
	if err := os.RemoveAll(fresh); err != nil {
		return err
	}
	if err := os.MkdirAll(fresh, 0o700); err != nil {
		return err
	}
	for rel, raw := range files {
		if name, ok := strings.CutPrefix(rel, "data/"); ok {
			if err := writeNewFile(filepath.Join(fresh, name), raw); err != nil {
				_ = os.RemoveAll(fresh)
				return err
			}
		}
	}
	_ = os.Remove(data) // an empty folder vault init made; one with files stays and the rename fails
	if err := fileops.RenameSoon(fresh, data); err != nil {
		_ = os.RemoveAll(fresh)
		return err
	}
	pub := filepath.Join(vault.KeyDir(), v+".pub")
	if raw, ok := files[v+".pub"]; ok {
		if err := writeNewFile(pub, raw); err != nil {
			_ = os.RemoveAll(data)
			return err
		}
	}
	if err := writeNewFile(vault.WrappedPath(v), files[v+".key.age"]); err != nil {
		// No half vault left behind: the entries and public half just put
		// there go again (the copy keeps them), so a later restore is not
		// refused.
		_ = os.RemoveAll(data)
		if _, ok := files[v+".pub"]; ok {
			_ = os.Remove(pub)
		}
		return err
	}
	return vault.ConfigUpdate(func(c *vault.Config, readErr error) (bool, error) {
		if readErr != nil && vault.Here() {
			return false, readErr
		}
		if slices.Contains(c.Vaults, v) && c.Agents[v] == "never" {
			return false, nil
		}
		if !slices.Contains(c.Vaults, v) {
			c.Vaults = append(c.Vaults, v)
		}
		if c.Agents == nil {
			c.Agents = map[string]string{}
		}
		c.Agents[v] = "never"
		return true, nil
	})
}
