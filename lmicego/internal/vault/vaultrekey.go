package vault

// lmice vault rekey VAULT --pq: a new post-quantum key for a vault that
// exists, every entry encrypted again to it.
//
// Why: an X25519 vault's public half (VAULT.pub) and each entry's header are
// in every copy of the vault (lmice setup save's, a stolen disk's). A
// quantum computer could later derive the private key from them and open
// every entry, the passphrase never asked: harvest now, decrypt later. age
// 1.3 has post-quantum keys (age-keygen -pq: hybrid ML-KEM-768 + X25519,
// recipient age1pq1...), and age refuses to mix the two kinds in one file,
// so every entry is encrypted again, to the new key alone.
//
// The steps, each looked at again by a run after an interruption:
//
//  1. Prepare, the old vault untouched: the old key opened (a protected
//     vault's with its passphrase, age asks once, so only a person at this
//     terminal runs it; the agents' plain vault needs none), a new pq key made
//     in memory, each entry decrypted to memory, encrypted to the new key
//     into VAULT.rekey-new beside the vault's folder, the bytes read back and
//     opened again with the new key. Then the new key: sealed with a
//     passphrase (age asks twice to set it and once more to check it opens
//     to the same key), or for a plain vault written as VAULT.key.rekey-new;
//     its public half as VAULT.pub.rekey-new.
//     An interruption here leaves the old vault as it was; the next run
//     removes these parts and starts again.
//  2. The swap, recorded first in VAULT.rekey-commit: the old folder renamed
//     to VAULT.bak-DATE (kept until the person checks), the new one into
//     place; the old key kept as VAULT.key.bak-DATE.age (a protected one
//     still sealed with the old passphrase; a plain one encrypted to the new
//     key) and the new one into place; VAULT.pub last. Interrupted, the next
//     run finishes these renames before anything else, with no passphrase.
//  3. One entry opened from its place with the new key, to prove it works.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const vaultRekeySchema = "linuxmice.vault.rekey.v1"

// VaultRekeyReport is what rekey did. Sealed: a plain vault whose new key
// this rekey sealed with the new passphrase (a rekey of several vaults with
// --generate).
type VaultRekeyReport struct {
	Schema         string   `json:"schema_version"`
	Vault          string   `json:"vault"`
	PostQuantum    bool     `json:"post_quantum"`
	Protected      bool     `json:"protected"`
	Sealed         bool     `json:"sealed,omitempty"`
	EncryptedAgain []string `json:"encrypted_again"`
	OldKey         string   `json:"old_key"`
	OldData        string   `json:"old_data"`
	Checked        string   `json:"checked"`
	Detail         string   `json:"detail"`
}

// vaultRekeyParts are the paths rekey writes beside the vault.
type vaultRekeyParts struct {
	data, newData, key, newKey, pub, newPub, commit string
	// oldKeyNew: a plain vault's old key, encrypted to the new one, until
	// the swap names it VAULT.key.bak-DATE.age.
	oldKeyNew string
}

func vaultRekeyPaths(v string) vaultRekeyParts {
	p := vaultRekeyParts{data: DataDir(v), pub: PubPath(v), commit: filepath.Join(KeyDir(), v+".rekey-commit")}
	p.newData = p.data + ".rekey-new"
	p.newPub = p.pub + ".rekey-new"
	if Protected(v) {
		p.key = WrappedPath(v)
	} else {
		p.key = KeyPath(v)
	}
	p.newKey = p.key + ".rekey-new"
	p.oldKeyNew = KeyPath(v) + ".old.rekey-new"
	return p
}

// vaultRekey is `lmice vault rekey VAULT --pq`.
//
// generate (a protected vault only): lmice makes the new passphrase, shows
// it once and has it typed back once, and gives it to age by batchpass, so
// age asks only for the current passphrase.
func vaultRekey(opts cli.Options, v string, pq, generate bool, say io.Writer) (r VaultRekeyReport, err error) {
	r = VaultRekeyReport{Schema: vaultRekeySchema, Vault: v, EncryptedAgain: []string{}}
	if !pq {
		return r, cli.UsageError("lmice vault rekey VAULT --pq -n|-y: rekey makes a post-quantum key (--pq), the one kind it makes")
	}
	c, err := ReadConfig()
	if err != nil {
		return r, err
	}
	if !slices.Contains(c.Vaults, v) {
		return r, cli.UsageError(fmt.Sprintf("no vault %q; vaults: %s", v, strings.Join(c.Vaults, ", ")))
	}
	protected := Protected(v)
	r.Protected = protected
	if protected && !Person() {
		return r, fmt.Errorf("rekeying the protected %s vault is the owner's, at a terminal of this PC: age asks for its passphrase there, and lmice never gives it to an agent or a program", v)
	}
	// A plain vault's rekey opens every entry: an agent may do it only where
	// the owner lets agents use the vault without asking.
	if !protected && !Person() {
		switch vaultPolicy(v) {
		case "never":
			return r, fmt.Errorf("agents may not use the %s vault (the owner set it to never; lmice vault agents %s use|ask|never), so its rekey is the owner's, at a terminal; nothing was changed", v, v)
		case "ask":
			return r, fmt.Errorf("the %s vault asks before agents use it, and only a person at a terminal answers: run lmice vault rekey %s --pq -y yourself in a terminal; nothing was changed", v, v)
		}
	}
	if generate && !protected {
		return r, cli.UsageError(fmt.Sprintf("the %s vault has a plain key and no passphrase, so --generate has nothing to make; to seal it with one: lmice vault protect %s --generate -y", v, v))
	}
	if generate && opts.JSON {
		return r, cli.UsageError("--generate shows the passphrase on this terminal, so it takes no -o json")
	}
	// One writer at a time: an add or remove during the rekey would be lost
	// by its swap (vaultlock.go).
	unlock, err := vaultLockRekey(v)
	if err != nil {
		return r, err
	}
	defer unlock()
	parts := vaultRekeyPaths(v)

	// A swap that began finishes first: it needs no passphrase.
	if Exists(parts.commit) {
		if vaultRekeySealing(v) && !Person() {
			return r, fmt.Errorf("the %s vault's rekey stopped during a swap that seals it with a passphrase, and changing a vault's protection is the owner's, at a terminal of this PC: run lmice vault rekey %s --pq -y there to finish it; nothing was changed", v, v)
		}
		question := fmt.Sprintf("Finish the %s vault's rekey that stopped during its swap: the renames it recorded in %s are done (the old folder and key kept as it named them)?", v, parts.commit)
		if err := cli.Approve(opts, question); err != nil {
			return r, err
		}
		defer func() { changes.RecordApproved("vault.rekey", question, err) }()
		if err := vaultRekeyFinish(v, parts); err != nil {
			return r, err
		}
		r.PostQuantum, _ = PostQuantum(v)
		KexForget()
		r.Detail = fmt.Sprintf("the %s vault's rekey is finished: its swap was done; open one entry to check it (lmice vault show %s/NAME)", v, v)
		return r, nil
	}

	if Exists(KeyPath(v)) && Exists(WrappedPath(v)) {
		return r, fmt.Errorf("the %s vault has a plain key and a sealed one: a lmice vault protect %s has not finished; run it again first, then this", v, v)
	}
	if !Exists(parts.key) {
		return r, fmt.Errorf("no key for the %s vault: lmice vault init", v)
	}
	if already, err := vaultDonePQ(v); err != nil {
		return r, err
	} else if already {
		r.PostQuantum = true
		r.Detail = fmt.Sprintf("the %s vault's key is post-quantum already (age1pq1...), and so is every entry; nothing to do", v)
		return r, nil
	}
	if err := vaultAgePQReady(); err != nil {
		return r, err
	}
	// The backup key must be of the same kind: age encrypts no file to an
	// X25519 and a post-quantum recipient together.
	if c.BackupRecipient != "" && !KeepsDataHere() && !agefile.RecipientPQ(c.BackupRecipient) {
		return r, fmt.Errorf("nothing was changed: vault.toml's backup_recipient is X25519 (age1...), and age encrypts no file to it and a post-quantum key together, as the X25519 one would leave each entry open to a quantum computer; make the backup key post-quantum first (age-keygen -pq where it is kept, its age1pq1... public half as backup_recipient), then run this again")
	}
	names := vaultSecretNames(v)
	date := time.Now().Format("2006-01-02")
	oldData := BakName(parts.data + ".bak-" + date)
	oldKey := vaultKeyBakName(v, date)
	how := "no passphrase: it is the plain vault agents use, and its new key stays plain as the old one"
	keyWord := fmt.Sprintf("the old plain key kept encrypted to the new one as %s", filepath.Base(oldKey))
	if protected {
		how = "age asks on this terminal four times: once for the current passphrase (to open the old key), twice for the new one (it may be the same), once more to check the new sealed key opens; age seals with a passphrase only by asking it twice, so these cannot be fewer (with --generate: twice, the current passphrase and the new one typed back)"
		if generate {
			how = fmt.Sprintf("age asks on this terminal once, for the current passphrase (to open the old key); then lmice makes the new passphrase (%s), shows it once to store in your password manager and asks it typed back once, and age takes it without asking", passphraseStrength(passphraseDefaultWords))
		}
		keyWord = fmt.Sprintf("the old sealed key kept as it is as %s", filepath.Base(oldKey))
	}
	question := fmt.Sprintf("Rekey the %s vault to a post-quantum key (age1pq1..., ML-KEM-768 + X25519): each of its %d secret(s) decrypted to memory and encrypted again to a new key into %s, never written plain; then the folder swapped in whole, the old one kept as %s until you check it, %s, %s.pub replaced last; %s?", v, len(names), filepath.Base(parts.newData), filepath.Base(oldData), keyWord, v, how)
	if err := cli.Approve(opts, question); err != nil {
		return r, err
	}
	defer func() { changes.RecordApproved("vault.rekey", question, err) }()

	if err := vaultRekeyClear(v); err != nil {
		return r, err
	}

	// 1. The old key.
	var old vaultIdentity
	if protected {
		key, err := vaultRekeyOpenOld(v, parts.key, "First", say)
		if err != nil {
			return r, err
		}
		defer Wipe(key)
		old = vaultIdentity{key: key}
	} else {
		old = vaultIdentity{file: parts.key}
	}

	// The new passphrase, made and typed back before any work.
	sealer := vaultSealer{}
	if generate {
		if sealer, err = vaultGeneratedSealer(v); err != nil {
			return r, err
		}
		defer sealer.done()
	}
	job := vaultRekeyJob{v: v, protected: protected, seal: protected, parts: parts, names: names, oldData: oldData, oldKey: oldKey, old: old}
	return vaultRekeyRun(job, sealer, c, say)
}

// vaultRekeyJob is one vault's rekey, its checks passed and its old key
// open.
type vaultRekeyJob struct {
	v string
	// protected: its key is sealed with a passphrase now. seal: its new
	// key is sealed (a protected vault's always; a plain one's when a rekey
	// of several vaults with --generate seals it with the new passphrase).
	protected, seal bool
	parts           vaultRekeyParts
	names           []string
	oldData, oldKey string
	old             vaultIdentity
}

// vaultRekeyOpenOld opens a protected vault's old key: age asks for its
// passphrase as it is now, the vault named, and the key's public half must
// be VAULT.pub's.
func vaultRekeyOpenOld(v, path, lead string, say io.Writer) ([]byte, error) {
	fmt.Fprintf(say, "%s age asks for the %s vault's passphrase as it is now: the one you chose when you sealed it (lmice vault protect %s), the one lmice vault show %s/NAME asks for. It opens the old key; nothing is changed if it does not.\n", lead, v, v, v)
	key, err := vaultOpenKey(path)
	if err != nil {
		return nil, err
	}
	if err := vaultCheckPub(v, key); err != nil {
		Wipe(key)
		return nil, err
	}
	return key, nil
}

// vaultRekeyClear removes what a run before left unswapped: copies of the
// entries to a key that was never put in place, and WritePrivate's .new
// temporaries of them (the commit record is not there: a swap that began
// is finished first).
func vaultRekeyClear(v string) error {
	commit := vaultRekeyPaths(v).commit
	for _, p := range vaultRekeyPartPaths(v) {
		if p == commit {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("%s, left by a rekey that stopped before its swap, could not be removed: %v", p, err)
		}
	}
	return nil
}

// LocalClassical counts this machine's entries of vault v whose age
// header carries a classical stanza (X25519, ssh-...), read as Attention
// reads them (countEntries: the header only, never a body; a file not read
// as age is not counted). An entry written to an old key after a rekey, or
// put back from an old copy, has one though V.pub is age1pq1.
func LocalClassical(v string) int {
	_, classical := agefile.CountEntries(DataDir(v))
	return classical
}

// vaultDonePQ: vault v is post-quantum throughout here, so a rekey to
// post-quantum has nothing to do: its key is age1pq1 (V.pub) and no entry
// carries an X25519 stanza. A vault whose key is and whose entries are not
// is rekeyed, which encrypts every entry again.
func vaultDonePQ(v string) (bool, error) {
	pq, err := PostQuantum(v)
	if err != nil || !pq {
		return false, err
	}
	return LocalClassical(v) == 0, nil
}

// vaultRekeySealing: the swap a commit record names seals the vault (a
// plain vault sealed by a rekey of several), which only a person finishes,
// as only a person changes a vault's protection.
func vaultRekeySealing(v string) bool {
	sealed, plain := WrappedPath(v), KeyPath(v)
	return !Protected(v) && (Exists(sealed+".rekey-new") || Exists(sealed) && Exists(plain))
}

// vaultRekeyRun is a rekey's work after its checks, its question and its
// old key: the new key in memory, each entry encrypted again to it into the
// new folder and checked, the new key beside the old one (sealed with the
// sealer's passphrase, or plain), the swap, and the proof. Before the swap a
// failure removes every part and changes nothing.
func vaultRekeyRun(job vaultRekeyJob, sealer vaultSealer, c Config, say io.Writer) (r VaultRekeyReport, err error) {
	v, parts, names, old := job.v, job.parts, job.names, job.old
	r = VaultRekeyReport{Schema: vaultRekeySchema, Vault: v, Protected: job.protected, Sealed: job.seal && !job.protected, EncryptedAgain: []string{}}
	oldData, oldKey := job.oldData, job.oldKey

	// 2. The new key, in memory.
	newKey, err := vaultNewKey()
	if err != nil {
		return r, err
	}
	defer Wipe(newKey)
	recipient, err := vaultRecipientOf(newKey)
	if err != nil {
		return r, err
	}
	if !agefile.RecipientPQ(recipient) {
		return r, errors.New("the new key's public half is not post-quantum (age1pq1...); nothing was changed: " + ageUpdate())
	}
	fresh := vaultIdentity{key: newKey}
	args, err := vaultRecipientArgs(v, recipient, c)
	if err != nil {
		return r, err
	}

	// 3. Each entry, to the new folder, checked.
	failed := func(e error) (VaultRekeyReport, error) {
		// The new folder, keys and public half, the old plain key's archive
		// (encrypted to a key never put in place), and their .new
		// temporaries.
		for _, p := range vaultRekeyPartPaths(v) {
			if p != parts.commit {
				_ = os.RemoveAll(p)
			}
		}
		return r, e
	}
	if err := os.MkdirAll(parts.newData, 0o700); err != nil {
		return failed(err)
	}
	for _, name := range names {
		if err := vaultRekeyEntry(v, name, parts.newData, old, fresh, args); err != nil {
			return failed(fmt.Errorf("nothing was changed: %s/%s: %v", v, name, err))
		}
		r.EncryptedAgain = append(r.EncryptedAgain, v+"/"+name)
	}
	// Each secret's plain part, as it is.
	for _, name := range names {
		_, meta := Files(v, name)
		raw, err := os.ReadFile(meta)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			err = vaultWriteChecked(filepath.Join(parts.newData, name+".toml"), raw)
		}
		if err != nil {
			return failed(fmt.Errorf("nothing was changed: %s/%s's plain part: %v", v, name, err))
		}
	}

	// 4. The new key, beside the old one: sealed, or plain.
	if job.seal {
		if sealer.phrase == nil {
			fmt.Fprintf(say, "age now asks for the %s vault's new passphrase, twice (it may be the one you have). lmice never sees it: take a long one from a password manager (16 characters or more), or let lmice make one (--generate); left empty, age makes one and shows it once, to keep.\n", v)
		}
		sealed, err := sealer.seal(newKey)
		if err != nil {
			return failed(err)
		}
		if !bytes.HasPrefix(sealed, []byte("age-encryption.org/v1")) {
			return failed(errors.New("age gave no sealed key; nothing was changed"))
		}
		if err := vaultWriteChecked(parts.newKey, sealed); err != nil {
			return failed(err)
		}
		if sealer.phrase == nil {
			fmt.Fprintf(say, "age asks once more, to check the new passphrase opens the new sealed key.\n")
		}
		back, err := sealer.open(parts.newKey)
		same := err == nil && bytes.Equal(back, newKey)
		Wipe(back)
		if !same {
			return failed(fmt.Errorf("the new sealed key did not open to the new key (%v); nothing was changed: run this again", err))
		}
	} else {
		text := []byte(fmt.Sprintf("# created: %s\n# public key: %s\n%s\n", time.Now().Format(time.RFC3339), recipient, newKey))
		err := vaultWriteChecked(parts.newKey, text)
		Wipe(text)
		if err != nil {
			return failed(err)
		}
	}
	if !job.protected {
		// The old plain key, kept encrypted to the new one, read back.
		oldText, err := os.ReadFile(parts.key)
		if err != nil {
			return failed(err)
		}
		defer Wipe(oldText)
		sealed, err := Age(args, oldText)
		if err != nil {
			return failed(err)
		}
		if err := vaultWriteChecked(parts.oldKeyNew, sealed); err != nil {
			return failed(err)
		}
		in := append(slices.Clone(newKey), '\n')
		back, err := Age([]string{"-d", "-i", "-", parts.oldKeyNew}, in)
		Wipe(in)
		same := err == nil && bytes.Equal(back, oldText)
		Wipe(back)
		if !same {
			return failed(fmt.Errorf("%s does not hold the old key (%v); nothing was changed", parts.oldKeyNew, err))
		}
	}
	if err := vaultWriteChecked(parts.newPub, []byte(recipient+"\n")); err != nil {
		return failed(err)
	}

	// 5. The swap, recorded first so an interruption is finished by a run
	// after.
	record := fmt.Sprintf("old_data = %s\nold_key = %s\n", toml.Quote(oldData), toml.Quote(oldKey))
	if err := WritePrivate(parts.commit, []byte(record)); err != nil {
		return failed(err)
	}
	if err := vaultRekeyFinish(v, parts); err != nil {
		return r, err
	}
	r.OldData, r.OldKey = oldData, oldKey

	// 6. Proof: the new key opens an entry from its place, and VAULT.pub is
	// its public half.
	if pq, err := PostQuantum(v); err != nil || !pq {
		return r, fmt.Errorf("the swap is done, but %s.pub is not post-quantum (%v): the old vault is in %s and %s", v, err, oldData, oldKey)
	}
	if n := LocalClassical(v); n > 0 {
		return r, fmt.Errorf("the swap is done, but %d of %s's entries still carry an X25519 stanza: the old vault is in %s and %s", n, v, oldData, oldKey)
	}
	r.PostQuantum = true
	// Attention's kept post-quantum answer named this vault classical.
	KexForget()
	if len(names) > 0 {
		p, err := vaultOpenWith(v, names[0], fresh)
		p.Password, p.TOTP, p.Note = "", "", ""
		if err != nil {
			return r, fmt.Errorf("the swap is done, but %s/%s does not open with the new key (%v): the old vault is in %s and %s", v, names[0], err, oldData, oldKey)
		}
		r.Checked = v + "/" + names[0]
	}
	opened := "no entry to open"
	if r.Checked != "" {
		opened = r.Checked + " opened with the new key"
	}
	sealedNow := ""
	if r.Sealed {
		sealedNow = ", sealed with the new passphrase (agents can no longer open it, and each use asks for the passphrase)"
	}
	r.Detail = fmt.Sprintf("the %s vault's key is post-quantum (age1pq1...)%s: %d secret(s) encrypted again to it, %s. Kept until you check: the old folder %s and the old key %s (both open only with the old key, so remove them once lmice vault show %s/NAME works)", v, sealedNow, len(r.EncryptedAgain), opened, oldData, oldKey, v)
	return r, nil
}

// vaultKeyBakName is the free name for vault v's old key of this date:
// VAULT.key.bak-DATE.age, else VAULT.key.bak-DATE-1.age, -2...; each ends in
// .age, as lmice secrets knows lmice's own (a protect of the same day keeps
// its old key under the first).
func vaultKeyBakName(v, date string) string {
	name := filepath.Join(KeyDir(), v+".key.bak-"+date+".age")
	for n := 1; Exists(name); n++ {
		name = filepath.Join(KeyDir(), fmt.Sprintf("%s.key.bak-%s-%d.age", v, date, n))
	}
	return name
}

// vaultRekeyEntry decrypts one entry with the old key to memory, checks it
// was written as that secret, encrypts it to the new key, writes it into
// dir, reads the bytes back and opens them with the new key to the same
// text.
func vaultRekeyEntry(v, name, dir string, old, fresh vaultIdentity, args []string) error {
	secret, _ := Files(v, name)
	var plain []byte
	var err error
	if old.file != "" {
		plain, err = Age([]string{"-d", "-i", old.file, secret}, nil)
	} else {
		in := append(slices.Clone(old.key), '\n')
		plain, err = Age([]string{"-d", "-i", "-", secret}, in)
		Wipe(in)
	}
	if err != nil {
		return fmt.Errorf("it does not open with the old key: %v", err)
	}
	defer Wipe(plain)
	if p, err := vaultParsePayload(v, name, plain); err != nil {
		return err
	} else {
		p.Password, p.TOTP, p.Note = "", "", ""
	}
	encrypted, err := Age(args, plain)
	if err != nil {
		return err
	}
	target := filepath.Join(dir, name+".age")
	if err := vaultWriteChecked(target, encrypted); err != nil {
		return err
	}
	in := append(slices.Clone(fresh.key), '\n')
	back, err := Age([]string{"-d", "-i", "-", target}, in)
	Wipe(in)
	same := err == nil && bytes.Equal(back, plain)
	Wipe(back)
	if !same {
		return fmt.Errorf("its new file does not open with the new key to the same secret (%v)", err)
	}
	return nil
}

// vaultWriteChecked writes a new file, private, and reads it back: the bytes
// on disk must be the bytes given.
func vaultWriteChecked(path string, data []byte) error {
	if err := WritePrivate(path, data); err != nil {
		return err
	}
	back, err := os.ReadFile(path)
	same := err == nil && bytes.Equal(back, data)
	Wipe(back)
	if !same {
		return fmt.Errorf("%s does not hold what was written (%v)", path, err)
	}
	return nil
}

// vaultRekeyBetween runs between the folder's swap and the key's (a
// variable: a test stops the swap there, as a power cut would).
var vaultRekeyBetween = func() error { return nil }

// vaultRekeyFinish does the swap the commit record names, each step only
// when it is still to do, so a run after an interruption finishes it.
func vaultRekeyFinish(v string, parts vaultRekeyParts) error {
	raw, err := os.ReadFile(parts.commit)
	if err != nil {
		return err
	}
	top, _, _, err := readTOMLDoc(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %v", parts.commit, err)
	}
	oldData, _ := top["old_data"].(string)
	oldKey, _ := top["old_key"].(string)
	if oldData == "" || oldKey == "" || filepath.Dir(oldKey) != KeyDir() || filepath.Dir(oldData) != filepath.Dir(parts.data) {
		return fmt.Errorf("%s does not name the old folder and key beside the vault; nothing was renamed", parts.commit)
	}
	// A plain vault's old key, kept encrypted to the new one.
	if Exists(parts.oldKeyNew) {
		if err := fileops.RenameSoon(parts.oldKeyNew, oldKey); err != nil {
			return fmt.Errorf("the %s vault's old key could not be kept as %s (run this again to finish): %v", v, oldKey, err)
		}
	}
	// The folder.
	if fileops.IsDir(parts.newData) {
		if fileops.IsDir(parts.data) {
			if err := fileops.RenameSoon(parts.data, oldData); err != nil {
				return fmt.Errorf("the %s vault's folder could not be moved aside (close what holds it, then run this again): %v", v, err)
			}
		}
		if err := fileops.RenameSoon(parts.newData, parts.data); err != nil {
			return fmt.Errorf("the %s vault's new folder could not be put in place (run this again to finish): %v", v, err)
		}
	}
	if err := vaultRekeyBetween(); err != nil {
		return err
	}
	// The key: the sealed key, or the plain one.
	sealed, plain := WrappedPath(v), KeyPath(v)
	switch {
	case Exists(sealed + ".rekey-new"):
		if Exists(sealed) {
			if err := fileops.RenameSoon(sealed, oldKey); err != nil {
				return fmt.Errorf("the %s vault's old sealed key could not be moved aside (run this again to finish): %v", v, err)
			}
		}
		if err := fileops.RenameSoon(sealed+".rekey-new", sealed); err != nil {
			return fmt.Errorf("the %s vault's new sealed key could not be put in place (run this again to finish): %v", v, err)
		}
	case Exists(plain + ".rekey-new"):
		// The old plain key is kept encrypted to the new one already
		// (oldKey); its plain file is overwritten and removed, as protect
		// does.
		wiping := plain + ".wiping"
		if Exists(plain) {
			if err := fileops.RenameSoon(plain, wiping); err != nil {
				return fmt.Errorf("the %s vault's old key could not be moved aside (run this again to finish): %v", v, err)
			}
		}
		if err := fileops.RenameSoon(plain+".rekey-new", plain); err != nil {
			return fmt.Errorf("the %s vault's new key could not be put in place (run this again to finish): %v", v, err)
		}
	}
	// A plain vault sealed by this rekey: its sealed key is in place, so
	// its plain old key goes, as protect's does, once its archive (encrypted
	// to the new key) is there.
	if Exists(sealed) && Exists(plain) {
		if !Exists(oldKey) {
			return fmt.Errorf("the %s vault's new sealed key is in place, but its old key's archive %s is not there, so its plain key %s stays; nothing more was changed", v, oldKey, plain)
		}
		if err := fileops.RenameSoon(plain, plain+".wiping"); err != nil {
			return fmt.Errorf("the %s vault's old plain key could not be moved aside (close what holds it, then run this again): %v", v, err)
		}
	}
	if wiping := plain + ".wiping"; Exists(wiping) && (Exists(plain) || Exists(sealed)) {
		if err := vaultWipeFile(wiping); err != nil {
			return fmt.Errorf("the %s vault is rekeyed, but its old plain key %s could not be removed: %v (it is kept encrypted in %s; close what holds it, then run this again)", v, wiping, err, oldKey)
		}
	}
	// A sealed vault is never agents': say so in its policy, as protect
	// does (a protected vault's says so already).
	if Exists(sealed) && !Exists(plain) {
		if err := vaultConfigSetNever(v); err != nil {
			return fmt.Errorf("the %s vault is sealed, but its agents policy could not be set to never (run this again to finish): %v", v, err)
		}
	}
	// The public half, last.
	if Exists(parts.newPub) {
		if err := fileops.RenameSoon(parts.newPub, parts.pub); err != nil {
			return fmt.Errorf("the %s vault's new public half could not be put in place (run this again to finish): %v", v, err)
		}
	}
	return os.Remove(parts.commit)
}

// vaultRekeyText is rekey's answer for a person.
func vaultRekeyText(r VaultRekeyReport) string {
	return r.Detail
}
