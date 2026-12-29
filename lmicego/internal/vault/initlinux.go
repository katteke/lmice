package vault

// Linux vault init, protect and open (ported from vault.rs and vault_key.rs):
//   - init: a key per vault, vault.toml, 0700/0600 modes, binding older secrets
//   - protect: passphrase-sealed key (scrypt via filippo.io/age), moving what
//     agents use to the agents' vault, re-encrypting the rest, archiving and
//     wiping the plain key
//   - open: verifying the passphrase and handing the opened key to the GUI on
//     stdout (never to an agent)

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"filippo.io/age"

	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const minPassphrase = 16

// BackupRecipientPath returns the path of the fleet backup key's public half
// from an integration's component (components/*.toml's [bridge]
// backup_recipient), or "" when none names one. Wired by main.
var BackupRecipientPath = func() string { return "" }

// scryptWorkFactor is the scrypt work factor for sealing a vault key (0 uses
// filippo.io/age's default, matching the age CLI; tests may lower it).
var scryptWorkFactor = 0

// scryptSeal encrypts plain with age's scrypt passphrase mode.
func scryptSeal(plain, passphrase []byte) ([]byte, error) {
	r, err := age.NewScryptRecipient(string(passphrase))
	if err != nil {
		return nil, err
	}
	if scryptWorkFactor > 0 {
		r.SetWorkFactor(scryptWorkFactor)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// scryptOpen decrypts sealed with age's scrypt passphrase mode.
func scryptOpen(sealed, passphrase []byte) ([]byte, error) {
	id, err := age.NewScryptIdentity(string(passphrase))
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(sealed), id)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// openWithKey opens VAULT's encrypted key file with its passphrase, returning
// the age secret key line in memory (caller wipes it).
func openWithKey(v string, passphrase []byte) ([]byte, error) {
	return openWithKeyFile(v, WrappedPath(v), passphrase)
}

func openWithKeyFile(v, path string, passphrase []byte) ([]byte, error) {
	holdPrivately()
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plain, err := scryptOpen(sealed, passphrase)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) || strings.Contains(err.Error(), "incorrect") {
			return nil, fmt.Errorf("that is not the passphrase of the %s vault; nothing was opened", v)
		}
		return nil, fmt.Errorf("age: %v", err)
	}
	defer Wipe(plain)
	for _, line := range strings.Split(string(plain), "\n") {
		if line = strings.TrimSpace(line); agefile.SecretLine(line) {
			return []byte(line), nil
		}
	}
	return nil, fmt.Errorf("%s holds no age key", path)
}

// askPassphrase reads a passphrase: the first line of stdin from the GUI, or
// typed at a person's terminal without echo. Never an agent's.
func (u *use) askPassphrase(prompt string) ([]byte, error) {
	holdPrivately()
	var line string
	switch whoAsks() {
	case askAgent:
		return nil, errors.New("a vault's passphrase is the owner's to type, never an agent's")
	case askGUI:
		raw, err := readLineLimited(u.in, 4096)
		if err != nil && len(raw) == 0 {
			return nil, fmt.Errorf("read the passphrase: %w", err)
		}
		line = string(raw)
		Wipe(raw)
	case askPerson:
		if !stdinTerminal() {
			return nil, errors.New("type the passphrase at a terminal")
		}
		fmt.Fprintf(os.Stderr, "%s (not shown): ", prompt)
		stty := func(arg string) {
			cmd := exec.Command("stty", arg)
			cmd.Stdin = os.Stdin
			_ = cmd.Run()
		}
		stty("-echo")
		raw, err := u.in.ReadBytes('\n')
		stty("echo")
		fmt.Fprintln(os.Stderr)
		if err != nil && len(raw) == 0 {
			return nil, fmt.Errorf("read the passphrase: %w", err)
		}
		line = string(raw)
		Wipe(raw)
	}
	trimmed := strings.TrimRight(line, "\n\r")
	if trimmed == "" {
		return nil, errors.New("no passphrase given; nothing changed")
	}
	if strings.ContainsFunc(trimmed, unicode.IsControl) {
		return nil, errors.New("a passphrase is one line of text")
	}
	return []byte(trimmed), nil
}

// readLineLimited reads one line up to limit bytes from r.
func readLineLimited(r io.Reader, limit int) ([]byte, error) {
	var out []byte
	one := make([]byte, 1)
	defer Wipe(one)
	for len(out) < limit {
		n, err := r.Read(one)
		if n == 1 {
			out = append(out, one[0])
			if one[0] == '\n' {
				return out, nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
	}
	return out, nil
}

// newPassphrase reads a new passphrase (twice at a terminal, once from the
// GUI which asked twice) and enforces the minimum length.
func (u *use) newPassphrase(v string) ([]byte, error) {
	pass, err := u.askPassphrase(fmt.Sprintf("a new passphrase for the %s vault", v))
	if err != nil {
		return nil, err
	}
	if len([]rune(string(pass))) < minPassphrase {
		Wipe(pass)
		return nil, fmt.Errorf("the passphrase needs at least %d characters (one your password manager makes is best); nothing changed", minPassphrase)
	}
	if whoAsks() == askPerson {
		again, err := u.askPassphrase("the same passphrase again")
		if err != nil {
			Wipe(pass)
			return nil, err
		}
		same := bytes.Equal(pass, again)
		Wipe(again)
		if !same {
			Wipe(pass)
			return nil, errors.New("the two passphrases differ; nothing changed")
		}
	}
	return pass, nil
}

// ---------------------------------------------------------------- init

// initLinux is `lmice vault init` on Linux: a key per vault and vault.toml;
// keeps what exists, tightens modes and binds older secrets.
func (u *use) initLinux(out io.Writer) error {
	question := fmt.Sprintf("Create the vaults' keys (%s)? Keys that exist are kept.", strings.Join(Names(), ", "))
	plan := strings.TrimSpace(strings.Split(question, "?")[0])
	execute := false
	switch {
	case u.opts.DryRun:
		fmt.Fprintf(os.Stderr, "dry run, would: %s\n", plan)
		u.plan = []string{plan, question}
		execute = false
	case u.opts.Yes:
		u.note(question)
		execute = true
	case !stdinTerminal() || !stderrTerminal():
		fmt.Fprintf(os.Stderr, "needs approval: %s\n", plan)
		return cli.ErrNeedsApproval
	default:
		fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
		line, _ := u.in.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes", "j", "ja":
			u.note(question)
			execute = true
		default:
			return cli.ErrDeclined
		}
	}
	msg, err := linuxInit(execute)
	if err != nil {
		return err
	}
	return say(u.opts, out, msg)
}

func linuxInit(execute bool) (string, error) {
	vaults := Names()
	if !execute {
		var missing []string
		for _, v := range vaults {
			if !fileExists(KeyPath(v)) && !fileExists(WrappedPath(v)) {
				missing = append(missing, v)
			}
		}
		cfgNote := ""
		if !fileExists(ConfigPath()) {
			cfgNote = " and vault.toml"
		}
		if len(missing) == 0 && cfgNote == "" {
			return "the vaults are set up; nothing to do", nil
		}
		list := "none"
		if len(missing) > 0 {
			list = strings.Join(missing, ", ")
		}
		return fmt.Sprintf("would make keys for: %s%s; run `lmice vault init -y`", list, cfgNote), nil
	}
	if err := privateDir(KeyDir()); err != nil {
		return "", err
	}
	var made []string
	for _, v := range vaults {
		path := KeyPath(v)
		// A protected vault's key is kept only encrypted: never a new plain one beside it.
		if fileExists(path) || fileExists(WrappedPath(v)) {
			continue
		}
		cmd := exec.Command("age-keygen", "-o", path)
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				return "", errors.New("the `age-keygen` command is missing (apt install age, pacman -S age)")
			}
			return "", fmt.Errorf("age-keygen failed for the %s vault", v)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return "", err
		}
		made = append(made, v)
	}
	cfgPath := ConfigPath()
	if !fileExists(cfgPath) {
		backup := ""
		if !KeepsDataHere() {
			if p := BackupRecipientPath(); p != "" {
				if raw, err := os.ReadFile(p); err == nil {
					for _, line := range strings.Split(string(raw), "\n") {
						if line = strings.TrimSpace(line); strings.HasPrefix(line, "age1") {
							backup = line
							break
						}
					}
				}
			}
		}
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			return "", err
		}
		body := fmt.Sprintf(
			"# lmice vault (ADR 0064). Each vault has its own key in\n"+
				"# ~/.config/linuxmice/vault/; every secret is also encrypted to\n"+
				"# backup_recipient, whose private half only its holder has.\n"+
				"vaults = %s\nbackup_recipient = %s\n",
			rustTOMLList(vaults), rustTOMLString(backup),
		)
		f, err := os.OpenFile(cfgPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", err
		}
		_, werr := f.WriteString(body)
		cerr := f.Close()
		if werr != nil {
			return "", werr
		}
		if cerr != nil {
			return "", cerr
		}
	}
	for _, v := range vaults {
		if err := privateDir(DataDir(v)); err != nil {
			return "", err
		}
	}
	tightened, bound, unbound, err := secureWhatExists(vaults)
	if err != nil {
		return "", err
	}
	var said []string
	if len(made) == 0 {
		said = append(said, "the vaults are set up")
	} else {
		said = append(said, "made keys for: "+strings.Join(made, ", "))
	}
	if tightened > 0 {
		said = append(said, fmt.Sprintf("%d file(s) and folder(s) made readable by this account only", tightened))
	}
	if bound > 0 {
		said = append(said, fmt.Sprintf("%d secret(s) written by an older lmice bound to their vault, name and sites", bound))
	}
	if unbound > 0 {
		said = append(said, fmt.Sprintf("%d secret(s) not bound yet: binding is the owner's, from a terminal or the GUI (lmice vault init -y)", unbound))
	}
	return strings.Join(said, "; "), nil
}

// secureWhatExists tightens vault folder/file modes to 0700/0600 and binds
// secrets written by an older lmice to their vault, name and sites.
func secureWhatExists(vaults []string) (tightened, bound, unbound int, err error) {
	tighten := func(path string, mode os.FileMode) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm() != mode {
			if err := os.Chmod(path, mode); err != nil {
				return err
			}
			tightened++
		}
		return nil
	}
	folders := []string{KeyDir(), stateDir(), requestsDir()}
	for _, v := range vaults {
		folders = append(folders, DataDir(v), filepath.Join(DataDir(v), ".removed"))
	}
	for _, folder := range folders {
		info, err := os.Stat(folder)
		if err != nil || !info.IsDir() {
			continue
		}
		if err := tighten(folder, 0o700); err != nil {
			return tightened, bound, unbound, err
		}
		entries, err := os.ReadDir(folder)
		if err != nil {
			return tightened, bound, unbound, err
		}
		for _, e := range entries {
			if e.Type().IsRegular() {
				if err := tighten(filepath.Join(folder, e.Name()), 0o600); err != nil {
					return tightened, bound, unbound, err
				}
			}
		}
	}
	if info, err := os.Stat(ConfigPath()); err == nil && info.Mode().IsRegular() {
		if err := tighten(ConfigPath(), 0o600); err != nil {
			return tightened, bound, unbound, err
		}
	}
	for _, v := range vaults {
		if Protected(v) {
			continue
		}
		entries, err := os.ReadDir(DataDir(v))
		if err != nil {
			continue
		}
		for _, e := range entries {
			name, ok := strings.CutSuffix(e.Name(), ".age")
			if !ok || !rustPlain(name) {
				continue
			}
			p, err := linuxDecrypt(v, name)
			if err != nil {
				return tightened, bound, unbound, err
			}
			if p.Vault != "" {
				continue
			}
			if whoAsks() == askAgent {
				unbound++
				continue
			}
			if err := linuxStore(v, name, p, ReadMeta(v, name)); err != nil {
				return tightened, bound, unbound, err
			}
			bound++
		}
	}
	if bound > 0 {
		recordChange("vault.init", "lmice vault init", fmt.Sprintf("%d secret(s) bound to their vault, name and sites", bound))
	}
	return tightened, bound, unbound, nil
}

// ---------------------------------------------------------------- open

// openLinux is `lmice vault open VAULT` on Linux: checks the passphrase and
// opens the key. For the GUI it prints the opened key on stdout; at a terminal
// it only says it opened. Never an agent's.
func (u *use) openLinux(v string, out io.Writer) error {
	if whoAsks() == askAgent {
		return errors.New("opening a protected vault is the owner's, never an agent's")
	}
	c, err := linuxConfig()
	if err != nil {
		return err
	}
	if !slices.Contains(c.Vaults, v) {
		return fmt.Errorf("no vault %s", strconv.Quote(v))
	}
	if !Protected(v) {
		return fmt.Errorf("the %s vault is not protected with a passphrase (lmice vault protect %s)", v, v)
	}
	pass, err := u.askPassphrase(fmt.Sprintf("passphrase of the %s vault", v))
	if err != nil {
		return err
	}
	key, err := openWithKey(v, pass)
	Wipe(pass)
	if err != nil {
		return err
	}
	defer Wipe(key)
	if err := vaultCheckPub(v, key); err != nil {
		return err
	}
	detail := fmt.Sprintf("the %s vault opened at a terminal, for that check only", v)
	if whoAsks() == askGUI {
		detail = fmt.Sprintf("the %s vault opened on the GUI for %d minutes, by %s", v, openMinutes, askedBy())
	}
	if err := changes.Append(changes.Path(), "vault.open", fmt.Sprintf("lmice vault open %s", v), detail, platform.DeviceName(""), nil, time.Now()); err != nil {
		return fmt.Errorf("not given out: it could not be written to the change log (%v)", err)
	}
	if whoAsks() == askGUI && !stdoutTerminal() {
		return printValue(out, string(key), true)
	}
	return say(u.opts, out, fmt.Sprintf("the passphrase opens the %s vault (closed again now)", v))
}

// ---------------------------------------------------------------- protect

// protectLinux is `lmice vault protect VAULT [--agents-to VAULT]` on Linux.
func (u *use) protectLinux(v, agentsTo string, out io.Writer) error {
	if whoAsks() == askAgent {
		return errors.New("protecting a vault is the owner's, from a terminal or the GUI, not an agent's")
	}
	c, err := linuxConfig()
	if err != nil {
		return err
	}
	to := agentsTo
	if to == "" {
		to = Org()
	}
	for _, name := range []string{v, to} {
		if !slices.Contains(c.Vaults, name) {
			return fmt.Errorf("no vault %s; vaults: %s", strconv.Quote(name), strings.Join(c.Vaults, ", "))
		}
	}
	if to == v {
		return fmt.Errorf("the %s vault is the agents' vault; protect another one, or name where agents' secrets go: --agents-to VAULT", v)
	}
	if Protected(to) {
		return fmt.Errorf("the %s vault is protected itself, so agents could not use what moves there", to)
	}
	plainKey := KeyPath(v)
	report := VaultProtectReport{
		Schema:         vaultProtectSchema,
		Vault:          v,
		Moved:          []string{},
		NotMoved:       []string{},
		EncryptedAgain: []string{},
		Unreadable:     []string{},
	}
	emitProtect := func(r VaultProtectReport) error {
		if u.opts.JSON {
			u.jsonSaid = true
			return writeRustJSON(out, r, true)
		}
		_, err := fmt.Fprintln(out, textProtectLinux(r))
		return err
	}
	if Protected(v) {
		report.Protected = true
		report.Detail = fmt.Sprintf("the %s vault is protected already; nothing to do", v)
		return emitProtect(report)
	}
	if !fileExists(plainKey) {
		return fmt.Errorf("no key for the %s vault: lmice vault init", v)
	}
	var moving []string
	for _, name := range vaultSecretNames(v) {
		if vaultAgentsUse(v, ReadMeta(v, name)) {
			moving = append(moving, name)
		}
	}
	date := time.Now().Format("2006-01-02")
	moveText := ""
	if len(moving) > 0 {
		items := make([]string, len(moving))
		for i, name := range moving {
			items[i] = v + "/" + name
		}
		moveText = fmt.Sprintf("What agents use moves to %s first (%s). ", to, strings.Join(items, ", "))
	}
	question := fmt.Sprintf(
		"Protect the %s vault with a passphrase? %sEvery secret in it is encrypted again to a new key, which is kept only encrypted with the passphrase; the old key is kept encrypted as %s.key.bak-%s.age, then its plain file is wiped. Agents can no longer open %s.",
		v, moveText, v, date, v,
	)
	if err := u.approved(question); err != nil {
		return err
	}
	pass, err := u.newPassphrase(v)
	if err != nil {
		return err
	}
	defer Wipe(pass)
	names := []string{v, to}
	slices.Sort(names)
	for _, locked := range names {
		unlock, err := vaultLock(locked)
		if err != nil {
			return err
		}
		defer unlock()
	}
	old := vaultIdentity{file: plainKey}

	// 1. The new key, kept only encrypted; or the one a run before made.
	var newKey []byte
	if fileExists(WrappedPath(v)) {
		newKey, err = openWithKey(v, pass)
		if err != nil {
			return fmt.Errorf("a run before made the protected key with another passphrase: give that one: %v", err)
		}
	} else {
		made, err := exec.Command("age-keygen").Output()
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				return errors.New("the `age-keygen` command is missing (apt install age, pacman -S age)")
			}
			return fmt.Errorf("age-keygen failed: %v", err)
		}
		newKey = extractAgeSecretKey(made)
		Wipe(made)
		if len(newKey) == 0 {
			return errors.New("age-keygen made no key")
		}
		keyLine := append(slices.Clone(newKey), '\n')
		sealed, err := scryptSeal(keyLine, pass)
		Wipe(keyLine)
		if err != nil {
			Wipe(newKey)
			return err
		}
		pending := strings.TrimSuffix(WrappedPath(v), ".age") + ".age.new"
		werr := writePrivateFile(pending, sealed)
		Wipe(sealed)
		if werr != nil {
			Wipe(newKey)
			return werr
		}
		// Round-trip check the pending file before committing it into place.
		check, err := openWithKeyFile(v, pending, pass)
		same := err == nil && bytes.Equal(check, newKey)
		Wipe(check)
		if err != nil {
			_ = os.Remove(pending)
			Wipe(newKey)
			return err
		}
		if !same {
			_ = os.Remove(pending)
			Wipe(newKey)
			return errors.New("the protected key does not open to the key it was made from; nothing else was changed")
		}
		if err := os.Rename(pending, WrappedPath(v)); err != nil {
			Wipe(newKey)
			return err
		}
	}
	defer Wipe(newKey)
	recipient, err := linuxRecipientOf(newKey)
	if err != nil {
		return err
	}
	if err := writePrivateFile(PubPath(v), []byte(recipient+"\n")); err != nil {
		return err
	}
	fresh := vaultIdentity{key: newKey}

	// 2. What agents use, to the agents' vault (each file kept in .removed/).
	for _, name := range moving {
		ageFile, tomlFile := Files(v, name)
		if there, _ := Files(to, name); fileExists(there) {
			report.NotMoved = append(report.NotMoved, fmt.Sprintf("%s/%s: %s/%s exists already (rename one, then run this again)", v, name, to, name))
			continue
		}
		p, err := vaultOpenWith(v, name, old)
		if err != nil {
			if p, err = vaultOpenWith(v, name, fresh); err != nil {
				report.Unreadable = append(report.Unreadable, fmt.Sprintf("%s/%s: %v", v, name, err))
				continue
			}
		}
		err = linuxStore(to, name, p, ReadMeta(v, name))
		p.Password, p.TOTP, p.Note = "", "", ""
		if err != nil {
			return err
		}
		aside := filepath.Join(DataDir(v), ".removed")
		if err := privateDir(aside); err != nil {
			return err
		}
		stamp := date + "-moved-to-" + to
		if err := os.Rename(ageFile, filepath.Join(aside, name+"-"+stamp+".age")); err != nil {
			return err
		}
		if fileExists(tomlFile) {
			if err := os.Rename(tomlFile, filepath.Join(aside, name+"-"+stamp+".toml")); err != nil {
				return err
			}
		}
		report.Moved = append(report.Moved, fmt.Sprintf("%s/%s → %s/%s", v, name, to, name))
	}

	// 3. The rest, encrypted again to the new key (each old file kept).
	for _, name := range vaultSecretNames(v) {
		p, err := vaultOpenWith(v, name, old)
		if err == nil {
			serr := linuxStore(v, name, p, ReadMeta(v, name))
			p.Password, p.TOTP, p.Note = "", "", ""
			if serr != nil {
				return serr
			}
			report.EncryptedAgain = append(report.EncryptedAgain, v+"/"+name)
		} else if p2, err2 := vaultOpenWith(v, name, fresh); err2 == nil {
			p2.Password, p2.TOTP, p2.Note = "", "", ""
		} else {
			report.Unreadable = append(report.Unreadable, fmt.Sprintf("%s/%s: %v", v, name, err))
		}
	}
	if len(report.Unreadable) > 0 {
		report.Detail = fmt.Sprintf("not finished: %d secret(s) open with neither key, so the plain key stays; nothing was removed", len(report.Unreadable))
		if err := emitProtect(report); err != nil {
			return err
		}
		return errors.New("not finished; run it again")
	}

	// 4. The old key, kept encrypted to the new one and the backup key;
	// checked, then the plain file wiped and removed.
	oldText, err := os.ReadFile(plainKey)
	if err != nil {
		return err
	}
	defer Wipe(oldText)
	archive := filepath.Join(KeyDir(), fmt.Sprintf("%s.key.bak-%s.age", v, date))
	args := []string{"-r", recipient}
	if c.BackupRecipient != "" && !KeepsDataHere() {
		args = append(args, "-r", c.BackupRecipient)
	}
	sealed, err := Age(args, oldText)
	if err != nil {
		return err
	}
	if !fileExists(archive) {
		if err := writePrivateFile(archive, sealed); err != nil {
			return err
		}
	}
	keyInput := append(slices.Clone(newKey), '\n')
	back, err := Age([]string{"-d", "-i", "-", archive}, keyInput)
	Wipe(keyInput)
	if err != nil {
		return err
	}
	sameOld := bytes.Equal(back, oldText)
	Wipe(back)
	if !sameOld {
		return fmt.Errorf("%s does not hold the old key; the plain key stays", archive)
	}
	f, err := os.OpenFile(plainKey, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, werr := f.Write(make([]byte, len(oldText)))
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	if cerr != nil {
		return cerr
	}
	if err := os.Remove(plainKey); err != nil {
		return err
	}
	report.OldKey = archive

	// 5. Agents never use it now; say so in its policy too.
	if err := linuxConfigUpdate(func(cfg *Config) error {
		if cfg.Agents == nil {
			cfg.Agents = map[string]string{}
		}
		cfg.Agents[v] = "never"
		return nil
	}); err != nil {
		return err
	}
	report.Protected = true
	report.Detail = fmt.Sprintf(
		"the %s vault is protected with a passphrase: %d moved to %s, %d encrypted again to a new key, the old key kept encrypted in %s",
		v, len(report.Moved), to, len(report.EncryptedAgain), report.OldKey,
	)
	recordChange("vault.protect", fmt.Sprintf("lmice vault protect %s", v), report.Detail)
	return emitProtect(report)
}

func linuxRecipientOf(key []byte) (string, error) {
	cmd := exec.Command("age-keygen", "-y")
	in := append(slices.Clone(key), '\n')
	defer Wipe(in)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return "", errors.New("the `age-keygen` command is missing (apt install age, pacman -S age)")
	}
	r := strings.TrimSpace(string(out))
	if err != nil || !strings.HasPrefix(r, "age1") {
		return "", errors.New("age-keygen could not read the new key")
	}
	return r, nil
}

// extractAgeSecretKey returns a fresh copy of the first age secret key line
// (classic X25519 AGE-SECRET-KEY-1... or post-quantum AGE-SECRET-KEY-PQ-1...)
// from age-keygen output without allocating a full-output string copy.
func extractAgeSecretKey(output []byte) []byte {
	for _, rawLine := range bytes.Split(output, []byte{'\n'}) {
		line := bytes.TrimSpace(rawLine)
		if !bytes.HasPrefix(line, []byte("AGE-SECRET-KEY-")) {
			continue
		}
		if agefile.SecretLine(string(line)) {
			return slices.Clone(line)
		}
	}
	return nil
}

func textProtectLinux(r VaultProtectReport) string {
	lines := []string{r.Detail}
	for _, group := range []struct {
		title string
		list  []string
	}{
		{"moved", r.Moved},
		{"not moved", r.NotMoved},
		{"could not be opened", r.Unreadable},
	} {
		for _, item := range group.list {
			lines = append(lines, fmt.Sprintf("  %s: %s", group.title, item))
		}
	}
	return strings.Join(lines, "\n")
}
