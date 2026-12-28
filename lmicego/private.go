// lmice private (ADR 0147): the owner's personal files, encrypted to a key
// only the owner can unlock. Every AI agent on the owner's devices runs as
// the owner's own account, so a plain file is readable by every agent; a
// file encrypted to the owner's key is not, while adding one needs only the
// public half. So an agent may put personal data in (add) and see what is
// there (list). Only an explicit one-shot share delivers selected items (open, verify and init are the
// owner's, at a terminal, with the passphrase).
//
// The store, ~/.config/linuxmice/private (0700):
//
//	recipients.txt         the public half (age1pq1..., post-quantum hybrid)
//	identity.age           the identity, encrypted with the passphrase (age's
//	                       scrypt mode); `age -d -i identity.age ITEM` opens
//	                       an item without lmice (age 1.3 or later)
//	items/NAME.age         one item: a tar of a file or a folder, or a text
//	plain-until-verified/  what add moved aside, NAME/ in the item's layout
//	                       and NAME.from its old place, until verify proves
//	                       the item holds the same bytes
//
// The identity is made, opened and used in memory only (filippo.io/age as a
// library): it never touches a disk, not even as a temporary file. open
// decrypts into a folder in RAM ($XDG_RUNTIME_DIR on Linux, a RAM disk on
// macOS: private_linux.go, private_darwin.go) that a timer closes again.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

const privateSchema = "linuxmice.private.v1"

// privateManifestName is open's record in the RAM folder: what it opened
// and each item's contents as opened, so close --save writes back only
// what changed.
const privateManifestName = ".lmice-private.json"

// privateScryptLogN is the passphrase's scrypt work factor (age's own
// default, 2^18; a variable: tests use a small one).
var privateScryptLogN = 18

// privateMinPassphrase is the shortest passphrase init takes.
const privateMinPassphrase = 12

// privateAskPassphrase asks the person at this terminal for a passphrase,
// not shown (a variable: a test types it).
var privateAskPassphrase = func(prompt string) (string, error) {
	if !cli.Terminal(os.Stdin) {
		return "", errors.New("the passphrase is typed at a terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	value, err := vault.ReadHidden(os.Stdin)
	fmt.Fprintln(os.Stderr)
	return value, err
}

func privateDir() string          { return filepath.Join(vault.Home(), ".config", "linuxmice", "private") }
func privateIdentityPath() string { return filepath.Join(privateDir(), "identity.age") }
func privateRecipientsPath() string {
	return filepath.Join(privateDir(), "recipients.txt")
}
func privateItemsDir() string { return filepath.Join(privateDir(), "items") }
func privatePlainDir() string { return filepath.Join(privateDir(), "plain-until-verified") }

// privateItemPath is items/NAME.age.
func privateItemPath(name string) string { return filepath.Join(privateItemsDir(), name+".age") }

// privateNameForm is an item's name: letters, digits, dot, dash and
// underscore, starting with a letter or digit.
var privateNameForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$`)

func privateNameOK(name string) bool {
	return privateNameForm.MatchString(name) && !strings.Contains(name, "..") && !strings.HasSuffix(name, ".age")
}

// privateOwnerOnly refuses an agent, a program or a run without a terminal.
func privateOwnerOnly(what string) error {
	if !vault.Person() {
		who := cli.AgentShell()
		if who == "" {
			who = "a run without a terminal"
		}
		return fmt.Errorf("%s is the owner's, typed at a terminal with the private store's passphrase; this is %s, and lmice never opens the store for an agent or a program (agents may add and list: lmice private add PATH)", what, who)
	}
	return nil
}

// ---------------------------------------------------------------- report

// PrivateItem is one item of the store, by name only.
type PrivateItem struct {
	Name     string `json:"name"`
	Bytes    int64  `json:"bytes"`
	Modified string `json:"modified"`
	// PlainAside: add moved its original into plain-until-verified, and
	// lmice private verify has not removed it yet.
	PlainAside bool `json:"plain_aside"`
}

// privatePathRules reads the same exclusions as the agent account. Counting
// rules never requires opening or walking the folders they protect.
func privatePathRules(home string) ([]string, error) {
	policy := os.Getenv("LMICE_PRIVATE_PATHS")
	explicit := policy != ""
	if !explicit {
		policy = filepath.Join(home, ".config/linuxmice/notes/agents/private-paths.txt")
	}
	data, err := os.ReadFile(policy)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.New("cannot read private path policy")
	}
	var paths []string
	for _, line := range strings.Split(string(data), "\n") {
		p := strings.TrimSuffix(line, "\r")
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		if p == "~" {
			p = home
		} else if strings.HasPrefix(p, "~/") {
			p = filepath.Join(home, p[2:])
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// PrivateReport is lmice private's answer (status, list, and each change's).
type PrivateReport struct {
	Schema              string        `json:"schema_version"`
	Store               string        `json:"store"`
	Exists              bool          `json:"exists"`
	Open                bool          `json:"open"`
	Folder              string        `json:"folder,omitempty"`
	ClosesAt            string        `json:"closes_at,omitempty"`
	Items               []PrivateItem `json:"items"`
	ItemCount           int           `json:"item_count"`
	PlainCount          int           `json:"plain_count"`
	UnmatchedPlainCount int           `json:"unmatched_plain_count"`
	PathRules           *int          `json:"private_path_rules,omitempty"`
	// Done is what a change did, one line each (names only).
	Done   []string `json:"done,omitempty"`
	Detail string   `json:"detail"`
}

func privateItems() []PrivateItem {
	entries, _ := os.ReadDir(privateItemsDir())
	items := []PrivateItem{}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".age")
		if !ok || e.IsDir() || !privateNameOK(name) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, PrivateItem{Name: name, Bytes: info.Size(), Modified: info.ModTime().UTC().Format(time.RFC3339), PlainAside: vault.Exists(filepath.Join(privatePlainDir(), name))})
	}
	return items
}

func privateStatus() PrivateReport {
	r := PrivateReport{Schema: privateSchema, Store: privateDir(), Exists: vault.Exists(privateIdentityPath()) && vault.Exists(privateRecipientsPath()), Items: privateItems()}
	r.ItemCount = len(r.Items)
	itemNames := make(map[string]bool, len(r.Items))
	for _, item := range r.Items {
		itemNames[item.Name] = true
	}
	entries, _ := os.ReadDir(privatePlainDir())
	for _, entry := range entries {
		if entry.IsDir() {
			r.PlainCount++
			if !itemNames[entry.Name()] {
				r.UnmatchedPlainCount++
			}
		}
	}
	if m, err := privateReadManifest(); err == nil {
		r.Open, r.Folder, r.ClosesAt = true, m.Folder, m.ClosesAt
	} else if folder, open := privateRAMFind(); open {
		r.Open, r.Folder = true, folder
	}
	switch {
	case !r.Exists && len(r.Items) == 0:
		r.Detail = "no private store here: the owner makes one at a terminal with lmice private init"
	case !r.Exists:
		r.Detail = "items are here but not the store's key files (recipients.txt, identity.age)"
	default:
		r.Detail = fmt.Sprintf("encrypted items: %d; pending plaintext originals: %d", r.ItemCount, r.PlainCount)
		if r.Open {
			r.Detail += "; open in " + r.Folder
		}
	}
	if !r.Exists {
		r.Detail += fmt.Sprintf("; encrypted items: %d; pending plaintext originals: %d", r.ItemCount, r.PlainCount)
	}
	if r.UnmatchedPlainCount > 0 {
		r.Detail += fmt.Sprintf("; %d plaintext originals have no matching encrypted item: keep them and check the missing encrypted items before verification", r.UnmatchedPlainCount)
	} else if r.PlainCount > 0 && r.Exists {
		r.Detail += "; the owner can run lmice private verify"
	} else if r.PlainCount > 0 {
		r.Detail += "; restore the store's key files before the owner runs lmice private verify"
	}
	return r
}

func privateWrite(opts cli.Options, out io.Writer, r PrivateReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	for _, line := range r.Done {
		fmt.Fprintln(out, line)
	}
	if len(r.Done) > 0 {
		return nil
	}
	fmt.Fprintf(out, "Private store %s: %s\n", r.Store, r.Detail)
	for _, it := range r.Items {
		mark := ""
		if it.PlainAside {
			mark = "  (plain original aside until verify)"
		}
		fmt.Fprintf(out, "  %-40s %10d bytes  %s%s\n", it.Name, it.Bytes, it.Modified[:10], mark)
	}
	return nil
}

// ---------------------------------------------------------------- the command

const privateUsage = "lmice private [status|list] | init | add PATH... [--name NAME] | add --text NAME | migrate | verify | open [NAME...] [--for 30m] | close [--save] | request | access | share ID NAME... | revoke ID"

// cmdPrivate is `lmice private` in the command table (main.go): its help and how it runs.
var cmdPrivate = Command{
	Name:    "private",
	About:   "The owner's personal files and notes, encrypted to a key only the owner unlocks (ADR 0147): agents can receive selected items only through an explicit owner share",
	Details: "On Linux, any receiving AI session can run `lmice private request [SESSION]` (it uses the active agent session ID or generates one). In your own terminal run `lmice private share` to auto-select the pending request, pick items by number, compare the code, and send those entire items once (or pass `ID NAME...` directly). This can put their contents in model and transcript storage. The request ends on delivery, cancellation or after ten minutes. Use `lmice private revoke ID` to cancel before delivery. `lmice private access` shows pending requests and local history.\n\nMigrate lets the owner select documents by number. Its -n shows counts only. Run verify -n to compare encrypted items and originals without removing anything. Keep originals until an independent restore succeeds. Status reports counts without item names. Use `lmice private list` for names. Path rules exclude locations from agent boxes. Only items added to the store are encrypted by this command.\n\nThe store is ~/.config/linuxmice/private (0700): recipients.txt (the public half, a post-quantum age key), identity.age (the key, encrypted with the owner's passphrase; it is opened in memory only) and items/NAME.age (each a tar of a file or folder, or a text, encrypted with age).\n\n`add PATH...` (anyone, agents too: it needs the public half only) encrypts each file or folder as one item (NAME: its base name and the date, or --name; a second add gets -2, never over an item), syncs it, checks it is a whole age file of the size its contents make, then moves the original into private/plain-until-verified/NAME/ (not deleted yet). `add --text NAME` encrypts standard input. It prints the path and the item's name only, never a name inside, and is recorded in lmice changes.\n\n`init`, `verify` and `open` are the owner's, typed at a terminal with the passphrase; an agent, a program or a run without a terminal is refused. `init` makes the key in memory and asks the passphrase twice. `verify` opens every item and removes each plain copy that holds the same files (SHA-256 of each file, its mode, each link); one that differs stays, named. `open [NAME...]` decrypts into a folder in memory ($XDG_RUNTIME_DIR/lmice-private on Linux, a RAM disk at /Volumes/lmice-private on macOS; none on Windows) and closes it after 30 minutes (--for 2h; a systemd user timer, else a detached sleeper). Edits there are kept only by `close --save` (the owner's), which encrypts each changed item again and keeps the old one as NAME.age.bak-DATE; `close` alone wipes the folder (anyone: the timer runs it).\n\nWithout lmice, age 1.3 or later opens an item: age -d -i ~/.config/linuxmice/private/identity.age ITEM.age, which asks the passphrase.",
	Example: "lmice private; lmice private init; lmice private add ~/notes/trip.md -y; lmice private add ~/Documents/letters --name letters -y; lmice private add --text note-2026 -y < note.txt; lmice private verify; lmice private open; lmice private open letters --for 2h; lmice private close --save; lmice private close -y; lmice private list -o json",
	Changes: true,
	Data:    dataShows,
	words:   true,
	options: "Options: status|list|init|add|migrate|verify|open|close|request|access|share|revoke; add: PATH... [--name NAME] or --text NAME (standard input, up to 64 MiB); open: [NAME...] [--for 30m] (1m to 24h); close: [--save]; -o json, -y, -n. This machine only: no -d\n",
	run:     runPrivate,
	Systems: []string{"mac"},
}

func runPrivate(opts cli.Options, out io.Writer) error {
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice private works on the machine it is typed on only: its store never leaves it")
	}
	verb, rest := "status", opts.Rest
	if len(rest) > 0 {
		verb, rest = rest[0], rest[1:]
	}
	switch verb {
	case "request", "access", "share", "revoke":
		return privateAccessCommand(opts, out, verb, rest)
	case "status", "list":
		if len(rest) > 0 {
			return cli.UsageError("lmice private " + verb + ": unexpected " + strconv.Quote(rest[0]))
		}
		r := privateStatus()
		if verb == "status" {
			r.Items = []PrivateItem{}
			paths, err := privatePathRules(vault.Home())
			if err != nil {
				r.Detail += "; private path policy unreadable"
			} else {
				count := len(paths)
				r.PathRules = &count
				r.Detail += fmt.Sprintf("; private path rules: %d (exclusions do not encrypt files)", count)
			}
		}
		return privateWrite(opts, out, r)
	case "init":
		if len(rest) > 0 {
			return cli.UsageError("lmice private init takes nothing more")
		}
		return privateInit(opts, out)
	case "add":
		return privateAddRun(opts, rest, os.Stdin, out)
	case "migrate":
		if len(rest) != 0 {
			return cli.UsageError("lmice private migrate takes nothing more")
		}
		return privateMigrate(opts, os.Stdin, out)
	case "verify":
		if len(rest) > 0 {
			return cli.UsageError("lmice private verify takes nothing more")
		}
		return privateVerify(opts, out)
	case "open":
		return privateOpenRun(opts, rest, out)
	case "close":
		save := false
		for _, a := range rest {
			if a != "--save" {
				return cli.UsageError("lmice private close [--save]: unexpected " + strconv.Quote(a))
			}
			save = true
		}
		return privateClose(opts, save, out)
	}
	return cli.UsageError("unknown: lmice private " + verb + "; " + privateUsage)
}

// ---------------------------------------------------------------- init

func privateInit(opts cli.Options, out io.Writer) (err error) {
	if err := privateOwnerOnly("lmice private init"); err != nil {
		return err
	}
	for _, p := range []string{privateIdentityPath(), privateRecipientsPath()} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("a private store is here already (%s): init never makes a second key over it", p)
		}
	}
	question := fmt.Sprintf("Make a private store in %s, its key sealed with a passphrase you type now?", privateDir())
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("private.init", question, err) }()
	pass, err := privateAskPassphrase("passphrase for the private store (not shown): ")
	if err != nil {
		return err
	}
	if len([]rune(pass)) < privateMinPassphrase {
		return fmt.Errorf("the passphrase is shorter than %d characters: nothing was made", privateMinPassphrase)
	}
	again, err := privateAskPassphrase("the same passphrase again: ")
	if err != nil {
		return err
	}
	if again != pass {
		return errors.New("the two passphrases differ: nothing was made")
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return err
	}
	recipient := id.Recipient().String()
	plain := []byte(fmt.Sprintf("# lmice private store key, made %s\n# public key: %s\n%s\n", time.Now().UTC().Format(time.RFC3339), recipient, id.String()))
	defer vault.Wipe(plain)
	sealed, err := privateSeal(plain, pass)
	if err != nil {
		return err
	}
	// Opened once more before anything depends on it.
	back, err := privateUnseal(sealed, pass)
	if err != nil {
		return fmt.Errorf("the sealed key did not open again: %v", err)
	}
	if back.Recipient().String() != recipient {
		return errors.New("the sealed key opened as another key")
	}
	for _, dir := range []string{privateDir(), privateItemsDir()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	if err := privateCreate(privateIdentityPath(), sealed); err != nil {
		return err
	}
	if err := privateCreate(privateRecipientsPath(), []byte(recipient+"\n")); err != nil {
		return err
	}
	return privateWrite(opts, out, PrivateReport{Schema: privateSchema, Store: privateDir(), Exists: true, Items: []PrivateItem{},
		Done:   []string{fmt.Sprintf("Private store made in %s. Its key opens only with your passphrase; keep it in your head or your password manager, as lmice cannot recover it. Add files with lmice private add PATH. Open them with lmice private open.", privateDir())},
		Detail: "made"})
}

// privateCreate writes a new file (never over one), 0600, synced.
func privateCreate(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// privateSeal encrypts the identity file's text with the passphrase.
func privateSeal(plain []byte, pass string) ([]byte, error) {
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, err
	}
	r.SetWorkFactor(privateScryptLogN)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// privateUnseal opens a sealed identity with the passphrase, in memory.
func privateUnseal(sealed []byte, pass string) (*age.HybridIdentity, error) {
	si, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(sealed), si)
	if err != nil {
		return nil, errors.New("the passphrase does not open the private store's key")
	}
	plain, err := io.ReadAll(io.LimitReader(r, 64<<10))
	defer vault.Wipe(plain)
	if err != nil {
		return nil, err
	}
	ids, err := age.ParseIdentities(bytes.NewReader(plain))
	if err != nil || len(ids) != 1 {
		return nil, errors.New("identity.age holds no single key")
	}
	id, ok := ids[0].(*age.HybridIdentity)
	if !ok {
		return nil, errors.New("identity.age holds a key that is not post-quantum")
	}
	return id, nil
}

// privateOpenIdentity asks the passphrase and opens the store's key. Its
// public half must be recipients.txt's: one put there by someone else
// would have every item added since readable by them.
func privateOpenIdentity() (*age.HybridIdentity, error) {
	sealed, err := os.ReadFile(privateIdentityPath())
	if err != nil {
		return nil, errors.New("no private store here: lmice private init makes one")
	}
	pass, err := privateAskPassphrase("passphrase for the private store (not shown): ")
	if err != nil {
		return nil, err
	}
	id, err := privateUnseal(sealed, pass)
	if err != nil {
		return nil, err
	}
	have, _ := os.ReadFile(privateRecipientsPath())
	if strings.TrimSpace(string(have)) != id.Recipient().String() {
		return nil, fmt.Errorf("%s is not your key's public half, so an item added since may be encrypted to another key: write %s into it again, then run this again (items your key does not open are named then)", privateRecipientsPath(), id.Recipient().String())
	}
	return id, nil
}

// privateRecipient is recipients.txt's key: a post-quantum one only.
func privateRecipient() (*age.HybridRecipient, error) {
	raw, err := os.ReadFile(privateRecipientsPath())
	if err != nil {
		return nil, errors.New("no private store here: the owner makes one at a terminal with lmice private init")
	}
	r, err := age.ParseHybridRecipient(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s holds no post-quantum age key (age1pq1...): %v", privateRecipientsPath(), err)
	}
	return r, nil
}

// ---------------------------------------------------------------- add

type privateAddArgs struct {
	paths []string
	name  string
	text  string
}

func parsePrivateAdd(rest []string) (a privateAddArgs, err error) {
	for i := 0; i < len(rest); i++ {
		switch arg := rest[i]; {
		case arg == "--name" || arg == "--text":
			if i+1 >= len(rest) {
				return a, cli.UsageError(arg + " needs a NAME")
			}
			i++
			if arg == "--name" {
				a.name = rest[i]
			} else {
				a.text = rest[i]
			}
		case strings.HasPrefix(arg, "--name="):
			a.name = strings.TrimPrefix(arg, "--name=")
		case strings.HasPrefix(arg, "--text="):
			a.text = strings.TrimPrefix(arg, "--text=")
		case strings.HasPrefix(arg, "-") && arg != "-":
			return a, cli.UsageError("lmice private add: unknown " + strconv.Quote(arg))
		default:
			a.paths = append(a.paths, arg)
		}
	}
	switch {
	case a.text != "" && (len(a.paths) > 0 || a.name != ""):
		return a, cli.UsageError("lmice private add --text NAME reads the text on standard input, and takes no PATH or --name")
	case a.text == "" && len(a.paths) == 0:
		return a, cli.UsageError("lmice private add PATH... [--name NAME] | lmice private add --text NAME")
	case a.name != "" && len(a.paths) > 1:
		return a, cli.UsageError("--name names one item: give one PATH with it")
	}
	for _, n := range []string{a.name, a.text} {
		if n != "" && !privateNameOK(n) {
			return a, cli.UsageError(fmt.Sprintf("%q is not an item name: letters, digits, '.', '-' and '_', up to 120", n))
		}
	}
	return a, nil
}

// privateDefaultName is PATH's base name, its other characters made '-',
// and the date.
func privateDefaultName(p string, now time.Time) string {
	base := strings.Map(func(r rune) rune {
		if r < 128 && (r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return r
		}
		return '-'
	}, filepath.Base(p))
	base = strings.TrimLeft(base, ".-_")
	for strings.Contains(base, "..") {
		base = strings.ReplaceAll(base, "..", ".")
	}
	if len(base) > 100 {
		base = base[:100]
	}
	if base == "" {
		base = "item"
	}
	return strings.TrimSuffix(base, ".age") + "-" + now.Format("2006-01-02")
}

// privateFreeName is name, or name-2, -3...: never an item that is there,
// nor one whose plain copy is still aside.
func privateFreeName(name string, taken map[string]bool) string {
	free := func(n string) bool {
		return !taken[n] && !vault.Exists(privateItemPath(n)) && !vault.Exists(filepath.Join(privatePlainDir(), n))
	}
	if free(name) {
		return name
	}
	for i := 2; ; i++ {
		if n := fmt.Sprintf("%s-%d", name, i); free(n) {
			return n
		}
	}
}

// privateCheckSource refuses a PATH add must not take: missing, a link,
// the store itself or a folder holding it, the home or above it, or a
// folder with something that is not a file, folder or link (a socket, a
// device).
func privateCheckSource(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("%s: not found", p)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is a link: give the file or folder it points to", p)
	}
	store := privateDir()
	within := func(child, parent string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && (rel == "." || !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
	}
	if within(abs, store) || within(store, abs) {
		return "", fmt.Errorf("%s is the private store or holds it", p)
	}
	if home := vault.Home(); home != "" && within(home, abs) {
		return "", fmt.Errorf("%s is the home folder or above it: add the folders that are private, one by one", p)
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return "", fmt.Errorf("%s is not a file or a folder", p)
	}
	err = filepath.WalkDir(abs, func(q string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if t := d.Type(); t.IsDir() || t.IsRegular() || t&fs.ModeSymlink != 0 {
			return nil
		}
		return fmt.Errorf("%s holds something that is not a file, folder or link (a socket, a device or a pipe); nothing was added", p)
	})
	return abs, err
}

// A successful text import must cover the entire input.
func privateReadText(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		err = fmt.Errorf("private text exceeds %d bytes, nothing added", limit)
	}
	if err != nil {
		vault.Wipe(b)
		return nil, err
	}
	return b, nil
}

func privateAddRun(opts cli.Options, rest []string, stdin io.Reader, out io.Writer) (err error) {
	a, err := parsePrivateAdd(rest)
	if err != nil {
		return err
	}
	recipient, err := privateRecipient()
	if err != nil {
		return err
	}
	now := time.Now()
	type job struct{ from, name string }
	var jobs []job
	taken := map[string]bool{}
	if a.text != "" {
		jobs = append(jobs, job{"", privateFreeName(a.text, taken)})
	}
	for _, p := range a.paths {
		abs, err := privateCheckSource(p)
		if err != nil {
			return err
		}
		name := a.name
		if name == "" {
			name = privateDefaultName(abs, now)
		}
		name = privateFreeName(name, taken)
		taken[name] = true
		jobs = append(jobs, job{abs, name})
	}
	var what []string
	for _, j := range jobs {
		if j.from == "" {
			what = append(what, "the text on standard input into the private item "+j.name)
		} else {
			what = append(what, fmt.Sprintf("%s into the private item %s", j.from, j.name))
		}
	}
	question := "Encrypt " + strings.Join(what, ", ") + " (to the owner's key; the originals move into " + privatePlainDir() + " until lmice private verify)?"
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	logged := []string{}
	defer func() {
		changes.Record("private.add", "lmice private add "+strings.Join(logged, " "), question, platform.DeviceName(""), err)
	}()
	r := PrivateReport{Schema: privateSchema, Store: privateDir(), Exists: true, Items: []PrivateItem{}}
	for _, j := range jobs {
		if j.from == "" {
			text, err := privateReadText(stdin, 64<<20)
			if err != nil {
				return err
			}
			name, err := privateSealItem(recipient, j.name, func(tw *tar.Writer) error {
				return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: j.name + ".txt", Mode: 0o600, Size: int64(len(text)), ModTime: now, Format: tar.FormatPAX})
			}, text)
			vault.Wipe(text)
			if err != nil {
				return err
			}
			logged = append(logged, "--text "+name)
			r.Done = append(r.Done, fmt.Sprintf("standard input -> private item %s (encrypted to the owner's key)", name))
			r.Items = append(r.Items, privateItemOf(name))
			continue
		}
		root, base := filepath.Dir(j.from), filepath.Base(j.from)
		name, err := privateSealItem(recipient, j.name, func(tw *tar.Writer) error { return privateTar(tw, root, []string{base}) }, nil)
		if err != nil {
			return fmt.Errorf("%s: %v (nothing of it was moved)", j.from, err)
		}
		logged = append(logged, "--name "+name)
		if err := privateMoveAside(j.from, name); err != nil {
			return fmt.Errorf("%s is encrypted as the private item %s, but its original stays where it was: %v", j.from, name, err)
		}
		r.Done = append(r.Done, fmt.Sprintf("%s -> private item %s (encrypted to the owner's key; the original is aside in %s until the owner runs lmice private verify)", j.from, name, privatePlainDir()))
		r.Items = append(r.Items, privateItemOf(name))
	}
	r.Detail = fmt.Sprintf("%d added", len(jobs))
	return privateWrite(opts, out, r)
}

func privateItemOf(name string) PrivateItem {
	it := PrivateItem{Name: name}
	if info, err := os.Stat(privateItemPath(name)); err == nil {
		it.Bytes, it.Modified = info.Size(), info.ModTime().UTC().Format(time.RFC3339)
	}
	it.PlainAside = vault.Exists(filepath.Join(privatePlainDir(), name))
	return it
}

// privateSealItem writes items/NAME.age: the tar fill writes (and body,
// when given, the one file's contents after its header), encrypted to
// recipient, synced, checked to be a whole age file of the size the tar
// makes, then put in place under NAME, or NAME-2... when another add took
// NAME meanwhile (a link, which never replaces a file). The name it took.
func privateSealItem(recipient age.Recipient, name string, fill func(*tar.Writer) error, body []byte) (string, error) {
	if err := os.MkdirAll(privateItemsDir(), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(privateItemsDir(), ".adding-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	aw, err := age.Encrypt(tmp, recipient)
	if err != nil {
		return "", err
	}
	counted := &countWriter{}
	tw := tar.NewWriter(io.MultiWriter(aw, counted))
	if err := fill(tw); err != nil {
		return "", err
	}
	if body != nil {
		if _, err := tw.Write(body); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := privateCheckItem(tmp.Name(), counted.n); err != nil {
		return "", err
	}
	for n := name; ; n = privateFreeName(name, map[string]bool{n: true}) {
		err := os.Link(tmp.Name(), privateItemPath(n))
		if err == nil {
			syncDir(privateItemsDir())
			return n, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
}

// privateCheckItem proves without the key that p is a whole age file for a
// plaintext of n bytes: age's header, a stanza for a post-quantum key, and
// exactly the size age's format gives (16 bytes of nonce, then each 64 KiB
// chunk with its 16-byte tag), so a short write or a cut file is caught.
func privateCheckItem(p string, n int64) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr, err := age.ExtractHeader(bufio.NewReader(f))
	if err != nil {
		return fmt.Errorf("the encrypted item is not an age file: %v", err)
	}
	if !bytes.HasPrefix(hdr, []byte("age-encryption.org/v1\n")) || !bytes.Contains(hdr, []byte("\n-> mlkem768x25519 ")) {
		return errors.New("the encrypted item has no post-quantum recipient")
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	chunks := (n + 65535) / 65536
	if chunks == 0 {
		chunks = 1
	}
	if want := int64(len(hdr)) + 16 + n + 16*chunks; info.Size() != want {
		return fmt.Errorf("the encrypted item is %d bytes, not the %d its contents make", info.Size(), want)
	}
	return nil
}

// privateTar writes root/NAME for each name, recursively, into tw: names
// relative to root, with their modes and times; links as links, never
// followed.
func privateTar(tw *tar.Writer, root string, names []string) error {
	for _, top := range names {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			link := ""
			if info.Mode()&fs.ModeSymlink != 0 {
				if link, err = os.Readlink(p); err != nil {
					return err
				}
				if err := privateLinkTarget(link); err != nil {
					return fmt.Errorf("%s: %w", rel, err)
				}
			} else if !info.Mode().IsRegular() && !info.IsDir() {
				return fmt.Errorf("%s is not a file, folder or link", rel)
			}
			h, err := tar.FileInfoHeader(info, link)
			if err != nil {
				return err
			}
			h.Name = filepath.ToSlash(rel)
			if err := privateEntryName(h.Name); err != nil {
				return err
			}
			if info.IsDir() {
				h.Name += "/"
			}
			h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
			h.Format = tar.FormatPAX
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			if n, err := io.Copy(tw, f); err != nil {
				return err
			} else if n != h.Size {
				return fmt.Errorf("%s changed while it was read", rel)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// privateMoveAside moves the original into plain-until-verified/NAME/ in
// the item's layout, and writes NAME.from with where it was. Across file
// systems it is copied, the copy compared, and only then the original
// removed.
func privateMoveAside(from, name string) error {
	dir := filepath.Join(privatePlainDir(), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(privatePlainDir(), 0o700)
	to := filepath.Join(dir, filepath.Base(from))
	if err := privateCreate(filepath.Join(privatePlainDir(), name+".from"), []byte(from+"\n")); err != nil {
		return err
	}
	err := os.Rename(from, to)
	if err == nil {
		syncDir(dir)
		return nil
	}
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	if err := privateCopyTree(from, to); err != nil {
		return err
	}
	a, err := privateTreeOf(filepath.Dir(from), []string{filepath.Base(from)})
	if err != nil {
		return err
	}
	b, err := privateTreeOf(dir, []string{filepath.Base(from)})
	if err != nil {
		return err
	}
	if !maps.Equal(a, b) {
		return errors.New("the copy into plain-until-verified differs from the original, so the original was left in place")
	}
	return os.RemoveAll(from)
}

// privateCopyTree copies a file or folder (links as links), modes and
// times kept.
func privateCopyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return os.MkdirAll(dst, info.Mode().Perm()|0o700)
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, dst)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		if err := out.Sync(); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		return os.Chtimes(dst, info.ModTime(), info.ModTime())
	})
}

func privateMigrationHome(home string) bool {
	for ancestor := home; ; ancestor = filepath.Dir(ancestor) {
		info, err := os.Lstat(ancestor)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if filepath.Dir(ancestor) == ancestor {
			return true
		}
	}
}

// privateMigrationFile accepts ordinary documents outside repositories.
func privateMigrationFile(home, p string) (string, bool) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || !privateMigrationHome(home) {
		return "", false
	}
	rel, err := filepath.Rel(home, p)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	for _, part := range parts {
		lower := strings.ToLower(part)
		if strings.HasPrefix(part, ".") || strings.Contains(lower, "credential") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "vault") || strings.Contains(lower, "profile") || strings.Contains(lower, "key") {
			return "", false
		}
	}
	switch strings.ToLower(filepath.Ext(p)) {
	case ".pdf", ".txt", ".md", ".odt", ".ods", ".odp", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf":
	default:
		return "", false
	}
	current := home
	for i, part := range parts {
		if _, err := os.Lstat(filepath.Join(current, ".git")); err == nil || !errors.Is(err, os.ErrNotExist) {
			return "", false
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
		if i < len(parts)-1 && !info.IsDir() {
			return "", false
		}
		if i == len(parts)-1 && !info.Mode().IsRegular() {
			return "", false
		}
	}
	return p, true
}

// Read one byte at a time: passphrase entry subsequently reads the same tty.
func privateMigrationLine(in io.Reader) (string, error) {
	var b [1]byte
	var line strings.Builder
	for line.Len() < 16384 {
		n, err := in.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				return strings.TrimSpace(line.String()), nil
			}
			line.WriteByte(b[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("input is too long")
}

// privateMigrationDiscover looks only at the immediate children of common
// document folders. Excluded directories are never opened; explicit file
// rules can still be selected individually.
func privateMigrationDiscover(home string, rules []string) ([]string, int) {
	var found []string
	seen := map[string]bool{}
	skipped := 0
	add := func(p string) {
		p, ok := privateMigrationFile(home, p)
		if !ok {
			skipped++
			return
		}
		if !seen[p] {
			seen[p] = true
			found = append(found, p)
		}
	}
	for _, p := range rules {
		add(p)
	}
	if !privateMigrationHome(home) {
		return found, skipped
	}
	for _, name := range []string{"Documents", "Desktop", "Downloads"} {
		dir := filepath.Join(home, name)
		blocked := false
		for _, rule := range rules {
			rel, err := filepath.Rel(filepath.Clean(rule), dir)
			if err == nil && (rel == "." || filepath.IsLocal(rel)) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		// Refuse links and repositories before reading a directory's entries.
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if _, err := os.Lstat(filepath.Join(home, ".git")); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			add(filepath.Join(dir, entry.Name()))
		}
	}
	return found, skipped
}

func privateMigrate(opts cli.Options, in io.Reader, out io.Writer) (err error) {
	if err := privateOwnerOnly("lmice private migrate"); err != nil {
		return err
	}
	if opts.JSON {
		return cli.UsageError("lmice private migrate uses an interactive terminal, not JSON")
	}
	home := filepath.Clean(vault.Home())
	paths, err := privatePathRules(home)
	if err != nil {
		return err
	}
	eligible, skipped := privateMigrationDiscover(home, paths)
	fmt.Fprintf(out, "Eligible documents: %d; skipped entries: %d.\n", len(eligible), skipped)
	if opts.DryRun {
		return nil
	}
	if len(eligible) == 0 {
		fmt.Fprintln(out, "No eligible documents found in the common document folders or explicit file rules. Put a document in Documents, Desktop or Downloads and try again, or use lmice private add PATH.")
		return nil
	}
	for i, p := range eligible {
		fmt.Fprintf(out, "%d: %q\n", i+1, p)
	}
	fmt.Fprint(out, "Select document numbers separated by spaces (blank to cancel): ")
	line, err := privateMigrationLine(in)
	if err != nil {
		return errors.New("could not read selection")
	}
	if line == "" {
		return nil
	}
	var selected []string
	chosen := map[int]bool{}
	for _, word := range strings.Fields(line) {
		n, err := strconv.Atoi(word)
		if err != nil || n < 1 || n > len(eligible) || chosen[n] {
			return errors.New("invalid selection")
		}
		chosen[n] = true
		selected = append(selected, eligible[n-1])
	}
	fmt.Fprintf(out, "Encrypt and move aside %d original files after verification? Type yes: ", len(selected))
	answer, err := privateMigrationLine(in)
	if err != nil {
		return errors.New("could not read confirmation")
	}
	if answer != "yes" {
		return errors.New("migration declined")
	}
	id, err := privateOpenIdentity()
	if err != nil {
		return err
	}
	recipient := id.Recipient()
	defer func() {
		changes.Record("private.migrate", "lmice private migrate", fmt.Sprintf("%d selected documents", len(selected)), platform.DeviceName(""), err)
	}()
	for _, source := range selected {
		if _, ok := privateMigrationFile(home, source); !ok {
			return errors.New("a selected document is no longer eligible")
		}
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		name := "document-" + hex.EncodeToString(random[:])
		root, base := filepath.Dir(source), filepath.Base(source)
		before, err := privateTreeOf(root, []string{base})
		if err != nil {
			return errors.New("could not read a selected document; original remains")
		}
		name, err = privateSealItem(recipient, name, func(tw *tar.Writer) error { return privateTar(tw, root, []string{base}) }, nil)
		if err != nil {
			return errors.New("could not encrypt a selected document; original remains")
		}
		encrypted, err := privateTreeOfItem(name, id)
		if err != nil || !maps.Equal(before, encrypted) {
			return errors.New("encrypted document did not verify; original remains")
		}
		after, err := privateTreeOf(root, []string{base})
		if err != nil || !maps.Equal(before, after) {
			return errors.New("document changed during migration; original remains")
		}
		if _, ok := privateMigrationFile(home, source); !ok {
			return errors.New("source changed after verification, check the encrypted copy")
		}
		if err := privateMoveAside(source, name); err != nil {
			return errors.New("could not move an original aside; check the private store")
		}
	}
	fmt.Fprintf(out, "%d documents encrypted and verified; originals kept aside. Compare with lmice private verify -n. Run lmice private verify only after an independent backup and restore.\n", len(selected))
	return nil
}

// ---------------------------------------------------------------- trees

// privateTreeOf describes root/NAME for each name as tar would hold it:
// path -> "d", "l TARGET" or "f PERM SHA256".
func privateTreeOf(root string, names []string) (map[string]string, error) {
	tree := map[string]string{}
	for _, top := range names {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			info, err := d.Info()
			if err != nil {
				return err
			}
			switch {
			case info.IsDir():
				tree[rel] = "d"
			case info.Mode()&fs.ModeSymlink != 0:
				link, err := os.Readlink(p)
				if err != nil {
					return err
				}
				tree[rel] = "l " + link
			case info.Mode().IsRegular():
				f, err := os.Open(p)
				if err != nil {
					return err
				}
				h := sha256.New()
				_, err = io.Copy(h, f)
				f.Close()
				if err != nil {
					return err
				}
				tree[rel] = fmt.Sprintf("f %o %s", privatePerm(info.Mode()), hex.EncodeToString(h.Sum(nil)))
			default:
				tree[rel] = "other"
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return tree, nil
}

// privatePerm is the permission bits compared: Windows keeps none worth
// comparing.
func privatePerm(m fs.FileMode) fs.FileMode {
	if runtime.GOOS == "windows" {
		return 0
	}
	return m.Perm()
}

// privateDigest is one hash of a tree, to see whether it changed.
func privateDigest(tree map[string]string) string {
	keys := make([]string, 0, len(tree))
	for k := range tree {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s\x00%s\n", k, tree[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// privateDecryptItem opens items/NAME.age with id and reads its whole tar,
// authenticating every chunk; each entry goes to visit with its contents.
func privateDecryptItem(name string, id age.Identity, visit func(h *tar.Header, r io.Reader) error) error {
	f, err := os.Open(privateItemPath(name))
	if err != nil {
		return err
	}
	defer f.Close()
	ar, err := age.Decrypt(bufio.NewReader(f), id)
	if err != nil {
		return fmt.Errorf("does not open with your key (%v)", err)
	}
	tr := tar.NewReader(ar)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("its contents cannot be read (%v)", err)
		}
		if err := privateEntryName(h.Name); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeSymlink {
			if err := privateLinkTarget(h.Linkname); err != nil {
				return err
			}
		}
		if err := visit(h, tr); err != nil {
			return err
		}
	}
	// What follows the tar's end is read too, so every chunk is checked.
	if _, err := io.Copy(io.Discard, ar); err != nil {
		return fmt.Errorf("its contents cannot be read (%v)", err)
	}
	return nil
}

// No parent steps, even after a safe-looking prefix. That prefix might
// itself be a link. Check on write and before verify or open trusts a tar.
func privateLinkTarget(target string) error {
	portable := strings.ReplaceAll(target, "\\", "/")
	if portable == "" || path.IsAbs(portable) || strings.Contains(portable, ":") || strings.Contains("/"+portable+"/", "/../") {
		return errors.New("private links must be relative and cannot contain parent steps or drive names")
	}
	return nil
}

// privateEntryName refuses a tar entry that would land outside its folder.
func privateEntryName(name string) error {
	clean := path.Clean(strings.TrimSuffix(name, "/"))
	if name == "" || path.IsAbs(name) || strings.Contains(name, "\\") || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != strings.TrimSuffix(name, "/") {
		return fmt.Errorf("it holds an entry with a name that leaves its folder (%q)", name)
	}
	return nil
}

// privateTreeOfItem is privateTreeOf for an item's contents.
func privateTreeOfItem(name string, id age.Identity) (map[string]string, error) {
	tree := map[string]string{}
	err := privateDecryptItem(name, id, func(h *tar.Header, r io.Reader) error {
		key := strings.TrimSuffix(h.Name, "/")
		switch h.Typeflag {
		case tar.TypeDir:
			tree[key] = "d"
		case tar.TypeSymlink:
			tree[key] = "l " + h.Linkname
		case tar.TypeReg:
			sum := sha256.New()
			if _, err := io.Copy(sum, r); err != nil {
				return err
			}
			tree[key] = fmt.Sprintf("f %o %s", privatePerm(fs.FileMode(h.Mode).Perm()), hex.EncodeToString(sum.Sum(nil)))
		default:
			tree[key] = "other"
		}
		return nil
	})
	return tree, err
}

// ---------------------------------------------------------------- verify

func privateVerify(opts cli.Options, out io.Writer) (err error) {
	if err := privateOwnerOnly("lmice private verify"); err != nil {
		return err
	}
	id, err := privateOpenIdentity()
	if err != nil {
		return err
	}
	question := "Remove each plain copy in " + privatePlainDir() + " whose item holds the same files?"
	if !opts.DryRun {
		defer func() { changes.RecordApproved("private.verify", question, err) }()
	}
	r := PrivateReport{Schema: privateSchema, Store: privateDir(), Exists: true}
	opened, matched, removed := 0, 0, 0
	var problems []string
	for _, it := range privateItems() {
		tree, err := privateTreeOfItem(it.Name, id)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", it.Name, err))
			continue
		}
		opened++
		dir := filepath.Join(privatePlainDir(), it.Name)
		if !vault.Exists(dir) {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: its plain copy cannot be read (%v); it stays", it.Name, err))
			continue
		}
		var tops []string
		for _, e := range entries {
			tops = append(tops, e.Name())
		}
		plain, err := privateTreeOf(dir, tops)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: its plain copy cannot be read (%v); it stays", it.Name, err))
			continue
		}
		if differ := privateDiffer(tree, plain); differ > 0 {
			problems = append(problems, fmt.Sprintf("%s: %d entries differ from its plain copy, which stays in %s: open the item (lmice private open %s) and compare before you remove either", it.Name, differ, dir, it.Name))
			continue
		}
		matched++
		if opts.DryRun {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", it.Name, err))
			continue
		}
		_ = os.Remove(filepath.Join(privatePlainDir(), it.Name+".from"))
		removed++
	}
	r.Items = privateItems()
	if opts.DryRun {
		r.Done = append(r.Done, fmt.Sprintf("Items opened: %d. Matching originals: %d. Preview only, nothing removed.", opened, matched))
	} else {
		r.Done = append(r.Done, fmt.Sprintf("%d items open with your key; %d plain copies proven the same and removed.", opened, removed))
	}
	r.Done = append(r.Done, problems...)
	r.Detail = r.Done[0]
	if werr := privateWrite(opts, out, r); werr != nil {
		return werr
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d items need a look (above); nothing of them was removed", len(problems))
	}
	return nil
}

// privateDiffer counts the entries two trees do not share alike.
func privateDiffer(a, b map[string]string) int {
	n := 0
	for k, v := range a {
		if b[k] != v {
			n++
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------- open, close

// The folder in memory open decrypts into, and the close it sets (each a
// variable: a test stands in a temporary folder for memory and sets no
// timer). Linux: private_linux.go; macOS: private_darwin.go.
var (
	// privateRAMFind is the folder and whether it is there (open).
	privateRAMFind = ramFind
	// privateRAMMake makes it, for items of about this many bytes; device
	// is what close needs to take it away again ("" on Linux).
	privateRAMMake = ramMake
	// privateRAMRelease wipes it.
	privateRAMRelease = ramRelease
	// privateScheduleClose sets `lmice private close -y` to run after this
	// long; what it gives is how privateCancelClose stops it.
	privateScheduleClose = scheduleClose
	privateCancelClose   = cancelClose
)

// privateManifest is open's record, in the RAM folder.
type privateManifest struct {
	Schema   string            `json:"schema_version"`
	Folder   string            `json:"folder"`
	Device   string            `json:"device,omitempty"`
	Closer   string            `json:"closer,omitempty"`
	Opened   string            `json:"opened"`
	ClosesAt string            `json:"closes_at"`
	Items    map[string]string `json:"items"`
}

func privateReadManifest() (privateManifest, error) {
	var m privateManifest
	folder, open := privateRAMFind()
	if !open {
		return m, errors.New("nothing is open")
	}
	raw, err := os.ReadFile(filepath.Join(folder, privateManifestName))
	if err != nil {
		return privateManifest{Folder: folder}, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return privateManifest{Folder: folder}, err
	}
	m.Folder = folder
	return m, nil
}

func parsePrivateOpen(rest []string) (names []string, length time.Duration, err error) {
	length = 30 * time.Minute
	for i := 0; i < len(rest); i++ {
		switch arg := rest[i]; {
		case arg == "--for":
			if i+1 >= len(rest) {
				return nil, 0, cli.UsageError("--for needs a time, such as 30m or 2h")
			}
			i++
			if length, err = time.ParseDuration(rest[i]); err != nil {
				return nil, 0, cli.UsageError("--for " + rest[i] + ": a time such as 30m or 2h")
			}
		case strings.HasPrefix(arg, "-"):
			return nil, 0, cli.UsageError("lmice private open [NAME...] [--for 30m]: unknown " + strconv.Quote(arg))
		default:
			if !privateNameOK(arg) {
				return nil, 0, cli.UsageError(fmt.Sprintf("%q is not an item name", arg))
			}
			names = append(names, arg)
		}
	}
	if length < time.Minute || length > 24*time.Hour {
		return nil, 0, cli.UsageError("--for is 1m to 24h")
	}
	return names, length, nil
}

func privateOpenRun(opts cli.Options, rest []string, out io.Writer) (err error) {
	names, length, err := parsePrivateOpen(rest)
	if err != nil {
		return err
	}
	if err := privateOwnerOnly("lmice private open"); err != nil {
		return err
	}
	if folder, open := privateRAMFind(); open {
		return fmt.Errorf("the private store is open already in %s: lmice private close (--save to keep edits), then open again", folder)
	}
	all := privateItems()
	var size int64
	if len(names) == 0 {
		for _, it := range all {
			names = append(names, it.Name)
		}
	}
	for _, n := range names {
		i := slices.IndexFunc(all, func(it PrivateItem) bool { return it.Name == n })
		if i < 0 {
			return fmt.Errorf("no private item %s (lmice private list)", n)
		}
		size += all[i].Bytes
	}
	if len(names) == 0 {
		return errors.New("the private store holds no items yet")
	}
	id, err := privateOpenIdentity()
	if err != nil {
		return err
	}
	folder, device, err := privateRAMMake(size)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = privateRAMRelease(folder, device)
		}
	}()
	now := time.Now()
	m := privateManifest{Schema: privateSchema, Folder: folder, Device: device, Opened: now.UTC().Format(time.RFC3339), ClosesAt: now.Add(length).UTC().Format(time.RFC3339), Items: map[string]string{}}
	for _, n := range names {
		dir := filepath.Join(folder, n)
		if err := privateExtract(n, id, dir); err != nil {
			return fmt.Errorf("%s: %v", n, err)
		}
		entries, _ := os.ReadDir(dir)
		var tops []string
		for _, e := range entries {
			tops = append(tops, e.Name())
		}
		tree, err := privateTreeOf(dir, tops)
		if err != nil {
			return err
		}
		m.Items[n] = privateDigest(tree)
	}
	if m.Closer, err = privateScheduleClose(length); err != nil {
		return fmt.Errorf("no close could be set for %s, so nothing stays open: %v", length, err)
	}
	raw, _ := json.MarshalIndent(m, "", "  ")
	if err := privateCreate(filepath.Join(folder, privateManifestName), raw); err != nil {
		privateCancelClose(m.Closer)
		return err
	}
	changes.Record("private.open", fmt.Sprintf("lmice private open (%d items) --for %s", len(names), length), "", platform.DeviceName(""), nil)
	r := privateStatus()
	r.Done = []string{fmt.Sprintf("%d items open in %s (in memory) until %s, when it is wiped. Edits there are not kept unless you run lmice private close --save.", len(names), folder, now.Add(length).Format("15:04"))}
	return privateWrite(opts, out, r)
}

// privateExtract decrypts items/NAME.age into dir: folders, files and
// links, never through a link, never outside dir.
func privateExtract(name string, id age.Identity, dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	type dated struct {
		p string
		t time.Time
	}
	var dirs []dated
	err := privateDecryptItem(name, id, func(h *tar.Header, r io.Reader) error {
		rel := filepath.FromSlash(strings.TrimSuffix(h.Name, "/"))
		dst := filepath.Join(dir, rel)
		if rel, err := filepath.Rel(dir, dst); err != nil || rel == "." || !filepath.IsLocal(rel) {
			return fmt.Errorf("it holds an entry outside its folder (%q)", h.Name)
		}
		// Every folder on the way must be a real folder made here.
		for parent := filepath.Dir(dst); parent != dir && len(parent) > len(dir); parent = filepath.Dir(parent) {
			info, err := os.Lstat(parent)
			if err != nil || !info.IsDir() {
				return fmt.Errorf("an entry lies under %q, which is not a folder of the item", filepath.Base(parent))
			}
		}
		mode := fs.FileMode(h.Mode).Perm()
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(dst, mode|0o700); err != nil {
				return err
			}
			dirs = append(dirs, dated{dst, h.ModTime})
		case tar.TypeSymlink:
			return os.Symlink(h.Linkname, dst)
		case tar.TypeReg:
			f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, r); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			_ = os.Chmod(dst, mode)
			return os.Chtimes(dst, h.ModTime, h.ModTime)
		default:
			return fmt.Errorf("it holds an entry of a kind lmice does not write (%c)", h.Typeflag)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Chtimes(dirs[i].p, dirs[i].t, dirs[i].t)
	}
	return nil
}

func privateClose(opts cli.Options, save bool, out io.Writer) (err error) {
	folder, open := privateRAMFind()
	if !open {
		r := privateStatus()
		r.Done = []string{"Nothing of the private store is open."}
		return privateWrite(opts, out, r)
	}
	if save {
		if err := privateOwnerOnly("lmice private close --save"); err != nil {
			return err
		}
	}
	m, merr := privateReadManifest()
	changed := []string{}
	for _, n := range slices.Sorted(maps.Keys(m.Items)) {
		dir := filepath.Join(folder, n)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var tops []string
		for _, e := range entries {
			tops = append(tops, e.Name())
		}
		tree, err := privateTreeOf(dir, tops)
		if err != nil || privateDigest(tree) != m.Items[n] {
			changed = append(changed, n)
		}
	}
	question := fmt.Sprintf("Wipe the open private folder %s?", folder)
	switch {
	case save && len(changed) > 0:
		question = fmt.Sprintf("Encrypt the %d changed items again (%s; each old one kept as NAME.age.bak-DATE), then wipe the open private folder %s?", len(changed), strings.Join(changed, ", "), folder)
	case len(changed) > 0:
		question = fmt.Sprintf("Wipe the open private folder %s, dropping the edits of %d items (%s; lmice private close --save keeps them)?", folder, len(changed), strings.Join(changed, ", "))
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("private.close", question, err) }()
	var done []string
	if save && len(changed) > 0 {
		recipient, err := privateRecipient()
		if err != nil {
			return err
		}
		for _, n := range changed {
			if err := privateReseal(recipient, n, filepath.Join(folder, n)); err != nil {
				return fmt.Errorf("%s was not saved, and the folder stays open: %v", n, err)
			}
			done = append(done, fmt.Sprintf("private item %s encrypted again (the old one kept beside it)", n))
		}
	}
	if merr == nil {
		privateCancelClose(m.Closer)
	}
	if err := privateRAMRelease(folder, m.Device); err != nil {
		return err
	}
	r := privateStatus()
	r.Done = append(done, fmt.Sprintf("The open private folder %s is wiped.", folder))
	return privateWrite(opts, out, r)
}

// privateReseal encrypts dir's contents as items/NAME.age again; the old
// file is kept as NAME.age.bak-DATE.
func privateReseal(recipient age.Recipient, name, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var tops []string
	for _, e := range entries {
		tops = append(tops, e.Name())
	}
	tmpName := "." + name + ".saving"
	made, err := privateSealItem(recipient, tmpName, func(tw *tar.Writer) error { return privateTar(tw, dir, tops) }, nil)
	if err != nil {
		return err
	}
	cur := privateItemPath(name)
	bak := vault.BakName(cur + ".bak-" + time.Now().Format("2006-01-02"))
	if err := os.Rename(cur, bak); err != nil {
		os.Remove(privateItemPath(made))
		return err
	}
	if err := os.Rename(privateItemPath(made), cur); err != nil {
		_ = os.Rename(bak, cur)
		return err
	}
	syncDir(privateItemsDir())
	return nil
}
