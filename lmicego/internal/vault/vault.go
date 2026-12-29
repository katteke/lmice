// Package vault is lmice vault on lmice.exe: this PC's own secrets, used
// without being seen (ADR 0064, 0080), in the same files as the Linux vault
// so one can move to the other: VAULT/NAME is ~/.local/share/linuxmice/vault/VAULT/NAME.age
// (the password, the one-time code seed and the note, encrypted with the
// `age` program to the vault's key in ~/.config/linuxmice/vault/VAULT.key)
// and NAME.toml beside it (kind, user, sites, how agents may use it).
//
// The owner's choices for Windows, 2026-11-26: the `age` program (winget
// FiloSottile.age), as the Linux vault calls the system's; and a secret that
// asks before each use is approved only by a person at a terminal here (no
// GUI on this PC), so an agent's use of one is refused.
//
// What runs here: the list, init, add (also from Windows Credential
// Manager), remove, show (a person's terminal only), run, http, code, uses,
// agents, ask and protect (a passphrase-protected vault, vaultprotect.go).
// What the Linux vault has besides (the Vault page's Allow, fill, reveal, copies
// in other devices' files, sudo, import) is a fleet device's.
//
// On Linux the Rust lmice's vault.rs still answers most of lmice vault and
// hands lmice-go the verbs moved here so far, each answered as vault.rs did
// (vaultlinux.go: the list and the requests waiting for the owner).
package vault

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	totpsha1 "crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const vaultSchema = "linuxmice.vault.v2"

// vaultUses are the uses an agent may be given (vault_use.rs); sudo is a
// fleet device's (it reaches another device's sudo) and fill an agent
// desktop's, both kept so a secret moved here keeps its list; sign is a
// fleet release key's (releasepublish.go), which signs only a person at a
// terminal unless the owner gives agents this use.
var vaultUses = []string{"http", "fill", "code", "run", "sudo", "sign"}

// The vault's two ties to the rest of lmice, hooks main sets at startup
// (portskexpq.go, reach.go); without them the vault works as on a machine
// that keeps nothing of either.
var (
	// KexForget drops Attention's kept post-quantum answer after a
	// rekey, so its next read is new.
	KexForget = func() {}
	// KeepsDataHere: this machine keeps its data on it (`fleet
	// standalone --local`), so its files are not encrypted to the backup
	// key too (ADR 0120).
	KeepsDataHere = func() bool { return false }
)

// Config is vault.toml.
type Config struct {
	Vaults          []string
	BackupRecipient string
	GUI             string
	Agents          map[string]string
	// TestKeys is per vault the owner's standing policy for agents'
	// changes of uses (vault.toml's [test_keys], the Linux vault's lmice
	// vault policy): allow, allow-except-live; absent is ask.
	TestKeys map[string]string
	// Broker is the vault broker's socket (lmice vault broker) for the
	// vaults this account does not have.
	Broker string
}

// Payload is a secret's encrypted part, bound to its vault, name and
// sites (finding 9 of the Linux vault's security audit).
type Payload struct {
	Password string   `json:"password"`
	TOTP     string   `json:"totp"`
	Note     string   `json:"note"`
	Vault    string   `json:"-"`
	Name     string   `json:"-"`
	Sites    []string `json:"-"`
}

// vaultTarget is a copy of a secret in another device's settings file, kept
// as it is (written there by a fleet device's lmice vault push).
type vaultTarget struct {
	Device  string `json:"device"`
	File    string `json:"file"`
	Key     string `json:"key"`
	Restart string `json:"restart"`
}

// Meta is a secret's plain part.
type Meta struct {
	Kind    string        `json:"kind"`
	User    string        `json:"user"`
	Domains []string      `json:"domains"`
	Added   string        `json:"added"`
	Changed string        `json:"changed"`
	Targets []vaultTarget `json:"targets"`
	Ask     bool          `json:"ask,omitempty"`
	HasTOTP bool          `json:"has_totp,omitempty"`
	Uses    []string      `json:"uses,omitempty"`
}

// VaultEntry is one secret in the list: never its value.
type VaultEntry struct {
	Vault string `json:"vault"`
	Name  string `json:"name"`
	Meta
	AgentsMay []string `json:"agents_may"`
	AgentsUse bool     `json:"agents_use"`
}

// VaultReport is `lmice vault`, as the Linux vault writes it.
type VaultReport struct {
	SchemaVersion string            `json:"schema_version"`
	Ready         bool              `json:"ready"`
	Detail        string            `json:"detail"`
	Vaults        []string          `json:"vaults"`
	Entries       []VaultEntry      `json:"entries"`
	Requests      []Request         `json:"requests"`
	Agents        map[string]string `json:"agents"`
	TestKeys      map[string]string `json:"test_keys"`
	Protected     []string          `json:"protected"`
	AgentsVault   string            `json:"agents_vault"`
	Broker        string            `json:"broker,omitempty"`
}

// Home is the home the vault lives under (USERPROFILE on Windows).
func Home() string {
	home, _ := os.UserHomeDir()
	return home
}

func ConfigPath() string {
	return filepath.Join(Home(), ".config", "linuxmice", "vault.toml")
}
func KeyDir() string { return filepath.Join(Home(), ".config", "linuxmice", "vault") }
func KeyPath(v string) string {
	return filepath.Join(KeyDir(), v+".key")
}
func DataDir(v string) string {
	return filepath.Join(Home(), ".local", "share", "linuxmice", "vault", v)
}
func Files(v, name string) (string, string) {
	dir := DataDir(v)
	return filepath.Join(dir, name+".age"), filepath.Join(dir, name+".toml")
}

// Here: this account has a vault on this machine (its settings in
// vault.toml or lmice.toml's [vault]).
func Here() bool {
	_, err := os.Stat(ConfigPath())
	return err == nil || config.HasPart(Home(), "vault")
}

// Protected: the vault's key is kept only encrypted with a passphrase
// (`vault protect`, vaultprotect.go), opened only by age for a person at a
// terminal.
func Protected(v string) bool {
	_, wrapped := os.Stat(filepath.Join(KeyDir(), v+".key.age"))
	_, plain := os.Stat(KeyPath(v))
	return wrapped == nil && plain != nil
}

// HasPlainKey reports whether vault v has a plain key file on disk.
func HasPlainKey(v string) bool {
	return Exists(KeyPath(v))
}

// Plain is a vault's or a secret's name: letters, digits, . _ -.
func Plain(word string) bool {
	return word != "" && !strings.HasPrefix(word, ".") && cli.PlainName(word)
}

// Org is the organisation's vault: named after this machine's own
// fleet, else business (vault.rs's org_vault). Once the vault is set up,
// a fleet renamed later (fleetname.go) keeps its vault: the vault of the
// fleet's name when there is one, else the one vault init made beside
// personal and work, as it was named then.
func Org() string {
	// This machine's own fleet, or the one it is a member of.
	name, kind := platform.FleetHere()
	if kind != "own" && kind != "member" {
		name = ""
	}
	if c, err := ReadConfig(); err == nil && len(c.Vaults) > 0 && !slices.Contains(c.Vaults, name) {
		var other []string
		for _, v := range c.Vaults {
			if v != "personal" && v != "work" {
				other = append(other, v)
			}
		}
		if len(other) == 1 {
			return other[0]
		}
	}
	if Plain(name) {
		return name
	}
	return "business"
}

// Names are vault.toml's vaults, or what init makes on a new install.
func Names() []string {
	if c, err := ReadConfig(); err == nil && len(c.Vaults) > 0 {
		return c.Vaults
	}
	return []string{"personal", Org(), "work"}
}

func ReadConfig() (Config, error) {
	var c Config
	raw, err := configText()
	if errors.Is(err, fs.ErrNotExist) {
		return c, errors.New("the vault is not set up on this machine: lmice vault init")
	}
	if err != nil {
		return c, err
	}
	top, tables, _, err := readTOMLDoc(string(raw))
	if err != nil {
		return c, fmt.Errorf("vault.toml: %v", err)
	}
	c.Vaults = TOMLStrings(top["vaults"])
	c.BackupRecipient, _ = top["backup_recipient"].(string)
	c.GUI, _ = top["gui"].(string)
	c.Broker, _ = top["broker"].(string)
	c.Agents = map[string]string{}
	for k, v := range tables["agents"] {
		if s, ok := v.(string); ok {
			c.Agents[k] = s
		}
	}
	c.TestKeys = map[string]string{}
	for k, v := range tables["test_keys"] {
		if s, ok := v.(string); ok {
			c.TestKeys[k] = s
		}
	}
	for _, v := range c.Vaults {
		if !Plain(v) {
			return c, errors.New("vault.toml: vault names are plain words")
		}
	}
	if c.BackupRecipient != "" && !agefile.RecipientForm(c.BackupRecipient) {
		return c, errors.New("vault.toml: backup_recipient is an age public key (age1pq1... post-quantum, or age1... X25519)")
	}
	return c, nil
}

// configText is the vault's settings as text. lmice.toml's [vault] comes
// first where lmice is lmice-go alone; on Linux the Rust lmice's vault
// writes vault.toml alone (vault_use.rs's save_config), so lmice.toml's
// part can be older there and vault.toml comes first, as the Rust vault
// reads it.
func configText() ([]byte, error) {
	if !platform.GoOnly() {
		raw, err := os.ReadFile(ConfigPath())
		if !errors.Is(err, fs.ErrNotExist) {
			return raw, err
		}
	}
	return config.PartText(Home(), "vault", ConfigPath())
}

func writeVaultConfig(c Config) error {
	var b strings.Builder
	b.WriteString("# lmice vault (ADR 0064, 0080): vaults, the backup key's public half,\n# and per vault whether agents may use it (use, ask, never).\n")
	fmt.Fprintf(&b, "vaults = %s\nbackup_recipient = %s\ngui = %s\n", tomlList(c.Vaults), toml.Quote(c.BackupRecipient), toml.Quote(c.GUI))
	if c.Broker != "" {
		fmt.Fprintf(&b, "broker = %s\n", toml.Quote(c.Broker))
	}
	if len(c.Agents) > 0 {
		b.WriteString("\n[agents]\n")
		keys := make([]string, 0, len(c.Agents))
		for k := range c.Agents {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, toml.Quote(c.Agents[k]))
		}
	}
	if len(c.TestKeys) > 0 {
		b.WriteString("\n[test_keys]\n")
		keys := make([]string, 0, len(c.TestKeys))
		for k := range c.TestKeys {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, toml.Quote(c.TestKeys[k]))
		}
	}
	if err := WritePrivate(ConfigPath(), []byte(b.String())); err != nil {
		return err
	}
	return config.PartWritten(Home(), "vault", []byte(b.String()))
}

// readTOMLDoc reads the TOML the vault keeps: top-level keys, [tables] and
// [[arrays of tables]].
func readTOMLDoc(text string) (map[string]any, map[string]map[string]any, map[string][]map[string]any, error) {
	top, tables, arrays := map[string]any{}, map[string]map[string]any{}, map[string][]map[string]any{}
	into := top
	p := toml.NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		if p.Peek() == '[' {
			header, err := p.Header()
			if err != nil {
				return nil, nil, nil, err
			}
			if name, ok := strings.CutPrefix(header, "["); ok {
				name = strings.TrimSuffix(name, "]")
				into = map[string]any{}
				arrays[name] = append(arrays[name], into)
				continue
			}
			if tables[header] == nil {
				tables[header] = map[string]any{}
			}
			into = tables[header]
			continue
		}
		key, value, err := p.KeyValue()
		if err != nil {
			return nil, nil, nil, err
		}
		if _, twice := into[key]; twice {
			return nil, nil, nil, fmt.Errorf("%s is given twice", key)
		}
		into[key] = value
	}
	return top, tables, arrays, nil
}

func TOMLStrings(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func tomlList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = toml.Quote(s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func ReadMeta(v, name string) Meta {
	m, _ := readMetaChecked(v, name)
	return m
}

// readMetaChecked is ReadMeta and whether the plain part was read: false
// when it is missing, unreadable, not Meta's shape or without its kind
// (lmice always writes one), so a caller that must not take an empty plain
// part for "does not ask" can tell.
func readMetaChecked(v, name string) (Meta, bool) {
	m := Meta{Domains: []string{}, Targets: []vaultTarget{}}
	_, path := Files(v, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, false
	}
	top, tables, arrays, err := readTOMLDoc(string(raw))
	if err != nil || !metaFits(top, tables, arrays) {
		return m, false
	}
	m.Kind, _ = top["kind"].(string)
	m.User, _ = top["user"].(string)
	m.Domains = TOMLStrings(top["domains"])
	m.Added, _ = top["added"].(string)
	m.Changed, _ = top["changed"].(string)
	m.Ask, _ = top["ask"].(bool)
	m.HasTOTP, _ = top["has_totp"].(bool)
	if uses := TOMLStrings(top["uses"]); len(uses) > 0 {
		m.Uses = uses
	}
	for _, t := range arrays["targets"] {
		var target vaultTarget
		target.Device, _ = t["device"].(string)
		target.File, _ = t["file"].(string)
		target.Key, _ = t["key"].(string)
		target.Restart, _ = t["restart"].(string)
		m.Targets = append(m.Targets, target)
	}
	_, hasKind := top["kind"].(string)
	return m, hasKind
}

// metaFits: a secret's plain part holds only Meta's keys, each of its
// type, as the Linux vault reads it (vault.rs's Meta, deny_unknown_fields):
// a file that does not is read as an empty plain part there, so here too.
func metaFits(top map[string]any, tables map[string]map[string]any, arrays map[string][]map[string]any) bool {
	strs := func(v any) bool {
		list, ok := v.([]any)
		if !ok {
			return false
		}
		for _, item := range list {
			if _, ok := item.(string); !ok {
				return false
			}
		}
		return true
	}
	if len(tables) > 0 {
		return false
	}
	for k, v := range top {
		ok := false
		switch k {
		case "kind", "user", "added", "changed":
			_, ok = v.(string)
		case "domains", "uses":
			ok = strs(v)
		case "ask", "has_totp":
			_, ok = v.(bool)
		case "targets":
			list, isList := v.([]any)
			ok = isList && len(list) == 0 && len(arrays["targets"]) == 0
		}
		if !ok {
			return false
		}
	}
	for name, list := range arrays {
		if name != "targets" {
			return false
		}
		for _, t := range list {
			for k, v := range t {
				if _, ok := v.(string); !ok || k != "device" && k != "file" && k != "key" && k != "restart" {
					return false
				}
			}
			if _, ok := t["device"]; !ok {
				return false
			}
			if _, ok := t["file"]; !ok {
				return false
			}
		}
	}
	return true
}

func (m Meta) toml() string {
	var b strings.Builder
	fmt.Fprintf(&b, "kind = %s\nuser = %s\ndomains = %s\nadded = %s\nchanged = %s\n", toml.Quote(m.Kind), toml.Quote(m.User), tomlList(m.Domains), toml.Quote(m.Added), toml.Quote(m.Changed))
	if m.Ask {
		b.WriteString("ask = true\n")
	}
	if m.HasTOTP {
		b.WriteString("has_totp = true\n")
	}
	if len(m.Uses) > 0 {
		fmt.Fprintf(&b, "uses = %s\n", tomlList(m.Uses))
	}
	if len(m.Targets) == 0 {
		b.WriteString("targets = []\n")
	}
	for _, t := range m.Targets {
		fmt.Fprintf(&b, "\n[[targets]]\ndevice = %s\nfile = %s\nkey = %s\nrestart = %s\n", toml.Quote(t.Device), toml.Quote(t.File), toml.Quote(t.Key), toml.Quote(t.Restart))
	}
	return b.String()
}

func (p Payload) toml() string {
	var b strings.Builder
	fmt.Fprintf(&b, "password = %s\ntotp = %s\nnote = %s\n", toml.Quote(p.Password), toml.Quote(p.TOTP), toml.Quote(p.Note))
	if p.Vault != "" {
		fmt.Fprintf(&b, "vault = %s\nname = %s\n", toml.Quote(p.Vault), toml.Quote(p.Name))
	}
	if len(p.Sites) > 0 {
		fmt.Fprintf(&b, "sites = %s\n", tomlList(p.Sites))
	}
	return b.String()
}

// WritePrivate writes a file through a new one beside it. On Windows the
// profile's own permissions keep it this account's (and the
// administrators'); elsewhere it is 0600. The rename is tried a few times
// (fileops.RenameSoon): on Windows a scanner holding the file just written refuses
// it for a moment.
func WritePrivate(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary := path + ".new"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return err
	}
	return fileops.RenameSoon(temporary, path)
}

// Spec reads VAULT/NAME[:field].
func Spec(spec string) (v, name, field string, err error) {
	c, err := ReadConfig()
	if err != nil {
		return "", "", "", err
	}
	path, field, found := strings.Cut(spec, ":")
	if !found {
		field = "password"
	}
	v, name, ok := strings.Cut(path, "/")
	if !ok {
		return "", "", "", cli.UsageError(fmt.Sprintf("secrets are VAULT/NAME (e.g. work/github); vaults: %s", strings.Join(c.Vaults, ", ")))
	}
	if !slices.Contains(c.Vaults, v) {
		return "", "", "", cli.UsageError(fmt.Sprintf("no vault %q; vaults: %s", v, strings.Join(c.Vaults, ", ")))
	}
	if !Plain(name) {
		return "", "", "", cli.UsageError("secret names are plain words (letters, digits, . _ -)")
	}
	switch field {
	case "password", "totp", "note", "code", "user":
	default:
		return "", "", "", cli.UsageError("fields are password, user, code (the current one-time code), totp (its seed) and note")
	}
	return v, name, field, nil
}

// ---------------------------------------------------------------- age

// Age runs the age program with these arguments and input (a
// variable: a test never needs age).
var Age = func(args []string, input []byte) ([]byte, error) {
	cmd := exec.Command("age", args...)
	cmd.Stdin = bytes.NewReader(input)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return nil, errors.New(ageMissing("age"))
		}
		line, _, _ := strings.Cut(strings.TrimSpace(errOut.String()), "\n")
		return nil, fmt.Errorf("age: %s", strings.TrimPrefix(strings.TrimSpace(line), "age: error: "))
	}
	return out.Bytes(), nil
}

// Keygen makes a new key file, post-quantum (age-keygen -pq: a hybrid
// ML-KEM-768 + X25519 identity, AGE-SECRET-KEY-PQ-1..., whose recipient is
// age1pq1...), and refuses an age older than 1.3, which has none; a test
// replaces it. Recipient reads a key's public half (variables, as
// Age).
//
// Why post-quantum: an X25519 recipient is in every copy of the vault (its
// public half, VAULT.pub, and each entry's header), so a copy taken now
// could be opened by a quantum computer later, without the passphrase.
var Keygen = func(path string) error {
	if err := vaultAgePQReady(); err != nil {
		return err
	}
	if _, err := vaultKeygenRun([]string{"-pq", "-o", path}); err != nil {
		return err
	}
	pq, err := vaultKeyFilePQ(path)
	if err != nil {
		return err
	}
	if !pq {
		return fmt.Errorf("age-keygen -pq wrote no post-quantum key to %s: %s", path, ageUpdate())
	}
	return nil
}

// vaultKeygenRun runs age-keygen with these arguments and gives its
// standard output (a variable: a test never runs age-keygen).
var vaultKeygenRun = func(args []string) ([]byte, error) {
	cmd := exec.Command("age-keygen", args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		Wipe(out.Bytes())
		return nil, fmt.Errorf("age-keygen: %s", strings.TrimSpace(errOut.String()))
	case err != nil:
		return nil, errors.New(ageMissing("age-keygen"))
	}
	return out.Bytes(), nil
}

// vaultAgeVersion is `age --version`'s answer, such as v1.3.2 (a variable:
// a test says which age it has).
var vaultAgeVersion = func() (string, error) {
	out, err := exec.Command("age", "--version").Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return "", errors.New(ageMissing("age"))
	}
	return strings.TrimSpace(string(out)), nil
}

// vaultAgePQReady: this age makes and encrypts to post-quantum keys (age
// 1.3.0 and later); else an error naming the update. An age whose version
// is no number (a build from source says "(devel)") is let try: what
// age-keygen -pq writes is checked after.
func vaultAgePQReady() error {
	version, err := vaultAgeVersion()
	if err != nil {
		return err
	}
	major, minor, ok := ageVersionNumbers(version)
	if ok && (major < 1 || major == 1 && minor < 3) {
		return fmt.Errorf("age %s makes no post-quantum keys (age 1.3 and later do), and lmice makes a vault's key post-quantum only: %s", strings.TrimPrefix(version, "v"), ageUpdate())
	}
	return nil
}

// ageVersionNumbers reads v1.3.2 or 1.3.2: its major and minor numbers.
func ageVersionNumbers(version string) (major, minor int, ok bool) {
	parts := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(version), "v"), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	return major, minor, err1 == nil && err2 == nil
}

// ageUpdate is how to get age 1.3 or later here.
func ageUpdate() string {
	if runtime.GOOS == "windows" {
		return "update age to 1.3 or later: winget upgrade FiloSottile.age, then open a new terminal"
	}
	return "update age to 1.3 or later: the platform's package (brew upgrade age; Debian 13's is 1.2.1) or the release at https://github.com/FiloSottile/age/releases"
}

// PostQuantum: vault v's own key is post-quantum (age1pq1...). It reads
// VAULT.pub, the public half every secret is encrypted to; a vault with a
// plain key and no VAULT.pub is judged by its key file's identity line
// (AGE-SECRET-KEY-PQ-1...), read and wiped, no program run. An error when
// the vault has no key here or VAULT.pub is not one age public key.
// lmice setup save, setup copy, vault rekey and lmice ports kex ask it.
func PostQuantum(v string) (bool, error) {
	if raw, err := os.ReadFile(PubPath(v)); err == nil {
		r, ok := agefile.RecipientText(raw)
		if !ok {
			return false, fmt.Errorf("%s.pub is not one age public key", v)
		}
		return agefile.RecipientPQ(r), nil
	}
	if Protected(v) {
		return false, fmt.Errorf("the protected %s vault has no %s.pub, so its key's kind is not known without the passphrase: lmice vault fix-pub %s -y, at a terminal", v, v, v)
	}
	if !Exists(KeyPath(v)) {
		return false, fmt.Errorf("no key for the %s vault here", v)
	}
	return vaultKeyFilePQ(KeyPath(v))
}

// vaultKeyFilePQ: the plain key file holds a post-quantum identity
// (AGE-SECRET-KEY-PQ-1...); an error when it holds no age identity.
func vaultKeyFilePQ(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	defer Wipe(raw)
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if s := strings.TrimSpace(string(line)); agefile.SecretLine(s) {
			return strings.HasPrefix(strings.ToUpper(s), "AGE-SECRET-KEY-PQ-1"), nil
		}
	}
	return false, fmt.Errorf("%s holds no age key", filepath.Base(path))
}

// vaultRecipientsMix refuses a post-quantum and an X25519 recipient for
// one file, as age does ("can't mix post-quantum and classic recipients"):
// the X25519 one would leave the file open to a quantum computer.
func vaultRecipientsMix(v, own, backup string) error {
	if backup == "" || agefile.RecipientPQ(own) == agefile.RecipientPQ(backup) {
		return nil
	}
	if agefile.RecipientPQ(own) {
		return fmt.Errorf("the %s vault's key is post-quantum and vault.toml's backup_recipient is X25519 (age1...): age encrypts no file to both kinds, as the X25519 one would leave it open to a quantum computer; make the backup key post-quantum (age-keygen -pq where it is kept) and put its age1pq1... public half in backup_recipient", v)
	}
	return fmt.Errorf("vault.toml's backup_recipient is post-quantum and the %s vault's key is X25519 (age1...): age encrypts no file to both kinds; make the vault's key post-quantum: lmice vault rekey %s --pq -y", v, v)
}

var Recipient = func(path string) (string, error) {
	out, err := exec.Command("age-keygen", "-y", path).Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return "", errors.New(ageMissing("age-keygen"))
	}
	own := strings.TrimSpace(string(out))
	if err != nil || !strings.HasPrefix(own, "age1") {
		return "", errors.New("no key for this vault: lmice vault init")
	}
	return own, nil
}

func ageMissing(program string) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf("the `%s` program is missing: winget install FiloSottile.age, then open a new terminal", program)
	}
	return fmt.Sprintf("the `%s` program is missing (apt install age, pacman -S age, brew install age)", program)
}

// PubPath is VAULT.pub, a protected vault's public half.
func PubPath(v string) string { return filepath.Join(KeyDir(), v+".pub") }

// OwnRecipient is the vault's public half: VAULT.pub, else its key's.
// A VAULT.pub that is not a single age1... line is refused before anything
// is encrypted to it; that it belongs to the key is checked each time a
// person opens the sealed key (vaultCheckPub).
func OwnRecipient(v string) (string, error) {
	if raw, err := os.ReadFile(PubPath(v)); err == nil {
		if r, ok := agefile.RecipientText(raw); ok {
			return r, nil
		}
		return "", fmt.Errorf("%s.pub is not one age public key (a single age1... line), so nothing is encrypted to it; write it again from the sealed key: lmice vault fix-pub %s -y, at this terminal", v, v)
	}
	if Protected(v) {
		return "", fmt.Errorf("the protected %s vault has no %s.pub, its public half, so nothing can be added to it; write it from the sealed key: lmice vault fix-pub %s -y, at this terminal", v, v, v)
	}
	return Recipient(KeyPath(v))
}

// vaultPubMismatch: VAULT.pub names another key than the vault's own.
type vaultPubMismatch struct{ v, pub, own, fix string }

func (e vaultPubMismatch) Error() string {
	return fmt.Sprintf("CRITICAL: %s.pub does not belong to the %s vault's key (it names %s; the key's public half is %s). Every secret added to %s since that file changed was encrypted to that other key and may be readable by whoever holds it. Nothing was opened. Fix, at this terminal: %s; it keeps the wrong %s.pub aside, writes the right one from the sealed key and names each secret the key cannot open: treat each of those as known to someone else: change it where it is used, lmice vault remove %s/NAME -y, then add the new value with lmice vault add %s/NAME -y",
		e.v, e.v, e.pub, e.own, e.v, e.fix, e.v, e.v, e.v)
}

// vaultCheckPub compares the public half of the key a person just opened
// with VAULT.pub, which every secret added since is encrypted to: a
// VAULT.pub put there by someone else (a planted copy, a restore from a
// copy changed in the cloud) would have each new secret readable by them.
// No VAULT.pub: nothing was encrypted to one.
func vaultCheckPub(v string, key []byte) error {
	raw, err := os.ReadFile(PubPath(v))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	own, err := vaultRecipientOf(key)
	if err != nil {
		return err
	}
	if pub, ok := agefile.RecipientText(raw); pub != own {
		fix := fmt.Sprintf("lmice vault fix-pub %s -y", v)
		if !Protected(v) {
			// Halfway protected: protect run again writes VAULT.pub from
			// the sealed key.
			fix = fmt.Sprintf("lmice vault protect %s -y", v)
		}
		if !ok {
			pub = "no single age1... line" // its text is not shown
		}
		return vaultPubMismatch{v: v, pub: pub, own: own, fix: fix}
	}
	return nil
}

// vaultOpenSealed opens VAULT/NAME's file with the vault's sealed key: age
// asks a person for the passphrase and gives the key, whose public half is
// checked against VAULT.pub before the secret is opened with it; the key is
// held in memory for that moment alone and wiped.
func vaultOpenSealed(v, secret string) ([]byte, error) {
	key, err := vaultOpenKey(WrappedPath(v))
	if err != nil {
		return nil, err
	}
	defer Wipe(key)
	if err := vaultCheckPub(v, key); err != nil {
		return nil, err
	}
	in := append(slices.Clone(key), '\n')
	defer Wipe(in)
	return Age([]string{"-d", "-i", "-", secret}, in)
}

// Decrypt opens VAULT/NAME with its key and checks it was written as
// that secret.
func Decrypt(v, name string) (Payload, error) {
	var p Payload
	secret, _ := Files(v, name)
	if _, err := os.Stat(secret); err != nil {
		return p, fmt.Errorf("no secret %s/%s", v, name)
	}
	var plain []byte
	var err error
	if Protected(v) {
		// age opens the sealed key and asks for its passphrase on the
		// console; only a person at this terminal is let that far
		// (vaultprotect.go). The opened key's public half must be
		// VAULT.pub's (vaultCheckPub).
		if !Person() {
			return p, fmt.Errorf("the %s vault is protected with a passphrase: only a person at this PC's terminal opens it (age asks for the passphrase there); agents and programs never do", v)
		}
		fmt.Fprintf(os.Stderr, "lmice: %s/%s is in the protected %s vault: age asks for its passphrase.\n", v, name, v)
		plain, err = vaultOpenSealed(v, secret)
	} else {
		plain, err = Age([]string{"-d", "-i", KeyPath(v), secret}, nil)
		// A protect that has not finished: the secret is under the sealed
		// new key already; a person opens it with the passphrase.
		if err != nil && Person() && Exists(WrappedPath(v)) {
			fmt.Fprintf(os.Stderr, "lmice: %s/%s is under the %s vault's new sealed key (lmice vault protect %s has not finished): age asks for its passphrase.\n", v, name, v, v)
			plain, err = vaultOpenSealed(v, secret)
		}
	}
	if err != nil {
		return p, err
	}
	defer Wipe(plain)
	return vaultParsePayload(v, name, plain)
}

// vaultParsePayload reads an opened secret and checks it was written as
// VAULT/NAME.
func vaultParsePayload(v, name string, plain []byte) (Payload, error) {
	var p Payload
	top, _, _, err := readTOMLDoc(string(plain))
	if err != nil {
		return p, errors.New("the secret's contents can't be read")
	}
	p.Password, _ = top["password"].(string)
	p.TOTP, _ = top["totp"].(string)
	p.Note, _ = top["note"].(string)
	p.Vault, _ = top["vault"].(string)
	p.Name, _ = top["name"].(string)
	p.Sites = TOMLStrings(top["sites"])
	if p.Vault != "" && (p.Vault != v || p.Name != name) {
		return Payload{}, fmt.Errorf("the file of %s/%s holds the secret written as %s/%s: it was moved or copied there outside lmice, so it is not used", v, name, p.Vault, p.Name)
	}
	return p, nil
}

// Wipe overwrites bytes that held a secret. Go's strings can't be wiped;
// the bytes it can are.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Store writes the secret, bound to its vault, name and sites (the
// old one kept as .age.bak-DATE), and its plain part.
func Store(v, name string, p Payload, m Meta) error {
	unlock, err := vaultLock(v)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := ReadConfig()
	if err != nil {
		return err
	}
	own, err := OwnRecipient(v)
	if err != nil {
		return err
	}
	args, err := vaultRecipientArgs(v, own, c)
	if err != nil {
		return err
	}
	p.Vault, p.Name, p.Sites = v, name, m.Domains
	plain := []byte(p.toml())
	encrypted, err := Age(args, plain)
	Wipe(plain)
	if err != nil {
		return err
	}
	secret, metadata := Files(v, name)
	if err := os.MkdirAll(filepath.Dir(secret), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(secret); err == nil {
		if err := os.Rename(secret, BakName(secret+".bak-"+time.Now().Format("2006-01-02"))); err != nil {
			return err
		}
	}
	if err := WritePrivate(secret, encrypted); err != nil {
		return err
	}
	return WritePrivate(metadata, []byte(m.toml()))
}

// vaultRecipientArgs are age's -r arguments for a file of vault v: its own
// key, and the backup key unless this machine's data stays on it (ADR
// 0120); a post-quantum and an X25519 one together are refused.
func vaultRecipientArgs(v, own string, c Config) ([]string, error) {
	args := []string{"-r", own}
	if c.BackupRecipient != "" && !KeepsDataHere() {
		if err := vaultRecipientsMix(v, own, c.BackupRecipient); err != nil {
			return nil, err
		}
		args = append(args, "-r", c.BackupRecipient)
	}
	return args, nil
}

// BakName is path, or path-1, -2... when it exists (never a copy over one).
func BakName(path string) string {
	name := path
	for n := 1; ; n++ {
		if _, err := os.Stat(name); err != nil {
			return name
		}
		name = fmt.Sprintf("%s-%d", path, n)
	}
}

// ---------------------------------------------------------------- who asks

// Person: a person at this terminal asks, not an agent's shell or a
// program (a variable: a test says which).
var Person = func() bool {
	return cli.AgentShell() == "" && cli.Terminal(os.Stdin)
}

// Who is who uses a secret, as the change log says it.
func Who() string {
	switch {
	case vaultCaller != "":
		return vaultCaller
	case Person():
		return "you"
	case cli.AgentShell() != "":
		return cli.AgentShell()
	}
	return "a program"
}

func vaultOwnerOnly(what string) error {
	if !Person() {
		return fmt.Errorf("%s is the owner's to set, from a terminal, not an agent's or a program's", what)
	}
	return nil
}

// vaultPolicy is whether agents may use a vault: use (default), ask, never.
func vaultPolicy(v string) string {
	if c, err := ReadConfig(); err == nil {
		if p := c.Agents[v]; p == "use" || p == "ask" || p == "never" {
			return p
		}
	}
	return "use"
}

// vaultEffective are the uses agents have: the secret's own list, else by
// kind.
func vaultEffective(m Meta) []string {
	if len(m.Uses) > 0 {
		return m.Uses
	}
	switch m.Kind {
	case "login":
		return []string{"fill", "code", "http"}
	case "token":
		return []string{"http"}
	}
	return []string{}
}

// Check refuses an agent a use the owner did not allow; true: allowed
// after a person's yes.
func Check(v, name, how string) (bool, error) {
	if Person() {
		return false, nil
	}
	if Protected(v) {
		return false, fmt.Errorf("the %s vault is protected with a passphrase and agents never open it", v)
	}
	policy := vaultPolicy(v)
	if policy == "never" {
		return false, fmt.Errorf("agents may not use the %s vault (the owner set it to never; lmice vault agents %s use|ask|never)", v, v)
	}
	allowed := vaultEffective(ReadMeta(v, name))
	if !slices.Contains(allowed, how) {
		have := "nothing"
		if len(allowed) > 0 {
			have = strings.Join(allowed, ", ")
		}
		return false, fmt.Errorf("%s/%s may not be used for %s by agents (it allows: %s); the owner can change that from a terminal: lmice vault uses %s/%s %s", v, name, how, have, v, name, strings.Join(append(slices.Clone(allowed), how), ","))
	}
	return policy == "ask", nil
}

// Approve lets a use go ahead. Free by default (and recorded when the
// command ends); a secret or vault that asks first is answered by a person
// at this terminal, and an agent's use of one is refused here: lmice.exe
// has no GUI to ask (the owner, 2026-11-26).
func Approve(opts cli.Options, secret, purpose string, mustAsk bool) error {
	v, name, _ := strings.Cut(secret, "/")
	if !ReadMeta(v, name).Ask && !mustAsk {
		return nil
	}
	if !Person() {
		return fmt.Errorf("%s asks before each use, and on %s only a person at a terminal answers (there is no GUI to ask here): run the command yourself in a terminal; nothing was used", secret, platform.GoOnlyName())
	}
	return cli.Approve(opts, fmt.Sprintf("Use %s for %s?", secret, purpose))
}

// vaultRecordUse records a value given out (show, code) before it leaves:
// what, of which secret, to whom, never the value; when it can't be
// recorded it is not given.
func vaultRecordUse(command, v, name, which string) error {
	what := map[string]string{"user": "the user name", "code": "a one-time code", "totp": "the one-time code secret", "note": "the note"}[which]
	if what == "" {
		what = "the password"
	}
	field := ""
	if which != "password" {
		field = ":" + which
	}
	err := changes.Append(changes.Path(), "vault."+command, fmt.Sprintf("lmice vault %s %s/%s%s", command, v, name, field), fmt.Sprintf("%s of %s/%s given to %s", what, v, name, Who()), platform.DeviceName(""), nil, time.Now())
	if err != nil {
		return fmt.Errorf("not given out: it could not be written to the change log (%v)", err)
	}
	return nil
}

// vaultValue is one field's value: the user name from the plain part, a
// one-time code made from the stored seed.
func vaultValue(v, name, which string) (string, error) {
	switch which {
	case "user":
		if user := ReadMeta(v, name).User; user != "" {
			return user, nil
		}
		return "", fmt.Errorf("%s/%s has no user name", v, name)
	}
	p, err := Decrypt(v, name)
	if err != nil {
		return "", err
	}
	switch which {
	case "code":
		return totpNow(p.TOTP, time.Now())
	case "totp":
		return p.TOTP, nil
	case "note":
		return p.Note, nil
	}
	return p.Password, nil
}

// ---------------------------------------------------------------- one-time codes

// totpNow is the current one-time code (RFC 6238) from a base32 seed or an
// otpauth:// link, with its digits, period and algorithm.
func totpNow(seed string, now time.Time) (string, error) {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return "", errors.New("no one-time code secret is stored")
	}
	secret, digits, period, algorithm := seed, 6, int64(30), "SHA1"
	if link, ok := strings.CutPrefix(seed, "otpauth://"); ok {
		_, query, _ := strings.Cut(link, "?")
		values, err := url.ParseQuery(query)
		if err != nil {
			return "", errors.New("the one-time code link can't be read")
		}
		secret = values.Get("secret")
		if d, err := strconv.Atoi(values.Get("digits")); err == nil && d >= 6 && d <= 8 {
			digits = d
		}
		if p, err := strconv.ParseInt(values.Get("period"), 10, 64); err == nil && p > 0 && p < 10000 {
			period = p
		}
		if a := strings.ToUpper(values.Get("algorithm")); a == "SHA256" || a == "SHA512" {
			algorithm = a
		}
	}
	secret = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '=' || r == '-' {
			return -1
		}
		return r
	}, secret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil || len(key) == 0 {
		return "", errors.New("the one-time code secret is not base32")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/period))
	maker := map[string]func() hash.Hash{"SHA1": totpsha1.New, "SHA256": sha256.New, "SHA512": sha512.New}[algorithm]
	mac := hmac.New(maker, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[at:at+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod), nil
}

// ---------------------------------------------------------------- the list

// List returns the vault's metadata list (never values) for all vaults or one.
func List(only string) VaultReport { return vaultList(only) }

func vaultList(only string) VaultReport {
	c, cerr := ReadConfig()
	r := VaultReport{SchemaVersion: vaultSchema, Ready: cerr == nil, Vaults: c.Vaults, Entries: []VaultEntry{}, Requests: loadRequests(), Agents: map[string]string{}, TestKeys: map[string]string{}, Protected: []string{}, AgentsVault: Org(), Broker: c.Broker}
	if r.Vaults == nil {
		r.Vaults = []string{}
	}
	for _, v := range r.Vaults {
		r.Agents[v] = vaultPolicy(v)
		r.TestKeys[v] = testKeys(c, v)
		if Protected(v) {
			r.Protected = append(r.Protected, v)
		}
		if only != "" && only != v {
			continue
		}
		files, _ := os.ReadDir(DataDir(v))
		for _, f := range files {
			name, ok := strings.CutSuffix(f.Name(), ".age")
			if !ok || f.IsDir() {
				continue
			}
			m := ReadMeta(v, name)
			e := VaultEntry{Vault: v, Name: name, Meta: m, AgentsMay: []string{}, AgentsUse: vaultAgentsUse(v, m)}
			if vaultPolicy(v) != "never" && !Protected(v) {
				for _, u := range vaultEffective(m) {
					if u != "none" {
						e.AgentsMay = append(e.AgentsMay, u)
					}
				}
			}
			r.Entries = append(r.Entries, e)
		}
	}
	sort.Slice(r.Entries, func(i, j int) bool {
		a, b := r.Entries[i], r.Entries[j]
		return a.Vault < b.Vault || a.Vault == b.Vault && a.Name < b.Name
	})
	if cerr == nil {
		r.Detail = fmt.Sprintf("%d secret(s) in %d vaults", len(r.Entries), len(r.Vaults))
	} else {
		r.Detail = "not set up here: lmice vault init"
	}
	return r
}

// vaultAgentsUse: agents use it (a use that works, or places it is copied
// to), as vault_key.rs's agents_use.
func vaultAgentsUse(v string, m Meta) bool {
	if len(m.Targets) > 0 {
		return true
	}
	if vaultPolicy(v) == "never" {
		return false
	}
	for _, u := range vaultEffective(m) {
		switch u {
		case "http", "fill":
			if len(m.Domains) > 0 {
				return true
			}
		case "code":
			if m.HasTOTP {
				return true
			}
		case "run", "sudo":
			return true
		}
	}
	return false
}

func vaultText(r VaultReport) string {
	lines := []string{"vault: " + r.Detail}
	if len(r.Protected) > 0 {
		lines = append(lines, "  protected with a passphrase (each use asks for the passphrase, at this terminal only): "+strings.Join(r.Protected, ", "))
	}
	var agents []string
	for _, v := range r.Vaults {
		agents = append(agents, v+" "+r.Agents[v])
	}
	if len(agents) > 0 {
		lines = append(lines, "  agents: "+strings.Join(agents, ", "))
	}
	if r.Broker != "" {
		lines = append(lines, "  vault broker for other vaults: "+r.Broker)
	}
	for _, e := range r.Entries {
		parts := []string{e.Kind}
		if e.User != "" {
			parts = append(parts, e.User)
		}
		if len(e.Domains) > 0 {
			parts = append(parts, strings.Join(e.Domains, " "))
		}
		if len(e.Targets) > 0 {
			parts = append(parts, fmt.Sprintf("%d target(s)", len(e.Targets)))
		}
		if len(e.AgentsMay) == 0 {
			parts = append(parts, "agents: no")
		} else {
			parts = append(parts, "agents: "+strings.Join(e.AgentsMay, " "))
		}
		if e.Ask {
			parts = append(parts, "asks first")
		}
		lines = append(lines, fmt.Sprintf("  %-30s %s", e.Vault+"/"+e.Name, strings.Join(parts, ", ")))
	}
	return strings.Join(lines, "\n")
}

// ---------------------------------------------------------------- changes

// Init makes a key per vault and vault.toml; keeps what exists.
func Init(opts cli.Options) (string, error) {
	return vaultInit(opts)
}

// vaultInit makes a key per vault and vault.toml; keeps what exists.
func vaultInit(opts cli.Options) (msg string, err error) {
	names := Names()
	question := fmt.Sprintf("Create the vaults' keys (%s)? Keys that exist are kept.", strings.Join(names, ", "))
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	defer func() { changes.RecordApproved("vault.init", question, err) }()
	if err := os.MkdirAll(KeyDir(), 0o700); err != nil {
		return "", err
	}
	var made []string
	for _, v := range names {
		_, plain := os.Stat(KeyPath(v))
		_, wrapped := os.Stat(filepath.Join(KeyDir(), v+".key.age"))
		if plain == nil || wrapped == nil {
			continue
		}
		if err := Keygen(KeyPath(v)); err != nil {
			return "", fmt.Errorf("the %s vault's key: %v", v, err)
		}
		made = append(made, v)
	}
	if !Here() {
		// A machine whose data stays on it encrypts to its own keys only:
		// no backup key of another device (ADR 0120).
		if err := ConfigUpdate(func(c *Config, _ error) (bool, error) {
			*c = Config{Vaults: names}
			return true, nil
		}); err != nil {
			return "", err
		}
	}
	for _, v := range names {
		if err := os.MkdirAll(DataDir(v), 0o700); err != nil {
			return "", err
		}
	}
	if len(made) == 0 {
		return "the vaults are set up", nil
	}
	return "made keys for: " + strings.Join(made, ", "), nil
}

// vaultCredential reads a generic credential of Windows Credential Manager:
// its user name and its secret, never shown (a variable: a test brings its
// own; vaultcred_windows.go).
var vaultCredential = readCredential

// vaultAddFlags are add's options.
type vaultAddFlags struct {
	user, from, uses string
	domains          []string
	json, userGiven  bool
}

// vaultAdd adds or replaces VAULT/NAME: the password from a hidden prompt,
// stdin (one line or --stdin json), or a Windows credential.
func vaultAdd(opts cli.Options, spec string, f vaultAddFlags, in io.Reader) (msg string, err error) {
	v, name, _, err := Spec(spec)
	if err != nil {
		return "", err
	}
	for _, d := range f.domains {
		if !Plain(d) || !strings.Contains(d, ".") {
			return "", cli.UsageError("sites are plain host names, e.g. github.com")
		}
	}
	if strings.ContainsFunc(f.user, func(r rune) bool { return r < ' ' || r == 0x7f }) || len(f.user) > 200 {
		return "", cli.UsageError("the user name is one line")
	}
	if f.uses != "" {
		// Checked before prompting or writing: uses are the owner's and must be
		// valid for this vault (e.g. a protected vault rejects agent uses).
		if err := vaultOwnerOnly("how a secret may be used"); err != nil {
			return "", err
		}
		if _, err := parseVaultUses(v, f.uses); err != nil {
			return "", err
		}
	}
	secret, _ := Files(v, name)
	_, exists := os.Stat(secret)
	// Replacing a secret (its sites, its user: a blank password keeps the
	// stored one) and copying one out of Credential Manager are the
	// owner's: an agent's add could point a stored secret at a site of its
	// own and have lmice vault http send it there. A new secret whose value
	// the agent gives itself shows it nothing it does not have.
	if exists == nil {
		if err := vaultOwnerOnly("replacing a stored secret"); err != nil {
			return "", err
		}
	}
	if f.from != "" {
		if err := vaultOwnerOnly("copying a secret out of Windows Credential Manager"); err != nil {
			return "", err
		}
	}
	from := ""
	if f.from != "" {
		from = fmt.Sprintf(" from the Windows credential %s (it stays in Credential Manager)", f.from)
	}
	question := fmt.Sprintf("Add %s/%s to the %s vault%s?", v, name, v, from)
	if exists == nil {
		question = fmt.Sprintf("Replace the secret %s/%s%s? The old one is kept.", v, name, from)
	}
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	defer func() { changes.RecordApproved("vault.add", question, err) }()
	var p Payload
	switch {
	case f.from != "":
		user, value, err := vaultCredential(f.from)
		if err != nil {
			return "", err
		}
		p.Password = value
		if !f.userGiven {
			f.user = user
		}
	case f.json:
		raw, err := io.ReadAll(io.LimitReader(in, 64<<10))
		if err != nil {
			return "", err
		}
		err = json.Unmarshal(raw, &p)
		Wipe(raw)
		if err != nil {
			return "", errors.New("the payload JSON can't be read")
		}
	default:
		existingUser := ""
		if exists == nil {
			existingUser = ReadMeta(v, name).User
		}
		value, err := vaultReadPassword(in, vaultAddPrompt(f.user, existingUser))
		if err != nil {
			return "", err
		}
		p.Password = value
	}
	if exists == nil {
		stored, err := Decrypt(v, name)
		if err != nil {
			return "", err
		}
		// A blank field keeps what is stored.
		if p.Password == "" {
			p.Password = stored.Password
		}
		if p.TOTP == "" {
			p.TOTP = stored.TOTP
		}
		if p.Note == "" {
			p.Note = stored.Note
		}
	}
	if p.Password == "" && p.Note == "" {
		return "", errors.New("no password or note given")
	}
	if strings.TrimSpace(p.TOTP) != "" {
		if _, err := totpNow(p.TOTP, time.Now()); err != nil {
			return "", fmt.Errorf("the one-time code secret: %v", err)
		}
	}
	old := ReadMeta(v, name)
	m := Meta{User: f.user, Domains: f.domains, Targets: old.Targets, Ask: old.Ask, Uses: old.Uses, HasTOTP: strings.TrimSpace(p.TOTP) != ""}
	if m.Domains == nil {
		m.Domains = []string{}
	}
	today := time.Now().Format("2006-01-02")
	m.Added, m.Changed = old.Added, today
	if m.Added == "" {
		m.Added = today
	}
	switch {
	case m.User != "":
		m.Kind = "login"
	case p.Password == "":
		m.Kind = "note"
	default:
		m.Kind = "token"
	}
	if err := Store(v, name, p, m); err != nil {
		return "", err
	}
	msg = fmt.Sprintf("%s/%s is in the %s vault", v, name, v)
	if f.uses != "" {
		said, err := vaultSetUses(spec, f.uses)
		if err != nil {
			return msg, err
		}
		msg += "; " + said
	}
	return msg, nil
}

// vaultAddPrompt names what the hidden prompt asks for: a login (--user or an
// existing login) asks for its password; a secret without a user (stored as a
// token) asks for a token/secret so pasting an API token is unmistakable.
func vaultAddPrompt(user, existingUser string) string {
	if strings.TrimSpace(user) != "" || strings.TrimSpace(existingUser) != "" {
		return "password (not shown): "
	}
	return "token/secret (not shown): "
}

// vaultReadPassword reads the secret: at a terminal without echo, else
// stdin's first line.
func vaultReadPassword(in io.Reader, prompt string) (string, error) {
	if file, ok := in.(*os.File); ok && cli.Terminal(file) {
		fmt.Fprint(os.Stderr, prompt)
		value, err := ReadHidden(file)
		fmt.Fprintln(os.Stderr)
		return value, err
	}
	line, err := bufio.NewReader(io.LimitReader(in, 64<<10)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func vaultRemove(opts cli.Options, spec string) (msg string, err error) {
	v, name, _, err := Spec(spec)
	if err != nil {
		return "", err
	}
	unlock, err := vaultLock(v)
	if err != nil {
		return "", err
	}
	defer unlock()
	secret, metadata := Files(v, name)
	if _, err := os.Stat(secret); err != nil {
		return "", fmt.Errorf("no secret %s/%s", v, name)
	}
	question := fmt.Sprintf("Remove %s/%s? It is moved to .removed/, not deleted.", v, name)
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	defer func() { changes.RecordApproved("vault.remove", question, err) }()
	dir := filepath.Join(DataDir(v), ".removed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	stamp := fmt.Sprintf("%s-%d", time.Now().Format("2006-01-02"), time.Now().Unix())
	if err := os.Rename(secret, filepath.Join(dir, name+"-"+stamp+".age")); err != nil {
		return "", err
	}
	if _, err := os.Stat(metadata); err == nil {
		if err := os.Rename(metadata, filepath.Join(dir, name+"-"+stamp+".toml")); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s/%s moved to %s/.removed/", v, name, v), nil
}

// parseVaultUses validates a --uses / `vault uses` list against vault v's
// protection status and the known use keywords without touching disk.
func parseVaultUses(v, list string) ([]string, error) {
	if Protected(v) && list != "none" {
		return nil, fmt.Errorf("the %s vault is protected with a passphrase and agents never open it, so its secrets have no uses for them; a secret agents use belongs in the agents' vault (%s); omit --uses for your own terminal use (lmice vault run)", v, Org())
	}
	var uses []string
	if list != "default" {
		for _, u := range strings.Split(list, ",") {
			u = strings.TrimSpace(u)
			if u == "" || u == "none" {
				continue
			}
			if !slices.Contains(vaultUses, u) {
				return nil, cli.UsageError(fmt.Sprintf("uses are %s (comma-separated), none, or default (by kind)", strings.Join(vaultUses, ", ")))
			}
			if !slices.Contains(uses, u) {
				uses = append(uses, u)
			}
		}
		// An empty list means "by kind", so nothing is stored as "none".
		if len(uses) == 0 {
			uses = []string{"none"}
		}
	}
	return uses, nil
}

// vaultSetUses is `lmice vault uses VAULT/NAME LIST|default`: the owner's.
func vaultSetUses(spec, list string) (string, error) {
	if err := vaultOwnerOnly("how a secret may be used"); err != nil {
		return "", err
	}
	v, name, _, err := Spec(spec)
	if err != nil {
		return "", err
	}
	unlock, err := vaultLock(v)
	if err != nil {
		return "", err
	}
	defer unlock()
	secret, metadata := Files(v, name)
	if _, err := os.Stat(secret); err != nil {
		return "", fmt.Errorf("no secret %s/%s", v, name)
	}
	uses, err := parseVaultUses(v, list)
	if err != nil {
		return "", err
	}
	m := ReadMeta(v, name)
	m.Uses = uses
	if err := WritePrivate(metadata, []byte(m.toml())); err != nil {
		return "", err
	}
	var now []string
	for _, u := range vaultEffective(m) {
		if u != "none" {
			now = append(now, u)
		}
	}
	said := "nothing"
	if len(now) > 0 {
		said = strings.Join(now, ", ")
	}
	changes.Record("vault.uses", fmt.Sprintf("lmice vault uses %s/%s %s", v, name, list), fmt.Sprintf("agents may use %s/%s for: %s", v, name, strings.Join(vaultEffective(m), ", ")), platform.DeviceName(""), nil)
	return fmt.Sprintf("agents may use %s/%s for: %s", v, name, said), nil
}

// vaultSetAgents is `lmice vault agents VAULT use|ask|never`: the owner's.
func vaultSetAgents(v, policy string) (string, error) {
	if err := vaultOwnerOnly("whether agents may use a vault"); err != nil {
		return "", err
	}
	if err := ConfigUpdate(func(c *Config, readErr error) (bool, error) {
		if readErr != nil {
			return false, readErr
		}
		if !slices.Contains(c.Vaults, v) {
			return false, cli.UsageError(fmt.Sprintf("no vault %q; vaults: %s", v, strings.Join(c.Vaults, ", ")))
		}
		if Protected(v) && policy != "never" {
			return false, fmt.Errorf("the %s vault is protected with a passphrase: agents never open it, so its policy stays never", v)
		}
		if policy != "use" && policy != "ask" && policy != "never" {
			return false, cli.UsageError("agents may use a vault (use), ask each time (ask) or never")
		}
		if c.Agents == nil {
			c.Agents = map[string]string{}
		}
		c.Agents[v] = policy
		return true, nil
	}); err != nil {
		return "", err
	}
	changes.Record("vault.agents", fmt.Sprintf("lmice vault agents %s %s", v, policy), fmt.Sprintf("agents and the %s vault: %s", v, policy), platform.DeviceName(""), nil)
	switch policy {
	case "use":
		return fmt.Sprintf("agents may use the %s vault (each secret's uses apply)", v), nil
	case "ask":
		return fmt.Sprintf("agents may use the %s vault only after a person's yes at a terminal each time (on this PC: refused, there is no GUI to ask)", v), nil
	}
	return fmt.Sprintf("agents may not use the %s vault at all", v), nil
}

// vaultSetAsk is `lmice vault ask VAULT/NAME on|off`: the owner's.
func vaultSetAsk(opts cli.Options, spec string, on bool) (msg string, err error) {
	if err := vaultOwnerOnly("whether a secret asks first"); err != nil {
		return "", err
	}
	v, name, _, err := Spec(spec)
	if err != nil {
		return "", err
	}
	unlock, err := vaultLock(v)
	if err != nil {
		return "", err
	}
	defer unlock()
	secret, metadata := Files(v, name)
	if _, err := os.Stat(secret); err != nil {
		return "", fmt.Errorf("no secret %s/%s", v, name)
	}
	question := fmt.Sprintf("Let agents use %s/%s without asking (still recorded)?", v, name)
	if on {
		question = fmt.Sprintf("Ask before each use of %s/%s?", v, name)
	}
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	defer func() { changes.RecordApproved("vault.ask", question, err) }()
	m := ReadMeta(v, name)
	m.Ask = on
	if err := WritePrivate(metadata, []byte(m.toml())); err != nil {
		return "", err
	}
	if on {
		return fmt.Sprintf("%s/%s: asks first", v, name), nil
	}
	return fmt.Sprintf("%s/%s: free to use", v, name), nil
}

// ---------------------------------------------------------------- uses

// vaultShow prints a value, only to a person's terminal.
func vaultShow(spec string, out io.Writer) error {
	if !Person() || !cli.Terminal(os.Stdout) {
		return errors.New("show prints only to a person's terminal; agents use `lmice vault run` or `lmice vault http` (the value stays out of their output)")
	}
	v, name, which, err := Spec(spec)
	if err != nil {
		return err
	}
	value, err := vaultValue(v, name, which)
	if err != nil {
		return err
	}
	if err := vaultRecordUse("show", v, name, which); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, value)
	return err
}

// vaultCode is the current one-time code (good for about 30 seconds, so it
// may be shown).
func vaultCode(opts cli.Options, spec string) (string, error) {
	if broker := Broker(); broker != "" && !Local(vaultOfSpec(spec)) {
		return vaultCodeThroughBroker(broker, spec)
	}
	v, name, _, err := Spec(spec)
	if err != nil {
		return "", err
	}
	mustAsk, err := Check(v, name, "code")
	if err != nil {
		return "", err
	}
	if err := Approve(opts, v+"/"+name, "a one-time code", mustAsk); err != nil {
		return "", err
	}
	code, err := vaultValue(v, name, "code")
	if err != nil {
		return "", err
	}
	return code, vaultRecordUse("code", v, name, "code")
}

// vaultVariants are the forms a secret can take in output: as is, Base64
// (padded or not, also as user:secret, Basic auth), URL-encoded (upper- and
// lower-case hex), inside a JSON string (Go's escapes and \/) and as HTML.
// A site that echoes a value in some other form is not caught: the scrub is
// a net, not the boundary.
func vaultVariants(value, user string) []string {
	forms := []string{value, base64.StdEncoding.EncodeToString([]byte(value)), base64.RawStdEncoding.EncodeToString([]byte(value)), base64.RawURLEncoding.EncodeToString([]byte(value))}
	if user != "" {
		forms = append(forms, base64.StdEncoding.EncodeToString([]byte(user+":"+value)))
	}
	encoded := vaultURLEncode(value)
	forms = append(forms, encoded, strings.ToLower(encoded), strings.ReplaceAll(encoded, "%20", "+"))
	if quoted, err := json.Marshal(value); err == nil {
		inner := string(quoted[1 : len(quoted)-1])
		forms = append(forms, inner, strings.ReplaceAll(inner, "/", `\/`))
	}
	forms = append(forms, html.EscapeString(value))
	// Each form once, the longest first, so a longer one is not cut by a
	// shorter one inside it.
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) })
	forms = slices.Compact(forms)
	return slices.DeleteFunc(forms, func(f string) bool { return len(f) < 4 })
}

func vaultURLEncode(text string) string {
	var b strings.Builder
	for _, c := range []byte(text) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// vaultScrub copies a stream line by line with every form of a secret
// replaced by its label. The forms of all secrets are replaced longest
// first, so a value that holds another secret's value is replaced whole
// before the shorter one could leave part of it.
func vaultScrub(from io.Reader, to io.Writer, forms [][2]string) {
	forms = slices.Clone(forms)
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i][0]) > len(forms[j][0]) })
	r := bufio.NewReader(from)
	for {
		line, err := r.ReadString('\n')
		if line != "" {
			for _, f := range forms {
				line = strings.ReplaceAll(line, f[0], f[1])
			}
			io.WriteString(to, line)
		}
		if err != nil {
			return
		}
	}
}

// vaultRun is `lmice vault run --env VAR=VAULT/NAME[:field] ... -- CMD`:
// the command gets the secrets in its environment, its output comes back
// without them.
func vaultRun(opts cli.Options, env, command []string, stdout, stderr io.Writer) (err error) {
	if len(command) == 0 {
		return cli.UsageError("give the command after --")
	}
	if broker := Broker(); broker != "" {
		local, err := vaultRunLocal(env)
		if err != nil {
			return err
		}
		if !local {
			return vaultRunThroughBroker(broker, env, command, stdout, stderr)
		}
	}
	purpose := strings.Join(command, " ")
	values, err := vaultRunValues(opts, env, purpose)
	if err != nil {
		return err
	}
	var used []string
	for _, v := range values {
		used = append(used, v.Secret)
	}
	defer func() {
		changes.Record("vault.run", changes.Command(vaultArgs()), fmt.Sprintf("%s used %s for %s", Who(), strings.Join(used, ", "), Clip(purpose, 160)), platform.DeviceName(""), err)
	}()
	return vaultRunCommand(values, command, stdout, stderr)
}

// vaultRunValue is one secret a command gets: its variable, the secret,
// the value and the secret's user name (for the forms output is scrubbed of).
type vaultRunValue struct {
	Variable string `json:"variable"`
	Secret   string `json:"secret"`
	Value    string `json:"value"`
	User     string `json:"user,omitempty"`
}

type vaultRunPair struct{ variable, v, name, which string }

// vaultRunPairs reads --env VAR=VAULT/NAME[:field].
func vaultRunPairs(env []string) ([]vaultRunPair, error) {
	var pairs []vaultRunPair
	for _, item := range env {
		variable, spec, ok := strings.Cut(item, "=")
		if !ok {
			return nil, cli.UsageError("--env takes VAR=VAULT/NAME[:field]")
		}
		if variable == "" || strings.ContainsFunc(variable, func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') }) {
			return nil, cli.UsageError("environment names are A-Z, 0-9 and _")
		}
		v, name, which, err := Spec(spec)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, vaultRunPair{variable, v, name, which})
	}
	if len(pairs) == 0 {
		return nil, cli.UsageError("give a secret with --env VAR=VAULT/NAME")
	}
	return pairs, nil
}

// vaultRunValues: the gates for each secret (run), then their values.
func vaultRunValues(opts cli.Options, env []string, purpose string) ([]vaultRunValue, error) {
	pairs, err := vaultRunPairs(env)
	if err != nil {
		return nil, err
	}
	// The one-time code's seed and the note (often recovery codes) go to a
	// person only; an agent's run gets the password or the user name, and a
	// one-time code is lmice vault code. Every pair is looked at before any
	// is asked for.
	for _, p := range pairs {
		if (p.which == "totp" || p.which == "note") && !Person() {
			return nil, fmt.Errorf("%s/%s:%s is the owner's to read; an agent's run gets a secret's password or user name (a one-time code: lmice vault code %s/%s)", p.v, p.name, p.which, p.v, p.name)
		}
	}
	for _, p := range pairs {
		mustAsk, err := Check(p.v, p.name, "run")
		if err != nil {
			return nil, err
		}
		if err := Approve(opts, p.v+"/"+p.name, purpose, mustAsk); err != nil {
			return nil, err
		}
	}
	var values []vaultRunValue
	for _, p := range pairs {
		value, err := vaultValue(p.v, p.name, p.which)
		if err != nil {
			return nil, err
		}
		values = append(values, vaultRunValue{Variable: p.variable, Secret: p.v + "/" + p.name, Value: value, User: ReadMeta(p.v, p.name).User})
	}
	return values, nil
}

// vaultRunCommand runs command with the values in its environment, its
// output scrubbed of every form of them.
func vaultRunCommand(values []vaultRunValue, command []string, stdout, stderr io.Writer) error {
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = os.Environ()
	var forms [][2]string
	for _, v := range values {
		label := "[vault:" + v.Secret + "]"
		for _, f := range vaultVariants(v.Value, v.User) {
			forms = append(forms, [2]string{f, label})
		}
		cmd.Env = append(cmd.Env, v.Variable+"="+v.Value)
	}
	cmd.Stdin = os.Stdin
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %v", command[0], err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); vaultScrub(outPipe, stdout, forms) }()
	go func() { defer wg.Done(); vaultScrub(errPipe, stderr, forms) }()
	wg.Wait()
	if err := cmd.Wait(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return cli.CommandExit{Code: exit.ExitCode(), Msg: "the command failed"}
		}
		return err
	}
	return nil
}

func Clip(text string, n int) string {
	if r := []rune(text); len(r) > n {
		return string(r[:n])
	}
	return text
}

// HostOf is an https URL's host, without user part or port.
func HostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// vaultSiteMatches: the host is one of the sites, www. aside; a subdomain
// only when it is listed itself, as vault reveal --site (ADR 0107). A
// secret of a site many tenants share (a cloud's *.example) never reaches
// another tenant's host.
func vaultSiteMatches(host string, sites []string) bool {
	host = strings.TrimPrefix(host, "www.")
	for _, s := range sites {
		s = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(s, ".")), "www.")
		if host == s {
			return true
		}
	}
	return false
}

// vaultHTTPClient makes vault http's requests (a variable: a test answers
// itself). Redirects are not followed.
var vaultHTTPClient = &http.Client{
	Timeout:       60 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport:     Transport(),
}

// vaultHTTPSPort is the one port a secret's request may name (a test's
// server listens on another).
var vaultHTTPSPort = "443"

// Transport is Go's default transport without a proxy: HTTPS_PROXY,
// which a program started beside lmice can set, never sees a secret's
// request.
func Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return t
}

// HTTP is `lmice vault http VAULT/NAME URL`: lmice makes the request
// to one of the secret's own sites with the secret; the answer comes back
// without it.
func HTTP(opts cli.Options, spec, rawURL, method, data, auth string, out io.Writer) (err error) {
	if broker := Broker(); broker != "" && !Local(vaultOfSpec(spec)) {
		return vaultHTTPThroughBroker(broker, spec, rawURL, method, data, auth, out)
	}
	v, name, which, err := Spec(spec)
	if err != nil {
		return err
	}
	if which != "password" {
		return cli.UsageError("web requests use the secret itself (VAULT/NAME, no :field)")
	}
	method = strings.ToUpper(method)
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
	default:
		return cli.UsageError("the method is GET, POST, PUT, PATCH, DELETE or HEAD")
	}
	if !strings.HasPrefix(rawURL, "https://") || strings.ContainsAny(rawURL, " \t\r\n\"") {
		return cli.UsageError("web requests go to https:// addresses only")
	}
	host := HostOf(rawURL)
	if host == "" {
		return cli.UsageError(rawURL + " has no host")
	}
	// The site's own HTTPS port, and no user part: a secret goes to its
	// site's web server, not to another service on the same host.
	if u, err := url.Parse(rawURL); err != nil || u.User != nil || (u.Port() != "" && u.Port() != vaultHTTPSPort) {
		return cli.UsageError("web requests go to a site's own https port (443), with no user@ part: " + rawURL)
	}
	secret := v + "/" + name
	_, path, _ := strings.Cut(strings.TrimPrefix(rawURL, "https://"), host)
	purpose := method + " " + host + Clip(path, 80)
	p, err := ForSite(opts, v, name, host, purpose, false)
	if err != nil {
		return err
	}
	defer func() {
		changes.Record("vault.http", changes.Command(vaultArgs()), fmt.Sprintf("%s used %s for %s", Who(), secret, purpose), platform.DeviceName(""), err)
	}()
	user := ReadMeta(v, name).User
	target := rawURL
	header, headerValue := "", ""
	switch {
	case auth == "bearer":
		header, headerValue = "Authorization", "Bearer "+p.Password
	case auth == "basic":
		if user == "" {
			return fmt.Errorf("%s has no user name for basic sign-in", secret)
		}
	case strings.HasPrefix(auth, "header:") && vaultWord(strings.TrimPrefix(auth, "header:"), "-"):
		header, headerValue = strings.TrimPrefix(auth, "header:"), p.Password
	case strings.HasPrefix(auth, "query:") && vaultWord(strings.TrimPrefix(auth, "query:"), "_-"):
		joiner := "?"
		if strings.Contains(target, "?") {
			joiner = "&"
		}
		target += joiner + strings.TrimPrefix(auth, "query:") + "=" + vaultURLEncode(p.Password)
	default:
		return cli.UsageError("auth is bearer, basic, header:NAME or query:NAME")
	}
	var body io.Reader
	if data != "" {
		body = strings.NewReader(data)
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return errors.New("the address can't be read")
	}
	if header != "" {
		req.Header.Set(header, headerValue)
	}
	if auth == "basic" {
		req.SetBasicAuth(user, p.Password)
	}
	if t := strings.TrimSpace(data); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		req.Header.Set("Content-Type", "application/json")
	}
	var forms [][2]string
	for _, f := range vaultVariants(p.Password, user) {
		forms = append(forms, [2]string{f, "[vault:" + secret + "]"})
	}
	scrubbed := func(text string) string {
		for _, f := range forms {
			text = strings.ReplaceAll(text, f[0], f[1])
		}
		return text
	}
	resp, err := vaultHTTPClient.Do(req)
	if err != nil {
		return errors.New(scrubbed(err.Error()))
	}
	defer resp.Body.Close()
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() { vaultScrub(pr, out, forms); close(done) }()
	_, copyErr := io.Copy(pw, resp.Body)
	fmt.Fprintf(pw, "\n[http %d]\n", resp.StatusCode)
	pw.Close()
	<-done
	if copyErr != nil {
		return errors.New(scrubbed(copyErr.Error()))
	}
	return nil
}

// ForSite is VAULT/NAME opened for a web request to host, after the
// gates an agent meets: the vault's policy, the secret's uses (http), its
// own sites (inside the encryption), and the owner's yes when it asks
// first. asked: that yes was had already for this session (lmice agents
// box asks once, at its start). Used by vault http and the box's relay.
func ForSite(opts cli.Options, v, name, host, purpose string, asked bool) (Payload, error) {
	// The gates before anything is opened: an agent learns nothing of a
	// secret it may not use, not even its sites.
	mustAsk, err := Check(v, name, "http")
	if err != nil {
		return Payload{}, err
	}
	p, err := Decrypt(v, name)
	if err != nil {
		return Payload{}, err
	}
	// The sites inside the encryption, not the plain .toml's (finding 9).
	sites := p.Sites
	if p.Vault == "" {
		sites = ReadMeta(v, name).Domains
	}
	// None stored: a key lmice recognises still belongs to its provider's
	// site (an OpenRouter key to openrouter.ai), and to nothing else.
	if len(sites) == 0 {
		if site := vaultOwnSite(p.Password); site != "" {
			sites = []string{site}
		}
	}
	if len(sites) == 0 {
		if !platform.NativeWindows {
			// The Linux vault's sites are set on the GUI's Vault page
			// (vault_use.rs says the same).
			return Payload{}, fmt.Errorf("%s/%s has no sites, so it is never sent anywhere; the owner adds its sites on the GUI's Vault page", v, name)
		}
		return Payload{}, fmt.Errorf("%s/%s has no sites, so it is never sent anywhere; add them: lmice vault add %s/%s --domain SITE", v, name, v, name)
	}
	if !vaultSiteMatches(host, sites) {
		return Payload{}, fmt.Errorf("%s/%s belongs to %s, not %s (a subdomain only when it is listed itself); nothing was sent", v, name, strings.Join(sites, ", "), host)
	}
	if !asked {
		if err := Approve(opts, v+"/"+name, purpose, mustAsk); err != nil {
			return Payload{}, err
		}
	}
	return p, nil
}

// vaultOwnSites are the kinds of key that belong to one provider's site, by
// how the value starts: the pairs of KNOWN_KEYS that have a site
// (crates/lmice/src/features/vault_use.rs, the one list; a test holds them
// equal).
var vaultOwnSites = map[string]string{"sk-or-v1-": "openrouter.ai"}

// vaultOwnSite is the site a recognised key belongs to, or "".
func vaultOwnSite(value string) string {
	value = strings.TrimLeft(value, " \t\r\n")
	for prefix, site := range vaultOwnSites {
		if strings.HasPrefix(value, prefix) {
			return site
		}
	}
	return ""
}

func vaultWord(word, extra string) bool {
	if word == "" {
		return false
	}
	for _, r := range word {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(extra, r)) {
			return false
		}
	}
	return true
}
