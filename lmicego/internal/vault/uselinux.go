package vault

// Using a secret on Linux as the Rust lmice's vault.rs did: who asks, the
// owner's approval (a person at a terminal answers here, a click in the
// GUI is approval, an agent waits for the owner's Allow on the GUI's Vault
// page), the hour-long grants, the requests waiting for the owner, the
// record of every value given out, and the key that opens a vault (its
// plain key file, or a protected vault's key the GUI opened and hands over
// on stdin). The verbs (code, show, reveal, fill, run) are in runlinux.go.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// asker is who asks: a person at a terminal, a click in the GUI, or an
// agent (vault.rs's Asker).
type asker int

const (
	askPerson asker = iota
	askGUI
	askAgent
)

// stdinTerminal and stdoutTerminal say whether stdin and stdout are a
// terminal (variables for tests).
var (
	stdinTerminal  = func() bool { return cli.Terminal(os.Stdin) }
	stdoutTerminal = func() bool { return cli.Terminal(os.Stdout) }
	stderrTerminal = func() bool { return cli.Terminal(os.Stderr) }
)

// claude: a Claude session runs this (CLAUDECODE is set, empty or not).
func claude() bool {
	_, ok := os.LookupEnv("CLAUDECODE")
	return ok
}

// whoAsks is vault.rs's asker(): CLAUDECODE is an agent; else the GUI
// when it proves itself (GUIProven); else a person when stdin is a
// terminal, or when stdin is piped (`printf ... | lmice vault add`) but
// stderr is a terminal and no agent's variable (cli.AgentEnv) is set;
// else an agent. Stderr, not /dev/tty: an agent started in a terminal
// passes that controlling terminal on to its commands but reads their
// output through pipes.
func whoAsks() asker {
	agent := cli.AgentShell()
	switch {
	case claude() || (agent != "" && agent != "the GUI"):
		return askAgent
	case GUIProven():
		return askGUI
	case agent != "":
		return askAgent
	case stdinTerminal():
		return askPerson
	case stderrTerminal():
		return askPerson
	}
	return askAgent
}

// IsAgent reports whether the caller is an agent or script rather than a
// person at a terminal or the lmice GUI.
func IsAgent() bool {
	return whoAsks() == askAgent
}

// guiProofFile is the file the GUI writes a new random proof into at each
// start: $XDG_STATE_HOME/linuxmice/gui-proof, else under ~/.local/state.
func guiProofFile() string {
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		if os.Getenv("HOME") == "" {
			return ""
		}
		state = filepath.Join(os.Getenv("HOME"), ".local", "state")
	}
	return filepath.Join(state, "linuxmice", "gui-proof")
}

// GUIProven: the lmice GUI started this command (security/audit.rs's
// gui_proven): LMICE_VIA=gui and LMICE_GUI_PROOF equal to the proof in its
// file, a regular file of this account that only it may read, at least 32
// characters, compared in constant time. LMICE_VIA alone proves nothing.
func GUIProven() bool {
	given, ok := os.LookupEnv("LMICE_GUI_PROOF")
	if os.Getenv("LMICE_VIA") != "gui" || !ok {
		return false
	}
	path := guiProofFile()
	if path == "" {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ownedByMe(info) {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	want := strings.TrimSpace(string(raw))
	if len(want) < 32 || len(want) != len(given) {
		return false
	}
	var diff byte
	for i := range len(want) {
		diff |= want[i] ^ given[i]
	}
	return diff == 0
}

// ---------------------------------------------------------------- uses

// linuxSpec is vault.rs's parse: Spec's checks, each an error of exit 1 as
// the Rust lmice gave them, and its words when vault.toml is missing.
func linuxSpec(spec string) (v, name, field string, err error) {
	if _, err := os.Stat(ConfigPath()); errors.Is(err, fs.ErrNotExist) {
		return "", "", "", errors.New("the vault is not set up on this device: lmice vault init: No such file or directory (os error 2)")
	}
	v, name, field, err = Spec(spec)
	var usage cli.UsageError
	if errors.As(err, &usage) {
		err = errors.New(string(usage))
	}
	return v, name, field, err
}

// linuxCheck refuses an agent a use the owner did not allow (vault_use.rs's
// check); true: allowed, but only after the owner's Allow.
func linuxCheck(v, name, how string) (bool, error) {
	if whoAsks() != askAgent {
		return false, nil
	}
	if Protected(v) {
		return false, fmt.Errorf("the %s vault is protected with a passphrase and agents never open it; what agents use is in %s (lmice vault)", v, Org())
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
		return false, fmt.Errorf("%s/%s may not be used for %s by agents (it allows: %s); ask the owner, who allows it on the GUI's Vault page: lmice vault uses %s/%s %s -y", v, name, how, have, v, name, strings.Join(append(slices.Clone(allowed), how), ","))
	}
	return policy == "ask", nil
}

// use is one command's use of the vault: its options, and the approval
// noted for the change log when the command ends (security/audit.rs's
// note_approved: the first one noted).
type use struct {
	opts  cli.Options
	in    *bufio.Reader
	noted string
	// plan is the plan and question -n said (approved's), for -o json.
	plan []string
	// jsonSaid: the command's JSON is on stdout already.
	jsonSaid bool
}

func (u *use) note(text string) {
	if u.noted == "" {
		u.noted = text
	}
}

// approve lets a use of secret go ahead (vault.rs's approve). Free by
// default; note says the use is recorded when the command ends. A secret
// that asks first, or a vault set to ask (mustAsk): a person at a terminal
// answers here, the GUI is approval, an agent waits for the owner's answer
// on the GUI's Vault page unless an hour's grant stands.
func (u *use) approve(secret, purpose string, yes, note, mustAsk bool) error {
	v, name, ok := strings.Cut(secret, "/")
	if !ok {
		v, name = "", secret
	}
	who := whoAsks()
	if !ReadMeta(v, name).Ask && !mustAsk {
		if note {
			by := map[asker]string{askPerson: "you", askGUI: "the lmice GUI", askAgent: "a program"}[who]
			if who == askAgent && claude() {
				by = "Claude"
			}
			u.note(fmt.Sprintf("%s used %s for %s", by, secret, firstChars(purpose, 160)))
		}
		return nil
	}
	switch who {
	case askPerson:
		if u.ask(fmt.Sprintf("Use %s for %s?", secret, purpose), yes) {
			return nil
		}
		return errors.New("not approved")
	case askGUI:
		return nil
	}
	if granted(secret) {
		return nil
	}
	answer, err := askOwner(secret, purpose)
	if err != nil {
		return err
	}
	switch answer {
	case "allow":
		return nil
	case "hour":
		return grant(secret)
	case "deny":
		return fmt.Errorf("the owner denied the use of %s", secret)
	}
	return fmt.Errorf("no answer within %d s; nothing was used", int(approvalWaitNow().Seconds()))
}

// ask is everyday.rs's approve for a person: -n says what it would do, -y
// approves, without a terminal it needs approval, else the question is
// asked; true when approved (and noted).
func (u *use) ask(question string, yes bool) bool {
	plan := strings.TrimSpace(strings.Split(question, "?")[0])
	switch {
	case u.opts.DryRun:
		fmt.Fprintf(os.Stderr, "dry run, would: %s\n", plan)
		return false
	case yes:
		u.note(question)
		return true
	case !stdinTerminal() || !stderrTerminal():
		fmt.Fprintf(os.Stderr, "needs approval: %s\n", plan)
		return false
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
	line, _ := u.in.ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "j", "ja":
		u.note(question)
		return true
	}
	return false
}

func firstChars(text string, n int) string {
	r := []rune(text)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// ---------------------------------------------------------------- the owner's answers

// stateDir is the vault's state folder (requests, grants).
func stateDir() string {
	return filepath.Join(Home(), ".local", "state", "linuxmice", "vault")
}

// approvalWaitNow is how long an agent's request waits for the owner:
// approvalWait seconds, or fewer from LMICE_VAULT_WAIT_SECONDS (tests); it
// only ever shortens.
func approvalWaitNow() time.Duration {
	wait := time.Duration(approvalWait) * time.Second
	if s, err := strconv.ParseUint(strings.TrimSpace(os.Getenv("LMICE_VAULT_WAIT_SECONDS")), 10, 64); err == nil && time.Duration(s)*time.Second < wait {
		return time.Duration(s) * time.Second
	}
	return wait
}

// grantSeconds: an answer "hour" lets the same secret be used without
// asking for this long.
const grantSeconds = 3600

func grantsPath() string { return filepath.Join(stateDir(), "grants.json") }

func readGrants() map[string]uint64 {
	grants := map[string]uint64{}
	raw, err := os.ReadFile(grantsPath())
	if err != nil || json.Unmarshal(raw, &grants) != nil {
		return map[string]uint64{}
	}
	return grants
}

func granted(secret string) bool {
	until, ok := readGrants()[secret]
	return ok && until > linuxNow()
}

func grant(secret string) error {
	grants := readGrants()
	for k, until := range grants {
		if until <= linuxNow() {
			delete(grants, k)
		}
	}
	grants[secret] = linuxNow() + grantSeconds
	if err := privateDir(stateDir()); err != nil {
		return err
	}
	raw, err := json.Marshal(grants)
	if err != nil {
		return err
	}
	return writePrivateFile(grantsPath(), raw)
}

// privateDir makes a folder only its owner can enter, and closes one that
// exists (finding 10 of a security audit).
func privateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

// writePrivateFile writes a file atomically in its parent directory (temp
// file 0600, synced, then renamed into place).
func writePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// via is who asks, as a request says it.
func via() string {
	if claude() {
		return "Claude"
	}
	return "a program"
}

// requestFiles are every request file with its request, answered and
// expired ones too.
func requestFiles() map[string]Request {
	out := map[string]Request{}
	files, _ := os.ReadDir(requestsDir())
	for _, f := range files {
		path := filepath.Join(requestsDir(), f.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if r, ok := readRequest(raw); ok {
			out[path] = r
		}
	}
	return out
}

// newRequest writes a request for the GUI's Vault page (nothing is
// pushed), after removing those closed for longer than a wait.
func newRequest(secret, purpose, kind, change string) (string, error) {
	if err := privateDir(stateDir()); err != nil {
		return "", err
	}
	if err := privateDir(requestsDir()); err != nil {
		return "", err
	}
	for path, r := range requestFiles() {
		if linuxNow() > r.closes()+approvalWait {
			_ = os.Remove(path)
		}
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	at := linuxNow()
	open := uint64(approvalWaitNow().Seconds())
	if kind == usesRequest {
		// A change waits for the owner longer than a use.
		open = requestOpen()
	}
	r := Request{ID: hex.EncodeToString(id), Secret: secret, Purpose: firstChars(purpose, 400), Via: via(), At: at, Kind: kind, Change: change, Expires: at + open}
	raw, err := rustJSONText(r)
	if err != nil {
		return "", err
	}
	path := filepath.Join(requestsDir(), r.ID+".json")
	return path, writePrivateFile(path, raw)
}

// awaitAnswer is the request file's answer once there is one, or "" after
// wait.
func awaitAnswer(path string, wait time.Duration) string {
	started := time.Now()
	for {
		answer := ""
		if raw, err := os.ReadFile(path); err == nil {
			if r, ok := readRequest(raw); ok {
				answer = r.Answer
			}
		}
		if answer != "" || time.Since(started) > wait {
			return answer
		}
		time.Sleep(min(250*time.Millisecond, wait))
	}
}

// askOwner asks the owner on the GUI's Vault page and waits: the answer,
// or "" when none came. The request goes when the wait ends.
func askOwner(secret, purpose string) (string, error) {
	path, err := newRequest(secret, purpose, "", "")
	if err != nil {
		return "", err
	}
	wait := approvalWaitNow()
	fmt.Fprintf(os.Stderr, "waiting up to %d s for the owner to allow %s on the GUI's Vault page (lmice vault requests lists it)...\n", int(wait.Seconds()), secret)
	answer := awaitAnswer(path, wait)
	_ = os.Remove(path)
	return answer, nil
}

// ---------------------------------------------------------------- the record

// askedBy is who asked for a value: the GUI says who in LMICE_ASKED_BY
// (one printable line), else the asker.
func askedBy() string {
	given := strings.TrimSpace(os.Getenv("LMICE_ASKED_BY"))
	if given != "" && len(given) <= 160 && !strings.ContainsFunc(given, unicode.IsControl) {
		return given
	}
	return map[asker]string{askGUI: "the GUI", askPerson: "a terminal", askAgent: "an agent"}[whoAsks()]
}

// recordGiven records a value given out (show, reveal, code, ...) before
// it leaves: what, of which secret, to whom, never the value. which may
// say for which site ("password for example.com"). Not recorded, not
// given.
func recordGiven(command, v, name, which string) error {
	which, site, _ := strings.Cut(which, " for ")
	what := map[string]string{"user": "the user name", "code": "a one-time code", "totp": "the one-time code secret", "note": "the note"}[which]
	if what == "" {
		what = "the password"
	}
	field, flag, forSite := "", "", ""
	if which != "password" {
		field = ":" + which
	}
	if site != "" {
		flag, forSite = " --site "+site, " for "+site
	}
	err := changes.Append(changes.Path(), "vault."+command, fmt.Sprintf("lmice vault %s %s/%s%s%s", command, v, name, field, flag), fmt.Sprintf("%s of %s/%s given to %s%s", what, v, name, askedBy(), forSite), platform.DeviceName(""), nil, time.Now())
	if err != nil {
		return fmt.Errorf("not given out: it could not be written to the change log (%v)", err)
	}
	return nil
}

// recordChange records a change made inside the command (fill's), as
// security/audit.rs's record_change: a record that cannot be written is
// said on stderr.
func recordChange(action, command, change string) {
	if err := changes.Append(changes.Path(), action, command, change, platform.DeviceName(""), nil, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the change was not written to the change log:", err)
	}
}

// linuxArgs are this command's words without the program (a variable for
// tests).
var linuxArgs = func() []string { return os.Args[1:] }

// recordRun is security/audit.rs's record_run for a vault verb that has
// ended: recorded when an approval was noted, or when the verb runs
// something (logged: fill, run, http) and this was no dry run.
func recordRun(verb string, logged bool, u *use, failure error) {
	ran := !u.opts.DryRun && (logged || u.opts.Yes && slices.Contains(linuxChanging, verb))
	if u.noted == "" && !ran {
		return
	}
	if err := changes.Append(changes.Path(), "vault."+verb, changes.Command(linuxArgs()), u.noted, platform.DeviceName(""), failure, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the change was not written to the change log:", err)
	}
}

// ---------------------------------------------------------------- the keys

// opened is the protected vault's key the GUI opened and handed over on
// stdin (LMICE_VAULT_OPENED), wiped when the command ends.
var opened = map[string][]byte{}

// takeOpened reads the GUI's opened key: with LMICE_VAULT_OPENED=VAULT the
// first line of stdin is that vault's key, read before anything else reads
// stdin, a byte at a time and no further than its end (the rest is a
// command's, vault run's). Anything else on it is wiped and left.
func takeOpened(in io.Reader) {
	v := os.Getenv("LMICE_VAULT_OPENED")
	if !Plain(v) {
		return
	}
	var line []byte
	one := make([]byte, 1)
	for {
		n, err := in.Read(one)
		if n == 1 && one[0] == '\n' {
			break
		}
		if n == 1 {
			line = append(line, one[0])
		}
		if err != nil {
			break
		}
	}
	Wipe(one)
	key := []byte(strings.TrimSpace(string(line)))
	Wipe(line)
	if agefile.SecretLine(string(key)) {
		holdPrivately()
		opened[v] = key
		return
	}
	Wipe(key)
}

// closeOpened wipes every key opened in this command.
func closeOpened() {
	for v, key := range opened {
		Wipe(key)
		delete(opened, v)
	}
}

// linuxDecrypt opens VAULT/NAME (vault.rs's decrypt): with its plain key;
// a protected vault with the key the GUI opened, never for an agent, and
// for a person at a terminal with its passphrase, which age asks for.
func linuxDecrypt(v, name string) (Payload, error) {
	secret, _ := Files(v, name)
	if _, err := os.Stat(secret); err != nil {
		return Payload{}, fmt.Errorf("no secret %s/%s", v, name)
	}
	var plain []byte
	var err error
	switch key, open := opened[v]; {
	case !Protected(v):
		plain, err = Age([]string{"-d", "-i", KeyPath(v), secret}, nil)
	case open:
		if err := vaultCheckPub(v, key); err != nil {
			return Payload{}, err
		}
		in := append(slices.Clone(key), '\n')
		plain, err = Age([]string{"-d", "-i", "-", secret}, in)
		Wipe(in)
	default:
		switch whoAsks() {
		case askAgent:
			return Payload{}, fmt.Errorf("the %s vault is protected with a passphrase and agents never open it; what agents use is in %s (lmice vault)", v, Org())
		case askGUI:
			return Payload{}, fmt.Errorf("the %s vault is closed: open it on the GUI's Vault page with its passphrase (it stays open %d minutes)", v, openMinutes)
		}
		holdPrivately()
		fmt.Fprintf(os.Stderr, "lmice: %s/%s is in the protected %s vault: age asks for its passphrase.\n", v, name, v)
		plain, err = vaultOpenSealed(v, secret)
	}
	if err != nil {
		return Payload{}, err
	}
	defer Wipe(plain)
	return vaultParsePayload(v, name, plain)
}

// openMinutes is how long the GUI keeps a protected vault open.
const openMinutes = 15

// linuxValue is one field's value (vault.rs's value): the user name from
// the plain part, a one-time code made from the stored seed.
func linuxValue(v, name, which string) (string, error) {
	if which == "user" {
		if user := ReadMeta(v, name).User; user != "" {
			return user, nil
		}
		return "", fmt.Errorf("%s/%s has no user name", v, name)
	}
	p, err := linuxDecrypt(v, name)
	if err != nil {
		return "", err
	}
	switch which {
	case "code":
		return linuxTOTP(p.TOTP)
	case "totp":
		return p.TOTP, nil
	case "note":
		return p.Note, nil
	}
	return p.Password, nil
}

// linuxTOTP is the current one-time code, the seed checked as vault.rs
// checked it before oathtool made the code.
func linuxTOTP(seed string) (string, error) {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return "", errors.New("no one-time code secret is stored")
	}
	secret := seed
	if link, ok := strings.CutPrefix(seed, "otpauth://"); ok {
		_, query, _ := strings.Cut(link, "?")
		secret = ""
		for _, pair := range strings.Split(query, "&") {
			if s, ok := strings.CutPrefix(pair, "secret="); ok {
				secret = s
				break
			}
		}
	}
	secret = strings.ToUpper(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '=' || r == '-' {
			return -1
		}
		return r
	}, secret))
	if secret == "" || strings.ContainsFunc(secret, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < '2' || r > '7') }) {
		return "", errors.New("the one-time code secret is not base32")
	}
	return totpNow(seed, time.Now())
}

// sitesOf are the sites a secret may be sent to, filled into or revealed
// for: those inside its encryption, or for a secret not bound yet its
// plain part's; none stored, a key lmice recognises keeps its provider's.
func sitesOf(v, name string) ([]string, error) {
	p, err := linuxDecrypt(v, name)
	if err != nil {
		return nil, err
	}
	sites := p.Sites
	if p.Vault == "" {
		sites = ReadMeta(v, name).Domains
	}
	if len(sites) == 0 {
		if site := vaultOwnSite(p.Password); site != "" {
			return []string{site}, nil
		}
	}
	return sites, nil
}

// urlHost is an http(s) address's host, without a user part or port.
// Addresses containing backslashes or control characters are rejected.
func urlHost(raw string) string {
	if strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsControl(r) || r == '\\' }) {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return strings.ToLower(strings.TrimRight(u.Hostname(), "."))
}

// siteMatches: host is one of the domains or a subdomain of one (fill's
// and http's rule on Linux, vault.rs's site_matches).
func siteMatches(host string, domains []string) bool {
	for _, d := range domains {
		d = strings.ToLower(strings.TrimRight(d, "."))
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// siteListed: host is one of the sites, a leading www. and a trailing dot
// aside (reveal --site, the extension's rule).
func siteListed(host string, sites []string) bool {
	plain := func(name string) string {
		name = strings.ToLower(strings.TrimRight(name, "."))
		return strings.TrimPrefix(name, "www.")
	}
	host = plain(host)
	if host == "" {
		return false
	}
	return slices.ContainsFunc(sites, func(s string) bool { return plain(s) == host })
}

// printValue writes a value given out, then wipes the bytes written.
func printValue(out io.Writer, value string, newline bool) error {
	b := []byte(value)
	if newline {
		b = append(b, '\n')
	}
	_, err := out.Write(b)
	Wipe(b)
	return err
}
