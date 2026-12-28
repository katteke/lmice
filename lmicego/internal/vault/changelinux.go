package vault

// The vault's changing verbs on Linux, as vault.rs and vault_use.rs did
// them: ask, uses, agents, policy, answer and remove. Every file is
// written as the Rust lmice wrote it (serde's toml and json), every
// question asked as everyday.rs asked it, every change recorded as
// security/audit.rs recorded it. RunLinux (runlinux.go) hands them here.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// linuxChanging are the verbs that change something (the RISKS lines' Change
// or Destructive): recorded when approved, or when run with -y.
var linuxChanging = []string{
	"ask", "uses", "agents", "policy", "answer", "remove", "add", "target",
	"push", "rotate", "init", "protect", "import", "rotate-client", "sudo",
}

// approved is app.rs's approved: -n says what it would do (exit 0), -y
// approves, without a terminal it needs approval (exit 3), else the
// question is asked and no is "nothing changed" (exit 1).
func (u *use) approved(question string) error {
	plan := strings.TrimSpace(strings.Split(question, "?")[0])
	switch {
	case u.opts.DryRun:
		fmt.Fprintf(os.Stderr, "dry run, would: %s\n", plan)
		u.plan = []string{plan, question}
		return cli.ErrPlanned
	case u.opts.Yes:
		u.note(question)
		return nil
	case !stdinTerminal() || !stderrTerminal():
		fmt.Fprintf(os.Stderr, "needs approval: %s\n", plan)
		return cli.ErrNeedsApproval
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
	line, _ := u.in.ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "j", "ja":
		u.note(question)
		return nil
	}
	return cli.ErrDeclined
}

// planJSON is everyday.rs's plan_json under -n -o json: its keys in
// serde_json's order (sorted), indented.
func planJSON(out io.Writer, plan []string) error {
	return writeRustJSON(out, map[string]any{"schema_version": "linuxmice.plan.v1", "dry_run": true, "executed": false, "plan": plan[0], "question": plan[1]}, true)
}

// say is app.rs's say: the line, or with -o json a message.
func say(opts cli.Options, out io.Writer, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, struct {
			SchemaVersion string `json:"schema_version"`
			Detail        string `json:"detail"`
		}{"linuxmice.message.v1", line})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

// writeRustJSON writes v as serde_json did: nothing escaped that JSON lets
// be, indented with two spaces or on one line.
func writeRustJSON(out io.Writer, v any, indent bool) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return err
	}
	if !indent {
		b.Truncate(b.Len() - 1)
	}
	_, err := out.Write(b.Bytes())
	return err
}

// rustJSONText is v on one line as serde_json::to_string wrote it.
func rustJSONText(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := writeRustJSON(&b, v, false); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// linuxConfig is vault.rs's config(): vault.toml, or its words when it is
// missing.
func linuxConfig() (Config, error) {
	if _, err := os.Stat(ConfigPath()); err != nil {
		return Config{}, errors.New("the vault is not set up on this device: lmice vault init: No such file or directory (os error 2)")
	}
	return ReadConfig()
}

// saveLinuxConfig is vault_use.rs's save_config: vault.toml as serde's
// toml wrote VaultConfig (gui only when set, the tables only when not
// empty), after its comment.
func saveLinuxConfig(c Config) error {
	var b strings.Builder
	b.WriteString("# lmice vault (ADR 0064, 0080): vaults, the backup key's public half,\n# per vault whether agents may use it (use, ask, never) and whether\n# agents may change a key's uses without asking (test_keys: allow for\n# test keys, allow-except-live for all but live keys; absent is ask).\n")
	fmt.Fprintf(&b, "vaults = %s\nbackup_recipient = %s\n", rustTOMLList(c.Vaults), rustTOMLString(c.BackupRecipient))
	if c.GUI != "" {
		fmt.Fprintf(&b, "gui = %s\n", rustTOMLString(c.GUI))
	}
	for _, table := range []struct {
		name   string
		values map[string]string
	}{{"agents", c.Agents}, {"test_keys", c.TestKeys}} {
		if len(table.values) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n[%s]\n", table.name)
		keys := make([]string, 0, len(table.values))
		for k := range table.values {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, rustTOMLString(table.values[k]))
		}
	}
	return writePrivateFile(ConfigPath(), []byte(b.String()))
}

// rustMetaTOML is a secret's plain part as serde's toml wrote vault.rs's
// Meta: its fields in order, ask, has_totp and uses only when set, the
// targets inline when there are none, else as tables at the end.
func rustMetaTOML(m Meta) string {
	var b strings.Builder
	fmt.Fprintf(&b, "kind = %s\nuser = %s\ndomains = %s\nadded = %s\nchanged = %s\n", rustTOMLString(m.Kind), rustTOMLString(m.User), rustTOMLList(m.Domains), rustTOMLString(m.Added), rustTOMLString(m.Changed))
	if len(m.Targets) == 0 {
		b.WriteString("targets = []\n")
	}
	if m.Ask {
		b.WriteString("ask = true\n")
	}
	if m.HasTOTP {
		b.WriteString("has_totp = true\n")
	}
	if len(m.Uses) > 0 {
		fmt.Fprintf(&b, "uses = %s\n", rustTOMLList(m.Uses))
	}
	for _, t := range m.Targets {
		fmt.Fprintf(&b, "\n[[targets]]\ndevice = %s\nfile = %s\nkey = %s\nrestart = %s\n", rustTOMLString(t.Device), rustTOMLString(t.File), rustTOMLString(t.Key), rustTOMLString(t.Restart))
	}
	return b.String()
}

// writeLinuxMeta writes a secret's plain part (vault.rs's write_private).
func writeLinuxMeta(v, name string, m Meta) error {
	_, path := Files(v, name)
	return writePrivateFile(path, []byte(rustMetaTOML(m)))
}

// secretHere is vault.rs's parse and the check that the secret exists.
func secretHere(spec string) (v, name string, err error) {
	v, name, _, err = linuxSpec(spec)
	if err != nil {
		return "", "", err
	}
	if secret, _ := Files(v, name); !fileExists(secret) {
		return "", "", fmt.Errorf("no secret %s/%s", v, name)
	}
	return v, name, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ownerOnly is vault_use.rs's owner_only: an agent never sets what agents
// may do.
func ownerOnly(what string) error {
	if whoAsks() == askAgent {
		return fmt.Errorf("%s is the owner's to set, from a terminal or the GUI, not an agent's", what)
	}
	return nil
}

// ---------------------------------------------------------------- ask

// setAsk is `lmice vault ask VAULT/NAME on|off` (vault.rs's set_ask).
func (u *use) setAsk(spec string, on bool) (string, error) {
	if err := ownerOnly("whether a secret asks first"); err != nil {
		return "", err
	}
	v, name, err := secretHere(spec)
	if err != nil {
		return "", err
	}
	question := fmt.Sprintf("Let agents use %s/%s without asking (still recorded)?", v, name)
	if on {
		question = fmt.Sprintf("Ask before each use of %s/%s?", v, name)
	}
	if err := u.approved(question); err != nil {
		return "", err
	}
	unlock, err := vaultLock(v)
	if err != nil {
		return "", err
	}
	defer unlock()
	m := ReadMeta(v, name)
	m.Ask = on
	if err := writeLinuxMeta(v, name, m); err != nil {
		return "", err
	}
	if on {
		return v + "/" + name + ": asks first", nil
	}
	return v + "/" + name + ": free to use", nil
}

// ---------------------------------------------------------------- uses

// allowedBy is what answer adds to the change's line when the owner
// allowed it.
const allowedBy = " (the owner allowed an agent's request)"

// setUses is `lmice vault uses VAULT/NAME LIST|default` (vault_use.rs's
// set_uses): a person or the GUI sets them; an agent's asks the owner on
// the GUI's Vault page, unless the vault's policy lets it through, and
// only the owner's Allow applies it.
func setUses(spec, list string) (string, error) {
	v, name, uses, err := askedUses(spec, list)
	if err != nil {
		return "", err
	}
	if whoAsks() != askAgent {
		return writeUses(v, name, list, uses, "")
	}
	secret := v + "/" + name
	m := ReadMeta(v, name)
	if slices.Equal(m.Uses, uses) {
		return said(secret, m, "") + " already", nil
	}
	shown := func(uses []string) string {
		uses = slices.DeleteFunc(slices.Clone(uses), func(u string) bool { return u == "none" })
		if len(uses) == 0 {
			return "nothing"
		}
		return strings.Join(uses, ", ")
	}
	was := shown(vaultEffective(m))
	wanted := ReadMeta(v, name)
	wanted.Uses = uses
	asked := shown(vaultEffective(wanted))
	by, risk, err := policyDecision(v, name)
	if err != nil {
		return "", err
	}
	if by != "" {
		return writeUses(v, name, list, uses, by)
	}
	purpose := fmt.Sprintf("let agents use %s for: %s (was: %s). %s", secret, asked, was, risk)
	answer, path, request, err := askChange(secret, purpose, list)
	if err != nil {
		return "", err
	}
	if answer == "" {
		var left uint64
		if now := linuxNow(); request.Expires > now {
			left = request.Expires - now
		}
		return "", stillOpen(fmt.Sprintf("not done yet: the owner has not answered. The request stays open for %s and lmice applies it as soon as the owner allows it on the GUI's Vault page; nothing was changed yet. See it with: lmice vault requests (or %s's line in lmice vault)", span(left), secret))
	}
	_ = os.Remove(path)
	if answer != "allow" {
		if answer == "deny" {
			return "", fmt.Errorf("the owner denied the change to %s; nothing was changed", secret)
		}
		return "", fmt.Errorf("the answer %s does not allow a change; nothing was changed", strconv.Quote(answer))
	}
	// answer applied it before it wrote the Allow: the stored uses are the
	// proof, not the request file.
	m = ReadMeta(v, name)
	if !slices.Equal(m.Uses, uses) {
		return "", fmt.Errorf("the request to change %s reads allowed, but the change is not in place; nothing was changed", secret)
	}
	return said(secret, m, allowedBy), nil
}

// stillOpen is a request left open for the owner: exit 3, with its own
// next step (no hint to add -y).
type stillOpen string

func (s stillOpen) Error() string { return string(s) }

// Is makes it exit 3, as needing approval does.
func (s stillOpen) Is(target error) bool { return target == cli.ErrNeedsApproval }

// askedUses is vault_use.rs's asked_uses: the secret and the uses LIST
// asks for, checked: known uses only, and none in a protected vault.
func askedUses(spec, list string) (v, name string, uses []string, err error) {
	if v, name, err = secretHere(spec); err != nil {
		return "", "", nil, err
	}
	uses = []string{}
	if list != "default" {
		for _, use := range strings.Split(list, ",") {
			use = strings.TrimSpace(use)
			if use == "" {
				continue
			}
			if use != "none" && !slices.Contains(linuxUses, use) {
				return "", "", nil, fmt.Errorf("uses are %s (comma-separated), none, or default (by kind)", strings.Join(linuxUses, ", "))
			}
			if use != "none" && !slices.Contains(uses, use) {
				uses = append(uses, use)
			}
		}
		// An empty list means "by kind", so nothing is stored as "none".
		if len(uses) == 0 {
			uses = append(uses, "none")
		}
	}
	if Protected(v) && slices.ContainsFunc(uses, func(u string) bool { return u != "none" }) {
		return "", "", nil, fmt.Errorf("the %s vault is protected and agents never open it: keep what agents use in %s (lmice vault add %s/%s --uses %s)", v, Org(), Org(), name, list)
	}
	return v, name, uses, nil
}

// writeUses stores the uses, keeping whatever else changed meanwhile, and
// records the change (by says on whose word).
func writeUses(v, name, list string, uses []string, by string) (string, error) {
	unlock, err := vaultLock(v)
	if err != nil {
		return "", err
	}
	defer unlock()
	m := ReadMeta(v, name)
	m.Uses = uses
	if err := writeLinuxMeta(v, name, m); err != nil {
		return "", err
	}
	recordChange("vault.uses", fmt.Sprintf("lmice vault uses %s/%s %s", v, name, list), fmt.Sprintf("agents may use %s/%s for: %s%s", v, name, strings.Join(vaultEffective(m), ", "), by))
	return said(v+"/"+name, m, by), nil
}

// said is "agents may use VAULT/NAME for: ...BY".
func said(secret string, m Meta, by string) string {
	now := slices.DeleteFunc(slices.Clone(vaultEffective(m)), func(u string) bool { return u == "none" })
	what := "nothing"
	if len(now) > 0 {
		what = strings.Join(now, ", ")
	}
	return fmt.Sprintf("agents may use %s for: %s%s", secret, what, by)
}

// applyAllowed is the owner's Allow of an agent's request: the change it
// asked for, checked again as a new one is.
func applyAllowed(secret, change string) error {
	v, name, uses, err := askedUses(secret, change)
	if err != nil {
		return err
	}
	_, err = writeUses(v, name, change, uses, allowedBy)
	return err
}

// money is whether a kind of key can move real money.
type money int

const (
	moneyTest money = iota
	moneyLive
	moneyEither
)

// knownKey is a kind of key lmice recognises by how the stored value
// starts (vault_use.rs's KNOWN_KEYS, the one list).
type knownKey struct {
	prefix string
	money  money
	what   string
	risk   string
}

const (
	stripeTest = "Stripe test key: no real money moves. Advice: Allow if an agent is building or testing a shop for you."
	stripeLive = "Live Stripe key: real payments are possible. Advice: Deny unless you are putting a shop live yourself."
	stripeOrg  = "Stripe organisation key: a sandbox key or a live one, and the value does not say which; a live one moves real money. Advice: Allow only if you know it is a sandbox key."
	openRouter = "OpenRouter key: spends the account's credits on AI models. Advice: Allow if an agent should call models for you."
	unknownKey = "Unknown kind of key. Advice: Allow only if you asked an agent for this today."
)

var knownKeys = []knownKey{
	{"sk_test_", moneyTest, "a Stripe test key", stripeTest},
	{"rk_test_", moneyTest, "a Stripe test key", stripeTest},
	{"pk_test_", moneyTest, "a Stripe test key", stripeTest},
	{"sk_live_", moneyLive, "a Stripe live key", stripeLive},
	{"rk_live_", moneyLive, "a Stripe live key", stripeLive},
	// One sk_org prefix for sandboxes and live mode alike.
	{"sk_org", moneyEither, "a Stripe organisation key", stripeOrg},
	{"sk-or-v1-", moneyEither, "an OpenRouter key", openRouter},
}

func recognised(value string) *knownKey {
	value = strings.TrimLeft(value, " \t\n\r\v\f")
	for i, k := range knownKeys {
		if strings.HasPrefix(value, k.prefix) {
			return &knownKeys[i]
		}
	}
	return nil
}

// policyDecision is the owner's standing policy for an agent's change of
// a secret's uses, decided by the stored value: by (" (allowed by the
// owner's policy ...)") when it passes, and the risk line for the
// owner's request. Classification must not open a vault or secret whose
// use requires approval or is forbidden to agents, nor one whose plain part
// can't be read: an empty one would read as "does not ask".
func policyDecision(v, name string) (by, risk string, err error) {
	meta, read := readMetaChecked(v, name)
	if Protected(v) || vaultPolicy(v) != "use" || !read || meta.Ask {
		return "", unknownKey, nil
	}
	p, err := linuxDecrypt(v, name)
	if err != nil {
		return "", "", err
	}
	key := recognised(p.Password)
	p.Password, p.TOTP, p.Note = "", "", ""
	risk = unknownKey
	if key != nil {
		risk = key.risk
	}
	c, _ := ReadConfig()
	policy := testKeys(c, v)
	passes := false
	switch policy {
	case "allow":
		passes = key != nil && key.money == moneyTest
	case "allow-except-live":
		passes = key == nil || key.money != moneyLive
	}
	if !passes {
		return "", risk, nil
	}
	what := "a key lmice does not recognise"
	if key != nil {
		what = key.what
	}
	words := "keys allow-except-live"
	if policy == "allow" {
		words = "test keys allow"
	}
	return fmt.Sprintf(" (allowed by the owner's policy (%s: %s): %s)", v, words, what), risk, nil
}

// requestOpen is how long an agent's request to change something stays
// open for the owner: a day, or fewer seconds from
// LMICE_VAULT_REQUEST_SECONDS (tests); it only ever shortens.
func requestOpen() uint64 {
	open := uint64(24 * 3600)
	if s, err := strconv.ParseUint(strings.TrimSpace(os.Getenv("LMICE_VAULT_REQUEST_SECONDS")), 10, 64); err == nil && s < open {
		return s
	}
	return open
}

// askChange asks the owner for a change on the GUI's Vault page (the
// same open request when there is one) and waits: the answer, or "" when
// none came, the request's file, and the request.
func askChange(secret, purpose, change string) (string, string, Request, error) {
	var path string
	var request Request
	for p, r := range requestFiles() {
		if r.open() && r.Kind == usesRequest && r.Secret == secret && r.Change == change && r.Via == via() {
			path, request = p, r
			break
		}
	}
	if path != "" {
		now := linuxNow()
		var ago, left uint64
		if now > request.At {
			ago = now - request.At
		}
		if c := request.closes(); c > now {
			left = c - now
		}
		fmt.Fprintf(os.Stderr, "the same request is open already (asked %s ago, open %s more): no second request\n", span(ago), span(left))
	} else {
		var err error
		if path, err = newRequest(secret, purpose, usesRequest, change); err != nil {
			return "", "", Request{}, err
		}
		raw, _ := os.ReadFile(path)
		request, _ = readRequest(raw)
	}
	wait := approvalWaitNow()
	fmt.Fprintf(os.Stderr, "waiting up to %d s for the owner to allow a change to %s on the GUI's Vault page (lmice vault requests lists it)...\n", int(wait.Seconds()), secret)
	return awaitAnswer(path, wait), path, request, nil
}

// ---------------------------------------------------------------- agents and policy

var agentPolicies = []string{"use", "ask", "never"}

// setAgents is `lmice vault agents VAULT use|ask|never`.
func setAgents(v, policy string) (string, error) {
	if err := ownerOnly("whether agents may use a vault"); err != nil {
		return "", err
	}
	c, err := linuxConfig()
	if err != nil {
		return "", err
	}
	if !slices.Contains(c.Vaults, v) {
		return "", fmt.Errorf("no vault %s; vaults: %s", strconv.Quote(v), strings.Join(c.Vaults, ", "))
	}
	if !slices.Contains(agentPolicies, policy) {
		return "", errors.New("agents may use a vault (use), ask the owner each time (ask) or never")
	}
	if err := linuxConfigUpdate(func(cfg *Config) error {
		if Protected(v) && policy != "never" {
			return fmt.Errorf("the %s vault is protected with a passphrase, so agents never open it; what agents use goes in %s", v, Org())
		}
		if cfg.Agents == nil {
			cfg.Agents = map[string]string{}
		}
		cfg.Agents[v] = policy
		return nil
	}); err != nil {
		return "", err
	}
	recordChange("vault.agents", fmt.Sprintf("lmice vault agents %s %s", v, policy), fmt.Sprintf("agents and the %s vault: %s", v, policy))
	switch policy {
	case "use":
		return fmt.Sprintf("agents may use the %s vault (each secret's uses apply)", v), nil
	case "ask":
		return fmt.Sprintf("agents may use the %s vault after your Allow each time", v), nil
	}
	return fmt.Sprintf("agents may not use the %s vault at all", v), nil
}

// setTestKeys is `lmice vault policy VAULT test-keys allow|ask` and
// `VAULT keys allow-except-live|ask`: the owner's, never an agent's.
func setTestKeys(v, setting, policy string) (string, error) {
	if err := ownerOnly("a vault's policy for keys"); err != nil {
		return "", err
	}
	c, err := linuxConfig()
	if err != nil {
		return "", err
	}
	if !slices.Contains(c.Vaults, v) {
		return "", fmt.Errorf("no vault %s; vaults: %s", strconv.Quote(v), strings.Join(c.Vaults, ", "))
	}
	if policy != "ask" && !slices.Contains(keyPolicies, [2]string{policy, setting}) {
		return "", errors.New("the policy is test-keys allow (a test key's uses without asking you), keys allow-except-live (every key but a live one) or ask")
	}
	if err := linuxConfigUpdate(func(cfg *Config) error {
		if policy == "ask" {
			// The default is not stored.
			delete(cfg.TestKeys, v)
		} else {
			if cfg.TestKeys == nil {
				cfg.TestKeys = map[string]string{}
			}
			cfg.TestKeys[v] = policy
		}
		return nil
	}); err != nil {
		return "", err
	}
	recordChange("vault.policy", fmt.Sprintf("lmice vault policy %s %s %s", v, setting, policy), fmt.Sprintf("keys in the %s vault: %s", v, policyWords(policy)))
	switch policy {
	case "allow":
		return v + ": agents may set a test key's uses (no real money) without asking you; every other key still asks", nil
	case "allow-except-live":
		return v + ": agents may set any key's uses without asking you, except a key lmice recognises as live (one that can move real money)", nil
	}
	return v + ": agents ask you before changing any key's uses", nil
}

// vaultSettings lists each vault's setting (agents' policy or the policy
// for keys) as vault::list's agents and test_keys did: sorted by vault.
func vaultSettings(opts cli.Options, out io.Writer, of func(Config, string) string, line func(v, setting string) string, only string) error {
	c, err := linuxConfig()
	if err != nil {
		return err
	}
	settings := map[string]string{}
	for _, v := range c.Vaults {
		settings[v] = of(c, v)
	}
	if only != "" {
		if _, ok := settings[only]; !ok {
			return fmt.Errorf("no vault %s", strconv.Quote(only))
		}
		settings = map[string]string{only: settings[only]}
	}
	if opts.JSON {
		return cli.WriteJSON(out, settings)
	}
	names := make([]string, 0, len(settings))
	for v := range settings {
		names = append(names, v)
	}
	slices.Sort(names)
	lines := make([]string, len(names))
	for i, v := range names {
		lines[i] = line(v, settings[v])
	}
	_, err = fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

// agentsPolicy is a vault's policy for agents, as vault::list said it.
func agentsPolicy(c Config, v string) string {
	if p := c.Agents[v]; slices.Contains(agentPolicies, p) {
		return p
	}
	return "use"
}

// ---------------------------------------------------------------- answer

// answer is `lmice vault answer ID - allow|hour|deny`: the GUI's signed-in
// Vault page, the only place that answers (- is the code it passes).
func (u *use) answer(id, code, answer string) (string, error) {
	if len(id) != 16 || strings.ContainsFunc(id, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) }) {
		return "", errors.New("unknown request")
	}
	if answer != "allow" && answer != "hour" && answer != "deny" {
		return "", errors.New("answers are allow, hour or deny")
	}
	path := filepath.Join(requestsDir(), id+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("unknown or expired request")
	}
	request, ok := readRequest(raw)
	if !ok || code != "-" || whoAsks() != askGUI || !request.open() {
		return "", errors.New("unknown or expired request")
	}
	if request.Kind == usesRequest && answer == "hour" {
		return "", fmt.Errorf("a change to %s is allowed or denied, not for an hour", request.Secret)
	}
	// The owner's Allow applies the change asked for here, before the
	// answer is written.
	if request.Kind == usesRequest && answer == "allow" && request.Change != "" {
		if err := applyAllowed(request.Secret, request.Change); err != nil {
			return "", err
		}
	}
	request.Answer = answer
	text, err := rustJSONText(request)
	if err != nil {
		return "", err
	}
	if err := writePrivateFile(path, text); err != nil {
		return "", err
	}
	if request.Kind == usesRequest {
		u.note(fmt.Sprintf("the owner answered %s: %s asks to %s", answer, request.Via, request.Purpose))
	} else {
		u.note(fmt.Sprintf("the owner answered %s: %s wants %s for %s", answer, request.Via, request.Secret, request.Purpose))
	}
	return request.Secret + ": " + answer, nil
}

// ---------------------------------------------------------------- remove

// remove is `lmice vault remove VAULT/NAME`: moved to .removed/, not
// deleted.
func (u *use) remove(spec string) (string, error) {
	v, name, err := secretHere(spec)
	if err != nil {
		return "", err
	}
	if err := u.approved(fmt.Sprintf("Remove %s/%s? It is moved to .removed/, not deleted.", v, name)); err != nil {
		return "", err
	}
	unlock, err := vaultLock(v)
	if err != nil {
		return "", err
	}
	defer unlock()
	dir := filepath.Join(DataDir(v), ".removed")
	if err := privateDir(dir); err != nil {
		return "", err
	}
	stamp := fmt.Sprintf("%s-%d", time.Now().Format("2006-01-02"), linuxNow())
	secret, meta := Files(v, name)
	if err := os.Rename(secret, filepath.Join(dir, name+"-"+stamp+".age")); err != nil {
		return "", err
	}
	if fileExists(meta) {
		if err := os.Rename(meta, filepath.Join(dir, name+"-"+stamp+".toml")); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s/%s moved to %s/.removed/", v, name, v), nil
}

// change runs one changing verb with its words.
func (u *use) change(verb string, plain []string, values map[string]string, flags map[string]bool, domains, command []string, out io.Writer) error {
	want := func(n int, form string) error {
		if len(plain) != n {
			return cli.UsageError("lmice vault " + form)
		}
		return nil
	}
	var line string
	var err error
	switch verb {
	case "ask":
		if err := want(2, "ask VAULT/NAME on|off"); err != nil {
			return err
		}
		if plain[1] != "on" && plain[1] != "off" {
			return cli.UsageError("lmice vault ask VAULT/NAME on|off")
		}
		line, err = u.setAsk(plain[0], plain[1] == "on")
	case "uses":
		if err := want(2, "uses VAULT/NAME LIST|default"); err != nil {
			return err
		}
		if err := u.approved(fmt.Sprintf("Let agents use %s for: %s?", plain[0], plain[1])); err != nil {
			return err
		}
		line, err = setUses(plain[0], plain[1])
	case "agents":
		if len(plain) < 2 {
			return vaultSettings(u.opts, out, agentsPolicy, func(v, p string) string { return fmt.Sprintf("%-10s agents: %s", v, p) }, "")
		}
		if err := want(2, "agents [VAULT use|ask|never]"); err != nil {
			return err
		}
		if !slices.Contains(agentPolicies, plain[1]) {
			return cli.UsageError("lmice vault agents [VAULT use|ask|never]")
		}
		if err := u.approved(fmt.Sprintf("Set agents' use of the %s vault to %s?", plain[0], plain[1])); err != nil {
			return err
		}
		line, err = setAgents(plain[0], plain[1])
	case "policy":
		if len(plain) < 3 {
			only := ""
			if len(plain) > 0 {
				only = plain[0]
			}
			return vaultSettings(u.opts, out, testKeys, func(v, p string) string { return fmt.Sprintf("%-10s %s", v, policyWords(p)) }, only)
		}
		if err := want(3, "policy [VAULT test-keys|keys allow|allow-except-live|ask]"); err != nil {
			return err
		}
		if plain[1] != "test-keys" && plain[1] != "keys" {
			return cli.UsageError("lmice vault policy [VAULT test-keys|keys allow|allow-except-live|ask]")
		}
		if err := u.approved(fmt.Sprintf("Set the %s vault's policy to %s %s?", plain[0], plain[1], plain[2])); err != nil {
			return err
		}
		line, err = setTestKeys(plain[0], plain[1], plain[2])
	case "answer":
		if err := want(3, "answer ID CODE allow|hour|deny"); err != nil {
			return err
		}
		line, err = u.answer(plain[0], plain[1], plain[2])
	case "remove":
		if err := want(1, "remove VAULT/NAME"); err != nil {
			return err
		}
		line, err = u.remove(plain[0])
	case "add":
		if err := want(1, "add VAULT/NAME [--user U] [--domain SITE]... [--stdin json | --from DEVICE:PATH [--note TEXT]] [--uses USES]"); err != nil {
			return err
		}
		stdin, hasStdin := values["--stdin"]
		from, hasFrom := values["--from"]
		note, hasNote := values["--note"]
		if hasStdin && stdin != "json" {
			return cli.UsageError("lmice vault add: --stdin json")
		}
		if hasStdin && hasFrom {
			return cli.UsageError("--stdin json and --from are two places to read it from; give one")
		}
		if hasNote && !hasFrom {
			return cli.UsageError("--note goes with --from (otherwise pass {\"note\": ...} to --stdin json)")
		}
		if hasFrom {
			uses, usesGiven := values["--uses"]
			return u.addFrom(plain[0], from, note, values["--user"], domains, uses, usesGiven, out)
		}
		if line, err = u.add(plain[0], values["--user"], domains, hasStdin); err != nil {
			return err
		}
		if uses, given := values["--uses"]; given {
			said, err := setUses(plain[0], uses)
			if err != nil {
				return err
			}
			line += "; " + said
		}
	case "init":
		if err := want(0, "init"); err != nil {
			return err
		}
		return u.initLinux(out)
	case "protect":
		if err := want(1, "protect VAULT [--agents-to VAULT]"); err != nil {
			return err
		}
		return u.protectLinux(plain[0], values["--agents-to"], out)
	case "import":
		from, hasFrom := values["--from"]
		if len(plain) != 1 || !hasFrom {
			return cli.UsageError("lmice vault import FILE --from proton|bitwarden|chrome|firefox [--vault VAULT]")
		}
		return u.importLinux(plain[0], from, values["--vault"], out)
	case "rotate-client":
		key, hasKey := values["--key"]
		if len(plain) != 1 || !hasKey {
			return cli.UsageError("lmice vault rotate-client CLIENT --key KEY [--service NAME] [--restart CMD]")
		}
		line, err = u.rotateClient(plain[0], key, values["--service"], values["--restart"])
	case "sudo":
		if len(plain) != 1 || len(u.opts.Devices) != 1 || len(command) == 0 {
			return cli.UsageError("lmice vault sudo VAULT/NAME -d DEVICE [--stdin] -- lmice ARGS")
		}
		return u.sudoLinux(plain[0], u.opts.Devices[0], command, flags["--stdin"], out, os.Stderr)
	case "push", "rotate":
		if err := want(1, verb+" VAULT/NAME"); err != nil {
			return err
		}
		return u.push(plain[0], verb == "rotate", out)
	case "target":
		if err := want(2, "target VAULT/NAME DEVICE:FILE[:KEY] [--restart CMD] [--remove]"); err != nil {
			return err
		}
		line, err = u.target(plain[0], plain[1], values["--restart"], flags["--remove"])
	case "find":
		key, given := values["--key"]
		if len(plain) != 1 || !given {
			return cli.UsageError("lmice vault find VAULT/NAME --key KEY [--add]")
		}
		line, err = u.find(plain[0], key, flags["--add"])
	}
	if err != nil {
		return err
	}
	return say(u.opts, out, line)
}
