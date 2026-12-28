package main

// `lmice identity`: the sign-in service on this device, for its owner: who
// can sign in and how, the password, an authenticator app as a second factor,
// new recovery codes, the apps that sign in through it and how long a sign-in
// is remembered.
//
// It runs on the device with the identity service and uses that service's
// own settings (~/.config/linuxmice-identity/identity.env) without printing
// them. A secret meant for the owner (the authenticator's setup key, recovery
// codes) is shown to a person at a terminal or in the LinuxMice GUI and
// refused to an agent; it travels from the service in a pipe, never a file.
// A new password comes in on standard input (the GUI) or is asked twice at a
// terminal, never on a command line.
//
// The service is the integration whose component answers the `identity.*`
// capabilities (ADR 0114): lmice asks it with their words and its own flags,
// and names no product here.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/qr"
	"linuxmice/lmicego/internal/vault"
)

const (
	identitySchema      = "linuxmice.identity.v1"
	identityEnv         = ".config/linuxmice-identity/identity.env"
	identitySettings    = "set -a; . \"$HOME/.config/linuxmice-identity/identity.env\"; set +a\n"
	identityPasswordMax = 4096
)

// IdentityUser is one account at the sign-in service.
type IdentityUser struct {
	Username      string   `json:"username"`
	Email         string   `json:"email"`
	Name          string   `json:"name"`
	Admin         bool     `json:"admin"`
	Enabled       bool     `json:"enabled"`
	Authenticator string   `json:"authenticator"`
	LastSignIn    string   `json:"last_sign_in"`
	Aliases       []string `json:"aliases"`
}

// IdentityClient is an app that signs in through the service (OIDC client).
type IdentityClient struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Callbacks    []string `json:"callbacks"`
	Confidential bool     `json:"confidential"`
	Enabled      bool     `json:"enabled"`
}

// IdentityRemember describes how long a sign-in is remembered.
type IdentityRemember struct {
	Hours                         uint64 `json:"hours"`
	Set                           bool   `json:"set"`
	DefaultHours                  uint64 `json:"default_hours"`
	MaxHours                      uint64 `json:"max_hours"`
	PastDefaultNeedsAuthenticator bool   `json:"past_default_needs_authenticator"`
}

// IdentityReport is `lmice identity -o json`.
type IdentityReport struct {
	SchemaVersion string           `json:"schema_version"`
	Users         []IdentityUser   `json:"users"`
	Clients       []IdentityClient `json:"clients"`
	Remember      IdentityRemember `json:"remember"`
	FailedSignIns int              `json:"failed_sign_ins"`
	Detail        string           `json:"detail"`
}

// IdentitySecret is `authenticator on` or `recovery-codes` JSON output.
type IdentitySecret struct {
	SchemaVersion string   `json:"schema_version"`
	Email         string   `json:"email"`
	Kind          string   `json:"kind"`
	Link          string   `json:"link"`
	Values        []string `json:"values"`
	QR            []string `json:"qr,omitempty"`
	Next          string   `json:"next"`
}

type identityInputMode int

const (
	identityInputNone identityInputMode = iota
	identityInputBytes
	identityInputTerminal
)

type identityDaemonResult struct {
	Success bool
	Stdout  []byte
	Stderr  []byte
}

// Replaced by tests so they never reach the real sign-in service or terminal.
var (
	identityBridgeFunc = func(home, capability string) (bridgeAnswer, bool) {
		return bridgeFor(componentsDir(), capability, disabledIntegrations(home))
	}
	identityRunDaemonFunc                = identityRunDaemon
	identityIsAgentFunc                  = vault.IsAgent
	identityStdinTerminalFunc            = func() bool { return cli.Terminal(os.Stdin) }
	identityStdoutTerminalFunc           = func() bool { return cli.Terminal(os.Stdout) }
	identityStdinReader        io.Reader = os.Stdin
	identityVaultHereFunc                = vault.Here
	identityVaultInitFunc                = func() (string, error) { return vault.Init(cli.Options{Yes: true}) }
)

var cmdIdentity = Command{
	Name:    "identity",
	About:   "The sign-in service on this device: who can sign in, an authenticator app as second factor, recovery codes",
	Details: "Runs on the device with lmice's sign-in service (the integration that answers identity.access; `lmice integrations` names it) and uses its own settings. People sign in with a username; the email exists only for apps that insist on one. `lmice identity` lists the accounts, whether each has an authenticator app, and failed sign-ins. `--user` takes a username or an email. `username --user U --new NEW` renames an account, `email --user U --new-email E` gives it a new address (the old one keeps signing in); apps keep knowing the account either way, by its id. `authenticator on --user U` makes a setup key (shown once, to a person only), `authenticator confirm --user U --code N` turns it on once your app shows the right code, `authenticator off` turns it off. `recovery-codes --user U` replaces the unused recovery codes (shown once). `password --user U` sets a new password, read from standard input or asked twice at a terminal, never on the command line; the account's sign-ins at the service end. `remember [--hours N]` shows or sets how long a sign-in is remembered (past the default only for accounts with an authenticator app). The list also shows the apps that sign in through it.",
	Example: "lmice identity; lmice identity username --user old --new you; lmice identity email --user you --new-email you@example.com --name You; lmice identity authenticator on --user you; lmice identity authenticator confirm --user you --code 123456; lmice identity recovery-codes --user you; lmice identity password --user you; lmice identity remember --hours 720",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Subcommands:\n  setup --user U                                  guided first sign-in setup in a terminal\n  authenticator on|confirm|off --user U [--code N]  authenticator app second factor\n  recovery-codes --user U                         new recovery codes (shown once)\n  email --user U --new-email EMAIL [--name NAME]  new email address (old keeps signing in)\n  username --user U --new USERNAME                new username\n  password --user U                               new password from stdin or terminal\n  remember [--hours N]                            show or set session length (0..=720 hours)\nOptions: --email aliases --user; -y, -n, -o json\n",
	run:     runIdentity,
}

func identityInvocation(home, capability string) (string, error) {
	a, ok := identityBridgeFunc(home, capability)
	if !ok {
		return "", fmt.Errorf("no sign-in service answers %s here (an integration's component says it does; lmice integrations names the ones this lmice knows)", capability)
	}
	words := make([]string, len(a.Words))
	for i, w := range a.Words {
		words[i] = "'" + strings.ReplaceAll(w, "'", "") + "'"
	}
	return fmt.Sprintf(`"$HOME/.local/bin/%s" %s`, a.Command, strings.Join(words, " ")), nil
}

func identityPlainEmail(email string) error {
	ok := len(email) <= 320 && strings.ContainsRune(email, '@')
	if ok {
		for i := range len(email) {
			b := email[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("@._+-", b) >= 0) {
				ok = false
				break
			}
		}
	}
	if !ok {
		return fmt.Errorf("%q is not an email address", email)
	}
	return nil
}

func identityPlainAccount(account string) error {
	ok := account != "" && len(account) <= 320
	if ok {
		for i := range len(account) {
			b := account[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("@._+-", b) >= 0) {
				ok = false
				break
			}
		}
	}
	if !ok {
		return fmt.Errorf("%q is not a username or an email address", account)
	}
	return nil
}

func identityRenameWords(newUsername string) error {
	if strings.ContainsRune(newUsername, '@') {
		return errors.New("a username has no @ (an email is set with lmice identity email)")
	}
	return identityPlainAccount(newUsername)
}

func identityPasswordLine(input []byte) ([]byte, error) {
	line := input
	if trimmed, ok := bytes.CutSuffix(line, []byte("\r\n")); ok {
		line = trimmed
	} else if trimmed, ok := bytes.CutSuffix(line, []byte("\n")); ok {
		line = trimmed
	}
	if len(line) == 0 {
		return nil, errors.New("no password on standard input")
	}
	if bytes.ContainsAny(line, "\r\n") || bytes.IndexByte(line, 0) >= 0 {
		return nil, errors.New("a password is one line")
	}
	if len(line) > identityPasswordMax {
		return nil, fmt.Errorf("a password is at most %d bytes", identityPasswordMax)
	}
	return line, nil
}

func identityRunDaemon(args []string, mode identityInputMode, stdinBytes []byte) (identityDaemonResult, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return identityDaemonResult{}, errors.New("HOME is not set")
	}
	if _, err := os.Stat(filepath.Join(home, identityEnv)); err != nil {
		return identityDaemonResult{}, fmt.Errorf("the sign-in service does not run on this device (no ~/%s); run this where it does", identityEnv)
	}
	if len(args) == 0 {
		return identityDaemonResult{}, errors.New("no capability")
	}
	inv, err := identityInvocation(home, args[0])
	if err != nil {
		return identityDaemonResult{}, err
	}
	quoted := make([]string, len(args)-1)
	for i, arg := range args[1:] {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", "") + "'"
	}
	script := fmt.Sprintf("set -eu\n%sexec %s %s\n", identitySettings, inv, strings.Join(quoted, " "))
	cmd := exec.Command("sh", "-c", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	switch mode {
	case identityInputNone:
		cmd.Stderr = &stderr
	case identityInputBytes:
		cmd.Stdin = bytes.NewReader(stdinBytes)
		cmd.Stderr = &stderr
	case identityInputTerminal:
		cmd.Stdin = os.Stdin
		cmd.Stderr = os.Stderr
	}
	runErr := cmd.Run()
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			return identityDaemonResult{Success: false, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
		}
		return identityDaemonResult{}, fmt.Errorf("run the sign-in service: %w", runErr)
	}
	return identityDaemonResult{Success: true, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
}

func identityJSONIn(raw []byte) map[string]any {
	text := string(raw)
	start := strings.IndexByte(text, '{')
	if start < 0 {
		return nil
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(text[start:])), &v); err != nil {
		return nil
	}
	return v
}

func identityFailure(stdout map[string]any, stderr []byte) error {
	errObj := identityJSONIn(stderr)
	for _, m := range []map[string]any{stdout, errObj} {
		if m == nil {
			continue
		}
		if e, ok := m["error"].(map[string]any); ok {
			if msg, ok := e["message"].(string); ok {
				return fmt.Errorf("the sign-in service said: %s", msg)
			}
		}
		if msg, ok := m["message"].(string); ok {
			return fmt.Errorf("the sign-in service said: %s", msg)
		}
	}
	for _, line := range strings.Split(string(stderr), "\n") {
		if strings.TrimSpace(line) != "" {
			return fmt.Errorf("the sign-in service said: %s", line)
		}
	}
	return errors.New("the sign-in service said: no answer")
}

func identityDaemonWith(args []string, mode identityInputMode, stdinBytes []byte) (map[string]any, error) {
	res, err := identityRunDaemonFunc(args, mode, stdinBytes)
	if err != nil {
		return nil, err
	}
	val := identityJSONIn(res.Stdout)
	if !res.Success || val == nil {
		return nil, identityFailure(val, res.Stderr)
	}
	return val, nil
}

func identityDaemon(args []string) (map[string]any, error) {
	return identityDaemonWith(args, identityInputNone, nil)
}

func identityRefuseAgents(what string) error {
	if identityIsAgentFunc() {
		return fmt.Errorf("%s is shown only to a person (a terminal or the lmice GUI), not to an agent or script", what)
	}
	return nil
}

func identityStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func identityBool(m map[string]any, key string) bool {
	b, _ := m[key].(bool)
	return b
}

func identityUint(m map[string]any, key string, fallback uint64) uint64 {
	if m == nil {
		return fallback
	}
	switch v := m[key].(type) {
	case float64:
		if v >= 0 {
			return uint64(v)
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 0 {
			return uint64(n)
		}
	}
	return fallback
}

func identityStrSlice(m map[string]any, key string) []string {
	out := []string{}
	raw, ok := m[key].([]any)
	if !ok {
		return out
	}
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func identityMap(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

func identityClientsFrom(data map[string]any) []IdentityClient {
	out := []IdentityClient{}
	raw, ok := data["clients"].([]any)
	if !ok {
		return out
	}
	for _, item := range raw {
		c, ok := item.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, IdentityClient{
			ID:           identityStr(c, "client_id"),
			Name:         identityStr(c, "display_name"),
			Callbacks:    identityStrSlice(c, "redirect_uris"),
			Confidential: identityBool(c, "confidential"),
			Enabled:      identityBool(c, "enabled"),
		})
	}
	return out
}

func identityRememberFrom(session map[string]any) IdentityRemember {
	r := IdentityRemember{
		Hours:                         identityUint(session, "hours", 8),
		DefaultHours:                  identityUint(session, "default_hours", 8),
		MaxHours:                      identityUint(session, "max_hours", 8),
		PastDefaultNeedsAuthenticator: true,
	}
	if session != nil {
		r.Set = identityBool(session, "set")
		if v, ok := session["past_default_needs_authenticator"].(bool); ok {
			r.PastDefaultNeedsAuthenticator = v
		}
	}
	return r
}

func identityHoursText(hours uint64) string {
	switch {
	case hours == 1:
		return "1 hour"
	case hours%24 == 0 && hours >= 24:
		if hours/24 == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", hours/24)
	default:
		return fmt.Sprintf("%d hours", hours)
	}
}

func identityStatus() (IdentityReport, error) {
	value, err := identityDaemon([]string{"identity.access", "--hours", "24"})
	if err != nil {
		return IdentityReport{}, err
	}
	data := identityMap(value, "data")
	users := []IdentityUser{}
	if rawUsers, ok := data["users"].([]any); ok {
		for _, item := range rawUsers {
			u, ok := item.(map[string]any)
			if !ok {
				continue
			}
			auth := identityStr(u, "totp")
			if auth == "" {
				auth = "off"
			}
			users = append(users, IdentityUser{
				Username:      identityStr(u, "username"),
				Email:         identityStr(u, "email"),
				Name:          identityStr(u, "display_name"),
				Admin:         identityBool(u, "is_admin"),
				Enabled:       identityBool(u, "enabled"),
				Authenticator: auth,
				LastSignIn:    identityStr(u, "last_login"),
				Aliases:       identityStrSlice(u, "aliases"),
			})
		}
	}
	failed := 0
	if rawEvents, ok := data["events"].([]any); ok {
		for _, item := range rawEvents {
			ev, ok := item.(map[string]any)
			if ok && identityStr(ev, "event") == "login" && identityStr(ev, "outcome") == "denied" {
				failed++
			}
		}
	}
	without := 0
	for _, u := range users {
		if u.Enabled && u.Authenticator != "on" {
			without++
		}
	}
	clients := identityClientsFrom(data)
	remember := identityRememberFrom(identityMap(data, "session"))
	return IdentityReport{
		SchemaVersion: identitySchema,
		Users:         users,
		Clients:       clients,
		Remember:      remember,
		FailedSignIns: failed,
		Detail: fmt.Sprintf(
			"%d account(s), %d without an authenticator app; %d app(s) sign in through it; a sign-in is remembered %s; %d failed sign-in(s) in 24 h",
			len(users), without, len(clients), identityHoursText(remember.Hours), failed,
		),
	}, nil
}

func identityAccountIn(value map[string]any, user string) (map[string]any, error) {
	wanted := strings.ToLower(user)
	data := identityMap(value, "data")
	if rawUsers, ok := data["users"].([]any); ok {
		for _, item := range rawUsers {
			u, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if strings.ToLower(identityStr(u, "username")) == wanted || strings.ToLower(identityStr(u, "email")) == wanted {
				return u, nil
			}
		}
	}
	return nil, fmt.Errorf("the sign-in service has no account %s (lmice identity lists them)", user)
}

func identityCheckChange(user, newUsername, newEmail string, hasUsername, hasEmail bool) error {
	if err := identityPlainAccount(user); err != nil {
		return err
	}
	if hasUsername {
		if err := identityRenameWords(newUsername); err != nil {
			return err
		}
	}
	if hasEmail {
		if err := identityPlainEmail(newEmail); err != nil {
			return err
		}
	}
	value, err := identityDaemon([]string{"identity.access", "--hours", "1"})
	if err != nil {
		return err
	}
	_, err = identityAccountIn(value, user)
	return err
}

func identitySetPassword(user string) (string, error) {
	if err := identityPlainAccount(user); err != nil {
		return "", err
	}
	if identityIsAgentFunc() {
		return "", errors.New("a new password is set by a person (a terminal or the lmice GUI), not by an agent or script")
	}
	var value map[string]any
	var err error
	if identityStdinTerminalFunc() {
		value, err = identityDaemonWith([]string{"identity.user.password", "--user", user}, identityInputTerminal, nil)
	} else {
		raw, rerr := io.ReadAll(io.LimitReader(identityStdinReader, identityPasswordMax+3))
		if rerr != nil {
			return "", fmt.Errorf("read the password from standard input: %w", rerr)
		}
		line, lerr := identityPasswordLine(raw)
		if lerr != nil {
			return "", lerr
		}
		value, err = identityDaemonWith([]string{"identity.user.password", "--user", user, "--password-stdin"}, identityInputBytes, line)
	}
	if err != nil {
		return "", err
	}
	ended := identityUint(identityMap(value, "data"), "sessions_ended", 0)
	return fmt.Sprintf("%s has a new password; %d sign-in(s) at the sign-in service ended, apps keep their own", strings.ToLower(user), ended), nil
}

func identityRemember(hours *uint64) (string, error) {
	args := []string{"identity.session.length"}
	if hours != nil {
		args = append(args, "--hours", strconv.FormatUint(*hours, 10))
	}
	value, err := identityDaemon(args)
	if err != nil {
		return "", err
	}
	rem := identityRememberFrom(identityMap(value, "data"))
	defText := ""
	if !rem.Set {
		defText = " (the default)"
	}
	text := fmt.Sprintf("A sign-in is remembered %s%s", identityHoursText(rem.Hours), defText)
	if rem.Hours > rem.DefaultHours {
		text += fmt.Sprintf(" for an account with an authenticator app; %s for one without", identityHoursText(rem.DefaultHours))
	}
	if hours != nil {
		text += "; from the next sign-in on"
	}
	return text, nil
}

func identityAuthenticatorOn(email string) (IdentitySecret, error) {
	if err := identityPlainAccount(email); err != nil {
		return IdentitySecret{}, err
	}
	if err := identityRefuseAgents("an authenticator setup key"); err != nil {
		return IdentitySecret{}, err
	}
	res, err := identityRunDaemonFunc([]string{"identity.totp.enroll", "--email", email, "--output", "-"}, identityInputNone, nil)
	if err != nil {
		return IdentitySecret{}, err
	}
	if !res.Success {
		return IdentitySecret{}, identityFailure(nil, res.Stderr)
	}
	link, key := "", ""
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if link == "" && strings.HasPrefix(line, "otpauth://") {
			link = line
		}
		if key == "" {
			if rest, ok := strings.CutPrefix(line, "secret: "); ok {
				key = rest
			}
		}
	}
	if link == "" || key == "" {
		return IdentitySecret{}, errors.New("the sign-in service wrote no setup key")
	}
	var qrRows []string
	if strings.HasPrefix(link, "otpauth://totp/") {
		qrRows = qr.Rows(link, qr.Medium)
	}
	return IdentitySecret{
		SchemaVersion: identitySchema,
		Email:         email,
		Kind:          "authenticator",
		Link:          link,
		Values:        []string{key},
		QR:            qrRows,
		Next:          fmt.Sprintf("Add it to your authenticator app (open the link on your phone, or type the key: time-based, 6 digits), then confirm with the app's current code: lmice identity authenticator confirm --user %s --code 123456. Until then sign-in works as before.", email),
	}, nil
}

func identityAuthenticatorConfirm(email, code string) (string, error) {
	if err := identityPlainAccount(email); err != nil {
		return "", err
	}
	var cleaned strings.Builder
	for _, r := range code {
		if r != ' ' && r != '\t' && r != '\r' && r != '\n' {
			cleaned.WriteRune(r)
		}
	}
	digits := cleaned.String()
	ok := len(digits) == 6
	if ok {
		for i := range len(digits) {
			if digits[i] < '0' || digits[i] > '9' {
				ok = false
				break
			}
		}
	}
	if !ok {
		return "", errors.New("the code is the 6 digits your authenticator app shows now")
	}
	if _, err := identityDaemon([]string{"identity.totp.confirm", "--email", email, "--code", digits}); err != nil {
		return "", err
	}
	return fmt.Sprintf("the authenticator app is on for %s: signing in now asks for its code", email), nil
}

func identityAuthenticatorOff(email string) (string, error) {
	if err := identityPlainAccount(email); err != nil {
		return "", err
	}
	if _, err := identityDaemon([]string{"identity.totp.remove", "--email", email}); err != nil {
		return "", err
	}
	return fmt.Sprintf("the authenticator app is off for %s: a password signs in again", email), nil
}

func identityRename(user, newUsername string) (string, error) {
	if err := identityPlainAccount(user); err != nil {
		return "", err
	}
	if err := identityRenameWords(newUsername); err != nil {
		return "", err
	}
	if _, err := identityDaemon([]string{"identity.user.rename", "--user", user, "--username", newUsername}); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s signs in as %s from now on; apps keep knowing the account", strings.ToLower(user), strings.ToLower(newUsername)), nil
}

func identityChangeEmail(email, newEmail, name string, hasName bool) (string, error) {
	if err := identityPlainAccount(email); err != nil {
		return "", err
	}
	if err := identityPlainEmail(newEmail); err != nil {
		return "", err
	}
	args := []string{"identity.user.email", "--email", email, "--new-email", newEmail}
	shown := email
	if hasName {
		if strings.TrimSpace(name) == "" || len(name) > 200 || strings.ContainsAny(name, "'\n") {
			return "", errors.New("a name is up to 200 characters on one line")
		}
		args = append(args, "--display-name", name)
		shown = name
	}
	if _, err := identityDaemon(args); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s's email is %s from now on; the old address keeps signing in too", shown, strings.ToLower(newEmail)), nil
}

func identityRecoveryCodes(email string) (IdentitySecret, error) {
	if err := identityPlainAccount(email); err != nil {
		return IdentitySecret{}, err
	}
	if err := identityRefuseAgents("recovery codes"); err != nil {
		return IdentitySecret{}, err
	}
	value, err := identityDaemon([]string{"identity.recovery", "--email", email})
	if err != nil {
		return IdentitySecret{}, err
	}
	codes := identityStrSlice(identityMap(value, "data"), "recovery_codes")
	if len(codes) == 0 {
		codes = identityStrSlice(value, "recovery_codes")
	}
	if len(codes) == 0 {
		return IdentitySecret{}, errors.New("the sign-in service returned no codes")
	}
	return IdentitySecret{
		SchemaVersion: identitySchema,
		Email:         email,
		Kind:          "recovery-codes",
		Values:        codes,
		Next:          "Keep them in your password manager. Each signs in once without the password and the authenticator; the old unused ones no longer work.",
	}, nil
}

func identityAccountState(user string) (passwordSet *bool, totp string, err error) {
	value, err := identityDaemon([]string{"identity.access", "--hours", "1"})
	if err != nil {
		return nil, "", err
	}
	found, err := identityAccountIn(value, user)
	if err != nil {
		return nil, "", err
	}
	if raw, ok := found["password_changed_at"]; ok {
		set := raw != nil
		passwordSet = &set
	}
	totp = identityStr(found, "totp")
	if totp == "" {
		totp = "off"
	}
	return passwordSet, totp, nil
}

func identitySetup(user string, out io.Writer) (string, error) {
	if err := identityPlainAccount(user); err != nil {
		return "", err
	}
	if identityIsAgentFunc() || !identityStdinTerminalFunc() {
		return "", fmt.Errorf("lmice identity setup is a person's, typed in a terminal on this device (or lmice.exe identity setup --user %s on a PC that reaches it), never an agent's, a script's or a browser's", user)
	}
	password, totp, err := identityAccountState(user)
	if err != nil {
		return "", err
	}
	reader := bufio.NewReader(identityStdinReader)
	var said []string
	fmt.Fprintf(out, "Setting up %s's sign-in: your password, your authenticator app, recovery codes, then the vault.\n", user)
	if password != nil && *password {
		fmt.Fprintf(out, "\n1/4 Password: set already (lmice identity password --user %s changes it).\n", user)
	} else {
		fmt.Fprintln(out, "\n1/4 Password: type a new one twice (at least 14 characters; nothing shows while you type).")
		msg, err := identitySetPassword(user)
		if err != nil {
			return "", err
		}
		said = append(said, msg)
	}
	fresh := false
	if totp == "on" {
		fmt.Fprintln(out, "\n2/4 Authenticator app: on already.")
	} else {
		fmt.Fprintln(out, "\n2/4 Authenticator app: scan this with your phone's authenticator app (or type the key into it).")
		secret, err := identityAuthenticatorOn(user)
		if err != nil {
			return "", err
		}
		fmt.Fprintln(out, identityTextSecret(secret))
		confirmed := false
		for range 3 {
			fmt.Fprint(out, "The 6 digits your app shows now: ")
			line, rerr := reader.ReadString('\n')
			if rerr != nil && line == "" {
				return "", fmt.Errorf("no code typed; nothing else changed (run lmice identity setup --user %s again)", user)
			}
			msg, cerr := identityAuthenticatorConfirm(user, line)
			if cerr == nil {
				fmt.Fprintln(out, msg)
				confirmed = true
				break
			}
			fmt.Fprintf(out, "Not taken: %v\n", cerr)
		}
		if !confirmed {
			return "", fmt.Errorf("three codes were not taken; the app is set up but not on: run lmice identity setup --user %s again", user)
		}
		said = append(said, fmt.Sprintf("the authenticator app is on for %s", user))
		fresh = true
	}
	if fresh {
		fmt.Fprintln(out, "\n3/4 Recovery codes: each signs in once if the phone is lost. They are shown only now: keep them in your password manager.")
		codes, err := identityRecoveryCodes(user)
		if err != nil {
			return "", err
		}
		fmt.Fprintln(out, identityTextSecret(codes))
		fmt.Fprint(out, "Press Enter once they are kept. ")
		_, _ = reader.ReadString('\n')
		said = append(said, "new recovery codes")
	} else {
		fmt.Fprintf(out, "\n3/4 Recovery codes: kept from when the app was turned on (lmice identity recovery-codes --user %s makes new ones).\n", user)
	}
	if identityVaultHereFunc() {
		fmt.Fprintln(out, "\n4/4 Vault: binding its secrets to their vault, name and sites (your step: it trusts the sites as they are now).")
		text, err := identityVaultInitFunc()
		if err != nil {
			return "", err
		}
		fmt.Fprintln(out, text)
		said = append(said, fmt.Sprintf("vault: %s", text))
	} else {
		fmt.Fprintln(out, "\n4/4 Vault: none on this device.")
	}
	if len(said) == 0 {
		return fmt.Sprintf("%s's sign-in was set up already: nothing changed", user), nil
	}
	return fmt.Sprintf("Done (%s). Sign in to the lmice GUI with your password and the app's code (Sign in with a password); the Vault page opens then.", strings.Join(said, "; ")), nil
}

func identityText(report IdentityReport) string {
	lines := []string{fmt.Sprintf("Sign-in service: %s", report.Detail)}
	for _, c := range report.Clients {
		off := ""
		if !c.Enabled {
			off = ", off"
		}
		lines = append(lines, fmt.Sprintf("  app %s (%s)%s: %s", c.ID, c.Name, off, strings.Join(c.Callbacks, ", ")))
	}
	for _, u := range report.Users {
		username := u.Username
		if username == "" {
			username = "?"
		}
		aliases := ""
		if len(u.Aliases) > 0 {
			aliases = fmt.Sprintf(", also %s", strings.Join(u.Aliases, ", "))
		}
		admin := ""
		if u.Admin {
			admin = ", admin"
		}
		disabled := ""
		if !u.Enabled {
			disabled = ", disabled"
		}
		last := u.LastSignIn
		if last == "" {
			last = "never"
		}
		lines = append(lines, fmt.Sprintf("  %s <%s%s>%s (%s): authenticator %s%s; last sign-in %s",
			username, u.Email, aliases, admin, u.Name, u.Authenticator, disabled, last))
	}
	return strings.Join(lines, "\n")
}

func identityTextSecret(secret IdentitySecret) string {
	var lines []string
	if secret.Link != "" {
		if len(secret.QR) > 0 {
			lines = append(lines, qr.Text(secret.QR, identityStdoutTerminalFunc()))
		}
		lines = append(lines, fmt.Sprintf("Link:  %s", secret.Link))
		lines = append(lines, fmt.Sprintf("Key:   %s", strings.Join(secret.Values, " ")))
	} else {
		lines = append(lines, fmt.Sprintf("Recovery codes for %s:", secret.Email))
		for _, code := range secret.Values {
			lines = append(lines, fmt.Sprintf("  %s", code))
		}
	}
	lines = append(lines, secret.Next)
	return strings.Join(lines, "\n")
}

func identityFlagValue(args []string, i int, name string) (string, int, error) {
	if i+1 >= len(args) {
		return "", i, cli.UsageError(fmt.Sprintf("%s needs a value", name))
	}
	return args[i+1], i + 1, nil
}

func identityEmitMessage(opts cli.Options, out io.Writer, msg string) error {
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"message": msg})
	}
	_, err := fmt.Fprintln(out, msg)
	return err
}

func identityEmitSecret(opts cli.Options, out io.Writer, secret IdentitySecret) error {
	if opts.JSON {
		return cli.WriteJSON(out, secret)
	}
	_, err := fmt.Fprintln(out, identityTextSecret(secret))
	return err
}

func runIdentity(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 {
		report, err := identityStatus()
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, identityText(report))
		return err
	}
	sub, rest := opts.Rest[0], opts.Rest[1:]
	switch sub {
	case "setup":
		user := ""
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--user" || a == "--email":
				var err error
				user, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--user="):
				user = strings.TrimPrefix(a, "--user=")
			case strings.HasPrefix(a, "--email="):
				user = strings.TrimPrefix(a, "--email=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice identity setup: unexpected argument %q", a))
			}
		}
		if user == "" {
			return cli.UsageError("lmice identity setup needs --user U")
		}
		question := fmt.Sprintf("Set up %s's sign-in here: a new password, the authenticator app and recovery codes where they are not yet, then the vault's binding?", user)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		msg, err := identitySetup(user, out)
		if err != nil {
			return err
		}
		return identityEmitMessage(opts, out, msg)

	case "authenticator":
		if len(rest) == 0 {
			return cli.UsageError("lmice identity authenticator needs on, confirm or off")
		}
		state := rest[0]
		if state != "on" && state != "confirm" && state != "off" {
			return cli.UsageError(fmt.Sprintf("lmice identity authenticator: %q is not on, confirm or off", state))
		}
		user, code := "", ""
		for i := 1; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--user" || a == "--email":
				var err error
				user, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--user="):
				user = strings.TrimPrefix(a, "--user=")
			case strings.HasPrefix(a, "--email="):
				user = strings.TrimPrefix(a, "--email=")
			case a == "--code":
				var err error
				code, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--code="):
				code = strings.TrimPrefix(a, "--code=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice identity authenticator: unexpected argument %q", a))
			}
		}
		if user == "" {
			return cli.UsageError("lmice identity authenticator needs --user U")
		}
		switch state {
		case "on":
			if err := cli.Approve(opts, fmt.Sprintf("Start an authenticator app for %s? Its setup key is shown once.", user)); err != nil {
				return err
			}
			secret, err := identityAuthenticatorOn(user)
			if err != nil {
				return err
			}
			return identityEmitSecret(opts, out, secret)
		case "confirm":
			if code == "" {
				return cli.CommandExit{Code: 2, Msg: "confirm needs --code"}
			}
			if err := cli.Approve(opts, fmt.Sprintf("Make the authenticator app %s's second sign-in factor?", user)); err != nil {
				return err
			}
			msg, err := identityAuthenticatorConfirm(user, code)
			if err != nil {
				return err
			}
			return identityEmitMessage(opts, out, msg)
		default:
			if err := cli.Approve(opts, fmt.Sprintf("Turn the authenticator app off for %s? A password alone signs in again.", user)); err != nil {
				return err
			}
			msg, err := identityAuthenticatorOff(user)
			if err != nil {
				return err
			}
			return identityEmitMessage(opts, out, msg)
		}

	case "email":
		user, newEmail, name := "", "", ""
		hasName := false
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--user" || a == "--email":
				var err error
				user, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--user="):
				user = strings.TrimPrefix(a, "--user=")
			case strings.HasPrefix(a, "--email="):
				user = strings.TrimPrefix(a, "--email=")
			case a == "--new-email":
				var err error
				newEmail, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--new-email="):
				newEmail = strings.TrimPrefix(a, "--new-email=")
			case a == "--name":
				var err error
				name, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
				hasName = true
			case strings.HasPrefix(a, "--name="):
				name = strings.TrimPrefix(a, "--name=")
				hasName = true
			default:
				return cli.UsageError(fmt.Sprintf("lmice identity email: unexpected argument %q", a))
			}
		}
		if user == "" || newEmail == "" {
			return cli.UsageError("lmice identity email needs --user U --new-email EMAIL")
		}
		if err := identityCheckChange(user, "", newEmail, false, true); err != nil {
			return err
		}
		if err := cli.Approve(opts, fmt.Sprintf("Give %s the email %s? The old address keeps signing in too.", user, newEmail)); err != nil {
			return err
		}
		msg, err := identityChangeEmail(user, newEmail, name, hasName)
		if err != nil {
			return err
		}
		return identityEmitMessage(opts, out, msg)

	case "username":
		user, newUsername := "", ""
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--user" || a == "--email":
				var err error
				user, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--user="):
				user = strings.TrimPrefix(a, "--user=")
			case strings.HasPrefix(a, "--email="):
				user = strings.TrimPrefix(a, "--email=")
			case a == "--new":
				var err error
				newUsername, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--new="):
				newUsername = strings.TrimPrefix(a, "--new=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice identity username: unexpected argument %q", a))
			}
		}
		if user == "" || newUsername == "" {
			return cli.UsageError("lmice identity username needs --user U --new USERNAME")
		}
		if err := identityCheckChange(user, newUsername, "", true, false); err != nil {
			return err
		}
		if err := cli.Approve(opts, fmt.Sprintf("Rename %s to %s? From then on the account signs in as %s.", user, newUsername, newUsername)); err != nil {
			return err
		}
		msg, err := identityRename(user, newUsername)
		if err != nil {
			return err
		}
		return identityEmitMessage(opts, out, msg)

	case "password":
		user := ""
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--user" || a == "--email":
				var err error
				user, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--user="):
				user = strings.TrimPrefix(a, "--user=")
			case strings.HasPrefix(a, "--email="):
				user = strings.TrimPrefix(a, "--email=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice identity password: unexpected argument %q", a))
			}
		}
		if user == "" {
			return cli.UsageError("lmice identity password needs --user U")
		}
		if err := cli.Approve(opts, fmt.Sprintf("Give %s a new password? Their sign-ins at the sign-in service end.", user)); err != nil {
			return err
		}
		msg, err := identitySetPassword(user)
		if err != nil {
			return err
		}
		return identityEmitMessage(opts, out, msg)

	case "remember":
		var hours *uint64
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			var raw string
			switch {
			case a == "--hours":
				var err error
				raw, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--hours="):
				raw = strings.TrimPrefix(a, "--hours=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice identity remember: unexpected argument %q", a))
			}
			n, err := strconv.ParseUint(raw, 10, 64)
			if err != nil || n > 720 {
				return cli.UsageError(fmt.Sprintf("invalid value %q for --hours: expected 0..=720", raw))
			}
			hours = &n
		}
		if hours != nil {
			desc := fmt.Sprintf("%d hours", *hours)
			if *hours == 0 {
				desc = "the default 8 hours"
			}
			if err := cli.Approve(opts, fmt.Sprintf("Remember a new sign-in for %s?", desc)); err != nil {
				return err
			}
		}
		msg, err := identityRemember(hours)
		if err != nil {
			return err
		}
		return identityEmitMessage(opts, out, msg)

	case "recovery-codes":
		user := ""
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--user" || a == "--email":
				var err error
				user, i, err = identityFlagValue(rest, i, a)
				if err != nil {
					return err
				}
			case strings.HasPrefix(a, "--user="):
				user = strings.TrimPrefix(a, "--user=")
			case strings.HasPrefix(a, "--email="):
				user = strings.TrimPrefix(a, "--email=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice identity recovery-codes: unexpected argument %q", a))
			}
		}
		if user == "" {
			return cli.UsageError("lmice identity recovery-codes needs --user U")
		}
		if err := cli.Approve(opts, fmt.Sprintf("Make new recovery codes for %s? The unused old ones stop working.", user)); err != nil {
			return err
		}
		secret, err := identityRecoveryCodes(user)
		if err != nil {
			return err
		}
		return identityEmitSecret(opts, out, secret)

	default:
		return cli.UsageError(fmt.Sprintf("lmice identity: unknown subcommand %q (expected setup, authenticator, recovery-codes, email, username, password or remember)", sub))
	}
}
