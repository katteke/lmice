package vault

// RunLinux: `lmice-go vault` on Linux, the line as the Rust lmice's clap
// took it, each moved verb answered as vault.rs's cli_local did.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"linuxmice/lmicego/internal/cli"
)

// linuxTakes are the options of the Linux vault verbs that take a value.
// Note: --stdin takes a value ("json") for `add` and is a boolean flag for `sudo`.
var linuxTakes = map[string]bool{
	"--vault": true, "--site": true, "--field": true, "--url": true,
	"--method": true, "--data": true, "--auth": true, "--user": true,
	"--stdin": true, "--uses": true, "--restart": true, "--key": true,
	"--agents-to": true, "--from": true, "--note": true, "--service": true,
}

// linuxFlags are the Linux vault verbs' options that take none.
var linuxFlags = map[string]bool{"--list": true, "--remove": true, "--add": true}

// Bare is an error said as it is, without lmice-go's "error:" before it,
// as the Rust lmice said its own; its exit code is the one inside.
type Bare struct {
	Err error
	// JSONSaid: the command's JSON is on stdout already, so the error is
	// said on stderr as it is (main.rs's json_emitted).
	JSONSaid bool
}

func (b Bare) Error() string { return b.Err.Error() }
func (b Bare) Unwrap() error { return b.Err }

// BareJSON is a Bare error with -o json, as the Rust lmice's cli.rs
// json_error wrote it: one line, the label by the exit code alone, no
// hint, nothing escaped that JSON lets be.
func BareJSON(code int, message string) string {
	return BareJSONHint(code, message, "")
}

// BareHint is the hint the Rust lmice's main gave a Bare error: only the
// plain "needs approval" is answered with -y.
func BareHint(code int, message string) string {
	if code == 3 && message == cli.ErrNeedsApproval.Error() {
		return "add -y to do it, or run it in a terminal to be asked"
	}
	return ""
}

// BareJSONHint is BareJSON with a hint ("" is null).
func BareJSONHint(code int, message, hint string) string {
	var h any
	if hint != "" {
		h = hint
	}
	label := map[int]string{2: "usage", 3: "needs-approval", 4: "found"}[code]
	if label == "" {
		label = "failed"
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{"error": map[string]any{"code": label, "exit": code, "message": message, "hint": h}})
	return strings.TrimSuffix(b.String(), "\n")
}

// RunLinux is `lmice-go vault` on Linux. in is stdin: the GUI's opened key
// comes first on it.
func RunLinux(opts cli.Options, in io.Reader, out io.Writer) error {
	verb := ""
	var plain []string
	values := map[string]string{}
	flags := map[string]bool{}
	// vault run's --env, each one, and its command: every word after --.
	var env, command, domains []string
	for i := 0; i < len(opts.Rest); i++ {
		w := opts.Rest[i]
		key, value, inline := strings.Cut(w, "=")
		switch {
		case w == "--":
			command = opts.Rest[i+1:]
			i = len(opts.Rest)
		case w == "--domain":
			// add's sites, each one.
			if i+1 >= len(opts.Rest) {
				return cli.UsageError(w + " needs a value")
			}
			domains = append(domains, opts.Rest[i+1])
			i++
		case inline && key == "--domain":
			domains = append(domains, value)
		case w == "--env":
			if i+1 >= len(opts.Rest) {
				return cli.UsageError(w + " needs a value")
			}
			env = append(env, opts.Rest[i+1])
			i++
		case inline && key == "--env":
			env = append(env, value)
		case w == "--stdin" && verb == "sudo":
			flags[w] = true
		case linuxTakes[w]:
			if i+1 >= len(opts.Rest) {
				return cli.UsageError(w + " needs a value")
			}
			values[w] = opts.Rest[i+1]
			i++
		case inline && linuxTakes[key]:
			values[key] = value
		case linuxFlags[w]:
			flags[w] = true
		case w == "-ojson" || w == "-o=json":
			opts.JSON = true
		case !strings.HasPrefix(w, "-") && verb == "":
			verb = w
		case !strings.HasPrefix(w, "-") || w == "-":
			// answer's code and import's stdin file are "-".
			plain = append(plain, w)
		default:
			return cli.UsageError(fmt.Sprintf("lmice vault does not take %q (lmice vault --help)", w))
		}
	}
	if !slices.Contains(linuxMoved, verb) {
		return cli.UsageError(fmt.Sprintf("lmice vault has no %q (lmice vault --help)", verb))
	}
	// Reject verb-specific options on verbs that do not accept them.
	if _, ok := values["--note"]; ok && verb != "add" {
		return cli.UsageError(fmt.Sprintf("lmice vault %s does not take --note (lmice vault --help)", verb))
	}
	if _, ok := values["--agents-to"]; ok && verb != "protect" {
		return cli.UsageError(fmt.Sprintf("lmice vault %s does not take --agents-to (lmice vault --help)", verb))
	}
	if _, ok := values["--from"]; ok && verb != "add" && verb != "import" {
		return cli.UsageError(fmt.Sprintf("lmice vault %s does not take --from (lmice vault --help)", verb))
	}
	if _, ok := values["--service"]; ok && verb != "rotate-client" {
		return cli.UsageError(fmt.Sprintf("lmice vault %s does not take --service (lmice vault --help)", verb))
	}
	logged := verb == "fill" || verb == "run" || verb == "http"
	if logged && opts.DryRun {
		// The Rust lmice's -n for a command that runs something (app's
		// dry run): what it would run, nothing run, nothing recorded.
		return dryRun(opts, out)
	}
	// On a device without a vault, list, http, requests, code, sudo (without
	// --stdin) and read-only agents ask the fleet's vault device.
	if remote := RemoteDevice(); remote != "" && shouldForward(verb, plain, flags) {
		return forwardLinux(remote, opts, verb, plain, command, values, out)
	}
	want := func(n int, form string) error {
		if len(plain) != n {
			return cli.UsageError("lmice vault " + form)
		}
		return nil
	}
	switch verb {
	case "", "list":
		if err := want(0, "[--vault VAULT]"); err != nil {
			return err
		}
		r := vaultList(values["--vault"])
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err := fmt.Fprintln(out, vaultTextLinux(r))
		return err
	case "requests":
		if err := want(0, "requests"); err != nil {
			return err
		}
		r := RequestsReport{SchemaVersion: "linuxmice.vault-requests.v1", Requests: loadRequests()}
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		text := "no requests waiting for the owner"
		if len(r.Requests) > 0 {
			lines := make([]string, len(r.Requests))
			for i, q := range r.Requests {
				lines[i] = requestLine(q)
			}
			text = strings.Join(lines, "\n")
		}
		_, err := fmt.Fprintln(out, text)
		return err
	case "open":
		if err := want(1, "open VAULT"); err != nil {
			return err
		}
		takeOpened(in)
		defer closeOpened()
		u := &use{opts: opts, in: bufio.NewReader(in)}
		if err := u.openLinux(plain[0], out); err != nil {
			return Bare{Err: err}
		}
		return nil
	}
	if slices.Contains(linuxChanging, verb) || verb == "find" {
		return runChange(opts, verb, plain, values, flags, domains, command, in, out)
	}
	if verb == "run" {
		if len(env) == 0 || len(plain) != 0 {
			return cli.UsageError("lmice vault run --env VAR=VAULT/NAME[:field]... -- COMMAND")
		}
	} else if verb == "http" {
		if err := want(2, "http VAULT/NAME URL"); err != nil {
			return err
		}
	} else if err := want(1, verb+" VAULT/NAME"); err != nil {
		return err
	}
	// The GUI's opened key comes first on stdin; every key opened here is
	// wiped when the command ends. The rest of stdin is vault run's
	// command's.
	takeOpened(in)
	defer closeOpened()
	u := &use{opts: opts, in: bufio.NewReader(in)}
	var err error
	switch verb {
	case "code":
		err = u.code(plain[0], out)
	case "show":
		err = u.show(plain[0], out)
	case "reveal":
		site, given := values["--site"]
		err = u.reveal(plain[0], site, given, out)
	case "http":
		method, auth := values["--method"], values["--auth"]
		if method == "" {
			method = "GET"
		}
		if auth == "" {
			auth = "bearer"
		}
		var data *string
		if d, given := values["--data"]; given {
			data = &d
		}
		err = u.http(plain[0], plain[1], method, data, auth, out, os.Stderr)
	case "run":
		err = u.run(env, command, in, out, os.Stderr)
	case "fill":
		err = u.fill(plain[0], values["--field"], values["--url"], flags["--list"], out)
	}
	recordRun(verb, logged, u, err)
	if err != nil {
		return Bare{Err: err}
	}
	return nil
}

// runChange runs a changing verb (changelinux.go) and records it as
// security/audit.rs's record_run did: when approved, or run with -y.
func runChange(opts cli.Options, verb string, plain []string, values map[string]string, flags map[string]bool, domains, command []string, in io.Reader, out io.Writer) error {
	takeOpened(in)
	defer closeOpened()
	u := &use{opts: opts, in: bufio.NewReader(in)}
	err := u.change(verb, plain, values, flags, domains, command, out)
	var usage cli.UsageError
	switch {
	case errors.As(err, &usage):
		// The Rust lmice's clap said these before anything ran.
		return err
	case errors.Is(err, cli.ErrPlanned):
		if opts.JSON && u.plan != nil {
			if err := planJSON(out, u.plan); err != nil {
				return err
			}
		}
		return cli.ErrPlanned
	}
	recordRun(verb, false, u, err)
	if err != nil {
		return Bare{Err: err, JSONSaid: u.jsonSaid}
	}
	return nil
}

// code is `lmice vault code VAULT/NAME`: the current one-time code (good
// for about 30 seconds, so it may be shown).
func (u *use) code(spec string, out io.Writer) error {
	v, name, _, err := linuxSpec(spec)
	if err != nil {
		return err
	}
	mustAsk, err := linuxCheck(v, name, "code")
	if err != nil {
		return err
	}
	if err := u.approve(v+"/"+name, "a one-time code", false, true, mustAsk); err != nil {
		return err
	}
	code, err := linuxValue(v, name, "code")
	if err != nil {
		return err
	}
	if err := recordGiven("code", v, name, "code"); err != nil {
		return err
	}
	if u.opts.JSON {
		// The Rust lmice's message, in its order.
		return cli.WriteJSON(out, struct {
			SchemaVersion string `json:"schema_version"`
			Detail        string `json:"detail"`
		}{"linuxmice.message.v1", code})
	}
	return printValue(out, code, true)
}

// show is `lmice vault show VAULT/NAME[:field]`: only to a person's
// terminal.
func (u *use) show(spec string, out io.Writer) error {
	if !stdoutTerminal() || whoAsks() != askPerson {
		return errors.New("show prints only to a person's terminal; agents use `lmice vault run` (the value stays out of their output)")
	}
	v, name, which, err := linuxSpec(spec)
	if err != nil {
		return err
	}
	value, err := linuxValue(v, name, which)
	if err != nil {
		return err
	}
	if err := recordGiven("show", v, name, which); err != nil {
		return err
	}
	return printValue(out, value, true)
}

// reveal is `lmice vault reveal VAULT/NAME[:field] [--site HOST]`: the
// value for the GUI's copy button and LinuxMice Passwords, never for an
// agent; with --site only for one of the secret's own sites.
func (u *use) reveal(spec, site string, given bool, out io.Writer) error {
	if whoAsks() != askGUI {
		return errors.New("reveal answers only the GUI's copy button")
	}
	v, name, which, err := linuxSpec(spec)
	if err != nil {
		return err
	}
	field := which
	if given {
		sites, err := sitesOf(v, name)
		if err != nil {
			return err
		}
		if !siteListed(site, sites) {
			listed := "no site"
			if len(sites) > 0 {
				listed = strings.Join(sites, ", ")
			}
			return fmt.Errorf("%s/%s is for %s, not %s; nothing was given (open one of its sites, or copy it on the GUI's Vault page)", v, name, listed, site)
		}
		field = which + " for " + strings.ToLower(site)
	}
	value, err := linuxValue(v, name, which)
	if err != nil {
		return err
	}
	if err := recordGiven("reveal", v, name, field); err != nil {
		return err
	}
	return printValue(out, value, false)
}

// fill is `lmice vault fill`, an agent desktop's: with --list a vault's
// logins and their sites, never a value; else a login's user, password or
// one-time code for the page open, only on the login's own sites.
func (u *use) fill(name, field, url string, list bool, out io.Writer) error {
	c, err := ReadConfig()
	if err != nil {
		return errors.New("the vault is not set up on this device: lmice vault init: No such file or directory (os error 2)")
	}
	// An agent desktop's business profile has always used the
	// organisation's vault when no vault of that name exists.
	alias := func(v string) string {
		if v == "business" && !slices.Contains(c.Vaults, "business") {
			return Org()
		}
		return v
	}
	if list {
		only := alias(name)
		entries := []map[string]any{}
		for _, e := range vaultList(only).Entries {
			if e.Vault == only {
				domains := e.Domains
				if domains == nil {
					domains = []string{}
				}
				entries = append(entries, map[string]any{"name": e.Name, "user": e.User, "domains": domains})
			}
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(map[string]any{"schema_version": "linuxmice.vault.logins.v1", "vault": only, "entries": entries}); err != nil {
			return err
		}
		_, err := out.Write(b.Bytes())
		return err
	}
	v, login, ok := strings.Cut(name, "/")
	if !ok {
		return cli.UsageError("fill names the login: VAULT/NAME")
	}
	if field == "" || url == "" {
		return cli.UsageError("fill needs --field user|password|code and --url URL")
	}
	value, err := u.fillValue(alias(v), login, field, url)
	if err != nil {
		return err
	}
	return printValue(out, value, false)
}

// fillValue is vault.rs's fill_value: the value of which for VAULT/NAME,
// only when the browser is on one of its sites; recorded.
func (u *use) fillValue(v, name, which, url string) (string, error) {
	v, name, _, err := linuxSpec(v + "/" + name)
	if err != nil {
		return "", err
	}
	if which != "user" && which != "password" && which != "code" {
		return "", errors.New("fill types the user, the password or the one-time code")
	}
	host := urlHost(url)
	if host == "" {
		return "", errors.New("the browser is not on a web page (http or https)")
	}
	// Check permission before decrypting sites so disallowed secrets never leak
	// their encrypted site list.
	mustAsk, err := linuxCheck(v, name, "fill")
	if err != nil {
		return "", err
	}
	sites, err := sitesOf(v, name)
	if err != nil {
		return "", err
	}
	if len(sites) == 0 {
		return "", fmt.Errorf("%s/%s has no sites, so it is never filled; add its sites on the GUI's Vault page", v, name)
	}
	if !siteMatches(host, sites) {
		return "", fmt.Errorf("%s/%s belongs to %s, not %s; nothing was typed", v, name, strings.Join(sites, ", "), host)
	}
	secret := v + "/" + name
	if err := u.approve(secret, fmt.Sprintf("fill the %s on %s", which, host), false, false, mustAsk); err != nil {
		return "", err
	}
	value, err := linuxValue(v, name, which)
	if err != nil {
		return "", err
	}
	recordChange("vault.fill", fmt.Sprintf("desktop fill %s %s", secret, which), fmt.Sprintf("Claude filled the %s of %s on %s", which, secret, host))
	return value, nil
}
