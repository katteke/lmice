package main

// lmice keys (lmice keys protect): the person's own SSH private keys in
// ~/.ssh. Listing is read-only: name, type, public fingerprint, whether a
// passphrase is needed, and the Host blocks of ~/.ssh/config that name the
// key. protect gives the unprotected keys one generated passphrase, in
// place (internal/sshkeys), and adds them to the running ssh-agent.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/sshkeys"
	"linuxmice/lmicego/internal/vault"
)

// keysScreen and keysReveal are the vault's own: the terminal a generated
// passphrase is shown on, and the window that shows it once. Variables: a
// test is the person.
var (
	keysScreen = vault.PassphraseScreen
	keysReveal = vault.ShowPassphrase
	// keysDialAgent is the ssh-agent the keys are added to; a test uses its own.
	keysDialAgent = sshkeys.DialAgent
)

// keysMinWords and keysMaxWords are the vault's range for --words.
const (
	keysMinWords = 6
	keysMaxWords = 32
)

// cmdKeys is `lmice keys` in the command table (main.go): its help and how it runs.
var cmdKeys = Command{
	Name:    "keys",
	About:   "the private SSH keys in your ~/.ssh: each file's type, its public fingerprint (SHA256), whether it has a passphrase, and the ~/.ssh/config Host blocks that name it; protect gives the keys without one a generated passphrase, written into each file in place, and adds them to the running ssh-agent. Nothing of a key itself is printed. Exit 4 when a key has no passphrase",
	Details: "A passphrase is generated (8 words of the EFF large wordlist, about 103 bits) and shown once in a window of its own, to be stored in your password manager; it is then typed back once to prove it is stored, and a mismatch changes nothing. Each key is marshalled with it in memory, written to a new file beside the old one with the same permissions, read back with the passphrase and compared with its public key, and only then renamed over the original; lmice keeps no plain copy. An agent's shell refuses protect, even with -n. Keys with a passphrase already are skipped. The ssh-agent is the OpenSSH agent on Windows (its named pipe) and SSH_AUTH_SOCK elsewhere; without one, the keys are protected and ssh-add loads each later.",
	Example: "lmice keys; lmice keys -o json; lmice keys load; lmice keys protect --all -n; lmice keys protect --all --generate -y; lmice keys protect id_ed25519 --generate --words 10 -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -o json; load [KEY...] (the passphrase typed once, not shown; every protected key, or the ones named); protect [KEY...] (a name in ~/.ssh, or a path) or --all (every key without a passphrase), --generate (the passphrase is made and shown once; required to change anything), --words N (6 to 32, default 8), -n, -y\n",
	run:     runKeys,
	// the keys of the machine it runs on, never another's
	ownMachine: true,
	Systems:    []string{"windows"},
}

// runKeys is `lmice keys [protect ...]`.
func runKeys(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice keys reads the keys of the PC it runs on: run it there, without -d or --fleet")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("the home folder is not known: %v", err)
	}
	dir := filepath.Join(home, ".ssh")
	switch {
	case len(opts.Rest) == 0:
		return keysList(opts, out, dir, home)
	case opts.Rest[0] == "protect":
		return keysProtect(opts, out, dir, home, opts.Rest[1:])
	case opts.Rest[0] == "load":
		return keysLoad(opts, out, dir, home, opts.Rest[1:])
	}
	return cli.UsageError("lmice keys lists the private keys in ~/.ssh; lmice keys protect [KEY...] --generate (or --all) [-n|-y] gives the keys without a passphrase one; lmice keys load [KEY...] adds the protected keys to the ssh-agent with their passphrase, typed once")
}

// keysList answers `lmice keys`.
func keysList(opts cli.Options, out io.Writer, dir, home string) error {
	keys, err := sshkeys.Find(dir, home)
	if err != nil {
		return err
	}
	if keys == nil {
		keys = []sshkeys.Key{}
	}
	unprotected := 0
	for _, k := range keys {
		if !k.Protected && k.Error == "" {
			unprotected++
		}
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, map[string]any{"schema_version": "linuxmice.keys.v1", "folder": dir, "keys": keys, "without_passphrase": unprotected}); err != nil {
			return err
		}
	} else if len(keys) == 0 {
		fmt.Fprintf(out, "No private keys in %s.\n", dir)
	} else {
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tTYPE\tPASSPHRASE\tFINGERPRINT\tHOSTS")
		for _, k := range keys {
			kind, pass := k.Type, "yes"
			if !k.Protected {
				pass = "NO"
			}
			if k.Error != "" {
				kind, pass = "unreadable", "?"
			}
			hosts := strings.Join(k.Hosts, ", ")
			if hosts == "" {
				hosts = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", k.Name, kind, pass, dash(k.Fingerprint), hosts)
		}
		tw.Flush()
		if unprotected > 0 {
			fmt.Fprintf(out, "\n%d key(s) without a passphrase. Plan: lmice keys protect --all -n\n", unprotected)
		}
	}
	if unprotected > 0 {
		return cli.Answered{Err: cli.ErrFound}
	}
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// keysProtect answers `lmice keys protect ...`.
func keysProtect(opts cli.Options, out io.Writer, dir, home string, args []string) error {
	if who := cli.AgentShell(); who != "" {
		return fmt.Errorf("lmice keys protect is the owner's, at a terminal: a passphrase is shown only where a person looks, never in %s's shell", who)
	}
	var names []string
	all, generate := false, false
	words := vault.PassphraseDefaultWords
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--all":
			all = true
		case a == "--generate":
			generate = true
		case a == "--words" || strings.HasPrefix(a, "--words="):
			v, ok := strings.CutPrefix(a, "--words=")
			if !ok {
				if i+1 >= len(args) {
					return cli.UsageError("--words needs a number")
				}
				i++
				v = args[i]
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < keysMinWords || n > keysMaxWords {
				return cli.UsageError(fmt.Sprintf("--words is %d to %d", keysMinWords, keysMaxWords))
			}
			words = n
		case strings.HasPrefix(a, "-"):
			return cli.UsageError(fmt.Sprintf("lmice keys protect has no option %s", a))
		default:
			names = append(names, a)
		}
	}
	if all && len(names) > 0 {
		return cli.UsageError("name the keys, or --all: not both")
	}
	if !all && len(names) == 0 {
		return cli.UsageError("name the keys to protect (lmice keys protect NAME --generate), or --all")
	}
	if !generate && !opts.DryRun {
		return cli.UsageError("lmice keys protect makes its passphrase with --generate; add it (or -n to see the plan)")
	}

	found, err := sshkeys.Find(dir, home)
	if err != nil {
		return err
	}
	chosen, skipped, err := chooseKeys(found, dir, names, all)
	if err != nil {
		return err
	}
	if skipped == nil {
		skipped = []string{}
	}
	answer := keysProtectAnswer{Schema: "linuxmice.keys.protect.v1", Skipped: skipped, Keys: []keysProtectResult{}}
	if len(chosen) == 0 {
		answer.Detail = "nothing to protect: every key chosen has a passphrase already"
		return keysProtectDone(opts, out, answer)
	}
	list := make([]string, 0, len(chosen))
	for _, k := range chosen {
		list = append(list, k.Name)
	}
	question := fmt.Sprintf("Protect %d key(s) (%s) with one generated passphrase (%s): each file is rewritten with it in place, no plain copy is kept, and each key is added to the ssh-agent when one runs?",
		len(chosen), strings.Join(list, ", "), vault.PassphraseStrength(words))
	if !opts.JSON {
		for _, k := range chosen {
			fmt.Fprintf(out, "would protect: %s (%s)\n", k.Name, dash(k.Fingerprint))
		}
		for _, s := range skipped {
			fmt.Fprintf(out, "skipped: %s\n", s)
		}
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}

	screen, typeBack, ok := keysScreen()
	if !ok {
		return fmt.Errorf("--generate shows the new passphrase once, and %s; nothing was changed", vault.PassphraseNoScreen)
	}
	phrase, err := vault.NewPassphrase(words)
	if err != nil {
		return err
	}
	defer vault.Wipe(phrase)
	text := fmt.Appendf(nil, "\nThe new passphrase for %d key(s) (%s):\n\n    %s\n\nSave it in your password manager now. It is shown this once and lmice keeps no copy.%s\n",
		len(chosen), vault.PassphraseStrength(words), phrase, vault.PassphraseKeepassHint())
	err = keysReveal(screen, text)
	vault.Wipe(text)
	if err != nil {
		return fmt.Errorf("the passphrase was not shown to the end: %v; nothing was changed", err)
	}
	if err := keysTypeBack(screen, typeBack, phrase); err != nil {
		return err
	}

	var protected []keysAgentKey
	var failures []string
	for _, k := range chosen {
		res := keysProtectResult{Name: k.Name, Path: k.Path}
		raw, comment, err := sshkeys.Protect(k.Path, phrase)
		if err != nil {
			res.Error = err.Error()
			failures = append(failures, k.Name+": "+err.Error())
		} else {
			res.Protected = true
			protected = append(protected, keysAgentKey{raw: raw, comment: comment, index: len(answer.Keys)})
		}
		answer.Keys = append(answer.Keys, res)
	}
	var doneText string
	for _, p := range protected {
		doneText += " " + answer.Keys[p.index].Name
	}
	var failure error
	if len(failures) > 0 {
		failure = errors.New(strings.Join(failures, "; "))
	}
	if len(protected) > 0 {
		defer func() {
			changes.RecordApproved("keys.protect", "Protected with a generated passphrase, in place:"+doneText, failure)
		}()
	}
	answer.Agent = addKeysToAgent(protected, &answer)
	vault.Wipe(phrase)
	return keysProtectDone(opts, out, answer)
}

// keysAgentKey is a key protected in this run, and its plain form for the agent.
type keysAgentKey struct {
	raw     any
	comment string
	index   int
}

// keysTypeBack has the person type the passphrase back (not shown), up to
// three tries; a mismatch in all three changes nothing.
func keysTypeBack(screen io.Writer, typeBack func() (string, error), phrase []byte) error {
	for try := 1; try <= 3; try++ {
		fmt.Fprint(screen, "Type it back from your password manager, to prove it is stored (not shown): ")
		typed, err := typeBack()
		fmt.Fprintln(screen)
		if err != nil {
			return err
		}
		if vault.SamePassphrase(typed, phrase) {
			return nil
		}
		fmt.Fprintln(screen, "That is not it.")
	}
	return errors.New("the passphrase was typed back wrong three times; nothing was changed: run this again")
}

// addKeysToAgent adds each protected key to the running ssh-agent and says
// what happened; without an agent, the command to load a key by hand.
func addKeysToAgent(protected []keysAgentKey, answer *keysProtectAnswer) string {
	if len(protected) == 0 {
		return ""
	}
	for _, p := range protected {
		res := &answer.Keys[p.index]
		if err := keysAddOne(p.raw, p.comment); err != nil {
			if errors.Is(err, sshkeys.ErrNoAgent) {
				return keysNoAgent
			}
			res.Error = joinNote(res.Error, "not added to the ssh-agent: "+err.Error()+"; lmice keys load adds it")
			continue
		}
		res.InAgent = true
	}
	return ""
}

// keysNoAgent is what is said when no ssh-agent runs.
const keysNoAgent = "no ssh-agent runs here, so no key is loaded. Windows: as administrator, run Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent, then lmice keys load (the keys are protected either way)"

// keysAgentWait is how long one try of one key's add may take, and
// keysAgentTries how often it is tried. Windows' ssh-agent now and then
// leaves a request unanswered (14-12: 1 of 10 adds on fresh connections,
// the next one answered in 20 ms), so a try that hangs is left behind
// (closing it would wait for the answer too) and the key is sent again on
// a connection of its own.
var (
	keysAgentWait  = 5 * time.Second
	keysAgentTries = 3
)

// keysAddOne adds one plain key to the ssh-agent.
func keysAddOne(raw any, comment string) error {
	var last error
	for try := 0; try < keysAgentTries; try++ {
		conn, err := keysDialAgent()
		if err != nil {
			return sshkeys.ErrNoAgent
		}
		done := make(chan error, 1)
		go func() { done <- sshkeys.AddToAgent(sshkeys.AgentClient(conn), raw, comment) }()
		select {
		case err := <-done:
			conn.Close()
			if err == nil {
				return nil
			}
			last = err
		case <-time.After(keysAgentWait):
			go conn.Close()
			last = fmt.Errorf("the ssh-agent did not answer within %s", keysAgentWait)
		}
	}
	return fmt.Errorf("%v (%d tries)", last, keysAgentTries)
}

// keysLoad answers `lmice keys load [KEY...]`: the protected keys (all, or
// the ones named) are opened with the passphrase typed once, not shown,
// and added to the ssh-agent; a key it does not open is said and skipped.
func keysLoad(opts cli.Options, out io.Writer, dir, home string, args []string) error {
	if who := cli.AgentShell(); who != "" {
		return fmt.Errorf("lmice keys load is the owner's, at a terminal: the passphrase is typed by a person, never in %s's shell", who)
	}
	found, err := sshkeys.Find(dir, home)
	if err != nil {
		return err
	}
	var chosen []sshkeys.Key
	for _, k := range found {
		if !k.Protected || k.Error != "" {
			continue
		}
		if len(args) == 0 || slices.Contains(args, k.Name) {
			chosen = append(chosen, k)
		}
	}
	for _, a := range args {
		if !slices.ContainsFunc(chosen, func(k sshkeys.Key) bool { return k.Name == a }) {
			return cli.UsageError(fmt.Sprintf("%s is not a key with a passphrase in %s", a, dir))
		}
	}
	if len(chosen) == 0 {
		fmt.Fprintln(out, "no key with a passphrase to load")
		return nil
	}
	screen, typeBack, ok := keysScreen()
	if !ok {
		return fmt.Errorf("the passphrase is typed at a terminal, and %s; nothing was loaded", vault.PassphraseNoScreen)
	}
	for try := 1; try <= 3; try++ {
		fmt.Fprintf(screen, "The passphrase of %d key(s), from your password manager (not shown), then Enter: ", len(chosen))
		typed, err := typeBack()
		fmt.Fprintln(screen)
		if err != nil {
			return err
		}
		phrase := []byte(strings.TrimSpace(typed))
		loaded, failed := 0, 0
		var lines []string
		for _, k := range chosen {
			raw, err := sshkeys.Open(k.Path, phrase)
			if errors.Is(err, sshkeys.ErrWrongPassphrase) {
				lines = append(lines, "not loaded: "+k.Name+" (it does not open with this passphrase)")
				failed++
				continue
			}
			if err == nil {
				err = keysAddOne(raw, k.Name)
			}
			if errors.Is(err, sshkeys.ErrNoAgent) {
				vault.Wipe(phrase)
				return errors.New(keysNoAgent)
			}
			if err != nil {
				lines = append(lines, "not loaded: "+k.Name+" ("+err.Error()+")")
				failed++
				continue
			}
			// said on the screen as it goes in, so not again at the end
			fmt.Fprintf(screen, "loaded: %s\n", k.Name)
			loaded++
		}
		vault.Wipe(phrase)
		if loaded == 0 && try < 3 {
			fmt.Fprintln(screen, "No key opens with that passphrase.")
			continue
		}
		for _, l := range lines {
			fmt.Fprintln(out, l)
		}
		fmt.Fprintf(out, "%d key(s) in the ssh-agent; it keeps them until they are removed (ssh-add -D)\n", loaded)
		if failed > 0 {
			return cli.ErrFound
		}
		return nil
	}
	return errors.New("no key opened with the passphrase three times; nothing was loaded")
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// chooseKeys is the keys the names (or --all) pick, and what is skipped
// with the reason. A name not in the folder is a usage error.
func chooseKeys(found []sshkeys.Key, dir string, names []string, all bool) (chosen []sshkeys.Key, skipped []string, err error) {
	if all {
		for _, k := range found {
			switch {
			case k.Error != "":
				skipped = append(skipped, k.Name+" (not read: "+k.Error+")")
			case k.Protected:
				skipped = append(skipped, k.Name+" (has a passphrase already)")
			default:
				chosen = append(chosen, k)
			}
		}
		return chosen, skipped, nil
	}
	for _, name := range names {
		path := name
		if !strings.ContainsAny(name, `/\`) {
			path = filepath.Join(dir, name)
		}
		path = filepath.Clean(path)
		var hit *sshkeys.Key
		for i := range found {
			if found[i].Path == path {
				hit = &found[i]
			}
		}
		if hit == nil {
			return nil, nil, cli.UsageError(fmt.Sprintf("no private key %s in %s (lmice keys lists them)", name, dir))
		}
		switch {
		case hit.Error != "":
			return nil, nil, fmt.Errorf("%s is not read: %s", hit.Name, hit.Error)
		case hit.Protected:
			skipped = append(skipped, hit.Name+" (has a passphrase already)")
		default:
			chosen = append(chosen, *hit)
		}
	}
	return chosen, skipped, nil
}

// keysProtectResult is one key's outcome.
type keysProtectResult struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Protected bool   `json:"protected"`
	InAgent   bool   `json:"in_agent"`
	Error     string `json:"error,omitempty"`
}

// keysProtectAnswer is what lmice keys protect reports.
type keysProtectAnswer struct {
	Schema  string              `json:"schema_version"`
	Keys    []keysProtectResult `json:"keys"`
	Skipped []string            `json:"skipped"`
	Agent   string              `json:"agent,omitempty"`
	Detail  string              `json:"detail,omitempty"`
}

// keysProtectDone prints the outcome and exits 0 when every chosen key
// was protected, else 1 (the answer says which).
func keysProtectDone(opts cli.Options, out io.Writer, a keysProtectAnswer) error {
	if opts.JSON {
		if err := cli.WriteJSON(out, a); err != nil {
			return err
		}
	} else {
		if a.Detail != "" {
			fmt.Fprintln(out, a.Detail)
		}
		for _, k := range a.Keys {
			if k.Protected {
				fmt.Fprintf(out, "%s: protected yes, in ssh-agent %s\n", k.Name, keysYesNo(k.InAgent))
			} else {
				fmt.Fprintf(out, "%s: protected NO: %s\n", k.Name, k.Error)
			}
		}
		if a.Agent != "" {
			fmt.Fprintln(out, a.Agent)
		}
		fmt.Fprintln(out, "The passphrase is kept only in your password manager: ssh asks for it when the agent does not hold a key.")
	}
	for _, k := range a.Keys {
		if !k.Protected {
			return errors.New("some keys were not protected: see the answer above")
		}
	}
	return nil
}

func keysYesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
