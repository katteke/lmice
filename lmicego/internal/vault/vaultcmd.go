package vault

// `lmice vault` on lmice.exe: its command line (vault.go does the work).

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"slices"
	"strconv"
	"strings"
)

const vaultHelp = `lmice vault: this PC's own secrets, used without being seen (the same files as the Linux vault; encrypted with the age program: winget install FiloSottile.age)

  lmice vault [--vault VAULT] [-o json]     every secret's name and plain part, never a value
  lmice vault init -n | -y                  a key per vault (personal, the organisation's, work) and vault.toml; keeps what exists
  lmice vault add VAULT/NAME [--user U] [--domain SITE]... [--uses LIST] -y
                                            the password from a hidden prompt, or stdin's first line
      --stdin json                          {"password", "totp", "note"} from stdin
      --from-credential TARGET              from a generic credential of Windows Credential Manager (left there)
  lmice vault remove VAULT/NAME -y          moved to the vault's .removed/, nothing deleted
  lmice vault show VAULT/NAME[:field]       a value, only to a person's terminal (fields: password, user, totp, note)
  lmice vault copy VAULT/NAME[:field]       the value on the clipboard, never on the screen, for a person at a terminal only;
                                            cleared after 30 seconds if the clipboard still holds it (Ctrl+C clears it now).
                                            Windows: kept out of clipboard history (Win+V) and the cloud clipboard; elsewhere
                                            pbcopy, wl-copy or xclip, refused without one. macOS: pbcopy cannot mark it
                                            concealed, so Universal Clipboard may send it to your other Apple devices;
                                            Linux: KDE's Klipper is not told it is a password and may keep it in its history
  lmice vault run --env VAR=VAULT/NAME[:field]... -- COMMAND
                                            COMMAND gets the secrets in its environment; its output comes back without them
  lmice vault http VAULT/NAME URL [--method M] [--data D] [--auth bearer|basic|header:NAME|query:NAME]
                                            lmice sends the request to one of the secret's own sites (https); the answer comes back without it
  lmice vault code VAULT/NAME               the current one-time code
  lmice vault uses VAULT/NAME LIST|default  how agents may use it: http, code, run (comma-separated), none, or default (by kind);
                                            run lets the agent see the value (it picks the command): give it only where that is fine
  lmice vault agents [VAULT use|ask|never]  whether agents may use a vault
  lmice vault ask VAULT/NAME on|off         ask before each use, or not (the default)
  lmice vault protect VAULT [--agents-to VAULT] [--generate] -n | -y
                                            keep the vault's key only encrypted with a passphrase: what agents use moves to
                                            the agents' vault first, every secret is encrypted again to a new key, the old
                                            key kept encrypted; then each use asks for the passphrase (age asks, on this terminal).
                                            age asks three times (the new passphrase twice, once more to check)
      --generate                            lmice makes the passphrase (8 words, about 103 bits), shows it once to store in
                                            your password manager and asks it typed back once; age then takes it without
                                            asking (age-plugin-batchpass, in age's own environment): one prompt
  lmice vault rekey VAULT --pq [--generate] -n | -y
                                            a new post-quantum key (age1pq1..., ML-KEM-768 + X25519; age 1.3 or later) for a
                                            vault with an X25519 one: every secret decrypted to memory and encrypted again to
                                            it, the folder swapped in whole, the old folder and key kept as .bak-DATE until
                                            you check, VAULT.pub replaced last, one secret opened with the new key at the end.
                                            A protected vault: at your terminal only, age asks four times (the current
                                            passphrase once, the new one twice, once more to check); with --generate two
                                            prompts (the current passphrase, the new one typed back). The agents' plain vault
                                            needs none. An X25519 vault copied off the PC could be opened by a quantum computer
                                            later without the passphrase, so lmice setup save copies only post-quantum vaults
  lmice vault rekey VAULT VAULT... --pq [--generate] -n | -y
  lmice vault rekey --all --pq [--generate] -n | -y
                                            several vaults in one run, one after the other, each whole or not at all (a failure
                                            leaves the ones before it done and says what to type). age asks each sealed vault's
                                            current passphrase once, all before anything changes; with --generate lmice then
                                            makes ONE new passphrase, shows it once, asks it typed back once and seals every
                                            new key with it, and a plain vault named is sealed with it too (as protect would:
                                            agents can no longer open it). The agents' vault stays plain (--all keeps it so;
                                            named with --generate it is refused); a vault already post-quantum and sealed is
                                            left as it is
  lmice vault passphrase [--words N] [--into VAULT/NAME -y]
                                            a diceware passphrase from the EFF large wordlist (built in), each word picked with
                                            crypto/rand: 8 words by default (about 103 bits; each word about 12.9; 6 to 32).
                                            Shown only to a person at a terminal, never in an agent's shell, a pipe or -o json:
                                            on Windows in a window of its own, elsewhere here; cleared after Enter; --into stores it as that secret's password without showing it (never a
                                            vault's own passphrase in that vault: it would be locked inside what it opens)
  lmice vault fix-pub VAULT -n | -y         write a protected vault's public half (VAULT.pub) again from its sealed key, when
                                            opening it said VAULT.pub belongs to another key: the wrong one kept aside, each
                                            secret encrypted to that other key named
  lmice vault serve --socket PATH -y        the vault broker, until Ctrl+C: agents in an account of their own use your
                                            secrets through it (code and http answered here, run's values handed over for
                                            a secret given run), each caller counted as an agent; PATH in a folder only
                                            you and the agents' account reach (checked: a folder others reach is refused;
                                            a missing one is made, closed to all but you and SYSTEM)
      --sign VAULT/NAME                     also open that release key once (a protected vault asks its passphrase here)
                                            and keep it in the broker's memory until it stops: agents sign a release
                                            (lmice tools publish) through the broker without holding the key; each
                                            signature is in lmice changes, and stopping the broker locks it again
  lmice vault broker SOCKET|off -y          in the agents' account: uses of a vault it does not have go to that broker
                                            (a vault init there makes vaults of its own, whose names then stay local)

show, copy, uses, agents, ask, protect, fix-pub, serve, the rekey of a protected vault (or one that seals a vault) and a passphrase shown are the owner's, from a terminal; an agent or a program is refused. Every use is in lmice changes.
A new vault's key is post-quantum (age-keygen -pq); init and protect refuse an age older than 1.3, naming the update.
A secret that asks first is answered only by a person at a terminal here (there is no GUI on this PC): an agent's use of one is refused.
A protected vault opens only for a person at this terminal: age asks for its passphrase, which lmice never sees.
The Vault page's Allow, fill, reveal, copies in other devices' files, sudo and import are a fleet device's lmice.

Examples:
  lmice vault init -y
  lmice vault add work/pc1-remote --user admin -y
  lmice vault add work/pc1-remote --from-credential pc1-remote -y
  lmice vault uses work/pc1-remote run -y
  lmice vault run --env PASSWORD=work/pc1-remote -- powershell -NoProfile -File .\set-password.ps1
  lmice vault http work/api-token https://api.example.com/v1/me
  lmice vault protect work -n
  lmice vault rekey personal --pq -n
  lmice vault rekey work --pq --generate -y
  lmice vault rekey work personal --pq --generate -y
  lmice vault copy work/pc1-remote
  lmice vault passphrase
  lmice vault passphrase --into work/wifi-office -y
  lmice vault serve --socket C:\lmice-vault\vault.sock --sign work/release-key -y
`

// vaultFleetOnly are the Linux vault's commands lmice.exe leaves to a fleet
// device's lmice.
var vaultFleetOnly = []string{"open", "find", "rotate-client", "import", "reveal", "fill", "sudo", "target", "push", "rotate", "answer"}

// vaultTakes are the options that take a value.
var vaultTakes = map[string]bool{"--agents-to": true, "--vault": true, "--user": true, "--domain": true, "--stdin": true, "--uses": true, "--from-credential": true, "--env": true, "--method": true, "--data": true, "--auth": true, "--socket": true, "--sign": true, "--words": true, "--into": true, "--show-once": true}

// Run is `lmice vault` on lmice.exe.
func Run(opts cli.Options, in io.Reader, out io.Writer) error {
	if cli.WantsHelp(opts.Rest, true) {
		_, err := io.WriteString(out, vaultHelp)
		return err
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice vault on " + platform.GoOnlyName() + " is this PC's own vault; -d and --fleet are a fleet device's lmice")
	}
	verb, words := "", opts.Rest
	if len(words) > 0 && !strings.HasPrefix(words[0], "-") {
		verb, words = words[0], words[1:]
	}
	values := map[string][]string{}
	var plain, command []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		key, value, inline := strings.Cut(w, "=")
		switch {
		case w == "--":
			command = words[i+1:]
			i = len(words)
		case vaultTakes[w]:
			if i+1 >= len(words) {
				return cli.UsageError(w + " needs a value")
			}
			values[w] = append(values[w], words[i+1])
			i++
		case inline && vaultTakes[key]:
			values[key] = append(values[key], value)
		case w == "--pq" && verb == "rekey", w == "--all" && verb == "rekey", w == "--generate" && (verb == "protect" || verb == "rekey"):
			values[w] = append(values[w], "yes")
		case strings.HasPrefix(w, "-"):
			return cli.UsageError(fmt.Sprintf("lmice vault %s does not take %s (lmice vault --help)", verb, w))
		default:
			plain = append(plain, w)
		}
	}
	last := func(k, fallback string) string {
		if v := values[k]; len(v) > 0 {
			return v[len(v)-1]
		}
		return fallback
	}
	want := func(n int, form string) error {
		if len(plain) != n {
			return cli.UsageError("lmice vault " + form)
		}
		return nil
	}
	say := func(msg string, err error) error {
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, map[string]string{"schema_version": "linuxmice.message.v1", "detail": msg})
		}
		_, err = fmt.Fprintln(out, msg)
		return err
	}
	switch verb {
	case "", "list":
		r := vaultList(last("--vault", ""))
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err := fmt.Fprintln(out, vaultText(r))
		return err
	case "init":
		return say(vaultInit(opts))
	case "add":
		if err := want(1, "add VAULT/NAME [--user U] [--domain SITE]... [--stdin json | --from-credential TARGET] [--uses LIST]"); err != nil {
			return err
		}
		if s := last("--stdin", ""); s != "" && s != "json" {
			return cli.UsageError("--stdin takes json")
		}
		_, userGiven := values["--user"]
		f := vaultAddFlags{user: last("--user", ""), userGiven: userGiven, domains: values["--domain"], json: last("--stdin", "") == "json", uses: last("--uses", ""), from: last("--from-credential", "")}
		if f.json && f.from != "" {
			return cli.UsageError("--stdin json and --from-credential are two places to read it from; give one")
		}
		return say(vaultAdd(opts, plain[0], f, in))
	case "remove":
		if err := want(1, "remove VAULT/NAME"); err != nil {
			return err
		}
		return say(vaultRemove(opts, plain[0]))
	case "show":
		if err := want(1, "show VAULT/NAME[:field]"); err != nil {
			return err
		}
		return vaultShow(plain[0], out)
	case "copy":
		if err := want(1, "copy VAULT/NAME[:field]"); err != nil {
			return err
		}
		return vaultCopy(opts, plain[0], out)
	case "code":
		if err := want(1, "code VAULT/NAME"); err != nil {
			return err
		}
		return say(vaultCode(opts, plain[0]))
	case "run":
		if len(plain) > 0 {
			return cli.UsageError("lmice vault run --env VAR=VAULT/NAME[:field]... -- COMMAND (the command after --)")
		}
		return vaultRun(opts, values["--env"], command, out, os.Stderr)
	case "http":
		if err := want(2, "http VAULT/NAME URL [--method M] [--data D] [--auth A]"); err != nil {
			return err
		}
		return HTTP(opts, plain[0], plain[1], last("--method", "GET"), last("--data", ""), last("--auth", "bearer"), out)
	case "uses":
		if err := want(2, "uses VAULT/NAME LIST|default"); err != nil {
			return err
		}
		if err := vaultOwnerOnly("how a secret may be used"); err != nil {
			return err
		}
		if err := cli.Approve(opts, fmt.Sprintf("Let agents use %s for: %s?", plain[0], plain[1])); err != nil {
			return err
		}
		return say(vaultSetUses(plain[0], plain[1]))
	case "agents":
		switch len(plain) {
		case 0:
			r := vaultList("")
			if opts.JSON {
				return cli.WriteJSON(out, r.Agents)
			}
			for _, v := range r.Vaults {
				fmt.Fprintf(out, "%s: %s\n", v, r.Agents[v])
			}
			return nil
		case 2:
			if err := vaultOwnerOnly("whether agents may use a vault"); err != nil {
				return err
			}
			if err := cli.Approve(opts, fmt.Sprintf("Set agents' use of the %s vault to %s?", plain[0], plain[1])); err != nil {
				return err
			}
			return say(vaultSetAgents(plain[0], plain[1]))
		}
		return cli.UsageError("lmice vault agents [VAULT use|ask|never]")
	case "protect":
		if err := want(1, "protect VAULT [--agents-to VAULT] -n | -y"); err != nil {
			return err
		}
		r, err := vaultProtect(opts, plain[0], last("--agents-to", ""), len(values["--generate"]) > 0, os.Stderr)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err = fmt.Fprintln(out, vaultProtectText(r))
		return err
	case "rekey":
		all := len(values["--all"]) > 0
		if all || len(plain) > 1 {
			r, err := vaultRekeyMany(opts, plain, all, len(values["--pq"]) > 0, len(values["--generate"]) > 0, os.Stderr)
			if err != nil {
				return err
			}
			if opts.JSON {
				return cli.WriteJSON(out, r)
			}
			_, err = fmt.Fprintln(out, vaultRekeyManyText(r))
			return err
		}
		if err := want(1, "rekey VAULT... --pq [--generate] -n | -y (or --all)"); err != nil {
			return err
		}
		r, err := vaultRekey(opts, plain[0], len(values["--pq"]) > 0, len(values["--generate"]) > 0, os.Stderr)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err = fmt.Fprintln(out, vaultRekeyText(r))
		return err
	case "passphrase":
		if err := want(0, "passphrase [--words N] [--into VAULT/NAME -y]"); err != nil {
			return err
		}
		// lmice's own window that shows a passphrase (passphrasereveal.go).
		if h := last("--show-once", ""); h != "" {
			return vaultShowOnce(h)
		}
		words := passphraseDefaultWords
		if w := last("--words", ""); w != "" {
			n, err := strconv.Atoi(w)
			if err != nil {
				return cli.UsageError("--words is a number")
			}
			words = n
		}
		msg, err := vaultPassphrase(opts, words, last("--into", ""))
		if err != nil || msg == "" {
			return err
		}
		return say(msg, nil)
	case "fix-pub":
		if err := want(1, "fix-pub VAULT -n | -y"); err != nil {
			return err
		}
		return say(vaultFixPub(opts, plain[0]))
	case "serve":
		if err := want(0, "serve --socket PATH [--sign VAULT/NAME] -y"); err != nil {
			return err
		}
		return Serve(opts, last("--socket", ""), last("--sign", ""), out)
	case "broker":
		if err := want(1, "broker SOCKET|off -y"); err != nil {
			return err
		}
		return say(vaultSetBroker(opts, plain[0]))
	case "ask":
		if len(plain) != 2 || plain[1] != "on" && plain[1] != "off" {
			return cli.UsageError("lmice vault ask VAULT/NAME on|off")
		}
		return say(vaultSetAsk(opts, plain[0], plain[1] == "on"))
	}
	if slices.Contains(vaultFleetOnly, verb) {
		return cli.UsageError(fmt.Sprintf("lmice vault %s is a fleet device's lmice; %s has: list, init, add, remove, show, copy, run, http, code, uses, agents, ask, protect, rekey, passphrase, fix-pub, serve, broker (lmice vault --help)", verb, platform.GoOnlyName()))
	}
	return cli.UsageError(fmt.Sprintf("lmice vault has no %q (lmice vault --help)", verb))
}
