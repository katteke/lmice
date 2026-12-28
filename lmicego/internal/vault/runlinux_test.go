//go:build !windows

// The vault on Linux (RunLinux, handed over by the Rust lmice). lmice.exe
// answers vault itself (vault.Run, main.go), so these tests, with their
// Unix file modes and the Rust lmice's recorded answers, do not run there.

package vault

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// useTemplateHome is one made-up vault with keys (useVaultHome), copied
// for each line; the test is skipped when age is missing.
func useTemplateHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if !useVaultHome(t, filepath.Join(dir, "home")) {
		t.Skip("age is not installed")
	}
	return dir
}

// copyTree copies a folder with each file's and folder's mode.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		dest := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			if err := os.MkdirAll(dest, 0o700); err != nil {
				return err
			}
			return os.Chmod(dest, info.Mode().Perm())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dest, raw, info.Mode().Perm()); err != nil {
			return err
		}
		return os.Chmod(dest, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// unsetEnv clears a variable for this test and puts it back after.
func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	os.Unsetenv(name)
}

// asWho sets up the environment of one asker, as use.sh ran the Rust
// lmice: an agent (CLAUDECODE), a program, the GUI with its proof (and
// its opened key for guiopen), the GUI with a wrong proof, a person at a
// terminal. It returns what stdin holds.
func asWho(t *testing.T, who, template string) string {
	t.Helper()
	for _, name := range []string{"CLAUDECODE", "LMICE_VIA", "LMICE_GUI_PROOF", "LMICE_VAULT_OPENED", "LMICE_ASKED_BY", "XDG_STATE_HOME", "LMICE_ASK", "LINUXMICE_VAULT_DEVICE"} {
		unsetEnv(t, name)
	}
	// A person's stdin and stdout are script(1)'s terminal; stderr went to
	// a file, as use.sh recorded it.
	person := who == "person"
	for f, terminal := range map[*func() bool]bool{&stdinTerminal: person, &stdoutTerminal: person, &stderrTerminal: false} {
		old := *f
		*f = func() bool { return terminal }
		t.Cleanup(func() { *f = old })
	}
	switch who {
	case "agent":
		t.Setenv("CLAUDECODE", "1")
	case "gui":
		t.Setenv("LMICE_VIA", "gui")
		t.Setenv("LMICE_GUI_PROOF", useGUIProof)
	case "guiopen":
		t.Setenv("LMICE_VIA", "gui")
		t.Setenv("LMICE_GUI_PROOF", useGUIProof)
		t.Setenv("LMICE_VAULT_OPENED", "personal")
		raw, err := os.ReadFile(filepath.Join(template, "opened-personal.key"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	case "badgui":
		t.Setenv("LMICE_VIA", "gui")
		t.Setenv("LMICE_GUI_PROOF", useGUIProof[:31]+"X")
	}
	return ""
}

// runUse runs one line of `lmice vault` in home as who and returns what
// lmice would show: stdout, stderr (with the error said bare, as main.go
// says a Bare one) and the exit code.
func runUse(t *testing.T, home, who string, args []string, stdin string) (string, string, int) {
	t.Helper()
	setTestHome(t, home)
	t.Setenv("USER", "alice")
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "audit.jsonl"))
	// main's parser: vault run's command keeps its own words.
	_, opts, err := cli.ParseExecAware(args)
	if err != nil {
		t.Fatal(err)
	}
	old := linuxArgs
	linuxArgs = func() []string { return args }
	defer func() { linuxArgs = old }()
	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = stderr
	var out bytes.Buffer
	err = RunLinux(opts, strings.NewReader(stdin), &out)
	os.Stderr = saved
	said, _ := os.ReadFile(stderr.Name())
	stderr.Close()
	code := cli.ExitCode(err)
	if err != nil && !errors.Is(err, cli.ErrPlanned) {
		b, bare := err.(Bare)
		if !bare {
			t.Errorf("%s: %v is not said bare, as the Rust lmice said it", strings.Join(args, " "), err)
		}
		// As main.go says a Bare error: on stdout with -o json, unless the
		// command's JSON is there already; the plain "needs approval" with
		// its hint.
		hint := BareHint(code, err.Error())
		switch {
		case opts.JSON && !b.JSONSaid:
			out.WriteString(BareJSONHint(code, err.Error(), hint) + "\n")
		case hint != "":
			said = append(said, "not done: "+hint+"\n"...)
		default:
			said = append(said, err.Error()+"\n"...)
		}
	}
	return out.String(), string(said), code
}

// useLog is the change log as use.sh read it: action, outcome and the
// details without prev and device, then the vault's state folder.
func useLog(t *testing.T, home string) string {
	t.Helper()
	var b strings.Builder
	if raw, err := os.ReadFile(filepath.Join(home, "audit.jsonl")); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var e struct {
				Action  string            `json:"action"`
				Outcome string            `json:"outcome"`
				Details map[string]string `json:"details"`
			}
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatal(err)
			}
			delete(e.Details, "prev")
			delete(e.Details, "device")
			keys := make([]string, 0, len(e.Details))
			for k := range e.Details {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			pairs := make([]string, len(keys))
			// As Python's json.dumps: <, > and & as they are.
			quote := func(s string) string {
				var b bytes.Buffer
				enc := json.NewEncoder(&b)
				enc.SetEscapeHTML(false)
				enc.Encode(s)
				return strings.TrimSuffix(b.String(), "\n")
			}
			for i, k := range keys {
				pairs[i] = quote(k) + ": " + quote(e.Details[k])
			}
			b.WriteString(e.Action + " " + e.Outcome + " {" + strings.Join(pairs, ", ") + "}\n")
		}
	}
	files, _ := os.ReadDir(stateDir())
	for _, f := range files {
		b.WriteString(f.Name() + " ")
	}
	return b.String()
}

var (
	useCodeLine   = regexp.MustCompile(`(?m)^[0-9]{6,8}$`)
	useCodeDetail = regexp.MustCompile(`"detail": "[0-9]{6,8}"`)
)

// useNorm is use.sh's norm: the home as /home/NAME, one-time codes as CODE.
func useNorm(text, home string) string {
	text = strings.ReplaceAll(text, home, "/home/NAME")
	text = useCodeLine.ReplaceAllString(text, "CODE")
	return useCodeDetail.ReplaceAllString(text, `"detail": "CODE"`)
}

// Every line recorded from the Rust lmice on the same made-up vault
// (testdata/linux/uses.json: code, show, reveal, fill, run, http (with a
// stand-in curl, what it was given compared too) and their errors with
// -o json, as an agent, a
// program, the GUI, the GUI with a protected vault opened, the GUI with a
// wrong proof, a person at a terminal) gives the same output, stderr, exit
// code and change log from lmice-go, and leaves the same files in the
// vault's state folder. Its one-time codes are made at the time, so they
// are compared as CODE. A line marked differs is lmice-go's own answer,
// on purpose stricter than the Rust lmice's (the reason is in it).
func TestLinuxVaultUsesAnswerAsTheRustLmiceDid(t *testing.T) {
	template := useTemplateHome(t)
	raw, err := os.ReadFile(filepath.Join("testdata", "linux", "uses.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Who, Out, Err, Log, Stdin, Curl string
		Args                                  []string
		Exit                                  int
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	// vault http's curl: the stand-in use.sh recorded with, which keeps
	// what it was given in $HOME/curl.txt.
	bin := t.TempDir()
	writeAt(t, filepath.Join(bin, "curl"), standInCurl)
	if err := os.Chmod(filepath.Join(bin, "curl"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if len(cases) < 145 {
		t.Fatalf("only %d recorded lines", len(cases))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			t.Setenv("LMICE_VAULT_WAIT_SECONDS", "1")
			home := filepath.Join(t.TempDir(), "run")
			copyTree(t, filepath.Join(template, "home"), home)
			stdin := asWho(t, c.Who, template) + c.Stdin
			out, said, code := runUse(t, home, c.Who, c.Args, stdin)
			if out = useNorm(out, home); out != c.Out {
				t.Errorf("stdout:\n%q\nthe Rust lmice's:\n%q", out, c.Out)
			}
			if said = useNorm(said, home); said != c.Err {
				t.Errorf("stderr:\n%q\nthe Rust lmice's:\n%q", said, c.Err)
			}
			if code != c.Exit {
				t.Errorf("exit %d, the Rust lmice's %d", code, c.Exit)
			}
			if log := useNorm(useLog(t, home), home); log != c.Log {
				t.Errorf("change log:\n%s\nthe Rust lmice's:\n%s", log, c.Log)
			}
			if given, _ := os.ReadFile(filepath.Join(home, "curl.txt")); string(given) != c.Curl {
				t.Errorf("curl was given:\n%s\nby the Rust lmice:\n%s", given, c.Curl)
			}
			if len(opened) != 0 {
				t.Errorf("an opened key is still held after the command: %d", len(opened))
			}
		})
	}
}

// standInCurl is the curl the recordings ran with: it keeps its words and
// its config (stdin) in $HOME/curl.txt, answers with the config (the
// secret in it, so the answer must come back scrubbed) and curl's -w
// line, and fails as curl's 22 for an address with "fail" in it.
const standInCurl = `#!/bin/sh
cfg=$(cat)
{ printf 'arg %s\n' "$@"; printf '%s\n' "$cfg"; } > "$HOME/curl.txt"
printf 'answer\n%s\n' "$cfg"
case $cfg in
  *fail*) printf 'curl: (22) The requested URL returned error: 404 for %s\n' "$cfg" >&2; exit 22 ;;
esac
printf '\n[http 200]\n'
`

// answerRequest answers the first request that appears, as the GUI's Vault
// page does (the answer written into its file), and returns its request.
func answerRequest(t *testing.T, answer string) <-chan Request {
	t.Helper()
	got := make(chan Request, 1)
	go func() {
		defer close(got)
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			files, _ := os.ReadDir(requestsDir())
			for _, f := range files {
				path := filepath.Join(requestsDir(), f.Name())
				raw, err := os.ReadFile(path)
				if err != nil {
					continue
				}
				var fields map[string]any
				if json.Unmarshal(raw, &fields) != nil {
					continue
				}
				r, _ := readRequest(raw)
				fields["answer"] = answer
				raw, _ = json.Marshal(fields)
				if os.WriteFile(path, raw, 0o600) == nil {
					got <- r
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	return got
}

// An agent's use of a secret that asks first waits for the owner's answer
// on the GUI's Vault page: allow lets this one use go ahead, hour grants an
// hour (grants.json, the owner's alone), deny refuses; the request is
// written for the owner alone and gone when the wait ends.
func TestAnAgentWaitsForTheOwnersAllow(t *testing.T) {
	template := useTemplateHome(t)
	for _, answer := range []string{"allow", "hour", "deny"} {
		t.Run(answer, func(t *testing.T) {
			t.Setenv("LMICE_VAULT_WAIT_SECONDS", "15")
			home := filepath.Join(t.TempDir(), "run")
			copyTree(t, filepath.Join(template, "home"), home)
			asWho(t, "agent", template)
			setTestHome(t, home)
			got := answerRequest(t, answer)
			out, said, code := runUse(t, home, "agent", []string{"vault", "code", "work/asks"}, "")
			r := <-got
			if r.Secret != "work/asks" || r.Purpose != "a one-time code" || r.Via != "Claude" || len(r.ID) != 16 || r.Expires != r.At+15 {
				t.Errorf("the request: %+v", r)
			}
			if !strings.HasPrefix(said, "waiting up to 15 s for the owner to allow work/asks on the GUI's Vault page (lmice vault requests lists it)...\n") {
				t.Errorf("stderr %q", said)
			}
			if files, _ := os.ReadDir(requestsDir()); len(files) != 0 {
				t.Errorf("the request is left: %v", files)
			}
			for _, dir := range []string{stateDir(), requestsDir()} {
				if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
					t.Errorf("%s: %v %v", dir, info.Mode(), err)
				}
			}
			info, grantErr := os.Stat(grantsPath())
			switch answer {
			case "deny":
				if code != 1 || out != "" || !strings.HasSuffix(said, "the owner denied the use of work/asks\n") || grantErr == nil {
					t.Errorf("deny: exit %d, %q, %q, grants %v", code, out, said, grantErr)
				}
				if log := useLog(t, home); strings.Contains(log, "vault.code") {
					t.Errorf("a denied use is recorded as given: %s", log)
				}
				return
			case "allow":
				if grantErr == nil {
					t.Error("allow wrote a grant")
				}
			case "hour":
				if grantErr != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("grants.json: %v %v", info, grantErr)
				}
				until := readGrants()["work/asks"]
				if now := linuxNow(); until < now+grantSeconds-5 || until > now+grantSeconds {
					t.Errorf("the grant runs until %d (now %d)", until, now)
				}
				// The hour's grant: the next use asks no one.
				t.Setenv("LMICE_VAULT_WAIT_SECONDS", "0")
				again, said, code := runUse(t, home, "agent", []string{"vault", "code", "work/asks"}, "")
				if code != 0 || !useCodeLine.MatchString(again) || said != "" {
					t.Errorf("within the hour: exit %d, %q, %q", code, again, said)
				}
			}
			if code != 0 || !useCodeLine.MatchString(out) {
				t.Errorf("%s: exit %d, %q", answer, code, out)
			}
			if log := useLog(t, home); !strings.Contains(log, `vault.code success {"change": "a one-time code of work/asks given to an agent"`) {
				t.Errorf("not recorded: %s", log)
			}
		})
	}
}

// LMICE_VIA=gui proves nothing alone: the proof must equal the GUI's file,
// which must be the account's own and closed to everyone else.
func TestOnlyTheGUIsProofIsTheGUI(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	asWho(t, "gui", home)
	proof := filepath.Join(home, ".local", "state", "linuxmice", "gui-proof")
	writeAt(t, proof, useGUIProof+"\n")
	if !GUIProven() || whoAsks() != askGUI {
		t.Fatal("the GUI's own proof is not taken")
	}
	t.Setenv("LMICE_GUI_PROOF", useGUIProof[:31]+"X")
	if GUIProven() {
		t.Error("a wrong proof is taken")
	}
	t.Setenv("LMICE_GUI_PROOF", useGUIProof)
	if err := os.Chmod(proof, 0o644); err != nil {
		t.Fatal(err)
	}
	if GUIProven() {
		t.Error("a proof others may read is taken")
	}
	writeAt(t, proof, "short\n")
	t.Setenv("LMICE_GUI_PROOF", "short")
	if GUIProven() {
		t.Error("a short proof is taken")
	}
	writeAt(t, proof, useGUIProof+"\n")
	t.Setenv("LMICE_GUI_PROOF", useGUIProof)
	t.Setenv("CLAUDECODE", "")
	if whoAsks() != askAgent {
		t.Error("a Claude session with the GUI's proof is not an agent")
	}
}

// A person who pipes a secret in (`printf ... | lmice vault add V/N
// --uses X -y`) is still a person when stderr is a terminal and no agent's
// variable is set; without that terminal, or with an agent's variable, the
// caller stays an agent.
func TestWhoAsksPipedFromATerminal(t *testing.T) {
	for _, c := range []struct {
		name          string
		stdin, stderr bool
		env           string
		want          asker
	}{
		{"typed", true, true, "", askPerson},
		{"typed-stderr-file", true, false, "", askPerson},
		{"piped-at-terminal", false, true, "", askPerson},
		{"piped-no-terminal", false, false, "", askAgent},
		{"claude-at-terminal", true, true, "CLAUDECODE", askAgent},
		{"claude-piped", false, true, "CLAUDECODE", askAgent},
		{"codex-piped", false, true, "CODEX_THREAD_ID", askAgent},
		{"codex-sandbox-piped", false, true, "CODEX_SANDBOX", askAgent},
		{"opencode-piped", false, true, "OPENCODE", askAgent},
		{"gui-unproven-piped", false, true, "LMICE_VIA", askAgent},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("XDG_STATE_HOME", "")
			for _, e := range []string{"CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE", "LMICE_VIA", "LMICE_GUI_PROOF"} {
				unsetEnv(t, e)
			}
			if c.env != "" {
				t.Setenv(c.env, "1")
			}
			in, errTerm := stdinTerminal, stderrTerminal
			t.Cleanup(func() { stdinTerminal, stderrTerminal = in, errTerm })
			stdinTerminal = func() bool { return c.stdin }
			stderrTerminal = func() bool { return c.stderr }
			if got := whoAsks(); got != c.want {
				t.Errorf("whoAsks() = %v, want %v", got, c.want)
			}
			if err := ownerOnly("replacing a stored secret"); (err == nil) != (c.want == askPerson) {
				t.Errorf("ownerOnly: %v", err)
			}
		})
	}
}

// The GUI's opened key is read from stdin's first line only, kept while
// the command runs and wiped after; anything that is not a key is wiped
// and not kept.
func TestTheOpenedKeyIsWipedAfterTheCommand(t *testing.T) {
	t.Setenv("LMICE_VAULT_OPENED", "personal")
	key := "AGE-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQS8N5E7K"
	in := bufio.NewReader(strings.NewReader(key + "\nthe rest\n"))
	takeOpened(in)
	held, ok := opened["personal"]
	if !ok || string(held) != key {
		t.Fatalf("the key is not held: %v", ok)
	}
	if rest, _ := in.ReadString('\n'); rest != "the rest\n" {
		t.Errorf("stdin read past the key: %q", rest)
	}
	closeOpened()
	if len(opened) != 0 || strings.Trim(string(held), "\x00") != "" {
		t.Errorf("the key is not wiped: %q", held)
	}
	takeOpened(bufio.NewReader(strings.NewReader("not a key\n")))
	if len(opened) != 0 {
		t.Error("a line that is not a key is kept")
	}
	t.Setenv("LMICE_VAULT_OPENED", "../x")
	takeOpened(bufio.NewReader(strings.NewReader(key + "\n")))
	if len(opened) != 0 {
		t.Error("a key for a vault that is no plain word is kept")
	}
}

// fill's and reveal's site rules: a login fills on its site and its
// subdomains only (vault.rs's logins_fill_only_on_their_own_sites);
// reveal --site gives only for a listed site, www. and a trailing dot
// aside.
func TestFillAndRevealKeepToTheirSites(t *testing.T) {
	sites := []string{"example.com"}
	for url, ok := range map[string]bool{
		"https://example.com/login":           true,
		"https://login.example.com/":          true,
		"https://user:pw@example.com:443/x":   true,
		"https://EXAMPLE.com./":               true,
		"https://example.com.evil.example/x":  false,
		"https://evilexample.com/":            false,
		"file:///etc/passwd":                  false,
		"about:blank":                         false,
		"https://":                            false,
		"https://evil.example/?u=example.com": false,
	} {
		host := urlHost(url)
		if got := host != "" && siteMatches(host, sites); got != ok {
			t.Errorf("fill on %s: %v", url, got)
		}
	}
	for host, ok := range map[string]bool{"example.com": true, "WWW.Example.com.": true, "login.example.com": false, "": false, "evil.example": false} {
		if got := siteListed(host, sites); got != ok {
			t.Errorf("reveal for %q: %v", host, got)
		}
	}
}

// A person at a terminal is asked before a use of a secret that asks
// first: y lets it go ahead and is recorded as the question answered,
// anything else is no.
func TestAPersonAnswersAtTheTerminal(t *testing.T) {
	template := useTemplateHome(t)
	for answer, ok := range map[string]bool{"y\n": true, "n\n": false, "": false} {
		home := filepath.Join(t.TempDir(), "run")
		copyTree(t, filepath.Join(template, "home"), home)
		asWho(t, "person", template)
		stderrTerminal = func() bool { return true }
		out, said, code := runUse(t, home, "person", []string{"vault", "code", "work/asks"}, answer)
		if !strings.HasPrefix(said, "Use work/asks for a one-time code? [y/N] ") {
			t.Errorf("%q: not asked: %q", answer, said)
		}
		log := useLog(t, home)
		if ok != (code == 0 && useCodeLine.MatchString(out) && strings.Contains(log, `"change": "Use work/asks for a one-time code?"`)) {
			t.Errorf("%q: exit %d, %q, %s", answer, code, out, log)
		}
		if !ok && (!strings.HasSuffix(said, "not approved\n") || log != "") {
			t.Errorf("%q: %q, %s", answer, said, log)
		}
	}
}
