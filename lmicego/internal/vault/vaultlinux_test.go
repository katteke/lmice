//go:build !windows

// The vault on Linux (RunLinux, handed over by the Rust lmice). lmice.exe
// answers vault itself (vault.Run, main.go), so these tests, with their
// Unix file modes and the Rust lmice's recorded answers, do not run there.

package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

// linuxVaultHome writes a made-up Linux vault into home: three vaults
// (personal protected, work asking before agents use it, test-key
// policies on business and work), secrets of each kind, one plain part
// the Linux vault cannot read, one without its secret, and requests open,
// answered, expired, of the old form and one whose change is in place.
// The secrets' files hold no secret: the list and the requests never open
// one.
func linuxVaultHome(t *testing.T, home string) {
	t.Helper()
	cfg := filepath.Join(home, ".config", "linuxmice")
	data := filepath.Join(home, ".local", "share", "linuxmice", "vault")
	requests := filepath.Join(home, ".local", "state", "linuxmice", "vault", "requests")
	files := map[string]string{
		filepath.Join(cfg, "vault.toml"):                  "vaults = [\"personal\", \"business\", \"work\"]\nbackup_recipient = \"\"\n\n[agents]\nwork = \"ask\"\n\n[test_keys]\nbusiness = \"allow\"\nwork = \"allow-except-live\"\n",
		filepath.Join(cfg, "vault", "personal.key.age"):   "made-up\n",
		filepath.Join(cfg, "vault", "personal.pub"):       "age1madeup\n",
		filepath.Join(cfg, "vault", "business.key"):       "made-up\n",
		filepath.Join(cfg, "vault", "work.key"):           "made-up\n",
		filepath.Join(data, "personal", "bank.age"):       "made-up\n",
		filepath.Join(data, "personal", "bank.toml"):      "kind = \"login\"\nuser = \"alice\"\ndomains = [\"bank.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		filepath.Join(data, "business", "api-token.age"):  "made-up\n",
		filepath.Join(data, "business", "api-token.toml"): "kind = \"token\"\nuser = \"\"\ndomains = [\"api.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-02-03\"\ntargets = []\n",
		filepath.Join(data, "business", "shop-test.age"):  "made-up\n",
		filepath.Join(data, "business", "shop-test.toml"): "kind = \"token\"\nuser = \"\"\ndomains = [\"pay.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nuses = [\"http\", \"run\"]\n\n[[targets]]\ndevice = \"box1\"\nfile = \"/home/alice/shop/.env\"\nkey = \"PAY_KEY\"\nrestart = \"systemctl --user restart shop\"\n",
		filepath.Join(data, "business", "stripe.age"):     "made-up\n",
		filepath.Join(data, "business", "stripe.toml"):    "kind = \"token\"\nuser = \"\"\ndomains = [\"api.stripe.example\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\ntargets = []\n",
		filepath.Join(data, "business", "broken.age"):     "made-up\n",
		filepath.Join(data, "business", "broken.toml"):    "kind = \"token\"\ncolour = \"blue\"\n",
		filepath.Join(data, "work", "mail.age"):           "made-up\n",
		filepath.Join(data, "work", "mail.toml"):          "kind = \"login\"\nuser = \"alice@example.com\"\ndomains = [\"mail.example.com\", \"example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nask = true\nhas_totp = true\ntargets = []\n",
		filepath.Join(data, "work", "note1.age"):          "made-up\n",
		filepath.Join(data, "work", "note1.toml"):         "kind = \"note\"\nuser = \"\"\ndomains = []\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nuses = [\"none\"]\ntargets = []\n",
		filepath.Join(data, "work", "orphan.toml"):        "kind = \"token\"\n",
		filepath.Join(requests, "a1.json"):                `{"id":"a1","secret":"work/mail","purpose":"GET https://mail.example.com/inbox","via":"Claude","at":1700000500,"answer":"","expires":4102444800}`,
		filepath.Join(requests, "a2.json"):                `{"id":"a2","secret":"business/stripe","purpose":"use business/stripe for http,run","via":"a program","at":1700000000,"answer":"","kind":"uses","change":"http,run","expires":4102444800}`,
		filepath.Join(requests, "a3.json"):                `{"id":"a3","secret":"business/shop-test","purpose":"use business/shop-test for run,http","via":"Claude","at":1700000100,"answer":"","kind":"uses","change":"run,http","expires":4102444800}`,
		filepath.Join(requests, "a4.json"):                `{"id":"a4","secret":"work/mail","purpose":"GET https://mail.example.com/","via":"Claude","at":1700000200,"answer":"allow","expires":4102444800}`,
		filepath.Join(requests, "a5.json"):                `{"id":"a5","secret":"work/mail","purpose":"GET https://mail.example.com/","via":"Claude","at":1700000300,"answer":"","expires":1700000420}`,
		filepath.Join(requests, "a6.json"):                `{"id":"a6","secret":"work/mail","purpose":"GET https://mail.example.com/","via":"Claude","at":1700000400,"answer":""}`,
		filepath.Join(requests, "a7.json"):                `{"id":"a7","secret":"work/mail","purpose":"no via","at":1700000400,"answer":"","expires":4102444800}`,
		filepath.Join(requests, "notes.txt"):              "not a request\n",
	}
	for path, text := range files {
		writeAt(t, path, text)
	}
}

// TestWriteLinuxVaultHome writes the made-up home into
// VAULT_FIXTURE_DIR, for recording the Rust lmice's answers on it; it
// does nothing otherwise.
func TestWriteLinuxVaultHome(t *testing.T) {
	dir := os.Getenv("VAULT_FIXTURE_DIR")
	if dir == "" {
		t.Skip("VAULT_FIXTURE_DIR names no folder")
	}
	linuxVaultHome(t, dir)
}

// linuxLines are the command lines recorded from the Rust lmice, each by
// the name of its golden in testdata/linux. "empty-" lines run in a home
// with no vault.
var linuxLines = map[string][]string{
	"list":                {"vault"},
	"list-json":           {"vault", "-o", "json"},
	"list-format":         {"--format", "json", "vault"},
	"list-work":           {"vault", "--vault", "work"},
	"list-work-json":      {"vault", "--vault=work", "--format=json"},
	"list-nosuch":         {"vault", "--vault", "nosuch"},
	"requests":            {"vault", "requests"},
	"requests-json":       {"vault", "requests", "-o", "json"},
	"requests-vault":      {"vault", "requests", "--vault", "work"},
	"empty-list":          {"vault"},
	"empty-list-json":     {"vault", "-o", "json"},
	"empty-requests":      {"vault", "requests"},
	"empty-requests-json": {"vault", "requests", "-o", "json"},
}

// The lines the Rust lmice's vault.rs answered, run on the same made-up
// home: testdata/linux holds their output, errors and exit codes, the home
// written /home/NAME and each request's time left N. lmice-go gives them
// byte for byte.
func TestLinuxVaultAnswersAsTheRustLmiceDid(t *testing.T) {
	home, empty := t.TempDir(), t.TempDir()
	linuxVaultHome(t, home)
	exits, err := os.ReadFile(filepath.Join("testdata", "linux", "exits.txt"))
	if err != nil {
		t.Fatal(err)
	}
	left := regexp.MustCompile(`open [0-9]+ h( [0-9]+ min)? more`)
	for _, line := range strings.Split(strings.TrimSpace(string(exits)), "\n") {
		name, code, _ := strings.Cut(line, " ")
		args, ok := linuxLines[name]
		if !ok {
			t.Fatalf("no command line for %s", name)
		}
		dir := home
		if strings.HasPrefix(name, "empty-") {
			dir = empty
		}
		setTestHome(t, dir)
		_, opts, err := cli.Parse(args)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = RunLinux(opts, strings.NewReader(""), &out)
		got := left.ReplaceAllString(strings.ReplaceAll(out.String(), dir, "/home/NAME"), "open N more")
		said := ""
		if err != nil {
			said = strings.ReplaceAll(err.Error(), dir, "/home/NAME") + "\n"
		}
		for _, f := range []struct{ ext, got string }{{".out", got}, {".err", said}} {
			want, _ := os.ReadFile(filepath.Join("testdata", "linux", name+f.ext))
			if f.got != string(want) {
				t.Errorf("%s%s (lmice %s):\ngot:\n%s\nwant:\n%s", name, f.ext, strings.Join(args, " "), f.got, want)
			}
		}
		if got := strconv.Itoa(cli.ExitCode(err)); got != code {
			t.Errorf("%s: exit %s, want %s", name, got, code)
		}
	}
}

// A request's time left and the spans, as vault.rs says them.
func TestRequestLineSaysTheTimeLeft(t *testing.T) {
	old := linuxNow
	t.Cleanup(func() { linuxNow = old })
	linuxNow = func() uint64 { return 1000 }
	for _, c := range []struct {
		r    Request
		want string
	}{
		{Request{Secret: "work/mail", Purpose: "GET x", Via: "Claude", At: 990}, "waiting: Claude wants work/mail for GET x (open 1 min more)"},
		{Request{Secret: "work/mail", Purpose: "GET x", Via: "Claude", At: 900, Expires: 1040}, "waiting: Claude wants work/mail for GET x (open 40 s more)"},
		{Request{Secret: "b/s", Purpose: "use b/s for run", Via: "a program", Kind: "uses", Expires: 1000 + 86399}, "waiting: a program asks to use b/s for run (open 23 h 59 min more; Allow or Deny on the GUI's Vault page)"},
		{Request{Secret: "b/s", Purpose: "p", Via: "v", Expires: 1000 + 7200}, "waiting: v wants b/s for p (open 2 h more)"},
		{Request{Secret: "b/s", Purpose: "p", Via: "v", Expires: 500}, "waiting: v wants b/s for p (open 0 s more)"},
	} {
		if got := requestLine(c.r); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}

func TestLinuxVaultListAlias(t *testing.T) {
	setTestHome(t, t.TempDir())
	var want string
	for _, args := range [][]string{{"vault"}, {"vault", "list"}} {
		_, opts, err := cli.Parse(args)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err = RunLinux(opts, strings.NewReader(""), &out); err != nil || out.Len() == 0 {
			t.Fatal(args, err)
		}
		if len(args) == 1 {
			want = out.String()
		} else if out.String() != want {
			t.Fatalf("vault list: %q, want %q", out.String(), want)
		}
	}
}

// A verb not moved yet is refused by lmice-go on Linux, never answered
// another way: the Rust lmice answers it.
func TestLinuxVaultRefusesWhatIsStillRusts(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, args := range [][]string{{"vault", "sudo", "work/mail", "-d", "box1"}, {"vault", "find"}, {"vault", "import", "x.csv"}, {"vault", "copy", "work/mail"}, {"vault", "--note", "x"}} {
		_, opts, err := cli.Parse(args)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := RunLinux(opts, strings.NewReader(""), &out); cli.ExitCode(err) != 2 || out.Len() != 0 {
			t.Errorf("lmice-go %s: %v (exit %d), %q", strings.Join(args, " "), err, cli.ExitCode(err), out.String())
		}
	}
}

// vault.toml's [test_keys] stays when lmice-go writes vault.toml (it was
// dropped before: setup's copy of a vault rewrote it without them).
func TestVaultConfigKeepsTestKeys(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	linuxVaultHome(t, home)
	if err := ConfigUpdate(func(c *Config, _ error) (bool, error) {
		c.Agents["business"] = "never"
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	c, err := ReadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.TestKeys["business"] != "allow" || c.TestKeys["work"] != "allow-except-live" || len(c.TestKeys) != 2 || c.Agents["business"] != "never" || c.Agents["work"] != "ask" {
		t.Fatalf("%+v", c)
	}
}
