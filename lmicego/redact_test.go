package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/cli"
	"os"
	"strings"
	"testing"
	"time"
)

// Made-up keys, written here: no test reads or makes a real one. fakeWG is
// "FAKE-key-for-tests-only-not-real" in base64, the shape of a WireGuard
// key.
const (
	fakeWG  = "RkFLRS1rZXktZm9yLXRlc3RzLW9ubHktbm90LXJlYWw="
	fakePSK = "RkFLRS1wc2stZm9yLXRlc3RzLW9ubHktbm90LXJlYWw="
	fakePEM = "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"RkFLRWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2VmYWtl\n" +
		"bm90LWEtcmVhbC1rZXktbm90LWEtcmVhbC1rZXktbm90LWEtcmVhbC1rZXk=\n" +
		"-----END OPENSSH PRIVATE KEY-----"
	fakeAge   = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	fakeAgePQ = "AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
)

// noSecretLeft fails when text still holds a fake key's text.
func noSecretLeft(t *testing.T, text string) {
	t.Helper()
	for _, s := range []string{fakeWG, fakePSK, "RkFLRWZha2Vm", "bm90LWEtcmVhbC1r", "QQQQQQQQQQ"} {
		if strings.Contains(text, s) {
			t.Fatalf("a secret passed (%s):\n%s", s, text)
		}
	}
}

func TestWithholdSecretsReplacesEachKind(t *testing.T) {
	cases := []struct {
		name, in, kind string
		n              int
	}{
		{"openssh", "before\n" + fakePEM + "\nafter\n", "private key", 1},
		{"rsa crlf", strings.ReplaceAll(strings.ReplaceAll(fakePEM, "OPENSSH", "RSA"), "\n", "\r\n") + "\r\n", "private key", 1},
		{"pkcs8 and encrypted", strings.ReplaceAll(fakePEM, "OPENSSH ", "") + "\n" + strings.ReplaceAll(fakePEM, "OPENSSH", "ENCRYPTED"), "private key", 2},
		{"pgp", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: x\n\nRkFLRWZha2Vm\n-----END PGP PRIVATE KEY BLOCK-----\n", "private key", 1},
		{"pem on one line", "key: " + strings.ReplaceAll(fakePEM, "\n", " ") + " end\n", "private key", 1},
		{"age", "# created\n" + fakeAge + "\n", "age secret key", 1},
		{"age post-quantum", fakeAgePQ, "age secret key", 1},
		{"wg-quick", "[Interface]\nAddress = 10.0.0.1/24\nPrivateKey = " + fakeWG + "\n[Peer]\nPublicKey = " + "cHVibGlj" + "\nPresharedKey=" + fakePSK + "\n", "WireGuard", 2},
		{"any case and spacing", "  privatekey\t=   " + fakeWG + "  \r\n", "WireGuard private key", 1},
		{"wg show", "interface: wg0\n  public key: pub\n  private key: " + fakeWG + "\n\npeer: x\n  preshared key: " + fakePSK + "\n", "WireGuard", 2},
		{"bare .key file", fakeWG + "\n", "WireGuard key", 1},
		{"bare, indented, crlf", "  " + fakeWG + " \r\n", "WireGuard key", 1},
	}
	for _, c := range cases {
		out, n := withholdSecrets(c.in)
		if n != c.n || !strings.Contains(out, withheldMark+c.kind) {
			t.Errorf("%s: %d withheld, want %d of %s:\n%s", c.name, n, c.n, c.kind, out)
		}
		noSecretLeft(t, out)
		if !strings.Contains(out, ", sha256 ") {
			t.Errorf("%s: no hash in %q", c.name, out)
		}
		// Withholding twice finds nothing more.
		if again, k := withholdSecrets(out); k != 0 || again != out {
			t.Errorf("%s: twice: %d %q", c.name, k, again)
		}
	}
	// Text around a key stays as it was.
	out, _ := withholdSecrets("before\n" + fakePEM + "\nafter\n")
	if !strings.HasPrefix(out, "before\n"+withheldMark+"private key, sha256 ") || !strings.HasSuffix(out, "]\nafter\n") {
		t.Errorf("around the key: %q", out)
	}
	out, _ = withholdSecrets("PrivateKey = " + fakeWG + "\nPublicKey = " + fakePSK + "\n")
	if !strings.HasPrefix(out, "PrivateKey = "+withheldMark) || !strings.HasSuffix(out, "\nPublicKey = "+fakePSK+"\n") {
		t.Errorf("the setting's name stays, PublicKey passes: %q", out)
	}
	// The same key, the same hash; another, another.
	a, _ := withholdSecrets(fakeWG)
	b, _ := withholdSecrets(fakeWG)
	c, _ := withholdSecrets(fakePSK)
	if a != b || a == c {
		t.Errorf("hashes: %q %q %q", a, b, c)
	}
}

func TestWithholdSecretsPassesWhatIsNoSecret(t *testing.T) {
	for _, in := range []string{
		"",
		"Filesystem Size Used Avail\n/dev/sda1 50G 20G 30G\n",
		"PublicKey = " + fakeWG + "\n",
		"[Peer]\npublickey=" + fakeWG + "\nAllowedIPs = 10.0.0.2/32\n",
		"  public key: " + fakeWG + "\n  private key: (hidden)\n",
		"peer: " + fakeWG + "\n",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK laptop\n",
		"age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n",
		"-----BEGIN PUBLIC KEY-----\nRkFLRWZha2Vm\n-----END PUBLIC KEY-----\n",
		"-----BEGIN CERTIFICATE-----\nRkFLRWZha2Vm\n-----END CERTIFICATE-----\n",
		"a base64 line of another length: " + fakeWG + "\n" + fakeWG + fakeWG + "\n",
		"grep -v -i privatekey; PrivateKey is not set\n",
	} {
		if out, n := withholdSecrets(in); n != 0 || out != in {
			t.Errorf("changed %q: %q (%d)", in, out, n)
		}
	}
}

func TestWithholdSecretsEndsACutKeyAtItsLastLine(t *testing.T) {
	cut := strings.Join(strings.Split(fakePEM, "\n")[:2], "\n")
	out, n := withholdSecrets(cut + "\n\ndone: 3 files\n")
	if n != 1 || !strings.HasSuffix(out, "]\n\ndone: 3 files\n") {
		t.Fatalf("%d %q", n, out)
	}
	noSecretLeft(t, out)
}

func TestSecretFilterCatchesAKeySplitOverReads(t *testing.T) {
	whole := "uptime 3 days\n" + fakePEM + "\nPrivateKey = " + fakeWG + "\n" + fakeAge + "\nlast line, no newline"
	want, wantN := withholdSecrets(whole)
	for _, size := range []int{1, 3, 7, 64, len(whole)} {
		var out bytes.Buffer
		f := newSecretFilter(&out)
		for i := 0; i < len(whole); i += size {
			f.Write([]byte(whole[i:min(i+size, len(whole))]))
			// Nothing of the key is out before its END has come.
			if strings.Contains(out.String(), "RkFLRWZha2Vm") {
				t.Fatalf("size %d: written early: %q", size, out.String())
			}
		}
		f.Close()
		if out.String() != want || f.Withheld != wantN {
			t.Fatalf("size %d: %d %q, want %d %q", size, f.Withheld, out.String(), wantN, want)
		}
	}
	// A block cut short and one that never ends.
	var out bytes.Buffer
	f := newSecretFilter(&out)
	io.WriteString(f, "-----BEGIN RSA PRIVATE KEY-----\nRkFLRWZha2Vm\nnot base64 here\n-----BEGIN RSA PRIVATE KEY-----\nbm90LWEtcmVhbC1r\n")
	f.Close()
	if f.Withheld != 2 || !strings.Contains(out.String(), "]\nnot base64 here\n") {
		t.Fatalf("%d %q", f.Withheld, out.String())
	}
	noSecretLeft(t, out.String())
	// Past heldLimit the block is withheld whole and the rest dropped.
	out.Reset()
	f = newSecretFilter(&out)
	io.WriteString(f, "-----BEGIN RSA PRIVATE KEY-----\n")
	line := strings.Repeat("RkFLRWZha2Vm", 6) + "\n"
	for range heldLimit/len(line) + 10 {
		io.WriteString(f, line)
	}
	io.WriteString(f, "-----END RSA PRIVATE KEY-----\nafter\n")
	f.Close()
	if !strings.HasPrefix(out.String(), withheldMark) || !strings.HasSuffix(out.String(), "]after\n") && !strings.HasSuffix(out.String(), "]\nafter\n") {
		t.Fatalf("%q", out.String())
	}
	noSecretLeft(t, out.String())
}

func TestWithholdOutputReadsJSONStrings(t *testing.T) {
	var doc bytes.Buffer
	cli.WriteJSON(&doc, execResult{Action: "fleet.exec", Device: "server", Stdout: "PrivateKey = " + fakeWG + "\nok\n", Stderr: fakeWG + "\n"})
	out, n := withholdOutput(doc.String())
	var back execResult
	if n != 2 || json.Unmarshal([]byte(out), &back) != nil {
		t.Fatalf("%d %s", n, out)
	}
	if !strings.HasPrefix(back.Stdout, "PrivateKey = "+withheldMark) || !strings.HasSuffix(back.Stdout, "]\nok\n") {
		t.Fatalf("%q", back.Stdout)
	}
	noSecretLeft(t, out)
	// Nothing to withhold: the document as it was.
	if same, n := withholdOutput("{\"ok\": true}\n"); n != 0 || same != "{\"ok\": true}\n" {
		t.Fatalf("%q", same)
	}
	// Not JSON after all: read as text.
	if out, n := withholdOutput("{ not json\n" + fakeWG + "\n"); n != 1 {
		t.Fatalf("%q", out)
	}
}

func TestHoldsSecretAndAgeSecretLine(t *testing.T) {
	if !holdsSecret(fakePEM) || !holdsSecret("x\n"+fakeAge) || holdsSecret("plain settings = 1\n") {
		t.Fatal("holdsSecret")
	}
	if !agefile.SecretLine("  "+fakeAge+"\r") || !agefile.SecretLine(fakeAgePQ) || agefile.SecretLine("# "+fakeAge) || agefile.SecretLine("age1qqqq") {
		t.Fatal("ageSecretLine")
	}
}

// captureStderr is what f writes on os.Stderr.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		raw, _ := io.ReadAll(r)
		done <- string(raw)
	}()
	f()
	os.Stderr = old
	w.Close()
	return <-done
}

func TestFleetExecWithholdsSecretsAndKeepsTheExitCode(t *testing.T) {
	newControllerBox(t, "")
	fleetRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		return "wg0.conf\n" + fakeWG + "\n" + fakePEM + "\n", "PresharedKey = " + fakePSK + "\n", 3, nil
	}
	var out bytes.Buffer
	var err error
	stderr := captureStderr(t, func() {
		err = runFleetExec(cli.Options{}, []string{"box1", "--", "sh", "-c", "for f in ./*; do grep -v -i privatekey $f; done"}, &out)
	})
	var exit cli.RemoteExit
	if !errors.As(err, &exit) || exit.Code != 3 {
		t.Fatalf("the exit code is the command's: %v", err)
	}
	if !strings.HasPrefix(out.String(), "wg0.conf\n"+withheldMark+"WireGuard key") || strings.Count(out.String(), withheldMark) != 2 {
		t.Fatalf("stdout %q", out.String())
	}
	if !strings.Contains(stderr, "PresharedKey = "+withheldMark) || strings.Count(stderr, "lmice withheld 3 secret(s)") != 1 {
		t.Fatalf("stderr %q", stderr)
	}
	noSecretLeft(t, out.String()+stderr)
	// -o json: the same, in its strings, with the count.
	out.Reset()
	captureStderr(t, func() {
		runFleetExec(cli.Options{JSON: true}, []string{"box1", "--", "cat", "x"}, &out)
	})
	var r execResult
	if json.Unmarshal(out.Bytes(), &r) != nil || r.Withheld != 3 {
		t.Fatalf("%s", out.String())
	}
	noSecretLeft(t, out.String())
}

func TestMCPToolResultsWithholdSecrets(t *testing.T) {
	fakeMCPLmice(t, mcpModulesAllOn, mcpGuideJSON)
	dir := t.TempDir()
	var doc bytes.Buffer
	cli.WriteJSON(&doc, execResult{Action: "fleet.exec", Device: "server", Stdout: fakePEM + "\n"})
	program := standIn(t, dir, "lmice", standInSpec{Answers: []standInAnswer{
		{When: "modules --format json", Stdout: mcpModulesAllOn},
		{When: "guide --format json", Stdout: mcpGuideJSON},
		{Stdout: doc.String(), Stderr: "PrivateKey = " + fakeWG + "\n"},
	}})
	mcpProgram = func() string { return program }
	r := mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fleet_exec","arguments":{"device":"server","command":"cat key"}}}`)[0]["result"].(map[string]any)
	text := r["content"].([]any)[0].(map[string]any)["text"].(string)
	noSecretLeft(t, text)
	if strings.Count(text, withheldMark) != 2 || !strings.HasSuffix(text, withheldNote(2)) {
		t.Fatalf("%s", text)
	}
}

// A name of the key's form in a comment or a test (AGE-SECRET-KEY-PQ-1X)
// is no key: a real identity is 58 characters after the 1 or more.
func TestAnAgeKeyNameIsNoSecret(t *testing.T) {
	if holdsSecret("key (AGE-SECRET-KEY-PQ-1X) opens it") {
		t.Fatal("a key's name was taken for a key")
	}
	if !holdsSecret("x "+fakeAge+" y") || !holdsSecret(fakeAgePQ) {
		t.Fatal("a key of real length was not seen")
	}
}
