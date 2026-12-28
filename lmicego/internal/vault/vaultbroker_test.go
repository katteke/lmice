package vault

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestVaultBrokerHelperServes is the broker the test below starts: this
// test binary again, in the vault owner's home, as a person who said yes.
func TestVaultBrokerHelperServes(t *testing.T) {
	socket := os.Getenv("LMICE_BROKER_SOCKET")
	if socket == "" {
		t.Skip("started by TestVaultBrokerServesAnotherAccount")
	}
	// The test binary gives itself a home of its own; the owner's is this.
	setTestHome(t, os.Getenv("LMICE_BROKER_HOME"))
	vaultTestStubs(t, os.Getenv("LMICE_BROKER_HOME"), true)
	// The test's own web server: trusted by its certificate, on its port.
	if cert := os.Getenv("LMICE_BROKER_CERT"); cert != "" {
		der, _ := base64.StdEncoding.DecodeString(cert)
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(parsed)
		vaultHTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		vaultHTTPSPort = os.Getenv("LMICE_BROKER_PORT")
	}
	if err := Serve(cli.Options{Yes: true}, socket, os.Getenv("LMICE_BROKER_SIGN"), os.Stdout); err != nil {
		t.Fatal(err)
	}
}

// socketDir is a folder for a test's socket: short (a socket's path has
// 108 bytes at most), in TEMP or LMICE_TEST_SOCKETS. A process of a
// packaged app (a coding agent's desktop app) cannot bind or connect a
// socket in AppData, which Windows redirects for it: there the test is
// skipped unless LMICE_TEST_SOCKETS names a folder outside AppData.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("LMICE_TEST_SOCKETS"), "lmb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// TEMP may let a group in (a coding agent's sandbox users), which the
	// broker rightly refuses: the folder is closed to all but this account
	// and SYSTEM, as its fix says.
	if runtime.GOOS == "windows" {
		me, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("icacls", dir, "/inheritance:r", "/grant:r", "*"+me.Uid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F").CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v %s", err, out)
		}
	}
	probe := filepath.Join(dir, "probe.sock")
	ln, err := net.Listen("unix", probe)
	if err == nil {
		defer ln.Close()
		go func() {
			if c, err := ln.Accept(); err == nil {
				c.Close()
			}
		}()
		var c net.Conn
		if c, err = net.Dial("unix", probe); err == nil {
			c.Close()
		}
	}
	if err != nil {
		t.Skipf("a Unix socket does not work in %s (%v): run with LMICE_TEST_SOCKETS set to a folder outside AppData", dir, err)
	}
	ln.Close()
	os.Remove(probe)
	return dir
}

// brokerOwner makes the owner's vault in a home of its own and starts the
// broker there; the test goes on as the agent, in another home.
func brokerOwner(t *testing.T) (owner, agent, socket string) {
	t.Helper()
	owner = vaultTestSetup(t, true)
	vaultAddTestSecret(t, "pc1", "s3cret-Value!", "--user", "admin")
	person := Person
	Person = func() bool { return true }
	if _, err := vaultCmd(t, `{"password":"pw-2","totp":"JBSWY3DPEHPK3PXP"}`, "add", "work/site", "--user", "me", "--domain", "site.example", "--stdin", "json", "-y"); err != nil {
		t.Fatal(err)
	}
	if _, err := vaultCmd(t, brokerToken+"\n", "add", "work/api", "--domain", "127.0.0.1", "-y"); err != nil {
		t.Fatal(err)
	}
	var extra []string
	if brokerSignKey != nil {
		if err := Store("work", "release", Payload{Password: brokerSignKey.Secret()}, Meta{Kind: "signing", Ask: true}); err != nil {
			t.Fatal(err)
		}
		extra = append(extra, "LMICE_BROKER_SIGN=work/release")
	}
	Person = person
	socket = filepath.Join(socketDir(t), "vault.sock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestVaultBrokerHelperServes$")
	cmd.Env = append(os.Environ(), "HOME="+owner, "USERPROFILE="+owner, "LMICE_BROKER_SOCKET="+socket, "LMICE_BROKER_HOME="+owner, "LINUXMICE_AUDIT_LOG="+filepath.Join(owner, "audit.jsonl"))
	cmd.Env = append(cmd.Env, extra...)
	if brokerServer != nil {
		cmd.Env = append(cmd.Env, "LMICE_BROKER_CERT="+base64.StdEncoding.EncodeToString(brokerServer.Certificate().Raw), "LMICE_BROKER_PORT="+brokerServer.URL[strings.LastIndex(brokerServer.URL, ":")+1:])
	}
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		if conn, err := net.Dial("unix", socket); err == nil {
			conn.Close()
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("the broker did not start:\n%s", log.String())
		}
	}
	agent = t.TempDir()
	setTestHome(t, agent)
	Person = func() bool { return false }
	if _, err := vaultCmd(t, "", "broker", socket, "-y"); err != nil {
		t.Fatal(err)
	}
	return owner, agent, socket
}

// brokerToken is a token with the characters a site escapes when it echoes
// one; brokerServer echoes it back in those forms.
const brokerToken = "tok/1&2<3 x+y"

var brokerServer *httptest.Server

func brokerEchoServer(t *testing.T) {
	t.Helper()
	brokerServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		quoted, _ := json.Marshal(token)
		lower := strings.ToLower(vaultURLEncode(token))
		fmt.Fprintf(w, "json=%s slash=%s lower=%s query=%s html=%s bytes=\xff\x00", quoted, strings.ReplaceAll(string(quoted), "/", `\/`), lower, url.QueryEscape(token), strings.ReplaceAll(strings.ReplaceAll(token, "&", "&amp;"), "<", "&lt;"))
	}))
	t.Cleanup(func() { brokerServer.Close(); brokerServer = nil })
}

// asOwner runs f in the owner's home, as the owner at a terminal.
func asOwner(t *testing.T, owner, agent string, f func()) {
	t.Helper()
	setTestHome(t, owner)
	Person = func() bool { return true }
	f()
	setTestHome(t, agent)
	Person = func() bool { return false }
}

func TestVaultBrokerServesAnotherAccount(t *testing.T) {
	if os.Getenv("LMICE_VAULT_HELPER") == "1" || os.Getenv("LMICE_BROKER_SOCKET") != "" {
		return
	}
	brokerEchoServer(t)
	owner, agent, socket := brokerOwner(t)

	if out, err := vaultCmd(t, ""); err != nil || !strings.Contains(out, "vault broker for other vaults: "+socket) {
		t.Fatalf("the agent's list: %q %v", out, err)
	}
	out, err := vaultCmd(t, "", "code", "work/site")
	if err != nil || !regexp.MustCompile(`^\d{6}\n$`).MatchString(out) {
		t.Fatalf("a one-time code through the broker: %q %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(agent, ".local", "share", "linuxmice", "vault", "work")); err == nil {
		t.Error("the agent's account got vault files")
	}

	command := []string{"--", os.Args[0], "-test.run=^TestVaultHelperPrints$"}
	if _, err := vaultCmd(t, "", append([]string{"run", "--env", "PASSWORD=work/pc1"}, command...)...); err == nil || !strings.Contains(err.Error(), "may not be used for run") || !strings.Contains(err.Error(), "(the vault broker)") {
		t.Fatalf("run without the owner's run use: %v", err)
	}
	asOwner(t, owner, agent, func() {
		if _, err := vaultCmd(t, "", "uses", "work/pc1", "run", "-y"); err != nil {
			t.Fatal(err)
		}
	})
	t.Setenv("LMICE_VAULT_HELPER", "1")
	out, err = vaultCmd(t, "", append([]string{"run", "--env", "PASSWORD=work/pc1"}, command...)...)
	if err != nil || strings.Contains(out, "s3cret") || !strings.Contains(out, "plain=[vault:work/pc1]") {
		t.Fatalf("run through the broker: %q %v", out, err)
	}
	t.Setenv("LMICE_VAULT_HELPER", "")

	if _, err := vaultCmd(t, "", "http", "work/site", "https://elsewhere.example/v1"); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
		t.Fatalf("a web request to another site: %v", err)
	}
	// A web request made in the owner's account: the answer comes back
	// byte for byte, every echoed form of the token scrubbed.
	out, err = vaultCmd(t, "", "http", "work/api", brokerServer.URL+"/v1/me")
	if err != nil || strings.Contains(out, "tok") || strings.Count(out, "[vault:work/api]") != 5 || !strings.Contains(out, "bytes=\xff\x00") || !strings.HasSuffix(out, "[http 200]\n") {
		t.Fatalf("http through the broker: %q %v", out, err)
	}
	// The one-time code's seed and the note are not an agent's, in a run.
	if _, err := vaultCmd(t, "", append([]string{"run", "--env", "SEED=work/site:totp"}, command...)...); err == nil || !strings.Contains(err.Error(), "owner's to read") {
		t.Fatalf("the seed in a run: %v", err)
	}

	// The owner's settings hold for every caller: ask first, never.
	asOwner(t, owner, agent, func() {
		if _, err := vaultCmd(t, "", "ask", "work/site", "on", "-y"); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := vaultCmd(t, "", "code", "work/site"); err == nil || !strings.Contains(err.Error(), "only a person at a terminal answers") {
		t.Fatalf("asks first: %v", err)
	}
	asOwner(t, owner, agent, func() {
		if _, err := vaultCmd(t, "", "agents", "work", "never", "-y"); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := vaultCmd(t, "", append([]string{"run", "--env", "PASSWORD=work/pc1"}, command...)...); err == nil || !strings.Contains(err.Error(), "may not use the work vault") {
		t.Fatalf("a vault set to never: %v", err)
	}
	// Nothing of a secret it may not use, not even its sites.
	if _, err := vaultCmd(t, "", "http", "work/site", "https://elsewhere.example/v1"); err == nil || !strings.Contains(err.Error(), "may not use the work vault") || strings.Contains(err.Error(), "site.example") {
		t.Fatalf("the sites of a secret it may not use: %v", err)
	}

	// Nothing but code, http, run, held and sign crosses, and only lmice's own requests.
	for _, req := range []BrokerRequest{{Op: "show", Secret: "work/pc1"}, {Op: "uses", Secret: "work/pc1"}} {
		if _, err := BrokerCall(socket, req, 10*time.Second); err == nil || !strings.Contains(err.Error(), "answers code, http, run, held and sign") || cli.ExitCode(err) != 2 {
			t.Errorf("%s through the broker: %v", req.Op, err)
		}
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("not json\n"))
	var reply vaultBrokerReply
	json.NewDecoder(conn).Decode(&reply)
	conn.Close()
	if reply.Error == "" || !reply.Usage {
		t.Errorf("a request lmice can't read: %+v", reply)
	}

	log, _ := os.ReadFile(filepath.Join(owner, "audit.jsonl"))
	for _, want := range []string{"an agent through the vault broker was handed work/pc1", "a one-time code of work/site given to an agent through the vault broker"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("the owner's change log lacks %q:\n%s", want, log)
		}
	}
	for _, value := range []string{"s3cret", "pw-2", "JBSWY3DP", "tok/1"} {
		if strings.Contains(string(log), value) {
			t.Errorf("a value is in the owner's change log: %s", value)
		}
	}
	if !regexp.MustCompile(`used work/api for GET 127\.0\.0\.1(:\d+)?/v1/me`).Match(log) {
		t.Errorf("the owner's change log lacks the web request:\n%s", log)
	}
}

func TestVaultServeRefuses(t *testing.T) {
	home := vaultTestSetup(t, true)
	// The folder check is its own test's (below): here every folder passes
	// it but the one named.
	private := vaultSocketPrivate
	t.Cleanup(func() { vaultSocketPrivate = private })
	open := filepath.Join(t.TempDir(), "open")
	vaultSocketPrivate = func(path string) error {
		if path == open {
			return errors.New(path + " lets the group S-1-5-11 in")
		}
		return nil
	}
	if err := Serve(cli.Options{Yes: true}, "relative.sock", "", new(bytes.Buffer)); cli.ExitCode(err) != 2 {
		t.Errorf("a relative socket: %v", err)
	}
	outside := t.TempDir()
	if err := Serve(cli.Options{Yes: true}, filepath.Join(outside, "v.sock"), "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "no vault to serve") {
		t.Errorf("no vault: %v", err)
	}
	vaultAddTestSecret(t, "pc1", "value-1")
	if err := os.WriteFile(filepath.Join(outside, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Serve(cli.Options{Yes: true}, filepath.Join(outside, "file", "v.sock"), "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "is not a folder") {
		t.Errorf("a file as its folder: %v", err)
	}
	if err := Serve(cli.Options{Yes: true}, filepath.Join(outside, "a", "b", "v.sock"), "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "not the folders above it") {
		t.Errorf("two folders to make: %v", err)
	}
	if err := Serve(cli.Options{Yes: true}, filepath.Join(home, "x", "v.sock"), "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "inside your profile") {
		t.Errorf("a missing folder in the profile: %v", err)
	}
	// A missing folder is part of the question, and made only on a yes.
	if err := Serve(cli.Options{}, filepath.Join(outside, "new", "v.sock"), "", new(bytes.Buffer)); cli.ExitCode(err) != 3 {
		t.Errorf("a missing folder without -y: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); err == nil {
		t.Error("the folder was made without a yes")
	}
	if err := os.MkdirAll(filepath.Join(home, "share"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Serve(cli.Options{Yes: true}, filepath.Join(home, "share", "v.sock"), "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "inside your profile") {
		t.Errorf("a folder in the profile: %v", err)
	}
	Person = func() bool { return false }
	if err := Serve(cli.Options{Yes: true}, filepath.Join(outside, "v.sock"), "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "owner's to set") {
		t.Errorf("an agent starting it: %v", err)
	}
	Person = func() bool { return true }
	if err := Serve(cli.Options{}, filepath.Join(outside, "v.sock"), "", new(bytes.Buffer)); cli.ExitCode(err) != 3 {
		t.Errorf("without -y: %v", err)
	}
	notSocket := filepath.Join(outside, "v.sock")
	if err := os.WriteFile(notSocket, []byte("a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Serve(cli.Options{Yes: true}, notSocket, "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Errorf("a file where the socket goes: %v", err)
	}
	if data, _ := os.ReadFile(notSocket); string(data) != "a file" {
		t.Error("the file was touched")
	}
	os.Mkdir(open, 0o700)
	if err := Serve(cli.Options{Yes: true}, filepath.Join(open, "v.sock"), "", new(bytes.Buffer)); err == nil || !strings.Contains(err.Error(), "S-1-5-11") {
		t.Errorf("a folder other accounts reach: %v", err)
	}
	if _, err := os.Stat(filepath.Join(open, "v.sock")); err == nil {
		t.Error("a socket was made in it")
	}
}

func TestVaultBrokerSettingIsAsked(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "pc1", "value-1")
	if _, err := vaultCmd(t, "", "broker", "relative"); cli.ExitCode(err) != 2 {
		t.Errorf("a relative path: %v", err)
	}
	socket := filepath.Join(t.TempDir(), "v.sock")
	if _, err := vaultCmd(t, "", "broker", socket); cli.ExitCode(err) != 3 {
		t.Errorf("without -y: %v", err)
	}
	if out, err := vaultCmd(t, "", "broker", socket, "-y"); err != nil || !strings.Contains(out, "go to "+socket) {
		t.Fatalf("set: %q %v", out, err)
	}
	if c, _ := ReadConfig(); c.Broker != socket {
		t.Fatalf("not kept: %+v", c)
	}
	if _, err := vaultCmd(t, "", "code", "other/pc1"); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("no broker running: %v", err)
	}
	// A vault of its own is never asked of the broker, and a run takes one
	// kind or the other.
	if _, err := vaultCmd(t, "", "code", "work/pc1"); err != nil && strings.Contains(err.Error(), "broker") {
		t.Errorf("a vault of its own went to the broker: %v", err)
	}
	if _, err := vaultCmd(t, "", "run", "--env", "A=work/pc1", "--env", "B=other/x", "--", "tool"); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "not both") {
		t.Errorf("a run mixing both: %v", err)
	}
	if out, err := vaultCmd(t, "", "broker", "off", "-y"); err != nil || !strings.Contains(out, "forgotten") {
		t.Fatalf("off: %q %v", out, err)
	}
	if c, _ := ReadConfig(); c.Broker != "" {
		t.Fatalf("still kept: %+v", c)
	}
}

func TestVaultACLVerdict(t *testing.T) {
	owner, agents := "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	ok := []vaultACE{{0, owner, true}, {0, "S-1-5-18", false}, {0, "S-1-5-32-544", false}, {0, "S-1-3-0", false}, {0, agents, true}, {1, "S-1-1-0", false}}
	if err := vaultACLVerdict("d", vaultSecurity{Owner: owner, ACEs: ok}, owner); err != nil {
		t.Errorf("the owner, SYSTEM, Administrators and the agents' account: %v", err)
	}
	with := func(ace vaultACE) []vaultACE { return append(append([]vaultACE{}, ok...), ace) }
	for name, sd := range map[string]vaultSecurity{
		"no access list":      {Owner: owner, NullDACL: true},
		"another owner":       {Owner: agents, ACEs: ok},
		"Users":               {Owner: owner, ACEs: with(vaultACE{0, "S-1-5-32-545", false})},
		"Authenticated Users": {Owner: owner, ACEs: with(vaultACE{0, "S-1-5-11", false})},
		"two other accounts":  {Owner: owner, ACEs: with(vaultACE{0, "S-1-5-21-1-2-3-1003", true})},
		"an unread kind":      {Owner: owner, ACEs: with(vaultACE{Type: 5})},
	} {
		if err := vaultACLVerdict("d", sd, owner); err == nil {
			t.Errorf("%s: let in", name)
		}
	}
}

// The real access lists: a new temporary folder is the owner's alone; one
// open to every account is refused.
func TestVaultSocketPrivateReadsTheSystem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "share")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := vaultSocketPrivateOS(dir); err != nil {
			t.Fatalf("a folder of the owner's alone: %v", err)
		}
		os.Chmod(dir, 0o777)
		if err := vaultSocketPrivateOS(dir); err == nil {
			t.Error("a folder open to all was let in")
		}
		return
	}
	// A folder's own list: the owner and SYSTEM, nothing inherited (a
	// Temp folder may let others in: a sandbox's group, another account).
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	icacls := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("icacls", append([]string{dir}, args...)...).CombinedOutput(); err != nil {
			t.Skipf("icacls: %v %s", err, out)
		}
	}
	icacls("/inheritance:r", "/grant:r", "*"+me.Uid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
	if err := vaultSocketPrivateOS(dir); err != nil {
		t.Fatalf("a folder of the owner's alone: %v", err)
	}
	icacls("/grant", "*S-1-1-0:(R)")
	if err := vaultSocketPrivateOS(dir); err == nil || !strings.Contains(err.Error(), "S-1-1-0") {
		t.Errorf("a folder open to Everyone: %v", err)
	}
	icacls("/remove:g", "*S-1-1-0")
	icacls("/grant", "*S-1-5-32-545:(OI)(CI)RX")
	if err := vaultSocketPrivateOS(dir); err == nil || !strings.Contains(err.Error(), "S-1-5-32-545") {
		t.Errorf("a folder open to Users: %v", err)
	}
}

func TestVaultSiteIsExact(t *testing.T) {
	sites := []string{"app.example", "www.other.example"}
	for host, want := range map[string]bool{"app.example": true, "www.app.example": true, "other.example": true, "tenant.app.example": false, "evilapp.example": false, "example": false} {
		if got := vaultSiteMatches(host, sites); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
}

func TestVaultVariantsCatchEscapedForms(t *testing.T) {
	value := "a/b&c<d e"
	var out bytes.Buffer
	var forms [][2]string
	for _, f := range vaultVariants(value, "") {
		forms = append(forms, [2]string{f, "[x]"})
	}
	quoted, _ := json.Marshal(value)
	vaultScrub(strings.NewReader(fmt.Sprintf("%s %s %s %s %s\n", value, quoted, strings.ReplaceAll(string(quoted), "/", `\/`), strings.ToLower(vaultURLEncode(value)), "a/b&amp;c&lt;d e")), &out, forms)
	if strings.Contains(out.String(), "a/b") || strings.Contains(out.String(), "a%2") || strings.Count(out.String(), "[x]") != 5 {
		t.Errorf("%q", out.String())
	}
}

// A value that holds another secret's value is scrubbed whole: the forms
// of all secrets go longest first, not one secret after another.
func TestVaultScrubTakesTheLongestValueFirstAcrossSecrets(t *testing.T) {
	forms := [][2]string{{"alice", "[vault:v/user]"}, {"alice2024!x", "[vault:v/pass]"}}
	var out bytes.Buffer
	vaultScrub(strings.NewReader("pw=alice2024!x user=alice\n"), &out, forms)
	if got := out.String(); got != "pw=[vault:v/pass] user=[vault:v/user]\n" {
		t.Errorf("%q", got)
	}
	if forms[0][0] != "alice" {
		t.Error("the caller's forms were reordered")
	}
}

func TestLimitedWriterCuts(t *testing.T) {
	w := limitedWriter{limit: 10}
	w.Write([]byte("0123456"))
	w.Write([]byte("789abc"))
	w.Write([]byte("more"))
	if got := w.String(); !strings.HasPrefix(got, "0123456789\n(cut at") || strings.Count(got, "cut at") != 1 {
		t.Errorf("%q", got)
	}
}
