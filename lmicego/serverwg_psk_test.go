package main

import (
	"encoding/base64"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testPSK and testOtherPSK stand in for preshared keys (wg genpsk's form).
const (
	testPSK      = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	testOtherPSK = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
)

// serverScriptAwk is one awk program the server script keeps in a
// variable (NAME='...').
func serverScriptAwk(t *testing.T, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(serverSetupScript, "\n"+name+"='")
	if !ok {
		t.Fatalf("no %s in the server script", name)
	}
	prog, _, ok := strings.Cut(rest, "'\n")
	if !ok {
		t.Fatalf("%s does not end", name)
	}
	return prog
}

// runAwk runs prog over files (- reads stdin) with vars (-v NAME=VALUE).
func runAwk(t *testing.T, prog, stdin string, vars []string, files ...string) (string, int) {
	t.Helper()
	awk, err := exec.LookPath("awk")
	if err != nil {
		t.Skip("no awk here")
	}
	var args []string
	for _, v := range vars {
		args = append(args, "-v", v)
	}
	cmd := exec.Command(awk, append(append(args, prog), files...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	code := 0
	if e, ok := err.(*exec.ExitError); ok {
		code = e.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

func writeTemp(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The hub's file with preshared keys: the laptop's under its PublicKey, the
// phone's above it (as a hand-edited file may have it), and a removed
// member's commented out.
var testHubWithPSK = strings.Join([]string{
	"[Interface]",
	"Address = 10.78.0.1/24",
	"ListenPort = 51820",
	"PostUp = wg set %i private-key /etc/wireguard/%i.key",
	"",
	"# laptop (admin, lmice server members add, 2026-11-16)",
	"[Peer]",
	"PublicKey = " + testLaptopKey,
	"PresharedKey = " + testPSK,
	"AllowedIPs = 10.78.0.2/32",
	"",
	"# removed 2026-11-16: # old (lmice server members add, 2026-11-16)",
	"# removed 2026-11-16: [Peer]",
	"# removed 2026-11-16: PublicKey = " + testHubKey,
	"# removed 2026-11-16: PresharedKey = " + testOtherPSK,
	"# removed 2026-11-16: AllowedIPs = 10.78.0.3/32",
	"",
	"# phone (lmice server members add, 2026-11-16)",
	"[Peer]",
	"  presharedkey= " + testOtherPSK,
	"PublicKey = " + testPhoneKey,
	"AllowedIPs = 10.78.0.4/32",
	"",
}, "\n")

// The facts name each live member with a preshared key, by its public key
// alone: never the key, never a removed member.
func TestServerPSKList(t *testing.T) {
	c := writeTemp(t, "lmice0.conf", testHubWithPSK)
	out, code := runAwk(t, serverScriptAwk(t, "psk_list_awk"), "", nil, c)
	if code != 0 || out != testLaptopKey+"\n"+testPhoneKey+"\n" {
		t.Errorf("exit %d:\n%s", code, out)
	}
	for _, secret := range []string{testPSK, testOtherPSK} {
		if strings.Contains(out, secret) {
			t.Errorf("a preshared key in the facts:\n%s", out)
		}
	}
	// Without one: nothing.
	c = writeTemp(t, "plain.conf", strings.Join(testHubConf, "\n")+"\n")
	if out, _ := runAwk(t, serverScriptAwk(t, "psk_list_awk"), "", nil, c); out != "" {
		t.Errorf("%q", out)
	}
	// parseServerFacts marks the members its wg_psk lines name.
	f := testHubFacts("wg_psk=" + testPhoneKey)
	for _, m := range f.hub.members {
		if m.PresharedKey == nil || *m.PresharedKey != (m.Name == "phone") {
			t.Errorf("%s: %v", m.Name, m.PresharedKey)
		}
	}
	if f.hub.secret {
		t.Error("a preshared key is not a private key: remove and move still rewrite the file")
	}
}

// Removing a member rewrites the hub's file from lmice-go's copy, which has
// no key lines: every other live member's preshared key comes back under
// its PublicKey, the removed one's does not.
func TestServerPSKKeptThroughARewrite(t *testing.T) {
	c := writeTemp(t, "lmice0.conf", testHubWithPSK)
	// lmice-go's rewrite: the file without key lines, the phone commented out.
	var rewrite []string
	for _, l := range strings.Split(testHubWithPSK, "\n") {
		if strings.Contains(strings.ToLower(l), "presharedkey") && !strings.HasPrefix(l, "#") {
			continue
		}
		rewrite = append(rewrite, l)
	}
	text := strings.Join(rewrite, "\n")
	text = strings.Replace(text, "# phone (", "# removed 2026-12-03: # phone (", 1)
	text = strings.Replace(text, "[Peer]\nPublicKey = "+testPhoneKey, "# removed 2026-12-03: [Peer]\n# removed 2026-12-03: PublicKey = "+testPhoneKey, 1)
	out, code := runAwk(t, serverScriptAwk(t, "psk_keep_awk"), text, nil, c, "-")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out, "PublicKey = "+testLaptopKey+"\nPresharedKey = "+testPSK+"\nAllowedIPs = 10.78.0.2/32") {
		t.Errorf("the laptop's key is not back:\n%s", out)
	}
	if strings.Count(out, testOtherPSK) != 1 || !strings.Contains(out, "# removed 2026-11-16: PresharedKey = "+testOtherPSK) {
		t.Errorf("the removed phone's key came back, or the old removed lines changed:\n%s", out)
	}
	if strings.Count(out, "PresharedKey") != 2 {
		t.Errorf("%s", out)
	}
	// A file with none: the rewrite as it is.
	c = writeTemp(t, "plain.conf", strings.Join(testHubConf, "\n")+"\n")
	plain := strings.Join(testHubConf, "\n") + "\n"
	if out, _ := runAwk(t, serverScriptAwk(t, "psk_keep_awk"), plain, nil, c, "-"); out != plain {
		t.Errorf("%q", out)
	}
}

// members psk puts the new key in the one member's [Peer], in place of the
// one it had wherever in the section it stood, and nowhere else; an unknown
// key changes nothing and fails.
func TestServerPSKPut(t *testing.T) {
	c := writeTemp(t, "lmice0.conf", testHubWithPSK)
	const newPSK = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
	key := writeTemp(t, "psk", newPSK+"\n")
	out, code := runAwk(t, serverScriptAwk(t, "psk_put_awk"), "", []string{"k=" + testPhoneKey}, key, c)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "[Peer]\nPublicKey = "+testPhoneKey+"\nPresharedKey = "+newPSK+"\nAllowedIPs = 10.78.0.4/32") {
		t.Errorf("%s", out)
	}
	if strings.Contains(out, "presharedkey= "+testOtherPSK) || !strings.Contains(out, "PublicKey = "+testLaptopKey+"\nPresharedKey = "+testPSK) || !strings.Contains(out, "# removed 2026-11-16: PresharedKey = "+testOtherPSK) {
		t.Errorf("the phone's old key stayed, or another member's changed:\n%s", out)
	}
	if want := strings.Count(testHubWithPSK, "\n"); strings.Count(out, "\n") != want {
		t.Errorf("%d lines, want %d:\n%s", strings.Count(out, "\n"), want, out)
	}
	// A member without one gets one.
	plain := writeTemp(t, "plain.conf", strings.Join(testHubConf, "\n")+"\n")
	out, code = runAwk(t, serverScriptAwk(t, "psk_put_awk"), "", []string{"k=" + testLaptopKey}, key, plain)
	if code != 0 || !strings.Contains(out, "PublicKey = "+testLaptopKey+"\nPresharedKey = "+newPSK+"\nAllowedIPs") || strings.Count(out, "PresharedKey") != 1 {
		t.Errorf("exit %d:\n%s", code, out)
	}
	// A removed member's key is no live [Peer].
	if _, code := runAwk(t, serverScriptAwk(t, "psk_put_awk"), "", []string{"k=" + testHubKey}, key, plain); code == 0 {
		t.Error("a removed member got a key")
	}
}

// members add with PSK=yes: the key is made by wg genpsk, goes to the hub's
// file and to wg set through a root-only file, comes back once as psk=, and
// is on no command line; the file is removed after.
func TestServerMemberAddMakesAPSK(t *testing.T) {
	needsPOSIXShell(t)
	if os.Getuid() == 0 {
		t.Skip("as root the script runs its commands without sudo")
	}
	dir := t.TempDir()
	bin, log, appended, kept := filepath.Join(dir, "bin"), filepath.Join(dir, "log"), filepath.Join(dir, "appended"), filepath.Join(dir, "kept")
	os.Mkdir(bin, 0o755)
	sudo := `#!/bin/sh
[ "$1" = -n ] && shift
echo "$*" >> "` + log + `"
case "$1 $2" in
"true "*) exit 0 ;;
"test -f"|"test -e") case "$3" in /etc/wireguard/lmice0.conf) exit 0 ;; esac; exit 1 ;;
"wg show") echo ` + testHubKey + ` ;;
"awk "*) exit 1 ;;
"mktemp "*) echo /etc/wireguard/.lmice0.psk.abc123 ;;
"tee -a") cat >> "` + appended + `" ;;
"tee /etc/wireguard/.lmice0.psk.abc123") cat > "` + kept + `" ;;
"tee "*) cat >/dev/null ;;
"ufw show") echo "ufw allow in on lmice0" ;;
esac
exit 0
`
	os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755)
	os.WriteFile(filepath.Join(bin, "wg"), []byte("#!/bin/sh\necho \"wg $*\" >> \""+log+"\"\n[ \"$1\" = genpsk ] && echo "+testPSK+"\nexit 0\n"), 0o755)
	block := serverMemberBlock("laptop", "admin", "", "@KEY@", "10.78.0.2", "", "2026-12-03")
	vars := serverVars("member-add", "lmice0", "", "2026-12-03", nil,
		"MEMBER=laptop", "ADDR=10.78.0.2", "KEY="+testLaptopKey, "PEER_IPS=10.78.0.2/32",
		"BLOCK="+base64.StdEncoding.EncodeToString([]byte(block)), "ADMINFLAG=no", "PSK=yes")
	cmd := exec.Command("sh", "-c", vars+serverSetupScript)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	b, _ := os.ReadFile(log)
	calls := string(b)
	if !strings.Contains(string(out), "psk="+testPSK+"\n") || !strings.Contains(string(out), "added=laptop") {
		t.Fatalf("%s\ncalls:\n%s", out, calls)
	}
	a, _ := os.ReadFile(appended)
	if !strings.HasSuffix(string(a), "[Peer]\nPublicKey = "+testLaptopKey+"\nAllowedIPs = 10.78.0.2/32\nPresharedKey = "+testPSK+"\n") {
		t.Errorf("the hub's file got:\n%s", a)
	}
	if k, _ := os.ReadFile(kept); string(k) != testPSK+"\n" {
		t.Errorf("the key file got %q", k)
	}
	for _, want := range []string{"mktemp /etc/wireguard/.lmice0.psk.XXXXXX", "wg set lmice0 peer " + testLaptopKey + " allowed-ips 10.78.0.2/32 preshared-key /etc/wireguard/.lmice0.psk.abc123", "rm -f /etc/wireguard/.lmice0.psk.abc123"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, testPSK) {
		t.Errorf("the preshared key on a command line:\n%s", calls)
	}
	// PSK=no: no key made, none in the file.
	os.Remove(appended)
	os.Remove(log)
	cmd = exec.Command("sh", "-c", strings.Replace(vars, "PSK=yes", "PSK=no", 1)+serverSetupScript)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, _ = cmd.CombinedOutput()
	b, _ = os.ReadFile(log)
	a, _ = os.ReadFile(appended)
	if strings.Contains(string(out), "psk=") || strings.Contains(string(a), "PresharedKey") || strings.Contains(string(b), "genpsk") || strings.Contains(string(b), "preshared-key") {
		t.Errorf("%s\n%s\n%s", out, a, b)
	}
}

// members psk takes a member's name and nothing of add's; it shows the key,
// so never in an agent's shell, and never through -o json or a pipe.
func TestServerPSKVerb(t *testing.T) {
	a, err := parseServerMembersArgs([]string{"psk", "laptop", "--private", "lmice0"})
	if err != nil || a.verb != "psk" || a.name != "laptop" {
		t.Errorf("%+v %v", a, err)
	}
	for _, args := range [][]string{{"psk"}, {"psk", "laptop", "--key", testLaptopKey}, {"psk", "laptop", "--location", "north"}, {"psk", "laptop", "--admin"}} {
		if _, err := parseServerMembersArgs(args); err == nil {
			t.Errorf("%v: no usage error", args)
		}
	}
	for _, e := range cli.AgentEnv {
		t.Setenv(e.Name, "")
	}
	err = serverMembersRun(cli.Options{}, []string{"psk", "laptop"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "own terminal, outside the agent") {
		t.Errorf("%v", err)
	}
	for _, e := range cli.AgentEnv {
		os.Unsetenv(e.Name)
	}
	err = serverMembersRun(cli.Options{JSON: true}, []string{"psk", "laptop"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "only in a terminal you are looking at") {
		t.Errorf("%v", err)
	}
	if serverShowsSecret(cli.Options{}) {
		t.Error("a test's stdin is no terminal")
	}
}

// The list says which members have no preshared key, where root read it.
func TestServerPSKInTheList(t *testing.T) {
	f := testHubFacts("wg_psk=" + testLaptopKey)
	r := ServerMembersReport{Device: "vps", Private: "lmice0", Members: f.hub.members}
	text := textServerMembers(r)
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "laptop") && strings.Contains(l, "no preshared key") {
			t.Errorf("%s", l)
		}
		if strings.HasPrefix(strings.TrimSpace(l), "phone") && !strings.Contains(l, "no preshared key") {
			t.Errorf("%s", l)
		}
	}
}

// members psk --stdin: the member's own key is put in its [Peer] of the
// hub's file and given to wg set as a file, and shown nowhere: not in the
// script's output, not on a command line.
func TestServerPSKGivenIsPutAndNotShown(t *testing.T) {
	needsPOSIXShell(t)
	if os.Getuid() == 0 {
		t.Skip("as root the script runs its commands without sudo")
	}
	dir := t.TempDir()
	bin, wgdir, log := filepath.Join(dir, "bin"), filepath.Join(dir, "wg"), filepath.Join(dir, "log")
	os.Mkdir(bin, 0o755)
	os.Mkdir(wgdir, 0o700)
	conf := "[Interface]\nAddress = 10.78.0.1/24\nListenPort = 51820\n\n[Peer]\nPublicKey = " + testLaptopKey + "\nAllowedIPs = 10.78.0.2/32\n"
	os.WriteFile(filepath.Join(wgdir, "lmice0.conf"), []byte(conf), 0o600)
	// sudo runs the command, /etc/wireguard being the test's own folder.
	sudo := `#!/bin/sh
[ "$1" = -n ] && shift
echo "$*" >> "` + log + `"
case "$1" in dd|wg) exit 0 ;; esac
for a in "$@"; do shift; set -- "$@" "$(printf '%s' "$a" | sed "s#/etc/wireguard#` + wgdir + `#g")"; done
exec "$@"
`
	os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755)
	os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	vars := serverVars("member-psk", "lmice0", "", "2026-12-03", nil, "MEMBER=laptop", "KEY="+testLaptopKey, "PSK_GIVEN="+testPSK)
	cmd := exec.Command("sh", "-c", vars+serverSetupScript+"\npsk_drop")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	b, _ := os.ReadFile(log)
	calls := string(b)
	if !strings.Contains(string(out), "psk_set=laptop") || strings.Contains(string(out), testPSK) {
		t.Fatalf("output:\n%s\ncalls:\n%s", out, calls)
	}
	got, _ := os.ReadFile(filepath.Join(wgdir, "lmice0.conf"))
	if !strings.HasSuffix(string(got), "PublicKey = "+testLaptopKey+"\nPresharedKey = "+testPSK+"\nAllowedIPs = 10.78.0.2/32\n") {
		t.Errorf("the hub's file:\n%s", got)
	}
	if !strings.Contains(calls, "wg set lmice0 peer "+testLaptopKey+" preshared-key "+wgdir+"/.lmice0.psk.") || strings.Contains(calls, testPSK) {
		t.Errorf("calls:\n%s", calls)
	}
	if baks, _ := filepath.Glob(filepath.Join(wgdir, "lmice0.conf.bak-2026-12-03")); len(baks) != 1 {
		t.Error("the old file was not kept")
	}
	// A given key that is not one changes nothing.
	for _, bad := range []string{"not;a-key", "not", testPSK[:43] + "A", testPSK + "A"} {
		os.WriteFile(filepath.Join(wgdir, "lmice0.conf"), []byte(conf), 0o600)
		cmd = exec.Command("sh", "-c", strings.Replace(vars, "PSK_GIVEN="+testPSK, "PSK_GIVEN="+shellQuote(bad), 1)+serverSetupScript)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ = cmd.CombinedOutput()
		got, _ = os.ReadFile(filepath.Join(wgdir, "lmice0.conf"))
		if !strings.Contains(string(out), "error=no preshared key") || string(got) != conf {
			t.Errorf("a bad key %q: %s\n%s", bad, out, got)
		}
	}
}

// --stdin is psk's alone, reads one key from a program, never from a
// terminal, and refuses what is not a key.
func TestServerPSKStdin(t *testing.T) {
	a, err := parseServerMembersArgs([]string{"psk", "laptop", "--stdin"})
	if err != nil || !a.stdin {
		t.Errorf("%+v %v", a, err)
	}
	if _, err := parseServerMembersArgs([]string{"add", "laptop", "--key", testLaptopKey, "--stdin"}); err == nil {
		t.Error("add took --stdin")
	}
	pipe := func(text string) *os.File {
		r, w, _ := os.Pipe()
		w.WriteString(text)
		w.Close()
		t.Cleanup(func() { r.Close() })
		return r
	}
	if key, err := serverReadGivenPSK(pipe(testPSK + "\n")); err != nil || key != testPSK {
		t.Errorf("%q %v", key, err)
	}
	for _, bad := range []string{"", "x\n", testPSK[:40] + "\n", strings.Repeat("A", 300)} {
		if _, err := serverReadGivenPSK(pipe(bad)); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
	// From an agent's shell, as join runs it: no refusal for showing a key.
	for _, e := range cli.AgentEnv {
		t.Setenv(e.Name, "")
	}
	was := os.Stdin
	os.Stdin = pipe(testPSK + "\n")
	defer func() { os.Stdin = was }()
	err = serverMembersRun(cli.Options{JSON: true}, []string{"psk", "laptop", "--stdin"}, &strings.Builder{})
	if err != nil && (strings.Contains(err.Error(), "outside the agent") || strings.Contains(err.Error(), "looking at")) {
		t.Errorf("--stdin refused as if it showed the key: %v", err)
	}
}
