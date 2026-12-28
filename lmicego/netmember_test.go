package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	netTestHub     = "vQ4JhdP2JLyCgFB7vv9r90NkyuCWL03n+gPjt/rG+go="
	netTestPSK     = "4jCz9yK3Zp0V1o1m8zX2rWb5HqfGq7mN0Cw6pD1sLtE="
	netTestOther   = "Qm3nS8tV0xZ2b4D6f8H0j2L4n6P8r0T2v4X6z8B0d2F="
	netTestPrivate = "oHk3wJ1c9q5m2Yv8Rt6Zp0Lx4Nb7Ds3Fg2Ha5Jk8Mn0="
	netTestOld     = "sP2dF4gH6jK8lZ0xC2vB4nM6qW8eR0tY2uI4oP6aS8w="
	netTestPublic  = "eYqTcM3uhqI02xODXVR2K6tIl1SC69GLr9ALxV5GKnU="
)

// netBench is a Mac member in a folder of the test's own, with wg and ping
// as stand-ins that log their arguments (never their input).
type netBench struct {
	root string
	m    *netMember
}

func newNetBench(t *testing.T) netBench {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a Mac's step, tested where sh runs")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{bin, filepath.Join(root, "run"), filepath.Join(root, "home")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(root, "log")
	tool := func(name, text string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tool("wg", "#!/bin/sh\necho \"wg $*\" >> '"+log+"'\ncase \"$1\" in\n  genkey) echo "+netTestPrivate+" ;;\n  pubkey) cat >/dev/null; echo "+netTestPublic+" ;;\n  show) [ -f '"+filepath.Join(root, "run", "up")+"' ] && echo "+netTestPublic+" || exit 1 ;;\nesac\n")
	tool("ping", "#!/bin/sh\necho \"ping $*\" >> '"+log+"'\n")
	return netBench{root, &netMember{
		dir:    filepath.Join(root, "etc", "wireguard"),
		iface:  "lmice0",
		wg:     filepath.Join(bin, "wg"),
		ping:   filepath.Join(bin, "ping"),
		runDir: filepath.Join(root, "run"),
		home:   filepath.Join(root, "home"),
	}}
}

func (b netBench) log() string {
	text, _ := os.ReadFile(filepath.Join(b.root, "log"))
	return string(text)
}

func (b netBench) up(t *testing.T) {
	t.Helper()
	for name, text := range map[string]string{"lmice0.name": "utun7\n", "up": ""} {
		if err := os.WriteFile(filepath.Join(b.root, "run", name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func netMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func netPeerForTest(t *testing.T) netPeer {
	t.Helper()
	peer, err := newNetPeer(netTestHub, "192.0.2.1:51820", "10.77.0.1", "10.77.0.0/24", "10.77.0.5/24")
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

// assertKeyless: no line of text carries a key. No PrivateKey or
// PresharedKey line, and no 44-character base64 key but those in public.
func assertKeyless(t *testing.T, text string, public ...string) {
	t.Helper()
	isBase64 := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
	}
	for _, line := range strings.Split(text, "\n") {
		flat := strings.ToLower(strings.NewReplacer(" ", "", "\t", "").Replace(line))
		if strings.Contains(flat, "privatekey=") || strings.Contains(flat, "presharedkey=") {
			t.Fatalf("a key line in: %s", text)
		}
		for start := 0; start < len(line); {
			if !isBase64(line[start]) {
				start++
				continue
			}
			end := start
			for end < len(line) && isBase64(line[end]) {
				end++
			}
			if end-start == 43 && end < len(line) && line[end] == '=' {
				key, allowed := line[start:end+1], false
				for _, p := range public {
					allowed = allowed || key == p
				}
				if !allowed {
					t.Fatalf("a key in: %s", line)
				}
			}
			start = end
		}
	}
}

func TestNetMemberMakesTheKeyOnceInARootOnlyFolderAndNeverSaysIt(t *testing.T) {
	b := newNetBench(t)
	out, err := b.m.key()
	if err != nil {
		t.Fatal(err)
	}
	assertKeyless(t, out, netTestPublic)
	for _, want := range []string{"os=macos\n", "made=1\n", "public_key=" + netTestPublic + "\n", "psk_sum=none\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in %q", want, out)
		}
	}
	key := filepath.Join(b.m.dir, "lmice0.key")
	if text, _ := os.ReadFile(key); string(text) != netTestPrivate+"\n" {
		t.Fatalf("the key file holds %q", text)
	}
	if netMode(t, key) != 0o600 || netMode(t, b.m.dir) != 0o700 {
		t.Fatalf("modes %v %v", netMode(t, key), netMode(t, b.m.dir))
	}
	again, err := b.m.key()
	if err != nil || strings.Contains(again, "made=1") {
		t.Fatalf("made again: %q %v", again, err)
	}
	if strings.Count(b.log(), "wg genkey") != 1 {
		t.Fatalf("log %q", b.log())
	}
	// A folder others could open is closed.
	if err := os.Chmod(b.m.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := b.m.key(); err != nil || netMode(t, b.m.dir) != 0o700 {
		t.Fatalf("not closed: %v", err)
	}
	if strings.Contains(b.log(), netTestPrivate) {
		t.Fatal("the key was an argument")
	}
}

func TestNetMemberMovesTheUsersOwnFilesInAndMakesANewKey(t *testing.T) {
	b := newNetBench(t)
	user := filepath.Join(b.m.home, netUserDir)
	if err := os.MkdirAll(user, 0o700); err != nil {
		t.Fatal(err)
	}
	oldConf := "[Interface]\nPrivateKey = " + netTestOld + "\n"
	os.WriteFile(filepath.Join(user, "lmice0.conf"), []byte(oldConf), 0o600)
	os.WriteFile(filepath.Join(user, "lmice0.key"), []byte(netTestOld+"\n"), 0o600)
	out, err := b.m.key()
	if err != nil {
		t.Fatal(err)
	}
	assertKeyless(t, out, netTestPublic)
	if !strings.Contains(out, "made=1\n") || !strings.Contains(out, "moved=user-lmice0.conf.bak-") {
		t.Fatalf("%q", out)
	}
	for _, name := range []string{"lmice0.conf", "lmice0.key"} {
		if _, err := os.Lstat(filepath.Join(user, name)); err == nil {
			t.Fatalf("%s stayed in the user's folder", name)
		}
	}
	backups, _ := filepath.Glob(filepath.Join(b.m.dir, "user-lmice0.conf.bak-*"))
	if len(backups) != 1 {
		t.Fatalf("backups %v", backups)
	}
	if text, _ := os.ReadFile(backups[0]); string(text) != oldConf || netMode(t, backups[0]) != 0o600 {
		t.Fatalf("backup %q %v", text, netMode(t, backups[0]))
	}
	if keys, _ := filepath.Glob(filepath.Join(b.m.dir, "user-lmice0.key.bak-*")); len(keys) != 1 {
		t.Fatalf("key backups %v", keys)
	}
	if text, _ := os.ReadFile(filepath.Join(b.m.dir, "lmice0.key")); string(text) != netTestPrivate+"\n" {
		t.Fatal("the user's old key is used again")
	}
}

func TestNetMemberStagesThenWritesBothKeysAndSaysNeither(t *testing.T) {
	b := newNetBench(t)
	if _, err := b.m.key(); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(b.m.dir, "lmice0.conf")
	os.WriteFile(conf, []byte("[Interface]\nDNS = 192.0.2.53\n"), 0o600)
	if _, err := b.m.stage("not a key\n"); err == nil {
		t.Fatal("a bad key was staged")
	}
	if out, err := b.m.stage(netTestPSK + "\n"); err != nil || out != "staged=1\n" {
		t.Fatalf("%q %v", out, err)
	}
	staged := filepath.Join(b.m.dir, ".lmice0.psk.new")
	if netMode(t, staged) != 0o600 {
		t.Fatal("the staged key is not 0600")
	}
	out, err := b.m.finish(netPeerForTest(t), true)
	if err != nil {
		t.Fatal(err)
	}
	assertKeyless(t, out)
	for _, want := range []string{"psk_moved=1\n", "tunnel=down\n", "kept=lmice0.conf.bak-"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in %q", want, out)
		}
	}
	if _, err := os.Stat(staged); err == nil {
		t.Fatal("the staged key stayed")
	}
	text, _ := os.ReadFile(conf)
	for _, want := range []string{
		"[Interface]\nPrivateKey = " + netTestPrivate + "\nAddress = 10.77.0.5/24\n",
		"[Peer]\nPublicKey = " + netTestHub + "\nPresharedKey = " + netTestPSK + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 10.77.0.0/24\nPersistentKeepalive = 25\n",
	} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("no %q in %q", want, text)
		}
	}
	if netMode(t, conf) != 0o600 {
		t.Fatal("the conf is not 0600")
	}
	// The member's sum is the one the hub shows of the same key.
	if out, _ := b.m.key(); !strings.Contains(out, "psk_sum="+netPskSum(netTestPSK)+"\n") {
		t.Fatalf("%q", out)
	}
	// Nothing staged: the file's key is kept and the file is not rewritten.
	if out, err := b.m.finish(netPeerForTest(t), false); err != nil || out != "tunnel=down\n" {
		t.Fatalf("%q %v", out, err)
	}
	if now, _ := os.ReadFile(conf); string(now) != string(text) {
		t.Fatal("rewritten")
	}
	// A running tunnel takes a new key live, by its file, and is tried.
	b.up(t)
	b.m.stage(netTestOther + "\n")
	out, err = b.m.finish(netPeerForTest(t), true)
	if err != nil {
		t.Fatal(err)
	}
	assertKeyless(t, out)
	for _, want := range []string{"live=1\n", "tunnel=up\n", "reach=1\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in %q", want, out)
		}
	}
	log := b.log()
	if !strings.Contains(log, "wg set utun7 peer "+netTestHub+" preshared-key "+staged) {
		t.Fatalf("%q", log)
	}
	for _, key := range []string{netTestPSK, netTestOther, netTestPrivate} {
		if strings.Contains(log, key) {
			t.Fatal("a key was an argument")
		}
	}
	if out, _ := b.m.key(); !strings.Contains(out, "running_key="+netTestPublic+"\n") {
		t.Fatalf("%q", out)
	}
	// Unstaging removes only a staged key.
	b.m.stage(netTestPSK + "\n")
	if out, _ := b.m.unstage(); out != "unstaged=1\n" {
		t.Fatalf("%q", out)
	}
	if out, _ := b.m.unstage(); out != "unstaged=0\n" {
		t.Fatalf("%q", out)
	}
	entries, _ := os.ReadDir(b.m.dir)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".lmice0.") {
			t.Fatalf("left behind: %s", entry.Name())
		}
	}
}

func TestNetMemberChecksTheHubBeforeItReachesAFile(t *testing.T) {
	good := []string{netTestHub, "vpn.example:51820", "10.77.0.1", "10.77.0.0/24", "10.77.0.5/24"}
	for i, bad := range []string{"x", "host;rm -rf /:51820", "10.77.0.1;x", "10.77.0.0", "10.77.0.5/24\n"} {
		args := append([]string(nil), good...)
		args[i] = bad
		if _, err := newNetPeer(args[0], args[1], args[2], args[3], args[4]); err == nil {
			t.Fatalf("%q taken", bad)
		}
	}
	for _, bad := range []string{"vpn.example:518200", "vpn.example:+5", "vpn.example"} {
		if _, err := newNetPeer(netTestHub, bad, "10.77.0.1", "10.77.0.0/24", "10.77.0.5/24"); err == nil {
			t.Fatalf("%q taken", bad)
		}
	}
	if _, err := newNetPeer(good[0], good[1], good[2], good[3], good[4]); err != nil {
		t.Fatal(err)
	}
	if netValue("[Peer]\npresharedkey=abc=\n", "PresharedKey") != "abc=" || netValue("PresharedKey =\n", "PresharedKey") != "" {
		t.Fatal("netValue")
	}
	// The sum both ends compare: SHA-256 of the key and a new line.
	if len(netPskSum(netTestPSK)) != 16 {
		t.Fatal("netPskSum")
	}
	// Off a Mac, and with a step it does not know, nothing runs.
	for _, rest := range [][]string{{"member"}, {"member", "nope"}, {"member", "key", "--interface", "a;b"}, {"member", "finish"}} {
		if err := runNet(cli.Options{Rest: rest, Yes: true}, &strings.Builder{}); err == nil {
			t.Fatalf("%v ran", rest)
		}
	}
}
