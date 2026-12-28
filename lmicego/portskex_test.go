package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// tlsServer is an https server in this process on the loopback address
// that takes only the groups given (none: Go's defaults).
func tlsServer(t *testing.T, groups ...tls.CurveID) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.TLS = &tls.Config{CurvePreferences: groups}
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://")
}

// A server that takes X25519MLKEM768 is post-quantum; one that takes only
// X25519 or only P-256 is classical, with the group named; a plain HTTP
// server is plain; a closed port is unreachable.
func TestKexTLSNamesTheGroupTheServerTakes(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddress := closed.Addr().String()
	closed.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer plain.Close()
	for _, c := range []struct {
		name, address, verdict, group string
	}{
		{"defaults", tlsServer(t), kexPQ, "X25519MLKEM768"},
		{"pq only", tlsServer(t, tls.X25519MLKEM768), kexPQ, "X25519MLKEM768"},
		{"x25519", tlsServer(t, tls.X25519), kexClassical, "X25519"},
		{"p-256", tlsServer(t, tls.CurveP256), kexClassical, "P-256"},
		{"plain", strings.TrimPrefix(plain.URL, "http://"), kexPlain, ""},
		{"closed", closedAddress, kexUnreachable, ""},
	} {
		l := probeTLS(KexLink{Kind: "tls", Target: c.address}, "box.example")
		if l.Verdict != c.verdict || l.Group != c.group || l.Detail == "" {
			t.Errorf("%s: %+v", c.name, l)
		}
		if c.verdict == kexPQ && l.Version != "TLS 1.3" {
			t.Errorf("%s: version %q", c.name, l.Version)
		}
	}
}

// kexinitPacket is an SSH binary packet holding a KEXINIT with these key
// exchange methods.
func kexinitPacket(kex string) []byte {
	var payload bytes.Buffer
	payload.WriteByte(20)
	payload.Write(make([]byte, 16))
	for _, list := range []string{kex, "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		binary.Write(&payload, binary.BigEndian, uint32(len(list)))
		payload.WriteString(list)
	}
	payload.Write([]byte{0, 0, 0, 0, 0})
	padding := 8 - (5+payload.Len())%8
	if padding < 4 {
		padding += 8
	}
	var packet bytes.Buffer
	binary.Write(&packet, binary.BigEndian, uint32(1+payload.Len()+padding))
	packet.WriteByte(byte(padding))
	packet.Write(payload.Bytes())
	packet.Write(make([]byte, padding))
	return packet.Bytes()
}

// fakeSSH is a server end that reads the client's version line and then
// writes what it is given.
func fakeSSH(t *testing.T, answer []byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		line := make([]byte, 0, 64)
		b := make([]byte, 1)
		for {
			if _, err := server.Read(b); err != nil {
				return
			}
			line = append(line, b[0])
			if b[0] == '\n' {
				break
			}
		}
		if !strings.HasPrefix(string(line), "SSH-2.0-") {
			return
		}
		server.Write(answer)
	}()
	return client
}

// The SSH probe reads the version line (after lines before it) and the
// KEXINIT's methods without logging in; a server that offers mlkem768 or
// sntrup761 is post-quantum, one that offers neither classical.
func TestKexSSHReadsTheServersKexinit(t *testing.T) {
	saved := kexSSHDial
	defer func() { kexSSHDial = saved }()
	for _, c := range []struct {
		kex, verdict, group string
	}{
		{"mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s", kexPQ, "mlkem768x25519-sha256"},
		{"curve25519-sha256,sntrup761x25519-sha512@openssh.com", kexPQ, "sntrup761x25519-sha512@openssh.com"},
		{"curve25519-sha256,ecdh-sha2-nistp256", kexClassical, "curve25519-sha256"},
	} {
		answer := append([]byte("a greeting line\r\nSSH-2.0-OpenSSH_10.2\r\n"), kexinitPacket(c.kex)...)
		kexSSHDial = func(string) (net.Conn, error) { return fakeSSH(t, answer), nil }
		l := probeSSH(KexLink{Kind: "ssh", Device: "server", Target: "192.0.2.10:22"})
		if l.Verdict != c.verdict || l.Group != c.group || l.Version != "SSH-2.0-OpenSSH_10.2" || strings.Join(l.Offered, ",") != c.kex {
			t.Errorf("%s: %+v", c.kex, l)
		}
	}
	// A server that says something else, and one that cannot be reached.
	kexSSHDial = func(string) (net.Conn, error) { return fakeSSH(t, []byte("HTTP/1.1 400 Bad Request\r\n\r\n")), nil }
	if l := probeSSH(KexLink{Kind: "ssh", Target: "192.0.2.10:22"}); l.Verdict != kexUnreachable {
		t.Errorf("not ssh: %+v", l)
	}
	kexSSHDial = func(string) (net.Conn, error) { return nil, errors.New("connection refused") }
	if l := probeSSH(KexLink{Kind: "ssh", Target: "192.0.2.10:22"}); l.Verdict != kexUnreachable || !strings.Contains(l.Detail, "refused") {
		t.Errorf("refused: %+v", l)
	}
	// A first packet too long for a KEXINIT is refused, not read.
	long := append([]byte("SSH-2.0-x\r\n"), 0xff, 0xff, 0xff, 0xff, 4)
	kexSSHDial = func(string) (net.Conn, error) { return fakeSSH(t, long), nil }
	if l := probeSSH(KexLink{Kind: "ssh", Target: "192.0.2.10:22"}); l.Verdict != kexUnreachable || !strings.Contains(l.Detail, "no KEXINIT") {
		t.Errorf("long: %+v", l)
	}
}

// The SSH address is ssh -G's host name and port; a jump or a command is
// not dialled. An offline machine is unreachable without being asked.
func TestKexSSHLinksFromTheMachinesSSHCommands(t *testing.T) {
	saved := kexSSHConfig
	defer func() { kexSSHConfig = saved }()
	kexSSHConfig = func(args []string) (string, error) {
		switch args[len(args)-1] {
		case "admin@100.64.0.10":
			return "user admin\nhostname 100.64.0.10\nport 22\nproxyjump none\n", nil
		case "web":
			return "hostname 192.0.2.10\nport 2222\n", nil
		case "behind":
			return "hostname 10.0.0.5\nport 22\nproxyjump server\n", nil
		}
		return "", errors.New("unknown")
	}
	machines := []Machine{
		{ID: "server", SSH: []string{"ssh", "-F", "/dev/null", "--", "admin@100.64.0.10"}},
		{ID: "web", Kind: "server", SSH: []string{"ssh", "-o", "BatchMode=yes", "web"}},
		{ID: "inner", SSH: []string{"ssh", "behind"}},
		{ID: "laptop", SSH: []string{"ssh", "--", "me@100.64.0.11"}, Offline: "laptop is offline (Tailscale; last seen 2026-11-01)"},
	}
	links := sshLinks("server", machines)
	got := []string{}
	for _, l := range links {
		got = append(got, l.Device+" "+l.Target+" "+l.Verdict)
	}
	want := "server 100.64.0.10:22 |web 192.0.2.10:2222 |inner inner unreachable|laptop laptop unreachable"
	if strings.Join(got, "|") != want {
		t.Fatalf("%q", strings.Join(got, "|"))
	}
	if !strings.Contains(links[2].Detail, "ProxyJump") || !strings.Contains(links[3].Detail, "offline") {
		t.Errorf("%+v", links)
	}
}

// Tailscale is post-quantum from tailscalePQVersion on; a node lmice does
// not manage is not the fleet's; Serve's https addresses become TLS links.
func TestKexTailnetVersionsAndServe(t *testing.T) {
	raw := []byte(`{"nodes":[
{"name":"server","device":"server","status":"ok","version":"1.106.3","serve":["https://server.tailnet.example:443 -> http://127.0.0.1:3000"]},
{"name":"laptop","device":"laptop","status":"ok","version":"1.90.9-t1234abcd"},
{"name":"pc","device":"pc","status":"offline","detail":"pc did not answer"},
{"name":"phone","device":"","status":"unmanaged","version":"1.80.0"}]}`)
	nodes, serve, err := tailnetLinks(raw)
	if err != nil || len(nodes) != 3 || len(serve) != 1 {
		t.Fatalf("%v %+v %+v", err, nodes, serve)
	}
	if nodes[0].Verdict != kexPQ || nodes[1].Verdict != kexClassical || nodes[2].Verdict != kexUnreachable || nodes[2].Detail != "pc did not answer" {
		t.Errorf("%+v", nodes)
	}
	if serve[0].Target != "https://server.tailnet.example:443" || serve[0].Device != "server" {
		t.Errorf("%+v", serve)
	}
	for _, c := range []struct {
		v    string
		want bool
	}{{"1.106.3", true}, {"1.106.10", true}, {"1.107.0", true}, {"2.0", true}, {"1.106.2", false}, {"1.98.1-tabc", false}, {"", false}, {"unknown", false}} {
		if versionAtLeast(c.v, tailscalePQVersion) != c.want {
			t.Errorf("%q", c.v)
		}
	}
	if _, _, err := tailnetLinks([]byte("not json")); err == nil {
		t.Error("not json was read")
	}
}

// age1pq1... is post-quantum, age1... X25519.
func TestKexAgeRecipients(t *testing.T) {
	if l := ageLink("vault personal", "age1pq1qqqq"); l.Verdict != kexPQ {
		t.Errorf("%+v", l)
	}
	if l := ageLink("vault.toml backup_recipient", "age1qqqq"); l.Verdict != kexClassical || l.Group != "X25519" {
		t.Errorf("%+v", l)
	}
}

// The whole check: links from every source, an https address known twice
// tried once, -d keeping one device's links, counts for every verdict,
// exit 4 for a classical link, and the JSON's shape.
func TestRunPortsKex(t *testing.T) {
	setTestHome(t, t.TempDir())
	kexQuiet(t)
	useFleetList(t, `{"this_device": "controller", "machines": [{"id": "controller", "kind": "device", "ssh": ["ssh", "--", "me@100.64.0.1"]}, {"id": "server", "kind": "server", "ssh": ["ssh", "server"]}]}`)
	savedHTTPS, savedGUI, savedTailnet, savedConfig, savedAge, savedTLS, savedSSH := kexHTTPS, kexGUIAddresses, kexTailnet, kexSSHConfig, kexVaultRecipients, kexTLSDial, kexSSHDial
	defer func() {
		kexHTTPS, kexGUIAddresses, kexTailnet, kexSSHConfig, kexVaultRecipients, kexTLSDial, kexSSHDial = savedHTTPS, savedGUI, savedTailnet, savedConfig, savedAge, savedTLS, savedSSH
	}()
	kexHTTPS = func(string, []Machine) ([]KexLink, []string) {
		return []KexLink{
			{Kind: "tls", Device: "server", Target: "https://server.fleet.example:8443", Source: "lmice find (forgejo)"},
			{Kind: "tls", Device: "server", Target: "http://server.fleet.example:3000", Source: "lmice find (plain)"},
		}, []string{"laptop's services were not read: offline"}
	}
	kexGUIAddresses = func() []string {
		return []string{"https://server.fleet.example:8443", "", "https://controller.fleet.example:7346"}
	}
	kexTailnet = func() ([]byte, error) {
		return []byte(`{"nodes":[{"name":"server","device":"server","status":"ok","version":"1.106.3"}]}`), nil
	}
	kexSSHConfig = func(args []string) (string, error) {
		if args[len(args)-1] == "server" {
			return "hostname 192.0.2.10\nport 22\n", nil
		}
		return "hostname 100.64.0.1\nport 22\n", nil
	}
	kexVaultRecipients = func() (map[string]string, error) { return map[string]string{"vault personal": "age1pq1abc"}, nil }
	var dialed []string
	var mu sync.Mutex
	kexTLSDial = func(address, _ string, groups []tls.CurveID) (uint16, error) {
		mu.Lock()
		dialed = append(dialed, address)
		mu.Unlock()
		if address == "controller.fleet.example:7346" && len(groups) == 1 && groups[0] == tls.X25519MLKEM768 {
			return 0, errors.New("remote error: tls: handshake failure")
		}
		return tls.VersionTLS13, nil
	}
	kexSSHDial = func(string) (net.Conn, error) {
		return fakeSSH(t, append([]byte("SSH-2.0-OpenSSH_10.2\r\n"), kexinitPacket("mlkem768x25519-sha256")...)), nil
	}

	var out bytes.Buffer
	err := runPortsKex(cli.Options{JSON: true}, false, &out)
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("want exit 4 for the classical GUI: %v\n%s", err, out.String())
	}
	var r map[string]any
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema_version", "from", "links", "counts", "notes", "detail"} {
		if _, ok := r[key]; !ok {
			t.Errorf("no %s in %s", key, out.String())
		}
	}
	if r["schema_version"] != kexSchema {
		t.Errorf("%v", r["schema_version"])
	}
	counts := r["counts"].(map[string]any)
	// tls: server:8443 (pq, once), controller:7346 (classical X25519);
	// ssh: controller and server; tailscale: server; age: one.
	// signature: the two SSH servers' host keys, never in the exit.
	if counts["pq"] != 5.0 || counts["classical"] != 1.0 || counts["plain"] != 0.0 || counts["unreachable"] != 0.0 || counts["classical-signature"] != 2.0 || counts["none"] != 0.0 {
		t.Errorf("counts %v\n%s", counts, out.String())
	}
	n := 0
	for _, d := range dialed {
		if d == "server.fleet.example:8443" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("server.fleet.example:8443 dialled %d times: %v", n, dialed)
	}
	link := r["links"].([]any)[0].(map[string]any)
	for _, key := range []string{"kind", "device", "target", "source", "verdict", "detail"} {
		if _, ok := link[key]; !ok {
			t.Errorf("a link has no %s: %v", key, link)
		}
	}

	if hostDevice("https://server.fleet.example:8443", []Machine{{ID: "server"}}) != "server" || hostDevice("https://box.example", []Machine{{ID: "server"}}) != "" {
		t.Error("hostDevice")
	}

	// -d server: its links only, all post-quantum, exit 0; the text names
	// each link and the summary.
	out.Reset()
	if err := runPortsKex(cli.Options{Devices: []string{"server"}}, false, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	text := out.String()
	if strings.Contains(text, "controller.fleet.example") || !strings.Contains(text, "3 links from controller: 3 post-quantum, 0 classical, 0 plain, 0 unreachable; every link that answered is post-quantum; 1 signature key(s)") || !strings.Contains(text, "note: laptop's services") {
		t.Errorf("%s", text)
	}
	if err := runPortsKex(cli.Options{Devices: []string{"nowhere"}}, false, io.Discard); !errors.As(err, new(cli.UsageError)) {
		t.Errorf("an unknown device: %v", err)
	}
}
