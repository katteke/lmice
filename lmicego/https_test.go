package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/lmiceroot"
)

func testHttpsSite(name string, port uint16, to string) HttpsSite {
	return HttpsSite{Name: name, Port: port, To: to, MaxBodyMB: 64}
}

func TestHttpsNginxConfWithoutConfDGetsInclude(t *testing.T) {
	needsPOSIXShell(t)
	script := httpsApplyScript("box", nil, true)
	if !strings.Contains(script, "pacman -S --needed --noconfirm nginx") {
		t.Fatal("missing pacman install")
	}
	if strings.Contains(script, "pacman -Sy ") {
		t.Fatal("never refresh package lists alone")
	}
	start := strings.Index(script, "c=/etc/nginx/nginx.conf")
	if start < 0 {
		t.Fatal("missing nginx.conf block")
	}
	marker := "echo \"included=conf.d\"\nfi\n"
	endRel := strings.Index(script[start:], marker)
	if endRel < 0 {
		t.Fatal("missing end of nginx.conf block")
	}
	part := script[start : start+endRel+len(marker)]
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	part = strings.ReplaceAll(part, "/etc/nginx/nginx.conf", conf)
	run := func() string {
		out, err := exec.Command("sh", "-c", "lmr=root; s=\n"+part).Output()
		if err != nil {
			t.Fatalf("sh failed: %v", err)
		}
		return string(out)
	}
	arch := "worker_processes  1;\nevents {\n    worker_connections  1024;\n}\nhttp {\n    include       mime.types;\n    server {\n        listen       80;\n    }\n}\n"
	if err := os.WriteFile(conf, []byte(arch), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != "included=conf.d\n" {
		t.Fatalf("got %q, want included=conf.d", got)
	}
	raw, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	now := string(raw)
	if !strings.Contains(now, "http {\n    include /etc/nginx/conf.d/*.conf;\n    include       mime.types;") {
		t.Fatalf("unexpected nginx.conf:\n%s", now)
	}
	entries, _ := os.ReadDir(dir)
	kept := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "nginx.conf.bak-") {
			kept++
		}
	}
	if kept != 1 {
		t.Fatalf("expected 1 backup, got %d", kept)
	}
	if got := run(); got != "" {
		t.Fatalf("running twice should change nothing, got %q", got)
	}
}

func TestHttpsApplyIssuesOnlyFromFleetsCA(t *testing.T) {
	got, err := httpsCAPlan("head", "head", false, false)
	if err != nil || !strings.Contains(got, "the fleet's certificate authority on head (made there now") {
		t.Fatalf("head new: %q %v", got, err)
	}
	got, err = httpsCAPlan("head", "head", true, false)
	if err != nil || strings.Contains(got, "made") {
		t.Fatalf("head existing: %q %v", got, err)
	}
	_, err = httpsCAPlan("box", "head", false, false)
	if err == nil || !strings.Contains(err.Error(), "apply makes none there") || !strings.Contains(err.Error(), "lmice https apply -d head") {
		t.Fatalf("refusal: %v", err)
	}
	got, err = httpsCAPlan("box", "head", true, false)
	if err != nil || !strings.Contains(got, "not the fleet's (that one is on head)") {
		t.Fatalf("box own ca: %q %v", got, err)
	}
	got, err = httpsCAPlan("box", "", false, false)
	if err != nil || !strings.Contains(got, "box's own certificate authority, made there now") {
		t.Fatalf("no fleet ca: %q %v", got, err)
	}
	got, err = httpsCAPlan("box", "head", false, true)
	if err != nil || !strings.Contains(got, "Let's Encrypt") {
		t.Fatalf("acme: %q %v", got, err)
	}
	script := httpsApplyScript("box", nil, false)
	refusal := strings.Index(script, "apply makes none on a device")
	x509 := strings.Index(script, "openssl req -x509")
	if refusal < 0 || x509 < 0 || refusal >= x509 {
		t.Fatalf("script refusal ordering wrong: %d vs %d", refusal, x509)
	}
	if !strings.Contains(script, "[ 0 != 1 ]") || !strings.Contains(httpsApplyScript("head", nil, true), "[ 1 != 1 ]") {
		t.Fatal("ownCA flag mismatch")
	}
}

func TestHttpsApplyUnchangedAsksNoRoot(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	oldDomain := fleetHTTPSDomain
	fleetHTTPSDomain = func() string { return "fleet.internal" }
	t.Cleanup(func() { fleetHTTPSDomain = oldDomain })

	dir := t.TempDir()
	for _, sub := range []string{"bin", "home/.config/linuxmice/ca", "tls", "conf.d"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"sudo":      "echo \"sudo $*\" >> '" + dir + "/calls.log'\nexit 1\n",
		"systemctl": "echo \"systemctl $*\" >> '" + dir + "/calls.log'\nexit 0\n",
		"nginx":     "exit 0\n",
		"ip":        "exit 0\n",
	} {
		p := filepath.Join(dir, "bin", name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sandboxed := func(script string) string {
		script = strings.ReplaceAll(script, "/etc/lmice/tls", filepath.Join(dir, "tls"))
		script = strings.ReplaceAll(script, "/etc/nginx/conf.d", filepath.Join(dir, "conf.d"))
		script = strings.ReplaceAll(script, httpsAcmeFile, filepath.Join(dir, "no-acme"))
		return script
	}
	run := func(script string) string {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{
			"HOME=" + filepath.Join(dir, "home"),
			"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin",
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("sh failed: %v\n%s", err, string(out))
		}
		return string(out)
	}
	sites := []HttpsSite{testHttpsSite("git", 8443, "http://127.0.0.1:3000")}
	ca := filepath.Join(dir, "home/.config/linuxmice/ca")
	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
		"-nodes", "-days", "90", "-subj", "/CN=t",
		"-keyout", filepath.Join(ca, "ca.key"), "-out", filepath.Join(ca, "ca.crt"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl ca: %v %s", err, out)
	}
	caCrt, err := os.ReadFile(filepath.Join(ca, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "tls/ca.crt"), caCrt, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tls/server.crt"), caCrt, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tls/san"), []byte("DNS:box.fleet.internal,IP:127.0.0.1"), 0o644)
	run(sandboxed("acme=\n" + httpsSitesShell("box.fleet.internal", sites) + "lmice_sites " + filepath.Join(dir, "conf.d")))

	read := run(sandboxed(httpsUnchangedScript("box", sites)))
	if !strings.Contains(read, "unchanged=2") || !strings.Contains(read, "ca=1") {
		t.Fatalf("expected unchanged=2 and ca=1, got:\n%s", read)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	if strings.Contains(string(calls), "sudo") {
		t.Fatalf("no root should be asked: %s", calls)
	}
	// Differing upstream -> change
	other := []HttpsSite{testHttpsSite("git", 8443, "http://127.0.0.1:3001")}
	if strings.Contains(run(sandboxed(httpsUnchangedScript("box", other))), "unchanged=") {
		t.Fatal("different upstream must not be unchanged")
	}
	// Extra site -> change
	more := []HttpsSite{sites[0], testHttpsSite("gui", 7346, "http://127.0.0.1:7347")}
	if strings.Contains(run(sandboxed(httpsUnchangedScript("box", more))), "unchanged=") {
		t.Fatal("extra site must not be unchanged")
	}
	// Stale conf file -> change
	_ = os.WriteFile(filepath.Join(dir, "conf.d/lmice-old.conf"), []byte("x"), 0o644)
	if strings.Contains(run(sandboxed(httpsUnchangedScript("box", sites))), "unchanged=") {
		t.Fatal("stale conf file must not be unchanged")
	}
	_ = os.Remove(filepath.Join(dir, "conf.d/lmice-old.conf"))
	// SAN mismatch -> change
	_ = os.WriteFile(filepath.Join(dir, "tls/san"), []byte("DNS:other"), 0o644)
	if strings.Contains(run(sandboxed(httpsUnchangedScript("box", sites))), "unchanged=") {
		t.Fatal("SAN mismatch must not be unchanged")
	}
	_ = os.WriteFile(filepath.Join(dir, "tls/san"), []byte("DNS:box.fleet.internal,IP:127.0.0.1"), 0o644)
	// Different CA -> change
	_ = os.WriteFile(filepath.Join(dir, "tls/ca.crt"), []byte("another"), 0o644)
	if strings.Contains(run(sandboxed(httpsUnchangedScript("box", sites))), "unchanged=") {
		t.Fatal("CA mismatch must not be unchanged")
	}
	_ = os.WriteFile(filepath.Join(dir, "tls/ca.crt"), caCrt, 0o644)
	if !strings.Contains(run(sandboxed(httpsUnchangedScript("box", sites))), "unchanged=2") {
		t.Fatal("restored state must be unchanged=2")
	}
	// Expiring cert (<30 days) -> change
	short := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
		"-nodes", "-days", "10", "-subj", "/CN=t",
		"-keyout", filepath.Join(dir, "short.key"), "-out", filepath.Join(dir, "tls/server.crt"))
	if out, err := short.CombinedOutput(); err != nil {
		t.Fatalf("openssl short: %v %s", err, out)
	}
	if strings.Contains(run(sandboxed(httpsUnchangedScript("box", sites))), "unchanged=") {
		t.Fatal("short-lived cert must not be unchanged")
	}
}

func TestHttpsNginxFoundInSbin(t *testing.T) {
	if !strings.Contains(httpsStatusScript, `PATH="$PATH:/usr/sbin:/sbin"`) {
		t.Fatal("status script missing /usr/sbin")
	}
	if !strings.Contains(httpsApplyScript("box", nil, true), `PATH="$PATH:/usr/sbin:/sbin"`) {
		t.Fatal("apply script missing /usr/sbin")
	}
}

func TestHttpsSitesValidatePrivateUpstreamsAndPorts(t *testing.T) {
	ok := HttpsFile{Site: []HttpsSite{
		testHttpsSite("forgejo", 3443, "http://tailnet:3000"),
		testHttpsSite("dash", 7443, "http://127.0.0.1:7345"),
	}}
	if err := httpsValidate(ok); err != nil {
		t.Fatalf("valid file refused: %v", err)
	}
	for _, bad := range []HttpsSite{
		testHttpsSite("x", 443, "http://127.0.0.1:1"),
		testHttpsSite("x", 80, "http://127.0.0.1:1"),
		testHttpsSite("x", 3443, "https://127.0.0.1:1"),
		testHttpsSite("x", 3443, "http://8.8.8.8:80"),
		testHttpsSite("x", 3443, "http://example.com:80"),
		testHttpsSite("X", 3443, "http://127.0.0.1:1"),
		testHttpsSite("x", 3443, "http://127.0.0.1:1; rm -rf /"),
	} {
		if err := httpsValidate(HttpsFile{Site: []HttpsSite{bad}}); err == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}
	if err := httpsValidate(HttpsFile{Site: []HttpsSite{
		testHttpsSite("a", 3443, "http://127.0.0.1:1"),
		testHttpsSite("b", 3443, "http://127.0.0.1:2"),
	}}); err == nil {
		t.Error("duplicate port must fail")
	}
}

func TestHttpsApplyWritesOwnNginxAndMatchesGolden(t *testing.T) {
	oldDomain := fleetHTTPSDomain
	fleetHTTPSDomain = func() string { return "fleet.internal" }
	t.Cleanup(func() { fleetHTTPSDomain = oldDomain })

	script := httpsApplyScript("box", []HttpsSite{testHttpsSite("forgejo", 3443, "http://tailnet:3000")}, true)
	for _, want := range []string{
		"lmice-forgejo.conf",
		"listen 3443 ssl;",
		"server_name box.fleet.internal;",
		"nameConstraints=critical,permitted;DNS:fleet.internal",
		`ufw allow in on lmice0 to any port "$p"`,
		"nginx -t",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q in apply script", want)
		}
	}
	if strings.Contains(script, "http2") || strings.Contains(script, "on wlp") || strings.Contains(script, "on eno") {
		t.Fatal("apply script must not enable http2 or open LAN")
	}

	goldenBytes, err := os.ReadFile(filepath.Join("lmiceroot", "testdata", "https-site.conf"))
	if err != nil {
		t.Fatal(err)
	}
	golden := string(goldenBytes)
	s2 := httpsApplyScript("server1", []HttpsSite{testHttpsSite("git", 8443, "http://127.0.0.1:3000")}, true)
	wantBlock := "cat > \"$t/lmice-git.conf\" <<'LMICE_SITE'\n" + golden + "LMICE_SITE\n"
	if !strings.Contains(s2, wantBlock) {
		t.Fatalf("site conf does not match golden file")
	}
	if !strings.Contains(s2, `printf 'host server1.fleet.internal\nsite git 8443 http://127.0.0.1:3000 64\n' > "$w/sites"`) {
		t.Fatalf("missing lmice-root sites manifest")
	}
	if !strings.Contains(s2, `tar -cf - -C "$w" "$@" | $lmr_run https apply`) {
		t.Fatalf("missing lmice-root tar pipe")
	}
	if !strings.HasPrefix(s2, lmiceroot.CallerScript) {
		t.Fatalf("apply script must start with lmiceroot.CallerScript")
	}
}

func TestHttpsFirewallRemovalAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	rule := func(iface string, port uint16) string {
		return "ufw allow in on " + iface + " to any port " + strconv.Itoa(int(port)) + " proto tcp comment 'lmice-https'"
	}
	var rules []string
	for _, port := range []uint16{2443, 3443, 7443} {
		for _, iface := range []string{"lmice0", "wlp2s0b1"} {
			rules = append(rules, rule(iface, port))
		}
	}
	lan := "ufw allow in on wlp2s0b1 from 192.168.1.0/24 to any port 22 proto tcp comment 'lan-ssh'"
	other := "ufw allow in on lmice0 to any port 2444 proto tcp comment 'lmice-https-old'"
	rules = append(rules, lan, other)
	_ = os.WriteFile(filepath.Join(dir, "rules"), []byte(strings.Join(rules, "\n")+"\n"), 0o644)
	ufwScript := `#!/bin/sh
d='` + dir + `'
echo "ufw $*" >> "$d/calls.log"
rule() { echo "ufw $*" | sed "s/ comment \(.*\)$/ comment '\1'/"; }
case "$1" in allow|delete)
  p=$(echo "$*" | sed -n 's/.* port \([^ ]*\) .*/\1/p')
  case "$p" in ''|*[!0-9]*) echo "ERROR: Port ranges must be numeric" >&2; exit 1 ;; esac ;;
esac
case "$1" in
status) echo "Status: active"; echo
  while read -r _ _ _ _ i _ _ _ p _; do echo "$p/tcp on $i         ALLOW       Anywhere"; echo "$p/tcp (v6) on $i    ALLOW       Anywhere (v6)"; done < "$d/rules" ;;
show) echo "Added user rules (see 'ufw status' for running firewall):"; cat "$d/rules" ;;
allow) rule "$@" >> "$d/rules" ;;
delete) shift; r=$(rule "$@")
  grep -qxF "$r" "$d/rules" || { echo "Could not delete non-existent rule"; exit 0; }
  grep -vxF "$r" "$d/rules" > "$d/rules.new"; mv "$d/rules.new" "$d/rules" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ufw"), []byte(ufwScript), 0o755); err != nil {
		t.Fatal(err)
	}
	runFW := func(ports []uint16) string {
		ps := make([]string, len(ports))
		for i, p := range ports {
			ps[i] = strconv.Itoa(int(p))
		}
		cmd := exec.Command("sh", "-c", "set -eu\ns=\n"+httpsFirewallScript(ps))
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fw failed: %v\n%s", err, out)
		}
		return string(out)
	}
	if got := runFW([]uint16{7443, 2443}); got != "closed=3443 on lmice0\nclosed=3443 on wlp2s0b1\n" {
		t.Fatalf("step 1: %q", got)
	}
	if got := runFW([]uint16{2443}); got != "closed=7443 on lmice0\nclosed=7443 on wlp2s0b1\n" {
		t.Fatalf("step 2: %q", got)
	}
	if got := runFW(nil); got != "closed=2443 on lmice0\nclosed=2443 on wlp2s0b1\n" {
		t.Fatalf("step 3: %q", got)
	}
	rulesNow, _ := os.ReadFile(filepath.Join(dir, "rules"))
	if string(rulesNow) != lan+"\n"+other+"\n" {
		t.Fatalf("remaining rules: %q", rulesNow)
	}
	_ = os.Remove(filepath.Join(dir, "calls.log"))
	if got := runFW(nil); got != "" {
		t.Fatalf("second empty run: %q", got)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	if strings.Contains(string(calls), "ufw delete") || strings.Contains(string(calls), "port :") {
		t.Fatalf("unexpected ufw calls: %s", calls)
	}
}

func TestHttpsRemovePortResolution(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	goldenBytes, err := os.ReadFile(filepath.Join("lmiceroot", "testdata", "https-site.conf"))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "lmice-alerts.conf"), []byte(strings.ReplaceAll(string(goldenBytes), "8443", "2443")), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "lmice-odd.conf"), []byte("server {\n    server_name x;\n}\n"), 0o644)

	probe := func(name, root string) string {
		script := strings.ReplaceAll(httpsRemovalProbe(name), lmiceroot.CallerScript, "lmr="+root+"\n")
		script = strings.ReplaceAll(script, "/etc/nginx/conf.d", dir)
		out, err := exec.Command("sh", "-c", script).Output()
		if err != nil {
			t.Fatalf("probe failed: %v", err)
		}
		return string(out)
	}
	listed := HttpsFile{Site: []HttpsSite{testHttpsSite("forgejo", 3443, "http://tailnet:3000")}}
	none := HttpsFile{}

	if port, ok, err := httpsRemovalPort(listed, "forgejo", probe("forgejo", "sudo"), "sparebox"); err != nil || !ok || port != 3443 {
		t.Fatalf("listed: %d %v %v", port, ok, err)
	}
	p := probe("alerts", "sudo")
	if p != "root=sudo\nconf_port=2443\n" {
		t.Fatalf("probe alerts: %q", p)
	}
	if port, ok, err := httpsRemovalPort(none, "alerts", p, "sparebox"); err != nil || !ok || port != 2443 {
		t.Fatalf("from conf: %d %v %v", port, ok, err)
	}
	if _, _, err := httpsRemovalPort(none, "odd", probe("odd", "sudo"), "sparebox"); err == nil || !strings.Contains(err.Error(), "names no port") {
		t.Fatalf("odd conf should fail: %v", err)
	}
	if _, _, err := httpsRemovalPort(listed, "forgejo", probe("forgejo", ""), "sparebox"); err == nil || !strings.Contains(err.Error(), "passwordless sudo") {
		t.Fatalf("no root should fail: %v", err)
	}
	if _, ok, err := httpsRemovalPort(none, "forgejo", probe("forgejo", ""), "sparebox"); err != nil || ok {
		t.Fatalf("absent site should return ok=false: %v %v", ok, err)
	}
}

func TestHttpsAcmeValidation(t *testing.T) {
	req := func(names []string, host string) httpsAcmeRequest {
		return httpsAcmeRequest{
			Names: names,
			Host:  host,
			Email: "it@corp.example",
			Token: "company/cloudflare-dns",
		}
	}
	for _, c := range []struct {
		names []string
		host  string
		want  string
	}{
		{[]string{"*.corp.example", "corp.example"}, "", "corp.example"},
		{[]string{"*.corp.example"}, "", "head1.corp.example"},
		{[]string{"*.corp.example"}, "gui.corp.example", "gui.corp.example"},
		{[]string{"head.corp.co.uk"}, "", "head.corp.co.uk"},
	} {
		got, err := httpsAcmeHost("Head1", req(c.names, c.host))
		if err != nil || got != c.want {
			t.Errorf("%v %q: got %q (%v), want %q", c.names, c.host, got, err, c.want)
		}
	}
	badCases := []struct {
		names []string
		host  string
	}{
		{nil, ""},
		{[]string{"corp"}, ""},
		{[]string{"Corp.example"}, ""},
		{[]string{"*.*.corp.example"}, ""},
		{[]string{"a.*.corp.example"}, ""},
		{[]string{"corp.example'; rm -rf /"}, ""},
		{[]string{"-x.corp.example"}, ""},
		{[]string{"corp.123"}, ""},
		{[]string{"corp.example", "corp.example"}, ""},
		{[]string{"*.corp.example"}, "a.b.corp.example"},
		{[]string{"*.corp.example"}, "other.example"},
		{[]string{"*.corp.example"}, "*.corp.example"},
		{[]string{"corp.example"}, "head.corp.example"},
	}
	for _, c := range badCases {
		if _, err := httpsAcmeHost("head", req(c.names, c.host)); err == nil {
			t.Errorf("expected error for %v %q", c.names, c.host)
		}
	}
	many := make([]string, 11)
	for i := range many {
		many[i] = "n" + strconv.Itoa(i) + ".corp.example"
	}
	if _, err := httpsAcmeHost("head", req(many, "")); err == nil {
		t.Error("11 names must fail")
	}
	for _, email := range []string{"", "it", "it@corp", "i t@corp.example", "it'@corp.example", "it@*.corp.example"} {
		r := req([]string{"corp.example"}, "")
		r.Email = email
		if _, err := httpsAcmeHost("head", r); err == nil {
			t.Errorf("bad email %q accepted", email)
		}
	}
	for _, tok := range []string{"", "company", "company/", "/x", "company/cloud flare", "company/x;y"} {
		r := req([]string{"corp.example"}, "")
		r.Token = tok
		if _, err := httpsAcmeHost("head", r); err == nil {
			t.Errorf("bad token %q accepted", tok)
		}
	}
	if !httpsAcmeCovers("*.corp.example", "head.corp.example") ||
		httpsAcmeCovers("*.corp.example", "corp.example") ||
		httpsAcmeCovers("*.corp.example", "a.head.corp.example") ||
		!httpsAcmeCovers("corp.example", "corp.example") {
		t.Error("httpsAcmeCovers mismatch")
	}
}

func startFakeDNS(t *testing.T, table map[string][]string) (netip.AddrPort, *[]string, *sync.Mutex) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var mu sync.Mutex
	var asked []string
	go func() {
		buf := make([]byte, 512)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			at := 12
			var labels []string
			for at < len(q) && q[at] != 0 {
				l := int(q[at])
				labels = append(labels, string(q[at+1:at+1+l]))
				at += 1 + l
			}
			name := strings.Join(labels, ".")
			mu.Lock()
			asked = append(asked, name)
			mu.Unlock()
			question := q[12 : at+5]
			records, exists := table[name]
			var reply []byte
			reply = append(reply, q[0], q[1])
			flags2 := byte(0x83)
			if exists {
				flags2 = 0x80
			}
			reply = append(reply, 0x81, flags2, 0, 1)
			reply = binary.BigEndian.AppendUint16(reply, uint16(len(records)))
			reply = append(reply, 0, 0, 0, 0)
			reply = append(reply, question...)
			for _, host := range records {
				var data []byte
				for _, label := range strings.Split(host, ".") {
					data = append(data, byte(len(label)))
					data = append(data, label...)
				}
				data = append(data, 0)
				reply = append(reply, 0xc0, 0x0c, 0, 2, 0, 1, 0, 0, 0x0e, 0x10)
				reply = binary.BigEndian.AppendUint16(reply, uint16(len(data)))
				reply = append(reply, data...)
			}
			_, _ = conn.WriteToUDP(reply, from)
		}
	}()
	ap := netip.MustParseAddrPort(conn.LocalAddr().String())
	return ap, &asked, &mu
}

func TestHttpsZoneWalkAndDNSValidation(t *testing.T) {
	server, asked, mu := startFakeDNS(t, map[string][]string{
		"corp.example":      {"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"},
		"head.corp.example": {},
		"other.example":     {"ns1.registrar.example", "ns2.registrar.example"},
	})
	wantCF := httpsZone{Kind: zoneCloudflare, Name: "corp.example", NS: []string{"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"}}
	if got := httpsZoneOf("*.corp.example", server); !got.equal(wantCF) {
		t.Fatalf("wildcard: got %+v", got)
	}
	if got := httpsZoneOf("head.corp.example", server); !got.equal(wantCF) || !got.ready() {
		t.Fatalf("sub: got %+v", got)
	}
	elsewhere := httpsZoneOf("x.other.example", server)
	if elsewhere.Kind != zoneElsewhere || elsewhere.Name != "other.example" || elsewhere.ready() || !strings.Contains(elsewhere.line("x.other.example"), "not Cloudflare's") {
		t.Fatalf("elsewhere: %+v", elsewhere)
	}
	mu.Lock()
	*asked = nil
	mu.Unlock()
	missing := httpsZoneOf("new.example", server)
	if missing.Kind != zoneMissing || !strings.Contains(missing.line("new.example"), "not bought") {
		t.Fatalf("missing: %+v", missing)
	}
	mu.Lock()
	gotAsked := slices.Clone(*asked)
	mu.Unlock()
	if !slices.Equal(gotAsked, []string{"new.example"}) {
		t.Fatalf("asked: %v", gotAsked)
	}

	// DNS packet validation
	q := httpsDNSQuery(7, "corp.example")
	if _, err := httpsDNSParse(q, 7, "corp.example"); err == nil {
		t.Error("question is not an answer")
	}
	ans := slices.Clone(q)
	ans[2] |= 0x80
	if got, err := httpsDNSParse(ans, 7, "corp.example"); err != nil || len(got) != 0 {
		t.Fatalf("empty answer: %v %v", got, err)
	}
	if _, err := httpsDNSParse(ans, 8, "corp.example"); err == nil {
		t.Error("wrong id must fail")
	}
	ans[7] = 1
	if _, err := httpsDNSParse(ans, 7, "corp.example"); err == nil {
		t.Error("truncated answer must fail")
	}
	ans[7] = 0
	ans[3] = 2
	if _, err := httpsDNSParse(ans, 7, "corp.example"); err == nil || !strings.Contains(err.Error(), "code 2") {
		t.Fatalf("rcode 2: %v", err)
	}
}

func makeAcmeSandbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "le"), 0o755)
	fakes := map[string]string{
		"certbot": `echo "certbot $*" >> '` + dir + `/calls.log'
if [ -f '` + dir + `/certbot-fails' ]; then echo "Saving debug log to /var/log/letsencrypt/letsencrypt.log"; echo "An unexpected error occurred:"; echo "Error determining zone identifier for corp.example"; exit 1; fi
name=; while [ $# -gt 0 ]; do [ "$1" = --cert-name ] && name=$2; shift; done
mkdir -p '` + dir + `/le/live/'"$name"
echo "KEY $name" > '` + dir + `/le/live/'"$name"/privkey.pem
echo "CHAIN $name" > '` + dir + `/le/live/'"$name"/fullchain.pem
`,
		"dpkg":      "echo \"dpkg $*\" >> '" + dir + "/calls.log'\n",
		"apt-get":   "echo \"apt-get $*\" >> '" + dir + "/calls.log'\n",
		"systemctl": "echo \"systemctl $*\" >> '" + dir + "/calls.log'\n[ \"$1\" = is-active ] && { echo inactive; exit 3; }\nexit 0\n",
		"sudo":      "echo \"sudo $*\" >> '" + dir + "/calls.log'\nexit 1\n",
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(dir, "bin", name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runAcmeRoot(t *testing.T, dir, script, stdin string) (bool, string) {
	t.Helper()
	script = strings.ReplaceAll(script, httpsAcmeRoot, "set -eu\ns=\n")
	script = strings.ReplaceAll(script, httpsLetsEncryptDir, filepath.Join(dir, "le"))
	script = strings.ReplaceAll(script, "/etc/lmice/tls", filepath.Join(dir, "tls"))
	if strings.Contains(script, "/etc/letsencrypt") || strings.Contains(script, "/etc/lmice") {
		t.Fatalf("unsandboxed path left in script")
	}
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin"}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return err == nil, string(out)
}

func TestHttpsAcmeRootStepHookAndOff(t *testing.T) {
	needsPOSIXShell(t)
	dir := makeAcmeSandbox(t)
	read := func(rel string) string {
		b, _ := os.ReadFile(filepath.Join(dir, rel))
		return string(b)
	}
	mode := func(rel string) os.FileMode {
		st, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	_ = os.MkdirAll(filepath.Join(dir, "tls"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "tls/server.crt"), []byte("FLEET CERT\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "tls/server.key"), []byte("FLEET KEY\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "tls/san"), []byte("DNS:head.fleet.internal"), 0o644)

	token := "Tk_0123456789abcdef0123456789abcdef0123"
	names := []string{"*.corp.example", "corp.example"}
	script := httpsAcmeScript(names, "head.corp.example", "it@corp.example", false)
	ok, out := runAcmeRoot(t, dir, script, token+"\n")
	if !ok || strings.Contains(out, token) || !strings.Contains(out, "issued=lmice") {
		t.Fatalf("acme issue: ok=%v out=%s", ok, out)
	}
	if mode("le/lmice/cloudflare.ini") != 0o600 || mode("le/lmice") != 0o700 {
		t.Fatalf("bad perms on cloudflare.ini or lmice dir")
	}
	if read("tls/server.crt") != "CHAIN lmice\n" || read("tls/server.key") != "KEY lmice\n" || read("tls/san") != "acme" {
		t.Fatalf("deployed files mismatch")
	}
	if mode("tls/server.key") != 0o600 || mode("tls/server.crt") != 0o644 || mode("le/renewal-hooks/deploy/lmice-https") != 0o755 {
		t.Fatalf("bad deployed file perms")
	}
	if strings.Contains(read("calls.log"), token) || strings.Contains(read("calls.log"), "apt-get") || strings.Contains(read("calls.log"), "sudo") {
		t.Fatalf("unexpected calls: %s", read("calls.log"))
	}

	// Staging + failed real request restores staging lineage
	stagingScript := httpsAcmeScript(names, "head.corp.example", "it@corp.example", true)
	if ok, out := runAcmeRoot(t, dir, stagingScript, token+"\n"); !ok || !strings.Contains(read("tls/acme"), "lineage=lmice-staging\nstaging=1\n") {
		t.Fatalf("staging: ok=%v out=%s", ok, out)
	}
	_ = os.WriteFile(filepath.Join(dir, "certbot-fails"), nil, 0o644)
	ok, out = runAcmeRoot(t, dir, script, token+"\n")
	if ok || !strings.Contains(out, "error=certbot: Error determining zone identifier for corp.example") {
		t.Fatalf("failed certbot: ok=%v out=%s", ok, out)
	}
	if read("le/lmice/lineage") != "lmice-staging\n" || read("tls/server.crt") != "CHAIN lmice-staging\n" {
		t.Fatalf("lineage should be restored to lmice-staging")
	}
	if ok, out := runAcmeRoot(t, dir, script, "\n"); ok || !strings.Contains(out, "error=no token came on stdin") {
		t.Fatalf("empty token: ok=%v out=%s", ok, out)
	}

	// --off moves settings aside
	ok, out = runAcmeRoot(t, dir, httpsAcmeOffScript(), "")
	if !ok || !strings.Contains(out, "off=") {
		t.Fatalf("acme off: ok=%v out=%s", ok, out)
	}
	if read("tls/san") != "off" {
		t.Fatalf("san after off: %q", read("tls/san"))
	}
	ok, out = runAcmeRoot(t, dir, httpsAcmeOffScript(), "")
	if !ok || !strings.Contains(out, "off=already") {
		t.Fatalf("second off: ok=%v out=%s", ok, out)
	}

	// Deploy hook only moves the active lineage
	hdir := makeAcmeSandbox(t)
	_ = os.MkdirAll(filepath.Join(hdir, "le/lmice"), 0o755)
	for _, name := range []string{"lmice", "lmice-staging", "www"} {
		_ = os.MkdirAll(filepath.Join(hdir, "le/live", name), 0o755)
		_ = os.WriteFile(filepath.Join(hdir, "le/live", name, "privkey.pem"), []byte("KEY "+name+"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(hdir, "le/live", name, "fullchain.pem"), []byte("CHAIN "+name+"\n"), 0o644)
	}
	_ = os.WriteFile(filepath.Join(hdir, "le/lmice/lineage"), []byte("lmice\n"), 0o600)
	runHook := func(lin string) string {
		ok, out := runAcmeRoot(t, hdir, "RENEWED_LINEAGE="+httpsLetsEncryptDir+"/live/"+lin+"; export RENEWED_LINEAGE\n"+httpsAcmeHook, "")
		if !ok {
			t.Fatalf("hook %s failed: %s", lin, out)
		}
		b, _ := os.ReadFile(filepath.Join(hdir, "tls/server.crt"))
		return string(b)
	}
	if runHook("www") != "" || runHook("lmice-staging") != "" || runHook("lmice") != "CHAIN lmice\n" {
		t.Fatalf("deploy hook moved wrong lineage")
	}
}

func TestHttpsStatusJSONAndText(t *testing.T) {
	oldRun := httpsRunFunc
	oldDev := httpsDeviceFunc
	oldDomain := fleetHTTPSDomain
	t.Cleanup(func() {
		httpsRunFunc = oldRun
		httpsDeviceFunc = oldDev
		fleetHTTPSDomain = oldDomain
	})
	httpsDeviceFunc = func() string { return "server1" }
	fleetHTTPSDomain = func() string { return "fleet.internal" }
	httpsRunFunc = func(config, device, script string, timeout time.Duration) (bool, string, error) {
		if strings.Contains(script, "https.toml") {
			return true, "[[site]]\nname = \"forgejo\"\nport = 3443\nto = \"http://127.0.0.1:3000\"\n", nil
		}
		return true, strings.Join([]string{
			"ca_days=3600",
			"ca_fp=AA:BB:CC:DD:EE:FF:00:11:22",
			"cert_days=80",
			"issuer=O=lmice fleet, CN=lmice fleet private CA",
			"nginx=active",
			"site=forgejo|200",
		}, "\n") + "\n", nil
	}

	var buf bytes.Buffer
	if err := runHttps(cli.Options{JSON: true}, &buf); err != nil {
		t.Fatalf("runHttps json: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json parse: %v\n%s", err, buf.String())
	}
	if got["schema_version"] != "linuxmice.https.v1" || got["source"] != "fleet-ca" || got["host"] != "server1.fleet.internal" {
		t.Fatalf("unexpected json: %v", got)
	}
	if names, ok := got["acme_names"].([]any); !ok || len(names) != 0 {
		t.Fatalf("acme_names should be empty JSON array: %#v", got["acme_names"])
	}

	buf.Reset()
	if err := runHttps(cli.Options{}, &buf); err != nil {
		t.Fatalf("runHttps text: %v", err)
	}
	text := buf.String()
	for _, want := range []string{
		"server1: 1 site(s), 0 not answering; certificate valid 80 more day(s)",
		"CA AA:BB:CC:DD:EE:FF:00:11 (3600 days), nginx active",
		"certificate from the fleet's own authority",
		"https://server1.fleet.internal:3443",
		"(HTTP 200)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

func TestHttpsCLIDryRunAndValidation(t *testing.T) {
	oldRun := httpsRunFunc
	oldFeed := httpsFeedFunc
	oldCA := httpsCADeviceFunc
	oldDev := httpsDeviceFunc
	t.Cleanup(func() {
		httpsRunFunc = oldRun
		httpsFeedFunc = oldFeed
		httpsCADeviceFunc = oldCA
		httpsDeviceFunc = oldDev
	})
	httpsDeviceFunc = func() string { return "head" }
	httpsCADeviceFunc = func() (string, error) { return "head", nil }
	httpsRunFunc = func(config, device, script string, timeout time.Duration) (bool, string, error) {
		if strings.Contains(script, "https.toml") {
			return true, "", nil
		}
		return true, "ca=1\n", nil
	}
	httpsFeedFunc = func(config, device, script string, input []byte) (string, error) {
		t.Fatal("dry run must never write")
		return "", nil
	}

	var buf bytes.Buffer
	err := runHttps(cli.Options{DryRun: true, Rest: []string{"apply"}}, &buf)
	if err != cli.ErrPlanned {
		t.Fatalf("expected ErrPlanned for apply -n, got %v", err)
	}
	err = runHttps(cli.Options{DryRun: true, Rest: []string{"add", "web", "--port", "8443", "--to", "http://127.0.0.1:8080"}}, &buf)
	if err != cli.ErrPlanned {
		t.Fatalf("expected ErrPlanned for add -n, got %v", err)
	}
	err = runHttps(cli.Options{DryRun: true, Rest: []string{"schedule", "on"}}, &buf)
	if err != cli.ErrPlanned {
		t.Fatalf("expected ErrPlanned for schedule on -n, got %v", err)
	}
	if err := runHttps(cli.Options{Rest: []string{"acme", "--off", "--staging"}}, &buf); cli.ExitCode(err) != 2 {
		t.Fatalf("conflicting acme flags must be usage error: %v", err)
	}
	if err := runHttps(cli.Options{Rest: []string{"bogus"}}, &buf); cli.ExitCode(err) != 2 {
		t.Fatalf("unknown subcommand must be usage error: %v", err)
	}
}
