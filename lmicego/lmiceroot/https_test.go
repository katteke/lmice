//go:build !windows

package lmiceroot

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pemCert makes a certificate (a CA's when ca) and its key, PEM.
func pemCert(t *testing.T, ca bool) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

type entry struct {
	name string
	data []byte
	kind byte
}

func bundle(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: kind, Mode: 0o644, Size: int64(len(e.data))}
		if kind != tar.TypeReg {
			h.Size, h.Linkname = 0, "/etc/shadow"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if kind == tar.TypeReg {
			tw.Write(e.data)
		}
	}
	tw.Close()
	return buf.Bytes()
}

const goodSites = "host server1.fleet.internal\nsite git 8443 http://127.0.0.1:3000 64\nsite media 8920 http://100.64.0.10:8096 512\n"

// httpsSandbox is a machine with nginx, ss, systemctl and an active ufw
// faked, and its nginx and TLS folders in a temporary one.
func httpsSandbox(t *testing.T, nginxTest string) string {
	t.Helper()
	dir := sandbox(t)
	fake(t, dir, "nginx", nginxTest)
	fake(t, dir, "ss", "")
	fake(t, dir, "systemctl", "")
	fake(t, dir, "ufw", `[ "$1" = status ] && printf 'Status: active\n\n8920/tcp on lmice0         ALLOW       Anywhere\n'; true`)
	old := []string{tlsDir, nginxConfD, nginxSites, movedSite, nginxConf}
	tlsDir, nginxConfD = filepath.Join(dir, "lmice", "tls"), filepath.Join(dir, "conf.d")
	nginxSites, movedSite = filepath.Join(dir, "sites-enabled-default"), filepath.Join(dir, "moved")
	nginxConf = filepath.Join(dir, "nginx.conf")
	os.MkdirAll(nginxConfD, 0o755)
	t.Cleanup(func() { tlsDir, nginxConfD, nginxSites, movedSite, nginxConf = old[0], old[1], old[2], old[3], old[4] })
	return dir
}

func TestHTTPSRefusesEveryBadBundleBeforeDoingAnything(t *testing.T) {
	ca, _ := pemCert(t, true)
	leaf, leafKey := pemCert(t, false)
	_, otherKey := pemCert(t, false)
	sites := entry{"sites", []byte(goodSites), 0}
	caFile := entry{"ca.crt", ca, 0}
	cases := map[string][]byte{
		"not a tar":        []byte("server { include /etc/shadow; }"),
		"empty":            nil,
		"no ca":            bundle(t, sites),
		"no sites":         bundle(t, caFile),
		"nginx text":       bundle(t, sites, caFile, entry{"lmice-x.conf", []byte("server { access_log /etc/cron.d/x; }"), 0}),
		"a path":           bundle(t, sites, caFile, entry{"../../etc/sudoers.d/x", []byte("x"), 0}),
		"a link":           bundle(t, sites, entry{"ca.crt", nil, tar.TypeSymlink}),
		"twice":            bundle(t, sites, caFile, caFile),
		"too big":          bundle(t, entry{"sites", bytes.Repeat([]byte("#"), 70<<10), 0}, caFile),
		"key alone":        bundle(t, sites, caFile, entry{"server.key", leafKey, 0}),
		"wrong key":        bundle(t, sites, caFile, entry{"server.key", otherKey, 0}, entry{"server.crt", leaf, 0}, entry{"san", []byte("DNS:x"), 0}),
		"san with a quote": bundle(t, sites, caFile, entry{"server.key", leafKey, 0}, entry{"server.crt", leaf, 0}, entry{"san", []byte("DNS:x'; id"), 0}),
		"ca not a ca":      bundle(t, sites, entry{"ca.crt", leaf, 0}),
		"ca not pem":       bundle(t, sites, entry{"ca.crt", []byte("hello"), 0}),
		"no host":          bundle(t, entry{"sites", []byte("site git 8443 http://127.0.0.1:3000 64\n"), 0}, caFile),
		"bad host":         bundle(t, entry{"sites", []byte("host x;y\nsite git 8443 http://127.0.0.1:3000 64\n"), 0}, caFile),
		"two hosts":        bundle(t, entry{"sites", []byte("host a.b\nhost c.d\n"), 0}, caFile),
		"upper name":       bundle(t, entry{"sites", []byte("host a.b\nsite Git 8443 http://127.0.0.1:3000 64\n"), 0}, caFile),
		"low port":         bundle(t, entry{"sites", []byte("host a.b\nsite git 443 http://127.0.0.1:3000 64\n"), 0}, caFile),
		"port twice":       bundle(t, entry{"sites", []byte("host a.b\nsite a 8443 http://127.0.0.1:1 1\nsite b 8443 http://127.0.0.1:2 1\n"), 0}, caFile),
		"name twice":       bundle(t, entry{"sites", []byte("host a.b\nsite a 8443 http://127.0.0.1:1 1\nsite a 8444 http://127.0.0.1:2 1\n"), 0}, caFile),
		"public upstream":  bundle(t, entry{"sites", []byte("host a.b\nsite git 8443 http://8.8.8.8:80 64\n"), 0}, caFile),
		"upstream path":    bundle(t, entry{"sites", []byte("host a.b\nsite git 8443 http://127.0.0.1:3000/x 64\n"), 0}, caFile),
		"upstream socket":  bundle(t, entry{"sites", []byte("host a.b\nsite git 8443 unix:/var/run/docker.sock 64\n"), 0}, caFile),
		"tailnet unfilled": bundle(t, entry{"sites", []byte("host a.b\nsite git 8443 http://tailnet:3000 64\n"), 0}, caFile),
		"body zero":        bundle(t, entry{"sites", []byte("host a.b\nsite git 8443 http://127.0.0.1:3000 0\n"), 0}, caFile),
		"extra directive":  bundle(t, entry{"sites", []byte("host a.b\ninclude /etc/shadow\n"), 0}, caFile),
		"site with extra":  bundle(t, entry{"sites", []byte("host a.b\nsite git 8443 http://127.0.0.1:3000 64 ;\n"), 0}, caFile),
	}
	for name, stdin := range cases {
		dir := httpsSandbox(t, "")
		code, out, errb := run(stdin, "https", "apply")
		if code != 2 || !strings.HasPrefix(out, "error=") {
			t.Errorf("%s: exit %d, %q %q", name, code, out, errb)
		}
		if calls(dir) != "" || exists(tlsDir) {
			t.Errorf("%s: something was done: %q", name, calls(dir))
		}
	}
}

func TestHTTPSAppliesTheCheckedSites(t *testing.T) {
	dir := httpsSandbox(t, "")
	ca, _ := pemCert(t, true)
	leaf, leafKey := pemCert(t, false)
	first := bundle(t, entry{"sites", []byte(goodSites), 0}, entry{"ca.crt", ca, 0}, entry{"server.key", leafKey, 0}, entry{"server.crt", leaf, 0}, entry{"san", []byte("DNS:server1.fleet.internal,IP:127.0.0.1"), 0})
	code, out, errb := run(first, "https", "apply")
	if code != 0 || out != "issued=server1.fleet.internal\napplied=3\n" {
		t.Fatalf("apply: %d %q %q", code, out, errb)
	}
	golden, _ := os.ReadFile("testdata/https-site.conf")
	if got, _ := os.ReadFile(filepath.Join(nginxConfD, "lmice-git.conf")); string(got) != string(golden) {
		t.Errorf("lmice-git.conf:\n%s", got)
	}
	if got, _ := os.ReadFile(filepath.Join(nginxConfD, "lmice-upgrade.conf")); string(got) != upgradeConf {
		t.Errorf("lmice-upgrade.conf: %q", got)
	}
	for name, mode := range map[string]os.FileMode{"server.key": 0o600, "server.crt": 0o644, "san": 0o644, "ca.crt": 0o644} {
		if info, err := os.Stat(filepath.Join(tlsDir, name)); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", name, err, info)
		}
	}
	log := calls(dir)
	for _, want := range []string{"nginx -t", "systemctl enable --now nginx", "systemctl reload nginx", "ufw allow in on lmice0 to any port 8443 proto tcp comment lmice-https"} {
		if !strings.Contains(log, want) {
			t.Errorf("did not run %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "port 8920") {
		t.Error("opened a port ufw had open already")
	}
	if r := records(t); len(r) != 1 || r[0]["action"] != "root.https.apply" || r[0]["details"].(map[string]any)["command"] != "lmice-root https apply git:8443 media:8920" {
		t.Errorf("records: %v", r)
	}
	// The same again, the certificate still good: nothing to reload.
	os.Remove(filepath.Join(dir, "calls.log"))
	again := bundle(t, entry{"sites", []byte(goodSites), 0}, entry{"ca.crt", ca, 0})
	if code, out, _ := run(again, "https", "apply"); code != 0 || out != "applied=3\n" {
		t.Errorf("again: %d %q", code, out)
	}
	if log := calls(dir); strings.Contains(log, "reload") || strings.Contains(log, "nginx -t") {
		t.Errorf("reloaded with nothing changed:\n%s", log)
	}
}

func TestHTTPSKeepsTheOldSitesWhenNginxRefusesTheNew(t *testing.T) {
	httpsSandbox(t, `[ "$1" = -t ] && { echo "nginx: [emerg] bind() failed" >&2; exit 1; }; true`)
	os.WriteFile(filepath.Join(nginxConfD, "lmice-old.conf"), []byte("# the old site\n"), 0o644)
	ca, _ := pemCert(t, true)
	code, out, _ := run(bundle(t, entry{"sites", []byte(goodSites), 0}, entry{"ca.crt", ca, 0}), "https", "apply")
	if code != 1 || !strings.Contains(out, "error=nginx refused the configuration: nginx: [emerg] bind() failed") {
		t.Errorf("refused: %d %q", code, out)
	}
	names, _ := filepath.Glob(filepath.Join(nginxConfD, "*"))
	if len(names) != 1 || filepath.Base(names[0]) != "lmice-old.conf" {
		t.Errorf("conf.d now: %v", names)
	}
	if r := records(t); len(r) != 1 || r[0]["outcome"] != "failure" {
		t.Errorf("records: %v", r)
	}
}

func TestHTTPSRefusesAPortAnotherProgramHolds(t *testing.T) {
	dir := httpsSandbox(t, "")
	fake(t, dir, "ss", `case "$*" in *8443*) echo 'LISTEN 0 4096 100.64.0.10:8443 0.0.0.0:* users:(("tailscaled",pid=1,fd=3))' ;; esac`)
	ca, _ := pemCert(t, true)
	code, out, _ := run(bundle(t, entry{"sites", []byte(goodSites), 0}, entry{"ca.crt", ca, 0}), "https", "apply")
	if code != 1 || !strings.Contains(out, "error=port 8443 is already in use on") || !strings.HasSuffix(strings.TrimSpace(out), ": tailscaled") {
		t.Errorf("port held: %d %q", code, out)
	}
	if exists(filepath.Join(nginxConfD, "lmice-git.conf")) {
		t.Error("wrote sites anyway")
	}
}

// A site taken out of the list loses its firewall rules on every interface
// (a rebuild once put lmice0's on the LAN), and nothing else is deleted.
func TestHTTPSClosesThePortsOfSitesNoLongerListed(t *testing.T) {
	dir := httpsSandbox(t, "")
	fake(t, dir, "ufw", `case "$1" in
status) printf 'Status: active\n\n8443/tcp on lmice0         ALLOW       Anywhere\n8920/tcp on lmice0         ALLOW       Anywhere\n' ;;
show) printf "Added user rules (see 'ufw status' for running firewall):\n"
  for p in 8443 8920 2443; do for i in lmice0 wlp2s0b1; do echo "ufw allow in on $i to any port $p proto tcp comment 'lmice-https'"; done; done
  echo "ufw allow in on wlp2s0b1 from 192.168.1.0/24 to any port 22 proto tcp comment 'lan-ssh'"
  echo "ufw allow in on lmice0 to any port 2444 proto tcp comment 'lmice-https-old'"
  echo "ufw allow in on -x to any port 2445 proto tcp comment 'lmice-https'" ;;
esac; true`)
	ca, _ := pemCert(t, true)
	code, out, errb := run(bundle(t, entry{"sites", []byte(goodSites), 0}, entry{"ca.crt", ca, 0}), "https", "apply")
	if code != 0 || out != "closed=2443 on lmice0\nclosed=2443 on wlp2s0b1\napplied=3\n" {
		t.Fatalf("apply: %d %q %q", code, out, errb)
	}
	var deleted []string
	for _, line := range lines(calls(dir)) {
		if strings.HasPrefix(line, "ufw delete ") {
			deleted = append(deleted, line)
		}
	}
	want := []string{
		"ufw delete allow in on lmice0 to any port 2443 proto tcp comment lmice-https",
		"ufw delete allow in on wlp2s0b1 to any port 2443 proto tcp comment lmice-https",
	}
	if strings.Join(deleted, "\n") != strings.Join(want, "\n") {
		t.Errorf("deleted:\n%s", strings.Join(deleted, "\n"))
	}
}

func TestSiteConfIsTheGoldenFile(t *testing.T) {
	golden, err := os.ReadFile("testdata/https-site.conf")
	if err != nil {
		t.Fatal(err)
	}
	if got := siteConf("server1.fleet.internal", httpsSite{Name: "git", Port: 8443, To: "http://127.0.0.1:3000", BodyMB: 64}); got != string(golden) {
		t.Errorf("siteConf:\n%s", got)
	}
	if strings.Contains(string(golden), "http2") {
		t.Error("a site is HTTP/1.1 only (nginx2root, CVE-2026-123007): no http2 on its listen line")
	}
}

// Arch and Omarchy: nginx comes from pacman, and Arch's nginx.conf, which
// includes no conf.d, gets the line at the top of its http block (the old
// file kept); a second run adds nothing. Debian's, which has the line,
// is left as it is.
func TestHTTPSOnArchInstallsNginxAndIncludesTheSites(t *testing.T) {
	dir := httpsSandbox(t, "")
	os.Remove(filepath.Join(dir, "bin", "nginx"))
	fake(t, dir, "pacman", `cp `+filepath.Join(dir, "nginx.real")+` `+filepath.Join(dir, "bin", "nginx")+``)
	if err := os.WriteFile(filepath.Join(dir, "nginx.real"), []byte("#!/bin/sh\necho \"nginx $*\" >> "+filepath.Join(dir, "calls.log")+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	arch := "worker_processes  1;\nevents {\n    worker_connections  1024;\n}\nhttp {\n    include       mime.types;\n    server {\n        listen       80;\n    }\n}\n"
	os.WriteFile(nginxConf, []byte(arch), 0o644)
	ca, _ := pemCert(t, true)
	leaf, leafKey := pemCert(t, false)
	first := bundle(t, entry{"sites", []byte(goodSites), 0}, entry{"ca.crt", ca, 0}, entry{"server.key", leafKey, 0}, entry{"server.crt", leaf, 0}, entry{"san", []byte("DNS:server1.fleet.internal"), 0})
	code, out, errb := run(first, "https", "apply")
	if code != 0 || out != "installed=nginx\nissued=server1.fleet.internal\napplied=3\n" {
		t.Fatalf("apply: %d %q %q", code, out, errb)
	}
	if log := calls(dir); !strings.Contains(log, "pacman -S --needed --noconfirm nginx") || strings.Contains(log, "pacman -Sy") {
		t.Errorf("pacman:\n%s", log)
	}
	got, _ := os.ReadFile(nginxConf)
	want := strings.Replace(arch, "http {\n", "http {\n    include "+nginxConfD+"/*.conf;  # lmice https\n", 1)
	if string(got) != want {
		t.Errorf("nginx.conf:\n%s", got)
	}
	baks, _ := filepath.Glob(nginxConf + ".bak-*")
	if len(baks) != 1 {
		t.Fatalf("kept: %v", baks)
	}
	if kept, _ := os.ReadFile(baks[0]); string(kept) != arch {
		t.Errorf("kept copy: %q", kept)
	}
	again := bundle(t, entry{"sites", []byte(goodSites), 0}, entry{"ca.crt", ca, 0})
	if code, out, _ := run(again, "https", "apply"); code != 0 || out != "applied=3\n" {
		t.Errorf("again: %d %q", code, out)
	}
	if now, _ := os.ReadFile(nginxConf); string(now) != want {
		t.Errorf("changed again:\n%s", now)
	}
	debian := "http {\n\tinclude /etc/nginx/conf.d/*.conf;\n}\n"
	if !strings.Contains(debian, "conf.d") || !confDIncluded(strings.ReplaceAll(debian, "/etc/nginx/conf.d", nginxConfD)) {
		t.Error("Debian's include not seen")
	}
	if confDIncluded("http {\n  # include " + nginxConfD + "/*.conf;\n}\n") {
		t.Error("a comment counted as the include")
	}
	if _, ok := withConfD("events {}\n"); ok {
		t.Error("no http block, yet included")
	}
}
