package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// testRoot makes a self-signed root of that name, valid until notAfter.
func testRoot(t *testing.T, cn, org string, notAfter time.Time) (der []byte, pemText string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore: time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// testCatalog stands in for endoflife.date: Ruby 3.4 (3.4.13 newest),
// Node 18 (ended) and 24.
func testCatalog() catalog {
	return func(product string) []Cycle {
		switch product {
		case "ruby":
			return []Cycle{{Cycle: "3.4", EOL: json.RawMessage(`"2028-03-31"`), Latest: "3.4.13", LatestReleaseDate: "2026-10-01"}, {Cycle: "3.3", EOL: json.RawMessage(`"2027-03-31"`), Latest: "3.3.14"}}
		case "nodejs":
			return []Cycle{{Cycle: "24", EOL: json.RawMessage(`"2028-04-30"`), Latest: "24.22.1", LatestReleaseDate: "2026-10-20"}, {Cycle: "18", EOL: json.RawMessage(`"2025-04-30"`), Latest: "18.20.8"}}
		case "go":
			return []Cycle{{Cycle: "1.26", EOL: json.RawMessage(`false`), Latest: "1.26.11", LatestReleaseDate: "2026-11-10"}}
		}
		return nil
	}
}

func TestDepsJudgesLanguageRuntimes(t *testing.T) {
	raw := strings.Join([]string{
		"user=jane", "home=/home/jane",
		"rt=mise|ruby|3.4.8|/home/jane/.local/share/mise/installs/ruby/3.4.8",
		"rt=mise|ruby|3.4.5|/home/jane/.local/share/mise/installs/ruby/3.4.5",
		"rt=mise|go|1.26.11|/home/jane/.local/share/mise/installs/go/1.26.11",
		"rt=mise|uv|0.13.4|/home/jane/.local/share/mise/installs/uv/0.13.4",
		"rt=nvm|node|18.19.0|/home/jane/.nvm/versions/node/v18.19.0",
		"pin=global|ruby|3.4.8|/home/jane/.config/mise/config.toml",
		"pin=global|go|1.26|/home/jane/.config/mise/config.toml",
		"pin=project|ruby|3.4.8|/home/jane/src/app/.tool-versions",
		"done=ok",
	}, "\n")
	d := parseDeps("box", raw)
	if d.Status != "ok" || len(d.Languages) != 5 || len(d.Pins) != 3 {
		t.Fatalf("%+v", d)
	}
	// Go's standard library and Bitnami's Ruby and Node are matched as
	// packages; uv is no runtime OSV names.
	kinds := map[string]bool{}
	for _, s := range d.Sources {
		kinds[s.Ecosystem+" "+s.pkgs[0][0]+" "+s.pkgs[0][1]] = true
	}
	if !kinds["Go stdlib 1.26.11"] || !kinds["Bitnami ruby 3.4.8"] || !kinds["Bitnami node 18.19.0"] || len(d.Sources) != 4 {
		t.Errorf("sources: %v", kinds)
	}
	// A known vulnerability in the kept Ruby only: information.
	d.Findings = append(d.Findings, DepsFinding{Rule: "vulnerability", Severity: "warn", Ecosystem: "Bitnami", Package: "ruby", Version: "3.4.5", Fixed: "3.4.6", Advisory: "GHSA-rb", Where: []string{"runtime: /home/jane/.local/share/mise/installs/ruby/3.4.5"}, Fix: "update ruby"})
	// One only a later branch fixes: a person's choice, no fix line.
	d.Findings = append(d.Findings, DepsFinding{Rule: "vulnerability", Severity: "warn", Ecosystem: "Go", Package: "stdlib", Version: "1.26.11", Fixed: "1.27.1", Advisory: "GO-2026-9", Where: []string{"runtime: /home/jane/.local/share/mise/installs/go/1.26.11"}, Fix: "build again"})
	asked := 0
	judgeLanguages(&d, func() catalog { asked++; return testCatalog() }, time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC))
	fixCommands(&d, false)
	if asked != 1 {
		t.Errorf("the catalog was made %d times", asked)
	}
	byKey := map[string]DepsFinding{}
	for _, f := range d.Findings {
		byKey[f.Rule+" "+f.Package+" "+f.Version] = f
	}
	rb := byKey["runtime ruby 3.4.8"]
	if rb.Severity != "warn" || rb.Fixed != "3.4.13" || rb.FixCommand != "lmice deps fix -d box --runtime ruby -y" ||
		!strings.Contains(rb.Fix, "mise install ruby@3.4.13") || !strings.Contains(rb.Fix, "the pin that names 3.4.8 moved") || !strings.Contains(rb.Fix, "a project's pin that does not take 3.4.13 is its own step: /home/jane/src/app/.tool-versions: 3.4.8") {
		t.Errorf("ruby 3.4.8: %+v", rb)
	}
	if k := byKey["runtime ruby 3.4.5"]; k.Severity != "info" || !strings.Contains(k.Detail, "kept beside ruby 3.4.8") || !strings.Contains(k.Fix, "mise uninstall ruby@3.4.5") {
		t.Errorf("ruby 3.4.5: %+v", k)
	}
	if v := byKey["vulnerability ruby 3.4.5"]; v.Severity != "info" || !strings.Contains(v.Detail, "kept, not run") && !strings.Contains(v.Detail, "Only in an install that is kept") || !strings.HasPrefix(v.Fix, "nothing to install") || !strings.Contains(v.Fix, "mise uninstall ruby@3.4.5") {
		t.Errorf("the kept Ruby's vulnerability: %+v", v)
	}
	if n := byKey["runtime node 18.19.0"]; n.Severity != "warn" || !strings.Contains(n.Title, "end of life (18 ended 2025-04-30)") || n.FixCommand != "" || !strings.Contains(n.Fix, "nvm install VERSION") {
		t.Errorf("node 18: %+v", n)
	}
	if g := byKey["vulnerability stdlib 1.26.11"]; !strings.HasPrefix(g.Fix, "a later branch: 1.27.1 or later (mise install go@1.27.1), a branch change being a person's choice") || g.FixCommand != "" {
		t.Errorf("Go's stdlib: %+v", g)
	}
	if v := byKey["vulnerability ruby 3.4.5"]; v.FixCommand != "" {
		t.Errorf("a kept install's fix line: %+v", v)
	}
	if _, ok := byKey["runtime go 1.26.11"]; ok {
		t.Error("an up-to-date Go was raised")
	}
	for _, l := range d.Languages {
		if l.Tool == "go" && (l.Status != "ok" || len(l.PinnedBy) != 1) || l.Tool == "uv" && l.Status != "unknown" {
			t.Errorf("%+v", l)
		}
	}
	if text := textDeps(DepsReport{Devices: []DepsDevice{d}}); !strings.Contains(text, "language runtimes: go 1.26.11 (mise, ok, pinned), node 18.19.0 (nvm, end-of-life)") || !strings.Contains(text, "ruby 3.4.8 (mise, behind of 3.4.13, pinned)") {
		t.Errorf("%s", text)
	}
	// No release data (the site down, nothing kept): said, not judged.
	d2 := parseDeps("box", "rt=mise|ruby|3.4.8|/r/3.4.8\ndone=ok\n")
	judgeLanguages(&d2, func() catalog { return func(string) []Cycle { return nil } }, time.Now())
	if len(d2.Findings) != 0 || len(d2.Unread) != 1 || !strings.Contains(d2.Unread[0], "release data of ruby") {
		t.Errorf("%+v", d2)
	}
}

// One vulnerable version in two installs: mise's copy is kept beside a
// newer patch its pin runs, nvm's is the one still run. The fix line is
// nvm's, never a mise install of a version mise has already.
func TestARuntimesFixNamesTheInstallerOfTheCopyStillRun(t *testing.T) {
	raw := strings.Join([]string{
		"user=jane", "home=/home/jane",
		"rt=mise|node|24.20.0|/home/jane/.local/share/mise/installs/node/24.20.0",
		"rt=mise|node|24.22.1|/home/jane/.local/share/mise/installs/node/24.22.1",
		"rt=nvm|node|24.20.0|/home/jane/.nvm/versions/node/v24.20.0",
		"pin=global|node|24.22.1|/home/jane/.config/mise/config.toml",
		"done=ok",
	}, "\n")
	d := parseDeps("box", raw)
	d.Findings = append(d.Findings, DepsFinding{Rule: "vulnerability", Severity: "warn", Ecosystem: "Bitnami", Package: "node", Version: "24.20.0", Fixed: "24.21.0", Advisory: "GHSA-nd",
		Where: []string{"runtime: /home/jane/.local/share/mise/installs/node/24.20.0", "runtime: /home/jane/.nvm/versions/node/v24.20.0"}, Fix: "update node"})
	judgeLanguages(&d, func() catalog { return testCatalog() }, time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC))
	for _, f := range d.Findings {
		if f.Rule != "vulnerability" {
			continue
		}
		if !strings.HasPrefix(f.Fix, "nvm install 24.22.1") || strings.Contains(f.Fix, "mise install") {
			t.Fatalf("the fix is not nvm's: %+v", f)
		}
		return
	}
	t.Fatal("no vulnerability finding")
}

// The newest patch installed already by the same manager is not installed
// again: the fix is what runs it.
func TestARuntimesFixDoesNotInstallWhatIsThere(t *testing.T) {
	d := parseDeps("box", strings.Join([]string{
		"user=jane", "home=/home/jane",
		"rt=mise|node|24.21.0|/m/node/24.21.0",
		"rt=mise|node|24.22.1|/m/node/24.22.1",
		"pin=global|node|24.21.0|/home/jane/.config/mise/config.toml",
		"done=ok",
	}, "\n"))
	judgeLanguages(&d, func() catalog { return testCatalog() }, time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC))
	for _, f := range d.Findings {
		if f.Rule == "runtime" && f.Version == "24.21.0" {
			if !strings.HasPrefix(f.Fix, "node 24.22.1 is installed already (/m/node/24.22.1)") || strings.Contains(f.Fix, "mise install") || !strings.Contains(f.Fix, "the pin that names 24.21.0 moved to it") {
				t.Fatalf("%+v", f)
			}
			return
		}
	}
	t.Fatalf("no finding for 24.21.0: %+v", d.Findings)
}

func TestDistrustedByName(t *testing.T) {
	cert := func(cn string, org ...string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: cn, Organization: org}}
	}
	entries := []distrustEntry{
		{name: "Comodo AAA Services root", why: "deselected"},
		{name: "COMODO Certification Authority", why: "deselected"},
		{name: "emSign ECC Root CA - G3", why: "blocked"},
	}
	for _, c := range []struct {
		cert *x509.Certificate
		want string
	}{
		{cert("AAA Certificate Services", "Comodo CA Limited"), "deselected"},
		{cert("COMODO Certification Authority", "COMODO CA Limited"), "deselected"},
		{cert("COMODO RSA Certification Authority", "COMODO CA Limited"), ""},
		{cert("emSign ECC Root CA - G3", "eMudhra Technologies Limited"), "blocked"},
		{cert("emSign ECC Root CA - C3", "eMudhra Inc"), ""},
		{cert("", "Nobody"), ""},
	} {
		if got := distrustedBy(c.cert, entries); got != c.want {
			t.Errorf("%q: %q, want %q", c.cert.Subject.CommonName, got, c.want)
		}
	}
}

// Containers are read four at a time, each into a folder of its own, and
// printed in the runtime's order whatever order their reads end in; a
// Node without roots of its own in it holds none (certspan finds no
// certificate).
func TestTheDepsProbeReadsContainersAtOnceInOrder(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	ctr := filepath.Join(dir, "ctr")
	var list strings.Builder
	for i := 1; i <= 6; i++ {
		id := fmt.Sprintf("c%d", i)
		fmt.Fprintf(&list, "%s|app%d|example/app%d:1\\n", id, i, i)
		os.MkdirAll(filepath.Join(ctr, id, "etc"), 0o755)
		os.WriteFile(filepath.Join(ctr, id, "etc/os-release"), []byte(fmt.Sprintf("ID=alpine\nVERSION_ID=3.%d\n", i)), 0o644)
	}
	_, good := testRoot(t, "Good Root CA", "Good", time.Now().Add(365*24*time.Hour))
	os.MkdirAll(filepath.Join(dir, "sys/etc/ssl/certs"), 0o755)
	os.WriteFile(filepath.Join(dir, "sys/etc/ssl/certs/ca-certificates.crt"), []byte(good), 0o644)
	home := filepath.Join(dir, "home")
	node := filepath.Join(home, ".local/share/mise/installs/node/24.1.0/bin/node")
	os.MkdirAll(filepath.Dir(node), 0o755)
	os.WriteFile(node, []byte("\x7fELF\x00\x01no roots here\x00"), 0o755)
	docker := filepath.Join(dir, "bin/docker")
	os.MkdirAll(filepath.Dir(docker), 0o755)
	// The first container answers slowest, and every read notes how many
	// are under way.
	os.WriteFile(docker, []byte(`#!/bin/sh
root=`+ctr+`
case "$1" in
  ps) printf '`+list.String()+`' ;;
  cp) [ "$2" = -L ] && shift; id=${2%%:*}; p=${2#*:}
    [ "$id" = c1 ] && sleep 0.3
    [ -e "$root/$id$p" ] || exit 1
    tar -chf - -C "$root/$id$(dirname "$p")" "$(basename "$p")" ;;
  top) printf 'PID COMMAND\n' ;;
  inspect) printf 'PATH=/usr/bin\n' ;;
  *) exit 1 ;;
esac
`), 0o755)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DEPS_ROOTS=" + filepath.Join(dir, "none") + "/", "DEPS_SYSROOT=" + filepath.Join(dir, "sys"), "DEPS_RUNTIMES=" + docker}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	var got []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "container=") || strings.HasPrefix(line, "os=alpine") {
			got = append(got, line)
		}
	}
	var want []string
	for i := 1; i <= 6; i++ {
		want = append(want, fmt.Sprintf("container=app%d|example/app%d:1", i, i), fmt.Sprintf("os=alpine|3.%d|", i))
	}
	for i := range want {
		if i >= len(got) || !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("containers out of order: %q\nwant %q\n%s", got, want, out)
		}
	}
	for _, want := range []string{"runtime=docker|6\n", "truststore=node|0||" + node + "\n", "done=ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(home, ".cache/linuxmice/deps-read.*")); len(left) != 0 {
		t.Errorf("the probe left %v", left)
	}
}

func TestTheDepsProbeReadsRuntimesAndTrustStores(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write := func(rel string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	now := time.Now()
	_, good := testRoot(t, "Good Root CA", "Good", now.Add(5*365*24*time.Hour))
	badDER, bad := testRoot(t, "Bad Root CA - G3", "Bad Ltd", now.Add(5*365*24*time.Hour))
	_, old := testRoot(t, "Old Root", "Old", now.Add(-24*time.Hour))
	_, other := testRoot(t, "Other Root", "Other", now.Add(5*365*24*time.Hour))
	home := filepath.Join(dir, "home")
	mise := filepath.Join(home, ".local/share/mise/installs")
	// Runtimes: two Rubies (a link for 3.4 is no version of its own), a
	// Node whose binary carries its own roots, an nvm Node.
	write("home/.local/share/mise/installs/ruby/3.4.8/bin/ruby", []byte("#!/bin/sh\n"), 0o755)
	write("home/.local/share/mise/installs/ruby/3.4.13/bin/ruby", []byte("#!/bin/sh\n"), 0o755)
	if err := os.Symlink("./3.4.13", filepath.Join(mise, "ruby/3.4")); err != nil {
		t.Fatal(err)
	}
	write("home/.local/share/mise/installs/node/24.1.0/bin/node", []byte("\x7fELF\x00\x01junk\x00"+good+bad+"\x00\xff more \x00"+other), 0o755)
	write("home/.nvm/versions/node/v22.3.0/bin/node", []byte("\x7fELF \"node_use_openssl_ca\": true,\n"), 0o755)
	write("home/.config/mise/config.toml", []byte("[settings]\nruby = \"not-a-pin\"\n\n[tools]\nruby = \"3.4.8\" # pinned\nnode = [\"24\", \"22\"]\npython = { version = \"3.13\" }\n"), 0o644)
	write("home/.tool-versions", []byte("golang 1.26.11\n"), 0o644)
	write("proj/app/.ruby-version", []byte("3.4.8\n"), 0o644)
	write("proj/app/mise.toml", []byte("[tools]\nnode = \"24.1.0\"\n"), 0o644)
	// certifi: one with its own store, one patched to the system's.
	write("home/.local/share/uv/tools/yt/lib/python3.14/site-packages/certifi/core.py", []byte("def where():\n    return files('certifi').joinpath('cacert.pem')\n"), 0o644)
	write("home/.local/share/uv/tools/yt/lib/python3.14/site-packages/certifi/cacert.pem", []byte("# Issuer: Good\n"+good+"# Issuer: Old\n"+old), 0o644)
	write("sys/usr/lib/python3/dist-packages/certifi/core.py", []byte("DEBIAN_CA_CERTS_PATH = '/etc/ssl/certs/ca-certificates.crt'\ndef where():\n    return DEBIAN_CA_CERTS_PATH\n"), 0o644)
	// The system: its bundle, its ! line and its changelog's blocklist.
	write("sys/etc/os-release", []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04\"\nUBUNTU_CODENAME=noble\n"), 0o644)
	write("sys/etc/ssl/certs/ca-certificates.crt", []byte(good), 0o644)
	write("sys/etc/ca-certificates.conf", []byte("mozilla/Good_Root_CA.crt\n!mozilla/Bad_Root_CA_-_G3.crt\n"), 0o644)
	var cl bytes.Buffer
	zw := gzip.NewWriter(&cl)
	zw.Write([]byte("ca-certificates (2) noble; urgency=medium\n\n  * Blacklist the following CA cert due to intermediate cert compromise\n    (LP: #1)\n    + \"Bad Root CA - G3\"\n  * Update the bundle\n    The following certificate authorities were added (+):\n    + \"Good Root CA\"\n\n -- someone\n"))
	zw.Close()
	write("sys/usr/share/doc/ca-certificates/changelog.gz", cl.Bytes(), 0o644)
	// A container whose own store still has the bad root.
	write("ctr/c1/etc/ssl/certs/ca-certificates.crt", []byte(good+bad), 0o644)
	write("bin/docker", []byte(`#!/bin/sh
root=`+filepath.Join(dir, "ctr")+`
case "$1" in
  ps) printf 'c1|web|example/web:1\n' ;;
  cp) [ "$2" = -L ] && shift; id=${2%%:*}; p=${2#*:}
    [ -e "$root/$id$p" ] || { echo "Error: no such file" >&2; exit 1; }
    tar -chf - -C "$root/$id$(dirname "$p")" "$(basename "$p")" ;;
  top) printf 'PID COMMAND\n' ;;
  inspect) printf 'PATH=/usr/bin\n' ;;
  *) exit 1 ;;
esac
`), 0o755)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DEPS_ROOTS=" + filepath.Join(dir, "proj") + "/", "DEPS_SYSROOT=" + filepath.Join(dir, "sys"), "DEPS_RUNTIMES=" + filepath.Join(dir, "bin/docker")}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	sys := filepath.Join(dir, "sys")
	for _, want := range []string{
		"rt=mise|ruby|3.4.13|" + mise + "/ruby/3.4.13\n",
		"rt=mise|ruby|3.4.8|" + mise + "/ruby/3.4.8\n",
		"rt=mise|node|24.1.0|" + mise + "/node/24.1.0\n",
		"rt=nvm|node|22.3.0|" + home + "/.nvm/versions/node/v22.3.0\n",
		"pin=global|ruby|3.4.8|" + home + "/.config/mise/config.toml\n",
		"pin=global|node|24|" + home + "/.config/mise/config.toml\npin=global|node|22|",
		"pin=global|python|3.13|",
		"pin=global|golang|1.26.11|" + home + "/.tool-versions\n",
		"pin=project|ruby|3.4.8|" + filepath.Join(dir, "proj/app/.ruby-version") + "\n",
		"pin=project|node|24.1.0|" + filepath.Join(dir, "proj/app/mise.toml") + "\n",
		"truststore=system|1||/etc/ssl/certs/ca-certificates.crt\n",
		"distrust=deselected|mozilla/Bad_Root_CA_-_G3.crt\n",
		"distrust=blocked|Bad Root CA - G3|intermediate cert compromise\n",
		"truststore=node|3||" + mise + "/node/24.1.0/bin/node\n",
		"trustuses=node|" + home + "/.nvm/versions/node/v22.3.0/bin/node|",
		"truststore=certifi|2||" + home + "/.local/share/uv/tools/yt/lib/python3.14/site-packages/certifi/cacert.pem\n",
		"trustuses=certifi|" + sys + "/usr/lib/python3/dist-packages/certifi|",
		"truststore=container|2|web|/etc/ssl/certs/ca-certificates.crt\ntrustcert=" + base64.StdEncoding.EncodeToString(badDER) + "\n",
		"done=ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"not-a-pin", "|3.4\n", "distrust=blocked|Good Root CA", "trustcert=" + strings.Fields(strings.ReplaceAll(good, "\n", " "))[2]} {
		if strings.Contains(out, never) {
			t.Errorf("the probe printed %q:\n%s", never, out)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(home, ".cache/linuxmice/deps-read.*")); len(left) != 0 {
		t.Errorf("the probe left %v", left)
	}

	d := parseDeps("box", out)
	judgeTrust(&d, now)
	judgeLanguages(&d, testCatalog, now)
	if d.Trust == nil || d.Trust.System == "" || len(d.Trust.Distrusted) != 2 || len(d.Trust.Stores) != 5 {
		t.Fatalf("%+v", d.Trust)
	}
	byWhere := map[string]DepsFinding{}
	for _, f := range d.Findings {
		if f.Rule == "trust" {
			byWhere[f.Where[0]] = f
		}
	}
	ctr := byWhere["container web: /etc/ssl/certs/ca-certificates.crt"]
	if ctr.Severity != "warn" || ctr.Container != "web" || !strings.Contains(ctr.Title, "container web (example/web:1) trusts 1 root(s) the system distrusts: Bad Root CA - G3") ||
		!strings.Contains(ctr.Detail, "deselected in /etc/ca-certificates.conf (mozilla/Bad_Root_CA_-_G3.crt); blocked by its ca-certificates package: intermediate cert compromise") || !strings.Contains(ctr.Fix, "a newer image of web") {
		t.Errorf("container: %+v", ctr)
	}
	node := byWhere["node: "+mise+"/node/24.1.0/bin/node"]
	if node.Severity != "warn" || !strings.Contains(node.Detail, "other root(s)") || !strings.Contains(node.Fix, "--use-openssl-ca") {
		t.Errorf("node: %+v", node)
	}
	// Only an expired root beyond the system's: information.
	cf := byWhere["certifi: "+home+"/.local/share/uv/tools/yt/lib/python3.14/site-packages/certifi/cacert.pem"]
	if cf.Severity != "info" || !strings.Contains(cf.Detail, "Old Root") || !strings.Contains(cf.Detail, "expired") {
		t.Errorf("certifi: %+v", cf)
	}
	if len(byWhere) != 3 {
		t.Errorf("%d trust findings: %+v", len(byWhere), byWhere)
	}
	text := textDeps(DepsReport{Devices: []DepsDevice{d}})
	for _, want := range []string{"trust: the system's store /etc/ssl/certs/ca-certificates.crt, 1 root(s); 2 distrusted entr(ies)", "trust: container web /etc/ssl/certs/ca-certificates.crt, 2 root(s), 1 not in the system's, 1 it distrusts", "uses the system's store", "trust not read: trust stores lmice does not compare yet"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	// The project's Node pin names 24.1.0 and the Node is behind.
	for _, f := range d.Findings {
		if f.Rule == "runtime" && f.Package == "node" && f.Version == "24.1.0" && !strings.Contains(f.Fix, "a project's pin that does not take 24.22.1 is its own step: "+filepath.Join(dir, "proj/app/mise.toml")+": 24.1.0") {
			t.Errorf("%+v", f)
		}
	}
}

// The release data lags an install already here: Ruby 3.4.14 installed
// while the catalog still says 3.4.13. The kept 3.4.8 points at 3.4.14,
// never back at 3.4.13.
func TestDepsRuntimeLatestNeverOlderThanAnInstall(t *testing.T) {
	raw := strings.Join([]string{
		"user=jane", "home=/home/jane",
		"rt=mise|ruby|3.4.8|/home/jane/.local/share/mise/installs/ruby/3.4.8",
		"rt=mise|ruby|3.4.14|/home/jane/.local/share/mise/installs/ruby/3.4.14",
		"pin=global|ruby|3.4.14|/home/jane/.config/mise/config.toml",
		"done=ok",
	}, "\n")
	d := parseDeps("box", raw)
	judgeLanguages(&d, testCatalog, time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC))
	for _, l := range d.Languages {
		if l.Latest != "3.4.14" {
			t.Fatalf("%s latest %s, want 3.4.14", l.Version, l.Latest)
		}
	}
	for _, f := range d.Findings {
		if strings.Contains(f.Fix, "3.4.13") || strings.Contains(f.Title, "3.4.13") {
			t.Fatalf("suggests the older patch: %+v", f)
		}
	}
}

// bitnamiRanges is Bitnami's one range with a fix per branch.
func bitnamiRanges(pairs ...string) []osvRange {
	ev := []map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		ev = append(ev, map[string]string{"introduced": pairs[i]}, map[string]string{"fixed": pairs[i+1]})
	}
	return []osvRange{{Type: "SEMVER", Events: ev}}
}

// pythonCatalog: 3.13 (newest 3.13.18), 3.14 and 3.15 released; no 3.16.
func pythonCatalog() catalog {
	return func(product string) []Cycle {
		if product != "python" {
			return nil
		}
		return []Cycle{
			{Cycle: "3.15", EOL: json.RawMessage(`"2031-10-31"`), Latest: "3.15.2", LatestReleaseDate: "2026-10-25"},
			{Cycle: "3.14", EOL: json.RawMessage(`"2030-10-31"`), Latest: "3.14.10", LatestReleaseDate: "2026-10-25"},
			{Cycle: "3.13", EOL: json.RawMessage(`"2029-10-31"`), Latest: "3.13.18", LatestReleaseDate: "2026-10-25"},
		}
	}
}

// An advisory's fixed version is the one on the install's own branch:
// Bitnami's ranges name one per branch, and one fixed only in a version
// not yet released (3.16.0) never makes the finding "a later branch".
func TestDepsRuntimeAdvisoriesByBranch(t *testing.T) {
	advs := map[string]map[string][]advisory{"Bitnami": {"python": {
		{ID: "BIT-python-crit", Severity: "CRITICAL", Ranges: bitnamiRanges("0", "3.12.16", "3.13.0", "3.13.18", "3.14.0", "3.14.10")},
		{ID: "BIT-python-high", Severity: "HIGH", Ranges: bitnamiRanges("0", "3.12.15", "3.13.0", "3.13.16", "3.14.0", "3.14.8")},
		{ID: "BIT-python-old", Severity: "CRITICAL", Ranges: bitnamiRanges("0", "3.12.10", "3.13.0", "3.13.10")},
		{ID: "BIT-python-main", Severity: "LOW", Ranges: bitnamiRanges("0", "3.16.0")},
		{ID: "BIT-python-later", Severity: "MEDIUM", Ranges: bitnamiRanges("0", "3.15.0")},
		{ID: "BIT-python-unreleased", Severity: "MEDIUM", Ranges: bitnamiRanges("0", "3.12.20", "3.13.0", "3.13.19")},
	}}}
	now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	read := func(version string) DepsDevice {
		raw := strings.Join([]string{
			"user=jane", "home=/home/jane",
			"rt=mise|python|" + version + "|/home/jane/.local/share/mise/installs/python/" + version,
			"pin=global|python|" + version + "|/home/jane/.config/mise/config.toml",
			"done=ok",
		}, "\n")
		d := parseDeps("box", raw)
		judgeDeps(&d, advs, &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}, nil, now)
		judgeLanguages(&d, pythonCatalog, now)
		fixCommands(&d, false)
		return d
	}
	vuln := func(d DepsDevice) *DepsFinding {
		for i := range d.Findings {
			if d.Findings[i].Rule == "vulnerability" {
				return &d.Findings[i]
			}
		}
		return nil
	}

	d := read("3.13.15")
	v := vuln(d)
	if v == nil {
		t.Fatalf("no vulnerability: %+v", d.Findings)
	}
	// Five apply (the old one is fixed below 3.13.15); the critical one
	// counts, and the branch's fix is 3.13.18, the lowest that fixes the
	// two with a released fix on 3.13.
	if len(v.Advisories) != 5 || slices.Contains(v.Advisories, "BIT-python-old") {
		t.Errorf("advisories: %v", v.Advisories)
	}
	if v.Severity != "critical" || v.Fixed != "3.13.18" {
		t.Errorf("severity %s fixed %s", v.Severity, v.Fixed)
	}
	for _, s := range []string{"3.16.0", "a later branch:", "mise install python@3.13.19", "python@3.15"} {
		if strings.Contains(v.Fix, s) {
			t.Errorf("fix names %q: %s", s, v.Fix)
		}
	}
	if !strings.HasPrefix(v.Fix, "mise install python@3.13.18 now (it fixes a known vulnerability of 3.13.15") || !strings.Contains(v.Fix, "the 3 with no released fix on branch 3.13") {
		t.Errorf("fix: %s", v.Fix)
	}
	if !strings.Contains(v.Detail, "on its branch 3.13, 3.13.18 fixes 2; no released fix on branch 3.13 for") || !strings.Contains(v.Detail, "BIT-python-later (fixed in 3.15.0, branch 3.15)") ||
		!strings.Contains(v.Detail, "BIT-python-unreleased") || strings.Contains(v.Detail, "3.16.0") || strings.Contains(v.Detail, "3.13.19") {
		t.Errorf("detail: %s", v.Detail)
	}
	if v.FixCommand != "lmice deps fix -d box --advisory BIT-python-crit -y" {
		t.Errorf("fix command: %q", v.FixCommand)
	}
	// The runtime's own finding: behind, and taken at once, as an
	// advisory names 3.13.15.
	for _, f := range d.Findings {
		if f.Rule == "runtime" && (!strings.Contains(f.Fix, "now (it fixes a known vulnerability") || f.FixCommand == "") {
			t.Errorf("runtime: %+v", f)
		}
	}

	// On 3.13.18 the critical clears: what is left has no released fix
	// on its branch, a warning that says so and advises no install.
	v = vuln(read("3.13.18"))
	if v == nil || v.Severity != "warn" || v.Fixed != "" || v.FixCommand != "" || len(v.Advisories) != 3 {
		t.Fatalf("on 3.13.18: %+v", v)
	}
	if !strings.HasPrefix(v.Fix, "no released fix on branch 3.13 yet") || strings.Contains(v.Fix, "install") {
		t.Errorf("on 3.13.18 fix: %s", v.Fix)
	}
}

// A patch that fixes no known vulnerability of the install waits the
// fleet's 14 days: the text says from when, deps fix only plans it, and
// an unknown publishing day is said as unknown.
func TestDepsRuntimePatchWaitsTheReleaseAge(t *testing.T) {
	now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	cat := func(date string) func() catalog {
		return func() catalog {
			return func(product string) []Cycle {
				if product != "ruby" {
					return nil
				}
				return []Cycle{{Cycle: "3.4", EOL: json.RawMessage(`"2028-03-31"`), Latest: "3.4.13", LatestReleaseDate: date}}
			}
		}
	}
	read := func(date string) DepsDevice {
		d := parseDeps("box", "user=jane\nhome=/home/jane\nrt=mise|ruby|3.4.8|/home/jane/.local/share/mise/installs/ruby/3.4.8\npin=global|ruby|3.4.8|/home/jane/.config/mise/config.toml\ndone=ok")
		judgeLanguages(&d, cat(date), now)
		fixCommands(&d, false)
		return d
	}
	runtime := func(d DepsDevice) DepsFinding {
		for _, f := range d.Findings {
			if f.Rule == "runtime" {
				return f
			}
		}
		t.Fatalf("no runtime finding: %+v", d.Findings)
		return DepsFinding{}
	}
	path := "/home/jane/.local/share/mise/installs/ruby/3.4.8"
	young := read("2026-11-15")
	if l := young.Languages[0]; l.HeldUntil != "2026-11-29" || l.LatestDate != "2026-11-15" {
		t.Errorf("held: %+v", l)
	}
	if f := runtime(young); f.FixCommand != "" || !strings.Contains(f.Fix, "mise install ruby@3.4.13 from 2026-11-29 (published 2026-11-15; a patch that fixes no known vulnerability of 3.4.8 waits the fleet's 14 days)") || strings.Contains(f.Fix, "at once") {
		t.Errorf("young: %+v", f)
	}
	step := FixStep{path: path}
	planRuntime(&FixDevice{}, &step, young)
	if step.Action != "plan" || !strings.Contains(step.Why, "the fleet takes it from 2026-11-29") {
		t.Errorf("deps fix on a young patch: %+v", step)
	}
	unknown := read("")
	if f := runtime(unknown); f.FixCommand != "" || !strings.Contains(f.Fix, "lmice does not know when 3.4.13 was published") {
		t.Errorf("unknown: %+v", f)
	}
	step = FixStep{path: path}
	planRuntime(&FixDevice{}, &step, unknown)
	if step.Action != "plan" || !strings.Contains(step.Why, "does not know when it was published") {
		t.Errorf("deps fix on an undated patch: %+v", step)
	}
	old := read("2026-10-01")
	if f := runtime(old); f.FixCommand != "lmice deps fix -d box --runtime ruby -y" || !strings.Contains(f.Fix, "now (published 2026-10-01, older than the fleet's 14 days)") {
		t.Errorf("old enough: %+v", f)
	}
	step = FixStep{path: path}
	planRuntime(&FixDevice{}, &step, old)
	if step.Action != "apply" {
		t.Errorf("deps fix on an old enough patch: %+v", step)
	}
}
