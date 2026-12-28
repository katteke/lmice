package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A head served on the fleet's own authority: installer build puts ca.crt
// on the site and its SHA-256 in site.json, the lines it prints and the
// ones tools installer shows take it first, and a new authority is a new
// site.
func TestInstallerBuildCarriesTheFleetsAuthority(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, ".config", "linuxmice", "forgejo-token"), []byte("secret-token\n"), 0o600)
	s := newSigner(t)
	if s != nil {
		old := siteKey
		siteKey = func() string { return s.pub }
		t.Cleanup(func() { siteKey = old })
	}
	oldKey := fleetPublicKey
	fleetPublicKey = func() string { return "" }
	t.Cleanup(func() { fleetPublicKey = oldKey })
	forge := &fakeForge{t: t, versions: []string{"2026.11.07-aaaaaaaaaa"}, files: map[string][]byte{}}
	forge.release(t, s, "2026.11.07-aaaaaaaaaa", "windows-x86_64", []byte("archive windows"))
	server := httptest.NewServer(forge)
	defer server.Close()
	t.Setenv("LMICE_FORGEJO_URL", server.URL)
	t.Setenv("LMICE_FORGEJO_OWNER", "owner")
	sum := writeFleetCA(t, home, false)
	dir := filepath.Join(home, "site")
	build := func(args ...string) InstallerReport {
		t.Helper()
		var out bytes.Buffer
		if err := run(append([]string{"tools", "installer", "build", "--dir", dir, "-o", "json", "-y"}, args...), &out); err != nil {
			t.Fatal(err)
		}
		var r InstallerReport
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatalf("%v: %s", err, out.String())
		}
		return r
	}
	base := "https://head.fleet.internal:7346/install"
	r := build("--base", base)
	ca, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	authority, _ := os.ReadFile(fleetCAFile(home))
	site, _ := readSite(dir)
	if !r.Changed || r.CASHA256 != sum || site.CASHA256 != sum || !bytes.Equal(ca, authority) {
		t.Fatalf("build: %+v %s", r, site.CASHA256)
	}
	if !strings.Contains(r.Unix, "grep -q ^"+sum+" ") || !strings.Contains(r.Windows, "-eq '"+sum+"'") {
		t.Fatalf("the lines do not take the authority: %s\n%s", r.Unix, r.Windows)
	}
	var shown bytes.Buffer
	if err := run([]string{"tools", "installer", "--dir", dir}, &shown); err != nil || !strings.Contains(shown.String(), "  sh -c 'curl -fsSko lmice-ca.crt "+base+"/ca.crt") || !strings.Contains(shown.String(), "trusts it only when its SHA-256 is "+sum) {
		t.Fatalf("show: %v %s", err, shown.String())
	}
	if r := build(); r.Changed {
		t.Fatal("the same site was written again")
	}
	// lmice https made a new authority: the site carries the new one.
	sum2 := writeFleetCA(t, home, false)
	if r := build(); !r.Changed || r.CASHA256 != sum2 {
		t.Fatalf("a new authority: %+v", r)
	}
	// Served at another address the authority does not sign for: the lines
	// are the plain ones.
	if r := build("--base", "https://box.example.ts.net:7346/install"); r.CASHA256 != "" || r.Unix != "curl -fsSL https://box.example.ts.net:7346/install/install.sh | sh" {
		t.Fatalf("a public certificate's site: %+v", r)
	}
}
