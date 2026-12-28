package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// signedBuild is TOOL's build for Windows as the release host makes one:
// bin/PROGRAM holding script, with its checksum file and signature.
func signedBuild(t *testing.T, s *signer, tool, version, program, script string) (file string, archive, sum, sig []byte) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "bin/" + program, Mode: 0o755, Size: int64(len(script))})
	_, _ = tw.Write([]byte(script))
	_ = tw.Close()
	_ = gz.Close()
	file = tool + "-" + version + "-windows-x86_64.tar.gz"
	h := sha256.Sum256(buf.Bytes())
	sum = []byte(hex.EncodeToString(h[:]) + "  " + file + "\n")
	return file, buf.Bytes(), sum, s.sign(t, sum, "lmice release "+file)
}

// productBuild puts a product's signed Windows build into the fake GitHub
// repository, released as TOOL-VERSION.
func (g *fakeGitHubReleases) productBuild(t *testing.T, s *signer, tool, version string) {
	file, archive, sum, sig := signedBuild(t, s, tool, version, tool+".exe", "#!/bin/sh\necho '"+tool+" "+version+"'\n")
	g.files[file], g.files[file+".sha256"], g.files[file+".sha256.minisig"] = archive, sum, sig
	if g.products == nil {
		g.products = map[string][]string{}
	}
	g.products[tool] = append([]string{version}, g.products[tool]...)
}

// A product beside lmice.exe updates with it (the push check's program on
// a Windows PC, say): lmice tools update on the PC, from the fleet's
// GitHub releases repository, adds the one LMICE_WITH names, checked as
// lmice.exe is, beside lmice.exe; later updates bring it to its newest
// without being asked; a swapped build is refused and the one in use stays.
func TestAProductBesideLmiceExeUpdatesWithIt(t *testing.T) {
	pwsh := pwshForTests(t)
	s := newSigner(t)
	g := &fakeGitHubReleases{files: map[string][]byte{}, releases: []string{"2026.11.16-aaaaaaaaaa"}}
	g.windowsBuild(t, s, "2026.11.16-aaaaaaaaaa")
	server := httptest.NewServer(g)
	defer server.Close()
	g.url = server.URL
	oldNative, oldRun := platform.NativeWindows, windowsUpdateRun
	t.Cleanup(func() { platform.NativeWindows, windowsUpdateRun = oldNative, oldRun })
	platform.NativeWindows = true

	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		g.products = nil
		g.productBuild(t, s, "widget", "2026.11.16-1111111111")
		pcHome, _, update, _, outputs := windowsUpdateFor(t, pwsh, mode, s, server.URL)
		program := filepath.Join(pcHome, ".lmice", "widget.exe")
		said := func() string {
			out, _ := exec.Command(program).Output()
			return strings.TrimSpace(string(out))
		}
		t.Setenv("LMICE_WITH", "widget")
		r, err := update("ghp_testtokentesttokentest\n", "--token-stdin")
		if err != nil || r.State != "installed" || r.Products["widget"] != "installed 2026.11.16-1111111111" || said() != "widget 2026.11.16-1111111111" {
			t.Fatalf("%s: added: %+v %v\n%s", mode, r, err, lastOutput(*outputs))
		}
		t.Setenv("LMICE_WITH", "")
		if r, err := update(""); err != nil || r.State != "current" || r.Products["widget"] != "current 2026.11.16-1111111111" || !strings.Contains(r.Detail, "beside it: widget current") {
			t.Fatalf("%s: again: %+v %v\n%s", mode, r, err, lastOutput(*outputs))
		}
		// A newer one comes along with the next update, unasked.
		g.productBuild(t, s, "widget", "2026.11.17-2222222222")
		if r, err := update(""); err != nil || r.Products["widget"] != "installed 2026.11.17-2222222222" || said() != "widget 2026.11.17-2222222222" {
			t.Fatalf("%s: newer: %+v %v\n%s", mode, r, err, lastOutput(*outputs))
		}
		// A swapped build is refused; the one in use stays, and so does
		// lmice's own answer.
		g.productBuild(t, s, "widget", "2026.11.18-3333333333")
		g.files["widget-2026.11.18-3333333333-windows-x86_64.tar.gz"] = []byte("swapped")
		r, _ = update("")
		if r.State != "current" || r.Products["widget"] != "failed 2026.11.18-3333333333" || said() != "widget 2026.11.17-2222222222" || !strings.Contains(lastOutput(*outputs), "does not match its checksum") {
			t.Fatalf("%s: swapped: %+v\n%s", mode, r, lastOutput(*outputs))
		}
		if _, err := os.Stat(filepath.Join(pcHome, ".lmice", "products", "widget", "2026.11.18-3333333333")); err == nil {
			t.Errorf("%s: the refused build was kept among the versions", mode)
		}
	}
}

// The roll of a product from the controller (lmice tools install NAME -d
// PC, which lmice tools roll NAME runs for every native Windows PC): the
// PC runs the install line's script with the update ending against the
// install site, as for lmice, and takes the product from there, checked
// there; a later roll of lmice brings it along. A product the site does
// not carry is refused with the line that makes the site carry it.
func TestARollPutsAProductBesideLmiceExe(t *testing.T) {
	pwsh := pwshForTests(t)
	s := newSigner(t)
	site := t.TempDir()
	const lv, wv = "2026.11.16-abc1234567", "2026.11.20-0123456789"
	put := func(tool, version, program, script string) {
		file, archive, sum, sig := signedBuild(t, s, tool, version, program, script)
		dir := filepath.Join(site, tool, version)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, file), archive, 0o644)
		_ = os.WriteFile(filepath.Join(dir, file+".sha256"), sum, 0o644)
		_ = os.WriteFile(filepath.Join(dir, file+".sha256.minisig"), sig, 0o644)
		_ = os.WriteFile(filepath.Join(site, tool, "latest"), []byte(version+"\nlinux-x86_64\nwindows-x86_64\n"), 0o644)
	}
	put("lmice", lv, "lmice.exe", "#!/bin/sh\necho 'lmice "+lv+"'\n")
	put("widget", wv, "widget.exe", "#!/bin/sh\necho 'widget "+wv+"'\n")
	server := httptest.NewServer(http.FileServer(http.Dir(site)))
	defer server.Close()

	pc := t.TempDir()
	local := filepath.Join(pc, "AppData", "Local")
	var outputs []string
	scripts := rollFleet(t, nil)
	windowsRollSite = func() (siteState, error) {
		return siteState{Base: server.URL, Version: lv, Targets: []string{"linux-x86_64", "windows-x86_64"},
			Products: []siteProduct{{Name: "widget", Version: wv, Targets: []string{"linux-x86_64", "windows-x86_64"}}, {Name: "gadget", Version: wv, Targets: []string{"linux-x86_64"}}}}, nil
	}
	windowsRollRun = func(m Machine, this, sh, ps string, timeout time.Duration) (string, ran, error) {
		scripts.Store(m.ID, ps)
		ps = strings.Replace(ps, "$key = '"+releaseKey()+"'", "$key = '"+s.pub+"'", 1)
		file := filepath.Join(t.TempDir(), "roll.ps1")
		if err := os.WriteFile(file, []byte(ps), 0o600); err != nil {
			return "", ran{}, err
		}
		temp := t.TempDir()
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "NO_COLOR=1",
				"USERPROFILE="+pc, "LOCALAPPDATA="+local, "TEMP="+temp, "PROCESSOR_ARCHITECTURE=AMD64", "COMPUTERNAME=PC1")
			return cmd
		})
		outputs = append(outputs, string(out))
		return string(out), ran{Started: true}, err
	}
	install := func(words ...string) (windowsRollReport, error) {
		out := &strings.Builder{}
		err := run(append([]string{"tools", "install"}, append(words, "-d", "pc", "-y", "-o", "json")...), out)
		var r windowsRollReport
		if out.Len() > 0 {
			if jerr := json.Unmarshal([]byte(out.String()), &r); jerr != nil {
				t.Fatalf("%v: %s", jerr, out)
			}
		}
		return r, err
	}
	widget := filepath.Join(pc, ".lmice", "widget.exe")

	r, err := install("widget")
	if err != nil || r.Tool != "widget" || r.Version != wv || len(r.Devices) != 1 || r.Devices[0].State != "installed" || !strings.Contains(r.Devices[0].Detail, "widget "+wv+" beside lmice.exe") {
		t.Fatalf("roll of widget: %+v %v\n%s", r, err, lastOutput(outputs))
	}
	if said, _ := exec.Command(widget).Output(); strings.TrimSpace(string(said)) != "widget "+wv {
		t.Fatalf("widget.exe answers %q", said)
	}
	if ps, _ := scripts.Load("pc"); !strings.Contains(ps.(string), "$offer = @('widget' -split ' '") {
		t.Error("the roll's script does not name the product it brings")
	}
	// A roll of lmice brings it along, current.
	if r, err := install("lmice"); err != nil || r.Devices[0].State != "current" || !strings.Contains(r.Devices[0].Detail, "beside it: widget current "+wv) {
		t.Fatalf("roll of lmice: %+v %v\n%s", r, err, lastOutput(outputs))
	}
	// The site carries no such product, or none for Windows: refused before
	// any PC is asked, with what makes the site carry it.
	before := len(outputs)
	if _, err := install("nothere"); err == nil || !strings.Contains(err.Error(), "lmice tools installer build --with widget,gadget,nothere -y") {
		t.Fatalf("a product the site does not carry: %v", err)
	}
	if _, err := install("gadget"); err == nil || !strings.Contains(err.Error(), "has no Windows build") {
		t.Fatalf("a product with no Windows build: %v", err)
	}
	if _, err := install("Bad;name"); err == nil {
		t.Fatal("a name that is no product's was taken")
	}
	if len(outputs) != before {
		t.Error("a refused install reached the PC")
	}
}

// The PC's answer for a product: its own line decides; lmice's follows.
func TestProductRolled(t *testing.T) {
	const v = "2026.11.20-0123456789"
	got := parseWindowsRoll("pc", "lmice-update: product widget installed "+v+"\nlmice-update: blocked 2026.11.20-bbbbbbbbbb\nlmice-update: running lmice 2026.11.14-be8f4b3c87\n", "2026.11.20-bbbbbbbbbb")
	if r := productRolled(got, "widget", v); r.State != "installed" || !strings.Contains(r.Detail, "lmice: blocked") {
		t.Errorf("%+v", r)
	}
	got = parseWindowsRoll("pc", "lmice-update: product widget failed "+v+"\nlmice-update: current V\n", "V")
	if r := productRolled(got, "widget", v); r.State != "failed" {
		t.Errorf("%+v", r)
	}
	if r := productRolled(parseWindowsRoll("pc", "", "V"), "widget", v); r.State != "failed" || !strings.Contains(r.Detail, "said nothing of widget") {
		t.Errorf("%+v", r)
	}
	if r := productRolled(windowsRolled{Device: "pc", State: "skipped", Detail: "held"}, "widget", v); r.State != "skipped" {
		t.Errorf("%+v", r)
	}
}
