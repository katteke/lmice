package main

import (
	"bytes"
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lmice tools verify: a build signed by lmice's release key is "ok", one
// signed by any other key "refused", a missing file "unread"; exit 0 only
// for ok. The release key here is a test key (siteKey).
func TestToolsVerify(t *testing.T) {
	s := newSigner(t)
	old := siteKey
	siteKey = func() string { return s.pub }
	t.Cleanup(func() { siteKey = old })
	g := &fakeGitHubReleases{files: map[string][]byte{}}
	g.windowsBuild(t, s, "2026.11.20-aaaaaaaaaa")
	dir := t.TempDir()
	file := "lmice-2026.11.20-aaaaaaaaaa-windows-x86_64.tar.gz"
	for name, data := range g.files {
		_ = os.WriteFile(filepath.Join(dir, name), data, 0o644)
	}
	verify := func() (toolsVerifyReport, error) {
		var out bytes.Buffer
		err := toolsVerify(cli.Options{JSON: true}, []string{filepath.Join(dir, file)}, &out)
		var r toolsVerifyReport
		if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
			t.Fatalf("%v %s", jerr, out.String())
		}
		return r, err
	}
	if r, err := verify(); err != nil || r.Checked != "ok" || r.Schema != toolsVerifySchema {
		t.Fatalf("a good build: %+v %v", r, err)
	}
	other := newSigner(t)
	sum, _ := os.ReadFile(filepath.Join(dir, file+".sha256"))
	_ = os.WriteFile(filepath.Join(dir, file+".sha256.minisig"), other.sign(t, sum, "lmice release "+file), 0o644)
	if r, err := verify(); err == nil || r.Checked != "refused" || !strings.Contains(r.Detail, "not the release key's") {
		t.Fatalf("another key: %+v %v", r, err)
	}
	_ = os.Remove(filepath.Join(dir, file+".sha256.minisig"))
	if r, err := verify(); err == nil || r.Checked != "unread" {
		t.Fatalf("no signature: %+v %v", r, err)
	}
	if err := toolsVerify(cli.Options{}, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("no file: no usage error")
	}
}

// The install line's update asks the lmice.exe in use (lmice tools verify)
// for the signature: its "refused" stops the update, its "ok" is said; an
// older lmice.exe without the word leaves minisign.exe or the honest
// "not checked" line. The lmice.exe in use here is a stand-in that answers
// with the report in LMICE_FAKE_VERDICT.
func TestLmiceExeInUseChecksTheSignature(t *testing.T) {
	pwsh := pwshForTests(t)
	s := newSigner(t)
	verdict := filepath.Join(t.TempDir(), "verdict.json")
	t.Setenv("LMICE_FAKE_VERDICT", verdict)
	answering := func(version string) string {
		return "#!/bin/sh\nif [ \"$1\" = tools ] && [ \"$2\" = verify ]; then cat \"$LMICE_FAKE_VERDICT\"; exit 0; fi\necho 'lmice " + version + "'\n"
	}
	g := &fakeGitHubReleases{files: map[string][]byte{}, releases: []string{"2026.11.16-aaaaaaaaaa"}}
	g.windowsBuildWith(t, s, "2026.11.16-aaaaaaaaaa", answering("2026.11.16-aaaaaaaaaa"))
	server := httptest.NewServer(g)
	defer server.Close()
	g.url = server.URL
	oldNative, oldRun := platform.NativeWindows, windowsUpdateRun
	t.Cleanup(func() { platform.NativeWindows, windowsUpdateRun = oldNative, oldRun })
	platform.NativeWindows = true
	_, _, update, _, outputs := windowsUpdateFor(t, pwsh, "ConstrainedLanguage", s, server.URL)
	if r, err := update("ghp_testtokentesttokentest\n", "--token-stdin"); err != nil || r.State != "installed" {
		t.Fatalf("first install: %+v %v\n%s", r, err, lastOutput(*outputs))
	}
	g.releases = append([]string{"2026.11.17-bbbbbbbbbb"}, g.releases...)
	g.windowsBuildWith(t, s, "2026.11.17-bbbbbbbbbb", answering("2026.11.17-bbbbbbbbbb"))
	_ = os.WriteFile(verdict, []byte(`{"schema_version": "linuxmice.tools.verify.v1", "checked": "refused", "detail": "signed with another key than lmice's release key"}`), 0o644)
	if r, err := update(""); err == nil || r.State != "failed" || !strings.Contains(lastOutput(*outputs), "the lmice.exe in use refused the signature") {
		t.Fatalf("refused by the lmice.exe in use: %+v %v\n%s", r, err, lastOutput(*outputs))
	}
	_ = os.WriteFile(verdict, []byte(`{"schema_version": "linuxmice.tools.verify.v1", "checked": "ok", "detail": "checked"}`), 0o644)
	if r, err := update(""); err != nil || r.State != "installed" || r.Version != "2026.11.17-bbbbbbbbbb" || !strings.Contains(lastOutput(*outputs), "by the lmice.exe in use") {
		t.Fatalf("checked by the lmice.exe in use: %+v %v\n%s", r, err, lastOutput(*outputs))
	}
}

// The line never says a signature was checked that was not, and never
// installs on a checksum alone: the lmice.exe in use, minisign.exe or its
// own PowerShell checks it, else nothing is installed.
func TestInstallPs1ClaimsNoCheckItDidNotDo(t *testing.T) {
	for _, gone := range []string{"lmice's release host checked it with lmice's release key before it copied it", "checked it with lmice's release key when it offered this build", "CHECKSUM ONLY (SIGNATURE NOT CHECKED)", "Checksum checked. The signature was not checked"} {
		if strings.Contains(installPs1, gone) {
			t.Errorf("install.ps1 still says %q", gone)
		}
	}
	for _, want := range []string{"tools verify $archive -o json", "Test-Minisign $key", "could not be checked on this PC", "by this PowerShell"} {
		if !strings.Contains(installPs1, want) {
			t.Errorf("install.ps1 lacks %q", want)
		}
	}
}
