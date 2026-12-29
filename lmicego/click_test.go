package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// clickStubs replaces everything a click reaches: the window, the key, the
// pause and the fleet device; it returns what was opened and asked.
type clickRecord struct {
	opened []string
	waited bool
	asked  []reachFleet
}

func clickStubs(t *testing.T, exeDir string, signin func(reachFleet) (string, error), open func(string) (string, error)) *clickRecord {
	t.Helper()
	rec := &clickRecord{}
	oldExe, oldOpen, oldSignin, oldWait, oldPause := clickExe, clickOpen, clickSignin, clickWait, clickPause
	t.Cleanup(func() {
		clickExe, clickOpen, clickSignin, clickWait, clickPause = oldExe, oldOpen, oldSignin, oldWait, oldPause
	})
	clickExe = func() (string, error) { return filepath.Join(exeDir, "lmice.exe"), nil }
	clickOpen = func(link string) (string, error) {
		rec.opened = append(rec.opened, link)
		if open != nil {
			return open(link)
		}
		return "an Edge app window", nil
	}
	clickSignin = func(f reachFleet) (string, error) {
		rec.asked = append(rec.asked, f)
		if signin == nil {
			return "", errors.New("not asked for")
		}
		return signin(f)
	}
	clickWait = func(io.Writer) { rec.waited = true }
	clickPause = func() {}
	return rec
}

// Typed in a terminal (or anywhere outside Windows) lmice is the guide as
// before: only lmice.exe alone in its own console, with no words, is a click.
func TestOnlyAClickWithNoWordsOpensTheGUI(t *testing.T) {
	if clicked(nil) {
		t.Fatal("a click outside Windows")
	}
	asWindows(t, windowsHealthAnswer)
	if clicked(nil) || clicked([]string{"health"}) {
		t.Fatal("a console shared with a terminal is no click (ownConsole is false here)")
	}
}

// A joined PC (no reach list) opens the address the install line recorded,
// on its sign-in page, and says why it was not signed in.
func TestAClickOpensTheRecordedGUIOnAJoinedPC(t *testing.T) {
	asWindows(t, windowsHealthAnswer)
	dir := t.TempDir()
	rec := clickStubs(t, dir, nil, nil)
	out := &strings.Builder{}
	if err := runClicked(out); err != nil {
		t.Fatal(err)
	}
	if len(rec.opened) != 0 || !rec.waited || !strings.Contains(out.String(), "lmice knows no GUI for this PC. Joined to a fleet: run the install line") {
		t.Fatalf("no address: opened %v, waited %v: %s", rec.opened, rec.waited, out)
	}
	for _, bad := range []string{"http://ctl.example:7346", "https://ctl.example:7346/x?y", "https://ctl example", "javascript:alert(1)"} {
		os.WriteFile(filepath.Join(dir, guiAddressFile), []byte(bad+"\n"), 0o644)
		rec.opened, rec.waited = nil, false
		runClicked(&strings.Builder{})
		if len(rec.opened) != 0 || !rec.waited {
			t.Fatalf("%q was opened: %v", bad, rec.opened)
		}
	}
	os.WriteFile(filepath.Join(dir, guiAddressFile), []byte("https://ctl.example:7346/\r\n"), 0o644)
	rec.opened, rec.waited = nil, false
	out.Reset()
	runClicked(out)
	if len(rec.opened) != 1 || rec.opened[0] != "https://ctl.example:7346/" || rec.waited || len(rec.asked) != 0 {
		t.Fatalf("opened %v, waited %v, asked %d", rec.opened, rec.waited, len(rec.asked))
	}
	if !strings.Contains(out.String(), "Opened lmice's GUI, https://ctl.example:7346, in an Edge app window") || !strings.Contains(out.String(), "cannot ask for a one-time sign-in link") {
		t.Fatalf("said: %s", out)
	}
	// A browser that cannot be opened keeps the window with the address.
	rec.opened = nil
	out.Reset()
	clickOpen = func(string) (string, error) { return "", errors.New("no browser") }
	runClicked(out)
	if !rec.waited || !strings.Contains(out.String(), "open https://ctl.example:7346 yourself") {
		t.Fatalf("no browser: %s", out)
	}
}

// A PC that is a fleet of its own with no GUI (the solo line, then lmice
// fleet standalone) is told so, never sent to another fleet's install line.
func TestAClickOnAPCOfItsOwnNamesItsFleet(t *testing.T) {
	newCompanies(t, "own")
	rec := clickStubs(t, t.TempDir(), nil, nil)
	out := &strings.Builder{}
	if err := runClicked(out); err != nil {
		t.Fatal(err)
	}
	if len(rec.opened) != 0 || !rec.waited || !strings.Contains(out.String(), "This PC is the fleet workfleet, on its own") || strings.Contains(out.String(), "install line") {
		t.Fatalf("opened %v, waited %v: %s", rec.opened, rec.waited, out)
	}
}

// A PC that reaches its fleet asks a fleet device for a one-time link and
// opens it; a refused link falls back to the GUI's page with the reason.
func TestAClickOnAReachingPCSignsInWithAOneTimeLink(t *testing.T) {
	newCompanies(t, "acmefleet")
	link := "https://ctl.example:7346/auth/link/ABCD1234"
	rec := clickStubs(t, t.TempDir(), func(reachFleet) (string, error) { return link, nil }, nil)
	out := &strings.Builder{}
	runClicked(out)
	if len(rec.asked) != 1 || rec.asked[0].Devices[0].Name != "kctl" || len(rec.opened) != 1 || rec.opened[0] != link {
		t.Fatalf("asked %+v, opened %v", rec.asked, rec.opened)
	}
	if !strings.Contains(out.String(), "acmefleet (https://ctl.example:7346)") || strings.Contains(out.String(), "sign in on the page") {
		t.Fatalf("said: %s", out)
	}
	clickSignin = func(reachFleet) (string, error) { return "", errors.New("kctl: no answer") }
	rec.opened = nil
	out.Reset()
	runClicked(out)
	if len(rec.opened) != 1 || rec.opened[0] != "https://ctl.example:7346/" || !strings.Contains(out.String(), "No one-time sign-in link (kctl: no answer)") {
		t.Fatalf("opened %v: %s", rec.opened, out)
	}
}

// Only the GUI's own one-time path at an https address is taken from a
// device's answer.
func TestSigninLinkTakesOnlyTheGUIsOneTimeLink(t *testing.T) {
	good := `audit: x` + "\n" + `{"schema_version":"linuxmice.signin.v1","links":["https://gui.example:7346/auth/link/K7QMX2PA","https://other.example/auth/link/K7QMX2PA"]}`
	if link, err := signinLink([]byte(good)); err != nil || link != "https://gui.example:7346/auth/link/K7QMX2PA" {
		t.Fatalf("%q %v", link, err)
	}
	for _, bad := range []string{
		``, `not json`, `{"links":[]}`,
		`{"links":["http://gui.example/auth/link/A"]}`,
		`{"links":["https://user@gui.example/auth/link/A"]}`,
		`{"links":["https://gui.example/elsewhere"]}`,
		`{"links":["https://gui.example/auth/link/A?next=https://evil"]}`,
		`{"links":["file:///C:/x"]}`,
	} {
		if link, err := signinLink([]byte(bad)); err == nil {
			t.Fatalf("%s gave %q", bad, link)
		}
	}
}

func TestGuiOpenReusesOneTimeLinkAndMicedaleHint(t *testing.T) {
	newCompanies(t, "acmefleet")
	link := "https://ctl.example:7346/auth/link/OPEN1234"
	rec := clickStubs(t, t.TempDir(), func(reachFleet) (string, error) { return link, nil }, func(string) (string, error) {
		return "lmice-app", nil
	})
	var out bytes.Buffer
	if err := runGui(cli.Options{Rest: []string{"open", "acmefleet"}, JSON: true}, &out); err != nil {
		t.Fatalf("gui open: %v", err)
	}
	if len(rec.asked) != 1 || len(rec.opened) != 1 || rec.opened[0] != link {
		t.Fatalf("asked=%d opened=%v", len(rec.asked), rec.opened)
	}
	var resp struct {
		Schema     string `json:"schema_version"`
		Address    string `json:"address"`
		OpenedWith string `json:"opened_with"`
		SignedIn   bool   `json:"signed_in"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Schema != "linuxmice.gui.open.v1" || resp.OpenedWith != "lmice-app" || !resp.SignedIn {
		t.Fatalf("unexpected json: %v %s", err, out.String())
	}

	// Unknown command `lmice micedale` prints a helpful hint toward `lmice gui open`.
	err := dispatchCommand("micedale", []string{"micedale"}, cli.Options{}, &bytes.Buffer{})
	if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "lmice gui open") {
		t.Fatalf("micedale hint: %v", err)
	}
}

func TestSiblingLmiceAppDetectedBesideLmiceExe(t *testing.T) {
	dir := t.TempDir()
	oldExe := clickExe
	t.Cleanup(func() { clickExe = oldExe })
	clickExe = func() (string, error) { return filepath.Join(dir, "lmice.exe"), nil }

	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	if got := siblingLmiceApp(); got != "" {
		t.Fatalf("unexpected sibling app when missing: %q", got)
	}
	want := filepath.Join(dir, lmiceAppName)
	writeAt(t, want, "app")
	if got := siblingLmiceApp(); got != want {
		t.Fatalf("siblingLmiceApp() = %q, want %q", got, want)
	}
}
