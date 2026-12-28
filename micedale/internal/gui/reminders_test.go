package gui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The browsers list says which session a person made: lmice sso's reminder
// "Connect LinuxMice Passwords" ends on an extension a person allowed, and
// one paired the older way (no person behind it, refused now) does not
// end it.
func TestTheBrowsersListSaysWhichAPersonSignedIn(t *testing.T) {
	store := newSessionStore("")
	for _, s := range []storedSession{
		{Subject: deviceSubject, How: "link from a device", Browser: "Chrome on Linux"},
		{Subject: deviceSubject, How: extensionHow, Browser: "LinuxMice Passwords in LibreWolf"},
		{Subject: "alex", Name: "alex", Person: true, How: extensionHow, Browser: "LinuxMice Passwords in Brave"},
	} {
		if _, err := store.add(s); err != nil {
			t.Fatal(err)
		}
	}
	person := map[string]bool{}
	for _, b := range store.list(httptest.NewRequest(http.MethodGet, "/", nil)) {
		person[b.Browser] = b.Person
	}
	if len(person) != 3 || person["Chrome on Linux"] || person["LinuxMice Passwords in LibreWolf"] || !person["LinuxMice Passwords in Brave"] {
		t.Fatal(person)
	}
}

// The Sign-in page's "Turn it on…" runs lmice sso gui, with no word of the
// request reaching it.
func TestTheGUIsOwnSignInIsAJobOfFixedWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "sso-gui", ID: "--source=/tmp", Device: "x"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes --format json sso gui" {
		t.Fatal(args, changes, err)
	}
}

// The steps' buttons (lmice steps) are jobs of fixed words: a device and a
// COMPONENT/STEP are all a request gives, nothing else reaches lmice.
func TestTheStepsAreJobsOfFixedWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "tools-signing", Device: "macbox", ID: "--evil"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes --format json tools signing -d macbox" {
		t.Errorf("tools-signing: %v %v %v", args, changes, err)
	}
	// Keys only names the vault that holds the login password (lmice steps
	// gives it: the agents' vault); a word that is no plain name is refused.
	args, changes, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "ssh-keys-only-sudo", Device: "macbox", ID: "agents"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes vault sudo agents/macbox-login -d macbox -- lmice ssh keys-only -d macbox -y" {
		t.Errorf("ssh-keys-only-sudo: %v %v %v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "ssh-keys-only-sudo", Device: "macbox", ID: "--evil"}); err == nil {
		t.Error("ssh-keys-only-sudo took --evil as its vault")
	}
	args, _, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "steps-run", ID: "rustopviewer/mac-host", Device: "macbox"})
	if err != nil || strings.Join(args, " ") != "--yes --format json steps run rustopviewer/mac-host -d macbox" {
		t.Fatal(args, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "tools-signing", Device: "-d"}, {Kind: "ssh-keys-only-sudo", Device: "a b"},
		{Kind: "steps-run", ID: "rustopviewer", Device: "macbox"}, {Kind: "steps-run", ID: "../x/y", Device: "macbox"}, {Kind: "steps-run", ID: "a/b", Device: ""},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
}

// A site's network from the GUI: private ranges only, as lmice checks.
func TestServerMemberAddSiteNetwork(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-member-add", Device: "vps", ID: "office", A: key, B: "site:192.168.10.0/24"})
	if err != nil || !strings.Contains(strings.Join(args, " "), "--site --lan 192.168.10.0/24") {
		t.Fatal(args, err)
	}
	for _, lan := range []string{"8.8.8.0/24", "0.0.0.0/0", "172.32.0.0/16", "fd00::/64", "100.64.10.0/24"} {
		if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-member-add", Device: "vps", ID: "office", A: key, B: "site:" + lan}); err == nil || !strings.Contains(err.Error(), "private IPv4") {
			t.Errorf("%s: %v", lan, err)
		}
	}
}

// A location from the GUI (ADR 0130): a plain word for a site or a person,
// never for an admin; move takes a word or none.
func TestServerMemberLocation(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for b, want := range map[string]string{
		"site:192.168.10.0/24:north": "--site --lan 192.168.10.0/24 --location north",
		"site::south":                "--site --location south",
		"::north":                    "--key " + key + " --device vps --format json --location north",
		"site:192.168.10.0/24":       "--site --lan 192.168.10.0/24",
	} {
		args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-member-add", Device: "vps", ID: "office", A: key, B: b})
		if err != nil || !strings.Contains(strings.Join(args, " "), want) {
			t.Errorf("%s: %v %v", b, args, err)
		}
	}
	for _, b := range []string{"admin::north", "::North", "site::a;b", "::none"} {
		if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-member-add", Device: "vps", ID: "office", A: key, B: b}); err == nil {
			t.Errorf("%s was taken", b)
		}
	}
	args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-member-move", Device: "vps", ID: "alice", A: "none"})
	if err != nil || strings.Join(args, " ") != "--yes server members move alice --location none --device vps --format json" {
		t.Error(args, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-member-move", Device: "vps", ID: "alice", A: "--x"}); err == nil {
		t.Error("a flag as location")
	}
	if linuxmicePersonJobs["server-member-move"] == "" || !linuxmiceSignedInJobs["server-member-move"] {
		t.Error("move is a person's job")
	}
}

// The head step from the GUI: an account name and, optionally, one public
// key line; a person's job, as it changes who logs in and how root is had.
func TestServerSetupHead(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF head@laptop"
	args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-setup-head", Device: "vps", ID: "lmice", A: key})
	if err != nil || strings.Join(args, " ") != "--yes server setup --device vps --head lmice --head-key "+key+" --format json" {
		t.Fatal(args, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-setup-head", Device: "vps", ID: "lmice"}); err != nil || strings.Contains(strings.Join(args, " "), "--head-key") {
		t.Error(args, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Device: "vps", ID: "root"},
		{Device: "vps", ID: "--yes"},
		{Device: "vps", ID: "lmice", A: "ssh-ed25519 AAAA x\nssh-ed25519 BBBB y"},
		{Device: "vps", ID: "lmice", A: "-----BEGIN OPENSSH PRIVATE KEY-----"},
		{Device: "-d", ID: "lmice"},
	} {
		bad.Kind = "server-setup-head"
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	if linuxmicePersonJobs["server-setup-head"] == "" || !linuxmiceSignedInJobs["server-setup-head"] {
		t.Error("the head step is not a person's job")
	}
}

// Keys only through vault sudo uses a secret, so only a person signed in
// with the password and the authenticator app starts it: no device session,
// local request or the device token does.
func TestAStepThatUsesASecretIsAPersons(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "lmice")
	os.WriteFile(fake, []byte("#!/bin/sh\necho '{}'\n"), 0o755)
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_ACTIONS", "1")
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	body := `{"kind":"ssh-keys-only-sudo","device":"macbox","id":"agents"}`
	job := func(cookie *http.Cookie, remote string) int {
		req := signinRequest(http.MethodPost, "/v1/linuxmice/jobs", body, remote)
		req.Host = "homeserver.example.ts.net:7346"
		req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	for name, cookie := range deviceSessions(t, server, handler) {
		if code := job(cookie, tailnetBrowser); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := postJob(t, server, body, "").Code; code != http.StatusForbidden {
		t.Errorf("a local request: %d", code)
	}
	// Letting a key into a server's WireGuard network, or out: a person's
	// too, never a device session's.
	for _, b := range []string{
		`{"kind":"server-member-add","device":"macbox","id":"laptop","a":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`,
		`{"kind":"server-member-remove","device":"macbox","id":"laptop"}`,
	} {
		body := b
		for name, cookie := range deviceSessions(t, server, handler) {
			req := signinRequest(http.MethodPost, "/v1/linuxmice/jobs", body, tailnetBrowser)
			req.Host = "homeserver.example.ts.net:7346"
			req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "server's network needs you signed in") {
				t.Errorf("%s, %s: %d %s", body, name, rec.Code, rec.Body.String())
			}
		}
	}
	if code := job(personSession(t, server, handler), tailnetBrowser); code != http.StatusAccepted {
		t.Errorf("a person: %d", code)
	}
	// The other steps are anyone's who may change things here (409: the
	// person's job above still runs, one at a time).
	if code := postJob(t, server, `{"kind":"tools-signing","device":"macbox"}`, "").Code; code == http.StatusForbidden {
		t.Errorf("tools signing from a local request: %d", code)
	}
}
