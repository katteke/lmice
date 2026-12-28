package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Whichever component files the checkout holds (the public one holds
// fewer), each [sso] table among them is read whole.
func TestTheAppsComeFromTheirComponentFiles(t *testing.T) {
	apps, err := loadSSOApps(filepath.Join("..", "components"))
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range apps {
		if app.ID == "" || app.Name == "" || !ssoUnitPattern.MatchString(app.Unit) || app.HTTPSPort == 0 || app.HTTPPort == 0 || app.Source == "" {
			t.Errorf("incomplete: %+v", app)
		}
	}
}

// An app's address is the one that answers: its HTTPS port once something
// serves it, else its own HTTP port where that listens, with a note; never
// an HTTPS address nothing listens on.
func TestAnAppsAddressIsTheOneThatAnswers(t *testing.T) {
	app := ssoApp{ID: "notes", HTTPSPort: 8788, HTTPPort: 8787}
	issuer := "https://box.example.ts.net:8443"
	cases := []struct {
		listening map[int]string
		url, note string
	}{
		{map[int]string{8788: "100.64.0.1", 8787: "100.64.0.1"}, "https://box.example.ts.net:8788", ""},
		{map[int]string{8787: "100.64.0.1"}, "http://100.64.0.1:8787", "nothing serves https port 8788 here yet"},
		{map[int]string{8787: "*"}, "http://box.example.ts.net:8787", "nothing serves https port 8788 here yet"},
		{map[int]string{8787: "fd7a::1"}, "http://[fd7a::1]:8787", "nothing serves https port 8788 here yet"},
		{map[int]string{}, "", "nothing serves https port 8788 here yet"},
		// ss could not be read: the HTTPS address, unchecked.
		{nil, "https://box.example.ts.net:8788", ""},
	}
	for _, c := range cases {
		if url, note := ssoAddress(app, issuer, c.listening); url != c.url || note != c.note {
			t.Errorf("%v: %q, %q; want %q, %q", c.listening, url, note, c.url, c.note)
		}
	}
}

func TestAnSSOTableWithAnUnplainValueIsRefused(t *testing.T) {
	dir := t.TempDir()
	good := "display_name = \"Notes\"\n[health.http]\nurl = \"x\"\n[sso]\nunit = \"notes.service\"\nenv_prefix = \"NOTES\"\nlistening = \"Notes listening on\"\ndatabase = \"notes.sqlite\"\nstore = \"notes.json\"\nsource = \"~/src/notes\"\nhttps_port = 9000\n[other]\nx = 1\n"
	os.WriteFile(filepath.Join(dir, "notes.toml"), []byte(good), 0o644)
	os.WriteFile(filepath.Join(dir, "plain.toml"), []byte("display_name = \"No sso\"\n"), 0o644)
	apps, err := loadSSOApps(dir)
	if err != nil || len(apps) != 1 || apps[0].ID != "notes" || apps[0].Name != "Notes" || apps[0].HTTPSPort != 9000 || apps[0].Blobs != "" {
		t.Fatal(apps, err)
	}
	for _, bad := range []string{
		strings.Replace(good, `"NOTES"`, `"NOTES'; rm"`, 1),
		strings.Replace(good, `"notes.service"`, `"notes"`, 1),
		strings.Replace(good, `"~/src/notes"`, `"~/src/$(id)"`, 1),
		strings.Replace(good, "https_port = 9000", "https_port = 0", 1),
		strings.Replace(good, "https_port = 9000\n", "", 1),
	} {
		os.WriteFile(filepath.Join(dir, "notes.toml"), []byte(bad), 0o644)
		if _, err := loadSSOApps(dir); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
}

func TestTheIssuerAndTheStoreComeFromTheServicesOwnSettings(t *testing.T) {
	exec := "{ path=/home/u/.local/bin/lmidentityd ; argv[]=/home/u/.local/bin/lmidentityd serve --issuer https://host.example.ts.net:8443 --signing-key /k --bind 127.0.0.1:8443 ; ignore_errors=no }"
	if got := issuerFrom(exec); got != "https://host.example.ts.net:8443" {
		t.Error(got)
	}
	if got := issuerFrom("serve --issuer=https://h/ ;"); got != "https://h" {
		t.Error(got)
	}
	env := "# settings\nOTHER=1\nexport STORE_URL='sqlite:///home/u/.local/share/example/identity.sqlite3'\nnot a setting\nBAD NAME=x\n"
	if got := envValue(env, "STORE_URL"); got != "sqlite:///home/u/.local/share/example/identity.sqlite3" {
		t.Error(got)
	}
	// The service's settings pass whole, whatever their names.
	if got := strings.Join(envSettings(env), "|"); got != "OTHER=1|STORE_URL=sqlite:///home/u/.local/share/example/identity.sqlite3" {
		t.Error(got)
	}
	if got, _ := ssoURL("https://host.example.ts.net:8443", 8788); got != "https://host.example.ts.net:8788" {
		t.Error(got)
	}
}

func TestOnlyEnabledAdministratorsAreLetIn(t *testing.T) {
	var a ssoAccess
	a.Users = append(a.Users,
		ssoUser{ID: "8f6c2a50-1111-4c2e-9f00-0123456789ab", Admin: true, Enabled: true},
		ssoUser{ID: "8f6c2a50-2222-4c2e-9f00-0123456789ab", Enabled: true},
		ssoUser{ID: "8f6c2a50-3333-4c2e-9f00-0123456789ab", Admin: true},
		ssoUser{ID: "not-a-uuid,x", Admin: true, Enabled: true})
	if got := a.subjects(); len(got) != 1 || got[0] != "8f6c2a50-1111-4c2e-9f00-0123456789ab" {
		t.Error(got)
	}
}

// The reminders come from the service's own report and the apps' state, so
// each goes away once done: a password never changed, the authenticator
// off or unconfirmed, an app still on its own password; in that order, for
// enabled administrators only, each naming the GUI page and its button.
func TestTheSignInRemindersFollowTheFactsAndEndWhenDone(t *testing.T) {
	var a ssoAccess
	if err := json.Unmarshal([]byte(`{"users": [
		{"id": "1", "username": "alex", "is_admin": true, "enabled": true, "totp": "off", "password_changed_at": null},
		{"id": "2", "username": "member", "is_admin": false, "enabled": true, "totp": "off", "password_changed_at": null},
		{"id": "3", "username": "gone", "is_admin": true, "enabled": false, "totp": "off", "password_changed_at": null}]}`), &a); err != nil {
		t.Fatal(err)
	}
	rows := []ssoStatus{
		{ssoApp: ssoApp{ID: "motehold", Name: "Motehold"}, State: "local", URL: "https://box.example:8788"},
		{ssoApp: ssoApp{ID: "ytdlp-web", Name: "YTDLP Web"}, State: "local"},
		{ssoApp: ssoApp{ID: "other", Name: "Other"}, State: "switched"},
		{ssoApp: ssoApp{ID: "absent", Name: "Absent"}, State: "not-installed"},
	}
	gui := []reminder{{Code: "extension", Title: "Connect LinuxMice Passwords to the vault", Page: "identity", PageName: "Sign-in", Section: "browsers"}}
	got := ssoReminders(a, rows, "box", false, gui)
	var titles []string
	for _, r := range got {
		titles = append(titles, r.Title)
		if r.Page != "identity" || r.PageName != "Sign-in" || r.Section == "" {
			t.Errorf("%+v", r)
		}
	}
	// In the order to take them: the account, the GUI's step, the apps.
	if strings.Join(titles, " | ") != "Set up your sign-in (alex) | Connect LinuxMice Passwords to the vault | Move Motehold to lmice sign-in | Move YTDLP Web to lmice sign-in" {
		t.Fatal(titles)
	}
	// One guided command in a terminal on the sign-in service's device (or
	// lmice.exe on a PC that reaches it): a device's browser session never
	// sets the password or the app.
	for want, r := range map[string]reminder{
		"In a terminal on box: lmice identity setup --user alex": got[0],
		"lmice.exe identity setup --user alex":                   got[0],
		"Move Motehold to Go with lmice sign-in…":                got[2],
		"lmice sso switch ytdlp-web -y":                          got[3],
	} {
		if !strings.Contains(r.Fix, want) {
			t.Errorf("%q lacks %q", r.Fix, want)
		}
	}
	if !strings.Contains(got[0].Detail, "still the one the account was made") || !strings.Contains(got[0].Detail, "no authenticator app") {
		t.Error(got[0].Detail)
	}
	for i, section := range []string{"password", "browsers", "apps", "apps"} {
		if got[i].Section != section {
			t.Errorf("%s: section %q, want %q", got[i].Title, got[i].Section, section)
		}
	}
	// Done: the password changed, the app on, both apps moved.
	a.Users[0].PasswordChanged = json.RawMessage(`"2026-11-08T12:00:00.000Z"`)
	a.Users[0].TOTP = "on"
	rows[0].State, rows[1].State = "switched", "switched"
	if done := ssoReminders(a, rows, "box", false, nil); len(done) != 0 {
		t.Fatal(done)
	}
	// Set up but not confirmed is still left; an lmidentityd that does not
	// report password changes says nothing about the password.
	a.Users[0].TOTP, a.Users[0].PasswordChanged = "pending", nil
	if left := ssoReminders(a, rows, "box", false, nil); len(left) != 1 || left[0].Title != "Set up your sign-in (alex)" || strings.Contains(left[0].Detail, "password at the sign-in service") || !strings.Contains(left[0].Detail, "never confirmed") {
		t.Fatal(left)
	}
}

// Where the GUI takes the password alone as the person (its
// password_person), an account without the authenticator app is no step,
// and the password step and the extension step name the password only.
func TestAPasswordPersonGUINeverAsksForAnAuthenticatorApp(t *testing.T) {
	var a ssoAccess
	if err := json.Unmarshal([]byte(`{"users": [
		{"id": "1", "username": "alex", "is_admin": true, "enabled": true, "totp": "off", "password_changed_at": "2026-11-08T12:00:00.000Z"}]}`), &a); err != nil {
		t.Fatal(err)
	}
	if got := ssoReminders(a, nil, "box", true, nil); len(got) != 0 {
		t.Fatal(got)
	}
	a.Users[0].PasswordChanged = json.RawMessage(`null`)
	got := ssoReminders(a, nil, "box", true, nil)
	if len(got) != 1 || got[0].Title != "Set your sign-in password (alex)" || !strings.Contains(got[0].Fix, "lmice identity password --user alex") {
		t.Fatal(got)
	}
	for _, r := range got {
		if strings.Contains(r.Detail+r.Fix, "authenticator app,") || strings.Contains(r.Detail+r.Fix, "QR") || strings.Contains(r.Detail, "and the app") {
			t.Errorf("%+v", r)
		}
	}
	var gui guiSession
	if err := json.Unmarshal([]byte(`{"password": true, "password_person": true, "browsers": []}`), &gui); err != nil {
		t.Fatal(err)
	}
	steps := guiSteps(gui, func() []string { return []string{"LibreWolf default on box"} })
	if len(steps) != 1 || strings.Contains(steps[0].Detail+steps[0].Fix, "authenticator") || strings.Contains(steps[0].Fix, "app's code") || !strings.Contains(steps[0].Detail, "signed in with your password") {
		t.Fatal(steps)
	}
}

// "Connect LinuxMice Passwords" stands while a browser profile has the
// extension and no browser has it connected by a person; an extension
// connected the older way (no person behind it) is refused, so it does
// not count. It names the GUI's missing password sign-in first.
func TestConnectingLinuxMicePasswordsIsAStepUntilAPersonConnectedIt(t *testing.T) {
	asked := 0
	profiles := func() []string { asked++; return []string{"LibreWolf default on box", "Brave Personal on mac"} }
	var gui guiSession
	if err := json.Unmarshal([]byte(`{"password": false, "browsers": [
		{"how": "link from a device", "person": false},
		{"how": "LinuxMice Passwords extension", "person": false}]}`), &gui); err != nil {
		t.Fatal(err)
	}
	got := guiSteps(gui, profiles)
	// Without the GUI's password sign-in, that comes first: its button and
	// lmice sso gui, and the click goes to it.
	if len(got) != 1 || got[0].Title != "Connect LinuxMice Passwords to the vault" || got[0].Page != "identity" || got[0].Section != "gui-signin" {
		t.Fatal(got)
	}
	if !strings.Contains(got[0].Detail, "LibreWolf default on box and 1 more") || !strings.HasPrefix(got[0].Fix, "First this GUI's password sign-in") || !strings.Contains(got[0].Fix, "lmice sso gui -y") {
		t.Fatalf("%+v", got[0])
	}
	gui.Password = true
	if got = guiSteps(gui, profiles); len(got) != 1 || got[0].Section != "browsers" || !strings.HasPrefix(got[0].Fix, "lmice GUI: after the steps above, sign in") || !strings.Contains(got[0].Fix, "Allow its code on the Sign-in page") {
		t.Fatal(got)
	}
	// Done: a person connected one. The browsers are not asked then.
	gui.Browsers[1].Person = true
	asked = 0
	if got = guiSteps(gui, profiles); len(got) != 0 || asked != 0 {
		t.Fatal(got, asked)
	}
	// No profile has it: nothing to do.
	gui.Browsers[1].Person = false
	if got = guiSteps(gui, func() []string { return nil }); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestTheBrowsersThatHaveLinuxMicePasswordsAreRead(t *testing.T) {
	raw := []byte(`{"devices": [
		{"device": "box", "browsers": [
			{"name": "LibreWolf", "profiles": [{"name": "default", "catalog": [{"extension": "linuxmice-passwords", "state": "outdated"}, {"extension": "other", "state": "installed"}]}]},
			{"name": "Brave", "profiles": [
				{"name": "Home", "catalog": [{"extension": "linuxmice-passwords", "state": "missing"}]},
				{"name": "Work", "catalog": [{"extension": "linuxmice-passwords", "state": "disabled"}]},
				{"name": "Personal", "catalog": [{"extension": "linuxmice-passwords", "state": "elsewhere"}]}]}]},
		{"device": "mac", "status": "offline", "browsers": []}]}`)
	if got := strings.Join(passwordsProfiles(raw), " | "); got != "LibreWolf default on box | Brave Personal on box" {
		t.Fatal(got)
	}
	if got := passwordsProfiles([]byte("not json")); got != nil {
		t.Fatal(got)
	}
}

func TestTheGUIIsAskedOnLoopbackOnly(t *testing.T) {
	for listen, want := range map[string]string{
		"":                "127.0.0.1:7347",
		"127.0.0.1:7399":  "127.0.0.1:7399",
		"0.0.0.0:7350":    "127.0.0.1:7350",
		"[::1]:7351":      "[::1]:7351",
		"100.64.0.9:7352": "127.0.0.1:7352",
		"nonsense":        "127.0.0.1:7347",
		"127.0.0.1:99999": "127.0.0.1:7347",
	} {
		if got := guiLoopback(listen); got != want {
			t.Errorf("%q: %q, want %q", listen, got, want)
		}
	}
}

func TestAValueThatWouldReachAShellLineMustBePlain(t *testing.T) {
	shippedComponents(t)
	setTestHome(t, t.TempDir())
	app := ssoApp{ID: "notes", Name: "Notes", Unit: "notes.service", Prefix: "NOTES", HTTPSPort: 9000, Source: "/src/notes"}
	id := ssoIdentity{Daemon: "/bin/lmidentityd", Settings: []string{"STORE=file:///s/identity.json"}, Issuer: "https://h.example:8443"}
	env, err := ssoEnv(app, "", id, []string{"8f6c2a50-1111-4c2e-9f00-0123456789ab"}, true)
	if err != nil {
		t.Fatal(err)
	}
	// The apps' state root is the [bridge] state of the integration that
	// runs them, never a path written into lmice.
	if !slices.Contains(env, "SSO_STATE=/opt/plugroot-state") {
		t.Errorf("the switch's state root: %v", env)
	}
	for _, bad := range []ssoIdentity{
		{Daemon: "/bin/lmidentityd", Settings: []string{"STORE=file:///s/id'.json"}, Issuer: id.Issuer},
		{Daemon: "/bin/lmidentityd", Settings: id.Settings, Issuer: "https://h.example:8443/$(id)"},
		{Daemon: "/bin/lmi dentityd", Settings: id.Settings, Issuer: id.Issuer},
	} {
		if _, err := ssoEnv(app, "", bad, []string{"x"}, true); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
}

func TestTheSwitchsOutputBecomesSteps(t *testing.T) {
	output := "\n== check\n+ test x\n+ go vet\n\n== stop\n+ systemctl stop a\n\nFAILED at step \"stop\": no\nTo undo what was done: start a again\n"
	steps, said := ssoSteps(output, true)
	if len(steps) != 2 || !steps[0].OK || steps[1].OK || len(steps[0].Commands) != 2 {
		t.Fatalf("%+v", steps)
	}
	if lastFailure(said) != `FAILED at step "stop": no` {
		t.Error(said)
	}
}

// awkProgram is one of the switch's awk programs, as the script holds it.
func awkProgram(t *testing.T, name string) string {
	t.Helper()
	start := strings.Index(ssoSwitchScript, "\n"+name+"='")
	if start < 0 {
		t.Fatalf("no %s in the script", name)
	}
	rest := ssoSwitchScript[start+len(name)+3:]
	return rest[:strings.Index(rest, "'\n")]
}

func TestTheSettingsAreChangedAndChangedBackWithoutLosingALine(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("no awk")
	}
	dir := t.TempDir()
	env := filepath.Join(dir, "env")
	before := "# settings\nA=1\nNOTES_PASSWORD_HASH='$argon2id$x'\nNOTES_OIDC_ISSUER=old\nNOTES_OIDC_ISSUER=twice\nB=2\n"
	os.WriteFile(env, []byte(before), 0o600)
	want := filepath.Join(dir, "want")
	os.WriteFile(want, []byte("NOTES_OIDC_ISSUER=https://i\nNOTES_OIDC_CLIENT_SECRET=s3cr3t\n"), 0o600)
	run := func(program, first string) string {
		t.Helper()
		out, err := exec.Command("awk", "-v", "hash=NOTES_PASSWORD_HASH", "-v", "note=# lmice sso switch 2026-11-08: note",
			"-v", "prefix=NOTES", "-v", "today=2026-11-09", awkProgram(t, program), first, env).Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	switched := run("SET", want)
	expect := "# settings\nA=1\n# lmice sso switch 2026-11-08: note\n#NOTES_PASSWORD_HASH='$argon2id$x'\nNOTES_OIDC_ISSUER=https://i\n#NOTES_OIDC_ISSUER=twice\nB=2\nNOTES_OIDC_CLIENT_SECRET=s3cr3t\n"
	if switched != expect {
		t.Fatalf("switched:\n%s", switched)
	}
	os.WriteFile(env, []byte(switched), 0o600)
	back := run("REVERT", "/dev/null")
	expect = "# settings\nA=1\nNOTES_PASSWORD_HASH='$argon2id$x'\n# lmice sso rollback 2026-11-09: sign-in through LinuxMice off, the local password back\n#NOTES_OIDC_ISSUER=https://i\n#NOTES_OIDC_ISSUER=twice\nB=2\n#NOTES_OIDC_CLIENT_SECRET=s3cr3t\n"
	if back != expect {
		t.Fatalf("back:\n%s", back)
	}
	if strings.Count(back, "\n") < strings.Count(before, "\n") {
		t.Error("a line was lost")
	}
}

func TestTheSwitchScriptRunsAsTheServicesUserAndAsksNothing(t *testing.T) {
	for _, must := range []string{`ROOT=${ROOT-sudo -n}`, "--env-file - --env-key $SECRET_KEY", "test \"$(id -u)\" -ne 0"} {
		if !strings.Contains(ssoSwitchScript, must) {
			t.Errorf("the script should hold %q", must)
		}
	}
	for _, never := range []string{"read -r", "stty", "set -x", "cat $ENV_FILE", "cat \"$ENV_FILE\""} {
		if strings.Contains(ssoSwitchScript, never) {
			t.Errorf("the script must not hold %q", never)
		}
	}
}

// lmice sso gui plans from the facts: a client to register (or the
// callbacks it lacks), a secret only when the settings have none, the plain
// lines that differ, and a restart while the GUI's sign-in is not on; once
// all is in place it changes nothing.
func TestTheGUIsSignInIsPlannedFromTheFactsAndASecondRunChangesNothing(t *testing.T) {
	var a ssoAccess
	if err := json.Unmarshal([]byte(`{"users": [
		{"id": "2b6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a", "username": "alex", "is_admin": true, "enabled": true},
		{"id": "0a6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a", "username": "guest", "is_admin": false, "enabled": true}]}`), &a); err != nil {
		t.Fatal(err)
	}
	gui := guiSession{Addresses: []string{"https://box.example:7346", "https://box.internal:7443/"}}
	issuer, file := "https://box.example:8443", "/home/u/.config/linuxmice/micedale.env"
	g, err := planGUISignin(a, gui, issuer, file, map[string]string{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if g.Register != "add" || g.Secret != "new" || len(g.Lines) != 4 || !g.Restart || g.Client != "micedale" ||
		strings.Join(g.Callbacks, ",") != "https://box.example:7346/auth/oidc/callback,https://box.internal:7443/auth/oidc/callback" ||
		strings.Join(g.Subjects, ",") != "2b6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a" {
		t.Fatalf("%+v", g)
	}
	// Registered with one callback, the secret set, the lines as wanted.
	if err := json.Unmarshal([]byte(`{"users": [{"id": "2b6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a", "is_admin": true, "enabled": true}],
		"clients": [{"client_id": "micedale", "redirect_uris": ["https://box.example:7346/auth/oidc/callback"]}]}`), &a); err != nil {
		t.Fatal(err)
	}
	plain := map[string]string{
		"MICEDALE_OIDC_ISSUER": issuer, "MICEDALE_OIDC_CLIENT_ID": "micedale",
		"MICEDALE_OIDC_REDIRECT_URL":     "https://box.example:7346/auth/oidc/callback,https://box.internal:7443/auth/oidc/callback",
		"MICEDALE_OIDC_ALLOWED_SUBJECTS": "2b6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a",
	}
	if g, _ = planGUISignin(a, gui, issuer, file, plain, true); g.Register != "callbacks" || g.Secret != "kept" || len(g.Lines) != 0 {
		t.Fatalf("%+v", g)
	}
	a.Clients[0].Callbacks = append(a.Clients[0].Callbacks, "https://box.internal:7443/auth/oidc/callback")
	// In place but the GUI not restarted since: only the restart.
	if g, _ = planGUISignin(a, gui, issuer, file, plain, true); g.writes() || !g.Restart {
		t.Fatalf("%+v", g)
	}
	gui.Password = true
	if g, _ = planGUISignin(a, gui, issuer, file, plain, true); g.writes() || g.Restart {
		t.Fatalf("a second run should change nothing: %+v", g)
	}
	// The secret's line empty: a new one; an issuer that moved: its line.
	plain["MICEDALE_OIDC_ISSUER"] = "https://old.example:8443"
	if g, _ = planGUISignin(a, gui, issuer, file, plain, false); g.Secret != "new" || strings.Join(g.Lines, ",") != "MICEDALE_OIDC_ISSUER" || !g.Restart {
		t.Fatalf("%+v", g)
	}
	for _, addresses := range [][]string{nil, {"http://box.example:7346"}, {"https://box.example:7346/path"}} {
		if _, err := planGUISignin(a, guiSession{Addresses: addresses}, issuer, file, plain, true); err == nil {
			t.Errorf("%v: should be refused", addresses)
		}
	}
}

// Of the GUI's settings only the plain sign-in lines' values are read, and
// whether the secret's line is set: never its value.
func TestOnlyTheGUIsPlainSignInLinesAreRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "micedale.env")
	os.WriteFile(file, []byte("MICEDALE_TOKEN=do-not-read\nMICEDALE_OIDC_ISSUER=https://a\nMICEDALE_OIDC_ISSUER=https://second\nMICEDALE_OIDC_CLIENT_SECRET='s3cr3t'\n"), 0o600)
	plain, secret, err := guiSettingsNow(file)
	if err != nil || !secret || plain["MICEDALE_OIDC_ISSUER"] != "https://a" || len(plain) != 1 {
		t.Fatal(plain, secret, err)
	}
	for _, v := range plain {
		if strings.Contains(v, "s3cr3t") || strings.Contains(v, "do-not-read") {
			t.Fatal(plain)
		}
	}
	os.WriteFile(file, []byte("MICEDALE_OIDC_CLIENT_SECRET=\n"), 0o600)
	if _, secret, _ := guiSettingsNow(file); secret {
		t.Fatal("an empty secret line is not a secret")
	}
}

// sso-switch.sh gui registers the client, pipes its secret into the
// settings with the plain lines (nothing printed, the other lines kept, a
// .bak copy first), and a second run keeps the secret it has.
func TestTheGUIsSignInIsWrittenThroughTheSwitchsPipe(t *testing.T) {
	needsPOSIXShell(t)
	for _, tool := range []string{"awk", "curl", "grep", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"issuer": "test"}`)
	}))
	defer issuer.Close()
	dir := t.TempDir()
	daemon := filepath.Join(dir, "lmidentityd")
	os.WriteFile(daemon, []byte(`#!/bin/sh
echo "$1" >> "$(dirname "$0")/calls"
case "$1" in
access) if [ -f "$(dirname "$0")/registered" ]; then echo '{"data": {"clients": [{"client_id": "micedale"}]}}'; else echo '{"data": {"clients": []}}'; fi ;;
client-add) touch "$(dirname "$0")/registered"; echo MICEDALE_OIDC_CLIENT_SECRET=fake-secret-1; echo '{"status": "created"}' >&2 ;;
client-secret-rotate) echo MICEDALE_OIDC_CLIENT_SECRET=fake-secret-2; echo '{"status": "rotated"}' >&2 ;;
client-redirect-add) [ -f "$(dirname "$0")/registered" ] ;;
esac
`), 0o755)
	settings := filepath.Join(dir, "micedale.env")
	os.WriteFile(settings, []byte("MICEDALE_TOKEN=keep-me\nMICEDALE_PUBLIC_URL=https://box.example:7346\n"), 0o600)
	g := guiSignin{Settings: settings, Issuer: issuer.URL, Callbacks: []string{"https://box.example:7346/auth/oidc/callback"},
		Subjects: []string{"2b6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a"}, Secret: "new"}
	id := ssoIdentity{Daemon: daemon, Settings: []string{"STORE=file://" + dir + "/identity.json"}, Words: map[string][]string{
		"identity.access": {"access"}, "identity.client.add": {"client-add"},
		"identity.client.redirect": {"client-redirect-add"}, "identity.client.rotate": {"client-secret-rotate"}}}
	output, err := runSwitchScript(cli.Options{JSON: true}, io.Discard, guiScriptEnv(g, id), "gui")
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	raw, _ := os.ReadFile(settings)
	want := "MICEDALE_TOKEN=keep-me\nMICEDALE_PUBLIC_URL=https://box.example:7346\nMICEDALE_OIDC_ISSUER=" + issuer.URL +
		"\nMICEDALE_OIDC_CLIENT_ID=micedale\nMICEDALE_OIDC_REDIRECT_URL=https://box.example:7346/auth/oidc/callback\nMICEDALE_OIDC_ALLOWED_SUBJECTS=2b6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a\nMICEDALE_OIDC_CLIENT_SECRET=fake-secret-1\n"
	if string(raw) != want {
		t.Fatalf("settings:\n%s", raw)
	}
	if strings.Contains(output, "fake-secret") {
		t.Fatalf("the secret was printed:\n%s", output)
	}
	if info, _ := os.Stat(settings); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	if backups, _ := filepath.Glob(settings + ".bak-*-gui"); len(backups) != 1 {
		t.Fatal(backups)
	}
	// Again, with the secret kept: no new secret, the file the same.
	g.Secret = "kept"
	os.Remove(filepath.Join(dir, "calls"))
	if output, err = runSwitchScript(cli.Options{JSON: true}, io.Discard, guiScriptEnv(g, id), "gui"); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	again, _ := os.ReadFile(settings)
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if string(again) != want || strings.Contains(string(calls), "client-add") || strings.Contains(string(calls), "client-secret-rotate") {
		t.Fatalf("settings:\n%s\ncalls:\n%s", again, calls)
	}
}

// The whole command: it asks, writes through the script, records the tweak
// before it restarts micedale (from the GUI's own button the restart ends
// it), restarts and waits for the GUI to say its sign-in is on; then a
// second run finds it in place and asks nothing.
func TestLmiceSSOGUIWritesRecordsThenRestartsAndASecondRunIsQuiet(t *testing.T) {
	needsPOSIXShell(t)
	for _, tool := range []string{"awk", "curl", "grep", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"issuer": "test"}`)
	}))
	defer issuer.Close()
	dir := t.TempDir()
	daemon := filepath.Join(dir, "lmidentityd")
	os.WriteFile(daemon, []byte(`#!/bin/sh
d=$(dirname "$0")
case "$1" in
access) c=; [ -f "$d/registered" ] && c='{"client_id": "micedale", "redirect_uris": ["https://box.example:7346/auth/oidc/callback"]}'
	echo '{"data": {"users": [{"id": "2b6c0f0e-5a8d-4c55-9a43-6f1e2d3c4b5a", "username": "alex", "is_admin": true, "enabled": true}], "clients": ['"$c"']}}' ;;
client-add) touch "$d/registered"; echo MICEDALE_OIDC_CLIENT_SECRET=fake-secret; echo '{"status": "created"}' >&2 ;;
client-redirect-add) [ -f "$d/registered" ] ;;
*) exit 1 ;;
esac
`), 0o755)
	identityEnv := filepath.Join(dir, "identity.env")
	os.WriteFile(identityEnv, []byte("LINUXMICE_IDENTITY_DATABASE_URL=file://"+dir+"/identity.json\n"), 0o600)
	settings := filepath.Join(dir, "micedale.env")
	os.WriteFile(settings, []byte("MICEDALE_TOKEN=keep-me\n"), 0o600)
	shippedComponents(t)
	t.Setenv("LMICE_IDENTITY_ENV", identityEnv)
	t.Setenv("LMICE_IDENTITY_DAEMON", daemon)
	t.Setenv("LMICE_IDENTITY_ISSUER", issuer.URL)
	t.Setenv("MICEDALE_ENV_FILE", settings)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(dir, "events.jsonl"))
	on, order := false, []string{}
	defer func(a func() (guiSession, bool), r func(bool) error, n func(string) error) {
		askGUI, restartGUI, noteGUITweak = a, r, n
	}(askGUI, restartGUI, noteGUITweak)
	askGUI = func() (guiSession, bool) {
		return guiSession{Password: on, Addresses: []string{"https://box.example:7346"}}, true
	}
	noteGUITweak = func(file string) error { order = append(order, "tweak "+file); return nil }
	restartGUI = func(wait bool) error {
		order = append(order, fmt.Sprintf("restart wait=%v", wait))
		on = true
		return nil
	}

	// Without -y it asks and changes nothing.
	if err := ssoGUI(cli.Options{JSON: true}, io.Discard); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := ssoGUI(cli.Options{JSON: true, Yes: true}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if strings.Join(order, " | ") != "tweak "+settings+" | restart wait=true" || strings.Contains(out.String(), "fake-secret") || !strings.Contains(out.String(), `"password_sign_in": true`) {
		t.Fatalf("%v\n%s", order, out.String())
	}
	raw, _ := os.ReadFile(settings)
	if !strings.Contains(string(raw), "MICEDALE_OIDC_CLIENT_SECRET=fake-secret\n") || !strings.HasPrefix(string(raw), "MICEDALE_TOKEN=keep-me\n") {
		t.Fatalf("%s", raw)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if !strings.Contains(string(log), `"sso.gui"`) {
		t.Fatalf("not in lmice changes: %s", log)
	}
	// Again: in place and on, so nothing is asked, written or restarted.
	order = nil
	out.Reset()
	if err := ssoGUI(cli.Options{JSON: true}, &out); err != nil || len(order) != 0 || !strings.Contains(out.String(), `"changed": false`) {
		t.Fatalf("%v %v\n%s", err, order, out.String())
	}
	if again, _ := os.ReadFile(settings); string(again) != string(raw) {
		t.Fatalf("changed:\n%s", again)
	}
}

// shippedComponents points this build's components at the repository's own
// components/, the files every lmice build carries (ADR 0114).
func shippedComponents(t *testing.T) {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "components"))
	if err != nil {
		t.Fatal(err)
	}
	old := componentsDir
	t.Cleanup(func() { componentsDir = old })
	componentsDir = func() string { return dir }
}

// The sign-in service's words come from its component: lmice sso hands the
// program and each verb to the switch, none written into lmice.
func TestTheSignInServicesWordsComeFromItsComponent(t *testing.T) {
	needsPOSIXShell(t)
	shippedComponents(t)
	dir := t.TempDir()
	env := filepath.Join(dir, "identity.env")
	os.WriteFile(env, []byte("LINUXMICE_IDENTITY_DATABASE_URL=file://"+dir+"/identity.json\n"), 0o600)
	daemon := filepath.Join(dir, "service")
	os.WriteFile(daemon, []byte("#!/bin/sh\n"), 0o755)
	t.Setenv("LMICE_IDENTITY_ENV", env)
	t.Setenv("LMICE_IDENTITY_DAEMON", daemon)
	t.Setenv("LMICE_IDENTITY_ISSUER", "https://h.example:8443")
	id, err := findIdentity()
	if err != nil {
		t.Fatal(err)
	}
	script := strings.Join(id.scriptEnv(), "\n")
	for _, want := range []string{"SSO_DAEMON=" + daemon, "SSO_ACCESS=access", "SSO_CLIENT_ADD=client-add", "SSO_CLIENT_REDIRECT=client-redirect-add", "SSO_CLIENT_ROTATE=client-secret-rotate"} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q in\n%s", want, script)
		}
	}
	// Without a component that answers, it says so.
	componentsDir = func() string { return t.TempDir() }
	if _, err := findIdentity(); err == nil || !strings.Contains(err.Error(), "no sign-in service answers identity.access") {
		t.Errorf("no component: %v", err)
	}
}

func TestSSOValueLimits(t *testing.T) {
	value := strings.Repeat("x", 1000)
	if !ssoValuePattern(value) || ssoValuePattern(value+"x") || ssoValuePattern("") || ssoValuePattern("a b") {
		t.Fatal("expected 1 to 1000 plain characters")
	}
}
