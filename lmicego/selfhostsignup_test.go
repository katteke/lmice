package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// signupRun runs a sign-up script with stand-ins for curl and docker on
// PATH (no network, no container).
func signupRun(t *testing.T, script, curl, docker string) string {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{"curl": curl, "docker": docker} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(script))
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	return string(out)
}

func checksText(checks []DoctorCheck) string {
	var b strings.Builder
	for _, c := range checks {
		b.WriteString(c.Severity + " " + c.Check + ": " + c.Message + "\n")
	}
	return b.String()
}

// Per app, from the component files' [[signups]]: a forge by its own
// pages, the password server by its settings, a token's value never
// leaving the device.
func TestSelfhostSaysWhoCanSignUp(t *testing.T) {
	apps := signupApps(filepath.Join("..", "components"))
	rows := []serviceRow{
		{ID: "forgejo", State: "online", URL: "https://box.example.net:3443"},
		{ID: "vaultwarden", State: "online"},
		{ID: "jellyfin", State: "online"},
	}
	for _, id := range []string{"forgejo", "gitea", "vaultwarden"} {
		if _, ok := signupAppOf(apps, serviceRow{ID: id}); !ok {
			t.Fatalf("no [[signups]] for %s in the component files", id)
		}
	}
	script := signupScript(apps, rows)
	if strings.Contains(script, "jellyfin") {
		t.Errorf("an app no component names is not asked:\n%s", script)
	}

	// The forge with registration off and sign-in required to look.
	closed := `case "$*" in
*explore*) printf '303 https://box.example.net:3443/user/login' ;;
*-o*) printf '200 ' ;;
*) echo '<p>Registration is disabled. Please contact your site administrator.</p>' ;;
esac
`
	// The password server: sign-ups and invitations off, a token set.
	vault := `case "$1" in
ps) echo 'other example/other:1'; echo 'selfhost-vaultwarden example/vaultwarden:1' ;;
inspect) case "$*" in
  *Mounts*) echo '/nonexistent/data|/data' ;;
  *) printf 'SIGNUPS_ALLOWED=false\nINVITATIONS_ALLOWED=false\nADMIN_TOKEN=s3cr3t-value\nDOMAIN=https://box.example.net\n' ;;
  esac ;;
esac
`
	out := signupRun(t, script, closed, vault)
	if strings.Contains(out, "s3cr3t") || strings.Contains(out, "DOMAIN") {
		t.Fatalf("a value left the device:\n%s", out)
	}
	got := checksText(signupChecks(apps, rows, out))
	for _, want := range []string{
		"ok signups forgejo: sign-up off (/user/sign_up: Registration is disabled)",
		"ok signups forgejo: looking in needs an account (/explore/repos sends a visitor to /user/login)",
		"ok signups vaultwarden: sign-up off (SIGNUPS_ALLOWED=false)",
		"ok signups vaultwarden: invitations off (INVITATIONS_ALLOWED=false)",
		"info signups vaultwarden: admin page on: ADMIN_TOKEN is set (its value is not read)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "warn") {
		t.Errorf("closed apps warned:\n%s", got)
	}

	// Both open: the forge's form and anonymous browsing, the password
	// server on its defaults.
	open := `case "$*" in
*-o*) printf '200 ' ;;
*) echo '<form action="/user/sign_up">' ;;
esac
`
	vaultOpen := `case "$1" in
ps) echo 'selfhost-vaultwarden example/vaultwarden:1' ;;
inspect) case "$*" in *Mounts*) ;; *) printf 'DOMAIN=https://box.example.net\nADMIN_TOKEN=\n' ;; esac ;;
esac
`
	got = checksText(signupChecks(apps, rows, signupRun(t, script, open, vaultOpen)))
	for _, want := range []string{
		"warn signups forgejo: sign-up OPEN: anyone who reaches https://box.example.net:3443 gets /user/sign_up without an account; [service] DISABLE_REGISTRATION = true",
		"info signups forgejo: looking in OPEN",
		"warn signups vaultwarden: sign-up ON (SIGNUPS_ALLOWED unset, the app's default is true)",
		"info signups vaultwarden: invitations ON",
		"ok signups vaultwarden: admin page off (ADMIN_TOKEN unset)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}

	// Its saved settings win over the environment; a saved token is set.
	data := t.TempDir()
	os.WriteFile(filepath.Join(data, "config.json"), []byte(`{"signups_allowed": true, "admin_token": "x-secret"}`), 0o600)
	vaultSaved := strings.Replace(vault, "/nonexistent/data|/data", data+"|/data", 1)
	out = signupRun(t, script, closed, vaultSaved)
	if strings.Contains(out, "x-secret") {
		t.Fatalf("a saved value left the device:\n%s", out)
	}
	got = checksText(signupChecks(apps, rows, out))
	if !strings.Contains(got, "warn signups vaultwarden: sign-up ON (saved signups_allowed=true)") || !strings.Contains(got, "admin page on: saved admin_token is set") {
		t.Errorf("saved settings:\n%s", got)
	}

	// No container, no address: said, not guessed.
	got = checksText(signupChecks(apps, []serviceRow{{ID: "gitea", State: "online"}, {ID: "vaultwarden", State: "online"}}, "signup|gitea|address=none\nsignup|vaultwarden|container=none\n"))
	if !strings.Contains(got, "info signups gitea: no address known") || !strings.Contains(got, "info signups vaultwarden: no running container") {
		t.Errorf("unknown:\n%s", got)
	}
	if text := textSelfhost(summariseSelfhost("box", rows, signupChecks(apps, rows, "signup|forgejo|page0=200 \nsignup|forgejo|text0=1\n"))); !strings.Contains(text, "ok    signups forgejo: sign-up off") {
		t.Errorf("text shows the sign-up state when ok:\n%s", text)
	}
}
