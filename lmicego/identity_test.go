package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func TestIdentitySetupRefusedWithoutTerminal(t *testing.T) {
	oldTerm, oldAgent := identityStdinTerminalFunc, identityIsAgentFunc
	identityStdinTerminalFunc = func() bool { return false }
	identityIsAgentFunc = func() bool { return false }
	t.Cleanup(func() {
		identityStdinTerminalFunc = oldTerm
		identityIsAgentFunc = oldAgent
	})

	var out bytes.Buffer
	_, err := identitySetup("alex", &out)
	if err == nil {
		t.Fatal("expected refusal without terminal")
	}
	msg := err.Error()
	if !strings.Contains(msg, "a person's, typed in a terminal") {
		t.Fatalf("err = %q", msg)
	}
	if !strings.Contains(msg, "lmice.exe identity setup --user alex") {
		t.Fatalf("err = %q", msg)
	}
	if _, err := identitySetup("alex; rm", &out); err == nil {
		t.Fatal("expected invalid account error")
	}
}

func TestIdentityEmailsAndAccountsArePlain(t *testing.T) {
	if err := identityPlainEmail("ops@homeserver.local"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, bad := range []string{"", "no-at", "a@b'; rm", "a b@c", "a@b\n"} {
		if err := identityPlainEmail(bad); err == nil {
			t.Errorf("expected error for email %q", bad)
		}
	}
	for _, good := range []string{"alex", "alex@fleet.internal", "a.b-c_d"} {
		if err := identityPlainAccount(good); err != nil {
			t.Errorf("unexpected error for account %q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "alex'; rm", "a b", "alex\n"} {
		if err := identityPlainAccount(bad); err == nil {
			t.Errorf("expected error for account %q", bad)
		}
	}
}

func TestIdentityPasswordLineValidation(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"pass phrase\n", "pass phrase"},
		{"pass phrase\r\n", "pass phrase"},
		{" spaces kept ", " spaces kept "},
	} {
		got, err := identityPasswordLine([]byte(tc.in))
		if err != nil || string(got) != tc.want {
			t.Errorf("passwordLine(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range [][]byte{
		{},
		[]byte("\n"),
		[]byte("one\ntwo"),
		[]byte("nul\x00byte"),
		bytes.Repeat([]byte{'a'}, 4097),
	} {
		if _, err := identityPasswordLine(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	if _, err := identityPasswordLine(bytes.Repeat([]byte{'a'}, 4096)); err != nil {
		t.Fatalf("expected 4096-byte password to succeed: %v", err)
	}
}

func TestIdentityStatusReadsAppsAndRememberedLength(t *testing.T) {
	data := map[string]any{
		"clients": []any{
			map[string]any{
				"client_id":     "app1",
				"display_name":  "App One",
				"redirect_uris": []any{"https://a/cb"},
				"confidential":  true,
				"enabled":       true,
			},
		},
		"session": map[string]any{
			"hours":                            float64(720),
			"set":                              true,
			"default_hours":                    float64(8),
			"max_hours":                        float64(720),
			"past_default_needs_authenticator": true,
		},
	}
	clients := identityClientsFrom(data)
	if len(clients) != 1 || len(clients[0].Callbacks) != 1 || clients[0].Callbacks[0] != "https://a/cb" || !clients[0].Confidential {
		t.Fatalf("clients = %+v", clients)
	}
	rem := identityRememberFrom(identityMap(data, "session"))
	if rem.Hours != 720 || !rem.Set {
		t.Fatalf("rem = %+v", rem)
	}
	old := identityRememberFrom(nil)
	if old.Hours != 8 || old.Set {
		t.Fatalf("old = %+v", old)
	}
	if identityHoursText(8) != "8 hours" || identityHoursText(24) != "1 day" || identityHoursText(720) != "30 days" {
		t.Fatalf("hours text mismatch")
	}
}

func TestIdentityAccountLookupAndRename(t *testing.T) {
	value := map[string]any{
		"data": map[string]any{
			"users": []any{
				map[string]any{"username": "alex", "email": "Alex@Fleet.internal"},
			},
		},
	}
	if _, err := identityAccountIn(value, "ALEX"); err != nil {
		t.Fatalf("expected ALEX found: %v", err)
	}
	if _, err := identityAccountIn(value, "alex@fleet.internal"); err != nil {
		t.Fatalf("expected email found: %v", err)
	}
	_, err := identityAccountIn(value, "nobody")
	if err == nil || !strings.Contains(err.Error(), "no account nobody") {
		t.Fatalf("err = %v", err)
	}
	if err := identityRenameWords("a@b"); err == nil {
		t.Fatal("expected @ rejected in username")
	}
}

func TestIdentityRefusesAgentsAndHandlesJSON(t *testing.T) {
	oldDaemon, oldAgent, oldStdout := identityRunDaemonFunc, identityIsAgentFunc, identityStdoutTerminalFunc
	identityStdoutTerminalFunc = func() bool { return false }
	t.Cleanup(func() {
		identityRunDaemonFunc = oldDaemon
		identityIsAgentFunc = oldAgent
		identityStdoutTerminalFunc = oldStdout
	})

	identityIsAgentFunc = func() bool { return true }
	if _, err := identityAuthenticatorOn("alex"); err == nil || !strings.Contains(err.Error(), "not to an agent") {
		t.Fatalf("authenticator on agent err = %v", err)
	}
	if _, err := identityRecoveryCodes("alex"); err == nil || !strings.Contains(err.Error(), "not to an agent") {
		t.Fatalf("recovery codes agent err = %v", err)
	}
	if _, err := identitySetPassword("alex"); err == nil || !strings.Contains(err.Error(), "not by an agent") {
		t.Fatalf("password agent err = %v", err)
	}

	identityIsAgentFunc = func() bool { return false }
	identityRunDaemonFunc = func(args []string, _ identityInputMode, _ []byte) (identityDaemonResult, error) {
		switch args[0] {
		case "identity.access":
			return identityDaemonResult{
				Success: true,
				Stdout:  []byte(`{"data":{"users":[{"username":"alex","email":"alex@example.com","display_name":"Alex","is_admin":true,"enabled":true,"totp":"on","last_login":"2026-12-01","aliases":["old@example.com"]}],"clients":[{"client_id":"app1","display_name":"App","redirect_uris":["https://a/cb"],"confidential":true,"enabled":true}],"events":[{"event":"login","outcome":"denied"}],"session":{"hours":24,"set":true,"default_hours":8,"max_hours":720,"past_default_needs_authenticator":true}}}`),
			}, nil
		case "identity.totp.enroll":
			return identityDaemonResult{
				Success: true,
				Stdout:  []byte("otpauth://totp/Test:alex?secret=JBSWY3DPEHPK3PXP&issuer=Test\nsecret: JBSWY3DPEHPK3PXP\n"),
			}, nil
		case "identity.recovery":
			return identityDaemonResult{
				Success: true,
				Stdout:  []byte(`{"data":{"recovery_codes":["CODE-1","CODE-2"]}}`),
			}, nil
		case "identity.session.length":
			return identityDaemonResult{
				Success: true,
				Stdout:  []byte(`{"data":{"hours":720,"set":true,"default_hours":8,"max_hours":720}}`),
			}, nil
		}
		return identityDaemonResult{Success: true, Stdout: []byte(`{"data":{}}`)}, nil
	}

	var buf bytes.Buffer
	if err := runIdentity(cli.Options{JSON: true}, &buf); err != nil {
		t.Fatal(err)
	}
	var report IdentityReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("json %q: %v", buf.String(), err)
	}
	if report.SchemaVersion != identitySchema || len(report.Users) != 1 || report.FailedSignIns != 1 {
		t.Fatalf("report = %+v", report)
	}

	buf.Reset()
	if err := runIdentity(cli.Options{Yes: true, JSON: true, Rest: []string{"authenticator", "on", "--email", "alex"}}, &buf); err != nil {
		t.Fatal(err)
	}
	var secret IdentitySecret
	if err := json.Unmarshal(buf.Bytes(), &secret); err != nil {
		t.Fatalf("secret json: %v", err)
	}
	if secret.Kind != "authenticator" || len(secret.QR) == 0 || secret.Values[0] != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("secret = %+v", secret)
	}

	buf.Reset()
	if err := runIdentity(cli.Options{Yes: true, Rest: []string{"authenticator", "confirm", "--user", "alex"}}, &buf); cli.ExitCode(err) != 2 {
		t.Fatalf("missing --code err = %v (code %d)", err, cli.ExitCode(err))
	}
	if err := runIdentity(cli.Options{Yes: true, Rest: []string{"remember", "--hours", "721"}}, &buf); cli.ExitCode(err) != 2 {
		t.Fatalf("bad --hours err = %v (code %d)", err, cli.ExitCode(err))
	}
}
