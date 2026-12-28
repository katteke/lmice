package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func TestSigninCodesAreCheckedBeforeAsking(t *testing.T) {
	old := signinCallFunc
	called := false
	signinCallFunc = func(string, string, string, string, string) (map[string]any, json.RawMessage, error) {
		called = true
		return nil, nil, errors.New("should not be called")
	}
	t.Cleanup(func() { signinCallFunc = old })

	_, err := signinApprove("", "nowhere", "abc")
	if err == nil || !strings.Contains(err.Error(), "8 characters") {
		t.Fatalf("got err=%v, want 8 characters", err)
	}
	if called {
		t.Fatal("signinCallFunc was called for invalid code")
	}
}

func TestSigninAppWindowOpensOneAddressWhateverTheCode(t *testing.T) {
	first, ok := signinAppWindowURL("https://box.example:7346/auth/link/abc_DEF-123")
	if !ok || first != "https://box.example:7346/auth/link#abc_DEF-123" {
		t.Fatalf("first=%q ok=%v", first, ok)
	}
	second, ok := signinAppWindowURL("https://box.example:7346/auth/link/xyz987")
	if !ok {
		t.Fatalf("second not ok")
	}
	fixed := func(u string) string { b, _, _ := strings.Cut(u, "#"); return b }
	if fixed(first) != fixed(second) {
		t.Fatalf("base changed: %q vs %q", fixed(first), fixed(second))
	}
	args := signinAppWindowArgs("app-window", first)
	if !slices.Contains(args, "--app=https://box.example:7346/auth/link#abc_DEF-123") {
		t.Fatalf("missing --app arg: %v", args)
	}
	if !slices.Contains(args, "--class=LinuxMice") {
		t.Fatalf("missing --class arg: %v", args)
	}
	for _, a := range args {
		if strings.Contains(a, "abc_DEF-123") && !(strings.HasPrefix(a, "--app=") && strings.HasSuffix(a, "#abc_DEF-123")) {
			t.Fatalf("code leaked into arg %q", a)
		}
	}
	for _, odd := range []string{
		"https://box.example/fleet",
		"https://box.example/auth/link/",
		"https://box.example/auth/link/a?b",
		"https://box.example/auth/link/a/b",
	} {
		if got, ok := signinAppWindowURL(odd); ok {
			t.Errorf("%q unexpectedly matched as %q", odd, got)
		}
	}
}

func TestSigninLinksPrintFirstThenOthers(t *testing.T) {
	text := textSignin(signinReport{
		Action: "link",
		Links:  []string{"https://a/auth/link/x", "https://b/auth/link/x"},
		Detail: "works once",
	})
	if !strings.HasPrefix(text, "Sign-in link: https://a/") {
		t.Fatalf("unexpected start: %q", text)
	}
	if !strings.Contains(text, "also at:   https://b/") {
		t.Fatalf("missing also at: %q", text)
	}
}

func TestSigninListFormatting(t *testing.T) {
	raw := json.RawMessage(`{"waiting":[{"browser":"Firefox","address":"10.0.0.2","since":"2026-12-01T10:00","extension":true}],"browsers":[{"browser":"Chrome","how":"link","until":"2026-12-31T10:00"}]}`)
	text := textSignin(signinReport{
		Device:   "box",
		Action:   "list",
		Detail:   "1 browser(s) signed in, 1 waiting",
		Browsers: raw,
	})
	if !strings.Contains(text, "·········") || !strings.Contains(text, "Sign-in page") {
		t.Fatalf("waiting extension line wrong: %q", text)
	}
	if !strings.Contains(text, "signed in  Chrome  link  until 2026-12-31 10:00") {
		t.Fatalf("signed in line wrong: %q", text)
	}
}

func TestSigninParseArgsAndRefusedInputs(t *testing.T) {
	for _, tc := range []struct {
		rest   []string
		action string
		code   string
		on     []string
		remove bool
		noOpen bool
		window bool
		notify bool
	}{
		{rest: []string{"list"}, action: "list"},
		{rest: []string{"K7QM-X2PA"}, code: "K7QM-X2PA"},
		{rest: []string{"--on", "server1", "app", "--remove"}, action: "app", on: []string{"server1"}, remove: true},
		{rest: []string{"app", "--remove", "--on=box-2"}, action: "app", on: []string{"box-2"}, remove: true},
		{rest: []string{"--notify", "--window", "--no-open"}, notify: true, window: true, noOpen: true},
	} {
		got, err := parseSigninArgs(tc.rest)
		if err != nil {
			t.Fatalf("%v: unexpected error %v", tc.rest, err)
		}
		if got.action != tc.action || got.code != tc.code || !slices.Equal(got.on, tc.on) || got.remove != tc.remove || got.noOpen != tc.noOpen || got.window != tc.window || got.notify != tc.notify {
			t.Fatalf("%v: got %+v", tc.rest, got)
		}
	}
	for _, bad := range [][]string{
		{"--bogus"},
		{"--on"},
		{"--on", "../bad"},
		{"list", "extra"},
		{"ABCD-1234", "list"},
	} {
		if _, err := parseSigninArgs(bad); err == nil {
			t.Errorf("%v: expected usage error", bad)
		}
	}
}

func TestSigninRunCLIApprovalsAndNotify(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	oldCall, oldOpen, oldTell := signinCallFunc, signinOpenFunc, signinAppTellFunc
	t.Cleanup(func() {
		signinCallFunc, signinOpenFunc, signinAppTellFunc = oldCall, oldOpen, oldTell
	})
	var told string
	signinAppTellFunc = func(msg string) { told = msg }
	signinOpenFunc = func(string) bool { return false }
	signinCallFunc = func(config, device, method, path, body string) (map[string]any, json.RawMessage, error) {
		switch path {
		case "/v1/session/link":
			return map[string]any{"urls": []any{"https://box/auth/link/abc123"}}, nil, nil
		case "/v1/session/approve":
			return map[string]any{"browser": "Firefox", "code": "K7QM-X2PA"}, nil, nil
		case "/v1/session/end-others":
			return map[string]any{"signed_out": float64(2)}, nil, nil
		default:
			return nil, nil, errors.New("unexpected path " + path)
		}
	}

	// Refuse --fleet and multiple devices.
	var out bytes.Buffer
	if err := runSignin(cli.Options{Fleet: true}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("--fleet exit=%d err=%v", cli.ExitCode(err), err)
	}
	if err := runSignin(cli.Options{Devices: []string{"a", "b"}}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("two devices exit=%d err=%v", cli.ExitCode(err), err)
	}

	// --notify tells when no browser opened.
	out.Reset()
	if err := runSignin(cli.Options{Devices: []string{"box"}, Rest: []string{"--notify"}, JSON: true}, &out); err != nil {
		t.Fatalf("notify err=%v", err)
	}
	if !strings.Contains(told, "no browser") {
		t.Fatalf("expected notify message, got %q", told)
	}
	var linkDoc signinReport
	if err := json.Unmarshal(out.Bytes(), &linkDoc); err != nil || linkDoc.Action != "link" || linkDoc.Opened {
		t.Fatalf("bad link json: %s (%v)", out.String(), err)
	}

	// end-others dry-run plans without calling.
	if err := runSignin(cli.Options{Devices: []string{"box"}, Rest: []string{"end-others"}, DryRun: true}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("end-others dry-run err=%v", err)
	}
	// approve with -y succeeds and writes audit log.
	out.Reset()
	if err := runSignin(cli.Options{Devices: []string{"box"}, Rest: []string{"k7qm-x2pa"}, Yes: true, JSON: true}, &out); err != nil {
		t.Fatalf("approve err=%v", err)
	}
	if !strings.Contains(out.String(), `"action": "approved"`) {
		t.Fatalf("approve output: %s", out.String())
	}
	rawLog, err := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if err != nil || !strings.Contains(string(rawLog), "signin.approve") {
		t.Fatalf("audit log missing signin.approve: %s (%v)", rawLog, err)
	}
}
