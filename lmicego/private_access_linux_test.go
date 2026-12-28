package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
)

const sampleThread = "aaaaaaaa-1111-2222-3333-444444444444"

func liveRequest(t *testing.T, out io.Writer) (accessRequest, <-chan error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- receiveAccess(out, sampleThread, 4*time.Second) }()
	for range 100 {
		r, err := accessList()
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Pending) == 1 {
			return r.Pending[0], done
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no pending request")
	return accessRequest{}, done
}

func TestPrivateShareOnce(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	for _, name := range []string{"wanted", "excluded"} {
		if err := privateAddRun(cli.Options{Yes: true}, []string{"--text", name}, strings.NewReader("body-"+name), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	r, done := liveRequest(t, &out)
	key := s.identity(t)
	if x, err := accessContents(key, []string{"wanted", "missing"}); err == nil || len(x.Files) != 0 {
		t.Fatal("partial output")
	}
	x, err := accessContents(key, []string{"wanted"})
	if err != nil {
		t.Fatal(err)
	}
	other := r
	other.Thread = "bbbbbbbb-1111-2222-3333-444444444444"
	if err = sendAccess(other, x); err == nil {
		t.Fatal("accepted another thread")
	}
	if err = sendAccess(r, x); err == nil {
		t.Fatal("unprepared sender")
	}
	if err = sendAccess(r, accessTransfer{Action: "prepare"}); err != nil {
		t.Fatal(err)
	}
	if err = sendAccess(r, x); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "body-wanted") || strings.Contains(out.String(), "excluded") {
		t.Fatal("wrong selection")
	}
	if sendAccess(r, x) == nil {
		t.Fatal("replayed")
	}
	data, err := os.ReadFile(accessLog())
	if err != nil || bytes.Contains(data, []byte("body-")) || !bytes.Contains(data, []byte("shared")) {
		t.Fatal("audit")
	}
}
func TestPrivateRevokeBeforeRelease(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	var out bytes.Buffer
	r, done := liveRequest(t, &out)
	vault.Person = func() bool { return false }
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"share", r.ID, "note"}}, io.Discard); err == nil {
		t.Fatal("agent approved")
	}
	if err := r.record("approved", []string{"note"}); err != nil {
		t.Fatal(err)
	}
	bad := r
	bad.Expires = bad.Expires.Add(time.Second)
	if err := sendAccess(bad, accessTransfer{}); err == nil {
		t.Fatal("changed deadline")
	}
	report, err := accessList()
	if err != nil || len(report.Pending) != 1 {
		t.Fatal("lost pending request after failed delivery", err)
	}
	if err = runPrivate(cli.Options{Yes: true, Rest: []string{"revoke", r.ID}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err == nil || out.Len() != 0 {
		t.Fatal("released despite revoke")
	}
	if _, _, err = dialRequest(r.ID); err == nil {
		t.Fatal("live after revoke")
	}
}
func TestPrivateAccessTimeout(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	if err := receiveAccess(io.Discard, sampleThread, 50*time.Millisecond); !errors.Is(err, accessGone) {
		t.Fatal(err)
	}
	r, err := accessList()
	if err != nil || len(r.Pending) != 0 || len(r.History) != 2 || r.History[0].Event != "expired" {
		t.Fatal(r, err)
	}
}

func TestPrivateRequestEndsWithWrappedOutput(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader.Close()
	wrapped := &seenWriter{w: &fleetNamedWriter{w: writer}}
	start := time.Now()
	if err = receiveAccess(wrapped, sampleThread, 3*time.Second); !errors.Is(err, accessGone) || time.Since(start) > 2*time.Second {
		t.Fatal("closed output must end request before expiry", err)
	}
}

func TestPrivateRequestSession(t *testing.T) {
	for _, env := range []string{"CODEX_THREAD_ID", "CLAUDE_SESSION_ID", "ANTIGRAVITY_CONVERSATION_ID", "GEMINI_SESSION_ID", "OPENCODE_SESSION_ID"} {
		t.Setenv(env, "")
	}
	got, err := privateRequestSession(nil)
	if err != nil || !strings.HasPrefix(got, "session-") || !accessSession.MatchString(got) {
		t.Fatalf("fallback session: %q %v", got, err)
	}
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "11111111-2222-3333-4444-555555555555")
	if got, err = privateRequestSession(nil); err != nil || got != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("antigravity env: %q %v", got, err)
	}
	t.Setenv("CLAUDE_SESSION_ID", "claude-session-1")
	if got, err = privateRequestSession(nil); err != nil || got != "claude-session-1" {
		t.Fatalf("claude env: %q %v", got, err)
	}
	if got, err = privateRequestSession([]string{"custom_label.1"}); err != nil || got != "custom_label.1" {
		t.Fatalf("explicit label: %q %v", got, err)
	}
	if _, err = privateRequestSession([]string{"bad label"}); err == nil {
		t.Fatal("accepted label with space")
	}
	if _, err = privateRequestSession([]string{"a", "b"}); err == nil {
		t.Fatal("accepted two args")
	}
}

func TestPrivateShareNonUUIDSession(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)
	if err := privateAddRun(cli.Options{Yes: true}, []string{"--text", "plan"}, strings.NewReader("body-plan"), io.Discard); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- receiveAccess(&out, "session-deadbeef", 4*time.Second) }()
	var req accessRequest
	for range 100 {
		r, err := accessList()
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Pending) == 1 {
			req = r.Pending[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if req.Thread != "session-deadbeef" {
		t.Fatalf("unexpected pending request: %+v", req)
	}
	x, err := accessContents(s.identity(t), []string{"plan"})
	if err != nil {
		t.Fatal(err)
	}
	if err = sendAccess(req, accessTransfer{Action: "prepare"}); err != nil {
		t.Fatal(err)
	}
	if err = sendAccess(req, x); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "body-plan") {
		t.Fatalf("missing body: %s", out.String())
	}
}

func TestPrivateShareResolve(t *testing.T) {
	s := newPrivateTestStore(t)
	s.init(t)

	// No pending requests fails cleanly.
	if _, _, _, err := privateShareResolve(strings.NewReader(""), io.Discard, nil); err == nil {
		t.Fatal("expected error with no pending requests")
	}

	// Agent blocked even with zero args.
	vault.Person = func() bool { return false }
	if err := runPrivate(cli.Options{Yes: true, Rest: []string{"share"}}, io.Discard); err == nil {
		t.Fatal("agent ran share with zero args")
	}
	vault.Person = func() bool { return true }

	var out bytes.Buffer
	r1, done1 := liveRequest(t, &out)
	defer func() {
		_ = sendAccess(r1, accessTransfer{Action: "revoke"})
		<-done1
	}()

	// Pending request exists but store has no items.
	if _, _, _, err := privateShareResolve(strings.NewReader(""), io.Discard, nil); err == nil {
		t.Fatal("expected error with empty store")
	}

	for _, name := range []string{"alpha", "beta"} {
		if err := privateAddRun(cli.Options{Yes: true}, []string{"--text", name}, strings.NewReader("v-"+name), io.Discard); err != nil {
			t.Fatal(err)
		}
	}

	// Single pending request auto-selected, item picked by number.
	var prompt bytes.Buffer
	id, names, cancelled, err := privateShareResolve(strings.NewReader("2\n"), &prompt, nil)
	if err != nil || cancelled || id != r1.ID || len(names) != 1 || names[0] != "beta" {
		t.Fatalf("auto-select: id=%q names=%v cancelled=%v err=%v", id, names, cancelled, err)
	}
	if !strings.Contains(prompt.String(), "Pending request: "+r1.ID) || !strings.Contains(prompt.String(), "1: alpha") || !strings.Contains(prompt.String(), "2: beta") {
		t.Fatalf("unexpected prompt: %s", prompt.String())
	}

	// Blank input cancels cleanly.
	if _, _, cancelled, err = privateShareResolve(strings.NewReader("\n"), io.Discard, []string{r1.ID}); err != nil || !cancelled {
		t.Fatalf("blank cancel: cancelled=%v err=%v", cancelled, err)
	}

	// Invalid item number rejected.
	if _, _, _, err = privateShareResolve(strings.NewReader("99\n"), io.Discard, []string{r1.ID}); err == nil {
		t.Fatal("accepted out-of-range item number")
	}

	// Explicit ID + NAME bypasses picker.
	id, names, cancelled, err = privateShareResolve(strings.NewReader(""), io.Discard, []string{r1.ID, "alpha", "beta"})
	if err != nil || cancelled || id != r1.ID || len(names) != 2 || names[0] != "alpha" || names[1] != "beta" {
		t.Fatalf("explicit args: id=%q names=%v cancelled=%v err=%v", id, names, cancelled, err)
	}
}
