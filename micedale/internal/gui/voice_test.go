package gui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVoiceRequiresPersonAndExactOrigin(t *testing.T) {
	linuxOnly(t, "shell fixture")
	fakeCLI := filepath.Join(t.TempDir(), "lmice")
	err := os.WriteFile(fakeCLI, []byte(`#!/bin/sh
case "$*" in
 "agents voice --format json") echo '{"ready":true}' ;;
 "agents voice --format json transcribe en") read -r line; [ "$line" = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ] || { echo private-error >&2;exit 1; };echo '{"text":"sample","discard":true}' ;;
 *) exit 1 ;;
esac
`), 0700)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fakeCLI)
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	sessions := deviceSessions(t, server, handler)
	fake := newFakeSignInService(t)
	useSignInService(server, fake)
	person := signInWithPassword(t, handler, fake, "pwd", "otp", "mfa")
	const host = "homeserver.example.ts.net:7346"
	const origin = "https://" + host
	request := func(cookie *http.Cookie, method, from, lang, body string, want int) string {
		t.Helper()
		r := signinRequest(method, "/v1/voice?lang="+lang, body, tailnetBrowser, cookie)
		r.Host = host
		r.Header.Set("Origin", from)
		r.Header.Set("Content-Type", "audio/wav")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), "private-error") || strings.Contains(w.Body.String(), "discard") {
			t.Fatalf("status %d want %d: %s", w.Code, want, w.Body.String())
		}
		if w.Code == 200 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable recording")
		}
		return w.Body.String()
	}
	body := strings.Repeat("a", 46)
	for _, cookie := range sessions {
		request(cookie, "POST", origin, "en", body, 403)
	}
	request(person, "POST", "", "en", body, 403)
	request(person, "POST", "https://elsewhere.invalid", "en", body, 403)
	request(person, "POST", origin, "--help", body, 400)
	request(person, "POST", origin, "en", strings.Repeat("a", 1920045), 400)
	request(person, "POST", origin, "en", body+"b", 502)
	if !strings.Contains(request(person, "GET", "", "", "", 200), "true") || !strings.Contains(request(person, "POST", origin, "en", body, 200), "sample") {
		t.Fatal("missing answer")
	}
}
