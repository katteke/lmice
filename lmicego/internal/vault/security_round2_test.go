package vault

import (
	"strings"
	"testing"
)

func TestSudoRefusalBlocksFlagBypassAndConfig(t *testing.T) {
	blocked := [][]string{
		{"lmice", "--config", "/tmp/evil.toml", "fleet", "exec", "-d", "box", "--", "id"},
		{"lmice", "--config=/tmp/evil.toml", "health"},
		{"lmice", "-d", "box", "fleet", "exec", "--", "id"},
		{"lmice", "--device", "box", "vault", "show", "personal/a"},
		{"lmice", "--in", "fleet1", "shell"},
		{"lmice", "-o", "json", "windows", "run", "-d", "pc"},
	}
	for _, cmd := range blocked {
		if got := sudoRefusal(cmd); got == "" {
			t.Errorf("expected sudoRefusal to reject %q, got empty", cmd)
		}
	}
	allowed := [][]string{
		{"lmice", "-d", "box", "ssh", "keys-only", "-y"},
		{"lmice", "-o", "json", "harden", "apply", "-y"},
	}
	for _, cmd := range allowed {
		if got := sudoRefusal(cmd); got != "" {
			t.Errorf("expected sudoRefusal to allow %q, got %q", cmd, got)
		}
	}
}

func TestURLHostRejectsBackslashAndControlChars(t *testing.T) {
	bad := []string{
		`https://evil.example\@allowed.example/`,
		"https://allowed.example/\nEvil",
		`ftp://allowed.example/file`,
	}
	for _, raw := range bad {
		if got := urlHost(raw); got != "" {
			t.Errorf("urlHost(%q) = %q, want empty", raw, got)
		}
	}
	if got := urlHost("https://API.Example.com:443/v1"); got != "api.example.com" {
		t.Errorf("urlHost valid = %q, want api.example.com", got)
	}
	// Userinfo host extraction must return the actual host (evil.example), never the userinfo.
	if got := urlHost("https://allowed.example@evil.example/api"); got != "evil.example" {
		t.Errorf("urlHost userinfo = %q, want evil.example", got)
	}
}

func TestKeyLineScriptChecksSymlinkAndUmask(t *testing.T) {
	s := keyLineScript(vaultTarget{File: "/etc/app/env", Key: "API_KEY"})
	for _, want := range []string{"umask 077", `[ ! -L "$f" ] && [ -f "$f" ]`, `rm -f "$t"`} {
		if !strings.Contains(s, want) {
			t.Errorf("keyLineScript missing %q:\n%s", want, s)
		}
	}
}
