package main

import "testing"

func TestSigninValidURL(t *testing.T) {
	bad := []string{
		"",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"https://user:pass@host.example/auth/link/abc",
		"https://host.example/auth/link/abc&calc.exe",
		"https://host.example/auth/link/abc|whoami",
		"https://host.example/auth/link/abc%PATH%",
		"https://host.example/auth/link/abc\nwhoami",
		"https:///no-host",
	}
	for _, raw := range bad {
		if signinValidURL(raw) {
			t.Errorf("signinValidURL(%q) = true, want false", raw)
		}
	}
	good := []string{
		"https://host.example:7346/auth/link/abc123",
		"http://127.0.0.1:7347/auth/link/abc-123_XYZ",
	}
	for _, raw := range good {
		if !signinValidURL(raw) {
			t.Errorf("signinValidURL(%q) = false, want true", raw)
		}
	}
}
