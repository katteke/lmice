package main

import "testing"

func TestCommandRisksPreservesRetiredRustEntries(t *testing.T) {
	cases := []struct {
		line string
		want string
	}{
		{"lmice servers reboot -d box", "destructive"},
		{"lmice identity recovery-codes", "destructive"},
		{"lmice vault rotate work", "destructive"},
		{"lmice handover purge", "destructive"},
		{"lmice files copy a b", "logged"},
		{"lmice desktop -d box", "logged"},
		{"lmice signin 1234", "logged"},
		{"lmice signin list", "read"},
		{"lmice signin end-others", "change"},
		{"lmice signin app", "change"},
		{"lmice workspace sync", "change"},
		{"lmice workspace carry", "change"},
		{"lmice workspace diff", "read"},
		{"lmice leave", "change"},
		{"lmice back", "change"},
		{"lmice open", "logged"},
		{"lmice sync", "change"},
		{"lmice agents start", "change"},
		{"lmice agents desktop on", "change"},
		{"lmice agents desktop mcp", "read"},
		{"lmice https apply", "change"},
		{"lmice github push", "change"},
		{"lmice github mirror", "logged"},
		{"lmice backups pull", "change"},
		{"lmice backups usb status", "read"},
		{"lmice checkouts schedule", "change"},
		{"lmice app apply", "change"},
		{"lmice app status", "read"},
		{"lmice rescue action", "change"},
		{"lmice projects tidy", "change"},
		{"lmice tests schedule", "change"},
		{"lmice setup windows", "logged"},
		{"lmice guide", "read"},
	}
	for _, tc := range cases {
		if got := lineRisk(tc.line); got != tc.want {
			t.Errorf("lineRisk(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}
