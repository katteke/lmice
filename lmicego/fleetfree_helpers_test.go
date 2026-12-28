package main

import (
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// TestLmicesOwnHelperProcessesNeedNoFleetWord: the processes lmice starts
// itself on Windows (the passphrase window, the administrator's step of a
// public-inbound fix, the Local System run of a join's store step) carry no
// fleet word, so on a PC of several fleets they must not be refused (seen
// 14-12: keys protect's window ended at once with exit 2). Everything else
// still needs one.
func TestLmicesOwnHelperProcessesNeedNoFleetWord(t *testing.T) {
	if !platform.NativeWindows {
		t.Skip("lmice.exe's helpers")
	}
	free := []struct {
		name string
		rest []string
	}{
		{"vault", []string{"passphrase", "--show-once", "12"}},
		{"harden", []string{publicInboundElevated, "public-inbound", "{}"}},
		{"server", []string{"join", "--system-store", `C:\ProgramData\lmice-join-0123456789abcdef`, "--ops", "ready"}},
		{"server", []string{"join", "--elevated", "x"}},
	}
	for _, c := range free {
		if !fleetFree(c.name, cli.Options{Rest: c.rest}) {
			t.Errorf("lmice %s %v is refused without a fleet word", c.name, c.rest)
		}
	}
	bound := []struct {
		name string
		rest []string
	}{
		{"vault", []string{"show", "x"}},
		{"vault", []string{"passphrase"}},
		{"harden", []string{"fix", "public-inbound"}},
		{"harden", nil},
		{"server", []string{"join", "hub"}},
		{"keys", nil},
	}
	for _, c := range bound {
		if fleetFree(c.name, cli.Options{Rest: c.rest}) {
			t.Errorf("lmice %s %v runs without a fleet word", c.name, c.rest)
		}
	}
}
