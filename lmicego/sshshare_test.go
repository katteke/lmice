package main

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The master's and a reader's SSH command: the shared options first, as
// SSH takes an option's first value, so the fleet's ControlMaster=no and
// ControlPath=none after them do not count.
func TestSSHShareOptionsComeFirst(t *testing.T) {
	m := Machine{ID: "box", SSH: []string{"ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "--", "me@box"}}
	master := strings.Join(sshShareMasterArgv(m, "/run/x/box"), " ")
	if master != "ssh -o ControlMaster=yes -o ControlPath=/run/x/box -o ControlPersist=no -N -o ControlMaster=no -o ControlPath=none -- me@box" {
		t.Fatal(master)
	}
	client := strings.Join(sshShareClientArgv(m.SSH, "/run/x/box"), " ")
	if client != "ssh -o ControlPath=/run/x/box -o ControlMaster=no -o ControlPath=none -- me@box" {
		t.Fatal(client)
	}
}

// Shared: a Linux or macOS machine the run will try. Not this device, a
// Windows PC (its batch), one offline, refused, keeping its data on it,
// or without an SSH command of its own.
func TestSSHShareOnlyMachinesTheRunReads(t *testing.T) {
	setTestHome(t, t.TempDir())
	ssh := []string{"ssh", "--", "box"}
	for _, c := range []struct {
		m    Machine
		want bool
	}{
		{Machine{ID: "box", Kind: "device", SSH: ssh}, true},
		{Machine{ID: "vps", Kind: "server", SSH: ssh}, true},
		{Machine{ID: "here", Kind: "device", SSH: ssh}, false},
		{Machine{ID: "pc", Kind: "device", Windows: true, SSH: ssh}, false},
		{Machine{ID: "off", Kind: "device", SSH: ssh, Offline: "off (Tailscale)"}, false},
		{Machine{ID: "no", Kind: "device", SSH: ssh, Refused: "data boundary"}, false},
		{Machine{ID: "local", Kind: "device", SSH: ssh, Data: dataLocal}, false},
		{Machine{ID: "bare", Kind: "device"}, false},
	} {
		if got := sshShareable(c.m, "here"); got != c.want {
			t.Errorf("%s: %v", c.m.ID, got)
		}
	}
}

// A reader waits while its machine's connection is being made, takes the
// socket once it is there, and logs in itself when there is none.
func TestSSHSharedWaitsForTheConnection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets: Linux and macOS")
	}
	dir, err := os.MkdirTemp("", "lmsh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	old := sshShareStep
	sshShareStep = time.Millisecond
	t.Cleanup(func() { sshShareStep = old })
	m := Machine{ID: "box", SSH: []string{"ssh", "--", "box"}}
	if got := sshShared(m, "here"); got != "" {
		t.Fatal("shared outside a run:", got)
	}
	t.Setenv(sshShareEnv, dir)
	if got := sshShared(m, "here"); got != "" {
		t.Fatal("no connection, yet:", got)
	}
	if err := os.WriteFile(sshShareOpening(dir, "box"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	socket := sshShareSocket(dir, "box")
	go func() {
		time.Sleep(30 * time.Millisecond)
		if l, err := net.Listen("unix", socket); err == nil {
			t.Cleanup(func() { l.Close() })
		}
		os.Remove(sshShareOpening(dir, "box"))
	}()
	if got := sshShared(m, "here"); got != socket {
		t.Fatalf("did not wait for the connection: %q", got)
	}
	if got := sshShared(m, "box"); got != "" {
		t.Fatal("this device over SSH:", got)
	}
	// A plain file is no connection.
	if err := os.WriteFile(filepath.Join(dir, "other"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := sshShared(Machine{ID: "other", SSH: m.SSH}, "here"); got != "" {
		t.Fatal("a file taken for a socket:", got)
	}
}

// A session the shared connection would not carry (sshd's MaxSessions) is
// made by SSH on its own; its lines about that are left out, the rest kept.
func TestSSHShareQuietDropsOnlyTheRefusal(t *testing.T) {
	in := "channel 26: open failed: connect failed: open failed\nmux_client_request_session: session request failed: Session open refused by peer\nreal problem\n"
	if got := sshShareQuiet(in); got != "real problem\n" {
		t.Fatalf("%q", got)
	}
	if got := sshShareQuiet("Permission denied (publickey).\n"); got != "Permission denied (publickey).\n" {
		t.Fatalf("%q", got)
	}
}

// runOn's command on a machine goes over the run's connection when there
// is one: the socket in front of the machine's own SSH command.
func TestRunOnGoesOverTheSharedConnection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh and unix sockets")
	}
	setTestHome(t, t.TempDir())
	dir, err := os.MkdirTemp("", "lmsh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	fake := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"$*\"\necho 'mux_client_request_session: session request failed: Session open refused by peer' >&2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	socket := sshShareSocket(dir, "box")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	t.Setenv(sshShareEnv, dir)
	m := Machine{ID: "box", Kind: "server", SSH: []string{fake, "-o", "ControlPath=none", "--", "box"}}
	r := runOn(m, "here", []string{"true"}, "", 10*time.Second)
	if strings.TrimSpace(r.Stdout) != "-o ControlPath="+socket+" -o ControlPath=none -- box true" || r.Stderr != "" {
		t.Fatalf("%q %q", r.Stdout, r.Stderr)
	}
	os.Unsetenv(sshShareEnv)
	r = runOn(m, "here", []string{"true"}, "", 10*time.Second)
	if strings.TrimSpace(r.Stdout) != "-o ControlPath=none -- box true" {
		t.Fatalf("outside a run: %q", r.Stdout)
	}
}
