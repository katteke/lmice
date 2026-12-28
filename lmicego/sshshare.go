package main

// One SSH connection to each Linux or macOS machine for a whole Attention
// run. Attention's readers (health, services, events, intrusion, steps,
// standby, power recover, deps, tweaks...) each logged in to each machine on
// its own: 11 logins to one machine a run, and each login's post-quantum key
// exchange (sntrup761x25519) took 0.12 s of this machine's CPU, about a
// quarter of the run's CPU (measured 2026-12-10: 48 logins, 4.3 s of 16.8 s).
//
// So the run opens one connection to each machine it will read (the
// machine's own SSH command from the fleet list, its pinned host key and
// the fleet key, as every reader's) as an OpenSSH control master with its
// socket in the run's own private folder, and hands that folder to every
// reader in LINUXMICE_SSH_SHARE. runOnce puts the socket in front of the
// machine's SSH command, so the reader's session goes over that connection:
// no login and no key exchange of its own. A reader that comes before the
// connection is up waits for it (at most sshShareWait); one whose machine
// gave no connection, or whose session the machine refused (sshd's
// MaxSessions, 10 by default), logs in itself as before. The connections
// close when the run ends; the folder goes with them.
//
// Every other lmice command keeps ControlMaster=no: no connection outlives
// the run, and none is made by anything but lmice for its own run, in a
// folder only this account can enter.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// sshShareEnv names the folder of this run's shared connections.
const sshShareEnv = "LINUXMICE_SSH_SHARE"

// sshShareWait is the longest a reader waits for its machine's connection:
// SSH's own ConnectTimeout (8 s) and a little.
const sshShareWait = 10 * time.Second

// sshShareStep is how often a reader looks whether the connection is up (a
// variable for tests).
var sshShareStep = 20 * time.Millisecond

// sshShareName is a machine's file name in the folder (letters, digits, -
// and _; the rest _).
func sshShareName(id string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, id)
}

// sshShareSocket is the control socket of machine id in dir.
func sshShareSocket(dir, id string) string { return filepath.Join(dir, sshShareName(id)) }

// sshShareOpening marks a connection still being made: readers wait while
// it is there.
func sshShareOpening(dir, id string) string {
	return filepath.Join(dir, sshShareName(id)+".opening")
}

// sshShareable says whether a run shares one connection to m: a Linux or
// macOS machine other than this one that the run will try (not offline,
// held away, refused or a site read through its read-only account), with
// an SSH command of its own. A machine that keeps its data on it (data =
// "local") is left to each reader's own rules.
func sshShareable(m Machine, this string) bool {
	return m.ID != this && !m.Windows && len(m.SSH) > 1 && m.Refused == "" && m.Offline == "" &&
		m.Data != dataLocal && heldAway(m.ID) == "" && !readerSite(m)
}

// sshShareMasterArgv is the command that opens m's shared connection: its
// own SSH command with the control master's options first (SSH takes an
// option's first value, so they stand before the fleet's ControlMaster=no
// and ControlPath=none), and no command (-N).
func sshShareMasterArgv(m Machine, socket string) []string {
	argv := []string{m.SSH[0], "-o", "ControlMaster=yes", "-o", "ControlPath=" + socket, "-o", "ControlPersist=no", "-N"}
	return append(argv, m.SSH[1:]...)
}

// sshShareClientArgv is m's SSH command over the shared connection at
// socket: ControlPath first, ControlMaster=no as the fleet's own.
func sshShareClientArgv(ssh []string, socket string) []string {
	argv := []string{ssh[0], "-o", "ControlPath=" + socket}
	return append(argv, ssh[1:]...)
}

// sshShared is the socket of m's shared connection in this run, "" when
// there is none (no shared run, or the connection was not made). It waits
// while the connection is being made.
func sshShared(m Machine, this string) string {
	dir := os.Getenv(sshShareEnv)
	if dir == "" || m.ID == this || m.Windows || len(m.SSH) < 2 {
		return ""
	}
	socket := sshShareSocket(dir, m.ID)
	deadline := time.Now().Add(sshShareWait)
	for {
		if _, err := os.Stat(sshShareOpening(dir, m.ID)); err != nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(sshShareStep)
	}
	if info, err := os.Stat(socket); err != nil || info.Mode()&os.ModeSocket == 0 {
		return ""
	}
	return socket
}

// sshShareRefused is SSH's own lines when a shared connection would not
// carry a session (the machine's MaxSessions reached), after which SSH
// logs in by itself: they say nothing about the machine.
var sshShareRefused = regexp.MustCompile(`(?m)^(mux_client_[a-z_]+: .*|channel [0-9]+: open failed: .*|Control socket connect\(.*)\r?\n?`)

// sshShareQuiet is stderr without sshShareRefused's lines.
func sshShareQuiet(stderr string) string {
	if !strings.Contains(stderr, "mux_client_") && !strings.Contains(stderr, "open failed") && !strings.Contains(stderr, "Control socket") {
		return stderr
	}
	return sshShareRefused.ReplaceAllString(stderr, "")
}

// attentionSSHShare opens an Attention run's shared connections to the
// fleet's machines (sshShareStart); nothing when the list cannot be read (a
// variable for tests).
var attentionSSHShare = func(config string) func() {
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return func() {}
	}
	return sshShareStart(this, machines)
}

// sshShareStart opens the run's shared connections to machines and sets
// LINUXMICE_SSH_SHARE for the readers the run starts; the function it
// returns closes them, removes the folder and unsets it. Nothing is shared
// when no folder can be made.
func sshShareStart(this string, machines []Machine) func() {
	var opened []Machine
	for _, m := range machines {
		if sshShareable(m, this) {
			opened = append(opened, m)
		}
	}
	if len(opened) == 0 {
		return func() {}
	}
	base := os.Getenv("XDG_RUNTIME_DIR")
	if info, err := os.Stat(base); base == "" || !filepath.IsAbs(base) || err != nil || !info.IsDir() {
		base = attentionHome(".cache/linuxmice")
	}
	if os.MkdirAll(base, 0o700) != nil {
		return func() {}
	}
	// A short name: a socket's path is at most 107 bytes.
	dir, err := os.MkdirTemp(base, "lmice-ssh-")
	if err != nil || os.Chmod(dir, 0o700) != nil {
		return func() {}
	}
	var (
		mu      sync.Mutex
		masters []*exec.Cmd
		wg      sync.WaitGroup
	)
	for _, m := range opened {
		opening := sshShareOpening(dir, m.ID)
		if os.WriteFile(opening, nil, 0o600) != nil {
			continue
		}
		wg.Add(1)
		go func(m Machine) {
			defer wg.Done()
			defer os.Remove(opening)
			socket := sshShareSocket(dir, m.ID)
			argv := sshShareMasterArgv(m, socket)
			cmd := exec.Command(argv[0], argv[1:]...)
			// A run that is killed never reaches its cleanup: where the
			// system can, the connection ends with the run's process.
			endWithParent(cmd)
			if cmd.Start() != nil {
				return
			}
			mu.Lock()
			masters = append(masters, cmd)
			mu.Unlock()
			ended := make(chan struct{})
			go func() { cmd.Wait(); close(ended) }()
			deadline := time.After(sshShareWait)
			for {
				if _, err := os.Stat(socket); err == nil {
					return
				}
				select {
				case <-ended:
					return
				case <-deadline:
					return
				case <-time.After(sshShareStep):
				}
			}
		}(m)
	}
	os.Setenv(sshShareEnv, dir)
	return func() {
		os.Unsetenv(sshShareEnv)
		wg.Wait()
		mu.Lock()
		for _, cmd := range masters {
			// One that ended already says so; its Wait has reaped it.
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		mu.Unlock()
		os.RemoveAll(dir)
	}
}
