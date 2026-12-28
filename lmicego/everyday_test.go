package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

func setupEverydayTestEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", home+"/events.jsonl")
	t.Setenv("LMICE_FLEET", home+"/no-fleet")
	t.Setenv("LINUXMICE_SYNC_CONFIG", filepath.Join(home, "sync.toml"))
	t.Setenv("LINUXMICE_DATA_CONFIG", filepath.Join(home, "data.toml"))
	t.Setenv(localDeviceEnv, "")

	oldLocal := everydayLocalDeviceFunc
	oldTTY := everydayIsTerminal
	oldOffer := everydayOfferFunc
	oldWS := everydayWorkspaceRun
	oldSSH := everydayInteractiveSSH
	oldExec := everydaySSHExecFunc
	t.Cleanup(func() {
		everydayLocalDeviceFunc = oldLocal
		everydayIsTerminal = oldTTY
		everydayOfferFunc = oldOffer
		everydayWorkspaceRun = oldWS
		everydayInteractiveSSH = oldSSH
		everydaySSHExecFunc = oldExec
	})
	everydayLocalDeviceFunc = func(string) (string, error) { return "laptop", nil }
	everydayIsTerminal = func() bool { return true }
	everydayOfferFunc = func(string) bool { return false }
	return home
}

func TestEverydaySyncPairsResolution(t *testing.T) {
	home := setupEverydayTestEnv(t)
	// No sync.toml -> error naming how to pair.
	if _, _, err := everydayPeer("", "", dataMoves, "leave"); err == nil || !strings.Contains(err.Error(), "not paired with another device") {
		t.Fatalf("unpaired: %v", err)
	}
	// Single pair -> resolved automatically.
	if err := os.WriteFile(filepath.Join(home, "sync.toml"), []byte("[[pair]]\ndevices = [\"laptop\", \"server1\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	local, peer, err := everydayPeer("", "", dataMoves, "leave")
	if err != nil || local != "laptop" || peer != "server1" {
		t.Fatalf("single pair: %q %q %v", local, peer, err)
	}
	// Multiple pairs -> asks to name one.
	if err := os.WriteFile(filepath.Join(home, "sync.toml"), []byte("[[pair]]\ndevices = [\"laptop\", \"server1\"]\n\n[[pair]]\ndevices = [\"laptop\", \"server2\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := everydayPeer("", "", dataMoves, "leave"); err == nil || !strings.Contains(err.Error(), "paired with several devices (server1, server2)") {
		t.Fatalf("multi pair: %v", err)
	}
}

func TestEverydayLeaveBackSyncDispatchAndApprovals(t *testing.T) {
	home := setupEverydayTestEnv(t)
	if err := os.WriteFile(filepath.Join(home, "sync.toml"), []byte("[[pair]]\ndevices = [\"laptop\", \"server1\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	type wsCall struct {
		opts    cli.Options
		execute bool
		subArgs []string
	}
	var calls []wsCall
	everydayWorkspaceRun = func(opts cli.Options, execute bool, subArgs []string, out io.Writer) (int, error) {
		calls = append(calls, wsCall{opts: opts, execute: execute, subArgs: subArgs})
		return 0, nil
	}

	// `leave -n` plans with workspace switch server1 --from laptop -n
	var out bytes.Buffer
	err := runLeave(cli.Options{DryRun: true}, &out)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("leave -n: %v", err)
	}
	if len(calls) != 1 || calls[0].execute || !slices.Equal(calls[0].subArgs, []string{"switch", "server1", "--from", "laptop"}) {
		t.Fatalf("leave -n args: %+v", calls)
	}

	// `back -y -o json` runs workspace switch laptop --from server1 -y -o json
	calls = nil
	if err := runBack(cli.Options{Yes: true, JSON: true}, &out); err != nil {
		t.Fatalf("back -y: %v", err)
	}
	if len(calls) != 1 || !calls[0].execute || !calls[0].opts.JSON || !slices.Equal(calls[0].subArgs, []string{"switch", "laptop", "--from", "server1"}) {
		t.Fatalf("back -y args: %+v", calls)
	}

	// `sync -y` passes exit 4 when not in sync
	everydayWorkspaceRun = func(opts cli.Options, execute bool, subArgs []string, _ io.Writer) (int, error) {
		calls = append(calls, wsCall{opts: opts, execute: execute, subArgs: subArgs})
		return 4, nil
	}
	calls = nil
	err = runSync(cli.Options{Yes: true}, &out)
	if cli.ExitCode(err) != 4 {
		t.Fatalf("sync exit 4: got %d (%v)", cli.ExitCode(err), err)
	}
	if len(calls) != 1 || !calls[0].execute || !slices.Equal(calls[0].subArgs, []string{"sync", "laptop", "server1"}) {
		t.Fatalf("sync -y args: %+v", calls)
	}

	// `sync -n` ignores exit 4 from planning
	err = runSync(cli.Options{DryRun: true}, &out)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("sync -n should be planned (exit 0), got %v", err)
	}

	// Positional device word is rejected with exit 2 and points to -d
	if err := runLeave(cli.Options{Rest: []string{"server1"}}, &out); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "lmice leave -d server1") {
		t.Fatalf("positional leave: %v", err)
	}
}

func TestEverydayOpenLinuxTerminalAndViews(t *testing.T) {
	home := setupEverydayTestEnv(t)
	openTestViews(t)
	if err := os.WriteFile(filepath.Join(home, "sync.toml"), []byte("[[pair]]\ndevices = [\"laptop\", \"server1\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Without a terminal, refused before device lookup.
	everydayIsTerminal = func() bool { return false }
	if err := runOpenLinux(cli.Options{Devices: []string{"no-such-device"}}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "needs a terminal") {
		t.Fatalf("no terminal: %v", err)
	}

	// Dry-run under -n -o json prints would_run without touching SSH or TTY.
	var out bytes.Buffer
	if err := runOpenLinux(cli.Options{DryRun: true, JSON: true, Rest: []string{"b"}, Devices: []string{"server1"}}, &out); err != nil {
		t.Fatalf("open -n -o json: %v", err)
	}
	var dry map[string]any
	if err := json.Unmarshal(out.Bytes(), &dry); err != nil {
		t.Fatalf("open -n JSON: %v\n%s", err, out.String())
	}
	if dry["dry_run"] != true || dry["executed"] != false || dry["would_run"] != "lmice open b -d server1" {
		t.Fatalf("dry: %+v", dry)
	}

	// Interactive open builds fleet SSH argv with slot and views.
	everydayIsTerminal = func() bool { return true }
	var gotPeer, gotRemote string
	everydayInteractiveSSH = func(_ string, peer, remote string) ([]string, error) {
		gotPeer, gotRemote = peer, remote
		return []string{"ssh", "-t", peer, remote}, nil
	}
	everydaySSHExecFunc = func(argv []string) (int, error) { return 0, nil }

	if err := runOpenLinux(cli.Options{Rest: []string{"c"}}, &bytes.Buffer{}); err != nil {
		t.Fatalf("open c: %v", err)
	}
	if gotPeer != "server1" || !strings.Contains(gotRemote, "exec exampleslots 'r' c;") || !strings.Contains(gotRemote, "exec tmux new -A -s c;") {
		t.Fatalf("open c: peer=%q remote=%q", gotPeer, gotRemote)
	}

	if err := runOpenLinux(cli.Options{Rest: []string{"terminal.slots"}}, &bytes.Buffer{}); err != nil {
		t.Fatalf("open terminal.slots: %v", err)
	}
	if !strings.Contains(gotRemote, "exec exampleslots 'ui';") || !strings.Contains(gotRemote, "terminal a instead") {
		t.Fatalf("open view: remote=%q", gotRemote)
	}

	// Invalid lane refused.
	if err := runOpenLinux(cli.Options{Rest: []string{"z"}}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "pick a terminal a through j") {
		t.Fatalf("invalid lane z: %v", err)
	}
}
