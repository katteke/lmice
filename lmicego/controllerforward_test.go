package main

import (
	"bytes"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// notAskedFromElsewhere: neither passed on by another machine nor asked over
// SSH, also when the tests themselves run so (a publish started with lmice
// fleet exec, or a roll passed on from a controller PC).
func notAskedFromElsewhere(t *testing.T) {
	t.Helper()
	for _, name := range []string{reachedVar, "SSH_CONNECTION", "SSH_CLIENT", linkVar} {
		t.Setenv(name, "")
	}
}

// forwardBox is a controller PC (controller.go) whose fleet file is box1's
// copy, with fakes for ssh's probe and run: nothing reaches a device.
func forwardBox(t *testing.T, answers map[string]int, code int) (*controllerBox, *[][]string) {
	t.Helper()
	b := newControllerBox(t, "")
	notAskedFromElsewhere(t)
	platform.NativeWindows = true
	fleet := controllerCopyMark + "box1 (lmice fleet reach --controller, 2026-11-20): change the fleet file there\n[fleet]\nname = \"home\"\ngui_device = \"box1\"\ncontrollers = \"" + b.this + "\"\n\n[[device]]\nname = \"box1\"\nos = \"linux\"\n"
	if err := os.WriteFile(filepath.Join(b.folder, "home.toml"), []byte(fleet), 0o644); err != nil {
		t.Fatal(err)
	}
	stubReach(t)
	calls := &[][]string{}
	reachProbe = func(args []string) (int, string) {
		if c, ok := answers[args[len(args)-2]]; ok {
			return c, ""
		}
		return 0, ""
	}
	reachExec = func(args []string) (int, error) { *calls = append(*calls, args); return code, nil }
	return b, calls
}

func TestAControllerPCPassesOnWhatItLacksToTheController(t *testing.T) {
	b, calls := forwardBox(t, nil, 3)
	if !goController() {
		t.Fatal("not a controller")
	}
	var err error
	said := stderrOf(t, func() { err = run([]string{"tools", "roll", "lmice", "-y", "-o", "json"}, &strings.Builder{}) })
	if len(*calls) != 1 {
		t.Fatalf("calls %v", *calls)
	}
	args := (*calls)[0]
	if args[len(args)-2] != "tester@box1" || !slices.Contains(args, "HostKeyAlias=box1") || !strings.HasSuffix(args[len(args)-1], `exec lmice 'tools' 'roll' 'lmice' '-y' '-o' 'json'`) {
		t.Fatalf("ssh %v", args)
	}
	// Its exit code (3, needs approval) comes back as it is.
	if cli.ExitCode(err) != 3 || !errors.As(err, new(cli.RemoteExit)) {
		t.Fatalf("err %v (exit %d)", err, cli.ExitCode(err))
	}
	if !strings.Contains(said, "lmice: via box1 (fleet command: tools)") {
		t.Fatalf("stderr %q", said)
	}
	// What a controller runs itself stays here.
	name, opts, _ := cli.Parse([]string{"health", "-d", "box1"})
	if reachWanted(name, opts) {
		t.Fatal("health -d box1 passed on")
	}
	_ = b
}

func TestAControllerPCSaysWhatStillWorksWhenNoControllerAnswers(t *testing.T) {
	_, calls := forwardBox(t, map[string]int{"tester@box1": 255}, 0)
	err := run([]string{"attention"}, &strings.Builder{})
	if err == nil || len(*calls) != 0 || !strings.Contains(err.Error(), "none of box1 answered") || !strings.Contains(err.Error(), "lmice fleet list, status, exec D -- CMD and file") {
		t.Fatalf("err %v, calls %v", err, *calls)
	}
}

func TestAControllerPCLeavesAHeldDeviceAlone(t *testing.T) {
	_, calls := forwardBox(t, nil, 0)
	holds := `{"schema_version": "linuxmice.holds.v1", "holds": [{"device": "box1", "until": 253402300799, "why": "a test"}]}`
	if err := os.MkdirAll(filepath.Dir(controllerHoldsPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(controllerHoldsPath(), []byte(holds), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"attention", "-d", "box1"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "box1 is held") || len(*calls) != 0 {
		t.Fatalf("err %v, calls %v", err, *calls)
	}
}

func TestForwardingRefusesControlCharacters(t *testing.T) {
	_, calls := forwardBox(t, nil, 0)
	for _, word := range []string{"a\nb", "x\rid", "\x1b[2J", "del\x7f"} {
		err := run([]string{"backups", "note", word, "-y"}, &strings.Builder{})
		if cli.ExitCode(err) != 2 || !strings.Contains(fmtErr(err), "control character") {
			t.Fatalf("%q: err %v", word, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("calls %v", *calls)
	}
	if forwardable([]string{"tab\tok", "ünïcode", "$(id) `id` ; rm -rf ~ 'q' \"d\""}) != nil {
		t.Fatal("a plain word refused")
	}
}

func fmtErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// The words reach the device's lmice exactly as typed, whatever shell
// characters they hold: the remote line is run by a real sh with a fake
// lmice that prints its arguments.
func TestRemoteLmiceKeepsEveryWordWhole(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "lmice"), []byte("#!/bin/sh\nprintf '%s\\0' \"$LMICE_REACHED\" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	words := []string{"tweaks", "note", "x", "--why", "it's $(id) `id`; rm -rf ~ && echo \"hi\" | cat > /tmp/x", "--what", "*", "-d", "box1", "tab\there", "'", "\\"}
	cmd := exec.Command(sh, "-c", remoteLmice(words))
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	want := append([]string{"1"}, words...)
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("word %d: got %q, want %q", i, got[i], want[i])
		}
	}
	if bytes.Contains(out, []byte("uid=")) {
		t.Fatal("a command ran")
	}
}

func TestReachWhy(t *testing.T) {
	old := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = old })
	platform.NativeWindows = true
	for args, want := range map[string]string{
		"attention":             "fleet command: attention",
		"fleet move a b":        "fleet command: fleet move",
		"inventory compare a b": "fleet compare: inventory compare",
		"services --fleet":      "remote target",
		"guide --fleet":         "fleet guide",
	} {
		name, opts, err := cli.Parse(strings.Fields(args))
		if err != nil {
			t.Fatal(err)
		}
		if got := reachWhy(name, opts); !strings.Contains(got, want) {
			t.Errorf("%s: %q", args, got)
		}
	}
}

// The reach line's own list stays, after the controllers.
func TestAControllerPCTriesControllersBeforeItsReachList(t *testing.T) {
	b, _ := forwardBox(t, nil, 0)
	list, _, _ := reachFiles(b.home)
	if err := os.WriteFile(list, []byte("[[device]]\nname = \"srv2\"\nssh = \"u@srv2\"\n\n[[device]]\nname = \"box1\"\nssh = \"tester@box1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fleets, err := reachFleets()
	if err != nil || len(fleets) != 1 {
		t.Fatalf("%v %v", fleets, err)
	}
	if d := fleets[0].Devices; len(d) != 2 || d[0].Name != "box1" || d[1].Name != "srv2" {
		t.Fatalf("order %v", d)
	}
}
