package main

import (
	"bytes"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The PC answers only the shapes it allows: machine facts and power's two
// changes, never another device, a file view or a passed-on command.
func TestALinkedPCAnswersOnlyWhatItAllows(t *testing.T) {
	for _, ok := range [][]string{
		{"health"}, {"health", "-o", "json"}, {"power"}, {"power", "lid", "stay-on", "-y"}, {"power", "sleep", "never", "-n"},
		{"power", "sleep", "30", "-y", "--format", "json"}, {"hardware", "--json"}, {"version"},
	} {
		if why := linkRefusal(ok); why != "" {
			t.Errorf("%v refused: %s", ok, why)
		}
	}
	for _, no := range [][]string{
		{}, {"space"}, {"inventory"}, {"services"}, {"ports"}, {"tweaks"}, {"intrusion"}, {"health", "-d", "homeserver"}, {"health", "--fleet"},
		{"fleet", "exec", "macbox", "--", "id"}, {"power", "set", "performance"}, {"power", "sleep", "0"}, {"power", "sleep", "1000"},
		{"power", "sleep", "-5"}, {"health", "-o", "yaml"}, {"health", "-o"}, {"link", "off", "-y"}, {"desktop"}, {"vault", "add", "x"},
	} {
		if why := linkRefusal(no); why == "" {
			t.Errorf("%v allowed", no)
		}
	}
	if why := linkRefusal([]string{"space"}); !strings.Contains(why, "health, power, hardware, version") || !strings.Contains(why, "own keyboard") {
		t.Fatalf("the refusal does not say what it answers: %s", why)
	}
}

// Awake only at home, plugged in, and locking itself within 10 minutes.
func TestTheLinkKeepsAPCAwakeOnlyWhenItLocksItself(t *testing.T) {
	for _, c := range []struct {
		home, plugged bool
		lock          uint32
		refused       bool
	}{
		{true, true, 300, false}, {true, true, 600, false}, {true, true, 0, true}, {true, true, 900, true},
		{false, true, 0, false}, {true, false, 0, false},
	} {
		why := awakeRefusal(c.home, c.plugged, c.lock)
		if (why != "") != c.refused {
			t.Errorf("%+v: %q", c, why)
		}
	}
	if why := awakeRefusal(true, true, 0); !strings.Contains(why, "Interactive Logon Machine Inactivity Limit") {
		t.Fatalf("the reason does not name the setting: %s", why)
	}
}

// Home is Tailscale reaching the PC directly at a private address.
func TestHomeIsTheControllersOwnNetwork(t *testing.T) {
	status := func(cur string) []byte {
		return []byte(`{"Peer": {"a": {"TailscaleIPs": ["100.64.1.2"], "CurAddr": "10.0.0.2:41641"}, "b": {"TailscaleIPs": ["100.64.0.30", "fd7a:115c:a1e0::1"], "CurAddr": "` + cur + `"}}}`)
	}
	for cur, home := range map[string]bool{"192.168.1.40:41641": true, "[fd00::5]:41641": true, "84.1.2.3:41641": false, "": false, "100.64.9.9:41641": false} {
		if tailscaleDirect(status(cur), "100.64.0.30") != home {
			t.Errorf("CurAddr %q: home should be %v", cur, home)
		}
	}
	if tailscaleDirect(status("192.168.1.40:41641"), "100.99.99.99") || tailscaleDirect([]byte("not json"), "100.64.0.30") {
		t.Fatal("an unknown peer or no status is not home")
	}
}

// The PC's name is the one fleet reach let in from the connection's
// address, never what the PC says.
func TestALinkIsNamedByTheAddressFleetReachLetIn(t *testing.T) {
	keys := `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther other@device
from="100.64.0.30",restrict,port-forwarding,pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILaptop lmice-reach@PC1
from="100.64.0.85",restrict,pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld lmice-reach@oldpc
`
	t.Setenv("SSH_CONNECTION", "100.64.0.30 50123 100.64.0.10 22")
	if pc, from, err := linkPeer(keys); err != nil || pc != "pc1" || from != "100.64.0.30" {
		t.Fatalf("%q %q %v", pc, from, err)
	}
	t.Setenv("SSH_CONNECTION", "100.64.0.9 50123 100.64.0.10 22")
	if _, _, err := linkPeer(keys); err == nil {
		t.Fatal("an address fleet reach never let in has a link")
	}
	t.Setenv("SSH_CONNECTION", "")
	if _, _, err := linkPeer(keys); err == nil || !strings.Contains(err.Error(), "not for a person") {
		t.Fatalf("without SSH: %v", err)
	}
}

func TestLinkArgsLeaveOutTheDevice(t *testing.T) {
	got := linkArgs([]string{"power", "-d", "PC1", "lid", "stay-on", "--device=pc1", "-y"}, "pc1")
	if strings.Join(got, " ") != "power lid stay-on -y" {
		t.Fatalf("%v", got)
	}
}

// A whole link through pipes and the device's real socket: the PC says
// hello and its power, the device says home, a question asked with -d PC
// is answered by the PC's lmice, a refused one comes back as a usage error,
// and both are in the PC's log. No device, ssh or program is reached.
func TestALinkedPCAnswersTheDeviceThroughItsSocket(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	// The socket's path has 104 bytes at most: the state folder's name is
	// short, not the test's own (its name and number, in any TMPDIR).
	state, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(state) })
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("LINUXMICE_FLEET_KEY", filepath.Join(dir, "pc", "id_ed25519"))
	os.MkdirAll(filepath.Join(dir, "pc"), 0o700)
	oldDial, oldAnswer, oldHome, oldController := linkDial, linkAnswer, linkHome, linkController
	t.Cleanup(func() { linkDial, linkAnswer, linkHome, linkController = oldDial, oldAnswer, oldHome, oldController })
	pcR, pcW := io.Pipe()   // the PC to the device
	devR, devW := io.Pipe() // the device to the PC
	linkDial = func() (string, io.WriteCloser, io.Reader, func() error, error) {
		return "homeserver", pcW, devR, func() error { return nil }, nil
	}
	var asked [][]string
	linkAnswer = func(args []string) (int, string, string) {
		asked = append(asked, args)
		return 0, `{"device": "pc1", "status": "ok"}` + "\n", ""
	}
	linkHome = func(from string) bool { return from == "100.64.0.30" }
	linkController = func() bool { return true }

	served := make(chan error, 1)
	go func() { served <- linkServeAs("pc1", "100.64.0.30", pcR, devW) }()
	var hold awakeHold
	var logged bytes.Buffer
	go linkSession(&hold, func(line string) { logged.WriteString(line + "\n") })

	deadline := time.Now().Add(3 * time.Second)
	// One read of the states per round: two reads could see the list
	// emptied in between (a panic under load in the release check).
	for states := linkStates(); !linkAnswers("pc1") || len(states) == 0 || states[0].Version == ""; states = linkStates() {
		if time.Now().After(deadline) {
			t.Fatalf("the link did not come up: %+v", linkStates())
		}
		time.Sleep(20 * time.Millisecond)
	}
	pc, err := linkedTarget("health", cli.Options{Devices: []string{"PC1"}})
	if err != nil || pc != "pc1" {
		t.Fatalf("linked target: %q %v", pc, err)
	}
	var out bytes.Buffer
	if err := linkAsk(pc, []string{"health", "-o", "json"}, &out); err != nil || !strings.Contains(out.String(), `"status": "ok"`) {
		t.Fatalf("health through the link: %v %q", err, out.String())
	}
	out.Reset()
	err = linkAsk(pc, []string{"inventory"}, &out)
	if !errors.As(err, new(cli.UsageError)) || !strings.Contains(err.Error(), "not one the link answers") || out.Len() != 0 {
		t.Fatalf("a refused question: %v %q", err, out.String())
	}
	if len(asked) != 1 || strings.Join(asked[0], " ") != "health -o json" {
		t.Fatalf("the PC ran %v", asked)
	}
	for time.Now().Before(deadline) && !firstLinkState(t).Home {
		time.Sleep(20 * time.Millisecond)
	}
	s := firstLinkState(t)
	if !s.Connected || !s.Home || s.OS != "linux" || s.From != "100.64.0.30" {
		t.Fatalf("the device's view: %+v", s)
	}
	if !strings.Contains(linkLine(s), "connected since") || !strings.Contains(linkLine(s), "at home") {
		t.Fatalf("its line: %s", linkLine(s))
	}
	if l := logged.String(); !strings.Contains(l, "link up to homeserver") || !strings.Contains(l, "answered: lmice health -o json (exit 0)") || !strings.Contains(l, "refused: lmice inventory") {
		t.Fatalf("the PC's log:\n%s", l)
	}

	pcW.Close()
	devW.Close()
	select {
	case <-served:
	case <-time.After(3 * time.Second):
		t.Fatal("the device's end did not end with the connection")
	}
	if s := firstLinkState(t); s.Connected {
		t.Fatalf("still connected: %+v", s)
	}
	if _, err := linkedTarget("health", cli.Options{Devices: []string{"pc1"}}); err == nil || !strings.Contains(err.Error(), "not connected, last seen") {
		t.Fatalf("a PC that was linked: %v", err)
	}
	if pc, err := linkedTarget("health", cli.Options{Devices: []string{"macbox"}}); pc != "" || err != nil {
		t.Fatalf("a fleet device is no link: %q %v", pc, err)
	}
}

// A run its link asked for counts as asked from another device, with the
// PC's data kept on it, whatever its own mark says.
func TestALinkedRunKeepsTheDataHere(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv(linkVar, "1")
	goOnlyAs(t, "windows")
	setTestHome(t, t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	if !overSSH() {
		t.Fatal("a linked run is not asked from another device")
	}
	_, machines, err := nativeFleet()
	if err != nil || machines[0].Data != dataLocal {
		t.Fatalf("%+v %v", machines, err)
	}
}

// firstLinkState is the one linked PC's record, a test failure (not a
// panic) when there is none.
func firstLinkState(t *testing.T) linkState {
	t.Helper()
	states := linkStates()
	if len(states) == 0 {
		t.Fatal("no linked PC recorded")
	}
	return states[0]
}
