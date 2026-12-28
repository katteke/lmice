package main

import (
	"bytes"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// controllerPC makes the box a controller PC whose fleet file is box1's copy,
// with box1 answering its holds as holds says (code 255: box1 is off).
func controllerPC(t *testing.T, holds *string, code *int) *controllerBox {
	t.Helper()
	b := newControllerBox(t, "")
	platform.NativeWindows = true
	path := filepath.Join(b.folder, "home.toml")
	raw, _ := os.ReadFile(path)
	text := controllerCopyMark + "box1 (test)\n" + strings.Replace(string(raw), "[fleet]\n", "[fleet]\ncontrollers = \""+b.this+"\"\n", 1)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	inner := fleetRun
	fleetRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		if argv[len(argv)-1] == controllerHoldsScript {
			if !slices.Contains(argv, "tester@box1") {
				t.Fatalf("holds read from %v", argv)
			}
			return *holds, "", *code, nil
		}
		return inner(argv, stdin, timeout)
	}
	return b
}

func heldJSON(device string) string {
	return `{"schema_version": "linuxmice.holds.v1", "holds": [{"device": "` + device + `", "until": 253402300799, "until_local": "further notice", "why": "plays", "since": "x"}]}`
}

func TestAControllerPCNeverReachesAHeldDevice(t *testing.T) {
	holds, code := heldJSON("pc1"), 0
	b := controllerPC(t, &holds, &code)
	if !goController() {
		t.Fatal("no controller")
	}
	var out bytes.Buffer
	err := runFleetExec(cli.Options{JSON: true}, []string{"pc1", "--", "Get-Date"}, &out)
	var exit cli.RemoteExit
	if !errors.As(err, &exit) || exit.Code != 255 || !strings.Contains(out.String(), "pc1 is held until further notice") || !strings.Contains(out.String(), "held on box1") {
		t.Fatalf("held pc1: %v %s", err, out.String())
	}
	for _, r := range b.runs {
		if slices.Contains(r, "Pat@pc1") {
			t.Fatalf("a held device was reached: %v", r)
		}
	}
	// Every reader too, through runOn, whatever it checked itself.
	if r := runOn(Machine{ID: "pc1", Kind: "device", Windows: true, SSH: []string{"ssh", "Pat@pc1"}}, b.this, []string{"x"}, "", time.Second); r.Err == nil || !strings.Contains(r.Err.Error(), "held") {
		t.Fatalf("runOn: %+v", r)
	}
	_, machines, err := loadMachines()
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := findMachine(machines, "pc1"); !strings.Contains(m.Offline, "held") {
		t.Fatalf("pc1 in the list: %+v", m)
	}
}

func TestAHoldSetAfterTheKeyAndAControllerThatIsOff(t *testing.T) {
	// The first copy held nothing; box1 holds pc1 later.
	holds, code := `none`, 0
	controllerPC(t, &holds, &code)
	if why := controllerHeld("pc1"); why != "" {
		t.Fatalf("nothing held: %s", why)
	}
	next := func(h string, c int) {
		holds, code = h, c
		refreshControllerHolds = sync.OnceFunc(pullControllerHolds)
	}
	next(heldJSON("pc1"), 0)
	if why := controllerHeld("pc1"); !strings.Contains(why, "held") {
		t.Fatal("a hold set after the key was not read")
	}
	// box1 off: the last copy stands (fails closed).
	next("", 255)
	if why := controllerHeld("pc1"); !strings.Contains(why, "held") {
		t.Fatal("box1 off ended the hold")
	}
	// An answer that is no holds file leaves the copy too.
	next("garbage", 0)
	if why := controllerHeld("pc1"); !strings.Contains(why, "held") {
		t.Fatal("an unreadable answer ended the hold")
	}
	// Held off on box1, and box1 answers: reached again.
	next(`none`, 0)
	if why := controllerHeld("pc1"); why != "" {
		t.Fatalf("hold off not read: %s", why)
	}
	// lmice hold on the PC lists and writes its own holds alone.
	next(heldJSON("pc1"), 0)
	controllerHeld("pc1")
	if len(loadHolds(time.Now())) != 0 {
		t.Fatal("the controller's holds went into the PC's own file")
	}
}

func TestAControllerWithoutItsKeyRefusesEveryReadForOthers(t *testing.T) {
	holds, code := `none`, 0
	b := controllerPC(t, &holds, &code)
	os.Remove(filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "id_ed25519"))
	for _, c := range []struct {
		name string
		opts cli.Options
	}{{"health", cli.Options{Devices: []string{"box1"}}}, {"services", cli.Options{Fleet: true}}, {"fleet", cli.Options{Rest: []string{"status"}}}} {
		if err := controllerKeyRefusal(c.name, c.opts); err == nil || !strings.Contains(err.Error(), "--controller -y") || !strings.Contains(err.Error(), "/reach | iex") {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if err := controllerKeyRefusal("health", cli.Options{}); err != nil {
		t.Fatalf("this PC alone: %v", err)
	}
	// Through lmice's own run: an error, so an exit that is not 0.
	if err := run([]string{"health", "-d", "box1"}, io.Discard); err == nil || !strings.Contains(err.Error(), "--controller -y") {
		t.Fatalf("health -d box1 without a key: %v", err)
	}
}
