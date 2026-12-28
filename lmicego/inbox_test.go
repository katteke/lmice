package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The inbox unit runs LinuxMice's own lmice-go where that is in
// ~/.local/bin (as before), else this program (the package's).
func TestTheInboxUnitRunsTheInstalledLmiceGo(t *testing.T) {
	home := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got := unitLmiceGo(home); got != self {
		t.Fatalf("without ~/.local/bin/lmice-go: %q, want %q", got, self)
	}
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "lmice-go"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := unitLmiceGo(home); got != "%h/.local/bin/lmice-go" {
		t.Fatalf("with ~/.local/bin/lmice-go: %q", got)
	}
}

// The exact line `tailscale file get --verbose` printed for a PDF from a
// phone.
func TestTheReceiverReadsTailscalesLine(t *testing.T) {
	m := taildropWrote.FindStringSubmatch("wrote Adobe Scan 19 okt 2025 (1).pdf as /home/u/Documents/Inbox/Adobe Scan 19 okt 2025 (1).pdf (271221 bytes)")
	if m == nil || m[1] != "Adobe Scan 19 okt 2025 (1).pdf" || m[3] != "271221" {
		t.Fatalf("got %q", m)
	}
}

// The receiver was already waiting: Tailscale writes the "wrote" line right
// after "waiting for file..." on the same line (as its journal shows).
func TestAFileReceivedWhileWaitingIsListed(t *testing.T) {
	var other strings.Builder
	got := readArrivals(strings.NewReader("waiting for file...wrote lmice-inbox-test-123317.txt as /home/u/Documents/Inbox/lmice-inbox-test-123317.txt (21 bytes)\nmoved 1/1 files\n"), time.Now, &other)
	if len(got) != 1 || got[0].Name != "lmice-inbox-test-123317.txt" || got[0].Bytes != 21 {
		t.Fatalf("got %+v", got)
	}
}

// Two files in one batch, with Tailscale's other lines around them.
func TestTheReceiverListsEveryFileOfABatch(t *testing.T) {
	out := "waiting for files\nwrote IMG_0412.HEIC as /h/Documents/Inbox/IMG_0412.HEIC (2048 bytes)\nsomething else\n  wrote Registratie.pdf as /h/Documents/Inbox/Registratie (1).pdf (1600000 bytes)\n"
	var other strings.Builder
	got := readArrivals(strings.NewReader(out), func() time.Time { return time.Date(2026, 11, 4, 11, 0, 0, 0, time.UTC) }, &other)
	if other.String() != "tailscale: waiting for files\ntailscale: something else\n" {
		t.Fatalf("other lines %q", other.String())
	}
	if len(got) != 2 || got[0].Name != "IMG_0412.HEIC" || got[1].Path != "/h/Documents/Inbox/Registratie (1).pdf" || got[1].Bytes != 1600000 || got[0].At != "2026-11-04 11:00" {
		t.Fatalf("got %+v", got)
	}
}

func TestSizesReadAsPeopleSayThem(t *testing.T) {
	if human(271221) != "265 KB" || human(3<<20) != "3.0 MB" {
		t.Fatalf("sizes: %s %s", human(271221), human(3<<20))
	}
}

// inbox on with its receiver running from the same unit, and off with it
// stopped, are already so: nothing asked, no systemctl change.
func TestTheInboxSaysWhatIsAlreadySo(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	setTestHome(t, home)
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	state := filepath.Join(bin, "state")
	os.WriteFile(state, []byte("active"), 0o644)
	script := "#!/bin/sh\necho \"$*\" >> " + calls + "\ncase \"$*\" in *is-active*) cat " + state + " ;; *is-enabled*) echo disabled ;; esac\n"
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte(script), 0o755)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	folder := filepath.Join(home, "Inbox")
	os.MkdirAll(folder, 0o755)
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	os.MkdirAll(unitDir, 0o755)
	os.WriteFile(filepath.Join(unitDir, inboxUnit), []byte(inboxUnitText(home)), 0o644)
	var out strings.Builder
	if err := inboxOn(cli.Options{Yes: true}, &out, home, folder); err != nil || !strings.Contains(out.String(), "inbox is on already") {
		t.Fatalf("%v %q", err, out.String())
	}
	os.WriteFile(state, []byte("inactive"), 0o644)
	out.Reset()
	if err := inboxOff(cli.Options{Yes: true}, &out, home); err != nil || !strings.Contains(out.String(), "inbox is off already") {
		t.Fatalf("%v %q", err, out.String())
	}
	if log, _ := os.ReadFile(calls); strings.Contains(string(log), "enable") && strings.Contains(string(log), "--now") {
		t.Fatalf("systemctl changed:\n%s", log)
	}
}

// -d names another device's inbox: refused, never this machine's under
// its name (lmice inbox on -d D once planned this machine's receiver).
func TestTheInboxRefusesAnotherDevice(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, args := range [][]string{{"inbox", "on", "-d", "elsewhere", "-n"}, {"inbox", "-d", "elsewhere"}, {"inbox", "--fleet"}} {
		var out strings.Builder
		err := run(args, &out)
		if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "works on the machine it runs on") || out.Len() != 0 {
			t.Fatalf("%v: %v %q", args, err, out.String())
		}
	}
}
