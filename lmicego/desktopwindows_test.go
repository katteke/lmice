package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const desktopWindowsViewer = `C:\Users\Alex\AppData\Local\exampleviewer\exampleviewer.exe`

// windowsFleet is a Linux controller whose lmice fleet list has a Linux
// device, a plain Windows PC and an offline one; ssh, the probe and the
// browser are replaced, so nothing reaches a device or opens a browser.
func windowsFleet(t *testing.T, probe string) (urls chan string, asked *[]string) {
	t.Helper()
	dir := t.TempDir()
	ssh := `"ssh", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "RequestTTY=no", "--"`
	list := `{"this_device": "here", "machines": [` +
		`{"id": "here", "kind": "device", "windows": false, "ssh": ["false"]},` +
		`{"id": "box", "kind": "device", "windows": false, "ssh": [` + ssh + `, "u@100.64.0.2"]},` +
		`{"id": "pc", "kind": "device", "windows": true, "ssh": [` + ssh + `, "alex@100.64.0.9"]},` +
		`{"id": "gone", "kind": "device", "windows": true, "ssh": [` + ssh + `, "alex@100.64.0.8"], "offline": "DESKTOP-9 is offline (Tailscale; last seen 2026-11-01)"}]}`
	standIn(t, dir, "lmice", standInSays(list+"\n", 0))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	useFleetList(t, list)
	desktopTestViewer(t)
	oldAsk, oldSSH, oldBrowser, oldGrace := desktopAsk, desktopSSH, desktopBrowser, desktopGrace
	t.Cleanup(func() { desktopAsk, desktopSSH, desktopBrowser, desktopGrace = oldAsk, oldSSH, oldBrowser, oldGrace })
	asked = &[]string{}
	desktopAsk = func(args []string, _ string) (string, string, error) {
		*asked = args
		return probe, "", nil
	}
	desktopSSH = func(args []string) (*exec.Cmd, error) { t.Fatalf("ssh started: %v", args); return nil, nil }
	urls = make(chan string, 1)
	desktopBrowser = func(url string) error { urls <- url; return nil }
	desktopGrace = 50 * time.Millisecond
	return urls, asked
}

// From a Linux controller, a plain Windows PC's desktop: the probe in
// PowerShell over lmice's own SSH command, then the session forwarding a
// loopback port to the viewer's 127.0.0.1:47800 there.
func TestDesktopShowsAWindowsDeviceFromLinux(t *testing.T) {
	urls, asked := windowsFleet(t, "path="+desktopWindowsViewer+"\r\nviewer=yes\r\nshell=\r\n")
	var args []string
	desktopFakeSSH(t, &args, true, "echo 'ready key="+desktopTestKey+"'")
	out := &syncBuilder{}
	if err := run([]string{"desktop", "-d", "pc"}, out); err != nil {
		t.Fatal(err)
	}
	<-urls
	probe := strings.Join(*asked, " ")
	if !strings.HasSuffix(probe, "alex@100.64.0.9 "+strings.Join(powershellArgv(), " ")) {
		t.Errorf("probe: %v", *asked)
	}
	session := strings.Join(args, " ")
	if !strings.HasPrefix(session, "-o ClearAllForwardings=no -o ExitOnForwardFailure=yes -L 127.0.0.1:") ||
		!strings.Contains(session, ":127.0.0.1:47800 -o BatchMode=yes -o ClearAllForwardings=yes") {
		t.Errorf("session: %v", args)
	}
	if args[len(args)-2] != "alex@100.64.0.9" || args[len(args)-1] != `"`+desktopWindowsViewer+`" serve --until-stdin-closes --listen 127.0.0.1:47800` {
		t.Errorf("remote: %v", args)
	}
	if text := out.String(); !strings.Contains(text, "The desktop of pc is open in your browser") || !strings.Contains(text, "Copy and paste go both ways") {
		t.Errorf("output:\n%s", text)
	}
}

func TestDesktopForAWindowsDeviceSaysWhatIsMissing(t *testing.T) {
	windowsFleet(t, "path="+desktopWindowsViewer+"\r\nshell=\r\n")
	err := run([]string{"desktop", "-d", "pc"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "no Example Viewer for Windows") || !strings.Contains(err.Error(), "its own install line for Windows") {
		t.Errorf("no viewer: %v", err)
	}
	if err := run([]string{"desktop", "-d", "gone"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "DESKTOP-9 is offline") {
		t.Errorf("offline: %v", err)
	}
	windowsFleet(t, "")
	if err := run([]string{"desktop", "-d", "pc"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "did not answer over SSH") {
		t.Errorf("no answer: %v", err)
	}
}

func TestDesktopShowsALinuxDeviceFromLinux(t *testing.T) {
	urls, asked := windowsFleet(t, "home=/home/u\nviewer=yes\n")
	var args []string
	desktopFakeSSH(t, &args, true, "echo 'ready key="+desktopTestKey+"'")
	out := &syncBuilder{}
	if err := run([]string{"desktop", "-d", "box", "--display", ":1"}, out); err != nil {
		t.Fatal(err)
	}
	<-urls
	probe := strings.Join(*asked, " ")
	if !strings.Contains(probe, "u@100.64.0.2 sh -c ") || !strings.Contains(probe, "exampleviewer") {
		t.Errorf("probe: %v", *asked)
	}
	if !strings.Contains(strings.Join(args, " "), ":/home/u/.local/state/linuxmice/desktop/viewer.sock") {
		t.Errorf("session socket forward: %v", args)
	}
	if got := args[len(args)-1]; got != `exec "$HOME/.local/bin/exampleviewer" 'serve' '--until-stdin-closes' --socket '/home/u/.local/state/linuxmice/desktop/viewer.sock' --display ':1'` {
		t.Errorf("remote: %s", got)
	}
	// Dry-run prints what would run without opening SSH.
	dryOut := &strings.Builder{}
	if err := run([]string{"desktop", "-d", "box", "--display", ":1", "-n", "-o", "json"}, dryOut); err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if !strings.Contains(dryOut.String(), `"dry_run": true`) || !strings.Contains(dryOut.String(), "lmice desktop -d box --display :1") {
		t.Errorf("dry-run json: %s", dryOut.String())
	}
	// Local-only device refused by data boundary even with -n.
	windowsFleet(t, "home=/home/u\nviewer=yes\ndata=local\n")
	if err := run([]string{"desktop", "-d", "box"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), `keeps its data on it (data = "local"`) {
		t.Errorf("local data refusal: %v", err)
	}
}

func TestDesktopWindowsRemoteQuotesForItsShell(t *testing.T) {
	words := []string{"serve", "--until-stdin-closes"}
	cases := []struct{ viewer, shell, want string }{
		{desktopWindowsViewer, "", `"` + desktopWindowsViewer + `" serve --until-stdin-closes --listen 127.0.0.1:47800`},
		{`C:\Users\Jo Ann\AppData\Local\exampleviewer\exampleviewer.exe`, `C:\Windows\System32\cmd.exe`, `"C:\Users\Jo Ann\AppData\Local\exampleviewer\exampleviewer.exe" serve --until-stdin-closes --listen 127.0.0.1:47800`},
		{`C:\Users\O'Neil\AppData\Local\exampleviewer\exampleviewer.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `& 'C:\Users\O''Neil\AppData\Local\exampleviewer\exampleviewer.exe' serve --until-stdin-closes --listen 127.0.0.1:47800`},
		{desktopWindowsViewer, `C:\Program Files\PowerShell\7\pwsh.exe`, `& '` + desktopWindowsViewer + `' serve --until-stdin-closes --listen 127.0.0.1:47800`},
	}
	for _, c := range cases {
		if got, err := desktopWindowsRemote(c.viewer, c.shell, words); err != nil || got != c.want {
			t.Errorf("%q in %q: %q %v", c.viewer, c.shell, got, err)
		}
	}
	for _, viewer := range []string{`C:\Users\a&b\exampleviewer.exe`, `C:\Users\%USERNAME%\exampleviewer.exe`, `C:\x"\exampleviewer.exe`, `C:\x\exampleviewer.bat`, `\\server\share\exampleviewer.exe`, "C:\\x\n\\exampleviewer.exe", `C:\$env\exampleviewer.exe`} {
		if _, err := desktopWindowsRemote(viewer, "", words); err == nil {
			t.Errorf("%q should be refused", viewer)
		}
	}
	if _, err := desktopWindowsRemote(desktopWindowsViewer, `C:\cygwin\bin\bash.exe`, words); err == nil {
		t.Error("an unknown shell should be refused")
	}
	// A component's words reach a Windows shell only when they are plain.
	for _, word := range []string{"&calc", "a b", "$(id)", "x;y", "'q'", ""} {
		if _, err := desktopWindowsRemote(desktopWindowsViewer, "", []string{"serve", word}); err == nil {
			t.Errorf("word %q should be refused", word)
		}
	}
}

// The component files this repository ships answer desktop.serve as this
// reader reads them, with an install for each side and words a Windows
// shell takes as they are.
func TestTheShippedComponentsHaveADesktopViewer(t *testing.T) {
	a, ok := bridgeFor(filepath.Join("..", "components"), desktopServe, nil)
	if !ok || !cli.PlainName(a.Command) || len(a.Words) == 0 || a.Name == "" || a.Install == "" || a.InstallWindows == "" {
		t.Fatalf("%+v %v", a, ok)
	}
	for _, w := range a.Words {
		if !desktopWindowsWord.MatchString(w) {
			t.Errorf("word %q", w)
		}
	}
}

// OpenSSH itself reads the session's arguments as forwarding: the first
// ClearAllForwardings wins, and the forward is there.
func TestDesktopWindowsArgsForwardWithOpenSSH(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh here")
	}
	args := desktopWindowsArgs([]string{"ssh", "-F", "/dev/null", "-o", "ClearAllForwardings=yes", "--", "alex@192.0.2.9"}, 51234, "remote")
	config, err := exec.Command(ssh, append([]string{"-G"}, args[:len(args)-1]...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	text := string(config)
	if !strings.Contains(text, "clearallforwardings no") || !strings.Contains(text, "localforward [127.0.0.1]:51234 [127.0.0.1]:47800") || !strings.Contains(text, "exitonforwardfailure yes") {
		t.Errorf("ssh -G:\n%s", text)
	}
}
