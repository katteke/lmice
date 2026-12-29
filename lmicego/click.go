package main

// lmice.exe clicked (typed into the Start menu, it once flashed a terminal
// that closed at once and nothing else happened): started with no words from the Start menu, Explorer or a shortcut, so in a
// console of its own (ownConsole), it opens the fleet's GUI in a window of
// its own instead of printing the guide into a window that closes at once.
// Typed in a terminal, `lmice` with no words is the guide, as before.
//
// The GUI's address is its fleet's [fleet] gui (a reach list's, or this
// machine's fleet file's), else the address the install line came from
// (gui.txt beside lmice.exe; the install line is served by the GUI). A PC
// that reaches its fleet asks a fleet device for a one-time sign-in link,
// as `lmice signin` does on a fleet device; any other PC opens the GUI's
// page, where a browser signs in (and stays signed in for 30 days). The
// window is Edge's app window (no tabs, no address bar), else the default
// browser. When nothing can be opened the console stays with one plain
// line until Enter.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// guiAddressFile is where the install line writes the GUI's address, beside
// lmice.exe (so Settings, Apps, Uninstall takes it off with lmice).
const guiAddressFile = "gui.txt"

var guiAddressPattern = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

// Each a variable, so a test opens no window, waits for no key and reaches
// no device.
var (
	// clickExe is lmice.exe's own path.
	clickExe = os.Executable
	// clickOpen opens a URL in sibling lmice-app.exe (on Windows), else an
	// Edge app window, else the default browser, and says which.
	clickOpen = func(link string) (string, error) {
		if platform.NativeWindows {
			if app := siblingLmiceApp(); app != "" {
				cmd := exec.Command(app, "--url", link)
				if err := cmd.Start(); err == nil {
					_ = cmd.Process.Release()
					return "lmice-app", nil
				}
			}
		}
		if edge := edgePath(); edge != "" {
			cmd := exec.Command(edge, "--app="+link)
			if err := cmd.Start(); err == nil {
				_ = cmd.Process.Release()
				return "an Edge app window", nil
			}
		}
		if err := desktopBrowser(link); err != nil {
			return "", err
		}
		return "the default browser", nil
	}
	// clickSignin asks a fleet device of a reached fleet for a one-time
	// sign-in link: `lmice signin --no-open -o json` there.
	clickSignin = func(f reachFleet) (string, error) {
		ssh, err := sshProgram()
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(f.Key); err != nil {
			return "", fmt.Errorf("this PC has no key to reach the fleet with (%s)", f.Key)
		}
		var last error
		for _, d := range f.Devices {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			cmd := exec.CommandContext(ctx, ssh, reachSSHArgs(f.Key, f.Known, d, false, remoteLmice([]string{"signin", "--no-open", "--format", "json"}))...)
			var stdout bytes.Buffer
			cmd.Stdout = &stdout
			err := runSSHClient(cmd)
			raw := stdout.Bytes()
			cancel()
			link, perr := signinLink(raw)
			if perr == nil {
				return link, nil
			}
			last = fmt.Errorf("%s: %v", d.Name, errors.Join(err, perr))
		}
		return "", last
	}
	// clickWait keeps the console open until Enter.
	clickWait = func(out io.Writer) {
		fmt.Fprintln(out, "Press Enter to close this window.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	// clickPause is how long the console stays after a note.
	clickPause = func() { time.Sleep(6 * time.Second) }
)

// siblingLmiceApp returns the path to lmice-app.exe in lmice's trusted install
// folders, falling back to a sibling next to an absolute lmice.exe path, or "".
func siblingLmiceApp() string {
	if installed := installedLmiceApp(); installed != "" {
		return installed
	}
	if exe, err := clickExe(); err == nil && exe != "" && filepath.IsAbs(exe) {
		cand := filepath.Join(filepath.Dir(exe), lmiceAppName)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

// edgePath is Microsoft Edge's own msedge.exe, where Windows installs it.
func edgePath() string {
	for _, base := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LOCALAPPDATA")} {
		if base == "" {
			continue
		}
		path := filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// clicked: lmice.exe started with no words in a console of its own, not
// over SSH.
func clicked(args []string) bool {
	return platform.NativeWindows && len(args) == 0 && !overSSH() && ownConsole()
}

// guiTarget is the GUI to open: its address, its fleet's name, and the
// reached fleet that can sign this PC in (nil: none).
func guiTarget() (address, fleet string, reach *reachFleet, err error) {
	fleets, err := machineFleets()
	if err != nil {
		return "", "", nil, err
	}
	for _, f := range fleets {
		if gui := strings.TrimRight(f.GUI, "/"); guiAddressPattern.MatchString(gui) {
			return gui, f.Label, f.Reach, nil
		}
	}
	exe, err := clickExe()
	if err != nil {
		return "", "", nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(exe), guiAddressFile))
	if err != nil {
		return "", "", nil, nil
	}
	if gui := strings.TrimRight(strings.TrimSpace(string(raw)), "/"); guiAddressPattern.MatchString(gui) {
		return gui, "", nil, nil
	}
	return "", "", nil, nil
}

// signinLink reads `lmice signin -o json`'s answer: its first link, an
// https address whose path is the GUI's one-time sign-in.
func signinLink(raw []byte) (string, error) {
	var answer struct {
		Links []string `json:"links"`
	}
	start := bytes.IndexByte(raw, '{')
	if start < 0 || json.Unmarshal(raw[start:], &answer) != nil {
		return "", errors.New("no sign-in link in its answer")
	}
	for _, link := range answer.Links {
		u, err := url.Parse(link)
		if err == nil && u.Scheme == "https" && u.User == nil && guiAddressPattern.MatchString("https://"+u.Host) && strings.HasPrefix(u.Path, "/auth/link/") && u.RawQuery == "" && u.Fragment == "" {
			return link, nil
		}
	}
	return "", errors.New("no sign-in link in its answer")
}

// resolveGUIOpenLink builds the URL to open for a fleet GUI: a one-time
// pre-authenticated sign-in link over fleet SSH when reach != nil, falling back
// to address+"/" with an explanatory note.
func resolveGUIOpenLink(address string, reach *reachFleet) (link, note string, signedIn bool) {
	link = strings.TrimRight(address, "/") + "/"
	if reach == nil {
		note = "This PC does not reach the fleet with a key of its own, so it cannot ask for a one-time sign-in link: sign in on the page (its code, let in with lmice signin CODE on a fleet device; a browser stays signed in for 30 days)."
		return link, note, false
	}
	if l, err := clickSignin(*reach); err != nil {
		note = fmt.Sprintf("No one-time sign-in link (%v): sign in on the page.", err)
		return link, note, false
	} else {
		return l, "", true
	}
}

// runClicked opens the GUI for a click on lmice.exe.
func runClicked(out io.Writer) error {
	if fleets, err := machineFleets(); err == nil && len(fleets) > 1 {
		// Several fleets, kept apart: the switcher says which is which,
		// each opening its own GUI (gui.go).
		return guiSwitcher(fleets, out)
	}
	address, fleet, reach, err := guiTarget()
	if err != nil {
		fmt.Fprintf(out, "lmice could not read this PC's fleets: %v\n", err)
		clickWait(out)
		return nil
	}
	if address == "" {
		// A PC on its own (the solo line, lmice fleet standalone) is
		// never sent to another fleet's install line.
		if own := platform.OwnFleetName(); own != "" {
			fmt.Fprintf(out, "This PC is the fleet %s, on its own, and its fleet file names no GUI. In a terminal, lmice guide lists what lmice.exe does here and lmice health shows this PC.\n", own)
		} else {
			fmt.Fprintln(out, "lmice knows no GUI for this PC. Joined to a fleet: run the install line from that GUI's Devices page again, which records its address. On its own: lmice fleet standalone --local -y in a terminal makes it a fleet of its own, and lmice guide lists what lmice.exe does here.")
		}
		clickWait(out)
		return nil
	}
	name := address
	if fleet != "" {
		name = fleet + " (" + address + ")"
	}
	link, note, _ := resolveGUIOpenLink(address, reach)
	how, err := clickOpen(link)
	if err != nil {
		fmt.Fprintf(out, "lmice could not open its GUI, %s, in a browser here (%v): open %s yourself.\n", name, err, address)
		clickWait(out)
		return nil
	}
	fmt.Fprintf(out, "Opened lmice's GUI, %s, in %s.\n", name, how)
	if note != "" {
		fmt.Fprintln(out, note)
		clickPause()
	}
	return nil
}
