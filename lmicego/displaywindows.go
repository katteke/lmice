// lmice display for a plain Windows PC. On Linux the whole lmice's
// `lmice display` gives a free connector an EDID (crates/lmice display.rs);
// GeForce drivers on Windows take no EDID override, and with no monitor the
// card draws a 1024x768 picture, which is all a remote desktop then shows.
// So a Windows PC gets a monitor of its own instead: the Virtual Display
// Driver, an open-source (MIT) user-mode Indirect Display driver, pinned to
// one release and its SHA-256, its catalog's SignPath signature checked on
// the PC before it installs (displaywindows.ps1 does the work).
package main

import (
	_ "embed"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"regexp"
	"strings"
	"time"
)

//go:embed displaywindows.ps1
var displayWindowsScript string

// The pinned driver: release, file and GitHub's digest of it (read
// 2026-11-28). The file named x86 holds the amd64 driver (its INF's
// NTamd64 section).
const (
	vddRelease = "25.7.23"
	vddURL     = "https://github.com/VirtualDrivers/Virtual-Display-Driver/releases/download/25.7.23/VirtualDisplayDriver-x86.Driver.Only.zip"
	vddSHA256  = "e24210692b442b39af763536330ce78b423f19342b7a7792c26de3944e418b3a"
)

// The sizes the virtual monitor offers, the asked one first.
var displayWindowsSizes = []string{"1920x1080", "2560x1440", "1600x900", "1366x768", "3840x2160"}

var displaySize = regexp.MustCompile(`^(\d{3,4})x(\d{3,4})$`)

type displayWindowsReport struct {
	Device  string   `json:"device"`
	Screens []string `json:"screens"`
	// Monitors: the physical monitors Windows has active (a count, or
	// unknown), which lmice fleet join reads before it adds a virtual one.
	Monitors string `json:"monitors,omitempty"`
	Virtual  string `json:"virtual"`
	Done     string `json:"done,omitempty"`
	Tweak    string `json:"tweak,omitempty"`
}

// displayWindowsFill fills the script's words; size is WIDTHxHEIGHT from
// displayWindowsSizes.
func displayWindowsFill(action, size string) (string, error) {
	match := displaySize.FindStringSubmatch(size)
	if match == nil {
		return "", fmt.Errorf("size must be one of %s", strings.Join(displayWindowsSizes, ", "))
	}
	return strings.NewReplacer(
		"@ACTION@", action,
		"@WIDTH@", match[1],
		"@HEIGHT@", match[2],
		"@URL@", vddURL,
		"@SHA256@", vddSHA256,
		"@RELEASE@", vddRelease,
	).Replace(displayWindowsScript), nil
}

// displayWindowsArgs reads `virtual on|off [--size WxH] [--connector C]`
// (a connector means nothing on Windows and is refused).
func displayWindowsArgs(rest []string) (action, size string, err error) {
	size = displayWindowsSizes[0]
	usage := cli.UsageError("usage: lmice display [-d PC] | lmice display virtual on [--size " + strings.Join(displayWindowsSizes, "|") + "] [-d PC] | lmice display virtual off [-d PC]")
	if len(rest) == 0 {
		return "status", size, nil
	}
	if len(rest) < 2 || rest[0] != "virtual" || (rest[1] != "on" && rest[1] != "off") {
		return "", "", usage
	}
	action = rest[1]
	for i := 2; i < len(rest); i++ {
		switch word := rest[i]; {
		case word == "--size" && i+1 < len(rest):
			size = rest[i+1]
			i++
		case strings.HasPrefix(word, "--size="):
			size = strings.TrimPrefix(word, "--size=")
		case word == "--connector" || strings.HasPrefix(word, "--connector="):
			return "", "", cli.UsageError("a Windows PC's virtual monitor is a device of its own, not a connector: leave --connector out")
		default:
			return "", "", usage
		}
	}
	for _, s := range displayWindowsSizes {
		if s == size {
			return action, size, nil
		}
	}
	return "", "", cli.UsageError("size must be one of " + strings.Join(displayWindowsSizes, ", "))
}

// cmdDisplay is `lmice display` in the command table (main.go): its help and how it runs.
var cmdDisplay = Command{
	Name:    "display",
	About:   "A device's screens and a virtual monitor for remote desktop without a physical monitor: on Linux, tells the graphics driver a free HDMI or DisplayPort connector has a monitor via a kernel EDID override (stays after restarts via a systemd unit; virtual off stops it and keeps files); on Windows, installs the open-source Virtual Display Driver (pinned release, SHA-256 and signature checked on the PC, recorded as tweak virtual-display)",
	Example: "lmice display -d server1; lmice display virtual on -d server1; lmice display virtual on --size 2560x1440 --connector HDMI-A-2 -d server1; lmice display virtual off -d server1",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d DEVICE, --config FILE, virtual on [--connector C] [--size 1280x720|1920x1080|2560x1440|3840x2160 (Linux) | 1920x1080|2560x1440|1600x900|1366x768|3840x2160 (Windows)], virtual off, -n, -y, -o json\n",
	run:     runDisplay,
}

func runDisplay(opts cli.Options, out io.Writer) (err error) {
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if !m.Windows {
		return runDisplayLinux(opts, m, this, out)
	}
	action, size, err := displayWindowsArgs(opts.Rest)
	if err != nil {
		return err
	}
	switch action {
	case "on":
		question := fmt.Sprintf("Give %s a virtual %s monitor (the Virtual Display Driver %s, open source, its download and signature checked on the PC), also after restarts, so a remote desktop shows a full screen with no monitor attached?", m.ID, size, vddRelease)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("display.virtual", question, err) }()
	case "off":
		question := fmt.Sprintf("Turn off %s's virtual monitor (the driver and its files stay)?", m.ID)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("display.virtual", question, err) }()
	}
	script, err := displayWindowsFill(action, size)
	if err != nil {
		return err
	}
	answer, _, err := scriptOn(m, this, "", script, 5*time.Minute)
	if err != nil {
		return err
	}
	report := displayWindowsReport{Device: m.ID}
	for _, kv := range probe.TrimmedLinesWithBareKeys(answer) {
		key, value := kv.Key, kv.Value
		switch key {
		case "error":
			return fmt.Errorf("%s: %s", m.ID, value)
		case "screen":
			name, res, _ := strings.Cut(value, "|")
			report.Screens = append(report.Screens, name+": "+res)
		case "monitors":
			report.Monitors = value
		case "virtual":
			report.Virtual = value
		}
	}
	if report.Virtual == "" {
		return fmt.Errorf("%s did not answer: %s", m.ID, lastLine(answer))
	}
	switch {
	case action == "on" && report.Virtual != "on":
		err = fmt.Errorf("%s: the virtual monitor did not come up (%s)", m.ID, report.Virtual)
		return err
	case action == "on":
		t := Tweak{Name: "virtual-display", What: fmt.Sprintf("a virtual %s monitor: the Virtual Display Driver %s (device Root\\MttVDD, settings C:/VirtualDisplayDriver/vdd_settings.xml)", size, vddRelease),
			Why: "a remote desktop sees a full screen with no monitor attached (lmice display virtual on)", Since: backupDate(),
			Undo:  fmt.Sprintf("lmice display virtual off -d %s -y", m.ID),
			Paths: []string{"C:/VirtualDisplayDriver/vdd_settings.xml", "C:/ProgramData/LinuxMice/vdd-" + vddRelease}}
		report.Tweak = saveTweak(m.ID, t, "lmice display", true)
		report.Done = fmt.Sprintf("%s: virtual %s monitor on; it stays after restarts. Turn it off with: lmice display virtual off -d %s", m.ID, size, m.ID)
	case action == "off":
		report.Done = fmt.Sprintf("%s: virtual monitor off; the driver stays (lmice display virtual on -d %s brings it back)", m.ID, m.ID)
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	fmt.Fprintf(out, "%s: virtual monitor %s\n", m.ID, report.Virtual)
	if report.Monitors != "" {
		fmt.Fprintf(out, "  physical monitors: %s\n", report.Monitors)
	}
	for _, s := range report.Screens {
		fmt.Fprintf(out, "  %s\n", s)
	}
	if report.Done != "" {
		fmt.Fprintln(out, report.Done)
	}
	if report.Tweak != "" {
		fmt.Fprintf(out, "  tweak virtual-display %s\n", report.Tweak)
	}
	return nil
}
