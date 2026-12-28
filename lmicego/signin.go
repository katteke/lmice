package main

// `lmice signin`: sign a browser in to the LinuxMice GUI from a device you
// own, without a password.
//
// - `lmice signin` asks the GUI's device (over SSH, as a local request) for
//   a one-time link, valid five minutes, and opens it here;
// - `lmice signin CODE` allows the browser that shows CODE on the sign-in
//   page;
// - `lmice signin list` shows the browsers waiting and the signed-in ones;
// - `lmice signin end-others` signs every browser out;
// - `lmice signin app` adds or removes a clickable LinuxMice app (signinapp.go).
//
// Whoever can reach the GUI's device with a key can sign a browser in; the
// shared device token cannot. The GUI's device is `gui_device` in the fleet
// file's [fleet], else the release host.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	signinSchema   = "linuxmice.signin.v1"
	signinGUIPort  = 7347 // micedale's loopback port (ADR 0098; 7345 before the split)
	signinTimeout  = 30 * time.Second
	signinAppClass = "LinuxMice"
)

// signinAppBrowsers are Chromium-family browsers that can open an app window,
// in order of preference.
var signinAppBrowsers = []string{
	"brave-origin",
	"brave-browser",
	"brave",
	"google-chrome",
	"chromium",
	"chromium-browser",
	"microsoft-edge",
	"vivaldi",
}

// signinReport is `lmice signin -o json`.
type signinReport struct {
	SchemaVersion string          `json:"schema_version"`
	Device        string          `json:"device"`
	Action        string          `json:"action"` // link, approved, list or ended
	Detail        string          `json:"detail"`
	Links         []string        `json:"links,omitempty"`
	Opened        bool            `json:"opened"`
	Browsers      json.RawMessage `json:"browsers,omitempty"`
}

// signinCallFunc calls the GUI on its own device as a local request; a
// variable so tests never reach SSH or a real host.
var signinCallFunc = signinCall

// signinOpenFunc opens a link in this device's browser; a variable for tests.
var signinOpenFunc = signinOpenHere

// signinFocusAppFunc brings an open app window forward; a variable for tests.
var signinFocusAppFunc = signinFocusAppWindow

// signinOpenAppFunc opens a link in the app window; a variable for tests.
var signinOpenAppFunc = signinOpenAppWindow

var cmdSignin = Command{
	Name:    "signin",
	About:   "Sign a browser in to the lmice GUI from this device, no password",
	Details: "Whoever can reach the GUI's device with a key can sign a browser in. `lmice signin` asks the GUI for a one-time link (five minutes) and opens it in this device's browser, or prints it. `lmice signin CODE` allows the browser that shows CODE on the sign-in page (for a phone or any device without lmice). `list` shows the browsers waiting and the signed-in ones; `end-others` signs every browser out. A browser stays signed in for 30 days. `app` adds a clickable LinuxMice app to this device (Linux app menu and desktop, ~/Applications on a Mac, the Windows Start menu and desktop from WSL) that does `lmice signin`; `--on DEVICE` adds it on other devices, `--remove` takes it away. The GUI's device is gui_device in the fleet file's [fleet], else the release host.",
	Example: "lmice signin; lmice signin K7QM-X2PA; lmice signin list; lmice signin app --on server1 --on laptop-wsl",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: -d/--device DEVICE (the GUI's device), --no-open, --window, --on DEVICE (with app, repeatable), --remove (with app), --config PATH, -y, -n, -o json\n",
	run:     runSignin,
}

func signinGUIDevice(device string) (string, error) {
	if device != "" {
		return device, nil
	}
	if loaded, err := loadFleetFile(); err == nil {
		if loaded.File.Fleet.GUIDevice != "" {
			return loaded.File.Fleet.GUIDevice, nil
		}
		if loaded.File.Fleet.ReleaseHost != "" {
			return loaded.File.Fleet.ReleaseHost, nil
		}
	}
	return "", errors.New("which device serves the GUI? --device DEVICE, or gui_device in the fleet file's [fleet]")
}

func signinCall(config, device, method, path, body string) (map[string]any, json.RawMessage, error) {
	cleanBody := strings.ReplaceAll(body, "'", "")
	script := fmt.Sprintf(
		"curl -sS --max-time 15 -X %s -H 'Content-Type: application/json' --data '%s' http://127.0.0.1:%d%s",
		method, cleanBody, signinGUIPort, path,
	)
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return nil, nil, fmt.Errorf("%s is not reachable: %w", device, err)
	}
	m, err := findMachine(machines, device)
	if err != nil {
		return nil, nil, fmt.Errorf("%s is not reachable: %w", device, err)
	}
	r := runOn(m, this, []string{"sh", "-s"}, script, signinTimeout)
	if r.Err != nil {
		return nil, nil, fmt.Errorf("%s is not reachable: %w", device, r.Err)
	}
	if r.TimedOut {
		return nil, nil, fmt.Errorf("%s is not reachable: timed out", device)
	}
	output := r.Stdout + r.Stderr
	if r.Code != 0 {
		last := strings.TrimSpace(lastLinesOf(strings.TrimSpace(output), 1))
		if last == "" {
			last = "no output"
		}
		return nil, nil, fmt.Errorf("the GUI on %s did not answer: %s", device, last)
	}
	start := strings.IndexByte(output, '{')
	if start < 0 {
		return nil, nil, fmt.Errorf("the GUI on %s gave no answer (is it running?)", device)
	}
	rawText := strings.TrimSpace(output[start:])
	var value map[string]any
	if err := json.Unmarshal([]byte(rawText), &value); err != nil {
		return nil, nil, fmt.Errorf("the GUI on %s gave no answer (is it running?)", device)
	}
	if msg, ok := value["error"].(string); ok && msg != "" {
		return nil, nil, errors.New(msg)
	}
	return value, json.RawMessage(rawText), nil
}

func signinValidURL(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "\"&|^<>%") || strings.ContainsFunc(raw, unicode.IsControl) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return false
	}
	return true
}

func signinOpenHere(link string) bool {
	if !signinValidURL(link) {
		return false
	}
	wsl := false
	if raw, err := os.ReadFile("/proc/version"); err == nil {
		wsl = strings.Contains(strings.ToLower(string(raw)), "microsoft")
	}
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "darwin":
		cmd = exec.Command("open", link)
	case wsl:
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", link)
	case os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "":
		cmd = exec.Command("xdg-open", link)
	default:
		return false
	}
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run() == nil
}

func signinLinuxDesktop() bool {
	return runtime.GOOS == "linux" && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")
}

func signinFocusAppWindow() bool {
	if !signinLinuxDesktop() {
		return false
	}
	out, err := exec.Command("wmctrl", "-lx").Output()
	if err != nil {
		return false
	}
	id := ""
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		class := fields[2]
		if dot := strings.LastIndexByte(class, '.'); dot >= 0 {
			class = class[dot+1:]
		}
		if class == signinAppClass {
			id = fields[0]
			break
		}
	}
	if id == "" {
		return false
	}
	return exec.Command("wmctrl", "-i", "-a", id).Run() == nil
}

// signinAppWindowURL turns BASE/auth/link/CODE into BASE/auth/link#CODE so the
// app window keeps one address (and therefore its position and title) and the
// code never appears in its title or server logs.
func signinAppWindowURL(link string) (string, bool) {
	base, code, ok := strings.Cut(link, "/auth/link/")
	if !ok || code == "" {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return "", false
		}
	}
	return base + "/auth/link#" + code, true
}

func signinAppWindowArgs(profile, url string) []string {
	return []string{
		"--user-data-dir=" + profile,
		"--class=" + signinAppClass,
		"--app=" + url,
		"--no-first-run",
		"--no-default-browser-check",
	}
}

func signinOpenAppWindow(link string) bool {
	if !signinLinuxDesktop() {
		return false
	}
	url, ok := signinAppWindowURL(link)
	if !ok {
		return false
	}
	browser := ""
	for _, name := range signinAppBrowsers {
		if path, err := exec.LookPath(name); err == nil && path != "" {
			browser = path
			break
		}
	}
	if browser == "" {
		return false
	}
	profile := filepath.Join(os.Getenv("HOME"), ".local", "share", "linuxmice", "app-window")
	cmd := exec.Command(browser, signinAppWindowArgs(profile, url)...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Start() == nil
}

func signinMakeLink(config, device string, open, window bool) (signinReport, error) {
	if open && window && signinFocusAppFunc() {
		return signinReport{
			SchemaVersion: signinSchema,
			Device:        device,
			Action:        "link",
			Detail:        "brought the open LinuxMice window forward",
			Opened:        true,
		}, nil
	}
	dev, err := signinGUIDevice(device)
	if err != nil {
		return signinReport{}, err
	}
	value, _, err := signinCallFunc(config, dev, "POST", "/v1/session/link", "{}")
	if err != nil {
		return signinReport{}, err
	}
	var links []string
	if rawURLs, ok := value["urls"].([]any); ok {
		for _, item := range rawURLs {
			if s, ok := item.(string); ok && signinValidURL(s) {
				links = append(links, s)
			}
		}
	}
	if len(links) == 0 {
		return signinReport{}, fmt.Errorf("the GUI on %s made no valid link", dev)
	}
	opened := open && ((window && signinOpenAppFunc(links[0])) || signinOpenFunc(links[0]))
	detail := "open it in the browser to sign in; it works once, for five minutes"
	if opened {
		detail = fmt.Sprintf("opened in this device's browser (%s); the link works once, for five minutes", platform.DeviceName(""))
	}
	return signinReport{
		SchemaVersion: signinSchema,
		Device:        dev,
		Action:        "link",
		Detail:        detail,
		Links:         links,
		Opened:        opened,
	}, nil
}

func signinApprove(config, device, code string) (signinReport, error) {
	var clean strings.Builder
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			clean.WriteByte(c)
		}
	}
	upper := strings.ToUpper(clean.String())
	if len(upper) != 8 {
		return signinReport{}, errors.New("a sign-in code is the 8 characters the sign-in page shows, like K7QM-X2PA")
	}
	dev, err := signinGUIDevice(device)
	if err != nil {
		return signinReport{}, err
	}
	value, _, err := signinCallFunc(config, dev, "POST", "/v1/session/approve", fmt.Sprintf(`{"code":"%s"}`, upper))
	if err != nil {
		return signinReport{}, err
	}
	browser := "the browser"
	if s, ok := value["browser"].(string); ok && s != "" {
		browser = s
	}
	shownCode := upper
	if s, ok := value["code"].(string); ok && s != "" {
		shownCode = s
	}
	return signinReport{
		SchemaVersion: signinSchema,
		Device:        dev,
		Action:        "approved",
		Detail:        fmt.Sprintf("allowed %s (%s); it signs in within a few seconds", browser, shownCode),
	}, nil
}

func signinBrowsersList(config, device string) (signinReport, error) {
	dev, err := signinGUIDevice(device)
	if err != nil {
		return signinReport{}, err
	}
	value, raw, err := signinCallFunc(config, dev, "GET", "/v1/session", "")
	if err != nil {
		return signinReport{}, err
	}
	waiting := 0
	if list, ok := value["waiting"].([]any); ok {
		waiting = len(list)
	}
	signed := 0
	if list, ok := value["browsers"].([]any); ok {
		signed = len(list)
	}
	return signinReport{
		SchemaVersion: signinSchema,
		Device:        dev,
		Action:        "list",
		Detail:        fmt.Sprintf("%d browser(s) signed in, %d waiting", signed, waiting),
		Browsers:      raw,
	}, nil
}

func signinEndAll(config, device string) (signinReport, error) {
	dev, err := signinGUIDevice(device)
	if err != nil {
		return signinReport{}, err
	}
	value, _, err := signinCallFunc(config, dev, "POST", "/v1/session/end-others", "{}")
	if err != nil {
		return signinReport{}, err
	}
	count := 0
	if n, ok := value["signed_out"].(float64); ok && n > 0 {
		count = int(n)
	}
	return signinReport{
		SchemaVersion: signinSchema,
		Device:        dev,
		Action:        "ended",
		Detail:        fmt.Sprintf("%d browser(s) signed out", count),
	}, nil
}

func textSignin(report signinReport) string {
	var lines []string
	switch report.Action {
	case "link":
		if len(report.Links) > 0 {
			lines = append(lines, "Sign-in link: "+report.Links[0])
		}
		for _, other := range report.Links[1:] {
			lines = append(lines, "  also at:   "+other)
		}
		lines = append(lines, report.Detail)
	case "list":
		lines = append(lines, fmt.Sprintf("lmice on %s: %s", report.Device, report.Detail))
		var doc map[string]any
		if len(report.Browsers) > 0 {
			_ = json.Unmarshal(report.Browsers, &doc)
		}
		when := func(v any) string {
			s, _ := v.(string)
			return strings.ReplaceAll(s, "T", " ")
		}
		if waiting, ok := doc["waiting"].([]any); ok {
			for _, item := range waiting {
				wait, _ := item.(map[string]any)
				code, _ := wait["code"].(string)
				ext, _ := wait["extension"].(bool)
				how := "lmice signin " + code
				if code == "" && ext {
					how = "type the code it shows on the GUI's Sign-in page"
				} else if code == "" {
					how = "lmice signin CODE, the code it shows"
				}
				shown := code
				if shown == "" {
					shown = "·········"
				}
				browser, _ := wait["browser"].(string)
				address, _ := wait["address"].(string)
				lines = append(lines, fmt.Sprintf("  waiting  %s  %s %s  since %s (%s)", shown, browser, address, when(wait["since"]), how))
			}
		}
		if browsers, ok := doc["browsers"].([]any); ok {
			for _, item := range browsers {
				browser, _ := item.(map[string]any)
				name, _ := browser["browser"].(string)
				how, _ := browser["how"].(string)
				lines = append(lines, fmt.Sprintf("  signed in  %s  %s  until %s", name, how, when(browser["until"])))
			}
		}
	default:
		lines = append(lines, report.Detail)
	}
	return strings.Join(lines, "\n")
}

type signinArgs struct {
	action string // "", "list", "end-others", "app"
	code   string
	noOpen bool
	window bool
	on     []string
	remove bool
	notify bool
}

func parseSigninArgs(rest []string) (signinArgs, error) {
	var a signinArgs
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--no-open":
			a.noOpen = true
		case arg == "--window":
			a.window = true
		case arg == "--remove":
			a.remove = true
		case arg == "--notify":
			a.notify = true
		case arg == "--on" || strings.HasPrefix(arg, "--on="):
			v, ok := strings.CutPrefix(arg, "--on=")
			if !ok {
				if i+1 >= len(rest) {
					return a, cli.UsageError("--on needs a device name")
				}
				i++
				v = rest[i]
			}
			if !cli.PlainName(v) {
				return a, cli.UsageError(fmt.Sprintf("%q is not a device name", v))
			}
			a.on = append(a.on, v)
		case strings.HasPrefix(arg, "-"):
			return a, cli.UsageError(fmt.Sprintf("lmice signin: unknown option %q", arg))
		case arg == "list" || arg == "end-others" || arg == "app":
			if a.action != "" || a.code != "" {
				return a, cli.UsageError(fmt.Sprintf("lmice signin: unexpected %q", arg))
			}
			a.action = arg
		default:
			if a.action != "" || a.code != "" {
				return a, cli.UsageError(fmt.Sprintf("lmice signin: unexpected %q", arg))
			}
			a.code = arg
		}
	}
	return a, nil
}

func runSignin(opts cli.Options, out io.Writer) (err error) {
	if opts.Fleet {
		return cli.UsageError("lmice signin takes -d/--device (the GUI's device), not --fleet")
	}
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice signin takes one -d/--device (the GUI's device)")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	a, err := parseSigninArgs(opts.Rest)
	if err != nil {
		return err
	}
	if a.action == "app" {
		places := "this device"
		if len(a.on) > 0 {
			places = strings.Join(a.on, ", ")
		}
		question := fmt.Sprintf("Add the LinuxMice app (it does `lmice signin`) on %s?", places)
		if a.remove {
			question = fmt.Sprintf("Take the LinuxMice app off %s?", places)
		}
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("signin.app", question, err) }()
		report := signinApp(opts.Config, device, a.on, a.remove)
		if opts.JSON {
			if jerr := cli.WriteJSON(out, report); jerr != nil {
				return jerr
			}
		} else {
			fmt.Fprintln(out, textSigninApp(report))
		}
		for _, dev := range report.Devices {
			if !dev.OK {
				return cli.Answered{Err: errors.New("the app could not be added everywhere")}
			}
		}
		return nil
	}

	var report signinReport
	switch {
	case a.action == "" && a.code == "" && a.notify:
		report, err = signinMakeLink(opts.Config, device, true, a.window)
		if err != nil {
			signinAppTellFunc(err.Error())
			return err
		}
		if !report.Opened {
			signinAppTellFunc("this device has no browser to open the link in")
		}
	case a.action == "" && a.code == "":
		report, err = signinMakeLink(opts.Config, device, !a.noOpen, a.window)
		if err != nil {
			return err
		}
	case a.action == "list":
		report, err = signinBrowsersList(opts.Config, device)
		if err != nil {
			return err
		}
	case a.action == "end-others":
		question := "Sign every browser out of the GUI?"
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("signin.end-others", question, err) }()
		report, err = signinEndAll(opts.Config, device)
		if err != nil {
			return err
		}
	case a.code != "":
		// Lets a browser in: a code shown on a page is not a person's yes
		// (an agent can read one too).
		question := fmt.Sprintf("Sign in the browser that shows %s?", a.code)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("signin.approve", question, err) }()
		report, err = signinApprove(opts.Config, device, a.code)
		if err != nil {
			return err
		}
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, textSignin(report))
	return err
}
