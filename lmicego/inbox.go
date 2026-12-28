package main

// lmice inbox: files sent to this device with Taildrop (from a phone, a Mac,
// any device on the tailnet) land in the inbox folder (~/Documents/Inbox, or
// the fleet file's inbox_folder: defaultInbox, paths.go) on their own, each
// written to its log (lmice inbox lists it). On Linux Taildrop keeps a file
// waiting until something runs `tailscale file get`, and the sender only sees
// "sent": a receiver that runs all the time closes that gap (files sent from
// a phone otherwise wait unseen). An arrival is no danger, so nothing is
// pushed to a phone.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const inboxUnit = "lmice-inbox.service"

// Arrival is one received file.
type Arrival struct {
	At    string `json:"at"`
	Name  string `json:"name"`
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

// InboxReport is `lmice inbox`.
type InboxReport struct {
	Schema   string    `json:"schema_version"`
	Folder   string    `json:"folder"`
	Receiver string    `json:"receiver"`
	Recent   []Arrival `json:"recent"`
}

// cmdInbox is `lmice inbox` in the command table (main.go): its help and how it runs.
var cmdInbox = Command{
	Name:    "inbox",
	About:   "Files sent to this device with Taildrop (from a phone or any tailnet device) land in ~/Documents/Inbox (the fleet file's inbox_folder changes it) on their own, and the phone gets one notice per arrival; `on` starts the receiver, `off` stops it",
	Example: "lmice inbox; lmice inbox on",
	Changes: true,
	Data:    dataMoves,
	words:   true,
	options: "Options: -o json; on, off: -y, -n. This machine only: another device's inbox is its own (lmice fleet exec D -- lmice inbox on)\n",
	run:     runInbox,
}

func runInbox(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	// The receiver and its folder are this machine's: another device's
	// inbox is that device's own lmice inbox, never this one under its name.
	if opts.Fleet || len(opts.Devices) > 1 || len(opts.Devices) == 1 && opts.Devices[0] != platform.DeviceName("") {
		device := "D"
		if len(opts.Devices) == 1 {
			device = opts.Devices[0]
		}
		words := ""
		if len(opts.Rest) > 0 {
			words = " " + strings.Join(opts.Rest, " ")
		}
		return cli.UsageError(fmt.Sprintf("lmice inbox works on the machine it runs on, not -d or --fleet: run it there (lmice fleet exec %s -- lmice inbox%s)", device, words))
	}
	folder := inHome(home, folderSetting("inbox_folder", defaultInbox))
	action := ""
	if len(opts.Rest) > 0 {
		action = opts.Rest[0]
	}
	switch action {
	case "":
		return inboxStatus(opts, out, home, folder)
	case "on":
		return inboxOn(opts, out, home, folder)
	case "off":
		return inboxOff(opts, out, home)
	case "receive":
		return inboxReceive(home, folder)
	}
	return cli.UsageError(fmt.Sprintf("lmice inbox: unexpected %q (lmice inbox [on|off])", action))
}

func inboxLog(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "inbox.jsonl")
}

func inboxStatus(opts cli.Options, out io.Writer, home, folder string) error {
	report := InboxReport{Schema: "linuxmice.inbox.v1", Folder: folder, Receiver: unitState(), Recent: []Arrival{}}
	raw, _ := os.ReadFile(inboxLog(home))
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var a Arrival
		if json.Unmarshal([]byte(line), &a) == nil && a.Name != "" {
			report.Recent = append(report.Recent, a)
		}
	}
	sort.SliceStable(report.Recent, func(i, j int) bool { return report.Recent[i].At > report.Recent[j].At })
	if len(report.Recent) > 20 {
		report.Recent = report.Recent[:20]
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	fmt.Fprintf(out, "Inbox: %s; the receiver is %s", folder, report.Receiver)
	if report.Receiver != "running" {
		fmt.Fprint(out, " (lmice inbox on starts it)")
	}
	fmt.Fprintln(out)
	if len(report.Recent) == 0 {
		fmt.Fprintln(out, "Nothing received yet. Send a file with Taildrop (the share sheet's Tailscale) to this device.")
	}
	for _, a := range report.Recent {
		fmt.Fprintf(out, "  %s  %8s  %s\n", a.At, human(a.Bytes), a.Name)
	}
	return nil
}

func unitState() string {
	cmd := exec.Command("systemctl", "--user", "is-active", inboxUnit)
	b, _ := cmd.Output()
	switch strings.TrimSpace(string(b)) {
	case "active":
		return "running"
	case "activating":
		return "starting"
	}
	return "off"
}

func inboxOn(opts cli.Options, out io.Writer, home, folder string) (err error) {
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	unit := inboxUnitText(home)
	if have, _ := os.ReadFile(filepath.Join(unitDir, inboxUnit)); string(have) == unit && unitState() == "running" && fileops.IsDir(folder) {
		// Already so: the receiver runs with the same unit.
		return toolsSay(opts, out, fmt.Sprintf("inbox is on already: Taildrop files go to %s; nothing to do", folder))
	}
	question := fmt.Sprintf("Receive Taildrop files into %s all the time? Makes this account Tailscale's operator (tailscale set --operator) so no root is needed.", folder)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("inbox.on", question, err) }()
	user := os.Getenv("USER")
	if user == "" {
		return errors.New("USER is not set")
	}
	// Receiving files without root takes being Tailscale's operator.
	if b, err := exec.Command("sudo", "-n", "tailscale", "set", "--operator="+user).CombinedOutput(); err != nil {
		return fmt.Errorf("tailscale set --operator=%s: %v %s (run it once with sudo, then lmice inbox on again)", user, err, strings.TrimSpace(string(b)))
	}
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(unitDir, inboxUnit), []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"--user", "daemon-reload"}, {"--user", "enable", "--now", inboxUnit}} {
		if b, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(b)))
		}
	}
	fmt.Fprintf(out, "inbox on: Taildrop files go to %s (lmice inbox lists them)\n", folder)
	return nil
}

// inboxUnitText is the receiver's unit as inbox on writes it.
func inboxUnitText(home string) string {
	return `[Unit]
Description=LinuxMice inbox: Taildrop files into the inbox folder (lmice inbox)
After=network-online.target

[Service]
ExecStart=` + unitLmiceGo(home) + ` inbox receive
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
`
}

// unitLmiceGo is lmice-go as this machine's systemd user units name it:
// %h/.local/bin/lmice-go where LinuxMice installed it (the link a release
// swaps, so the unit outlives an update), else this program itself (the
// package's /usr/bin/lmice-go).
func unitLmiceGo(home string) string {
	if info, err := os.Stat(filepath.Join(home, ".local", "bin", "lmice-go")); err == nil && !info.IsDir() {
		return "%h/.local/bin/lmice-go"
	}
	if self, err := os.Executable(); err == nil && !strings.ContainsAny(self, " \t\n%") {
		return self
	}
	return "%h/.local/bin/lmice-go"
}

func inboxOff(opts cli.Options, out io.Writer, home string) (err error) {
	if unitState() == "off" && !userUnitEnabled(inboxUnit) {
		return toolsSay(opts, out, "inbox is off already; nothing to do")
	}
	question := "Stop receiving Taildrop files on their own? Files sent later wait until lmice inbox on (or tailscale file get)."
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("inbox.off", question, err) }()
	if b, err := exec.Command("systemctl", "--user", "disable", "--now", inboxUnit).CombinedOutput(); err != nil && !strings.Contains(string(b), "not loaded") {
		return fmt.Errorf("systemctl --user disable --now %s: %v %s", inboxUnit, err, strings.TrimSpace(string(b)))
	}
	fmt.Fprintln(out, "inbox off: files sent to this device wait in Tailscale until lmice inbox on")
	return nil
}

// wrote NAME as PATH (N bytes), at the start of a line or right after
// "waiting for file..." when the receiver was already waiting (Tailscale
// prints both on one line; a file once arrived unlogged that way).
var taildropWrote = regexp.MustCompile(`(?:^|\.\.\.)wrote (.+) as (.+) \((\d+) bytes\)$`)

// inboxReceive is the receiver the unit runs: it waits for files, writes
// each into the folder (a name already there gets " (1)") and logs it.
func inboxReceive(home, folder string) error {
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(inboxLog(home)), 0o755); err != nil {
		return err
	}
	for {
		cmd := exec.Command("tailscale", "file", "get", "--wait", "--verbose", "--conflict=rename", folder)
		// One pipe for both streams, read by one loop: the received-file
		// line may come on either.
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		cmd.Stderr = cmd.Stdout
		if err := cmd.Start(); err != nil {
			return err
		}
		arrivals := readArrivals(out, time.Now, os.Stderr)
		err = cmd.Wait()
		if len(arrivals) > 0 {
			logArrivals(home, arrivals)
		}
		if err != nil {
			// Tailscale down or not yet up: wait and try again.
			time.Sleep(15 * time.Second)
		}
	}
}

// readArrivals reads `tailscale file get --verbose` to its end and returns
// the files it wrote. Every other line goes to other (the unit's journal),
// so a refusal such as "access denied" can be read there.
func readArrivals(r io.Reader, now func() time.Time, other io.Writer) []Arrival {
	var arrivals []Arrival
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if m := taildropWrote.FindStringSubmatch(line); m != nil {
			n, _ := strconv.ParseInt(m[3], 10, 64)
			arrivals = append(arrivals, Arrival{At: now().Format("2006-01-02 15:04"), Name: m[1], Path: m[2], Bytes: n})
		} else if line != "" {
			fmt.Fprintln(other, "tailscale:", line)
		}
	}
	return arrivals
}

func logArrivals(home string, arrivals []Arrival) {
	f, err := os.OpenFile(inboxLog(home), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	for _, a := range arrivals {
		b, _ := json.Marshal(a)
		f.Write(append(b, '\n'))
	}
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
