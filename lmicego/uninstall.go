// lmice uninstall: lmice off the machine it runs on, the same on every
// system. On Linux and macOS it runs uninstall.sh (built in here, and served
// by the install site as `curl -fsSL SITE/install/uninstall.sh | sh`); on
// Windows uninstall.ps1, the script Settings, Apps, lmice, Uninstall runs.
// Each script finds what lmice added from lmice's record and its own names,
// so the plan (-n) and the removal list the same items. Your settings, keys
// and change log are kept in one folder, never deleted; what needs root or
// lives elsewhere is named with the command that takes it off.
//
// -d D shows another machine's plan (read-only; the GUI's "What lmice added
// to this machine"); the removal itself runs at the machine, as the
// account lmice was installed for.
package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/probe"
)

// uninstallSh takes lmice off a Linux machine or a Mac (uninstall.sh).
//
//go:embed uninstall.sh
var uninstallSh string

const uninstallSchema = "linuxmice.uninstall.v1"

// UninstallItem is one thing lmice added: what the plan does with it, or
// what was done.
type UninstallItem struct {
	// Kind: job, key, link, file, program, record, keychain, cache, keep,
	// bak (a file of yours lmice kept beside its link), left (root's, or
	// elsewhere); on Windows also process, path, entry and admin.
	Kind   string `json:"kind"`
	What   string `json:"what"`
	Detail string `json:"detail,omitempty"`
	State  string `json:"state"`
}

// UninstallReport is the plan, or how the removal went.
type UninstallReport struct {
	Schema string `json:"schema"`
	Device string `json:"device"`
	// System: linux, macos or windows.
	System string `json:"system"`
	// Planned: only the plan, nothing changed.
	Planned bool `json:"planned"`
	// Nothing: no part of lmice is on the machine.
	Nothing bool            `json:"nothing"`
	Items   []UninstallItem `json:"items"`
	// Kept is the folder your settings, keys and logs go to, and
	// DeleteKept the one command that deletes it once they are not needed.
	Kept       string `json:"kept,omitempty"`
	DeleteKept string `json:"delete_kept,omitempty"`
	// KeysBackup is authorized_keys as it was before lmice's keys left it.
	KeysBackup string `json:"keys_backup,omitempty"`
	// RootCommand takes lmice's root helper off (it needs root).
	RootCommand string `json:"root_command,omitempty"`
	// Removal is how lmice comes off this machine, at the machine.
	Removal string `json:"removal"`
	// Started: on Windows the removal runs in a window of its own.
	Started bool   `json:"started,omitempty"`
	Failed  bool   `json:"failed,omitempty"`
	Summary string `json:"summary"`
}

// uninstallRun runs a removal script here: sh for uninstall.sh, Windows
// PowerShell for uninstall.ps1 (a variable: tests use their own).
var uninstallRun = func(argv []string, stdin string, out io.Writer, timeout time.Duration) (string, int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, os.Stderr
	if out != nil {
		cmd.Stdout = out
	}
	cmd.WaitDelay = 2 * time.Second
	timer := time.AfterFunc(timeout, func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	defer timer.Stop()
	err := cmd.Run()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = nil
	}
	return stdout.String(), code, err
}

// cmdUninstall is `lmice uninstall` in the command table (main.go): its help and how it runs.
var cmdUninstall = Command{
	Name:    "uninstall",
	About:   "lmice off the machine it runs on, the same on Linux, macOS and Windows, from lmice's record of what it added (~/.local/state/linuxmice/added.txt) and its own names: its jobs (systemd user units, launchd agents, Task Scheduler's \\LinuxMice\\ tasks) stopped and turned off, its programs and the products it installed from their releases removed with their links, the SSH keys it let in taken out (the file before kept as .bak-DATE), its cache; your settings, the fleet folder, keys and change log kept in one folder, ~/lmice-removed-DATE, with the one command that deletes it; what needs root (lmice's root helper) or lives elsewhere named with the command that takes it off. -n lists every item and changes nothing; -n -d D shows another machine's plan (the GUI's What lmice added); the removal itself is a command run at the machine (on Windows it opens its own window, as Settings, Apps, lmice, Uninstall does). The same script without lmice, from your own install site (SITE, the GUI serving what lmice tools installer build made): curl -fsSL SITE/install/uninstall.sh | sh, irm SITE/uninstall | iex",
	Example: "lmice uninstall -n; lmice uninstall -y; lmice uninstall -n -d D -o json",
	Changes: true,
	Data:    dataMachine,
	options: "Options: -n (the plan: every item, nothing changed), -y, -o json, -d D (another machine's plan only; the removal runs at the machine, as the account lmice was installed for)\n",
	run:     runUninstall,
	Systems: []string{"windows", "mac"},
}

func runUninstall(opts cli.Options, out io.Writer) (err error) {
	usage := "lmice uninstall [-n | -y] [-o json], or lmice uninstall -n -d D for another machine's plan"
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("unexpected %q: %s", opts.Rest[0], usage))
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("one machine at a time: " + usage)
	}
	if len(opts.Devices) == 1 && !onlyThis(opts.Devices) {
		return uninstallElsewhere(opts, out, opts.Devices[0])
	}
	this := platform.DeviceName("")
	r, err := uninstallPlanHere(this)
	if err != nil {
		return err
	}
	if opts.DryRun || r.Nothing || !uninstallChanges(r) {
		return writeUninstall(opts, out, r)
	}
	question := uninstallQuestion(r)
	if !opts.Yes && !opts.JSON {
		// At a keyboard the plan comes before the question.
		fmt.Fprint(out, textUninstall(r))
	}
	if asked := cli.Approve(opts, question); asked != nil {
		if opts.JSON {
			if err := writeUninstall(opts, out, r); err != nil {
				return err
			}
		}
		return cli.Answered{Err: asked}
	}
	// Recorded before the removal: the change log moves into the kept
	// folder with the rest, so the record of what was approved goes with it.
	changes.Record("uninstall", changes.Command(os.Args[1:]), question, this, nil)
	if platform.NativeWindows {
		return uninstallWindowsStart(opts, out, r)
	}
	return uninstallUnix(opts, out, r)
}

// uninstallPlanHere is this machine's plan, from its own script.
func uninstallPlanHere(this string) (UninstallReport, error) {
	r := UninstallReport{Schema: uninstallSchema, Device: this, System: uninstallSystem(platform.NativeWindows), Planned: true}
	var text string
	if platform.NativeWindows {
		path, cleanup, err := uninstallPs1File()
		if err != nil {
			return r, err
		}
		defer cleanup()
		got, code, err := uninstallRun([]string{localPowerShell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File", path, "plan", "lines"}, "", nil, time.Minute)
		if err != nil || code != 0 {
			return r, fmt.Errorf("uninstall.ps1's plan did not run (exit %d): %v", code, err)
		}
		text = plainCLIXML(got)
	} else {
		got, code, err := uninstallRun([]string{"sh", "-s"}, uninstallShWith("--plan --lines"), nil, time.Minute)
		if err != nil || code != 0 {
			return r, fmt.Errorf("uninstall.sh's plan did not run (exit %d): %v", code, err)
		}
		text = got
	}
	readUninstallLines(&r, text)
	return r, nil
}

// uninstallElsewhere is another machine's plan, read over lmice's SSH; the
// removal runs at the machine.
func uninstallElsewhere(opts cli.Options, out io.Writer, name string) error {
	if opts.Yes && !opts.DryRun {
		return cli.UsageError(fmt.Sprintf("lmice uninstall takes lmice off the machine it runs on, as the account lmice was installed for: at %s, lmice uninstall -y (its plan from here: lmice uninstall -n -d %s)", name, name))
	}
	this, machines, err := loadMachines()
	if err != nil {
		return err
	}
	m, err := findMachine(machines, name)
	if err != nil {
		return cli.UsageError(err.Error())
	}
	if m.ID == this {
		r, err := uninstallPlanHere(this)
		if err != nil {
			return err
		}
		return writeUninstall(opts, out, r)
	}
	r := UninstallReport{Schema: uninstallSchema, Device: m.ID, System: uninstallSystem(m.Windows), Planned: true}
	if m.Windows {
		if m.leftAlone() != "" {
			return fmt.Errorf("%s: %s", m.ID, m.leftAlone())
		}
		argv, stdin := windowsCommand("& {\n" + uninstallPs1 + "\n} plan lines")
		got := runOn(m, this, argv, stdin, time.Minute)
		if got.Err != nil && got.Stdout == "" {
			return fmt.Errorf("%s: %s", m.ID, firstLine(orText(got.Stderr, fmt.Sprint(got.Err))))
		}
		readUninstallLines(&r, got.Stdout)
	} else {
		text, err := runProbe(m, this, uninstallShWith("--plan --lines"), time.Minute)
		if err != nil {
			return err
		}
		readUninstallLines(&r, text)
	}
	return writeUninstall(opts, out, r)
}

// uninstallUnix runs the removal here: its own lines at a terminal, read
// into the report for -o json.
func uninstallUnix(opts cli.Options, out io.Writer, plan UninstallReport) error {
	if !opts.JSON {
		_, code, err := uninstallRun([]string{"sh", "-s"}, uninstallShWith("--yes"), out, 10*time.Minute)
		if err != nil {
			return fmt.Errorf("uninstall.sh did not run: %w", err)
		}
		if code != 0 {
			return cli.Answered{Err: fmt.Errorf("the removal ended with exit %d: what failed is named above", code)}
		}
		return nil
	}
	text, code, err := uninstallRun([]string{"sh", "-s"}, uninstallShWith("--yes --lines"), nil, 10*time.Minute)
	if err != nil {
		return fmt.Errorf("uninstall.sh did not run: %w", err)
	}
	r := UninstallReport{Schema: uninstallSchema, Device: plan.Device, System: plan.System}
	readUninstallLines(&r, text)
	r.Failed = code != 0
	r.Summary = uninstallSummary(r)
	if err := cli.WriteJSON(out, r); err != nil {
		return err
	}
	if r.Failed {
		return cli.Answered{Err: fmt.Errorf("the removal ended with exit %d", code)}
	}
	return nil
}

// uninstallWindowsStart starts uninstall.ps1 in a window of its own:
// lmice.exe cannot remove itself while it runs, and the window shows how it
// went and waits for Enter, as Settings, Apps, lmice, Uninstall does.
func uninstallWindowsStart(opts cli.Options, out io.Writer, plan UninstallReport) error {
	f, err := os.CreateTemp("", "lmice-uninstall-run-*.ps1")
	if err != nil {
		return err
	}
	path := f.Name()
	if _, err := f.WriteString(uninstallPs1); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	start := fmt.Sprintf("Start-Process -FilePath %s -ArgumentList '-NoProfile','-ExecutionPolicy','RemoteSigned','-File',%s,'settings'", psQuoted(localPowerShell()), psQuoted(`"`+path+`"`))
	this := plan.Device
	argv, stdin := windowsCommandOn(Machine{ID: this, Windows: true}, this, start)
	got := runOn(Machine{ID: this, Windows: true}, this, argv, stdin, 30*time.Second)
	if got.Err != nil || got.Code != 0 {
		os.Remove(path)
		return fmt.Errorf("the removal's window did not open (%s): Settings, Apps, lmice, Uninstall does the same", firstLine(orText(got.Stderr, fmt.Sprint(got.Err))))
	}
	r := plan
	r.Planned, r.Started = false, true
	r.Summary = "the removal runs in its own window (lmice.exe cannot remove itself while it runs): it lists what it took off and what it kept, and waits for Enter"
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	fmt.Fprintln(out, "lmice uninstall: "+r.Summary+".")
	return nil
}

// uninstallPs1File is uninstall.ps1 in a file of its own for Windows
// PowerShell to run (-File: Constrained Language Mode refuses a script
// built from text), removed again by cleanup.
func uninstallPs1File() (string, func(), error) {
	f, err := os.CreateTemp("", "lmice-uninstall-plan-*.ps1")
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	cleanup := func() { os.Remove(path) }
	if _, err := f.WriteString(uninstallPs1); err != nil {
		f.Close()
		cleanup()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

// uninstallShWith is uninstall.sh as sh -s takes it, with its words.
func uninstallShWith(words string) string {
	return "LMICE_UNINSTALL='" + words + "'\n" + uninstallSh
}

func uninstallSystem(windows bool) string {
	switch {
	case windows:
		return "windows"
	case platform.NativeMac:
		return "macos"
	}
	return "linux"
}

// readUninstallLines reads a script's --lines answer into the report.
func readUninstallLines(r *UninstallReport, text string) {
	if r.Items == nil {
		r.Items = []UninstallItem{}
	}
	for _, kv := range probe.TrimmedLines(text) {
		key, value := kv.Key, kv.Value
		switch key {
		case "item":
			f := strings.SplitN(value, "|", 4)
			if len(f) < 3 {
				continue
			}
			item := UninstallItem{State: f[0], Kind: f[1], What: f[2]}
			if len(f) == 4 {
				item.Detail = f[3]
			}
			if item.Kind == "failed" || item.State == "failed" {
				r.Failed = true
			}
			r.Items = append(r.Items, item)
		case "kept":
			r.Kept = value
		case "root":
			r.RootCommand = value
		case "bak":
			r.KeysBackup = value
		case "nothing":
			r.Nothing = value == "yes"
		case "system":
			r.System = value
		}
	}
	if r.Kept != "" {
		if r.System == "windows" {
			r.DeleteKept = "Remove-Item -Recurse -Force " + psQuoted(r.Kept)
		} else {
			r.DeleteKept = "rm -rf " + r.Kept
		}
	}
	r.Removal = "lmice uninstall -y"
	if r.System == "windows" {
		r.Removal = "lmice uninstall -y, or Settings, Apps, lmice, Uninstall"
	}
	r.Summary = uninstallSummary(*r)
}

func uninstallSummary(r UninstallReport) string {
	switch {
	case r.Nothing:
		return "lmice is not on this machine: nothing of it was found, nothing changed"
	case r.Planned && !uninstallChanges(r):
		return "only what needs root or lives elsewhere is left of lmice here: each item says how it comes off"
	case r.Planned:
		return fmt.Sprintf("%d item(s) lmice added; nothing changed (%s takes them off, at the machine)", len(r.Items), r.Removal)
	case r.Failed:
		return "lmice is off this machine, except what failed"
	}
	for _, i := range r.Items {
		if i.Kind == "left" {
			return "lmice is off this machine, except what is left"
		}
	}
	return "lmice is off this machine"
}

// uninstallChanges: the plan has a step to do here; what is only left (it
// needs root, or lives elsewhere) or left as it is asks nothing.
func uninstallChanges(r UninstallReport) bool {
	for _, i := range r.Items {
		if i.Kind != "left" && i.Kind != "bak" {
			return true
		}
	}
	return false
}

// uninstallQuestion asks for the removal, naming each kind of step.
func uninstallQuestion(r UninstallReport) string {
	count := map[string]int{}
	for _, i := range r.Items {
		count[i.Kind]++
	}
	var parts []string
	add := func(n int, what string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf(what, n))
		}
	}
	add(count["job"], "stop and turn off %d job(s)")
	add(count["key"], "take %d SSH key(s) it let in out")
	add(count["program"]+count["link"]+count["file"], "remove %d program(s), link(s) and file(s)")
	add(count["process"]+count["path"]+count["entry"], "take off %d running program(s), PATH and menu entries")
	add(count["admin"], "%d step(s) after an administrator prompt")
	if count["keep"]+count["keychain"] > 0 && r.Kept != "" {
		parts = append(parts, "keep your settings, keys and logs in "+r.Kept)
	}
	return fmt.Sprintf("Take lmice off %s: %s?", r.Device, strings.Join(parts, ", "))
}

func writeUninstall(opts cli.Options, out io.Writer, r UninstallReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err := fmt.Fprint(out, textUninstall(r))
	return err
}

// textUninstall is the plan as it is said, in the scripts' own words.
func textUninstall(r UninstallReport) string {
	if r.Nothing {
		return "lmice is not on " + r.Device + ": nothing of it was found, nothing changed.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "lmice uninstall would, on %s:\n", r.Device)
	for _, i := range r.Items {
		detail := ""
		if i.Detail != "" {
			detail = " (" + i.Detail + ")"
		}
		fmt.Fprintf(&b, "  - %s: %s%s\n", i.State, i.What, detail)
	}
	if r.RootCommand != "" {
		fmt.Fprintf(&b, "\nlmice's root helper goes with one command, as root:\n  %s\n", r.RootCommand)
	}
	if r.Kept != "" {
		fmt.Fprintf(&b, "\nWhat is kept can be deleted later with: %s\n", r.DeleteKept)
	}
	if !uninstallChanges(r) {
		fmt.Fprintf(&b, "\nNothing changed: %s.\n", uninstallSummary(r))
		return b.String()
	}
	fmt.Fprintf(&b, "\nNothing changed. At %s, %s takes it off.\n", r.Device, r.Removal)
	return b.String()
}

func orText(text, other string) string {
	if strings.TrimSpace(text) != "" {
		return text
	}
	return other
}
