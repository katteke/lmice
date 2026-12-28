// lmice integrations where lmice is its Go part alone (lmice.exe on
// Windows, lmice on macOS): the integrations in components/ that list this
// machine's platform, each installed or not, its health command's answer and
// what it found, in the Linux lmice's report (linuxmice.integrations.v1,
// integrationsfleet.go). Attention here reads it
// (attentionlocal.go), so a product's findings reach this machine's
// Attention as they reach a Linux device's (ADR 0114, ADR 0145). Every
// product is data: its component file's [bridge] command, [health] and
// [health.command]; nothing here names one.
package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const integrationsSchema = "linuxmice.integrations.v1"

// IntegrationsReport is lmice integrations' answer, as the Linux lmice's.
type IntegrationsReport struct {
	SchemaVersion string             `json:"schema_version"`
	Device        string             `json:"device"`
	Settings      string             `json:"settings"`
	Integrations  []IntegrationState `json:"integrations"`
}

// IntegrationState is one integration on this machine: active, disabled,
// not-installed or unhealthy (its health command failed).
type IntegrationState struct {
	ID          string          `json:"id"`
	DisplayName string          `json:"display_name"`
	State       string          `json:"state"`
	Binary      *string         `json:"binary"`
	Configured  bool            `json:"configured"`
	Detail      string          `json:"detail"`
	Purpose     string          `json:"purpose"`
	Agent       string          `json:"agent"`
	Hint        string          `json:"hint"`
	Findings    []HealthFinding `json:"findings,omitempty"`
}

// HealthFinding is one finding of a product's health command.
type HealthFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// UnmarshalJSON takes rule for code and key for subject, as the Linux
// lmice does.
func (f *HealthFinding) UnmarshalJSON(raw []byte) error {
	var v struct {
		Code, Rule, Severity, Subject, Key, Title, Detail, Fix string
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*f = HealthFinding{Code: cmp.Or(v.Code, v.Rule), Severity: v.Severity, Subject: cmp.Or(v.Subject, v.Key), Title: v.Title, Detail: v.Detail, Fix: v.Fix}
	return nil
}

// localIntegration is what a component file says for this reader.
type localIntegration struct {
	id, name, command                     string
	platforms                             []string
	purpose, agent, setup, installWindows string
	config                                []string
	healthProgram                         string
	healthArgs                            []string
	healthTimeout                         time.Duration
	hasHealthCommand                      bool
}

// localIntegrationIn reads the fields lmice integrations needs from one
// component file (one-line values, as the files write them).
func localIntegrationIn(text string) localIntegration {
	var c localIntegration
	table := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if strings.HasPrefix(line, "[") {
			table = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		str := func(to *string) { *to, _, _ = readString(value) }
		list := func(to *[]string) { *to, _ = stringArray(value) }
		switch table + " " + key {
		case " id":
			str(&c.id)
		case " display_name":
			str(&c.name)
		case " platforms":
			list(&c.platforms)
		case "[bridge] command":
			str(&c.command)
		case "[bridge] purpose":
			str(&c.purpose)
		case "[bridge] agent":
			str(&c.agent)
		case "[bridge] setup":
			str(&c.setup)
		case "[bridge] install_windows":
			str(&c.installWindows)
		case "[bridge] config":
			list(&c.config)
		case "[health] timeout_ms":
			if ms, err := strconv.Atoi(value); err == nil && ms > 0 {
				c.healthTimeout = time.Duration(ms) * time.Millisecond
			}
		case "[health.command] executable":
			str(&c.healthProgram)
			c.hasHealthCommand = true
		case "[health.command] args":
			list(&c.healthArgs)
		}
	}
	return c
}

// integrationsPlatform is this machine's word in a component's platforms.
func integrationsPlatform() string {
	if platform.NativeMac {
		return "macos"
	}
	return "windows"
}

// healthOutMax is the most of a health command's answer (stdout) read,
// healthErrMax the most of what it says on stderr kept (both 64 KB, the
// Rust lmice's run_bounded_command limit), and healthErrShown the most of
// that a detail shows.
const (
	healthOutMax   = 64 * 1024
	healthErrMax   = 64 * 1024
	healthErrShown = 300
)

// healthGrace is how long the streams are still read once the command and
// its process group have ended: a process that left the group may hold
// them open.
const healthGrace = 2 * time.Second

// healthOutput is what a health command wrote: its stdout (the answer,
// read as JSON) and its stderr apart, whether stdout was cut off at
// healthOutMax, and whether it was stopped at its timeout.
type healthOutput struct {
	stdout   []byte
	stderr   string
	cut      bool
	timedOut bool
}

// integrationsHealth runs a health command, bounded in time and in what is
// read of it; a test replaces it. As the Rust lmice's run_bounded_command
// did, the command runs in a process group of its own (Linux and macOS)
// and the whole group is killed when the command exits and at its
// timeout, so nothing it started in the background outlives it or holds
// its answer open.
var integrationsHealth = func(program string, args []string, timeout time.Duration) (healthOutput, error) {
	cmd := exec.Command(program, args...)
	healthOwnGroup(cmd)
	// Each stream through an OS pipe of its own, handed to the command as
	// it is, so Wait returns when the command exits (not when its streams
	// close); read up to its limit as it comes and the rest drained, so a
	// program that writes without end neither fills memory nor blocks.
	outR, outW, err := os.Pipe()
	if err != nil {
		return healthOutput{}, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return healthOutput{}, err
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return healthOutput{}, err
	}
	read := func(r *os.File, max int) <-chan []byte {
		got := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(io.LimitReader(r, int64(max)+1))
			_, _ = io.Copy(io.Discard, r)
			got <- b
		}()
		return got
	}
	outC, errC := read(outR, healthOutMax), read(errR, healthErrMax)
	var timedOut atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		healthKillGroup(cmd)
	})
	err = cmd.Wait()
	timer.Stop()
	// What the command started in its group ends with it.
	healthKillGroup(cmd)
	grace := time.AfterFunc(healthGrace, func() {
		outR.Close()
		errR.Close()
	})
	var a healthOutput
	a.stdout, a.stderr = <-outC, string(<-errC)
	grace.Stop()
	outR.Close()
	errR.Close()
	if len(a.stdout) > healthOutMax {
		a.stdout, a.cut = a.stdout[:healthOutMax], true
	}
	if len(a.stderr) > healthErrMax {
		a.stderr = a.stderr[:healthErrMax]
	}
	if timedOut.Load() {
		a.timedOut = true
		return a, fmt.Errorf("no answer within %s", timeout)
	}
	return a, err
}

// healthStderr is a health command's stderr for a detail: one line, at
// most healthErrShown characters.
func healthStderr(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > healthErrShown {
		s = string(r[:healthErrShown]) + "..."
	}
	return s
}

// localIntegrations reads every component of this machine's platform in
// dir, as found in home.
func localIntegrations(dir, home, device string) IntegrationsReport {
	report := IntegrationsReport{SchemaVersion: integrationsSchema, Device: device, Settings: filepath.Join(home, ".config", "linuxmice", "lmice.toml"), Integrations: []IntegrationState{}}
	disabled := disabledIntegrations(home)
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".toml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		c := localIntegrationIn(string(raw))
		if !cli.PlainName(c.command) || !slices.Contains(c.platforms, integrationsPlatform()) {
			continue
		}
		file := strings.TrimSuffix(n, ".toml")
		report.Integrations = append(report.Integrations, localIntegrationState(c, file, home, slices.Contains(disabled, c.id) || slices.Contains(disabled, file)))
	}
	return report
}

func localIntegrationState(c localIntegration, file, home string, disabled bool) IntegrationState {
	s := IntegrationState{ID: c.id, DisplayName: cmp.Or(c.name, c.command), Purpose: c.purpose, Agent: c.agent}
	s.Configured = len(c.config) == 0
	for _, p := range c.config {
		if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(p))); err == nil {
			s.Configured = true
		}
	}
	install := c.setup
	if platform.NativeWindows && c.installWindows != "" {
		install = c.installWindows
	}
	install = strings.ReplaceAll(install, "{device}", platform.DeviceName(""))
	program := findProgram(home, c.command)
	switch {
	case program == "":
		s.State, s.Detail, s.Hint = "not-installed", c.command+" is not on this machine", install
		return s
	case disabled:
		s.Binary = &program
		s.State, s.Detail, s.Hint = "disabled", "turned off for lmice on this machine", fmt.Sprintf("take %q out of disabled under [integrations] in lmice.toml", file)
		return s
	}
	s.Binary = &program
	s.State, s.Hint = "active", fmt.Sprintf("disabled = [%q] under [integrations] in lmice.toml turns it off for lmice", file)
	if !c.hasHealthCommand {
		return s
	}
	// The health command's own program, by its file name where lmice
	// finds programs (as the Linux lmice's health_program): never a path
	// from elsewhere.
	healthProgram := program
	if base := path.Base(filepath.ToSlash(c.healthProgram)); cli.PlainName(base) && base != c.command {
		if healthProgram = findProgram(home, base); healthProgram == "" {
			s.State, s.Detail, s.Hint = "unhealthy", base+" is not on this machine", install
			return s
		}
	}
	timeout := c.healthTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	a, err := integrationsHealth(healthProgram, c.healthArgs, timeout)
	byHand := strings.TrimSpace("run " + healthProgram + " " + strings.Join(c.healthArgs, " "))
	// What it said on stderr goes into the detail of an answer that is not
	// a good one; only stdout is read as the answer.
	withStderr := func(detail string) string {
		if a.cut {
			detail = strings.TrimSpace(detail + fmt.Sprintf(" (its answer was cut off at %d KB)", healthOutMax/1024))
		}
		if e := healthStderr(a.stderr); e != "" {
			if detail == "" {
				return e
			}
			return detail + "; stderr: " + e
		}
		return detail
	}
	if !a.cut {
		if detail, findings, ok := integrationHealthJSON(string(a.stdout)); ok {
			s.Detail = cmp.Or(firstLine(detail), "answers")
			if err != nil {
				s.Detail = withStderr(s.Detail)
				s.State, s.Hint = "unhealthy", byHand
				return s
			}
			s.Findings = findings
			return s
		}
	}
	s.Detail = withStderr(firstLine(string(a.stdout)))
	if err != nil || a.cut {
		// What it said, else why it gave no answer (a timeout, a
		// program that would not start); an answer cut off may have lost
		// its findings.
		if err != nil {
			s.Detail = cmp.Or(s.Detail, err.Error())
		}
		s.State, s.Hint = "unhealthy", byHand
	}
	return s
}

// cmdIntegrations is `lmice integrations` in the command table (main.go): its help and how it runs.
var cmdIntegrations = Command{
	Name:    "integrations",
	About:   "The products lmice works with (the integrations in components/): installed or not, turned off or on, each one's health check and what it found, which Attention raises, and what an AI agent can do with each; -d DEVICE and --fleet ask each device's lmice, enable|disable ID turns one on or off for lmice",
	Details: "Each integration is a separate program of its own that works without lmice. lmice looks for it, runs one quick read-only probe, installs and updates it with the tool's own documented install (`lmice tools update ID`), and says what an AI agent can do with it: always the tool's own commands, never an lmice version of them, so it works the same with or without lmice. A tool's agent instructions ship as a skill in its own repository (`lmice skills add ~/Documents/github/TOOL/skills`). An installed integration is on until `lmice integrations disable ID` (kept in ~/.config/linuxmice/integrations.toml, lmice.toml's [integrations] after lmice config move). An unhealthy one is an Attention item. -d takes a fleet device or a server (attention.toml's [[server]]), whose own lmice answers.\n\nOn Windows and macOS lmice reads this machine alone: the integrations whose component lists its platform; disabled = [\"NAME\"] under [integrations] in lmice.toml turns one off there.",
	Example: "lmice integrations; lmice integrations --fleet; lmice integrations disable ID; lmice integrations -o json",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: enable|disable ID; -d DEVICE (repeatable); --fleet; -n, -y; -o json (Windows and macOS: -o json alone)\n",
	run:     runIntegrations,
	Systems: []string{"windows", "mac"},
}

func runIntegrationsLocal(opts cli.Options, out io.Writer) error {
	if opts.Fleet || !onlyThis(opts.Devices) {
		return cli.UsageError(fmt.Sprintf("lmice integrations on %s reads this machine alone", platform.GoOnlyName()))
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice integrations %s is a fleet device's lmice; %s lists this machine's integrations (turn one off with disabled = [\"NAME\"] under [integrations] in lmice.toml)", opts.Rest[0], platform.GoOnlyName()))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	report := localIntegrations(componentsDir(), home, platform.DeviceName(""))
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	for _, s := range report.Integrations {
		line := fmt.Sprintf("%-14s %-13s %s", s.DisplayName, s.State, s.Detail)
		fmt.Fprintln(out, strings.TrimRight(line, " "))
		for _, f := range s.Findings {
			fmt.Fprintf(out, "  %s: %s\n    fix: %s\n", f.Severity, f.Title, f.Fix)
		}
		if s.State != "active" && s.Hint != "" {
			fmt.Fprintln(out, "  "+s.Hint)
		}
	}
	if len(report.Integrations) == 0 {
		if dir := componentsDir(); dir != "" {
			fmt.Fprintf(out, "no integration for %s in %s\n", integrationsPlatform(), dir)
		} else {
			fmt.Fprintf(out, "no integration for %s (components/ not found beside lmice)\n", integrationsPlatform())
		}
	}
	return nil
}

// integrationItems reads lmice integrations' answer for Attention, as the
// Linux lmice's integration_items: each finding of a health command is an
// item about this machine, and an installed integration that does not work
// is an info item.
func integrationItems(raw []byte) ([]AttentionItem, string, error) {
	var r IntegrationsReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	var items []AttentionItem
	installed, unhealthy := 0, 0
	for _, s := range r.Integrations {
		if s.State != "not-installed" {
			installed++
		}
		for _, f := range s.Findings {
			severity := "warn"
			if f.Severity == "critical" || f.Severity == "info" {
				severity = f.Severity
			}
			items = append(items, attentionItem("integrations", r.Device+"/"+s.ID+"/"+f.Code+"/"+f.Subject, f.Code, severity, r.Device+": "+f.Title, f.Detail, f.Fix))
		}
		if s.State == "unhealthy" {
			unhealthy++
			// A tool that is installed but does not work is a warning: as info,
			// an agents' desktop without its image (2026-12-09) stayed unseen until an agent
			// needed a browser.
			items = append(items, attentionItem("integrations", r.Device+"/"+s.ID, "unhealthy", "warn", fmt.Sprintf("%s: %s is installed but does not work", r.Device, s.DisplayName), s.Detail, s.Hint))
		}
	}
	return items, fmt.Sprintf("%d installed on %s, %d not working", installed, r.Device, unhealthy), nil
}
