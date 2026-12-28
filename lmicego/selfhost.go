package main

// lmice selfhost: self-hosted services as the services integration
// declares and observes them (the component answering services.status and
// services.doctor, ADR 0114). Written in Go (ADR 0132); it was Rust's
// features/selfhost.rs, whose JSON it keeps (linuxmice.selfhost.v1).
//
// LinuxMice keeps no service inventory of its own: it runs that
// integration's read-only status and doctor on a device, here or over the
// fleet's SSH, both at once in one script, and summarises them. The status
// is read as lmice services --fleet and lmice find read it (parseDeclared),
// so a service lmice https serves carries that address (servicesaddress.go).
// The integration stays optional and in charge of the services; without it
// the report says so.
//
//	lmice selfhost [-d D] [-o json]

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	selfhostSchema  = "linuxmice.selfhost.v1"
	servicesDoctor  = "services.doctor"
	selfhostTimeout = 90 * time.Second
)

// SelfhostReport is `lmice selfhost`'s answer.
type SelfhostReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Status: ok, attention, absent (no services integration there),
	// disabled or unreachable.
	Status   string         `json:"status"`
	Detail   string         `json:"detail"`
	Counts   SelfhostCounts `json:"counts"`
	Services []serviceRow   `json:"services"`
	Checks   []DoctorCheck  `json:"checks"`
}

// SelfhostCounts counts the services by state and the doctor's checks by
// severity.
type SelfhostCounts struct {
	Services          int `json:"services"`
	Online            int `json:"online"`
	NotOnline         int `json:"not_online"`
	OptionalNotOnline int `json:"optional_not_online"`
	Warnings          int `json:"warnings"`
	Errors            int `json:"errors"`
}

// DoctorCheck is one check of the integration's doctor (services.doctor).
type DoctorCheck struct {
	Severity string `json:"severity"`
	Check    string `json:"check"`
	Message  string `json:"message"`
}

// cmdSelfhost is `lmice selfhost` in the command table (main.go): its help and how it runs.
var cmdSelfhost = Command{
	Name:    "selfhost",
	About:   "Self-hosted services on a device or server as its services integration (the component answering services.status) declares and observes them: each service's state, kind, ports and address to open (the lmice https site's address where one serves its port), and the integration's own checks (services.doctor), both asked at once; and per app a component file's [[signups]] names, who can sign up or look in (checks `signups ID`, shown ok or not), read the way the app answers it: a page at its address fetched as anyone (a forge's /user/sign_up and /explore/repos), or settings in its container's environment and saved settings, a secret only as set or unset (its value never leaves the device); never with a password",
	Example: "lmice selfhost --device D; lmice selfhost --device D -o json",
	Data:    dataMachine,
	options: "Options: -d D (a fleet device or server; default this one), -o json\n",
	run:     runSelfhost,
}

func runSelfhost(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice selfhost takes no words, not %q (lmice selfhost -d D)", opts.Rest[0]))
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice selfhost reads one device at a time: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	r, err := selfhostStatus(m, this, componentsDir(), disabledIntegrations(home), fleetHTTPSDomain())
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err = fmt.Fprintln(out, textSelfhost(r))
	return err
}

// selfhostRun runs the script on the machine; a variable the tests replace.
var selfhostRun = func(m Machine, this, script string) (string, error) {
	return runProbe(m, this, script, selfhostTimeout)
}

// The lines around the doctor's JSON in the script's output.
const (
	doctorBegin = "doctor=begin"
	doctorEnd   = "doctor=end"
)

// doctorScript starts the doctor (CMD and its WORDS) in the background
// before the status runs, its JSON in a file printed after both: the
// doctor takes seconds (it inspects the whole machine), the status less.
const doctorScript = `d=$(mktemp 2>/dev/null) || d=
if [ -n "$d" ]; then
  ( p=
    for c in "$(command -v CMD 2>/dev/null)" /usr/local/bin/CMD "$HOME/.local/bin/CMD"; do
      if [ -n "$c" ] && [ -x "$c" ]; then p=$c; break; fi
    done
    [ -n "$p" ] && "$p" WORDS >"$d" 2>/dev/null ) &
fi
`

// doctorPrint waits for the doctor and prints what it said.
const doctorPrint = `wait
if [ -n "$d" ]; then echo "` + doctorBegin + `"; cat "$d"; echo; echo "` + doctorEnd + `"; rm -f "$d"; fi
`

// selfhostScript asks the integration for its status and, at the same
// time, its doctor (when it answers services.doctor), and prints the
// device's https sites.
func selfhostScript(a bridgeAnswer, d declared) string {
	status := declaredScript(d)
	words := a.Caps[servicesDoctor]
	if len(words) == 0 || status == "" {
		return status
	}
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	return strings.NewReplacer("CMD", a.Command, "WORDS", strings.Join(quoted, " ")).Replace(doctorScript) + status + doctorPrint
}

// selfhostStatus is the report for machine m: the first integration in the
// components (dir) answering services.status, asked there. One turned off
// here (lmice integrations) is not asked here.
func selfhostStatus(m Machine, this, dir string, disabled []string, domain string) (SelfhostReport, error) {
	empty := func(status, detail string) SelfhostReport {
		return SelfhostReport{Schema: selfhostSchema, Device: m.ID, Status: status, Detail: detail, Services: []serviceRow{}, Checks: []DoctorCheck{}}
	}
	a, ok := bridgeFor(dir, servicesStatus, nil)
	if !ok {
		return empty("absent", "no integration here answers services.status (lmice integrations lists them)"), nil
	}
	name := cmp.Or(a.Name, a.File)
	if m.ID == this && (slices.Contains(disabled, a.ID) || slices.Contains(disabled, a.File)) {
		return empty("disabled", fmt.Sprintf("the %s integration is turned off; run `lmice integrations enable %s`", name, a.ID)), nil
	}
	d := declared{Runs: []bridgeAnswer{a}, HTTPSHost: m.ID + "." + domain}
	script := selfhostScript(a, d)
	if script == "" {
		return empty("absent", fmt.Sprintf("%s's command is not a plain name, so lmice does not run it", name)), nil
	}
	output, err := selfhostRun(m, this, script)
	if err != nil {
		return empty("unreachable", err.Error()), nil
	}
	read := parseDeclared(output, d)
	rows, answered := read.rows[a.File]
	if !answered {
		if strings.Contains(output, "status=none|"+a.File) {
			return empty("absent", name+" is not installed on this device; it is optional"), nil
		}
		return SelfhostReport{}, fmt.Errorf("%s's status failed on %s: %s", name, m.ID, cmp.Or(strings.Join(read.notes, "; "), "it printed no report"))
	}
	checks := doctorChecks(output)
	// Who can sign up or look in, per app of a kind lmice knows
	// (a component file's [[signups]], selfhostsignup.go): asked once the
	// rows say which apps run.
	apps := signupApps(dir)
	if script := signupScript(apps, rows); script != "" {
		if answer, err := selfhostRun(m, this, script); err == nil {
			checks = append(checks, signupChecks(apps, rows, answer)...)
		}
	}
	return summariseSelfhost(m.ID, rows, checks), nil
}

// doctorChecks reads the doctor's JSON; a doctor that printed none (or
// something else) has no checks. It exits non-zero on errors but still
// prints its checks.
func doctorChecks(output string) []DoctorCheck {
	var block []string
	in := false
	for _, line := range rustLines(output) {
		switch {
		case line == doctorBegin:
			in, block = true, nil
		case line == doctorEnd && in:
			var checks []DoctorCheck
			if json.Unmarshal([]byte(strings.Join(block, "\n")), &checks) == nil {
				return checks
			}
			return []DoctorCheck{}
		case in:
			block = append(block, line)
		}
	}
	return []DoctorCheck{}
}

// summariseSelfhost counts the services and checks: a service that is not
// online and not optional, a warning or an error needs attention.
func summariseSelfhost(device string, services []serviceRow, checks []DoctorCheck) SelfhostReport {
	if services == nil {
		services = []serviceRow{}
	}
	if checks == nil {
		checks = []DoctorCheck{}
	}
	c := SelfhostCounts{Services: len(services)}
	for i := range services {
		if services[i].Ports == nil {
			services[i].Ports = []string{}
		}
		switch {
		case services[i].State == "online":
			c.Online++
		case services[i].Optional:
			c.OptionalNotOnline++
		default:
			c.NotOnline++
		}
	}
	for _, check := range checks {
		switch check.Severity {
		case "warn":
			c.Warnings++
		case "error":
			c.Errors++
		}
	}
	status := "ok"
	if c.NotOnline > 0 || c.Warnings > 0 || c.Errors > 0 {
		status = "attention"
	}
	return SelfhostReport{
		Schema: selfhostSchema, Device: device, Status: status,
		Detail:   fmt.Sprintf("%d of %d services online, %d warning(s), %d error(s)", c.Online, c.Services, c.Warnings, c.Errors),
		Counts:   c,
		Services: services,
		Checks:   checks,
	}
}

// textSelfhost is the report as text.
func textSelfhost(r SelfhostReport) string {
	lines := []string{fmt.Sprintf("Self-hosting on %s: %s (%s)", r.Device, r.Status, r.Detail)}
	if len(r.Services) == 0 {
		if r.Status == "absent" {
			lines = append(lines, "Try a server: lmice selfhost --device DEVICE")
		}
		return strings.Join(lines, "\n")
	}
	lines = append(lines, "")
	for _, s := range r.Services {
		line := fmt.Sprintf("  %-8s %-26s %-13s %s", s.State, s.ID, s.Kind, strings.Join(s.Ports, ", "))
		if s.URL != "" {
			line += "  " + s.URL
		}
		if s.Optional && s.State != "online" {
			line += "  (optional)"
		}
		lines = append(lines, line)
	}
	var notable []string
	for _, c := range r.Checks {
		// Who can sign up is always said, ok or not (selfhostsignup.go).
		if c.Severity == "warn" || c.Severity == "error" || strings.HasPrefix(c.Check, "signups ") {
			notable = append(notable, fmt.Sprintf("  %-5s %s: %s", c.Severity, c.Check, c.Message))
		}
	}
	if len(notable) > 0 {
		lines = append(append(lines, ""), notable...)
	}
	lines = append(lines, "", "The services integration owns these services; manage them with its own command on the device (lmice integrations names it).")
	return strings.Join(lines, "\n")
}
