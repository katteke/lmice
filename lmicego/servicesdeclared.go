package main

// lmice services --fleet's second finding: a service a device declares that
// has stopped, or a URL it declares that does not answer (without it
// Attention had not warned when a server's service, a password server,
// stopped). What should run is what the device's own
// settings declare, never a list kept in lmice:
//
//   - the services of each integration the device's fleet file entry says
//     it runs (runs = ["ID"]: components/ID.toml answering services.status,
//     ADR 0114): the integration's own read-only status, each service's
//     state and its `optional` (a service that may be off);
//   - the fleet file's `services`: the user units a rebuild turns on;
//   - the fleet file's `checks`: URLs that must answer on the device, asked
//     there with curl as a rebuild asks them, all at once, five seconds each.
//
// Whether a service that does not run is off on purpose is read from the
// platform's own record: a unit disabled or masked at boot (systemctl
// disable, mask) is off on purpose, with the tweak that says why when one
// names it; what the integration calls optional may be off. A unit enabled
// at boot, a compose service it does not call optional, and a check should
// run.
// A unit started by another one (static, indirect) is not judged, and a
// one-shot unit that ran and finished has not stopped. Only for what has
// stopped does a second, small read-only script ask when and how it stopped
// (docker inspect, systemctl show).
//
// Each finding is critical (downtime: Attention pushes it), with what
// stopped, since when if known, and the line that starts it.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
)

// fromFleetFile is DeclaredService.From for the fleet file's own services.
const fromFleetFile = "fleet-file"

// declared is what the fleet file declares for one device (and
// attention.toml for a server: its public_ports only).
type declared struct {
	// Runs: the integrations whose services it runs (the fleet file's runs),
	// each answering services.status; Unknown: the ids in runs no
	// component file answers services.status for.
	Runs     []bridgeAnswer
	Unknown  []string
	Services []string
	Checks   []string
	// PublicPorts: the ports meant to be open to anyone (openFinding).
	PublicPorts []string
	// HTTPSHost: the device's name under the fleet's private domain
	// (DEVICE.fleet.internal), where its lmice https sites listen
	// (siteAddresses).
	HTTPSHost string
}

// DeclaredService is one service a device declares and how it stands.
type DeclaredService struct {
	Device string `json:"device"`
	// ID: the integration's id for it, or the unit for the fleet file's
	// services.
	ID   string `json:"id"`
	Name string `json:"name"`
	// From: the integration's component id (its file's name), or fleet-file
	// (the fleet file's services); FromName: the integration's display name.
	From     string `json:"from"`
	FromName string `json:"from_name,omitempty"`
	// Kind: the integration's (compose, systemd, user-systemd, port,
	// manual), or user for the fleet file's services.
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	// Verdict: runs, stopped, off (on purpose), optional (the integration
	// says it may be off), finished (a one-shot unit that ran) or unjudged.
	Verdict string `json:"verdict"`
	// Why: the record a verdict other than runs comes from.
	Why string `json:"why,omitempty"`
	// Since: when it stopped (YYYY-MM-DD HH:MM on the device), when known.
	Since string `json:"since,omitempty"`
	// How: how it stopped (exited with code 137, failed), when read.
	How string `json:"how,omitempty"`
	// Names: its containers or its unit, as lmice services names them.
	Names []string `json:"names,omitempty"`
	// On: what it runs as (container, system, user or listener).
	On       string `json:"on"`
	controls []string
	ports    []string
	// via is the integration that runs it (its command and words).
	via bridgeAnswer
}

// DeclaredCheck is one of the fleet file's checks, asked on its device.
type DeclaredCheck struct {
	Device string `json:"device"`
	URL    string `json:"url"`
	// Code: the HTTP status, 000 when nothing answered within five seconds,
	// empty when it was not asked (Why says why).
	Code     string `json:"code"`
	Answered bool   `json:"answered"`
	// Service: the integration's service that listens on its port.
	Service string `json:"service,omitempty"`
	Why     string `json:"why,omitempty"`
}

// serviceRow is one row of an integration's services.status JSON (the
// capability's contract; other fields are left alone).
type serviceRow struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	State    string   `json:"state"`
	Detail   string   `json:"detail"`
	URL      string   `json:"url"`
	Ports    []string `json:"ports"`
	Controls []string `json:"controls"`
	Optional bool     `json:"optional"`
}

// checkTimeout is how long one check may take on the device; a rebuild
// waits 20 s once, Attention asks every 30 minutes.
const checkTimeout = 5

// declaredDevices are the fleet file's devices, as `lmice fleet file`
// reads them (fleetfile.go); a variable the tests replace.
var declaredDevices = func() ([]fleetfile.Device, error) {
	l, err := loadFleetFile()
	return l.File.Device, err
}

// declaredServers are attention.toml's servers, as lmice fleet list reads
// them; a variable the tests replace.
var declaredServers = func() ([]fleetfile.Server, error) {
	return fleetfile.Servers(fleetHome())
}

// fleetDeclarations is each device's declarations in the fleet file and
// each server's public_ports in attention.toml (an unreadable
// attention.toml declares nothing, as in lmice fleet list); nothing where
// lmice is its Go part alone (no fleet file there).
func fleetDeclarations() (map[string]declared, error) {
	out := map[string]declared{}
	if platform.GoOnly() {
		return out, nil
	}
	servers, _ := declaredServers()
	for _, s := range servers {
		out[s.Name] = declared{PublicPorts: s.PublicPorts}
	}
	devices, err := declaredDevices()
	if err != nil {
		return out, err
	}
	home, _ := os.UserHomeDir()
	disabled := disabledIntegrations(home)
	domain := fleetHTTPSDomain()
	for _, d := range devices {
		decl := declared{Services: d.Services, Checks: d.Checks, PublicPorts: d.PublicPorts, HTTPSHost: d.Name + "." + domain}
		for _, id := range d.Runs {
			a, ok := componentNamed(componentsDir(), id)
			switch {
			case slices.Contains(disabled, id) || ok && slices.Contains(disabled, a.ID):
				// Turned off here (lmice integrations): not asked.
			case ok && len(a.Caps[servicesStatus]) > 0:
				decl.Runs = append(decl.Runs, a)
			default:
				decl.Unknown = append(decl.Unknown, id)
			}
		}
		out[d.Name] = decl
	}
	return out, nil
}

// The services.* capabilities an integration that runs services answers
// (components/*.toml [bridge.capabilities]); the service name `all` means
// every one of its services.
const (
	servicesStatus  = "services.status"
	servicesStart   = "services.start"
	servicesStop    = "services.stop"
	servicesRestart = "services.restart"
	servicesLogs    = "services.logs"
	servicesPlan    = "services.plan"
)

// validCheck is a check lmice puts in a script: http(s), no quotes, spaces
// or shell characters (the fleet file refuses others too).
func validCheck(check string) bool {
	if !strings.HasPrefix(check, "http://") && !strings.HasPrefix(check, "https://") || len(check) > 512 {
		return false
	}
	return !strings.ContainsAny(check, "'\"` $\\;|&<>()\n\r\t")
}

// bridgeFind sets p to an integration's command CMD found on PATH, in
// /usr/local/bin or in ~/.local/bin; empty when none is there.
const bridgeFind = `p=
for c in "$(command -v CMD 2>/dev/null)" /usr/local/bin/CMD "$HOME/.local/bin/CMD"; do
  if [ -n "$c" ] && [ -x "$c" ]; then p=$c; break; fi
done
`

// statusScript asks one integration (ID, its command CMD) for its
// services' status with its services.status WORDS, the command found on
// PATH, in /usr/local/bin or in ~/.local/bin: its JSON between
// status=begin|ID and status=end|ID, else status=none|ID (not found) or
// status=error|ID MESSAGE.
const statusScript = bridgeFind + `if [ -z "$p" ]; then echo "status=none|ID"
elif out=$("$p" WORDS 2>/dev/null); then printf 'status=begin|ID\n%s\nstatus=end|ID\n' "$out"
else echo "status=error|ID $("$p" WORDS 2>&1 >/dev/null | head -n 1)"; fi
`

// statusFor is statusScript for one integration; empty when its id or
// command is not a plain name.
func statusFor(a bridgeAnswer) string {
	if !cli.PlainName(a.File) || !cli.PlainName(a.Command) {
		return ""
	}
	var words []string
	for _, w := range a.Caps[servicesStatus] {
		words = append(words, shellQuote(w))
	}
	return strings.NewReplacer("CMD", a.Command, "ID", a.File, "WORDS", strings.Join(words, " ")).Replace(statusScript)
}

// askLine is how a person asks an integration: its command and the words.
func askLine(a bridgeAnswer, capability string) string {
	return strings.TrimSpace(a.Command + " " + strings.Join(a.Caps[capability], " "))
}

// checksScript asks every check at once; {tailnet} is the device's
// tailnet address, as in a rebuild. CHECKS is the quoted URLs.
const checksScript = `if command -v curl >/dev/null 2>&1; then
  tn=$(ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
  for u in CHECKS; do
    case "$u" in
      *'{tailnet}'*) if [ -z "$tn" ]; then echo "check=$u|"; continue; fi
        v=$(printf '%s' "$u" | sed "s#{tailnet}#$tn#g") ;;
      *) v=$u ;;
    esac
    ( c=$(curl -sk -o /dev/null -w '%{http_code}' --max-time TIMEOUT "$v" 2>/dev/null); echo "check=$u|${c:-000}" ) &
  done
  wait
else echo "checks=curl is not installed"; fi
`

// declaredScript reads a device's declarations there: the status of each
// integration it runs and the checks; empty when it declares neither.
func declaredScript(d declared) string {
	var checks []string
	for _, c := range d.Checks {
		if validCheck(c) {
			checks = append(checks, shellQuote(c))
		}
	}
	var status string
	for _, a := range d.Runs {
		status += statusFor(a)
	}
	if status == "" && len(checks) == 0 {
		return ""
	}
	if status != "" {
		// The device's lmice https sites, so a service's address is the
		// one it is served at (siteAddresses).
		status += sitesScript
	}
	script := `export LC_ALL=C XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"` + "\n" + status
	if len(checks) > 0 {
		script += strings.NewReplacer("CHECKS", strings.Join(checks, " "), "TIMEOUT", fmt.Sprint(checkTimeout)).Replace(checksScript)
	}
	return script
}

// declaredRead is what the declared script printed.
type declaredRead struct {
	// rows: each integration's services, by its id.
	rows map[string][]serviceRow
	// notes say why an integration's services were not read.
	notes      []string
	checks     map[string]string
	checksNote string
}

// parseDeclared reads the declared script's output for the integrations
// d runs; a service served by one of the device's lmice https sites gets
// that site's address (siteAddresses).
func parseDeclared(output string, d declared) declaredRead {
	r := declaredRead{rows: map[string][]serviceRow{}, checks: map[string]string{}}
	byID := map[string]bridgeAnswer{}
	for _, a := range d.Runs {
		byID[a.File] = a
	}
	var block, sites []string
	in, inSites := "", false
	for _, line := range rustLines(output) {
		switch {
		case line == sitesBegin && in == "":
			inSites, sites = true, nil
			continue
		case line == sitesEnd && inSites:
			inSites = false
			continue
		case inSites:
			sites = append(sites, line)
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		id, message, _ := strings.Cut(value, " ")
		word, id, _ := strings.Cut(id, "|")
		a, known := byID[id]
		switch {
		case key == "status" && known && word == "begin":
			in, block = id, nil
		case key == "status" && known && word == "end" && in == id:
			in = ""
			var rows []serviceRow
			if err := json.Unmarshal([]byte(strings.Join(block, "\n")), &rows); err != nil {
				r.notes = append(r.notes, askLine(a, servicesStatus)+" printed something else than its JSON: "+err.Error())
				continue
			}
			r.rows[id] = rows
		case in != "":
			block = append(block, line)
		case key == "status" && known && word == "none":
			r.notes = append(r.notes, fmt.Sprintf("the fleet file says it runs %s's services, but no %s was found there", cmp.Or(a.Name, id), a.Command))
		case key == "status" && known && word == "error":
			r.notes = append(r.notes, askLine(a, servicesStatus)+" failed: "+cmp.Or(strings.TrimSpace(message), "no message"))
		case strings.HasPrefix(line, "checks="):
			r.checksNote = strings.TrimPrefix(line, "checks=")
		case strings.HasPrefix(line, "check="):
			value := strings.TrimPrefix(line, "check=")
			if i := strings.LastIndex(value, "|"); i > 0 {
				r.checks[value[:i]] = value[i+1:]
			}
		}
	}
	if in != "" {
		r.notes = append(r.notes, askLine(byID[in], servicesStatus)+" was cut short")
	}
	if d.HTTPSHost != "" {
		served := httpsSites(strings.Join(sites, "\n"))
		for id := range r.rows {
			siteAddresses(r.rows[id], d.HTTPSHost, served)
		}
	}
	return r
}

// answeredCode: any HTTP answer below 500 means something answers, as a
// rebuild's checks count it.
func answeredCode(code string) bool {
	return len(code) == 3 && strings.ContainsRune("234", rune(code[0]))
}

// runningContainer: the status's word for a container that runs (its
// health when it has one).
func runningContainer(state string) bool {
	return slices.Contains([]string{"running", "healthy", "unhealthy", "starting"}, state)
}

// containerStates are the containers in a compose service's detail
// ("selfhost-forgejo: healthy, other: missing"), in its order.
func containerStates(detail string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(detail, ", ") {
		name, state, ok := strings.Cut(part, ": ")
		if ok && validServiceName(name) {
			out = append(out, [2]string{name, state})
		}
	}
	return out
}

// systemdDetail is a systemd service's detail ("inactive, disabled"): what
// systemctl is-active and is-enabled said.
func systemdDetail(detail string) (active, enabled string) {
	active, enabled, _ = strings.Cut(detail, ", ")
	return active, enabled
}

// bootVerdict is a unit that does not run, judged by whether it is set to
// start at boot (systemctl is-enabled).
func bootVerdict(active, enabled string) (string, string) {
	switch enabled {
	case "disabled":
		return "off", "disabled at boot (systemctl disable)"
	case "masked", "masked-runtime":
		return "off", "masked (systemctl mask)"
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias":
		return "stopped", ""
	}
	return "unjudged", fmt.Sprintf("%s and %s: started by another unit, or not set to start at boot, so not judged", cmp.Or(active, "?"), cmp.Or(enabled, "no boot setting"))
}

// rowVerdict judges one of an integration's services (name: its display
// name) from its own row.
func rowVerdict(row serviceRow, name string) (string, string) {
	switch {
	case row.State == "online":
		return "runs", ""
	case row.Optional:
		return "optional", name + " calls it optional: it may be off"
	case !slices.Contains([]string{"offline", "partial", "missing"}, row.State):
		return "unjudged", name + " says " + cmp.Or(row.State, "nothing") + ": " + row.Detail
	}
	switch row.Kind {
	case "systemd", "user-systemd":
		if row.State == "missing" {
			return "stopped", ""
		}
		active, enabled := systemdDetail(row.Detail)
		return bootVerdict(active, enabled)
	case "compose", "port", "manual":
		return "stopped", ""
	}
	return "unjudged", name + "'s kind " + row.Kind + " is not judged"
}

// unitNamed is the unit lmice services lists for a service's id (ID.service
// or ID.timer of the kind), the only one; nothing when it lists neither.
func unitNamed(id, kind string, services []Service) []string {
	var found []string
	for _, s := range services {
		if s.Kind == kind && (s.Name == id+".service" || s.Name == id+".timer") {
			found = append(found, s.Name)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return found
}

// offRecord is where a unit's being off is written down beyond systemd:
// the tweak that names it, and the fleet file still turning it on.
func offRecord(unit string, tweaks []Tweak, inFleetFile bool) string {
	var said []string
	for _, t := range tweaks {
		named := slices.Contains(t.Units, unit) || slices.Contains(t.Units, strings.TrimSuffix(unit, ".service"))
		for _, p := range t.Paths {
			named = named || strings.HasSuffix(p, "/"+unit)
		}
		if named {
			said = append(said, fmt.Sprintf("tweak %s: %s", t.Name, cmp.Or(t.Why, t.What)))
		}
	}
	if len(said) == 0 && unit != "" {
		said = append(said, "no tweak records why")
	}
	if inFleetFile {
		said = append(said, "the fleet file's services still turn it on at a rebuild (lmice fleet diff lists it as missing)")
	}
	return strings.Join(said, "; ")
}

// judgeDeclared is what a device declares and how it stands now: the
// services of the integrations it runs, the fleet file's services none of
// them runs, and the checks. services is what lmice services read there
// (unit names and states), tweaks the device's tweaks.
func judgeDeclared(device string, d declared, read declaredRead, services []Service, tweaks []Tweak) ([]DeclaredService, []DeclaredCheck) {
	out := []DeclaredService{}
	inFleet := func(unit string) bool {
		for _, name := range d.Services {
			if name+".service" == unit {
				return true
			}
		}
		return false
	}
	covered := map[string]bool{}
	for _, a := range d.Runs {
		name := cmp.Or(a.Name, a.File)
		for _, row := range read.rows[a.File] {
			if row.ID == "" {
				continue
			}
			s := DeclaredService{Device: device, ID: row.ID, Name: cmp.Or(row.Name, row.ID), From: a.File, FromName: name, Kind: row.Kind, State: row.State, Detail: row.Detail, controls: row.Controls, ports: row.Ports, via: a}
			switch row.Kind {
			case "compose":
				s.On = "container"
				for _, c := range containerStates(row.Detail) {
					s.Names = append(s.Names, c[0])
				}
			case "systemd":
				s.On, s.Names = "system", unitNamed(row.ID, "system", services)
			case "user-systemd":
				s.On, s.Names = "user", unitNamed(row.ID, "user", services)
			default:
				s.On = "listener"
			}
			s.Verdict, s.Why = rowVerdict(row, name)
			unit := ""
			if s.On == "system" || s.On == "user" {
				unit = row.ID + ".service"
				if len(s.Names) == 1 {
					unit = s.Names[0]
				}
				covered[unit] = true
			}
			if s.Verdict == "off" {
				s.Why += "; " + offRecord(unit, tweaks, inFleet(unit))
			}
			out = append(out, s)
		}
	}
	for _, name := range d.Services {
		unit := name + ".service"
		if !validServiceName(name) || covered[unit] {
			continue
		}
		s := DeclaredService{Device: device, ID: unit, Name: name, From: fromFleetFile, Kind: "user", On: "user", Names: []string{unit}, State: "unknown"}
		var listed *Service
		for i := range services {
			if services[i].Kind == "user" && services[i].Name == unit {
				listed = &services[i]
			}
		}
		switch {
		case listed == nil:
			s.Verdict, s.Why = "unjudged", "lmice services does not list it there (no unit file of its own in ~/.config/systemd/user)"
		case listed.State == "active" || listed.State == "running":
			s.State, s.Detail, s.Verdict = listed.State, listed.Detail, "runs"
		case listed.State == "failed":
			s.State, s.Detail, s.Verdict = listed.State, listed.Detail, "stopped"
		default:
			s.State, s.Detail = listed.State, listed.Detail
			s.Verdict, s.Why = bootVerdict(listed.State, listed.Detail)
			if s.Verdict == "off" {
				s.Why += "; " + offRecord(unit, tweaks, true)
			}
		}
		out = append(out, s)
	}
	checks := []DeclaredCheck{}
	for _, check := range d.Checks {
		c := DeclaredCheck{Device: device, URL: check, Service: serviceOnPort(check, out)}
		code, asked := read.checks[check]
		switch {
		case !validCheck(check):
			c.Why = "not a URL lmice asks (http or https, no quotes, spaces or shell characters)"
		case read.checksNote != "":
			c.Why = read.checksNote
		case !asked:
			c.Why = "no answer from the check script"
		case code == "":
			c.Why = "the device has no tailnet address for {tailnet}"
		default:
			c.Code, c.Answered = code, answeredCode(code)
		}
		checks = append(checks, c)
	}
	return out, checks
}

// serviceOnPort is the integration's service whose ports name the check's
// port, when exactly one does.
func serviceOnPort(check string, services []DeclaredService) string {
	u, err := url.Parse(strings.ReplaceAll(check, "{tailnet}", "tailnet"))
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	var found []string
	for _, s := range services {
		for _, p := range s.ports {
			if number, _, _ := strings.Cut(p, "/"); number == port && !slices.Contains(found, s.ID) {
				found = append(found, s.ID)
			}
		}
	}
	if len(found) != 1 {
		return ""
	}
	return found[0]
}

// stoppedNames are what has stopped of a stopped service: its containers
// that do not run, or its unit.
func stoppedNames(s DeclaredService) []string {
	if s.On != "container" {
		return s.Names
	}
	var out []string
	for _, c := range containerStates(s.Detail) {
		if !runningContainer(c[1]) {
			out = append(out, c[0])
		}
	}
	return out
}

// stopScript asks, for each stopped container and unit, how and when it
// stopped; read-only, only names lmice would put in a command, quoted.
func stopScript(stopped []DeclaredService) string {
	var b strings.Builder
	b.WriteString(`export LC_ALL=C XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d=docker; $d ps >/dev/null 2>&1 || { sudo -n docker ps >/dev/null 2>&1 && d="sudo -n docker"; } || d=
`)
	props := "-p ActiveState -p Result -p Type -p RemainAfterExit -p InactiveEnterTimestamp -p ExecMainStatus"
	for _, s := range stopped {
		for _, name := range stoppedNames(s) {
			if !validServiceName(name) {
				continue
			}
			q := shellQuote(name)
			switch s.On {
			case "container":
				fmt.Fprintf(&b, "if [ -z \"$d\" ]; then echo \"stop=container|%[1]s|?||\"; elif s=$($d inspect -f '{{.State.Status}}|{{.State.ExitCode}}|{{.State.FinishedAt}}' %[2]s 2>/dev/null); then echo \"stop=container|%[1]s|$s\"; else echo \"stop=container|%[1]s|gone||\"; fi\n", name, q)
			case "system":
				fmt.Fprintf(&b, "echo \"unit=system|%s\"; systemctl show %s %s 2>/dev/null | sed 's/^/u=/'\n", name, props, q)
			case "user":
				fmt.Fprintf(&b, "echo \"unit=user|%s\"; systemctl --user show %s %s 2>/dev/null | sed 's/^/u=/'\n", name, props, q)
			}
		}
	}
	return b.String()
}

// stopFact is how one container or unit stopped.
type stopFact struct {
	state, code, when string
	unit              map[string]string
}

// parseStops reads stop=container|NAME|STATE|CODE|WHEN lines, and
// unit=KIND|NAME followed by its u=KEY=VALUE lines; keyed KIND|NAME.
func parseStops(output string) map[string]stopFact {
	out := map[string]stopFact{}
	current := ""
	for _, line := range rustLines(output) {
		switch {
		case strings.HasPrefix(line, "stop="):
			f := strings.Split(strings.TrimPrefix(line, "stop="), "|")
			if len(f) == 5 {
				out[f[0]+"|"+f[1]] = stopFact{state: f[2], code: f[3], when: f[4]}
			}
			current = ""
		case strings.HasPrefix(line, "unit="):
			current = strings.TrimPrefix(line, "unit=")
			out[current] = stopFact{unit: map[string]string{}}
		case strings.HasPrefix(line, "u=") && current != "":
			if key, value, ok := strings.Cut(strings.TrimPrefix(line, "u="), "="); ok {
				out[current].unit[key] = value
			}
		}
	}
	return out
}

// applyStops adds how and since when each stopped service stopped, and
// lets go of a one-shot unit that ran and finished.
func applyStops(s *DeclaredService, facts map[string]stopFact) {
	var how []string
	since := ""
	earlier := func(when string) {
		if when != "" && (since == "" || when < since) {
			since = when
		}
	}
	for _, name := range stoppedNames(*s) {
		f, ok := facts[s.On+"|"+name]
		if !ok {
			continue
		}
		if f.unit == nil {
			switch f.state {
			case "?":
			case "gone":
				how = append(how, name+" is gone (no such container)")
			default:
				words := name + " " + f.state
				if f.state == "exited" || f.state == "dead" {
					words += " with code " + cmp.Or(f.code, "?")
				}
				how = append(how, words)
				earlier(startTime(f.when))
			}
			continue
		}
		u := f.unit
		if u["ActiveState"] == "" {
			continue
		}
		if u["Type"] == "oneshot" && u["RemainAfterExit"] == "no" && u["ActiveState"] == "inactive" && u["Result"] == "success" {
			s.Verdict, s.Why = "finished", "a one-shot unit (Type=oneshot) that ran and finished"
			return
		}
		words := name + " " + u["ActiveState"]
		if u["Result"] != "" && u["Result"] != "success" {
			words += " (" + u["Result"]
			if u["ExecMainStatus"] != "" && u["ExecMainStatus"] != "0" {
				words += ", exit status " + u["ExecMainStatus"]
			}
			words += ")"
		}
		when := startTime(u["InactiveEnterTimestamp"])
		if when == "" {
			words += ", not run since its service manager started"
		}
		how = append(how, words)
		earlier(when)
	}
	s.How, s.Since = strings.Join(how, "; "), since
}

// stopsRun reads how the stopped services stopped, one script per device,
// all at once; a variable the tests replace.
var stopsRun = func(m Machine, this, script string) (string, error) {
	return runProbe(m, this, script, 60*time.Second)
}

func addStops(services []DeclaredService, machines []Machine, this string) {
	byDevice := map[string][]int{}
	for i, s := range services {
		if s.Verdict == "stopped" && len(stoppedNames(s)) > 0 {
			byDevice[s.Device] = append(byDevice[s.Device], i)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range machines {
		indexes := byDevice[m.ID]
		if len(indexes) == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var stopped []DeclaredService
			for _, i := range indexes {
				stopped = append(stopped, services[i])
			}
			output, err := stopsRun(m, this, stopScript(stopped))
			if err != nil && output == "" {
				return
			}
			facts := parseStops(output)
			mu.Lock()
			defer mu.Unlock()
			for _, i := range indexes {
				applyStops(&services[i], facts)
			}
		}()
	}
	wg.Wait()
}

// declaredFindings: each stopped service, and each check that does not
// answer whose service has not stopped (a stopped one says it in its own).
func declaredFindings(services []DeclaredService, checks []DeclaredCheck) []ServiceFinding {
	out := []ServiceFinding{}
	failing := map[string][]DeclaredCheck{}
	for _, c := range checks {
		if c.Code != "" && !c.Answered {
			failing[c.Device+"|"+c.Service] = append(failing[c.Device+"|"+c.Service], c)
		}
	}
	said := map[string]bool{}
	for _, s := range services {
		if s.Verdict != "stopped" {
			continue
		}
		f := stoppedFinding(s)
		if s.From != fromFleetFile {
			for _, c := range failing[s.Device+"|"+s.ID] {
				f.Detail = strings.TrimSuffix(f.Detail, ".") + "; its check " + c.URL + " " + checkWords(c) + "."
				said[c.Device+"|"+c.URL] = true
			}
		}
		out = append(out, f)
	}
	for _, c := range checks {
		if c.Code == "" || c.Answered || said[c.Device+"|"+c.URL] {
			continue
		}
		out = append(out, checkFinding(c, services))
	}
	return out
}

func checkWords(c DeclaredCheck) string {
	if c.Code == "000" {
		return fmt.Sprintf("does not answer (no HTTP answer within %d s)", checkTimeout)
	}
	return "answers HTTP " + c.Code
}

func stoppedFinding(s DeclaredService) ServiceFinding {
	f := ServiceFinding{Rule: "stopped", Key: s.Device + "/" + s.ID, Severity: "critical", Device: s.Device}
	f.Title = fmt.Sprintf("%s: %s has stopped", s.Device, s.Name)
	var what string
	switch s.From {
	case fromFleetFile:
		what = fmt.Sprintf("the fleet file's services turn %s on and it is enabled at boot", s.ID)
		if s.State == "failed" {
			what = fmt.Sprintf("the fleet file's services turn %s on", s.ID)
		}
	default:
		what = fmt.Sprintf("%s runs %s and does not call it optional", s.FromName, s.ID)
		if s.On == "system" || s.On == "user" {
			what += ", and its unit is enabled at boot"
			if s.State == "missing" {
				what = fmt.Sprintf("%s runs %s and does not call it optional, but its unit is not installed", s.FromName, s.ID)
			}
		}
	}
	state := cmp.Or(s.How, s.Detail)
	if state == "" {
		state = s.State
	}
	since := "since when is not known"
	if s.Since != "" {
		since = "since " + s.Since
	}
	f.Detail = fmt.Sprintf("%s: %s, %s.", what, state, since)
	f.Instances = []ServiceInstance{{Device: s.Device, Kind: s.On, Names: stoppedNames(s), Detail: s.Detail}}
	if f.Instances[0].Names == nil {
		f.Instances[0].Names = []string{}
	}
	names := stoppedNames(s)
	logs := ""
	if len(names) > 0 {
		logs = fmt.Sprintf("lmice services logs %s -d %s says why it stopped", names[0], s.Device)
	}
	start := ""
	integration := s.From != fromFleetFile
	switch {
	case integration && slices.Contains(s.controls, "start") && integrationLine(s, servicesStart) != "":
		start = integrationLine(s, servicesStart) + " starts it"
	case integration && slices.Contains(s.controls, "restart") && integrationLine(s, servicesRestart) != "":
		start = integrationLine(s, servicesRestart) + " starts it"
	case len(names) == 1:
		start = fmt.Sprintf("lmice services restart %s -d %s starts it", names[0], s.Device)
	default:
		start = fmt.Sprintf("lmice selfhost -d %s lists it; start it with %s there", s.Device, s.FromName)
	}
	if logs == "" && integration && integrationLine(s, servicesLogs) != "" {
		logs = integrationLine(s, servicesLogs) + " says why it stopped"
	}
	purpose := "if it is off on purpose, disable it at boot (systemctl disable) and record why: lmice tweaks note NAME -d " + s.Device + " --what TEXT --why TEXT"
	if integration && s.On == "container" || s.On == "listener" {
		purpose = "if it is off on purpose, mark it optional in " + s.FromName + "'s own settings and record why: lmice tweaks note NAME -d " + s.Device + " --what TEXT --why TEXT"
	}
	if s.From == fromFleetFile {
		purpose = "if it is off on purpose, disable it there (systemctl --user disable " + s.ID + ") and take it out of the fleet file's services"
	}
	f.Fix = strings.Join(nonEmpty(start, logs, purpose), "; ")
	// The GUI's button: lmice services restart, for one container that is
	// still there or one unit.
	if len(names) == 1 && !strings.Contains(s.How, " is gone") && s.State != "missing" {
		f.Action = &FindingAction{Kind: "service-restart", ID: names[0], Device: s.Device, Label: "Start it"}
	}
	return f
}

func checkFinding(c DeclaredCheck, services []DeclaredService) ServiceFinding {
	f := ServiceFinding{Rule: "not-answering", Key: c.Device + "/" + c.URL, Severity: "critical", Device: c.Device}
	var service *DeclaredService
	for i := range services {
		if c.Service != "" && services[i].Device == c.Device && services[i].ID == c.Service {
			service = &services[i]
		}
	}
	f.Title = fmt.Sprintf("%s: %s %s", c.Device, c.URL, checkWords(c))
	f.Detail = fmt.Sprintf("A check in the fleet file: it must answer on %s.", c.Device)
	if service == nil {
		f.Fix = fmt.Sprintf("lmice ports -d %s shows what listens there; lmice services -d %s lists what runs", c.Device, c.Device)
		f.Instances = []ServiceInstance{}
		return f
	}
	f.Title = fmt.Sprintf("%s: %s %s", c.Device, service.Name, strings.Replace(checkWords(c), "does not answer", "does not answer at "+c.URL, 1))
	if c.Code != "000" {
		f.Title = fmt.Sprintf("%s: %s answers HTTP %s at %s", c.Device, service.Name, c.Code, c.URL)
	}
	f.Detail = fmt.Sprintf("A check in the fleet file: it must answer on %s. %s's %s is %s (%s).", c.Device, service.FromName, service.ID, cmp.Or(service.State, "?"), service.Detail)
	f.Instances = []ServiceInstance{{Device: c.Device, Kind: service.On, Names: append([]string{}, service.Names...), Detail: service.Detail}}
	list := fmt.Sprintf("lmice services -d %s lists it", c.Device)
	logs := list
	if line := integrationLine(*service, servicesLogs); line != "" {
		logs = line + " says why"
	}
	if len(service.Names) > 0 {
		logs = fmt.Sprintf("lmice services logs %s -d %s says why", service.Names[0], c.Device)
	}
	restart := list
	if line := integrationLine(*service, servicesRestart); line != "" && slices.Contains(service.controls, "restart") {
		restart = line + " restarts it"
	}
	if restart == logs {
		f.Fix = logs
	} else {
		f.Fix = logs + "; " + restart
	}
	return f
}

// integrationLine is `lmice fleet exec DEVICE -- COMMAND WORDS ID`: one of
// the integration's services.* capabilities for the service; empty when
// the integration has no words for it.
func integrationLine(s DeclaredService, capability string) string {
	if s.From == fromFleetFile || len(s.via.Caps[capability]) == 0 {
		return ""
	}
	return fmt.Sprintf("lmice fleet exec %s -- %s %s", s.Device, askLine(s.via, capability), s.ID)
}

// integrationRun is a shell function, bridge, that runs one of an
// integration's verbs for one of its services on the device, the command
// found as statusScript finds it: the line integrationLine prints, run
// there. The integration brings its own settings; lmice adds none. It
// prints what the verb prints and returns its exit code, 127 when the
// command is not there. Empty when the command, a word or the service is
// not a plain name.
func integrationRun(a bridgeAnswer, capability, service string) string {
	words := a.Caps[capability]
	if !cli.PlainName(a.Command) || len(words) == 0 || !validServiceName(service) {
		return ""
	}
	var quoted []string
	for _, w := range append(append([]string{}, words...), service) {
		if !plainWord.MatchString(w) {
			return ""
		}
		quoted = append(quoted, shellQuote(w))
	}
	return "bridge() {\n" + strings.ReplaceAll(bridgeFind, "CMD", a.Command) + "[ -n \"$p\" ] || return 127\n\"$p\" " + strings.Join(quoted, " ") + " </dev/null\n}\n"
}

// FindingAction is the GUI's button for a finding (Attention's action): a
// job kind with its id and device.
type FindingAction struct {
	Kind   string `json:"kind"`
	ID     string `json:"id,omitempty"`
	Device string `json:"device,omitempty"`
	Label  string `json:"label"`
}

// declaredRun reads a device's declarations; a variable the tests replace.
var declaredRun = func(m Machine, this, script string) (string, error) {
	return runProbe(m, this, script, 60*time.Second)
}

// addDeclared judges what each machine read declares, reads how the
// stopped ones stopped, and adds the findings and the summary.
func addDeclared(r *FleetServices, reads []machineServices, machines []Machine, this string, tweaks func(string) []Tweak, declErr error) {
	var notes []string
	if declErr != nil {
		notes = append(notes, "the fleet file was not read: "+firstLine(declErr.Error()))
	}
	for _, read := range reads {
		for _, id := range read.decl.Unknown {
			notes = append(notes, fmt.Sprintf("%s: the fleet file says it runs %s, but no component file (components/%s.toml) answers %s", read.m.ID, id, id, servicesStatus))
		}
		if read.declaredScript == "" {
			continue
		}
		if read.declaredErr != nil {
			notes = append(notes, fmt.Sprintf("%s's declared services were not read: %s", read.m.ID, firstLine(read.declaredErr.Error())))
			continue
		}
		dr := parseDeclared(read.declared, read.decl)
		for _, note := range dr.notes {
			notes = append(notes, read.m.ID+": "+note)
		}
		services, checks := judgeDeclared(read.m.ID, read.decl, dr, read.services.Services, tweaks(read.m.ID))
		r.Declared = append(r.Declared, services...)
		r.Checks = append(r.Checks, checks...)
	}
	addStops(r.Declared, machines, this)
	r.Findings = append(r.Findings, declaredFindings(r.Declared, r.Checks)...)
	r.Detail = fleetDetail(*r, notes)
}

// fleetDetail is the list in one line, as Attention shows its source.
func fleetDetail(r FleetServices, notes []string) string {
	read, twice := 0, 0
	for _, d := range r.Devices {
		if d.Status == "ok" {
			read++
		}
	}
	for _, f := range r.Findings {
		if f.Rule == "duplicate" {
			twice++
		}
	}
	text := fmt.Sprintf("%d service(s) running on more than one device, %d machine(s) read", twice, read)
	if len(r.Declared)+len(r.Checks) > 0 {
		count := map[string]int{}
		off := map[string][]string{}
		devices := []string{}
		for _, s := range r.Declared {
			count[s.Verdict]++
			if s.Verdict == "off" {
				off[s.Device] = append(off[s.Device], s.ID)
			}
			if !slices.Contains(devices, s.Device) {
				devices = append(devices, s.Device)
			}
		}
		silent := 0
		for _, c := range r.Checks {
			if c.Code != "" && !c.Answered {
				silent++
			}
			if !slices.Contains(devices, c.Device) {
				devices = append(devices, c.Device)
			}
		}
		sort.Strings(devices)
		text += fmt.Sprintf("; declared on %s: %d service(s), %d stopped, %d off on purpose", andList(devices), len(r.Declared), count["stopped"], count["off"])
		var offOn []string
		for _, device := range devices {
			if len(off[device]) > 0 {
				offOn = append(offOn, device+": "+strings.Join(off[device], ", "))
			}
		}
		if len(offOn) > 0 {
			text += " (" + strings.Join(offOn, "; ") + ")"
		}
		text += fmt.Sprintf(", %d optional and off; %d check(s), %d not answering", count["optional"], len(r.Checks), silent)
	}
	if len(notes) > 0 {
		text += "; " + strings.Join(notes, "; ")
	}
	return text
}

// textDeclared is the declared services that do not simply run, and the
// checks that did not answer or were not asked.
func textDeclared(r FleetServices) string {
	if len(r.Declared)+len(r.Checks) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Declared (the services of the integrations each device runs, the fleet file's services and checks), what does not simply run:\n")
	for _, s := range r.Declared {
		if s.Verdict == "runs" {
			continue
		}
		line := fmt.Sprintf("  %-9s %s %s (%s, %s): %s", s.Verdict, s.Device, s.ID, s.From, s.Kind, cmp.Or(s.Detail, s.State))
		if s.How != "" {
			line += "; " + s.How
		}
		if s.Since != "" {
			line += "; since " + s.Since
		}
		if s.Why != "" {
			line += ". " + s.Why
		}
		b.WriteString(line + "\n")
	}
	answered := 0
	for _, c := range r.Checks {
		switch {
		case c.Answered:
			answered++
		case c.Code != "":
			fmt.Fprintf(&b, "  check     %s %s %s\n", c.Device, c.URL, checkWords(c))
		default:
			fmt.Fprintf(&b, "  check     %s %s not asked: %s\n", c.Device, c.URL, c.Why)
		}
	}
	if len(r.Checks) > 0 {
		fmt.Fprintf(&b, "  %d of %d check(s) answer\n", answered, len(r.Checks))
	}
	return b.String()
}
