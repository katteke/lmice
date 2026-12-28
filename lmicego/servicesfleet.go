package main

// lmice services --fleet: which services run on which device, in one list
// grouped by service ("forgejo: server, spare"), and one finding: the
// same self-hosted service running on more than one device, each copy with
// when it started and how much it was used in the last day, so the stale
// one is easy to spot (a second machine once ran a second Forgejo,
// Jellyfin, Navidrome and RustDesk for weeks while lmice listed them one
// device at a time and nothing compared them, or showed what runs where).
//
// Each machine is read with the probes lmice services and lmice ports
// already send (two calls at once, the device's own lmice-go where it has
// one), so nothing new runs on a device for the list. What it shows: the
// running services and timers' services the person added (system and
// user units, launchd agents, a Windows PC's services that are not
// Windows' own: the operating system's own units are not in those probes),
// running containers, and the programs listening on TCP for other machines
// beyond the operating system's own (on Linux and macOS). Only for a
// finding a second, small read-only script asks each copy's start time and
// counts its log lines and HTTP requests of the last 24 hours.
//
// The second finding, a service a device declares that has stopped or a
// check of the fleet file that does not answer, is servicesdeclared.go's:
// a third call, only on a machine that declares something.
//
//	lmice services --fleet [-o json]   (or -d A -d B)

import (
	"cmp"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const servicesFleetSchema = "linuxmice.services.fleet.v1"

// FleetServices is `lmice services --fleet`.
type FleetServices struct {
	Schema   string           `json:"schema_version"`
	Services []ServiceGroup   `json:"services"`
	Devices  []FleetRead      `json:"devices"`
	Findings []ServiceFinding `json:"findings"`
	// Declared: the services each device declares (those of the integrations
	// it runs, the fleet file's) and how each stands; Checks: the fleet
	// file's checks, asked.
	Declared []DeclaredService `json:"declared"`
	Checks   []DeclaredCheck   `json:"checks"`
	// Detail is the whole in one line, as Attention shows it.
	Detail string `json:"detail"`
}

// FleetRead is how one machine answered.
type FleetRead struct {
	Device string `json:"device"`
	// Status: ok, offline, refused (the data boundary, ADR 0120) or error.
	Status  string `json:"status"`
	Running int    `json:"running"`
	Detail  string `json:"detail"`
}

// ServiceGroup is one service and the devices it runs on.
type ServiceGroup struct {
	// Name: a container's image without its registry, owner and tag (its
	// name without a replica number when the image is only an id), a unit
	// without .service, or the listening program.
	Name  string            `json:"name"`
	Kinds []string          `json:"kinds"`
	On    []ServiceInstance `json:"on"`
}

// ServiceInstance is a service on one device.
type ServiceInstance struct {
	Device string `json:"device"`
	// Kind: container, system, user, launchd, windows or listener.
	Kind  string   `json:"kind"`
	Names []string `json:"names"`
	// Detail: the image(s) of containers, the enabled state of a unit.
	Detail string `json:"detail,omitempty"`
	// Ports: where it listens for other machines (TCP), with who reaches it.
	Ports []string `json:"ports,omitempty"`
	// Started, Requests and LogLines are read for a finding's copies only:
	// when it started, and its HTTP requests and log lines in the last 24
	// hours (absent when its log could not be read).
	Started  string `json:"started,omitempty"`
	Requests *int   `json:"requests_24h,omitempty"`
	LogLines *int   `json:"log_lines_24h,omitempty"`
}

// ServiceFinding is the same service on more than one device (rule
// duplicate, a warning), a declared service that stopped (stopped) or a
// check that does not answer (not-answering), both critical.
type ServiceFinding struct {
	Rule      string            `json:"rule"`
	Key       string            `json:"key"`
	Severity  string            `json:"severity"`
	Title     string            `json:"title"`
	Detail    string            `json:"detail"`
	Fix       string            `json:"fix"`
	Instances []ServiceInstance `json:"instances"`
	// Device: the one device a stopped or not-answering finding is about.
	Device string `json:"device,omitempty"`
	// Action: the GUI's button that fixes it, when there is a safe one.
	Action *FindingAction `json:"action,omitempty"`
}

// osListeners listen as part of the operating system or the plumbing under
// everything else: SSH, name resolution, printing, mDNS, time, DHCP, the
// tailnet, systemd's sockets and Docker's own (a container's published port
// is its container's, listed with it).
var osListeners = []string{"sshd", "systemd", "systemd-*", "cupsd", "cups-browsed", "avahi-daemon", "tailscaled", "containerd", "dockerd", "docker-proxy", "chronyd", "ntpd", "rpcbind", "rpc.statd", "dnsmasq", "NetworkManager", "dhclient", "dhcpcd", "wpa_supplicant", "launchd", "mDNSResponder", "rapportd", "ControlCenter"}

func runServicesFleet(opts cli.Options, out io.Writer) error {
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	var targets []Machine
	if opts.Fleet && len(opts.Devices) == 0 {
		targets = machines
	} else {
		for _, name := range opts.Devices {
			m, err := findMachine(machines, name)
			if err != nil {
				return err
			}
			targets = append(targets, m)
		}
	}
	decls, declErr := fleetDeclarations()
	reads := make([]machineServices, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reads[i] = readMachineServices(m, this, decls[m.ID])
		}()
	}
	wg.Wait()
	r := fleetServices(reads)
	addUse(&r, targets, this)
	tweaks := tweaksReader()
	if len(r.Findings) > 0 {
		keptDrills(&r, tweaks)
	}
	addDeclared(&r, reads, targets, this, tweaks, declErr)
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else if _, err := io.WriteString(out, textFleetServices(r)); err != nil {
		return err
	}
	if len(r.Findings) > 0 {
		return cli.ErrFound
	}
	return nil
}

// machineServices is one machine's answers: its services and ports, and
// what it declares (servicesdeclared.go) where it declares something.
type machineServices struct {
	m        Machine
	services ServicesReport
	ports    []Port
	// linkFindings: LAN rules of ufw's that name only links that are down
	// while the link in use has none (portslinks.go).
	linkFindings []PortsFinding
	err          error
	portsErr     error
	// outside: its closed ports tried from here (nil: no public IPv4).
	outside *OutsideProbe
	decl    declared
	// declaredScript is what was sent for decl (empty: nothing declared),
	// declared what it printed.
	declaredScript string
	declared       string
	declaredErr    error
}

func readMachineServices(m Machine, this string, decl declared) machineServices {
	r := machineServices{m: m, decl: decl}
	if !m.Windows {
		r.declaredScript = declaredScript(decl)
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		if r.declaredScript != "" {
			r.declared, r.declaredErr = declaredRun(m, this, r.declaredScript)
		}
	}()
	go func() {
		defer wg.Done()
		output, err := servicesAnswer(m, this)
		r.services, r.err = parseServices(m.ID, output), err
	}()
	go func() {
		defer wg.Done()
		if m.Windows {
			// A Windows PC's listeners are mostly Windows' own; its
			// services list already leaves those out.
			return
		}
		output, err := portsAnswer(m, this)
		report := parsePorts(m.ID, output)
		r.ports, r.portsErr = report.Ports, err
		if err == nil {
			r.linkFindings = report.Findings
		}
		if err == nil {
			// The ports meant to be closed, tried from here over the
			// machine's public IPv4 addresses (portsoutside.go).
			r.outside = outsideProbe(this, report, decl.PublicPorts)
		}
	}()
	wg.Wait()
	return r
}

// fleetServices groups what runs on each machine by service and judges it.
func fleetServices(reads []machineServices) FleetServices {
	r := FleetServices{Schema: servicesFleetSchema, Services: []ServiceGroup{}, Devices: []FleetRead{}, Findings: []ServiceFinding{}, Declared: []DeclaredService{}, Checks: []DeclaredCheck{}}
	groups := map[string]*ServiceGroup{}
	var open []ServiceFinding
	for _, read := range reads {
		fr := FleetRead{Device: read.m.ID, Status: "ok"}
		switch {
		case read.m.Refused != "":
			fr.Status, fr.Detail = "refused", read.m.Refused
		case read.err != nil && read.m.leftAlone() != "":
			fr.Status, fr.Detail = "offline", read.m.leftAlone()
		case read.err != nil:
			fr.Status, fr.Detail = "error", read.err.Error()
		}
		if fr.Status != "ok" {
			r.Devices = append(r.Devices, fr)
			continue
		}
		instances := deviceInstances(read)
		for _, in := range instances {
			name := in.group
			g := groups[name]
			if g == nil {
				g = &ServiceGroup{Name: name}
				groups[name] = g
			}
			if !slices.Contains(g.Kinds, in.Kind) {
				g.Kinds = append(g.Kinds, in.Kind)
			}
			g.On = append(g.On, in.ServiceInstance)
		}
		fr.Running = len(instances)
		fr.Detail = fmt.Sprintf("%d running", len(instances))
		if read.portsErr != nil {
			fr.Detail += "; listeners not read: " + read.portsErr.Error()
		} else if f, ok := openFinding(read.m, read.ports, read.decl.PublicPorts); ok {
			open = append(open, f)
		}
		for _, f := range read.linkFindings {
			fix := f.Fix
			if !strings.Contains(fix, "shows the rules") {
				fix += "; lmice ports -d " + read.m.ID + " shows the rules"
			}
			open = append(open, ServiceFinding{Rule: f.Code, Key: read.m.ID + "/" + f.Code, Severity: f.Severity, Device: read.m.ID,
				Instances: []ServiceInstance{}, Title: f.Title, Detail: f.Detail + ".", Fix: fix})
		}
		if read.outside != nil {
			fr.Detail += "; outside: " + read.outside.Detail
			if f, ok := outsideFinding(read.m, read.outside); ok {
				open = append(open, f)
			}
		}
		r.Devices = append(r.Devices, fr)
	}
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		g := groups[name]
		sort.Strings(g.Kinds)
		r.Services = append(r.Services, *g)
		if f, ok := duplicate(*g); ok {
			r.Findings = append(r.Findings, f)
		}
	}
	r.Findings = append(r.Findings, open...)
	return r
}

// openFinding is a machine's listeners open to anyone on the internet
// (Port.OpenToAnyone, lmice ports) that its public_ports do not list (the
// fleet file's [[device]], attention.toml's [[server]]), as one warning;
// none when each open one is listed, as PORT/PROTO or PORT. A port a CDN's
// ranges alone may reach is not open, so it needs no entry. Nor does
// tailscaled's own UDP port (41641 unless set otherwise): WireGuard that
// answers only the tailnet's own keys, opened so devices link directly
// instead of through a relay. Nor does a head's own WireGuard hub (the UDP
// port lmice server setup opens, its ufw rule marked lmice: WireGuard),
// which answers only its members' keys.
func openFinding(m Machine, ports []Port, public []string) (ServiceFinding, bool) {
	var names, lines []string
	for _, p := range ports {
		port := fmt.Sprintf("%d/%s", p.Port, p.Proto)
		if !p.OpenToAnyone || slices.Contains(public, port) || slices.Contains(public, fmt.Sprint(p.Port)) || tailscaledOwnPort(p) || lmiceHubPort(p) {
			continue
		}
		if !slices.Contains(names, port) {
			names = append(names, port)
		}
		lines = append(lines, openPortName(p)+": "+p.OpenWhy)
	}
	if len(names) == 0 {
		return ServiceFinding{}, false
	}
	where := "its [[device]] in the fleet file"
	if m.Kind == "server" {
		where = "its [[server]] in attention.toml"
	}
	example := `"` + strings.Join(names, `", "`) + `"`
	return ServiceFinding{
		Rule:      "open-to-anyone",
		Key:       m.ID,
		Severity:  "warn",
		Device:    m.ID,
		Instances: []ServiceInstance{},
		Title:     fmt.Sprintf("%s: %s open to anyone on the internet", m.ID, strings.Join(names, ", ")),
		Detail:    strings.Join(lines, "; ") + ". Not listed in public_ports.",
		Fix: fmt.Sprintf("lmice ports -d %s shows the rules: close it in ufw (in DOCKER-USER for a port Docker forwards), or, when it is meant to be public, list it in %s: public_ports = [%s]",
			m.ID, where, example),
	}, true
}

// tailscaledOwnPort: the listener is tailscaled's own UDP port.
func tailscaledOwnPort(p Port) bool {
	return strings.EqualFold(p.Proto, "udp") && p.Process == "tailscaled"
}

// lmiceHubPort: the listener is a head's WireGuard hub, the UDP port lmice
// server setup opens with a ufw rule of its own mark (server-setup.sh).
func lmiceHubPort(p Port) bool {
	if !strings.EqualFold(p.Proto, "udp") {
		return false
	}
	for _, r := range append([]string{p.OpenWhy}, p.Rules...) {
		if strings.Contains(r, "# lmice: WireGuard") {
			return true
		}
	}
	return false
}

// grouped is an instance with the group it belongs to.
type grouped struct {
	ServiceInstance
	group string
}

// deviceInstances are what runs on one machine: running units and
// containers, then the listeners no unit of the same name explains.
func deviceInstances(read machineServices) []grouped {
	var out []grouped
	byGroup := map[string]int{}
	add := func(group, kind, name, detail string) {
		key := kind + "\t" + group
		if i, ok := byGroup[key]; ok {
			out[i].Names = append(out[i].Names, name)
			if detail != "" && !strings.Contains(out[i].Detail, detail) {
				out[i].Detail += ", " + detail
			}
			return
		}
		byGroup[key] = len(out)
		out = append(out, grouped{ServiceInstance{Device: read.m.ID, Kind: kind, Names: []string{name}, Detail: detail}, group})
	}
	for _, s := range read.services.Services {
		switch {
		case s.Kind == "container" && (s.State == "running" || s.State == "restarting"):
			add(imageName(s.Detail, s.Name), "container", s.Name, s.Detail)
		case s.Kind == "container", s.State != "active" && s.State != "running":
		case strings.HasSuffix(s.Name, ".timer"):
			// A timer is a job, not a service (lmice schedules).
		default:
			add(strings.TrimSuffix(s.Name, ".service"), s.Kind, s.Name, s.Detail)
		}
	}
	// Listeners: a program of a running unit's name gives that unit its
	// ports; any other program is listed on its own.
	var listening []Port
	var programs []string
	for _, p := range read.ports {
		if p.Proto != "tcp" || p.Process == "" || p.Reach == "this device" {
			continue
		}
		system := false
		for _, pattern := range osListeners {
			system = system || globMatch(pattern, p.Process)
		}
		if system {
			continue
		}
		if !slices.Contains(programs, p.Process) {
			programs = append(programs, p.Process)
		}
		listening = append(listening, p)
	}
	sort.Strings(programs)
	ports := map[string][]string{}
	for _, program := range programs {
		ports[program] = portsByReach(program, listening)
	}
	for _, program := range programs {
		owned := false
		for i := range out {
			if out[i].Kind != "container" && out[i].group == program {
				out[i].Ports, owned = append(out[i].Ports, ports[program]...), true
			}
		}
		if !owned {
			out = append(out, grouped{ServiceInstance{Device: read.m.ID, Kind: "listener", Names: []string{program}, Ports: ports[program]}, program})
		}
	}
	return out
}

// portsByReach are a program's ports, one entry per reach in the order seen:
// "2443, 3443 (every interface)".
func portsByReach(program string, listening []Port) []string {
	var reaches []string
	by := map[string][]string{}
	for _, p := range listening {
		port := strconv.Itoa(int(p.Port))
		if p.Process != program || slices.Contains(by[p.Reach], port) {
			continue
		}
		if by[p.Reach] == nil {
			reaches = append(reaches, p.Reach)
		}
		by[p.Reach] = append(by[p.Reach], port)
	}
	out := make([]string, 0, len(reaches))
	for _, reach := range reaches {
		out = append(out, strings.Join(by[reach], ", ")+" ("+reach+")")
	}
	return out
}

// imageName is the service a container runs, by its image: without the
// registry, the owner, the tag and the digest (codeberg.org/forgejo/forgejo:15
// is forgejo). An image known only by its id is named after the container,
// without a replica number.
func imageName(image, container string) string {
	ref := image
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	if i := strings.Index(ref, ":"); i >= 0 {
		ref = ref[:i]
	}
	if ref == "" || ref == "sha256" || hexID(ref) {
		return nameStem(container)
	}
	return ref
}

func hexID(s string) bool {
	if len(s) < 12 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune("0123456789abcdef", rune(s[i])) {
			return false
		}
	}
	return true
}

// nameStem is a container's name without a replica number (webapps-proxy-1
// is webapps-proxy): compose numbers the copies of one service.
func nameStem(name string) string {
	i := strings.LastIndexAny(name, "-_")
	if i <= 0 || i == len(name)-1 {
		return name
	}
	if _, err := strconv.Atoi(name[i+1:]); err != nil {
		return name
	}
	return name[:i]
}

// lmiceOwn: lmice's own units and containers run on several devices on
// purpose (its timers, its agents' desktops).
func lmiceOwn(name string) bool {
	return ownerOfItems([]Owner{linuxmiceOwner}, false, name) != ""
}

// duplicate is the finding for a group that runs on more than one device:
// containers of the same name (without a replica number) on two devices
// are two copies of one stack, whatever their image; two databases of one
// image in two different stacks are not. A unit counts when a program of
// its name listens for other machines on one of them. Programs listed only
// as listeners (from packages: nginx, a remote-desktop client) are each
// device's own and are not compared.
func duplicate(g ServiceGroup) (ServiceFinding, bool) {
	held := map[string]map[string]bool{}
	listens := false
	for _, in := range g.On {
		if in.Kind == "listener" {
			continue
		}
		listens = listens || len(in.Ports) > 0
		for _, name := range in.Names {
			stem := nameStem(strings.TrimSuffix(name, ".service"))
			if lmiceOwn(stem) {
				continue
			}
			if held[stem] == nil {
				held[stem] = map[string]bool{}
			}
			held[stem][in.Device] = true
		}
	}
	devices := map[string]bool{}
	for _, on := range held {
		if len(on) > 1 {
			for device := range on {
				devices[device] = true
			}
		}
	}
	containers := slices.Contains(g.Kinds, "container")
	if len(devices) < 2 || !containers && !listens {
		return ServiceFinding{}, false
	}
	f := ServiceFinding{Rule: "duplicate", Key: g.Name, Severity: "warn"}
	for _, in := range g.On {
		if devices[in.Device] && in.Kind != "listener" {
			f.Instances = append(f.Instances, in)
		}
	}
	serviceWords(&f)
	return f, true
}

// serviceWords are a finding's title, detail and fix, from its copies (with
// their use once addUse read it).
func serviceWords(f *ServiceFinding) {
	var devices, parts []string
	for _, in := range f.Instances {
		if !slices.Contains(devices, in.Device) {
			devices = append(devices, in.Device)
		}
		what := strings.Join(in.Names, ", ")
		if in.Detail != "" {
			what += " (" + in.Detail + ")"
		}
		var use []string
		if in.Started != "" {
			use = append(use, "up since "+in.Started)
		}
		switch {
		case in.LogLines == nil && in.Started != "":
			use = append(use, "its log could not be read")
		case in.LogLines != nil:
			use = append(use, fmt.Sprintf("%d HTTP requests and %d log lines in the last 24 hours", *in.Requests, *in.LogLines))
		}
		if len(use) > 0 {
			what += ", " + strings.Join(use, ", ")
		}
		parts = append(parts, in.Device+": "+what)
	}
	f.Title = fmt.Sprintf("%s runs on %s: the same service on %d devices", f.Key, andList(devices), len(devices))
	f.Detail = strings.Join(parts, "; ") + "."
	first := f.Instances[0]
	stop := ""
	home, _ := os.UserHomeDir()
	for _, a := range bridgesFor(componentsDir(), servicesStop, disabledIntegrations(home)) {
		stop += fmt.Sprintf("a service of %s stops with %s ID there (lmice selfhost -d DEVICE lists them); ", cmp.Or(a.Name, a.File), askLine(a, servicesStop))
	}
	f.Fix = fmt.Sprintf("keep the copy in use and stop the other where it runs: lmice services logs %s -d DEVICE shows what each did; %sthen record it: lmice tweaks note NAME -d DEVICE --what TEXT", first.Names[0], stop)
}

// keptDrills names, first in a finding's fix, a copy that is a rebuild drill
// kept as a standby on purpose (lmice drill keep: the tweak rebuild-drill
// with its undo); the finding stays, since such a copy still runs beside
// the real one.
func keptDrills(r *FleetServices, tweaks func(string) []Tweak) {
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Rule != "duplicate" {
			continue
		}
		var kept []string
		seen := map[string]bool{}
		for _, in := range f.Instances {
			if seen[in.Device] {
				continue
			}
			seen[in.Device] = true
			for _, t := range tweaks(in.Device) {
				if t.Name == drillTweakName && strings.HasPrefix(t.Undo, "lmice drill end") {
					kept = append(kept, fmt.Sprintf("%s's copy is a rebuild drill kept as a standby on purpose since %s (tweak %s); %s takes it down", in.Device, cmp.Or(t.Since, "earlier"), t.Name, t.Undo))
				}
			}
		}
		if len(kept) > 0 {
			f.Fix = strings.Join(kept, "; ") + ". Otherwise: " + f.Fix
		}
	}
}

// addUse reads, for each finding's copies, when it started and its log's
// last 24 hours, one small read-only script per device, all at once.
func addUse(r *FleetServices, machines []Machine, this string) {
	asked := map[string][]ServiceInstance{}
	for _, f := range r.Findings {
		if f.Rule != "duplicate" {
			continue
		}
		for _, in := range f.Instances {
			asked[in.Device] = append(asked[in.Device], in)
		}
	}
	answers := map[string]map[string]copyUse{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range machines {
		instances := asked[m.ID]
		if len(instances) == 0 || m.Windows {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			output, err := wholeAnswer(m, this, useScript(instances), "", 90*time.Second)
			if err != nil {
				return
			}
			mu.Lock()
			answers[m.ID] = parseUse(output)
			mu.Unlock()
		}()
	}
	wg.Wait()
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Rule != "duplicate" {
			continue
		}
		for j := range f.Instances {
			in := &f.Instances[j]
			for _, name := range in.Names {
				u, ok := answers[in.Device][in.Kind+"|"+name]
				if !ok {
					continue
				}
				if u.started != "" && (in.Started == "" || u.started < in.Started) {
					in.Started = u.started
				}
				if u.lines >= 0 {
					in.LogLines = addTo(in.LogLines, u.lines)
					in.Requests = addTo(in.Requests, u.requests)
				}
			}
		}
		serviceWords(f)
	}
}

func addTo(sum *int, n int) *int {
	if sum == nil {
		return &n
	}
	total := *sum + n
	return &total
}

// copyUse is one copy's start and its last day's log, -1 lines when the log
// could not be read.
type copyUse struct {
	started         string
	lines, requests int
}

// useScript asks the machine for each copy's start time and counts its log
// lines and HTTP requests (a method then a path or URL) of the last 24
// hours. Only names lmice would put in a command reach it, each quoted.
func useScript(instances []ServiceInstance) string {
	var b strings.Builder
	b.WriteString(`export LC_ALL=C XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d=docker; docker ps >/dev/null 2>&1 || { sudo -n true 2>/dev/null && d="sudo -n docker"; }
j=journalctl; [ "$(id -u)" = 0 ] || id -nG 2>/dev/null | grep -qwE 'adm|systemd-journal' || { sudo -n true 2>/dev/null && j="sudo -n journalctl" || j=; }
T=; command -v timeout >/dev/null 2>&1 && T="timeout 30"
count() { awk '{n++} /(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\/|https?:\/\/)/ {r++} END {print n+0 "|" r+0}'; }
`)
	for _, in := range instances {
		for _, name := range in.Names {
			if !validServiceName(name) {
				continue
			}
			q := shellQuote(name)
			switch in.Kind {
			case "container":
				fmt.Fprintf(&b, "s=$($d inspect -f '{{.State.StartedAt}}' %s 2>/dev/null); if [ -n \"$s\" ]; then echo \"use=container|%s|$s|$($T $d logs --since 24h %s 2>&1 | count)\"; fi\n", q, name, q)
			case "system":
				fmt.Fprintf(&b, "s=$(systemctl show -p ActiveEnterTimestamp --value %s 2>/dev/null); if [ -n \"$j\" ]; then echo \"use=system|%s|$s|$($T $j -u %s --since -24h -o cat --no-pager 2>/dev/null | count)\"; else echo \"use=system|%s|$s|?|?\"; fi\n", q, name, q, name)
			case "user":
				fmt.Fprintf(&b, "s=$(systemctl --user show -p ActiveEnterTimestamp --value %s 2>/dev/null); echo \"use=user|%s|$s|$($T journalctl --user -u %s --since -24h -o cat --no-pager 2>/dev/null | count)\"\n", q, name, q)
			}
		}
	}
	return b.String()
}

// parseUse reads use=KIND|NAME|STARTED|LINES|REQUESTS lines.
func parseUse(output string) map[string]copyUse {
	out := map[string]copyUse{}
	for _, line := range rustLines(output) {
		value, ok := strings.CutPrefix(line, "use=")
		if !ok {
			continue
		}
		f := strings.Split(value, "|")
		if len(f) != 5 {
			continue
		}
		u := copyUse{started: startTime(f[2]), lines: -1}
		if n, err := strconv.Atoi(f[3]); err == nil {
			u.lines = n
			u.requests, _ = strconv.Atoi(f[4])
		}
		out[f[0]+"|"+f[1]] = u
	}
	return out
}

// startTime is Docker's StartedAt (RFC 3339, UTC) or systemd's timestamp
// ("Sat 2026-11-07 13:53:00 CET") as YYYY-MM-DD HH:MM in this machine's
// time zone; empty for a unit that never started.
func startTime(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		if t.Year() < 2000 {
			return ""
		}
		return t.Local().Format("2006-01-02 15:04")
	}
	f := strings.Fields(s)
	if len(f) >= 3 && len(f[2]) >= 5 {
		return f[1] + " " + f[2][:5]
	}
	return ""
}

func textFleetServices(r FleetServices) string {
	var b strings.Builder
	read := 0
	for _, d := range r.Devices {
		if d.Status == "ok" {
			read++
		}
	}
	fmt.Fprintf(&b, "What runs where: %d service(s) on %d of %d machine(s) read\n", len(r.Services), read, len(r.Devices))
	width := 12
	for _, g := range r.Services {
		width = max(width, len(g.Name))
	}
	for _, g := range r.Services {
		var on []string
		for _, in := range g.On {
			what := in.Device
			var inner []string
			if len(in.Names) > 1 || in.Names[0] != g.Name && strings.TrimSuffix(in.Names[0], ".service") != g.Name {
				inner = append(inner, strings.Join(in.Names, ", "))
			}
			if len(in.Ports) > 0 {
				inner = append(inner, "listens "+strings.Join(in.Ports, "; "))
			}
			if len(g.Kinds) > 1 {
				inner = append([]string{in.Kind}, inner...)
			}
			if len(inner) > 0 {
				what += " (" + strings.Join(inner, "; ") + ")"
			}
			on = append(on, what)
		}
		fmt.Fprintf(&b, "  %-*s %-10s %s\n", width, g.Name, strings.Join(g.Kinds, ","), strings.Join(on, ", "))
	}
	for _, d := range r.Devices {
		if d.Status != "ok" {
			fmt.Fprintf(&b, "  not read: %s (%s: %s)\n", d.Device, d.Status, d.Detail)
		} else if strings.Contains(d.Detail, ";") {
			fmt.Fprintf(&b, "  %s: %s\n", d.Device, d.Detail)
		}
	}
	b.WriteString(textDeclared(r))
	for _, f := range r.Findings {
		label := "WARNING"
		if f.Severity == "critical" {
			label = "CRITICAL"
		}
		fmt.Fprintf(&b, "%s %s\n  %s\n  fix: %s\n", label, f.Title, f.Detail, f.Fix)
	}
	return b.String()
}
