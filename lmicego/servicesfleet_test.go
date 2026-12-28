package main

import (
	"errors"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/fleetfile"
)

// A listener open to anyone on the internet that the machine does not
// declare public is one warning per machine, ranked with security in
// Attention; a declared one (PORT/PROTO or PORT) and one a CDN's ranges
// alone reach are not; a machine whose listeners were not read says
// nothing.
func TestAPortOpenToAnyoneThatIsNotDeclaredPublicIsAFinding(t *testing.T) {
	facts := openFacts(
		"port=tcp|0.0.0.0:22|sshd", "rule=22/tcp ALLOW Anywhere",
		"port=tcp|[::]:443|docker-proxy", "docker_user6=5", "docker_nat6=", "rule=443/tcp (v6) ALLOW Anywhere (v6)",
		"port=tcp|[::]:80|docker-proxy", "rule=80/tcp (v6) ALLOW 2400:cb00::/32",
		"port=udp|0.0.0.0:41641|tailscaled", "rule=41641/udp ALLOW Anywhere",
	)
	ports := parsePorts("web", facts).Ports
	read := func(id, kind string, public ...string) machineServices {
		return machineServices{m: Machine{ID: id, Kind: kind}, ports: ports, decl: declared{PublicPorts: public}}
	}
	r := fleetServices([]machineServices{read("web", "server", "41641/udp"), read("box", "device", "22", "443/tcp", "41641"), {m: Machine{ID: "gone"}, ports: ports, portsErr: errors.New("timed out")}})
	var open []ServiceFinding
	for _, f := range r.Findings {
		if f.Rule == "open-to-anyone" {
			open = append(open, f)
		}
	}
	if len(open) != 1 {
		t.Fatalf("%+v", r.Findings)
	}
	f := open[0]
	if f.Key != "web" || f.Device != "web" || f.Severity != "warn" || f.Title != "web: 22/tcp, 443/tcp open to anyone on the internet" ||
		f.Detail != "22/tcp on 0.0.0.0 (sshd): ufw: 22/tcp ALLOW Anywhere; 443/tcp on [::] (docker-proxy): ufw: 443/tcp (v6) ALLOW Anywhere (v6). Not listed in public_ports." ||
		!strings.Contains(f.Fix, `its [[server]] in attention.toml: public_ports = ["22/tcp", "443/tcp"]`) {
		t.Errorf("%+v", f)
	}
	if f, ok := openFinding(Machine{ID: "box", Kind: "device"}, ports, nil); !ok || !strings.Contains(f.Fix, "its [[device]] in the fleet file") {
		t.Errorf("a device without public_ports: %+v", f)
	}
	// tailscaled's own UDP port needs no public_ports entry.
	tsOnly := parsePorts("mac", openFacts("port=udp|0.0.0.0:41641|tailscaled", "rule=41641/udp ALLOW Anywhere")).Ports
	if len(tsOnly) != 1 || !tsOnly[0].OpenToAnyone {
		t.Fatalf("the sample is not open: %+v", tsOnly)
	}
	if f, ok := openFinding(Machine{ID: "mac", Kind: "device"}, tsOnly, nil); ok {
		t.Errorf("tailscaled's own port is a finding: %+v", f)
	}
	// Nor does a head's own WireGuard hub, the port lmice server setup opens.
	hub := parsePorts("head", openFacts("port=udp|0.0.0.0:51820|", "rule=51820/udp ALLOW Anywhere # lmice: WireGuard")).Ports
	if len(hub) != 1 || !hub[0].OpenToAnyone {
		t.Fatalf("the hub sample is not open: %+v", hub)
	}
	if f, ok := openFinding(Machine{ID: "head", Kind: "device"}, hub, nil); ok {
		t.Errorf("the hub's own port is a finding: %+v", f)
	}
	other := parsePorts("head", openFacts("port=udp|0.0.0.0:51821|", "rule=51821/udp ALLOW Anywhere # WireGuard")).Ports
	if _, ok := openFinding(Machine{ID: "head", Kind: "device"}, other, nil); !ok {
		t.Error("a UDP port without lmice's mark is not a finding")
	}
	tcp := parsePorts("mac", openFacts("port=tcp|0.0.0.0:41641|tailscaled", "rule=41641/tcp ALLOW Anywhere")).Ports
	if _, ok := openFinding(Machine{ID: "mac", Kind: "device"}, tcp, nil); !ok {
		t.Error("a TCP port of tailscaled is not its WireGuard port, but no finding")
	}
	it := attentionItem("services", f.Key, f.Rule, f.Severity, f.Title, f.Detail, f.Fix)
	if attention.Rank(it) != 0 {
		t.Error("an open port is not ranked with security")
	}
}

// A server's public_ports come from attention.toml, a device's from the
// fleet file.
func TestPublicPortsAreDeclaredForDevicesAndServers(t *testing.T) {
	setTestHome(t, t.TempDir())
	savedDevices, savedServers := declaredDevices, declaredServers
	defer func() { declaredDevices, declaredServers = savedDevices, savedServers }()
	declaredDevices = func() ([]fleetfile.Device, error) {
		return []fleetfile.Device{{Name: "box", PublicPorts: []string{"51820/udp"}}}, nil
	}
	declaredServers = func() ([]fleetfile.Server, error) {
		return []fleetfile.Server{{Name: "web", SSH: "web", PublicPorts: []string{"443/tcp", "80"}}}, nil
	}
	decls, err := fleetDeclarations()
	if err != nil || strings.Join(decls["box"].PublicPorts, ",") != "51820/udp" || strings.Join(decls["web"].PublicPorts, ",") != "443/tcp,80" || declaredScript(decls["web"]) != "" {
		t.Errorf("%v %+v", err, decls)
	}
}

func TestImageNameIsTheSoftwareWithoutRegistryOwnerTagOrDigest(t *testing.T) {
	for image, want := range map[string]string{
		"codeberg.org/forgejo/forgejo:15":              "forgejo",
		"jellyfin/jellyfin:10":                         "jellyfin",
		"rustdesk/rustdesk-server:latest":              "rustdesk-server",
		"registry.example:5000/team/app:1.2@sha256:ab": "app",
		"local/caddy-docker-proxy:patched":             "caddy-docker-proxy",
		"shop-php":                                     "shop-php",
	} {
		if got := imageName(image, "x"); got != want {
			t.Errorf("imageName(%q) = %q, want %q", image, got, want)
		}
	}
	// An image known only by its id (a rebuilt tag) is named after the
	// container without its replica number.
	if got := imageName("a506b40c751e", "webapps-shop-1"); got != "webapps-shop" {
		t.Errorf("id image: %q", got)
	}
	for name, want := range map[string]string{"webapps-proxy-1": "webapps-proxy", "app_db_2": "app_db", "selfhost-forgejo": "selfhost-forgejo", "lmice-desktop-12133": "lmice-desktop", "web-": "web-"} {
		if got := nameStem(name); got != want {
			t.Errorf("nameStem(%q) = %q, want %q", name, got, want)
		}
	}
}

// What two machines ran one morning, before the second one's stack was
// stopped (lmice services -d D, lmice ports -d D).
func morningOf20261108() []machineServices {
	svc := func(kind, name, state, detail string) Service {
		return Service{Kind: kind, Name: name, State: state, Detail: detail}
	}
	homeserver := machineServices{m: Machine{ID: "homeserver"}, services: ServicesReport{Services: []Service{
		svc("system", "webdash.service", "active", "enabled"),
		svc("system", "motehold.service", "active", "enabled"),
		svc("system", "plugroot-firewall.service", "active", "enabled"),
		svc("system", "lmice-virtual-display.service", "active", "enabled"),
		svc("system", "webdash-report.timer", "active", "enabled"),
		svc("system", "getty@tty1.service", "failed", ""),
		svc("user", "micedale.service", "active", "enabled"),
		svc("container", "selfhost-forgejo", "running", "codeberg.org/forgejo/forgejo:15"),
		svc("container", "rustdesk-hbbs", "running", "rustdesk/rustdesk-server:latest"),
		svc("container", "rustdesk-hbbr", "running", "rustdesk/rustdesk-server:latest"),
		svc("container", "selfhost-jellyfin", "running", "jellyfin/jellyfin:10"),
		svc("container", "selfhost-navidrome", "running", "deluan/navidrome:latest"),
		svc("container", "lmice-desktop-12133", "running", "lmice-desktop:4"),
		svc("container", "shop-php-1", "exited", "shop-php"),
		svc("container", "shop-db-1", "running", "postgres:16"),
	}}, ports: []Port{
		{Proto: "tcp", Port: 22, Process: "sshd", Reach: "every interface"},
		{Proto: "tcp", Port: 3000, Process: "docker-proxy", Reach: "tailnet"},
		{Proto: "tcp", Port: 8787, Process: "motehold", Reach: "tailnet"},
		{Proto: "tcp", Port: 2443, Process: "nginx", Reach: "every interface"},
		{Proto: "tcp", Port: 3443, Process: "nginx", Reach: "every interface"},
		{Proto: "tcp", Port: 7347, Process: "micedale", Reach: "this device"},
		{Proto: "tcp", Port: 443, Process: "tailscaled", Reach: "tailnet"},
		{Proto: "udp", Port: 21119, Process: "rustdesk", Reach: "every interface"},
	}}
	sparebox := machineServices{m: Machine{ID: "sparebox"}, services: ServicesReport{Services: []Service{
		svc("system", "plugroot-firewall.service", "active", "enabled"),
		svc("system", "lmice-virtual-display.service", "active", "enabled"),
		svc("system", "wifi-keepalive.service", "active", "enabled"),
		svc("system", "webdash.service", "inactive", "disabled"),
		svc("user", "hdmi-audio-keepalive.service", "active", "enabled"),
		svc("container", "rustdesk-hbbs", "running", "rustdesk/rustdesk-server:latest"),
		svc("container", "rustdesk-hbbr", "running", "rustdesk/rustdesk-server:latest"),
		svc("container", "selfhost-forgejo", "running", "codeberg.org/forgejo/forgejo:15"),
		svc("container", "selfhost-jellyfin", "running", "jellyfin/jellyfin:10"),
		svc("container", "selfhost-navidrome", "running", "deluan/navidrome:latest"),
		svc("container", "notes-db-1", "running", "postgres:16"),
	}}, ports: []Port{
		{Proto: "tcp", Port: 2443, Process: "nginx", Reach: "every interface"},
		{Proto: "tcp", Port: 3443, Process: "nginx", Reach: "every interface"},
	}}
	return []machineServices{homeserver, sparebox,
		{m: Machine{ID: "macbox", Offline: "macbox is offline (Tailscale; last seen 2026-10-31)"}, err: errors.New("macbox: offline")},
		{m: Machine{ID: "laptop", Refused: "laptop keeps its data on it"}, err: errors.New("refused")},
	}
}

func TestTheFleetListGroupsByServiceAndLeavesOutTimersAndTheSystemsOwn(t *testing.T) {
	r := fleetServices(morningOf20261108())
	groups := map[string]ServiceGroup{}
	for _, g := range r.Services {
		groups[g.Name] = g
	}
	on := func(name string) string {
		var devices []string
		for _, in := range groups[name].On {
			devices = append(devices, in.Device)
		}
		return strings.Join(devices, ",")
	}
	for name, want := range map[string]string{
		"forgejo": "homeserver,sparebox", "rustdesk-server": "homeserver,sparebox", "postgres": "homeserver,sparebox",
		"webdash": "homeserver", "micedale": "homeserver", "nginx": "homeserver,sparebox", "hdmi-audio-keepalive": "sparebox",
	} {
		if got := on(name); got != want {
			t.Errorf("%s runs on %q, want %q", name, got, want)
		}
	}
	for _, absent := range []string{"webdash-report", "getty@tty1", "shop-php", "sshd", "tailscaled", "docker-proxy", "rustdesk"} {
		if _, ok := groups[absent]; ok {
			t.Errorf("%s should not be listed (a timer, a failed system unit, a stopped container, the system's own or a UDP-only listener)", absent)
		}
	}
	if got := groups["rustdesk-server"].On[0].Names; strings.Join(got, ",") != "rustdesk-hbbs,rustdesk-hbbr" {
		t.Errorf("one instance per device with both containers: %v", got)
	}
	if got := groups["motehold"].On[0].Ports; len(got) != 1 || got[0] != "8787 (tailnet)" {
		t.Errorf("a listener of a unit's name gives it its ports: %v", got)
	}
	if got := groups["nginx"].On[0]; got.Kind != "listener" || strings.Join(got.Ports, ";") != "2443, 3443 (every interface)" {
		t.Errorf("nginx listener: %+v", got)
	}
	status := map[string]string{}
	for _, d := range r.Devices {
		status[d.Device] = d.Status
	}
	if status["homeserver"] != "ok" || status["macbox"] != "offline" || status["laptop"] != "refused" {
		t.Errorf("statuses: %v", status)
	}
}

func TestTheSameStackOnTwoDevicesIsAFindingAndOtherCoincidencesAreNot(t *testing.T) {
	shippedComponents(t)
	r := fleetServices(morningOf20261108())
	var keys []string
	for _, f := range r.Findings {
		keys = append(keys, f.Key)
	}
	// Forgejo, Jellyfin, Navidrome and RustDesk: the second machine's copies. Not
	// postgres (two stacks' databases, other names), not lmice's own
	// display unit, not Plugroot's firewall (a unit that serves nothing),
	// not nginx (each device's own program).
	if got := strings.Join(keys, ","); got != "forgejo,jellyfin,navidrome,rustdesk-server" {
		t.Fatalf("findings %q", got)
	}
	f := r.Findings[0]
	if f.Rule != "duplicate" || f.Severity != "warn" || len(f.Instances) != 2 {
		t.Fatalf("finding %+v", f)
	}
	if !strings.Contains(f.Title, "forgejo runs on homeserver and sparebox") || !strings.Contains(f.Detail, "sparebox: selfhost-forgejo (codeberg.org/forgejo/forgejo:15)") {
		t.Errorf("words: %s / %s", f.Title, f.Detail)
	}
	if !strings.Contains(f.Fix, "lmice services logs selfhost-forgejo -d DEVICE") || !strings.Contains(f.Fix, "plugroot down ID") {
		t.Errorf("fix: %s", f.Fix)
	}
	// A rebuild drill kept as a standby on purpose is named first in the
	// fix; the finding stays. A torn-down drill's tweak (no undo) is not.
	kept := fleetServices(morningOf20261108())
	keptDrills(&kept, func(machine string) []Tweak {
		if machine == "sparebox" {
			return []Tweak{{Name: drillTweakName, Since: "2026-11-08", Undo: "lmice drill end -d sparebox -y"}}
		}
		return []Tweak{{Name: drillTweakName, Since: "2026-11-01"}}
	})
	if fix := kept.Findings[0].Fix; !strings.HasPrefix(fix, "sparebox's copy is a rebuild drill kept as a standby on purpose since 2026-11-08 (tweak rebuild-drill); lmice drill end -d sparebox -y takes it down. Otherwise: keep the copy in use") || strings.Contains(fix, "homeserver's copy") || kept.Findings[0].Severity != "warn" {
		t.Errorf("a kept drill: %s", fix)
	}
	text := textFleetServices(r)
	for _, want := range []string{"forgejo", "homeserver (selfhost-forgejo), sparebox (selfhost-forgejo)", "WARNING forgejo runs on homeserver and sparebox", "not read: macbox (offline"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	// A unit on two devices counts when it listens for other machines.
	two := []machineServices{
		{m: Machine{ID: "a"}, services: ServicesReport{Services: []Service{{Kind: "system", Name: "wiki.service", State: "active", Detail: "enabled"}}}, ports: []Port{{Proto: "tcp", Port: 8080, Process: "wiki", Reach: "lan"}}},
		{m: Machine{ID: "b"}, services: ServicesReport{Services: []Service{{Kind: "system", Name: "wiki.service", State: "active", Detail: "enabled"}}}},
	}
	if got := fleetServices(two).Findings; len(got) != 1 || got[0].Key != "wiki" {
		t.Errorf("a listening unit on two devices: %+v", got)
	}
	two[0].ports = nil
	if got := fleetServices(two).Findings; len(got) != 0 {
		t.Errorf("a unit that listens nowhere is not compared: %+v", got)
	}
}

func TestEachCopysStartAndUseAreReadSafelyAndSaid(t *testing.T) {
	script := useScript([]ServiceInstance{
		{Kind: "container", Names: []string{"selfhost-forgejo", "bad'name"}},
		{Kind: "system", Names: []string{"wiki.service"}},
		{Kind: "user", Names: []string{"notes.service"}},
	})
	if strings.Contains(script, "bad'name") {
		t.Error("a name lmice would not put in a command reached the script")
	}
	for _, want := range []string{"inspect -f '{{.State.StartedAt}}' 'selfhost-forgejo'", "logs --since 24h 'selfhost-forgejo'", "-u 'wiki.service' --since -24h", "journalctl --user -u 'notes.service'"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	use := parseUse("use=container|selfhost-forgejo|2026-11-07T12:53:00.123Z|2100|138\nuse=system|wiki.service|Sat 2026-11-07 13:53:00 CET|?|?\nnoise\n")
	if u := use["container|selfhost-forgejo"]; u.lines != 2100 || u.requests != 138 || !strings.HasPrefix(u.started, "2026-11-07") {
		t.Errorf("container use: %+v", u)
	}
	if u := use["system|wiki.service"]; u.lines != -1 || u.started != "2026-11-07 13:53" {
		t.Errorf("unit use without a readable journal: %+v", u)
	}
	if startTime("0001-01-01T00:00:00Z") != "" || startTime("") != "" {
		t.Error("never started is empty")
	}
	f := ServiceFinding{Key: "forgejo", Instances: []ServiceInstance{
		{Device: "homeserver", Kind: "container", Names: []string{"selfhost-forgejo"}, Started: "2026-11-07 13:53", Requests: addTo(nil, 138), LogLines: addTo(nil, 2100)},
		{Device: "sparebox", Kind: "container", Names: []string{"selfhost-forgejo"}, Started: "2026-11-07 13:53", Requests: addTo(nil, 0), LogLines: addTo(nil, 4)},
	}}
	serviceWords(&f)
	if !strings.Contains(f.Detail, "homeserver: selfhost-forgejo, up since 2026-11-07 13:53, 138 HTTP requests and 2100 log lines in the last 24 hours; sparebox: selfhost-forgejo, up since 2026-11-07 13:53, 0 HTTP requests and 4 log lines") {
		t.Errorf("detail: %s", f.Detail)
	}
}

func TestLinkFindingFixDoesNotDuplicateShowsTheRules(t *testing.T) {
	got := fleetServices([]machineServices{{
		m: Machine{ID: "box1"},
		linkFindings: []PortsFinding{{
			Code:     "lan-link-docker",
			Severity: "warn",
			Title:    "box1: Docker rules on down link",
			Detail:   "a DOCKER-USER rule names a link that is down",
			Fix:      "update the firewall; lmice ports -d box1 shows the rules",
		}},
	}}).Findings
	if len(got) != 1 || strings.Count(got[0].Fix, "shows the rules") != 1 {
		t.Fatalf("unexpected fix: %+v", got)
	}
}
