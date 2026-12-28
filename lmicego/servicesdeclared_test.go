package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/fleetfile"
)

// An integration's rows on a server (its services.status, cut
// down), with one of each case made up beside them.
func homeserverRows() []serviceRow {
	return []serviceRow{
		{ID: "vaultwarden", Name: "Vaultwarden", Kind: "compose", State: "online", Detail: "selfhost-vaultwarden: healthy", Ports: []string{"8449/tcp localhost", "8449/tcp tailnet (Tailscale Serve HTTPS)"}, Controls: []string{"start", "stop", "restart", "logs"}},
		{ID: "mobailmux", Name: "Mobailmux", Kind: "systemd", State: "offline", Detail: "inactive, disabled", Ports: []string{"8765/tcp tailnet"}, Controls: []string{"start", "stop", "restart", "logs"}},
		{ID: "rustopviewer", Name: "RustOp Viewer", Kind: "user-systemd", State: "offline", Detail: "inactive, disabled", Controls: []string{"restart", "logs"}},
		{ID: "project-a-web", Name: "Project A web", Kind: "systemd", State: "offline", Detail: "inactive, disabled", Optional: true},
		{ID: "project-a-supabase", Kind: "compose", State: "offline", Detail: "supabase_kong_project-a-web: missing", Optional: true},
		{ID: "motehold", Name: "Motehold", Kind: "systemd", State: "offline", Detail: "failed, enabled", Ports: []string{"8787/tcp tailnet"}, Controls: []string{"start", "stop", "restart", "logs"}},
		{ID: "rustdesk", Name: "RustDesk", Kind: "compose", State: "partial", Detail: "rustdesk-hbbs: running, rustdesk-hbbr: exited", Controls: []string{"start", "stop", "restart", "logs"}},
		{ID: "ntfy", Name: "ntfy", Kind: "compose", State: "offline", Detail: "selfhost-ntfy: missing", Ports: []string{"2586/tcp localhost"}, Controls: []string{"start", "stop", "restart", "logs"}},
		{ID: "ssh-codex", Name: "SSH / Codex", Kind: "port", State: "online", Detail: "100.64.0.10:22 accepts connections"},
		{ID: "socketed", Kind: "systemd", State: "offline", Detail: "inactive, static"},
		{ID: "warming", Kind: "systemd", State: "unknown", Detail: "activating, enabled"},
		{ID: "gone-unit", Name: "Gone", Kind: "user-systemd", State: "missing", Detail: "inactive, not-found"},
	}
}

func homeserverServices() []Service {
	svc := func(kind, name, state, detail string) Service {
		return Service{Kind: kind, Name: name, State: state, Detail: detail}
	}
	return []Service{
		svc("system", "mobailmux.service", "inactive", "disabled"),
		svc("system", "motehold.service", "failed", "enabled"),
		svc("user", "rustopviewer.service", "inactive", "disabled"),
		svc("user", "lmice-inbox.service", "active", "enabled"),
		svc("user", "lmice-agents.service", "inactive", "enabled"),
		svc("user", "linuxmice-identity-docker.service", "inactive", "indirect"),
		svc("user", "lmice-notes.service", "failed", "static"),
		svc("container", "selfhost-vaultwarden", "running", "vaultwarden/server:1.37.4"),
	}
}

// shippedServices is the shipped component that runs services, as the
// fleet file's runs = ["plugroot"] names it.
func shippedServices(t *testing.T) bridgeAnswer {
	t.Helper()
	a, ok := componentNamed(filepath.Join("..", "components"), "plugroot")
	if !ok || len(a.Caps[servicesStatus]) == 0 {
		t.Fatalf("components/plugroot.toml answers no %s: %+v", servicesStatus, a)
	}
	return a
}

func homeserverDeclares(t *testing.T) declared {
	return declared{
		Runs:     []bridgeAnswer{shippedServices(t)},
		Services: []string{"lmice-inbox", "lmice-agents", "linuxmice-identity-docker", "rustopviewer", "lmice-notes", "never-installed", "bad name"},
		Checks:   []string{"http://127.0.0.1:8449/alive", "http://127.0.0.1:2586/v1/health", "http://{tailnet}:8787/", "http://127.0.0.1:9999/", "https://127.0.0.1:3443/", "http://x/'; reboot"},
	}
}

var mobailmuxOff = Tweak{Name: "mobailmux-off", What: "mobailmux.service stopped and disabled", Why: "unused since 2026-07-26", Paths: []string{"/etc/systemd/system/mobailmux.service"}}

func verdicts(services []DeclaredService) map[string]DeclaredService {
	out := map[string]DeclaredService{}
	for _, s := range services {
		out[s.ID] = s
	}
	return out
}

// Off on purpose is the platform's own record (a unit disabled or masked
// at boot, Plugroot's optional), never a list in lmice; enabled at boot, a
// compose service Plugroot needs, and a port it watches should run.
func TestDeclaredServicesAreJudgedByThePlatformsOwnRecord(t *testing.T) {
	read := declaredRead{rows: map[string][]serviceRow{"plugroot": homeserverRows()}, checks: map[string]string{}}
	services, _ := judgeDeclared("homeserver", homeserverDeclares(t), read, homeserverServices(), []Tweak{mobailmuxOff})
	got := verdicts(services)
	for id, want := range map[string]string{
		"vaultwarden":                       "runs",
		"ssh-codex":                         "runs",
		"mobailmux":                         "off",
		"rustopviewer":                      "off",
		"project-a-web":                     "optional",
		"project-a-supabase":                "optional",
		"motehold":                          "stopped",
		"rustdesk":                          "stopped",
		"ntfy":                              "stopped",
		"socketed":                          "unjudged",
		"warming":                           "unjudged",
		"gone-unit":                         "stopped",
		"lmice-inbox.service":               "runs",
		"lmice-agents.service":              "stopped",
		"linuxmice-identity-docker.service": "unjudged",
		"lmice-notes.service":               "stopped",
		"never-installed.service":           "unjudged",
	} {
		if got[id].Verdict != want {
			t.Errorf("%s: %s (%s), want %s", id, got[id].Verdict, got[id].Why, want)
		}
	}
	if _, ok := got["bad name.service"]; ok {
		t.Error("a name lmice would not put in a command was judged")
	}
	// rustopviewer is Plugroot's and in the fleet file's services: one entry.
	if n := strings.Count(strings.Join(func() []string {
		var ids []string
		for _, s := range services {
			ids = append(ids, s.ID)
		}
		return ids
	}(), " "), "rustopviewer"); n != 1 {
		t.Errorf("rustopviewer listed %d times", n)
	}
	if why := got["mobailmux"].Why; !strings.Contains(why, "disabled at boot") || !strings.Contains(why, "tweak mobailmux-off: unused since 2026-07-26") || strings.Contains(why, "fleet file") {
		t.Errorf("mobailmux's record: %s", why)
	}
	if why := got["rustopviewer"].Why; !strings.Contains(why, "no tweak records why") || !strings.Contains(why, "the fleet file's services still turn it on at a rebuild") {
		t.Errorf("rustopviewer's record: %s", why)
	}
	if n := got["motehold"].Names; len(n) != 1 || n[0] != "motehold.service" {
		t.Errorf("motehold's unit: %v", n)
	}
	if n := stoppedNames(got["rustdesk"]); len(n) != 1 || n[0] != "rustdesk-hbbr" {
		t.Errorf("what stopped of rustdesk: %v", n)
	}
	if got["socketed"].Names != nil {
		t.Error("a unit lmice services does not list was given a name")
	}
}

// The checks are asked on the device; a check is matched to the Plugroot
// service whose ports name its port, and only a URL lmice would put in a
// command is asked at all.
func TestChecksAreAskedThereAndMatchedToTheirService(t *testing.T) {
	for _, bad := range []string{"ftp://x/", "http://x/'; reboot", "http://x/ y", "http://x/$(id)", "http://x/`id`", "http://x/a|b", "http://x/\nb", "file:///etc/passwd"} {
		if validCheck(bad) {
			t.Errorf("%q passed", bad)
		}
	}
	for _, good := range []string{"http://127.0.0.1:8449/alive", "https://127.0.0.1:3443/", "http://{tailnet}:8787/", "http://h/.well-known/openid-configuration?x=1"} {
		if !validCheck(good) {
			t.Errorf("%q refused", good)
		}
	}
	script := declaredScript(homeserverDeclares(t))
	if strings.Contains(script, "reboot") {
		t.Error("a refused check reached the script")
	}
	for _, want := range []string{"'http://127.0.0.1:8449/alive'", "'http://{tailnet}:8787/'", "--max-time 5", "\"$p\" 'status' '--json'", "status=begin|plugroot"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %s", want)
		}
	}
	if declaredScript(declared{Services: []string{"x"}}) != "" || declaredScript(declared{Checks: []string{"ftp://x"}}) != "" {
		t.Error("a device that declares nothing to ask got a script")
	}
	if strings.Contains(declaredScript(declared{Checks: []string{"http://h/"}}), "status=") {
		t.Error("an integration asked where the fleet file does not say the device runs it")
	}
	for code, want := range map[string]bool{"200": true, "302": true, "404": true, "000": false, "503": false, "": false, "20": false} {
		if answeredCode(code) != want {
			t.Errorf("answered(%q)", code)
		}
	}
	read := parseDeclared("check=http://127.0.0.1:8449/alive|000\ncheck=http://127.0.0.1:2586/v1/health|200\ncheck=http://{tailnet}:8787/|\ncheck=https://127.0.0.1:3443/|503\nnoise\n", declared{})
	read.rows["plugroot"] = homeserverRows()
	_, checks := judgeDeclared("homeserver", homeserverDeclares(t), read, homeserverServices(), nil)
	byURL := map[string]DeclaredCheck{}
	for _, c := range checks {
		byURL[c.URL] = c
	}
	if c := byURL["http://127.0.0.1:8449/alive"]; c.Code != "000" || c.Answered || c.Service != "vaultwarden" {
		t.Errorf("vaultwarden's check: %+v", c)
	}
	if c := byURL["http://127.0.0.1:2586/v1/health"]; !c.Answered || c.Service != "ntfy" {
		t.Errorf("ntfy's check: %+v", c)
	}
	if c := byURL["http://{tailnet}:8787/"]; c.Code != "" || !strings.Contains(c.Why, "no tailnet address") || c.Service != "motehold" {
		t.Errorf("a {tailnet} check without an address is not asked: %+v", c)
	}
	if c := byURL["http://127.0.0.1:9999/"]; c.Code != "" || c.Why == "" {
		t.Errorf("a check the script did not answer: %+v", c)
	}
	if c := byURL["https://127.0.0.1:3443/"]; c.Answered || c.Service != "" {
		t.Errorf("a 503 with no Plugroot service on its port: %+v", c)
	}
	if c := byURL["http://x/'; reboot"]; c.Code != "" || !strings.Contains(c.Why, "not a URL lmice asks") {
		t.Errorf("a refused check: %+v", c)
	}
	noCurl := parseDeclared("checks=curl is not installed\n", declared{})
	_, checks = judgeDeclared("box", declared{Checks: []string{"http://h/"}}, noCurl, nil, nil)
	if checks[0].Why != "curl is not installed" || checks[0].Code != "" {
		t.Errorf("without curl: %+v", checks[0])
	}
}

// An integration's answer, or why there is none, is read between its
// markers; markers of an integration the device does not run are noise.
func TestAnIntegrationsAnswerOrWhyThereIsNone(t *testing.T) {
	runs := []bridgeAnswer{shippedServices(t)}
	r := parseDeclared("status=begin|plugroot\n[{\"id\":\"forgejo\",\"name\":\"Forgejo\",\"kind\":\"compose\",\"state\":\"online\",\"detail\":\"selfhost-forgejo: running\",\"url\":null,\"optional\":false,\"plane\":\"private\"}]\nstatus=end|plugroot\ncheck=http://h/|200\nstatus=none|other\n", declared{Runs: runs})
	if len(r.rows["plugroot"]) != 1 || r.rows["plugroot"][0].ID != "forgejo" || len(r.notes) != 0 || r.checks["http://h/"] != "200" {
		t.Errorf("read: %+v", r)
	}
	for output, want := range map[string]string{
		"status=none|plugroot\n": "says it runs Plugroot's services, but no plugroot was found",
		"status=error|plugroot plugroot: Permission denied (os error 13)\n": "plugroot status --json failed: plugroot: Permission denied",
		"status=error|plugroot\n":                                "no message",
		"status=begin|plugroot\n[{\"id\":\n":                     "plugroot status --json was cut short",
		"status=begin|plugroot\nnot json\nstatus=end|plugroot\n": "something else than its JSON",
	} {
		r := parseDeclared(output, declared{Runs: runs})
		if len(r.rows) != 0 || len(r.notes) != 1 || !strings.Contains(r.notes[0], want) {
			t.Errorf("%q: %+v", output, r)
		}
	}
}

func stoppedOnTheServer(t *testing.T) []DeclaredService {
	t.Helper()
	read := declaredRead{rows: map[string][]serviceRow{"plugroot": homeserverRows()}, checks: map[string]string{"http://127.0.0.1:2586/v1/health": "000", "http://127.0.0.1:8449/alive": "503", "https://127.0.0.1:3443/": "000"}}
	services, _ := judgeDeclared("homeserver", homeserverDeclares(t), read, homeserverServices(), []Tweak{mobailmuxOff})
	return services
}

// How and since when each stopped: docker inspect and systemctl show,
// read-only, only for what stopped, and only names lmice would put in a
// command; a one-shot unit that ran and finished has not stopped.
func TestHowAndSinceWhenEachStopped(t *testing.T) {
	services := stoppedOnTheServer(t)
	var stopped []DeclaredService
	for _, s := range services {
		if s.Verdict == "stopped" {
			stopped = append(stopped, s)
		}
	}
	stopped = append(stopped, DeclaredService{ID: "bad", On: "container", Verdict: "stopped", Detail: "bad'name: exited"}, DeclaredService{ID: "bad2", On: "system", Verdict: "stopped", Names: []string{"x;reboot"}})
	script := stopScript(stopped)
	if strings.Contains(script, "bad'name") || strings.Contains(script, "x;reboot") {
		t.Error("a name lmice would not put in a command reached the script")
	}
	for _, want := range []string{"inspect -f '{{.State.Status}}|{{.State.ExitCode}}|{{.State.FinishedAt}}' 'rustdesk-hbbr'", "'selfhost-ntfy'", "systemctl show -p ActiveState", "'motehold.service'", "systemctl --user show", "'lmice-agents.service'"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	facts := parseStops("stop=container|rustdesk-hbbr|exited|137|2026-11-12T07:14:00.5Z\nstop=container|selfhost-ntfy|gone||\nunit=system|motehold.service\nu=ActiveState=failed\nu=Result=exit-code\nu=Type=simple\nu=RemainAfterExit=no\nu=InactiveEnterTimestamp=Thu 2026-11-12 08:20:11 CET\nu=ExecMainStatus=1\nunit=user|lmice-agents.service\nu=Type=oneshot\nu=RemainAfterExit=no\nu=ActiveState=inactive\nu=Result=success\nu=InactiveEnterTimestamp=\nnoise\n")
	got := verdicts(services)
	for _, id := range []string{"rustdesk", "ntfy", "motehold", "lmice-agents.service", "gone-unit"} {
		s := got[id]
		applyStops(&s, facts)
		got[id] = s
	}
	if s := got["rustdesk"]; s.How != "rustdesk-hbbr exited with code 137" || !strings.HasPrefix(s.Since, "2026-11-12 ") {
		t.Errorf("rustdesk: %+v", s)
	}
	if s := got["ntfy"]; s.How != "selfhost-ntfy is gone (no such container)" || s.Since != "" {
		t.Errorf("ntfy: %+v", s)
	}
	if s := got["motehold"]; s.How != "motehold.service failed (exit-code, exit status 1)" || s.Since != "2026-11-12 08:20" {
		t.Errorf("motehold: %+v", s)
	}
	if s := got["lmice-agents.service"]; s.Verdict != "finished" {
		t.Errorf("a one-shot unit that ran and finished: %+v", s)
	}
	if s := got["gone-unit"]; s.How != "" || s.Since != "" {
		t.Errorf("a unit without facts: %+v", s)
	}
	// docker could not be asked: nothing is made up.
	s := got["rustdesk"]
	s.How, s.Since = "", ""
	applyStops(&s, parseStops("stop=container|rustdesk-hbbr|?||\n"))
	if s.How != "" || s.Since != "" {
		t.Errorf("docker not asked: %+v", s)
	}
}

// Each stopped service is one critical finding with what stopped, since
// when, the line that starts it and the GUI's button; a check that does not
// answer is in its stopped service's finding, or a finding of its own.
func TestAStoppedServiceIsCriticalWithTheLineThatStartsIt(t *testing.T) {
	services := stoppedOnTheServer(t)
	facts := parseStops("stop=container|rustdesk-hbbr|exited|137|2026-11-12T07:14:00Z\nstop=container|selfhost-ntfy|gone||\nunit=system|motehold.service\nu=ActiveState=failed\nu=Result=exit-code\nu=Type=simple\nu=RemainAfterExit=no\nu=InactiveEnterTimestamp=Thu 2026-11-12 08:20:11 CET\nu=ExecMainStatus=1\n")
	for i := range services {
		applyStops(&services[i], facts)
	}
	_, checks := judgeDeclared("homeserver", homeserverDeclares(t), declaredRead{rows: map[string][]serviceRow{"plugroot": homeserverRows()}, checks: map[string]string{"http://127.0.0.1:2586/v1/health": "000", "http://127.0.0.1:8449/alive": "503", "https://127.0.0.1:3443/": "000", "http://{tailnet}:8787/": "000"}}, homeserverServices(), nil)
	findings := declaredFindings(services, checks)
	byKey := map[string]ServiceFinding{}
	for _, f := range findings {
		if f.Severity != "critical" || f.Device != "homeserver" {
			t.Errorf("%s: %s on %q", f.Key, f.Severity, f.Device)
		}
		if _, twice := byKey[f.Key]; twice {
			t.Errorf("%s twice", f.Key)
		}
		byKey[f.Key] = f
	}
	for _, key := range []string{"homeserver/mobailmux", "homeserver/rustopviewer", "homeserver/vaultwarden", "homeserver/project-a-web", "homeserver/socketed", "homeserver/warming", "homeserver/linuxmice-identity-docker.service"} {
		if _, ok := byKey[key]; ok {
			t.Errorf("%s raised", key)
		}
	}
	f := byKey["homeserver/rustdesk"]
	if f.Title != "homeserver: RustDesk has stopped" || !strings.Contains(f.Detail, "Plugroot runs rustdesk and does not call it optional: rustdesk-hbbr exited with code 137, since 2026-11-12 ") {
		t.Errorf("rustdesk: %s / %s", f.Title, f.Detail)
	}
	if !strings.HasPrefix(f.Fix, "lmice fleet exec homeserver -- plugroot up rustdesk starts it; lmice services logs rustdesk-hbbr -d homeserver says why it stopped; if it is off on purpose, mark it optional in Plugroot's own settings") {
		t.Errorf("rustdesk's fix: %s", f.Fix)
	}
	if f.Action == nil || *f.Action != (FindingAction{Kind: "service-restart", ID: "rustdesk-hbbr", Device: "homeserver", Label: "Start it"}) {
		t.Errorf("rustdesk's button: %+v", f.Action)
	}
	// A container that is gone has no button (lmice services restart cannot
	// bring it back); its check is in its finding, not one of its own.
	f = byKey["homeserver/ntfy"]
	if f.Action != nil || !strings.Contains(f.Detail, "selfhost-ntfy is gone (no such container), since when is not known; its check http://127.0.0.1:2586/v1/health does not answer (no HTTP answer within 5 s).") {
		t.Errorf("ntfy: %+v", f)
	}
	if _, ok := byKey["homeserver/http://127.0.0.1:2586/v1/health"]; ok {
		t.Error("a stopped service's check raised on its own as well")
	}
	f = byKey["homeserver/motehold"]
	if !strings.Contains(f.Detail, "and its unit is enabled at boot: motehold.service failed (exit-code, exit status 1), since 2026-11-12 08:20; its check http://{tailnet}:8787/ does not answer") || f.Action == nil || f.Action.ID != "motehold.service" {
		t.Errorf("motehold: %+v", f)
	}
	if f := byKey["homeserver/gone-unit"]; !strings.Contains(f.Detail, "but its unit is not installed") || f.Action != nil || !strings.Contains(f.Fix, "plugroot logs gone-unit") {
		t.Errorf("a unit that is not installed: %+v", f)
	}
	if f := byKey["homeserver/lmice-agents.service"]; !strings.HasPrefix(f.Fix, "lmice services restart lmice-agents.service -d homeserver starts it") || !strings.Contains(f.Fix, "take it out of the fleet file's services") {
		t.Errorf("a fleet file service: %+v", f)
	}
	// A check whose service runs is a finding of its own, named after it.
	f = byKey["homeserver/http://127.0.0.1:8449/alive"]
	if f.Rule != "not-answering" || f.Title != "homeserver: Vaultwarden answers HTTP 503 at http://127.0.0.1:8449/alive" || !strings.Contains(f.Fix, "lmice services logs selfhost-vaultwarden -d homeserver says why; lmice fleet exec homeserver -- plugroot restart vaultwarden") {
		t.Errorf("vaultwarden's check: %+v", f)
	}
	f = byKey["homeserver/https://127.0.0.1:3443/"]
	if f.Title != "homeserver: https://127.0.0.1:3443/ does not answer (no HTTP answer within 5 s)" || !strings.Contains(f.Fix, "lmice ports -d homeserver") {
		t.Errorf("a check of no Plugroot service: %+v", f)
	}
	r := FleetServices{Devices: []FleetRead{{Device: "homeserver", Status: "ok"}}, Findings: findings, Declared: services, Checks: checks}
	if d := fleetDetail(r, []string{"sparebox: plugroot status --json failed: x"}); !strings.Contains(d, "declared on homeserver: ") || !strings.Contains(d, "2 off on purpose (homeserver: mobailmux, rustopviewer)") || !strings.Contains(d, "not answering") || !strings.HasSuffix(d, "; sparebox: plugroot status --json failed: x") {
		t.Errorf("detail: %s", d)
	}
	text := textDeclared(r)
	if !strings.Contains(text, "off       homeserver mobailmux (plugroot, systemd): inactive, disabled. disabled at boot") || strings.Contains(text, " runs ") {
		t.Errorf("text:\n%s", text)
	}
}

// The scripts run as a device runs them, here against stand-ins for
// plugroot, curl, ip, docker and systemctl in a folder of the test's own:
// nothing reaches a real service or device.
func TestTheScriptsRunAgainstStandIns(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("plugroot", `[ "$1 $2" = "status --json" ] || exit 2
echo '[{"id":"vaultwarden","name":"Vaultwarden","kind":"compose","state":"offline","detail":"selfhost-vaultwarden: exited","url":null,"ports":["8449/tcp localhost"],"controls":["start","restart"],"optional":false}]'
echo "warning on stderr" >&2
`)
	write("curl", `for a in "$@"; do u=$a; done
case "$u" in *8449*) printf 000; exit 7 ;; *100.64.0.9:8787*) printf 303 ;; *) printf 200 ;; esac
`)
	write("ip", `echo "5: tailscale0    inet 100.64.0.9/32 scope global tailscale0"`)
	write("docker", `case "$1" in ps) exit 0 ;; inspect) [ "$4" = selfhost-vaultwarden ] && echo "exited|137|2026-11-12T07:14:00Z" && exit 0; exit 1 ;; esac; exit 1`)
	write("systemctl", `echo ActiveState=failed; echo Result=exit-code; echo Type=simple; echo RemainAfterExit=no; echo "InactiveEnterTimestamp=Thu 2026-11-12 08:20:11 CET"; echo ExecMainStatus=1`)
	run := func(script string) string {
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=" + dir}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	d := declared{Runs: []bridgeAnswer{shippedServices(t)}, Checks: []string{"http://127.0.0.1:8449/alive", "http://{tailnet}:8787/", "http://127.0.0.1:4533/ping"}}
	read := parseDeclared(run(declaredScript(d)), d)
	if len(read.notes) != 0 || len(read.rows["plugroot"]) != 1 || read.rows["plugroot"][0].State != "offline" {
		t.Fatalf("the integration through the script: %+v", read)
	}
	if read.checks["http://127.0.0.1:8449/alive"] != "000" || read.checks["http://{tailnet}:8787/"] != "303" || read.checks["http://127.0.0.1:4533/ping"] != "200" {
		t.Errorf("checks through the script: %v", read.checks)
	}
	services, checks := judgeDeclared("box", d, read, nil, nil)
	facts := parseStops(run(stopScript(services)))
	applyStops(&services[0], facts)
	findings := declaredFindings(services, checks)
	if len(findings) != 1 || findings[0].Key != "box/vaultwarden" || !strings.Contains(findings[0].Detail, "selfhost-vaultwarden exited with code 137, since 2026-11-12 ") || !strings.Contains(findings[0].Detail, "its check http://127.0.0.1:8449/alive does not answer") {
		t.Errorf("findings: %+v", findings)
	}
	units := parseStops(run(stopScript([]DeclaredService{{On: "user", Verdict: "stopped", Names: []string{"notes.service"}}})))
	if units["user|notes.service"].unit["ActiveState"] != "failed" {
		t.Errorf("a unit through the script: %+v", units)
	}
	// No curl on the device: said, nothing breaks. (Without the integration
	// is parseDeclared's: the script would find this machine's own.)
	empty := t.TempDir()
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(declaredScript(declared{Checks: d.Checks})))
	cmd.Env = []string{"PATH=" + empty, "HOME=" + empty}
	out, _ := cmd.Output()
	if r := parseDeclared(string(out), declared{}); r.checksNote != "curl is not installed" || len(r.checks) != 0 {
		t.Errorf("without curl: %+v (%s)", r, out)
	}
}

// The fleet file's declarations come from lmice fleet file, never a list
// here: each id in a device's runs is its component file; one that answers
// no services.status, or is turned off here, is not asked. When the fleet
// file cannot be read, that is said and nothing is judged.
func TestDeclarationsComeFromTheFleetFile(t *testing.T) {
	shippedComponents(t)
	setTestHome(t, t.TempDir())
	saved := declaredDevices
	defer func() { declaredDevices = saved }()
	declaredDevices = func() ([]fleetfile.Device, error) {
		return []fleetfile.Device{{Name: "homeserver", Runs: []string{"plugroot", "gitdcy", "nothing"}, Services: []string{"lmice-inbox"}, Checks: []string{"http://127.0.0.1:8449/alive"}, Files: []string{"~/x"}}, {Name: "sparebox"}}, nil
	}
	decls, err := fleetDeclarations()
	h := decls["homeserver"]
	if err != nil || len(h.Runs) != 1 || h.Runs[0].File != "plugroot" || h.Runs[0].Name != "Plugroot" || strings.Join(h.Unknown, " ") != "gitdcy nothing" || h.Checks[0] != "http://127.0.0.1:8449/alive" || h.Services[0] != "lmice-inbox" || len(decls["sparebox"].Runs) != 0 {
		t.Errorf("%v %+v", err, decls)
	}
	r := FleetServices{}
	addDeclared(&r, []machineServices{{m: Machine{ID: "homeserver"}, decl: h}}, nil, "homeserver", func(string) []Tweak { return nil }, nil)
	if !strings.Contains(r.Detail, "homeserver: the fleet file says it runs nothing, but no component file (components/nothing.toml) answers services.status") {
		t.Errorf("an id no integration answers for: %s", r.Detail)
	}
	os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".config", "linuxmice"), 0o755)
	os.WriteFile(filepath.Join(os.Getenv("HOME"), ".config", "linuxmice", "integrations.toml"), []byte("disabled = [\"plugroot\"]\n"), 0o600)
	if decls, _ := fleetDeclarations(); len(decls["homeserver"].Runs) != 0 || strings.Contains(strings.Join(decls["homeserver"].Unknown, " "), "plugroot") {
		t.Errorf("an integration turned off here was asked: %+v", decls["homeserver"])
	}
	declaredDevices = func() ([]fleetfile.Device, error) { return nil, errors.New("no fleet folder") }
	if _, err := fleetDeclarations(); err == nil {
		t.Error("an unread fleet file was not said")
	}
	r = FleetServices{}
	addDeclared(&r, nil, nil, "homeserver", func(string) []Tweak { return nil }, errors.New("no fleet folder"))
	if !strings.Contains(r.Detail, "the fleet file was not read: no fleet folder") || len(r.Findings) != 0 {
		t.Errorf("%+v", r)
	}
}

// addDeclared reads how the stopped ones stopped through stopsRun, and
// says a device whose declarations could not be read.
func TestAddDeclaredReadsOnlyWhatStopped(t *testing.T) {
	saved := stopsRun
	defer func() { stopsRun = saved }()
	var asked []string
	stopsRun = func(m Machine, this, script string) (string, error) {
		asked = append(asked, m.ID)
		return "stop=container|selfhost-vaultwarden|exited|0|2026-11-12T07:14:00Z\n", nil
	}
	stopped := `status=begin|plugroot
[{"id":"vaultwarden","name":"Vaultwarden","kind":"compose","state":"offline","detail":"selfhost-vaultwarden: exited","controls":["start"]}]
status=end|plugroot
`
	fine := strings.Replace(stopped, `"offline","detail":"selfhost-vaultwarden: exited"`, `"online","detail":"selfhost-vaultwarden: healthy"`, 1)
	runs := declared{Runs: []bridgeAnswer{shippedServices(t)}}
	reads := []machineServices{
		{m: Machine{ID: "homeserver"}, decl: runs, declaredScript: "x", declared: stopped},
		{m: Machine{ID: "sparebox"}, decl: runs, declaredScript: "x", declared: fine},
		{m: Machine{ID: "oldlaptop"}, decl: runs, declaredScript: "x", declaredErr: errors.New("oldlaptop: oldlaptop is offline")},
		{m: Machine{ID: "tvpc"}},
	}
	r := FleetServices{Devices: []FleetRead{{Device: "homeserver", Status: "ok"}, {Device: "sparebox", Status: "ok"}}}
	addDeclared(&r, reads, []Machine{{ID: "homeserver"}, {ID: "sparebox"}, {ID: "oldlaptop"}, {ID: "tvpc"}}, "homeserver", func(string) []Tweak { return nil }, nil)
	if len(asked) != 1 || asked[0] != "homeserver" {
		t.Errorf("asked how it stopped: %v", asked)
	}
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Detail, "selfhost-vaultwarden exited with code 0, since 2026-11-12 ") {
		t.Errorf("%+v", r.Findings)
	}
	if !strings.Contains(r.Detail, "oldlaptop's declared services were not read: oldlaptop: oldlaptop is offline") || !strings.Contains(r.Detail, "declared on homeserver and sparebox: 2 service(s), 1 stopped") {
		t.Errorf("detail: %s", r.Detail)
	}
}
