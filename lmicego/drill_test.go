package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// drillBox is a spare machine for a drill, faked: `env HOME=... PATH=...`
// stands in for SSH, and sudo, systemctl, docker, ufw, tailscale and
// plugroot are scripts that keep their state in files under state/ and log
// what they were asked.
type drillBox struct {
	t                                    *testing.T
	dir, home, state, nginx, pstate, bin string
	m                                    Machine
}

func newDrillBox(t *testing.T) *drillBox {
	t.Helper()
	shippedComponents(t)
	dir := t.TempDir()
	b := &drillBox{t: t, dir: dir, home: filepath.Join(dir, "home"), state: filepath.Join(dir, "state"), nginx: filepath.Join(dir, "nginx"), pstate: filepath.Join(dir, "root", "opt", "plugroot-state"), bin: filepath.Join(dir, "bin")}
	for _, d := range []string{b.home, b.state, b.nginx, b.bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := b.state
	fakes := map[string]string{
		"sudo": `[ "$1" = -n ] && shift
exec "$@"`,
		"systemctl": `d='` + s + `'; scope=system
[ "$1" = --user ] && { scope=user; shift; }
echo "$scope $*" >>"$d/systemctl.log"
case "$1" in
list-unit-files) [ -f "$d/$scope-enabled" ] && awk '{ print $1 " enabled enabled" }' "$d/$scope-enabled"; exit 0 ;;
is-enabled) grep -qxF "$3" "$d/$scope-enabled" 2>/dev/null ;;
is-active) exit 1 ;;
disable) [ -f "$d/fail-disable" ] && exit 1; grep -vxF "$3" "$d/$scope-enabled" >"$d/x"; mv "$d/x" "$d/$scope-enabled" ;;
esac`,
		"docker": `d='` + s + `'
case "$1" in
ps) cat "$d/containers" 2>/dev/null; true ;;
stop) echo "stop $2" >>"$d/docker.log"; grep -vxF "$2" "$d/containers" >"$d/x"; mv "$d/x" "$d/containers" ;;
esac`,
		"ufw": `d='` + s + `'
rule() { echo "ufw $*" | sed "s/ comment \(.*\)$/ comment '\1'/"; }
case "$1" in
show) echo "Added user rules (see 'ufw status' for running firewall):"; cat "$d/rules" 2>/dev/null ;;
delete) shift; r=$(rule "$@"); echo "delete $r" >>"$d/ufw.log"; grep -vxF "$r" "$d/rules" >"$d/x"; mv "$d/x" "$d/rules" ;;
route) [ "$2" = delete ] || exit 1; shift 2; r=$(rule route "$@"); echo "delete $r" >>"$d/ufw.log"; grep -vxF "$r" "$d/rules" >"$d/x"; mv "$d/x" "$d/rules" ;;
esac`,
		"tailscale": `d='` + s + `'
case "$*" in
"serve status --json") cat "$d/serve" 2>/dev/null ;;
*) echo "$*" >>"$d/tailscale.log" ;;
esac`,
		"plugroot": `d='` + s + `'
echo "$*" >>"$d/plugroot.log"
case "$*" in
"apply --dry-run") printf '%s\n' "dry run: no files or services will be changed" "would copy file /x/plugroot-backup-export.timer -> /etc/systemd/system/plugroot-backup-export.timer" "would copy file /x/plugroot-firewall -> /usr/local/sbin/plugroot-firewall" "would write system unit dashboard.service" "would write system unit plugroot-compose-stacks.service" ;;
"down all") exit 2 ;;
esac`,
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(b.bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b.m = Machine{ID: "box", Kind: "device", SSH: []string{"env", "HOME=" + b.home, "PATH=" + b.bin + ":/usr/bin:/bin", "LMICE_NGINX_CONF=" + b.nginx, "LMICE_DRILL_ROOT=" + filepath.Join(dir, "root"), "XDG_RUNTIME_DIR=" + dir}}
	return b
}

func (b *drillBox) write(name, text string) {
	b.t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(b.dir, name)), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.dir, name), []byte(text), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func (b *drillBox) read(name string) string {
	raw, _ := os.ReadFile(filepath.Join(b.dir, name))
	return string(raw)
}

func (b *drillBox) record() string {
	return filepath.Join(b.home, ".local/state/linuxmice/drill.record")
}

const lanSSH = "ufw allow in on wlp2s0b1 from 192.168.1.0/24 to any port 22 proto tcp comment 'lan-ssh'"

// before is a spare as one really was: its own units (sshd, Docker, the remote
// viewer, and Plugroot's backup timer from its days as the server), its
// LAN SSH rule, no sites, nothing served.
func (b *drillBox) before() {
	b.write("state/system-enabled", "docker.service\nssh.service\nplugroot-backup-export.timer\n")
	b.write("state/user-enabled", "rustopviewer.service\n")
	b.write("state/rules", lanSSH+"\n")
	b.write("state/serve", "{}\n")
}

// drill is what a server's drill leaves: Plugroot's stack and its units,
// a unit a package enabled on install (a driver's), a user service, nginx with one site, three rules (one a forwarding rule,
// deleted as ufw route delete), serve on 443, and two restored places, one
// of which had the spare's own copy before.
func (b *drillBox) drill() (identity, forgejo string) {
	b.write("state/system-enabled", "docker.service\nssh.service\nplugroot-backup-export.timer\ndashboard.service\nnginx.service\ntailscaled.service\nnvidia-suspend.service\n")
	b.write("state/user-enabled", "rustopviewer.service\nlinuxmice-identity.service\n")
	// What the drill's services steps enabled from the fleet entry; the
	// driver's unit a package enabled on install is not among them.
	b.write("home/.local/state/linuxmice/drill.enabled", "system|nginx.service\nuser|linuxmice-identity.service\nsystem|bad name; x\n")
	b.write("state/containers", "selfhost-forgejo\n")
	b.write("state/rules", lanSSH+"\nufw allow in on lmice0 to any port 3443 proto tcp comment 'lmice-https'\nufw allow in on wlp2s0b1 to any port 4533 proto tcp comment 'lan-navidrome'\nufw route allow in on tailscale0 comment 'lmice-tailnet-to-containers'\n")
	b.write("state/serve", `{"TCP":{"443":{"HTTPS":true},"2222":{"TCPForward":"127.0.0.1:2222"}},"Web":{"box.example.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3773"}}}}}`+"\n")
	b.write("nginx/lmice-forgejo.conf", "server { listen 3443 ssl; }\n")
	b.write("nginx/lmice-upgrade.conf", "map x y {}\n")
	identity = filepath.Join(b.home, ".config/linuxmice-identity")
	forgejo = filepath.Join(b.pstate, "services/forgejo/data")
	b.write("home/.config/linuxmice-identity/identity.env", "the drill's copy\n")
	b.write("home/.config/linuxmice-identity.pre-restore-20261108-101010/identity.env", "the spare's own\n")
	b.write("root/opt/plugroot-state/services/forgejo/data/gitea.db", "copy\n")
	f, err := os.OpenFile(b.record(), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		b.t.Fatal(err)
	}
	defer f.Close()
	f.WriteString("restored=" + identity + "|" + identity + ".pre-restore-20261108-101010\nrestored=" + forgejo + "|\nrestored=/opt|\n")
	return identity, forgejo
}

func TestADrillIsRecordedThenTornDownToTheStateBeforeIt(t *testing.T) {
	needsPOSIXShell(t)
	b := newDrillBox(t)
	b.before()
	// Read without a record: nothing to take down, and nothing written.
	r, err := drillReadOn(b.m, "here")
	if err != nil || r.record {
		t.Fatalf("a spare without a record: %+v %v", r, err)
	}
	if _, err := os.Stat(b.record()); err == nil {
		t.Fatal("the read wrote a record")
	}
	output, _, err := scriptOn(b.m, "here", drillScript("begin", "homeserver", "macbox"), "", 30*time.Second)
	if err != nil || !strings.Contains(output, "recorded="+b.record()) {
		t.Fatalf("begin: %q %v", output, err)
	}
	record := b.read("home/.local/state/linuxmice/drill.record")
	if _, err := os.Stat(filepath.Join(b.home, ".local/state/linuxmice/drill.enabled")); err != nil {
		t.Errorf("begin did not start the list of units the drill enables: %v", err)
	}
	for _, want := range []string{"role=homeserver\n", "from=macbox\n", "read=units-system\n", "unit=system|ssh.service\n", "read=units-user\n", "unit=user|rustopviewer.service\n", "read=containers\n", "read=ufw\n", "ufw=" + lanSSH + "\n", "read=sites\n", "read=serve\n", "serve={}\n"} {
		if !strings.Contains(record, want) {
			t.Errorf("the record lacks %q:\n%s", want, record)
		}
	}
	// A second begin keeps the record: it is the state before the first drill.
	output, _, _ = scriptOn(b.m, "here", drillScript("begin", "other", "macbox"), "", 30*time.Second)
	if !strings.HasPrefix(lineValues(output)["kept"], "homeserver|") || b.read("home/.local/state/linuxmice/drill.record") != record {
		t.Fatalf("a second begin: %q", output)
	}

	identity, forgejo := b.drill()
	// The timers the drill's first step turned off; a line that is no
	// unit is left out.
	b.write("home/.local/state/linuxmice/drill.timers-off", "system|lmice-omarchy-update.timer\nuser|lmice-tools.timer\nsystem|bad name; rm\n")
	os.MkdirAll(b.pstate, 0o755)
	r, err = drillReadOn(b.m, "here")
	if err != nil || !r.record {
		t.Fatalf("read: %+v %v", r, err)
	}
	d := drillDevice("box", r)
	p := d.Plan
	// Named, and left off: a standby must not run the nightly jobs.
	if want := []string{"system|lmice-omarchy-update.timer", "user|lmice-tools.timer"}; !slices.Equal(p.TimersOff, want) {
		t.Errorf("timers left off %q, want %q", p.TimersOff, want)
	}
	if plan := textDrill(DrillReport{Devices: []DrillDevice{d}}); !strings.Contains(plan, "timers left off    system|lmice-omarchy-update.timer, user|lmice-tools.timer: the drill turned them off at its start, and end does not turn them on") {
		t.Errorf("the plan does not name the timers:\n%s", plan)
	}
	if d.Status != "copy" || d.Role != "homeserver" || d.From != "macbox" || len(p.Stop) != 1 || p.Stop[0] != (DrillStop{ID: "plugroot", Name: "Plugroot", Line: "plugroot down all"}) {
		t.Fatalf("device: %+v", d)
	}
	// The units the integration's plan puts in place whatever the record
	// says (the backup timer was on before), the units enabled since; never
	// sshd, Docker, the spare's own viewer, or tailscaled.
	if want := []string{"system|dashboard.service", "system|nginx.service", "system|plugroot-backup-export.timer", "system|plugroot-compose-stacks.service", "user|linuxmice-identity.service"}; !slices.Equal(p.Units, want) {
		t.Errorf("units %q, want %q", p.Units, want)
	}
	if !slices.Equal(p.Containers, []string{"selfhost-forgejo"}) || !slices.Equal(p.Sites, []string{"forgejo"}) || !slices.Equal(p.Serve, []int{443}) || len(p.Rules) != 3 || slices.Contains(p.Rules, lanSSH) {
		t.Errorf("plan %+v", p)
	}
	if len(p.Restored) != 2 || p.Restored[0].Place != forgejo || p.Restored[1].Place != identity {
		t.Errorf("restored, the last first: %+v", p.Restored)
	}
	notes := strings.Join(p.Notes, "\n")
	if !strings.Contains(notes, "left on: system|tailscaled.service") || !strings.Contains(notes, "/opt|") || !strings.Contains(notes, "left enabled: system|nvidia-suspend.service (enabled since the drill began, not by the drill: a package's install)") || strings.Contains(notes, "older lmice") {
		t.Errorf("notes: %s", notes)
	}
	question := drillQuestion(d)
	for _, want := range []string{"Tear down homeserver's rebuild drill on box", "stop Plugroot's services", "disable 5 unit(s)", "delete 3 firewall rule(s)", "anything written to them since is lost", "and leave off the 2 timer(s) the drill turned off (lmice-omarchy-update.timer, lmice-tools.timer)"} {
		if !strings.Contains(question, want) {
			t.Errorf("the question lacks %q: %s", want, question)
		}
	}

	var removedSites []string
	old := drillHTTPSRemove
	drillHTTPSRemove = func(device, site string) error { removedSites = append(removedSites, device+" "+site); return nil }
	defer func() { drillHTTPSRemove = old }()
	d = endDrillOn(b.m, "here", d, time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC))
	if d.Status != "torn-down" || len(d.Failed) > 0 {
		t.Fatalf("teardown: %+v", d)
	}
	if !slices.Equal(removedSites, []string{"box forgejo"}) {
		t.Errorf("https remove: %q", removedSites)
	}
	if got := b.read("state/system-enabled"); got != "docker.service\nssh.service\ntailscaled.service\nnvidia-suspend.service\n" {
		t.Errorf("system units left on: %q", got)
	}
	if got := b.read("state/user-enabled"); got != "rustopviewer.service\n" {
		t.Errorf("user units left on: %q", got)
	}
	if got := b.read("state/rules"); got != lanSSH+"\n" {
		t.Errorf("rules left: %q", got)
	}
	if !strings.Contains(b.read("state/plugroot.log"), "down all") || !strings.Contains(b.read("state/docker.log"), "stop selfhost-forgejo") || b.read("state/tailscale.log") != "serve --https=443 off\n" {
		t.Errorf("plugroot %q docker %q tailscale %q", b.read("state/plugroot.log"), b.read("state/docker.log"), b.read("state/tailscale.log"))
	}
	if b.read("home/.config/linuxmice-identity/identity.env") != "the spare's own\n" {
		t.Error("the spare's own copy is not back in its place")
	}
	if _, err := os.Stat(forgejo); !os.IsNotExist(err) {
		t.Errorf("the restored copy is still there: %v", err)
	}
	if _, err := os.Stat(b.record()); !os.IsNotExist(err) {
		t.Error("the record was not moved aside")
	}
	if b.read("home/.local/state/linuxmice/drill.record.ended-20261108-120000") == "" {
		t.Error("the ended record is not kept")
	}
	if b.read("home/.local/state/linuxmice/drill.timers-off.ended-20261108-120000") == "" || b.read("home/.local/state/linuxmice/drill.timers-off") != "" {
		t.Error("the list of timers left off was not moved aside with the record")
	}
	if b.read("home/.local/state/linuxmice/drill.enabled.ended-20261108-120000") == "" || b.read("home/.local/state/linuxmice/drill.enabled") != "" {
		t.Error("the list of units the drill enabled was not moved aside with the record")
	}
	if log := b.read("state/systemctl.log"); strings.Contains(log, "nvidia-suspend") {
		t.Errorf("end touched a unit a package enabled:\n%s", log)
	}
	if log := b.read("state/systemctl.log"); strings.Contains(log, "lmice-omarchy-update.timer") || strings.Contains(log, "lmice-tools.timer") {
		t.Errorf("end touched a timer the drill turned off:\n%s", log)
	}
	for _, want := range []string{"stopped Plugroot's services", "disabled dashboard.service", "deleted 3 firewall rule(s)", "removed 2 restored cop(ies), put back 1", "turned tailscale serve off on port 443", "removed the HTTPS site forgejo"} {
		if !strings.Contains(d.Summary, want) {
			t.Errorf("the summary lacks %q: %s", want, d.Summary)
		}
	}
	text := textDrill(DrillReport{Devices: []DrillDevice{d}})
	if !strings.Contains(text, "box: homeserver's rebuild drill, begun ") || !strings.Contains(text, ": torn down") || !strings.Contains(text, "stays") {
		t.Errorf("text:\n%s", text)
	}
	// The teardown names what it left as it is, as its plan did: the
	// timers left off and the units a package enabled.
	for _, want := range []string{"timers left off    system|lmice-omarchy-update.timer, user|lmice-tools.timer: ", "left enabled: system|nvidia-suspend.service (enabled since the drill began, not by the drill: a package's install)", "left on: system|tailscaled.service"} {
		if !strings.Contains(text, want) {
			t.Errorf("the teardown's text lacks %q:\n%s", want, text)
		}
	}
}

// A step that fails leaves the record, so a second run finishes the rest;
// what the first run did is said as already there.
func TestATeardownThatFailsKeepsItsRecordAndASecondRunFinishes(t *testing.T) {
	needsPOSIXShell(t)
	b := newDrillBox(t)
	b.before()
	if output, _, err := scriptOn(b.m, "here", drillScript("begin", "homeserver", "macbox"), "", 30*time.Second); err != nil || !strings.Contains(output, "recorded=") {
		t.Fatalf("begin: %q %v", output, err)
	}
	b.drill()
	b.write("state/fail-disable", "")
	r, err := drillReadOn(b.m, "here")
	if err != nil {
		t.Fatal(err)
	}
	old := drillHTTPSRemove
	drillHTTPSRemove = func(device, site string) error { return errors.New("nginx refused") }
	defer func() { drillHTTPSRemove = old }()
	d := endDrillOn(b.m, "here", drillDevice("box", r), time.Now())
	if d.Status != "failed" || len(d.Failed) < 2 || !strings.Contains(d.Summary, "FAILED: lmice https remove forgejo -d box: nginx refused") {
		t.Fatalf("first run: %+v", d)
	}
	if _, err := os.Stat(b.record()); err != nil {
		t.Fatal("the record went although steps failed")
	}
	os.Remove(filepath.Join(b.state, "fail-disable"))
	drillHTTPSRemove = func(device, site string) error { return nil }
	r, _ = drillReadOn(b.m, "here")
	d = endDrillOn(b.m, "here", drillDevice("box", r), time.Now())
	if d.Status != "torn-down" || len(d.Failed) > 0 {
		t.Fatalf("second run: %+v", d)
	}
	if _, err := os.Stat(b.record()); !os.IsNotExist(err) {
		t.Error("the record stayed after the second run")
	}
	// The first run put the spare's own copy back; the second leaves it.
	if b.read("home/.config/linuxmice-identity/identity.env") != "the spare's own\n" || !strings.Contains(strings.Join(d.Done, "\n"), "disabled the system unit dashboard.service") {
		t.Errorf("second run: %q, done %q", b.read("home/.config/linuxmice-identity/identity.env"), d.Done)
	}
}

func TestADrillPlanComparesOnlyWhatWasRead(t *testing.T) {
	needsPOSIXShell(t)
	r := parseDrillRead(strings.Join([]string{
		"was.role=homeserver", "was.read=units-system", "was.unit=system|ssh.service", "was.read=ufw", "was.read=serve", "was.serve=not json",
		"now.read=units-system", "now.read=units-user", "now.unit=system|ssh.service", "now.unit=system|motehold.service", "now.unit=user|linuxmice-notes.service",
		"now.read=ufw", "now.ufw=ufw allow 22; rm -rf /", "now.ufw=ufw allow in on lmice0 to any port 7443 proto tcp comment 'lmice-https'", "now.ufw=ufw allow from 172.21.0.0/16 to any port 8443 proto tcp comment 'x'y'",
		"now.read=serve", "now.serve={\"TCP\":{\"443\":{\"HTTPS\":true}}}", "now.read=containers", "now.container=selfhost-ntfy",
		"was.restored=/home/sam/.config/linuxmice-identity|/home/sam/.config/linuxmice-identity.pre-restore-20261108-1", "was.restored=/home/sam|", "was.restored=/opt/plugroot-state/.env|/etc/passwd",
		"done=ok",
	}, "\n"))
	p := planDrill(r)
	if !slices.Equal(p.Units, []string{"system|motehold.service"}) {
		t.Errorf("units: user units were not read before, so only system ones: %q", p.Units)
	}
	if !strings.Contains(strings.Join(p.Notes, "\n"), "this drill has no list of the units it enabled (begun by an older lmice), so every unit enabled since the record is disabled") {
		t.Errorf("a drill without its list is not named: %q", p.Notes)
	}
	if !slices.Equal(p.Rules, []string{"ufw allow in on lmice0 to any port 7443 proto tcp comment 'lmice-https'"}) {
		t.Errorf("rules: %q", p.Rules)
	}
	if len(p.Containers) != 0 || len(p.Serve) != 0 {
		t.Errorf("containers and serve were not read before: %+v", p)
	}
	if len(p.Restored) != 1 || p.Restored[0].Place != "/home/sam/.config/linuxmice-identity" {
		t.Errorf("restored: %+v", p.Restored)
	}
	notes := strings.Join(p.Notes, "\n")
	for _, want := range []string{"user units: not read before the drill", "containers: not read before the drill", "tailscale serve ports: not read before the drill", "is left as it is: ufw allow 22; rm -rf /", "comment 'x'y'", "/home/sam|", "/etc/passwd"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if ports, ok := servePorts(`{"TCP":{"443":{"HTTPS":true},"10000":{"HTTPS":true},"2222":{"TCPForward":"x"}},"Web":{"h.ts.net:8443":{}}}`); !ok || !slices.Equal(ports, []int{443, 8443, 10000}) {
		t.Errorf("serve ports %v %v", ports, ok)
	}
	if ports, ok := servePorts(""); !ok || len(ports) != 0 {
		t.Errorf("no serve config: %v %v", ports, ok)
	}
}

func TestDrillWordsAndScripts(t *testing.T) {
	for _, args := range [][]string{{"--as"}, {"--as", "-x"}, {"--why", "two\nlines"}, {"extra"}} {
		if _, _, err := drillWords(args, "u"); err == nil {
			t.Errorf("%q was taken", args)
		}
	}
	if role, why, err := drillWords([]string{"--as", "homeserver", "--why", " standby for the move "}, "u"); err != nil || role != "homeserver" || why != "standby for the move" {
		t.Errorf("%q %q %v", role, why, err)
	}
	if err := runDrill(cli.Options{Rest: []string{"stop"}}, nil); err == nil || cli.ExitCode(err) != 2 {
		t.Errorf("an unknown verb: %v", err)
	}
	p := DrillPlan{Stop: []DrillStop{{ID: "plugroot", Name: "Plugroot", Line: "plugroot down all"}}, Units: []string{"system|a.service"}, Rules: []string{"ufw allow in on lmice0 to any port 3443 proto tcp comment 'lmice-https'"}, Serve: []int{443}, Restored: []RestoredPlace{{Place: "/opt/plugroot-state/.env", Aside: "/opt/plugroot-state/.env.pre-restore-20261108-1"}}}
	for name, script := range map[string]string{"begin": drillScript("begin", "homeserver", "macbox"), "read": drillScript("read", "", ""), "end": drillEndText(p, time.Now())} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
	// The read branch changes nothing: only begin writes, and only the record.
	read := drillProbe[strings.Index(drillProbe, "\nread)"):]
	for _, word := range []string{" mv ", " rm ", ">>", "disable", "delete"} {
		if strings.Contains(read, word) {
			t.Errorf("the read holds %q", word)
		}
	}
}
