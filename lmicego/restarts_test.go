package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeFiles writes files under root, each path relative to it.
func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// runScripts runs scripts with sh as a probe does, with env added.
func runScripts(t *testing.T, script string, env ...string) string {
	t.Helper()
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(script))
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sh: %v\n%s", err, out)
	}
	return string(out)
}

// A script a unit names is read through sudo -n only when this account
// cannot read it and cannot tell it is not there: a removed program (its
// folders gone too) asks sudo nothing; a file it may not read, or one in a
// folder it may not look into, still goes through sudo.
func TestAScriptThatIsNotThereIsNeverAskedOfSudo(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	start := strings.Index(actorsScript, "ar_read() {")
	gone := strings.Index(actorsScript, "ar_gone() {")
	end := gone + strings.Index(actorsScript[gone:], "\n}\n") + 3
	if start < 0 || gone < start {
		t.Fatal("actors.sh lacks ar_read or ar_gone")
	}
	dir, bin := t.TempDir(), t.TempDir()
	asked := filepath.Join(bin, "asked")
	os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" >> "+asked+"\nexit 1\n"), 0o755)
	locked, closed := filepath.Join(dir, "locked.sh"), filepath.Join(dir, "closed")
	os.WriteFile(locked, []byte("#!/bin/sh\n"), 0o000)
	os.Mkdir(closed, 0o600)
	t.Cleanup(func() { os.Chmod(closed, 0o700) })
	os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "dangling"))
	for path, want := range map[string]string{
		filepath.Join(dir, "removed/.venv/bin/python"): "",
		filepath.Join(dir, "gone.sh"):                  "",
		locked:                                         "-n cat -- " + locked + "\n",
		filepath.Join(closed, "x.sh"):                  "-n cat -- " + filepath.Join(closed, "x.sh") + "\n",
		filepath.Join(dir, "dangling"):                 "-n cat -- " + filepath.Join(dir, "dangling") + "\n",
	} {
		os.Remove(asked)
		cmd := exec.Command("sh", "-c", "AR=\n"+actorsScript[start:end]+"ar_read \"$1\" >/dev/null; true", "sh", path)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", path, err, out)
		}
		if got, _ := os.ReadFile(asked); string(got) != want {
			t.Errorf("%s: sudo asked %q, want %q", path, got, want)
		}
	}
}

// The actor scan reads a unit's Exec lines and the scripts they run, and
// lets out only the action and its target: never a script's line, not a
// command that only looks (is-active, show, inspect), not one in a comment
// or in quotes, never a secret.
func TestActorsAreReadFromUnitsAndScriptsWithoutTheirText(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"etc/systemd/system/watch.service": "[Service]\nType=oneshot\nExecStart=/usr/local/sbin/watch --quiet\n",
		"etc/systemd/system/watch.timer":   "[Timer]\nOnUnitActiveSec=30s\n",
		"usr/local/sbin/watch": `#!/bin/sh
TOKEN=abc123secretvalue
log() { logger -t watch -- "$*"; }
if systemctl is-active --quiet tailscaled.service; then :; fi
connection=$(nmcli -g GENERAL.CONNECTION device show "$iface" 2>/dev/null || true)
# systemctl restart commented.service
log warning "rustdesk.service is not active; restarting it"
echo "please reboot"
timeout 30s systemctl restart tailscaled.service >/dev/null 2>&1 || true
sudo -n systemctl try-restart rustdesk.service
nmcli device disconnect "$iface" >/dev/null 2>&1 || true
state=$(docker inspect -f '{{.State.Status}}' "$c")
docker restart hbbr hbbs >/dev/null 2>&1
docker start "$container"
kill -0 "$pid" 2>/dev/null && pkill -f /opt/app/bin/rustdesk
ip link set dev eno1 down
curl -H "Authorization: Bearer $TOKEN" https://example.invalid/
`,
		"etc/systemd/system/backup.service":                 "[Service]\nExecStart=/bin/sh -c 'systemctl stop \"$svc\"; reboot'\n",
		"etc/systemd/system/docker.service.d/override.conf": "[Service]\nExecStartPost=/usr/bin/systemctl restart bar.service\n",
		"etc/systemd/system/quiet.service":                  "[Service]\nExecStart=/usr/bin/sleep 5\n",
		"home/.config/systemd/user/mine.service":            "[Service]\nExecStart=/bin/sh -c \"systemctl --user restart foo.service\"\nSyslogIdentifier=minelog\n",
	})
	out := runScripts(t, actorsScript+"\ncat \"$ACTS\"; rm -f \"$ACTS\"\n", "ACTORS_ROOT="+root)
	for _, leak := range []string{"abc123secret", "TOKEN", "Bearer", "please", "commented", "is not active", "GENERAL"} {
		if strings.Contains(out, leak) {
			t.Fatalf("the scan let %q out:\n%s", leak, out)
		}
	}
	set := actorsInRaw(out)
	got := map[string]bool{}
	for _, a := range set.acts {
		got[a.Scope+" "+a.Unit+" "+a.Verb+" "+a.Target] = true
		if a.Unit == "watch.service" && a.Via != "/usr/local/sbin/watch" {
			t.Errorf("via %q", a.Via)
		}
	}
	want := []string{
		"system watch.service restart tailscaled",
		"system watch.service restart rustdesk",
		"system watch.service network the network connection",
		"system watch.service container-restart hbbr",
		"system watch.service container-restart hbbs",
		"system watch.service container-start ?",
		"system watch.service kill-process rustdesk",
		"system watch.service link eno1",
		"system backup.service stop ?",
		"system backup.service reboot the machine",
		"system docker.service restart bar",
		"user mine.service restart foo",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("no %q in\n%s", w, out)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d acts, want %d:\n%s", len(got), len(want), out)
	}
	if set.triggers["system:watch.timer"] != "watch.service" {
		t.Errorf("triggers %v", set.triggers)
	}
	if on := actsOn(set.of("system", "watch.timer")); strings.Join(on, ", ") != "tailscaled, rustdesk, the network connection, network link eno1, containers hbbr and hbbs (and one named in a variable), process rustdesk" {
		t.Errorf("acts on %q", on)
	}
	// The names its lines carry, for the journal read.
	for _, name := range []string{"watch.service\tsystem\twatch", "mine.service\tuser\tminelog"} {
		if !strings.Contains(out, name) {
			t.Errorf("no name %q in\n%s", name, out)
		}
	}
	if strings.Contains(out, "quiet") {
		t.Errorf("a unit that acts on nothing is no actor:\n%s", out)
	}
}

func TestActsAreSaidInWords(t *testing.T) {
	acts := []Act{
		{Verb: "restart", Target: "tailscaled"}, {Verb: "restart", Target: "rustdesk"},
		{Verb: "network", Target: "the network connection"},
		{Verb: "container-restart", Target: "hbbr"}, {Verb: "container-restart", Target: "hbbs"},
		{Verb: "container-start", Target: "?"},
	}
	if got := actsSay(acts, 0); got != "restarts tailscaled and rustdesk, reconnects the network, restarts containers hbbr and hbbs and starts a container named in a variable" {
		t.Errorf("%q", got)
	}
	if got := actsSay(acts, 2); got != "restarts tailscaled and rustdesk, reconnects the network and more" {
		t.Errorf("%q", got)
	}
	if got := actsSay([]Act{{Verb: "stop", Target: "?"}, {Verb: "reboot", Target: "the machine"}}, 0); got != "stops a unit named in a variable and reboots the machine" {
		t.Errorf("%q", got)
	}
}

// jsonLine is one entry as journalctl -o json writes it.
func jsonLine(at time.Time, sinceBoot time.Duration, fields ...string) string {
	parts := []string{fmt.Sprintf(`"__REALTIME_TIMESTAMP":"%d"`, at.UnixMicro()), fmt.Sprintf(`"__MONOTONIC_TIMESTAMP":"%d"`, sinceBoot.Microseconds())}
	for i := 0; i+1 < len(fields); i += 2 {
		parts = append(parts, fmt.Sprintf(`%q:%q`, fields[i], fields[i+1]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

const (
	stoppedID   = "9d1aaa27d60140bd96365438aad20286"
	scheduledID = "5eb03494b6584870a536b337290809b3"
)

// The restart read counts a service's restart jobs and systemd's own
// restarts, names the actor that logged just before, folds the restarts
// that spread from a unit it is part of, leaves out package runs and the
// first minutes after a boot, and lets out no log line.
func TestRestartsAreCountedWithWhoDidThem(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	day := func(n int, hour, minute int) time.Time {
		d := now.AddDate(0, 0, -n)
		return time.Date(d.Year(), d.Month(), d.Day(), hour, minute, 0, 0, time.Local)
	}
	up := 48 * time.Hour
	var journal []string
	// The watchdog says something, then restarts tailscaled; rustdesk is part
	// of tailscaled and restarts with it. Six days, each later in the day.
	for n := 1; n <= 6; n++ {
		at := day(n, 10+n, 0)
		journal = append(journal,
			jsonLine(at.Add(-2*time.Second), up, "SYSLOG_IDENTIFIER", "watch", "MESSAGE", "restarting tailscaled, secret=hunter2"),
			jsonLine(at, up, "MESSAGE_ID", stoppedID, "UNIT", "rustdesk.service", "JOB_TYPE", "restart", "_SYSTEMD_UNIT", "init.scope"),
			jsonLine(at.Add(time.Second), up, "MESSAGE_ID", stoppedID, "UNIT", "tailscaled.service", "JOB_TYPE", "restart"),
		)
	}
	pkgAt := day(3, 6, 30)
	journal = append(journal,
		// During a package run: not counted.
		jsonLine(pkgAt.Add(time.Minute), up, "MESSAGE_ID", stoppedID, "UNIT", "tailscaled.service", "JOB_TYPE", "restart"),
		// Two minutes after a boot: not counted.
		jsonLine(day(2, 8, 0), 2*time.Minute, "MESSAGE_ID", stoppedID, "UNIT", "tailscaled.service", "JOB_TYPE", "restart"),
		// A stop is no restart (at shutdown, by a person).
		jsonLine(day(2, 9, 0), up, "MESSAGE_ID", stoppedID, "UNIT", "tailscaled.service", "JOB_TYPE", "stop"),
		// systemd's own restarts of a crashing service.
		jsonLine(day(1, 9, 0), up, "MESSAGE_ID", scheduledID, "UNIT", "app.service"),
		jsonLine(day(1, 9, 1), up, "MESSAGE_ID", scheduledID, "UNIT", "app.service"),
		// The same time every night: a schedule's.
		jsonLine(day(1, 0, 0), up, "MESSAGE_ID", stoppedID, "UNIT", "cups.service", "JOB_TYPE", "restart"),
		jsonLine(day(2, 0, 1), up, "MESSAGE_ID", stoppedID, "UNIT", "cups.service", "JOB_TYPE", "restart"),
		jsonLine(day(3, 0, 0), up, "MESSAGE_ID", stoppedID, "UNIT", "cups.service", "JOB_TYPE", "restart"),
		jsonLine(day(4, 0, 2), up, "MESSAGE_ID", stoppedID, "UNIT", "cups.service", "JOB_TYPE", "restart"),
		// A network reconnect right after the watchdog spoke.
		jsonLine(day(5, 20, 0), up, "SYSLOG_IDENTIFIER", "watch", "MESSAGE", "cycling the connection"),
		jsonLine(day(5, 20, 0).Add(3*time.Second), up, "SYSLOG_IDENTIFIER", "NetworkManager", "MESSAGE", `<info> audit: op="device-disconnect" interface="eno1" pid=4 uid=0 result="success"`),
		// Outside the window.
		jsonLine(day(9, 12, 0), up, "MESSAGE_ID", stoppedID, "UNIT", "tailscaled.service", "JOB_TYPE", "restart"),
	)
	dpkg := fmt.Sprintf("%s startup archives unpack\n%s status installed tailscale:amd64 1.90\n",
		pkgAt.Format("2006-01-02 15:04:05"), pkgAt.Add(40*time.Second).Format("2006-01-02 15:04:05"))
	deps := "Id=rustdesk.service\nPartOf=tailscaled.service\nBindsTo=\nRequires=\n\nRequires=\nId=tailscaled.service\n"
	writeFiles(t, dir, map[string]string{"journal.json": strings.Join(journal, "\n") + "\n", "dpkg.log": dpkg, "deps": deps})
	root := filepath.Join(dir, "root")
	writeFiles(t, root, map[string]string{
		"etc/systemd/system/watch.service": "[Service]\nExecStart=/usr/local/sbin/watch\n",
		"etc/systemd/system/watch.timer":   "[Timer]\nOnUnitActiveSec=30s\n",
		"usr/local/sbin/watch":             "#!/bin/sh\nsystemctl restart tailscaled.service\nnmcli connection up \"$c\"\n",
	})
	out := runScripts(t, actorsScript+restartScript(7),
		"ACTORS_ROOT="+root, "RESTARTS_FIXTURE="+filepath.Join(dir, "journal.json"),
		"RESTARTS_DPKG="+filepath.Join(dir, "dpkg.log"), "RESTARTS_DEPS="+filepath.Join(dir, "deps"))
	for _, leak := range []string{"hunter2", "restarting", "cycling", "eno1"} {
		if strings.Contains(out, leak) {
			t.Fatalf("the read let %q out:\n%s", leak, out)
		}
	}
	read := parseRestartRead(out, 7)
	if read.Status != "ok" {
		t.Fatalf("status %q:\n%s", read.Status, out)
	}
	h := judgeRestarts(read, actorsInRaw(out))
	ts := h.units["tailscaled.service"]
	if ts == nil || ts.Count != 6 || ts.By["watch.service"] != 6 || ts.Packages != 1 || strings.Join(ts.With, ",") != "rustdesk.service" || ts.Daily {
		t.Fatalf("tailscaled %+v\n%s", ts, out)
	}
	if rd := h.units["rustdesk.service"]; rd == nil || rd.Count != 0 || strings.Join(rd.Followed, ",") != "tailscaled.service" {
		t.Fatalf("rustdesk %+v", rd)
	}
	if app := h.units["app.service"]; app == nil || app.Count != 2 || app.By["systemd"] != 2 {
		t.Fatalf("app %+v", app)
	}
	if cups := h.units["cups.service"]; cups == nil || cups.Count != 4 || !cups.Daily || cups.By[""] != 4 {
		t.Fatalf("cups %+v", cups)
	}
	// Six restarts and one reconnect: seven times it acted.
	if n := len(h.acted["system:watch.service"]); n != 7 {
		t.Fatalf("acted %d: %v", n, h.acted)
	}
	if who := whoSays(ts); who != "by watch.service" {
		t.Errorf("who %q", who)
	}

	// lmice events: over the limit is a warning naming who did it; a
	// schedule's restarts and fewer than the limit are listed only.
	events := restartEvents("box", out, 5, 7)
	got := map[string]Event{}
	for _, e := range events {
		got[e.Key] = e
	}
	if e := got["tailscaled.service"]; !e.Attention || e.Title != "box: tailscaled.service restarted 6 times in 7 days, by watch.service" ||
		!strings.Contains(e.Detail, "Restarted with it: rustdesk.service.") || !strings.Contains(e.Detail, "Not counted: 1 during package upgrades.") ||
		!strings.Contains(e.Fix, "lmice services logs tailscaled.service --device box") || !strings.Contains(e.Fix, "lmice tweaks --device box shows what watch.service is") {
		t.Errorf("tailscaled %+v", e)
	}
	if e := got["cups.service"]; e.Attention || !strings.Contains(e.Parts, "same time of day") {
		t.Errorf("cups %+v", e)
	}
	if e := got["app.service"]; e.Attention {
		t.Errorf("app %+v", e)
	}
	if _, ok := got["rustdesk.service"]; ok {
		t.Errorf("rustdesk restarted only with tailscaled: %+v", got["rustdesk.service"])
	}
	// The same unit over systemd's own 24-hour count is one item, not two.
	merged := withRestarts([]Event{{Rule: "unit-restart", Key: "tailscaled.service", Attention: true, Title: "x"}}, events)
	if merged[0].Attention {
		t.Errorf("unit-restart kept its attention: %+v", merged[0])
	}

	// lmice services logs: the history first, each restart with its cause.
	text := historyText("box", "tailscaled.service", ts, 7, read)
	for _, want := range []string{"box: tailscaled.service restarted 6 time(s) in the last 7 days", "by watch.service (it logged just before", "during a package upgrade (not counted)", "restarted with it: rustdesk.service", "--- recent log lines:"} {
		if !strings.Contains(text, want) {
			t.Errorf("history has no %q:\n%s", want, text)
		}
	}
}

// A machine whose journal this account cannot read says so, and nothing
// is counted.
func TestRestartsSayWhenTheJournalIsNotRead(t *testing.T) {
	h := judgeRestarts(parseRestartRead("rjournal=no-access\n", 7), actorSet{})
	if len(h.units) != 0 || h.read.Status != "no-access" {
		t.Fatalf("%+v", h)
	}
	if events := restartEvents("box", "rjournal=no-access\n", 5, 7); len(events) != 0 {
		t.Fatalf("%+v", events)
	}
	// Malformed lines are skipped, a name that is no unit name too.
	read := parseRestartRead("rjournal=ok\nrst=x|a.service|job\nrst=5|a b|job\nrst=5|ok.service|job\nract=1|x\n", 7)
	if len(read.restarts) != 1 || len(read.acted) != 0 {
		t.Fatalf("%+v", read)
	}
}

func TestRestartSettingsComeFromAttentionToml(t *testing.T) {
	for text, want := range map[string][2]int{
		"":                                     {5, 7},
		"restart_limit = 3\nrestart_days = 14": {3, 14},
		"restart_limit = 0\nrestart_days = 99": {5, 7},
		"restart_limit = 8 # quieter\n":        {8, 7},
		"[[server]]\nrestart_limit = 2\n":      {5, 7},
		"notify = \"x\"\nrestart_days=3\n":     {5, 3},
	} {
		limit, days := restartSettingsFrom(text)
		if limit != want[0] || days != want[1] {
			t.Errorf("%q: %d %d, want %v", text, limit, days, want)
		}
	}
}

// In lmice tweaks a group with a unit that acts on others comes first, the
// most active first, with what it acts on and how often; nothing explains
// it, so it is a warning (Attention reads actors).
func TestTweaksPutActorsFirstWithWhatTheyDo(t *testing.T) {
	changes := []Change{
		{Kind: "file", Item: "/etc/a-big/one.conf"}, {Kind: "file", Item: "/etc/a-big/two.conf"},
		{Kind: "file", Item: "/etc/systemd/system/plug-backup.service"}, {Kind: "file", Item: "/usr/local/sbin/plug-backup", path: "/usr/local/sbin/plug-backup"},
		{Kind: "file", Item: "/etc/systemd/system/plug-web.service"},
		{Kind: "file", Item: "/etc/systemd/system/watch.service"}, {Kind: "file", Item: "/etc/systemd/system/watch.timer"},
		{Kind: "file", Item: "/usr/local/sbin/watch"},
		{Kind: "file", Item: "/etc/systemd/system/known.service"},
	}
	actors := actorSet{
		acts: []Act{
			{Unit: "watch.service", Scope: "system", Verb: "restart", Target: "tailscaled", Via: "/usr/local/sbin/watch"},
			{Unit: "watch.service", Scope: "system", Verb: "network", Target: "the network connection", Via: "/usr/local/sbin/watch"},
			{Unit: "plug-backup.service", Scope: "system", Verb: "stop", Target: "?", Via: "/usr/local/sbin/plug-backup"},
			{Unit: "known.service", Scope: "system", Verb: "restart", Target: "x", Via: "unit"},
		},
		triggers: map[string]string{"system:watch.timer": "watch.service"},
	}
	withActs(changes, actors)
	if on := strings.Join(changes[6].ActsOn, ", "); on != "tailscaled, the network connection" {
		t.Fatalf("the timer acts on %q", on)
	}
	if on := strings.Join(changes[7].ActsOn, ", "); on != "tailscaled, the network connection" {
		t.Fatalf("the script acts on %q", on)
	}
	mt := MachineTweaks{Tweaks: []TweakState{{Tweak: Tweak{Name: "known", Units: []string{"known"}}}}}
	explain(&mt, []Tweak{{Name: "known", Units: []string{"known"}}}, changes, nil)
	read := restartRead{Status: "ok", acted: map[string][]int64{}}
	// The backup acted more often, the watch reaches further (a restart and
	// the network against a stop): the watch comes first.
	h := restartHistory{read: read, acted: map[string][]int64{"system:watch.service": {1, 2, 3}, "system:plug-backup.service": {1, 2, 3, 4, 5, 6, 7}}}
	mt.Actors = actorsOf("box", changes, actors, h, 7)
	actorsFirst(mt.Unexplained, mt.Actors)
	if g := mt.Unexplained[0].Group; g != "watch" {
		t.Fatalf("first group %q: %+v", g, mt.Unexplained)
	}
	if g := mt.Unexplained[3].Group; g != "plug" {
		t.Fatalf("then %q: %+v", g, mt.Unexplained)
	}
	if on := strings.Join(mt.Tweaks[0].ActsOn, ", "); on != "x" {
		t.Errorf("the tweak acts on %q", on)
	}
	var watch, known *Actor
	for i := range mt.Actors {
		switch mt.Actors[i].Unit {
		case "watch.service":
			watch = &mt.Actors[i]
		case "known.service":
			known = &mt.Actors[i]
		}
	}
	if watch == nil || watch.Explained || watch.Acted != 3 || watch.Timer != "watch.timer" ||
		watch.Title != "box: a timer added by hand (watch) restarts tailscaled and reconnects the network; it did so 3 times in 7 days" ||
		!strings.Contains(watch.Fix, "lmice tweaks note NAME --device box --what TEXT [--why TEXT] --unit watch --path /usr/local/sbin/watch") {
		t.Fatalf("watch %+v", watch)
	}
	if known == nil || !known.Explained || known.Owner != "tweak known" {
		t.Fatalf("known %+v", known)
	}
	text := textGroups(mt.Unexplained, mt.Actors, 7)
	if !strings.Contains(text, "      acts on: tailscaled, the network connection; the journal shows it acting 3 time(s) in 7 days") {
		t.Errorf("%s", text)
	}
}

// What the unit script prints before its marker is the restart history,
// never a log line.
func TestTheRestartHistoryIsNoLogLine(t *testing.T) {
	out := "runs\tacts\tw.service\tsystem\trestart\tx\tunit\nrjournal=ok\nrwin=1|2|1|0\nrst=5|x.service|job\nrdeploy=6|x.service\nkind=system\nrst=a log line\n"
	kind, lines, err := unitAnswer(out)
	if err != nil || kind != "system" || strings.Join(lines, "|") != "rst=a log line" {
		t.Fatalf("%q %q %v", kind, lines, err)
	}
	if facts := restartFacts(out); !strings.Contains(facts, "rst=5|x.service|job") || strings.Contains(facts, "a log line") {
		t.Fatalf("%q", facts)
	}
	if unitOf("tailscaled") != "tailscaled.service" || unitOf("x.timer") != "x.timer" || unitOf("getty@tty1") != "getty@tty1.service" {
		t.Fatal("unitOf")
	}
}

func TestTheNewScriptsAreValidSh(t *testing.T) {
	for name, script := range map[string]string{"describe": describeScript(), "restarts": actorsScript + restartScript(7), "logs": unitScript("x", "logs", 5)} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: sh -n: %v %s", name, err, out)
		}
	}
}

func TestDeployMarkersExcludeOnlyTheirNearestRestart(t *testing.T) {
	raw := `rjournal=ok
rst=100|app.service|job
rst=105|app.service|job
rst=106|app.service|auto
rst=107|app.service|stop
rst=108|other.service|job
rst=200|app.service|job
rst=300|app.service|job
rst=400|app.service|job
ract=100|watch.service|system
ract=200|watch.service|system
ract=300|watch.service|system
ract=400|watch.service|system
rdeploy=110|app.service
rdeploy=110|app.service
rdeploy=111|app.service
rdeploy=210|app.service
rdeploy=311|app.service
rdeploy=399|app.service
rdeploy=400|invalid unit
`
	actors := actorSet{acts: []Act{{Unit: "watch.service", Scope: "system", Verb: "restart", Target: "app.service"}}}
	read := parseRestartRead(raw, 7)
	h := judgeRestarts(read, actors)
	u := h.units["app.service"]
	if u == nil || u.Count != 4 || len(u.Restarts) != 6 || len(h.acted["system:watch.service"]) != 3 {
		t.Fatalf("unit %+v, acted %v", u, h.acted)
	}
	if !u.Restarts[1].Deployment || !u.Restarts[3].Deployment || u.Restarts[0].Deployment || u.Restarts[2].Deployment || u.Restarts[4].Deployment || u.Restarts[5].Deployment {
		t.Fatalf("restarts %+v", u.Restarts)
	}
	if other := h.units["other.service"]; other == nil || other.Count != 1 {
		t.Fatalf("other %+v", other)
	}
	if text := historyText("box", "app.service", u, 7, read); !strings.Contains(text, "during a deployment (not counted)") {
		t.Fatalf("history %s", text)
	}
	data, err := json.Marshal(u.Restarts[1])
	if err != nil || !strings.Contains(string(data), `"deployment":true`) {
		t.Fatalf("JSON %s: %v", data, err)
	}
}

func TestDeployJournalNeedsRootInstallerAndHealthyInstance(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	now := time.Now().Unix()
	line := func(uid, installer, message string) string {
		return fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d000000","_UID":"%s","_SYSTEMD_UNIT":"%s","MESSAGE":"%s"}`, now, uid, installer, message)
	}
	const ok = "install.sh: web@demo answers on /private/socket"
	writeFiles(t, dir, map[string]string{"journal": strings.Join([]string{
		line("0", "web-install.service", ok),
		line("1000", "web-install.service", ok),
		line("0", "other-install.service", ok),
		line("0", "web-install.service", "install.sh: web@demo does not answer"),
	}, "\n") + "\n"})
	out := runScripts(t, restartScript(7), "RESTARTS_FIXTURE="+filepath.Join(dir, "journal"))
	if strings.Count(out, "rdeploy=") != 1 || !strings.Contains(out, fmt.Sprintf("rdeploy=%d|web@demo.service\n", now)) || strings.Contains(out, "/private") {
		t.Fatal(out)
	}
	raw := out
	for i := 0; i < 6; i++ {
		raw += fmt.Sprintf("rst=%d|web@demo.service|job\n", now-int64(i)*30)
	}
	check := func(want int, warn bool) {
		t.Helper()
		events := restartEvents("box", raw, 5, 7)
		if len(events) != 1 || events[0].Count != want || events[0].Attention != warn {
			t.Fatalf("events %+v", events)
		}
	}
	check(5, false)
	raw += fmt.Sprintf("rst=%d|web@demo.service|auto\n", now)
	check(6, true)
}
