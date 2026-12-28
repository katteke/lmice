package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

// The test ported from the Rust services (once crates/lmice/src/features/
// ops.rs), then the refused inputs, the lookup order, the shell
// and Go probes side by side, the reach (a server, a Windows PC, one that is
// offline or locked), the JSON and text as they were, and the change log.
// Every systemctl, docker, journalctl and sudo here is a stub on PATH: no
// test restarts or reads a real service, except the one that lists this
// machine's own with both probes.

// serviceStubs puts stub systemctl, docker, journalctl, sudo and lmice
// first on PATH and returns the file each stub notes its call in. The
// stubs answer from the environment: SYSTEM_UNITS, USER_UNITS and
// CONTAINERS are the names that exist, DOCKER_PS what `docker ps -a`
// prints, DOCKER_REFUSES makes docker need sudo, NO_BATCH makes
// is-active and is-enabled answer only one unit per call, FAIL_RESTART
// makes a restart fail.
func serviceStubs(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	stubs := map[string]string{
		"systemctl": `echo "systemctl $*" >> "$STUB_LOG"
scope=system; [ "$1" = --user ] && { scope=user; shift; }
units=$SYSTEM_UNITS; [ $scope = user ] && units=$USER_UNITS
has() { for u in $units; do [ "$u" = "$1" ] && return 0; done; return 1; }
verb=$1; shift
case "$verb" in
  cat) has "$1" ;;
  restart) [ -n "$FAIL_RESTART" ] && { echo "Failed to restart $1: Access denied" >&2; exit 1; }; exit 0 ;;
  is-active|is-enabled)
    if [ -n "$NO_BATCH" ] && [ $# -gt 1 ]; then echo "Failed to get unit file state for $2" >&2; set -- "$1"; fi
    for u; do
      case "$verb:$u" in
        is-active:*.timer) echo active ;; is-active:bad*) echo failed ;; is-active:*) echo inactive ;;
        is-enabled:*.timer) echo enabled ;; is-enabled:*) echo static ;;
      esac
    done ;;
  --failed) [ $scope = system ] && printf 'bad.service loaded failed failed Bad\n\n  gone.timer loaded failed failed Gone\n' ;;
esac`,
		"docker": `echo "docker $*" >> "$STUB_LOG"
if [ -n "$DOCKER_REFUSES" ] && [ -z "$AS_ROOT" ]; then echo "permission denied" >&2; exit 1; fi
case "$1" in
  ps) [ "$2" = -a ] && [ -n "$DOCKER_PS" ] && printf '%s\n' "$DOCKER_PS"; exit 0 ;;
  container) for c in $CONTAINERS; do [ "$c" = "$3" ] && exit 0; done; exit 1 ;;
  logs) echo "log of $4, the last $3"; exit 0 ;;
  restart) [ -n "$FAIL_RESTART" ] && { echo "Error response from daemon: no" >&2; exit 1; }; echo "$2"; exit 0 ;;
esac
exit 1`,
		"journalctl": `echo "journalctl $*" >> "$STUB_LOG"
echo "2026-11-05T10:00:00+0100 here unit[1]: started"`,
		"sudo": `echo "sudo $*" >> "$STUB_LOG"
[ "$1" = -n ] && shift
[ "$1" = true ] && exit 0
AS_ROOT=1 exec "$@"`,
		"lmice": `cat <<'EOF'
{"this_device": "here", "machines": [{"id": "here", "kind": "device", "windows": false, "ssh": ["false"]}, {"id": "pc", "kind": "device", "windows": true, "ssh": ["false"], "offline": "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"}]}
EOF`,
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	useFleetList(t, `{"this_device": "here", "machines": [{"id": "here", "kind": "device", "windows": false, "ssh": ["false"]}, {"id": "pc", "kind": "device", "windows": true, "ssh": ["false"], "offline": "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"}]}`)
	t.Setenv("STUB_LOG", log)
	for _, name := range []string{"SYSTEM_UNITS", "USER_UNITS", "CONTAINERS", "DOCKER_PS", "DOCKER_REFUSES", "NO_BATCH", "FAIL_RESTART", "AS_ROOT"} {
		t.Setenv(name, "")
	}
	// A system service's logs start with its restarts: read from an empty
	// machine and an empty journal here, never this one's.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ACTORS_ROOT", dir)
	t.Setenv("RESTARTS_FIXTURE", empty)
	return log
}

func calls(t *testing.T, log string) string {
	t.Helper()
	raw, _ := os.ReadFile(log)
	return string(raw)
}

// Ported: a name never carries shell or flags, and reaches the script
// quoted.
func TestServiceNamesCannotCarryShellOrFlags(t *testing.T) {
	for _, name := range []string{"webdash.service", "selfhost-ntfy", "wg-quick@lmice0", "a:b", "A_1.timer", strings.Repeat("x", 128)} {
		if !validServiceName(name) {
			t.Errorf("%q refused", name)
		}
	}
	for _, name := range []string{"--all", "x; rm -rf /", "$(id)", "", "-x", "a b", "a'b", "a/b", "~/x", "a\nb", "`id`", "é", strings.Repeat("x", 129)} {
		if validServiceName(name) {
			t.Errorf("%q allowed", name)
		}
	}
	if !strings.HasPrefix(unitScript("selfhost-ntfy", "logs", 50), "n='selfhost-ntfy'\naction=logs\nlines=50\n") {
		t.Fatal(unitScript("selfhost-ntfy", "logs", 50))
	}
}

// A refused name stops before any machine is asked: no lmice fleet list,
// no shell, exit 1 as before.
func TestARefusedNameReachesNoMachine(t *testing.T) {
	log := serviceStubs(t)
	// lmice itself would note its call; a refused name never gets there.
	if err := os.WriteFile(filepath.Join(filepath.Dir(log), "lmice"), []byte("#!/bin/sh\necho \"lmice $*\" >> \"$STUB_LOG\"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"services", "logs", "x;id"}, {"services", "restart", "$(id)", "-y"}, {"services", "logs", "a b"}} {
		err := run(args, new(strings.Builder))
		if !errors.Is(err, errServiceName) || cli.ExitCode(err) != 1 {
			t.Errorf("%v: %v", args, err)
		}
	}
	if got := calls(t, log); got != "" {
		t.Fatalf("a refused name reached: %s", got)
	}
}

// The words services takes, as lmice's clap took them; anything else is a
// usage error (exit 2).
func TestServicesReadsItsWordsAsBefore(t *testing.T) {
	for _, c := range []struct {
		args []string
		want servicesCall
	}{
		{nil, servicesCall{lines: 100}},
		{[]string{"logs", "x"}, servicesCall{verb: "logs", name: "x", lines: 100}},
		{[]string{"logs", "x", "--lines", "5"}, servicesCall{verb: "logs", name: "x", lines: 5}},
		{[]string{"logs", "--lines=0", "x"}, servicesCall{verb: "logs", name: "x", lines: 0}},
		{[]string{"restart", "x"}, servicesCall{verb: "restart", name: "x", lines: 100}},
		{[]string{"logs", "--", "x"}, servicesCall{verb: "logs", name: "x", lines: 100}},
	} {
		if got, err := servicesArgs(c.args); err != nil || got != c.want {
			t.Errorf("%v: %+v %v", c.args, got, err)
		}
	}
	for _, args := range [][]string{{"x"}, {"logs"}, {"restart"}, {"logs", "x", "y"}, {"restart", "x", "--lines", "5"}, {"--lines", "5"}, {"logs", "x", "--lines"}, {"logs", "x", "--lines", "many"}, {"logs", "x", "--lines", "-5"}, {"logs", "x", "--lines", "4294967296"}, {"logs", "x", "--all"}} {
		if _, err := servicesArgs(args); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
	// --fleet (or -d twice) is the list of what runs where; logs and
	// restart act on one device.
	for _, args := range [][]string{{"services", "logs", "x", "-d", "a", "-d", "b"}, {"services", "restart", "x", "--fleet"}} {
		if err := run(args, new(strings.Builder)); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
	var out strings.Builder
	for _, args := range [][]string{{"services", "--help"}, {"services", "logs", "--help"}, {"services", "restart", "x", "-h"}, {"services", "help"}} {
		out.Reset()
		// A subcommand's page is its own part, with the command's options.
		page := "Examples:\n  lmice services --device D\n"
		if len(args) > 1 && args[1] != "--help" && args[1] != "help" {
			page = "lmice services " + args[1] + ":\n"
		}
		if err := run(args, &out); err != nil || !strings.Contains(out.String(), "--lines N") || !strings.Contains(out.String(), page) {
			t.Errorf("%v: %v %q", args, err, out.String())
		}
	}
}

// A unit listed again by systemctl --failed is failed in its first place,
// a state nobody gave is unknown, an exited container counts as stopped
// unexpectedly, the note says why a list may be empty, and a line that
// does not read is skipped.
func TestTheListIsReadAsBefore(t *testing.T) {
	r := parseServices("sparebox", "note=systemd is not running here (a container?), so its units cannot be listed\nnote=second\nsvc=system|a.service|active|enabled\nsvc=user|t.timer||\nsvc=system|a.service|failed|\nsvc=user|a.service|failed|\nsvc=container|db|exited|postgres:16\nsvc=container|web|running|caddy:2\nsvc=broken|line\nnoise\nsvc=launchd|com.x|not loaded|\r\n")
	svc := func(kind, name, state, detail string) Service {
		return Service{Kind: kind, Name: name, State: state, Detail: detail}
	}
	want := []Service{svc("system", "a.service", "failed", "enabled"), svc("user", "t.timer", "unknown", ""), svc("user", "a.service", "failed", ""), svc("container", "db", "exited", "postgres:16"), svc("container", "web", "running", "caddy:2"), svc("launchd", "com.x", "not loaded", "")}
	if len(r.Services) != len(want) {
		t.Fatalf("%+v", r.Services)
	}
	for i := range want {
		if r.Services[i] != want[i] {
			t.Errorf("%d: %+v", i, r.Services[i])
		}
	}
	if r.Failed != 3 || r.Detail != "6 service(s), 3 failed or stopped unexpectedly; systemd is not running here (a container?), so its units cannot be listed" {
		t.Fatalf("%d %q", r.Failed, r.Detail)
	}
	// A Windows PC's services, as services.ps1 prints them.
	r = parseServices("pc", "svc=windows|Tailscale|active|auto: Tailscale\nsvc=windows|OpenSSH|failed|auto: OpenSSH Server\n")
	if len(r.Services) != 2 || r.Services[0].Kind != "windows" || r.Services[1].Detail != "auto: OpenSSH Server" || r.Failed != 1 {
		t.Fatalf("%+v", r)
	}
}

// The JSON is the Rust side's, byte for byte: the same keys in the same
// order, [] for an empty list.
func TestTheServicesJSONIsWrittenAsBefore(t *testing.T) {
	var out strings.Builder
	if err := cli.WriteJSON(&out, parseServices("sparebox", "svc=system|a.service|active|enabled\nsvc=container|db|exited|postgres:16\n")); err != nil {
		t.Fatal(err)
	}
	want := `{
  "schema_version": "linuxmice.services.v1",
  "device": "sparebox",
  "services": [
    {
      "kind": "system",
      "name": "a.service",
      "state": "active",
      "detail": "enabled"
    },
    {
      "kind": "container",
      "name": "db",
      "state": "exited",
      "detail": "postgres:16"
    }
  ],
  "failed": 1,
  "detail": "2 service(s), 1 failed or stopped unexpectedly"
}
`
	if out.String() != want {
		t.Fatalf("%s", out.String())
	}
	out.Reset()
	cli.WriteJSON(&out, parseServices("vps", ""))
	if !strings.Contains(out.String(), `"services": [],`) {
		t.Fatalf("%s", out.String())
	}
	out.Reset()
	cli.WriteJSON(&out, LogsReport{Schema: servicesLogsSchema, Device: "sparebox", Name: "x", Kind: "user", Lines: []string{}})
	want = `{
  "schema_version": "linuxmice.services.logs.v1",
  "device": "sparebox",
  "name": "x",
  "kind": "user",
  "lines": []
}
`
	if out.String() != want {
		t.Fatalf("%s", out.String())
	}
}

func TestTheServicesTextIsWrittenAsBefore(t *testing.T) {
	r := parseServices("sparebox", "svc=system|a.service|active|enabled\nsvc=container|db|exited|postgres:16\nsvc=user|t.timer||\n")
	want := "sparebox: 3 service(s), 1 failed or stopped unexpectedly\n" +
		"  system    active     a.service                                    enabled\n" +
		"  container exited     db                                           postgres:16\n" +
		"  user      unknown    t.timer                                      "
	if got := textServices(r); got != want {
		t.Fatalf("%q", got)
	}
	logs := LogsReport{Device: "sparebox", Name: "x.service", Kind: "system", Lines: []string{"", "  "}}
	if got := textLogs(logs); got != "sparebox: nothing logged for x.service (system)" {
		t.Fatal(got)
	}
	logs.Lines = nil
	if got := textLogs(logs); got != "sparebox: nothing logged for x.service (system)" {
		t.Fatal(got)
	}
	logs.Lines = []string{"one", "", "two"}
	if got := textLogs(logs); got != "one\n\ntwo" {
		t.Fatal(got)
	}
}

// Lines are split as Rust's lines() split them.
func TestLinesSplitAsRustSplitThem(t *testing.T) {
	for text, want := range map[string][]string{
		"": nil, "\n": {""}, "a": {"a"}, "a\n": {"a"}, "a\n\nb": {"a", "", "b"}, "a\r\nb\r\n": {"a", "b"}, "a\r": {"a\r"}, "a\r\nb\r": {"a", "b\r"}, "a\rb\n": {"a\rb"},
	} {
		if got := rustLines(text); strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
			t.Errorf("%q: %q", text, got)
		}
	}
}

// NAME is looked up as a container, then a user service, then a system
// one, and the action goes to what was found.
func TestTheNameIsLookedUpAsAContainerThenAUserThenASystemService(t *testing.T) {
	log := serviceStubs(t)
	here := Machine{ID: "here"}
	logs := func(name string) (string, []string, error) {
		t.Helper()
		output, _, err := scriptOn(here, "here", unitScript(name, "logs", 7), "", servicesTimeout)
		if err != nil {
			t.Fatal(err)
		}
		return unitAnswer(output)
	}
	t.Setenv("CONTAINERS", "both")
	t.Setenv("USER_UNITS", "both user.service")
	t.Setenv("SYSTEM_UNITS", "user.service system.service")
	for name, want := range map[string]string{"both": "container", "user.service": "user", "system.service": "system"} {
		if kind, _, err := logs(name); err != nil || kind != want {
			t.Errorf("%s: %q %v", name, kind, err)
		}
	}
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	if _, _, err := logs("nothing"); err == nil || !strings.HasPrefix(err.Error(), "no service, timer or container called nothing on ") || !strings.HasSuffix(err.Error(), " (lmice services lists them)") {
		t.Fatalf("%v (%s)", err, host)
	}
	if _, lines, _ := logs("both"); strings.Join(lines, "|") != "log of both, the last 7" {
		t.Fatalf("%q", lines)
	}
	if kind, lines, _ := logs("system.service"); kind != "system" || len(lines) != 1 || !strings.HasSuffix(lines[0], "unit[1]: started") {
		t.Fatalf("%q", lines)
	}
	// A system unit's journal is read through sudo -n first, the lines
	// asked for passed on.
	if got := calls(t, log); !strings.Contains(got, "sudo -n journalctl -u system.service -n 7 --no-pager -o short-iso") || !strings.Contains(got, "journalctl -u system.service -n 7 --no-pager -o short-iso") {
		t.Fatalf("%s", got)
	}
	// Docker through sudo -n when this user may not use it.
	t.Setenv("DOCKER_REFUSES", "1")
	if kind, lines, err := logs("both"); err != nil || kind != "container" || strings.Join(lines, "") != "log of both, the last 7" {
		t.Fatalf("%q %q %v", kind, lines, err)
	}
	if got := calls(t, log); !strings.Contains(got, "sudo -n docker container inspect both") || !strings.Contains(got, "sudo -n docker logs --tail 7 both") {
		t.Fatalf("%s", got)
	}
}

// What the unit script says before its kind= marker is its own; after it,
// every line is a log line, also one that starts with error= or kind=.
func TestALogLineIsNeverTakenForTheScriptsOwn(t *testing.T) {
	kind, lines, err := unitAnswer("kind=container\nerror=disk full\nkind=x\nlast\n")
	if err != nil || kind != "container" || strings.Join(lines, "|") != "error=disk full|kind=x|last" {
		t.Fatalf("%q %q %v", kind, lines, err)
	}
	if _, _, err := unitAnswer("error=no Windows service named X (lmice services lists them)\n"); err == nil || err.Error() != "no Windows service named X (lmice services lists them)" {
		t.Fatal(err)
	}
	if kind, lines, err := unitAnswer(""); err != nil || kind != "" || lines == nil || len(lines) != 0 {
		t.Fatalf("%q %q %v", kind, lines, err)
	}
}

// A restart says what it restarted, or why it failed: the script's error,
// else its last line, as lmice said it.
func TestARestartSaysWhatItRestartedOrWhyNot(t *testing.T) {
	log := serviceStubs(t)
	here := Machine{ID: "here"}
	restart := func(name string) (string, error) {
		t.Helper()
		output, r, err := scriptOn(here, "here", unitScript(name, "restart", 1), "", servicesTimeout)
		if err != nil {
			t.Fatal(err)
		}
		return restartAnswer("here", name, output, r.clean())
	}
	t.Setenv("CONTAINERS", "db")
	t.Setenv("USER_UNITS", "u.service")
	t.Setenv("SYSTEM_UNITS", "s.service")
	for name, want := range map[string]string{"db": "here: restarted db (container)", "u.service": "here: restarted u.service (user)", "s.service": "here: restarted s.service (system)"} {
		if got, err := restart(name); err != nil || got != want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if got := calls(t, log); !strings.Contains(got, "docker restart db\n") || !strings.Contains(got, "systemctl --user restart u.service\n") || !strings.Contains(got, "sudo -n systemctl restart s.service\n") {
		t.Fatalf("%s", got)
	}
	t.Setenv("FAIL_RESTART", "1")
	if _, err := restart("s.service"); err == nil || err.Error() != "here: Failed to restart s.service: Access denied" {
		t.Fatal(err)
	}
	if _, err := restart("db"); err == nil || err.Error() != "here: Error response from daemon: no" {
		t.Fatal(err)
	}
	if _, err := restartAnswer("pc", "X", "", false); err == nil || err.Error() != "pc: restart failed" {
		t.Fatal(err)
	}
	if got, err := restartAnswer("pc", "Spooler", "kind=windows service\nrestarted=Spooler\n", true); err != nil || got != "pc: restarted Spooler (windows service)" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := restartAnswer("pc", "x", "restarted=x\n", true); err != nil || got != "pc: restarted x (service)" {
		t.Fatalf("%q %v", got, err)
	}
}

// A restart asks as lmice asks and lands in lmice changes as lmice
// recorded it: the command without its approval flags, the question, and
// the error when it failed. -n and a run nobody approved restart nothing
// and record nothing.
func TestARestartIsAskedAndRecorded(t *testing.T) {
	log := serviceStubs(t)
	audit := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", audit)
	t.Setenv("USER_UNITS", "u.service")
	args, stdin := os.Args, os.Stdin
	defer func() { os.Args, os.Stdin = args, stdin }()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	os.Stdin = null
	restart := func(words ...string) (string, error) {
		os.Args = append([]string{"lmice-go"}, words...)
		var out strings.Builder
		err := run(words, &out)
		return out.String(), err
	}
	if out, err := restart("services", "restart", "u.service", "-n"); err != cli.ErrPlanned || out != "" {
		t.Fatalf("-n: %q %v", out, err)
	}
	if out, err := restart("services", "restart", "u.service", "-o", "json"); !errors.Is(err, cli.ErrNeedsApproval) || cli.ExitCode(err) != 3 || out != "" {
		t.Fatalf("no terminal: %q %v", out, err)
	}
	if strings.Contains(calls(t, log), "restart") {
		t.Fatalf("restarted without approval: %s", calls(t, log))
	}
	if _, err := os.Stat(audit); !os.IsNotExist(err) {
		t.Fatal("recorded without approval")
	}
	if out, err := restart("services", "restart", "u.service", "-d", "here", "-y", "-o", "json"); err != nil || out != "here: restarted u.service (user)\n" {
		t.Fatalf("-y: %q %v", out, err)
	}
	t.Setenv("FAIL_RESTART", "1")
	if _, err := restart("--yes", "services", "restart", "u.service"); err == nil || cli.ExitCode(err) != 1 {
		t.Fatalf("failed: %v", err)
	}
	raw, _ := os.ReadFile(audit)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%s", raw)
	}
	var done, failed changes.Event
	json.Unmarshal([]byte(lines[0]), &done)
	json.Unmarshal([]byte(lines[1]), &failed)
	if done.Action != "services.restart" || done.Outcome != "success" || done.Details["command"] != "lmice services restart u.service -d here" || done.Details["change"] != "Restart u.service on here?" {
		t.Fatalf("%s", lines[0])
	}
	if failed.Outcome != "failure" || failed.Details["error"] != "here: Failed to restart u.service: Access denied" || failed.Details["command"] != "lmice services restart u.service" || failed.Details["prev"] == "" {
		t.Fatalf("%s", lines[1])
	}
	if got := strings.Count(calls(t, log), "systemctl --user restart u.service"); got != 2 {
		t.Fatalf("%d restarts: %s", got, calls(t, log))
	}
}

// On this machine the Go probe lists the same services as the shell probe,
// in the same order (their states can change between the two runs).
func TestTheGoProbeListsThisMachinesServicesAsTheShellProbe(t *testing.T) {
	t.Parallel()
	facts, err := servicesFacts(servicesProbeLimit)
	if err != nil {
		t.Skip(err)
	}
	shell := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(servicesShellProbe), servicesTimeout).Stdout
	names := func(r ServicesReport) string {
		var n []string
		for _, s := range r.Services {
			n = append(n, s.Kind+"|"+s.Name)
		}
		return strings.Join(n, " ")
	}
	if g, s := names(parseServices("", strings.Join(facts, "\n"))), names(parseServices("", shell)); g != s {
		t.Fatalf("go    %s\nshell %s", g, s)
	}
}

func TestTheServicesProbesOnlyRead(t *testing.T) {
	for name, script := range map[string]string{"shell": servicesShellProbe, "remote": servicesRemoteScript(), "powershell": servicesWindowsProbe} {
		for _, word := range []string{"restart", "rm ", "kill", "tee ", "> /", "mv ", "Remove-", "Set-", "Stop-", "Restart-"} {
			if strings.Contains(script, word) {
				t.Errorf("the %s probe contains %q", name, word)
			}
		}
	}
	for _, script := range []string{servicesRemoteScript(), unitScript("x", "logs", 1)} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
	}
}

// A fleet device is asked over SSH; here `env HOME=DIR` stands in for SSH,
// so the remote script runs with a home that has no lmice-go, one older
// than the probe, and one that has it.
func TestServicesAsksTheDevicesLmiceGoWhereItCanAndTheShellProbeElsewhere(t *testing.T) {
	serviceStubs(t)
	t.Setenv("DOCKER_PS", "shell|running|img")
	dir := t.TempDir()
	bin := filepath.Join(dir, ".local/bin")
	mkdir(t, bin)
	box := Machine{ID: "box", Kind: "device", SSH: []string{"env", "HOME=" + dir}}
	names := func() string {
		t.Helper()
		output, err := servicesAnswer(box, "here")
		if err != nil {
			t.Fatal(err)
		}
		var n []string
		for _, s := range parseServices("box", output).Services {
			n = append(n, s.Name)
		}
		return strings.Join(n, " ")
	}
	if got := names(); !strings.HasSuffix(got, "shell") {
		t.Fatalf("the shell probe did not answer: %q", got)
	}
	fake := filepath.Join(bin, "lmice-go")
	writeText(t, fake, "#!/bin/sh\necho '{\"error\": {\"code\": \"usage\", \"exit\": 2, \"message\": \"usage: lmice-go probe health|space\"}}'\nexit 2\n")
	os.Chmod(fake, 0o700)
	if got := names(); !strings.HasSuffix(got, "shell") {
		t.Fatalf("an older lmice-go: %q", got)
	}
	writeText(t, fake, "#!/bin/sh\n[ \"$*\" = 'probe services' ] || exit 9\necho 'svc=container|fake|running|img'\n")
	if got := names(); got != "fake" {
		t.Fatalf("the Go probe's answer: %q", got)
	}
}

// A server is reached over its alias, a Windows PC in PowerShell; what
// fails says how, an offline one is not tried, a locked PC says how to
// unlock it.
func TestServicesOnAServerOrAWindowsPCOrOneThatIsGone(t *testing.T) {
	serviceStubs(t)
	start := time.Now()
	for _, m := range []Machine{
		{ID: "laptop", Kind: "device", SSH: []string{"sleep", "30"}, Offline: "laptop is offline (Tailscale; last seen 2026-10-06)"},
		{ID: "pc", Kind: "device", Windows: true, SSH: []string{"sleep", "30"}, Offline: "DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"},
	} {
		if _, err := servicesAnswer(m, "here"); err == nil || err.Error() != m.ID+": "+m.Offline {
			t.Errorf("%s: %v", m.ID, err)
		}
	}
	if time.Since(start) > time.Second {
		t.Fatal("an offline machine was tried")
	}
	// The server's sh runs the unit script with the stubs: the name it
	// does not have is said without the script's error= in front.
	vps := Machine{ID: "vps", Kind: "server", SSH: []string{"env"}}
	output, r, err := scriptOn(vps, "here", unitScript("nothing", "logs", 5), "", servicesTimeout)
	if err != nil || r.clean() || r.Code != 3 {
		t.Fatalf("%q %+v %v", output, r, err)
	}
	if _, _, err := unitAnswer(output); err == nil || !strings.HasPrefix(err.Error(), "no service, timer or container called nothing on ") {
		t.Fatal(err)
	}
	stub := func(body string) []string {
		path := filepath.Join(t.TempDir(), "ssh")
		writeText(t, path, "#!/bin/sh\n"+body+"\n")
		os.Chmod(path, 0o700)
		return []string{path}
	}
	gone := Machine{ID: "vps", Kind: "server", SSH: stub("echo 'ssh: Could not resolve hostname vps-admin' >&2; exit 255")}
	if _, err := servicesAnswer(gone, "here"); err == nil || err.Error() != "vps: ssh: Could not resolve hostname vps-admin" {
		t.Fatal(err)
	}
	dropped := Machine{ID: "sparebox", Kind: "device", SSH: stub("exit 255")}
	if _, err := servicesAnswer(dropped, "here"); err == nil || err.Error() != "sparebox: "+sshDropped {
		t.Fatal(err)
	}
	// The PC gets lmice.exe first, PowerShell the fallback, in one line (an
	// older lmice.exe here: the fallback answers); \r\n line ends.
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: stub(`[ "$1 $2 $3" = "cmd /d /c" ] || exit 9
printf 'svc=windows|Tailscale|active|auto: Tailscale\r\nsvc=windows|Spooler2|failed|auto: Print\r\n'
printf '** WARNING: connection is not using a post-quantum key exchange algorithm.\r\n** This session may be vulnerable.\r\n' >&2`)}
	output, err = servicesAnswer(pc, "here")
	list := parseServices("pc", output)
	if err != nil || len(list.Services) != 2 || list.Services[0] != (Service{Kind: "windows", Name: "Tailscale", State: "active", Detail: "auto: Tailscale"}) || list.Failed != 1 || strings.Contains(output, "post-quantum") {
		t.Fatalf("%q %+v %v", output, list, err)
	}
	// A list cut short is not shown as if it were all of it.
	long := Machine{ID: "sparebox", Kind: "device", SSH: stub(`yes 'svc=user|x.service|active|enabled' | head -c 3000000`)}
	if _, err := servicesAnswer(long, "here"); err == nil || err.Error() != "sparebox: lmice truncated remote command output at its safety limit." {
		t.Fatal(err)
	}
	locked := Machine{ID: "pc", Kind: "device", Windows: true, SSH: stub(`printf '\r\nlocked: LinuxMice access is off\r\n'`)}
	if _, err := servicesAnswer(locked, "here"); err == nil || err.Error() != "pc is locked (lmice access off); unlock it: lmice windows ssh on --device pc" {
		t.Fatal(err)
	}
	refused := Machine{ID: "pc", Kind: "device", Windows: true, SSH: stub(`printf 'ssh: connect to host pc port 22: Connection refused\r\n' >&2; exit 255`)}
	if _, err := servicesAnswer(refused, "here"); err == nil || err.Error() != "pc: ssh: connect to host pc port 22: Connection refused" {
		t.Fatal(err)
	}
	// A Windows service's logs and restart go as the PowerShell lmice sent.
	logs := Machine{ID: "pc", Kind: "device", Windows: true, SSH: stub(`printf "kind=windows service (System and Application event logs, last 7 days)\r\n2026-11-05T10:00:00 Spooler: started\r\n"`)}
	output, _, err = scriptOn(logs, "here", "", windowsUnitScript("Spooler", "logs", 3), servicesTimeout)
	if kind, lines, aerr := unitAnswer(output); err != nil || aerr != nil || kind != "windows service (System and Application event logs, last 7 days)" || strings.Join(lines, "|") != "2026-11-05T10:00:00 Spooler: started" {
		t.Fatalf("%q %v %v", output, err, aerr)
	}
}

// The PowerShell for a Windows service's restart is lmice's, word for
// word; its logs match the display name too (the Service Control Manager
// names a service by it) and come oldest first.
func TestTheWindowsServiceScriptsAreAsBefore(t *testing.T) {
	restart := "$s = Get-Service -Name 'Spooler' -ErrorAction SilentlyContinue\nif (-not $s) { 'error=no Windows service named Spooler (lmice services lists them)'; exit 0 }\n'kind=windows service'\nRestart-Service -Name 'Spooler' -Force -ErrorAction Stop\n'restarted=Spooler'"
	if got := windowsUnitScript("Spooler", "restart", 1); got != restart {
		t.Fatalf("%s", got)
	}
	logs := "'kind=windows service (System and Application event logs, last 7 days)'\n$d = [string](Get-Service -Name 'Spooler' -ErrorAction SilentlyContinue).DisplayName\n$e = @(Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Application'; StartTime = (Get-Date).AddDays(-7) } -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -eq 'Spooler' -or $_.Message -match [regex]::Escape('Spooler') -or ($d -and $_.Message -match [regex]::Escape($d)) } | Select-Object -First 50)\nif ($e.Count) { $e[($e.Count - 1)..0] | ForEach-Object { '{0:s} {1}: {2}' -f $_.TimeCreated, $_.ProviderName, ($_.Message -replace '\\s+', ' ') } }"
	if got := windowsUnitScript("Spooler", "logs", 50); got != logs {
		t.Fatalf("%s", got)
	}
}

// logs asks for 1 to 2000 lines whatever was given, as lmice clamped them.
func TestTheLogsAskForOneToTwoThousandLines(t *testing.T) {
	log := serviceStubs(t)
	t.Setenv("USER_UNITS", "u.service")
	for given, want := range map[string]string{"0": "-n 1 ", "5": "-n 5 ", "5000": "-n 2000 "} {
		os.Truncate(log, 0)
		var out strings.Builder
		if err := run([]string{"services", "logs", "u.service", "--lines", given, "-o", "json"}, &out); err != nil {
			t.Fatal(err)
		}
		var r LogsReport
		if err := json.Unmarshal([]byte(out.String()), &r); err != nil || r.Schema != servicesLogsSchema || r.Device != "here" || r.Kind != "user" || len(r.Lines) != 1 {
			t.Fatalf("%s %v", out.String(), err)
		}
		if got := calls(t, log); !strings.Contains(got, "journalctl --user -u u.service "+want) {
			t.Errorf("--lines %s: %s", given, got)
		}
	}
}

func writeText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// used= lines say when each was last used: Unix seconds become RFC 3339,
// "none since" is as far back as the journal reaches, never stays never,
// and a service no line names (macOS, Windows, an
// older probe) or a line that does not read stays unknown, left out of the
// JSON. The text gets a last used column only when any is known.
func TestLastUsedIsReadAndShownAsAnAge(t *testing.T) {
	r := parseServices("box", "svc=system|a.service|active|enabled\nsvc=system|b.timer|active|enabled\nsvc=user|c.service|inactive|static\nsvc=container|db|running|postgres:16\nsvc=user|d.service|active|enabled\nsvc=container|e|created|x\nused=system|a.service|1797059940\nused=system|b.timer|none since 1796906050\nused=container|db|1796800000\nused=container|e|never\nused=user|d.service|soon\nused=system|missing.service|1797059940\nused=broken\n")
	want := map[string][3]string{"a.service": {"2026-12-12T07:19:00Z", "", "false"}, "b.timer": {"", "2026-12-10T12:34:10Z", "false"}, "c.service": {"", "", "false"}, "db": {"2026-12-09T07:06:40Z", "", "false"}, "d.service": {"", "", "false"}, "e": {"", "", "true"}}
	for _, s := range r.Services {
		if got := [3]string{s.LastUsed, s.NotUsedSince, strconv.FormatBool(s.NeverUsed)}; got != want[s.Name] {
			t.Errorf("%s: %v", s.Name, got)
		}
	}
	var out strings.Builder
	cli.WriteJSON(&out, r)
	if !strings.Contains(out.String(), `"detail": "enabled",
      "last_used": "2026-12-12T07:19:00Z"`) || !strings.Contains(out.String(), `"never_used": true`) || !strings.Contains(out.String(), `"not_used_since": "2026-12-10T12:34:10Z"`) || strings.Count(out.String(), "last_used") != 2 {
		t.Fatalf("%s", out.String())
	}
	now := time.Date(2026, 12, 12, 12, 30, 0, 0, time.UTC)
	got := servicesText(r, now)
	wantText := "box: 6 service(s), 0 failed or stopped unexpectedly\n" +
		"  kind      state      name                                         last used detail\n" +
		"  system    active     a.service                                    5 h       enabled\n" +
		"  system    active     b.timer                                      > 1 d     enabled\n" +
		"  user      inactive   c.service                                    unknown   static\n" +
		"  container running    db                                           3 d       postgres:16\n" +
		"  user      active     d.service                                    unknown   enabled\n" +
		"  container created    e                                            never     x"
	if got != wantText {
		t.Fatalf("%s", got)
	}
	for at, want := range map[time.Time]string{now: "0 min", now.Add(-59 * time.Minute): "59 min", now.Add(-23 * time.Hour): "23 h", now.Add(-50 * time.Hour): "2 d", now.Add(time.Hour): "0 min"} {
		if got := usedAge(Service{LastUsed: at.Format(time.RFC3339)}, now); got != want {
			t.Errorf("%v: %q, want %q", at, got, want)
		}
	}
	if got := usedAge(Service{}, now); got != "unknown" {
		t.Fatal(got)
	}
	// Nothing known: the list is written as before, without the column.
	if got := servicesText(parseServices("mac", "svc=launchd|com.x|active|\n"), now); got != "mac: 1 service(s), 0 failed or stopped unexpectedly\n  launchd   active     com.x                                        " {
		t.Fatalf("%q", got)
	}
}
