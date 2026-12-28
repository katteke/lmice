package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// standbyFake is a standby ("here") for the controller homeserver: every
// program, SSH script, push and Tailscale answer is replaced, and each call
// is kept in order.
type standbyFake struct {
	home    string
	calls   []string
	scripts []string
	pushes  []string
	// answers: does the controller answer over SSH; ping: does a LAN
	// address answer; fence: what the fence's docker check says.
	answers, ping bool
	fence         string
	operator      bool
	now           time.Time
	// routes: the device's Tailscale Serve sites (https port → loopback
	// port); busy: loopback ports something listens on.
	routes map[string]string
	busy   map[string]bool
}

const standbyTestIni = `APP_NAME = Forge
RUN_USER = git
WORK_PATH = /data/gitea

[repository]
ROOT = /data/git/repositories

[server]
APP_DATA_PATH = /data/gitea
DOMAIN = old.example
HTTP_PORT = 3000
ROOT_URL = https://old.example:3443/
SSH_LISTEN_PORT = 22
LFS_JWT_SECRET = keep-me

[database]
PATH = /data/gitea/gitea.db
DB_TYPE = sqlite3
`

func newStandbyFake(t *testing.T) *standbyFake {
	t.Helper()
	controller := Machine{ID: "homeserver", Kind: "device", SSH: []string{"ssh", "-o", "BatchMode=yes", "-i", "/k/id", "--", "ops@100.64.0.1"}}
	reportMachines(t, machinesJSON(t, controller, Machine{ID: "here", Kind: "device"}))
	f := &standbyFake{home: os.Getenv("HOME"), fence: "idle", now: time.Date(2026, 11, 13, 12, 0, 0, 0, time.Local)}
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(f.home, "audit.jsonl"))
	oldExec, oldRemote, oldPush, oldTailnet, oldNow := standbyExec, standbyRemote, watchPush, watchTailnet, standbyNow
	oldRoutes, oldFree := standbyServeRoutes, standbyPortFree
	t.Cleanup(func() {
		standbyExec, standbyRemote, watchPush, watchTailnet, standbyNow = oldExec, oldRemote, oldPush, oldTailnet, oldNow
		standbyServeRoutes, standbyPortFree = oldRoutes, oldFree
	})
	standbyNow = func() time.Time { return f.now }
	f.routes, f.busy = map[string]string{}, map[string]bool{}
	standbyServeRoutes = func() map[string]string {
		routes := map[string]string{}
		for k, v := range f.routes {
			routes[k] = v
		}
		return routes
	}
	standbyPortFree = func(port string) bool { return !f.busy[port] }
	me, _ := user.Current()
	standbyExec = func(name string, args ...string) (string, error) {
		call := filepath.Base(name) + " " + strings.Join(args, " ")
		f.calls = append(f.calls, call)
		switch {
		case name == "ping":
			if f.ping {
				return "", nil
			}
			return "", errors.New("exit status 1")
		case strings.HasPrefix(call, "systemctl --user is-active"):
			return "inactive\n", errors.New("exit status 3")
		case strings.HasPrefix(call, "tailscale debug prefs"):
			if f.operator {
				return `{"OperatorUser": "` + me.Username + `"}`, nil
			}
			return `{"OperatorUser": ""}`, nil
		}
		return "", nil
	}
	standbyRemote = func(m Machine, this, script string, timeout time.Duration) (string, error) {
		f.scripts = append(f.scripts, script)
		switch {
		case script == "true":
			if f.answers {
				return "", nil
			}
			return "", errors.New("homeserver: no answer within 30s")
		case strings.Contains(script, "VACUUM INTO"):
			return "version=forgejo version 15.0.10+gitea-1.22.0 (release name 15.0.10)\n", nil
		case strings.Contains(script, "State.Running"):
			return f.fence + "\n", nil
		case strings.Contains(script, "wal_checkpoint"):
			return "ready\n", nil
		case strings.Contains(script, "docker start"):
			return "started\n", nil
		}
		return "", errors.New("unexpected script: " + firstLine(script))
	}
	watchPush = func(topic, title, body, priority, tags string) error {
		f.pushes = append(f.pushes, title+" | "+body)
		return nil
	}
	watchTailnet = func() ([]byte, error) {
		return []byte(`{"BackendState": "Running", "Self": {"DNSName": "here.tail.ts.net.", "TailscaleIPs": ["100.64.0.9", "fd7a::9"]}}`), nil
	}
	writeAll(t, standbyConfigPath(f.home), `{"for": "homeserver", "lan": ["192.168.1.10"], "forgejo": {"container": "selfhost-forgejo", "data": "/srv/forgejo/data", "db": "gitea/gitea.db"}}`)
	writeAll(t, watchConfigPath(f.home), `{"targets": ["homeserver"], "push": "https://here.tail.ts.net:8447/lmice-test"}`)
	return f
}

func (f *standbyFake) record(t *testing.T, r standbyRecord) {
	t.Helper()
	if err := saveStandbyRecord(f.home, r); err != nil {
		t.Fatal(err)
	}
}

func (f *standbyFake) has(prefix string) []string {
	var got []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			got = append(got, c)
		}
	}
	return got
}

// The controller is read for its Forgejo container, its /data folder, a
// sqlite database inside it and its own network cards' addresses; anything
// else is refused before it reaches a shell.
func TestTheStandbyLearnsWhatTheControllerRuns(t *testing.T) {
	raw := "container=selfhost-forgejo\ndata=/opt/state/forgejo/data\ndb_type=sqlite3\ndb_path=/data/gitea/gitea.db\nsqlite3=yes\n" +
		"addr=eno1 192.168.1.60/24\naddr=wlp1s0 192.168.1.50/24\naddr=docker0 172.17.0.1/16\naddr=tailscale0 100.64.0.10/32\naddr=lmice0 10.77.0.2/24\naddr=eth0 8.8.8.8/24\n"
	cfg, err := parseStandbyDiscovery("homeserver", raw)
	if err != nil || cfg.Forgejo == nil || cfg.Forgejo.Data != "/opt/state/forgejo/data" || cfg.Forgejo.DB != "gitea/gitea.db" ||
		strings.Join(cfg.LAN, ",") != "192.168.1.50,192.168.1.60" || cfg.check() != nil {
		t.Fatalf("%+v %v", cfg, err)
	}
	for _, bad := range []string{
		"container=f\ndata=/d\ndb_type=postgres\nsqlite3=yes\n",
		"container=f\ndata=/d\ndb_type=sqlite3\n",
		"container=f\ndata=/d\ndb_path=/elsewhere/x.db\nsqlite3=yes\n",
		"container=f\ndata=\n",
	} {
		if _, err := parseStandbyDiscovery("c", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// No Forgejo: the management and the GUI only.
	if cfg, err := parseStandbyDiscovery("c", "addr=eno1 10.0.0.2/24\n"); err != nil || cfg.Forgejo != nil || len(cfg.LAN) != 1 {
		t.Fatalf("%+v %v", cfg, err)
	}
	for _, c := range []standbyConfig{
		{For: "a;b"},
		{For: "c", Auto: "1m"},
		{For: "c", LAN: []string{"x"}},
		{For: "c", Forgejo: &standbyForgejo{Container: "f", Data: "/d e", DB: "gitea/gitea.db"}},
		{For: "c", Forgejo: &standbyForgejo{Container: "f", Data: "/d/../etc", DB: "gitea/gitea.db"}},
		{For: "c", Forgejo: &standbyForgejo{Container: "f'x", Data: "/d", DB: "gitea/gitea.db"}},
		{For: "c", Forgejo: &standbyForgejo{Container: "f", Data: "/d", DB: "../x.db"}},
	} {
		if c.check() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

// set asks first, then writes standby.json and its timer on this device.
func TestSetWritesTheSettingsAndTheTimer(t *testing.T) {
	f := newStandbyFake(t)
	os.Remove(standbyConfigPath(f.home))
	calls := fakeSystemctl(t, "enabled")
	standbyRemote = func(m Machine, this, script string, timeout time.Duration) (string, error) {
		if m.ID != "homeserver" || !strings.Contains(script, "docker ps") {
			t.Fatalf("asked %s: %s", m.ID, firstLine(script))
		}
		return "container=selfhost-forgejo\ndata=/srv/forgejo/data\ndb_type=sqlite3\ndb_path=/data/gitea/gitea.db\nsqlite3=yes\naddr=eno1 192.168.1.60/24\n", nil
	}
	if err := run([]string{"standby", "set", "here", "--for", "homeserver"}, &strings.Builder{}); cli.ExitCode(err) != 3 || exists(standbyConfigPath(f.home)) {
		t.Fatalf("unapproved: %v", err)
	}
	var out strings.Builder
	if err := run([]string{"standby", "set", "here", "--for", "homeserver", "--auto", "30m", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	cfg, ok, err := loadStandbyConfig(f.home)
	if !ok || err != nil || cfg.Auto != "30m" || cfg.Forgejo.Container != "selfhost-forgejo" || cfg.LAN[0] != "192.168.1.60" {
		t.Fatalf("%+v %v", cfg, err)
	}
	if info, _ := os.Stat(standbyConfigPath(f.home)); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	if log, _ := os.ReadFile(calls); !strings.Contains(string(log), "enable --now lmice-standby.timer") {
		t.Fatalf("systemctl: %s", log)
	}
	if !strings.Contains(out.String(), "sudo tailscale set --operator=") || !strings.Contains(out.String(), "lmice tools install micedale -d here") {
		t.Fatalf("steps: %s", out.String())
	}
	for _, args := range [][]string{{"standby", "set", "homeserver", "--for", "homeserver"}, {"standby", "set", "here", "--auto", "5m"}, {"standby", "set"}, {"standby", "set", "a;b"}, {"standby", "set", "here", "-d", "x"}} {
		if err := run(args, &strings.Builder{}); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// One copy: the database made whole on the controller first, then the
// program, Forgejo's own files without what it rebuilds, the repositories'
// refs and then their objects.
func TestTheCopyTakesRefsBeforeObjects(t *testing.T) {
	f := newStandbyFake(t)
	f.answers = true
	var out strings.Builder
	if err := run([]string{"standby", "copy"}, &out); err != nil {
		t.Fatal(err)
	}
	rs := f.has("rsync ")
	if len(rs) != 5 {
		t.Fatalf("rsync calls:\n%s", strings.Join(f.calls, "\n"))
	}
	for i, want := range []string{
		"ops@100.64.0.1:.cache/linuxmice/standby/forgejo.db " + filepath.Join(standbyData(f.home), "gitea", "gitea.db"),
		"ops@100.64.0.1:.cache/linuxmice/standby/forgejo " + filepath.Join(standbyDir(f.home), "forgejo", "forgejo"),
		"--exclude=/packages/",
		"--exclude=objects/ ops@100.64.0.1:/srv/forgejo/data/git/",
		"--include=objects/** --exclude=* ops@100.64.0.1:/srv/forgejo/data/git/",
	} {
		if !strings.Contains(rs[i], want) {
			t.Errorf("rsync %d lacks %q: %s", i, want, rs[i])
		}
	}
	if !strings.Contains(rs[0], "-e ssh -o BatchMode=yes -i /k/id ") || strings.Contains(rs[0], " -- ") {
		t.Errorf("rsync's ssh: %s", rs[0])
	}
	if !strings.Contains(rs[2], "--exclude=/gitea.db") || !strings.Contains(rs[2], "--delete") {
		t.Errorf("gitea pass: %s", rs[2])
	}
	if !strings.Contains(f.scripts[0], `VACUUM INTO`) || !strings.Contains(f.scripts[0], "docker cp -L 'selfhost-forgejo':/app/gitea/gitea") {
		t.Errorf("prep: %s", f.scripts[0])
	}
	rec := loadStandbyRecord(f.home)
	if rec.Copied != f.now.Unix() || rec.Version == "" || rec.CopyError != "" || !strings.Contains(out.String(), "Forgejo 15.0.10") {
		t.Fatalf("%+v %s", rec, out.String())
	}
	if info, _ := os.Stat(standbyDir(f.home)); info.Mode().Perm() != 0o700 {
		t.Fatalf("standby folder %v", info.Mode())
	}
	// While a takeover stands, the copy is the truth: no copy over it.
	f.record(t, standbyRecord{Copied: 1, TookOver: 2})
	if err := run([]string{"standby", "copy"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "the copy is the truth") {
		t.Fatalf("copied over a takeover: %v", err)
	}
}

// The standby's settings file: the image's paths moved to the copy, this
// account as Forgejo's, its own name, the built-in SSH server, never the
// account's authorized_keys; the secrets as they were.
func TestTheStandbysForgejoSettings(t *testing.T) {
	sites := map[bool]standbyPlace{
		true:  {Addr: "127.0.0.1", Port: "3773", URL: "https://here.tail.ts.net/"},
		false: {Addr: "100.64.0.9", Port: "3000", URL: "http://here.tail.ts.net:3000/"},
	}
	for _, served := range []bool{true, false} {
		ini := standbyIni(standbyTestIni, "/home/u/st/data", "u", "here.tail.ts.net", "100.64.0.9", sites[served])
		for _, want := range []string{
			"RUN_USER = u\n", "WORK_PATH = /home/u/st/data/gitea\n", "ROOT = /home/u/st/data/git/repositories\n",
			"PATH = /home/u/st/data/gitea/gitea.db\n", "APP_DATA_PATH = /home/u/st/data/gitea\n", "DOMAIN = here.tail.ts.net\n",
			"SSH_CREATE_AUTHORIZED_KEYS_FILE = false\n", "START_SSH_SERVER = true\n", "SSH_LISTEN_HOST = 100.64.0.9\n",
			"SSH_LISTEN_PORT = 2222\n", "LFS_JWT_SECRET = keep-me\n", "APP_NAME = Forge\n",
		} {
			if !strings.Contains(ini, want) {
				t.Errorf("served=%v lacks %q:\n%s", served, want, ini)
			}
		}
		for _, gone := range []string{"RUN_USER = git", "old.example", "SSH_LISTEN_PORT = 22\n", "= /data/"} {
			if strings.Contains(ini, gone) {
				t.Errorf("served=%v kept %q", served, gone)
			}
		}
		url := map[bool]string{true: "ROOT_URL = https://here.tail.ts.net/\nSSH_CREATE", false: "ROOT_URL = http://here.tail.ts.net:3000/\nSSH_CREATE"}[served]
		addr := map[bool]string{true: "HTTP_ADDR = 127.0.0.1\nHTTP_PORT = 3773\n", false: "HTTP_ADDR = 100.64.0.9\nHTTP_PORT = 3000\n"}[served]
		if !strings.Contains(ini, url) || !strings.Contains(ini, addr) {
			t.Errorf("served=%v: %s", served, ini)
		}
		if strings.Index(ini, "RUN_USER") > strings.Index(ini, "[repository]") {
			t.Errorf("RUN_USER below a section:\n%s", ini)
		}
	}
	// A file without [server] gets one.
	if ini := standbyIni("RUN_USER = git\n", "/d", "u", "h", "1.2.3.4", standbyPlace{Addr: "1.2.3.4", Port: "3000", URL: "http://h:3000/"}); !strings.Contains(ini, "[server]\n") || !strings.Contains(ini, "HTTP_ADDR = 1.2.3.4") {
		t.Fatalf("%s", ini)
	}
}

func (f *standbyFake) copyReady(t *testing.T) {
	t.Helper()
	writeAll(t, filepath.Join(standbyData(f.home), "gitea", "conf", "app.ini"), standbyTestIni)
	f.record(t, standbyRecord{Copied: f.now.Add(-7 * time.Minute).Unix(), Version: "forgejo version 15.0.10"})
}

// The fence: no takeover while the controller answers over SSH or a LAN
// address answers a ping; --force goes on and records why.
func TestNoTakeoverWhileTheControllerAnswers(t *testing.T) {
	f := newStandbyFake(t)
	f.copyReady(t)
	f.answers = true
	if err := run([]string{"standby", "take-over", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "answers over the fleet's SSH") || len(f.has("systemd-run")) != 0 {
		t.Fatalf("SSH: %v", err)
	}
	f.answers, f.ping = false, true
	if err := run([]string{"standby", "take-over", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "answers a ping on its home network") || len(f.has("systemd-run")) != 0 {
		t.Fatalf("LAN: %v", err)
	}
	// Without approval nothing starts.
	f.ping = false
	if err := run([]string{"standby", "take-over"}, &strings.Builder{}); cli.ExitCode(err) != 3 || len(f.has("systemd-run")) != 0 {
		t.Fatalf("unapproved: %v", err)
	}
	f.ping = true
	if err := run([]string{"standby", "take-over", "--force", "-y"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if rec := loadStandbyRecord(f.home); rec.TookOver == 0 || !strings.Contains(rec.Forced, "ping") {
		t.Fatalf("%+v", rec)
	}
}

// Where the essentials listen: on an https site the device already
// publishes when its loopback port is free (no root: a spare's case, a site on
// 443 for Forgejo, on 7346 for the GUI), else on a site this account adds as
// Tailscale's operator, else plain http on the tailnet address; never on a
// site meant for something else (ntfy's 8447 here).
func TestTheEssentialsTakeTheSitesTheDevicePublishes(t *testing.T) {
	f := newStandbyFake(t)
	f.routes = map[string]string{"443": "3773", "7346": "7345", "8447": "2586", "8443": "8443"}
	writeAll(t, filepath.Join(f.home, ".local", "bin", "micedale"), "#!/bin/sh\n")
	cfg := standbyConfig{For: "homeserver", Forgejo: &standbyForgejo{Container: "f", Data: "/d", DB: "gitea/gitea.db"}}
	web, gui := standbyPlaces(cfg, f.home, "here.tail.ts.net", "100.64.0.9")
	if *web != (standbyPlace{Addr: "127.0.0.1", Port: "3773", URL: "https://here.tail.ts.net/"}) || *gui != (standbyPlace{Addr: "127.0.0.1", Port: "7345", URL: "https://here.tail.ts.net:7346/"}) {
		t.Fatalf("%+v %+v", web, gui)
	}
	// 3773 is busy: as operator, a site on 3443 is added; the GUI keeps its own.
	f.busy["3773"], f.operator = true, true
	web, gui = standbyPlaces(cfg, f.home, "here.tail.ts.net", "100.64.0.9")
	if *web != (standbyPlace{Addr: "127.0.0.1", Port: "3000", URL: "https://here.tail.ts.net:3443/", Serve: "3443"}) || gui.Port != "7345" {
		t.Fatalf("%+v %+v", web, gui)
	}
	// Not the operator, nothing free: plain http on the tailnet address.
	f.operator, f.busy["7345"] = false, true
	web, gui = standbyPlaces(cfg, f.home, "here.tail.ts.net", "100.64.0.9")
	if *web != (standbyPlace{Addr: "100.64.0.9", Port: "3000", URL: "http://here.tail.ts.net:3000/"}) || *gui != (standbyPlace{Addr: "100.64.0.9", Port: "7347", URL: "http://here.tail.ts.net:7347/"}) {
		t.Fatalf("%+v %+v", web, gui)
	}
	// A whole takeover on the published sites: no tailscale serve at all,
	// Forgejo on 3773 behind https://NAME/, the GUI on 7345, nothing on 2586.
	f.busy = map[string]bool{}
	f.copyReady(t)
	if err := run([]string{"standby", "take-over", "-y"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if len(f.has("tailscale serve --")) != 0 || loadStandbyRecord(f.home).Served != nil {
		t.Fatalf("serve: %v", f.calls)
	}
	ini, _ := os.ReadFile(filepath.Join(standbyDir(f.home), "forgejo", "app.ini"))
	if !strings.Contains(string(ini), "HTTP_ADDR = 127.0.0.1\nHTTP_PORT = 3773\n") || !strings.Contains(string(ini), "ROOT_URL = https://here.tail.ts.net/\n") {
		t.Fatalf("%s", ini)
	}
	if g := f.has("systemd-run "); len(g) != 2 || !strings.HasSuffix(g[1], "micedale serve --listen 127.0.0.1:7345") || strings.Contains(g[1], "MICEDALE_SCOPE") {
		t.Fatalf("GUI: %v", g)
	}
	for _, c := range append(f.calls, f.scripts...) {
		if strings.Contains(c, "2586") {
			t.Fatalf("touched ntfy's port: %s", c)
		}
	}
	if parsed := parseServeRoutes(`{"Web": {"sparebox.t.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3773"}}}, "sparebox.t.ts.net:10002": {"Handlers": {"/": {"Proxy": "http://172.22.0.1:8081"}}}, "sparebox.t.ts.net:9": {"Handlers": {"/x": {"Proxy": "http://127.0.0.1:1"}}}}}`); len(parsed) != 1 || parsed["443"] != "3773" {
		t.Fatalf("routes %v", parsed)
	}
}

// A takeover starts Forgejo from the copy with its hooks pointed at it,
// the GUI with this device's own token, both on sites it adds where the
// device publishes none and the account is Tailscale's operator, and
// pushes nothing to a phone (a takeover is status, not danger).
func TestATakeoverStartsTheEssentials(t *testing.T) {
	f := newStandbyFake(t)
	f.copyReady(t)
	f.operator = true
	writeAll(t, filepath.Join(f.home, ".local", "bin", "micedale"), "#!/bin/sh\n")
	var out strings.Builder
	if err := run([]string{"standby", "take-over", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(standbyDir(f.home), "forgejo", "forgejo")
	if h := f.has("forgejo admin regenerate hooks --config " + filepath.Join(standbyDir(f.home), "forgejo", "app.ini")); len(h) != 1 {
		t.Fatalf("hooks:\n%s", strings.Join(f.calls, "\n"))
	}
	runs := f.has("systemd-run ")
	if len(runs) != 2 || !strings.Contains(runs[0], "--unit=lmice-standby-forgejo") || !strings.Contains(runs[0], bin+" web") || !strings.Contains(runs[1], "--unit=lmice-standby-micedale") {
		t.Fatalf("units:\n%s", strings.Join(runs, "\n"))
	}
	if s := f.has("tailscale serve --bg"); len(s) != 2 || !strings.Contains(s[0], "--https=3443 http://127.0.0.1:3000") || !strings.Contains(s[1], "--https=7346 http://127.0.0.1:7347") {
		t.Fatalf("serve: %v", s)
	}
	if len(f.has("micedale token")) != 1 || len(f.has("micedale token --new")) != 0 {
		t.Fatalf("token: %v", f.calls)
	}
	ini, _ := os.ReadFile(filepath.Join(standbyDir(f.home), "forgejo", "app.ini"))
	if !strings.Contains(string(ini), "ROOT_URL = https://here.tail.ts.net:3443/") {
		t.Fatalf("%s", ini)
	}
	rec := loadStandbyRecord(f.home)
	if rec.TookOver != f.now.Unix() || rec.TookBy != "person" || len(rec.Served) != 2 || len(f.pushes) != 0 {
		t.Fatalf("%+v %v", rec, f.pushes)
	}
	if !strings.Contains(out.String(), "https://here.tail.ts.net:3443") {
		t.Fatalf("%s", out.String())
	}
	// Twice is refused: it stands already.
	if err := run([]string{"standby", "take-over", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("twice: %v", err)
	}
	// Without a copy there is nothing to take over with.
	f.record(t, standbyRecord{})
	if err := run([]string{"standby", "take-over", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "no copy") {
		t.Fatalf("no copy: %v", err)
	}
}

// While a takeover stands, a controller that answers again has its
// Forgejo stopped, once, with no push; the run says so with exit 4.
func TestTheRunFencesAReturningController(t *testing.T) {
	f := newStandbyFake(t)
	f.copyReady(t)
	f.record(t, standbyRecord{Copied: 1, TookOver: f.now.Add(-time.Hour).Unix()})
	f.answers, f.fence = true, "stopped"
	if err := run([]string{"standby", "run"}, &strings.Builder{}); cli.ExitCode(err) != 4 {
		t.Fatalf("run: %v", err)
	}
	rec := loadStandbyRecord(f.home)
	if rec.Fenced != f.now.Unix() || len(f.pushes) != 0 {
		t.Fatalf("%+v %v", rec, f.pushes)
	}
	f.fence = "idle"
	run([]string{"standby", "run"}, &strings.Builder{})
	if len(f.pushes) != 0 || len(f.has("rsync")) != 0 {
		t.Fatalf("twice: %v %v", f.pushes, f.calls)
	}
}

// --auto: the run takes over by itself after that long without an answer,
// unless a LAN address still answers; without --auto it never does.
func TestTheRunTakesOverByItselfOnlyWhenSetTo(t *testing.T) {
	f := newStandbyFake(t)
	f.copyReady(t)
	rec := loadStandbyRecord(f.home)
	rec.DownSince = f.now.Add(-40 * time.Minute).Unix()
	f.record(t, rec)
	run([]string{"standby", "run"}, &strings.Builder{})
	if loadStandbyRecord(f.home).TookOver != 0 {
		t.Fatal("took over without --auto")
	}
	writeAll(t, standbyConfigPath(f.home), `{"for": "homeserver", "auto": "30m", "lan": ["192.168.1.10"], "forgejo": {"container": "selfhost-forgejo", "data": "/srv/forgejo/data", "db": "gitea/gitea.db"}}`)
	f.ping = true
	var out strings.Builder
	run([]string{"standby", "run"}, &out)
	if loadStandbyRecord(f.home).TookOver != 0 || !strings.Contains(out.String(), "no automatic takeover") {
		t.Fatalf("took over while the LAN answered: %s", out.String())
	}
	f.ping = false
	run([]string{"standby", "run"}, &strings.Builder{})
	if r := loadStandbyRecord(f.home); r.TookOver == 0 || r.TookBy != "auto" || len(f.pushes) != 0 {
		t.Fatalf("%+v %v", r, f.pushes)
	}
	// A controller that answers resets the clock.
	f2 := newStandbyFake(t)
	f2.copyReady(t)
	f2.answers = true
	f2.record(t, standbyRecord{Copied: f2.now.Unix(), DownSince: 5})
	run([]string{"standby", "run"}, &strings.Builder{})
	if loadStandbyRecord(f2.home).DownSince != 0 {
		t.Fatal("the down clock stayed")
	}
}

// The hand-back: refused until the controller answers; then the standby's
// units and Serve sites stop, its database is made whole, the controller's
// Forgejo is stopped and its journal moved aside, the copy goes back with
// every replaced file kept, the controller's Forgejo starts, the record is
// cleared.
func TestTheHandBackKeepsWhatItReplaces(t *testing.T) {
	f := newStandbyFake(t)
	f.copyReady(t)
	f.record(t, standbyRecord{Copied: 1, TookOver: f.now.Add(-2 * time.Hour).Unix(), Served: []string{"3443", "7346"}})
	if err := run([]string{"standby", "hand-back", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("silent controller: %v", err)
	}
	f.answers = true
	if err := run([]string{"standby", "hand-back"}, &strings.Builder{}); cli.ExitCode(err) != 3 || len(f.has("rsync")) != 0 {
		t.Fatalf("unapproved: %v", err)
	}
	var out strings.Builder
	if err := run([]string{"standby", "hand-back", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	stamp := f.now.Format("20060102-150405")
	if len(f.has("systemctl --user stop")) != 2 || len(f.has("tailscale serve --https=")) != 2 || len(f.has("sqlite3 ")) != 1 {
		t.Fatalf("stops:\n%s", strings.Join(f.calls, "\n"))
	}
	rs := f.has("rsync ")
	if len(rs) != 2 || !strings.Contains(rs[0], "--backup-dir=../.pre-hand-back-"+stamp+"/gitea") || !strings.Contains(rs[0], "--exclude=/conf/") ||
		!strings.HasSuffix(rs[0], " ops@100.64.0.1:/srv/forgejo/data/gitea/") || !strings.Contains(rs[1], "--backup-dir=../.pre-hand-back-"+stamp+"/git") {
		t.Fatalf("rsync:\n%s", strings.Join(rs, "\n"))
	}
	var back, start int = -1, -1
	for i, s := range f.scripts {
		if strings.Contains(s, "wal_checkpoint") {
			back = i
		}
		if strings.Contains(s, "docker start") {
			start = i
		}
	}
	if back < 0 || start < back || !strings.Contains(f.scripts[back], "docker stop 'selfhost-forgejo'") || !strings.Contains(f.scripts[back], "/srv/forgejo/data/.pre-hand-back-"+stamp) ||
		!strings.Contains(f.scripts[start], "regenerate hooks") {
		t.Fatalf("scripts: %v", f.scripts)
	}
	rec := loadStandbyRecord(f.home)
	if rec.TookOver != 0 || rec.HandedBack != f.now.Unix() || rec.Copied != 0 || rec.Served != nil || !strings.Contains(out.String(), ".pre-hand-back-"+stamp) {
		t.Fatalf("%+v %s", rec, out.String())
	}
}

// What `lmice standby` and Attention say: a takeover is critical, an old
// copy a warning, and the steps that make a takeover complete are named.
func TestTheReportJudgesEachStandby(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.Local)
	cfg := `config={"for": "homeserver", "forgejo": {"container": "f", "data": "/d", "db": "gitea/gitea.db"}}`
	state := func(r string) string { return cfg + "\nstate=" + r + "\ntimer=enabled\nuser=u\n" }
	ready := judgeStandby("sparebox", state(`{"copied": `+unixText(now.Add(-5*time.Minute).Unix())+`, "bytes": 3000000000, "forgejo_version": "forgejo version 15.0.10 (x)"}`), now)
	if ready.State != "ready" || !strings.Contains(ready.Detail, "Forgejo 15.0.10") || len(standbyFindings(ready)) != 0 || ready.TakeOver == "" {
		t.Fatalf("%+v", ready)
	}
	if len(ready.Steps) != 2 || !strings.Contains(ready.Steps[1], "sudo tailscale set --operator=u") {
		t.Fatalf("steps %v", ready.Steps)
	}
	// A device that publishes sites on 443 and 7346 already needs no root step.
	sites := `serve={"Web": {"m.t.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3773"}}}, "m.t.ts.net:7346": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:7345"}}}}}`
	if published := judgeStandby("sparebox", state(`{"copied": 1}`)+sites+"\n", now); len(published.Steps) != 1 || strings.Contains(published.Steps[0], "operator") {
		t.Fatalf("steps %v", published.Steps)
	}
	stale := judgeStandby("sparebox", state(`{"copied": `+unixText(now.Add(-3*time.Hour).Unix())+`, "copy_error": "rsync: no route"}`), now)
	if f := standbyFindings(stale); stale.State != "stale" || len(f) != 1 || f[0].Severity != "warn" || !strings.Contains(f[0].Detail, "no route") {
		t.Fatalf("%+v", stale)
	}
	taken := judgeStandby("sparebox", state(`{"copied": 1, "took_over": `+unixText(now.Add(-time.Hour).Unix())+`, "took_by": "auto", "fenced": `+unixText(now.Unix())+`}`), now)
	if f := standbyFindings(taken); taken.State != "taken over" || len(f) != 1 || f[0].Severity != "critical" || !strings.Contains(f[0].Fix, "lmice standby hand-back -d sparebox -y") || !strings.Contains(taken.Detail, "its Forgejo was stopped") {
		t.Fatalf("%+v", taken)
	}
	if none := judgeStandby("macbox", "config=\nstate=\n", now); none.State != "none" || len(standbyFindings(none)) != 0 {
		t.Fatalf("%+v", none)
	}
}

func unixText(n int64) string { return strconv.FormatInt(n, 10) }
