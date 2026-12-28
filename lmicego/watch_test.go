package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeAll writes a file and the folders it needs.
func writeAll(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writeText(t, path, text)
}

// pushes replaces the push and Tailscale for one test: what would have
// gone to the phone is kept, nothing leaves the machine.
type pushed struct{ title, body, topic string }

func fakeWatch(t *testing.T, tailnet string, fail error) *[]pushed {
	t.Helper()
	var sent []pushed
	oldPush, oldTailnet := watchPush, watchTailnet
	watchPush = func(topic, title, body, priority, tags string) error {
		if fail != nil {
			return fail
		}
		sent = append(sent, pushed{title, body, topic})
		return nil
	}
	watchTailnet = func() ([]byte, error) { return []byte(tailnet), nil }
	t.Cleanup(func() { watchPush, watchTailnet = oldPush, oldTailnet })
	return &sent
}

const tailnetRunning = `{"BackendState":"Running","Self":{"HostName":"here","DNSName":"here.example.ts.net."},"Peer":{"k":{"HostName":"homeserver","DNSName":"homeserver.example.ts.net.","Online":false,"LastSeen":"2026-11-13T08:02:00Z"}}}`

func TestAPushAddressMustBeATopicAwayFromWhatItReports(t *testing.T) {
	// This device's tailnet is example.ts.net (tailnetRunning's Self).
	fakeWatch(t, tailnetRunning, nil)
	for _, ok := range []string{"http://sparebox.example.ts.net:2586/fleet", "https://sparebox.example.ts.net:8447/lmice-0a1b2c", "https://NTFY.Example.ts.net./fleet", "http://127.0.0.1:2586/fleet", "https://100.64.0.92:8447/fleet", "https://ntfy.home.internal/fleet"} {
		if err := checkPushURL(ok, []string{"homeserver"}); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for raw, says := range map[string]string{
		// No public ntfy.sh servers: what the watch says
		// stays on the fleet's network.
		"https://ntfy.sh/lmice-0a1b2c":   "outside the fleet",
		"https://8.8.8.8/fleet":          "outside the fleet",
		"https://ntfy.example.com/fleet": "outside the fleet",
		// Another person's tailnet is not the fleet's network, though it
		// is a *.ts.net name too.
		"https://ntfy.other.ts.net:8447/fleet":         "outside the fleet",
		"https://ntfy.notexample.ts.net/fleet":         "outside the fleet",
		"https://example.ts.net/fleet":                 "outside the fleet",
		"https://ntfy.example.ts.net.evil.com/x":       "outside the fleet",
		"https://homeserver.example.ts.net:8447/fleet": "go down with it",
		"https://homeserver.internal/fleet":            "go down with it",
		"https://sparebox.example.ts.net/a/b":          "one word",
		"https://sparebox.example.ts.net/":             "one word",
		"https://sparebox.example.ts.net/x?auth=1":     "ntfy topic URL",
		"https://u:p@sparebox.example.ts.net/x":        "ntfy topic URL",
		"ftp://sparebox.example.ts.net/x":              "ntfy topic URL",
		"sparebox.example.ts.net/x":                    "ntfy topic URL",
	} {
		if err := checkPushURL(raw, []string{"homeserver"}); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	topic, err := ownNtfyTopic()
	want := "https://here.example.ts.net:8447/lmice-watch-"
	if err != nil || !strings.HasPrefix(topic, want) || len(topic) != len(want)+24 || checkPushURL(topic, []string{"homeserver"}) != nil {
		t.Fatalf("%s %v", topic, err)
	}
	// The refusal names this device's tailnet, so the fix is plain.
	if err := checkPushURL("https://ntfy.other.ts.net/fleet", nil); err == nil || !strings.Contains(err.Error(), "this device's tailnet is example.ts.net") {
		t.Fatalf("%v", err)
	}
}

// Without a tailnet name of its own (Tailscale stopped, not installed, or
// a name that would take in every tailnet), no *.ts.net name is the
// fleet's; addresses, loopback and .internal names still are.
func TestATailnetNameIsInsideOnlyOnThisDevicesOwnTailnet(t *testing.T) {
	for _, status := range []string{
		`{"BackendState":"Stopped"}`,
		`{"Self":{"DNSName":"here.ts.net."}}`,
		`{"Self":{"DNSName":"here."}}`,
		`not json`,
	} {
		fakeWatch(t, status, nil)
		if insideFleet("ntfy.example.ts.net") || insideFleet("ntfy.ts.net") {
			t.Errorf("%s: a tailnet name counted as the fleet's", status)
		}
		for _, host := range []string{"localhost", "127.0.0.1", "::1", "100.64.0.92", "fd7a:115c:a1e0::1", "ntfy.home.internal"} {
			if !insideFleet(host) {
				t.Errorf("%s: %s is not inside", status, host)
			}
		}
		if err := checkPushURL("https://ntfy.example.ts.net/fleet", nil); err == nil || !strings.Contains(err.Error(), "tailnet is not known") {
			t.Errorf("%s: %v", status, err)
		}
	}
	fakeWatch(t, "", nil)
	watchTailnet = func() ([]byte, error) {
		return nil, errors.New(`exec: "tailscale": executable file not found in $PATH`)
	}
	if insideFleet("ntfy.example.ts.net") {
		t.Error("without Tailscale a tailnet name counted as the fleet's")
	}
	// A headscale or custom tailnet domain is this device's own as well.
	fakeWatch(t, `{"Self":{"DNSName":"here.mesh.example.org."}}`, nil)
	if !insideFleet("ntfy.mesh.example.org") || insideFleet("ntfy.example.org") || insideFleet("ntfy.example.ts.net") {
		t.Error("the own tailnet's domain is not what decides")
	}
}

// One outage, run by run: no push for a blip, one push once it has lasted
// `after` (danger), none while it lasts and none when it answers again
// (no danger); a push that fails is tried again on the next run.
func TestAnOutageGivesOnePushDownAndNoneBack(t *testing.T) {
	sent := fakeWatch(t, tailnetRunning, nil)
	t0 := time.Date(2026, 11, 13, 9, 0, 0, 0, time.Local)
	down := errors.New("ssh: connect to host homeserver port 22: Connection timed out")
	rec, seen := watchRecord{}, false
	step := func(minutes int, answer error) {
		rec = watchStep(rec, seen, answer, t0.Add(time.Duration(minutes)*time.Minute), watchAfter, "sparebox", "homeserver", "https://sparebox.example.ts.net:8447/lmice-x")
		seen = true
	}
	step(0, nil)
	step(5, down)
	step(10, down)
	if len(*sent) != 0 || rec.OK || rec.Since != t0.Add(5*time.Minute).Unix() {
		t.Fatalf("a 5-minute gap pushed or lost its start: %+v %v", rec, *sent)
	}
	step(15, down)
	if len(*sent) != 1 || rec.Told != "down" || (*sent)[0].title != "homeserver does not answer" {
		t.Fatalf("after 10 minutes: %+v %v", rec, *sent)
	}
	body := (*sent)[0].body
	for _, part := range []string{"sparebox has had no answer from homeserver since 09:05 (10m0s)", "Tailscale last saw it at", "lmice fleet status", "lmice watch -d sparebox"} {
		if !strings.Contains(body, part) {
			t.Fatalf("the notice lacks %q: %s", part, body)
		}
	}
	// The push leaves the fleet (ntfy.sh): no SSH error text or address.
	if strings.Contains(body, "Connection timed out") || strings.Contains(body, "port 22") {
		t.Fatalf("the notice carries the SSH error: %s", body)
	}
	step(20, down)
	step(25, down)
	if len(*sent) != 1 {
		t.Fatalf("pushed again while it lasts: %v", *sent)
	}
	// It answers: no push, the record says it answers.
	step(30, nil)
	if len(*sent) != 1 || rec.Told != "" || rec.PushError != "" || !rec.OK {
		t.Fatalf("back: %+v %v", rec, *sent)
	}
	step(35, nil)
	if len(*sent) != 1 {
		t.Fatalf("pushed when nothing changed: %v", *sent)
	}
	// A second outage whose push cannot be delivered is tried again.
	watchPush = func(string, string, string, string, string) error { return errors.New("ntfy answered 502") }
	step(40, down)
	step(50, down)
	if rec.Told == "down" || rec.PushError == "" {
		t.Fatalf("a failed push was taken as delivered: %+v", rec)
	}
	watchPush = func(topic, title, body, priority, tags string) error {
		*sent = append(*sent, pushed{title, body, topic})
		return nil
	}
	step(55, down)
	if len(*sent) != 2 || rec.Told != "down" || rec.PushError != "" {
		t.Fatalf("the push was not tried again: %+v %v", rec, *sent)
	}
}

// The timer's run, whole: the fleet's SSH command per device (a stub),
// the record kept between runs, exit 4 while a device is down.
func TestTheRunAsksEachDeviceAndKeepsItsRecord(t *testing.T) {
	sent := fakeWatch(t, tailnetRunning, nil)
	homeserver := Machine{ID: "homeserver", Kind: "device", SSH: sshStub(t, "echo 'ssh: connect to host homeserver port 22: No route to host' >&2; exit 255")}
	macbox := Machine{ID: "macbox", Kind: "device", SSH: sshStub(t, "exit 0")}
	reportMachines(t, machinesJSON(t, homeserver, macbox))
	home := os.Getenv("HOME")
	if err := run([]string{"watch", "run"}, new(strings.Builder)); err == nil || !strings.Contains(err.Error(), "watches nothing") {
		t.Fatalf("no settings: %v", err)
	}
	writeAll(t, watchConfigPath(home), `{"targets":["homeserver","macbox"],"push":"https://sparebox.example.ts.net:8447/lmice-x"}`)
	// homeserver has not answered for 20 minutes already.
	old := map[string]watchRecord{"homeserver": {OK: false, Since: time.Now().Add(-20 * time.Minute).Unix(), Checked: time.Now().Add(-5 * time.Minute).Unix()}}
	raw, _ := json.Marshal(old)
	writeAll(t, watchStatePath(home), string(raw))
	var out strings.Builder
	err := run([]string{"watch", "run"}, &out)
	if cli.ExitCode(err) != 4 || len(*sent) != 1 || strings.Contains((*sent)[0].body, "No route to host") || !strings.Contains(out.String(), "No route to host") || !strings.Contains(out.String(), "macbox: answers") {
		t.Fatalf("exit %d %v\n%s\n%v", cli.ExitCode(err), err, out.String(), *sent)
	}
	state := loadWatchState(home)
	if state["homeserver"].Told != "down" || !state["macbox"].OK {
		t.Fatalf("%+v", state)
	}
	if info, err := os.Stat(watchStatePath(home)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the state file: %v %v", info, err)
	}
	// Run again: no second push.
	if err := run([]string{"watch", "run"}, new(strings.Builder)); cli.ExitCode(err) != 4 || len(*sent) != 1 {
		t.Fatalf("again: %v %v", err, *sent)
	}
	// homeserver answers: exit 0 and no push (no danger).
	writeText(t, homeserver.SSH[0], "#!/bin/sh\nexit 0\n")
	if err := run([]string{"watch", "run"}, new(strings.Builder)); err != nil || len(*sent) != 1 {
		t.Fatalf("back: %v %v", err, *sent)
	}
}

// A watcher whose own tailnet is down cannot tell a dead device from its
// own cut: it judges nothing and pushes nothing.
func TestAWatcherOffTheTailnetBlamesNobody(t *testing.T) {
	sent := fakeWatch(t, `{"BackendState":"Stopped"}`, nil)
	homeserver := Machine{ID: "homeserver", Kind: "device", SSH: sshStub(t, "exit 255")}
	reportMachines(t, machinesJSON(t, homeserver))
	home := os.Getenv("HOME")
	writeAll(t, watchConfigPath(home), `{"targets":["homeserver"],"push":"https://sparebox.example.ts.net:8447/lmice-x"}`)
	var out strings.Builder
	if err := run([]string{"watch", "run"}, &out); err != nil || len(*sent) != 0 || !strings.Contains(out.String(), "Tailscale is Stopped") {
		t.Fatalf("%v %s %v", err, out.String(), *sent)
	}
	if _, err := os.Stat(watchStatePath(home)); err == nil {
		t.Fatal("a run that judged nothing wrote a record")
	}
}

func TestSettingAWatchChecksEveryWord(t *testing.T) {
	fakeWatch(t, tailnetRunning, nil)
	homeserver := Machine{ID: "homeserver", Kind: "device", SSH: sshStub(t, "exit 0")}
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: sshStub(t, "exit 0")}
	reportMachines(t, machinesJSON(t, homeserver, pc))
	home := os.Getenv("HOME")
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"watch", "set", "homeserver"}, 2, "--push"},
		{[]string{"watch", "set", "--push", "own"}, 2, "names the devices"},
		{[]string{"watch", "set", "nosuch", "--push", "own", "-y"}, 1, "no machine called"},
		{[]string{"watch", "set", "here", "--push", "own", "-y"}, 2, "cannot watch itself"},
		{[]string{"watch", "set", "pc", "--push", "own", "-y"}, 2, "Windows PC"},
		{[]string{"watch", "set", "homeserver", "--push", "https://homeserver.example.ts.net/fleet", "-y"}, 2, "go down with it"},
		{[]string{"watch", "set", "homeserver", "--push", "own", "--after", "1m", "-y"}, 2, "5m to 24h"},
		{[]string{"watch", "set", "homeserver", "homeserver", "--push", "own", "-y"}, 2, "named twice"},
		{[]string{"watch", "set", "bad;name", "--push", "own", "-y"}, 2, "unexpected"},
		{[]string{"watch", "set", "homeserver", "--push", "own"}, 3, "approval"},
		{[]string{"watch", "run", "-d", "sparebox"}, 2, "runs here"},
		{[]string{"watch", "sideways"}, 2, "usage"},
	} {
		err := run(c.args, new(strings.Builder))
		if cli.ExitCode(err) != c.code || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%v: exit %d, %v", c.args, cli.ExitCode(err), err)
		}
	}
	if _, err := os.Stat(watchConfigPath(home)); err == nil {
		t.Fatal("a refused or unapproved set wrote the settings")
	}
	var out strings.Builder
	if err := run([]string{"watch", "set", "homeserver", "--push", "own", "--after", "15m", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	cfg, ok, err := loadWatchConfig(home)
	if !ok || err != nil || len(cfg.Targets) != 1 || cfg.After != "15m0s" || !strings.HasPrefix(cfg.Push, "https://here.example.ts.net:8447/lmice-watch-") {
		t.Fatalf("%+v %v %v", cfg, ok, err)
	}
	if !strings.Contains(out.String(), "topic "+strings.TrimPrefix(cfg.Push, "https://here.example.ts.net:8447/")) || !strings.Contains(out.String(), "https://here.example.ts.net:8447") || !strings.Contains(out.String(), "lmice watch schedule on -y") {
		t.Fatalf("the person is not told how to subscribe: %s", out.String())
	}
	if info, _ := os.Stat(watchConfigPath(home)); info.Mode().Perm() != 0o600 {
		t.Fatalf("watch.json is %v: its topic is its password", info.Mode())
	}
	j, err := watchJob(home)
	if err != nil || j.check() != nil {
		t.Fatalf("%+v %v", j, err)
	}
	units := j.units("%h/.local/bin/lmice-go")
	if !strings.Contains(units["lmice-watch.service"], "ExecStart=%h/.local/bin/lmice-go watch run") || !strings.Contains(units["lmice-watch.service"], "SuccessExitStatus=4") || !strings.Contains(units["lmice-watch.timer"], "OnUnitActiveSec=5min") {
		t.Fatalf("%v", units)
	}
}

func TestTheReportSaysWhoWatchesAndWhatIsDown(t *testing.T) {
	now := time.Date(2026, 11, 13, 9, 30, 0, 0, time.Local)
	rec := map[string]watchRecord{"homeserver": {OK: false, Since: now.Add(-25 * time.Minute).Unix(), Checked: now.Add(-2 * time.Minute).Unix(), Error: "No route to host", Told: "down"}}
	raw, _ := json.Marshal(rec)
	w := judgeWatch("sparebox", "config={\"targets\":[\"homeserver\"],\"push\":\"https://sparebox.example.ts.net:8447/lmice-x\"}\nstate="+string(raw)+"\ntimer=enabled\n", now)
	if w.Schedule != "on" || len(w.Targets) != 1 || w.Targets[0].State != "down" || !w.Targets[0].Told || !strings.Contains(w.Detail, "watches homeserver") {
		t.Fatalf("%+v", w)
	}
	off := judgeWatch("sparebox", "config={\"targets\":[\"homeserver\"],\"push\":\"https://sparebox.example.ts.net:8447/lmice-x\"}\nstate=\ntimer=disabled\n", now)
	if off.Schedule != "off" || off.Targets[0].State != "not checked yet" || !strings.Contains(off.Detail, "lmice watch schedule on -d sparebox -y") {
		t.Fatalf("%+v", off)
	}
	if none := judgeWatch("macbox", "config=\nstate=\ntimer=\n", now); none.Detail != "watches nothing" || len(none.Targets) != 0 {
		t.Fatalf("%+v", none)
	}
	stale := judgeWatch("sparebox", "config={\"targets\":[\"homeserver\"],\"push\":\"https://sparebox.example.ts.net:8447/lmice-x\"}\nstate={\"homeserver\":{\"ok\":true,\"since\":1,\"checked\":1}}\ntimer=enabled\n", now)
	if !strings.Contains(stale.Detail, "older than 15 minutes") {
		t.Fatalf("a timer that stopped running is not named: %s", stale.Detail)
	}
}

// --fleet names the gap when nothing watches the device it runs on; a
// device that watches it shows with its line.
func TestTheFleetViewNamesAnUnwatchedController(t *testing.T) {
	fakeWatch(t, tailnetRunning, nil)
	sparebox := Machine{ID: "sparebox", Kind: "device", SSH: sshStub(t, "printf 'config=\\nstate=\\ntimer=\\n'")}
	reportMachines(t, machinesJSON(t, sparebox))
	var out strings.Builder
	if err := run([]string{"watch", "--fleet", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r WatchReport
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil || !strings.Contains(r.Unwatched, "No device watches here") || len(r.Watchers) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
	watching := Machine{ID: "sparebox", Kind: "device", SSH: sshStub(t, `printf 'config={"targets":["here"],"push":"https://sparebox.example.ts.net:8447/lmice-x"}\nstate=\ntimer=enabled\n'`)}
	reportMachines(t, machinesJSON(t, watching))
	out.Reset()
	if err := run([]string{"watch", "--fleet"}, &out); err != nil || strings.Contains(out.String(), "No device watches") || !strings.Contains(out.String(), "sparebox") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}
