package gui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func linuxmiceTestServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{Listen: "127.0.0.1:0", DataDir: dir, EnvFile: filepath.Join(dir, "micedale.env"), DeviceID: "test-device", Scope: "private", Token: "test-token-0123456789abcdef0123456789"}
	return NewServer(cfg)
}

func getLinuxMice(t *testing.T, server *Server, path string) (int, LinuxMiceView) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Host = "127.0.0.1:7345"
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	var view LinuxMiceView
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
			t.Fatalf("decode view: %v: %s", err, w.Body.String())
		}
	}
	return w.Code, view
}

func TestLinuxMiceViewsPassJSONThroughAndValidateInput(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\nprintf '{\"schema_version\":\"linuxmice.workspace.map.v1\",\"ok\":true}'\nexit 4\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	server := linuxmiceTestServer(t)

	code, view := getLinuxMice(t, server, "/v1/linuxmice/map")
	if code != http.StatusOK || !view.Available || view.Error != "" {
		t.Fatalf("map view: %d %+v", code, view)
	}
	if !strings.Contains(string(view.Data), "linuxmice.workspace.map.v1") {
		t.Fatalf("data not passed through: %s", view.Data)
	}
	args, _ := os.ReadFile(argsFile)
	if got := strings.Fields(string(args)); strings.Join(got, " ") != "workspace map --format json" {
		t.Fatalf("unexpected lmice arguments: %q", got)
	}

	code, _ = getLinuxMice(t, server, "/v1/linuxmice/diff?location=~/Documents/x&a=laptop&b=server")
	if code != http.StatusOK {
		t.Fatalf("diff status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "workspace diff ~/Documents/x --between laptop server --format json" {
		t.Fatalf("unexpected diff arguments: %q", got)
	}

	// What fills a device's disk: lmice space for that one device.
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/disk?device=homeserver"); code != http.StatusOK {
		t.Fatalf("disk status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "space --device homeserver --format json" {
		t.Fatalf("unexpected disk arguments: %q", got)
	}

	// Runtimes and downloaded browser builds against their support dates.
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/eol"); code != http.StatusOK {
		t.Fatalf("eol status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "eol --fleet --format json" {
		t.Fatalf("unexpected eol arguments: %q", got)
	}

	// Third-party packages against the advisory lists: exit 4 (found
	// something) still passes its JSON through.
	code, view = getLinuxMice(t, server, "/v1/linuxmice/deps")
	if code != http.StatusOK || view.ExitCode != 4 || view.Error != "" || len(view.Data) == 0 {
		t.Fatalf("deps view: %d %+v", code, view)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "deps --fleet --format json" {
		t.Fatalf("unexpected deps arguments: %q", got)
	}

	// Everything about one machine: lmice describe (ADR 0105).
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/describe?device=web-vps"); code != http.StatusOK {
		t.Fatalf("describe status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "describe --with-text --device web-vps --format json" {
		t.Fatalf("unexpected describe arguments: %q", got)
	}

	// One server's setup steps, read-only: lmice server.
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/server?device=web-vps"); code != http.StatusOK {
		t.Fatalf("server status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "server --device web-vps --format json" {
		t.Fatalf("unexpected server arguments: %q", got)
	}

	// What made this machine hot: lmice heat, its window and a moment.
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/heat?since=7d&at=03:41"); code != http.StatusOK {
		t.Fatalf("heat status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "heat --since 7d --at 03:41 --format json" {
		t.Fatalf("unexpected heat arguments: %q", got)
	}
	// Another device's record, what uses the CPU now there, and the fleet.
	for path, want := range map[string]string{
		"/v1/linuxmice/heat?device=web-vps&since=24h": "heat --device web-vps --since 24h --format json",
		"/v1/linuxmice/heat?device=web-vps&now=1":     "heat --now --device web-vps --format json",
		"/v1/linuxmice/heat?fleet=1":                  "heat --fleet --format json",
	} {
		if code, _ := getLinuxMice(t, server, path); code != http.StatusOK {
			t.Fatalf("%s: status %d", path, code)
		}
		args, _ = os.ReadFile(argsFile)
		if got := strings.Join(strings.Fields(string(args)), " "); got != want {
			t.Fatalf("%s: unexpected heat arguments: %q", path, got)
		}
	}

	// The change log, and a search in all of it (lmice changes --since --search).
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/changes"); code != http.StatusOK {
		t.Fatalf("changes status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "changes --format json" {
		t.Fatalf("unexpected changes arguments: %q", got)
	}
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/changes?since=3d&search=-y+fleet+exec"); code != http.StatusOK {
		t.Fatalf("changes search status %d", code)
	}
	args, _ = os.ReadFile(argsFile)
	if got := strings.Split(strings.TrimSpace(string(args)), "\n"); strings.Join(got, "|") != "changes|--since=3d|--search=-y fleet exec|--format|json" {
		t.Fatalf("unexpected changes search arguments: %q", got)
	}

	for _, path := range []string{
		"/v1/linuxmice/changes?since=yesterday",
		"/v1/linuxmice/changes?search=a%0Ab",
		"/v1/linuxmice/disk?device=--fleet",
		"/v1/linuxmice/describe?device=--part",
		"/v1/linuxmice/server?device=--admin",
		"/v1/linuxmice/heat?since=--fleet",
		"/v1/linuxmice/heat?since=30m",
		"/v1/linuxmice/heat?at=24:00",
		"/v1/linuxmice/heat?at=3:41",
		"/v1/linuxmice/heat?device=--fleet",
		"/v1/linuxmice/heat?device=a%3Bb",
		"/v1/linuxmice/heat?now=5",
		"/v1/linuxmice/heat?now=--fleet",
		"/v1/linuxmice/heat?fleet=yes",
		"/v1/linuxmice/heat?fleet=1&device=web-vps",
		"/v1/linuxmice/heat?fleet=1&now=1",
		"/v1/linuxmice/heat?fleet=1&since=24h",
		"/v1/linuxmice/heat?now=1&at=03:41",
		"/v1/linuxmice/diff?location=/etc/passwd&a=laptop&b=server",
		"/v1/linuxmice/diff?location=~/x&a=--execute&b=server",
		"/v1/linuxmice/diff?location=~/x&a=a;rm&b=b",
	} {
		if code, _ := getLinuxMice(t, server, path); code != http.StatusBadRequest {
			t.Fatalf("%s: want 400, got %d", path, code)
		}
	}
	if code, _ := getLinuxMice(t, server, "/v1/linuxmice/carry"); code != http.StatusNotFound {
		t.Fatalf("unknown view: want 404, got %d", code)
	}
}

func TestLinuxMiceViewWithoutBinaryIsUnavailable(t *testing.T) {
	// No lmice anywhere this process could find one, so nothing real runs.
	t.Setenv("MICEDALE_LMICE", "")
	t.Setenv("PATH", t.TempDir())
	setTestHome(t, t.TempDir())
	if LinuxMiceBinary() != "" && LinuxMiceBinary() != "/usr/local/bin/lmice" && LinuxMiceBinary() != "/usr/bin/lmice" {
		t.Fatalf("unexpected lmice: %s", LinuxMiceBinary())
	}
	if LinuxMiceBinary() != "" {
		t.Skip("a system-wide lmice is installed")
	}
	view := RunLinuxMiceView(t.Context(), "map", linuxmiceViews["map"], linuxmiceTimeout)
	if view.Available || view.Hint == "" {
		t.Fatalf("missing lmice should be reported as unavailable with a hint: %+v", view)
	}
}

func postJob(t *testing.T, server *Server, body string, origin string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/linuxmice/jobs", bytes.NewBufferString(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Host = "127.0.0.1:7345"
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	return w
}

func TestLinuxMiceJobsPlanFreelyAndChangeOnlyWhenAllowed(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\nprintf '{\"schema_version\":\"linuxmice.workspace.sync.v1\"}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_ACTIONS", "")
	server := linuxmiceTestServer(t)

	w := postJob(t, server, `{"kind":"plan-sync","a":"laptop","b":"server"}`, "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("plan job: %d %s", w.Code, w.Body.String())
	}
	var job LinuxMiceJob
	_ = json.Unmarshal(w.Body.Bytes(), &job)
	if job.Changes || job.Command != "lmice workspace sync laptop server --format json" {
		t.Fatalf("unexpected plan job: %+v", job)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		current, _ := server.linuxmice.job(job.ID)
		if current.State != "running" {
			if current.State != "done" || !strings.Contains(string(current.View.Data), "sync.v1") {
				t.Fatalf("plan job finished badly: %+v", current)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("plan job did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if w := postJob(t, server, `{"kind":"execute-sync","a":"laptop","b":"server"}`, ""); w.Code != http.StatusForbidden {
		t.Fatalf("execute without MICEDALE_ACTIONS: want 403, got %d", w.Code)
	}
	if w := postJob(t, server, `{"kind":"plan-sync","a":"laptop","b":"server"}`, "https://evil.example"); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Fatalf("cross-origin job: want it refused, got %d", w.Code)
	}
	for _, body := range []string{
		`{"kind":"plan-sync","a":"laptop","b":"laptop"}`,
		`{"kind":"plan-sync","a":"-x","b":"server"}`,
		`{"kind":"integration-enable","id":"Bad;id","device":"laptop"}`,
		`{"kind":"agents-start","device":"-x"}`,
		`{"kind":"rm"}`,
	} {
		if w := postJob(t, server, body, ""); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: want 400, got %d", body, w.Code)
		}
	}

	t.Setenv("MICEDALE_ACTIONS", "1")
	w = postJob(t, server, `{"kind":"integration-disable","id":"gitdcy","device":"server"}`, "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("allowed change: %d %s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &job)
	if !job.Changes || job.Command != "lmice --yes integrations disable gitdcy --device server --format json" {
		t.Fatalf("unexpected change job: %+v", job)
	}
	// Wait for the change to run against the fake lmice before the test's
	// environment (MICEDALE_LMICE) is restored; it must never reach a real one.
	waitForJob(t, server, job.ID)
	args, _ := os.ReadFile(argsFile)
	if got := strings.Join(strings.Fields(string(args)), " "); got != "--yes integrations disable gitdcy --device server --format json" {
		t.Fatalf("change job did not run against the fake lmice: %q", got)
	}
}

func TestLinuxMiceAgentJobsMapToWords(t *testing.T) {
	for kind, want := range map[string]string{
		"agents-start":       "agents start --device server --yes --format json",
		"agents-stop":        "agents stop --device server --yes --format json",
		"agents-browser-on":  "agents browser on --device server --yes --format json",
		"agents-browser-off": "agents browser off --device server --yes --format json",
		"agents-desktop-on":  "agents desktop on --device server --yes --format json",
		"agents-desktop-off": "agents desktop off --device server --yes --format json",
		"agents-park":        "agents park --device server --yes --format json",
		"agents-park-back":   "agents park back --device server --yes --format json",
		"projects-tidy":      "projects tidy --yes --format json",
	} {
		args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: kind, Device: "server"})
		if err != nil || !changes || strings.Join(args, " ") != want {
			t.Fatalf("%s: got %q changes=%v err=%v", kind, args, changes, err)
		}
	}
}

func TestLinuxMiceHandoverAndSkillJobsMapToWords(t *testing.T) {
	for _, c := range []struct {
		req  LinuxMiceJobRequest
		want string
	}{
		{LinuxMiceJobRequest{Kind: "handover-pack", ID: "work-laptop", Device: "macbox"}, "--yes --format json handover pack work-laptop --device macbox"},
		{LinuxMiceJobRequest{Kind: "handover-pack", ID: "work-laptop", Device: "macbox", A: "/media/usb"}, "--yes --format json handover pack work-laptop --device macbox --to /media/usb"},
		{LinuxMiceJobRequest{Kind: "handover-clear", ID: "work-laptop", Device: "homeserver"}, "--yes --format json handover clear work-laptop --device homeserver"},
		{LinuxMiceJobRequest{Kind: "handover-purge", ID: "work-laptop", Device: "homeserver"}, "--yes --format json handover purge work-laptop --device homeserver"},
		{LinuxMiceJobRequest{Kind: "handover-receipt", ID: "work-laptop", A: "/tmp/receipt.txt"}, "--yes --format json handover receipt work-laptop /tmp/receipt.txt"},
		{LinuxMiceJobRequest{Kind: "handover-checklist", ID: "work-laptop"}, "--yes --format json handover checklist work-laptop"},
		{LinuxMiceJobRequest{Kind: "skills-off", ID: "safe-yeet", A: "claude"}, "--yes --format json skills off safe-yeet --agent claude"},
		{LinuxMiceJobRequest{Kind: "skills-off", ID: "safe-yeet", A: "cursor"}, "--yes --format json skills off safe-yeet --agent cursor"},
		{LinuxMiceJobRequest{Kind: "skills-on", ID: "safe-yeet"}, "--yes --format json skills on safe-yeet"},
		{LinuxMiceJobRequest{Kind: "harden-apply", Device: "web-vps"}, "--yes --format json harden apply --device web-vps"},
		{LinuxMiceJobRequest{Kind: "harden-apply", Device: "homeserver", A: "until-reboot"}, "--yes --format json harden apply --device homeserver --until-reboot"},
		{LinuxMiceJobRequest{Kind: "harden-off", Device: "homeserver"}, "--yes --format json harden off --device homeserver"},
	} {
		args, changes, err := linuxmiceJobArgs(c.req)
		if err != nil || !changes || strings.Join(args, " ") != c.want {
			t.Fatalf("%+v: got %q changes=%v err=%v", c.req, args, changes, err)
		}
	}
	for _, req := range []LinuxMiceJobRequest{
		{Kind: "handover-pack", ID: "Bad Name", Device: "macbox"},
		{Kind: "handover-clear", ID: "work-laptop", Device: "-x"},
		{Kind: "handover-clear", ID: "work-laptop", Device: "macbox", A: "/media/usb"},
		{Kind: "handover-pack", ID: "work-laptop", Device: "macbox", A: "~/../etc"},
		{Kind: "handover-receipt", ID: "work-laptop", A: "relative.txt"},
		{Kind: "handover-checklist", ID: "work-laptop", A: "/etc"},
		{Kind: "handover-checklist", ID: "Bad Name"},
		{Kind: "skills-off", ID: "safe-yeet", A: "Cursor; rm"},
		{Kind: "skills-off", ID: "safe-yeet", A: "--all"},
		{Kind: "skills-on", ID: "--all"},
		{Kind: "harden-apply", Device: "-x"},
		{Kind: "harden-apply", Device: "homeserver", A: "forever; rm"},
		{Kind: "harden-off", Device: "homeserver", A: "until-reboot"},
		// lmice-root is kept and not installed (ADR 0123): no job installs it.
		{Kind: "root-install", Device: "server1"},
	} {
		if _, _, err := linuxmiceJobArgs(req); err == nil {
			t.Fatalf("%+v: want a refusal", req)
		}
	}
}

func TestLinuxMiceGuardJobsMapToWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "guard-scan"})
	if err != nil || changes || strings.Join(args, " ") != "--format json guard scan" {
		t.Fatalf("guard-scan: got %q changes=%v err=%v", args, changes, err)
	}
	// The workflow check reads, changes nothing, with no --yes.
	args, changes, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "guard-actions", Device: "sparebox"})
	if err != nil || changes || strings.Join(args, " ") != "--format json guard --device sparebox actions" {
		t.Fatalf("guard-actions: got %q changes=%v err=%v", args, changes, err)
	}
	for _, c := range []struct {
		req  LinuxMiceJobRequest
		want string
	}{
		{LinuxMiceJobRequest{Kind: "guard-install", Device: "laptop"}, "--yes --format json guard --device laptop install"},
	} {
		args, changes, err := linuxmiceJobArgs(c.req)
		if err != nil || !changes || strings.Join(args, " ") != c.want {
			t.Fatalf("%s: got %q changes=%v err=%v", c.req.Kind, args, changes, err)
		}
	}
	// A repository's rules are GitDCY's (gitdcy rules): no job writes them.
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "guard-add", A: "~/x", B: "selfhosted"},
		{Kind: "guard-remove", A: "~/x"},
		{Kind: "guard-personal", A: "Jane Doe"},
		{Kind: "guard-allow", A: "colleague@example.com"},
		{Kind: "guard-install", Device: "x;rm"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestLinuxMiceReleaseJobsMapToWords(t *testing.T) {
	for kind, want := range map[string]string{
		"tool-publish": "tools publish dash --yes --format json",
		"tool-install": "tools install dash --device server --yes --format json",
	} {
		args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: kind, ID: "dash", Device: "server"})
		if err != nil || !changes || strings.Join(args, " ") != want {
			t.Fatalf("%s: got %q changes=%v err=%v", kind, args, changes, err)
		}
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "tool-install", ID: "dash", Device: "x;rm"}); err == nil {
		t.Fatal("a bad device name was accepted")
	}
}

func TestLinuxMiceDesktopProfileJobsMapToWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "agents-desktop-open", ID: "work", Device: "server"})
	if err != nil || !changes || strings.Join(args, " ") != "agents desktop open work --device server --yes --format json" {
		t.Fatalf("got %q changes=%v err=%v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "agents-desktop-close", ID: "../x", Device: "server"}); err == nil {
		t.Fatal("a bad profile name was accepted")
	}
}

func TestLinuxMiceServerJobs(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-reboot", ID: "example-vps"})
	if err != nil || !changes || strings.Join(args, " ") != "servers reboot -d example-vps --yes --format json" {
		t.Fatalf("got %q changes=%v err=%v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-update", ID: "x;reboot"}); err == nil {
		t.Fatal("a bad server name was accepted")
	}
	args, changes, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-setup", Device: "example-vps"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes server setup --device example-vps --format json" {
		t.Fatalf("setup: got %q changes=%v err=%v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "server-setup", Device: "--admin"}); err == nil {
		t.Fatal("setup took a flag for a server")
	}
}

func TestLinuxMiceBackupsPullJob(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "backups-pull"})
	if err != nil || !changes || strings.Join(args, " ") != "backups pull --yes --format json" {
		t.Fatalf("got %q changes=%v err=%v", args, changes, err)
	}
}

// A fleet head's backup: made on the head, pulled by its owner; neither
// takes a device or a path from the request.
func TestLinuxMiceServerBackupJobs(t *testing.T) {
	for kind, want := range map[string]string{"server-backup-make": "server backup make --yes --format json", "server-backup-pull": "server backup pull --yes --format json"} {
		args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: kind, Device: "x;rm", ID: "../x"})
		if err != nil || !changes || strings.Join(args, " ") != want {
			t.Errorf("%s: got %q changes=%v err=%v", kind, args, changes, err)
		}
	}
}

// A device's data: saved, pulled where the backup key is, restored onto a
// device opened here or on the key's device; device names only.
func TestLinuxMiceSpaceDataJobs(t *testing.T) {
	for _, c := range []struct {
		req  LinuxMiceJobRequest
		want string
	}{
		{LinuxMiceJobRequest{Kind: "space-data-save", Device: "box"}, "space data save --device box --yes --format json"},
		{LinuxMiceJobRequest{Kind: "space-data-pull", Device: "x;rm"}, "space data pull --yes --format json"},
		{LinuxMiceJobRequest{Kind: "space-data-restore", Device: "new", B: "old"}, "space data restore --device new --from old --yes --format json"},
		{LinuxMiceJobRequest{Kind: "space-data-restore", Device: "new", B: "old", A: "k"}, "space data restore --device new --from old --key-on k --yes --format json"},
	} {
		args, changes, err := linuxmiceJobArgs(c.req)
		if err != nil || !changes || strings.Join(args, " ") != c.want {
			t.Errorf("%+v: got %q changes=%v err=%v", c.req, args, changes, err)
		}
	}
	for _, req := range []LinuxMiceJobRequest{{Kind: "space-data-save", Device: "x;rm"}, {Kind: "space-data-restore", Device: "new"}, {Kind: "space-data-restore", Device: "new", B: "old", A: "-x"}} {
		if _, _, err := linuxmiceJobArgs(req); err == nil {
			t.Errorf("%+v taken", req)
		}
	}
}

// The Backups page's "Copy to USB now…": lmice backups usb, approved.
func TestLinuxMiceBackupsUSBJob(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "backups-usb", Device: "x;rm"})
	if err != nil || !changes || strings.Join(args, " ") != "backups usb --yes --format json" {
		t.Fatalf("got %q changes=%v err=%v", args, changes, err)
	}
}

// Attention's button on a critical disk: lmice clean --emergency there.
func TestLinuxMiceEmergencyCleanJob(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "clean-emergency", Device: "homeserver"})
	if err != nil || !changes || strings.Join(args, " ") != "clean --emergency --device homeserver --yes --format json" {
		t.Fatalf("got %q changes=%v err=%v", args, changes, err)
	}
	for _, device := range []string{"", "-y", "a b", "x;rm"} {
		if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "clean-emergency", Device: device}); err == nil {
			t.Fatalf("%q was accepted", device)
		}
	}
}

// The disk check's switch beside the disk view: lmice schedules on|off
// clean for that device; only a plain word passes (lmice refuses a word
// that is no schedule).
func TestLinuxMiceDiskCheckScheduleJob(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "schedule-on", ID: "clean", Device: "sparebox"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes schedules on clean --device sparebox" {
		t.Fatalf("got %q changes=%v err=%v", args, changes, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "schedule-off", ID: "malware"}); err != nil || strings.Join(args, " ") != "--yes schedules off malware" {
		t.Fatalf("got %q err=%v", args, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "schedule-on", ID: "heat"}); err != nil || strings.Join(args, " ") != "--yes schedules on heat" {
		t.Fatalf("heat's minute record: %q err=%v", args, err)
	}
	for _, id := range []string{"", "clean;rm", "../clean", "--all", "Clean"} {
		if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "schedule-on", ID: id}); err == nil {
			t.Fatalf("%q was accepted", id)
		}
	}
}

func TestLinuxMiceSetupJobsMapToWords(t *testing.T) {
	for kind, want := range map[string]struct {
		args    string
		changes bool
	}{
		"setup-check": {"setup --device oldlaptop --like server --format json", false},
		"setup-save":  {"setup save --device oldlaptop --yes --format json", true},
		"setup-apply": {"setup apply --device oldlaptop --like server --yes --format json", true},
	} {
		args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: kind, Device: "oldlaptop", B: "server"})
		if err != nil || changes != want.changes || strings.Join(args, " ") != want.args {
			t.Fatalf("%s: got %q changes=%v err=%v", kind, args, changes, err)
		}
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "setup-apply", Device: "oldlaptop", B: "--yes"}); err == nil {
		t.Fatal("a flag was accepted as the --like device")
	}
}

func waitForJob(t *testing.T, server *Server, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		current, _ := server.linuxmice.job(id)
		if current.State != "running" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("job did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestLinuxMiceOrgFixJob(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "org-fix", ID: "screen-lock", Device: "sparebox"})
	if err != nil || !changes || strings.Join(args, " ") != "org fix screen-lock -d sparebox --yes --format json" {
		t.Fatalf("got %q changes=%v err=%v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "org-fix", ID: "firewall", Device: "sparebox"}); err == nil {
		t.Fatal("a firewall change was accepted from the page")
	}
}

func TestAChangeThatAnswersInTextIsDone(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\necho 'yes: non-interactive approval flag accepted' >&2\necho 'notetaker is on for claude'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	view := runLinuxMiceWith(t.Context(), fake, "skills-on", []string{"--yes", "skills", "on", "notetaker"}, 10*time.Second)
	if view.Error != "" || view.Output != "notetaker is on for claude" {
		t.Fatalf("a text answer with exit 0 is done: %+v", view)
	}
	failing := filepath.Join(dir, "lmice-fails")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\necho 'error: no such skill' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	view = runLinuxMiceWith(t.Context(), failing, "skills-on", []string{"skills", "on", "x"}, 10*time.Second)
	if view.Error == "" || view.Output != "" {
		t.Fatalf("exit 1 is a failure: %+v", view)
	}
}

// The Tweaks page's Explain (ADR 0112): lmice tweaks note with the button's
// approval, every item one checked word, nothing else reaching lmice.
func TestTweakNoteJobsMapToWords(t *testing.T) {
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "hold", Device: "gamepc-wsl", A: "4h"}); err != nil || strings.Join(args, " ") != "--yes hold --device gamepc-wsl --for 4h --format json" {
		t.Errorf("hold: %q %v", args, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "hold-off", Device: "gamepc-wsl"}); err != nil || strings.Join(args, " ") != "--yes hold off --device gamepc-wsl --format json" {
		t.Errorf("hold-off: %q %v", args, err)
	}
	for _, bad := range []LinuxMiceJobRequest{{Kind: "hold", Device: "--x", A: "4h"}, {Kind: "hold", Device: "pc", A: "4h; id"}, {Kind: "hold", Device: "pc", A: ""}} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	fp := "SHA256:SDeB5PAyTa7TnS00VrBFlFo55xjzZymatYPvUUU1fck"
	// lmice deps unused / used: a path, an optional device, who said so.
	words := `Alex, 2026-11-08: "no i dont use those"`
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "deps-unused", ID: "~/.local/bin/act", Device: "sparebox", A: " " + words + " "}); err != nil || !changes || strings.Join(args, "|") != "--yes|deps|unused|~/.local/bin/act|--why|"+words+"|--device|sparebox|--format|json" {
		t.Errorf("deps-unused: %q %v %v", args, changes, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "deps-used", ID: "~/Documents/github/blog"}); err != nil || strings.Join(args, " ") != "--yes deps used ~/Documents/github/blog --format json" {
		t.Errorf("deps-used: %q %v", args, err)
	}
	// lmice deps fix: one advisory on one device, a major version only
	// when asked.
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "deps-fix", ID: "CVE-2026-111497", Device: "sparebox"}); err != nil || !changes || strings.Join(args, " ") != "--yes deps fix --device sparebox --advisory CVE-2026-111497 --format json" {
		t.Errorf("deps-fix: %q %v %v", args, changes, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "deps-fix", ID: "GHSA-aaaa-bbbb-cccc", Device: "sparebox", B: "major"}); err != nil || strings.Join(args, " ") != "--yes deps fix --device sparebox --advisory GHSA-aaaa-bbbb-cccc --major --format json" {
		t.Errorf("deps-fix major: %q %v", args, err)
	}
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "deps-fix", ID: "ruby", Device: "sparebox", B: "runtime"}); err != nil || !changes || strings.Join(args, " ") != "--yes deps fix --device sparebox --runtime ruby --format json" {
		t.Errorf("deps-fix runtime: %q %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "deps-fix", ID: "--all", Device: "box", B: "runtime"},
		{Kind: "deps-fix", ID: "Ruby;x", Device: "box", B: "runtime"},
		{Kind: "deps-unused", ID: "--fleet", A: "x"},
		{Kind: "deps-unused", ID: "Documents/x", A: "x"},
		{Kind: "deps-unused", ID: "~/a/../b", A: "x"},
		{Kind: "deps-unused", ID: "~/a/", A: "x"},
		{Kind: "deps-unused", ID: "~/a", A: ""},
		{Kind: "deps-unused", ID: "~/a", A: "two\nlines"},
		{Kind: "deps-used", ID: "~/a", Device: "--fleet"},
		{Kind: "deps-fix", ID: "--all", Device: "box"},
		{Kind: "deps-fix", ID: "CVE-2026-1", Device: ""},
		{Kind: "deps-fix", ID: "CVE-2026-1", Device: "box", B: "all"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "intrusion-known", ID: fp, A: " Alex's iPhone ", B: "anywhere"}); err != nil || !changes || strings.Join(args, " ") != "--yes intrusion known "+fp+" --holder Alex's iPhone --anywhere --format json" {
		t.Errorf("intrusion-known: %q %v %v", args, changes, err)
	}
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "intrusion-threat-known", ID: "Trojan:Win32/ClickFix.PM!MTB", Device: "pc1", A: " our own script ", B: "2026-11-21 00:31", Items: []string{"windows"}}); err != nil || !changes || strings.Join(args, " ") != "--yes intrusion known --threat Trojan:Win32/ClickFix.PM!MTB --device pc1 --detected 2026-11-21 00:31 --why our own script --windows --format json" {
		t.Errorf("intrusion-threat-known: %q %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "intrusion-threat-known", ID: "", Device: "pc1", A: "x", B: "2026-11-21 00:31"},
		{Kind: "intrusion-threat-known", ID: "T", Device: "--fleet", A: "x", B: "2026-11-21 00:31"},
		{Kind: "intrusion-threat-known", ID: "T", Device: "pc1", A: "x", B: "yesterday"},
		{Kind: "intrusion-threat-known", ID: "T", Device: "pc1", A: "two\nlines", B: "2026-11-21 00:31"},
		{Kind: "intrusion-threat-known", ID: "T", Device: "pc1", A: "x", B: "2026-11-21 00:31", Items: []string{"linux"}},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "intrusion-known", ID: "SHA256:short", A: "x"},
		{Kind: "intrusion-known", ID: "--holder", A: "x"},
		{Kind: "intrusion-known", ID: fp, A: ""},
		{Kind: "intrusion-known", ID: fp, A: "two\nlines"},
		{Kind: "intrusion-known", ID: fp, A: "x", B: "everywhere"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "intrusion-admin-known", ID: `AzureAD\Sam Example`, Device: "gamepc-wsl", A: " Alex ", B: "windows"}); err != nil || !changes || strings.Join(args, "|") != `--yes|intrusion|known|--admin|AzureAD\Sam Example|--device|gamepc-wsl|--holder|Alex|--windows|--format|json` {
		t.Errorf("intrusion-admin-known: %q %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "intrusion-admin-known", ID: "", Device: "tvpc", A: "x"},
		{Kind: "intrusion-admin-known", ID: "--fleet", Device: "tvpc", A: "x"},
		{Kind: "intrusion-admin-known", ID: "a|b", Device: "tvpc", A: "x"},
		{Kind: "intrusion-admin-known", ID: "helper", Device: "", A: "x"},
		{Kind: "intrusion-admin-known", ID: "helper", Device: "tvpc/windows", A: "x"},
		{Kind: "intrusion-admin-known", ID: "helper", Device: "tvpc", A: ""},
		{Kind: "intrusion-admin-known", ID: "helper", Device: "tvpc", A: "two\nlines"},
		{Kind: "intrusion-admin-known", ID: "helper", Device: "tvpc", A: "x", B: "linux"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	// lmice ssh's changes: a key's fingerprint and one device, nothing else.
	for _, c := range []struct {
		req  LinuxMiceJobRequest
		want string
	}{
		{LinuxMiceJobRequest{Kind: "ssh-allow", ID: fp, Device: "sparebox"}, "--yes ssh allow " + fp + " --device sparebox --format json"},
		{LinuxMiceJobRequest{Kind: "ssh-revoke", ID: fp, Device: "sparebox"}, "--yes ssh revoke " + fp + " --device sparebox --format json"},
		{LinuxMiceJobRequest{Kind: "ssh-keys-only", Device: "sparebox"}, "--yes ssh keys-only --device sparebox --format json"},
	} {
		if args, changes, err := linuxmiceJobArgs(c.req); err != nil || !changes || strings.Join(args, " ") != c.want {
			t.Errorf("%+v: %q %v %v", c.req, args, changes, err)
		}
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "ssh-allow", ID: "SHA256:short", Device: "sparebox"},
		{Kind: "ssh-revoke", ID: fp, Device: "--fleet"},
		{Kind: "ssh-allow", ID: fp},
		{Kind: "ssh-keys-only", Device: "-y"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	// A rebuild drill's teardown: one device, nothing else.
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "drill-end", Device: "sparebox"}); err != nil || !changes || strings.Join(args, " ") != "--yes drill end --device sparebox --format json" {
		t.Errorf("drill-end: %q %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{{Kind: "drill-end"}, {Kind: "drill-end", Device: "--fleet"}, {Kind: "drill-end", Device: "sparebox; reboot"}} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "tweaks-note", ID: "broadcom-wifi", Device: "sparebox", A: "Wi-Fi stays up", B: "", Items: []string{"path:/etc/modprobe.d/b43.conf", "unit:wifi-*", "path:!/etc/apparmor.d/nautilus"}})
	want := "--yes tweaks note broadcom-wifi --device sparebox --what Wi-Fi stays up --path /etc/modprobe.d/b43.conf --unit wifi-* --path !/etc/apparmor.d/nautilus --format json"
	if err != nil || !changes || strings.Join(args, " ") != want {
		t.Fatalf("got %q changes=%v err=%v", strings.Join(args, " "), changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "tweaks-note", ID: "x y", Device: "sparebox", Items: []string{"path:/etc/x"}},
		{Kind: "tweaks-note", ID: "-y", Device: "sparebox", Items: []string{"path:/etc/x"}},
		{Kind: "tweaks-note", ID: "x", Device: "--sparebox", Items: []string{"path:/etc/x"}},
		{Kind: "tweaks-note", ID: "x", Device: "sparebox", Items: []string{"path:/etc/x; rm -rf /"}},
		{Kind: "tweaks-note", ID: "x", Device: "sparebox", Items: []string{"script:/etc/x"}},
		{Kind: "tweaks-note", ID: "x", Device: "sparebox", A: "two\nlines", Items: []string{"path:/etc/x"}},
		{Kind: "tweaks-note", ID: "x", Device: "laptop", Items: []string{"windows:registry:HKLM\\x"}},
		{Kind: "tweaks-note", ID: "x", Device: "laptop", Items: []string{"windows:service:a\nb"}},
		{Kind: "tweaks-note", ID: "x", Device: "box1", Items: []string{"path:/etc/a b'c"}},
		{Kind: "tweaks-note", ID: "x", Device: "box1", Items: []string{"path:/etc/a $(id)"}},
		{Kind: "tweaks-note", ID: "x", Device: "box1", Items: []string{"path:/etc/a\nb"}},
		{Kind: "tweaks-note", ID: "x", Device: "box1", Items: []string{"path:/etc/a "}},
		{Kind: "tweaks-note", ID: "x", Device: "box1", Items: []string{"unit:a b"}},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Fatalf("%+v: want a refusal", bad)
		}
	}
	// A Mac's path with a space goes as one argument.
	args, _, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "tweaks-note", ID: "gitdcy-rules-file", Device: "box1", Items: []string{"path:~/Library/Application Support/dev.gitdcy.GitDCY/local.toml"}})
	if err != nil || strings.Join(args, "|") != "--yes|tweaks|note|gitdcy-rules-file|--device|box1|--path|~/Library/Application Support/dev.gitdcy.GitDCY/local.toml|--format|json" {
		t.Fatalf("got %q err=%v", strings.Join(args, "|"), err)
	}
	// A Windows item (ADR 0122) goes as one argument, spaces and \ kept.
	args, _, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "tweaks-note", ID: "usb-guard", Device: "laptop", A: "blocks USB while locked", Items: []string{`windows:task:\usb guard`, `windows:policy:HKLM\SOFTWARE\Policies\X\*`}})
	if err != nil || strings.Join(args, "|") != `--yes|tweaks|note|usb-guard|--device|laptop|--what|blocks USB while locked|--windows|task:\usb guard|--windows|policy:HKLM\SOFTWARE\Policies\X\*|--format|json` {
		t.Fatalf("got %q err=%v", strings.Join(args, "|"), err)
	}
}

// A tweak named the CLI's way (capitals, _ and .) can be extended from the
// GUI too, and a reason is only sent when one was typed.
func TestTweakNoteTakesTheCLIsNames(t *testing.T) {
	args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "tweaks-note", ID: "hdmi_Philips.tv", Device: "sparebox", B: "flashes", Items: []string{"path:/etc/x"}})
	if err != nil || strings.Join(args, " ") != "--yes tweaks note hdmi_Philips.tv --device sparebox --why flashes --path /etc/x --format json" {
		t.Fatalf("got %q %v", strings.Join(args, " "), err)
	}
}

// The jobs added for commands the GUI lacked: their words, a
// plan that changes nothing before each clean and sync, and the inputs they
// refuse.
func TestTheGapJobsMapToWords(t *testing.T) {
	for _, c := range []struct {
		req     LinuxMiceJobRequest
		want    string
		changes bool
	}{
		{LinuxMiceJobRequest{Kind: "malware-run"}, "--yes --format json malware run", true},
		{LinuxMiceJobRequest{Kind: "clean-plan", Device: "box1"}, "--dry-run --format json clean --device box1", false},
		{LinuxMiceJobRequest{Kind: "clean", Device: "box1"}, "--yes --format json clean --device box1", true},
		{LinuxMiceJobRequest{Kind: "drill-keep", Device: "box2", A: "a warm standby"}, "--yes --format json drill keep --device box2 --why a warm standby", true},
		{LinuxMiceJobRequest{Kind: "watch-set", ID: "box1", Device: "box2"}, "--yes watch set box1 --push own --device box2", true},
		{LinuxMiceJobRequest{Kind: "watch-test", Device: "box2"}, "--yes watch test --device box2", true},
		{LinuxMiceJobRequest{Kind: "watch-schedule-off", Device: "box2"}, "--yes watch schedule off --device box2", true},
		{LinuxMiceJobRequest{Kind: "router-watch-on"}, "--yes router watch on", true},
		{LinuxMiceJobRequest{Kind: "conversations-copy"}, "--yes --format json conversations copy", true},
		{LinuxMiceJobRequest{Kind: "sync-plan"}, "--dry-run --format json sync", false},
		{LinuxMiceJobRequest{Kind: "sync", Device: "box2"}, "--yes --format json sync --device box2", true},
		{LinuxMiceJobRequest{Kind: "schedule-on", ID: "tools"}, "--yes schedules on tools", true},
		{LinuxMiceJobRequest{Kind: "schedule-off", ID: "conversations", Device: "box2"}, "--yes schedules off conversations --device box2", true},
	} {
		args, changes, err := linuxmiceJobArgs(c.req)
		if err != nil || strings.Join(args, " ") != c.want || changes != c.changes {
			t.Errorf("%s: got %q %v %v, want %q %v", c.req.Kind, strings.Join(args, " "), changes, err, c.want, c.changes)
		}
	}
	for _, req := range []LinuxMiceJobRequest{
		{Kind: "clean"},
		{Kind: "clean-plan", Device: "-rf"},
		{Kind: "drill-keep", Device: "box2"},
		{Kind: "drill-keep", Device: "box2", A: "two\nlines"},
		{Kind: "watch-set", ID: "box2", Device: "box2"},
		{Kind: "watch-set", ID: "--push", Device: "box2"},
		{Kind: "watch-test"},
		{Kind: "sync", Device: "-d"},
		{Kind: "schedule-on", ID: "-y"},
	} {
		if args, _, err := linuxmiceJobArgs(req); err == nil {
			t.Errorf("%+v was taken: %q", req, args)
		}
	}
}
