package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func TestDryJoinPlansInOrderWithoutCreatingInventory(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "sub", "fleet.toml")
	report, err := joinFleet(joinOptions{
		Config:          cfg,
		Name:            "node",
		Target:          "user@node",
		InstallPackages: true,
		Execute:         false,
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range report.Steps {
		names = append(names, s.Step)
		if s.State != "planned" {
			t.Errorf("step %s state %q, want planned", s.Step, s.State)
		}
	}
	want := []string{"inventory", "enroll", "mesh", "packages", "lmice", "verify", "hardware"}
	if !slices.Equal(names, want) {
		t.Fatalf("planned steps %v, want %v", names, want)
	}
	if !strings.Contains(report.Steps[3].Detail, "install missing") {
		t.Fatalf("packages detail: %s", report.Steps[3].Detail)
	}
	if report.Ready != nil {
		t.Fatalf("dry join ready should be nil, got %v", *report.Ready)
	}
	if _, err := os.Stat(filepath.Dir(cfg)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry join created inventory directory")
	}
}

func TestJoinPlatformAndProbeParsing(t *testing.T) {
	p := func(s string) string {
		if v := joinPlatformFromUname(s); v != nil {
			return v.String()
		}
		return ""
	}
	if p("Linux x86_64") != "linux/x86_64" || p("Darwin arm64") != "macos/aarch64" || p("Linux aarch64\n") != "linux/aarch64" || p("FreeBSD amd64") != "freebsd/x86_64" || p("Linux") != "" {
		t.Fatal("joinPlatformFromUname mismatch")
	}
	if *joinPlatformFromUname("Linux x86_64") != *joinPlatformFromUname("Linux amd64") {
		t.Fatal("x86_64 and amd64 should match")
	}
	facts := parseJoinDeviceFacts("uname=Linux x86_64\nos_id=linuxmint\nos_version=22.1\nos_name=Linux Mint 22.1\ngit=no\nrsync=yes\nfree_kb=52428800\npkg=apt\nsudo=no\nlmice_path=\nnoise without equals\n")
	if facts.Platform == nil || facts.Platform.OS != "linux" || facts.Platform.Arch != "x86_64" || facts.OSID != "linuxmint" || facts.OSName != "Linux Mint 22.1" || facts.FreeKB == nil || *facts.FreeKB != 52428800 || facts.PackageManager != "apt" || facts.PasswordlessSudo || facts.Lmice {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if !slices.Equal(facts.missingPackages(), []string{"git"}) {
		t.Fatalf("missing packages: %v", facts.missingPackages())
	}
	own := parseJoinDeviceFacts("lmice_path=/home/u/.local/bin/lmice\n")
	if !own.Lmice || !own.ownLmice() || own.PackagedLmice || own.twoCopies() != "" {
		t.Fatalf("own lmice mismatch: %+v", own)
	}
	both := parseJoinDeviceFacts("lmice_path=/home/u/.local/bin/lmice\npackaged_lmice=yes\n")
	if !strings.Contains(both.twoCopies(), "/usr/bin/lmice") {
		t.Fatalf("twoCopies: %q", both.twoCopies())
	}
}

func TestJoinLmiceProbeFindsPackagedLmice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	sysBin := filepath.Join(root, "usr", "bin")
	os.MkdirAll(home, 0o755)
	os.MkdirAll(sysBin, 0o755)
	lmice := filepath.Join(sysBin, "lmice")
	os.WriteFile(lmice, []byte("#!/bin/sh\n"), 0o755)
	cmd := exec.Command("sh", "-c", lmiceProbeScript())
	cmd.Env = []string{"HOME=" + home, "PATH=" + sysBin + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	facts := parseJoinDeviceFacts(string(out))
	if facts.LmicePath != lmice || !facts.Lmice || facts.ownLmice() {
		t.Fatalf("probe facts: %+v", facts)
	}
}

func TestJoinMeshSummaryAndHelpers(t *testing.T) {
	dev := func(id, state, detail string) fleetMeshDeviceResult {
		return fleetMeshDeviceResult{ID: id, Target: "u@" + id, State: state, Detail: detail}
	}
	opts := joinOptions{Name: "beta", Target: "u@beta", Execute: true}
	first := joinMeshSummary([]fleetMeshDeviceResult{dev("alpha", "this-device", ""), dev("beta", "ready", "")}, opts)
	if first != "beta has the fleet's keys; this device (alpha) reaches it with its own key" {
		t.Fatalf("first: %s", first)
	}
	fleet := joinMeshSummary([]fleetMeshDeviceResult{dev("hub", "ready", ""), dev("beta", "ready", "")}, opts)
	if fleet != "2 device(s) can reach each other" {
		t.Fatalf("fleet: %s", fleet)
	}
	held := dev("gamer", "skipped", "gamer is held until 2100-01-01 00:00 (gaming): lmice leaves it alone; lmice hold off -d gamer ends it; keeps its previous roster")
	quiet := dev("box", "skipped", "unreachable; keeps its previous roster")
	both := joinMeshSummary([]fleetMeshDeviceResult{dev("hub", "ready", ""), held, quiet}, opts)
	if !strings.HasSuffix(both, ": gamer is held until 2100-01-01 00:00 (gaming): lmice leaves it alone, box (unreachable)") {
		t.Fatalf("both: %s", both)
	}

	// Screen/display/debloat/sleep/install helpers.
	if joinDefault(" essential ", "") != "essential" || joinDefault("essential", "own") != "" {
		t.Fatal("joinDefault mismatch")
	}
	if !joinKeepsAwake("never", "") || joinKeepsAwake("never", "own") || joinKeepsAwake("sometimes", "") {
		t.Fatal("joinKeepsAwake mismatch")
	}
	if m, ok := joinScreenMinutes(5, "", ""); !ok || m != 5 {
		t.Fatal("joinScreenMinutes 5 failed")
	}
	for _, tc := range []struct {
		m       int
		sl, dsp string
	}{{0, "", ""}, {1441, "", ""}, {5, "own", ""}, {5, "", "own"}} {
		if _, ok := joinScreenMinutes(tc.m, tc.sl, tc.dsp); ok {
			t.Errorf("expected joinScreenMinutes(%+v) false", tc)
		}
	}

	// Linux & Windows screen detection.
	conn := func(status string, virt bool) any { return map[string]any{"status": status, "virtual_screen": virt} }
	if ok, err := joinLinuxScreen(map[string]any{"connectors": []any{conn("connected", false)}}); err != nil || !ok {
		t.Fatalf("real connector: %v %v", ok, err)
	}
	if ok, err := joinLinuxScreen(map[string]any{"connectors": []any{conn("connected", true), conn("disconnected", false)}}); err != nil || ok {
		t.Fatalf("virtual only: %v %v", ok, err)
	}
	if _, err := joinLinuxScreen(map[string]any{"connectors": []any{}}); err == nil {
		t.Fatal("empty connectors should fail")
	}
	if ok, err := joinWindowsScreen(map[string]any{"monitors": "1"}); err != nil || !ok {
		t.Fatal("windows 1 monitor")
	}
	if ok, err := joinWindowsScreen(map[string]any{"monitors": "0"}); err != nil || ok {
		t.Fatal("windows 0 monitors")
	}
	if _, err := joinWindowsScreen(map[string]any{"monitors": "unknown"}); err == nil {
		t.Fatal("windows unknown monitors should fail")
	}

	// Debloat step.
	done := joinDebloatStep(map[string]any{"done": []any{map[string]any{"id": "telemetry"}}, "failed": []any{}}, nil, "essential", "pc")
	if done.State != "done" || !strings.Contains(done.Detail, "1 item(s) applied now") {
		t.Fatalf("debloat done: %+v", done)
	}
	partly := joinDebloatStep(map[string]any{"done": []any{}, "failed": []any{"telemetry: no"}}, nil, "essential", "pc")
	if partly.State != "warning" || !strings.HasSuffix(partly.Detail, "lmice debloat apply --level essential -d pc -y") {
		t.Fatalf("debloat partly: %+v", partly)
	}

	// Display step.
	added := false
	st := joinDisplayStep("virtual", "pc", func(words []string) (map[string]any, error) {
		if len(words) > 1 {
			added = true
			return map[string]any{"virtual": "on"}, nil
		}
		return map[string]any{"virtual": "absent", "monitors": "0"}, nil
	})
	if st.State != "done" || !added {
		t.Fatalf("display 0 monitors: %+v added=%v", st, added)
	}
	st = joinDisplayStep("virtual", "pc", func(words []string) (map[string]any, error) {
		return map[string]any{"virtual": "absent", "monitors": "1"}, nil
	})
	if st.State != "unchanged" {
		t.Fatalf("display 1 monitor: %+v", st)
	}
	if joinDisplayStep("virtul", "pc", nil).State != "warning" {
		t.Fatal("unknown display setting should warn")
	}

	// Workspace off detection & install commands.
	if !joinWorkspaceOff("the workspace module (Work across devices) is off on this device") || joinWorkspaceOff("lmice: command not found") {
		t.Fatal("joinWorkspaceOff mismatch")
	}
	if cmd, ok := joinInstallCommand("apt", []string{"git"}, false); !ok || cmd != "sudo apt-get update && sudo apt-get install -y git" {
		t.Fatalf("apt install: %q %v", cmd, ok)
	}
	if cmd, ok := joinInstallCommand("pacman", []string{"git", "rsync"}, true); !ok || cmd != "sudo -n pacman -S --needed --noconfirm git rsync" {
		t.Fatalf("pacman install: %q %v", cmd, ok)
	}
	if _, ok := joinInstallCommand("none", []string{"git"}, true); ok {
		t.Fatal("none package manager should fail")
	}
}

func TestJoinInstallsWholeReleaseBinSetAndValidatesSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	stage := filepath.Join(home, joinStagedSet, "bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "lmice"), []byte("old\n"), 0o755)

	stageSet := func(tag string) {
		os.MkdirAll(stage, 0o755)
		os.WriteFile(filepath.Join(stage, "lmice"), []byte("#!/bin/sh\n# "+tag+"\necho 'lmice-go 2026.11.29-abc1234567'\n"), 0o755)
	}
	runInstall := func() string {
		t.Helper()
		cmd := exec.Command("sh", "-c", joinInstallScript())
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("install script failed: %v\n%s", err, out)
		}
		return string(out)
	}

	stageSet("go")
	out := runInstall()
	if !strings.Contains(out, "archived ~/.local/bin/lmice.bak-") || !strings.Contains(out, "installed ~/.local/opt/lmice/2026.11.29-abc1234567") {
		t.Fatalf("unexpected install output: %s", out)
	}
	dest := filepath.Join(home, ".local", "opt", "lmice", "2026.11.29-abc1234567", "bin")
	if link, _ := os.Readlink(filepath.Join(dest, "lmice-go")); link != "lmice" {
		t.Fatalf("lmice-go link = %q", link)
	}
	for _, n := range []string{"lmice", "lmice-go"} {
		if link, _ := os.Readlink(filepath.Join(bin, n)); link != filepath.Join(dest, n) {
			t.Fatalf("bin/%s link = %q", n, link)
		}
	}
	// Second run unchanged.
	stageSet("go")
	if out := runInstall(); !strings.Contains(out, "unchanged") {
		t.Fatalf("expected unchanged, got %s", out)
	}
	// Different build of same version archives the folder.
	stageSet("go2")
	if out := runInstall(); !strings.Contains(out, "archived ~/.local/opt/lmice/2026.11.29-abc1234567.bak-") {
		t.Fatalf("expected folder archive, got %s", out)
	}

	// Source set validation.
	linux := joinPlatform{OS: "linux", Arch: "x86_64"}
	mac := joinPlatform{OS: "macos", Arch: "aarch64"}
	if !slices.Equal(joinBinSet(linux), []string{"lmice"}) || !slices.Equal(joinBinSet(mac), []string{"lmice"}) {
		t.Fatal("joinBinSet mismatch")
	}
	dir := t.TempDir()
	if err := joinSetIn(dir, joinBinSet(linux)); err == nil {
		t.Fatal("empty dir missing lmice should fail")
	}
	os.WriteFile(filepath.Join(dir, "lmice"), []byte("go"), 0o755)
	if err := joinSetIn(dir, joinBinSet(mac)); err != nil {
		t.Fatalf("mac set should pass: %v", err)
	}
	if err := joinSetIn(dir, joinBinSet(linux)); err != nil {
		t.Fatalf("linux set should pass: %v", err)
	}
	if d, ok := joinParseSetDir("dir=/home/u/.local/opt/lmice/v1/bin\nhas=lmice\n", joinBinSet(linux)); !ok || d != "/home/u/.local/opt/lmice/v1/bin" {
		t.Fatalf("joinParseSetDir: %q %v", d, ok)
	}
	if _, ok := joinParseSetDir("dir=/home/u/.local/bin\n", joinBinSet(linux)); ok {
		t.Fatal("incomplete set should fail")
	}
}

func TestTextFleetJoinVerdicts(t *testing.T) {
	tr := true
	mk := func(steps []joinStep) joinReport {
		return joinReport{
			SchemaVersion: joinSchema,
			Action:        "fleet.join",
			Device:        "site-a",
			Target:        "admin@192.0.2.9",
			Executed:      true,
			Steps:         steps,
			Ready:         &tr,
		}
	}
	local := textFleetJoin(mk([]joinStep{{Step: "data boundary", State: "done", Detail: `data = "local"`}}))
	if !strings.Contains(local, "READY - site-a is managed from here; its data stays on it") {
		t.Fatalf("local verdict: %s", local)
	}
	plain := textFleetJoin(mk(nil))
	if !strings.Contains(plain, "READY - site-a can receive work") {
		t.Fatalf("plain verdict: %s", plain)
	}
	win := textFleetJoin(mk([]joinStep{{Step: "windows", State: "done", Detail: "plain Windows"}}))
	if !strings.Contains(win, "READY - site-a is managed as plain Windows") {
		t.Fatalf("windows verdict: %s", win)
	}
}

func TestFleetJoinLeavesHeldDeviceAlone(t *testing.T) {
	_, config, _, _ := setupFleetAccessSandbox(t)
	os.WriteFile(config, []byte("schema_version = 1\n\n[[devices]]\nid = \"node-a\"\ntarget = \"admin@192.0.2.92\"\n\n[[devices]]\nid = \"node-held\"\ntarget = \"gamer@192.0.2.93\"\n"), 0o600)
	os.WriteFile(os.Getenv("LINUXMICE_HOLDS"), []byte(`{"holds":[{"device":"node-held","until":4102444800,"until_local":"2100-01-01 00:00","why":"gaming"}]}`), 0o600)

	oldRun := fleetAccessRun
	oldGo := joinGoJSON
	t.Cleanup(func() {
		fleetAccessRun = oldRun
		joinGoJSON = oldGo
	})
	joinGoJSON = func(args []string, timeout time.Duration) (map[string]any, error) {
		return map[string]any{"status": "ok", "detail": "test hw"}, nil
	}

	var calls [][]string
	failEnroll := true
	fleetAccessRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		calls = append(calls, slices.Clone(argv))
		joined := strings.Join(argv, " ")
		if argv[len(argv)-1] == "uname -s" {
			return "Linux\n", "", 0, nil
		}
		if failEnroll {
			return "", "Permission denied", 255, nil
		}
		if strings.Contains(joined, "ssh_host_ed25519_key.pub") {
			return "ssh-ed25519 AAAAFLEET linuxmice-test\nssh-ed25519 AAAAHOST\n", "", 0, nil
		}
		if strings.Contains(joined, "uname=$(uname -sm)") {
			return "uname=Linux x86_64\nos_name=Linux\ngit=yes\nrsync=yes\nfree_kb=10000000\npkg=apt\nsudo=no\nlmice_path=/home/u/.local/bin/lmice\n", "", 0, nil
		}
		if strings.Contains(joined, "workspace manifest") {
			return `{"capabilities":["workspace.retire-facts","workspace.manifest.fast"]}`, "", 0, nil
		}
		return "", "", 0, nil
	}

	// Failed enroll stops before mesh touches node-a.
	var out bytes.Buffer
	err := runFleetJoin(cli.Options{Yes: true, JSON: true}, []string{"node-new", "--target", "admin@192.0.2.94"}, &out)
	if !errors.Is(err, cli.ErrFound) || cli.ExitCode(err) != 4 {
		t.Fatalf("expected exit 4 on failed enroll, got %v", err)
	}
	var failed joinReport
	if err := json.Unmarshal(out.Bytes(), &failed); err != nil {
		t.Fatal(err)
	}
	if len(failed.Steps) != 2 || failed.Steps[1].Step != "enroll" || failed.Steps[1].State != "failed" || failed.Ready == nil || *failed.Ready {
		t.Fatalf("unexpected failed report: %+v", failed)
	}
	for _, c := range calls {
		if slices.Contains(c, "admin@192.0.2.92") {
			t.Fatalf("failed enroll still touched node-a: %v", c)
		}
	}

	// Successful join skips node-held with its hold reason.
	calls = nil
	failEnroll = false
	out.Reset()
	if err := runFleetJoin(cli.Options{Yes: true, JSON: true}, []string{"node-new", "--target", "admin@192.0.2.94"}, &out); err != nil {
		t.Fatalf("join failed: %v\n%s", err, out.String())
	}
	var report joinReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Ready == nil || !*report.Ready {
		t.Fatalf("expected READY report: %+v", report)
	}
	var meshStep *joinStep
	for i := range report.Steps {
		if report.Steps[i].Step == "mesh" {
			meshStep = &report.Steps[i]
		}
	}
	if meshStep == nil || meshStep.State != "done" || !strings.Contains(meshStep.Detail, "node-held is held until 2100-01-01 00:00 (gaming)") {
		t.Fatalf("unexpected mesh step: %+v", meshStep)
	}
	sawA, sawNew := false, false
	for _, c := range calls {
		if slices.Contains(c, "gamer@192.0.2.93") {
			t.Fatalf("held device was contacted over SSH: %v", c)
		}
		if slices.Contains(c, "admin@192.0.2.92") {
			sawA = true
		}
		if slices.Contains(c, "admin@192.0.2.94") {
			sawNew = true
		}
	}
	if !sawA || !sawNew {
		t.Fatalf("expected SSH to node-a and node-new; sawA=%v sawNew=%v", sawA, sawNew)
	}
}

func TestFleetJoinGivesLocalDeviceNoFleetKey(t *testing.T) {
	_, config, _, fleetDir := setupFleetAccessSandbox(t)
	os.WriteFile(filepath.Join(fleetDir, "company.toml"), []byte(
		"[fleet]\nname = \"company\"\n\n[[device]]\nname = \"site-a\"\ndata = \"local\"\n\n[[device]]\nname = \"site-b\"\ndata = \"local\"\n",
	), 0o600)
	os.WriteFile(config, []byte("schema_version = 1\n\n[[devices]]\nid = \"site-a\"\ntarget = \"admin@192.0.2.95\"\n"), 0o600)

	oldRun := fleetAccessRun
	oldGo := joinGoJSON
	t.Cleanup(func() {
		fleetAccessRun = oldRun
		joinGoJSON = oldGo
	})
	joinGoJSON = func(args []string, timeout time.Duration) (map[string]any, error) {
		return map[string]any{"status": "ok", "detail": "test hw"}, nil
	}

	var calls []string
	fleetAccessRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		line := strings.Join(argv, " ")
		calls = append(calls, line)
		switch {
		case argv[len(argv)-1] == "uname -s":
			return "Linux\n", "", 0, nil
		case strings.Contains(line, "ssh_host_ed25519_key.pub"):
			return "ssh-ed25519 AAAAHOST\n", "", 0, nil
		case strings.Contains(line, "data-mark=written"):
			return "data-mark=written\n", "", 0, nil
		case strings.Contains(line, "uname=$(uname -sm)"):
			return "uname=Linux x86_64\nos_name=Linux\ngit=no\nrsync=no\nfree_kb=10000000\npkg=apt\nsudo=no\nlmice_path=/usr/bin/lmice\npackaged_lmice=yes\n", "", 0, nil
		case strings.Contains(line, "--version"):
			return "lmice 2026.11.19-test\n", "", 0, nil
		default:
			return "", "", 0, nil
		}
	}

	var out bytes.Buffer
	if err := runFleetJoin(cli.Options{Yes: true, JSON: true}, []string{"site-b", "--target", "admin@192.0.2.96"}, &out); err != nil {
		t.Fatalf("local join failed: %v\n%s", err, out.String())
	}
	var report joinReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Ready == nil || !*report.Ready {
		t.Fatalf("expected READY local join: %+v", report)
	}
	foundMesh, foundBoundary := false, false
	for _, s := range report.Steps {
		if s.Step == "mesh" && s.State == "done" && strings.Contains(s.Detail, "hold no fleet key") {
			foundMesh = true
		}
		if s.Step == "data boundary" && s.State == "done" {
			foundBoundary = true
		}
	}
	if !foundMesh || !foundBoundary {
		t.Fatalf("missing mesh/boundary steps: %+v", report.Steps)
	}
	sawEnroll := false
	for _, line := range calls {
		if strings.Contains(line, "StrictHostKeyChecking=accept-new") && strings.Contains(line, "admin@192.0.2.96") {
			sawEnroll = true
			if !strings.Contains(line, "IdentitiesOnly=yes") {
				t.Fatalf("enroll missing IdentitiesOnly=yes: %s", line)
			}
		}
		if strings.Contains(line, "ssh-keygen") {
			t.Fatalf("local device generated a fleet key: %s", line)
		}
		if strings.Contains(line, "workspace manifest") {
			t.Fatalf("local device was asked for workspace manifest: %s", line)
		}
		if strings.Contains(line, "fleet.toml") {
			t.Fatalf("local device received fleet.toml: %s", line)
		}
	}
	if !sawEnroll {
		t.Fatalf("no enroll login seen in calls: %v", calls)
	}
}
