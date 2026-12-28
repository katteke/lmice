package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func TestRescueActionsSafeByDefaultAndUnknown(t *testing.T) {
	oldProbe := rescueProbeFunc
	rescueProbeFunc = func(program string, args ...string) (rescueCommandProbe, bool) {
		t.Fatalf("unexpected command execution: %s %v", program, args)
		return rescueCommandProbe{}, false
	}
	t.Cleanup(func() { rescueProbeFunc = oldProbe })

	action, ok := planRescueAction("public-gateway.pause")
	if !ok || !action.RequiresYes {
		t.Fatalf("expected known action requiring yes: %+v %v", action, ok)
	}
	res, ok := runRescueAction("public-gateway.pause", false)
	if !ok || res.Executed || res.State != "planned" {
		t.Fatalf("expected planned result: %+v %v", res, ok)
	}
	if _, ok := planRescueAction("missing.action"); ok {
		t.Fatalf("unknown action should not exist")
	}
	if _, ok := runRescueAction("missing.action", false); ok {
		t.Fatalf("unknown action run should be false")
	}
}

func TestRescueSourceSurvival(t *testing.T) {
	cfg := rescueConfig{
		RescueExportDir:  filepath.Join(t.TempDir(), "exports"),
		PublicGatewayBin: "/tmp/public-gateway-test",
		RepoRoots:        []string{},
	}
	ss := rescueSourceSurvivalStatus(&cfg)
	if ss.State != "unknown" || len(ss.ScannedRoots) != 0 {
		t.Fatalf("expected unknown without roots: %+v", ss)
	}

	cfg.RepoRoots = []string{filepath.Join(t.TempDir(), "definitely-missing-root")}
	ss = rescueSourceSurvivalStatus(&cfg)
	if ss.State != "warning" || len(ss.ScannedRoots) != 0 {
		t.Fatalf("expected warning with missing root: %+v", ss)
	}

	// Real temp directory with 3 repos (cloud, local/forge, no remote).
	root := t.TempDir()
	for _, name := range []string{"cloud-repo", "forge-repo", "bare-local"} {
		if err := os.MkdirAll(filepath.Join(root, name, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldProbeIn := rescueProbeInFunc
	rescueProbeInFunc = func(cwd, program string, args ...string) (rescueCommandProbe, bool) {
		switch filepath.Base(cwd) {
		case "cloud-repo":
			return rescueCommandProbe{Success: true, Stdout: "origin\thttps://github.com/example/cloud-repo.git (fetch)"}, true
		case "forge-repo":
			return rescueCommandProbe{Success: true, Stdout: "origin\tssh://git@forge.example/team/forge-repo.git (fetch)"}, true
		default:
			return rescueCommandProbe{Success: true, Stdout: ""}, true
		}
	}
	t.Cleanup(func() { rescueProbeInFunc = oldProbeIn })

	cfg.RepoRoots = []string{root}
	ss = rescueSourceSurvivalStatus(&cfg)
	if ss.State != "ok" || ss.TotalRepositories != 3 || ss.CloudRemoteRepositories != 1 || ss.LocalOrForgeRepositories != 1 || ss.RepositoriesWithoutRemotes != 1 {
		t.Fatalf("unexpected source survival: %+v", ss)
	}
}

func TestRescueCollectStatusAtlasAndActionCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	auditLog := filepath.Join(home, "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", auditLog)

	exportsDir := filepath.Join(home, "exports")
	nightlyDir := filepath.Join(home, "nightly")
	if err := os.MkdirAll(exportsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nightlyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exportsDir, "linuxmice-rescue-2026.tar.zst.gpg"), []byte("enc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exportsDir, "linuxmice-source-survival-2026.tar.zst.gpg"), []byte("enc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exportsDir, "linuxmice-offdevice-transfer-2026.receipt.toml"), []byte("ok=true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nightlyFile := filepath.Join(nightlyDir, "host-2026.tar.age")
	if err := os.WriteFile(nightlyFile, []byte("age"), 0o644); err != nil {
		t.Fatal(err)
	}

	gwEnv := filepath.Join(home, "public_gateway.env")
	if err := os.WriteFile(gwEnv, []byte("LINUXMICE_PUBLIC_GATEWAY_MODE=\"paused\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(home, "rescue.toml")
	cfgText := "rescue_export_dir = \"" + exportsDir + "\"\nbackup_dir = \"" + nightlyDir + "\"\nfirewall_unit = \"custom-fw.service\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LINUXMICE_RESCUE_CONFIG", cfgPath)

	oldProbe, oldProbeIn, oldGw, oldNow := rescueProbeFunc, rescueProbeInFunc, rescueGatewayEnvPath, rescueNowFunc
	oldComp := componentsDir
	rescueGatewayEnvPath = gwEnv
	rescueNowFunc = func() uint64 { return uint64(time.Now().Unix()) }
	componentsDir = func() string { return filepath.Join("..", "components") }
	t.Cleanup(func() {
		rescueProbeFunc, rescueProbeInFunc, rescueGatewayEnvPath, rescueNowFunc, componentsDir = oldProbe, oldProbeIn, oldGw, oldNow, oldComp
	})

	var executedCmd []string
	rescueProbeFunc = func(program string, args ...string) (rescueCommandProbe, bool) {
		key := program + " " + strings.Join(args, " ")
		switch {
		case program == "systemctl" && len(args) == 2 && args[0] == "is-active":
			return rescueCommandProbe{Success: true, Stdout: "active"}, true
		case program == "systemctl" && len(args) == 3 && args[0] == "--user":
			return rescueCommandProbe{Success: false, Stdout: "inactive"}, true
		case program == "systemctl" && len(args) >= 4 && args[0] == "show":
			if strings.Contains(args[len(args)-1], "firewall") {
				return rescueCommandProbe{Success: true, Stdout: "not-found"}, true
			}
			return rescueCommandProbe{Success: true, Stdout: "loaded"}, true
		case key == "tailscale ip -4":
			return rescueCommandProbe{Success: true, Stdout: "100.64.0.10"}, true
		case strings.HasPrefix(key, "tailscale status"):
			return rescueCommandProbe{Success: true, Stdout: `{"Self":{"DNSName":"box.tail.ts.net."}}`}, true
		case program == "docker":
			if strings.Contains(key, "tunnel") {
				return rescueCommandProbe{Success: true, Stdout: "linuxmice-public-gateway-tunnel\tExited (0) 2 hours ago"}, true
			}
			if strings.Contains(key, "proxy") {
				return rescueCommandProbe{Success: true, Stdout: "linuxmice-public-gateway-proxy\tUp 2 hours"}, true
			}
			if strings.Contains(key, "forgejo") {
				return rescueCommandProbe{Success: true, Stdout: "forgejo\tUp 2 hours"}, true
			}
			return rescueCommandProbe{Success: true, Stdout: ""}, true
		case strings.HasSuffix(program, "public_gateway"):
			executedCmd = append([]string{program}, args...)
			return rescueCommandProbe{Success: true, Stdout: "paused ok"}, true
		default:
			return rescueCommandProbe{}, false
		}
	}

	// `lmice rescue -o json` defaults to status.
	var statusOut bytes.Buffer
	if err := run([]string{"rescue", "-o", "json"}, &statusOut); err != nil {
		t.Fatalf("rescue -o json: %v", err)
	}
	var st rescueStatus
	if err := json.Unmarshal(statusOut.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal rescue status: %v\n%s", err, statusOut.String())
	}
	if st.Product != "LinuxMice" || st.Scope != "local-node" || len(st.AccessRoutes) != 5 || len(st.CriticalServices) != 8 || len(st.Backups) != 4 {
		t.Fatalf("unexpected rescue status shape: routes=%d services=%d backups=%d", len(st.AccessRoutes), len(st.CriticalServices), len(st.Backups))
	}
	if !strings.Contains(textRescueStatus(&st), "LinuxMice Rescue Center:") {
		t.Fatalf("text rescue status missing header")
	}

	// Atlas tree & HTML & --output with -n and real write.
	outHTML := filepath.Join(home, "snap", "atlas.html")
	var atlasDry bytes.Buffer
	if err := run([]string{"rescue", "atlas", "--view", "html", "--output", outHTML, "-n"}, &atlasDry); err != nil {
		t.Fatalf("atlas html -n: %v", err)
	}
	if !strings.Contains(atlasDry.String(), "<!doctype html>") {
		t.Fatalf("expected html output")
	}
	if _, err := os.Stat(outHTML); err == nil {
		t.Fatalf("dry-run should not write snapshot")
	}
	var atlasWrite bytes.Buffer
	if err := run([]string{"rescue", "atlas", "--view", "html", "--output", outHTML}, &atlasWrite); err != nil {
		t.Fatalf("atlas html write: %v", err)
	}
	if raw, err := os.ReadFile(outHTML); err != nil || !strings.Contains(string(raw), "LinuxMice Rescue Center") {
		t.Fatalf("snapshot not written: %v", err)
	}
	var atlasTree bytes.Buffer
	if err := run([]string{"rescue", "atlas", "--view", "tree"}, &atlasTree); err != nil {
		t.Fatalf("atlas tree: %v", err)
	}
	if !strings.Contains(atlasTree.String(), "public-gateway.pause") {
		t.Fatalf("tree missing actions: %s", atlasTree.String())
	}

	// Action without -y (planned), then with -y (executed + audit log).
	oldStdin, oldStderr := rescueStdinTerminalFunc, rescueStderrTerminal
	rescueStdinTerminalFunc, rescueStderrTerminal = func() bool { return false }, func() bool { return false }
	t.Cleanup(func() { rescueStdinTerminalFunc, rescueStderrTerminal = oldStdin, oldStderr })

	var planOut bytes.Buffer
	if err := run([]string{"rescue", "action", "public-gateway.pause", "-o", "json"}, &planOut); err != nil {
		t.Fatalf("rescue action plan: %v", err)
	}
	var planned rescueActionResult
	if err := json.Unmarshal(planOut.Bytes(), &planned); err != nil || planned.Executed || planned.State != "planned" {
		t.Fatalf("planned action: err=%v res=%+v", err, planned)
	}

	var execOut bytes.Buffer
	if err := run([]string{"rescue", "action", "public-gateway.pause", "-y", "-o", "json"}, &execOut); err != nil {
		t.Fatalf("rescue action -y: %v", err)
	}
	var done rescueActionResult
	if err := json.Unmarshal(execOut.Bytes(), &done); err != nil || !done.Executed || done.State != "ok" || len(executedCmd) != 2 {
		t.Fatalf("executed action: err=%v res=%+v cmd=%v", err, done, executedCmd)
	}
	logRaw, err := os.ReadFile(auditLog)
	if err != nil || !strings.Contains(string(logRaw), `"action":"rescue.action"`) {
		t.Fatalf("audit log missing rescue.action: err=%v log=%s", err, logRaw)
	}

	// Unknown action fails with exit 1.
	if err := run([]string{"rescue", "action", "no.such.action"}, &bytes.Buffer{}); cli.ExitCode(err) != 1 {
		t.Fatalf("unknown action exit=%d err=%v", cli.ExitCode(err), err)
	}

	// Fallback when componentsDir has no remote-desktop component.
	componentsDir = func() string { return t.TempDir() }
	rd := rescueRemoteDesktop()
	if rd.Slug != "remote-desktop" || rd.Title != "Remote desktop" {
		t.Fatalf("fallback remote desktop: %+v", rd)
	}
}

func TestRescueCommandDataBoundary(t *testing.T) {
	if got := commandData(cmdRescue, []string{"status"}); got != dataMachine {
		t.Fatalf("rescue status data = %q", got)
	}
	if got := commandData(cmdRescue, []string{"action", "public-gateway.pause"}); got != dataSettings {
		t.Fatalf("rescue action data = %q", got)
	}
}
