package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

func setupAgentsTestEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", home+"/events.jsonl")
	t.Setenv("LMICE_FLEET", home+"/no-fleet")

	oldRun := agentsRunFunc
	oldBridge := agentsBridge
	oldRoot := agentsCheckoutRoot
	oldLocal := agentsLocalDeviceFunc
	oldOS := agentsOS
	oldMCP := agentsDesktopMCPCmd
	oldConnect := agentsDesktopConnectFunc
	t.Cleanup(func() {
		agentsRunFunc = oldRun
		agentsBridge = oldBridge
		agentsCheckoutRoot = oldRoot
		agentsLocalDeviceFunc = oldLocal
		agentsOS = oldOS
		agentsDesktopMCPCmd = oldMCP
		agentsDesktopConnectFunc = oldConnect
	})
	agentsLocalDeviceFunc = func(string) (string, error) { return "box", nil }
	agentsOS = func() string { return "linux" }
	agentsCheckoutRoot = func() string { return "~/Documents/github" }
	agentsBridge = func(_, cap string) (bridgeAnswer, bool) {
		switch {
		case strings.HasPrefix(cap, "agents.desktop."):
			return bridgeAnswer{
				ID:      "example.desk",
				Name:    "Example Desk",
				Command: "exampledesk",
				Words:   []string{strings.TrimPrefix(cap, "agents.desktop.")},
				Off:     "agent desktops",
				Install: "lmice tools install exampledesk -d {device}",
				Update:  "lmice tools update exampledesk",
			}, true
		case cap == "agents.park":
			return bridgeAnswer{
				ID:      "example.desk",
				Name:    "Example Desk",
				Command: "exampledesk",
				Words:   []string{"park"},
				Off:     "window parking",
				Install: "lmice tools install exampledesk -d {device}",
				Update:  "lmice tools update exampledesk",
			}, true
		case cap == "agents.park.back":
			return bridgeAnswer{
				ID:      "example.desk",
				Name:    "Example Desk",
				Command: "exampledesk",
				Words:   []string{"park", "back"},
				Off:     "window parking",
				Install: "lmice tools install exampledesk -d {device}",
				Update:  "lmice tools update exampledesk",
			}, true
		}
		return bridgeAnswer{}, false
	}
}

func TestAgentsAlreadySaysSo(t *testing.T) {
	now := AgentsReport{
		Server:           "active",
		Browser:          true,
		BrowserInstalled: true,
		Desktop:          "on",
	}
	if got := agentsAlready("start", "", agentsStartOptions{}, now); got == "" {
		t.Error("active start with no options should say already running")
	}
	if got := agentsAlready("start", "", agentsStartOptions{Dir: "~/x"}, now); got != "" {
		t.Errorf("start with --dir should proceed, got %q", got)
	}
	if got := agentsAlready("stop", "", agentsStartOptions{}, now); got != "" {
		t.Errorf("stop when active should proceed, got %q", got)
	}
	if got := agentsAlready("browser", "on", agentsStartOptions{}, now); got == "" {
		t.Error("current browser on should say already on")
	}
	if got := agentsAlready("browser", "off", agentsStartOptions{}, now); got != "" {
		t.Errorf("browser off when on should proceed, got %q", got)
	}
	if got := agentsAlready("desktop", "on", agentsStartOptions{}, now); got == "" {
		t.Error("desktop on when on should say already on")
	}
	if got := agentsAlready("desktop", "off", agentsStartOptions{}, now); got != "" {
		t.Errorf("desktop off when on should proceed, got %q", got)
	}

	now.BrowserOutdated = true
	now.Server = "inactive"
	now.Desktop = "off"
	if got := agentsAlready("browser", "on", agentsStartOptions{}, now); got != "" {
		t.Errorf("outdated browser on should proceed, got %q", got)
	}
	if got := agentsAlready("start", "", agentsStartOptions{}, now); got != "" {
		t.Errorf("inactive start should proceed, got %q", got)
	}
	if got := agentsAlready("stop", "", agentsStartOptions{}, now); got == "" {
		t.Error("inactive stop should say not running")
	}
	if got := agentsAlready("desktop", "on", agentsStartOptions{}, now); got != "" {
		t.Errorf("off desktop on should proceed, got %q", got)
	}
	if got := agentsAlready("desktop", "off", agentsStartOptions{}, now); got == "" {
		t.Error("off desktop off should say already off")
	}
}

func TestAgentsParsesRunningDevice(t *testing.T) {
	output := "os=Linux\nclaude=/home/u/.local/bin/claude\nclaude_version=2.1.299\nlogged_in=1\nconsent=1\nbrowser=1\nbrowser_args=-y " + agentsPlaywrightMCP + " --headless --sandbox --allowed-origins localhost\nbrowser_installed=1\nserver=active\nserver_dir=%h/Documents/github\nsessions=2/8\n"
	report := agentsNewReport("box")
	agentsParse(output, &report)
	if !report.LoggedIn || !report.RemoteControlConsent || !report.Browser || report.BrowserOutdated {
		t.Fatalf("unexpected flags: %+v", report)
	}
	if report.Server != "active" || report.Sessions == nil || *report.Sessions != "2/8" {
		t.Fatalf("unexpected server/sessions: %+v", report)
	}
	if report.ServerDir == nil || *report.ServerDir != "~/Documents/github" {
		t.Fatalf("expected %%h expansion, got %v", report.ServerDir)
	}
	if got := agentsSummary(&report); got != "Remote Control on (2/8 sessions), agent browser on" {
		t.Fatalf("summary: %q", got)
	}
	if next := agentsNextSteps(&report); len(next) != 1 {
		t.Fatalf("next steps: %v", next)
	}
}

func TestAgentsParsesParkedWindowsAndDesktops(t *testing.T) {
	output := "os=Linux\nclaude=/home/u/.local/bin/claude\nlogged_in=1\nconsent=1\nbrowser=1\nserver=active\ndesktop_mcp=1\ndesktop_image=1\ndesktop_profile=work\ndesktop_session=sess1|https://box:6080|1|user|work\npark=0x040001e2|Sign in | Google - Browser|4\n"
	report := agentsNewReport("box")
	agentsParse(output, &report)
	if len(report.Parked) != 1 || report.Parked[0].Window != "0x040001e2" || report.Parked[0].Title != "Sign in | Google - Browser" || report.Parked[0].Workspace != 4 {
		t.Fatalf("parked: %+v", report.Parked)
	}
	if report.Desktop != "on" || len(report.DesktopProfiles) != 1 || len(report.DesktopSessions) != 1 {
		t.Fatalf("desktop: %+v", report)
	}
	if report.DesktopSessions[0].Profile == nil || *report.DesktopSessions[0].Profile != "work" || !report.DesktopSessions[0].OpenedByUser || !report.DesktopSessions[0].Isolated {
		t.Fatalf("desktop session: %+v", report.DesktopSessions[0])
	}
	report.Detail = agentsSummary(&report)
	report.Next = agentsNextSteps(&report)
	if !strings.HasSuffix(report.Detail, "1 browser window parked") {
		t.Fatalf("summary: %q", report.Detail)
	}
	text := formatAgentsReport(report)
	for _, want := range []string{"0x040001e2 on workspace 4: Sign in | Google - Browser", "work profile (opened by you): isolated - watch at https://box:6080", "profiles: work"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
}

func TestAgentsFreshDeviceGetsPlainNextSteps(t *testing.T) {
	report := agentsNewReport("box")
	agentsParse("os=Linux\nclaude=/usr/bin/claude\nlogged_in=1\nconsent=0\n", &report)
	if report.Server != "absent" {
		t.Fatalf("server: %q", report.Server)
	}
	next := agentsNextSteps(&report)
	if len(next) < 3 || !strings.Contains(next[0], "one-time Remote Control question") || !strings.Contains(next[1], "lmice agents start --device box") || !strings.Contains(next[2], "browser on") {
		t.Fatalf("next: %v", next)
	}
}

func TestAgentsStartScriptIsBounded(t *testing.T) {
	setupAgentsTestEnv(t)
	script, err := agentsStartScript("homeserver", agentsStartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "--spawn same-dir --capacity 8") || !strings.Contains(script, `"$HOME"/'Documents/github'`) {
		t.Fatalf("script:\n%s", script)
	}
	if _, err := agentsStartScript("bad name", agentsStartOptions{}); err == nil {
		t.Error("bad device name should fail")
	}
	cap99 := uint32(99)
	if _, err := agentsStartScript("homeserver", agentsStartOptions{Capacity: &cap99}); err == nil {
		t.Error("capacity 99 should fail")
	}
	if _, err := agentsStartScript("homeserver", agentsStartOptions{Dir: "~/50%"}); err == nil {
		t.Error("dir with % should fail")
	}
}

func TestAgentsBrowserPinnedAndOutdatedFlagged(t *testing.T) {
	script := agentsBrowserScript(true)
	if !strings.Contains(script, agentsPlaywrightMCP+` --headless --isolated --browser chromium --sandbox --allowed-origins "$origins"`) {
		t.Fatalf("script:\n%s", script)
	}
	if strings.Contains(script, "@latest") {
		t.Error("must not use @latest")
	}
	if !strings.Contains(agentsBrowserScript(false), "mcp remove --scope user browser") {
		t.Error("browser off must remove mcp")
	}
	current := "-y " + agentsPlaywrightMCP + " --headless --isolated --browser chromium --sandbox --allowed-origins localhost;*.t.ts.net"
	r := agentsNewReport("box")
	agentsParse("claude=/u/claude\nlogged_in=1\nbrowser=1\nbrowser_args="+current+"\n", &r)
	if !r.Browser || r.BrowserOutdated {
		t.Fatalf("current browser should not be outdated: %+v", r)
	}
	for _, old := range []string{
		"-y @playwright/mcp@0.0.82 --headless --isolated --browser chromium --sandbox --allowed-origins localhost",
		strings.ReplaceAll(current, " --sandbox", ""),
	} {
		r := agentsNewReport("box")
		agentsParse("claude=/u/claude\nlogged_in=1\nbrowser=1\nbrowser_args="+old+"\n", &r)
		if !r.BrowserOutdated {
			t.Errorf("should be outdated: %q", old)
		}
		if !strings.Contains(agentsSummary(&r), "agent browser on (older setup)") {
			t.Errorf("summary: %q", agentsSummary(&r))
		}
	}
}

func TestAgentsCLIStatusAndMutatingVerbs(t *testing.T) {
	setupAgentsTestEnv(t)
	var ranScripts []string
	agentsRunFunc = func(config, device, script string, timeout time.Duration) (bool, string, string, string) {
		ranScripts = append(ranScripts, script)
		if strings.Contains(script, "echo \"os=$(uname -s)\"") {
			return true, "os=Linux\nclaude=/usr/bin/claude\nlogged_in=1\nconsent=1\nserver=absent\nbrowser=0\n", "", ""
		}
		return true, "ok\n", "", ""
	}

	// Status JSON
	var out bytes.Buffer
	if err := runAgentsCmd(cli.Options{JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var report AgentsReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if report.SchemaVersion != agentsSchema || report.Device != "box" || report.Status != "ok" {
		t.Fatalf("report: %+v", report)
	}

	// Dry-run start returns AgentsChange JSON with executed:false and exit 0 (ErrPlanned)
	out.Reset()
	err := runAgentsCmd(cli.Options{DryRun: true, JSON: true, Rest: []string{"start"}}, &out)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("want ErrPlanned, got %v", err)
	}
	var ch AgentsChange
	if err := json.Unmarshal(out.Bytes(), &ch); err != nil {
		t.Fatalf("invalid change JSON: %v\n%s", err, out.String())
	}
	if ch.SchemaVersion != agentsChangeSchema || ch.Executed || ch.Action != "start" {
		t.Fatalf("change: %+v", ch)
	}

	// Park back with -y executes and records
	out.Reset()
	ranScripts = nil
	if err := runAgentsCmd(cli.Options{Yes: true, JSON: true, Rest: []string{"park", "--window", "0x1", "back"}}, &out); err != nil {
		t.Fatalf("park back: %v", err)
	}
	if len(ranScripts) != 1 || !strings.Contains(ranScripts[0], "'park' 'back' '--window' '0x1' '--yes'") {
		t.Fatalf("park scripts: %v", ranScripts)
	}

	// Desktop add validates profile name and forwards --folder
	out.Reset()
	if err := runAgentsCmd(cli.Options{Yes: true, Rest: []string{"desktop", "add", "BAD_NAME"}}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("invalid profile name should exit 2, got %v", err)
	}
	out.Reset()
	ranScripts = nil
	if err := runAgentsCmd(cli.Options{Yes: true, JSON: true, Rest: []string{"desktop", "add", "work", "--folder", "~/code"}}, &out); err != nil {
		t.Fatalf("desktop add: %v", err)
	}
	if len(ranScripts) != 1 || !strings.Contains(ranScripts[0], "'add' 'work' '--folder' '~/code' '--yes'") {
		t.Fatalf("desktop add scripts: %v", ranScripts)
	}

	// Desktop mcp calls local mcp runner
	var mcpScript string
	agentsDesktopMCPCmd = func(script string) error { mcpScript = script; return nil }
	if err := runAgentsCmd(cli.Options{Rest: []string{"desktop", "mcp"}}, &out); err != nil {
		t.Fatalf("desktop mcp: %v", err)
	}
	if !strings.Contains(mcpScript, "'mcp'") {
		t.Fatalf("mcp script: %q", mcpScript)
	}

	// Desktop connect with -n returns ErrPlanned and writes PendingPlan
	cli.PendingPlan = nil
	out.Reset()
	err = runAgentsCmd(cli.Options{DryRun: true, JSON: true, Rest: []string{"desktop", "connect"}}, &out)
	if !errors.Is(err, cli.ErrPlanned) || cli.PendingPlan == nil || !strings.Contains(cli.PendingPlan.Plan, "desktop tools of box") {
		t.Fatalf("desktop connect -n: err=%v plan=%+v", err, cli.PendingPlan)
	}
}
