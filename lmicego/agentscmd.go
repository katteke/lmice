package main

// lmice agents: coding agent sessions on an always-on device (Claude Code
// Remote Control, a private headless browser per session, sandboxed agent
// desktops, and window parking; ADR 0088, ADR 0114).
//
// `lmice agents` shows what a device offers for agent work. `start` keeps
// `claude remote-control` running as a systemd user service; `stop` turns it
// off. `browser on|off` registers or removes a per-session headless browser
// with Chromium's sandbox on, restricted to this device and the tailnet.
// `desktop ...` and `park [back]` ask the integration answering
// `agents.desktop.*` and `agents.park*` (components/, ADR 0114) and run it
// over the fleet's SSH; this file names no product.
//
// The other `lmice agents` verbs (`account`, `box`, `chat`, `voice`,
// `outsider`, `setup`) live in their own files and are routed before this
// command runs (main.go's agentsCommand and windowsOwnCommand).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	agentsSchema          = "linuxmice.agents.v1"
	agentsChangeSchema    = "linuxmice.agents.change.v1"
	agentsService         = "lmice-agents.service"
	agentsPlaywrightMCP   = "@playwright/mcp@0.0.84"
	agentsDefaultCapacity = 8
	agentsProbeTimeout    = 40 * time.Second
	agentsChangeTimeout   = 15 * time.Minute
	agentsDesktopTimeout  = 20 * time.Minute

	agentsLoginPath = `login_path=$(bash -lc 'printf %s "$PATH"' 2>/dev/null || true); export PATH="$HOME/.local/bin:${login_path:-$PATH}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"`
)

// AgentsDesktopSession is one running agent desktop on the device.
type AgentsDesktopSession struct {
	Name         string  `json:"name"`
	URL          string  `json:"url"`
	Isolated     bool    `json:"isolated"`
	Profile      *string `json:"profile"`
	OpenedByUser bool    `json:"opened_by_user"`
}

// AgentsParkedWindow is a browser window `lmice agents park` moved to another workspace.
type AgentsParkedWindow struct {
	Window    string `json:"window"`
	Title     string `json:"title"`
	Workspace uint32 `json:"workspace"`
}

// AgentsReport is `lmice agents -o json`.
type AgentsReport struct {
	SchemaVersion        string                 `json:"schema_version"`
	Device               string                 `json:"device"`
	Status               string                 `json:"status"`
	Detail               string                 `json:"detail"`
	OS                   string                 `json:"os"`
	Claude               *string                `json:"claude"`
	ClaudeVersion        *string                `json:"claude_version"`
	LoggedIn             bool                   `json:"logged_in"`
	RemoteControlConsent bool                   `json:"remote_control_consent"`
	Server               string                 `json:"server"`
	ServerDir            *string                `json:"server_dir"`
	Sessions             *string                `json:"sessions"`
	Browser              bool                   `json:"browser"`
	BrowserInstalled     bool                   `json:"browser_installed"`
	BrowserOutdated      bool                   `json:"browser_outdated"`
	Desktop              string                 `json:"desktop"`
	DesktopSessions      []AgentsDesktopSession `json:"desktop_sessions"`
	DesktopProfiles      []string               `json:"desktop_profiles"`
	Parked               []AgentsParkedWindow   `json:"parked"`
	Next                 []string               `json:"next"`
}

// AgentsChange is the JSON result of a mutating `lmice agents` verb.
type AgentsChange struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	Action        string `json:"action"`
	Executed      bool   `json:"executed"`
	Success       *bool  `json:"success"`
	Script        string `json:"script"`
	Output        string `json:"output"`
}

type agentsStartOptions struct {
	Dir       string
	Capacity  *uint32
	Worktrees bool
}

type agentsParkOptions struct {
	Window    string
	Title     string
	Workspace *uint32
}

// Replaced by tests so they never reach SSH, systemd, or local tools.
var (
	agentsRunFunc = agentsRunOn
	agentsBridge  = func(home, capability string) (bridgeAnswer, bool) {
		return bridgeFor(componentsDir(), capability, disabledIntegrations(home))
	}
	agentsCheckoutRoot = func() string {
		if root := fleetSettings()["checkout_root"]; root != "" {
			return root
		}
		return "~/Documents/github"
	}
	agentsLocalDeviceFunc = func(config string) (string, error) {
		return localFleetDevice(config)
	}
	agentsOS            = func() string { return runtime.GOOS }
	agentsDesktopMCPCmd = func(script string) error {
		cmd := exec.Command("sh", "-c", script)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("the desktop's MCP server ended with %v", err)
		}
		return nil
	}
	agentsDesktopConnectFunc = agentsDesktopConnect
)

const agentsDetails = `Agent work that lives on an always-on device and is reachable from any other one.

` + "`lmice agents`" + ` shows Claude Code and its login there, the Remote Control server, the agent browser, parked browser windows and agent desktops.

Subcommands:
  start [--dir FOLDER] [--capacity N] [--worktrees]   keep Claude Code Remote Control running as a systemd user service
  stop                                                stop the Remote Control service; open sessions end
  browser on|off                                      give every Claude session its own private headless browser, or remove it
  desktop on|off|mcp|profiles|open|close|add|remove|connect   sandboxed agent desktops and profiles (--folder ~/PATH[:ro] with add)
  park [back] [--title TEXT] [--window ID] [--workspace N]    park an agent browser window on another workspace, or bring it back
  account [setup|logins|remove]                       coding agents in an account of their own (lmagent)
  box DIR --model M --key V/K [--tool T]              run an untrusted model in an isolated box
  chat [--model M --key V/K]                          local browser chat or one relayed request through the vault
  outsider new|resume|read|list                       isolated coding review on selected copies
  voice [setup|transcribe]                            transcribe speech locally on Linux
  setup                                               Windows PC coding agents setup (on Windows)

Without -d/--device this is this device on Linux, otherwise the device this one is paired with.`

var cmdAgents = Command{
	Name:    "agents",
	About:   "Agents on your always-on device: Claude Code Remote Control, a private browser per session, sandboxed desktops, and isolated boxes",
	Details: agentsDetails,
	Example: "lmice agents; lmice agents start; lmice agents browser on; lmice agents desktop on; lmice agents park; lmice agents account",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d/--device DEVICE (default: this Linux device, else its pair), --config FILE, -o json, -y (approve a change), -n (show its plan, change nothing)\n",
	run:     runAgentsCmd,
}

// agentsRunOn runs script with sh -c on device (here or over SSH), returning
// (success, combined stdout+stderr, transportStatus, transportDetail).
// transportStatus is "" when the command ran, "offline" when unreachable,
// or "error" on transport/setup error.
func agentsRunOn(config, device, script string, timeout time.Duration) (ok bool, output string, errStatus string, errDetail string) {
	this := platform.DeviceName("")
	if loadedThis, machines, err := loadMachinesFrom(config); err == nil {
		this = loadedThis
		if m, findErr := findMachine(machines, device); findErr == nil {
			if m.ID != this && m.Offline != "" {
				return false, "", "offline", m.Offline
			}
			argv := []string{"sh", "-c", script}
			if m.ID != this {
				argv = []string{"sh -c " + shellQuote(script)}
			}
			r := runOn(m, this, argv, "", timeout)
			if r.TimedOut {
				return false, "", "offline", fmt.Sprintf("timed out after %s", timeout)
			}
			if !r.Started && r.Err != nil {
				return false, "", "offline", r.Err.Error()
			}
			combined := r.Stdout + r.Stderr
			if m.ID != this && r.Code == 255 {
				detail := strings.TrimSpace(r.Stderr)
				if detail == "" && r.Err != nil {
					detail = r.Err.Error()
				}
				return false, "", "offline", detail
			}
			return r.Code == 0, combined, "", ""
		}
	}
	if device != this {
		return false, "", "error", fmt.Sprintf("device %s is not in the fleet file", device)
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return false, "", "offline", fmt.Sprintf("timed out after %s", timeout)
	}
	combined := stdout.String() + stderr.String()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return false, combined, "", ""
		}
		return false, "", "error", err.Error()
	}
	return true, combined, "", ""
}

// agentsBridgeShell builds the shell script for an integration capability on
// device, matching crates/lmice/src/features/bridge.rs::shell.
func agentsBridgeShell(capability, device string, args []string) (string, bool) {
	a, ok := agentsBridge(fleetHome(), capability)
	if !ok {
		return "", false
	}
	say := func(why string) string {
		return "echo " + shellQuote(why) + " >&2"
	}
	install := strings.ReplaceAll(a.Install, "{device}", device)
	missing := fmt.Sprintf("%s is off on %s: %s is not installed there; install it with %s", a.Off, device, a.Name, install)
	disabled := fmt.Sprintf("%s is off on %s: the %s integration is turned off there (lmice integrations enable %s --device %s)", a.Off, device, a.Name, a.ID, device)
	old := fmt.Sprintf("%s is off on %s: its %s is too old for this; update it with %s", a.Off, device, a.Command, a.Update)

	quoteAll := func(ws []string) string {
		q := make([]string, len(ws))
		for i, w := range ws {
			q[i] = shellQuote(w)
		}
		return strings.Join(q, " ")
	}
	all := append(append([]string{}, a.Words...), args...)
	then := fmt.Sprintf("if ! \"$b\" %s --help >/dev/null 2>&1; then %s; exit 127; fi\n\"$b\" %s",
		quoteAll(a.Words), say(old), quoteAll(all))
	c := a.Command
	script := fmt.Sprintf(
		"if sed -n 's/^disabled *= *//p' \"${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/integrations.toml\" 2>/dev/null | grep -q '\"%s\"'; then %s; exit 127; fi\nb=\"\"\nfor f in \"$(command -v %s 2>/dev/null)\" \"$HOME/.local/bin/%s\" \"$HOME/.cargo/bin/%s\" \"$HOME/go/bin/%s\" /opt/homebrew/bin/%s /usr/local/bin/%s /usr/bin/%s; do\n  if [ -n \"$f\" ] && [ -x \"$f\" ]; then b=$f; break; fi\ndone\nif [ -z \"$b\" ]; then %s; exit 127; fi\n%s\n",
		a.ID, say(disabled), c, c, c, c, c, c, c, say(missing), then,
	)
	return script, true
}

func agentsDevice(config, named string) (string, error) {
	if named != "" {
		return named, nil
	}
	local, err := agentsLocalDeviceFunc(config)
	if err != nil {
		return "", err
	}
	if agentsOS() == "linux" {
		return local, nil
	}
	peers, err := pairedDevices(local)
	if err != nil {
		return "", err
	}
	if len(peers) == 1 {
		return peers[0], nil
	}
	return local, nil
}

func agentsValidProfileName(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	if name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
			return false
		}
	}
	return true
}

func agentsValidLabel(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.') {
			return false
		}
	}
	return true
}

func agentsProbeBase() string {
	return fmt.Sprintf(`%s
echo "os=$(uname -s)"
claude=$(command -v claude || true)
echo "claude=$claude"
if [ -n "$claude" ]; then
  echo "claude_version=$("$claude" --version 2>/dev/null | head -n 1 | cut -d' ' -f1)"
  "$claude" auth status 2>/dev/null | grep -q '"loggedIn": *true' && echo "logged_in=1"
fi
if command -v python3 >/dev/null && [ -f "$HOME/.claude.json" ]; then
python3 - <<'PY' 2>/dev/null || true
import json, os
d = json.load(open(os.path.expanduser("~/.claude.json")))
print("consent=%%d" %% (1 if d.get("remoteDialogSeen") else 0))
browser = (d.get("mcpServers") or {}).get("browser") or {}
print("browser=%%d" %% (1 if browser else 0))
print("browser_args=%%s" %% " ".join(str(a) for a in browser.get("args") or []))
print("desktop_mcp=%%d" %% (1 if (d.get("mcpServers") or {}).get("desktop") else 0))
PY
fi
for cache in "$HOME/.cache/ms-playwright" "$HOME/Library/Caches/ms-playwright"; do
  ls -d "$cache"/chromium-[0-9]* >/dev/null 2>&1 && echo "browser_installed=1"
done
unit="$HOME/.config/systemd/user/%s"
if command -v systemctl >/dev/null; then
  if [ -f "$unit" ]; then
    echo "server=$(systemctl --user is-active %s 2>/dev/null)"
    echo "server_dir=$(sed -n 's/^WorkingDirectory=//p' "$unit")"
    systemctl --user is-active --quiet %s && journalctl --user -u %s -o cat -n 400 --no-pager 2>/dev/null | grep -o 'Capacity: [0-9]*/[0-9]*' | tail -n 1 | sed 's/^Capacity: /sessions=/'
  else
    echo "server=absent"
  fi
else
  echo "server=absent"
fi
`, agentsLoginPath, agentsService, agentsService, agentsService, agentsService)
}

func agentsProbeScript() string {
	base := agentsProbeBase()
	if script, ok := agentsBridgeShell("agents.desktop.probe", "this device", nil); ok {
		return base + "(\n" + script + "\n) 2>/dev/null || true\n"
	}
	return base
}

func agentsNewReport(device string) AgentsReport {
	return AgentsReport{
		SchemaVersion:   agentsSchema,
		Device:          device,
		Status:          "ok",
		DesktopSessions: []AgentsDesktopSession{},
		DesktopProfiles: []string{},
		Parked:          []AgentsParkedWindow{},
		Next:            []string{},
	}
}

func agentsStatus(config, named string) (AgentsReport, error) {
	device, err := agentsDevice(config, named)
	if err != nil {
		return AgentsReport{}, err
	}
	report := agentsNewReport(device)
	_, output, errStatus, errDetail := agentsRunFunc(config, device, agentsProbeScript(), agentsProbeTimeout)
	if errStatus != "" {
		report.Status = errStatus
		report.Detail = errDetail
		return report, nil
	}
	agentsParse(output, &report)
	report.Next = agentsNextSteps(&report)
	report.Detail = agentsSummary(&report)
	return report, nil
}

func agentsBrowserCurrent(args string) bool {
	fields := strings.Fields(args)
	hasPkg, hasSandbox, hasOrigins := false, false, false
	for _, f := range fields {
		switch f {
		case agentsPlaywrightMCP:
			hasPkg = true
		case "--sandbox":
			hasSandbox = true
		case "--allowed-origins":
			hasOrigins = true
		}
	}
	return hasPkg && hasSandbox && hasOrigins
}

func agentsParse(output string, report *AgentsReport) {
	desktopMCP, desktopImage := false, false
	browserArgs := ""
	report.Server = "absent"
	if report.DesktopSessions == nil {
		report.DesktopSessions = []AgentsDesktopSession{}
	}
	if report.DesktopProfiles == nil {
		report.DesktopProfiles = []string{}
	}
	if report.Parked == nil {
		report.Parked = []AgentsParkedWindow{}
	}
	if report.Next == nil {
		report.Next = []string{}
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		var textPtr *string
		if value != "" {
			v := value
			textPtr = &v
		}
		switch key {
		case "os":
			report.OS = value
		case "claude":
			report.Claude = textPtr
		case "claude_version":
			report.ClaudeVersion = textPtr
		case "logged_in":
			report.LoggedIn = value == "1"
		case "consent":
			report.RemoteControlConsent = value == "1"
		case "browser":
			report.Browser = value == "1"
		case "browser_installed":
			report.BrowserInstalled = true
		case "browser_args":
			browserArgs = value
		case "server":
			if value != "" {
				report.Server = value
			}
		case "server_dir":
			if textPtr != nil {
				v := strings.ReplaceAll(*textPtr, "%h", "~")
				report.ServerDir = &v
			}
		case "sessions":
			report.Sessions = textPtr
		case "desktop_mcp":
			desktopMCP = value == "1"
		case "desktop_image":
			desktopImage = true
		case "desktop_session":
			parts := strings.SplitN(value, "|", 5)
			if len(parts) >= 3 {
				s := AgentsDesktopSession{
					Name:     parts[0],
					URL:      parts[1],
					Isolated: parts[2] == "1",
				}
				if len(parts) >= 4 {
					s.OpenedByUser = parts[3] == "user"
				}
				if len(parts) >= 5 && parts[4] != "" {
					p := parts[4]
					s.Profile = &p
				}
				report.DesktopSessions = append(report.DesktopSessions, s)
			}
		case "desktop_profile":
			if value != "" {
				report.DesktopProfiles = append(report.DesktopProfiles, value)
			}
		case "park":
			if idx := strings.LastIndex(value, "|"); idx >= 0 {
				rest, wsStr := value[:idx], strings.TrimSpace(value[idx+1:])
				if win, title, ok := strings.Cut(rest, "|"); ok {
					if ws, err := strconv.ParseUint(wsStr, 10, 32); err == nil {
						report.Parked = append(report.Parked, AgentsParkedWindow{
							Window:    win,
							Title:     title,
							Workspace: uint32(ws),
						})
					}
				}
			}
		}
	}
	switch {
	case desktopMCP && desktopImage:
		report.Desktop = "on"
	case !desktopMCP && desktopImage:
		report.Desktop = "off"
	default:
		report.Desktop = "absent"
	}
	report.BrowserOutdated = report.Browser && !agentsBrowserCurrent(browserArgs)
}

func agentsSummary(report *AgentsReport) string {
	var server string
	switch report.Server {
	case "active":
		if report.Sessions != nil {
			server = fmt.Sprintf("Remote Control on (%s sessions)", *report.Sessions)
		} else {
			server = "Remote Control on"
		}
	case "absent":
		server = "Remote Control off"
	default:
		server = "Remote Control " + report.Server
	}
	browser := "agent browser off"
	if report.Browser && !report.BrowserOutdated {
		browser = "agent browser on"
	} else if report.Browser && report.BrowserOutdated {
		browser = "agent browser on (older setup)"
	}
	desktop := ""
	if report.Desktop == "on" {
		if len(report.DesktopSessions) == 0 {
			desktop = ", agent desktops on"
		} else {
			desktop = fmt.Sprintf(", agent desktops on (%d in use)", len(report.DesktopSessions))
		}
	}
	parked := ""
	switch len(report.Parked) {
	case 0:
	case 1:
		parked = ", 1 browser window parked"
	default:
		parked = fmt.Sprintf(", %d browser windows parked", len(report.Parked))
	}
	return fmt.Sprintf("%s, %s%s%s", server, browser, desktop, parked)
}

func agentsNextSteps(report *AgentsReport) []string {
	device := report.Device
	next := []string{}
	if report.Claude == nil {
		next = append(next, fmt.Sprintf("install Claude Code on %s", device))
		return next
	}
	if !report.LoggedIn {
		next = append(next, fmt.Sprintf("log Claude Code in on %s: `lmice open`, then `claude` and /login", device))
	}
	if report.OS != "Linux" {
		next = append(next, fmt.Sprintf("%s is not Linux; there, start `claude --remote-control` in a terminal instead of the service", device))
	} else if report.Server != "active" {
		if !report.RemoteControlConsent {
			next = append(next, fmt.Sprintf("answer Claude's one-time Remote Control question on %s: `lmice open`, run `claude remote-control`, answer y, then Ctrl+C", device))
		}
		next = append(next, fmt.Sprintf("`lmice agents start --device %s` to keep it running", device))
	} else {
		next = append(next, "open the Code tab in the Claude app or claude.ai/code and pick this device")
	}
	if !report.Browser {
		next = append(next, fmt.Sprintf("`lmice agents browser on --device %s` gives each session its own private browser", device))
	} else if report.BrowserOutdated {
		next = append(next, fmt.Sprintf("`lmice agents browser on --device %s` renews the agent browser (%s, sandbox on, this device and the tailnet only)", device, agentsPlaywrightMCP))
	}
	if len(report.Parked) > 0 {
		next = append(next, fmt.Sprintf("the agent's browser window is parked on workspace %d; `lmice agents park back --window ID --device %s` brings that one back when its agent is done (without --window: every parked window)", report.Parked[0].Workspace, device))
	}
	for _, s := range report.DesktopSessions {
		if !s.Isolated {
			next = append(next, fmt.Sprintf("an agent desktop on %s failed its isolation check; run `lmice agents desktop on --device %s` again", device, device))
			break
		}
	}
	return next
}

func agentsStartScript(device string, options agentsStartOptions) (string, error) {
	if !agentsValidLabel(device) {
		return "", fmt.Errorf("device name %q cannot be a session name", device)
	}
	dir := options.Dir
	if dir == "" {
		dir = agentsCheckoutRoot()
	}
	if strings.ContainsAny(dir, "\n%\"\\") {
		return "", errors.New("pick a folder without quotes, backslashes or percent signs")
	}
	capacity := uint32(agentsDefaultCapacity)
	if options.Capacity != nil {
		capacity = *options.Capacity
	}
	if capacity < 1 || capacity > 32 {
		return "", errors.New("capacity must be between 1 and 32 sessions")
	}
	spawn := "same-dir"
	if options.Worktrees {
		spawn = "worktree"
	}
	return fmt.Sprintf(`set -eu
%s
[ "$(uname -s)" = Linux ] || { echo "agents run as a systemd user service; $(uname -s) is not supported here"; exit 3; }
claude=$(command -v claude) || { echo "Claude Code is not installed on this device"; exit 3; }
"$claude" auth status 2>/dev/null | grep -q '"loggedIn": *true' || { echo "Claude Code is not logged in here; run claude and /login on this device"; exit 3; }
dir=%s
[ -d "$dir" ] || { echo "no folder $dir on this device"; exit 3; }
dir=$(cd "$dir" && pwd -P)
python3 - "$dir" <<'PY'
import json, os, shutil, sys
path = os.path.expanduser("~/.claude.json")
data = json.load(open(path))
if not data.get("remoteDialogSeen"):
    print("Claude asks once before Remote Control is used on a device. Run `+"`claude remote-control`"+` here in a terminal, answer y, press Ctrl+C, then start again.")
    sys.exit(4)
project = data.setdefault("projects", {}).setdefault(sys.argv[1], {})
if not project.get("hasTrustDialogAccepted"):
    shutil.copy2(path, path + ".bak-lmice-agents")
    project["hasTrustDialogAccepted"] = True
    temporary = path + ".lmice-tmp"
    with open(temporary, "w") as handle:
        json.dump(data, handle, indent=2)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    print("marked " + sys.argv[1] + " as trusted for Claude Code")
PY
unit_dir="$HOME/.config/systemd/user"
mkdir -p "$unit_dir"
service_path=$(printf %%s "$PATH" | sed 's/%%/%%%%/g')
cat > "$unit_dir/%s.tmp" <<UNIT
[Unit]
Description=LinuxMice agents (Claude Code Remote Control)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$dir
Environment="PATH=$service_path"
ExecStart="$claude" remote-control --name %s --remote-control-session-name-prefix %s --spawn %s --capacity %d --no-create-session-in-dir
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
UNIT
mv "$unit_dir/%s.tmp" "$unit_dir/%s"
systemctl --user daemon-reload
systemctl --user enable %s >/dev/null 2>&1
since=$(date '+%%Y-%%m-%%d %%H:%%M:%%S')
systemctl --user restart %s
# A server that just stopped holds the folder for about a minute; the
# service retries on its own, so wait for it to report ready.
for _ in $(seq 1 30); do
  sleep 5
  if journalctl --user -u %s --since "$since" -o cat --no-pager 2>/dev/null | grep -q 'Capacity:'; then
    echo "Remote Control is running in $dir (%s, up to %d sessions)"
    exit 0
  fi
done
journalctl --user -u %s --since "$since" -o cat -n 20 --no-pager
exit 5
`, agentsLoginPath, remoteHomePath(dir), agentsService, device, device, spawn, capacity, agentsService, agentsService, agentsService, agentsService, agentsService, spawn, capacity, agentsService), nil
}

func agentsStopScript() string {
	return fmt.Sprintf("set -eu\n%s\nif systemctl --user cat %s >/dev/null 2>&1; then systemctl --user disable --now %s >/dev/null 2>&1 || true; echo \"Remote Control stopped; open sessions end\"; else echo \"Remote Control was not set up here\"; fi\n", agentsLoginPath, agentsService, agentsService)
}

func agentsBrowserScript(on bool) string {
	if on {
		return fmt.Sprintf(`set -eu
%s
claude=$(command -v claude) || { echo "Claude Code is not installed on this device"; exit 3; }
command -v npx >/dev/null || { echo "Node.js (npx) is needed for the agent browser"; exit 3; }
origins="localhost;localhost:*;127.0.0.1;127.0.0.1:*"
suffix=$(tailscale status --json 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin).get("MagicDNSSuffix") or "")' 2>/dev/null || true)
if [ -n "$suffix" ]; then origins="$origins;*.$suffix;*.$suffix:*"; fi
"$claude" mcp remove --scope user browser >/dev/null 2>&1 || true
"$claude" mcp add --scope user browser -- npx -y %s --headless --isolated --browser chromium --sandbox --allowed-origins "$origins"
npm exec --yes %s -- install-browser chrome-for-testing 2>&1 | grep -v '^BEWARE' | tail -n 2
echo "Each new Claude session here gets its own private headless browser (sandbox on; reaches $origins). The open web: lmice agents desktop"
`, agentsLoginPath, agentsPlaywrightMCP, agentsPlaywrightMCP)
	}
	return fmt.Sprintf("set -eu\n%s\nclaude=$(command -v claude) || { echo \"Claude Code is not installed on this device\"; exit 3; }\n\"$claude\" mcp remove --scope user browser >/dev/null 2>&1 || true\necho \"Agent browser removed; new sessions start without it\"\n", agentsLoginPath)
}

func agentsDesktopSwitchScript(on bool) (string, bool) {
	if !on {
		return agentsBridgeShell("agents.desktop.off", "this device", []string{"--yes"})
	}
	up, ok := agentsBridgeShell("agents.desktop.on", "this device", []string{"--mcp", "claude", "--yes"})
	if !ok {
		return "", false
	}
	logins, ok := agentsBridgeShell("agents.desktop.install", "this device", []string{
		"--logins-command", "lmice vault fill {vault} --list",
		"--fill-command", "lmice vault fill {vault}/{login} --field {field} --url {url}",
		"--yes",
	})
	if !ok {
		return "", false
	}
	return fmt.Sprintf("(\n%s\n) && (\n%s\n)", up, logins), true
}

func agentsDesktopRun(config, device, capability string, args []string) (bool, string) {
	script, ok := agentsBridgeShell(capability, device, args)
	if !ok {
		return false, fmt.Sprintf("no integration answers %s (components/)", capability)
	}
	ranOK, output, errStatus, errDetail := agentsRunFunc(config, device, script, agentsChangeTimeout)
	if errStatus != "" {
		return false, errDetail
	}
	return ranOK && !strings.Contains(output, "error="), output
}

func agentsDesktopConnect(config, device string) (bool, string, error) {
	if device == platform.DeviceName("") {
		return true, "this is the agents device; `lmice agents desktop on` registers the tools here", nil
	}
	remote, ok := agentsBridgeShell("agents.desktop.mcp", device, nil)
	if !ok {
		return false, "", errors.New("no integration answers agents.desktop.mcp (components/)")
	}
	sshArgv, err := fleetSSHCommandArgv(config, device, remote)
	if err != nil {
		return false, "", err
	}
	out, err := exec.Command("sh", "-c", `command -v claude || ls "$HOME/.local/bin/claude" 2>/dev/null`).Output()
	claude := ""
	if err == nil {
		claude = strings.TrimSpace(string(out))
	}
	if claude == "" {
		return false, "", errors.New("Claude Code is not installed on this device")
	}
	_ = exec.Command(claude, "mcp", "remove", "--scope", "user", "desktop").Run()
	addArgs := append([]string{"mcp", "add", "--scope", "user", "desktop", "--"}, sshArgv...)
	cmd := exec.Command(claude, addArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return false, strings.TrimSpace(stdout.String() + stderr.String()), nil
		}
		return false, "", fmt.Errorf("run claude mcp add: %w", err)
	}
	return true, fmt.Sprintf("Claude Code here now uses the desktops on %s (new sessions)", device), nil
}

// fleetSSHCommandArgv returns the fleet's own SSH argv to reach device with
// remoteCommand (matching crates/lmice fleet_access::fleet_ssh_command).
func fleetSSHCommandArgv(config, device, remoteCommand string) ([]string, error) {
	return fleetSSHArgvForm(config, device, remoteCommand, false)
}

// fleetInteractiveSSHArgv returns the fleet's own interactive SSH argv
// (RequestTTY=yes) to reach device with remoteCommand.
func fleetInteractiveSSHArgv(config, device, remoteCommand string) ([]string, error) {
	return fleetSSHArgvForm(config, device, remoteCommand, true)
}

func fleetSSHArgvForm(config, device, remoteCommand string, tty bool) ([]string, error) {
	key := fleetKeyPath()
	if info, err := os.Stat(key); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("fleet SSH key is missing (%s)", key)
	}
	inv, err := goFleetList(config)
	if err != nil {
		return nil, err
	}
	for _, m := range inv.Machines {
		if m.ID != device {
			continue
		}
		var argv []string
		if tty {
			if form, ok := m.Forms["terminal"]; ok && len(form) > 0 {
				argv = append([]string{}, form...)
			}
		}
		if len(argv) == 0 {
			if len(m.SSH) == 0 {
				return nil, fmt.Errorf("%s: no SSH command in fleet inventory", device)
			}
			argv = append([]string{}, m.SSH...)
		}
		return append(argv, remoteCommand), nil
	}
	return nil, fmt.Errorf("unknown fleet device %q", device)
}

func agentsDoChange(config, device, action, script string, execute bool, timeout time.Duration) AgentsChange {
	if !execute {
		return AgentsChange{
			SchemaVersion: agentsChangeSchema,
			Device:        device,
			Action:        action,
			Executed:      false,
			Success:       nil,
			Script:        script,
			Output:        "",
		}
	}
	ranOK, output, errStatus, errDetail := agentsRunFunc(config, device, script, timeout)
	success := ranOK
	if errStatus != "" {
		success = false
		output = errDetail
	}
	var filtered []string
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, "claude.ai/code/") {
			filtered = append(filtered, line)
		}
	}
	if len(filtered) > 30 {
		filtered = filtered[len(filtered)-30:]
	}
	return AgentsChange{
		SchemaVersion: agentsChangeSchema,
		Device:        device,
		Action:        action,
		Executed:      true,
		Success:       &success,
		Script:        script,
		Output:        strings.Join(filtered, "\n"),
	}
}

func agentsAlready(verb string, sub string, startOpts agentsStartOptions, now AgentsReport) string {
	active := now.Server == "active"
	switch verb {
	case "start":
		if startOpts.Dir == "" && startOpts.Capacity == nil && !startOpts.Worktrees && active {
			return "Remote Control runs already"
		}
	case "stop":
		if !active {
			return "Remote Control is not running"
		}
	case "browser":
		if sub == "on" {
			if now.Browser && now.BrowserInstalled && !now.BrowserOutdated {
				return "the agent browser is on already, and current"
			}
		} else if !now.Browser {
			return "the agent browser is off already"
		}
	case "desktop":
		if sub == "on" && now.Desktop == "on" {
			return "agent desktops are on already"
		}
		if sub == "off" && now.Desktop != "on" {
			return "agent desktops are off already"
		}
	}
	return ""
}

func formatAgentsReport(report AgentsReport) string {
	if report.Status != "ok" {
		return fmt.Sprintf("%s: %s (%s)", report.Device, report.Status, report.Detail)
	}
	lines := []string{fmt.Sprintf("Agents on %s: %s", report.Device, report.Detail)}
	var claude string
	switch {
	case report.ClaudeVersion != nil && report.LoggedIn:
		claude = fmt.Sprintf("Claude Code %s, logged in", *report.ClaudeVersion)
	case report.ClaudeVersion != nil:
		claude = fmt.Sprintf("Claude Code %s, not logged in", *report.ClaudeVersion)
	case report.Claude != nil:
		claude = "Claude Code installed"
	default:
		claude = "Claude Code not installed"
	}
	lines = append(lines, "  "+claude)
	var server string
	switch report.Server {
	case "active":
		dir := "?"
		if report.ServerDir != nil {
			dir = *report.ServerDir
		}
		sess := ""
		if report.Sessions != nil {
			sess = fmt.Sprintf(", %s sessions in use", *report.Sessions)
		}
		server = fmt.Sprintf("Remote Control: running in %s%s", dir, sess)
	case "absent":
		server = "Remote Control: not set up"
	default:
		server = "Remote Control: " + report.Server
	}
	lines = append(lines, "  "+server)
	browser := "off"
	if report.Browser && report.BrowserInstalled {
		browser = "on (own headless browser per session)"
	} else if report.Browser {
		browser = "on, browser not downloaded yet"
	}
	lines = append(lines, "  Agent browser: "+browser)
	if len(report.Parked) == 0 {
		lines = append(lines, "  Parked browser windows: none (lmice agents park)")
	} else {
		lines = append(lines, "  Parked browser windows (lmice agents park back):")
		for _, w := range report.Parked {
			lines = append(lines, fmt.Sprintf("    %s on workspace %d: %s", w.Window, w.Workspace, w.Title))
		}
	}
	if report.Desktop != "" {
		deskText := "not set up (lmice agents desktop on)"
		switch report.Desktop {
		case "on":
			deskText = "on; each Claude session gets its own on first use"
		case "off":
			deskText = "off (lmice agents desktop on)"
		}
		lines = append(lines, "  Agent desktops: "+deskText)
		if len(report.DesktopProfiles) > 0 {
			lines = append(lines, fmt.Sprintf("    profiles: %s (lmice agents desktop open NAME)", strings.Join(report.DesktopProfiles, ", ")))
		}
		for _, s := range report.DesktopSessions {
			label := s.Name
			if s.Profile != nil {
				label = *s.Profile + " profile"
			}
			if s.OpenedByUser {
				label += " (opened by you)"
			}
			iso := "ISOLATION CHECK FAILED"
			if s.Isolated {
				iso = "isolated"
			}
			lines = append(lines, fmt.Sprintf("    %s: %s - watch at %s", label, iso, s.URL))
		}
	}
	if len(report.Next) > 0 {
		lines = append(lines, "", "Next:")
		for _, step := range report.Next {
			lines = append(lines, "  "+step)
		}
	}
	return strings.Join(lines, "\n")
}

func formatAgentsChange(change AgentsChange) string {
	if change.Success == nil {
		return fmt.Sprintf("Would run on %s (%s); add -y to do it.", change.Device, change.Action)
	}
	prefix := "FAILED:"
	if *change.Success {
		prefix = "Done:"
	}
	lines := []string{fmt.Sprintf("%s %s on %s", prefix, change.Action, change.Device)}
	for _, line := range strings.Split(change.Output, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, "  "+line)
		}
	}
	return strings.Join(lines, "\n")
}

// sayMessage prints a one-line answer, or {"schema_version":"linuxmice.message.v1","detail":...} under -o json.
func sayMessage(opts cli.Options, out io.Writer, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, map[string]string{
			"schema_version": "linuxmice.message.v1",
			"detail":         line,
		})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

// checkTargetDataBoundary refuses a command with data class data (shows or moves)
// targeting target when target has data = "local" in the fleet file.
func checkTargetDataBoundary(config, data, cmdName, target string) error {
	if data != dataMoves && data != dataShows {
		return nil
	}
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return nil
	}
	m, err := findMachine(machines, target)
	if err != nil {
		return nil
	}
	if refusal := boundary(data, cmdName, m, this, overSSH()); refusal != "" {
		return errors.New(refusal)
	}
	return nil
}

func runAgentsCmd(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice agents takes at most one -d/--device")
	}
	named := ""
	if len(opts.Devices) == 1 {
		named = opts.Devices[0]
	}
	if len(opts.Rest) == 0 {
		report, err := agentsStatus(opts.Config, named)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, formatAgentsReport(report))
		return err
	}
	verb := opts.Rest[0]
	rest := opts.Rest[1:]
	switch verb {
	case "setup":
		return cli.UsageError("lmice agents setup runs on a Windows PC (lmice agents setup --help explains it)")
	case "start":
		return runAgentsStart(opts, named, rest, out)
	case "stop":
		if len(rest) > 0 {
			return cli.UsageError(fmt.Sprintf("lmice agents stop: unexpected %q", rest[0]))
		}
		return runAgentsStop(opts, named, out)
	case "browser":
		return runAgentsBrowser(opts, named, rest, out)
	case "park":
		return runAgentsPark(opts, named, rest, out)
	case "desktop":
		return runAgentsDesktop(opts, named, rest, out)
	default:
		return cli.UsageError(fmt.Sprintf("lmice agents has no %q: lmice help agents lists what it has", verb))
	}
}

func parseAgentsStartArgs(rest []string) (agentsStartOptions, error) {
	var o agentsStartOptions
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--worktrees":
			o.Worktrees = true
		case a == "--dir":
			if i+1 >= len(rest) {
				return o, cli.UsageError("--dir needs a folder")
			}
			i++
			o.Dir = rest[i]
		case strings.HasPrefix(a, "--dir="):
			o.Dir = strings.TrimPrefix(a, "--dir=")
		case a == "--capacity":
			if i+1 >= len(rest) {
				return o, cli.UsageError("--capacity needs a number")
			}
			i++
			n, err := strconv.ParseUint(rest[i], 10, 32)
			if err != nil {
				return o, cli.UsageError(fmt.Sprintf("--capacity %q is not a number", rest[i]))
			}
			v := uint32(n)
			o.Capacity = &v
		case strings.HasPrefix(a, "--capacity="):
			raw := strings.TrimPrefix(a, "--capacity=")
			n, err := strconv.ParseUint(raw, 10, 32)
			if err != nil {
				return o, cli.UsageError(fmt.Sprintf("--capacity %q is not a number", raw))
			}
			v := uint32(n)
			o.Capacity = &v
		default:
			return o, cli.UsageError(fmt.Sprintf("lmice agents start: unexpected %q", a))
		}
	}
	return o, nil
}

func emitAgentsChange(opts cli.Options, out io.Writer, c AgentsChange) error {
	if opts.JSON {
		return cli.WriteJSON(out, c)
	}
	_, err := fmt.Fprintln(out, formatAgentsChange(c))
	return err
}

func agentsApprovePlan(opts cli.Options, target, question string) (execute bool, planErr error, err error) {
	aerr := cli.Approve(opts, question)
	switch {
	case aerr == nil:
		fmt.Fprintf(os.Stderr, "Working on %s…\n", target)
		return true, nil, nil
	case errors.Is(aerr, cli.ErrPlanned):
		// AgentsChange carries its own plan JSON under -n -o json.
		cli.PendingPlan = nil
		return false, cli.ErrPlanned, nil
	case errors.Is(aerr, cli.ErrNeedsApproval):
		return false, cli.Answered{Err: cli.ErrNeedsApproval}, nil
	default:
		return false, nil, aerr
	}
}

func runAgentsStart(opts cli.Options, named string, rest []string, out io.Writer) (err error) {
	startOpts, err := parseAgentsStartArgs(rest)
	if err != nil {
		return err
	}
	target, err := agentsDevice(opts.Config, named)
	if err != nil {
		return err
	}
	if err := checkTargetDataBoundary(opts.Config, dataMoves, "agents start", target); err != nil {
		return err
	}
	if now, serr := agentsStatus(opts.Config, named); serr == nil && now.Status == "ok" {
		if line := agentsAlready("start", "", startOpts, now); line != "" {
			return sayMessage(opts, out, fmt.Sprintf("%s: %s; nothing to do", target, line))
		}
	}
	script, err := agentsStartScript(target, startOpts)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Keep Claude Code Remote Control running on %s? Sessions you open from the Claude app or claude.ai/code run there.", target)
	execute, planErr, err := agentsApprovePlan(opts, target, question)
	if err != nil {
		return err
	}
	if execute {
		defer func() { changes.RecordApproved("agents.start", question, err) }()
	}
	c := agentsDoChange(opts.Config, target, "start", script, execute, agentsChangeTimeout)
	if werr := emitAgentsChange(opts, out, c); werr != nil {
		return werr
	}
	if planErr != nil {
		return planErr
	}
	if c.Success != nil && !*c.Success {
		return cli.Answered{Err: errors.New("the change did not finish; see the output above")}
	}
	return nil
}

func runAgentsStop(opts cli.Options, named string, out io.Writer) (err error) {
	target, err := agentsDevice(opts.Config, named)
	if err != nil {
		return err
	}
	if now, serr := agentsStatus(opts.Config, named); serr == nil && now.Status == "ok" {
		if line := agentsAlready("stop", "", agentsStartOptions{}, now); line != "" {
			return sayMessage(opts, out, fmt.Sprintf("%s: %s; nothing to do", target, line))
		}
	}
	question := fmt.Sprintf("Stop Remote Control on %s? Open sessions end.", target)
	execute, planErr, err := agentsApprovePlan(opts, target, question)
	if err != nil {
		return err
	}
	if execute {
		defer func() { changes.RecordApproved("agents.stop", question, err) }()
	}
	c := agentsDoChange(opts.Config, target, "stop", agentsStopScript(), execute, agentsChangeTimeout)
	if werr := emitAgentsChange(opts, out, c); werr != nil {
		return werr
	}
	if planErr != nil {
		return planErr
	}
	if c.Success != nil && !*c.Success {
		return cli.Answered{Err: errors.New("the change did not finish; see the output above")}
	}
	return nil
}

func runAgentsBrowser(opts cli.Options, named string, rest []string, out io.Writer) (err error) {
	if len(rest) != 1 || (rest[0] != "on" && rest[0] != "off") {
		return cli.UsageError("lmice agents browser takes `on` or `off`")
	}
	state := rest[0]
	on := state == "on"
	target, err := agentsDevice(opts.Config, named)
	if err != nil {
		return err
	}
	if now, serr := agentsStatus(opts.Config, named); serr == nil && now.Status == "ok" {
		if line := agentsAlready("browser", state, agentsStartOptions{}, now); line != "" {
			return sayMessage(opts, out, fmt.Sprintf("%s: %s; nothing to do", target, line))
		}
	}
	question := fmt.Sprintf("Remove the agent browser from Claude sessions on %s?", target)
	action := "browser off"
	if on {
		question = fmt.Sprintf("Give every Claude session on %s its own private headless browser? This downloads a browser once (about 400 MB on disk).", target)
		action = "browser on"
	}
	execute, planErr, err := agentsApprovePlan(opts, target, question)
	if err != nil {
		return err
	}
	if execute {
		defer func() { changes.RecordApproved("agents.browser", question, err) }()
	}
	c := agentsDoChange(opts.Config, target, action, agentsBrowserScript(on), execute, agentsChangeTimeout)
	if werr := emitAgentsChange(opts, out, c); werr != nil {
		return werr
	}
	if planErr != nil {
		return planErr
	}
	if c.Success != nil && !*c.Success {
		return cli.Answered{Err: errors.New("the change did not finish; see the output above")}
	}
	return nil
}

func parseAgentsParkArgs(rest []string) (back bool, o agentsParkOptions, err error) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "back" && !back:
			back = true
		case a == "--title":
			if i+1 >= len(rest) {
				return false, o, cli.UsageError("--title needs text")
			}
			i++
			o.Title = rest[i]
		case strings.HasPrefix(a, "--title="):
			o.Title = strings.TrimPrefix(a, "--title=")
		case a == "--window":
			if i+1 >= len(rest) {
				return false, o, cli.UsageError("--window needs an ID")
			}
			i++
			o.Window = rest[i]
		case strings.HasPrefix(a, "--window="):
			o.Window = strings.TrimPrefix(a, "--window=")
		case a == "--workspace":
			if i+1 >= len(rest) {
				return false, o, cli.UsageError("--workspace needs a number")
			}
			i++
			n, perr := strconv.ParseUint(rest[i], 10, 32)
			if perr != nil {
				return false, o, cli.UsageError(fmt.Sprintf("--workspace %q is not a number", rest[i]))
			}
			v := uint32(n)
			o.Workspace = &v
		case strings.HasPrefix(a, "--workspace="):
			raw := strings.TrimPrefix(a, "--workspace=")
			n, perr := strconv.ParseUint(raw, 10, 32)
			if perr != nil {
				return false, o, cli.UsageError(fmt.Sprintf("--workspace %q is not a number", raw))
			}
			v := uint32(n)
			o.Workspace = &v
		default:
			return false, o, cli.UsageError(fmt.Sprintf("lmice agents park: unexpected %q", a))
		}
	}
	return back, o, nil
}

func runAgentsPark(opts cli.Options, named string, rest []string, out io.Writer) (err error) {
	back, parkOpts, err := parseAgentsParkArgs(rest)
	if err != nil {
		return err
	}
	target, err := agentsDevice(opts.Config, named)
	if err != nil {
		return err
	}
	var args []string
	if parkOpts.Window != "" {
		args = append(args, "--window", parkOpts.Window)
	}
	if !back {
		if parkOpts.Title != "" {
			args = append(args, "--title", parkOpts.Title)
		}
		if parkOpts.Workspace != nil {
			args = append(args, "--workspace", strconv.FormatUint(uint64(*parkOpts.Workspace), 10))
		}
	}
	args = append(args, "--yes")
	capability, action := "agents.park", "park"
	question := fmt.Sprintf("Park the agent's browser window on %s on another workspace? Your other windows stay where they are.", target)
	if back {
		capability, action = "agents.park.back", "park back"
		question = fmt.Sprintf("Bring the agent's parked browser windows on %s back to the workspace in use?", target)
	}
	script, ok := agentsBridgeShell(capability, target, args)
	if !ok {
		return fmt.Errorf("no integration answers %s (components/)", capability)
	}
	execute, planErr, err := agentsApprovePlan(opts, target, question)
	if err != nil {
		return err
	}
	if execute {
		defer func() { changes.RecordApproved("agents.park", question, err) }()
	}
	c := agentsDoChange(opts.Config, target, action, script, execute, agentsChangeTimeout)
	if werr := emitAgentsChange(opts, out, c); werr != nil {
		return werr
	}
	if planErr != nil {
		return planErr
	}
	if c.Success != nil && !*c.Success {
		return cli.Answered{Err: errors.New("the change did not finish; see the output above")}
	}
	return nil
}

func parseAgentsDesktopArgs(rest []string) (verb, profile string, folders []string, err error) {
	var pos []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--folder":
			if i+1 >= len(rest) {
				return "", "", nil, cli.UsageError("--folder needs a folder path")
			}
			i++
			folders = append(folders, rest[i])
		case strings.HasPrefix(a, "--folder="):
			folders = append(folders, strings.TrimPrefix(a, "--folder="))
		case strings.HasPrefix(a, "-"):
			return "", "", nil, cli.UsageError(fmt.Sprintf("lmice agents desktop: unexpected %q", a))
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 {
		return "", "", nil, cli.UsageError("lmice agents desktop takes one of: on, off, mcp, profiles, open, close, add, remove, connect")
	}
	verb = pos[0]
	switch verb {
	case "on", "off", "mcp", "profiles", "connect":
		if len(pos) > 1 {
			return "", "", nil, cli.UsageError(fmt.Sprintf("lmice agents desktop %s: unexpected %q", verb, pos[1]))
		}
	case "open", "close", "add", "remove":
		if len(pos) > 2 {
			return "", "", nil, cli.UsageError(fmt.Sprintf("lmice agents desktop %s: unexpected %q", verb, pos[2]))
		}
		if len(pos) == 2 {
			profile = pos[1]
		}
	default:
		return "", "", nil, cli.UsageError(fmt.Sprintf("lmice agents desktop has no %q: on, off, mcp, profiles, open, close, add, remove, connect", verb))
	}
	return verb, profile, folders, nil
}

func runAgentsDesktop(opts cli.Options, named string, rest []string, out io.Writer) (err error) {
	state, name, folders, err := parseAgentsDesktopArgs(rest)
	if err != nil {
		return err
	}
	if state == "mcp" {
		script, ok := agentsBridgeShell("agents.desktop.mcp", "this device", nil)
		if !ok {
			return errors.New("no integration answers agents.desktop.mcp (components/)")
		}
		return agentsDesktopMCPCmd(script)
	}
	target, err := agentsDevice(opts.Config, named)
	if err != nil {
		return err
	}
	if state == "on" || state == "off" {
		if now, serr := agentsStatus(opts.Config, named); serr == nil && now.Status == "ok" {
			if line := agentsAlready("desktop", state, agentsStartOptions{}, now); line != "" {
				return sayMessage(opts, out, fmt.Sprintf("%s: %s; nothing to do", target, line))
			}
		}
		on := state == "on"
		script, ok := agentsDesktopSwitchScript(on)
		if !ok {
			return fmt.Errorf("no integration answers agents.desktop.%s (components/)", state)
		}
		question := fmt.Sprintf("Turn agent desktops off on %s? Desktops in use close.", target)
		if on {
			question = fmt.Sprintf("Give Claude sessions on %s their own sandboxed desktop? The first time builds a container image (about 1.4 GB); each desktop gets at most 2 GB of memory and 2 CPUs, and at most 3 run at once.", target)
		}
		execute, planErr, err := agentsApprovePlan(opts, target, question)
		if err != nil {
			return err
		}
		if execute {
			defer func() { changes.RecordApproved("agents.desktop."+state, question, err) }()
		}
		var success *bool
		output := ""
		if execute {
			ranOK, outText, errStatus, errDetail := agentsRunFunc(opts.Config, target, script, agentsDesktopTimeout)
			okVal := ranOK && !strings.Contains(outText, "error=")
			if errStatus != "" {
				okVal = false
				outText = errDetail
			}
			success = &okVal
			output = outText
		}
		c := AgentsChange{
			SchemaVersion: agentsChangeSchema,
			Device:        target,
			Action:        "desktop " + state,
			Executed:      execute,
			Success:       success,
			Script:        script,
			Output:        output,
		}
		if werr := emitAgentsChange(opts, out, c); werr != nil {
			return werr
		}
		if planErr != nil {
			return planErr
		}
		if success != nil && !*success {
			return cli.Answered{Err: errors.New("the change did not finish; see the output above")}
		}
		return nil
	}

	needName := func() (string, error) {
		if name == "" {
			return "", cli.UsageError(fmt.Sprintf("name the profile: lmice agents desktop %s NAME", state))
		}
		if !agentsValidProfileName(name) {
			return "", cli.UsageError(fmt.Sprintf("%q: profile names are short lowercase words", name))
		}
		return name, nil
	}

	var success bool
	var output string
	var question string
	recorded := false

	switch state {
	case "connect":
		if err := checkTargetDataBoundary(opts.Config, dataMoves, "agents desktop connect", target); err != nil {
			return err
		}
		question = fmt.Sprintf("Give Claude Code on this device the desktop tools of %s (sessions get their own desktops there)?", target)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		recorded = true
		success, output, err = agentsDesktopConnectFunc(opts.Config, target)
		if err != nil {
			changes.RecordApproved("agents.desktop.connect", question, err)
			return err
		}
	case "profiles":
		success, output = agentsDesktopRun(opts.Config, target, "agents.desktop.profiles", nil)
	case "add", "remove":
		profileName, nerr := needName()
		if nerr != nil {
			return nerr
		}
		if state == "add" {
			suffix := ""
			if len(folders) > 0 {
				suffix = " with " + strings.Join(folders, ", ")
			}
			question = fmt.Sprintf("Set the %s desktop profile on %s%s?", profileName, target, suffix)
		} else {
			question = fmt.Sprintf("Remove the %s desktop profile from %s? Its sign-ins stay in its volume.", profileName, target)
		}
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		recorded = true
		args := []string{profileName}
		if state == "add" {
			for _, f := range folders {
				args = append(args, "--folder", f)
			}
		}
		args = append(args, "--yes")
		success, output = agentsDesktopRun(opts.Config, target, "agents.desktop."+state, args)
	case "open":
		profileName, nerr := needName()
		if nerr != nil {
			return nerr
		}
		question = fmt.Sprintf("Open the %s desktop on %s? It stays open until `lmice agents desktop close %s`.", profileName, target, profileName)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		recorded = true
		success, output = agentsDesktopRun(opts.Config, target, "agents.desktop.open", []string{profileName, "--yes"})
	case "close":
		profileName, nerr := needName()
		if nerr != nil {
			return nerr
		}
		question = fmt.Sprintf("Close the %s desktop on %s?", profileName, target)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		recorded = true
		success, output = agentsDesktopRun(opts.Config, target, "agents.desktop.close", []string{profileName, "--yes"})
	}

	action := "desktop " + state
	if name != "" {
		action += " " + name
	}
	var retErr error
	if !success {
		retErr = cli.Answered{Err: errors.New("the change did not finish; see the output above")}
	}
	if recorded {
		changes.RecordApproved("agents.desktop."+state, question, retErr)
	}
	okCopy := success
	c := AgentsChange{
		SchemaVersion: agentsChangeSchema,
		Device:        target,
		Action:        action,
		Executed:      true,
		Success:       &okCopy,
		Script:        "",
		Output:        output,
	}
	if werr := emitAgentsChange(opts, out, c); werr != nil {
		return werr
	}
	return retErr
}
