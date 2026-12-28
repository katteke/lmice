package main

// `lmice rescue`: inspect emergency access routes, critical services, backups,
// source survival, and run gated rescue actions or render a rescue atlas
// (tree or HTML).

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
)

const rescueProduct = "LinuxMice"

var cmdRescue = Command{
	Name:    "rescue",
	About:   "Inspect emergency access, services, and backups",
	Example: "lmice rescue status; lmice rescue atlas --view tree; lmice rescue action public-gateway.pause -n",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Subcommands:\n  status                               print local rescue and remote-access status\n  atlas [--view tree|html] [--output PATH]  render the local rescue atlas\n  action ID                            plan or run a rescue action by id\nOptions: -y, -n, -o json\n",
	run:     runRescue,
}

type rescueStatus struct {
	Product                string                   `json:"product"`
	Scope                  string                   `json:"scope"`
	GeneratedAtUnixSeconds uint64                   `json:"generated_at_unix_seconds"`
	Summary                rescueSummary            `json:"summary"`
	AccessRoutes           []rescueCheck            `json:"access_routes"`
	CriticalServices       []rescueCheck            `json:"critical_services"`
	Backups                []rescueCheck            `json:"backups"`
	SourceSurvival         rescueSourceSurvival     `json:"source_survival"`
	Actions                []rescueActionDescriptor `json:"actions"`
	Recommendations        []string                 `json:"recommendations"`
}

type rescueSummary struct {
	State    string `json:"state"`
	OK       int    `json:"ok"`
	Warnings int    `json:"warnings"`
	Critical int    `json:"critical"`
	Unknown  int    `json:"unknown"`
}

type rescueCheck struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	State    string   `json:"state"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence"`
}

type rescueSourceSurvival struct {
	State                      string   `json:"state"`
	TotalRepositories          int      `json:"total_repositories"`
	CloudRemoteRepositories    int      `json:"cloud_remote_repositories"`
	LocalOrForgeRepositories   int      `json:"local_or_forge_repositories"`
	RepositoriesWithoutRemotes int      `json:"repositories_without_remotes"`
	UnmirroredExamples         []string `json:"unmirrored_examples"`
	ScannedRoots               []string `json:"scanned_roots"`
}

type rescueActionDescriptor struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Risk        string   `json:"risk"`
	RequiresYes bool     `json:"requires_yes"`
	Command     []string `json:"command"`
	Detail      string   `json:"detail"`
}

type rescueActionResult struct {
	Plan     rescueActionDescriptor `json:"plan"`
	Executed bool                   `json:"executed"`
	State    string                 `json:"state"`
	Stdout   string                 `json:"stdout"`
	Stderr   string                 `json:"stderr"`
}

type rescueConfig struct {
	RescueExportDir     string
	PublicGatewayBin    string
	OffdeviceBackupPath string
	RepoRoots           []string
	BackupDir           string
	FirewallUnit        string
}

type rescueCommandProbe struct {
	Success bool
	Stdout  string
	Stderr  string
}

type rescueBackupCandidate struct {
	Path                string
	ModifiedUnixSeconds uint64
	Encrypted           bool
	PlainArchive        bool
}

// rescueRemoteDesktopInfo is the remote-desktop component discovered from
// components/ (capability remote-desktop.rendezvous, ADR 0114) so rescue.go
// never hardcodes a product name.
type rescueRemoteDesktopInfo struct {
	Slug  string
	Title string
}

// Replaced by tests so they never reach the host's systemctl, docker or git.
var (
	rescueProbeFunc         = rescueRunProbe
	rescueProbeInFunc       = rescueRunProbeIn
	rescueGatewayEnvPath    = "/var/lib/linuxmice-rescue/public_gateway/public_gateway.env"
	rescueNowFunc           = func() uint64 { return uint64(time.Now().Unix()) }
	rescueStdinTerminalFunc = func() bool { return cli.Terminal(os.Stdin) }
	rescueStderrTerminal    = func() bool { return cli.Terminal(os.Stderr) }
	rescueStdinReader       = func() io.Reader { return os.Stdin }
)

func rescueRemoteDesktop() rescueRemoteDesktopInfo {
	dir := componentsDir()
	entries, err := os.ReadDir(dir)
	if err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".toml") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				continue
			}
			doc, err := toml.Parse(string(raw))
			if err != nil {
				continue
			}
			caps, _ := doc["capabilities"].(map[string]any)
			provides, _ := caps["provides"].([]any)
			hasRendezvous := false
			for _, item := range provides {
				if s, ok := item.(string); ok && s == "remote-desktop.rendezvous" {
					hasRendezvous = true
					break
				}
			}
			if !hasRendezvous {
				continue
			}
			id, _ := doc["id"].(string)
			displayName, _ := doc["display_name"].(string)
			slug := id
			if before, _, ok := strings.Cut(id, "."); ok && before != "" {
				slug = before
			}
			title := slug
			if fields := strings.Fields(displayName); len(fields) > 0 {
				title = fields[0]
			}
			if slug != "" {
				return rescueRemoteDesktopInfo{Slug: slug, Title: title}
			}
		}
	}
	return rescueRemoteDesktopInfo{Slug: "remote-desktop", Title: "Remote desktop"}
}

func loadRescueConfig() rescueConfig {
	home := os.Getenv("HOME")
	if home == "" {
		home = "."
	}
	cfg := rescueConfig{
		RescueExportDir:  filepath.Join(home, "Documents", "linuxmice-rescue-emergency-exports"),
		PublicGatewayBin: "/opt/linuxmice-rescue/public_gateway/bin/public_gateway",
		RepoRoots:        []string{},
	}
	configPath := os.Getenv("LINUXMICE_RESCUE_CONFIG")
	if configPath == "" {
		candidate := filepath.Join(home, ".config", "linuxmice", "rescue.toml")
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			configPath = candidate
		} else {
			configPath = filepath.Join("private", "rescue.local.toml")
		}
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return cfg
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "[") {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		val = rescueStripQuotes(strings.TrimSpace(val))
		switch strings.TrimSpace(key) {
		case "rescue_export_dir":
			cfg.RescueExportDir = val
		case "public_gateway_bin":
			cfg.PublicGatewayBin = val
		case "offdevice_backup_path":
			if val != "" {
				cfg.OffdeviceBackupPath = val
			}
		case "repo_root":
			if val != "" {
				cfg.RepoRoots = append(cfg.RepoRoots, val)
			}
		case "backup_dir":
			if val != "" {
				cfg.BackupDir = val
			}
		case "firewall_unit":
			if val != "" {
				cfg.FirewallUnit = val
			}
		}
	}
	return cfg
}

func collectRescueStatus() rescueStatus {
	cfg := loadRescueConfig()
	rd := rescueRemoteDesktop()
	accessRoutes := []rescueCheck{
		rescueSSHAccessRoute(),
		rescueTailscaleAccessRoute(),
		rescueRemoteDesktopRoute(rd),
		rescuePublicGatewayRoute(&cfg),
		rescueDashboardRoute(),
	}
	criticalServices := []rescueCheck{
		rescueSystemServiceCheck("ssh", "SSH daemon", true),
		rescueSystemServiceCheck("tailscaled", "Tailscale daemon", true),
		rescueSystemServiceCheck(rd.Slug+".service", rd.Title+" client service", false),
		rescueRemoteDesktopServerCheck(rd),
		rescueRemoteDesktopFirewallCheck(&cfg, rd),
		rescueOperatorConsoleCheck(),
		rescuePublicGatewayContainerCheck(),
		rescueForgejoCheck(),
	}
	backups := []rescueCheck{
		rescueLocalBackupCheck(&cfg),
		rescueSourceSurvivalBundleCheck(&cfg),
		rescueOffdeviceBackupTargetCheck(&cfg),
	}
	if nightly, ok := rescueBackupDirCheck(&cfg); ok {
		backups = append(backups, nightly)
	}
	sourceSurvival := rescueSourceSurvivalStatus(&cfg)
	actions := rescueActionsFor(&cfg, rd)
	recs := rescueRecommendations(accessRoutes, criticalServices, backups, &sourceSurvival, rd)
	summary := rescueSummarize(accessRoutes, criticalServices, backups, &sourceSurvival)
	return rescueStatus{
		Product:                rescueProduct,
		Scope:                  "local-node",
		GeneratedAtUnixSeconds: rescueNowFunc(),
		Summary:                summary,
		AccessRoutes:           accessRoutes,
		CriticalServices:       criticalServices,
		Backups:                backups,
		SourceSurvival:         sourceSurvival,
		Actions:                actions,
		Recommendations:        recs,
	}
}

func rescueActions() []rescueActionDescriptor {
	cfg := loadRescueConfig()
	return rescueActionsFor(&cfg, rescueRemoteDesktop())
}

func rescueActionsFor(cfg *rescueConfig, rd rescueRemoteDesktopInfo) []rescueActionDescriptor {
	bin := cfg.PublicGatewayBin
	return []rescueActionDescriptor{
		{
			ID:          "public-gateway.pause",
			Label:       "Pause public gateway",
			Risk:        "service-change",
			RequiresYes: true,
			Command:     []string{bin, "pause"},
			Detail:      "Recreate the local placeholder and stop the public Cloudflare tunnel.",
		},
		{
			ID:          "public-gateway.cover",
			Label:       "Cover public gateway",
			Risk:        "sensitive-exposure",
			RequiresYes: true,
			Command:     []string{bin, "cover"},
			Detail:      "Run the public tunnel while serving only the generic placeholder.",
		},
		{
			ID:          "public-gateway.activate",
			Label:       "Activate public gateway",
			Risk:        "sensitive-exposure",
			RequiresYes: true,
			Command:     []string{bin, "activate"},
			Detail:      "Run the public tunnel and proxy to the private upstream.",
		},
		{
			ID:          rd.Slug + ".restart-server",
			Label:       fmt.Sprintf("Restart %s private-carrier server", rd.Title),
			Risk:        "service-change",
			RequiresYes: true,
			Command:     []string{"sudo", "-n", "systemctl", "restart", rd.Slug + "-server-tailnet.service"},
			Detail:      "Restart the hbbs/hbbr Docker helper without changing public tunnel state.",
		},
		{
			ID:          "backup.rescue-check",
			Label:       "Check LinuxMice rescue emergency backup plan",
			Risk:        "read-only",
			RequiresYes: true,
			Command:     []string{"lm-rescue", "backup", "check"},
			Detail:      "Dry-run the LinuxMice rescue emergency export capture list.",
		},
		{
			ID:          "backup.rescue-create",
			Label:       "Create LinuxMice rescue emergency backup",
			Risk:        "interactive-backup",
			RequiresYes: true,
			Command:     []string{"lm-rescue", "backup"},
			Detail:      "Create an encrypted LinuxMice rescue emergency export; may require an interactive GPG passphrase.",
		},
	}
}

func planRescueAction(id string) (rescueActionDescriptor, bool) {
	for _, a := range rescueActions() {
		if a.ID == id {
			return a, true
		}
	}
	return rescueActionDescriptor{}, false
}

func runRescueAction(id string, execute bool) (rescueActionResult, bool) {
	plan, ok := planRescueAction(id)
	if !ok {
		return rescueActionResult{}, false
	}
	if !execute {
		return rescueActionResult{
			Plan:     plan,
			Executed: false,
			State:    "planned",
			Stdout:   "",
			Stderr:   "planned only; pass --yes without --dry-run to execute",
		}, true
	}
	if len(plan.Command) == 0 {
		return rescueActionResult{
			Plan:     plan,
			Executed: false,
			State:    "blocked",
			Stdout:   "",
			Stderr:   "action has no command",
		}, true
	}
	probe, ok := rescueProbeFunc(plan.Command[0], plan.Command[1:]...)
	if !ok {
		probe = rescueCommandProbe{Success: false, Stderr: "command could not be started"}
	}
	state := "critical"
	if probe.Success {
		state = "ok"
	}
	return rescueActionResult{
		Plan:     plan,
		Executed: true,
		State:    state,
		Stdout:   probe.Stdout,
		Stderr:   probe.Stderr,
	}, true
}

func rescueSSHAccessRoute() rescueCheck {
	active, ok := rescueSystemctlIsActive("ssh")
	if !ok {
		active, ok = rescueSystemctlIsActive("sshd")
	}
	if !ok {
		return makeRescueCheck("access.ssh", "SSH over private carrier", "unknown", "Could not determine SSH daemon state.", nil)
	}
	if active == "active" {
		return makeRescueCheck(
			"access.ssh",
			"SSH over private carrier",
			"ok",
			"SSH daemon is active; firewall policy should restrict remote use to the private carrier.",
			[]string{"systemctl is-active ssh"},
		)
	}
	return makeRescueCheck(
		"access.ssh",
		"SSH over private carrier",
		"critical",
		fmt.Sprintf("SSH daemon is %s; secondary-device SSH fallback may be unavailable.", active),
		[]string{fmt.Sprintf("systemctl is-active ssh -> %s", active)},
	)
}

func rescueTailscaleAccessRoute() rescueCheck {
	active, activeOK := rescueSystemctlIsActive("tailscaled")
	ip, ipOK := rescueCommandStdout("tailscale", "ip", "-4")
	status, _ := rescueCommandStdout("tailscale", "status", "--peers=false")
	statusJSON, _ := rescueCommandStdout("tailscale", "status", "--json")
	if activeOK && active == "active" && ipOK {
		healthWarning := strings.Contains(status, "Health check:")
		dnsProbe, dnsOK := rescueTailnetDNSProbe(statusJSON)
		state := "ok"
		if healthWarning && !dnsOK {
			state = "warning"
		}
		evidence := []string{fmt.Sprintf("tailscale ip -4 -> %s", ip)}
		if healthWarning {
			evidence = append(evidence, rescueFirstHealthLine(status))
		}
		if dnsOK {
			evidence = append(evidence, dnsProbe)
		}
		detail := "Tailscale is running and has a tailnet address."
		if healthWarning {
			detail = "Tailscale is running, has a tailnet address, and MagicDNS resolution works despite a daemon advisory."
		}
		return makeRescueCheck("access.tailscale", "Tailscale tailnet", state, detail, evidence)
	}
	actText := "unknown"
	if activeOK {
		actText = active
	}
	return makeRescueCheck(
		"access.tailscale",
		"Tailscale tailnet",
		"critical",
		"Tailscale is not healthy enough for private rescue access.",
		[]string{fmt.Sprintf("systemctl is-active tailscaled -> %s", actText)},
	)
}

func rescueRemoteDesktopRoute(rd rescueRemoteDesktopInfo) rescueCheck {
	clientUnit := rd.Slug + ".service"
	serverUnit := rd.Slug + "-server-tailnet.service"
	client, clientOK := rescueSystemctlIsActive(clientUnit)
	server, serverOK := rescueSystemctlIsActive(serverUnit)
	if clientOK && client == "active" && rescueRemoteDesktopContainersRunning(rd) {
		return makeRescueCheck(
			"access."+rd.Slug,
			rd.Title+" remote desktop",
			"ok",
			fmt.Sprintf("%s client and the %s-hbbs/hbbr server containers are running.", rd.Title, rd.Slug),
			[]string{
				clientUnit + " active",
				fmt.Sprintf("%s-hbbs and %s-hbbr up", rd.Slug, rd.Slug),
			},
		)
	}
	if clientOK && client == "active" && serverOK && server == "active" {
		return makeRescueCheck(
			"access."+rd.Slug,
			rd.Title+" remote desktop",
			"ok",
			fmt.Sprintf("%s client and private-carrier server helper are active.", rd.Title),
			[]string{clientUnit + " active", serverUnit + " active"},
		)
	}
	cStr, sStr := "unknown", "unknown"
	if clientOK {
		cStr = client
	}
	if serverOK {
		sStr = server
	}
	return makeRescueCheck(
		"access."+rd.Slug,
		rd.Title+" remote desktop",
		"warning",
		fmt.Sprintf("%s is not fully healthy; SSH should remain the emergency fallback.", rd.Title),
		[]string{
			fmt.Sprintf("%s -> %s", clientUnit, cStr),
			fmt.Sprintf("%s -> %s", serverUnit, sStr),
		},
	)
}

func rescuePublicGatewayRoute(cfg *rescueConfig) rescueCheck {
	mode, modeOK := rescuePublicGatewayMode()
	tunnel, tunnelOK := rescueDockerContainerStatus("linuxmice-public-gateway-tunnel")
	proxy, proxyOK := rescueDockerContainerStatus("linuxmice-public-gateway-proxy")
	mStr, tStr, pStr := "unknown", "unknown", "unknown"
	if modeOK {
		mStr = mode
	}
	if tunnelOK {
		tStr = tunnel
	}
	if proxyOK {
		pStr = proxy
	}
	evidence := []string{
		"LINUXMICE_PUBLIC_GATEWAY_MODE=" + mStr,
		"linuxmice-public-gateway-tunnel=" + tStr,
		"linuxmice-public-gateway-proxy=" + pStr,
		"helper=" + cfg.PublicGatewayBin,
	}
	if modeOK && mode == "paused" && (!tunnelOK || rescueIsExitedStatus(tunnel)) {
		return makeRescueCheck(
			"access.public-gateway",
			"Public gateway",
			"ok",
			"Public gateway is paused and the public tunnel is stopped.",
			evidence,
		)
	}
	if tunnelOK && rescueIsRunningStatus(tunnel) {
		return makeRescueCheck(
			"access.public-gateway",
			"Public gateway",
			"warning",
			"Public gateway tunnel is running; verify this is intentional.",
			evidence,
		)
	}
	return makeRescueCheck(
		"access.public-gateway",
		"Public gateway",
		"unknown",
		"Public gateway mode or container state could not be fully determined.",
		evidence,
	)
}

func rescueDashboardRoute() rescueCheck {
	active, ok := rescueSystemctlIsActive("linuxmice-rescue-web.service")
	if ok && active == "active" {
		return makeRescueCheck(
			"access.linuxmice-rescue",
			"LinuxMice rescue dashboard",
			"ok",
			"LinuxMice rescue dashboard service is active; it should remain tailnet-only.",
			[]string{"linuxmice-rescue-web.service active"},
		)
	}
	aStr := "unknown"
	if ok {
		aStr = active
	}
	return makeRescueCheck(
		"access.linuxmice-rescue",
		"LinuxMice rescue dashboard",
		"warning",
		"LinuxMice rescue dashboard is not active, so web rescue controls may be unavailable.",
		[]string{fmt.Sprintf("linuxmice-rescue-web.service -> %s", aStr)},
	)
}

func rescueSystemServiceCheck(unit, label string, critical bool) rescueCheck {
	state, ok := rescueSystemctlIsActive(unit)
	if !ok {
		return makeRescueCheck("service."+unit, label, "unknown", "Systemd unit state could not be determined.", nil)
	}
	if state == "active" {
		return makeRescueCheck("service."+unit, label, "ok", "Systemd unit is active.", []string{fmt.Sprintf("systemctl is-active %s -> active", unit)})
	}
	st := "warning"
	if critical {
		st = "critical"
	}
	return makeRescueCheck("service."+unit, label, st, fmt.Sprintf("Systemd unit is %s.", state), []string{fmt.Sprintf("systemctl is-active %s -> %s", unit, state)})
}

func rescueRemoteDesktopServerCheck(rd rescueRemoteDesktopInfo) rescueCheck {
	unit := rd.Slug + "-server-tailnet.service"
	label := rd.Title + " private-carrier server helper"
	if !rescueSystemdUnitMissing(unit) {
		return rescueSystemServiceCheck(unit, label, false)
	}
	if rescueRemoteDesktopContainersRunning(rd) {
		return makeRescueCheck(
			"service."+unit,
			label,
			"ok",
			fmt.Sprintf("%s server runs as the %s-hbbs and %s-hbbr containers.", rd.Title, rd.Slug, rd.Slug),
			[]string{fmt.Sprintf("%s-hbbs and %s-hbbr up", rd.Slug, rd.Slug)},
		)
	}
	return makeRescueCheck(
		"service."+unit,
		label,
		"warning",
		fmt.Sprintf("Neither the helper unit nor %s-hbbs/hbbr containers are present.", rd.Slug),
		[]string{unit + " not installed"},
	)
}

func rescueRemoteDesktopFirewallCheck(cfg *rescueConfig, rd rescueRemoteDesktopInfo) rescueCheck {
	unit := rd.Slug + "-tailnet-firewall.service"
	label := rd.Title + " private-carrier firewall guard"
	if !rescueSystemdUnitMissing(unit) {
		return rescueSystemServiceCheck(unit, label, true)
	}
	if cfg.FirewallUnit != "" {
		if active, ok := rescueSystemctlIsActive(cfg.FirewallUnit); ok && active == "active" {
			return makeRescueCheck(
				"service."+unit,
				label,
				"ok",
				fmt.Sprintf("%s guards the private carrier.", cfg.FirewallUnit),
				[]string{cfg.FirewallUnit + " active"},
			)
		}
		return makeRescueCheck(
			"service."+unit,
			label,
			"critical",
			fmt.Sprintf("No %s firewall guard and no active %s.", rd.Title, cfg.FirewallUnit),
			[]string{unit + " not installed"},
		)
	}
	return makeRescueCheck(
		"service."+unit,
		label,
		"critical",
		fmt.Sprintf("No %s firewall guard (firewall_unit in rescue.toml names another unit that guards it).", rd.Title),
		[]string{unit + " not installed"},
	)
}

func rescueRemoteDesktopContainersRunning(rd rescueRemoteDesktopInfo) bool {
	for _, name := range []string{rd.Slug + "-hbbs", rd.Slug + "-hbbr"} {
		line, ok := rescueDockerContainerStatus(name)
		if !ok || !strings.Contains(line, "\tUp") {
			return false
		}
	}
	return true
}

func rescueSystemdUnitMissing(unit string) bool {
	state, ok := rescueCommandStdout("systemctl", "show", "-p", "LoadState", "--value", unit)
	return ok && strings.TrimSpace(state) == "not-found"
}

func rescueBackupDirCheck(cfg *rescueConfig) (rescueCheck, bool) {
	if cfg.BackupDir == "" {
		return rescueCheck{}, false
	}
	entries, err := os.ReadDir(cfg.BackupDir)
	if err != nil {
		return rescueCheck{}, false
	}
	var latestMod uint64
	latestPath := ""
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".tar.age") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		mod := uint64(max(info.ModTime().Unix(), 0))
		if latestPath == "" || mod > latestMod {
			latestMod = mod
			latestPath = filepath.Join(cfg.BackupDir, entry.Name())
		}
	}
	if latestPath == "" {
		return makeRescueCheck(
			"backup.nightly",
			"Encrypted nightly backup",
			"warning",
			"The backup directory holds no encrypted archive yet.",
			[]string{cfg.BackupDir},
		), true
	}
	now := rescueNowFunc()
	var hours uint64
	if now > latestMod {
		hours = (now - latestMod) / 3600
	}
	state := "warning"
	detail := fmt.Sprintf("Latest encrypted nightly backup is %dd old; check the timer that writes it.", hours/24)
	if hours <= 48 {
		state = "ok"
		detail = fmt.Sprintf("Latest encrypted nightly backup is %dh old (same disk; keep an off-device copy).", hours)
	}
	return makeRescueCheck(
		"backup.nightly",
		"Encrypted nightly backup",
		state,
		detail,
		[]string{latestPath, fmt.Sprintf("modified_unix_seconds=%d", latestMod)},
	), true
}

func rescueOperatorConsoleCheck() rescueCheck {
	state, ok := rescueUserSystemctlState("operator_console.service")
	if !ok {
		state = "unknown"
	}
	rescueState := "unknown"
	switch state {
	case "inactive", "failed":
		rescueState = "ok"
	case "active":
		rescueState = "warning"
	}
	detail := "Operator console is not active, which is the safer paused default."
	if state == "active" {
		detail = "Operator console is active; verify public gateway exposure mode before using it."
	}
	return makeRescueCheck(
		"service.operator-console",
		"Operator console upstream",
		rescueState,
		detail,
		[]string{fmt.Sprintf("systemctl --user is-active operator_console.service -> %s", state)},
	)
}

func rescuePublicGatewayContainerCheck() rescueCheck {
	proxy, proxyOK := rescueDockerContainerStatus("linuxmice-public-gateway-proxy")
	tunnel, tunnelOK := rescueDockerContainerStatus("linuxmice-public-gateway-tunnel")
	state := "unknown"
	if proxyOK && rescueIsRunningStatus(proxy) && (!tunnelOK || rescueIsExitedStatus(tunnel)) {
		state = "ok"
	} else if tunnelOK && rescueIsRunningStatus(tunnel) {
		state = "warning"
	}
	pStr, tStr := "unknown", "unknown"
	if proxyOK {
		pStr = proxy
	}
	if tunnelOK {
		tStr = tunnel
	}
	return makeRescueCheck(
		"service.public-gateway",
		"Public gateway containers",
		state,
		"The proxy should be local-only in paused mode; cloudflared should be stopped unless intentionally covered or active.",
		[]string{"proxy=" + pStr, "cloudflared=" + tStr},
	)
}

func rescueForgejoCheck() rescueCheck {
	var value string
	var ok bool
	for _, name := range []string{"forgejo", "linuxmice-forgejo-1", "selfhost-forgejo"} {
		if v, found := rescueDockerContainerStatus(name); found {
			value, ok = v, true
			break
		}
	}
	if !ok {
		return makeRescueCheck("service.forgejo", "Local Forgejo", "unknown", "No Forgejo container was detected by name.", nil)
	}
	if rescueIsRunningStatus(value) {
		return makeRescueCheck("service.forgejo", "Local Forgejo", "ok", "A Forgejo-like container appears to be running.", []string{value})
	}
	return makeRescueCheck("service.forgejo", "Local Forgejo", "warning", "Forgejo-like container was found but is not running.", []string{value})
}

func rescueLocalBackupCheck(cfg *rescueConfig) rescueCheck {
	candidates := rescueBackupCandidates(cfg.RescueExportDir)
	latest, ok := rescueLatestCandidate(candidates)
	if !ok {
		return makeRescueCheck(
			"backup.rescue-local",
			"Local LinuxMice rescue emergency export",
			"warning",
			"No local LinuxMice rescue emergency export was found.",
			[]string{cfg.RescueExportDir},
		)
	}
	state := "warning"
	detail := "Latest local LinuxMice rescue export is plain/local; copy an encrypted export off-device."
	if latest.Encrypted {
		state = "ok"
		detail = "Latest local LinuxMice rescue export appears encrypted."
	}
	return makeRescueCheck(
		"backup.rescue-local",
		"Local LinuxMice rescue emergency export",
		state,
		detail,
		[]string{
			latest.Path,
			fmt.Sprintf("modified_unix_seconds=%d", latest.ModifiedUnixSeconds),
			fmt.Sprintf("plain_archive=%t", latest.PlainArchive),
		},
	)
}

func rescueSourceSurvivalBundleCheck(cfg *rescueConfig) rescueCheck {
	latest, ok := rescueLatestCandidate(rescueSourceSurvivalBundleCandidates(cfg.RescueExportDir))
	if !ok {
		return makeRescueCheck(
			"backup.source-survival",
			"Local source survival bundle",
			"warning",
			"No encrypted source survival bundle was found for local-only and Forgejo-only repositories.",
			[]string{cfg.RescueExportDir},
		)
	}
	return makeRescueCheck(
		"backup.source-survival",
		"Local source survival bundle",
		"ok",
		"Encrypted source survival bundle exists for local-only and Forgejo-only repositories.",
		[]string{latest.Path, fmt.Sprintf("modified_unix_seconds=%d", latest.ModifiedUnixSeconds)},
	)
}

func rescueOffdeviceBackupTargetCheck(cfg *rescueConfig) rescueCheck {
	if cfg.OffdeviceBackupPath == "" {
		if receipt, ok := rescueLatestOffdeviceTransferReceipt(cfg.RescueExportDir); ok {
			return makeRescueCheck(
				"backup.offdevice-target",
				"Off-device transfer receipt",
				"ok",
				"Receipt found. Check backup age with lmice backups usb status and test recovery on the key holder with lmice backups verify.",
				[]string{receipt.Path, fmt.Sprintf("modified_unix_seconds=%d", receipt.ModifiedUnixSeconds)},
			)
		}
		return makeRescueCheck(
			"backup.offdevice-target",
			"Off-device backup target",
			"unknown",
			"No off-device backup path or encrypted off-device transfer handoff receipt is configured yet.",
			[]string{"set offdevice_backup_path in ~/.config/linuxmice/rescue.toml or complete an encrypted off-device transfer handoff"},
		)
	}
	if _, err := os.Stat(cfg.OffdeviceBackupPath); err != nil {
		return makeRescueCheck(
			"backup.offdevice-target",
			"Off-device backup target",
			"warning",
			"Configured off-device backup path is not reachable from this machine.",
			[]string{cfg.OffdeviceBackupPath},
		)
	}
	latest, ok := rescueLatestCandidate(rescueBackupCandidates(cfg.OffdeviceBackupPath))
	if ok {
		return makeRescueCheck(
			"backup.offdevice-target",
			"Off-device backup target",
			"ok",
			"Configured off-device backup path is reachable and contains a LinuxMice rescue-style export.",
			[]string{latest.Path, fmt.Sprintf("modified_unix_seconds=%d", latest.ModifiedUnixSeconds)},
		)
	}
	return makeRescueCheck(
		"backup.offdevice-target",
		"Off-device backup target",
		"warning",
		"Configured off-device backup path is reachable but no LinuxMice rescue-style export was found.",
		[]string{cfg.OffdeviceBackupPath},
	)
}

func rescueSourceSurvivalStatus(cfg *rescueConfig) rescueSourceSurvival {
	repos := []string{}
	readableRoots := []string{}
	for _, root := range cfg.RepoRoots {
		if _, err := os.ReadDir(root); err == nil {
			readableRoots = append(readableRoots, root)
		}
	}
	for _, root := range readableRoots {
		rescueScanGitRepos(root, 0, 5, &repos)
	}
	cloud, localOrForge, noRemotes := 0, 0, 0
	unmirrored := []string{}
	for _, repo := range repos {
		remotes := rescueGitRemotes(repo)
		if strings.TrimSpace(remotes) == "" {
			noRemotes++
			if len(unmirrored) < 8 {
				unmirrored = append(unmirrored, repo)
			}
			continue
		}
		if rescueLooksCloudRemote(remotes) {
			cloud++
		} else {
			localOrForge++
			if len(unmirrored) < 8 {
				unmirrored = append(unmirrored, repo)
			}
		}
	}
	state := "ok"
	if len(cfg.RepoRoots) == 0 {
		state = "unknown"
	} else if len(readableRoots) != len(cfg.RepoRoots) {
		state = "warning"
	}
	return rescueSourceSurvival{
		State:                      state,
		TotalRepositories:          len(repos),
		CloudRemoteRepositories:    cloud,
		LocalOrForgeRepositories:   localOrForge,
		RepositoriesWithoutRemotes: noRemotes,
		UnmirroredExamples:         unmirrored,
		ScannedRoots:               readableRoots,
	}
}

func rescueRecommendations(accessRoutes, services, backups []rescueCheck, sourceSurvival *rescueSourceSurvival, rd rescueRemoteDesktopInfo) []string {
	recs := []string{}
	if sourceSurvival.State == "unknown" {
		recs = append(recs, "Configure explicit repo_root entries before relying on source-survival status.")
	} else if sourceSurvival.State == "warning" {
		recs = append(recs, "Fix unavailable repo_root entries before relying on source-survival status.")
	}
	if slices.ContainsFunc(accessRoutes, func(c rescueCheck) bool { return c.ID == "access.ssh" && c.State != "ok" }) {
		recs = append(recs, fmt.Sprintf("Fix SSH over private carrier before relying on %s again.", rd.Title))
	}
	if slices.ContainsFunc(accessRoutes, func(c rescueCheck) bool { return c.ID == "access.public-gateway" && c.State == "warning" }) {
		recs = append(recs, "Public gateway is running; pause or cover it unless actively needed.")
	}
	if slices.ContainsFunc(services, func(c rescueCheck) bool { return c.State == "critical" }) {
		recs = append(recs, "Resolve critical systemd service failures before leaving the endpoint unattended.")
	}
	if slices.ContainsFunc(backups, func(c rescueCheck) bool { return c.State != "ok" }) {
		recs = append(recs, "Create an encrypted LinuxMice rescue export and copy it to the Off-device backup target.")
	}
	sourceBundleOK := slices.ContainsFunc(backups, func(c rescueCheck) bool { return c.ID == "backup.source-survival" && c.State == "ok" })
	if (sourceSurvival.RepositoriesWithoutRemotes > 0 || sourceSurvival.LocalOrForgeRepositories > 0) && !sourceBundleOK {
		recs = append(recs, "Mirror local-only and Forgejo-only repositories or include them in an encrypted bare-repo backup.")
	}
	if len(recs) == 0 {
		recs = append(recs, "Keep testing SSH from secondary-device periodically so it remains a real fallback.")
	}
	return recs
}

func rescueSummarize(accessRoutes, services, backups []rescueCheck, sourceSurvival *rescueSourceSurvival) rescueSummary {
	var s rescueSummary
	count := func(st string) {
		switch st {
		case "ok":
			s.OK++
		case "warning":
			s.Warnings++
		case "critical":
			s.Critical++
		case "unknown":
			s.Unknown++
		}
	}
	for _, group := range [][]rescueCheck{accessRoutes, services, backups} {
		for _, c := range group {
			count(c.State)
		}
	}
	count(sourceSurvival.State)
	switch {
	case s.Critical > 0:
		s.State = "critical"
	case s.Warnings > 0 || s.Unknown > 0:
		s.State = "warning"
	default:
		s.State = "ok"
	}
	return s
}

func makeRescueCheck(id, label, state, detail string, evidence []string) rescueCheck {
	if evidence == nil {
		evidence = []string{}
	}
	return rescueCheck{ID: id, Label: label, State: state, Detail: detail, Evidence: evidence}
}

func rescueSystemctlIsActive(unit string) (string, bool) {
	if st, ok := rescueSystemctlState(unit); ok {
		return st, true
	}
	if unit == "ssh" {
		return rescueSystemctlState("sshd")
	}
	return "", false
}

func rescueSystemctlState(unit string) (string, bool) {
	probe, ok := rescueProbeFunc("systemctl", "is-active", unit)
	if !ok {
		return "", false
	}
	return rescueNormalizedUnitState(probe), true
}

func rescueUserSystemctlState(unit string) (string, bool) {
	probe, ok := rescueProbeFunc("systemctl", "--user", "is-active", unit)
	if !ok {
		return "", false
	}
	return rescueNormalizedUnitState(probe), true
}

func rescueNormalizedUnitState(probe rescueCommandProbe) string {
	out := strings.TrimSpace(probe.Stdout)
	if out != "" {
		return out
	}
	if probe.Success {
		return "active"
	}
	return "unknown"
}

func rescueDockerContainerStatus(name string) (string, bool) {
	out, ok := rescueCommandStdout("docker", "ps", "-a", "--filter", "name="+name, "--format", "{{.Names}}\t{{.Status}}")
	if !ok {
		return "", false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, name) {
			return line, true
		}
	}
	return "", false
}

func rescuePublicGatewayMode() (string, bool) {
	raw, err := os.ReadFile(rescueGatewayEnvPath)
	if err != nil {
		return "", false
	}
	return rescueEnvValue(string(raw), "LINUXMICE_PUBLIC_GATEWAY_MODE")
}

func rescueEnvValue(contents, key string) (string, bool) {
	for _, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		left, right, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(left) == key {
			return rescueStripQuotes(strings.TrimSpace(right)), true
		}
	}
	return "", false
}

func rescueBackupCandidates(dir string) []rescueBackupCandidate {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []rescueBackupCandidate
	for _, entry := range entries {
		name := entry.Name()
		encrypted := strings.HasSuffix(name, ".tar.zst.gpg")
		plainArchive := strings.HasSuffix(name, ".tar.zst")
		if !strings.Contains(name, "linuxmice-rescue") || (!encrypted && !plainArchive) {
			continue
		}
		var mod uint64
		if info, err := entry.Info(); err == nil && info.ModTime().Unix() > 0 {
			mod = uint64(info.ModTime().Unix())
		}
		out = append(out, rescueBackupCandidate{
			Path:                filepath.Join(dir, name),
			ModifiedUnixSeconds: mod,
			Encrypted:           encrypted,
			PlainArchive:        plainArchive,
		})
	}
	return out
}

func rescueSourceSurvivalBundleCandidates(dir string) []rescueBackupCandidate {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []rescueBackupCandidate
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "linuxmice-source-survival-") || !strings.HasSuffix(name, ".tar.zst.gpg") {
			continue
		}
		var mod uint64
		if info, err := entry.Info(); err == nil && info.ModTime().Unix() > 0 {
			mod = uint64(info.ModTime().Unix())
		}
		out = append(out, rescueBackupCandidate{
			Path:                filepath.Join(dir, name),
			ModifiedUnixSeconds: mod,
			Encrypted:           true,
		})
	}
	return out
}

func rescueLatestOffdeviceTransferReceipt(dir string) (rescueBackupCandidate, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return rescueBackupCandidate{}, false
	}
	var out []rescueBackupCandidate
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "linuxmice-offdevice-transfer-") || !strings.HasSuffix(name, ".receipt.toml") {
			continue
		}
		var mod uint64
		if info, err := entry.Info(); err == nil && info.ModTime().Unix() > 0 {
			mod = uint64(info.ModTime().Unix())
		}
		out = append(out, rescueBackupCandidate{
			Path:                filepath.Join(dir, name),
			ModifiedUnixSeconds: mod,
		})
	}
	return rescueLatestCandidate(out)
}

func rescueLatestCandidate(candidates []rescueBackupCandidate) (rescueBackupCandidate, bool) {
	if len(candidates) == 0 {
		return rescueBackupCandidate{}, false
	}
	best := candidates[0]
	for _, c := range candidates[1:] {
		if c.ModifiedUnixSeconds >= best.ModifiedUnixSeconds {
			best = c
		}
	}
	return best, true
}

func rescueScanGitRepos(root string, depth, maxDepth int, repos *[]string) {
	if depth > maxDepth {
		return
	}
	if _, err := os.Stat(root); err != nil {
		return
	}
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		*repos = append(*repos, root)
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".") || name == "target" || name == "node_modules" || name == "dist" {
			continue
		}
		rescueScanGitRepos(filepath.Join(root, name), depth+1, maxDepth, repos)
	}
}

func rescueGitRemotes(repo string) string {
	probe, ok := rescueProbeInFunc(repo, "git", "remote", "-v")
	if !ok || !probe.Success {
		return ""
	}
	return probe.Stdout
}

func rescueLooksCloudRemote(remotes string) bool {
	lower := strings.ToLower(remotes)
	for _, marker := range []string{"github.com", "gitlab.com", "codeberg.org", "bitbucket.org", "sourcehut"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func rescueCommandStdout(program string, args ...string) (string, bool) {
	probe, ok := rescueProbeFunc(program, args...)
	if !ok || !probe.Success {
		return "", false
	}
	trimmed := strings.TrimSpace(probe.Stdout)
	if trimmed == "" {
		return "", false
	}
	return trimmed, true
}

func rescueRunProbe(program string, args ...string) (rescueCommandProbe, bool) {
	cmd := exec.Command(program, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil && cmd.Process == nil {
		return rescueCommandProbe{}, false
	}
	return rescueCommandProbe{
		Success: err == nil,
		Stdout:  strings.TrimSpace(stdout.String()),
		Stderr:  strings.TrimSpace(stderr.String()),
	}, true
}

func rescueRunProbeIn(cwd, program string, args ...string) (rescueCommandProbe, bool) {
	cmd := exec.Command(program, args...)
	cmd.Dir = cwd
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil && cmd.Process == nil {
		return rescueCommandProbe{}, false
	}
	return rescueCommandProbe{
		Success: err == nil,
		Stdout:  strings.TrimSpace(stdout.String()),
		Stderr:  strings.TrimSpace(stderr.String()),
	}, true
}

func rescueIsRunningStatus(value string) bool {
	return strings.Contains(value, "Up ")
}

func rescueIsExitedStatus(value string) bool {
	return strings.Contains(value, "Exited") || strings.Contains(value, "Created")
}

func rescueFirstHealthLine(status string) string {
	inHealth := false
	for _, raw := range strings.Split(status, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "# Health check:") {
			inHealth = true
			continue
		}
		if inHealth && strings.HasPrefix(line, "#") {
			cleaned := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimLeft(line, "#")), "-"))
			if cleaned != "" {
				return cleaned
			}
		}
	}
	return "health warning present"
}

func rescueTailnetDNSProbe(statusJSON string) (string, bool) {
	if statusJSON == "" {
		return "", false
	}
	var parsed struct {
		Self struct {
			DNSName string `json:"DNSName"`
		} `json:"Self"`
	}
	if err := json.Unmarshal([]byte(statusJSON), &parsed); err != nil {
		return "", false
	}
	dnsName := strings.TrimRight(parsed.Self.DNSName, ".")
	if dnsName == "" {
		return "", false
	}
	resolved, ok := rescueCommandStdout("tailscale", "debug", "resolve", dnsName)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("tailscale debug resolve %s -> %s", dnsName, resolved), true
}

func rescueStripQuotes(value string) string {
	if len(value) >= 2 {
		if (value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func rescueEscapeHTML(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func renderRescueTree(status *rescueStatus) string {
	lines := []string{
		fmt.Sprintf("%s Rescue Center [%s]", status.Product, status.Summary.State),
		fmt.Sprintf("|-- Summary: %d ok / %d warnings / %d critical / %d unknown",
			status.Summary.OK, status.Summary.Warnings, status.Summary.Critical, status.Summary.Unknown),
	}
	pushGroup := func(label string, checks []rescueCheck) {
		lines = append(lines, "|-- "+label)
		for _, c := range checks {
			lines = append(lines, fmt.Sprintf("|   |-- %s [%s]: %s", c.Label, c.State, c.Detail))
		}
	}
	pushGroup("Access routes", status.AccessRoutes)
	pushGroup("Critical services", status.CriticalServices)
	pushGroup("Backups", status.Backups)
	lines = append(lines, fmt.Sprintf("|-- Source survival [%s]: %d repos, %d cloud-backed, %d local/forge, %d without remotes",
		status.SourceSurvival.State,
		status.SourceSurvival.TotalRepositories,
		status.SourceSurvival.CloudRemoteRepositories,
		status.SourceSurvival.LocalOrForgeRepositories,
		status.SourceSurvival.RepositoriesWithoutRemotes,
	))
	for _, ex := range status.SourceSurvival.UnmirroredExamples {
		lines = append(lines, "|   |-- review: "+ex)
	}
	lines = append(lines, "|-- Rescue actions")
	for _, a := range status.Actions {
		lines = append(lines, fmt.Sprintf("|   |-- %s [%s]: %s", a.ID, a.Risk, a.Detail))
	}
	if len(status.Recommendations) > 0 {
		lines = append(lines, "`-- Recommendations")
		for _, rec := range status.Recommendations {
			lines = append(lines, "    |-- "+rec)
		}
	}
	return strings.Join(lines, "\n")
}

func renderRescueHTML(status *rescueStatus) string {
	var h strings.Builder
	h.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n")
	h.WriteString("<meta charset=\"utf-8\">\n")
	h.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	h.WriteString("<title>LinuxMice Rescue Center</title>\n")
	h.WriteString(`<style>
:root { color-scheme: light; --bg: #f6f7f4; --ink: #17211c; --muted: #5d6a63; --line: #d6ded7; --panel: #ffffff; --ok: #1f7a4d; --warn: #a56300; --critical: #b3261e; --unknown: #59666f; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
main { width: min(1180px, calc(100vw - 32px)); margin: 0 auto; padding: 28px 0 42px; }
header { border-bottom: 1px solid var(--line); padding-bottom: 18px; margin-bottom: 18px; }
h1 { margin: 0 0 8px; font-size: 28px; line-height: 1.15; letter-spacing: 0; }
h2 { margin: 0 0 10px; font-size: 17px; letter-spacing: 0; }
p { margin: 0; color: var(--muted); }
.summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 18px 0; }
.metric, .card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
.metric span { display: block; color: var(--muted); font-size: 12px; }
.metric strong { display: block; overflow-wrap: anywhere; font-size: 15px; margin-top: 3px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
.item { border-top: 1px solid var(--line); padding: 8px 0; }
.item:first-child { border-top: 0; }
.head { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
.state { font: 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--unknown); }
.state.ok { color: var(--ok); }
.state.warning, .state.planned { color: var(--warn); }
.state.critical, .state.blocked { color: var(--critical); }
.detail { margin-top: 4px; font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
ul { margin: 8px 0 0; padding-left: 18px; color: var(--muted); }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
@media (max-width: 640px) { main { width: min(100vw - 20px, 1180px); padding-top: 18px; } .grid { grid-template-columns: 1fr; } .head { align-items: flex-start; flex-direction: column; } }
</style>
`)
	h.WriteString("</head>\n<body>\n<main>\n<header>\n")
	h.WriteString("<h1>LinuxMice Rescue Center</h1>\n")
	fmt.Fprintf(&h, "<p>Local survival status generated at Unix time %d.</p>\n", status.GeneratedAtUnixSeconds)
	h.WriteString("</header>\n<section class=\"summary\">\n")
	pushMetric := func(label, value string) {
		fmt.Fprintf(&h, "<div class=\"metric\"><span>%s</span><strong>%s</strong></div>\n", rescueEscapeHTML(label), rescueEscapeHTML(value))
	}
	pushMetric("State", status.Summary.State)
	pushMetric("OK", strconv.Itoa(status.Summary.OK))
	pushMetric("Warnings", strconv.Itoa(status.Summary.Warnings))
	pushMetric("Critical", strconv.Itoa(status.Summary.Critical))
	pushMetric("Repos", strconv.Itoa(status.SourceSurvival.TotalRepositories))
	pushMetric("Unmirrored", strconv.Itoa(status.SourceSurvival.RepositoriesWithoutRemotes))
	h.WriteString("</section>\n<section class=\"grid\">\n")
	pushGroup := func(label string, checks []rescueCheck) {
		fmt.Fprintf(&h, "<article class=\"card\"><h2>%s</h2>\n", rescueEscapeHTML(label))
		for _, c := range checks {
			fmt.Fprintf(&h, "<div class=\"item\"><div class=\"head\"><strong>%s</strong><span class=\"state %s\">%s</span></div><p class=\"detail\">%s</p></div>\n",
				rescueEscapeHTML(c.Label), rescueEscapeHTML(c.State), rescueEscapeHTML(c.State), rescueEscapeHTML(c.Detail))
		}
		h.WriteString("</article>\n")
	}
	pushGroup("Access Routes", status.AccessRoutes)
	pushGroup("Critical Services", status.CriticalServices)
	pushGroup("Backups", status.Backups)
	h.WriteString("<article class=\"card\"><h2>Rescue Actions</h2>\n")
	for _, a := range status.Actions {
		fmt.Fprintf(&h, "<div class=\"item\"><div class=\"head\"><strong><code>%s</code></strong><span class=\"state planned\">%s</span></div><p class=\"detail\">%s</p></div>\n",
			rescueEscapeHTML(a.ID), rescueEscapeHTML(a.Risk), rescueEscapeHTML(a.Detail))
	}
	h.WriteString("</article>\n<article class=\"card\"><h2>Recommendations</h2><ul>\n")
	for _, rec := range status.Recommendations {
		fmt.Fprintf(&h, "<li>%s</li>\n", rescueEscapeHTML(rec))
	}
	h.WriteString("</ul></article>\n</section>\n</main>\n</body>\n</html>\n")
	return h.String()
}

func textRescueStatus(status *rescueStatus) string {
	checksText := func(checks []rescueCheck) string {
		if len(checks) == 0 {
			return "- none"
		}
		lines := make([]string, 0, len(checks))
		for _, c := range checks {
			lines = append(lines, fmt.Sprintf("- %s: %s - %s", c.Label, c.State, c.Detail))
		}
		return strings.Join(lines, "\n")
	}
	recs := "- no recommendations"
	if len(status.Recommendations) > 0 {
		lines := make([]string, 0, len(status.Recommendations))
		for _, rec := range status.Recommendations {
			lines = append(lines, "- "+rec)
		}
		recs = strings.Join(lines, "\n")
	}
	return fmt.Sprintf(
		"%s Rescue Center: %s\nSummary: %d ok / %d warnings / %d critical / %d unknown\nAccess routes:\n%s\nCritical services:\n%s\nBackups:\n%s\nSource survival [%s]: %d repos, %d cloud-backed, %d local/forge, %d without remotes\nRecommendations:\n%s",
		status.Product,
		status.Summary.State,
		status.Summary.OK, status.Summary.Warnings, status.Summary.Critical, status.Summary.Unknown,
		checksText(status.AccessRoutes),
		checksText(status.CriticalServices),
		checksText(status.Backups),
		status.SourceSurvival.State,
		status.SourceSurvival.TotalRepositories,
		status.SourceSurvival.CloudRemoteRepositories,
		status.SourceSurvival.LocalOrForgeRepositories,
		status.SourceSurvival.RepositoriesWithoutRemotes,
		recs,
	)
}

func textRescueActionResult(result *rescueActionResult) string {
	stdout := "stdout: <empty>"
	if result.Stdout != "" {
		stdout = "stdout:\n" + result.Stdout
	}
	stderr := "stderr: <empty>"
	if result.Stderr != "" {
		stderr = "stderr:\n" + result.Stderr
	}
	return fmt.Sprintf(
		"%s: %s\nRisk: %s\nExecuted: %t\nState: %s\nCommand: %s\n%s\n%s",
		result.Plan.ID,
		result.Plan.Label,
		result.Plan.Risk,
		result.Executed,
		result.State,
		strings.Join(result.Plan.Command, " "),
		stdout,
		stderr,
	)
}

func renderRescueOutput(asJSON bool, view string, status *rescueStatus) (string, error) {
	if asJSON {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(status); err != nil {
			return "", err
		}
		return strings.TrimSuffix(buf.String(), "\n"), nil
	}
	switch view {
	case "tree":
		return renderRescueTree(status), nil
	case "html":
		return renderRescueHTML(status), nil
	default:
		return "", cli.UsageError(fmt.Sprintf("lmice rescue atlas: unknown --view %q (use tree or html)", view))
	}
}

func rescueApproveAction(opts cli.Options, id string) bool {
	if opts.DryRun {
		return false
	}
	if opts.Yes {
		return true
	}
	if !rescueStdinTerminalFunc() || !rescueStderrTerminal() {
		return false
	}
	fmt.Fprintf(os.Stderr, "Run rescue action %s? [y/N] ", id)
	answer, _ := bufio.NewReader(rescueStdinReader()).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes", "j", "ja":
		return true
	}
	return false
}

func runRescue(opts cli.Options, out io.Writer) error {
	sub := "status"
	rest := opts.Rest
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		sub = rest[0]
		rest = rest[1:]
	}
	switch sub {
	case "status":
		if len(rest) > 0 {
			return cli.UsageError(fmt.Sprintf("lmice rescue status: unexpected %q", rest[0]))
		}
		status := collectRescueStatus()
		if opts.JSON {
			return cli.WriteJSON(out, status)
		}
		_, err := fmt.Fprintln(out, textRescueStatus(&status))
		return err
	case "atlas":
		view := "tree"
		outputPath := ""
		for i := 0; i < len(rest); i++ {
			arg := rest[i]
			switch {
			case arg == "--view":
				if i+1 >= len(rest) {
					return cli.UsageError("--view needs a value (tree or html)")
				}
				i++
				view = rest[i]
			case strings.HasPrefix(arg, "--view="):
				view = strings.TrimPrefix(arg, "--view=")
			case arg == "--output":
				if i+1 >= len(rest) {
					return cli.UsageError("--output needs a path")
				}
				i++
				outputPath = rest[i]
			case strings.HasPrefix(arg, "--output="):
				outputPath = strings.TrimPrefix(arg, "--output=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice rescue atlas: unexpected %q", arg))
			}
		}
		if view != "tree" && view != "html" {
			return cli.UsageError(fmt.Sprintf("lmice rescue atlas: unknown --view %q (use tree or html)", view))
		}
		status := collectRescueStatus()
		rendered, err := renderRescueOutput(opts.JSON, view, &status)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, rendered); err != nil {
			return err
		}
		if outputPath != "" {
			if opts.DryRun {
				fmt.Fprintf(os.Stderr, "dry-run: would write rendered rescue atlas to %s\n", outputPath)
				return nil
			}
			if parent := filepath.Dir(outputPath); parent != "" && parent != "." {
				if err := os.MkdirAll(parent, 0o755); err != nil {
					return fmt.Errorf("failed to create %s: %w", parent, err)
				}
			}
			if err := os.WriteFile(outputPath, []byte(rendered), 0o644); err != nil {
				return fmt.Errorf("failed to write %s: %w", outputPath, err)
			}
			fmt.Fprintf(os.Stderr, "wrote rendered rescue atlas to %s\n", outputPath)
		}
		return nil
	case "action":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return cli.UsageError("usage: lmice rescue action ID")
		}
		id := rest[0]
		execute := rescueApproveAction(opts, id)
		result, ok := runRescueAction(id, execute)
		if !ok {
			return fmt.Errorf("unknown rescue action: %s", id)
		}
		if result.Executed {
			_ = changes.AppendRecord(changes.Path(), "rescue.action", result.Plan.ID, map[string]string{
				"risk":  result.Plan.Risk,
				"state": result.State,
			}, nil, time.Now())
		}
		if opts.JSON {
			return cli.WriteJSON(out, result)
		}
		_, err := fmt.Fprintln(out, textRescueActionResult(&result))
		return err
	default:
		return cli.UsageError(fmt.Sprintf("lmice rescue: unknown subcommand %q (try: status, atlas, action)", sub))
	}
}
