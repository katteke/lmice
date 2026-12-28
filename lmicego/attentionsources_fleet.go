// The fleet's Attention (attentionfleet.go): the source groups ported from
// Rust (ADR 0132): agents & conversations, tailnet & lmice's own network,
// LAN, integrations, vault reminders, integration bridge findings, skills,
// handovers, CVE advisories, organization policies & change log, push guard
// & repo hygiene, data boundary marks, servers/routes/deploys, and backups
// (tests, HTTPS, fleet capture, backup readability, GitHub mirror, backup
// pulls & USB copy).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/internal/vault"
)

const (
	// attentionCheckLimit is the longest any one check may take, fitting
	// inside attentionRunLimit (15 min) with room to spare.
	attentionCheckLimit = 10 * time.Minute
	// attentionHandoverEvery: handover searches walk every covered device's
	// home folder and list its archives, so once a day, or after
	// handover.toml changes.
	attentionHandoverEvery = 24 * time.Hour
	attentionHandoverLimit = attentionCheckLimit
	// attentionAskedEvery: how long another device's answer to a slow read
	// (its checkouts' scan, its privacy read) is reused by a non-scheduled
	// run (40 min; 0 for the scheduled --fresh run).
	attentionAskedEvery = uint64(40 * 60)
	// attentionDeployReask: ask GitHub at least once a day even when nothing
	// local changed.
	attentionDeployReask = int64(24 * 3600)
	// attentionNetStaleSeconds: a WireGuard handshake renews every two
	// minutes while traffic flows; keepalive keeps it at most this old.
	attentionNetStaleSeconds = uint64(600)
	// attentionTestsStaleSeconds: nightly tests older than three days.
	attentionTestsStaleSeconds = int64(3 * 86400)
	// attentionBackupVerifyStaleSeconds: backup verification older than 8 days.
	attentionBackupVerifyStaleSeconds = int64(8 * 86400)
	// attentionServedCertificate is the certificate another account's
	// lmice https serves on this machine.
	attentionServedCertificate = "/etc/lmice/tls/server.crt"
	// attentionGuardUnknownPRs is the reminder kind that says GitHub's pull
	// requests could not be read.
	attentionGuardUnknownPRs = "pull-requests-unknown"
	// attentionDataMarkCheckScript checks whether a device carries its local
	// data boundary mark (~/.config/linuxmice/data.toml).
	attentionDataMarkCheckScript = "f=\"${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/data.toml\"\nif grep -qx 'data = \"local\"' \"$f\" 2>/dev/null; then echo data-mark=yes; else echo data-mark=no; fi\n"
)

// attSettings is ~/.config/linuxmice/attention.toml (or lmice.toml's [attention]).
type attSettings struct {
	Notify         string             `toml:"notify"`
	CVE            []string           `toml:"cve"`
	Lan            bool               `toml:"lan"`
	RestartLimit   *uint32            `toml:"restart_limit"`
	RestartDays    *uint32            `toml:"restart_days"`
	EmergencyClean *bool              `toml:"emergency_clean"`
	Server         []fleetfile.Server `toml:"server"`
	Deploy         []attDeploy        `toml:"deploy"`
}

// attDeploy is one [[deploy]] table in attention.toml.
type attDeploy struct {
	Repo     string `toml:"repo"`
	Workflow string `toml:"workflow"`
	Checkout string `toml:"checkout"`
}

// attDeployAnswer is the last answer GitHub gave about a deploy workflow.
type attDeployAnswer struct {
	Head       string `json:"head"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Title      string `json:"title"`
	URL        string `json:"url"`
	AskedAt    int64  `json:"asked_at"`
}

// Replaceable seams for tests so unit and fleet tests never touch the live
// machine, real SSH hosts, clocks, or external tools.
var (
	attentionNow               = func() int64 { return time.Now().Unix() }
	attentionBridgeAsk         = bridgeAsk
	attentionBridgeFleet       = bridgeFleet
	attentionBridgeFindings    = bridgeFindings
	attentionBridgeNightlyOn   = bridgeNightlyOn
	attentionBridgeWordFor     = bridgeWordFor
	attentionServerProbe       = serverProbe
	attentionServerRetryWait   = 15 * time.Second
	attentionRouteProbe        = defaultAttentionRouteProbe
	attentionDataCarried       = defaultAttentionDataCarried
	attentionVaultLoadRequests = vault.LoadRequests
	attentionVaultNames        = vault.Names
	attentionVaultHasPlainKey  = vault.HasPlainKey
	attentionVaultOrg          = vault.Org
	attentionServedCertCheck   = attentionServedCertificateItem
	attentionDeployHeadFn      = attentionDeployHead
	attentionDeployGHFn        = attentionDeployGH
)

func attentionStripGoPrefix(err error, args []string) string {
	text := err.Error()
	prefix := "lmice-go " + strings.Join(args, " ") + ": "
	return strings.TrimPrefix(text, prefix)
}

func attentionKeptAnswersNote(kept []bridgeKeptDevice, every uint64) string {
	if len(kept) == 0 {
		return ""
	}
	var oldest uint64
	names := make([]string, 0, len(kept))
	for _, k := range kept {
		names = append(names, k.Device)
		if mins := k.Age / 60; mins > oldest {
			oldest = mins
		}
	}
	return fmt.Sprintf("; %s as answered up to %d min ago (each asked again after %d min, and by every scheduled run)",
		strings.Join(names, ", "), oldest, every/60)
}

func attentionOffNote(away map[string]string, devices ...string) string {
	for _, d := range devices {
		if why, ok := away[d]; ok && why != "" {
			return why
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Group 1: agents & conversations
// ---------------------------------------------------------------------------

type attAgentsReport struct {
	Device          string `json:"device"`
	Status          string `json:"status"`
	Detail          string `json:"detail"`
	BrowserOutdated bool   `json:"browser_outdated"`
	DesktopSessions []struct {
		Name     string `json:"name"`
		Isolated bool   `json:"isolated"`
	} `json:"desktop_sessions"`
}

func attentionAgentsGroup(config string, away map[string]string) ([]AttentionItem, []AttentionSource) {
	items, sources := attentionAgents(config)
	ci, cs := attentionConversations(away)
	return append(items, ci...), append(sources, cs...)
}

func attentionAgents(config string) ([]AttentionItem, []AttentionSource) {
	args := []string{"agents", "--format", "json"}
	if config != "" {
		args = []string{"agents", "--config", config, "--format", "json"}
	}
	var report attAgentsReport
	if err := attentionGoJSON(args, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("agents", err)
	}
	if report.Status != "ok" {
		return nil, []AttentionSource{attentionSourceLine("agents", report.Status, report.Detail)}
	}
	var items []AttentionItem
	for _, session := range report.DesktopSessions {
		if session.Isolated {
			continue
		}
		it := attentionItem("agents", session.Name, "isolation", "critical",
			fmt.Sprintf("agent desktop %s failed its isolation check", session.Name),
			"It might reach the LAN, the tailnet or the host.",
			fmt.Sprintf("lmice agents desktop on --device %s (re-applies the firewall)", report.Device))
		it.Action = attentionButton("agents-desktop-on", "", report.Device, "Re-apply the firewall")
		items = append(items, it)
	}
	if report.BrowserOutdated {
		items = append(items, attentionItem("agents", report.Device, "browser", "warn",
			fmt.Sprintf("the agent browser on %s has an older setup", report.Device),
			"An older Playwright MCP ships an older Chromium, and without --sandbox one renderer bug runs as this user.",
			fmt.Sprintf("lmice agents browser on --device %s", report.Device)))
	}
	return items, []AttentionSource{attentionSourceLine("agents", "ok", report.Detail)}
}

type attBehind struct {
	From   string
	To     string
	Days   uint64
	Detail string
}

func attentionParseBehind(raw any, minDays uint64) []attBehind {
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	list, ok := obj["behind"].([]any)
	if !ok {
		return nil
	}
	var out []attBehind
	for _, entry := range list {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		from, okF := m["from"].(string)
		to, okT := m["to"].(string)
		daysF, okD := m["days"].(float64)
		if !okF || !okT || !okD || daysF < 0 {
			continue
		}
		days := uint64(daysF)
		if days < minDays {
			continue
		}
		detail, _ := m["detail"].(string)
		out = append(out, attBehind{From: from, To: to, Days: days, Detail: detail})
	}
	return out
}

func attentionBehindItem(gap attBehind, away map[string]string) AttentionItem {
	off := attentionOffNote(away, gap.From, gap.To)
	sev := "warn"
	detail := fmt.Sprintf("the nightly copy keeps failing (%s); until it works, %s's newest history exists only on %s",
		gap.Detail, gap.From, gap.From)
	if off != "" {
		sev = "info"
		detail = fmt.Sprintf("%s: the nightly copy runs again once both are on (%s); until then %s's newest history exists only on %s",
			off, gap.Detail, gap.From, gap.From)
	}
	return attentionItem("conversations",
		fmt.Sprintf("%s->%s", gap.From, gap.To),
		"not-copied",
		sev,
		fmt.Sprintf("conversation history %s → %s not copied for %d days", gap.From, gap.To, gap.Days),
		detail,
		fmt.Sprintf("bring %s and %s online together (Tailscale), then lmice conversations copy, or wait for the nightly run", gap.From, gap.To))
}

func attentionConversations(away map[string]string) ([]AttentionItem, []AttentionSource) {
	const capName = "agents.conversations"
	here := platform.DeviceName("")
	ans, ref := attentionBridgeAsk("", here, capName, nil, bridgeSideDevice, 120*time.Second)
	if ref != nil {
		_, errText := ref.statusDetail()
		var items []AttentionItem
		if attentionBridgeNightlyOn(capName) {
			word, ok := attentionBridgeWordFor(capName)
			if !ok || word == "" {
				word = "conversations"
			}
			items = append(items, attentionItem("conversations", here, "cannot-copy", "warn",
				"the nightly copy of conversation history cannot run here",
				errText,
				fmt.Sprintf("%s; then lmice %s copy", errText, word)))
		}
		return items, []AttentionSource{attentionSourceLine("conversations", "off", errText)}
	}
	behind := attentionParseBehind(ans.JSON, 3)
	items := make([]AttentionItem, 0, len(behind))
	for _, gap := range behind {
		items = append(items, attentionBehindItem(gap, away))
	}
	return items, []AttentionSource{attentionSourceLine("conversations", "ok",
		fmt.Sprintf("%d copy direction(s) behind by 3 days or more", len(behind)))}
}

// ---------------------------------------------------------------------------
// Group 2: tailnet & lmice's own network (net)
// ---------------------------------------------------------------------------

func attentionTailnetGroup(config string, mods attentionModules) ([]AttentionItem, []AttentionSource) {
	var items []AttentionItem
	var sources []AttentionSource
	if mods.on("tailnet") {
		ti, ts := attentionTailnet(config)
		items, sources = append(items, ti...), append(sources, ts...)
	}
	if mods.on("net") {
		ni, ns := attentionNet(config)
		items, sources = append(items, ni...), append(sources, ns...)
	}
	return items, sources
}

func attentionTailnet(config string) ([]AttentionItem, []AttentionSource) {
	args := []string{"tailnet", "--format", "json"}
	if config != "" {
		args = []string{"tailnet", "--config", config, "--format", "json"}
	}
	var report struct {
		Detail   string `json:"detail"`
		Findings []struct {
			Node     string `json:"node"`
			Code     string `json:"code"`
			Severity string `json:"severity"`
			Text     string `json:"text"`
			Fix      string `json:"fix"`
		} `json:"findings"`
	}
	if err := attentionGoJSON(args, 90*time.Second, &report); err != nil {
		return nil, attentionErrorSource("tailnet", err)
	}
	items := make([]AttentionItem, 0, len(report.Findings))
	for _, f := range report.Findings {
		items = append(items, attentionItem("tailnet", f.Node, f.Code, f.Severity, f.Text, "", f.Fix))
	}
	return items, []AttentionSource{attentionSourceLine("tailnet", "ok", report.Detail)}
}

type attNetReport struct {
	Hub        string         `json:"hub"`
	Endpoint   string         `json:"endpoint"`
	Members    []attNetMember `json:"members"`
	ThisDevice string         `json:"this_device"`
	Detail     string         `json:"detail"`
}

type attNetMember struct {
	Name           string  `json:"name"`
	SeenSecondsAgo *uint64 `json:"seen_seconds_ago"`
}

func attentionNet(config string) ([]AttentionItem, []AttentionSource) {
	if _, _, ok, _ := netHubFile(); !ok {
		return nil, []AttentionSource{attentionSourceLine("net", "off",
			"no [net] in lmice.toml (net.toml before): lmice's own network is not set up")}
	}
	args := []string{"net", "--format", "json"}
	if config != "" {
		args = append(args, "--config", config)
	}
	var report attNetReport
	if err := attentionGoJSON(args, 150*time.Second, &report); err != nil {
		msg := attentionStripGoPrefix(err, args)
		return []AttentionItem{attentionItem("net", "hub", "hub-unreachable", "warn",
				fmt.Sprintf("lmice's own network: the hub did not answer (%s)", msg),
				"If Tailscale goes down now, there is no second way in.",
				"lmice net (it says why); recovery.md, Tailscale is down")},
			[]AttentionSource{attentionSourceLine("net", "error", msg)}
	}
	return attentionNetReportItems(report), []AttentionSource{attentionSourceLine("net", "ok", report.Detail)}
}

func attentionNetReportItems(report attNetReport) []AttentionItem {
	for _, m := range report.Members {
		if m.Name != report.ThisDevice {
			continue
		}
		if m.SeenSecondsAgo != nil && *m.SeenSecondsAgo <= attentionNetStaleSeconds {
			return nil
		}
		when := "no handshake since the hub started"
		if m.SeenSecondsAgo != nil {
			when = fmt.Sprintf("last handshake %d min ago", *m.SeenSecondsAgo/60)
		}
		return []AttentionItem{attentionItem("net", m.Name, "link-down", "warn",
			fmt.Sprintf("%s's link on lmice's own network is down (%s)", m.Name, when),
			fmt.Sprintf("It is the way in when Tailscale is down; the hub is %s at %s.", report.Hub, report.Endpoint),
			fmt.Sprintf("on %s: sudo systemctl restart wg-quick@lmice0, then lmice net", m.Name))}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Group 3: LAN
// ---------------------------------------------------------------------------

func attentionLan(config string) ([]AttentionItem, []AttentionSource) {
	args := []string{"lan", "--format", "json"}
	if config != "" {
		args = append(args, "--config", config)
	}
	var report struct {
		Address      string            `json:"address"`
		RouterStatus string            `json:"router_status"`
		Devices      []json.RawMessage `json:"devices"`
		Findings     []struct {
			Code     string `json:"code"`
			Severity string `json:"severity"`
			Text     string `json:"text"`
			Why      string `json:"why"`
			Fix      string `json:"fix"`
		} `json:"findings"`
	}
	if err := attentionGoJSON(args, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("lan", err)
	}
	var items []AttentionItem
	warnings := 0
	for _, f := range report.Findings {
		if f.Severity != "warn" {
			continue
		}
		warnings++
		subject := "lan"
		if fields := strings.Fields(f.Text); len(fields) > 0 {
			subject = strings.TrimSuffix(fields[0], ":")
		}
		fix := "lmice lan"
		if f.Fix != "" {
			fix = f.Fix + " (lmice lan)"
		}
		items = append(items, attentionItem("lan", subject, f.Code, "warn", f.Text, f.Why, fix))
	}
	return items, []AttentionSource{attentionSourceLine("lan", "ok",
		fmt.Sprintf("%d devices on %s, router %s, %d warnings", len(report.Devices), report.Address, report.RouterStatus, warnings))}
}

// ---------------------------------------------------------------------------
// Group 4: integrations
// ---------------------------------------------------------------------------

type attIntegrationsReport struct {
	Device       string                `json:"device"`
	Integrations []attIntegrationState `json:"integrations"`
}

type attIntegrationState struct {
	ID          string                        `json:"id"`
	DisplayName string                        `json:"display_name"`
	State       string                        `json:"state"`
	Detail      string                        `json:"detail"`
	Hint        string                        `json:"hint"`
	Findings    []attIntegrationHealthFinding `json:"findings"`
}

type attIntegrationHealthFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

func attentionIntegrations() ([]AttentionItem, []AttentionSource) {
	args := []string{"integrations", "--format", "json"}
	var report attIntegrationsReport
	if err := attentionGoJSON(args, 150*time.Second, &report); err != nil {
		return nil, []AttentionSource{attentionSourceLine("integrations", "error", attentionStripGoPrefix(err, args))}
	}
	items, source := attentionIntegrationItemsOf(report)
	return items, []AttentionSource{source}
}

func attentionIntegrationItemsOf(report attIntegrationsReport) ([]AttentionItem, AttentionSource) {
	var items []AttentionItem
	unhealthy, installed := 0, 0
	for _, state := range report.Integrations {
		if state.State != "not-installed" {
			installed++
		}
		for _, f := range state.Findings {
			sev := "warn"
			if f.Severity == "critical" || f.Severity == "info" {
				sev = f.Severity
			}
			items = append(items, attentionItem("integrations",
				fmt.Sprintf("%s/%s/%s/%s", report.Device, state.ID, f.Code, f.Subject),
				f.Code, sev,
				fmt.Sprintf("%s: %s", report.Device, f.Title),
				f.Detail, f.Fix))
		}
	}
	for _, state := range report.Integrations {
		if state.State != "unhealthy" {
			continue
		}
		unhealthy++
		items = append(items, attentionItem("integrations",
			fmt.Sprintf("%s/%s", report.Device, state.ID),
			"unhealthy", "warn",
			fmt.Sprintf("%s: %s is installed but does not work", report.Device, state.DisplayName),
			state.Detail, state.Hint))
	}
	return items, attentionSourceLine("integrations", "ok",
		fmt.Sprintf("%d installed on %s, %d not working", installed, report.Device, unhealthy))
}

// ---------------------------------------------------------------------------
// Group 5: vault reminders
// ---------------------------------------------------------------------------

func attentionVault() ([]AttentionItem, []AttentionSource) {
	var items []AttentionItem
	for _, req := range attentionVaultLoadRequests() {
		if req.Kind != vault.UsesRequest {
			continue
		}
		items = append(items, attentionReminderItem("vault", req.Secret,
			"uses-request-"+req.ID,
			fmt.Sprintf("Answer an agent's request to change %s", req.Secret),
			fmt.Sprintf("%s asks to %s Allow applies it; Deny, or no answer within a day, changes nothing.", req.Via, req.Purpose),
			"Vault page: Allow or Deny; lmice vault requests",
			"vault", "the Vault page"))
	}
	const personal = "personal"
	if !slices.Contains(attentionVaultNames(), personal) || !attentionVaultHasPlainKey(personal) {
		return items, nil
	}
	items = append(items, attentionReminderItem("vault", personal, "vault-key-plain",
		fmt.Sprintf("Protect the %s vault with a passphrase", personal),
		fmt.Sprintf("Its key is a plain file every program running as you can read. With a passphrase it is kept only encrypted and opens only when you open it (on the Vault page, for %d minutes); what agents use moves to %s first.",
			vault.OpenMinutes, attentionVaultOrg()),
		fmt.Sprintf("Vault page, %s: Protect with a passphrase (or lmice vault protect %s at a terminal)", personal, personal),
		"vault", "the Vault page"))
	return items, nil
}

// ---------------------------------------------------------------------------
// Group 6: bridge findings (egress / privacy / other integration words)
// ---------------------------------------------------------------------------

func attentionBridgeFindingsSource(config string, askedEvery uint64, mods attentionModules) ([]AttentionItem, []AttentionSource) {
	type bridgeFinding struct {
		Rule     string `json:"rule"`
		Code     string `json:"code"`
		Key      string `json:"key"`
		Subject  string `json:"subject"`
		Severity string `json:"severity"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
		Fix      string `json:"fix"`
	}
	var items []AttentionItem
	var sources []AttentionSource
	for _, res := range attentionBridgeFindings(config, askedEvery, mods.commandOn) {
		if !mods.commandOn(res.Name) {
			continue
		}
		if res.Err != nil {
			sources = append(sources, attentionSourceLine(res.Name, "error", res.Err.Error()))
			continue
		}
		found, asked := 0, 0
		for _, rawDev := range res.Report.Devices {
			dev, ok := rawDev.(map[string]any)
			if !ok {
				continue
			}
			fleetName, ok := dev["device"].(string)
			if !ok || dev["findings"] == nil {
				continue
			}
			asked++
			encoded, err := json.Marshal(dev["findings"])
			if err != nil {
				continue
			}
			var findings []bridgeFinding
			if json.Unmarshal(encoded, &findings) != nil {
				continue
			}
			for _, f := range findings {
				rule := f.Rule
				if rule == "" {
					rule = f.Code
				}
				key := f.Key
				if key == "" {
					key = f.Subject
				}
				sev := "warn"
				if f.Severity == "critical" || f.Severity == "info" {
					sev = f.Severity
				}
				found++
				items = append(items, attentionItem(res.Name,
					fmt.Sprintf("%s/%s/%s", fleetName, rule, key),
					rule, sev,
					fmt.Sprintf("%s: %s", fleetName, f.Title),
					f.Detail, f.Fix))
			}
		}
		sources = append(sources, attentionSourceLine(res.Name, "ok",
			fmt.Sprintf("%d finding(s) from %d device(s) of lmice %s (an integration)", found, asked, res.Name)+
				attentionKeptAnswersNote(res.Kept, askedEvery)))
	}
	return items, sources
}

// ---------------------------------------------------------------------------
// Group 7: skills (shared agent instructions)
// ---------------------------------------------------------------------------

func attentionInstructionsMissingFix(shared, name string) string {
	install := "lmice skills install --all --replace --device " + name
	if strings.HasPrefix(shared, "~/.config/linuxmice/notes/") {
		return fmt.Sprintf("lmice config notes -d %s -y (this controller's notes for agents copied there), then %s", name, install)
	}
	return fmt.Sprintf("put %s on %s (its folder), then %s", shared, name, install)
}

func attentionSkills(config string) ([]AttentionItem, []AttentionSource) {
	report, err := attentionBridgeFleet(config, "agents.skills")
	if err != nil {
		return nil, attentionErrorSource("skills", err)
	}
	str := func(m map[string]any, key string) string {
		s, _ := m[key].(string)
		return s
	}
	var items []AttentionItem
	unlinked, off := 0, 0
	for _, rawDev := range report.Devices {
		dev, ok := rawDev.(map[string]any)
		if !ok {
			continue
		}
		name := str(dev, "device")
		switch str(dev, "status") {
		case "ok":
		case "off":
			off++
			continue
		default:
			continue
		}
		shared := str(dev, "instructions_file")
		if shared == "" {
			continue
		}
		missing, _ := dev["instructions_file_missing"].(bool)
		agents, _ := dev["agents"].([]any)
		for _, rawAgent := range agents {
			agent, ok := rawAgent.(map[string]any)
			if !ok {
				continue
			}
			instructions := str(agent, "instructions")
			if instructions == "" || instructions == "linked" {
				continue
			}
			unlinked++
			agentName := str(agent, "agent")
			fix := fmt.Sprintf("lmice skills install --all --replace --device %s (an existing file is moved aside first)", name)
			if missing {
				fix = attentionInstructionsMissingFix(shared, name)
			}
			items = append(items, attentionItem("skills", name+"/"+agentName, "instructions", "warn",
				fmt.Sprintf("%s: %s starts without the shared instructions", name, agentName),
				fmt.Sprintf("its global instructions are %s instead of a link to %s, so a session there does not know the owner's rules or lmice", instructions, shared),
				fix))
		}
	}
	suffix := ""
	if off > 0 {
		suffix = fmt.Sprintf("; agent management is off on %d device(s)", off)
	}
	return items, []AttentionSource{attentionSourceLine("skills", "ok",
		fmt.Sprintf("%d agent(s) without the shared instructions%s", unlinked, suffix))}
}

// ---------------------------------------------------------------------------
// Group 8: handover
// ---------------------------------------------------------------------------

type attHandoverFindReport struct {
	Handovers []attHandoverFindHandover `json:"handovers"`
}

type attHandoverFindHandover struct {
	Name    string                  `json:"name"`
	Markers []string                `json:"markers"`
	Devices []attHandoverFindDevice `json:"devices"`
}

type attHandoverFindDevice struct {
	Device string             `json:"device"`
	Status string             `json:"status"`
	Detail string             `json:"detail"`
	Found  []attHandoverFound `json:"found"`
}

type attHandoverFound struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
}

func attentionHandoverSettingsPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "linuxmice", "handover.toml")
}

func attentionHandover(config string) ([]AttentionItem, []AttentionSource) {
	budget := min(attentionHandoverLimit, attentionRunLeft())
	secs := int64(budget / time.Second)
	if secs < 1 {
		secs = 1
	}
	args := []string{"handover", "find", "--budget-seconds", strconv.FormatInt(secs, 10)}
	if config != "" {
		args = append(args, "--config", config)
	}
	args = append(args, "--format", "json")
	var report attHandoverFindReport
	if err := attentionGoJSON(args, budget+30*time.Second, &report); err != nil {
		return nil, attentionErrorSource("handover", err)
	}
	anyMarkers := false
	for _, h := range report.Handovers {
		if len(h.Markers) > 0 {
			anyMarkers = true
			break
		}
	}
	if !anyMarkers {
		return nil, nil
	}
	items := attentionHandoverReportItems(report)
	devices := 0
	var failed []string
	for _, h := range report.Handovers {
		for _, d := range h.Devices {
			if d.Status == "clean" || d.Status == "found" {
				devices++
			} else if d.Status == "error" {
				failed = append(failed, fmt.Sprintf("%s on %s: %s", h.Name, d.Device, d.Detail))
			}
		}
	}
	if len(failed) > 0 {
		return items, []AttentionSource{attentionSourceLine("handover", "error",
			fmt.Sprintf("%d device search(es) done; not done: %s", devices, strings.Join(failed, "; ")))}
	}
	return items, []AttentionSource{attentionSourceLine("handover", "ok",
		fmt.Sprintf("%d device search(es) for handed-over work outside the paths", devices))}
}

func attentionHandoverReportItems(report attHandoverFindReport) []AttentionItem {
	type entry struct {
		name   string
		device attHandoverFindDevice
	}
	byDevice := map[string][]entry{}
	for _, h := range report.Handovers {
		for _, d := range h.Devices {
			if d.Status == "found" {
				byDevice[d.Device] = append(byDevice[d.Device], entry{name: h.Name, device: d})
			}
		}
	}
	deviceNames := make([]string, 0, len(byDevice))
	for d := range byDevice {
		deviceNames = append(deviceNames, d)
	}
	sort.Strings(deviceNames)
	items := make([]AttentionItem, 0, len(deviceNames))
	for _, device := range deviceNames {
		found := byDevice[device]
		seen := map[string]bool{}
		var hits []attHandoverFound
		names := make([]string, 0, len(found))
		for _, e := range found {
			names = append(names, e.name)
			for _, hit := range e.device.Found {
				if !seen[hit.Path] {
					seen[hit.Path] = true
					hits = append(hits, hit)
				}
			}
		}
		var sample []string
		for i, hit := range hits {
			if i == 5 {
				break
			}
			sample = append(sample, hit.Kind+" "+hit.Path)
		}
		fixes := make([]string, 0, len(names)+1)
		for _, name := range names {
			fixes = append(fixes, fmt.Sprintf("lmice handover find %s -d %s", name, device))
		}
		fixes = append(fixes, "then move each to the receiver (lmice handover pack) or delete it; an exception goes into the handover's keep list")
		it := attentionItem("handover", device, "found", "warn",
			fmt.Sprintf("%s: %d thing(s) of handover %s outside its paths", device, len(hits), strings.Join(names, ", ")),
			"data that left the fleet is still here: "+strings.Join(sample, ", "),
			strings.Join(fixes, "; "))
		it.Action = attentionButton("open", "handover", "", "Open Handover")
		items = append(items, it)
	}
	return items
}

// ---------------------------------------------------------------------------
// Group 9: CVE advisories
// ---------------------------------------------------------------------------

type attCVEReport struct {
	Advisories []attCVEAdvisory `json:"advisories"`
}

type attCVEAdvisory struct {
	ID       string          `json:"id"`
	Status   string          `json:"status"`
	Detail   string          `json:"detail"`
	URL      string          `json:"url"`
	Findings []attCVEFinding `json:"findings"`
}

type attCVEFinding struct {
	Device   string `json:"device"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
	Fix      string `json:"fix"`
}

func attentionCVE(config string, ids []string) ([]AttentionItem, []AttentionSource) {
	return attentionCVEWith(func(cfg string, cveIDs []string, withDeps bool) (attCVEReport, error) {
		args := []string{"cve"}
		if !withDeps {
			args = append(args, "--no-deps")
		}
		args = append(args, cveIDs...)
		if cfg != "" {
			args = append(args, "--config", cfg)
		}
		args = append(args, "--format", "json")
		var report attCVEReport
		err := attentionGoJSON(args, 120*time.Second, &report)
		return report, err
	}, config, ids)
}

func attentionCVEWith(check func(config string, ids []string, withDeps bool) (attCVEReport, error), config string, ids []string) ([]AttentionItem, []AttentionSource) {
	if len(ids) == 0 {
		return nil, nil
	}
	report, err := check(config, ids, false)
	if err != nil {
		return nil, attentionErrorSource("advisories", err)
	}
	var items []AttentionItem
	var details []string
	for _, adv := range report.Advisories {
		if adv.Status != "ok" {
			items = append(items, attentionItem("cve", adv.ID, "lookup", "info",
				fmt.Sprintf("%s: %s", adv.ID, adv.Detail),
				"", "lmice cve "+adv.ID))
			details = append(details, adv.ID+" not read")
			continue
		}
		for _, f := range adv.Findings {
			items = append(items, attentionItem("cve",
				fmt.Sprintf("%s:%s", adv.ID, f.Device),
				f.Code, f.Severity, f.Text, adv.URL, f.Fix))
		}
		details = append(details, fmt.Sprintf("%s: %s", adv.ID, adv.Detail))
	}
	return items, []AttentionSource{attentionSourceLine("advisories", "ok", strings.Join(details, "; "))}
}

// ---------------------------------------------------------------------------
// Group 10: organization policies & change log chain
// ---------------------------------------------------------------------------

func attentionOrgPolicy(config string) ([]AttentionItem, string) {
	const deniedAlert = 5
	args := []string{"org", "--format", "json"}
	if config != "" {
		args = []string{"org", "--config", config, "--format", "json"}
	}
	var report struct {
		Status  string `json:"status"`
		Detail  string `json:"detail"`
		Devices []struct {
			Name   string `json:"name"`
			Checks []struct {
				Policy  string `json:"policy"`
				State   string `json:"state"`
				Detail  string `json:"detail"`
				Fix     string `json:"fix"`
				Fixable bool   `json:"fixable"`
			} `json:"checks"`
		} `json:"devices"`
		Access struct {
			Unknown   []string `json:"unknown"`
			Denied24h uint64   `json:"denied_24h"`
		} `json:"access"`
	}
	if err := attentionGoJSON(args, 60*time.Second, &report); err != nil {
		return nil, "error: " + err.Error()
	}
	if report.Status == "none" {
		return nil, "none"
	}
	var items []AttentionItem
	for _, dev := range report.Devices {
		for _, ch := range dev.Checks {
			if ch.State != "fail" || ch.Policy == "tailnet-lock" {
				continue
			}
			it := attentionItem("org", dev.Name, ch.Policy, "warn",
				fmt.Sprintf("%s: %s policy not met", dev.Name, ch.Policy),
				ch.Detail, ch.Fix)
			if ch.Fixable {
				it.Action = attentionButton("org-fix", ch.Policy, dev.Name, "Fix "+ch.Policy)
			}
			items = append(items, it)
		}
	}
	for _, email := range report.Access.Unknown {
		items = append(items, attentionItem("org", "identity", "unknown-"+email, "warn",
			fmt.Sprintf("%s can sign in to lmice but is no person in org.toml", email),
			"an account nobody accounted for",
			"add it to that person's accounts in org.toml, or disable it in lmice identity"))
	}
	if report.Access.Denied24h >= deniedAlert {
		items = append(items, attentionItem("org", "identity", "denied", "warn",
			fmt.Sprintf("%d failed sign-ins to lmice in 24 hours", report.Access.Denied24h),
			"someone is guessing passwords, or a saved password is stale",
			"lmice org (Access) shows when and from where"))
	}
	return items, report.Detail
}

func attentionOrg(config string, orgOn bool) ([]AttentionItem, []AttentionSource) {
	var found []AttentionItem
	detail := "none"
	if orgOn {
		found, detail = attentionOrgPolicy(config)
	}
	args := []string{"changes", "--limit", "1", "--format", "json"}
	if config != "" {
		args = append(args, "--config", config)
	}
	var log struct {
		Devices []struct {
			Device string `json:"device"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"devices"`
	}
	if err := attentionGoJSON(args, 60*time.Second, &log); err == nil {
		for _, dev := range log.Devices {
			if dev.Status != "broken" {
				continue
			}
			found = append(found, attentionItem("changes", dev.Device, "chain-broken", "critical",
				fmt.Sprintf("%s: the change log was altered", dev.Device),
				dev.Detail,
				fmt.Sprintf("lmice changes --device %s; find out who edited the log (someone with access to %s)", dev.Device, dev.Device)))
		}
	}
	var sources []AttentionSource
	if detail != "none" {
		status := "ok"
		if strings.HasPrefix(detail, "error") {
			status = "error"
		}
		sources = append(sources, attentionSourceLine("organization policies", status, detail))
	}
	return found, sources
}

// ---------------------------------------------------------------------------
// Group 11: push guard & repository hygiene
// ---------------------------------------------------------------------------

type attGuardPushedFinding struct {
	Repository string  `json:"repository"`
	Remote     *string `json:"remote"`
	Commit     string  `json:"commit"`
	Place      string  `json:"place"`
	Found      string  `json:"found"`
}

type attGuardGuardedRepo struct {
	Path      string  `json:"path"`
	PushURL   *string `json:"push_url"`
	Allowed   bool    `json:"allowed"`
	HooksPath *string `json:"hooks_path"`
}

type attGuardReminder struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
	Fix  string `json:"fix"`
}

type attGuardRepoReminders struct {
	Repository string             `json:"repository"`
	Reminders  []attGuardReminder `json:"reminders"`
}

type attGuardScanReport struct {
	Device       string                  `json:"device"`
	Since        string                  `json:"since"`
	Repositories int                     `json:"repositories"`
	Commits      int                     `json:"commits"`
	Findings     []attGuardPushedFinding `json:"findings"`
	WrongRemotes []attGuardGuardedRepo   `json:"wrong_remotes"`
	Unhooked     []attGuardGuardedRepo   `json:"unhooked"`
	RulesFile    *string                 `json:"rules_file"`
	Reminders    []attGuardRepoReminders `json:"reminders"`
	Reused       int                     `json:"reused"`
}

type attGuardAttentionReport struct {
	HookInstalled bool `json:"hook_installed"`
	HookCurrent   bool `json:"hook_current"`
	SetUp         bool `json:"set_up"`
	Scans         []struct {
		Device   string              `json:"device"`
		Status   string              `json:"status"`
		Detail   string              `json:"detail"`
		Report   *attGuardScanReport `json:"report"`
		AskedAgo *uint64             `json:"asked_ago"`
	} `json:"scans"`
}

func attentionGuard(config string, askedEvery uint64) ([]AttentionItem, []AttentionSource) {
	here := platform.DeviceName("")
	args := []string{"probe", "guard-attention", "--every", strconv.FormatUint(askedEvery, 10)}
	if config != "" {
		args = append(args, "--config", config)
	}
	var probe attGuardAttentionReport
	if err := attentionGoJSON(args, 240*time.Second, &probe); err != nil {
		return nil, attentionErrorSource("guard", err)
	}
	var items []AttentionItem
	if (!probe.HookInstalled || !probe.HookCurrent) && probe.SetUp {
		title := "Pushes are not read before they leave: the guard's pre-push hook is missing"
		if probe.HookInstalled {
			title = "The guard's pre-push hook is an older one"
		}
		items = append(items, attentionItem("guard", here, "hook", "warn", title, "", "lmice guard install"))
	}
	var read, off, kept []string
	var asked []bridgeKeptDevice
	commits, repositories, reused := 0, 0, 0
	since := ""
	var failed *string
	for _, entry := range probe.Scans {
		device := entry.Device
		if bridgeDeviceStays(device, config) {
			kept = append(kept, device)
			continue
		}
		switch {
		case entry.Status == "ok" && entry.Report != nil:
			commits += entry.Report.Commits
			repositories += entry.Report.Repositories
			reused += entry.Report.Reused
			if entry.AskedAgo != nil {
				asked = append(asked, bridgeKeptDevice{Device: device, Age: *entry.AskedAgo})
			}
			since = entry.Report.Since
			items = append(items, attentionGuardDeviceItems(here, *entry.Report)...)
			read = append(read, device)
		case entry.Status == "off":
			off = append(off, device)
		case device == here:
			d := entry.Detail
			failed = &d
		}
	}
	if failed != nil {
		return items, []AttentionSource{attentionSourceLine("guard", "error", *failed)}
	}
	detail := fmt.Sprintf("%d commit(s) that reached a remote since %s read in %d repositories on %s",
		commits, since, repositories, strings.Join(read, ", "))
	if len(off) > 0 {
		detail += "; git management is off on " + strings.Join(off, ", ")
	}
	if len(kept) > 0 {
		detail += fmt.Sprintf("; not read on %s: its data stays there (data = \"local\")", strings.Join(kept, ", "))
	}
	if reused > 0 {
		detail += fmt.Sprintf("; %d checkout(s) on %s unchanged since their last read (each is read again every 6 h)", reused, here)
	}
	detail += attentionKeptAnswersNote(asked, askedEvery)
	return items, []AttentionSource{attentionSourceLine("guard", "ok", detail)}
}

func attentionGuardDeviceItems(here string, report attGuardScanReport) []AttentionItem {
	device := report.Device
	on := func(fix string) string {
		if device == here {
			return fix
		}
		return "on " + device + ": " + fix
	}
	repoName := func(path string) string {
		trimmed := strings.TrimRight(path, "/")
		if i := strings.LastIndex(trimmed, "/"); i >= 0 {
			return trimmed[i+1:]
		}
		return trimmed
	}
	var items []AttentionItem
	for _, repo := range report.Unhooked {
		hp := ""
		if repo.HooksPath != nil {
			hp = *repo.HooksPath
		}
		items = append(items, attentionItem("guard", device+":"+repo.Path, "unhooked", "warn",
			fmt.Sprintf("%s: git skips the push check in %s", device, repoName(repo.Path)),
			fmt.Sprintf("%s has a core.hooksPath of its own (%s)", repo.Path, hp),
			on(fmt.Sprintf("git -C %s config --unset core.hooksPath", repo.Path))))
	}
	forbidden := map[string][]string{}
	for _, repo := range report.WrongRemotes {
		url := "(no origin)"
		if repo.PushURL != nil {
			url = *repo.PushURL
		}
		forbidden[repo.Path] = append(forbidden[repo.Path], url)
	}
	paths := make([]string, 0, len(forbidden))
	for p := range forbidden {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		urls := forbidden[p]
		fix := on("lmice guard")
		if report.RulesFile != nil {
			fix = on(fmt.Sprintf("point that remote elsewhere (git -C %s remote -v) or change the rule in %s", p, *report.RulesFile))
		}
		items = append(items, attentionItem("guard", device+":"+p, "remote", "warn",
			fmt.Sprintf("%s: %s has a remote its rule does not allow", device, repoName(p)),
			fmt.Sprintf("%s -> %s: a push there is refused", p, strings.Join(urls, ", ")),
			fix))
	}
	if len(report.Findings) > 0 {
		type key struct{ source, commit, place string }
		seen := map[key]bool{}
		var examples []string
		for _, f := range report.Findings {
			source := f.Repository
			if f.Remote != nil && *f.Remote != "" {
				source = *f.Remote
			}
			k := key{source: source, commit: f.Commit, place: f.Place}
			if !seen[k] {
				seen[k] = true
				if len(examples) < 5 {
					examples = append(examples, fmt.Sprintf("%s %s %s", f.Repository, f.Commit, f.Place))
				}
			}
		}
		fix := fmt.Sprintf("lmice guard scan --since '%s' --device %s", report.Since, device)
		if device == here {
			fix = fmt.Sprintf("lmice guard scan --since '%s'", report.Since)
		}
		items = append(items, attentionItem("guard", device, "leaked", "critical",
			fmt.Sprintf("%s: possible personal data in pushed history (%d distinct locations, %d scan matches)",
				device, len(seen), len(report.Findings)),
			strings.Join(examples, "; "),
			fix))
	}
	var unknown *attGuardReminder
	for _, repo := range report.Reminders {
		var dishes []attGuardReminder
		for _, rem := range repo.Reminders {
			if rem.Kind == attentionGuardUnknownPRs {
				if unknown == nil {
					cp := rem
					unknown = &cp
				}
			} else {
				dishes = append(dishes, rem)
			}
		}
		if len(dishes) == 0 {
			continue
		}
		var fixes, texts []string
		for _, d := range dishes {
			if !slices.Contains(fixes, d.Fix) {
				fixes = append(fixes, d.Fix)
			}
			texts = append(texts, d.Text)
		}
		title := fmt.Sprintf("%s: %s: %s", device, repoName(repo.Repository), dishes[0].Text)
		if len(dishes) > 1 {
			title = fmt.Sprintf("%s: %s: %s and %d more", device, repoName(repo.Repository), dishes[0].Text, len(dishes)-1)
		}
		items = append(items, attentionItem("hygiene", device+":"+repo.Repository, "dishes", "warn",
			title, strings.Join(texts, "; "), on(strings.Join(fixes, "; "))))
	}
	if unknown != nil {
		items = append(items, attentionItem("hygiene", device, attentionGuardUnknownPRs, "warn",
			fmt.Sprintf("%s: open pull requests are unknown", device),
			unknown.Text, on(unknown.Fix)))
	}
	return items
}

// ---------------------------------------------------------------------------
// Group 12: data boundary marks
// ---------------------------------------------------------------------------

func defaultAttentionDataCarried(config, device string) (carried, reached bool) {
	m, this, err := bridgeFindMachine(config, device)
	if err != nil {
		return false, false
	}
	r := runOn(m, this, []string{"sh", "-s"}, shellBlock(attentionDataMarkCheckScript), 30*time.Second)
	if !r.Started || r.TimedOut || r.Err != nil {
		return false, false
	}
	out := r.Stdout + r.Stderr
	switch {
	case strings.Contains(out, "data-mark=yes"):
		return true, true
	case strings.Contains(out, "data-mark=no"):
		return false, true
	}
	return false, false
}

func attentionDataMarkMissing(device string) AttentionItem {
	return attentionItem("data", device, "mark-missing", "warn",
		fmt.Sprintf("%s keeps its data on it, but does not carry its own mark", device),
		fmt.Sprintf("The fleet file says data = \"local\" for %s, but its ~/.config/linuxmice/data.toml is missing: every other device refuses to move its data, its own runs (its timers, lmice typed there, agents there) do not.", device),
		"lmice fleet apply --device "+device)
}

func attentionData(config string) ([]AttentionItem, []AttentionSource) {
	loaded, err := loadFleetFile()
	if err != nil {
		return nil, nil
	}
	var marked []string
	for _, d := range loaded.File.Device {
		if d.Data == dataLocal && d.OS != "windows" {
			marked = append(marked, d.Name)
		}
	}
	if len(marked) == 0 {
		return nil, nil
	}
	type result struct{ carried, reached bool }
	answers := make([]result, len(marked))
	var wg sync.WaitGroup
	for i, dev := range marked {
		wg.Add(1)
		go func(i int, dev string) {
			defer wg.Done()
			c, r := attentionDataCarried(config, dev)
			answers[i] = result{carried: c, reached: r}
		}(i, dev)
	}
	wg.Wait()
	var items []AttentionItem
	var carry, unasked []string
	for i, dev := range marked {
		switch {
		case answers[i].reached && answers[i].carried:
			carry = append(carry, dev)
		case answers[i].reached:
			items = append(items, attentionDataMarkMissing(dev))
		default:
			unasked = append(unasked, dev)
		}
	}
	suffix := ""
	if len(unasked) > 0 {
		suffix = "; not reached: " + strings.Join(unasked, ", ")
	}
	return items, []AttentionSource{attentionSourceLine("data boundary", "ok",
		fmt.Sprintf("%d of %d device(s) whose data stays on them carry their own mark%s", len(carry), len(marked), suffix))}
}

// ---------------------------------------------------------------------------
// Group 13: servers, routes & deploys
// ---------------------------------------------------------------------------

func attentionServersGroup(settings attSettings) ([]AttentionItem, []AttentionSource) {
	total := len(settings.Server) + len(settings.Deploy)
	if total == 0 {
		return nil, nil
	}
	type part struct {
		items  []AttentionItem
		source AttentionSource
	}
	results := make([]part, total)
	var wg sync.WaitGroup
	for i, srv := range settings.Server {
		wg.Add(1)
		go func(i int, srv fleetfile.Server) {
			defer wg.Done()
			it, src := attentionServerItems(srv)
			results[i] = part{items: it, source: src}
		}(i, srv)
	}
	for i, dep := range settings.Deploy {
		wg.Add(1)
		go func(idx int, dep attDeploy) {
			defer wg.Done()
			it, src := attentionDeployItems(dep)
			results[idx] = part{items: it, source: src}
		}(len(settings.Server)+i, dep)
	}
	wg.Wait()
	var items []AttentionItem
	sources := make([]AttentionSource, 0, total)
	for _, r := range results {
		items = append(items, r.items...)
		sources = append(sources, r.source)
	}
	return items, sources
}

func defaultAttentionRouteProbe(s fleetfile.Server) (bool, error) {
	if s.SSH == "" || strings.HasPrefix(s.SSH, "-") {
		return false, fmt.Errorf("%q is not an SSH alias", s.SSH)
	}
	m := serverMachine(s)
	r := runOn(m, "", []string{"true"}, "", 20*time.Second)
	return r.Started && r.Code == 0 && !r.TimedOut, nil
}

func attentionRouteItems(server fleetfile.Server) ([]AttentionItem, AttentionSource) {
	reachable, err := attentionRouteProbe(server)
	if err != nil {
		return nil, attentionSourceLine("route "+server.Name, "error", err.Error())
	}
	if reachable {
		return nil, attentionSourceLine("route "+server.Name, "ok", "ssh "+server.SSH+" works")
	}
	return []AttentionItem{attentionItem("route", server.Name, "down", "warn",
			fmt.Sprintf("the spare route %s is down", server.Name),
			"The everyday route may still work; this is the one for when it doesn't.",
			fmt.Sprintf("ssh %s (check its tunnel: sudo wg show)", server.SSH))},
		attentionSourceLine("route "+server.Name, "ok", "unreachable")
}

func attentionServerItems(server fleetfile.Server) ([]AttentionItem, AttentionSource) {
	if server.Route {
		return attentionRouteItems(server)
	}
	return attentionServerItemsProbed(server, attentionServerProbe, attentionServerRetryWait)
}

func attentionServerItemsProbed(server fleetfile.Server, probe func(fleetfile.Server) ServerState, retryWait time.Duration) ([]AttentionItem, AttentionSource) {
	target := fleetfile.Server{
		Name:      server.Name,
		SSH:       server.SSH,
		Installed: server.Installed,
	}
	state := probe(target)
	secondTry := ""
	if state.Status != "ok" {
		if retryWait > 0 {
			time.Sleep(retryWait)
		}
		first := state.Detail
		state = probe(target)
		if state.Status == "ok" {
			secondTry = fmt.Sprintf(" (answered at the second try; the first: %s)", first)
		}
	}
	name := server.Name
	if state.Status != "ok" {
		return []AttentionItem{attentionItem("server", name, "unreachable", "critical",
				name+" is unreachable",
				state.Detail,
				fmt.Sprintf("ssh %s (check Tailscale; the provider's console always works)", server.SSH))},
			attentionSourceLine("server "+name, "error", state.Detail)
	}
	var items []AttentionItem
	if state.RebootRequired {
		it := attentionItem("server", name, "reboot", "warn",
			name+" needs a reboot",
			"A new kernel or library waits for a restart (about a minute of downtime).",
			"lmice servers reboot -d "+name)
		it.Action = attentionButton("server-reboot", name, "", "Reboot now")
		items = append(items, it)
	}
	if state.SecurityUpdates > 0 {
		it := attentionItem("server", name, "security-updates", "warn",
			fmt.Sprintf("%s: %d security update(s) pending", name, state.SecurityUpdates),
			"", "lmice servers update -d "+name)
		it.Action = attentionButton("server-update", name, "", "Install updates")
		items = append(items, it)
	} else if state.Updates > 0 {
		it := attentionItem("server", name, "updates", "info",
			fmt.Sprintf("%s: %d update(s) pending", name, state.Updates),
			"None are security updates.",
			fmt.Sprintf("lmice servers update -d %s (in a quiet moment)", name))
		it.Action = attentionButton("server-update", name, "", "Install updates")
		items = append(items, it)
	}
	if len(state.FailedUnits) > 0 {
		items = append(items, attentionItem("server", name, "units-failed", "warn",
			name+": failed services",
			strings.Join(state.FailedUnits, " "),
			fmt.Sprintf("lmice services logs %s --device %s", state.FailedUnits[0], name)))
	}
	if state.DiskPercent >= 85 {
		sev := "warn"
		if state.DiskPercent >= 95 {
			sev = "critical"
		}
		items = append(items, attentionItem("server", name, "disk", sev,
			fmt.Sprintf("%s: disk %d%% full", name, state.DiskPercent),
			"", fmt.Sprintf("ssh %s df -h; sudo docker builder prune", server.SSH)))
	}
	for _, copyPath := range state.Outdated {
		fix := ""
		for _, in := range server.Installed {
			if in.Copy == copyPath {
				if in.Fix != "" {
					fix = in.Fix
				} else {
					fix = fmt.Sprintf("reinstall %s from %s", copyPath, in.Source)
				}
				break
			}
		}
		items = append(items, attentionItem("server", name, "installed-outdated", "warn",
			fmt.Sprintf("%s: %s is older than its repository copy", name, copyPath),
			"The server keeps running the old version until it is reinstalled; deploys don't do that.",
			fmt.Sprintf("ssh %s \"%s\"", server.SSH, fix)))
	}
	if len(state.Uncheckable) > 0 {
		items = append(items, attentionItem("server", name, "installed-uncheckable", "info",
			name+": installed copies that can't be compared",
			strings.Join(state.Uncheckable, " "),
			fmt.Sprintf("check the [[server.installed]] paths in ~/.config/linuxmice/attention.toml and that sudo works on %s", server.SSH)))
	}
	for _, c := range []struct {
		code, label string
		list        []string
	}{
		{"unhealthy", "unhealthy containers", state.Unhealthy},
		{"restarting", "containers restarting", state.Restarting},
	} {
		if len(c.list) > 0 {
			items = append(items, attentionItem("server", name, c.code, "critical",
				fmt.Sprintf("%s: %s", name, c.label),
				strings.Join(c.list, " "),
				fmt.Sprintf("ssh %s sudo docker ps; sudo docker logs NAME", server.SSH)))
		}
	}
	return items, attentionSourceLine("server "+name, "ok", state.Detail+secondTry)
}

func attentionDeployNeedsAsking(answer *attDeployAnswer, head string, now int64) bool {
	if answer == nil || head == "" {
		return true
	}
	return answer.Head != head || answer.Status != "completed" || (now-answer.AskedAt) >= attentionDeployReask
}

func attentionDeployHead(deploy attDeploy) string {
	name := deploy.Repo
	if i := strings.LastIndex(deploy.Repo, "/"); i >= 0 {
		name = deploy.Repo[i+1:]
	}
	rel := deploy.Checkout
	if rel == "" {
		rel = checkoutsSetting() + "/" + name
	}
	path := rel
	if rest, ok := strings.CutPrefix(rel, "~/"); ok {
		path = attentionHome(rest)
	}
	for _, ref := range []string{"refs/remotes/origin/HEAD", "refs/remotes/origin/main"} {
		out, err := exec.Command("git", "-C", path, "rev-parse", "--verify", "--quiet", ref).Output()
		if err != nil {
			continue
		}
		head := strings.TrimSpace(string(out))
		if len(head) == 40 {
			return head
		}
	}
	return ""
}

func attentionDeployAnswerPath(deploy attDeploy) string {
	raw := deploy.Repo + "-" + deploy.Workflow
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return attentionHome(fmt.Sprintf(".local/state/linuxmice/attention-deploy-%s.json", b.String()))
}

func attentionDeployGH(deploy attDeploy) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "run", "list",
		"-R", deploy.Repo, "--workflow", deploy.Workflow,
		"-L", "1", "--json", "conclusion,status,displayTitle,url,createdAt,headSha")
	out, stderr := &limitedBuffer{limit: 256 << 10}, &limitedBuffer{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return out.buf.Bytes(), nil
}

func attentionDeployFailedItem(deploy attDeploy, answer attDeployAnswer) *AttentionItem {
	finished := answer.Status == "completed" || answer.Status == "waiting for the run of the newest push"
	if !finished || answer.Conclusion == "" ||
		answer.Conclusion == "success" || answer.Conclusion == "skipped" || answer.Conclusion == "cancelled" {
		return nil
	}
	it := attentionItem("deploy", deploy.Repo, "failed", "warn",
		fmt.Sprintf("the last %s run of %s failed", deploy.Workflow, deploy.Repo),
		fmt.Sprintf("%s (%s)", answer.Title, answer.URL),
		fmt.Sprintf("gh run view -R %s --log-failed; then gh run rerun", deploy.Repo))
	return &it
}

func attentionDeployItems(deploy attDeploy) ([]AttentionItem, AttentionSource) {
	savedPath := attentionDeployAnswerPath(deploy)
	var saved *attDeployAnswer
	if raw, err := os.ReadFile(savedPath); err == nil {
		var a attDeployAnswer
		if json.Unmarshal(raw, &a) == nil {
			saved = &a
		}
	}
	head := attentionDeployHeadFn(deploy)
	src := func(status, detail string) AttentionSource {
		return attentionSourceLine("deploy "+deploy.Repo, status, detail)
	}
	now := attentionNow()
	if !attentionDeployNeedsAsking(saved, head, now) {
		var answer attDeployAnswer
		if saved != nil {
			answer = *saved
		}
		var items []AttentionItem
		if it := attentionDeployFailedItem(deploy, answer); it != nil {
			items = append(items, *it)
		}
		return items, src("ok", fmt.Sprintf("last: %s %s (no push since GitHub was last asked)", answer.Conclusion, answer.Title))
	}
	raw, err := attentionDeployGHFn(deploy)
	if err != nil {
		return nil, src("error", err.Error())
	}
	var runs []struct {
		HeadSha      string `json:"headSha"`
		Status       string `json:"status"`
		Conclusion   string `json:"conclusion"`
		DisplayTitle string `json:"displayTitle"`
		URL          string `json:"url"`
	}
	if err := json.Unmarshal(raw, &runs); err != nil {
		return nil, src("error", "could not read gh run list JSON: "+err.Error())
	}
	if len(runs) == 0 {
		return nil, src("ok", "no runs yet")
	}
	run := runs[0]
	answer := attDeployAnswer{
		Head:       run.HeadSha,
		Status:     run.Status,
		Conclusion: run.Conclusion,
		Title:      run.DisplayTitle,
		URL:        run.URL,
		AskedAt:    now,
	}
	if head != "" && head != answer.Head {
		answer.Status = "waiting for the run of the newest push"
	}
	if data, err := json.Marshal(answer); err == nil && os.MkdirAll(filepath.Dir(savedPath), 0o755) == nil {
		_ = os.WriteFile(savedPath, data, 0o644)
	}
	var items []AttentionItem
	if it := attentionDeployFailedItem(deploy, answer); it != nil {
		items = append(items, *it)
	}
	return items, src("ok", fmt.Sprintf("last: %s %s", answer.Conclusion, answer.Title))
}

// ---------------------------------------------------------------------------
// Group 14: backups (tests, HTTPS, fleet capture, backup readability,
// GitHub mirror, backup pulls & USB copy)
// ---------------------------------------------------------------------------

func attentionBackupsGroup(mods attentionModules, away map[string]string) ([]AttentionItem, []AttentionSource) {
	var items []AttentionItem
	var sources []AttentionSource
	add := func(i []AttentionItem, s []AttentionSource) {
		items = append(items, i...)
		sources = append(sources, s...)
	}
	if mods.on("tests") {
		add(attentionTests())
	}
	if mods.on("https") {
		add(attentionHTTPS())
	}
	add(attentionFleetCapture())
	if !mods.on("backups") {
		return items, sources
	}
	add(attentionBackupVerify(away))
	add(attentionGithubMirror())
	add(attentionBackups())
	return items, sources
}

func attentionTestsConfigured() bool {
	raw, err := os.ReadFile(attentionHome(".config/linuxmice/tests.toml"))
	if err != nil {
		return false
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return false
	}
	entries, ok := doc["test"].([]any)
	return ok && len(entries) > 0
}

func attentionTests() ([]AttentionItem, []AttentionSource) {
	if !attentionTestsConfigured() {
		return nil, nil
	}
	raw, err := os.ReadFile(attentionHome(".local/state/linuxmice/tests.json"))
	if err != nil {
		return []AttentionItem{attentionItem("tests", "run", "never", "info",
			"the repositories' tests have not run here yet", "",
			"lmice tests run; lmice tests schedule on")}, nil
	}
	var report struct {
		RanAt   int64 `json:"ran_at"`
		Results []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			Commit string `json:"commit"`
			Tail   string `json:"tail"`
		} `json:"results"`
	}
	if json.Unmarshal(raw, &report) != nil {
		return []AttentionItem{attentionItem("tests", "run", "never", "info",
			"the repositories' tests have not run here yet", "",
			"lmice tests run; lmice tests schedule on")}, nil
	}
	var items []AttentionItem
	for _, res := range report.Results {
		if res.State != "failed" {
			continue
		}
		atCommit := ""
		if res.Commit != "" {
			atCommit = " at " + res.Commit
		}
		lines := splitLinesRust(res.Tail)
		if len(lines) > 6 {
			lines = lines[len(lines)-6:]
		}
		items = append(items, attentionItem("tests", res.Name, "failed", "warn",
			fmt.Sprintf("%s tests fail%s", res.Name, atCommit),
			strings.Join(lines, "\n"),
			"lmice tests (the output); fix, then lmice tests run"))
	}
	for _, res := range report.Results {
		if res.State != "notice" {
			continue
		}
		lines := splitLinesRust(res.Tail)
		if len(lines) > 0 {
			lines = lines[1:]
		}
		if len(lines) > 4 {
			lines = lines[:4]
		}
		items = append(items, attentionItem("tests", res.Name, "notice", "info",
			fmt.Sprintf("%s: something to read (not a failure)", res.Name),
			strings.Join(lines, "\n"),
			"lmice tests (the output)"))
	}
	age := max(attentionNow()-report.RanAt, 0)
	if age > attentionTestsStaleSeconds {
		items = append(items, attentionItem("tests", "run", "stale", "info",
			fmt.Sprintf("tests last ran %d days ago", age/86400),
			"", "lmice tests schedule on"))
	}
	summary := make([]string, 0, len(report.Results))
	for _, res := range report.Results {
		summary = append(summary, res.Name+" "+res.State)
	}
	return items, []AttentionSource{attentionSourceLine("tests", "ok",
		fmt.Sprintf("%s (%d h ago)", strings.Join(summary, ", "), age/3600))}
}

// splitLinesRust splits text into lines like Rust's str::lines() (drops a
// trailing newline and strips \r).
func splitLinesRust(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func attentionServedCertificateItem(path string) *AttentionItem {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	check := func(extra ...string) (bool, bool) {
		args := append([]string{"x509", "-noout", "-in", path}, extra...)
		cmd := exec.Command("openssl", args...)
		err := cmd.Run()
		if err == nil {
			return true, true
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return false, true
		}
		return false, false
	}
	if ok, ran := check(); !ran || !ok {
		return nil
	}
	endsWithin := func(days int64) bool {
		ok, ran := check("-checkend", strconv.FormatInt(days*86400, 10))
		return ran && !ok
	}
	if !endsWithin(14) {
		return nil
	}
	sev, within := "warn", 14
	if endsWithin(3) {
		sev, within = "critical", 3
	}
	it := attentionItem("https", platform.DeviceName(""), "certificate", sev,
		fmt.Sprintf("the HTTPS certificate %s ends within %d days", path, within),
		"It is served by another account's lmice https on this machine, which renews it under 30 days left with root; on a company head after its head-sudo step that is the owner's root step.",
		"the server's admin, in their own terminal there: sudo -v, then lmice https apply -y (never sudo lmice)")
	return &it
}

func attentionHTTPS() ([]AttentionItem, []AttentionSource) {
	if !attentionHomeFile(".config/linuxmice/https.toml") {
		if it := attentionServedCertCheck(attentionServedCertificate); it != nil {
			return []AttentionItem{*it}, nil
		}
		return nil, nil
	}
	var report struct {
		Device        string `json:"device"`
		Host          string `json:"host"`
		CertDaysLeft  *int64 `json:"cert_days_left"`
		Source        string `json:"source"`
		Renewal       string `json:"renewal"`
		RenewalResult string `json:"renewal_result"`
		Detail        string `json:"detail"`
		Sites         []struct {
			Name   string `json:"name"`
			URL    string `json:"url"`
			To     string `json:"to"`
			State  string `json:"state"`
			Detail string `json:"detail"`
		} `json:"sites"`
	}
	if err := attentionGoJSON([]string{"https", "--format", "json"}, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("https", err)
	}
	var items []AttentionItem
	if report.CertDaysLeft != nil && *report.CertDaysLeft < 14 {
		days := *report.CertDaysLeft
		sev := "warn"
		if days < 3 {
			sev = "critical"
		}
		detail := "It renews itself under 30 days left; renewal has not happened."
		fix := "lmice https apply --device " + report.Device
		if report.Source == "letsencrypt" {
			renewal := report.Renewal
			if renewal == "" {
				renewal = "unknown"
			}
			result := report.RenewalResult
			if result == "" {
				result = "unknown"
			}
			detail = fmt.Sprintf("Debian's certbot.timer renews it from Let's Encrypt under 30 days left; renewal has not happened (the timer: %s, certbot's last run: %s).", renewal, result)
			fix = fmt.Sprintf("journalctl -u certbot.service on %s; then sudo certbot renew there", report.Device)
		}
		items = append(items, attentionItem("https", report.Host, "certificate", sev,
			fmt.Sprintf("the HTTPS certificate of %s ends in %d day(s)", report.Host, days),
			detail, fix))
	}
	for _, site := range report.Sites {
		if site.State == "ok" {
			continue
		}
		items = append(items, attentionItem("https", site.Name, "down", "warn",
			site.URL+" does not answer over HTTPS",
			fmt.Sprintf("%s (%s)", site.Detail, site.To),
			fmt.Sprintf("lmice https --device %s; lmice https apply", report.Device)))
	}
	return items, []AttentionSource{attentionSourceLine("https", "ok", report.Detail)}
}

func attentionFleetCapture() ([]AttentionItem, []AttentionSource) {
	if _, err := os.Stat(fleetfile.Dir()); err != nil {
		return nil, nil
	}
	raw, err := os.ReadFile(attentionHome(".local/state/linuxmice/fleet-capture.json"))
	if err != nil {
		return []AttentionItem{attentionItem("fleet", "fleet-file", "never", "warn",
			"the fleet file has never been captured here",
			"Without it a rebuild uses older settings.",
			"lmice fleet capture --commit; lmice fleet schedule on")}, nil
	}
	var state struct {
		At     int64  `json:"at"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(raw, &state) != nil {
		return []AttentionItem{attentionItem("fleet", "fleet-file", "never", "warn",
			"the fleet file has never been captured here",
			"Without it a rebuild uses older settings.",
			"lmice fleet capture --commit; lmice fleet schedule on")}, nil
	}
	var items []AttentionItem
	age := max(attentionNow()-state.At, 0)
	if state.Status == "failed" || age > 3*86400 {
		title := fmt.Sprintf("the fleet file was last captured %d days ago", age/86400)
		if state.Status == "failed" {
			title = "the fleet file's nightly capture failed"
		}
		items = append(items, attentionItem("fleet", "fleet-file", "stale", "warn",
			title, state.Detail, "lmice fleet capture --commit"))
	}
	if state.Status == "incomplete" {
		items = append(items, attentionItem("fleet", "fleet-file", "incomplete", "warn",
			"the fleet file's last capture left parts out",
			state.Detail, "lmice fleet capture --commit"))
	}
	status := state.Status
	if status == "partial" || status == "incomplete" {
		status = "ok"
	}
	return items, []AttentionSource{attentionSourceLine("fleet", status, state.Detail)}
}

func attentionVerifyStaleItem(age int64, device string, away map[string]string, fix string) AttentionItem {
	off := attentionOffNote(away, device)
	sev, detail := "warn", ""
	if off != "" {
		sev = "info"
		detail = fmt.Sprintf("%s, the device that holds the backup key; it proves them again after its next daily pull once it is on", off)
	}
	return attentionItem("backups", "verify", "stale", sev,
		fmt.Sprintf("backups last proven readable %d days ago", age/86400),
		detail, fix)
}

func attentionBackupVerify(away map[string]string) ([]AttentionItem, []AttentionSource) {
	const fix = "lmice backups verify (on the device that holds the backup key)"
	raw, err := os.ReadFile(attentionHome(verifyState))
	var report VerifyReport
	if err != nil || json.Unmarshal(raw, &report) != nil {
		setUp := fleetSettings()["backups"] != "" || attentionHomeFile(".config/linuxmice/backups.toml")
		if !setUp {
			return nil, nil
		}
		return []AttentionItem{attentionItem("backups", "verify", "never", "info",
			"encrypted backups were never proven readable", "", fix)}, nil
	}
	var items []AttentionItem
	for _, b := range report.Backups {
		if b.State == "readable" {
			continue
		}
		sev := "warn"
		title := fmt.Sprintf("backup %s could not be checked", b.Name)
		if b.State == "unreadable" {
			sev = "critical"
			title = fmt.Sprintf("backup %s can't be read with the backup key", b.Name)
		}
		items = append(items, attentionItem("backups", b.Name, "unreadable", sev,
			title,
			fmt.Sprintf("%s on %s: %s", b.File, b.Device, b.Detail),
			"lmice backups verify on the device that holds the backup key"))
	}
	age := max(attentionNow()-report.VerifiedAt, 0)
	if age > attentionBackupVerifyStaleSeconds {
		items = append(items, attentionVerifyStaleItem(age, report.Device, away, fix))
	}
	return items, []AttentionSource{attentionSourceLine("backup readability", "ok",
		fmt.Sprintf("%s (%d h ago, on %s)", report.Detail, age/3600, report.Device))}
}

func attentionGithubMirror() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Device    string `json:"device"`
		Status    string `json:"status"`
		Detail    string `json:"detail"`
		Scheduled bool   `json:"scheduled"`
		Repos     []struct {
			Name    string `json:"name"`
			Fetched string `json:"fetched"`
			Pushed  string `json:"pushed"`
			Detail  string `json:"detail"`
		} `json:"repos"`
	}
	if err := attentionGoJSON([]string{"github", "--format", "json"}, 60*time.Second, &report); err != nil {
		return nil, nil
	}
	if report.Status == "unset" {
		return nil, nil
	}
	var items []AttentionItem
	if report.Status != "ok" {
		sev := "warn"
		if report.Status == "never" {
			sev = "info"
		}
		var failed []string
		for _, r := range report.Repos {
			if r.Fetched == "failed" || r.Pushed == "failed" || r.Pushed == "held" {
				failed = append(failed, fmt.Sprintf("%s: %s", r.Name, r.Detail))
				if len(failed) == 5 {
					break
				}
			}
		}
		it := attentionItem("github", report.Device, report.Status, sev,
			"GitHub copies: "+report.Detail,
			strings.Join(failed, "; "),
			"lmice github mirror")
		it.Action = attentionButton("github-mirror", "", "", "Copy now")
		items = append(items, it)
	}
	if !report.Scheduled {
		items = append(items, attentionItem("github", report.Device, "unscheduled", "warn",
			"GitHub copies are not scheduled", "", "lmice github schedule on"))
	}
	status := "ok"
	if report.Status == "error" {
		status = "error"
	}
	return items, []AttentionSource{attentionSourceLine("github", status, report.Detail)}
}

func attentionUSBItems(raw json.RawMessage) ([]AttentionItem, []AttentionSource) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var usb struct {
		Detail    string          `json:"detail"`
		Reminders json.RawMessage `json:"reminders"`
	}
	if json.Unmarshal(trimmed, &usb) != nil {
		return nil, nil
	}
	items := attentionRemindersItems("usb backup", usb.Reminders)
	return items, []AttentionSource{attentionSourceLine("usb backup", "ok", usb.Detail)}
}

func attentionBackups() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Device    string          `json:"device"`
		Status    string          `json:"status"`
		Detail    string          `json:"detail"`
		Scheduled bool            `json:"scheduled"`
		USB       json.RawMessage `json:"usb"`
		Pulls     []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			Detail string `json:"detail"`
		} `json:"pulls"`
	}
	if err := attentionGoJSON([]string{"backups", "--format", "json"}, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("backups", err)
	}
	if report.Status != "ok" {
		return nil, []AttentionSource{attentionSourceLine("backups", report.Status, report.Detail)}
	}
	items, sources := attentionUSBItems(report.USB)
	for _, pull := range report.Pulls {
		var sev, title string
		switch pull.State {
		case "stale":
			sev, title = "warn", fmt.Sprintf("backup %s is stale", pull.Name)
		case "empty":
			sev, title = "warn", fmt.Sprintf("backup %s has no copies", pull.Name)
		case "failed":
			sev, title = "critical", fmt.Sprintf("backup %s failed", pull.Name)
		default:
			continue
		}
		it := attentionItem("backups", pull.Name, pull.State, sev, title, pull.Detail, "lmice backups pull "+pull.Name)
		it.Action = attentionButton("backups-pull", "", "", "Pull now")
		items = append(items, it)
	}
	if len(report.Pulls) > 0 && !report.Scheduled {
		items = append(items, attentionItem("backups", report.Device, "unscheduled", "warn",
			"backup pulls are not scheduled", "", "lmice backups schedule on"))
	}
	sources = append(sources, attentionSourceLine("backups", "ok", report.Detail))
	return items, sources
}
