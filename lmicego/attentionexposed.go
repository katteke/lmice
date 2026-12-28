// Attention on a Windows PC, two sources of its own:
//
//   - exposed: lmice ports' listeners that Windows Firewall lets in from
//     the network (portswindows.go), but those let in by design
//     (windowsExpectedListeners). Judged against the networks connected
//     now: critical when one is let in on Public and a network connected
//     now is Public (a cafe's Wi-Fi, a hotel's), warn when another
//     connected network's profile lets it in, info when none does (it
//     would open on such a network) or when every rule that lets it in is
//     limited to the fleet's own networks. A network of the fleet's own
//     (the tailnet, the fleet's WireGuard: every address of its interface
//     in [fleet] networks) counts as none: only the fleet's machines reach
//     it. A preview server an agent started on every address
//     was once reachable from the LAN, the tailnet and a WireGuard network
//     for 11 hours, found by hand; this raises it on the next run.
//     A tunnel of lmice's (lmice0) that lmice's block rule does not cover
//     is raised too, warn (serverjoinfirewall.go).
//   - agents: what lmice processes --agents raises (agentprocs.go): a
//     process a coding agent's shell started that has run more than 12
//     hours, or more than 4 once its agent no longer runs; one that spins
//     a core; and a runaway, a shell tool or interpreter whose parent is
//     gone that has spent over half its age on a core (runawayOf).
//
// Both name the process, its id, its command line (secrets hidden), its
// start and the command that stops it.
package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// windowsAttentionSources are the sources above, in attentionSources on a
// Windows PC.
func windowsAttentionSources() []attentionSource {
	return []attentionSource{
		{"exposed", []string{"ports"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r PortsReport
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			return exposedItems(r, time.Now())
		}},
		{"agents", []string{"processes", "--agents"}, func(raw []byte) ([]AttentionItem, string, error) {
			var r AgentProcessesReport
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, "", err
			}
			return agentItems(r, time.Now()), r.Detail, nil
		}},
	}
}

// exposedItems: one item per process and port let in (its IPv4 and IPv6
// listeners together).
func exposedItems(r PortsReport, now time.Time) ([]AttentionItem, string, error) {
	type key struct {
		pid   uint32
		port  uint16
		proto string
	}
	if !strings.HasPrefix(r.Firewall, "Windows Firewall") {
		return nil, "not a Windows PC's firewall: nothing judged", nil
	}
	// An unreadable fleet file leaves the tailnet, as fleetNetworks' own
	// default.
	nets, err := fleetNetworksHere()
	if err != nil {
		nets = []netip.Prefix{tailnetPrefix}
	}
	var items []AttentionItem
	seen := map[key]bool{}
	expected := 0
	for _, p := range r.Ports {
		if len(p.LetIn) == 0 {
			continue
		}
		if p.Expected != "" {
			expected++
			continue
		}
		k := key{p.PID, p.Port, p.Proto}
		if seen[k] {
			continue
		}
		seen[k] = true
		items = append(items, exposedItem(r, p, nets, now))
	}
	for _, b := range r.TunnelBlocks {
		if b.Present && !b.Blocked {
			items = append(items, attentionItem("exposed", r.Device, "tunnel-in:"+b.Interface, "warn", fmt.Sprintf("%s: lmice's tunnel %s lets connections from its network in", r.Device, b.Interface), b.Why, "lmice server join --psk USER@HOST -y sets the rule again as it gives the tunnel a new preshared key; or in an administrator's PowerShell: "+serverJoinBlockByHand(b.Interface)+" (a block outranks every allow rule: where the fleet reaches this PC's SSH over the tunnel, reach it another way first, the tailnet, or the block cuts it)"))
		}
	}
	return items, fmt.Sprintf("%d listener(s) the firewall lets in from the network, %d of them by design", len(items)+expected, expected), nil
}

func exposedItem(r PortsReport, p Port, nets []netip.Prefix, now time.Time) AttentionItem {
	program := strings.TrimSuffix(p.Process, ".exe")
	if p.Owner != nil && p.Owner.Name != "" {
		program = strings.TrimSuffix(p.Owner.Name, ".exe")
	}
	where := "every address"
	if host := strings.Trim(p.Address, "[]"); host != "0.0.0.0" && host != "::" {
		where = p.Address
	}
	open, own := letInNow(p, r.Networks, nets)
	title := fmt.Sprintf("%s: %s listens on %s at %d/%s and the firewall lets it in on %s", r.Device, program, where, p.Port, p.Proto, strings.Join(p.LetIn, ", "))
	severity := "warn"
	switch {
	case fleetOnly(p.LetInLimits, nets):
		severity = "info"
		title = fmt.Sprintf("%s: %s listens on %s at %d/%s and the firewall lets it in from the fleet's own networks only", r.Device, program, where, p.Port, p.Proto)
	case len(open) == 0:
		severity = "info"
		none := "none is connected now"
		if len(own) > 0 {
			none = "none is connected now but the fleet's own (" + networkNames(own) + ")"
		}
		title = fmt.Sprintf("%s: %s listens on %s at %d/%s and the firewall would let it in on a %s network; %s", r.Device, program, where, p.Port, p.Proto, profilesOr(p.LetIn), none)
	case slices.ContainsFunc(open, func(n WindowsNetwork) bool { return n.Profile == "Public" }):
		severity = "critical"
	}
	var detail []string
	if p.Owner != nil {
		detail = append(detail, ownerText(*p.Owner, now))
	} else {
		detail = append(detail, fmt.Sprintf("process %d", p.PID))
	}
	detail = append(detail, "let in by: "+strings.Join(p.LetInBy, "; "))
	if len(r.Networks) > 0 {
		var connected []string
		for _, n := range r.Networks {
			text := n.Interface + " " + n.Profile
			if n.fleetOwn(nets) {
				text += " (the fleet's own)"
			}
			connected = append(connected, text)
		}
		detail = append(detail, "connected now: "+strings.Join(connected, ", "))
	}
	fix := fmt.Sprintf("Stop-Process -Id %d stops it", p.PID)
	if it := interpreterOf(program); it != "" {
		fix += "; to serve on this PC alone, bind it to 127.0.0.1: " + strings.ReplaceAll(interpreters[it], "PORT", fmt.Sprint(p.Port)) + "; lmice harden names an interpreter's firewall rule for Public networks"
	} else {
		fix += "; if it should listen, set it to 127.0.0.1 (this PC alone) or keep the rule to Private networks: lmice ports shows the rules"
	}
	return attentionItem("exposed", r.Device, fmt.Sprintf("let-in:%s:%d/%s", strings.ToLower(program), p.Port, p.Proto), severity, title, strings.Join(detail, "; "), fix)
}

// profilesOr names profiles as one of them: "Domain or Private",
// "Domain, Private or Public".
func profilesOr(profiles []string) string {
	if len(profiles) < 2 {
		return strings.Join(profiles, "")
	}
	return strings.Join(profiles[:len(profiles)-1], ", ") + " or " + profiles[len(profiles)-1]
}

// networkNames names networks with their profiles: "Tailscale Private".
func networkNames(networks []WindowsNetwork) string {
	var names []string
	for _, n := range networks {
		names = append(names, n.Interface+" "+n.Profile)
	}
	return strings.Join(names, ", ")
}

// agentItems: one warn item for each process lmice processes --agents
// raised, its ID the process and its start (a new one with the same id is
// another item).
func agentItems(r AgentProcessesReport, now time.Time) []AttentionItem {
	var items []AttentionItem
	for _, p := range r.Processes {
		if !p.Raised && p.Busy == "" && p.Runaway == "" {
			continue
		}
		started := time.Unix(p.Started, 0)
		detail := []string{"started " + started.Local().Format("2006-01-02 15:04") + " (" + roundAge(now.Sub(started)) + " ago)"}
		if len(p.Chain) > 0 {
			detail = append(detail, "under "+strings.Join(p.Chain, " < "))
		}
		if p.CommandLine != "" {
			detail = append(detail, "command line: "+p.CommandLine)
		}
		// One the person chose to keep is info, saying who kept it and
		// why; it is still listed, so a kept process is never out of sight.
		switch {
		case p.Raised && p.Kept != nil:
			title := fmt.Sprintf("%s: %s (process %d), started by %s's shell, %s; %s", r.Device, p.Name, p.PID, p.Agent, agentKeptText(*p.Kept), p.Overdue)
			items = append(items, attentionItem("agents", r.Device, fmt.Sprintf("kept:%d:%d", p.PID, p.Started), "info", title, strings.Join(detail, "; "), fmt.Sprintf("lmice processes --keep-off %d -y warns of it again; %s", p.PID, agentStopFix(p.PID))))
		case p.Raised:
			title := fmt.Sprintf("%s: %s (process %d), started by %s's shell, still runs: %s", r.Device, p.Name, p.PID, p.Agent, p.Overdue)
			items = append(items, attentionItem("agents", r.Device, fmt.Sprintf("left-running:%d:%d", p.PID, p.Started), "warn", title, strings.Join(detail, "; "), agentStopFix(p.PID)+fmt.Sprintf("; or keep it running: lmice processes --keep %d -y", p.PID)))
		}
		// A process that spins a core is an item of its own, whatever its
		// age and whatever else is raised for its tree.
		if p.Busy != "" {
			title := fmt.Sprintf("%s: %s (process %d), started by %s's shell, %s", r.Device, p.Name, p.PID, p.Agent, p.Busy)
			items = append(items, attentionItem("agents", r.Device, fmt.Sprintf("busy:%d:%d", p.PID, p.Started), "warn", title, strings.Join(detail, "; "), agentStopFix(p.PID)))
		}
		// A runaway whose parent is gone, an agent's or not; one already
		// raised as busy is not raised twice.
		if p.Runaway != "" && p.Busy == "" {
			title := fmt.Sprintf("%s: %s (process %d) is a runaway: %s", r.Device, p.Name, p.PID, p.Runaway)
			if p.CommandLine != "" {
				title += ": " + commandStart(p.CommandLine, 60)
			}
			items = append(items, attentionItem("agents", r.Device, fmt.Sprintf("runaway:%d:%d", p.PID, p.Started), "warn", title, strings.Join(detail, "; "), agentStopFix(p.PID)))
		}
	}
	return items
}

// commandStart is the first n characters of a command line, at a word's
// end, with ... when it is cut.
func commandStart(line string, n int) string {
	if len(line) <= n {
		return line
	}
	// Not inside a character of several bytes.
	for n > 0 && !utf8.RuneStart(line[n]) {
		n--
	}
	cut := line[:n]
	if i := strings.LastIndex(cut, " "); i > 0 {
		cut = cut[:i]
	}
	return cut + " ..."
}
