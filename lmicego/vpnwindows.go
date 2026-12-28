// lmice vpn on a Windows PC (vpn.go): the VPN provider's own app holds the
// VPN, and its split tunneling, kill switch and LAN settings are set in its
// window only (no setting of it is supported from outside). lmice reads the
// PC with PowerShell (vpn-windows.ps1): which adapter takes the internet,
// whether the tailnet is reached on Tailscale's adapter and answers,
// whether MagicDNS answers, whether the LAN's router answers. The steps
// come from the VPN's component file ([[vpn_step]], platform "windows").
package main

import (
	"cmp"
	_ "embed"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"strings"
)

//go:embed vpn-windows.ps1
var vpnWindowsScript string

// vpnWindowsProbe is what a Windows PC said.
type vpnWindowsProbe struct {
	Internet, InternetDesc           string
	InternetHardware                 bool
	Phys, Gateway, RouteLAN, LAN     string
	Tailscale, TailnetPeer           string
	RouteTailnet, TailnetPing, Magic string
	ExitNode                         bool
	Exit                             string
}

func parseVPNWindows(out string) vpnWindowsProbe {
	var p vpnWindowsProbe
	for _, kv := range probe.TrimmedLines(out) {
		key, value := kv.Key, kv.Value
		value = strings.TrimSpace(value)
		switch key {
		case "internet_if":
			p.Internet = value
		case "internet_desc":
			p.InternetDesc = value
		case "internet_hw":
			p.InternetHardware = value == "1"
		case "phys":
			p.Phys = value
		case "gateway":
			p.Gateway = value
		case "route_lan":
			p.RouteLAN = value
		case "lan":
			p.LAN = value
		case "tailscale_if":
			p.Tailscale = value
		case "tailnet_peer":
			p.TailnetPeer = value
		case "route_tailnet":
			p.RouteTailnet = value
		case "tailnet_ping":
			p.TailnetPing = value
		case "magicdns":
			p.Magic = value
		case "exit_node":
			p.ExitNode = value == "1"
		case "exit":
			p.Exit = value
		}
	}
	return p
}

// judgeVPNWindows: on when a virtual adapter other than Tailscale's takes
// the internet; broken when then the tailnet, MagicDNS or the LAN does not
// work.
func judgeVPNWindows(device string, p vpnWindowsProbe) vpnRow {
	row := vpnRow{Device: device, OS: "Windows", Exit: p.Exit}
	switch {
	case p.Internet == "" || p.Internet == "none":
		row.Status, row.Detail = "off", "no route to the internet"
		return row
	case p.Internet == p.Phys || p.InternetHardware:
		row.Status, row.Detail = "off", "the internet goes the direct way ("+p.Internet+")"
		return row
	case p.Tailscale != "" && p.Internet == p.Tailscale:
		row.Status, row.Detail = "off", "the internet goes through a Tailscale exit node"
		return row
	}
	row.Interface = p.Internet
	row.Detail = "the internet goes through " + p.Internet
	if p.InternetDesc != "" {
		row.Detail += " (" + p.InternetDesc + ")"
	}
	var checks []vpnCheck
	lan := vpnCheck{Name: "lan", State: "ok", Detail: fmt.Sprintf("the LAN's router %s answers on %s", p.Gateway, p.Phys)}
	switch {
	case p.Gateway == "":
		lan.State, lan.Detail = "unknown", "no default gateway on a network adapter"
	case p.RouteLAN != p.Phys:
		lan.State, lan.Detail = "broken", fmt.Sprintf("the LAN's router %s is reached through %s, not %s: the VPN app's Allow LAN connections is off", p.Gateway, cmp.Or(p.RouteLAN, "nothing"), p.Phys)
	case p.LAN != "Success":
		lan.State, lan.Detail = "broken", fmt.Sprintf("the LAN's router %s does not answer (%s): the VPN app's Allow LAN connections is off, or its kill switch blocks the LAN", p.Gateway, cmp.Or(p.LAN, "no answer"))
	}
	checks = append(checks, lan)
	if p.Tailscale == "" {
		checks = append(checks, vpnCheck{Name: "tailnet", State: "unknown", Detail: "no Tailscale adapter on this PC"})
	} else {
		ts := vpnCheck{Name: "tailnet", State: "ok", Detail: fmt.Sprintf("the tailnet peer %s is reached on %s and answers", p.TailnetPeer, p.Tailscale)}
		switch {
		case p.ExitNode:
			ts.State, ts.Detail = "broken", "a Tailscale exit node and the VPN both take the internet: turn one off"
		case p.TailnetPeer == "":
			ts.State, ts.Detail = "unknown", "no tailnet peer online to check"
		case p.RouteTailnet != p.Tailscale:
			ts.State, ts.Detail = "broken", fmt.Sprintf("the tailnet peer %s is reached through %s, not %s: the VPN app takes 100.64.0.0/10", p.TailnetPeer, cmp.Or(p.RouteTailnet, "nothing"), p.Tailscale)
		case p.TailnetPing != "ok":
			ts.State, ts.Detail = "broken", fmt.Sprintf("the tailnet peer %s does not answer tailscale ping: the VPN app blocks Tailscale's own traffic (exclude tailscaled.exe from the VPN)", p.TailnetPeer)
		}
		checks = append(checks, ts)
		dns := vpnCheck{Name: "dns", State: "ok", Detail: "MagicDNS (100.100.100.100) answers"}
		switch p.Magic {
		case "":
			dns.State, dns.Detail = "unknown", "MagicDNS was not asked"
		case "fail":
			dns.State, dns.Detail = "broken", "MagicDNS (100.100.100.100) does not answer: the VPN app's DNS leak protection blocks it (exclude 100.64.0.0/10 from the VPN)"
		}
		checks = append(checks, dns)
	}
	row.Checks = checks
	row.Status = "on"
	if vpnAnyBroken(checks) {
		row.Status = "broken"
	}
	return row
}

// vpnOnWindows reads the PC and says the steps; with -y, once the PC shows
// them done, it records them as a tweak (lmice changed nothing: the VPN
// app's window did).
func vpnOnWindows(opts cli.Options, m Machine, this string, linuxOnly bool, why string, out io.Writer) error {
	if linuxOnly {
		return cli.UsageError("--config, --name and --kill-switch are for a Linux device: on a Windows PC the VPN app holds its config, its adapter and its kill switch")
	}
	row, _ := readVPN(m, this, false, true)
	if row.Status == "error" || row.Status == "offline" {
		return fmt.Errorf("%s: %s", m.ID, row.Detail)
	}
	if row.Status != "on" {
		if opts.JSON {
			if err := cli.WriteJSON(out, map[string]any{"schema_version": vpnSchema, "device": row}); err != nil {
				return err
			}
		} else {
			fmt.Fprint(out, textVPN(row))
			fmt.Fprintf(out, "lmice changes nothing in the VPN app: take the steps above on %s, connect, then lmice vpn on -d %s -y records them\n", m.ID, m.ID)
		}
		if row.broken() {
			return cli.ErrFound
		}
		return nil
	}
	question := fmt.Sprintf("On %s: record the VPN app's settings (the tailnet, MagicDNS and the LAN beside the VPN, as read now) as the tweak %s?", m.ID, vpnTweak)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	t := Tweak{Name: vpnTweak, Why: why, Since: backupDate(),
		What: "the internet through the VPN app's adapter " + row.Interface + ", set in the app's window: split tunneling excludes Tailscale (tailscaled.exe, 100.64.0.0/10, fd7a:115c:a1e0::/48) and the remote desktop app, Allow LAN connections on (lmice vpn on read it; ADR 0135)",
		Undo: "in the VPN app: disconnect, or turn its split tunneling entries off"}
	saved := saveTweak(m.ID, t, "lmice vpn on", false)
	changes.RecordApproved("vpn.on", question, nil)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": vpnSchema, "device": row, "tweak": saved})
	}
	fmt.Fprint(out, textVPN(row))
	fmt.Fprintln(out, "  tweak "+vpnTweak+" "+saved)
	return nil
}
