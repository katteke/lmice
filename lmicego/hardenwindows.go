// lmice harden on lmice.exe: Windows' security settings an attacker counts
// on, read as the account lmice runs as (harden-windows.ps1): SMB 1.0,
// LLMNR and NetBIOS name guessing, Remote Desktop, UAC, Secure Boot,
// virtualization-based security (memory integrity, Credential Guard), LSA
// protection, WDigest's passwords in memory, Smart App Control, Defender's
// tamper protection, the Guest account, the PowerShell 2.0 engine, Windows
// Script Host, the firewall, and a firewall rule that lets an interpreter
// (python, node, java ...) in on Public networks (its rules read as lmice
// ports reads them, firewall-rules.ps1). Each says what it is, why it matters, and
// what changes it; changing one takes an administrator, and on a PC an
// organization manages its IT (Intune), so lmice only reads. The Linux
// lmice's harden is the kernel's network hardening, another report.
package main

import (
	_ "embed"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"slices"
	"strings"
	"time"
)

//go:embed harden-windows.ps1
var hardenWindowsScript string

const hardenWindowsSchema = "linuxmice.harden.windows.v1"

// HardenCheck is one setting: State ok, weak, or unknown (not read);
// Severity of a weak one: info, warn or critical.
type HardenCheck struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Severity string `json:"severity,omitempty"`
	Value    string `json:"value"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

// HardenWindows is lmice harden's answer on lmice.exe.
type HardenWindows struct {
	SchemaVersion string        `json:"schema_version"`
	Device        string        `json:"device"`
	Managed       bool          `json:"managed"`
	Status        string        `json:"status"`
	Detail        string        `json:"detail"`
	Checks        []HardenCheck `json:"checks"`
}

func runHardenWindows(opts cli.Options, out io.Writer) error {
	if !platform.NativeWindows {
		return cli.UsageError("lmice harden here is the Linux lmice's (the kernel's network hardening); lmice.exe reads a Windows PC's security settings")
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice harden on %s reads this PC alone (fix and undo take a word: fix public-inbound, undo public-inbound)", platform.GoOnlyName()))
	}
	if len(opts.Rest) > 0 {
		if who := cli.AgentShell(); who != "" && !opts.DryRun && opts.Rest[0] != publicInboundElevated {
			return fmt.Errorf("lmice harden %s public-inbound asks Windows for an administrator, which is the owner's step at a terminal, never %s's: -n shows the plan", opts.Rest[0], who)
		}
		// fix and undo public-inbound (hardenpublic.go) change the one
		// setting lmice can change itself, with an administrator's yes.
		return runHardenPublicInbound(opts, out)
	}
	this := platform.DeviceName("")
	here := Machine{ID: this, Windows: true}
	// The firewall's rules first (firewall-rules.ps1, as lmice ports reads
	// them), so harden=ok stays the last line.
	argv, stdin := windowsCommandOn(here, this, firewallRulesScript+hardenWindowsScript)
	r := runOn(here, this, argv, stdin, 2*time.Minute)
	if !r.Started {
		return fmt.Errorf("PowerShell could not read this PC: %v", r.Err)
	}
	report := parseHardenWindows(this, r.Stdout)
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else if _, err := io.WriteString(out, hardenWindowsText(report)); err != nil {
		return err
	}
	if report.Status == "warn" || report.Status == "critical" {
		return cli.ErrFound
	}
	return nil
}

// parseHardenWindows judges each check=ID|VALUE line.
func parseHardenWindows(device, raw string) HardenWindows {
	r := HardenWindows{SchemaVersion: hardenWindowsSchema, Device: device, Checks: []HardenCheck{}}
	values := map[string]string{}
	complete := false
	var rules []fwRule
	env := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "fwrule="):
			if rule, ok := parseFwRule(strings.TrimPrefix(line, "fwrule=")); ok {
				rules = append(rules, rule)
			}
		case strings.HasPrefix(line, "fwenv="):
			name, value, _ := strings.Cut(strings.TrimPrefix(line, "fwenv="), "|")
			env[name] = value
		case strings.HasPrefix(line, "check="):
			id, value, _ := strings.Cut(strings.TrimPrefix(line, "check="), "|")
			values[id] = strings.TrimSpace(value)
		case line == "managed=1":
			r.Managed = true
		case line == "harden=ok":
			complete = true
		}
	}
	by := "an administrator"
	if r.Managed {
		// Whoever runs the organization's Intune: the person reading this,
		// when they are its IT.
		by = "Intune's administrator (Intune manages this PC)"
	}
	add := func(c HardenCheck) {
		if c.State == "weak" && c.Fix != "" {
			c.Fix += "; by " + by
		}
		r.Checks = append(r.Checks, c)
	}
	weak := func(id, name, value, severity, detail, fix string) {
		add(HardenCheck{ID: id, Name: name, State: "weak", Severity: severity, Value: value, Detail: detail, Fix: fix})
	}
	ok := func(id, name, value, detail string) {
		add(HardenCheck{ID: id, Name: name, State: "ok", Value: value, Detail: detail})
	}
	unknown := func(id, name, value string) {
		add(HardenCheck{ID: id, Name: name, State: "unknown", Value: value, Detail: "not read on this PC"})
	}

	if v, there := values["smb1_client"]; there {
		if v == "absent" || v == "4" {
			ok("smb1", "SMB 1.0", v, "not installed (or off): the file sharing protocol WannaCry spread through")
		} else {
			weak("smb1", "SMB 1.0", v, "warn", "installed: the old file sharing protocol WannaCry and NotPetya spread through; nothing current needs it", "Settings, System, Optional features, More Windows features: SMB 1.0/CIFS File Sharing Support off")
		}
	}
	if v, there := values["llmnr"]; there {
		if v == "0" {
			ok("llmnr", "LLMNR", v, "off by policy")
		} else {
			weak("llmnr", "LLMNR", v, "warn", "on (Windows' default): when a name is not found, any machine on the same network may answer it, and a tool such as Responder catches the sign-in that follows", "the policy Turn off multicast name resolution (Administrative Templates, Network, DNS Client)")
		}
	}
	if v, there := values["netbios"]; there {
		on, all, _ := strings.Cut(v, "/")
		if on == "0" {
			ok("netbios", "NetBIOS over TCP/IP", v, "off on every network adapter")
		} else {
			weak("netbios", "NetBIOS over TCP/IP", v, "info", fmt.Sprintf("not off on %s of %s network adapter(s) (most leave it to the DHCP server): an old way to guess names on the local network, used as LLMNR is", on, all), "each adapter's IPv4, Advanced, WINS: Disable NetBIOS over TCP/IP")
		}
	}
	if v, there := values["rdp"]; there {
		if v == "1" {
			ok("rdp", "Remote Desktop", v, "off")
		} else {
			weak("rdp", "Remote Desktop", v, "warn", "on: this PC takes Remote Desktop sign-ins; open to a network it is a door that is tried all day", "Settings, System, Remote Desktop: off, unless it is wanted (then reachable only through a VPN, with Network Level Authentication)")
		}
	}
	if v, there := values["uac"]; there {
		f := strings.Split(v, ",")
		for len(f) < 3 {
			f = append(f, "")
		}
		switch {
		case f[0] == "0":
			weak("uac", "UAC", v, "critical", "off: every program an administrator starts runs with all rights, unasked", "UAC on (EnableLUA 1) and a restart")
		case f[1] == "0":
			weak("uac", "UAC", v, "warn", "an administrator's programs get all rights without a prompt", "Settings: User Account Control at its default (ConsentPromptBehaviorAdmin 5)")
		case f[2] == "0":
			weak("uac", "UAC", v, "info", "the prompt shows on the ordinary desktop, where another program can reach it", "User Account Control at its default (PromptOnSecureDesktop 1)")
		default:
			ok("uac", "UAC", v, "on, prompting on the secure desktop")
		}
	}
	if v, there := values["secure_boot"]; there {
		if v == "1" {
			ok("secure_boot", "Secure Boot", v, "on: only signed boot code starts")
		} else {
			weak("secure_boot", "Secure Boot", v, "warn", "not on: a bootkit can start before Windows and hide from it", "the firmware settings (UEFI): Secure Boot on")
		}
	}
	if v, there := values["vbs"]; there && v != "unread" {
		status, services, _ := strings.Cut(v, ",")
		running := " " + services + " "
		if status != "2" {
			weak("memory_integrity", "Memory integrity", v, "warn", "virtualization-based security is not running, so memory integrity and Credential Guard cannot run", "Windows Security, Device security, Core isolation: Memory integrity on")
		} else {
			if strings.Contains(running, " 2 ") {
				ok("memory_integrity", "Memory integrity", v, "running: a driver must be signed to load into the kernel")
			} else {
				weak("memory_integrity", "Memory integrity", v, "warn", "off: an unsigned or vulnerable driver can load into the kernel", "Windows Security, Device security, Core isolation: Memory integrity on")
			}
			if strings.Contains(running, " 1 ") {
				ok("credential_guard", "Credential Guard", v, "running: sign-in secrets are kept where a program with administrator rights cannot read them")
			} else {
				weak("credential_guard", "Credential Guard", v, "info", "not running: a program with administrator rights can read sign-in secrets from memory (mimikatz)", "Credential Guard on (a policy, Device Guard: Turn on virtualization based security)")
			}
		}
	} else if there {
		unknown("memory_integrity", "Memory integrity", v)
	}
	if v, there := values["lsa_protection"]; there {
		if v == "1" || v == "2" {
			ok("lsa_protection", "LSA protection", v, "on: the sign-in process runs protected")
		} else {
			weak("lsa_protection", "LSA protection", v, "info", "off: a program with administrator rights can open the sign-in process and read from it", "Windows Security, Device security, Core isolation: Local Security Authority protection on")
		}
	}
	if v, there := values["wdigest"]; there {
		if v == "1" {
			weak("wdigest", "WDigest", v, "critical", "on: the password of everyone who signs in is kept in memory as plain text", "UseLogonCredential 0 (or removed) in HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest")
		} else {
			ok("wdigest", "WDigest", v, "no passwords kept in memory as plain text")
		}
	}
	if v, there := values["smart_app_control"]; there {
		switch v {
		case "1":
			ok("smart_app_control", "Smart App Control", v, "on: a program that is neither signed nor known to Microsoft does not start")
		case "2":
			weak("smart_app_control", "Smart App Control", v, "info", "evaluating: Windows decides by itself whether to turn it on", "nothing yet; Windows Security, App & browser control shows the outcome")
		default:
			weak("smart_app_control", "Smart App Control", v, "info", "off: a program that is neither signed nor known to Microsoft starts (an organization often uses App Control or Defender for Endpoint instead)", "Windows Security, App & browser control, Smart App Control")
		}
	}
	if v, there := values["tamper_protection"]; there && v != "unread" {
		if v == "1" {
			ok("tamper_protection", "Defender tamper protection", v, "on: malware cannot switch Defender off")
		} else {
			weak("tamper_protection", "Defender tamper protection", v, "warn", "off: a program with administrator rights can switch Defender off", "Windows Security, Virus & threat protection settings: Tamper Protection on")
		}
	}
	if v, there := values["guest"]; there && v != "unread" {
		if v == "1" {
			weak("guest", "Guest account", v, "warn", "on: anyone may sign in without a password", "Computer Management, Local Users and Groups: Guest disabled")
		} else {
			ok("guest", "Guest account", v, "off")
		}
	}
	if v, there := values["powershell2"]; there {
		if v != "" {
			weak("powershell2", "PowerShell 2.0", v, "warn", "the 2.0 engine is installed: a script that asks for it runs without the logging and checks of later versions", "Optional features: Windows PowerShell 2.0 off")
		} else {
			ok("powershell2", "PowerShell 2.0", v, "not installed")
		}
	}
	if v, there := values["script_host"]; there {
		if v == "0" {
			ok("script_host", "Windows Script Host", v, "off")
		} else {
			weak("script_host", "Windows Script Host", v, "info", "on (Windows' default): a .js or .vbs file runs on a double click, a common way in for a mail attachment", "HKLM\\SOFTWARE\\Microsoft\\Windows Script Host\\Settings: Enabled 0")
		}
	}
	if v, there := values["firewall_off"]; there {
		if v == "" {
			ok("firewall", "Firewall", v, "on for every network profile")
		} else {
			weak("firewall", "Firewall", v, "critical", "off for: "+v, "Windows Security, Firewall & network protection: each profile on")
		}
	}
	if len(rules) > 0 {
		if names, fixes := interpreterRules(rules); len(names) == 0 {
			ok("interpreter_rules", "Interpreters on Public networks", "", "no inbound rule lets an interpreter (python, node, java ...) in on Public networks")
		} else {
			weak("interpreter_rules", "Interpreters on Public networks", strings.Join(names, ", "), "warn", fmt.Sprintf("%d inbound rule(s) let an interpreter in on Public networks: %s. An interpreter runs any script, so every server any script of it starts (a preview server, a notebook) is reachable from a cafe's or hotel's Wi-Fi; such a rule is usually made by Windows' prompt, answered once", len(names), strings.Join(names, ", ")), "in an elevated PowerShell: "+strings.Join(fixes, "; "))
		}
	}
	if len(rules) > 0 {
		if names, detail := publicInboundCheckText(rules, env); len(names) == 0 {
			ok("public_inbound", "Inbound rules on Public networks", "", "no inbound rule of this PC lets a program in on Public networks")
		} else {
			weak("public_inbound", "Inbound rules on Public networks", strings.Join(names, ", "), "warn", fmt.Sprintf("%d inbound rule(s) of this PC let a program in on Public networks, where a cafe's or hotel's Wi-Fi reaches them: %s", len(names), detail), "lmice harden fix public-inbound -n (the plan), then -y: each rule's Public profile becomes Private (Domain and Private for Any), its ports and program kept; lmice harden undo public-inbound -y puts the profiles back")
		}
	}
	weakCount, worst := 0, ""
	rank := map[string]int{"info": 1, "warn": 2, "critical": 3}
	for _, c := range r.Checks {
		if c.State == "weak" {
			weakCount++
			if rank[c.Severity] > rank[worst] {
				worst = c.Severity
			}
		}
	}
	r.Status = "ok"
	if worst != "" {
		r.Status = worst
	}
	r.Detail = fmt.Sprintf("%d setting(s) read, %d weak", len(r.Checks), weakCount)
	if !complete {
		r.Status, r.Detail = "error", "the reader stopped before its end ("+r.Detail+")"
	}
	return r
}

func hardenWindowsText(r HardenWindows) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", r.Device, r.Detail)
	for _, c := range r.Checks {
		mark := "  ok  "
		switch {
		case c.State == "unknown":
			mark = "  ?   "
		case c.State == "weak" && c.Severity == "info":
			mark = "  -   "
		case c.State == "weak":
			mark = "  !   "
		}
		fmt.Fprintf(&b, "%s%-28s %s\n", mark, c.Name, c.Detail)
		if c.State == "weak" && c.Fix != "" {
			fmt.Fprintf(&b, "        fix: %s\n", c.Fix)
		}
	}
	return b.String()
}

// interpreterRules are the inbound allow rules that let an interpreter
// (interpreters, portswindows.go) in on Public networks, each named by its
// program and rule, and for each the command that keeps it to its other
// profiles, or turns it off when Public is its only one. A rule a policy
// sets (Group Policy, an MDM) is changed there instead.
func interpreterRules(rules []fwRule) (names, fixes []string) {
	for _, r := range rules {
		if !r.Allow || r.App == "" || interpreterOf(r.App) == "" || !slices.Contains(r.Profiles, "Public") {
			continue
		}
		names = append(names, fmt.Sprintf("%s (%s, rule %s)", r.App, strings.Join(r.Profiles, ", "), r.label()))
		var keep []string
		for _, p := range r.Profiles {
			if p != "Public" {
				keep = append(keep, p)
			}
		}
		switch {
		case r.Store != "local":
			fixes = append(fixes, fmt.Sprintf("the %s rule %s is set by a policy (Group Policy or the MDM): change it there", r.Store, psQuoted(r.ID)))
		case len(keep) == 0:
			fixes = append(fixes, "Disable-NetFirewallRule -Name "+psQuoted(r.ID))
		default:
			fixes = append(fixes, fmt.Sprintf("Set-NetFirewallRule -Name %s -Profile %s", psQuoted(r.ID), strings.Join(keep, ",")))
		}
	}
	return names, fixes
}
