package main

// `lmice mcp`: lmice as a Model Context Protocol server, so an AI agent sees
// the fleet's operations as tools without being told about them (ADR 0071),
// in Go for every system (ADR 0102's addendum: Go as much as possible):
// lmice.exe on a Windows PC and lmice on
// a Mac serve it to an agent there, and the Rust lmice on Linux hands `lmice
// mcp` to here as it does fleet list (lmice-go ships with lmice everywhere).
//
// In-house and small (ADR 0063): JSON-RPC 2.0, one message per line on stdin
// and stdout, the methods initialize, tools/list, tools/call and ping;
// notifications are not answered. Every tool runs this lmice with --format
// json, its arguments passed as words, never through a shell, so the same
// checks, module switches and change log apply as on the command line. A
// tool that changes something carries destructiveHint, so the agent's
// client asks the person first; that approval is passed on as --yes.
//
// What a tool needs must run here, or tools/list leaves it out and the
// instructions name the commands missing (mcpRunsHere): on Linux a tool
// whose module is off here (`lmice modules`, the Rust lmice's table; the
// server's list was not filtered before), on a Go-only machine one whose
// command this program does not have and cannot pass to a fleet it reaches
// (the same predicates run() decides with: onGoOnly, reachWanted).

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	mcpProtocol    = "2025-06-18"
	mcpOutputLimit = 200_000
	// mcpLineLimit: one request line at most (a vault_http body is 100 kB).
	mcpLineLimit = 4 << 20
)

// mcpParam is one input of a tool: its name, JSON type, description and
// whether it is required.
type mcpParam struct {
	Name, Kind, About string
	Required          bool
}

// mcpTool is one MCP tool. Changes marks the tools the CLI's risk table
// counts as a change.
type mcpTool struct {
	Name    string
	About   string
	Params  []mcpParam
	Changes bool
}

// mcpTools are lmice's MCP tools.
var mcpTools = []mcpTool{
	{Name: "guide", About: "How to run this fleet with lmice: the devices, what they are for, and which tool does what. Read this first.", Params: []mcpParam{}},
	{Name: "attention", About: "Everything that needs a person now, across every device, server, backup and deploy, each with the command that fixes it.", Params: []mcpParam{}},
	{Name: "guard", About: "The pre-push guard and each repository's rules: which repositories may be pushed where (the rules integration's, while it holds them), and whether every push on this device is read for personal data first.", Params: []mcpParam{}},
	{Name: "health", About: "Load, memory, disks, temperatures and the busiest processes of one device, or of every device with fleet=true.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every fleet device", false}}},
	{Name: "tweaks", About: "What was changed on one machine (or every one with fleet=true) beyond a stock install, grouped into named tweaks with what each does, why, since when and whether its parts are still there, the changes nobody explained yet, and each file the services integration installed compared with the copy it installs from (a difference: change both, or reinstall). Read it before changing a machine; after changing one by hand, record the change: lmice tweaks note NAME --device D --what ... --why ... --path P (the lmice tool).", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every machine", false}}},
	{Name: "deps", About: "Third-party packages on one device, or every device and server (Linux, macOS, Windows) with fleet=true, against OSV's advisory lists matched on this machine: a malicious package (critical), a known vulnerability (critical when the advisory says so; info when only in a lockfile, not compiled into what is installed), a version published less than 14 days ago, and npm's, bun's, pnpm's and uv's install-script and release-age settings. Reads the lockfiles in the fleet's checkouts folder (checkout_root, ~/Documents/github unless set), /srv and /opt and the global installs; on a Windows PC the global installs and the .NET runtimes; what is not read is listed (unread). What a person marked unused (lmice deps unused) is listed as information, a malicious package excepted. Read-only.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every Linux device and server", false}}},
	{Name: "intrusion", About: "Signs of a break-in on one device, or every device and server with fleet=true (Linux, macOS, Windows; a WSL device's Windows as DEVICE/windows): logins from the internet, by password or with a key nobody confirmed, a key or an administrator added since the first read that nobody recorded, Windows Defender's detections, a second root account, a preloaded library, system programs that differ from their package, coin miners, programs running from /tmp, start-up places with a reverse shell or a program in a temporary folder, set-user-id programs no package installed. Read-only; whose a key or an administrator is, is a person's to confirm (lmice intrusion known).", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every device and server", false}, {"days", "integer", "Logins over the last 1 to 31 days (default 7)", false}}},
	{Name: "ssh", About: "Each SSH server on one device, or on every Linux device and server with fleet=true: the machine's own sshd and each running container's, with its version, C library and PAM, whether password, keyboard-interactive, root and empty-password logins are on and the file and tweak that set each, who can reach it, the keys that may log in and whose they are (keys.toml), and the logins by password per address; findings: passwords on while reachable, root or empty passwords with them, an OpenSSH on musl without PAM that a CVE names. Read-only; letting a key in, moving one out and turning passwords off are a person's to approve (lmice ssh allow, revoke, keys-only).", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every Linux device and server", false}, {"days", "integer", "Logins by password over the last 1 to 365 days (default 90)", false}}},
	{Name: "events", About: "What happened in the last hours (default 24) on one device, or every device with fleet=true, counted from its journal: a stop without a shutdown (a power cut, a reset, a kernel crash), the default route moving, Tailscale relinks, UDP blocked, remote desktop drops, units restarting or failing again and again, crashes, out of memory, heat throttling, storage errors, cable drops, failed SSH logins. Counts only, never log lines; attention=true is over the rule's threshold.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every Linux device and server", false}, {"hours", "integer", "The window, 1 to 168 hours (default 24)", false}}},
	{Name: "services", About: "Every service on a device in one list: system and user services and timers, Docker containers, launchd agents; active, stopped or failed. With fleet: what runs where, grouped by service, and the same self-hosted service running on more than one device (each copy's start and last day's requests).", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every device and server, grouped by service", false}}},
	{Name: "service_logs", About: "Recent logs of a service, timer or container by name (looked up as a container, then a user service, then a system one).", Params: []mcpParam{{"name", "string", "Service, timer or container name", true}, {"device", "string", "Fleet device (default: the one the server runs on)", false}, {"lines", "integer", "How many lines (default 100)", false}}},
	{Name: "service_restart", About: "Restart a service, timer or container by name.", Params: []mcpParam{{"name", "string", "Service, timer or container name", true}, {"device", "string", "Fleet device (default: the one the server runs on)", false}}, Changes: true},
	{Name: "ports", About: "What listens where on a device and who can reach it: this device only, the tailnet, WireGuard, the LAN, or every interface (with the firewall rules that apply).", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "inventory", About: "What is installed and running on a device: packages with versions, apps, services, containers, programs, code checkouts.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "cve", About: "Which device still runs a kernel or package below the version Ubuntu or Debian names as fixed for a CVE (Arch and Omarchy: the version the CVE record itself names): per device the running kernel, its tracker package and one verdict from its own distribution's tracker or the CVE record (fixed, reboot, update with the command, waiting for a fix, ignored, not affected, no tracker); for an advisory about a library or program, each named package installed (dpkg) judged the same way, and what lmice deps finds in apps for the same CVE (npm, PyPI, Go, crates.io), the worst deciding; and what Debian ships (for an Ubuntu device Debian's stable release, so a fix Debian has and Ubuntu has not is visible). Without an id: the CVEs attention.toml watches.", Params: []mcpParam{{"id", "string", "CVE id, like CVE-YYYY-NNNNN", false}, {"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "malware", About: "Known malware in the folders where files arrive on this machine (a trial, where ~/.config/linuxmice/malware.toml lists them): the last daily scan by ClamAV's clamscan (what matched, the files too large to scan whole, its time, CPU and peak memory), the signature databases and their age, the updater's downloads, totals over the kept runs, and the findings Attention raises. Reads the scan's own record; never scans.", Params: []mcpParam{}},
	{Name: "lan", About: "Who is on the local network and whether the router agrees: the device's neighbour table after a ping sweep merged with the router's DHCP pool, leases and reservations (read through the reader in lan.toml); each disagreement is a finding with its mechanism in plain words (ip-conflict, reservation-ignored, outside-pool, unknown-to-router, pool-usage).", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "router", About: "The home router, read-only (where router.toml names one): the internet side (5G signal RSRP/SINR, band, up or down, address, the router's uptime), the Wi-Fi radios and settings (mesh and band steering on or off, channels, widths, network names, never a password), each connected station's band, access point, signal and rate, the steering attempts the router remembers, its port forwards (PORT/PROTO -> HOST, a finding for one not in router.toml's public_ports), and the last 24 hours of the router watch with its findings.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "router_history", About: "What the router watch kept (it reads its own files, not the router): per station its band changes, joins and leaves, steering attempts (accepted or rejected, which way, the most within an hour) and signal range; internet drops (router unreachable or restarted, connection down, a new address) and the signal's range; Wi-Fi settings changes; findings over the thresholds.", Params: []mcpParam{{"since", "string", "How far back: 30m, 24h (default), 7d, or a date like 2026-11-01", false}, {"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "tailnet", About: "The Tailscale network: every node (managed or not) with its key expiry (off or the day; a warning within 14 days) and, per fleet device, Tailscale's version, Tailscale SSH, Serve and Funnel, routes, Tailnet Lock and where its DNS goes (Tailscale DNS, its resolvers, MagicDNS, the system resolver), with findings against the fleet's posture.", Params: []mcpParam{}},
	{Name: "inventory_runtimes", About: "Every runtime on a device (node, bun, deno, python, php, go, rustc, java, ruby, dotnet) with its version: what runs on PATH, every other copy, and the ones inside running containers. The check when an advisory names a runtime.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "inventory_compare", About: "How alike two devices are, per category and overall, what only one of them has, and which versions differ; read as a move from a to b: what only a has as lmice's miss, by hand, after sign-in, not a miss or unknown, and whether the move passes (no lmice miss, no unknown).", Params: []mcpParam{{"a", "string", "First device", true}, {"b", "string", "Second device", true}}},
	{Name: "hardware", About: "A device's model, CPU, memory slots, disks, GPU, power draw and upgrade options.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "hardware_compare", About: "The fleet's machines next to machines one could buy, with power use, yearly electricity cost and what local models each can run.", Params: []mcpParam{}},
	{Name: "fleet_file", About: "What the fleet file declares: every device, what it is for and what it runs.", Params: []mcpParam{}},
	{Name: "flows", About: "Every way data moves between devices and services: synced folders, handoffs, checkouts, backups, GitHub copies, fleet capture, releases, vault copies; what, how, why, when, last run.", Params: []mcpParam{}},
	{Name: "fleet_diff", About: "Where devices have drifted from the fleet file (files, timers, services, tools).", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "fleet_apply", About: "Make a device match the fleet file: its settings files, services, HTTPS, firewall and timers. Replaced files are kept as .bak-fleet-*.", Params: []mcpParam{{"device", "string", "The device to change", true}}, Changes: true},
	{Name: "fleet_exec", About: "Run a shell command on a fleet device over SSH. Prefer the specific tools; use this when none fits.", Params: []mcpParam{{"device", "string", "Fleet device", true}, {"command", "string", "Shell command to run there", true}}, Changes: true},
	{Name: "tools_status", About: "lmice-managed tools on every device: installed, outdated, running, and whether each is an executable from a release or built on the device from source.", Params: []mcpParam{}},
	{Name: "tools_roll", About: "Ship a new build of a tool: publish it once, then update every device that has it.", Params: []mcpParam{{"name", "string", "Tool name (lmice, micedale, ...)", true}}, Changes: true},
	{Name: "selfhost", About: "Self-hosted services on a server as the services integration declares and observes them, and per app a component file's [[signups]] names (a Git forge, a password server) who can sign up or look in without an account.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "https", About: "HTTPS sites on the fleet's private domain (the fleet file's https_domain): certificate, nginx and whether each site answers.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}}},
	{Name: "backups", About: "Backups pulled from servers and how fresh they are.", Params: []mcpParam{}},
	{Name: "changes", About: "Every change lmice made, on every device, newest first, and who started it; since and search find older ones in the whole log.", Params: []mcpParam{{"device", "string", "Only this device's log, or the changes made to this server", false}, {"since", "string", "Only records from then on: 2026-11-01 (midnight UTC), 30m, 12h, 3d or 2w", false}, {"search", "string", "Only records with this text in their command, question, action, device, error or starter (any case)", false}}},
	{Name: "modules", About: "Which lmice building blocks are on or off on this device.", Params: []mcpParam{}},
	{Name: "integrations", About: "The owner's other tools lmice works with (the integrations in components/ and a few built in): per device installed, on, healthy, what each is for and what an agent can do with it.", Params: []mcpParam{{"device", "string", "Fleet device (default: the one the server runs on)", false}, {"fleet", "boolean", "Every fleet device", false}}},
	{Name: "handover", About: "Data leaving the fleet for a device outside it (a work laptop): per device how many files the receiver has confirmed, how many were only packed, how many it lacks, commits on no remote, packages, what of its markers was found outside its paths (archives, units, Docker) and the next step. Read-only; packing, clearing and purging are the owner's (lmice handover pack/clear/purge).", Params: []mcpParam{{"name", "string", "Handover name (default: all)", false}}},
	{Name: "vault_list", About: "The secrets you may use, never their values: per vault (each a separate profile, such as personal and work) the names, users, sites, and what agents may do with each (http, fill, code, run, sudo).", Params: []mcpParam{}},
	{Name: "vault_http", About: "Use a token or login without seeing it: lmice makes the HTTPS request to the secret's own sites with the secret in it and returns the answer with the secret scrubbed out. Only for secrets that allow http.", Params: []mcpParam{{"secret", "string", "VAULT/NAME, e.g. work/github-token", true}, {"url", "string", "https:// address on one of the secret's sites", true}, {"method", "string", "GET (default), POST, PUT, PATCH, DELETE, HEAD", false}, {"data", "string", "Request body; JSON is sent as JSON", false}, {"auth", "string", "bearer (default), basic, header:NAME or query:NAME", false}}, Changes: true},
	{Name: "vault_code", About: "The current one-time (TOTP) code of a login, good for about 30 seconds. Only for secrets that allow code.", Params: []mcpParam{{"secret", "string", "VAULT/NAME", true}}},
	{Name: "lmice", About: "Run any other lmice command, e.g. [\"https\", \"add\", \"x\", \"--port\", \"7443\", \"--to\", \"http://127.0.0.1:80\"]. `lmice guide` lists them.", Params: []mcpParam{{"args", "array", "Arguments after `lmice`", true}}, Changes: true},
}

// mcpSchema is a tool's JSON Schema for its input.
func mcpSchema(t mcpTool) map[string]any {
	properties := map[string]any{}
	required := []string{}
	for _, p := range t.Params {
		property := map[string]any{"type": p.Kind, "description": p.About}
		if p.Kind == "array" {
			property["items"] = map[string]any{"type": "string"}
		}
		properties[p.Name] = property
		if p.Required {
			required = append(required, p.Name)
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

// mcpPlain: a name that can be no flag and no shell word: letters, digits
// and @._-: only, not starting with -, at most 128 bytes.
func mcpPlain(value string) bool {
	if value == "" || len(value) > 128 || strings.HasPrefix(value, "-") {
		return false
	}
	for _, c := range []byte(value) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("@._-:", c) >= 0) {
			return false
		}
	}
	return true
}

// mcpCount reads a whole number of zero or more (as serde_json's as_u64):
// anything else is as if not given.
func mcpCount(input map[string]any, key string) (uint64, bool) {
	n, ok := input[key].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(string(n), 10, 64)
	return v, err == nil
}

func mcpClamp(v, low, high uint64) string {
	return fmt.Sprint(min(max(v, low), high))
}

// mcpArgs are the lmice arguments a tool call stands for. Every value is
// one word of lmice's command line, never a shell's: a name must be plain
// (mcpPlain), so it can be no flag; free text (a search) goes as one
// --key=value word; fleet_exec's command is its device's shell command by
// design (as `lmice fleet exec D -- sh -c CMD`).
func mcpArgs(name string, input map[string]any) ([]string, error) {
	text := func(key string) (string, bool, error) {
		switch v := input[key].(type) {
		case nil:
			return "", false, nil
		case string:
			if key == "command" || key == "search" || mcpPlain(v) {
				return v, true, nil
			}
		}
		return "", false, fmt.Errorf("%s must be a plain name (letters, digits, @._-:)", key)
	}
	need := func(key string) (string, error) {
		v, ok, err := text(key)
		if err == nil && !ok {
			err = fmt.Errorf("%s is required", key)
		}
		return v, err
	}
	var args []string
	device := func() error {
		d, ok, err := text("device")
		if ok {
			args = append(args, "--device", d)
		}
		return err
	}
	fleet := func() bool { v, _ := input["fleet"].(bool); return v }
	switch name {
	case "changes":
		args = append(args, "changes")
		if err := device(); err != nil {
			return nil, err
		}
		for _, key := range []string{"since", "search"} {
			v, ok, err := text(key)
			if err != nil {
				return nil, err
			}
			if ok {
				// One word, so a search that starts with - is no flag.
				args = append(args, "--"+key+"="+v)
			}
		}
	case "guide", "attention", "modules", "backups", "fleet_file", "flows", "guard", "hardware_compare", "tools_status", "tailnet", "malware":
		switch name {
		case "fleet_file":
			args = append(args, "fleet", "file")
		case "hardware_compare":
			args = append(args, "hardware", "compare", "--fleet")
		case "tools_status":
			args = append(args, "tools", "--fleet")
		default:
			args = append(args, name)
		}
	case "health", "integrations", "tweaks", "deps", "services", "intrusion", "ssh", "events":
		args = append(args, name)
		if fleet() {
			args = append(args, "--fleet")
		} else if err := device(); err != nil {
			return nil, err
		}
		switch name {
		case "intrusion", "ssh":
			// lmice ssh reads up to a year of logins, intrusion a month.
			most := uint64(31)
			if name == "ssh" {
				most = 365
			}
			if days, ok := mcpCount(input, "days"); ok {
				args = append(args, "--days", mcpClamp(days, 1, most))
			}
		case "events":
			if hours, ok := mcpCount(input, "hours"); ok {
				args = append(args, "--hours", mcpClamp(hours, 1, 168))
			}
		}
	case "handover":
		args = append(args, "handover", "status")
		v, ok, err := text("name")
		if err != nil {
			return nil, err
		}
		if ok {
			args = append(args, v)
		}
	case "ports", "inventory", "hardware", "selfhost", "https", "lan", "router":
		args = append(args, name)
		if err := device(); err != nil {
			return nil, err
		}
	case "router_history":
		args = append(args, "router", "history")
		v, ok, err := text("since")
		if err != nil {
			return nil, err
		}
		if ok {
			args = append(args, "--since="+v)
		}
		if err := device(); err != nil {
			return nil, err
		}
	case "cve":
		args = append(args, "cve")
		v, ok, err := text("id")
		if err != nil {
			return nil, err
		}
		if ok {
			args = append(args, v)
		}
		if err := device(); err != nil {
			return nil, err
		}
	case "service_logs", "service_restart":
		n, err := need("name")
		if err != nil {
			return nil, err
		}
		args = append(args, "services", strings.TrimPrefix(name, "service_"), n)
		if err := device(); err != nil {
			return nil, err
		}
		if lines, ok := mcpCount(input, "lines"); ok && name == "service_logs" {
			args = append(args, "--lines", mcpClamp(lines, 1, 2000))
		}
	case "inventory_compare":
		a, err := need("a")
		if err != nil {
			return nil, err
		}
		b, err := need("b")
		if err != nil {
			return nil, err
		}
		args = append(args, "inventory", "compare", a, b)
	case "inventory_runtimes", "fleet_diff":
		args = append(args, strings.Split(name, "_")...)
		if err := device(); err != nil {
			return nil, err
		}
	case "fleet_apply":
		d, err := need("device")
		if err != nil {
			return nil, err
		}
		args = append(args, "fleet", "apply", "--device", d)
	case "fleet_exec":
		d, err := need("device")
		if err != nil {
			return nil, err
		}
		command, err := need("command")
		if err != nil {
			return nil, err
		}
		args = append(args, "fleet", "exec", d, "--", "sh", "-c", command)
	case "tools_roll":
		n, err := need("name")
		if err != nil {
			return nil, err
		}
		args = append(args, "tools", "roll", n)
	case "vault_list":
		args = append(args, "vault")
	case "vault_http", "vault_code":
		field := func(key string) (string, bool) { v, ok := input[key].(string); return v, ok }
		secret, _ := field("secret")
		vault, item, ok := strings.Cut(secret, "/")
		if !ok || !mcpPlain(vault) || !mcpPlain(item) || strings.Contains(vault, ":") || strings.Contains(item, ":") {
			return nil, errors.New("secret is VAULT/NAME, e.g. work/github-token")
		}
		if name == "vault_code" {
			return []string{"vault", "code", secret}, nil
		}
		url, _ := field("url")
		if !strings.HasPrefix(url, "https://") || len(url) > 2048 || strings.ContainsFunc(url, unicode.IsSpace) {
			return nil, errors.New("url is an https:// address")
		}
		args = append(args, "vault", "http", secret, url)
		for _, key := range []string{"method", "auth"} {
			if v, ok := field(key); ok {
				if !mcpPlain(v) {
					return nil, fmt.Errorf("%s is a plain word", key)
				}
				args = append(args, "--"+key, v)
			}
		}
		if data, ok := field("data"); ok {
			if len(data) > 100_000 {
				return nil, errors.New("data is at most 100 kB")
			}
			args = append(args, "--data", data)
		}
	case "lmice":
		list, ok := input["args"].([]any)
		if !ok {
			return nil, errors.New("args is a list of strings")
		}
		for _, v := range list {
			s, ok := v.(string)
			if !ok {
				return nil, errors.New("args is a list of strings")
			}
			args = append(args, s)
		}
		if mcpStartsItself(args) {
			return nil, errors.New("lmice mcp cannot start itself")
		}
	default:
		return nil, fmt.Errorf("no tool %s", name)
	}
	return args, nil
}

// mcpStartsItself: the generic tool asked for `lmice mcp` (or `lmice FLEET
// mcp` on a machine of several fleets).
func mcpStartsItself(args []string) bool {
	if len(args) > 0 && args[0] == "mcp" {
		return true
	}
	name, opts, err := cli.Parse(args)
	if err != nil {
		return false
	}
	if name == "mcp" {
		return true
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "mcp" {
		fleets, _ := machineFleets()
		return findFleet(fleets, name) != nil
	}
	return false
}

// mcpSample is a tool's call with only its required inputs, each a
// placeholder: the command it runs, to judge whether that runs here.
func mcpSample(t mcpTool) []string {
	input := map[string]any{}
	for _, p := range t.Params {
		if !p.Required {
			continue
		}
		switch {
		case p.Kind == "array":
			input[p.Name] = []any{"x"}
		case p.Name == "secret":
			input[p.Name] = "vault/name"
		case p.Name == "url":
			input[p.Name] = "https://example.org/"
		default:
			input[p.Name] = "x"
		}
	}
	args, _ := mcpArgs(t.Name, input)
	return args
}

// mcpCommandWords is how a tool's command is named in the instructions:
// lmice and its first one or two words (`lmice fleet file`).
func mcpCommandWords(args []string) string {
	words := []string{"lmice"}
	for _, a := range args {
		if strings.HasPrefix(a, "-") || len(words) == 3 || a == "x" {
			break
		}
		words = append(words, a)
	}
	return strings.Join(words, " ")
}

// mcpModule is one module of `lmice modules -o json`.
type mcpModule struct {
	ID       string   `json:"id"`
	On       bool     `json:"on"`
	Commands []string `json:"commands"`
}

// mcpPlace is what runs where this server runs, read once per server.
type mcpPlace struct {
	assistant bool
	project   string
	// modules: on Linux, the Rust lmice's module table (nil when it could
	// not be read: then nothing is left out for a module).
	modules []mcpModule
	// reaches: a Go-only machine reaches a fleet, whose whole lmice runs
	// what this one does not have.
	reaches bool
	// fleet is the fleet word this server was started with (`lmice FLEET
	// mcp` on a machine of several fleets), put before every tool's command.
	fleet string
}

// mcpLmiceJSON runs a read-only command of this lmice for its JSON.
var mcpLmiceJSON = func(args ...string) ([]byte, error) {
	cmd := exec.Command(mcpProgram(), append(args, "--format", "json")...)
	cmd.Stderr = io.Discard
	cmd.Env = append(os.Environ(), "LINUXMICE_MCP=1")
	raw, err := cmd.Output()
	if len(raw) == 0 && err != nil {
		return nil, fmt.Errorf("lmice %s: %w", strings.Join(args, " "), err)
	}
	return raw, nil
}

func readMCPPlace() mcpPlace {
	var p mcpPlace
	if chosenFleet != nil {
		p.fleet = chosenFleet.Name
	}
	if platform.GoOnly() {
		fleets, err := reachFleets()
		p.reaches = err == nil && len(fleets) > 0
		return p
	}
	if raw, err := mcpLmiceJSON("modules"); err == nil {
		var report struct {
			Modules []mcpModule `json:"modules"`
		}
		if json.Unmarshal(raw, &report) == nil && len(report.Modules) > 0 {
			p.modules = report.Modules
		}
	}
	return p
}

// moduleOf is the module a top-level command belongs to (none: the core).
func (p mcpPlace) moduleOf(word string) *mcpModule {
	for i := range p.modules {
		if slices.Contains(p.modules[i].Commands, word) {
			return &p.modules[i]
		}
	}
	return nil
}

// runs says whether a tool's command can run here.
func (p mcpPlace) runs(t mcpTool) bool {
	if t.Name == "lmice" {
		// It runs whatever it is given; lmice itself says what is not here.
		return true
	}
	args := mcpSample(t)
	if len(args) == 0 {
		return false
	}
	if !platform.GoOnly() {
		m := p.moduleOf(args[0])
		return m == nil || m.On
	}
	name, opts, err := cli.Parse(args)
	if err != nil {
		return false
	}
	if name == "guide" {
		// run() answers it, on every system.
		return true
	}
	if p.reaches && reachWanted(name, opts) {
		// Passed to the fleet's whole lmice (reach.go), unless refused.
		return reachRefused(name, opts) == ""
	}
	if onGoOnly(name, opts) != nil {
		return false
	}
	if name == "fleet" {
		// Of lmice fleet only these are this program's (standalone.go).
		return len(opts.Rest) > 0 && slices.Contains([]string{"list", "status", "exec", "file", "standalone", "move", "forget", "rename", "code", "asked"}, opts.Rest[0])
	}
	return true
}

// tools are the tools served here, and the commands of those left out.
func (p mcpPlace) tools() (served []mcpTool, missing []string) {
	if p.assistant {
		return assistantTools(p.project), nil
	}
	for _, t := range mcpTools {
		if p.runs(t) {
			served = append(served, t)
		} else if words := mcpCommandWords(mcpSample(t)); !slices.Contains(missing, words) {
			missing = append(missing, words)
		}
	}
	return served, missing
}

// lineOn: every `lmice WORD` a guide line names belongs to the core or a
// module that is on (the Rust modules::line_on).
func (p mcpPlace) lineOn(line string) bool {
	for _, part := range strings.Split(line, ";") {
		words := strings.Fields(part)
		for i, w := range words {
			if strings.Trim(w, "`") != "lmice" || i+1 >= len(words) {
				continue
			}
			next := strings.TrimFunc(words[i+1], func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
			})
			if m := p.moduleOf(next); m != nil && !m.On {
				return false
			}
			break
		}
	}
	return true
}

const mcpIntro = "lmice runs this fleet: devices, services, backups, security and the owner's own tools. Use these tools (or the `lmice` command) instead of ssh, systemctl, docker or journalctl by hand."

const mcpStartHere = "Start here (every task and its command: the `guide` tool, or `lmice guide`):"

// mcpStart is the brief's list of the most used commands.
var mcpStart = [][2]string{
	{"Everything about one machine", "lmice describe --device D [--part NAME]"},
	{"What needs attention", "lmice attention"},
	{"How every device is doing", "lmice health --fleet"},
	{"What runs on a device, its logs; what runs where", "lmice services --device D; lmice services logs NAME --device D; lmice services --fleet"},
	{"What listens where, who can reach it", "lmice ports --device D"},
	{"Run a command on a device or server", "lmice fleet exec D -- COMMAND (runs, logged)"},
	{"Kernel advisories, network hardening", "lmice cve; lmice harden --fleet"},
	{"Runtimes past end of life", "lmice eol --fleet"},
	{"What happened in the last day (drops, restarts, crashes)", "lmice events --fleet"},
	{"Ship a new build of a tool", "lmice tools roll NAME (changes)"},
	{"A password or token, unseen", "lmice vault; lmice vault http VAULT/NAME URL"},
}

// mcpInstructions are the server's instructions: short enough that no
// client cuts them, rules first, then the devices and the most used
// commands; the full list is the guide tool. The devices and rules come
// from this machine's fleet at run time, never from product code: on Linux
// the Rust lmice's guide (its text_brief, written here), on a Go-only
// machine its own guide and fleet list, with one line naming what is not
// here.
func (p mcpPlace) instructions(missing []string) string {
	if p.assistant {
		return "Use only the listed summaries and optional dedicated terminal. No shell, transcripts or credentials."
	}
	lines := []string{mcpIntro, ""}
	if !platform.GoOnly() {
		var g struct {
			Devices    [][2]string `json:"devices"`
			ModulesOff []string    `json:"modules_off"`
			Rules      []string    `json:"rules"`
			DataStays  []string    `json:"data_stays"`
		}
		if raw, err := mcpLmiceJSON("guide"); err == nil {
			_ = json.Unmarshal(raw, &g)
		}
		lines = append(lines, "Rules:")
		for _, r := range g.Rules {
			lines = append(lines, "  - "+r)
		}
		switch {
		case len(g.ModulesOff) == 0:
		case len(g.ModulesOff) == len(p.modules):
			lines = append(lines, "  - The core only here: every module is off until it is switched on (`lmice modules` lists them; `lmice modules on ID -n` shows what one brings).")
		default:
			lines = append(lines, "  - Modules off here: "+strings.Join(g.ModulesOff, ", ")+" (lmice modules on ID).")
		}
		lines = append(lines, "", "Devices:")
		for _, d := range g.Devices {
			stays := ""
			if slices.Contains(g.DataStays, d[0]) {
				stays = " (its data stays on it: data = \"local\")"
			}
			lines = append(lines, fmt.Sprintf("  %-12s %s%s", d[0], d[1], stays))
		}
		lines = append(lines, "", mcpStartHere)
		var tasks []string
		for _, s := range mcpStart {
			if p.lineOn(s[1]) {
				tasks = append(tasks, fmt.Sprintf("  %-38s %s", s[0], s[1]))
			}
		}
		return mcpFit(lines, tasks)
	}
	g := mcpGoOnlyGuide()
	lines = append(lines, "Rules:")
	for _, r := range g.Rules {
		lines = append(lines, "  - "+r)
	}
	lines = append(lines, "", "Devices:")
	if _, machines, err := loadMachines(); err == nil {
		for _, m := range machines {
			stays := ""
			if m.Data == dataLocal {
				stays = " (its data stays on it: data = \"local\")"
			}
			lines = append(lines, fmt.Sprintf("  %-12s %s%s", m.ID, m.Does, stays))
		}
	}
	if len(missing) > 0 {
		where := "and this machine reaches no fleet that does (the reach line adds one)"
		if p.reaches {
			where = "and the fleet it reaches does not take them from here"
		}
		lines = append(lines, "", fmt.Sprintf("Not here: %s has no %s, %s; their tools are left out.", platform.GoOnlyName(), strings.Join(missing, ", "), where))
	}
	lines = append(lines, "", mcpStartHere)
	tasks := make([]string, 0, len(g.Tasks))
	for _, t := range g.Tasks {
		tasks = append(tasks, "  "+t.Task+": "+t.Command)
	}
	return mcpFit(lines, tasks)
}

// mcpInstructionsMax is the most a client keeps of a server's instructions:
// Claude Code cuts them at 4096 characters, so whatever comes after is never
// read (2026-12-08: 9534 characters here, the "Not here" line last and lost).
const mcpInstructionsMax = 4096

// mcpFit joins the head (intro, rules, devices, what is not here), always
// kept whole, and as many task lines as fit under mcpInstructionsMax, the
// last line then saying how many more the guide tool has.
func mcpFit(head, tasks []string) string {
	text := strings.Join(head, "\n")
	more := func(n int) string { return fmt.Sprintf("\n  ... %d more: the guide tool (lmice guide)", n) }
	for i, t := range tasks {
		tail := ""
		if i < len(tasks)-1 {
			tail = more(len(tasks) - i - 1)
		}
		if len(text)+1+len(t)+len(tail) > mcpInstructionsMax {
			return text + more(len(tasks)-i)
		}
		text += "\n" + t
	}
	return text
}

// mcpGoOnlyGuide is lmice guide on a Go-only machine, as runGuide shows it.
func mcpGoOnlyGuide() Guide {
	g := windowsGuide()
	if !platform.NativeWindows {
		g = macGuide()
	}
	if rule, fleets := fleetGuide(); rule != "" {
		for i := range g.Tasks {
			g.Tasks[i].Command = guideInFleets(g.Tasks[i].Command, fleets)
		}
		g.Rules = append([]string{rule}, g.Rules...)
	}
	return g
}

// mcpProgram is the lmice a tool runs. On Linux the lmice on PATH, looked
// up at each call (a roll moves ~/.local/bin/lmice to the new version, and
// removes old ones later, so this process's own folder can be gone), else
// the one beside this program. On a Go-only machine this program as it was
// started: that path, or a bare name looked up on PATH as the client looked
// it up, else this program's own file.
var mcpProgram = func() string {
	if !platform.GoOnly() {
		if path, err := exec.LookPath("lmice"); err == nil {
			return path
		}
		return lmiceBinary()
	}
	started := os.Args[0]
	if filepath.IsAbs(started) {
		if info, err := os.Stat(started); err == nil && !info.IsDir() {
			return started
		}
	} else if filepath.Base(started) == started {
		if path, err := exec.LookPath(started); err == nil {
			return path
		}
	}
	if self, err := os.Executable(); err == nil {
		return self
	}
	return "lmice"
}

// mcpResult is a tools/call answer.
func mcpResult(text string, failed bool) map[string]any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": failed}
}

// call runs one tool.
func (p mcpPlace) call(name string, input map[string]any) map[string]any {
	if p.assistant {
		return p.assistantCall(name, input)
	}
	served, _ := p.tools()
	var tool *mcpTool
	for i := range served {
		if served[i].Name == name {
			tool = &served[i]
		}
	}
	if tool == nil {
		return mcpResult("no tool "+name, true)
	}
	args, err := mcpArgs(name, input)
	if err != nil {
		return mcpResult(err.Error(), true)
	}
	words := []string{}
	if p.fleet != "" {
		words = append(words, p.fleet)
	}
	words = append(words, "--format", "json")
	if tool.Changes {
		// The client asked the person before calling a changing tool
		// (destructiveHint); that is the approval.
		words = append(words, "--yes")
	}
	cmd := exec.Command(mcpProgram(), append(words, args...)...)
	cmd.Env = append(os.Environ(), "LINUXMICE_MCP=1")
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return mcpResult("could not run lmice: "+err.Error(), true)
	}
	// No secret reaches the client, whichever tool brought it (redact.go).
	text, n := withholdOutput(stdout.String())
	if errs := stderr.String(); strings.TrimSpace(errs) != "" {
		errs, k := withholdSecrets(errs)
		text += "\n" + errs
		n += k
	}
	if n > 0 {
		text += "\n" + withheldNote(n)
	}
	if len(text) > mcpOutputLimit {
		cut := mcpOutputLimit
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "\n[output cut; ask for one device or use the CLI]"
	}
	// Exit 4 is a look that found something (deps, checkouts), with its
	// whole answer: not an error.
	failed := exit != nil && exit.ExitCode() != 4
	return mcpResult(strings.TrimSpace(text), failed)
}

// mcpToolList is the tools/list answer.
func (p mcpPlace) toolList() map[string]any {
	served, _ := p.tools()
	list := make([]any, 0, len(served))
	for _, t := range served {
		list = append(list, map[string]any{
			"name":        t.Name,
			"description": t.About,
			"inputSchema": mcpSchema(t),
			"annotations": map[string]any{"readOnlyHint": !t.Changes, "destructiveHint": t.Changes, "openWorldHint": false},
		})
	}
	return map[string]any{"tools": list}
}

// mcpRespond answers one message; nil for a notification. place is read
// once per server, when a method first needs it.
func mcpRespond(line string, place func() mcpPlace) any {
	var request struct {
		ID     json.RawMessage `json:"id"`
		Method *string         `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	decoder := json.NewDecoder(strings.NewReader(line))
	decoder.UseNumber()
	if err := decoder.Decode(&request); err != nil {
		return map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "not JSON: " + err.Error()}}
	}
	notification := len(request.ID) == 0 || string(request.ID) == "null"
	if request.Method == nil {
		if notification {
			return nil
		}
		return map[string]any{"jsonrpc": "2.0", "id": request.ID, "error": map[string]any{"code": -32600, "message": "no method"}}
	}
	var params map[string]any
	if len(request.Params) > 0 {
		d := json.NewDecoder(strings.NewReader(string(request.Params)))
		d.UseNumber()
		_ = d.Decode(&params)
	}
	var result any
	switch method := *request.Method; method {
	case "initialize":
		version, ok := params["protocolVersion"].(string)
		if !ok {
			version = mcpProtocol
		}
		p := place()
		_, missing := p.tools()
		result = map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "linuxmice", "version": Version},
			"instructions":    p.instructions(missing),
		}
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result = place().toolList()
	case "tools/call":
		if notification {
			return nil
		}
		name, _ := params["name"].(string)
		input, valid := params["arguments"].(map[string]any)
		if place().assistant && params["arguments"] != nil && !valid {
			result = mcpResult("invalid arguments", true)
			break
		}
		if input == nil {
			input = map[string]any{}
		}
		result = place().call(name, input)
	default:
		if notification {
			return nil
		}
		return map[string]any{"jsonrpc": "2.0", "id": request.ID, "error": map[string]any{"code": -32601, "message": "no method " + method}}
	}
	if notification {
		return nil
	}
	return map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result}
}

// serveMCP answers each line of in on out until in closes.
func serveMCP(in io.Reader, out io.Writer) error {
	return serveMCPAt(in, out, sync.OnceValue(readMCPPlace))
}

func serveMCPAt(in io.Reader, out io.Writer, place func() mcpPlace) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64<<10), mcpLineLimit)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		reply := mcpRespond(line, place)
		if reply == nil {
			continue
		}
		raw, err := json.Marshal(reply)
		if err != nil {
			return err
		}
		if _, err := out.Write(append(raw, '\n')); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// cmdMcp is `lmice mcp` in the command table (main.go): its help and how it runs.
var cmdMcp = Command{
	// One server for every system (mcp.go); on Linux the Rust lmice
	// hands `lmice mcp` to here when lmice-go is installed.
	Name:    "mcp",
	About:   "lmice as an MCP server for an AI agent's client on this machine: JSON-RPC on stdin and stdout, each tool one lmice command run here with -o json; a tool that changes something is marked so the agent's client asks the person first, and that approval is its -y; a tool whose command cannot run here (its module off, or on Windows and macOS a command this lmice lacks and no fleet it reaches takes) is left out, and the server's instructions say which; mcp check starts each agent's MCP entry that runs lmice (Claude Code, Claude Desktop, Codex) as the agent does and says whether it answers MCP's initialize, with the fix when not (exit 4); a start is kept while the entry, the program and this machine's fleets stay the same, at most a day",
	Example: "lmice mcp; claude mcp add -s user lmice -- lmice mcp; lmice mcp check -o json",
	Data:    dataMachine,
	words:   true,
	options: "Options: mcp assistant serves summaries and optional terminal tools with LMICE_ASSISTANT_PROJECT; mcp slot share SLOT, mcp slot receive SLOT (opt into phone messages), mcp slot inbox ID, mcp slot reply REQUEST (stdin), mcp slot off [SLOT]; mcp check: -o json\n",
	run:     runMCP,
	Systems: []string{"windows", "mac"},
}

func runMCP(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "slot" {
		return slotCommand(opts.Rest[1:], os.Stdin, out)
	}
	if len(opts.Rest) == 1 && opts.Rest[0] == "assistant" {
		p := mcpPlace{assistant: true, project: os.Getenv("LMICE_ASSISTANT_PROJECT")}
		return serveMCPAt(os.Stdin, out, func() mcpPlace { return p })
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "check" {
		return runMCPCheck(opts, out)
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice mcp takes no words (%q): it serves on stdin and stdout until they close", opts.Rest[0]))
	}
	return serveMCP(os.Stdin, out)
}
