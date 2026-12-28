package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A PC's answer shaped like the case it was built for: a preview server a
// coding agent's shell started on every address, a python.exe rule made by
// Windows' prompt for Private and Public, the Wi-Fi Public; beside it
// Windows' own listeners, the SSH server lmice sets up, and a VPN's rule
// for its own address.
const windowsPortsSample = "port=tcp|0.0.0.0:8791|python|5100\r\n" +
	"port=tcp|[::]:8791|python|5100\r\n" +
	"port=tcp|127.0.0.1:8080|python|5200\r\n" +
	"port=tcp|[::]:445|System|4\r\n" +
	"port=tcp|0.0.0.0:22|sshd|3300\r\n" +
	"port=udp|0.0.0.0:41641|tailscaled|3400\r\n" +
	"port=tcp|0.0.0.0:135|svchost|900\r\n" +
	"windows_firewall=Domain on, Private on, Public on; incoming blocked unless a rule allows it\r\n" +
	"fwprofile=Domain|1|0|2\r\nfwprofile=Private|1|0|2\r\nfwprofile=Public|1|0|2\r\n" +
	"netprofile=Wi-Fi|0\r\nnetprofile=Tailscale|1\r\n" +
	"lproc=5100|5000|1796630400|C:\\Users\\u\\py\\python.exe|python.exe|python -m http.server 8791 --token ghp_abcdefghijklmnopqrstuvwxyz0123456789\r\n" +
	"lproc=5000|4900|1796630390|C:\\Program Files\\Git\\usr\\bin\\bash.exe|bash.exe|bash -c 'python -m http.server 8791'\r\n" +
	"lproc=4900|4000|1796620000|C:\\Users\\u\\AppData\\Local\\claude\\claude.exe|claude.exe|claude\r\n" +
	"lproc=4|0|1796600000||System|\r\n" +
	"lproc=3300|700|1796600010||sshd.exe|\r\n" +
	"lproc=3400|700|1796600010||tailscaled.exe|\r\n" +
	"lproc=900|700|1796600010||svchost.exe|\r\n" +
	"lsvc=900|RpcSs\r\n" +
	"fwrule=local|TCP Query User{1}C:\\users\\u\\py\\python.exe|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|Profile=Public|App=C:\\users\\u\\py\\python.exe|Name=python.exe|Desc=python.exe|\r\n" +
	"fwrule=local|FPS-SMB-In-TCP|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|LPort=445|App=System|Name=@FirewallAPI.dll,-28502|EmbedCtxt=@FirewallAPI.dll,-28502|\r\n" +
	"fwrule=local|OpenSSH-Server-In-TCP|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=22|App=%SystemRoot%\\system32\\OpenSSH\\sshd.exe|Name=OpenSSH Server (sshd)|RA4=10.78.0.0/24|\r\n" +
	"fwrule=local|{T1}|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|App=C:\\Program Files\\Tailscale\\tailscaled.exe|Name=Tailscale-Process|\r\n" +
	"fwrule=local|{T2}|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Domain|Profile=Private|LA4=100.64.0.7|Name=Tailscale-In|\r\n" +
	"fwrule=local|RPC-EPMap|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=RPC-EPMap|Svc=RpcSs|Name=@FirewallAPI.dll,-1|\r\n" +
	"fwrule=local|{CODEX}|v2.33|Action=Block|Active=TRUE|Dir=In|RA4=0.0.0.0-126.255.255.255|Name=sandbox block|LUAuth=O:LSD:(A;;CC;;;S-1-5-21-1-2-3-1004)|\r\n" +
	"fwenv=SystemRoot|C:\\WINDOWS\r\n"

func portByKey(r PortsReport, proto string, port uint16, address string) Port {
	for _, p := range r.Ports {
		if p.Proto == proto && p.Port == port && p.Address == address {
			return p
		}
	}
	return Port{}
}

func TestAWindowsListenerLetInIsNamedWithItsProcess(t *testing.T) {
	r := parsePorts("pc", windowsPortsSample)
	if len(r.Networks) != 2 || r.Networks[0].Interface != "Wi-Fi" || r.Networks[0].Profile != "Public" || r.Networks[0].Addresses != nil {
		t.Fatalf("networks %+v", r.Networks)
	}
	py := portByKey(r, "tcp", 8791, "0.0.0.0")
	if py.PID != 5100 || strings.Join(py.LetIn, ",") != "Domain,Private,Public" || py.Expected != "" || py.Owner == nil {
		t.Fatalf("python: %+v", py)
	}
	if strings.Join(py.LetInBy, "; ") != "Tailscale-In (Domain, Private) to 100.64.0.7; python.exe (Private, Public)" {
		t.Errorf("let in by %q", py.LetInBy)
	}
	o := py.Owner
	if o.Agent != "Claude Code" || strings.Join(o.Chain, " < ") != "bash.exe 5000 < claude.exe 4900" || o.Started != 1796630400 {
		t.Errorf("owner %+v", o)
	}
	if strings.Contains(o.CommandLine, "ghp_") || o.CommandLine != "python -m http.server 8791 --token ***" {
		t.Errorf("command line %q", o.CommandLine)
	}
	if open, own := letInNow(py, r.Networks, []netip.Prefix{tailnetPrefix}); len(open) != 2 || open[0].Profile != "Public" || own != nil {
		t.Errorf("let in on Public with the Wi-Fi Public: %+v %+v", open, own)
	}
	// One rule unlimited: no limits; the Tailscale-In rule alone is.
	if py.LetInLimits != nil {
		t.Errorf("limits %+v", py.LetInLimits)
	}
	// Loopback is never judged; the expected ones say why.
	if lo := portByKey(r, "tcp", 8080, "127.0.0.1"); len(lo.LetIn) != 0 || lo.Owner != nil {
		t.Errorf("loopback judged: %+v", lo)
	}
	for _, c := range []struct {
		proto, address string
		port           uint16
		want           string
	}{
		{"tcp", "[::]", 445, "file sharing"},
		{"tcp", "0.0.0.0", 22, "SSH server lmice sets up"},
		{"udp", "0.0.0.0", 41641, "Tailscale"},
		{"tcp", "0.0.0.0", 135, "a Windows service"},
	} {
		if p := portByKey(r, c.proto, c.port, c.address); len(p.LetIn) == 0 || !strings.Contains(p.Expected, c.want) {
			t.Errorf("%d: let in %v, expected %q", c.port, p.LetIn, p.Expected)
		}
	}
	text := textPorts(r)
	for _, want := range []string{"connected now: Wi-Fi Public, Tailscale Private", "! 8791/tcp on 0.0.0.0 (python): let in on Domain, Private, Public", "started by a coding agent's shell (Claude Code)", "- 445/tcp on [::] (System): let in on Domain, Private (expected"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestWindowsFirewallStatesAndBlocks(t *testing.T) {
	base := "port=tcp|0.0.0.0:3000|node|77\nwindows_firewall=x\nlproc=77|1|100|C:\\n\\node.exe|node.exe|node server.js\n"
	for _, c := range []struct {
		name, facts, want string
	}{
		{"no rule", "", ""},
		{"firewall off for Public", "fwprofile=Public|0|0|2\n", "Public"},
		{"Private lets all in", "fwprofile=Private|1|2|2\n", "Private"},
		{"a rule for the program", "fwrule=local|N|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Private|App=C:\\n\\node.exe|Name=Node|\n", "Private"},
		{"a whole block over it", "fwrule=local|N|v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\\n\\node.exe|Name=Node|\nfwrule=local|B|v2.33|Action=Block|Active=TRUE|Dir=In|Profile=Public|App=C:\\n\\node.exe|Name=Node|\n", "Domain,Private"},
		{"a block for one address leaves it in", "fwrule=local|N|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Public|LPort=3000|Name=Dev|\nfwrule=local|B|v2.33|Action=Block|Active=TRUE|Dir=In|RA4=192.0.2.1|Name=One|\n", "Public"},
		{"a policy ignores local rules", "fwprofile=Public|1|0|0\nfwrule=local|N|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Public|LPort=3000|Name=Dev|\nfwrule=policy|P|v2.33|Action=Allow|Active=TRUE|Dir=In|Profile=Domain|LPort=2000-4000|Name=GPO|\n", "Domain"},
		{"other port, protocol, program, keyword or package", "fwrule=local|A|v2.33|Action=Allow|Active=TRUE|Dir=In|LPort=3001|Name=A|\nfwrule=local|B|v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Name=B|\nfwrule=local|C|v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\\other.exe|Name=C|\nfwrule=local|D|v2.33|Action=Allow|Active=TRUE|Dir=In|TTK2_27=UPnP|Name=D|\nfwrule=local|E|v2.33|Action=Allow|Active=TRUE|Dir=In|PFN=Some.App_123|Name=E|\n", ""},
		{"odd lines read as nothing", "fwrule=local|no version here\nfwrule=local|X|v2.33|Action=Maybe|Dir=In|\nfwprofile=Public|x\nfwprofile=Other|0|0|0\nnetprofile=Wi-Fi|9\nlproc=bad|1|2|p|n|l\nlsvc=x|y\n", ""},
	} {
		r := parsePorts("pc", base+c.facts)
		if got := strings.Join(r.Ports[0].LetIn, ","); got != c.want {
			t.Errorf("%s: let in on %q, want %q (%v)", c.name, got, c.want, r.Ports[0].LetInBy)
		}
	}
}

// A Windows port line keeps its process id; a Linux one (three fields) and
// a fourth field that is no number read as before.
func TestPortLinesWithAndWithoutAProcessID(t *testing.T) {
	r := parsePorts("pc", "port=tcp|0.0.0.0:1|a|12\nport=tcp|0.0.0.0:2|b\nport=tcp|0.0.0.0:3|c|d\n")
	if r.Ports[0].PID != 12 || r.Ports[0].Process != "a" || r.Ports[1].PID != 0 || r.Ports[1].Process != "b" || r.Ports[2].Process != "c|d" {
		t.Fatalf("%+v", r.Ports)
	}
	if len(r.Ports[0].LetIn) != 0 || r.Networks != nil {
		t.Error("judged without Windows' firewall")
	}
}

func TestTheExpectedListIsOwnedInOnePlace(t *testing.T) {
	own := fwRule{ID: "FPS", Name: "@FirewallAPI.dll,-1"}
	mine := fwRule{ID: "{X}", Name: "My SMB", App: "System"}
	vpn := fwRule{ID: "{V}", Name: "Tailscale-In", Local: []string{"100.64.0.7"}}
	for _, c := range []struct {
		p     Port
		rules []fwRule
		want  bool
	}{
		{Port{Proto: "tcp", Port: 445, Process: "System"}, []fwRule{own}, true},
		{Port{Proto: "tcp", Port: 445, Process: "System"}, []fwRule{own, vpn}, true},
		{Port{Proto: "tcp", Port: 445, Process: "System"}, []fwRule{own, mine}, false},
		{Port{Proto: "tcp", Port: 22, Process: "sshd"}, []fwRule{{ID: "OpenSSH-Server-In-TCP"}}, true},
		{Port{Proto: "tcp", Port: 22, Process: "sshd"}, []fwRule{{ID: "Some other", Ports: []string{"22"}}}, false},
		{Port{Proto: "tcp", Port: 2222, Process: "sshd"}, []fwRule{{ID: "OpenSSH-Server-In-TCP"}}, false},
		{Port{Proto: "udp", Port: 5353, Process: "brave"}, []fwRule{{ID: "B"}}, true},
		{Port{Proto: "tcp", Port: 5353, Process: "brave"}, []fwRule{{ID: "B"}}, false},
		{Port{Proto: "tcp", Port: 8000, Process: "python"}, []fwRule{own}, false},
		{Port{Proto: "udp", Port: 51820, Process: "wireguard"}, []fwRule{{ID: "W"}}, true},
		{Port{Proto: "tcp", Port: 80, Process: "svchost"}, []fwRule{{ID: "HNS", Name: "HNS Container Networking - DNS"}}, true},
	} {
		if got := windowsExpected(c.p, c.rules) != ""; got != c.want {
			t.Errorf("%s %d/%s by %v: expected %v, want %v", c.p.Process, c.p.Port, c.p.Proto, c.rules, got, c.want)
		}
	}
}

func TestSafeCommandLineHidesWhatLooksSecret(t *testing.T) {
	for in, want := range map[string]string{
		`python -m http.server 8791`:                              `python -m http.server 8791`,
		`node app.js --password hunter2 --port 3000`:              `node app.js --password *** --port 3000`,
		`node app.js --api-key=abc123`:                            `node app.js --api-key=***`,
		`set API_TOKEN=abc && run`:                                `set API_TOKEN=*** && run`,
		`git clone https://user:pw@example.com/r.git`:             `git clone https://***@example.com/r.git`,
		`tool sk-abcdef0123456789`:                                `tool ***`,
		`tool eyJhbGciOiJIUzI1NiJ9.e30.x`:                         `tool ***`,
		`tool Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdo`:           `tool ***`,
		`"C:\Program Files\x\x.exe"   --flag   C:\some\long\path`: `"C:\Program Files\x\x.exe" --flag C:\some\long\path`,
		`app.exe /password:abc`:                                   `app.exe /password:***`,
		`app --token`:                                             `app --token`,
	} {
		if got := safeCommandLine(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := safeCommandLine(strings.Repeat("a ", 200)); len(got) != 200 || !strings.HasSuffix(got, "...") {
		t.Errorf("not cut: %d", len(got))
	}
}

func TestInterpretersAreKnownByNameAndPath(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Python312\python.exe`: "python", "python3.12": "python", "node.exe": "node", `C:\x\Java.EXE`: "java",
		"notepad.exe": "", "": "", "python-helper.exe": "", `C:\x\dotnet.exe`: "dotnet",
	} {
		if got := interpreterOf(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestACodingAgentsShellIsFoundByChainOrVariables(t *testing.T) {
	tbl := procTable{
		1:  {PID: 1, Name: "claude.exe", Started: 10},
		2:  {PID: 2, Parent: 1, Name: "bash.exe", Started: 20},
		3:  {PID: 3, Parent: 2, Name: "python.exe", Started: 30},
		4:  {PID: 4, Parent: 1, Name: "node.exe", Started: 20, Line: "mcp-server.js"},
		5:  {PID: 5, Parent: 99, Name: "python.exe", Started: 40, AgentEnv: "Claude Code", AgentPID: 1},
		6:  {PID: 6, Parent: 98, Name: "python.exe", Started: 40, AgentEnv: "Claude Code", AgentPID: 97},
		7:  {PID: 7, Parent: 8, Name: "python.exe", Started: 5},
		8:  {PID: 8, Parent: 1, Name: "bash.exe", Started: 50}, // took an older id: not its parent
		9:  {PID: 9, Parent: 10, Name: "bash.exe", Started: 60},
		10: {PID: 10, Name: "node.exe", Path: `C:\npm\node_modules\@openai\codex\bin\codex.js`, Started: 55},
		11: {PID: 11, Parent: 3, Name: "codex.exe", Started: 70},
		12: {PID: 12, Name: "explorer.exe", Started: 1},
		13: {PID: 13, Parent: 12, Name: "cmd.exe", Started: 2},
		// The desktop app: its Terminal panel's shell is the person's, its
		// agent's shell the agent's.
		20: {PID: 20, Name: "claude.exe", Path: `C:\Program Files\WindowsApps\Claude_1\app\claude.exe`, Started: 1},
		21: {PID: 21, Parent: 20, Name: "claude.exe", Line: `claude.exe --type=utility --utility-sub-type=node.mojom.NodeService`, Started: 2},
		22: {PID: 22, Parent: 21, Name: "powershell.exe", Line: "powershell.exe -NoProfile -NoExit", Started: 3},
		23: {PID: 23, Parent: 21, Name: "claude.exe", Path: `C:\Users\u\AppData\Local\Claude-Data\x\claude-code\2.1\claude.exe`, Line: "claude.exe --output-format stream-json", Started: 3},
		24: {PID: 24, Parent: 23, Name: "bash.exe", Started: 4},
		25: {PID: 25, Parent: 22, Name: "python.exe", Started: 5},
	}
	for pid, want := range map[uint32]string{3: "Claude Code|true|1", 2: "Claude Code|true|1", 4: "|false|0", 5: "Claude Code|true|1", 6: "Claude Code|false|97", 7: "|false|0", 9: "Codex|true|10", 1: "|false|0", 11: "|false|0", 13: "|false|0", 404: "|false|0", 22: "|false|0", 25: "|false|0", 24: "Claude Code|true|23"} {
		agent, running, agentPID := tbl.agentShellOf(pid)
		if got := fmt.Sprintf("%s|%v|%d", agent, running, agentPID); got != want {
			t.Errorf("%d: %s, want %s", pid, got, want)
		}
	}
}

func TestOwnerTextAndAge(t *testing.T) {
	now := time.Unix(1796630400+11*3600, 0)
	o := PortOwner{PID: 5100, Started: 1796630400, Agent: "Claude Code", Chain: []string{"bash.exe 5000"}, CommandLine: "python -m http.server"}
	text := ownerText(o, now)
	for _, want := range []string{"process 5100", "(11 h ago)", "started by a coding agent's shell (Claude Code)", "under bash.exe 5000", "command line: python -m http.server"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q lacks %q", text, want)
		}
	}
	for d, want := range map[time.Duration]string{5 * time.Minute: "5 min", 3 * time.Hour: "3 h", 72 * time.Hour: "3 days"} {
		if got := roundAge(d); got != want {
			t.Errorf("%v: %s", d, got)
		}
	}
}
