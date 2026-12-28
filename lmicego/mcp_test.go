package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/platform"
)

// fakeMCPLmice is an lmice of the test's own (a stand-in): it answers
// modules and guide as given, any other call {"ok":true} and a warning on
// stderr, with the exit code exit sets. HOME is the test's own, and this
// machine's real lmice is never run.
func fakeMCPLmice(t *testing.T, modules, guide string) *mcpLmice {
	t.Helper()
	dir := t.TempDir()
	setTestHome(t, filepath.Join(dir, "home"))
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	f := &mcpLmice{t: t, bin: dir, modules: modules, guide: guide}
	program := f.exit(0)
	oldProgram, oldWin, oldMac := mcpProgram, platform.NativeWindows, platform.NativeMac
	mcpProgram = func() string { return program }
	platform.NativeWindows, platform.NativeMac = false, false
	t.Cleanup(func() { mcpProgram, platform.NativeWindows, platform.NativeMac = oldProgram, oldWin, oldMac })
	return f
}

type mcpLmice struct {
	t              *testing.T
	bin            string
	modules, guide string
	seen           int
}

// exit sets the exit code of a call other than modules and guide.
func (f *mcpLmice) exit(code int) string {
	return standIn(f.t, f.bin, "lmice", standInSpec{Env: []string{"LINUXMICE_MCP"}, Answers: []standInAnswer{
		{When: "modules --format json", Stdout: f.modules},
		{When: "guide --format json", Stdout: f.guide},
		{Stdout: "{\"ok\":true}\n", Stderr: "a warning\n", Exit: code},
	}})
}

// mark forgets the calls so far for last.
func (f *mcpLmice) mark() { f.seen = len(standInCalls(f.t, f.bin, "lmice")) }

// last is the words of the last call other than modules and guide since
// mark, one per line ("" for none), and its LINUXMICE_MCP.
func (f *mcpLmice) last() (words, mcpEnv string) {
	calls := standInCalls(f.t, f.bin, "lmice")
	for i := len(calls) - 1; i >= f.seen; i-- {
		if line := strings.Join(calls[i].Args, " "); line == "modules --format json" || line == "guide --format json" {
			continue
		}
		return strings.Join(calls[i].Args, "\n") + "\n", calls[i].Env["LINUXMICE_MCP"]
	}
	return "", ""
}

const mcpModulesAllOn = `{"modules":[{"id":"router","on":true,"commands":["router","lan"]},{"id":"vault","on":true,"commands":["vault"]}]}`

const mcpGuideJSON = `{"devices":[["server1","The server"],["laptop1","A laptop"]],"modules_off":[],"rules":["Read first.","-o json always."],"data_stays":["laptop1"]}`

// mcpAsk sends lines to a fresh server and returns its replies.
func mcpAsk(t *testing.T, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := serveMCP(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var replies []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var reply map[string]any
		if err := json.Unmarshal([]byte(line), &reply); err != nil {
			t.Fatalf("not JSON: %s", line)
		}
		replies = append(replies, reply)
	}
	return replies
}

func mcpToolNames(reply map[string]any) []string {
	var names []string
	for _, tool := range reply["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	return names
}

func TestMCPInitializeAnswersWithTheFleetsGuide(t *testing.T) {
	fakeMCPLmice(t, mcpModulesAllOn, mcpGuideJSON)
	replies := mcpAsk(t,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"two","method":"initialize"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
	)
	if len(replies) != 3 {
		t.Fatalf("a notification is not answered: %v", replies)
	}
	result := replies[0]["result"].(map[string]any)
	if result["protocolVersion"] != "2025-03-26" || result["serverInfo"].(map[string]any)["name"] != "linuxmice" {
		t.Fatalf("%v", result)
	}
	if replies[1]["id"] != "two" || replies[1]["result"].(map[string]any)["protocolVersion"] != mcpProtocol {
		t.Fatalf("the default protocol: %v", replies[1])
	}
	text := result["instructions"].(string)
	for _, want := range []string{
		mcpIntro,
		"Rules:\n  - Read first.\n  - -o json always.\n\nDevices:\n",
		"  server1      The server\n",
		"  laptop1      A laptop (its data stays on it: data = \"local\")\n",
		"  What needs attention                   lmice attention\n",
		"  A password or token, unseen            lmice vault; lmice vault http VAULT/NAME URL",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("instructions lack %q:\n%s", want, text)
		}
	}
	if len(replies[2]["result"].(map[string]any)) != 0 {
		t.Errorf("ping: %v", replies[2])
	}
}

func TestMCPToolListUnfilteredAndFilteredByModule(t *testing.T) {
	fakeMCPLmice(t, mcpModulesAllOn, mcpGuideJSON)
	all := mcpToolNames(mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)[0])
	if len(all) != len(mcpTools) || len(all) != 42 {
		t.Fatalf("every tool with every module on: %d %v", len(all), all)
	}
	reply := mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)[0]
	for _, tool := range reply["result"].(map[string]any)["tools"].([]any) {
		tool := tool.(map[string]any)
		if tool["name"] == "service_restart" {
			if tool["annotations"].(map[string]any)["destructiveHint"] != true {
				t.Error("service_restart changes something")
			}
			if req := tool["inputSchema"].(map[string]any)["required"].([]any); len(req) != 1 || req[0] != "name" {
				t.Errorf("required: %v", req)
			}
		}
		if tool["name"] == "guide" && tool["inputSchema"].(map[string]any)["required"] == nil {
			t.Error("required is a list, also when empty")
		}
	}

	// The router module off: its commands' tools are left out, and the
	// guide's own line names the module.
	fakeMCPLmice(t, strings.Replace(mcpModulesAllOn, `"router","on":true`, `"router","on":false`, 1),
		strings.Replace(mcpGuideJSON, `"modules_off":[]`, `"modules_off":["router"]`, 1))
	replies := mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","id":2,"method":"initialize"}`)
	some := mcpToolNames(replies[0])
	for _, gone := range []string{"router", "router_history", "lan"} {
		if slices.Contains(some, gone) {
			t.Errorf("%s is served with its module off", gone)
		}
	}
	if len(some) != 39 || !slices.Contains(some, "vault_http") {
		t.Errorf("%d %v", len(some), some)
	}
	if text := replies[1]["result"].(map[string]any)["instructions"].(string); !strings.Contains(text, "  - Modules off here: router (lmice modules on ID).") {
		t.Errorf("%s", text)
	}
	call := mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"router","arguments":{}}}`)[0]
	if r := call["result"].(map[string]any); r["isError"] != true {
		t.Errorf("a tool left out is not called: %v", r)
	}
}

func TestMCPOnWindowsServesWhatLmiceExeRuns(t *testing.T) {
	notAskedFromElsewhere(t)
	fakeMCPLmice(t, "", "")
	platform.NativeWindows = true
	replies := mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","id":2,"method":"initialize"}`)
	names := mcpToolNames(replies[0])
	// fleet_file too: lmice-go reads the fleet file itself on every system
	// (fleetfile.go, ADR 0132 step 1).
	for _, here := range []string{"guide", "health", "tweaks", "services", "service_logs", "inventory", "hardware", "fleet_exec", "fleet_file", "lmice"} {
		if !slices.Contains(names, here) {
			t.Errorf("%s is lmice.exe's and left out: %v", here, names)
		}
	}
	for _, gone := range []string{"attention", "fleet_apply", "vault_http", "tailnet", "router"} {
		if slices.Contains(names, gone) {
			t.Errorf("%s is not lmice.exe's and is served", gone)
		}
	}
	text := replies[1]["result"].(map[string]any)["instructions"].(string)
	var notHere string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Not here:") {
			notHere = line
		}
	}
	for _, want := range []string{"lmice for Windows (lmice.exe) has no", "lmice attention", "lmice fleet apply", "lmice vault http", "reaches no fleet"} {
		if !strings.Contains(notHere, want) {
			t.Errorf("the one line lacks %q: %q", want, notHere)
		}
	}
	if !strings.Contains(text, "lmice health") || !strings.Contains(text, "Devices:\n  ") {
		t.Errorf("the PC's own guide and itself as its device:\n%s", text)
	}
	t.Logf("lmice.exe alone: %d of %d tools", len(names), len(mcpTools))

	// A PC that reaches a fleet passes the rest to the fleet's whole lmice
	// (reach.go), except what works only where it runs (guard).
	served, missing := mcpPlace{reaches: true}.tools()
	var reached []string
	for _, tool := range served {
		reached = append(reached, tool.Name)
	}
	if !slices.Contains(reached, "attention") || !slices.Contains(reached, "vault_http") || slices.Contains(reached, "guard") || !slices.Contains(missing, "lmice guard") {
		t.Errorf("%v; missing %v", reached, missing)
	}
	t.Logf("lmice.exe reaching a fleet: %d of %d tools", len(reached), len(mcpTools))
}

func TestMCPToolCallsPassArgumentsAsWords(t *testing.T) {
	lmice := fakeMCPLmice(t, mcpModulesAllOn, mcpGuideJSON)
	// The last call's words, one per line, or its LINUXMICE_MCP.
	read := func(what string) string {
		words, env := lmice.last()
		if what == "env" {
			return env
		}
		return words
	}
	call := func(params string) map[string]any {
		lmice.mark()
		return mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+params+`}`)[0]["result"].(map[string]any)
	}
	text := func(r map[string]any) string {
		return r["content"].([]any)[0].(map[string]any)["text"].(string)
	}

	r := call(`{"name":"service_logs","arguments":{"name":"selfhost-ntfy","device":"server1","lines":5000}}`)
	if r["isError"] != false || read("args") != "--format\njson\nservices\nlogs\nselfhost-ntfy\n--device\nserver1\n--lines\n2000\n" {
		t.Fatalf("%v %q", r, read("args"))
	}
	if text(r) != "{\"ok\":true}\n\na warning" || read("env") != "1" {
		t.Errorf("stdout, then stderr; LINUXMICE_MCP set: %q %q", text(r), read("env"))
	}
	// A changing tool carries the person's approval.
	call(`{"name":"service_restart","arguments":{"name":"web"}}`)
	if read("args") != "--format\njson\n--yes\nservices\nrestart\nweb\n" {
		t.Errorf("%q", read("args"))
	}
	call(`{"name":"fleet_exec","arguments":{"device":"server2","command":"uptime; df -h"}}`)
	if read("args") != "--format\njson\n--yes\nfleet\nexec\nserver2\n--\nsh\n-c\nuptime; df -h\n" {
		t.Errorf("%q", read("args"))
	}
	call(`{"name":"changes","arguments":{"since":"3d","search":"-y fleet exec"}}`)
	if read("args") != "--format\njson\nchanges\n--since=3d\n--search=-y fleet exec\n" {
		t.Errorf("a search that starts with - is no flag: %q", read("args"))
	}
	call(`{"name":"ssh","arguments":{"fleet":true,"days":1000}}`)
	if read("args") != "--format\njson\nssh\n--fleet\n--days\n365\n" {
		t.Errorf("%q", read("args"))
	}
	call(`{"name":"events","arguments":{"hours":-3}}`)
	if read("args") != "--format\njson\nevents\n" {
		t.Errorf("a negative count is as if not given: %q", read("args"))
	}

	// Refused before lmice runs: a flag, a shell string, a secret that is no
	// VAULT/NAME, a url that is no https address, lmice mcp itself.
	for _, refused := range []string{
		`{"name":"services","arguments":{"device":"--all"}}`,
		`{"name":"service_restart","arguments":{"name":"x; reboot"}}`,
		`{"name":"service_restart","arguments":{}}`,
		`{"name":"health","arguments":{"device":"$(reboot)"}}`,
		`{"name":"health","arguments":{"device":7}}`,
		`{"name":"changes","arguments":{"since":"3 days; reboot"}}`,
		`{"name":"router_history","arguments":{"since":"-y"}}`,
		`{"name":"inventory_compare","arguments":{"a":"x","b":"-d"}}`,
		`{"name":"vault_code","arguments":{"secret":"--all/x"}}`,
		`{"name":"vault_http","arguments":{"secret":"work/token","url":"http://example.org/"}}`,
		`{"name":"vault_http","arguments":{"secret":"work/token","url":"https://example.org/ -k"}}`,
		`{"name":"vault_http","arguments":{"secret":"work/token","url":"https://example.org/","method":"--upload-file"}}`,
		`{"name":"lmice","arguments":{"args":["mcp"]}}`,
		`{"name":"lmice","arguments":{"args":"health --fleet"}}`,
		`{"name":"lmice","arguments":{"args":["health",7]}}`,
	} {
		if r := call(refused); r["isError"] != true || read("args") != "" {
			t.Errorf("%s ran: %v %q", refused, r, read("args"))
		}
	}

	// Exit 4 is a look that found something; any other failure is an error.
	lmice.exit(4)
	if r := call(`{"name":"deps","arguments":{"fleet":true}}`); r["isError"] != false {
		t.Errorf("exit 4: %v", r)
	}
	lmice.exit(1)
	if r := call(`{"name":"deps","arguments":{}}`); r["isError"] != true {
		t.Errorf("exit 1: %v", r)
	}
}

func TestMCPMalformedAndUnknown(t *testing.T) {
	fakeMCPLmice(t, mcpModulesAllOn, mcpGuideJSON)
	replies := mcpAsk(t,
		`{not json`,
		`{"jsonrpc":"2.0","id":5}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"nope","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"health","arguments":"x"}}`,
	)
	if len(replies) != 5 {
		t.Fatalf("%v", replies)
	}
	code := func(r map[string]any) any { return r["error"].(map[string]any)["code"] }
	if code(replies[0]) != float64(-32700) || replies[0]["id"] != nil {
		t.Errorf("not JSON: %v", replies[0])
	}
	if code(replies[1]) != float64(-32600) || code(replies[2]) != float64(-32601) {
		t.Errorf("%v %v", replies[1], replies[2])
	}
	unknown := replies[3]["result"].(map[string]any)
	if unknown["isError"] != true || unknown["content"].([]any)[0].(map[string]any)["text"] != "no tool nope" {
		t.Errorf("%v", unknown)
	}
	if replies[4]["result"].(map[string]any)["isError"] != false {
		t.Errorf("arguments that are no object are none: %v", replies[4])
	}
}

// The server reads what runs here once, when a method first needs it: a
// ping alone asks lmice nothing.
func TestMCPReadsThePlaceOnce(t *testing.T) {
	fakeMCPLmice(t, mcpModulesAllOn, mcpGuideJSON)
	asked := 0
	old := mcpLmiceJSON
	defer func() { mcpLmiceJSON = old }()
	mcpLmiceJSON = func(args ...string) ([]byte, error) {
		asked++
		return old(args...)
	}
	mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if asked != 0 {
		t.Errorf("ping asked lmice %d times", asked)
	}
	mcpAsk(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if asked != 1 {
		t.Errorf("modules read %d times", asked)
	}
}

// A client cuts a server's instructions at 4096 characters (Claude Code),
// so the head stays whole and the task lines stop in time, naming how many
// more the guide tool has.
func TestMCPFitKeepsTheHeadAndStopsUnderTheClientsLimit(t *testing.T) {
	head := []string{"intro", "Rules:", "  - " + strings.Repeat("r", 1000), "Not here: x"}
	var tasks []string
	for i := 0; i < 200; i++ {
		tasks = append(tasks, fmt.Sprintf("  task %03d: lmice do %s", i, strings.Repeat("t", 20)))
	}
	text := mcpFit(head, tasks)
	if len(text) > mcpInstructionsMax {
		t.Fatalf("%d characters, over %d", len(text), mcpInstructionsMax)
	}
	if !strings.HasPrefix(text, strings.Join(head, "\n")+"\n  task 000") {
		t.Errorf("the head is not whole and first:\n%s", text[:200])
	}
	shown := strings.Count(text, "\n  task ")
	if want := fmt.Sprintf("\n  ... %d more: the guide tool (lmice guide)", 200-shown); !strings.HasSuffix(text, want) {
		t.Errorf("the last line is not %q:\n%s", want, text[len(text)-120:])
	}
	if got := mcpFit(head, tasks[:3]); strings.Contains(got, "more:") || strings.Count(got, "\n  task ") != 3 {
		t.Errorf("a short list is shown whole:\n%s", got)
	}
}
