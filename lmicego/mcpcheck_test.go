package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func init() {
	// An MCP server that never answers.
	standInFakes["mcp-hangs"] = func(standInCall, io.Writer, io.Writer) int {
		time.Sleep(time.Minute)
		return 0
	}
}

// mcpHome is a home of its own with the agents' MCP files in it.
func mcpHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	t.Setenv("LMICE_FLEET", "")
	return home
}

func writeMCPFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

// Every entry that runs lmice is found: Claude Code's (user scope and a
// project's), Claude Desktop's and Codex's; another server is not.
func TestMCPCheckFindsTheEntriesThatRunLmice(t *testing.T) {
	home := mcpHome(t)
	code, desktop, codex := mcpAgentFiles(home)
	exe := filepath.Join(home, "bin", "lmice.exe")
	writeMCPFile(t, code, `{"mcpServers":{"lmice":{"type":"stdio","command":`+jsonString(exe)+`,"args":["mcp"],"env":{}},"other":{"command":"node","args":["x.js"]}},
		"projects":{"/src/app":{"mcpServers":{"fleet":{"command":"lmice","args":["work","mcp"]}}}}}`)
	writeMCPFile(t, desktop[0], `{"mcpServers":{"lmice":{"command":`+jsonString(exe)+`,"args":["mcp"]}}}`)
	writeMCPFile(t, codex, "[mcp_servers.lmice]\ncommand = "+jsonString(exe)+"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"uvx\"\n")
	var got []string
	for _, e := range mcpEntriesHere(home) {
		got = append(got, e.Agent+" "+e.Name+" "+e.Command+" "+strings.Join(e.Args, " "))
	}
	want := []string{
		"Claude Code lmice " + exe + " mcp",
		"Claude Code /src/app: fleet lmice work mcp",
		"Claude Desktop lmice " + exe + " mcp",
		"Codex lmice " + exe + " mcp",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// An entry is started as the agent starts it and asked initialize: an
// answer is a start; a refusal (exit 2 on a machine of several fleets), a
// program that is not there and a server that never answers each fail,
// with the first error line and a fix.
func TestMCPCheckStartsEachEntry(t *testing.T) {
	c := newCompanies(t, "own", "acmefleet")
	refusal := run([]string{"health"}, io.Discard)
	if refusal == nil || !strings.Contains(refusal.Error(), fleetsKeptApart) {
		t.Fatalf("the fleet word's refusal: %v", refusal)
	}
	bin := filepath.Join(c.home, "mcpbin")
	answer := `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"linuxmice"}}}` + "\n"

	ok := standIn(t, bin, "lmice", standInSpec{Answers: []standInAnswer{{When: "mcp", Stdout: "a line that is not JSON\n" + answer}}, Env: []string{"LMICE_ENTRY_ENV"}})
	if err := mcpEntryStart(mcpEntry{Command: ok, Args: []string{"mcp"}, env: map[string]string{"LMICE_ENTRY_ENV": "kept"}}); err != nil {
		t.Fatalf("an answer: %v", err)
	}
	calls := standInCalls(t, bin, "lmice")
	if len(calls) != 1 || strings.Join(calls[0].Args, " ") != "mcp" || !strings.Contains(calls[0].Stdin, `"method":"initialize"`) || calls[0].Env["LMICE_ENTRY_ENV"] != "kept" {
		t.Fatalf("not started as the agent does: %+v", calls)
	}

	refused := standIn(t, bin, "refused", standInSpec{Answers: []standInAnswer{{Stderr: "error: " + refusal.Error() + "\n", Exit: 2}}})
	err := mcpEntryStart(mcpEntry{Agent: "Claude Code", Name: "lmice", Command: refused, Args: []string{"mcp"}})
	if err == nil || !strings.HasPrefix(err.Error(), "exit 2: error: this machine has 2 fleets") {
		t.Fatalf("a refusal: %v", err)
	}
	if fix := mcpFix(mcpEntry{Agent: "Claude Code"}, err.Error()); !strings.Contains(fix, "make them one fleet") || !strings.Contains(fix, `["FLEET", "mcp"]`) {
		t.Fatalf("the refusal's fix: %q", fix)
	}

	err = mcpEntryStart(mcpEntry{Command: filepath.Join(bin, "gone.exe"), Args: []string{"mcp"}})
	if err == nil || !strings.Contains(err.Error(), "is not there") {
		t.Fatalf("a missing program: %v", err)
	}

	wrong := standIn(t, bin, "wrong", standInSays(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no such method"}}`+"\n", 0))
	if err := mcpEntryStart(mcpEntry{Command: wrong}); err == nil || !strings.Contains(err.Error(), "no such method") {
		t.Fatalf("an error answer: %v", err)
	}

	oldWait := mcpCheckWait
	t.Cleanup(func() { mcpCheckWait = oldWait })
	mcpCheckWait = time.Second
	hangs := standIn(t, bin, "hangs", standInSpec{Fake: "mcp-hangs"})
	start := time.Now()
	if err := mcpEntryStart(mcpEntry{Command: hangs, Args: []string{"mcp"}}); err == nil || !strings.Contains(err.Error(), "no answer to initialize within 1s") {
		t.Fatalf("a server that never answers: %v", err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("the check waited %s", took)
	}
}

// A start is kept while the entry, its program and this machine's fleets
// stay the same; a failure is tried again every time; a changed program is
// started again. Attention makes an item of each failure.
func TestMCPCheckKeepsAStart(t *testing.T) {
	home := mcpHome(t)
	code, desktop, _ := mcpAgentFiles(home)
	exe := filepath.Join(home, "bin", "lmice.exe")
	writeMCPFile(t, exe, "a program")
	// A program, as the check finds one on Linux and macOS too: executable.
	if err := os.Chmod(exe, 0o700); err != nil {
		t.Fatal(err)
	}
	writeMCPFile(t, code, `{"mcpServers":{"lmice":{"command":`+jsonString(exe)+`,"args":["mcp"]}}}`)
	writeMCPFile(t, desktop[0], `{"mcpServers":{"lmice":{"command":`+jsonString(filepath.Join(home, "old", "lmice.exe"))+`,"args":["mcp"]}}}`)
	old := mcpEntryStart
	t.Cleanup(func() { mcpEntryStart = old })
	started := map[string]int{}
	mcpEntryStart = func(e mcpEntry) error {
		started[e.Agent]++
		if e.Agent == "Claude Desktop" {
			return errors.New(e.Command + " is not there")
		}
		return nil
	}
	now := time.Now()
	r := mcpCheckAll(home, now)
	if len(r.Entries) != 2 || r.Entries[0].Status != "starts" || r.Entries[0].Cached || r.Entries[1].Status != "fails" || r.Entries[1].Fix == "" {
		t.Fatalf("first: %+v", r.Entries)
	}
	r = mcpCheckAll(home, now.Add(time.Hour))
	if !r.Entries[0].Cached || started["Claude Code"] != 1 || started["Claude Desktop"] != 2 {
		t.Fatalf("second: %+v, started %v", r.Entries, started)
	}
	// What agents setup shows: the last check, nothing started.
	last := mcpCheckLast(home)
	if len(last) != 2 || last[1].Status != "fails" || started["Claude Code"] != 1 {
		t.Fatalf("last: %+v", last)
	}
	// A new lmice.exe is started again.
	later := now.Add(2 * time.Hour)
	if err := os.Chtimes(exe, later, later); err != nil {
		t.Fatal(err)
	}
	if r = mcpCheckAll(home, now.Add(2*time.Hour)); r.Entries[0].Cached || started["Claude Code"] != 2 {
		t.Fatalf("a new program: %+v, started %v", r.Entries, started)
	}
	// And a start older than a day.
	if r = mcpCheckAll(home, now.Add(27*time.Hour)); r.Entries[0].Cached || started["Claude Code"] != 3 {
		t.Fatalf("a day later: %+v, started %v", r.Entries, started)
	}

	raw, _ := json.Marshal(r)
	items, detail, err := mcpCheckItems(raw)
	if err != nil || len(items) != 1 || items[0].Severity != "warn" || !strings.Contains(items[0].Title, "Claude Desktop's lmice MCP entry does not start") || !strings.Contains(items[0].Detail, desktop[0]) || detail != "2 lmice MCP entr(ies), 1 start" {
		t.Fatalf("items %+v, %q, %v", items, detail, err)
	}
	var out bytes.Buffer
	if err := run([]string{"mcp", "check"}, &out); err != cli.ErrFound || !strings.Contains(out.String(), "Fix: ") {
		t.Fatalf("lmice mcp check: %v\n%s", err, out.String())
	}
}

// lmice agents setup shows an entry in place that did not start at its
// last check, with its fix, and starts nothing itself.
func TestAgentsSetupSaysAnEntryDidNotStart(t *testing.T) {
	b := newAgentsBox(t)
	if _, err := b.setup(t, "-y"); err != nil {
		t.Fatal(err)
	}
	old := mcpEntryStart
	t.Cleanup(func() { mcpEntryStart = old })
	mcpEntryStart = func(mcpEntry) error { return errors.New("exit 3: it broke") }
	mcpCheckAll(b.home, time.Now())
	mcpEntryStart = func(mcpEntry) error { t.Error("agents setup started an entry"); return nil }
	plan, err := b.setup(t)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range plan.Steps {
		if s.Kind == "mcp" && s.Name == "Claude Code" {
			found = s.Status == "ok" && strings.Contains(s.Why, "did not start at its last check") && strings.Contains(s.Why, "exit 3: it broke")
		}
	}
	if !found || !strings.Contains(strings.Join(plan.Next, "\n"), "Claude Code's lmice MCP entry does not start: lmice agents setup -y") {
		t.Fatalf("steps %+v\nnext %q", plan.Steps, plan.Next)
	}
}

// The Store app of Claude Desktop reads the settings file in its own data
// folder and leaves an old one in %APPDATA%: both are named, the one it
// reads first; without that folder only %APPDATA%'s, there or not.
func TestClaudeDesktopFilesNamesTheStoreAppsOwn(t *testing.T) {
	home := t.TempDir()
	roaming := filepath.Join(home, "AppData", "Roaming")
	old := filepath.Join(roaming, "Claude", "claude_desktop_config.json")
	same := func(want ...string) {
		t.Helper()
		if got := claudeDesktopFiles(home, roaming); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("files:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	same(old)
	data := filepath.Join(home, "AppData", "Local", "Claude-Data")
	store := filepath.Join(data, "claude_abc123", "claude_desktop_config.json")
	writeMCPFile(t, store, "{}")
	writeMCPFile(t, filepath.Join(data, "README.txt"), "x")
	writeMCPFile(t, filepath.Join(data, "other", "claude_desktop_config.json"), "{}")
	same(store)
	writeMCPFile(t, old, "{}")
	same(store, old)
}

// The entry the Store app starts is checked: one that fails there shows
// although the old file's starts.
func TestMCPCheckReadsTheStoreAppsEntry(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the Store app's folder is Windows'")
	}
	home := mcpHome(t)
	store := filepath.Join(home, "AppData", "Local", "Claude-Data", "claude_abc123", "claude_desktop_config.json")
	old := filepath.Join(home, "AppData", "Roaming", "Claude", "claude_desktop_config.json")
	writeMCPFile(t, store, `{"mcpServers":{"lmice":{"command":"lmice.exe","args":["gone","mcp"]}}}`)
	writeMCPFile(t, old, `{"mcpServers":{"lmice":{"command":"lmice.exe","args":["mcp"]}}}`)
	was := mcpEntryStart
	t.Cleanup(func() { mcpEntryStart = was })
	mcpEntryStart = func(e mcpEntry) error {
		if e.Args[0] != "mcp" {
			return errors.New("exit 2")
		}
		return nil
	}
	r := mcpCheckAll(home, time.Now())
	if len(r.Entries) != 2 || r.Entries[0].File != store || r.Entries[0].Status != "fails" || r.Entries[1].File != old || r.Entries[1].Status != "starts" {
		t.Fatalf("%+v", r.Entries)
	}
}
