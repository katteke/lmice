package main

// lmice mcp check: does each agent's lmice MCP entry start? The entries
// lmice agents setup writes (Claude Code's ~/.claude.json, Claude
// Desktop's claude_desktop_config.json) and any other entry that runs
// lmice there or in Codex's config.toml are each started as the agent
// starts them (the same command, arguments and environment) and sent MCP's
// initialize; an answer within mcpCheckWait is a start. An agent shows a
// server that ends at once only as "connection closed", so a refusal
// (exit 2 on a machine of several fleets, say) went unseen for days.
// Attention reads it (the source mcp, attentionlocal.go).
//
// A start is kept (mcpCheckFile) by what decides it: the entry, the
// program's size and time, and this machine's fleets; while none of them
// changes, and for at most mcpCheckKeep, it is not started again, so
// Attention's run every 30 minutes costs nothing. A failure is tried again
// every time, so its fix shows at once.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const mcpCheckSchema = "linuxmice.mcp.check.v1"

// mcpCheckWait is how long an entry has to answer initialize; mcpCheckKeep
// how long a start is believed while nothing changed.
var (
	mcpCheckWait = 10 * time.Second
	mcpCheckKeep = 24 * time.Hour
)

// mcpEntry is one MCP server entry that runs lmice.
type mcpEntry struct {
	Agent   string   `json:"agent"`
	File    string   `json:"file"`
	Name    string   `json:"name"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	// env is the entry's own environment, never printed (it may hold a
	// token).
	env map[string]string
}

// MCPCheck is one entry and whether it started.
type MCPCheck struct {
	mcpEntry
	// Status is "starts" or "fails".
	Status string `json:"status"`
	// Cached: the start was kept from an earlier check (nothing changed).
	Cached  bool   `json:"cached,omitempty"`
	Error   string `json:"error,omitempty"`
	Fix     string `json:"fix,omitempty"`
	Checked int64  `json:"checked"`
}

// MCPCheckReport is `lmice mcp check -o json`.
type MCPCheckReport struct {
	Schema  string     `json:"schema_version"`
	Device  string     `json:"device"`
	Entries []MCPCheck `json:"entries"`
}

// claudeDesktopFiles are Claude Desktop's settings files on a Windows PC:
// the one in each data folder of the Store app (claudeDataFolders), which
// that app reads, then %APPDATA%\Claude's, which other installs read. The
// Store app leaves its old one behind there when it moves its data, so that
// one alone says nothing about the entry the app starts. Without a Store
// app's folder %APPDATA%'s is named even when it is not there yet; beside
// one only when it is there.
func claudeDesktopFiles(home, appData string) []string {
	const name = "claude_desktop_config.json"
	var files []string
	for _, dir := range claudeDataFolders(home) {
		files = append(files, filepath.Join(dir, name))
	}
	if old := filepath.Join(appData, "Claude", name); len(files) == 0 || pathExists(old) {
		files = append(files, old)
	}
	return files
}

// claudeDataFolders are the Store app's data folders,
// AppData\Local\Claude-Data\claude_PUBLISHER. Found from the home, not
// LOCALAPPDATA, so a test with a home of its own never reaches the real one.
func claudeDataFolders(home string) []string {
	root := filepath.Join(home, "AppData", "Local", "Claude-Data")
	entries, _ := os.ReadDir(root)
	var out []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), "claude_") {
			out = append(out, filepath.Join(root, e.Name()))
		}
	}
	return out
}

// mcpAgentFiles are the agents' MCP settings files: Claude Code's, Claude
// Desktop's (this system's places) and Codex's.
func mcpAgentFiles(home string) (code string, desktop []string, codex string) {
	code = filepath.Join(home, ".claude.json")
	switch runtime.GOOS {
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		desktop = claudeDesktopFiles(home, appData)
	case "darwin":
		desktop = []string{filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")}
	default:
		desktop = []string{filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")}
	}
	codexHome := os.Getenv("CODEX_HOME")
	if !filepath.IsAbs(codexHome) {
		codexHome = filepath.Join(home, ".codex")
	}
	return code, desktop, filepath.Join(codexHome, "config.toml")
}

// mcpServerJSON is one entry of a JSON settings file's mcpServers.
type mcpServerJSON struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
}

// mcpEntriesHere are the entries that run lmice in the agents' files here;
// a file that is missing or not readable has none.
func mcpEntriesHere(home string) []mcpEntry {
	code, desktop, codex := mcpAgentFiles(home)
	var out []mcpEntry
	add := func(agent, file, name string, s mcpServerJSON) {
		e := mcpEntry{Agent: agent, File: file, Name: name, Command: s.Command, Args: s.Args, env: s.Env}
		if e.Args == nil {
			e.Args = []string{}
		}
		if mcpRunsLmice(e) {
			out = append(out, e)
		}
	}
	addAll := func(agent, file, prefix string, servers map[string]mcpServerJSON) {
		names := make([]string, 0, len(servers))
		for n := range servers {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			add(agent, file, prefix+n, servers[n])
		}
	}
	if raw, err := os.ReadFile(code); err == nil {
		var doc struct {
			Servers  map[string]mcpServerJSON `json:"mcpServers"`
			Projects map[string]struct {
				Servers map[string]mcpServerJSON `json:"mcpServers"`
			} `json:"projects"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			addAll("Claude Code", code, "", doc.Servers)
			projects := make([]string, 0, len(doc.Projects))
			for p := range doc.Projects {
				projects = append(projects, p)
			}
			sort.Strings(projects)
			for _, p := range projects {
				addAll("Claude Code", code, p+": ", doc.Projects[p].Servers)
			}
		}
	}
	for _, file := range desktop {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var doc struct {
			Servers map[string]mcpServerJSON `json:"mcpServers"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			addAll("Claude Desktop", file, "", doc.Servers)
		}
	}
	if raw, err := os.ReadFile(codex); err == nil {
		servers := map[string]mcpServerJSON{}
		table, _ := tomlTable(string(raw))["mcp_servers"].(map[string]any)
		for n, v := range table {
			t, _ := v.(map[string]any)
			s := mcpServerJSON{Env: map[string]string{}}
			s.Command, _ = t["command"].(string)
			list, _ := t["args"].([]any)
			for _, a := range list {
				if w, ok := a.(string); ok {
					s.Args = append(s.Args, w)
				}
			}
			env, _ := t["env"].(map[string]any)
			for k, x := range env {
				if w, ok := x.(string); ok {
					s.Env[k] = w
				}
			}
			servers[n] = s
		}
		addAll("Codex", codex, "", servers)
	}
	return out
}

// mcpRunsLmice: the entry is lmice's (named lmice) or runs lmice.
func mcpRunsLmice(e mcpEntry) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(e.Command, `\`, "/")))
	return strings.EqualFold(e.Name, "lmice") || base == "lmice" || base == "lmice.exe"
}

// mcpInitialize is the first request every MCP client sends.
const mcpInitialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"lmice-mcp-check","version":"1"}}}`

var errMCPNoAnswer = errors.New("it ended without an answer")

// mcpEntryStart starts an entry as its agent does and asks initialize: nil when
// it answered. A test replaces it.
var mcpEntryStart = func(e mcpEntry) error {
	path, err := exec.LookPath(e.Command)
	if err != nil {
		return fmt.Errorf("%s is not there: %v", e.Command, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), mcpCheckWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, e.Args...)
	cmd.Env = os.Environ()
	for k, v := range e.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	// The request, then the end of stdin: an MCP server answers what it
	// read before it ends.
	cmd.Stdin = strings.NewReader(mcpInitialize + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	answered := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
		for sc.Scan() {
			if err, ok := mcpAnswer(sc.Bytes()); ok {
				answered <- err
				io.Copy(io.Discard, stdout)
				return
			}
		}
		answered <- errMCPNoAnswer
	}()
	var result error
	select {
	case result = <-answered:
	case <-ctx.Done():
		result = fmt.Errorf("no answer to initialize within %s", mcpCheckWait)
	}
	cancel()
	waitErr := cmd.Wait()
	if !errors.Is(result, errMCPNoAnswer) {
		return result
	}
	line := firstLine(stderr.String())
	var exit *exec.ExitError
	switch {
	case errors.As(waitErr, &exit) && line != "":
		return fmt.Errorf("exit %d: %s", exit.ExitCode(), line)
	case errors.As(waitErr, &exit):
		return fmt.Errorf("exit %d, without an answer", exit.ExitCode())
	case line != "":
		return fmt.Errorf("it ended without an answer: %s", line)
	}
	return result
}

// mcpAnswer reads one line of a server's stdout: ok when it is the answer
// to initialize, with nil when that answer is a start.
func mcpAnswer(line []byte) (error, bool) {
	var a struct {
		ID     json.RawMessage `json:"id"`
		Result *struct {
			Protocol string `json:"protocolVersion"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(bytes.TrimSpace(line), &a) != nil || string(a.ID) != "1" {
		return nil, false
	}
	switch {
	case a.Error != nil:
		return fmt.Errorf("initialize answered an error: %s", a.Error.Message), true
	case a.Result == nil || a.Result.Protocol == "":
		return errors.New("initialize answered without a protocol version"), true
	}
	return nil, true
}

// mcpFix is what makes a failing entry start.
func mcpFix(e mcpEntry, why string) string {
	switch {
	case strings.Contains(why, fleetsKeptApart) && platform.NativeWindows && e.Agent != "Codex":
		return "this machine's fleets refuse a command without its fleet word, lmice mcp too: lmice agents setup -y writes the entry with its own fleet's word (args [\"FLEET\", \"mcp\"]), then start the agent again; or make them one fleet (Attention's item about this machine's fleets says how)"
	case strings.Contains(why, fleetsKeptApart):
		return "this machine's fleets refuse a command without its fleet word, lmice mcp too: name the fleet in the entry (args [\"FLEET\", \"mcp\"]), or make them one fleet (Attention's item about this machine's fleets says how)"
	case e.Agent == "Codex":
		return fmt.Sprintf("in %s, [mcp_servers.%s]: command = this lmice's path, args = [\"mcp\"]", e.File, e.Name)
	case platform.NativeWindows:
		return "lmice agents setup -y writes it anew with this lmice.exe's path; then start the agent again"
	}
	return "point it at this lmice: claude mcp add -s user lmice -- PATH mcp (Claude Code), or command PATH and args [\"mcp\"] in " + e.File
}

// mcpCheckFile keeps the starts, by mcpCheckKey.
func mcpCheckFile(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "mcp-check.json")
}

// mcpCheckKey is what decides whether an entry starts: the entry with its
// environment, the program it runs (its size and time) and this machine's
// fleets.
func mcpCheckKey(e mcpEntry, fleets string) string {
	stat := ""
	if path, err := exec.LookPath(e.Command); err == nil {
		if fi, err := os.Stat(path); err == nil {
			stat = fmt.Sprintf("%s|%d|%d", path, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	env := make([]string, 0, len(e.env))
	for k, v := range e.env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	raw, _ := json.Marshal([]any{e.Agent, e.File, e.Name, e.Command, e.Args, env, stat, fleets})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// mcpFleetsKey names this machine's fleets, for mcpCheckKey.
func mcpFleetsKey() string {
	fleets, err := machineFleets()
	if err != nil {
		return "error: " + err.Error()
	}
	var names []string
	for _, f := range fleets {
		names = append(names, f.Kind+":"+f.Name)
	}
	return strings.Join(names, ",")
}

func readMCPChecks(home string) map[string]MCPCheck {
	kept := map[string]MCPCheck{}
	if raw, err := os.ReadFile(mcpCheckFile(home)); err == nil {
		_ = json.Unmarshal(raw, &kept)
	}
	return kept
}

// mcpCheckAll checks every entry: a start kept while nothing changed, the
// rest started now. The answer is kept for the next run.
func mcpCheckAll(home string, now time.Time) MCPCheckReport {
	r := MCPCheckReport{Schema: mcpCheckSchema, Device: platform.DeviceName(""), Entries: []MCPCheck{}}
	kept := readMCPChecks(home)
	fresh := map[string]MCPCheck{}
	fleets := mcpFleetsKey()
	for _, e := range mcpEntriesHere(home) {
		key := mcpCheckKey(e, fleets)
		if k, ok := kept[key]; ok && k.Status == "starts" && now.Sub(time.Unix(k.Checked, 0)) < mcpCheckKeep {
			c := MCPCheck{mcpEntry: e, Status: "starts", Cached: true, Checked: k.Checked}
			r.Entries, fresh[key] = append(r.Entries, c), c
			continue
		}
		c := MCPCheck{mcpEntry: e, Status: "starts", Checked: now.Unix()}
		if err := mcpEntryStart(e); err != nil {
			c.Status, c.Error, c.Fix = "fails", err.Error(), mcpFix(e, err.Error())
		}
		r.Entries, fresh[key] = append(r.Entries, c), c
	}
	if raw, err := json.MarshalIndent(fresh, "", "  "); err == nil {
		_ = writeFileAtomic(mcpCheckFile(home), raw)
	}
	return r
}

// mcpCheckLast is the last check of the entries as they are now, without
// starting any: what lmice agents setup shows.
func mcpCheckLast(home string) []MCPCheck {
	kept := readMCPChecks(home)
	fleets := mcpFleetsKey()
	var out []MCPCheck
	for _, e := range mcpEntriesHere(home) {
		if k, ok := kept[mcpCheckKey(e, fleets)]; ok {
			k.mcpEntry = e
			out = append(out, k)
		}
	}
	return out
}

func runMCPCheck(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 1 || len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice mcp check [-o json]: this machine's agents' lmice MCP entries")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	r := mcpCheckAll(home, time.Now())
	failed := false
	for _, c := range r.Entries {
		failed = failed || c.Status == "fails"
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else {
		if len(r.Entries) == 0 {
			fmt.Fprintln(out, "No agent here has an MCP entry that runs lmice (lmice agents setup writes one on Windows).")
		}
		for _, c := range r.Entries {
			fmt.Fprintf(out, "%s, %s in %s: %s %s: %s\n", c.Agent, c.Name, c.File, c.Command, strings.Join(c.Args, " "), c.Status)
			if c.Status == "fails" {
				fmt.Fprintf(out, "  %s\n  Fix: %s\n", c.Error, c.Fix)
			}
		}
	}
	if failed {
		return cli.ErrFound
	}
	return nil
}

// mcpCheckItems reads lmice mcp check's answer: each entry that does not
// start is an item (one per fix, attentionmerge.go).
func mcpCheckItems(raw []byte) ([]AttentionItem, string, error) {
	var r MCPCheckReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	var items []AttentionItem
	for _, c := range r.Entries {
		if c.Status != "fails" {
			continue
		}
		title := fmt.Sprintf("%s: %s's lmice MCP entry does not start", r.Device, c.Agent)
		detail := fmt.Sprintf("%s in %s runs %s: %s; the agent shows only a failed connection", c.Name, c.File, strings.TrimSpace(c.Command+" "+strings.Join(c.Args, " ")), c.Error)
		items = append(items, attentionItem("mcp", r.Device+"/"+c.Agent+"/"+c.Name, "does-not-start", "warn", title, detail, c.Fix))
	}
	return items, fmt.Sprintf("%d lmice MCP entr(ies), %d start", len(r.Entries), len(r.Entries)-len(items)), nil
}
