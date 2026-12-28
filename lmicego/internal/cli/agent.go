package cli

// Who runs this command, and text made safe to show in a terminal.

import (
	"os"
	"strings"
)

// AgentEnv are the variables a coding agent's shell carries (Claude Code's,
// as lmice-go's changelog.go reads it; Codex's sandbox; OpenCode's) and the
// GUI's: what runs there is read back by the agent or the page.
var AgentEnv = []struct{ Name, Who string }{
	{"CLAUDECODE", "Claude Code"}, {"CODEX_SANDBOX", "Codex"}, {"CODEX_THREAD_ID", "Codex"}, {"OPENCODE", "OpenCode"}, {"LMICE_VIA", "the GUI"},
}

// AgentShell names the agent or page lmice runs under, "" for none.
func AgentShell() string {
	for _, e := range AgentEnv {
		if _, ok := os.LookupEnv(e.Name); ok {
			return e.Who
		}
	}
	return ""
}

// Printable is text from elsewhere (the sandbox, a vault broker's request)
// made safe for a terminal: its control characters, escape sequences among
// them, shown as "?".
func Printable(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\r':
			return -1
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return '?'
		}
		return r
	}, text)
}
