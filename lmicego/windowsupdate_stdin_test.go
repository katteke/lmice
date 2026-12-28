package main

import "testing"

// The update runs install.ps1 on PowerShell's stdin (no file, no
// Invoke-Expression), so the rendered script must be one stdin carries
// unchanged: ASCII only, no blank line inside a here-string. Without this,
// an edit to install.ps1 would only show on a PC, as a refused update.
func TestTheUpdateScriptGoesOnStdinUnchanged(t *testing.T) {
	for _, github := range []string{"", "owner/repo"} {
		script := renderPowerShellFrom("https://example.test", github, "", nil, nil, nil, "update")
		if why := powershellStdinRefusal(script); why != "" {
			t.Fatalf("github=%q: the update script cannot go on stdin: %s", github, why)
		}
	}
}
