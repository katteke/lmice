package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The reach script from the laptop's own clone after the first run (a
// review's finding): the site writes reach.txt
// beside reach.ps1, the controller's name, the fleet's networks and the
// reach lines as data; install.ps1 run as it is (nothing written in) reads
// them from it, each line held to its patterns, and a rendered reach.ps1
// never asks for it.
func TestTheReachScriptFromACloneReadsTheReachListAsData(t *testing.T) {
	line := "head lmice@10.78.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N"
	nets, err := parseFleetNetworks("10.78.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	data := reachData("companyvps", []string{"fleet acme", line}, nets)
	if want := "controller companyvps\nnetworks 10.78.0.0/24\nfleet acme\n" + line + "\n"; !strings.HasSuffix(data, want) || !strings.HasPrefix(data, "# ") {
		t.Fatalf("reach.txt:\n%s", data)
	}
	// A rendered reach.ps1 carries its list and never reads reach.txt.
	rendered := renderPowerShell("https://10.78.0.1:7346/install", "companyvps", []string{"fleet acme", line}, nil, nets, "reach")
	if !strings.Contains(rendered, "$reach = @'\nfleet acme\n"+line+"\n'@\n") || !strings.Contains(rendered, `if ("$reach".Trim() -like '@*@')`) {
		t.Fatal("reach.ps1 lost its list or its clone check")
	}

	dir := t.TempDir()
	served := filepath.Join(dir, "served.txt")
	// What the site sent, with lines that are not data among it.
	_ = os.WriteFile(served, []byte(strings.Replace(data, "fleet acme\n", "fleet acme\r\n; Remove-Item C:\\ -Recurse\ncontroller evil$(x)\nnetworks 10.78.0.0/24; calc\n", 1)), 0o600)
	prelude := strings.Join([]string{
		"$reach = @'", "@LMICE_" + "REACH@", "'@",
		"$work = '" + dir + "'",
		"$controller = 'the controller'",
		"$networks = @('100.64.0.0/10')",
		"$networksText = ''",
		"function Get-NetworksText([string[]]$nets) { $nets -join ' or ' }",
		"function Get-Site($path, $file) { if ($path -ne 'reach.txt' -or -not (Test-Path -LiteralPath '" + served + "')) { return $false }; Copy-Item -LiteralPath '" + served + "' -Destination $file; $true }",
	}, "\n")
	after := strings.Join([]string{
		"$devices = @($reach -split \"`n\" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z0-9._-]+ [A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+ ssh-ed25519 [A-Za-z0-9+/=]+$' })",
		`"controller=$controller"`, `"networks=$($networks -join ',')"`, `"text=$networksText"`, `"devices=$($devices -join '|')"`,
	}, "\n")
	out := runPs1Section(t, "reach-data", prelude, after)
	for _, want := range []string{"controller=companyvps\n", "networks=10.78.0.0/24\n", "text=10.78.0.0/24\n", "devices=" + line + "\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("want %q in:\n%s", want, out)
		}
	}

	// A site without reach.txt: nothing to reach, the defaults kept.
	_ = os.Remove(served)
	out = runPs1Section(t, "reach-data", prelude, after)
	if !strings.Contains(out, "controller=the controller\n") || !strings.Contains(out, "networks=100.64.0.0/10\n") || !strings.Contains(out, "devices=\n") {
		t.Fatalf("without reach.txt:\n%s", out)
	}
}
