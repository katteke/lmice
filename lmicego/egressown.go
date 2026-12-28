// lmice's own outside hosts on the egress list. the egress watcher judges what
// leaves each device against the fleet folder's privacy/egress.toml; lmice
// reaches some hosts itself (its deps, eol and cve lookups, GitHub). Those
// are listed in egress.toml beside this file, in the shape of the fleet's
// list (as the adapters' egress.toml), and Attention names each one the
// fleet's list does not cover, with the lmice egress allow line that adds
// it: a host lmice needs is on the list before its first connection is
// raised as unknown, and the list stays the owner's file, changed only by
// lmice egress allow.
package main

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

//go:embed egress.toml
var lmiceEgressFile string

// egressEntry is one [[allow]] of an egress list.
type egressEntry struct {
	Host, Program, Why string
}

// egressAllows reads the [[allow]] entries of an egress list's text.
func egressAllows(text string) ([]egressEntry, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, err
	}
	list, _ := doc["allow"].([]any)
	var out []egressEntry
	for _, raw := range list {
		table, _ := raw.(map[string]any)
		host, _ := table["host"].(string)
		if host == "" {
			continue
		}
		program, _ := table["program"].(string)
		why, _ := table["why"].(string)
		out = append(out, egressEntry{Host: strings.ToLower(host), Program: program, Why: why})
	}
	return out, nil
}

// egressCovers: allow lets own's host be reached by own's program. An
// entry with a program covers only that program; "*" only one program;
// "*.suffix" every name under the suffix.
func egressCovers(allow, own egressEntry) bool {
	if allow.Program != "" && allow.Program != own.Program {
		return false
	}
	switch {
	case allow.Host == own.Host:
		return true
	case allow.Host == "*":
		return allow.Program != ""
	case strings.HasPrefix(allow.Host, "*."):
		return strings.HasSuffix(own.Host, allow.Host[1:])
	}
	return false
}

// egressMissing is lmice's own entries the list does not cover, in
// egress.toml's order.
func egressMissing(own, list []egressEntry) []egressEntry {
	var out []egressEntry
	for _, o := range own {
		covered := false
		for _, a := range list {
			if egressCovers(a, o) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, o)
		}
	}
	return out
}

// egressListPath is the fleet folder's egress list (LMICE_FLEET names
// another fleet folder, as for the hardware lists).
func egressListPath() string {
	fleet := os.Getenv("LMICE_FLEET")
	if fleet == "" {
		return fleetfile.OwnFile("privacy/egress.toml")
	}
	return filepath.Join(fleet, "privacy", "egress.toml")
}

// egressAllowLine is the lmice egress allow line that adds e.
func egressAllowLine(e egressEntry) string {
	line := "lmice egress allow " + e.Host
	if e.Program != "" {
		line += " --program " + shellQuote(e.Program)
	}
	return line + " --why " + shellQuote(e.Why) + " -y"
}

// attentionEgressOwn is Attention's check: on the device with the fleet
// folder's egress list, one item naming lmice's own hosts it does not
// cover. Without the list (another device, or no privacy checks) it says
// nothing.
func attentionEgressOwn() ([]AttentionItem, []AttentionSource) {
	raw, err := os.ReadFile(egressListPath())
	if err != nil {
		return nil, nil
	}
	source := AttentionSource{Name: "egress-own", Status: "ok", Detail: "lmice's own outside hosts are on the egress list"}
	own, err := egressAllows(lmiceEgressFile)
	if err != nil {
		source.Status, source.Detail = "error", "lmice's own egress.toml: "+err.Error()
		return nil, []AttentionSource{source}
	}
	list, err := egressAllows(string(raw))
	if err != nil {
		source.Status, source.Detail = "error", "the egress list can't be read: "+err.Error()
		return nil, []AttentionSource{source}
	}
	missing := egressMissing(own, list)
	if len(missing) == 0 {
		return nil, []AttentionSource{source}
	}
	device := platform.DeviceName("")
	var names, lines []string
	for _, e := range missing {
		name := e.Host
		if e.Program != "" {
			name += " (" + e.Program + ")"
		}
		names = append(names, name)
		lines = append(lines, egressAllowLine(e))
	}
	source.Detail = fmt.Sprintf("%d of lmice's own outside hosts are not on the egress list", len(missing))
	item := attentionItem("lmice", device, "egress-own", "warn",
		fmt.Sprintf("%s: %d outside host(s) lmice reaches itself are not on the egress list", device, len(missing)),
		strings.Join(names, ", ")+": lmice's own lookups (lmicego/egress.toml), so the egress watcher raises each connection to them as unknown",
		strings.Join(lines, "; "))
	return []AttentionItem{item}, []AttentionSource{source}
}
