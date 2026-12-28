package main

// "This machine holds N fleets": Attention's item (attentionlocal.go, the
// source fleets, reading lmice gui -o json) when a machine has several
// fleets (fleetword.go) nobody said are kept apart on purpose. From then
// on every lmice command there needs its fleet word, an agent's lmice mcp
// and a scheduled task too, and one without it is refused (exit 2). A
// machine with a fleet of its own that reaches a second one way gets
// there in one step, and nothing else says so.
//
// Kept apart on purpose (a consultant serving two companies, say) is said
// once, in lmice.toml (or ~/.config/linuxmice/fleets.toml, its own file,
// without the table line):
//
//	[fleets]
//	apart = ["acme", "work"]
//
// With every fleet of the machine but one named there, there is no item.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/config"
)

// fleetsApart are the fleets this machine keeps apart on purpose:
// lmice.toml's [fleets] apart (settings.go), nil when none is named.
func fleetsApart() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	raw, err := config.PartText(home, "fleets", filepath.Join(home, ".config", "linuxmice", "fleets.toml"))
	if err != nil {
		return nil
	}
	list, _ := tomlTable(string(raw))["apart"].([]any)
	var out []string
	for _, v := range list {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

// severalFleetsItems reads lmice gui's answer: several fleets with two or
// more not named in apart are one item, its fix the way to one fleet or
// the line that says they are apart on purpose.
func severalFleetsItems(raw []byte) ([]AttentionItem, string, error) {
	var r GuiReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	if len(r.Fleets) < 2 {
		return nil, fmt.Sprintf("%d fleet(s) on this machine", len(r.Fleets)), nil
	}
	var names, kinds, open []string
	for _, f := range r.Fleets {
		names = append(names, f.Name)
		kinds = append(kinds, f.Name+": "+fleetKindText(f))
		if !containsFold(r.Apart, f.Name) {
			open = append(open, f.Name)
		}
	}
	if len(open) < 2 {
		return nil, fmt.Sprintf("%d fleets, kept apart on purpose (lmice.toml's [fleets] apart)", len(r.Fleets)), nil
	}
	quoted := make([]string, len(open))
	for i, n := range open {
		quoted[i] = fmt.Sprintf("%q", n)
	}
	title := fmt.Sprintf("%s holds %d fleets: %s", r.Device, len(r.Fleets), strings.Join(names, ", "))
	detail := strings.Join(kinds, "; ") + ". Every lmice command here needs its fleet word first (lmice " + names[0] + " COMMAND); one without it is refused (exit 2), an agent's lmice mcp and a scheduled task too"
	fix := "make them one fleet: this machine joins the fleet it reaches as a controller device that already has a fleet of its own (docs/fleet/company-fleet.md; lmice help fleet); or, kept apart on purpose, say so once in lmice.toml: [fleets] apart = [" + strings.Join(quoted, ", ") + "]"
	item := attentionItem("fleets", r.Device, "several:"+strings.ToLower(strings.Join(names, ",")), "warn", title, detail, fix)
	return []AttentionItem{item}, fmt.Sprintf("%d fleets, %d not kept apart on purpose", len(r.Fleets), len(open)), nil
}

func containsFold(list []string, word string) bool {
	for _, s := range list {
		if strings.EqualFold(s, word) {
			return true
		}
	}
	return false
}
