package main

// lmice fleet rename and Attention's saved state on this device: the items
// its regular run keeps (their age, their last push) and the ones gone once
// name the device by its old name. The rename moves them to the new name,
// so a finding keeps its age and none is listed under a name that is gone.

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"

	"linuxmice/lmicego/internal/attention"
)

// renameAttentionFiles are Attention's saved items on this device.
var renameAttentionFiles = []string{attentionFleetState, attentionPendingFile}

// renameAttention renames the device in Attention's saved items: each item
// whose subject starts with from (its id, subject, title, detail and fix).
// It gives the files that name it; with apply it writes them, each kept
// as .bak-DATE first. An item the new name has already stays the new
// name's.
func renameAttention(from, to, date string, apply bool) ([]string, error) {
	var named []string
	word := regexp.MustCompile(`(^|[^A-Za-z0-9-])` + regexp.QuoteMeta(from) + `($|[^A-Za-z0-9-])`)
	rename := func(text string) string { return word.ReplaceAllString(text, "${1}"+to+"${2}") }
	for _, rel := range renameAttentionFiles {
		path := attentionHome(rel)
		items, err := attentionReadItems(path)
		if err != nil {
			return named, err
		}
		next := map[string]AttentionItem{}
		changed := false
		for _, id := range attentionSortedKeys(items) {
			it := items[id]
			if attention.Device(it) != from {
				next[id] = it
				continue
			}
			code := attention.Code(it)
			if code == "" {
				next[id] = it
				continue
			}
			changed = true
			it.Subject = to + it.Subject[len(from):]
			it.ID = attention.Source(it) + ":" + it.Subject + ":" + code
			it.Title, it.Detail, it.Fix = rename(it.Title), rename(it.Detail), rename(it.Fix)
			if _, has := items[it.ID]; has {
				continue
			}
			next[it.ID] = it
		}
		if !changed {
			continue
		}
		named = append(named, path)
		if !apply {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return named, err
		}
		if _, err := copyAside(path, raw, date); err != nil {
			return named, err
		}
		text, err := json.Marshal(next)
		if err != nil {
			return named, err
		}
		if err := os.WriteFile(path, text, 0o644); err != nil {
			return named, fmt.Errorf("write %s: %w", path, err)
		}
	}
	return named, nil
}
