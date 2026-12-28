package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// A rename moves Attention's saved findings about the device to its new
// name, their age kept and a copy of the file kept; findings about other
// devices, and a longer name that starts the same, stay as they are.
func TestFleetRenameMovesAttentionsSavedFindings(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	since := int64(1000)
	state := map[string]AttentionItem{}
	for _, it := range []AttentionItem{
		attentionItem("deps", "old-vps", "critical:npm:x", "critical", "old-vps: npm x 1.0 is vulnerable", "", "lmice deps -d old-vps"),
		attentionItem("privacy", "old-vps/egress-unlisted/curl", "egress-unlisted", "warn", "curl on old-vps", "", ""),
		attentionItem("deps", "old-vps-wg", "packages", "warn", "old-vps-wg: 2 package versions", "", ""),
		attentionItem("health", "server1", "disk", "warn", "server1: disk", "", ""),
	} {
		it.Since = &since
		state[it.ID] = it
	}
	path := filepath.Join(home, filepath.FromSlash(attentionFleetState))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(state)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	named, err := renameAttention("old-vps", "web1", "2026-12-02", false)
	if err != nil || !reflect.DeepEqual(named, []string{path}) {
		t.Fatal(named, err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(raw) {
		t.Fatal("the plan wrote the state")
	}
	if _, err := renameAttention("old-vps", "web1", "2026-12-02", true); err != nil {
		t.Fatal(err)
	}
	got, err := attentionReadItems(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, id := range attentionSortedKeys(got) {
		ids = append(ids, id)
	}
	want := []string{"deps:old-vps-wg:packages", "deps:web1:critical:npm:x", "health:server1:disk", "privacy:web1/egress-unlisted/curl:egress-unlisted"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatal(ids)
	}
	moved := got["deps:web1:critical:npm:x"]
	if moved.Title != "web1: npm x 1.0 is vulnerable" || moved.Fix != "lmice deps -d web1" || moved.Subject != "web1" || moved.Since == nil || *moved.Since != since {
		t.Fatalf("%+v", moved)
	}
	if _, err := os.Stat(path + ".bak-2026-12-02"); err != nil {
		t.Fatal("no copy kept:", err)
	}
	// Run again: nothing names it, nothing changes.
	if named, err := renameAttention("old-vps", "web1", "2026-12-02", false); err != nil || len(named) != 0 {
		t.Fatal(named, err)
	}
}
