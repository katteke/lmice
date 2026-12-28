package main

import (
	"encoding/json"
	"testing"
)

// useFleetList gives the commands a test runs the fleet list it writes, as
// `lmice fleet list -o json` writes one ({"this_device": ..., "machines":
// [...], "devices": [...]}). Until 2026-11-29 a stand-in lmice on PATH
// answered fleet list; lmice-go reads the list itself now (fleetlist.go).
func useFleetList(t *testing.T, list string) {
	t.Helper()
	useFleetListFrom(t, func() string { return list })
}

// useFleetListFrom is useFleetList with a list that may change while the
// test runs (a rename): list is asked each time the list is read.
func useFleetListFrom(t *testing.T, list func() string) {
	t.Helper()
	read := func() (fleetInventory, error) {
		var inv fleetInventory
		if err := json.Unmarshal([]byte(list()), &inv); err != nil {
			t.Errorf("the test's fleet list: %v", err)
			return inv, err
		}
		return inv, nil
	}
	if _, err := read(); err != nil {
		t.FailNow()
	}
	old := readFleetInventory
	readFleetInventory = func(string) (fleetInventory, error) { return read() }
	t.Cleanup(func() { readFleetInventory = old })
}
