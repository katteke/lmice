package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A device taken out of the fleet's records: its fleet-file entry, its
// entry in this device's list and the keys keys.toml credits to it are
// commented out with the date, nothing deleted and no machine asked; what
// stays is named with its own command.
func TestFleetForgetMovesTheRecordsAside(t *testing.T) {
	fleet, inventory := moveFleet(t)
	const fp, other = "SHA256:BOXWSLBOXWSLBOXWSLBOXWSLBOXWSLBOXWSLBOXWSLB", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	keys := filepath.Join(fleet, "keys.toml")
	writeText(t, keys, keysHeader+"\n"+renderKnownKey(KnownKey{Fingerprint: fp, Holder: "box-wsl, reaches the fleet one way (lmice fleet reach)", Confirmed: "2026-11-19"})+"\n"+renderKnownKey(KnownKey{Fingerprint: other, Holder: "alex's phone"}))
	file := filepath.Join(fleet, "example.toml")
	raw, _ := os.ReadFile(file)
	writeText(t, file, "[fleet]\nreach_auto = [\"box-wsl\"]\n\n"+string(raw))
	before, _ := os.ReadFile(file)

	var out strings.Builder
	if err := run([]string{"fleet", "forget", "box-wsl"}, &out); cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v\n%s", err, out.String())
	}
	for _, want := range []string{"box-wsl's entry commented out", "keys.toml " + keys + ": " + fp, "lmice ssh revoke " + fp + " -d DEVICE -y", "lmice server members remove box-wsl --private NET -y", "reach_auto still names box-wsl: a hand edit"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the plan lacks %q:\n%s", want, out.String())
		}
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Fatal("changed without approval")
	}
	out.Reset()
	if err := run([]string{"fleet", "forget", "box-wsl", "-n", "-o", "json"}, &out); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	var p ForgetPlan
	if err := json.Unmarshal([]byte(out.String()), &p); err != nil || p.SchemaVersion != forgetSchema || !p.InFleetFile || !p.InInventory || len(p.Keys) != 1 || p.Changed {
		t.Fatalf("%v %+v", err, p)
	}

	out.Reset()
	if err := run([]string{"fleet", "forget", "box-wsl", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	after, _ := os.ReadFile(file)
	if !strings.Contains(string(after), "# box-wsl forgotten on "+backupDate()+" (lmice fleet forget); its entry, as it was:\n# [[device]]\n# name = \"box-wsl\"\n# ssh = \"alex@100.64.0.5\"") ||
		!strings.Contains(string(after), "[[device]]\nname = \"box\"") || !strings.Contains(string(after), `reach_auto = ["box-wsl"]`) {
		t.Fatalf("fleet file:\n%s", after)
	}
	inv, _ := os.ReadFile(inventory)
	if !strings.Contains(string(inv), "# id = \"box-wsl\"") {
		t.Fatalf("this device's list:\n%s", inv)
	}
	if bak, err := os.ReadFile(inventory + ".bak-" + backupDate()); err != nil || !strings.Contains(string(bak), "\nid = \"box-wsl\"") {
		t.Fatalf("no .bak of this device's list: %v", err)
	}
	_, known, err := loadKnownKeys()
	if err != nil || len(known) != 1 || known[other].Holder != "alex's phone" {
		t.Fatalf("keys.toml: %v %+v", err, known)
	}
	if k, _ := os.ReadFile(keys); !strings.Contains(string(k), "# fingerprint = \""+fp+"\"") {
		t.Fatalf("the key is not kept as history:\n%s", k)
	}

	// A second run finds nothing, and the .bak taken is never written over.
	if err := run([]string{"fleet", "forget", "box-wsl", "-y"}, &out); err == nil || !strings.Contains(err.Error(), "nothing here names box-wsl") {
		t.Fatalf("again: %v", err)
	}
	writeText(t, inventory, string(inv)+"\n[[devices]]\nid = \"tv\"\ntarget = \"a@b\"\n")
	if err := run([]string{"fleet", "forget", "tv", "-y"}, &out); err != nil {
		t.Fatal(err)
	}
	if bak, _ := os.ReadFile(inventory + ".bak-" + backupDate()); strings.Contains(string(bak), "# id") {
		t.Fatal("the first copy was written over")
	}
	if _, err := os.Stat(inventory + ".bak-" + backupDate() + "-2"); err != nil {
		t.Fatalf("no second copy: %v", err)
	}
}

// A key is the device's when its holder starts with the name, or quotes a
// key comment whose host is the device (as lmice lost reads a comment);
// a host that only goes on to name another device is not.
func TestFleetForgetFindsTheKeysAHolderCreditsByTheirComment(t *testing.T) {
	keys := []KnownKey{
		{Fingerprint: "SHA256:a", Holder: "an older device (its comment: fleet@oldbox; stated 2026-11-07)"},
		{Fingerprint: "SHA256:b", Holder: "an older device (its comment: alex@oldbox-fleet; stated 2026-11-07)"},
		{Fingerprint: "SHA256:c", Holder: "oldbox, its own key"},
		{Fingerprint: "SHA256:d", Holder: "an older device (its comment: alex@server-to-oldbox)"},
		{Fingerprint: "SHA256:e", Holder: "alex's phone"},
	}
	text := keysHeader
	known := map[string]KnownKey{}
	for _, k := range keys {
		text += "\n" + renderKnownKey(k)
		known[k.Fingerprint] = k
	}
	var got []string
	for _, k := range forgetKeys(text, known, "oldbox") {
		got = append(got, k.Fingerprint)
	}
	if strings.Join(got, " ") != "SHA256:a SHA256:b SHA256:c" {
		t.Fatalf("credited to oldbox: %v", got)
	}
}

func TestFleetForgetRefusesThisDeviceAndNoName(t *testing.T) {
	moveFleet(t)
	for _, words := range [][]string{{"fleet", "forget", "here", "-y"}, {"fleet", "forget", "-y"}, {"fleet", "forget", "a b", "-y"}} {
		if err := run(words, &strings.Builder{}); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", words, err)
		}
	}
}

// A rebuild drill's VM is installed again under the same name with a new
// host key, which ssh refuses while the old one is pinned: --host-key
// forgets only that key, the device staying in the fleet; a full forget
// takes its key too. Nothing is deleted.
func TestFleetForgetTakesThePinnedHostKey(t *testing.T) {
	fleet, inventory := moveFleet(t)
	known := fleetKnownHosts(fleetKeyPath())
	const pins = "box-wsl ssh-ed25519 AAAAold\n[box-wsl]:2222 ssh-ed25519 AAAAport\nbox ssh-ed25519 AAAAbox\nbox-wsl2 ssh-ed25519 AAAAother\n"
	os.MkdirAll(filepath.Dir(known), 0o700)
	writeText(t, known, pins)
	file := filepath.Join(fleet, "example.toml")
	before, _ := os.ReadFile(file)
	var out strings.Builder
	if err := run([]string{"fleet", "forget", "box-wsl", "--host-key"}, &out); cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Pinned host keys "+known+": box-wsl's key commented out") || strings.Contains(out.String(), "entry commented out") {
		t.Fatalf("plan:\n%s", out.String())
	}
	if raw, _ := os.ReadFile(known); string(raw) != pins {
		t.Fatal("changed without approval")
	}
	out.Reset()
	if err := run([]string{"fleet", "forget", "box-wsl", "--host-key", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	raw, _ := os.ReadFile(known)
	note := "# box-wsl's host key, forgotten on " + backupDate() + " (lmice fleet forget): "
	if string(raw) != note+"box-wsl ssh-ed25519 AAAAold\n"+note+"[box-wsl]:2222 ssh-ed25519 AAAAport\nbox ssh-ed25519 AAAAbox\nbox-wsl2 ssh-ed25519 AAAAother\n" {
		t.Fatalf("known_hosts:\n%s", raw)
	}
	if bak, err := os.ReadFile(known + ".bak-" + backupDate()); err != nil || string(bak) != pins {
		t.Fatalf("no .bak: %v", err)
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Fatal("--host-key took the device out of the fleet file")
	}
	if inv, _ := os.ReadFile(inventory); strings.Contains(string(inv), "# id = \"box-wsl\"") {
		t.Fatal("--host-key took the device out of this device's list")
	}
	if err := run([]string{"fleet", "forget", "box-wsl", "--host-key", "-y"}, &out); err == nil || !strings.Contains(err.Error(), "no host key is pinned for box-wsl") {
		t.Fatalf("again: %v", err)
	}

	// A full forget of another device takes its pinned key with it.
	out.Reset()
	if err := run([]string{"fleet", "forget", "box", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if raw, _ := os.ReadFile(known); !strings.Contains(string(raw), "# box's host key, forgotten on "+backupDate()+" (lmice fleet forget): box ssh-ed25519 AAAAbox\nbox-wsl2 ssh-ed25519 AAAAother") {
		t.Fatalf("known_hosts:\n%s", raw)
	}
}
