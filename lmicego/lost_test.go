package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A recorded answer of lostKeysScript, read as it was read before
// internal/probe: the type after a comment goes, "no comment" is none, a
// line that is not a fingerprint is left out, and a CRLF answer reads alike.
func TestLostKeysReadsTheKeysScriptsAnswer(t *testing.T) {
	fp1 := "SHA256:" + strings.Repeat("a", 43)
	fp2 := "SHA256:" + strings.Repeat("B", 42) + "/"
	answer := "user=NAME\nkey=" + fp1 + "|NAME@box1 (ED25519)\nkey=" + fp2 + "|no comment (RSA)\nkey=MD5:00|x\nnoise\ndone=ok\n"
	for _, text := range []string{answer, strings.ReplaceAll(answer, "\n", "\r\n")} {
		r := parseLostKeys(text)
		want := lostKeysRead{user: "NAME", keys: [][2]string{{fp1, "NAME@box1"}, {fp2, ""}}}
		if !reflect.DeepEqual(r, want) {
			t.Errorf("%q: %#v, want %#v", text, r, want)
		}
	}
	if r := parseLostKeys("user=NAME\n"); r.err != "the read did not answer to the end" {
		t.Errorf("without done=ok: %#v", r)
	}
	if r := parseLostKeys("user=NAME\nerror=ssh-keygen is not installed here\n"); r.err != "ssh-keygen is not installed here" {
		t.Errorf("an error line: %#v", r)
	}
}

// The tests never read this machine's Tailscale or vault and never ask
// Tailscale's API: lostTailnet, lostVaultList and lostRemoveNode are
// replaced, the machines are a stub lmice and stub SSH commands, and the
// device lmice runs on is a temporary home.

func TestALostDevicesKeysAreNamedByTheirCommentOrHolder(t *testing.T) {
	for _, c := range []struct {
		names           []string
		comment, holder string
		want            bool
	}{
		{[]string{"macbox"}, "mac@macbox-fleet", "", true},
		{[]string{"oldlaptop"}, "alex@oldlaptop-to-homeserver-20260718", "", true},
		{[]string{"oldlaptop"}, "linuxmice-fleet@oldlaptop", "", true},
		{[]string{"macbox", "mac"}, "linuxmice-fleet@mac.home", "", true},
		{[]string{"old-phone"}, "old-phone-key", "", true},
		{[]string{"pc1"}, "lmice-reach@pc1", "", true},
		{[]string{"pc1"}, "", "pc1, reaches the fleet one way (lmice fleet reach)", true},
		{[]string{"desktop-example2"}, "linuxmice-fleet@device", "", false},
		{[]string{"sparebox"}, "sam@minibar", "", false},
		{[]string{"sparebox"}, "", "minimal laptop", false},
		{[]string{"sparebox"}, "", "", false},
		{[]string{""}, "x@", "", false},
	} {
		if got := lostKeyReason(c.names, c.comment, c.holder) != ""; got != c.want {
			t.Errorf("%v %q %q: %v", c.names, c.comment, c.holder, got)
		}
	}
}

func TestTheLostFileReadsBackAndRefusesWhatIsNotARecord(t *testing.T) {
	records := []LostRecord{{Name: "desktop-x", Since: "2026-11-13", Why: `at a "repair" shop`, By: "a@b", Node: "nABC123CNTRL"}, {Name: "old", Since: "2026-11-14"}}
	text := renderLost(records)
	back, err := parseLost(text)
	if err != nil || len(back) != 2 || back[0] != records[0] || back[1] != records[1] || !strings.HasPrefix(text, "# Devices out of our hands") {
		t.Fatalf("%v %+v\n%s", err, back, text)
	}
	for _, bad := range []string{
		`name = "x"`,
		"[[lost]]\nname = \"a;b\"",
		"[[lost]]\nname = \"-d\"",
		"[[lost]]\nname = \"x\"\nnode = \"n-1\"",
		"[[lost]]\nname = \"x\"\nowner = \"y\"",
		"[[lost]]\nname = x",
	} {
		if _, err := parseLost(bad); err == nil {
			t.Errorf("read: %q", bad)
		}
	}
}

// lostFleet is a fleet of four machines and this one ("here", a temporary
// home): box the device to mark lost (tailnet 100.64.0.2), sparebox reached by
// a stub SSH that holds box's key and takes it out when asked, gamer held,
// tv a Windows PC. It returns the fleet folder and this home's
// authorized_keys, which holds box's key and another.
func lostFleet(t *testing.T) (fleet, keys string, boxLine string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	fleet, bin, home := t.TempDir(), t.TempDir(), t.TempDir()
	key := filepath.Join(t.TempDir(), "box")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "linuxmice-fleet@box", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	other := filepath.Join(t.TempDir(), "other")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "alex@phone", "-f", other).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pub, _ := os.ReadFile(key + ".pub")
	otherPub, _ := os.ReadFile(other + ".pub")
	boxLine = strings.TrimSpace(string(pub))
	fp, _ := keyFingerprint(boxLine)
	keys = filepath.Join(home, ".ssh", "authorized_keys")
	os.MkdirAll(filepath.Dir(keys), 0o700)
	writeText(t, keys, "restrict,pty "+boxLine+"\n"+strings.TrimSpace(string(otherPub))+"\n")
	// sparebox: lists box's key, and takes it out when sent the revoke script.
	spareboxSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, spareboxSSH, `#!/bin/sh
script=$(cat)
case "$script" in
*'removed='*) echo "removed=/home/u/.ssh/authorized_keys|1|/home/u/.ssh/authorized_keys.bak-D"; echo done=ok ;;
*) echo user=u; echo "key=`+fp+`|linuxmice-fleet@box (ED25519)"; echo "key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|someone@else (ED25519)"; echo done=ok ;;
esac
`)
	os.Chmod(spareboxSSH, 0o700)
	machines := machinesJSON(t,
		Machine{ID: "here", Kind: "device", SSH: []string{"u@100.64.0.1"}},
		Machine{ID: "box", Kind: "device", SSH: []string{"u@100.64.0.2"}},
		Machine{ID: "sparebox", Kind: "device", SSH: []string{spareboxSSH}},
		Machine{ID: "gamer", Kind: "device", Offline: "gamer is held until further notice (gaming)"},
		Machine{ID: "tv", Kind: "device", Windows: true},
		Machine{ID: "vps", Kind: "server", SSH: []string{"exit-1"}},
	)
	writeText(t, filepath.Join(fleet, "fleet.toml"), "")
	writeText(t, filepath.Join(bin, "lmice"), `#!/bin/sh
case "$1 $2" in
  "fleet file") printf '{"fleet_file": "`+fleet+`/fleet.toml"}' ;;
  "fleet list") cat <<'EOF'
{"this_device": "here", "machines": `+machines+`}
EOF
  ;;
  *) exit 1 ;;
esac
`)
	os.Chmod(filepath.Join(bin, "lmice"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", fleet)
	useFleetList(t, `{"this_device": "here", "machines": `+machines+`}`)
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	t.Setenv("LINUXMICE_KEYS_SEEN", filepath.Join(t.TempDir(), "seen.json"))
	return fleet, keys, boxLine
}

// tailnetOf stands in for this device's Tailscale: here, box (offline or
// online) and a stranger.
func tailnetOf(t *testing.T, boxOnline bool) {
	t.Helper()
	status := map[string]any{
		"Self": map[string]any{"ID": "nHERE1CNTRL", "HostName": "here", "DNSName": "here.tail.ts.net.", "TailscaleIPs": []string{"100.64.0.1"}, "Online": true},
		"Peer": map[string]any{
			"k1": map[string]any{"ID": "nBOX1CNTRL", "HostName": "BOX", "DNSName": "box.tail.ts.net.", "OS": "windows", "TailscaleIPs": []string{"100.64.0.2"}, "Online": boxOnline, "LastSeen": "2026-11-11T14:38:51Z", "CurAddr": map[bool]string{true: "192.168.1.204:41641"}[boxOnline]},
			"k2": map[string]any{"ID": "nOTHER1CNTRL", "HostName": "phone", "DNSName": "phone.tail.ts.net.", "TailscaleIPs": []string{"100.64.0.9"}, "Online": true},
		},
	}
	raw, _ := json.Marshal(status)
	old := lostTailnet
	lostTailnet = func() ([]byte, error) { return raw, nil }
	t.Cleanup(func() { lostTailnet = old })
}

// vaultWith stands in for the vault's listing (names only) and the API.
func vaultWith(t *testing.T, token bool) *[]string {
	t.Helper()
	entries := []map[string]any{{"vault": "personal", "name": "github", "agents_may": []string{"http"}}}
	if token {
		entries = append(entries, map[string]any{"vault": "example", "name": "tailscale-api", "agents_may": []string{"http"}})
	}
	raw, _ := json.Marshal(map[string]any{"agents_vault": "example", "entries": entries})
	var asked []string
	oldList, oldRemove := lostVaultList, lostRemoveNode
	lostVaultList = func() ([]byte, error) { return raw, nil }
	lostRemoveNode = func(secret, id string) (string, error) {
		asked = append(asked, secret+" "+id)
		return "\n[http 200]\n", nil
	}
	t.Cleanup(func() { lostVaultList, lostRemoveNode = oldList, oldRemove })
	return &asked
}

func TestLostRefusesWhatItCannotMark(t *testing.T) {
	lostFleet(t)
	tailnetOf(t, false)
	vaultWith(t, false)
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"lost", "--why", "x"}, 2, "which device?"},
		{[]string{"lost", "a;b", "-n"}, 2, "not a device's name"},
		{[]string{"lost", "-x", "-n"}, 2, "unexpected"},
		{[]string{"lost", "-d", "box", "-d", "sparebox", "-n"}, 2, "one device at a time"},
		{[]string{"lost", "box", "--why", "a\nb", "-n"}, 2, "--why is one line"},
		{[]string{"lost", "here", "-n"}, 2, "the device lmice runs on"},
		{[]string{"lost", "vps", "-n"}, 2, "is a server"},
		{[]string{"lost", "nothing-here", "-n"}, 1, "nothing is called"},
		{[]string{"lost", "found", "--why", "x", "box", "-y"}, 2, "found takes no --why"},
	} {
		err := run(c.args, new(strings.Builder))
		if cli.ExitCode(err) != c.code || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%v: exit %d, %v", c.args, cli.ExitCode(err), err)
		}
	}
}

func TestLostShowsItsPlanAsksThenCutsTheDeviceOff(t *testing.T) {
	fleet, keys, boxLine := lostFleet(t)
	tailnetOf(t, false)
	asked := vaultWith(t, true)
	before, _ := os.ReadFile(keys)

	// No terminal and no -y: the plan, exit 3, nothing changed.
	var out strings.Builder
	err := run([]string{"lost", "box", "--why", "at a repair shop"}, &out)
	if cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v\n%s", err, out.String())
	}
	for _, want := range []string{"lmice lost box: a device out of our hands (a fleet device)", "BOX (windows, 100.64.0.2), offline, last seen", "removed through Tailscale's API with example/tailscale-api", "here (", "sparebox (u): ", "linuxmice-fleet@box", "not read: gamer: gamer is held", "not read: tv: a Windows PC", "not read: vps:", "Held from now on", "Yours, by hand", "the password manager"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the plan lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "someone@else") {
		t.Errorf("a key that is not box's is in the plan:\n%s", out.String())
	}
	if after, _ := os.ReadFile(keys); string(after) != string(before) || len(*asked) != 0 {
		t.Fatalf("changed without approval: %q %v", after, *asked)
	}
	if _, err := os.Stat(filepath.Join(fleet, "intrusion", "lost.toml")); err == nil {
		t.Fatal("recorded without approval")
	}

	// -n -o json: the plan as data, exit 0.
	out.Reset()
	if err := run([]string{"lost", "-d", "box", "-n", "-o", "json"}, &out); cli.ExitCode(err) != 0 {
		t.Fatalf("-n: %v", err)
	}
	var plan LostPlan
	if err := json.Unmarshal([]byte(out.String()), &plan); err != nil || plan.Name != "box" || !plan.FleetDevice || len(plan.Keys) != 2 || plan.Tailnet.How != "api" || !plan.Hold || plan.Node == nil || plan.Node.ID != "nBOX1CNTRL" || len(plan.Skipped) != 3 || plan.Changed {
		t.Fatalf("%v %+v", err, plan)
	}

	// -y: recorded, held, both keys out, the node removed through the API.
	out.Reset()
	if err := run([]string{"lost", "box", "--why", "at a repair shop", "-y"}, &out); err != nil {
		t.Fatalf("-y: %v\n%s", err, out.String())
	}
	after, _ := os.ReadFile(keys)
	kept, _ := os.ReadFile(keys + ".bak-" + backupDate())
	if strings.Contains(string(after), boxLine) || !strings.Contains(string(after), "alex@phone") || !strings.Contains(string(kept), boxLine) {
		t.Errorf("here's keys: %q, kept %q", after, kept)
	}
	if len(*asked) != 1 || (*asked)[0] != "example/tailscale-api nBOX1CNTRL" {
		t.Errorf("the API was asked: %v", *asked)
	}
	_, records, err := loadLost()
	if err != nil || len(records) != 1 || records[0].Name != "box" || records[0].Node != "nBOX1CNTRL" || records[0].Why != "at a repair shop" || !strings.HasSuffix(records[0].By, "@here") {
		t.Errorf("the record: %v %+v", err, records)
	}
	if !lostHeld("box") {
		t.Errorf("box is not held: %+v", loadHolds(time.Now()))
	}
	if !strings.Contains(out.String(), "sparebox: SHA256:") || !strings.Contains(out.String(), "was removed through Tailscale's API") {
		t.Errorf("the answer:\n%s", out.String())
	}

	// The list: the record, and its node still offline on the tailnet.
	out.Reset()
	if err := run([]string{"lost", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Lost []LostEntry `json:"lost"`
	}
	if json.Unmarshal([]byte(out.String()), &list) != nil || len(list.Lost) != 1 || list.Lost[0].Tailnet != "offline" {
		t.Errorf("the list: %s", out.String())
	}

	// found: the record and the hold go; the keys stay out.
	if err := run([]string{"lost", "found", "box", "-y"}, new(strings.Builder)); err != nil {
		t.Fatal(err)
	}
	if _, records, _ := loadLost(); len(records) != 0 || lostHeld("box") {
		t.Errorf("after found: %+v, held %v", records, lostHeld("box"))
	}
	if after2, _ := os.ReadFile(keys); string(after2) != string(after) {
		t.Errorf("found put a key back: %q", after2)
	}
}

// A node that is not a fleet device, without a token in the vault: no keys
// found, the console step named as the person's, then nothing left to do.
func TestALostNodeOutsideTheFleetLeavesTheConsoleStepToThePerson(t *testing.T) {
	lostFleet(t)
	tailnetOf(t, false)
	asked := vaultWith(t, false)
	var out strings.Builder
	if err := run([]string{"lost", "phone", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "yours: in Tailscale's admin console, https://login.tailscale.com/admin/machines, the machine phone") || len(*asked) != 0 || strings.Contains(out.String(), "Held from now on") {
		t.Errorf("%v\n%s", *asked, out.String())
	}
	out.Reset()
	if err := run([]string{"lost", "phone", "-y"}, &out); err != nil || !strings.Contains(out.String(), "Nothing left for lmice to change") {
		t.Errorf("twice: %v\n%s", err, out.String())
	}
}

// Attention raises a lost node through lmice intrusion: critical while it
// is online, a warning while it is still on the tailnet, nothing once gone.
func TestALostNodeOnTheTailnetIsAnIntrusionFinding(t *testing.T) {
	lostFleet(t)
	if f := lostFindings(); f != nil {
		t.Fatalf("no record, yet: %+v", f)
	}
	if _, _, _, err := storeLost(func([]LostRecord) []LostRecord {
		return []LostRecord{{Name: "box", Since: "2026-11-13", Why: "at a repair shop", Node: "nBOX1CNTRL"}}
	}, "test"); err != nil {
		t.Fatal(err)
	}
	tailnetOf(t, true)
	f := lostFindings()
	if len(f) != 1 || f[0].Rule != "lost-online" || f[0].Severity != "critical" || !strings.Contains(f[0].Detail, "192.168.1.204:41641") || !strings.Contains(f[0].Fix, "lmice lost box") {
		t.Fatalf("online: %+v", f)
	}
	tailnetOf(t, false)
	if f := lostFindings(); len(f) != 1 || f[0].Rule != "lost-on-tailnet" || f[0].Severity != "warn" {
		t.Fatalf("offline: %+v", f)
	}
	old := lostTailnet
	lostTailnet = func() ([]byte, error) { return []byte(`{"Self": {"HostName": "here"}, "Peer": {}}`), nil }
	defer func() { lostTailnet = old }()
	if f := lostFindings(); len(f) != 0 {
		t.Fatalf("gone: %+v", f)
	}
}

// This machine's own key is never taken out, even when its comment names
// the lost device.
func TestLostLeavesTheKeyLmiceReachesTheOthersWith(t *testing.T) {
	_, keys, boxLine := lostFleet(t)
	tailnetOf(t, false)
	vaultWith(t, false)
	home := filepath.Dir(filepath.Dir(keys))
	// box's key is this machine's own here: its private half beside it.
	os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519.pub"), []byte(boxLine+"\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519"), []byte("private\n"), 0o600)
	var out strings.Builder
	run([]string{"lost", "box", "-n"}, &out)
	if !strings.Contains(out.String(), "which lmice reaches the others with: left in") || strings.Contains(out.String(), "here (") {
		t.Errorf("%s", out.String())
	}
}
