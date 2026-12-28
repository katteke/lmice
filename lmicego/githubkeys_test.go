package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Two keys made for these tests with ssh-keygen, and their fingerprints as
// ssh-keygen -lf printed them. Only the public halves were kept.
const (
	ghkKeyA   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPA9VMgITsutMGJxWQmhPVwug+R+MWt96dJ4bjKkPFuO test-a"
	ghkFpA    = "SHA256:3te1KytWCiz3C1qfbVF2iTxliDYHiDJsSs5Bh1RcCYA"
	ghkKeyB   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ244HCDGsM0oszuVsy+cTltLhKl3EDIpsfSGFTVZZ6w test-b"
	ghkFpB    = "SHA256:9Ismmrx37nJ6gl8T2HjJfcKtg6Pbt2cgJgIxleC41Dk"
	ghkTestID = "acct"
)

// ghkKeyC is a third key, the one a device without a key makes.
var ghkKeyC = "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("a key made on the device")) + " pc"

func ghkBlobOf(line string) string { return strings.Fields(line)[1] }

// ghkDevice is a device as the stand-in's probe answers for it.
type ghkDevice struct {
	home      string
	pub       string // the key line beside ~/.ssh/id_ed25519, "" for none
	keyNoPub  bool   // the key is there without its .pub
	hostKnown bool
	pq        bool
	greet     string // what GitHub answers instead (another account's greeting)
}

// ghkStandIn is GitHub's API behind the vault, and the devices.
type ghkStandIn struct {
	mu      sync.Mutex
	account string
	keys    []ghkAccountKey
	nextID  int64
	refuse  map[string]int // "METHOD /path" -> status
	calls   []string
	posted  []map[string]string
	devices map[string]*ghkDevice
	ran     []string
	tweaks  map[string]Tweak
}

func newGHKStandIn(t *testing.T, machines []Machine, vaultList string) *ghkStandIn {
	t.Helper()
	s := &ghkStandIn{account: ghkTestID, nextID: 100, refuse: map[string]int{}, devices: map[string]*ghkDevice{}, tweaks: map[string]Tweak{}}
	setTestHome(t, t.TempDir())
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	old := []any{githubKeysVaultList, githubKeysVault, githubKeysMachines, githubKeysFleetText, githubKeysThisSSH, githubKeysRun, githubKeysTweak}
	githubKeysVaultList = func() ([]byte, error) { return []byte(vaultList), nil }
	githubKeysVault = s.vault
	githubKeysMachines = func() (string, []Machine, error) { return "ctl", machines, nil }
	githubKeysFleetText = func() string {
		return "[[device]]\nname = \"ctl\"\ncheckouts = [\"~/src/a\"]\n\n[[device]]\nname = \"lap\"\ncheckouts = [\"~/src/a\"]\n\n[[device]]\nname = \"pc\"\ncheckouts = [\"~/src/a\"]\n\n[[device]]\nname = \"tv\"\n"
	}
	githubKeysThisSSH = func() string { return "" }
	githubKeysRun = s.run
	githubKeysTweak = func(machine string, tw Tweak) string {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.tweaks[machine] = tw
		return "recorded"
	}
	t.Cleanup(func() {
		githubKeysVaultList = old[0].(func() ([]byte, error))
		githubKeysVault = old[1].(func(string, string, string, string, bool) (int, []byte, error))
		githubKeysMachines = old[2].(func() (string, []Machine, error))
		githubKeysFleetText = old[3].(func() string)
		githubKeysThisSSH = old[4].(func() string)
		githubKeysRun = old[5].(func(Machine, string, string) (string, error))
		githubKeysTweak = old[6].(func(string, Tweak) string)
		cli.ChangeApproved = false
	})
	return s
}

const ghkVaultWithToken = `{"agents_vault":"agents","entries":[{"vault":"personal","name":"github-keys","agents_may":["http"]},{"vault":"agents","name":"other","agents_may":["http"]}]}`

// vault is lmice vault http's stand-in: GitHub's API, the token never in
// it.
func (s *ghkStandIn) vault(secret, method, address, data string, yes bool) (int, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host != ghkHost {
		return 0, nil, fmt.Errorf("%s is not one of the secret's sites", address)
	}
	s.calls = append(s.calls, method+" "+u.Path)
	if code := s.refuse[method+" "+u.Path]; code != 0 {
		return code, []byte(`{"message":"Validation Failed","errors":[{"message":"key is already in use"}]}`), nil
	}
	switch method + " " + u.Path {
	case "GET /user":
		return 200, []byte(`{"login":"` + s.account + `"}`), nil
	case "GET /user/keys":
		page, _ := strconv.Atoi(u.Query().Get("page"))
		if page > 1 {
			return 200, []byte("[]"), nil
		}
		raw, _ := json.Marshal(s.keys)
		return 200, raw, nil
	case "POST /user/keys":
		var body map[string]string
		if err := json.Unmarshal([]byte(data), &body); err != nil {
			return 400, nil, nil
		}
		s.posted = append(s.posted, body)
		s.nextID++
		s.keys = append(s.keys, ghkAccountKey{ID: s.nextID, Key: body["key"], Title: body["title"]})
		return 201, []byte(`{}`), nil
	case "GET /meta":
		return 200, []byte(`{"ssh_keys":["` + strings.Join(strings.Fields(ghkKeyB)[:2], " ") + `","ssh-dss AAAA"]}`), nil
	}
	return 404, []byte(`{"message":"Not Found"}`), nil
}

func (s *ghkStandIn) onAccount(pub string) bool {
	if pub == "" {
		return false
	}
	for _, k := range s.keys {
		if strings.Fields(k.Key)[1] == ghkBlobOf(pub) {
			return true
		}
	}
	return false
}

// run answers a device's script: the probe, keygen or known_hosts.
func (s *ghkStandIn) run(m Machine, this, script string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[m.ID]
	if d == nil {
		return "", fmt.Errorf("%s: no answer", m.ID)
	}
	if m.Windows != strings.Contains(script, "$step = ") {
		return "", fmt.Errorf("%s: the wrong shell's script", m.ID)
	}
	key := d.home + "/.ssh/id_ed25519"
	switch {
	case strings.Contains(script, "$step = 'keygen'") || strings.Contains(script, "ssh-keygen -q"):
		s.ran = append(s.ran, m.ID+" keygen")
		d.pub = ghkKeyC
		return "pub\t" + key + "\t" + d.pub + "\n", nil
	case strings.Contains(script, "$step = 'knownhosts'") || strings.Contains(script, "grep -qxF"):
		s.ran = append(s.ran, m.ID+" knownhosts")
		if !strings.Contains(script, ghkBlobOf(ghkKeyB)) || strings.Contains(script, "ssh-dss") {
			return "", errors.New("not GitHub's published keys")
		}
		d.hostKnown = true
		return "changed\t" + d.home + "/.ssh/known_hosts\n", nil
	}
	s.ran = append(s.ran, m.ID+" probe")
	var b strings.Builder
	b.WriteString("ssh\tOpenSSH_10.0p2\nhost\tgithub.com\n")
	if d.pq {
		b.WriteString("kex\tmlkem768x25519-sha256,curve25519-sha256\n")
	} else {
		b.WriteString("kex\tcurve25519-sha256,ecdh-sha2-nistp256\n")
	}
	b.WriteString("idfile\t" + d.home + "/.ssh/id_rsa\t0\t0\n")
	has := d.pub != "" || d.keyNoPub
	fmt.Fprintf(&b, "idfile\t%s\t%s\t%s\n", key, map[bool]string{true: "1", false: "0"}[has], map[bool]string{true: "1", false: "0"}[d.pub != ""])
	if d.pub != "" {
		b.WriteString("pub\t" + key + "\t" + d.pub + "\n")
	}
	switch {
	case !d.hostKnown:
		b.WriteString("auth\tHost key verification failed.\n")
	case d.greet != "":
		b.WriteString("auth\t" + d.greet + "\n")
	case s.onAccount(d.pub):
		b.WriteString("auth\tHi " + s.account + "! You've successfully authenticated, but GitHub does not provide shell access.\n")
	default:
		b.WriteString("auth\tgit@github.com: Permission denied (publickey).\n")
	}
	return b.String(), nil
}

func ghkMachines() []Machine {
	return []Machine{{ID: "ctl", Kind: "device"}, {ID: "lap", Kind: "device"}, {ID: "pc", Kind: "device", Windows: true}, {ID: "tv", Kind: "device", Windows: true}, {ID: "vps", Kind: "server"}}
}

func ghkRows(t *testing.T, out []byte) GitHubKeysReport {
	t.Helper()
	var r GitHubKeysReport
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return r
}

func ghkRow(r GitHubKeysReport, device string) GitHubKeyRow {
	for _, row := range r.Devices {
		if row.Device == device {
			return row
		}
	}
	return GitHubKeyRow{}
}

// The plan reads every device and changes nothing; the yes adds the missing
// keys, makes one where there is none, puts github.com's published host
// keys where they are unknown, records the device's tweak, and reads each
// device again. Nothing is removed.
func TestGitHubKeysPlanThenAdd(t *testing.T) {
	s := newGHKStandIn(t, ghkMachines(), ghkVaultWithToken)
	s.keys = []ghkAccountKey{{ID: 1, Key: strings.Join(strings.Fields(ghkKeyA)[:2], " "), Title: "ctl (lmice)"}, {ID: 2, Key: "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("an old phone")), Title: "old phone"}}
	s.devices["ctl"] = &ghkDevice{home: "/home/a", pub: ghkKeyA, hostKnown: true, pq: true}
	s.devices["lap"] = &ghkDevice{home: "/home/b", pub: ghkKeyB, hostKnown: true, pq: true}
	s.devices["pc"] = &ghkDevice{home: `C:\Users\c`}

	var out bytes.Buffer
	err := runGitHub(cli.Options{JSON: true, Fleet: true, DryRun: true, Rest: []string{"keys"}}, &out)
	if !errors.Is(err, cli.ErrFound) {
		t.Fatalf("the plan: %v, want exit 4", err)
	}
	plan := ghkRows(t, out.Bytes())
	if plan.Account != ghkTestID || plan.Secret != "personal/github-keys" || !plan.DryRun || len(plan.Devices) != 3 {
		t.Fatalf("the plan: %+v", plan)
	}
	if row := ghkRow(plan, "ctl"); row.State != "ok" || !row.OnGitHub || row.Fingerprint != ghkFpA || row.PostQuantum != "mlkem768x25519-sha256" {
		t.Fatalf("ctl: %+v", row)
	}
	if row := ghkRow(plan, "lap"); row.State != "add" || strings.Join(row.Steps, ",") != "add-key" || row.Fingerprint != ghkFpB {
		t.Fatalf("lap: %+v", row)
	}
	if row := ghkRow(plan, "pc"); row.State != "add" || strings.Join(row.Steps, ",") != "make-key,add-key,known-hosts" || row.PostQuantum != "" || row.Key != `C:\Users\c/.ssh/id_ed25519` {
		t.Fatalf("pc: %+v", row)
	}
	if len(plan.Other) != 1 || plan.Other[0].Title != "old phone" {
		t.Fatalf("the account's other keys: %+v", plan.Other)
	}
	if len(s.posted) != 0 || strings.Contains(strings.Join(s.ran, ";"), "keygen") || strings.Contains(strings.Join(s.ran, ";"), "knownhosts") {
		t.Fatalf("the plan changed something: posted %v, ran %v", s.posted, s.ran)
	}

	out.Reset()
	s.ran = nil
	if err := runGitHub(cli.Options{JSON: true, Fleet: true, Yes: true, Rest: []string{"keys"}}, &out); err != nil {
		t.Fatalf("the yes: %v\n%s", err, out.String())
	}
	done := ghkRows(t, out.Bytes())
	for _, d := range []string{"lap", "pc"} {
		if row := ghkRow(done, d); row.State != "added" || row.Auth != "ok" || row.Login != ghkTestID {
			t.Fatalf("%s: %+v", d, row)
		}
	}
	if len(s.posted) != 2 || s.posted[0]["title"] != "lap (lmice)" || s.posted[0]["key"] != strings.Join(strings.Fields(ghkKeyB)[:2], " ") || s.posted[1]["title"] != "pc (lmice)" || s.posted[1]["key"] != strings.Join(strings.Fields(ghkKeyC)[:2], " ") {
		t.Fatalf("posted: %v", s.posted)
	}
	for _, c := range s.calls {
		if strings.HasPrefix(c, "DELETE") || strings.HasPrefix(c, "PATCH") {
			t.Fatalf("something was removed or changed on the account: %v", s.calls)
		}
	}
	if tw, ok := s.tweaks["pc"]; !ok || tw.Name != "github-ssh" || len(tw.Paths) != 3 {
		t.Fatalf("pc's tweak: %+v", s.tweaks)
	}
	if _, ok := s.tweaks["lap"]; ok {
		t.Fatal("lap changed nothing on the device, yet a tweak was recorded")
	}
	if strings.Contains(strings.Join(s.ran, ";"), "ctl keygen") || strings.Contains(strings.Join(s.ran, ";"), "lap keygen") {
		t.Fatalf("a key was made where one was: %v", s.ran)
	}

	// Run again: nothing to do, exit 0.
	out.Reset()
	if err := runGitHub(cli.Options{Fleet: true, Yes: true, Rest: []string{"keys"}}, &out); err != nil {
		t.Fatalf("second run: %v\n%s", err, out.String())
	}
	if len(s.posted) != 2 {
		t.Fatalf("the second run posted again: %v", s.posted)
	}
}

// Without the token the read still says which devices GitHub accepts, and
// the yes refuses, naming what to add to the vault; nothing is asked of
// GitHub's API.
func TestGitHubKeysWithoutAToken(t *testing.T) {
	s := newGHKStandIn(t, ghkMachines(), `{"entries":[{"vault":"personal","name":"github-keys","agents_may":["run"]}]}`)
	s.devices["lap"] = &ghkDevice{home: "/home/b", pub: ghkKeyB, hostKnown: true}
	var out bytes.Buffer
	err := runGitHub(cli.Options{Devices: []string{"lap"}, Rest: []string{"keys"}}, &out)
	if !errors.Is(err, cli.ErrFound) || !strings.Contains(out.String(), "lap: add") || !strings.Contains(out.String(), "Git SSH keys") {
		t.Fatalf("read: %v\n%s", err, out.String())
	}
	out.Reset()
	err = runGitHub(cli.Options{Devices: []string{"lap"}, Yes: true, Rest: []string{"keys"}}, &out)
	if err == nil || !strings.Contains(err.Error(), "github-keys") || !strings.Contains(err.Error(), "admin:public_key") || !strings.Contains(err.Error(), "/vault") {
		t.Fatalf("yes without a token: %v", err)
	}
	if len(s.calls) != 0 || strings.Contains(strings.Join(s.ran, ";"), "keygen") {
		t.Fatalf("asked GitHub %v, ran %v", s.calls, s.ran)
	}
}

// --token names the secret; GitHub's refusals say the next step.
func TestGitHubKeysRefusals(t *testing.T) {
	s := newGHKStandIn(t, ghkMachines(), `{"entries":[]}`)
	s.devices["lap"] = &ghkDevice{home: "/home/b", pub: ghkKeyB, hostKnown: true}
	s.refuse["POST /user/keys"] = 422
	var out bytes.Buffer
	err := runGitHub(cli.Options{Devices: []string{"lap"}, Yes: true, JSON: true, Rest: []string{"keys", "--token", "work/gh"}}, &out)
	if cli.ExitCode(err) != 1 {
		t.Fatalf("a refused key: %v", err)
	}
	if row := ghkRow(ghkRows(t, out.Bytes()), "lap"); row.State != "failed" || !strings.Contains(row.Detail, "deploy key") {
		t.Fatalf("lap: %+v", row)
	}
	s.refuse["GET /user"] = 401
	err = runGitHub(cli.Options{Devices: []string{"lap"}, Rest: []string{"keys", "--token=work/gh"}}, &out)
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || !strings.Contains(err.Error(), "Vault page") {
		t.Fatalf("a refused token: %v", err)
	}
	for _, bad := range [][]string{{"keys", "--token", "no-slash"}, {"keys", "--github-ssh", "-oProxyCommand=x"}, {"keys", "--all"}, {"keys", "--token"}} {
		if err := runGitHub(cli.Options{Rest: bad}, &out); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v, want a usage error", bad, err)
		}
	}
}

// --fleet is every device whose fleet file entry lists checkouts, never a
// server; -d names any machine, a server too.
func TestGitHubKeysWhichDevices(t *testing.T) {
	newGHKStandIn(t, ghkMachines(), ghkVaultWithToken)
	names := func(ms []Machine) string {
		var n []string
		for _, m := range ms {
			n = append(n, m.ID)
		}
		return strings.Join(n, ",")
	}
	got, err := ghkChoose(cli.Options{Fleet: true}, "ctl", ghkMachines())
	if err != nil || names(got) != "ctl,lap,pc" {
		t.Fatalf("--fleet: %s %v", names(got), err)
	}
	got, _ = ghkChoose(cli.Options{Devices: []string{"vps", "vps"}}, "ctl", ghkMachines())
	if names(got) != "vps" {
		t.Fatalf("-d vps: %s", names(got))
	}
	got, _ = ghkChoose(cli.Options{}, "ctl", ghkMachines())
	if names(got) != "ctl" {
		t.Fatalf("no -d: %s", names(got))
	}
	if _, err := ghkChoose(cli.Options{Devices: []string{"nope"}}, "ctl", ghkMachines()); err == nil {
		t.Fatal("an unknown device was taken")
	}
	if ghkTargetFor(Machine{ID: "ctl"}, "ctl", "", "git@alias") != "git@alias" || ghkTargetFor(Machine{ID: "lap"}, "ctl", "", "git@alias") != ghkSSH || ghkTargetFor(Machine{ID: "lap"}, "ctl", "git@x", "git@alias") != "git@x" {
		t.Fatal("the SSH target per device")
	}
}

// Each answer of a device is judged into a person's step where lmice may
// not act.
func TestGitHubKeysJudge(t *testing.T) {
	onAccount := []ghkAccountKey{{ID: 1, Key: strings.Join(strings.Fields(ghkKeyA)[:2], " "), Title: "a"}}
	probe := func(lines ...string) ghkProbe { return ghkParseProbe(strings.Join(lines, "\n")) }
	key := "idfile\t/h/.ssh/id_ed25519\t1\t1"
	pubA := "pub\t/h/.ssh/id_ed25519\t" + ghkKeyA
	pubB := "pub\t/h/.ssh/id_ed25519\t" + ghkKeyB
	for _, c := range []struct {
		name, state, detail string
		p                   ghkProbe
	}{
		{"accepted", "ok", "accepts it as acct", probe("host\tgithub.com", key, pubA, "auth\tHi acct! You've successfully authenticated, but GitHub does not provide shell access.")},
		{"another account", "refused", "greets it as other", probe("host\tgithub.com", key, pubB, "auth\tHi other! You've successfully authenticated, but GitHub does not provide shell access.")},
		{"a deploy key", "refused", "deploy key of other/repo", probe("host\tgithub.com", key, pubB, "auth\tHi other/repo! You've successfully authenticated, but GitHub does not provide shell access.")},
		{"no .pub", "refused", "no .pub beside it", probe("host\tgithub.com", "idfile\t/h/.ssh/id_rsa\t1\t0", "idfile\t/h/.ssh/id_ed25519\t0\t0", "auth\tgit@github.com: Permission denied (publickey).")},
		{"a key without .pub before one with", "add", "adds /h/.ssh/id_ed25519", probe("host\tgithub.com", "idfile\t/h/.ssh/id_rsa\t1\t0", key, pubB, "auth\tgit@github.com: Permission denied (publickey).")},
		{"a dsa key", "refused", "does not take", probe("host\tgithub.com", "idfile\t/h/.ssh/id_dsa\t1\t1", "pub\t/h/.ssh/id_dsa\tssh-dss AAAAB3NzaC1kc3M= x", "auth\tgit@github.com: Permission denied (publickey).")},
		{"listed and still denied", "refused", "still denies", probe("host\tgithub.com", key, pubA, "auth\tgit@github.com: Permission denied (publickey).")},
		{"GitHub not reached", "failed", "did not answer", probe("host\tgithub.com", key, pubB, "auth\tssh: connect to host github.com port 22: Connection timed out")},
		{"an alias to another host", "refused", "reaches ssh.github.com", probe("host\tssh.github.com", key, pubB, "auth\tHost key verification failed.")},
		{"no ssh", "refused", "no OpenSSH client", probe("nossh")},
	} {
		row := GitHubKeyRow{Device: "d", Target: ghkSSH}
		ghkFill(&row, c.p)
		ghkJudge(&row, ghkTestID, onAccount)
		if row.State != c.state || !strings.Contains(row.Detail, c.detail) {
			t.Errorf("%s: %s, %q", c.name, row.State, row.Detail)
		}
	}
	// One key on two devices was moved: neither is added.
	rows := []GitHubKeyRow{{Device: "a", State: "add", Fingerprint: ghkFpB, Steps: []string{"add-key"}}, {Device: "b", State: "add", Fingerprint: ghkFpB, Steps: []string{"add-key"}}, {Device: "c", State: "add", Fingerprint: ghkFpA}}
	ghkSameKey(rows)
	if rows[0].State != "refused" || rows[1].State != "refused" || rows[2].State != "add" || !strings.Contains(rows[0].Detail, "a and b") {
		t.Fatalf("one key on two devices: %+v", rows)
	}
}

func TestGitHubKeysReading(t *testing.T) {
	for line, want := range map[string]string{ghkKeyA: ghkFpA, ghkKeyB: ghkFpB} {
		_, blob, ok := ghkPublicKey(line)
		if !ok || ghkFingerprint(blob) != want {
			t.Errorf("%s: %s, want %s", line, ghkFingerprint(blob), want)
		}
	}
	for _, bad := range []string{"", "ssh-ed25519", "ssh-dss AAAA", "ssh-ed25519 not*base64", "ssh-ed25519 AAA"} {
		if _, _, ok := ghkPublicKey(bad); ok {
			t.Errorf("%q was taken as a key", bad)
		}
	}
	for kex, want := range map[string]string{"mlkem768x25519-sha256,curve25519-sha256": "mlkem768x25519-sha256", "curve25519-sha256,sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512@openssh.com", "curve25519-sha256": ""} {
		if got := ghkPostQuantum(kex); got != want {
			t.Errorf("%s: %q", kex, got)
		}
	}
	for line, want := range map[string]string{"Hi acct! You've successfully authenticated, but GitHub does not provide shell access.": "ok acct", "git@github.com: Permission denied (publickey).": "denied ", "Host key verification failed.": "host-key ", "": "error "} {
		if a, l := ghkAuth(line); a+" "+l != want {
			t.Errorf("%q: %s %s", line, a, l)
		}
	}
}

// The sh steps as they run, with stand-ins for ssh and ssh-keygen and a
// home of the test's own: only the .pub is read, a key is never made over
// one, and known_hosts gets each line once, kept as .bak-DATE first.
func TestGitHubKeysShellSteps(t *testing.T) {
	needsPOSIXShell(t)
	home, bin := t.TempDir(), t.TempDir()
	writeExec := func(name, text string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec("ssh", `case "$1" in
-V) echo "OpenSSH_10.0p2, OpenSSL 3.5" >&2 ;;
-G) printf 'user git\nhostname github.com\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nidentityfile ~/.ssh/id_rsa\nidentityfile ~/.ssh/id_ed25519\n' ;;
*) echo "Pseudo-terminal will not be allocated because stdin is not a terminal." >&2; echo "git@github.com: Permission denied (publickey)." >&2; exit 255 ;;
esac
`)
	writeExec("ssh-keygen", `while [ $# -gt 1 ]; do [ "$1" = -f ] && f=$2; shift; done
printf 'PRIVATE\n' > "$f"; printf '%s\n' "`+ghkKeyB+`" > "$f.pub"
`)
	run := func(script string) (string, error) {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"HOME=" + home, "PATH=" + bin + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(ghkProbeScript(false, "git@github.com"))
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	row := GitHubKeyRow{Target: ghkSSH}
	ghkFill(&row, ghkParseProbe(out))
	if row.Key != home+"/.ssh/id_ed25519" || row.pub != "" || row.Auth != "denied" || row.PostQuantum != "mlkem768x25519-sha256" || row.host != "github.com" {
		t.Fatalf("probe without a key: %+v\n%s", row, out)
	}
	if out, err = run(ghkKeygenScript(false, row.Key, "lap")); err != nil || !strings.Contains(out, "pub\t"+row.Key+"\t"+ghkKeyB) {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	if st, err := os.Stat(filepath.Join(home, ".ssh")); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("~/.ssh: %v %v", st, err)
	}
	if out, err = run(ghkKeygenScript(false, row.Key, "lap")); err == nil || !strings.Contains(out, "makes no key over it") {
		t.Fatalf("keygen over a key: %v\n%s", err, out)
	}
	if out, _ = run(ghkKeygenScript(false, row.Key, "a b")); !strings.Contains(out, "is not used") {
		t.Fatalf("keygen with a name that is no plain word: %s", out)
	}
	out, _ = run(ghkProbeScript(false, "git@github.com"))
	row = GitHubKeyRow{Target: ghkSSH}
	ghkFill(&row, ghkParseProbe(out))
	if row.Fingerprint != ghkFpB || strings.Contains(out, "PRIVATE") {
		t.Fatalf("probe with a key: %+v\n%s", row, out)
	}
	kh := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.WriteFile(kh, []byte("other.example ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := ghkKnownHostsScript(false, []string{strings.Join(strings.Fields(ghkKeyA)[:2], " "), "ssh-dss AAAA"}, "2026-12-06")
	for i := 0; i < 2; i++ {
		if out, err = run(script); err != nil || ghkDoneFile(out) != kh {
			t.Fatalf("known_hosts: %v\n%s", err, out)
		}
	}
	got, _ := os.ReadFile(kh)
	if string(got) != "other.example ssh-ed25519 AAAA\ngithub.com "+strings.Join(strings.Fields(ghkKeyA)[:2], " ")+"\n" {
		t.Fatalf("known_hosts:\n%s", got)
	}
	if bak, err := os.ReadFile(kh + ".bak-2026-12-06"); err != nil || string(bak) != "other.example ssh-ed25519 AAAA\n" {
		t.Fatalf("known_hosts.bak: %q %v", bak, err)
	}
}

// The Windows steps are github-keys.ps1 filled in: every value quoted, no
// comment line sent.
func TestGitHubKeysWindowsSteps(t *testing.T) {
	probe := ghkProbeScript(true, "git@github.com")
	if !strings.Contains(probe, "$step = 'probe'") || !strings.Contains(probe, "$t = 'git@github.com'") || strings.Contains(probe, "@TARGET@") || strings.Contains(probe, "\n#") {
		t.Fatalf("probe:\n%s", probe)
	}
	keygen := ghkKeygenScript(true, `C:\Users\john's\.ssh\id_ed25519`, "pc")
	if strings.Contains(keygen, "$step = 'keygen'") {
		t.Fatalf("a path with a quote was sent:\n%s", keygen)
	}
	keygen = ghkKeygenScript(true, `C:\Users\c\.ssh\id_ed25519`, "pc")
	if !strings.Contains(keygen, `$f = 'C:\Users\c\.ssh\id_ed25519'`) || !strings.Contains(keygen, "$c = 'pc'") {
		t.Fatalf("keygen:\n%s", keygen)
	}
	known := ghkKnownHostsScript(true, []string{strings.Join(strings.Fields(ghkKeyA)[:2], " ")}, "2026-12-06")
	if !strings.Contains(known, "$lines = @('github.com ssh-ed25519 ") || !strings.Contains(known, "$date = '2026-12-06'") {
		t.Fatalf("known_hosts:\n%s", known)
	}
}
