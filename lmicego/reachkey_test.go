package main

import (
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// reach-key.ps1 filled in: read or make, the PC's name in the comment, no
// placeholder left and no comment line sent.
func TestReachKeyScriptIsFilledIn(t *testing.T) {
	for _, create := range []bool{false, true} {
		s := reachKeyFor(create, "pc1")
		if strings.Contains(s, "@MAKE@") || strings.Contains(s, "@NAME@") || !strings.Contains(s, "$name = 'pc1'") || strings.Contains(s, "\n#") {
			t.Fatalf("%v:\n%s", create, s)
		}
		if want := map[bool]string{true: "$make = $true", false: "$make = $false"}[create]; !strings.Contains(s, want) {
			t.Fatalf("%v: no %s", create, want)
		}
	}
	if !strings.Contains(reachKeyScript, `-C lmice-reach@$name -f`) || !strings.Contains(reachKeyScript, `.local\state\linuxmice\fleet`) {
		t.Fatal("the key's comment or place is not the reach line's")
	}
}

func TestParsePCKey(t *testing.T) {
	k, err := parsePCKey("ip=192.168.1.5\nip=100.64.0.30\npub=" + reachTestKey + " someone@pc\n")
	if err != nil || k.Pub != reachTestKey+" someone@pc" || len(k.IPs) != 2 {
		t.Fatalf("%+v %v", k, err)
	}
	if k, err := parsePCKey("ip=100.64.0.30\nnone=C:\\x\\id_ed25519\n"); err != nil || k.None == "" || k.Pub != "" {
		t.Fatalf("none: %+v %v", k, err)
	}
	for _, bad := range []string{"", "ip=1.2.3.4\n", "error=no ssh-keygen\n"} {
		if _, err := parsePCKey(bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
	if got := pcKeyLine(reachTestKey+" Jane@PC", "pc1"); got != reachTestKey+" lmice-reach@pc1" {
		t.Fatal(got)
	}
}

// The address is the first on the fleet's networks in their order, as the
// reach line picks it; a LAN or internet address never.
func TestPCFleetAddress(t *testing.T) {
	wg := netip.MustParsePrefix("10.78.0.0/24")
	ips := []string{"192.168.1.5", "10.78.0.9", "100.64.0.30"}
	if got := pcFleetAddress([]netip.Prefix{tailnetPrefix, wg}, ips); got != "100.64.0.30" {
		t.Fatal(got)
	}
	if got := pcFleetAddress([]netip.Prefix{wg, tailnetPrefix}, ips); got != "10.78.0.9" {
		t.Fatal(got)
	}
	if got := pcFleetAddress([]netip.Prefix{tailnetPrefix}, []string{"192.168.1.5", "8.8.8.8", "x"}); got != "" {
		t.Fatal(got)
	}
}

// fakePCKey answers reach-key.ps1 for pc1 as a PC with or without its key,
// and counts what it was asked to make.
func fakePCKey(t *testing.T, has bool, ips ...string) *[]bool {
	t.Helper()
	asked := &[]bool{}
	old := readPCKey
	t.Cleanup(func() { readPCKey = old })
	readPCKey = func(m Machine, this string, create bool) (pcKey, error) {
		*asked = append(*asked, create)
		if m.ID != "pc1" {
			return pcKey{}, errors.New("not pc1")
		}
		k := pcKey{IPs: ips}
		if has || create {
			k.Pub = reachTestKey + " Jane@PC1"
		} else {
			k.None = `C:\Users\Jane\.local\state\linuxmice\fleet\id_ed25519`
		}
		return k, nil
	}
	return asked
}

// A Windows PC of the fleet that handed in no key: --controller reads its
// own key over its SSH (-n makes nothing), and one it does not have is made
// there only once approved.
func TestFleetReachControllerMakesThePCsKeyOverItsSSH(t *testing.T) {
	needsPOSIXShell(t)
	newControllerBox(t, "")
	// A health probe that answers well, every other ssh call refused.
	dir := t.TempDir()
	ssh := filepath.Join(dir, "ssh")
	os.WriteFile(ssh, []byte("#!/bin/sh\ncat >/dev/null\ncase \"$*\" in *Jane@pc1*) printf 'os=Windows\\nencryption=on|C:\\n' ;; *) echo 'not this one' >&2; exit 255 ;; esac\n"), 0o755)
	t.Setenv("LINUXMICE_SSH_BIN", ssh)

	asked := fakePCKey(t, true, "192.168.1.5", "100.64.0.30")
	var err error
	said := stderrOf(t, func() {
		err = fleetReach(cli.Options{DryRun: true}, []string{"pc1", "--controller"}, &strings.Builder{})
	})
	fp, _ := keyFingerprint(reachTestKey)
	if !errors.Is(err, cli.ErrPlanned) || !strings.Contains(said, "Make pc1 a second controller") || !strings.Contains(said, fp) || !strings.Contains(said, "read on pc1 over its SSH") || !strings.Contains(said, "from 100.64.0.30 only") {
		t.Fatalf("-n with its key there: %v\n%s", err, said)
	}
	if len(*asked) != 1 || (*asked)[0] {
		t.Fatalf("-n made a key: %v", *asked)
	}

	asked = fakePCKey(t, false, "100.64.0.30")
	said = stderrOf(t, func() {
		err = fleetReach(cli.Options{DryRun: true}, []string{"pc1", "--controller"}, &strings.Builder{})
	})
	if !errors.Is(err, cli.ErrPlanned) || !strings.Contains(said, "a new key of its own") || !strings.Contains(said, "made on pc1 itself over its SSH first") || !strings.Contains(said, "never leaves the PC") {
		t.Fatalf("-n without its key: %v\n%s", err, said)
	}
	if len(*asked) != 1 || (*asked)[0] {
		t.Fatalf("-n made a key: %v", *asked)
	}
	// Without -y and a terminal: asked, nothing made.
	stderrOf(t, func() { err = fleetReach(cli.Options{}, []string{"pc1", "--controller"}, &strings.Builder{}) })
	if cli.ExitCode(err) != 3 || len(*asked) != 2 || (*asked)[1] {
		t.Fatalf("without -y: %v %v", err, *asked)
	}

	// Approved: made once, then let in with that key: on this machine (the
	// test's own home) by the real script, the other devices refuse here.
	saved := controllerSkillsSettings
	t.Cleanup(func() { controllerSkillsSettings = saved })
	controllerSkillsSettings = func() (string, bool) { return "", false }
	var out strings.Builder
	stderrOf(t, func() { err = fleetReach(cli.Options{Yes: true, JSON: true}, []string{"pc1", "--controller"}, &out) })
	if len(*asked) != 4 || !(*asked)[3] {
		t.Fatalf("-y: asked %v (%v)", *asked, err)
	}
	var answer struct {
		Fingerprint, From string
	}
	if json.Unmarshal([]byte(out.String()), &answer) != nil || answer.Fingerprint != fp || answer.From != "100.64.0.30" {
		t.Fatalf("-y: %v\n%s", err, out.String())
	}
	home, _ := os.UserHomeDir()
	keys, _ := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if !strings.Contains(string(keys), `from="100.64.0.30",restrict,port-forwarding,pty `+reachTestKey+" lmice-reach@pc1") {
		t.Fatalf("authorized_keys here:\n%s", keys)
	}
}

// What keeps today's error: no --controller, a PC that is no Windows PC of
// the fleet, one that is offline; and a PC with no address on the fleet's
// networks is let in from nowhere.
func TestFleetReachControllerWithoutAKeyRefuses(t *testing.T) {
	newControllerBox(t, "")
	asked := fakePCKey(t, false, "192.168.1.5")
	for _, words := range [][]string{{"pc1"}, {"box1", "--controller"}, {"nosuch", "--controller"}} {
		err := fleetReach(cli.Options{DryRun: true}, words, &strings.Builder{})
		if cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "handed in no key") {
			t.Fatalf("%v: %v", words, err)
		}
	}
	if len(*asked) != 0 {
		t.Fatalf("asked a PC it should not: %v", *asked)
	}
	err := fleetReach(cli.Options{DryRun: true}, []string{"pc1", "--controller"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "no IPv4 address on") || !strings.Contains(err.Error(), "192.168.1.5") {
		t.Fatalf("no fleet address: %v", err)
	}
	old := readPCKey
	readPCKey = func(Machine, string, bool) (pcKey, error) {
		return pcKey{}, errors.New("pc1: the SSH connection ended")
	}
	defer func() { readPCKey = old }()
	err = fleetReach(cli.Options{DryRun: true}, []string{"pc1", "--controller"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "did not answer over its SSH") || !strings.Contains(err.Error(), "handed in no key") {
		t.Fatalf("unreachable: %v", err)
	}
}
