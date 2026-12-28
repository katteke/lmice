package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// lmice harden answers as the Linux lmice's Rust part did: the goldens in
// testdata/harden are its report of the same probe answer (a device with
// both rules on, multipath TCP off, SCTP blocked, containers with their
// own multipath TCP and listeners; names and addresses made neutral) and
// of a name the fleet does not know.
func TestHardenAnswersAsTheRustPartDid(t *testing.T) {
	answer, err := os.ReadFile(filepath.Join("testdata", "harden", "box1-answer.txt"))
	if err != nil {
		t.Fatal(err)
	}
	fleet := &toolsFleet{this: "box1", loaded: true, machines: []Machine{{ID: "box1", Kind: "device"}}}
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar = old })
	toolsRunVar = func(_ *toolsFleet, device, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		if device != "box1" || !strings.HasPrefix(script, "lmr_reads=1\n") || !strings.Contains(script, "lmroot firewall nft-table ip6 lmice_harden6") {
			t.Fatalf("%s: %s", device, script)
		}
		return true, string(answer), nil
	}
	for _, c := range []struct{ golden, device string }{
		{"box1.txt", "box1"}, {"box1.json", "box1"}, {"unknown.txt", "nosuch"}, {"unknown.json", "nosuch"},
	} {
		t.Run(c.golden, func(t *testing.T) {
			report := HardenReport{SchemaVersion: hardenSchema, Devices: []DeviceHarden{deviceHarden(fleet, c.device, false)}}
			var got strings.Builder
			if strings.HasSuffix(c.golden, ".json") {
				if err := cli.WriteJSON(&got, report); err != nil {
					t.Fatal(err)
				}
			} else {
				got.WriteString(hardenText(report) + "\n")
			}
			want, err := os.ReadFile(filepath.Join("testdata", "harden", c.golden))
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != string(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got.String(), want)
			}
		})
	}
}

// A probe's answer becomes a verdict, as the Rust part's tests had it.
func TestHardenProbeAnswerBecomesAVerdict(t *testing.T) {
	open := parseHarden("vps", "os=Linux\nsudo=yes\nkernel=6.8.0-147-generic\nmptcp=1\noptions=off\nboot=absent\nlistener=*:8090|pocketbase\nlistener=127.0.0.1:7|pocketbase\n")
	if open.Status != "ok" || open.Hardened || open.MPTCP != "on" || len(open.MPTCPListeners) != 2 || !strings.Contains(open.Detail, "NOT dropped") || !strings.Contains(open.Detail, "pocketbase") {
		t.Fatalf("%+v", open)
	}
	if !strings.HasSuffix(hardenText(HardenReport{Devices: []DeviceHarden{open}}), "\napply with: lmice harden apply --device D (asks first; --keep-mptcp keeps multipath TCP, --keep-sctp SCTP)") {
		t.Fatal("an open device names apply")
	}
	done := parseHarden("vps", "os=Linux\nsudo=yes\nkernel=x\nmptcp=0\noptions=on\nfragments=on\ndropped=3\nboot=enabled\nlistener=*:22|sshd\n")
	if !done.Hardened || !done.AtBoot || done.Dropped != 3 || !strings.Contains(done.Detail, "keep it until their service restarts") {
		t.Fatalf("%+v", done)
	}
	if parseHarden("mac", "os=Darwin\n").Status != "not Linux" {
		t.Fatal("a Mac")
	}
	boxed := parseHarden("vps", "os=Linux\nsudo=yes\nmptcp=0\noptions=on\nfragments=on\nboot=enabled\ncontainer=caddy|1\ncontainer=db|0\nlistener=0.0.0.0:443|container caddy\n")
	if strings.Join(boxed.ContainersWithMPTCP, ",") != "caddy" || !strings.Contains(boxed.Detail, "covers them") || !boxed.Hardened {
		t.Fatalf("%+v", boxed)
	}
	if !parseHarden("old", "os=Linux\nsudo=yes\nmptcp=absent\noptions=on\nfragments=on\nboot=enabled\n").Hardened {
		t.Fatal("a kernel without multipath TCP is fine")
	}
	openSCTP := parseHarden("vps", "os=Linux\nsudo=yes\nmptcp=0\noptions=on\nfragments=on\nboot=enabled\nsctp=loadable\n")
	if openSCTP.Hardened || !strings.Contains(openSCTP.Detail, "SCTP NOT blocked") || strings.Fields(hardenDeviceText(openSCTP))[1] != "partly" {
		t.Fatalf("%+v", openSCTP)
	}
	for state, hardened := range map[string]bool{"blocked": true, "absent": true, "builtin": true, "loaded": false} {
		if r := parseHarden("box", "os=Linux\nsudo=yes\nmptcp=0\noptions=on\nfragments=on\nboot=enabled\nsctp="+state+"\n"); r.Hardened != hardened {
			t.Errorf("sctp=%s", state)
		}
	}
	missing := parseHarden("vps", "os=Linux\nsudo=yes\nmptcp=0\noptions=on\nfragments=off\nboot=enabled\nsctp=blocked\n")
	if missing.Hardened || !strings.Contains(missing.Detail, "IPv6 fragments NOT dropped") || strings.Fields(hardenDeviceText(missing))[1] != "partly" {
		t.Fatalf("%+v", missing)
	}
	frag := parseHarden("vps", "os=Linux\nsudo=yes\nmptcp=0\noptions=on\nfragments=on\nfragments_dropped=4\nboot=enabled\nsctp=blocked\n")
	if !frag.Hardened || frag.FragmentsDropped != 4 || !strings.Contains(frag.Detail, "IPv6 fragments dropped (4 so far)") {
		t.Fatalf("%+v", frag)
	}
	if r := parseHarden("vps", "os=Linux\nsudo=yes\nmptcp=0\noptions=on\nboot=enabled\nsctp=blocked\n"); r.IPv6FragmentsDropped != "unknown" || r.Hardened {
		t.Fatalf("an old helper: %+v", r)
	}
	if r := parseHarden("vps", "os=Linux\nsudo=yes\nmptcp=0\noptions=no-nft\n"); r.IPv6FragmentsDropped != "no-nft" {
		t.Fatalf("%+v", r)
	}
}

// The fallback through sudo -n writes lmice-root's files: the rules
// checked before they are loaded, at boot by the unit, multipath TCP off in
// the containers too, SCTP blocked and unloaded; --until-reboot writes
// nothing that lasts; off keeps the files; the read changes nothing; and
// every script parses as sh.
func TestHardenScripts(t *testing.T) {
	script := hardenApplyScript(false, false, false)
	for _, want := range []string{
		"meta l4proto tcp ip hdrlength gt 5 counter drop", "priority -300", "-c -f /etc/linuxmice/harden.nft.new",
		"WantedBy=sysinit.target", "net.mptcp.enabled = 0", `nsenter -t "$pid" -n sysctl -q -w net.mptcp.enabled=0`,
		`install sctp /bin/false\n' | sudo -n tee /etc/modprobe.d/lmice-harden.conf`, "sudo -n modprobe -r sctp",
		"table ip6 lmice_harden6 {", "priority -450;", "iif != lo exthdr frag exists counter drop",
		"ExecStop=-%s delete table ip6 lmice_harden6", `"$nft" "$nft" "$nft"`,
		"aside /etc/linuxmice/harden.nft /etc/linuxmice/harden.nft.new", `aside "$u" "$tmp"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("apply lacks %q", want)
		}
	}
	if strings.Contains(hardenApplyScript(true, false, false), "net.mptcp.enabled = 0") || strings.Contains(hardenApplyScript(false, true, false), "install sctp") {
		t.Error("--keep-mptcp, --keep-sctp")
	}
	nowOnly := hardenApplyScript(false, false, true)
	if !strings.Contains(nowOnly, "tee /run/modprobe.d/lmice-harden.conf") || !strings.Contains(nowOnly, "-f /run/lmice-harden.nft") || !strings.Contains(nowOnly, "sysctl -q -w net.mptcp.enabled=0") {
		t.Error(nowOnly)
	}
	for _, lasting := range []string{"/etc/", "systemctl", "WantedBy"} {
		if strings.Contains(nowOnly, lasting) {
			t.Errorf("--until-reboot writes nothing that lasts: %s", lasting)
		}
	}
	if !strings.Contains(hardenOffScript, ".bak-$d") || !strings.Contains(hardenOffScript, "/etc/modprobe.d/lmice-harden.conf") || !strings.Contains(hardenOffScript, "nft delete table ip6 lmice_harden6") {
		t.Error("off")
	}
	probe := hardenProbe()
	for _, never := range []string{"tee ", "mv ", "sysctl -w", "modprobe -r"} {
		if strings.Contains(probe, never) {
			t.Errorf("the read %s", never)
		}
	}
	if _, err := exec.LookPath("sh"); err != nil {
		return
	}
	for _, s := range []string{script, hardenApplyScript(true, true, true), hardenThroughRoot("harden off", hardenOffScript), probe, hardenProbeLive()} {
		if out, err := exec.Command("sh", "-n", "-c", s).CombinedOutput(); err != nil {
			t.Errorf("%v: %s\n%s", err, out, s)
		}
	}
}

// apply asks first (-n changes nothing), goes through lmice-root where it
// is installed, records the change and reads again live; the script's
// error= line and a run that did not finish are said with the device; off
// takes no options and --fleet changes nothing.
func TestHardenApplyAndOff(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "events.jsonl"))
	t.Setenv("LMICE_FLEET", "")
	useFleetList(t, `{"this_device": "box1", "machines": [{"id": "box1", "kind": "device", "windows": false, "ssh": ["false"]}, {"id": "box2", "kind": "device", "windows": false, "ssh": ["false"]}]}`)
	old := toolsRunVar
	t.Cleanup(func() { toolsRunVar, cli.PendingPlan = old, nil })
	var scripts []string
	answer := "applied=yes\n"
	toolsRunVar = func(_ *toolsFleet, device, script string, _ time.Duration) (bool, string, *toolsUnreached) {
		if device != "box2" {
			t.Fatalf("ran on %s", device)
		}
		scripts = append(scripts, script)
		if strings.Contains(script, "applied=yes") {
			return true, answer, nil
		}
		return true, "os=Linux\nsudo=yes\nkernel=x\nmptcp=0\noptions=on\nfragments=on\nboot=enabled\nsctp=blocked\n", nil
	}
	if err := hardenFleet(cli.Options{DryRun: true, Devices: []string{"box2"}, Rest: []string{"apply"}}, &strings.Builder{}); err != cli.ErrPlanned || len(scripts) != 0 {
		t.Fatalf("-n: %v %d", err, len(scripts))
	}
	var out strings.Builder
	if err := hardenFleet(cli.Options{Yes: true, Devices: []string{"box2"}, Rest: []string{"apply", "--keep-sctp"}}, &out); err != nil {
		t.Fatal(err)
	}
	if len(scripts) != 2 || !strings.Contains(scripts[0], `$lmr_run harden apply --keep-sctp; exit $?; fi`) || strings.HasPrefix(scripts[1], "lmr_reads=1\n") {
		t.Fatalf("%d scripts", len(scripts))
	}
	if out.String() != "box2           hardened  TCP with IPv4 options dropped (0 so far); IPv6 fragments dropped (0 so far); multipath TCP off; SCTP blocked\n" {
		t.Fatalf("%q", out.String())
	}
	log, _ := os.ReadFile(filepath.Join(home, "events.jsonl"))
	if !strings.Contains(string(log), `"action":"harden.apply"`) || !strings.Contains(string(log), "Drop TCP packets with IPv4 options and incoming IPv6 fragments (all but loopback's, before connection tracking), turn multipath TCP off on box2?") {
		t.Fatalf("%s", log)
	}
	answer = "error=needs passwordless sudo on box2\n"
	if err := hardenFleet(cli.Options{Yes: true, Devices: []string{"box2"}, Rest: []string{"apply"}}, &out); err == nil || err.Error() != "box2: needs passwordless sudo on box2" {
		t.Fatal(err)
	}
	answer = "applied=no\nsomething went wrong\n"
	if err := hardenFleet(cli.Options{Yes: true, Devices: []string{"box2"}, Rest: []string{"apply"}}, &out); err == nil || err.Error() != "box2: something went wrong" {
		t.Fatal(err)
	}
	for _, o := range []cli.Options{{Rest: []string{"off", "--keep-sctp"}}, {Rest: []string{"apply", "--other"}}, {Rest: []string{"bogus"}}, {Fleet: true, Rest: []string{"apply"}}} {
		if err := hardenFleet(o, &out); cli.ExitCode(err) != 2 {
			t.Errorf("%+v: %v", o, err)
		}
	}
}
