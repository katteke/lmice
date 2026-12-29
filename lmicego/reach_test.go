package main

import (
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const reachTestKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N"

// Command tests change the process environment and run serially. Never
// let an unexpected path through a fixture run the real SSH client.
func stubReach(t *testing.T) {
	t.Helper()
	exec, probe, tty := reachExec, reachProbe, reachTTY
	t.Cleanup(func() { reachExec, reachProbe, reachTTY = exec, probe, tty })
	reachTTY = func() bool { return false }
	reachProbe = func([]string) (int, string) { return 0, "" }
	reachExec = func([]string) (int, error) {
		t.Fatal("unexpected remote command")
		return 0, nil
	}
}

// reachHome is a PC's profile with a reach list and a key (never a real
// one), with lmice.exe's Windows paths on and ssh replaced.
func reachHome(t *testing.T, list string) (home string, calls *[][]string) {
	t.Helper()
	home = t.TempDir()
	setTestHome(t, home)
	t.Setenv("USERPROFILE", home)
	// Started here, not over SSH (a run over SSH never passes a command on).
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("LMICE_REACHED", "")
	l, key, _ := reachFiles(home)
	if err := os.MkdirAll(filepath.Dir(l), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if list != "" {
		_ = os.WriteFile(l, []byte(list), 0o600)
	}
	_ = os.WriteFile(key, []byte("PRIVATE"), 0o600)
	old := platform.NativeWindows
	platform.NativeWindows = true
	t.Cleanup(func() { platform.NativeWindows = old })
	stubReach(t)
	calls = &[][]string{}
	return home, calls
}

const twoDevices = `# written by the install line
[[device]]
name = "homeserver"
ssh = "ops@100.64.0.1"

[[device]]
name = "macbox"
ssh = "mac@100.64.0.2"
`

func TestReachListReadsOnlyPlainDevices(t *testing.T) {
	got, err := parseReach(twoDevices)
	if err != nil || len(got) != 2 || got[0] != (reachDevice{"homeserver", "ops@100.64.0.1"}) || got[1].Name != "macbox" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{
		"[[device]]\nname = \"x\"\nssh = \"-oProxyCommand=calc@h\"\n",
		"[[device]]\nname = \"x\"\nssh = \"u@h; rm -rf /\"\n",
		"[[device]]\nname = \"a b\"\nssh = \"u@h\"\n",
		"name = \"x\"\n",
		"[[device]]\nname = \"x\"\nssh = \"u@h\"\nproxy = \"y\"\n",
	} {
		if _, err := parseReach(bad); err == nil {
			t.Fatalf("taken: %q", bad)
		}
	}
}

// goOnlyAs runs a test as lmice.exe (windows) or lmice on macOS (mac).
func goOnlyAs(t *testing.T, system string) {
	t.Helper()
	oldWindows, oldMac := platform.NativeWindows, platform.NativeMac
	platform.NativeWindows, platform.NativeMac = system == "windows", system == "mac"
	t.Cleanup(func() { platform.NativeWindows, platform.NativeMac = oldWindows, oldMac })
}

func TestReachRunsOnTheFleetWhatThePCDoesNotRun(t *testing.T) {
	goOnlyAs(t, "windows")
	this := platform.DeviceName("")
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"attention"}, true},
		{[]string{"health", "--fleet"}, true},
		{[]string{"health", "-d", "macbox"}, true},
		{[]string{"health", "-d", strings.ToUpper(this)}, false},
		{[]string{"health"}, false},
		{[]string{"power", "lid", "stay-on", "-y"}, false},
		{[]string{"fleet", "exec", "sparebox", "--", "uptime"}, true},
		{[]string{"fleet", "standalone", "--repo", "x"}, false},
		{[]string{"inventory", "compare", "homeserver", "macbox"}, true},
		{[]string{"hardware", "compare", "homeserver", "macbox"}, true},
		{[]string{"guide"}, false},
		{[]string{"guide", "--fleet"}, true},
		{[]string{"version"}, false},
		{[]string{}, false},
		{[]string{"checkouts"}, false},
		{[]string{"checkouts", "cached"}, false},
		{[]string{"checkouts", "update"}, false},
		{[]string{"checkouts", "hygiene"}, false},
		{[]string{"checkouts", "hygiene", "scan"}, false},
		{[]string{"checkouts", "schedule", "on"}, false},
		{[]string{"checkouts", "origin"}, false},
		{[]string{"checkouts", "-d", strings.ToUpper(this)}, false},
		{[]string{"checkouts", "-d", "macbox"}, true},
		{[]string{"checkouts", "--fleet"}, true},
		{[]string{"checkouts", "add", "myrepo", "-d", strings.ToUpper(this)}, true},
	} {
		name, opts, err := cli.Parse(c.args)
		if err != nil {
			t.Fatal(err)
		}
		if got := reachWanted(name, opts); got != c.want {
			t.Errorf("%v: reach %v, want %v", c.args, got, c.want)
		}
	}
}

// The Linux lmice's net join runs `lmice net member` on the Mac over SSH,
// as root: the Mac's lmice runs it itself, never passing it on.
func TestAMacRunsItsOwnSideOfNetJoin(t *testing.T) {
	goOnlyAs(t, "mac")
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"net", "member", "key", "-y"}, false},
		{[]string{"net", "member", "finish", "--staged", "-y"}, false},
		{[]string{"net", "join", "-d", "macbox"}, true},
	} {
		name, opts, err := cli.Parse(c.args)
		if err != nil {
			t.Fatal(err)
		}
		if got := reachWanted(name, opts); got != c.want {
			t.Errorf("%v: reach %v, want %v", c.args, got, c.want)
		}
	}
}

// Through lmice's whole front door, as the join's SSH reaches the Mac:
// neither passed on nor refused, so net member's own word check answers.
func TestAMacsLmiceRunsNetMemberThroughRun(t *testing.T) {
	goOnlyAs(t, "mac")
	t.Setenv("HOME", t.TempDir())
	err := run([]string{"net", "member"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "key|stage|unstage|finish") {
		t.Fatalf("got %v", err)
	}
}

func TestReachRunsTheFleetsLmiceAsTyped(t *testing.T) {
	_, calls := reachHome(t, twoDevices)
	reachExec = func(args []string) (int, error) {
		*calls = append(*calls, args)
		return 0, nil
	}
	if err := run([]string{"fleet", "exec", "sparebox", "--", "echo 'a b'; id"}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 {
		t.Fatalf("calls: %v", *calls)
	}
	args := (*calls)[0]
	remote := args[len(args)-1]
	if remote != `PATH="$HOME/.local/bin:$PATH"; export PATH; LMICE_REACHED=1; export LMICE_REACHED; exec lmice 'fleet' 'exec' 'sparebox' '--' 'echo '\''a b'\''; id'` {
		t.Fatalf("remote: %s", remote)
	}
	if args[len(args)-3] != "--" || args[len(args)-2] != "ops@100.64.0.1" || !slices.Contains(args, "HostKeyAlias=homeserver") || !slices.Contains(args, "-T") || !slices.Contains(args, "BatchMode=yes") || !slices.Contains(args, "StrictHostKeyChecking=yes") {
		t.Fatalf("ssh: %v", args)
	}
	// The fleet's guide is its own `lmice guide`.
	*calls = nil
	_ = run([]string{"guide", "--fleet"}, &strings.Builder{})
	if r := (*calls)[0]; r[len(r)-1] != `PATH="$HOME/.local/bin:$PATH"; export PATH; LMICE_REACHED=1; export LMICE_REACHED; exec lmice 'guide'` {
		t.Fatalf("guide: %v", r[len(r)-1])
	}
}

func TestFirstAnswerPreservesProbeOrderAndHostErrors(t *testing.T) {
	f := reachFleet{Devices: []reachDevice{{"one", "user@one"}, {"two", "user@two"}, {"three", "user@three"}}}
	for _, tc := range []struct {
		name       string
		answer     int
		firstError string
		wantError  string
	}{
		{"first answers", 0, "", ""},
		{"later answer wins", 1, "Host key verification failed", ""},
		{"offline", -1, "", ""},
		{"first host error wins", -1, "Host key verification failed", "for one in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			probe := func(args []string) (int, string) {
				i := n
				n++
				if args[len(args)-2] != f.Devices[i].SSH || args[len(args)-1] != "true" || !slices.Contains(args, "-T") {
					t.Fatalf("unexpected probe %v", args)
				}
				if i == tc.answer {
					return 0, ""
				}
				if i > 0 && tc.firstError != "" {
					return 255, "REMOTE HOST IDENTIFICATION HAS CHANGED"
				}
				return 255, tc.firstError
			}
			var progress strings.Builder
			d, err := f.firstAnswer(probe, &progress)
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantError)
			}
			if tc.answer < 0 {
				if d != nil || n != len(f.Devices) {
					t.Fatalf("device %v after %d probes", d, n)
				}
			} else if d == nil || *d != f.Devices[tc.answer] || n != tc.answer+1 {
				t.Fatalf("device %v after %d probes", d, n)
			}
			if strings.Count(progress.String(), "trying ") != n-1 {
				t.Errorf("progress %q", progress.String())
			}
		})
	}
}

// A device that does not answer the probe is passed over; the command runs
// once, on the first that does, and its own exit code comes back, 255 too:
// lmice fleet exec to a device that is off ends with 255, and that must
// never run the command a second time on the next device.
func TestReachRunsTheCommandOnceOnTheFirstDeviceThatAnswers(t *testing.T) {
	_, calls := reachHome(t, twoDevices)
	var probes []string
	answer := map[string]int{}
	reachProbe = func(args []string) (int, string) {
		target := args[len(args)-2]
		probes = append(probes, target)
		if args[len(args)-1] != "true" || !slices.Contains(args, "-T") {
			t.Fatalf("probe: %v", args)
		}
		return answer[target], ""
	}
	code := 3
	reachExec = func(args []string) (int, error) {
		*calls = append(*calls, args)
		return code, nil
	}
	answer["ops@100.64.0.1"] = 255
	err := run([]string{"tools", "roll", "lmice"}, &strings.Builder{})
	var remote cli.RemoteExit
	if !errors.As(err, &remote) || cli.ExitCode(err) != 3 {
		t.Fatalf("err %v, exit %d", err, cli.ExitCode(err))
	}
	if len(*calls) != 1 || !slices.Contains((*calls)[0], "mac@100.64.0.2") || len(probes) != 2 {
		t.Fatalf("calls %v, probes %v", *calls, probes)
	}
	// The first answers and the command itself ends with 255: passed
	// back, not run again on macbox.
	answer["ops@100.64.0.1"], code, probes, *calls = 0, 255, nil, nil
	err = run([]string{"fleet", "exec", "oldlaptop", "--", "uptime"}, &strings.Builder{})
	if !errors.As(err, &remote) || cli.ExitCode(err) != 255 || len(*calls) != 1 || len(probes) != 1 {
		t.Fatalf("err %v, calls %v, probes %v", err, *calls, probes)
	}
	// Neither answers: nothing runs, one error that says what to check.
	answer["ops@100.64.0.1"], answer["mac@100.64.0.2"], *calls = 255, 255, nil
	err = run([]string{"attention"}, &strings.Builder{})
	if err == nil || errors.As(err, &remote) || !strings.Contains(err.Error(), "lmice fleet reach") || len(*calls) != 0 {
		t.Fatalf("err %v, calls %v", err, *calls)
	}
}

func TestReachWithoutAListStaysAFleetOfOne(t *testing.T) {
	reachHome(t, "")
	reachExec = func([]string) (int, error) { t.Fatal("ssh without a reach list"); return 0, nil }
	err := run([]string{"router"}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "not in lmice for Windows") {
		t.Fatalf("err %v", err)
	}
}

// The options are ones OpenSSH reads, and a profile folder with a space in
// it stays one known_hosts path.
func TestReachSSHOptionsAreOpenSSHs(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh here")
	}
	args := reachSSHArgs("/x/id_ed25519", "/home/a b/.local/state/linuxmice/fleet/known_hosts", reachDevice{"macbox", "mac@100.64.0.2"}, true, "exec lmice 'health'")
	out, err := exec.Command(ssh, append([]string{"-G"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G: %v %s", err, out)
	}
	text := strings.ReplaceAll(string(out), "\r\n", "\n")
	for _, want := range []string{"hostname 100.64.0.2", "user mac", "hostkeyalias macbox", "userknownhostsfile /home/a b/.local/state/linuxmice/fleet/known_hosts\n", "batchmode yes", "stricthostkeychecking true", "identitiesonly yes", "globalknownhostsfile none", "forwardagent no", "clearallforwardings yes", "connecttimeout 5", "requesttty true"} {
		if !strings.Contains(text, want) {
			t.Errorf("ssh -G has no %q", want)
		}
	}
}

func TestFleetReachTakesOnlyAPublicKeyAndAnAddress(t *testing.T) {
	for _, words := range [][]string{
		{},
		{"pc", "--key", "ssh-rsa AAAAB3 x", "--from", "100.64.0.7"},
		{"pc", "--key", reachTestKey + "\nssh-ed25519 AAAA", "--from", "100.64.0.7"},
		{"pc", "--key", reachTestKey + " x'y", "--from", "100.64.0.7"},
		{"pc", "--key", reachTestKey, "--from", "100.64.0.0/10"},
		{"pc", "--key", reachTestKey, "--from", "*"},
		{"pc", "--key", reachTestKey},
		{"pc", "--key", reachTestKey, "--from", "100.64.0.7", "--proxy"},
		// Not a tailnet address: the LAN, the internet, another range.
		{"pc", "--key", reachTestKey, "--from", "192.168.1.5"},
		{"pc", "--key", reachTestKey, "--from", "8.8.8.8"},
		{"pc", "--key", reachTestKey, "--from", "100.128.0.1"},
		{"pc", "--key", reachTestKey, "--from", "::1"},
		// The key's own length field is not 32: not an ed25519 key.
		{"pc", "--key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5BBBBI" + strings.Repeat("A", 43), "--from", "100.64.0.7"},
	} {
		err := fleetReach(cli.Options{Yes: true}, words, &strings.Builder{})
		if cli.ExitCode(err) != 2 {
			t.Fatalf("%q: %v", words, err)
		}
	}
	if !reachKeyPattern.MatchString(reachTestKey+" lmice-reach@pc1") || !reachKeyPattern.MatchString(reachTestKey) || !ed25519Blob(strings.Fields(reachTestKey)[1]) {
		t.Fatal("a plain key line refused")
	}
	for addr, want := range map[string]bool{"100.64.0.1": true, "100.127.255.254": true, "fd7a:115c:a1e0::5": true, "100.63.0.1": false, "fd7a:115c:a1e1::5": false} {
		if tailnetAddress(net.ParseIP(addr)) != want {
			t.Errorf("%s: tailnet %v", addr, !want)
		}
	}
}

// The line fleet reach puts on a device, by its own scripts on a test's
// authorized_keys with the real ssh-keygen: added once from the address
// only, then "already"; the same key from another address, or another key
// of the same PC, stops it, so no older or wider line stays in beside it.
func TestFleetReachLineOnADevice(t *testing.T) {
	needsPOSIXShell(t) // the sh a Linux device runs
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen here")
	}
	dir := t.TempDir()
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "other")).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	otherPub, _ := os.ReadFile(filepath.Join(dir, "other.pub"))
	blob := strings.Fields(reachTestKey)[1]
	fp, _ := keyFingerprint(reachTestKey)
	ip := net.ParseIP("100.101.102.103")
	entry := reachEntry(ip, blob, "pc1")
	if entry != `from="100.101.102.103",restrict,port-forwarding,pty `+reachTestKey+` lmice-reach@pc1` {
		t.Fatalf("entry: %s", entry)
	}
	before := reachEntryBefore(ip, blob, "pc1")
	if before != `from="100.101.102.103",restrict,pty `+reachTestKey+` lmice-reach@pc1` {
		t.Fatalf("before: %s", before)
	}
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	add := func(line string) string {
		t.Helper()
		// As fleetReach writes it: OLD is the older line (no port
		// forwarding) for the same key and address.
		script := fmt.Sprintf("FP=%s\nLINE=%s\nOLD=%s\nD=2026-11-11\nDEV=macbox\nCOMMENT=%s\n%s%s", shellQuote(fp), shellQuote(line), shellQuote(before), shellQuote(" lmice-reach@pc1"), reachCheckScript, sshAddScript)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := add(entry); !strings.Contains(out, "added=") {
		t.Fatalf("first: %s", out)
	}
	if raw, _ := os.ReadFile(keys); string(raw) != entry+"\n" {
		t.Fatalf("authorized_keys: %q", raw)
	}
	if out := add(entry); !strings.Contains(out, "already=") {
		t.Fatalf("again: %s", out)
	}
	if out := add(reachEntry(net.ParseIP("100.101.102.104"), blob, "pc1")); !strings.Contains(out, "error=this key is in") {
		t.Fatalf("another address: %s", out)
	}
	// The PC's key made anew: the old one goes out first.
	os.WriteFile(keys, []byte(`from="100.101.102.103",restrict,pty `+strings.TrimSpace(strings.Fields(string(otherPub))[0]+" "+strings.Fields(string(otherPub))[1])+" lmice-reach@pc1\n"), 0o600)
	if out := add(entry); !strings.Contains(out, "error=another key of this PC") {
		t.Fatalf("another key: %s", out)
	}
	// The older line fleet reach wrote (no port forwarding) is
	// renewed in place, the lines around it untouched and the old file
	// kept; then the new line is there once, and a second run is "already".
	other := strings.Join(strings.Fields(string(otherPub))[:2], " ") + " someone@else"
	os.Remove(keys + ".bak-2026-11-11")
	old := "# kept\n" + other + "\n" + before + "\n" + `command="true" ` + other + "\n"
	os.WriteFile(keys, []byte(old), 0o600)
	if out := add(entry); !strings.Contains(out, "renewed="+keys+"|"+keys+".bak-2026-11-11") {
		t.Fatalf("renew: %s", out)
	}
	if raw, _ := os.ReadFile(keys); string(raw) != "# kept\n"+other+"\n"+entry+"\n"+`command="true" `+other+"\n" {
		t.Fatalf("renewed file: %q", raw)
	}
	if raw, _ := os.ReadFile(keys + ".bak-2026-11-11"); string(raw) != old {
		t.Fatalf("kept: %q", raw)
	}
	if info, _ := os.Stat(keys); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	if out := add(entry); !strings.Contains(out, "already=") {
		t.Fatalf("after renewal: %s", out)
	}
	// Both lines (a renewal cut short): one new line stays, where the
	// first was.
	os.WriteFile(keys, []byte(before+"\n"+other+"\n"+entry+"\n"), 0o600)
	if out := add(entry); !strings.Contains(out, "renewed=") {
		t.Fatalf("both: %s", out)
	}
	if raw, _ := os.ReadFile(keys); string(raw) != entry+"\n"+other+"\n" {
		t.Fatalf("both: %q", raw)
	}
	// The old line from another address, or with other options, is no
	// renewal: it stops until revoked.
	for _, line := range []string{
		reachEntryBefore(net.ParseIP("100.101.102.104"), blob, "pc1"),
		`restrict,pty ` + reachTestKey + ` lmice-reach@pc1`,
		`from="100.101.102.103",pty ` + reachTestKey + ` lmice-reach@pc1`,
	} {
		os.WriteFile(keys, []byte(line+"\n"), 0o600)
		if out := add(entry); !strings.Contains(out, "error=this key is in") {
			t.Fatalf("%s: %s", line, out)
		}
		if raw, _ := os.ReadFile(keys); string(raw) != line+"\n" {
			t.Fatalf("changed: %q", raw)
		}
	}
}

// The installer carries each reach device with its pinned host key, in
// the fleet file's order, and leaves out what a PC could not use.
func TestReachLinesComeFromTheFleet(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("LINUXMICE_FLEET_KEY", "")
	dir := filepath.Join(state, "linuxmice", "fleet")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "known_hosts"), []byte("macbox ssh-ed25519 AAAAmacbox\nsparebox ssh-ed25519 AAAAsparebox\nbox ssh-rsa AAAArsa\n"), 0o600)
	fleet := filepath.Join(t.TempDir(), "k.toml")
	_ = os.WriteFile(fleet, []byte("[fleet]\nreach = \"macbox, box, sparebox, pc\"\n"), 0o600)
	bin := t.TempDir()
	standIn(t, bin, "lmice", standInSays(`{"fleet_file": `+jsonText(fleet)+"}\n", 0))
	t.Setenv("LMICE_FLEET", filepath.Dir(fleet))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := platform.NativeWindows
	platform.NativeWindows = false
	t.Cleanup(func() { platform.NativeWindows = old })
	machines := []Machine{
		{ID: "macbox", SSH: []string{"ssh", "-o", "x", "--", "mac@100.64.0.2"}},
		{ID: "sparebox", SSH: []string{"ssh", "--", "sam@100.64.0.3"}},
		{ID: "box", SSH: []string{"ssh", "--", "u@100.64.0.4"}},
		{ID: "pc", Windows: true, SSH: []string{"ssh", "--", "u@100.64.0.5"}},
	}
	lines, skipped := reachLines("here", "https://10.78.0.1:7346/install", machines)
	if strings.Join(lines, "|") != "macbox mac@100.64.0.2 ssh-ed25519 AAAAmacbox|sparebox sam@100.64.0.3 ssh-ed25519 AAAAsparebox" {
		t.Fatalf("lines: %v", lines)
	}
	if len(skipped) != 2 || !strings.HasPrefix(skipped[0], "box (no ed25519") || !strings.HasPrefix(skipped[1], "pc (not a Linux") {
		t.Fatalf("skipped: %v", skipped)
	}
	// A fleet of one knows itself as USER@localhost: a PC reaches it at the
	// site's own host.
	_ = os.WriteFile(fleet, []byte("[fleet]\nreach = \"head\"\n"), 0o600)
	oldKey := thisHostKey
	thisHostKey = func() string { return "ssh-ed25519 AAAAhead" }
	t.Cleanup(func() { thisHostKey = oldKey })
	head := []Machine{{ID: "head", SSH: []string{"ssh", "--", "lmice@localhost"}}}
	if lines, _ := reachLines("head", "https://10.78.0.1:7346/install", head); strings.Join(lines, "|") != "head lmice@10.78.0.1 ssh-ed25519 AAAAhead" {
		t.Fatalf("the head itself: %v", lines)
	}
	_ = os.WriteFile(filepath.Join(dir, "known_hosts"), []byte("head ssh-ed25519 AAAApinned\n"), 0o600)
	if lines, _ := reachLines("other", "https://10.78.0.1:7346/install", head); strings.Join(lines, "|") != "head lmice@localhost ssh-ed25519 AAAApinned" {
		t.Fatalf("another device's own name for itself: %v", lines)
	}
}

// The key a PC handed in to micedale stands for --key and --from; without
// one, fleet reach says how to hand it in.
func TestFleetReachTakesTheKeyThePCHandedIn(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	if err := fleetReach(cli.Options{Yes: true}, []string{"pc1"}, &strings.Builder{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "handed in no key") {
		t.Fatalf("no request: %v", err)
	}
	dir := filepath.Join(state, "linuxmice", "reach-requests")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "pc1.json"), []byte(`{"name": "pc1", "key": "`+reachTestKey+` lmice-reach@pc1", "from": "100.64.0.30", "machine": "pc1", "at": "2026-11-11T23:00:00Z"}`), 0o600)
	req, err := reachRequest("pc1")
	if err != nil || req.From != "100.64.0.30" || req.Key != reachTestKey+" lmice-reach@pc1" {
		t.Fatalf("%+v %v", req, err)
	}
	os.WriteFile(filepath.Join(dir, "winlaptop.json"), []byte(`{"name": "pc1", "key": "x"}`), 0o600)
	if _, err := reachRequest("winlaptop"); err == nil {
		t.Fatal("another PC's request taken")
	}
}

// The PC's guide tells an agent there how to reach each device straight,
// with this PC's key and pinned host keys, for a shell and for files.
func TestTheGuideOnAReachingPCHasTheDirectLines(t *testing.T) {
	home, _ := reachHome(t, twoDevices)
	g := windowsGuide()
	_, key, known := reachFiles(home)
	var text []string
	for _, task := range g.Tasks {
		text = append(text, task.Command)
	}
	all := strings.Join(text, "\n")
	want := `ssh.exe -F none -i "` + filepath.ToSlash(key) + `" -o IdentitiesOnly=yes -o UserKnownHostsFile="` + filepath.ToSlash(known) + `" -o HostKeyAlias=macbox mac@100.64.0.2 [COMMAND]`
	if !strings.Contains(all, want) || !strings.Contains(all, "scp.exe -F none") || !strings.Contains(all, "lmice guide --fleet") {
		t.Fatalf("guide:\n%s", all)
	}
}

// --auto lets in only a PC the fleet file names, only with the key it
// handed in; any other is left for a person (exit 3).
func TestFleetReachAutoOnlyForAPCTheFleetFileNames(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("LINUXMICE_FLEET_KEY", "")
	fleet := filepath.Join(t.TempDir(), "k.toml")
	os.WriteFile(fleet, []byte("[fleet]\nreach = \"macbox\"\nreach_auto = \"pc1@100.64.0.30, bare\"\n"), 0o600)
	bin := t.TempDir()
	standIn(t, bin, "lmice", standInSays(`{"fleet_file": `+jsonText(fleet)+"}\n", 0))
	t.Setenv("LMICE_FLEET", filepath.Dir(fleet))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := platform.NativeWindows
	platform.NativeWindows = false
	t.Cleanup(func() { platform.NativeWindows = old })
	for _, words := range [][]string{
		{"winlaptop", "--auto"},
		// A name without its address is no pre-approval: a machine picks its
		// own name.
		{"bare", "--auto"},
		{"pc1", "--auto", "--key", reachTestKey, "--from", "100.64.0.30"},
	} {
		err := fleetReach(cli.Options{}, words, &strings.Builder{})
		if cli.ExitCode(err) != 3 || !strings.Contains(err.Error(), "reach_auto") {
			t.Fatalf("%v: %v", words, err)
		}
	}
	// Named, but nothing handed in: says how to hand it in.
	if err := fleetReach(cli.Options{}, []string{"PC1", "--auto"}, &strings.Builder{}); cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "handed in no key") {
		t.Fatalf("named, no request: %v", err)
	}
	// Handed in from another address than the pinned one: a person decides.
	dir := filepath.Join(state, "linuxmice", "reach-requests")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "pc1.json"), []byte(`{"name": "pc1", "key": "`+reachTestKey+`", "from": "100.64.0.66", "machine": "pc1", "at": "x"}`), 0o600)
	if err := fleetReach(cli.Options{}, []string{"pc1", "--auto"}, &strings.Builder{}); cli.ExitCode(err) != 3 || !strings.Contains(err.Error(), "not from 100.64.0.30") {
		t.Fatalf("another address: %v", err)
	}
}

// A PC whose data stays on it (an employer's laptop, say) never passes a
// secret or a password export into the reached fleet's vault, and its guide
// does not show how to copy files off it; reading the fleet's vault list
// still goes.
func TestADataLocalPCKeepsWhatItTypesOnIt(t *testing.T) {
	home, calls := reachHome(t, twoDevices)
	reachExec = func(args []string) (int, error) {
		*calls = append(*calls, args)
		return 0, nil
	}
	mark := newStandalone(home).markPath()
	if err := os.MkdirAll(filepath.Dir(mark), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mark, []byte("data = \"local\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"vault", "add", "work/x"}, {"vault", "import", "export.csv"}} {
		err := run(args, &strings.Builder{})
		if err == nil || !strings.Contains(err.Error(), "keeps its data on it") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("passed on: %v", *calls)
	}
	if err := run([]string{"vault", "list"}, &strings.Builder{}); err != nil || len(*calls) != 1 {
		t.Fatalf("vault list: %v %v", err, *calls)
	}
	// Its own vault, once made, answers here (internal/vault).
	if platform.NativeWindows {
		vaultTestStubs(t, home, true)
		for _, args := range [][]string{{"vault", "init", "-y"}, {"vault", "list"}} {
			if err := run(args, &strings.Builder{}); err != nil || len(*calls) != 1 {
				t.Fatalf("%v on its own vault: %v %v", args, err, *calls)
			}
		}
	}
	for _, task := range windowsGuide().Tasks {
		if strings.Contains(task.Command, "scp.exe") {
			t.Fatalf("the guide shows how to copy files off: %s", task.Command)
		}
	}
}

// A server whose SSH host key changed (rebuilt from its backup) reads as
// that, with what to do: on Windows the reach line from the fleet's own
// site, elsewhere the exact lines; never "the tunnel up and the key in
// ssh-agent". A device that is only off still says that.
func TestReachSaysTheHostKeyChanged(t *testing.T) {
	home, calls := reachHome(t, "[fleet]\nname = \"acme\"\ngui = \"https://head.acme.example:7346\"\n\n"+twoDevices)
	changed := "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nHost key for homeserver has changed and you have requested strict checking.\nHost key verification failed.\n"
	reachProbe = func(args []string) (int, string) {
		if args[len(args)-2] == "ops@100.64.0.1" {
			return 255, changed
		}
		return 255, "ssh: connect to host 100.64.0.2 port 22: Connection timed out\n"
	}
	_, _, known := reachFiles(home)
	err := run([]string{"attention"}, &strings.Builder{})
	if err == nil || len(*calls) != 0 || !strings.Contains(err.Error(), "homeserver's SSH host key is not the one this machine pinned for it ("+known+")") ||
		!strings.Contains(err.Error(), "irm https://head.acme.example:7346/reach | iex") || strings.Contains(err.Error(), "ssh-agent") {
		t.Fatalf("windows: %v", err)
	}
	f := reachFleet{Devices: []reachDevice{{"homeserver", "ops@100.64.0.1"}}, Known: known}
	// Elsewhere (a Go-only lmice): the exact lines.
	platform.NativeWindows = false
	err = reachHostKey(f, f.Devices[0], changed)
	for _, want := range []string{"ssh-keygen -R homeserver -f " + known, "ssh-keyscan -t ed25519 100.64.0.1 | sed 's/^[^ ]*/homeserver/' >> " + known, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("linux: no %q in %v", want, err)
		}
	}
	// No pin at all: said as that.
	if err := reachHostKey(f, f.Devices[0], "No ED25519 host key is known for homeserver and you have requested strict checking.\nHost key verification failed.\n"); err == nil || !strings.Contains(err.Error(), "no SSH host key is pinned for homeserver") {
		t.Fatalf("none pinned: %v", err)
	}
	// Off, or a key not let in: no host-key word.
	if reachHostKey(f, f.Devices[0], "ops@100.64.0.1: Permission denied (publickey).\n") != nil {
		t.Fatal("a refused key is not a host key")
	}
}

// A PC that reaches a fleet still builds, signs and copies its own fleet's
// releases itself: tools publish and github push --releases are never sent
// to the fleet it reaches, while lmice tools itself (the fleet's) is.
func TestReleaseWorkStaysOnThePC(t *testing.T) {
	goOnlyAs(t, "windows")
	for _, rest := range [][]string{{"publish", "lmice"}, {"update"}, {"verify", "x"}, {"release-key"}} {
		if reachWanted("tools", cli.Options{Rest: rest}) {
			t.Errorf("tools %v is sent to the fleet", rest)
		}
	}
	if reachWanted("github", cli.Options{Rest: []string{"push", "--releases"}}) {
		t.Error("github push --releases is sent to the fleet")
	}
	if !reachWanted("github", cli.Options{Rest: []string{"push"}}) || !reachWanted("tools", cli.Options{Rest: []string{"roll", "lmice"}}) {
		t.Error("the fleet's own github push or tools roll runs here")
	}
}

// A vault push reaches this device with sh, a server from attention.toml
// over its SSH alias, and says the fleet's own error for a device it
// cannot reach, as transport.rs's shell_on did (the recorded detail in
// internal/vault/testdata/linux/changes.json).
func TestVaultShellOnReachesAsTheRustLmiceDid(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_FLEET_CONFIG", "")
	t.Setenv("LINUXMICE_FLEET_KEY", "")
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700)
	writeText(t, filepath.Join(home, ".config", "linuxmice", "attention.toml"), "[[server]]\nname = \"srv1\"\nssh = \"srv1-alias\"\n")
	script := "echo it's written"
	here, err := vaultShellOn(platform.DeviceName(""), script)
	if err != nil || !slices.Equal(here.Args, []string{"sh", "-c", script}) {
		t.Fatalf("this device: %v %v", here, err)
	}
	server, err := vaultShellOn("srv1", script)
	if err != nil || !slices.Equal(server.Args[len(server.Args)-2:], []string{"srv1-alias", `sh -c 'echo it'\''s written'`}) || filepath.Base(server.Args[0]) != "ssh" {
		t.Fatalf("srv1: %v %v", server, err)
	}
	_, err = vaultShellOn("nosuch", script)
	want := fmt.Sprintf("fleet private key is missing: %s; the first `lmice fleet join NAME --target USER@HOST` makes it", filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519"))
	if err == nil || err.Error() != want {
		t.Fatalf("nosuch: %v, want %s", err, want)
	}
}

// A vault find reads the fleet as fleet_access.rs's load_inventory and
// transport.rs's run_on did (the recorded lines in
// internal/vault/testdata/linux/changes.json): a fleet of one without a
// fleet file, the fleet file's devices with one, and a device this one has
// no key for not reached, in the fleet's own words.
func TestVaultFindReachesTheFleetAsTheRustLmiceDid(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	t.Setenv("LINUXMICE_FLEET_CONFIG", "")
	t.Setenv("LINUXMICE_FLEET_KEY", "")
	this := platform.DeviceName("")
	if got := vault.FleetDevices(); !slices.Equal(got, []string{this}) {
		t.Fatalf("no fleet file: %q", got)
	}
	settings := filepath.Join(home, ".config", "linuxmice")
	os.MkdirAll(settings, 0o700)
	writeText(t, filepath.Join(settings, "fleet.toml"), "schema_version = 1\n\n[[devices]]\nid = \""+this+"\"\ntarget = \"u@localhost\"\n\n[[devices]]\nid = \"box2\"\ntarget = \"u@192.0.2.10\"\n")
	os.Chmod(filepath.Join(settings, "fleet.toml"), 0o600)
	if got := vault.FleetDevices(); !slices.Equal(got, []string{this, "box2"}) {
		t.Fatalf("the fleet file's: %q", got)
	}
	if out, err := vault.RunOn(this, "echo found=here", time.Minute); err != nil || out != "found=here\n" {
		t.Fatalf("this device: %q %v", out, err)
	}
	_, err := vault.RunOn("box2", "echo found=there", time.Minute)
	want := fmt.Sprintf("fleet private key is missing: %s; the first `lmice fleet join NAME --target USER@HOST` makes it", filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519"))
	if err == nil || err.Error() != want {
		t.Fatalf("box2: %v, want %s", err, want)
	}
}

// Regression test: `lmice guard --device <remote-host>` on Windows is allowed
// to forward to the fleet controller, while bare `lmice guard` or `--device <this-pc>`
// stays refused by hereOnly.
func TestReachAllowsGuardWithExplicitRemoteDevice(t *testing.T) {
	goOnlyAs(t, "windows")
	this := platform.DeviceName("")
	if why := reachRefused("guard", cli.Options{}); why == "" {
		t.Fatal("bare `lmice guard` should be refused on Windows")
	}
	if why := reachRefused("guard", cli.Options{Devices: []string{this}}); why == "" {
		t.Fatalf("`lmice guard --device %s` should be refused on Windows", this)
	}
	if why := reachRefused("guard", cli.Options{Devices: []string{"linux-head"}}); why != "" {
		t.Fatalf("`lmice guard --device linux-head` should forward, got refusal: %s", why)
	}
}
