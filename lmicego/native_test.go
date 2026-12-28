package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// asWindows runs a test as lmice.exe on Windows: this PC alone, read with
// a stand-in powershell (a shell script on PATH that prints what answer
// says and keeps the script it was handed in ps.log). Nothing real is
// asked: no Rust lmice, no Windows, no network.
func asWindows(t *testing.T, answer string) (home, log string) {
	t.Helper()
	// A read, whatever an earlier test approved.
	asRead(t)
	old := platform.NativeWindows
	platform.NativeWindows = true
	t.Cleanup(func() { platform.NativeWindows = old })
	// lmice.exe's own deps read starts itself; here that would be the test
	// binary, so there is none and the PowerShell stand-in reads.
	oldSelf := probeSelf
	probeSelf = func() (string, error) { return "", errors.New("no lmice.exe in the tests") }
	t.Cleanup(func() { probeSelf = oldSelf })
	home = t.TempDir()
	setTestHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LMICE_FLEET", "")
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	log = filepath.Join(home, "ps.log")
	_ = os.WriteFile(filepath.Join(home, "answer"), []byte(answer), 0o644)
	// The stand-in keeps its arguments, one per line, and its stdin (the
	// script), and prints the answer.
	stand := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + log + "'; cat > '" + log + ".stdin'\ncat '" + filepath.Join(home, "answer") + "'\n"
	if runtime.GOOS == "windows" {
		// An sh script does not start on Windows: the test binary itself
		// is the stand-in there, under its name (testhome_test.go).
		placePowerShellStandIn(t, bin)
	} else if err := os.WriteFile(filepath.Join(bin, "powershell"), []byte(stand), 0o755); err != nil {
		t.Fatal(err)
	}
	// No lmice on PATH either: lmice.exe never asks one.
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/usr/bin"+string(os.PathListSeparator)+"/bin")
	return home, log
}

// handed is the script the stand-in powershell got on its stdin.
func handed(t *testing.T, log string) string {
	t.Helper()
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if args := strings.TrimSpace(string(raw)); args != strings.Join(powershellArgv()[1:], "\n") {
		t.Fatalf("powershell was not started to read its script from stdin: %q", args)
	}
	script, err := os.ReadFile(log + ".stdin")
	if err != nil {
		t.Fatal(err)
	}
	return string(script)
}

func TestOnWindowsThisPCIsTheFleet(t *testing.T) {
	asWindows(t, "")
	this, machines, err := loadMachines()
	if err != nil || len(machines) != 1 || machines[0].ID != this || !machines[0].Windows || this != strings.ToLower(this) {
		t.Fatalf("%s %+v %v", this, machines, err)
	}
	if _, err := lmiceJSON("fleet", "list"); err != errNoRust {
		t.Fatalf("lmice.exe asked a Rust lmice: %v", err)
	}
	if _, _, err := loadMachinesFrom("other.toml"); err == nil {
		t.Fatal("--config was taken on Windows")
	}
	// What it has, and what it says for the rest.
	var out bytes.Buffer
	if err := run([]string{"router"}, &out); err == nil || cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "not in lmice for Windows") {
		t.Fatalf("router on Windows: %v", err)
	}
	out.Reset()
	if err := run([]string{"commands", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var have []Command
	_ = json.Unmarshal(out.Bytes(), &have)
	if len(have) != len(windowsCommands) {
		t.Fatalf("commands on Windows: %d, want %d", len(have), len(windowsCommands))
	}
	out.Reset()
	if err := run([]string{"--version"}, &out); err != nil || out.String() != "lmice "+Version+"\n" {
		t.Fatalf("version: %q %v", out.String(), err)
	}
	out.Reset()
	if err := run([]string{"guide", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var g Guide
	if err := json.Unmarshal(out.Bytes(), &g); err != nil || g.Schema != "linuxmice.guide.windows.v1" || len(g.Tasks) < 10 {
		t.Fatalf("guide: %v %s", err, out.String())
	}
	out.Reset()
	if err := run([]string{"help", "health"}, &out); err != nil || !strings.HasPrefix(out.String(), "lmice health: ") {
		t.Fatalf("help health: %v %s", err, out.String())
	}
}

func TestOnWindowsHealthIsReadWithPowerShellHere(t *testing.T) {
	_, log := asWindows(t, "os=Windows\r\nkernel=10.0.26100\r\narch=amd64\r\ncores=8\r\nuptime_seconds=3600\r\nmemory=16000000|8000000\r\ndisk=C:|500000000|250000000\r\nencryption=on|C: BitLocker\r\ncpu_percent=3\r\n")
	var out bytes.Buffer
	if err := run([]string{"health", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r HealthReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Status != "ok" || r.OS != "Windows" || r.Probe != "powershell" || r.Device != platform.DeviceName("") || len(r.Disks) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if script := handed(t, log); !strings.Contains(script, healthWindowsProbe) {
		t.Fatal("powershell did not get health-probe.ps1")
	}
}

func TestOnWindowsSpaceIsReadWithPowerShellHere(t *testing.T) {
	_, log := asWindows(t, "disk=200000000|500000000|300000000\r\nhome=150000000|AppData\r\nhome=40000000|Downloads\r\nhome=4|NTUSER.DAT\r\n")
	var out bytes.Buffer
	if err := run([]string{"space", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r SpaceReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Status != "ok" || r.Disk == nil || r.Disk.FreeKiB != 300000000 || len(r.Home) != 3 || r.Home[0].Path != "AppData" {
		t.Fatalf("%+v %v", r, err)
	}
	if script := handed(t, log); !strings.Contains(script, spaceWindowsProbe) {
		t.Fatal("powershell did not get space-windows.ps1")
	}
	// clean plans from lmice.exe's own finder (cleanwindows.go), and -n
	// removes nothing.
	was := packagedHere
	t.Cleanup(func() { packagedHere = was })
	packagedHere = func() string { return "" }
	out.Reset()
	if err := run([]string{"clean", "-n"}, &out); err != nil || !strings.Contains(out.String(), "no build output unused") {
		t.Fatalf("clean on Windows: %v %q", err, out.String())
	}
}

func TestOnWindowsTweaksAreKeptInTheStandaloneFolder(t *testing.T) {
	home, log := asWindows(t, "intune=enrolled\r\nprograms=42\r\nchange\ttask\t\\Laptop Thermal Monitor\tpowershell -File C:\\x.ps1\t\ttasks\r\nwindows=ok\r\n")
	var out bytes.Buffer
	// Without the fleet folder (a PC that only reaches a fleet) the PC is
	// read all the same, every change unexplained; noting one says how to
	// make the folder.
	if err := run([]string{"tweaks", "-o", "json"}, &out); err != nil {
		t.Fatalf("no folder: %v", err)
	}
	var bare TweaksReport
	if err := json.Unmarshal(out.Bytes(), &bare); err != nil || len(bare.Machines) != 1 || bare.Machines[0].State != "ok" || bare.Machines[0].File != "" || len(bare.Machines[0].Unexplained) != 1 {
		t.Fatalf("no folder: %v %s", err, out.String())
	}
	out.Reset()
	if err := run([]string{"tweaks", "note", "x", "-d", platform.DeviceName(""), "--what", "w", "--why", "y", "--path", "C:/x", "-y"}, &out); err == nil || !strings.Contains(err.Error(), "lmice fleet standalone --local -y") {
		t.Fatalf("note without a folder: %v", err)
	}
	out.Reset()
	folder := filepath.Join(home, ".config", "linuxmice", "fleet")
	this := platform.DeviceName("")
	if err := os.MkdirAll(filepath.Join(folder, "tweaks"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(folder, this+".toml"), []byte(standaloneFleetFile(this, false)), 0o644)
	out.Reset()
	if err := run([]string{"tweaks", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var r TweaksReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Machines) != 1 {
		t.Fatalf("%v %s", err, out.String())
	}
	m := r.Machines[0]
	if m.Machine != this || !m.Windows || m.State != "ok" || !m.Intune || m.Packages != 42 || len(m.Unexplained) != 1 {
		t.Fatalf("%+v", m)
	}
	if script := handed(t, log); script != powershellStdin(powershellPrelude+powershellReadPriority+tweaksWindowsProbe) {
		t.Fatal("powershell did not get tweaks-windows.ps1 as it is")
	}
}

func TestOnWindowsIntrusionIsReadWithPowerShellHere(t *testing.T) {
	_, log := asWindows(t, "os=windows\r\nnow=1762600000\r\nsince=1762000000\r\nuser=alex\r\njournal=none\r\nlogons=no-access\r\nadmin=Administrators|alex\r\ndefender=Normal|True|True|0\r\nthreats=ok\r\ndone=ok\r\n")
	var out bytes.Buffer
	err := run([]string{"intrusion", "-o", "json"}, &out)
	if err != nil && err != cli.ErrFound {
		t.Fatal(err)
	}
	var r IntrusionReport
	if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil || len(r.Devices) != 1 || r.Devices[0].Status != "ok" || r.Devices[0].Defender == nil || !r.Devices[0].Defender.RealTime {
		t.Fatalf("%v %s", jerr, out.String())
	}
	if script := handed(t, log); !strings.HasPrefix(script, "& {\n"+powershellPrelude+powershellReadPriority+"$days = 7\n") {
		t.Fatal("powershell did not get intrusion-windows.ps1 with its days")
	}
}

// lmice ssh reads Windows' own OpenSSH server (it said "not read yet"):
// intrusion's reader, ports.ps1 and ssh-windows.ps1 in one call, judged by
// the same rules, with Windows' way to turn passwords off; intrusion
// raises the same finding.
func TestOnWindowsSSHIsRead(t *testing.T) {
	answer := "os=windows\r\nnow=1762600000\r\nsince=1762000000\r\nuser=owner\r\njournal=ok\r\nlogons=no-access\r\nadmin=Administrators|owner\r\ndefender=Normal|True|True|0\r\nthreats=ok\r\ndone=ok\r\n" +
		"port=tcp|0.0.0.0:22|sshd\r\nwindows_firewall=Domain on, Private on, Public on; incoming blocked unless a rule allows it\r\n" +
		"ssh_as=root\r\nssh_server=host|C:\\Windows\\System32\\OpenSSH\\sshd.exe|OpenSSH_9.5p2|\r\nssh_unit=host|sshd (Windows service)\r\n" +
		"ssh_t=host|port|22\r\nssh_t=host|passwordauthentication|yes\r\nssh_t=host|kbdinteractiveauthentication|no\r\nssh_t=host|permitrootlogin|without-password\r\nssh_t=host|permitemptypasswords|no\r\n" +
		"ssh_conf=host|C:\\ProgramData\\ssh\\sshd_config|89|Match Group administrators\r\nssh_done=ok\r\n"
	_, log := asWindows(t, answer)
	pc := Machine{ID: "pc", Kind: "device", Windows: true}
	d := sshDevice(readSSHMachine(pc, "pc", 90), nil, nil, nil, 90)
	if d.Status != "ok" || len(d.Servers) != 1 {
		t.Fatalf("%+v", d)
	}
	s := d.Servers[0]
	if s.Libc != "windows" || s.Version != "OpenSSH_9.5p2" || s.Source != "sshd -T" || s.Password.Value != "yes" || s.PAM.Value != "no" || len(s.Reach) != 1 || s.Reach[0].Reach != "every interface" {
		t.Fatalf("%+v", s)
	}
	f := d.Findings
	if len(f) != 1 || f[0].Rule != "ssh-password-on" || !strings.Contains(f[0].Fix, "lmice windows ssh -d pc ") || !strings.Contains(f[0].Fix, `C:\ProgramData\ssh\sshd_config`) || strings.Contains(f[0].Fix, "keys-only") {
		t.Fatalf("%+v", f)
	}
	if script := handed(t, log); !strings.Contains(script, "ssh_done=ok") || !strings.Contains(script, "windows_firewall=") {
		t.Fatal("powershell did not get the ports and SSH readers")
	}
	var out bytes.Buffer
	if err := run([]string{"intrusion", "-o", "json"}, &out); err != cli.ErrFound || !strings.Contains(out.String(), `"rule": "ssh-password-on"`) {
		t.Fatalf("intrusion: %v %s", err, out.String())
	}
}

// Every reader goes to this PC's own powershell.exe on its stdin, the same
// script as to another PC over SSH; only the program differs.
func TestOnWindowsEveryReaderGoesOnStdin(t *testing.T) {
	here := Machine{ID: "pc", Windows: true}
	for name, script := range map[string]string{"health": healthWindowsProbe, "tweaks": tweaksWindowsProbe, "intrusion": windowsIntrusionReader(31), "space": spaceWindowsProbe, "inventory": inventoryWindowsProbe, "hardware": hardwareWindowsProbe, "services": servicesWindowsProbe, "ports": portsWindowsProbe, "deps": depsWindowsProbe} {
		argv, stdin := windowsCommandOn(here, "pc", script)
		remote, remoteStdin := windowsCommandOn(here, "homeserver", script)
		if argv[0] != localPowerShell() || remote[0] != "powershell" || strings.Join(argv[1:], " ") != strings.Join(remote[1:], " ") || stdin != remoteStdin {
			t.Fatalf("%s: %v %v", name, argv, remote)
		}
		if why := powershellStdinRefusal(powershellPrelude + script); why != "" {
			t.Fatalf("%s: %s", name, why)
		}
	}
}

// lmice.exe builds for Windows: the root helper stays out (build tags).
func TestLmiceBuildsForWindows(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("builds lmice.exe")
	}
	goTool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goTool); err != nil {
		// A test binary built elsewhere (cross-compiled for a machine
		// without Go) has no toolchain to build with.
		t.Skip("no Go toolchain here to build with: " + err.Error())
	}
	cmd := exec.Command(goTool, "build", "-o", filepath.Join(t.TempDir(), "lmice.exe"), ".")
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("GOOS=windows go build: %v\n%s", err, out)
	}
}

// git on Windows runs core.sshCommand through its own sh: no backslashes.
func TestStandaloneSSHCommandHasNoBackslashes(t *testing.T) {
	s := standalone{key: filepath.Join("/h", ".local", "state", "linuxmice", "standalone", "id_ed25519"), known: "/h/known_hosts"}
	if got := s.sshCommand(); strings.Contains(got, `\`) || !strings.Contains(got, "-i /h/.local/state/linuxmice/standalone/id_ed25519 ") {
		t.Fatal(got)
	}
}

// A fleet folder macOS refuses (its link points into Documents) is not "no
// fleet folder": that advice would make a second, empty fleet.
func TestAFleetFolderMacOSRefusesIsNotOfferedANewFleet(t *testing.T) {
	old := platform.NativeMac
	t.Cleanup(func() { platform.NativeMac = old })
	platform.NativeMac = true
	refused := fleetFolderError("/h/.config/linuxmice/fleet", fmt.Errorf("open: %w", os.ErrPermission)).Error()
	if strings.Contains(refused, "standalone") || !strings.Contains(refused, "Privacy & Security") {
		t.Fatal(refused)
	}
	missingErr := fleetFolderError("/h/.config/linuxmice/fleet", fmt.Errorf("open: %w", os.ErrNotExist))
	if missing := missingErr.Error(); !strings.Contains(missing, "lmice fleet standalone --local -y") {
		t.Fatal(missing)
	}
	// lmice tweaks reads a machine without the folder (a fresh install).
	if !errors.Is(missingErr, os.ErrNotExist) {
		t.Fatal("a missing fleet folder is not os.ErrNotExist")
	}
	platform.NativeMac = false
	if other := fleetFolderError("/f", fmt.Errorf("open: %w", os.ErrPermission)).Error(); strings.Contains(other, "standalone") || strings.Contains(other, "macOS") {
		t.Fatal(other)
	}
}

// A copy the key does not open and one that could not be checked are said
// apart: a refused fleet folder must not read as a bad backup key.
func TestTheVerifySummarySaysABadKeyApartFromAnUncheckedCopy(t *testing.T) {
	ok := Verified{State: "readable"}
	if got := verifySummary([]Verified{ok, ok}); got != "" {
		t.Fatal(got)
	}
	got := verifySummary([]Verified{ok, {State: "error"}, {State: "missing"}})
	if got != "2 of 3 backup(s) could not be checked" {
		t.Fatal(got)
	}
	got = verifySummary([]Verified{{State: "unreadable"}, {State: "error"}})
	if got != "1 of 2 backup(s) can't be read with the backup key; 1 of 2 backup(s) could not be checked" {
		t.Fatal(got)
	}
}

// The lists of command words read from the table's Systems and Controller
// hold exactly the commands the hand-kept lists held before them.
func TestTheCommandListsReadFromTheTableAreTheOldLists(t *testing.T) {
	for _, list := range []struct {
		name      string
		have, old []string
	}{
		{"windowsCommands", windowsCommands, []string{"health", "config", "apply", "power", "debloat", "tweaks", "intrusion", "space", "services", "ports", "inventory", "hardware", "describe", "deps", "events", "eol", "find", "fleet", "desktop", "open", "link", "gui", "heat", "uninstall", "mcp", "changes", "schedules", "appdata", "processes", "sandbox", "hold", "browsers", "windows", "harden", "clean", "setup", "upkeep", "secrets", "integrations", "keys"}},
		{"macCommands", macCommands, []string{"health", "config", "apply", "power", "tweaks", "intrusion", "space", "services", "ports", "inventory", "hardware", "ssh", "net", "describe", "fleet", "desktop", "open", "ios", "gui", "standby", "heat", "uninstall", "mcp", "changes", "secrets", "integrations", "private", "browsers"}},
		{"controllerCommands", controllerCommands, []string{"health", "power", "debloat", "tweaks", "intrusion", "space", "services", "ports", "inventory", "hardware", "describe", "deps", "events", "eol", "find", "ssh", "fleet"}},
	} {
		have, old := slices.Sorted(slices.Values(list.have)), slices.Sorted(slices.Values(list.old))
		if !slices.Equal(have, old) {
			t.Errorf("%s: %v, want %v", list.name, have, old)
		}
	}
}
