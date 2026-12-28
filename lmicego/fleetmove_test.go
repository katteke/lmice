package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The fleet file keeps OLD as history: its ssh line commented out with the
// date, where it went beside its name; a second move changes nothing.
func TestAMovedDeviceLeavesTheFleetFileAsHistory(t *testing.T) {
	text := `# the fleet
[[device]]
name = "homeserver"
ssh = "ops@100.64.0.1"

[[device]]
name = "box-wsl"
ssh = "alex@100.64.0.5" # its WSL
does = "a laptop's WSL"

# the TV's PC
[[device]]
name = "box"
ssh = "alex@100.64.0.6"
os = "windows"
`
	got, ok := moveInFleetFile(text, "box-wsl", "box", "alex@100.64.0.6", "2026-11-13")
	if !ok {
		t.Fatal("not moved")
	}
	want := `[[device]]
name = "box-wsl"
moved_to = "box"
# ssh = "alex@100.64.0.5" # its WSL  (moved to box on 2026-11-13: lmice fleet move)
does = "a laptop's WSL"

# the TV's PC
[[device]]
name = "box"
ssh = "alex@100.64.0.6"`
	if !strings.Contains(got, want) || !strings.Contains(got, "name = \"homeserver\"\nssh = \"ops@100.64.0.1\"") {
		t.Fatalf("%s", got)
	}
	if again, ok := moveInFleetFile(got, "box-wsl", "box", "alex@100.64.0.6", "2026-11-14"); ok || again != got {
		t.Fatalf("moved twice:\n%s", again)
	}
	if _, ok := moveInFleetFile(text, "nosuch", "box", "alex@100.64.0.6", "2026-11-13"); ok {
		t.Fatal("a device that is not there")
	}
	// A PC the join wrote only into this device's list gets its entry, with
	// OLD's role: a gaming PC stays one.
	gaming := strings.Replace(text, `does = "a laptop's WSL"`, "does = \"a laptop's WSL\"\nrole = \"gaming\"", 1)
	got, _ = moveInFleetFile(gaming, "box-wsl", "gamepc", "alex@100.64.0.7", "2026-11-15")
	if !strings.HasSuffix(got, "\n\n[[device]]\nname = \"gamepc\"\nssh = \"alex@100.64.0.7\"\nos = \"windows\"\ndoes = \"the PC box-wsl ran on, native Windows since 2026-11-15 (lmice fleet move)\"\nrole = \"gaming\"\n") {
		t.Fatalf("no entry for the new PC:\n%s", got)
	}
}

func TestAMovedDeviceLeavesThisDevicesListAsHistory(t *testing.T) {
	text := "schema_version = \"linuxmice.fleet.v1\"\n\n[[devices]]\nid = \"box-wsl\"\ntarget = \"alex@100.64.0.5\"\n\n[[devices]]\nid = \"tv\"\ntarget = \"homer@100.64.0.7\"\n"
	got, ok := moveInInventory(text, "box-wsl", "box", "2026-11-13")
	want := "# box-wsl moved to box on 2026-11-13 (lmice fleet move); its entry, as it was:\n# [[devices]]\n# id = \"box-wsl\"\n# target = \"alex@100.64.0.5\"\n\n[[devices]]\nid = \"tv\""
	if !ok || !strings.Contains(got, want) {
		t.Fatalf("%v\n%s", ok, got)
	}
	if _, ok := moveInInventory(got, "box-wsl", "box", "2026-11-13"); ok {
		t.Fatal("moved twice")
	}
}

// Only the Windows side of a WSL device's tweaks and administrators moves;
// what NEW has already stays NEW's.
func TestOnlyTheWindowsSideMoves(t *testing.T) {
	part := windowsPart([]Tweak{
		{Name: "cron-job", What: "w", Why: "y", Paths: []string{"/etc/cron.d/x"}},
		{Name: "thermal", What: "a task", Why: "fans", Windows: []string{`task:\Laptop Thermal Monitor`}, Paths: []string{"/etc/wsl.conf"}},
	})
	if len(part) != 1 || part[0].Name != "thermal" || len(part[0].Paths) != 0 || part[0].Windows[0] != `task:\Laptop Thermal Monitor` {
		t.Fatalf("%+v", part)
	}
	moved := movedAdmins([]KnownAdmin{
		{Machine: "box-wsl/windows", Account: "helper", Holder: "my backup account"},
		{Machine: "box-wsl/windows", Account: "alex", Holder: "me"},
		{Machine: "box-wsl", Account: "alex", Holder: "me, in WSL"},
		{Machine: "box", Account: "alex", Holder: "me"},
	}, "box-wsl", "box")
	if len(moved) != 1 || moved[0].Machine != "box" || moved[0].Account != "helper" {
		t.Fatalf("%+v", moved)
	}
}

func TestTheWSLAnswerIsRead(t *testing.T) {
	var p MovePlan
	parseWSLStop("task=LinuxMice WSL|Ready\r\ndistro=LinuxMice|running\r\ndistro=Gone|absent\r\nrunning=LinuxMice,docker-desktop\r\nnoise\r\n", &p)
	if len(p.Tasks) != 1 || p.Tasks[0] != (MoveItem{"LinuxMice WSL", "Ready"}) || len(p.Distros) != 2 || p.Distros[1].State != "absent" || strings.Join(p.Running, " ") != "LinuxMice docker-desktop" {
		t.Fatalf("%+v", p)
	}
	// It goes on stdin as it is (its here-string holds no blank line).
	if why := powershellStdinRefusal(wslStopFor(true, []string{"LinuxMice"})); why != "" {
		t.Fatal(why)
	}
}

// moveFleet is a fleet of four and this machine: box-wsl (the WSL device to
// move), box (its PC, plain Windows, whose stub answers the WSL script:
// the read, then the change), sparebox (holds box-wsl's key and takes it out)
// and tv (held). It returns the fleet folder and this device's own list.
func moveFleet(t *testing.T) (fleet, inventory string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	fleet, bin, home := t.TempDir(), t.TempDir(), t.TempDir()
	marker := filepath.Join(t.TempDir(), "applied")
	boxSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, boxSSH, `#!/bin/sh
cat >/dev/null
if [ -e `+marker+` ]; then
  printf 'task=LinuxMice WSL|disabled-now\r\ndistro=LinuxMice|stopped-now\r\nrunning=\r\n'
else
  touch `+marker+`
  printf 'task=LinuxMice WSL|Ready\r\ndistro=LinuxMice|running\r\nrunning=LinuxMice\r\n'
fi
`)
	os.Chmod(boxSSH, 0o700)
	const fp = "SHA256:BOXWSLBOXWSLBOXWSLBOXWSLBOXWSLBOXWSLBOXWSLB"
	spareboxSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, spareboxSSH, `#!/bin/sh
script=$(cat)
case "$script" in
*'removed='*) echo "removed=/home/u/.ssh/authorized_keys|1|/home/u/.ssh/authorized_keys.bak-D"; echo done=ok ;;
*) echo user=u; echo "key=`+fp+`|linuxmice-fleet@box-wsl (ED25519)"; echo "key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|alex@phone (ED25519)"; echo done=ok ;;
esac
`)
	os.Chmod(spareboxSSH, 0o700)
	machines := machinesJSON(t,
		Machine{ID: "here", Kind: "device", SSH: []string{"u@100.64.0.1"}},
		Machine{ID: "box-wsl", Kind: "device", SSH: []string{"exit-1"}},
		Machine{ID: "box", Kind: "device", Windows: true, SSH: []string{boxSSH}},
		Machine{ID: "sparebox", Kind: "device", SSH: []string{spareboxSSH}},
		Machine{ID: "tv", Kind: "device", Windows: true, Offline: "tv is held until further notice (the TV)"},
	)
	os.MkdirAll(filepath.Join(fleet, "tweaks"), 0o755)
	os.MkdirAll(filepath.Join(fleet, "intrusion"), 0o755)
	writeText(t, filepath.Join(fleet, "example.toml"), "[[device]]\nname = \"box-wsl\"\nssh = \"alex@100.64.0.5\"\n\n[[device]]\nname = \"box\"\nssh = \"alex@100.64.0.6\"\nos = \"windows\"\n")
	writeText(t, filepath.Join(fleet, "tweaks", "box-wsl.toml"), writeTweaks("box-wsl", []Tweak{
		{Name: "thermal", What: "a hand-made task", Why: "the fans", Windows: []string{`task:\Laptop Thermal Monitor`}},
		{Name: "wsl-conf", What: "systemd on", Why: "services", Paths: []string{"/etc/wsl.conf"}},
	}))
	writeText(t, filepath.Join(fleet, "intrusion", "admins.toml"), renderKnownAdmins([]KnownAdmin{{Machine: "box-wsl/windows", Account: "helper", Holder: "my backup account"}}))
	inventory = filepath.Join(t.TempDir(), "fleet.toml")
	writeText(t, inventory, "schema_version = \"linuxmice.fleet.v1\"\n\n[[devices]]\nid = \"box-wsl\"\ntarget = \"alex@100.64.0.5\"\n")
	os.Chmod(inventory, 0o600)
	writeText(t, filepath.Join(bin, "lmice"), `#!/bin/sh
case "$1 $2" in
  "fleet file") printf '{"fleet_file": "`+fleet+`/example.toml"}' ;;
  "fleet list") cat <<'EOF'
{"this_device": "here", "config_path": "`+inventory+`", "machines": `+machines+`}
EOF
  ;;
  *) exit 1 ;;
esac
`)
	os.Chmod(filepath.Join(bin, "lmice"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", fleet)
	t.Setenv("LINUXMICE_FLEET_CONFIG", inventory)
	useFleetList(t, `{"this_device": "here", "config_path": "`+inventory+`", "machines": `+machines+`}`)
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	t.Setenv("LINUXMICE_KEYS_SEEN", filepath.Join(t.TempDir(), "seen.json"))
	return fleet, inventory
}

func TestFleetMoveShowsItsPlanAndChangesNothingUnasked(t *testing.T) {
	fleet, inventory := moveFleet(t)
	before, _ := os.ReadFile(filepath.Join(fleet, "example.toml"))
	var out strings.Builder
	err := run([]string{"fleet", "move", "box-wsl", "box"}, &out)
	if cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v\n%s", err, out.String())
	}
	for _, want := range []string{
		`task \LinuxMice\LinuxMice WSL (Ready): disabled`,
		"distribution LinuxMice (running): stopped, kept",
		"sparebox: SHA256:BOXWSL",
		"Tweaks of its Windows, written as box's: thermal",
		"Administrators of its Windows, confirmed as box's: helper",
		`box-wsl's ssh line commented out, moved_to = "box"`,
		"entry commented out",
		"wsl --unregister NAME on the PC deletes its disk, your call",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the plan lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "alex@phone") || strings.Contains(out.String(), "not read: box:") {
		t.Errorf("another key, or the PC itself as a machine not read:\n%s", out.String())
	}
	after, _ := os.ReadFile(filepath.Join(fleet, "example.toml"))
	inv, _ := os.ReadFile(inventory)
	if string(after) != string(before) || strings.Contains(string(inv), "# [[devices]]") {
		t.Fatal("changed without approval")
	}
	if _, err := os.Stat(filepath.Join(fleet, "tweaks", "box.toml")); err == nil {
		t.Fatal("tweaks written without approval")
	}
	// -n -o json: the plan as data, exit 0.
	out.Reset()
	if err := run([]string{"fleet", "move", "box-wsl", "box", "-n", "-o", "json"}, &out); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	var p MovePlan
	if err := json.Unmarshal([]byte(out.String()), &p); err != nil || p.SchemaVersion != moveSchema || len(p.Keys) != 1 || !p.InFleetFile || !p.InInventory || p.Changed {
		t.Fatalf("%v %+v", err, p)
	}
}

func TestFleetMoveMovesWhatItSaid(t *testing.T) {
	fleet, inventory := moveFleet(t)
	var out strings.Builder
	if err := run([]string{"fleet", "move", "box-wsl", "box", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"box-wsl is managed natively as box now", `task \LinuxMice\LinuxMice WSL on box disabled`, "distribution LinuxMice on box stopped", "sparebox: SHA256:BOXWSL", "the fleet file: box-wsl moved to box", "box: not read in a test"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}
	file, _ := os.ReadFile(filepath.Join(fleet, "example.toml"))
	if !strings.Contains(string(file), "name = \"box-wsl\"\nmoved_to = \"box\"\n# ssh = \"alex@100.64.0.5\"") {
		t.Fatalf("fleet file:\n%s", file)
	}
	inv, _ := os.ReadFile(inventory)
	if !strings.Contains(string(inv), "# id = \"box-wsl\"") {
		t.Fatalf("this device's list:\n%s", inv)
	}
	if bak, err := os.ReadFile(inventory + ".bak-" + backupDate()); err != nil || !strings.Contains(string(bak), "\nid = \"box-wsl\"") {
		t.Fatalf("no .bak of this device's list: %v", err)
	}
	tweaks, err := loadTweaks(filepath.Join(fleet, "example.toml"), "box")
	if err != nil || len(tweaks) != 1 || tweaks[0].Name != "thermal" || tweaks[0].Windows[0] != `task:\Laptop Thermal Monitor` || !strings.Contains(tweaks[0].Source, "moved from box-wsl") {
		t.Fatalf("%v %+v", err, tweaks)
	}
	if old, _ := loadTweaks(filepath.Join(fleet, "example.toml"), "box-wsl"); len(old) != 2 {
		t.Fatalf("OLD's own tweaks are history and stay: %+v", old)
	}
	_, admins, err := loadKnownAdmins()
	if err != nil || len(admins) != 2 || admins[1].Machine != "box" {
		t.Fatalf("%v %+v", err, admins)
	}
}

func TestFleetMoveRefusesWhatItCannotMove(t *testing.T) {
	moveFleet(t)
	os.WriteFile(os.Getenv("LINUXMICE_HOLDS"), []byte(`{"schema_version":"linuxmice.holds.v1","holds":[{"device":"box","until":253402300799,"until_local":"further notice","why":"gaming","since":"2026-11-13 10:00"}]}`), 0o600)
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"fleet", "move", "box-wsl"}, 2, "the WSL device and the Windows device"},
		{[]string{"fleet", "move", "box-wsl", "box-wsl"}, 2, "the same device"},
		{[]string{"fleet", "move", "box;id", "box"}, 2, "unexpected"},
		{[]string{"fleet", "move", "box-wsl", "box", "--distro", "a b"}, 2, "not a WSL distribution"},
		{[]string{"fleet", "move", "box-wsl", "nosuch"}, 2, "not a device of the fleet yet"},
		{[]string{"fleet", "move", "box-wsl", "sparebox"}, 2, "not a plain Windows device"},
		{[]string{"fleet", "move", "box", "tv"}, 2, "a Windows device already"},
		{[]string{"fleet", "move", "here", "box"}, 2, "the device lmice runs on"},
		{[]string{"fleet", "move", "box-wsl", "box", "-y"}, 1, "box is held until further notice (gaming)"},
	} {
		err := run(c.args, new(strings.Builder))
		if cli.ExitCode(err) != c.code || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%v: exit %d, %v", c.args, cli.ExitCode(err), err)
		}
	}
}

// wsl-stop.ps1 itself, in PowerShell, with Windows' task cmdlets and
// wsl.exe stood in for: lmice's task disabled, its distribution stopped,
// another task and distribution left alone, UTF-16's NULs read away.
func TestTheWSLStopScriptInPowerShell(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the wsl.exe stand-in is a sh script")
	}
	pwsh := pwshForTests(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "terminated")
	writeText(t, filepath.Join(dir, "wsl.exe"), `#!/bin/sh
case "$*" in
  "--list --quiet") printf 'L\000i\000n\000u\000x\000M\000i\000c\000e\000\nUbuntu\n' ;;
  "--list --running --quiet") if [ -e `+state+` ]; then echo Ubuntu; else printf 'LinuxMice\nUbuntu\n'; fi ;;
  "--terminate LinuxMice") touch `+state+` ;;
  *) echo "unexpected: $*" >&2; exit 9 ;;
esac
`)
	os.Chmod(filepath.Join(dir, "wsl.exe"), 0o755)
	// A task whose instance runs reads Running until that instance ends,
	// disabled or not; only its Enabled setting says it was disabled
	// (else the move calls a disabled task denied).
	fakes := `$global:disabled = $false
function Get-ScheduledTask { param($TaskPath, $TaskName)
  $wsl = 'Running'
  if (Test-Path '` + state + `') { $wsl = $(if ($global:disabled) { 'Disabled' } else { 'Ready' }) }
  $all = @(
    [pscustomobject]@{ TaskName = 'LinuxMice WSL'; State = $wsl; Settings = [pscustomobject]@{ Enabled = -not $global:disabled }; Actions = @([pscustomobject]@{ Execute = 'C:\Windows\System32\wsl.exe'; Arguments = '-d LinuxMice -u root --exec /bin/sleep infinity' }) },
    [pscustomobject]@{ TaskName = 'Let LinuxMice in'; State = 'Ready'; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = '-NoProfile' }) }
  )
  if ($TaskName) { $all | Where-Object { $_.TaskName -eq $TaskName } } else { $all }
}
function Disable-ScheduledTask { param($TaskPath, $TaskName) if ($TaskName -eq 'LinuxMice WSL') { $global:disabled = $true } }
`
	runScript := func(script string) string {
		t.Helper()
		path := filepath.Join(dir, "run.ps1")
		writeText(t, path, fakes+script)
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", path)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
			return cmd
		})
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return strings.ReplaceAll(string(out), "\r", "")
	}
	read := runScript(wslStopFor(false, nil))
	if want := "task=LinuxMice WSL|Running\ndistro=LinuxMice|running\nrunning=LinuxMice,Ubuntu\n"; read != want {
		t.Fatalf("read:\n%s\nwant:\n%s", read, want)
	}
	applied := runScript(wslStopFor(true, []string{"Gone"}))
	if want := "task=LinuxMice WSL|disabled-now\ndistro=Gone|absent\ndistro=LinuxMice|stopped-now\nrunning=Ubuntu\n"; applied != want {
		t.Fatalf("applied:\n%s\nwant:\n%s", applied, want)
	}
}

// A machine let in is written into the fleet file once, where the fleet's
// other devices read it; one already there is left as it is.
func TestALetInMachineIsWrittenIntoTheFleetFileOnce(t *testing.T) {
	text := "[fleet]\nname = \"home\"\n\n[[device]]\nname = \"homeserver\"\nssh = \"alex@100.64.0.1\"\n\n"
	got, added := withFleetDevice(text, "gamepc", "alex@100.64.0.9", true, "", "")
	if want := text + "[[device]]\nname = \"gamepc\"\nssh = \"alex@100.64.0.9\"\nos = \"windows\"\n"; !added || got != want {
		t.Fatalf("%q", got)
	}
	if again, added := withFleetDevice(got, "gamepc", "alex@100.64.0.10", true, "", ""); added || again != got {
		t.Fatalf("written twice: %q", again)
	}
	if mac, _ := withFleetDevice(text, "macbox", "alex@100.64.0.11", false, "", ""); strings.Contains(mac, "os =") {
		t.Fatalf("a Mac marked: %q", mac)
	}
}
