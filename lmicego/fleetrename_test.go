package main

import (
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// A name stands alone: inside a longer word it stays, and a name in
// capitals (Windows' own, OLD\Administrator) becomes the new one in capitals.
func TestRenameTokenRenamesOnlyTheName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`name = "box"`, `name = "desk"`},
		{`controllers = "box, homeserver"`, `controllers = "desk, homeserver"`},
		{`name = "reach-box"`, `name = "reach-desk"`},
		{`ssh = "u@box.tail.ts.net"`, `ssh = "u@desk.tail.ts.net"`},
		{`account = "BOX\Administrator"`, `account = "DESK\Administrator"`},
		{`name = "box-wsl"`, `name = "box-wsl"`},
		{`name = "toolbox"`, `name = "toolbox"`},
		{`note = "box box"`, `note = "desk desk"`},
		{`tweaks/box.toml`, `tweaks/desk.toml`},
	} {
		if got, _ := renameToken(c.in, "box", "desk"); got != c.want {
			t.Errorf("%s: got %s, want %s", c.in, got, c.want)
		}
	}
	// A new name holding the old one is not renamed twice.
	if got, n := renameToken(`a = "pc"`, "pc", "my-pc"); got != `a = "my-pc"` || n != 1 {
		t.Errorf("got %s (%d)", got, n)
	}
}

// Every placeholder is filled, and the PowerShell goes without its
// comments (one command line).
// ssh finds a pinned host key by the name that starts its line: a rename
// renames that name, in a list or with a port, and nothing else.
func TestRenameKnownHostsRenamesTheHostNameOnly(t *testing.T) {
	in := "box ssh-ed25519 AAAAbox\nbox-wsl ssh-ed25519 AAAAwsl\n100.64.0.6,box ssh-ed25519 AAAAb2\n[box]:2222 ssh-ed25519 AAAAport\n# box\n|1|hashed= ssh-ed25519 AAAAh\nlawn ssh-ed25519 box\n"
	got, n := renameKnownHosts(in, "box", "desk")
	want := "desk ssh-ed25519 AAAAbox\nbox-wsl ssh-ed25519 AAAAwsl\n100.64.0.6,desk ssh-ed25519 AAAAb2\n[desk]:2222 ssh-ed25519 AAAAport\n# box\n|1|hashed= ssh-ed25519 AAAAh\nlawn ssh-ed25519 box\n"
	if got != want || n != 3 {
		t.Fatalf("%d\n%s", n, got)
	}
	if _, n := renameKnownHosts(got, "box", "desk"); n != 0 {
		t.Errorf("again: %d", n)
	}
}

// The pages left to a person: Markdown that names the device as a word,
// history (agents, a changelog, sources, research, decisions) left out.
func TestRenamePagesListsWordsOutsideHistory(t *testing.T) {
	dir := t.TempDir()
	for f, text := range map[string]string{
		"docs/devices.md":             "# Devices\nbox is the PC by the desk\nbox-wsl was its WSL\nBOX in capitals\n",
		"docs/other.md":               "nothing here, boxes and sandbox\n",
		"docs/fleet-changelog.md":     "box renamed\n",
		"docs/research/old.md":        "box then\n",
		"agents/OPEN.md":              "box open\n",
		"docs/reference/sources/x.md": "box\n",
		"docs/devices.toml":           "box\n",
	} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o755)
		writeText(t, filepath.Join(dir, f), text)
	}
	pages, err := renamePages(dir, "box")
	if err != nil || len(pages) != 1 || pages[0].File != "docs/devices.md" || fmt.Sprint(pages[0].Lines) != "[2 4]" {
		t.Fatalf("%v %+v", err, pages)
	}
	if got := renamePagesText([]RenamePage{{File: "a.md", Lines: []int{1, 2, 3, 4, 5, 6, 7}}}); got[0] != "a.md: line 1, 2, 3, 4, 5, and 2 more" {
		t.Errorf("%q", got)
	}
}

func TestRenameScriptsAreFilledIn(t *testing.T) {
	for _, windows := range []bool{false, true} {
		s := renameScriptFor(true, true, windows, "box", "desk", "2026-11-23")
		if strings.Contains(s, "@") && strings.Contains(s, "@APPLY@") || strings.Contains(s, "@OLD@") || strings.Contains(s, "@NEW@") || strings.Contains(s, "@DATE@") || strings.Contains(s, "@RENAME@") {
			t.Errorf("windows=%v: a placeholder is left", windows)
		}
		if windows && (strings.Contains(s, "\n#") || !strings.Contains(s, "$apply = $true")) {
			t.Error("the PowerShell keeps its comments or lacks $apply")
		}
	}
}

// rename.sh reads the computer's name with uname -n: Arch Linux has no
// hostname command unless inetutils is installed.
func TestRenameShNeedsNoHostnameCommand(t *testing.T) {
	if regexp.MustCompile(`\$\(hostname`).MatchString(renameShScript) {
		t.Fatal("rename.sh runs hostname, which Arch Linux lacks; use uname -n")
	}
}

// rename.sh on this machine: its own list renamed with a .bak-DATE, the
// rest of the list as it was; a run again changes nothing.
func TestRenameShRenamesItsOwnList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh")
	}
	home := t.TempDir()
	list := filepath.Join(home, ".config", "linuxmice", "fleet.toml")
	os.MkdirAll(filepath.Dir(list), 0o755)
	writeText(t, list, "[[devices]]\nid = \"box\"\ntarget = \"a@b\"\n\n[[devices]]\nid = \"box-wsl\"\n")
	os.Chmod(list, 0o600)
	known := filepath.Join(home, ".local", "state", "linuxmice", "fleet", "known_hosts")
	os.MkdirAll(filepath.Dir(known), 0o700)
	writeText(t, known, "box ssh-ed25519 AAAAbox\nbox-wsl ssh-ed25519 AAAAwsl\n[box]:2222 ssh-ed25519 AAAAport\n")
	os.Chmod(known, 0o600)
	runSh := func() string {
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(renameScriptFor(true, false, false, "box", "desk", "2026-11-23"))
		cmd.Env = append(os.Environ(), "HOME="+home, "XDG_STATE_HOME=")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	if out := runSh(); !strings.Contains(out, "list=renamed|"+list+".bak-2026-11-23") {
		t.Fatalf("%s", out)
	}
	if raw, _ := os.ReadFile(list); string(raw) != "[[devices]]\nid = \"desk\"\ntarget = \"a@b\"\n\n[[devices]]\nid = \"box-wsl\"\n" {
		t.Fatalf("%s", raw)
	}
	if info, _ := os.Stat(list); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	if raw, _ := os.ReadFile(known); string(raw) != "desk ssh-ed25519 AAAAbox\nbox-wsl ssh-ed25519 AAAAwsl\n[desk]:2222 ssh-ed25519 AAAAport\n" {
		t.Fatalf("known_hosts: %s", raw)
	}
	if _, err := os.Stat(known + ".bak-2026-11-23"); err != nil {
		t.Errorf("no copy kept: %v", err)
	}
	if info, _ := os.Stat(known); info.Mode().Perm() != 0o600 {
		t.Errorf("known_hosts mode %v", info.Mode())
	}
	if out := runSh(); !strings.Contains(out, "list=none") || strings.Contains(out, "known=") {
		t.Fatalf("again: %s", out)
	}
}

// The whole rename: the fleet folder's records in one commit (the tweaks
// file moved with git mv, history and the open list left alone), this
// device's list, the kept hardware read, the machine's names through its
// script, the other device's list, a tweak; and a run again asks only for
// the lists.
func TestFleetRenameRenamesEveryRecord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	fleet, bin, home := t.TempDir(), t.TempDir(), t.TempDir()
	marker := filepath.Join(t.TempDir(), "applied")
	boxSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, boxSSH, `#!/bin/sh
script=$(cat)
case "$script" in
*'$apply = $true'*) touch `+marker+`; printf 'computer=BOX\r\npending=BOX\r\ntailnet=box\r\ncomputer-now=desk\r\ntailnet-now=desk\r\nlist=renamed|C:\\Users\\u\\.config\\linuxmice\\fleet.toml.bak-D\r\n' ;;
*) if [ -e `+marker+` ]; then printf 'computer=BOX\r\npending=DESK\r\ntailnet=desk\r\n'; else printf 'computer=BOX\r\npending=BOX\r\ntailnet=box\r\n'; fi ;;
esac
`)
	os.Chmod(boxSSH, 0o700)
	// After the rename the device is desk, its key pinned under that name:
	// the same machine, and it answers the reach check.
	deskSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, deskSSH, `#!/bin/sh
script=$(cat)
case "$script" in
*"'reached'"*) printf 'reached\r\n' ;;
*) printf 'computer=BOX\r\npending=DESK\r\ntailnet=desk\r\n' ;;
esac
`)
	os.Chmod(deskSSH, 0o700)
	serverSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, serverSSH, `#!/bin/sh
script=$(cat)
case "$script" in
*'apply=1'*) echo 'list=renamed|/home/u/.config/linuxmice/fleet.toml.bak-D' ;;
esac
`)
	os.Chmod(serverSSH, 0o700)
	machines := machinesJSON(t,
		Machine{ID: "here", Kind: "device", SSH: []string{"u@100.64.0.1"}},
		Machine{ID: "box", Kind: "device", Windows: true, SSH: []string{boxSSH}},
		Machine{ID: "homeserver", Kind: "device", SSH: []string{serverSSH}},
		Machine{ID: "tv", Kind: "device", Windows: true, Offline: "not seen for an hour"},
		Machine{ID: "vps", Kind: "server", SSH: []string{"exit-1"}},
	)
	renamed := machinesJSON(t,
		Machine{ID: "here", Kind: "device", SSH: []string{"u@100.64.0.1"}},
		Machine{ID: "desk", Kind: "device", Windows: true, SSH: []string{deskSSH}},
		Machine{ID: "homeserver", Kind: "device", SSH: []string{serverSSH}},
		Machine{ID: "tv", Kind: "device", Windows: true, Offline: "not seen for an hour"},
		Machine{ID: "vps", Kind: "server", SSH: []string{"exit-1"}},
	)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", fleet}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": filepath.Join(home, "none"), "GIT_CONFIG_NOSYSTEM": "1"} {
		t.Setenv(k, v)
	}
	for _, d := range []string{"tweaks", "agents", "intrusion"} {
		os.MkdirAll(filepath.Join(fleet, d), 0o755)
	}
	file := filepath.Join(fleet, "example.toml")
	writeText(t, file, "[fleet]\ncontrollers = \"box\"\n\n[[device]]\nname = \"box\"\nssh = \"u@100.64.0.6\"\nos = \"windows\"\n\n[[device]]\nname = \"box-wsl\"\nssh = \"u@100.64.0.5\"\n")
	writeText(t, filepath.Join(fleet, "tweaks", "box.toml"), writeTweaks("box", []Tweak{{Name: "rustdesk", What: "RustDesk on box", Why: "remote"}}))
	writeText(t, filepath.Join(fleet, "tweaks", "homeserver.toml"), writeTweaks("homeserver", []Tweak{{Name: "reach-box", What: "box's key may log in", Why: "a second controller"}}))
	writeText(t, filepath.Join(fleet, "agents", "OPEN.md"), "box is named box\n")
	writeText(t, filepath.Join(fleet, "agents", "x.toml"), "name = \"box\"\n")
	writeText(t, filepath.Join(fleet, "intrusion", "lost.toml"), "name = \"box\"\n")
	writeText(t, filepath.Join(fleet, "devices.md"), "# Devices\n\nbox is the PC by the desk\n")
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "start")
	// The fleet file as lmice names it, through a link to the checkout.
	link := filepath.Join(t.TempDir(), "fleet")
	if err := os.Symlink(fleet, link); err != nil {
		t.Fatal(err)
	}
	inventory := filepath.Join(t.TempDir(), "fleet.toml")
	writeText(t, inventory, "schema_version = 1\n\n[[devices]]\nid = \"box\"\ntarget = \"u@100.64.0.6\"\nwindows = true\n")
	os.Chmod(inventory, 0o600)
	writeText(t, filepath.Join(bin, "lmice"), `#!/bin/sh
case "$1 $2" in
  "fleet file") printf '{"fleet_file": "`+link+`/example.toml"}' ;;
  "fleet list") if grep -q 'id = "desk"' `+inventory+`; then cat <<'EOF'
{"this_device": "here", "config_path": "`+inventory+`", "machines": `+renamed+`}
EOF
  else cat <<'EOF'
{"this_device": "here", "config_path": "`+inventory+`", "machines": `+machines+`}
EOF
  fi
  ;;
  *) exit 1 ;;
esac
`)
	os.Chmod(filepath.Join(bin, "lmice"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", link)
	t.Setenv("LINUXMICE_FLEET_CONFIG", inventory)
	useFleetListFrom(t, func() string {
		raw, _ := os.ReadFile(inventory)
		if strings.Contains(string(raw), `id = "desk"`) {
			return `{"this_device": "here", "config_path": "` + inventory + `", "machines": ` + renamed + `}`
		}
		return `{"this_device": "here", "config_path": "` + inventory + `", "machines": ` + machines + `}`
	})
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))
	kept := t.TempDir()
	was := hardwareKeptDir
	hardwareKeptDir = func() string { return kept }
	t.Cleanup(func() { hardwareKeptDir = was })
	writeText(t, filepath.Join(kept, "box.json"), "{}")
	known := filepath.Join(home, ".local", "state", "linuxmice", "fleet", "known_hosts")
	os.MkdirAll(filepath.Dir(known), 0o700)
	writeText(t, known, "box ssh-ed25519 AAAAbox\nlawn ssh-ed25519 AAAAlawn\n")

	var out strings.Builder
	for _, bad := range [][]string{{"box", "Desk"}, {"box", "a-very-long-name-x"}, {"here", "desk"}, {"box", "here"}} {
		if err := run(append([]string{"fleet", "rename"}, bad...), &out); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if err := run([]string{"fleet", "rename", "box", "desk"}, &out); cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v\n%s", err, out.String())
	}
	for _, want := range []string{"example.toml", `controllers = "desk"`, `name = "reach-desk"`, "tweaks/box.toml -> desk.toml", "box.json -> desk.json", "its name BOX and its tailnet name box become desk", "next restart", "pinned host keys " + known, "Pages that name box in words", "devices.md: line 3"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the plan lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "OPEN.md") || strings.Contains(out.String(), "lost.toml") || strings.Contains(out.String(), "agents/x.toml") {
		t.Errorf("history in the plan:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"fleet", "rename", "box", "desk", "-n", "-o", "json"}, &out); cli.ExitCode(err) != 0 {
		t.Fatal(err)
	}
	var p RenamePlan
	if err := json.Unmarshal([]byte(out.String()), &p); err != nil || p.SchemaVersion != renameSchema || !p.InInventory || !p.Machine.Reached || p.Machine.Tailnet != "box" || p.Changed || len(p.Moves) != 2 {
		t.Fatalf("%v %+v", err, p)
	}

	out.Reset()
	if err := run([]string{"fleet", "rename", "box", "desk", "--why", "a clearer name", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), "controllers = \"desk\"") || !strings.Contains(string(raw), "name = \"desk\"\nssh = \"u@100.64.0.6\"") || !strings.Contains(string(raw), "name = \"box-wsl\"") {
		t.Fatalf("fleet file:\n%s", raw)
	}
	if _, err := os.Stat(filepath.Join(fleet, "tweaks", "box.toml")); err == nil {
		t.Fatal("tweaks/box.toml is still there")
	}
	tweaks, err := loadTweaks(file, "desk")
	if err != nil || len(tweaks) != 2 || tweaks[1].Name != "computer-name" || tweaks[1].Why != "a clearer name" || tweaks[1].Undo != "lmice fleet rename desk box -y" {
		t.Fatalf("%v %+v", err, tweaks)
	}
	if raw, _ := os.ReadFile(filepath.Join(fleet, "tweaks", "homeserver.toml")); !strings.Contains(string(raw), "reach-desk") {
		t.Fatalf("homeserver's tweaks:\n%s", raw)
	}
	for _, f := range []string{"agents/OPEN.md", "agents/x.toml", "intrusion/lost.toml"} {
		if raw, _ := os.ReadFile(filepath.Join(fleet, f)); !strings.Contains(string(raw), "box") {
			t.Errorf("%s was renamed: history keeps the old name", f)
		}
	}
	if inv, _ := os.ReadFile(inventory); !strings.Contains(string(inv), "id = \"desk\"") {
		t.Fatalf("this device's list:\n%s", inv)
	}
	if _, err := os.Stat(inventory + ".bak-" + backupDate()); err != nil {
		t.Fatal("no .bak of this device's list")
	}
	if _, err := os.Stat(filepath.Join(kept, "desk.json")); err != nil {
		t.Fatal("the kept hardware read was not moved")
	}
	if raw, _ := os.ReadFile(known); string(raw) != "desk ssh-ed25519 AAAAbox\nlawn ssh-ed25519 AAAAlawn\n" {
		t.Fatalf("the pinned host keys:\n%s", raw)
	}
	status, _ := exec.Command("git", "-C", fleet, "status", "--porcelain").Output()
	if len(status) != 0 {
		t.Fatalf("left uncommitted:\n%s", status)
	}
	log, _ := exec.Command("git", "-C", fleet, "log", "--format=%s").Output()
	if !strings.Contains(string(log), "fleet rename: box is desk") {
		t.Fatalf("log:\n%s", log)
	}
	for _, want := range []string{"its computer name: desk", "its tailnet name: desk", "homeserver's own list", "tweak computer-name on desk", "desk takes its new name at its next restart", "desk answers by its new name", "Pages that still name box", "devices.md: line 3"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the answer lacks %q:\n%s", want, out.String())
		}
	}

	// A run again: the records and the machine done, the lists asked for.
	out.Reset()
	if err := run([]string{"fleet", "rename", "box", "desk", "-n"}, &out); cli.ExitCode(err) != 0 {
		t.Fatalf("again: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "named desk already") || strings.Contains(out.String(), "Records in") {
		t.Fatalf("again:\n%s", out.String())
	}
}

// The same name twice: the records stay, no other device is asked to
// change its list, and only the machine's own names become the fleet's.
func TestFleetRenameSameNameSetsOnlyTheMachine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are sh scripts")
	}
	fleet, bin, home := t.TempDir(), t.TempDir(), t.TempDir()
	marker := filepath.Join(t.TempDir(), "applied")
	tvSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, tvSSH, `#!/bin/sh
script=$(cat)
case "$script" in
*"'reached'"*) printf 'reached\r\n' ;;
*'$apply = $true'*) touch `+marker+`; case "$script" in *'$old -cne $new'*) ;; *) echo 'no same-name guard' >&2; exit 9 ;; esac
  printf 'computer=DESKTOP-ABC123\r\npending=DESKTOP-ABC123\r\ntailnet=desktop-abc123\r\ncomputer-now=tv\r\ntailnet-now=tv\r\n' ;;
*) if [ -e `+marker+` ]; then printf 'computer=DESKTOP-ABC123\r\npending=TV\r\ntailnet=tv\r\n'; else printf 'computer=DESKTOP-ABC123\r\npending=DESKTOP-ABC123\r\ntailnet=desktop-abc123\r\n'; fi ;;
esac
`)
	os.Chmod(tvSSH, 0o700)
	asked := filepath.Join(t.TempDir(), "homeserver-asked")
	serverSSH := filepath.Join(t.TempDir(), "ssh")
	writeText(t, serverSSH, "#!/bin/sh\ntouch "+asked+"\n")
	os.Chmod(serverSSH, 0o700)
	machines := machinesJSON(t,
		Machine{ID: "here", Kind: "device", SSH: []string{"u@100.64.0.1"}},
		Machine{ID: "tv", Kind: "device", Windows: true, SSH: []string{tvSSH}},
		Machine{ID: "homeserver", Kind: "device", SSH: []string{serverSSH}},
	)
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_CONFIG_GLOBAL": filepath.Join(home, "none"), "GIT_CONFIG_NOSYSTEM": "1"} {
		t.Setenv(k, v)
	}
	os.MkdirAll(filepath.Join(fleet, "tweaks"), 0o755)
	file := filepath.Join(fleet, "example.toml")
	fleetText := "[[device]]\nname = \"tv\"\nssh = \"u@100.64.0.6\"\nos = \"windows\"\n"
	writeText(t, file, fleetText)
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"commit", "-q", "-m", "start"}} {
		if out, err := exec.Command("git", append([]string{"-C", fleet}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	inventory := filepath.Join(t.TempDir(), "fleet.toml")
	listText := "schema_version = 1\n\n[[devices]]\nid = \"tv\"\ntarget = \"u@100.64.0.6\"\nwindows = true\n"
	writeText(t, inventory, listText)
	os.Chmod(inventory, 0o600)
	writeText(t, filepath.Join(bin, "lmice"), `#!/bin/sh
case "$1 $2" in
  "fleet file") printf '{"fleet_file": "`+file+`"}' ;;
  *) exit 1 ;;
esac
`)
	os.Chmod(filepath.Join(bin, "lmice"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LMICE_FLEET", fleet)
	t.Setenv("LINUXMICE_FLEET_CONFIG", inventory)
	useFleetListFrom(t, func() string {
		return `{"this_device": "here", "config_path": "` + inventory + `", "machines": ` + machines + `}`
	})
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(t.TempDir(), "holds.json"))

	var out strings.Builder
	if err := run([]string{"fleet", "rename", "tv", "tv"}, &out); cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "its name DESKTOP-ABC123 and its tailnet name desktop-abc123 become tv") || strings.Contains(out.String(), "own list") {
		t.Errorf("the plan:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"fleet", "rename", "tv", "tv", "--why", "its name was a serial", "-y"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"its computer name: tv", "its tailnet name: tv", "tv takes its new name at its next restart, when it suits you: until then Windows and lmice.exe there still say DESKTOP-ABC123", "tweak computer-name on tv", "tv answers by its new name"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the result lacks %q:\n%s", want, out.String())
		}
	}
	if _, err := os.Stat(asked); err == nil {
		t.Error("another device was asked to change its list")
	}
	if raw, _ := os.ReadFile(file); string(raw) != fleetText {
		t.Errorf("the fleet file changed:\n%s", raw)
	}
	if raw, _ := os.ReadFile(inventory); string(raw) != listText {
		t.Errorf("this device's list changed:\n%s", raw)
	}
	if _, err := os.Stat(inventory + ".bak-" + backupDate()); err == nil {
		t.Error("a .bak of an unchanged list")
	}
	tweaks, err := loadTweaks(file, "tv")
	if err != nil || len(tweaks) != 1 || !strings.Contains(tweaks[0].What, "was DESKTOP-ABC123") || !strings.Contains(tweaks[0].Undo, "DESKTOP-ABC123") {
		t.Fatalf("%v %+v", err, tweaks)
	}
	// A run again: the machine has the name, nothing is asked.
	out.Reset()
	if err := run([]string{"fleet", "rename", "tv", "tv"}, &out); err != nil || !strings.Contains(out.String(), "Nothing left to do") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// A lmice.toml that holds the fleet's tables is in the plan, as the apply
// renames them there too.
func TestRenamePlanNamesLmiceTomlWhenItHoldsTheFleet(t *testing.T) {
	p := RenamePlan{From: "box", To: "desk", FleetFolder: "/fleet", Changes: []RenameChange{}, Settings: "/home/u/.config/linuxmice/lmice.toml"}
	if text := renamePlanText(p); !strings.Contains(text, "lmice.toml /home/u/.config/linuxmice/lmice.toml: its fleet tables name desk") {
		t.Fatalf("%s", text)
	}
}
