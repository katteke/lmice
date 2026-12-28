package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

func setupFleetAccessSandbox(t *testing.T) (home, config, key, fleetDir string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "home")
	fleetDir = filepath.Join(root, "fleet")
	if err := os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fleetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config = filepath.Join(home, ".config", "linuxmice", "fleet.toml")
	key = filepath.Join(home, ".local", "state", "linuxmice", "fleet", "id_ed25519")
	if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAAFLEETKEY linuxmice-test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setTestHome(t, home)
	t.Setenv("LINUXMICE_FLEET_CONFIG", config)
	t.Setenv("LINUXMICE_FLEET_KEY", key)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(root, "audit.jsonl"))
	t.Setenv("LINUXMICE_HOLDS", filepath.Join(root, "holds.json"))
	t.Setenv("LINUXMICE_DATA_CONFIG", filepath.Join(root, "data.toml"))
	t.Setenv("LMICE_FLEET", fleetDir)
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	t.Setenv(linkVar, "")
	oldTailnet := fleetTailnetStatus
	oldKeyscan := fleetKeyscanRun
	oldTerminal := fleetAccessTerminal
	fleetTailnetStatus = func() []byte { return nil }
	fleetKeyscanRun = func(host string) ([]byte, error) { return nil, nil }
	fleetAccessTerminal = func() bool { return false }
	t.Cleanup(func() {
		fleetTailnetStatus = oldTailnet
		fleetKeyscanRun = oldKeyscan
		fleetAccessTerminal = oldTerminal
	})
	return home, config, key, fleetDir
}

func TestFleetAddPlanApplyUpdateAndValidation(t *testing.T) {
	_, config, _, _ := setupFleetAccessSandbox(t)
	if err := os.WriteFile(config, []byte("schema_version = 1\n\n[[devices]]\nid = \"node-a\"\ntarget = \"admin@192.0.2.10\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldRun := fleetAccessRun
	fleetAccessRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		if strings.Contains(strings.Join(argv, " "), "uname -s") {
			return "Linux\n", "", 0, nil
		}
		return "", "", 1, nil
	}
	t.Cleanup(func() { fleetAccessRun = oldRun })

	// Plan (-n) outputs JSON and writes nothing.
	var out bytes.Buffer
	if err := runFleetAdd(cli.Options{DryRun: true, JSON: true}, []string{"node-b=admin@192.0.2.20"}, &out); err != nil {
		t.Fatalf("dry run add: %v", err)
	}
	var planned fleetAddResult
	if err := json.Unmarshal(out.Bytes(), &planned); err != nil {
		t.Fatalf("parse planned JSON: %v\n%s", err, out.String())
	}
	if planned.Action != "fleet.add" || planned.Executed || planned.Success != nil || planned.Change != "added" || planned.Device.ID != "node-b" {
		t.Fatalf("unexpected planned result: %+v", planned)
	}
	raw, _ := os.ReadFile(config)
	if strings.Contains(string(raw), "node-b") {
		t.Fatalf("dry run modified fleet.toml: %s", raw)
	}

	// Without -y or terminal: exit 3.
	out.Reset()
	err := runFleetAdd(cli.Options{}, []string{"node-b=admin@192.0.2.20"}, &out)
	if !errors.Is(err, cli.ErrNeedsApproval) || cli.ExitCode(err) != 3 {
		t.Fatalf("expected exit 3, got %v", err)
	}

	// Apply (-y) writes fleet.toml and text output.
	out.Reset()
	if err := runFleetAdd(cli.Options{Yes: true}, []string{"node-b=admin@192.0.2.20"}, &out); err != nil {
		t.Fatalf("apply add: %v", err)
	}
	if !strings.Contains(out.String(), "Fleet device applied: node-b=admin@192.0.2.20 (added)") {
		t.Fatalf("unexpected text output: %s", out.String())
	}
	raw, _ = os.ReadFile(config)
	if !strings.Contains(string(raw), `id = "node-b"`) || !strings.Contains(string(raw), `target = "admin@192.0.2.20"`) {
		t.Fatalf("fleet.toml missing node-b: %s", raw)
	}

	// Same device again: unchanged.
	out.Reset()
	if err := runFleetAdd(cli.Options{Yes: true, JSON: true}, []string{"node-b=admin@192.0.2.20"}, &out); err != nil {
		t.Fatalf("unchanged add: %v", err)
	}
	var same fleetAddResult
	if err := json.Unmarshal(out.Bytes(), &same); err != nil {
		t.Fatal(err)
	}
	if same.Change != "unchanged" || same.Warning != nil {
		t.Fatalf("expected unchanged without warning: %+v", same)
	}

	// Updating target emits warning.
	out.Reset()
	if err := runFleetAdd(cli.Options{Yes: true}, []string{"node-b=admin@192.0.2.21"}, &out); err != nil {
		t.Fatalf("update add: %v", err)
	}
	if !strings.Contains(out.String(), "(updated)") || !strings.Contains(out.String(), "Warning: target updated;") {
		t.Fatalf("expected update warning: %s", out.String())
	}

	// Duplicate target on another ID is refused.
	if err := runFleetAdd(cli.Options{Yes: true}, []string{"node-c=admin@192.0.2.10"}, &out); err == nil || !strings.Contains(err.Error(), "already assigned") {
		t.Fatalf("expected duplicate target refusal, got %v", err)
	}
	// Missing '=' is refused.
	if err := runFleetAdd(cli.Options{Yes: true}, []string{"node-c"}, &out); err == nil || !strings.Contains(err.Error(), "ID=SSH_TARGET") {
		t.Fatalf("expected ID=SSH_TARGET error, got %v", err)
	}
}

func TestFleetAddNeverWritesBackFleetFileDevices(t *testing.T) {
	_, config, _, fleetDir := setupFleetAccessSandbox(t)
	if err := os.WriteFile(config, []byte("schema_version = 1\n\n[[devices]]\nid = \"own\"\ntarget = \"admin@192.0.2.10\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleetDir, "lab.toml"), []byte("[fleet]\nname = \"lab\"\n\n[[device]]\nname = \"shared\"\nssh = \"admin@192.0.2.30\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldRun := fleetAccessRun
	fleetAccessRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		return "Linux\n", "", 0, nil
	}
	t.Cleanup(func() { fleetAccessRun = oldRun })

	if _, err := addFleetDeviceVia(config, "added=admin@192.0.2.40", "", true); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(config)
	text := string(raw)
	if !strings.Contains(text, "own") || !strings.Contains(text, "added") || strings.Contains(text, "shared") {
		t.Fatalf("fleet.toml should keep own+added and never write back shared:\n%s", text)
	}
}

func TestFleetSendAndFetchCopyFolderAndNeverOverwrite(t *testing.T) {
	home, config, _, _ := setupFleetAccessSandbox(t)
	if err := os.WriteFile(config, []byte("schema_version = 1\n\n[[devices]]\nid = \"plainmac\"\ntarget = \"tester@plainmac.invalid\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	remoteHome := filepath.Join(t.TempDir(), "remote")
	if err := os.MkdirAll(remoteHome, 0o755); err != nil {
		t.Fatal(err)
	}
	here := filepath.Join(home, "here")
	if err := os.MkdirAll(filepath.Join(here, "dir", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(here, "dir", "a.txt"), []byte("a"), 0o644)
	os.WriteFile(filepath.Join(here, "dir", "sub", "b.txt"), []byte("b"), 0o644)
	os.WriteFile(filepath.Join(here, "one.txt"), []byte("one"), 0o644)

	oldAccess := fleetAccessRun
	oldCopy := fleetCopyRun
	t.Cleanup(func() {
		fleetAccessRun = oldAccess
		fleetCopyRun = oldCopy
	})
	fleetAccessRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		line := argv[len(argv)-1]
		cmd := exec.Command("sh", "-c", line)
		cmd.Env = []string{"HOME=" + remoteHome, "PATH=" + os.Getenv("PATH")}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
				err = nil
			}
		}
		return stdout.String(), stderr.String(), code, err
	}
	fleetCopyRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		// argv ends with: ..., [--, src, dst]
		hasR := false
		for _, a := range argv {
			if a == "-r" {
				hasR = true
			}
		}
		src := argv[len(argv)-2]
		dst := argv[len(argv)-1]
		if _, rest, ok := strings.Cut(src, ":"); ok && strings.Contains(src, "@") {
			src = filepath.Join(remoteHome, rest)
		}
		if _, rest, ok := strings.Cut(dst, ":"); ok && strings.Contains(dst, "@") {
			dst = filepath.Join(remoteHome, rest)
		}
		args := []string{}
		if hasR {
			args = append(args, "-r")
		}
		args = append(args, src, dst)
		cmd := exec.Command("cp", args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
				err = nil
			}
		}
		return "", stderr.String(), code, err
	}

	// Send folder into parent that does not exist yet.
	var out bytes.Buffer
	if err := runFleetSend(cli.Options{Devices: []string{"plainmac"}}, []string{filepath.Join(here, "dir"), "~/.local/share/x"}, &out); err != nil {
		t.Fatalf("send dir: %v", err)
	}
	if !strings.Contains(out.String(), "copied ") {
		t.Fatalf("unexpected send output: %s", out.String())
	}
	if got, _ := os.ReadFile(filepath.Join(remoteHome, ".local/share/x/sub/b.txt")); string(got) != "b" {
		t.Fatalf("copied dir contents wrong: %q", got)
	}

	// Send file.
	out.Reset()
	if err := runFleetSend(cli.Options{Devices: []string{"plainmac"}, JSON: true}, []string{filepath.Join(here, "one.txt"), "~/one.txt"}, &out); err != nil {
		t.Fatalf("send file: %v", err)
	}
	var msg fleetMessage
	if err := json.Unmarshal(out.Bytes(), &msg); err != nil || msg.SchemaVersion != "linuxmice.message.v1" || !strings.Contains(msg.Detail, "plainmac:~/one.txt") {
		t.Fatalf("unexpected JSON message: %s (%v)", out.String(), err)
	}

	// Send again: refused, nothing overwritten.
	os.WriteFile(filepath.Join(here, "dir", "a.txt"), []byte("changed"), 0o644)
	err := runFleetSend(cli.Options{Devices: []string{"plainmac"}}, []string{filepath.Join(here, "dir"), "~/.local/share/x"}, &out)
	if err == nil || !strings.Contains(err.Error(), "already exists; nothing was overwritten") || !strings.Contains(err.Error(), "NEWPATH -d plainmac") {
		t.Fatalf("expected overwrite refusal, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(remoteHome, ".local/share/x/a.txt")); string(got) != "a" {
		t.Fatalf("existing file was overwritten: %q", got)
	}

	// Fetch folder back.
	out.Reset()
	back := filepath.Join(here, "back")
	if err := runFleetFetch(cli.Options{Devices: []string{"plainmac"}}, []string{"~/.local/share/x", back}, &out); err != nil {
		t.Fatalf("fetch dir: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(back, "sub/b.txt")); string(got) != "b" {
		t.Fatalf("fetched dir wrong: %q", got)
	}

	// Fetch again onto existing path: refused.
	err = runFleetFetch(cli.Options{Devices: []string{"plainmac"}}, []string{"~/.local/share/x", back}, &out)
	if err == nil || !strings.Contains(err.Error(), "already exists; nothing was overwritten") || !strings.Contains(err.Error(), "lmice fleet fetch ~/.local/share/x NEWPATH -d plainmac") {
		t.Fatalf("expected fetch overwrite refusal, got %v", err)
	}

	// Failed fetch says what to run next.
	err = runFleetFetch(cli.Options{Devices: []string{"plainmac"}}, []string{"~/nothing", filepath.Join(here, "none")}, &out)
	if err == nil || !strings.Contains(err.Error(), "copy from plainmac failed") || !strings.Contains(err.Error(), "lmice fleet exec plainmac -- ls nothing") {
		t.Fatalf("expected failed fetch hint, got %v", err)
	}

	// Old positional device word refused with ADR 0111 message.
	err = runFleetSend(cli.Options{}, []string{filepath.Join(here, "one.txt"), "plainmac", "~/x"}, &out)
	if err == nil || cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "lmice fleet send LOCAL PATH -d plainmac") {
		t.Fatalf("expected ADR 0111 refusal for send, got %v", err)
	}
	err = runFleetFetch(cli.Options{}, []string{"plainmac", "~/x", filepath.Join(here, "y")}, &out)
	if err == nil || cli.ExitCode(err) != 2 || !strings.Contains(err.Error(), "lmice fleet fetch PATH LOCAL -d plainmac") {
		t.Fatalf("expected ADR 0111 refusal for fetch, got %v", err)
	}
}

func TestFleetDataBoundaryForSendFetchAndExec(t *testing.T) {
	home, config, _, fleetDir := setupFleetAccessSandbox(t)
	os.WriteFile(filepath.Join(fleetDir, "test.toml"), []byte(
		"[fleet]\nname = \"test\"\n\n[[device]]\nname = \"laptop\"\nssh = \"tester@laptop.invalid\"\ndata = \"local\"\n\n[[device]]\nname = \"other\"\nssh = \"tester@other.invalid\"\n",
	), 0o600)
	os.WriteFile(config, []byte(
		"schema_version = 1\n\n[[devices]]\nid = \"laptop\"\ntarget = \"tester@laptop.invalid\"\n\n[[devices]]\nid = \"other\"\ntarget = \"tester@other.invalid\"\n",
	), 0o600)
	localFile := filepath.Join(home, "report.txt")
	os.WriteFile(localFile, []byte("hello world"), 0o644)

	// Fetch off a data = "local" device is refused even under -n.
	var out bytes.Buffer
	for _, dry := range []bool{false, true} {
		err := runFleetFetch(cli.Options{Devices: []string{"laptop"}, DryRun: dry}, []string{"/etc/hostname", filepath.Join(home, "out.txt")}, &out)
		if err == nil || !strings.Contains(err.Error(), `laptop keeps its data on it (data = "local" in the fleet file)`) || !strings.Contains(err.Error(), "Nothing was read or copied") {
			t.Fatalf("fetch dry=%v: want local refusal, got %v", dry, err)
		}
	}

	// Exec on a data = "local" device is refused even under -n.
	err := runFleetExec(cli.Options{DryRun: true}, []string{"laptop", "--", "ls"}, &out)
	if err == nil || !strings.Contains(err.Error(), `laptop keeps its data on it (data = "local" in the fleet file)`) || !strings.Contains(err.Error(), "runs any command there") {
		t.Fatalf("exec -n on local device: %v", err)
	}

	// Exec -n on a non-local unknown device without a key still plans cleanly.
	os.Remove(os.Getenv("LINUXMICE_FLEET_KEY"))
	out.Reset()
	if err := runFleetExec(cli.Options{DryRun: true, JSON: true}, []string{"nosuch", "--", "touch", "/x"}, &out); err != nil {
		t.Fatalf("exec -n on nosuch failed: %v", err)
	}
	if !strings.Contains(out.String(), `"dry_run": true`) || !strings.Contains(out.String(), `"executed": false`) {
		t.Fatalf("unexpected exec -n JSON: %s", out.String())
	}

	// Copy ONTO a data = "local" device: -n prints plan (text & JSON), exits 0.
	out.Reset()
	if err := runFleetSend(cli.Options{Devices: []string{"laptop"}, DryRun: true}, []string{localFile, "~/from-server"}, &out); err != nil {
		t.Fatalf("send onto local -n: %v", err)
	}
	if !strings.Contains(out.String(), "Copy onto laptop:~/from-server") || !strings.Contains(out.String(), "report.txt") {
		t.Fatalf("unexpected send plan text: %s", out.String())
	}

	out.Reset()
	if err := runFleetSend(cli.Options{Devices: []string{"laptop"}, DryRun: true, JSON: true}, []string{localFile, "~/from-server"}, &out); err != nil {
		t.Fatalf("send onto local -n -o json: %v", err)
	}
	var plan FilesCopyPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("parse plan JSON: %v\n%s", err, out.String())
	}
	if plan.SchemaVersion != "linuxmice.copy.plan.v1" || plan.ToDevice != "laptop" || plan.Count != 1 || plan.TotalBytes != 11 {
		t.Fatalf("unexpected copy plan: %+v", plan)
	}

	// Without -y and no terminal: prints plan and exits 3.
	out.Reset()
	err = runFleetSend(cli.Options{Devices: []string{"laptop"}}, []string{localFile, "~/from-server"}, &out)
	if !errors.Is(err, cli.ErrNeedsApproval) || cli.ExitCode(err) != 3 || !strings.Contains(out.String(), "Copy onto laptop:") {
		t.Fatalf("expected exit 3 with plan, got %v, out=%s", err, out.String())
	}

	// Own data.toml mark refuses both send and fetch even with no fleet file.
	markFile := os.Getenv("LINUXMICE_DATA_CONFIG")
	os.WriteFile(markFile, []byte("data = \"local\"\n"), 0o600)
	t.Setenv("LMICE_FLEET", filepath.Join(t.TempDir(), "no-fleet"))
	for _, fn := range []func() error{
		func() error {
			return runFleetFetch(cli.Options{Devices: []string{"other"}}, []string{"/etc/hostname", filepath.Join(home, "x")}, &out)
		},
		func() error {
			return runFleetSend(cli.Options{Devices: []string{"other"}, DryRun: true}, []string{localFile, "~/x"}, &out)
		},
	} {
		err := fn()
		if err == nil || !strings.Contains(err.Error(), `in this device's ~/.config/linuxmice/data.toml`) {
			t.Fatalf("expected own-mark refusal, got %v", err)
		}
	}
}

func TestFleetSendDryRunShowsLocalSizeWithoutTouchingDevice(t *testing.T) {
	home, _, _, _ := setupFleetAccessSandbox(t)
	dir := filepath.Join(home, "notes")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644)
	if got := localSize(dir); got != "a folder of 1 file(s), 5 B" {
		t.Fatalf("localSize(dir) = %q", got)
	}
	if got := localSize(filepath.Join(dir, "a.txt")); got != "5 B" {
		t.Fatalf("localSize(file) = %q", got)
	}
	var out bytes.Buffer
	err := runFleetSend(cli.Options{Devices: []string{"nosuch"}, DryRun: true, JSON: true}, []string{dir, "~/x"}, &out)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("expected ErrPlanned, got %v", err)
	}
	if cli.PendingPlan == nil || !strings.Contains(cli.PendingPlan.Plan, "(a folder of 1 file(s), 5 B) to nosuch:~/x") {
		t.Fatalf("unexpected pending plan: %+v", cli.PendingPlan)
	}
}

func TestFleetAccessHelpers(t *testing.T) {
	// readerTarget
	if !readerTarget("lmice-reader@10.78.0.3") || readerTarget("lmice-readerx@10.78.0.3") || readerTarget("ops@10.78.0.3") || readerTarget("lmice-reader") {
		t.Fatal("readerTarget mismatch")
	}
	// joinForm & firstContactLine
	if joinForm(true, true) != "join_asking" || joinForm(true, false) != "join_password" || joinForm(false, false) != "join" {
		t.Fatal("joinForm mismatch")
	}
	listed := "256 SHA256:AbCdEfGh0123456789abcdefghijklmnopqrstuvwxy box.example (ED25519)\n3072 SHA256:Zz0123 box.example (RSA)\n"
	line := firstContactLine("box.example", listed)
	if !strings.Contains(line, "ED25519 SHA256:AbCdEfGh0123456789abcdefghijklmnopqrstuvwxy") || !strings.Contains(line, "RSA SHA256:Zz0123") || !strings.Contains(line, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub") {
		t.Fatalf("firstContactLine: %s", line)
	}
	if firstContactLine("box.example", "") != "" {
		t.Fatal("expected empty firstContactLine")
	}

	// letsIn
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBx linuxmice-fleet@alpha"
	if letsIn("", key) || letsIn("# "+key+"\n", key) || !letsIn("restrict "+key+" other\n", key) {
		t.Fatal("letsIn mismatch")
	}

	// windowsAuthorizeCommand adds, never replaces, and records in added.txt.
	_, input := windowsAuthorizeCommand([]string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINwMGh+Q0S7nZmyyAsUzFBZZNcCgtK4gAOBZAa2dBLDm fleet@mac", "not a key"})
	if !strings.Contains(input, "administrators_authorized_keys") || !strings.Contains(input, "Add-Content") || strings.Contains(input, "Set-Content") || !strings.Contains(input, "LinuxMice\\added.txt") || strings.Contains(input, "not a key") {
		t.Fatalf("unexpected windowsAuthorizeCommand: %s", input)
	}

	// formatFleetConfigTOML writes windows only when true.
	plainTOML := formatFleetConfigTOML([]fleetDevice{{ID: "box", Target: "me@192.0.2.9"}})
	if strings.Contains(plainTOML, "windows") {
		t.Fatalf("windows written when false:\n%s", plainTOML)
	}
	winTOML := formatFleetConfigTOML([]fleetDevice{{ID: "pc", Target: "me@192.0.2.9", Windows: true}})
	if !strings.Contains(winTOML, "windows = true") {
		t.Fatalf("windows missing when true:\n%s", winTOML)
	}

	// parseDeviceSpecs validation.
	if devs, err := parseDeviceSpecs([]string{"node-a", "node-b=admin@192.0.2.74"}); err != nil || devs[0].Target != "node-a" || devs[1].Target != "admin@192.0.2.74" {
		t.Fatalf("parseDeviceSpecs valid failed: %v %+v", err, devs)
	}
	for _, bad := range [][]string{
		{"node-a", "node-a=other"},
		{"node-a=admin@192.0.2.10", "other=admin@192.0.2.10"},
		{"node-a=-oProxyCommand=bad"},
		{"node-a=host$(touch-bad)"},
		{"bad id"},
	} {
		if _, err := parseDeviceSpecs(bad); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}

	// firstFleet keeps this device plus joined device.
	entries, err := firstFleet("beta=tester@beta", "alpha")
	if err != nil || len(entries) != 2 || entries[0].ID != "alpha" || entries[1].ID != "beta" {
		t.Fatalf("firstFleet: %v %+v", err, entries)
	}
	sameEntries, err := firstFleet("alpha=tester@elsewhere", "alpha")
	if err != nil || len(sameEntries) != 1 || sameEntries[0].Target != "tester@elsewhere" {
		t.Fatalf("firstFleet same ID: %v %+v", err, sameEntries)
	}
}

func TestEnrollmentKeepsNarrowedKeyAndFreshMeshWritesModulesOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	// Enrollment keeps narrowed key alone and adds missing key once.
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	os.MkdirAll(sshDir, 0o700)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDRpbGxkcmlsbGRyaWxsZHJpbGxkcmlsbGRyaWxs fleet@head"
	narrowed := "from=\"10.78.0.1\" " + key + "\n"
	ak := filepath.Join(sshDir, "authorized_keys")
	os.WriteFile(ak, []byte(narrowed), 0o600)
	runSh := func(dir, script string) {
		t.Helper()
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH")}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh failed: %v\n%s", err, out)
		}
	}
	runSh(home, enrollmentCommand(key))
	runSh(home, remoteMeshInstallCommand([]string{key}, nil, "", ""))
	if got, _ := os.ReadFile(ak); string(got) != narrowed {
		t.Fatalf("narrowed key modified:\n%s", got)
	}
	os.WriteFile(ak, []byte("# "+key+" old\n"), 0o600)
	runSh(home, enrollmentCommand(key))
	runSh(home, enrollmentCommand(key))
	got, _ := os.ReadFile(ak)
	if strings.Count(string(got), "\n"+key+"\n") != 1 {
		t.Fatalf("expected key added once:\n%s", got)
	}

	// Fresh mesh writes modules.toml with default = "off"; existing fleet.toml
	// or modules.toml is kept alone.
	modules := modulesFreshFile()
	meshScript := remoteMeshInstallCommand([]string{"ssh-ed25519 AAAA comment"}, []string{"node-a ssh-ed25519 AAAA linuxmice-fleet"}, "schema_version = 1\n", modules)
	fresh := t.TempDir()
	runSh(fresh, meshScript)
	if raw, _ := os.ReadFile(filepath.Join(fresh, ".config/linuxmice/modules.toml")); string(raw) != modules {
		t.Fatalf("fresh device modules.toml mismatch:\n%s", raw)
	}
	joined := t.TempDir()
	os.MkdirAll(filepath.Join(joined, ".config/linuxmice"), 0o700)
	os.WriteFile(filepath.Join(joined, ".config/linuxmice/fleet.toml"), []byte("schema_version = 1\n"), 0o600)
	runSh(joined, meshScript)
	if _, err := os.Stat(filepath.Join(joined, ".config/linuxmice/modules.toml")); err == nil {
		t.Fatal("device with existing fleet.toml should not get modules.toml")
	}
	own := t.TempDir()
	os.MkdirAll(filepath.Join(own, ".config/linuxmice"), 0o700)
	os.WriteFile(filepath.Join(own, ".config/linuxmice/modules.toml"), []byte("off = [\"vault\"]\n"), 0o644)
	runSh(own, meshScript)
	if raw, _ := os.ReadFile(filepath.Join(own, ".config/linuxmice/modules.toml")); string(raw) != "off = [\"vault\"]\n" {
		t.Fatalf("existing modules.toml modified:\n%s", raw)
	}
}

func TestFleetCommandDataClasses(t *testing.T) {
	for _, tc := range []struct {
		rest []string
		want string
	}{
		{[]string{"list"}, dataMachine},
		{[]string{"file"}, dataMachine},
		{[]string{"status"}, dataMachine},
		{[]string{"add", "a=u@a"}, dataSettings},
		{[]string{"join", "a", "--target", "u@a"}, dataSettings},
		{[]string{"exec", "a", "--", "true"}, dataShows},
		{[]string{"send", "./a", "~/a"}, dataMoves},
		{[]string{"fetch", "~/a", "./a"}, dataMoves},
	} {
		if got := commandData(cmdFleet, tc.rest); got != tc.want {
			t.Errorf("fleet %v: got %q, want %q", tc.rest, got, tc.want)
		}
	}
}

func TestFleetAddAudit(t *testing.T) {
	_, config, _, _ := setupFleetAccessSandbox(t)
	initial := []byte("schema_version = 1\n\n[[devices]]\nid = \"node-a\"\ntarget = \"admin@192.0.2.10\"\n")
	if err := os.WriteFile(config, initial, 0600); err != nil {
		t.Fatal(err)
	}
	old := fleetAccessRun
	t.Cleanup(func() { fleetAccessRun = old })
	calls := 0
	fleetAccessRun = func([]string, io.Reader, time.Duration) (string, string, int, error) {
		calls++
		return "Linux\n", "", 0, nil
	}
	spec := []string{"node-b=admin@192.0.2.11"}
	opts := cli.Options{Yes: true, JSON: true}
	audit := os.Getenv("LINUXMICE_AUDIT_LOG")
	t.Setenv("LINUXMICE_AUDIT_LOG", t.TempDir())
	if err := runFleetAdd(opts, spec, io.Discard); err == nil {
		t.Fatal("unwritable audit log accepted")
	}
	raw, err := os.ReadFile(config)
	if err != nil || !bytes.Equal(raw, initial) || calls != 0 {
		t.Errorf("unlogged add touched inventory or probed target: changed=%v probes=%d err=%v", !bytes.Equal(raw, initial), calls, err)
	}
	t.Setenv("LINUXMICE_AUDIT_LOG", audit)
	var out bytes.Buffer
	if err := runFleetAdd(opts, spec, &out); err != nil {
		t.Fatal(err)
	}
	var result fleetAddResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.AuditIDs) != 2 {
		t.Fatalf("expected started and completed audit IDs, got %v", result.AuditIDs)
	}
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for i, outcome := range []string{"planned", "success"} {
		var event changes.Event
		if err := dec.Decode(&event); err != nil {
			t.Fatal(err)
		}
		if event.ID != result.AuditIDs[i] || event.ID == "" || event.Outcome != outcome || event.Action != "fleet.add" || event.Target == nil || *event.Target != "node-b" || event.Details["phase"] != []string{"started", "completed"}[i] {
			t.Errorf("wrong audit event: %+v", event)
		}
	}
}

func TestFleetCopyPlanDirectoryLink(t *testing.T) {
	home, _, _, _ := setupFleetAccessSandbox(t)
	dir := filepath.Join(home, "docs")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "one.txt"), []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	plan, err := localCopyPlan("desktop", link, "laptop", "docs")
	if err != nil || plan.Count != 1 || plan.TotalBytes != 3 || plan.Files[0].Path != "one.txt" || plan.FromPath != link {
		t.Errorf("incomplete directory link plan: %+v, %v", plan, err)
	}
	if err := os.Symlink(filepath.Join(dir, "one.txt"), filepath.Join(dir, "copy.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := localCopyPlan("desktop", dir, "laptop", "docs"); err == nil {
		t.Fatal("plan silently omitted a nested link that recursive scp follows")
	}
}

func TestFleetAddNeedsApprovalPlan(t *testing.T) {
	_, config, _, _ := setupFleetAccessSandbox(t)
	initial := []byte("schema_version = 1\n\n[[devices]]\nid = \"node-a\"\ntarget = \"admin@192.0.2.10\"\n")
	if err := os.WriteFile(config, initial, 0600); err != nil {
		t.Fatal(err)
	}
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() { os.Stdin = old; stdin.Close() })
	var out bytes.Buffer
	err = runFleetAdd(cli.Options{JSON: true}, []string{"node-b=admin@192.0.2.11"}, &out)
	var answered cli.Answered
	if !errors.As(err, &answered) || cli.ExitCode(err) != 3 {
		t.Fatalf("expected plan with exit 3, got %v", err)
	}
	var plan fleetAddResult
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil || plan.Executed || plan.Change != "added" || plan.AuditIDs == nil || len(plan.AuditIDs) != 0 {
		t.Fatalf("expected unexecuted plan: %s (%v)", out.String(), err)
	}
	if raw, err := os.ReadFile(config); err != nil || !bytes.Equal(raw, initial) {
		t.Fatal("inventory changed without approval")
	}
}
