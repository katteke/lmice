package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The health probe says when the account it runs as may sign in without a
// password, in full and in Constrained Language Mode, with Windows' own
// readers replaced: nothing for an account Get-LocalUser does not list.
func TestTheHealthProbeReadsAPasswordlessAccount(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	for _, c := range []struct {
		required, sid, mode, want string
	}{
		{"$false", "S-1-5-21-1-2-3-1001", "FullLanguage", "sign_in=nopassword|Pat"},
		{"$false", "S-1-5-21-1-2-3-1001", "ConstrainedLanguage", "sign_in=nopassword|Pat"},
		{"$true", "S-1-5-21-1-2-3-1001", "FullLanguage", ""},
		{"$false", "S-1-12-1-99", "FullLanguage", ""},
	} {
		prelude := "function whoami.exe { '\"pc1\\pat\",\"" + c.sid + "\"' }\n" +
			"function Get-LocalUser { param($SID, $ErrorAction) if (\"$SID\" -like 'S-1-5-21-*') { [pscustomobject]@{ Name = 'Pat'; PasswordRequired = " + c.required + " } } }\n" +
			"function Start-Sleep { }\n" +
			"$ExecutionContext.SessionState.LanguageMode = '" + c.mode + "'\n"
		file := filepath.Join(t.TempDir(), "probe.ps1")
		_ = os.WriteFile(file, []byte(prelude+healthWindowsProbe), 0o600)
		out, _ := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
			return cmd
		})
		got := ""
		for _, l := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(l, "sign_in=") {
				got = strings.TrimSpace(l)
			}
		}
		if got != c.want {
			t.Errorf("%+v: %q\n%s", c, got, out)
		}
		if r := parseHealth(string(out)); r.NoPasswordAccount != strings.TrimPrefix(c.want, "sign_in=nopassword|") {
			t.Errorf("%+v: parsed %q", c, r.NoPasswordAccount)
		}
	}
}

// A controller PC is warned about both, with the fix; another PC only as
// before (the disk on a laptop).
func TestAControllerPCIsWarnedWithoutAPasswordOrEncryption(t *testing.T) {
	base := "os=Windows\nmemory=8000000|4000000\ndisk=C:|100000000|50000000\nencryption=off|C: not encrypted\nsign_in=nopassword|Pat\n"
	r := parseHealth(base)
	r.Controller = true
	evaluateHealth(&r)
	codes := map[string]string{}
	for _, f := range r.Findings {
		codes[f.Code] = f.Detail
	}
	if !strings.Contains(codes["controller-no-password"], "Settings, Accounts, Sign-in options, Password") || !strings.Contains(codes["controller-no-password"], "Pat") {
		t.Fatalf("no password: %v", codes)
	}
	if !strings.Contains(codes["controller-unencrypted"], "BitLocker") {
		t.Fatalf("unencrypted: %v", codes)
	}
	plain := parseHealth(base)
	evaluateHealth(&plain)
	for _, f := range plain.Findings {
		if strings.HasPrefix(f.Code, "controller-") {
			t.Fatalf("not a controller, warned: %v", f)
		}
	}
	on := parseHealth("os=Windows\nencryption=on|C: BitLocker\n")
	on.Controller = true
	if len(controllerRisks(on)) != 0 {
		t.Fatal("a PC with a password and BitLocker warned")
	}
}

// fleet reach --controller reads the PC first (a fake ssh answers its health
// probe) and warns in its plan; without -y it changes nothing (exit 3): a
// warning, never a refusal.
func TestFleetReachControllerWarnsFirst(t *testing.T) {
	newControllerBox(t, "")
	ssh := standIn(t, t.TempDir(), "ssh", standInSpec{Answers: []standInAnswer{
		{When: "Pat@pc1", Stdout: "os=Windows\nencryption=off|C: not encrypted\nsign_in=nopassword|Pat\n"},
		{Stderr: "not this one\n", Exit: 255},
	}})
	t.Setenv("LINUXMICE_SSH_BIN", ssh)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N lmice-reach@pc1"
	var err error
	said := stderrOf(t, func() {
		err = fleetReach(cli.Options{}, []string{"pc1", "--key", key, "--from", "100.64.0.30", "--controller"}, &strings.Builder{})
	})
	if cli.ExitCode(err) != 3 {
		t.Fatalf("without -y: %v (exit %d)", err, cli.ExitCode(err))
	}
	if !strings.Contains(said, "Warning, pc1: the Windows account Pat may sign in without a password") || !strings.Contains(said, "Settings, Accounts, Sign-in options, Password") || !strings.Contains(said, "Warning, pc1: the system drive is not encrypted") || !strings.Contains(said, "Make pc1 a second controller") {
		t.Fatalf("plan:\n%s", said)
	}
}

// A controller risk the owner chose (a tweak of the device by the choice's
// name, with a reason) is information, its risk still said; another
// device's choice, or one without a reason, leaves the warning.
func TestAChosenControllerRiskIsInformation(t *testing.T) {
	saved := ownerChoice
	t.Cleanup(func() { ownerChoice = saved })
	ownerChoice = func(device, name string) string {
		if device == "pc1" && name == "no-sign-in-password" {
			return "the owner likes it that way"
		}
		return ""
	}
	r := parseHealth("os=Windows\nencryption=off|C: not encrypted\nsign_in=nopassword|someone\n")
	r.Device, r.Controller = "pc1", true
	got := map[string]Finding{}
	for _, f := range controllerRisks(r) {
		got[f.Code] = f
	}
	pw := got["controller-no-password"]
	if pw.Severity != "info" || !strings.Contains(pw.Detail, "the owner's choice (tweak no-sign-in-password: the owner likes it that way)") || !strings.Contains(pw.Detail, "anyone at the keyboard") {
		t.Fatalf("a chosen risk: %+v", pw)
	}
	if got["controller-unencrypted"].Severity != "warn" {
		t.Fatalf("an unchosen risk: %+v", got["controller-unencrypted"])
	}
	r.Device = "pc2"
	for _, f := range controllerRisks(r) {
		if f.Severity != "warn" {
			t.Fatalf("another device's choice: %+v", f)
		}
	}
}
