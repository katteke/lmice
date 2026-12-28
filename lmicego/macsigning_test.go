package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeMac answers macSigningRun's steps like a Mac would and records them.
func fakeMac(t *testing.T, status string, answers map[string]string) *[]string {
	t.Helper()
	// A tweak it records goes to a fleet folder of the test's own.
	t.Setenv("LMICE_FLEET", t.TempDir())
	old, oldMachine := macSigningRun, signingMachine
	t.Cleanup(func() { macSigningRun, signingMachine = old, oldMachine })
	signingMachine = func(cli.Options) (string, Machine, error) { return "homeserver", Machine{ID: "mac"}, nil }
	steps := &[]string{}
	macSigningRun = func(m Machine, this, step string) (string, error) {
		*steps = append(*steps, step)
		if step == "status" {
			return status, nil
		}
		return answers[step], nil
	}
	return steps
}

func signingOpts(yes bool) cli.Options {
	return cli.Options{Yes: yes, Devices: []string{platform.DeviceName("")}}
}

func TestStatusReadsIdentityTrustAndEachTool(t *testing.T) {
	got := parseMacSigning("identity=ABC\ntrusted=yes\nscript=yes\ntool=lmice signed\ntool=gitdcy unsigned\n")
	if got.Identity != "ABC" || !got.Trusted || got.Tools["lmice"] != "signed" || strings.Join(got.unsigned(), ",") != "gitdcy" {
		t.Fatalf("%+v", got)
	}
	if none := parseMacSigning("identity=none\ntrusted=no\n"); none.Identity != "" || none.Trusted {
		t.Fatalf("%+v", none)
	}
}

func TestNothingChangesWithoutApproval(t *testing.T) {
	steps := fakeMac(t, "identity=none\ntrusted=no\ntool=lmice unsigned\n", nil)
	err := runSigning(signingOpts(false), nil, &strings.Builder{})
	if !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("err %v", err)
	}
	if strings.Join(*steps, ",") != "status" {
		t.Fatalf("ran %v", *steps)
	}
}

func TestASignedMacIsLeftAlone(t *testing.T) {
	steps := fakeMac(t, "identity=ABC\ntrusted=yes\ntool=lmice signed\n", nil)
	var out strings.Builder
	if err := runSigning(signingOpts(true), nil, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*steps, ",") != "status" || !strings.Contains(out.String(), "keeps their permissions") {
		t.Fatalf("ran %v: %s", *steps, out.String())
	}
}

func TestAnUnconfirmedDialogSignsNothing(t *testing.T) {
	steps := fakeMac(t, "identity=none\ntrusted=no\ntool=lmice unsigned\n", map[string]string{"make": "made=ABC\n", "trust": "trusted=no\nsaid=cancelled\n"})
	err := runSigning(signingOpts(true), nil, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("err %v", err)
	}
	if strings.Join(*steps, ",") != "status,make,trust" {
		t.Fatalf("ran %v", *steps)
	}
}

func TestNobodySignedInSaysSo(t *testing.T) {
	fakeMac(t, "identity=ABC\ntrusted=no\n", map[string]string{"make": "made=already\n", "trust": "trusted=nobody\n"})
	if err := runSigning(signingOpts(true), nil, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "nobody is signed in") {
		t.Fatalf("err %v", err)
	}
}

func TestATrustedIdentitySignsWhatIsNotSigned(t *testing.T) {
	steps := fakeMac(t, "identity=ABC\ntrusted=yes\ntool=lmice unsigned\n", map[string]string{"make": "made=already\n", "sign": "signed=lmice\n"})
	var out strings.Builder
	if err := runSigning(signingOpts(true), nil, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*steps, ",") != "status,make,sign" || !strings.Contains(out.String(), "signed: lmice") {
		t.Fatalf("ran %v: %s", *steps, out.String())
	}
}

func TestOnlyAMacIsSigned(t *testing.T) {
	fakeMac(t, "error=notmac\n", nil)
	var usage cli.UsageError
	if err := runSigning(signingOpts(true), nil, &strings.Builder{}); !errors.As(err, &usage) {
		t.Fatalf("err %v", err)
	}
}

// The scripts: the key is made on the Mac and never extractable, the trust
// is macOS's own dialog (security add-trusted-cert in the signed-in session),
// codesign signs a copy renamed over the original, and the install script
// calls the same sign script.
func TestTheScriptsUseMacOSsOwnMechanisms(t *testing.T) {
	make := macSigningStep("make")
	for _, want := range []string{"/usr/bin/openssl req -x509", "security import", " -x -T /usr/bin/codesign", "extendedKeyUsage=critical,codeSigning", "chmod 700 \"$s/sign.new\""} {
		if !strings.Contains(make, want) {
			t.Errorf("make lacks %q", want)
		}
	}
	if trust := macSigningStep("trust"); !strings.Contains(trust, "add-trusted-cert</string><string>-r</string><string>trustRoot</string><string>-p</string><string>codeSign") || !strings.Contains(trust, `launchctl bootstrap "gui/$u"`) {
		t.Error("trust is not macOS's own dialog in the signed-in session")
	}
	if !strings.Contains(macSignScript, `cp -p "$f" "$f.lmice-sign" && codesign --force`) || !strings.Contains(macSignScript, `-i "com.linuxmice.$n"`) {
		t.Error("the sign script does not sign a copy with a stable identifier")
	}
	if strings.Contains(make, "echo \"$P\"") || strings.Contains(make, "cat \"$s/password\"\n") {
		t.Error("the keychain password is printed")
	}
	for _, step := range []string{"status", "sign"} {
		script := macSigningStep(step)
		if !strings.Contains(script, `codesign -dvv "$t"`) {
			t.Errorf("%s lacks codesign -dvv (single -v omits Authority=)", step)
		}
		if strings.Contains(script, `codesign -dv `) {
			t.Errorf("%s uses codesign -dv instead of -dvv", step)
		}
	}
}

func TestTheMacRunsSigningItself(t *testing.T) {
	goOnlyAs(t, "mac")
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"tools", "signing"}, false},
		{[]string{"tools", "signing", "-d", platform.DeviceName("")}, false},
		{[]string{"tools", "signing", "-d", "srv1"}, true},
		{[]string{"tools", "install", "lmice"}, true},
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

func TestTheMacsOwnLmiceTakesSigning(t *testing.T) {
	goOnlyAs(t, "mac")
	_, opts, _ := cli.Parse([]string{"tools", "signing", "-n"})
	if err := onGoOnly("tools", opts); err != nil {
		t.Fatal(err)
	}
	_, opts, _ = cli.Parse([]string{"tools", "roll", "lmice"})
	if err := onGoOnly("tools", opts); err == nil {
		t.Fatal("tools roll ran on the Mac's own lmice")
	}
}

// trusted() reads macOS's own answer: an identity macOS lists with
// CSSMERR_TP_NOT_TRUSTED is not trusted (counted as trusted, the trust
// dialog never shows and every release stays ad hoc).
func TestTrustedReadsMacOSsNotTrustedMark(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{filepath.Join(home, ".config/linuxmice/macos-signing"), filepath.Join(home, "Library/Keychains"), bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(home, ".config/linuxmice/macos-signing/identity"), []byte("ABC123\n"), 0o600)
	os.WriteFile(filepath.Join(home, "Library/Keychains/lmice-signing.keychain-db"), nil, 0o600)
	os.WriteFile(filepath.Join(bin, "uname"), []byte("#!/bin/sh\necho Darwin\n"), 0o755)
	for listing, want := range map[string]string{
		`  1) ABC123 "lmice code signing (macbox)" (CSSMERR_TP_NOT_TRUSTED)` + "\n     1 valid identities found\n": "untrusted",
		`  1) ABC123 "lmice code signing (macbox)"` + "\n     1 valid identities found\n":                          "trusted",
		"     0 valid identities found\n": "untrusted",
	} {
		os.WriteFile(filepath.Join(bin, "security"), []byte("#!/bin/sh\ncat <<'X'\n"+listing+"X\n"), 0o755)
		cmd := exec.Command("sh", "-c", macSigningCommon+"if trusted; then echo trusted; else echo untrusted; fi")
		cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+bin+":/usr/bin:/bin")
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("%q: %q %v, want %s", listing, out, err, want)
		}
	}
}

// The sign script puts lmice's keychain on the search list once, after the
// keychains there, each kept as it was (a path with spaces too), so codesign
// finds the identity ("no identity found" with --keychain alone).
func TestTheSignScriptAddsItsKeychainToTheSearchListOnce(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	bin := filepath.Join(dir, "bin")
	s := filepath.Join(home, ".config/linuxmice/macos-signing")
	for _, d := range []string{s, filepath.Join(home, "Library/Keychains"), bin} {
		os.MkdirAll(d, 0o700)
	}
	kc := filepath.Join(home, "Library/Keychains/lmice-signing.keychain-db")
	login := filepath.Join(home, "Library/Keychains/login.keychain-db")
	other := filepath.Join(home, "Library/Keychains/my work.keychain-db")
	list := filepath.Join(dir, "list")
	os.WriteFile(list, []byte(login+"\n"+other+"\n"), 0o600)
	os.WriteFile(filepath.Join(s, "identity"), []byte("ABC123\n"), 0o600)
	os.WriteFile(filepath.Join(s, "password"), []byte("x\n"), 0o600)
	os.WriteFile(filepath.Join(s, "sign"), []byte(macSignScript), 0o700)
	security := `#!/bin/sh
case "$1 $2 $3" in
  "list-keychains -d user") if [ "$4" = -s ]; then shift 4; : > "LIST"; for k; do printf '%s\n' "$k" >> "LIST"; done; else while IFS= read -r k; do printf '    "%s"\n' "$k"; done < "LIST"; fi ;;
  find-identity*) echo '  1) ABC123 "lmice code signing (macbox)"' ;;
esac
exit 0
`
	os.WriteFile(filepath.Join(bin, "security"), []byte(strings.ReplaceAll(security, "LIST", list)), 0o755)
	// codesign signs only when lmice's keychain is on the list, as macOS does.
	os.WriteFile(filepath.Join(bin, "codesign"), []byte("#!/bin/sh\ngrep -qxF '"+kc+"' '"+list+"' || { echo 'ABC123: no identity found' >&2; exit 1; }\nexit 0\n"), 0o755)
	prog := filepath.Join(dir, "tool")
	os.WriteFile(prog, []byte{0xcf, 0xfa, 0xed, 0xfe, 1, 2, 3}, 0o755)
	run := func() string {
		cmd := exec.Command("sh", filepath.Join(s, "sign"), prog)
		cmd.Env = append(os.Environ(), "HOME="+home, "PATH="+bin+":/usr/bin:/bin")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	if out := run(); !strings.Contains(out, "signed=tool") {
		t.Fatalf("first run: %s", out)
	}
	want := login + "\n" + other + "\n" + kc + "\n"
	if got, _ := os.ReadFile(list); string(got) != want {
		t.Fatalf("the list: %q, want %q", got, want)
	}
	if out := run(); !strings.Contains(out, "signed=tool") {
		t.Fatalf("second run: %s", out)
	}
	if got, _ := os.ReadFile(list); string(got) != want {
		t.Fatalf("a second run changed the list: %q", got)
	}
}
