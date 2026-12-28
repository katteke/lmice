package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeWinget answers winget download with an installer of the given bytes
// and a manifest naming manifestSHA (the installer's own SHA-256 when
// empty), and records every winget run.
func fakeWinget(t *testing.T, installer []byte, manifestSHA, version string, ran *[][]string) {
	fakeWingetAs(t, ".msi", installer, manifestSHA, version, ran)
}

func fakeWingetAs(t *testing.T, ext string, installer []byte, manifestSHA, version string, ran *[][]string) {
	t.Helper()
	was := wingetRun
	t.Cleanup(func() { wingetRun = was })
	if manifestSHA == "" {
		sum := sha256.Sum256(installer)
		manifestSHA = strings.ToUpper(hex.EncodeToString(sum[:]))
	}
	wingetRun = func(args ...string) (string, error) {
		*ran = append(*ran, args)
		if args[0] == "download" {
			dir := ""
			for i, a := range args {
				if a == "--download-directory" {
					dir = args[i+1]
				}
			}
			manifest := "PackageIdentifier: Example.Tool\nPackageVersion: " + version + "\nPublisher: Example Ltd\nInstallers:\n- Architecture: x64\n  InstallerSha256: " + manifestSHA + "\n"
			if err := os.WriteFile(filepath.Join(dir, "Example Tool_"+version+"_Machine_X64_msi_en-US.yaml"), []byte(manifest), 0o600); err != nil {
				return "", err
			}
			return "Installer downloaded\n", os.WriteFile(filepath.Join(dir, "Example Tool_"+version+"_X64_en-US"+ext), installer, 0o600)
		}
		return "Successfully installed\n", nil
	}
}

func fakeSignature(t *testing.T, status, signer string) {
	t.Helper()
	was := authenticodeOf
	t.Cleanup(func() { authenticodeOf = was })
	authenticodeOf = func(path string) (string, string, error) {
		if _, err := os.Stat(path); err != nil {
			return "", "", err
		}
		return status, signer, nil
	}
}

func fakeInstalled(t *testing.T, ids ...string) {
	t.Helper()
	was := wingetPackages
	t.Cleanup(func() { wingetPackages = was })
	wingetPackages = func() ([]string, error) { return ids, nil }
}

func installs(ran [][]string) int {
	n := 0
	for _, r := range ran {
		if r[0] == "install" {
			n++
		}
	}
	return n
}

func TestSetupInstallChecksThenInstallsThatVersion(t *testing.T) {
	var ran [][]string
	fakeWinget(t, []byte("an installer"), "", "1.2.3", &ran)
	fakeSignature(t, "Valid", "CN=Example Ltd, O=Example Ltd, L=Town, C=NL")
	fakeInstalled(t, "Git.Git")
	var out bytes.Buffer
	if err := setupInstall(cli.Options{Yes: true}, []string{"Example.Tool"}, &out); err != nil {
		t.Fatal(err)
	}
	if installs(ran) != 1 {
		t.Fatalf("winget runs: %v", ran)
	}
	last := strings.Join(ran[len(ran)-1], " ")
	for _, want := range []string{"install --id Example.Tool --exact --source winget --version 1.2.3", "--disable-interactivity"} {
		if !strings.Contains(last, want) {
			t.Errorf("install run %q lacks %q", last, want)
		}
	}
	if !strings.Contains(out.String(), "installed Example.Tool 1.2.3") || !strings.Contains(out.String(), "signed by Example Ltd") {
		t.Errorf("output: %s", out.String())
	}
}

func TestSetupInstallRefusesWhatFailsACheck(t *testing.T) {
	for _, tc := range []struct {
		name, sha, status, signer, want string
	}{
		{"hash", strings.Repeat("ab", 32), "Valid", "CN=Example Ltd", "winget's manifest says"},
		{"unsigned", "", "NotSigned", "", "no valid Authenticode signature (NotSigned)"},
		{"tampered", "", "HashMismatch", "CN=Example Ltd", "no valid Authenticode signature (HashMismatch, signed by CN=Example Ltd)"},
		{"no signer", "", "Valid", "", "no valid Authenticode signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ran [][]string
			fakeWinget(t, []byte("an installer"), tc.sha, "1.2.3", &ran)
			fakeSignature(t, tc.status, tc.signer)
			fakeInstalled(t)
			var out bytes.Buffer
			err := setupInstall(cli.Options{Yes: true}, []string{"Example.Tool"}, &out)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err %v, want %q", err, tc.want)
			}
			if installs(ran) != 0 {
				t.Errorf("installed after a failed check: %v", ran)
			}
		})
	}
}

func TestSetupInstallAsksAndKnowsWhatIsThere(t *testing.T) {
	var ran [][]string
	fakeWinget(t, []byte("an installer"), "", "1.2.3", &ran)
	fakeSignature(t, "Valid", "CN=Example Ltd")
	fakeInstalled(t, "example.tool")
	var out bytes.Buffer
	if err := setupInstall(cli.Options{Yes: true}, []string{"Example.Tool"}, &out); err != nil || !strings.Contains(out.String(), "installed on") || len(ran) != 0 {
		t.Errorf("an installed program: %v %q %v", err, out.String(), ran)
	}
	fakeInstalled(t)
	if err := setupInstall(cli.Options{DryRun: true}, []string{"Example.Tool"}, &out); !errors.Is(err, cli.ErrPlanned) || installs(ran) != 0 {
		t.Errorf("-n: %v, runs %v", err, ran)
	}
	if err := setupInstall(cli.Options{}, []string{"Example.Tool"}, &out); !errors.Is(err, cli.ErrNeedsApproval) || installs(ran) != 0 {
		t.Errorf("no -y: %v, runs %v", err, ran)
	}
	ran = nil
	if err := setupInstall(cli.Options{Yes: true}, []string{"Example.Tool", "--version", "1.2.4"}, &out); err == nil || !strings.Contains(err.Error(), "not 1.2.4") || installs(ran) != 0 {
		t.Errorf("another version than asked: %v %v", err, ran)
	}
}

func TestSetupInstallTakesAWingetIDOnly(t *testing.T) {
	for _, args := range [][]string{nil, {"notepad"}, {"Example.Tool;calc"}, {"-x.y"}, {"Example.Tool", "Other.Tool"}, {"Example.Tool", "--version", "1 2"}, {"Example.Tool", "--version"}} {
		var out bytes.Buffer
		var u cli.UsageError
		if err := setupInstall(cli.Options{Yes: true}, args, &out); !errors.As(err, &u) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func TestSignerName(t *testing.T) {
	for in, want := range map[string]string{
		"CN=WireGuard LLC, O=WireGuard LLC, L=Boulder, S=Colorado, C=US": "WireGuard LLC",
		"CN=Some Person":      "Some Person",
		"E=x@example.invalid": "",
	} {
		if got := signerName(in); got != want {
			t.Errorf("signerName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSetupInstallTakesAZipOnItsManifestHash(t *testing.T) {
	var ran [][]string
	fakeWingetAs(t, ".zip", []byte("PK a zip"), "", "2.0", &ran)
	fakeSignature(t, "NotSigned", "")
	fakeInstalled(t)
	var out bytes.Buffer
	if err := setupInstall(cli.Options{Yes: true}, []string{"Example.Tool"}, &out); err != nil || installs(ran) != 1 || !strings.Contains(out.String(), "a zip, which Authenticode does not cover") {
		t.Errorf("a zip: %v, runs %v, %q", err, ran, out.String())
	}
	ran = nil
	fakeWingetAs(t, ".zip", []byte("PK a zip"), strings.Repeat("cd", 32), "2.0", &ran)
	if err := setupInstall(cli.Options{Yes: true}, []string{"Example.Tool"}, &out); err == nil || installs(ran) != 0 {
		t.Errorf("a zip unlike its manifest: %v, runs %v", err, ran)
	}
}
