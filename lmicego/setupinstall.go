package main

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A program lmice installs on a Windows PC goes through winget, Windows'
// own package manager, and two checks of lmice's own before winget runs
// its installer: the installer winget downloads matches the SHA-256 of
// winget's manifest, and it carries a valid Authenticode signature, whose
// signer the plan names. winget then installs that same version, from the
// same manifest, so the same bytes. An installer without a valid
// signature (an unsigned or tampered one) is refused; a zip, which
// Authenticode does not cover, has the manifest's hash as its only check,
// and the plan says so.

// wingetID is a winget package id: Publisher.Name, letters, digits and
// . _ + -.
var wingetID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\.[A-Za-z0-9._+-]+$`)

// wingetVersion is a version winget takes with --version.
var wingetVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// wingetRun runs winget with args and gives its output (a variable: tests
// answer).
var wingetRun = func(args ...string) (string, error) {
	cmd := exec.Command("winget", args...)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// authenticodeOf reads a file's Authenticode signature with Windows' own
// Get-AuthenticodeSignature: its status (Valid, NotSigned, HashMismatch,
// ...) and its signer's subject (a variable: tests answer).
var authenticodeOf = func(path string) (status, signer string, err error) {
	argv, stdin := windowsCommand("$s = Get-AuthenticodeSignature -LiteralPath $env:LMICE_SIGNED_FILE\n'status=' + $s.Status\nif ($s.SignerCertificate) { 'signer=' + $s.SignerCertificate.Subject }\n")
	argv[0] = localPowerShell()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "LMICE_SIGNED_FILE="+path)
	hideWindow(cmd)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("Get-AuthenticodeSignature: %v", err)
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if v, ok := strings.CutPrefix(line, "status="); ok {
			status = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "signer="); ok {
			signer = strings.TrimSpace(v)
		}
	}
	if status == "" {
		return "", "", errors.New("Get-AuthenticodeSignature said nothing")
	}
	return status, signer, nil
}

// wingetChecked is a package's installer as lmice checked it.
type wingetChecked struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
	Installer string `json:"installer"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
	Signer    string `json:"signer"`
}

// signerName is the signer's organization (O=) from a certificate
// subject, else its common name (CN=).
func signerName(subject string) string {
	cn := ""
	for _, part := range strings.Split(subject, ", ") {
		if v, ok := strings.CutPrefix(part, "O="); ok {
			return v
		}
		if v, ok := strings.CutPrefix(part, "CN="); ok && cn == "" {
			cn = v
		}
	}
	return cn
}

// wingetDownloadChecked downloads a package's installer with winget into
// a folder of its own, checks its SHA-256 against winget's manifest and
// its Authenticode signature, and removes the folder again.
func wingetDownloadChecked(id, version string) (c wingetChecked, err error) {
	dir, err := os.MkdirTemp("", "lmice-winget-")
	if err != nil {
		return c, err
	}
	defer os.RemoveAll(dir)
	args := []string{"download", "--id", id, "--exact", "--source", "winget", "--download-directory", dir, "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"}
	if version != "" {
		args = append(args, "--version", version)
	}
	out, err := wingetRun(args...)
	if err != nil {
		return c, fmt.Errorf("winget download %s: %s", id, wingetLastLine(out, err))
	}
	entries, _ := os.ReadDir(dir)
	var installer, manifest string
	for _, e := range entries {
		switch {
		case e.IsDir():
		case strings.EqualFold(filepath.Ext(e.Name()), ".yaml"):
			manifest = filepath.Join(dir, e.Name())
		case installer == "":
			installer = filepath.Join(dir, e.Name())
		default:
			return c, fmt.Errorf("winget download %s left more than one installer: %s", id, e.Name())
		}
	}
	if installer == "" || manifest == "" {
		return c, fmt.Errorf("winget download %s left no installer and manifest in %s", id, dir)
	}
	c = wingetChecked{ID: id, Installer: filepath.Base(installer)}
	want := ""
	f, err := os.Open(manifest)
	if err != nil {
		return c, err
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `'"`)
		switch key {
		case "PackageVersion":
			c.Version = value
		case "Publisher":
			c.Publisher = value
		case "InstallerSha256":
			if want == "" {
				want = strings.ToLower(value)
			}
		}
	}
	f.Close()
	h := sha256.New()
	g, err := os.Open(installer)
	if err != nil {
		return c, err
	}
	c.Bytes, err = io.Copy(h, g)
	g.Close()
	if err != nil {
		return c, err
	}
	c.SHA256 = hex.EncodeToString(h.Sum(nil))
	if want == "" || c.SHA256 != want {
		return c, fmt.Errorf("%s's installer %s has SHA-256 %s, and winget's manifest says %q: not installed", id, c.Installer, c.SHA256, want)
	}
	if version != "" && c.Version != version {
		return c, fmt.Errorf("winget downloaded %s %s, not %s: not installed", id, c.Version, version)
	}
	if strings.EqualFold(filepath.Ext(installer), ".zip") {
		// Authenticode covers no zip: winget's manifest hash is its check,
		// and the plan says so.
		c.Signature = "none (a zip)"
		return c, nil
	}
	if c.Signature, c.Signer, err = authenticodeOf(installer); err != nil {
		return c, err
	}
	if c.Signature != "Valid" || c.Signer == "" {
		return c, fmt.Errorf("%s %s's installer %s has no valid Authenticode signature (%s%s), so lmice does not install it; winget install --id %s --exact installs it without that check, by your own hand", id, c.Version, c.Installer, c.Signature, map[bool]string{true: ", signed by " + c.Signer, false: ""}[c.Signer != ""], id)
	}
	return c, nil
}

// wingetLastLine is a command's last line of output, or its error.
func wingetLastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r", "\n")), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" && strings.Trim(l, `-\|/ `) != "" {
			return l
		}
	}
	return err.Error()
}

// setupInstall is lmice setup install ID [--version V]: one program,
// checked, then installed by winget (an installer for all users asks for
// an administrator, Windows' own prompt). The next setup save lists it.
func setupInstall(opts cli.Options, args []string, out io.Writer) (err error) {
	id, version := "", ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--version" && i+1 < len(args):
			i++
			version = args[i]
		case id == "" && !strings.HasPrefix(args[i], "-"):
			id = args[i]
		default:
			return cli.UsageError("lmice setup install ID [--version V] -n|-y (ID as winget names it, such as WireGuard.WireGuard)")
		}
	}
	if !wingetID.MatchString(id) {
		return cli.UsageError("lmice setup install takes a winget id, such as WireGuard.WireGuard (winget search NAME finds it)")
	}
	if version != "" && !wingetVersion.MatchString(version) {
		return cli.UsageError("--version is a version as winget lists it, such as 1.1.1")
	}
	this := platform.DeviceName("")
	if version == "" {
		installed, err := wingetPackages()
		if err != nil {
			return err
		}
		for _, p := range installed {
			if strings.EqualFold(p, id) {
				if opts.JSON {
					return cli.WriteJSON(out, struct {
						ID        string `json:"id"`
						Installed bool   `json:"installed"`
						Already   bool   `json:"already"`
					}{id, true, true})
				}
				_, err := fmt.Fprintf(out, "%s is installed on %s already; winget upgrade --id %s --exact updates it, or lmice setup install %s --version V\n", id, this, id, id)
				return err
			}
		}
	}
	c, err := wingetDownloadChecked(id, version)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Install %s %s on %s with winget, its installer %s (%s, publisher %s per winget's manifest) matching the manifest's SHA-256 %s, %s? winget installs this version; an installer for all users asks for an administrator in Windows' own prompt.", c.ID, c.Version, this, c.Installer, humanBytes(c.Bytes), cmp.Or(c.Publisher, "not named"), c.SHA256, c.vouch())
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("setup.install", question, err) }()
	start := time.Now()
	text, err := wingetRun("install", "--id", c.ID, "--exact", "--source", "winget", "--version", c.Version, "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity")
	if err != nil {
		return fmt.Errorf("winget install %s %s: %s", c.ID, c.Version, wingetLastLine(text, err))
	}
	if opts.JSON {
		return cli.WriteJSON(out, struct {
			wingetChecked
			Installed bool `json:"installed"`
		}{c, true})
	}
	_, err = fmt.Fprintf(out, "installed %s %s on %s in %s (%s); lmice setup save -y adds it to this PC's setup file\n", c.ID, c.Version, this, time.Since(start).Round(time.Second), c.vouch())
	return err
}

// vouch says what vouches for the installer, beside winget's manifest hash.
func (c wingetChecked) vouch() string {
	if c.Signer == "" {
		return "a zip, which Authenticode does not cover, so winget's manifest hash is its only check"
	}
	return "signed by " + signerName(c.Signer) + " (Authenticode valid)"
}
