// lmice setup on lmice.exe: one setup file for this Windows PC, so a fresh
// Windows can be made this PC again, as the Linux lmice's setup does for a
// Linux device (setuplinux.go: linuxmice.setup.v1,
// system "windows" here). It lists the programs winget knows (its export,
// the runtimes that come with apps left out), the person's own setting
// files, and the checkouts the fleet file lists with where each is cloned
// from. `save` writes it to ~/.config/linuxmice/setup.toml, or, where
// lmice.toml is, into its [setup] alone (the one settings file, 2026-11-30:
// the old file is no longer written beside it), and puts a copy where it
// outlives the PC: the work OneDrive's own folder for lmice
// (%OneDriveCommercial%\lmice\DEVICE: setup.toml for a fresh PC's apply,
// lmice.toml when there is one, files\, the fleet folder as one git bundle,
// its uncommitted notes committed first, setupnotes.go),
// kept small and one current copy, OneDrive keeping the
// versions (a separate folder, kept light and lean, decided 2026-11-27).
// `apply` adds what is missing and never removes, upgrades or
// overwrites. Never a key, token or password: a file named so, or holding
// one, is left out. The one exception is the vault: since 2026-12-07 (the
// owner's decision; until then it stayed out of the copy, 2026-11-27) the
// copy carries every vault whose key is sealed with its passphrase, still
// encrypted (setupvault.go), and `restore-vault` puts it back on a new PC.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	setupSchema   = "linuxmice.setup.v1"
	setupSaveName = "setup.toml"
	// setupCopyFolder is lmice's own folder in the work OneDrive.
	setupCopyFolder = "lmice"
	// setupCopyLimit: a copy larger than this is refused (lean).
	setupCopyLimit = 20 << 20
)

// setupFiles are the person's own setting files save keeps, home-relative,
// when they exist: git's, the agents' instructions, the package tools'
// release-wait settings, WSL's.
var setupFiles = []string{
	".gitconfig",
	".config/git/ignore",
	".claude/CLAUDE.md",
	".codex/AGENTS.md",
	".npmrc",
	".bunfig.toml",
	".wslconfig",
	"AppData/Roaming/uv/uv.toml",
	"AppData/Local/pnpm/config/config.yaml",
	".config/linuxmice/tools.toml",
}

// setupSkipped are winget's ids of the runtimes that come with the apps that
// need them: not the person's choice, so not kept.
var setupSkipped = []string{"Microsoft.VCRedist.", "Microsoft.VCLibs.", "Microsoft.UI.Xaml.", "Microsoft.WindowsAppRuntime.", "Microsoft.DotNet.Native."}

// secretMarks in a path, or secretWords or a key (holdsSecret, redact.go)
// in a file's text, keep it out.
var (
	secretMarks = []string{"/.ssh/", "token", "secret", "password", "credential", ".env", ".netrc", "private", "/.age", "vault"}
	secretWords = []string{"_authToken", "_auth=", "_password", "token =", "token=", "password"}
)

// WindowsSetup is the setup file.
type WindowsSetup struct {
	Device   string            `json:"device"`
	Saved    string            `json:"saved"`
	System   string            `json:"system"`
	Packages []string          `json:"packages"`
	Files    []string          `json:"files"`
	Repos    map[string]string `json:"repos"`
}

// SetupGap is lmice setup's answer: what this PC lacks of its setup file.
type SetupGap struct {
	SchemaVersion string   `json:"schema_version"`
	Device        string   `json:"device"`
	Saved         string   `json:"saved"`
	Copy          string   `json:"copy"`
	CopyBytes     int64    `json:"copy_bytes"`
	Packages      []string `json:"missing_packages"`
	Files         []string `json:"missing_files"`
	Repos         []string `json:"missing_repos"`
	Detail        string   `json:"detail"`
}

// cmdSetup is `lmice setup` in the command table (main.go): its help and how it runs.
var cmdSetup = Command{
	Name:       "setup",
	About:      "This Windows PC as one setup file, so a fresh Windows becomes it again: its programs (winget's, the runtimes apps bring left out), its own setting files (never a key, token or password) and its checkouts with where each is cloned from; save writes it and a small copy in the work OneDrive's own lmice folder (the fleet folder with it as one git bundle, its uncommitted text notes committed first under the folder's own identity, each vault whose key is sealed with its passphrase, still encrypted, never another secret-shaped or .bak- file; OneDrive keeps the versions); the look says what this PC lacks of it; apply adds that, never removing or overwriting; install ID puts one more program on: winget downloads its installer, lmice checks it against the SHA-256 of winget's manifest and its Authenticode signature (an installer without a valid signature is refused; a zip, which Authenticode does not cover, has the manifest's hash alone, and the plan says so) and names the signer in the plan, then winget installs that same version (apply checks each program the same way; an installer for all users asks for an administrator in Windows' own prompt)",
	Details:    "On Linux: one setup file per device, ~/.config/linuxmice/setup.toml, with a copy on the release host so it outlives the device. `lmice setup` shows how a device differs from its setup file, or from another device's with --like. `lmice setup save` writes the file from what is on the device now (packages you installed yourself, flatpaks, your tools, the checkouts in ~/Documents/github, dotfiles); your edits to skip, files and rename are kept. `lmice setup apply` adds what is missing: packages (names translated between Debian/Mint and Arch/Omarchy; on Arch only from Arch's and Omarchy's repositories, and a Debian name none has is looked for by the main files save recorded for it in [package_files], in pacman's file lists (apply syncs them with sudo pacman -Fy, read-only metadata), each name lmice confirms itself listed with its repository and packager), flatpaks, tools (from their release when there is one), repositories, files copied from the --like device, and what [downloaded.NAME] names from its vendor's release (url), checked against the sha256 its vendor published and, where the vendor signs it, its signature; without a checkable release it is named, never installed unchecked. Apply never removes, upgrades or overwrites anything. `lmice setup confirm NAME[=OTHER]... --for arch|debian` writes the suggested names you trust into [rename.SYSTEM] of the setup file and its copy (an aur/NAME is refused, ADR 0143). `lmice setup windows DIR` writes a folder that sets up WSL on a Windows laptop.\n\nOn lmice.exe: copy says how old the copy is, which fleet notes it lacks and the vaults it holds with their entries and age; Attention warns at a copy 2 days old, at notes uncommitted with nothing committed for a day, and at a vault sealed here that is missing from the copy or older than the rest of it.\n\nThe vaults: save reads each vault's age headers and opens nothing; a vault whose key is plain on disk stays out and is named (lmice vault protect V seals it; the agents' vault stays plain by design), and so does one whose public half or an entry is X25519 rather than post-quantum, which a quantum computer could later open from the copy without the passphrase (lmice vault rekey V --pq makes it post-quantum; Attention names it); a key that is not sealed with a passphrase alone, an entry that is not an age file or a plain part holding a secret's shape refuses its vault, named, its earlier copy kept. Each vault is written whole beside its place and renamed in, so an interrupted save leaves the earlier copy. restore-vault --from COPYDIR puts the copy's vaults back on a new PC, never over a vault that is there, and says to open each once with lmice vault show V/NAME to prove the passphrase.",
	Example:    "lmice setup -d laptop2 --like server1; lmice setup apply -d laptop2 --like server1 -n; lmice setup confirm wireguard-tools --for arch -d server1 -n; lmice setup; lmice setup copy; lmice setup save -y; lmice setup apply -n; lmice setup install WireGuard.WireGuard -n; lmice setup restore-vault --from COPYDIR -n; lmice setup schedule on -y",
	Changes:    true,
	Data:       dataSettings,
	words:      true,
	options:    "Options: on Linux save, apply, confirm NAME[=OTHER]... --for SYSTEM, windows DIR; -d DEVICE, --like DEVICE; on lmice.exe save, copy, apply, install ID [--version V], schedule on|off; -o json, -y, -n\n",
	run:        runSetupWindows,
	ownMachine: true,
	Systems:    []string{"windows"},
}

func runSetupWindows(opts cli.Options, out io.Writer) error {
	// copy reads the fleet folder and, where there is one, the copy: on any
	// machine lmice's Go part runs on (Attention's setup source).
	if len(opts.Rest) == 1 && opts.Rest[0] == "copy" && !opts.Fleet && len(opts.Devices) == 0 {
		return setupCopy(opts, out)
	}
	if len(opts.Rest) >= 1 && opts.Rest[0] == "windows" {
		if opts.Fleet || len(opts.Devices) > 0 {
			return cli.UsageError("lmice setup windows writes a local kit folder; remove -d/--fleet")
		}
		return runSetupKit(opts, opts.Rest[1:], out)
	}
	if !platform.NativeWindows && setupLinuxHere() {
		// The Linux lmice's (setuplinux.go).
		return runSetupLinux(opts, out)
	}
	if !platform.NativeWindows {
		return cli.UsageError("lmice setup here is the Linux lmice's; lmice.exe keeps this Windows PC's")
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice setup on %s keeps this PC's own setup", platform.GoOnlyName()))
	}
	switch {
	case len(opts.Rest) == 0:
		return setupLook(opts, out)
	case opts.Rest[0] == "save" && len(opts.Rest) == 1:
		return setupSave(opts, out)
	case opts.Rest[0] == "apply" && len(opts.Rest) == 1:
		return setupApply(opts, out)
	case opts.Rest[0] == "install":
		return setupInstall(opts, opts.Rest[1:], out)
	case opts.Rest[0] == "restore-vault":
		return setupRestoreVault(opts, opts.Rest[1:], out)
	case opts.Rest[0] == "schedule":
		return switchTaskJob(opts, setupJob, opts.Rest[1:], out)
	}
	return cli.UsageError("lmice setup (what this PC lacks of its setup file); lmice setup copy (how old its copy is, the fleet folder's notes it lacks); lmice setup save -y; lmice setup apply -y; lmice setup install ID [--version V] -y; lmice setup restore-vault --from COPYDIR -y; lmice setup schedule on|off -y")
}

func setupPath(home string) string {
	return filepath.Join(home, ".config", "linuxmice", setupSaveName)
}

// setupCopyDir is the copy's folder in the work OneDrive, "" when this PC
// has none (no OneDriveCommercial).
func setupCopyDir(device string) string {
	od := os.Getenv("OneDriveCommercial")
	if od == "" || !fileops.IsDir(od) {
		return ""
	}
	return filepath.Join(od, setupCopyFolder, device)
}

// wingetPackages is what winget's export lists, the runtimes left out
// (a variable: tests answer).
var wingetPackages = func() ([]string, error) {
	f, err := os.CreateTemp("", "lmice-winget-*.json")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	f.Close()
	defer os.Remove(path)
	cmd := exec.Command("winget", "export", "-o", path, "--source", "winget", "--disable-interactivity")
	hideWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil && !fileThere(path) {
		return nil, fmt.Errorf("winget export: %v: %s", err, strings.TrimSpace(string(out)))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var export struct {
		Sources []struct {
			Packages []struct {
				PackageIdentifier string `json:"PackageIdentifier"`
			} `json:"Packages"`
		} `json:"Sources"`
	}
	if err := json.Unmarshal(raw, &export); err != nil {
		return nil, fmt.Errorf("winget export's file: %v", err)
	}
	var ids []string
	for _, s := range export.Sources {
		for _, p := range s.Packages {
			if p.PackageIdentifier != "" && !skippedPackage(p.PackageIdentifier) {
				ids = append(ids, p.PackageIdentifier)
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func skippedPackage(id string) bool {
	for _, s := range setupSkipped {
		if strings.HasPrefix(id, s) {
			return true
		}
	}
	return false
}

// keepFile: a setting file save may keep, by its name and its text.
func keepFile(home, rel string) bool {
	low := "/" + strings.ToLower(rel)
	for _, m := range secretMarks {
		if strings.Contains(low, m) {
			return false
		}
	}
	raw, err := os.ReadFile(filepath.Join(home, filepath.FromSlash(rel)))
	if err != nil || len(raw) > 1<<20 {
		return false
	}
	if holdsSecret(string(raw)) {
		return false
	}
	text := strings.ToLower(string(raw))
	for _, w := range secretWords {
		if strings.Contains(text, strings.ToLower(w)) {
			return false
		}
	}
	return true
}

// currentSetup is this PC as a setup file now.
func currentSetup(home, device string) (WindowsSetup, error) {
	s := WindowsSetup{Device: device, Saved: time.Now().Format("2006-01-02 15:04"), System: "windows", Files: []string{}, Repos: map[string]string{}}
	packages, err := wingetPackages()
	if err != nil {
		return s, err
	}
	s.Packages = packages
	for _, rel := range setupFiles {
		if keepFile(home, rel) {
			s.Files = append(s.Files, rel)
		}
	}
	checkouts, _ := checkoutsOf(device)
	for _, c := range checkouts {
		dir := filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(c, "~/")))
		if url, err := checkoutGit(dir, "remote", "get-url", "origin"); err == nil && url != "" && !urlHasLogin(url) {
			s.Repos[c] = url
		}
	}
	return s, nil
}

// urlHasLogin: a remote's address with a name or a password in it
// (https://user:token@host/...), which save never keeps; an SSH address
// (git@host:owner/name) names no secret.
func urlHasLogin(url string) bool {
	_, rest, ok := strings.Cut(url, "://")
	if !ok {
		return false
	}
	host, _, _ := strings.Cut(rest, "/")
	return strings.Contains(host, "@")
}

// setupText is the setup file, written as the Linux lmice's.
func setupText(s WindowsSetup) string {
	var b strings.Builder
	b.WriteString("# lmice setup: this PC as a setup file (lmice setup save -y writes it;\n# lmice setup apply -y adds what a PC lacks of it, never removing anything).\n")
	fmt.Fprintf(&b, "device = %s\nsaved = %s\nsystem = %s\n", toml.Quote(s.Device), toml.Quote(s.Saved), toml.Quote(s.System))
	list := func(key string, items []string) {
		fmt.Fprintf(&b, "%s = [\n", key)
		for _, it := range items {
			fmt.Fprintf(&b, "  %s,\n", toml.Quote(it))
		}
		b.WriteString("]\n")
	}
	list("packages", s.Packages)
	list("files", s.Files)
	b.WriteString("\n[repos]\n")
	keys := make([]string, 0, len(s.Repos))
	for k := range s.Repos {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s = %s\n", toml.Quote(k), toml.Quote(s.Repos[k]))
	}
	return b.String()
}

// parseSetupText reads a setup file setupText wrote.
func parseSetupText(text string) (WindowsSetup, error) {
	s := WindowsSetup{Repos: map[string]string{}}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	inRepos := false
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && !strings.Contains(line, "=") {
			inRepos = line == "[repos]"
			continue
		}
		if inRepos {
			k, rest, err := readString(line)
			if err != nil {
				return s, fmt.Errorf("[repos]: %v", err)
			}
			v, _, err := readString(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), "=")))
			if err != nil {
				return s, fmt.Errorf("[repos] %s: %v", k, err)
			}
			s.Repos[k] = v
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if strings.HasPrefix(value, "[") {
			for !strings.HasSuffix(value, "]") && i+1 < len(lines) {
				i++
				value += " " + strings.TrimSpace(lines[i])
			}
			value = strings.Replace(strings.Replace(value, ", ]", "]", 1), ",]", "]", 1)
			items, ok := stringArray(value)
			if !ok {
				return s, fmt.Errorf("%s is not a list of strings", key)
			}
			switch key {
			case "packages":
				s.Packages = items
			case "files":
				s.Files = items
			}
			continue
		}
		v, _, err := readString(value)
		if err != nil {
			return s, fmt.Errorf("%s: %v", key, err)
		}
		switch key {
		case "device":
			s.Device = v
		case "saved":
			s.Saved = v
		case "system":
			s.System = v
		}
	}
	return s, nil
}

func setupSave(opts cli.Options, out io.Writer) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	this := platform.DeviceName("")
	copyDir := setupCopyDir(this)
	oneFile := settingsAlso(home, "setup") != ""
	where := "a copy in the work OneDrive's folder " + copyDir + " (setup.toml, the files, the fleet folder as a git bundle, its uncommitted text notes committed first, each vault whose key is sealed with its passphrase, still encrypted, never another secret-shaped or .bak- file; one current copy, OneDrive keeps the versions)"
	if oneFile {
		where = "a copy in the work OneDrive's folder " + copyDir + " (setup.toml for a fresh PC's apply, lmice.toml, the files, the fleet folder as a git bundle, its uncommitted text notes committed first, each vault whose key is sealed with its passphrase, still encrypted, never another secret-shaped or .bak- file; one current copy, OneDrive keeps the versions)"
	}
	if copyDir == "" {
		where = "no copy elsewhere: this PC has no work OneDrive (OneDriveCommercial)"
	}
	target := "this PC's setup file " + setupPath(home)
	if oneFile {
		target = "this PC's setup into [setup] in " + config.Path(home)
	}
	question := fmt.Sprintf("Write %s (its winget programs, its setting files, its checkouts' remotes; never a key, token or password), and %s?", target, where)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("setup.save", question, err) }()
	s, err := currentSetup(home, this)
	if err != nil {
		return err
	}
	text := setupText(s)
	path := setupPath(home)
	// Where lmice.toml is, [setup] there is this PC's setup and the old
	// file is no longer written (it would only come back beside it).
	if settingsAlso(home, "setup") == "" {
		if old, err := os.ReadFile(path); err == nil && string(old) != text {
			if err := os.WriteFile(path+".bak-"+time.Now().Format("2006-01-02"), old, 0o600); err != nil {
				return fmt.Errorf("backup %s: %w", path, err)
			}
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := writeFileAtomic(path, []byte(text)); err != nil {
			return err
		}
	} else {
		path = config.Path(home)
	}
	// lmice.toml's [setup] too, when lmice.toml is there (settings.go).
	if err := config.PartWritten(home, "setup", []byte(text)); err != nil {
		return err
	}
	saved := path + settingsAlso(home, "setup")
	if oneFile {
		saved = "[setup] in " + path
	}
	fmt.Fprintf(out, "Saved %s: %d program(s), %d file(s), %d checkout(s).\n", saved, len(s.Packages), len(s.Files), len(s.Repos))
	if copyDir == "" {
		fmt.Fprintln(out, "No copy elsewhere: this PC has no work OneDrive.")
		return nil
	}
	// The bundle holds commits only: the fleet folder's notes are committed
	// first (setupnotes.go).
	if n, err := readFleetNotes(setupFleetFolder(home)); err == nil {
		if err := commitFleetNotes(n, time.Now()); err != nil {
			fmt.Fprintf(out, "The fleet folder's %d uncommitted note(s) were not committed, so the copy lacks them: %v.\n", len(n.Carried), err)
		} else if len(n.Carried) > 0 {
			fmt.Fprintf(out, "Committed %d note(s) in the fleet folder %s.\n", len(n.Carried), n.Folder)
		}
		if len(n.LeftOut) > 0 {
			fmt.Fprintf(out, "Left uncommitted there (named as a secret, holding one, a .bak- copy or not text): %s.\n", strings.Join(n.LeftOut, ", "))
		}
	}
	size, err := writeSetupCopy(home, copyDir, s, text)
	if err != nil {
		return fmt.Errorf("the copy in %s: %w", copyDir, err)
	}
	said, vaultSize, err := writeVaultCopy(copyDir, setupCopyLimit-size)
	// The copy's vaults changed: Attention's kept post-quantum answer, which
	// reads them, is read again.
	kexForget()
	for _, line := range said {
		fmt.Fprintf(out, "%s.\n", line)
	}
	if err != nil {
		return fmt.Errorf("the copy in %s: %w", copyDir, err)
	}
	fmt.Fprintf(out, "Copy in %s: %s.\n", copyDir, humanBytes(size+vaultSize))
	return nil
}

// writeSetupCopy puts the copy in dir: setup.toml, files\ (each kept file),
// fleet.bundle (the fleet folder's history, when it is a git repository).
// A file it wrote before and no longer keeps goes (the copy is one current
// set); a copy that would pass setupCopyLimit is refused.
func writeSetupCopy(home, dir string, s WindowsSetup, text string) (int64, error) {
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		return 0, err
	}
	var size int64
	put := func(rel string, raw []byte) error {
		size += int64(len(raw))
		if size > setupCopyLimit {
			return fmt.Errorf("it would pass %s; nothing more is copied", humanBytes(setupCopyLimit))
		}
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		return writeFileAtomic(p, raw)
	}
	if err := put(setupSaveName, []byte(text)); err != nil {
		return size, err
	}
	// The one settings file itself, where there is one: a fresh PC gets it
	// back from here.
	if raw, err := os.ReadFile(config.Path(home)); err == nil {
		if err := put("lmice.toml", raw); err != nil {
			return size, err
		}
	}
	kept := map[string]bool{}
	for _, rel := range s.Files {
		raw, err := os.ReadFile(filepath.Join(home, filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		if err := put("files/"+rel, raw); err != nil {
			return size, err
		}
		kept[filepath.Clean(filepath.Join(dir, "files", filepath.FromSlash(rel)))] = true
	}
	_ = filepath.WalkDir(filepath.Join(dir, "files"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !kept[filepath.Clean(p)] {
			_ = os.Remove(p)
		}
		return nil
	})
	fleet := setupFleetFolder(home)
	if fileops.IsDir(filepath.Join(fleet, ".git")) {
		bundle := filepath.Join(dir, "fleet.bundle.new")
		if _, err := checkoutGit(fleet, "bundle", "create", bundle, "--all"); err == nil {
			info, err := os.Stat(bundle)
			if err == nil && size+info.Size() <= setupCopyLimit {
				size += info.Size()
				if err := os.Rename(bundle, filepath.Join(dir, "fleet.bundle")); err != nil {
					_ = os.Remove(bundle)
					return size, err
				}
			} else {
				_ = os.Remove(bundle)
			}
		}
	}
	return size, nil
}

// setupLook says what this PC lacks of its setup file, and how old the copy
// is.
func setupLook(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	this := platform.DeviceName("")
	raw, err := config.PartText(home, "setup", setupPath(home))
	if errors.Is(err, os.ErrNotExist) {
		if copyDir := setupCopyDir(this); copyDir != "" {
			raw, err = os.ReadFile(filepath.Join(copyDir, setupSaveName))
		}
	}
	if err != nil {
		return fmt.Errorf("no setup file for %s yet: lmice setup save -y writes one", this)
	}
	saved, err := parseSetupText(string(raw))
	if err != nil {
		return fmt.Errorf("the setup file does not read: %v", err)
	}
	gap := SetupGap{SchemaVersion: setupSchema, Device: this, Saved: saved.Saved, Packages: []string{}, Files: []string{}, Repos: []string{}}
	if copyDir := setupCopyDir(this); copyDir != "" {
		gap.Copy = copyDir
		_ = filepath.WalkDir(copyDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if info, err := d.Info(); err == nil {
					gap.CopyBytes += info.Size()
				}
			}
			return nil
		})
	}
	installed, err := wingetPackages()
	if err != nil {
		return err
	}
	for _, p := range saved.Packages {
		if !slices.Contains(installed, p) {
			gap.Packages = append(gap.Packages, p)
		}
	}
	for _, f := range saved.Files {
		if !fileThere(filepath.Join(home, filepath.FromSlash(f))) {
			gap.Files = append(gap.Files, f)
		}
	}
	for path := range saved.Repos {
		if !fileops.IsDir(filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(path, "~/")), ".git")) {
			gap.Repos = append(gap.Repos, path)
		}
	}
	sort.Strings(gap.Repos)
	gap.Detail = fmt.Sprintf("saved %s; this PC lacks %d program(s), %d file(s), %d checkout(s) of it", saved.Saved, len(gap.Packages), len(gap.Files), len(gap.Repos))
	if opts.JSON {
		return cli.WriteJSON(out, gap)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", this, gap.Detail)
	if gap.Copy != "" {
		fmt.Fprintf(&b, "  copy: %s (%s)\n", gap.Copy, humanBytes(gap.CopyBytes))
	} else {
		b.WriteString("  copy: none (no work OneDrive here)\n")
	}
	for _, p := range gap.Packages {
		fmt.Fprintf(&b, "  program  %s\n", p)
	}
	for _, f := range gap.Files {
		fmt.Fprintf(&b, "  file     ~/%s\n", f)
	}
	for _, r := range gap.Repos {
		fmt.Fprintf(&b, "  checkout %s\n", r)
	}
	if len(gap.Packages)+len(gap.Files)+len(gap.Repos) > 0 {
		b.WriteString("  lmice setup apply -y adds them (it never removes or overwrites)\n")
	}
	_, err = io.WriteString(out, b.String())
	return err
}

// setupApply adds what this PC lacks: each checkout cloned, each file from
// the copy (only where none is), each program with winget.
func setupApply(opts cli.Options, out io.Writer) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	this := platform.DeviceName("")
	var gapOut strings.Builder
	if err := setupLook(cli.Options{JSON: true}, &gapOut); err != nil {
		return err
	}
	var gap SetupGap
	if err := json.Unmarshal([]byte(gapOut.String()), &gap); err != nil {
		return err
	}
	if len(gap.Packages)+len(gap.Files)+len(gap.Repos) == 0 {
		fmt.Fprintf(out, "%s lacks nothing of its setup file (saved %s).\n", this, gap.Saved)
		return nil
	}
	question := fmt.Sprintf("Add to %s what it lacks of its setup file: %d checkout(s) cloned, %d file(s) from the copy (none overwritten), %d program(s) installed with winget, each only when its installer matches winget's manifest and carries a valid Authenticode signature (its package agreements accepted; an installer for all users asks for an administrator)?", this, len(gap.Repos), len(gap.Files), len(gap.Packages))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("setup.apply", question, err) }()
	raw, _ := config.PartText(home, "setup", setupPath(home))
	saved, _ := parseSetupText(string(raw))
	var failed []string
	for _, r := range gap.Repos {
		dir := filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(r, "~/")))
		cmd := exec.Command("git", "clone", "--", saved.Repos[r], dir)
		if outText, err := cmd.CombinedOutput(); err != nil {
			failed = append(failed, fmt.Sprintf("%s (%s)", r, strings.TrimSpace(string(outText))))
		} else {
			fmt.Fprintf(out, "cloned %s\n", r)
		}
	}
	for _, f := range gap.Files {
		src := filepath.Join(gap.Copy, "files", filepath.FromSlash(f))
		dst := filepath.Join(home, filepath.FromSlash(f))
		if gap.Copy == "" || copyNew(src, dst) != nil {
			failed = append(failed, "~/"+f+" (not in the copy)")
		} else {
			fmt.Fprintf(out, "put back ~/%s\n", f)
		}
	}
	for _, p := range gap.Packages {
		c, err := wingetDownloadChecked(p, "")
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s (%v)", p, err))
			continue
		}
		if text, err := wingetRun("install", "--id", c.ID, "--exact", "--source", "winget", "--version", c.Version, "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"); err != nil {
			failed = append(failed, fmt.Sprintf("%s (%s)", p, wingetLastLine(text, err)))
		} else {
			fmt.Fprintf(out, "installed %s %s (%s)\n", p, c.Version, c.vouch())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("not added: %s", strings.Join(failed, "; "))
	}
	return nil
}

// setupJob saves the setup file and its copy every day.
var setupJob = taskJob{
	Name: `\LinuxMice\lmice setup save`, Args: "setup save --yes", Switch: "lmice setup schedule",
	About: "lmice setup save: writes this PC's setup file every day, and its small copy in the work OneDrive's lmice folder. lmice setup schedule off -y removes this task.",
	Daily: true, LogonDelay: "PT20M", Limit: "PT15M",
	Ask:    "Save this PC's setup file every day at 12:00 and 20 minutes after each sign-in, as this user (Task Scheduler, \\LinuxMice\\lmice setup save, no administrator, no window), with its copy in the work OneDrive's lmice folder?",
	Off:    "Remove the daily setup save's task? lmice setup save -y still saves by hand.",
	Action: "setup.schedule",
	Done:   "This PC's setup file and its copy are saved every day; lmice setup shows what a PC lacks of it.",
}
