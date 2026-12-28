package main

// lmice setup on Linux: one setup file per device, everything that makes it
// its owner's, so a fresh install (Mint, Arch, Omarchy) can be rebuilt from
// it. As the Rust lmice's setup.rs did it, moved here whole (its text, JSON
// and exit codes; goldens in testdata/setup).
//
// `lmice setup save` writes ~/.config/linuxmice/setup.toml on the device,
// plus a copy on the release host so it outlives the device. `lmice setup`
// compares a device with a setup file (its own, or another device's with
// --like) and `lmice setup apply` closes the gap (setuplinuxapply.go).
// Apply only adds: it installs packages, flatpaks and tools, clones missing
// repositories and copies missing files. It never removes, upgrades or
// overwrites anything. Package names are translated between Debian and
// Arch, so a setup saved on Mint rebuilds on Omarchy. `lmice setup
// confirm` keeps the suggested names the owner trusts in [rename.SYSTEM].
//
// lmice.exe's own setup (a Windows PC's winget programs) is
// setupwindows.go; `lmice setup windows DIR` (a kit folder for a Windows
// laptop) stays the Rust part's windows_kit.rs, which shares fleet join's
// install set.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/lmiceroot"
)

const (
	setupSaveSchema    = "linuxmice.setup.save.v1"
	setupConfirmSchema = "linuxmice.setup.confirm.v1"
	setupFilePath      = "~/.config/linuxmice/setup.toml"
	setupHubDir        = "~/.local/share/linuxmice/setups"
	setupProbeTime     = 90 * time.Second
	// setupLookupTime: the packages' lookup on Arch, three pacman calls for
	// all names together (by name, by files, the packagers), each reading
	// every sync database (extra.files alone is about 50 MB) once.
	setupLookupTime = 300 * time.Second
	// setupSyncTime: syncing pacman's file lists (pacman -Fy), a download
	// of about 60 MB, apart from the lookup's time.
	setupSyncTime    = 600 * time.Second
	setupInstallTime = time.Hour
	setupEnd         = "LMICE_SETUP_END"
	// setupFilesMax is how many file names a setup file keeps for one
	// package.
	setupFilesMax = 8
)

// setupDefaultFiles are the dotfiles save suggests when they exist. Never
// keys, tokens or anything device-specific; the setup file's files list is
// the owner's to extend.
var setupDefaultFiles = []string{
	"~/.gitconfig",
	"~/.config/git/ignore",
	"~/.tmux.conf",
	"~/.config/tmux/tmux.conf",
	"~/.vimrc",
	"~/.config/nvim",
	"~/.config/mise/config.toml",
	"~/.config/linuxmice/tools.toml",
	"~/.config/linuxmice/fleet.toml",
	"~/.claude/CLAUDE.md",
	"~/.codex/AGENTS.md",
}

// setupSecretMarks are path parts that mark a secret; such files are
// refused everywhere.
var setupSecretMarks = []string{"/.ssh/id_", "/.gnupg", "token", "secret", "password", "credential", ".env", ".netrc", "/.age", "private"}

// debianToArch is Debian name -> Arch name. An empty Arch name means Arch
// needs nothing (it ships headers with the package, or the package is
// Debian plumbing).
var debianToArch = [][2]string{
	{"build-essential", "base-devel"},
	{"fd-find", "fd"},
	{"golang-go", "go"},
	{"gh", "github-cli"},
	{"openssh-server", "openssh"},
	{"openssh-client", "openssh"},
	{"python3", "python"},
	{"python3-pip", "python-pip"},
	{"python3-venv", ""},
	{"pipx", "python-pipx"},
	{"ninja-build", "ninja"},
	{"sqlite3", "sqlite"},
	{"postgresql-client", "postgresql"},
	{"docker.io", "docker"},
	{"docker-compose-v2", "docker-compose"},
	{"docker-compose-plugin", "docker-compose"},
	{"ovmf", "edk2-ovmf"},
	{"fonts-noto", "noto-fonts"},
	{"fonts-noto-color-emoji", "noto-fonts-emoji"},
	{"fonts-jetbrains-mono", "ttf-jetbrains-mono"},
	{"libreoffice", "libreoffice-fresh"},
	{"xvfb", "xorg-server-xvfb"},
	{"steam-installer", "steam"},
	{"network-manager", "networkmanager"},
	{"chromium-browser", "chromium"},
	{"default-jdk", "jdk-openjdk"},
	{"unattended-upgrades", ""},
	{"extrepo", ""},
	{"apt-transport-https", ""},
	{"software-properties-common", ""},
}

// setupSameName are names that are the same software in Debian and in
// Arch's official repositories, checked by hand. Any other
// cross-distribution name is only a suggestion until the person confirms it
// in [rename.SYSTEM]: an equal name is not proof of equal software.
var setupSameName = []string{
	"age", "bat", "bison", "btop", "clang", "cmake", "curl", "ffmpeg", "fish", "flex", "fzf", "gcc", "gdb", "git",
	"gnu-efi", "htop", "imagemagick", "jq", "lsof", "make", "meson", "mpv", "ncdu", "neovim", "nmap", "nodejs",
	"npm", "qemu-system-x86", "ripgrep", "rsync", "shellcheck", "signal-desktop", "smartmontools", "strace",
	"tailscale", "tmux", "tree", "unzip", "vim", "vlc", "wget", "xclip", "xdotool", "zip", "zsh",
}

// setupAUROnly is what a name only in the AUR gets instead of an install:
// lmice installs nothing from the AUR (ADR 0143), whatever a setup file
// names.
const setupAUROnly = "AUR only: not installed (ADR 0143); instead use the vendor's signed release, a container, a verified Flathub app, or drop it"

// setupNotOfficial is what a name no official repository has gets, and
// nothing more: lmice never asks the AUR, so it never says a name is there
// (ADR 0143).
const setupNotOfficial = "no package of this name in the official repositories (Arch's, Omarchy's): not installed (lmice installs nothing from the AUR, ADR 0143); use the vendor's signed release, a container, a verified Flathub app, or drop it; or add a [rename.arch] entry"

// setupNotCarried is the detail of an item a move leaves out.
const setupNotCarried = "not carried by a move (the workbench, ADR 0142)"

// setupFilesRepos are the repositories Arch's own name for a package is
// looked up in by the package's files (pacman -F): Arch's and Omarchy's,
// without multilib's 32-bit copies of the same files.
var setupFilesRepos = []string{"core", "extra", "omarchy"}

// setupOfficialRepos are the repositories a suggested Arch name may come
// from: Arch's own and Omarchy's. Any other repository a device lists (one
// that rebuilds AUR recipes, say) is not trusted.
var setupOfficialRepos = []string{"core", "extra", "multilib", "omarchy"}

// debianToOmarchy are Debian names whose Omarchy package is known from
// Omarchy's own installers, so they are trusted on Omarchy even where plain
// Arch would need the AUR.
var debianToOmarchy = [][2]string{
	{"code", "visual-studio-code-bin"},
	{"brave-browser", "brave-bin"},
	{"brave-origin", "brave-origin-bin"},
	{"claude-desktop", "claude-desktop"},
	{"signal-desktop", "signal-desktop"},
	{"spotify-client", "spotify"},
	{"steam-installer", "steam"},
}

// The curated installer uses polkit. SSH has no local session to authorize it.
const omarchyClaudeAction = "Open Install > AI > Desktop > Claude Desktop in Omarchy on this device to authorize installation"

// omarchyInstallers are Omarchy's curated installers for packages: they add
// Omarchy's defaults. Only installers that run without questions are
// listed.
var omarchyInstallers = [][2]string{
	{"steam", "omarchy-install-gaming-steam"},
	{"visual-studio-code-bin", "omarchy-install-editor-vscode"},
	{"signal-desktop", "omarchy-install-service-signal"},
	{"spotify", "omarchy-install-service-spotify"},
}

// setupLanguages are the programming languages, as omarchy-install-dev-env
// names them, with the command that shows one is installed.
var setupLanguages = [][2]string{
	{"go", "go"}, {"node", "node"}, {"python", "uv"}, {"rust", "cargo"}, {"ruby", "ruby"},
	{"bun", "bun"}, {"deno", "deno"}, {"java", "javac"}, {"zig", "zig"}, {"elixir", "elixir"},
}

// miseInstallers are tools mise installs that install other programs (uv
// tool install, pipx install): kept with the languages' versions.
var miseInstallers = []string{"uv", "pipx"}

// mise's release key: its apt repository's InRelease and install script
// are signed with it. The key file is used only when its one primary key
// has this fingerprint.
const (
	miseKeyURL         = "https://mise.jdx.dev/gpg-key.pub"
	miseKeyFingerprint = "24853EC9F655CE80B48E6C3A8B81C9D17413A06D"
	miseKeyring        = "/etc/apt/keyrings/mise-archive-keyring.gpg"
	miseAptList        = "/etc/apt/sources.list.d/mise.list"
)

// miseActivation is one way the account's shells find the programs mise
// installs: the file apply writes, the line it adds there, and the shell
// test that finds it, run in the device's home.
type miseActivation struct{ name, path, line, test string }

var miseActivations = []miseActivation{
	{"bash", "~/.bashrc", `if command -v mise >/dev/null 2>&1; then eval "$(mise activate bash)"; fi`, `grep -qs 'mise activate' "$HOME/.bashrc"`},
	{"zsh", "~/.zshrc", `if command -v mise >/dev/null 2>&1; then eval "$(mise activate zsh)"; fi`, `grep -qs 'mise activate' "$HOME/.zshrc"`},
	{"fish", "~/.config/fish/conf.d/mise.fish", "if type -q mise; mise activate fish | source; end", `cat "$HOME/.config/fish/config.fish" "$HOME"/.config/fish/conf.d/*.fish 2>/dev/null | grep -qs 'mise activate'`},
	{"shims", "~/.profile", `case ":$PATH:" in *":$HOME/.local/share/mise/shims:"*) ;; *) PATH="$HOME/.local/share/mise/shims:$PATH"; export PATH ;; esac`, `cat "$HOME/.profile" "$HOME/.bash_profile" "$HOME/.zprofile" "$HOME"/.config/environment.d/*.conf 2>/dev/null | grep -qs 'mise/shims'`},
}

// miseRuntimesProbe lists the language versions mise installed, one
// runtime=NAME@VERSION each: its installs folder's version folders, not the
// aliases it links beside them.
const miseRuntimesProbe = `for d in "${MISE_DATA_DIR:-$HOME/.local/share/mise}"/installs/*/*/; do d=${d%/}; [ -L "$d" ] && continue; v=${d##*/}; n=${d%/*}; echo "runtime=${n##*/}@$v"; done
`

// runtimeDefaultsProbe: for each language that has a default version, one
// runtime_default=NAME: what mise sets for the account, and node where nvm
// provides it (its default node version also as runtime=node@VERSION).
const runtimeDefaultsProbe = `if [ -d "$HOME/.nvm/versions/node" ]; then
  echo runtime_default=node
  a=$(cat "$HOME/.nvm/alias/default" 2>/dev/null || true); a=${a#v}
  case "$a" in ''|*[!0-9.]*) p='[0-9]' ;; *) p="$(printf '%s' "$a" | sed 's/\./\\./g')(\.|$)" ;; esac
  v=$(ls "$HOME/.nvm/versions/node" 2>/dev/null | sed 's/^v//' | grep -E "^$p" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
  [ -n "$v" ] && echo "runtime=node@$v"
fi
if command -v mise >/dev/null 2>&1; then (cd && mise current 2>/dev/null) | awk 'NF >= 2 {print "runtime_default=" $1}'; fi
`

// setupObserveProbe is what makes the device its owner's. On Arch the base
// set is Omarchy's own package lists and every package named on a pacman
// -S line before the machine was a day old, the install's own. LMICE_ROOT
// stands in for / in the tests.
var setupObserveProbe = lmiceroot.PacmanLib + `export LC_ALL=C
echo "date=$(date +%F)"
t=$(mktemp) || exit 1
r=${LMICE_ROOT:-}
if command -v pacman >/dev/null 2>&1; then
  echo system=arch
  if [ -d "$r/usr/share/omarchy" ] || [ -d "$HOME/.local/share/omarchy" ]; then echo omarchy=1; fi
  pacman -Qq | sed 's/^/inst=/'
  {
    if command -v omarchy-pkg-defaults >/dev/null 2>&1 || [ -x "$HOME/.local/share/omarchy/bin/omarchy-pkg-defaults" ]; then
      (b=$r/usr/share/omarchy/default/bash/env-bootstrap; [ -r "$b" ] && . "$b"; PATH="$HOME/.local/share/omarchy/bin:$PATH" omarchy-pkg-defaults) 2>/dev/null
    else
      cat "$HOME"/.local/share/omarchy/install/*.packages 2>/dev/null
    fi
    made=$(date -d "@$(($(stat -c %Y "$r/etc/machine-id" 2>/dev/null || echo 0) + 86400))" +%Y-%m-%dT%H:%M 2>/dev/null)
    [ -r "$r/var/log/pacman.log" ] && [ -n "$made" ] && lm_pacman_asked "$r/var/log/pacman.log" 0000 "$made"
  } | sed 's/#.*//' | awk 'NF{print $1}' | sort -u > "$t"
  pacman -Qqe | sort -u | comm -23 - "$t" | sed 's/^/user=/'
elif command -v dpkg-query >/dev/null 2>&1; then
  echo system=debian
  # Each package by its name and, for another architecture's, as
  # name:arch too (libfoo:i386), as apt-mark and a setup file name it.
  dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${binary:Package}\n' | awk '$1=="ii"{print "inst="$2; if ($3 != $2) print "inst="$3}'
  if [ -r /var/log/installer/initial-status.gz ]; then zcat /var/log/installer/initial-status.gz | sed -n 's/^Package: //p' | sort -u > "$t"; fi
  apt-mark showmanual | sort -u | comm -23 - "$t" | sed 's/^/user=/'
  apt-mark showauto | sed 's/^/auto=/'
  apt list --installed 2>/dev/null | awk -F'[/ ]' '/\[installed,local\]/ {print $1, $3}' | while read -r n v; do echo "local=$n|$v|$(dpkg-query -W -f='${Homepage}' "$n" 2>/dev/null)"; done
elif [ "$(uname -s)" = Darwin ]; then
  echo system=macos
else
  echo system=unknown
fi
rm -f "$t"
if command -v flatpak >/dev/null 2>&1; then echo flatpak=1; flatpak list --app --columns=application 2>/dev/null | sed 's/^/app=/'; fi
for d in "$c"/*/; do [ -e "${d}.git" ] || continue; u=$(git -C "$d" remote get-url origin 2>/dev/null) || continue; echo "repo=$(basename "$d")|$u"; done
if sudo -n true 2>/dev/null; then echo sudo=1; fi
lp=$(bash -lc 'printf %s "$PATH"' 2>/dev/null || true)
PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.local/share/mise/shims:${lp:-$PATH}"
for l in go:go node:node python:uv rust:cargo ruby:ruby bun:bun deno:deno java:javac zig:zig elixir:elixir; do
  command -v "${l#*:}" >/dev/null 2>&1 && echo "lang=${l%%:*}"
done
[ -d "$HOME/.nvm/versions/node" ] && echo lang=node
command -v pipx >/dev/null 2>&1 && echo lang=python
`

// LinuxSetup is the setup file: hand-editable TOML, written by save with
// comments.
type LinuxSetup struct {
	Device string `toml:"device"`
	Saved  string `toml:"saved"`
	// System: debian or arch, the system the package names are written for.
	System    string   `toml:"system"`
	Packages  []string `toml:"packages"`
	Skip      []string `toml:"skip"`
	Languages []string `toml:"languages"`
	// Runtimes: each language version mise installed (node@24.22.1).
	Runtimes []string `toml:"runtimes"`
	// MiseActivate: how the shells find mise's programs.
	MiseActivate []string `toml:"mise_activate"`
	Flatpaks     []string `toml:"flatpaks"`
	Tools        []string `toml:"tools"`
	Files        []string `toml:"files"`
	// Repos: folder under the checkouts' folder -> clone URL.
	Repos map[string]string `toml:"repos"`
	// Rename: target system -> (name in System -> name there; "" skips it).
	Rename map[string]map[string]string `toml:"rename"`
	// Downloaded: packages installed from a downloaded file, and programs
	// put in ~/.local/bin from a vendor's release (bin).
	Downloaded map[string]SetupDownloaded `toml:"downloaded"`
	// PackageFiles: package -> the names of its main files on System, as
	// save read them (dpkg -L).
	PackageFiles map[string][]string `toml:"package_files"`
}

// SetupDownloaded is a package installed from a downloaded file, or a
// program from its vendor's release: where it comes from. With url and
// sha256 apply installs it, the download checked against the checksum its
// vendor published (and with signature against its vendor's key); without
// them it is named, never installed unchecked.
type SetupDownloaded struct {
	Version     string `toml:"version"`
	Source      string `toml:"source"`
	URL         string `toml:"url"`
	SHA256      string `toml:"sha256"`
	Signature   string `toml:"signature"`
	Key         string `toml:"key"`
	Fingerprint string `toml:"fingerprint"`
	Bin         string `toml:"bin"`
}

func (d SetupDownloaded) checkable() bool { return d.URL != "" && d.SHA256 != "" }

// fromRelease is where it comes from, for a plan.
func (d SetupDownloaded) fromRelease() string {
	signed := ""
	if d.Signature != "" {
		signed = " and its vendor's signature"
	}
	return fmt.Sprintf("from its vendor's release %s, checked against its published sha256%s", d.URL, signed)
}

// notCheckable is why apply will not install it.
func (d SetupDownloaded) notCheckable() string {
	source := ""
	if d.Source != "" {
		source = fmt.Sprintf(" (its vendor: %s)", d.Source)
	}
	if d.URL == "" {
		return fmt.Sprintf("no checkable source%s: put its vendor's release file in url and the sha256 its vendor published in sha256, or install it by hand; never installed unchecked", source)
	}
	return fmt.Sprintf("%s has no sha256: put the one its vendor published in sha256; never installed unchecked", d.URL)
}

// SetupItem is one thing of a setup file and its state on the device.
type SetupItem struct {
	// Kind: package, language, runtime, default, shell, flatpak, repo,
	// tool, program or file.
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Target string `json:"target"`
	// State: ok, missing, review, unavailable or skipped; after apply also
	// added or failed.
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// SetupCounts counts the items by state.
type SetupCounts struct {
	OK          int `json:"ok"`
	Missing     int `json:"missing"`
	Unavailable int `json:"unavailable"`
	Review      int `json:"review"`
	Skipped     int `json:"skipped"`
	Added       int `json:"added"`
	Failed      int `json:"failed"`
}

// SetupReport is lmice setup's and apply's answer (linuxmice.setup.v1).
type SetupReport struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	// Source is the device whose setup file this is.
	Source string `json:"source"`
	// SetupPath is where it was read: device:path.
	SetupPath    string      `json:"setup_path"`
	SourceSystem string      `json:"source_system"`
	System       string      `json:"system"`
	Omarchy      bool        `json:"omarchy"`
	Sudo         bool        `json:"sudo"`
	Executed     bool        `json:"executed"`
	Counts       SetupCounts `json:"counts"`
	Items        []SetupItem `json:"items"`
	// Next are commands to run by hand.
	Next   []string `json:"next"`
	Detail string   `json:"detail"`
	// Confirmed: every name lmice confirmed itself in an official
	// repository, with that repository and its packager.
	Confirmed []OfficialName `json:"confirmed"`
	Notes     []string       `json:"notes"`
	// For the availability check and apply.
	downloaded map[string]SetupDownloaded
	filesOf    map[string][]string
}

// OfficialName is a name lmice confirmed itself.
type OfficialName struct {
	Name     string `json:"name"`
	Target   string `json:"target"`
	Repo     string `json:"repo"`
	Packager string `json:"packager"`
}

// SetupSaveReport is lmice setup save's answer.
type SetupSaveReport struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	Path          string `json:"path"`
	HubCopy       string `json:"hub_copy"`
	Executed      bool   `json:"executed"`
	System        string `json:"system"`
	Packages      int    `json:"packages"`
	Flatpaks      int    `json:"flatpaks"`
	Tools         int    `json:"tools"`
	Repos         int    `json:"repos"`
	Files         int    `json:"files"`
	KeptEdits     bool   `json:"kept_edits"`
	Success       *bool  `json:"success"`
	Detail        string `json:"detail"`
	contents      string
}

// SetupConfirmed is one name confirmed for another system.
type SetupConfirmed struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

// SetupConfirmReport is lmice setup confirm's answer.
type SetupConfirmReport struct {
	SchemaVersion string           `json:"schema_version"`
	Device        string           `json:"device"`
	System        string           `json:"system"`
	Path          string           `json:"path"`
	HubCopy       string           `json:"hub_copy"`
	Executed      bool             `json:"executed"`
	Confirmed     []SetupConfirmed `json:"confirmed"`
	Already       []string         `json:"already"`
	Success       *bool            `json:"success"`
	Detail        string           `json:"detail"`
}

// setupObserved is what the device has.
type setupObserved struct {
	system    string
	omarchy   bool
	date      string
	installed map[string]bool
	// auto: installed only as another package's dependency.
	auto         map[string]bool
	userPackages map[string]bool
	flatpak      bool
	flatpaks     map[string]bool
	repos        map[string]string
	files        map[string]bool
	sudo         bool
	languages    map[string]bool
	runtimes     map[string]bool
	defaults     map[string]bool
	miseActivate map[string]bool
	// local: packages no source offers: name -> version, homepage.
	local map[string][2]string
	bins  map[string]bool
}

func newSetupObserved() setupObserved {
	return setupObserved{installed: map[string]bool{}, auto: map[string]bool{}, userPackages: map[string]bool{}, flatpaks: map[string]bool{}, repos: map[string]string{}, files: map[string]bool{}, languages: map[string]bool{}, runtimes: map[string]bool{}, defaults: map[string]bool{}, miseActivate: map[string]bool{}, local: map[string][2]string{}, bins: map[string]bool{}}
}

// setupLinux is what one lmice setup run reads with: the fleet's devices,
// its release host and checkouts' folder, this controller's own release.
type setupLinux struct {
	fleet *toolsFleet
	// hub is the release host, which keeps a copy of every setup file.
	hub string
	// root is the checkouts' folder for a device's shell.
	root string
	// sources: the fleet file's [fleet] sources.
	sources map[string]string
	// build is this lmice's own version (a release: YYYY.MM.DD-COMMIT).
	build string
}

func newSetupLinux(config string) *setupLinux {
	s := &setupLinux{fleet: newToolsFleet(config), root: shellPath("~/Documents/github"), sources: map[string]string{}, build: Version}
	if l, err := loadFleetFile(); err == nil {
		s.hub = l.File.Fleet.ReleaseHost
		if root := l.File.Fleet.CheckoutRoot; root != "" {
			s.root = shellPath(root)
		}
		if l.File.Fleet.Sources != nil {
			s.sources = l.File.Fleet.Sources
		}
	}
	if h := os.Getenv("LMICE_RELEASE_HOST"); strings.TrimSpace(h) != "" {
		s.hub = h
	}
	return s
}

// run is the Rust part's run_on: ok, stdout then stderr, or why the device
// was not reached.
func (s *setupLinux) run(device, script string, timeout time.Duration) (bool, string, *toolsUnreached) {
	if _, err := s.fleet.machine(device); err != nil && strings.HasPrefix(err.Error(), "unknown device ") {
		// As the Rust part's fleet exec said it.
		return false, "", &toolsUnreached{"offline", "unknown fleet device: " + device}
	}
	return s.fleet.run(device, script, timeout)
}

// ---------------------------------------------------------------- names

func setupOne(list [][2]string, key string) (string, bool) {
	for _, p := range list {
		if p[0] == key {
			return p[1], true
		}
	}
	return "", false
}

func setupLanguageCommand(name string) (string, bool) { return setupOne(setupLanguages, name) }

func miseActivationNamed(name string) (miseActivation, bool) {
	for _, a := range miseActivations {
		if a.name == name {
			return a, true
		}
	}
	return miseActivation{}, false
}

// miseSource is where apply installs mise from on a system that lacks it;
// "" where there is no checked source.
func miseSource(system string) string {
	switch system {
	case "arch":
		return "from Arch's own package (pacman -S mise)"
	case "debian":
		return "from mise's signed apt repository (https://mise.jdx.dev/deb, its key " + miseKeyFingerprint + " checked first; Debian and Ubuntu have no mise package)"
	}
	return ""
}

// miseScript installs mise on system where it is not on PATH: done=mise
// when it then is, fail=mise|WHY when not. On Debian it adds mise's apt
// repository with its key only when that key's fingerprint is the pinned
// one. A key or list already there that is not this one is never
// overwritten. LMICE_ROOT stands in for / in the tests.
func miseScript(system string) string {
	start := "export LC_ALL=C; r=${LMICE_ROOT:-}; t=$(mktemp -d) || exit 1; trap 'rm -rf \"$t\"' EXIT\n" +
		"PATH=\"$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH\"\n" +
		"fail() { echo \"fail=mise|$1\"; exit 0; }\n" +
		"command -v mise >/dev/null 2>&1 && { echo done=mise; exit 0; }\n"
	var install string
	switch system {
	case "arch":
		install = "sudo -n pacman -S --needed --noconfirm -- mise >\"$t/log\" 2>&1 || fail \"pacman -S mise failed: $(tail -n 1 \"$t/log\")\"\n"
	case "debian":
		install = "aptget() { sudo -n env DEBIAN_FRONTEND=noninteractive apt-get \"$@\" >\"$t/log\" 2>&1; }\n" +
			"case \"$(dpkg --print-architecture 2>/dev/null)\" in amd64|arm64) ;; *) fail \"mise's apt repository has amd64 and arm64 builds only\" ;; esac\n" +
			"command -v curl >/dev/null 2>&1 || fail 'no curl here'\n" +
			"command -v gpg >/dev/null 2>&1 || aptget install -y -- gpg || fail 'no gpg here to check its key, and apt-get install gpg failed'\n" +
			"fpr() { gpg --batch --show-keys --with-colons \"$1\" 2>/dev/null | awk -F: '$1 == \"pub\" { n++ } $1 == \"fpr\" && f == \"\" { f = toupper($10) } END { if (n == 1) print f }'; }\n" +
			"k=\"$r\"" + miseKeyring + "; s=\"$r\"" + miseAptList + "\n" +
			"line='deb [signed-by=" + miseKeyring + "] https://mise.jdx.dev/deb stable main'\n" +
			"if [ -e \"$k\" ]; then\n" +
			"[ \"$(fpr \"$k\")\" = " + miseKeyFingerprint + " ] || fail \"$k is there with another key; apply never overwrites\"\n" +
			"else\n" +
			"curl -fsSL --proto '=https' --tlsv1.2 --retry 2 -o \"$t/key\" " + miseKeyURL + " || fail 'could not download its key'\n" +
			"[ \"$(fpr \"$t/key\")\" = " + miseKeyFingerprint + " ] || fail \"its key is not mise's release key " + miseKeyFingerprint + ": not installed\"\n" +
			"gpg --batch --dearmor <\"$t/key\" >\"$t/key.gpg\" && sudo -n install -D -m 644 \"$t/key.gpg\" \"$k\" || fail 'could not put its key in place'\n" +
			"fi\n" +
			"if [ -e \"$s\" ]; then\n" +
			"grep -qxF \"$line\" \"$s\" || fail \"$s is there already; apply never overwrites\"\n" +
			"else\n" +
			"printf '%s\\n' \"$line\" >\"$t/list\" && sudo -n install -D -m 644 \"$t/list\" \"$s\" || fail 'could not add its apt source'\n" +
			"fi\n" +
			"aptget update -q || fail \"apt-get update failed: $(tail -n 1 \"$t/log\")\"\n" +
			"aptget install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -- mise || fail \"apt-get install mise failed: $(tail -n 1 \"$t/log\")\"\n"
	default:
		return ""
	}
	return start + install + "command -v mise >/dev/null 2>&1 || fail 'installed, and still no mise on PATH'\necho done=mise\n"
}

// usesMise: the setup file's languages and versions are mise's to install,
// unless it downloads mise itself.
func usesMise(file LinuxSetup) bool {
	if len(file.Languages) == 0 && len(file.Runtimes) == 0 {
		return false
	}
	if _, ok := file.Downloaded["mise"]; ok {
		return false
	}
	for _, d := range file.Downloaded {
		if d.Bin == "mise" {
			return false
		}
	}
	return true
}

// setupVersionParts are a version's numbers, for the newest of each.
func setupVersionParts(version string) []uint64 {
	var parts []uint64
	for _, p := range strings.FieldsFunc(version, func(r rune) bool { return r == '.' || r == '-' || r == '+' }) {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			n = 0
		}
		parts = append(parts, n)
	}
	return parts
}

// rustSplitParts is Rust's split(['.', '-', '+']): empty parts kept.
func rustSplitParts(version string) []uint64 {
	var parts []uint64
	start := 0
	for i := 0; i <= len(version); i++ {
		if i == len(version) || version[i] == '.' || version[i] == '-' || version[i] == '+' {
			n, err := strconv.ParseUint(version[start:i], 10, 64)
			if err != nil {
				n = 0
			}
			parts = append(parts, n)
			start = i + 1
		}
	}
	return parts
}

// runtimeDefaults is the version a rebuild sets as mise's default for each
// language among runtimes: the newest listed.
func runtimeDefaults(runtimes []string) map[string]string {
	newest := map[string]string{}
	for _, rt := range runtimes {
		if !validRuntime(rt) {
			continue
		}
		name, version, ok := strings.Cut(rt, "@")
		if !ok {
			continue
		}
		was, there := newest[name]
		if !there || slices.Compare(rustSplitParts(version), rustSplitParts(was)) > 0 {
			newest[name] = version
		}
	}
	return newest
}

// runtimeDefaultsScript makes each NAME@VERSION mise's default for the
// account where it has none for NAME, then says done=NAME for each that
// has one.
func runtimeDefaultsScript(defaults []string) string {
	var b strings.Builder
	b.WriteString("PATH=\"$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH\"\ncommand -v mise >/dev/null 2>&1 || { echo 'no mise here'; exit 0; }\nstamp=$(date +%Y%m%d-%H%M%S); f=\"$HOME/.config/mise/config.toml\"\nhas() { (cd && mise current \"$1\" 2>/dev/null) | grep -q .; }\n")
	for _, rt := range defaults {
		if !validRuntime(rt) {
			continue
		}
		name, _, _ := strings.Cut(rt, "@")
		fmt.Fprintf(&b, "if ! has %s; then [ -f \"$f\" ] && [ ! -e \"$f.bak-$stamp\" ] && cp -p \"$f\" \"$f.bak-$stamp\"; (cd && mise use --global --yes '%s' </dev/null >/dev/null 2>&1) || true; fi\nhas %s && echo 'done=%s'\n", name, rt, name, name)
	}
	return b.String()
}

// miseRuntimeName: a language or a mise installer, what runtimes keep.
func miseRuntimeName(name string) bool {
	_, ok := setupLanguageCommand(name)
	return ok || slices.Contains(miseInstallers, name)
}

// validRuntime: a NAME@VERSION mise can install.
func validRuntime(rt string) bool {
	name, version, ok := strings.Cut(rt, "@")
	if !ok || !miseRuntimeName(name) || version == "" || version[0] < '0' || version[0] > '9' {
		return false
	}
	for _, c := range version {
		if !(isASCIIAlnum(c) || c == '.' || c == '-' || c == '+') {
			return false
		}
	}
	return true
}

func isASCIIAlnum(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// miseActivationProbe says which of the activations the device has.
func miseActivationProbe() string {
	var b strings.Builder
	for _, a := range miseActivations {
		fmt.Fprintf(&b, "%s && echo 'mise_activate=%s'\n", a.test, a.name)
	}
	return b.String()
}

// packageLanguage is the language a distribution package covers.
func packageLanguage(name string) string {
	switch name {
	case "golang-go", "go":
		return "go"
	case "nodejs", "npm":
		return "node"
	case "python3-pip", "python3-venv", "pipx", "python-pip", "python-pipx":
		return "python"
	case "rustc", "cargo", "rustup", "rust":
		return "rust"
	case "ruby", "ruby-full":
		return "ruby"
	case "default-jdk", "openjdk-17-jdk", "openjdk-21-jdk", "jdk-openjdk":
		return "java"
	case "elixir":
		return "elixir"
	case "zig":
		return "zig"
	}
	if strings.HasPrefix(name, "golang-") {
		return "go"
	}
	return ""
}

// ---------------------------------------------------------------- checks

func validSetupPackage(name string) bool {
	if base, arch, ok := strings.Cut(name, ":"); ok {
		if !validSetupPackage(base) || len(arch) < 1 || len(arch) > 16 {
			return false
		}
		for i := 0; i < len(arch); i++ {
			if !(arch[i] >= 'a' && arch[i] <= 'z' || arch[i] >= '0' && arch[i] <= '9') {
				return false
			}
		}
		return true
	}
	if name == "" || len(name) > 128 || !isASCIIAlnum(rune(name[0])) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !(isASCIIAlnum(rune(c)) || strings.IndexByte(".+-_@", c) >= 0) {
			return false
		}
	}
	return true
}

func validTargetPackage(name string) bool {
	return validSetupPackage(strings.TrimPrefix(name, "aur/"))
}

func validFlatpak(id string) bool {
	if !strings.Contains(id, ".") || len(id) > 255 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !(isASCIIAlnum(rune(c)) || strings.IndexByte("._-", c) >= 0) {
			return false
		}
	}
	return true
}

func validSetupURL(url string) bool {
	if !(strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "ssh://") || strings.HasPrefix(url, "git@")) || len(url) > 512 {
		return false
	}
	for i := 0; i < len(url); i++ {
		c := url[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("'\"`\\$;|&<>", c) >= 0 {
			return false
		}
	}
	return true
}

// validSetupFile is a file a setup file may list: ~/..., plain characters,
// no secret's mark.
func validSetupFile(path string) error {
	rest, ok := strings.CutPrefix(path, "~/")
	if !ok {
		return fmt.Errorf("file %q must start with ~/", path)
	}
	bad := rest == ""
	for _, part := range strings.Split(rest, "/") {
		if part == "" || part == ".." {
			bad = true
		}
	}
	for i := 0; i < len(rest); i++ {
		if c := rest[i]; !(isASCIIAlnum(rune(c)) || strings.IndexByte("._/-+@", c) >= 0) {
			bad = true
		}
	}
	if bad {
		return fmt.Errorf("invalid file path %q", path)
	}
	lower := "/" + strings.ToLower(rest)
	for _, mark := range setupSecretMarks {
		if strings.Contains(lower, mark) {
			return fmt.Errorf("%s looks like a secret (%s); secrets stay out of setup files", path, mark)
		}
	}
	return nil
}

// validReleaseURL is a release address apply may download: https, and no
// character a shell or the setup file's reader could take for something
// else.
func validReleaseURL(url string) bool {
	rest, ok := strings.CutPrefix(url, "https://")
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(url); i++ {
		if c := url[i]; !(isASCIIAlnum(rune(c)) || strings.IndexByte(":/._-~%+=?&@,", c) >= 0) {
			return false
		}
	}
	return true
}

// validBin is a program name for ~/.local/bin.
func validBin(name string) bool {
	if name == "" || name[0] == '.' || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !(isASCIIAlnum(rune(c)) || strings.IndexByte("._-+", c) >= 0) {
			return false
		}
	}
	return true
}

// validSetupFileName is a file name a setup file keeps for a package (no
// folder): what pacman -F is asked for, so nothing a shell reads.
func validSetupFileName(name string) bool {
	if name == "" || len(name) > 128 || name[0] == '.' || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !(isASCIIAlnum(rune(c)) || strings.IndexByte("._+@-", c) >= 0) {
			return false
		}
	}
	return true
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// setupToolName is a tool name a setup file may list.
func setupToolName(name string) bool {
	if name == "" || name[0] == '.' || name[0] == '-' {
		return false
	}
	for _, c := range name {
		if !(isASCIIAlnum(c) || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// setupRecipe is a tool's recipe, as the Rust part asked lmice-go for it.
func setupRecipe(name string) (toolRecipe, error) {
	if !setupToolName(name) {
		return toolRecipe{}, fmt.Errorf("invalid tool name %q", name)
	}
	recipes, err := toolRecipes()
	if err != nil {
		return toolRecipe{}, err
	}
	for _, r := range recipes {
		if r.Name == name {
			return r, nil
		}
	}
	return toolRecipe{}, unknownTool(name, recipes)
}

func validateSetup(s LinuxSetup) error {
	switch s.System {
	case "debian", "arch", "macos", "unknown":
	default:
		return fmt.Errorf("system must be debian or arch, not %q", s.System)
	}
	for _, p := range append(append([]string{}, s.Packages...), s.Skip...) {
		if !validSetupPackage(p) {
			return fmt.Errorf("invalid package name %q", p)
		}
	}
	for _, system := range sortedMapKeys(s.Rename) {
		if system != "debian" && system != "arch" {
			return fmt.Errorf("[rename.%s]: only debian and arch", system)
		}
		names := s.Rename[system]
		for _, from := range sortedKeys(names) {
			to := names[from]
			if !validSetupPackage(from) || !(to == "" || validTargetPackage(to)) {
				return fmt.Errorf("invalid [rename.%s] entry %q = %q", system, from, to)
			}
		}
	}
	for _, l := range s.Languages {
		if _, ok := setupLanguageCommand(l); !ok {
			known := make([]string, len(setupLanguages))
			for i, p := range setupLanguages {
				known[i] = p[0]
			}
			return fmt.Errorf("unknown language %q; known: %s", l, strings.Join(known, ", "))
		}
	}
	for _, rt := range s.Runtimes {
		if !validRuntime(rt) {
			return fmt.Errorf("invalid runtime %q: a language (or uv, pipx) and its version, as node@24.22.1", rt)
		}
	}
	for _, shell := range s.MiseActivate {
		if _, ok := miseActivationNamed(shell); !ok {
			return fmt.Errorf("unknown mise_activate %q; known: bash, zsh, fish, shims", shell)
		}
	}
	for _, f := range s.Flatpaks {
		if !validFlatpak(f) {
			return fmt.Errorf("invalid flatpak id %q", f)
		}
	}
	for _, t := range s.Tools {
		if _, err := setupRecipe(t); err != nil {
			return err
		}
	}
	for _, dir := range sortedKeys(s.Repos) {
		if !validSetupPackage(dir) || !validSetupURL(s.Repos[dir]) {
			return fmt.Errorf("invalid repository %q = %q", dir, s.Repos[dir])
		}
	}
	for _, f := range s.Files {
		if err := validSetupFile(f); err != nil {
			return err
		}
	}
	for _, name := range sortedMapKeys(s.Downloaded) {
		if !validDownloaded(name, s.Downloaded[name]) {
			return fmt.Errorf("invalid [downloaded.%s] entry", name)
		}
	}
	for _, p := range sortedMapKeys(s.PackageFiles) {
		ok := validSetupPackage(p)
		for _, f := range s.PackageFiles[p] {
			ok = ok && validSetupFileName(f)
		}
		if !ok {
			return fmt.Errorf("invalid [package_files] entry %q: file names only, without a folder", p)
		}
	}
	return nil
}

func validDownloaded(name string, d SetupDownloaded) bool {
	if !validSetupPackage(name) {
		return false
	}
	for i := 0; i < len(d.Version); i++ {
		if c := d.Version[i]; !(isASCIIAlnum(rune(c)) || strings.IndexByte(".+-~:_", c) >= 0) {
			return false
		}
	}
	if d.Source != "" {
		if !(strings.HasPrefix(d.Source, "https://") || strings.HasPrefix(d.Source, "http://")) || strings.ContainsFunc(d.Source, setupSpaceOrControl) {
			return false
		}
	}
	for _, u := range []string{d.URL, d.Signature, d.Key} {
		if u != "" && !validReleaseURL(u) {
			return false
		}
	}
	if d.SHA256 != "" && !(len(d.SHA256) == 64 && allHex(d.SHA256)) {
		return false
	}
	if d.Fingerprint != "" && !(len(d.Fingerprint) == 40 && allHex(d.Fingerprint)) {
		return false
	}
	if (d.Signature == "") != (d.Key == "" && d.Fingerprint == "") {
		return false
	}
	if d.Signature != "" && (d.Key == "" || d.Fingerprint == "") {
		return false
	}
	return d.Bin == "" || validBin(d.Bin)
}

// setupSpaceOrControl is Rust's char::is_whitespace or is_control.
func setupSpaceOrControl(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
		return true
	}
	if r >= 0x2000 && r <= 0x200A {
		return true
	}
	return r < 0x20 || r >= 0x7f && r <= 0x9f
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func setOf(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k, ok := range m {
		if ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// ---------------------------------------------------------------- the file

// parseLinuxSetup reads a setup file, every key known (an unknown one is an
// error, as the Rust part's deny_unknown_fields made it), and checks it.
func parseLinuxSetup(contents string) (LinuxSetup, error) {
	var s LinuxSetup
	table, err := toml.Parse(contents)
	if err != nil {
		return s, fmt.Errorf("invalid setup file: %v", err)
	}
	unknown, err := toml.Decode(table, &s)
	if err != nil {
		return s, fmt.Errorf("invalid setup file: %v", err)
	}
	if len(unknown) > 0 {
		key := unknown[0]
		if !strings.Contains(key, ".") {
			return s, fmt.Errorf("invalid setup file: unknown field `%s`, expected one of `device`, `saved`, `system`, `packages`, `skip`, `languages`, `runtimes`, `mise_activate`, `flatpaks`, `tools`, `files`, `repos`, `rename`, `downloaded`, `package_files`", key)
		}
		return s, fmt.Errorf("invalid setup file: unknown field `%s`", key)
	}
	for _, key := range []string{"device", "system"} {
		if _, ok := table[key]; !ok {
			return s, fmt.Errorf("invalid setup file: missing field `%s`", key)
		}
	}
	if err := validateSetup(s); err != nil {
		return s, err
	}
	return s, nil
}

// setupRead is a setup file's text on host at path, or false.
func (s *setupLinux) setupRead(host, path string) (string, bool) {
	script := fmt.Sprintf("f=%s; if [ -r \"$f\" ]; then echo %s; cat \"$f\"; fi", shellPath(path), setupEnd)
	ok, output, away := s.run(host, script, setupProbeTime)
	if away != nil {
		return "", false
	}
	_, contents, found := strings.Cut(output, setupEnd+"\n")
	if !found || !ok {
		return "", false
	}
	return contents, true
}

// load reads a device's setup file, else its copy on the release host.
func (s *setupLinux) load(device string) (LinuxSetup, string, error) {
	hubPath := setupHubDir + "/" + device + ".toml"
	contents, ok := s.setupRead(device, setupFilePath)
	origin := device + ":" + setupFilePath
	if !ok {
		if contents, ok = s.setupRead(s.hub, hubPath); !ok {
			return LinuxSetup{}, "", fmt.Errorf("%s has no setup file yet; run `lmice setup save --device %s` first", device, device)
		}
		origin = s.hub + ":" + hubPath
	}
	setup, err := parseLinuxSetup(contents)
	if err != nil {
		return setup, origin, fmt.Errorf("read %s: %w", origin, err)
	}
	return setup, origin, nil
}

// renderSetup is the setup file's text, with its comments.
func renderSetup(s LinuxSetup) string {
	list := func(values []string) string {
		if len(values) == 0 {
			return "[]"
		}
		var b strings.Builder
		b.WriteString("[\n")
		for _, v := range values {
			fmt.Fprintf(&b, "  %s,\n", toml.Quote(v))
		}
		b.WriteString("]")
		return b.String()
	}
	out := fmt.Sprintf("# LinuxMice setup of %s, saved %s.\n"+
		"# `lmice setup apply --like %s` rebuilds it on another device. Apply only\n"+
		"# adds: it installs, clones and copies, and never removes or overwrites.\n"+
		"# Edit freely; `lmice setup save` refreshes the lists and keeps skip, files\n"+
		"# and rename.\n\n"+
		"device = %s\n"+
		"saved = %s\n"+
		"# The system the package names are written for; others get translations.\n"+
		"system = %s\n\n"+
		"# Installed on purpose (not part of the base system).\n"+
		"packages = %s\n\n"+
		"# Never installed by apply (drivers, things only this device needs).\n"+
		"skip = %s\n\n"+
		"# Programming languages; Omarchy installs them with omarchy-install-dev-env.\n"+
		"languages = %s\n\n"+
		"# Flathub apps.\n"+
		"flatpaks = %s\n\n"+
		"# Your own tools (lmice tools); from a release when one is published.\n"+
		"tools = %s\n\n"+
		"# Copied from the source device when missing. Never secrets.\n"+
		"files = %s\n\n"+
		"# Checkouts in ~/Documents/github: folder = clone URL.\n"+
		"[repos]\n",
		s.Device, s.Saved, s.Device,
		toml.Quote(s.Device), toml.Quote(s.Saved), toml.Quote(s.System),
		list(s.Packages), list(s.Skip), list(s.Languages), list(s.Flatpaks), list(s.Tools), list(s.Files))
	insertBefore := func(mark, text string) {
		at := strings.LastIndex(out, mark)
		if at < 0 {
			at = len(out)
		}
		out = out[:at] + text + out[at:]
	}
	if len(s.Runtimes) > 0 {
		insertBefore("\n# Flathub apps.", "\n# Each language version mise installed (and nvm's default node); apply installs\n"+
			"# every one, and makes the newest of each mise's default where it has none.\n"+
			"runtimes = "+list(s.Runtimes)+"\n")
	}
	if len(s.MiseActivate) > 0 {
		// Before [repos]: a key after a table header belongs to the table.
		insertBefore("\n# Checkouts in", "\n# How the shells find mise's programs: bash, zsh or fish (its start file\n"+
			"# runs `mise activate`) or shims (mise's shims on the login PATH).\n"+
			"mise_activate = "+list(s.MiseActivate)+"\n")
	}
	var b strings.Builder
	b.WriteString(out)
	for _, dir := range sortedKeys(s.Repos) {
		fmt.Fprintf(&b, "%s = %s\n", toml.Quote(dir), toml.Quote(s.Repos[dir]))
	}
	b.WriteString("\n# Your own package names per target system (\"\" skips it there;\n" +
		"# lmice installs nothing from the AUR, ADR 0143), e.g.\n" +
		"# [rename.arch]\n" +
		"# \"intel-gpu-tools\" = \"\"\n")
	for _, system := range sortedMapKeys(s.Rename) {
		fmt.Fprintf(&b, "\n[rename.%s]\n", system)
		names := s.Rename[system]
		for _, from := range sortedKeys(names) {
			fmt.Fprintf(&b, "%s = %s\n", toml.Quote(from), toml.Quote(names[from]))
		}
	}
	if len(s.Downloaded) > 0 {
		b.WriteString("\n# Installed from a downloaded package file that no package source offers,\n" +
			"# or a program in ~/.local/bin from its vendor's release (bin = NAME).\n" +
			"# `source` is the package's own homepage. Apply installs it only from\n" +
			"# `url`, its vendor's release file, checked against `sha256`, the\n" +
			"# checksum its vendor published, and where the vendor signs it,\n" +
			"# `signature` (a detached OpenPGP signature of the file) with `key` and\n" +
			"# `fingerprint`; without them it is named, never installed unchecked.\n" +
			"# Change url and sha256 together when the version changes.\n")
	}
	for _, name := range sortedMapKeys(s.Downloaded) {
		d := s.Downloaded[name]
		fmt.Fprintf(&b, "\n[downloaded.%s]\nversion = %s\nsource = %s\n", toml.Quote(name), toml.Quote(d.Version), toml.Quote(d.Source))
		for _, kv := range [][2]string{{"url", d.URL}, {"sha256", d.SHA256}, {"signature", d.Signature}, {"key", d.Key}, {"fingerprint", d.Fingerprint}, {"bin", d.Bin}} {
			if kv[1] != "" {
				fmt.Fprintf(&b, "%s = %s\n", kv[0], toml.Quote(kv[1]))
			}
		}
	}
	if len(s.PackageFiles) > 0 {
		b.WriteString("\n# The main files of each package (its programs and units), as save read\n" +
			"# them: on another system a package of another name that ships them is\n" +
			"# found by them (pacman -F) and installed only from an official repository.\n" +
			"[package_files]\n")
		for _, p := range sortedMapKeys(s.PackageFiles) {
			quoted := make([]string, len(s.PackageFiles[p]))
			for i, f := range s.PackageFiles[p] {
				quoted[i] = toml.Quote(f)
			}
			fmt.Fprintf(&b, "%s = [%s]\n", toml.Quote(p), strings.Join(quoted, ", "))
		}
	}
	return b.String()
}

// setupPrograms are the programs a setup file lists ([downloaded.NAME]
// with bin), and mise when it installs the file's languages and versions.
func setupPrograms(file LinuxSetup) []string {
	var bins []string
	for _, name := range sortedMapKeys(file.Downloaded) {
		if d := file.Downloaded[name]; d.Bin != "" {
			bins = append(bins, d.Bin)
		}
	}
	if usesMise(file) {
		bins = append(bins, "mise")
	}
	return bins
}

// ---------------------------------------------------------------- observe

// observe reads what the device has of the setup's files and programs.
func (s *setupLinux) observe(device string, files, bins []string) (setupObserved, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "c=%s\n%s%s%s%s", s.root, setupObserveProbe, miseRuntimesProbe, runtimeDefaultsProbe, miseActivationProbe())
	for _, f := range files {
		fmt.Fprintf(&b, "[ -e %s ] && echo 'file=%s'\n", shellPath(f), f)
	}
	for _, bin := range bins {
		if validBin(bin) {
			fmt.Fprintf(&b, "{ [ -x \"$HOME/.local/bin/%s\" ] || command -v '%s' >/dev/null 2>&1; } && echo 'bin=%s'\n", bin, bin, bin)
		}
	}
	_, output, away := s.run(device, b.String(), setupProbeTime)
	if away != nil {
		return setupObserved{}, fmt.Errorf("%s: %s", device, away.detail)
	}
	o := parseSetupObserved(output)
	if o.system == "" {
		return o, fmt.Errorf("%s: could not read its system (%s)", device, strings.TrimSpace(output))
	}
	return o, nil
}

func parseSetupObserved(output string) setupObserved {
	o := newSetupObserved()
	for _, line := range rustLines(output) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "date":
			o.date = value
		case "system":
			o.system = value
		case "omarchy":
			o.omarchy = true
		case "auto":
			o.auto[value] = true
		case "inst":
			o.installed[value] = true
		case "user":
			if value != "" && !isSystemPackage(value) {
				o.userPackages[value] = true
			}
		case "flatpak":
			o.flatpak = true
		case "app":
			if validFlatpak(value) {
				o.flatpaks[value] = true
			}
		case "repo":
			if dir, url, ok := strings.Cut(value, "|"); ok && validSetupPackage(dir) && validSetupURL(url) {
				o.repos[dir] = url
			}
		case "file":
			o.files[value] = true
		case "bin":
			o.bins[value] = true
		case "local":
			fields := strings.SplitN(value, "|", 3)
			if len(fields) == 3 && validSetupPackage(fields[0]) {
				o.local[fields[0]] = [2]string{fields[1], fields[2]}
			}
		case "sudo":
			o.sudo = true
		case "lang":
			if _, ok := setupLanguageCommand(value); ok {
				o.languages[value] = true
			}
		case "runtime":
			if validRuntime(value) {
				o.runtimes[value] = true
			}
		case "runtime_default":
			if miseRuntimeName(value) {
				o.defaults[value] = true
			}
		case "mise_activate":
			if _, ok := miseActivationNamed(value); ok {
				o.miseActivate[value] = true
			}
		}
	}
	return o
}

// isSystemPackage: kernels, firmware, boot loaders and microcode belong to
// the hardware and the installer, not to the person.
func isSystemPackage(name string) bool {
	for _, n := range []string{"base", "base-devel", "linux", "linux-lts", "linux-zen", "intel-ucode", "amd-ucode", "efibootmgr", "limine", "sof-firmware"} {
		if name == n {
			return true
		}
	}
	for _, p := range []string{"linux-image", "linux-headers", "linux-modules", "linux-tools", "linux-hwe", "linux-firmware", "linux-generic", "linux-signed", "firmware-", "grub", "shim-"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// setupTranslation is what a package in the setup file becomes on the
// target system: install a name, review a likely name, or skip it.
type setupTranslation struct {
	kind   string // install, review, skip
	target string
	why    string
}

// translate is the package's name on to. Within one family names mean the
// same package. Across families only the person's [rename.SYSTEM]
// entries, the hand-checked table and setupSameName are trusted; anything
// else is a suggestion to review.
func translate(name, from, to string, omarchy bool, rename map[string]string) setupTranslation {
	install := func(t string) setupTranslation { return setupTranslation{"install", t, ""} }
	skip := func(why string) setupTranslation { return setupTranslation{"skip", "", why} }
	confirm := func(suggestion, why string) setupTranslation {
		return setupTranslation{"review", suggestion, fmt.Sprintf("%s; confirm with lmice setup confirm %s --for %s, or skip it", why, name, to)}
	}
	if renamed, ok := rename[name]; ok && rename != nil {
		if renamed == "" {
			return skip(fmt.Sprintf("skipped on %s in [rename.%s]", to, to))
		}
		return install(renamed)
	}
	if from == to {
		return install(name)
	}
	switch {
	case from == "debian" && to == "arch":
		if omarchy {
			if p, ok := setupOne(debianToOmarchy, name); ok {
				return install(p)
			}
		}
		if arch, ok := setupOne(debianToArch, name); ok {
			if arch == "" {
				return skip("not needed on Arch")
			}
			return install(arch)
		}
		if strings.HasPrefix(name, "task-") || strings.HasPrefix(name, "mint") || strings.HasPrefix(name, "cinnamon") || strings.HasPrefix(name, "ubuntu-") || strings.HasPrefix(name, "apt-") || strings.HasSuffix(name, "-desktop-environment") {
			return skip("Debian or Mint desktop plumbing")
		}
		if strings.HasSuffix(name, "-dev") || strings.HasSuffix(name, "-dbg") || strings.HasSuffix(name, "-doc") {
			return skip("headers come with Arch packages")
		}
		if strings.HasPrefix(name, "golang-1.") {
			return skip("a versioned Go; go covers it")
		}
		// Debian's libre* are programs (librewolf, libreoffice).
		if strings.HasPrefix(name, "lib") && !strings.HasPrefix(name, "libre") {
			return skip("a library; installed as a dependency")
		}
		if slices.Contains(setupSameName, name) {
			return install(name)
		}
		if rest, ok := strings.CutPrefix(name, "python3-"); ok {
			return confirm("python-"+rest, "probably the same Python module")
		}
		return confirm(name, "same name on Arch, not checked to be the same software")
	case from == "arch" && to == "debian":
		for _, p := range debianToArch {
			if p[1] != "" && p[1] == name {
				return install(p[0])
			}
		}
		if strings.HasSuffix(name, "-bin") || strings.HasSuffix(name, "-git") {
			return skip("an AUR build; add a [rename.debian] entry")
		}
		if slices.Contains(setupSameName, name) {
			return install(name)
		}
		if rest, ok := strings.CutPrefix(name, "python-"); ok {
			return confirm("python3-"+rest, "probably the same Python module")
		}
		return confirm(name, "same name on Debian, not checked to be the same software")
	}
	return skip(fmt.Sprintf("packages are not managed on %s", to))
}

// ---------------------------------------------------------------- plan

// miseActivationsFor are the ways to find mise's programs a device gets:
// the setup file's, and on Linux mise's shims on the login PATH wherever it
// lists languages.
func miseActivationsFor(file LinuxSetup, o setupObserved) []string {
	shells := append([]string{}, file.MiseActivate...)
	linux := o.system == "debian" || o.system == "arch"
	languages := len(file.Languages) > 0 || len(file.Runtimes) > 0
	if linux && languages && !slices.Contains(shells, "shims") {
		shells = append(shells, "shims")
	}
	return shells
}

func setupPlan(device, source, setupPath string, file LinuxSetup, o setupObserved) *SetupReport {
	var items []SetupItem
	rename := file.Rename[o.system]
	wantsFlatpak := false
	for _, name := range file.Packages {
		var target, state, detail string
		if slices.Contains(file.Skip, name) {
			state, detail = "skipped", "listed under skip"
		} else {
			installed := func(t string) bool { return o.installed[strings.TrimPrefix(t, "aur/")] }
			if language := packageLanguage(name); language != "" && o.omarchy && slices.Contains(file.Languages, language) {
				items = append(items, SetupItem{"package", name, "", "skipped", fmt.Sprintf("covered by the %s language (omarchy-install-dev-env)", language)})
				continue
			}
			t := translate(name, file.System, o.system, o.omarchy, rename)
			switch {
			case t.kind == "skip":
				state, detail = "skipped", t.why
			case o.omarchy && t.target == "claude-desktop" && installed(t.target):
				target, state = t.target, "ok"
			case o.omarchy && t.target == "claude-desktop":
				target, state, detail = t.target, "unavailable", omarchyClaudeAction
			// Installed on the source on purpose, here only as a
			// dependency: installing it again marks it as on purpose.
			case t.kind == "install" && o.auto[t.target]:
				target, state, detail = t.target, "missing", "here only as another package's dependency"
			case t.kind == "install" && installed(t.target):
				target, state = t.target, "ok"
			case t.kind == "install" && strings.HasPrefix(t.target, "aur/"):
				target, state, detail = t.target, "unavailable", setupAUROnly
			case t.kind == "install":
				target, state = t.target, "missing"
			case installed(t.target):
				target, state = t.target, "ok"
			default:
				target, state, detail = t.target, "review", t.why
			}
		}
		items = append(items, SetupItem{"package", name, target, state, detail})
	}
	for i := range items {
		if items[i].Kind != "package" || !o.omarchy || items[i].Detail != "" {
			continue
		}
		if installer, ok := setupOne(omarchyInstallers, items[i].Target); ok {
			items[i].Detail = "with Omarchy's " + installer
		}
	}
	// mise before the languages and versions it installs.
	if usesMise(file) {
		state, detail := "ok", ""
		switch {
		case o.bins["mise"]:
		case miseSource(o.system) != "":
			state, detail = "missing", miseSource(o.system)
		default:
			state, detail = "unavailable", fmt.Sprintf("no checked source for mise on %s here: install it with the system's own package manager", o.system)
		}
		items = append(items, SetupItem{"program", "mise", "mise", state, detail})
	}
	for _, l := range file.Languages {
		state, detail := "ok", ""
		switch {
		case o.languages[l]:
		case o.omarchy:
			state, detail = "missing", "omarchy-install-dev-env "+l
		default:
			state, detail = "missing", "with mise, from its settings here"
		}
		items = append(items, SetupItem{"language", l, l, state, detail})
	}
	for _, rt := range file.Runtimes {
		if o.runtimes[rt] {
			items = append(items, SetupItem{"runtime", rt, rt, "ok", ""})
		} else {
			items = append(items, SetupItem{"runtime", rt, rt, "missing", "with mise"})
		}
	}
	defaults := runtimeDefaults(file.Runtimes)
	for _, name := range sortedKeys(defaults) {
		version := defaults[name]
		if o.defaults[name] {
			items = append(items, SetupItem{"default", name, name + "@" + version, "ok", ""})
		} else {
			items = append(items, SetupItem{"default", name, name + "@" + version, "missing", fmt.Sprintf("mise's default %s: mise use --global %s@%s", name, name, version)})
		}
	}
	for _, shell := range miseActivationsFor(file, o) {
		a, ok := miseActivationNamed(shell)
		if !ok {
			continue
		}
		if o.miseActivate[shell] {
			items = append(items, SetupItem{"shell", shell, a.path, "ok", ""})
		} else {
			items = append(items, SetupItem{"shell", shell, a.path, "missing", fmt.Sprintf("mise's programs on PATH (%s)", a.path)})
		}
	}
	for _, id := range file.Flatpaks {
		ok := o.flatpaks[id]
		wantsFlatpak = wantsFlatpak || !ok
		state := "missing"
		if ok {
			state = "ok"
		}
		items = append(items, SetupItem{"flatpak", id, id, state, ""})
	}
	if wantsFlatpak && !o.flatpak && (o.system == "debian" || o.system == "arch") && !slices.ContainsFunc(items, func(i SetupItem) bool { return i.Target == "flatpak" }) {
		items = append(items, SetupItem{"package", "flatpak", "flatpak", "missing", "needed for the flatpaks"})
	}
	for _, dir := range sortedKeys(file.Repos) {
		state := "missing"
		if _, ok := o.repos[dir]; ok {
			state = "ok"
		}
		items = append(items, SetupItem{"repo", dir, file.Repos[dir], state, ""})
	}
	for _, t := range file.Tools {
		items = append(items, SetupItem{"tool", t, t, "missing", ""})
	}
	for _, name := range sortedMapKeys(file.Downloaded) {
		p := file.Downloaded[name]
		if p.Bin == "" {
			continue
		}
		switch {
		case o.bins[p.Bin]:
			items = append(items, SetupItem{"program", name, p.Bin, "ok", ""})
		case p.checkable():
			items = append(items, SetupItem{"program", name, p.Bin, "missing", p.fromRelease()})
		default:
			items = append(items, SetupItem{"program", name, p.Bin, "unavailable", p.notCheckable()})
		}
	}
	for _, path := range file.Files {
		switch {
		case o.files[path]:
			items = append(items, SetupItem{"file", path, path, "ok", ""})
		case source != device:
			items = append(items, SetupItem{"file", path, path, "missing", "copied from " + source})
		default:
			items = append(items, SetupItem{"file", path, path, "unavailable", "missing here and no other device to copy from (use --like DEVICE)"})
		}
	}
	if items == nil {
		items = []SetupItem{}
	}
	return &SetupReport{
		SchemaVersion: setupSchema, Device: device, Source: source, SetupPath: setupPath,
		SourceSystem: file.System, System: o.system, Omarchy: o.omarchy, Sudo: o.sudo,
		Items: items, Next: []string{}, Confirmed: []OfficialName{}, Notes: []string{},
		downloaded: file.Downloaded, filesOf: file.PackageFiles,
	}
}

// markTools marks each tool item ok when the device has it. lmice itself
// is the exception: a release install other than the one this controller
// runs stays missing, so apply brings it to the controller's release.
func markTools(items []SetupItem, tools []ToolState, controller string) {
	for i := range items {
		if items[i].Kind != "tool" {
			continue
		}
		var tool *ToolState
		for j := range tools {
			if tools[j].Name == items[i].Name && tools[j].State != "not-installed" {
				tool = &tools[j]
				break
			}
		}
		if tool == nil {
			continue
		}
		if here := lmiceBehind(*tool, controller); here != "" {
			items[i].Detail = fmt.Sprintf("%s here; this controller runs %s", here, controller)
		} else {
			items[i].State = "ok"
		}
	}
}

// lmiceBehind is the release of lmice a device runs when it is not the
// controller's own; "" for every other tool and for a build from source.
func lmiceBehind(tool ToolState, controller string) string {
	if tool.Name != "lmice" || !setupValidRelease(controller) {
		return ""
	}
	if here := setupReleaseVersion(tool.Binary, "lmice"); here != "" && here != controller {
		return here
	}
	return ""
}

// setupReleaseVersion is the release version (YYYY.MM.DD-COMMIT) a tool's
// real path lies in, or "".
func setupReleaseVersion(binary, name string) string {
	parts := strings.SplitN(binary, "/.local/opt/"+name+"/", 3)
	if len(parts) < 2 {
		return ""
	}
	version, _, _ := strings.Cut(parts[1], "/")
	if setupValidRelease(version) {
		return version
	}
	return ""
}

// setupValidRelease: YYYY.MM.DD-COMMIT, as lmice tools publish names a
// release.
func setupValidRelease(version string) bool {
	day, commit, ok := strings.Cut(version, "-")
	if !ok || len(day) != 10 || commit == "" || !allHex(commit) {
		return false
	}
	for i := 0; i < len(day); i++ {
		if i == 4 || i == 7 {
			if day[i] != '.' {
				return false
			}
		} else if day[i] < '0' || day[i] > '9' {
			return false
		}
	}
	return true
}

// installVersion is the version apply installs: lmice at the controller's
// own release, every other tool at its newest ("").
func (s *setupLinux) installVersion(tool string) string {
	if tool == "lmice" && setupValidRelease(s.build) {
		return s.build
	}
	return ""
}

// resolve fills in what the plan cannot know without asking the device
// again: tool states and package availability.
func (s *setupLinux) resolve(r *SetupReport, sync bool) {
	if slices.ContainsFunc(r.Items, func(i SetupItem) bool { return i.Kind == "tool" }) {
		recipes, err := toolRecipes()
		if err == nil {
			tools := toolsDevice(s.fleet, r.Device, recipes)
			markTools(r.Items, tools.Tools, s.build)
			for i := range r.Items {
				item := &r.Items[i]
				if item.Kind != "tool" || item.State != "missing" || item.Detail != "" {
					continue
				}
				switch recipe, err := setupRecipe(item.Name); {
				case err != nil:
					item.Detail = err.Error()
				case recipe.Release != "":
					item.Detail = "from its release"
				default:
					item.Detail = "built from " + recipe.Repo
				}
			}
		} else {
			for i := range r.Items {
				if r.Items[i].Kind == "tool" {
					r.Items[i].Detail = "could not check: " + err.Error()
				}
			}
		}
	}
	// On Arch a suggested name is looked up too: one in an official
	// repository needs no confirming (ADR 0143).
	arch := r.System == "arch"
	type asked struct {
		name  string
		files []string
	}
	var missing []asked
	for _, item := range r.Items {
		if setupAsked(item, arch) {
			missing = append(missing, asked{item.Target, r.filesOf[item.Name]})
		}
	}
	if len(missing) == 0 || (r.System != "arch" && r.System != "debian") {
		return
	}
	names := make([]setupLookupName, len(missing))
	anyFiles := false
	for i, m := range missing {
		names[i] = setupLookupName{m.name, m.files}
		anyFiles = anyFiles || len(m.files) > 0
	}
	// pacman's file lists first, on their own time.
	lists := ""
	if arch && anyFiles {
		_, output, away := s.run(r.Device, filesListsScript(sync), setupSyncTime)
		if away != nil {
			lists = fmt.Sprintf("files=missing\nlists=%s\n", away.detail)
		} else {
			lists = output
		}
	}
	files := false
	for _, line := range rustLines(lists) {
		if line == "files=there" || line == "files=synced" {
			files = true
		}
	}
	list := "apt-cache pkgnames"
	if arch {
		list = "true"
	}
	script := availabilityScript(r.System, list, names, files)
	_, output, away := s.run(r.Device, script, setupLookupTime)
	switch {
	case away != nil:
		first := strings.SplitN(away.detail, "\n", 2)[0]
		if away.detail == "" {
			first = "no answer"
		}
		output = fmt.Sprintf("cut=the lookup failed: %s\n", first)
	case !slices.Contains(rustLines(output), "lookup=done"):
		output = fmt.Sprintf("%s\ncut=the lookup did not finish within %d s\n", output, int(setupLookupTime.Seconds()))
	}
	judgeAvailability(r, lists+output)
}

// setupAsked: a package the lookup asks about.
func setupAsked(item SetupItem, arch bool) bool {
	return item.Kind == "package" && (item.State == "missing" || arch && item.State == "review")
}

// filesListsScript makes sure pacman's file lists are there.
func filesListsScript(sync bool) string {
	n := 0
	if sync {
		n = 1
	}
	return fmt.Sprintf("if ls \"${LMICE_ROOT:-}\"/var/lib/pacman/sync/*.files >/dev/null 2>&1; then echo files=there\n"+
		"elif [ %d = 1 ] && sudo -n pacman -Fy >/dev/null 2>&1 </dev/null; then echo files=synced\n"+
		"else echo files=missing; fi\n", n)
}

// nameDistance is the edit distance between two names (Levenshtein).
func nameDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 0; i < len(a); i++ {
		last := row[0]
		row[0] = i + 1
		for j := 0; j < len(b); j++ {
			here := row[j+1]
			cost := 0
			if a[i] != b[j] {
				cost = 1
			}
			row[j+1] = min(last+cost, row[j]+1, here+1)
			last = here
		}
	}
	return row[len(b)]
}

// debianAlternativeSuffixes are Debian's suffixes of a program's variant
// that update-alternatives points the plain name at.
var debianAlternativeSuffixes = []string{"-posix", "-win32"}

// lookupFiles are the file names looked up for a package: those saved,
// then each one's name without a Debian alternative's suffix.
func lookupFiles(files []string) []string {
	names := append([]string{}, files...)
	for _, f := range files {
		for _, suffix := range debianAlternativeSuffixes {
			if plain, ok := strings.CutSuffix(f, suffix); ok {
				if validSetupFileName(plain) && !slices.Contains(names, plain) {
					names = append(names, plain)
				}
				break
			}
		}
	}
	return names
}

// byFiles is Arch's own name for a package no official repository has by
// its name: the official package that ships the most of files; a tie goes
// to the name closest to Debian's. The package, its repositories and the
// files it ships when one is left; else the packages still tied.
func byFiles(name string, files []string, has map[string][]string) (string, []string, []string, []string) {
	type ships struct{ repos, files map[string]bool }
	packages := map[string]*ships{}
	for _, f := range files {
		for _, owner := range has[f] {
			repo, pkg, ok := strings.Cut(owner, "/")
			if !ok || !slices.Contains(setupFilesRepos, repo) {
				continue
			}
			if packages[pkg] == nil {
				packages[pkg] = &ships{map[string]bool{}, map[string]bool{}}
			}
			packages[pkg].repos[repo] = true
			packages[pkg].files[f] = true
		}
	}
	most := 0
	for _, p := range packages {
		most = max(most, len(p.files))
	}
	var best []string
	for _, pkg := range sortedMapKeys(packages) {
		if len(packages[pkg].files) == most && most > 0 {
			best = append(best, pkg)
		}
	}
	closest := -1
	for _, pkg := range best {
		if d := nameDistance(name, pkg); closest < 0 || d < closest {
			closest = d
		}
	}
	var left []string
	for _, pkg := range best {
		if nameDistance(name, pkg) == closest {
			left = append(left, pkg)
		}
	}
	if len(left) == 1 {
		return left[0], setOf(packages[left[0]].repos), setOf(packages[left[0]].files), nil
	}
	var tied []string
	for _, pkg := range left {
		for _, repo := range setOf(packages[pkg].repos) {
			tied = append(tied, repo+"/"+pkg)
		}
	}
	return "", nil, nil, tied
}

// judgeAvailability judges the packages of r by the availability script's
// answer: on Arch only Arch's and Omarchy's repositories count, and a
// suggested name found there is confirmed with its repository and
// packager; a name none has is looked for by its files, and the one
// official package that ships them is confirmed the same way.
func judgeAvailability(r *SetupReport, output string) {
	arch := r.System == "arch"
	lines := rustLines(output)
	type place struct{ place, repo, packager string }
	found := map[string]place{}
	has := map[string][]string{}
	type packager struct{ repo, packager string }
	packagers := map[string]packager{}
	fileLists := ""
	fileListsSeen := false
	cut, cutSeen := "", false
	namesDone := false
	for _, line := range lines {
		if v, ok := strings.CutPrefix(line, "avail="); ok {
			parts := strings.SplitN(v, "|", 4)
			if len(parts) >= 2 {
				p := place{place: parts[1]}
				if len(parts) > 2 {
					p.repo = parts[2]
				}
				if len(parts) > 3 {
					p.packager = parts[3]
				}
				found[parts[0]] = p
			}
		}
		if v, ok := strings.CutPrefix(line, "has="); ok {
			if file, owner, ok := strings.Cut(v, "|"); ok {
				has[file] = append(has[file], strings.TrimSpace(owner))
			}
		}
		if v, ok := strings.CutPrefix(line, "si="); ok {
			parts := strings.SplitN(v, "|", 3)
			if len(parts) >= 2 {
				p := packager{repo: parts[1]}
				if len(parts) > 2 {
					p.packager = parts[2]
				}
				// The first of a name stays, as a Rust map built from an
				// iterator keeps the last; pacman -Si lists each once.
				packagers[parts[0]] = p
			}
		}
		if v, ok := strings.CutPrefix(line, "files="); ok && !fileListsSeen {
			fileLists, fileListsSeen = v, true
		}
		if v, ok := strings.CutPrefix(line, "cut="); ok && !cutSeen {
			cut, cutSeen = v, true
		}
		if line == "names=done" {
			namesDone = true
		}
	}
	if fileLists == "synced" {
		r.Notes = append(r.Notes, "pacman's file lists synced (sudo pacman -Fy: read-only package metadata from the official mirrors), to find Arch's names by the packages' files")
	}
	var confirmed []OfficialName
	unsearched := false
	var unreached []string
	for i := range r.Items {
		item := &r.Items[i]
		if !setupAsked(*item, arch) {
			continue
		}
		f, ok := found[item.Target]
		if !ok {
			if cutSeen {
				unreached = append(unreached, item.Name)
				item.Detail = "not looked up: " + cut
			}
			continue
		}
		review := item.State == "review"
		downloaded, isDownloaded := r.downloaded[item.Name]
		switch {
		case f.place == "repo" && f.repo == "":
		case f.place == "repo" && !slices.Contains(setupOfficialRepos, f.repo):
			item.State = "unavailable"
			item.Detail = fmt.Sprintf("only in the %s repository, which is neither Arch's nor Omarchy's: not installed (ADR 0143)", f.repo)
		case f.place == "repo":
			from := fmt.Sprintf("in %s, packaged by %s", f.repo, f.packager)
			item.State = "missing"
			if review {
				confirmed = append(confirmed, OfficialName{item.Name, item.Target, f.repo, f.packager})
			}
			switch {
			case review:
				item.Detail = from + ": an official package, confirmed automatically"
			case item.Detail == "":
				item.Detail = from
			default:
				item.Detail = item.Detail + "; " + from
			}
		case isDownloaded:
			_, kindErr := releaseKind(downloaded.URL, r.System)
			switch {
			case kindErr == nil && downloaded.checkable():
				item.Target = downloaded.URL
				item.Detail = downloaded.fromRelease()
			case kindErr != nil && downloaded.checkable():
				item.State = "unavailable"
				item.Detail = kindErr.Error()
			default:
				version := ""
				if downloaded.Version != "" {
					version = fmt.Sprintf(" (%s)", downloaded.Version)
				}
				item.State = "unavailable"
				item.Detail = fmt.Sprintf("installed on %s from a downloaded package file%s, which no package source offers: %s", r.Source, version, downloaded.notCheckable())
			}
		case arch:
			item.State = "unavailable"
			files := r.filesOf[item.Name]
			var searched []string
			for _, f := range lookupFiles(files) {
				if validSetupFileName(f) {
					searched = append(searched, f)
				}
			}
			pkg, repos, shipped, tied := byFiles(item.Name, searched, has)
			switch {
			case pkg != "" && packagers[pkg] != (packager{}) && !slices.Contains(setupOfficialRepos, packagers[pkg].repo):
				item.Detail = fmt.Sprintf("%s ships its files, but pacman would install it from the %s repository, which is neither Arch's nor Omarchy's: not installed (ADR 0143)", pkg, packagers[pkg].repo)
			case pkg == "claude-desktop" && r.Omarchy:
				item.Target, item.Detail = pkg, omarchyClaudeAction
			case pkg != "":
				repo, who := repos[0], ""
				if p, ok := packagers[pkg]; ok {
					repo, who = p.repo, p.packager
				}
				if who == "" {
					who = "an unknown packager"
				}
				item.State = "missing"
				item.Detail = fmt.Sprintf("no package of this name here; %s ships its files (%s): in %s, packaged by %s: an official package, confirmed automatically", pkg, strings.Join(shipped, ", "), repo, who)
				confirmed = append(confirmed, OfficialName{item.Name, pkg, repo, who})
				item.Target = pkg
			case len(tied) > 1:
				item.Detail = fmt.Sprintf("%s; its files (%s) are in several official packages here, as many in each and their names as close: %s (none confirmed; lmice setup confirm %s=NAME --for arch picks one)", setupNotOfficial, strings.Join(files, ", "), strings.Join(tied, ", "), item.Name)
			case len(files) > 0 && cutSeen && namesDone:
				unreached = append(unreached, item.Name)
				item.Detail = fmt.Sprintf("%s; its files (%s) were not looked up: %s", setupNotOfficial, strings.Join(files, ", "), cut)
			case len(files) > 0 && fileLists == "missing":
				item.Detail = fmt.Sprintf("%s; its files (%s) were not looked up: pacman's file lists are not synced here (apply syncs them with passwordless sudo: sudo pacman -Fy, read-only package metadata from the official mirrors)", setupNotOfficial, strings.Join(files, ", "))
			case len(files) > 0:
				item.Detail = fmt.Sprintf("%s; no official package ships its files (%s)", setupNotOfficial, strings.Join(files, ", "))
			default:
				unsearched = true
				item.Detail = setupNotOfficial
			}
		default:
			item.State = "unavailable"
			item.Detail = fmt.Sprintf("not in the package sources here; add a [rename.%s] entry, skip it, or add its source", r.System)
		}
	}
	if unsearched && len(r.filesOf) == 0 && r.SourceSystem == "debian" {
		r.Notes = append(r.Notes, fmt.Sprintf("the setup file of %s names no package's files, so Arch's own names were not looked for by them: lmice setup save --device %s -y records them", r.Source, r.Source))
	}
	if cutSeen && len(unreached) > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("not looked up (%s): %s", cut, strings.Join(unreached, ", ")))
	}
	r.Confirmed = append(r.Confirmed, confirmed...)
}

// setupLookupName is one package the availability script asks about, with
// its files.
type setupLookupName struct {
	name  string
	files []string
}

// availabilityScript says where each package comes from: on Arch
// avail=NAME|repo|REPOSITORY|PACKAGER from pacman's own sync databases
// (nothing downloaded, the AUR never asked), on Debian avail=NAME|repo from
// the names apt offers; avail=NAME|none where none has it. On Arch a name
// none has is looked for by its files when pacman's file lists are there:
// has=FILE|REPO/PACKAGE, then si=PACKAGE|REPOSITORY|PACKAGER. names=done
// follows the names, lookup=done ends the answer.
func availabilityScript(system, list string, names []setupLookupName, files bool) string {
	var valid []setupLookupName
	for _, n := range names {
		if validSetupPackage(n.name) {
			valid = append(valid, n)
		}
	}
	plain := make([]string, len(valid))
	for i, n := range valid {
		plain[i] = n.name
	}
	if system != "arch" {
		return fmt.Sprintf("export LC_ALL=C; t=$(mktemp) || exit 1; %s 2>/dev/null | sort -u > \"$t\"\n"+
			"while IFS= read -r n; do [ -n \"$n\" ] || continue\n"+
			"if grep -qxF -- \"${n%%%%:*}\" \"$t\"; then echo \"avail=$n|repo\"; else echo \"avail=$n|none\"; fi\n"+
			"done <<'%s'\n%s\n%s\nrm -f \"$t\"\necho names=done\necho lookup=done\n", list, setupEnd, strings.Join(plain, "\n"), setupEnd)
	}
	lines := make([]string, len(valid))
	anyFiles := false
	for i, n := range valid {
		var fs []string
		for _, f := range lookupFiles(n.files) {
			if validSetupFileName(f) {
				fs = append(fs, f)
			}
		}
		lines[i] = n.name + "|" + strings.Join(fs, " ")
		anyFiles = anyFiles || len(n.files) > 0
	}
	byFilesPart := ""
	if files && anyFiles {
		byFilesPart = `while IFS='|' read -r n fs; do grep -qF "avail=$n|repo|" "$t/found" || printf '%s\n' $fs; done <<'` + setupEnd + `' | sort -u > "$t/files"
` + strings.Join(lines, "\n") + `
` + setupEnd + `
if [ -s "$t/files" ]; then
  pacman -F --machinereadable -- $(cat "$t/files") 2>/dev/null </dev/null | tr '\000' '|' | awk -F'|' 'NF >= 4 { n = split($4, p, "/"); if (p[n] != "") print "has=" p[n] "|" $1 "/" $2 }' | sort -u > "$t/has"
  cat "$t/has"
  owners=$(sed 's#^.*|[^/]*/##' "$t/has" | sort -u)
  [ -z "$owners" ] || pacman -Si -- $owners 2>/dev/null </dev/null | info si '|'
fi
`
	}
	return `export LC_ALL=C; set -f; t=$(mktemp -d) || exit 1
info() { awk -v tag="$1" -v mid="$2" 'BEGIN { RS = ""; FS = "\n" } { r = n = p = ""; for (i = 1; i <= NF; i++) { k = $i; sub(/ *:.*/, "", k); v = $i; sub(/^[^:]*: */, "", v); if (k == "Repository") r = v; else if (k == "Name") n = v; else if (k == "Packager") p = v } if (n != "" && !(n in seen)) { seen[n] = 1; print tag "=" n mid r "|" p } }'; }
names=$(cat <<'` + setupEnd + `'
` + strings.Join(plain, "\n") + `
` + setupEnd + `
)
pacman -Si -- $names 2>/dev/null </dev/null | info avail '|repo|' > "$t/found"
cat "$t/found"
for n in $names; do grep -qF "avail=$n|" "$t/found" || echo "avail=$n|none"; done
echo names=done
` + byFilesPart + `echo lookup=done
rm -rf "$t"
`
}

// releaseKind is how a release file is installed here, by its name: a
// .deb on Debian, a .pkg.tar.zst or .pkg.tar.xz on Arch.
func releaseKind(url, system string) (string, error) {
	file := setupReleaseFile(url)
	switch {
	case system == "debian" && strings.HasSuffix(file, ".deb"):
		return "deb", nil
	case system == "arch" && (strings.HasSuffix(file, ".pkg.tar.zst") || strings.HasSuffix(file, ".pkg.tar.xz")):
		return "pacman", nil
	}
	return "", fmt.Errorf("%s is no package %s installs (a .deb on Debian, a .pkg.tar.zst on Arch)", url, system)
}

// setupReleaseFile is the release file's own name, for the download: the
// address's last part without its query, "download" when that is no plain
// file name.
func setupReleaseFile(url string) string {
	path := url
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	name := path[strings.LastIndex(path, "/")+1:]
	if validBin(name) {
		return name
	}
	return "download"
}

// finish counts the items and says the report's line.
func finishSetup(r *SetupReport) {
	var c SetupCounts
	for _, item := range r.Items {
		switch item.State {
		case "ok":
			c.OK++
		case "missing":
			c.Missing++
		case "unavailable":
			c.Unavailable++
		case "review":
			c.Review++
		case "skipped":
			c.Skipped++
		case "added":
			c.Added++
		default:
			c.Failed++
		}
	}
	whose := "its own setup"
	if r.Source != r.Device {
		whose = "the setup of " + r.Source
	}
	switch {
	case r.Executed:
		r.Detail = fmt.Sprintf("%s: %d added, %d failed, %d already there (%s)", r.Device, c.Added, c.Failed, c.OK, whose)
	case c.Missing == 0 && c.Unavailable == 0 && c.Review == 0:
		r.Detail = fmt.Sprintf("%s matches %s", r.Device, whose)
	default:
		r.Detail = fmt.Sprintf("%s: %d to add, %d to confirm first, %d can't be added (%s)", r.Device, c.Missing, c.Review, c.Unavailable, whose)
	}
	r.Counts = c
}

// check is the plan with availability filled in: what lmice setup shows.
func (s *setupLinux) check(device, like string) (*SetupReport, error) {
	source := cmpOr(like, device)
	file, path, err := s.load(source)
	if err != nil {
		return nil, err
	}
	o, err := s.observe(device, file.Files, setupPrograms(file))
	if err != nil {
		return nil, err
	}
	r := setupPlan(device, source, path, file, o)
	s.resolve(r, false)
	finishSetup(r)
	return r, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// confirmCommand is the one command that confirms every suggested name of
// this report in the source's setup file; "" when nothing waits.
func (r *SetupReport) confirmCommand() string {
	var names []string
	for _, item := range r.Items {
		if item.State != "review" {
			continue
		}
		if item.Target == "" || item.Target == item.Name {
			names = append(names, item.Name)
		} else {
			names = append(names, item.Name+"="+item.Target)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("lmice setup confirm %s --for %s -d %s", strings.Join(names, " "), r.System, r.Source)
}

// ---------------------------------------------------------------- save

// packageFilesScript names each Debian package's main files (pf=PACKAGE|
// PATH), from dpkg's own lists: its programs (each by the name a Debian
// alternative gives it where one points at it), then its units, then its
// shared libraries by soname. A package with none of these gives those of
// the packages it depends on that are built from the same source or named
// PACKAGE-..., else up to five of its other files.
func packageFilesScript(packages []string) string {
	return `export LC_ALL=C; R="${LMICE_ROOT:-}"; a=$(mktemp) || exit 1
for l in "$R"/usr/bin/* "$R"/usr/sbin/*; do
  [ -L "$l" ] || continue
  case "$(readlink "$l")" in "$R"/etc/alternatives/*|/etc/alternatives/*) printf '%s|%s\n' "$(readlink -f "$l")" "${l##*/}" ;; esac
done > "$a" 2>/dev/null
main() {
  l=$(dpkg -L "$1" 2>/dev/null </dev/null)
  printf '%s\n' "$l" | grep -E '^(/usr)?/s?bin/[^/]+$' | while IFS= read -r f; do
    n=$(awk -F'|' -v r="$(readlink -f "$R$f")" '$1 == r { print "/usr/bin/" $2 }' "$a")
    if [ -n "$n" ]; then printf '%s\n' "$n"; else echo "$f"; fi
  done
  printf '%s\n' "$l" | grep -E '/systemd/(system|user)/[^/]+\.(service|socket|timer)$'
  printf '%s\n' "$l" | grep -E '/lib/(.*/)?[^/]+\.so(\.[0-9]+)*$' | sed 's/\(\.so\.[0-9]*\)\..*$/\1/'
}
other() { dpkg -L "$1" 2>/dev/null </dev/null | grep -vE '^/usr/share/(doc|doc-base|man|info|lintian|bug|locale|menu|pixmaps|icons|applications)/|^/etc/|^/usr/(lib|include|libexec)/[^/]*-linux-gnu[^/]*/' | while IFS= read -r f; do [ -f "$R$f" ] && [ ! -L "$R$f" ] && echo "$f"; done | head -n 5; }
src() { dpkg-query -W -f='${source:Package}' "$1" 2>/dev/null </dev/null; }
while IFS= read -r p; do [ -n "$p" ] || continue
  m=$(main "$p")
  if [ -z "$m" ]; then
    s=$(src "$p")
    for d in $(dpkg-query -W -f='${Depends}' "$p" 2>/dev/null </dev/null | tr ',|' '\n\n' | sed 's/^ *//; s/[ (:].*//'); do
      case "$d" in "$p"-*) ;; *) [ -n "$s" ] && [ "$(src "$d")" = "$s" ] || continue ;; esac
      m="$m
$(main "$d")"
    done
  fi
  printf '%s\n' "$m" | grep -q . || m=$(other "$p")
  printf '%s\n' "$m" | while IFS= read -r f; do [ -n "$f" ] && echo "pf=$p|$f"; done
done <<'` + setupEnd + `'
` + strings.Join(packages, "\n") + `
` + setupEnd + `
rm -f "$a"
`
}

// parsePackageFiles: each package's file names (no folder), each once, at
// most setupFilesMax.
func parsePackageFiles(output string) map[string][]string {
	files := map[string][]string{}
	for _, line := range rustLines(output) {
		value, ok := strings.CutPrefix(line, "pf=")
		if !ok {
			continue
		}
		pkg, path, ok := strings.Cut(value, "|")
		if !ok {
			continue
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if !validSetupPackage(pkg) || !validSetupFileName(name) {
			continue
		}
		if names := files[pkg]; !slices.Contains(names, name) && len(names) < setupFilesMax {
			files[pkg] = append(names, name)
		}
	}
	return files
}

// packageFiles are the main files of packages on a Debian device; none on
// another system, or when dpkg could not be read.
func (s *setupLinux) packageFiles(device, system string, packages []string) map[string][]string {
	if system != "debian" || len(packages) == 0 {
		return map[string][]string{}
	}
	_, output, away := s.run(device, packageFilesScript(packages), setupProbeTime)
	if away != nil {
		return map[string][]string{}
	}
	return parsePackageFiles(output)
}

// writeSetup writes a setup file on its device and its copy on the release
// host, each keeping the file it replaces (.bak-DATE, the newest three).
func (s *setupLinux) writeSetup(device, contents string) (error, error) {
	write := func(host, path string) error {
		script := fmt.Sprintf("set -e; f=%s; mkdir -p \"$(dirname \"$f\")\"\n"+
			"if [ -f \"$f\" ]; then cp -p \"$f\" \"$f.bak-$(date +%%Y%%m%%d-%%H%%M%%S)\"; ls -1t \"$f\".bak-* 2>/dev/null | tail -n +4 | while IFS= read -r old; do rm -f -- \"$old\"; done; fi\n"+
			"cat > \"$f.new\" <<'%s'\n%s%s\n"+
			"mv \"$f.new\" \"$f\"; echo saved\n", shellPath(path), setupEnd, contents, setupEnd)
		ok, output, away := s.run(host, script, setupProbeTime)
		switch {
		case away != nil:
			return fmt.Errorf("%s: %s", host, away.detail)
		case !ok:
			return fmt.Errorf("%s: %s", host, strings.TrimSpace(output))
		}
		return nil
	}
	return write(device, setupFilePath), write(s.hub, setupHubDir+"/"+device+".toml")
}

// downloadedNow are the packages saved as downloaded: those asked for by
// name that no source offers, with their version now; a source, release
// and checksum the owner wrote stay, else the package's own homepage. A
// program the owner listed (bin) stays as written.
func downloadedNow(o setupObserved, previous *LinuxSetup) map[string]SetupDownloaded {
	saved := map[string]SetupDownloaded{}
	for _, name := range sortedMapKeys(o.local) {
		if !o.userPackages[name] {
			continue
		}
		version, homepage := o.local[name][0], o.local[name][1]
		var kept SetupDownloaded
		if previous != nil {
			if d, ok := previous.Downloaded[name]; ok && d.Bin == "" {
				kept = d
			}
		}
		if !(strings.HasPrefix(homepage, "https://") || strings.HasPrefix(homepage, "http://")) || strings.ContainsFunc(homepage, setupSpaceOrControl) {
			homepage = ""
		}
		source := kept.Source
		if source == "" {
			source = homepage
		}
		kept.Version, kept.Source = version, source
		saved[name] = kept
	}
	if previous != nil {
		for _, name := range sortedMapKeys(previous.Downloaded) {
			if p := previous.Downloaded[name]; p.Bin != "" {
				if _, ok := saved[name]; !ok {
					saved[name] = p
				}
			}
		}
	}
	return saved
}

// save plans (and with execute writes) the device's setup file. Hand
// edits to skip, rename and files in an existing file are kept.
func (s *setupLinux) save(device string, execute bool) (*SetupSaveReport, error) {
	var previous *LinuxSetup
	if p, origin, err := s.load(device); err == nil && strings.HasPrefix(origin, device+":") {
		previous = &p
	}
	candidates := append([]string{}, setupDefaultFiles...)
	if previous != nil {
		candidates = append(candidates, previous.Files...)
	}
	o, err := s.observe(device, candidates, nil)
	if err != nil {
		return nil, err
	}
	recipes, err := toolRecipes()
	if err != nil {
		return nil, err
	}
	var tools []string
	report := toolsDevice(s.fleet, device, recipes)
	for _, t := range report.Tools {
		if t.State != "not-installed" {
			tools = append(tools, t.Name)
		}
	}
	files := map[string]bool{}
	for f := range o.files {
		files[f] = true
	}
	if previous != nil {
		// A file listed by hand stays listed even while it is missing here.
		for _, f := range previous.Files {
			files[f] = true
		}
	}
	userPackages := setOf(o.userPackages)
	setup := LinuxSetup{
		Device: device, Saved: o.date, System: o.system,
		Packages: userPackages, Languages: setOf(o.languages), Runtimes: setOf(o.runtimes),
		MiseActivate: setOf(o.miseActivate), Flatpaks: setOf(o.flatpaks), Tools: tools,
		Files: setOf(files), Repos: o.repos, Downloaded: downloadedNow(o, previous),
	}
	if previous != nil {
		setup.Skip, setup.Rename = previous.Skip, previous.Rename
	}
	pf := s.packageFiles(device, o.system, userPackages)
	if previous != nil && len(pf) == 0 {
		// dpkg not read this time: the files saved before stay.
		pf = previous.PackageFiles
	}
	setup.PackageFiles = pf
	if err := validateSetup(setup); err != nil {
		return nil, err
	}
	contents := renderSetup(setup)
	r := &SetupSaveReport{
		SchemaVersion: setupSaveSchema, Device: device,
		Path: device + ":" + setupFilePath, HubCopy: s.hub + ":" + setupHubDir + "/" + device + ".toml",
		Executed: execute, System: setup.System,
		Packages: len(setup.Packages), Flatpaks: len(setup.Flatpaks), Tools: len(setup.Tools), Repos: len(setup.Repos), Files: len(setup.Files),
		KeptEdits: previous != nil,
		Detail:    fmt.Sprintf("write the setup file of %s and keep a copy on %s", device, s.hub),
		contents:  contents,
	}
	if !execute {
		return r, nil
	}
	own, copied := s.writeSetup(device, contents)
	success := own == nil
	r.Success = &success
	switch {
	case own == nil && copied == nil:
		r.Detail = fmt.Sprintf("saved on %s, copy on %s", device, s.hub)
	case own == nil:
		r.Detail = fmt.Sprintf("saved on %s; the copy on %s failed: %v", device, s.hub, copied)
	default:
		r.Detail = fmt.Sprintf("saving failed: %v", own)
	}
	return r, nil
}

// ---------------------------------------------------------------- confirm

// confirmEntries is what words (NAME takes the suggestion, NAME=TARGET
// names it) confirm in setup for system. Refused: a name the setup file
// does not list, one with no suggestion, an invalid target.
func confirmEntries(setup LinuxSetup, system string, words []string) ([]SetupConfirmed, []string, error) {
	if system != "debian" && system != "arch" {
		return nil, nil, fmt.Errorf("--for takes debian or arch, not %q", system)
	}
	if setup.System == system {
		return nil, nil, fmt.Errorf("the setup of %s is written for %s already: its names need no confirming there", setup.Device, system)
	}
	if len(words) == 0 {
		return nil, nil, errors.New("name the packages to confirm (as the move or `lmice setup apply -n` lists them)")
	}
	rename := setup.Rename[system]
	confirmed, already := []SetupConfirmed{}, []string{}
	for _, word := range words {
		name, given, hasGiven := strings.Cut(word, "=")
		if !validSetupPackage(name) || !slices.Contains(setup.Packages, name) {
			return nil, nil, fmt.Errorf("%q is not a package in the setup of %s", name, setup.Device)
		}
		var target string
		t := translate(name, setup.System, system, false, nil)
		switch {
		case hasGiven && strings.HasPrefix(given, "aur/"):
			return nil, nil, fmt.Errorf("%s=%s: lmice installs nothing from the AUR (ADR 0143); use the vendor's signed release, a container, a verified Flathub app, or skip it (%s=\"\" in [rename.%s])", name, given, name, system)
		case hasGiven && validTargetPackage(given):
			target = given
		case hasGiven:
			return nil, nil, fmt.Errorf("invalid package name %q for %s", given, name)
		case t.kind == "review":
			target = t.target
		case t.kind == "install":
			already = append(already, fmt.Sprintf("%s (%s, trusted already)", name, t.target))
			continue
		default:
			return nil, nil, fmt.Errorf("%s has no name to confirm on %s (%s); give one: %s=NAME", name, system, t.why, name)
		}
		if was, ok := rename[name]; ok && was == target {
			already = append(already, fmt.Sprintf("%s (%s, confirmed already)", name, target))
			continue
		}
		confirmed = append(confirmed, SetupConfirmed{name, target})
	}
	return confirmed, already, nil
}

// confirm plans (and with execute writes) the confirmed names into the
// setup file of device: on the device and its copy on the release host (a
// device that is gone keeps only the copy, which apply reads then).
func (s *setupLinux) confirm(device, system string, words []string, execute bool) (*SetupConfirmReport, error) {
	setup, origin, err := s.load(device)
	if err != nil {
		return nil, err
	}
	confirmed, already, err := confirmEntries(setup, system, words)
	if err != nil {
		return nil, err
	}
	entries := make([]string, len(confirmed))
	for i, c := range confirmed {
		entries[i] = fmt.Sprintf("%q = %q", c.Name, c.Target)
	}
	r := &SetupConfirmReport{
		SchemaVersion: setupConfirmSchema, Device: device, System: system,
		Path: device + ":" + setupFilePath, HubCopy: s.hub + ":" + setupHubDir + "/" + device + ".toml",
		Executed: execute, Confirmed: confirmed, Already: already,
		Detail: fmt.Sprintf("write %s into [rename.%s] of the setup of %s (read from %s) and its copy on %s", strings.Join(entries, ", "), system, device, origin, s.hub),
	}
	if len(confirmed) == 0 {
		yes := true
		r.Success = &yes
		r.Detail = fmt.Sprintf("nothing to confirm for %s in the setup of %s", system, device)
		return r, nil
	}
	if !execute {
		return r, nil
	}
	if setup.Rename == nil {
		setup.Rename = map[string]map[string]string{}
	}
	if setup.Rename[system] == nil {
		setup.Rename[system] = map[string]string{}
	}
	for _, c := range confirmed {
		setup.Rename[system][c.Name] = c.Target
	}
	if err := validateSetup(setup); err != nil {
		return nil, err
	}
	own, copied := s.writeSetup(device, renderSetup(setup))
	// Apply reads the device's own file first, the copy when it is gone.
	fromCopy := !strings.HasPrefix(origin, device+":")
	success := copied == nil && (own == nil || fromCopy)
	r.Success = &success
	switch {
	case own == nil && copied == nil:
		r.Detail = fmt.Sprintf("confirmed in the setup of %s, copy on %s", device, s.hub)
	case own != nil && copied == nil && fromCopy:
		r.Detail = fmt.Sprintf("confirmed in the copy on %s (%s is not reachable)", s.hub, device)
	case own == nil:
		r.Detail = fmt.Sprintf("confirmed on %s, but the copy on %s failed, so a move after %s is gone would not see it: %v", device, s.hub, device, copied)
	default:
		r.Detail = fmt.Sprintf("confirming failed: %v", own)
	}
	return r, nil
}

// ---------------------------------------------------------------- text

var setupKinds = [][2]string{
	{"package", "packages"}, {"language", "languages"}, {"runtime", "runtimes"}, {"shell", "shell"},
	{"flatpak", "flatpaks"}, {"repo", "repos"}, {"tool", "tools"}, {"program", "programs"}, {"file", "files"},
}

func textSetup(r *SetupReport, this string) string {
	omarchy := ""
	if r.Omarchy {
		omarchy = " (Omarchy)"
	}
	lines := []string{r.Detail, fmt.Sprintf("  setup file %s (%s); %s is %s%s", r.SetupPath, r.SourceSystem, r.Device, r.System, omarchy)}
	for _, kl := range setupKinds {
		var items []SetupItem
		for _, item := range r.Items {
			if item.Kind == kl[0] {
				items = append(items, item)
			}
		}
		if len(items) == 0 {
			continue
		}
		ok := 0
		for _, item := range items {
			if item.State == "ok" {
				ok++
			}
		}
		lines = append(lines, fmt.Sprintf("  %-9s %d of %d in place", kl[1], ok, len(items)))
		for _, state := range []string{"added", "missing", "failed", "review", "unavailable"} {
			byDetail := map[string][]string{}
			for _, item := range items {
				if item.State != state {
					continue
				}
				name := item.Name
				if kl[0] == "package" && item.Target != item.Name && item.Target != "" && !strings.HasPrefix(item.Target, "https://") {
					name = fmt.Sprintf("%s (%s)", item.Name, item.Target)
				}
				byDetail[item.Detail] = append(byDetail[item.Detail], name)
			}
			for _, detail := range sortedMapKeys(byDetail) {
				suffix := ""
				if detail != "" {
					suffix = " - " + detail
				}
				lines = append(lines, fmt.Sprintf("    %s: %s%s", state, strings.Join(byDetail[detail], ", "), suffix))
			}
		}
		skipped := map[string]int{}
		for _, item := range items {
			if item.State == "skipped" {
				skipped[item.Detail]++
			}
		}
		if len(skipped) > 0 {
			var parts []string
			for _, reason := range sortedMapKeys(skipped) {
				parts = append(parts, fmt.Sprintf("%d %s", skipped[reason], reason))
			}
			lines = append(lines, "    skipped: "+strings.Join(parts, "; "))
		}
	}
	if len(r.Confirmed) > 0 {
		lines = append(lines, "  Confirmed by lmice in the official repositories:")
		for _, c := range r.Confirmed {
			lines = append(lines, fmt.Sprintf("    %s → %s (%s, %s)", c.Name, c.Target, c.Repo, c.Packager))
		}
	}
	for _, note := range r.Notes {
		lines = append(lines, "  Note: "+note)
	}
	if command := r.confirmCommand(); command != "" {
		lines = append(lines, fmt.Sprintf("  To confirm: apply never installs a suggested name. Confirm the ones you trust once (kept in [rename.%s] of %s and its copy on the release host), or list them under skip:", r.System, r.SetupPath))
		lines = append(lines, "    "+command)
	}
	if len(r.Next) > 0 {
		lines = append(lines, "  Run by hand:")
		for _, line := range r.Next {
			lines = append(lines, "    "+line)
		}
	} else if !r.Executed && r.Counts.Missing > 0 {
		command := "lmice setup apply"
		if r.Device != this {
			command += " --device " + r.Device
		}
		if r.Source != r.Device {
			command += " --like " + r.Source
		}
		lines = append(lines, "  Add them: "+command)
	}
	return strings.Join(lines, "\n")
}

func textSetupSave(r *SetupSaveReport) string {
	first := r.Detail
	if r.Success == nil {
		first = "Would " + r.Detail + "."
	}
	kept := ""
	if r.KeptEdits {
		kept = "; your skip, files and rename kept"
	}
	lines := []string{first, fmt.Sprintf("  %s (%s): %d packages, %d flatpaks, %d tools, %d repositories, %d files%s", r.Path, r.System, r.Packages, r.Flatpaks, r.Tools, r.Repos, r.Files, kept)}
	if r.Success == nil {
		lines = append(lines, "", strings.TrimRight(r.contents, " \t\n\r"))
	}
	return strings.Join(lines, "\n")
}

func textSetupConfirm(r *SetupConfirmReport) string {
	first := r.Detail
	if r.Success == nil {
		first = "Would " + r.Detail + "."
	}
	lines := []string{first}
	for _, c := range r.Confirmed {
		lines = append(lines, fmt.Sprintf("  [rename.%s] %q = %q", r.System, c.Name, c.Target))
	}
	if len(r.Already) > 0 {
		lines = append(lines, "  already: "+strings.Join(r.Already, ", "))
	}
	return strings.Join(lines, "\n")
}

// setupEmit writes a report as -o json or its text, with a newline.
func setupEmit(opts cli.Options, out io.Writer, value any, text string) error {
	if opts.JSON {
		return cli.WriteJSON(out, value)
	}
	_, err := io.WriteString(out, text+"\n")
	return err
}
