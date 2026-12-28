package main

// `lmice fleet join NAME --target USER@HOST [--via D] [--install-packages]`:
// make a freshly installed device ready to receive work (or be managed, when
// plain Windows, read-only site, or data = "local").
//
// Composes fleet add, key enrollment, SSH mesh reconciliation, package and
// free-space probe, matching lmice binary installation into
// ~/.local/opt/lmice/VERSION/bin (linked from ~/.local/bin, never a second
// copy beside /usr/bin/lmice), endpoint verification, hardware snapshot, and
// fleet defaults (sleep, screen, Windows debloat and virtual display).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	joinSchema         = "linuxmice.fleet.join.v1"
	joinProbeTimeout   = 60 * time.Second
	joinInstallTimeout = 30 * time.Minute
	joinLowSpaceKB     = 2 * 1024 * 1024
	joinStagedSet      = ".local/opt/lmice/join-new"
	packagedBinDir     = "/usr/bin"
)

var joinRequiredPackages = []string{"git", "rsync"}

const joinProbeScript = `
echo "uname=$(uname -sm)"
if [ -r /etc/os-release ]; then (. /etc/os-release; echo "os_id=${ID:-}"; echo "os_version=${VERSION_ID:-}"; echo "os_name=${PRETTY_NAME:-}"); fi
for tool in git rsync; do if command -v "$tool" >/dev/null 2>&1; then echo "$tool=yes"; else echo "$tool=no"; fi; done
echo "free_kb=$(df -Pk "$HOME" 2>/dev/null | awk 'NR == 2 { print $4 }')"
if command -v apt-get >/dev/null 2>&1; then echo pkg=apt; elif command -v pacman >/dev/null 2>&1; then echo pkg=pacman; elif command -v dnf >/dev/null 2>&1; then echo pkg=dnf; elif command -v brew >/dev/null 2>&1; then echo pkg=brew; else echo pkg=none; fi
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then echo sudo=yes; else echo sudo=no; fi
`

const findLmiceShell = `lmice=
for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$l" ] && [ -x "$l" ]; then lmice=$l; break; fi
done`

// joinInstallSet puts the release's programs staged in $stage/bin into
// ~/.local/opt/lmice/VERSION/bin and links them from ~/.local/bin (ADR 0132).
const joinInstallSet = `opt="$HOME/.local/opt/lmice"; bin="$HOME/.local/bin"; mkdir -p "$bin"
same=yes
for n in lmice; do
  [ -e "$stage/bin/$n" ] || continue
  chmod 755 "$stage/bin/$n"
  cmp -s "$stage/bin/$n" "$bin/$n" || same=no
done
ln -sfn lmice "$stage/bin/lmice-go"
if [ "$same" = yes ] && [ "$(readlink -f "$bin/lmice-go" 2>/dev/null)" = "$(readlink -f "$bin/lmice" 2>/dev/null)" ]; then
  rm -rf "$stage"; echo unchanged
else
  v=$("$stage/bin/lmice" version 2>/dev/null | sed -n '1s/^lmice-go //p') || v=
  case "$v" in "" | *[!A-Za-z0-9._-]*) v="joined-$(date +%Y%m%d-%H%M%S)" ;; esac
  stamp=$(date +%Y%m%d); dest="$opt/$v"
  if [ -e "$dest" ]; then
    old="$dest.bak-$stamp"; i=1
    while [ -e "$old" ]; do old="$dest.bak-$stamp-$i"; i=$((i + 1)); done
    mv "$dest" "$old"; echo "archived ~/.local/opt/lmice/${old##*/}"
  fi
  mv "$stage" "$dest"
  for b in "$dest"/bin/*; do
    n=${b##*/}; link="$bin/$n"
    if [ -e "$link" ] && [ ! -L "$link" ]; then
      backup="$link.bak-$stamp"; i=1
      while [ -e "$backup" ]; do backup="$link.bak-$stamp-$i"; i=$((i + 1)); done
      mv "$link" "$backup"; echo "archived ~/.local/bin/${backup##*/}"
    fi
    ln -sfn "$b" "$link.lmice-new" && mv -f "$link.lmice-new" "$link"
  done
  echo "installed ~/.local/opt/lmice/$v ($(cd "$dest/bin" && echo *)), linked from ~/.local/bin"
fi
`

// dataMarkScript writes ~/.config/linuxmice/data.toml (mode 0600) on a device
// marked data = "local" in the fleet file (ADR 0120).
const dataMarkScript = `set -eu
d="${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice"
f="$d/data.toml"
mkdir -p "$d"
umask 077
if [ -f "$f" ] && grep -qx 'data = "local"' "$f"; then chmod 600 "$f"; echo data-mark=kept; exit 0; fi
printf '%s\n' '# LinuxMice: the data of this device stays on it (ADR 0120). Written by the' '# fleet controller (lmice fleet apply, join, skills install); removed only from' '# there, by lmice fleet apply once the fleet file no longer says data = "local".' 'data = "local"' > "$f.tmp"
chmod 600 "$f.tmp"
mv -f "$f.tmp" "$f"
echo data-mark=written
`

func lmiceProbeScript() string {
	return fmt.Sprintf("%s\necho \"lmice_path=$lmice\"\nif [ -x %s/lmice ]; then echo packaged_lmice=yes; fi\ntrue\n",
		findLmiceShell, packagedBinDir)
}

func remoteLmiceScript(args string) string {
	return fmt.Sprintf("%s\n[ -n \"$lmice\" ] && exec \"$lmice\" %s\necho \"error=lmice is not installed there\"",
		findLmiceShell, args)
}

func joinInstallScript() string {
	return fmt.Sprintf("set -eu\nstage=\"$HOME/%s\"\n%s", joinStagedSet, joinInstallSet)
}

// joinOptions configures one run of joinFleet.
type joinOptions struct {
	Config          string
	Name            string
	Target          string
	Via             string
	InstallPackages bool
	Execute         bool
}

// joinReport is `lmice fleet join -o json`, field for field as Rust wrote it.
type joinReport struct {
	SchemaVersion string           `json:"schema_version"`
	Action        string           `json:"action"`
	Device        string           `json:"device"`
	Target        string           `json:"target"`
	Executed      bool             `json:"executed"`
	Steps         []joinStep       `json:"steps"`
	Facts         *joinDeviceFacts `json:"facts"`
	Ready         *bool            `json:"ready"`
	NextSteps     []string         `json:"next_steps"`
}

// joinStep is one step in a joinReport.
type joinStep struct {
	Step   string `json:"step"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// joinPlatform uses Rust's OS/arch naming (linux/macos, x86_64/aarch64) so
// `uname -sm` and this binary compare directly and JSON stays identical.
type joinPlatform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

func (p joinPlatform) String() string {
	return p.OS + "/" + p.Arch
}

func localJoinPlatform() joinPlatform {
	osName := runtime.GOOS
	if osName == "darwin" {
		osName = "macos"
	}
	archName := runtime.GOARCH
	switch archName {
	case "amd64":
		archName = "x86_64"
	case "arm64":
		archName = "aarch64"
	}
	return joinPlatform{OS: osName, Arch: archName}
}

func joinPlatformFromUname(text string) *joinPlatform {
	fields := strings.Fields(text)
	if len(fields) < 2 {
		return nil
	}
	osName := strings.ToLower(fields[0])
	switch fields[0] {
	case "Linux":
		osName = "linux"
	case "Darwin":
		osName = "macos"
	}
	archName := strings.ToLower(fields[1])
	switch fields[1] {
	case "x86_64", "amd64":
		archName = "x86_64"
	case "aarch64", "arm64":
		archName = "aarch64"
	}
	return &joinPlatform{OS: osName, Arch: archName}
}

// joinDeviceFacts holds what the join probe read from a Linux/macOS device.
type joinDeviceFacts struct {
	Platform         *joinPlatform `json:"platform"`
	OSID             string        `json:"os_id"`
	OSVersion        string        `json:"os_version"`
	OSName           string        `json:"os_name"`
	Git              bool          `json:"git"`
	Rsync            bool          `json:"rsync"`
	FreeKB           *uint64       `json:"free_kb"`
	PackageManager   string        `json:"package_manager"`
	PasswordlessSudo bool          `json:"passwordless_sudo"`
	Lmice            bool          `json:"lmice"`
	LmicePath        string        `json:"lmice_path"`
	PackagedLmice    bool          `json:"packaged_lmice"`
}

func parseJoinDeviceFacts(output string) joinDeviceFacts {
	var facts joinDeviceFacts
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "uname":
			facts.Platform = joinPlatformFromUname(value)
		case "os_id":
			facts.OSID = value
		case "os_version":
			facts.OSVersion = value
		case "os_name":
			facts.OSName = value
		case "git":
			facts.Git = value == "yes"
		case "rsync":
			facts.Rsync = value == "yes"
		case "free_kb":
			if v, err := strconv.ParseUint(value, 10, 64); err == nil {
				facts.FreeKB = &v
			}
		case "pkg":
			facts.PackageManager = value
		case "sudo":
			facts.PasswordlessSudo = value == "yes"
		case "lmice_path":
			facts.Lmice = value != ""
			facts.LmicePath = value
		case "packaged_lmice":
			facts.PackagedLmice = value == "yes"
		}
	}
	return facts
}

func (f joinDeviceFacts) ownLmice() bool {
	return strings.HasSuffix(f.LmicePath, "/.local/bin/lmice")
}

func (f joinDeviceFacts) twoCopies() string {
	if f.PackagedLmice && f.ownLmice() {
		return fmt.Sprintf("it has two: ~/.local/bin/lmice, which runs first, and %s/lmice from the package, which the package manager updates; keep one", packagedBinDir)
	}
	return ""
}

func (f joinDeviceFacts) missingPackages() []string {
	var missing []string
	for _, pkg := range joinRequiredPackages {
		switch pkg {
		case "git":
			if !f.Git {
				missing = append(missing, pkg)
			}
		case "rsync":
			if !f.Rsync {
				missing = append(missing, pkg)
			}
		}
	}
	return missing
}

func joinBinSet(p joinPlatform) []string {
	return []string{"lmice"}
}

func joinSetIn(dir string, set []string) error {
	for _, name := range set {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("%s has no %s: install a release here first (lmice tools install lmice)", dir, name)
		}
	}
	return nil
}

func joinLocalSetDir(set []string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate this lmice binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(exe)
	if err := joinSetIn(dir, set); err != nil {
		return "", err
	}
	return dir, nil
}

func joinParseSetDir(output string, set []string) (string, bool) {
	dir := ""
	has := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		if d, ok := strings.CutPrefix(line, "dir="); ok && strings.HasPrefix(d, "/") {
			dir = d
		}
		if n, ok := strings.CutPrefix(line, "has="); ok {
			has[n] = true
		}
	}
	if dir == "" {
		return "", false
	}
	for _, name := range set {
		if !has[name] {
			return "", false
		}
	}
	return dir, true
}

func joinGatherSet(configOverride, source, dir string, set []string, to string) error {
	if err := os.MkdirAll(to, 0o755); err != nil {
		return err
	}
	for _, name := range set {
		from := dir + "/" + name
		dst := filepath.Join(to, name)
		if source == "" {
			raw, err := os.ReadFile(from)
			if err != nil {
				return fmt.Errorf("copy %s: %w", from, err)
			}
			if err := os.WriteFile(dst, raw, 0o755); err != nil {
				return fmt.Errorf("copy %s: %w", from, err)
			}
		} else {
			pulled, err := fleetPull(configOverride, source, from, dst, false, true)
			if err != nil {
				return err
			}
			if pulled.Success == nil || !*pulled.Success {
				return fmt.Errorf("copy %s from %s: %s", name, source, strings.TrimSpace(pulled.Stderr))
			}
		}
	}
	return nil
}

// joinGoJSON runs one of lmice's own Go commands (hardware, power, debloat,
// display) as JSON and parses its answer. A variable so unit tests never spawn
// subprocesses or reach real devices.
var joinGoJSON = func(args []string, timeout time.Duration) (map[string]any, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Args[0] = "lmice-go"
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	var doc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// joinExec runs a POSIX shell script on device via the fleet's SSH (or locally
// when device is this machine).
func joinExec(configOverride, device, script string, timeout time.Duration) (bool, string, error) {
	inv, err := goFleetList(configOverride)
	if err != nil {
		return false, "", err
	}
	if device == inv.ThisDevice {
		stdout, stderr, code, runErr := fleetAccessRun([]string{"sh", "-c", script}, nil, timeout)
		if runErr != nil && code < 0 {
			return false, "", runErr
		}
		return runErr == nil && code == 0, stdout + stderr, nil
	}
	if err := requireFleetKey(inv.KeyPath); err != nil {
		return false, "", err
	}
	d, m, ok := deviceOf(inv, device)
	if !ok {
		return false, "", fmt.Errorf("unknown fleet device: %s", device)
	}
	if why := away(d.ID, d.Target, tailnetOffline()); why != "" {
		return false, why, nil
	}
	remote := fmt.Sprintf("'sh' '-c' %s", shellQuote(script))
	stdout, stderr, code, runErr := fleetAccessRun(append(append([]string{}, m.SSH...), remote), nil, timeout)
	if runErr != nil && code < 0 {
		return false, "", runErr
	}
	return runErr == nil && code == 0, stdout + quietSSH(stderr), nil
}

// joinExecRaw sends a single line verbatim to device (for lmice-reader's forced
// command).
func joinExecRaw(configOverride, device, line string, timeout time.Duration) (bool, string, string, error) {
	inv, err := goFleetList(configOverride)
	if err != nil {
		return false, "", "", err
	}
	if err := requireFleetKey(inv.KeyPath); err != nil {
		return false, "", "", err
	}
	d, m, ok := deviceOf(inv, device)
	if !ok {
		return false, "", "", fmt.Errorf("unknown fleet device: %s", device)
	}
	if why := away(d.ID, d.Target, tailnetOffline()); why != "" {
		return false, "", why, nil
	}
	stdout, stderr, code, runErr := fleetAccessRun(append(append([]string{}, m.SSH...), line), nil, timeout)
	if runErr != nil && code < 0 {
		return false, "", "", runErr
	}
	return runErr == nil && code == 0, stdout, quietSSH(stderr), nil
}

func joinLastLines(text string, count int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > count {
		lines = lines[len(lines)-count:]
	}
	return strings.Join(lines, "\n")
}

func joinInstallCommand(manager string, packages []string, noninteractive bool) (string, bool) {
	pkgs := strings.Join(packages, " ")
	sudo := "sudo"
	if noninteractive {
		sudo = "sudo -n"
	}
	switch manager {
	case "apt":
		if noninteractive {
			return fmt.Sprintf("sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update -q && sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -q %s", pkgs), true
		}
		return fmt.Sprintf("sudo apt-get update && sudo apt-get install -y %s", pkgs), true
	case "pacman":
		return fmt.Sprintf("%s pacman -S --needed --noconfirm %s", sudo, pkgs), true
	case "dnf":
		return fmt.Sprintf("%s dnf install -y %s", sudo, pkgs), true
	case "brew":
		return fmt.Sprintf("brew install %s", pkgs), true
	default:
		return "", false
	}
}

func joinFleet(options joinOptions) (joinReport, error) {
	spec := options.Name + "=" + options.Target
	report := joinReport{
		SchemaVersion: joinSchema,
		Action:        "fleet.join",
		Device:        options.Name,
		Target:        options.Target,
		Executed:      options.Execute,
		Steps:         []joinStep{},
		NextSteps:     []string{},
	}
	if !options.Execute {
		planJoin(options, spec, &report)
		return report, nil
	}
	if err := joinInventoryStep(options, spec, &report); err != nil {
		return joinReport{}, err
	}
	ok, err := joinEnrollStep(options, &report)
	if err != nil {
		return joinReport{}, err
	}
	if !ok {
		return finishJoin(report), nil
	}
	ok, err = joinMeshStep(options, &report)
	if err != nil {
		return joinReport{}, err
	}
	if !ok {
		return finishJoin(report), nil
	}
	if finishWindowsJoin(options, &report) {
		return finishJoin(report), nil
	}
	if readerTarget(options.Target) {
		return finishJoin(readerJoin(options, report)), nil
	}
	local, ok := joinBoundaryStep(options, &report)
	if !ok {
		return finishJoin(report), nil
	}
	facts, err := joinPackagesStep(options, local, &report)
	if err != nil {
		return joinReport{}, err
	}
	workspaceThere := joinVerifyStep(options, local, facts, &report)
	joinNextSteps(options, local, workspaceThere, &report)
	return finishJoin(report), nil
}

func planJoin(options joinOptions, spec string, report *joinReport) {
	invDetail := ""
	if added, err := addFleetDeviceVia(options.Config, spec, "", false); err == nil {
		invDetail = fmt.Sprintf("%s in %s", added.Change, added.ConfigPath)
	} else {
		invDetail = fmt.Sprintf("would start an inventory (%s)", err.Error())
	}
	pkgDetail := "check git and rsync; print the install command when missing"
	if options.InstallPackages {
		pkgDetail = "check git and rsync; install missing ones with the package manager"
	}
	planned := [][2]string{
		{"inventory", invDetail},
		{"enroll", "install this device's key; the first SSH login may ask for the password once"},
		{"mesh", "give every reachable fleet device a key for the new device"},
		{"packages", pkgDetail},
		{"lmice", "install a matching lmice in ~/.local/bin unless a working one is there (also the package's); never a second copy beside the package's"},
		{"verify", "run lmice workspace manifest on the device"},
		{"hardware", "read its hardware and keep it (lmice hardware --device NAME), so it is shown when it is off; a read that fails does not fail the join"},
	}
	for _, item := range planned {
		report.Steps = append(report.Steps, joinStep{Step: item[0], State: "planned", Detail: item[1]})
	}
}

func joinInventoryStep(options joinOptions, spec string, report *joinReport) error {
	added, err := addJoiningDevice(options.Config, spec, options.Via)
	if err != nil {
		return err
	}
	state := "done"
	if added.Change == "unchanged" {
		state = "unchanged"
	}
	warn := ""
	if added.Warning != nil && *added.Warning != "" {
		warn = "; " + *added.Warning
	}
	report.Steps = append(report.Steps, joinStep{
		Step:   "inventory",
		State:  state,
		Detail: fmt.Sprintf("%s %s%s", added.Change, added.ConfigPath, warn),
	})
	return nil
}

func joinEnrollStep(options joinOptions, report *joinReport) (bool, error) {
	enrolled, err := enrollFleetExcept(options.Config, options.Name, true, true, "")
	if err != nil {
		return false, err
	}
	var first *fleetEnrollmentDeviceResult
	if len(enrolled.Devices) > 0 {
		first = &enrolled.Devices[0]
	}
	if first == nil || first.Success == nil || !*first.Success {
		errText := ""
		if first != nil {
			errText = first.Stderr
		}
		keyDisp := fleetKeyDisplay()
		report.Steps = append(report.Steps, joinStep{
			Step:  "enroll",
			State: "failed",
			Detail: fmt.Sprintf(
				"could not log in to %s: %s; lmice signs in with its own key %s.pub, not yours. A Windows PC: run lmice's Windows install line on it first (lmice tools installer prints it; it turns on Windows' SSH server with this key, keys only), then join again. Linux or macOS: run the join in a terminal so it can ask for the password once, or authorize that key first (ssh-copy-id -i %s.pub %s), then join again; also check that openssh-server runs there",
				options.Target, errText, keyDisp, keyDisp, options.Target,
			),
		})
		return false, nil
	}
	report.Steps = append(report.Steps, joinStep{
		Step:   "enroll",
		State:  "done",
		Detail: "this device's key is authorized",
	})
	return true, nil
}

func joinMeshStep(options joinOptions, report *joinReport) (bool, error) {
	mesh, err := meshReachableFleet(options.Config)
	if err != nil {
		return false, err
	}
	var joined *fleetMeshDeviceResult
	for i := range mesh.Devices {
		if mesh.Devices[i].ID == options.Name {
			joined = &mesh.Devices[i]
			break
		}
	}
	if joined == nil || (joined.State != "ready" && joined.State != "local") {
		var failed []string
		for _, d := range mesh.Devices {
			if d.State == "failed" {
				failed = append(failed, fmt.Sprintf("%s: %s", d.ID, d.Detail))
			}
		}
		report.Steps = append(report.Steps, joinStep{
			Step:   "mesh",
			State:  "failed",
			Detail: strings.Join(failed, "; "),
		})
		return false, nil
	}
	report.Steps = append(report.Steps, joinStep{
		Step:   "mesh",
		State:  "done",
		Detail: joinMeshSummary(mesh.Devices, options),
	})
	return true, nil
}

func finishWindowsJoin(options joinOptions, report *joinReport) bool {
	inv, err := goFleetList(options.Config)
	if err != nil {
		return false
	}
	d, _, ok := deviceOf(inv, options.Name)
	if !ok || !d.Windows {
		return false
	}
	report.Steps = append(report.Steps, joinStep{
		Step:  "windows",
		State: "done",
		Detail: fmt.Sprintf(
			"plain Windows: managed over its own SSH as PowerShell (lmice health/tweaks/intrusion/space/services/inventory/hardware --device %s); a PC the Windows install line set up also has lmice.exe",
			options.Name,
		),
	})
	report.Steps = append(report.Steps, joinHardwareStep(options.Config, options.Name))
	if step := joinSleepStep(options.Config, options.Name, "windows"); step != nil {
		report.Steps = append(report.Steps, *step)
	}
	if step := joinScreenStep(options.Config, options.Name, "windows"); step != nil {
		report.Steps = append(report.Steps, *step)
	}
	report.Steps = append(report.Steps, joinWindowsSteps(options.Config, options.Name)...)
	return true
}

func joinBoundaryStep(options joinOptions, report *joinReport) (bool, bool) {
	if !fleetFileMarksLocal(options.Name) {
		return false, true
	}
	ok, output, err := joinExec(options.Config, options.Name, dataMarkScript, joinProbeTimeout)
	if err != nil || !ok {
		msg := ""
		if err != nil {
			msg = err.Error()
		} else {
			msg = fmt.Sprintf("%s: the mark could not be written: %s", options.Name, strings.TrimSpace(output))
		}
		report.Steps = append(report.Steps, joinStep{
			Step:  "data boundary",
			State: "failed",
			Detail: fmt.Sprintf(
				"%s; its data stays protected from every other device, but its own runs are not refused until `lmice fleet apply --device %s` writes the mark",
				msg, options.Name,
			),
		})
		return false, false
	}
	detail := fmt.Sprintf("%s carries its data boundary now: ~/.config/linuxmice/data.toml (data = \"local\", mode 0600), so its own runs refuse to move its data without a fleet file there", options.Name)
	if strings.Contains(output, "data-mark=kept") {
		detail = fmt.Sprintf("%s carries its data boundary (~/.config/linuxmice/data.toml, data = \"local\")", options.Name)
	}
	report.Steps = append(report.Steps, joinStep{
		Step:   "data boundary",
		State:  "done",
		Detail: detail,
	})
	return true, true
}

func joinProbe(configOverride, device string) (joinDeviceFacts, error) {
	ok, output, err := joinExec(configOverride, device, joinProbeScript+lmiceProbeScript(), joinProbeTimeout)
	if err != nil {
		return joinDeviceFacts{}, err
	}
	if !ok {
		return joinDeviceFacts{}, fmt.Errorf("%s: probe failed: %s", device, joinLastLines(output, 4))
	}
	return parseJoinDeviceFacts(output), nil
}

func joinPackagesStep(options joinOptions, local bool, report *joinReport) (joinDeviceFacts, error) {
	facts, err := joinProbe(options.Config, options.Name)
	if err != nil {
		return joinDeviceFacts{}, err
	}
	missing := facts.missingPackages()
	cmdStr, hasCmd := joinInstallCommand(facts.PackageManager, missing, true)
	switch {
	case local && len(missing) > 0:
		report.Steps = append(report.Steps, joinStep{
			Step:   "packages",
			State:  "unchanged",
			Detail: fmt.Sprintf("%s not needed: its data stays on it, so no work moves to it", strings.Join(missing, " and ")),
		})
	case len(missing) == 0:
		report.Steps = append(report.Steps, joinStep{
			Step:   "packages",
			State:  "unchanged",
			Detail: fmt.Sprintf("%s present", strings.Join(joinRequiredPackages, " and ")),
		})
	case hasCmd && options.InstallPackages && facts.PasswordlessSudo:
		ok, output, err := joinExec(options.Config, options.Name, cmdStr, joinInstallTimeout)
		if err != nil {
			return joinDeviceFacts{}, err
		}
		facts, err = joinProbe(options.Config, options.Name)
		if err != nil {
			return joinDeviceFacts{}, err
		}
		still := facts.missingPackages()
		state := "failed"
		if ok && len(still) == 0 {
			state = "done"
		}
		detail := fmt.Sprintf("installed %s", strings.Join(missing, " "))
		if len(still) > 0 {
			detail = fmt.Sprintf("still missing %s: %s", strings.Join(still, " "), joinLastLines(output, 4))
		}
		report.Steps = append(report.Steps, joinStep{Step: "packages", State: state, Detail: detail})
	default:
		hint, ok := joinInstallCommand(facts.PackageManager, missing, false)
		if !ok {
			hint = "install them with the system's package manager"
		}
		note := ""
		if options.InstallPackages && !facts.PasswordlessSudo {
			note = " (sudo there asks for a password, so join cannot install them)"
		}
		report.Steps = append(report.Steps, joinStep{
			Step:   "packages",
			State:  "manual",
			Detail: fmt.Sprintf("missing %s; run on %s: %s%s", strings.Join(missing, " "), options.Name, hint, note),
		})
	}
	if facts.FreeKB != nil && *facts.FreeKB < joinLowSpaceKB {
		report.Steps = append(report.Steps, joinStep{
			Step:   "disk",
			State:  "warning",
			Detail: fmt.Sprintf("only %d MB free in the home directory", *facts.FreeKB/1024),
		})
	}
	return facts, nil
}

func joinVerifyStep(options joinOptions, local bool, facts joinDeviceFacts, report *joinReport) bool {
	state, detail, binErr := joinInstallBinary(options, local, facts)
	binaryFailed := binErr != nil
	if binErr != nil {
		report.Steps = append(report.Steps, joinStep{Step: "lmice", State: "failed", Detail: binErr.Error()})
	} else {
		report.Steps = append(report.Steps, joinStep{Step: "lmice", State: state, Detail: detail})
	}
	workspaceThere := true
	if !binaryFailed && local {
		if msg, err := joinVerifyLocal(options.Config, options.Name); err != nil {
			report.Steps = append(report.Steps, joinStep{Step: "verify", State: "failed", Detail: err.Error()})
		} else {
			report.Steps = append(report.Steps, joinStep{Step: "verify", State: "done", Detail: msg})
		}
	} else if !binaryFailed {
		coreOnly, msg, err := joinVerifyWorkspace(options.Config, options.Name)
		switch {
		case err != nil:
			report.Steps = append(report.Steps, joinStep{Step: "verify", State: "failed", Detail: err.Error()})
		case coreOnly:
			workspaceThere = false
			report.Steps = append(report.Steps, joinStep{
				Step:  "verify",
				State: "done",
				Detail: fmt.Sprintf(
					"lmice answers there with the core only (every module off until it is switched on); work moves to it once its workspace module is on: lmice fleet exec %s -- lmice modules on workspace -y",
					options.Name,
				),
			})
		default:
			report.Steps = append(report.Steps, joinStep{Step: "verify", State: "done", Detail: msg})
		}
	}
	facts.Lmice = facts.Lmice || !binaryFailed
	report.Facts = &facts
	return workspaceThere
}

func joinInstallBinary(options joinOptions, local bool, facts joinDeviceFacts) (string, string, error) {
	if facts.Lmice {
		var verifyErr error
		if local {
			_, verifyErr = joinVerifyLocal(options.Config, options.Name)
		} else {
			_, _, verifyErr = joinVerifyWorkspace(options.Config, options.Name)
		}
		if verifyErr == nil {
			here := facts.LmicePath
			if facts.ownLmice() {
				here = "~/.local/bin/lmice"
			}
			if two := facts.twoCopies(); two != "" {
				return "warning", "a working lmice is there; " + two, nil
			}
			return "unchanged", fmt.Sprintf("a working lmice is at %s; left as is", here), nil
		}
	}
	if facts.PackagedLmice && !facts.ownLmice() {
		return "", "", fmt.Errorf("%s has lmice from the system package (%s/lmice), and it does not answer as this lmice needs (workspace manifest with retirement facts): update that package there (docs/install.md); join puts no second copy into ~/.local/bin beside it", options.Name, packagedBinDir)
	}
	if facts.Platform == nil {
		return "", "", errors.New("could not read the device's platform from `uname -sm`")
	}
	staging, err := os.MkdirTemp("", "linuxmice-join-*")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(staging)
	return joinStageAndInstall(options, *facts.Platform, staging)
}

func joinStageAndInstall(options joinOptions, targetPlatform joinPlatform, staging string) (string, string, error) {
	set := joinBinSet(targetPlatform)
	localDir := filepath.Join(staging, "bin")
	origin := ""
	if localJoinPlatform() == targetPlatform {
		dir, err := joinLocalSetDir(set)
		if err != nil {
			return "", "", err
		}
		if err := joinGatherSet(options.Config, "", dir, set, localDir); err != nil {
			return "", "", err
		}
		origin = "this device"
	} else {
		source, remotePath, found := joinFindBinarySource(options.Config, options.Name, targetPlatform)
		if !found {
			return "", "", fmt.Errorf("no lmice for %s: this device is %s and no reachable fleet device of that platform has lmice; build one there and rerun join", targetPlatform, localJoinPlatform())
		}
		dir, err := joinRemoteSetDir(options.Config, source, remotePath, set)
		if err != nil {
			return "", "", err
		}
		if err := joinGatherSet(options.Config, source, dir, set, localDir); err != nil {
			return "", "", err
		}
		origin = source
	}
	made, output, err := joinExec(options.Config, options.Name, fmt.Sprintf(`rm -rf "$HOME/%s"; mkdir -p "$HOME/%s/bin"`, joinStagedSet, joinStagedSet), joinProbeTimeout)
	if err != nil {
		return "", "", err
	}
	if !made {
		return "", "", fmt.Errorf("create ~/%s/bin: %s", joinStagedSet, joinLastLines(output, 4))
	}
	for _, name := range set {
		pushed, err := fleetPush(options.Config, options.Name, filepath.Join(localDir, name), fmt.Sprintf("%s/bin/%s", joinStagedSet, name), false, true)
		if err != nil {
			return "", "", err
		}
		if pushed.Success == nil || !*pushed.Success {
			return "", "", fmt.Errorf("copy %s to %s: %s", name, options.Name, strings.TrimSpace(pushed.Stderr))
		}
	}
	installed, output, err := joinExec(options.Config, options.Name, joinInstallScript(), joinProbeTimeout)
	if err != nil {
		return "", "", err
	}
	if !installed {
		return "", "", fmt.Errorf("install lmice: %s", joinLastLines(output, 4))
	}
	state := "done"
	if strings.Contains(output, "unchanged") {
		state = "unchanged"
	}
	return state, fmt.Sprintf("%s from %s (%s)", strings.ReplaceAll(joinLastLines(output, 2), "\n", "; "), origin, targetPlatform), nil
}

func joinRemoteSetDir(configOverride, device, remote string, set []string) (string, error) {
	script := fmt.Sprintf(
		`p=%s; d=$(dirname "$(readlink -f "$p" 2>/dev/null || echo "$p")"); echo "dir=$d"; for n in %s; do if [ -f "$d/$n" ]; then echo "has=$n"; fi; done`,
		shellQuote(remote), strings.Join(set, " "),
	)
	ok, output, err := joinExec(configOverride, device, script, joinProbeTimeout)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%s: %s", device, joinLastLines(output, 4))
	}
	dir, found := joinParseSetDir(output, set)
	if !found {
		return "", fmt.Errorf("%s's lmice (%s) is incomplete; update it first (lmice tools install lmice -d %s -y)", device, remote, device)
	}
	return dir, nil
}

func joinFindBinarySource(configOverride, exclude string, targetPlatform joinPlatform) (string, string, bool) {
	inv, err := goFleetList(configOverride)
	if err != nil {
		return "", "", false
	}
	script := "echo \"uname=$(uname -sm)\"\n" + lmiceProbeScript()
	for _, d := range inv.Devices {
		if d.ID == exclude {
			continue
		}
		ok, output, err := joinExec(configOverride, d.ID, script, 20*time.Second)
		if err != nil || !ok {
			continue
		}
		facts := parseJoinDeviceFacts(output)
		if facts.Lmice && facts.Platform != nil && *facts.Platform == targetPlatform {
			return d.ID, facts.LmicePath, true
		}
	}
	return "", "", false
}

func joinWorkspaceOff(output string) bool {
	return strings.Contains(output, "the workspace module") && strings.Contains(output, "is off")
}

func joinEndpointCapable(capabilities []string) bool {
	return slices.Contains(capabilities, "workspace.retire-facts") && slices.Contains(capabilities, "workspace.manifest.fast")
}

func joinVerifyLocal(configOverride, device string) (string, error) {
	ok, output, err := joinExec(configOverride, device, remoteLmiceScript("--version"), joinProbeTimeout)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("lmice --version failed there: %s", joinLastLines(output, 4))
	}
	versionLine := ""
	lines := strings.Split(output, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			versionLine = t
			break
		}
	}
	return fmt.Sprintf("lmice answers there (%s); its workspace is not read, as its data stays on it", versionLine), nil
}

func joinVerifyWorkspace(configOverride, device string) (coreOnly bool, detail string, err error) {
	ok, output, execErr := joinExec(configOverride, device, remoteLmiceScript("workspace manifest --fast --format json"), joinProbeTimeout)
	if execErr != nil {
		return false, "", execErr
	}
	if !ok && joinWorkspaceOff(output) {
		return true, "", nil
	}
	if !ok {
		return false, "", fmt.Errorf("lmice workspace manifest failed: %s", joinLastLines(output, 4))
	}
	start := strings.IndexByte(output, '{')
	if start < 0 {
		start = 0
	}
	var manifest struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal([]byte(output[start:]), &manifest); err != nil {
		return false, "", fmt.Errorf("parse the endpoint's workspace manifest: %w", err)
	}
	if !joinEndpointCapable(manifest.Capabilities) {
		return false, "", errors.New("the endpoint's lmice predates retirement checks")
	}
	return false, "lmice workspace manifest answers with retirement facts", nil
}

func joinNextSteps(options joinOptions, local, workspaceThere bool, report *joinReport) {
	source := platform.DeviceName("")
	if source == "" || source == options.Name {
		source = "SOURCE"
	}
	if local {
		report.NextSteps = append(report.NextSteps, fmt.Sprintf("lmice health -d %s   # it is managed from here; its data stays on it, so no work moves to it", options.Name))
	} else if !workspaceThere {
		report.NextSteps = append(report.NextSteps, fmt.Sprintf("lmice fleet exec %s -- lmice modules on workspace -y   # before work moves to it", options.Name))
	}
	if !local {
		report.NextSteps = append(report.NextSteps,
			fmt.Sprintf("lmice workspace retire -d %s --to %s   # see what would move", source, options.Name),
			fmt.Sprintf("lmice workspace carry -d %s --to %s -y   # move it", source, options.Name),
		)
	}
	report.Steps = append(report.Steps, joinHardwareStep(options.Config, options.Name))
	osName := ""
	if report.Facts != nil && report.Facts.Platform != nil {
		osName = report.Facts.Platform.OS
	}
	if step := joinSleepStep(options.Config, options.Name, osName); step != nil {
		report.Steps = append(report.Steps, *step)
	}
	if step := joinScreenStep(options.Config, options.Name, osName); step != nil {
		report.Steps = append(report.Steps, *step)
	}
	if osName == "windows" {
		report.Steps = append(report.Steps, joinWindowsSteps(options.Config, options.Name)...)
	}
}

func readerJoin(options joinOptions, report joinReport) joinReport {
	marked := fleetFileMarksLocal(options.Name)
	state := "warning"
	detail := fmt.Sprintf("%s is read as %s, which answers lmice's named reads only; the fleet file (~/.config/linuxmice/fleet/NAME.toml, not fleet.toml; lmice fleet file shows it) does not say data = \"local\" for it, so this device's own commands would not refuse moving its data: add data = \"local\" to its [[device]] there", options.Name, readerAccount)
	if marked {
		state = "done"
		detail = fmt.Sprintf("%s is read as %s, which answers lmice's named reads only, its work withheld; its admin's mark was written by its own line (lmice server site)", options.Name, readerAccount)
	}
	report.Steps = append(report.Steps, joinStep{Step: "data boundary", State: state, Detail: detail})
	ok, stdout, stderr, err := joinExecRaw(options.Config, options.Name, "lmice-read version", joinProbeTimeout)
	switch {
	case err != nil:
		report.Steps = append(report.Steps, joinStep{Step: "verify", State: "failed", Detail: err.Error()})
	case ok:
		report.Steps = append(report.Steps, joinStep{
			Step:   "verify",
			State:  "done",
			Detail: fmt.Sprintf("lmice answers there through %s (%s); nothing was written or installed there", readerAccount, strings.TrimSpace(stdout)),
		})
	default:
		report.Steps = append(report.Steps, joinStep{
			Step:   "verify",
			State:  "failed",
			Detail: fmt.Sprintf("lmice-read version failed there: %s", joinLastLines(stdout+stderr, 4)),
		})
	}
	report.NextSteps = append(report.NextSteps, fmt.Sprintf("lmice health -d %s   # read through %s: health, services, deps, describe, tweaks and hardware", options.Name, readerAccount))
	report.Steps = append(report.Steps, joinHardwareStep(options.Config, options.Name))
	return report
}

func joinHardwareStep(config, device string) joinStep {
	args := []string{"hardware", "--device", device, "--format", "json"}
	if config != "" {
		args = append(args, "--config", config)
	}
	read, err := joinGoJSON(args, 60*time.Second)
	if err != nil {
		return joinStep{Step: "hardware", State: "warning", Detail: fmt.Sprintf("not read (%s); lmice hardware reads it when it is next on", err.Error())}
	}
	detail, _ := read["detail"].(string)
	if status, _ := read["status"].(string); status == "ok" {
		return joinStep{Step: "hardware", State: "done", Detail: fmt.Sprintf("read and kept: %s (lmice hardware --device %s)", detail, device)}
	}
	return joinStep{Step: "hardware", State: "warning", Detail: fmt.Sprintf("not read (%s); lmice hardware reads it when it is next on", detail)}
}

func joinDefault(fleetVal, deviceVal string) string {
	if strings.TrimSpace(deviceVal) == "own" {
		return ""
	}
	return strings.TrimSpace(fleetVal)
}

func joinKeepsAwake(fleetSleep, deviceSleep string) bool {
	return strings.TrimSpace(fleetSleep) == "never" && strings.TrimSpace(deviceSleep) != "own"
}

func joinScreenMinutes(minutes int, sleep, display string) (int, bool) {
	if minutes <= 0 || minutes > 1440 || strings.TrimSpace(sleep) == "own" || strings.TrimSpace(display) == "own" {
		return 0, false
	}
	return minutes, true
}

func joinLinuxScreen(report map[string]any) (bool, error) {
	raw, ok := report["connectors"].([]any)
	if !ok {
		return false, errors.New("could not determine physical displays")
	}
	for _, item := range raw {
		c, _ := item.(map[string]any)
		status, _ := c["status"].(string)
		virt, _ := c["virtual_screen"].(bool)
		if status == "connected" && !virt {
			return true, nil
		}
	}
	if len(raw) == 0 {
		return false, errors.New("could not determine physical displays")
	}
	for _, item := range raw {
		c, _ := item.(map[string]any)
		status, _ := c["status"].(string)
		if status != "connected" && status != "disconnected" {
			return false, errors.New("could not determine physical displays")
		}
	}
	return false, nil
}

func joinWindowsScreen(report map[string]any) (bool, error) {
	s, ok := report["monitors"].(string)
	if !ok {
		return false, errors.New("could not determine physical displays")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return false, errors.New("could not determine physical displays")
	}
	return n > 0, nil
}

func joinPhysicalScreen(config, device, osName string) (bool, error) {
	if osName != "linux" && osName != "windows" && osName != "macos" {
		return false, errors.New("unknown display platform")
	}
	if osName == "macos" {
		return true, nil
	}
	args := []string{"display", "--device", device, "--format", "json"}
	if config != "" {
		args = append(args, "--config", config)
	}
	report, err := joinGoJSON(args, joinProbeTimeout)
	if err != nil {
		return false, err
	}
	if osName == "linux" {
		return joinLinuxScreen(report)
	}
	return joinWindowsScreen(report)
}

func joinDebloatStep(answer map[string]any, err error, level, device string) joinStep {
	again := fmt.Sprintf("lmice debloat apply --level %s -d %s -y", level, device)
	if err != nil {
		return joinStep{Step: "debloat", State: "warning", Detail: fmt.Sprintf("not applied (%s); %s", err.Error(), again)}
	}
	var failed []string
	if list, ok := answer["failed"].([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				failed = append(failed, s)
			}
		}
	}
	if len(failed) > 0 {
		return joinStep{Step: "debloat", State: "warning", Detail: fmt.Sprintf("partly applied: %s; %s", strings.Join(failed, "; "), again)}
	}
	done := 0
	if list, ok := answer["done"].([]any); ok {
		done = len(list)
	}
	return joinStep{
		Step:  "debloat",
		State: "done",
		Detail: fmt.Sprintf(
			"%s level: %d item(s) applied now, the rest already so or held by a policy ([fleet] debloat = \"%s\"; lmice debloat -d %s lists them, lmice debloat undo --all -d %s -y puts them back; a device's debloat = \"own\" keeps its own)",
			level, done, level, device, device,
		),
	}
}

func joinDisplayStep(display, device string, ask func([]string) (map[string]any, error)) joinStep {
	on := fmt.Sprintf("lmice display virtual on -d %s -y", device)
	if display != "virtual" {
		return joinStep{Step: "display", State: "warning", Detail: fmt.Sprintf("[fleet] display = \"%s\" is not a setting lmice knows (virtual)", display)}
	}
	screens, err := ask([]string{"display"})
	if err != nil {
		return joinStep{Step: "display", State: "warning", Detail: fmt.Sprintf("screens not read (%s); %s", err.Error(), on)}
	}
	if v, _ := screens["virtual"].(string); v == "on" {
		return joinStep{Step: "display", State: "unchanged", Detail: "the virtual monitor is on already ([fleet] display = \"virtual\")"}
	}
	monitors, _ := screens["monitors"].(string)
	if monitors == "" {
		monitors = "unknown"
	}
	switch monitors {
	case "0":
	case "unknown":
		return joinStep{Step: "display", State: "warning", Detail: fmt.Sprintf("could not tell whether a monitor is attached, so no virtual one was added; with none attached: %s", on)}
	default:
		return joinStep{Step: "display", State: "unchanged", Detail: fmt.Sprintf("%s physical monitor(s) attached, so no virtual one was added (it would extend the desktop); with none attached: %s", monitors, on)}
	}
	answer, err := ask([]string{"display", "virtual", "on", "-y"})
	if err != nil {
		return joinStep{Step: "display", State: "warning", Detail: fmt.Sprintf("not added (%s); %s", err.Error(), on)}
	}
	if v, _ := answer["virtual"].(string); v == "on" {
		return joinStep{
			Step:   "display",
			State:  "done",
			Detail: fmt.Sprintf("no monitor attached, so a virtual one is on ([fleet] display = \"virtual\"; lmice display virtual off -d %s -y; a device's display = \"own\" keeps its own)", device),
		}
	}
	return joinStep{Step: "display", State: "warning", Detail: fmt.Sprintf("the virtual monitor did not come up (%v); %s", answer["virtual"], on)}
}

func joinWindowsSteps(config, device string) []joinStep {
	loaded, err := loadFleetFile()
	if err != nil {
		return nil
	}
	file := loaded.File
	ownDebloat, ownDisplay := "", ""
	for _, item := range file.Device {
		if item.Name == device {
			ownDebloat, ownDisplay = item.Debloat, item.Display
			break
		}
	}
	goAsk := func(words []string, timeout time.Duration) (map[string]any, error) {
		args := append([]string{}, words...)
		args = append(args, "--device", device)
		if config != "" {
			args = append(args, "--config", config)
		}
		args = append(args, "--format", "json")
		return joinGoJSON(args, timeout)
	}
	var steps []joinStep
	if level := joinDefault(file.Fleet.Debloat, ownDebloat); level != "" {
		ans, err := goAsk([]string{"debloat", "apply", "--level", level, "-y"}, 600*time.Second)
		steps = append(steps, joinDebloatStep(ans, err, level, device))
	}
	if display := joinDefault(file.Fleet.Display, ownDisplay); display != "" {
		steps = append(steps, joinDisplayStep(display, device, func(words []string) (map[string]any, error) {
			return goAsk(words, 360*time.Second)
		}))
	}
	return steps
}

func joinSleepStep(config, device, osName string) *joinStep {
	loaded, err := loadFleetFile()
	if err != nil {
		return nil
	}
	file := loaded.File
	ownSleep := ""
	for _, item := range file.Device {
		if item.Name == device {
			ownSleep = item.Sleep
			break
		}
	}
	if !joinKeepsAwake(file.Fleet.Sleep, ownSleep) {
		return nil
	}
	args := []string{"power", "sleep", "never", "--device", device, "-y"}
	why := `the fleet keeps its devices awake while plugged in ([fleet] sleep = "never")`
	switch osName {
	case "windows":
	case "macos", "linux":
		args = append(args, "--why", why)
	default:
		shown := osName
		if shown == "" {
			shown = "this system"
		}
		return &joinStep{
			Step:   "sleep",
			State:  "warning",
			Detail: fmt.Sprintf(`[fleet] sleep = "never", but lmice power has no sleep setting on %s yet; check the device's own suspend settings`, shown),
		}
	}
	if config != "" {
		args = append(args, "--config", config)
	}
	args = append(args, "--format", "json")
	if _, err := joinGoJSON(args, 90*time.Second); err != nil {
		return &joinStep{Step: "sleep", State: "warning", Detail: fmt.Sprintf("not set (%s); lmice power sleep never --device %s -y", err.Error(), device)}
	}
	return &joinStep{
		Step:   "sleep",
		State:  "done",
		Detail: fmt.Sprintf(`never asleep while plugged in ([fleet] sleep = "never"; lmice power --device %s; a device's sleep = "own" keeps its own)`, device),
	}
}

func joinScreenStep(config, device, osName string) *joinStep {
	loaded, err := loadFleetFile()
	if err != nil {
		return nil
	}
	file := loaded.File
	ownSleep, ownDisplay := "", ""
	for _, item := range file.Device {
		if item.Name == device {
			ownSleep, ownDisplay = item.Sleep, item.Display
			break
		}
	}
	minutes, ok := joinScreenMinutes(file.Fleet.ScreenMinutes, ownSleep, ownDisplay)
	if !ok {
		return nil
	}
	hasScreen, err := joinPhysicalScreen(config, device, osName)
	if err != nil {
		return &joinStep{
			Step:   "screen",
			State:  "warning",
			Detail: fmt.Sprintf("display timeout unchanged (%s). Check lmice display -d %s before running lmice power screen %d -d %s -y", err.Error(), device, minutes, device),
		}
	}
	if !hasScreen {
		return &joinStep{
			Step:   "screen",
			State:  "unchanged",
			Detail: "no physical screen attached, kept the existing display timeout",
		}
	}
	args := []string{"power", "screen", strconv.Itoa(minutes), "--device", device, "-y"}
	if config != "" {
		args = append(args, "--config", config)
	}
	args = append(args, "--format", "json")
	if _, err := joinGoJSON(args, 90*time.Second); err != nil {
		return &joinStep{Step: "screen", State: "warning", Detail: fmt.Sprintf("not set (%s); lmice power screen %d --device %s -y", err.Error(), minutes, device)}
	}
	return &joinStep{
		Step:   "screen",
		State:  "done",
		Detail: fmt.Sprintf("screen off after %d minutes while plugged in ([fleet] screen_minutes)", minutes),
	}
}

func joinMeshSummary(devices []fleetMeshDeviceResult, options joinOptions) string {
	named := func(state string) []string {
		var out []string
		for _, d := range devices {
			if d.State == state {
				out = append(out, d.ID)
			}
		}
		return out
	}
	ready, thisDevs, local := named("ready"), named("this-device"), named("local")
	var skipped []string
	for _, d := range devices {
		if d.State != "skipped" {
			continue
		}
		why := strings.TrimSpace(strings.SplitN(d.Detail, ";", 2)[0])
		switch {
		case why == "":
			skipped = append(skipped, d.ID)
		case strings.HasPrefix(why, d.ID):
			skipped = append(skipped, why)
		default:
			skipped = append(skipped, fmt.Sprintf("%s (%s)", d.ID, why))
		}
	}
	var detail string
	switch {
	case len(ready) == 0 && len(local) > 0:
		if len(local) == 1 {
			detail = fmt.Sprintf("%s holds no fleet key and gets no other device's (its data stays on it)", local[0])
		} else {
			detail = fmt.Sprintf("%s hold no fleet key and get no other device's (their data stays on them)", strings.Join(local, ", "))
		}
	case len(thisDevs) == 0 || len(ready) > 1:
		detail = fmt.Sprintf("%d device(s) can reach each other", len(ready))
	default:
		detail = fmt.Sprintf("%s has the fleet's keys", strings.Join(ready, ", "))
	}
	if len(thisDevs) > 0 {
		pronoun := "it"
		if len(ready)+len(local) > 1 {
			pronoun = "them"
		}
		detail += fmt.Sprintf("; this device (%s) reaches %s with its own key", thisDevs[0], pronoun)
	}
	if len(ready) > 0 && len(local) > 0 {
		detail += fmt.Sprintf("; %s hold no fleet key and get no other device's (their data stays on them)", strings.Join(local, ", "))
	}
	if len(skipped) > 0 {
		viaFlag := ""
		if options.Via != "" {
			viaFlag = " --via " + options.Via
		}
		detail += fmt.Sprintf("; left alone now (held, offline or not answering), so they keep their old roster until this join runs again (lmice fleet join %s --target %s%s -y): %s",
			options.Name, options.Target, viaFlag, strings.Join(skipped, ", "))
	}
	return detail
}

func finishJoin(report joinReport) joinReport {
	ready := true
	for _, s := range report.Steps {
		if s.State != "done" && s.State != "unchanged" && s.State != "warning" {
			ready = false
			break
		}
	}
	report.Ready = &ready
	return report
}

// textFleetJoin formats joinReport as plain text, matching Rust's
// presentation::fleet::text_fleet_join.
func textFleetJoin(report joinReport) string {
	planNote := ""
	if !report.Executed {
		planNote = "; plan only, add -y to join"
	}
	lines := []string{fmt.Sprintf("lmice fleet join: %s (%s)%s", report.Device, report.Target, planNote)}
	if report.Facts != nil {
		osName := report.Facts.OSName
		if osName == "" {
			osName = "unknown system"
		}
		plat := "unknown platform"
		if report.Facts.Platform != nil {
			plat = report.Facts.Platform.String()
		}
		free := "unknown"
		if report.Facts.FreeKB != nil {
			free = fmt.Sprintf("%d GB", *report.Facts.FreeKB/1024/1024)
		}
		lines = append(lines, fmt.Sprintf("Device: %s on %s; free in home: %s", osName, plat, free))
	}
	lines = append(lines, "")
	for _, s := range report.Steps {
		lines = append(lines, fmt.Sprintf("  [%s] %s: %s", s.State, s.Step, s.Detail))
	}
	if report.Ready != nil {
		lines = append(lines, "")
		if *report.Ready {
			hasStep := func(name string) bool {
				for _, s := range report.Steps {
					if s.Step == name {
						return true
					}
				}
				return false
			}
			switch {
			case hasStep("windows"):
				lines = append(lines, fmt.Sprintf("Verdict: READY - %s is managed as plain Windows", report.Device))
			case hasStep("data boundary"):
				lines = append(lines, fmt.Sprintf("Verdict: READY - %s is managed from here; its data stays on it", report.Device))
			default:
				lines = append(lines, fmt.Sprintf("Verdict: READY - %s can receive work", report.Device))
			}
		} else {
			lines = append(lines, "Verdict: NOT READY - fix the failed or manual steps, then rerun join")
		}
	}
	if report.Ready != nil && *report.Ready && len(report.NextSteps) > 0 {
		lines = append(lines, "", "Next:")
		for _, n := range report.NextSteps {
			lines = append(lines, "  "+n)
		}
	}
	return strings.Join(lines, "\n")
}

// runFleetJoin is `lmice fleet join NAME --target USER@HOST [--via D] [--install-packages] [--config PATH] [-y|-n] [-o json]`.
func runFleetJoin(opts cli.Options, words []string, out io.Writer) error {
	usage := "lmice fleet join NAME --target USER@HOST [--via DEVICE] [--install-packages] [--config PATH] [-y|-n] [-o json]"
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError("lmice fleet join takes NAME --target USER@HOST (no -d or --fleet): " + usage)
	}
	var name, target, via string
	installPackages := false
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case w == "--target" && i+1 < len(words):
			i++
			target = words[i]
		case strings.HasPrefix(w, "--target="):
			target = strings.TrimPrefix(w, "--target=")
		case w == "--via" && i+1 < len(words):
			i++
			via = words[i]
		case strings.HasPrefix(w, "--via="):
			via = strings.TrimPrefix(w, "--via=")
		case w == "--install-packages":
			installPackages = true
		case strings.HasPrefix(w, "-"):
			return cli.UsageError(fmt.Sprintf("lmice fleet join: unexpected %q (%s)", w, usage))
		case name == "":
			name = w
		default:
			return cli.UsageError(fmt.Sprintf("lmice fleet join: unexpected %q (%s)", w, usage))
		}
	}
	if name == "" || target == "" {
		return cli.UsageError("give NAME and --target USER@HOST: " + usage)
	}
	question := fmt.Sprintf("Make %s ready to receive work (keys, packages, checks)?", name)
	execute := false
	switch err := cli.Approve(opts, question); {
	case err == nil:
		execute = true
	case errors.Is(err, cli.ErrPlanned):
		execute = false
	default:
		return err
	}
	report, err := joinFleet(joinOptions{
		Config:          opts.Config,
		Name:            name,
		Target:          target,
		Via:             via,
		InstallPackages: installPackages,
		Execute:         execute,
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, textFleetJoin(report)); err != nil {
			return err
		}
	}
	if report.Ready != nil && *report.Ready {
		if err := changes.AppendRecord(changes.Path(), "fleet.join", name, map[string]string{
			"steps": strconv.Itoa(len(report.Steps)),
		}, nil, time.Now()); err != nil {
			return cli.Answered{Err: err}
		}
	}
	if report.Ready != nil && !*report.Ready {
		return cli.Answered{Err: fmt.Errorf("device is not ready; see the steps above: %w", cli.ErrFound)}
	}
	return nil
}
