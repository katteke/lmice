package main

// `lmice fleet capture` and `lmice fleet schedule`: copy what each device runs
// now into the fleet folder, auto-declare tweak paths, units, compose projects
// and lmice's own timers/settings in the fleet file, refuse secrets, and
// manage the nightly capture timer.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/lmiceroot"
)

// FleetCaptured is one device's result in `lmice fleet capture`.
type FleetCaptured struct {
	Device   string   `json:"device"`
	State    string   `json:"state"`
	Files    int      `json:"files"`
	Detail   string   `json:"detail"`
	NotSaved []string `json:"not_saved,omitempty"`
	Unknown  []string `json:"unknown,omitempty"`
}

// FleetCaptureReport is `lmice fleet capture -o json`.
type FleetCaptureReport struct {
	SchemaVersion string          `json:"schema_version"`
	FleetFile     string          `json:"fleet_file"`
	Devices       []FleetCaptured `json:"devices"`
	Changes       string          `json:"changes"`
}

// fleetCaptureStateRel is where the last capture's outcome is kept for Attention.
const fleetCaptureStateRel = ".local/state/linuxmice/fleet-capture.json"

// FleetCaptureState is the JSON stored at ~/.local/state/linuxmice/fleet-capture.json.
type FleetCaptureState struct {
	At     int64  `json:"at"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

func fleetRecordCapture(status, detail string) {
	path := filepath.Join(fleetfile.Home(), filepath.FromSlash(fleetCaptureStateRel))
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	state := FleetCaptureState{At: time.Now().Unix(), Status: status, Detail: detail}
	if raw, err := json.Marshal(state); err == nil {
		_ = os.WriteFile(path, raw, 0o644)
	}
}

// fleetUnknownItems extracts unknowns from `lmice inventory unknown -o json`
// in category order.
func fleetUnknownItems(answer map[string]any) []string {
	categories := []string{"packages", "apps", "services", "containers", "programs", "repos", "runtimes"}
	unk, _ := answer["unknown"].(map[string]any)
	var out []string
	for _, cat := range categories {
		items, _ := unk[cat].([]any)
		for _, item := range items {
			if name, ok := item.(string); ok {
				out = append(out, fmt.Sprintf("%s: %s", cat, name))
			}
		}
	}
	return out
}

func fleetDeviceUnknowns(device string) ([]string, error) {
	var answer map[string]any
	if err := fleetSelfJSON([]string{"inventory", "unknown", device, "--format", "json"}, fleetStepTimeout, &answer); err != nil {
		return nil, err
	}
	return fleetUnknownItems(answer), nil
}

// fleetCaptureStatus summarizes a capture for flows and Attention: ok, partial
// (unreached device) or incomplete (part of a reached device not saved).
func fleetCaptureStatus(devices []FleetCaptured) (string, string) {
	var skipped []string
	var notSaved []string
	for _, d := range devices {
		if d.State != "captured" {
			skipped = append(skipped, d.Device)
		}
		if len(d.NotSaved) > 0 {
			notSaved = append(notSaved, fmt.Sprintf("%s (%s)", d.Device, strings.Join(d.NotSaved, ", ")))
		}
	}
	if len(skipped) == 0 && len(notSaved) == 0 {
		return "ok", fmt.Sprintf("%d device(s) captured", len(devices))
	}
	var detail []string
	if len(skipped) > 0 {
		detail = append(detail, "not reached: "+strings.Join(skipped, ", "))
	}
	if len(notSaved) > 0 {
		detail = append(detail, "not saved, so a rebuild comes back without it: "+strings.Join(notSaved, "; "))
	}
	status := "partial"
	if len(notSaved) > 0 {
		status = "incomplete"
	}
	return status, strings.Join(detail, "; ")
}

// fleetSavesGlobalTools reports whether capture saves global tools for spec.
func fleetSavesGlobalTools(spec fleetfile.Device) bool {
	return spec.OS != "windows" && fleetFilesKept(spec)
}

// fleetFetch copies the declared paths of spec from device into into (laid out
// like the repository). Missing paths are left out.
func fleetFetch(device string, spec fleetfile.Device, into string) ([]string, error) {
	items := fleetItems(spec)
	var script strings.Builder
	script.WriteString("set -eu\ncd /\nlist=$(mktemp)\ntrap 'rm -f \"$list\"' 0\n")
	for _, it := range items {
		fmt.Fprintf(&script, "p=%s; [ -e \"$p\" ] && printf '%%s\\n' \"${p#/}\" >> \"$list\"\n", fleetDevicePath(it.OnDevice))
	}
	excludes := make([]string, len(fleetSkipPatterns))
	for i, pat := range fleetSkipPatterns {
		excludes[i] = fmt.Sprintf("--exclude='%s'", pat)
	}
	fmt.Fprintf(&script, "s=; sudo -n true 2>/dev/null && s='sudo -n'\n[ -s \"$list\" ] || exit 0\n$s tar -cf - %s -T \"$list\"\n", strings.Join(excludes, " "))

	devHomeRaw, err := fleetRunQuick(device, `printf '%s' "$HOME"`)
	if err != nil {
		return nil, err
	}
	devHome := strings.TrimSpace(devHomeRaw)
	archive, err := fleetBytesFrom(device, script.String())
	if err != nil {
		return nil, err
	}
	staging, err := fleetTempDir("fetch")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)
	if len(archive) > 0 {
		tarCmd := exec.Command("tar", "-xf", "-", "-C", staging)
		tarCmd.Stdin = bytes.NewReader(archive)
		var stderr bytes.Buffer
		tarCmd.Stderr = &stderr
		if err := tarCmd.Run(); err != nil {
			return nil, fmt.Errorf("unpacking %s's files: %s", device, strings.TrimSpace(stderr.String()))
		}
	}

	var found []string
	base := filepath.Join(into, "devices", spec.Name)
	if spec.Firewall {
		probe := lmiceroot.SnapshotReadOnly + lmiceroot.CallerScript +
			`ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{print "tailnet="$4}' | cut -d/ -f1 | head -n 1; lmroot firewall ufw-added 2>/dev/null` + "\n" +
			fleetDockerNetworksScript
		output, err := fleetRunQuick(device, probe)
		if err != nil {
			return nil, err
		}
		tailnet := ""
		var rules []string
		for _, line := range splitRustLines(output) {
			if tn, ok := strings.CutPrefix(line, "tailnet="); ok && tailnet == "" {
				tailnet = tn
			}
			if strings.HasPrefix(line, "ufw ") {
				rules = append(rules, line)
			}
		}
		if len(rules) > 0 {
			var nets strings.Builder
			for _, pair := range fleetDockerNetworksNamed(output, rules) {
				fmt.Fprintf(&nets, "# docker %s %s\n", pair[0], pair[1])
			}
			if err := os.MkdirAll(base, 0o755); err != nil {
				return nil, err
			}
			content := fmt.Sprintf("# The firewall rules %s adds (ufw show added). On another machine\n# its tailnet address and LAN interfaces become that machine's; a rule on\n# a private interface (lmice0, tailscale0) waits until that machine has it;\n# a Docker network's subnet (# docker NETWORK SUBNET) becomes that network's there.\n# tailnet %s\n%s%s\n",
				spec.Name, tailnet, nets.String(), strings.Join(rules, "\n"))
			if err := os.WriteFile(filepath.Join(base, "firewall.rules"), []byte(content), 0o644); err != nil {
				return nil, err
			}
			found = append(found, fmt.Sprintf("devices/%s/firewall.rules", spec.Name))
		}
	}
	if spec.TailscaleServe {
		output, err := fleetRunQuick(device, "tailscale serve status --json 2>/dev/null || true")
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(strings.TrimLeft(output, " \t\r\n"), "{") {
			if err := os.MkdirAll(base, 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(base, "tailscale-serve.json"), []byte(strings.TrimSpace(output)+"\n"), 0o644); err != nil {
				return nil, err
			}
			found = append(found, fmt.Sprintf("devices/%s/tailscale-serve.json", spec.Name))
		}
	}
	for _, run := range fleetDeviceRuns(spec) {
		if run.Steps.Version == "" {
			continue
		}
		out, err := fleetRunQuick(device, run.Steps.Version)
		if err != nil {
			return nil, err
		}
		commit := strings.TrimSpace(out)
		if isHex40(commit) {
			kept := fmt.Sprintf("devices/%s/%s/commit", spec.Name, run.Product.ID)
			target := filepath.Join(into, filepath.FromSlash(kept))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(target, []byte(commit+"\n"), 0o644); err != nil {
				return nil, err
			}
			found = append(found, kept)
		}
	}
	for _, it := range items {
		abs := it.OnDevice
		if rest, ok := strings.CutPrefix(abs, "~/"); ok {
			abs = devHome + "/" + rest
		}
		src := filepath.Join(staging, filepath.FromSlash(strings.TrimLeft(abs, "/")))
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		dst := filepath.Join(into, filepath.FromSlash(it.InRepo))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		if err := os.Rename(src, dst); err != nil {
			return nil, err
		}
		found = append(found, it.InRepo)
	}
	return found, nil
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// fleetCapturePlan returns the dry-run question for `lmice fleet capture`.
func fleetCapturePlan(devices []string, commit bool) (string, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return "", err
	}
	dir := fleetfile.Dir()
	asked := fleetAsked(loaded.File, devices)
	if len(asked) == 0 {
		return "", errors.New("no device of the fleet file to capture")
	}
	names := make([]string, len(asked))
	for i, d := range asked {
		names[i] = d.Name
	}
	suffix := ""
	if commit {
		suffix = ", then commit it there and push it"
	}
	return fmt.Sprintf("Read what each of %s runs now and write it into %s/devices/DEVICE (an offline device keeps its last capture; a secret found refuses that device)%s?",
		strings.Join(names, ", "), dir, suffix), nil
}

// fleetCaptureAndRecord pulls (with commit+upstream), captures, commits/pushes,
// and records the capture state for Attention.
func fleetCaptureAndRecord(devices []string, commit bool) (FleetCaptureReport, error) {
	dir := fleetfile.Dir()
	_, gitErr := os.Stat(filepath.Join(dir, ".git"))
	commit = commit && gitErr == nil
	remote := fleetHasUpstream(dir)
	if commit && remote {
		if _, err := fleetGit(dir, "pull", "-q", "--rebase", "--autostash"); err != nil {
			fleetRecordCapture("failed", err.Error())
			return FleetCaptureReport{}, err
		}
	}
	report, err := fleetCapture(devices)
	if err != nil {
		fleetRecordCapture("failed", err.Error())
		return FleetCaptureReport{}, err
	}
	if commit && report.Changes != "" {
		msg := fmt.Sprintf("lmice fleet capture on %s (%d change(s))", platform.DeviceName(""), len(splitRustLines(report.Changes)))
		if _, err := fleetGit(dir, "add", "-A"); err != nil {
			fleetRecordCapture("failed", err.Error())
			return FleetCaptureReport{}, err
		}
		if _, err := fleetGit(dir, "commit", "-q", "-m", msg); err != nil {
			fleetRecordCapture("failed", err.Error())
			return FleetCaptureReport{}, err
		}
		if remote {
			if _, err := fleetGit(dir, "push", "-q"); err != nil {
				fleetRecordCapture("failed", err.Error())
				return FleetCaptureReport{}, err
			}
			report.Changes = "committed and pushed: " + msg
		} else {
			report.Changes = "committed (no remote: kept on this machine): " + msg
		}
	}
	status, detail := fleetCaptureStatus(report.Devices)
	fleetRecordCapture(status, detail)
	return report, nil
}

// fleetCapture copies what each device runs now into the fleet folder.
func fleetCapture(devices []string) (FleetCaptureReport, error) {
	declared, err := fleetDeclareAll(devices)
	if err != nil {
		return FleetCaptureReport{}, err
	}
	loaded, err := loadFleetFile()
	if err != nil {
		return FleetCaptureReport{}, err
	}
	dir := fleetfile.Dir()
	path, err := fleetfile.Place(dir)
	if err != nil {
		return FleetCaptureReport{}, err
	}
	report := []FleetCaptured{}
	for _, spec := range fleetAsked(loaded.File, devices) {
		staging, err := fleetTempDir(spec.Name)
		if err != nil {
			return FleetCaptureReport{}, err
		}
		var leftOut []string
		count, fetchErr := func() (int, error) {
			found, err := fleetFetch(spec.Name, spec, staging)
			if err != nil {
				return 0, err
			}
			leftOut, err = fleetLeaveOut(staging)
			if err != nil {
				return 0, err
			}
			if err := fleetRefuseSecrets(staging); err != nil {
				return 0, err
			}
			target := filepath.Join(dir, "devices", spec.Name)
			fresh := filepath.Join(staging, "devices", spec.Name)
			if _, err := os.Stat(fresh); err == nil {
				if _, err := os.Stat(target); err == nil {
					if err := fleetKeepWrittenHere(target, fresh); err != nil {
						return 0, err
					}
					if err := os.RemoveAll(target); err != nil {
						return 0, err
					}
				}
				if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
					return 0, err
				}
				if err := os.Rename(fresh, target); err != nil {
					return 0, err
				}
			}
			return len(found), nil
		}()
		_ = os.RemoveAll(staging)

		var unknowns []string
		unknownSaid := ""
		if fetchErr == nil && fleetSavesGlobalTools(spec) {
			u, uerr := fleetDeviceUnknowns(spec.Name)
			if uerr != nil {
				unknownSaid = fmt.Sprintf("; its unknowns not read: %v", uerr)
			} else if len(u) > 0 {
				unknowns = u
				unknownSaid = fmt.Sprintf("; %d unknown, which a move brings back by no group (add each to by_hand in its entry, or ask for a recipe, before it is wiped): %s",
					len(u), strings.Join(u, ", "))
			}
		}

		if fetchErr == nil {
			var detail string
			if fleetFilesKept(spec) {
				detail = fmt.Sprintf("%d declared path(s)", count)
			} else {
				detail = fmt.Sprintf(`%d declared path(s): its lmice settings; its files are left out, its data stays on it (data = "local")`, count)
			}
			var notSaved []string
			if dec, ok := declared[spec.Name]; ok {
				detail = dec.said + "; " + detail
				notSaved = dec.notSaved
			}
			if len(leftOut) > 0 {
				detail = fmt.Sprintf("%s; left out, kept by the backup (a .env or not text): %s", detail, strings.Join(leftOut, ", "))
			}
			detail += unknownSaid
			report = append(report, FleetCaptured{
				Device:   spec.Name,
				State:    "captured",
				Files:    count,
				Detail:   detail,
				NotSaved: notSaved,
				Unknown:  unknowns,
			})
		} else {
			report = append(report, FleetCaptured{
				Device: spec.Name,
				State:  "skipped",
				Files:  0,
				Detail: fetchErr.Error(),
			})
		}
	}
	changes, _ := fleetGit(dir, "status", "--short")
	return FleetCaptureReport{
		SchemaVersion: fleetFileSchema,
		FleetFile:     path,
		Devices:       report,
		Changes:       changes,
	}, nil
}

// --- Nightly capture schedule ---

const (
	fleetScheduleOn = `set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d="$HOME/.config/systemd/user"; mkdir -p "$d"
`
	fleetScheduleService = "[Unit]\nDescription=LinuxMice: copy what every device runs into the fleet file and push it (lmice fleet capture)\n\n[Service]\nType=oneshot\nNice=10\nExecStart=@LMICE@ --yes fleet capture --commit\n"
	fleetScheduleTimer   = `cat > "$d/lmice-fleet.timer" <<'UNIT'
[Unit]
Description=LinuxMice: capture the fleet nightly

[Timer]
OnCalendar=*-*-* 03:40
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl --user daemon-reload
systemctl --user enable --now lmice-fleet.timer >/dev/null
echo "the fleet is captured nightly at about 03:40 on $(hostname)"
`
)

// fleetScheduled reports whether lmice-fleet.timer is enabled here: nil when
// systemd could not be asked.
func fleetScheduled() *bool {
	out, err := exec.Command("systemctl", "--user", "is-enabled", "lmice-fleet.timer").Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	switch strings.TrimSpace(string(out)) {
	case "enabled":
		v := true
		return &v
	case "":
		return nil
	default:
		v := false
		return &v
	}
}

// fleetSchedule turns the nightly fleet capture timer on or off on this device.
func fleetSchedule(on bool) (string, error) {
	var script string
	if on {
		script = fleetScheduleOn + fleetLmiceUnit(`"$d/lmice-fleet.service"`, fleetScheduleService) + fleetScheduleTimer
	} else {
		script = `export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user disable --now lmice-fleet.timer >/dev/null 2>&1 || true; echo 'nightly capture is off'` + "\n"
	}
	out, err := fleetRunQuick(platform.DeviceName(""), script)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// --- Auto-declaration in the fleet file ---

const (
	fleetKeptHistory  = "history: a moved-aside or retired copy, kept on the device only"
	fleetKeptKeys     = "written by another key: lmice fleet join and lmice ssh write the login keys"
	fleetKeptClones   = "written by another key: checkouts writes each clone's settings"
	fleetKeptFirewall = "kept by firewall = true: ufw's added rules (firewall.rules)"
	fleetKeptSecret   = "a secret: the backup keeps it, never git"
	fleetKeptNotText  = "not text (a program or binary state): an install or the backup puts it back"
)

func fleetKeptElsewhere(path string) string {
	name := path
	if idx := strings.LastIndex(path, "/"); idx >= 0 {
		name = path[idx+1:]
	}
	for _, mark := range []string{".bak", ".pre-", ".stale", ".moved", ".retired-", ".off-"} {
		if strings.Contains(name, mark) {
			return fleetKeptHistory
		}
	}
	if strings.HasSuffix(name, ".orig") || strings.HasSuffix(name, "~") {
		return fleetKeptHistory
	}
	if name == "authorized_keys" {
		return fleetKeptKeys
	}
	if strings.HasSuffix(path, "/.git/config") {
		return fleetKeptClones
	}
	if strings.HasPrefix(path, "/etc/ufw/") {
		return fleetKeptFirewall
	}
	return ""
}

// fleetAptKeyring reports whether path is a public apt keyring (binary OpenPGP,
// kept even though it is not text).
func fleetAptKeyring(path string) bool {
	inDir := false
	for _, dir := range []string{"/usr/share/keyrings/", "/etc/apt/keyrings/", "/etc/apt/trusted.gpg.d/"} {
		if strings.HasPrefix(path, dir) {
			inDir = true
			break
		}
	}
	if !inDir {
		return false
	}
	for _, ext := range []string{".gpg", ".asc", ".pgp"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

// fleetUnitFile parses a systemd unit file path into (unitName, isUser).
func fleetUnitFile(path string) (string, bool, bool) {
	idx := strings.LastIndex(path, "/")
	if idx < 0 {
		return "", false, false
	}
	dir, name := path[:idx], path[idx+1:]
	isUser := strings.HasSuffix(dir, "/systemd/user") || dir == "~/.config/systemd/user"
	isSystem := dir == "/etc/systemd/system"
	if (isUser || isSystem) && fleetfile.UnitName(name) {
		return name, isUser, true
	}
	return "", false, false
}

// fleetNotKeptGroup pairs a reason comment with paths added to not_kept.
type fleetNotKeptGroup struct {
	Reason string
	Paths  []string
}

// fleetDeclared holds everything capture declares for one device.
type fleetDeclared struct {
	Files          []string
	NotKept        []fleetNotKeptGroup
	Services       []string
	SystemServices []string
	Schedules      []string
	Settings       []string
	UnitsNotKept   []string
	Dirs           []string
	Firewall       bool
	Compose        []string
}

func (d *fleetDeclared) isEmpty() bool {
	return len(d.Files) == 0 && len(d.NotKept) == 0 && len(d.Services) == 0 &&
		len(d.SystemServices) == 0 && len(d.Schedules) == 0 && len(d.Settings) == 0 &&
		len(d.UnitsNotKept) == 0 && len(d.Dirs) == 0 && !d.Firewall && len(d.Compose) == 0
}

func (d *fleetDeclared) keepOut(reason, path string) {
	for i := range d.NotKept {
		if d.NotKept[i].Reason == reason {
			d.NotKept[i].Paths = append(d.NotKept[i].Paths, path)
			return
		}
	}
	d.NotKept = append(d.NotKept, fleetNotKeptGroup{Reason: reason, Paths: []string{path}})
}

func (d *fleetDeclared) summary() string {
	var parts []string
	if len(d.Files) > 0 {
		parts = append(parts, fmt.Sprintf("%d file(s)", len(d.Files)))
	}
	left := 0
	for _, g := range d.NotKept {
		left += len(g.Paths)
	}
	if left > 0 {
		parts = append(parts, fmt.Sprintf("%d left out with their reason (not_kept)", left))
	}
	if len(d.Services) > 0 {
		parts = append(parts, "user services "+strings.Join(d.Services, ", "))
	}
	if len(d.SystemServices) > 0 {
		parts = append(parts, "system services "+strings.Join(d.SystemServices, ", "))
	}
	if len(d.Schedules) > 0 {
		parts = append(parts, "schedules "+strings.Join(d.Schedules, ", "))
	}
	if len(d.Settings) > 0 {
		parts = append(parts, "lmice settings "+strings.Join(d.Settings, ", "))
	}
	if len(d.Dirs) > 0 {
		parts = append(parts, "folders made empty on a rebuild "+strings.Join(d.Dirs, ", "))
	}
	if d.Firewall {
		parts = append(parts, "firewall = true")
	}
	if len(d.Compose) > 0 {
		parts = append(parts, "compose projects "+strings.Join(d.Compose, ", "))
	}
	said := ""
	if len(parts) > 0 {
		said = "declared " + strings.Join(parts, "; ")
	}
	if len(d.UnitsNotKept) > 0 {
		if said != "" {
			said += "; "
		}
		said += "not kept, so a rebuild cannot turn them on: " + strings.Join(d.UnitsNotKept, "; ")
	}
	return said
}

const (
	fleetFixDir = "~/.local/share/linuxmice/deps-fix"

	fleetComposeListScript = `D=
if docker info >/dev/null 2>&1; then D=docker; elif sudo -n docker info >/dev/null 2>&1; then D="sudo -n docker"; fi
[ -n "$D" ] || exit 0
$D compose ls -a --format json 2>/dev/null | tr -d '\n'; echo
`
	fleetAptSourcesScript = `for f in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
  [ -f "$f" ] || continue
  echo "source=$f"
  sed -n -e 's/.*signed-by=\([^] ]*\).*/keyring=\1/p' -e 's/^Signed-By: *\(\/[^ ]*\) *$/keyring=\1/p' "$f"
done
`
	fleetPackageUnitsScript = `command -v systemctl >/dev/null 2>&1 || exit 0
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
owner() {
  if command -v dpkg >/dev/null 2>&1; then { dpkg -S "$1" 2>/dev/null || dpkg -S "${1#/usr}" 2>/dev/null; } | head -n 1 | cut -d: -f1
  elif command -v pacman >/dev/null 2>&1; then pacman -Qqo "$1" 2>/dev/null | head -n 1; fi
}
for scope in system user; do
  if [ "$scope" = user ]; then sc="systemctl --user"; else sc=systemctl; fi
  $sc list-unit-files --state=enabled --type=service,timer --no-legend --no-pager 2>/dev/null </dev/null | while read -r u _; do
    f=$($sc show -p FragmentPath --value -- "$u" 2>/dev/null </dev/null)
    case "$f" in /usr/lib/systemd/*|/lib/systemd/*) echo "$scope=$u|$(owner "$f")" ;; esac
  done
done
true
`
)

// fleetPlatformUnits are units the target OS brings and turns on itself.
var fleetPlatformUnits = []string{
	"systemd-", "getty", "serial-getty", "autovt", "user@", "ssh",
	"NetworkManager", "network", "wpa_supplicant", "ModemManager", "dbus",
	"cron", "anacron", "rsyslog", "apparmor", "ufw", "apt-",
	"unattended-upgrades", "dpkg-", "man-db", "logrotate", "e2scrub",
	"fstrim", "fwupd", "snapd", "packagekit", "polkit", "udisks2",
	"accounts-daemon", "avahi", "bluetooth", "cups", "pipewire",
	"wireplumber", "pulseaudio", "gdm", "lightdm", "sddm",
	"display-manager", "console-setup", "keyboard-setup", "setvtrgb",
	"tailscaled",
}

// fleetComposeProject is one project from `docker compose ls -a --format json`.
type fleetComposeProject struct {
	Name  string
	Files []string
}

// fleetComposeProjects parses `docker compose ls -a --format json` output.
func fleetComposeProjects(answer string) []fleetComposeProject {
	var jsonLine string
	for _, line := range splitRustLines(answer) {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "[") {
			jsonLine = line
			break
		}
	}
	if jsonLine == "" {
		return nil
	}
	var raw []struct {
		Name        string `json:"Name"`
		ConfigFiles string `json:"ConfigFiles"`
	}
	if err := json.Unmarshal([]byte(jsonLine), &raw); err != nil {
		return nil
	}
	var out []fleetComposeProject
	for _, p := range raw {
		if p.Name == "" || p.ConfigFiles == "" {
			continue
		}
		var files []string
		for _, f := range strings.Split(p.ConfigFiles, ",") {
			if f = fleetHomeRelative(strings.TrimSpace(f)); f != "" {
				files = append(files, f)
			}
		}
		if len(files) > 0 {
			out = append(out, fleetComposeProject{Name: p.Name, Files: files})
		}
	}
	return out
}

// fleetFixImagesNamed returns sh that prints each lmice-fix/NAME image named
// in files.
func fleetFixImagesNamed(files []string) string {
	var b strings.Builder
	for _, file := range files {
		fmt.Fprintf(&b, "sed -n \"s/^[[:space:]]*image:[[:space:]]*\\\"\\{0,1\\}lmice-fix\\/\\([a-z0-9._-]*\\):.*/\\1/p\" %s 2>/dev/null\n", fleetDevicePath(file))
	}
	return b.String()
}

// fleetFixDockerfiles converts image names from fleetFixImagesNamed into their
// kept Dockerfile paths.
func fleetFixDockerfiles(answer string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range splitRustLines(answer) {
		name := strings.TrimSpace(line)
		if name == "" || seen[name] {
			continue
		}
		valid := true
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("._-", c) >= 0) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		seen[name] = true
		out = append(out, fmt.Sprintf("%s/%s/Dockerfile", fleetFixDir, name))
	}
	return out
}

// fleetDeclare decides, path by path, what capture adds to spec's entry.
func fleetDeclare(dir string, spec fleetfile.Device) (fleetDeclared, error) {
	notKept, tweakDirs, err := fleetTweaksRead(spec.Name)
	if err != nil {
		return fleetDeclared{}, err
	}
	var paths []string
	for _, entry := range notKept {
		p := entry
		if _, after, ok := strings.Cut(entry, ": "); ok {
			p = after
		}
		paths = append(paths, fleetHomeRelative(p))
	}
	aptOut, err := fleetRunQuick(spec.Name, fleetAptSourcesScript)
	if err != nil {
		return fleetDeclared{}, err
	}
	for _, line := range splitRustLines(aptOut) {
		if p, ok := strings.CutPrefix(line, "source="); ok {
			paths = append(paths, strings.TrimSpace(p))
		} else if p, ok := strings.CutPrefix(line, "keyring="); ok {
			paths = append(paths, strings.TrimSpace(p))
		}
	}
	composeOut, err := fleetRunQuick(spec.Name, fleetComposeListScript)
	if err != nil {
		return fleetDeclared{}, err
	}
	var compose []string
	for _, proj := range fleetComposeProjects(composeOut) {
		entry := proj.Name + ":" + strings.Join(proj.Files, ",")
		known := false
		for _, e := range spec.Compose {
			if n, _, ok := fleetfile.ComposeEntry(e); ok && n == proj.Name {
				known = true
				break
			}
		}
		if _, _, ok := fleetfile.ComposeEntry(entry); known || !ok {
			continue
		}
		var script strings.Builder
		for i, f := range proj.Files {
			fmt.Fprintf(&script, "git -C \"$(dirname %s)\" rev-parse --is-inside-work-tree >/dev/null 2>&1 || echo out=%d\n", fleetDevicePath(f), i)
		}
		ans, err := fleetRunQuick(spec.Name, script.String())
		if err != nil {
			return fleetDeclared{}, err
		}
		ansLines := splitRustLines(ans)
		for i, f := range proj.Files {
			if slices.Contains(ansLines, fmt.Sprintf("out=%d", i)) {
				paths = append(paths, f)
			}
		}
		compose = append(compose, entry)
	}

	var allComposeFiles []string
	for _, entry := range append(append([]string{}, spec.Compose...), compose...) {
		if _, files, ok := fleetfile.ComposeEntry(entry); ok {
			allComposeFiles = append(allComposeFiles, files...)
		}
	}
	if len(allComposeFiles) > 0 {
		out, err := fleetRunQuick(spec.Name, fleetFixImagesNamed(allComposeFiles))
		if err != nil {
			return fleetDeclared{}, err
		}
		paths = append(paths, fleetFixDockerfiles(out)...)
	}

	kept := fleetItems(spec)
	seen := map[string]bool{}
	var filtered []string
	for _, p := range paths {
		if !(strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "/")) ||
			strings.Contains(p, "..") ||
			strings.ContainsAny(p, "'\"\n$`\\*") ||
			fleetKeptByItems(kept, p) ||
			slices.ContainsFunc(spec.NotKept, func(nk string) bool { return fleetCovers(nk, p) }) ||
			seen[p] {
			continue
		}
		seen[p] = true
		filtered = append(filtered, p)
	}

	declared := fleetDeclared{Compose: compose}
	var candidates []string
	for _, p := range filtered {
		switch why := fleetKeptElsewhere(p); why {
		case fleetKeptFirewall:
			if !spec.Firewall {
				declared.Firewall = true
			}
			declared.keepOut(fleetKeptFirewall, p)
		case "":
			candidates = append(candidates, p)
		default:
			declared.keepOut(why, p)
		}
	}
	if err := fleetJudge(dir, spec, candidates, &declared); err != nil {
		return fleetDeclared{}, err
	}

	type unitEntry struct {
		name string
		user bool
	}
	var units []unitEntry
	for _, p := range declared.Files {
		if name, isUser, ok := fleetUnitFile(p); ok {
			units = append(units, unitEntry{name: name, user: isUser})
		}
	}
	if len(units) > 0 {
		var script strings.Builder
		script.WriteString("export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"\n")
		for _, u := range units {
			flag := ""
			if u.user {
				flag = "--user "
			}
			fmt.Fprintf(&script, "[ \"$(systemctl %sis-enabled %s 2>/dev/null)\" = enabled ] && echo \"enabled=%s\"\n", flag, u.name, u.name)
		}
		script.WriteString("true\n")
		ans, err := fleetRunQuick(spec.Name, script.String())
		if err != nil {
			return fleetDeclared{}, err
		}
		ansLines := splitRustLines(ans)
		for _, u := range units {
			if !slices.Contains(ansLines, "enabled="+u.name) {
				continue
			}
			if u.user {
				if svc, ok := strings.CutSuffix(u.name, ".service"); ok && !slices.Contains(spec.Services, svc) {
					declared.Services = append(declared.Services, svc)
				}
			} else if !slices.Contains(spec.SystemServices, u.name) {
				declared.SystemServices = append(declared.SystemServices, u.name)
			}
		}
	}

	dirs, err := fleetTweakFolders(spec, kept, tweakDirs)
	if err != nil {
		return fleetDeclared{}, err
	}
	declared.Dirs = dirs
	if err := fleetOwnState(spec, &declared); err != nil {
		return fleetDeclared{}, err
	}
	if err := fleetPackageUnits(spec, &declared); err != nil {
		return fleetDeclared{}, err
	}
	if err := fleetKeepUnitFiles(dir, spec, &declared); err != nil {
		return fleetDeclared{}, err
	}
	return declared, nil
}

func fleetTweakFolders(spec fleetfile.Device, kept []fleetItem, folders []string) ([]string, error) {
	var want []string
	for _, p := range folders {
		if fleetKeptByItems(kept, p) ||
			slices.ContainsFunc(spec.NotKept, func(nk string) bool { return fleetCovers(nk, p) }) ||
			fleetKeptElsewhere(p) != "" {
			continue
		}
		already := false
		for _, entry := range spec.Dirs {
			if d, ok := fleetfile.ParseDirSpec(entry); ok && d.Path == p {
				already = true
				break
			}
		}
		if already {
			continue
		}
		if _, ok := fleetfile.ParseDirSpec(p + " 755 root:root"); !ok {
			continue
		}
		want = append(want, p)
	}
	if len(want) == 0 {
		return nil, nil
	}
	var script strings.Builder
	script.WriteString("s=; sudo -n true 2>/dev/null && s='sudo -n'\n")
	for i, p := range want {
		fmt.Fprintf(&script, "$s test -d '%s' && echo \"%d=$($s stat -c '%%a %%U:%%G' '%s')\"\n", p, i, p)
	}
	script.WriteString("true\n")
	ans, err := fleetRunQuick(spec.Name, script.String())
	if err != nil {
		return nil, err
	}
	ansLines := splitRustLines(ans)
	var out []string
	for i, p := range want {
		prefix := fmt.Sprintf("%d=", i)
		for _, line := range ansLines {
			if state, ok := strings.CutPrefix(line, prefix); ok {
				if d, ok := fleetfile.ParseDirSpec(p + " " + strings.TrimSpace(state)); ok && d.User != "UNKNOWN" && d.Group != "UNKNOWN" {
					out = append(out, d.Entry())
				}
				break
			}
		}
	}
	return out, nil
}

func fleetPackageUnits(spec fleetfile.Device, declared *fleetDeclared) error {
	if !slices.Contains(spec.Linuxmice, "setup") {
		return nil
	}
	raw, err := fleetRunQuick(spec.Name, `cat "$HOME/.config/linuxmice/setup.toml" 2>/dev/null || true`)
	if err != nil {
		return err
	}
	doc, err := toml.Parse(raw)
	if err != nil {
		return nil
	}
	if _, ok := doc["device"]; !ok {
		return nil
	}
	if _, ok := doc["system"]; !ok {
		return nil
	}
	strList := func(key string) []string {
		arr, _ := doc[key].([]any)
		var out []string
		for _, v := range arr {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	skip := strList("skip")
	var pkgs []string
	for _, p := range strList("packages") {
		if !slices.Contains(skip, p) {
			pkgs = append(pkgs, p)
		}
	}
	ans, err := fleetRunQuick(spec.Name, fleetPackageUnitsScript)
	if err != nil {
		return err
	}
	sys, usr := fleetPackageUnitsFrom(ans, pkgs)
	for _, u := range sys {
		if !slices.Contains(spec.SystemServices, u) && !slices.Contains(declared.SystemServices, u) {
			declared.SystemServices = append(declared.SystemServices, u)
		}
	}
	for _, s := range usr {
		if !slices.Contains(spec.Services, s) && !slices.Contains(declared.Services, s) {
			declared.Services = append(declared.Services, s)
		}
	}
	return nil
}

func fleetPackageUnitsFrom(answer string, packages []string) (system, user []string) {
	for _, line := range splitRustLines(answer) {
		scope, rest, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		unit, owner, _ := strings.Cut(rest, "|")
		stem := unit
		if idx := strings.LastIndex(unit, "."); idx >= 0 {
			stem = unit[:idx]
		}
		if before, _, ok := strings.Cut(stem, "@"); ok {
			stem = before
		}
		carried := slices.Contains(packages, owner) || slices.Contains(packages, stem)
		if !fleetfile.UnitName(unit) || strings.Contains(unit, "@.") || !carried {
			continue
		}
		isPlatform := false
		for _, own := range fleetPlatformUnits {
			if strings.HasPrefix(unit, own) {
				isPlatform = true
				break
			}
		}
		if isPlatform {
			continue
		}
		switch scope {
		case "system":
			if !slices.Contains(system, unit) {
				system = append(system, unit)
			}
		case "user":
			if svc, ok := strings.CutSuffix(unit, ".service"); ok && !slices.Contains(user, svc) {
				user = append(user, svc)
			}
		}
	}
	return system, user
}

func fleetOwnState(spec fleetfile.Device, declared *fleetDeclared) error {
	var script strings.Builder
	script.WriteString("command -v systemctl >/dev/null 2>&1 || exit 0\necho systemd\n")
	for _, o := range fleetfile.OwnSettings {
		fmt.Fprintf(&script, "systemctl is-enabled %s >/dev/null 2>&1 && echo setting=%s\n", o.Unit, o.Name)
	}
	script.WriteString("true\n")
	ans, err := fleetRunQuick(spec.Name, script.String())
	if err != nil {
		return err
	}
	var on []string
	if slices.Contains(splitRustLines(ans), "systemd") {
		var report struct {
			Status    string `json:"status"`
			Detail    string `json:"detail"`
			Schedules []struct {
				Name       string `json:"name"`
				On         bool   `json:"on"`
				Switchable bool   `json:"switchable"`
			} `json:"schedules"`
		}
		if err := fleetSelfJSON([]string{"schedules", "-d", spec.Name, "--format", "json"}, 90*time.Second, &report); err != nil {
			return err
		}
		if report.Status == "error" {
			return fmt.Errorf("%s: %s", spec.Name, report.Detail)
		}
		for _, s := range report.Schedules {
			if s.On && s.Switchable {
				on = append(on, s.Name)
			}
		}
	}
	schedules, settings := fleetOwnStateFrom(ans, on, spec)
	declared.Schedules = append(declared.Schedules, schedules...)
	declared.Settings = append(declared.Settings, settings...)
	return nil
}

func fleetOwnStateFrom(answer string, on []string, spec fleetfile.Device) (schedules, settings []string) {
	for _, name := range on {
		if !slices.Contains(spec.Schedules, name) {
			schedules = append(schedules, name)
		}
	}
	for _, line := range splitRustLines(answer) {
		name, ok := strings.CutPrefix(line, "setting=")
		if !ok {
			continue
		}
		if slices.ContainsFunc(fleetfile.OwnSettings, func(o fleetfile.OwnSetting) bool { return o.Name == name }) &&
			!slices.Contains(spec.Settings, name) {
			settings = append(settings, name)
		}
	}
	return schedules, settings
}

type fleetUnitRef struct {
	Name string
	User bool
}

func fleetUnitFilesScript(units []fleetUnitRef) string {
	var b strings.Builder
	b.WriteString("command -v systemctl >/dev/null 2>&1 || exit 0\nexport XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"\n")
	for _, u := range units {
		if !fleetfile.UnitName(u.Name) {
			continue
		}
		sc := "systemctl"
		if u.User {
			sc = "systemctl --user"
		}
		fmt.Fprintf(&b, "u=%s; f=$(%s show -p FragmentPath --value -- \"$u\" 2>/dev/null); [ -n \"$f\" ] || echo \"none=$u\"\n"+
			"for p in $f $(%s show -p DropInPaths --value -- \"$u\" 2>/dev/null); do echo \"file=$u|$p\"; done\n"+
			"for t in $(%s show -p Triggers --value -- \"$u\" 2>/dev/null); do for p in $(%s show -p FragmentPath -p DropInPaths --value -- \"$t\" 2>/dev/null); do echo \"file=$u|$p\"; done; done\n",
			u.Name, sc, sc, sc, sc)
	}
	b.WriteString("true\n")
	return b.String()
}

func fleetUnitFilesFrom(answer string) (files [][2]string, none []string) {
	for _, line := range splitRustLines(answer) {
		if u, ok := strings.CutPrefix(line, "none="); ok {
			none = append(none, u)
			continue
		}
		rest, ok := strings.CutPrefix(line, "file=")
		if !ok {
			continue
		}
		unit, p, ok := strings.Cut(rest, "|")
		if !ok {
			continue
		}
		packaged := strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/lib/") || strings.HasPrefix(p, "/run/") ||
			p == "/dev/null" || !strings.HasPrefix(p, "/")
		pair := [2]string{unit, fleetHomeRelative(p)}
		if !packaged && !slices.Contains(files, pair) {
			files = append(files, pair)
		}
	}
	return files, none
}

func fleetKeepUnitFiles(dir string, spec fleetfile.Device, declared *fleetDeclared) error {
	var units []fleetUnitRef
	for _, u := range append(append([]string{}, spec.SystemServices...), declared.SystemServices...) {
		units = append(units, fleetUnitRef{Name: u, User: false})
	}
	for _, s := range append(append([]string{}, spec.Services...), declared.Services...) {
		units = append(units, fleetUnitRef{Name: s + ".service", User: true})
	}
	if len(units) == 0 {
		return nil
	}
	ans, err := fleetRunQuick(spec.Name, fleetUnitFilesScript(units))
	if err != nil {
		return err
	}
	files, none := fleetUnitFilesFrom(ans)
	kept := fleetItems(spec)
	isKept := func(p string) bool {
		if fleetKeptByItems(kept, p) {
			return true
		}
		for _, f := range declared.Files {
			if fleetCovers(f, p) {
				return true
			}
		}
		return false
	}
	var candidates []string
	for _, pair := range files {
		p := pair[1]
		if !isKept(p) &&
			!slices.ContainsFunc(spec.NotKept, func(nk string) bool { return fleetCovers(nk, p) }) &&
			!slices.Contains(candidates, p) {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) > 0 {
		if err := fleetJudge(dir, spec, candidates, declared); err != nil {
			return err
		}
	}
	for _, u := range none {
		declared.UnitsNotKept = append(declared.UnitsNotKept, fmt.Sprintf("%s: no unit file on the device", u))
	}
	for _, pair := range files {
		unit, p := pair[0], pair[1]
		if !isKept(p) && !slices.ContainsFunc(spec.NotKept, func(nk string) bool { return fleetCovers(nk, p) }) {
			why := "not on the device"
			for _, g := range declared.NotKept {
				if slices.Contains(g.Paths, p) {
					why = g.Reason
					break
				}
			}
			declared.UnitsNotKept = append(declared.UnitsNotKept, fmt.Sprintf("%s: %s is not kept (%s)", unit, p, why))
		}
	}
	return nil
}

func fleetJudge(_ string, spec fleetfile.Device, candidates []string, declared *fleetDeclared) error {
	if len(candidates) > 0 {
		var script strings.Builder
		script.WriteString("s=; sudo -n true 2>/dev/null && s='sudo -n'\njudge() { [ -e \"$2\" ] || { echo \"$1=absent\"; return; }\n  big=$($s find \"$2\" -type f \\( -size +1024k -o -exec sh -c '[ -s \"$0\" ] && ! grep -Iq . \"$0\"' {} \\; \\) -print -quit 2>/dev/null)\n  [ -n \"$big\" ] && echo \"$1=binary\" || echo \"$1=text\"\n}\n")
		for i, p := range candidates {
			fmt.Fprintf(&script, "judge %d %s\n", i, fleetDevicePath(p))
		}
		ans, err := fleetRunQuick(spec.Name, script.String())
		if err != nil {
			return err
		}
		ansLines := splitRustLines(ans)
		var next []string
		for i, p := range candidates {
			st := "absent"
			prefix := fmt.Sprintf("%d=", i)
			for _, line := range ansLines {
				if v, ok := strings.CutPrefix(line, prefix); ok {
					st = v
					break
				}
			}
			switch {
			case st == "text":
				next = append(next, p)
			case st == "binary" && fleetAptKeyring(p):
				next = append(next, p)
			case st == "binary":
				declared.keepOut(fleetKeptNotText, p)
			}
		}
		candidates = next
	}
	if len(candidates) == 0 {
		return nil
	}
	probe := fleetfile.Device{
		Name:  spec.Name,
		Files: candidates,
		Data:  spec.Data,
	}
	staging, err := fleetTempDir("declare-" + spec.Name)
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if _, err := fleetFetch(spec.Name, probe, staging); err != nil {
		return err
	}
	for _, it := range fleetItems(probe) {
		copyPath := filepath.Join(staging, filepath.FromSlash(it.InRepo))
		info, err := os.Lstat(copyPath)
		if err != nil {
			continue
		}
		var files []string
		if info.IsDir() {
			files = fleetWalk(copyPath)
		} else {
			files = []string{copyPath}
		}
		secret := false
		for _, f := range files {
			if raw, err := os.ReadFile(f); err == nil && utf8.Valid(raw) && len(fleetSecretLines(string(raw))) > 0 {
				secret = true
				break
			}
		}
		binary := false
		if !fleetAptKeyring(it.OnDevice) {
			for _, f := range files {
				if fleetLeftOut(f) {
					binary = true
					break
				}
			}
		}
		switch {
		case secret:
			declared.keepOut(fleetKeptSecret, it.OnDevice)
		case binary:
			declared.keepOut(fleetKeptNotText, it.OnDevice)
		default:
			declared.Files = append(declared.Files, it.OnDevice)
		}
	}
	return nil
}

// --- Editing the fleet file text in place ---

type fleetDeviceBlock struct {
	Name  string
	Start int
	End   int
}

// fleetDeviceBlocks finds each [[device]] block's name and [start, end) line
// range in order.
func fleetDeviceBlocks(lines []string) []fleetDeviceBlock {
	var blocks []fleetDeviceBlock
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, `["`) {
			if len(blocks) > 0 && blocks[len(blocks)-1].End == -1 {
				blocks[len(blocks)-1].End = i
			}
			if trimmed == "[[device]]" {
				blocks = append(blocks, fleetDeviceBlock{Start: i, End: -1})
			}
			continue
		}
		if len(blocks) > 0 && blocks[len(blocks)-1].End == -1 && blocks[len(blocks)-1].Name == "" {
			if k, v, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(k) == "name" {
				if doc, err := toml.Parse("name = " + strings.TrimSpace(v)); err == nil {
					if name, ok := doc["name"].(string); ok {
						blocks[len(blocks)-1].Name = name
					}
				}
			}
		}
	}
	if len(blocks) > 0 && blocks[len(blocks)-1].End == -1 {
		blocks[len(blocks)-1].End = len(lines)
	}
	return blocks
}

// fleetKeySpan finds key = ... inside lines[start:end], returning [from, to)
// where a multi-line list ends right after its closing `]` line.
func fleetKeySpan(lines []string, start, end int, key string) (int, int, bool) {
	at := -1
	for i := start; i < end; i++ {
		if strings.HasPrefix(strings.TrimLeft(lines[i], " \t"), "#") {
			continue
		}
		if k, _, ok := strings.Cut(lines[i], "="); ok && strings.TrimSpace(k) == key {
			at = i
			break
		}
	}
	if at < 0 {
		return 0, 0, false
	}
	_, v, _ := strings.Cut(lines[at], "=")
	val := strings.TrimSpace(v)
	if strings.HasPrefix(val, "[") {
		if _, err := toml.Parse("x = " + val); err != nil {
			for i := at + 1; i < end; i++ {
				if strings.TrimSpace(lines[i]) == "]" {
					return at, i + 1, true
				}
			}
			return 0, 0, false
		}
	}
	return at, at + 1, true
}

// fleetDeclareInText writes declared into device's [[device]] entry in text,
// keeping existing comments and layout intact, and re-validates with Parse.
func fleetDeclareInText(text, device string, declared fleetDeclared, date string) (string, error) {
	lines := splitRustLines(text)
	type addGroup struct {
		comment string
		values  []string
	}
	addKey := func(key string, groups []addGroup) error {
		hasAny := false
		for _, g := range groups {
			if len(g.values) > 0 {
				hasAny = true
				break
			}
		}
		if !hasAny {
			return nil
		}
		var blk fleetDeviceBlock
		found := false
		for _, b := range fleetDeviceBlocks(lines) {
			if b.Name == device {
				blk, found = b, true
				break
			}
		}
		if !found {
			return fmt.Errorf("the fleet file has no [[device]] named %s", device)
		}
		var added []string
		for _, g := range groups {
			if len(g.values) == 0 {
				continue
			}
			if g.comment != "" {
				added = append(added, "  # "+g.comment)
			}
			for _, v := range g.values {
				added = append(added, fmt.Sprintf("  %s,", toml.Quote(v)))
			}
		}
		at, stop, ok := fleetKeySpan(lines, blk.Start, blk.End, key)
		switch {
		case ok && stop > at+1:
			// Multi-line list: insert right before the closing `]`.
			pos := stop - 1
			next := make([]string, 0, len(lines)+len(added))
			next = append(next, lines[:pos]...)
			next = append(next, added...)
			next = append(next, lines[pos:]...)
			lines = next
		case ok:
			_, rawVal, _ := strings.Cut(lines[at], "=")
			doc, err := toml.Parse("x = " + rawVal)
			if err != nil {
				return fmt.Errorf("%s's %s is not a list: %w", device, key, err)
			}
			arr, ok := doc["x"].([]any)
			if !ok {
				return fmt.Errorf("%s's %s is not a list", device, key)
			}
			block := []string{key + " = ["}
			for _, item := range arr {
				if s, ok := item.(string); ok {
					block = append(block, fmt.Sprintf("  %s,", toml.Quote(s)))
				} else {
					block = append(block, fmt.Sprintf("  %v,", item))
				}
			}
			block = append(block, added...)
			block = append(block, "]")
			next := make([]string, 0, len(lines)-1+len(block))
			next = append(next, lines[:at]...)
			next = append(next, block...)
			next = append(next, lines[at+1:]...)
			lines = next
		default:
			nameAt := blk.Start
			for i := blk.Start; i < blk.End; i++ {
				if k, _, ok := strings.Cut(lines[i], "="); ok && strings.TrimSpace(k) == "name" {
					nameAt = i
					break
				}
			}
			block := []string{key + " = ["}
			block = append(block, added...)
			block = append(block, "]")
			next := make([]string, 0, len(lines)+len(block))
			next = append(next, lines[:nameAt+1]...)
			next = append(next, block...)
			next = append(next, lines[nameAt+1:]...)
			lines = next
		}
		return nil
	}

	note := func(what string) string { return fmt.Sprintf("lmice fleet capture, %s: %s", date, what) }
	if err := addKey("files", []addGroup{{note("files its tweaks name"), declared.Files}}); err != nil {
		return "", err
	}
	nkGroups := make([]addGroup, len(declared.NotKept))
	for i, g := range declared.NotKept {
		nkGroups[i] = addGroup{comment: note(g.Reason), values: g.Paths}
	}
	if err := addKey("not_kept", nkGroups); err != nil {
		return "", err
	}
	if err := addKey("services", []addGroup{{note("enabled user units its tweaks name or a carried package installed"), declared.Services}}); err != nil {
		return "", err
	}
	if err := addKey("system_services", []addGroup{{note("enabled system units its tweaks name or a carried package installed"), declared.SystemServices}}); err != nil {
		return "", err
	}
	if err := addKey("schedules", []addGroup{{note("lmice's own timers that are on"), declared.Schedules}}); err != nil {
		return "", err
	}
	if err := addKey("settings", []addGroup{{note("lmice's own settings that are on"), declared.Settings}}); err != nil {
		return "", err
	}
	if err := addKey("compose", []addGroup{{note("its compose projects (docker compose ls -a)"), declared.Compose}}); err != nil {
		return "", err
	}
	if err := addKey("dirs", []addGroup{{note("folders its tweaks name whose contents are not carried: made empty by a rebuild"), declared.Dirs}}); err != nil {
		return "", err
	}
	if declared.Firewall {
		var blk fleetDeviceBlock
		found := false
		for _, b := range fleetDeviceBlocks(lines) {
			if b.Name == device {
				blk, found = b, true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("the fleet file has no [[device]] named %s", device)
		}
		if at, _, ok := fleetKeySpan(lines, blk.Start, blk.End, "firewall"); ok {
			lines[at] = "firewall = true"
		} else {
			nameAt := blk.Start
			for i := blk.Start; i < blk.End; i++ {
				if k, _, ok := strings.Cut(lines[i], "="); ok && strings.TrimSpace(k) == "name" {
					nameAt = i
					break
				}
			}
			next := make([]string, 0, len(lines)+1)
			next = append(next, lines[:nameAt+1]...)
			next = append(next, "firewall = true")
			next = append(next, lines[nameAt+1:]...)
			lines = next
		}
	}
	out := strings.Join(lines, "\n")
	if strings.HasSuffix(text, "\n") {
		out += "\n"
	}
	if _, _, err := fleetfile.Parse(out, fleetIntegrations(fleetfile.Dir())); err != nil {
		return "", fmt.Errorf("the declared fleet file would not read back: %w", err)
	}
	return out, nil
}

// fleetWrittenHere are files the controller writes into devices/D/ itself,
// preserved when capture replaces devices/D/ with freshly fetched files.
var fleetWrittenHere = []string{"globals.toml"}

func fleetKeepWrittenHere(target, fresh string) error {
	for _, name := range fleetWrittenHere {
		oldPath, newPath := filepath.Join(target, name), filepath.Join(fresh, name)
		info, err := os.Stat(oldPath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if _, err := os.Stat(newPath); err == nil {
			continue
		}
		raw, err := os.ReadFile(oldPath)
		if err != nil {
			return err
		}
		if err := os.WriteFile(newPath, raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

type fleetDeclareOutcome struct {
	said     string
	notSaved []string
}

func fleetDeclareAll(devices []string) (map[string]fleetDeclareOutcome, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return nil, err
	}
	dir := fleetfile.Dir()
	path, err := fleetfile.Place(dir)
	if err != nil {
		return nil, err
	}
	date := time.Now().Format("2006-01-02")
	said := map[string]fleetDeclareOutcome{}
	for _, spec := range fleetAsked(loaded.File, devices) {
		if spec.OS == "windows" || !fleetFilesKept(spec) {
			continue
		}
		var line []string
		var notSaved []string
		if slices.Contains(spec.Linuxmice, "setup") {
			if _, err := fleetRunLong(spec.Name, fleetLMICE+" --yes setup save >/dev/null 2>&1 && echo saved"); err != nil {
				line = append(line, fmt.Sprintf("setup file not saved: %v", err))
				notSaved = append(notSaved, "setup file")
			} else {
				line = append(line, "setup file saved anew")
			}
		}
		if fleetSavesGlobalTools(spec) {
			var ans struct {
				Tools []any `json:"tools"`
			}
			if err := fleetSelfJSON([]string{"deps", "globals", "--device", spec.Name, "--save", "--yes", "--format", "json"}, fleetStepTimeout, &ans); err != nil {
				line = append(line, fmt.Sprintf("global tools not saved: %v", err))
				notSaved = append(notSaved, "global tools")
			} else {
				line = append(line, fmt.Sprintf("%d global tool(s) saved", len(ans.Tools)))
			}
		}
		declared, err := fleetDeclare(dir, spec)
		if err != nil {
			line = append(line, fmt.Sprintf("not declared: %v", err))
		} else if !declared.isEmpty() {
			for _, u := range declared.UnitsNotKept {
				notSaved = append(notSaved, "unit "+u)
			}
			text, err := fleetReadText(path)
			if err != nil {
				return nil, err
			}
			updated, err := fleetDeclareInText(text, spec.Name, declared, date)
			if err != nil {
				line = append(line, fmt.Sprintf("not declared: %v", err))
			} else if err := fleetWriteText(path, updated); err != nil {
				return nil, err
			} else {
				line = append(line, declared.summary())
			}
		}
		if len(line) > 0 {
			said[spec.Name] = fleetDeclareOutcome{
				said:     strings.Join(line, "; "),
				notSaved: notSaved,
			}
		}
	}
	return said, nil
}

// textFleetCapture formats FleetCaptureReport for a person.
func textFleetCapture(report FleetCaptureReport) string {
	lines := make([]string, 0, len(report.Devices)+1)
	for _, d := range report.Devices {
		lines = append(lines, fmt.Sprintf("%-12s %-8s %s", d.Device, d.State, d.Detail))
	}
	if report.Changes == "" {
		lines = append(lines, "no changes")
	} else {
		lines = append(lines, "changed in the fleet folder (commit them):\n"+report.Changes)
	}
	return strings.Join(lines, "\n")
}
