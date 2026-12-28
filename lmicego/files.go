// `lmice files` (ADR 0090): look into a folder on any fleet device and bring
// a file or folder from one device to another. Copies go over the fleet's
// SSH (scp); between two other devices they pass through this one. Nothing
// is ever overwritten: a name already taken gets " (2)", " (3)", ...
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	filesSchema        = "linuxmice.files.v1"
	copyPlanSchema     = "linuxmice.copy.plan.v1"
	filesDefaultFolder = "~/Downloads"
	filesListTimeout   = 30 * time.Second
	filesPlanTimeout   = 120 * time.Second
)

// cmdFiles is `lmice files` in the command table (main.go).
var cmdFiles = Command{
	Name:    "files",
	About:   "Look into a folder on any device; bring a file or folder from one device to another",
	Details: "Lists a folder on a fleet device (Linux, macOS or Windows; this one when --device is left out): folders first, sizes and dates. `copy FROM TO` brings a file or folder from one device to another over the fleet's SSH. FROM is DEVICE:PATH (a plain path means this device); TO is DEVICE or DEVICE:FOLDER, and the folder is ~/Downloads when left out and made when missing. Between two other devices the copy passes through this one. Nothing is overwritten: a name already taken gets \" (2)\", \" (3)\", ... Paths are ~, ~/PATH or absolute (C:/... on Windows).",
	Example: "lmice files; lmice files --device laptop ~/Desktop; lmice files copy laptop:~/Desktop/report.pdf server1; lmice files copy laptop:~/Pictures/trip server1:~/Pictures",
	Changes: true,
	Data:    dataShows,
	words:   true,
	options: "Subcommand: copy FROM TO (bring a file or folder from one device to another; never overwrites). Options: FOLDER (~, ~/PATH or absolute; default ~), -d/--device DEVICE, --config FILE, -n/--dry-run, -y/--yes, -o json\n",
	run:     runFiles,
}

// FilesListing is `lmice files -o json` (linuxmice.files.v1).
type FilesListing struct {
	Schema  string       `json:"schema"`
	Device  string       `json:"device"`
	Path    string       `json:"path"`
	Parent  *string      `json:"parent"`
	Entries []FilesEntry `json:"entries"`
}

// FilesEntry is one file or folder in a FilesListing.
type FilesEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Folder   bool   `json:"folder"`
	Bytes    uint64 `json:"bytes"`
	Modified int64  `json:"modified"`
}

// FilesCopyReport is `lmice files copy -o json` (linuxmice.files.v1).
type FilesCopyReport struct {
	Schema     string `json:"schema"`
	FromDevice string `json:"from_device"`
	FromPath   string `json:"from_path"`
	ToDevice   string `json:"to_device"`
	ToPath     string `json:"to_path"`
	Folder     bool   `json:"folder"`
	Route      string `json:"route"`
	Executed   bool   `json:"executed"`
	Copied     bool   `json:"copied"`
	Detail     string `json:"detail"`
}

// FilesCopyPlan is the plan shown before copying onto a data = "local" device.
type FilesCopyPlan struct {
	SchemaVersion string           `json:"schema_version"`
	FromDevice    string           `json:"from_device"`
	FromPath      string           `json:"from_path"`
	Folder        bool             `json:"folder"`
	ToDevice      string           `json:"to_device"`
	ToPath        string           `json:"to_path"`
	Files         []FilesPlanEntry `json:"files"`
	Count         int              `json:"count"`
	TotalBytes    uint64           `json:"total_bytes"`
	Detail        string           `json:"detail"`
}

// FilesPlanEntry is one file and its size in FilesCopyPlan.
type FilesPlanEntry struct {
	Path  string `json:"path"`
	Bytes uint64 `json:"bytes"`
}

// Variables replaced in tests so nothing touches real SSH, SCP or files.
var (
	filesLoadInventory = func(config string) (fleetInventory, error) {
		return readFleetInventory(config)
	}
	filesRunShell = func(m Machine, this, script string, windows bool, timeout time.Duration) (ok bool, stdout, stderr string, err error) {
		var r ran
		if windows {
			r = windowsRunOn(m, this, powershellArgv(), powershellStdin(powershellPrelude+script), timeout)
		} else {
			r = runOn(m, this, []string{"sh", "-s"}, script, timeout)
		}
		if r.TimedOut {
			return false, r.Stdout, r.Stderr, fmt.Errorf("timed out after %s", timeout)
		}
		if r.Err != nil {
			if r.Code > 0 {
				return false, r.Stdout, r.Stderr, nil
			}
			return false, r.Stdout, r.Stderr, r.Err
		}
		return true, r.Stdout, r.Stderr, nil
	}
	filesRunSCP = func(inv fleetInventory, device, source, dest string, recursive bool) error {
		m, err := findMachine(inv.machinesSlice(), device)
		if err != nil {
			return err
		}
		if m.Refused != "" {
			return errors.New(m.Refused)
		}
		if why := runOnAway(m, inv.ThisDevice); why != "" {
			return errors.New(why)
		}
		var argv []string
		if m.Kind == "server" {
			opts, err := filesServerSCPArgs(inv.AliasSSH, recursive)
			if err != nil {
				return err
			}
			argv = append([]string{scpBinary()}, opts...)
		} else {
			dev, ok := deviceOfID(inv.Devices, device)
			if !ok {
				return fmt.Errorf("device %s not found in fleet inventory", device)
			}
			if err := requireFleetKey(inv.KeyPath); err != nil {
				return err
			}
			argv = append([]string(nil), fleetSSHForms(inv.KeyPath, dev)["scp"]...)
			if recursive {
				argv = append(argv, "-r")
			}
		}
		argv = append(argv, "--", source, dest)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := filesFirstLine(stderr.String())
			if msg == "no answer" {
				return fmt.Errorf("the copy with %s failed: %w", device, err)
			}
			return fmt.Errorf("the copy with %s failed: %s", device, msg)
		}
		return nil
	}
	filesRunLocalCopy = func(fromAbs, toAbs string) error {
		var stderr bytes.Buffer
		cmd := exec.Command("cp", "-Rp", "--", fromAbs, toAbs)
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := filesFirstLine(stderr.String())
			if msg != "no answer" {
				return fmt.Errorf("cp %s %s failed: %s", fromAbs, toAbs, msg)
			}
			return fmt.Errorf("cp %s %s failed", fromAbs, toAbs)
		}
		return nil
	}
)

func (inv fleetInventory) machinesSlice() []Machine {
	out := make([]Machine, len(inv.Machines))
	for i, m := range inv.Machines {
		out[i] = m.machine()
	}
	return out
}

func deviceOfID(devices []fleetDevice, id string) (fleetDevice, bool) {
	for _, d := range devices {
		if d.ID == id {
			return d, true
		}
	}
	return fleetDevice{}, false
}

func filesServerSCPArgs(aliasSSH []string, recursive bool) ([]string, error) {
	if len(aliasSSH) < 2 {
		return nil, errors.New("missing SSH command for server copy")
	}
	opts := aliasSSH[1:]
	if len(opts) == 0 || len(opts)%2 != 0 {
		return nil, errors.New("expected SSH -o option pairs for server copy")
	}
	for i := 0; i < len(opts); i += 2 {
		if opts[i] != "-o" || opts[i+1] == "" {
			return nil, errors.New("expected SSH -o option pairs for server copy")
		}
	}
	out := append([]string(nil), opts...)
	if recursive {
		out = append(out, "-r")
	}
	return out, nil
}

func filesTargetFor(inv fleetInventory, device string) (string, error) {
	m, err := findMachine(inv.machinesSlice(), device)
	if err != nil {
		return "", err
	}
	if m.Kind == "server" {
		if len(m.SSH) == 0 {
			return "", fmt.Errorf("server %s has no SSH alias", device)
		}
		return m.SSH[len(m.SSH)-1], nil
	}
	dev, ok := deviceOfID(inv.Devices, device)
	if !ok {
		return "", fmt.Errorf("device %s not found in fleet inventory", device)
	}
	return dev.Target, nil
}

func filesLocalDevices(inv fleetInventory) []string {
	var local []string
	if dataMarkedHere() || os.Getenv(linkVar) != "" {
		if inv.ThisDevice != "" {
			local = append(local, inv.ThisDevice)
		}
	}
	for _, m := range inv.Machines {
		if m.Data == dataLocal && !slices.Contains(local, m.ID) {
			local = append(local, m.ID)
		}
	}
	return local
}

func filesSplitFrom(this, from string) (device, path string) {
	if dev, p, ok := strings.Cut(from, ":"); ok && dev != "" && !strings.Contains(dev, "/") && len(dev) > 1 {
		return dev, p
	}
	return this, from
}

func filesSplitTo(to string) (device, folder string) {
	if dev, f, ok := strings.Cut(to, ":"); ok {
		if f == "" {
			return dev, filesDefaultFolder
		}
		return dev, f
	}
	return to, filesDefaultFolder
}

func filesOntoLocal(this, fromDevice, toDevice string, local []string) (onto string, refused string) {
	isLocal := func(dev string) bool { return slices.Contains(local, dev) }
	if isLocal(this) {
		return "", dataRefusal(dataMoves, "files copy", this, false)
	}
	if isLocal(toDevice) && !isLocal(fromDevice) {
		return toDevice, ""
	}
	if isLocal(fromDevice) {
		return "", dataRefusal(dataMoves, "files copy", fromDevice, false)
	}
	if isLocal(toDevice) {
		return "", dataRefusal(dataMoves, "files copy", toDevice, false)
	}
	return "", ""
}

func filesCheckPath(path string) error {
	absolute := strings.HasPrefix(path, "/") || (len(path) >= 2 && path[1] == ':' && ((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')))
	if !(path == "~" || strings.HasPrefix(path, "~/") || absolute) {
		return fmt.Errorf("%q: give ~, ~/PATH or an absolute path", path)
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return fmt.Errorf("%q: give ~, ~/PATH or an absolute path", path)
		}
	}
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return fmt.Errorf("%q: .. is not allowed", path)
		}
	}
	return nil
}

func validateFilesCopyPath(path, what string) error {
	if path == "" || strings.HasPrefix(path, "-") {
		return fmt.Errorf("%s %q is not a valid copy path", what, path)
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s %q contains control characters", what, path)
		}
	}
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return fmt.Errorf("%s %q may not contain ..", what, path)
		}
	}
	return nil
}

func filesShellPath(path string) string {
	if path == "~" {
		return "\"$HOME\""
	}
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return "\"$HOME\"/" + shellQuote(rest)
	}
	return shellQuote(path)
}

func filesPowerShellPath(path string) string {
	if path == "~" {
		return "$HOME"
	}
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return "(Join-Path $HOME " + psQuoted(rest) + ")"
	}
	return psQuoted(path)
}

func filesJoin(folder, name string) string {
	if strings.HasSuffix(folder, "/") {
		return folder + name
	}
	return folder + "/" + name
}

func filesParent(folder string, windows bool) *string {
	trimmed := strings.TrimRight(folder, "/")
	idx := strings.LastIndex(trimmed, "/")
	if idx < 0 {
		return nil
	}
	head := trimmed[:idx]
	if head == "" {
		if trimmed == "" {
			return nil
		}
		s := "/"
		return &s
	}
	if windows && len(head) == 2 && head[1] == ':' {
		s := head + "/"
		return &s
	}
	return &head
}

func filesNumbered(name string, number int, folder bool) string {
	if !folder {
		if idx := strings.LastIndex(name, "."); idx > 0 {
			return fmt.Sprintf("%s (%d).%s", name[:idx], number, name[idx+1:])
		}
	}
	return fmt.Sprintf("%s (%d)", name, number)
}

func filesHuman(bytes uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	val := float64(bytes)
	unit := 0
	for val >= 1024.0 && unit < len(units)-1 {
		val /= 1024.0
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", bytes)
	}
	return fmt.Sprintf("%.1f %s", val, units[unit])
}

func filesHumanKiB(kib uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	val := float64(kib) * 1024.0
	unit := 0
	for val >= 1024.0 && unit < len(units)-1 {
		val /= 1024.0
		unit++
	}
	return fmt.Sprintf("%.1f %s", val, units[unit])
}

func filesFirstLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return "no answer"
}

func filesItemName(path string) (string, error) {
	trimmed := strings.TrimRight(path, "/\\")
	idx := strings.LastIndexAny(trimmed, "/\\")
	name := trimmed
	if idx >= 0 {
		name = trimmed[idx+1:]
	}
	if name == "" || name == "~" || name == "." || name == ".." {
		return "", fmt.Errorf("%s: name a file or folder, not a home or root", path)
	}
	return name, nil
}

func filesSourceParent(path string) string {
	trimmed := strings.TrimRight(path, "/\\")
	idx := strings.LastIndexAny(trimmed, "/\\")
	if idx < 0 {
		return "~"
	}
	if idx == 0 {
		return "/"
	}
	return trimmed[:idx]
}

func filesParseListing(device, output string, windows bool) (FilesListing, error) {
	output = strings.ReplaceAll(output, "\r\n", "\n")
	lines := strings.Split(output, "\n")
	if len(lines) == 0 {
		return FilesListing{}, fmt.Errorf("%s did not answer with a folder", device)
	}
	folder := strings.ReplaceAll(strings.TrimSpace(lines[0]), "\\", "/")
	if folder == "" {
		return FilesListing{}, fmt.Errorf("%s did not answer with a folder", device)
	}
	entries := []FilesEntry{}
	for _, line := range lines[1:] {
		parts := strings.SplitN(line, "/", 4)
		if len(parts) < 4 {
			continue
		}
		kind, sizeStr, modStr, name := parts[0], parts[1], parts[2], parts[3]
		if name == "" || name == "." || name == ".." {
			continue
		}
		isDir := strings.Contains(strings.ToLower(kind), "directory")
		var size uint64
		if !isDir {
			size, _ = strconv.ParseUint(sizeStr, 10, 64)
		}
		mod, _ := strconv.ParseInt(modStr, 10, 64)
		entries = append(entries, FilesEntry{
			Name:     name,
			Path:     filesJoin(folder, name),
			Folder:   isDir,
			Bytes:    size,
			Modified: mod,
		})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Folder != entries[j].Folder {
			return entries[i].Folder
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return FilesListing{
		Schema:  filesSchema,
		Device:  device,
		Path:    folder,
		Parent:  filesParent(folder, windows),
		Entries: entries,
	}, nil
}

func filesList(inv fleetInventory, device, path string) (FilesListing, error) {
	if device == "" {
		device = inv.ThisDevice
		if device == "" {
			device = platform.DeviceName("")
		}
	}
	if path == "" {
		path = "~"
	}
	if err := filesCheckPath(path); err != nil {
		return FilesListing{}, err
	}
	m, err := findMachine(inv.machinesSlice(), device)
	if err != nil {
		if device != inv.ThisDevice {
			return FilesListing{}, err
		}
		m = Machine{ID: device}
	}
	if why := boundary(dataShows, "files", m, inv.ThisDevice, overSSH()); why != "" {
		return FilesListing{}, errors.New(why)
	}
	var script string
	if m.Windows {
		script = fmt.Sprintf(
			"$ErrorActionPreference = 'Stop'\n$i = Get-Item -Force -LiteralPath %s\n$i.FullName\nGet-ChildItem -Force -LiteralPath $i.FullName -ErrorAction SilentlyContinue | ForEach-Object { $f = $_.PSIsContainer; '{0}/{1}/{2}/{3}' -f $(if ($f) { 'directory' } else { 'file' }), $(if ($f) { 0 } else { $_.Length }), ([DateTimeOffset]$_.LastWriteTimeUtc).ToUnixTimeSeconds(), $_.Name }",
			filesPowerShellPath(path),
		)
	} else {
		script = fmt.Sprintf(
			"cd %s 2>/dev/null || { echo 'no such folder' >&2; exit 3; }\npwd\nset --\nfor f in * .[!.]* ..?*; do if [ -e \"$f\" ] || [ -L \"$f\" ]; then set -- \"$@\" \"$f\"; fi; done\n[ $# -eq 0 ] && exit 0\nif stat -c %%s . >/dev/null 2>&1; then stat -L -c '%%F/%%s/%%Y/%%n' -- \"$@\" 2>/dev/null; else stat -L -f '%%HT/%%z/%%m/%%N' -- \"$@\" 2>/dev/null; fi\nexit 0",
			filesShellPath(path),
		)
	}
	ok, stdout, stderr, err := filesRunShell(m, inv.ThisDevice, script, m.Windows, filesListTimeout)
	if err != nil {
		return FilesListing{}, fmt.Errorf("%s: %s", device, filesFirstLine(err.Error()))
	}
	if !ok {
		msg := filesFirstLine(stderr)
		if msg == "no answer" {
			msg = filesFirstLine(stdout)
		}
		return FilesListing{}, fmt.Errorf("%s: %s: %s", device, path, msg)
	}
	return filesParseListing(device, stdout, m.Windows)
}

func filesMakeFolder(inv fleetInventory, device, folder string) error {
	m, err := findMachine(inv.machinesSlice(), device)
	if err != nil {
		return err
	}
	var script string
	if m.Windows {
		script = fmt.Sprintf("New-Item -ItemType Directory -Force -Path %s | Out-Null", filesPowerShellPath(folder))
	} else {
		script = "mkdir -p " + filesShellPath(folder)
	}
	ok, stdout, stderr, err := filesRunShell(m, inv.ThisDevice, script, m.Windows, filesListTimeout)
	if err != nil {
		return fmt.Errorf("%s: %s", device, filesFirstLine(err.Error()))
	}
	if !ok {
		msg := filesFirstLine(stderr)
		if msg == "no answer" {
			msg = filesFirstLine(stdout)
		}
		return fmt.Errorf("%s: could not make %s: %s", device, folder, msg)
	}
	return nil
}

func filesTransfer(inv fleetInventory, fromDevice, fromAbs, toDevice, toPath string, folder bool) (string, error) {
	here := inv.ThisDevice
	if fromDevice == here && toDevice == here {
		return "direct", filesRunLocalCopy(fromAbs, toPath)
	}
	if fromDevice == here {
		if err := validateFilesCopyPath(toPath, "remote destination"); err != nil {
			return "", err
		}
		target, err := filesTargetFor(inv, toDevice)
		if err != nil {
			return "", err
		}
		return "direct", filesRunSCP(inv, toDevice, fromAbs, target+":"+toPath, folder)
	}
	if toDevice == here {
		if err := validateFilesCopyPath(fromAbs, "remote source"); err != nil {
			return "", err
		}
		target, err := filesTargetFor(inv, fromDevice)
		if err != nil {
			return "", err
		}
		return "direct", filesRunSCP(inv, fromDevice, target+":"+fromAbs, toPath, folder)
	}
	if err := validateFilesCopyPath(fromAbs, "remote source"); err != nil {
		return "", err
	}
	if err := validateFilesCopyPath(toPath, "remote destination"); err != nil {
		return "", err
	}
	fromTarget, err := filesTargetFor(inv, fromDevice)
	if err != nil {
		return "", err
	}
	toTarget, err := filesTargetFor(inv, toDevice)
	if err != nil {
		return "", err
	}
	relay := filepath.Join(fleetHome(), ".cache", "linuxmice", "files-relay", fmt.Sprintf("%d-%d", time.Now().UnixMilli(), os.Getpid()))
	if err := os.MkdirAll(relay, 0o700); err != nil {
		return "", fmt.Errorf("creating %s: %w", relay, err)
	}
	defer os.RemoveAll(relay)
	name, err := filesItemName(fromAbs)
	if err != nil {
		name = "copy"
	}
	staged := filepath.Join(relay, name)
	if err := filesRunSCP(inv, fromDevice, fromTarget+":"+fromAbs, staged, folder); err != nil {
		return "", err
	}
	if err := filesRunSCP(inv, toDevice, staged, toTarget+":"+toPath, folder); err != nil {
		return "", err
	}
	return "through " + here, nil
}

func filesCopy(inv fleetInventory, from, to string, execute bool) (FilesCopyReport, error) {
	here := inv.ThisDevice
	fromDevice, fromPath := filesSplitFrom(here, from)
	toDevice, toFolder := filesSplitTo(to)
	if err := filesCheckPath(fromPath); err != nil {
		return FilesCopyReport{}, err
	}
	if err := filesCheckPath(toFolder); err != nil {
		return FilesCopyReport{}, err
	}
	name, err := filesItemName(fromPath)
	if err != nil {
		return FilesCopyReport{}, err
	}
	source, err := filesList(inv, fromDevice, filesSourceParent(fromPath))
	if err != nil {
		return FilesCopyReport{}, err
	}
	var entry *FilesEntry
	for i := range source.Entries {
		if source.Entries[i].Name == name {
			entry = &source.Entries[i]
			break
		}
	}
	if entry == nil {
		return FilesCopyReport{}, fmt.Errorf("%s:%s does not exist", fromDevice, fromPath)
	}
	dest, err := filesList(inv, toDevice, toFolder)
	if err != nil {
		if execute {
			if mkErr := filesMakeFolder(inv, toDevice, toFolder); mkErr != nil {
				return FilesCopyReport{}, mkErr
			}
			dest, err = filesList(inv, toDevice, toFolder)
			if err != nil {
				return FilesCopyReport{}, err
			}
		} else {
			dest = FilesListing{Schema: filesSchema, Device: toDevice, Path: toFolder, Entries: []FilesEntry{}}
		}
	}
	taken := func(candidate string) bool {
		for _, e := range dest.Entries {
			if e.Name == candidate {
				return true
			}
		}
		return false
	}
	targetName := name
	for n := 2; taken(targetName); n++ {
		targetName = filesNumbered(name, n, entry.Folder)
	}
	toPath := filesJoin(dest.Path, targetName)
	route := "direct"
	if fromDevice != here && toDevice != here {
		route = "through " + here
	}
	detail := "file " + filesHuman(entry.Bytes)
	if entry.Folder {
		detail = "folder"
	}
	report := FilesCopyReport{
		Schema:     filesSchema,
		FromDevice: fromDevice,
		FromPath:   entry.Path,
		ToDevice:   toDevice,
		ToPath:     toPath,
		Folder:     entry.Folder,
		Route:      route,
		Executed:   execute,
		Copied:     false,
		Detail:     detail,
	}
	if !execute {
		return report, nil
	}
	if _, err := filesTransfer(inv, fromDevice, entry.Path, toDevice, toPath, entry.Folder); err != nil {
		return FilesCopyReport{}, err
	}
	report.Copied = true
	return report, nil
}

func filesPlanOnto(inv fleetInventory, fromDevice, fromPath, toDevice, folder string) (FilesCopyPlan, error) {
	if err := filesCheckPath(fromPath); err != nil {
		return FilesCopyPlan{}, err
	}
	if err := filesCheckPath(folder); err != nil {
		return FilesCopyPlan{}, err
	}
	fromMachine, err := findMachine(inv.machinesSlice(), fromDevice)
	if err != nil {
		return FilesCopyPlan{}, err
	}
	toMachine, err := findMachine(inv.machinesSlice(), toDevice)
	if err != nil {
		return FilesCopyPlan{}, err
	}
	if fromMachine.Windows || toMachine.Windows {
		return FilesCopyPlan{}, fmt.Errorf("a copy onto %s, whose data stays on it, goes between Linux or macOS sides only; Windows paths are not planned yet", toDevice)
	}
	name, err := filesItemName(fromPath)
	if err != nil {
		return FilesCopyPlan{}, err
	}
	planScript := fmt.Sprintf(`p=%s
if [ -d "$p" ]; then
  cd "$p" && echo "abs=$(pwd)" && echo folder=1
  find . -type f -print | while IFS= read -r f; do printf 'file=%%s\t%%s\n' "$(wc -c < "$f" | tr -d ' ')" "${f#./}"; done
elif [ -f "$p" ]; then
  echo "abs=$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"; echo folder=0
  printf 'file=%%s\t%%s\n' "$(wc -c < "$p" | tr -d ' ')" "$(basename "$p")"
else
  echo "error=$p is not there"
fi
`, filesShellPath(fromPath))
	ok, stdout, stderr, err := filesRunShell(fromMachine, inv.ThisDevice, planScript, false, filesPlanTimeout)
	if err != nil {
		return FilesCopyPlan{}, fmt.Errorf("%s: %s", fromDevice, err.Error())
	}
	if !ok {
		return FilesCopyPlan{}, fmt.Errorf("%s: %s", fromDevice, filesFirstLine(stderr))
	}
	plan, err := filesPlanFrom(fromDevice, fromPath, toDevice, folder, stdout)
	if err != nil {
		return FilesCopyPlan{}, err
	}
	candidates := make([]string, 0, 50)
	candidates = append(candidates, shellQuote(name))
	for n := 2; n <= 50; n++ {
		candidates = append(candidates, shellQuote(filesNumbered(name, n, plan.Folder)))
	}
	safeName := strings.NewReplacer(`"`, "", "$", "", "`", "", `\`, "").Replace(name)
	freeScript := fmt.Sprintf(
		"d=%s\nfor c in %s; do if [ ! -e \"$d/$c\" ] && [ ! -L \"$d/$c\" ]; then echo \"free=$c\"; exit 0; fi; done\necho \"error=no free name for %s in the folder there\"\n",
		filesShellPath(folder),
		strings.Join(candidates, " "),
		safeName,
	)
	ok, freeOut, freeErr, err := filesRunShell(toMachine, inv.ThisDevice, freeScript, false, filesListTimeout)
	if err != nil {
		return FilesCopyPlan{}, fmt.Errorf("%s: %s", toDevice, err.Error())
	}
	if !ok {
		return FilesCopyPlan{}, fmt.Errorf("%s: %s", toDevice, filesFirstLine(freeErr))
	}
	free := ""
	for _, line := range strings.Split(freeOut, "\n") {
		if msg, ok := strings.CutPrefix(line, "error="); ok {
			return FilesCopyPlan{}, fmt.Errorf("%s: %s", toDevice, msg)
		}
		if f, ok := strings.CutPrefix(line, "free="); ok {
			free = f
			break
		}
	}
	if free == "" {
		return FilesCopyPlan{}, fmt.Errorf("%s did not say which name is free", toDevice)
	}
	plan.ToPath = filesJoin(folder, free)
	plan.Detail = strings.Replace(plan.Detail, toDevice+":"+folder, toDevice+":"+plan.ToPath, 1)
	return plan, nil
}

func filesPlanFrom(fromDevice, fromPath, toDevice, toPath, output string) (FilesCopyPlan, error) {
	files := []FilesPlanEntry{}
	abs := fromPath
	folder := false
	for _, line := range strings.Split(output, "\n") {
		if msg, ok := strings.CutPrefix(line, "error="); ok {
			return FilesCopyPlan{}, fmt.Errorf("%s: %s", fromDevice, msg)
		}
		if a, ok := strings.CutPrefix(line, "abs="); ok {
			abs = a
		}
		if line == "folder=1" {
			folder = true
		}
		if rest, ok := strings.CutPrefix(line, "file="); ok {
			if sizeStr, path, ok := strings.Cut(rest, "\t"); ok {
				sz, _ := strconv.ParseUint(strings.TrimSpace(sizeStr), 10, 64)
				files = append(files, FilesPlanEntry{Path: path, Bytes: sz})
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	var total uint64
	for _, f := range files {
		total += f.Bytes
	}
	kib := (total + 1023) / 1024
	return FilesCopyPlan{
		SchemaVersion: copyPlanSchema,
		FromDevice:    fromDevice,
		FromPath:      abs,
		Folder:        folder,
		ToDevice:      toDevice,
		ToPath:        toPath,
		Files:         files,
		Count:         len(files),
		TotalBytes:    total,
		Detail: fmt.Sprintf(
			"%d file(s), %s, from %s:%s onto %s:%s; %s keeps its data on it, so nothing comes back from it",
			len(files), filesHumanKiB(kib), fromDevice, fromPath, toDevice, toPath, toDevice,
		),
	}, nil
}

func filesCopyOnto(inv fleetInventory, plan FilesCopyPlan) (FilesCopyReport, error) {
	folder := "~"
	if idx := strings.LastIndex(plan.ToPath, "/"); idx >= 0 {
		folder = plan.ToPath[:idx]
	}
	if err := filesMakeFolder(inv, plan.ToDevice, folder); err != nil {
		return FilesCopyReport{}, err
	}
	remote := strings.TrimPrefix(plan.ToPath, "~/")
	route, err := filesTransfer(inv, plan.FromDevice, plan.FromPath, plan.ToDevice, remote, plan.Folder)
	if err != nil {
		return FilesCopyReport{}, err
	}
	return FilesCopyReport{
		Schema:     filesSchema,
		FromDevice: plan.FromDevice,
		FromPath:   plan.FromPath,
		ToDevice:   plan.ToDevice,
		ToPath:     plan.ToPath,
		Folder:     plan.Folder,
		Route:      route,
		Executed:   true,
		Copied:     true,
		Detail:     plan.Detail,
	}, nil
}

func textFilesList(l FilesListing) string {
	lines := []string{l.Device + ":" + l.Path}
	for _, e := range l.Entries {
		if e.Folder {
			lines = append(lines, "  "+e.Name+"/")
		} else {
			lines = append(lines, fmt.Sprintf("  %-40s %10s", e.Name, filesHuman(e.Bytes)))
		}
	}
	if len(l.Entries) == 0 {
		lines = append(lines, "  (empty)")
	}
	return strings.Join(lines, "\n")
}

func textFilesCopy(r FilesCopyReport) string {
	what := fmt.Sprintf("%s:%s (%s) to %s:%s", r.FromDevice, r.FromPath, r.Detail, r.ToDevice, r.ToPath)
	route := ""
	if r.Route != "direct" {
		route = ", " + r.Route
	}
	if r.Copied {
		return "copied " + what + route
	}
	return "would copy " + what + route + "\nnothing copied (dry run)"
}

func textFilesCopyPlan(plan FilesCopyPlan) string {
	lines := []string{fmt.Sprintf("Copy onto %s:%s (it keeps its data on it; nothing comes back from it):", plan.ToDevice, plan.ToPath)}
	for _, f := range plan.Files {
		lines = append(lines, fmt.Sprintf("  %10s  %s", filesHumanKiB((f.Bytes+1023)/1024), f.Path))
	}
	lines = append(lines, plan.Detail)
	return strings.Join(lines, "\n")
}

func filesCopyQuestion(plan FilesCopyPlan) string {
	return fmt.Sprintf("Copy these %d file(s) (%s) onto %s:%s?", plan.Count, filesHumanKiB((plan.TotalBytes+1023)/1024), plan.ToDevice, plan.ToPath)
}

func runFiles(opts cli.Options, out io.Writer) (retErr error) {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice files takes at most one -d/--device")
	}
	inv, err := filesLoadInventory(opts.Config)
	if err != nil {
		return err
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "copy" {
		if len(opts.Rest) != 3 {
			return cli.UsageError("lmice files copy FROM TO")
		}
		from, to := opts.Rest[1], opts.Rest[2]
		fromDevice, fromPath := filesSplitFrom(inv.ThisDevice, from)
		toDevice, toFolder := filesSplitTo(to)
		onto, refused := filesOntoLocal(inv.ThisDevice, fromDevice, toDevice, filesLocalDevices(inv))
		if refused != "" {
			return errors.New(refused)
		}
		if onto != "" {
			plan, err := filesPlanOnto(inv, fromDevice, fromPath, onto, toFolder)
			if err != nil {
				return err
			}
			if opts.JSON && (opts.DryRun || !opts.Yes) {
				if err := cli.WriteJSON(out, plan); err != nil {
					return err
				}
			} else if !opts.JSON {
				if _, err := fmt.Fprintln(out, textFilesCopyPlan(plan)); err != nil {
					return err
				}
			}
			question := filesCopyQuestion(plan)
			if err := cli.Approve(opts, question); err != nil {
				return err
			}
			defer func() { changes.RecordApproved("files.copy", question, retErr) }()
			report, err := filesCopyOnto(inv, plan)
			if err != nil {
				return err
			}
			if opts.JSON {
				return cli.WriteJSON(out, report)
			}
			_, err = fmt.Fprintln(out, textFilesCopy(report))
			return err
		}
		question := fmt.Sprintf("Copy %s to %s?", from, to)
		execute := !opts.DryRun
		if opts.DryRun {
			fmt.Fprintln(os.Stderr, "dry run, would:", strings.TrimSuffix(question, "?"))
		} else {
			defer func() { changes.RecordApproved("files.copy", question, retErr) }()
		}
		report, err := filesCopy(inv, from, to, execute)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, textFilesCopy(report))
		return err
	}
	if len(opts.Rest) > 1 {
		return cli.UsageError("lmice files [FOLDER] [-d DEVICE] [--config FILE] [-o json]")
	}
	path := "~"
	if len(opts.Rest) == 1 {
		path = opts.Rest[0]
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	listing, err := filesList(inv, device, path)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, listing)
	}
	_, err = fmt.Fprintln(out, textFilesList(listing))
	return err
}
