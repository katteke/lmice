// `lmice remove NAME`: take a program off one or more devices, the way it
// was installed, and in a way that can be undone (ADR 0077).
//
// For each copy of NAME on the device's PATH it finds how it got there:
// a Debian/Ubuntu or Arch package, a Homebrew formula, a global npm
// package (any prefix, such as ~/.local/agent-tools/NAME), or a plain
// file. Packages are removed with their package manager, which keeps
// their system settings (`apt-get remove`, not purge); everything else is
// moved, not deleted, into
// ~/.local/share/linuxmice/retired/remove-NAME-DATE/ next to a restore.sh
// that puts it back. Settings and data folders (~/.config/NAME,
// ~/.local/share/NAME, ...) are only listed, and moved aside too with
// --with-data. A running program is left alone: stop it first.
package main

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	removeSchema  = "linuxmice.remove.v1"
	removeTimeout = 300 * time.Second
)

// removeProtected are programs whose removal would cut off the device or
// LinuxMice itself.
var removeProtected = []string{
	"lmice",
	"sh",
	"bash",
	"zsh",
	"dash",
	"sudo",
	"ssh",
	"sshd",
	"scp",
	"git",
	"systemctl",
	"systemd",
	"apt",
	"apt-get",
	"dpkg",
	"pacman",
	"brew",
	"tailscale",
	"tailscaled",
	"wg",
	"wg-quick",
	"python3",
	"perl",
	"env",
	"login",
	"su",
	"mv",
	"cp",
	"ls",
	"rm",
	"coreutils",
}

// cmdRemove is `lmice remove` in the command table (main.go).
var cmdRemove = Command{
	Name:    "remove",
	About:   "Take a program off devices the way it was installed, reversibly (settings and data kept)",
	Details: "Finds every copy of a program on the device's PATH and how it got there: a Debian/Ubuntu or Arch package, a Homebrew formula, a global npm package (any prefix) or a plain file. Shows the plan and asks once. Packages are removed with their package manager (apt-get remove keeps their settings); everything else is moved, not deleted, to ~/.local/share/linuxmice/retired/remove-NAME-DATE/ with a restore.sh that puts it back. Settings and data folders (~/.config/NAME, ~/.local/share/NAME, ...) are kept unless --with-data. A running program is left alone.",
	Example: "lmice remove PROGRAM --device server1 --device server2; lmice remove PROGRAM --fleet; lmice remove PROGRAM --device server2 --with-data",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	options: "Options: PROGRAM (the program's name, as on the PATH), -d/--device DEVICE (repeatable; default: this one), --fleet (every fleet device), --with-data (also move its settings and data folders aside), --config FILE, -n/--dry-run, -y/--yes, -o json\n",
	run:     runRemove,
}

// RemoveCopy is one copy of the program found on a device's PATH (or an
// installed Debian package by that name).
type RemoveCopy struct {
	Path string `json:"path"`
	Real string `json:"real"`
	How  string `json:"how"`
	What string `json:"what"`
}

// RemoveData is a settings or data folder found for the program.
type RemoveData struct {
	Path string `json:"path"`
	KiB  uint64 `json:"kib"`
}

// DeviceRemoval is the plan or result for one device.
type DeviceRemoval struct {
	Device  string       `json:"device"`
	Status  string       `json:"status"`
	Copies  []RemoveCopy `json:"copies"`
	Data    []RemoveData `json:"data"`
	Running []string     `json:"running"`
	KeptIn  string       `json:"kept_in"`
	Done    []string     `json:"done"`
	Detail  string       `json:"detail"`
}

// RemoveReport is `lmice remove`'s JSON report (linuxmice.remove.v1).
type RemoveReport struct {
	SchemaVersion string          `json:"schema_version"`
	Name          string          `json:"name"`
	Executed      bool            `json:"executed"`
	WithData      bool            `json:"with_data"`
	Devices       []DeviceRemoval `json:"devices"`
}

// removeExec runs the removal script on one device (a variable so tests
// never touch a real machine or SSH).
var removeExec = func(config, device, script string, timeout time.Duration) (string, error) {
	this, machines, err := loadMachinesFrom(config)
	var m Machine
	if err != nil {
		if device != platform.DeviceName("") {
			return "", err
		}
		this = device
		m = Machine{ID: device}
	} else if found, ferr := findMachine(machines, device); ferr != nil {
		if device != this {
			return "", ferr
		}
		m = Machine{ID: device}
	} else {
		m = found
	}
	if m.ID != this {
		if m.Refused != "" {
			return "", errors.New(m.Refused)
		}
		if why := m.leftAlone(); why != "" {
			return "", errors.New(why)
		}
		if len(m.SSH) == 0 {
			return "", errors.New("lmice fleet list gives no SSH command")
		}
	}
	r := runOn(m, this, []string{"sh", "-s"}, script, timeout)
	if r.TimedOut {
		return "", fmt.Errorf("timed out after %s", timeout)
	}
	if r.Err != nil {
		detail := strings.TrimSpace(r.Stderr)
		if detail == "" {
			detail = r.Err.Error()
		}
		return "", errors.New(detail)
	}
	return r.Stdout, nil
}

func checkRemoveName(name string) error {
	plain := name != "" && len(name) <= 64 && name[0] != '-' && name[0] != '.'
	if plain {
		for i := 0; i < len(name); i++ {
			b := name[i]
			ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
				b == '.' || b == '_' || b == '+' || b == '-'
			if !ok {
				plain = false
				break
			}
		}
	}
	if !plain {
		return fmt.Errorf("%q is not a program name", name)
	}
	if slices.Contains(removeProtected, name) {
		return fmt.Errorf("%s keeps the device reachable or runs lmice itself; lmice will not remove it", name)
	}
	return nil
}

func removeScript(name string, apply, withData bool) string {
	applyVal, withDataVal := "0", "0"
	if apply {
		applyVal = "1"
	}
	if withData {
		withDataVal = "1"
	}
	return fmt.Sprintf(`set -u
export LC_ALL=C
name='%s'; apply=%s; with_data=%s
PATH="$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.bun/bin:$HOME/go/bin:$HOME/.npm-global/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
keep="$HOME/.local/share/linuxmice/retired/remove-$name-$(date +%%Y%%m%%d-%%H%%M%%S)"
real_of() { readlink -f "$1" 2>/dev/null || python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1" 2>/dev/null || printf '%%s\n' "$1"; }
plan="$(mktemp "${TMPDIR:-/tmp}/lmice-remove.XXXXXX")"; trap 'rm -f "$plan"' 0
seen=" "
for p in $(which -a "$name" 2>/dev/null); do
  case "$seen" in *" $p "*) continue ;; esac; seen="$seen$p "
  real=$(real_of "$p"); how=file; what="$p"
  if command -v dpkg >/dev/null 2>&1 && pkg=$(dpkg -S "$real" 2>/dev/null | head -n 1 | cut -d: -f1) && [ -n "$pkg" ]; then how=apt; what=$pkg
  elif command -v pacman >/dev/null 2>&1 && pkg=$(pacman -Qqo "$real" 2>/dev/null) && [ -n "$pkg" ]; then how=pacman; what=$pkg
  elif command -v brew >/dev/null 2>&1 && case "$real" in "$(brew --prefix)"/Cellar/*) true ;; *) false ;; esac; then
    rest=${real#"$(brew --prefix)"/Cellar/}; how=brew; what=${rest%%%%/*}
  else
    case "$real" in */lib/node_modules/*)
      prefix=${real%%%%/lib/node_modules/*}; rest=${real#"$prefix"/lib/node_modules/}
      case "$rest" in @*/*) pkg=$(printf '%%s' "$rest" | cut -d/ -f1-2) ;; *) pkg=${rest%%%%/*} ;; esac
      how=npm; what="$prefix/lib/node_modules/$pkg"
      # A prefix of its own (~/.local/agent-tools/NAME) goes as a whole.
      [ "${prefix##*/}" = "$name" ] && what="$prefix" ;;
    esac
  fi
  echo "copy=$p|$real|$how|$what"
  printf '%%s|%%s|%%s\n' "$p" "$how" "$what" >> "$plan"
done
# No command by that name, but a Debian package by that name (a driver, a
# library): that package, the way it was installed (else remove says
# "not installed" for a driver package such as displaylink-driver).
if [ ! -s "$plan" ] && command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${db:Status-Abbrev}' -- "$name" 2>/dev/null | grep -q '^ii'; then
  echo "copy=$name|$name|apt|$name"
  printf '%%s|%%s|%%s\n' "$name" apt "$name" >> "$plan"
fi
for d in "$HOME/.config/$name" "$HOME/.local/share/$name" "$HOME/.local/state/$name" "$HOME/.cache/$name" "$HOME/.$name" "$HOME/Library/Application Support/$name"; do
  [ -e "$d" ] && echo "data=$d|$(du -sk "$d" 2>/dev/null | cut -f1)"
done
for pid in $(pgrep -x "$name" 2>/dev/null; pgrep -f "/$name( |$)" 2>/dev/null); do
  [ "$pid" = "$$" ] && continue
  echo "running=$pid $(ps -o comm= -p "$pid" 2>/dev/null)"
done | sort -u
[ "$apply" = 1 ] || exit 0
[ -s "$plan" ] || { echo "result=absent"; exit 0; }
if pgrep -x "$name" >/dev/null 2>&1; then echo "result=running"; exit 0; fi
mkdir -p "$keep" || { echo "result=failed|cannot make $keep"; exit 1; }
restore="$keep/restore.sh"; printf '#!/bin/sh\n# Puts back what lmice remove %%s took away.\nset -e\n' "$name" > "$restore"; chmod 700 "$restore"
park() {
  src=$1; dest="$keep/files$src"
  [ -e "$src" ] || [ -L "$src" ] || return 0
  mkdir -p "$(dirname "$dest")" && mv "$src" "$dest" && printf 'mkdir -p "%%s" && mv "%%s" "%%s"\n' "$(dirname "$src")" "$dest" "$src" >> "$restore" && echo "done=moved $src"
}
failed=0
while IFS='|' read -r p how what; do
  case "$how" in
    apt) if sudo -n apt-get remove -y "$what" >/dev/null 2>&1; then echo "done=apt-get remove $what (settings kept)"; echo "sudo apt-get install -y $what" >> "$restore"; else echo "done=failed: apt-get remove $what (needs passwordless sudo)"; failed=1; fi ;;
    pacman) if sudo -n pacman -R --noconfirm "$what" >/dev/null 2>&1; then echo "done=pacman -R $what"; echo "sudo pacman -S --noconfirm $what" >> "$restore"; else echo "done=failed: pacman -R $what"; failed=1; fi ;;
    brew) if brew uninstall "$what" >/dev/null 2>&1; then echo "done=brew uninstall $what"; echo "brew install $what" >> "$restore"; else echo "done=failed: brew uninstall $what"; failed=1; fi ;;
    npm) park "$what" || failed=1
         # Its other commands' links in the same bin folder.
         for l in "$(dirname "$p")"/*; do [ -L "$l" ] && case "$(readlink "$l")" in *"$what"*|*"${what##*/lib/node_modules/}"/*) park "$l" ;; esac; done
         park "$p" ;;
    file) park "$p" || failed=1 ;;
  esac
done < "$plan"
if [ "$with_data" = 1 ]; then
  for d in "$HOME/.config/$name" "$HOME/.local/share/$name" "$HOME/.local/state/$name" "$HOME/.cache/$name" "$HOME/.$name" "$HOME/Library/Application Support/$name"; do park "$d"; done
fi
echo "kept=$keep"
if [ "$failed" = 0 ]; then echo "result=removed"; else echo "result=failed|see the lines above"; fi
`, name, applyVal, withDataVal)
}

func parseDeviceRemoval(device, output string) DeviceRemoval {
	removal := DeviceRemoval{
		Device:  device,
		Copies:  []RemoveCopy{},
		Data:    []RemoveData{},
		Running: []string{},
		Done:    []string{},
	}
	hasResult := false
	result := ""
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields := strings.Split(value, "|")
		switch key {
		case "copy":
			if len(fields) == 4 {
				removal.Copies = append(removal.Copies, RemoveCopy{
					Path: fields[0],
					Real: fields[1],
					How:  fields[2],
					What: fields[3],
				})
			}
		case "data":
			if len(fields) == 2 {
				kib, _ := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 64)
				removal.Data = append(removal.Data, RemoveData{
					Path: fields[0],
					KiB:  kib,
				})
			}
		case "running":
			removal.Running = append(removal.Running, strings.TrimSpace(value))
		case "done":
			removal.Done = append(removal.Done, value)
		case "kept":
			removal.KeptIn = value
		case "result":
			hasResult = true
			result = fields[0]
			if len(fields) > 1 {
				removal.Detail = fields[1]
			}
		}
	}
	switch {
	case hasResult:
		removal.Status = result
	case len(removal.Copies) == 0:
		removal.Status = "absent"
	case len(removal.Running) > 0:
		removal.Status = "running"
	default:
		removal.Status = "found"
	}
	return removal
}

func removeTargets(config string, devices []string, fleet bool) ([]string, error) {
	if fleet {
		_, machines, err := loadMachinesFrom(config)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(machines))
		for _, m := range machines {
			out = append(out, m.ID)
		}
		return out, nil
	}
	if len(devices) == 0 {
		return []string{platform.DeviceName("")}, nil
	}
	return devices, nil
}

func removeProgram(config, name string, devices []string, fleet, withData, apply bool) (RemoveReport, error) {
	if err := checkRemoveName(name); err != nil {
		return RemoveReport{}, err
	}
	targets, err := removeTargets(config, devices, fleet)
	if err != nil {
		return RemoveReport{}, err
	}
	script := removeScript(name, apply, withData)
	results := make([]DeviceRemoval, len(targets))
	var wg sync.WaitGroup
	for i, device := range targets {
		wg.Add(1)
		go func(i int, device string) {
			defer wg.Done()
			output, err := removeExec(config, device, script, removeTimeout)
			if err != nil {
				results[i] = DeviceRemoval{
					Device:  device,
					Status:  "unreachable",
					Copies:  []RemoveCopy{},
					Data:    []RemoveData{},
					Running: []string{},
					Done:    []string{},
					Detail:  err.Error(),
				}
				return
			}
			results[i] = parseDeviceRemoval(device, output)
		}(i, device)
	}
	wg.Wait()
	return RemoveReport{
		SchemaVersion: removeSchema,
		Name:          name,
		Executed:      apply,
		WithData:      withData,
		Devices:       results,
	}, nil
}

func removeSize(kib uint64) string {
	switch {
	case kib >= 1024*1024:
		return fmt.Sprintf("%.1f GB", float64(kib)/1024.0/1024.0)
	case kib >= 1024:
		return fmt.Sprintf("%.0f MB", float64(kib)/1024.0)
	default:
		return fmt.Sprintf("%d KB", kib)
	}
}

func textRemove(report RemoveReport) string {
	var lines []string
	for _, device := range report.Devices {
		var state string
		switch device.Status {
		case "absent":
			state = "not installed"
		case "found":
			state = "installed"
		case "running":
			state = "running: stop it first, then run this again"
		case "removed":
			state = "removed"
		case "failed":
			state = "failed " + device.Detail
		default:
			state = device.Status + " " + device.Detail
		}
		lines = append(lines, fmt.Sprintf("%s: %s %s", device.Device, report.Name, state))
		for _, copyItem := range device.Copies {
			var how string
			switch copyItem.How {
			case "apt":
				how = fmt.Sprintf("Debian package %s (apt-get remove, settings kept)", copyItem.What)
			case "pacman":
				how = fmt.Sprintf("Arch package %s", copyItem.What)
			case "brew":
				how = fmt.Sprintf("Homebrew formula %s", copyItem.What)
			case "npm":
				how = fmt.Sprintf("npm package in %s (moved aside)", copyItem.What)
			default:
				how = "a file (moved aside)"
			}
			lines = append(lines, fmt.Sprintf("  %s  %s", copyItem.Path, how))
		}
		for _, data := range device.Data {
			note := ", kept (--with-data moves it aside too)"
			if report.WithData {
				note = ", moved aside"
			}
			lines = append(lines, fmt.Sprintf("  %s  %s of settings or data%s", data.Path, removeSize(data.KiB), note))
		}
		for _, running := range device.Running {
			lines = append(lines, fmt.Sprintf("  running  %s", running))
		}
		for _, done := range device.Done {
			lines = append(lines, fmt.Sprintf("  done     %s", done))
		}
		if device.KeptIn != "" {
			lines = append(lines, fmt.Sprintf("  undo     sh %s/restore.sh", device.KeptIn))
		}
	}
	return strings.Join(lines, "\n")
}

func emitRemove(opts cli.Options, out io.Writer, report RemoveReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := fmt.Fprintln(out, textRemove(report))
	return err
}

func parseRemoveArgs(rest []string) (name string, withData bool, err error) {
	usage := "lmice remove PROGRAM [-d DEVICE]... [--fleet] [--with-data]"
	names := []string{}
	afterDash := false
	for _, arg := range rest {
		switch {
		case !afterDash && arg == "--":
			afterDash = true
		case !afterDash && arg == "--with-data":
			withData = true
		case !afterDash && strings.HasPrefix(arg, "-"):
			return "", false, cli.UsageError(fmt.Sprintf("unexpected %q: %s", arg, usage))
		default:
			names = append(names, arg)
		}
	}
	if len(names) != 1 {
		return "", false, cli.UsageError(usage)
	}
	return names[0], withData, nil
}

func runRemove(opts cli.Options, out io.Writer) (retErr error) {
	name, withData, err := parseRemoveArgs(opts.Rest)
	if err != nil {
		return err
	}
	plan, err := removeProgram(opts.Config, name, opts.Devices, opts.Fleet, withData, false)
	if err != nil {
		return err
	}
	var found []string
	hasRunning := false
	for _, device := range plan.Devices {
		switch device.Status {
		case "found":
			found = append(found, device.Device)
		case "running":
			hasRunning = true
		}
	}
	if len(found) == 0 || (opts.JSON && !opts.Yes) {
		if err := emitRemove(opts, out, plan); err != nil {
			return err
		}
		if hasRunning {
			return cli.Answered{Err: errors.New("it is running; stop it first")}
		}
		if len(found) > 0 && !opts.DryRun {
			return cli.Answered{Err: cli.ErrNeedsApproval}
		}
		return nil
	}
	if !opts.JSON {
		if _, err := fmt.Fprintln(out, textRemove(plan)); err != nil {
			return err
		}
	}
	tail := "; settings and data stay"
	if withData {
		tail = "; settings and data are moved aside too"
	}
	question := fmt.Sprintf("Remove %s from %s? Packages go with their package manager, files are moved aside with a restore.sh%s.", name, strings.Join(found, ", "), tail)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("remove", question, retErr) }()
	report, err := removeProgram(opts.Config, name, found, false, withData, true)
	if err != nil {
		return err
	}
	if err := emitRemove(opts, out, report); err != nil {
		return err
	}
	for _, device := range report.Devices {
		if device.Status != "removed" {
			return cli.Answered{Err: errors.New("not removed everywhere")}
		}
	}
	return nil
}
