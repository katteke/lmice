package main

// `lmice fleet diff`: where devices differ from the fleet folder (files) and
// from the fleet file (timers, services, tools, data boundary, and tweak paths
// not kept).

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/fleetfile"
)

// FleetDrift is one device's drift in `lmice fleet diff`.
type FleetDrift struct {
	Device  string      `json:"device"`
	State   string      `json:"state"`
	Files   [][2]string `json:"files"`
	Missing []string    `json:"missing"`
	Moves   []string    `json:"moves,omitempty"`
	NotKept []string    `json:"not_kept,omitempty"`
	Detail  string      `json:"detail"`
}

// FleetDiffReport is `lmice fleet diff -o json`.
type FleetDiffReport struct {
	SchemaVersion string       `json:"schema_version"`
	Devices       []FleetDrift `json:"devices"`
}

// fleetDiff checks every asked device against the fleet folder and fleet file.
func fleetDiff(devices []string) (FleetDiffReport, error) {
	loaded, err := loadFleetFile()
	if err != nil {
		return FleetDiffReport{}, err
	}
	dir := fleetfile.Dir()
	report := []FleetDrift{}
	for _, spec := range fleetAsked(loaded.File, devices) {
		d, err := fleetDrift(dir, spec)
		if err != nil {
			d = FleetDrift{
				Device:  spec.Name,
				State:   "unknown",
				Files:   [][2]string{},
				Missing: []string{},
				Detail:  err.Error(),
			}
		}
		report = append(report, d)
	}
	return FleetDiffReport{
		SchemaVersion: fleetFileSchema,
		Devices:       report,
	}, nil
}

// fleetTweaksRead asks `lmice tweaks --device D -o json` for paths tweaks name
// that the device's entry does not keep ("TWEAK: PATH") and existing folders
// tweaks name.
func fleetTweaksRead(device string) (notKept []string, dirs []string, err error) {
	var report struct {
		Machines []struct {
			Tweaks []struct {
				Name             string   `json:"name"`
				NotKeptOnRebuild []string `json:"not_kept_on_rebuild"`
				Items            []struct {
					Kind    string `json:"kind"`
					Item    string `json:"item"`
					Present bool   `json:"present"`
					Checked bool   `json:"checked"`
					File    bool   `json:"file"`
				} `json:"items"`
			} `json:"tweaks"`
		} `json:"machines"`
	}
	if err := fleetSelfJSON([]string{"tweaks", "--device", device, "--format", "json"}, 120*time.Second, &report); err != nil {
		return nil, nil, err
	}
	for _, m := range report.Machines {
		for _, t := range m.Tweaks {
			for _, p := range t.NotKeptOnRebuild {
				notKept = append(notKept, fmt.Sprintf("%s: %s", t.Name, p))
			}
			for _, item := range t.Items {
				if item.Kind == "path" && item.Present && item.Checked && !item.File &&
					strings.HasPrefix(item.Item, "/") && !strings.ContainsAny(item.Item, "*!") &&
					!slices.Contains(dirs, item.Item) {
					dirs = append(dirs, item.Item)
				}
			}
		}
	}
	return notKept, dirs, nil
}

func fleetTweaksNotKept(device string) ([]string, error) {
	nk, _, err := fleetTweaksRead(device)
	return nk, err
}

// fleetKeptUndeclared returns files kept under devices/NAME/files/ that no
// declared path in spec.Files covers, so diff reads the device's copy too.
func fleetKeptUndeclared(dir string, spec fleetfile.Device) []string {
	kept := filepath.Join(dir, "devices", spec.Name, "files")
	covered := func(path string) bool {
		for _, dec := range spec.Files {
			dec = strings.TrimRight(dec, "/")
			if path == dec || strings.HasPrefix(path, dec+"/") {
				return true
			}
		}
		return false
	}
	var out []string
	for _, file := range fleetWalk(kept) {
		rel, err := filepath.Rel(kept, file)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		var devPath string
		if rest, ok := strings.CutPrefix(rel, "root/"); ok {
			devPath = "/" + rest
		} else if rest, ok := strings.CutPrefix(rel, "home/"); ok {
			devPath = "~/" + rest
		} else {
			continue
		}
		if !covered(devPath) {
			out = append(out, devPath)
		}
	}
	sort.Strings(out)
	return out
}

// fleetDiffers summarizes a FleetDrift for an apply plan line.
func fleetDiffers(d FleetDrift) string {
	switch d.State {
	case "same":
		return " (it matches already: nothing differs)"
	case "drifted":
		var said []string
		for i, pair := range d.Files {
			if i >= 5 {
				break
			}
			said = append(said, fmt.Sprintf("%s %s", pair[0], pair[1]))
		}
		for i, item := range d.Missing {
			if i >= 5 {
				break
			}
			said = append(said, item+" missing")
		}
		more := max(0, len(d.Files)-5) + max(0, len(d.Missing)-5)
		if more > 0 {
			said = append(said, fmt.Sprintf("%d more", more))
		}
		return fmt.Sprintf(" (%d file(s) differ, %d missing: %s)", len(d.Files), len(d.Missing), strings.Join(said, ", "))
	default:
		return ""
	}
}

func fleetDrift(dir string, spec fleetfile.Device) (FleetDrift, error) {
	staging, err := fleetTempDir("diff-" + spec.Name)
	if err != nil {
		return FleetDrift{}, err
	}
	defer os.RemoveAll(staging)

	readSpec := spec
	readSpec.Files = append(append([]string{}, spec.Files...), fleetKeptUndeclared(dir, spec)...)
	_, fetchErr := fleetFetch(spec.Name, readSpec, staging)
	_, _ = fleetLeaveOut(staging)

	files := [][2]string{}
	if fetchErr == nil {
		listMap := func(root string) map[string][]byte {
			out := map[string][]byte{}
			for _, p := range fleetWalk(root) {
				if fleetLeftOut(p) {
					continue
				}
				rel, err := filepath.Rel(root, p)
				if err != nil {
					continue
				}
				raw, _ := os.ReadFile(p)
				out[filepath.ToSlash(rel)] = raw
			}
			return out
		}
		live := listMap(filepath.Join(staging, "devices", spec.Name))
		declared := listMap(filepath.Join(dir, "devices", spec.Name))

		liveKeys := make([]string, 0, len(live))
		for k := range live {
			liveKeys = append(liveKeys, k)
		}
		sort.Strings(liveKeys)
		for _, k := range liveKeys {
			if other, ok := declared[k]; !ok {
				files = append(files, [2]string{k, "only on device"})
			} else if !bytes.Equal(other, live[k]) {
				files = append(files, [2]string{k, "changed"})
			}
		}
		decKeys := make([]string, 0, len(declared))
		for k := range declared {
			if _, ok := live[k]; !ok {
				decKeys = append(decKeys, k)
			}
		}
		sort.Strings(decKeys)
		for _, k := range decKeys {
			files = append(files, [2]string{k, "only in the file"})
		}
	}
	if fetchErr != nil {
		return FleetDrift{}, fetchErr
	}

	var script strings.Builder
	script.WriteString("export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"\n")
	local := !fleetFilesKept(spec)
	moving := fleetMovingSchedules()
	for _, sched := range spec.Schedules {
		if local && slices.Contains(moving, sched) {
			continue
		}
		fmt.Fprintf(&script, "systemctl --user is-enabled lmice-%s.timer >/dev/null 2>&1 || echo \"missing=timer lmice-%s\"\n", sched, sched)
	}
	for _, o := range fleetfile.OwnSettings {
		if slices.Contains(spec.Settings, o.Name) {
			fmt.Fprintf(&script, "systemctl is-enabled %s >/dev/null 2>&1 || echo \"missing=setting %s\"\n", o.Unit, o.Name)
		}
	}
	if local {
		script.WriteString(fleetMovingJobsScript())
		script.WriteString(fleetDataMarkCheckScript)
	}
	for _, svc := range spec.Services {
		fmt.Fprintf(&script, "systemctl --user is-enabled %s.service >/dev/null 2>&1 || echo \"missing=service %s\"\n", svc, svc)
	}
	for _, unit := range spec.SystemServices {
		if fleetfile.UnitName(unit) {
			fmt.Fprintf(&script, "systemctl is-enabled %s >/dev/null 2>&1 || echo \"missing=system service %s\"\n", unit, unit)
		}
	}
	for _, tool := range spec.Tools {
		fmt.Fprintf(&script, "[ -x \"$HOME/.local/bin/%s\" ] || command -v %s >/dev/null || echo \"missing=tool %s\"\n", tool, tool, tool)
	}
	answer, err := fleetRunQuick(spec.Name, script.String())
	if err != nil {
		return FleetDrift{}, err
	}

	missing := []string{}
	var moves []string
	dataMarkNo := false
	for _, line := range splitRustLines(answer) {
		if m, ok := strings.CutPrefix(line, "missing="); ok {
			missing = append(missing, m)
		} else if mv, ok := strings.CutPrefix(line, "moves="); ok {
			moves = append(moves, mv)
		} else if line == "data-mark=no" {
			dataMarkNo = true
		}
	}
	if dataMarkNo {
		missing = append(missing, fmt.Sprintf("data boundary mark ~/.config/linuxmice/data.toml (lmice fleet apply --device %s writes it)", spec.Name))
	}

	kept := fleetItems(spec)
	var notKept []string
	rawNK, err := fleetTweaksNotKept(spec.Name)
	if err != nil {
		missing = append(missing, fmt.Sprintf("tweaks not read: %v", err))
	} else {
		for _, entry := range rawNK {
			p := entry
			if _, after, ok := strings.Cut(entry, ": "); ok {
				p = after
			}
			if !fleetKeptByItems(kept, p) && !slices.ContainsFunc(spec.NotKept, func(nk string) bool { return fleetCovers(nk, p) }) {
				notKept = append(notKept, entry)
			}
		}
	}

	same := len(files) == 0 && len(missing) == 0 && len(moves) == 0 && len(notKept) == 0
	var detail string
	if same {
		detail = "matches the fleet file"
	} else {
		detail = fmt.Sprintf("%d file(s) differ, %d missing; `lmice fleet capture --device %s` keeps the device's version, `lmice fleet apply --device %s` the file's",
			len(files), len(missing), spec.Name, spec.Name)
	}
	if len(notKept) > 0 {
		detail = fmt.Sprintf("%s; %d file(s) its tweaks name are not in its entry's `files`: add each that a rebuild should put back, then `lmice fleet capture --device %s`; name each left out on purpose (a secret the backup keeps, an installed program) in `not_kept`",
			detail, len(notKept), spec.Name)
	}
	if len(moves) > 0 {
		detail = fmt.Sprintf(`%s would move data on a device whose data stays on it (data = "local"): turn each off with `+"`lmice schedules off NAME -d %s`"+` (the Taildrop receiver: `+"`lmice inbox off`"+` there); %s`,
			strings.Join(moves, ", "), spec.Name, detail)
	}
	state := "drifted"
	if same {
		state = "same"
	}
	return FleetDrift{
		Device:  spec.Name,
		State:   state,
		Files:   files,
		Missing: missing,
		Moves:   moves,
		NotKept: notKept,
		Detail:  detail,
	}, nil
}

// textFleetDiff formats FleetDiffReport for a person.
func textFleetDiff(report FleetDiffReport) string {
	var lines []string
	for _, d := range report.Devices {
		lines = append(lines, fmt.Sprintf("%-12s %-8s %s", d.Device, d.State, d.Detail))
		for i, pair := range d.Files {
			if i >= 12 {
				break
			}
			lines = append(lines, fmt.Sprintf("  %-17s %s", pair[1], pair[0]))
		}
		for _, m := range d.Missing {
			lines = append(lines, "  missing           "+m)
		}
		for _, u := range d.Moves {
			lines = append(lines, "  moves data        "+u)
		}
		for _, k := range d.NotKept {
			lines = append(lines, "  not kept          "+k)
		}
	}
	return strings.Join(lines, "\n")
}
