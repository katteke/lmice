package main

// lmice tools: per device, which of the tools are installed, whether the
// checkout has commits newer than the installed build, whether each runs
// and starts with the session, and whether it is an executable from a
// release or was built on the device from source. One read-only script
// per device, all devices at once with --fleet.

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	fleetToolsSchema = "linuxmice.tools.fleet.v1"
	toolsProbeTime   = 30 * time.Second
)

// packagedBin is where the system's package manager installs programs
// (the .deb's /usr/bin/lmice). lmice never puts a second copy of a program
// into ~/.local/bin beside one there: the package manager updates that
// one, and a copy in ~/.local/bin would shadow it.
const packagedBin = "/usr/bin"

// FleetToolsReport is every device's.
type FleetToolsReport struct {
	Schema  string        `json:"schema_version"`
	Devices []ToolsReport `json:"devices"`
}

// toolsProbeScript reads every recipe's tool on a device in one round.
func toolsProbeScript(recipes []toolRecipe) string {
	var b strings.Builder
	b.WriteString("export LC_ALL=C\n")
	for _, r := range recipes {
		bin, repo, name := shellPath(r.Binary), shellPath(r.Repo), r.Name
		// In a repository with several tools, only commits that touch
		// this tool's own code make it outdated.
		paths := ""
		if r.Watch != "" {
			paths = "-- " + r.Watch
		}
		p := packagedBin
		b.WriteString("b=" + bin + "; r=" + repo + `; t=""; rt=""; m=""; h=""; hs=""; rw=""; n=0; d=0; run=0; auto=0; pkg=0` + "\n")
		b.WriteString(`if [ -x "` + p + `/${b##*/}" ]; then if [ -e "$b" ] || [ -L "$b" ]; then pkg=2; else b="` + p + `/${b##*/}"; pkg=1; fi; fi` + "\n")
		b.WriteString(`if [ -e "$b" ]; then t=$(readlink -f "$b" 2>/dev/null || echo "$b"); m=$(stat -c %Y "$t" 2>/dev/null || stat -f %m "$t" 2>/dev/null); rt="$t"; case "$t" in */.local/opt/*/current/*) c="${t%%/current/*}"; t="$c/$(cat "$c/current/.version" 2>/dev/null)/${t#*/current/}" ;; esac; fi` + "\n")
		b.WriteString(`if [ -d "$r/.git" ] || [ -f "$r/.git" ]; then h=$(git -C "$r" rev-parse --short HEAD 2>/dev/null); hs=$(git -C "$r" log -1 --format=%ct 2>/dev/null); c=$(cat "$HOME/.local/state/linuxmice/tools/` + name + `.commit" 2>/dev/null); if [ -n "$c" ] && git -C "$r" merge-base --is-ancestor "$c" HEAD 2>/dev/null; then n=$(git -C "$r" rev-list --count "$c..HEAD" ` + paths + ` 2>/dev/null || echo 0); elif [ -n "$c" ] && git -C "$r" merge-base --is-ancestor HEAD "$c" 2>/dev/null; then n=0; elif [ -n "$c" ]; then if git -C "$r" cat-file -e "$c^{commit}" 2>/dev/null && git -C "$r" diff --quiet "$c" HEAD ` + paths + ` 2>/dev/null; then rw=same; else rw=gone; fi; elif [ -n "$m" ]; then n=$(git -C "$r" rev-list --count --since="@$m" HEAD ` + paths + ` 2>/dev/null || echo 0); fi; d=$(git -C "$r" status --porcelain 2>/dev/null | wc -l | tr -d ' '); fi` + "\n")
		b.WriteString(`if [ -n "$t" ] && { pgrep -u "$(id -u)" -f "${rt:-$t}" >/dev/null 2>&1 || pgrep -u "$(id -u)" -f "$b" >/dev/null 2>&1; }; then run=1; fi` + "\n")
		b.WriteString(`if grep -qs "` + name + `" "$HOME"/.config/autostart/*.desktop "$HOME"/.config/systemd/user/*.service "$HOME"/Library/LaunchAgents/*.plist 2>/dev/null; then auto=1; fi` + "\n")
		b.WriteString(`linked=0; rr=$(cd "$r" 2>/dev/null && pwd -P); case "$t" in "$rr"/*) [ -n "$rr" ] && linked=1 ;; esac` + "\n")
		b.WriteString(`echo "tool=` + name + `|$t|$m|$h|$hs|$n|$d|$run|$auto|$linked|$pkg|$rw"` + "\n")
	}
	return b.String()
}

// toolsDevice is one device's report.
func toolsDevice(f *toolsFleet, device string, recipes []toolRecipe) ToolsReport {
	r := ToolsReport{SchemaVersion: toolsSchema, Device: device, Status: "ok", Tools: []ToolState{}}
	_, output, away := f.run(device, toolsProbeScript(recipes), toolsProbeTime)
	if away != nil {
		r.Status, r.Detail = away.status, away.detail
		return r
	}
	r.Tools = parseToolStates(output, recipes)
	r.Detail = toolsSummary(r.Tools)
	return r
}

// toolsFleetReport reads the named devices, every fleet device when none,
// at once.
func toolsFleetReport(f *toolsFleet, devices []string, recipes []toolRecipe) (FleetToolsReport, error) {
	if len(devices) == 0 {
		all, err := f.devices()
		if err != nil {
			return FleetToolsReport{}, err
		}
		devices = all
	}
	reports := make([]ToolsReport, len(devices))
	var wg sync.WaitGroup
	for i, d := range devices {
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			reports[i] = toolsDevice(f, d, recipes)
		}(i, d)
	}
	wg.Wait()
	return FleetToolsReport{Schema: fleetToolsSchema, Devices: reports}, nil
}

// toolsSummary is one device's line: how many tools, how many behind, and
// which ones the device built itself instead of installing an executable.
func toolsSummary(tools []ToolState) string {
	installed, outdated := 0, 0
	var source []string
	for _, t := range tools {
		if t.State != "not-installed" {
			installed++
		}
		if t.State == "outdated" {
			outdated++
		}
		if t.InstalledFrom != nil && *t.InstalledFrom == "source" {
			source = append(source, t.Name)
		}
	}
	line := fmt.Sprintf("%d installed, %d with newer commits", installed, outdated)
	if len(source) > 0 {
		line += "; from source here: " + strings.Join(source, ", ")
	}
	return line
}

// fromRelease: an installed binary's real path lies in a release install,
// ~/.local/opt/NAME/VERSION/... with VERSION as publish names it
// (YYYY.MM.DD-COMMIT). A tool's own installer may use ~/.local/opt/NAME/
// too, without a version folder: that is no release.
func fromRelease(path, name string) bool {
	_, rest, ok := strings.Cut(path, "/.local/opt/"+name+"/")
	if !ok {
		return false
	}
	version, _, ok := strings.Cut(rest, "/")
	if !ok {
		return false
	}
	day, commit, ok := strings.Cut(version, "-")
	return ok && releaseDay(day) && commit != "" && hexOnly(commit)
}

// releaseDay is YYYY.MM.DD.
func releaseDay(day string) bool {
	if len(day) != 10 {
		return false
	}
	for i, c := range []byte(day) {
		if i == 4 || i == 7 {
			if c != '.' {
				return false
			}
		} else if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func hexOnly(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func strPtr(s string) *string { return &s }

// parseToolStates reads the probe's tool= lines.
func parseToolStates(output string, recipes []toolRecipe) []ToolState {
	tools := []ToolState{}
	for _, line := range strings.Split(output, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "tool=")
		if !ok {
			continue
		}
		fields := strings.Split(value, "|")
		if len(fields) < 9 {
			continue
		}
		var recipe *toolRecipe
		for i := range recipes {
			if recipes[i].Name == fields[0] {
				recipe = &recipes[i]
				break
			}
		}
		if recipe == nil {
			continue
		}
		number := func(i int) *int64 {
			n, err := strconv.ParseInt(strings.TrimSpace(fields[i]), 10, 64)
			if err != nil || n < 0 {
				return nil
			}
			return &n
		}
		or0 := func(p *int64) int64 {
			if p == nil {
				return 0
			}
			return *p
		}
		field := func(i int) string {
			if i < len(fields) {
				return strings.TrimSpace(fields[i])
			}
			return ""
		}
		installed := number(2)
		var head *string
		if fields[3] != "" {
			head = strPtr(fields[3])
		}
		// Installed as a link into the checkout: always as new as it.
		linked := field(9) == "1"
		newer := or0(number(5))
		if linked {
			newer = 0
		}
		dirty := or0(number(6))
		// 1: only the system package's copy; 2: lmice's own and that one.
		packaged := field(10)
		if packaged == "" {
			packaged = "0"
		}
		// The installed release's commit is no ancestor of HEAD (a history
		// rewrite): same, its files equal HEAD's; gone, they differ or the
		// commit is not in the checkout at all.
		rewritten := ""
		if !linked {
			rewritten = field(11)
		}
		var state, detail string
		switch {
		case installed != nil && packaged == "1":
			state, detail = "packaged", fmt.Sprintf("installed by the system's package manager (%s), which updates it", fields[1])
		case installed == nil:
			state, detail = "not-installed", "not installed on this device"
		case head == nil:
			state, detail = "no-source", "no checkout at "+recipe.Repo
		case rewritten == "same":
			state, detail = "current", "current, same files as HEAD (history rewritten)"
		case rewritten == "gone":
			state, detail = "outdated", fmt.Sprintf("the installed release's commit is not in the history of %s (rewritten, or the checkout is behind); a roll republishes it", recipe.Repo)
		case newer > 0:
			state, detail = "outdated", fmt.Sprintf("%d commit(s) in %s are newer than the installed build", newer, recipe.Repo)
		case linked:
			state, detail = "current", "linked to the checkout, so always current"
		default:
			state, detail = "current", "installed build is newer than the last commit"
		}
		if packaged == "2" {
			base := recipe.Binary[strings.LastIndex(recipe.Binary, "/")+1:]
			detail += fmt.Sprintf("; %s/%s from the system package is here too (two copies: keep one)", packagedBin, base)
		}
		var from *string
		switch {
		case installed == nil:
		case packaged == "1":
			from = strPtr("package")
		case fromRelease(fields[1], recipe.Name):
			from = strPtr("release")
		default:
			from = strPtr("source")
		}
		binary := fields[1]
		if binary == "" {
			binary = recipe.Binary
		}
		tools = append(tools, ToolState{
			Name: recipe.Name, State: state, Binary: binary, InstalledUnix: installed,
			Repo: recipe.Repo, RepoHead: head, RepoHeadUnix: number(4), NewerCommits: int(newer),
			UncommittedChanges: int(dirty), Running: fields[7] == "1", Autostart: strings.TrimSpace(fields[8]) == "1",
			Updatable: recipe.Update != "", Releasable: recipe.Release != "",
			InstalledFrom: from, Detail: detail,
		})
	}
	return tools
}

// textTools is one device's report as lines.
func textTools(r ToolsReport) string {
	lines := []string{fmt.Sprintf("%s: %s - %s", r.Device, r.Status, r.Detail)}
	for _, t := range r.Tools {
		if t.State == "not-installed" {
			continue
		}
		var flags []string
		if t.Running {
			flags = append(flags, "running")
		}
		if t.Autostart {
			flags = append(flags, "autostart")
		}
		from := ""
		if t.InstalledFrom != nil && *t.InstalledFrom != "package" {
			from = *t.InstalledFrom
		}
		line := fmt.Sprintf("  %-13s %-9s %-7s %-18s", t.Name, t.State, from, strings.Join(flags, ", "))
		// Outdated with no count: the release's commit is not in the
		// checkout's history (a rewrite), so a count would mislead.
		behind := "release commit not in the history (rewritten)"
		if t.NewerCommits > 0 {
			behind = fmt.Sprintf("%d newer commit(s)", t.NewerCommits)
		}
		switch {
		case t.State == "outdated" && !t.Updatable:
			line += " " + behind + "; no update recipe (add one in ~/.config/linuxmice/tools.toml)"
		case t.State == "outdated" && t.Releasable:
			line += " " + behind + " -> lmice tools roll " + t.Name
		case t.State == "outdated":
			line += " " + behind + " -> lmice tools update " + t.Name
			if r.Device != "" {
				line += " --device " + r.Device
			}
		case t.State == "no-source":
			line += " " + t.Detail
		}
		if t.UncommittedChanges > 0 {
			line += fmt.Sprintf(" (%d uncommitted in the checkout)", t.UncommittedChanges)
		}
		lines = append(lines, strings.TrimRight(line, " "))
	}
	return strings.Join(lines, "\n")
}

func textFleetTools(r FleetToolsReport) string {
	parts := make([]string, len(r.Devices))
	for i, d := range r.Devices {
		parts[i] = textTools(d)
	}
	return strings.Join(parts, "\n\n")
}
