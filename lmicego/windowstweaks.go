package main

// lmice tweaks for Windows (ADR 0112, ADR 0122): what differs from a stock
// Windows, read by one read-only PowerShell call (tweaks-windows.ps1): on a
// Windows PC over its own SSH, and on a WSL device from inside WSL through
// its interop (ADR 0072), as the Windows side of that device. Intune's
// settings are Intune's (shown as such, counted, never "unexplained");
// programs are counted, not listed (software is setup's); the rest, a
// person's services, tasks, startup entries, policy values, switches and
// files, is matched against the tweaks file's `windows` items like a Linux
// change against its paths and units.

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

//go:embed tweaks-windows.ps1
var tweaksWindowsProbe string

// windowsKinds are the kinds the Windows reader prints, and a `windows`
// item's KIND: what the item matches.
var windowsKinds = []string{"policy", "service", "task", "startup", "feature", "file"}

// windowsMark is the line after which a WSL device's probe prints its
// Windows' answer.
const windowsMark = "@@lmice-tweaks-windows"

// tweaksWSLScript runs the Windows reader from inside WSL, after the mark,
// on a WSL device only. Its 60 s fit in the probe's 90.
func tweaksWSLScript() string {
	return "\n# --- lmice tweaks: the Windows this WSL runs on" + wslPowerShell(windowsMark, tweaksWindowsProbe, 60)
}

// wslPowerShell runs a PowerShell script on the Windows a WSL device runs
// on, from inside WSL through its interop (ADR 0072), on its stdin as a
// native PC gets it (wslPowerShellLine), after a mark line, within the
// seconds given; on any other machine it prints nothing. The interop lines
// are hardware-probe.sh's (WIN_FN in transport.rs).
func wslPowerShell(mark, script string, seconds int) string {
	return `
if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
  pw=powershell.exe; command -v "$pw" >/dev/null 2>&1 || pw=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
  b=/proc/sys/fs/binfmt_misc
  if [ -d "$b" ] && [ ! -e "$b/WSLInterop" ] && [ ! -e "$b/WSLInterop-late" ]; then
    if [ -x /usr/libexec/linuxmice/lmice-root ]; then sudo -n /usr/libexec/linuxmice/lmice-root wsl-interop >/dev/null 2>&1
    else sudo -n sh -c "echo ':WSLInterop:M::MZ::/init:PF' > $b/register" 2>/dev/null; fi
  fi
  if [ -z "${WSL_INTEROP:-}" ]; then
    for s in $(ls -t /run/WSL/*_interop 2>/dev/null); do export WSL_INTEROP="$s"; break; done
  fi
  echo '` + mark + `'
  ` + wslPowerShellLine(script, seconds) + `fi
`
}

// windowsTweakAnswer is what the Windows reader printed.
type windowsTweakAnswer struct {
	Changes []Change
	// Has: the services, tasks and startup entries that are no change (an
	// installed program's), by kind and item: still there for a tweak that
	// names one (a driver's service showed as gone while running).
	Has      []Change
	Programs int
	Intune   bool
	// Paths: each Windows path a tweak names, and whether it is there
	// (windowsPathsScript); nil where they were not asked (a WSL device's
	// Windows side).
	Paths map[string]bool
	// OK: it ran to its end (its last line came).
	OK bool
}

// The Windows reader (tweaks-windows.ps1) prints one line per change:
//
//	change<TAB>KIND<TAB>ITEM<TAB>DETAIL<TAB>SOURCE<TAB>GROUP
//
// KIND: policy (SOURCE intune: an Intune setting, its winning provider an
// Intune enrollment; mdm: another MDM; windows: Windows' own, a setting no
// provider set or a stock value below; registry: a value under a Policies
// key, whoever wrote it), service, task, startup (each only when it runs a
// person's own script or tool, not an installed program's), feature (a
// switch off by default: WSL, Hyper-V, Remote Desktop, OpenSSH Server ...),
// file (.wslconfig, the hosts file's entries); SOURCE app:NAME on a
// startup entry whose program sits in a folder an installed program's
// uninstall record names: it came with that app (its own "start at
// sign-in"), not a person's change. Every other service, task and Run key
// entry is one line has<TAB>KIND<TAB>ITEM: no change, but there for a tweak
// that names it (an installed driver's service). Then programs=N (software,
// kept by setup, not tweaks) and intune=enrolled when an Intune enrollment
// is there. Cmdlets and property reads only, so it also runs where
// PowerShell is held to Constrained Language Mode (an Intune laptop with
// App Control); it needs no administrator.
//
// parseWindowsTweaks reads the reader's lines. An Intune setting is
// Intune's, one Windows set itself is Windows'; a task in LinuxMice's own
// folder is LinuxMice's.
func parseWindowsTweaks(raw string) windowsTweakAnswer {
	var w windowsTweakAnswer
	// Policies another MDM or no known provider set (in w.Changes by
	// index): the organization's once the PC is known to be enrolled.
	var orgs []int
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		switch {
		case line == "windows=ok":
			w.OK = true
			continue
		case line == "intune=enrolled":
			w.Intune = true
			continue
		case strings.HasPrefix(line, "programs="):
			w.Programs, _ = strconv.Atoi(strings.TrimPrefix(line, "programs="))
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) == 3 && f[0] == "path" && f[1] != "" && (f[2] == "1" || f[2] == "0") {
			if w.Paths == nil {
				w.Paths = map[string]bool{}
			}
			w.Paths[f[1]] = f[2] == "1"
			continue
		}
		if len(f) == 3 && f[0] == "has" && slices.Contains(windowsKinds, f[1]) && f[2] != "" {
			w.Has = append(w.Has, Change{Kind: f[1], Item: f[2], windows: true})
			continue
		}
		if len(f) < 6 || f[0] != "change" || !slices.Contains(windowsKinds, f[1]) || f[2] == "" {
			continue
		}
		c := Change{Kind: f[1], Item: f[2], Detail: f[3], Group: f[5], windows: true}
		switch source := f[4]; {
		case source == "intune":
			c.Owner = "Intune"
		case source == "windows":
			c.Owner = "Windows"
		case source == "mdm":
			c.Group += " (another MDM's)"
			orgs = append(orgs, len(w.Changes))
		case source == "registry" && c.Kind == "policy":
			orgs = append(orgs, len(w.Changes))
		case strings.HasPrefix(source, "app:") && strings.TrimPrefix(source, "app:") != "":
			// It came with that app: the app's, never asked a reason.
			c.Owner = strings.TrimPrefix(source, "app:")
		case c.Kind == "task" && (strings.HasPrefix(c.Item, `\LinuxMice\`) || c.Item == `\`+checkoutsTask):
			c.Owner = "linuxmice"
		}
		if c.Group == "" {
			c.Group = c.Kind + "s"
		}
		w.Changes = append(w.Changes, c)
	}
	// On a PC an organization manages (an Intune enrollment), a policy no
	// tweak or provider claims was set by that organization: its MDM or GPO,
	// or the vendor tools its IT installed (HP's, Office's cloud policy);
	// writing under Policies takes an administrator, which the person may not
	// be. The person cannot say why, so it is the organization's, listed
	// as owned, not asked a reason. A policy that turns protection off is
	// still seen where it acts: health and intrusion read Defender's and the
	// firewall's real state, not the policies.
	// Marked here, given in explain: a tweak that names one explains it.
	if w.Intune {
		for _, i := range orgs {
			w.Changes[i].org = true
		}
	}
	return w
}

// splitWindows cuts a WSL device's probe answer at the mark: the Linux part,
// the Windows part, and whether the Windows part is there at all.
func splitWindows(raw string) (string, string, bool) {
	before, after, found := strings.Cut(raw, windowsMark+"\n")
	if !found {
		return raw, "", false
	}
	return before, after, true
}

// windowsItem splits a `windows` item into its kind and pattern.
func windowsItem(item string) (string, string, bool) {
	kind, pattern, ok := strings.Cut(item, ":")
	return kind, pattern, ok && slices.Contains(windowsKinds, kind) && pattern != ""
}

// checkWindowsItem: KIND:PATTERN, a known kind, printable, not everything.
func checkWindowsItem(item string) error {
	kind, pattern, ok := windowsItem(item)
	if !ok {
		return fmt.Errorf("%q: a windows item is KIND:PATTERN, KIND one of %s (service:RustDesk, task:\\LinuxMice\\*, policy:HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\*)", item, strings.Join(windowsKinds, ", "))
	}
	for _, r := range pattern {
		if unicode.IsControl(r) {
			return fmt.Errorf("%q: a windows item has no control characters", item)
		}
	}
	if strings.Trim(pattern, `*\/`) == "" {
		return fmt.Errorf("%q would cover every %s; name what the tweak changed", item, kind)
	}
	return nil
}

// windowsCovers: the tweak names the change's kind with a pattern that
// matches its item (* crosses \ and /; case does not matter on Windows).
func windowsCovers(t Tweak, c Change) bool {
	for _, item := range t.Windows {
		kind, pattern, ok := windowsItem(item)
		if ok && kind == c.Kind && wordMatch(strings.ToLower(pattern), strings.ToLower(c.Item)) {
			return true
		}
	}
	return false
}

// windowsTweaksOf: the tweaks a Windows side shows (those with windows
// items); linuxTweaksOf: the ones its Linux side shows (any other item, or
// none at all).
func windowsTweaksOf(tweaks []Tweak) []Tweak {
	var out []Tweak
	for _, t := range tweaks {
		if len(t.Windows) > 0 {
			out = append(out, t)
		}
	}
	return out
}

func linuxTweaksOf(tweaks []Tweak) []Tweak {
	var out []Tweak
	for _, t := range tweaks {
		if len(itemsOf(t)) > 0 || len(t.Windows) == 0 {
			out = append(out, t)
		}
	}
	return out
}

// windowsSide is a Windows answer as one machine's tweaks: label is the
// machine (a Windows PC) or its WSL device with "/windows"; mine are the
// tweaks it shows: a PC's all of them, since it has no other side (a tweak
// noted without --windows, such as lmice power's, showed nowhere), a WSL
// device's Windows side windowsTweaksOf.
func windowsSide(label, file string, mine []Tweak, w windowsTweakAnswer) MachineTweaks {
	mt := MachineTweaks{Machine: label, State: "ok", File: file, Windows: true, Tweaks: []TweakState{}, Unexplained: []Change{}, Packages: w.Programs, Intune: w.Intune}
	if !w.OK {
		mt.State, mt.Error = "error", "Windows did not answer to the end (WSL interop off, no Windows session running WSL, or the reader stopped at its time limit)"
		return mt
	}
	for _, t := range mine {
		state := TweakState{Tweak: t}
		for _, item := range t.Windows {
			kind, pattern, _ := windowsItem(item)
			present := false
			for _, c := range append(w.Changes[:len(w.Changes):len(w.Changes)], w.Has...) {
				if c.Kind == kind && wordMatch(strings.ToLower(pattern), strings.ToLower(c.Item)) {
					present = true
					break
				}
			}
			state.Items = append(state.Items, Item{Kind: "windows", Item: item, Present: present, Checked: true})
			if !present {
				state.Missing++
			}
		}
		// A PC's tweak's paths, as the PC answered whether each is there (a
		// WSL device's Linux side reads its paths).
		if w.Paths != nil {
			for _, item := range windowsPathItems(label, t, w.Paths) {
				state.Items = append(state.Items, item)
				if item.Checked && !item.Present {
					state.Missing++
				}
			}
		}
		mt.Tweaks = append(mt.Tweaks, state)
	}
	explain(&mt, mine, w.Changes, nil)
	mt.IntuneAreas = intuneAreas(w.Changes)
	return mt
}

// windowsDrivePath is a Windows path as a tweak records it: a drive, then
// forward slashes (C:/Program Files/OpenSSH).
var windowsDrivePath = regexp.MustCompile(`^[A-Za-z]:/`)

// windowsPathOf is a tweak's path as the PC names it, and whether it is a
// Windows path at all: C:/x/y is C:\x\y, ~/x is under the account's home
// folder; anything else (a Linux path) is not looked for on Windows.
func windowsPathOf(p string) (string, bool) {
	switch {
	case windowsDrivePath.MatchString(p):
		return strings.ReplaceAll(p, "/", `\`), true
	case strings.HasPrefix(p, "~/"):
		return `~\` + strings.ReplaceAll(strings.TrimPrefix(p, "~/"), "/", `\`), true
	}
	return "", false
}

// windowsPathsScript asks the PC whether each Windows path the tweaks name
// is there (wildcards as Test-Path takes them), one line each,
// path<TAB>ITEM<TAB>1 or 0, before the reader runs. Each path was checked
// by safePath when it was noted (no quotes, $ or newlines) and is quoted
// all the same; ~ is the account's home folder.
func windowsPathsScript(tweaks []Tweak) string {
	var b strings.Builder
	seen := map[string]bool{}
	for _, t := range tweaks {
		for _, p := range t.Paths {
			win, ok := windowsPathOf(p)
			if !ok || seen[p] || !safePath.MatchString(p) || strings.HasPrefix(p, "!") {
				continue
			}
			seen[p] = true
			q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
			where := q(win)
			if rest, home := strings.CutPrefix(win, `~\`); home {
				where = "(Join-Path $HOME " + q(rest) + ")"
			}
			fmt.Fprintf(&b, "'path' + \"`t\" + %s + \"`t\" + [int](Test-Path -Path %s -ErrorAction SilentlyContinue)\n", q(p), where)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "# lmice tweaks: whether each Windows path a tweak names is there.\n" + b.String()
}

// msysRewrite finds a path Git Bash's MSYS path conversion rewrote before
// lmice got it: an argument that looks like a POSIX path, such as
// /Program Files/OpenSSH, is put under Git's own folder,
// C:/Program Files/Git/Program Files/OpenSSH. It returns the path that was
// meant (C:/Program Files/OpenSSH) when p is one; a real path under Git's
// folder (its usr/, etc/, mingw64/) is none.
func msysRewrite(p string) (string, bool) {
	m := msysRewritten.FindStringSubmatch(strings.TrimPrefix(p, "!"))
	if m == nil {
		return "", false
	}
	return strings.TrimSuffix(p, m[0]) + m[1] + "/" + m[2], true
}

var msysRewritten = regexp.MustCompile(`(?i)^([a-z]:)/(?:[^/]+/)*?Git/((?:Program Files|Program Files \(x86\)|ProgramData|Users|Windows)(?:/.*)?)$`)

// windowsPathItems are a PC's tweak's paths as found there: a Windows path
// is there or gone as the PC answered (a path Git Bash rewrote says what
// it was meant to be, and how to fix the record); any other path could not
// be checked on Windows.
func windowsPathItems(machine string, t Tweak, found map[string]bool) []Item {
	var items []Item
	for _, p := range t.Paths {
		item := Item{Kind: "path", Item: p}
		if present, ok := found[p]; ok {
			item.Present, item.Checked = present, true
		}
		if meant, ok := msysRewrite(p); ok {
			item.Hint = fmt.Sprintf("Git Bash rewrote this path (MSYS path conversion), it is %s: lmice tweaks note %s -d %s --drop-path '%s' --path '%s' -y", meant, t.Name, machine, p, meant)
		}
		items = append(items, item)
	}
	return items
}

// intuneAreas are the areas Intune sets, the busiest first: "Defender (14)".
func intuneAreas(changes []Change) []string {
	count := map[string]int{}
	for _, c := range changes {
		if c.Owner == "Intune" {
			count[strings.TrimPrefix(strings.TrimPrefix(c.Group, "device/"), "user/")]++
		}
	}
	areas := make([]string, 0, len(count))
	for a := range count {
		areas = append(areas, a)
	}
	sort.Slice(areas, func(i, j int) bool {
		if count[areas[i]] != count[areas[j]] {
			return count[areas[i]] > count[areas[j]]
		}
		return areas[i] < areas[j]
	})
	for i, a := range areas {
		areas[i] = fmt.Sprintf("%s (%d)", a, count[a])
	}
	return areas
}
