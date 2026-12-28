package main

// `lmice deps fix` for a language runtime mise installed
// (deps_runtimes.go): the newest patch of the same branch installed through
// mise itself, beside the old one, which stays; a pin in the account's own
// mise settings that named the old version moved to the new one, the file
// kept first as FILE.bak-DATE. A branch change (a runtime past its
// branch's end of life, or a fix only a later branch has), a runtime nvm
// installed, and a project's pin are named as a person's or the project's
// step, never made.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	// runtimeWord: a runtime's name as deps names it; runtimeVersion: a
	// version deps fix puts in a command or a settings file.
	runtimeWord    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	runtimeVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)
)

// fixRuntime is a runtime step's move: TOOL from one version to another,
// the global pin files that name the old one, the lock files that do
// (moved by mise lock), the links into the old install LinuxMice owns
// (LINK, OLD TARGET, NEW TARGET), and the command the account's PATH runs
// the old one by, read again after the move.
type fixRuntime struct {
	tool, from, to string
	pins, locks    []string
	links          [][3]string
	runs           string
}

func planRuntime(d *FixDevice, st *FixStep, dd DepsDevice) {
	var l *DepsLanguage
	for i := range dd.Languages {
		if dd.Languages[i].Path == st.path {
			l = &dd.Languages[i]
		}
	}
	if l == nil {
		st.Action, st.What, st.Why = "none", st.Place, "lmice deps did not read this install as a runtime"
		return
	}
	st.What = fmt.Sprintf("%s's %s %s", l.Manager, l.Tool, l.Version)
	// The pins that run this install and would not take the new patch:
	// one in the account's own settings naming it exactly is moved, any
	// other named.
	var project, other []string
	for _, pin := range l.PinnedBy {
		at := strings.LastIndex(pin, ": ")
		if at < 0 || pinTakes(pin[at+2:], l.Latest) || (strings.HasPrefix(pin, "global ") || strings.HasPrefix(pin, "lock ")) && pin[at+2:] == l.Version {
			continue
		}
		if strings.HasPrefix(pin, "project ") {
			project = append(project, strings.TrimPrefix(pin, "project "))
		} else {
			other = append(other, strings.TrimPrefix(pin, "global "))
		}
	}
	needs := ""
	for _, p := range st.pkgs {
		if p.Fixed != "" && l.Latest != "" && older(l.Latest, p.Fixed) {
			needs = p.Fixed
		}
	}
	switch {
	case l.Status == "end-of-life":
		st.Action, st.Command = "plan", installLine(*l, "VERSION")+" of a supported branch, and its pins moved"
		st.Why = fmt.Sprintf("its branch %s ended %s: a branch change is a person's choice, as code may need changes for it", l.Branch, l.EOL)
		return
	case l.Latest == "" || !older(l.Version, l.Latest):
		st.Action, st.Why = "none", "no newer patch of its branch is known (lmice eol, endoflife.date)"
		return
	case needs != "":
		st.Action, st.Command = "plan", installLine(*l, needs)
		st.Why = fmt.Sprintf("the newest patch of its branch, %s, does not have the fix (%s): a later branch is a person's choice", l.Latest, needs)
		return
	case l.HeldUntil == "unknown":
		st.Action, st.Command = "plan", installLine(*l, l.Latest)
		st.Why = fmt.Sprintf("%s fixes no known vulnerability of %s and lmice does not know when it was published: the fleet takes a release once it is %d days old (deps' min_age_days), so check its date first", l.Latest, l.Version, depsMinAge)
		return
	case l.HeldUntil != "":
		st.Action, st.Command = "plan", installLine(*l, l.Latest)
		st.Why = fmt.Sprintf("%s was published %s and fixes no known vulnerability of %s: the fleet takes it from %s, once it is %d days old (deps' min_age_days)", l.Latest, l.LatestDate, l.Version, l.HeldUntil, depsMinAge)
		return
	case l.Manager != "mise":
		st.Action, st.Command = "plan", installLine(*l, l.Latest)
		st.Why = "nvm is a shell function of the account's own shell, which lmice does not run; nvm use or nvm alias default names the new one"
		return
	case !runtimeWord.MatchString(l.Tool) || !runtimeVersion.MatchString(l.Version) || !runtimeVersion.MatchString(l.Latest):
		st.Action, st.Why = "none", fmt.Sprintf("%q %q or %q is not a runtime name or version lmice puts in a command", l.Tool, l.Version, l.Latest)
		return
	}
	rt := &fixRuntime{tool: l.Tool, from: l.Version, to: l.Latest}
	for _, p := range dd.Pins {
		if p.Scope == "global" && runtimeTool(p.Tool) == l.Tool && p.Version == l.Version && !slices.Contains(rt.pins, p.File) && filepath.IsAbs(p.File) && !strings.ContainsAny(p.File, "\n\r") {
			rt.pins = append(rt.pins, p.File)
		}
	}
	// The lock file that names the old version: mise runs it for a pin
	// that takes it, so installing alone would not move what runs.
	var owned, orphan []string
	for _, p := range dd.Pins {
		if p.Scope == "lock" && runtimeTool(p.Tool) == l.Tool && p.Version == l.Version && !slices.Contains(rt.locks, p.File) && filepath.IsAbs(p.File) && !strings.ContainsAny(p.File, "\n\r") {
			// mise cannot bump an entry without a corresponding global
			// selector. It does not use such an orphan entry either.
			if !activeGlobalLock(dd.Pins, p) {
				orphan = append(orphan, p.File)
				continue
			}
			rt.locks = append(rt.locks, p.File)
			if p.LinuxMice {
				owned = append(owned, p.File)
			}
		}
	}
	// The commands that lead into the old install: a link LinuxMice's
	// bootstrap made (its marker beside it) is pointed into the new one,
	// as its owner; any other is the person's, named.
	var theirs []string
	seen := map[string]bool{}
	for _, r := range dd.Runs {
		if r.Version != l.Version || !strings.HasPrefix(r.Target, l.Path+"/") || seen[r.Command] {
			continue
		}
		seen[r.Command] = true
		if r.Kind == "path" && rt.runs == "" {
			rt.runs = r.Command
		}
		switch {
		case strings.HasPrefix(r.Command, l.Path+"/"):
			theirs = append(theirs, fmt.Sprintf("the account's PATH names %s's own folder (%s): its shell settings are changed by hand", l.Version, filepath.Dir(r.Command)))
		case !r.LinuxMice:
			// Its own link= line, when it is one in ~/.local/bin, says
			// whether LinuxMice owns it.
			owner := false
			for _, o := range dd.Runs {
				owner = owner || o.Command == r.Command && o.LinuxMice
			}
			if !owner {
				theirs = append(theirs, fmt.Sprintf("%s leads into %s and LinuxMice does not own it (no %s.linuxmice): pointed into %s by hand", r.Command, l.Version, r.Command, l.Latest))
				continue
			}
			fallthrough
		default:
			if strings.ContainsAny(r.Command+r.Target, "\n\r") || !filepath.IsAbs(r.Command) {
				continue
			}
			rt.links = append(rt.links, [3]string{r.Command, r.Target, filepath.Join(filepath.Dir(l.Path), l.Latest) + strings.TrimPrefix(r.Target, l.Path)})
		}
	}
	st.rt, st.Action = rt, "apply"
	st.What = fmt.Sprintf("mise's %s %s to %s, the newest patch of its branch %s", l.Tool, l.Version, l.Latest, l.Branch)
	st.Command = fmt.Sprintf("mise install %s@%s", l.Tool, l.Latest)
	st.Back = fmt.Sprintf("%s %s stays installed in %s", l.Tool, l.Version, l.Path)
	for _, f := range rt.pins {
		st.Command += fmt.Sprintf("; in %s, %s %s becomes %s (the file kept as %s.bak-%s first)", f, l.Tool, l.Version, l.Latest, f, fixToday())
		st.Back += fmt.Sprintf("; %s.bak-%s is %s as it was", f, fixToday(), f)
	}
	for _, f := range rt.locks {
		st.Command += fmt.Sprintf("; mise lock -g --bump %s moves %s from %s to %s (refused and put back if it locks another version; the file kept as %s.bak-%s first)", l.Tool, f, l.Version, l.Latest, f, fixToday())
		st.Back += fmt.Sprintf("; %s.bak-%s is %s as it was", f, fixToday(), f)
	}
	for _, k := range rt.links {
		st.Command += fmt.Sprintf("; the link %s, into %s, points to %s", k[0], l.Version, k[2])
		st.Back += fmt.Sprintf("; ln -sfn %s %s", k[1], k[0])
	}
	var why []string
	if len(rt.locks) > 0 {
		why = append(why, fmt.Sprintf("the lock file %s names %s, and mise runs what it names for a pin that takes it: installing %s alone would leave %s running", strings.Join(rt.locks, ", "), l.Version, l.Latest, l.Version))
	}
	if len(rt.links) > 0 {
		why = append(why, fmt.Sprintf("the account's PATH runs %s through links into %s's folder, which LinuxMice's bootstrap made (a .linuxmice beside each)", l.Tool, l.Version))
	}
	if len(owned) > 0 {
		why = append(why, fmt.Sprintf("LinuxMice's bootstrap owns %s and puts its own copy back on its next run (and refuses a link that leads elsewhere): its mise.lock (bootstrap/debian/mise.lock in linuxmice) is moved to %s too, or that run takes %s back to %s", strings.Join(owned, ", "), l.Latest, l.Tool, l.Version))
	}
	why = append(why, theirs...)
	if len(rt.pins) == 0 && len(rt.locks) == 0 && len(orphan) == 0 {
		why = append(why, "no pin in the account's own settings names "+l.Version+" itself, so the pins that take "+l.Latest+" run it once it is installed")
	}
	if len(orphan) > 0 {
		why = append(why, "the lock entry in "+strings.Join(orphan, ", ")+" has no matching global selector and is left unchanged; adding a selector later can make the old lock active")
	}
	if len(other) > 0 {
		why = append(why, fmt.Sprintf("a pin that does not take %s is changed by hand, not here: %s", l.Latest, strings.Join(other, ", ")))
	}
	if len(project) > 0 {
		why = append(why, fmt.Sprintf("a project's pin that does not take %s is its own step, not changed here: %s", l.Latest, strings.Join(project, ", ")))
	}
	st.Why = strings.Join(why, "; ")
}

// runtimeSwap keeps a mise settings file (or a .tool-versions) as
// FILE.bak-DATE (a name taken already gets a suffix) and writes it again
// with the old version changed to the new one on the tool's line only,
// where it stands as a whole value; anything that fails puts the copy back.
const runtimeSwap = `t=$1 o=$2 n=$3 f=$4 day=$5
b=$f.bak-$day; k=1
while [ -e "$b" ]; do b=$f.bak-$day-$k; k=$((k+1)); done
cp -p "$f" "$b" || { echo "could not keep $f as $b"; exit 1; }
tv=0; case "$f" in *tool-versions) tv=1 ;; esac
awk -v t="$t" -v o="$o" -v n="$n" -v tv="$tv" '
  function swap(s,   out, i, pre, post) {
    out = ""
    while ((i = index(s, o)) > 0) {
      pre = (i > 1) ? substr(s, i - 1, 1) : ""; post = substr(s, i + length(o), 1)
      if ((pre == "" || pre ~ /[[:space:]"\047=\[,]/) && (post == "" || post ~ /[[:space:]"\047,\]#]/)) out = out substr(s, 1, i - 1) n
      else out = out substr(s, 1, i - 1 + length(o))
      s = substr(s, i + length(o))
    }
    return out s
  }
  /^[[:space:]]*\[/ { tools = ($0 ~ /^[[:space:]]*\[tools\]/) }
  { k = $0; sub(/^[[:space:]]*/, "", k); sub(/[[:space:]=].*/, "", k); gsub(/["\047]/, "", k)
    if (k == "nodejs") k = "node"; if (k == "golang") k = "go"
    if (k == t && (tools || tv == 1)) $0 = swap($0); print }' "$b" >"$f" || { cp -p "$b" "$f"; echo "could not write $f; put back from $b"; exit 1; }
grep -qF "$n" "$f" || { cp -p "$b" "$f"; echo "$f does not name $n after the change; put back from $b"; exit 1; }
echo "kept=$b"
`

// runtimeLock keeps mise's lock file as FILE.bak-DATE and moves it with
// mise's own command, mise lock --bump, which re-resolves the settings'
// pin against the released versions; a lock that then names another
// version than the one planned (a newer patch still under the fleet's
// release age) is put back from the copy.
const runtimeLock = `t=$1 o=$2 n=$3 f=$4 day=$5
b=$f.bak-$day; k=1
while [ -e "$b" ]; do b=$f.bak-$day-$k; k=$((k+1)); done
cp -p "$f" "$b" || { echo "could not keep $f as $b"; exit 1; }
out=$(cd "${f%/*}" && mise lock -g --bump "$t" 2>&1) || { cp -p "$b" "$f"; printf '%s\n' "$out" | tail -n 3; echo "mise lock failed; put back from $b"; exit 1; }
v=$(awk -v t="$t" '/^[[:space:]]*\[/ { s = ($0 ~ "^[[:space:]]*\\[\\[?tools\\.\"?" t "\"?\\]\\]?[[:space:]]*$"); next } s && /^[[:space:]]*version[[:space:]]*=/ { v = $0; sub(/^[^=]*=/, "", v); gsub(/["\047[:space:]]/, "", v); print v; exit }' "$f")
[ "$v" = "$n" ] || { cp -p "$b" "$f"; echo "mise lock locks $t ${v:-nothing}, not $n; put back from $b"; exit 1; }
echo "kept=$b"
`

// runtimeLink points a link into the old install at the same file of the
// new one, once that is there and the link still leads where it was read.
const runtimeLink = `l=$1 o=$2 n=$3
[ -x "$n" ] || { echo "$n is not there after the install; $l left as it is"; exit 1; }
[ "$(readlink -f "$l")" = "$o" ] || { echo "$l no longer leads to $o; left as it is"; exit 1; }
ln -sfn "$n" "$l" || exit 1
[ "$(readlink -f "$l")" = "$(readlink -f "$n")" ] || { ln -sfn "$o" "$l"; echo "$l did not take $n; put back"; exit 1; }
echo "linked=$l"
`

func applyRuntime(this string, d *FixDevice, st *FixStep) *Tweak {
	rt := st.rt
	at := rt.tool + "@" + rt.to
	script := fmt.Sprintf(`PATH="$HOME/.local/bin:$HOME/.local/share/mise/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"; export PATH
command -v mise >/dev/null 2>&1 || { echo "no mise on PATH"; exit 1; }
out=$(mise install %[1]s 2>&1) || { printf '%%s\n' "$out" | tail -n 5; exit 1; }
mise where %[1]s >/dev/null 2>&1 || { echo "mise installed %[1]s but does not find it"; exit 1; }
`, shellQuote(at))
	for _, f := range rt.pins {
		script += fmt.Sprintf("set -- %s %s %s %s %s\n( %s ) || exit 1\n", shellQuote(rt.tool), shellQuote(rt.from), shellQuote(rt.to), shellQuote(f), shellQuote(fixToday()), runtimeSwap)
	}
	for _, f := range rt.locks {
		script += fmt.Sprintf("set -- %s %s %s %s %s\n( %s ) || exit 1\n", shellQuote(rt.tool), shellQuote(rt.from), shellQuote(rt.to), shellQuote(f), shellQuote(fixToday()), runtimeLock)
	}
	for _, k := range rt.links {
		script += fmt.Sprintf("set -- %s %s %s\n( %s ) || exit 1\n", shellQuote(k[0]), shellQuote(k[1]), shellQuote(k[2]), runtimeLink)
	}
	out, err := fixRun(d.m, this, script, 45*time.Minute)
	if err != nil {
		st.Outcome, st.Detail = "failed", fmt.Sprintf("%v %s", err, lastLine(strings.TrimSpace(out)))
		return nil
	}
	var kept, linked []string
	for _, line := range strings.Split(out, "\n") {
		if k, ok := strings.CutPrefix(line, "kept="); ok {
			kept = append(kept, k)
		}
		if k, ok := strings.CutPrefix(line, "linked="); ok {
			linked = append(linked, k)
		}
	}
	st.Outcome, st.Detail = "done", fmt.Sprintf("mise installed %s beside %s", at, rt.from)
	if len(kept) > 0 {
		st.Detail += "; the pin moved, the file as it was kept as " + strings.Join(kept, ", ")
		st.Back = fmt.Sprintf("%s %s stays installed; put back %s", rt.tool, rt.from, strings.Join(kept, ", "))
	}
	if len(linked) > 0 {
		st.Detail += fmt.Sprintf("; %s pointed into %s", strings.Join(linked, ", "), rt.to)
	}
	if len(kept) > 0 {
		// Back was said again above: the links' way back with it.
		for _, k := range rt.links {
			st.Back += fmt.Sprintf("; ln -sfn %s %s", k[1], k[0])
		}
	}
	what := fmt.Sprintf("mise's %s %s installed beside %s (lmice deps fix)", rt.tool, rt.to, rt.from)
	if len(rt.pins) > 0 {
		what += fmt.Sprintf("; the global pin in %s moved from %s to %s", strings.Join(rt.pins, ", "), rt.from, rt.to)
	}
	if len(rt.locks) > 0 {
		what += fmt.Sprintf("; the lock %s moved from %s to %s by mise lock", strings.Join(rt.locks, ", "), rt.from, rt.to)
	}
	paths := append([]string{filepath.Join(filepath.Dir(st.path), rt.to)}, rt.pins...)
	paths = append(paths, rt.locks...)
	for _, k := range rt.links {
		what += fmt.Sprintf("; %s pointed from %s to %s", k[0], k[1], k[2])
		paths = append(paths, k[0])
	}
	return &Tweak{Name: tweakName("mise-" + rt.tool + "-" + rt.to), What: what, Paths: paths}
}
