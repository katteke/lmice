package main

// lmice handover-system: the system extras of a handover's purge
// (handover.toml's [handover.purge] units, files and images), the part of
// `lmice handover status` and `lmice handover purge` written in Go. The
// Rust lmice keeps the handover itself (its paths, receipts, packages and
// the other extras) and asks this command for these three kinds:
//
//	lmice handover-system look [-d D] [--unit U]... [--file F]... [--image I]... [-o json]
//	lmice handover-system delete [--unit U]... [--file F]... [--image I]... [-n|-y] [-o json]
//
// look reads a device with a fixed read-only sh script over the fleet's
// SSH (machine.go), so it works whatever lmice the device runs. delete
// runs on the device itself as root, started by the controller's purge
// through sudo the way `lmice vault sudo` runs the device's own lmice
// (ADR 0123): it looks again first and deletes nothing while any item is
// refused or cannot be checked.
//
// What may go:
//   - a unit is a system unit whose file is /etc/systemd/system/NAME,
//     root's, a plain file: it is stopped and disabled, and its file, its
//     .bak-* siblings and its drop-in folders (/etc/systemd/system/NAME.d,
//     /etc/systemd/system.control/NAME.d, plain files only) are deleted,
//     then systemd reloads. A unit a package installed (its file elsewhere)
//     is refused.
//   - a file is an absolute path under /usr/local or /etc/systemd, root's,
//     a plain file reached through no link: never a folder, never a link
//     (a drop-in file of another unit among them: systemd reloads after).
//     A home file (~/PATH) is the account's own, a plain file reached
//     through no link; it is deleted by that account, never by root.
//   - an image is a Docker image by its exact repository:tag, deleted with
//     `docker image rm` (never --force) only when no container, running or
//     stopped, uses it.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	slashpath "path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const handoverSystemSchema = "linuxmice.handover.system.v1"

// systemRoot is put before every absolute path the script and delete
// touch: "" on a machine, a test's own folder in tests.
var systemRoot = ""

// systemOwner is the account id the files must belong to: root, or the
// test's own account in tests.
var systemOwner = 0

// systemEUID is the account delete runs as (a variable for tests).
var systemEUID = os.Geteuid

// systemRun runs a program delete needs (systemctl, docker); a variable
// for tests.
var systemRun = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// systemFileRoots are the folders a file extra may be in.
var systemFileRoots = []string{"/usr/local/", "/etc/systemd/"}

// SystemExtra is one extra as the Rust lmice's handover reads it (its
// Extra): kind unit, file or image.
type SystemExtra struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	Result string `json:"result,omitempty"`
	// paths are what delete removes for it, deepest first.
	paths []sysPath
	// stop, disable: a unit running or enabled now.
	stop, disable bool
}

// SystemAnswer is look's and delete's answer.
type SystemAnswer struct {
	SchemaVersion string        `json:"schema_version"`
	Device        string        `json:"device"`
	Extras        []SystemExtra `json:"extras"`
	Result        string        `json:"result,omitempty"`
}

type systemWanted struct {
	units, files, images []string
}

func (w systemWanted) empty() bool {
	return len(w.units)+len(w.files)+len(w.images) == 0
}

// cmdHandoverSystem is `lmice handover-system` in the command table (main.go): its help and how it runs.
var cmdHandoverSystem = Command{
	Name:    "handover-system",
	About:   "Plumbing for lmice handover status and purge: the system extras of a handover's [handover.purge] in handover.toml, read on a device (look, read-only, over the fleet's SSH) or deleted on this machine (delete, which the controller's purge runs there through sudo): units (a system unit whose file is in /etc/systemd/system: stopped, disabled, its file, its .bak-* siblings and its drop-in folders deleted, then systemd reloads; never a package's unit), files (root's plain files under /usr/local or /etc/systemd, or the account's own ~/PATH, deleted by that account, never by root; never a folder, never a link) and images (Docker images by exact repository:tag, only when no container, running or stopped, uses them; never --force). Every item is checked first; one refused or unchecked item and delete deletes nothing",
	Example: "lmice handover-system look -d D --unit old-app.service --file /usr/local/sbin/old-app --image registry.example/app:1.0 -o json",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: look|delete, --unit NAME, --file PATH, --image REPOSITORY:TAG (each repeatable), -d/--device D (look only), -o json, -n, -y\n",
	run:     runHandoverSystem,
}

func runHandoverSystem(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 {
		return cli.UsageError("usage: lmice handover-system look|delete [-d D] [--unit U]... [--file F]... [--image I]... [-o json]")
	}
	verb := opts.Rest[0]
	var want systemWanted
	rest := opts.Rest[1:]
	for i := 0; i < len(rest); i++ {
		flag := rest[i]
		if i+1 >= len(rest) {
			return cli.UsageError(fmt.Sprintf("lmice handover-system: unexpected %q", flag))
		}
		i++
		switch flag {
		case "--unit":
			want.units = append(want.units, rest[i])
		case "--file":
			want.files = append(want.files, rest[i])
		case "--image":
			want.images = append(want.images, rest[i])
		default:
			return cli.UsageError(fmt.Sprintf("lmice handover-system: unexpected %q (--unit, --file, --image)", flag))
		}
	}
	switch verb {
	case "look":
		return handoverSystemLook(opts, want, out)
	case "delete":
		if len(opts.Devices) > 0 {
			return cli.UsageError("lmice handover-system delete works on this machine, as root: the controller's lmice handover purge starts it there")
		}
		return handoverSystemDelete(opts, want, out)
	}
	return cli.UsageError(fmt.Sprintf("lmice handover-system: unknown verb %q (look, delete)", verb))
}

func handoverSystemLook(opts cli.Options, want systemWanted, out io.Writer) error {
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice handover-system look reads one device (-d D)")
	}
	this, targets, err := reportTargets(opts, false)
	if err != nil {
		return err
	}
	if len(targets) != 1 {
		return cli.UsageError("lmice handover-system look reads one device (-d D)")
	}
	m := targets[0]
	answer := SystemAnswer{SchemaVersion: handoverSystemSchema, Device: m.ID, Extras: lookSystem(m, this, want)}
	return writeSystemAnswer(opts, out, answer)
}

func writeSystemAnswer(opts cli.Options, out io.Writer, answer SystemAnswer) error {
	if answer.Extras == nil {
		answer.Extras = []SystemExtra{}
	}
	if opts.JSON {
		return cli.WriteJSON(out, answer)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Handover system extras on %s:\n", answer.Device)
	for _, e := range answer.Extras {
		line := fmt.Sprintf("  %s %s: %s (%s)", e.Kind, e.Name, e.State, e.Detail)
		if e.Result != "" {
			line += ": " + e.Result
		}
		b.WriteString(line + "\n")
	}
	if answer.Result != "" {
		fmt.Fprintf(&b, "  done: %s\n", answer.Result)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// lookSystem is every wanted extra as the machine holds it. An item that
// fails its own check is refused without asking the machine; one the
// machine could not be asked about is unknown.
func lookSystem(m Machine, this string, want systemWanted) []SystemExtra {
	var checked systemWanted
	var extras []SystemExtra
	refusedFirst := map[string]string{}
	for _, u := range want.units {
		if why := checkUnitName(u); why != "" {
			refusedFirst["unit\x00"+u] = why
		} else {
			checked.units = append(checked.units, u)
		}
	}
	for _, f := range want.files {
		if why := checkSystemFile(f); why != "" {
			refusedFirst["file\x00"+f] = why
		} else {
			checked.files = append(checked.files, f)
		}
	}
	for _, i := range want.images {
		if why := checkImageRef(i); why != "" {
			refusedFirst["image\x00"+i] = why
		} else {
			checked.images = append(checked.images, i)
		}
	}
	var seen systemSeen
	var lookErr error
	if !checked.empty() {
		said, err := runProbe(m, this, systemScript(checked), 2*time.Minute)
		if err != nil {
			lookErr = err
		} else {
			seen = parseSystemSeen(said)
		}
	}
	add := func(kind, name string, judge func() SystemExtra) {
		if why, ok := refusedFirst[kind+"\x00"+name]; ok {
			extras = append(extras, SystemExtra{Kind: kind, Name: name, State: "refused", Detail: why})
			return
		}
		if lookErr != nil {
			extras = append(extras, SystemExtra{Kind: kind, Name: name, State: "unknown", Detail: lookErr.Error()})
			return
		}
		extras = append(extras, judge())
	}
	for _, u := range want.units {
		add("unit", u, func() SystemExtra { return judgeUnit(u, seen) })
	}
	for _, f := range want.files {
		add("file", f, func() SystemExtra { return judgeFile(f, seen) })
	}
	for _, i := range want.images {
		add("image", i, func() SystemExtra { return judgeImage(i, seen) })
	}
	return extras
}

var unitNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@\\-]{0,200}\.(service|socket|timer|path|mount|automount|target|slice|scope)$`)

// checkUnitName says why a unit name is refused ("" when it is a plain
// system unit name: no slash, no folder, nothing a shell makes more of).
func checkUnitName(name string) string {
	if !unitNameRe.MatchString(name) || strings.Contains(name, "..") {
		return "not a unit name (NAME.service and the like: letters, digits and : _ . @ - \\, no slash)"
	}
	return ""
}

// checkSystemFile says why a file path is refused ("" when it is an
// absolute, clean path under one of systemFileRoots, or a home file
// ~/PATH without . or .. parts). The path is the device's own, a Linux or
// macOS path with slashes, whatever the controller asking runs: a Windows
// PC's filepath would call /usr/local/x relative and turn its slashes.
func checkSystemFile(path string) string {
	if rel, ok := strings.CutPrefix(path, "~/"); ok {
		if rel == "" || strings.ContainsAny(rel, "\n\t\r\x00") || slashpath.Clean(rel) != rel || rel == "." || strings.HasPrefix(rel, "../") || rel == ".." || strings.HasPrefix(rel, "/") {
			return "not a clean path inside the home folder (~/PATH, without . or ..)"
		}
		return ""
	}
	if !slashpath.IsAbs(path) || slashpath.Clean(path) != path || strings.ContainsAny(path, "\n\t\r\x00") {
		return "not an absolute, clean path"
	}
	for _, root := range systemFileRoots {
		if strings.HasPrefix(path, root) && len(path) > len(root) {
			return ""
		}
	}
	// A home folder's file named by its whole path: it is named ~/PATH,
	// so it is read and deleted as its own account's, never as root's.
	parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
	switch {
	case len(parts) == 3 && (parts[0] == "home" || parts[0] == "Users"):
		return "a file in a home folder is named ~/PATH, read and deleted as its own account's: --file ~/" + parts[2]
	case len(parts) >= 2 && parts[0] == "root":
		return "a file in a home folder is named ~/PATH, read and deleted as its own account's: --file ~/" + strings.TrimPrefix(path, "/root/")
	}
	return "outside " + strings.Join(trimSlashes(systemFileRoots), " and ") + " and the home folder, where purge never deletes"
}

func trimSlashes(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = strings.TrimSuffix(p, "/")
	}
	return out
}

var (
	imageRepoRe = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]{1,5})?(/[a-z0-9]+([._-]{1,2}[a-z0-9]+)*)*$`)
	imageTagRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

// checkImageRef says why an image reference is refused ("" for an exact
// repository:tag; never an id, a digest or a bare repository).
func checkImageRef(ref string) string {
	at := strings.LastIndex(ref, ":")
	if at <= 0 || strings.Contains(ref[at:], "/") || strings.Contains(ref, "@") {
		return "not an exact repository:tag"
	}
	repo, tag := ref[:at], ref[at+1:]
	if !imageRepoRe.MatchString(repo) || !imageTagRe.MatchString(tag) || repo == "sha256" || len(ref) > 255 {
		return "not an exact repository:tag"
	}
	return ""
}

// systemScript is the read-only look for the checked extras: tab-separated
// lines that parseSystemSeen reads.
func systemScript(w systemWanted) string {
	var b strings.Builder
	fmt.Fprintf(&b, "R=%s\n", shellQuote(systemRoot))
	b.WriteString(`entry() {
  p=$3
  if [ -L "$p" ]; then t=link
  elif [ -d "$p" ]; then t=dir
  elif [ -f "$p" ]; then t=file
  elif [ -e "$p" ]; then t=other
  else return 0; fi
  o=$(ls -ldn -- "$p" 2>/dev/null | awk '{print $3}')
  printf '%s\t%s\tpath\t%s\t%s\t%s\n' "$1" "$2" "$t" "$o" "$p"
}
`)
	for _, u := range w.units {
		fmt.Fprintf(&b, "u=%s\n", shellQuote(u))
		b.WriteString(`if command -v systemctl >/dev/null 2>&1; then
  systemctl show -p LoadState -p ActiveState -p UnitFileState -p FragmentPath -- "$u" 2>/dev/null | while IFS= read -r l; do printf 'unit\t%s\tshow\t%s\n' "$u" "$l"; done
else printf 'unit\t%s\tnosystemd\n' "$u"; fi
for p in "$R/etc/systemd/system/$u" "$R/etc/systemd/system/$u".bak-*; do entry unit "$u" "$p"; done
for d in "$R/etc/systemd/system/$u.d" "$R/etc/systemd/system.control/$u.d"; do
  entry unit "$u" "$d"
  if [ -d "$d" ] && [ ! -L "$d" ]; then for q in "$d"/* "$d"/.[!.]* "$d"/..?*; do entry inside "$u" "$q"; done; fi
done
`)
	}
	if len(w.files) > 0 {
		b.WriteString(`printf 'me\t%s\n' "$(id -u)"
h=$(cd -P -- "$HOME" 2>/dev/null && pwd -P) && printf 'home\t%s\n' "$h"
`)
	}
	for _, f := range w.files {
		if rel, ok := strings.CutPrefix(f, "~/"); ok {
			fmt.Fprintf(&b, "f=%s; p=\"$HOME\"/%s\n", shellQuote(f), shellQuote(rel))
		} else {
			fmt.Fprintf(&b, "f=%s; p=\"$R\"%s\n", shellQuote(f), shellQuote(f))
		}
		b.WriteString(`entry file "$f" "$p"
d=$(cd -P -- "$(dirname -- "$p")" 2>/dev/null && pwd -P) && printf 'file\t%s\tdir\t%s\n' "$f" "$d"
`)
	}
	if len(w.images) > 0 {
		// Docker through sudo -n where the account is not in its group, as
		// lmice's other Docker reads (servicesdeclared.go).
		b.WriteString(`if command -v docker >/dev/null 2>&1; then
  d=docker; docker ps -q >/dev/null 2>&1 || { sudo -n docker ps -q >/dev/null 2>&1 </dev/null && d="sudo -n docker"; }
  if ids=$($d ps -a -q --no-trunc 2>/dev/null </dev/null); then
    printf 'docker\tyes\n'
    [ -z "$ids" ] || $d inspect --format '{{.Name}} {{.Image}}' $ids 2>/dev/null </dev/null | while IFS= read -r l; do printf 'container\t%s\n' "$l"; done
  else printf 'docker\tfailed\t%s\n' "$(docker ps -a -q 2>&1 </dev/null | head -n 1)"; fi
`)
		for _, i := range w.images {
			fmt.Fprintf(&b, "  i=%s\n", shellQuote(i))
			b.WriteString(`  o=$($d image inspect --format '{{.Id}} {{range .RepoTags}}{{.}},{{end}}' -- "$i" 2>&1 </dev/null); rc=$?
  printf 'image\t%s\tinspect\t%s\t%s\n' "$i" "$rc" "$(printf '%s\n' "$o" | grep -v '^[[:space:]]*$' | head -n 1)"
`)
		}
		b.WriteString("else printf 'docker\\tnone\\n'; fi\n")
	}
	return b.String()
}

// sysPath is one path the look found: its type (file, dir, link, other),
// its owner's id and where it is (with systemRoot before it).
type sysPath struct {
	Type  string
	Owner int
	Path  string
	// inside: a file in a drop-in folder.
	inside bool
}

type unitSeen struct {
	show      map[string]string
	nosystemd bool
	paths     []sysPath
	odd       []string
}

type fileSeen struct {
	path *sysPath
	dir  string
}

type imageSeen struct {
	code int
	said string
}

type systemSeen struct {
	// me, home: the account the look ran as and its home folder, links
	// resolved (for home files).
	me         int
	home       string
	units      map[string]*unitSeen
	files      map[string]*fileSeen
	docker     string
	dockerSaid string
	containers [][2]string
	images     map[string]imageSeen
}

func parseSystemSeen(said string) systemSeen {
	s := systemSeen{me: -1, units: map[string]*unitSeen{}, files: map[string]*fileSeen{}, images: map[string]imageSeen{}}
	unit := func(name string) *unitSeen {
		if s.units[name] == nil {
			s.units[name] = &unitSeen{show: map[string]string{}}
		}
		return s.units[name]
	}
	file := func(name string) *fileSeen {
		if s.files[name] == nil {
			s.files[name] = &fileSeen{}
		}
		return s.files[name]
	}
	for _, line := range strings.Split(said, "\n") {
		f := strings.Split(line, "\t")
		switch {
		case len(f) >= 4 && (f[0] == "unit" || f[0] == "inside" || f[0] == "file") && f[2] == "path":
			p, ok := parseSysPath(f[3:])
			if !ok {
				if f[0] != "file" {
					unit(f[1]).odd = append(unit(f[1]).odd, line)
				}
				continue
			}
			switch f[0] {
			case "file":
				file(f[1]).path = &p
			case "inside":
				p.inside = true
				unit(f[1]).paths = append(unit(f[1]).paths, p)
			default:
				unit(f[1]).paths = append(unit(f[1]).paths, p)
			}
		case len(f) == 4 && f[0] == "unit" && f[2] == "show":
			if k, v, ok := strings.Cut(f[3], "="); ok {
				unit(f[1]).show[k] = v
			}
		case len(f) == 3 && f[0] == "unit" && f[2] == "nosystemd":
			unit(f[1]).nosystemd = true
		case len(f) == 2 && f[0] == "me":
			if n, err := strconv.Atoi(f[1]); err == nil {
				s.me = n
			}
		case len(f) == 2 && f[0] == "home":
			s.home = f[1]
		case len(f) == 4 && f[0] == "file" && f[2] == "dir":
			file(f[1]).dir = f[3]
		case len(f) >= 2 && f[0] == "docker":
			s.docker = f[1]
			if len(f) > 2 {
				s.dockerSaid = f[2]
			}
		case len(f) == 2 && f[0] == "container":
			if name, image, ok := strings.Cut(f[1], " "); ok {
				s.containers = append(s.containers, [2]string{strings.TrimPrefix(name, "/"), image})
			}
		case len(f) == 5 && f[0] == "image" && f[2] == "inspect":
			code, _ := strconv.Atoi(f[3])
			s.images[f[1]] = imageSeen{code: code, said: f[4]}
		case line != "" && len(f) >= 2 && f[0] == "unit":
			unit(f[1]).odd = append(unit(f[1]).odd, line)
		}
	}
	return s
}

func parseSysPath(f []string) (sysPath, bool) {
	if len(f) != 3 || f[2] == "" {
		return sysPath{}, false
	}
	owner, err := strconv.Atoi(f[1])
	if err != nil {
		owner = -1
	}
	return sysPath{Type: f[0], Owner: owner, Path: f[2]}, true
}

// shown is a path as it is on the machine, without systemRoot.
func shown(path string) string {
	if systemRoot != "" {
		if rest, ok := strings.CutPrefix(path, systemRoot); ok {
			return rest
		}
	}
	return path
}

func judgeUnit(name string, s systemSeen) SystemExtra {
	e := SystemExtra{Kind: "unit", Name: name}
	u := s.units[name]
	if u == nil {
		u = &unitSeen{show: map[string]string{}}
	}
	refuse := func(why string) SystemExtra {
		e.State, e.Detail, e.paths = "refused", why, nil
		return e
	}
	if len(u.odd) > 0 {
		e.State, e.Detail = "unknown", "an answer that could not be read: "+firstLine(u.odd[0])
		return e
	}
	own := "/etc/systemd/system/" + name
	if frag := u.show["FragmentPath"]; frag != "" && frag != own {
		return refuse(fmt.Sprintf("its unit file is %s, not in /etc/systemd/system: a package's unit, which purge never deletes", frag))
	}
	var files, dirs []sysPath
	inDir := map[string]int{}
	for _, p := range u.paths {
		path := shown(p.Path)
		switch {
		case p.Type == "link":
			return refuse(path + " is a link; purge never follows or deletes one")
		case p.Type == "other":
			return refuse(path + " is not a plain file")
		case p.Owner != systemOwner:
			return refuse(fmt.Sprintf("%s belongs to account %d, not root", path, p.Owner))
		case p.inside && p.Type != "file":
			return refuse(path + " is a folder inside a drop-in folder; purge deletes plain files there only")
		case p.inside:
			files = append(files, p)
			inDir[filepath.Dir(path)]++
		case p.Type == "dir" && !strings.HasSuffix(path, ".d"):
			return refuse(path + " is a folder; a unit's file is a plain file")
		case p.Type == "dir":
			dirs = append(dirs, p)
		default:
			files = append(files, p)
		}
	}
	if len(files)+len(dirs) == 0 {
		e.State = "gone"
		e.Detail = "not on this device"
		if u.nosystemd {
			e.Detail = "no systemd on this device"
		}
		if load := u.show["LoadState"]; load != "" && load != "not-found" && !u.nosystemd {
			// Loaded with no file of its own here: a runtime unit or a
			// package's, which the FragmentPath check would have named.
			e.State, e.Detail = "refused", "systemd knows it ("+load+") but it has no file in /etc/systemd/system"
		}
		return e
	}
	if u.nosystemd {
		e.State, e.Detail = "unknown", "its files are here but systemctl is not"
		return e
	}
	active := u.show["ActiveState"]
	enabled := u.show["UnitFileState"]
	e.stop = active == "active" || active == "activating" || active == "reloading"
	e.disable = enabled == "enabled" || enabled == "enabled-runtime" || enabled == "linked" || enabled == "linked-runtime"
	var names []string
	for _, p := range files {
		if !p.inside {
			names = append(names, shown(p.Path))
		}
	}
	for _, d := range dirs {
		names = append(names, fmt.Sprintf("drop-in %s (%d file(s))", shown(d.Path), inDir[shown(d.Path)]))
	}
	state := strings.TrimSpace(cmp.Or(enabled, "?") + ", " + cmp.Or(active, "?"))
	what := "deletes "
	if e.stop {
		what = "stops it, " + what
	}
	if e.disable {
		what = "disables it, " + what
	}
	e.State = "present"
	e.Detail = state + "; " + what + strings.Join(names, ", ")
	// Deepest first: the drop-ins' files, the folders, then the unit files.
	for _, p := range files {
		if p.inside {
			e.paths = append(e.paths, p)
		}
	}
	e.paths = append(e.paths, dirs...)
	for _, p := range files {
		if !p.inside {
			e.paths = append(e.paths, p)
		}
	}
	return e
}

func judgeFile(name string, s systemSeen) SystemExtra {
	e := SystemExtra{Kind: "file", Name: name}
	f := s.files[name]
	if f == nil || f.path == nil {
		e.State, e.Detail = "gone", "not on this device"
		return e
	}
	refuse := func(why string) SystemExtra {
		e.State, e.Detail = "refused", why
		return e
	}
	owner, ownerName, dir := systemOwner, "root", filepath.Dir(systemRoot+name)
	if rel, ok := strings.CutPrefix(name, "~/"); ok {
		if s.me < 0 || s.home == "" {
			e.State, e.Detail = "unknown", "the account or its home folder could not be read"
			return e
		}
		owner, ownerName, dir = s.me, "this account", filepath.Dir(s.home+"/"+rel)
	}
	switch {
	case f.path.Type == "link":
		return refuse("a link; purge never follows or deletes one")
	case f.path.Type == "dir":
		return refuse("a folder; purge deletes files only")
	case f.path.Type != "file":
		return refuse("not a plain file")
	case f.path.Owner != owner:
		return refuse(fmt.Sprintf("belongs to account %d, not %s", f.path.Owner, ownerName))
	case f.dir != dir:
		return refuse("its folder is reached through a link (" + shown(f.dir) + ")")
	}
	e.State, e.Detail = "present", ownerName+"'s file"
	if ownerName == "root" {
		e.Detail = "root's file"
	}
	e.paths = []sysPath{*f.path}
	return e
}

func judgeImage(name string, s systemSeen) SystemExtra {
	e := SystemExtra{Kind: "image", Name: name}
	switch s.docker {
	case "none":
		e.State, e.Detail = "gone", "no Docker on this device"
		return e
	case "yes":
	default:
		e.State, e.Detail = "unknown", "docker could not list the containers: "+cmp.Or(s.dockerSaid, "no answer")
		return e
	}
	seen, ok := s.images[name]
	if !ok {
		e.State, e.Detail = "unknown", "no answer from docker image inspect"
		return e
	}
	if seen.code != 0 {
		if strings.Contains(strings.ToLower(seen.said), "no such") {
			e.State, e.Detail = "gone", "not on this device"
		} else {
			e.State, e.Detail = "unknown", "docker image inspect: "+firstLine(seen.said)
		}
		return e
	}
	id, tags, _ := strings.Cut(seen.said, " ")
	if !strings.HasPrefix(id, "sha256:") {
		e.State, e.Detail = "unknown", "docker image inspect: "+firstLine(seen.said)
		return e
	}
	tagged := false
	for _, tag := range strings.Split(tags, ",") {
		if tag == name {
			tagged = true
		}
	}
	if !tagged {
		e.State, e.Detail = "gone", "no image is tagged "+name+" here"
		return e
	}
	var users []string
	for _, c := range s.containers {
		if c[1] == id {
			users = append(users, c[0])
		}
	}
	if len(users) > 0 {
		e.State, e.Detail = "refused", "in use by container "+strings.Join(users, ", ")+", which purge does not delete"
		return e
	}
	e.State, e.Detail = "present", "no container uses it ("+strings.TrimPrefix(id, "sha256:")[:12]+")"
	return e
}

// handoverSystemDelete deletes the wanted extras on this machine, after a
// look of its own: nothing while one is refused or cannot be checked.
func handoverSystemDelete(opts cli.Options, want systemWanted, out io.Writer) (err error) {
	this, _, lerr := loadMachinesFrom(opts.Config)
	if lerr != nil || this == "" {
		this = platform.DeviceName("")
	}
	extras := lookSystem(Machine{ID: this, Kind: "device"}, this, want)
	answer := SystemAnswer{SchemaVersion: handoverSystemSchema, Device: this, Extras: extras}
	home := 0
	for _, f := range want.files {
		if strings.HasPrefix(f, "~/") {
			home++
		}
	}
	if home > 0 && (systemEUID() == 0 || len(want.units)+len(want.images)+len(want.files) > home) {
		return cli.UsageError("a home file (~/PATH) is deleted by its own account, alone: never by root, never in the same run as units, root's files or images")
	}
	var blocked []string
	present, needsRoot := 0, false
	for _, e := range extras {
		switch e.State {
		case "refused", "unknown":
			blocked = append(blocked, fmt.Sprintf("%s %s: %s", e.Kind, e.Name, e.Detail))
		case "present":
			present++
			needsRoot = needsRoot || e.Kind == "unit" || e.Kind == "file" && !strings.HasPrefix(e.Name, "~/")
		}
	}
	if len(blocked) > 0 {
		answer.Result = "nothing deleted: " + strings.Join(blocked, "; ")
		if werr := writeSystemAnswer(opts, out, answer); werr != nil {
			return werr
		}
		return cli.Answered{Err: errors.New(answer.Result)}
	}
	if present == 0 {
		answer.Result = "nothing left to delete"
		return writeSystemAnswer(opts, out, answer)
	}
	if needsRoot && systemEUID() != 0 {
		return errors.New("deleting units and root's files needs root: the controller's lmice handover purge runs this through sudo (--sudo VAULT/NAME gives sudo the account's password)")
	}
	question := fmt.Sprintf("Delete %d system extra(s) of a handover on %s for good?", present, this)
	if err := cli.Approve(opts, question); err != nil {
		if errors.Is(err, cli.ErrPlanned) {
			if werr := writeSystemAnswer(opts, out, answer); werr != nil {
				return werr
			}
		}
		return err
	}
	defer func() { changes.RecordApproved("handover.system.delete", question, err) }()
	reload := false
	var deleted, failed []string
	for i := range answer.Extras {
		e := &answer.Extras[i]
		if e.State != "present" {
			continue
		}
		if derr := deleteSystemExtra(e); derr != nil {
			e.Result = "failed: " + derr.Error()
			failed = append(failed, e.Kind+" "+e.Name)
		} else {
			e.Result = "deleted"
			deleted = append(deleted, e.Kind+" "+e.Name)
		}
		// A unit, or a file systemd reads (a drop-in of another unit).
		reload = reload || e.Kind == "unit" || e.Kind == "file" && strings.HasPrefix(e.Name, "/etc/systemd/")
	}
	if reload {
		if said, rerr := systemRun("systemctl", "daemon-reload"); rerr != nil {
			failed = append(failed, "systemctl daemon-reload: "+cmp.Or(said, rerr.Error()))
		}
	}
	answer.Result = "deleted " + cmp.Or(strings.Join(deleted, ", "), "nothing")
	if len(failed) > 0 {
		answer.Result += "; failed: " + strings.Join(failed, ", ")
	}
	if werr := writeSystemAnswer(opts, out, answer); werr != nil {
		return werr
	}
	if len(failed) > 0 {
		return cli.Answered{Err: errors.New(answer.Result)}
	}
	return nil
}

// deleteSystemExtra deletes one checked extra; every path is checked again
// right before it goes.
func deleteSystemExtra(e *SystemExtra) error {
	switch e.Kind {
	case "unit":
		if e.stop {
			if said, err := systemRun("systemctl", "stop", "--", e.Name); err != nil {
				return fmt.Errorf("systemctl stop: %s", cmp.Or(said, err.Error()))
			}
		}
		if e.disable {
			if said, err := systemRun("systemctl", "disable", "--", e.Name); err != nil {
				return fmt.Errorf("systemctl disable: %s", cmp.Or(said, err.Error()))
			}
		}
		for _, p := range e.paths {
			if err := removeChecked(p); err != nil {
				return err
			}
		}
		_, _ = systemRun("systemctl", "reset-failed", "--", e.Name)
		return nil
	case "file":
		for _, p := range e.paths {
			if err := removeChecked(p); err != nil {
				return err
			}
		}
		return nil
	case "image":
		// Never --force: Docker itself refuses an image a container uses.
		if said, err := systemRun("docker", "image", "rm", "--", e.Name); err != nil {
			return fmt.Errorf("docker image rm: %s", cmp.Or(said, err.Error()))
		}
		return nil
	}
	return fmt.Errorf("unknown kind %q", e.Kind)
}

// removeChecked removes a path the look found, only while it is still
// what the look saw: a plain file, or an empty folder.
func removeChecked(p sysPath) error {
	info, err := os.Lstat(p.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s became a link; left alone", shown(p.Path))
	case p.Type == "dir" && !info.IsDir(), p.Type == "file" && !info.Mode().IsRegular():
		return fmt.Errorf("%s changed since it was checked; left alone", shown(p.Path))
	}
	// os.Remove takes a folder only when it is empty.
	return os.Remove(p.Path)
}
