package main

// `lmice handover find`: what of a handover is on a device outside its paths.
// The paths are what a handover moves; data of the same work can also sit
// elsewhere: an archive in the home folder full of its folders, a unit in
// /etc/systemd that ran it, a container named after it.
//
// A handover's `markers` (words that name its work: a project, an employer)
// are searched for, in any case, on each device: the names under the home
// folder, /etc/systemd, /usr/local, /opt and /srv; the listing of every
// archive in the home folder (tar, tar.gz, tar.xz, tar.bz2, tar.zst, zip,
// read with the device's own tar, zstd or unzip, never extracted); the
// contents of systemd units, launchd files and crontabs; Docker's containers,
// volumes and images by name. Left out: the handover's own paths (status's),
// its state, its packages, its moved-aside copies in retired/, lmice's own
// handover.toml and its backups, and what its `keep` list names.
//
// The search is one POSIX sh script, the same on Linux and macOS, run here
// or over SSH; it needs no lmice on the device. Read-only.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	handoverFindSchema = "linuxmice.handover.find.v1"
	handoverFindOutput = 4 * 1024 * 1024
	handoverFindUnread = "__lmice_unread__"
	handoverFindMost   = 200
)

var (
	handoverFindArchives = []string{
		"*.tar",
		"*.tar.gz",
		"*.tgz",
		"*.tar.xz",
		"*.txz",
		"*.tar.bz2",
		"*.tbz2",
		"*.tar.zst",
		"*.tzst",
		"*.zip",
	}
	// Package stores and toolchains ship damaged archives on purpose (test
	// data of tar and zip readers); an archive there that cannot be listed is
	// not a place a person keeps work, so it is no hit. A name or listing with
	// a marker there still is.
	handoverFindStores = []string{
		"/testdata/",
		"/.cache/",
		"/Library/Caches/",
		"/go/pkg/mod/",
		"/.local/share/mise/",
		"/.pub-cache/",
		"/.cargo/registry/",
		"/.rustup/",
		"/node_modules/",
	}
)

// HandoverFound is one thing found outside a handover's paths.
type HandoverFound struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Count  uint64 `json:"count"`
	Sample string `json:"sample"`
}

// HandoverFindDevice is what a find said on one device.
type HandoverFindDevice struct {
	Device string          `json:"device"`
	Status string          `json:"status"`
	Detail string          `json:"detail"`
	Found  []HandoverFound `json:"found"`
	Notes  []string        `json:"notes"`
}

type HandoverFindHandover struct {
	Name    string               `json:"name"`
	Markers []string             `json:"markers"`
	Keep    []string             `json:"keep"`
	Devices []HandoverFindDevice `json:"devices"`
}

type HandoverFindReport struct {
	SchemaVersion string                 `json:"schema_version"`
	Settings      string                 `json:"settings"`
	Handovers     []HandoverFindHandover `json:"handovers"`
}

func (r *HandoverFindReport) found() bool {
	for _, h := range r.Handovers {
		for _, d := range h.Devices {
			if d.Status == "found" {
				return true
			}
		}
	}
	return false
}

func (r *HandoverFindReport) unsearched() bool {
	for _, h := range r.Handovers {
		for _, d := range h.Devices {
			switch d.Status {
			case "clean", "found", "no-markers":
			default:
				return true
			}
		}
	}
	return false
}

func handoverCheckMarkers(markers []string) error {
	for _, marker := range markers {
		if utf8.RuneCountInString(strings.TrimSpace(marker)) < 3 || len(marker) > 64 {
			return fmt.Errorf("a marker is at least three letters, digits, spaces, - _ or . (got %q)", marker)
		}
		for _, r := range marker {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" -_.", r) {
				return fmt.Errorf("a marker is at least three letters, digits, spaces, - _ or . (got %q)", marker)
			}
		}
	}
	return nil
}

func handoverCheckKeep(keep []string) error {
	for _, p := range keep {
		if strings.HasPrefix(p, "~/") {
			if _, err := handoverRelative(p); err != nil {
				return err
			}
		} else {
			bad := !strings.HasPrefix(p, "/") || len(p) < 2 || strings.ContainsFunc(p, unicode.IsControl) || strings.ContainsAny(p, "*?[\\")
			if !bad {
				for _, part := range strings.Split(p, "/") {
					if part == ".." {
						bad = true
						break
					}
				}
			}
			if bad {
				return fmt.Errorf("%s: a kept path is ~/PATH or an absolute path, without .. or * ? [", p)
			}
		}
		if strings.ContainsAny(p, "*?[\\") {
			return fmt.Errorf("%s: a kept path has no * ? [", p)
		}
	}
	return nil
}

type handoverFindRoots struct {
	names   []string
	content []string
	system  bool
}

func handoverDeviceRoots() handoverFindRoots {
	return handoverFindRoots{
		names: []string{"/etc/systemd", "/usr/local", "/opt", "/srv"},
		content: []string{
			"/etc/systemd",
			"~/.config/systemd",
			"/etc/crontab",
			"/etc/cron.d",
			"/var/spool/cron",
			"/Library/LaunchDaemons",
			"/Library/LaunchAgents",
			"~/Library/LaunchAgents",
		},
		system: true,
	}
}

func handoverFindWord(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return `"$H"/` + shellQuote(rest)
	}
	return shellQuote(path)
}

func handoverFindScript(def *HandoverDefinition, roots handoverFindRoots) string {
	name := def.Name
	grepParts := make([]string, len(def.Markers))
	nameParts := make([]string, len(def.Markers))
	for i, m := range def.Markers {
		grepParts[i] = "-e " + shellQuote(m)
		nameParts[i] = "-iname " + shellQuote("*"+m+"*")
	}
	greps := strings.Join(grepParts, " ")
	names := strings.Join(nameParts, " -o ")

	archParts := make([]string, len(handoverFindArchives))
	for i, pat := range handoverFindArchives {
		archParts[i] = "-iname " + shellQuote(pat)
	}
	archives := strings.Join(archParts, " -o ")

	lit := func(p string) string { return "-lit " + p }
	skips := []string{
		lit(`"$S"`),
		fmt.Sprintf(`-glob "$H"/.local/share/linuxmice/retired/%s`, shellQuote("handover-"+name+"-*")),
		lit(`"$H"/handover/` + shellQuote(name)),
		`-glob "$C"/linuxmice/'handover.toml*'`,
	}
	for _, p := range def.Paths {
		skips = append(skips, lit(handoverFindWord(p)))
	}
	for _, s := range def.Siblings {
		skips = append(skips,
			fmt.Sprintf(`-glob "$H"/.local/share/linuxmice/retired/%s`, shellQuote("handover-"+s.name+"-*")),
			lit(`"$H"/handover/`+shellQuote(s.name)),
		)
		for _, p := range s.paths {
			skips = append(skips, lit(handoverFindWord(p)))
		}
	}
	for _, p := range def.Keep {
		skips = append(skips, lit(handoverFindWord(p)))
	}
	skipSet := strings.Join(skips, " ")

	namesRootParts := make([]string, len(roots.names))
	for i, p := range roots.names {
		namesRootParts[i] = handoverFindWord(p)
	}
	namesRoots := strings.Join(namesRootParts, " ")

	contentRootParts := make([]string, len(roots.content))
	for i, p := range roots.content {
		contentRootParts[i] = handoverFindWord(p)
	}
	contentRoots := strings.Join(contentRootParts, " ")

	system := ""
	if roots.system {
		system = fmt.Sprintf(`
crontab -l 2>/dev/null </dev/null | grep -i -F %s | head -n 1 | while IFS= read -r l; do printf 'crontab\tcrontab -l\t1\t%%s\n' "$l"; done
if command -v docker >/dev/null 2>&1; then
  d=docker; docker ps -q >/dev/null 2>&1 </dev/null || { sudo -n docker ps -q >/dev/null 2>&1 </dev/null && d="sudo -n docker"; }
  if c="$($d ps -a --format '{{.Names}}' 2>/dev/null </dev/null)"; then
    printf '%%s\n' "$c" | grep -i -F %s | while IFS= read -r l; do printf 'container\t%%s\t1\t\n' "$l"; done
  else printf 'note\tDocker: could not ask it for its containers (no access?)\n'; fi
  if v="$($d volume ls --format '{{.Name}}' 2>/dev/null </dev/null)"; then
    printf '%%s\n' "$v" | grep -i -F %s | while IFS= read -r l; do printf 'volume\t%%s\t1\t\n' "$l"; done
  else printf 'note\tDocker: could not ask it for its volumes (no access?)\n'; fi
  if i="$($d image ls --format '{{.Repository}}:{{.Tag}}' 2>/dev/null </dev/null)"; then
    printf '%%s\n' "$i" | grep -i -F %s | while IFS= read -r l; do printf 'image\t%%s\t1\t\n' "$l"; done
  else printf 'note\tDocker: could not ask it for its images (no access?)\n'; fi
fi`, greps, greps, greps, greps)
	}

	return fmt.Sprintf(`H="${HOME%%/}"
[ -n "$H" ] || { echo "HOME is not set" >&2; exit 1; }
# A Mac's SSH shell has no Homebrew on PATH, where zstd is: without it a
# .tar.zst reads as unread (macOS's own tar has no zstd).
PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
export PATH
C="${XDG_CONFIG_HOME:-$H/.config}"
S="${XDG_STATE_HOME:-$H/.local/state}/linuxmice/handover/"%s
T="$(printf '\t')"
U=%s
printf 'home\t%%s\n' "$H"
set -- %s
if [ -r "$S/packs.tsv" ]; then
  while IFS="$T" read -r _ _ _ _ d; do
    [ -n "$d" ] && set -- "$@" -lit "$d" -lit "$d.tar"
  done < "$S/packs.tsv"
fi
list() {
  case "$1" in
    *.[Zz][Ii][Pp]) if command -v unzip >/dev/null 2>&1; then unzip -Z1 "$1"; else tar -tf "$1"; fi ;;
    *.[Zz][Ss][Tt]|*.[Tt][Zz][Ss][Tt]) if command -v zstd >/dev/null 2>&1; then { zstd -dcq -- "$1" || echo "$U"; } | tar -tf -; else tar -tf "$1"; fi ;;
    *) tar -tf "$1" ;;
  esac
}
{ find "$H" \( %s \) -exec printf 'name\t%%s\n' {} \; -prune -o -type f \( %s \) -exec printf 'arch\t%%s\n' {} \; 2>/dev/null
for r in %s; do
  [ -d "$r" ] && find "$r" \( %s \) -exec printf 'name\t%%s\n' {} \; -prune 2>/dev/null
done; } | while IFS= read -r line; do
  F="${line#*$T}"
  s=
  k=
  for p in "$@"; do
    case "$p" in -lit | -glob) k=$p; continue ;; esac
    if [ "$k" = -glob ]; then
      case "$F" in $p | $p/*) s=1; break ;; esac
    else
      case "$F" in "$p" | "$p"/*) s=1; break ;; esac
    fi
  done
  [ -n "$s" ] && continue
  case "$line" in
    "arch$T"*)
      { list "$F" 2>/dev/null </dev/null || echo "$U"; } | grep -i -F -e "$U" %s | F="$F" U="$U" awk '$0 == ENVIRON["U"] { bad = 1; next } { n++; if (n == 1) s = $0 } END { if (n) printf "archive\t%%s\t%%d\t%%s\n", ENVIRON["F"], n, s; else if (bad) printf "unread\t%%s\t0\tits listing could not be read (tar, zstd or unzip missing, or a damaged archive)\n", ENVIRON["F"] }'
      ;;
    *) printf '%%s\t1\t\n' "$line" ;;
  esac
done
for r in %s; do
  [ -e "$r" ] || continue
  grep -r -i -l -F %s -- "$r" 2>/dev/null </dev/null | while IFS= read -r f; do
    printf 'content\t%%s\t1\t%%s\n' "$f" "$(grep -i -F -m 1 -h %s -- "$f" 2>/dev/null | head -n 1)"
  done
done%s
exit 0
`, shellQuote(name), shellQuote(handoverFindUnread), skipSet, names, archives, namesRoots, names, greps, contentRoots, greps, greps, system)
}

func handoverFindKept(path string, keep []string) bool {
	for _, k := range keep {
		k = strings.TrimRight(k, "/")
		if path == k || strings.HasPrefix(path, k+"/") {
			return true
		}
	}
	return false
}

func handoverFindInStore(path string) bool {
	p := "/" + strings.TrimPrefix(path, "~/")
	for _, store := range handoverFindStores {
		if strings.Contains(p, store) {
			return true
		}
	}
	return false
}

func handoverFindParse(said string, def *HandoverDefinition) ([]HandoverFound, int, []string) {
	home := ""
	found := []HandoverFound{}
	notes := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(said, "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\t", 4)
		switch {
		case len(fields) == 2 && fields[0] == "home":
			home = strings.TrimRight(fields[1], "/")
		case len(fields) == 2 && fields[0] == "note":
			notes = append(notes, fields[1])
		case len(fields) == 4:
			kind, path, countStr, sample := fields[0], fields[1], fields[2], fields[3]
			if home != "" {
				if rest, ok := strings.CutPrefix(path, home+"/"); ok {
					path = "~/" + rest
				}
			}
			if handoverFindKept(path, def.Keep) || (kind == "unread" && handoverFindInStore(path)) || seen[path] {
				continue
			}
			seen[path] = true
			count, err := strconv.ParseUint(countStr, 10, 64)
			if err != nil {
				count = 1
			}
			rs := []rune(sample)
			if len(rs) > 200 {
				sample = string(rs[:200])
			}
			found = append(found, HandoverFound{
				Kind:   kind,
				Path:   path,
				Count:  count,
				Sample: sample,
			})
		}
	}
	total := len(found)
	if len(found) > handoverFindMost {
		found = found[:handoverFindMost]
	}
	return found, total, notes
}

func handoverFindJudged(device string, def *HandoverDefinition, said string) HandoverFindDevice {
	found, total, notes := handoverFindParse(said, def)
	var detail string
	status := "clean"
	if len(found) == 0 {
		detail = fmt.Sprintf("none of %s outside its paths", strings.Join(def.Markers, ", "))
	} else {
		status = "found"
		archives, unread := 0, 0
		for _, h := range found {
			switch h.Kind {
			case "archive":
				archives++
			case "unread":
				unread++
			}
		}
		parts := []string{fmt.Sprintf("%d thing(s) naming %s outside its paths", total, strings.Join(def.Markers, ", "))}
		if archives > 0 {
			parts = append(parts, fmt.Sprintf("%d archive(s) holding some", archives))
		}
		if unread > 0 {
			parts = append(parts, fmt.Sprintf("%d archive(s) it could not look inside", unread))
		}
		if total > len(found) {
			parts = append(parts, fmt.Sprintf("the first %d listed", len(found)))
		}
		detail = fmt.Sprintf("%s; move each to the receiver (lmice handover pack) or delete it; an exception goes into the handover's keep list", strings.Join(parts, ", "))
	}
	return HandoverFindDevice{
		Device: device,
		Status: status,
		Detail: detail,
		Found:  found,
		Notes:  notes,
	}
}

func handoverFindUnsearched(device, status, detail string) HandoverFindDevice {
	return HandoverFindDevice{
		Device: device,
		Status: status,
		Detail: detail,
		Found:  []HandoverFound{},
		Notes:  []string{},
	}
}

func handoverFindSearchHere(device string, def *HandoverDefinition, roots handoverFindRoots, limit time.Duration) HandoverFindDevice {
	r := handoverRunLocal("sh", []string{"-c", handoverFindScript(def, roots)}, "", handoverFindOutput, limit)
	if !r.Started && r.Err != nil {
		return handoverFindUnsearched(device, "error", r.Err.Error())
	}
	if r.TimedOut {
		return handoverFindUnsearched(device, "error", "the search took too long")
	}
	if r.Code != 0 {
		return handoverFindUnsearched(device, "error", handoverFirstLine(r.Stderr))
	}
	return handoverFindJudged(device, def, r.Stdout)
}

func handoverFindSearch(config, device string, def *HandoverDefinition) HandoverFindDevice {
	return handoverFindSearchFor(config, device, def, handoverStatusTimeout)
}

func handoverFindSearchFor(config, device string, def *HandoverDefinition, limit time.Duration) HandoverFindDevice {
	if len(def.Markers) == 0 {
		return handoverFindUnsearched(device, "no-markers", fmt.Sprintf("handover %s names no markers, so nothing outside its paths is searched; add markers = [\"WORD\"] to it", def.Name))
	}
	if device == handoverDeviceName() {
		return handoverFindSearchHere(device, def, handoverDeviceRoots(), limit)
	}
	if handoverIsWindowsDevice(config, device) {
		return handoverFindUnsearched(device, "not for Windows", "handover runs on Linux and macOS devices")
	}
	r, err := handoverExecBounded(config, device, []string{"sh", "-c", handoverFindScript(def, handoverDeviceRoots())}, handoverFindOutput, limit)
	if err != nil {
		return handoverFindUnsearched(device, "offline", err.Error())
	}
	if r.Code == 0 {
		return handoverFindJudged(device, def, r.Stdout)
	}
	if r.Code == 255 {
		return handoverFindUnsearched(device, "offline", strings.TrimSpace(r.Stderr))
	}
	return handoverFindUnsearched(device, "error", handoverFirstLine(r.Stderr))
}

func handoverFindWithin(config, name string, devices []string, deadline time.Time) (HandoverFindReport, error) {
	path, defs, err := handoverLoadDefinitions()
	if err != nil {
		return HandoverFindReport{}, err
	}
	if name != "" {
		if err := handoverCheckName(name); err != nil {
			return HandoverFindReport{}, err
		}
		found := false
		for _, d := range defs {
			if d.Name == name {
				found = true
				break
			}
		}
		if !found {
			return HandoverFindReport{}, fmt.Errorf("no handover %q in %s; declare it there:\n%s", name, path, handoverExample)
		}
	}
	handovers := []HandoverFindHandover{}
	for i := range defs {
		def := &defs[i]
		if name != "" && def.Name != name {
			continue
		}
		var chosen []string
		for _, d := range def.Devices {
			if len(devices) == 0 || slices.Contains(devices, d) {
				chosen = append(chosen, d)
			}
		}
		foundDevs := make([]HandoverFindDevice, len(chosen))
		var wg sync.WaitGroup
		for j, dev := range chosen {
			wg.Add(1)
			go func(idx int, device string) {
				defer wg.Done()
				limit := handoverStatusTimeout
				if !deadline.IsZero() {
					limit = time.Until(deadline)
					if limit <= 0 {
						foundDevs[idx] = handoverFindUnsearched(device, "error", "not searched: the time for this run's searches ran out")
						return
					}
				}
				foundDevs[idx] = handoverFindSearchFor(config, device, def, limit)
			}(j, dev)
		}
		wg.Wait()
		handovers = append(handovers, HandoverFindHandover{
			Name:    def.Name,
			Markers: slices.Clone(def.Markers),
			Keep:    slices.Clone(def.Keep),
			Devices: foundDevs,
		})
	}
	return HandoverFindReport{
		SchemaVersion: handoverFindSchema,
		Settings:      path,
		Handovers:     handovers,
	}, nil
}

func handoverFindApply(state *HandoverDeviceState, find HandoverFindDevice) {
	command := fmt.Sprintf("lmice handover find %s -d %s", state.Name, state.Device)
	switch find.Status {
	case "found":
		if state.Verdict == "nothing-here" {
			state.Verdict = "found-elsewhere"
			state.Detail = fmt.Sprintf("none of the paths is here, but %s: %s", find.Detail, command)
		} else {
			state.Detail = fmt.Sprintf("%s; outside its paths: %s: %s", state.Detail, find.Detail, command)
		}
	case "clean", "no-markers":
	default:
		if state.Verdict == "nothing-here" {
			state.Verdict = "unsearched"
			state.Detail = fmt.Sprintf("none of the paths is here; outside them it could not be searched (%s: %s): %s", find.Status, find.Detail, command)
		}
	}
	state.Find = find.Status
	state.Found = find.Found
	if state.Found == nil {
		state.Found = []HandoverFound{}
	}
}

func handoverTextFind(report *HandoverFindReport) string {
	if len(report.Handovers) == 0 {
		return fmt.Sprintf("No handover declared in %s.\n", report.Settings)
	}
	var out strings.Builder
	for _, h := range report.Handovers {
		markers := "none"
		if len(h.Markers) > 0 {
			markers = strings.Join(h.Markers, ", ")
		}
		kept := ""
		if len(h.Keep) > 0 {
			kept = "; kept: " + strings.Join(h.Keep, ", ")
		}
		fmt.Fprintf(&out, "handover %s (markers: %s%s)\n", h.Name, markers, kept)
		for _, d := range h.Devices {
			fmt.Fprintf(&out, "  %s: %s - %s\n", d.Device, d.Status, d.Detail)
			for _, hit := range d.Found {
				what := ""
				switch hit.Kind {
				case "archive":
					what = fmt.Sprintf("%d entries, such as %s", hit.Count, hit.Sample)
				case "unread", "content", "crontab":
					what = hit.Sample
				}
				suffix := ""
				if what != "" {
					suffix = fmt.Sprintf("  (%s)", what)
				}
				fmt.Fprintf(&out, "    %-9s %s%s\n", hit.Kind, hit.Path, suffix)
			}
			for _, note := range d.Notes {
				fmt.Fprintf(&out, "    note: %s\n", note)
			}
		}
	}
	return out.String()
}
