// What lmice space reads outside the build output (space-system.sh): the
// Go module cache, superseded versions and agents' scratchpads come as
// entries; Docker's images, build cache and volumes, the systemd journal
// and the disk images come as their own lines, judged here.
package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// DockerVolume is a Docker volume attached to no container: it can be
// data, so space lists it and clean never takes it unless named
// (--docker-volume NAME).
type DockerVolume struct {
	Name string `json:"name"`
	KiB  uint64 `json:"kib"`
}

// DiskImage is a VM disk (kind vm: qcow2, raw, vmdk, vdi) or an installer
// image (kind installer: iso, dmg) of 50 MB or more. Path is
// home-relative, or absolute outside the home folder.
type DiskImage struct {
	Kind       string `json:"kind"`
	Path       string `json:"path"`
	KiB        uint64 `json:"kib"`
	LastAccess uint64 `json:"last_access_unix_seconds"`
	// InUse: a running program holds it or names it (a VM runs on it).
	InUse bool `json:"in_use"`
}

// journalMinCap and journalMaxCap bound the journal's default cap: a
// 400th of the disk it is on (557 MiB on a 234 GB disk).
const (
	journalMinCap = 128 * 1024
	journalMaxCap = 1024 * 1024
)

// journalDefaultCap is the cap for a journal on a disk of diskKiB, in
// whole MiB.
func journalDefaultCap(diskKiB uint64) uint64 {
	return min(max(diskKiB/400, journalMinCap), journalMaxCap) / 1024 * 1024
}

// systemdSizeKiB reads a journald.conf size (512M, 1G, 2048K, a bare
// number of bytes: 1024-based units).
func systemdSizeKiB(text string) (uint64, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, false
	}
	scale := map[byte]float64{'K': 1, 'M': 1024, 'G': 1024 * 1024, 'T': 1024 * 1024 * 1024}
	num, mult := text, 1.0/1024
	if s, ok := scale[text[len(text)-1]]; ok {
		num, mult = text[:len(text)-1], s
	}
	n, err := strconv.ParseFloat(num, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return uint64(n * mult), true
}

// dockerTime reads Docker's time text (2026-12-04 11:57:39 +0100 CET, with
// fractions of a second for the build cache); 0 when it does not read.
func dockerTime(text string) uint64 {
	t, err := time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", strings.TrimSpace(text))
	if err != nil || t.Unix() < 0 {
		return 0
	}
	return uint64(t.Unix())
}

// systemReading gathers the lines of space-system.sh that are not entries.
type systemReading struct {
	images     []SpaceEntry
	imageSeen  map[string]bool
	cacheKiB   uint64
	cacheUsed  uint64
	volumes    []DockerVolume
	journal    []string
	diskImages []DiskImage
}

// read takes one line; false when it is not one of these.
func (s *systemReading) read(line string) bool {
	key, value, ok := strings.Cut(line, "=")
	if !ok {
		return false
	}
	f := strings.Split(value, "|")
	switch key {
	case "docker_image":
		// ID|CONTAINERS|UNIQUESIZE|CREATED|REPOSITORY:TAG; an image with two
		// tags is one image, listed once.
		if len(f) < 5 || f[1] != "0" {
			return true
		}
		id := strings.TrimPrefix(f[0], "sha256:")
		if len(id) < 12 || !onlyBytes(id[:12], isHex) {
			return true
		}
		if s.imageSeen == nil {
			s.imageSeen = map[string]bool{}
		}
		if s.imageSeen[id[:12]] {
			return true
		}
		s.imageSeen[id[:12]] = true
		name := strings.Join(f[4:], "|")
		s.images = append(s.images, SpaceEntry{Path: "docker:image/" + id[:12] + "/" + name, Kind: "docker-image", KiB: dockerKiB(f[2]), LastUsed: dockerTime(f[3]),
			Why: "no container uses it; docker pull or a build brings it back"})
	case "docker_cache":
		// SIZE|LASTUSED|INUSE
		if len(f) == 3 && f[2] != "true" {
			s.cacheKiB += dockerKiB(f[0])
			s.cacheUsed = max(s.cacheUsed, dockerTime(f[1]))
		}
	case "docker_volume":
		// NAME|LINKS|SIZE
		if len(f) == 3 && f[1] == "0" && f[0] != "" {
			s.volumes = append(s.volumes, DockerVolume{Name: f[0], KiB: dockerKiB(f[2])})
		}
	case "journal":
		s.journal = f
	case "image":
		// KIND|KIB|ATIME|INUSE|PATH
		if len(f) < 5 || f[0] != "vm" && f[0] != "installer" {
			return true
		}
		kib, okK := parseUint(f[1])
		at, okA := parseUint(f[2])
		if okK && okA {
			s.diskImages = append(s.diskImages, DiskImage{Kind: f[0], KiB: kib, LastAccess: at, InUse: f[3] == "1", Path: strings.Join(f[4:], "|")})
		}
	default:
		return false
	}
	return true
}

// entries are what clean can take of it: each unused Docker image, the
// build cache no build uses, and the journal above its cap.
func (s *systemReading) entries() []SpaceEntry {
	out := append([]SpaceEntry{}, s.images...)
	if s.cacheKiB > 0 {
		out = append(out, SpaceEntry{Path: "docker:build-cache", Kind: "docker-cache", KiB: s.cacheKiB, LastUsed: s.cacheUsed, Why: "no build uses it (docker builder prune)"})
	}
	if e, ok := journalEntry(s.journal); ok {
		out = append(out, e)
	}
	return out
}

// journalEntry is the journal above its cap: the cap journald.conf sets
// (SystemMaxUse), else journalDefaultCap of its disk. It has no last use:
// what lies above the cap is old at any age.
func journalEntry(f []string) (SpaceEntry, bool) {
	if len(f) != 3 {
		return SpaceEntry{}, false
	}
	used, okU := parseUint(f[0])
	disk, _ := parseUint(f[1])
	limit, set := systemdSizeKiB(f[2])
	how := "journalctl --vacuum-size, as root"
	if set {
		how = "its SystemMaxUse; " + how
	} else {
		limit = journalDefaultCap(disk)
		how = "a 400th of its disk; " + how
	}
	limit = limit / 1024 * 1024
	if !okU || limit == 0 || used <= limit {
		return SpaceEntry{}, false
	}
	return SpaceEntry{Path: fmt.Sprintf("journal:%dM", limit/1024), Kind: "journal", KiB: used - limit,
		Why: fmt.Sprintf("the journal is %s, above its cap of %s (%s)", humanKiB(used), humanKiB(limit), how)}, true
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }

// isSystemPath: an entry that is no folder in the home folder: Docker's
// (docker:...) or the journal's (journal:...).
func isSystemPath(path string) bool {
	return strings.HasPrefix(path, "docker:") || strings.HasPrefix(path, "journal:")
}

// entryShown is an entry's path for a person: ~/REL in the home folder,
// an absolute or a system one as it is.
func entryShown(path string) string {
	if isSystemPath(path) {
		return path
	}
	return shownPath(path)
}

// isSystemCleanPath says whether clean may act on a path space-system.sh
// lists: an unused Docker image (docker:image/ID/NAME, ID 12 hex digits),
// Docker's build cache, the journal above its cap (journal:NM), a session
// scratchpad (/tmp/NAME-UID/PROJECT/UUID), a Go module cache (REL/pkg/mod)
// or a superseded version (REL/versions/VERSION). clean.sh re-checks each
// on the device; a Docker volume is never one (only --docker-volume names
// one).
func isSystemCleanPath(path string) bool {
	if strings.ContainsAny(path, "\n'\\") {
		return false
	}
	if rest, ok := strings.CutPrefix(path, "docker:image/"); ok {
		id, name, found := strings.Cut(rest, "/")
		return len(id) == 12 && onlyBytes(id, isHex) && found && name != ""
	}
	if path == "docker:build-cache" {
		return true
	}
	if size, ok := strings.CutPrefix(path, "journal:"); ok {
		n := strings.TrimSuffix(size, "M")
		return n != size && n != "" && onlyBytes(n, func(c byte) bool { return c >= '0' && c <= '9' })
	}
	parts := strings.Split(path, "/")
	for _, part := range parts {
		if part == "." || part == ".." {
			return false
		}
	}
	if strings.HasPrefix(path, "/") {
		return isScratchpad(path)
	}
	n := len(parts)
	switch {
	case n >= 3 && parts[n-2] == "pkg" && parts[n-1] == "mod":
		return !slices.Contains(parts, "")
	case n >= 2 && parts[n-2] == "versions" && parts[n-1] != "" && parts[n-1][0] >= '0' && parts[n-1][0] <= '9':
		return !slices.Contains(parts, "") && !strings.HasPrefix(path, "-")
	}
	return false
}

// isScratchpad: /tmp/NAME-UID/PROJECT/SESSION, SESSION a UUID.
func isScratchpad(path string) bool {
	p := strings.Split(path, "/")
	if len(p) != 5 || p[0] != "" || p[1] != "tmp" || p[3] == "" || !isUUID(p[4]) {
		return false
	}
	i := strings.LastIndexByte(p[2], '-')
	return i > 0 && i < len(p[2])-1 && onlyBytes(p[2][i+1:], func(c byte) bool { return c >= '0' && c <= '9' })
}

// isUUID: 8-4-4-4-12 small hex digits.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if !isHex(s[i]) {
			return false
		}
	}
	return true
}

// explicitLine is clean.sh's line for what a person named: volume|NAME,
// or retire|PATH (delete|PATH with --delete) for a VM disk image.
func explicitLine(e SpaceEntry, deleteImages bool) (string, error) {
	switch {
	case e.Kind == "docker-volume" && dockerVolumeName(e.Path):
		return "volume|" + e.Path + "\n", nil
	case e.Kind == "vm-image" && vmImagePathOK(e.Path):
		if deleteImages {
			return "delete|" + e.Path + "\n", nil
		}
		return "retire|" + e.Path + "\n", nil
	}
	return "", fmt.Errorf("refusing to clean %q (%s)", e.Path, e.Kind)
}

// dockerVolumeName: a name Docker gives a volume ([a-zA-Z0-9][a-zA-Z0-9_.-]*).
func dockerVolumeName(name string) bool {
	return name != "" && isAlnum(name[0]) && onlyBytes(name, func(c byte) bool { return isAlnum(c) || c == '_' || c == '.' || c == '-' })
}

// vmImagePathOK: a VM disk image's path clean may pass to the device:
// home-relative or absolute, no "." or ".." part, no newline, | or quote,
// ending in .qcow2, .raw, .vmdk or .vdi.
func vmImagePathOK(path string) bool {
	if path == "" || strings.HasPrefix(path, "-") || strings.ContainsAny(path, "\n|'\"\\") {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	switch strings.ToLower(path[strings.LastIndexByte(path, '.')+1:]) {
	case "qcow2", "raw", "vmdk", "vdi":
		return true
	}
	return false
}

// diskImageLines are space's lines for the disk images: each with its
// size, last access and whether a running program holds it; installer
// images are downloads (lmice space data leaves them out), VM disks go
// only when named.
func diskImageLines(images []DiskImage, device string) []string {
	if len(images) == 0 {
		return nil
	}
	var total uint64
	for _, img := range images {
		total += img.KiB
	}
	lines := []string{fmt.Sprintf("  disk images: %d, %s (VM disks: lmice clean%s --vm-image PATH moves one into ~/%s; installer images are downloads, never cleaned):", len(images), humanKiB(total), device, retiredRel)}
	for _, img := range images {
		state := "not in use"
		if img.InUse {
			state = "in use"
		}
		when := "never read"
		if img.LastAccess > 0 {
			when = "read " + time.Unix(int64(img.LastAccess), 0).Format("2006-01-02")
		}
		lines = append(lines, fmt.Sprintf("  %9s  %-9s %s  (%s, %s)", humanKiB(img.KiB), img.Kind, entryShown(img.Path), when, state))
	}
	return lines
}

// dockerVolumeLines lists the Docker volumes attached to no container:
// data, perhaps, so never cleaned unless named.
func dockerVolumeLines(volumes []DockerVolume, device string) []string {
	if len(volumes) == 0 {
		return nil
	}
	var total uint64
	var shown []string
	for _, v := range volumes {
		total += v.KiB
		if v.KiB > 0 && len(shown) < 10 {
			shown = append(shown, fmt.Sprintf("%s %s", v.Name, humanKiB(v.KiB)))
		}
	}
	line := fmt.Sprintf("  Docker volumes attached to no container: %d, %s (they can be data: never cleaned; lmice clean%s --docker-volume NAME removes one)", len(volumes), humanKiB(total), device)
	if len(shown) > 0 {
		line += ": " + strings.Join(shown, ", ")
	}
	return []string{line}
}

// installerImages are the installer images as entries, for lmice space
// data: downloaded again, so no data.
func installerImages(images []DiskImage) []SpaceEntry {
	var out []SpaceEntry
	for _, img := range images {
		if img.Kind == "installer" && !strings.HasPrefix(img.Path, "/") {
			out = append(out, SpaceEntry{Path: img.Path, Kind: "installer image, downloaded again", KiB: img.KiB})
		}
	}
	return out
}

// systemKinds are the kinds space-system.sh lists, each as clean's question
// names it (%d: how many).
var systemKinds = map[string]string{
	"docker-image": "%d unused Docker image(s)",
	"docker-cache": "Docker's unused build cache",
	"journal":      "the journal above its cap",
	"scratchpad":   "%d finished agent session scratchpad(s)",
	"old-version":  "%d superseded version(s)",
	"go-mod":       "the Go module cache",
}

// systemWhat names the planned entries of systemKinds, in that order.
func systemWhat(planned []SpaceEntry) string {
	count := map[string]int{}
	for _, e := range planned {
		count[e.Kind]++
	}
	var parts []string
	for _, kind := range []string{"docker-image", "docker-cache", "journal", "scratchpad", "old-version", "go-mod"} {
		if n := count[kind]; n > 0 {
			text := systemKinds[kind]
			if strings.Contains(text, "%d") {
				text = fmt.Sprintf(text, n)
			}
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, ", ")
}

// systemWhy is why clean plans an entry of space-system.sh's that has no
// last use of its own.
var systemWhy = map[string]string{
	"old-version": "superseded: no link points at it, not the newest other, no process runs it",
	"scratchpad":  "a finished session's: no process holds or names it, unchanged for 30 minutes",
}
