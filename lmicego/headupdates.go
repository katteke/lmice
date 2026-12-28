package main

// A fleet's head never updates itself (for safety, Attention says a new
// version exists, and its owner approves it with one line): the release key is
// kept on another machine, so a head that took every signed release daily
// would carry a compromise of that machine to the head within a day. Its
// setup turns no daily update on (server-head.sh's head-lmice), and its
// health, read on the head itself, compares its own releases with the
// release registry's newest, so the upkeep finding tools-behind (and
// Attention's item from it) names a newer signed release with the one line
// that installs it. The registry is asked at most once a day; its last
// answer is kept.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// headRecord names the fleet's head account on this machine (server-head.sh's
// head-account writes it, root:root 0644).
var headRecord = "/etc/linuxmice/head"

// headCheckEvery is how often the head asks the registry for its newest
// releases (the daily update it replaces asked as often).
const headCheckEvery = 24 * time.Hour

// isFleetHead: lmice runs here as the fleet's head account.
func isFleetHead() bool {
	raw, err := os.ReadFile(headRecord)
	if err != nil {
		return false
	}
	name, _, _ := strings.Cut(string(raw), "\n")
	u, err := user.Current()
	return err == nil && strings.TrimSpace(name) != "" && strings.TrimSpace(name) == u.Username
}

// headNewest is the registry's newest release of each name (a variable:
// tests answer without a registry).
var headNewest = func(names []string) (map[string]string, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", err
	}
	reg, err := releaseRegistry(home)
	if err != nil {
		return nil, "", err
	}
	where := "the release registry"
	if reg.github != "" {
		where = "GitHub " + reg.github
	}
	out := map[string]string{}
	for _, n := range names {
		v, err := reg.newest(n)
		if err != nil {
			continue // a tool with no release there is not behind
		}
		out[n] = v
	}
	return out, where, nil
}

// headReleases is the kept answer (STATE/linuxmice/head-releases.json).
type headReleases struct {
	Checked string            `json:"checked"`
	Where   string            `json:"where"`
	Newest  map[string]string `json:"newest"`
}

func headReleasesPath() string {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "head-releases.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "head-releases.json")
}

// headRegistryNewest is the registry's newest of each of OWN's names, from
// the kept answer when it is younger than a day, else asked again (a failed
// ask keeps the last answer).
func headRegistryNewest(own []Release, now time.Time) headReleases {
	var kept headReleases
	path := headReleasesPath()
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &kept)
	}
	var names []string
	for _, r := range own {
		names = append(names, r.Name)
	}
	sort.Strings(names)
	fresh := false
	if t, err := time.Parse(time.RFC3339, kept.Checked); err == nil && now.Sub(t) < headCheckEvery && now.Sub(t) >= 0 {
		fresh = true
		for _, n := range names {
			if _, ok := kept.Newest[n]; !ok {
				fresh = false
			}
		}
	}
	if fresh {
		return kept
	}
	newest, where, err := headNewest(names)
	if err != nil {
		return kept
	}
	got := headReleases{Checked: now.UTC().Format(time.RFC3339), Where: where, Newest: newest}
	if err := keepHeadReleases(path, got); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the registry's newest releases were not kept (asked again next time):", err)
	}
	return got
}

// keepHeadReleases writes the answer beside the kept one and puts it in
// place only once it is whole: a failed write leaves the last answer.
func keepHeadReleases(path string, got headReleases) error {
	raw, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path+".new", append(raw, '\n'), 0o600); err != nil {
		os.Remove(path + ".new")
		return err
	}
	return os.Rename(path+".new", path)
}

// compareHead judges the head's own releases against the registry's newest.
func compareHead(r *HealthReport, own []Release, now time.Time) {
	r.FleetHead = true
	known := headRegistryNewest(own, now)
	for _, rel := range own {
		ref := known.Newest[rel.Name]
		if releaseVersion.MatchString(ref) && releaseVersion.MatchString(rel.Version) && rel.Version[:10] < ref[:10] {
			r.ReleasesBehind = append(r.ReleasesBehind, ReleaseBehind{Name: rel.Name, Version: rel.Version, Newest: ref})
		}
	}
	if known.Where != "" {
		r.ComparedWith = known.Where
	}
}

// headBehindFinding is tools-behind on a fleet's head: a newer signed
// release exists, and the one line that installs it after the owner's yes.
func headBehindFinding(r HealthReport) Finding {
	var names, lines []string
	for _, b := range r.ReleasesBehind {
		names = append(names, fmt.Sprintf("%s %s (newest %s)", b.Name, b.Version, b.Newest))
		lines = append(lines, "lmice tools install "+b.Name+" -y")
	}
	return Finding{Severity: "warn", Code: "tools-behind",
		Detail: fmt.Sprintf("a newer signed release is in %s: %s; this fleet's head never updates itself, so it waits for your yes", cmp.Or(r.ComparedWith, "the release registry"), strings.Join(names, ", ")),
		Fix:    fmt.Sprintf("after your yes, on %s as its head account: %s", r.Device, strings.Join(lines, "; "))}
}
