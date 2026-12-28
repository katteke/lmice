// The pending apt updates of a Debian, Ubuntu or Mint machine, read by
// aptpending.sh (the health probes and lmice deps updates run it), and
// judged here once: which source each comes from, whether that source is
// a security pocket, whether unattended-upgrades takes it, and when the
// release was published (its file's Last-Modified in the archive, asked
// here and kept). The release-age rule itself is deps' (releaseHeldUntil).

package main

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed aptpending.sh
var aptPendingProbe string

// aptOrigin is one source of a candidate version: its apt-cache policy
// line, that source's release fields (o=, a=, n=, l=, c=) and its site.
type aptOrigin struct {
	Source string
	Fields map[string]string
	Site   string
}

// aptAlt is an older available version between the installed version and
// the candidate from the same source, used to avoid starving routine
// updates when newer releases reset the 14-day release-age clock.
type aptAlt struct {
	Version string
	Source  string
	URI     string
}

// aptUpdate is one package apt can upgrade.
type aptUpdate struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
	// SourcePackage is the package the candidate is built from, and
	// SourceVersion its version (apt-cache show's Source), the names a
	// distribution's advisories and Launchpad use.
	SourcePackage string `json:"source_package,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	// Launchpad is SERIES|POCKET when the candidate comes from Ubuntu's own
	// archive: its publishing history says when it reached that pocket.
	Launchpad string `json:"launchpad,omitempty"`
	// IndexDate is the Date of the index it was read from (its Release
	// file, YYYY-MM-DD): a package in it was published then or before.
	IndexDate string `json:"index_date,omitempty"`
	// Origin names where the candidate comes from, as people say it:
	// "Ubuntu resolute-security", "Tailscale".
	Origin string `json:"origin"`
	// Security: the candidate is in a security pocket.
	Security bool `json:"security"`
	// Automatic: unattended-upgrades takes it by itself.
	Automatic bool `json:"automatic"`
	// Phased is Ubuntu's phased rollout of it, in percent (0: none), and
	// Deferred says apt holds it here as the rollout has not reached this
	// machine.
	Phased   int    `json:"phased,omitempty"`
	Deferred bool   `json:"deferred,omitempty"`
	URI      string `json:"uri,omitempty"`

	origins []aptOrigin
	alts    []aptAlt
}

// aptPending is what aptpending.sh printed, read.
type aptPending struct {
	Updates []aptUpdate
	// UU: unattended-upgrades is installed and its daily run is on.
	UU bool
	// Read: the script ran (it prints apt_uu whenever apt is there).
	Read bool
	// Phasing: which phased updates apt defers here was read (deps
	// updates asks; health does not).
	Phasing bool
}

// parseAptPending reads aptpending.sh's lines (other lines are skipped).
func parseAptPending(lines []string) aptPending {
	var p aptPending
	releases := map[string]aptOrigin{}
	cands := map[string][]string{}
	alts := map[string][]aptAlt{}
	altURIs := map[string]string{}
	phased := map[string]int{}
	uris := map[string]string{}
	sources := map[string][2]string{}
	indexDates := map[string]string{}
	deferred := map[string]bool{}
	var allowed, patterns []string
	distroID, codename := "", ""
	installed, periodic := false, ""
	for _, line := range lines {
		key, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if !ok {
			continue
		}
		switch key {
		case "apt_up":
			if u, ok := parseAptUpLine(value); ok {
				p.Updates = append(p.Updates, u)
			}
		case "apt_release":
			parts := strings.Split(value, "|")
			if len(parts) == 3 {
				releases[parts[0]] = aptOrigin{Source: parts[0], Fields: aptReleaseFields(parts[1]), Site: parts[2]}
			}
		case "apt_cand":
			if name, src, ok := strings.Cut(value, "|"); ok {
				cands[name] = append(cands[name], src)
			}
		case "apt_alt":
			if parts := strings.SplitN(value, "|", 3); len(parts) == 3 {
				alts[parts[0]] = append(alts[parts[0]], aptAlt{Version: parts[1], Source: parts[2]})
			}
		case "apt_alt_uri":
			// The file's name is NAME_VERSION_ARCH.deb (epochs percent-encoded).
			if file, uri, ok := strings.Cut(value, "|"); ok {
				if parts := strings.SplitN(file, "_", 3); len(parts) >= 2 {
					ver, err := url.PathUnescape(parts[1])
					if err != nil {
						ver = parts[1]
					}
					altURIs[parts[0]+"="+ver] = uri
				}
			}
		case "apt_phased":
			if name, n, ok := strings.Cut(value, "|"); ok {
				phased[name], _ = strconv.Atoi(n)
			}
		case "apt_uri":
			// The file's name is NAME_VERSION_ARCH.deb.
			if file, uri, ok := strings.Cut(value, "|"); ok {
				name, _, _ := strings.Cut(file, "_")
				uris[name] = uri
			}
		case "apt_phasing_read":
			p.Phasing = true
		case "apt_deferred":
			deferred[value] = true
		case "apt_source":
			if parts := strings.Split(value, "|"); len(parts) == 3 {
				sources[parts[0]] = [2]string{parts[1], parts[2]}
			}
		case "apt_reldate":
			if file, date, ok := strings.Cut(value, "|"); ok {
				if day := aptIndexDay(date); day != "" {
					indexDates[file] = day
				}
			}
		case "apt_uu":
			p.Read = true
			state, days, _ := strings.Cut(value, "|")
			installed, periodic = state == "installed", days
		case "apt_uu_allowed":
			allowed = append(allowed, value)
		case "apt_uu_pattern":
			patterns = append(patterns, value)
		case "apt_distro":
			distroID, codename, _ = strings.Cut(value, "|")
		}
	}
	p.UU = installed && periodic != "" && periodic != "0"
	// unattended-upgrades' Allowed-Origins "ORIGIN:ARCHIVE" is its pattern
	// o=ORIGIN,a=ARCHIVE (its get_allowed_origins_legacy).
	for _, a := range allowed {
		o, archive, ok := aptSplitAllowed(a)
		if ok {
			patterns = append(patterns, "o="+strings.ReplaceAll(o, ",", `\,`)+",a="+strings.ReplaceAll(archive, ",", `\,`))
		}
	}
	for i := range p.Updates {
		u := &p.Updates[i]
		for _, src := range cands[u.Name] {
			o, ok := releases[src]
			if !ok {
				o = aptOrigin{Source: src, Fields: map[string]string{}}
			}
			u.origins = append(u.origins, o)
		}
		u.Phased, u.URI = phased[u.Name], uris[u.Name]
		u.SourcePackage, u.SourceVersion = sources[u.Name][0], sources[u.Name][1]
		if len(u.origins) > 0 {
			u.IndexDate = aptIndexDate(u.origins[0].Source, indexDates)
			u.Launchpad = launchpadPocket(u.origins[0])
		}
		// Keep only alternate versions strictly between installed and
		// candidate from one of the candidate's own sources (never a
		// lower-priority pinned-out repo), newest first, deduplicated.
		seenAlt := map[string]bool{}
		for _, alt := range alts[u.Name] {
			if seenAlt[alt.Version] || !slices.Contains(cands[u.Name], alt.Source) {
				continue
			}
			if compareDpkg(alt.Version, u.From) <= 0 || compareDpkg(alt.Version, u.To) >= 0 {
				continue
			}
			seenAlt[alt.Version] = true
			alt.URI = altURIs[u.Name+"="+alt.Version]
			u.alts = append(u.alts, alt)
		}
		// Unread, a phased update counts as deferred: held, never due.
		u.Deferred = deferred[u.Name] || u.Phased > 0 && !p.Phasing
		u.Security = slices.ContainsFunc(u.origins, aptSecurityOrigin)
		u.Automatic = p.UU && slices.ContainsFunc(u.origins, func(o aptOrigin) bool {
			return slices.ContainsFunc(patterns, func(pat string) bool { return uuMatches(pat, o, distroID, codename) })
		})
		u.Origin = aptOriginName(u.origins)
	}
	return p
}

// aptIndexDay reads a Release file's Date (RFC 1123, UTC or +0000,
// including Ubuntu's single-digit space-padded hour/day) as YYYY-MM-DD in
// UTC; empty when it cannot be read.
func aptIndexDay(date string) string {
	fields := strings.Fields(date)
	if len(fields) == 6 {
		if len(fields[1]) == 1 {
			fields[1] = "0" + fields[1]
		}
		if len(fields[4]) == 7 && fields[4][1] == ':' {
			fields[4] = "0" + fields[4]
		}
		date = strings.Join(fields, " ")
	}
	for _, layout := range []string{time.RFC1123, time.RFC1123Z} {
		if t, err := time.Parse(layout, strings.TrimSpace(date)); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	return ""
}

// aptListFiles are the names apt keeps a source's InRelease or Release
// file under in /var/lib/apt/lists: "URI SUITE/COMPONENT ARCH Packages" as
// HOST_PATH_dists_SUITE_InRelease and HOST_PATH_dists_SUITE_Release (and
// flat repos without dists/).
func aptListFiles(source string) []string {
	f := strings.Fields(source)
	if len(f) < 2 {
		return nil
	}
	uri := f[0]
	if _, rest, ok := strings.Cut(uri, "://"); ok {
		uri = rest
	}
	base := strings.ReplaceAll(strings.TrimRight(uri, "/"), "/", "_")
	suite, _, _ := strings.Cut(f[1], "/")
	if suite == "" || suite == "." {
		return []string{base + "_InRelease", base + "_Release"}
	}
	return []string{
		base + "_dists_" + suite + "_InRelease",
		base + "_dists_" + suite + "_Release",
	}
}

// aptIndexDate returns the Release/InRelease date for source, checking
// InRelease first and falling back to Release (Linux Mint and detached-sig
// repositories ship Release + Release.gpg instead of InRelease).
func aptIndexDate(source string, indexDates map[string]string) string {
	for _, name := range aptListFiles(source) {
		if day := indexDates[name]; day != "" {
			return day
		}
	}
	return ""
}

// launchpadPocket is SERIES|POCKET for a source of Ubuntu's own archive
// (Origin and Label Ubuntu), as Launchpad names them; empty otherwise.
func launchpadPocket(o aptOrigin) string {
	if o.Fields["o"] != "Ubuntu" || o.Fields["l"] != "Ubuntu" || o.Fields["n"] == "" {
		return ""
	}
	series, archive := o.Fields["n"], o.Fields["a"]
	pocket := "Release"
	if rest, ok := strings.CutPrefix(archive, series+"-"); ok {
		pocket = strings.ToUpper(rest[:1]) + rest[1:]
	}
	switch pocket {
	case "Release", "Updates", "Security", "Proposed", "Backports":
		return series + "|" + pocket
	}
	return ""
}

// parseAptUpLine reads one line of apt list --upgradable:
// NAME/SUITE[,SUITE] VERSION ARCH [upgradable from: VERSION].
func parseAptUpLine(line string) (aptUpdate, bool) {
	f := strings.Fields(line)
	if len(f) < 6 || !strings.Contains(line, " [upgradable from: ") {
		return aptUpdate{}, false
	}
	name, _, ok := strings.Cut(f[0], "/")
	if !ok || name == "" {
		return aptUpdate{}, false
	}
	return aptUpdate{Name: name, To: f[1], From: strings.TrimSuffix(f[len(f)-1], "]")}, true
}

// aptReleaseFields reads a release line's o=...,a=...,l=Docker CE,... .
func aptReleaseFields(s string) map[string]string {
	fields := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(part, "="); ok {
			fields[k] = v
		}
	}
	return fields
}

// aptSplitAllowed splits an Allowed-Origins entry at its first unescaped
// colon (else at a space), "\:" read as a colon.
func aptSplitAllowed(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == ':' && (i == 0 || s[i-1] != '\\') {
			return strings.ReplaceAll(s[:i], `\:`, ":"), s[i+1:], true
		}
	}
	if o, a, ok := strings.Cut(strings.TrimSpace(s), " "); ok {
		return o, strings.TrimSpace(a), true
	}
	return "", "", false
}

// aptSecurityOrigin: a distribution's security pocket (Ubuntu's and
// Debian's -security suites, Ubuntu Pro's ESM security ones, Debian's
// Debian-Security label).
func aptSecurityOrigin(o aptOrigin) bool {
	return strings.HasSuffix(o.Fields["a"], "-security") || strings.HasSuffix(o.Fields["n"], "-security") || o.Fields["l"] == "Debian-Security"
}

// aptSecurityClientKind returns the client category ("browser", "mail client",
// or "messaging client") when u is a security-sensitive internet-facing client
// application whose vendor-signed or distribution-signed apt repository ships
// frequent security releases outside a -security pocket. Holding these for 14
// days resets the clock every few days and leaves users on vulnerable versions.
func aptSecurityClientKind(u aptUpdate) string {
	for _, raw := range []string{u.Name, u.SourcePackage} {
		pkg := strings.ToLower(strings.TrimSpace(raw))
		if pkg == "" {
			continue
		}
		if kind := aptSecurityClientPkg(pkg); kind != "" {
			return kind
		}
	}
	return ""
}

func aptSecurityClientPkg(pkg string) string {
	switch pkg {
	case "firefox", "firefox-esr", "firefox-beta", "firefox-devedition", "firefox-nightly",
		"brave-browser", "brave-browser-beta", "brave-browser-nightly", "brave-origin", "brave-keyring",
		"librewolf",
		"chromium", "chromium-browser", "chromium-common", "chromium-sandbox", "chromium-l10n", "ungoogled-chromium",
		"google-chrome-stable", "google-chrome-beta", "google-chrome-unstable",
		"microsoft-edge-stable", "microsoft-edge-beta", "microsoft-edge-dev",
		"vivaldi-stable", "vivaldi-snapshot", "opera-stable",
		"torbrowser-launcher", "mullvad-browser", "zen-browser", "epiphany-browser", "falkon":
		return "browser"
	case "thunderbird", "evolution", "geary", "claws-mail", "mutt", "neomutt":
		return "mail client"
	case "signal-desktop", "signal-desktop-beta",
		"element-desktop", "telegram-desktop", "discord", "slack-desktop",
		"teams-for-linux", "vesktop", "ferdium", "cinny-desktop",
		"fractal", "dino-im", "gajim", "pidgin":
		return "messaging client"
	}
	switch {
	case strings.HasPrefix(pkg, "firefox-locale-"),
		strings.HasPrefix(pkg, "firefox-l10n-"),
		strings.HasPrefix(pkg, "firefox-esr-l10n-"):
		return "browser"
	case strings.HasPrefix(pkg, "thunderbird-locale-"),
		strings.HasPrefix(pkg, "thunderbird-l10n-"):
		return "mail client"
	}
	return ""
}

// aptOriginName is the first source's origin as people say it: a
// distribution's with its suite ("Ubuntu resolute-security"), a vendor's
// alone ("Tailscale"), else the source's line.
func aptOriginName(origins []aptOrigin) string {
	if len(origins) == 0 {
		return "unknown"
	}
	o := origins[0]
	name := cmp.Or(o.Fields["o"], o.Site, o.Source)
	if suite := cmp.Or(o.Fields["a"], o.Fields["n"]); suite != "" && (name == "Ubuntu" || name == "Debian") {
		name += " " + suite
	}
	return name
}

// uuMatches is unattended-upgrades' match_whitelist_string: every
// KEY=VALUE of the pattern (split at unescaped commas) matches the origin,
// VALUE a shell-style wildcard after ${distro_id} and ${distro_codename}
// are put in. An unknown key matches nothing (u-u stops on it).
func uuMatches(pattern string, o aptOrigin, distroID, codename string) bool {
	substitute := strings.NewReplacer("${distro_id}", distroID, "${distro_codename}", codename)
	var tokens []string
	start := 0
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == ',' && (i == 0 || pattern[i-1] != '\\') {
			tokens = append(tokens, pattern[start:i])
			start = i + 1
		}
	}
	tokens = append(tokens, pattern[start:])
	for _, token := range tokens {
		token = strings.ReplaceAll(token, `\,`, ",")
		what, value, ok := strings.Cut(token, "=")
		if !ok {
			return false
		}
		value = substitute.Replace(strings.TrimSpace(value))
		if len(value) > 1 && value[0] == '\'' && value[len(value)-1] == '\'' {
			value = value[1 : len(value)-1]
		}
		var have string
		switch strings.TrimSpace(what) {
		case "o", "origin":
			have = o.Fields["o"]
		case "l", "label":
			have = o.Fields["l"]
		case "a", "suite", "archive":
			have = o.Fields["a"]
		case "c", "component":
			have = o.Fields["c"]
		case "n", "codename":
			have = o.Fields["n"]
		case "site":
			have = o.Site
		default:
			return false
		}
		if !fnmatch(value, have) {
			return false
		}
	}
	return true
}

// fnmatch is Python's fnmatch.fnmatch (case-sensitive): * and ? match any
// character, slashes too; [...] a set.
func fnmatch(pattern, s string) bool {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		case '[':
			if j := strings.IndexByte(pattern[i+1:], ']'); j > 0 {
				set := pattern[i+1 : i+1+j]
				if set[0] == '!' {
					set = "^" + set[1:]
				}
				b.WriteString("[" + strings.ReplaceAll(set, `\`, `\\`) + "]")
				i += j + 1
				continue
			}
			b.WriteString(`\[`)
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(s)
}

// aptLastModified asks an archive when a package file was put there (its
// Last-Modified), with a HEAD request; tests replace it.
var aptLastModified = func(uri string) (time.Time, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest(http.MethodHead, uri, nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("User-Agent", "lmice")
	resp, err := client.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("%s answered %s", uri, resp.Status)
	}
	return http.ParseTime(resp.Header.Get("Last-Modified"))
}

// launchpadGet fetches one Launchpad API answer; tests replace it.
var launchpadGet = func(uri string) ([]byte, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest(http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "lmice")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", uri, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

// launchpadPublished is when a source package version reached a pocket of
// an Ubuntu series: date_published of its record in Launchpad's publishing
// history (the primary archive's getPublishedSources). A version still in
// -proposed has none in -updates.
func launchpadPublished(series, pocket, source, version string) (time.Time, error) {
	q := url.Values{}
	q.Set("ws.op", "getPublishedSources")
	q.Set("source_name", source)
	q.Set("exact_match", "true")
	q.Set("version", version)
	q.Set("pocket", pocket)
	raw, err := launchpadGet("https://api.launchpad.net/1.0/ubuntu/+archive/primary?" + q.Encode())
	if err != nil {
		return time.Time{}, err
	}
	var answer struct {
		Entries []struct {
			Series    string `json:"distro_series_link"`
			Pocket    string `json:"pocket"`
			Version   string `json:"source_package_version"`
			Published string `json:"date_published"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return time.Time{}, fmt.Errorf("Launchpad's answer for %s %s: %v", source, version, err)
	}
	var first time.Time
	for _, e := range answer.Entries {
		if !strings.HasSuffix(e.Series, "/"+series) || e.Pocket != pocket || e.Version != version {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, e.Published); err == nil && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	if first.IsZero() {
		return time.Time{}, fmt.Errorf("Launchpad has no %s %s published in %s %s", source, version, series, pocket)
	}
	return first, nil
}

// aptPublishedFile keeps the days asked: a package file's address and a
// source version's pocket each name one release, so its day never changes.
func aptPublishedFile() string {
	if dir := os.Getenv("XDG_CACHE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "linuxmice", "apt-published.json")
	}
	return filepath.Join(fleetHome(), ".cache", "linuxmice", "apt-published.json")
}

// aptPublishedEntry is one kept answer: the day, and when it was last
// asked for (an entry nobody asked for in 90 days is dropped).
type aptPublishedEntry struct {
	Day   string `json:"day"`
	Asked string `json:"asked"`
}

var aptPublishedLock sync.Mutex

// launchpadKey is the kept answer's name for a source version's pocket.
func launchpadKey(u aptUpdate) string {
	if u.Launchpad == "" || u.SourcePackage == "" || u.SourceVersion == "" {
		return ""
	}
	return "launchpad:" + u.Launchpad + "|" + u.SourcePackage + "=" + u.SourceVersion
}

// aptDay asks one key: a launchpad: key Launchpad, an address its archive.
func aptDay(key string) (time.Time, error) {
	if rest, ok := strings.CutPrefix(key, "launchpad:"); ok {
		parts := strings.SplitN(rest, "|", 3)
		if len(parts) != 3 {
			return time.Time{}, fmt.Errorf("not a Launchpad key: %s", key)
		}
		source, version, _ := strings.Cut(parts[2], "=")
		return launchpadPublished(parts[0], parts[1], source, version)
	}
	return aptLastModified(key)
}

// aptPublished is the day (YYYY-MM-DD, UTC) of each key (aptDay): kept
// ones from the file, the rest asked at once (eight at a time); a key that
// gives no day is left out, and asked again next time.
func aptPublished(keys []string, now time.Time) map[string]string {
	aptPublishedLock.Lock()
	defer aptPublishedLock.Unlock()
	kept := map[string]aptPublishedEntry{}
	path := aptPublishedFile()
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &kept)
	}
	today := now.UTC().Format("2006-01-02")
	days := map[string]string{}
	var ask []string
	for _, key := range keys {
		if key == "" || days[key] != "" || slices.Contains(ask, key) {
			continue
		}
		if e, ok := kept[key]; ok {
			days[key] = e.Day
			e.Asked = today
			kept[key] = e
			continue
		}
		ask = append(ask, key)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, key := range ask {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			t, err := aptDay(key)
			if err != nil || t.IsZero() {
				return
			}
			mu.Lock()
			days[key] = t.UTC().Format("2006-01-02")
			kept[key] = aptPublishedEntry{Day: days[key], Asked: today}
			mu.Unlock()
		}()
	}
	wg.Wait()
	for key, e := range kept {
		if t, err := time.Parse("2006-01-02", e.Asked); err != nil || now.Sub(t) > 90*24*time.Hour {
			delete(kept, key)
		}
	}
	if raw, err := json.MarshalIndent(kept, "", "  "); err == nil && os.MkdirAll(filepath.Dir(path), 0o755) == nil {
		_ = os.WriteFile(path, append(raw, '\n'), 0o644)
	}
	return days
}

// aptPublishedDay is the day an update became installable from where apt
// takes it: from Ubuntu's archive the day Launchpad says it reached that
// pocket (its file reached the archive earlier, in -proposed); from any
// other source its package file's Last-Modified when known (so a repo
// rebuild for another package never resets an older package's age, and a
// Release file lacking Date: never holds updates forever), falling back to
// its index's Release date when the archive gave no Last-Modified.
func aptPublishedDay(u aptUpdate, days map[string]string) string {
	if key := launchpadKey(u); key != "" {
		return days[key]
	}
	if u.Launchpad != "" {
		return ""
	}
	return cmp.Or(days[u.URI], u.IndexDate)
}

// aptVerdict is one pending update judged by the fleet's rule: a security
// release (or browser/mail/messaging client update) at once, a routine one
// once it is depsMinAge days old.
type aptVerdict struct {
	aptUpdate
	// Published: the day its file was put in the archive, when known.
	Published string `json:"published,omitempty"`
	// HeldUntil: the day it may be taken, or "unknown"; empty when now.
	HeldUntil string `json:"held_until,omitempty"`
	// Fixes is the advisory a routine-looking release fixes (deps').
	Fixes string `json:"fixes,omitempty"`
	// Action: now or held.
	Action string `json:"action"`
	Why    string `json:"why"`
	// pinned is true when an earlier safe version was chosen over a newer
	// held candidate so manual apt-get commands pin NAME=VERSION.
	pinned bool
}

// judgeAptUpdate applies the rule to one update. published is its day
// (empty: unknown), fixes the advisory it fixes (empty: none known).
func judgeAptUpdate(u aptUpdate, published, fixes string, now time.Time) aptVerdict {
	v := aptVerdict{aptUpdate: u, Published: published, Fixes: fixes, Action: "now"}
	switch {
	case u.Security:
		v.Why = fmt.Sprintf("security release (%s): taken at once", u.Origin)
		return v
	case fixes != "":
		v.Why = fmt.Sprintf("fixes %s: taken at once", fixes)
		return v
	case aptSecurityClientKind(u) != "":
		v.Why = fmt.Sprintf("%s security update (%s): taken at once (not held to %d days)", aptSecurityClientKind(u), u.Origin, depsMinAge)
		return v
	case u.Deferred:
		// Ubuntu phases a routine update out to a share of machines at a
		// time and stops it on regressions; apt holds it on a machine the
		// share has not reached, and so does this.
		v.Action, v.HeldUntil = "held", "phased"
		v.Why = fmt.Sprintf("routine release (%s), phased to %d%% of machines and not yet to this one: apt holds it until Ubuntu's rollout reaches it", u.Origin, u.Phased)
		return v
	}
	v.HeldUntil = releaseHeldUntil(published, false, now)
	switch v.HeldUntil {
	case "":
		v.Why = fmt.Sprintf("routine release (%s), published %s: older than %d days", u.Origin, published, depsMinAge)
	case "unknown":
		v.Action = "held"
		v.Why = fmt.Sprintf("routine release (%s): when it reached that source is unknown (%s), so it waits", u.Origin, aptUnknownWhy(u))
	default:
		v.Action = "held"
		v.Why = fmt.Sprintf("routine release (%s), published %s: held until %s (%d days)", u.Origin, published, v.HeldUntil, depsMinAge)
	}
	return v
}

// aptUnknownWhy says which answer was missing.
func aptUnknownWhy(u aptUpdate) string {
	switch {
	case u.Launchpad != "":
		return "Launchpad gave no publishing date for " + cmp.Or(u.SourcePackage, u.Name) + " " + cmp.Or(u.SourceVersion, u.To) + " in " + strings.ReplaceAll(u.Launchpad, "|", " ")
	case u.IndexDate == "" && u.URI != "":
		return "its archive gave no Last-Modified and its index's Release file has no date here"
	case u.IndexDate == "":
		return "its index's Release file has no date here"
	}
	return "no day for it"
}

// judgeAptPending judges every pending update, its days asked once.
// fixes maps a package's name or its source package to an advisory the
// candidate fixes (fixedVersions' answer). When a routine candidate is
// held by the 14-day rule, an earlier available version from the same
// source that already passed 14 days is taken instead so frequent
// releases never starve updates.
func judgeAptPending(p aptPending, fixes func(aptUpdate) string, now time.Time) []aptVerdict {
	var keys []string
	for _, u := range p.Updates {
		if !u.Security && !u.Deferred && aptSecurityClientKind(u) == "" {
			if key := launchpadKey(u); key != "" {
				keys = append(keys, key)
			} else if u.Launchpad == "" && u.URI != "" {
				keys = append(keys, u.URI)
			}
		}
	}
	days := aptPublished(keys, now)
	out := make([]aptVerdict, 0, len(p.Updates))
	var heldIdx []int
	var altKeys []string
	for _, u := range p.Updates {
		fix := ""
		if fixes != nil {
			fix = fixes(u)
		}
		v := judgeAptUpdate(u, aptPublishedDay(u, days), fix, now)
		if v.Action == "held" && !u.Deferred && len(u.alts) > 0 {
			heldIdx = append(heldIdx, len(out))
			for _, alt := range u.alts {
				if alt.URI != "" {
					altKeys = append(altKeys, alt.URI)
				}
			}
		}
		out = append(out, v)
	}
	if len(altKeys) > 0 {
		altDays := aptPublished(altKeys, now)
		for _, i := range heldIdx {
			v := &out[i]
			for _, alt := range v.alts {
				day := altDays[alt.URI]
				if day == "" || releaseHeldUntil(day, false, now) != "" {
					continue
				}
				origTo, origHeld := v.To, v.HeldUntil
				v.Action = "now"
				v.To = alt.Version
				v.URI = alt.URI
				v.Published = day
				v.HeldUntil = ""
				v.pinned = true
				if origHeld == "unknown" {
					v.Why = fmt.Sprintf("routine release (%s): newest %s date unknown, taking earlier safe release %s (published %s, older than %d days)", v.Origin, origTo, alt.Version, day, depsMinAge)
				} else {
					v.Why = fmt.Sprintf("routine release (%s): newest %s held until %s, taking earlier safe release %s (published %s, older than %d days)", v.Origin, origTo, origHeld, alt.Version, day, depsMinAge)
				}
				break
			}
		}
	}
	slices.SortStableFunc(out, func(a, b aptVerdict) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// judgeUpdatesWaiting judges the updates health found waiting outside
// unattended-upgrades, their days asked once (aptPublished).
func judgeUpdatesWaiting(r *HealthReport, now time.Time) {
	if len(r.UpdatesWaiting) == 0 {
		return
	}
	p := aptPending{Read: true}
	for _, v := range r.UpdatesWaiting {
		p.Updates = append(p.Updates, v.aptUpdate)
	}
	r.UpdatesWaiting = judgeAptPending(p, nil, now)
}

// updatesWaitingFinding: updates unattended-upgrades never takes that the
// fleet's rule says are due (a security release, a browser/mail/messaging
// client update, or a routine one past depsMinAge days); they wait until
// someone installs them.
func updatesWaitingFinding(r HealthReport) (Finding, bool) {
	var due, specs []string
	for _, v := range r.UpdatesWaiting {
		if v.Action != "now" {
			continue
		}
		if v.pinned {
			specs = append(specs, v.Name+"="+v.To)
		} else {
			specs = append(specs, v.Name)
		}
		when := "security release"
		if !v.Security {
			if kind := aptSecurityClientKind(v.aptUpdate); kind != "" {
				when = kind + " security update"
			} else if v.Published != "" {
				when = "published " + v.Published
			} else {
				when = "due now"
			}
		}
		due = append(due, fmt.Sprintf("%s %s (%s, %s)", v.Name, v.To, v.Origin, when))
	}
	if len(due) == 0 {
		return Finding{}, false
	}
	fix := fmt.Sprintf("lmice deps updates -d %s lists each with its day; on %s: sudo apt-get install --only-upgrade %s", r.Device, r.Device, strings.Join(specs, " "))
	if r.Server {
		fix = fmt.Sprintf("lmice servers update -d %s -n shows what it installs (what is due, the rest held to its day); -y installs it", r.Device)
	}
	return Finding{Severity: "warn", Code: "updates-waiting", Fix: fix,
		Detail: fmt.Sprintf("%d update(s) that unattended-upgrades does not take are due by the fleet's rule (a security release at once, a routine one after %d days): %s; they never come by themselves", len(due), depsMinAge, someNames(due, 5))}, true
}
