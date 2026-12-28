package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests never ask an archive: a test that wants days sets its own.
func init() {
	testIsolations = append(testIsolations, func(string) {
		aptLastModified = func(string) (time.Time, error) { return time.Time{}, errors.New("no archive in tests") }
		launchpadGet = func(string) ([]byte, error) { return nil, errors.New("no Launchpad in tests") }
	})
}

// recordedArchive answers HEAD as the archives did on 2026-12-12
// (testdata/aptpending/ubuntu-server-dates.txt) and Launchpad's publishing
// history as it did that day (testdata/aptpending/launchpad-SOURCE.json,
// by the source package asked for), counting the asks.
func recordedArchive(t *testing.T) *atomic.Int32 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "aptpending", "ubuntu-server-dates.txt"))
	if err != nil {
		t.Fatal(err)
	}
	days := map[string]time.Time{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		uri, day, _ := strings.Cut(line, "|")
		tm, err := http.ParseTime(day)
		if err != nil {
			t.Fatal(err)
		}
		days[uri] = tm
	}
	var asked atomic.Int32
	old := aptLastModified
	aptLastModified = func(uri string) (time.Time, error) {
		asked.Add(1)
		if tm, ok := days[uri]; ok {
			return tm, nil
		}
		return time.Time{}, errors.New("404 Not Found")
	}
	oldLP := launchpadGet
	launchpadGet = func(uri string) ([]byte, error) {
		asked.Add(1)
		u, err := url.Parse(uri)
		if err != nil || u.Host != "api.launchpad.net" || u.Query().Get("ws.op") != "getPublishedSources" || u.Query().Get("exact_match") != "true" {
			return nil, fmt.Errorf("not Launchpad's publishing history: %s", uri)
		}
		raw, err := os.ReadFile(filepath.Join("testdata", "aptpending", "launchpad-"+u.Query().Get("source_name")+".json"))
		if err != nil {
			return nil, errors.New("404 Not Found")
		}
		return raw, nil
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Cleanup(func() { aptLastModified, launchpadGet = old, oldLP })
	return &asked
}

func recordedServer(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "aptpending", "ubuntu-server.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

var recordedDay = time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)

// An Ubuntu 26.04 server's pending updates as aptpending.sh read them on
// 2026-12-12: the security pocket's at once; Ubuntu's routine ones held
// to 14 days after Launchpad says they reached -updates (apt's file was in
// the archive from 2026-11-18, in -proposed, but reached -updates on
// 2026-12-09); the vendor's (Tailscale, outside unattended-upgrades) held
// to 14 days after its index's date; the ones apt defers by phasing held;
// unattended-upgrades takes only the security pocket's.
func TestRecordedServerUpdatesAreJudgedByTheReleaseAge(t *testing.T) {
	asked := recordedArchive(t)
	p := parseAptPending(strings.Split(recordedServer(t), "\n"))
	if !p.Read || !p.UU || len(p.Updates) != 25 {
		t.Fatalf("read %v, uu %v, %d updates", p.Read, p.UU, len(p.Updates))
	}
	got := map[string]aptVerdict{}
	now := 0
	for _, v := range judgeAptPending(p, nil, recordedDay) {
		got[v.Name] = v
		if v.Action == "now" {
			now++
		}
	}
	// apt-get -s upgrade installed 14 there: these 13 and tailscale.
	if now != 4 {
		t.Errorf("%d now, want 4", now)
	}
	for _, c := range []struct{ name, action, held, origin, why string }{
		{"gcc-16-base", "now", "", "Ubuntu resolute-security", "security release"},
		{"libstdc++6", "now", "", "Ubuntu resolute-security", "security release"},
		{"tailscale", "held", "2026-12-25", "Tailscale", "published 2026-12-11: held until 2026-12-25"},
		{"apt", "held", "2026-12-23", "Ubuntu resolute-updates", "published 2026-12-09: held until 2026-12-23"},
		{"apt-utils", "held", "2026-12-23", "Ubuntu resolute-updates", "published 2026-12-09"},
		{"apt-transport-https", "held", "2026-12-23", "Ubuntu resolute-updates", "published 2026-12-09"},
		{"libapt-pkg7.0", "held", "2026-12-23", "Ubuntu resolute-updates", "published 2026-12-09"},
		{"qemu-guest-agent", "held", "2026-12-17", "Ubuntu resolute-updates", "published 2026-12-03"},
		{"ubuntu-virt", "held", "2026-12-17", "Ubuntu resolute-updates", "published 2026-12-03"},
		{"tmux", "held", "2026-12-24", "Ubuntu resolute-updates", "published 2026-12-10"},
		{"libldap2", "held", "2026-12-24", "Ubuntu resolute-updates", "published 2026-12-10"},
		{"gnupg", "held", "phased", "Ubuntu resolute-updates", "phased to 40% of machines and not yet to this one"},
	} {
		v := got[c.name]
		if v.Action != c.action || v.HeldUntil != c.held || v.Origin != c.origin || !strings.Contains(v.Why, c.why) {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	for name, v := range got {
		if v.Automatic != v.Security {
			t.Errorf("%s: unattended-upgrades takes it %v, security %v", name, v.Automatic, v.Security)
		}
	}
	if got["libldap2"].SourcePackage != "openldap" || got["ubuntu-virt"].SourceVersion != "1:10.2.1+ds-1ubuntu3.4" || got["apt"].Launchpad != "resolute|Updates" || got["tailscale"].Launchpad != "" || got["tailscale"].IndexDate != "2026-12-11" || got["libstdc++6"].URI == "" || !strings.Contains(got["libstdc++6"].URI, "libstdc%2b%2b6_") {
		t.Errorf("source or address: %+v", got["libstdc++6"])
	}
	// Security and deferred updates need no day; the rest are asked once
	// per source version (apt, openldap, qemu, tmux) or file (tailscale),
	// and kept.
	first := asked.Load()
	if first != 5 {
		t.Errorf("asked %d days, want 5", first)
	}
	// A week on, qemu's is due.
	for _, v := range judgeAptPending(p, nil, recordedDay.AddDate(0, 0, 5)) {
		if (v.Action == "now") != (v.Security || v.SourcePackage == "qemu") {
			t.Errorf("on 2026-12-17: %s %s", v.Name, v.Action)
		}
	}
	judgeAptPending(p, nil, recordedDay)
	if asked.Load() != first {
		t.Errorf("asked again: %d", asked.Load()-first)
	}
}

// A release that is the fixed version of a known vulnerability is taken at
// once even from a vendor's repository; an unknown day holds it.
func TestAFixOrAnUnknownDayChangesTheVerdict(t *testing.T) {
	recordedArchive(t)
	p := parseAptPending(strings.Split(recordedServer(t), "\n"))
	report := DepsReport{Devices: []DepsDevice{{Device: "box", Findings: []DepsFinding{
		{Rule: "vulnerability", Package: "tailscale", Fixed: "1.106.5", Advisory: "CVE-2026-0001"},
		// Fixed after the candidate: not this one's fix.
		{Rule: "vulnerability", Package: "gnupg2", Fixed: "2.4.9", Advisory: "CVE-2026-0002"},
	}}}}
	got := map[string]aptVerdict{}
	for _, v := range judgeAptPending(p, aptFixes(report, "box"), recordedDay) {
		got[v.Name] = v
	}
	if v := got["tailscale"]; v.Action != "now" || v.Fixes != "CVE-2026-0001" || !strings.Contains(v.Why, "fixes CVE-2026-0001") {
		t.Errorf("tailscale: %+v", v)
	}
	if v := got["gnupg"]; v.Action != "held" || v.Fixes != "" {
		t.Errorf("gnupg: %+v", v)
	}
	// Without either its file's Last-Modified or its index's date, it waits.
	caddy := aptUpdate{Name: "caddy", To: "2.11.10", Origin: "cloudsmith/caddy/stable", URI: "https://example.invalid/caddy.deb"}
	if day := aptPublishedDay(caddy, map[string]string{}); day != "" {
		t.Errorf("without file date or index date: %q", day)
	}
	v := judgeAptUpdate(caddy, "", "", recordedDay)
	if v.Action != "held" || v.HeldUntil != "unknown" || !strings.Contains(v.Why, "its archive gave no Last-Modified and its index's Release file has no date here") {
		t.Errorf("unknown day: %+v", v)
	}
	// A repo whose Release file lacks Date: still uses its package file's
	// Last-Modified instead of holding updates indefinitely.
	if day := aptPublishedDay(caddy, map[string]string{caddy.URI: "2026-11-01"}); day != "2026-11-01" {
		t.Errorf("missing Release Date with file Last-Modified: %q", day)
	}
	// When a multi-package repo rebuilds its Release file for another
	// package, the older .deb's own Last-Modified is kept rather than reset.
	caddy.IndexDate = "2026-12-11"
	if day := aptPublishedDay(caddy, map[string]string{caddy.URI: "2026-11-20"}); day != "2026-11-20" {
		t.Errorf("file Last-Modified preferred over newer repo IndexDate: %q", day)
	}
	// Without a file Last-Modified, it falls back to the index's Release date.
	if day := aptPublishedDay(caddy, map[string]string{}); day != "2026-12-11" {
		t.Errorf("fallback to index date: %q", day)
	}
	pocket := aptUpdate{Name: "tmux", To: "3.6a-2ubuntu0.4", SourcePackage: "tmux", SourceVersion: "3.6a-2ubuntu0.4", Launchpad: "resolute|Updates", URI: "http://archive.example/tmux.deb", IndexDate: "2026-11-01"}
	days := aptPublished([]string{launchpadKey(pocket)}, recordedDay)
	if day := aptPublishedDay(pocket, days); day != "" || !strings.Contains(judgeAptUpdate(pocket, "", "", recordedDay).Why, "Launchpad gave no publishing date for tmux 3.6a-2ubuntu0.4 in resolute Updates") {
		t.Errorf("no Launchpad answer: %q %v", day, days)
	}
}

// unattended-upgrades' own matching: Allowed-Origins as o=,a=; an
// Origins-Pattern's keys, substitutions, wildcards across slashes and
// escaped commas; an unknown key matches nothing.
func TestUnattendedUpgradesOriginsMatchAsItMatchesThem(t *testing.T) {
	debianSec := aptOrigin{Fields: aptReleaseFields("v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64"), Site: "deb.debian.org"}
	docker := aptOrigin{Fields: aptReleaseFields("o=Docker,a=trixie,l=Docker CE,c=stable,b=amd64"), Site: "download.docker.com"}
	caddy := aptOrigin{Fields: aptReleaseFields("o=cloudsmith/caddy/stable,a=any-version,n=any-version,l=source=none,c=main,b=amd64"), Site: "dl.cloudsmith.io"}
	for _, c := range []struct {
		pattern string
		o       aptOrigin
		want    bool
	}{
		{"origin=Debian,codename=${distro_codename}-security,label=Debian-Security", debianSec, true},
		{"origin=Debian,codename=${distro_codename},label=Debian", debianSec, false},
		{"origin=Docker", docker, true},
		{"o=Docker,l=Docker CE", docker, true},
		{"o=cloudsmith/*", caddy, true},
		{"site=dl.cloudsmith.io", caddy, true},
		{"o=Debian", docker, false},
		{"x=Docker", docker, false},
	} {
		if got := uuMatches(c.pattern, c.o, "Debian", "trixie"); got != c.want {
			t.Errorf("%q against %v: %v", c.pattern, c.o.Fields, got)
		}
	}
	lines := []string{
		"apt_up=docker-ce/trixie 5:29.1.0-1~debian.13~trixie amd64 [upgradable from: 5:29.0.4-1~debian.13~trixie]",
		"apt_release=https://download.docker.com/linux/debian trixie/stable amd64 Packages|o=Docker,a=trixie,l=Docker CE,c=stable,b=amd64|download.docker.com",
		"apt_cand=docker-ce|https://download.docker.com/linux/debian trixie/stable amd64 Packages",
		"apt_uu=installed|1",
		"apt_uu_allowed=Docker:${distro_codename}",
		"apt_distro=Debian|trixie",
	}
	if p := parseAptPending(lines); !p.Updates[0].Automatic || p.Updates[0].Origin != "Docker" {
		t.Errorf("allowed by Allowed-Origins: %+v", p.Updates[0])
	}
	// Turned off (APT::Periodic::Unattended-Upgrade "0"), it takes nothing.
	lines[3] = "apt_uu=installed|0"
	if p := parseAptPending(lines); p.UU || p.Updates[0].Automatic {
		t.Errorf("off: %+v", p)
	}
}

// The fleet's one release-age rule.
func TestReleaseHeldUntilIsTheFleetsAge(t *testing.T) {
	for _, c := range []struct {
		published string
		urgent    bool
		want      string
	}{
		{"2026-12-11", false, "2026-12-25"},
		{"2026-11-28T10:00:00Z", false, ""},
		{"2026-11-29", false, "2026-12-13"},
		{"", false, "unknown"},
		{"", true, ""},
		{"2026-12-11", true, ""},
	} {
		if got := releaseHeldUntil(c.published, c.urgent, recordedDay); got != c.want {
			t.Errorf("%q urgent %v: %q, want %q", c.published, c.urgent, got, c.want)
		}
	}
}

// Health: of the recorded server's updates, those unattended-upgrades
// does not take and the rule says are due are one warning, with the
// command that installs them; the vendor's young one alone is none. The
// health probe does not ask apt which phased updates it defers: every
// phased one is held, never due.
func TestUpdatesUnattendedUpgradesLeaveRaiseAWarningOnceDue(t *testing.T) {
	recordedArchive(t)
	var probe []string
	for _, line := range strings.Split(recordedServer(t), "\n") {
		if !strings.HasPrefix(line, "apt_phasing_read=") && !strings.HasPrefix(line, "apt_deferred=") {
			probe = append(probe, line)
		}
	}
	r := parseHealth("os=Linux\n" + strings.Join(probe, "\n"))
	if len(r.UpdatesWaiting) != 21 {
		t.Fatalf("%d waiting outside unattended-upgrades, want 21", len(r.UpdatesWaiting))
	}
	r.Device, r.Server = "vps", true
	waiting := r.UpdatesWaiting
	judgeUpdatesWaiting(&r, recordedDay)
	if f, ok := updatesWaitingFinding(r); ok {
		t.Errorf("none is due on 2026-12-12: %+v", f)
	}
	r.UpdatesWaiting = waiting
	judgeUpdatesWaiting(&r, recordedDay.AddDate(0, 0, 5))
	f, ok := updatesWaitingFinding(r)
	if !ok || f.Severity != "warn" || f.Code != "updates-waiting" || f.Detail != "2 update(s) that unattended-upgrades does not take are due by the fleet's rule (a security release at once, a routine one after 14 days): qemu-guest-agent 1:10.2.1+ds-1ubuntu3.4 (Ubuntu resolute-updates, published 2026-12-03), ubuntu-virt 1:10.2.1+ds-1ubuntu3.4 (Ubuntu resolute-updates, published 2026-12-03); they never come by themselves" || f.Fix != "lmice servers update -d vps -n shows what it installs (what is due, the rest held to its day); -y installs it" {
		t.Fatalf("%v %+v", ok, f)
	}
	r.UpdatesWaiting = []aptVerdict{{aptUpdate: aptUpdate{Name: "tailscale", To: "1.106.5", Origin: "Tailscale", IndexDate: "2026-12-11", URI: "https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.5_arm64.deb"}}}
	judgeUpdatesWaiting(&r, recordedDay)
	if _, ok := updatesWaitingFinding(r); ok {
		t.Error("a release younger than 14 days raised a warning")
	}
	// Past its day, it is.
	judgeUpdatesWaiting(&r, recordedDay.AddDate(0, 0, 14))
	if f, ok := updatesWaitingFinding(r); !ok || !strings.Contains(f.Detail, "tailscale 1.106.5 (Tailscale, published 2026-12-11)") {
		t.Errorf("%v %+v", ok, f)
	}
	// A probe without apt says nothing.
	if r := parseHealth("os=Linux\n"); r.UpdatesWaiting != nil {
		t.Errorf("%+v", r.UpdatesWaiting)
	}
}

// Security-sensitive internet-facing clients (browsers, mail clients,
// messaging clients) bypass the 14-day routine hold immediately even when
// published today or from a Release file lacking Date:, while routine
// packages from the same repos still obey the 14-day release-age gate.
func TestBrowsersMailAndMessagingBypass14DayHoldWhileRoutineWaits(t *testing.T) {
	oldLM := aptLastModified
	defer func() { aptLastModified = oldLM }()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	fileDates := map[string]time.Time{
		"https://mirror.example/mint/pool/upstream/f/firefox/firefox_162.0.1+linuxmint1_amd64.deb":  recordedDay.Add(-24 * time.Hour),
		"https://mirror.example/mint/pool/backport/c/cinnamon/cinnamon-screensaver_6.6.3_amd64.deb": recordedDay.Add(-2 * 24 * time.Hour),
		"https://mirror.example/mint/pool/backport/c/cinnamon/old-mint-tool_2.0.0_amd64.deb":        recordedDay.Add(-20 * 24 * time.Hour),
		"https://brave-browser-apt-release.s3.brave.com/pool/main/b/brave-browser_1.85.2_amd64.deb": recordedDay.Add(-12 * time.Hour),
		"https://brave-browser-apt-release.s3.brave.com/pool/main/b/brave-origin_1.85.2_amd64.deb":  recordedDay.Add(-12 * time.Hour),
		"https://repo.librewolf.net/pool/librewolf_162.0-1_amd64.deb":                               recordedDay.Add(-12 * time.Hour),
		"https://updates.signal.org/desktop/apt/pool/main/s/signal-desktop_7.40.0_amd64.deb":        recordedDay.Add(-12 * time.Hour),
		"https://mirror.example/mint/pool/upstream/t/thunderbird/thunderbird_153.9.0_amd64.deb":     recordedDay.Add(-12 * time.Hour),
		"https://archive.example/ubuntu/pool/universe/c/chromium/chromium_135.0_amd64.deb":          recordedDay.Add(-12 * time.Hour),
	}
	aptLastModified = func(uri string) (time.Time, error) {
		if tm, ok := fileDates[uri]; ok {
			return tm, nil
		}
		return time.Time{}, errors.New("404 Not Found")
	}

	lines := []string{
		// Mint repo with NO Date: in its Release file (empty date) and plain *_Release filename.
		"apt_up=firefox/zena 162.0.1+linuxmint1 amd64 [upgradable from: 158.0.1+linuxmint1]",
		"apt_up=firefox-locale-en/zena 162.0.1+linuxmint1 amd64 [upgradable from: 158.0.1+linuxmint1]",
		"apt_up=thunderbird/zena 1:153.9.0esr+linuxmint1 amd64 [upgradable from: 1:153.8.0esr+linuxmint1]",
		"apt_up=cinnamon-screensaver/zena 6.6.3 amd64 [upgradable from: 6.6.1]",
		"apt_up=old-mint-tool/zena 2.0.0 amd64 [upgradable from: 1.0.0]",
		"apt_up=brave-browser/stable 1.85.2 amd64 [upgradable from: 1.84.0]",
		"apt_up=brave-origin/stable 1.85.2 amd64 [upgradable from: 1.84.0]",
		"apt_up=librewolf/librewolf 162.0-1 amd64 [upgradable from: 161.0-1]",
		"apt_up=signal-desktop/xenial 7.40.0 amd64 [upgradable from: 7.39.0]",
		"apt_up=chromium/noble 135.0 amd64 [upgradable from: 134.0]",
		"apt_release=https://mirror.example/mint zena/upstream amd64 Packages|v=22.3,o=linuxmint,a=zena,n=zena,l=linuxmint,c=upstream,b=amd64|mirror.example",
		"apt_release=https://mirror.example/mint zena/backport amd64 Packages|v=22.3,o=linuxmint,a=zena,n=zena,l=linuxmint,c=backport,b=amd64|mirror.example",
		"apt_release=https://brave-browser-apt-release.s3.brave.com stable/main amd64 Packages|o=Brave Software,a=stable,n=stable,l=Brave Browser,c=main,b=amd64|brave-browser-apt-release.s3.brave.com",
		"apt_release=https://repo.librewolf.net librewolf/main amd64 Packages|o=LibreWolf Software Repository,a=librewolf,n=librewolf,l=LibreWolf Software Repository,c=main,b=amd64|repo.librewolf.net",
		"apt_release=https://updates.signal.org/desktop/apt xenial/main amd64 Packages|o=. xenial,a=xenial,n=xenial,l=. xenial,c=main,b=amd64|updates.signal.org",
		"apt_release=https://archive.example/ubuntu noble/universe amd64 Packages|o=Example,a=noble,n=noble,l=Example,c=universe,b=amd64|archive.example",
		"apt_cand=firefox|https://mirror.example/mint zena/upstream amd64 Packages",
		"apt_cand=firefox-locale-en|https://mirror.example/mint zena/upstream amd64 Packages",
		"apt_cand=thunderbird|https://mirror.example/mint zena/upstream amd64 Packages",
		"apt_cand=cinnamon-screensaver|https://mirror.example/mint zena/backport amd64 Packages",
		"apt_cand=old-mint-tool|https://mirror.example/mint zena/backport amd64 Packages",
		"apt_cand=brave-browser|https://brave-browser-apt-release.s3.brave.com stable/main amd64 Packages",
		"apt_cand=brave-origin|https://brave-browser-apt-release.s3.brave.com stable/main amd64 Packages",
		"apt_cand=librewolf|https://repo.librewolf.net librewolf/main amd64 Packages",
		"apt_cand=signal-desktop|https://updates.signal.org/desktop/apt xenial/main amd64 Packages",
		"apt_cand=chromium|https://archive.example/ubuntu noble/universe amd64 Packages",
		"apt_uri=firefox_162.0.1+linuxmint1_amd64.deb|https://mirror.example/mint/pool/upstream/f/firefox/firefox_162.0.1+linuxmint1_amd64.deb",
		"apt_uri=cinnamon-screensaver_6.6.3_amd64.deb|https://mirror.example/mint/pool/backport/c/cinnamon/cinnamon-screensaver_6.6.3_amd64.deb",
		"apt_uri=old-mint-tool_2.0.0_amd64.deb|https://mirror.example/mint/pool/backport/c/cinnamon/old-mint-tool_2.0.0_amd64.deb",
		"apt_uri=brave-browser_1.85.2_amd64.deb|https://brave-browser-apt-release.s3.brave.com/pool/main/b/brave-browser_1.85.2_amd64.deb",
		"apt_uri=brave-origin_1.85.2_amd64.deb|https://brave-browser-apt-release.s3.brave.com/pool/main/b/brave-origin_1.85.2_amd64.deb",
		"apt_uri=librewolf_162.0-1_amd64.deb|https://repo.librewolf.net/pool/librewolf_162.0-1_amd64.deb",
		"apt_uri=signal-desktop_7.40.0_amd64.deb|https://updates.signal.org/desktop/apt/pool/main/s/signal-desktop_7.40.0_amd64.deb",
		"apt_uri=thunderbird_1%3a153.9.0esr+linuxmint1_amd64.deb|https://mirror.example/mint/pool/upstream/t/thunderbird/thunderbird_153.9.0_amd64.deb",
		"apt_uri=chromium_135.0_amd64.deb|https://archive.example/ubuntu/pool/universe/c/chromium/chromium_135.0_amd64.deb",
		// Mint Release file intentionally has an empty Date: field.
		"apt_reldate=mirror.example_mint_dists_zena_Release|",
		"apt_reldate=brave-browser-apt-release.s3.brave.com_dists_stable_InRelease|Fri, 11 Dec 2026 17:51:00 UTC",
		"apt_reldate=repo.librewolf.net_dists_librewolf_InRelease|Fri, 11 Dec 2026 23:01:55 +0000",
		"apt_reldate=updates.signal.org_desktop_apt_dists_xenial_InRelease|Fri, 11 Dec 2026 23:02:42 +0000",
		"apt_uu=installed|1",
		"apt_distro=Linuxmint|zena",
	}

	p := parseAptPending(lines)
	got := map[string]aptVerdict{}
	for _, v := range judgeAptPending(p, nil, recordedDay) {
		got[v.Name] = v
	}

	// Browsers, mail and messaging clients go in immediately (no 14-day hold).
	for _, c := range []struct{ name, wantKind string }{
		{"firefox", "browser security update"},
		{"firefox-locale-en", "browser security update"},
		{"brave-browser", "browser security update"},
		{"brave-origin", "browser security update"},
		{"librewolf", "browser security update"},
		{"chromium", "browser security update"},
		{"thunderbird", "mail client security update"},
		{"signal-desktop", "messaging client security update"},
	} {
		v := got[c.name]
		if v.Action != "now" || v.HeldUntil != "" || !strings.Contains(v.Why, c.wantKind) {
			t.Errorf("%s: want immediate %q, got %+v", c.name, c.wantKind, v)
		}
	}

	// Negative case: routine non-security package younger than 14 days is STILL held!
	if v := got["cinnamon-screensaver"]; v.Action != "held" || v.HeldUntil != "2026-12-24" {
		t.Errorf("routine young package must stay held: %+v", v)
	}
	// Routine package from a Mint repo lacking Date: in Release is NOT held
	// forever once its .deb Last-Modified is older than 14 days!
	if v := got["old-mint-tool"]; v.Action != "now" || v.Published != "2026-11-22" {
		t.Errorf("old routine package from dateless Release should be due now: %+v", v)
	}

	// Health finding describes browser updates cleanly (not "published ").
	r := HealthReport{Device: "desk", UpdatesWaiting: []aptVerdict{{aptUpdate: got["firefox"].aptUpdate}}}
	judgeUpdatesWaiting(&r, recordedDay)
	f, ok := updatesWaitingFinding(r)
	if !ok || !strings.Contains(f.Detail, "firefox 162.0.1+linuxmint1 (linuxmint, browser security update)") {
		t.Errorf("health finding for browser update: %v %+v", ok, f)
	}
}

// Release vs InRelease lookup and Ubuntu's space-padded single-digit hour
// Date: header both parse cleanly.
func TestReleaseFileAndSingleDigitHourDateParse(t *testing.T) {
	if got := aptIndexDay("Fri, 25 Dec 2026  5:30:12 UTC"); got != "2026-12-25" {
		t.Errorf("single-digit hour: %q", got)
	}
	if got := aptIndexDay("Fri,  5 Dec 2026  5:30:12 +0000"); got != "2026-12-05" {
		t.Errorf("single-digit day+hour: %q", got)
	}
	lines := []string{
		"apt_up=mint-pkg/zena 2.0 amd64 [upgradable from: 1.0]",
		"apt_release=https://mirror.example/linuxmint/packages zena/backport amd64 Packages|o=linuxmint,a=zena,n=zena,c=backport,b=amd64|mirror.example",
		"apt_cand=mint-pkg|https://mirror.example/linuxmint/packages zena/backport amd64 Packages",
		"apt_reldate=mirror.example_linuxmint_packages_dists_zena_Release|Thu, 01 Oct 2026 12:13:00 UTC",
		"apt_uu=installed|1",
		"apt_distro=Linuxmint|zena",
	}
	p := parseAptPending(lines)
	if len(p.Updates) != 1 || p.Updates[0].IndexDate != "2026-10-01" {
		t.Fatalf("Mint Release file date missed: %+v", p.Updates)
	}
}

// When a routine package ships a new release every few days, the newest
// candidate stays held by the 14-day guard, but an earlier available
// version from the same source that already passed 14 days is taken instead
// so updates never starve indefinitely.
func TestEarlierSafeRoutineVersionPreventsStarvation(t *testing.T) {
	oldLM := aptLastModified
	defer func() { aptLastModified = oldLM }()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	fileDates := map[string]time.Time{
		// Newest candidate: only 2 days old -> must NOT be taken!
		"https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.6_amd64.deb": recordedDay.Add(-2 * 24 * time.Hour),
		// Earlier version 1.106.5: 15 days old -> safe!
		"https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.5_amd64.deb": recordedDay.Add(-15 * 24 * time.Hour),
		// Older version 1.106.4: 25 days old (1.106.5 is newer safe, so 1.106.5 wins).
		"https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.4_amd64.deb": recordedDay.Add(-25 * 24 * time.Hour),
		// Another routine package whose candidate AND earlier version are BOTH < 14 days old.
		"https://example.invalid/pool/youngpkg_1.2.0_amd64.deb": recordedDay.Add(-1 * 24 * time.Hour),
		"https://example.invalid/pool/youngpkg_1.1.0_amd64.deb": recordedDay.Add(-8 * 24 * time.Hour),
	}
	aptLastModified = func(uri string) (time.Time, error) {
		if tm, ok := fileDates[uri]; ok {
			return tm, nil
		}
		return time.Time{}, errors.New("404 Not Found")
	}

	lines := []string{
		"apt_up=tailscale/unknown 1.106.6 amd64 [upgradable from: 1.106.3]",
		"apt_up=youngpkg/stable 1.2.0 amd64 [upgradable from: 1.0.0]",
		"apt_release=https://pkgs.tailscale.com/stable/ubuntu noble/main amd64 Packages|o=Tailscale,n=noble,l=Tailscale,c=main,b=amd64|pkgs.tailscale.com",
		"apt_release=https://example.invalid/apt stable/main amd64 Packages|o=Example,a=stable,c=main,b=amd64|example.invalid",
		"apt_cand=tailscale|https://pkgs.tailscale.com/stable/ubuntu noble/main amd64 Packages",
		"apt_alt=tailscale|1.106.5|https://pkgs.tailscale.com/stable/ubuntu noble/main amd64 Packages",
		"apt_alt=tailscale|1.106.4|https://pkgs.tailscale.com/stable/ubuntu noble/main amd64 Packages",
		// Unrelated source must be ignored even if older/higher.
		"apt_alt=tailscale|1.106.5|https://untrusted.invalid/repo noble/main amd64 Packages",
		"apt_cand=youngpkg|https://example.invalid/apt stable/main amd64 Packages",
		"apt_alt=youngpkg|1.1.0|https://example.invalid/apt stable/main amd64 Packages",
		"apt_uri=tailscale_1.106.6_amd64.deb|https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.6_amd64.deb",
		"apt_alt_uri=tailscale_1.106.5_amd64.deb|https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.5_amd64.deb",
		"apt_alt_uri=tailscale_1.106.4_amd64.deb|https://pkgs.tailscale.com/stable/ubuntu/pool/tailscale_1.106.4_amd64.deb",
		"apt_uri=youngpkg_1.2.0_amd64.deb|https://example.invalid/pool/youngpkg_1.2.0_amd64.deb",
		"apt_alt_uri=youngpkg_1.1.0_amd64.deb|https://example.invalid/pool/youngpkg_1.1.0_amd64.deb",
		"apt_reldate=pkgs.tailscale.com_stable_ubuntu_dists_noble_InRelease|Thu, 10 Dec 2026 22:00:00 UTC",
		"apt_reldate=example.invalid_apt_dists_stable_InRelease|Fri, 11 Dec 2026 10:00:00 UTC",
		"apt_uu=installed|1",
		"apt_distro=Ubuntu|noble",
	}

	p := parseAptPending(lines)
	got := map[string]aptVerdict{}
	for _, v := range judgeAptPending(p, nil, recordedDay) {
		got[v.Name] = v
	}

	ts := got["tailscale"]
	if ts.Action != "now" || ts.To != "1.106.5" || ts.Published != "2026-11-27" || !ts.pinned || !strings.Contains(ts.Why, "taking earlier safe release 1.106.5") {
		t.Errorf("tailscale should take earlier safe release 1.106.5: %+v", ts)
	}
	// Negative case: when even earlier versions are < 14 days old, stay held!
	yp := got["youngpkg"]
	if yp.Action != "held" || yp.To != "1.2.0" || yp.HeldUntil != "2026-12-25" {
		t.Errorf("youngpkg with only young releases must stay held: %+v", yp)
	}
	// Manual desktop fix command pins NAME=VERSION so apt-get never pulls the held 1.106.6.
	r := HealthReport{Device: "desk", UpdatesWaiting: []aptVerdict{ts}}
	f, ok := updatesWaitingFinding(r)
	if !ok || !strings.Contains(f.Fix, "sudo apt-get install --only-upgrade tailscale=1.106.5") {
		t.Errorf("pinned fix command: %v %+v", ok, f)
	}
}
