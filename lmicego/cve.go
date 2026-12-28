package main

// `lmice cve CVE-ID...`: which device still runs a kernel or package below
// the version its distribution (Ubuntu or Debian) or, on Arch and Omarchy,
// the CVE record itself names as fixed for an advisory, read-only (ADR 0094).
//
// Sources:
// - Ubuntu's security tracker (ubuntu.com/security/cves/ID.json)
// - Debian's security tracker (security-tracker.debian.org/tracker/ID)
// - The CVE program's API (cveawg.mitre.org/api/cve/ID, CVE JSON 5)
// - `lmice deps` (OSV, for an app's own npm, PyPI, Go and Rust packages;
//   skipped with --no-deps when Attention reads deps as its own source).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/lmiceroot"
)

const (
	cveSchema           = "linuxmice.cve.v1"
	cveUbuntuTrackerURL = "https://ubuntu.com/security/cves"
	cveDebianTrackerURL = "https://security-tracker.debian.org/tracker"
	cveRecordAPI        = "https://cveawg.mitre.org/api/cve"
	cveTimeout          = 30 * time.Second
	cveHTTPTimeout      = 20 * time.Second
	cveDepsTimeout      = 300 * time.Second
)

const cveDetails = "Which devices and servers a CVE still affects, and what fixes each, from Ubuntu's and Debian's security trackers and, for Arch and Omarchy, the CVE record itself; read-only.\n\nIt reads the advisory from Ubuntu's security tracker (ubuntu.com/security/cves) and Debian's (security-tracker.debian.org) and asks every fleet device and every server in attention.toml at once what kernel it runs, which Ubuntu or Debian release it is (Linux Mint counts as its Ubuntu base, LMDE as its Debian base) and which kernel is newest on disk. When the trackers name packages besides the kernel (a library such as brotli), each device also says which of them it has installed and at which version (dpkg), and each is judged against the fixed version for its release, in dpkg's order.\n\nEach device gets one verdict from its own distribution's tracker, the worst of what was judged: fixed, reboot (the fixed kernel is installed, not booted), update (the fix is shipped, with the command), waiting (no fix yet, or one in preparation), ignored (the kernel series, package or release gets no more fixes), not affected (also: none of the named packages is installed), or no tracker (WSL's Microsoft kernel, macOS, Windows, other distributions; WSL's own packages are judged). A program already running keeps a library's old copy until it restarts.\n\nLanguage packages the trackers name (nodejs, python-*, ...) are not judged against the distribution; lmice deps reads an app's own npm, PyPI, Go and Rust packages against OSV, and what it finds for the CVE (its advisory or an alias) is a line of the device too (one lmice deps report per command, whatever the number of CVEs; Attention's CVE items leave it out, deps being its own source there): an affected version makes the device update, or waiting when no fixed version exists.\n\nEvery Ubuntu device also shows what Debian's stable release ships: when Debian has the fix and Ubuntu does not, the summary, the device's line and its Attention item say so (the signal to move a server to Debian).\n\nArch and Omarchy devices (ID=arch, or arch in ID_LIKE) are judged from the CVE record at cveawg.mitre.org, as Arch's own security tracker is not kept up to date: the running kernel against the fixed version the record names for its series (or the mainline release that fixed it), a fixed kernel installed but not booted as reboot, and a package whose pacman name is a product the record names against the record's versions (other products are named, not judged). The update is the whole system's, never the package lists alone: omarchy update -y on Omarchy, sudo pacman -Syu on Arch, lmice servers update for a server.\n\nWithout an id it checks the CVEs listed as `cve = [...]` in ~/.config/linuxmice/attention.toml, which Attention watches too."

const cveOptions = `Usage: lmice cve [CVE-ID...] [-d DEVICE]... [--config FILE] [-o json]

  CVE-ID...           one or more CVE ids, like CVE-YYYY-NNNNN (default: cve = [...] in attention.toml)
  -d, --device DEVICE only these fleet devices or servers (repeatable)
  --config FILE       another fleet inventory file than this device's own

`

var cmdCve = Command{
	Name:    "cve",
	About:   "Which device still runs a kernel or package below the version its distribution (Ubuntu or Debian) or, on Arch and Omarchy, the CVE record itself names as fixed for a CVE, what Debian ships, and what lmice deps finds in apps",
	Example: "lmice cve CVE-YYYY-NNNNN; lmice cve CVE-YYYY-NNNNN --device server1; lmice cve; lmice cve CVE-YYYY-NNNNN --format json",
	Changes: false,
	Data:    dataMachine,
	words:   true,
	Details: cveDetails,
	options: cveOptions,
	run:     runCve,
}

// JSON report types (schema linuxmice.cve.v1).

type CveReport struct {
	SchemaVersion string        `json:"schema_version"`
	Advisories    []CveAdvisory `json:"advisories"`
}

type CveAdvisory struct {
	ID               string             `json:"id"`
	Status           string             `json:"status"`
	Detail           string             `json:"detail"`
	URL              string             `json:"url"`
	Priority         string             `json:"priority"`
	CVSS3            *float64           `json:"cvss3"`
	Published        string             `json:"published"`
	Updated          string             `json:"updated"`
	Summary          string             `json:"summary"`
	Debian           CveDebianAdvisory  `json:"debian"`
	Record           CveRecordState     `json:"record"`
	Packages         []string           `json:"packages"`
	LanguagePackages []string           `json:"language_packages"`
	Deps             CveDepsState       `json:"deps"`
	Devices          []CveDeviceVerdict `json:"devices"`
	Findings         []CveFinding       `json:"findings"`
}

type CveDepsState struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type CveRecordState struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
	URL    string `json:"url"`
}

type CveDebianAdvisory struct {
	Status string         `json:"status"`
	Detail string         `json:"detail"`
	URL    string         `json:"url"`
	Stable string         `json:"stable"`
	Fixes  []CveDebianFix `json:"fixes"`
}

type CveDebianFix struct {
	Package      string `json:"package"`
	Release      string `json:"release"`
	FixedVersion string `json:"fixed_version"`
	Urgency      string `json:"urgency"`
	Origin       string `json:"origin"`
}

type CveDebianSide struct {
	Release      string `json:"release"`
	Package      string `json:"package"`
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version"`
	Shipped      string `json:"shipped"`
	Origin       string `json:"origin"`
}

type CveDeviceVerdict struct {
	Device        string              `json:"device"`
	Kind          string              `json:"kind"`
	OS            string              `json:"os"`
	Kernel        string              `json:"kernel"`
	Release       string              `json:"release"`
	Installed     string              `json:"installed"`
	Tracker       string              `json:"tracker"`
	Package       string              `json:"package"`
	TrackerStatus string              `json:"tracker_status"`
	FixedVersion  string              `json:"fixed_version"`
	Verdict       string              `json:"verdict"`
	Detail        string              `json:"detail"`
	Fix           string              `json:"fix"`
	Hardened      string              `json:"hardened"`
	Debian        *CveDebianSide      `json:"debian"`
	Packages      []CvePackageVerdict `json:"packages"`
}

type CvePackageVerdict struct {
	Package       string         `json:"package"`
	Binary        string         `json:"binary"`
	Ecosystem     string         `json:"ecosystem"`
	Installed     string         `json:"installed"`
	TrackerStatus string         `json:"tracker_status"`
	FixedVersion  string         `json:"fixed_version"`
	Verdict       string         `json:"verdict"`
	Detail        string         `json:"detail"`
	Fix           string         `json:"fix"`
	Debian        *CveDebianSide `json:"debian"`
}

type CveFinding struct {
	Device   string `json:"device"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
	Fix      string `json:"fix"`
}

// Deps JSON subset consumed by `lmice cve`.
type cveDepsFinding struct {
	Severity   string   `json:"severity"`
	Ecosystem  string   `json:"ecosystem"`
	Package    string   `json:"package"`
	Version    string   `json:"version"`
	Advisory   string   `json:"advisory"`
	Advisories []string `json:"advisories"`
	Aliases    []string `json:"aliases"`
	Fixed      string   `json:"fixed"`
	Places     []string `json:"where"`
	Unused     string   `json:"unused"`
	Fix        string   `json:"fix"`
}

type cveDepsDevice struct {
	Device   string           `json:"device"`
	Status   string           `json:"status"`
	Findings []cveDepsFinding `json:"findings"`
}

type cveDepsReport struct {
	Devices []cveDepsDevice `json:"devices"`
}

type cveDepsRunner func(args []string) (cveDepsReport, error)

// Replaced by tests so they never hit live trackers, SSH, or subprocesses.
var (
	cveUbuntuBaseURL = cveUbuntuTrackerURL
	cveDebianBaseURL = cveDebianTrackerURL
	cveRecordBaseURL = cveRecordAPI
	cveRetryWait     = time.Second
	cveRunDepsFunc   = cveRunDeps
	cveFetchUbuntuFn = cveFetchUbuntu
	cveFetchDebianFn = cveFetchDebian
	cveFetchRecordFn = cveFetchRecord
	cveProbeDeviceFn = cveProbeDevice
	cveProbeServerFn = cveProbeServer
	cveLoadFleetFn   = cveLoadFleetDevices
	cveLoadServersFn = cveLoadAllServers
	cveHTTPClient    = &http.Client{Timeout: cveHTTPTimeout}
)

var cveArchKernels = []string{"linux", "linux-lts", "linux-zen", "linux-hardened", "linux-omarchy"}

const cveProbeBase = `echo "os=$(uname -s)"
echo "kernel=$(uname -r)"
echo "build=$(uname -v)"
if [ -r /etc/os-release ]; then . /etc/os-release; echo "id=$ID"; echo "id_like=$ID_LIKE"; echo "codename=${UBUNTU_CODENAME:-$VERSION_CODENAME}"; echo "debian=$DEBIAN_CODENAME"; echo "pretty=$PRETTY_NAME"; fi
v=$(ls /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -n 1); echo "installed=$v"
if [ -n "$v" ] && command -v dpkg-query >/dev/null 2>&1; then echo "installed_version=$(dpkg-query -W -f='${Version}' "linux-image-$v" 2>/dev/null)"; fi
if lmroot firewall nft-table ip lmice_harden >/dev/null 2>&1; then echo "harden=on"; fi
if lmroot firewall nft-table ip6 lmice_harden6 >/dev/null 2>&1; then echo "harden6=on"; fi
echo "harden_boot=$(systemctl is-enabled lmice-harden.service 2>/dev/null)"
`

const cvePackagesProbe = `if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${db:Status-Status}\t${source:Package}\t${source:Version}\t${binary:Package}\n' 2>/dev/null | awk -F'\t' -v want=' @NAMES@ ' '$1 != "not-installed" && $1 != "config-files" { s = $2; sub(/ .*/, "", s); if (index(want, " " s " ")) print "deb:" $4 "=" s " " $3 }' | while IFS= read -r l; do printf '%s\n' "$l"; b=${l#deb:}; b=${b%%=*}; command -v apt-cache >/dev/null 2>&1 && LC_ALL=C apt-cache policy -- "$b" 2>/dev/null </dev/null | awk -v b="$b" '/^  Candidate:/ { c = $2; next } /^ \*\*\* / { v = $2; next } /^     [^ ]/ { v = $1; next } /^        [0-9]/ { if ($2 != "/var/lib/dpkg/status") l = l " " v "@" $1 } END { if (c != "") print "debpolicy:" b "=" c l }'; done; fi
`

const cveArchProbe = `if command -v pacman >/dev/null 2>&1; then pacman -Q @NAMES@ 2>/dev/null | while read -r n v; do echo "pac:$n=$v"; done
for d in /usr/lib/modules/*/; do [ -d "$d" ] || continue; r=${d%/}; o=$(pacman -Qqo "$r" 2>/dev/null | head -n 1); if [ -n "$o" ]; then echo "kmod:${r##*/}=$o"; fi; done
if command -v omarchy >/dev/null 2>&1; then echo "omarchy=command"; fi; fi
`

func cveProbeScript(packages, pacman []string) string {
	var b strings.Builder
	b.WriteString(lmiceroot.SnapshotReadOnly)
	b.WriteString(lmiceroot.CallerScript)
	b.WriteString(cveProbeBase)
	var names []string
	for _, n := range packages {
		if cveValidPackage(n) {
			names = append(names, n)
		}
	}
	if len(names) > 0 {
		b.WriteString(strings.ReplaceAll(cvePackagesProbe, "@NAMES@", strings.Join(names, " ")))
	}
	pacSet := map[string]bool{"omarchy": true}
	for _, k := range cveArchKernels {
		pacSet[k] = true
	}
	for _, n := range pacman {
		if cveValidPackage(n) {
			pacSet[n] = true
		}
	}
	pacList := make([]string, 0, len(pacSet))
	for n := range pacSet {
		pacList = append(pacList, n)
	}
	sort.Strings(pacList)
	b.WriteString(strings.ReplaceAll(cveArchProbe, "@NAMES@", strings.Join(pacList, " ")))
	return b.String()
}

func cveValidID(id string) bool {
	parts := strings.Split(id, "-")
	if len(parts) != 3 || parts[0] != "CVE" || len(parts[1]) != 4 || len(parts[2]) < 4 {
		return false
	}
	for _, p := range parts[1:] {
		for i := range len(p) {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func cveConnectionReset(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "connection reset by peer") ||
		strings.Contains(s, "Connection reset by peer") ||
		strings.Contains(s, "curl: (35)") ||
		strings.Contains(s, "curl: (56)")
}

func cveHTTPGet(rawURL, userAgent string, limit int64, retries int) ([]byte, int, error) {
	if retries < 1 {
		retries = 1
	}
	var lastErr error
	for try := 1; try <= retries; try++ {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, 0, err
		}
		if userAgent != "" {
			req.Header.Set("User-Agent", userAgent)
		}
		resp, err := cveHTTPClient.Do(req)
		if err != nil {
			lastErr = err
			if try < retries && cveConnectionReset(err) {
				time.Sleep(cveRetryWait)
				continue
			}
			return nil, 0, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if try < retries && cveConnectionReset(readErr) {
				time.Sleep(cveRetryWait)
				continue
			}
			return nil, resp.StatusCode, readErr
		}
		return body, resp.StatusCode, nil
	}
	return nil, 0, lastErr
}

func cveFetchUbuntu(id string) (cveTracker, error) {
	body, code, err := cveHTTPGet(fmt.Sprintf("%s/%s.json", cveUbuntuBaseURL, id), "", 4*1024*1024, 3)
	if err != nil {
		return cveTracker{}, fmt.Errorf("Ubuntu's tracker did not answer: %v", err)
	}
	if code == http.StatusNotFound {
		return cveTracker{}, fmt.Errorf("%s is not in Ubuntu's tracker", id)
	}
	if code < 200 || code >= 300 {
		return cveTracker{}, fmt.Errorf("Ubuntu's tracker did not answer: HTTP %d", code)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return cveTracker{}, fmt.Errorf("read the tracker's JSON: %w", err)
	}
	return cveParseTracker(raw), nil
}

func cveParseTracker(value map[string]any) cveTracker {
	text := func(key string) string {
		s, _ := value[key].(string)
		return s
	}
	pkgs := map[string]map[string]cvePackageStatus{}
	if list, ok := value["packages"].([]any); ok {
		for _, item := range list {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := pm["name"].(string)
			if name == "" {
				continue
			}
			releases := pkgs[name]
			if releases == nil {
				releases = map[string]cvePackageStatus{}
				pkgs[name] = releases
			}
			if statuses, ok := pm["statuses"].([]any); ok {
				for _, sitem := range statuses {
					sm, ok := sitem.(map[string]any)
					if !ok {
						continue
					}
					codename, _ := sm["release_codename"].(string)
					status, _ := sm["status"].(string)
					desc, _ := sm["description"].(string)
					releases[codename] = cvePackageStatus{Status: status, Version: desc}
				}
			}
		}
	}
	summary := ""
	for _, line := range strings.Split(text("description"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "In the Linux kernel, the following vulnerability") {
			continue
		}
		summary = trimmed
		break
	}
	var cvss3 *float64
	if f, ok := value["cvss3"].(float64); ok {
		v := f
		cvss3 = &v
	}
	published, _, _ := strings.Cut(text("published"), "T")
	updated, _, _ := strings.Cut(text("updated_at"), "T")
	return cveTracker{
		Priority:  text("priority"),
		CVSS3:     cvss3,
		Published: published,
		Updated:   updated,
		Summary:   summary,
		Packages:  pkgs,
	}
}

func cveFetchRecord(id string) (cveRecord, error) {
	body, code, err := cveHTTPGet(fmt.Sprintf("%s/%s", cveRecordBaseURL, id), "linuxmice-cve", 4*1024*1024, 1)
	if err != nil {
		return cveRecord{}, fmt.Errorf("the CVE program's API did not answer: %v", err)
	}
	if code == http.StatusNotFound {
		return cveRecord{}, fmt.Errorf("%s is not in the CVE program's records", id)
	}
	if code < 200 || code >= 300 {
		return cveRecord{}, fmt.Errorf("the CVE program's API did not answer: HTTP %d", code)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return cveRecord{}, fmt.Errorf("read the CVE record's JSON: %w", err)
	}
	return cveParseRecord(raw), nil
}

func cveParseRecord(value map[string]any) cveRecord {
	str := func(m map[string]any, key string) string {
		s, _ := m[key].(string)
		return strings.TrimSpace(s)
	}
	containers, _ := value["containers"].(map[string]any)
	cna, _ := containers["cna"].(map[string]any)
	list, _ := cna["affected"].([]any)
	affected := make([]cveAffected, 0, len(list))
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		aff := cveAffected{
			Vendor:        str(entry, "vendor"),
			Product:       str(entry, "product"),
			DefaultStatus: str(entry, "defaultStatus"),
		}
		if vlist, ok := entry["versions"].([]any); ok {
			for _, vitem := range vlist {
				vm, ok := vitem.(map[string]any)
				if !ok {
					continue
				}
				rv := cveRecordVersion{
					Version:         str(vm, "version"),
					Status:          str(vm, "status"),
					LessThan:        str(vm, "lessThan"),
					LessThanOrEqual: str(vm, "lessThanOrEqual"),
					VersionType:     str(vm, "versionType"),
				}
				if rv.VersionType != "git" && rv.Version != "" {
					aff.Versions = append(aff.Versions, rv)
				}
			}
		}
		affected = append(affected, aff)
	}
	return cveRecord{Affected: affected}
}

func cveFetchDebian(id string) (cveDebianTracker, error) {
	body, code, err := cveHTTPGet(fmt.Sprintf("%s/%s", cveDebianBaseURL, id), "linuxmice-cve", 1024*1024, 1)
	if err != nil {
		return cveDebianTracker{}, fmt.Errorf("Debian's tracker did not answer: %v", err)
	}
	if code == http.StatusNotFound {
		return cveDebianTracker{}, fmt.Errorf("%s is not in Debian's tracker", id)
	}
	if code < 200 || code >= 300 {
		return cveDebianTracker{}, fmt.Errorf("Debian's tracker did not answer: HTTP %d", code)
	}
	tracker := cveParseDebian(string(body))
	if len(tracker.Suites) == 0 && len(tracker.Fixes) == 0 {
		return cveDebianTracker{}, fmt.Errorf("Debian's tracker page for %s lists no packages", id)
	}
	return tracker, nil
}

func cveTableRows(html string) [][]string {
	strip := func(cell string) string {
		var b strings.Builder
		tag := false
		for _, r := range cell {
			switch {
			case r == '<':
				tag = true
			case r == '>':
				tag = false
			case !tag:
				b.WriteRune(r)
			}
		}
		s := b.String()
		s = strings.ReplaceAll(s, "&lt;", "<")
		s = strings.ReplaceAll(s, "&gt;", ">")
		s = strings.ReplaceAll(s, "&quot;", "\"")
		s = strings.ReplaceAll(s, "&amp;", "&")
		return strings.TrimSpace(s)
	}
	parts := strings.Split(html, "<tr>")
	var rows [][]string
	for _, row := range parts[1:] {
		row, _, _ = strings.Cut(row, "</tr>")
		cellParts := strings.Split(row, "<td>")
		if len(cellParts) <= 1 {
			continue
		}
		cells := make([]string, 0, len(cellParts)-1)
		for _, cell := range cellParts[1:] {
			cell, _, _ = strings.Cut(cell, "</td>")
			cells = append(cells, strip(cell))
		}
		if len(cells) > 0 {
			rows = append(rows, cells)
		}
	}
	return rows
}

func cveParseDebian(html string) cveDebianTracker {
	var tracker cveDebianTracker
	pkg := ""
	for _, cells := range cveTableRows(html) {
		switch {
		case len(cells) == 4:
			if fields := strings.Fields(cells[0]); len(fields) > 0 {
				pkg = fields[0]
			}
			for _, raw := range strings.Split(cells[1], ",") {
				suite := strings.TrimSpace(raw)
				release, sec := strings.CutSuffix(suite, " (security)")
				tracker.Suites = append(tracker.Suites, cveDebianSuite{
					Package:  pkg,
					Release:  release,
					Security: sec,
					Version:  cells[2],
					Status:   cells[3],
				})
			}
		case len(cells) == 7 && cells[1] == "source":
			rel := cells[2]
			if rel == "(unstable)" {
				rel = "unstable"
			}
			fixed := cells[3]
			switch fixed {
			case "(not affected)":
				fixed = "not-affected"
			case "(unfixed)":
				fixed = ""
			}
			tracker.Fixes = append(tracker.Fixes, CveDebianFix{
				Package:      cells[0],
				Release:      rel,
				FixedVersion: fixed,
				Urgency:      cells[4],
				Origin:       cells[5],
			})
		}
	}
	return tracker
}

// cveServer is one [[server]] entry from attention.toml (including route servers).
type cveServer struct {
	Name  string
	SSH   string
	Route bool
}

func cveWatched() []string {
	path := attentionHome(attentionSettingsFile)
	raw, err := settingsFile("attention", path)
	if err != nil {
		return nil
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil
	}
	list, _ := doc["cve"].([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func cveLoadAllServers() ([]cveServer, error) {
	path := attentionHome(attentionSettingsFile)
	raw, err := settingsFile("attention", path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	list, _ := doc["server"].([]any)
	out := make([]cveServer, 0, len(list))
	for _, item := range list {
		tbl, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := tbl["name"].(string)
		sshAlias, _ := tbl["ssh"].(string)
		route, _ := tbl["route"].(bool)
		if name != "" && sshAlias != "" {
			out = append(out, cveServer{Name: name, SSH: sshAlias, Route: route})
		}
	}
	return out, nil
}

func cvePickServers(all []cveServer, only []string) []cveServer {
	var out []cveServer
	for _, s := range all {
		if len(only) == 0 {
			if !s.Route {
				out = append(out, s)
			}
		} else if slices.Contains(only, s.Name) {
			out = append(out, s)
		}
	}
	return out
}

type cveFleetTarget struct {
	ID      string
	Windows bool
	Machine Machine
}

func cveLoadFleetDevices(config string) (string, []cveFleetTarget, error) {
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return "", nil, fmt.Errorf("read the fleet: %w", err)
	}
	var targets []cveFleetTarget
	for _, m := range machines {
		if m.Kind == "device" {
			targets = append(targets, cveFleetTarget{ID: m.ID, Windows: m.Windows, Machine: m})
		}
	}
	return this, targets, nil
}

func cveProbeDevice(this string, target cveFleetTarget, script string) (string, error) {
	if target.ID == this {
		ctx, cancel := context.WithTimeout(context.Background(), cveTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-c", script)
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil && out.Len() == 0 {
			return "", err
		}
		return out.String(), nil
	}
	return runProbe(target.Machine, this, script, cveTimeout)
}

func cveProbeServer(this string, s cveServer, script string) (string, error) {
	m := Machine{
		ID:   s.Name,
		Kind: "server",
		SSH:  append(aliasSSH(), s.SSH),
	}
	return runProbe(m, this, script, cveTimeout)
}

func cveParseAnswer(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// cveRunDeps invokes this binary as `lmice-go deps ... --format json`.
func cveRunDeps(args []string) (cveDepsReport, error) {
	exe, err := os.Executable()
	if err != nil {
		return cveDepsReport{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cveDepsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Args[0] = "lmice-go"
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return cveDepsReport{}, fmt.Errorf("lmice-go %s timed out", strings.Join(args, " "))
	}
	if err != nil {
		var errDoc struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(stdout.Bytes(), &errDoc) == nil && errDoc.Error.Message != "" {
			return cveDepsReport{}, fmt.Errorf("lmice-go %s: %s", strings.Join(args, " "), errDoc.Error.Message)
		}
		return cveDepsReport{}, fmt.Errorf("lmice-go %s: %s", strings.Join(args, " "), strings.TrimSpace(stderr.String()))
	}
	var report cveDepsReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		return cveDepsReport{}, fmt.Errorf("lmice-go %s: %w", strings.Join(args, " "), err)
	}
	return report, nil
}

type cveDepsKey struct {
	device string
	id     string
}

func cveDepsHits(report cveDepsReport, ids []string) map[cveDepsKey][]cveDepsFinding {
	hits := map[cveDepsKey][]cveDepsFinding{}
	for _, dev := range report.Devices {
		if dev.Status != "ok" {
			continue
		}
		for _, f := range dev.Findings {
			for _, id := range ids {
				if f.Advisory == id || slices.Contains(f.Advisories, id) || slices.Contains(f.Aliases, id) {
					k := cveDepsKey{device: dev.Device, id: id}
					hits[k] = append(hits[k], f)
				}
			}
		}
	}
	return hits
}

func cveDepsLookup(runner cveDepsRunner, ids, only []string) (CveDepsState, map[cveDepsKey][]cveDepsFinding) {
	if runner == nil {
		return CveDepsState{Status: "skipped", Detail: "lmice deps not asked"}, map[cveDepsKey][]cveDepsFinding{}
	}
	args := []string{"deps"}
	if len(only) == 0 {
		args = append(args, "--fleet")
	}
	for _, d := range only {
		args = append(args, "-d", d)
	}
	args = append(args, "--format", "json")
	report, err := runner(args)
	if err != nil {
		return CveDepsState{Status: "error", Detail: err.Error()}, map[cveDepsKey][]cveDepsFinding{}
	}
	return CveDepsState{Status: "ok"}, cveDepsHits(report, ids)
}

func cveDepsPart(f cveDepsFinding, device string) CvePackageVerdict {
	place := ""
	if len(f.Places) == 1 {
		place = " in " + f.Places[0]
	} else if len(f.Places) > 1 {
		place = fmt.Sprintf(" in %s and %d more", f.Places[0], len(f.Places)-1)
	}
	what := fmt.Sprintf("%s %s %s%s", f.Ecosystem, f.Package, f.Version, place)
	fix := f.Fix
	if fix == "" {
		fix = fmt.Sprintf("lmice deps -d %s", device)
	}
	var verdict, detail, outFix string
	if f.Severity == "info" {
		why := "information only to lmice deps (not built into what is installed)"
		if f.Unused != "" {
			why = fmt.Sprintf("marked unused (%s)", f.Unused)
		}
		verdict = "not-affected"
		detail = fmt.Sprintf("%s: %s", what, why)
	} else if f.Fixed == "" {
		verdict = "waiting"
		detail = fmt.Sprintf("%s; no fixed version yet", what)
		outFix = fix
	} else {
		verdict = "update"
		detail = fmt.Sprintf("%s; fixed in %s", what, f.Fixed)
		outFix = fix
	}
	return CvePackageVerdict{
		Package:       f.Package,
		Ecosystem:     f.Ecosystem,
		Installed:     f.Version,
		TrackerStatus: "osv",
		FixedVersion:  f.Fixed,
		Verdict:       verdict,
		Detail:        detail,
		Fix:           outFix,
	}
}

func cveAddDeps(verdict CveDeviceVerdict, found []cveDepsFinding, kernel bool) CveDeviceVerdict {
	if len(found) == 0 {
		return verdict
	}
	if kernel && len(verdict.Packages) == 0 {
		verdict.Packages = append(verdict.Packages, cveKernelPart(verdict))
	}
	start := len(verdict.Packages)
	for _, f := range found {
		verdict.Packages = append(verdict.Packages, cveDepsPart(f, verdict.Device))
	}
	bestIdx := -1
	bestRank := cveRank(verdict.Verdict)
	for i := start; i < len(verdict.Packages); i++ {
		if r := cveRank(verdict.Packages[i].Verdict); r < bestRank {
			bestRank = r
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		worst := verdict.Packages[bestIdx]
		verdict.Package = worst.Package
		verdict.TrackerStatus = worst.TrackerStatus
		verdict.FixedVersion = worst.FixedVersion
		verdict.Verdict = worst.Verdict
		verdict.Detail = worst.Detail
		verdict.Fix = worst.Fix
		verdict.Tracker = "osv"
		verdict.Debian = nil
	}
	return verdict
}

func cveCheck(config string, rawIDs, only []string, deps cveDepsRunner) (CveReport, error) {
	ids := make([]string, 0, len(rawIDs))
	for _, id := range rawIDs {
		ids = append(ids, strings.ToUpper(strings.TrimSpace(id)))
	}
	if len(ids) == 0 {
		return CveReport{}, errors.New(`name a CVE (lmice cve CVE-2026-98432), or list the ones to watch as cve = ["CVE-…"] in ~/.config/linuxmice/attention.toml`)
	}
	for _, id := range ids {
		if !cveValidID(id) {
			return CveReport{}, fmt.Errorf("%s: a CVE id looks like CVE-YYYY-NNNNN", id)
		}
	}
	this, allDevices, err := cveLoadFleetFn(config)
	if err != nil {
		return CveReport{}, err
	}
	var targets []cveFleetTarget
	for _, d := range allDevices {
		if len(only) == 0 || slices.Contains(only, d.ID) {
			targets = append(targets, d)
		}
	}
	allServers, err := cveLoadServersFn()
	if err != nil {
		return CveReport{}, err
	}
	servers := cvePickServers(allServers, only)
	for _, name := range only {
		known := slices.ContainsFunc(targets, func(t cveFleetTarget) bool { return t.ID == name }) ||
			slices.ContainsFunc(servers, func(s cveServer) bool { return s.Name == name })
		if !known {
			return CveReport{}, fmt.Errorf("%s is not a fleet device or a server (lmice servers lists the servers)", name)
		}
	}

	// Start deps lookup in background.
	type depsRes struct {
		state CveDepsState
		hits  map[cveDepsKey][]cveDepsFinding
	}
	depsCh := make(chan depsRes, 1)
	go func() {
		st, h := cveDepsLookup(deps, ids, only)
		depsCh <- depsRes{st, h}
	}()

	// Fetch Ubuntu, Debian, and CVE record for every id concurrently.
	type trackerRes struct {
		ubuntu    cveTracker
		ubuntuErr error
		debian    cveDebianTracker
		debianErr error
		record    cveRecord
		recordErr error
	}
	fetched := make([]trackerRes, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(3)
		go func(i int, id string) {
			defer wg.Done()
			fetched[i].ubuntu, fetched[i].ubuntuErr = cveFetchUbuntuFn(id)
		}(i, id)
		go func(i int, id string) {
			defer wg.Done()
			fetched[i].debian, fetched[i].debianErr = cveFetchDebianFn(id)
		}(i, id)
		go func(i int, id string) {
			defer wg.Done()
			fetched[i].record, fetched[i].recordErr = cveFetchRecordFn(id)
		}(i, id)
	}
	wg.Wait()

	// Collect wanted pacman products and Debian/Ubuntu system packages.
	pacSet := map[string]bool{}
	for _, f := range fetched {
		if f.recordErr != nil {
			continue
		}
		for _, entry := range f.record.Affected {
			if !cveIsKernelEntry(entry) {
				name := strings.ToLower(entry.Product)
				if cveValidPackage(name) {
					pacSet[name] = true
				}
			}
		}
	}
	pacmanWanted := make([]string, 0, len(pacSet))
	for n := range pacSet {
		pacmanWanted = append(pacmanWanted, n)
	}
	sort.Strings(pacmanWanted)

	type idPackages struct {
		system   []string
		language []string
	}
	namedPerID := make([]idPackages, len(ids))
	wantedSet := map[string]bool{}
	for i, f := range fetched {
		var u, d cveNamedSet
		if f.ubuntuErr == nil {
			u = cveUbuntuNamed(f.ubuntu)
		}
		if f.debianErr == nil {
			d = cveDebianNamed(f.debian)
		}
		sys := cveSortedUnion(u.System, d.System)
		lang := cveSortedUnion(u.Language, d.Language)
		namedPerID[i] = idPackages{system: sys, language: lang}
		for _, p := range sys {
			wantedSet[p] = true
		}
	}
	wanted := make([]string, 0, len(wantedSet))
	for p := range wantedSet {
		wanted = append(wanted, p)
	}
	sort.Strings(wanted)

	script := cveProbeScript(wanted, pacmanWanted)

	type probeAnswer struct {
		device string
		kind   string
		values map[string]string
		err    string
	}
	answers := make([]probeAnswer, len(targets)+len(servers))
	var pwg sync.WaitGroup
	for i, t := range targets {
		pwg.Add(1)
		go func(i int, t cveFleetTarget) {
			defer pwg.Done()
			if t.Windows {
				answers[i] = probeAnswer{device: t.ID, kind: "device", values: map[string]string{"os": "Windows"}}
				return
			}
			out, err := cveProbeDeviceFn(this, t, script)
			if err != nil {
				answers[i] = probeAnswer{device: t.ID, kind: "device", err: err.Error()}
				return
			}
			answers[i] = probeAnswer{device: t.ID, kind: "device", values: cveParseAnswer(out)}
		}(i, t)
	}
	for i, s := range servers {
		idx := len(targets) + i
		pwg.Add(1)
		go func(idx int, s cveServer) {
			defer pwg.Done()
			out, err := cveProbeServerFn(this, s, script)
			if err != nil {
				answers[idx] = probeAnswer{device: s.Name, kind: "server", err: err.Error()}
				return
			}
			answers[idx] = probeAnswer{device: s.Name, kind: "server", values: cveParseAnswer(out)}
		}(idx, s)
	}
	pwg.Wait()

	needsDebian, needsRecord, needsUbuntu := false, false, false
	for _, a := range answers {
		if a.err != "" {
			continue
		}
		if cveDebianRelease(a.values) != "" {
			needsDebian = true
		}
		if cveArchFamily(a.values) != "" {
			needsRecord = true
		}
		if cveArchFamily(a.values) == "" && cveDebianRelease(a.values) == "" {
			needsUbuntu = true
		}
	}

	dr := <-depsCh

	advisories := make([]CveAdvisory, 0, len(ids))
	for i, id := range ids {
		f := fetched[i]
		pkgs := namedPerID[i].system
		if pkgs == nil {
			pkgs = []string{}
		}
		langs := namedPerID[i].language
		if langs == nil {
			langs = []string{}
		}
		adv := CveAdvisory{
			ID:               id,
			URL:              fmt.Sprintf("https://ubuntu.com/security/%s", id),
			Debian:           CveDebianAdvisory{URL: fmt.Sprintf("%s/%s", cveDebianTrackerURL, id), Fixes: []CveDebianFix{}},
			Record:           CveRecordState{URL: fmt.Sprintf("%s/%s", cveRecordAPI, id)},
			Packages:         pkgs,
			LanguagePackages: langs,
			Devices:          []CveDeviceVerdict{},
			Findings:         []CveFinding{},
		}
		if f.recordErr == nil {
			adv.Record.Status = "ok"
		} else {
			adv.Record.Status = "error"
			adv.Record.Detail = f.recordErr.Error()
		}
		if f.debianErr == nil {
			adv.Debian.Status = "ok"
			candidates := append([]string{"linux"}, adv.Packages...)
			for _, pkg := range candidates {
				if stable := cveDebianStable(f.debian, pkg); stable != "" {
					adv.Debian.Stable = stable
					break
				}
			}
			if f.debian.Fixes != nil {
				adv.Debian.Fixes = f.debian.Fixes
			}
		} else {
			adv.Debian.Status = "error"
			adv.Debian.Detail = f.debianErr.Error()
		}

		var tracker cveTracker
		switch {
		case f.ubuntuErr == nil && (adv.Debian.Status == "ok" || !needsDebian) && (adv.Record.Status == "ok" || !needsRecord):
			tracker = f.ubuntu
		case f.ubuntuErr == nil:
			adv.Status = "error"
			if adv.Debian.Status == "ok" || !needsDebian {
				adv.Detail = adv.Record.Detail
			} else {
				adv.Detail = adv.Debian.Detail
			}
			advisories = append(advisories, adv)
			continue
		case !needsUbuntu && needsRecord && adv.Record.Status == "ok":
			tracker = cveTracker{}
		default:
			adv.Status = "error"
			adv.Detail = f.ubuntuErr.Error()
			advisories = append(advisories, adv)
			continue
		}

		if f.debianErr == nil {
			d := f.debian
			tracker.Debian = &d
		}
		if f.recordErr == nil {
			r := f.record
			tracker.Record = &r
		}
		adv.Status = "ok"
		adv.Priority = tracker.Priority
		adv.CVSS3 = tracker.CVSS3
		adv.Published = tracker.Published
		adv.Updated = tracker.Updated
		adv.Summary = tracker.Summary

		for _, a := range answers {
			base := CveDeviceVerdict{
				Device:   a.device,
				Kind:     a.kind,
				Packages: []CvePackageVerdict{},
			}
			var judged CveDeviceVerdict
			switch {
			case a.err != "":
				base.Verdict = "offline"
				base.Detail = a.err
				judged = base
			case a.values["os"] == "Windows":
				base.OS = "Windows"
				base.Verdict = "no-tracker"
				if len(adv.Packages) == 0 {
					base.Detail = "Windows: not a Linux kernel; Windows Update applies"
				} else {
					base.Detail = "Windows: not Ubuntu or Debian; Windows Update applies"
				}
				judged = base
			default:
				judged = cveJudge(tracker, base, a.values)
				if a.values["harden"] == "on" {
					when := "on until a reboot"
					if a.values["harden_boot"] == "enabled" {
						when = "on, at boot"
					}
					judged.Hardened = fmt.Sprintf("%s (%s)", when, cveHardenRules(a.values["harden6"] == "on"))
				}
			}
			if judged.Packages == nil {
				judged.Packages = []CvePackageVerdict{}
			}
			adv.Devices = append(adv.Devices, judged)
		}

		adv.Deps = dr.state
		kernel := len(adv.Packages) == 0
		for j := range adv.Devices {
			hits := dr.hits[cveDepsKey{device: adv.Devices[j].Device, id: id}]
			adv.Devices[j] = cveAddDeps(adv.Devices[j], hits, kernel)
		}
		adv.Findings = cveFindings(adv)
		adv.Detail = cveSummarize(adv)
		advisories = append(advisories, adv)
	}
	return CveReport{SchemaVersion: cveSchema, Advisories: advisories}, nil
}

func cveSortedUnion(a, b []string) []string {
	set := map[string]bool{}
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		set[s] = true
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func cveFindings(advisory CveAdvisory) []CveFinding {
	found := []CveFinding{}
	for _, d := range advisory.Devices {
		kernel := cveKernelDecided(d)
		var code, severity string
		switch d.Verdict {
		case "update":
			code, severity = "update", "warn"
		case "reboot":
			code, severity = "reboot", "warn"
		case "ignored":
			code, severity = "ignored", "warn"
		case "waiting":
			code = "waiting"
			if d.Hardened == "" || !kernel {
				severity = "warn"
			} else {
				severity = "info"
			}
		case "unknown":
			code, severity = "unknown", "info"
		default:
			continue
		}
		var text, fix string
		switch {
		case !kernel:
			text = fmt.Sprintf("%s: %s", advisory.ID, d.Detail)
			fix = d.Fix
		case d.Verdict == "waiting" && d.Hardened == "":
			text = fmt.Sprintf("%s: %s; nothing in front of it", advisory.ID, d.Detail)
			fix = fmt.Sprintf("until then, for a bug in IPv4 options handling: lmice harden apply --device %s; %s", d.Device, d.Fix)
		case d.Verdict == "waiting":
			text = fmt.Sprintf("%s: %s; lmice harden %s", advisory.ID, d.Detail, d.Hardened)
			fix = d.Fix
		default:
			text = fmt.Sprintf("%s: %s", advisory.ID, d.Detail)
			fix = d.Fix
		}
		if ahead := cveDebianAhead(d); ahead != "" {
			text = fmt.Sprintf("%s; %s", text, ahead)
		}
		found = append(found, CveFinding{
			Device:   d.Device,
			Code:     code,
			Severity: severity,
			Text:     text,
			Fix:      fix,
		})
	}
	return found
}

func cveSummarize(advisory CveAdvisory) string {
	order := [][2]string{
		{"update", "can update"},
		{"reboot", "need a restart"},
		{"waiting", "wait for a fix"},
		{"ignored", "get no fix"},
		{"fixed", "fixed"},
		{"not-affected", "not affected"},
		{"no-tracker", "without a tracker here"},
		{"unknown", "unclear"},
		{"offline", "offline"},
	}
	var parts []string
	for _, pair := range order {
		n := 0
		for _, d := range advisory.Devices {
			if d.Verdict == pair[0] {
				n++
			}
		}
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, pair[1]))
		}
	}
	if len(parts) == 0 {
		return "no devices"
	}
	summary := strings.Join(parts, ", ")
	var aheadDevs []string
	aheadText := ""
	for _, d := range advisory.Devices {
		if text := cveDebianAhead(d); text != "" {
			if aheadText == "" {
				aheadText = text
			}
			aheadDevs = append(aheadDevs, d.Device)
		}
	}
	if aheadText != "" {
		summary += fmt.Sprintf("; %s, which Ubuntu has not for %s", aheadText, strings.Join(aheadDevs, ", "))
	}
	return summary
}

func cveDebianLine(debian CveDebianAdvisory) string {
	if debian.Status != "ok" {
		return fmt.Sprintf("Debian: %s", debian.Detail)
	}
	fixes := make([]string, 0, len(debian.Fixes))
	for _, fix := range debian.Fixes {
		ver := fix.FixedVersion
		switch {
		case ver == "" && fix.Urgency == "end-of-life":
			ver = "end of life"
		case ver == "":
			ver = "unfixed"
		case ver == "not-affected":
			ver = "not affected"
		}
		origin := ""
		if fix.Origin != "" {
			origin = fmt.Sprintf(" (%s)", fix.Origin)
		}
		fixes = append(fixes, fmt.Sprintf("%s %s %s%s", fix.Package, fix.Release, ver, origin))
	}
	stable := ""
	if debian.Stable != "" {
		stable = fmt.Sprintf(" (stable: %s)", debian.Stable)
	}
	body := "no fixed versions listed"
	if len(fixes) > 0 {
		body = strings.Join(fixes, ", ")
	}
	return fmt.Sprintf("Debian%s: %s", stable, body)
}

func cveDebianCell(side *CveDebianSide) string {
	if side == nil {
		return "-"
	}
	if side.Status == "fixed" {
		return fmt.Sprintf("%s: fixed %s", side.Release, side.FixedVersion)
	}
	return fmt.Sprintf("%s: %s", side.Release, side.Status)
}

type cveRow struct {
	device    string
	verdict   string
	installed string
	pkg       string
	debian    string
	detail    string
}

func cveDetailCell(detail, fix, hardened string) string {
	harden := "lmice harden " + hardened
	switch {
	case fix == "" && hardened == "":
		return detail
	case fix != "" && hardened == "":
		return fmt.Sprintf("%s → %s", detail, fix)
	case fix == "" && hardened != "":
		return fmt.Sprintf("%s; %s", detail, harden)
	default:
		return fmt.Sprintf("%s → %s; %s", detail, fix, harden)
	}
}

func cveRows(advisory CveAdvisory) []cveRow {
	var rows []cveRow
	for _, d := range advisory.Devices {
		if len(d.Packages) == 0 {
			inst := "-"
			if len(advisory.Packages) == 0 && d.Kernel != "" {
				inst = d.Kernel
			}
			pkg := "-"
			if d.Package != "" {
				pkg = fmt.Sprintf("%s (%s)", d.Package, d.Release)
			}
			rows = append(rows, cveRow{
				device:    d.Device,
				verdict:   d.Verdict,
				installed: inst,
				pkg:       pkg,
				debian:    cveDebianCell(d.Debian),
				detail:    cveDetailCell(d.Detail, d.Fix, d.Hardened),
			})
			continue
		}
		for _, part := range d.Packages {
			kernel := part.Binary == "" && part.Ecosystem == ""
			var inst string
			switch {
			case part.Ecosystem != "":
				inst = fmt.Sprintf("%s %s", part.Package, part.Installed)
			case kernel:
				inst = part.Installed
			default:
				inst = fmt.Sprintf("%s %s", part.Binary, part.Installed)
			}
			var pkg string
			switch {
			case part.Ecosystem != "":
				pkg = fmt.Sprintf("%s (%s)", part.Package, part.Ecosystem)
			case part.Package == "":
				pkg = "-"
			default:
				pkg = fmt.Sprintf("%s (%s)", part.Package, d.Release)
			}
			hardened := ""
			if kernel {
				hardened = d.Hardened
			}
			rows = append(rows, cveRow{
				device:    d.Device,
				verdict:   part.Verdict,
				installed: inst,
				pkg:       pkg,
				debian:    cveDebianCell(part.Debian),
				detail:    cveDetailCell(part.Detail, part.Fix, hardened),
			})
		}
	}
	return rows
}

func cvePad(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func cveText(report CveReport) string {
	var out strings.Builder
	for _, adv := range report.Advisories {
		if adv.Status != "ok" {
			fmt.Fprintf(&out, "%s: %s\n", adv.ID, adv.Detail)
			continue
		}
		cvss := ""
		if adv.CVSS3 != nil {
			cvss = fmt.Sprintf("CVSS %g, ", *adv.CVSS3)
		}
		fmt.Fprintf(&out, "%s (%spriority %s, published %s, tracker updated %s): %s\n  %s\n  %s\n",
			adv.ID, cvss, adv.Priority, adv.Published, adv.Updated, adv.Summary, adv.Detail, cveDebianLine(adv.Debian))
		if len(adv.LanguagePackages) > 0 {
			extra := ""
			if adv.Deps.Status == "ok" {
				extra = ", and what it finds is in the lines below"
			}
			fmt.Fprintf(&out, "  Not judged against the distribution here: %s (language packages; an app's own copies are lmice deps', OSV%s)\n",
				strings.Join(adv.LanguagePackages, ", "), extra)
		}
		if adv.Deps.Status == "error" {
			fmt.Fprintf(&out, "  lmice deps: %s\n", adv.Deps.Detail)
		}
		rows := cveRows(adv)
		devW, instW, pkgW, debW := 6, 28, 22, 24
		for _, r := range rows {
			devW = max(devW, utf8.RuneCountInString(r.device))
			instW = max(instW, utf8.RuneCountInString(r.installed))
			pkgW = max(pkgW, utf8.RuneCountInString(r.pkg))
			debW = max(debW, utf8.RuneCountInString(r.debian))
		}
		third := "kernel"
		if len(adv.Packages) > 0 {
			third = "installed"
		} else {
			for _, d := range adv.Devices {
				if len(d.Packages) > 0 {
					third = "installed"
					break
				}
			}
		}
		fmt.Fprintf(&out, "  %s  %s  %s  %s  %s  %s\n",
			cvePad("device", devW), cvePad("verdict", 12), cvePad(third, instW), cvePad("package", pkgW), cvePad("debian", debW), "detail")
		for _, r := range rows {
			fmt.Fprintf(&out, "  %s  %s  %s  %s  %s  %s\n",
				cvePad(r.device, devW), cvePad(r.verdict, 12), cvePad(r.installed, instW), cvePad(r.pkg, pkgW), cvePad(r.debian, debW), r.detail)
		}
		fmt.Fprintf(&out, "  %s\n  %s\n", adv.URL, adv.Debian.URL)
		for _, d := range adv.Devices {
			if d.Tracker == "cve-record" {
				fmt.Fprintf(&out, "  %s\n", adv.Record.URL)
				break
			}
		}
	}
	return strings.TrimRight(out.String(), "\n")
}

func runCve(opts cli.Options, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice cve reads the whole fleet by default; use -d DEVICE to narrow it (lmice cve --help)")
	}
	noDeps := false
	var ids []string
	for _, arg := range opts.Rest {
		switch {
		case arg == "--no-deps":
			noDeps = true
		case strings.HasPrefix(arg, "-"):
			return cli.UsageError(fmt.Sprintf("lmice cve: unexpected %q (lmice cve --help)", arg))
		default:
			ids = append(ids, arg)
		}
	}
	if len(ids) == 0 {
		ids = cveWatched()
	}
	var runner cveDepsRunner
	if !noDeps {
		runner = cveRunDepsFunc
	}
	report, err := cveCheck(opts.Config, ids, opts.Devices, runner)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, cveText(report))
	return err
}
