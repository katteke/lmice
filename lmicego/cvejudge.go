package main

// Pure CVE verdict logic for Ubuntu, Debian, and Arch/Omarchy devices:
// version comparison (dpkg and kernel numbers), tracker package selection,
// apt-cache pin detection, and CVE JSON 5 range matching.

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

type cvePackageStatus struct {
	Status  string
	Version string
}

type cveTracker struct {
	Priority  string
	CVSS3     *float64
	Published string
	Updated   string
	Summary   string
	Packages  map[string]map[string]cvePackageStatus
	Debian    *cveDebianTracker
	Record    *cveRecord
}

type cveRecord struct {
	Affected []cveAffected
}

type cveAffected struct {
	Vendor        string
	Product       string
	DefaultStatus string
	Versions      []cveRecordVersion
}

type cveRecordVersion struct {
	Version         string
	Status          string
	LessThan        string
	LessThanOrEqual string
	VersionType     string
}

type cveDebianTracker struct {
	Suites []cveDebianSuite
	Fixes  []CveDebianFix
}

type cveDebianSuite struct {
	Package  string
	Release  string
	Security bool
	Version  string
	Status   string
}

type cveKernel struct {
	Series  string
	ABI     uint64
	Flavour string
}

type cveNamedSet struct {
	Kernel   bool
	System   []string
	Language []string
}

func cveValidPackage(name string) bool {
	if len(name) == 0 || len(name) > 100 {
		return false
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := range len(name) {
		b := name[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '-' || b == '.') {
			return false
		}
	}
	return true
}

func cveIsKernel(pkg string) bool {
	return pkg == "linux" || (strings.HasPrefix(pkg, "linux-") && pkg != "linux-firmware")
}

func cveIsLanguage(pkg string) bool {
	if pkg == "nodejs" {
		return true
	}
	for _, prefix := range []string{"node-", "python-", "ruby-", "golang-", "rust-", "php-"} {
		if strings.HasPrefix(pkg, prefix) {
			return true
		}
	}
	return false
}

func cveNamed(names []string) cveNamedSet {
	seen := map[string]bool{}
	unique := make([]string, 0, len(names))
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			unique = append(unique, n)
		}
	}
	sort.Strings(unique)
	var out cveNamedSet
	for _, n := range unique {
		switch {
		case cveIsKernel(n):
			out.Kernel = true
		case cveIsLanguage(n):
			out.Language = append(out.Language, n)
		case cveValidPackage(n):
			out.System = append(out.System, n)
		}
	}
	return out
}

func cveUbuntuNamed(t cveTracker) cveNamedSet {
	names := make([]string, 0, len(t.Packages))
	for k := range t.Packages {
		names = append(names, k)
	}
	return cveNamed(names)
}

func cveDebianNamed(d cveDebianTracker) cveNamedSet {
	names := make([]string, 0, len(d.Suites)+len(d.Fixes))
	for _, s := range d.Suites {
		names = append(names, s.Package)
	}
	for _, f := range d.Fixes {
		names = append(names, f.Package)
	}
	return cveNamed(names)
}

func cveParseKernel(release string) (cveKernel, bool) {
	version, rest, ok := strings.Cut(release, "-")
	if !ok {
		return cveKernel{}, false
	}
	nums := strings.Split(version, ".")
	if len(nums) < 2 {
		return cveKernel{}, false
	}
	series := nums[0] + "." + nums[1]
	abiStr, flavour, ok := strings.Cut(rest, "-")
	if !ok || flavour == "" {
		return cveKernel{}, false
	}
	abi, err := strconv.ParseUint(abiStr, 10, 64)
	if err != nil {
		return cveKernel{}, false
	}
	for i := range len(flavour) {
		b := flavour[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-') {
			return cveKernel{}, false
		}
	}
	return cveKernel{Series: series, ABI: abi, Flavour: flavour}, true
}

func cveParseFixed(version string) (string, uint64, bool) {
	upstream, rest, ok := strings.Cut(version, "-")
	if !ok {
		return "", 0, false
	}
	nums := strings.Split(upstream, ".")
	if len(nums) < 2 {
		return "", 0, false
	}
	series := nums[0] + "." + nums[1]
	abiPart := rest
	if idx := strings.IndexAny(rest, ".~"); idx >= 0 {
		abiPart = rest[:idx]
	}
	abi, err := strconv.ParseUint(abiPart, 10, 64)
	if err != nil {
		return "", 0, false
	}
	return series, abi, true
}

func cvePickPackage(t cveTracker, release string, k cveKernel) (string, cvePackageStatus, bool) {
	base := "linux"
	if k.Flavour != "generic" {
		first, _, _ := strings.Cut(k.Flavour, "-")
		if first == "" {
			first = "generic"
		}
		base = "linux-" + first
	}
	lookup := func(name string) (cvePackageStatus, bool) {
		rels, ok := t.Packages[name]
		if !ok {
			return cvePackageStatus{}, false
		}
		st, ok := rels[release]
		if !ok || st.Status == "DNE" {
			return cvePackageStatus{}, false
		}
		return st, true
	}
	for _, name := range []string{base + "-hwe-" + k.Series, base + "-" + k.Series} {
		if st, ok := lookup(name); ok {
			return name, st, true
		}
	}
	st, ok := lookup(base)
	if !ok {
		return "", cvePackageStatus{}, false
	}
	if series, _, ok := cveParseFixed(st.Version); ok && series != k.Series {
		return "", cvePackageStatus{}, false
	}
	return base, st, true
}

func cveDebianStable(d cveDebianTracker, pkg string) string {
	for i := len(d.Suites) - 1; i >= 0; i-- {
		if d.Suites[i].Package == pkg && d.Suites[i].Security {
			return d.Suites[i].Release
		}
	}
	for i := len(d.Fixes) - 1; i >= 0; i-- {
		if d.Fixes[i].Package == pkg && d.Fixes[i].Release != "unstable" {
			return d.Fixes[i].Release
		}
	}
	return ""
}

func cveDebianSide(d cveDebianTracker, pkg, release string) CveDebianSide {
	side := CveDebianSide{Release: release, Package: pkg}
	var suites []cveDebianSuite
	for _, s := range d.Suites {
		if s.Package == pkg && s.Release == release {
			suites = append(suites, s)
		}
	}
	if len(suites) == 0 {
		side.Status = "absent"
		return side
	}
	findFix := func(name string) *CveDebianFix {
		for i := range d.Fixes {
			if d.Fixes[i].Package == pkg && d.Fixes[i].Release == name {
				return &d.Fixes[i]
			}
		}
		return nil
	}
	own, unstable := findFix(release), findFix("unstable")
	fixVer := func(f *CveDebianFix) string {
		if f == nil || f.FixedVersion == "" || f.FixedVersion == "not-affected" {
			return ""
		}
		return f.FixedVersion
	}
	if own != nil {
		side.Origin = own.Origin
	}
	shipped := suites[0].Version
	for _, s := range suites[1:] {
		if cveDpkgCmp(s.Version, shipped) > 0 {
			shipped = s.Version
		}
	}
	side.Shipped = shipped

	hasFixed := false
	lowestFixed := ""
	hasUndet := false
	for _, s := range suites {
		if s.Status == "fixed" {
			if !hasFixed || cveDpkgCmp(s.Version, lowestFixed) < 0 {
				lowestFixed = s.Version
				hasFixed = true
			}
		}
		if s.Status == "undetermined" {
			hasUndet = true
		}
	}
	primary := own
	if primary == nil {
		primary = unstable
	}
	switch {
	case primary != nil && primary.FixedVersion == "not-affected":
		side.Status = "not-affected"
	case hasFixed:
		fv := fixVer(own)
		if fv == "" {
			fv = fixVer(unstable)
		}
		if fv == "" {
			fv = lowestFixed
		}
		side.FixedVersion = fv
		side.Status = "fixed"
	case own != nil && own.Urgency == "end-of-life":
		side.Status = "end-of-life"
	case hasUndet:
		side.Status = "undetermined"
	default:
		side.Status = "vulnerable"
	}
	return side
}

// cveDpkgCmp compares two Debian package versions per deb-version(7).
func cveDpkgCmp(a, b string) int {
	split := func(v string) (uint64, string, string) {
		var epoch uint64
		rest := v
		if ep, after, ok := strings.Cut(v, ":"); ok && ep != "" {
			allDigits := true
			for i := range len(ep) {
				if ep[i] < '0' || ep[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				epoch, _ = strconv.ParseUint(ep, 10, 64)
				rest = after
			}
		}
		upstream, rev := rest, ""
		if idx := strings.LastIndexByte(rest, '-'); idx >= 0 {
			upstream, rev = rest[:idx], rest[idx+1:]
		}
		return epoch, upstream, rev
	}
	isDigit := func(s string, k int) bool {
		return k < len(s) && s[k] >= '0' && s[k] <= '9'
	}
	order := func(s string, k int) int {
		if k >= len(s) {
			return 0
		}
		c := s[k]
		switch {
		case c == '~':
			return -1
		case c >= '0' && c <= '9':
			return 0
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			return int(c)
		default:
			return int(c) + 256
		}
	}
	cmpPart := func(x, y string) int {
		i, j := 0, 0
		for i < len(x) || j < len(y) {
			for (i < len(x) && !isDigit(x, i)) || (j < len(y) && !isDigit(y, j)) {
				ox, oy := order(x, i), order(y, j)
				if ox < oy {
					return -1
				}
				if ox > oy {
					return 1
				}
				i++
				j++
			}
			for i < len(x) && x[i] == '0' {
				i++
			}
			for j < len(y) && y[j] == '0' {
				j++
			}
			first := 0
			for isDigit(x, i) && isDigit(y, j) {
				if first == 0 {
					if x[i] < y[j] {
						first = -1
					} else if x[i] > y[j] {
						first = 1
					}
				}
				i++
				j++
			}
			if isDigit(x, i) {
				return 1
			}
			if isDigit(y, j) {
				return -1
			}
			if first != 0 {
				return first
			}
		}
		return 0
	}
	ea, ua, ra := split(a)
	eb, ub, rb := split(b)
	if ea < eb {
		return -1
	}
	if ea > eb {
		return 1
	}
	if c := cmpPart(ua, ub); c != 0 {
		return c
	}
	return cmpPart(ra, rb)
}

func cveSeriesOf(version string) string {
	parts := strings.FieldsFunc(version, func(r rune) bool {
		return r == '.' || r == '-' || r == '+' || r == '~'
	})
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return strings.Join(parts, ".")
}

func cveDebianRelease(answer map[string]string) string {
	if d := answer["debian"]; d != "" {
		return d
	}
	if answer["id"] == "debian" {
		return answer["codename"]
	}
	return ""
}

func cveDebianBuild(build string) string {
	_, rest, ok := strings.Cut(build, "Debian ")
	if !ok {
		return ""
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 || fields[0] == "" || fields[0][0] < '0' || fields[0][0] > '9' {
		return ""
	}
	return fields[0]
}

func cveFixes(v CveDeviceVerdict) (string, string) {
	if v.Kind == "server" {
		return fmt.Sprintf("lmice servers update -d %s", v.Device), fmt.Sprintf("lmice servers reboot -d %s", v.Device)
	}
	return fmt.Sprintf("lmice fleet exec %s -- 'sudo apt update && sudo apt upgrade'", v.Device), fmt.Sprintf("restart %s", v.Device)
}

func cveRank(verdict string) int {
	switch verdict {
	case "update":
		return 0
	case "reboot":
		return 1
	case "ignored":
		return 2
	case "waiting":
		return 3
	case "no-tracker":
		return 5
	case "fixed":
		return 6
	case "not-affected":
		return 7
	default:
		return 4
	}
}

type cveBinVersion struct {
	binary  string
	version string
}

func cveInstalledSources(answer map[string]string) map[string][]cveBinVersion {
	out := map[string][]cveBinVersion{}
	for k, v := range answer {
		bin, ok := strings.CutPrefix(k, "deb:")
		if !ok {
			continue
		}
		if src, ver, has := strings.Cut(v, " "); has {
			out[src] = append(out[src], cveBinVersion{binary: bin, version: strings.TrimSpace(ver)})
		}
	}
	return out
}

func cveJudge(tracker cveTracker, verdict CveDeviceVerdict, answer map[string]string) CveDeviceVerdict {
	verdict.OS = answer["os"]
	verdict.Kernel = answer["kernel"]
	verdict.Release = answer["codename"]
	verdict.Installed = answer["installed"]
	if id := cveArchFamily(answer); id != "" {
		return cveJudgeArch(tracker, verdict, answer, id)
	}
	debRel := cveDebianRelease(answer)
	side := "Ubuntu"
	var names cveNamedSet
	if debRel != "" {
		side = "Debian"
		if tracker.Debian != nil {
			names = cveDebianNamed(*tracker.Debian)
		}
	} else {
		names = cveUbuntuNamed(tracker)
	}
	if len(names.System) == 0 && (names.Kernel || len(names.Language) == 0) {
		return cveJudgeKernel(tracker, verdict, answer)
	}
	var kernel *CveDeviceVerdict
	if names.Kernel {
		k := cveJudgeKernel(tracker, verdict, answer)
		kernel = &k
	}
	if verdict.OS == "Darwin" {
		verdict.Verdict = "no-tracker"
		verdict.Detail = "macOS: not Ubuntu or Debian; Apple's updates apply"
		return verdict
	}
	if debRel != "" {
		verdict.Release = debRel
	} else if verdict.Release == "" {
		pretty := answer["pretty"]
		if pretty == "" {
			pretty = answer["id"]
		}
		verdict.Verdict = "no-tracker"
		verdict.Detail = fmt.Sprintf("%s: neither Ubuntu- nor Debian-based; no tracker for it here yet", pretty)
		return verdict
	}
	verdict.Tracker = strings.ToLower(side)
	updateFix, _ := cveFixes(verdict)
	var parts []CvePackageVerdict
	if kernel != nil {
		parts = append(parts, cveKernelPart(*kernel))
	}
	installed := cveInstalledSources(answer)
	for _, pkg := range names.System {
		bins := installed[pkg]
		if len(bins) == 0 {
			continue
		}
		lowest := bins[0]
		for _, b := range bins[1:] {
			c := cveDpkgCmp(b.version, lowest.version)
			if c < 0 || (c == 0 && b.binary < lowest.binary) {
				lowest = b
			}
		}
		found := cveInstalled{
			pkg:       pkg,
			binary:    lowest.binary,
			version:   lowest.version,
			release:   verdict.Release,
			updateFix: updateFix,
			policy:    answer["debpolicy:"+lowest.binary],
			device:    verdict.Device,
			server:    verdict.Kind == "server",
		}
		if side == "Debian" {
			parts = append(parts, cveJudgeDebianPackage(tracker.Debian, found))
		} else {
			parts = append(parts, cveJudgeUbuntuPackage(tracker, found))
		}
	}
	if len(parts) == 0 {
		verdict.Verdict = "not-affected"
		verdict.Detail = cveNoneInstalled(tracker, names, side, verdict.Release)
		return verdict
	}
	worstIdx := 0
	for i := 1; i < len(parts); i++ {
		if cveRank(parts[i].Verdict) < cveRank(parts[worstIdx].Verdict) {
			worstIdx = i
		}
	}
	if kernel != nil && worstIdx == 0 {
		out := *kernel
		out.Packages = parts
		return out
	}
	worst := parts[worstIdx]
	verdict.Package = worst.Package
	verdict.TrackerStatus = worst.TrackerStatus
	verdict.FixedVersion = worst.FixedVersion
	verdict.Verdict = worst.Verdict
	verdict.Detail = worst.Detail
	verdict.Fix = worst.Fix
	verdict.Debian = worst.Debian
	verdict.Packages = parts
	return verdict
}

func cveKernelPart(k CveDeviceVerdict) CvePackageVerdict {
	return CvePackageVerdict{
		Package:       k.Package,
		Installed:     k.Kernel,
		TrackerStatus: k.TrackerStatus,
		FixedVersion:  k.FixedVersion,
		Verdict:       k.Verdict,
		Detail:        k.Detail,
		Fix:           k.Fix,
		Debian:        k.Debian,
	}
}

func cveKernelDecided(d CveDeviceVerdict) bool {
	if len(d.Packages) == 0 {
		return true
	}
	for _, p := range d.Packages {
		if p.Binary == "" && p.Ecosystem == "" && p.Package == d.Package && p.Verdict == d.Verdict {
			return true
		}
	}
	return false
}

type cveInstalled struct {
	pkg       string
	binary    string
	version   string
	release   string
	updateFix string
	policy    string
	device    string
	server    bool
}

func cvePinnedOut(found cveInstalled, fixed string) (string, string, bool) {
	words := strings.Fields(found.policy)
	if len(words) == 0 {
		return "", "", false
	}
	candidate := words[0]
	if cveDpkgCmp(candidate, fixed) >= 0 {
		return "", "", false
	}
	type verPrio struct {
		ver  string
		prio string
	}
	var published []verPrio
	for _, w := range words[1:] {
		if idx := strings.LastIndexByte(w, '@'); idx >= 0 {
			published = append(published, verPrio{ver: w[:idx], prio: w[idx+1:]})
		}
	}
	var best *verPrio
	for i := range published {
		if cveDpkgCmp(published[i].ver, fixed) >= 0 {
			if best == nil || cveDpkgCmp(published[i].ver, best.ver) > 0 {
				best = &published[i]
			}
		}
	}
	if best == nil {
		return "", "", false
	}
	for i := range len(best.ver) {
		b := best.ver[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("+-.~:", b) >= 0) {
			return "", "", false
		}
	}
	for i := range len(found.binary) {
		b := found.binary[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("+-.:", b) >= 0) {
			return "", "", false
		}
	}
	candPrio := "?"
	for _, p := range published {
		if p.ver == candidate {
			candPrio = p.prio
			break
		}
	}
	why := fmt.Sprintf("; %s is published at priority %s, but %s at priority %s wins (another source's pin), so an upgrade keeps %s",
		best.ver, best.prio, candidate, candPrio, candidate)
	fix := fmt.Sprintf("lmice fleet exec %s -- 'sudo apt-get install %s=%s'", found.device, found.binary, best.ver)
	if found.server {
		fix = fmt.Sprintf("on %s as root: apt-get install %s=%s", found.device, found.binary, best.ver)
	}
	return why, fix, true
}

func cveJudgeUbuntuPackage(tracker cveTracker, found cveInstalled) CvePackageVerdict {
	have := fmt.Sprintf("%s %s", found.binary, found.version)
	part := CvePackageVerdict{
		Package:   found.pkg,
		Binary:    found.binary,
		Installed: found.version,
	}
	if tracker.Debian != nil {
		if stable := cveDebianStable(*tracker.Debian, found.pkg); stable != "" {
			s := cveDebianSide(*tracker.Debian, found.pkg, stable)
			part.Debian = &s
		}
	}
	rels, ok := tracker.Packages[found.pkg]
	st, hasSt := rels[found.release]
	if !ok || !hasSt || st.Status == "DNE" {
		part.Verdict = "unknown"
		part.Detail = fmt.Sprintf("Ubuntu's tracker has no %s in %s, yet %s is installed", found.pkg, found.release, have)
		return part
	}
	part.TrackerStatus = st.Status
	version := st.Version
	reason := ""
	if version != "" {
		reason = fmt.Sprintf(" (%s)", version)
	}
	switch {
	case st.Status == "not-affected":
		part.Verdict = "not-affected"
		part.Detail = fmt.Sprintf("%s on %s is not affected%s", found.pkg, found.release, reason)
	case (st.Status == "released" || st.Status == "pending") && version != "":
		part.FixedVersion = version
		if cveDpkgCmp(found.version, version) >= 0 {
			part.Verdict = "fixed"
			part.Detail = fmt.Sprintf("%s (fixed from %s)", have, version)
		} else if st.Status == "released" {
			part.Verdict = "update"
			esm := ""
			if strings.Contains(version, "+esm") {
				esm = " (through Ubuntu Pro's ESM)"
			}
			part.Detail = fmt.Sprintf("Ubuntu shipped %s for %s on %s%s; %s is installed", version, found.pkg, found.release, esm, have)
			part.Fix = found.updateFix
			if why, fix, pinned := cvePinnedOut(found, version); pinned {
				part.Detail += why
				part.Fix = fix
			}
		} else {
			part.Verdict = "waiting"
			part.Detail = fmt.Sprintf("Ubuntu is preparing %s for %s on %s; %s is installed", version, found.pkg, found.release, have)
			part.Fix = fmt.Sprintf("when Ubuntu ships it: %s", found.updateFix)
		}
	case st.Status == "pending" || st.Status == "needed" || st.Status == "needs-triage" || st.Status == "deferred" || st.Status == "active":
		part.Verdict = "waiting"
		part.Detail = fmt.Sprintf("Ubuntu has no fix yet for %s on %s (%s); %s is installed", found.pkg, found.release, st.Status, have)
		part.Fix = fmt.Sprintf("when Ubuntu ships it: %s", found.updateFix)
	case st.Status == "ignored":
		part.Verdict = "ignored"
		part.Detail = fmt.Sprintf("Ubuntu will not fix %s on %s%s; %s is installed", found.pkg, found.release, reason, have)
	default:
		part.Verdict = "unknown"
		part.Detail = fmt.Sprintf("tracker status %q for %s on %s", st.Status, found.pkg, found.release)
	}
	return part
}

func cveJudgeDebianPackage(debian *cveDebianTracker, found cveInstalled) CvePackageVerdict {
	have := fmt.Sprintf("%s %s", found.binary, found.version)
	part := CvePackageVerdict{
		Package:   found.pkg,
		Binary:    found.binary,
		Installed: found.version,
	}
	if debian == nil {
		part.Verdict = "unknown"
		part.Detail = "Debian's tracker was not read"
		return part
	}
	side := cveDebianSide(*debian, found.pkg, found.release)
	part.TrackerStatus = side.Status
	part.FixedVersion = side.FixedVersion
	origin := ""
	if side.Origin != "" {
		origin = ", " + side.Origin
	}
	switch {
	case side.Status == "not-affected":
		part.Verdict = "not-affected"
		part.Detail = fmt.Sprintf("%s on %s is not affected", found.pkg, found.release)
	case side.Status == "fixed" && cveDpkgCmp(found.version, side.FixedVersion) >= 0:
		part.Verdict = "fixed"
		part.Detail = fmt.Sprintf("%s (fixed from %s%s)", have, side.FixedVersion, origin)
	case side.Status == "fixed":
		part.Verdict = "update"
		part.Detail = fmt.Sprintf("Debian shipped %s for %s on %s%s; %s is installed", side.FixedVersion, found.pkg, found.release, origin, have)
		part.Fix = found.updateFix
		if why, fix, pinned := cvePinnedOut(found, side.FixedVersion); pinned {
			part.Detail += why
			part.Fix = fix
		}
	case side.Status == "vulnerable":
		part.Verdict = "waiting"
		part.Detail = fmt.Sprintf("Debian has no fix yet for %s on %s; %s is installed", found.pkg, found.release, have)
		part.Fix = fmt.Sprintf("when Debian ships it: %s", found.updateFix)
	case side.Status == "end-of-life":
		part.Verdict = "ignored"
		part.Detail = fmt.Sprintf("Debian will not fix %s on %s: it is past its end of life; %s is installed", found.pkg, found.release, have)
	case side.Status == "undetermined":
		part.Verdict = "unknown"
		part.Detail = fmt.Sprintf("Debian has not determined yet whether %s on %s is affected", found.pkg, found.release)
	default:
		part.Verdict = "unknown"
		part.Detail = fmt.Sprintf("Debian's tracker has no %s in %s, yet %s is installed", found.pkg, found.release, have)
	}
	part.Debian = &side
	return part
}

func cveNoneInstalled(tracker cveTracker, names cveNamedSet, side, release string) string {
	if len(names.System) == 0 {
		return fmt.Sprintf("%s names only language packages here (%s), which lmice deps judges", side, strings.Join(names.Language, ", "))
	}
	var listed []string
	for _, name := range names.System {
		ok := false
		if side == "Debian" {
			if tracker.Debian != nil {
				for _, s := range tracker.Debian.Suites {
					if s.Package == name && s.Release == release {
						ok = true
						break
					}
				}
			}
		} else {
			if st, has := tracker.Packages[name][release]; has && st.Status != "DNE" {
				ok = true
			}
		}
		if ok {
			listed = append(listed, name)
		}
	}
	switch len(listed) {
	case 0:
		return fmt.Sprintf("%s's tracker lists none of %s for %s", side, strings.Join(names.System, ", "), release)
	case 1:
		return fmt.Sprintf("%s is not installed", listed[0])
	default:
		return fmt.Sprintf("none of %s is installed", strings.Join(listed, ", "))
	}
}

func cveJudgeKernel(tracker cveTracker, verdict CveDeviceVerdict, answer map[string]string) CveDeviceVerdict {
	pretty := answer["pretty"]
	updateFix, rebootFix := cveFixes(verdict)
	if verdict.OS == "Darwin" {
		verdict.Verdict = "no-tracker"
		verdict.Detail = "macOS: not a Linux kernel; Apple's updates apply"
		return verdict
	}
	if strings.Contains(strings.ToLower(verdict.Kernel), "microsoft") {
		verdict.Verdict = "no-tracker"
		verdict.Detail = "WSL runs Microsoft's kernel, updated by Windows (wsl --update), not by Ubuntu"
		return verdict
	}
	if rel := cveDebianRelease(answer); rel != "" {
		verdict.Release = rel
		return cveJudgeDebian(tracker.Debian, verdict, answer, updateFix, rebootFix)
	}
	if verdict.Release == "" {
		who := pretty
		if who == "" {
			who = answer["id"]
		}
		verdict.Verdict = "no-tracker"
		verdict.Detail = fmt.Sprintf("%s: neither Ubuntu- nor Debian-based; no tracker for it here yet", who)
		return verdict
	}
	kernel, ok := cveParseKernel(verdict.Kernel)
	if !ok {
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("cannot read the kernel version %s", verdict.Kernel)
		return verdict
	}
	pkg, st, ok := cvePickPackage(tracker, verdict.Release, kernel)
	if !ok {
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("the tracker lists no kernel package for a %s %s kernel on %s", kernel.Series, kernel.Flavour, verdict.Release)
		return verdict
	}
	verdict.Tracker = "ubuntu"
	verdict.Package = pkg
	verdict.TrackerStatus = st.Status
	verdict.FixedVersion = st.Version
	if tracker.Debian != nil {
		if stable := cveDebianStable(*tracker.Debian, "linux"); stable != "" {
			s := cveDebianSide(*tracker.Debian, "linux", stable)
			verdict.Debian = &s
		}
	}
	_, fixedABI, hasFixed := cveParseFixed(st.Version)
	instKernel, hasInst := cveParseKernel(verdict.Installed)
	if hasInst && instKernel.Series != kernel.Series {
		hasInst = false
	}
	switch st.Status {
	case "not-affected":
		verdict.Verdict = "not-affected"
		verdict.Detail = fmt.Sprintf("%s on %s is not affected", verdict.Package, verdict.Release)
	case "released":
		switch {
		case hasFixed && kernel.ABI >= fixedABI:
			verdict.Verdict = "fixed"
			verdict.Detail = fmt.Sprintf("runs %s (fixed from %s)", verdict.Kernel, st.Version)
		case hasFixed && hasInst && instKernel.ABI >= fixedABI:
			verdict.Verdict = "reboot"
			verdict.Detail = fmt.Sprintf("the fixed kernel %s is installed, %s still runs", verdict.Installed, verdict.Kernel)
			verdict.Fix = rebootFix
		case hasFixed:
			verdict.Verdict = "update"
			verdict.Detail = fmt.Sprintf("Ubuntu shipped %s for %s, %s runs %s", st.Version, verdict.Package, verdict.Device, verdict.Kernel)
			verdict.Fix = updateFix
		default:
			verdict.Verdict = "unknown"
			verdict.Detail = fmt.Sprintf("released as %q, which is not a kernel version", st.Version)
		}
	case "pending", "needed", "needs-triage", "deferred", "active":
		verdict.Verdict = "waiting"
		if st.Version == "" {
			verdict.Detail = fmt.Sprintf("Ubuntu has no fix yet for %s on %s (%s)", verdict.Package, verdict.Release, st.Status)
		} else {
			verdict.Detail = fmt.Sprintf("Ubuntu is preparing %s for %s on %s; %s runs %s", st.Version, verdict.Package, verdict.Release, verdict.Device, verdict.Kernel)
		}
		verdict.Fix = fmt.Sprintf("when Ubuntu ships it: %s, then %s", updateFix, rebootFix)
	case "ignored":
		verdict.Verdict = "ignored"
		note := ""
		if st.Version != "" {
			note = fmt.Sprintf(" (%s)", st.Version)
		}
		verdict.Detail = fmt.Sprintf("Ubuntu will not fix %s on %s%s: this kernel series gets no more fixes", verdict.Package, verdict.Release, note)
	default:
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("tracker status %q for %s on %s", st.Status, verdict.Package, verdict.Release)
	}
	return verdict
}

func cveJudgeDebian(debian *cveDebianTracker, verdict CveDeviceVerdict, answer map[string]string, updateFix, rebootFix string) CveDeviceVerdict {
	verdict.Tracker = "debian"
	if debian == nil {
		verdict.Verdict = "unknown"
		verdict.Detail = "Debian's tracker was not read"
		return verdict
	}
	build := answer["build"]
	running := cveDebianBuild(build)
	if running == "" {
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("%s is not a Debian kernel build (uname -v: %s)", verdict.Kernel, build)
		return verdict
	}
	release := verdict.Release
	named := "linux-" + cveSeriesOf(running)
	pkg := "linux"
	for _, s := range debian.Suites {
		if s.Package == named && s.Release == release {
			pkg = named
			break
		}
	}
	side := cveDebianSide(*debian, pkg, release)
	verdict.Package = side.Package
	verdict.TrackerStatus = side.Status
	verdict.FixedVersion = side.FixedVersion
	installed := answer["installed_version"]
	origin := ""
	if side.Origin != "" {
		origin = ", " + side.Origin
	}
	switch {
	case side.Status == "not-affected":
		verdict.Verdict = "not-affected"
		verdict.Detail = fmt.Sprintf("%s on %s is not affected", pkg, release)
	case side.Status == "fixed" && cveSeriesOf(side.FixedVersion) != cveSeriesOf(running):
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("runs a %s kernel (%s); Debian's fix for %s on %s is %s", cveSeriesOf(running), running, pkg, release, side.FixedVersion)
	case side.Status == "fixed" && cveDpkgCmp(running, side.FixedVersion) >= 0:
		verdict.Verdict = "fixed"
		verdict.Detail = fmt.Sprintf("runs %s (fixed from %s%s)", running, side.FixedVersion, origin)
	case side.Status == "fixed" && installed != "" && cveDpkgCmp(installed, side.FixedVersion) >= 0:
		verdict.Verdict = "reboot"
		verdict.Detail = fmt.Sprintf("the fixed kernel %s is installed, %s still runs", installed, running)
		verdict.Fix = rebootFix
	case side.Status == "fixed":
		verdict.Verdict = "update"
		verdict.Detail = fmt.Sprintf("Debian shipped %s for %s on %s%s, %s runs %s", side.FixedVersion, pkg, release, origin, verdict.Device, running)
		verdict.Fix = updateFix
	case side.Status == "vulnerable":
		verdict.Verdict = "waiting"
		verdict.Detail = fmt.Sprintf("Debian has no fix yet for %s on %s; %s runs %s", pkg, release, verdict.Device, running)
		verdict.Fix = fmt.Sprintf("when Debian ships it: %s, then %s", updateFix, rebootFix)
	case side.Status == "end-of-life":
		verdict.Verdict = "ignored"
		verdict.Detail = fmt.Sprintf("Debian will not fix %s on %s: it is past its end of life", pkg, release)
	case side.Status == "undetermined":
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("Debian has not determined yet whether %s on %s is affected", pkg, release)
	default:
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("Debian's tracker lists no %s on %s", pkg, release)
	}
	verdict.Debian = &side
	return verdict
}

func cveArchFamily(answer map[string]string) string {
	id := answer["id"]
	arch := id == "arch" || id == "omarchy" || slices.Contains(strings.Fields(answer["id_like"]), "arch")
	if !arch {
		return ""
	}
	if id == "" {
		return "arch"
	}
	return id
}

func cveIsOmarchy(answer map[string]string) bool {
	if answer["id"] == "omarchy" || answer["omarchy"] == "command" {
		return true
	}
	_, hasPac := answer["pac:omarchy"]
	return hasPac
}

func cveArchFixes(v CveDeviceVerdict, omarchy bool) (string, string) {
	update := "sudo pacman -Syu"
	if omarchy {
		update = `bash -lc "omarchy update -y"`
	}
	if v.Kind == "server" {
		return fmt.Sprintf("lmice servers update -d %s", v.Device), fmt.Sprintf("lmice servers reboot -d %s", v.Device)
	}
	return fmt.Sprintf("lmice fleet exec %s -- '%s'", v.Device, update), fmt.Sprintf("restart %s", v.Device)
}

func cveKernelNumbers(version string) []uint64 {
	head, _, _ := strings.Cut(version, "-")
	var nums []uint64
	for _, part := range strings.Split(head, ".") {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			break
		}
		nums = append(nums, n)
	}
	return nums
}

func cveNumbersCmp(a, b []uint64) int {
	n := max(len(a), len(b))
	for i := range n {
		var x, y uint64
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

func cveDotted(nums []uint64) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.FormatUint(n, 10)
	}
	return strings.Join(parts, ".")
}

func cveIsKernelEntry(entry cveAffected) bool {
	if !strings.EqualFold(entry.Vendor, "linux") {
		return false
	}
	for _, name := range []string{"linux", "kernel", "linux kernel", "linux_kernel"} {
		if strings.EqualFold(entry.Product, name) {
			return true
		}
	}
	return false
}

type cveSeriesKey struct {
	major uint64
	minor uint64
}

type cveKernelFixes struct {
	Introduced []uint64
	Series     map[cveSeriesKey][]uint64
	Mainline   []uint64
}

func (f cveKernelFixes) empty() bool {
	return len(f.Introduced) == 0 && len(f.Series) == 0 && len(f.Mainline) == 0
}

func cveExtractKernelFixes(record cveRecord) cveKernelFixes {
	fixes := cveKernelFixes{Series: map[cveSeriesKey][]uint64{}}
	var introduced [][]uint64
	for _, entry := range record.Affected {
		if !cveIsKernelEntry(entry) {
			continue
		}
		for _, r := range entry.Versions {
			ver := cveKernelNumbers(r.Version)
			if len(ver) == 0 {
				continue
			}
			zero := true
			for _, n := range ver {
				if n != 0 {
					zero = false
					break
				}
			}
			switch {
			case r.Status == "affected" && r.LessThan == "" && r.LessThanOrEqual == "" && !zero:
				introduced = append(introduced, ver)
			case r.Status == "affected" && r.LessThan != "" && r.LessThanOrEqual == "":
				if !zero {
					introduced = append(introduced, ver)
				}
				if fixed := cveKernelNumbers(r.LessThan); len(fixed) > 0 {
					if len(fixes.Mainline) == 0 || cveNumbersCmp(fixed, fixes.Mainline) < 0 {
						fixes.Mainline = fixed
					}
				}
			case r.Status == "unaffected" && r.LessThan != "" && r.LessThanOrEqual == "" && zero:
				if below := cveKernelNumbers(r.LessThan); len(below) > 0 {
					introduced = append(introduced, below)
				}
			case r.Status == "unaffected" && r.LessThan == "" && r.LessThanOrEqual == "*":
				if len(fixes.Mainline) == 0 || cveNumbersCmp(ver, fixes.Mainline) < 0 {
					fixes.Mainline = ver
				}
			case r.Status == "unaffected" && r.LessThan == "" && strings.HasSuffix(r.LessThanOrEqual, ".*"):
				prefix := strings.TrimSuffix(r.LessThanOrEqual, ".*")
				if nums := cveKernelNumbers(prefix); len(nums) == 2 {
					fixes.Series[cveSeriesKey{nums[0], nums[1]}] = ver
				}
			}
		}
	}
	if len(introduced) > 0 {
		best := introduced[0]
		for _, cur := range introduced[1:] {
			if cveNumbersCmp(cur, best) < 0 {
				best = cur
			}
		}
		fixes.Introduced = best
	}
	return fixes
}

type cveKernelStateKind int

const (
	ksNotAffected cveKernelStateKind = iota
	ksFixed
	ksUnfixed
	ksNoFix
)

type cveKernelState struct {
	kind    cveKernelStateKind
	version string
}

func cveJudgeKernelState(fixes cveKernelFixes, ver []uint64) cveKernelState {
	if len(fixes.Introduced) > 0 && cveNumbersCmp(ver, fixes.Introduced) < 0 {
		return cveKernelState{kind: ksNotAffected, version: cveDotted(fixes.Introduced)}
	}
	var major, minor uint64
	if len(ver) > 0 {
		major = ver[0]
	}
	if len(ver) > 1 {
		minor = ver[1]
	}
	if fixed, ok := fixes.Series[cveSeriesKey{major, minor}]; ok {
		if cveNumbersCmp(ver, fixed) < 0 {
			return cveKernelState{kind: ksUnfixed, version: cveDotted(fixed)}
		}
		return cveKernelState{kind: ksFixed, version: cveDotted(fixed)}
	}
	if len(fixes.Mainline) > 0 && cveNumbersCmp(ver, fixes.Mainline) >= 0 {
		return cveKernelState{kind: ksFixed, version: cveDotted(fixes.Mainline)}
	}
	return cveKernelState{kind: ksNoFix}
}

func cveNamedFixes(fixes cveKernelFixes) string {
	var out []string
	if len(fixes.Mainline) > 0 {
		out = append(out, fmt.Sprintf("%s (mainline)", cveDotted(fixes.Mainline)))
	}
	keys := make([]cveSeriesKey, 0, len(fixes.Series))
	for k := range fixes.Series {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].major != keys[j].major {
			return keys[i].major > keys[j].major
		}
		return keys[i].minor > keys[j].minor
	})
	for _, k := range keys {
		out = append(out, cveDotted(fixes.Series[k]))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

type cveArchKernelEntry struct {
	what    string
	version string
}

func cveArchKernelsInstalled(answer map[string]string) []cveArchKernelEntry {
	var keys []string
	for k := range answer {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pkgs, mods []cveArchKernelEntry
	for _, k := range keys {
		if name, ok := strings.CutPrefix(k, "pac:"); ok && slices.Contains(cveArchKernels, name) {
			pkgs = append(pkgs, cveArchKernelEntry{what: name, version: answer[k]})
		}
		if rel, ok := strings.CutPrefix(k, "kmod:"); ok {
			mods = append(mods, cveArchKernelEntry{what: strings.TrimSuffix(answer[k], "-headers"), version: rel})
		}
	}
	return append(pkgs, mods...)
}

func cveJudgeArch(tracker cveTracker, verdict CveDeviceVerdict, answer map[string]string, id string) CveDeviceVerdict {
	name := answer["pretty"]
	if name == "" {
		name = id
	}
	verdict.Release = id
	updateFix, rebootFix := cveArchFixes(verdict, cveIsOmarchy(answer))
	if tracker.Record == nil {
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("%s: judged from the CVE record, which was not read", name)
		return verdict
	}
	record := *tracker.Record
	verdict.Tracker = "cve-record"
	kernelNamed := false
	var others []cveAffected
	for _, e := range record.Affected {
		if cveIsKernelEntry(e) {
			kernelNamed = true
		} else {
			others = append(others, e)
		}
	}
	if len(others) == 0 {
		if !kernelNamed {
			verdict.Verdict = "unknown"
			verdict.Detail = "the CVE record lists no affected product"
			return verdict
		}
		return cveJudgeArchKernel(record, verdict, answer, updateFix, rebootFix)
	}
	var kernel *CveDeviceVerdict
	var parts []CvePackageVerdict
	if kernelNamed {
		k := cveJudgeArchKernel(record, verdict, answer, updateFix, rebootFix)
		kernel = &k
		parts = append(parts, cveKernelPart(k))
	}
	unmatchedSet := map[string]bool{}
	for _, entry := range others {
		pkg := strings.ToLower(entry.Product)
		if ver, ok := answer["pac:"+pkg]; ok && cveValidPackage(pkg) {
			parts = append(parts, cveJudgeArchPackage(entry, pkg, ver, updateFix))
		} else {
			label := strings.TrimSpace(entry.Vendor + " " + entry.Product)
			unmatchedSet[label] = true
		}
	}
	unmatchedList := make([]string, 0, len(unmatchedSet))
	for s := range unmatchedSet {
		unmatchedList = append(unmatchedList, s)
	}
	sort.Strings(unmatchedList)
	unmatched := strings.Join(unmatchedList, ", ")
	if len(parts) == 0 {
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("not judged: the CVE record names %s, and no pacman package of that name is installed (one by another name is not matched)", unmatched)
		return verdict
	}
	worstIdx := 0
	for i := 1; i < len(parts); i++ {
		if cveRank(parts[i].Verdict) < cveRank(parts[worstIdx].Verdict) {
			worstIdx = i
		}
	}
	also := ""
	if unmatched != "" {
		also = fmt.Sprintf("; not judged: %s (no pacman package of that name)", unmatched)
	}
	if kernel != nil && worstIdx == 0 {
		out := *kernel
		out.Detail += also
		out.Packages = parts
		return out
	}
	worst := parts[worstIdx]
	verdict.Package = worst.Package
	verdict.TrackerStatus = worst.TrackerStatus
	verdict.FixedVersion = worst.FixedVersion
	verdict.Verdict = worst.Verdict
	verdict.Detail = worst.Detail + also
	verdict.Fix = worst.Fix
	verdict.Packages = parts
	return verdict
}

func cveJudgeArchKernel(record cveRecord, verdict CveDeviceVerdict, answer map[string]string, updateFix, rebootFix string) CveDeviceVerdict {
	if strings.Contains(strings.ToLower(verdict.Kernel), "microsoft") {
		verdict.Tracker = ""
		verdict.Verdict = "no-tracker"
		verdict.Detail = "WSL runs Microsoft's kernel, updated by Windows (wsl --update), not by pacman"
		return verdict
	}
	verdict.Tracker = "cve-record"
	if owner, ok := answer["kmod:"+verdict.Kernel]; ok {
		verdict.Package = strings.TrimSuffix(owner, "-headers")
	}
	installed := cveArchKernelsInstalled(answer)
	var bestInst *cveArchKernelEntry
	var bestNums []uint64
	for i := range installed {
		nums := cveKernelNumbers(installed[i].version)
		if len(nums) == 0 {
			continue
		}
		if bestInst == nil || cveNumbersCmp(nums, bestNums) > 0 {
			bestInst = &installed[i]
			bestNums = nums
		}
	}
	if bestInst != nil {
		verdict.Installed = fmt.Sprintf("%s %s", bestInst.what, bestInst.version)
	}
	running := cveKernelNumbers(verdict.Kernel)
	if len(running) < 2 {
		verdict.Verdict = "unknown"
		verdict.Detail = fmt.Sprintf("cannot read the kernel version %s", verdict.Kernel)
		return verdict
	}
	fixes := cveExtractKernelFixes(record)
	if fixes.empty() {
		verdict.Verdict = "unknown"
		verdict.Detail = "the CVE record names the kernel's fixes only as git commits, which are not judged here"
		return verdict
	}
	series := fmt.Sprintf("%d.%d", running[0], running[1])
	state := cveJudgeKernelState(fixes, running)
	switch state.kind {
	case ksNotAffected:
		verdict.TrackerStatus = "unaffected"
		verdict.Verdict = "not-affected"
		verdict.Detail = fmt.Sprintf("runs %s; the CVE record has the bug from %s on", verdict.Kernel, state.version)
		return verdict
	case ksFixed:
		verdict.TrackerStatus = "unaffected"
		verdict.FixedVersion = state.version
		verdict.Verdict = "fixed"
		verdict.Detail = fmt.Sprintf("runs %s (fixed from %s)", verdict.Kernel, state.version)
		return verdict
	case ksUnfixed:
		verdict.TrackerStatus = "affected"
		verdict.FixedVersion = state.version
	case ksNoFix:
		verdict.TrackerStatus = "no-fix-in-series"
	}
	for _, entry := range installed {
		nums := cveKernelNumbers(entry.version)
		if len(nums) == 0 {
			continue
		}
		st := cveJudgeKernelState(fixes, nums)
		if st.kind == ksFixed || st.kind == ksNotAffected {
			verdict.Installed = fmt.Sprintf("%s %s", entry.what, entry.version)
			verdict.Verdict = "reboot"
			verdict.Detail = fmt.Sprintf("the fixed kernel %s %s is installed, %s still runs", entry.what, entry.version, verdict.Kernel)
			verdict.Fix = rebootFix
			return verdict
		}
	}
	if state.kind == ksUnfixed {
		verdict.Verdict = "update"
		verdict.Detail = fmt.Sprintf("Linux fixed it in %s for the %s series, %s runs %s", state.version, series, verdict.Device, verdict.Kernel)
		verdict.Fix = updateFix
	} else {
		verdict.Verdict = "waiting"
		verdict.Detail = fmt.Sprintf("the CVE record names no fix for the %s series (fixed in %s); %s runs %s", series, cveNamedFixes(fixes), verdict.Device, verdict.Kernel)
		verdict.Fix = fmt.Sprintf("when a %s fix is named, or on a kernel series that has one: %s, then %s", series, updateFix, rebootFix)
	}
	return verdict
}

func cvePacmanUpstream(version string) string {
	if ep, rest, ok := strings.Cut(version, ":"); ok && ep != "" {
		allDigits := true
		for i := range len(ep) {
			if ep[i] < '0' || ep[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			version = rest
		}
	}
	if idx := strings.LastIndexByte(version, '-'); idx >= 0 {
		pkgrel := version[idx+1:]
		if pkgrel != "" {
			valid := true
			for i := range len(pkgrel) {
				if !((pkgrel[i] >= '0' && pkgrel[i] <= '9') || pkgrel[i] == '.') {
					valid = false
					break
				}
			}
			if valid {
				return version[:idx]
			}
		}
	}
	return version
}

func cveInRange(r cveRecordVersion, version string) bool {
	from := r.Version == "0" || cveDpkgCmp(version, r.Version) >= 0
	if r.LessThan != "" {
		return from && (r.LessThan == "*" || cveDpkgCmp(version, r.LessThan) < 0)
	}
	if r.LessThanOrEqual != "" {
		if prefix, ok := strings.CutSuffix(r.LessThanOrEqual, "*"); ok {
			return from && strings.HasPrefix(version, prefix)
		}
		return from && cveDpkgCmp(version, r.LessThanOrEqual) <= 0
	}
	return cveDpkgCmp(version, r.Version) == 0
}

func cveJudgeArchPackage(entry cveAffected, pkg, installed, updateFix string) CvePackageVerdict {
	version := cvePacmanUpstream(installed)
	have := fmt.Sprintf("%s %s", pkg, installed)
	what := strings.TrimSpace(entry.Vendor + " " + entry.Product)
	part := CvePackageVerdict{
		Package:   pkg,
		Binary:    pkg,
		Installed: installed,
	}
	var ranges []cveRecordVersion
	for _, r := range entry.Versions {
		if len(r.Version) > 0 && r.Version[0] >= '0' && r.Version[0] <= '9' {
			ranges = append(ranges, r)
		}
	}
	if len(ranges) == 0 {
		part.TrackerStatus = "unknown"
		part.Verdict = "unknown"
		part.Detail = fmt.Sprintf("not judged: the CVE record gives no versions of %s to compare; %s is installed", what, have)
		return part
	}
	var matched []cveRecordVersion
	for _, r := range ranges {
		if cveInRange(r, version) {
			matched = append(matched, r)
		}
	}
	status := "unknown"
	switch {
	case slices.ContainsFunc(matched, func(r cveRecordVersion) bool { return r.Status == "affected" }):
		status = "affected"
	case slices.ContainsFunc(matched, func(r cveRecordVersion) bool { return r.Status == "unaffected" }):
		status = "unaffected"
	case entry.DefaultStatus != "":
		status = entry.DefaultStatus
	}
	part.TrackerStatus = status
	switch status {
	case "affected":
		fixed := ""
		for _, r := range matched {
			if r.Status == "affected" && r.LessThan != "" && r.LessThan != "*" {
				fixed = r.LessThan
				break
			}
		}
		if fixed == "" {
			for _, r := range ranges {
				if r.Status == "unaffected" && r.Version != "0" && cveDpkgCmp(r.Version, version) > 0 {
					if fixed == "" || cveDpkgCmp(r.Version, fixed) < 0 {
						fixed = r.Version
					}
				}
			}
		}
		if fixed != "" {
			part.Verdict = "update"
			part.Detail = fmt.Sprintf("the CVE record has %s fixed from %s; %s is installed", what, fixed, have)
			part.FixedVersion = fixed
			part.Fix = updateFix
		} else {
			part.Verdict = "waiting"
			part.Detail = fmt.Sprintf("the CVE record names no fixed version of %s; %s is installed", what, have)
			part.Fix = fmt.Sprintf("when a fix ships: %s", updateFix)
		}
	case "unaffected":
		fixedFrom := ""
		for _, r := range ranges {
			if r.Status == "affected" && r.LessThan != "" && cveDpkgCmp(r.LessThan, version) <= 0 {
				if fixedFrom == "" || cveDpkgCmp(r.LessThan, fixedFrom) > 0 {
					fixedFrom = r.LessThan
				}
			}
		}
		if fixedFrom != "" {
			part.Verdict = "fixed"
			part.Detail = fmt.Sprintf("%s (fixed from %s)", have, fixedFrom)
			part.FixedVersion = fixedFrom
		} else {
			part.Verdict = "not-affected"
			part.Detail = fmt.Sprintf("%s is outside the versions of %s the CVE record lists as affected", have, what)
		}
	default:
		part.Verdict = "unknown"
		part.Detail = fmt.Sprintf("the CVE record does not say whether %s is affected", have)
	}
	return part
}

func cveDebianAhead(d CveDeviceVerdict) string {
	if d.Debian == nil {
		return ""
	}
	if d.Tracker != "ubuntu" || (d.Verdict != "waiting" && d.Verdict != "ignored") || d.Debian.Status != "fixed" {
		return ""
	}
	origin := ""
	if d.Debian.Origin != "" {
		origin = ", " + d.Debian.Origin
	}
	return fmt.Sprintf("Debian %s has shipped the fix (%s%s)", d.Debian.Release, d.Debian.FixedVersion, origin)
}

func cveHardenRules(ipv6Fragments bool) string {
	if ipv6Fragments {
		return "TCP with IPv4 options and IPv6 fragments dropped"
	}
	return "TCP with IPv4 options dropped; IPv6 fragments not yet: lmice harden apply"
}
