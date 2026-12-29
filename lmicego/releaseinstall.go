package main

// lmice tools install NAME [-d D] [--version V]: the device's archive is
// streamed from the release host straight into the device; the checksum's
// signature is checked here against the key built into lmice, the sha256
// there; it is unpacked to ~/.local/opt/NAME/VERSION and the ~/.local/bin
// links swapped in one rename each. A non-link binary already there is
// kept as *.bak-DATE; the three newest versions stay, so installing an
// older --version is the rollback. Devices need no token, toolchain or
// checkout; the token never leaves the release host and is never printed.
// `--update` installs only a release newer than the active build (the
// daily timer), and without a name does so for every tool the device has
// from a release, lmice first, then each one's daily step.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	installSchema = "linuxmice.tools.install.v1"
	dailyTime     = 5 * time.Minute
)

// InstallReport is one tool's install on one device, planned or done.
type InstallReport struct {
	Schema   string `json:"schema_version"`
	Tool     string `json:"tool"`
	Device   string `json:"device"`
	Target   string `json:"target"`
	Executed bool   `json:"executed"`
	Version  string `json:"version"`
	// Available: every published version, newest first.
	Available []string `json:"available"`
	Linked    []string `json:"linked"`
	// Packages: the system packages the install added for the release
	// (its recipe's needs).
	Packages []string `json:"packages,omitempty"`
	Success  *bool    `json:"success"`
	Detail   string   `json:"detail"`
}

// installFailed is a tool that could not be planned or installed, in a run
// over several.
func installFailed(tool, device, detail string) InstallReport {
	f := false
	return InstallReport{Schema: installSchema, Tool: tool, Device: device, Available: []string{}, Linked: []string{}, Success: &f, Detail: detail}
}

// installSkipped is a tool the device has from a release that this lmice
// has no recipe for (its component file is in a fleet folder this device
// does not have): left as it is, said, never a failure of the daily update.
func installSkipped(tool, device string) InstallReport {
	r := installFailed(tool, device, fmt.Sprintf("%s on %s: left as it is (this lmice has no recipe for it: its component file is not built in, nor in a fleet folder here)", tool, device))
	t := true
	r.Success = &t
	return r
}

// releasePackage is one entry of Forgejo's package listing.
type releasePackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	CreatedAt string `json:"created_at"`
}

// listedVersions are name's versions, newest first, from the registry
// listing (one JSON array a page).
func listedVersions(listing, name string) ([]string, error) {
	var packages []releasePackage
	dec := json.NewDecoder(strings.NewReader(listing))
	for {
		var page []releasePackage
		if err := dec.Decode(&page); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("read the Forgejo package listing: %v", err)
		}
		for _, p := range page {
			if p.Name == name {
				packages = append(packages, p)
			}
		}
	}
	sort.SliceStable(packages, func(i, j int) bool { return packages[i].CreatedAt > packages[j].CreatedAt })
	out := make([]string, len(packages))
	for i, p := range packages {
		out[i] = p.Version
	}
	return out, nil
}

type githubListedRelease struct {
	Tag       string `json:"tag_name"`
	Created   string `json:"created_at"`
	Published string `json:"published_at"`
	Assets    []struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"assets"`
}

// releaseTagVersion is the version a GitHub release tag names for name
// (NAME-YYYY.MM.DD-COMMIT, v1.0.0 for lmice, or NAME-v?1.0.0); "" for another
// tool's tag.
func releaseTagVersion(tag, name string) string {
	tool, version, ok := parseGitHubTag(tag)
	if !ok || tool != name {
		return ""
	}
	return version
}

// githubListedVersions are name's versions, newest first, and every file
// of those versions with its asset's API address, from a GitHub releases
// listing. An asset whose address is not this repository's on api is left
// out: the token goes to no other address.
func githubListedVersions(listing, name, api, repo string) ([]string, map[string]string, error) {
	prefix := api + "/repos/" + repo + "/releases/assets/"
	type dated struct{ when, version string }
	var releases []dated
	assets := map[string]string{}
	dec := json.NewDecoder(strings.NewReader(listing))
	for {
		var page []githubListedRelease
		if err := dec.Decode(&page); err == io.EOF {
			break
		} else if err != nil {
			return nil, nil, fmt.Errorf("read the GitHub releases listing: %v", err)
		}
		for _, rel := range page {
			version := releaseTagVersion(rel.Tag, name)
			if version == "" {
				if _, semver, ok := parseGitHubTag(rel.Tag); ok && strings.HasPrefix(rel.Tag, "v") {
					assetPrefix := name + "-" + semver + "-"
					for _, a := range rel.Assets {
						if strings.HasPrefix(a.Name, assetPrefix) && strings.HasSuffix(a.Name, ".tar.gz") {
							version = semver
							break
						}
					}
				}
			}
			if version == "" {
				continue
			}
			for _, a := range rel.Assets {
				id, ok := strings.CutPrefix(a.URL, prefix)
				if ok && id != "" && strings.Trim(id, "0123456789") == "" {
					assets[a.Name] = a.URL
				}
			}
			when := rel.Published
			if when == "" {
				when = rel.Created
			}
			releases = append(releases, dated{when, version})
		}
	}
	sort.SliceStable(releases, func(i, j int) bool { return releases[i].when > releases[j].when })
	out := make([]string, len(releases))
	for i, r := range releases {
		out[i] = r.version
	}
	return out, assets, nil
}

// releaseTargetOf is a linux-x86_64-style target from uname -s and -m.
func releaseTargetOf(system, machine string) string {
	system = map[string]string{"Linux": "linux", "Darwin": "darwin"}[strings.TrimSpace(system)]
	arch := map[string]string{"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}[strings.TrimSpace(machine)]
	if system == "" || arch == "" || !slices.Contains(releaseTargetList, system+"-"+arch) {
		return ""
	}
	return system + "-" + arch
}

// deviceTarget is a device's release target, read with uname.
func deviceTarget(f *toolsFleet, device string) (string, error) {
	_, out, away := f.run(device, "uname -s; uname -m", queryTime)
	if away != nil {
		return "", fmt.Errorf("%s: %s", device, away.detail)
	}
	lines := append(strings.Split(out, "\n"), "", "")
	target := releaseTargetOf(lines[0], lines[1])
	if target == "" {
		return "", fmt.Errorf("%s is not a release target (%s)", device, strings.Join(releaseTargetList, ", "))
	}
	return target, nil
}

// validVersion: letters, digits, - _ and ., at most 64.
func validVersion(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// unpackScript is the device's side: it reads the archive on stdin, checks
// it, unpacks it next to earlier versions and swaps the links, and names
// the program in lmice's record of what it added (program NAME in
// ~/.local/state/linuxmice/added.txt, which lmice uninstall reads). On a
// Mac the links point at one fixed folder, ~/.local/opt/NAME/current (a
// copy of the version, which .version names), signed with lmice's own
// identity there where it has one (lmice tools signing, macsigning.go):
// macOS keeps a permission for a program's path and signature.
func unpackScript(r toolRecipe, version, sha256 string) string {
	commit := version[strings.LastIndex(version, "-")+1:]
	p := packagedBin
	return "set -eu\nname=" + r.Name + "; v=" + shellPath(version) + "\n" +
		"opt=\"$HOME/.local/opt/$name\"; dest=\"$opt/$v\"\n" +
		"tmp=$(mktemp -d \"${TMPDIR:-/tmp}/lmice-install.XXXXXX\"); trap 'rm -rf \"$tmp\"' 0\n" +
		"cat > \"$tmp/r.tgz\"\n" +
		"got=$( (sha256sum \"$tmp/r.tgz\" 2>/dev/null || shasum -a 256 \"$tmp/r.tgz\") | cut -d' ' -f1)\n" +
		"[ \"$got\" = " + shellPath(sha256) + " ] || { echo \"error=checksum mismatch; nothing was changed\"; exit 5; }\n" +
		"mkdir -p \"$tmp/x\"; tar -xzf \"$tmp/r.tgz\" -C \"$tmp/x\"\n" +
		"[ -d \"$tmp/x/bin\" ] || { echo \"error=the release has no bin/\"; exit 5; }\n" +
		"for b in \"$tmp/x\"/bin/*; do\n" +
		"n=${b##*/}; link=\"$HOME/.local/bin/$n\"\n" +
		"[ -f \"$b\" ] && [ -x \"$b\" ] || { echo \"error=$n is not an executable file in the release\"; exit 5; }\n" +
		"for path in \"$link\" \"$link.lmice-new\"; do if [ -d \"$path\" ]; then echo \"error=cannot replace directory $path\"; exit 6; fi; done\n" +
		"done\n" +
		needsScript(r) +
		"for b in \"$tmp/x\"/bin/*; do n=${b##*/}; if [ ! -e \"$HOME/.local/bin/$n\" ] && [ ! -L \"$HOME/.local/bin/$n\" ] && [ -x " + p + "/$n ]; then echo \"error=$n here is the system package's (" + p + "/$n), which the package manager updates; lmice puts no second copy into ~/.local/bin beside it, so nothing was changed\"; exit 6; fi; done\n" +
		"mkdir -p \"$opt\" \"$HOME/.local/bin\"\n" +
		// The primary link can become active before aliases and restart finish.
		// Keep the marker across interruption until a full install succeeds.
		`pending="$HOME/.local/state/linuxmice/tools/$name.installing"; mkdir -p "$pending"` + "\n" +
		"rm -rf \"$dest.new\"; mv \"$tmp/x\" \"$dest.new\"; rm -rf \"$dest\"; mv \"$dest.new\" \"$dest\"\n" +
		"bindir=\"$dest/bin\"\n" +
		"if [ \"$(uname -s)\" = Darwin ]; then\n" +
		"rm -rf \"$opt/current.new\"; cp -Rp \"$dest\" \"$opt/current.new\"; printf '%s\\n' \"$v\" > \"$opt/current.new/.version\"\n" +
		"sign=\"$HOME/.config/linuxmice/macos-signing/sign\"; if [ -x \"$sign\" ]; then \"$sign\" \"$opt/current.new\"/bin/*; fi\n" +
		"rm -rf \"$opt/current.old\"; if [ -d \"$opt/current\" ]; then mv \"$opt/current\" \"$opt/current.old\"; fi; mv \"$opt/current.new\" \"$opt/current\"; rm -rf \"$opt/current.old\"\n" +
		"bindir=\"$opt/current/bin\"\n" +
		"fi\n" +
		"TOOL_BINARY=" + shellPath(r.Binary) + "; TOOL_TARGET=$(readlink -f \"$TOOL_BINARY\" 2>/dev/null || echo \"$TOOL_BINARY\"); export TOOL_BINARY TOOL_TARGET\n" +
		"for b in \"$bindir\"/*; do\n" +
		"n=${b##*/}; link=\"$HOME/.local/bin/$n\"\n" +
		"if [ -e \"$link\" ] && [ ! -L \"$link\" ]; then cp -p \"$link\" \"$link.bak-$(date +%Y%m%d-%H%M%S)\"; fi\n" +
		"ln -sfn \"$b\" \"$link.lmice-new\"\n" +
		"mv -f \"$link.lmice-new\" \"$link\"\n" +
		"[ \"$(readlink \"$link\")\" = \"$b\" ] && [ -f \"$link\" ] && [ -x \"$link\" ] || { echo \"error=could not activate $link\"; exit 6; }\n" +
		"echo \"linked=$n\"\n" +
		"if [ -x " + p + "/$n ]; then echo \"both=$n\"; fi\n" +
		"done\n" +
		"mkdir -p \"$HOME/.local/state/linuxmice/tools\"; printf '%s\\n' " + shellPath(commit) + " > \"$HOME/.local/state/linuxmice/tools/$name.commit\"\n" +
		"a=\"$HOME/.local/state/linuxmice/added.txt\"; grep -qxF \"program $name\" \"$a\" 2>/dev/null || printf 'program %s\\n' \"$name\" >> \"$a\"\n" +
		"ls -1dt \"$opt\"/*/ 2>/dev/null | grep -v '/current/$' | tail -n +4 | while IFS= read -r old; do [ \"${old%/}\" = \"$dest\" ] || rm -rf -- \"${old%/}\"; done\n" +
		r.Restart + "\n" +
		`rmdir "$pending"` + "\n" +
		"echo \"installed=$v\"\n"
}

// needsManagers are the package managers a recipe's needs may name, with
// the command that tells an installed package and the one that adds them.
var needsManagers = map[string][2]string{
	"pacman": {`pacman -Q "$p" >/dev/null 2>&1`, "pacman -S --needed --noconfirm"},
	"apt":    {`dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'ok installed'`, "env DEBIAN_FRONTEND=noninteractive apt-get install -y -q"},
}

// checkNeeds refuses a recipe whose needs name an unknown package manager
// or a package name that is not a plain word.
func checkNeeds(r toolRecipe) error {
	for manager, packages := range r.Needs {
		if _, ok := needsManagers[manager]; !ok {
			return fmt.Errorf("%s's recipe: needs names %q; known: apt, pacman", r.Name, manager)
		}
		for _, p := range packages {
			ok := p != "" && len(p) <= 128 && !strings.HasPrefix(p, "-")
			for _, c := range p {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune(".+-_@", c)) {
					ok = false
				}
			}
			if !ok {
				return fmt.Errorf("%s's recipe: invalid package name %q in needs.%s", r.Name, p, manager)
			}
		}
	}
	return nil
}

// needsScript is the device's side of a recipe's needs, run on the
// unpacked release before anything is linked: the system packages its
// release needs that are missing are added with the device's package
// manager (passwordless sudo; named as packages=), and on Linux ldd then
// checks every program in bin/ for a library still missing. Either failure
// names what is missing and changes nothing.
func needsScript(r toolRecipe) string {
	var s strings.Builder
	s.WriteString("pm=; want=; add=\n")
	for i, manager := range []string{"pacman", "apt"} {
		probe := "pacman"
		if manager == "apt" {
			probe = "dpkg-query"
		}
		if i == 0 {
			s.WriteString("if ")
		} else {
			s.WriteString("elif ")
		}
		s.WriteString("command -v " + probe + " >/dev/null 2>&1; then pm=" + manager +
			"; want=" + shellQuote(strings.Join(r.Needs[manager], " ")) +
			"; add=" + shellQuote(needsManagers[manager][1]) + "\n")
	}
	s.WriteString("fi\nmissing=\nfor p in $want; do\n")
	s.WriteString("case $pm in\n")
	for _, manager := range []string{"pacman", "apt"} {
		s.WriteString(manager + ") " + needsManagers[manager][0] + " || missing=\"$missing $p\" ;;\n")
	}
	s.WriteString("esac\ndone\n")
	s.WriteString("if [ -n \"$missing\" ]; then\n" +
		"sudo -n true 2>/dev/null || { echo \"error=$name needs the system package(s)$missing, which are not installed here, and this account has no passwordless sudo to add them: sudo $add$missing; nothing was changed\"; exit 7; }\n" +
		"sudo -n $add $missing >/dev/null 2>&1 || { echo \"error=$name needs the system package(s)$missing, and adding them failed (sudo $add$missing); nothing was changed\"; exit 7; }\n" +
		"echo \"packages=${missing# }\"\n" +
		"fi\n")
	s.WriteString("if [ \"$(uname -s)\" = Linux ] && command -v ldd >/dev/null 2>&1; then\n" +
		"lost=$(for b in \"$tmp/x\"/bin/*; do ldd \"$b\" 2>/dev/null || true; done | awk '/=> not found/ {print $1}' | sort -u | tr '\\n' ' ')\n" +
		"[ -z \"$lost\" ] || { echo \"error=$name's release needs the system libraries ${lost% }, which are not installed here (its recipe's needs for ${pm:-this system} name no package that brings them); the tool was not linked\"; exit 7; }\n" +
		"fi\n")
	return s.String()
}

// installTool plans or installs a published release of one tool on a
// device. version "" is the newest.
func installTool(f *toolsFleet, device, name, version string, execute bool) (InstallReport, error) {
	reg, err := releaseFrom()
	if err != nil {
		return InstallReport{}, err
	}
	recipe, err := findToolRecipe(name)
	if err != nil {
		return InstallReport{}, err
	}
	if err := checkNeeds(recipe); err != nil {
		return InstallReport{}, err
	}
	target, err := deviceTarget(f, device)
	if err != nil {
		return InstallReport{}, err
	}
	ok, listing, away := f.run(reg.host, reg.listingScript(name), queryTime)
	if away != nil {
		return InstallReport{}, fmt.Errorf("%s: %s", reg.host, away.detail)
	}
	if !ok {
		return InstallReport{}, fmt.Errorf("%s: %s", reg.host, lastLinesOf(listing, 6))
	}
	var available []string
	assets := map[string]string{}
	if reg.readsGitHub() {
		available, assets, err = githubListedVersions(strings.TrimSpace(listing), name, reg.api, reg.github)
	} else {
		available, err = listedVersions(strings.TrimSpace(listing), name)
	}
	if err != nil {
		return InstallReport{}, err
	}
	if available == nil {
		available = []string{}
	}
	switch {
	case version != "" && !slices.Contains(available, version):
		return InstallReport{}, fmt.Errorf("%s %s is not published; available: %s", name, version, strings.Join(available, ", "))
	case version == "" && len(available) == 0:
		return InstallReport{}, fmt.Errorf("%s has no published release in %s; run `lmice tools publish %s` on the release host", name, reg.source(), name)
	case version == "":
		version = available[0]
	}
	if !validVersion(version) {
		return InstallReport{}, fmt.Errorf("unexpected version %q in the registry", version)
	}
	file := name + "-" + version + "-" + target + ".tar.gz"
	r := InstallReport{Schema: installSchema, Tool: name, Device: device, Target: target, Executed: execute, Version: version, Available: available, Linked: []string{}, Detail: fmt.Sprintf("install %s on %s from %s", file, device, reg.source())}
	if !execute {
		return r, nil
	}
	// The checksum and its signature, base64 so no stray output mixes in,
	// and whether the archive itself is there: a system its recipe cannot
	// build has none, which is not a missing checksum.
	signed := reg.readPrelude()
	for _, part := range []string{"sha256", "sha256.minisig"} {
		if fetch := reg.fetchCommand(assets, name, version, file+"."+part); fetch != "" {
			signed += "printf '" + part + "='; " + fetch + " 2>/dev/null | base64 | tr -d '\\n'; echo\n"
		} else {
			signed += "echo '" + part + "='\n"
		}
	}
	if reg.readsGitHub() {
		code := 404
		if _, ok := assets[file]; ok {
			code = 200
		}
		signed += fmt.Sprintf("echo archive=%d\n", code)
	} else {
		signed += "printf 'archive=%s\\n' \"$(curl -s -o /dev/null -I -w '%{http_code}' -H @\"$h\" " + shellPath(reg.packageURL(name, version, file)) + ")\"\n"
	}
	_, sums, away := f.run(reg.host, signed, queryTime)
	if away != nil {
		return r, fmt.Errorf("%s: %s", reg.host, away.detail)
	}
	field := func(key string) string {
		for _, line := range strings.Split(sums, "\n") {
			if v, ok := strings.CutPrefix(line, key+"="); ok {
				raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
				if err != nil {
					return ""
				}
				return string(raw)
			}
		}
		return ""
	}
	checksum, signature := field("sha256"), field("sha256.minisig")
	sha := ""
	if fields := strings.Fields(checksum); len(fields) > 0 {
		sha = fields[0]
	}
	archive := ""
	for _, line := range strings.Split(sums, "\n") {
		if v, ok := strings.CutPrefix(line, "archive="); ok {
			archive = v
			break
		}
	}
	if sha == "" && archive == "404" {
		return r, fmt.Errorf("%s %s has no build for %s: %s is not published", name, version, target, file)
	}
	if len(sha) != 64 || !hexOnly(sha) {
		return r, fmt.Errorf("%s: no checksum published (%s)", file, lastLinesOf(sums, 3))
	}
	if signature == "" {
		return r, fmt.Errorf("%s is not signed (published before signing began); publish it again with `lmice tools publish %s` or install a signed version", file, name)
	}
	if err := releaseSignatureCheck(siteKey(), file, []byte(checksum), signature); err != nil {
		return r, fmt.Errorf("%s: the release signature is not valid; nothing was changed: %v", file, err)
	}
	// Stream the archive from the release host into the device.
	fetch := reg.fetchCommand(assets, name, version, file)
	if fetch == "" {
		return r, fmt.Errorf("%s is not published in %s", file, reg.source())
	}
	producer, err := f.shellOn(reg.host, reg.readPrelude()+fetch+"\n")
	if err != nil {
		return r, err
	}
	consumer, err := f.shellOn(device, unpackScript(recipe, version, sha))
	if err != nil {
		return r, err
	}
	output, installed, sent, err := pipeThrough(producer, consumer)
	if err != nil {
		return r, fmt.Errorf("stream the download into the install: %v", err)
	}
	var failure string
	var both, unsigned []string
	for _, line := range strings.Split(output, "\n") {
		switch {
		case strings.HasPrefix(line, "linked="):
			r.Linked = append(r.Linked, strings.TrimPrefix(line, "linked="))
		case strings.HasPrefix(line, "both="):
			both = append(both, strings.TrimPrefix(line, "both="))
		case strings.HasPrefix(line, "error="):
			failure = strings.TrimPrefix(line, "error=")
		case strings.HasPrefix(line, "unsigned="):
			unsigned = append(unsigned, strings.TrimPrefix(line, "unsigned="))
		case strings.HasPrefix(line, "packages="):
			r.Packages = append(r.Packages, strings.Fields(strings.TrimPrefix(line, "packages="))...)
		}
	}
	if installed && sent && failure == "" && !installConfirmed(output, version) {
		failure = fmt.Sprintf("the installer on %s did not confirm %s %s", device, name, version)
	}
	success := installed && sent && failure == ""
	r.Success = &success
	switch {
	case failure != "":
		r.Detail = failure
	case success && len(both) > 0:
		named := make([]string, len(both))
		for i, n := range both {
			named[i] = packagedBin + "/" + n
		}
		r.Detail = fmt.Sprintf("%s %s is active on %s; it also has %s from the system package, which ~/.local/bin runs ahead of where that is first on PATH: keep one", name, version, device, strings.Join(named, " and "))
	case success:
		r.Detail = fmt.Sprintf("%s %s is active on %s", name, version, device)
	case !sent:
		r.Detail = fmt.Sprintf("downloading %s failed; nothing was changed", file)
	default:
		r.Detail = lastLinesOf(output, 12)
	}
	if success && len(r.Packages) > 0 {
		r.Detail += fmt.Sprintf("; added the system packages its release needs: %s", strings.Join(r.Packages, ", "))
	}
	if success && len(unsigned) > 0 {
		r.Detail += fmt.Sprintf("; not signed with this Mac's lmice identity (%s): macOS will ask for its permissions again", strings.Join(unsigned, "; "))
	}
	if success && name == "lmice" {
		r.Detail += "; " + refreshUpdateJob(device)
	}
	return r, nil
}

func installConfirmed(output, version string) bool {
	return strings.Contains("\n"+output+"\n", "\ninstalled="+version+"\n")
}

// pipeThrough runs producer with its output as consumer's input: the
// consumer's stdout and stderr, whether each succeeded. The read end is
// closed once the consumer is done, so a consumer that stops reading early
// ends the producer with a broken pipe instead of leaving it blocked on a
// full pipe for ever (a roll once hung 26 minutes on curl's write to its
// finished install).
func pipeThrough(producer, consumer *exec.Cmd) (string, bool, bool, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return "", false, false, err
	}
	producer.Stdout, producer.Stderr = write, nil
	if err := producer.Start(); err != nil {
		read.Close()
		write.Close()
		return "", false, false, fmt.Errorf("start the sending side: %v", err)
	}
	write.Close()
	var stdout, stderr bytes.Buffer
	consumer.Stdin, consumer.Stdout, consumer.Stderr = read, &stdout, &stderr
	received := consumer.Run()
	read.Close()
	sent := producer.Wait()
	var exit *exec.ExitError
	if received != nil && !errors.As(received, &exit) {
		return "", false, false, fmt.Errorf("run the receiving side: %v", received)
	}
	return stdout.String() + stderr.String(), received == nil, sent == nil, nil
}

// refreshUpdateJob: after lmice installed itself on device, the newly
// installed lmice rewrites that device's daily update job where it is on
// and differs, so no device keeps a job an older lmice wrote. A new
// process, so the job is the new lmice's; it never fails the install.
var refreshUpdateJob = func(device string) string {
	lmice := filepath.Join(fleetHome(), ".local", "bin", "lmice")
	if _, err := os.Stat(lmice); err != nil {
		lmice = "lmice"
	}
	cmd := exec.Command(lmice, "--yes", "tools", "schedule", "on", "--if-on", "-d", device)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		lines := strings.Split(stdout.String(), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.TrimSpace(lines[i]) != "" {
				return lines[i]
			}
		}
		return "its daily update job was not checked"
	case errors.As(err, &exit):
		lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
		last := lines[len(lines)-1]
		if last == "" {
			last = "no message"
		}
		return "its daily update job could not be checked: " + last
	}
	return "its daily update job could not be checked: " + err.Error()
}

// installInterrupted distinguishes a finished installation from an active
// link left behind by a failed alias update or restart.
func installInterrupted(f *toolsFleet, device, name string) (bool, error) {
	marker := shellPath("~/.local/state/linuxmice/tools/" + name + ".installing")
	ok, out, away := f.run(device, "if [ -d "+marker+" ]; then echo incomplete; else echo complete; fi", queryTime)
	if away != nil {
		return false, fmt.Errorf("%s: %s", device, away.detail)
	}
	if ok {
		switch strings.TrimSpace(out) {
		case "complete":
			return false, nil
		case "incomplete":
			return true, nil
		}
	}
	return false, fmt.Errorf("could not check whether %s finished installing on %s", name, device)
}

// planInstall is the plan for one tool, and with update whether it is
// needed: a plan whose Success is already set changes nothing (its Detail
// says why).
func planInstall(f *toolsFleet, device, name, version string, update bool) (InstallReport, error) {
	plan, err := installTool(f, device, name, version, false)
	if err != nil || !update {
		return plan, err
	}
	active := activeVersion(f, plan.Device, name)
	skip := ""
	switch {
	case active == "":
	case active == plan.Version:
		skip = fmt.Sprintf("%s %s is already active on %s", name, active, plan.Device)
	default:
		newer, known := isNewer(active, plan.Version, func(v string) (uint64, bool) { return commitTime(f, name, v) })
		if !known {
			if reg, err := releaseFrom(); err == nil && reg.readsGitHub() {
				newer, known = listedNewer(plan.Available, active, plan.Version)
			}
		}
		switch {
		case known && newer:
		case known:
			skip = fmt.Sprintf("%s %s on %s is newer than the newest release %s; nothing changed. Publish it with `lmice tools publish %s`, or install %s by name to go back", name, active, plan.Device, plan.Version, name, plan.Version)
		default:
			plan.Detail = fmt.Sprintf("%s %s on %s and the newest release %s cannot be ordered; nothing changed. Install %s by name if it is the one wanted", name, active, plan.Device, plan.Version, plan.Version)
			ok := false
			plan.Success = &ok
			return plan, nil
		}
	}
	if skip != "" {
		incomplete, err := installInterrupted(f, plan.Device, name)
		if err != nil {
			return installFailed(name, plan.Device, err.Error()), nil
		}
		if incomplete {
			if active == plan.Version {
				return plan, nil
			}
			return installFailed(name, plan.Device, fmt.Sprintf("unfinished install of %s %s on %s; refusing to downgrade to %s", name, active, plan.Device, plan.Version)), nil
		}
		t := true
		plan.Success, plan.Detail = &t, skip
	}
	return plan, nil
}

// releaseToolsOn is the tools a device has from a release, lmice first:
// the names its ~/.local/bin links point into. The daily update keeps
// exactly these current, so it names no tool of its own.
func releaseToolsOn(f *toolsFleet, device string) ([]string, error) {
	ok, out, away := f.run(device, `for b in "$HOME"/.local/bin/*; do if [ -L "$b" ]; then readlink "$b"; fi; done`, queryTime)
	if away != nil {
		return nil, fmt.Errorf("%s: %s", device, away.detail)
	}
	if !ok {
		return nil, fmt.Errorf("%s: %s", device, lastLinesOf(out, 6))
	}
	return releaseToolsIn(out), nil
}

// releaseToolsIn is the tool names in a list of link targets:
// .../.local/opt/NAME/VERSION/bin/FILE, on a Mac .../.local/opt/NAME/current/bin/FILE.
func releaseToolsIn(links string) []string {
	seen := map[string]bool{}
	var names []string
	for _, link := range strings.Split(links, "\n") {
		link = strings.TrimSpace(link)
		i := strings.LastIndex(link, "/.local/opt/")
		if i < 0 {
			continue
		}
		parts := strings.Split(link[i+len("/.local/opt/"):], "/")
		if len(parts) != 4 || parts[2] != "bin" || parts[3] == "" || !(parts[1] == "current" || validVersion(parts[1])) {
			continue
		}
		name := parts[0]
		ok := name != "" && (name[0] >= 'a' && name[0] <= 'z' || name[0] >= 'A' && name[0] <= 'Z' || name[0] >= '0' && name[0] <= '9')
		for _, c := range name {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				ok = false
			}
		}
		if ok && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	sort.SliceStable(names, func(i, j int) bool { return names[i] == "lmice" && names[j] != "lmice" })
	return names
}

// linkScript reads a tool's link; a Mac's fixed current folder names its
// version in .version, and the answer is the version's own path.
func linkScript(binary string) string {
	path := binary
	if !strings.HasPrefix(binary, "~/") && !strings.HasPrefix(binary, "/") {
		path = "~/.local/bin/" + binary
	}
	return "l=$(readlink " + shellPath(path) + "); [ -f " + shellPath(path) + " ] && [ -x " + shellPath(path) + ` ] || exit 0; case "$l" in */.local/opt/*/current/*) c="${l%%/current/*}"; printf '%s/%s/%s\n' "$c" "$(cat "$c/current/.version")" "${l#*/current/}" ;; *) printf '%s\n' "$l" ;; esac`
}

// installedVersion is the version a release install made active on a
// device: the folder its ~/.local/bin link points into.
func installedVersion(f *toolsFleet, device, name string) string {
	recipe, err := findToolRecipe(name)
	if err != nil {
		return ""
	}
	_, out, away := f.run(device, linkScript(recipe.Binary), queryTime)
	if away != nil {
		return ""
	}
	parts := strings.SplitN(strings.TrimSpace(out), "/.local/opt/"+name+"/", 3)
	if len(parts) < 2 {
		return ""
	}
	version, _, _ := strings.Cut(parts[1], "/")
	if !validVersion(version) {
		return ""
	}
	return version
}

// activeVersion is the build a device runs now: the release folder its
// link points into, or, when the tool was put there another way (a build
// from the checkout), what the binary says itself (BIN --version, first
// line NAME VERSION).
func activeVersion(f *toolsFleet, device, name string) string {
	if v := installedVersion(f, device, name); v != "" {
		return v
	}
	recipe, err := findToolRecipe(name)
	if err != nil {
		return ""
	}
	ok, out, away := f.run(device, shellPath(recipe.Binary)+" --version 2>/dev/null | head -1", queryTime)
	if away != nil || !ok {
		return ""
	}
	fields := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	if len(fields) < 2 {
		return ""
	}
	v := strings.TrimSuffix(fields[1], "-dirty")
	if !validVersion(v) {
		return ""
	}
	return v
}

// commitTime is when the commit a build was made from was committed, read
// from the release host's checkout; false when the commit is not there.
func commitTime(f *toolsFleet, name, version string) (uint64, bool) {
	reg, err := releaseFrom()
	if err != nil {
		return 0, false
	}
	recipe, err := findToolRecipe(name)
	if err != nil {
		return 0, false
	}
	commit := version[strings.LastIndex(version, "-")+1:]
	if commit == "" || !hexOnly(commit) {
		return 0, false
	}
	ok, out, away := f.run(reg.host, "git -C "+shellPath(recipe.Repo)+" log -1 --format=%ct "+commit+" 2>/dev/null", queryTime)
	if away != nil || !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(out), 10, 64)
	return n, err == nil
}

// parseSemver parses MAJOR.MINOR.PATCH[-PRE] into numeric core + optional prerelease.
func parseSemver(v string) (major, minor, patch uint64, pre string, ok bool) {
	core, pre, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return 0, 0, 0, "", false
	}
	maj, err1 := strconv.ParseUint(parts[0], 10, 64)
	min, err2 := strconv.ParseUint(parts[1], 10, 64)
	pat, err3 := strconv.ParseUint(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, "", false
	}
	// Avoid misreading YYYY.MM.DD (no commit suffix) as semver.
	if len(parts[0]) == 4 && len(parts[1]) == 2 && len(parts[2]) == 2 && maj >= 2000 {
		return 0, 0, 0, "", false
	}
	return maj, min, pat, pre, true
}

// isNewer: candidate is a newer build than active, either by semver
// (MAJOR.MINOR.PATCH[-PRE]) or by date-commit (YYYY.MM.DD-COMMIT, by day then
// commit time); known false when that cannot be told (the caller then changes
// nothing).
func isNewer(active, candidate string, when func(string) (uint64, bool)) (newer, known bool) {
	if amaj, amin, apat, apre, aok := parseSemver(active); aok {
		cmaj, cmin, cpat, cpre, cok := parseSemver(candidate)
		if !cok {
			return false, false
		}
		if cmaj != amaj {
			return cmaj > amaj, true
		}
		if cmin != amin {
			return cmin > amin, true
		}
		if cpat != apat {
			return cpat > apat, true
		}
		if apre == cpre {
			return false, true
		}
		if apre == "" {
			return false, true
		}
		if cpre == "" {
			return true, true
		}
		return cpre > apre, true
	}
	day := func(v string) string {
		d, _, _ := strings.Cut(v, "-")
		if len(d) != 10 || strings.Trim(d, "0123456789.") != "" {
			return ""
		}
		return d
	}
	a, c := day(active), day(candidate)
	if a == "" || c == "" {
		return false, false
	}
	if a != c {
		return c > a, true
	}
	if active == candidate {
		return false, true
	}
	ct, ok1 := when(candidate)
	if !ok1 {
		return false, false
	}
	at, ok2 := when(active)
	if !ok2 {
		return false, false
	}
	return ct > at, ct != at
}

// listedNewer: on GitHub the listing is in publish order (newest first),
// so a same-day build whose commit the release host cannot date is
// ordered by where both stand in it; known false when either is missing.
func listedNewer(listed []string, active, candidate string) (newer, known bool) {
	place := func(v string) int {
		for i, l := range listed {
			if l == v {
				return i
			}
		}
		return -1
	}
	c, a := place(candidate), place(active)
	if c < 0 || a < 0 {
		return false, false
	}
	return c < a, true
}

// dailyStep is what one tool's daily step said on a device.
type dailyStep struct {
	tool, output string
	ok           bool
}

// line is the step for the job's log: its last lines, and whether it
// failed.
func (s dailyStep) line(device string) string {
	said := lastLinesOf(s.output, 4)
	state := ""
	if !s.ok {
		state = " failed"
	}
	if said == "" {
		said = "done"
	}
	return fmt.Sprintf("%s's daily step on %s%s: %s", s.tool, device, state, said)
}

// dailySteps runs on device, in order, the daily step of each recipe that
// declares one: the daily job's last part, after its updates, whether or
// not the tool changed.
func dailySteps(f *toolsFleet, device string, recipes []toolRecipe) []dailyStep {
	var steps []dailyStep
	for _, r := range recipes {
		step := strings.TrimSpace(r.Daily)
		if step == "" {
			continue
		}
		ok, out, away := f.run(device, step+"\n", dailyTime)
		if away != nil {
			ok, out = false, away.detail
		}
		steps = append(steps, dailyStep{tool: r.Name, ok: ok, output: strings.TrimSpace(out)})
	}
	return steps
}

// updateFailedLine is the update's closing line: a refused token named
// there, as Attention shows that line alone.
func updateFailedLine(details []string) string {
	var daily []string
	token := false
	for _, d := range details {
		if strings.Contains(d, "'s daily step on ") {
			daily = append(daily, d)
		}
		if strings.Contains(d, "GitHub refused the token") {
			token = true
		}
	}
	if len(daily) > 0 && len(daily) == len(details) {
		return "the tools are current, but a daily step failed: " + strings.Join(daily, "; ")
	}
	if token {
		return "not every tool was updated: GitHub refused the releases token, a new one goes in ~/.config/linuxmice/github-releases-token (0600); a failed one's previous version is still active"
	}
	return "not every tool was updated; a failed one's previous version is still active"
}

// textInstall is one install's lines.
func textInstall(r InstallReport) string {
	var first string
	switch {
	case r.Success == nil:
		first = fmt.Sprintf("Would install %s %s (%s) on %s.", r.Tool, r.Version, r.Target, r.Device)
	case *r.Success:
		first = r.Detail
	default:
		first = fmt.Sprintf("%s on %s: %s", r.Tool, r.Device, r.Detail)
	}
	lines := []string{first}
	if r.Success == nil && len(r.Available) > 1 {
		lines = append(lines, "  older versions (for --version): "+strings.Join(r.Available[1:], ", "))
	}
	return strings.Join(lines, "\n")
}
