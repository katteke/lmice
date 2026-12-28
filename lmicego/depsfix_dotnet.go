package main

// `lmice deps fix` on a Windows PC: the .NET runtimes, moved on by
// Microsoft's own installer of the same major.minor's newest patch (done by
// hand on a test PC, ASP.NET Core's x86 runtime 8.0.14 with 19
// advisories to 8.0.34, then made this step). A runtime pack NuGet's
// advisories name (Microsoft.AspNetCore.App.Runtime.win-x86) has its
// installer in Microsoft's release metadata
// (builds.dotnet.microsoft.com/dotnet/release-metadata/MAJOR.MINOR/releases.json):
//
//   - Microsoft.AspNetCore.App: aspnetcore-runtime-win-ARCH.exe
//   - Microsoft.WindowsDesktop.App: windowsdesktop-runtime-win-ARCH.exe, which
//     carries the base runtime too, so it is also the one for
//     Microsoft.NETCore.App when the PC has the Desktop runtime of that
//     version and architecture
//   - Microsoft.NETCore.App: dotnet-runtime-win-ARCH.exe
//
// always the same major.minor's newest patch, which must be at or past the
// advisory's fixed version: a major version is never jumped. The metadata is
// read here; the PC gets each file's name, address and SHA-512, downloads
// them, checks each against that hash and a valid Authenticode signature of
// Microsoft Corporation, installs nothing when one fails, then runs each
// installer quietly (dotnet-fix.ps1). The account lmice logs in with must be
// an administrator (its SSH session is then elevated); otherwise the step is
// a plan for an administrator. A runtime installed for the account
// (~\.dotnet, by dotnet-install) is the account's own command.
//
// The installer removes the older patch's folder while a program started
// before it keeps running on it, and that program's next load from the
// folder fails: a graphics vendor's Windows service, left on a removed
// .NET 10.0.10, crashed at the next shutdown, unable to load
// netstandard, after Windows Installer had said exit 0. So the PC reads
// which processes run on a runtime folder before the installers, and which
// of them still run on one that is gone after: each such Windows service is
// restarted and checked running, any other program is named and never
// stopped, and the step is done with a follow-up (FollowUp): the PC
// restarted, or those programs closed and opened again, before its next
// shutdown. The plan names both from the same read. An x86 runtime's users
// are 32-bit processes, of which Windows PowerShell's 64-bit session is
// shown only WOW64's own modules (on a test PC a driver assistant's two
// services on x86 .NET 8), so 32-bit PowerShell reads those with the same
// function (dotnetRead32); when it cannot, they are unread with why, and
// after an x86 runtime moved on, a follow-up.

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed dotnet-fix.ps1
var dotnetFixScript string

// dotnetMetaAPI is Microsoft's release metadata (a variable, so a test
// points it at its own).
var dotnetMetaAPI = "https://builds.dotnet.microsoft.com/dotnet/release-metadata"

// dotnetPack is a runtime pack's name as the Windows deps probe writes it:
// its product and architecture.
var dotnetPack = regexp.MustCompile(`^Microsoft\.(NETCore|AspNetCore|WindowsDesktop)\.App\.Runtime\.win-(x64|x86|arm64)$`)

var dotnetVersion = regexp.MustCompile(`^([0-9]+\.[0-9]+)\.[0-9]+$`)

// What Microsoft's metadata says of a file, before it reaches a command on
// the PC: its own address, a SHA-512 in hex.
var (
	dotnetURL  = regexp.MustCompile(`^https://(builds\.dotnet\.microsoft\.com|download\.visualstudio\.microsoft\.com)/[A-Za-z0-9._/-]+\.exe$`)
	dotnetHash = regexp.MustCompile(`^[0-9a-f]{128}$`)
)

// dotnetProduct: a product's section in the metadata, its installer's name
// before -win-ARCH.exe, its name in words, and the shared frameworks its
// installer puts in dotnet\shared (the Desktop runtime's carries the base
// runtime).
type dotnetProduct struct {
	section, file, words string
	frameworks           []string
}

var dotnetProducts = map[string]dotnetProduct{
	"NETCore":        {"runtime", "dotnet-runtime", ".NET Runtime", []string{"Microsoft.NETCore.App"}},
	"AspNetCore":     {"aspnetcore-runtime", "aspnetcore-runtime", "ASP.NET Core Runtime", []string{"Microsoft.AspNetCore.App"}},
	"WindowsDesktop": {"windowsdesktop", "windowsdesktop-runtime", ".NET Desktop Runtime", []string{"Microsoft.WindowsDesktop.App", "Microsoft.NETCore.App"}},
}

// dotnetCheck is the check every file gets before anything installs.
const dotnetCheck = "its SHA-512 against the one in Microsoft's release metadata, and a valid Authenticode signature whose subject names O=Microsoft Corporation"

// FixFile is one installer a Windows step downloads, checks and runs.
type FixFile struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	URL      string   `json:"url"`
	SHA512   string   `json:"sha512"`
	Runtimes []string `json:"runtimes"`
	Check    string   `json:"check"`

	// frameworks: the shared frameworks it installs; shared: the
	// dotnet\shared folders of the runtimes it moves on.
	frameworks, shared []string
}

// FixProcesses is what a Windows PC's .NET step reads of the processes on
// a runtime folder (dotnet-fix.ps1, from each process's loaded modules).
type FixProcesses struct {
	// Running, in the plan: each process on a patch the step replaces,
	// with the Windows services it is (the step restarts those).
	Running []FixProcess `json:"running,omitempty"`
	// Stranded, after -y: each process still running on a runtime folder
	// the installers removed; Restarted: each such service's restart.
	Stranded  []FixProcess `json:"stranded,omitempty"`
	Restarted []FixRestart `json:"restarted,omitempty"`
	// Unread: the processes whose modules neither 64-bit nor 32-bit
	// PowerShell could read (a protected process), so whether they run on
	// such a folder is not known.
	Unread      int      `json:"unread"`
	UnreadNames []string `json:"unread_names,omitempty"`
	// Read32: how 32-bit PowerShell's read of the 32-bit processes went:
	// "ok", "none" (no 32-bit process), or "failed", with Read32Why and
	// Unread32, the 32-bit processes left unread for it (among Unread).
	Read32    string   `json:"read_32bit,omitempty"`
	Read32Why string   `json:"read_32bit_why,omitempty"`
	Unread32  []string `json:"unread_32bit,omitempty"`
	// RestartWanted: the PC wants a restart, or the Programs closed and
	// opened again, before its next shutdown (also an installer's 3010).
	RestartWanted bool     `json:"restart_wanted"`
	Programs      []string `json:"programs,omitempty"`
}

// FixProcess is one process on a runtime folder.
type FixProcess struct {
	Name      string   `json:"name"`
	PID       int      `json:"pid"`
	Framework string   `json:"framework"`
	Version   string   `json:"version"`
	Services  []string `json:"services,omitempty"`
}

// FixRestart is a stranded Windows service's restart: ok, or failed and
// why.
type FixRestart struct {
	Service string `json:"service"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

type dotnetFiles struct {
	Version string `json:"version"`
	Files   []struct {
		Name string `json:"name"`
		URL  string `json:"url"`
		Hash string `json:"hash"`
	} `json:"files"`
}

// dotnetChannel is a major.minor's releases.json, the parts deps fix reads.
type dotnetChannel struct {
	Channel  string `json:"channel-version"`
	Phase    string `json:"support-phase"`
	EOL      string `json:"eol-date"`
	Releases []struct {
		Version string       `json:"release-version"`
		Runtime *dotnetFiles `json:"runtime"`
		Asp     *dotnetFiles `json:"aspnetcore-runtime"`
		Desktop *dotnetFiles `json:"windowsdesktop"`
	} `json:"releases"`
	err error
}

// dotnetMeta reads one major.minor's metadata.
func dotnetMeta(mm string) dotnetChannel {
	address := dotnetMetaAPI + "/" + mm + "/releases.json"
	body, code, err := httpGet(registryClient, address, 32<<20)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("%s answered %d", address, code)
	}
	var c dotnetChannel
	if err == nil {
		if err = json.Unmarshal(body, &c); err == nil && c.Channel != mm {
			err = fmt.Errorf("%s names the channel %q", address, c.Channel)
		}
	}
	c.err = err
	return c
}

// newest is a product's newest installer for an architecture in the
// channel: the release with the highest version that has it.
func (c dotnetChannel) newest(product, arch string) (FixFile, bool) {
	want := dotnetProducts[product].file + "-win-" + arch + ".exe"
	var best FixFile
	for _, r := range c.Releases {
		files := map[string]*dotnetFiles{"NETCore": r.Runtime, "AspNetCore": r.Asp, "WindowsDesktop": r.Desktop}[product]
		if files == nil {
			continue
		}
		for _, f := range files.Files {
			if f.Name != want || (best.Version != "" && compareSemver(files.Version, best.Version) <= 0) {
				continue
			}
			best = FixFile{Name: f.Name, Version: files.Version, URL: f.URL, SHA512: strings.ToLower(f.Hash), Check: dotnetCheck}
		}
	}
	return best, best.Version != ""
}

// dotnetPlaces is each place of a finding a runtime pack's installer or
// dotnet-install could move on: the PC's .NET runtimes.
func dotnetPlaces(f DepsFinding) []string {
	if f.Ecosystem != "NuGet" || !dotnetPack.MatchString(f.Package) {
		return nil
	}
	var places []string
	for _, w := range f.Where {
		if kind, _, _ := strings.Cut(w, ": "); kind == "dotnet-runtime" && !strings.HasSuffix(w, " (unused)") {
			places = append(places, w)
		}
	}
	return places
}

// dotnetForAccount: runtimes installed for the account (~\.dotnet), which
// Microsoft's installers do not touch.
func dotnetForAccount(path string) bool {
	return strings.HasSuffix(strings.ToLower(strings.ReplaceAll(path, "/", `\`)), `\.dotnet\shared`)
}

// desktopBeside: the PC has the Desktop runtime of each base runtime's
// version and architecture in the same place.
func desktopBeside(dd DepsDevice, core []fixPkg, arch string) bool {
	for _, p := range core {
		_, path, _ := strings.Cut(p.where, ": ")
		found := false
		for _, s := range dd.Sources {
			if s.Kind != "dotnet-runtime" || s.Path != path {
				continue
			}
			for _, have := range s.pkgs {
				found = found || have[0] == "Microsoft.WindowsDesktop.App.Runtime.win-"+arch && have[1] == p.Version
			}
		}
		if !found {
			return false
		}
	}
	return len(core) > 0
}

// dotnetFixFor is dotnet-fix.ps1 filled in, without its comments.
func dotnetFixFor(apply bool, files []FixFile, day string) string {
	var code, lines []string
	for _, line := range strings.Split(dotnetFixScript, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}
	for _, f := range files {
		lines = append(lines, f.Name+"|"+f.URL+"|"+f.SHA512)
	}
	s := strings.Replace(strings.Join(code, "\n"), "@APPLY@", map[bool]string{true: "$true", false: "$false"}[apply], 1)
	s = strings.Replace(s, "@DAY@", day, 1)
	// The 32-bit read as -Command - takes it, without its last empty line
	// (a here-string holds no blank line; Read32 pipes one after it).
	s = strings.Replace(s, "@READ32@", strings.TrimSuffix(powershellStdin(dotnetRead32(code)), "\n\n"), 1)
	// No file named (a look-only run): an empty string, as a here-string
	// with nothing in it would be a blank line, which the stdin reader
	// refuses.
	if len(lines) == 0 {
		return strings.Replace(s, "$named = @'\n@FILES@\n'@", "$named = ''", 1)
	}
	return strings.Replace(s, "@FILES@", strings.Join(lines, "\n"), 1)
}

// dotnetRead32 is what dotnet-fix.ps1 hands 32-bit PowerShell: its own One
// and ReadModules, run without the WOW64 test (a 32-bit session is shown a
// 32-bit process's modules whole) on the roots it hands over in
// LMICE_DOTNET_SHARED, then done32=ok, so a read cut short is told from one
// that finished.
func dotnetRead32(code []string) string {
	keep := []string{"$ErrorActionPreference = 'SilentlyContinue'", "$ProgressPreference = 'SilentlyContinue'"}
	in := false
	for _, line := range code {
		if strings.HasPrefix(line, "function One(") {
			keep = append(keep, line)
		}
		if strings.HasPrefix(line, "function ReadModules(") {
			in = true
		}
		if in {
			keep = append(keep, line)
			in = line != "}"
		}
	}
	return strings.Join(append(keep, "ReadModules @($env:LMICE_DOTNET_SHARED -split ';') $false", "'done32=ok'"), "\n") + "\n"
}

// planDotnet makes a Windows PC's steps for its .NET runtimes: one step of
// Microsoft's installers (applied with -y when the account may install), a
// plan for runtimes installed for the account, and what cannot be moved on
// within its major.minor said with why. memo keeps each major.minor's
// metadata for the run.
func planDotnet(this string, d *FixDevice, dd DepsDevice, pkgs []fixPkg, memo map[string]dotnetChannel) []*FixStep {
	if len(pkgs) == 0 {
		return nil
	}
	var steps, none []*FixStep
	step := func(kind string, ps []fixPkg) *FixStep {
		st := &FixStep{Kind: kind, Findings: []string{}}
		var places []string
		for _, p := range ps {
			st.pkgs = append(st.pkgs, p)
			if !slices.Contains(st.Findings, p.label()) {
				st.Findings = append(st.Findings, p.label())
			}
			if !slices.Contains(places, p.where) {
				places = append(places, p.where)
			}
		}
		st.Place = strings.Join(places, "; ")
		return st
	}
	notHere := func(ps []fixPkg, what, why string) {
		st := step("dotnet", ps)
		st.Action, st.What, st.Why = "none", what, why
		none = append(none, st)
	}
	type group struct {
		arch, mm string
		by       map[string][]fixPkg
	}
	groups := map[string]*group{}
	var order []string
	account := map[string][]fixPkg{}
	var accountOrder []string
	for _, p := range pkgs {
		_, path, _ := strings.Cut(p.where, ": ")
		m := dotnetPack.FindStringSubmatch(p.Name)
		v := dotnetVersion.FindStringSubmatch(p.Version)
		switch {
		case dotnetForAccount(path):
			if account[path] == nil {
				accountOrder = append(accountOrder, path)
			}
			account[path] = append(account[path], p)
		case v == nil:
			notHere([]fixPkg{p}, fmt.Sprintf("%s %s", p.Name, p.Version), "its version is not one Microsoft's installers name (MAJOR.MINOR.PATCH)")
		default:
			key := m[2] + "|" + v[1]
			if groups[key] == nil {
				groups[key] = &group{arch: m[2], mm: v[1], by: map[string][]fixPkg{}}
				order = append(order, key)
			}
			groups[key].by[m[1]] = append(groups[key].by[m[1]], p)
		}
	}
	for _, path := range accountOrder {
		ps := account[path]
		var runtimes []string
		for _, p := range ps {
			m := dotnetPack.FindStringSubmatch(p.Name)
			r := map[string]string{"NETCore": "dotnet", "AspNetCore": "aspnetcore", "WindowsDesktop": "windowsdesktop"}[m[1]]
			mm := "MAJOR.MINOR"
			if v := dotnetVersion.FindStringSubmatch(p.Version); v != nil {
				mm = v[1]
			}
			if line := fmt.Sprintf("-Channel %s -Runtime %s", mm, r); !slices.Contains(runtimes, line) {
				runtimes = append(runtimes, line)
			}
		}
		st := step("dotnet-account", ps)
		st.Action = "plan"
		st.What = fmt.Sprintf("the .NET runtimes installed for the account in %s: %s", path, pkgsTo(ps))
		st.Command = fmt.Sprintf("Microsoft's dotnet-install.ps1 again, as that account, with -InstallDir %s and each of: %s", strings.TrimSuffix(strings.TrimSuffix(path, `\shared`), `/shared`), strings.Join(runtimes, "; "))
		st.Why = "installed for the account by dotnet-install, not by Microsoft's installer, which moves Program Files' runtimes only"
		steps = append(steps, st)
	}
	var files []FixFile
	var covered []fixPkg
	var notes []string
	for _, key := range order {
		g := groups[key]
		type pick struct {
			product string
			pkgs    []fixPkg
		}
		var picks []pick
		desk, core := g.by["WindowsDesktop"], g.by["NETCore"]
		if len(core) > 0 && desktopBeside(dd, core, g.arch) {
			desk, core = append(desk, core...), nil
		}
		if len(desk) > 0 {
			picks = append(picks, pick{"WindowsDesktop", desk})
		}
		if len(core) > 0 {
			picks = append(picks, pick{"NETCore", core})
		}
		if asp := g.by["AspNetCore"]; len(asp) > 0 {
			picks = append(picks, pick{"AspNetCore", asp})
		}
		c, read := memo[g.mm]
		if !read {
			c = dotnetMeta(g.mm)
			memo[g.mm] = c
		}
		eol := ""
		if c.err == nil && c.Phase == "eol" {
			eol = fmt.Sprintf(".NET %s is past its end of life (Microsoft's support-phase eol, since %s)", g.mm, cmp.Or(c.EOL, "its eol-date"))
		}
		for _, pk := range picks {
			words := dotnetProducts[pk.product].words + " (" + g.arch + ")"
			var found []string
			for _, p := range pk.pkgs {
				found = append(found, fmt.Sprintf("%s %s (fixed in %s)", p.Name, p.Version, p.Fixed))
			}
			what := fmt.Sprintf("the %s %s on %s: %s", words, g.mm, d.Device, strings.Join(found, ", "))
			if c.err != nil {
				notHere(pk.pkgs, what, fmt.Sprintf("Microsoft's release metadata for %s could not be read (%v): read again with lmice deps fix -d %s -n", g.mm, c.err, d.Device))
				continue
			}
			f, ok := c.newest(pk.product, g.arch)
			if !ok {
				notHere(pk.pkgs, what, fmt.Sprintf("Microsoft's release metadata for %s names no %s-win-%s.exe", g.mm, dotnetProducts[pk.product].file, g.arch))
				continue
			}
			if !dotnetURL.MatchString(f.URL) || !dotnetHash.MatchString(f.SHA512) || dotnetVersion.FindStringSubmatch(f.Version) == nil || dotnetVersion.FindStringSubmatch(f.Version)[1] != g.mm {
				notHere(pk.pkgs, what, fmt.Sprintf("Microsoft's release metadata names %s %s at an address, hash or version lmice does not pass on to the PC (%s)", f.Name, f.Version, f.URL))
				continue
			}
			var short []string
			for _, p := range pk.pkgs {
				if compareSemver(f.Version, p.Fixed) < 0 && !slices.Contains(short, p.Fixed) {
					short = append(short, p.Fixed)
				}
			}
			if len(short) > 0 {
				why := fmt.Sprintf("Microsoft's newest %s patch of the %s is %s, before the fixed %s: nothing in %s fixes it, and deps fix never moves to another major version, so what uses it moves to a supported .NET", g.mm, words, f.Version, strings.Join(short, ", "), g.mm)
				if eol != "" {
					why += "; " + eol + ": no later patch will come"
				}
				notHere(pk.pkgs, what, why)
				continue
			}
			f.frameworks = dotnetProducts[pk.product].frameworks
			for _, p := range pk.pkgs {
				f.Runtimes = append(f.Runtimes, fmt.Sprintf("%s %s to %s", p.Name, p.Version, f.Version))
				if _, path, _ := strings.Cut(p.where, ": "); !slices.Contains(f.shared, path) {
					f.shared = append(f.shared, path)
				}
			}
			files = append(files, f)
			covered = append(covered, pk.pkgs...)
			if note := eol + fmt.Sprintf(": its last patch, %s, fixes these advisories, but no later patch will come, so what uses it moves to a supported .NET", f.Version); eol != "" && !slices.Contains(notes, note) {
				notes = append(notes, note)
			}
		}
	}
	if len(files) > 0 {
		st := step("dotnet", covered)
		st.Files = files
		var runtimes []string
		for _, f := range files {
			runtimes = append(runtimes, f.Runtimes...)
		}
		folder := `%ProgramData%\LinuxMice\dotnet-fix-` + fixToday()
		st.What = fmt.Sprintf("the .NET runtimes on %s, by Microsoft's installer of the same major.minor's newest patch: %s", d.Device, strings.Join(runtimes, ", "))
		st.Command = fmt.Sprintf("download each file into %s, check it, then run it with /install /quiet /norestart (exit 0 done, 3010 done with a restart wanted); then each Windows service still running on a runtime folder the installers removed is restarted (Restart-Service) and checked running, and any other program on one is named for a restart of the PC, never stopped", folder)
		st.Back = "Microsoft keeps every patch: the older one's installer from the same release metadata, /install /quiet /norestart; the files fetched stay in " + folder
		st.Why = "Microsoft's own installer of each runtime, which replaces the older patch of its major.minor in place, its folder removed while what runs on it keeps running; every file is checked before anything installs (" + dotnetCheck + "), and when one check fails nothing is installed"
		out, err := fixRun(d.m, this, dotnetFixFor(false, nil, fixToday()), 2*time.Minute)
		admin := ""
		if f := parseLook(out)["admin"]; err == nil && len(f) > 0 {
			admin = f[0][0]
			st.Processes = dotnetRunning(parseLook(out), files)
		}
		switch {
		case err != nil || admin == "":
			st.Action, st.Why = "none", fmt.Sprintf("the PC could not be asked whether the account lmice logs in with may install (%v %s); again: lmice deps fix -d %s -n", err, lastLine(strings.TrimSpace(out)), d.Device)
		case admin == "yes":
			st.Action = "apply"
		default:
			st.Action = "plan"
			st.Command = fmt.Sprintf("an administrator on %s runs each file below with /install /quiet /norestart after checking %s, then restarts each service named below (Restart-Service) and restarts the PC, or closes and reopens each program named, before its next shutdown, as they run on a patch the installer removes; or lmice deps fix -d %s -y once lmice logs in there as an administrator", d.Device, dotnetCheck, d.Device)
			st.Why = fmt.Sprintf("the account lmice logs in with on %s (%s) is not an administrator (its SSH session is not elevated), so an administrator runs it; ", d.Device, cmp.Or(dd.User, "its name not read")) + st.Why
		}
		if len(notes) > 0 {
			st.Why += "; " + strings.Join(notes, "; ")
		}
		steps = append([]*FixStep{st}, steps...)
	}
	sort.SliceStable(none, func(i, j int) bool { return none[i].What < none[j].What })
	return append(steps, none...)
}

// applyDotnet runs the step's installers on the PC, restarts the services
// left on a runtime folder they removed, and says what the PC lists
// afterwards and what a person still does.
func applyDotnet(this string, d *FixDevice, st *FixStep) *Tweak {
	out, err := fixRun(d.m, this, dotnetFixFor(true, st.Files, fixToday()), 45*time.Minute)
	facts := parseLook(out)
	dir := ""
	if f := facts["dir"]; len(f) > 0 {
		dir = f[0][0]
	}
	var installed, asked, runtimes []string
	x86 := false
	for _, f := range facts["installed"] {
		if len(f) == 2 {
			installed = append(installed, fmt.Sprintf("%s (exit %s)", f[0], f[1]))
			if f[1] == "3010" {
				asked = append(asked, f[0])
			}
			x86 = x86 || (strings.HasSuffix(f[0], "-win-x86.exe") && (f[1] == "0" || f[1] == "3010"))
		}
	}
	for _, f := range facts["runtime"] {
		runtimes = append(runtimes, strings.Join(f, "|"))
	}
	// What ran on a runtime folder, read by the PC before the installers;
	// none when it stopped before them.
	st.Processes = nil
	if len(facts["unread"]) > 0 {
		st.Processes = dotnetSettled(facts)
	}
	restarts := dotnetRestarts(st.Processes)
	st.FollowUp = dotnetFollowUp(st.Processes, asked, x86)
	var after []string
	if restarts != "" {
		after = append(after, restarts)
	}
	if st.FollowUp != "" {
		after = append(after, "a follow-up: "+st.FollowUp)
	}
	st.after = strings.Join(after, "; ")
	if e := facts["error"]; len(e) > 0 || err != nil || len(facts["done"]) == 0 {
		st.Outcome, st.Detail = "failed", dotnetFailure(d.Device, e, err, out, dir, installed)
		if restarts != "" {
			st.Detail += "; " + restarts
		}
		return nil
	}
	var versions, before []string
	for _, f := range st.Files {
		versions = append(versions, f.Name+" "+f.Version)
	}
	for _, p := range st.pkgs {
		before = append(before, p.Name+" "+p.Version)
	}
	st.Outcome = "done"
	st.Detail = "installed: " + strings.Join(installed, ", ")
	if restarts != "" {
		st.Detail += "; " + restarts
	}
	if ps := st.Processes; ps != nil && ps.Unread > 0 {
		st.Detail += fmt.Sprintf("; %d process(es) whose modules could not be read, so whether they ran on a removed folder is not known", ps.Unread)
		if ps.Read32 == "failed" && len(ps.Unread32) > 0 {
			st.Detail += fmt.Sprintf(" (among them the 32-bit %s, as 32-bit PowerShell's read failed: %s)", strings.Join(ps.Unread32, ", "), ps.Read32Why)
		}
	}
	st.Detail += "; the files kept in " + cmp.Or(dir, "the folder named above")
	if len(runtimes) > 0 {
		st.Detail += "; the PC lists now: " + strings.Join(runtimes, "; ")
	}
	what := fmt.Sprintf("the .NET runtimes moved on by Microsoft's installers (lmice deps fix): %s; before: %s", strings.Join(versions, ", "), strings.Join(before, ", "))
	if restarts != "" {
		what += "; " + restarts
	}
	return &Tweak{Name: tweakName("dotnet-runtimes"), What: what}
}

// dotnetRunning is the plan's read of the PC: the processes on a patch one
// of the files replaces, and those that could not be read.
func dotnetRunning(facts lookFacts, files []FixFile) *FixProcesses {
	ps := &FixProcesses{}
	dotnetUnread(ps, facts)
	for _, u := range facts["uses"] {
		if len(u) < 6 {
			continue
		}
		pid, err := strconv.Atoi(u[1])
		if err != nil || !dotnetReplaces(files, u[2], u[3], u[4]) {
			continue
		}
		p := FixProcess{Name: u[0], PID: pid, Framework: u[2], Version: u[3]}
		if u[5] != "" {
			p.Services = strings.Split(u[5], ",")
		}
		ps.Running = append(ps.Running, p)
		if len(p.Services) == 0 && !slices.Contains(ps.Programs, p.Name) {
			ps.Programs = append(ps.Programs, p.Name)
		}
	}
	ps.RestartWanted = len(ps.Programs) > 0
	return ps
}

// dotnetReplaces: a runtime folder (FRAMEWORK VERSION in SHARED) is one a
// file's installer replaces: a framework it installs, in a dotnet\shared
// whose runtimes it moves on, an older patch of its major.minor (the
// installer removes each, 10.0.8 and 10.0.10 alike).
func dotnetReplaces(files []FixFile, framework, version, shared string) bool {
	v := dotnetVersion.FindStringSubmatch(version)
	for _, f := range files {
		fv := dotnetVersion.FindStringSubmatch(f.Version)
		if v == nil || fv == nil || v[1] != fv[1] || compareSemver(version, f.Version) >= 0 || !slices.Contains(f.frameworks, framework) {
			continue
		}
		for _, s := range f.shared {
			if strings.EqualFold(s, shared) {
				return true
			}
		}
	}
	return false
}

// dotnetSettled is what the PC said after the installers: the stranded
// processes, each service's restart, what was not read, and whether a
// restart is wanted.
func dotnetSettled(facts lookFacts) *FixProcesses {
	ps := &FixProcesses{}
	dotnetUnread(ps, facts)
	for _, f := range facts["stranded"] {
		if len(f) < 4 {
			continue
		}
		if pid, err := strconv.Atoi(f[1]); err == nil {
			ps.Stranded = append(ps.Stranded, FixProcess{Name: f[0], PID: pid, Framework: f[2], Version: f[3]})
		}
	}
	for _, f := range facts["restarted"] {
		if len(f) < 2 {
			continue
		}
		outcome, detail, _ := strings.Cut(strings.Join(f[1:], "|"), " ")
		ps.Restarted = append(ps.Restarted, FixRestart{Service: f[0], Outcome: outcome, Detail: detail})
	}
	if f := facts["restart"]; len(f) > 0 && f[0][0] == "wanted" {
		ps.RestartWanted = true
		if len(f[0]) > 1 && f[0][1] != "" {
			ps.Programs = strings.Split(f[0][1], ", ")
		}
	}
	return ps
}

// dotnetUnread: how many processes could not be read, and their names,
// each once; how 32-bit PowerShell's read went, and the 32-bit processes
// it left unread.
func dotnetUnread(ps *FixProcesses, facts lookFacts) {
	names := func(list string) []string {
		var out []string
		for _, name := range strings.Split(list, ", ") {
			if name != "" && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
		return out
	}
	if f := facts["unread"]; len(f) > 0 {
		ps.Unread, _ = strconv.Atoi(f[0][0])
		if len(f[0]) > 1 {
			ps.UnreadNames = names(f[0][1])
		}
	}
	if f := facts["read32"]; len(f) > 0 {
		ps.Read32 = f[0][0]
		if ps.Read32 == "failed" && len(f[0]) > 1 {
			ps.Read32Why = f[0][1]
		}
		if ps.Read32 == "failed" && len(f[0]) > 2 {
			ps.Unread32 = names(f[0][2])
		}
	}
}

// dotnetRestarts says which services were restarted and which were not.
func dotnetRestarts(ps *FixProcesses) string {
	if ps == nil {
		return ""
	}
	var ok, failed, out []string
	for _, r := range ps.Restarted {
		if r.Outcome == "ok" {
			ok = append(ok, r.Service)
		} else {
			failed = append(failed, fmt.Sprintf("%s (%s)", r.Service, cmp.Or(r.Detail, r.Outcome)))
		}
	}
	if len(ok) > 0 {
		out = append(out, "restarted, as each ran on a runtime folder the installers removed, and running again: "+strings.Join(ok, ", "))
	}
	if len(failed) > 0 {
		out = append(out, "not restarted, though each ran on a runtime folder the installers removed: "+strings.Join(failed, ", "))
	}
	return strings.Join(out, "; ")
}

// dotnetFollowUp is what a person still does after the step: the PC
// restarted, or the programs on a removed runtime folder closed and opened
// again, before its next shutdown; a service lmice could not restart; the
// 32-bit processes not read when an x86 runtime was moved on (only a
// 32-bit process runs on one); an installer's 3010. Empty when nothing is
// left.
func dotnetFollowUp(ps *FixProcesses, asked []string, x86 bool) string {
	var parts []string
	if ps != nil && len(ps.Programs) > 0 {
		var versions []string
		for _, p := range ps.Stranded {
			if slices.Contains(ps.Programs, p.Name) && !slices.Contains(versions, p.Version) {
				versions = append(versions, p.Version)
			}
		}
		parts = append(parts, fmt.Sprintf("restart the PC before shutting down, or close and reopen: %s; they still run on .NET %s, whose folder this fix removed", strings.Join(ps.Programs, ", "), cmp.Or(strings.Join(versions, " and "), "a patch")))
	}
	if ps != nil {
		for _, r := range ps.Restarted {
			if r.Outcome != "ok" {
				parts = append(parts, fmt.Sprintf("restart the service %s, or the PC, before shutting down (as an administrator: Restart-Service %s): it ran on a .NET folder this fix removed and lmice's restart failed (%s)", r.Service, r.Service, cmp.Or(r.Detail, r.Outcome)))
			}
		}
	}
	if ps != nil && x86 && ps.Read32 == "failed" && len(ps.Unread32) > 0 {
		parts = append(parts, fmt.Sprintf("restart the PC before shutting down, or close and reopen: %s; they are 32-bit and 32-bit PowerShell could not read them (%s), so whether they run on the x86 .NET patch this fix replaced is not known", strings.Join(ps.Unread32, ", "), ps.Read32Why))
	}
	if len(asked) > 0 {
		parts = append(parts, fmt.Sprintf("restart the PC: an installer wants it to finish (exit 3010: %s)", strings.Join(asked, ", ")))
	}
	return strings.Join(parts, "; ")
}

// textProcesses writes a .NET step's processes, one line per process.
func textProcesses(b *strings.Builder, ps *FixProcesses) {
	if ps == nil {
		return
	}
	group := func(list []FixProcess) ([]FixProcess, map[int][]string) {
		var first []FixProcess
		on := map[int][]string{}
		for _, p := range list {
			if on[p.PID] == nil {
				first = append(first, p)
			}
			on[p.PID] = append(on[p.PID], p.Framework+" "+p.Version)
		}
		return first, on
	}
	running, on := group(ps.Running)
	for _, p := range running {
		if len(p.Services) > 0 {
			fmt.Fprintf(b, "     restarts: the service %s, %s (pid %d), on %s, a patch the step replaces\n", strings.Join(p.Services, ", "), p.Name, p.PID, strings.Join(on[p.PID], " and "))
		} else {
			fmt.Fprintf(b, "     wants a restart: %s (pid %d), on %s, a patch the step replaces: a program lmice never stops, so the PC restarted, or it closed and opened again, before the next shutdown\n", p.Name, p.PID, strings.Join(on[p.PID], " and "))
		}
	}
	stranded, on := group(ps.Stranded)
	for _, p := range stranded {
		fmt.Fprintf(b, "     stranded: %s (pid %d), on %s, whose folder the installers removed\n", p.Name, p.PID, strings.Join(on[p.PID], " and "))
	}
	for _, r := range ps.Restarted {
		fmt.Fprintf(b, "     restarted: %s: %s", r.Service, r.Outcome)
		if r.Detail != "" {
			fmt.Fprintf(b, " (%s)", r.Detail)
		}
		b.WriteString("\n")
	}
	if ps.Unread > 0 {
		fmt.Fprintf(b, "     unread: %d process(es) whose modules could not be read (a protected process, or one that ended while it was read), so whether they run on such a folder is not known: %s\n", ps.Unread, strings.Join(ps.UnreadNames, ", "))
	}
	switch {
	case ps.Read32 == "failed" && len(ps.Unread32) > 0:
		fmt.Fprintf(b, "     32-bit not read: 32-bit PowerShell's read of the 32-bit processes failed (%s), so whether these run on an x86 runtime folder is not known: %s\n", ps.Read32Why, strings.Join(ps.Unread32, ", "))
	case ps.Read32 == "failed":
		fmt.Fprintf(b, "     32-bit not read: 32-bit PowerShell's read failed (%s); no process was seen as 32-bit\n", ps.Read32Why)
	}
}

// dotnetFailure says what stopped the step, what was installed before it,
// and the next command.
func dotnetFailure(device string, e [][]string, err error, out, dir string, installed []string) string {
	again := "lmice deps fix -d " + device + " -n reads Microsoft's metadata and the PC again"
	kept := ""
	if dir != "" {
		kept = "; the files are kept in " + dir
	}
	if len(e) == 0 || len(e[0]) < 3 {
		msg := fmt.Sprintf("the PC did not finish the step (%v %s)", err, lastLine(strings.TrimSpace(out)))
		if len(installed) > 0 {
			msg += "; installed before that: " + strings.Join(installed, ", ")
		}
		return msg + "; " + again
	}
	kind, name, detail := e[0][0], e[0][1], strings.Join(e[0][2:], "|")
	switch kind {
	case "admin":
		return fmt.Sprintf("the account lmice logs in with on %s is not an administrator (%s): nothing was installed; an administrator runs each file of the plan (%s)", device, detail, again)
	case "download":
		return fmt.Sprintf("%s could not be downloaded (%s): nothing was installed%s; %s", name, detail, kept, again)
	case "hash":
		return fmt.Sprintf("%s's SHA-512 is not the one Microsoft's release metadata names (the PC read %s): nothing was installed%s to look at; %s", name, cmp.Or(detail, "none"), kept, again)
	case "signature":
		return fmt.Sprintf("%s has no valid Authenticode signature of Microsoft Corporation (%s): nothing was installed%s to look at; %s", name, strings.TrimSpace(detail), kept, again)
	case "install":
		msg := fmt.Sprintf("the installer %s did not finish (%s)", name, detail)
		var before []string
		for _, i := range installed {
			if !strings.HasPrefix(i, name+" ") {
				before = append(before, i)
			}
		}
		if len(before) > 0 {
			msg += "; installed before it: " + strings.Join(before, ", ")
		}
		return msg + "; nothing after it ran" + kept + "; lmice deps -d " + device + " reads what the PC holds now (Windows Installer's 1618: another installation was running, try again)"
	}
	return fmt.Sprintf("%s: %s %s%s; %s", kind, name, detail, kept, again)
}
