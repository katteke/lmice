package main

// lmice on a Windows PC of the fleet, updated from the controller
// (a roll used to never reach a native Windows PC, so a PC kept an older
// lmice.exe without its Start entry, and typing lmice in Start showed "Run
// command" and nothing more). `lmice tools roll lmice` and
// `lmice tools install lmice -d PC` hand each native Windows PC to here
// (crates/lmice ops.rs, app/mod.rs): the PC runs the install line's own
// script (install.ps1, its ending "update") over its own SSH, so it
// downloads the build from the install site and checks it there as the
// line does (its checksum, its signature by the lmice.exe in use or minisign.exe),
// then what a rerun of the line brings: PATH, the Settings entry, gui.txt
// and the Start entry. Nothing else: no health, no join.
//
// The products beside lmice.exe (the install site's own, `installer build
// --with`) come along: every update brings those already in
// products\NAME on the PC to the site's newest, first, and `lmice tools
// install NAME` (the roll of a tool whose recipe has a Windows build) adds
// NAME there too. Each is checked as lmice.exe is; its answer is its own
// line, "lmice-update: product NAME STATE VERSION".
//
//	lmice tools install lmice -d PC [-d PC...] [-y|-n] [-o json]
//	lmice tools install lmice --fleet   every native Windows PC (the roll)
//	lmice tools install NAME -d PC | --fleet   a product the site carries
//
// A held PC and one Tailscale has not seen are skipped with their reason.
// A build Windows refuses to start (Smart App Control, a policy) is kept
// aside on the PC and the lmice.exe in use stays: the answer says so, and
// nothing tries again until the next roll.

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const windowsRollSchema = "linuxmice.tools.install.windows.v1"

// windowsRolled is one PC's answer. State: installed, current, blocked,
// failed or skipped.
type windowsRolled struct {
	Device  string `json:"device"`
	State   string `json:"state"`
	Version string `json:"version,omitempty"`
	// Running: what lmice.exe on the PC says it is after the run.
	Running string `json:"running,omitempty"`
	// Start: what the Start entry starts (its target, then its words).
	Start  string `json:"start,omitempty"`
	Detail string `json:"detail"`
	// Products: each product the update brought, by name: its state
	// (installed, current, failed, none: no build for this PC, unread)
	// and version.
	Products map[string]string `json:"products,omitempty"`
}

type windowsRollReport struct {
	Schema string `json:"schema_version"`
	Site   string `json:"site"`
	// Tool: lmice, or the product this install brings beside it.
	Tool    string          `json:"tool"`
	Version string          `json:"version"`
	Devices []windowsRolled `json:"devices"`
}

// windowsRollRun runs the script on the PC; a variable, so a test reaches
// no device.
var windowsRollRun = scriptOn

// windowsRollSite is the install site this machine serves (the release
// host's), whose build and scripts the PCs take; a variable for tests.
var windowsRollSite = func() (siteState, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return siteState{}, err
	}
	dir := defaultSiteDir(home)
	s, ok := readSite(dir)
	if !ok {
		return siteState{}, fmt.Errorf("no install site in %s: a Windows PC takes lmice from the install site, so run this on the release host (lmice tools installer build there writes it)", dir)
	}
	return s, nil
}

// windowsInstall is `lmice tools install lmice` (or a product the install
// site carries beside it) for Windows PCs.
func windowsInstall(opts cli.Options, words []string, out io.Writer) (err error) {
	usage := cli.UsageError("usage: lmice tools install lmice|NAME -d PC [-d PC...] | --fleet [--version V] [-y|-n] (a native Windows PC takes lmice, and a product beside it, from the install site)")
	if len(words) == 0 || words[0] != siteTool && !siteProductPattern.MatchString(words[0]) {
		return usage
	}
	tool := words[0]
	version := ""
	for i := 1; i < len(words); i++ {
		switch {
		case words[i] == "--update":
		case words[i] == "--version" && i+1 < len(words):
			i++
			version = words[i]
		case strings.HasPrefix(words[i], "--version="):
			version = strings.TrimPrefix(words[i], "--version=")
		default:
			return usage
		}
	}
	if len(opts.Devices) == 0 && !opts.Fleet {
		return usage
	}
	site, err := windowsRollSite()
	if err != nil {
		return err
	}
	if !slices.Contains(site.Targets, "windows-x86_64") {
		return fmt.Errorf("the install site's lmice %s has no Windows build (it has: %s)", site.Version, strings.Join(site.Targets, ", "))
	}
	// A product: the site's own, with a Windows build (installer build
	// --with on the release host carries it).
	want, products := site.Version, []string(nil)
	if tool != "lmice" {
		p, ok := siteProductNamed(site.Products, tool)
		switch {
		case !ok:
			return fmt.Errorf("the install site carries no %s beside lmice (it carries: %s), so no Windows PC can take it from there: on the release host, lmice tools installer build --with %s -y", tool, namesOrNone(productNames(site.Products)), strings.Join(append(productNames(site.Products), tool), ","))
		case !slices.Contains(p.Targets, "windows-x86_64"):
			return fmt.Errorf("the install site's %s %s has no Windows build (it has: %s): publish one (its recipe's windows = true), then lmice tools installer build -y on the release host", tool, p.Version, strings.Join(p.Targets, ", "))
		}
		want, products = p.Version, []string{tool}
	}
	if version != "" && version != want {
		return fmt.Errorf("the install site offers %s %s, not %s: a Windows PC takes the site's newest (lmice tools installer build on the release host)", tool, want, version)
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	pcs, err := windowsPCs(this, machines, opts)
	if err != nil {
		return err
	}
	report := windowsRollReport{Schema: windowsRollSchema, Site: site.Base, Tool: tool, Version: want, Devices: []windowsRolled{}}
	if len(pcs) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, "No native Windows PC in this fleet; nothing changed.")
		return err
	}
	names := make([]string, len(pcs))
	for i, m := range pcs {
		names[i] = m.ID
	}
	question := fmt.Sprintf("Update lmice on %s to %s from %s (the install line's own script over each PC's SSH: lmice.exe, PATH, the Settings entry, gui.txt and the Start entry, and the products already beside lmice.exe; nothing else)?", strings.Join(names, ", "), site.Version, site.Base)
	if tool != "lmice" {
		question = fmt.Sprintf("Put %s %s beside lmice.exe on %s from %s, with lmice itself brought to %s (the install line's own script over each PC's SSH, each build checked there)?", tool, want, strings.Join(names, ", "), site.Base, site.Version)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.install", question, err) }()
	// In the update ending the products written in are the ones it brings.
	script := renderPowerShell(site.Base, this, nil, products, nil, "update")
	report.Devices = make([]windowsRolled, len(pcs))
	var wg sync.WaitGroup
	for i, m := range pcs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report.Devices[i] = rollWindowsPC(m, this, script, site.Version)
			if tool != "lmice" {
				report.Devices[i] = productRolled(report.Devices[i], tool, want)
			} else {
				report.Devices[i].Detail += productsNote(report.Devices[i].Products)
			}
		}()
	}
	wg.Wait()
	failed := false
	for _, d := range report.Devices {
		failed = failed || d.State == "failed" || d.State == "blocked"
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, report); err != nil {
			return err
		}
	} else {
		for _, d := range report.Devices {
			fmt.Fprintf(out, "%-14s %-9s %s\n", d.Device, d.State, d.Detail)
		}
	}
	if failed {
		return cli.RemoteExit{Code: 1}
	}
	return nil
}

// windowsPCs are the native Windows PCs -d names (each must be one), or
// with --fleet every one in the fleet.
func windowsPCs(this string, machines []Machine, opts cli.Options) ([]Machine, error) {
	if len(opts.Devices) == 0 && opts.Fleet {
		var pcs []Machine
		for _, m := range machines {
			if m.Windows && m.Kind == "device" && m.Refused == "" {
				pcs = append(pcs, m)
			}
		}
		return pcs, nil
	}
	pcs, err := machinesFor(this, machines, opts)
	if err != nil {
		return nil, err
	}
	for _, m := range pcs {
		if !m.Windows || m.Kind != "device" {
			return nil, fmt.Errorf("%s is not a native Windows PC of the fleet: lmice tools install lmice -d %s is lmice's own install there", m.ID, m.ID)
		}
	}
	return pcs, nil
}

// rollWindowsPC runs the update on one PC and reads its answer.
func rollWindowsPC(m Machine, this, script, version string) windowsRolled {
	if m.leftAlone() != "" {
		return windowsRolled{Device: m.ID, State: "skipped", Detail: m.leftAlone()}
	}
	// A script stdin cannot carry is not sent, and the roll says why (else
	// the refusal went to the PC's stderr, which this parser does not
	// read, and the roll said only "the install script gave no answer").
	if why := powershellStdinRefusal(powershellPrelude + script); why != "" {
		return windowsRolled{Device: m.ID, State: "failed", Version: version, Detail: "lmice did not send the update script: " + why + "; the lmice.exe in use stays as it was"}
	}
	answer, r, err := windowsRollRun(m, this, "", script, 10*time.Minute)
	if err != nil {
		return windowsRolled{Device: m.ID, State: "skipped", Detail: "not reached: " + strings.TrimPrefix(err.Error(), m.ID+": ")}
	}
	got := parseWindowsRoll(m.ID, answer, version)
	if got.State == "installed" {
		forgetInstalledBatch(m, this)
	}
	if r.TimedOut && got.State == "failed" {
		got.Detail = "the update did not finish within 10 minutes; the lmice.exe in use stays unless it said Installed"
	}
	return got
}

// parseWindowsRoll reads install.ps1's "lmice-update:" lines.
func parseWindowsRoll(device, answer, version string) windowsRolled {
	got := windowsRolled{Device: device, State: "failed", Version: version}
	var said []string
	// The builds kept aside that were tried first, in the order tried (the
	// one waiting longest first): those that run now and those still refused.
	var ran, refused []string
	asideVersion := ""
	// answered: what the refused build said when it was started (install.ps1's
	// "said" line), so a refusal shows Windows' own words.
	answered := ""
	for _, line := range strings.Split(strings.ReplaceAll(answer, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "lmice-update: ")
		if !ok {
			if strings.HasPrefix(line, "lmice install: ") || strings.HasPrefix(line, "No Start menu entry") || strings.HasPrefix(line, "Could not ") {
				said = append(said, strings.TrimPrefix(line, "lmice install: "))
			}
			continue
		}
		word, value, _ := strings.Cut(rest, " ")
		switch word {
		case "product":
			// product NAME STATE [VERSION]
			if name, state, ok := strings.Cut(value, " "); ok && siteProductPattern.MatchString(name) {
				if got.Products == nil {
					got.Products = map[string]string{}
				}
				got.Products[name] = state
			}
		case "installed", "current", "blocked":
			got.State = word
		case "aside-installed", "aside-blocked":
			// A build Windows refused before, tried first (install.ps1):
			// its version, then since when it was kept aside.
			aside, since, _ := strings.Cut(value, " ")
			named := fmt.Sprintf("%s (kept aside since %s)", aside, since)
			if word == "aside-installed" {
				ran, asideVersion = append(ran, named), aside
			} else {
				refused = append(refused, named)
			}
		case "start":
			got.Start = value
		case "running":
			got.Running = strings.TrimPrefix(value, "lmice ")
		case "said":
			answered = value
		}
	}
	why := strings.Join(said, "; ")
	stillRefused := ""
	if len(refused) > 0 {
		stillRefused = "; still refused: " + strings.Join(refused, ", ")
	}
	switch {
	case got.State == "blocked" && len(ran) > 0:
		// A build kept aside before runs now and is in use; the newest is
		// kept aside beside the one waiting longest.
		got.State, got.Version = "installed", asideVersion
		if got.Running != asideVersion {
			got.State = "failed"
			got.Detail = fmt.Sprintf("lmice.exe there answers %q after installing %s", got.Running, strings.Join(ran, ", then "))
			return got
		}
		got.Detail = fmt.Sprintf("installed %s%s; the newest %s blocked, kept aside; %s", strings.Join(ran, ", then "), stillRefused, version, startEntryNote(got.Start))
		return got
	case got.State == "blocked" && len(refused) > 0:
		got.Detail = fmt.Sprintf("the newest %s blocked, kept aside; still refused: %s; the lmice.exe in use stays as it was%s; tried again at the next roll", version, strings.Join(refused, ", "), map[bool]string{true: " (" + got.Running + ")", false: ""}[got.Running != ""])
		return got
	case len(ran) > 0 && got.State == "installed":
		why = strings.TrimPrefix(why+"; ", "; ") + "first " + strings.Join(ran, ", then ") + ", which ran"
	}
	switch got.State {
	case "blocked":
		heard := ""
		if answered != "" {
			heard = fmt.Sprintf("it answered %q; ", answered)
		}
		got.Detail = fmt.Sprintf("Windows refused to start the new build %s (%sSmart App Control on Windows 11, or a policy for programs in a person's own folders): it is kept aside on the PC (blocked\\%s beside its lmice.exe) and the lmice.exe in use stays as it was%s; not tried again until the next roll", version, heard, version, map[bool]string{true: " (" + got.Running + ")", false: ""}[got.Running != ""])
		return got
	case "failed":
		if why == "" {
			why = "the install script gave no answer"
		}
		got.Detail = why + "; the lmice.exe in use stays as it was"
		return got
	}
	if got.Running != version {
		got.State = "failed"
		got.Detail = fmt.Sprintf("lmice.exe there answers %q after the update, not %s", got.Running, version)
		return got
	}
	start := startEntryNote(got.Start)
	if got.State == "current" {
		got.Detail = fmt.Sprintf("already %s; %s", version, start)
	} else {
		got.Detail = fmt.Sprintf("%s from the install site, checked on the PC; %s", version, start)
	}
	if why != "" {
		got.Detail += "; " + why
	}
	return got
}

// startEntryNote says what the Start entry starts: lmice.exe itself with
// no words is the only right answer (a shortcut to a script was flagged as
// a trojan loader).
func startEntryNote(start string) string {
	target, args, _ := strings.Cut(start, "|")
	switch {
	case start == "" || start == "none":
		return "no Start entry (typing lmice in Start finds lmice.exe on PATH)"
	case (strings.HasSuffix(strings.ToLower(target), `\.lmice\lmice.exe`) || strings.HasSuffix(strings.ToLower(target), `\lmice\lmice.exe`)) && strings.TrimSpace(args) == "":
		return "the Start entry starts lmice.exe itself"
	}
	return fmt.Sprintf("the Start entry starts %s %s, not lmice.exe alone", target, args)
}

// siteProductNamed is the product the site carries by that name.
func siteProductNamed(products []siteProduct, name string) (siteProduct, bool) {
	for _, p := range products {
		if p.Name == name {
			return p, true
		}
	}
	return siteProduct{}, false
}

func namesOrNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// productRolled is a PC's answer for the product an install brings: its
// own line decides, and what lmice.exe's update said follows it.
func productRolled(got windowsRolled, tool, version string) windowsRolled {
	if got.State == "skipped" {
		return got
	}
	lmice := fmt.Sprintf("lmice: %s, %s", got.State, got.Detail)
	state, _, _ := strings.Cut(got.Products[tool], " ")
	out := windowsRolled{Device: got.Device, Version: version, Running: got.Running, Start: got.Start, Products: got.Products}
	switch state {
	case "installed":
		out.State, out.Detail = "installed", fmt.Sprintf("%s %s beside lmice.exe, from the install site, checked on the PC; %s", tool, version, lmice)
	case "current":
		out.State, out.Detail = "current", fmt.Sprintf("already %s %s; %s", tool, version, lmice)
	case "":
		out.State, out.Detail = "failed", fmt.Sprintf("the PC said nothing of %s; %s", tool, lmice)
	default:
		out.State, out.Detail = "failed", fmt.Sprintf("%s %s %s there (why: the PC's own lines); %s", tool, version, state, lmice)
	}
	return out
}

// productsNote is what an update of lmice said of the products beside it.
func productsNote(products map[string]string) string {
	if len(products) == 0 {
		return ""
	}
	names := make([]string, 0, len(products))
	for name := range products {
		names = append(names, name)
	}
	sort.Strings(names)
	for i, name := range names {
		names[i] = name + " " + products[name]
	}
	return "; beside it: " + strings.Join(names, ", ")
}
