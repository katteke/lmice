// lmice deps updates: a Debian, Ubuntu or Mint machine's pending apt
// updates, each judged by the fleet's release-age rule (aptpending.go):
// a security release at once (from a security pocket, or the fixed
// version of a known vulnerability deps finds there), a routine one once
// it is depsMinAge days old, one whose day is unknown or that Ubuntu still
// phases out held. `lmice servers update` installs what it says now.

package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
)

const depsUpdatesSchema = "linuxmice.deps.updates.v1"

// DepsUpdates is one machine's pending apt updates, judged.
type DepsUpdates struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	// System: apt, or "other" where there is no apt (Arch's pacman
	// updates the whole system at once; nothing is chosen per package).
	System     string       `json:"system"`
	MinAgeDays int          `json:"min_age_days"`
	Updates    []aptVerdict `json:"updates"`
	// Now are the updates to install now, as NAME=VERSION.
	Now []string `json:"now"`
	// Notes: what was not read (the known vulnerabilities, when deps
	// could not read them).
	Notes []string `json:"notes,omitempty"`
}

// depsUpdatesTimeout: apt's own reads on a small server.
const depsUpdatesTimeout = 90 * time.Second

func runDepsUpdates(opts cli.Options, args []string, out io.Writer) error {
	usage := "lmice deps updates [-d D] [-o json]"
	if len(args) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice deps updates: unexpected %q (%s)", args[0], usage))
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return cli.UsageError("one device at a time: " + usage)
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	report, err := readDepsUpdates(m, this, time.Now(), func() (DepsReport, error) {
		return collectDeps(this, []Machine{m}, false, "", "")
	})
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, textDepsUpdates(report))
	return err
}

// readDepsUpdates reads m's pending updates and judges them; vulns is deps'
// report of m, asked only when a routine-looking update waits.
func readDepsUpdates(m Machine, this string, now time.Time, vulns func() (DepsReport, error)) (DepsUpdates, error) {
	r := DepsUpdates{SchemaVersion: depsUpdatesSchema, Device: m.ID, System: "other", MinAgeDays: depsMinAge, Updates: []aptVerdict{}, Now: []string{}}
	if m.Windows {
		return r, nil
	}
	answer, err := wholeAnswer(m, this, "ap_phasing=1\n"+aptPendingProbe, "", depsUpdatesTimeout)
	if err != nil {
		return r, err
	}
	p := parseAptPending(strings.Split(answer, "\n"))
	if !p.Read {
		return r, nil
	}
	r.System = "apt"
	fixes := func(aptUpdate) string { return "" }
	if slices.ContainsFunc(p.Updates, func(u aptUpdate) bool { return !u.Security && aptSecurityClientKind(u) == "" }) {
		report, err := vulns()
		switch {
		case err != nil:
			r.Notes = append(r.Notes, "the known vulnerabilities were not read (lmice deps -d "+m.ID+"): "+err.Error())
		default:
			fixes = aptFixes(report, m.ID)
		}
	}
	r.Updates = judgeAptPending(p, fixes, now)
	for _, v := range r.Updates {
		if v.Action == "now" {
			r.Now = append(r.Now, v.Name+"="+v.To)
		}
	}
	return r, nil
}

// aptFixes: the advisory a pending update fixes, from deps' findings of the
// machine's own system packages (by the package's or its source package's
// name): the candidate is at or past the fixed version, the installed one
// before it.
func aptFixes(report DepsReport, device string) func(aptUpdate) string {
	var found []DepsFinding
	for _, d := range report.Devices {
		if d.Device != device {
			continue
		}
		for _, f := range d.Findings {
			if f.Rule == "vulnerability" && f.Fixed != "" && f.Container == "" && f.Advisory != "" {
				found = append(found, f)
			}
		}
	}
	return func(u aptUpdate) string {
		for _, f := range found {
			if f.Package != u.Name && f.Package != u.SourcePackage {
				continue
			}
			if compareDpkg(u.To, f.Fixed) >= 0 && compareDpkg(u.From, f.Fixed) < 0 {
				return f.Advisory
			}
		}
		return ""
	}
}

func textDepsUpdates(r DepsUpdates) string {
	var b strings.Builder
	if r.System != "apt" {
		fmt.Fprintf(&b, "%s: no apt here; its system updates as a whole (lmice servers update installs all of it)\n", r.Device)
		return b.String()
	}
	if len(r.Updates) == 0 {
		fmt.Fprintf(&b, "%s: no pending apt update\n", r.Device)
		return b.String()
	}
	fmt.Fprintf(&b, "%s: %d pending apt update(s), %d to install now, %d held (a security release at once, a routine one once %d days old)\n",
		r.Device, len(r.Updates), len(r.Now), len(r.Updates)-len(r.Now), r.MinAgeDays)
	for _, v := range r.Updates {
		fmt.Fprintf(&b, "  %-4s  %s %s (from %s): %s\n", v.Action, v.Name, v.To, v.From, v.Why)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	return b.String()
}
