package main

// Installed copies (lmice tweaks, ADR 0112): a file an installer put on the
// machine from a copy kept there, compared with that copy. Once the
// one-copy backup rule was a hand edit of the server's installed nightly
// export script only; the services integration's local copy it is
// installed from, and the fleet folder's capture of that copy, kept the old
// version for three weeks, so a second machine, rebuilt from it, kept 20
// nightly exports (48 GB), and a reinstall of the server would have undone
// the rule; lmice should catch that.
//
// copies.sh runs in tweaks' probe and says, per pair, whether the two are
// the same by SHA-256, and both files' times; the integration names the
// pairs itself (its plan, services.plan, ADR 0114: its component's
// [bridge.copies] says the rest). lmice fleet diff already compares that source copy
// with the fleet folder's capture, so the two together follow a file from
// what runs to what a rebuild puts back. A difference is a warning naming
// both files, their times and which is newer, with both ways to make them
// one again; lmice never picks one.

import (
	_ "embed"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed copies.sh
var copiesScript string

// copiesProbe is copies.sh with a call for each integration that installs
// copies: its component answers services.plan and gives its code folder,
// state folder and [bridge.copies], every value plain (an integration
// turned off here is not run).
func copiesProbe() string {
	home, _ := os.UserHomeDir()
	var b strings.Builder
	b.WriteString("{\n" + copiesScript)
	for _, a := range bridgesFor(componentsDir(), servicesPlan, disabledIntegrations(home)) {
		one := func(key string) string { return strings.Join(a.Copies[key], " ") }
		values := [][2]string{
			{"cp_id", a.File}, {"cp_code", a.Code}, {"cp_prog", one("program")},
			{"cp_plan", strings.Join(a.Caps[servicesPlan], " ")}, {"cp_dstate", a.State},
			{"cp_mans", one("manifests")}, {"cp_table", one("service_table")}, {"cp_ukey", one("unit_key")},
			{"cp_skey", one("unit_source_key")}, {"cp_gen", one("generated")},
		}
		plain := strings.HasPrefix(a.Code, "/") && strings.HasPrefix(a.State, "/")
		for _, v := range values {
			for _, w := range strings.Fields(v[1]) {
				w = strings.Replace(w, "{state}", "s", 1)
				plain = plain && plainWord.MatchString(w) && !strings.Contains(w, "..")
			}
			plain = plain && v[1] != "" && !strings.ContainsAny(v[1], "\t\n")
		}
		if !plain {
			continue
		}
		for _, v := range values {
			fmt.Fprintf(&b, "%s=%s\n", v[0], shellQuote(v[1]))
		}
		b.WriteString("cp_installer\n")
	}
	return b.String() + "}\n"
}

// InstalledCopy is one installed file and the copy it is installed from.
type InstalledCopy struct {
	// Installer: the integration's component id.
	Installer string `json:"installer"`
	Source    string `json:"source"`
	Installed string `json:"installed"`
	// State: same, differs, no source (the copy it is installed from is
	// gone), not installed, or could not read.
	State         string `json:"state"`
	SourceTime    string `json:"source_time,omitempty"`
	InstalledTime string `json:"installed_time,omitempty"`
	// Newer: installed, source or neither (same minute), when they differ.
	Newer string `json:"newer,omitempty"`
	// Warn: an Attention warning (it differs, or its source is gone).
	Warn   bool   `json:"warn,omitempty"`
	Title  string `json:"title,omitempty"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`
}

// copyStates are copies.sh's words and what lmice says for each.
var copyStates = map[string]string{
	"same":          "same",
	"differs":       "differs",
	"no-source":     "no source",
	"not-installed": "not installed",
	"unreadable":    "could not read",
}

// installerName is an installer as a person reads it: its component's
// display name, else its id.
func installerName(id string) string {
	if a, ok := componentNamed(componentsDir(), id); ok && a.Name != "" {
		return a.Name
	}
	return id
}

// installedCopies reads copies.sh's lines from a probe's answer: each pair,
// judged, and why an installer's pairs could not all be read. today is the
// date the fixes' .bak copies carry.
func installedCopies(machine, raw string, today time.Time) ([]InstalledCopy, []string) {
	var copies []InstalledCopy
	var unchecked []string
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Split(line, "\t")
		switch {
		case len(f) >= 7 && f[0] == "copy":
			state, ok := copyStates[f[1]]
			if !ok {
				continue
			}
			c := InstalledCopy{Installer: f[2], Source: f[3], Installed: f[4], State: state}
			st, sok := epoch(f[5])
			it, iok := epoch(f[6])
			if sok {
				c.SourceTime = st.Format("2006-01-02 15:04")
			}
			if iok {
				c.InstalledTime = it.Format("2006-01-02 15:04")
			}
			if state == "differs" && sok && iok {
				switch {
				case c.InstalledTime == c.SourceTime:
					c.Newer = "neither"
				case it.After(st):
					c.Newer = "installed"
				default:
					c.Newer = "source"
				}
			}
			judgeCopy(machine, &c, today)
			copies = append(copies, c)
		case len(f) >= 5 && f[0] == "copies" && f[2] == "unchecked":
			unchecked = append(unchecked, fmt.Sprintf("%s's installed copies could not all be compared: its dry run, run as %s (never through sudo: its folder is that account's to write), said: %s", installerName(f[1]), f[3], f[4]))
		}
	}
	return copies, unchecked
}

func epoch(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// judgeCopy gives a pair that needs a person its warning: what differs,
// and both ways back to one file, the choice left to the person.
func judgeCopy(machine string, c *InstalledCopy, today time.Time) {
	who := installerName(c.Installer)
	bak := ".bak-" + today.Format("2006-01-02")
	src, dst := shellWord(c.Source), shellWord(c.Installed)
	exec := "lmice fleet exec " + machine + " -- sudo -n "
	reload := ""
	if strings.HasPrefix(c.Installed, "/etc/systemd/system/") {
		reload = "; " + exec + "systemctl daemon-reload"
	}
	keep := fmt.Sprintf("%scp -p %s %s%s, then %scp %s %s, then lmice fleet capture --device %s --commit (the fleet folder's copy follows)", exec, src, src, bak, exec, dst, src, machine)
	switch c.State {
	case "differs":
		c.Warn = true
		c.Title = fmt.Sprintf("%s: %s differs from the copy %s installs it from", machine, c.Installed, who)
		newer := "they were changed in the same minute"
		switch c.Newer {
		case "installed":
			newer = "the installed file is newer"
		case "source":
			newer = "the copy it is installed from is newer"
		}
		c.Detail = fmt.Sprintf("installed %s (changed %s) and %s's copy %s (changed %s) differ by content (SHA-256); %s. A reinstall from that copy, or a rebuild from the fleet folder, puts the copy's version back; lmice fleet diff --device %s shows whether the fleet folder's capture matches the copy.", c.Installed, orUnknown(c.InstalledTime), who, c.Source, orUnknown(c.SourceTime), newer, machine)
		c.Fix = fmt.Sprintf("lmice does not choose. To keep the installed version (a hand fix): %s. To drop it (a stray edit): %scp -p %s %s%s, then %scp %s %s%s. Either way, record why: lmice tweaks note NAME --device %s --what TEXT --why TEXT --path %s", keep, exec, dst, dst, bak, exec, src, dst, reload, machine, c.Installed)
	case "no source":
		c.Warn = true
		c.Title = fmt.Sprintf("%s: %s is installed, but the copy %s installs it from is gone", machine, c.Installed, who)
		c.Detail = fmt.Sprintf("%s installs %s from %s, which is not there: a reinstall stops at it and a rebuild comes back without this file.", who, c.Installed, c.Source)
		c.Fix = fmt.Sprintf("lmice does not choose. To keep the installed file: %scp -p %s %s, then lmice fleet capture --device %s --commit. If it should go: take it out of %s's manifest and move the installed file aside (%s.bak-DATE)", exec, dst, src, machine, who, c.Installed)
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "time not read"
	}
	return s
}

// plainWord is a path the shell takes as it is.
var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./@:+=%,-]+$`)

// shellWord is a path as one shell word, quoted only when it has to be.
func shellWord(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return shellQuote(s)
}

// textCopies is tweaks' text for one machine's installed copies: a count,
// then each pair that is not the same.
func textCopies(copies []InstalledCopy, unchecked []string) string {
	var b strings.Builder
	byInstaller := map[string][]InstalledCopy{}
	var order []string
	for _, c := range copies {
		if _, ok := byInstaller[c.Installer]; !ok {
			order = append(order, c.Installer)
		}
		byInstaller[c.Installer] = append(byInstaller[c.Installer], c)
	}
	for _, id := range order {
		list := byInstaller[id]
		same := 0
		for _, c := range list {
			if c.State == "same" {
				same++
			}
		}
		fmt.Fprintf(&b, "  installed copies (%s, as its dry run names them): %d, %d the same as the copy they are installed from\n", installerName(id), len(list), same)
		for _, c := range list {
			switch c.State {
			case "same":
				continue
			case "differs", "no source":
				fmt.Fprintf(&b, "    %s: %s\n      %s\n      fix: %s\n", c.State, c.Title, c.Detail, c.Fix)
			case "not installed":
				fmt.Fprintf(&b, "    not installed: %s (%s would install it from %s)\n", c.Installed, installerName(id), c.Source)
			default:
				fmt.Fprintf(&b, "    could not check: %s against %s (not readable here, and no passwordless sudo)\n", c.Installed, c.Source)
			}
		}
	}
	for _, u := range unchecked {
		fmt.Fprintf(&b, "  could not check: %s\n", u)
	}
	return b.String()
}
