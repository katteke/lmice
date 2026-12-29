// lmice tools on lmice.exe, with no words: this PC's own tools in the Linux
// lmice's report (linuxmice.tools.v1, crates/lmice/src/features/tools.rs):
// lmice.exe itself (installed where, which build, built from which
// checkout, and how far that checkout has moved on since) and the products
// installed beside it (products\NAME, each its newest version folder).
package main

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const toolsSchema = "linuxmice.tools.v1"

// ToolsReport is lmice tools' answer for one machine.
type ToolsReport struct {
	SchemaVersion string      `json:"schema_version"`
	Device        string      `json:"device"`
	Status        string      `json:"status"`
	Detail        string      `json:"detail"`
	Tools         []ToolState `json:"tools"`
}

// ToolState is one tool, as the Linux lmice's.
type ToolState struct {
	Name string `json:"name"`
	// State: current, outdated, no-source or not-installed.
	State              string  `json:"state"`
	Binary             string  `json:"binary"`
	InstalledUnix      *int64  `json:"installed_unix_seconds"`
	Repo               string  `json:"repo"`
	RepoHead           *string `json:"repo_head"`
	RepoHeadUnix       *int64  `json:"repo_head_unix_seconds"`
	NewerCommits       int     `json:"newer_commits"`
	UncommittedChanges int     `json:"uncommitted_changes"`
	Running            bool    `json:"running"`
	Autostart          bool    `json:"autostart"`
	Updatable          bool    `json:"updatable"`
	Releasable         bool    `json:"releasable"`
	// InstalledFrom: release, package or source; null when not installed.
	InstalledFrom *string `json:"installed_from"`
	Detail        string  `json:"detail"`
}

func windowsToolsStatus(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	report := ToolsReport{SchemaVersion: toolsSchema, Device: platform.DeviceName(""), Status: "ok", Tools: []ToolState{lmiceExeState(home)}}
	if app := lmiceAppState(home); app != nil {
		report.Tools = append(report.Tools, *app)
	}
	report.Tools = append(report.Tools, productStates()...)
	outdated := 0
	for _, t := range report.Tools {
		if t.State == "outdated" {
			outdated++
		}
	}
	report.Detail = fmt.Sprintf("%d tool(s)", len(report.Tools))
	if outdated > 0 {
		report.Detail += fmt.Sprintf(", %d outdated", outdated)
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", report.Device, report.Detail)
	for _, t := range report.Tools {
		fmt.Fprintf(&b, "  %-12s %-13s %s\n", t.Name, t.State, t.Detail)
	}
	_, err = io.WriteString(out, b.String())
	return err
}

// lmiceExeState is lmice.exe: the installed one (installedLmiceExe), its
// build (this program's own Version when it is that file), and, when it is
// built from a checkout (lmice tools update --from-source), how far that
// checkout has moved on: the commits after the installed build's, and the
// changes not committed.
func lmiceExeState(home string) ToolState {
	t := ToolState{Name: "lmice", Releasable: true, Running: true, Updatable: true}
	exe := installedLmiceExe()
	if exe == "" {
		t.State, t.Detail = "not-installed", "no lmice.exe where the install line puts it (this one runs from "+selfPath()+")"
		return t
	}
	t.Binary = exe
	if info, err := os.Stat(exe); err == nil {
		mod := info.ModTime().Unix()
		t.InstalledUnix = &mod
	}
	version := Version
	if self := selfPath(); self == "" || !isSameFile(self, exe) {
		version = strings.TrimPrefix(installedSays(exe), "lmice ")
	}
	commit := ""
	if _, after, ok := strings.Cut(version, "-"); ok {
		commit = after
	}
	source := readLmiceSource(home)
	if source == "" {
		t.InstalledFrom, t.State = strPtr("release"), "no-source"
		t.Detail = fmt.Sprintf("%s, from a release (lmice tools update -y takes the newest; --from-source FOLDER builds it here)", version)
		return t
	}
	t.InstalledFrom, t.Repo = strPtr("source"), source
	head, err := checkoutGit(source, "rev-parse", "--short=10", "HEAD")
	if err != nil {
		t.State, t.Detail = "no-source", fmt.Sprintf("%s; its checkout %s does not answer (%v)", version, source, err)
		return t
	}
	t.RepoHead = strPtr(head)
	if when, err := checkoutGit(source, "log", "-1", "--format=%ct"); err == nil {
		if v, err := strconv.ParseInt(when, 10, 64); err == nil {
			t.RepoHeadUnix = &v
		}
	}
	if dirty, err := checkoutGit(source, "status", "--porcelain", "--untracked-files=no"); err == nil && dirty != "" {
		t.UncommittedChanges = len(strings.Split(dirty, "\n"))
	}
	if commit != "" {
		if n, err := checkoutGit(source, "rev-list", "--count", commit+"..HEAD"); err == nil {
			t.NewerCommits, _ = strconv.Atoi(n)
		}
	}
	t.State = "current"
	t.Detail = fmt.Sprintf("%s, built here from %s (at %s)", version, source, head)
	if t.NewerCommits > 0 {
		t.State = "outdated"
		t.Detail += fmt.Sprintf("; %d commit(s) newer: lmice tools update -y builds them", t.NewerCommits)
	}
	if t.UncommittedChanges > 0 {
		t.Detail += fmt.Sprintf("; %d file(s) changed and not committed there (a build waits for a commit)", t.UncommittedChanges)
	}
	return t
}

// lmiceAppState reports sibling lmice-app.exe beside lmice.exe when present,
// or nil when lmice-app.exe is not installed.
func lmiceAppState(home string) *ToolState {
	app := installedLmiceApp()
	if app == "" {
		return nil
	}
	t := ToolState{Name: "lmice-app", Binary: app, Updatable: true}
	if info, err := os.Stat(app); err == nil {
		mod := info.ModTime().Unix()
		t.InstalledUnix = &mod
	}
	version := strings.TrimSpace(strings.TrimPrefix(installedSays(app), "lmice-app "))
	commit := ""
	if _, after, ok := strings.Cut(version, "-"); ok {
		commit = after
	}
	source := readLmiceSource(home)
	if source == "" {
		t.InstalledFrom, t.State = strPtr("release"), "no-source"
		t.Detail = fmt.Sprintf("%s, beside lmice.exe", version)
		if version == "" {
			t.Detail = "installed beside lmice.exe"
		}
		return &t
	}
	t.InstalledFrom, t.Repo = strPtr("source"), source
	head, err := checkoutGit(source, "rev-parse", "--short=10", "HEAD")
	if err != nil {
		t.State, t.Detail = "no-source", fmt.Sprintf("%s; its checkout %s does not answer (%v)", version, source, err)
		return &t
	}
	t.RepoHead = strPtr(head)
	if when, err := checkoutGit(source, "log", "-1", "--format=%ct"); err == nil {
		if v, err := strconv.ParseInt(when, 10, 64); err == nil {
			t.RepoHeadUnix = &v
		}
	}
	if dirty, err := checkoutGit(source, "status", "--porcelain", "--untracked-files=no"); err == nil && dirty != "" {
		t.UncommittedChanges = len(strings.Split(dirty, "\n"))
	}
	if commit != "" {
		if n, err := checkoutGit(source, "rev-list", "--count", commit+"..HEAD"); err == nil {
			t.NewerCommits, _ = strconv.Atoi(n)
		}
	}
	t.State = "current"
	t.Detail = fmt.Sprintf("%s, beside lmice.exe from %s (at %s)", version, source, head)
	if t.NewerCommits > 0 {
		t.State = "outdated"
		t.Detail += fmt.Sprintf("; %d commit(s) newer: lmice tools update -y rebuilds it with lmice.exe", t.NewerCommits)
	}
	return &t
}

// selfPath is this program's own file, "" when not known.
func selfPath() string {
	p, err := probeSelf()
	if err != nil {
		return ""
	}
	return p
}

// productStates are the products installed beside lmice.exe
// (products\NAME\VERSION), each its newest version folder; the install line
// updates them with lmice.exe.
func productStates() []ToolState {
	var states []ToolState
	for _, dir := range lmiceInstallDirs() {
		entries, err := os.ReadDir(filepath.Join(dir, "products"))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			versions, _ := os.ReadDir(filepath.Join(dir, "products", e.Name()))
			var names []string
			for _, v := range versions {
				if v.IsDir() {
					names = append(names, v.Name())
				}
			}
			sort.Strings(names)
			t := ToolState{Name: e.Name(), State: "current", Releasable: true, InstalledFrom: strPtr("release"), Binary: filepath.Join(dir, e.Name()+".exe")}
			if len(names) == 0 {
				t.State, t.Detail = "not-installed", "no version folder in "+filepath.Join(dir, "products", e.Name())
			} else {
				t.Detail = names[len(names)-1] + ", beside lmice.exe (updated with it)"
			}
			states = append(states, t)
		}
		break
	}
	return states
}
