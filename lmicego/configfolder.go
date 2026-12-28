// lmice config's header: the settings folder, whether it is a git
// repository, and whether the nightly export copies it (read from the
// export's own program, the list it copies).
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/config"
)

// configFolder is where lmice's settings live and how they are kept.
type configFolder struct {
	Path string `json:"path"`
	// Git: the folder is (in) a git repository; GitTop its top folder.
	Git    bool   `json:"git"`
	GitTop string `json:"git_top,omitempty"`
	// Export: the nightly export's program copies the folder (or a folder
	// holding it); Under is where in the export it lands, as the program
	// names its destination, its staging folder's variable dropped.
	Export *configExport `json:"export"`
}

type configExport struct {
	// Program is the export's own script, read for its list; Unit the
	// systemd unit that runs it.
	Program string `json:"program,omitempty"`
	Unit    string `json:"unit,omitempty"`
	// Includes: the program copies the settings folder.
	Includes bool   `json:"includes"`
	Under    string `json:"under,omitempty"`
	Detail   string `json:"detail"`
}

// exportUnitDirs are where a system's own units live; the export is one of
// them (a test points it elsewhere).
var exportUnitDirs = []string{"/etc/systemd/system"}

// readConfigFolder reads the folder that holds lmice.toml.
func readConfigFolder(v config.View, home string) configFolder {
	dir := filepath.Dir(v.File)
	f := configFolder{Path: dir}
	if top, err := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel").Output(); err == nil {
		f.Git, f.GitTop = true, strings.TrimSpace(string(top))
	}
	f.Export = readExport(v, dir, home)
	return f
}

// usbExportSettings are backups_usb's from (the export's folder), pattern
// (its files) and script (its program, when named).
func usbExportSettings(v config.View) (from, pattern, script string) {
	for _, p := range v.Parts {
		if p.Name != "backups_usb" {
			continue
		}
		m, _ := p.Values.(map[string]any)
		get := func(k string) string { s, _ := m[k].(string); return s }
		return get("from"), get("pattern"), get("script")
	}
	return "", "", ""
}

// readExport finds the nightly export's program (backups_usb's script, else
// the system unit whose program writes files of backups_usb's pattern) and
// reads from it whether it copies dir.
func readExport(v config.View, dir, home string) *configExport {
	from, pattern, script := usbExportSettings(v)
	e := &configExport{Program: script}
	if script == "" {
		if pattern == "" {
			e.Detail = "no nightly export known here: lmice.toml's [backups_usb] names none (from, pattern)"
			return e
		}
		e.Program, e.Unit = exportProgram(pattern)
		if e.Program == "" {
			e.Detail = "no system unit here runs a program that writes " + pattern + " (into " + from + ")"
			return e
		}
	}
	raw, err := os.ReadFile(e.Program)
	if err != nil {
		e.Detail = "the export's program cannot be read: " + err.Error()
		return e
	}
	e.Includes, e.Under = exportCopies(string(raw), dir, home)
	if e.Includes {
		e.Detail = "includes it"
		if e.Under != "" {
			e.Detail += " under " + e.Under
		}
	} else {
		e.Detail = "does NOT include it: its program copies no " + dir
	}
	return e
}

// exportProgram is the program (and its unit) of the first system service
// whose ExecStart program names the fixed start of pattern (the export's
// file name before its first *).
func exportProgram(pattern string) (program, unit string) {
	stem := pattern
	if i := strings.IndexAny(stem, "*?["); i >= 0 {
		stem = stem[:i]
	}
	if len(stem) < 4 {
		return "", ""
	}
	for _, d := range exportUnitDirs {
		units, _ := filepath.Glob(filepath.Join(d, "*.service"))
		for _, u := range units {
			for _, prog := range unitPrograms(u) {
				info, err := os.Stat(prog)
				if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
					continue
				}
				raw, err := os.ReadFile(prog)
				if err == nil && strings.Contains(string(raw), stem) {
					return prog, filepath.Base(u)
				}
			}
		}
	}
	return "", ""
}

// unitPrograms are the programs a unit file's ExecStart lines run.
func unitPrograms(unit string) []string {
	file, err := os.Open(unit)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	s := bufio.NewScanner(file)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		rest, ok := strings.CutPrefix(line, "ExecStart=")
		if !ok {
			continue
		}
		fields := strings.Fields(strings.TrimLeft(rest, "-@+!:"))
		if len(fields) > 0 && filepath.IsAbs(fields[0]) {
			out = append(out, fields[0])
		}
	}
	return out
}

// exportCopies reads a shell export's lines for a copy (rsync, cp, tar) of
// dir or a folder holding it, and where it goes: its last word, a leading
// $VAR/ or ${VAR}/ (the staging folder) dropped. The paths are the shell's,
// slash-separated wherever lmice runs.
func exportCopies(script, dir, home string) (bool, string) {
	dir = path.Clean(dir)
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		words := strings.Fields(line)
		copies := false
		for _, w := range words {
			if b := path.Base(w); b == "rsync" || b == "cp" || b == "tar" {
				copies = true
			}
		}
		if !copies {
			continue
		}
		for i, w := range words {
			p := strings.Trim(w, `"'`)
			for _, h := range []string{"$HOME", "${HOME}", "~"} {
				if rest, ok := strings.CutPrefix(p, h); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
					p = home + rest
				}
			}
			if !path.IsAbs(p) {
				continue
			}
			p = path.Clean(p)
			if p != dir && !strings.HasPrefix(dir, p+"/") {
				continue
			}
			if i == len(words)-1 {
				return true, ""
			}
			to := strings.Trim(words[len(words)-1], `"'`)
			if strings.HasPrefix(to, "$") {
				if j := strings.Index(to, "/"); j >= 0 {
					to = to[j+1:]
				}
			}
			to = strings.TrimSuffix(to, "/")
			if p != dir {
				// A folder holding it: dir lands at its place below.
				to = path.Join(to, strings.TrimPrefix(dir, p+"/"))
			}
			return true, to
		}
	}
	return false, ""
}

// writeConfigFolder is the header: the folder, git or not, the export.
func writeConfigFolder(out io.Writer, f configFolder) {
	git := "not a git repository"
	if f.Git {
		git = "a git repository (" + f.GitTop + ")"
	}
	fmt.Fprintf(out, "settings folder: %s, %s\n", f.Path, git)
	if f.Export == nil {
		return
	}
	from := ""
	switch {
	case f.Export.Program != "" && f.Export.Unit != "":
		from = " (read from " + f.Export.Program + ", run by " + f.Export.Unit + ")"
	case f.Export.Program != "":
		from = " (read from " + f.Export.Program + ")"
	}
	fmt.Fprintf(out, "nightly export: %s%s\n", f.Export.Detail, from)
}
