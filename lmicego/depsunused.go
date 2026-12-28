package main

// What lmice deps keeps listing but does not raise: a project or a tool a
// person said is not used. Its findings stay in the report as information
// with who said so; a malicious package in it is raised all the same.
//
// The marks live in the fleet folder, deps/unused.toml, beside tweaks/: a
// person's word about the fleet, committed and pushed with it, read by
// whichever machine runs the check. In a folder, not at the top, so the
// fleet file stays the only .toml there (a second one made every lmice use
// its cached copy).

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// UnusedMark is one project or tool said to be unused.
type UnusedMark struct {
	// Device: the one device it is on, or every device when empty.
	Device string `json:"device,omitempty"`
	// Path: ~/... or /..., the folder or file and everything under it.
	Path     string `json:"path"`
	Why      string `json:"why"`
	Recorded string `json:"recorded,omitempty"`
}

func (m UnusedMark) where() string {
	if m.Device == "" {
		return "every device"
	}
	return m.Device
}

// unusedPath is a mark's path: home-relative or absolute, no control
// characters, no . or .. step, no trailing slash, no | (the probe's field
// separator).
var unusedPath = matchOnDemand(`^(~|)/[^\x00-\x1f\x7f|]{1,500}$`)

func validUnusedPath(p string) bool {
	if !unusedPath(p) || strings.HasSuffix(p, "/") {
		return false
	}
	for _, step := range strings.Split(strings.TrimPrefix(p, "~"), "/")[1:] {
		if step == "" || step == "." || step == ".." {
			return false
		}
	}
	return true
}

// unusedFilePath is deps/unused.toml in the fleet folder.
func unusedFilePath() (string, error) {
	fleetFile, err := fleetFilePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(fleetFile), "deps", "unused.toml"), nil
}

// loadUnused reads the marks; no fleet folder or no file is no mark.
func loadUnused() (string, []UnusedMark, error) {
	file, err := unusedFilePath()
	if err != nil {
		return "", nil, nil
	}
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return file, nil, nil
	}
	if err != nil {
		return file, nil, err
	}
	marks, err := parseUnused(string(raw))
	if err != nil {
		return file, nil, fmt.Errorf("%s: %w", file, err)
	}
	return file, marks, nil
}

// parseUnused reads [[unused]] tables of "string" values (the tweaks
// file's strict subset of TOML).
func parseUnused(text string) ([]UnusedMark, error) {
	marks, err := readStringTables(text, "unused", "an", func(m *UnusedMark, n int, name, s string) error {
		switch name {
		case "device":
			m.Device = s
		case "path":
			m.Path = s
		case "why":
			m.Why = s
		case "recorded":
			m.Recorded = s
		default:
			return fmt.Errorf("line %d: unknown key %q (device, path, why, recorded)", n, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, m := range marks {
		if !validUnusedPath(m.Path) {
			return nil, fmt.Errorf("%q is not a path (~/... or /..., without . or .. steps)", m.Path)
		}
		if m.Device != "" && !cli.PlainName(m.Device) {
			return nil, fmt.Errorf("%q is not a device name", m.Device)
		}
		if strings.TrimSpace(m.Why) == "" {
			return nil, fmt.Errorf("%s: why is empty (who said it is unused, and when)", m.Path)
		}
	}
	return marks, nil
}

const unusedHeader = `# What lmice deps keeps listing but does not raise: a project or a tool a
# person said is not used (lmice deps unused). Its findings are information
# with the reason below; a malicious package in it is raised all the same.
# device: the one device, or every device when left out; path: ~/... or
# /..., the folder or file and everything under it (a repository: its git
# worktrees too, wherever they lie); why: who said so, when.
`

func renderUnused(marks []UnusedMark) string {
	var b strings.Builder
	b.WriteString(unusedHeader)
	for _, m := range marks {
		b.WriteString("\n[[unused]]\n")
		if m.Device != "" {
			fmt.Fprintf(&b, "device = %s\n", toml.Quote(m.Device))
		}
		fmt.Fprintf(&b, "path = %s\nwhy = %s\n", toml.Quote(m.Path), toml.Quote(m.Why))
		if m.Recorded != "" {
			fmt.Fprintf(&b, "recorded = %s\n", toml.Quote(m.Recorded))
		}
	}
	return b.String()
}

// unusedFor is the mark that covers a source path on a device (the
// device's own mark before an every-device one), or nil.
func unusedFor(marks []UnusedMark, device, home, path string) *UnusedMark {
	var found *UnusedMark
	for i := range marks {
		m := &marks[i]
		if m.Device != "" && m.Device != device {
			continue
		}
		at := m.Path
		if strings.HasPrefix(at, "~/") {
			if home == "" {
				continue
			}
			at = strings.TrimRight(home, "/") + at[1:]
		}
		if path != at && !strings.HasPrefix(path, at+"/") {
			continue
		}
		if found == nil || found.Device == "" && m.Device != "" {
			found = m
		}
	}
	return found
}

// unusedIn is the mark that covers a source path on a probed device: a mark
// on the path itself, or, for a path in a linked git worktree, a mark on
// the same place in the repository's main checkout (a worktree made beside
// the repository, ~/code/shop-feature, is the marked ~/code/shop's work).
func unusedIn(marks []UnusedMark, d *DepsDevice, path string) *UnusedMark {
	if m := unusedFor(marks, d.Device, d.home, path); m != nil {
		return m
	}
	for _, w := range d.worktrees {
		if rest, in := strings.CutPrefix(path, w[0]+"/"); in {
			if m := unusedFor(marks, d.Device, d.home, w[1]+"/"+rest); m != nil {
				return m
			}
		}
	}
	return keptCopy(path)
}

// keptCopyName is a folder kept when what it held was replaced: lmice's
// NAME.bak-DATE and NAME.pre-restore-DATE.
var keptCopyName = regexp.MustCompile(`^.+\.(bak|pre-restore)-[0-9]{4}-?[0-9]{2}-?[0-9]{2}([-T][0-9A-Za-z-]*)?$`)

// keptCopy marks a project inside a kept copy (app.bak-2026-11-18/...) as
// unused: the copy is there to go back to, and nothing runs it.
func keptCopy(path string) *UnusedMark {
	parts := strings.Split(path, "/")
	// The last part is the lockfile or manifest itself.
	for i := len(parts) - 2; i > 0; i-- {
		if keptCopyName.MatchString(parts[i]) {
			return &UnusedMark{Path: strings.Join(parts[:i+1], "/"), Why: "a copy kept when it was replaced, to go back to; nothing runs it"}
		}
	}
	return nil
}

// markUnused records (used = false) or takes back (used = true) a mark:
// deps/unused.toml written, committed and pushed in the fleet folder, as
// keys.toml and the tweaks are.
func markUnused(opts cli.Options, args []string, used bool, out io.Writer) (err error) {
	usage := "lmice deps unused PATH [-d D] --why TEXT -y; lmice deps used PATH [-d D] -y"
	if len(args) == 0 || !validUnusedPath(strings.TrimRight(args[0], "/")) {
		return cli.UsageError("which project or tool? its path, ~/... or /... (the folder or file; everything under it counts): " + usage)
	}
	mark := UnusedMark{Path: strings.TrimRight(args[0], "/"), Recorded: time.Now().Format("2006-01-02")}
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--why" && i+1 < len(args) && !used:
			i++
			mark.Why = strings.TrimSpace(args[i])
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
	}
	switch len(opts.Devices) {
	case 0:
	case 1:
		mark.Device = opts.Devices[0]
		if _, machines, err := loadMachinesFrom(opts.Config); err == nil {
			if _, err := findMachine(machines, mark.Device); err != nil {
				return cli.UsageError(err.Error())
			}
		}
	default:
		return cli.UsageError("one device (-d D), or none for every device: " + usage)
	}
	if !used && (mark.Why == "" || strings.ContainsAny(mark.Why, "\x00\r\n") || len(mark.Why) > 300) {
		return cli.UsageError("--why says who said it is unused and when, in one line (e.g. 'Alex, 2026-11-08: \"not used since the spring\"'): " + usage)
	}
	file, err := unusedFilePath()
	if err != nil {
		return err
	}
	unlock, err := lockFile(file)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	marks, err := parseUnused(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	var kept []UnusedMark
	var old *UnusedMark
	for i, m := range marks {
		if m.Path == mark.Path && m.Device == mark.Device {
			old = &marks[i]
			continue
		}
		kept = append(kept, m)
	}
	answer := func(changed bool, m UnusedMark) error {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"mark": m, "file": file, "changed": changed, "used": used})
		}
		return nil
	}
	var question, message string
	switch {
	case used && old == nil:
		if err := answer(false, mark); err != nil || opts.JSON {
			return err
		}
		fmt.Fprintf(out, "%s on %s is not marked unused; nothing to change\n", mark.Path, mark.where())
		return nil
	case used:
		question = fmt.Sprintf("Take back that %s on %s is unused (%s), in %s?", mark.Path, mark.where(), old.Why, file)
		message = fmt.Sprintf("deps: %s on %s is in use again (lmice deps used)", mark.Path, mark.where())
		marks = kept
	case old != nil && old.Why == mark.Why:
		if err := answer(false, *old); err != nil || opts.JSON {
			return err
		}
		fmt.Fprintf(out, "%s on %s is already marked unused (%s); nothing to change\n", mark.Path, mark.where(), old.Why)
		return nil
	default:
		question = fmt.Sprintf("Mark %s on %s as unused (%s), so its findings are listed and not raised (a malicious package still is), in %s?", mark.Path, mark.where(), mark.Why, file)
		message = fmt.Sprintf("deps: %s on %s marked unused (lmice deps unused)", mark.Path, mark.where())
		marks = append(kept, mark)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	action := "deps.unused"
	if used {
		action = "deps.used"
	}
	defer func() { changes.RecordApproved(action, question, err) }()
	text := renderUnused(marks)
	if _, err := parseUnused(text); err != nil {
		return fmt.Errorf("deps/unused.toml would not read back (%v); nothing written", err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return err
	}
	dir := filepath.Dir(filepath.Dir(file))
	committed := commitTweaks(dir, file, message)
	push := ""
	if committed {
		push = pushTweaks(dir)
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"mark": mark, "file": file, "changed": true, "used": used, "committed": committed, "pushed": push == "pushed"})
	}
	fmt.Fprint(out, strings.TrimPrefix(message, "deps: ")+" in "+file)
	switch {
	case push == "pushed":
		fmt.Fprint(out, ", committed and pushed")
	case push == "failed":
		fmt.Fprint(out, " and committed; the push failed, so it is on this machine only (git push in the fleet folder)")
	case committed:
		fmt.Fprint(out, " and committed")
	}
	fmt.Fprintln(out)
	return nil
}
