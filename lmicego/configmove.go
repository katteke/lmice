// lmice config move: the fleet folder (~/.config/linuxmice/fleet, often a
// git checkout shared through a repository) moved out of itself, so the
// fleet is lmice.toml, lmice's state and a notes folder
// (docs/research/2026-11-30-one-settings-file.md, "Leaving the fleet
// repository", steps 2 and 4; internal/config/move.go says where each file
// goes). The plan first; approved: the files copied to their new places
// (a file there before kept as .bak-DATE), lmice.toml written through the
// import and read again, then the old folder moved aside as
// fleet.bak-DATE (a link moved aside leaves its target, the checkout, as it
// is) and the settings read once more from the new places. Nothing is
// deleted; a difference puts lmice.toml and the folder back.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
)

func configMove(opts cli.Options, out io.Writer) (err error) {
	if os.Getenv("LMICE_FLEET") != "" {
		return cli.UsageError("LMICE_FLEET names another fleet folder: lmice config move moves this home's own (~/.config/linuxmice/fleet); run it without LMICE_FLEET")
	}
	home := fleetfile.Home()
	date := time.Now().Format("2006-01-02")
	m, err := config.PlanMove(home, date)
	if err != nil {
		return err
	}
	if m.Nothing != "" {
		if opts.JSON {
			return cli.WriteJSON(out, m)
		}
		fmt.Fprintf(out, "Nothing to move: %s.\n", m.Nothing)
		return nil
	}
	if opts.JSON && !opts.Yes {
		if err := cli.WriteJSON(out, m); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, moveText(m))
	}
	question := fmt.Sprintf("Move the fleet folder %s: its settings into %s, lmice's records to %s, its own files beside lmice.toml and the rest to %s, then the folder aside as %s (nothing deleted)?", m.Folder, m.Import.File, m.Records, m.Notes, m.Aside)
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON && err != cli.ErrPlanned {
			return cli.Answered{Err: err}
		}
		return err
	}
	defer func() { changes.RecordApproved("config.move", question, err) }()
	if err := doMove(&m, home, date); err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, m)
	}
	fmt.Fprintf(out, "\nMoved: %d file(s) copied, %d part(s) in %s; the old folder is %s.\n", m.Copies, len(m.Import.Parts), m.Import.File, m.Aside)
	for _, k := range m.Kept {
		fmt.Fprintf(out, "Kept before writing: %s\n", k)
	}
	fmt.Fprintln(out, "Read again from the new places, every part the same as before. lmice config names what still points at the old folder.")
	return nil
}

// moveText is the move's plan as text.
func moveText(m config.Move) string {
	var b strings.Builder
	fmt.Fprintf(&b, "lmice config move: the fleet folder %s", m.Folder)
	if m.Real != m.Folder {
		fmt.Fprintf(&b, " (%s)", m.Real)
	}
	b.WriteString(" out of itself:\n")
	for _, p := range m.Import.Parts {
		fmt.Fprintf(&b, "  [%s] into lmice.toml from %s\n", p.Name, p.From)
	}
	if len(m.Import.Kept) > 0 {
		fmt.Fprintf(&b, "  stay as lmice.toml holds them: %s\n", strings.Join(m.Import.Kept, ", "))
	}
	for _, s := range m.Import.Skipped {
		fmt.Fprintf(&b, "  not moved: %s\n", s)
	}
	var kept []string
	for _, s := range m.Steps {
		if s.Kind == config.MoveKept {
			kept = append(kept, s.From)
		}
		if s.Kind == config.MoveTable || s.Kind == config.MoveKept {
			continue
		}
		what := ""
		if s.Files > 1 {
			what = fmt.Sprintf(" (%d files)", s.Files)
		}
		line := fmt.Sprintf("  %s%s: %s, to %s", s.From, what, moveKind(s.Kind), s.To)
		if s.Why != "" {
			line += " (" + s.Why + ")"
		}
		b.WriteString(line + "\n")
	}
	if len(kept) > 0 {
		shown := kept
		if len(shown) > 4 {
			shown = append(append([]string{}, kept[:4]...), fmt.Sprintf("and %d more", len(kept)-4))
		}
		fmt.Fprintf(&b, "  stay in the old folder (git's own files, copies kept before an edit): %s\n", strings.Join(shown, ", "))
	}
	fmt.Fprintf(&b, "Then the old folder goes aside as %s", m.Aside)
	if m.Real != m.Folder {
		fmt.Fprintf(&b, " (the link alone; %s stays as it is)", m.Real)
	}
	b.WriteString(", and lmice reads the fleet from lmice.toml and its records from " + m.Records + ".\n")
	if len(m.Readers) > 0 {
		b.WriteString("Still naming the old folder, to point at the new places (lmice config names them after the move too):\n")
		for _, r := range m.Readers {
			now := ""
			if r.Now != "" {
				now = ", now " + r.Now
			}
			fmt.Fprintf(&b, "  %s: %s%s\n", r.File, r.Names, now)
		}
	}
	return b.String()
}

func moveKind(kind string) string {
	switch kind {
	case config.MoveRecord:
		return "lmice's record"
	case config.MoveOwn:
		return "a file of its own format"
	case config.MoveNotes:
		return "notes"
	}
	return kind
}

// moveCheck reads the view after the folder went aside (a variable: a test
// makes it differ).
var moveCheck = config.Load

// doMove copies, writes lmice.toml, moves the folder aside and checks.
func doMove(m *config.Move, home, date string) error {
	fleetFile := ""
	if path, err := fleetfile.Path(m.Folder); err == nil {
		fleetFile = filepath.Base(path)
	}
	before, err := config.Load(home, m.Folder)
	if err != nil {
		return err
	}
	files, err := config.MoveFiles(m.Folder, fleetFile)
	if err != nil {
		return err
	}
	// 1. The files, to places nothing reads yet.
	for _, rel := range files {
		to, kind := config.Destination(home, rel, fleetFile)
		src := filepath.Join(m.Folder, filepath.FromSlash(rel))
		mode := fs.FileMode(0)
		if kind == config.MoveNotes && strings.Contains("/"+rel, "/reports/") {
			mode = 0o444 // history: read-only
		}
		transform := func(b []byte) []byte { return b }
		if kind == config.MoveNotes && rel == "notes.md" {
			transform = func(b []byte) []byte { return []byte(config.NotesText(string(b))) }
		}
		kept, err := copyMoved(src, to, mode, date, transform)
		if err != nil {
			return fmt.Errorf("copying %s to %s: %w; lmice.toml and the old folder are as they were (the files copied so far stay)", src, to, err)
		}
		if kept != "" {
			m.Kept = append(m.Kept, kept)
		}
		m.Copies++
	}
	// The push check's counts, as state.
	if words := filepath.Join(m.Folder, "owner-words.txt"); pathExists(words) {
		kept, err := copyMoved(words, config.CountsPath(home), 0, date, func(b []byte) []byte { return b })
		if err != nil {
			return fmt.Errorf("copying %s's counts: %w; lmice.toml and the old folder are as they were", words, err)
		}
		if kept != "" {
			m.Kept = append(m.Kept, kept)
		}
		m.Copies++
	}
	// 2. lmice.toml, read again the same (writeImport puts it back if not).
	if len(m.Import.Parts) > 0 {
		if err := writeImport(&m.Import, home, m.Folder, date); err != nil {
			return err
		}
	}
	// 3. The folder aside, and the settings read from the new places.
	if err := os.Rename(m.Folder, m.Aside); err != nil {
		return fmt.Errorf("moving %s aside: %w; lmice.toml holds the fleet now and the old folder is still read first, so nothing is lost: move it aside by hand (mv %s %s)", m.Folder, err, m.Folder, m.Aside)
	}
	after, err := moveCheck(home, fleetfile.Dir())
	var diff []string
	if err != nil {
		diff = []string{err.Error()}
	} else {
		diff = config.Differences(before, after)
	}
	if len(diff) > 0 {
		what := strings.Join(diff, "; ")
		if err := os.Rename(m.Aside, m.Folder); err != nil {
			return fmt.Errorf("read from the new places, the settings are not the same (%s), and moving the old folder back failed: %v; it is %s", what, err, m.Aside)
		}
		return fmt.Errorf("read from the new places, the settings are not the same (%s); the old folder is back where it was, lmice.toml keeps the parts (the file before is %s)", what, cmp.Or(m.Import.Backup, "none"))
	}
	m.Done = true
	rec := config.Moved{Schema: config.MovedSchema, Date: date, Folder: m.Folder, Real: m.Real, Aside: m.Aside, Remotes: m.Remotes}
	if err := writeMoved(config.MovedPath(home), rec); err != nil {
		return fmt.Errorf("moved, but its record (%s) was not written: %w; lmice config cannot name what still points at the old folder", config.MovedPath(home), err)
	}
	return nil
}

// copyMoved copies src to dst through transform (a link stays a link): the
// same content there already is left alone; other content there is kept as
// .bak-DATE first. mode 0 keeps src's mode. It returns the copy kept.
func copyMoved(src, dst string, mode fs.FileMode, date string, transform func([]byte) []byte) (string, error) {
	info, err := os.Lstat(src)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return "", err
		}
		if have, err := os.Readlink(dst); err == nil && have == target {
			return "", nil
		}
		if _, err := os.Lstat(dst); err == nil {
			return "", fmt.Errorf("%s is there already", dst)
		}
		return "", os.Symlink(target, dst)
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	data := transform(raw)
	if mode == 0 {
		mode = info.Mode().Perm()
	}
	kept := ""
	if have, err := os.ReadFile(dst); err == nil {
		if bytes.Equal(have, data) {
			return "", nil
		}
		if kept, err = copyAside(dst, have, date); err != nil {
			return "", err
		}
		_ = os.Chmod(dst, 0o600)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Chmod(dst, mode); err != nil {
		return "", err
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, data) {
		return "", fmt.Errorf("%s did not read back the same", dst)
	}
	return kept, nil
}

// writeMoved writes the move's record as JSON.
func writeMoved(path string, rec config.Moved) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'))
}
