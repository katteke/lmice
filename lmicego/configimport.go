// lmice config import: lmice.toml written from the files that hold its parts
// today (docs/research/2026-11-30-one-settings-file.md, step 2). The plan
// first; approved, the file (one there before kept as .bak-DATE), then the
// view read again, which must be the same as before, or the file before is
// put back. The old files stay where they are.
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
)

func configImport(opts cli.Options, out io.Writer) (err error) {
	home, fleetDir := fleetfile.Home(), fleetfile.Dir()
	date := time.Now().Format("2006-01-02")
	im, err := config.PlanImport(home, fleetDir, date)
	if err != nil {
		return err
	}
	if len(im.Parts) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, im)
		}
		io.WriteString(out, importText(im))
		return nil
	}
	// With -o json stdout is one document: the plan, or (approved) what was done.
	if opts.JSON && !opts.Yes {
		if err := cli.WriteJSON(out, im); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, importText(im))
	}
	names := make([]string, len(im.Parts))
	for i, p := range im.Parts {
		names[i] = p.Name
	}
	kept := "a new file"
	if im.Exists {
		kept = "the file there kept as .bak-" + date + " first"
	}
	question := fmt.Sprintf("Write %s (%s) with %s from the files that hold them today, those files left where they are?", im.File, kept, strings.Join(names, ", "))
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON && err != cli.ErrPlanned {
			return cli.Answered{Err: err}
		}
		return err
	}
	defer func() { changes.RecordApproved("config.import", question, err) }()
	if err := writeImport(&im, home, fleetDir, date); err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, im)
	}
	fmt.Fprintf(out, "\nWritten: %s, %d part(s); read again, every part the same as before.\n", im.File, len(im.Parts))
	if im.Backup != "" {
		fmt.Fprintf(out, "The file before: %s.\n", im.Backup)
	}
	fmt.Fprintln(out, "lmice config shows each part from lmice.toml now, its old file named as left over.")
	return nil
}

// importCheck reads the view after writing (a variable: a test makes it
// differ).
var importCheck = config.Load

// writeImport writes the import's text: the file there before kept aside,
// then the view read again and compared; a difference puts back what was
// there (the file before, or none).
func writeImport(im *config.Import, home, fleetDir, date string) error {
	before, err := config.Load(home, fleetDir)
	if err != nil {
		return err
	}
	old, readErr := os.ReadFile(im.File)
	if readErr == nil {
		if im.Backup, err = copyAside(im.File, old, date); err != nil {
			return fmt.Errorf("keeping %s before writing it: %w; nothing written", im.File, err)
		}
	} else if !errors.Is(readErr, fs.ErrNotExist) {
		return readErr
	}
	if err := writeFileAtomic(im.File, []byte(im.Text)); err != nil {
		return err
	}
	after, err := importCheck(home, fleetDir)
	var diff []string
	if err != nil {
		diff = []string{err.Error()}
	} else {
		diff = config.Differences(before, after)
	}
	if len(diff) == 0 {
		im.Written = true
		return nil
	}
	what := strings.Join(diff, "; ")
	if readErr == nil {
		if err := writeFileAtomic(im.File, old); err != nil {
			return fmt.Errorf("lmice.toml read again is not the settings before (%s), and putting the file before back failed: %v; it is kept as %s", what, err, im.Backup)
		}
		return fmt.Errorf("lmice.toml read again is not the settings before (%s); the file before is back, nothing else changed", what)
	}
	if err := os.Remove(im.File); err != nil {
		return fmt.Errorf("lmice.toml read again is not the settings before (%s), and removing it failed: %v", what, err)
	}
	return fmt.Errorf("lmice.toml read again is not the settings before (%s); it was removed again, nothing else changed", what)
}

// importText is the import's plan as text.
func importText(im config.Import) string {
	var b strings.Builder
	if len(im.Parts) == 0 {
		if len(im.Kept) > 0 {
			fmt.Fprintf(&b, "Nothing to import: %s holds every part there is here (%s).\n", im.File, strings.Join(im.Kept, ", "))
		} else {
			b.WriteString("Nothing to import: no settings file, fleet file or owner-words.txt here.\n")
		}
		for _, s := range im.Skipped {
			fmt.Fprintf(&b, "Left where it is: %s\n", s)
		}
		return b.String()
	}
	if im.Exists {
		fmt.Fprintf(&b, "lmice config import: adds to %s the parts it lacks (the file there kept as .bak-DATE first)\n", im.File)
	} else {
		fmt.Fprintf(&b, "lmice config import: writes %s\n", im.File)
	}
	width := 4
	for _, p := range im.Parts {
		width = max(width, len(p.Name))
	}
	for _, p := range im.Parts {
		what := fmt.Sprintf("%d setting(s)", p.Count)
		if p.Name == "private" {
			what = fmt.Sprintf("%d word(s), never shown; their counts stay in that file", p.Count)
		}
		if p.Comments > 0 {
			what += fmt.Sprintf(", %d comment line(s)", p.Comments)
		}
		if p.Plain {
			what += ", written from its values (its comments stay in that file)"
		}
		if len(p.LeftOut) > 0 {
			what += "; left out, a secret: " + strings.Join(p.LeftOut, ", ")
		}
		fmt.Fprintf(&b, "  [%s]%s from %s: %s\n", p.Name, strings.Repeat(" ", width-len(p.Name)), p.From, what)
	}
	if len(im.Kept) > 0 {
		fmt.Fprintf(&b, "Kept as they are (lmice.toml holds them already): %s\n", strings.Join(im.Kept, ", "))
	}
	for _, s := range im.Skipped {
		fmt.Fprintf(&b, "Left where it is: %s\n", s)
	}
	b.WriteString("Every file named stays where it is: lmice's Go commands read lmice.toml's part from now on and write both, and the readers not moved yet (the Rust part's) read the file.\n")
	b.WriteString("After writing, the settings are read again and must be the same as before (a secret left out apart); a difference puts back what was there.\n")
	return b.String()
}
