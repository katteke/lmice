// Old program copies in lmice's retired folder. lmice and
// people move what they replace or take away into
// ~/.local/share/linuxmice/retired/ instead of deleting it: lmice remove
// (remove-NAME-DATE, with a restore.sh), lmice projects tidy (a retired
// project's binaries), lmice handover clear, and by hand (the security
// sweeps moved old Node copies there). Nothing removed them:
// on one server 13 folders, 2.2 GB, nearly all of it old Node and Cursor
// Agent copies. lmice clean deletes the old program versions there after
// 30 days and keeps the small settings copies.
//
// The rule is by content, not by name: a folder directly in retired/ is a
// program copy when it holds at least one ELF executable, a regular file
// with an execute bit whose first four bytes are 7F 45 4C 46 (a Linux
// program). A script with an execute bit does not count, nor a library
// without one, nor a link: links are never followed, so a link to a program
// elsewhere does not make a folder a program copy. Everything else there
// (settings, instructions, skills, notes, patches) stays at any age. A
// handover's copy (handover-NAME-STAMP) stays whatever it holds: only lmice
// handover purge deletes it, and that is the owner's decision (ADR 0097).
//
// The age is how long the folder has been in retired/: its status-change
// time (ctime). Moving a folder in sets it and nobody can set it back
// (touch sets only the modification time), so a copy never looks older than
// it is; a later change to the folder moves it forward, which only keeps the
// copy longer. Not the modification time: mv keeps it, so
// pnpm-9.15.9-2026-10-22 on a server reads 2026-09-08, six weeks before it
// was moved (its ctime reads 2026-10-22 20:02). Not a date in the name:
// acmefleet and repo-tidy have none, and a name can say anything.
//
// lmice space lists every program copy there with its age (kind retired);
// lmice clean takes one once it has been there 30 days, whatever
// --older-than says (that is for build output). clean.sh re-checks each on
// the device right before it goes: still a folder directly in retired/,
// neither it nor retired/ a link, its ctime still 30 days old, still holding
// an ELF executable, no process working in it; rm -rf removes a link inside
// it without following it. Both probes read it (the shell's on WSL and the
// VPS); on macOS programs are not ELF, so nothing there counts. The clean
// job (lmice clean --emergency --auto, every 5 minutes) does it once a day
// on its own device (retiredDaily), each removal recorded in lmice changes
// with its size. The emergency clean leaves retired/ alone: those copies
// are not rebuildable output.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	// retiredRel is lmice's retired folder, home-relative.
	retiredRel = ".local/share/linuxmice/retired"
	// retiredEvery: the clean job removes old program copies at most this
	// often.
	retiredEvery = 24 * time.Hour
)

// retiredDays: a program copy goes after this many days in retired/. A
// variable only so the tests can remove copies they just made.
var retiredDays uint64 = 30

// isRetiredCopy says whether clean may act on this home-relative path as a
// copy in retired/: a folder directly in it with a plain name (not starting
// with a dot, as the shell's * finds it), never a handover's copy.
func isRetiredCopy(rel string) bool {
	name, ok := strings.CutPrefix(rel, retiredRel+"/")
	return ok && name != "" && !strings.ContainsAny(name, "/\n") && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "handover-")
}

// retiredBefore is the newest status-change time a copy in retired/ may
// have and still go: retiredDays ago.
func retiredBefore(now time.Time) int64 {
	return now.Unix() - int64(retiredDays)*86400
}

// retiredDaily is the clean job's daily part (lmice clean --emergency
// --auto without -d): the program copies that have been in retired/ for 30+
// days, as `lmice clean --kind retired`, at most once in retiredEvery. The
// last run is kept in ~/.local/state/linuxmice/retired-clean/DEVICE.json,
// written before the scan, so a run that hangs or dies still counts. It
// answers on w and records a removal in lmice changes itself, each copy
// with its size.
func retiredDaily(opts cli.Options, w io.Writer, m Machine, this string, now time.Time) error {
	device := platform.DeviceName(this)
	path := stampPath("retired-clean", device)
	var last autoStamp
	if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, &last) == nil {
		// A stamp from the future (a clock set back) holds nothing back.
		if at := time.Unix(last.At, 0); now.Sub(at) < retiredEvery && !at.After(now.Add(time.Minute)) {
			return nil
		}
	}
	if !opts.DryRun {
		writeStamp(path, now, "started, not finished", 0)
	}
	text := opts
	text.JSON = false
	approved, err := cleanMachine(text, w, m, this, defaultMinAgeDays, []string{"retired"}, "")
	if approved != "" {
		changes.Record("clean.retired", changes.Command(os.Args[1:]), approved, device, err)
	}
	if !opts.DryRun {
		summary := approved
		switch {
		case err != nil:
			summary = "failed: " + err.Error()
		case summary == "":
			summary = fmt.Sprintf("no program copy in retired/ for %d+ days", retiredDays)
		}
		writeStamp(path, now, summary, 0)
	}
	return err
}
