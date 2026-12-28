// The fleet folder's notes in lmice setup save's copy, and how fresh that
// copy is (lmice setup copy, an Attention source).
//
// The copy carries the fleet folder as a git bundle, and a bundle holds
// commits only: notes the agents edit every day but rarely commit were
// missing from it for days while every save said it went well. So save
// commits them first, in the folder itself, with a dated message, under the
// folder's own git identity. A commit, not a second artifact with the
// working tree's diff: the fleet folder is a git repository that lmice
// already commits to (lmice fleet standalone, every lmice tweaks note), its
// history is what the bundle and any GitHub backup of it carry, and a fresh
// PC gets everything back with one git clone of the bundle; a diff would be a
// second thing to restore by hand, against the right commit.
//
// What a commit never takes: a file named as a secret (secretMarks) or
// holding one (holdsSecret, redact.go, the one owner of the patterns), a
// .bak- copy (the folder's own .gitignore leaves them out too; this holds
// where it does not), and anything that is not a text file under 1 MB. Those
// stay as they are, uncommitted, and are named. A folder without an
// identity of its own is not committed: the PC's own identity (an employer's
// address on a work laptop) never reaches it (standalone.go).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// setupNotesHours: uncommitted notes older than this are an item.
	setupNotesHours = 24
	// setupCopyHours: a copy older than this is an item.
	setupCopyHours = 48
	setupCopyFix   = "lmice setup save -y (lmice setup schedule on -y saves it every day)"
)

// setupFleetFolder is the fleet folder the copy carries.
func setupFleetFolder(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "fleet")
}

// fleetNotes is the fleet folder's uncommitted work: what save commits
// (Carried) and what it never does (LeftOut), with the last commit's time.
type fleetNotes struct {
	Folder     string
	Carried    []string
	LeftOut    []string
	LastCommit time.Time
	// Identity: the folder has a git name and address of its own.
	Identity bool
}

var errNoFleetRepository = errors.New("the fleet folder is not a git repository")

// notesGit runs git in the fleet folder, stdin given, every path literal.
func notesGit(dir, stdin string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1")
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		return string(out), errors.New(strings.TrimSpace(stderr.String()))
	}
	return string(out), err
}

// readFleetNotes reads the folder's uncommitted changes and sorts them.
func readFleetNotes(folder string) (fleetNotes, error) {
	n := fleetNotes{Folder: folder}
	if !fileops.IsDir(filepath.Join(folder, ".git")) {
		return n, errNoFleetRepository
	}
	status, err := notesGit(folder, "", "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all")
	if err != nil {
		return n, err
	}
	for _, entry := range strings.Split(status, "\x00") {
		if len(entry) < 4 {
			continue
		}
		rel := entry[3:]
		if noteCarried(folder, rel) {
			n.Carried = append(n.Carried, rel)
		} else {
			n.LeftOut = append(n.LeftOut, rel)
		}
	}
	sort.Strings(n.Carried)
	sort.Strings(n.LeftOut)
	if out, err := notesGit(folder, "", "log", "-1", "--format=%ct"); err == nil {
		var unix int64
		if _, err := fmt.Sscan(strings.TrimSpace(out), &unix); err == nil {
			n.LastCommit = time.Unix(unix, 0)
		}
	}
	name, _ := notesGit(folder, "", "config", "--local", "user.name")
	email, _ := notesGit(folder, "", "config", "--local", "user.email")
	n.Identity = strings.TrimSpace(name) != "" && strings.TrimSpace(email) != ""
	return n, nil
}

// noteCarried: a changed path save commits. A removed file is judged by
// its name alone.
func noteCarried(folder, rel string) bool {
	low := "/" + strings.ToLower(rel)
	if strings.Contains(filepath.Base(low), ".bak-") {
		return false
	}
	for _, m := range secretMarks {
		if strings.Contains(low, m) {
			return false
		}
	}
	info, err := os.Lstat(filepath.Join(folder, filepath.FromSlash(rel)))
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(folder, filepath.FromSlash(rel)))
	return err == nil && bytes.IndexByte(raw, 0) < 0 && !holdsSecret(string(raw))
}

// commitFleetNotes commits what save carries, and those paths alone (what
// was staged by hand besides stays staged), with a dated message.
func commitFleetNotes(n fleetNotes, now time.Time) error {
	if len(n.Carried) == 0 {
		return nil
	}
	if !n.Identity {
		return fmt.Errorf("the fleet folder has no git identity of its own (git -C %s config user.name NAME, and user.email): the PC's own is never used there", n.Folder)
	}
	paths := strings.Join(n.Carried, "\x00")
	if _, err := notesGit(n.Folder, paths, "add", "-A", "--pathspec-from-file=-", "--pathspec-file-nul"); err != nil {
		return err
	}
	_, err := notesGit(n.Folder, paths, "commit", "-q", "-m", "notes: saved by lmice setup save "+now.Format("2006-01-02"), "--pathspec-from-file=-", "--pathspec-file-nul")
	return err
}

// SetupCopyReport is lmice setup copy's answer: how old this PC's copy is
// and the fleet folder's notes it lacks. The hours are -1 where there is
// nothing to date.
type SetupCopyReport struct {
	Device string `json:"device"`
	// Copy is the copy's folder, "" on a PC without a work OneDrive.
	Copy         string `json:"copy"`
	CopySaved    string `json:"copy_saved"`
	CopyAgeHours int    `json:"copy_age_hours"`
	Fleet        string `json:"fleet"`
	// Uncommitted: the notes save commits; LeftOut: those it never does.
	Uncommitted     []string `json:"uncommitted"`
	LeftOut         []string `json:"left_out"`
	LastCommitHours int      `json:"last_commit_hours"`
	Identity        bool     `json:"identity"`
	// Vaults: the copy's vaults and this PC's sealed ones it lacks
	// (setupvault.go).
	Vaults []SetupCopyVault `json:"vaults"`
	Detail string           `json:"detail"`
}

// setupCopyNow reads the copy's date: the older of its setup.toml's saved
// time and, where the fleet folder is a git repository, its bundle's.
func setupCopyNow(home, device string, now time.Time) SetupCopyReport {
	r := SetupCopyReport{Device: device, Copy: setupCopyDir(device), CopyAgeHours: -1, Fleet: setupFleetFolder(home), Uncommitted: []string{}, LeftOut: []string{}, LastCommitHours: -1, Vaults: []SetupCopyVault{}}
	var parts []string
	// A PC whose setup was never saved there has chosen no copy: no item.
	if r.Copy != "" && !fileops.IsDir(r.Copy) {
		parts = append(parts, "no copy made in "+r.Copy+" (lmice setup save -y makes one)")
		r.Copy = ""
	}
	if r.Copy != "" {
		var saved time.Time
		if raw, err := os.ReadFile(filepath.Join(r.Copy, setupSaveName)); err == nil {
			if s, err := parseSetupText(string(raw)); err == nil {
				saved, _ = time.ParseInLocation("2006-01-02 15:04", s.Saved, time.Local)
			}
		}
		r.Vaults = append(r.Vaults, setupCopyVaults(r.Copy, saved, now)...)
		if !saved.IsZero() && fileops.IsDir(filepath.Join(r.Fleet, ".git")) {
			if info, err := os.Stat(filepath.Join(r.Copy, "fleet.bundle")); err != nil {
				saved = time.Time{}
			} else if info.ModTime().Before(saved) {
				saved = info.ModTime()
			}
		}
		if saved.IsZero() {
			parts = append(parts, "no copy in "+r.Copy+" yet")
		} else {
			r.CopySaved = saved.Format(time.RFC3339)
			r.CopyAgeHours = int(now.Sub(saved).Hours())
			parts = append(parts, fmt.Sprintf("the copy in %s is %s old", r.Copy, hoursText(r.CopyAgeHours)))
		}
	}
	n, err := readFleetNotes(r.Fleet)
	switch {
	case errors.Is(err, errNoFleetRepository):
		parts = append(parts, "the fleet folder is not a git repository")
	case err != nil:
		parts = append(parts, "the fleet folder did not read: "+err.Error())
	default:
		r.Identity = n.Identity
		r.Uncommitted = append(r.Uncommitted, n.Carried...)
		r.LeftOut = append(r.LeftOut, n.LeftOut...)
		if !n.LastCommit.IsZero() {
			r.LastCommitHours = int(now.Sub(n.LastCommit).Hours())
		}
		parts = append(parts, fmt.Sprintf("the fleet folder has %d uncommitted note(s) save carries, %d it leaves out", len(n.Carried), len(n.LeftOut)))
	}
	r.Detail = strings.Join(parts, "; ")
	return r
}

func hoursText(h int) string {
	if h < 48 {
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d days", h/24)
}

// setupCopy is lmice setup copy: it reads, never changes.
func setupCopy(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	r := setupCopyNow(home, platform.DeviceName(""), time.Now())
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", r.Device, r.Detail)
	for _, p := range r.Uncommitted {
		fmt.Fprintf(&b, "  uncommitted  %s\n", p)
	}
	for _, p := range r.LeftOut {
		fmt.Fprintf(&b, "  left out     %s (named as a secret, holding one, a .bak- copy or not text)\n", p)
	}
	for _, v := range r.Vaults {
		age := "no date"
		if v.AgeHours >= 0 {
			age = hoursText(v.AgeHours) + " old"
		}
		fmt.Fprintf(&b, "  vault %-12s %d entr%s, %s (%s)\n", v.Name, v.Entries, plural(v.Entries, "y", "ies"), age, v.State)
		if v.State == "classical" {
			fmt.Fprintf(&b, "        kept out of the copy: %s\n", vaultClassicalWhy(v.Name))
		}
	}
	items, _, _ := setupCopyItemsOf(r)
	for _, it := range items {
		fmt.Fprintf(&b, "  %s\n  fix: %s\n", it.Title, it.Fix)
	}
	_, err = io.WriteString(out, b.String())
	return err
}

// setupCopyItems is Attention's reading of lmice setup copy.
func setupCopyItems(raw []byte) ([]AttentionItem, string, error) {
	var r SetupCopyReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	return setupCopyItemsOf(r)
}

// setupCopyItemsOf: notes uncommitted with no commit for a day, and a copy
// two days old or missing, are each an item.
func setupCopyItemsOf(r SetupCopyReport) ([]AttentionItem, string, error) {
	var items []AttentionItem
	// The last commit's age, not a file's: a note edited every day has a
	// fresh time though its first uncommitted edit is days old.
	if len(r.Uncommitted) > 0 && (r.LastCommitHours < 0 || r.LastCommitHours >= setupNotesHours) {
		since := "never committed"
		if r.LastCommitHours >= 0 {
			since = "nothing committed for " + hoursText(r.LastCommitHours)
		}
		fix := setupCopyFix
		if !r.Identity {
			fix = "git -C " + r.Fleet + " config user.name NAME and user.email ADDRESS (the folder's own identity), then " + setupCopyFix
		}
		title := fmt.Sprintf("%s: %d note(s) in the fleet folder are in no copy (%s)", r.Device, len(r.Uncommitted), since)
		items = append(items, attentionItem("setup", r.Device, "notes-uncommitted", "warn", title, "among them: "+strings.Join(firstFew(r.Uncommitted, 5), ", "), fix))
	}
	if r.Copy != "" && (r.CopyAgeHours < 0 || r.CopyAgeHours >= setupCopyHours) {
		title := fmt.Sprintf("%s: no copy of its setup and fleet folder in %s", r.Device, r.Copy)
		if r.CopyAgeHours >= 0 {
			title = fmt.Sprintf("%s: the copy of its setup and fleet folder is %s old", r.Device, hoursText(r.CopyAgeHours))
		}
		items = append(items, attentionItem("setup", r.Device, "copy-old", "warn", title, r.Copy, setupCopyFix))
	}
	// Several sealed vaults on a classical key: one rekey for all of them,
	// with one new passphrase.
	rekey := map[string]string{}
	var classical []string
	for _, v := range r.Vaults {
		if v.State == "classical" {
			classical = append(classical, v.Name)
		}
	}
	for _, v := range classical {
		rekey[v] = fmt.Sprintf("lmice vault rekey %s --pq --generate -y, at your terminal (two prompts: age asks the current passphrase, then you type back the new one lmice shows once; without --generate age asks four times); the next save copies it", v)
		if len(classical) > 1 {
			rekey[v] = fmt.Sprintf("lmice vault rekey %s --pq --generate -y, at your terminal (age asks each vault's current passphrase once, then you type back the one new passphrase lmice shows once, for all of them); the next save copies them", strings.Join(classical, " "))
		}
	}
	for _, v := range r.Vaults {
		switch v.State {
		case "missing":
			items = append(items, attentionItem("setup", r.Device, "vault-"+v.Name, "warn", fmt.Sprintf("%s: the sealed %s vault is in no copy", r.Device, v.Name), r.Copy, setupCopyFix))
		case "older":
			items = append(items, attentionItem("setup", r.Device, "vault-"+v.Name, "warn", fmt.Sprintf("%s: the copy of the %s vault is older than the rest of the copy (%s); a save refused it since", r.Device, v.Name, hoursText(v.AgeHours)), r.Copy, setupCopyFix+": its output names why"))
		case "classical":
			items = append(items, attentionItem("setup", r.Device, "vault-"+v.Name, "warn", fmt.Sprintf("%s: the sealed %s vault is not post-quantum (its key or an entry is X25519), so lmice setup save keeps it out of the copy", r.Device, v.Name), "a copy taken now could be opened by a quantum computer later without the passphrase", rekey[v.Name]))
		}
	}
	return items, r.Detail, nil
}

func firstFew(list []string, n int) []string {
	if len(list) > n {
		return append(append([]string{}, list[:n]...), fmt.Sprintf("and %d more", len(list)-n))
	}
	return list
}
