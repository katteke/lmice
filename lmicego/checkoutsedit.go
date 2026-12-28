package main

// `lmice checkouts add|remove REPO -d D`: a device's checkouts = [...] in
// the fleet file changed by lmice, not by hand. The fleet file's text is
// read and written as lmice fleet forget and fleet move do (readFleetFile,
// writeCommitted): only the device's checkouts line changes, and where
// lmice.toml holds the fleet, its writer (config.WriteFleet) puts the new
// text in, reads it back and keeps the file before as lmice.toml.bak-DATE.
//
// REPO is a ~/path (or windows:~/path) as the fleet file writes it, or a
// name: the path another device's checkouts give that folder name, else
// a repository of [setup.repos] (folder = clone URL), in the fleet's
// checkout_root (~/Documents/github unless set).

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
)

const (
	checkoutsEditUsage  = "lmice checkouts add|remove REPO -d D [-y|-n]"
	checkoutsEditSchema = "linuxmice.checkouts.edit.v1"
)

// CheckoutsEdit is what add or remove did, or would do (-n).
type CheckoutsEdit struct {
	Schema  string `json:"schema"`
	Action  string `json:"action"`
	Device  string `json:"device"`
	Repo    string `json:"repo"`
	Entry   string `json:"entry"`
	File    string `json:"file"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Planned bool   `json:"planned"`
	Done    bool   `json:"done"`
	Kept    string `json:"kept,omitempty"`
	Next    string `json:"next"`
}

func runCheckoutsEdit(opts cli.Options, out io.Writer, action string, words []string) (err error) {
	if len(words) != 1 || len(opts.Devices) != 1 || opts.Fleet {
		return cli.UsageError("one repository and one device: " + checkoutsEditUsage)
	}
	repo, device := words[0], opts.Devices[0]
	file, err := fleetFilePath()
	if err != nil {
		return err
	}
	raw, err := readFleetFile(file)
	if err != nil {
		return fmt.Errorf("the fleet file: %w", err)
	}
	text := string(raw)
	devices, err := fleetDecode(text)
	if err != nil {
		return fmt.Errorf("the fleet file: %w", err)
	}
	i := slices.IndexFunc(devices, func(d fleetfile.Device) bool { return d.Name == device })
	if i < 0 {
		return cli.UsageError(fmt.Sprintf("%s: no such device in the fleet file (lmice fleet lists them)", device))
	}
	have := devices[i].Checkouts
	var entry string
	var want []string
	if action == "add" {
		if entry, err = checkoutEntryFor(repo, devices, text); err != nil {
			return err
		}
		if slices.Contains(have, entry) {
			return cli.UsageError(fmt.Sprintf("%s lists %s already (lmice checkouts -d %s)", device, entry, device))
		}
		want = append(slices.Clone(have), entry)
	} else {
		if entry, err = checkoutEntryOf(repo, device, have); err != nil {
			return err
		}
		want = slices.DeleteFunc(slices.Clone(have), func(e string) bool { return e == entry })
	}
	newText, before, after, err := withCheckouts(text, device, want)
	if err != nil {
		return err
	}
	if got, err := fleetDecode(newText); err != nil {
		return fmt.Errorf("the fleet file with the change would not read (%v); not changed", err)
	} else if j := slices.IndexFunc(got, func(d fleetfile.Device) bool { return d.Name == device }); j < 0 || !slices.Equal(got[j].Checkouts, want) {
		return fmt.Errorf("the fleet file with the change reads otherwise; not changed")
	}
	where := file
	home := fleetfile.Home()
	if only, _ := fleetPlaceOnly(file); only {
		where = config.Path(home)
	}
	r := CheckoutsEdit{Schema: checkoutsEditSchema, Action: action, Device: device, Repo: repo, Entry: entry, File: where, Before: before, After: after, Next: "lmice checkouts update -d " + device}
	verb := map[string]string{"add": "Add", "remove": "Remove"}[action]
	prep := map[string]string{"add": "to", "remove": "from"}[action]
	question := fmt.Sprintf("%s %s %s %s's checkouts in %s?", verb, entry, prep, device, where)
	if !opts.JSON {
		fmt.Fprintf(out, "lmice checkouts %s: %s %s %s's checkouts in %s\n  - %s\n  + %s\n", action, entry, map[string]string{"add": "added to", "remove": "taken out of"}[action], device, where, before, after)
	}
	if err := cli.Approve(opts, question); err != nil {
		if errors.Is(err, cli.ErrPlanned) && opts.JSON {
			cli.PendingPlan = nil
			r.Planned = true
			_ = cli.WriteJSON(out, r)
		}
		return err
	}
	defer func() { changes.RecordApproved("checkouts."+action, question, err) }()
	now := time.Now()
	if err := writeCommitted(file, newText, 0o644, fmt.Sprintf("checkouts %s: %s %s %s", action, entry, prep, device)); err != nil {
		return err
	}
	r.Done = true
	r.Kept = checkoutsKeptCopy(config.Path(home), now)
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	if r.Kept != "" {
		fmt.Fprintf(out, "done; the file before kept as %s\n", r.Kept)
	} else {
		fmt.Fprintln(out, "done")
	}
	fmt.Fprintf(out, "next: %s\n", r.Next)
	return nil
}

// checkoutEntryFor is the fleet file's entry for repo: repo itself when it
// is ~/path or windows:~/path; else the one path other devices' checkouts
// give a folder of that name; else [setup.repos]'s repository of that name
// in the fleet's checkout_root.
func checkoutEntryFor(repo string, devices []fleetfile.Device, text string) (string, error) {
	if strings.HasPrefix(repo, "~/") || strings.HasPrefix(repo, "windows:") {
		if _, _, ok := fleetfile.CheckoutEntry(repo); !ok {
			return "", cli.UsageError(fmt.Sprintf("%q: a checkout is ~/path or windows:~/path, plain path characters", repo))
		}
		return repo, nil
	}
	seen := map[string]bool{}
	for _, d := range devices {
		for _, e := range d.Checkouts {
			if win, _, ok := fleetfile.CheckoutEntry(e); ok && !win && path.Base(e) == repo {
				seen[e] = true
			}
		}
	}
	var paths []string
	for p := range seen {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	switch {
	case len(paths) == 1:
		return paths[0], nil
	case len(paths) > 1:
		return "", cli.UsageError(fmt.Sprintf("%s is %s in the fleet's checkouts; name the one: lmice checkouts add ~/PATH -d D", repo, strings.Join(paths, " and ")))
	}
	if _, ok := setupRepos()[repo]; ok {
		root := "~/Documents/github"
		if r := fleetCheckoutRoot(text); strings.HasPrefix(r, "~/") {
			root = strings.TrimSuffix(r, "/")
		}
		entry := root + "/" + repo
		if _, _, ok := fleetfile.CheckoutEntry(entry); ok {
			return entry, nil
		}
	}
	return "", cli.UsageError(fmt.Sprintf("%s: no repository of that name in the fleet's checkouts or [setup.repos] (lmice setup lists the repositories; a checkout elsewhere: lmice checkouts add ~/PATH -d D)", repo))
}

// checkoutEntryOf is device's entry repo names: the entry itself, or the
// one whose folder is called repo.
func checkoutEntryOf(repo, device string, have []string) (string, error) {
	var found []string
	for _, e := range have {
		if e == repo || path.Base(e) == repo {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", cli.UsageError(fmt.Sprintf("%s's checkouts do not list %s (lmice checkouts -d %s)", device, repo, device))
	}
	return "", cli.UsageError(fmt.Sprintf("%s is %s in %s's checkouts; name the one: lmice checkouts remove ~/PATH -d %s", repo, strings.Join(found, " and "), device, device))
}

// setupRepos is [setup.repos] of this machine's setup (lmice.toml's
// [setup], else setup.toml): folder name = clone URL.
func setupRepos() map[string]any {
	home := fleetfile.Home()
	raw, err := config.PartText(home, "setup", setupPath(home))
	if err != nil {
		return nil
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil
	}
	repos, _ := doc["repos"].(map[string]any)
	return repos
}

// fleetCheckoutRoot is [fleet] checkout_root of the fleet file's text.
func fleetCheckoutRoot(text string) string {
	fleet, _ := tomlTable(text)["fleet"].(map[string]any)
	root, _ := fleet["checkout_root"].(string)
	return root
}

// withCheckouts is text with device's checkouts = [...] set to want, and
// its line before and after (before "" when it had none). Only that line
// changes: a list on one line is written again on its line, one over
// several lines loses or gains the one line of its entry; a device without
// the key gets it right under [[device]].
func withCheckouts(text, device string, want []string) (string, string, string, error) {
	lines := strings.Split(text, "\n")
	for _, b := range tomlBlocks(lines, "[[device]]") {
		if name, _ := tomlValue(lines, b[0], b[1], "name"); name != device {
			continue
		}
		quoted := make([]string, len(want))
		for i, e := range want {
			quoted[i] = toml.Quote(e)
		}
		at := -1
		for i := b[0] + 1; i < b[1]; i++ {
			if k, _, ok := strings.Cut(stripComment(lines[i]), "="); ok && strings.TrimSpace(k) == "checkouts" {
				at = i
				break
			}
		}
		if at < 0 {
			line := "checkouts = [" + strings.Join(quoted, ", ") + "]"
			lines = slices.Insert(lines, b[0]+1, line)
			return strings.Join(lines, "\n"), "", line, nil
		}
		before := lines[at]
		code := stripComment(before)
		comment := before[len(code):]
		key, value, _ := strings.Cut(code, "=")
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
			after := key + "= [" + strings.Join(quoted, ", ") + "]"
			if comment != "" {
				after += " " + strings.TrimLeft(comment, " ")
			}
			lines[at] = after
			return strings.Join(lines, "\n"), before, after, nil
		}
		return multiLineCheckouts(lines, at, want, quoted)
	}
	return "", "", "", cli.UsageError(fmt.Sprintf("%s: no [[device]] of that name in the fleet file", device))
}

// multiLineCheckouts changes a checkouts list written one entry per line,
// from line at: the one entry's line out, or a line in before the ].
func multiLineCheckouts(lines []string, at int, want, quoted []string) (string, string, string, error) {
	end := -1
	for i := at + 1; i < len(lines); i++ {
		if strings.HasPrefix(strings.TrimSpace(stripComment(lines[i])), "]") {
			end = i
			break
		}
	}
	if end < 0 {
		return "", "", "", errors.New("the device's checkouts list has no closing ]; not changed")
	}
	var items []int
	for i := at + 1; i < end; i++ {
		if strings.TrimSpace(stripComment(lines[i])) != "" {
			items = append(items, i)
		}
	}
	if len(want) < len(items) {
		for _, i := range items {
			v, _, err := readString(strings.TrimSpace(stripComment(lines[i])))
			if err == nil && !slices.Contains(want, v) {
				before := lines[i]
				return strings.Join(slices.Delete(lines, i, i+1), "\n"), before, "", nil
			}
		}
		return "", "", "", errors.New("the device's checkouts list is not one entry per line; change it by hand")
	}
	indent := "  "
	if len(items) > 0 {
		last := items[len(items)-1]
		l := lines[last]
		indent = l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		if code := strings.TrimRight(stripComment(l), " \t"); !strings.HasSuffix(code, ",") {
			lines[last] = code + "," + l[len(code):]
		}
	}
	line := indent + quoted[len(quoted)-1] + ","
	lines = slices.Insert(lines, end, line)
	return strings.Join(lines, "\n"), "", line, nil
}

// checkoutsKeptCopy is the newest path.bak-DATE written since start, "" for none.
func checkoutsKeptCopy(file string, start time.Time) string {
	found, _ := filepath.Glob(file + ".bak-" + start.Format("2006-01-02") + "*")
	best, bestAt := "", time.Time{}
	for _, f := range found {
		if info, err := os.Stat(f); err == nil && !info.ModTime().Before(start.Add(-time.Second)) && info.ModTime().After(bestAt) {
			best, bestAt = f, info.ModTime()
		}
	}
	return best
}
