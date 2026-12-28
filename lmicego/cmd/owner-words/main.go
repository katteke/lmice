// owner-words: how many lines of lmice's product files name the owner's own
// words (devices, people, addresses, employer), against the count recorded
// for each; a count may only go down. lmice's release check runs it before
// any build (the recipe's `check`, lmicego/toolsrecipes.go), so a
// release cannot ship with more of them than the last one.
//
// The words are the owner's and never in this repository: lmice.toml's
// [private] words, and owner-words.txt in the fleet folder ($LMICE_FLEET, else
// ~/.config/linuxmice/fleet, where lmice reads the fleet file) while it is
// there, one per line as `WORD = COUNT`; `#` starts a comment line, and a word
// without a count is recorded by --record. Without owner-words.txt the counts
// are lmice's own record in its state folder
// (~/.local/state/linuxmice/owner-words-counts.txt, the same lines): state,
// not a setting, so not in lmice.toml (the one settings file, 2026-11-30). A word matches in
// any case and as a whole word (box is not boxing or mailbox; serverHost
// and fakeServer name server). A line naming a word counts once for it.
// lmice.toml's [private] except lists exact phrases that hold a word without
// being it (a file name such as install.box beside the word box): a word
// inside one of them is not counted, the word anywhere else is.
//
//	go run ./cmd/owner-words [--words FILE] [ROOT]           the check
//	go run ./cmd/owner-words --record [--words FILE] [ROOT]  lower the counts
//	go run ./cmd/owner-words --show WORD [ROOT]              the lines naming it
//	go run ./cmd/owner-words --public PATH...                what goes public: none at all
//
// ROOT is the checkout (default: git's top level here); its git-tracked files
// under the product folders are read, docs/ is not product. --record lowers a
// count to today's and records a new word, never raises one (that is a hand
// edit of the file, on purpose); the file before it is kept as .bak-DATE.
//
// --public reads what is to be published as it leaves: every file under a
// folder (the public export; .git left out), a release archive (.tar.gz)
// entry by entry, and a binary for its text, as strings(1) reads it (the
// generic audit found the owner's devices in lmice.exe, in the comments of
// scripts built into it). There every word must be at none, whatever its
// count; --show WORD with --public lists the lines (the gate before a
// public release).
//
// Exit 0 when no count rose (--public: none named), 4 when one rose or a word
// has no count yet (--public: one is named), 1 when the words or the files
// cannot be read, 2 on a usage error.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/config"
)

// productFolders hold what lmice's releases and packages are built from.
var productFolders = []string{"adapters", "bootstrap", "components", "extensions", "lmicego", "micedale", "packaging", "tools"}

// entry is one word of the file.
type entry struct {
	word string
	// recorded is the most lines that may name it; -1 when not recorded.
	recorded int
	// line is its line in the file, for --record.
	line int
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("owner-words", flag.ContinueOnError)
	flags.SetOutput(errOut)
	wordsPath := flags.String("words", "", "the owner's words (default: owner-words.txt in the fleet folder)")
	record := flags.Bool("record", false, "lower the recorded counts to today's, record new words")
	show := flags.String("show", "", "print the lines naming this word")
	public := flags.Bool("public", false, "what goes public (folders, files, .tar.gz): every word at none")
	if err := flags.Parse(args); err != nil || (!*public && flags.NArg() > 1) || (*public && (flags.NArg() == 0 || *record)) {
		fmt.Fprintln(errOut, "usage: owner-words [--words FILE] [--record] [--show WORD] [ROOT]\n       owner-words --public [--words FILE] [--show WORD] PATH...")
		return 2
	}
	var files []file
	var where string
	var err error
	if *public {
		where = strings.Join(flags.Args(), " ")
		files, err = publicFiles(flags.Args())
	} else {
		where, err = checkoutRoot(flags.Arg(0))
		if err == nil {
			files, err = productFiles(where)
		}
	}
	if err != nil {
		fmt.Fprintln(errOut, "owner-words:", err)
		return 1
	}
	if *show != "" {
		word := asciiLower(strings.TrimSpace(*show))
		for _, f := range files {
			lower := asciiLower(f.text)
			for _, start := range namingLines(f.text, lower, word) {
				end := strings.IndexByte(f.text[start:], '\n')
				if end < 0 {
					end = len(f.text) - start
				}
				fmt.Fprintf(out, "%s:%d: %s\n", f.path, strings.Count(f.text[:start], "\n")+1, f.text[start:start+end])
			}
		}
		return 0
	}
	// The words: the file's and lmice.toml's [private] words together, so
	// every word either holds is refused; the counts are the file's.
	var settingsWords []string
	label := *wordsPath
	if *wordsPath == "" {
		if *wordsPath, err = defaultWordsPath(); err != nil {
			fmt.Fprintln(errOut, "owner-words:", err)
			return 1
		}
		label = *wordsPath
		var from string
		if settingsWords, from, err = lmiceWords(*wordsPath); err != nil {
			fmt.Fprintln(errOut, "owner-words:", err)
			return 1
		}
		if from != "" {
			label += " and " + from
		}
	}
	raw, err := os.ReadFile(*wordsPath)
	if errors.Is(err, os.ErrNotExist) && len(settingsWords) == 0 {
		fmt.Fprintf(errOut, "owner-words: no owner words at %s: the owner's own words (device names, people, addresses, the employer), one per line, in the fleet folder (or as [private] words in lmice.toml); then go run ./cmd/owner-words --record\n", *wordsPath)
		return 1
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(errOut, "owner-words:", err)
		return 1
	}
	entries, err := parseWords(string(raw))
	if err != nil {
		fmt.Fprintf(errOut, "owner-words: %s: %v\n", *wordsPath, err)
		return 1
	}
	entries = withWords(entries, settingsWords)
	counts := countWords(files, entries)
	if *public {
		return publicReport(out, label, where, files, entries, counts)
	}
	var rose, lower, unrecorded []string
	fmt.Fprintf(out, "owner words: %d word(s) of %s in %d product file(s) of %s\n", len(entries), label, len(files), where)
	for i, e := range entries {
		n := counts[i]
		switch {
		case e.recorded < 0:
			fmt.Fprintf(out, "  %-24s %6d  (no count yet)\n", e.word, n)
			unrecorded = append(unrecorded, e.word)
		case n > e.recorded:
			fmt.Fprintf(out, "  %-24s %6d  ROSE from %d\n", e.word, n, e.recorded)
			rose = append(rose, fmt.Sprintf("%s %d lines, recorded %d", e.word, n, e.recorded))
		case n < e.recorded:
			fmt.Fprintf(out, "  %-24s %6d  (recorded %d)\n", e.word, n, e.recorded)
			lower = append(lower, e.word)
		default:
			fmt.Fprintf(out, "  %-24s %6d\n", e.word, n)
		}
	}
	if len(rose) > 0 {
		fmt.Fprintf(out, "ROSE: %s. Take them out of the product (go run ./cmd/owner-words --show WORD lists the lines), or raise the count in %s by hand when it is meant.\n", strings.Join(rose, "; "), *wordsPath)
		if *record {
			fmt.Fprintln(out, "Nothing recorded: a count only goes down.")
		}
		return 4
	}
	if *record {
		if len(lower)+len(unrecorded) == 0 {
			fmt.Fprintln(out, "Every count is as recorded: nothing to write.")
			return 0
		}
		if err := writeRecorded(*wordsPath, string(raw), entries, counts); err != nil {
			fmt.Fprintln(errOut, "owner-words:", err)
			return 1
		}
		fmt.Fprintf(out, "Recorded in %s: %d lowered, %d new (the file before is kept as .bak-DATE).\n", *wordsPath, len(lower), len(unrecorded))
		return 0
	}
	if len(unrecorded) > 0 {
		fmt.Fprintf(out, "NO COUNT: %s. go run ./cmd/owner-words --record records today's.\n", strings.Join(unrecorded, ", "))
		return 4
	}
	if len(lower) > 0 {
		fmt.Fprintf(out, "Lower than recorded: %s. go run ./cmd/owner-words --record keeps them there.\n", strings.Join(lower, ", "))
	}
	fmt.Fprintln(out, "No count rose.")
	return 0
}

// checkoutRoot is the folder given, else git's top level of this folder.
func checkoutRoot(given string) (string, error) {
	if given != "" {
		return filepath.Abs(given)
	}
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", fmt.Errorf("not in a git checkout (name the checkout: owner-words ROOT): %v", err)
	}
	return strings.TrimSpace(string(top)), nil
}

// defaultWordsPath is owner-words.txt in the fleet folder, as lmice finds
// that folder (fleetfile.rs fleet_dir, standalone.go), while it is there;
// else the counts' file in lmice's state folder (countsPath).
func defaultWordsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	if dir := os.Getenv("LMICE_FLEET"); dir != "" {
		fleet = dir
	}
	file := filepath.Join(fleet, "owner-words.txt")
	if _, err := os.Stat(file); err == nil {
		return file, nil
	}
	// Without it, the counts are state where this home has lmice.toml or the
	// counts already; a machine with neither is told where the words go.
	counts := countsPath(home)
	for _, p := range []string{counts, config.Path(home)} {
		if _, err := os.Stat(p); err == nil {
			return counts, nil
		}
	}
	return file, nil
}

// countsPath is the counts' file in lmice's state folder: XDG_STATE_HOME
// when it is a whole path, else ~/.local/state, as lmice's change log.
func countsPath(home string) string {
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" || !filepath.IsAbs(state) {
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "linuxmice", "owner-words-counts.txt")
}

// parseWords reads the file: `WORD = COUNT` or `WORD` per line, `#`
// comment lines and blank lines between.
func parseWords(text string) ([]entry, error) {
	var entries []entry
	seen := map[string]int{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		word, count, hasCount := line, "", false
		if at := strings.LastIndexByte(line, '='); at >= 0 {
			word, count, hasCount = strings.TrimSpace(line[:at]), strings.TrimSpace(line[at+1:]), true
		}
		if word == "" || strings.ContainsRune(word, '=') {
			return nil, fmt.Errorf("line %d: a word, then = and its count", i+1)
		}
		e := entry{word: word, recorded: -1, line: i}
		if hasCount && count != "" {
			n, err := strconv.Atoi(count)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("line %d: %q is not a count", i+1, count)
			}
			e.recorded = n
		}
		key := asciiLower(word)
		if first, twice := seen[key]; twice {
			return nil, fmt.Errorf("line %d: %s is on line %d already", i+1, word, first)
		}
		seen[key] = i + 1
		entries = append(entries, e)
	}
	return entries, nil
}

// file is one product file's path (relative to the checkout) and text.
type file struct{ path, text string }

// productFiles are the text files under the product folders that git
// tracks or would add: a new file counts before it is committed (git add
// -A's set, its ignore rules applied), so a check before the commit says
// what the release check will say after it.
func productFiles(root string) ([]file, error) {
	args := append([]string{"-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--"}, productFolders...)
	listed, err := exec.Command("git", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files in %s: %v", root, err)
	}
	var files []file
	for _, path := range strings.Split(string(listed), "\x00") {
		if path == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, path))
		if errors.Is(err, os.ErrNotExist) {
			continue // deleted in the work tree, not yet in the index
		}
		if err != nil {
			return nil, err
		}
		// A binary file (a NUL in its first 8000 bytes, as git decides).
		if bytes.IndexByte(raw[:min(len(raw), 8000)], 0) >= 0 {
			continue
		}
		files = append(files, file{path, string(raw)})
	}
	return files, nil
}

// publicReport: every word must be at none in what goes public; a named
// one is listed with the first files that name it.
func publicReport(out io.Writer, wordsPath, where string, files []file, entries []entry, counts []int) int {
	fmt.Fprintf(out, "owner words: %d word(s) of %s in %d file(s) to publish (%s)\n", len(entries), wordsPath, len(files), where)
	var named []string
	for i, e := range entries {
		if counts[i] == 0 {
			continue
		}
		var places []string
		word := asciiLower(e.word)
		for _, f := range files {
			if len(namingLines(f.text, asciiLower(f.text), word)) > 0 {
				places = append(places, f.path)
			}
		}
		if len(places) > 3 {
			places = append(places[:3], fmt.Sprintf("%d more", len(places)-3))
		}
		fmt.Fprintf(out, "  %-24s %6d  %s\n", e.word, counts[i], strings.Join(places, ", "))
		named = append(named, e.word)
	}
	if len(named) > 0 {
		fmt.Fprintf(out, "NAMED: %s. Nothing that goes public may name the owner (--public --show WORD PATH... lists the lines).\n", strings.Join(named, ", "))
		return 4
	}
	fmt.Fprintln(out, "None: nothing here names the owner.")
	return 0
}

// publicFiles are the files of each path as they would be published: a
// folder's files (its .git and links left out), a .tar.gz's entries, a
// file; a binary as the text strings(1) finds in it.
func publicFiles(paths []string) ([]file, error) {
	var files []file
	add := func(name string, raw []byte) {
		text := string(raw)
		if bytes.IndexByte(raw[:min(len(raw), 8000)], 0) >= 0 {
			text = printableRuns(raw)
		}
		files = append(files, file{name, text})
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		switch {
		case info.IsDir():
			err = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() && d.Name() == ".git" {
					return filepath.SkipDir
				}
				// A build or cache folder (Cargo's target/ and others mark
				// themselves with CACHEDIR.TAG) is never published, and
				// reading it whole ran out of memory (5 GB, 2026-11-26).
				if d.IsDir() && p != path {
					if _, err := os.Stat(filepath.Join(p, "CACHEDIR.TAG")); err == nil {
						return filepath.SkipDir
					}
				}
				if !d.Type().IsRegular() {
					return nil
				}
				raw, err := os.ReadFile(p)
				if err == nil {
					add(p, raw)
				}
				return err
			})
		case strings.HasSuffix(path, ".tar.gz") || strings.HasSuffix(path, ".tgz"):
			err = archiveFiles(path, add)
		default:
			var raw []byte
			if raw, err = os.ReadFile(path); err == nil {
				add(path, raw)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

// archiveFiles hands each regular file of a .tar.gz to add, named
// ARCHIVE:ENTRY.
func archiveFiles(path string, add func(string, []byte)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	unzipped, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	entries := tar.NewReader(unzipped)
	for {
		header, err := entries.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		raw, err := io.ReadAll(entries)
		if err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		add(filepath.Base(path)+":"+strings.TrimPrefix(header.Name, "./"), raw)
	}
}

// printableRuns is a binary's text as strings(1) finds it: runs of four
// or more printable ASCII bytes (tab included), one per line.
func printableRuns(raw []byte) string {
	var b strings.Builder
	start := -1
	for i := 0; i <= len(raw); i++ {
		if i < len(raw) && (raw[i] >= 0x20 && raw[i] < 0x7f || raw[i] == '\t') {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 4 {
			b.Write(raw[start:i])
			b.WriteByte('\n')
		}
		start = -1
	}
	return b.String()
}

// countWords is how many lines of the files name each entry's word.
func countWords(files []file, entries []entry) []int {
	counts := make([]int, len(entries))
	words := make([]string, len(entries))
	for i, e := range entries {
		words[i] = asciiLower(e.word)
	}
	for _, f := range files {
		lower := asciiLower(f.text)
		for i, w := range words {
			counts[i] += len(namingLines(f.text, lower, w))
		}
	}
	return counts
}

// namingLines are the starts of the lines of text that name word (lower
// case; lower is text in lower case, byte for byte).
func namingLines(text, lower, word string) []int {
	var starts []int
	if word == "" {
		return nil
	}
	for from := 0; from < len(lower); {
		i := strings.Index(lower[from:], word)
		if i < 0 {
			break
		}
		i += from
		if !wordAt(text, i, len(word)) || exceptedAt(lower, i, word) {
			from = i + 1
			continue
		}
		starts = append(starts, strings.LastIndexByte(text[:i], '\n')+1)
		end := strings.IndexByte(text[i:], '\n')
		if end < 0 {
			break
		}
		from = i + end + 1
	}
	return starts
}

// wordAt says whether text[i:i+n] stands as a word of its own: no letter
// or digit joined to it, except where a capital starts the next part of a
// name (fakeServer, serverHost) or an escape in a string ends just before
// it ("a\nserver1": a line break, then the word).
func wordAt(text string, i, n int) bool {
	first, last := text[i], text[i+n-1]
	if i > 0 && isWordByte(first) {
		if b := text[i-1]; isWordByte(b) && !(isLower(b) && isUpper(first)) && !escapeAt(text, i-1) {
			return false
		}
	}
	if j := i + n; j < len(text) && isWordByte(last) {
		if a := text[j]; isWordByte(a) && !(isLower(last) && isUpper(a)) {
			return false
		}
	}
	return true
}

// escapeAt says whether text[j] is the letter of a \n, \t or \r escape.
func escapeAt(text string, j int) bool {
	return j > 0 && text[j-1] == '\\' && (text[j] == 'n' || text[j] == 't' || text[j] == 'r')
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

// isWordByte: a letter, a digit, or part of a non-ASCII character.
func isWordByte(c byte) bool {
	return isLower(c) || isUpper(c) || c >= '0' && c <= '9' || c >= 0x80
}

// asciiLower lowers A to Z only, so every byte stays where it was.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if isUpper(c) {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// writeRecorded writes each word's line as `WORD = COUNT` with the lower
// of its recorded count and today's (comments and order kept), the file
// before kept beside it as .bak-DATE.
func writeRecorded(path, text string, entries []entry, counts []int) error {
	lines := strings.Split(text, "\n")
	var added []string
	for i, e := range entries {
		n := counts[i]
		if e.recorded >= 0 && e.recorded < n {
			n = e.recorded
		}
		if e.line < 0 {
			// A word of lmice.toml's the file has no line for yet.
			added = append(added, fmt.Sprintf("%s = %d", e.word, n))
			continue
		}
		lines[e.line] = fmt.Sprintf("%s = %d", e.word, n)
	}
	if len(added) > 0 {
		for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
			lines = lines[:len(lines)-1]
		}
		lines = append(append(lines, added...), "")
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		// No file yet: the counts of lmice.toml's words start it.
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600)
	}
	if err != nil {
		return err
	}
	bak := path + ".bak-" + time.Now().Format("2006-01-02")
	if _, err := os.Stat(bak); err == nil {
		bak = path + ".bak-" + time.Now().Format("2006-01-02-150405")
	}
	if err := os.WriteFile(bak, []byte(text), info.Mode().Perm()); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), info.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// lmiceWords are lmice.toml's [private] words (internal/config) and its
// place, when the words file is in the fleet folder of lmice.toml's own home
// (a fleet folder named elsewhere, a test's say, is read alone) and
// lmice.toml holds [private].
func lmiceWords(wordsPath string) ([]string, string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	// The home's own words file: owner-words.txt in its fleet folder, or the
	// counts' file in its state folder (a --words FILE elsewhere, a test's,
	// reads that file alone).
	if home == "" || (!sameFolder(filepath.Dir(wordsPath), fleet) && filepath.Clean(wordsPath) != filepath.Clean(countsPath(home))) {
		return nil, "", nil
	}
	words, from, err := config.Words(home, fleet)
	if err != nil || from != config.Path(home) {
		return nil, "", err
	}
	phrases, err := config.Excepts(home)
	if err != nil {
		return nil, "", err
	}
	excepts = nil
	for _, p := range phrases {
		excepts = append(excepts, asciiLower(p))
	}
	return words, from, nil
}

// excepts are lmice.toml's [private] except phrases in lower case: a word
// inside one of them is not counted (setup.ann does not name Ann); the
// word anywhere else is.
var excepts []string

// exceptedAt says whether the word at lower[i:i+len(word)] lies inside one
// of the except phrases there.
func exceptedAt(lower string, i int, word string) bool {
	for _, p := range excepts {
		for k := strings.Index(p, word); k >= 0; {
			start := i - k
			if start >= 0 && start+len(p) <= len(lower) && lower[start:start+len(p)] == p {
				return true
			}
			next := strings.Index(p[k+1:], word)
			if next < 0 {
				break
			}
			k += next + 1
		}
	}
	return false
}

func sameFolder(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// withWords is entries with each of words they lack (in any case) added,
// without a count: --record writes it into the file.
func withWords(entries []entry, words []string) []entry {
	have := map[string]bool{}
	for _, e := range entries {
		have[asciiLower(e.word)] = true
	}
	for _, w := range words {
		if w = strings.TrimSpace(w); w != "" && !strings.ContainsRune(w, '=') && !have[asciiLower(w)] {
			have[asciiLower(w)] = true
			entries = append(entries, entry{word: w, recorded: -1, line: -1})
		}
	}
	return entries
}
