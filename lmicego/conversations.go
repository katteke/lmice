package main

// lmice conversations pack on a Mac (ADR 0089; ADR 0113 step 4; ADR 0122's
// addendum). Conversation history is kept on two devices: the
// copy of the agent-management integration (components/, the word
// `conversations`) packs both devices of a pair into a slim copy and rsyncs
// each to the other. Its command line is Dart, which compiles only for the
// system it runs on, so the release host makes no macOS build of it, and
// lmice on a Mac is this program alone: with nothing to pack there, the
// Mac's direction failed every night (so packing in Go inside lmice, for a
// device without the Dart command line).
//
// This is that pack. It makes the slim copy the integration makes, file for
// file, so the copy on the other device of the pair pulls it as before
// (where its own command line is missing there, the integration runs
// `lmice conversations pack --format json`, which the bridge's `pack`
// reach names):
//
//   - ~/Backups/conversations/DEVICE/ holds one copy of each history file
//     at its path below claude/ or codex/, gzip-compressed (`.gz` added
//     unless it is compressed already), and .manifest.json, each file's
//     [size, mtime] when it was packed, so only new or changed files are
//     packed again;
//   - every word is kept; a screenshot inside a transcript (.jsonl) is
//     replaced with a note giving its size, in place: every other byte of
//     the line stays as it was;
//   - nothing is ever removed: the history is only read, a session removed
//     on the device stays in the copy, and when a file shrank its earlier
//     copy is kept beside the new one (.bak-STAMP);
//   - what is read: Claude's ~/.claude/projects and history.jsonl, Codex's
//     ~/.codex/sessions, archived_sessions, history.jsonl and
//     session_index.jsonl. Links are not followed, so nothing outside them
//     is opened (~/Documents, which macOS guards, among them);
//   - the projects the exclude list names are never packed, nor their lines
//     in the history files, as the integration leaves them out
//     (conversations_exclude.go).
//
// It streams: no file and no line is ever held in memory whole.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const conversationsSchema = "linuxmice.conversations.pack.v1"

// historySources are the history, home-relative, and where each one's copy
// goes in the device's slim folder: the integration's list.
var historySources = [][2]string{
	{".claude/projects", "claude/projects"},
	{".claude/history.jsonl", "claude/history.jsonl"},
	{".codex/sessions", "codex/sessions"},
	{".codex/archived_sessions", "codex/archived_sessions"},
	{".codex/history.jsonl", "codex/history.jsonl"},
	{".codex/session_index.jsonl", "codex/session_index.jsonl"},
}

const (
	packManifest   = ".manifest.json"
	screenshotNote = "screenshot left out of this copy"
)

// PackReport is the integration's pack report, field for field (the copy
// on the other device reads it), and the earlier copies kept.
type PackReport struct {
	Schema        string   `json:"schema_version"`
	Device        string   `json:"device"`
	Folder        string   `json:"folder"`
	Packed        int      `json:"packed"`
	Unchanged     int      `json:"unchanged"`
	Failed        []string `json:"failed"`
	OriginalBytes int64    `json:"original_bytes"`
	CopyBytes     int64    `json:"copy_bytes"`
	ImagesLeftOut int      `json:"images_left_out"`
	Sessions      int      `json:"sessions"`
	// The exclude list applied (the integration's copy copies nothing from
	// a side whose report lacks an entry of its own list), what each entry
	// left out, the copies the copy leaves where they are, and the history
	// lines of those projects left out of this copy.
	Exclude             []string        `json:"exclude"`
	Excluded            []ExcludedEntry `json:"excluded"`
	ExcludedPaths       []string        `json:"excluded_paths"`
	HistoryLinesLeftOut int             `json:"history_lines_left_out"`
	// Kept: copies kept aside because their file shrank.
	Kept []string `json:"kept,omitempty"`
}

// conversationsRoot holds every device's slim copy: ~/Backups/conversations,
// or LMICE_CONVERSATIONS (an absolute folder: a trial run that must not
// touch the copies the nightly copy keeps).
func conversationsRoot(home string) string {
	if dir := os.Getenv("LMICE_CONVERSATIONS"); filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(home, "Backups", "conversations")
}

// runConversationsPack is `lmice conversations pack` on a Mac.
func runConversationsPack(opts cli.Options, out io.Writer) error {
	if !onlyThis(opts.Devices) {
		return cli.UsageError("lmice conversations pack here packs this Mac's own history; another device's: lmice conversations pack -d D on a fleet device")
	}
	this := platform.DeviceName("")
	if len(opts.Rest) == 0 || opts.Fleet {
		return cli.UsageError(packUsage)
	}
	given, err := packExclude(opts.Rest[1:])
	if err != nil {
		return err
	}
	if opts.DryRun {
		fmt.Fprintln(os.Stderr, "dry run, would: pack this Mac's conversation history into its slim copy")
		return cli.ErrPlanned
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	// The list it is given (the copy's).
	exclude := unique(given)
	folder := filepath.Join(conversationsRoot(home), this)
	report, err := packConversations(home, folder, this, exclude)
	// Only adds: logged, never asked (as the integration's pack is).
	changes.Record("conversations.pack", changes.Command(os.Args[1:]), "", this, err)
	if err != nil {
		return err
	}
	if opts.JSON {
		err = cli.WriteJSON(out, report)
	} else {
		_, err = io.WriteString(out, textPack(report)+"\n")
	}
	if err != nil {
		return err
	}
	if len(report.Failed) > 0 {
		return cli.Answered{Err: fmt.Errorf("%d of the history files could not be packed (the others were)", len(report.Failed))}
	}
	return nil
}

// packConversations brings the slim copy in folder up to date with the
// history under home, leaving out what exclude names. It only reads the
// history, and in folder only adds and replaces copies of files that
// changed; with an exclude list the history files are written again each
// time (which lines go depends on the list, not only on the file).
func packConversations(home, folder, device string, exclude []string) (PackReport, error) {
	r := PackReport{Schema: conversationsSchema, Device: device, Folder: folder, Failed: []string{}, Exclude: unique(exclude)}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return r, err
	}
	left := findLeftOut(home, folder, r.Exclude)
	r.Excluded, r.ExcludedPaths = left.entries(), left.sortedPaths()
	manifestPath := filepath.Join(folder, packManifest)
	manifest := readPackManifest(manifestPath)
	changed := false
	for _, source := range historySources {
		root := filepath.Join(home, source[0])
		if _, err := os.Lstat(root); err != nil {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			relative := source[1]
			if path != root {
				rest, err := filepath.Rel(root, path)
				if err != nil {
					return nil
				}
				relative += "/" + filepath.ToSlash(rest)
			}
			// A project left out is not opened.
			if d != nil && d.IsDir() && left.leavesOut(relative+"/") {
				return fs.SkipDir
			}
			// An unreadable folder: what can be read is still copied. A
			// link, a socket, a device: not a history file.
			if err != nil || !d.Type().IsRegular() || left.leavesOut(copyName(relative, path)) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if strings.HasSuffix(path, ".jsonl") {
				r.Sessions++
			}
			size, mtime := info.Size(), info.ModTime().Unix()
			r.OriginalBytes += size
			target := filepath.Join(folder, filepath.FromSlash(copyName(relative, path)))
			known, had := manifest[relative]
			exists := regularFile(target)
			var drop func(*io.SectionReader) bool
			if len(r.Exclude) > 0 && historyFiles[relative] {
				drop = left.dropsLine
			}
			if drop == nil && had && known == [2]int64{size, mtime} && exists {
				r.Unchanged++
			} else {
				kept, images, dropped, err := packFile(path, target, had && exists && size < known[0], drop)
				if kept != "" {
					r.Kept = append(r.Kept, kept)
				}
				if err != nil {
					r.Failed = append(r.Failed, relative+": "+err.Error())
				} else {
					manifest[relative] = [2]int64{size, mtime}
					changed = true
					r.Packed++
					r.ImagesLeftOut += images
					r.HistoryLinesLeftOut += dropped
				}
			}
			if st, err := os.Stat(target); err == nil {
				r.CopyBytes += st.Size()
			}
			return nil
		})
	}
	if changed || !regularFile(manifestPath) {
		if err := writePackManifest(manifestPath, manifest); err != nil {
			return r, err
		}
	}
	return r, nil
}

// readPackManifest reads .manifest.json; a broken one (or none) is empty,
// so every file is packed again, as the integration does.
func readPackManifest(path string) map[string][2]int64 {
	manifest := map[string][2]int64{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return manifest
	}
	var entries map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return manifest
	}
	for name, value := range entries {
		var pair []int64
		if json.Unmarshal(value, &pair) == nil && len(pair) == 2 {
			manifest[name] = [2]int64{pair[0], pair[1]}
		}
	}
	return manifest
}

// writePackManifest writes it through a temporary file, as every copy.
func writePackManifest(path string, manifest map[string][2]int64) error {
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), packManifest+".*.part")
	if err != nil {
		return err
	}
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Close()
	} else {
		tmp.Close()
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

func regularFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

var compressedName = regexp.MustCompile(`\.(gz|zst|xz|bz2|zip)$`)

// copyName is a file's name in the copy: `.gz` added unless it is
// compressed already.
func copyName(relative, source string) string {
	if compressedName.MatchString(source) {
		return relative
	}
	return relative + ".gz"
}

// packFile writes the slim copy of source to target through a temporary
// file beside it (`.NAME.*.part`, which the copy's rsync leaves out), and
// says how many screenshots it left out. keepOld keeps the copy target held
// before aside (its file shrank), and says where. drop, when given, leaves
// out each line of a transcript it says yes to, and packFile says how many.
func packFile(source, target string, keepOld bool, drop func(*io.SectionReader) bool) (kept string, images, dropped int, err error) {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, 0, err
	}
	src, err := os.Open(source)
	if err != nil {
		return "", 0, 0, err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(target)+".*.part")
	if err != nil {
		return "", 0, 0, err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if compressedName.MatchString(source) {
		_, err = io.Copy(tmp, src)
	} else {
		buffered := bufio.NewWriterSize(tmp, 256<<10)
		gz, _ := gzip.NewWriterLevel(buffered, 6)
		if strings.HasSuffix(source, ".jsonl") {
			images, dropped, err = filterLines(src, gz, drop)
		} else {
			_, err = io.Copy(gz, src)
		}
		if err == nil {
			err = gz.Close()
		}
		if err == nil {
			err = buffered.Flush()
		}
	}
	if err == nil {
		err = tmp.Close()
	}
	if err != nil {
		return "", 0, 0, err
	}
	if keepOld {
		if kept, err = keepAside(target, time.Now()); err != nil {
			return "", 0, 0, err
		}
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return kept, 0, 0, err
	}
	done = true
	return kept, images, dropped, nil
}

// keepAside moves a copy to NAME.bak-STAMP beside it, never over another.
func keepAside(path string, now time.Time) (string, error) {
	base := path + ".bak-" + now.Format("20060102-150405")
	for n := 1; ; n++ {
		name := base
		if n > 1 {
			name = fmt.Sprintf("%s-%d", base, n)
		}
		if _, err := os.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			return name, os.Rename(path, name)
		}
	}
}

// slimLines copies a transcript line by line without its screenshots, and
// says how many it left out. It never holds a line (the Mac's longest is
// 23 MB): one reader finds where each line ends and whether it says
// base64; for a line that does, a second reads its JSON from the file,
// noting only where the screenshots are, then copies the line with each
// replaced. A line keeps its newline, the last one its lack of one.
func slimLines(src io.ReaderAt, w io.Writer) (int, error) {
	images, _, err := filterLines(src, w, nil)
	return images, err
}

// filterLines is slimLines that also leaves out each line drop says yes to,
// with its newline, and says how many (a history line of a project left
// out; drop reads that line itself).
func filterLines(src io.ReaderAt, w io.Writer, drop func(*io.SectionReader) bool) (images, dropped int, err error) {
	ends := bufio.NewReaderSize(io.NewSectionReader(src, 0, 1<<62), 256<<10)
	lines := &lineReader{src: src}
	lines.seek(0)
	var start int64
	for {
		end, newline, base64, err := nextLine(ends, start)
		if err != nil {
			return images, dropped, err
		}
		if end == start && !newline {
			return images, dropped, nil
		}
		if drop != nil && drop(io.NewSectionReader(src, start, end-start)) {
			dropped++
			start = end
			if newline {
				start++
			}
			continue
		}
		var spans []jsonSpan
		if base64 {
			spans = lines.screenshots(start, end)
			lines.seek(start)
		}
		if err := lines.copyLine(w, start, end, spans); err != nil {
			return images, dropped, err
		}
		images += len(spans)
		start = end
		if newline {
			if _, err := w.Write([]byte{'\n'}); err != nil {
				return images, dropped, err
			}
			lines.skip(1)
			start++
		}
	}
}

var word64 = []byte("base64")

// nextLine reads on from start to the end of its line: where the line ends
// (its newline excluded), whether it had one, and whether it says base64.
func nextLine(r *bufio.Reader, start int64) (end int64, newline, base64 bool, err error) {
	end = start
	// The end of the read before, for the word across two reads.
	var tail [5]byte
	kept := 0
	for {
		chunk, err := r.ReadSlice('\n')
		if len(chunk) > 0 {
			if chunk[len(chunk)-1] == '\n' && err == nil {
				chunk, newline = chunk[:len(chunk)-1], true
			}
			if !base64 {
				var joined [10]byte
				n := copy(joined[:], tail[:kept])
				n += copy(joined[n:], chunk)
				base64 = bytes.Contains(joined[:n], word64) || bytes.Contains(chunk, word64)
				kept = copy(tail[:], chunk[max(0, len(chunk)-len(tail)):])
			}
			end += int64(len(chunk))
		}
		switch {
		case err == bufio.ErrBufferFull:
			continue
		case err == io.EOF, err == nil:
			return end, newline, base64, nil
		default:
			return end, newline, base64, err
		}
	}
}

// lineReader reads a line again from the file, from where it starts.
type lineReader struct {
	src io.ReaderAt
	r   *bufio.Reader
	off int64
}

func (l *lineReader) seek(off int64) {
	section := io.NewSectionReader(l.src, off, 1<<62)
	if l.r == nil {
		l.r = bufio.NewReaderSize(section, 256<<10)
	} else {
		l.r.Reset(section)
	}
	l.off = off
}

func (l *lineReader) skip(n int64) {
	if n > int64(l.r.Buffered()) {
		l.seek(l.off + n)
		return
	}
	l.r.Discard(int(n))
	l.off += n
}

// copyLine writes the line from start to end with each span replaced by
// the screenshot's note.
func (l *lineReader) copyLine(w io.Writer, start, end int64, spans []jsonSpan) error {
	if l.off != start {
		l.seek(start)
	}
	for _, s := range spans {
		if _, err := io.CopyN(w, l.r, s.start-l.off); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, `"[%s: %d KB]"`, screenshotNote, s.units*3/4/1024); err != nil {
			return err
		}
		l.off = s.start
		l.skip(s.end - s.start)
	}
	if _, err := io.CopyN(w, l.r, end-l.off); err != nil {
		return err
	}
	l.off = end
	return nil
}

// screenshots reads the line from start to end as one JSON value: where its
// screenshots are, none when it is not one JSON value or not UTF-8.
func (l *lineReader) screenshots(start, end int64) []jsonSpan {
	if l.off != start {
		l.seek(start)
	}
	s := jsonScan{r: l.r, off: start, end: end}
	s.space()
	spans, _, err := s.value(0)
	if err != nil {
		return nil
	}
	if s.space(); s.off != end {
		return nil
	}
	return spans
}

// jsonSpan is a JSON string in a file: its bytes with the quotes, and its
// length in UTF-16 code units, as the integration measures it.
type jsonSpan struct {
	start, end int64
	units      int
}

// jsonScan reads one JSON value strictly (RFC 8259) from a reader, up to
// end, keeping only where its screenshots are; it never holds the value.
type jsonScan struct {
	r        *bufio.Reader
	off, end int64
}

var errNotJSON = errors.New("not JSON")

// jsonDepth: a line nested deeper is kept as it is.
const jsonDepth = 10000

// prefixUnits: the longest word a string is compared with (data:image/).
const prefixUnits = 11

// scalar is what a value was, when it was a string: where, and its first
// code units decoded (one not ASCII is 0xFF, which no word looked for has).
type scalar struct {
	str    bool
	span   jsonSpan
	prefix string
}

func (s *jsonScan) peek() (byte, bool) {
	if s.off >= s.end {
		return 0, false
	}
	b, err := s.r.Peek(1)
	if err != nil {
		return 0, false
	}
	return b[0], true
}

func (s *jsonScan) skip(n int) {
	s.r.Discard(n)
	s.off += int64(n)
}

func (s *jsonScan) space() {
	for {
		c, ok := s.peek()
		if !ok || c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return
		}
		s.skip(1)
	}
}

// value reads one value: the screenshots in it, and the string it was, if
// one.
func (s *jsonScan) value(depth int) ([]jsonSpan, scalar, error) {
	c, ok := s.peek()
	if !ok || depth > jsonDepth {
		return nil, scalar{}, errNotJSON
	}
	switch {
	case c == '{':
		return s.object(depth + 1)
	case c == '[':
		spans, err := s.array(depth + 1)
		return spans, scalar{}, err
	case c == '"':
		v, err := s.str()
		if err != nil {
			return nil, scalar{}, err
		}
		if v.span.units > 200 && strings.HasPrefix(v.prefix, "data:image/") {
			return []jsonSpan{v.span}, v, nil
		}
		return nil, v, nil
	case c == 't':
		return nil, scalar{}, s.literal("true")
	case c == 'f':
		return nil, scalar{}, s.literal("false")
	case c == 'n':
		return nil, scalar{}, s.literal("null")
	case c == '-' || c >= '0' && c <= '9':
		return nil, scalar{}, s.number()
	}
	return nil, scalar{}, errNotJSON
}

func (s *jsonScan) expect(c byte) error {
	if got, ok := s.peek(); !ok || got != c {
		return errNotJSON
	}
	s.skip(1)
	return nil
}

func (s *jsonScan) object(depth int) ([]jsonSpan, scalar, error) {
	s.skip(1)
	var spans []jsonSpan
	// The last of each, as a parsed object holds them.
	var kind, media, data scalar
	s.space()
	if c, ok := s.peek(); ok && c == '}' {
		s.skip(1)
		return nil, scalar{}, nil
	}
	for {
		s.space()
		if c, ok := s.peek(); !ok || c != '"' {
			return nil, scalar{}, errNotJSON
		}
		key, err := s.str()
		if err != nil {
			return nil, scalar{}, err
		}
		s.space()
		if err := s.expect(':'); err != nil {
			return nil, scalar{}, err
		}
		s.space()
		inner, v, err := s.value(depth)
		if err != nil {
			return nil, scalar{}, err
		}
		spans = append(spans, inner...)
		switch {
		case key.is("type"):
			kind = v
		case key.is("media_type"):
			media = v
		case key.is("data"):
			data = v
		}
		s.space()
		c, ok := s.peek()
		if ok && c == ',' {
			s.skip(1)
			continue
		}
		if err := s.expect('}'); err != nil {
			return nil, scalar{}, err
		}
		break
	}
	if kind.is("base64") && media.str && strings.HasPrefix(media.prefix, "image/") && data.str {
		return []jsonSpan{data.span}, scalar{}, nil
	}
	return spans, scalar{}, nil
}

// is: a string that says exactly word.
func (v scalar) is(word string) bool {
	return v.str && v.span.units == len(word) && v.prefix == word
}

func (s *jsonScan) array(depth int) ([]jsonSpan, error) {
	s.skip(1)
	var spans []jsonSpan
	s.space()
	if c, ok := s.peek(); ok && c == ']' {
		s.skip(1)
		return nil, nil
	}
	for {
		s.space()
		inner, _, err := s.value(depth)
		if err != nil {
			return nil, err
		}
		spans = append(spans, inner...)
		s.space()
		if c, ok := s.peek(); ok && c == ',' {
			s.skip(1)
			continue
		}
		return spans, s.expect(']')
	}
}

// str reads a string: where it is, its length in UTF-16 code units and its
// first code units. A run of plain ASCII is taken from the read buffer at
// once (a screenshot is megabytes of it).
func (s *jsonScan) str() (scalar, error) {
	v := scalar{str: true, span: jsonSpan{start: s.off}}
	var prefix []byte
	add := func(c byte) {
		v.span.units++
		if len(prefix) < prefixUnits {
			prefix = append(prefix, c)
		}
	}
	s.skip(1)
	for {
		if _, ok := s.peek(); !ok {
			return v, errNotJSON
		}
		buf, _ := s.r.Peek(s.r.Buffered())
		if left := s.end - s.off; int64(len(buf)) > left {
			buf = buf[:left]
		}
		run := 0
		for run < len(buf) {
			if c := buf[run]; c == '"' || c == '\\' || c < 0x20 || c >= 0x80 {
				break
			}
			run++
		}
		if run > 0 {
			for _, c := range buf[:min(run, prefixUnits)] {
				if len(prefix) < prefixUnits {
					prefix = append(prefix, c)
				}
			}
			v.span.units += run
			s.skip(run)
			continue
		}
		switch c := buf[0]; {
		case c == '"':
			s.skip(1)
			v.span.end = s.off
			v.prefix = string(prefix)
			return v, nil
		case c == '\\':
			esc, _ := s.r.Peek(min(6, int(s.end-s.off)))
			if len(esc) < 2 {
				return v, errNotJSON
			}
			switch e := esc[1]; e {
			case '"', '\\', '/':
				add(e)
				s.skip(2)
			case 'b', 'f', 'n', 'r', 't':
				add(0xFF)
				s.skip(2)
			case 'u':
				if len(esc) < 6 {
					return v, errNotJSON
				}
				n, err := strconv.ParseUint(string(esc[2:6]), 16, 16)
				if err != nil {
					return v, errNotJSON
				}
				if n >= 0x80 {
					n = 0xFF
				}
				add(byte(n))
				s.skip(6)
			default:
				return v, errNotJSON
			}
		case c < 0x20:
			return v, errNotJSON
		default:
			// Not ASCII: one valid UTF-8 character, one or two code units.
			b, _ := s.r.Peek(min(utf8.UTFMax, int(s.end-s.off)))
			r, size := utf8.DecodeRune(b)
			if r == utf8.RuneError && size <= 1 {
				return v, errNotJSON
			}
			add(0xFF)
			if r >= 0x10000 {
				v.span.units++
			}
			s.skip(size)
		}
	}
}

func (s *jsonScan) literal(word string) error {
	for i := 0; i < len(word); i++ {
		if err := s.expect(word[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *jsonScan) number() error {
	digits := func() bool {
		n := 0
		for {
			c, ok := s.peek()
			if !ok || c < '0' || c > '9' {
				return n > 0
			}
			s.skip(1)
			n++
		}
	}
	if c, _ := s.peek(); c == '-' {
		s.skip(1)
	}
	if c, ok := s.peek(); ok && c == '0' {
		s.skip(1)
	} else if !digits() {
		return errNotJSON
	}
	if c, ok := s.peek(); ok && c == '.' {
		s.skip(1)
		if !digits() {
			return errNotJSON
		}
	}
	if c, ok := s.peek(); ok && (c == 'e' || c == 'E') {
		s.skip(1)
		if c, ok := s.peek(); ok && (c == '+' || c == '-') {
			s.skip(1)
		}
		if !digits() {
			return errNotJSON
		}
	}
	return nil
}

func textPack(r PackReport) string {
	mb := func(n int64) string { return fmt.Sprintf("%.0f MB", float64(n)/1e6) }
	count := func(n int, what string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, what)
		}
		return fmt.Sprintf("%d %ss", n, what)
	}
	lines := []string{fmt.Sprintf("%s: %d sessions, %s → %s in %s (%d packed now, %d unchanged, %d screenshots left out now)", r.Device, r.Sessions, mb(r.OriginalBytes), mb(r.CopyBytes), r.Folder, r.Packed, r.Unchanged, r.ImagesLeftOut)}
	for _, e := range r.Excluded {
		lines = append(lines, fmt.Sprintf("  left out: %s (%s) whose path contains \"%s\" (exclude)", count(e.Projects, "project"), count(e.Sessions, "session"), e.Match))
	}
	if r.HistoryLinesLeftOut > 0 {
		lines = append(lines, fmt.Sprintf("  left out: %s of those projects", count(r.HistoryLinesLeftOut, "history line")))
	}
	for _, k := range r.Kept {
		lines = append(lines, "  kept (its file shrank): "+k)
	}
	for _, f := range r.Failed {
		lines = append(lines, "  failed: "+f)
	}
	return strings.Join(lines, "\n")
}
