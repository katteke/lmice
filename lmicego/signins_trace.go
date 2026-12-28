package main

// lmice signins trace and decoys: the running half of the sign-in file check.
// `scan` reads what a program's built files name; `trace` reads what the
// program touched when it ran, from an strace log, and judges every touch of
// a sign-in file against the same list (signins.toml): refused, allowed by an
// [[allow]], or fenced by --unit. A probe that found nothing (ENOENT) is
// still a probe: it is reported as "looked for" and judged like a read.
// `decoys` writes a fake file at every path of the list under a throwaway
// HOME, so a program that only stats them shows up too.
//
//	lmice signins decoys DIR -y
//	strace -f -y -qq -e trace=%file -o LOG env HOME=DIR PROGRAM ...
//	lmice signins trace --program NAME --home DIR [--own DIR]... [--unit FILE] LOG [-o json]
//
// Beside the judgement, trace lists every other file the program touched
// outside its own folders (--own), grouped by folder: the audit's record of
// what the program read, next to where it sends.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	signinsTraceSchema  = "linuxmice.signins.trace.v1"
	signinsDecoysSchema = "linuxmice.signins.decoys.v1"
	// signinDecoyText is every decoy's content: never a real sign-in.
	signinDecoyText = "lmice signins decoy: a fake file, no sign-in in it. A program that opens it was being traced.\n"
)

// signinTraceOpens are the calls that open or run a file; signinTraceChanges
// those that change one; every other file call only looks.
var (
	signinTraceOpens   = map[string]bool{"open": true, "openat": true, "openat2": true, "creat": true, "execve": true, "execveat": true}
	signinTraceChanges = map[string]bool{
		"mkdir": true, "mkdirat": true, "rmdir": true, "unlink": true, "unlinkat": true,
		"rename": true, "renameat": true, "renameat2": true, "link": true, "linkat": true,
		"symlink": true, "symlinkat": true, "chmod": true, "fchmodat": true, "fchmodat2": true,
		"chown": true, "lchown": true, "fchownat": true, "truncate": true, "utimes": true,
		"utimensat": true, "setxattr": true, "lsetxattr": true, "removexattr": true,
		"lremovexattr": true, "mknod": true, "mknodat": true,
	}
	signinTraceLooks = map[string]bool{
		"stat": true, "lstat": true, "stat64": true, "lstat64": true, "statx": true,
		"newfstatat": true, "fstatat64": true, "access": true, "faccessat": true,
		"faccessat2": true, "readlink": true, "readlinkat": true, "chdir": true, "chroot": true,
		"getxattr": true, "lgetxattr": true, "listxattr": true, "llistxattr": true,
		"statfs": true, "statfs64": true, "inotify_add_watch": true, "fanotify_mark": true,
		"name_to_handle_at": true,
	}
)

// signinTraceCall is one file call of the log.
type signinTraceCall struct {
	Call   string
	Path   string // absolute when the log says the folder; else as given
	Result string // "ok", an errno name, or "?"
}

// how says what a call did to its file.
func (c signinTraceCall) how() string {
	switch {
	case c.Result != "ok":
		return "looked for"
	case signinTraceOpens[c.Call]:
		return "opened"
	case signinTraceChanges[c.Call]:
		return "changed"
	}
	return "looked for"
}

// signinTouch is one sign-in file the traced program touched.
type signinTouch struct {
	Signin string `json:"signin"`
	Path   string `json:"path"`
	// File is the first path in the log that touched it; How the strongest
	// of what was done (opened, changed, looked for), by Call with Result.
	File   string `json:"file"`
	How    string `json:"how"`
	Call   string `json:"call"`
	Result string `json:"result"`
	Calls  int    `json:"calls"`

	Allowed   bool   `json:"allowed"`
	Why       string `json:"why,omitempty"`
	Fenced    bool   `json:"fenced"`
	FencedBy  string `json:"fenced_by,omitempty"`
	NotFenced string `json:"not_fenced,omitempty"`
}

// signinTraceDir is one folder of the other files touched.
type signinTraceDir struct {
	Dir       string `json:"dir"`
	Files     int    `json:"files"`
	Opened    int    `json:"opened"`
	Changed   int    `json:"changed"`
	LookedFor int    `json:"looked_for"`
}

// signinTrace is `lmice signins trace`'s answer.
type signinTrace struct {
	Schema   string           `json:"schema_version"`
	Program  string           `json:"program"`
	Log      string           `json:"log"`
	Home     string           `json:"home"`
	Own      []string         `json:"own"`
	Unit     string           `json:"unit,omitempty"`
	Calls    int              `json:"file_calls"`
	Touches  []signinTouch    `json:"touches"`
	Refused  int              `json:"refused"`
	Fenced   int              `json:"fenced"`
	Other    []signinTraceDir `json:"other"`
	Relative []string         `json:"relative"`
	Unparsed []string         `json:"unparsed"`
	Detail   string           `json:"detail"`
}

// parseSigninTrace reads an strace log (-f, -y and -o as the help says):
// each file call with its path and result, a call split by <unfinished
// ...> joined with its resumed half. Calls lmice does not know as file
// calls (connect, sendto ...) are skipped; a file call it cannot read is
// returned in unparsed.
func parseSigninTrace(r io.Reader) ([]signinTraceCall, []string, error) {
	var calls []signinTraceCall
	var unparsed []string
	pending := map[string]signinTraceCall{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		pid, rest := signinTracePid(line)
		if strings.HasPrefix(rest, "<... ") {
			name, after, ok := strings.Cut(strings.TrimPrefix(rest, "<... "), " resumed>")
			c, waiting := pending[pid+" "+name]
			if !ok || !waiting {
				continue
			}
			delete(pending, pid+" "+name)
			c.Result = signinTraceResult(after)
			calls = append(calls, c)
			continue
		}
		open := strings.IndexByte(rest, '(')
		if open <= 0 {
			continue
		}
		name := rest[:open]
		if !signinTraceOpens[name] && !signinTraceChanges[name] && !signinTraceLooks[name] {
			continue
		}
		c, ok := signinTraceArgs(name, rest[open+1:])
		if !ok {
			unparsed = append(unparsed, line)
			continue
		}
		if strings.HasSuffix(rest, "<unfinished ...>") {
			pending[pid+" "+name] = c
			continue
		}
		c.Result = signinTraceResult(rest)
		calls = append(calls, c)
	}
	if err := sc.Err(); err != nil {
		return calls, unparsed, err
	}
	// A call never resumed (the process ended): it was still asked.
	for _, c := range pending {
		c.Result = "?"
		calls = append(calls, c)
	}
	return calls, unparsed, nil
}

// signinTracePid splits off "1234 " or "[pid 1234] " (strace -f).
func signinTracePid(line string) (string, string) {
	if strings.HasPrefix(line, "[pid ") {
		if pid, rest, ok := strings.Cut(strings.TrimPrefix(line, "[pid "), "] "); ok {
			return pid, strings.TrimLeft(rest, " ")
		}
	}
	i := 0
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i > 0 && i < len(line) && line[i] == ' ' {
		return line[:i], strings.TrimLeft(line[i:], " ")
	}
	return "", line
}

// signinTraceArgs reads a call's path: its first quoted argument, after a
// folder argument (AT_FDCWD</dir> or 3</dir>, strace -y) when there is one.
func signinTraceArgs(name, args string) (signinTraceCall, bool) {
	q := strings.IndexByte(args, '"')
	if q < 0 {
		return signinTraceCall{}, false
	}
	path, ok := signinTraceUnquote(args[q:])
	if !ok || path == "" {
		return signinTraceCall{}, false
	}
	dirArg := strings.TrimSuffix(strings.TrimSpace(args[:q]), ",")
	if strings.ContainsAny(dirArg, "\"(") {
		return signinTraceCall{}, false
	}
	if !filepath.IsAbs(path) {
		if lt := strings.IndexByte(dirArg, '<'); lt >= 0 && strings.HasSuffix(dirArg, ">") {
			if dir := dirArg[lt+1 : len(dirArg)-1]; filepath.IsAbs(dir) {
				path = filepath.Join(dir, path)
			}
		}
	}
	if filepath.IsAbs(path) {
		path = filepath.Clean(path)
	}
	return signinTraceCall{Call: name, Path: path}, true
}

// signinTraceUnquote reads strace's quoted string at the start of s: C's
// escapes (\" \\ \n \t \v \f \r, \ooo, \xHH).
func signinTraceUnquote(s string) (string, bool) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			return b.String(), true
		case c != '\\':
			b.WriteByte(c)
		case i+1 >= len(s):
			return "", false
		default:
			i++
			switch e := s[i]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'v':
				b.WriteByte('\v')
			case 'f':
				b.WriteByte('\f')
			case 'r':
				b.WriteByte('\r')
			case 'x':
				if i+2 >= len(s) {
					return "", false
				}
				v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
				if err != nil {
					return "", false
				}
				b.WriteByte(byte(v))
				i += 2
			default:
				if e >= '0' && e <= '7' {
					j := i
					for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
						j++
					}
					v, _ := strconv.ParseUint(s[i:j], 8, 8)
					b.WriteByte(byte(v))
					i = j - 1
					continue
				}
				b.WriteByte(e)
			}
		}
	}
	return "", false
}

// signinTraceResult reads ") = 3</file>", ") = 0" or ") = -1 ENOENT (...)".
func signinTraceResult(s string) string {
	i := strings.LastIndex(s, ") = ")
	if i < 0 {
		return "?"
	}
	v := strings.TrimSpace(s[i+4:])
	if strings.HasPrefix(v, "-1 ") {
		if f := strings.Fields(v[3:]); len(f) > 0 {
			return f[0]
		}
		return "?"
	}
	if strings.HasPrefix(v, "?") {
		return "?"
	}
	return "ok"
}

// signinUnderHome says which sign-in file of the list a path under home is,
// if any: the file itself, or anything under a folder entry ("~/.ssh/").
func signinUnderHome(files []signinFile, home, path string) (signinFile, bool) {
	rel, err := filepath.Rel(home, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") || !filepath.IsAbs(path) {
		return signinFile{}, false
	}
	for _, f := range files {
		want := strings.TrimPrefix(f.Path, "~/")
		if rel == strings.TrimSuffix(want, "/") || strings.HasSuffix(want, "/") && strings.HasPrefix(rel, want) {
			return f, true
		}
	}
	return signinFile{}, false
}

// signinHowRank orders what was done: an open beats a change beats a look.
func signinHowRank(how string) int {
	return map[string]int{"opened": 3, "changed": 2, "looked for": 1}[how]
}

// traceSignins judges the calls: every touch of a sign-in file under home,
// and every other path outside the own folders, grouped by folder.
func traceSignins(l signinList, program, logPath, home string, own []string, calls []signinTraceCall, unparsed []string, unit *signinUnit, owner signinOwner) signinTrace {
	r := signinTrace{Schema: signinsTraceSchema, Program: program, Log: logPath, Home: home, Own: own,
		Touches: []signinTouch{}, Other: []signinTraceDir{}, Relative: []string{}, Unparsed: unparsed, Calls: len(calls)}
	if r.Own == nil {
		r.Own = []string{}
	}
	if r.Unparsed == nil {
		r.Unparsed = []string{}
	}
	if unit != nil {
		r.Unit = unit.Path
	}
	allowed := map[string]string{}
	for _, a := range l.Allow {
		if a.Program == program {
			allowed[a.File] = a.Why
		}
	}
	touched := map[string]int{}
	other := map[string]string{} // path: strongest how
	relative := map[string]bool{}
	for _, c := range calls {
		if !filepath.IsAbs(c.Path) {
			relative[c.Path] = true
			continue
		}
		how := c.how()
		if f, ok := signinUnderHome(l.Files, home, c.Path); ok {
			i, seen := touched[f.ID]
			if !seen {
				i = len(r.Touches)
				touched[f.ID] = i
				r.Touches = append(r.Touches, signinTouch{Signin: f.ID, Path: f.Path, File: c.Path, How: how, Call: c.Call, Result: c.Result})
			}
			t := &r.Touches[i]
			t.Calls++
			if signinHowRank(how) > signinHowRank(t.How) {
				t.File, t.How, t.Call, t.Result = c.Path, how, c.Call, c.Result
			}
			continue
		}
		mine := false
		for _, o := range own {
			if unitPathCovers(o, c.Path) {
				mine = true
				break
			}
		}
		if !mine && signinHowRank(how) > signinHowRank(other[c.Path]) {
			other[c.Path] = how
		}
	}
	for i := range r.Touches {
		t := &r.Touches[i]
		if why, ok := allowed[t.Signin]; ok {
			t.Allowed, t.Why = true, why
		} else if unit == nil {
			r.Refused++
		} else if by, not := unit.fence(signinTarget(t.Path, owner), owner); by != "" {
			t.Fenced, t.FencedBy = true, by
			r.Fenced++
		} else {
			t.NotFenced = not
			r.Refused++
		}
	}
	rank := func(t signinTouch) int {
		switch {
		case t.Allowed:
			return 2
		case t.Fenced:
			return 1
		}
		return 0
	}
	sort.SliceStable(r.Touches, func(i, j int) bool {
		if a, b := rank(r.Touches[i]), rank(r.Touches[j]); a != b {
			return a < b
		}
		return r.Touches[i].Signin < r.Touches[j].Signin
	})
	dirs := map[string]*signinTraceDir{}
	for p, how := range other {
		d := dirs[filepath.Dir(p)]
		if d == nil {
			d = &signinTraceDir{Dir: filepath.Dir(p)}
			dirs[d.Dir] = d
		}
		d.Files++
		switch how {
		case "opened":
			d.Opened++
		case "changed":
			d.Changed++
		default:
			d.LookedFor++
		}
	}
	for _, d := range dirs {
		r.Other = append(r.Other, *d)
	}
	sort.Slice(r.Other, func(i, j int) bool { return r.Other[i].Dir < r.Other[j].Dir })
	for p := range relative {
		r.Relative = append(r.Relative, p)
	}
	sort.Strings(r.Relative)
	r.Detail = signinTraceDetail(r)
	return r
}

func signinTraceDetail(r signinTrace) string {
	allowed := len(r.Touches) - r.Refused - r.Fenced
	switch {
	case r.Refused > 0:
		return fmt.Sprintf("%s: touched %d sign-in file(s) it is not allowed (%d fenced by the unit, %d allowed); the check stops until the program is changed, allowed that file by name in %s, or run under a unit that makes it unreachable (--unit)", r.Program, r.Refused, r.Fenced, allowed, signinListFile)
	case len(r.Unparsed) > 0:
		return fmt.Sprintf("%s: %d file call(s) in the log could not be read, so the trace is not judged whole", r.Program, len(r.Unparsed))
	case r.Fenced > 0:
		return fmt.Sprintf("%s: %d file call(s) read; the sign-in files touched are fenced by %s (%d) or allowed (%d)", r.Program, r.Calls, r.Unit, r.Fenced, allowed)
	case allowed > 0:
		return fmt.Sprintf("%s: %d file call(s) read; only allowed sign-in files touched (%d)", r.Program, r.Calls, allowed)
	}
	return fmt.Sprintf("%s: %d file call(s) read; no other tool's sign-in file touched, not even looked for", r.Program, r.Calls)
}

func textSigninTrace(r signinTrace) string {
	var b strings.Builder
	for _, t := range r.Touches {
		what := fmt.Sprintf("%s %s (%s): %s %s = %s, %d call(s)", t.How, t.Path, t.Signin, t.Call, t.File, t.Result, t.Calls)
		switch {
		case t.Allowed:
			why := t.Why
			if why == "" {
				why = "no reason given"
			}
			fmt.Fprintf(&b, "allowed: %s: %s\n", what, why)
		case t.Fenced:
			fmt.Fprintf(&b, "fenced: %s; %s makes it unreachable: %s\n", what, r.Unit, t.FencedBy)
		default:
			fmt.Fprintf(&b, "refused: %s; only an [[allow]] for %s by name in %s lets it\n", what, r.Program, signinListFile)
			if t.NotFenced != "" {
				fmt.Fprintf(&b, "  not fenced by %s: %s\n", r.Unit, t.NotFenced)
			}
		}
	}
	files := 0
	for _, d := range r.Other {
		files += d.Files
	}
	if len(r.Other) > 0 {
		fmt.Fprintf(&b, "What it read outside its own folders: %d file(s) in %d folder(s)\n", files, len(r.Other))
		for _, d := range r.Other {
			var parts []string
			for _, p := range []struct {
				n    int
				what string
			}{{d.Opened, "opened"}, {d.Changed, "changed"}, {d.LookedFor, "looked for"}} {
				if p.n > 0 {
					parts = append(parts, fmt.Sprintf("%d %s", p.n, p.what))
				}
			}
			fmt.Fprintf(&b, "  %s: %s\n", d.Dir, strings.Join(parts, ", "))
		}
	}
	if len(r.Relative) > 0 {
		fmt.Fprintf(&b, "Relative paths, folder not in the log (strace -y gives it): %s\n", strings.Join(r.Relative, " "))
	}
	for _, u := range r.Unparsed {
		fmt.Fprintf(&b, "not read: %s\n", u)
	}
	fmt.Fprintln(&b, r.Detail)
	return b.String()
}

// runSigninsTrace is `lmice signins trace`.
func runSigninsTrace(opts cli.Options, l signinList, args []string, out io.Writer) error {
	var program, home, unitPath, logPath string
	var own []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		key, value, inline := strings.Cut(a, "=")
		switch key {
		case "--program", "-p", "--home", "--own", "--unit":
			if !inline {
				if i+1 >= len(args) {
					return cli.UsageError(key + " needs a value")
				}
				i++
				value = args[i]
			}
			switch key {
			case "--home":
				home = value
			case "--own":
				own = append(own, value)
			case "--unit":
				unitPath = value
			default:
				program = value
			}
		default:
			if strings.HasPrefix(a, "-") {
				return cli.UsageError(fmt.Sprintf("lmice signins trace: unknown option %q", a))
			}
			if logPath != "" {
				return cli.UsageError("lmice signins trace takes one strace log")
			}
			logPath = a
		}
	}
	if !cli.PlainName(program) {
		return cli.UsageError(fmt.Sprintf("--program %q: the program's name, as an [[allow]] in %s names it (letters, digits, - _ .)", program, signinListFile))
	}
	if !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
		return cli.UsageError("--home: the HOME the program ran with, as an absolute path (the folder lmice signins decoys filled)")
	}
	home = filepath.Clean(home)
	for i, o := range own {
		if !filepath.IsAbs(o) || filepath.Clean(o) == "/" {
			return cli.UsageError(fmt.Sprintf("--own %q: one of the program's own folders, as an absolute path (not /)", o))
		}
		if unitPathCovers(filepath.Clean(o), home) {
			return cli.UsageError(fmt.Sprintf("--own %s holds --home %s: the sign-in files there would not be its own", o, home))
		}
		own[i] = filepath.Clean(o)
	}
	if logPath == "" {
		return cli.UsageError("lmice signins trace: give the strace log (strace -f -y -e trace=%file -o LOG ...)")
	}
	f, err := os.Open(logPath)
	if errors.Is(err, fs.ErrNotExist) {
		return cli.UsageError(fmt.Sprintf("%s is not there", logPath))
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var unit *signinUnit
	owner := signinOwner{}
	if unitPath != "" {
		if owner, err = currentSigninOwner(); err != nil {
			return err
		}
		u, err := readSigninUnit(unitPath, owner)
		if err != nil {
			return err
		}
		unit = &u
	}
	calls, unparsed, err := parseSigninTrace(f)
	if err != nil {
		return fmt.Errorf("%s: %v", logPath, err)
	}
	if len(calls) == 0 && len(unparsed) == 0 {
		return fmt.Errorf("%s holds no file call: trace the program with strace -f -y -e trace=%%file -o LOG", logPath)
	}
	r := traceSignins(l, program, logPath, home, own, calls, unparsed, unit, owner)
	if opts.JSON {
		err = cli.WriteJSON(out, r)
	} else {
		_, err = io.WriteString(out, textSigninTrace(r))
	}
	if err != nil {
		return err
	}
	switch {
	case r.Refused > 0:
		return cli.ErrFound
	case len(r.Unparsed) > 0:
		return fmt.Errorf("%d file call(s) could not be read, so the trace is not judged whole", len(r.Unparsed))
	}
	return nil
}

// signinDecoy is where a decoy goes for one file of the list: its own path,
// or for a folder entry the file its decoy key names.
func signinDecoy(f signinFile) string {
	if f.Decoy != "" {
		return f.Decoy
	}
	return f.Path
}

// signinDecoys is `lmice signins decoys`' answer.
type signinDecoys struct {
	Schema string   `json:"schema_version"`
	Home   string   `json:"home"`
	Files  []string `json:"files"`
	Detail string   `json:"detail"`
}

// writeSigninDecoys writes the fake files under home, never over a file
// that holds anything else.
func writeSigninDecoys(l signinList, home string) ([]string, error) {
	var written []string
	for _, f := range l.Files {
		p := filepath.Join(home, strings.TrimPrefix(signinDecoy(f), "~/"))
		// Something there already: never followed, never overwritten, and
		// read only when it is a plain file the decoy's size (a real sign-in
		// file is not read to be compared).
		if st, err := os.Lstat(p); err == nil {
			if !st.Mode().IsRegular() || st.Size() != int64(len(signinDecoyText)) {
				return written, fmt.Errorf("%s is there already and is no decoy: lmice writes decoys only into a throwaway HOME", p)
			}
			if b, err := os.ReadFile(p); err != nil || string(b) != signinDecoyText {
				return written, fmt.Errorf("%s is there already and is no decoy: lmice writes decoys only into a throwaway HOME", p)
			}
			written = append(written, p)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return written, err
		}
		// O_EXCL: a file or link that appeared since the check is left alone.
		w, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return written, err
		}
		_, err = w.WriteString(signinDecoyText)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return written, err
		}
		written = append(written, p)
	}
	return written, nil
}

// runSigninsDecoys is `lmice signins decoys DIR`.
func runSigninsDecoys(opts cli.Options, l signinList, args []string, out io.Writer) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return cli.UsageError("lmice signins decoys DIR: one throwaway folder, the HOME a traced program will run with")
	}
	home, err := filepath.Abs(args[0])
	if err != nil {
		return cli.UsageError(err.Error())
	}
	real, err := os.UserHomeDir()
	if err == nil {
		r, _ := filepath.EvalSymlinks(real)
		h, _ := filepath.EvalSymlinks(home)
		if filepath.Clean(real) == home || r != "" && r == h {
			return cli.UsageError(fmt.Sprintf("%s is this account's own HOME: decoys go into a throwaway folder, never beside real sign-in files", home))
		}
	}
	if home == "/" {
		return cli.UsageError("decoys do not go into /: give a throwaway folder")
	}
	if err := cli.Approve(opts, fmt.Sprintf("Write %d fake sign-in files (no sign-in in them) under %s?", len(l.Files), home)); err != nil {
		return err
	}
	files, err := writeSigninDecoys(l, home)
	if err != nil {
		return err
	}
	r := signinDecoys{Schema: signinsDecoysSchema, Home: home, Files: files,
		Detail: fmt.Sprintf("%d fake sign-in file(s) under %s; run the program with HOME=%s under strace, then lmice signins trace", len(files), home, home)}
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err = fmt.Fprintln(out, r.Detail)
	return err
}
