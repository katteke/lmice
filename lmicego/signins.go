package main

// lmice signins: other tools' sign-in files (~/.claude.json,
// ~/.codex/auth.json, ~/.config/gh/hosts.yml, ~/.ssh/ ...) that a
// third-party program's built files may not name, unless that program is
// allowed that file by name. The list is signins.toml, built into lmice: one
// list with one owner, which every check of a third-party build or install
// asks (each adapter's build or install script), so a
// build on the release host, a stage on a device and a release's own check
// read the same reviewed list.
//
//	lmice signins [-o json]                          the list and its allowances
//	lmice signins scan --program NAME [--unit FILE] PATH... [-o json]
//	lmice signins decoys DIR -y; lmice signins trace ... LOG (signins_trace.go)
//
// The scan reads a program's built files under each PATH: binaries (ELF,
// Mach-O, PE, WebAssembly, anything executable) for their strings, and
// script and bundle files (JavaScript, TypeScript, JSON, Python, .asar,
// .node). A file names a sign-in file when every one of its tokens stands
// within its window (160 bytes, or what its entry says) of the last, each a whole name, so
// path.join(home, ".codex", "auth.json") is found as well as the joined
// path. Symbolic links are not followed. A hit that is not allowed is exit 4
// after the whole answer (lmice's "found something"); the adapters' checks
// turn that into their own stop, exit 40. (A check that looks only for
// telemetry hosts passes a program that reads ~/.codex/auth.json and
// ~/.claude.json to tag its telemetry.) With --unit, a hit the program's
// systemd unit provably makes unreachable is fenced, not refused
// (signins_unit.go).

import (
	"bytes"
	_ "embed"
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

//go:embed signins.toml
var signinsText string

const (
	signinsSchema     = "linuxmice.signins.v1"
	signinsScanSchema = "linuxmice.signins.scan.v1"
	// signinWindow: how near a file's tokens must stand to the last one,
	// unless its entry says otherwise.
	signinWindow = 160
	// signinChunk is how much of a file is read at a time.
	signinChunk = 4 << 20
	// signinListFile is where the list lives, for messages.
	signinListFile = "lmicego/signins.toml"
)

// signinFile is one sign-in file of the list.
type signinFile struct {
	ID     string   `json:"id"`
	Path   string   `json:"path"`
	Tokens []string `json:"tokens"`
	// Window is how near the tokens must stand to the last, in bytes.
	Window int    `json:"window"`
	Why    string `json:"why"`
	// Decoy is where `lmice signins decoys` writes a folder entry's fake
	// file; a file entry's decoy is its own path.
	Decoy string `json:"decoy,omitempty"`
}

// signinAllow is one program allowed one file.
type signinAllow struct {
	Program string `json:"program"`
	File    string `json:"file"`
	Why     string `json:"why"`
	Since   string `json:"since"`
}

// signinList is the whole list.
type signinList struct {
	Schema string        `json:"schema_version"`
	Files  []signinFile  `json:"files"`
	Allow  []signinAllow `json:"allow"`
	Source string        `json:"source"`
}

// parseSignins reads signins.toml: [[file]] and [[allow]] tables of
// "string" keys and tokens = ["..."], each checked.
func parseSignins(text string) (signinList, error) {
	l := signinList{Schema: signinsSchema, Files: []signinFile{}, Allow: []signinAllow{}, Source: signinListFile}
	table := ""
	var given map[string]bool
	lines := strings.Split(text, "\n")
	for i, raw := range lines {
		n := i + 1
		line := strings.TrimSpace(stripComment(raw))
		switch line {
		case "":
			continue
		case "[[file]]":
			table, given = "file", map[string]bool{}
			l.Files = append(l.Files, signinFile{})
			continue
		case "[[allow]]":
			table, given = "allow", map[string]bool{}
			l.Allow = append(l.Allow, signinAllow{})
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || table == "" {
			return l, fmt.Errorf("line %d: want [[file]], [[allow]] or KEY = VALUE, got %q", n, line)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if given[key] {
			return l, fmt.Errorf("line %d: %s is given twice", n, key)
		}
		given[key] = true
		if table == "file" && key == "window" {
			w, err := strconv.Atoi(value)
			if err != nil || w < 16 || w > 4096 {
				return l, fmt.Errorf("line %d: window is a number of bytes, 16 to 4096", n)
			}
			l.Files[len(l.Files)-1].Window = w
			continue
		}
		if table == "file" && key == "tokens" {
			tokens, err := readList(value)
			if err != nil {
				return l, fmt.Errorf("line %d: tokens: %v", n, err)
			}
			l.Files[len(l.Files)-1].Tokens = tokens
			continue
		}
		s, rest, err := readString(value)
		if err != nil || strings.TrimSpace(rest) != "" {
			return l, fmt.Errorf("line %d: %s wants one \"string\"", n, key)
		}
		var field *string
		if table == "file" {
			f := &l.Files[len(l.Files)-1]
			field = map[string]*string{"id": &f.ID, "path": &f.Path, "why": &f.Why, "decoy": &f.Decoy}[key]
		} else {
			a := &l.Allow[len(l.Allow)-1]
			field = map[string]*string{"program": &a.Program, "file": &a.File, "why": &a.Why, "since": &a.Since}[key]
		}
		if field == nil {
			return l, fmt.Errorf("line %d: [[%s]] has no key %q", n, table, key)
		}
		*field = s
	}
	ids := map[string]bool{}
	for i := range l.Files {
		if l.Files[i].Window == 0 {
			l.Files[i].Window = signinWindow
		}
	}
	for _, f := range l.Files {
		switch {
		case !cli.PlainName(f.ID):
			return l, fmt.Errorf("a [[file]] id %q is not a plain name", f.ID)
		case ids[f.ID]:
			return l, fmt.Errorf("the [[file]] id %s is given twice", f.ID)
		case f.Path == "" || f.Why == "":
			return l, fmt.Errorf("[[file]] %s needs its path and why", f.ID)
		case len(f.Tokens) == 0:
			return l, fmt.Errorf("[[file]] %s has no tokens", f.ID)
		case !strings.HasPrefix(f.Path, "~/") || strings.Contains(f.Path, ".."):
			return l, fmt.Errorf("[[file]] %s: path is under ~/, without ..", f.ID)
		case strings.HasSuffix(f.Path, "/") && (!strings.HasPrefix(f.Decoy, f.Path) || len(f.Decoy) == len(f.Path) || strings.HasSuffix(f.Decoy, "/") || strings.Contains(f.Decoy, "..")):
			return l, fmt.Errorf("[[file]] %s is a folder: its decoy is a file in it (decoy = \"%sNAME\")", f.ID, f.Path)
		case !strings.HasSuffix(f.Path, "/") && f.Decoy != "":
			return l, fmt.Errorf("[[file]] %s: only a folder entry takes a decoy; a file's decoy is its path", f.ID)
		}
		for _, t := range f.Tokens {
			if len(t) < 2 || strings.ContainsAny(t, " \t\r\n") {
				return l, fmt.Errorf("[[file]] %s: token %q is not a name", f.ID, t)
			}
		}
		ids[f.ID] = true
	}
	allowed := map[string]bool{}
	for _, a := range l.Allow {
		switch {
		case !cli.PlainName(a.Program):
			return l, fmt.Errorf("an [[allow]]'s program %q is not a plain name", a.Program)
		case !ids[a.File]:
			return l, fmt.Errorf("[[allow]] %s: %q is no [[file]] id", a.Program, a.File)
		case a.Since == "":
			return l, fmt.Errorf("[[allow]] %s %s: since is the date it was allowed", a.Program, a.File)
		case allowed[a.Program+"\x00"+a.File]:
			return l, fmt.Errorf("[[allow]] %s %s is given twice", a.Program, a.File)
		}
		allowed[a.Program+"\x00"+a.File] = true
	}
	return l, nil
}

// signinsList is the built-in list; a broken one is a build that should
// never have passed its tests.
func signinsList() (signinList, error) {
	l, err := parseSignins(signinsText)
	if err != nil {
		return l, fmt.Errorf("%s: %v", signinListFile, err)
	}
	return l, nil
}

// signinHit is one file naming one sign-in file.
type signinHit struct {
	File    string `json:"file"`
	Signin  string `json:"signin"`
	Path    string `json:"path"`
	Matched string `json:"matched"`
	Allowed bool   `json:"allowed"`
	Why     string `json:"why,omitempty"`
	// Fenced: not allowed, but the unit given with --unit makes the file
	// unreachable, by FencedBy; NotFenced says why a refused one is not.
	Fenced    bool   `json:"fenced"`
	FencedBy  string `json:"fenced_by,omitempty"`
	NotFenced string `json:"not_fenced,omitempty"`
}

// signinUnread is a file the scan could not read.
type signinUnread struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// signinScan is `lmice signins scan`'s answer.
type signinScan struct {
	Schema    string         `json:"schema_version"`
	Program   string         `json:"program"`
	Unit      string         `json:"unit,omitempty"`
	Paths     []string       `json:"paths"`
	FilesRead int            `json:"files_read"`
	BytesRead int64          `json:"bytes_read"`
	Hits      []signinHit    `json:"hits"`
	Refused   int            `json:"refused"`
	Fenced    int            `json:"fenced"`
	Unread    []signinUnread `json:"unread"`
	Detail    string         `json:"detail"`
}

// cmdSignins is `lmice signins` in the command table (main.go): its help and how it runs.
var cmdSignins = Command{
	Name:    "signins",
	About:   "Other tools' sign-in files (~/.claude.json, ~/.codex/auth.json, ~/.config/gh/hosts.yml, ~/.ssh/ and more) that a third-party program's built files may not name, unless that program is allowed that file by name: the list, built into lmice, `scan`, which reads a program's built files (binaries' strings, JavaScript and JSON bundles, Python) and exits 4 on a file not allowed, and `trace`, which reads an strace log of the program's run in a throwaway container (HOME filled with fake sign-in files by `decoys`) and exits 4 on a sign-in file it opened or even looked for, listing every other file it touched by folder; every adapter's build or install check asks it",
	Details: "The list is lmicego/signins.toml: each sign-in file with the names a program's code holds for it, and each [[allow]] (a program, a file, the decider's words or none, the date). A file names a sign-in file when all its names stand within 160 bytes of each other, so path.join(home, \".codex\", \"auth.json\") is found as well as the joined path. Symbolic links are not followed. The adapters' checks (each adapter's build or install script) turn exit 4 into their own stop, exit 40. --unit FILE names the systemd unit the program will run under (that one file: drop-ins and .d folders are not read); a hit it provably makes unreachable is fenced, reported and not refused, with the directives that fence it: another account (User= other than yours and root, or DynamicUser=yes) with ProtectHome=yes or tmpfs or an InaccessiblePaths= entry covering the file; or, without User=, ProtectHome=yes or tmpfs (or InaccessiblePaths= on the file with ProtectHome=read-only), InaccessiblePaths= closing your runtime folder (%t, or its bus, systemd, keyring and gnupg) and PrivateUsers=yes. ProtectHome=read-only alone, an Exec line prefixed + or !, a bind or Read*Paths= over the file, or anything it cannot judge leaves the hit refused. A missing or unreadable unit is exit 2. `decoys DIR -y` writes a fake file (no sign-in in it, mode 0600) at every path of the list under DIR, never DIR your own HOME, never over a file that holds anything else. `trace` reads a log of strace -f -y -e trace=%file -o LOG (other calls in it are skipped): every file call under --home that touches a file of the list is opened, changed or looked for (a failed probe such as ENOENT counts), judged as scan judges a hit; every other absolute path outside the --own folders is listed by folder, the record of what the program read. A log with no file call is exit 1, a file call it cannot read makes the trace not whole (exit 1).",
	Example: "lmice signins; lmice signins -o json; lmice signins scan --program NAME ~/.local/share/linuxmice/NAME/stage/VERSION --unit adapters/NAME/NAME.service; lmice signins scan --program NAME PATH -o json; lmice signins decoys /tmp/home -y; lmice signins trace --program NAME --home /tmp/home --own /opt/NAME /tmp/trace -o json",
	Data:    dataMachine,
	words:   true,
	options: "Options: scan, decoys, trace, --program NAME (as an [[allow]] names it), --unit FILE (the one systemd unit file it runs under; drop-ins are not read), PATH... (folders or files, read without following links), DIR (decoys: a throwaway HOME), --home DIR (trace: the HOME it ran with), --own DIR (trace: its own folder, repeatable), LOG (trace: the strace log), -y, -n, -o json\n",
	run:     runSignins,
}

func runSignins(opts cli.Options, out io.Writer) error {
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice signins reads this machine's files: give it a folder (lmice signins scan --program NAME PATH)")
	}
	l, err := signinsList()
	if err != nil {
		return err
	}
	if len(opts.Rest) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, l)
		}
		_, err := io.WriteString(out, textSignins(l))
		return err
	}
	switch opts.Rest[0] {
	case "trace":
		return runSigninsTrace(opts, l, opts.Rest[1:], out)
	case "decoys":
		return runSigninsDecoys(opts, l, opts.Rest[1:], out)
	case "scan":
	default:
		return cli.UsageError(fmt.Sprintf("lmice signins: unexpected %q (lmice signins, signins scan, signins decoys or signins trace)", opts.Rest[0]))
	}
	program, unitPath, paths, err := signinsScanArgs(opts.Rest[1:])
	if err != nil {
		return err
	}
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
	r, err := scanSignins(l, program, paths, unit, owner)
	if err != nil {
		return err
	}
	if opts.JSON {
		err = cli.WriteJSON(out, r)
	} else {
		_, err = io.WriteString(out, textSigninScan(r))
	}
	if err != nil {
		return err
	}
	switch {
	case r.Refused > 0:
		return cli.ErrFound
	case len(r.Unread) > 0:
		return fmt.Errorf("%d file(s) could not be read, so the scan is not whole", len(r.Unread))
	}
	return nil
}

// signinsScanArgs reads --program NAME, --unit FILE and the paths, refusing
// what is not a plain program name or a path lmice should read.
func signinsScanArgs(args []string) (string, string, []string, error) {
	program, unit := "", ""
	var paths []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--program" || a == "-p":
			if i+1 >= len(args) {
				return "", "", nil, cli.UsageError("--program needs the program's name")
			}
			i++
			program = args[i]
		case strings.HasPrefix(a, "--program="):
			program = strings.TrimPrefix(a, "--program=")
		case a == "--unit":
			if i+1 >= len(args) || args[i+1] == "" {
				return "", "", nil, cli.UsageError("--unit needs the systemd unit file the program runs under")
			}
			i++
			unit = args[i]
		case strings.HasPrefix(a, "--unit="):
			unit = strings.TrimPrefix(a, "--unit=")
			if unit == "" {
				return "", "", nil, cli.UsageError("--unit needs the systemd unit file the program runs under")
			}
		case strings.HasPrefix(a, "-"):
			return "", "", nil, cli.UsageError(fmt.Sprintf("lmice signins scan: unknown option %q", a))
		default:
			paths = append(paths, a)
		}
	}
	if !cli.PlainName(program) {
		return "", "", nil, cli.UsageError(fmt.Sprintf("--program %q: the program's name, as an [[allow]] in %s names it (letters, digits, - _ .)", program, signinListFile))
	}
	if len(paths) == 0 {
		return "", "", nil, cli.UsageError("lmice signins scan: give the folder or file the program was built or staged into")
	}
	for i, p := range paths {
		if p == "" || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "", "", nil, cli.UsageError(fmt.Sprintf("%q is not a path lmice reads (empty, or a control character in it)", p))
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", "", nil, cli.UsageError(fmt.Sprintf("%s: %v", p, err))
		}
		info, err := os.Lstat(abs)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", "", nil, cli.UsageError(fmt.Sprintf("%s is not there", abs))
		case err != nil:
			return "", "", nil, fmt.Errorf("%s: %v", abs, err)
		case info.Mode()&fs.ModeSymlink != 0:
			return "", "", nil, cli.UsageError(fmt.Sprintf("%s is a symbolic link; the scan follows none: give the folder it points to", abs))
		case !info.IsDir() && !info.Mode().IsRegular():
			return "", "", nil, cli.UsageError(fmt.Sprintf("%s is neither a folder nor a file", abs))
		}
		paths[i] = abs
	}
	return program, unit, paths, nil
}

// signinBuiltExt are the extensions of script and bundle files the scan
// reads; binaries are known by their first bytes or an executable bit.
var signinBuiltExt = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".json": true, ".py": true, ".asar": true, ".node": true,
	".so": true, ".dylib": true, ".dll": true, ".exe": true, ".wasm": true,
}

// signinBinary says whether a file's first bytes are a binary's: ELF,
// Mach-O (either order, and fat), PE, WebAssembly.
func signinBinary(head []byte) bool {
	for _, magic := range [][]byte{
		{0x7f, 'E', 'L', 'F'}, {0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf},
		{0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe},
		{'M', 'Z'}, {0x00, 'a', 's', 'm'},
	} {
		if bytes.HasPrefix(head, magic) {
			return true
		}
	}
	return false
}

// scanSignins reads every built file under the paths.
// With a unit, a hit not allowed that the unit fences is counted fenced.
func scanSignins(l signinList, program string, paths []string, unit *signinUnit, owner signinOwner) (signinScan, error) {
	r := signinScan{Schema: signinsScanSchema, Program: program, Paths: paths, Hits: []signinHit{}, Unread: []signinUnread{}}
	if unit != nil {
		r.Unit = unit.Path
	}
	allowed := map[string]string{}
	for _, a := range l.Allow {
		if a.Program == program {
			allowed[a.File] = a.Why
		}
	}
	// One buffer for every file: 30,000 small files given 4 MiB each took
	// 30 s for one 640 MB stage.
	chunk := make([]byte, signinChunk)
	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				r.Unread = append(r.Unread, signinUnread{path, err.Error()})
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				r.Unread = append(r.Unread, signinUnread{path, err.Error()})
				return nil
			}
			hits, n, read, err := scanSigninFile(path, info, l.Files, chunk)
			if err != nil {
				r.Unread = append(r.Unread, signinUnread{path, err.Error()})
				return nil
			}
			if read {
				r.FilesRead++
				r.BytesRead += n
			}
			for _, h := range hits {
				if why, ok := allowed[h.Signin]; ok {
					h.Allowed, h.Why = true, why
				} else if unit == nil {
					r.Refused++
				} else if by, not := unit.fence(signinTarget(h.Path, owner), owner); by != "" {
					h.Fenced, h.FencedBy = true, by
					r.Fenced++
				} else {
					h.NotFenced = not
					r.Refused++
				}
				r.Hits = append(r.Hits, h)
			}
			return nil
		})
		if err != nil {
			return r, err
		}
	}
	// Refused first, then fenced, then allowed.
	rank := func(h signinHit) int {
		switch {
		case h.Allowed:
			return 2
		case h.Fenced:
			return 1
		}
		return 0
	}
	sort.SliceStable(r.Hits, func(i, j int) bool {
		if a, b := rank(r.Hits[i]), rank(r.Hits[j]); a != b {
			return a < b
		}
		return r.Hits[i].File < r.Hits[j].File
	})
	r.Detail = signinScanDetail(r)
	return r, nil
}

// scanSigninFile reads one file if it is a built one, a chunk at a time,
// and names each sign-in file it holds once (the first place found).
func scanSigninFile(path string, info fs.FileInfo, files []signinFile, chunk []byte) ([]signinHit, int64, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()
	head := make([]byte, 4)
	k, _ := io.ReadFull(f, head)
	built := signinBuiltExt[strings.ToLower(filepath.Ext(path))] || info.Mode()&0o111 != 0 || signinBinary(head[:k])
	if !built {
		return nil, 0, false, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, 0, false, err
	}
	keep := 0
	for _, s := range files {
		for _, t := range s.Tokens {
			// What is kept of a chunk for the next: a match across the
			// seam is whole in the next buffer.
			keep = max(keep, 2*s.Window+2*len(t)+2)
		}
	}
	var hits []signinHit
	found := map[string]bool{}
	var carry []byte
	var total int64
	for {
		n, err := f.Read(chunk)
		if n > 0 {
			total += int64(n)
			buf := append(carry, chunk[:n]...)
			for _, s := range files {
				if found[s.ID] {
					continue
				}
				if m, ok := signinMatch(buf, s.Tokens, s.Window); ok {
					found[s.ID] = true
					hits = append(hits, signinHit{File: path, Signin: s.ID, Path: s.Path, Matched: m})
				}
			}
			if len(buf) > keep {
				buf = buf[len(buf)-keep:]
			}
			carry = append([]byte(nil), buf...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return hits, total, true, err
		}
	}
	return hits, total, true, nil
}

// signinNameByte is a byte that continues a name: a token beside one is
// part of a longer name, not the token.
func signinNameByte(b byte) bool {
	return b == '_' || b == '-' || b == '.' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// signinWhole finds each whole occurrence of token in buf, from its start.
func signinWhole(buf []byte, token string) []int {
	var at []int
	t := []byte(token)
	for i := 0; ; {
		k := bytes.Index(buf[i:], t)
		if k < 0 {
			return at
		}
		p := i + k
		end := p + len(t)
		// A dot after it ends a sentence ("auth.json."), unless a name
		// goes on (".claude" in ".claude.json").
		after := end == len(buf) || !signinNameByte(buf[end]) ||
			buf[end] == '.' && (end+1 == len(buf) || !signinNameByte(buf[end+1]) || buf[end+1] == '.')
		if (p == 0 || !signinNameByte(buf[p-1])) && after {
			at = append(at, p)
		}
		i = p + 1
	}
}

// signinMatch: every token stands, whole, within window bytes of an
// occurrence of the last; the answer is the stretch that holds them.
func signinMatch(buf []byte, tokens []string, window int) (string, bool) {
	for _, t := range tokens {
		// Most files hold none of them: one quick look first.
		if !bytes.Contains(buf, []byte(t)) {
			return "", false
		}
	}
	last := tokens[len(tokens)-1]
	for _, p := range signinWhole(buf, last) {
		from, to := p, p+len(last)
		lo, hi := max(0, p-window), min(len(buf), p+len(last)+window)
		ok := true
		for _, t := range tokens[:len(tokens)-1] {
			at := signinWhole(buf[lo:hi], t)
			if len(at) == 0 {
				ok = false
				break
			}
			// The nearest one.
			best := at[0] + lo
			for _, a := range at {
				if d, b := abs(a+lo-p), abs(best-p); d < b {
					best = a + lo
				}
			}
			from, to = min(from, best), max(to, best+len(t))
		}
		if ok {
			return signinExcerpt(buf[from:to]), true
		}
	}
	return "", false
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// signinExcerpt is the matched bytes as text: what is not printable ASCII
// becomes a dot, and a long stretch is shortened in the middle, with … to
// say so.
func signinExcerpt(b []byte) string {
	s := []byte(string(b))
	for i, c := range s {
		if c < 0x20 || c > 0x7e {
			s[i] = '.'
		}
	}
	if len(s) > 200 {
		return string(s[:96]) + "…" + string(s[len(s)-96:])
	}
	return string(s)
}

func signinScanDetail(r signinScan) string {
	allowed := len(r.Hits) - r.Refused - r.Fenced
	switch {
	case r.Refused > 0:
		return fmt.Sprintf("%s: %d built file(s) name another tool's sign-in file and are not allowed (%d fenced by the unit, %d allowed); the build or install stops until the program is changed, allowed that file by name in %s, or run under a unit that makes it unreachable (--unit)", r.Program, r.Refused, r.Fenced, allowed, signinListFile)
	case len(r.Unread) > 0:
		return fmt.Sprintf("%s: %d file(s) could not be read, so the scan is not whole", r.Program, len(r.Unread))
	case r.Fenced > 0:
		return fmt.Sprintf("%s: %d built file(s) read; the sign-in files named are fenced by %s (%d) or allowed (%d)", r.Program, r.FilesRead, r.Unit, r.Fenced, allowed)
	case allowed > 0:
		return fmt.Sprintf("%s: %d built file(s) read; only allowed sign-in files named (%d)", r.Program, r.FilesRead, allowed)
	}
	return fmt.Sprintf("%s: %d built file(s) read; none names another tool's sign-in file", r.Program, r.FilesRead)
}

func textSigninScan(r signinScan) string {
	var b strings.Builder
	for _, h := range r.Hits {
		if h.Allowed {
			why := h.Why
			if why == "" {
				why = "no reason given"
			}
			fmt.Fprintf(&b, "allowed: %s names %s (%s) for %s: %s\n", h.File, h.Path, h.Signin, r.Program, why)
			continue
		}
		if h.Fenced {
			fmt.Fprintf(&b, "fenced: %s names %s (%s); %s makes it unreachable: %s\n", h.File, h.Path, h.Signin, r.Unit, h.FencedBy)
			continue
		}
		fmt.Fprintf(&b, "refused: %s names %s (%s), matched %q; only an [[allow]] for %s by name in %s lets it\n", h.File, h.Path, h.Signin, h.Matched, r.Program, signinListFile)
		if h.NotFenced != "" {
			fmt.Fprintf(&b, "  not fenced by %s: %s\n", r.Unit, h.NotFenced)
		}
	}
	for _, u := range r.Unread {
		fmt.Fprintf(&b, "not read: %s: %s\n", u.File, u.Error)
	}
	fmt.Fprintf(&b, "%s (%d MB read)\n", r.Detail, r.BytesRead>>20)
	return b.String()
}

func textSignins(l signinList) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Sign-in files a third-party program's built files may not name (%s):\n", l.Source)
	for _, f := range l.Files {
		fmt.Fprintf(&b, "  %-19s %-34s %s\n", f.ID, f.Path, f.Why)
	}
	if len(l.Allow) == 0 {
		b.WriteString("Allowed: none (a program is allowed one file by name, an [[allow]] in the list)\n")
		return b.String()
	}
	b.WriteString("Allowed:\n")
	for _, a := range l.Allow {
		why := a.Why
		if why == "" {
			why = "no reason given"
		}
		fmt.Fprintf(&b, "  %s: %s, since %s: %s\n", a.Program, a.File, a.Since, why)
	}
	return b.String()
}
