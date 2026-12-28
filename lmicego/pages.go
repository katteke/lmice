package main

// lmice pages: a page a machine writes (a server's weekly
// report, say) copied to this machine once a day and shown in the GUI's
// Pages tab, behind its sign-in. The fleet file declares each one:
//
//	[[page]]
//	name = "report"                       # a plain word: the copy's name and the GUI's address
//	title = "Weekly report"               # what the GUI shows (the name when empty)
//	from = "server1:/srv/reports/week.html" # DEVICE:/absolute/path.html, a fleet device or a server
//	stale_days = 2                        # Attention says so when the page is older (default 2)
//	fetch_at = "05:30"                    # when the daily copy runs, UTC (default 05:30)
//
// `lmice pages` lists them with each copy's size and age and the last
// fetch's result; `pages fetch [NAME]` copies them now, over the same SSH as
// `lmice fleet fetch` (which it runs: scp, binary-safe, never exec's
// stdout), without root, refusing a file over pagesMaxBytes; the copy
// before is kept (NAME.prev.html) and the new one written whole, then
// renamed into place. `pages schedule on|off` is the daily copy (one job of
// jobs.go, ADR 0116). Attention says when a copy is older than its
// stale_days or the last fetch failed. Copies live in
// ~/.local/state/linuxmice/pages/; micedale serves a declared page's copy
// and nothing else (ADR 0129).

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	pagesSchema = "linuxmice.pages.v1"
	// pagesMaxBytes is the largest page lmice copies: a report page is
	// tens of KB; a bigger file is not a page.
	pagesMaxBytes = 5 << 20
	// pagesStaleDays is how old a page may be before Attention says so.
	pagesStaleDays = 2
	// pagesFetchAt is the daily copy's time (UTC) when a page names none.
	pagesFetchAt = "05:30"
)

var (
	pageNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	pagePathPattern = matchOnDemand(`^/[A-Za-z0-9._/-]{1,500}\.html?$`)
	pageTimePattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

// pagesNow is the clock; tests set it.
var pagesNow = time.Now

// pagesFleetText is the fleet file's text, where the pages are declared
// (the fleet folder's one NAME.toml; LMICE_FLEET names another folder).
var pagesFleetText = func() (string, string, error) {
	path, err := fleetFilePath()
	if err != nil {
		return "", "", err
	}
	raw, err := readFleetFile(path)
	return string(raw), path, err
}

// pagesStat asks the machine about the file: its size and when it was
// written (Unix seconds). Read-only, as the account lmice logs in as.
var pagesStat = func(m Machine, this, path string) (int64, int64, error) {
	script := `f=` + shellQuote(path) + `
if [ ! -e "$f" ]; then echo page=missing
elif [ ! -f "$f" ]; then echo page=notfile
elif [ ! -r "$f" ]; then echo page=unreadable
else echo "page=file size=$(wc -c < "$f" | tr -d ' ') mtime=$(stat -c %Y "$f" 2>/dev/null || stat -f %m "$f" 2>/dev/null)"
fi`
	answer, err := runProbe(m, this, script, 45*time.Second)
	if err != nil {
		return 0, 0, err
	}
	return parsePageStat(m.ID, path, answer)
}

// pagesCopy copies the file to local (which does not exist yet) with
// `lmice fleet fetch`: scp over the fleet's SSH or a server's alias.
var pagesCopy = func(device, remote, local string) error {
	cmd := exec.Command(lmiceBinary(), "fleet", "fetch", remote, local, "--device", device, "--format", "json")
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = 64<<10, 64<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var answer struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(stdout.String()), &answer) == nil && answer.Error.Message != "" {
			return errors.New(answer.Error.Message)
		}
		if line := firstLine(quietSSH(stderr.String())); line != "" {
			return errors.New(line)
		}
		return fmt.Errorf("lmice fleet fetch: %v", err)
	}
	return nil
}

// pageDecl is one [[page]] of the fleet file.
type pageDecl struct {
	Name      string
	Title     string
	From      string
	Device    string
	Path      string
	StaleDays int
	FetchAt   string
	Line      int
	// Err says why the entry cannot be used; it is listed, not fetched.
	Err string
}

// pageState is what the last fetches left, beside the copy (NAME.json).
type pageState struct {
	// FetchedAt is the last good copy, WrittenAt the file's own time then.
	FetchedAt int64  `json:"fetched_at"`
	WrittenAt int64  `json:"written_at"`
	Bytes     int64  `json:"bytes"`
	From      string `json:"from"`
	LastTry   int64  `json:"last_try"`
	LastOK    bool   `json:"last_ok"`
	LastError string `json:"last_error,omitempty"`
}

// PageView is one page in `lmice pages`.
type PageView struct {
	Name      string `json:"name"`
	Title     string `json:"title"`
	Device    string `json:"device"`
	Path      string `json:"path"`
	StaleDays int    `json:"stale_days"`
	FetchAt   string `json:"fetch_at"`
	// Copy is the copy here, when there is one.
	Copy      string `json:"copy,omitempty"`
	Bytes     int64  `json:"bytes"`
	FetchedAt string `json:"fetched_at,omitempty"`
	WrittenAt string `json:"written_at,omitempty"`
	// AgeHours is how old the page is: since the machine wrote it, or
	// since it was copied when that is not known.
	AgeHours   float64 `json:"age_hours"`
	LastTry    string  `json:"last_try,omitempty"`
	LastResult string  `json:"last_result,omitempty"`
	LastError  string  `json:"last_error,omitempty"`
	// State: ok, stale, failed, missing (no copy yet) or invalid.
	State string `json:"state"`
}

// PagesFinding is one thing to act on, an Attention item each.
type PagesFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// PagesReport is the answer of `lmice pages`.
type PagesReport struct {
	SchemaVersion string         `json:"schema_version"`
	Device        string         `json:"device"`
	FleetFile     string         `json:"fleet_file"`
	Folder        string         `json:"folder"`
	MaxBytes      int64          `json:"max_bytes"`
	Schedule      string         `json:"schedule"`
	Pages         []PageView     `json:"pages"`
	Findings      []PagesFinding `json:"findings"`
	// Fetched is what `pages fetch` did, page by page.
	Fetched []PageFetch `json:"fetched,omitempty"`
}

// PageFetch is one page's fetch.
type PageFetch struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Bytes  int64  `json:"bytes,omitempty"`
	Detail string `json:"detail"`
}

func pagesDir(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "pages")
}

const pagesUsage = "lmice pages [-o json]; lmice pages fetch [NAME] [--due] [-y|-n] [-o json]; lmice pages schedule on|off [-d D] [-y|-n]"

// cmdPages is `lmice pages` in the command table (main.go): its help and how it runs.
var cmdPages = Command{
	Name:    "pages",
	About:   "Pages a machine writes (a server's weekly report, say), copied here once a day and shown in the GUI's Pages tab behind its sign-in: the fleet file's [[page]] entries name each one (name, title, from = \"DEVICE:/path.html\", stale_days, fetch_at in UTC); the list shows each copy's size and age and the last fetch's result; fetch copies them now over the fleet's SSH (lmice fleet fetch, no root), refuses a file over 5 MiB and keeps the copy before; Attention says when a page is older than its stale_days or its fetch failed",
	Example: "lmice pages; lmice pages -o json; lmice pages fetch -n; lmice pages fetch report -y; lmice pages schedule on -y",
	Changes: true,
	// It copies a file from a machine to this one.
	Data:    dataMoves,
	words:   true,
	options: "Options: -o json; fetch [NAME]: copy every page (or one) now, -y, -n; --due: only the pages whose fetch_at has come since their last try (what the daily job runs); schedule on|off [-d D]: the daily copy's user timer, -y, -n. In the fleet file:\n  [[page]]\n  name = \"report\"                         # a plain lower-case word\n  title = \"Weekly report\"\n  from = \"server1:/srv/reports/week.html\"  # a fleet device or a server, an absolute path ending in .html\n  stale_days = 2                           # default 2\n  fetch_at = \"05:30\"                       # UTC, default 05:30\n",
	run:     runPages,
}

func runPages(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	rest := opts.Rest
	switch {
	case len(rest) == 0:
		if opts.Fleet || len(opts.Devices) > 0 {
			return cli.UsageError("lmice pages lists the copies on this machine: " + pagesUsage)
		}
		return pagesStatus(opts, out, home)
	case rest[0] == "fetch":
		if opts.Fleet || len(opts.Devices) > 0 {
			return cli.UsageError("lmice pages fetch copies to this machine; the fleet file says where each page comes from: " + pagesUsage)
		}
		name, due := "", false
		for _, a := range rest[1:] {
			switch {
			case a == "--due":
				due = true
			case name == "" && !strings.HasPrefix(a, "-"):
				name = a
			default:
				return cli.UsageError(fmt.Sprintf("lmice pages fetch: unexpected %q (usage: %s)", a, pagesUsage))
			}
		}
		if name != "" && due {
			return cli.UsageError("--due picks the pages whose time has come; a NAME is fetched now: " + pagesUsage)
		}
		return pagesFetch(opts, out, home, name, due)
	case rest[0] == "schedule" && len(rest) == 2 && (rest[1] == "on" || rest[1] == "off"):
		return scheduleCommand(opts, out, "pages", rest[1] == "on", pagesJob)
	}
	return cli.UsageError(fmt.Sprintf("lmice pages: unexpected %q (usage: %s)", strings.Join(rest, " "), pagesUsage))
}

// --- the fleet file ---------------------------------------------------------------

// parsePages reads every [[page]] table of the fleet file. An entry that
// cannot be used keeps its error and is listed with it.
func parsePages(text string) []pageDecl {
	var pages []pageDecl
	var cur *pageDecl
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(line, "[") {
			cur = nil
			if line == "[[page]]" {
				pages = append(pages, pageDecl{Line: i + 1})
				cur = &pages[len(pages)-1]
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if cur == nil || !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		fail := func(why string) {
			if cur.Err == "" {
				cur.Err = fmt.Sprintf("line %d: %s", i+1, why)
			}
		}
		switch key {
		case "name", "title", "from", "fetch_at":
			v, after, err := readString(value)
			if err != nil || strings.TrimSpace(after) != "" {
				fail(key + " is a \"string\"")
				continue
			}
			switch key {
			case "name":
				cur.Name = v
			case "title":
				cur.Title = v
			case "from":
				cur.From = v
			case "fetch_at":
				cur.FetchAt = v
			}
		case "stale_days":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > 366 {
				fail("stale_days is a whole number of days, 1 to 366")
				continue
			}
			cur.StaleDays = n
		default:
			fail(fmt.Sprintf("%q is not a page's key (name, title, from, stale_days, fetch_at)", key))
		}
	}
	seen := map[string]bool{}
	for i := range pages {
		p := &pages[i]
		if p.StaleDays == 0 {
			p.StaleDays = pagesStaleDays
		}
		if p.FetchAt == "" {
			p.FetchAt = pagesFetchAt
		}
		if p.Title == "" {
			p.Title = p.Name
		}
		device, path, _ := strings.Cut(p.From, ":")
		p.Device, p.Path = device, path
		fail := func(why string) {
			if p.Err == "" {
				p.Err = fmt.Sprintf("line %d: %s", p.Line, why)
			}
		}
		switch {
		case !pageNamePattern.MatchString(p.Name):
			fail("name is a plain lower-case word (a-z, 0-9, -), at most 41 characters")
		case seen[p.Name]:
			fail(fmt.Sprintf("a second page called %q", p.Name))
		case len(p.Title) > 120 || strings.IndexFunc(p.Title, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0:
			fail("title is one line, at most 120 characters")
		case !cli.PlainName(device):
			fail("from is DEVICE:/absolute/path.html, DEVICE a fleet device or a server")
		case !pagePathPattern(path) || filepath.Clean(path) != path || strings.Contains(path, "/."):
			fail("from's path is absolute and plain (letters, digits, . _ - /, no .. or hidden parts) and ends in .html")
		case !pageTimePattern.MatchString(p.FetchAt):
			fail("fetch_at is HH:MM, UTC")
		}
		seen[p.Name] = true
	}
	return pages
}

// --- state ------------------------------------------------------------------------

func loadPageState(dir, name string) pageState {
	var s pageState
	if raw, err := os.ReadFile(filepath.Join(dir, name+".json")); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func savePageState(dir, name string, s pageState) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, name+".json"), append(raw, '\n'))
}

// --- what it says -----------------------------------------------------------------

func pagesStatus(opts cli.Options, out io.Writer, home string) error {
	report, err := buildPagesReport(home)
	if err != nil {
		return err
	}
	if err := writePages(opts, out, report, home); err != nil {
		return err
	}
	if len(report.Findings) > 0 {
		return cli.ErrFound
	}
	return nil
}

func writePages(opts cli.Options, out io.Writer, report PagesReport, home string) error {
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := io.WriteString(out, textPages(report, home))
	return err
}

func buildPagesReport(home string) (PagesReport, error) {
	text, file, err := pagesFleetText()
	if err != nil {
		return PagesReport{}, fmt.Errorf("the pages are declared in the fleet file, which could not be read: %v", err)
	}
	this, _, _ := loadMachines()
	schedule, times := pagesSchedule(home)
	return judgePages(platform.DeviceName(this), file, pagesDir(home), parsePages(text), schedule, times, pagesNow()), nil
}

// judgePages builds the report: each page's copy and state, and what to act
// on. times are the daily copy's times as its timer has them.
func judgePages(device, file, dir string, decls []pageDecl, schedule string, times []string, now time.Time) PagesReport {
	r := PagesReport{SchemaVersion: pagesSchema, Device: device, FleetFile: file, Folder: dir, MaxBytes: pagesMaxBytes, Schedule: schedule, Pages: []PageView{}, Findings: []PagesFinding{}}
	add := func(code, subject, title, detail, fix string) {
		r.Findings = append(r.Findings, PagesFinding{Code: code, Severity: "warn", Subject: subject, Title: title, Detail: detail, Fix: fix})
	}
	daily := ""
	if schedule != "on" {
		daily = "; lmice pages schedule on -y copies the pages every day"
	}
	for _, d := range decls {
		v := PageView{Name: d.Name, Title: d.Title, Device: d.Device, Path: d.Path, StaleDays: d.StaleDays, FetchAt: d.FetchAt}
		subject := cmp.Or(d.Device, "fleet") + "/pages/" + cmp.Or(d.Name, fmt.Sprintf("line-%d", d.Line))
		if d.Err != "" {
			v.State, v.LastError = "invalid", d.Err
			r.Pages = append(r.Pages, v)
			add("invalid", subject, "a page in the fleet file cannot be used", fmt.Sprintf("[[page]] in %s, %s", file, d.Err), "fix that [[page]] entry in the fleet file (lmice help pages shows its keys)")
			continue
		}
		s := loadPageState(dir, d.Name)
		copyPath := filepath.Join(dir, d.Name+".html")
		if info, err := os.Stat(copyPath); err == nil && info.Mode().IsRegular() && s.FetchedAt > 0 {
			v.Copy, v.Bytes = copyPath, info.Size()
			v.FetchedAt = stamp(s.FetchedAt)
			v.WrittenAt = stamp(s.WrittenAt)
			since := s.WrittenAt
			if since <= 0 {
				since = s.FetchedAt
			}
			v.AgeHours = round1(now.Sub(time.Unix(since, 0)).Hours())
		}
		if s.LastTry > 0 {
			v.LastTry = stamp(s.LastTry)
			v.LastResult = map[bool]string{true: "ok", false: "failed"}[s.LastOK]
			v.LastError = s.LastError
		}
		fetch := "lmice pages fetch " + d.Name + " -y"
		where := d.Device + ":" + d.Path
		switch {
		case s.LastTry > 0 && !s.LastOK:
			v.State = "failed"
			kept := "there is no copy yet"
			if v.Copy != "" {
				kept = "the copy of " + v.FetchedAt + " is still shown"
			}
			add("failed", subject, fmt.Sprintf("the page %s could not be copied from %s", d.Title, d.Device), fmt.Sprintf("the fetch of %s from %s: %s; %s", v.LastTry, where, s.LastError, kept), fetch+" tries again and says why"+daily)
		case v.Copy == "":
			v.State = "missing"
			add("missing", subject, fmt.Sprintf("the page %s has no copy here yet", d.Title), fmt.Sprintf("the fleet file declares it from %s", where), fetch+daily)
		case v.AgeHours > float64(d.StaleDays*24):
			v.State = "stale"
			written := "copied " + v.FetchedAt
			if v.WrittenAt != "" {
				written = "written " + v.WrittenAt + " on " + d.Device
			}
			add("stale", subject, fmt.Sprintf("the page %s is %d days old", d.Title, int(v.AgeHours/24)), fmt.Sprintf("%s, older than its %d days (stale_days)", written, d.StaleDays), fetch+" copies it again; if it stays old, what writes "+where+" stopped (lmice schedules -d "+d.Device+" lists that machine's timers)"+daily)
		default:
			v.State = "ok"
		}
		r.Pages = append(r.Pages, v)
	}
	if schedule == "on" {
		want := pagesTimes(decls)
		if strings.Join(want, ",") != strings.Join(times, ",") {
			add("schedule", r.Device+"/pages/schedule", "the daily copy runs at other times than the fleet file says", fmt.Sprintf("its timer runs at %s UTC; the fleet file's pages want %s UTC", cmp.Or(strings.Join(times, ", "), "no time"), cmp.Or(strings.Join(want, ", "), "none")), "lmice pages schedule on -y writes the timer again")
		}
	}
	return r
}

func textPages(r PagesReport, home string) string {
	var b strings.Builder
	sched := "the daily copy is off (lmice pages schedule on -y)"
	if r.Schedule == "on" {
		sched = "the daily copy is on"
	}
	fmt.Fprintf(&b, "Pages on %s (copies in %s; %s):\n", r.Device, tilde(r.Folder, home), sched)
	if len(r.Pages) == 0 {
		fmt.Fprintf(&b, "  none declared: add a [[page]] to the fleet file (%s); lmice help pages shows its keys\n", tilde(r.FleetFile, home))
	}
	for _, p := range r.Pages {
		line := fmt.Sprintf("  %-12s %s, from %s:%s", cmp.Or(p.Name, "?"), p.Title, p.Device, p.Path)
		switch {
		case p.State == "invalid":
			line += ": " + p.LastError
		case p.Copy != "":
			age := fmt.Sprintf("%.0f h", p.AgeHours)
			if p.AgeHours >= 48 {
				age = fmt.Sprintf("%.0f days", p.AgeHours/24)
			}
			line += fmt.Sprintf(": %s, %s old, copied %s", byteSize(p.Bytes), age, p.FetchedAt)
		default:
			line += ": no copy yet"
		}
		fmt.Fprintf(&b, "%s  [%s]\n", line, p.State)
	}
	for _, f := range r.Fetched {
		status := "copied"
		if !f.OK {
			status = "FAILED"
		}
		fmt.Fprintf(&b, "  %s %s: %s\n", status, f.Name, f.Detail)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  ! %s: %s; fix: %s\n", f.Title, f.Detail, f.Fix)
	}
	return b.String()
}

// --- fetching ---------------------------------------------------------------------

func pagesFetch(opts cli.Options, out io.Writer, home, name string, due bool) (err error) {
	text, file, err := pagesFleetText()
	if err != nil {
		return fmt.Errorf("the pages are declared in the fleet file, which could not be read: %v", err)
	}
	decls := parsePages(text)
	now := pagesNow()
	dir := pagesDir(home)
	var picked []pageDecl
	for _, d := range decls {
		switch {
		case name != "" && d.Name != name:
		case d.Err != "":
			if name != "" {
				return fmt.Errorf("the page %s in %s cannot be used: %s", name, file, d.Err)
			}
		case due && loadPageState(dir, d.Name).LastTry >= pageOccurrence(d.FetchAt, now).Unix():
		default:
			picked = append(picked, d)
		}
	}
	if name != "" && len(picked) == 0 {
		var names []string
		for _, d := range decls {
			if d.Err == "" {
				names = append(names, d.Name)
			}
		}
		return cli.UsageError(fmt.Sprintf("no page called %q in the fleet file; it declares: %s", name, cmp.Or(strings.Join(names, ", "), "none")))
	}
	if len(picked) == 0 {
		if !opts.JSON {
			fmt.Fprintln(out, "nothing to copy: no page is due (lmice pages lists them)")
			return nil
		}
		report, err := buildPagesReport(home)
		if err != nil {
			return err
		}
		return cli.WriteJSON(out, report)
	}
	var plan []string
	for _, d := range picked {
		plan = append(plan, d.Name+" from "+d.Device+":"+d.Path)
	}
	question := fmt.Sprintf("Copy %s to %s (at most %s each; the copy before is kept as NAME.prev.html)? Read-only on the machine it comes from.", strings.Join(plan, ", "), tilde(dir, home), byteSize(pagesMaxBytes))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("pages.fetch", question, err) }()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	this, machines, lerr := loadMachines()
	var fetched []PageFetch
	failed := 0
	for _, d := range picked {
		s := loadPageState(dir, d.Name)
		s.LastTry = now.Unix()
		var size, written int64
		ferr := lerr
		if ferr == nil {
			size, written, ferr = fetchPage(d, this, machines, dir)
		}
		f := PageFetch{Name: d.Name, OK: ferr == nil}
		if ferr != nil {
			failed++
			s.LastOK, s.LastError = false, ferr.Error()
			f.Detail = ferr.Error()
		} else {
			s.LastOK, s.LastError = true, ""
			s.FetchedAt, s.WrittenAt, s.Bytes, s.From = now.Unix(), written, size, d.From
			f.Bytes = size
			f.Detail = fmt.Sprintf("%s from %s:%s, written %s", byteSize(size), d.Device, d.Path, cmp.Or(stamp(written), "at an unknown time"))
		}
		if serr := savePageState(dir, d.Name, s); serr != nil && ferr == nil {
			return serr
		}
		fetched = append(fetched, f)
	}
	report, rerr := buildPagesReport(home)
	if rerr != nil {
		return rerr
	}
	report.Fetched = fetched
	if err := writePages(opts, out, report, home); err != nil {
		return err
	}
	if failed > 0 {
		if opts.JSON {
			return cli.Answered{Err: fmt.Errorf("%d of %d page(s) could not be copied", failed, len(fetched))}
		}
		return fmt.Errorf("%d of %d page(s) could not be copied", failed, len(fetched))
	}
	return nil
}

// fetchPage copies one page into dir: asked about first (a file, its size
// within the limit), then copied to a new file beside the copy, checked
// again, and renamed into place, the copy before kept as NAME.prev.html.
// It returns the size and when the machine wrote it.
func fetchPage(d pageDecl, this string, machines []Machine, dir string) (int64, int64, error) {
	m, err := findMachine(machines, d.Device)
	switch {
	case err != nil:
		return 0, 0, err
	case m.Refused != "":
		return 0, 0, errors.New(m.Refused)
	case m.Windows:
		return 0, 0, fmt.Errorf("%s is a Windows PC: pages come from a Linux or macOS machine or a server", m.ID)
	case m.ID != this && m.Kind != "server" && m.leftAlone() != "":
		return 0, 0, fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	part := filepath.Join(dir, fmt.Sprintf(".%s.%d.%d.part", d.Name, os.Getpid(), time.Now().UnixNano()))
	defer os.Remove(part)
	var written int64
	if m.ID == this {
		info, err := os.Stat(d.Path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return 0, 0, fmt.Errorf("%s:%s does not exist", m.ID, d.Path)
		case err != nil:
			return 0, 0, err
		case !info.Mode().IsRegular():
			return 0, 0, fmt.Errorf("%s:%s is not a file", m.ID, d.Path)
		case info.Size() > pagesMaxBytes:
			return 0, 0, pageTooBig(m.ID, d.Path, info.Size())
		}
		written = info.ModTime().Unix()
		if err := copyFileLimited(d.Path, part, pagesMaxBytes); err != nil {
			return 0, 0, err
		}
	} else {
		size, mtime, err := pagesStat(m, this, d.Path)
		if err != nil {
			return 0, 0, err
		}
		if size > pagesMaxBytes {
			return 0, 0, pageTooBig(m.ID, d.Path, size)
		}
		written = mtime
		if err := pagesCopy(m.ID, d.Path, part); err != nil {
			return 0, 0, err
		}
	}
	info, err := os.Lstat(part)
	switch {
	case err != nil:
		return 0, 0, fmt.Errorf("the copy did not arrive: %v", err)
	case !info.Mode().IsRegular():
		return 0, 0, errors.New("the copy is not a file")
	case info.Size() > pagesMaxBytes:
		// It grew between the question and the copy.
		return 0, 0, pageTooBig(m.ID, d.Path, info.Size())
	case info.Size() == 0:
		return 0, 0, fmt.Errorf("%s:%s is empty; the copy before stays", m.ID, d.Path)
	}
	if err := os.Chmod(part, 0o600); err != nil {
		return 0, 0, err
	}
	if err := installPage(dir, d.Name, part); err != nil {
		return 0, 0, err
	}
	return info.Size(), written, nil
}

func pageTooBig(device, path string, size int64) error {
	return fmt.Errorf("%s:%s is %s, over the %s lmice copies as a page; nothing was copied", device, path, byteSize(size), byteSize(pagesMaxBytes))
}

// installPage puts part in place as NAME.html in one rename, the copy
// before kept as NAME.prev.html (one generation).
func installPage(dir, name, part string) error {
	cur, prev := filepath.Join(dir, name+".html"), filepath.Join(dir, name+".prev.html")
	if info, err := os.Lstat(cur); err == nil && info.Mode().IsRegular() {
		if err := os.Remove(prev); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Link(cur, prev); err != nil {
			if err := copyFileLimited(cur, prev, pagesMaxBytes); err != nil {
				return err
			}
		}
	}
	return os.Rename(part, cur)
}

// copyFileLimited copies from to a new file to, refusing more than limit bytes.
func copyFileLimited(from, to string, limit int64) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("%s grew past %s while it was copied", from, byteSize(limit))
	}
	return err
}

// parsePageStat reads pagesStat's answer.
func parsePageStat(device, path, answer string) (int64, int64, error) {
	for _, line := range strings.Split(answer, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "page=") {
			continue
		}
		switch fields[0] {
		case "page=missing":
			return 0, 0, fmt.Errorf("%s:%s does not exist", device, path)
		case "page=notfile":
			return 0, 0, fmt.Errorf("%s:%s is not a file", device, path)
		case "page=unreadable":
			return 0, 0, fmt.Errorf("%s:%s cannot be read by the account lmice logs in as (it reads without root: make it readable, 0644)", device, path)
		}
		var size, mtime int64 = -1, 0
		for _, f := range fields[1:] {
			k, v, _ := strings.Cut(f, "=")
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				continue
			}
			switch k {
			case "size":
				size = n
			case "mtime":
				mtime = n
			}
		}
		if size < 0 {
			break
		}
		return size, mtime, nil
	}
	return 0, 0, fmt.Errorf("%s: no answer about %s (%s)", device, path, cmp.Or(firstLine(answer), "nothing printed"))
}

// --- the daily copy ---------------------------------------------------------------

// pageOccurrence is the last time, at or before now, that the clock in UTC
// read at (HH:MM).
func pageOccurrence(at string, now time.Time) time.Time {
	h, m := 5, 30
	if pageTimePattern.MatchString(at) {
		h, _ = strconv.Atoi(at[:2])
		m, _ = strconv.Atoi(at[3:])
	}
	u := now.UTC()
	t := time.Date(u.Year(), u.Month(), u.Day(), h, m, 0, 0, time.UTC)
	if t.After(u) {
		t = t.AddDate(0, 0, -1)
	}
	return t
}

// pagesTimes are the distinct fetch times of the usable pages, in order.
func pagesTimes(decls []pageDecl) []string {
	seen := map[string]bool{}
	var times []string
	for _, d := range decls {
		if d.Err == "" && !seen[d.FetchAt] {
			seen[d.FetchAt] = true
			times = append(times, d.FetchAt)
		}
	}
	sort.Strings(times)
	return times
}

// pagesSchedule says whether the daily copy is on here, and the times its
// timer runs at.
func pagesSchedule(home string) (string, []string) {
	on, _ := jobOn(job{Name: "pages"}, home)
	if !on {
		return "off", nil
	}
	text, _ := os.ReadFile(filepath.Join(home, ".config", "systemd", "user", "lmice-pages.timer"))
	var times []string
	for _, line := range strings.Split(string(text), "\n") {
		if v, ok := strings.CutPrefix(line, "OnCalendar=*-*-* "); ok {
			times = append(times, strings.TrimSuffix(strings.TrimSuffix(v, " UTC"), ":00"))
		}
	}
	sort.Strings(times)
	return "on", times
}

// pagesJob runs `lmice pages fetch --due` at each page's fetch_at (UTC):
// each run copies the pages whose time has come since their last try.
func pagesJob(home string) (job, error) {
	text, file, err := pagesFleetText()
	if err != nil {
		return job{}, fmt.Errorf("the pages are declared in the fleet file, which could not be read: %v", err)
	}
	times := pagesTimes(parsePages(text))
	if len(times) == 0 {
		return job{}, fmt.Errorf("%s declares no page to copy: add a [[page]] first (lmice help pages shows its keys)", file)
	}
	var calendar []string
	for _, t := range times {
		calendar = append(calendar, "*-*-* "+t+":00 UTC")
	}
	return job{
		Name:     "pages",
		Does:     "copy the pages the fleet file declares to this machine (lmice pages fetch --due)",
		When:     "copy the declared pages every day at " + strings.Join(times, ", ") + " UTC (lmice pages schedule)",
		Args:     []string{"pages", "fetch", "--due", "--yes"},
		Calendar: strings.Join(calendar, "\n"),
		Spread:   5 * time.Minute,
		Dirs:     []string{pagesDir(home)},
		Service:  "NoNewPrivileges=yes\nTimeoutStartSec=15min\n",
		Ask:      fmt.Sprintf("Copy the pages the fleet file declares to %s every day at %s UTC, as this account (read-only on the machines they come from, at most %s each)? Writes lmice-pages.service and lmice-pages.timer.", pagesDir(home), strings.Join(times, ", "), byteSize(pagesMaxBytes)),
	}, nil
}
