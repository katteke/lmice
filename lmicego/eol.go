package main

// `lmice eol`: every runtime on a device (from `lmice inventory runtimes`)
// against its upstream support dates (endoflife.date, cached a day under
// ~/.cache/linuxmice/eol). A runtime is end-of-life when its release line is
// no longer supported, and behind when a newer patch of its line is out.
// Packages a distribution ships (under /usr, not /usr/local) are named as
// such: the distribution may still patch them after upstream stopped.
//
// Chromium builds that tools download (Playwright, Puppeteer) are judged
// against Chrome: endoflife.date gives its lines, Google's version history
// its current stable patch. Such a build trails stable by design and only a
// newer release of the tool brings a newer one, so a build one line behind
// is "behind" and two or more lines behind is end of life.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const eolSchema = "linuxmice.eol.v1"

// products maps a runtime's name in `lmice inventory runtimes` to its
// endoflife.date product.
var products = map[string]string{
	"node": "nodejs", "go": "go", "python": "python", "python3": "python",
	"php": "php", "ruby": "ruby", "bun": "bun", "deno": "deno",
	"chromium": "chrome", "electron": "electron",
}

const chromeStableURL = "https://versionhistory.googleapis.com/v1/chrome/platforms/linux/channels/stable/versions?pageSize=1"

// Cycle is one release line on endoflife.date. EOL is a date, or a boolean
// (true: ended, date unknown; false: supported).
type Cycle struct {
	Cycle  string          `json:"cycle"`
	EOL    json.RawMessage `json:"eol"`
	Latest string          `json:"latest"`
	// LatestReleaseDate: the day Latest was published.
	LatestReleaseDate string `json:"latestReleaseDate,omitempty"`
}

// Runtime is one runtime on one device and its verdict.
type Runtime struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Where: empty for the one on PATH, else the folder or `container:NAME`.
	Where   string `json:"where"`
	Product string `json:"product"`
	Cycle   string `json:"cycle"`
	// EOL is the date its line ended or ends, or "ended" without a date.
	EOL    string `json:"eol"`
	Latest string `json:"latest"`
	// Status: `end-of-life`, `behind`, `ok` or `unknown`.
	Status string `json:"status"`
	Note   string `json:"note"`
	// System: the operating system's own copy, which only the system's
	// updates replace and nobody removes (macOS's /usr/bin).
	System bool `json:"system,omitempty"`
}

// DeviceEOL is one device's runtimes.
type DeviceEOL struct {
	Device   string    `json:"device"`
	Status   string    `json:"status"`
	Detail   string    `json:"detail"`
	Runtimes []Runtime `json:"runtimes"`
}

// EOLReport is the answer of `lmice eol`.
type EOLReport struct {
	SchemaVersion string      `json:"schema_version"`
	Devices       []DeviceEOL `json:"devices"`
}

func lmiceBinary() string {
	if self, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(self), "lmice")
		if info, err := os.Stat(sibling); err == nil && !info.IsDir() {
			return sibling
		}
	}
	if path, err := exec.LookPath("lmice"); err == nil {
		return path
	}
	return "lmice"
}

// cmdEol is `lmice eol` in the command table (main.go): its help and how it runs.
var cmdEol = Command{
	Name:       "eol",
	About:      "Runtimes past their end of life, or behind their latest release, on every device (node, go, python, php, ruby, bun, deno; from endoflife.date)",
	Example:    "lmice eol --fleet",
	Data:       dataMachine,
	run:        runEOL,
	Systems:    []string{"windows"},
	Controller: true,
}

func runEOL(opts cli.Options, out io.Writer) error {
	// What `lmice inventory runtimes` lists, read in this process.
	inv, err := inventoryRuntimes(opts)
	if err != nil {
		return err
	}
	report := judge(inv, newCatalog(), time.Now())
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = io.WriteString(out, textEOL(report))
	return err
}

// catalog gives the release lines of a product, or nil when unknown.
type catalog func(product string) []Cycle

func judge(inv FleetInventory, cycles catalog, now time.Time) EOLReport {
	report := EOLReport{SchemaVersion: eolSchema}
	today := now.Format("2006-01-02")
	for _, device := range inv.Devices {
		// An empty list, never null: other programs read this.
		d := DeviceEOL{Device: device.Device, Status: device.Status, Detail: device.Detail, Runtimes: []Runtime{}}
		if device.Status != "ok" {
			report.Devices = append(report.Devices, d)
			continue
		}
		names := make([]string, 0, len(device.Items["runtimes"]))
		for name := range device.Items["runtimes"] {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			r := verdict(name, device.Items["runtimes"][name], cycles, today)
			// macOS keeps /usr read-only (System Integrity Protection):
			// its python3 (Xcode's) and ruby there are Apple's to replace.
			if device.System == "macos" && r.Where == "/usr" {
				r.System = true
				r.Note = "macOS's own copy: /usr is read-only, so it cannot be removed, and only Apple's updates to macOS or Xcode replace it; programs use their own (Homebrew, mise)"
			}
			d.Runtimes = append(d.Runtimes, r)
		}
		ended, behind := 0, 0
		for _, r := range d.Runtimes {
			switch r.Status {
			case "end-of-life":
				ended++
			case "behind":
				behind++
			}
		}
		d.Detail = fmt.Sprintf("%d runtime(s): %d past end of life, %d behind their latest release", len(d.Runtimes), ended, behind)
		report.Devices = append(report.Devices, d)
	}
	return report
}

func verdict(name, version string, cycles catalog, today string) Runtime {
	base, where, _ := strings.Cut(name, " @")
	r := Runtime{Name: base, Version: version, Where: where, Product: products[base], Status: "unknown"}
	// An Electron app under /usr/lib is still the app maker's build, not a
	// distribution's: only the app's own release brings a newer Electron.
	dist := distribution(where) && base != "electron"
	switch {
	case base == "electron":
		r.Note = "an app built on Electron, with its own Chromium: only the app's next release brings a newer Electron; update the app or remove it"
	case strings.HasPrefix(where, "container:"):
		r.Note = "inside container " + strings.TrimPrefix(where, "container:") + ": a newer image fixes it"
	case dist:
		r.Note = "a distribution package: the distribution may still patch it"
	case base == "chromium":
		r.Note = "a browser build a tool downloaded (Playwright, Puppeteer): the tool's next release brings a newer one; remove builds no tool uses"
	}
	if r.Product == "" {
		r.Note = strings.TrimSpace("no end-of-life data for " + base + ". " + r.Note)
		return r
	}
	lines := cycles(r.Product)
	cycle := matchCycle(lines, version)
	if cycle == nil {
		r.Note = strings.TrimSpace("no release line for " + version + " on endoflife.date. " + r.Note)
		return r
	}
	r.Cycle, r.Latest = cycle.Cycle, cycle.Latest
	ended := false
	var date string
	var flag bool
	if json.Unmarshal(cycle.EOL, &date) == nil && date != "" {
		r.EOL = date
		ended = date <= today
	} else if json.Unmarshal(cycle.EOL, &flag) == nil && flag {
		r.EOL, ended = "ended", true
	}
	switch {
	// Chrome's newest listed line, or the one before it: endoflife.date dates
	// a line's end by the next release, which may be due before it is listed.
	case ended && r.Product == "chrome" && linesBehind(lines, cycle.Cycle) <= 1:
		behind := linesBehind(lines, cycle.Cycle) == 1
		if newest := newestCycle(lines); newest != nil {
			r.Latest, r.EOL = newest.Latest, ""
			if r.Latest == "" {
				r.Latest = "Chrome " + newest.Cycle
			}
			behind = behind || (newest.Latest != "" && older(version, newest.Latest))
		}
		r.Status = "ok"
		if behind {
			r.Status = "behind"
		}
	case ended:
		r.Status = "end-of-life"
	// A distribution keeps its version number and backports fixes, so only
	// the end of its line counts there.
	case r.Latest != "" && older(version, r.Latest) && !dist:
		r.Status = "behind"
	default:
		r.Status = "ok"
	}
	return r
}

// newestCycle is the highest numbered line (Chrome's lines are whole numbers).
func newestCycle(lines []Cycle) *Cycle {
	var best *Cycle
	for i := range lines {
		if best == nil || older(best.Cycle, lines[i].Cycle) {
			best = &lines[i]
		}
	}
	return best
}

// linesBehind counts whole-number lines between cycle and the newest one.
func linesBehind(lines []Cycle, cycle string) int {
	newest := newestCycle(lines)
	if newest == nil {
		return 0
	}
	a, errA := strconv.Atoi(cycle)
	b, errB := strconv.Atoi(newest.Cycle)
	if errA != nil || errB != nil {
		return 0
	}
	return b - a
}

// withChromeStable puts Chrome's current stable patch on its line, which
// endoflife.date leaves without one.
func withChromeStable(lines []Cycle, stable string) []Cycle {
	major, _, _ := strings.Cut(stable, ".")
	out := append([]Cycle(nil), lines...)
	for i := range out {
		if out[i].Cycle == major && out[i].Latest == "" {
			out[i].Latest = stable
		}
	}
	return out
}

// distribution: installed by the system's package manager (/usr, /usr/lib/...,
// not /usr/local).
func distribution(where string) bool {
	return where == "/usr" || (strings.HasPrefix(where, "/usr/") && !strings.HasPrefix(where, "/usr/local"))
}

// matchCycle finds the release line a version belongs to: the longest
// cycle name that is a dotted prefix of the version (1.24 for 1.24.13, 18
// for 18.19.1).
func matchCycle(lines []Cycle, version string) *Cycle {
	var best *Cycle
	for i := range lines {
		c := &lines[i]
		if version == c.Cycle || strings.HasPrefix(version, c.Cycle+".") {
			if best == nil || len(c.Cycle) > len(best.Cycle) {
				best = c
			}
		}
	}
	return best
}

// older compares dotted versions numerically (1.26.5 < 1.26.10).
func older(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(digits(pa[i]))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(digits(pb[i]))
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func digits(s string) string {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	return s[:end]
}

// newCatalog reads endoflife.date once per product and run, through a cache
// that is fresh for a day and used, stale, when the site does not answer.
func newCatalog() catalog {
	memo := map[string][]Cycle{}
	return func(product string) []Cycle {
		if lines, ok := memo[product]; ok {
			return lines
		}
		lines, _ := fetchCycles(product)
		if product == "chrome" {
			if stable, err := chromeStable(); err == nil {
				lines = withChromeStable(lines, stable)
			}
		}
		memo[product] = lines
		return lines
	}
}

func cacheDir() string {
	if dir := os.Getenv("XDG_CACHE_HOME"); dir != "" {
		return filepath.Join(dir, "linuxmice", "eol")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cache", "linuxmice", "eol")
}

func fetchCycles(product string) ([]Cycle, error) {
	body, err := cachedGet(product+".json", "https://endoflife.date/api/"+product+".json", func(body []byte) bool {
		var lines []Cycle
		return json.Unmarshal(body, &lines) == nil && len(lines) > 0
	})
	if err != nil {
		return nil, errors.New("no end-of-life data for " + product)
	}
	var lines []Cycle
	return lines, json.Unmarshal(body, &lines)
}

// chromeStable is the newest stable Chrome for Linux, from Google's version
// history.
func chromeStable() (string, error) {
	parse := func(body []byte) string {
		var answer struct {
			Versions []struct {
				Version string `json:"version"`
			} `json:"versions"`
		}
		if json.Unmarshal(body, &answer) != nil || len(answer.Versions) == 0 {
			return ""
		}
		return answer.Versions[0].Version
	}
	body, err := cachedGet("chrome-stable.json", chromeStableURL, func(body []byte) bool { return parse(body) != "" })
	if err != nil {
		return "", errors.New("no stable Chrome version")
	}
	return parse(body), nil
}

// cachedGet reads url through a file in the cache folder that is fresh for
// a day and used, stale, when the site does not answer. ok says whether an
// answer is usable.
func cachedGet(name, url string, ok func([]byte) bool) ([]byte, error) {
	path := filepath.Join(cacheDir(), name)
	if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) < 24*time.Hour {
		if body, err := os.ReadFile(path); err == nil && ok(body) {
			return body, nil
		}
	}
	client := &http.Client{Timeout: 15 * time.Second}
	request, _ := http.NewRequest(http.MethodGet, url, nil)
	request.Header.Set("User-Agent", "linuxmice-eol")
	response, err := client.Do(request)
	if err == nil {
		defer response.Body.Close()
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 2<<20))
		if response.StatusCode == http.StatusOK && readErr == nil && ok(body) {
			err := os.MkdirAll(filepath.Dir(path), 0o755)
			if err == nil {
				err = os.WriteFile(path, body, 0o644)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "warning: the answer from", url, "was not kept (asked again next time):", err)
			}
			return body, nil
		}
	}
	// The site did not answer: a stale copy beats no answer.
	if body, err := os.ReadFile(path); err == nil && ok(body) {
		return body, nil
	}
	return nil, errors.New("no answer from " + url)
}

func textEOL(report EOLReport) string {
	var b strings.Builder
	for _, d := range report.Devices {
		fmt.Fprintf(&b, "%s: %s\n", d.Device, d.Detail)
		for _, r := range d.Runtimes {
			if r.Status != "end-of-life" && r.Status != "behind" {
				continue
			}
			where := ""
			if r.Where != "" {
				where = " (" + r.Where + ")"
			}
			mark := "END OF LIFE"
			reason := fmt.Sprintf("its line %s ended %s", r.Cycle, r.EOL)
			if r.Status == "behind" {
				mark = "behind"
				reason = fmt.Sprintf("%s is out", r.Latest)
			}
			fmt.Fprintf(&b, "  %-11s %s %s%s: %s", mark, r.Name, r.Version, where, reason)
			if r.Note != "" {
				fmt.Fprintf(&b, "; %s", r.Note)
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("Support dates from endoflife.date, Chrome's stable version from Google. Remove what nothing uses; update the rest.\n")
	return b.String()
}
