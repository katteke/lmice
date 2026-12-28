// lmice checkouts hygiene where lmice is its Go part alone (lmice.exe on
// Windows, lmice on macOS), where the Rust lmice's guard is absent: every
// checkout against its repository's rule, as the integration that answers
// git.rules.scan says it (ADR 0113 points 2 and 4): the reminders about work
// left lying around (a dirty tree, a pull not done, commits on no remote, a
// branch not merged, an open pull request), a remote the rule forbids,
// personal data that already reached a remote (masked as the integration
// gives it) and the hosts whose fetches are refused. lmice judges none of it
// itself. The scan reads what reached a remote and takes minutes the first
// time, so lmice keeps its last answer: Attention's hygiene source reads
// that, and the scheduled lmice attention notify asks again once it is an
// hour old. Without the integration, or without its rules file, there is no
// item: the source's line says git management is not set up.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	hygieneScanWord  = "git.rules.scan"
	hygieneSchema    = "linuxmice.hygiene.v1"
	hygieneScanLimit = 10 * time.Minute
	// hygieneFresh: the scheduled Attention asks again when the kept scan
	// is this old.
	hygieneFresh = time.Hour
	// hygieneStale: a kept scan this old is an item of its own.
	hygieneStale = 24 * time.Hour
	// hygieneScanFix is the command that scans now.
	hygieneScanFix = "lmice checkouts hygiene scan"
)

// HygieneReport is lmice checkouts hygiene's answer.
type HygieneReport struct {
	SchemaVersion string `json:"schema_version"`
	Device        string `json:"device"`
	// ok; off (nothing answers git.rules.scan, it is not installed, or it
	// has no rules file); unscanned (no scan kept yet).
	Status string `json:"status"`
	Detail string `json:"detail"`
	// When the kept scan was made (Unix seconds), 0 when none is kept.
	ScannedAt int64           `json:"scanned_at"`
	RulesFile string          `json:"rules_file,omitempty"`
	Checkouts int             `json:"checkouts"`
	Attention []AttentionItem `json:"attention"`
}

// hygieneScan is the part of the integration's scan lmice reads
// (its data, the response schema its component file names).
type hygieneScan struct {
	RulesFile      string          `json:"rules_file"`
	RulesFileFound bool            `json:"rules_file_found"`
	Since          string          `json:"since"`
	Hygiene        json.RawMessage `json:"hygiene"`
	FetchRefused   []struct {
		Host      string `json:"host"`
		Error     string `json:"error"`
		Since     *int64 `json:"since"`
		Checkouts int    `json:"checkouts"`
	} `json:"fetch_refused"`
	Checkouts []struct {
		Path       string `json:"path"`
		State      string `json:"state"`
		Repository string `json:"repository"`
		Forbidden  []struct {
			Name string  `json:"name"`
			URL  *string `json:"url"`
		} `json:"forbidden"`
		PushedFindings []struct {
			Commit string `json:"commit"`
			Place  string `json:"place"`
			Kind   string `json:"kind"`
			// Masked by the integration; shown as it is.
			Shown string `json:"shown"`
		} `json:"pushed_findings"`
		Hygiene *struct {
			Changed             int `json:"changed"`
			Behind              int `json:"behind"`
			Unpushed            int `json:"unpushed"`
			UnpushedBeforeToday int `json:"unpushed_before_today"`
			Reminders           []struct {
				Kind string `json:"kind"`
				Text string `json:"text"`
				Fix  string `json:"fix"`
			} `json:"reminders"`
		} `json:"hygiene"`
	} `json:"checkouts"`
}

// hygienePath is the kept scan (STATE/linuxmice/hygiene-scan.json): the
// integration's answer as it gave it.
func hygienePath() string {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "hygiene-scan.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "linuxmice", "hygiene-scan.json")
}

// hygieneIntegration is the program that answers git.rules.scan here, found
// as every lmice feature finds an integration (bridgeFor, findProgram); why
// says why there is none.
func hygieneIntegration() (program string, a bridgeAnswer, why string) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", a, err.Error()
	}
	a, ok := bridgeFor(componentsDir(), hygieneScanWord, disabledIntegrations(home))
	if !ok {
		return "", a, "git management is off: nothing answers " + hygieneScanWord + " here (lmice integrations)"
	}
	if program = findProgram(home, a.Command); program == "" {
		install := cmp.Or(a.Install, "lmice tools roll "+a.Command)
		if platform.NativeWindows && a.InstallWindows != "" {
			install = a.InstallWindows
		}
		return "", a, fmt.Sprintf("%s not set up: it is not installed here (%s)", a.Command, install)
	}
	return program, a, ""
}

// runCheckoutsHygiene is lmice checkouts hygiene [scan]: the kept scan, or
// (scan) a new one kept first. Exit 4 when something is warn or critical.
func runCheckoutsHygiene(opts cli.Options, out io.Writer, scan bool) error {
	if scan {
		if err := hygieneScanNow(); err != nil {
			return err
		}
	}
	r := hygieneReportAt(platform.DeviceName(""), time.Now())
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else if _, err := io.WriteString(out, hygieneText(r)); err != nil {
		return err
	}
	for _, it := range r.Attention {
		if it.Severity == "warn" || it.Severity == "critical" {
			return cli.ErrFound
		}
	}
	return nil
}

// hygieneScanNow asks the integration for a scan of every checkout it knows
// and keeps its answer; the kept one stays when it fails.
func hygieneScanNow() error {
	program, a, why := hygieneIntegration()
	if why != "" {
		return errors.New(why)
	}
	args := append(append([]string{}, a.Words...), "--format", "json")
	raw, err := runIntegration(program, args, hygieneScanLimit)
	if err != nil {
		return fmt.Errorf("%s %s: %v", a.Command, strings.Join(a.Words, " "), err)
	}
	body, _, err := hygieneRead(raw)
	if err != nil {
		return fmt.Errorf("%s's answer did not read: %v", a.Command, err)
	}
	return writeAtomic(hygienePath(), body)
}

// hygieneRefreshIfOld scans again when the integration is here and the kept
// scan is missing or hygieneFresh old: the scheduled Attention's step,
// so lmice attention itself never waits for a scan.
func hygieneRefreshIfOld(now time.Time) error {
	if _, _, why := hygieneIntegration(); why != "" {
		return nil
	}
	if info, err := os.Stat(hygienePath()); err == nil && now.Sub(info.ModTime()) < hygieneFresh {
		return nil
	}
	return hygieneScanNow()
}

// hygieneRead reads the integration's answer: the JSON from its first {, and
// its data; its error envelope is the error.
func hygieneRead(raw []byte) ([]byte, hygieneScan, error) {
	var answer struct {
		Data  *hygieneScan `json:"data"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	start := bytes.IndexByte(raw, '{')
	if start < 0 {
		return nil, hygieneScan{}, fmt.Errorf("no JSON in %q", strings.TrimSpace(string(raw)))
	}
	body := raw[start:]
	if err := json.Unmarshal(body, &answer); err != nil {
		return nil, hygieneScan{}, err
	}
	if answer.Error != nil && answer.Error.Message != "" {
		return nil, hygieneScan{}, errors.New(answer.Error.Message)
	}
	if answer.Data == nil {
		return nil, hygieneScan{}, errors.New("no data in the answer")
	}
	return body, *answer.Data, nil
}

// hygieneReportAt is the kept scan as lmice's report, its Attention items
// made here.
func hygieneReportAt(device string, now time.Time) HygieneReport {
	r := HygieneReport{SchemaVersion: hygieneSchema, Device: device, Status: "off", Attention: []AttentionItem{}}
	_, a, why := hygieneIntegration()
	if why != "" {
		r.Detail = why
		return r
	}
	path := hygienePath()
	raw, err := os.ReadFile(path)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil {
		r.Status = "unscanned"
		r.Detail = "not scanned yet: " + hygieneScanFix + " (the scheduled lmice attention scans every hour)"
		return r
	}
	_, scan, err := hygieneRead(raw)
	if err != nil {
		r.Status = "unscanned"
		r.Detail = fmt.Sprintf("the kept scan %s does not read (%v): %s", path, err, hygieneScanFix)
		return r
	}
	r.ScannedAt = info.ModTime().Unix()
	r.RulesFile = scan.RulesFile
	r.Checkouts = len(scan.Checkouts)
	if !scan.RulesFileFound {
		r.Detail = fmt.Sprintf("%s not set up: it has no rules file (rules_file in its local.toml)", a.Command)
		return r
	}
	r.Status = "ok"
	r.Attention = hygieneItems(device, a.Command, scan)
	with := 0
	for _, it := range r.Attention {
		if strings.HasSuffix(it.ID, ":dishes") {
			with++
		}
	}
	r.Detail = fmt.Sprintf("%d checkout(s) scanned %s, %d with reminders", r.Checkouts, changeAgo(r.ScannedAt, now), with)
	if len(scan.Hygiene) == 0 || string(scan.Hygiene) == "null" {
		r.Detail += fmt.Sprintf("; reminders off ([hygiene] is not in %s)", scan.RulesFile)
	}
	if age := now.Sub(info.ModTime()); age >= hygieneStale {
		r.Attention = append(r.Attention, attentionItem("hygiene", device, "scan-old", "info",
			fmt.Sprintf("%s: its checkouts were last scanned %s", device, changeAgo(r.ScannedAt, now)), "",
			hygieneScanFix+" (lmice attention schedule on -y scans every hour)"))
	}
	return r
}

// hygieneItems: per checkout one warning with its reminders, one for a
// remote its rule forbids and a critical one for possible personal data in
// remote history; per device one for open pull requests that could not be asked
// and one per host whose fetches are refused. The IDs are the Linux
// Attention's (guard_device_items).
func hygieneItems(device, command string, scan hygieneScan) []AttentionItem {
	var items []AttentionItem
	var unknown *AttentionItem
	for _, c := range scan.Checkouts {
		if c.State != "ok" {
			continue
		}
		repo := cmp.Or(c.Repository, c.Path)
		name := repo
		if i := strings.LastIndexAny(strings.TrimRight(repo, `/\`), `/\`); i >= 0 {
			name = strings.TrimRight(repo, `/\`)[i+1:]
		}
		subject := device + ":" + repo
		if len(c.Forbidden) > 0 {
			var urls []string
			for _, f := range c.Forbidden {
				urls = append(urls, f.Name+" "+cmp.Or(deref(f.URL), "(no URL)"))
			}
			items = append(items, attentionItem("guard", subject, "remote", "warn",
				fmt.Sprintf("%s: %s has a remote its rule does not allow", device, name),
				fmt.Sprintf("%s -> %s: a push there is refused", repo, strings.Join(urls, ", ")),
				fmt.Sprintf("point that remote elsewhere (git -C %s remote -v) or change the rule in %s", repo, scan.RulesFile)))
		}
		if n := len(c.PushedFindings); n > 0 {
			var places []string
			for _, f := range c.PushedFindings[:min(5, n)] {
				places = append(places, fmt.Sprintf("%s %s %s %s", f.Commit, f.Place, f.Kind, f.Shown))
			}
			items = append(items, attentionItem("guard", subject, "leaked", "critical",
				fmt.Sprintf("%s: possible personal data in remote history of %s (%d scan match(es))", device, name, n),
				strings.Join(places, "; "),
				fmt.Sprintf("%s rules scan %s --since %s names each; review the matches and where the history is available", command, repo, scan.Since)))
		}
		if c.Hygiene == nil {
			continue
		}
		h := c.Hygiene
		var kinds, texts, fixes []string
		count := map[string]int{}
		for _, rm := range h.Reminders {
			if rm.Kind == "pull-requests-unknown" {
				if unknown == nil {
					it := attentionItem("hygiene", device, rm.Kind, "warn", device+": open pull requests are unknown", rm.Text, rm.Fix)
					unknown = &it
				}
				continue
			}
			if count[rm.Kind] == 0 {
				kinds = append(kinds, rm.Kind)
			}
			count[rm.Kind]++
			texts = append(texts, rm.Text)
			if len(fixes) < 2 && !slices.Contains(fixes, rm.Fix) {
				fixes = append(fixes, rm.Fix)
			}
		}
		if len(kinds) == 0 {
			continue
		}
		var said []string
		for _, k := range kinds {
			n := count[k]
			switch k {
			case "dirty":
				said = append(said, fmt.Sprintf("%d changed", h.Changed))
			case "behind":
				said = append(said, fmt.Sprintf("%d behind", h.Behind))
			case "unpushed":
				// The reminder is about the commits from before today.
				said = append(said, fmt.Sprintf("%d unpushed", orCount(h.UnpushedBeforeToday, h.Unpushed)))
			case "branch":
				said = append(said, fmt.Sprintf("%d branch(es) not merged", n))
			case "pull-request":
				said = append(said, fmt.Sprintf("%d open pull request(s)", n))
			default:
				said = append(said, fmt.Sprintf("%d %s", n, k))
			}
		}
		items = append(items, attentionItem("hygiene", subject, "dishes", "warn",
			fmt.Sprintf("%s: %s: %s", device, name, strings.Join(said, ", ")),
			strings.Join(texts, "; "), strings.Join(fixes, "; ")))
	}
	if unknown != nil {
		items = append(items, *unknown)
	}
	for _, f := range scan.FetchRefused {
		detail := fmt.Sprintf("%d checkout(s) judged on refs as old as their last good fetch; git said: %s", f.Checkouts, f.Error)
		if f.Since != nil {
			detail = fmt.Sprintf("%d checkout(s) judged on refs from %s; git said: %s", f.Checkouts, time.Unix(*f.Since, 0).Format("2006-01-02 15:04"), f.Error)
		}
		items = append(items, attentionItem("hygiene", device, "fetch-refused:"+f.Host, "warn",
			fmt.Sprintf("%s: fetches from %s are refused for want of a login", device, f.Host), detail,
			fmt.Sprintf("give git a login for %s that needs no prompt, then fetch once (lmice checkouts)", f.Host)))
	}
	return items
}

func orCount(n, otherwise int) int {
	if n > 0 {
		return n
	}
	return otherwise
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func hygieneText(r HygieneReport) string {
	var b strings.Builder
	b.WriteString(r.Detail + "\n")
	for _, it := range r.Attention {
		fmt.Fprintf(&b, "  %-8s %s\n", it.Severity, it.Title)
		if it.Detail != "" {
			fmt.Fprintf(&b, "           %s\n", it.Detail)
		}
		if it.Fix != "" {
			fmt.Fprintf(&b, "           fix: %s\n", it.Fix)
		}
	}
	return b.String()
}

// hygieneAttention is Attention's reading of lmice checkouts hygiene.
func hygieneAttention(raw []byte) ([]AttentionItem, string, error) {
	var r HygieneReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	return r.Attention, r.Detail, nil
}
