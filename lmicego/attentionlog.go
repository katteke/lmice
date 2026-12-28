package main

// lmice attention log: Attention's logbook. Its regular run (lmice
// attention notify, every 30 minutes on the device that watches the fleet)
// writes one line for every item that appeared or was resolved, at any
// severity, into ~/.local/state/linuxmice/attention-events.jsonl there, and
// keeps every line; the nightly backup holds it with the rest of lmice's
// state. Only imminent danger reaches a phone (ADR 0115's addendum,
// internal/attention/danger.go); everything else, critical included, is on record
// here, in one central logbook. The rest of lmice
// attention is lmice's own (crates/lmice), which hands `log` over.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const attentionLogFile = ".local/state/linuxmice/attention-events.jsonl"

const attentionLogOptions = "Options: WORD (only entries whose title or id holds it, e.g. a device's name), --since 7d (Nh, Nd, Nw, a date YYYY-MM-DD, or all; 7d by default), --severity S (info, warn or critical: that and above), -o json\n"

type attentionEvent = attention.Event

type attentionLogReport struct {
	Schema   string           `json:"schema_version"`
	Device   string           `json:"device"`
	File     string           `json:"file"`
	Since    string           `json:"since"`
	Severity string           `json:"severity"`
	Word     string           `json:"word,omitempty"`
	Begins   int64            `json:"begins,omitempty"`
	Total    int              `json:"total"`
	Events   []attentionEvent `json:"events"`
}

var attentionRank = map[string]int{"info": 0, "warn": 1, "critical": 2}

var attentionSincePattern = regexp.MustCompile(`^([0-9]{1,5})([hdw])$`)

// attentionSince is the oldest moment --since keeps (0 for all).
func attentionSince(value string, now time.Time) (int64, error) {
	if value == "all" {
		return 0, nil
	}
	if m := attentionSincePattern.FindStringSubmatch(value); m != nil {
		n, _ := strconv.Atoi(m[1])
		unit := map[string]time.Duration{"h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
		return now.Add(-time.Duration(n) * unit).Unix(), nil
	}
	if day, err := time.ParseInLocation("2006-01-02", value, time.Local); err == nil {
		return day.Unix(), nil
	}
	return 0, cli.UsageError(fmt.Sprintf("lmice attention log: --since %q: Nh, Nd, Nw (7d), a date YYYY-MM-DD, or all", value))
}

// runAttention is the part of `lmice attention` written in Go: `log`.
func runAttention(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 || opts.Rest[0] != "log" {
		return cli.UsageError("lmice-go attention: only `attention log` is written in Go; the rest of lmice attention is lmice's (lmice help attention)")
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice attention log reads this device's logbook, kept where Attention's regular run is (the device that watches the fleet): lmice fleet exec D -- lmice attention log")
	}
	since, severity, word := "7d", "info", ""
	words := opts.Rest[1:]
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case (w == "--since" || w == "--severity") && i+1 < len(words):
			i++
			if w == "--since" {
				since = words[i]
			} else {
				severity = words[i]
			}
		case strings.HasPrefix(w, "-"):
			return cli.UsageError(fmt.Sprintf("lmice attention log: unexpected %q (lmice attention log [WORD] [--since 7d] [--severity warn])", w))
		case word == "":
			word = w
		default:
			return cli.UsageError(fmt.Sprintf("lmice attention log: one WORD only, %q and %q given", word, w))
		}
	}
	if _, ok := attentionRank[severity]; !ok {
		return cli.UsageError(fmt.Sprintf("lmice attention log: --severity %q: info, warn or critical", severity))
	}
	if len(word) > 200 {
		return cli.UsageError("lmice attention log: WORD is longer than 200 characters")
	}
	from, err := attentionSince(since, time.Now())
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	report := attentionLogReport{Schema: "linuxmice.attention-log.v1", Device: platform.DeviceName(""), File: "~/" + attentionLogFile, Since: since, Severity: severity, Word: word, Events: []attentionEvent{}}
	file, err := os.Open(filepath.Join(home, attentionLogFile))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		defer file.Close()
		lines := bufio.NewScanner(file)
		lines.Buffer(make([]byte, 64*1024), 1024*1024)
		lower := strings.ToLower(word)
		for lines.Scan() {
			var e attentionEvent
			if json.Unmarshal(lines.Bytes(), &e) != nil || e.At == 0 {
				continue
			}
			report.Total++
			if report.Begins == 0 || e.At < report.Begins {
				report.Begins = e.At
			}
			if e.At < from || attentionRank[e.Severity] < attentionRank[severity] {
				continue
			}
			if word != "" && !strings.Contains(strings.ToLower(e.Title), lower) && !strings.Contains(strings.ToLower(e.ID), lower) {
				continue
			}
			report.Events = append(report.Events, e)
		}
		if err := lines.Err(); err != nil {
			return fmt.Errorf("read %s: %w", report.File, err)
		}
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	fmt.Fprint(out, attentionLogText(report))
	return nil
}

func attentionLogText(r attentionLogReport) string {
	var b strings.Builder
	if r.Total == 0 {
		fmt.Fprintf(&b, "%s: Attention's logbook (%s) is empty: its regular run writes it (lmice attention schedule on, on the device that watches the fleet)\n", r.Device, r.File)
		return b.String()
	}
	filter := "since " + r.Since
	if r.Severity != "info" {
		filter += ", " + r.Severity + " and above"
	}
	if r.Word != "" {
		filter += fmt.Sprintf(", holding %q", r.Word)
	}
	fmt.Fprintf(&b, "%s: Attention's logbook, %s: %d of %d entries (it begins %s)\n", r.Device, filter, len(r.Events), r.Total, time.Unix(r.Begins, 0).Format("2006-01-02 15:04"))
	for _, e := range r.Events {
		kind := map[string]string{"new": "appeared", "resolved": "resolved"}[e.Kind]
		if kind == "" {
			kind = e.Kind
		}
		fmt.Fprintf(&b, "  %s  %-8s  %-8s  %s\n", time.Unix(e.At, 0).Format("2006-01-02 15:04"), kind, e.Severity, e.Title)
	}
	return b.String()
}
