package main

// lmice backups: backups pulled from other machines (`lmice backups`,
// `lmice backups pull [NAME]`, `lmice backups schedule on|off`), together
// with `lmice backups verify` (backupsverify.go) and `lmice backups usb`
// (backupsusb.go).
//
// A device keeps copies of backups that live on another machine, pulled over
// SSH with a key the other side limits to reading its backup folder. Only
// the copies worth keeping are fetched; each is checked against its .sha256;
// older copies are pruned to retention (7 daily, 4 weekly, 3 monthly by
// default). Pulls live in ~/.config/linuxmice/backups.toml on the pulling
// device.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	backupsStatusSchema      = "linuxmice.backups.v1"
	backupsSettingsPath      = "~/.config/linuxmice/backups.toml"
	backupsTimer             = "lmice-backups"
	backupsQueryTimeout      = 60 * time.Second
	backupsPullTimeout       = 60 * time.Minute
	backupsStaleSeconds      = uint64(2*86400 + 6*3600)
	backupsDailyStaleSeconds = uint64(30 * 3600)
	backupsUSBSettingsPath   = "~/.config/linuxmice/backups-usb.toml"
	backupsDeviceDataDir     = "~/Backups/device-data"
	backupsKeyRelPath        = ".config/linuxmice/backup-keys/fleet-backups.age"
	backupsStatCopies        = `[ $# -eq 0 ] && exit 0; if stat -c %s . >/dev/null 2>&1; then stat -c 'copy=%n|%s|%Y' -- "$@"; else stat -f 'copy=%N|%z|%m' -- "$@"; fi 2>/dev/null; exit 0`
	backupsAgeHeaderCount    = `awk '/^--- /{done=1; exit} /^-> /{n++} END{if (done) print "recipients=" n+0; else print "recipients=?"}'`
)

// BackupPull is one [[pull]] entry in ~/.config/linuxmice/backups.toml.
type BackupPull struct {
	Name            string
	From            string
	Pattern         string
	To              string
	KeepDaily       int
	KeepWeekly      int
	KeepMonthly     int
	StaleAfterDays  *uint64
	StaleAfterHours *uint64
}

// BackupsPullState is one pull row in BackupsReport.
type BackupsPullState struct {
	Name             string   `json:"name"`
	From             string   `json:"from"`
	To               string   `json:"to"`
	State            string   `json:"state"`
	Copies           int      `json:"copies"`
	Bytes            uint64   `json:"bytes"`
	Newest           *string  `json:"newest"`
	NewestAgeSeconds *uint64  `json:"newest_age_seconds"`
	Retention        string   `json:"retention"`
	Detail           string   `json:"detail"`
	Fetched          []string `json:"fetched"`
	Pruned           []string `json:"pruned"`
	OwnJob           bool     `json:"own_job,omitempty"`
	Recipients       *int     `json:"recipients,omitempty"`
}

// BackupsReport is `lmice backups -o json` and `lmice backups pull -o json`.
type BackupsReport struct {
	SchemaVersion string             `json:"schema_version"`
	Device        string             `json:"device"`
	Status        string             `json:"status"`
	Detail        string             `json:"detail"`
	Scheduled     bool               `json:"scheduled"`
	Pulls         []BackupsPullState `json:"pulls"`
	Export        *BackupsPullState  `json:"export,omitempty"`
	USB           any                `json:"usb,omitempty"`
}

type backupCopy struct {
	Name  string
	Bytes uint64
	Mtime uint64
}

// Replaced by tests so they never reach SSH, systemd, or the network.
var (
	backupsNowFunc           = func() uint64 { return uint64(time.Now().Unix()) }
	backupsRunFunc           = backupsRunOn
	backupsRunSplitFunc      = backupsRunOnSplit
	backupsReadServersFunc   = readServers
	backupsSSHHostFunc       = backupsSSHHost
	backupsFleetSettingsFunc = backupsLoadFleetSettings
	backupsPullDeviceDataFn  = backupsPullDeviceData
)

type backupsFleetInfo struct {
	ReleaseHost     string
	Backups         string
	BackupPattern   string
	UploadLimitKBps uint64
}

func backupsLoadFleetSettings() backupsFleetInfo {
	info := backupsFleetInfo{
		BackupPattern:   fleetfile.DefaultBackupPattern,
		UploadLimitKBps: 1000,
	}
	if loaded, err := loadFleetFile(); err == nil {
		f := loaded.File.Fleet
		info.ReleaseHost = f.ReleaseHost
		info.Backups = f.Backups
		if f.BackupPattern != "" {
			info.BackupPattern = f.BackupPattern
		}
		if f.UploadLimitKBps != nil {
			info.UploadLimitKBps = *f.UploadLimitKBps
		}
		return info
	}
	s := fleetSettings()
	info.ReleaseHost = s["release_host"]
	info.Backups = s["backups"]
	if s["backup_pattern"] != "" {
		info.BackupPattern = s["backup_pattern"]
	}
	return info
}

func backupsRunOn(config, device, script string, timeout time.Duration) (ok bool, output string, err error) {
	ok, stdout, stderr, err := backupsRunOnSplit(config, device, script, timeout)
	if err != nil {
		return false, "", err
	}
	return ok, stdout + stderr, nil
}

func backupsRunOnSplit(config, device, script string, timeout time.Duration) (ok bool, stdout, stderr string, err error) {
	this := platform.DeviceName("")
	if loadedThis, machines, lerr := loadMachinesFrom(config); lerr == nil {
		this = loadedThis
		if m, ferr := findMachine(machines, device); ferr == nil {
			if m.ID != this && m.Offline != "" {
				return false, "", "", errors.New(m.Offline)
			}
			argv := []string{"sh", "-c", script}
			if m.ID != this {
				argv = []string{"sh -c " + shellQuote(script)}
			}
			r := runOn(m, this, argv, "", timeout)
			if r.TimedOut {
				return false, "", "", fmt.Errorf("timed out after %s", timeout)
			}
			if !r.Started && r.Err != nil {
				return false, "", "", r.Err
			}
			if m.ID != this && r.Code == 255 {
				detail := strings.TrimSpace(r.Stderr)
				if detail == "" && r.Err != nil {
					detail = r.Err.Error()
				}
				return false, "", "", errors.New(detail)
			}
			return r.Code == 0, r.Stdout, r.Stderr, nil
		}
	}
	if device != this {
		return false, "", "", fmt.Errorf("device %s is not in the fleet file", device)
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	rerr := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return false, "", "", fmt.Errorf("timed out after %s", timeout)
	}
	if rerr != nil {
		var exitErr *exec.ExitError
		if errors.As(rerr, &exitErr) {
			return false, outBuf.String(), errBuf.String(), nil
		}
		return false, "", "", rerr
	}
	return true, outBuf.String(), errBuf.String(), nil
}

func backupsStaleAfter(pull BackupPull) uint64 {
	if pull.StaleAfterHours != nil {
		return *pull.StaleAfterHours * 3600
	}
	if pull.StaleAfterDays != nil {
		return *pull.StaleAfterDays * 86400
	}
	return backupsStaleSeconds
}

func backupsSpanWords(seconds uint64) string {
	if seconds%86400 == 0 {
		return fmt.Sprintf("%d days", seconds/86400)
	}
	return fmt.Sprintf("%d hours", seconds/3600)
}

func backupsValidatePull(pull BackupPull) error {
	plain := func(s string) bool {
		if s == "" {
			return false
		}
		for i := 0; i < len(s); i++ {
			b := s[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-') {
				return false
			}
		}
		return true
	}
	if !plain(pull.Name) || !plain(pull.From) {
		return fmt.Errorf("backup pull %q: name and from are plain words", pull.Name)
	}
	patOK := pull.Pattern != "" && !strings.Contains(pull.Pattern, "/")
	for i := 0; patOK && i < len(pull.Pattern); i++ {
		b := pull.Pattern[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-' || b == '*') {
			patOK = false
		}
	}
	if !patOK {
		return fmt.Errorf("backup pull %s: pattern is a file name with *", pull.Name)
	}
	if !strings.HasPrefix(pull.To, "~/") || strings.Contains(pull.To, "..") || strings.Contains(pull.To, "'") {
		return fmt.Errorf("backup pull %s: to must be a folder under ~/", pull.Name)
	}
	if pull.StaleAfterDays != nil && pull.StaleAfterHours != nil {
		return fmt.Errorf("backup pull %s: set stale_after_days or stale_after_hours, not both", pull.Name)
	}
	if pull.KeepDaily+pull.KeepWeekly+pull.KeepMonthly == 0 {
		return fmt.Errorf("backup pull %s: keep at least one copy", pull.Name)
	}
	return nil
}

func backupsParseSettings(text string) ([]BackupPull, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, err
	}
	type rawPull struct {
		Name            string  `toml:"name"`
		From            string  `toml:"from"`
		Pattern         string  `toml:"pattern"`
		To              string  `toml:"to"`
		KeepDaily       *int    `toml:"keep_daily"`
		KeepWeekly      *int    `toml:"keep_weekly"`
		KeepMonthly     *int    `toml:"keep_monthly"`
		StaleAfterDays  *uint64 `toml:"stale_after_days"`
		StaleAfterHours *uint64 `toml:"stale_after_hours"`
	}
	var cfg struct {
		Pull   []rawPull        `toml:"pull"`
		Verify []map[string]any `toml:"verify"`
	}
	unknown, err := toml.Decode(doc, &cfg)
	if err != nil {
		return nil, err
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown field %q", unknown[0])
	}
	pulls := make([]BackupPull, 0, len(cfg.Pull))
	for _, rp := range cfg.Pull {
		p := BackupPull{
			Name:            rp.Name,
			From:            rp.From,
			Pattern:         rp.Pattern,
			To:              rp.To,
			KeepDaily:       7,
			KeepWeekly:      4,
			KeepMonthly:     3,
			StaleAfterDays:  rp.StaleAfterDays,
			StaleAfterHours: rp.StaleAfterHours,
		}
		if rp.KeepDaily != nil {
			if *rp.KeepDaily < 0 {
				return nil, errors.New("pull.keep_daily must be a non-negative integer")
			}
			p.KeepDaily = *rp.KeepDaily
		}
		if rp.KeepWeekly != nil {
			if *rp.KeepWeekly < 0 {
				return nil, errors.New("pull.keep_weekly must be a non-negative integer")
			}
			p.KeepWeekly = *rp.KeepWeekly
		}
		if rp.KeepMonthly != nil {
			if *rp.KeepMonthly < 0 {
				return nil, errors.New("pull.keep_monthly must be a non-negative integer")
			}
			p.KeepMonthly = *rp.KeepMonthly
		}
		if err := backupsValidatePull(p); err != nil {
			return nil, err
		}
		pulls = append(pulls, p)
	}
	return pulls, nil
}

func backupsLoadPulls(config, device string) ([]BackupPull, error) {
	script := fmt.Sprintf(`f=%s; if [ -r "$f" ]; then echo LMICE_BACKUPS; cat "$f"; fi`, remoteHomePath(backupsSettingsPath))
	_, output, err := backupsRunFunc(config, device, script, backupsQueryTimeout)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", device, err)
	}
	_, text, ok := strings.Cut(output, "LMICE_BACKUPS\n")
	if !ok {
		return nil, nil
	}
	pulls, err := backupsParseSettings(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", device, backupsSettingsPath, err)
	}
	return pulls, nil
}

// backupsMatches matches a glob pattern with `*` against name.
func backupsMatches(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	first, last := parts[0], parts[len(parts)-1]
	if !strings.HasPrefix(name, first) || !strings.HasSuffix(name, last) || len(name) < len(first)+len(last) {
		return false
	}
	rest := name[len(first) : len(name)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		idx := strings.Index(rest, part)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(part):]
	}
	return true
}

type backupCivilDate struct {
	Year  int
	Month int
	Day   int
}

func backupsNameDate(name string) (backupCivilDate, bool) {
	if len(name) < 8 {
		return backupCivilDate{}, false
	}
	for start := 0; start <= len(name)-8; start++ {
		sub := name[start : start+8]
		allDigits := true
		for i := 0; i < 8; i++ {
			if sub[i] < '0' || sub[i] > '9' {
				allDigits = false
				break
			}
		}
		if !allDigits {
			continue
		}
		year, _ := strconv.Atoi(sub[0:4])
		month, _ := strconv.Atoi(sub[4:6])
		day, _ := strconv.Atoi(sub[6:8])
		if year >= 2000 && year < 2200 && month >= 1 && month <= 12 && day >= 1 && day <= 31 {
			return backupCivilDate{Year: year, Month: month, Day: day}, true
		}
	}
	return backupCivilDate{}, false
}

func floorDiv(a, b int64) int64 {
	q := a / b
	r := a % b
	if r < 0 {
		q--
	}
	return q
}

func backupsCivilDays(y, m, d int) int64 {
	yy := int64(y)
	if m <= 2 {
		yy--
	}
	era := floorDiv(yy, 400)
	yoe := yy - era*400
	mm := int64(m)
	var mAdj int64
	if mm > 2 {
		mAdj = mm - 3
	} else {
		mAdj = mm + 9
	}
	doy := (153*mAdj+2)/5 + int64(d) - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

func backupsKeep(names []string, pull BackupPull) map[string]bool {
	type datedItem struct {
		date backupCivilDate
		name string
	}
	var dated []datedItem
	for _, n := range names {
		if d, ok := backupsNameDate(n); ok {
			dated = append(dated, datedItem{date: d, name: n})
		}
	}
	sort.Slice(dated, func(i, j int) bool {
		a, b := dated[i], dated[j]
		if a.date.Year != b.date.Year {
			return a.date.Year > b.date.Year
		}
		if a.date.Month != b.date.Month {
			return a.date.Month > b.date.Month
		}
		if a.date.Day != b.date.Day {
			return a.date.Day > b.date.Day
		}
		return a.name > b.name
	})
	kept := map[string]bool{}
	take := func(count int, bucket func(backupCivilDate) int64) {
		seen := map[int64]bool{}
		for _, item := range dated {
			if len(seen) >= count {
				break
			}
			b := bucket(item.date)
			if !seen[b] {
				seen[b] = true
				kept[item.name] = true
			}
		}
	}
	take(pull.KeepDaily, func(d backupCivilDate) int64 { return backupsCivilDays(d.Year, d.Month, d.Day) })
	take(pull.KeepWeekly, func(d backupCivilDate) int64 { return floorDiv(backupsCivilDays(d.Year, d.Month, d.Day)+3, 7) })
	take(pull.KeepMonthly, func(d backupCivilDate) int64 { return int64(d.Year)*12 + int64(d.Month) })
	if len(dated) == 0 && len(names) > 0 {
		sorted := append([]string{}, names...)
		sort.Strings(sorted)
		kept[sorted[len(sorted)-1]] = true
	}
	return kept
}

func backupsParseCopies(output, pattern string) ([]backupCopy, bool) {
	hasFolder := false
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSuffix(line, "\r") == "folder=1" {
			hasFolder = true
			break
		}
	}
	if !hasFolder {
		return nil, false
	}
	copies := []backupCopy{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		val, ok := strings.CutPrefix(line, "copy=")
		if !ok {
			continue
		}
		parts := strings.Split(val, "|")
		if len(parts) < 3 {
			continue
		}
		size, err1 := strconv.ParseUint(parts[1], 10, 64)
		mtime, err2 := strconv.ParseUint(parts[2], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if backupsMatches(pattern, parts[0]) {
			copies = append(copies, backupCopy{Name: parts[0], Bytes: size, Mtime: mtime})
		}
	}
	return copies, true
}

func backupsFolderCopies(config, device, to, pattern string) ([]backupCopy, bool, error) {
	script := fmt.Sprintf(`d=%s; [ -d "$d" ] || exit 0; echo folder=1; cd "$d"; set --; for f in *; do [ -f "$f" ] || continue; case "$f" in *.sha256) continue;; esac; set -- "$@" "$f"; done; %s`,
		remoteHomePath(to), backupsStatCopies)
	_, output, err := backupsRunFunc(config, device, script, backupsQueryTimeout)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %v", device, err)
	}
	copies, ok := backupsParseCopies(output, pattern)
	return copies, ok, nil
}

func backupsLocalCopies(config, device string, pull BackupPull) ([]backupCopy, error) {
	copies, ok, err := backupsFolderCopies(config, device, pull.To, pull.Pattern)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return copies, nil
}

func backupsCopyNewer(a, b backupCopy) bool {
	ad, aok := backupsNameDate(a.Name)
	bd, bok := backupsNameDate(b.Name)
	if aok != bok {
		return aok
	}
	if aok && bok {
		if ad.Year != bd.Year {
			return ad.Year > bd.Year
		}
		if ad.Month != bd.Month {
			return ad.Month > bd.Month
		}
		if ad.Day != bd.Day {
			return ad.Day > bd.Day
		}
	}
	return a.Mtime > b.Mtime
}

func backupsStateOf(pull BackupPull, copies []backupCopy) BackupsPullState {
	var newest *backupCopy
	var total uint64
	for i := range copies {
		c := copies[i]
		total += c.Bytes
		if newest == nil || backupsCopyNewer(c, *newest) {
			cp := c
			newest = &cp
		}
	}
	now := backupsNowFunc()
	var newestName *string
	var age *uint64
	if newest != nil {
		n := newest.Name
		newestName = &n
		var a uint64
		if now > newest.Mtime {
			a = now - newest.Mtime
		}
		age = &a
	}
	staleAfter := backupsStaleAfter(pull)
	state := "ok"
	detail := ""
	switch {
	case age == nil:
		state = "empty"
		detail = "no copies yet; run `lmice backups pull`"
	case staleAfter > 0 && *age > staleAfter:
		state = "stale"
		detail = fmt.Sprintf("the newest copy is more than %s old", backupsSpanWords(staleAfter))
	}
	return BackupsPullState{
		Name:             pull.Name,
		From:             pull.From,
		To:               pull.To,
		State:            state,
		Copies:           len(copies),
		Bytes:            total,
		Newest:           newestName,
		NewestAgeSeconds: age,
		Retention:        fmt.Sprintf("%d daily, %d weekly, %d monthly", pull.KeepDaily, pull.KeepWeekly, pull.KeepMonthly),
		Detail:           detail,
		Fetched:          []string{},
		Pruned:           []string{},
	}
}

func backupsFleetCopyState(device string, info backupsFleetInfo, host string, copies []backupCopy) BackupsPullState {
	pull := BackupPull{
		Name:    host + "-nightly",
		From:    host,
		Pattern: info.BackupPattern,
		To:      info.Backups,
	}
	st := backupsStateOf(pull, copies)
	st.Retention = "what its own job keeps"
	st.OwnJob = true
	what := fmt.Sprintf("%s's nightly backup ([fleet] backups in the fleet file), copied here by %s's own job, not lmice backups pull", host, device)
	switch st.State {
	case "empty":
		st.Detail = what + ": no copy yet"
	case "stale":
		st.Detail = fmt.Sprintf("%s: the newest copy is more than %d days old; while %s is off that is expected, and once it is on its job copies the newest", what, backupsStaleSeconds/86400, device)
	default:
		st.Detail = what
	}
	return st
}

func backupsFleetCopy(config, device string, info backupsFleetInfo, host string, pulls []BackupPull) *BackupsPullState {
	if info.Backups == "" || device == host {
		return nil
	}
	for _, p := range pulls {
		if p.To == info.Backups {
			return nil
		}
	}
	copies, ok, err := backupsFolderCopies(config, device, info.Backups, info.BackupPattern)
	if err != nil || !ok {
		return nil
	}
	st := backupsFleetCopyState(device, info, host, copies)
	return &st
}

func backupsParseOutgoing(text string) (from, pattern string, ok bool) {
	p := toml.NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		if p.Peek() == '[' {
			if _, err := p.Header(); err != nil {
				return "", "", false
			}
			continue
		}
		key, val, err := p.KeyValue()
		if err != nil {
			return "", "", false
		}
		if s, isStr := val.(string); isStr {
			switch key {
			case "from":
				from = s
			case "pattern":
				pattern = s
			}
		}
	}
	return from, pattern, from != "" && pattern != ""
}

func backupsOutgoingSource(config, device string) (string, string, bool) {
	script := fmt.Sprintf(`f=%s; if [ -r "$f" ]; then echo LMICE_BACKUPS; cat "$f"; fi`, remoteHomePath(backupsUSBSettingsPath))
	_, output, err := backupsRunFunc(config, device, script, backupsQueryTimeout)
	if err != nil {
		return "", "", false
	}
	_, text, ok := strings.Cut(output, "LMICE_BACKUPS\n")
	if !ok {
		return "", "", false
	}
	return backupsParseOutgoing(text)
}

func backupsRecipientsScript(folder, name string) string {
	return fmt.Sprintf("head -c 16384 -- %s | %s", remoteHomePath(folder+"/"+name), backupsAgeHeaderCount)
}

func backupsParseRecipients(output string) *int {
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if val, ok := strings.CutPrefix(line, "recipients="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 0 {
				return &n
			}
		}
	}
	return nil
}

func backupsRecipientsOf(config, device, folder, name string) *int {
	_, output, err := backupsRunFunc(config, device, backupsRecipientsScript(folder, name), backupsQueryTimeout)
	if err != nil {
		return nil
	}
	return backupsParseRecipients(output)
}

func backupsExportState(config, device, folder, pattern string) BackupsPullState {
	copies, _, _ := backupsFolderCopies(config, device, folder, pattern)
	hours := backupsDailyStaleSeconds / 3600
	pull := BackupPull{
		Name:            "outgoing-export",
		From:            device,
		Pattern:         pattern,
		To:              folder,
		StaleAfterHours: &hours,
	}
	st := backupsStateOf(pull, copies)
	st.Retention = "the newest export only (its own job)"
	if st.Newest != nil {
		st.Recipients = backupsRecipientsOf(config, device, folder, *st.Newest)
	}
	recText := "its recipients were not read"
	if st.Recipients != nil {
		recText = fmt.Sprintf("encrypted to %d recipient(s), read from the age header without the key", *st.Recipients)
	}
	switch st.State {
	case "empty":
		st.Detail = fmt.Sprintf("no %s in %s: the nightly export is not written", pattern, folder)
	case "stale":
		st.Detail = fmt.Sprintf("the newest export is more than %s old; %s", backupsSpanWords(backupsDailyStaleSeconds), recText)
	default:
		st.Detail = fmt.Sprintf("the nightly export the USB copy reads; %s", recText)
	}
	return st
}

func backupsDeviceDataRows(output string) []BackupsPullState {
	by := map[string][]backupCopy{}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		val, ok := strings.CutPrefix(line, "copy=")
		if !ok {
			continue
		}
		parts := strings.Split(val, "|")
		if len(parts) < 3 {
			continue
		}
		dev, name, ok := strings.Cut(parts[0], "/")
		if !ok {
			continue
		}
		size, err1 := strconv.ParseUint(parts[1], 10, 64)
		mtime, err2 := strconv.ParseUint(parts[2], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		by[dev] = append(by[dev], backupCopy{Name: name, Bytes: size, Mtime: mtime})
	}
	devs := make([]string, 0, len(by))
	for dev := range by {
		devs = append(devs, dev)
	}
	sort.Strings(devs)
	zero := uint64(0)
	out := make([]BackupsPullState, 0, len(devs))
	for _, dev := range devs {
		pull := BackupPull{
			Name:           "device-data-" + dev,
			From:           dev,
			Pattern:        "*.tar.gz.age",
			To:             backupsDeviceDataDir + "/" + dev,
			StaleAfterDays: &zero,
		}
		st := backupsStateOf(pull, by[dev])
		st.Retention = "lmice space data save's backups; the machine with the backup key keeps the newest 2 (lmice space data pull)"
		st.Detail = fmt.Sprintf("%s's data that no rebuild brings back, encrypted to the backup key (lmice space data save -d %s; lmice space data restore -d NEW --from %s puts it back)", dev, dev, dev)
		out = append(out, st)
	}
	return out
}

func backupsDeviceData(config, device string) []BackupsPullState {
	script := fmt.Sprintf(`d=%s; [ -d "$d" ] || exit 0; cd "$d" || exit 0; set --; for f in */*.tar.gz.age; do [ -f "$f" ] || continue; set -- "$@" "$f"; done; %s`,
		remoteHomePath(backupsDeviceDataDir), backupsStatCopies)
	_, output, err := backupsRunFunc(config, device, script, backupsQueryTimeout)
	if err != nil {
		return nil
	}
	return backupsDeviceDataRows(output)
}

func backupsPullDeviceData() *BackupsPullState {
	home := fleetHome()
	if home == "" {
		return nil
	}
	keyPath := filepath.Join(home, backupsKeyRelPath)
	if info, err := os.Stat(keyPath); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	zero := uint64(0)
	pull := BackupPull{
		Name:           "device-data",
		From:           backupsFleetSettingsFunc().ReleaseHost,
		Pattern:        "*.tar.gz.age",
		To:             backupsDeviceDataDir,
		StaleAfterDays: &zero,
	}
	st := backupsStateOf(pull, nil)
	st.Retention = "the newest 2 of each device"
	var buf bytes.Buffer
	err := runSpaceDataPull(cli.Options{Yes: true, JSON: true}, &buf, nil)
	if err != nil {
		st.State = "failed"
		st.Detail = fmt.Sprintf("lmice space data pull: %v", err)
		return &st
	}
	var ans struct {
		Fetched []string `json:"fetched"`
		Pruned  []string `json:"pruned"`
		Kept    []any    `json:"kept"`
		Failed  []string `json:"failed"`
	}
	if jerr := json.Unmarshal(buf.Bytes(), &ans); jerr != nil {
		st.State = "failed"
		st.Detail = fmt.Sprintf("lmice space data pull: %v", jerr)
		return &st
	}
	if ans.Fetched != nil {
		st.Fetched = ans.Fetched
	}
	if ans.Pruned != nil {
		st.Pruned = ans.Pruned
	}
	st.Copies = len(ans.Kept)
	if len(ans.Failed) == 0 {
		st.State = "pulled"
		st.Detail = "the device data backups (lmice space data pull)"
	} else {
		st.State = "failed"
		st.Detail = strings.Join(ans.Failed, "; ")
	}
	return &st
}

func backupsUSBStatus(config, device string) any {
	if device == platform.DeviceName("") {
		home := fleetHome()
		if home == "" {
			return nil
		}
		if _, err := os.Stat(filepath.Join(home, ".config", "linuxmice", "backups-usb.toml")); err != nil {
			return nil
		}
		st := usbStatus(home, time.Unix(int64(backupsNowFunc()), 0))
		return st
	}
	script := `[ -r "$HOME/.config/linuxmice/backups-usb.toml" ] || exit 0
g="$HOME/.local/bin/lmice-go"; [ -x "$g" ] || g=$(command -v lmice-go) || exit 0
"$g" backups usb status -o json`
	_, stdout, _, err := backupsRunSplitFunc(config, device, script, backupsQueryTimeout)
	if err != nil {
		return nil
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &v); err != nil {
		return nil
	}
	if _, has := v["schema_version"]; !has {
		return nil
	}
	return v
}

func backupsTimerScript() string {
	return fmt.Sprintf(`export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user is-enabled %s.timer 2>/dev/null | grep -qx enabled && echo scheduled=1`, backupsTimer)
}

func backupsSSHHost(alias string) string {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return ""
	}
	out, err := exec.Command("ssh", "-G", alias).Output()
	if err != nil {
		return ""
	}
	hostname, port := "", ""
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "hostname "); ok && hostname == "" {
			hostname = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := strings.CutPrefix(line, "port "); ok && port == "" {
			port = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if hostname == "" {
		return ""
	}
	return hostname + ":" + port
}

func backupsPullsOfServer(config, server, here string) []BackupPull {
	servers, err := backupsReadServersFunc()
	if err != nil {
		return nil
	}
	alias := ""
	for _, s := range servers {
		if s.Name == server {
			alias = s.SSH
			break
		}
	}
	if alias == "" {
		return nil
	}
	pulls, err := backupsLoadPulls(config, here)
	if err != nil {
		return nil
	}
	target := backupsSSHHostFunc(alias)
	var out []BackupPull
	for _, p := range pulls {
		if p.From == alias || p.From == server || (target != "" && backupsSSHHostFunc(p.From) == target) {
			out = append(out, p)
		}
	}
	return out
}

func backupsStatus(config, device string) BackupsReport {
	if device == "" {
		device = platform.DeviceName("")
	}
	report := BackupsReport{
		SchemaVersion: backupsStatusSchema,
		Device:        device,
		Status:        "ok",
		Pulls:         []BackupsPullState{},
	}
	report.USB = backupsUSBStatus(config, device)
	pulls, err := backupsLoadPulls(config, device)
	if err != nil {
		report.Status = "error"
		report.Detail = err.Error()
		return report
	}
	if _, out, rerr := backupsRunFunc(config, device, backupsTimerScript(), backupsQueryTimeout); rerr == nil && strings.Contains(out, "scheduled=1") {
		report.Scheduled = true
	}
	for _, p := range pulls {
		copies, _ := backupsLocalCopies(config, device, p)
		report.Pulls = append(report.Pulls, backupsStateOf(p, copies))
	}
	info := backupsFleetSettingsFunc()
	own := backupsFleetCopy(config, device, info, info.ReleaseHost, pulls)
	ownJob := own != nil
	if own != nil {
		report.Pulls = append(report.Pulls, *own)
	}
	report.Pulls = append(report.Pulls, backupsDeviceData(config, device)...)
	if folder, pattern, ok := backupsOutgoingSource(config, device); ok {
		exp := backupsExportState(config, device, folder, pattern)
		report.Export = &exp
	}
	here := platform.DeviceName("")
	var pulled []BackupPull
	if len(pulls) == 0 && device != here {
		pulled = backupsPullsOfServer(config, device, here)
	}
	for _, p := range pulled {
		copies, _ := backupsLocalCopies(config, here, p)
		st := backupsStateOf(p, copies)
		if st.Detail == "" {
			st.Detail = "pulled by " + here
		} else {
			st.Detail = "pulled by " + here + "; " + st.Detail
		}
		report.Pulls = append(report.Pulls, st)
	}
	if len(pulled) > 0 {
		report.Scheduled = false
		if _, out, rerr := backupsRunFunc(config, here, backupsTimerScript(), backupsQueryTimeout); rerr == nil && strings.Contains(out, "scheduled=1") {
			report.Scheduled = true
		}
	}
	switch {
	case len(pulled) > 0:
		sched := "not scheduled (lmice backups schedule on, on that device)"
		if report.Scheduled {
			sched = "pulled daily"
		}
		report.Detail = fmt.Sprintf("%s pulls nothing itself; %s pulls its backups: %d pull(s), %s", device, here, len(pulled), sched)
	case len(pulls) == 0 && ownJob:
		report.Detail = fmt.Sprintf("%s's nightly backup is copied here by %s's own job; no lmice backup pulls (%s)", info.ReleaseHost, device, backupsSettingsPath)
	case len(pulls) == 0:
		report.Detail = fmt.Sprintf("no backup pulls set up on %s (%s)", device, backupsSettingsPath)
	default:
		sched := "not scheduled (lmice backups schedule on)"
		if report.Scheduled {
			sched = "pulled daily"
		}
		report.Detail = fmt.Sprintf("%d pull(s); %s", len(pulls), sched)
	}
	return report
}

// backupsAddressRefusal checks whether an SSH target/alias names a device with
// data = "local" (matching crates/lmice data_boundary::address).
func backupsAddressRefusal(config, address string) string {
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return ""
	}
	hostOf := func(text string) string {
		if idx := strings.LastIndex(text, "@"); idx >= 0 {
			return text[idx+1:]
		}
		return text
	}
	wanted := hostOf(address)
	for _, m := range machines {
		if m.Data != dataLocal {
			continue
		}
		if m.ID == wanted {
			return dataRefusal(dataMoves, "backups pull", m.ID, false)
		}
		if len(m.SSH) > 0 && hostOf(m.SSH[len(m.SSH)-1]) == wanted {
			return dataRefusal(dataMoves, "backups pull", m.ID, false)
		}
		_ = this
	}
	return ""
}

func backupsPullOne(config, device string, pull BackupPull) BackupsPullState {
	failed := func(detail string) BackupsPullState {
		st := backupsStateOf(pull, nil)
		st.State = "failed"
		st.Detail = detail
		return st
	}
	if refusal := backupsAddressRefusal(config, pull.From); refusal != "" {
		return failed(refusal)
	}
	listScript := fmt.Sprintf("rsync --list-only %s: 2>&1", pull.From)
	ok, out, err := backupsRunFunc(config, device, listScript, backupsQueryTimeout)
	if err != nil {
		return failed(err.Error())
	}
	if !ok {
		return failed(fmt.Sprintf("listing %s failed: %s", pull.From, strings.TrimSpace(out)))
	}
	var remote []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[len(fields)-1]
		if backupsMatches(pull.Pattern, name) {
			remote = append(remote, name)
		}
	}
	local, err := backupsLocalCopies(config, device, pull)
	if err != nil {
		return failed(err.Error())
	}
	allSet := map[string]bool{}
	var all []string
	for _, n := range remote {
		if !allSet[n] {
			allSet[n] = true
			all = append(all, n)
		}
	}
	have := map[string]bool{}
	for _, c := range local {
		have[c.Name] = true
		if !allSet[c.Name] {
			allSet[c.Name] = true
			all = append(all, c.Name)
		}
	}
	sort.Strings(all)
	kept := backupsKeep(all, pull)
	var fetch []string
	for _, n := range remote {
		if kept[n] && !have[n] {
			fetch = append(fetch, n)
		}
	}
	var prune []string
	for n := range have {
		if !kept[n] {
			prune = append(prune, n)
		}
	}
	sort.Strings(prune)

	var sb strings.Builder
	fmt.Fprintf(&sb, "set -u; d=%s; mkdir -p \"$d\"; chmod 700 \"$d\"; cd \"$d\"\n", remoteHomePath(pull.To))
	if len(fetch) > 0 {
		var items []string
		for _, n := range fetch {
			items = append(items, n, n+".sha256")
		}
		bw := ""
		if limit := backupsFleetSettingsFunc().UploadLimitKBps; limit > 0 {
			bw = fmt.Sprintf(" --bwlimit=%d", limit)
		}
		fmt.Fprintf(&sb, "printf '%%s\\n' '%s' > .lmice-fetch\nrsync -t%s --files-from=.lmice-fetch %s: . 2>&1 | tail -n 3; rm -f .lmice-fetch\n",
			strings.Join(items, "' '"), bw, pull.From)
		for _, n := range fetch {
			fmt.Fprintf(&sb, "if [ -f '%s.sha256' ] && sha256sum -c --status '%s.sha256'; then echo 'fetched=%s'; elif [ -f '%s' ] && [ ! -f '%s.sha256' ]; then echo 'fetched=%s'; else rm -f -- '%s' '%s.sha256'; echo 'badsum=%s'; fi\n",
				n, n, n, n, n, n, n, n, n)
		}
	}
	for _, n := range prune {
		fmt.Fprintf(&sb, "rm -f -- '%s' '%s.sha256' && echo 'pruned=%s'\n", n, n, n)
	}
	_, runOut, err := backupsRunFunc(config, device, sb.String(), backupsPullTimeout)
	if err != nil {
		return failed(err.Error())
	}
	linesWith := func(prefix string) []string {
		res := []string{}
		for _, raw := range strings.Split(runOut, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSuffix(raw, "\r"), prefix); ok {
				res = append(res, v)
			}
		}
		return res
	}
	bad := linesWith("badsum=")
	copies, _ := backupsLocalCopies(config, device, pull)
	st := backupsStateOf(pull, copies)
	st.Fetched = linesWith("fetched=")
	st.Pruned = linesWith("pruned=")
	if len(bad) > 0 {
		st.State = "failed"
		st.Detail = "checksum mismatch, not kept: " + strings.Join(bad, ", ")
	} else if st.State == "ok" {
		st.State = "pulled"
	}
	return st
}

func backupsPull(config, device, only string) (BackupsReport, error) {
	if device == "" {
		device = platform.DeviceName("")
	}
	pulls, err := backupsLoadPulls(config, device)
	if err != nil {
		return BackupsReport{}, err
	}
	report := backupsStatus(config, device)
	report.Pulls = []BackupsPullState{}
	for _, p := range pulls {
		if only == "" || p.Name == only {
			report.Pulls = append(report.Pulls, backupsPullOne(config, device, p))
		}
	}
	if device == platform.DeviceName("") && (only == "" || only == "device-data") {
		if dd := backupsPullDeviceDataFn(); dd != nil {
			report.Pulls = append(report.Pulls, *dd)
		}
	}
	if len(report.Pulls) == 0 {
		return BackupsReport{}, fmt.Errorf("no backup pull named %s", only)
	}
	return report, nil
}

func backupsScheduleScript(on bool) string {
	if on {
		service := ghmLmiceUnit(
			fmt.Sprintf(`"$d/%s.service"`, backupsTimer),
			"[Unit]\nDescription=LinuxMice: pull backups from other machines (lmice backups)\n\n[Service]\nType=oneshot\nExecStart=@LMICE@ backups pull --yes\n",
		)
		return fmt.Sprintf(`set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d="$HOME/.config/systemd/user"; mkdir -p "$d"
%scat > "$d/%s.timer" <<'EOF'
[Unit]
Description=LinuxMice: pull backups daily

[Timer]
OnCalendar=*-*-* 10:30
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now %s.timer >/dev/null
echo "backups are pulled daily at about 10:30 on $(hostname)"
`, service, backupsTimer, backupsTimer)
	}
	return fmt.Sprintf("export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; systemctl --user disable --now %s.timer >/dev/null 2>&1 || true; echo 'daily backup pulls are off; copies stay'\n", backupsTimer)
}

func backupsSchedule(config, device string, on bool) (bool, string, error) {
	if device == "" {
		device = platform.DeviceName("")
	}
	ok, out, err := backupsRunFunc(config, device, backupsScheduleScript(on), backupsQueryTimeout)
	if err != nil {
		return false, "", fmt.Errorf("%s: %v", device, err)
	}
	return ok, strings.TrimSpace(out), nil
}

func formatBackupsAge(age *uint64) string {
	if age == nil {
		return "none yet"
	}
	hours := *age / 3600
	if hours < 48 {
		return fmt.Sprintf("%dh old", hours)
	}
	return fmt.Sprintf("%d days old", hours/24)
}

func formatBackupsReport(report BackupsReport) string {
	lines := []string{fmt.Sprintf("Backups on %s: %s", report.Device, report.Detail)}
	for _, pull := range report.Pulls {
		newest := "-"
		if pull.Newest != nil {
			newest = *pull.Newest
		}
		lines = append(lines, fmt.Sprintf("  %-12s %-7s %d copies, %.1f MB, newest %s (%s) - from %s into %s; keeps %s",
			pull.Name, pull.State, pull.Copies, float64(pull.Bytes)/1048576.0, newest, formatBackupsAge(pull.NewestAgeSeconds), pull.From, pull.To, pull.Retention))
		if pull.Detail != "" {
			lines = append(lines, "    "+pull.Detail)
		}
		if len(pull.Fetched) > 0 {
			lines = append(lines, "    fetched and checked: "+strings.Join(pull.Fetched, ", "))
		}
		if len(pull.Pruned) > 0 {
			lines = append(lines, "    pruned: "+strings.Join(pull.Pruned, ", "))
		}
	}
	if report.Export != nil {
		exp := report.Export
		newest := "-"
		if exp.Newest != nil {
			newest = *exp.Newest
		}
		rec := "?"
		if exp.Recipients != nil {
			rec = strconv.Itoa(*exp.Recipients)
		}
		lines = append(lines, fmt.Sprintf("  Export       %s %s %d copies, %.1f MB, newest %s (%s); recipients %s",
			exp.Name, exp.State, exp.Copies, float64(exp.Bytes)/1048576.0, newest, formatBackupsAge(exp.NewestAgeSeconds), rec))
		lines = append(lines, "    "+exp.Detail)
	}
	if report.USB != nil {
		raw, err := json.Marshal(report.USB)
		if err == nil {
			var usbMap map[string]any
			if json.Unmarshal(raw, &usbMap) == nil {
				if detail, ok := usbMap["detail"].(string); ok && detail != "" {
					lines = append(lines, fmt.Sprintf("  USB copy     %s (lmice backups usb status)", detail))
				}
				if elsewhere, ok := usbMap["elsewhere"].([]any); ok {
					for _, item := range elsewhere {
						m, ok := item.(map[string]any)
						if !ok {
							continue
						}
						str := func(k string) string {
							if s, ok := m[k].(string); ok {
								return s
							}
							return "-"
						}
						var ageSec uint64
						if f, ok := m["age_seconds"].(float64); ok && f > 0 {
							ageSec = uint64(f)
						}
						hours := ageSec / 3600
						ago := fmt.Sprintf("%dh", hours)
						if hours >= 48 {
							ago = fmt.Sprintf("%d days", hours/24)
						}
						lines = append(lines, fmt.Sprintf("  Elsewhere    %s: %s in %s, copied %s ago", str("device"), str("file"), str("path"), ago))
					}
				}
			}
		}
	}
	return strings.Join(lines, "\n")
}

func emitBackupsReport(opts cli.Options, out io.Writer, report BackupsReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err := fmt.Fprintln(out, formatBackupsReport(report))
	return err
}

func runBackupsCmd(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "verify" {
		return backupsVerify(opts, out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "usb" {
		return runBackupsUSB(opts, out)
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice backups takes at most one -d/--device")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	if len(opts.Rest) == 0 {
		return emitBackupsReport(opts, out, backupsStatus(opts.Config, device))
	}
	switch opts.Rest[0] {
	case "pull":
		return runBackupsPullCmd(opts, device, opts.Rest[1:], out)
	case "schedule":
		return runBackupsScheduleCmd(opts, device, opts.Rest[1:], out)
	default:
		return cli.UsageError(fmt.Sprintf("lmice backups has no %q: pull, schedule, verify or usb (lmice help backups lists them)", opts.Rest[0]))
	}
}

func runBackupsPullCmd(opts cli.Options, device string, rest []string, out io.Writer) (err error) {
	if len(rest) > 1 {
		return cli.UsageError(fmt.Sprintf("lmice backups pull: unexpected %q", rest[1]))
	}
	only := ""
	if len(rest) == 1 {
		only = rest[0]
	}
	if device != "" {
		if err := checkTargetDataBoundary(opts.Config, dataMoves, "backups pull", device); err != nil {
			return err
		}
	}
	question := "Pull backups now? Missing copies are fetched and checked; copies outside the retention are removed."
	aerr := cli.Approve(opts, question)
	if aerr != nil {
		if errors.Is(aerr, cli.ErrDeclined) {
			return aerr
		}
		if errors.Is(aerr, cli.ErrPlanned) {
			cli.PendingPlan = nil
		}
		if werr := emitBackupsReport(opts, out, backupsStatus(opts.Config, device)); werr != nil {
			return werr
		}
		if errors.Is(aerr, cli.ErrPlanned) {
			return cli.ErrPlanned
		}
		return cli.Answered{Err: aerr}
	}
	defer func() { changes.RecordApproved("backups.pull", question, err) }()
	report, err := backupsPull(opts.Config, device, only)
	if err != nil {
		return err
	}
	if werr := emitBackupsReport(opts, out, report); werr != nil {
		return werr
	}
	for _, p := range report.Pulls {
		if p.State == "failed" {
			return cli.Answered{Err: errors.New("a backup pull failed")}
		}
	}
	return nil
}

func runBackupsScheduleCmd(opts cli.Options, device string, rest []string, out io.Writer) (err error) {
	if len(rest) != 1 || (rest[0] != "on" && rest[0] != "off") {
		return cli.UsageError("lmice backups schedule takes `on` or `off`")
	}
	on := rest[0] == "on"
	if on && device != "" {
		if err := checkTargetDataBoundary(opts.Config, dataMoves, "backups schedule", device); err != nil {
			return err
		}
	}
	question := "Stop the daily backup pulls? Copies stay."
	if on {
		question = "Pull backups daily (a systemd user timer)?"
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("backups.schedule", question, err) }()
	ok, output, err := backupsSchedule(opts.Config, device, on)
	if err != nil {
		return err
	}
	if werr := sayMessage(opts, out, output); werr != nil {
		return werr
	}
	if !ok {
		return cli.Answered{Err: errors.New("scheduling failed")}
	}
	return nil
}
