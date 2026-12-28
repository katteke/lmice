// lmice attention notify on lmice.exe: Attention's regular run on a
// Windows PC (its task: schedulejobs.go). It compares this run's items with
// the last run's, writes one line for each that appeared or was resolved
// into the logbook lmice attention log reads (attentionlog.go), and shows a
// Windows notification for a new critical item: only critical items
// interrupt (ADR 0115), the rest are on record. An item is resolved once it
// is gone two runs in a row, so a reader that missed one run does not
// resolve and raise it again.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/filelock"
	"linuxmice/lmicego/internal/platform"
)

const attentionStateFile = ".local/state/linuxmice/attention-state-windows.json"

// attentionOpen is an item the last runs saw.
type attentionOpen struct {
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Since    int64  `json:"since"`
	// Missed: runs in a row it was not seen in.
	Missed int `json:"missed"`
}

// attentionDiff is what changed between the open items and this run's, and
// the open items after it. A source that could not be read keeps its items
// as they were.
func attentionDiff(open map[string]attentionOpen, r AttentionReport) ([]attentionEvent, map[string]attentionOpen) {
	unread := map[string]bool{}
	for _, s := range r.Sources {
		if s.Status != "ok" {
			unread[s.Name] = true
		}
	}
	next := map[string]attentionOpen{}
	var events []attentionEvent
	seen := map[string]bool{}
	for _, it := range r.Items {
		seen[it.ID] = true
		was, ok := open[it.ID]
		switch {
		case !ok:
			events = append(events, attentionEvent{At: r.GeneratedAt, Kind: "new", ID: it.ID, Severity: it.Severity, Title: it.Title})
			was.Since = r.GeneratedAt
		case it.Severity == "critical" && was.Severity != "critical":
			// Open already, now critical: as the Linux Attention says it.
			events = append(events, attentionEvent{At: r.GeneratedAt, Kind: "raised", ID: it.ID, Severity: it.Severity, Title: it.Title})
		}
		next[it.ID] = attentionOpen{Severity: it.Severity, Title: it.Title, Since: was.Since}
	}
	ids := make([]string, 0, len(open))
	for id := range open {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		was := open[id]
		if seen[id] {
			continue
		}
		source, _, _ := strings.Cut(id, ":")
		if unread[source] || was.Missed == 0 {
			if !unread[source] {
				was.Missed++
			}
			next[id] = was
			continue
		}
		events = append(events, attentionEvent{At: r.GeneratedAt, Kind: "resolved", ID: id, Severity: was.Severity, Title: was.Title})
	}
	return events, next
}

// attentionToast shows a Windows notification; a variable, so no test
// shows one. Its error is the run's to say, never a stop.
var attentionToast = func(title, body string) error {
	m := Machine{ID: platform.DeviceName(""), Windows: true}
	argv, stdin := windowsCommandOn(m, m.ID, toastScript(title, body))
	r := runOn(m, m.ID, argv, stdin, time.Minute)
	if !r.Started || r.Code != 0 {
		return fmt.Errorf("the notification was not shown: %s", strings.TrimSpace(r.Stderr))
	}
	return nil
}

// toastScript shows one notification through Windows' own notification
// API, as Windows PowerShell's app (no module to install). The text is
// escaped for XML here and spelled by psQuoted, so it stays plain ASCII on
// stdin. Constrained Language Mode refuses the Windows Runtime types: the
// script then fails and the item stays in the logbook.
func toastScript(title, body string) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	// A title comes from what the readers found (a service's or a registry
	// value's name): its control characters, a lone CR among them, which
	// PowerShell's stdin reader takes as a line end, become spaces.
	plain := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, s)
	}
	title, body = plain(title), plain(body)
	xml := "<toast><visual><binding template=\"ToastGeneric\"><text>" + esc.Replace(title) + "</text><text>" + esc.Replace(body) + "</text></binding></visual></toast>"
	return `$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$doc = New-Object Windows.Data.Xml.Dom.XmlDocument
$doc.LoadXml(` + psQuoted(xml) + `)
$app = '` + toastAppID + `'
if (-not (Test-Path ('HKCU:\Software\Classes\AppUserModelId\' + $app))) { $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe' }
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show((New-Object Windows.UI.Notifications.ToastNotification $doc))
`
}

// toastAppID is the name Windows shows lmice's notifications under, once
// registered for the user (toastAppSet); before that they show as Windows
// PowerShell's.
const toastAppID = "LinuxMice.lmice"

// toastAppOn and toastAppOff write and take off that name (toastAppSet).
// Tried on a Windows 11 PC: a notification shown under it landed in
// lmice's own notification history.
const (
	toastAppOn = `$k = 'HKCU:\Software\Classes\AppUserModelId\` + toastAppID + `'
New-Item -Path $k -Force -ErrorAction Stop | Out-Null
New-ItemProperty -Path $k -Name DisplayName -Value 'lmice' -PropertyType String -Force -ErrorAction Stop | Out-Null
'ok'
`
	toastAppOff = `$k = 'HKCU:\Software\Classes\AppUserModelId\` + toastAppID + `'
if (Test-Path $k) { Remove-Item -Path $k -Recurse -Force -ErrorAction Stop }
'ok'
`
)

// toastAppSet registers (on) or takes off lmice's name for notifications:
// the user's own key HKCU\Software\Classes\AppUserModelId\LinuxMice.lmice
// with DisplayName lmice, as Windows reads it for an app that is not from
// the Store. No administrator; cmdlets only, so Constrained Language Mode
// runs it too. A variable: no test writes the registry.
var toastAppSet = func(on bool) error {
	script := toastAppOn
	if !on {
		script = toastAppOff
	}
	m := Machine{ID: platform.DeviceName(""), Windows: true}
	argv, stdin := windowsCommandOn(m, m.ID, script)
	r := runOn(m, m.ID, argv, stdin, time.Minute)
	if !r.Started || r.Code != 0 || strings.TrimSpace(r.Stdout) != "ok" {
		return fmt.Errorf("%s", strings.TrimSpace(r.Stderr+" "+r.Stdout))
	}
	return nil
}

func runAttentionNotify(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 1 {
		return cli.UsageError("lmice attention notify takes no words")
	}
	if !platform.NativeWindows {
		return cli.UsageError("lmice attention notify here is a Windows PC's scheduled run; elsewhere it is the whole lmice's")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	statePath := filepath.Join(home, attentionStateFile)
	// One run at a time, the task's or a person's: held from reading the
	// state to writing it, so no item is written or shown twice.
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := filelock.Lock(lock); err != nil {
		return err
	}
	// The git integration's scan takes minutes; this scheduled run keeps it
	// an hour fresh, so lmice attention typed by a person reads it at once.
	// A failed scan keeps the last one, which says its age.
	if err := hygieneRefreshIfOld(time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "the checkouts' hygiene scan:", err)
	}
	report := gatherAttention(attentionSources(platform.DeviceName("")), time.Now())
	open := map[string]attentionOpen{}
	if raw, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(raw, &open); err != nil {
			return fmt.Errorf("%s does not read (%v): move it aside and run again", statePath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	events, next := attentionDiff(open, report)
	if err := appendAttentionEvents(filepath.Join(home, attentionLogFile), events); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(statePath, append(raw, '\n')); err != nil {
		return err
	}
	var critical []string
	for _, e := range events {
		if (e.Kind == "new" || e.Kind == "raised") && e.Severity == "critical" {
			critical = append(critical, e.Title)
		}
	}
	if len(critical) > 0 {
		body := critical[0]
		if len(critical) > 1 {
			body = fmt.Sprintf("%s (and %d more: lmice attention)", critical[0], len(critical)-1)
		}
		if err := attentionToast("lmice: needs you now", fleetNamed(body)); err != nil {
			fmt.Fprintln(out, err)
		}
	}
	_, err = fmt.Fprintf(out, "%s; %d change(s) written to lmice attention log\n", report.Detail, len(events))
	return err
}

func appendAttentionEvents(path string, events []attentionEvent) error {
	if len(events) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, e := range events {
		line, err := json.Marshal(e)
		if err != nil {
			f.Close()
			return err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	_, err = f.WriteString(b.String())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// writeFileAtomic replaces a file by renaming a full copy over it.
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return renameRetrying(tmp, path)
}

// renameRetrying renames a file just written over path. On Windows a
// virus scanner can hold a file it just saw written for a moment, and the
// rename is refused (seen in test runs, the install site's files too): a
// few tries, 1.5 s in all.
func renameRetrying(tmp, path string) error {
	var err error
	for try := 0; try < 5; try++ {
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		time.Sleep(time.Duration(100*(try+1)) * time.Millisecond)
	}
	return err
}
