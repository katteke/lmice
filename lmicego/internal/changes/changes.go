// The change log (`lmice changes`, ADR 0104's foundation): a change made
// here is recorded exactly as lmice records its own, in the same file, one
// JSON line each, chained to the line before it (prev: the start of that
// line's SHA-256), under the same lock, so the two programs' records keep
// one order.
//
// The package keeps the log's file, its path and its records; the command
// that reads it (lmice changes) stays in lmice-go's main package.
package changes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/filelock"
)

// Event is one record, with its fields in lmice's order.
type Event struct {
	Product     string            `json:"product"`
	ID          string            `json:"id"`
	UnixSeconds int64             `json:"unix_seconds"`
	Component   string            `json:"component"`
	Action      string            `json:"action"`
	Outcome     string            `json:"outcome"`
	Target      *string           `json:"target"`
	DryRun      bool              `json:"dry_run"`
	Details     map[string]string `json:"details"`
}

// Path is lmice's: LINUXMICE_AUDIT_LOG, else the state folder's
// audit/events.jsonl (an empty or relative XDG_STATE_HOME is ignored). On
// Windows the state folder is %USERPROFILE%\.local\state\linuxmice, as on
// Linux, not AppData: Windows hides a new file a packaged app (an MSIX
// app such as a coding agent's desktop app) or a program it starts writes
// under AppData in that app's own copy, so a change made from inside one
// was missing from the log every other program reads (lmiceInstallDirs).
// The log kept in %LOCALAPPDATA%\LinuxMice before is copied there once,
// its chain whole, and left where it was.
func Path() string {
	if path := os.Getenv("LINUXMICE_AUDIT_LOG"); path != "" {
		return path
	}
	home := os.Getenv("HOME")
	root := filepath.Join("private", "state")
	switch state := os.Getenv("XDG_STATE_HOME"); {
	case runtime.GOOS == "windows" && os.Getenv("USERPROFILE") != "":
		path := filepath.Join(os.Getenv("USERPROFILE"), ".local", "state", "linuxmice", "audit", "events.jsonl")
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			copyOnce(filepath.Join(local, "LinuxMice", "audit", "events.jsonl"), path)
		}
		return path
	case runtime.GOOS == "darwin" && home != "":
		root = filepath.Join(home, "Library", "Application Support", "LinuxMice")
	case filepath.IsAbs(state):
		root = filepath.Join(state, "linuxmice")
	case home != "":
		root = filepath.Join(home, ".local", "state", "linuxmice")
	}
	return filepath.Join(root, "audit", "events.jsonl")
}

// Command is the command as the log shows it: lmice's approval and
// output flags left out, everything after -- kept.
func Command(args []string) string {
	words := []string{"lmice"}
	for i := 0; i < len(args); i++ {
		switch word := args[i]; {
		case word == "--":
			words = append(words, args[i:]...)
			i = len(args)
		case word == "--format" || word == "-o":
			i++
		case word == "--yes" || word == "-y" || word == "--json":
		default:
			words = append(words, word)
		}
	}
	return strings.Join(words, " ")
}

// Record appends the record of a change: which, the command, the
// question that approved it (empty under -y alone), where it ran and how it
// ended. A record that cannot be written is said on stderr; the change
// stands.
func Record(action, command, change, device string, failure error) {
	if err := Append(Path(), action, command, change, device, failure, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the change was not written to the change log:", err)
	}
}

// ThisDevice names the device the program runs on in a record of
// RecordApproved. It is "" by default; lmice-go's main sets it at startup
// (changelog.go) to the fleet name of this machine.
var ThisDevice = func() string { return "" }

// RecordApproved records an approved change of this device's lmice-go
// when it has ended, with the question that approved it (as lmice records
// its own: under -y too), in a defer after the approval:
//
//	defer func() { changes.RecordApproved("power.set", question, err) }()
//
// The command is this process's own (os.Args), the device ThisDevice.
// lmice hands its Go commands over with exec, so lmice's own record of a
// finished command never runs for them.
func RecordApproved(action, question string, failure error) {
	Record(action, Command(os.Args[1:]), question, ThisDevice(), failure)
}

// Append appends the record of a change to the log at path, with who
// made it (USER, else USERNAME) and through what (LMICE_VIA=gui, a coding
// agent's CLAUDECODE, else the terminal).
func Append(path, action, command, change, device string, failure error, now time.Time) error {
	user := os.Getenv("USER")
	if user == "" {
		// Windows names the account USERNAME.
		user = os.Getenv("USERNAME")
	}
	if user == "" {
		user = "unknown"
	}
	via := "terminal"
	if v := os.Getenv("LMICE_VIA"); v == "gui" {
		via = "gui"
	} else if _, ok := os.LookupEnv("CLAUDECODE"); ok {
		via = "claude"
	}
	details := map[string]string{"command": command, "via": via, "user": user, "device": device}
	if change != "" {
		details["change"] = change
	}
	return AppendRecord(path, action, "", details, failure, now)
}

// AppendRecord appends one record with these details, its target ("" for
// none: a change of this device's) and how it ended.
func AppendRecord(path, action, target string, details map[string]string, failure error, now time.Time) error {
	_, err := AppendOutcome(path, action, target, details, failure, now)
	return err
}

// AppendPlanned records the intent before a change starts.
func AppendPlanned(path, action, target string, details map[string]string, now time.Time) (string, error) {
	return appendEvent(path, action, target, details, "planned", now)
}

// AppendOutcome returns the recorded event ID for commands that report it.
func AppendOutcome(path, action, target string, details map[string]string, failure error, now time.Time) (string, error) {
	outcome := "success"
	if failure != nil {
		text := failure.Error()
		if len(text) > 300 {
			cut := 300
			for cut > 0 && !utf8Start(text[cut]) {
				cut--
			}
			text = text[:cut]
		}
		details["error"] = text
		outcome = "failure"
	}
	return appendEvent(path, action, target, details, outcome, now)
}

func appendEvent(path, action, target string, details map[string]string, outcome string, now time.Time) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer file.Close()
	// Held until the record is written, so parallel changes chain in order.
	if err := filelock.Lock(file); err != nil {
		return "", err
	}
	if previous := lastLogLine(file); previous != "" {
		sum := sha256.Sum256([]byte(strings.TrimRightFunc(previous, unicode.IsSpace)))
		details["prev"] = hex.EncodeToString(sum[:8])
	}
	event := Event{
		Product:     "LinuxMice",
		ID:          fmt.Sprintf("lm-audit-%d-%09d", now.Unix(), now.Nanosecond()),
		UnixSeconds: now.Unix(),
		Component:   "lmice",
		Action:      action,
		Outcome:     outcome,
		Details:     details,
	}
	if target != "" {
		event.Target = &target
	}
	var line strings.Builder
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(event); err != nil {
		return "", err
	}
	// One write per record, so records from parallel writers never interleave.
	if _, err := file.WriteString(line.String()); err != nil {
		return "", err
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	return event.ID, nil
}

// lastLogLine is the log's last line with text in it, from its last 64 KiB.
func lastLogLine(file *os.File) string {
	info, err := file.Stat()
	if err != nil {
		return ""
	}
	start := max(info.Size()-64<<10, 0)
	tail, err := io.ReadAll(io.NewSectionReader(file, start, info.Size()-start))
	if err != nil {
		return ""
	}
	lines := strings.Split(string(tail), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return strings.TrimSuffix(lines[i], "\r")
		}
	}
	return ""
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// copyOnce copies from to to when to is not there and from is: the log
// that moved keeps what it held, and the old one stays as it was. Nothing
// happens when either step fails; the next call tries again. (lmice-go's
// main package has the same helper, copyOnce in installdir.go.)
func copyOnce(from, to string) {
	if _, err := os.Stat(to); err == nil {
		return
	}
	raw, err := os.ReadFile(from)
	if err != nil {
		return
	}
	if os.MkdirAll(filepath.Dir(to), 0o700) != nil {
		return
	}
	tmp := to + ".new"
	if os.WriteFile(tmp, raw, 0o600) != nil {
		return
	}
	// On Windows a virus scanner can hold a file it just saw written for a
	// moment, and the rename is refused: a few tries, 1.5 s in all.
	for try := 0; try < 5; try++ {
		if os.Rename(tmp, to) == nil {
			return
		}
		time.Sleep(time.Duration(100*(try+1)) * time.Millisecond)
	}
}
