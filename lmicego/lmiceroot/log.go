//go:build !windows

package lmiceroot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// LogPath is lmice-root's change log: one JSON line per change, in the
// shape of lmice's own (audit/events.jsonl), chained the same way (prev:
// the start of the SHA-256 of the line before). Only root can write it, so
// a caller can neither add a record nor take one out; everyone can read it,
// and `lmice changes` shows it with the account's own log.
var LogPath = "/var/log/linuxmice/root.jsonl"

// changeLog is the log, opened (and locked) before a change starts.
type changeLog struct{ file *os.File }

func openLog() (*changeLog, error) {
	if err := os.MkdirAll(filepath.Dir(LogPath), 0o755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(LogPath, os.O_CREATE|os.O_APPEND|os.O_RDWR|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	return &changeLog{file: file}, nil
}

func (l *changeLog) Close() error { return l.file.Close() }

// record appends the record of one change: which verb with which (checked)
// arguments, for whom, how it ended.
func (l *changeLog) record(c *call, failure error) error {
	// Held until the record is written, so parallel changes chain in order.
	if err := syscall.Flock(int(l.file.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	host, _ := os.Hostname()
	details := map[string]string{
		"command": "lmice-root " + strings.Join(c.words, " "),
		"via":     "lmice-root",
		"user":    c.caller,
		"device":  host,
	}
	outcome := "success"
	if failure != nil {
		text := failure.Error()
		if len(text) > 300 {
			text = strings.ToValidUTF8(text[:300], "")
		}
		details["error"] = text
		outcome = "failure"
	}
	if previous := lastLine(l.file); previous != "" {
		sum := sha256.Sum256([]byte(strings.TrimRightFunc(previous, unicode.IsSpace)))
		details["prev"] = hex.EncodeToString(sum[:8])
	}
	now := time.Now()
	event := struct {
		Product     string            `json:"product"`
		ID          string            `json:"id"`
		UnixSeconds int64             `json:"unix_seconds"`
		Component   string            `json:"component"`
		Action      string            `json:"action"`
		Outcome     string            `json:"outcome"`
		Target      *string           `json:"target"`
		DryRun      bool              `json:"dry_run"`
		Details     map[string]string `json:"details"`
	}{"LinuxMice", fmt.Sprintf("lm-root-%d-%09d", now.Unix(), now.Nanosecond()), now.Unix(), "lmice-root", "root." + strings.Join(actionWords(c.words), "."), outcome, nil, false, details}
	var line strings.Builder
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(event); err != nil {
		return err
	}
	// One write per record, so records never interleave.
	if _, err := l.file.WriteString(line.String()); err != nil {
		return err
	}
	return l.file.Sync()
}

// actionWords are the verb and its sub-verb (harden apply), not its
// arguments: `root.harden.apply`, `root.restart`.
func actionWords(words []string) []string {
	if len(words) > 1 && (words[0] == "harden" || words[0] == "https") {
		return words[:2]
	}
	return words[:1]
}

// lastLine is the file's last line with text in it, from its last 64 KiB.
func lastLine(file *os.File) string {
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
			return lines[i]
		}
	}
	return ""
}
