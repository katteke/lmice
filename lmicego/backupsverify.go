package main

// lmice backups verify, on every system (ADR 0060; ADR 0122's addendum;
// the Rust lmice hands it over): on the machine that holds the backup key,
// the start of the newest copy in each
// [[verify]] folder of ~/.config/linuxmice/backups.toml (here, or on a fleet
// device over the fleet's SSH: only the first ~70 KB, the age header and
// first chunk) is decrypted with the system's `age` command and the backup
// key; the key never leaves the machine and is never printed, the plaintext
// goes no further than this program's memory. The result is written to
// ~/.local/state/linuxmice/backup-verify.json here and on the release host,
// where Attention reads it. The controller's backup pull on the Mac runs it
// after every copy.

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	verifySchema = "linuxmice.backups.verify.v1"
	// verifyKey and verifyState are home-relative, as the whole lmice's.
	verifyKey   = ".config/linuxmice/backup-keys/fleet-backups.age"
	verifyState = ".local/state/linuxmice/backup-verify.json"
	// verifyHead: the age header plus the first 64 KiB chunk and its tag.
	verifyHead = 70_000
)

type verifyEntry struct{ Name, Device, Path, Pattern string }

// Verified and VerifyReport are the whole lmice's, field for field.
type Verified struct {
	Name     string `json:"name"`
	Device   string `json:"device"`
	File     string `json:"file"`
	State    string `json:"state"`
	Detail   string `json:"detail"`
	AgeHours uint64 `json:"age_hours"`
}

type VerifyReport struct {
	Schema     string     `json:"schema_version"`
	VerifiedAt int64      `json:"verified_at"`
	Device     string     `json:"device"`
	Status     string     `json:"status"`
	Detail     string     `json:"detail"`
	Backups    []Verified `json:"backups"`
}

// parseVerify reads backups.toml's [[verify]] blocks.
func parseVerify(text string) ([]verifyEntry, error) {
	var out []verifyEntry
	in := false
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		if strings.HasPrefix(line, "[") {
			in = line == "[[verify]]"
			if in {
				out = append(out, verifyEntry{})
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !in || !ok {
			continue
		}
		v, rest, err := readString(strings.TrimSpace(value))
		if err != nil || strings.TrimSpace(rest) != "" {
			return nil, fmt.Errorf("line %d: %q is not key = \"...\"", n+1, line)
		}
		e := &out[len(out)-1]
		switch strings.TrimSpace(key) {
		case "name":
			e.Name = v
		case "device":
			e.Device = v
		case "path":
			e.Path = v
		case "pattern":
			e.Pattern = v
		default:
			return nil, fmt.Errorf("line %d: a [[verify]] has name, device, path and pattern", n+1)
		}
	}
	for _, e := range out {
		if e.Name == "" || e.Path == "" || e.Pattern == "" || e.Device != "" && !cli.PlainName(e.Device) {
			return nil, fmt.Errorf("[[verify]] %q: name, path and pattern, and a plain device name", e.Name)
		}
	}
	return out, nil
}

// remoteHomePath is a path for the shell, quoted so only $HOME expands (the
// whole lmice's shell_path).
func remoteHomePath(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return `"$HOME"/` + shellQuote(rest)
	}
	return shellQuote(path)
}

// verifyScript reads the newest copy's name, time and start, as the whole
// lmice's does.
func verifyScript(e verifyEntry) string {
	pattern := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-*", r) {
			return r
		}
		return -1
	}, e.Pattern)
	return fmt.Sprintf(`cd %s 2>/dev/null || { echo 'missing=the folder does not exist'; exit 0; }
f=$(ls -1t -- %s 2>/dev/null | head -n 1)
[ -n "$f" ] || { echo 'missing=no copies yet'; exit 0; }
echo "file=$f"; echo "mtime=$(stat -c %%Y "$f" 2>/dev/null || stat -f %%m "$f")"
printf 'head='; head -c %d "$f" | base64 | tr -d '\n'; echo`, remoteHomePath(e.Path), pattern, verifyHead)
}

// ageCommand is the system's age (Homebrew's where launchd's PATH lacks it).
func ageCommand() string {
	if path, err := exec.LookPath("age"); err == nil {
		return path
	}
	for _, path := range []string{"/opt/homebrew/bin/age", "/usr/local/bin/age", "/usr/bin/age"} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return "age"
}

// backupKind is what the start of a decrypted backup is.
func backupKind(plain []byte) string {
	switch {
	case bytes.HasPrefix(plain, []byte{0x1f, 0x8b}):
		return "a gzip archive"
	case len(plain) > 262 && string(plain[257:262]) == "ustar":
		return "a tar archive"
	}
	return "data"
}

// checkHead decrypts the start of an age file with age -d; it names what
// is inside. A cut-off file still yields its first chunk (then age reports
// the cut, which is expected here); the wrong key yields nothing.
func checkHead(head []byte, key string) (string, error) {
	cmd := exec.Command(ageCommand(), "-d", "-i", key)
	cmd.Stdin = bytes.NewReader(head)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("the `age` command is missing; install it (brew install age, apt install age, pacman -S age)")
	}
	plain, _ := io.ReadAll(io.LimitReader(stdout, 512))
	_, _ = io.Copy(io.Discard, stdout)
	_ = cmd.Wait()
	if len(plain) == 0 {
		text := stderr.String()
		switch {
		case strings.Contains(text, "no identity matched"):
			return "", fmt.Errorf("this key does not open it")
		case strings.Contains(text, "header"):
			return "", fmt.Errorf("not an age file")
		}
		first := strings.TrimPrefix(firstLine(text), "age: error: ")
		if first == "" {
			first = "no output"
		}
		return "", fmt.Errorf("the first chunk does not decrypt: %s", first)
	}
	return backupKind(plain), nil
}

// verifyMachine is where an entry's copies are: here, or a fleet device
// (a variable: a test never reaches one).
var verifyMachine = func(name, this string) (Machine, error) {
	if name == this {
		return Machine{ID: this}, nil
	}
	return fleetMachine(name)
}

func verifyOne(e verifyEntry, this, key string, now time.Time) Verified {
	device := e.Device
	if device == "" {
		device = this
	}
	r := Verified{Name: e.Name, Device: device, State: "error"}
	m, err := verifyMachine(device, this)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	got := runOn(m, this, []string{"sh", "-s"}, shellBlock(verifyScript(e)), 60*time.Second)
	if got.Err != nil && got.Stdout == "" {
		r.Detail = firstLine(cmp.Or(got.Stderr, got.Err.Error()))
		return r
	}
	field := lineValues(got.Stdout)
	if field["missing"] != "" {
		r.State, r.Detail = "missing", field["missing"]
		return r
	}
	r.File = field["file"]
	if mtime, err := strconv.ParseInt(field["mtime"], 10, 64); err == nil && now.Unix() > mtime {
		r.AgeHours = uint64(now.Unix()-mtime) / 3600
	}
	head, err := base64.StdEncoding.DecodeString(field["head"])
	if err != nil {
		r.Detail = "could not read the copy"
		return r
	}
	kind, err := checkHead(head, key)
	if err != nil {
		r.State, r.Detail = "unreadable", err.Error()
		return r
	}
	r.State, r.Detail = "readable", "opens with the backup key; holds "+kind
	return r
}

// verifyCopy writes the result on the release host, where Attention reads
// it (a variable: a test never reaches one).
var verifyCopy = func(host, this string, report []byte) error {
	m, err := fleetMachine(host)
	if err != nil {
		return err
	}
	script := "mkdir -p \"$HOME/.local/state/linuxmice\" && printf '%s' '" + base64.StdEncoding.EncodeToString(report) + "' | base64 -d > \"$HOME/" + verifyState + "\""
	got := runOn(m, this, []string{"sh", "-s"}, shellBlock(script), 60*time.Second)
	if got.Err != nil {
		return fmt.Errorf("%s", firstLine(cmp.Or(got.Stderr, got.Err.Error())))
	}
	return nil
}

// backupsVerify: `lmice backups verify`.
func backupsVerify(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) != 1 || len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice backups verify runs on the machine that holds the backup key, and takes no words")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	raw, err := settingsFile("backups", filepath.Join(home, ".config", "linuxmice", "backups.toml"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	entries, err := parseVerify(string(raw))
	if err != nil {
		return fmt.Errorf("~/.config/linuxmice/backups.toml: %w", err)
	}
	if len(entries) == 0 {
		return fmt.Errorf("no [[verify]] entries in ~/.config/linuxmice/backups.toml on this device")
	}
	key := filepath.Join(home, verifyKey)
	text, err := os.ReadFile(key)
	if err != nil {
		return fmt.Errorf("no backup key at ~/%s on this device; run verify on the device that holds it", verifyKey)
	}
	if !strings.Contains(string(text), "AGE-SECRET-KEY-") {
		return fmt.Errorf("the backup key file holds no age secret key")
	}
	this, now := platform.DeviceName(""), time.Now()
	results := make([]Verified, len(entries))
	var wg sync.WaitGroup
	for i, e := range entries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = verifyOne(e, this, key, now)
		}()
	}
	wg.Wait()
	report := VerifyReport{Schema: verifySchema, VerifiedAt: now.Unix(), Device: this, Status: "ok", Detail: fmt.Sprintf("the newest copy of all %d backup(s) opens with the backup key", len(results)), Backups: results}
	if detail := verifySummary(results); detail != "" {
		report.Status, report.Detail = "failed", detail
	}
	saved := &strings.Builder{}
	if err := cli.WriteJSON(saved, report); err != nil {
		return err
	}
	state := filepath.Join(home, verifyState)
	_ = os.MkdirAll(filepath.Dir(state), 0o755)
	if err := os.WriteFile(state, []byte(saved.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "warning: the result was not written here:", err)
	}
	if host := fleetSettings()["release_host"]; cli.PlainName(host) && host != this {
		if err := verifyCopy(host, this, []byte(saved.String())); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the result was not copied to %s: %v\n", host, err)
		}
	}
	if opts.JSON {
		if _, err := io.WriteString(out, saved.String()); err != nil {
			return err
		}
	} else {
		lines := []string{report.Detail}
		for _, b := range report.Backups {
			mark, file := "FAIL", ""
			if b.State == "readable" {
				mark = "ok  "
			}
			if b.File != "" {
				file = fmt.Sprintf("%s (%d h old) ", b.File, b.AgeHours)
			}
			lines = append(lines, fmt.Sprintf("  %s %s on %s: %s%s", mark, b.Name, b.Device, file, b.Detail))
		}
		fmt.Fprintln(out, strings.Join(lines, "\n"))
	}
	if report.Status != "ok" {
		return cli.Answered{Err: errors.New(report.Detail)}
	}
	return nil
}

// verifySummary is the failed report's one line, empty when every copy
// opens: a copy the key does not open apart from one that could not be
// checked (no copy found, the device or the fleet folder unreachable), so
// a refused folder is not reported as a bad key.
func verifySummary(results []Verified) string {
	unreadable, unchecked := 0, 0
	for _, r := range results {
		switch r.State {
		case "readable":
		case "unreadable":
			unreadable++
		default:
			unchecked++
		}
	}
	var parts []string
	if unreadable > 0 {
		parts = append(parts, fmt.Sprintf("%d of %d backup(s) can't be read with the backup key", unreadable, len(results)))
	}
	if unchecked > 0 {
		parts = append(parts, fmt.Sprintf("%d of %d backup(s) could not be checked", unchecked, len(results)))
	}
	return strings.Join(parts, "; ")
}
