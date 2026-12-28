package changes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A change is recorded as lmice records it: the same fields in the same
// order, chained to the line before, the approval flags left out.
func TestCleanIsRecordedAsLmiceRecordsAChange(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit", "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", log)
	t.Setenv("USER", "someone")
	t.Setenv("LMICE_VIA", "gui")
	if Path() != log {
		t.Fatal(Path())
	}
	command := Command([]string{"clean", "-d", "sparebox", "--kind", "node", "-y", "-o", "json", "--format", "json", "--yes"})
	if command != "lmice clean -d sparebox --kind node" {
		t.Fatal(command)
	}
	at := time.Unix(1793830000, 5)
	if err := Append(log, "clean", command, "Remove 1 folder(s)?", "homeserver", nil, at); err != nil {
		t.Fatal(err)
	}
	if err := Append(log, "clean", command, "", "homeserver", errors.New("sparebox: gone"), at); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(log)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := `{"product":"LinuxMice","id":"lm-audit-1793830000-000000005","unix_seconds":1793830000,"component":"lmice","action":"clean","outcome":"success","target":null,"dry_run":false,"details":{"change":"Remove 1 folder(s)?","command":"lmice clean -d sparebox --kind node","device":"homeserver","user":"someone","via":"gui"}}`
	if len(lines) != 2 || lines[0] != want {
		t.Fatalf("%s", raw)
	}
	var second Event
	json.Unmarshal([]byte(lines[1]), &second)
	sum := sha256.Sum256([]byte(lines[0]))
	if second.Outcome != "failure" || second.Details["error"] != "sparebox: gone" || second.Details["prev"] != hex.EncodeToString(sum[:8]) || second.Details["change"] != "" {
		t.Fatalf("%s", lines[1])
	}
	info, _ := os.Stat(log)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 { // Windows has no Unix modes
		t.Fatalf("%v", info.Mode())
	}
}

// Everything after -- is the command's own and is kept, flags included.
func TestTheCommandKeepsWhatFollowsTheDoubleDash(t *testing.T) {
	got := Command([]string{"fleet", "exec", "-d", "pc", "-y", "--", "ls", "-y", "-o", "x"})
	if got != "lmice fleet exec -d pc -- ls -y -o x" {
		t.Fatal(got)
	}
}

// A record with a target names it; a long error is cut at 300 bytes on a
// character's start, never inside one.
func TestARecordNamesItsTargetAndCutsALongError(t *testing.T) {
	log := filepath.Join(t.TempDir(), "events.jsonl")
	long := strings.Repeat("a", 299) + "é" + strings.Repeat("b", 50)
	if err := AppendRecord(log, "fleet.exec", "pc", map[string]string{"command": "true"}, errors.New(long), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(log)
	var e Event
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	if e.Target == nil || *e.Target != "pc" || e.Outcome != "failure" || e.Details["error"] != strings.Repeat("a", 299) {
		t.Fatalf("%s", raw)
	}
}

// The log on Windows moved from %LOCALAPPDATA% to the state folder: the
// old one is copied there once and left where it was.
func TestTheOldWindowsLogIsCopiedOnce(t *testing.T) {
	dir := t.TempDir()
	from := filepath.Join(dir, "old", "events.jsonl")
	to := filepath.Join(dir, "new", "audit", "events.jsonl")
	os.MkdirAll(filepath.Dir(from), 0o700)
	os.WriteFile(from, []byte("one\n"), 0o600)
	copyOnce(from, to)
	os.WriteFile(from, []byte("two\n"), 0o600)
	copyOnce(from, to)
	if raw, _ := os.ReadFile(to); string(raw) != "one\n" {
		t.Fatalf("%q", raw)
	}
	if raw, _ := os.ReadFile(from); string(raw) != "two\n" {
		t.Fatalf("%q", raw)
	}
}

// An approved Go change lands in lmice changes as lmice's own do: its
// action, the command without the approval flags, the question, and the
// error when it failed (power set, tweaks note and inbox changes went
// unrecorded once, as lmice hands them over with exec).
func TestAnApprovedChangeIsRecorded(t *testing.T) {
	log := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", log)
	args := os.Args
	defer func() { os.Args = args }()
	os.Args = []string{"lmice-go", "power", "set", "balanced", "-d", "sparebox", "-y"}
	device := ThisDevice
	defer func() { ThisDevice = device }()
	ThisDevice = func() string { return "controller" }
	RecordApproved("power.set", "Set sparebox's power profile from power-saver to balanced?", nil)
	RecordApproved("power.set", "Set sparebox's power profile from power-saver to balanced?", errors.New("sparebox: the profile did not change"))
	raw, _ := os.ReadFile(log)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%s", raw)
	}
	var done, failed Event
	json.Unmarshal([]byte(lines[0]), &done)
	json.Unmarshal([]byte(lines[1]), &failed)
	if done.Action != "power.set" || done.Outcome != "success" || done.Details["command"] != "lmice power set balanced -d sparebox" || done.Details["change"] != "Set sparebox's power profile from power-saver to balanced?" || done.Details["device"] != "controller" {
		t.Fatalf("%s", lines[0])
	}
	if failed.Outcome != "failure" || failed.Details["error"] != "sparebox: the profile did not change" || failed.Details["prev"] == "" {
		t.Fatalf("%s", lines[1])
	}
}
