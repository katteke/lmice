package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A fake history in a temporary home: never a real one.
func writeHistory(t *testing.T, home string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// snapshot is every file and folder below root: its kind, size, time and
// content's SHA-256, to prove a pack changed nothing there.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			got[path] = "error " + err.Error()
			return nil
		}
		info, _ := d.Info()
		line := info.Mode().String() + " " + info.ModTime().String()
		if info.Mode().IsRegular() {
			raw, _ := os.ReadFile(path)
			sum := sha256.Sum256(raw)
			line += " " + hex.EncodeToString(sum[:])
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			to, _ := os.Readlink(path)
			line += " -> " + to
		}
		got[path] = line
		return nil
	})
	return got
}

func gunzip(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func pack(t *testing.T, home, folder string) PackReport {
	t.Helper()
	r, err := packConversations(home, folder, "mac", nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A Claude screenshot: base64 of 300 KiB of image, in 409,600 characters.
var claudeShot = `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":"looked"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + strings.Repeat("iVBO", 102400) + `"}}]}]},"uuid":"a1"}`

// A Codex screenshot: a data URL of 1,000 characters.
var codexShot = `{"type":"response_item","payload":{"content":[{"type":"input_image","image_url":"data:image/png;base64,` + strings.Repeat("A", 978) + `"}]}}`

// Every word stays; each screenshot becomes the note the integration
// writes, every other byte of its line as it was; a line it does not
// read as JSON stays as it is.
func TestThePackKeepsEveryWordAndLeavesOutTheScreenshots(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	lines := []string{
		`{"type":"summary","text":"plain, no picture"}`,
		claudeShot,
		codexShot,
		`not json but it says base64 and data:image/png;base64,` + strings.Repeat("A", 300),
		`{"a":"data:image/png;base64,short"}`,
		`{"type":"base64","media_type":"text/plain","data":"aGVsbG8="}`,
		`{"text":"héllo wörld, emoji 😀, says base64"}`,
		`{"last":"line without a newline"}`,
	}
	writeHistory(t, home, map[string]string{
		".claude/projects/-Users-mac/s1.jsonl":     strings.Join(lines, "\n"),
		".claude/projects/-Users-mac/notes.md":     "base64 data:image/png;base64," + strings.Repeat("A", 300) + "\n",
		".claude/history.jsonl":                    `{"display":"hi"}` + "\n",
		".codex/sessions/2026/10/24/rollout.jsonl": codexShot + "\n",
		".codex/session_index.jsonl":               `{"id":"x"}` + "\n",
	})
	before := snapshot(t, home)
	folder := filepath.Join(t.TempDir(), "conversations", "mac")
	r := pack(t, home, folder)
	if r.Packed != 5 || r.Unchanged != 0 || len(r.Failed) != 0 || r.Sessions != 4 || r.ImagesLeftOut != 3 {
		t.Fatalf("report: %+v", r)
	}
	if after := snapshot(t, home); !equalMaps(before, after) {
		t.Fatalf("the history changed:\nbefore %v\nafter  %v", before, after)
	}
	got := strings.Split(gunzip(t, filepath.Join(folder, "claude/projects/-Users-mac/s1.jsonl.gz")), "\n")
	want := append([]string{}, lines...)
	want[1] = strings.Replace(claudeShot, `"`+strings.Repeat("iVBO", 102400)+`"`, `"[screenshot left out of this copy: 300 KB]"`, 1)
	want[2] = strings.Replace(codexShot, `"data:image/png;base64,`+strings.Repeat("A", 978)+`"`, `"[screenshot left out of this copy: 0 KB]"`, 1)
	if len(got) != len(want) {
		t.Fatalf("%d lines, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d:\n got %.200s\nwant %.200s", i+1, got[i], want[i])
		}
	}
	// Not a transcript: as it is.
	if got := gunzip(t, filepath.Join(folder, "claude/projects/-Users-mac/notes.md.gz")); !strings.HasSuffix(got, strings.Repeat("A", 300)+"\n") {
		t.Errorf("notes.md changed: %.80s", got)
	}
	for _, name := range []string{"claude/history.jsonl.gz", "codex/session_index.jsonl.gz", "codex/sessions/2026/10/24/rollout.jsonl.gz", packManifest} {
		if !regularFile(filepath.Join(folder, name)) {
			t.Errorf("no %s in the copy", name)
		}
	}
	if !strings.Contains(textPack(r), "4 sessions") || !strings.Contains(textPack(r), "3 screenshots left out now") {
		t.Errorf("text: %s", textPack(r))
	}
}

func equalMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Only what changed is packed again; a session removed on the device stays
// in the copy, a file that shrank keeps its earlier copy beside the new
// one, and the source is never touched.
func TestThePackOnlyAddsAndNeverRemoves(t *testing.T) {
	needsPOSIXShell(t)
	home := t.TempDir()
	writeHistory(t, home, map[string]string{
		".claude/projects/p/a.jsonl":   `{"n":1}` + "\n",
		".claude/projects/p/b.jsonl":   `{"n":2}` + "\n",
		".codex/history.jsonl":         `{"h":1}` + "\n" + `{"h":2}` + "\n",
		".codex/sessions/old.jsonl.gz": "already compressed",
	})
	folder := filepath.Join(t.TempDir(), "mac")
	if r := pack(t, home, folder); r.Packed != 4 {
		t.Fatalf("first: %+v", r)
	}
	// Compressed already: copied as it is, under its own name.
	if raw, _ := os.ReadFile(filepath.Join(folder, "codex/sessions/old.jsonl.gz")); string(raw) != "already compressed" {
		t.Fatalf("a compressed file: %q", raw)
	}
	if r := pack(t, home, folder); r.Packed != 0 || r.Unchanged != 4 {
		t.Fatalf("second, nothing changed: %+v", r)
	}
	// a grows, b is removed on the device, history shrinks.
	writeHistory(t, home, map[string]string{
		".claude/projects/p/a.jsonl": `{"n":1}` + "\n" + `{"n":11}` + "\n",
		".codex/history.jsonl":       `{"h":2}` + "\n",
	})
	if err := os.Remove(filepath.Join(home, ".claude/projects/p/b.jsonl")); err != nil {
		t.Fatal(err)
	}
	// A new second for the times the manifest compares.
	later := time.Now().Add(2 * time.Second)
	for _, f := range []string{".claude/projects/p/a.jsonl", ".codex/history.jsonl"} {
		_ = os.Chtimes(filepath.Join(home, f), later, later)
	}
	before := snapshot(t, home)
	r := pack(t, home, folder)
	if r.Packed != 2 || r.Unchanged != 1 || len(r.Kept) != 1 {
		t.Fatalf("third: %+v", r)
	}
	if after := snapshot(t, home); !equalMaps(before, after) {
		t.Fatal("the history changed")
	}
	if got := gunzip(t, filepath.Join(folder, "claude/projects/p/a.jsonl.gz")); got != `{"n":1}`+"\n"+`{"n":11}`+"\n" {
		t.Errorf("a: %q", got)
	}
	if got := gunzip(t, filepath.Join(folder, "claude/projects/p/b.jsonl.gz")); got != `{"n":2}`+"\n" {
		t.Errorf("b, removed on the device, is gone from the copy: %q", got)
	}
	if got := gunzip(t, filepath.Join(folder, "codex/history.jsonl.gz")); got != `{"h":2}`+"\n" {
		t.Errorf("history now: %q", got)
	}
	if !strings.HasPrefix(r.Kept[0], filepath.Join(folder, "codex/history.jsonl.gz.bak-")) {
		t.Fatalf("kept: %v", r.Kept)
	}
	if got := gunzip(t, r.Kept[0]); got != `{"h":1}`+"\n"+`{"h":2}`+"\n" {
		t.Errorf("the earlier history was not kept: %q", got)
	}
	// The manifest keeps the removed session too.
	m := readPackManifest(filepath.Join(folder, packManifest))
	if len(m) != 4 {
		t.Errorf("manifest: %v", m)
	}
	if _, ok := m["claude/projects/p/b.jsonl"]; !ok {
		t.Errorf("the removed session left the manifest: %v", m)
	}
	// No temporary file is left for the copy's rsync to skip.
	_ = filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if strings.HasSuffix(path, ".part") {
			t.Errorf("left over: %s", path)
		}
		return nil
	})
}

// The integration's own manifest from an earlier pack is read as its own:
// what it packed and did not change since is not packed again.
func TestThePackContinuesTheIntegrationsCopy(t *testing.T) {
	home := t.TempDir()
	writeHistory(t, home, map[string]string{".claude/history.jsonl": `{"display":"hi"}` + "\n"})
	info, _ := os.Stat(filepath.Join(home, ".claude/history.jsonl"))
	folder := filepath.Join(t.TempDir(), "mac")
	writeHistory(t, folder, map[string]string{
		"claude/history.jsonl.gz": "its gzip",
		// As the integration writes it, and an entry of a file gone since.
		packManifest: `{"claude/history.jsonl":[` + jsonInt(info.Size()) + `,` + jsonInt(info.ModTime().Unix()) + `],"claude/projects/gone.jsonl":[5,1792418233]}`,
	})
	r := pack(t, home, folder)
	if r.Packed != 0 || r.Unchanged != 1 {
		t.Fatalf("%+v", r)
	}
	if raw, _ := os.ReadFile(filepath.Join(folder, "claude/history.jsonl.gz")); string(raw) != "its gzip" {
		t.Fatalf("repacked: %q", raw)
	}
	// A broken manifest: everything is packed again, nothing is lost.
	_ = os.WriteFile(filepath.Join(folder, packManifest), []byte("{broken"), 0o600)
	if r := pack(t, home, folder); r.Packed != 1 {
		t.Fatalf("after a broken manifest: %+v", r)
	}
}

func jsonInt(n int64) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// Links are not followed (nothing outside the history folders is opened,
// ~/Documents among them), and an unreadable folder leaves the rest.
func TestThePackOpensNothingOutsideTheHistory(t *testing.T) {
	needsPOSIXShell(t)
	if os.Getuid() == 0 {
		t.Skip("root reads every folder")
	}
	home := t.TempDir()
	writeHistory(t, home, map[string]string{
		"Documents/private.jsonl":         `{"secret":"base64"}` + "\n",
		".claude/projects/p/ok.jsonl":     `{"n":1}` + "\n",
		".claude/projects/shut/x.jsonl":   `{"n":2}` + "\n",
		".codex/sessions/2026/real.jsonl": `{"n":3}` + "\n",
	})
	_ = os.Symlink(filepath.Join(home, "Documents/private.jsonl"), filepath.Join(home, ".claude/projects/p/link.jsonl"))
	_ = os.Symlink(filepath.Join(home, "Documents"), filepath.Join(home, ".claude/projects/docs"))
	_ = os.Symlink(filepath.Join(home, "Documents"), filepath.Join(home, ".codex/archived_sessions"))
	shut := filepath.Join(home, ".claude/projects/shut")
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shut, 0o700) })
	folder := filepath.Join(t.TempDir(), "mac")
	r := pack(t, home, folder)
	if r.Packed != 2 || r.Sessions != 2 {
		t.Fatalf("%+v", r)
	}
	_ = filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(folder, path)
		if strings.Contains(rel, "private") || strings.Contains(rel, "link") || strings.Contains(rel, "docs") || strings.Contains(rel, "archived") {
			t.Errorf("followed a link: %s", rel)
		}
		return nil
	})
}

// The integration's rules, case by case: what is a screenshot, what stays.
func TestScreenshotsAreFoundAsTheIntegrationFindsThem(t *testing.T) {
	long := strings.Repeat("A", 190)
	for _, c := range []struct {
		line string
		want int
	}{
		{`{"type":"base64","media_type":"image/jpeg","data":"x"}`, 1},
		// Keys and values with escapes are read as what they say, but a
		// line without the word base64 as it is, is not read.
		{`{"t\u0079pe":"base64","media_type":"image\/png","data":"x"}`, 1},
		{`{"type":"base\u0036\u0034","media_type":"image/png","data":"x"}`, 0},
		{`{"type":"base64","media_type":"text/plain","data":"x"}`, 0},
		{`{"type":"base64","media_type":"image/png","data":5}`, 0},
		{`{"type":"base64","media_type":"image/png"}`, 0},
		// The last of a key, as a parsed object holds it.
		{`{"type":"base64","media_type":"image/png","data":"x","type":"text"}`, 0},
		// Inside a screenshot nothing else is looked at.
		{`{"type":"base64","media_type":"image/png","data":"x","thumb":"data:image/png;` + long + `xxxxxxxxxxxxxxxxxx"}`, 1},
		// A data URL: longer than 200, counted as the integration counts.
		{`["data:image/png;base64,` + long[:178] + `"]`, 0},
		{`["data:image/png;base64,` + long[:179] + `"]`, 1},
		{`"data:image/png;base64,` + long + `"`, 1},
		{`{"a":["data:image/gif;base64,` + long + `",{"b":"data:image/png;base64,` + long + `"}]}`, 2},
		{`{"a":"\u0064ata:image/png;base64,` + long + `"}`, 1},
		{`{"a":"Data:image/png;base64,` + long + `"}`, 0},
		// Not one JSON value, not UTF-8, or no "base64": as it is.
		{`{"type":"base64","media_type":"image/png","data":"x"} {}`, 0},
		{`{"type":"base64","media_type":"image/png","data":"x"`, 0},
		{`{"type":"base64","media_type":"image/png","data":"x",}`, 0},
		{`{"type":"base64","media_type":"image/png","data":"x\q"}`, 0},
		{"{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"x\x01\"}", 0},
		{"{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"x\xff\"}", 0},
		{`{"type":"base\u0036\u0034","media_type":"image/png","data":"x","n":01}`, 0},
		{`{"type":"bas64","media_type":"image/png","data":"x"}`, 0},
		{`  {"type" : "base64" , "media_type" : "image/png" , "data" : "x" , "n" : -1.5e+3 , "t" : true , "f" : false , "z" : null }  `, 1},
	} {
		if got := len(screenshotSpans([]byte(c.line))); got != c.want {
			t.Errorf("%.120s: %d screenshots, want %d", c.line, got, c.want)
		}
	}
	// The note's size is the integration's: characters × 3 / 4 / 1024,
	// a character being a UTF-16 code unit.
	var out bytes.Buffer
	n, _ := writeSlim(&out, []byte(`{"type":"base64","media_type":"image/png","data":"`+strings.Repeat("ab😀", 1024)+`"}`))
	if n != 1 || out.String() != `{"type":"base64","media_type":"image/png","data":"[screenshot left out of this copy: 3 KB]"}` {
		t.Fatalf("%d %s", n, out.String())
	}
}

// One very long line (a session with many screenshots) goes through whole.
func TestAVeryLongLineIsPackedWhole(t *testing.T) {
	big := `{"type":"base64","media_type":"image/png","data":"` + strings.Repeat("Q", 3<<20) + `"}`
	text := `{"n":1}` + "\n" + big + "\n" + `{"text":"` + strings.Repeat("w", 1<<20) + `"}`
	var out bytes.Buffer
	n, err := slimLines(strings.NewReader(text), &out)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	want := `{"n":1}` + "\n" + `{"type":"base64","media_type":"image/png","data":"[screenshot left out of this copy: 2304 KB]"}` + "\n" + `{"text":"` + strings.Repeat("w", 1<<20) + `"}`
	if out.String() != want {
		t.Fatalf("%d bytes, want %d", out.Len(), len(want))
	}
}

// On a Mac, `lmice conversations pack` runs here, also when the other
// device's copy asks for it over SSH without a terminal, into the
// device's own folder, with the one JSON report on stdout; for another
// device it goes to the fleet.
func TestAMacPacksItsOwnHistoryHere(t *testing.T) {
	home, _, calls := macHome(t)
	this := platform.DeviceName("")
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"conversations", "pack"}, false},
		{[]string{"conversations", "pack", "-d", this}, false},
		{[]string{"conversations", "pack", "-d", "srv1"}, true},
		{[]string{"conversations", "pack", "--fleet"}, true},
		{[]string{"conversations"}, true},
		{[]string{"conversations", "copy"}, true},
	} {
		name, opts, _ := cli.Parse(c.args)
		if got := reachWanted(name, opts); got != c.want {
			t.Errorf("%v: reach %v, want %v", c.args, got, c.want)
		}
	}
	writeHistory(t, home, map[string]string{".claude/projects/p/s.jsonl": codexShot + "\n"})
	t.Setenv("SSH_CONNECTION", "100.64.0.1 50000 100.64.0.2 22")
	var out strings.Builder
	if err := run([]string{"conversations", "pack", "--format", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 {
		t.Fatalf("passed on: %v", *calls)
	}
	var r PackReport
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil {
		t.Fatalf("not one JSON report: %v\n%s", err, out.String())
	}
	if r.Schema != conversationsSchema || r.Packed != 1 || r.ImagesLeftOut != 1 || r.Folder != filepath.Join(home, "Backups", "conversations", this) {
		t.Fatalf("%+v", r)
	}
	// Logged, as the integration's pack is.
	raw, _ := os.ReadFile(filepath.Join(home, "audit.jsonl"))
	if !strings.Contains(string(raw), `"action":"conversations.pack"`) {
		t.Errorf("change log: %s", raw)
	}
	// A trial run's own folder; a plan changes nothing.
	trial := filepath.Join(t.TempDir(), "trial")
	t.Setenv("LMICE_CONVERSATIONS", trial)
	if err := run([]string{"conversations", "pack", "-n"}, &out); err != cli.ErrPlanned || regularFile(filepath.Join(trial, this, packManifest)) {
		t.Fatalf("dry run: %v", err)
	}
	if err := run([]string{"conversations", "pack"}, &out); err != nil || !regularFile(filepath.Join(trial, this, "claude/projects/p/s.jsonl.gz")) {
		t.Fatalf("trial: %v", err)
	}
	if err := run([]string{"conversations", "pack", "extra"}, &out); cli.ExitCode(err) != 2 {
		t.Fatalf("extra word: %v", err)
	}
}

// The word base64 split across two reads of the line still counts, and a
// line of several reads keeps every byte around its screenshot.
func TestTheWordAcrossTwoReadsCounts(t *testing.T) {
	head := `{"pad":"`
	at := 256<<10 - 3 // where base64 starts: three letters in each read
	pad := strings.Repeat("p", at-len(head)-len(`","img":"data:image/png;`))
	line := head + pad + `","img":"data:image/png;base64,` + strings.Repeat("A", 500) + `","after":"é"}`
	if strings.Index(line, "base64") != at {
		t.Fatalf("base64 at %d", strings.Index(line, "base64"))
	}
	var out bytes.Buffer
	n, err := slimLines(strings.NewReader("{}\n"+line+"\r\n\n"), &out)
	want := "{}\n" + head + pad + `","img":"[screenshot left out of this copy: 0 KB]","after":"é"}` + "\r\n\n"
	if err != nil || n != 1 || out.String() != want {
		t.Fatalf("%d %v: %d bytes, want %d", n, err, out.Len(), len(want))
	}
}

// writeSlim writes one transcript line with each screenshot replaced by
// the note, and says how many.
func writeSlim(w io.Writer, line []byte) (int, error) {
	return slimLines(bytes.NewReader(line), w)
}

// screenshotSpans are the screenshots in one line, as the integration finds
// them: a line that does not say base64, is not UTF-8 or is not one JSON
// value has none. A screenshot is the `data` string of an object whose
// `type` is "base64" and whose `media_type` starts with "image/" (Claude's;
// nothing else inside that object is looked at), or a string longer than
// 200 that starts with "data:image/" (Codex's).
func screenshotSpans(line []byte) []jsonSpan {
	if !bytes.Contains(line, word64) {
		return nil
	}
	l := &lineReader{src: bytes.NewReader(line)}
	l.seek(0)
	return l.screenshots(0, int64(len(line)))
}
