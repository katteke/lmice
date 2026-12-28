package gui

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A view's last answer outlives a restart of micedale: the next visit gets
// it at once, marked stale, while a fresh one is made; a plan is not kept,
// and a kept file is read back only for its own arguments.
func TestViewsAnswerAtOnceAfterARestart(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	counter := filepath.Join(dir, "runs")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\necho x >> " + counter + "\nprintf '{\"schema_version\":\"test.v1\",\"args\":\"%s\"}' \"$*\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	data := t.TempDir()
	cfg := Config{Listen: "127.0.0.1:0", DataDir: data, EnvFile: filepath.Join(data, "micedale.env"), DeviceID: "test-device", Scope: "private", Token: "test-token-0123456789abcdef0123456789"}
	runs := func() int {
		b, _ := os.ReadFile(counter)
		return strings.Count(string(b), "x")
	}

	first := NewServer(cfg)
	for _, view := range []string{"upkeep", "hardware", "attention", "remove-plan?name=opencode"} {
		if code, v := getLinuxMice(t, first, "/v1/linuxmice/"+view); code != http.StatusOK || v.Stale || len(v.Data) == 0 {
			t.Fatalf("%s: first visit %d %+v", view, code, v)
		}
	}
	if runs() != 4 {
		t.Fatalf("first visits ran lmice %d times, want 4", runs())
	}
	files, _ := filepath.Glob(filepath.Join(data, "views", "*.json"))
	if len(files) != 3 {
		t.Fatalf("kept %d answers, want upkeep's, hardware's and attention's (no plan): %v", len(files), files)
	}
	for _, f := range files {
		if info, err := os.Stat(f); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, info, err)
		}
	}

	// The restart: a new server with an empty memory.
	second := NewServer(cfg)
	code, v := getLinuxMice(t, second, "/v1/linuxmice/upkeep")
	if code != http.StatusOK || !v.Stale || !strings.Contains(string(v.Data), "upkeep --format json") {
		t.Fatalf("upkeep after a restart: %d %+v", code, v)
	}
	// The background refresh replaces it.
	upkeep := strings.Join(linuxmiceViews["upkeep"], "\x00")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, fresh, ok := second.linuxmice.getAny(upkeep); ok && fresh {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no fresh answer after the kept one was shown")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if runs() != 5 {
		t.Fatalf("lmice ran %d times, want 5 (one refresh)", runs())
	}
	// A plan waits for lmice as before.
	if _, v := getLinuxMice(t, second, "/v1/linuxmice/remove-plan?name=opencode"); v.Stale || runs() != 6 {
		t.Fatalf("the plan was kept: %+v (%d runs)", v, runs())
	}

	// A file under another key's name is not read back.
	hardware := strings.Join(linuxmiceViews["hardware"], "\x00")
	c := &linuxmiceCache{dir: filepath.Join(data, "views")}
	b, err := os.ReadFile(c.keptPath(hardware))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.keptPath(upkeep), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.kept(upkeep); ok {
		t.Fatal("a file kept for hardware was read back as upkeep's")
	}
	if _, ok := (&linuxmiceCache{}).kept(hardware); ok {
		t.Fatal("a cache without a directory read a kept answer")
	}
}
