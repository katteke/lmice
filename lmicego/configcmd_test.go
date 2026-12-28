package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lmice config shows each part and its source; one part's settings by name,
// a secret hidden; the private words never; a part that is none is a usage
// error naming the parts.
func TestConfigShowsEachPartAndItsSource(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	t.Setenv("LMICE_FLEET", fleet)
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "attention.toml"), "notify = \"desktop\"\nntfy_token = \"tk-not-shown\"\n")
	writeAt(t, filepath.Join(fleet, "laptop.toml"), "[fleet]\nname = \"office\"\n\n[[device]]\nname = \"laptop\"\n")
	writeAt(t, filepath.Join(fleet, "owner-words.txt"), "ExampleCorp = 2\n")
	var out bytes.Buffer
	if err := run([]string{"config"}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"lmice.toml: not there yet", "attention", "attention.toml", "device", "laptop.toml", "1 word(s), never shown"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "ExampleCorp") {
		t.Fatal("a private word was shown")
	}
	out.Reset()
	if err := run([]string{"config", "attention"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `notify = "desktop"`) || strings.Contains(out.String(), "tk-not-shown") {
		t.Fatalf("one part: %s", out.String())
	}
	out.Reset()
	if err := run([]string{"config", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Schema string `json:"schema_version"`
		Parts  []struct {
			Name   string `json:"name"`
			Source string `json:"source"`
		} `json:"parts"`
	}
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Schema != "linuxmice.config.v1" || len(v.Parts) != 4 {
		t.Fatalf("json: %v %s", err, out.String())
	}
	if err := run([]string{"config", "atention"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no part") {
		t.Fatalf("a typo: %v", err)
	}
	// lmice.toml beside the old file: it wins, and the old one is named left over.
	writeAt(t, filepath.Join(home, ".config", "linuxmice", "lmice.toml"), "[attention]\nnotify = \"phone\"  # 2026-11-30: the phone\n")
	out.Reset()
	if err := run([]string{"config"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "left over") || !strings.Contains(out.String(), "lmice.toml: "+filepath.Join(home, ".config", "linuxmice", "lmice.toml")) {
		t.Fatalf("with lmice.toml:\n%s", out.String())
	}
	_ = os.Remove(filepath.Join(home, ".config", "linuxmice", "lmice.toml"))
}
