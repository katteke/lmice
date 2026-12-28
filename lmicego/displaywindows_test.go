package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/cli"
)

// A virtual monitor that fails on the PC after the yes is recorded as the
// failure it was (the record once took the approval's own nil error).
func TestAFailedVirtualMonitorIsRecordedAsAFailure(t *testing.T) {
	home, _ := asWindows(t, "error=the driver's signature did not check out\n")
	err := runDisplay(cli.Options{Yes: true, Rest: []string{"virtual", "off"}}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("%v", err)
	}
	record, _ := os.ReadFile(filepath.Join(home, "changes.jsonl"))
	if !strings.Contains(string(record), `"display.virtual"`) || !strings.Contains(string(record), `"failure"`) {
		t.Errorf("record: %s", record)
	}
}

func TestDisplayWindowsArgs(t *testing.T) {
	for _, c := range []struct {
		words        []string
		action, size string
		bad          bool
	}{
		{nil, "status", "1920x1080", false},
		{[]string{"virtual", "on"}, "on", "1920x1080", false},
		{[]string{"virtual", "on", "--size", "2560x1440"}, "on", "2560x1440", false},
		{[]string{"virtual", "on", "--size=3840x2160"}, "on", "3840x2160", false},
		{[]string{"virtual", "off"}, "off", "1920x1080", false},
		{[]string{"virtual", "on", "--size", "1234x567"}, "", "", true},
		{[]string{"virtual", "on", "--connector", "HDMI-A-1"}, "", "", true},
		{[]string{"virtual"}, "", "", true},
		{[]string{"virtual", "maybe"}, "", "", true},
		{[]string{"virtual", "on", "--size", "1920x1080'; Remove-Item C:\\"}, "", "", true},
	} {
		action, size, err := displayWindowsArgs(c.words)
		if c.bad {
			if err == nil {
				t.Errorf("%q: no usage error", c.words)
			}
			continue
		}
		if err != nil || action != c.action || size != c.size {
			t.Errorf("%q: %q %q %v, want %q %q", c.words, action, size, err, c.action, c.size)
		}
	}
}

// The script carries the pinned download and checks, and no word is left
// unfilled.
func TestDisplayWindowsScriptIsFilledAndChecksWhatItInstalls(t *testing.T) {
	script, err := displayWindowsFill("on", "2560x1440")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "@") && strings.Contains(script, "@ACTION@") {
		t.Fatal("a word is left unfilled")
	}
	for _, want := range []string{
		"$width = 2560", "$height = 1440", "$action = 'on'",
		vddURL, vddSHA256,
		"Get-FileHash", "Get-AuthenticodeSignature", "O=SignPath Foundation",
		"$store.Remove($cert)", ".bak-", "Disable-PnpDevice", "monitors=", "WmiMonitorConnectionParams", `-notmatch '^DISPLAY\\MTT'`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	for _, word := range []string{"@ACTION@", "@WIDTH@", "@HEIGHT@", "@URL@", "@SHA256@", "@RELEASE@"} {
		if strings.Contains(script, word) {
			t.Errorf("%s left in the script", word)
		}
	}
	if _, err := displayWindowsFill("on", "big"); err == nil {
		t.Error("a size that is no WIDTHxHEIGHT was filled in")
	}
}
