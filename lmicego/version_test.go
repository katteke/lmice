package main

import (
	"bytes"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/platform"
)

// Both spellings report the release even when the Rust component is older.
// The lmice-go alias still names the component on the first line.
func TestVersionNamesLmiceUnlessRunAsLmiceGo(t *testing.T) {
	oldVersion, oldTime := Version, Committed
	t.Cleanup(func() { Version, Committed = oldVersion, oldTime })
	Version, Committed = "example", "1234567890"
	wasWin, wasMac, wasName := platform.NativeWindows, platform.NativeMac, frontDoorName
	t.Cleanup(func() { platform.NativeWindows, platform.NativeMac, frontDoorName = wasWin, wasMac, wasName })
	platform.NativeWindows, platform.NativeMac = false, false
	for name, want := range map[string]string{
		"/home/admin/.local/bin/lmice": "lmice " + Version,
		"lmice":                        "lmice " + Version,
		"/usr/bin/lmice-go":            "lmice-go " + Version,
	} {
		frontDoorName = func() string { return name }
		if name != "/usr/bin/lmice-go" {
			want += "\ncommitted " + Committed
		}
		for _, arg := range []string{"version", "--version"} {
			var out bytes.Buffer
			if err := run([]string{arg}, &out); err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(out.String()); got != want {
				t.Errorf("%s %s: got %q, want %q", name, arg, got, want)
			}
		}
	}
}
