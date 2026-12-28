package platform

import (
	"os"
	"strings"
	"testing"
)

func TestDeviceName(t *testing.T) {
	if got := DeviceName("sparebox"); got != "sparebox" {
		t.Fatalf("DeviceName(sparebox) = %q", got)
	}
	got := DeviceName("")
	if got == "" || strings.Contains(got, ".") {
		t.Fatalf("DeviceName() = %q, want a short host name", got)
	}
	old := NativeWindows
	defer func() { NativeWindows = old }()
	NativeWindows = true
	if host, _ := os.Hostname(); macLocalHostName() == "" && host != "" && DeviceName("") != strings.ToLower(DeviceName("")) {
		t.Fatal("a Windows device name is in small letters")
	}
}

func TestGoOnly(t *testing.T) {
	oldWindows, oldMac := NativeWindows, NativeMac
	defer func() { NativeWindows, NativeMac = oldWindows, oldMac }()
	NativeWindows, NativeMac = false, false
	if GoOnly() {
		t.Fatal("Linux lmice is not Go alone")
	}
	NativeWindows = true
	if !GoOnly() || !strings.Contains(GoOnlyName(), "lmice.exe") {
		t.Fatalf("Windows: GoOnly %v, %q", GoOnly(), GoOnlyName())
	}
	NativeWindows, NativeMac = false, true
	if !GoOnly() || !strings.Contains(GoOnlyName(), "macOS") {
		t.Fatalf("Mac: GoOnly %v, %q", GoOnly(), GoOnlyName())
	}
}

func TestOwnFleetName(t *testing.T) {
	old := FleetHere
	defer func() { FleetHere = old }()
	for _, c := range []struct{ name, kind, want string }{
		{"example", "own", "example"},
		{"example", "member", ""},
		{"example", "reached", ""},
		{"", "", ""},
	} {
		FleetHere = func() (string, string) { return c.name, c.kind }
		if got := OwnFleetName(); got != c.want {
			t.Errorf("%s fleet %q: OwnFleetName() = %q, want %q", c.kind, c.name, got, c.want)
		}
	}
}
