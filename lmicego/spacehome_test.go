package main

import (
	"strings"
	"testing"
)

// space's reader on a Windows PC leaves the profile's walk to lmice.exe and
// runs the rest of the script; when lmice.exe does not answer, the whole
// script with its own walk.
func TestSpaceOnWindowsLeavesTheProfilesWalkToLmiceExe(t *testing.T) {
	if !strings.Contains(spaceWindowsProbe, spaceWindowsHomeLoop) {
		t.Fatal("space-windows.ps1 no longer holds the home loop the reader takes out")
	}
	reader := spaceWindowsReader()
	if strings.Count(reader, spaceWindowsHomeLoop) != 1 || !strings.Contains(reader, "probe space-home") {
		t.Fatalf("the walk is in the fallback alone, lmice.exe's probe first: %s", reader)
	}
	if why := powershellStdinRefusal(reader); why != "" {
		t.Fatal(why)
	}
}
