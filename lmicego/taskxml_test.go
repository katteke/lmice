package main

import (
	"os"
	"testing"
)

// pinnedTasks is each Task Scheduler task lmice registers, for made-up
// users and paths.
func pinnedTasks(checkouts func([]string, []string) string, link func(string, string) string, job func(taskJob, string, string, string) string, pull func(string, string, string, string) string) map[string]string {
	exe := `C:\Program Files\a&b "c"\lmice.exe`
	return map[string]string{
		"checkouts":    checkouts([]string{"checkouts", "update"}, []string{"~/Documents/forgejo/game-one", "~/Documents/forgejo/game two"}),
		"link":         link("S-1-5-21-1", exe),
		"attention":    job(attentionJob, "S-1-5-21-1", exe, "2026-11-26T12:00:00"),
		"tools-update": job(toolsUpdateJob, "S-1-5-21-1", exe, "2026-11-26T12:00:00"),
		"pull":         pull("S-1-5-21-1", exe, "2026-11-17T08:00:00", "server backup pull --yes"),
	}
}

// Each task's XML is exactly what Task Scheduler was given before the four
// were written by one builder (taskXML): testdata/tasks/NAME.xml.
func TestEachTaskSchedulerTaskIsPinned(t *testing.T) {
	// The pins name Windows' folder as a stock install writes it; a PC's own
	// SystemRoot may spell it otherwise (C:\windows).
	t.Setenv("SystemRoot", `C:\Windows`)
	for name, got := range pinnedTasks(checkoutsTaskXML, linkTaskXML, lmiceTaskXML, pullTaskXML) {
		want, err := os.ReadFile("testdata/tasks/" + name + ".xml")
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
		}
	}
}
