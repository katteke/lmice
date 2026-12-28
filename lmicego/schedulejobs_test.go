package main

import (
	"os"
	"strings"
	"testing"
)

// Every Task Scheduler task lmice makes starts its program with no window:
// a console program started by a task as the signed-in user opens a window
// on the desktop at each run, which the user sees as a terminal that
// appears from nowhere (2026-12-09, the head backup pull's task, 10 minutes
// after sign-in). lmice's jobs go through lmicew.exe (taskLauncher); the
// checkouts task, which runs an integration's program on another PC, still
// through conhost.exe --headless (__CONHOST__).
func TestEveryLmiceTaskRunsWithoutAWindow(t *testing.T) {
	files := goSources(t)
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			// A task's program is a <Command> in XML or the Command of a
			// schedTask (taskxml.go, whose own <Command> line is the
			// builder's, filled from that field).
			isXML := strings.Contains(line, "<Command>") && f != "taskxml.go"
			isField := strings.Contains(string(raw), "schedTask{") && strings.HasPrefix(strings.TrimSpace(line), "Command:")
			if !isXML && !isField {
				continue
			}
			seen++
			// The one exception says why beside it: the link's restart on
			// failure needs lmice.exe's exit code.
			next := ""
			if i+1 < len(lines) {
				next = lines[i+1]
			}
			if !strings.Contains(line, "taskLauncher(exe)") && !strings.Contains(line, "__CONHOST__") && !strings.Contains(line+next, "<!-- window: ") {
				t.Errorf("%s:%d a task starts its program without lmicew.exe, so a window opens at each run: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
	if seen == 0 {
		t.Error("no task definitions found: the test reads the wrong folder")
	}
}

func TestPullTaskOpensNoWindow(t *testing.T) {
	x := pullTaskXML("S-1-5-21-1", `C:\lmice.exe`, "2026-11-17T08:00:00", "server backup pull --yes")
	if !strings.Contains(x, `<Command>C:\lmicew.exe</Command>`) || !strings.Contains(x, `<Arguments>server backup pull --yes</Arguments>`) {
		t.Errorf("the pull task does not start lmice.exe through lmicew.exe:\n%s", x)
	}
	if strings.Contains(x, "conhost") || strings.Contains(x, "--headless") {
		t.Errorf("the pull task goes through conhost.exe --headless:\n%s", x)
	}
}

// lmicew.exe is the program beside lmice.exe, wherever that is.
func TestTheLauncherIsBesideLmice(t *testing.T) {
	for exe, want := range map[string]string{
		`C:\Users\a&b\.lmice\lmice.exe`: `C:\Users\a&b\.lmice\lmicew.exe`,
		`C:\lmice.exe`:                  `C:\lmicew.exe`,
		`C:/x y/lmice.exe`:              `C:/x y/lmicew.exe`,
	} {
		if got := taskLauncher(exe); got != want {
			t.Errorf("%s: %s, want %s", exe, got, want)
		}
	}
}
