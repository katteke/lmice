package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAssistantMCPBoundary(t *testing.T) {
	p := mcpPlace{assistant: true}
	old := mcpLmiceJSON
	defer func() { mcpLmiceJSON = old }()
	calls := 0
	mcpLmiceJSON = func(args ...string) ([]byte, error) {
		calls++
		switch strings.Join(args, " ") {
		case "fleet list":
			return []byte(`{"machines":[{"id":"desk","offline":"PRIVATE","ssh":"PRIVATE"}]}`), nil
		case "backups":
			return []byte(`{"status":"ok","export":{"newest_age_seconds":52,"from":"PRIVATE"},"usb":{"device":"PRIVATE"}}`), nil
		case "attention last":
			return []byte(`{"run_at":123,"items":[{"severity":"warn","detail":"PRIVATE"}]}`), nil
		default:
			t.Fatal(args)
			return nil, nil
		}
	}
	if tools, _ := p.tools(); len(tools) != 3 {
		t.Fatal(tools)
	}
	for name, want := range map[string]string{"backup_status": "52", "alert_counts": "warn", "fleet_status": "desk"} {
		r := p.call(name, nil)
		if r["isError"] != false || strings.Contains(fmt.Sprint(r), "PRIVATE") || !strings.Contains(fmt.Sprint(r), want) {
			t.Fatal(r)
		}
	}
	for _, name := range []string{"lmice", "vault_get", "fleet_exec", "start_coding", "coding_status", "service_restart"} {
		if p.call(name, nil)["isError"] != true {
			t.Fatal(name)
		}
	}
	p.project = t.TempDir()
	if tools, _ := p.tools(); len(tools) != 8 {
		t.Fatal(tools)
	}
	for _, name := range []string{"fleet_status", "start_coding"} {
		if p.call(name, map[string]any{"command": "anything"})["isError"] != true {
			t.Fatal(name)
		}
	}
	place := func() mcpPlace { return p }
	if mcpRespond(`{"method":"tools/call","params":{"name":"backup_status"}}`, place) != nil || calls != 3 {
		t.Fatal("notification executed a tool")
	}
	r := mcpRespond(`{"id":7,"method":"tools/call","params":{"name":"start_coding","arguments":"wrong"}}`, place)
	if !strings.Contains(fmt.Sprint(r), "invalid arguments") {
		t.Fatal(r)
	}
	mcpLmiceJSON = func(...string) ([]byte, error) { return []byte(`{"error":"PRIVATE"}`), nil }
	if p.call("backup_status", nil)["isError"] != true {
		t.Fatal("missing data accepted")
	}
}

func TestAssistantCodingTerminal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux controller")
	}
	project := t.TempDir()
	script := `#!/bin/sh
case "$1" in
has-session) test -f "$TEST_PROJECT/started" ;;
new-session)
 test "$*" = "new-session -d -s assistant-code -c $TEST_PROJECT codex --sandbox workspace-write --ask-for-approval on-request" || exit 1
 echo started >>"$TEST_PROJECT/started";;
*) exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(project, "tmux"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", project)
	t.Setenv("TEST_PROJECT", project)
	p := mcpPlace{assistant: true, project: project}
	for _, name := range []string{"start_coding", "start_coding", "coding_status"} {
		if r := p.call(name, nil); r["isError"] != false || !strings.Contains(fmt.Sprint(r), "open: true") {
			t.Fatal(r)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(project, "started")); err != nil || string(raw) != "started\n" {
		t.Fatal("expected exactly one launch")
	}
}

func TestPhoneDelegateRejectsUnauthenticatedAndInvalid(t *testing.T) {
	for _, input := range []map[string]any{
		{"action": "new", "id": "", "message": "hello"},
		{"action": "new", "id": "", "message": "hello", "source_ms": "0"},
		{"action": "read", "id": "../../etc", "message": "hello", "source_ms": fmt.Sprint(time.Now().UnixMilli())},
	} {
		if phoneDelegate(input)["isError"] != true {
			t.Fatalf("accepted invalid event: %v", input)
		}
	}
}

func TestPhoneDelegateReadAndReplay(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	old := runPhoneDelegate
	oldVerify := verifyPhoneDelegate
	defer func() { verifyPhoneDelegate = oldVerify }()
	verifyPhoneDelegate = func(map[string]any) bool { return true }
	defer func() { runPhoneDelegate = old }()
	calls := 0
	runPhoneDelegate = func(_ context.Context, action, id, prompt string) (string, error) {
		calls++
		if action != "read" || id != "latest" || prompt != "Read coding task latest" {
			t.Fatal(action, id, prompt)
		}
		return "completed result", nil
	}
	event := map[string]any{"action": "read", "id": "latest", "message": "Read coding task latest", "source_ms": fmt.Sprint(time.Now().UnixMilli())}
	result := phoneDelegate(event)
	if result["isError"] != false || !strings.Contains(fmt.Sprint(result), "completed result") {
		t.Fatal(result)
	}
	if phoneDelegate(event)["isError"] != true || calls != 1 {
		t.Fatal("event replay was accepted")
	}
}

func TestPhoneDelegateRejectsFailedVerification(t *testing.T) {
	old := verifyPhoneDelegate
	defer func() { verifyPhoneDelegate = old }()
	verifyPhoneDelegate = func(map[string]any) bool { return false }
	result := phoneDelegate(map[string]any{"action": "new", "id": "", "message": "Delegate new coding task: test", "source_ms": fmt.Sprint(time.Now().UnixMilli())})
	if result["isError"] != true {
		t.Fatal(result)
	}
}

func TestPhoneDelegateCompletionAndReplay(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	old, verify := runPhoneDelegate, verifyPhoneDelegate
	defer func() { runPhoneDelegate, verifyPhoneDelegate = old, verify }()
	verifyPhoneDelegate = func(input map[string]any) bool { return len(input) == 4 || len(input) == 5 }
	root, _ := outsiderRoot(true)
	dir, err := outsiderNew(root, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	id := filepath.Base(dir)
	if err = os.WriteFile(filepath.Join(dir, "result"), []byte("completed in original chat"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	runPhoneDelegate = func(_ context.Context, action, idArg, prompt string) (string, error) {
		calls++
		if action != "project" || idArg != "" {
			t.Fatal(action, idArg)
		}
		return id, nil
	}
	event := map[string]any{"action": "project", "id": "", "message": "Start project task begin review files", "source_ms": fmt.Sprint(time.Now().UnixMilli())}
	check := func(ok bool) {
		t.Helper()
		r := phoneDelegate(event)
		if (r["isError"] == false) != ok || ok && !strings.Contains(fmt.Sprint(r), "completed in original chat") {
			t.Fatal(r)
		}
	}
	check(true)
	check(false)
	event["wait"] = "1111111111111111"
	check(false)
	event["wait"] = id
	check(true)
	verified := 0
	verifyPhoneDelegate = func(map[string]any) bool { verified++; return verified == 1 }
	check(false)
	if verified != 2 {
		t.Fatal("missing pre-delivery event verification")
	}
	verifyPhoneDelegate = func(map[string]any) bool { return true }
	event["source_ms"] = fmt.Sprint(time.Now().Add(-time.Minute).UnixMilli())
	check(false)
	if calls != 1 {
		t.Fatal("duplicate launch", calls)
	}
}
