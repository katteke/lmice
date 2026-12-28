//go:build linux

package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSlotRelay(t *testing.T) {
	components, err := filepath.Abs("../components")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_COMPONENTS", components)
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("PATH", dir)
	const thread = "00000000-0000-4000-8000-000000000001"
	t.Setenv("CODEX_THREAD_ID", thread)
	client := slotClient{"a", dir, "codex", "codex", 42, "1", ""}
	original := slotProcess
	defer func() { slotProcess = original }()
	slotProcess = func(string) (slotClient, error) { return client, nil }
	if err := os.WriteFile("codex", []byte(`#!/bin/sh
[ "$#" = 5 ] && [ "$1" = queue ] && [ "$2" = --thread ] && [ "$3" = "$CODEX_THREAD_ID" ] && [ "$4" = --message ] || exit 1
printf '%s\n' "$5" >>calls
`), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := func(args, text string) error {
		return slotCommand(strings.Fields(args), strings.NewReader(text), io.Discard)
	}
	base, _ := slotFile()
	path := slotPath(base, "a")
	read := map[string]any{"slot": "a", "action": "read"}
	if slotTool(dir, read)["isError"] != true {
		t.Fatal("unshared")
	}
	client.SessionID = thread[:35] + "2"
	if cmd("share a", "") == nil {
		t.Fatal("different reported thread")
	}
	client.SessionID = ""
	if err := cmd("share a", ""); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{{"slot": "b", "action": "ask"}, {"slot": "a", "action": "ask", "text": "prompt"}, {"slot": "a", "action": "exec"}} {
		if slotTool(dir, args)["isError"] != true {
			t.Fatal(args)
		}
	}
	client.Started = "2"
	if slotTool(dir, read)["isError"] != true {
		t.Fatal("reused client")
	}
	client.Started = "1"
	if slotTool(dir+"/other", read)["isError"] != true {
		t.Fatal("wrong project")
	}
	replies := make(chan bool, 2)
	for range 2 {
		go func() {
			_, queued, err := requestSlot(path, "a", dir, "ask")
			if err != nil {
				t.Error(err)
			}
			replies <- queued
		}()
	}
	if <-replies == <-replies {
		t.Fatal("expected one request")
	}
	g, err := readGrant(path, "a", dir)
	calls, _ := os.ReadFile("calls")
	if err != nil || g.Request == "" || strings.Count(string(calls), "Phone assistant status check") != 1 || !strings.Contains(string(calls), "reply "+g.Request) {
		t.Fatal(err, string(calls))
	}
	if strings.Contains(string(calls), "Reply only") || !strings.Contains(string(calls), "report the outcome here") || !strings.Contains(string(calls), "Continue any ongoing owner task") {
		t.Fatal("phone check must leave the owner conversation active")
	}
	reply := "reply " + g.Request
	t.Setenv("CODEX_THREAD_ID", thread[:35]+"2")
	if cmd("share a", "") == nil || cmd(reply, "answer") == nil {
		t.Fatal("wrong thread")
	}
	t.Setenv("CODEX_THREAD_ID", thread)
	if err := cmd("share a", ""); err != nil {
		t.Fatal(err)
	}
	if cmd("reply stale", "answer") == nil || cmd(reply, "two\nlines") == nil || cmd(reply, strings.Repeat("x", 601)) == nil {
		t.Fatal("invalid reply")
	}
	if err := cmd(reply, "building"); err != nil {
		t.Fatal(err)
	}
	if cmd("share a", "") != nil || cmd(reply, "replace") == nil {
		t.Fatal("second answer")
	}
	if got := fmt.Sprint(slotTool(dir, read)); !strings.Contains(got, "building") || strings.Contains(got, thread) {
		t.Fatal(got)
	}
	if got := fmt.Sprint(slotTool(dir, map[string]any{"slot": "Mobilemux slot A", "action": "ask"})); !strings.Contains(got, `"reused_reply":true`) || !strings.Contains(got, "building") {
		t.Fatal(got)
	}
	g.Requested = time.Now().Unix() - 901
	g.Answer = "previous"
	if err := g.save(path); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "A", "slot A", "Mobailmux slot A", "Mobilemux A", "Mobile  Mux slot A", "MBX cell A"} {
		got := fmt.Sprint(slotTool(dir, map[string]any{"slot": name, "action": "read"}))
		if !strings.Contains(got, `"next_action":"ask"`) || !strings.Contains(got, `"state":"shared"`) || strings.Contains(got, "previous") || strings.Contains(got, "requested_at") {
			t.Fatal(name, got)
		}
	}
	for _, name := range []string{"Mobilemux slot B", "slot A or B", "Mobilemux A run", "slot", "A;", "mobilemux slot K"} {
		if slotTool(dir, map[string]any{"slot": name, "action": "ask"})["isError"] != true {
			t.Fatal(name)
		}
	}
	calls, _ = os.ReadFile("calls")
	if strings.Count(string(calls), "Phone assistant status check") != 1 {
		t.Fatal("reads or rejected names queued a request")
	}
	fresh, queued, err := requestSlot(path, "a", dir, "ask")
	if err != nil || !queued || fresh.Request == g.Request || fresh.Answer != "" {
		t.Fatal("fresh request", err)
	}
	fresh.Requested = time.Now().Add(-slotLifetime - time.Second).Unix()
	if err := fresh.save(path); err != nil {
		t.Fatal(err)
	}
	if cmd("reply "+fresh.Request, "late") == nil {
		t.Fatal("accepted late reply")
	}
	if got := fmt.Sprint(slotTool(dir, read)); !strings.Contains(got, `"state":"shared"`) {
		t.Fatal(got)
	}
	var pic bytes.Buffer
	if err := png.Encode(&pic, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-time.Minute).UnixMilli()
	input := map[string]any{"source_ms": strconv.FormatInt(stamp, 10), "slot": "a", "message": "Please send this example to slot A", "image": base64.StdEncoding.EncodeToString(pic.Bytes())}
	handoff := func() bool { return phoneHandoff(dir, input)["isError"] == false }
	if handoff() || cmd("receive b", "") == nil || cmd("receive a", "") != nil {
		t.Fatal("opt in separately")
	}
	input["slot"] = "b"
	if handoff() {
		t.Fatal("wrong slot")
	}
	input["slot"] = "a"
	photo := input["image"]
	input["image"] = "dGVzdA=="
	if handoff() {
		t.Fatal("invalid image accepted")
	}
	input["image"] = photo
	if handoff() {
		t.Fatal("delivery without cleanup timer")
	}
	if err := os.WriteFile("systemd-run", []byte(`#!/bin/sh
[ "$7" = mcp ] && [ "$8" = slot ] && [ "$9" = prune ]
`), 0700); err != nil {
		t.Fatal(err)
	}
	if !handoff() || handoff() {
		t.Fatal("expected one delivery")
	}
	g, err = loadGrant(path)
	if err != nil || g.Inbox == nil || !g.Inbox.Photo {
		t.Fatal("no photo")
	}
	calls, _ = os.ReadFile("calls")
	if strings.Contains(string(calls), "this example") || !strings.Contains(string(calls), "inbox "+g.Inbox.ID) {
		t.Fatal("queue boundary")
	}
	inbox := "inbox " + g.Inbox.ID
	t.Setenv("CODEX_THREAD_ID", thread[:35]+"2")
	if cmd(inbox, "") == nil {
		t.Fatal("wrong recipient")
	}
	t.Setenv("CODEX_THREAD_ID", thread)
	var result bytes.Buffer
	if err := slotCommand(strings.Fields(inbox), nil, &result); err != nil || !strings.Contains(result.String(), "this example") {
		t.Fatal("cannot read note", err)
	}
	photoPath := g.Inbox.photoPath(path)
	data, err := os.ReadFile(photoPath)
	if err != nil || !bytes.HasPrefix(data, []byte{0xff, 0xd8}) {
		t.Fatal("missing sanitized photo")
	}
	g, _ = loadGrant(path)
	g.Inbox.Created = time.Now().Add(-20 * time.Second).Unix()
	if g.save(path) != nil || handoff() {
		t.Fatal("replayed a read message")
	}
	if cmd("prune", "") != nil || cmd(inbox, "") != nil {
		t.Fatal("pruned current message")
	}
	g.Inbox.Created = time.Now().Add(-slotLifetime - time.Second).Unix()
	if g.save(path) != nil || cmd(inbox, "") == nil {
		t.Fatal("stale note")
	}
	if cmd("prune", "") != nil {
		t.Fatal("prune")
	}
	g, err = loadGrant(path)
	if err != nil || g.Inbox != nil || handoff() {
		t.Fatal("expiry or replay protection")
	}
	if _, err := os.Stat(photoPath); !os.IsNotExist(err) {
		t.Fatal("expired photo retained")
	}
	input["source_ms"] = strconv.FormatInt(stamp+1, 10)
	if err := os.Remove("codex"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := requestSlot(path, "a", dir, "ask"); err == nil {
		t.Fatal("missing queue")
	}
	if handoff() {
		t.Fatal("missing queue accepted")
	}
	if err := os.WriteFile("codex", []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if handoff() {
		t.Fatal("uncertain delivery reported as success")
	}
	g, err = loadGrant(path)
	if err != nil || g.Inbox == nil || cmd("inbox "+g.Inbox.ID, "") != nil {
		t.Fatal("uncertain delivery lost its note")
	}
	photoPath = g.Inbox.photoPath(path)
	if cmd("off", "") != nil || slotTool(dir, read)["isError"] != true {
		t.Fatal("revoke")
	}
	if _, err := os.Stat(photoPath); !os.IsNotExist(err) {
		t.Fatal("revoked photo retained")
	}
}

func TestIndependentSlotProjects(t *testing.T) {
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	t.Setenv("PATH", runtimeDir)
	base, _ := slotFile()
	a := slotClient{"a", t.TempDir(), "codex", "codex", 42, "1", ""}
	d := slotClient{"d", t.TempDir(), "codex", "codex", 43, "2", ""}
	const first = "00000000-0000-4000-8000-000000000001"
	const second = "00000000-0000-4000-8000-000000000002"
	original := slotProcess
	defer func() { slotProcess = original }()
	slotProcess = func(s string) (slotClient, error) {
		if s == "d" {
			return d, nil
		}
		return a, nil
	}
	old := slotGrant{Client: a, Thread: first, Receive: true, Request: "old", Requested: time.Now().Unix(), Answer: "first"}
	if err := old.save(base); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_THREAD_ID", second)
	t.Chdir(d.Folder)
	cmd := func(args string) error {
		return slotCommand(strings.Fields(args), strings.NewReader("second"), io.Discard)
	}
	if cmd("share d") != nil || cmd("receive d") != nil || cmd("off") == nil || cmd("share ../d") == nil {
		t.Fatal("independent opt-in")
	}
	read := func(s string) map[string]any { return slotTool(a.Folder, map[string]any{"slot": s, "action": "read"}) }
	if read("d")["isError"] != true {
		t.Fatal("project not allowed")
	}
	t.Setenv("LMICE_ASSISTANT_SLOT_D", d.Folder)
	if read("cell D")["isError"] != false || read("b")["isError"] != true || slotProject("", "d") != "" {
		t.Fatal("project isolation")
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "codex"), []byte("#!/bin/sh\n[ \"$3\" = \"$CODEX_THREAD_ID\" ]\n"), 0700); err != nil {
		t.Fatal(err)
	}
	path := slotPath(base, "d")
	g, queued, err := requestSlot(path, "d", d.Folder, "ask")
	if err != nil || !queued || cmd("reply "+g.Request) != nil {
		t.Fatal("D reply", err)
	}
	if !strings.Contains(fmt.Sprint(read("a")), "first") || !strings.Contains(fmt.Sprint(read("d")), "second") {
		t.Fatal("crossed replies")
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "systemd-run"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	note := map[string]any{"slot": "d", "source_ms": strconv.FormatInt(time.Now().UnixMilli(), 10), "message": "Send this to cell D", "image": ""}
	if phoneHandoff(a.Folder, note)["isError"] != false {
		t.Fatal("D handoff")
	}
	g, err = loadGrant(path)
	if err != nil || g.Inbox == nil || cmd("inbox "+g.Inbox.ID) != nil {
		t.Fatal("D inbox")
	}
	t.Setenv("CODEX_THREAD_ID", first)
	t.Chdir(a.Folder)
	if cmd("inbox "+g.Inbox.ID) == nil || cmd("reply "+g.Request) == nil {
		t.Fatal("cross-thread access")
	}
	if cmd("off d") != nil || read("d")["isError"] != true || !strings.Contains(fmt.Sprint(read("a")), "first") {
		t.Fatal("revoke D only")
	}
}

func TestSlotExplicitReshareAfterDeadClient(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XDG_RUNTIME_DIR", dir)
	const thread = "00000000-0000-4000-8000-000000000001"
	t.Setenv("CODEX_THREAD_ID", thread)
	client := slotClient{"a", dir, "codex", "codex", os.Getpid(), "new", ""}
	original := slotProcess
	defer func() { slotProcess = original }()
	slotProcess = func(string) (slotClient, error) { return client, nil }
	path := filepath.Join(dir, "lmice-slot.json.a")
	old := slotGrant{Client: slotClient{"a", dir, "codex", "codex", 2147483647, "old", ""}, Thread: thread, Receive: true, Request: "old", Inbox: &slotNote{ID: "old", Message: "old", Photo: true}}
	if err := os.WriteFile(old.Inbox.photoPath(path), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := old.save(path); err != nil {
		t.Fatal(err)
	}
	if err := slotAt(path, []string{"share", "a"}, strings.NewReader(""), io.Discard); err != nil {
		t.Fatal(err)
	}
	got, err := loadGrant(path)
	if err != nil || got.Client != client || got.Receive || got.Inbox != nil || got.Request != "" {
		t.Fatalf("fresh grant: %+v %v", got, err)
	}
	if _, err := os.Stat(old.Inbox.photoPath(path)); !os.IsNotExist(err) {
		t.Fatal("stale photo remains")
	}
	for _, pid := range []int{0, -1, os.Getppid(), os.Getpid()} {
		if slotClientGone(pid) {
			t.Fatalf("unsafe replacement for PID %d", pid)
		}
	}
	old.Inbox.ID = "../../other"
	if err := old.save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := loadGrant(path); err == nil {
		t.Fatal("invalid photo ID accepted")
	}
	old.Inbox = nil
	old.Client.PID = os.Getpid()
	old.Client.Started = "different"
	if err := old.save(path); err != nil {
		t.Fatal(err)
	}
	if err := slotAt(path, []string{"share", "a"}, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("live PID must block replacement")
	}
}
