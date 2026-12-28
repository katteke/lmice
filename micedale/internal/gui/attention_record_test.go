package gui

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Attention page and its badge read the last regular run's record
// (lmice attention last), never the live list, which asks every device for
// a minute or more; the record is asked again after 10 s, not every visit.
func TestAttentionIsReadFromTheLastRunsRecord(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + argsFile + "\nprintf '{\"schema_version\":\"linuxmice.attention.last.v1\",\"run_at\":1,\"running\":false,\"items\":[],\"groups\":[]}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_RUNNER", "direct")
	server := linuxmiceTestServer(t)
	start := time.Now()
	for range 5 {
		if code, v := getLinuxMice(t, server, "/v1/linuxmice/attention"); code != http.StatusOK || !strings.Contains(string(v.Data), "attention.last.v1") {
			t.Fatalf("%d %+v", code, v)
		}
	}
	took := time.Since(start)
	args, _ := os.ReadFile(argsFile)
	if strings.TrimSpace(string(args)) != "attention last --format json" {
		t.Fatalf("five visits ran %q, want one attention last", args)
	}
	if linuxmiceTTL("attention") != linuxmiceRecordTTL {
		t.Fatal("the record counts as long as a live view")
	}
	t.Logf("five visits with a stand-in record: %v", took)
}

// The page says when the list was checked or that no check is recorded,
// and offers Check now; while a check runs it says so instead, and where
// changes are off it gives the command.
func TestTheAttentionPageOffersCheckNow(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: Check now was not drawn")
	}
	begin := strings.Index(fleetHTML, "    function attCheckNow(data, canChange) {")
	end := strings.Index(fleetHTML, "    // While a check runs, the record is asked for every 10 s.")
	if begin < 0 || end < begin || !strings.Contains(fleetHTML, `"No check is recorded yet"`) {
		t.Fatal("fleet.html: attCheckNow or the no-record line is missing")
	}
	script := `const state = {};
function esc(value) { return String(value ?? ""); }
function attCommandLine(command) { return "<cmd>" + command + "</cmd>"; }
` + fleetHTML[begin:end] + `
console.log(JSON.stringify([attCheckNow({ run_at: 0 }, true), attCheckNow({ running: true, running_since: 1 }, true), attCheckNow({}, false)]));
`
	run := exec.Command(node, "--input-type=commonjs")
	run.Stdin = strings.NewReader(script)
	raw, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, raw)
	}
	var got []string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if !strings.Contains(got[0], "data-att-check") || !strings.Contains(got[1], "A check is running") || strings.Contains(got[1], "data-att-check") || !strings.Contains(got[2], "<cmd>lmice attention notify</cmd>") {
		t.Fatal(got)
	}
}

func TestAttentionFailedSourcesOfferDiagnosticCommand(t *testing.T) {
	out := runPageScript(t, "attention-page", pageMarker(t, "formats"), `
const state = { caps: {}, attentionLog: {} }, view = {};
function $(id) { return id === "view" ? view : null; }
function showAttentionCount() {} function attCheckNow() { return ""; }
function pill() { return "warning"; } function esc(s) { return String(s); }
const data = { run_at: 1, items: [], sources: [{name: "backup", status: "error", detail: "unavailable"}] };
renderAttention(data); const failed = view.innerHTML;
data.sources[0].status = "ok"; renderAttention(data);
console.log(JSON.stringify([failed, view.innerHTML]));`)
	var pages [2]string
	if err := json.Unmarshal([]byte(out), &pages); err != nil {
		t.Fatal(err)
	}
	failed, healthy := pages[0], pages[1]
	const copyButton = `data-att-copy="lmice attention --format json"`
	if !strings.Contains(failed, "Could not check: backup (unavailable)") ||
		!strings.Contains(failed, copyButton) || !strings.Contains(failed, "Some checks failed.") ||
		strings.Contains(failed, "All clear") {
		t.Errorf("failed source: %s", failed)
	}
	if strings.Contains(healthy, "Could not check") || strings.Contains(healthy, copyButton) ||
		!strings.Contains(healthy, "All clear") {
		t.Errorf("healthy source: %s", healthy)
	}
}

// Check now is the attention-notify job, lmice attention notify --wait: a
// second press while it runs is the same job, never a second run.
func TestASecondCheckNowIsTheRunningJob(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	release := filepath.Join(dir, "release")
	fake := filepath.Join(dir, "lmice")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + argsFile + "\nwhile [ ! -e " + release + " ]; do sleep 0.02; done\nprintf '{}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", fake)
	t.Setenv("MICEDALE_RUNNER", "direct")
	t.Setenv("MICEDALE_ACTIONS", "1")
	server := linuxmiceTestServer(t)
	var first, second LinuxMiceJob
	for _, job := range []*LinuxMiceJob{&first, &second} {
		w := postJob(t, server, `{"kind":"attention-notify"}`, "")
		if w.Code != http.StatusAccepted {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		_ = json.Unmarshal(w.Body.Bytes(), job)
	}
	if first.ID != second.ID || !strings.HasSuffix(first.Command, "attention notify --wait") {
		t.Fatalf("two presses: %+v %+v", first, second)
	}
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if job, _ := server.linuxmice.job(first.ID); job.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the check did not end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if args, _ := os.ReadFile(argsFile); strings.Count(string(args), "attention notify") != 1 {
		t.Fatalf("lmice ran %q", args)
	}
}
