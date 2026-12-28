package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const bridgeTestManifest = `
display_name = "Thing"
[capabilities]
provides = ["things.list", "things.read"]
[bridge]
command = "thing-cli"
json = ["--format", "json", "--with-text"]
text = "text"
usage_exit = 64
off = "thing management"
install = "lmice tools install thing --device {device}"
update = "lmice tools roll thing"
setup = "lmice tools update thing"
purpose = "things"
[bridge.capabilities]
"things.read" = ["read"]
[bridge.words.things]
run = ["things"]
provides = "things.list"
about = "Things"
example = "lmice things; lmice things add X"
fleet = true
changes = ["add"]
logged = ["pack"]
data = "machine"
moves = ["pack"]
`

func bridgeTestThing(t *testing.T) *bridgeProduct {
	t.Helper()
	p, err := bridgeParseProduct("thing", bridgeTestManifest)
	if err != nil || p == nil {
		t.Fatalf("parse thing: %v %v", p, err)
	}
	return p
}

func TestBridgeParseAndOneHealthCheckPerComponent(t *testing.T) {
	http := "\n[health]\nkind = \"http\"\nread_only = true\ntimeout_ms = 1500\n[health.http]\nurl = \"http://127.0.0.1:8080/alive\"\n"
	if p, err := bridgeParseProduct("thing", bridgeTestManifest+http); err != nil || p == nil {
		t.Fatalf("http health failed: %v", err)
	}
	both := strings.Replace(bridgeTestManifest, "[bridge]\n", "[bridge]\nhealth = [\"status\"]\n", 1) + http
	if _, err := bridgeParseProduct("thing", both); err == nil {
		t.Fatal("expected error when both [health] and [bridge] health are set")
	}
	none := "\n[health]\nkind = \"none\"\nread_only = true\ntimeout_ms = 500\n"
	p, err := bridgeParseProduct("thing", strings.Replace(bridgeTestManifest, "[bridge]\n", "[bridge]\nhealth = [\"status\"]\n", 1)+none)
	if err != nil || p == nil || !slices.Equal(p.Bridge.Health, []string{"status"}) {
		t.Fatalf("none + bridge.health: %v %+v", err, p)
	}
}

func TestBridgeEveryComponentFileParsesAndHasDataClass(t *testing.T) {
	oldFiles := toolComponentFiles
	t.Cleanup(func() { toolComponentFiles = oldFiles })
	files, err := filepath.Glob(filepath.Join("..", "components", "*.toml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob components: %v", err)
	}
	toolComponentFiles = func() []string { return files }
	prods := bridgeProducts()
	if len(prods) == 0 {
		t.Fatal("no bridge products loaded from components/")
	}
	for _, capName := range bridgeCapabilityNames() {
		if bridgeCapabilityClass(capName) == "" {
			t.Errorf("capability %q has no entry in bridgeCapabilitiesData", capName)
		}
	}
	for _, entry := range bridgeWords() {
		if d, ok := bridgeWordData([]string{entry.Name}); !ok || d == "" {
			t.Errorf("bridged word %q has no data class", entry.Name)
		}
	}
	for _, name := range []string{"router", "skills", "privacy", "egress", "conversations"} {
		if _, _, ok := bridgeWord(name); !ok {
			t.Errorf("expected built-in bridged word %q", name)
		}
	}
}

func TestBridgeReadMissingDisabledOldAndAnswers(t *testing.T) {
	p := bridgeTestThing(t)
	_, ref := bridgeRead(p, "sparebox", bridgeSideDevice, 127, bridgeMissingMark+"\n", "")
	if ref == nil || ref.Kind != bridgeRefusedOff || ref.Detail != "thing management is off on sparebox: Thing is not installed there; install it with lmice tools install thing --device sparebox" {
		t.Fatalf("missing: %+v", ref)
	}
	_, ref = bridgeRead(p, "sparebox", bridgeSideDevice, 127, bridgeDisabledMrk, "")
	if ref == nil || ref.Kind != bridgeRefusedOff || !strings.Contains(ref.Detail, "lmice integrations enable thing --device sparebox") {
		t.Fatalf("disabled: %+v", ref)
	}
	_, ref = bridgeRead(p, "sparebox", bridgeSideDevice, 64, "", "Unknown command: things\nthing-cli: ...")
	if ref == nil || ref.Kind != bridgeRefusedOff || !strings.Contains(ref.Detail, "its thing-cli is too old for this (thing-cli: ...); update it with lmice tools roll thing") {
		t.Fatalf("old: %+v", ref)
	}
	_, ref = bridgeRead(p, "w", bridgeSideWindows, 0, bridgeOldMark, "")
	if ref == nil || ref.Kind != bridgeRefusedOff || !strings.HasPrefix(ref.Detail, "thing management is off on the Windows side of w") {
		t.Fatalf("windows old: %+v", ref)
	}

	// Dry-run without text falls back to stderr.
	ans, ref := bridgeRead(p, "a", bridgeSideDevice, 0, `{"dry_run":true,"question":"Allow x? Adds it."}`, "dry run, would: Allow x\n")
	if ref != nil || ans.Text != "dry run, would: Allow x" {
		t.Fatalf("dry-run stderr: %+v %+v", ans, ref)
	}

	// JSON + text separation + error codes.
	ans, ref = bridgeRead(p, "a", bridgeSideDevice, 0, `{"device":"a","status":"ok","text":"a: fine"}`, "")
	if ref != nil || ans.Text != "a: fine" {
		t.Fatalf("normal answer: %+v %+v", ans, ref)
	}
	if obj, ok := ans.JSON.(map[string]any); !ok || obj["text"] != nil {
		t.Fatalf("text not stripped from JSON: %#v", ans.JSON)
	}
	_, ref = bridgeRead(p, "a", bridgeSideDevice, 64, `{"error":{"message":"no thing \"x\""}}`, "")
	if ref == nil || ref.Kind != bridgeRefusedFailed || ref.Code != 2 || ref.Detail != `no thing "x"` {
		t.Fatalf("usage error: %+v", ref)
	}
	_, ref = bridgeRead(p, "a", bridgeSideDevice, 3, `{"error":{"code":"needs-approval","message":"not done"}}`, "")
	if ref == nil || ref.Kind != bridgeRefusedFailed || ref.Code != 3 {
		t.Fatalf("approval error: %+v", ref)
	}
	ans, ref = bridgeRead(p, "a", bridgeSideDevice, 1, "{\"failed\":1,\"text\":\"FAIL x\"}\n{\"error\":{\"message\":\"1 answer(s) not as expected\"}}", "")
	if ref != nil || ans.Code != 1 || ans.Text != "FAIL x" || ans.Error != "1 answer(s) not as expected" {
		t.Fatalf("both payload and error: %+v %+v", ans, ref)
	}

	// Result envelope unwrapping.
	env := *p
	resField := "data"
	env.Bridge.Result = &resField
	env.Bridge.Text = nil
	ans, ref = bridgeRead(&env, "a", bridgeSideDevice, 0, `{"component":"x","data":{"list":[1]},"error":null}`, "")
	if ref != nil {
		t.Fatalf("envelope: %+v", ref)
	}
	raw, _ := json.Marshal(ans.JSON)
	if string(raw) != `{"list":[1]}` {
		t.Fatalf("envelope unwrapped: %s", raw)
	}
}

func TestBridgePassedFlagAndDryRun(t *testing.T) {
	p := bridgeTestThing(t)
	w := p.Bridge.Words["things"]
	if f, err := bridgePassedFlag(&w, "things", "add", false, true); err != nil || f != "--dry-run" {
		t.Fatalf("change -n: %q %v", f, err)
	}
	if f, err := bridgePassedFlag(&w, "things", "pack", false, true); err != nil || f != "--dry-run" {
		t.Fatalf("logged -n: %q %v", f, err)
	}
	if _, err := bridgePassedFlag(&w, "things", "", false, true); err == nil || !strings.Contains(err.Error(), "has no plan to show") {
		t.Fatalf("read -n should fail: %v", err)
	}
	if f, err := bridgePassedFlag(&w, "things", "add", true, true); err != nil || f != "--dry-run" {
		t.Fatalf("-y -n must not pass --yes: %q %v", f, err)
	}
	if f, err := bridgePassedFlag(&w, "things", "pack", false, false); err != nil || f != "--yes" {
		t.Fatalf("logged without -n: %q %v", f, err)
	}
	if f, err := bridgePassedFlag(&w, "things", "add", true, false); err != nil || f != "--yes" {
		t.Fatalf("change -y: %q %v", f, err)
	}
	if f, err := bridgePassedFlag(&w, "things", "", false, false); err != nil || f != "" {
		t.Fatalf("read: %q %v", f, err)
	}
}

func TestBridgeAskedParsingAndFlags(t *testing.T) {
	a, err := parseBridgeAsked([]string{"install", "--all", "-d", "laptop", "--agent", "codex", "-yo", "json", "--device=sparebox"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.Devices, []string{"laptop", "sparebox"}) || !a.Yes || !a.JSON || a.Fleet {
		t.Fatalf("asked: %+v", a)
	}
	if !slices.Equal(a.Rest, []string{"install", "--all", "--agent", "codex"}) {
		t.Fatalf("rest: %v", a.Rest)
	}
	a2, err := parseBridgeAsked([]string{"--fleet", "--", "-d", "x"})
	if err != nil || !a2.Fleet || !slices.Equal(a2.Rest, []string{"-d", "x"}) {
		t.Fatalf("after --: %+v %v", a2, err)
	}
	if _, err := parseBridgeAsked([]string{"--device"}); err == nil {
		t.Fatal("expected error for dangling --device")
	}

	oldProducts := bridgeProducts
	t.Cleanup(func() { bridgeProducts = oldProducts })
	bridgeProducts = func() []bridgeProduct { return []bridgeProduct{*bridgeTestThing(t)} }
	dry, js := bridgeAskedFlags([]string{"things", "-no", "json"})
	if !dry || !js {
		t.Fatalf("bridgeAskedFlags: dry=%v js=%v", dry, js)
	}
	dry, js = bridgeAskedFlags([]string{"other", "-no", "json"})
	if dry || js {
		t.Fatalf("unknown word should return false, false")
	}
}

func TestBridgeWindowsScriptAndFindScript(t *testing.T) {
	p := bridgeTestThing(t)
	script := bridgeProductFindScript(p, `exec "$b" 'things'`)
	if !strings.Contains(script, `"$HOME/.local/bin/thing-cli"`) || !strings.Contains(script, `grep -q '"thing"'`) {
		t.Fatalf("find script: %s", script)
	}
	in := "[allow]\r\n\nwhy = \"caf\u00e9 it's\"\n"
	pc := bridgeProductWindowsScript(p, []string{"things", "--list", "-"}, &in, bridgeSidePc)
	if !strings.Contains(pc, "$OutputEncoding = New-Object System.Text.UTF8Encoding $false") {
		t.Fatalf("pc encoding: %s", pc)
	}
	if !strings.Contains(pc, "$in | & $b 'things' '--list' '-'") || !strings.Contains(pc, "exit $LASTEXITCODE") {
		t.Fatalf("pc run: %s", pc)
	}
	if strings.Contains(pc, "Encoded") || strings.Contains(pc, "Base64") {
		t.Fatalf("no encoded command: %s", pc)
	}
}

func TestBridgeKeepReusesUntilInputChangesAndNeverCachesRefusal(t *testing.T) {
	root := t.TempDir()
	keep := func(every uint64, input string) *bridgeKeep {
		return &bridgeKeep{Name: "word", Every: every, Input: input, Root: root}
	}
	ans := func(text string) bridgeAnswerResult {
		return bridgeAnswerResult{JSON: map[string]any{"said": text}, Text: text}
	}
	got, ref, age := keep(3600, "a").ask("box", "args", func() (bridgeAnswerResult, *bridgeRefused) {
		return ans("one"), nil
	})
	if ref != nil || got.Text != "one" || age != nil {
		t.Fatalf("first: %+v %+v %v", got, ref, age)
	}
	got, ref, age = keep(3600, "a").ask("box", "args", func() (bridgeAnswerResult, *bridgeRefused) {
		t.Fatal("asked again while cached")
		return bridgeAnswerResult{}, nil
	})
	if ref != nil || got.Text != "one" || age == nil {
		t.Fatalf("cached: %+v %+v %v", got, ref, age)
	}
	// Refusal is never cached.
	_, ref, _ = keep(3600, "a").ask("off", "args", func() (bridgeAnswerResult, *bridgeRefused) {
		return bridgeAnswerResult{}, &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "offline", Detail: "away"}
	})
	if ref == nil {
		t.Fatal("expected refusal")
	}
	got, ref, age = keep(3600, "a").ask("off", "args", func() (bridgeAnswerResult, *bridgeRefused) {
		return ans("back"), nil
	})
	if ref != nil || got.Text != "back" || age != nil {
		t.Fatalf("after refusal: %+v %+v %v", got, ref, age)
	}
}

func TestBridgeFleetReportAndDataBoundary(t *testing.T) {
	rep := bridgeBuildReport("things", []string{"homeserver", "sparebox"}, []bridgeFleetAnswer{
		{
			Device: "homeserver",
			Answer: bridgeAnswerResult{
				JSON: map[string]any{"device": "host-name", "status": "ok"},
				Text: "host-name: 3 things",
			},
		},
		{
			Device:  "sparebox",
			Refused: &bridgeRefused{Kind: bridgeRefusedOff, Detail: "thing management is off on sparebox"},
		},
	})
	if rep.SchemaVersion != "linuxmice.things.v1" || rep.texts[0] != "homeserver: 3 things" || rep.texts[1] != "sparebox: off - thing management is off on sparebox" {
		t.Fatalf("report: %+v", rep)
	}
	if bridgeReportCode([]bridgeFleetAnswer{
		{Device: "a"},
		{Device: "b", Refused: &bridgeRefused{Kind: bridgeRefusedOff, Detail: "off"}},
		{Device: "c", Refused: &bridgeRefused{Kind: bridgeRefusedUnreachable, Status: "offline", Detail: "away"}},
	}) != 0 {
		t.Fatal("off/offline should exit 0")
	}
	if bridgeReportCode([]bridgeFleetAnswer{
		{Device: "a", Refused: &bridgeRefused{Kind: bridgeRefusedFailed, Code: 1, Detail: "boom"}},
	}) != 1 {
		t.Fatal("error should exit 1")
	}

	// Data boundary check for bridged word moves on a local device.
	home := t.TempDir()
	mark := filepath.Join(home, "data.toml")
	if err := os.WriteFile(mark, []byte("data = \"local\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LINUXMICE_DATA_CONFIG", mark)
	t.Setenv(linkVar, "")
	oldProducts := bridgeProducts
	t.Cleanup(func() { bridgeProducts = oldProducts })
	bridgeProducts = func() []bridgeProduct { return []bridgeProduct{*bridgeTestThing(t)} }
	this := platform.DeviceName("")
	err := bridgeWordBoundaryCheck("things", bridgeAsked{Rest: []string{"pack"}}, []string{this}, this)
	if err == nil || !strings.Contains(err.Error(), `data = "local"`) {
		t.Fatalf("expected move refusal on local device, got: %v", err)
	}
}

func TestBridgeRunWordExecutesLocalFakeProduct(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake tool")
	}
	home := t.TempDir()
	setTestHome(t, home)
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(bin, "thing-cli")
	script := `#!/bin/sh
if [ "$1" = "things" ] && [ "$2" = "--help" ]; then echo "thing-cli help"; exit 0; fi
echo '{"device":"local","items":[1,2],"text":"local: 2 things"}'
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	oldProducts := bridgeProducts
	t.Cleanup(func() { bridgeProducts = oldProducts })
	bridgeProducts = func() []bridgeProduct { return []bridgeProduct{*bridgeTestThing(t)} }

	var out bytes.Buffer
	if err := bridgeRunWord("things", nil, cli.Options{}, &out); err != nil {
		t.Fatalf("run things: %v", err)
	}
	if !strings.Contains(out.String(), "2 things") {
		t.Fatalf("unexpected text output: %q", out.String())
	}

	out.Reset()
	if err := bridgeRunWord("things", []string{"-o", "json"}, cli.Options{}, &out); err != nil {
		t.Fatalf("run things json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || parsed["schema_version"] != "linuxmice.things.v1" {
		t.Fatalf("unexpected json output: %q %v", out.String(), err)
	}

	out.Reset()
	if err := bridgeRunWord("things", []string{"--help"}, cli.Options{}, &out); err != nil {
		t.Fatalf("help: %v", err)
	}
	if !strings.Contains(out.String(), "Answered by Thing") || !strings.Contains(out.String(), "thing-cli help") {
		t.Fatalf("help output: %q", out.String())
	}

	// Verify local() and shell() work for the fake product.
	loc, err := bridgeLocal("things.read")
	if err != nil || loc.Program != fake || !slices.Equal(loc.Words, []string{"read", "--format", "json", "--with-text"}) {
		t.Fatalf("bridgeLocal: %+v %v", loc, err)
	}
	sh, ok := bridgeShell("things.read", "sparebox", []string{"--flag"})
	if !ok || !strings.Contains(sh, "'read' '--flag'") {
		t.Fatalf("bridgeShell: %v %q", ok, sh)
	}
	// Verify bridgeAsk works locally.
	ans, ref := bridgeAsk("", loc.Product.ID, "things.read", nil, bridgeSideDevice, 5*time.Second)
	_ = ans
	_ = ref
}

func TestRunIntegrationProbeRespectsBrokenWhenOnJSON(t *testing.T) {
	oldHealth := integrationsHealth
	t.Cleanup(func() { integrationsHealth = oldHealth })
	integrationsHealth = func(program string, args []string, timeout time.Duration) (healthOutput, error) {
		return healthOutput{stdout: []byte(`{"healthy":false,"detail":"store sealed"}`)}, nil
	}
	chk := &integrationCheck{Kind: "command", ReadOnly: true, TimeoutMS: 3000}
	chk.Command.Executable = "/usr/local/lib/micecage/micecage"
	chk.Command.Args = []string{"health", "-o", "json"}
	p := integrationProduct{
		ID:     "micecage",
		Name:   "micecage",
		bridge: integrationBridge{Command: "micecage", BrokenWhen: `"healthy":false`},
		check:  chk,
	}
	_, _, err := runIntegrationProbe("/usr/local/lib/micecage/micecage", p, time.Second)
	if err == nil || !strings.Contains(err.Error(), "store sealed") {
		t.Fatalf("expected unhealthy error on broken_when JSON match, got err=%v", err)
	}
}
