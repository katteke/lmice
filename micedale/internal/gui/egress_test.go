package gui

import (
	"encoding/json"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The egress panel: its view, the allow job's words, refused inputs, and
// the panel on the devices page.
func TestTheEgressPanelReadsAndAllows(t *testing.T) {
	if got := linuxmiceViews["egress"]; strings.Join(got, " ") != "egress --fleet --format json" {
		t.Fatalf("view: %v", got)
	}
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "egress-allow", ID: " API.example.com ", A: " the agent's prompts ", B: "claude"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes egress allow api.example.com --why the agent's prompts --program claude --format json" {
		t.Fatalf("allow: %v %v %v", args, changes, err)
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "egress-allow", ID: "192.200.0.0/24", A: "a range"}); err != nil || strings.Join(args, " ") != "--yes egress allow 192.200.0.0/24 --why a range --format json" {
		t.Fatalf("a range: %v %v", args, err)
	}
	if args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "egress-note", ID: "www.example.com", A: "the vendor's site, once", B: "claude"}); err != nil || !changes || strings.Join(args, " ") != "--yes egress note www.example.com --why the vendor's site, once --program claude --format json" {
		t.Fatalf("note: %v %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "egress-allow", A: "why"},
		{Kind: "egress-allow", ID: "--yes", A: "why"},
		{Kind: "egress-allow", ID: "a.com;rm", A: "why"},
		{Kind: "egress-allow", ID: "a.com"},
		{Kind: "egress-allow", ID: "a.com", A: "two\nlines"},
		{Kind: "egress-allow", ID: "a.com", A: strings.Repeat("x", 301)},
		{Kind: "egress-allow", ID: "a.com", A: "why", B: "-p"},
		{Kind: "egress-allow", ID: "a.com", A: "why", B: "x$(id)"},
		{Kind: "egress-note", ID: "a.com"},
		{Kind: "egress-note", ID: "a.com;rm", A: "what"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("taken: %+v", bad)
		}
	}
	for _, want := range []string{`["egress", "What leaves the fleet"]`, "renderEgress(egressOf(r.devices || []));", "function egressOf(devices)", "kind: `egress-${verb}`, id: host, a: why, b: prog", "lmice egress block", "started by ", "data-egress-note"} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

// The privacy view is the bridge's fleet report (one entry per device, each
// with its own egress read, components/, ADR 0114): the egress panel takes
// the list from the device that holds it and keeps a device not read.
func TestTheEgressPanelTakesTheDevicesTogether(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed here: egressOf was not run")
	}
	fn := regexp.MustCompile(`(?s)    function egressOf\(devices\) \{.*?\n    \}\n`).FindString(fleetHTML)
	if fn == "" {
		t.Fatal("the page has no egressOf")
	}
	devices := `[{"device":"sparebox","status":"ok","egress":{"device":"sparebox.local","status":"ok","allow_file":"(standard input)","allowed":3,"deny":["a.example"],"days":7,"destinations":[]}},
		{"device":"homeserver","status":"ok","egress":{"device":"homeserver","status":"ok","allow_file":"/home/u/list.toml","allowed":3,"deny":["a.example"],"days":7,"destinations":[{"ip":"1.2.3.4","port":443}]}},
		{"device":"macbox","status":"off","detail":"not installed there"}]`
	run := exec.Command(node, "--input-type=commonjs", "-e", fn+"\nconsole.log(JSON.stringify(egressOf("+devices+")));")
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got struct {
		AllowFile string   `json:"allow_file"`
		Allowed   int      `json:"allowed"`
		Deny      []string `json:"deny"`
		Devices   []struct {
			Device, Status, Detail string
			Destinations           []any
		} `json:"devices"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.AllowFile != "/home/u/list.toml" || got.Allowed != 3 || len(got.Deny) != 1 || len(got.Devices) != 3 {
		t.Fatalf("%+v", got)
	}
	if d := got.Devices[0]; d.Device != "sparebox" || d.Status != "ok" {
		t.Errorf("the fleet's name for the device: %+v", d)
	}
	if d := got.Devices[1]; len(d.Destinations) != 1 {
		t.Errorf("destinations: %+v", d)
	}
	if d := got.Devices[2]; d.Device != "macbox" || d.Status != "off" || d.Detail != "not installed there" {
		t.Errorf("a device not read: %+v", d)
	}
}

// The watch job takes a device and a length from its fixed set, nothing
// else; a long one is detached on the device, and off stops one.
func TestEgressWindowJobTakesOnlyItsWords(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "egress-watch", Device: "pc1", A: "2m"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes egress watch --for 2m --device pc1 --format json" {
		t.Fatalf("watch: %v %v %v", args, changes, err)
	}
	for a, want := range map[string]string{
		"8h":  "--yes egress watch --for 8h --detach --device pc1 --format json",
		"off": "--yes egress watch --off --device pc1 --format json",
	} {
		args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "egress-watch", Device: "pc1", A: a})
		if err != nil || strings.Join(args, " ") != want {
			t.Fatalf("%s: %v %v", a, args, err)
		}
	}
	for _, req := range []LinuxMiceJobRequest{
		{Kind: "egress-watch", Device: "pc1", A: "9h"},
		{Kind: "egress-watch", Device: "pc1", A: "10m"},
		{Kind: "egress-watch", Device: "pc1", A: ""},
		{Kind: "egress-watch", Device: "pc1", A: "2m --every 1s"},
		{Kind: "egress-watch", Device: "pc1", A: "--off"},
		{Kind: "egress-watch", Device: "", A: "1m"},
		{Kind: "egress-watch", Device: "--fleet", A: "1m"},
		{Kind: "egress-watch", Device: "pc 1", A: "1m"},
	} {
		if _, _, err := linuxmiceJobArgs(req); err == nil {
			t.Fatalf("accepted %+v", req)
		}
	}
	for _, want := range []string{`"egress-watch"`, "/v1/linuxmice/egress-report?device="} {
		if !strings.Contains(fleetHTML, want) {
			t.Fatalf("the page lacks %s", want)
		}
	}
}
