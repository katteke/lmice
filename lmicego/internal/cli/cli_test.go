package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestParseTakesGlobalFlagsAnywhereAndLeavesAnExecsWords(t *testing.T) {
	name, opts, err := Parse([]string{"-o", "json", "power", "set", "-d", "box1", "--in=acme", "-y", "-n"})
	if err != nil || name != "power" || opts.NameAt != 2 || !opts.JSON || !opts.Yes || !opts.DryRun || opts.In != "acme" || len(opts.Devices) != 1 || opts.Devices[0] != "box1" || fmt.Sprint(opts.Rest) != "[set]" {
		t.Fatalf("%q %+v %v", name, opts, err)
	}
	for _, bad := range [][]string{{"eol", "-d", "x;rm"}, {"eol", "-d"}, {"eol", "confirm"}, {"eol", "json"}} {
		if _, _, err := Parse(bad); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
	name, opts, err = ParseExecAware([]string{"fleet", "exec", "box1", "-o", "json", "--", "ls", "-d", "/", "-y"})
	if err != nil || name != "fleet" || !opts.JSON || opts.Yes || len(opts.Devices) != 0 || fmt.Sprint(opts.Rest) != "[exec box1 -- ls -d / -y]" {
		t.Fatalf("%q %+v %v", name, opts, err)
	}
	if _, opts, _ := ParseExecAware([]string{"eol", "--", "-y"}); !opts.Yes {
		t.Fatal("-- outside an exec kept -y from lmice")
	}
}

func TestPlainNameRefusesDotsAndWindowsDeviceNames(t *testing.T) {
	for _, bad := range []string{".", "..", "...", "acme.", "acme ", "con", "NUL", "aux.local", "Com1", "lpt9.x", "prn", ""} {
		if PlainName(bad) {
			t.Fatalf("%q is plain", bad)
		}
	}
	for _, good := range []string{"acme", "console", "com10", "lpt", "a.b", ".hidden", "nul_box", "com"} {
		if !PlainName(good) {
			t.Fatalf("%q is not plain", good)
		}
	}
}

func TestDevNullIsNeverATerminalThatSaysYes(t *testing.T) {
	if Terminal(nil) {
		t.Fatal("nil counted as a terminal")
	}
	for _, dev := range []string{os.DevNull, "/dev/zero"} {
		f, err := os.Open(dev)
		if err != nil {
			continue
		}
		got := Terminal(f)
		f.Close()
		if got {
			t.Fatalf("%s counted as a terminal: an empty read would approve a change or prompt ssh", dev)
		}
	}
	r, w, err := os.Pipe()
	if err == nil {
		defer r.Close()
		defer w.Close()
		if Terminal(r) || Terminal(w) {
			t.Fatal("pipe counted as a terminal")
		}
	}
}

func TestExitCodeIsLmicesCode(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
	}{
		{nil, 0},
		{ErrPlanned, 0},
		{fmt.Errorf("wrapped: %w", ErrPlanned), 0},
		{errors.New("broke"), 1},
		{ErrDeclined, 1},
		{UsageError("which device?"), 2},
		{fmt.Errorf("x: %w", UsageError("y")), 2},
		{ErrNeedsApproval, 3},
		{Answered{Err: ErrNeedsApproval}, 3},
		{ErrFound, 4},
		{RemoteExit{Code: 7}, 7},
		{CommandExit{Code: 0, Msg: "no code"}, 1},
		{CommandExit{Code: 300, Msg: "too big"}, 255},
	} {
		if got := ExitCode(c.err); got != c.want {
			t.Errorf("ExitCode(%v) = %d, want %d", c.err, got, c.want)
		}
	}
	if (Answered{Err: ErrFound}).Error() != ErrFound.Error() {
		t.Error("Answered does not say its error")
	}
}

func TestWantsHelpFirstOrAfterAVerb(t *testing.T) {
	for _, c := range []struct {
		rest  []string
		words bool
		want  bool
	}{
		{[]string{"help"}, false, true},
		{[]string{"--help"}, false, true},
		{[]string{"logs", "--help"}, false, false},
		{[]string{"logs", "-h"}, true, true},
		{[]string{"logs", "help"}, true, false},
		{[]string{"--", "--help"}, true, false},
		{nil, true, false},
	} {
		if got := WantsHelp(c.rest, c.words); got != c.want {
			t.Errorf("WantsHelp(%q, %v) = %v, want %v", c.rest, c.words, got, c.want)
		}
	}
}

func TestWriteJSONIndentsAndKeepsAngleBrackets(t *testing.T) {
	var out bytes.Buffer
	if err := WriteJSON(&out, map[string]string{"a": "<b>&"}); err != nil {
		t.Fatal(err)
	}
	if want := "{\n  \"a\": \"<b>&\"\n}\n"; out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestApproveDryRunYesAndNoTerminal(t *testing.T) {
	t.Cleanup(func() { ChangeApproved, PendingPlan = false, nil })
	if err := Approve(Options{DryRun: true, JSON: true}, "Remove it? It goes."); !errors.Is(err, ErrPlanned) {
		t.Fatalf("-n: %v", err)
	}
	if PendingPlan == nil || PendingPlan.Plan != "Remove it" || PendingPlan.Question != "Remove it? It goes." || ChangeApproved {
		t.Fatalf("-n -o json: plan %+v, approved %v", PendingPlan, ChangeApproved)
	}
	if err := Approve(Options{Yes: true}, "Remove it?"); err != nil || !ChangeApproved {
		t.Fatalf("-y: %v, approved %v", err, ChangeApproved)
	}
	ChangeApproved = false
	if Terminal(os.Stdin) && Terminal(os.Stderr) {
		t.Skip("run at a terminal: Approve would ask")
	}
	if err := Approve(Options{}, "Remove it?"); !errors.Is(err, ErrNeedsApproval) || ChangeApproved {
		t.Fatalf("no terminal: %v, approved %v", err, ChangeApproved)
	}
}

// --device=NAME is -d NAME, and --search's value stays the command's even
// when it is a word lmice reads itself (confirm, json, -n).
func TestParseDeviceEqualsAndSearchText(t *testing.T) {
	name, opts, err := Parse([]string{"changes", "--device=box1", "--search", "confirm", "--limit", "1"})
	if err != nil || name != "changes" || fmt.Sprint(opts.Devices) != "[box1]" || fmt.Sprint(opts.Rest) != "[--search confirm --limit 1]" {
		t.Fatalf("%q %+v %v", name, opts, err)
	}
	for _, word := range []string{"json", "-n", "-y", "preview"} {
		_, opts, err := Parse([]string{"changes", "--search", word})
		if err != nil || opts.DryRun || opts.Yes || opts.JSON || fmt.Sprint(opts.Rest) != "[--search "+word+"]" {
			t.Errorf("%s: %+v %v", word, opts, err)
		}
	}
	if _, _, err := Parse([]string{"changes", "--device=a;b"}); err == nil {
		t.Fatal("a device name with ; was taken")
	}
}

func TestGlobalFormatValues(t *testing.T) {
	for _, flag := range [][]string{{"-ojson"}, {"-o=json"}, {"--format=json"}, {"-o", "json"}} {
		_, opts, err := Parse(append([]string{"guard"}, flag...))
		if err != nil || !opts.JSON || len(opts.Rest) != 0 {
			t.Errorf("%v: %+v %v", flag, opts, err)
		}
	}
	for _, flag := range [][]string{{"-o", "yaml"}, {"--format=xml"}, {"-o", "-n"}} {
		if _, _, err := Parse(append([]string{"guard", "install", "-y"}, flag...)); ExitCode(err) != 2 {
			t.Errorf("format %q must be rejected before dispatch, got %v", flag, err)
		}
	}
	_, opts, err := ParseExecAware([]string{"fleet", "exec", "demo", "--", "tool", "--format=xml"})
	if err != nil || fmt.Sprint(opts.Rest) != "[exec demo -- tool --format=xml]" {
		t.Fatalf("forwarded flag: %+v %v", opts, err)
	}
}
