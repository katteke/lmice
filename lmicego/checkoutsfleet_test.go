package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"linuxmice/lmicego/internal/cli"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckoutEntriesAreHomePathsOnOneSide(t *testing.T) {
	side, p, ok := parseCheckoutEntry("windows:~/Documents/github/level-meter")
	if !ok || side != "windows" || p != "Documents/github/level-meter" {
		t.Fatalf("got (%q, %q, %v)", side, p, ok)
	}
	side, p, ok = parseCheckoutEntry("~/code/app")
	if !ok || side != "device" || p != "code/app" {
		t.Fatalf("got (%q, %q, %v)", side, p, ok)
	}
	for _, bad := range []string{"/etc/x", "~/../x", "~/a;rm", "~/", "windows:/x", "~/a//b", "~/a'b"} {
		if _, _, ok := parseCheckoutEntry(bad); ok {
			t.Errorf("accepted bad entry %q", bad)
		}
	}
}

func TestCheckoutsAnswerBecomesOneRowPerFleetEntry(t *testing.T) {
	ans := checkoutBridgeAnswer{
		json: json.RawMessage(`{"checkouts":[
			{"path":"~/code/a","state":"behind","branch":"main","behind":2,"head":"abc 2026-07-28 old","upstream":"def 2026-10-02 new","files":[],"updated":false},
			{"path":"~/code/b","state":"changed","changed":3}
		]}`),
	}
	rows, state, detail := readCheckoutsAnswer("laptop", []string{"~/code/a", "~/code/b"}, ans, nil)
	if state != "" || len(rows) != 2 {
		t.Fatalf("state=%q detail=%q len=%d", state, detail, len(rows))
	}
	if rows[0].Device != "laptop" || rows[0].Entry != "~/code/a" || rows[0].State != "behind" || rows[0].Behind != 2 || rows[0].Upstream != "def 2026-10-02 new" {
		t.Fatalf("row0: %+v", rows[0])
	}
	if rows[1].State != "changed" || rows[1].Changed != 3 {
		t.Fatalf("row1: %+v", rows[1])
	}
	r := checkoutsFleetReport(rows)
	if !strings.Contains(r.Detail, "0 up to date, 1 behind, 1 need attention") {
		t.Fatalf("detail: %s", r.Detail)
	}

	winAns := checkoutBridgeAnswer{json: json.RawMessage(`{"checkouts":[{"path":"~/x","state":"ahead","ahead":1}]}`)}
	winRows, state, _ := readCheckoutsAnswer("laptop-wsl", []string{"windows:~/x"}, winAns, nil)
	if state != "" || winRows[0].Entry != "windows:~/x" || winRows[0].State != "ahead" {
		t.Fatalf("winRows: %+v state=%q", winRows, state)
	}

	_, state, _ = readCheckoutsAnswer("laptop", []string{"~/a", "~/b"}, winAns, nil)
	if state != "error" {
		t.Fatalf("short answer state=%q, want error", state)
	}
}

func TestCheckoutsWindowsPCIsReadWithoutFetching(t *testing.T) {
	ans := checkoutBridgeAnswer{
		json: json.RawMessage(`{"checkouts":[
			{"path":"~/Documents/forgejo/demo-game","state":"ahead","branch":"main","ahead":2},
			{"path":"~/Documents/forgejo/demo-site","state":"behind","behind":1,"detail":"1 commit behind"}
		]}`),
	}
	rows, state, _ := readCheckoutsAnswer("pc", []string{"~/Documents/forgejo/demo-game", "~/Documents/forgejo/demo-site"}, ans, nil)
	if state != "" {
		t.Fatalf("unexpected state %q", state)
	}
	rows[0] = checkoutPCRow(rows[0])
	rows[1] = checkoutPCRow(rows[1])
	if !rows[0].NotFetched || !rows[1].NotFetched {
		t.Fatalf("expected not_fetched on all PC rows: %+v", rows)
	}
	if rows[0].State != "ahead" || rows[0].Ahead != 2 || rows[0].Detail != checkoutsNotFetched {
		t.Fatalf("row0: %+v", rows[0])
	}
	if rows[1].Detail != "1 commit behind; "+checkoutsNotFetched {
		t.Fatalf("row1 detail: %q", rows[1].Detail)
	}
	if checkoutFastForwardable(rows[1]) {
		t.Fatalf("unfetched behind row should not be fast-forwardable")
	}
	fetched := rows[1]
	fetched.NotFetched = false
	if !checkoutFastForwardable(fetched) {
		t.Fatalf("fetched behind row should be fast-forwardable")
	}
	rewritten := fetched
	rewritten.State = "rewritten"
	if !checkoutFastForwardable(rewritten) {
		t.Fatalf("rewritten fetched row should be fast-forwardable")
	}
	rewritten.NotFetched = true
	if checkoutFastForwardable(rewritten) {
		t.Fatalf("rewritten unfetched row should not be fast-forwardable")
	}
	for _, s := range []string{"rewritten-left", "diverged"} {
		c := fetched
		c.State = s
		if checkoutFastForwardable(c) {
			t.Errorf("state %s should not be fast-forwardable", s)
		}
	}
	raw, err := json.Marshal(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"not_fetched":true`) || !strings.Contains(string(raw), `"entry":"~/Documents/forgejo/demo-game"`) {
		t.Fatalf("json: %s", raw)
	}
}

func TestCheckoutsPCUnfetchedIsNotCalledCurrent(t *testing.T) {
	ans := checkoutBridgeAnswer{
		json: json.RawMessage(`{"checkouts":[{"path":"~/Documents/github/linuxmice","state":"current","branch":"main"}]}`),
	}
	rows, state, _ := readCheckoutsAnswer("pc", []string{"~/Documents/github/linuxmice"}, ans, nil)
	if state != "" {
		t.Fatalf("state=%q", state)
	}
	rows[0] = checkoutPCRow(rows[0])
	if rows[0].State != "not-fetched" {
		t.Fatalf("state=%q, want not-fetched", rows[0].State)
	}
	if !strings.Contains(rows[0].Detail, "which may be old") || !strings.Contains(rows[0].Detail, "checkouts schedule on -d pc") {
		t.Fatalf("detail: %q", rows[0].Detail)
	}
	r := checkoutsFleetReport(rows)
	if !strings.Contains(r.Detail, "0 up to date") || !strings.Contains(r.Detail, "1 not fetched") {
		t.Fatalf("report detail: %q", r.Detail)
	}
	if !strings.Contains(checkoutNotFetchedNote(rows), "1 on pc") {
		t.Fatalf("note: %q", checkoutNotFetchedNote(rows))
	}
	if checkoutNotFetchedNote(nil) != "" {
		t.Fatalf("expected empty note for empty rows")
	}
}

func TestCheckoutsArchivedWorkingRepoMarkedOldRemote(t *testing.T) {
	rows := []CheckoutRow{
		checkoutRow("box", "~/src/app", "current", "up to date"),
		checkoutRow("box", "~/src/tool", "current", "up to date"),
	}
	fleet := OriginFleet{
		Devices: []OriginReport{
			{
				Device: "box",
				Checkouts: []OriginRow{
					{Path: "~/src/app", State: "old", Kind: "forgejo", Detail: "on an old remote: lmice checkouts origin github -d box -y moves it to GitHub"},
					{Path: "~/src/tool", State: "kept", Kind: "github", Detail: "on GitHub"},
				},
			},
		},
	}
	markOldCheckouts(rows, fleet)
	if rows[0].State != "old-remote" || !strings.Contains(rows[0].Detail, "origin github -d box -y") {
		t.Fatalf("row0: %+v", rows[0])
	}
	if rows[1].State != "current" {
		t.Fatalf("row1: %+v", rows[1])
	}
	r := checkoutsFleetReport(rows)
	if !strings.Contains(r.Detail, "1 up to date") || !strings.Contains(r.Detail, "1 need attention") {
		t.Fatalf("report detail: %q", r.Detail)
	}
}

func TestCheckoutsWindowsPCRefusesWSLEntryWithoutAsking(t *testing.T) {
	rows := checkoutsProbePC("", "pc", []string{"windows:~/x"})
	if len(rows) != 1 || rows[0].State != "error" || !strings.Contains(rows[0].Detail, "native Windows PC") {
		t.Fatalf("rows: %+v", rows)
	}
}

func TestCheckoutsWithoutAnswerReportsOffOrError(t *testing.T) {
	_, state, _ := readCheckoutsAnswer("macbox", []string{"~/a"}, checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "off", detail: "git management is off on macbox: ..."})
	if state != "off" {
		t.Fatalf("off state=%q", state)
	}
	_, state, detail := readCheckoutsAnswer("sparebox", []string{"~/a"}, checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: "no route"})
	if state != "unreachable" || detail != "no route" {
		t.Fatalf("unreachable: %q %q", state, detail)
	}
	_, state, detail = readCheckoutsAnswer("sparebox", []string{"~/a"}, checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "error", detail: "no workspace"})
	if state != "error" || detail != "no workspace" {
		t.Fatalf("error: %q %q", state, detail)
	}
}

func TestCheckoutsFleetCLIStatusAndUpdate(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	t.Setenv("LMICE_FLEET", fleet)
	writeAt(t, filepath.Join(fleet, "box.toml"), "[fleet]\nname = \"test\"\n[[device]]\nname = \"box\"\ncheckouts = [\"~/src/a\", \"windows:~/src/b\"]\n")

	oldAsk, oldWin, oldOrigin := checkoutsBridgeAsk, checkoutsBridgeAskPC, checkoutsOriginLookup
	t.Cleanup(func() {
		checkoutsBridgeAsk = oldAsk
		checkoutsBridgeAskPC = oldWin
		checkoutsOriginLookup = oldOrigin
	})
	checkoutsIsWindows = func(_, _ string) bool { return false }
	checkoutsOriginLookup = func(_ string, _ []string) (OriginFleet, error) { return OriginFleet{}, nil }
	var calls []string
	checkoutsBridgeAsk = func(_, device, cap string, args []string, side string, _ time.Duration) (checkoutBridgeAnswer, error) {
		calls = append(calls, device+":"+side+":"+cap+":"+strings.Join(args, ","))
		if side == "device" {
			return checkoutBridgeAnswer{json: json.RawMessage(`{"checkouts":[{"path":"~/src/a","state":"behind","behind":1,"changed":0,"upstream":"abc new","detail":"1 behind"}]}`)}, nil
		}
		return checkoutBridgeAnswer{json: json.RawMessage(`{"checkouts":[{"path":"~/src/b","state":"current","detail":"up to date"}]}`)}, nil
	}

	var out bytes.Buffer
	if err := runCheckoutsFleet(cli.Options{Devices: []string{"box"}}, &out, false); err != nil {
		t.Fatalf("status: %v", err)
	}
	if !strings.Contains(out.String(), "1 up to date, 1 behind, 0 need attention") || !strings.Contains(out.String(), "newest: abc new") {
		t.Fatalf("out:\n%s", out.String())
	}

	// Update without -y asks for approval.
	out.Reset()
	if err := runCheckoutsFleet(cli.Options{Devices: []string{"box"}}, &out, true); !errors.Is(err, cli.ErrNeedsApproval) {
		t.Fatalf("update without -y: %v", err)
	}
	// Update with -n prints plan and exits cleanly without calling update.
	out.Reset()
	calls = nil
	if err := runCheckoutsFleet(cli.Options{Devices: []string{"box"}, DryRun: true}, &out, true); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("update -n: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, checkoutsUpdate) {
			t.Fatalf("dry-run called update: %v", calls)
		}
	}

	// Update with -y runs update.
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	out.Reset()
	calls = nil
	if err := runCheckoutsFleet(cli.Options{Devices: []string{"box"}, Yes: true, JSON: true}, &out, true); err != nil {
		t.Fatalf("update -y: %v", err)
	}
	var got CheckoutsReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("json: %v\n%s", err, out.String())
	}
	if got.SchemaVersion != "linuxmice.checkouts.v1" || len(got.Checkouts) != 2 {
		t.Fatalf("got: %+v", got)
	}
	foundUpdate := false
	for _, c := range calls {
		if strings.Contains(c, checkoutsUpdate) {
			foundUpdate = true
		}
	}
	if !foundUpdate {
		t.Fatalf("update -y did not invoke %s: %v", checkoutsUpdate, calls)
	}
}
