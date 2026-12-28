package main

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A write that fails leaves the kept answer as it was, and says so.
func TestAFailedKeepLeavesTheLastAnswer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "head-releases.json")
	if err := keepHeadReleases(path, headReleases{Checked: "2026-11-22T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	// The next write cannot be made: its .new name is a folder.
	if err := os.Mkdir(path+".new", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keepHeadReleases(path, headReleases{Checked: "2026-11-23T00:00:00Z"}); err == nil {
		t.Fatal("a failed write was not said")
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "2026-11-22") {
		t.Fatalf("the last answer was replaced: %s", raw)
	}
}

// A fleet's head is told of a newer signed release, with the one line that
// installs it, and never "its daily update does not work": it has none.
// The registry is asked once a day; its last answer is kept, also when an
// ask fails.
func TestAHeadIsToldOfANewerReleaseAndUpdatesOnlyOnAYes(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	asked := 0
	answer := map[string]string{"lmice": "2026.11.20-bbbbbbbbbb", "micedale": "2026.11.10-cccccccccc"}
	var fail error
	old := headNewest
	headNewest = func(names []string) (map[string]string, string, error) {
		asked++
		if fail != nil {
			return nil, "", fail
		}
		return answer, "GitHub acme/lmice-releases", nil
	}
	t.Cleanup(func() { headNewest = old })
	own := []Release{{Name: "lmice", Version: "2026.11.17-aaaaaaaaaa"}, {Name: "micedale", Version: "2026.11.10-cccccccccc"}}
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	r := HealthReport{Device: "vps"}
	r.Releases = own
	compareHead(&r, own, now)
	if asked != 1 || len(r.ReleasesBehind) != 1 || r.ReleasesBehind[0].Newest != "2026.11.20-bbbbbbbbbb" || !r.FleetHead {
		t.Fatalf("first read: asked %d, %+v", asked, r.Upkeep)
	}
	got := upkeepFindings(r, now.Add(5*24*time.Hour))
	var behind *Finding
	for i := range got {
		if got[i].Code == "self-update-behind" {
			t.Fatalf("a head is told its update does not work: %+v", got[i])
		}
		if got[i].Code == "tools-behind" {
			behind = &got[i]
		}
	}
	if behind == nil || !strings.Contains(behind.Detail, "GitHub acme/lmice-releases") || !strings.Contains(behind.Detail, "never updates itself") ||
		behind.Fix != "after your yes, on vps as its head account: lmice tools install lmice -y" {
		t.Fatalf("the head's finding: %+v", got)
	}

	// Within a day: the kept answer, no ask.
	r2 := HealthReport{Device: "vps"}
	compareHead(&r2, own, now.Add(3*time.Hour))
	if asked != 1 || len(r2.ReleasesBehind) != 1 {
		t.Fatalf("within a day: asked %d, %+v", asked, r2.ReleasesBehind)
	}
	// A day later the registry is asked again; a failed ask keeps the answer.
	fail = errors.New("offline")
	r3 := HealthReport{Device: "vps"}
	compareHead(&r3, own, now.Add(25*time.Hour))
	if asked != 2 || len(r3.ReleasesBehind) != 1 {
		t.Fatalf("a failed ask: asked %d, %+v", asked, r3.ReleasesBehind)
	}
	// Current: nothing to say.
	fail = nil
	answer = map[string]string{"lmice": "2026.11.17-aaaaaaaaaa", "micedale": "2026.11.10-cccccccccc"}
	_ = os.Remove(filepath.Join(state, "linuxmice", "head-releases.json"))
	r4 := HealthReport{Device: "vps"}
	compareHead(&r4, own, now.Add(26*time.Hour))
	if len(r4.ReleasesBehind) != 0 {
		t.Fatalf("current: %+v", r4.ReleasesBehind)
	}
	for _, f := range upkeepFindings(r4, now.Add(26*time.Hour)) {
		if f.Code == "tools-behind" || f.Code == "self-update-behind" {
			t.Fatalf("current: %+v", f)
		}
	}
}

// head-lmice gives a head no daily update, and judges one it has not ok,
// with the line that turns it off; the step's script never turns it on.
func TestAHeadHasNoDailyUpdate(t *testing.T) {
	h := parseHeadFacts("head_lmice=/home/lmice/.local/opt/lmice/2026.11.17-aaaaaaaaaa/bin/lmice\nhead_fleet=yes\nhead_fleetkey=yes\nhead_linger=yes\nhead_attention=yes\nhead_gui=yes\ngit=yes\n")
	if s := judgeHeadLmice("lmice", h, true, "ops"); s.State != "ok" || !strings.Contains(s.Detail, "no daily update") {
		t.Fatalf("without it: %+v", s)
	}
	h = parseHeadFacts("head_lmice=/home/lmice/.local/opt/lmice/2026.11.17-aaaaaaaaaa/bin/lmice\nhead_fleet=yes\nhead_fleetkey=yes\nhead_linger=yes\nhead_attention=yes\nhead_gui=yes\ngit=yes\nhead_tools=yes\n")
	if s := judgeHeadLmice("lmice", h, true, "ops"); s.State != "todo" || !strings.HasPrefix(s.Fix, "as lmice: lmice schedules off tools -y") {
		t.Fatalf("with it: %+v", s)
	}
	body := serverHeadScript[strings.Index(serverHeadScript, "head_lmice() {"):]
	body = body[:strings.Index(body, "\n}\n")]
	if strings.Contains(body, "schedules on tools") || !strings.Contains(body, "systemctl --user disable --now lmice-tools.timer") {
		t.Fatal("head-lmice turns the daily update on, or does not turn it off")
	}
}

// Only the account /etc/linuxmice/head names is the head.
func TestIsFleetHead(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	old := headRecord
	t.Cleanup(func() { headRecord = old })
	headRecord = filepath.Join(t.TempDir(), "head")
	if isFleetHead() {
		t.Fatal("no record: a head")
	}
	_ = os.WriteFile(headRecord, []byte("someone-else\n"), 0o644)
	if isFleetHead() {
		t.Fatal("another account's record: a head")
	}
	_ = os.WriteFile(headRecord, []byte(u.Username+"\n"), 0o644)
	if !isFleetHead() {
		t.Fatal("this account's record: not a head")
	}
}

// head-lmice makes the head's fleet key, which a site's lmice-reader trusts,
// when it has none, so the head reads its sites without step 8's install
// site; a head without one is not ok.
func TestAHeadMakesItsFleetKey(t *testing.T) {
	h := parseHeadFacts("head_lmice=/home/lmice/.local/opt/lmice/2026.11.17-aaaaaaaaaa/bin/lmice\nhead_fleet=yes\nhead_linger=yes\nhead_attention=yes\nhead_gui=yes\ngit=yes\n")
	s := judgeHeadLmice("lmice", h, true, "ops")
	if s.State != "todo" || !strings.Contains(s.Detail, "its fleet key") || !strings.Contains(s.Fix, "make lmice's fleet key as lmice") {
		t.Fatalf("without a fleet key: %+v", s)
	}
	body := serverHeadScript[strings.Index(serverHeadScript, "head_lmice() {"):]
	body = body[:strings.Index(body, "\n}\n")]
	for _, want := range []string{"ssh-keygen -q -t ed25519 -N \"\"", ".local/state/linuxmice/fleet/id_ed25519", "hrun sh -c 'umask 077"} {
		if !strings.Contains(body, want) {
			t.Errorf("head-lmice's script lacks %q", want)
		}
	}
	if !strings.Contains(serverHeadScript, `echo "head_fleetkey=yes"`) {
		t.Error("the facts do not say whether the head has its fleet key")
	}
}
