package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/attention"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

// one is a plain item: t:NAME:c, "NAME is wrong", fixed by "fix it".
func one(name, severity string) (string, AttentionItem) {
	it := attentionItem("t", name, "c", severity, name+" is wrong", "", "fix it")
	return it.ID, it
}

func items(pairs ...any) map[string]AttentionItem {
	out := map[string]AttentionItem{}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i].(string)] = pairs[i+1].(AttentionItem)
	}
	return out
}

func todo(subject string) AttentionItem {
	return attentionReminderItem("sign-in", subject, "c", "do "+subject, "a fact", "Sign-in page, a button", "identity", "Sign-in")
}

func kinds(changes []attentionEvent) []string {
	var out []string
	for _, e := range changes {
		out = append(out, e.Kind+" "+e.ID)
	}
	return out
}

func ptr(v int64) *int64 { return &v }

// The schedule runs without a login and after the user manager starts
// again: linger turned on, OnActiveSec, and the timer restarted; its unit
// keeps to the run's time and names the device's own lmice.
func TestTheScheduleRunsWithoutALogin(t *testing.T) {
	script := attentionOnScript()
	for _, want := range []string{
		"OnActiveSec=5m\nOnUnitActiveSec=30m",
		"systemctl --user restart lmice-attention.timer",
		"loginctl enable-linger",
		"TimeoutStartSec=15min",
		`' "$unit_lmice" ' attention notify --yes`,
		`unit_lmice=%h/.local/bin/lmice`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %q:\n%s", want, script)
		}
	}
}

func TestAnItemGoneOnceIsKeptAndGoneTwiceResolved(t *testing.T) {
	aID, a := one("a", "warn")
	bID, b := one("b", "warn")
	cID, c := one("c", "warn")
	previous := items(aID, a, bID, b)
	current := items(aID, a, cID, c)
	changes, state, pending := attentionFleetDiff(previous, nil, current, nil, 1)
	if got := kinds(changes); !reflect.DeepEqual(got, []string{"new " + cID}) {
		t.Fatal(got)
	}
	if _, ok := state[bID]; !ok {
		t.Fatal("gone once is kept")
	}
	if _, ok := pending[bID]; !ok {
		t.Fatal("gone once is pending")
	}
	changes, state, pending = attentionFleetDiff(state, pending, current, nil, 2)
	if got := kinds(changes); !reflect.DeepEqual(got, []string{"resolved " + bID}) {
		t.Fatal(got)
	}
	if _, ok := state[bID]; ok || len(pending) != 0 {
		t.Fatal("resolved stays")
	}
	// Back after one miss: neither resolved nor new.
	_, state, pending = attentionFleetDiff(previous, nil, items(aID, a), nil, 3)
	if changes, _, _ := attentionFleetDiff(state, pending, previous, nil, 4); len(changes) != 0 {
		t.Fatal(changes)
	}
}

func TestAnItemWhoseCheckDidNotAnswerIsNotResolved(t *testing.T) {
	wID, waiting := one("cve-2026-98432:homeserver", "critical")
	oID, other := one("other", "warn")
	lookup := attentionItem("t", "cve-2026-98432", "lookup", "info", "the tracker did not answer", "", "")
	previous := items(wID, waiting, oID, other)
	failing := items(oID, other, lookup.ID, lookup)
	blind := attentionBlindPrefixes(nil, failing)
	if !reflect.DeepEqual(blind, []string{"t:cve-2026-98432:"}) {
		t.Fatal(blind)
	}
	_, state, pending := attentionFleetDiff(previous, nil, failing, blind, 1)
	changes, state, pending := attentionFleetDiff(state, pending, failing, blind, 2)
	for _, e := range changes {
		if e.Kind == "resolved" {
			t.Fatal(changes)
		}
	}
	if _, ok := state[wID]; !ok {
		t.Fatal("unseen is gone")
	}
	if _, ok := pending[wID]; ok {
		t.Fatal("unseen is pending")
	}
	// Kept as last seen, it says since when its check has not answered:
	// the first run that could not check it.
	if u := state[wID].Unchecked; u == nil || *u != 1 {
		t.Fatalf("%+v", state[wID])
	}
	if got := attentionSayUnchecked(state[wID]).Title; !strings.HasSuffix(got, "(as last seen; not checked since 1970-01-01)") {
		t.Fatal(got)
	}
	if changes, next, _ := attentionFleetDiff(state, pending, previous, nil, 3); len(changes) != 0 || next[wID].Unchecked != nil {
		t.Fatal(changes, next[wID])
	}
	down := []AttentionSource{{Name: "advisories", Status: "error", Detail: "timed out"}}
	if got := attentionBlindPrefixes(down, nil); !reflect.DeepEqual(got, []string{"cve:"}) {
		t.Fatal(got)
	}
}

// A finding of a kind that is per device, about a device the fleet's list
// no longer holds (renamed or forgotten), is dropped; a finding whose
// subject is no device is not.
func TestAFindingOfADeviceNoLongerInTheFleetIsDropped(t *testing.T) {
	known := map[string]bool{"server1": true, "laptop1": true}
	for item, want := range map[AttentionItem]bool{
		attentionItem("deps", "old-vps", "packages", "warn", "", "", ""):                  true,
		attentionItem("deps", "server1", "packages", "warn", "", "", ""):                  false,
		attentionItem("health", "old-vps", "units-failed", "warn", "", "", ""):            true,
		attentionItem("privacy", "old-vps/egress-unlisted/curl", "x", "warn", "", "", ""): true,
		attentionItem("sign-in", "account/alex", "setup", "info", "", "", ""):             false,
		attentionItem("deploy", "owner/app", "failed", "critical", "", "", ""):            false,
	} {
		if got := attentionForgotten(item, known); got != want {
			t.Errorf("%s: %v, want %v", item.ID, got, want)
		}
	}
	if attentionForgotten(attentionItem("deps", "old-vps", "packages", "warn", "", "", ""), nil) {
		t.Error("an unread fleet list dropped a finding")
	}
}

// A source that failed keeps its items unseen, not gone: servers, deploys,
// routes, guard/hygiene, organization policies, advisories, backup
// readability and integration words alike.
func TestAFailedSourceKeepsItsItems(t *testing.T) {
	blind := attentionBlindPrefixes([]AttentionSource{
		{Name: "server vps", Status: "error", Detail: "timed out"},
		{Name: "privacy", Status: "error", Detail: "timed out"},
		{Name: "usb backup", Status: "error", Detail: "timed out"},
		{Name: "advisories", Status: "error", Detail: "timed out"},
		{Name: "guard", Status: "error", Detail: "timed out"},
		{Name: "organization policies", Status: "error", Detail: "timed out"},
		{Name: "agents", Status: "ok", Detail: "ok"},
	}, nil)
	for _, id := range []string{"server:vps:reboot", "privacy:laptop/dns/x:dns", "usb backup:laptop:due", "cve:x:y", "guard:laptop:hook", "hygiene:laptop:dishes", "org:laptop:disk"} {
		if !attentionBlind(id, blind) {
			t.Errorf("%s is not unseen", id)
		}
	}
	for _, id := range []string{"agents:laptop:x", "health:laptop:disk-full", "deps:laptop:c", "server:other:reboot"} {
		if attentionBlind(id, blind) {
			t.Errorf("%s is unseen", id)
		}
	}
}

func TestOneNoticePerRunWithTheCriticalFirst(t *testing.T) {
	wID, w := one("w", "warn")
	kID, k := one("k", "critical")
	iID, i := one("i", "info")
	changes, state, _ := attentionFleetDiff(nil, nil, items(wID, w, kID, k, iID, i), nil, 1)
	found, pushed := attention.Notices(changes, state, nil, 1, everyCritical)
	if len(found) != 1 || found[0].Title != "k is wrong" || found[0].Priority != "high" || !strings.Contains(found[0].Body, "Fix: fix it") {
		t.Fatalf("%+v", found)
	}
	if strings.Contains(found[0].Body, "w is wrong") || strings.Contains(found[0].Body, "i is wrong") {
		t.Fatal(found[0].Body)
	}
	if !reflect.DeepEqual(pushed, []string{kID}) {
		t.Fatal(pushed)
	}
	changes, state, _ = attentionFleetDiff(nil, nil, items(wID, w), nil, 1)
	if found, _ := attention.Notices(changes, state, nil, 1, everyCritical); len(found) != 0 {
		t.Fatal(found)
	}
}

// A severity that rose is a change of its own; a rise to critical is
// pushed like a new critical, in the run's one notice.
func TestASeverityThatRoseIsWrittenAndARiseToCriticalPushed(t *testing.T) {
	pair := func(name, sev string) []any { id, it := one(name, sev); return []any{id, it} }
	join := func(ps ...[]any) map[string]AttentionItem {
		var all []any
		for _, p := range ps {
			all = append(all, p...)
		}
		return items(all...)
	}
	previous := join(pair("a", "warn"), pair("b", "info"), pair("c", "critical"), pair("n", "warn"))
	_, first, _ := attentionFleetDiff(nil, nil, previous, nil, 100)
	current := join(pair("a", "critical"), pair("b", "warn"), pair("c", "warn"), pair("n", "warn"), pair("z", "critical"))
	changes, state, _ := attentionFleetDiff(first, nil, current, nil, 200)
	var said []string
	for _, e := range changes {
		said = append(said, e.Kind+" "+e.ID+" "+e.Severity)
	}
	if want := []string{"raised t:a:c critical", "raised t:b:c warn", "new t:z:c critical"}; !reflect.DeepEqual(said, want) {
		t.Fatal(said)
	}
	if *state["t:a:c"].Since != 100 || *state["t:c:c"].Since != 100 || *state["t:z:c"].Since != 200 {
		t.Fatal("since")
	}
	found, pushed := attention.Notices(changes, state, first, 200, everyCritical)
	if len(found) != 1 || found[0].Title != "a is wrong (now critical) and 1 more" {
		t.Fatalf("%+v", found)
	}
	if !strings.Contains(found[0].Body, "Fix: fix it") || !strings.Contains(found[0].Body, "- z is wrong") || strings.Contains(found[0].Body, "b is wrong") {
		t.Fatal(found[0].Body)
	}
	if !reflect.DeepEqual(pushed, []string{"t:a:c", "t:z:c"}) {
		t.Fatal(pushed)
	}
}

func TestAnOpenCriticalIsPushedAgainOnceADayWithItsAge(t *testing.T) {
	const hour = 3600
	start := int64(1_000_000)
	kID, k := one("k", "critical")
	wID, w := one("w", "warn")
	open := items(kID, k, wID, w)
	changes, state, _ := attentionFleetDiff(nil, nil, open, nil, start)
	_, pushed := attention.Notices(changes, state, nil, start, everyCritical)
	for _, id := range pushed {
		it := state[id]
		it.Pushed = ptr(start)
		state[id] = it
	}
	run := func(state, current map[string]AttentionItem, at int64) ([]attention.Notice, map[string]AttentionItem) {
		changes, next, _ := attentionFleetDiff(state, nil, current, nil, at)
		found, pushed := attention.Notices(changes, next, state, at, everyCritical)
		for _, id := range pushed {
			it := next[id]
			it.Pushed = ptr(at)
			next[id] = it
		}
		return found, next
	}
	found, state := run(state, open, start+23*hour)
	if len(found) != 0 {
		t.Fatal("not again within a day")
	}
	found, state = run(state, open, start+24*hour)
	if len(found) != 1 || found[0].Title != "Still open 1 day: k is wrong" || !strings.Contains(found[0].Body, "Fix: fix it") {
		t.Fatalf("%+v", found)
	}
	found, state = run(state, open, start+25*hour)
	if len(found) != 0 {
		t.Fatal("pushed an hour ago")
	}
	xID, x := one("x", "critical")
	more := items(kID, k, wID, w, xID, x)
	found, _ = run(state, more, start+48*hour)
	if len(found) != 1 || found[0].Title != "x is wrong" || !strings.Contains(found[0].Body, "Still open:\n- k is wrong (open 2 days)") {
		t.Fatalf("%+v", found)
	}
	old := items(kID, k, wID, w)
	kk := old[kID]
	kk.Since = ptr(start - 72*hour)
	old[kID] = kk
	found, _ = run(old, open, start)
	if len(found) == 0 || found[0].Title != "Still open 3 days: k is wrong" {
		t.Fatalf("%+v", found)
	}
	if attention.OpenFor(start-90, start) != "1 minute" || attention.OpenFor(start-5*hour-50, start) != "5 hours" {
		t.Fatal("open for")
	}
}

// A device that is off or held: its items stay as last seen, marked since
// when it is off, and its critical is not pushed again while it is; back
// with the critical still open, it is pushed once more.
func TestACriticalOnADeviceThatIsOffWaitsUntilItIsBack(t *testing.T) {
	const hour = 3600
	start := int64(1_000_000)
	onDevice := func(device, severity string) AttentionItem {
		return attentionItem("health", device, "disk-full", severity, device+": the disk is full", "", "make room")
	}
	byID := func(list []AttentionItem) map[string]AttentionItem {
		out := map[string]AttentionItem{}
		for _, it := range list {
			out[it.ID] = it
		}
		return out
	}
	open := byID([]AttentionItem{onDevice("laptop1", "critical"), onDevice("server1", "warn")})
	_, state, _ := attentionFleetDiff(nil, nil, open, nil, start)
	for id, it := range state {
		it.Pushed = ptr(start)
		state[id] = it
	}
	away := map[string]string{"laptop1": "offline for 2 hours"}
	list := attentionWithState([]AttentionItem{onDevice("server1", "warn")}, state, away, start+hour)
	if len(list) != 2 {
		t.Fatal("no item says a device is off")
	}
	for _, it := range list {
		switch it.Subject {
		case "laptop1":
			if *it.Off != start+hour || *it.Since != start {
				t.Fatalf("%+v", it)
			}
		case "server1":
			if it.Off != nil {
				t.Fatal("server1 is on")
			}
		}
	}
	run := func(state map[string]AttentionItem, list []AttentionItem, at int64) ([]attention.Notice, map[string]AttentionItem) {
		changes, next, _ := attentionFleetDiff(state, nil, byID(list), nil, at)
		if len(changes) != 0 {
			t.Fatal(changes)
		}
		found, pushed := attention.Notices(changes, next, state, at, everyCritical)
		for _, id := range pushed {
			it := next[id]
			it.Pushed = ptr(at)
			next[id] = it
		}
		return found, next
	}
	found, state := run(state, list, start+hour)
	if len(found) != 0 {
		t.Fatal(found)
	}
	later := attentionWithState([]AttentionItem{onDevice("server1", "warn")}, state, away, start+72*hour)
	for _, it := range later {
		if it.Subject == "laptop1" && *it.Off != start+hour {
			t.Fatal("off since the first hour")
		}
	}
	found, state = run(state, later, start+72*hour)
	if len(found) != 0 {
		t.Fatal("no daily push while it is off")
	}
	back := attentionWithState([]AttentionItem{onDevice("laptop1", "critical"), onDevice("server1", "warn")}, state, nil, start+73*hour)
	for _, it := range back {
		if it.Off != nil {
			t.Fatal("back is not off")
		}
	}
	found, state = run(state, back, start+73*hour)
	if len(found) != 1 || found[0].Title != "Still open 3 days: laptop1: the disk is full" {
		t.Fatalf("%+v", found)
	}
	if found, _ := run(state, back, start+74*hour); len(found) != 0 {
		t.Fatal("then once a day again")
	}
}

// A reminder is at info with its own kind and a button that opens its
// page; it is never pushed, appearing or resolved.
func TestAReminderIsShownWithItsPageAndNeverPushed(t *testing.T) {
	r := todo("password")
	if r.Severity != "info" || r.Kind != attentionReminder || r.Action == nil || r.Action.Kind != "open" || r.Action.ID != "identity" || r.Action.Label != "Open Sign-in" {
		t.Fatalf("%+v", r)
	}
	current := items(r.ID, r)
	appeared, state, _ := attentionFleetDiff(nil, nil, current, nil, 1)
	if len(appeared) != 1 {
		t.Fatal(appeared)
	}
	if found, _ := attention.Notices(appeared, state, nil, 1, everyCritical); len(found) != 0 {
		t.Fatal(found)
	}
	_, _, pending := attentionFleetDiff(state, nil, nil, nil, 2)
	resolved, _, _ := attentionFleetDiff(state, pending, nil, nil, 3)
	if resolved[0].Kind != "resolved" {
		t.Fatal(resolved)
	}
	if found, _ := attention.Notices(resolved, nil, state, 3, everyCritical); len(found) != 0 {
		t.Fatal(found)
	}
	_, plain := one("x", "warn")
	raw, _ := json.Marshal(plain)
	if strings.Contains(string(raw), `"kind"`) {
		t.Fatal(string(raw))
	}
	raw, _ = json.Marshal(r)
	if !strings.Contains(string(raw), `"kind":"reminder"`) {
		t.Fatal(string(raw))
	}
}

func TestRemindersKeepTheirOrderAndDoNotSetTheStatus(t *testing.T) {
	_, b := one("b", "info")
	_, a := one("a", "warn")
	list, status, detail := attentionOrder([]AttentionItem{todo("password"), b, todo("authenticator"), a, todo("app")})
	var subjects []string
	for _, it := range list {
		subjects = append(subjects, it.Subject)
	}
	if !reflect.DeepEqual(subjects, []string{"a", "b", "password", "authenticator", "app"}) {
		t.Fatal(subjects)
	}
	if status != "warn" || detail != "0 critical, 1 warnings, 1 for later, 3 for you to do" {
		t.Fatal(status, detail)
	}
	if _, status, detail := attentionOrder([]AttentionItem{todo("password")}); status != "info" || detail != "0 critical, 0 warnings, 0 for later, 1 for you to do" {
		t.Fatal(status, detail)
	}
	if _, status, detail := attentionOrder(nil); status != "ok" || detail != "nothing needs you" {
		t.Fatal(status, detail)
	}
}

// health's reading of an agent's instructions goes where the agent
// integration answers for the device, and repeats go.
func TestOrderDropsRepeatsAndWhatAnIntegrationSays(t *testing.T) {
	h := attentionItem("health", "laptop", "instructions-unlinked", "warn", "x", "", "")
	s := attentionItem("skills", "laptop/claude", "c", "warn", "y", "", "")
	other := attentionItem("health", "box", "instructions-unlinked", "warn", "z", "", "")
	list, _, _ := attentionOrder([]AttentionItem{h, s, other, s})
	var ids []string
	for _, it := range list {
		ids = append(ids, it.ID)
	}
	if !reflect.DeepEqual(ids, []string{other.ID, s.ID}) {
		t.Fatal(ids)
	}
}

func TestASourceThatFailsTwiceBecomesAnItem(t *testing.T) {
	source := AttentionSource{Name: "events", Status: "error", Detail: "timed out"}
	if len(attentionSourceItems([]AttentionSource{source}, nil)) != 0 {
		t.Fatal("once is no item")
	}
	found := attentionSourceItems([]AttentionSource{source}, []string{"events"})
	if len(found) != 1 || found[0].Severity != "warn" || !strings.Contains(found[0].Title, "events") {
		t.Fatalf("%+v", found)
	}
}

// A critical Linux disk is cleaned on its own and its item says what came
// of it; a warning, another finding and a failed clean say so.
func TestACriticalDiskCleanSaysWhatCameOfIt(t *testing.T) {
	disk := func(device, severity string) AttentionItem {
		it := attentionItem("health", device, "disk-full", severity, device+": disk full", "/ is 99% full (1.0 GB free)", "")
		it.Action = attentionCleanAction("disk-full", "critical", device, false)
		return it
	}
	list := []AttentionItem{disk("homeserver", "critical"), disk("sparebox", "warn"), attentionItem("health", "macbox", "hot", "critical", "macbox: hot", "92 °C", ""), disk("broken", "critical")}
	var asked []string
	attentionEmergencyCleans(list, func(device string) (string, error) {
		asked = append(asked, device)
		if device == "broken" {
			return "", errors.New("lmice-go clean: broken: offline")
		}
		return "cleared 3 folder(s) of rebuildable build output on its own, freed 40.0 GB; 41.0 GB free now", nil
	})
	if !reflect.DeepEqual(asked, []string{"homeserver", "broken"}) {
		t.Fatal(asked)
	}
	if list[0].Detail != "/ is 99% full (1.0 GB free); cleared 3 folder(s) of rebuildable build output on its own, freed 40.0 GB; 41.0 GB free now" {
		t.Fatal(list[0].Detail)
	}
	if list[1].Detail != "/ is 99% full (1.0 GB free)" || list[2].Detail != "92 °C" {
		t.Fatal(list[1].Detail, list[2].Detail)
	}
	if !strings.HasSuffix(list[3].Detail, "; the emergency clean could not run: lmice-go clean: broken: offline") {
		t.Fatal(list[3].Detail)
	}
}

func TestOneFailedUnitIsOneItem(t *testing.T) {
	found := func(source, subject, code, title, detail string) AttentionItem {
		return attentionItem(source, subject, code, "warn", title, detail, "fix")
	}
	list := attentionOneItemPerFailedUnit([]AttentionItem{
		found("health", "vps", "units-failed", "vps: units failed", "failed: deploy.service"),
		found("server", "vps", "units-failed", "vps: failed services", "deploy.service"),
		found("events", "vps/unit-failed/deploy.service", "unit-failed", "vps: deploy.service failed 32 times in 24 h", ""),
		found("events", "vps/unit-restart/deploy.service", "unit-restart", "vps: deploy.service restarted 31 times in 24 h", ""),
		found("events", "homeserver/unit-failed/voice.service", "unit-failed", "homeserver: voice.service failed 397 times in 24 h", "it keeps failing"),
		found("events", "homeserver/unit-restart/voice.service", "unit-restart", "homeserver: voice.service restarted 396 times in 24 h", ""),
		found("events", "homeserver/crash/app", "crash", "homeserver: app crashed 3 times in 24 h", ""),
	})
	var ids []string
	for _, it := range list {
		ids = append(ids, it.ID)
	}
	if want := []string{"health:vps:units-failed", "events:homeserver/unit-failed/voice.service:unit-failed", "events:homeserver/crash/app:crash"}; !reflect.DeepEqual(ids, want) {
		t.Fatal(ids)
	}
	if list[0].Detail != "failed: deploy.service; deploy.service failed 32 times in 24 h; deploy.service restarted 31 times in 24 h" {
		t.Fatal(list[0].Detail)
	}
	if list[1].Detail != "it keeps failing; voice.service restarted 396 times in 24 h" {
		t.Fatal(list[1].Detail)
	}
	if alone := attentionOneItemPerFailedUnit([]AttentionItem{found("server", "vps", "units-failed", "vps: failed services", "a.service")}); len(alone) != 1 {
		t.Fatal("a server without health's list keeps its own")
	}
}

func TestAStoppedDeclaredUnitIsOneItem(t *testing.T) {
	found := func(source, subject, code, severity, title, detail string) AttentionItem {
		return attentionItem(source, subject, code, severity, title, detail, "fix")
	}
	list := []AttentionItem{
		found("health", "homeserver", "units-failed", "warn", "homeserver: units failed", "failed: lmice-tests.service, motehold.service; lmice-tests.service: 1 test failed; motehold.service: bind: address already in use"),
		found("health", "sparebox", "units-failed", "warn", "sparebox: units failed", "failed: motehold.service"),
		found("health", "box", "units-failed", "warn", "box: units failed", "failed: ytdlp-web.service"),
		found("events", "homeserver/unit-failed/motehold.service", "unit-failed", "warn", "homeserver: motehold.service failed 3 times in 24 h", ""),
		found("events", "homeserver/unit-failed/lmice-tests.service", "unit-failed", "warn", "homeserver: lmice-tests.service failed 2 times in 24 h", ""),
		found("services", "homeserver/motehold", "stopped", "critical", "homeserver: Motehold has stopped", "Plugroot runs motehold: motehold.service failed, since 2026-11-12 08:20."),
		found("services", "box/ytdlp-web", "stopped", "critical", "box: YTDLP Web has stopped", "ytdlp-web.service failed."),
	}
	stopped := []attentionStoppedUnit{
		{Device: "homeserver", Unit: "motehold.service", Item: "services:homeserver/motehold:stopped"},
		{Device: "box", Unit: "ytdlp-web.service", Item: "services:box/ytdlp-web:stopped"},
	}
	list = attentionFoldStoppedUnits(list, stopped)
	var ids []string
	for _, it := range list {
		ids = append(ids, it.ID)
	}
	want := []string{"health:homeserver:units-failed", "health:sparebox:units-failed", "events:homeserver/unit-failed/lmice-tests.service:unit-failed", "services:homeserver/motehold:stopped", "services:box/ytdlp-web:stopped"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatal(ids)
	}
	if list[0].Detail != "failed: lmice-tests.service; lmice-tests.service: 1 test failed" {
		t.Fatal(list[0].Detail)
	}
	if list[1].Detail != "failed: motehold.service" {
		t.Fatal(list[1].Detail)
	}
	if list[3].Detail != "Plugroot runs motehold: motehold.service failed, since 2026-11-12 08:20; motehold.service failed 3 times in 24 h." || list[3].Severity != "critical" {
		t.Fatal(list[3].Detail)
	}
	before := append([]AttentionItem(nil), list...)
	if after := attentionFoldStoppedUnits(list, nil); !reflect.DeepEqual(after, before) {
		t.Fatal("nothing stopped changes something")
	}
}

func TestAStoppedServicesContainerIsNamedOnce(t *testing.T) {
	down := func(detail string) AttentionItem {
		return attentionItem("health", "homeserver", "containers-down", "warn", "homeserver: containers did not come back", detail,
			"why: lmice services logs gatus -d homeserver (docker inspect gatus shows its mounts); once fixed: lmice services restart gatus -d homeserver")
	}
	stopped := []attentionStoppedUnit{{Device: "homeserver", Unit: "gatus", Item: "services:homeserver/gatus:stopped"}}
	list := attentionFoldStoppedUnits([]AttentionItem{down("should run but did not come back: gatus (restart unless-stopped) exited with code 1 at 2026-11-17 07:01 UTC: bind; address in use; jellyfin (restart always) exited with code 137")}, stopped)
	if list[0].Detail != "should run but did not come back: jellyfin (restart always) exited with code 137" {
		t.Fatal(list[0].Detail)
	}
	if list[0].Fix != "why: lmice services logs jellyfin -d homeserver (docker inspect jellyfin shows its mounts); once fixed: lmice services restart jellyfin -d homeserver" {
		t.Fatal(list[0].Fix)
	}
	if list := attentionFoldStoppedUnits([]AttentionItem{down("should run but did not come back: gatus (restart unless-stopped) exited with code 1")}, stopped); len(list) != 0 {
		t.Fatal(list)
	}
	elsewhere := []attentionStoppedUnit{{Device: "box", Unit: "gatus", Item: "services:homeserver/gatus:stopped"}}
	if list := attentionFoldStoppedUnits([]AttentionItem{down("should run but did not come back: gatus (restart unless-stopped) exited with code 1")}, elsewhere); len(list) != 1 {
		t.Fatal(list)
	}
}

// A kept answer is reused while it holds (the same revision, younger than its
// time, the same input), and one with a failed check is asked again.
func TestAKeptAnswerHoldsUntilItsRevisionTimeOrInputChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	runs := 0
	ok := func() ([]AttentionItem, []AttentionSource) {
		runs++
		_, it := one("a", "warn")
		return []AttentionItem{it}, []AttentionSource{{Name: "x", Status: "ok", Detail: "1 thing"}}
	}
	input := "one"
	attentionKeptAt(path, time.Hour, &input, 7, 1000, nil, ok)
	items, sources := attentionKeptAt(path, time.Hour, &input, 7, 1000+600, nil, ok)
	if runs != 1 || len(items) != 1 || sources[0].Detail != "1 thing (checked 10 min ago; again when what it reads changes, else after 1 h)" {
		t.Fatal(runs, sources)
	}
	other := "two"
	attentionKeptAt(path, time.Hour, &other, 7, 1700, nil, ok)
	attentionKeptAt(path, time.Hour, &other, 8, 1700, nil, ok)
	attentionKeptAt(path, time.Hour, &other, 8, 1700+3600, nil, ok)
	if runs != 4 {
		t.Fatal(runs)
	}
	failing := func() ([]AttentionItem, []AttentionSource) {
		runs++
		return nil, []AttentionSource{{Name: "x", Status: "error", Detail: "down"}}
	}
	attentionKeptAt(filepath.Join(filepath.Dir(path), "y.json"), time.Hour, nil, 7, 1000, nil, failing)
	attentionKeptAt(filepath.Join(filepath.Dir(path), "y.json"), time.Hour, nil, 7, 1001, nil, failing)
	if runs != 6 {
		t.Fatal("a failed answer is kept")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.toml"), []byte("1"), 0o644)
	first := attentionStamp([]string{dir})
	if attentionStamp([]string{dir}) != first {
		t.Fatal("a stamp moves by itself")
	}
	os.WriteFile(filepath.Join(dir, "a.toml"), []byte("22"), 0o644)
	if attentionStamp([]string{dir}) == first {
		t.Fatal("a rewritten file keeps the stamp")
	}
}

// attentionStandIns replaces everything a fleet run reaches: the Go
// readers, the bridge, servers, vault, certificates, modules, timer and phone.
func attentionStandIns(t *testing.T, goAnswers map[string]string) *[]string {
	t.Helper()
	setTestHome(t, t.TempDir())
	t.Setenv("LMICE_FLEET", filepath.Join(t.TempDir(), "nofleet"))
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("XDG_STATE_HOME", "")
	oldGo, oldMods, oldTimer, oldLast, oldLinger, oldPush, oldAway := attentionGoJSON, attentionModulesRead, attentionTimerEnabled, attentionLastRun, attentionLingerOff, attentionPush, attentionAway
	oldBridgeAsk, oldBridgeFleet, oldBridgeFindings, oldBridgeNightly := attentionBridgeAsk, attentionBridgeFleet, attentionBridgeFindings, attentionBridgeNightlyOn
	oldServerProbe, oldServerRetry, oldRouteProbe, oldDataCarried := attentionServerProbe, attentionServerRetryWait, attentionRouteProbe, attentionDataCarried
	oldVaultReq, oldVaultNames, oldVaultPlain, oldServedCert, oldNetHub := attentionVaultLoadRequests, attentionVaultNames, attentionVaultHasPlainKey, attentionServedCertCheck, netHubFile
	oldLostTailnet, oldCoordLoss := lostTailnet, recentCoordinationLoss
	t.Cleanup(func() {
		attentionGoJSON, attentionModulesRead, attentionTimerEnabled, attentionLastRun, attentionLingerOff, attentionPush, attentionAway = oldGo, oldMods, oldTimer, oldLast, oldLinger, oldPush, oldAway
		attentionBridgeAsk, attentionBridgeFleet, attentionBridgeFindings, attentionBridgeNightlyOn = oldBridgeAsk, oldBridgeFleet, oldBridgeFindings, oldBridgeNightly
		attentionServerProbe, attentionServerRetryWait, attentionRouteProbe, attentionDataCarried = oldServerProbe, oldServerRetry, oldRouteProbe, oldDataCarried
		attentionVaultLoadRequests, attentionVaultNames, attentionVaultHasPlainKey, attentionServedCertCheck, netHubFile = oldVaultReq, oldVaultNames, oldVaultPlain, oldServedCert, oldNetHub
		lostTailnet, recentCoordinationLoss = oldLostTailnet, oldCoordLoss
	})
	attentionGoJSON = func(args []string, timeout time.Duration, v any) error {
		answer, ok := goAnswers[args[0]]
		if !ok {
			return errors.New("lmice-go " + strings.Join(args, " ") + ": no stand-in")
		}
		return json.Unmarshal([]byte(answer), v)
	}
	attentionModulesRead = func() attentionModules {
		return attentionModules{Pages: map[string]string{}, Commands: map[string]string{}}
	}
	attentionTimerEnabled = func() bool { return true }
	attentionLastRun = func() string { return "success" }
	attentionLingerOff = func() bool { return false }
	attentionAway = func(string) (map[string]string, map[string]string, bool) {
		return map[string]string{}, map[string]string{}, false
	}
	attentionBridgeAsk = func(string, string, string, []string, bridgeSide, time.Duration) (bridgeAnswerResult, *bridgeRefused) {
		return bridgeAnswerResult{JSON: map[string]any{}}, nil
	}
	attentionBridgeFleet = func(string, string) (bridgeFleetReport, error) {
		return bridgeFleetReport{}, nil
	}
	attentionBridgeFindings = func(string, uint64, func(string) bool) []bridgeFindingsResult { return nil }
	attentionBridgeNightlyOn = func(string) bool { return false }
	attentionServerProbe = func(s fleetfile.Server) ServerState {
		return ServerState{Name: s.Name, SSH: s.SSH, Status: "ok", Detail: "answered"}
	}
	attentionServerRetryWait = 0
	attentionRouteProbe = func(fleetfile.Server) (bool, error) { return true, nil }
	attentionDataCarried = func(string, string) (bool, bool) { return true, true }
	attentionVaultLoadRequests = func() []vault.Request { return nil }
	attentionVaultNames = func() []string { return nil }
	attentionVaultHasPlainKey = func(string) bool { return false }
	attentionServedCertCheck = func(string) *AttentionItem { return nil }
	netHubFile = func() (string, []byte, bool, error) { return "", nil, false, nil }
	lostTailnet = func() ([]byte, error) { return []byte(`{"Health":[]}`), nil }
	recentCoordinationLoss = func() string { return "" }
	var pushed []string
	attentionPush = func(url, title, body, priority, tags string) { pushed = append(pushed, priority+" "+title) }
	return &pushed
}

// The whole run with stand-ins: every check runs directly in Go in one
// list, a reader that failed is said as a source, the regular run's state
// and logbook are written, a new danger item is pushed once (and a critical
// that is no danger, a failed build unit, not at all), and no push when it
// is resolved; the text says it all.
func TestAFleetRunPutsAllChecksInOneList(t *testing.T) {
	pushed := attentionStandIns(t, map[string]string{
		"health":  `{"devices": [{"device": "laptop", "status": "warn", "os": "Linux", "findings": [{"code": "disk-filling", "severity": "warn", "title": "laptop: disk filling", "detail": "/ is 85% full"}]}, {"device": "app-vps", "status": "critical", "os": "Linux", "findings": [{"code": "units-failed", "severity": "critical", "detail": "failed: app-build.service"}, {"code": "lmice-job-failed", "severity": "critical", "detail": "lmice's own job lmice-tests.service failed"}]}]}`,
		"events":  `{"hours": 24, "devices": []}`,
		"backups": `{"status": "ok", "detail": "pulled", "scheduled": true, "pulls": []}`,
	})
	attentionServerProbe = func(s fleetfile.Server) ServerState {
		return ServerState{Name: s.Name, SSH: s.SSH, Status: "unreachable", Detail: "ssh timed out"}
	}
	if err := os.MkdirAll(attentionHome(".config/linuxmice"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(attentionHome(attentionSettingsFile), []byte("notify = \"https://ntfy.example/topic\"\n[[server]]\nname = \"vps\"\nssh = \"vps\"\n"), 0o644)

	report, err := attentionNotify("")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, it := range report.Items {
		ids = append(ids, it.ID+" "+it.Severity)
	}
	all := strings.Join(ids, ",")
	if !strings.Contains(all, "server:vps:unreachable critical") || !strings.Contains(all, "health:laptop:disk-filling warn") || !strings.Contains(all, "health:app-vps:units-failed critical") || !strings.Contains(all, "health:app-vps:lmice-job-failed critical") {
		t.Fatal(ids)
	}
	if report.Status != "critical" || report.Notify != "https://ntfy.example/topic" || !report.Scheduled {
		t.Fatalf("%+v", report)
	}
	var failed []string
	for _, s := range report.Sources {
		if s.Status != "ok" {
			failed = append(failed, s.Name)
		}
	}
	if !slices.Contains(failed, "intrusion") || slices.Contains(failed, "health") || slices.Contains(failed, "backups") {
		t.Fatal(failed)
	}
	// The list keeps all three criticals; only the danger reaches the phone.
	if !reflect.DeepEqual(*pushed, []string{"high vps is unreachable"}) {
		t.Fatal(*pushed)
	}
	if _, err := os.Stat(attentionHome(attentionFleetState)); err != nil {
		t.Fatal("no state:", err)
	}
	text := attentionNotifyText(report)
	if !strings.Contains(text, "new: vps is unreachable") || !strings.Contains(text, "could not check intrusion") {
		t.Fatal(text)
	}

	// last reads it back at once, the critical first.
	last, err := attentionLastReport(true)
	if err != nil {
		t.Fatal(err)
	}
	if len(last.Items) != 3 || last.Items[0].Since == nil || last.Stale {
		t.Fatalf("%+v", last)
	}
	if !strings.Contains(attentionLastText(last), "3 critical items") {
		t.Fatal(attentionLastText(last))
	}
	// What the GUI draws from the record alone: where pushes go, the
	// timer, the checks that failed, the logbook, and no run going on.
	if last.Notify != "https://ntfy.example/topic" || !last.Scheduled || last.Running || len(last.Recent) == 0 {
		t.Fatalf("%+v", last)
	}
	var unread []string
	for _, s := range last.Sources {
		unread = append(unread, s.Name+" "+s.Status)
	}
	if !slices.Contains(unread, "intrusion error") || slices.Contains(unread, "health error") {
		t.Fatal(unread)
	}
	// A run holding the lock is a run going on; a lock older than the run's
	// time is not.
	lock := attentionHome(attentionLockFile)
	os.WriteFile(lock, nil, 0o644)
	if last, _ := attentionLastReport(false); !last.Running || last.RunningSince == 0 {
		t.Fatalf("%+v", last)
	}
	old := time.Now().Add(-attentionRunLimit - time.Minute)
	os.Chtimes(lock, old, old)
	if last, _ := attentionLastReport(false); last.Running {
		t.Fatalf("%+v", last)
	}
	os.Remove(lock)

	// Only the server's changes count here: the readers without a stand-in
	// failed twice now, each an item of its own.
	serverChanges := func(changes []attentionEvent) []string {
		var out []string
		for _, k := range kinds(changes) {
			if !strings.Contains(k, ":source-failed") {
				out = append(out, k)
			}
		}
		return out
	}
	// While the server stays unreachable, no new change or push fires.
	*pushed = nil
	if r, err := attentionNotify(""); err != nil || len(serverChanges(r.Changes)) != 0 {
		t.Fatal(err, r.Changes)
	}
	// The server comes back: unseen once, resolved the second time.
	attentionServerProbe = func(s fleetfile.Server) ServerState {
		return ServerState{Name: s.Name, SSH: s.SSH, Status: "ok", Detail: "answered"}
	}
	attentionNotify("")
	r, err := attentionNotify("")
	if err != nil {
		t.Fatal(err)
	}
	if got := serverChanges(r.Changes); !reflect.DeepEqual(got, []string{"resolved server:vps:unreachable"}) {
		t.Fatal(got)
	}
	// Resolved: written in the logbook, never pushed.
	if len(*pushed) != 0 {
		t.Fatal(*pushed)
	}
	if text := attentionFleetText(r); !strings.HasPrefix(text, "Needs you: ") || !strings.Contains(text, "laptop: disk filling") {
		t.Fatal(text)
	}
}

// The command line: --exit-code is the only way to exit 4, -d is refused,
// a schedule asks first, and last --critical says nothing when there is
// nothing to say.
func TestAttentionHelpNamesItsSubcommands(t *testing.T) {
	if platform.GoOnly() {
		t.Skip("the fleet's Attention is Linux lmice's")
	}
	for _, rest := range [][]string{{"--help"}, {"help"}, {"last", "--help"}} {
		var out strings.Builder
		// A subcommand's page is its own part, with the command's options.
		whole := "with --exit-code, 4"
		if rest[0] == "last" {
			whole = "lmice attention last:\n"
		}
		if err := run(append([]string{"attention"}, rest...), &out); err != nil || !strings.Contains(out.String(), "schedule on|off") || !strings.Contains(out.String(), whole) {
			t.Fatal(rest, err, out.String())
		}
	}
	if help := attentionHelp([]string{"log", "--help"}); !strings.HasPrefix(help, "lmice attention log: Attention's logbook") {
		t.Fatal(help)
	}
}

func TestAttentionCommandLine(t *testing.T) {
	attentionStandIns(t, map[string]string{})
	attentionServerProbe = func(s fleetfile.Server) ServerState {
		return ServerState{Name: s.Name, SSH: s.SSH, Status: "ok", RebootRequired: true, Detail: "reboot needed"}
	}
	if err := os.MkdirAll(attentionHome(".config/linuxmice"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(attentionHome(attentionSettingsFile), []byte("[[server]]\nname = \"vps\"\nssh = \"vps\"\n"), 0o644)
	var out bytes.Buffer
	if err := runAttentionFleet(cli.Options{JSON: true}, &out); err != nil {
		t.Fatal(err)
	}
	var report AttentionReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.SchemaVersion != attentionSchema || report.Status != "warn" {
		t.Fatal(err, out.String())
	}
	if err := runAttentionFleet(cli.Options{Rest: []string{"--exit-code"}}, &out); err != cli.ErrFound {
		t.Fatal(err)
	}
	if _, ok := runAttentionFleet(cli.Options{Devices: []string{"box"}}, &out).(cli.UsageError); !ok {
		t.Fatal("-d is not refused")
	}
	if _, ok := runAttentionFleet(cli.Options{Rest: []string{"schedule", "maybe"}}, &out).(cli.UsageError); !ok {
		t.Fatal("schedule maybe is not refused")
	}
	if err := runAttentionFleet(cli.Options{DryRun: true, Rest: []string{"schedule", "on"}}, &out); err != cli.ErrPlanned {
		t.Fatal(err)
	}
	out.Reset()
	if err := runAttentionFleet(cli.Options{Rest: []string{"last", "--critical"}}, &out); err != nil || !strings.Contains(out.String(), "No regular run") {
		t.Fatal(err, out.String())
	}
	if _, ok := runAttentionFleet(cli.Options{Rest: []string{"--critical"}}, &out).(cli.UsageError); !ok {
		t.Fatal("--critical without last is not refused")
	}
	if _, ok := runAttentionFleet(cli.Options{Rest: []string{"last", "--wait"}}, &out).(cli.UsageError); !ok {
		t.Fatal("--wait without notify is not refused")
	}
}

// One run at a time: notify while another run holds the lock is refused,
// and with --wait answers that run's record once it ends, without a second
// run (no stand-in is set: a run of its own would fail).
func TestANotifyWhileAnotherRunsWaitsForItsRecord(t *testing.T) {
	setTestHome(t, t.TempDir())
	old := attentionWaitEvery
	attentionWaitEvery = 10 * time.Millisecond
	t.Cleanup(func() { attentionWaitEvery = old })
	lock := attentionHome(attentionLockFile)
	if err := os.MkdirAll(filepath.Dir(lock), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(lock, nil, 0o644)
	var out bytes.Buffer
	if err := runAttentionFleet(cli.Options{Rest: []string{"notify"}}, &out); !errors.Is(err, errAttentionBusy) {
		t.Fatal(err)
	}
	state := `{"health:box:disk":{"id":"health:box:disk","severity":"warn","subject":"box","title":"box: disk filling","detail":"","fix":"lmice clean -d box"}}`
	go func() {
		time.Sleep(50 * time.Millisecond)
		os.WriteFile(attentionHome(attentionFleetState), []byte(state), 0o644)
		os.Remove(lock)
	}()
	out.Reset()
	if err := runAttentionFleet(cli.Options{JSON: true, Rest: []string{"notify", "--wait"}}, &out); err != nil {
		t.Fatal(err)
	}
	var last AttentionLast
	if err := json.Unmarshal(out.Bytes(), &last); err != nil || last.SchemaVersion != attentionLastSchema || last.Running || len(last.Items) != 1 || last.RunAt == 0 {
		t.Fatal(err, out.String())
	}
}

// A broken attention.toml stops Attention, as it did: a server whose name
// is not a plain word, a notify that is not http(s), a setting it does not
// know.
func TestAttentionSettingsAreReadStrictly(t *testing.T) {
	setTestHome(t, t.TempDir())
	os.MkdirAll(attentionHome(".config/linuxmice"), 0o755)
	for text, ok := range map[string]bool{
		"": true,
		"notify = \"https://ntfy.example/t\"\nlan = true\n[[server]]\nname = \"vps\"\nssh = \"vps\"\ndoes = \"web\"\n": true,
		"notify = \"ftp://x\"\n":                            false,
		"[[server]]\nname = \"a b\"\nssh = \"vps\"\n":       false,
		"[[deploy]]\nrepo = \"o/r\"\nworkflow = \"$(x)\"\n": false,
		"surprise = 1\n":                                    false,
	} {
		os.WriteFile(attentionHome(attentionSettingsFile), []byte(text), 0o644)
		if _, err := attentionSettings(); (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// `lmice attention last` reads what the regular run wrote and runs no
// check: each item with its age (a state from before the age was kept
// takes its logbook line), the items gone once left out, --critical only
// the critical ones and nothing at all when there are none and the run is
// recent, and a plain word when the run is old or there is none.
func TestAttentionLastReadsTheLastRunWithoutChecking(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	dir := filepath.Join(home, ".local/state/linuxmice")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	last := func(json bool, rest ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runAttentionFleet(cli.Options{JSON: json, Rest: append([]string{"last"}, rest...)}, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if got := last(false, "--critical"); !strings.Contains(got, "No regular run of Attention is recorded") {
		t.Fatal(got)
	}
	now := time.Now().Unix()
	item := func(id, severity string, since int64) map[string]any {
		it := map[string]any{"id": id, "severity": severity, "subject": "server1", "title": "server1: " + id, "detail": "", "fix": "fix it"}
		if since != 0 {
			it["since"], it["pushed"] = since, since
		}
		return it
	}
	write := func(name string, v any) {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("attention-state.json", map[string]any{
		"deps:server1:critical:PyPI:brotli": item("deps:server1:critical:PyPI:brotli", "critical", now-3*86400),
		"health:server1:disk-full":          item("health:server1:disk-full", "critical", 0),
		"health:server1:busy":               item("health:server1:busy", "warn", now-600),
		"health:server1:gone":               item("health:server1:gone", "critical", now-600),
	})
	write("attention-pending.json", map[string]any{"health:server1:gone": item("health:server1:gone", "critical", 0)})
	line := fmt.Sprintf(`{"at":%d,"kind":"new","id":"health:server1:disk-full","severity":"warn","title":"t"}`+"\n", now-2*86400)
	if err := os.WriteFile(filepath.Join(dir, "attention-events.jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	var report AttentionLast
	if err := json.Unmarshal([]byte(last(true)), &report); err != nil || report.Stale {
		t.Fatal(err, report)
	}
	var ids []string
	for _, it := range report.Items {
		ids = append(ids, it.ID)
	}
	if strings.Join(ids, " ") != "deps:server1:critical:PyPI:brotli health:server1:disk-full health:server1:busy" {
		t.Fatal("critical first, the item gone once left out:", ids)
	}
	if s := report.Items[1].Since; s == nil || *s != now-2*86400 {
		t.Fatal("not from the logbook:", s)
	}
	if report.Items[0].Pushed != nil {
		t.Fatal("pushed is shown")
	}
	text := last(false, "--critical")
	if !strings.Contains(text, "2 critical items") || !strings.Contains(text, "server1: deps:server1:critical:PyPI:brotli (open 3 days)") || strings.Contains(text, "busy") || strings.Contains(text, "older than 2 hours") {
		t.Fatal(text)
	}
	// Nothing critical and a recent run: nothing at all.
	write("attention-state.json", map[string]any{"health:server1:busy": item("health:server1:busy", "warn", now-600)})
	if got := last(false, "--critical"); got != "" {
		t.Fatal(got)
	}
	// The same, three hours old: it says so.
	old := time.Unix(now-3*3600, 0)
	if err := os.Chtimes(filepath.Join(dir, "attention-state.json"), old, old); err != nil {
		t.Fatal(err)
	}
	if got := last(false, "--critical"); !strings.Contains(got, "nothing critical") || !strings.Contains(got, "older than 2 hours") {
		t.Fatal(got)
	}
}

func TestAttentionKeptRejectsInvalidRecords(t *testing.T) {
	cases := map[string]string{
		"old build":          `{"at":1000,"build":1,"input":null,"items":[],"sources":[]}`,
		"future":             `{"at":1001,"revision":1,"input":null,"items":[],"sources":[]}`,
		"malformed":          `{"at":1000,"revision":1}`,
		"bad json":           `{`,
		"missing ID":         `{"at":1000,"revision":1,"items":[{}],"sources":[]}`,
		"failed":             `{"at":1000,"revision":1,"input":null,"items":[],"sources":[{"status":"error"}]}`,
		"unexplained lookup": `{"at":1000,"revision":1,"input":null,"items":[{"id":"x:lookup","subject":"x"}],"sources":[]}`,
	}
	for name, record := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "answer.json")
			if err := os.WriteFile(path, []byte(record), 0o644); err != nil {
				t.Fatal(err)
			}
			runs := 0
			run := func() ([]AttentionItem, []AttentionSource) { runs++; return nil, nil }
			attentionKeptAt(path, time.Hour, nil, 1, 1000, nil, run)
			attentionKeptAt(path, time.Hour, nil, 1, 1000, nil, run)
			if runs != 1 {
				t.Fatalf("got %d runs, want refresh then reuse", runs)
			}
		})
	}
}

func TestAttentionKeptFailedRefreshDiscardsPreviousAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "answer.json")
	runs := 0
	ok := func() ([]AttentionItem, []AttentionSource) { runs++; return nil, []AttentionSource{{Status: "ok"}} }
	fail := func() ([]AttentionItem, []AttentionSource) { runs++; return nil, []AttentionSource{{Status: "error"}} }
	attentionKeptAt(path, time.Hour, nil, 1, 1000, nil, ok)
	attentionKeptAt(path, time.Hour, nil, 2, 1001, nil, fail)
	attentionKeptAt(path, time.Hour, nil, 1, 1002, nil, ok)
	if runs != 3 {
		t.Fatalf("got %d runs, stale answer was reused", runs)
	}
}

func TestAttentionKeptExplainedLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "answer.json")
	runs := 0
	run := func() ([]AttentionItem, []AttentionSource) {
		runs++
		return []AttentionItem{{ID: "x:lookup", Subject: "x"}}, []AttentionSource{{Status: "ok"}}
	}
	attentionKeptAt(path, time.Hour, nil, 1, 1000, []string{"x"}, run)
	attentionKeptAt(path, time.Hour, nil, 1, 1001, []string{"x"}, run)
	attentionKeptAt(path, time.Hour, nil, 1, 1002, nil, run)
	if runs != 2 {
		t.Fatalf("got %d runs, want explained reuse and unexplained refresh", runs)
	}
}

func TestAttentionKeptScopeTracksFleetAndSettings(t *testing.T) {
	answers := map[string]string{"eol": "{}"}
	attentionStandIns(t, answers)
	check := func(config, want string) {
		t.Helper()
		report, err := attentionFleet(config)
		if err != nil {
			t.Fatal(err)
		}
		for _, source := range report.Sources {
			if source.Name == "eol" {
				if source.Status != want {
					t.Fatalf("eol: got %+v, want %s", source, want)
				}
				return
			}
		}
		t.Fatal("no eol source")
	}
	check("", "ok")
	delete(answers, "eol")
	check("", "ok") // Same settings reuse the successful answer.
	write(t, attentionHome(attentionSettingsFile), 0)
	check("", "error")
	answers["eol"] = "{}"
	check("", "ok")
	delete(answers, "eol")
	write(t, filepath.Join(os.Getenv("LMICE_FLEET"), "fleet.toml"), 0)
	check("", "error")
}

func TestAttentionRechecksOpenRuntimeAndWorkflowFindings(t *testing.T) {
	for _, name := range []string{"eol", "actions"} {
		path := filepath.Join(t.TempDir(), name+".json")
		runs := 0
		scan := func() ([]AttentionItem, []AttentionSource) {
			runs++
			sources := []AttentionSource{{Name: name, Status: "ok"}}
			if runs == 1 {
				return []AttentionItem{{ID: name + ":example:warn"}}, sources
			}
			return nil, sources
		}
		check := func(at int64) int {
			items, _ := attentionKeptAt(path, 2*time.Hour, nil, 1, at, nil, scan)
			return len(items)
		}
		if check(1000) != 1 || check(2799) != 1 || check(2800) != 0 || check(4600) != 0 || runs != 2 {
			t.Fatalf("%s: expected one recheck followed by a cached clean scan, got %d scans", name, runs)
		}
	}
}
