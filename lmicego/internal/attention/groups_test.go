package attention

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func groupsFound(id, subject, severity, title string, since *int64) Item {
	return Item{ID: id, Severity: severity, Subject: subject, Title: title, Fix: "the fix", Since: since}
}

func groupsAt(n int64) *int64 { return &n }

func groupsDish(device, path string) Item {
	name := path[strings.LastIndex(path, "/")+1:]
	return groupsFound("hygiene:"+device+":"+path+":dishes", device+":"+path, "warn",
		device+": "+name+": 1 file(s) changed and not committed", groupsAt(100))
}

func groupsStep(id, subject, title string) Item {
	it := groupsFound(id, subject, "info", title, nil)
	it.Kind = Reminder
	it.Action = &Action{Kind: "open", ID: strings.ToLower(title), Label: "Open"}
	return it
}

// groupsFleet is a made-up fleet: two devices' checkouts, programs,
// runtimes, a fleet-wide finding, a critical one, a server's security
// updates and a person's steps.
func groupsFleet() []Item {
	return []Item{
		groupsDish("alpha", "/home/u/code/shop"),
		groupsDish("alpha", "/home/u/code/shop-review-2026-11-22"),
		groupsDish("alpha", "/home/u/code/shop-worktrees/fix-x"),
		groupsDish("alpha", "/home/u/code/tools/.claude/worktrees/agent-1"),
		groupsDish("alpha", "/home/u/code/notes"),
		groupsFound("hygiene:alpha:pull-requests-unknown", "alpha", "warn", "alpha: open pull requests are unknown", nil),
		groupsDish("beta", "/home/u/code/shop"),
		groupsFound("privacy:alpha/egress-unlisted/curl:egress-unlisted", "alpha/egress-unlisted/curl", "warn",
			"alpha: curl on alpha talked to 2 outside host(s) not on the list", groupsAt(50)),
		groupsFound("privacy:alpha/egress-unlisted/svc x:egress-unlisted", "alpha/egress-unlisted/svc x", "warn",
			"alpha: svc x on alpha talked to 1 outside host(s) not on the list", groupsAt(60)),
		groupsFound("privacy:alpha/egress-denied/app:egress-denied", "alpha/egress-denied/app", "warn",
			"alpha: app on alpha reached a host on the deny list", groupsAt(70)),
		groupsFound("eol:alpha/node 18 (/usr):end-of-life", "alpha/node 18 (/usr)", "warn",
			"alpha: node 18 (/usr) is past its end of life", groupsAt(10)),
		groupsFound("eol:alpha/go 1.22 (/usr/lib/go):end-of-life", "alpha/go 1.22 (/usr/lib/go)", "warn",
			"alpha: go 1.22 (/usr/lib/go) is past its end of life", groupsAt(20)),
		groupsFound("tailnet:alpha:version", "alpha", "info", "Tailscale 1.0 while the fleet's newest is 1.1", groupsAt(5)),
		groupsFound("tailnet:beta:version", "beta", "info", "Tailscale 1.0 while the fleet's newest is 1.1", groupsAt(6)),
		groupsFound("health:beta:disk-full", "beta", "critical", "beta: disk full", groupsAt(900)),
		groupsFound("health:beta:reboot-pending", "beta", "info", "beta: reboot pending", groupsAt(1)),
		groupsFound("server:shop-vps:security-updates", "shop-vps", "warn", "shop-vps: 9 security update(s) pending", groupsAt(800)),
		groupsStep("sign-in:account/u:setup", "account/u", "Set up your sign-in"),
		groupsStep("sign-in:app/one:switch", "app/one", "Move One to sign-in"),
		groupsStep("vault:personal:vault-key-plain", "personal", "Protect the vault"),
	}
}

func groupsByID(t *testing.T, groups []Group, id string) Group {
	t.Helper()
	var ids []string
	for _, g := range groups {
		if g.ID == id {
			return g
		}
		ids = append(ids, g.ID)
	}
	t.Fatalf("no entry %s in %q", id, ids)
	return Group{}
}

func TestACheckoutBelongsToItsProject(t *testing.T) {
	names := map[string]bool{"shop": true, "shop-review-2026-11-22": true, "tools": true}
	for _, c := range []struct{ path, project string }{
		{"/home/u/code/shop", "shop"},
		{"/home/u/code/shop-review-2026-11-22", "shop"},
		{"/home/u/code/shop-worktrees/fix-x", "shop"},
		{"/home/u/code/tools/.claude/worktrees/agent-1", "tools"},
		{"C:/Users/u/code/notes", "notes"},
		// A name that only starts like another is its own.
		{"/home/u/code/shopping", "shopping"},
	} {
		if got := attentionProjectOf(c.path, names); got != c.project {
			t.Errorf("%s: got %q, want %q", c.path, got, c.project)
		}
	}
}

func TestManyOfOneKindOnADeviceAreOneEntryThatKeepsEveryFinding(t *testing.T) {
	items := groupsFleet()
	groups := Groups(items)
	// Every finding is in exactly one entry.
	var members, ids []string
	for _, g := range groups {
		members = append(members, g.Members...)
	}
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	sort.Strings(members)
	sort.Strings(ids)
	if !reflect.DeepEqual(members, ids) {
		t.Fatalf("members %q, ids %q", members, ids)
	}

	hygiene := groupsByID(t, groups, "group:hygiene:alpha")
	if len(hygiene.Members) != 6 {
		t.Errorf("hygiene members: %q", hygiene.Members)
	}
	if want := "alpha: 6 git checkouts need a commit, push or pull: shop (3), notes, pull-requests-unknown, tools"; hygiene.Title != want {
		t.Errorf("hygiene title %q", hygiene.Title)
	}
	if n := len(strings.Split(hygiene.Detail, "\n")); n != 6 {
		t.Errorf("hygiene detail has %d lines", n)
	}
	if !strings.Contains(hygiene.Detail, "shop-review-2026-11-22: 1 file(s) changed") {
		t.Errorf("hygiene detail %q", hygiene.Detail)
	}
	if hygiene.Command != "lmice guard scan -d alpha" || hygiene.Page != "repos" {
		t.Errorf("hygiene command %q page %q", hygiene.Command, hygiene.Page)
	}
	if !reflect.DeepEqual(hygiene.Devices, []string{"alpha"}) {
		t.Errorf("hygiene devices %q", hygiene.Devices)
	}
	if hygiene.Since == nil || *hygiene.Since != 100 {
		t.Errorf("hygiene since %v", hygiene.Since)
	}
	// One checkout on beta stays itself, under its own id.
	if n := len(groupsByID(t, groups, "hygiene:beta:/home/u/code/shop:dishes").Members); n != 1 {
		t.Errorf("beta's checkout has %d members", n)
	}

	unlisted := groupsByID(t, groups, "group:privacy:alpha")
	if unlisted.Title != "alpha: 2 privacy findings: curl, svc x" {
		t.Errorf("unlisted title %q", unlisted.Title)
	}
	if unlisted.Since == nil || *unlisted.Since != 50 {
		t.Errorf("unlisted since %v", unlisted.Since)
	}
	// A denied host is not folded into the unlisted ones: it is security.
	if denied := groupsByID(t, groups, "privacy:alpha/egress-denied/app:egress-denied"); denied.Rank != "security" {
		t.Errorf("denied rank %q", denied.Rank)
	}

	if eol := groupsByID(t, groups, "group:eol:alpha"); eol.Title != "alpha: 2 runtimes are past their end of life: go 1.22, node 18" {
		t.Errorf("eol title %q", eol.Title)
	}

	// The same finding on several devices is one entry for the fleet.
	tailnet := groupsByID(t, groups, "group:tailnet/version:fleet")
	if tailnet.Title != "2 devices run an older Tailscale: alpha, beta" {
		t.Errorf("tailnet title %q", tailnet.Title)
	}
	if want := "alpha: Tailscale 1.0 while the fleet's newest is 1.1\nbeta: Tailscale 1.0 while the fleet's newest is 1.1"; tailnet.Detail != want {
		t.Errorf("tailnet detail %q", tailnet.Detail)
	}
	if tailnet.Severity != "info" {
		t.Errorf("tailnet severity %q", tailnet.Severity)
	}

	// A critical item is never folded, even with its kind on its device.
	disk := groupsByID(t, groups, "health:beta:disk-full")
	if len(disk.Members) != 1 || disk.Command != "lmice health -d beta" {
		t.Errorf("disk %+v", disk)
	}
	groupsByID(t, groups, "health:beta:reboot-pending")

	// A source's steps are one entry with the first step's button.
	signin := groupsByID(t, groups, "group:sign-in:steps")
	if !signin.Reminder {
		t.Error("sign-in steps are not a reminder")
	}
	if signin.Title != "2 steps for you (sign-in); first: Set up your sign-in" {
		t.Errorf("sign-in title %q", signin.Title)
	}
	if signin.Action == nil || signin.Action.ID != "set up your sign-in" {
		t.Errorf("sign-in action %+v", signin.Action)
	}
	if len(signin.Devices) != 0 {
		t.Errorf("sign-in devices %q", signin.Devices)
	}
}

func TestCriticalFirstThenStepsThenSecurityHealthAndTheRestOldestFirst(t *testing.T) {
	var order []string
	for _, g := range Groups(groupsFleet()) {
		order = append(order, g.ID)
	}
	want := []string{
		"health:beta:disk-full",
		// Steps: security's first, then in the order given.
		"group:sign-in:steps",
		"vault:personal:vault-key-plain",
		// Security, oldest first.
		"privacy:alpha/egress-denied/app:egress-denied",
		"server:shop-vps:security-updates",
		// Health.
		"health:beta:reboot-pending",
		// The rest: warnings oldest first, then info.
		"group:eol:alpha",
		"group:privacy:alpha",
		"group:hygiene:alpha",
		"hygiene:beta:/home/u/code/shop:dishes",
		"group:tailnet/version:fleet",
	}
	if !reflect.DeepEqual(order, want) {
		t.Errorf("order\n got %q\nwant %q", order, want)
	}
}

func TestTheCountIsOfEntriesAndSaysHowManyFindings(t *testing.T) {
	items := groupsFleet()
	if got := Detail(Groups(items)); got != "1 critical, 6 warnings, 2 for later, 2 for you to do (20 findings in all)" {
		t.Errorf("got %q", got)
	}
	if got := Detail(nil); got != "nothing needs you" {
		t.Errorf("got %q", got)
	}
	if got := Detail(Groups(items[:1])); got != "0 critical, 1 warnings, 0 for later" {
		t.Errorf("got %q", got)
	}
}

func TestAnEntryInJSONNamesItsMembers(t *testing.T) {
	groups := Groups(groupsFleet())
	toValue := func(g Group) map[string]any {
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(`{
		"id": "group:eol:alpha",
		"kind": "eol",
		"severity": "warn",
		"rank": "other",
		"title": "alpha: 2 runtimes are past their end of life: go 1.22, node 18",
		"detail": "go 1.22 (/usr/lib/go) is past its end of life\nnode 18 (/usr) is past its end of life",
		"fix": "lmice eol -d alpha lists each with its fix",
		"command": "lmice eol -d alpha",
		"page": "cve",
		"devices": ["alpha"],
		"since": 10,
		"members": [
			"eol:alpha/go 1.22 (/usr/lib/go):end-of-life",
			"eol:alpha/node 18 (/usr):end-of-life"
		]
	}`), &want); err != nil {
		t.Fatal(err)
	}
	if got := toValue(groupsByID(t, groups, "group:eol:alpha")); !reflect.DeepEqual(got, want) {
		t.Errorf("json\n got %v\nwant %v", got, want)
	}
	step := toValue(groupsByID(t, groups, "vault:personal:vault-key-plain"))
	if step["reminder"] != true {
		t.Errorf("reminder %v", step["reminder"])
	}
	if !reflect.DeepEqual(step["members"], []any{"vault:personal:vault-key-plain"}) {
		t.Errorf("members %v", step["members"])
	}
	// A list with nothing in it is an empty array, never null.
	if !reflect.DeepEqual(step["devices"], []any{}) {
		t.Errorf("devices %v", step["devices"])
	}
}
