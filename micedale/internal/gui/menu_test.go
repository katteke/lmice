package gui

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The menu opens with the pages opened most; every other page is under
// More pages, closed until opened.
func TestTheMenuOpensWithTheShortList(t *testing.T) {
	start := strings.Index(fleetHTML, `<div class="pagelist" id="pagelist">`)
	more := strings.Index(fleetHTML, `<details class="more" id="morePages">`)
	end := strings.Index(fleetHTML, "</details>\n    </div>\n  </nav>")
	if start < 0 || more < start || end < more {
		t.Fatal("the menu, its More pages or its end is missing")
	}
	tab := regexp.MustCompile(`data-tab="([a-z-]+)"`)
	var main []string
	for _, m := range tab.FindAllStringSubmatch(fleetHTML[start:more], -1) {
		main = append(main, m[1])
	}
	// Start a fleet shows only on a machine in no fleet yet.
	if want := []string{"attention", "start", "devices", "servers", "windows", "services", "backups", "net", "changes", "vault"}; !slices.Equal(main, want) {
		t.Errorf("the short menu is %v, want %v", main, want)
	}
	if strings.Contains(fleetHTML[more:more+60], " open") {
		t.Error("More pages is open before anyone opens it")
	}
	if !strings.Contains(fleetHTML[more:end], "<summary>More pages</summary>") {
		t.Error("More pages has no summary to open it by")
	}
}

// Every page the menu had before it was shortened is still a button (in
// the short list or under More pages) with a PAGES entry, so its #hash
// route, links and Attention's buttons still open it.
func TestEveryFormerPageIsStillReachable(t *testing.T) {
	former := []string{"attention", "start", "devices", "setup", "tools", "upkeep", "hardware", "compare", "services", "ports", "display", "windows", "debloat", "net", "tailnet", "vpn", "cve", "lan", "router", "checkouts", "schedules", "inventory", "skills", "ios", "browsers", "remove", "fleetfile", "modules", "rescue", "files", "flows", "repos", "folders", "move", "handover", "projects", "selfhost", "integrations", "backups", "github", "guard", "servers", "pages", "tests", "apps", "https", "agents", "org", "changes", "vault", "identity", "voice"}
	start := strings.Index(fleetHTML, "const PAGES = {")
	pages := fleetHTML[start : start+strings.Index(fleetHTML[start:], "\n    };")]
	for _, id := range former {
		if strings.Count(fleetHTML, `data-tab="`+id+`"`) != 1 {
			t.Errorf("page %s: not exactly one menu button", id)
		}
		if !strings.Contains(pages, "\n      "+id+": [") {
			t.Errorf("page %s: no PAGES entry, so #%s goes to Attention", id, id)
		}
	}
}

// Search opens More pages so its matches show, and a page under it opens
// it when shown; the search's group headings are found inside it too.
func TestMorePagesOpensForSearchAndForItsPages(t *testing.T) {
	for _, want := range []string{
		`if (words.length && !more.open) { more.open = true; more.dataset.bySearch = "1"; }`,
		`group.open = words.length ? !group.hidden : !!group.querySelector("button.active");`,
		`aria-controls="pagelist" aria-expanded="false"`,
		"if ($(\"morePages\").querySelector(`button[data-tab=\"${tab}\"]`)) $(\"morePages\").open = true;",
	} {
		if !strings.Contains(fleetHTML, want) {
			t.Errorf("fleet.html has no %s", want)
		}
	}
}

func TestSecondaryPagesHaveSmallNamedGroups(t *testing.T) {
	menu := strings.SplitN(fleetHTML, `id="morePages">`, 2)[1]
	menu = strings.SplitN(menu, "</nav>", 2)[0]
	groups := regexp.MustCompile(`(?s)<details class="page-group">\s*<summary>[^<]+</summary>(.*?)</details>`)
	found := groups.FindAllStringSubmatch(menu, -1)
	if len(found) != 4 {
		t.Errorf("expected 4 consolidated secondary groups, got %d", len(found))
	}
	total := 0
	for _, group := range found {
		count := strings.Count(group[1], "data-tab=")
		if count == 0 || count > 12 {
			t.Errorf("expected 1 to 12 pages in %s", group[0])
		}
		total += count
	}
	if total == 0 || total != strings.Count(menu, "data-tab=") {
		t.Error("each secondary page needs a named group")
	}
}

func TestAnEmptySearchStopsUpdatingTheView(t *testing.T) {
	runPageScript(t, "page-filter", "", `
const assert = require("node:assert/strict");
const state = {tab:"services"}, OWN_FILTER = [];
let q = "missing", message, writes = 0;
const filterText = () => q;
const document = {createElement: () => ({setAttribute(){}, set textContent(value){writes++}})};
const panel = {classList:{contains:()=>false}, textContent:"service", matches:()=>true, querySelector:()=>null};
const view = {children:[panel], querySelector:()=>message, prepend:el=>{message=el},
  querySelectorAll:sel=>sel.includes(".panel") ? [panel] : []};
const $ = () => view;
applySearch();
applySearch();
assert.equal(writes, 1);
assert.equal(message.hidden, false);
q = "service";
applySearch();
assert.equal(message.hidden, true);
assert.equal(panel.hidden, false);
`)
}
