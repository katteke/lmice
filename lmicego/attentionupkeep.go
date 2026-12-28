// Attention's upkeep reader on lmice.exe: the installed lmice.exe behind
// what is merged into the checkout it is built from (lmice tools,
// windowstools.go) is an item. lmice upkeep knew it as "outdated", but
// Attention did not ask, and a laptop ran an lmice.exe a week behind its
// clone while nothing said so.
package main

import (
	"encoding/json"
	"fmt"
	"time"
)

// upkeepGrace: an lmice.exe installed less than this long ago is not
// behind yet; the daily update (lmice tools update schedule) builds what
// was merged since.
const upkeepGrace = 24 * time.Hour

// upkeepNow is the time the upkeep reader judges by; a test sets its own.
var upkeepNow = time.Now

// toolsUpkeepItems reads lmice tools' answer: lmice.exe outdated, and
// installed more than a day ago, is a warn item.
func toolsUpkeepItems(raw []byte) ([]AttentionItem, string, error) {
	var r ToolsReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	items := []AttentionItem{}
	for _, t := range r.Tools {
		if t.Name != "lmice" {
			continue
		}
		if t.State != "outdated" {
			return items, "lmice.exe: " + t.State, nil
		}
		if t.InstalledUnix != nil && upkeepNow().Sub(time.Unix(*t.InstalledUnix, 0)) < upkeepGrace {
			return items, fmt.Sprintf("lmice.exe: %d commit(s) behind, installed less than a day ago (the daily update takes them)", t.NewerCommits), nil
		}
		installed := "at an unknown time"
		if t.InstalledUnix != nil {
			installed = time.Unix(*t.InstalledUnix, 0).Format("2006-01-02 15:04")
		}
		detail := fmt.Sprintf("installed %s; %s has %d commit(s) since: %s", installed, t.Repo, t.NewerCommits, t.Detail)
		items = append(items, attentionItem("upkeep", r.Device, "lmice-outdated", "warn",
			fmt.Sprintf("%s: lmice.exe is %d commit(s) behind its checkout", r.Device, t.NewerCommits), detail, "lmice tools update -y"))
		return items, "lmice.exe outdated", nil
	}
	return items, "lmice.exe not listed", nil
}
