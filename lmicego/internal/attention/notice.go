package attention

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sort"
)

const repush = 24 * 3600

// Notice is one push.
type Notice struct {
	Title, Body, Priority, Tags string
}

// OpenFor is how long an item has been open, in words: "40
// minutes", "5 hours", "3 days".
func OpenFor(since, at int64) string {
	seconds := max(at-since, 0)
	count, one, many := seconds/86400, "day", "days"
	switch {
	case seconds < 3600:
		count, one, many = max(seconds/60, 1), "minute", "minutes"
	case seconds < 86400:
		count, one, many = seconds/3600, "hour", "hours"
	}
	if count == 1 {
		return fmt.Sprintf("%d %s", count, one)
	}
	return fmt.Sprintf("%d %s", count, many)
}

// Notices selects new and escalated dangers first, then reminders for
// devices back online or dangers last reported at least a day ago.
// A single notice covers all selected IDs, including those past the
// display limit. The caller records their push times after delivery.
func Notices(changes []Event, current, previous map[string]Item, at int64, danger func(Item) bool) ([]Notice, []string) {
	var fresh []Event
	freshIDs := map[string]bool{}
	for _, c := range changes {
		if freshIDs[c.ID] || c.Severity != "critical" || (c.Kind != "new" && c.Kind != "raised") {
			continue
		}
		it, ok := current[c.ID]
		if !ok || !danger(it) {
			continue
		}
		c.Title = cmp.Or(c.Title, it.Title, "Critical finding")
		fresh = append(fresh, c)
		freshIDs[c.ID] = true
	}
	var due []Item
	for _, id := range slices.Sorted(maps.Keys(current)) {
		it := current[id]
		if it.Severity != "critical" || it.Kind == Reminder || it.Off != nil || freshIDs[it.ID] || !danger(it) {
			continue
		}
		before, had := previous[it.ID]
		back := had && before.Off != nil
		last := it.Pushed
		if last == nil {
			last = it.Since
		}
		if back || at-timestamp(last, at) >= repush {
			it.Title = cmp.Or(it.Title, "Critical finding")
			due = append(due, it)
		}
	}
	sort.SliceStable(due, func(i, j int) bool { return timestamp(due[i].Since, at) < timestamp(due[j].Since, at) })
	pushed := make([]string, 0, len(fresh)+len(due))
	for _, c := range fresh {
		pushed = append(pushed, c.ID)
	}
	for _, it := range due {
		pushed = append(pushed, it.ID)
	}
	if len(pushed) == 0 {
		return nil, pushed
	}
	notice := formatNotice(fresh, due, current[pushed[0]], at)
	return []Notice{notice}, pushed
}

func timestamp(value *int64, fallback int64) int64 {
	if value != nil {
		return *value
	}
	return fallback
}

func formatNotice(fresh []Event, due []Item, first Item, at int64) Notice {
	age := func(it Item) string { return OpenFor(timestamp(it.Since, at), at) }
	line := func(c Event) string {
		if c.Kind == "raised" {
			return c.Title + " (now critical)"
		}
		return c.Title
	}
	body := fmt.Sprintf("%s\nFix: %s", first.Detail, first.Fix)
	const limit = 12
	var title string
	count := 0
	add := func(text string) {
		count++
		if count <= limit {
			body += "\n" + text
		}
	}
	if len(fresh) > 0 {
		title = line(fresh[0])
		if len(fresh) > 1 {
			title = fmt.Sprintf("%s and %d more", title, len(fresh)-1)
		}
		for _, c := range fresh[1:] {
			add("- " + line(c))
		}
		if len(due) > 0 && count < limit {
			body += "\nStill open:"
		}
	} else {
		title = fmt.Sprintf("Still open %s: %s", age(due[0]), due[0].Title)
		if len(due) > 1 {
			title = fmt.Sprintf("%s and %d more", title, len(due)-1)
		}
		due = due[1:]
	}
	for _, it := range due {
		add(fmt.Sprintf("- %s (open %s)", it.Title, age(it)))
	}
	if count > limit {
		body += fmt.Sprintf("\n- and %d more: lmice attention", count-limit)
	}
	return Notice{Title: title, Body: body, Priority: "high", Tags: "rotating_light"}
}
