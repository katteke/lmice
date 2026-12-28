package attention

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// MergeSameFix combines plain findings with the same source, subject, severity and
// fix. The merged item's ID depends on the fix, so it remains stable when some
// of the findings it represents are fixed. Items without a fix, and items
// without a matching finding, stay as they are and in their original order.
func MergeSameFix(items []Item) []Item {
	type key struct{ source, subject, severity, fix string }
	keyOf := func(it Item) key {
		source, _, _ := strings.Cut(it.ID, ":")
		return key{source, it.Subject, it.Severity, it.Fix}
	}
	groups := map[key][]Item{}
	for _, it := range items {
		if mergeable(it) {
			k := keyOf(it)
			groups[k] = append(groups[k], it)
		}
	}
	var out []Item
	done := map[key]bool{}
	for _, it := range items {
		k := keyOf(it)
		same := groups[k]
		if !mergeable(it) || len(same) < 2 {
			out = append(out, it)
			continue
		}
		if done[k] {
			continue
		}
		done[k] = true
		var titles, details []string
		prefix := ""
		for _, s := range same {
			title := shortTitle(s.Title)
			// A title starting with its subject says that subject only once.
			if p := it.Subject + ": "; it.Subject != "" && strings.HasPrefix(title, p) {
				title, prefix = strings.TrimPrefix(title, p), p
			}
			titles = append(titles, title)
			if s.Detail != "" {
				details = append(details, s.Detail)
			}
		}
		sum := sha256.Sum256([]byte(it.Fix))
		out = append(out, Item{
			ID:       k.source + ":" + it.Subject + ":same-fix-" + hex.EncodeToString(sum[:6]),
			Severity: it.Severity,
			Subject:  it.Subject,
			Title:    fmt.Sprintf("%s%d findings, one answer: %s", prefix, len(same), strings.Join(titles, "; ")),
			Detail:   strings.Join(details, " | "),
			Fix:      it.Fix,
		})
	}
	return out
}

// Grouping replaces the ID and discards per-item state. Keep every possible
// danger code until the fleet knows whether the device is a server.
func mergeable(it Item) bool {
	return it.Fix != "" && it.Action == nil && !it.Network && it.Kind == "" && !it.Repair &&
		it.Since == nil && it.Pushed == nil && it.Off == nil && it.Unchecked == nil &&
		!dangerOnDevice(it, true)
}

// shortTitle removes the trailing parenthesized list, which remains in Detail.
func shortTitle(title string) string {
	if !strings.HasSuffix(title, ")") {
		return title
	}
	depth := 0
	for i := len(title) - 1; i > 0; i-- {
		switch title[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return strings.TrimRight(title[:i], " ")
			}
		}
	}
	return title
}
