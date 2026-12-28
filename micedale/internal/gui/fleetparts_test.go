package gui

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

// Each part of the page starts with one header line in its own syntax
// (what page it is, which lmice command's JSON it renders); the join leaves
// that line out, so the page sent is the parts' bodies in name order.
func TestFleetPartsJoinInOrderWithoutTheirHeaders(t *testing.T) {
	entries, err := fs.ReadDir(fleetParts, "fleet")
	if err != nil || len(entries) < 3 {
		t.Fatalf("fleet/: %v, %d parts", err, len(entries))
	}
	var bodies strings.Builder
	for _, e := range entries {
		data, _ := fs.ReadFile(fleetParts, "fleet/"+e.Name())
		head, body, ok := strings.Cut(string(data), "\n")
		if !ok || body == "" {
			t.Errorf("%s: no body after its header", e.Name())
		}
		comment := map[string][2]string{"html": {"<!-- ", " -->"}, "css": {"/* ", " */"}, "js": {"// ", ""}}[e.Name()[strings.LastIndexByte(e.Name(), '.')+1:]]
		open, end := comment[0], comment[1]
		if open == "" || !strings.HasPrefix(head, open) || !strings.HasSuffix(head, end) || len(head) < len(open)+10 {
			t.Errorf("%s: its first line is no header comment: %q", e.Name(), head)
		}
		bodies.WriteString(body)
	}
	if fleetHTML != bodies.String() {
		t.Fatal("fleetHTML is not the parts' bodies in name order")
	}
	if !strings.HasPrefix(fleetHTML, "<!doctype html>\n") || !strings.HasSuffix(fleetHTML, "</html>\n") {
		t.Fatal("the joined page does not start and end as one page")
	}
	got := joinFleetParts(fstest.MapFS{
		"fleet/20-b.js":   {Data: []byte("// b\nsecond\n")},
		"fleet/10-a.html": {Data: []byte("<!-- a -->\nfirst\n")},
	})
	if got != "first\nsecond\n" {
		t.Fatalf("join: %q", got)
	}
}
