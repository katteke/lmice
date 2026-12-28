package gui

import (
	"io/fs"
	"strings"
)

// joinFleetParts joins the parts of the GUI page in fleet/ in name order
// (000-head.html, 010-style.css, ... 990-end.html). Each part's first line
// says what it is (a comment in its own syntax) and is left out, so the
// join is the page exactly as one file held it before it was cut.
func joinFleetParts(parts fs.FS) string {
	entries, err := fs.ReadDir(parts, "fleet")
	if err != nil {
		panic(err)
	}
	var b strings.Builder
	for _, e := range entries {
		data, err := fs.ReadFile(parts, "fleet/"+e.Name())
		if err != nil {
			panic(err)
		}
		text := string(data)
		newline := strings.IndexByte(text, '\n')
		if newline < 0 {
			panic("fleet/" + e.Name() + ": no line after its header")
		}
		b.WriteString(text[newline+1:])
	}
	return b.String()
}
