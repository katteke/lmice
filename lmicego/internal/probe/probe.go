// Package probe reads the answers lmice's probes give: the one way to take
// a probe's output apart.
//
// A probe answers in lines of KEY=VALUE, a value often several fields
// joined by | (`disk=/|ext4|51200`). Lines reads those. A longer piece of
// output (a program's JSON, a list) comes as a block: a line NAME<<END,
// the output, and a line END. Blocks reads those.
//
// Lines trims no spaces, so what a probe wrote is never changed on the
// way; TrimmedLines drops the spaces around each line, as many parsers
// want. Blocks keeps a body's lines as they were. The package
// imports only the standard library.
package probe

import (
	"strings"
	"unicode"
)

// KV is one KEY=VALUE line: the key is what comes before the first =, the
// value all after it (an = in the value stays), and Fields the value split
// on | (one field, the whole value, when it has no |).
type KV struct {
	Key    string
	Value  string
	Fields []string
}

// Lines is every KEY=VALUE line of text, in order, repeats kept. A line
// without = is left out. Lines end at \n; a \r before it is dropped (a
// PowerShell answer), but a last line with no \n keeps its \r, as Rust's
// lines() does, so the Go and Rust readers agree.
func Lines(text string) []KV {
	return kvLines(split(text), false, false)
}

// LinesWithBareKeys is Lines for an answer that has bare keys: a line
// without = is a KV with that whole line as its key and an empty value,
// so a parser that switches on the key sees the bare key too. An empty
// line gives nothing. Otherwise it reads as Lines does.
func LinesWithBareKeys(text string) []KV {
	return kvLines(split(text), false, true)
}

// BareKeyLines is LinesWithBareKeys for lines the caller has split already
// (each kept as it came, a \r at its end too): for a parser that is handed
// a slice of lines rather than text.
func BareKeyLines(lines []string) []KV {
	return kvLines(lines, false, true)
}

// TrimmedLines is Lines with each line's surrounding spaces dropped before
// it is cut (\r too, wherever the line is): the key has no spaces before
// it and the value none after it. It is for answers whose lines may carry
// them (a PowerShell answer, a padded column); spaces around the = stay.
func TrimmedLines(text string) []KV {
	return kvLines(split(text), true, false)
}

// TrimmedLinesWithBareKeys is TrimmedLines with the bare keys of
// LinesWithBareKeys: a trimmed line without = is its key with an empty
// value, and a line that is blank once trimmed gives nothing.
func TrimmedLinesWithBareKeys(text string) []KV {
	return kvLines(split(text), true, true)
}

// kvLines reads lines as KEY=VALUE lines: each trimmed first when trim is
// set, and a line without = kept as a bare key when bare is set (never an
// empty line). Without bare, a line without = is left out.
func kvLines(lines []string, trim, bare bool) []KV {
	var kvs []KV
	for _, line := range lines {
		if trim {
			line = strings.TrimSpace(line)
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			if !bare || line == "" {
				continue
			}
			key = line
		}
		kvs = append(kvs, KV{Key: key, Value: value, Fields: strings.Split(value, "|")})
	}
	return kvs
}

// split is text's lines as Rust's lines() gives them: none for "", no
// empty line after a last \n, and \r dropped before each \n.
func split(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	last := len(lines) - 1
	for i := range lines {
		if i < last || strings.HasSuffix(text, "\n") {
			lines[i] = strings.TrimSuffix(lines[i], "\r")
		}
	}
	return lines
}

// Blocks is every NAME<<END ... END block of text, by name, each body its
// lines with a \n after each (a later block of the same name wins). The
// \r at a line's end is dropped. A block ends at a line that is END, spaces
// around it allowed; a program whose output has no last newline puts END
// on its own last line, so a line ending in } or ] and then END also ends
// the block, its part before END kept in the body. A block with no END is
// left out. Lines outside a block are not read here: Lines reads them (it
// also reads a body's KEY=VALUE lines, so a probe that has both keeps its
// keys out of its blocks' output or reads the blocks alone).
//
// It is the same reading as the Rust half's sections() (tailnet.rs).
func Blocks(text string) map[string]string {
	blocks := map[string]string{}
	open, name := false, ""
	var body strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		line = strings.TrimRight(line, "\r")
		if open {
			rest, ends := strings.CutSuffix(strings.TrimRightFunc(line, unicode.IsSpace), "END")
			if ends && (strings.TrimSpace(rest) == "" || strings.HasSuffix(rest, "}") || strings.HasSuffix(rest, "]")) {
				if strings.TrimSpace(rest) != "" {
					body.WriteString(rest + "\n")
				}
				blocks[name] = body.String()
				open = false
				continue
			}
			body.WriteString(line + "\n")
			continue
		}
		if n, ok := strings.CutSuffix(line, "<<END"); ok {
			open, name = true, n
			body.Reset()
		}
	}
	return blocks
}
