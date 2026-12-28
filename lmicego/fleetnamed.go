package main

// The fleet word in what lmice prints. On a machine of several fleets every
// command names its fleet first (fleetword.go), so a next step, a fix or an
// error that says "lmice vault show work/other" is refused (exit 2) when it
// is copied as it is. Once a command named its fleet there, every "lmice
// COMMAND" lmice writes to a person carries that word, `lmice FLEET COMMAND`:
// the command's own output (text and JSON alike: a fix field is meant to be
// run), the error and the approval lines, and a toast. It is done in one
// place, the output writer run gives every command (fleetNamedWriter) and
// fleetNamed for the lines lmice writes to stderr itself, never string by
// string. A machine of one fleet prints as it always did.
//
// Left as they are: a command that names its fleet already (`lmice NAME
// COMMAND`, or `--in NAME` in the same command), a word that is no command
// ("lmice FLEET COMMAND", "lmice: ..." as a label), and the output of the
// commands whose stdout is not lmice's own words (fleetRawOutput).

import (
	"bytes"
	"io"
	"linuxmice/lmicego/internal/cli"
	"strings"
)

var (
	// fleetWordOut is the fleet word lmice's own lines name their commands
	// with: the chosen fleet's on a machine of several fleets, else ""
	// (fleetWord sets it, runCommand clears it).
	fleetWordOut string
	// fleetNamedOut: the command's stdout gets the word too (runCommand
	// sets it when its output is lmice's own words, fleetRawOutput).
	fleetNamedOut bool
)

// The question before a change (cli.Approve) names the fleet the same way.
func init() {
	cli.FleetNamed = fleetNamed
	cli.FleetTag = fleetTag
}

// fleetNamed is text with the fleet word in each of its lmice commands, on
// a machine of several fleets once one was named; text as it is otherwise.
func fleetNamed(text string) string {
	return nameFleetIn(text, fleetWordOut)
}

// fleetRawOutput: commands whose stdout is not lmice's own words, which no
// rewrite may touch: a device's or a script's output (fleet exec, ssh,
// sandbox run), a secret (vault), the record of what was run (changes,
// processes' command lines) and the MCP protocol, whose tools run each
// command with its fleet word, so their answers carry it already.
func fleetRawOutput(name string, opts cli.Options) bool {
	switch name {
	case "ssh", "vault", "sandbox", "changes", "processes", "mcp", "exec":
		return true
	case "fleet":
		return len(opts.Rest) > 0 && (opts.Rest[0] == "exec" || opts.Rest[0] == "send")
	}
	return false
}

// nameFleetIn puts fleet after "lmice " where a command word follows it
// (isCommandWord, lowercase as typed), unless that command names its fleet
// with --in. fleet "" leaves text as it is.
func nameFleetIn(text, fleet string) string {
	if fleet == "" || !strings.Contains(text, "lmice ") {
		return text
	}
	var b strings.Builder
	rest := text
	for {
		i := strings.Index(rest, "lmice ")
		if i < 0 {
			b.WriteString(rest)
			return b.String()
		}
		at := i + len("lmice ")
		b.WriteString(rest[:at])
		if lmiceCommandAt(rest, i) {
			b.WriteString(fleet + " ")
		}
		rest = rest[at:]
	}
}

// lmiceCommandAt: the "lmice " at i of text starts a command without its
// fleet word: "lmice" is a word of its own, a command word follows, ends
// where a command word ends, and the command has no --in.
func lmiceCommandAt(text string, i int) bool {
	if i > 0 && wordByte(text[i-1]) {
		return false
	}
	start := i + len("lmice ")
	end := start
	for end < len(text) && wordByte(text[end]) && text[end] != '.' && text[end] != '/' && text[end] != '\\' {
		end++
	}
	word := text[start:end]
	if word == "" || word != strings.ToLower(word) || !isCommandWord(word) {
		return false
	}
	if end < len(text) && !strings.ContainsRune(" \t\r\n\"'`),;.", rune(text[end])) {
		return false
	}
	// The rest of this command: to the line's end or the next lmice.
	line := text[end:]
	if j := strings.IndexAny(line, "\r\n"); j >= 0 {
		line = line[:j]
	}
	if j := strings.Index(line, "lmice "); j >= 0 {
		line = line[:j]
	}
	return !strings.Contains(line, " --in ") && !strings.Contains(line, " --in=")
}

// wordByte: a byte that joins "lmice" to a longer word or a path
// (lmice-go, lmice.exe, linuxmice/lmice, $lmice).
func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_-./\\$", c) >= 0
}

// fleetNamedWriter is run's output writer: it names the fleet in what a
// command writes while fleetNamedOut is set, and writes it as it is
// otherwise. A write that ends inside "lmice COMMAND" keeps that end until
// the next write or flush, so a command word split over two writes is read
// whole; nothing else is held back.
type fleetNamedWriter struct {
	w    io.Writer
	held []byte
}

func (f *fleetNamedWriter) Write(p []byte) (int, error) {
	if !fleetNamedOut && len(f.held) == 0 {
		return f.w.Write(p)
	}
	data := append(f.held, p...)
	f.held = nil
	if fleetNamedOut {
		if cut := lmiceTail(data); cut >= 0 {
			f.held = append([]byte{}, data[cut:]...)
			data = data[:cut]
		}
	}
	if len(data) > 0 {
		if _, err := f.w.Write([]byte(fleetNamed(string(data)))); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// flush writes what a write held back.
func (f *fleetNamedWriter) flush() error {
	if len(f.held) == 0 {
		return nil
	}
	data := f.held
	f.held = nil
	_, err := f.w.Write([]byte(fleetNamed(string(data))))
	return err
}

// lmiceTail is where data ends inside "lmice COMMAND" whose command word
// may go on in the next write ("lmice", "lmice ", "lmice va"), -1 if not.
func lmiceTail(data []byte) int {
	i := bytes.LastIndex(data, []byte("lmice"))
	if i < 0 || i > 0 && wordByte(data[i-1]) {
		return -1
	}
	tail := data[i+len("lmice"):]
	if len(tail) == 0 {
		return i
	}
	if tail[0] != ' ' {
		return -1
	}
	for _, c := range tail[1:] {
		if !wordByte(c) || c == '.' || c == '/' || c == '\\' {
			return -1
		}
	}
	return i
}
