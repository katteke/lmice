package main

import (
	"os/exec"
	"runtime"
	"strings"
	"unicode/utf16"
)

// taskOn says a Task Scheduler task is registered and enabled, as Windows'
// own schtasks answers: its definition (/XML, the same words in every
// language, where its status column is not) holds <Enabled>false</Enabled>
// in its Settings when it is off. Not on Windows: false. A variable: tests
// say what is registered.
var taskOn = func(name string) bool {
	xml := taskDefinition(name)
	return xml != "" && taskXMLOn(xml)
}

// taskDefinition is a task's definition as Windows' own schtasks gives it
// (/Query /XML), "" when no such task is registered, and off Windows. A
// variable: tests say what is registered.
var taskDefinition = func(name string) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	cmd := exec.Command("schtasks.exe", "/Query", "/TN", name, "/XML")
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return taskText(out)
}

// taskText reads schtasks' output: UTF-16 (little-endian, with or without
// its byte order mark) when it is, else as it is. Into a pipe schtasks
// /Query /XML writes in the console's code page, no byte order mark (seen
// 2026-12-07 on Windows 11: code page 850, lines ending \r\r\n), so a
// letter outside ASCII comes out as that code page's byte or as ?, and
// taskTextWhole says whether the text can be registered again as it is.
func taskText(raw []byte) string {
	switch {
	case len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE:
		raw = raw[2:]
	case len(raw) < 2 || raw[1] != 0:
		return string(raw)
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(units))
}

// taskTextWhole: a definition taskText read is whole, so writing it back
// changes nothing but what lmice changed in it: plain ASCII, and no ?
// outside the XML declaration's <? and ?> (where a letter the code page
// lacks would stand).
func taskTextWhole(xml string) bool {
	for _, r := range xml {
		if r > 0x7e || r < 0x20 && r != '\t' && r != '\r' && r != '\n' {
			return false
		}
	}
	rest := strings.ReplaceAll(strings.ReplaceAll(xml, "<?", ""), "?>", "")
	return !strings.Contains(rest, "?")
}

// taskFile is a task's definition as schtasks /Create /XML reads a file:
// UTF-16 with its byte order mark.
func taskFile(xml string) []byte {
	units := utf16.Encode([]rune(xml))
	raw := make([]byte, 2+2*len(units))
	raw[0], raw[1] = 0xFF, 0xFE
	for i, u := range units {
		raw[2+2*i], raw[3+2*i] = byte(u), byte(u>>8)
	}
	return raw
}

// taskXMLOn reads a task's definition: on unless its Settings say
// <Enabled>false</Enabled> (a trigger's own Enabled is not the task's).
func taskXMLOn(xml string) bool {
	xml = strings.ReplaceAll(xml, "\x00", "")
	start := strings.Index(xml, "<Settings>")
	end := strings.Index(xml, "</Settings>")
	if start < 0 || end < start {
		return strings.Contains(xml, "<Task")
	}
	return !strings.Contains(xml[start:end], "<Enabled>false</Enabled>")
}
