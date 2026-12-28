package lmiceroot

// The snapshot's read of the USB devices USBGuard blocked (ADR 0123 part a):
// on a box the site stick locked down (tools/site-stick/lockdown.sh), a USB
// device that is not one of the install's is blocked, and someone plugged it
// in at the box. USBGuard writes each decision to its audit log, which root
// alone reads; lmice health raises the blocks of the last 7 days in
// Attention, but not the blocks of a device allowed on purpose since.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// USBBlockedFile holds the blocked devices of the last USBBlockedWindow, the
// newest first, at most usbBlockedMax, one line each:
//
//	UNIX|TIMES|NAME|ID|PORT
//
// UNIX is the last block's time, TIMES how often the device was blocked in
// the window (a device left plugged in is blocked again at every start),
// NAME, ID (vendor:product) and PORT as USBGuard's rule names them, "|"
// left out. A device allowed after its blocks (usbguard allow-device) is
// left out. Empty where USBGuard blocked nothing in that time, or has no
// audit log (it is not installed).
const USBBlockedFile = "usb-blocked"

// USBBlockedWindow is how far back the read looks: Attention raises a block
// for a week, so one on a Friday evening is still there on Monday.
const USBBlockedWindow = 7 * 24 * time.Hour

const usbBlockedMax = 20

// usbguardAuditLog is USBGuard's audit file (AuditFilePath, which
// lockdown.sh sets), and its rotated copy (tests point them elsewhere).
var usbguardAuditLog = []string{"/var/log/usbguard/usbguard-audit.log.1", "/var/log/usbguard/usbguard-audit.log"}

func takeUSBBlocked(context.Context) (string, error) {
	var decisions []usbDecision
	for _, path := range usbguardAuditLog {
		f, err := os.Open(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			if d, ok := parseUSBGuardDecision(sc.Text()); ok {
				decisions = append(decisions, d)
			}
		}
		err = sc.Err()
		f.Close()
		if err != nil {
			return "", err
		}
	}
	var out strings.Builder
	for _, b := range USBBlockedSince(usbBlocksNotAllowed(decisions), time.Now().Add(-USBBlockedWindow)) {
		fmt.Fprintf(&out, "%d|%d|%s|%s|%s\n", b.At.Unix(), b.Times, b.Name, b.ID, b.Port)
	}
	return out.String(), nil
}

// USBBlock is one device USBGuard blocked: when (the last time), how often,
// and the device as its rule names it.
type USBBlock struct {
	At             time.Time
	Times          int
	Name, ID, Port string
}

// usbDecision is one decision of USBGuard's on a device, a block (block or
// reject) or an allow, with the device as a whole in key (its id, serial,
// name, port, hash and interfaces): an allow on purpose (usbguard
// allow-device, as the fix says) ends that device's blocks before it, and no
// other device's.
type usbDecision struct {
	USBBlock
	allow bool
	key   string
}

// ParseUSBGuardAudit reads one line of USBGuard's audit file; ok when it is
// a device blocked or rejected (target.new). A line is
//
//	[1796731010.425] (A) uid=0 pid=609 result='SUCCESS' device.system_name='/devices/.../usb1/1-1' target.new='block' device.rule='block id 0627:0001 serial "..." name "QEMU USB Keyboard" ... via-port "1-1" ...' target.old='block' type='Policy.Device.Update'
//
// with its fields in any order.
func ParseUSBGuardAudit(line string) (USBBlock, bool) {
	d, ok := parseUSBGuardDecision(line)
	if !ok || d.allow {
		return USBBlock{}, false
	}
	return d.USBBlock, true
}

// parseUSBGuardDecision reads a line of the audit file that is a decision,
// target.new block, reject or allow, with a device rule that names a device.
func parseUSBGuardDecision(line string) (usbDecision, bool) {
	if !strings.HasPrefix(line, "[") {
		return usbDecision{}, false
	}
	end := strings.IndexByte(line, ']')
	if end < 0 {
		return usbDecision{}, false
	}
	at, ok := auditTime(line[1:end])
	if !ok {
		return usbDecision{}, false
	}
	fields := auditFields(line[end+1:])
	var d usbDecision
	switch fields["target.new"] {
	case "block", "reject":
	case "allow":
		d.allow = true
	default:
		return usbDecision{}, false
	}
	attrs := ruleAttrs(fields["device.rule"])
	d.USBBlock = USBBlock{At: at, Times: 1, Name: attrs["name"], ID: attrs["id"], Port: attrs["via-port"]}
	if d.Name == "" && d.ID == "" {
		return usbDecision{}, false
	}
	d.key = strings.Join([]string{attrs["id"], attrs["serial"], attrs["name"], attrs["via-port"], attrs["hash"], attrs["with-interface"]}, "\x00")
	return d, true
}

// usbBlocksNotAllowed are the blocks of decisions that no allow of the same
// device at or after them ended.
func usbBlocksNotAllowed(decisions []usbDecision) []USBBlock {
	allowed := map[string]time.Time{}
	for _, d := range decisions {
		if a, ok := allowed[d.key]; d.allow && (!ok || d.At.After(a)) {
			allowed[d.key] = d.At
		}
	}
	var blocks []USBBlock
	for _, d := range decisions {
		if d.allow {
			continue
		}
		if a, ok := allowed[d.key]; ok && !a.Before(d.At) {
			continue
		}
		blocks = append(blocks, d.USBBlock)
	}
	return blocks
}

// auditTime is USBGuard's time stamp: seconds since 1970 with
// milliseconds, as Debian 13's usbguard 1.1 writes them (1796730994.185),
// or ISO 8601 with its zone.
func auditTime(s string) (time.Time, bool) {
	if sec, frac, _ := strings.Cut(s, "."); sec != "" {
		if n, err := strconv.ParseInt(sec, 10, 64); err == nil {
			ms, err := strconv.Atoi((frac + "000")[:3])
			if err != nil {
				return time.Time{}, false
			}
			return time.Unix(n, int64(ms)*int64(time.Millisecond)), true
		}
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000Z07:00", "2006-01-02T15:04:05.000Z0700", time.RFC3339Nano, "2006-01-02T15:04:05Z0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// auditFields are an audit line's KEY='VALUE' fields, read left to right;
// the first of a key counts, and words without a quoted value (uid=0, (A))
// are passed over. USBGuard writes a value as it is, ' and all: a device's
// name in device.rule may hold a ', or even target.new='allow'. So a value
// ends at the first ' that is outside the rule's "..." strings (in which
// USBGuard escapes " and \ with a \) and not after a \. The escapes are
// kept, for ruleAttrs.
func auditFields(s string) map[string]string {
	fields := map[string]string{}
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		word := i
		for i < len(s) && s[i] != ' ' && s[i] != '=' {
			i++
		}
		key := s[word:i]
		if !strings.HasPrefix(s[i:], "='") {
			for i < len(s) && s[i] != ' ' {
				i++
			}
			continue
		}
		i += 2
		var v strings.Builder
		quoted := false
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				v.WriteByte(c)
				v.WriteByte(s[i+1])
				i++
				continue
			}
			if c == '"' {
				quoted = !quoted
			}
			if c == '\'' && !quoted {
				break
			}
			v.WriteByte(c)
		}
		i++
		if _, seen := fields[key]; !seen && key != "" {
			fields[key] = v.String()
		}
	}
	return fields
}

// ruleAttrs are a USBGuard rule's attributes, read left to right after its
// target: name "X" gives X (its \", \\, \' and \xHH undone), id 0627:0001
// gives 0627:0001, a set (with-interface { 03:01:01 03:00:00 }, an operator
// before it or not) its words joined by a space; the first of a name
// counts. "|" and control characters are left out, so a value fits a
// snapshot line. A rule whose string is not closed gives what came before
// that string.
func ruleAttrs(rule string) map[string]string {
	toks := ruleTokens(rule)
	attrs := map[string]string{}
	for i := 1; i < len(toks); {
		name := toks[i]
		i++
		if i >= len(toks) || name == "{" || name == "}" || strings.HasPrefix(name, `"`) {
			break
		}
		if ruleOperators[toks[i]] && i+1 < len(toks) && toks[i+1] == "{" {
			i++
		}
		var val string
		if toks[i] == "{" {
			var set []string
			for i++; i < len(toks) && toks[i] != "}"; i++ {
				set = append(set, ruleString(toks[i]))
			}
			i++
			val = strings.Join(set, " ")
		} else {
			val = ruleString(toks[i])
			i++
		}
		if _, seen := attrs[name]; !seen {
			attrs[name] = val
		}
	}
	return attrs
}

// ruleOperators are the set operators a rule's attribute may have.
var ruleOperators = map[string]bool{"all-of": true, "one-of": true, "none-of": true, "equals": true, "equals-ordered": true, "match-all": true}

// ruleTokens splits a rule into words, "..." strings (with their quotes and
// escapes) and braces, up to a string that is not closed.
func ruleTokens(rule string) []string {
	var toks []string
	i := 0
	for i < len(rule) {
		switch c := rule[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '{' || c == '}':
			toks = append(toks, rule[i:i+1])
			i++
		case c == '"':
			j := i + 1
			for ; j < len(rule) && rule[j] != '"'; j++ {
				if rule[j] == '\\' {
					j++
				}
			}
			if j >= len(rule) {
				return toks
			}
			toks = append(toks, rule[i:j+1])
			i = j + 1
		default:
			j := i
			for j < len(rule) && !strings.ContainsRune(" \t{}\"", rune(rule[j])) {
				j++
			}
			toks = append(toks, rule[i:j])
			i = j
		}
	}
	return toks
}

// ruleString is a rule's word as text: a "..." string without its quotes,
// its escapes undone; "|" and control characters left out.
func ruleString(tok string) string {
	if len(tok) >= 2 && strings.HasPrefix(tok, `"`) && strings.HasSuffix(tok, `"`) {
		s := tok[1 : len(tok)-1]
		var v []byte
		for i := 0; i < len(s); i++ {
			if s[i] != '\\' || i+1 >= len(s) {
				v = append(v, s[i])
				continue
			}
			i++
			if s[i] == 'x' && i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					v = append(v, byte(n))
					i += 2
					continue
				}
			}
			v = append(v, s[i])
		}
		tok = string(v)
	}
	return strings.Map(func(r rune) rune {
		if r == '|' || r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, tok)
}

// USBBlockedSince is the blocks at or after since, one per device (name, id
// and port), with its last time and how often, the newest first, at most
// usbBlockedMax.
func USBBlockedSince(blocks []USBBlock, since time.Time) []USBBlock {
	seen := map[string]int{}
	var out []USBBlock
	for _, b := range blocks {
		if b.At.Before(since) {
			continue
		}
		key := b.Name + "|" + b.ID + "|" + b.Port
		if i, ok := seen[key]; ok {
			out[i].Times++
			if b.At.After(out[i].At) {
				out[i].At = b.At
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, b)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if len(out) > usbBlockedMax {
		out = out[:usbBlockedMax]
	}
	return out
}
