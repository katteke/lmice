// Package toml reads TOML 1.0 documents (https://toml.io/en/v1.0.0) with
// the standard library only: lmice's one TOML reader in Go (ADR 0132 step
// 1), for the fleet file and lmice's own settings files.
//
// It is strict: every rule of the format it supports is checked, and what
// it does not support is refused with the line it is on, never read
// loosely. Supported: comments; bare, quoted and dotted keys; the four
// kinds of strings with TOML's escapes; integers (decimal, 0x, 0o, 0b, with
// underscores); floats (inf and nan too); booleans; arrays; inline tables;
// tables and arrays of tables. Refused: dates and times (no lmice file has
// one; quote it), and everything that is not TOML.
//
// Parse gives the document as plain values (a table is map[string]any; a
// value is string, int64, float64, bool, []any or map[string]any); Decode
// (decode.go) fills a struct from it and names the keys it had no field
// for.
//
// Two smaller parts sit beside it: Quote (quote.go) writes a value as a
// TOML string, for the files lmice writes itself; Scanner (scanner.go)
// reads a key or a header at a time, the older reader of the vault's files
// and a few small settings files that their callers walk themselves.
package toml

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Error is a document TOML does not allow, or a part this reader does not
// support, with the line it is on (from 1).
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

// table is a table while it is read: its values (leaf values, *table or
// *array) and how it came to be, which decides what may still add to it.
type table struct {
	values map[string]any
	// header: defined by its own [header]; implicit: made on the way to
	// a deeper header ([a.b] makes a), which a later [a] may still define;
	// dotted: made by a dotted key (a.b = 1), which only more dotted keys
	// in the same table may extend; inline: { ... }, closed once read.
	header, implicit, dotted, inline bool
}

// array is an array while it is read; tables: an array of tables made by
// [[header]], which a later [[header]] appends to (an inline array never).
type array struct {
	items  []any
	tables bool
}

type parser struct {
	src  string
	pos  int
	line int
	root *table
	cur  *table
}

// Parse reads a whole document.
func Parse(text string) (map[string]any, error) {
	if !utf8.ValidString(text) {
		return nil, &Error{Line: invalidUTF8Line(text), Msg: "the file is not UTF-8"}
	}
	text = strings.TrimPrefix(text, "\ufeff")
	p := &parser{src: text, line: 1, root: newTable()}
	p.cur = p.root
	if err := p.document(); err != nil {
		return nil, err
	}
	return plainTable(p.root), nil
}

func newTable() *table { return &table{values: map[string]any{}} }

func invalidUTF8Line(text string) int {
	line := 1
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			return line
		}
		if r == '\n' {
			line++
		}
		i += size
	}
	return line
}

func (p *parser) fail(format string, args ...any) error {
	return &Error{Line: p.line, Msg: fmt.Sprintf(format, args...)}
}

func (p *parser) eof() bool { return p.pos >= len(p.src) }

func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.src[p.pos]
}

func (p *parser) has(prefix string) bool { return strings.HasPrefix(p.src[p.pos:], prefix) }

// spaces skips spaces and tabs.
func (p *parser) spaces() {
	for !p.eof() && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t') {
		p.pos++
	}
}

// comment skips a # comment up to the end of the line; a control
// character other than a tab is not allowed in one.
func (p *parser) comment() error {
	if p.peek() != '#' {
		return nil
	}
	for !p.eof() && p.src[p.pos] != '\n' {
		if c := p.src[p.pos]; c == '\r' && p.has("\r\n") {
			break
		} else if c < 0x20 && c != '\t' || c == 0x7f {
			return p.fail("a control character in a comment")
		}
		p.pos++
	}
	return nil
}

// newline takes one line ending (\n or \r\n); false when there is none.
func (p *parser) newline() bool {
	switch {
	case p.has("\n"):
		p.pos++
	case p.has("\r\n"):
		p.pos += 2
	default:
		return false
	}
	p.line++
	return true
}

// blank skips spaces, comments and line endings (inside an array).
func (p *parser) blank() error {
	for {
		p.spaces()
		if err := p.comment(); err != nil {
			return err
		}
		if !p.newline() {
			return nil
		}
	}
}

// endOfLine takes what may follow a statement: spaces, a comment, then a
// line ending or the end of the file.
func (p *parser) endOfLine() error {
	p.spaces()
	if err := p.comment(); err != nil {
		return err
	}
	if p.eof() || p.newline() {
		return nil
	}
	return p.fail("%s after a value; one key = value, table or comment per line", quoteNext(p.src[p.pos:]))
}

// quoteNext shows the start of what was found, for an error.
func quoteNext(rest string) string {
	if i := strings.IndexAny(rest, "\r\n"); i >= 0 {
		rest = rest[:i]
	}
	if len(rest) > 20 {
		rest = rest[:20] + "..."
	}
	return strconv.Quote(rest)
}

func (p *parser) document() error {
	for {
		if err := p.blank(); err != nil {
			return err
		}
		if p.eof() {
			return nil
		}
		var err error
		switch {
		case p.has("[["):
			err = p.arrayHeader()
		case p.has("["):
			err = p.tableHeader()
		default:
			err = p.keyValue(p.cur)
		}
		if err != nil {
			return err
		}
		if err := p.endOfLine(); err != nil {
			return err
		}
	}
}

// key reads a key, dotted or not: its parts.
func (p *parser) key() ([]string, error) {
	var parts []string
	for {
		p.spaces()
		part, err := p.simpleKey()
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
		p.spaces()
		if p.peek() != '.' {
			return parts, nil
		}
		p.pos++
	}
}

func bareKeyByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (p *parser) simpleKey() (string, error) {
	switch p.peek() {
	case '"':
		if p.has(`"""`) {
			return "", p.fail("a key is not a multi-line string")
		}
		return p.basicString()
	case '\'':
		if p.has("'''") {
			return "", p.fail("a key is not a multi-line string")
		}
		return p.literalString()
	}
	start := p.pos
	for !p.eof() && bareKeyByte(p.src[p.pos]) {
		p.pos++
	}
	if p.pos == start {
		if p.eof() || p.peek() == '\n' || p.peek() == '\r' {
			return "", p.fail("a key is missing")
		}
		return "", p.fail("%s is not a key (a key is letters, digits, _ and -, or quoted)", quoteNext(p.src[p.pos:]))
	}
	return p.src[start:p.pos], nil
}

func dotted(parts []string) string {
	out := make([]string, len(parts))
	for i, part := range parts {
		out[i] = part
		for j := 0; j < len(part); j++ {
			if !bareKeyByte(part[j]) {
				out[i] = strconv.Quote(part)
				break
			}
		}
		if part == "" {
			out[i] = `""`
		}
	}
	return strings.Join(out, ".")
}

// tableHeader reads [a.b] and makes it the table key = value lines go to.
func (p *parser) tableHeader() error {
	p.pos++
	parts, err := p.key()
	if err != nil {
		return err
	}
	if p.peek() != ']' {
		return p.fail("a table header [%s ends with ]", dotted(parts))
	}
	p.pos++
	parent, err := p.walk(parts[:len(parts)-1], parts)
	if err != nil {
		return err
	}
	last := parts[len(parts)-1]
	switch found := parent.values[last].(type) {
	case nil:
		t := newTable()
		t.header = true
		parent.values[last] = t
		p.cur = t
	case *table:
		if found.header || found.dotted || found.inline || !found.implicit {
			return p.fail("table [%s] is defined twice", dotted(parts))
		}
		found.implicit, found.header = false, true
		p.cur = found
	default:
		return p.fail("[%s]: %s already has a value that is not a table", dotted(parts), dotted(parts))
	}
	return nil
}

// arrayHeader reads [[a.b]]: a new table at the end of the array a.b.
func (p *parser) arrayHeader() error {
	p.pos += 2
	parts, err := p.key()
	if err != nil {
		return err
	}
	if !p.has("]]") {
		return p.fail("an array of tables' header [[%s ends with ]]", dotted(parts))
	}
	p.pos += 2
	parent, err := p.walk(parts[:len(parts)-1], parts)
	if err != nil {
		return err
	}
	last := parts[len(parts)-1]
	t := newTable()
	t.header = true
	switch found := parent.values[last].(type) {
	case nil:
		parent.values[last] = &array{items: []any{t}, tables: true}
	case *array:
		if !found.tables {
			return p.fail("[[%s]]: %s is an array of values, not of tables", dotted(parts), dotted(parts))
		}
		found.items = append(found.items, t)
	default:
		return p.fail("[[%s]]: %s already has a value that is not an array of tables", dotted(parts), dotted(parts))
	}
	p.cur = t
	return nil
}

// walk goes from the root down the tables a header names (the last of an
// array of tables), making implicit ones that are missing.
func (p *parser) walk(parts, whole []string) (*table, error) {
	t := p.root
	for i, part := range parts {
		switch found := t.values[part].(type) {
		case nil:
			next := newTable()
			next.implicit = true
			t.values[part] = next
			t = next
		case *table:
			if found.inline {
				return nil, p.fail("[%s]: %s is an inline table, which is closed once written", dotted(whole), dotted(parts[:i+1]))
			}
			t = found
		case *array:
			if !found.tables || len(found.items) == 0 {
				return nil, p.fail("[%s]: %s is an array of values, not of tables", dotted(whole), dotted(parts[:i+1]))
			}
			t = found.items[len(found.items)-1].(*table)
		default:
			return nil, p.fail("[%s]: %s already has a value that is not a table", dotted(whole), dotted(parts[:i+1]))
		}
	}
	return t, nil
}

// keyValue reads key = value into t.
func (p *parser) keyValue(t *table) error {
	parts, err := p.key()
	if err != nil {
		return err
	}
	if p.peek() != '=' {
		return p.fail("%s needs = and a value", dotted(parts))
	}
	p.pos++
	p.spaces()
	value, err := p.value()
	if err != nil {
		return err
	}
	for i, part := range parts[:len(parts)-1] {
		switch found := t.values[part].(type) {
		case nil:
			next := newTable()
			next.dotted = true
			t.values[part] = next
			t = next
		case *table:
			if !found.dotted || found.inline {
				return p.fail("%s: %s is a table defined elsewhere; a dotted key adds only to a table dotted keys made", dotted(parts), dotted(parts[:i+1]))
			}
			t = found
		default:
			return p.fail("%s: %s already has a value that is not a table", dotted(parts), dotted(parts[:i+1]))
		}
	}
	last := parts[len(parts)-1]
	if _, taken := t.values[last]; taken {
		return p.fail("%s is set twice", dotted(parts))
	}
	t.values[last] = value
	return nil
}

func (p *parser) value() (any, error) {
	if p.eof() {
		return nil, p.fail("a value is missing")
	}
	switch c := p.peek(); {
	case p.has(`"""`):
		return p.multiBasicString()
	case c == '"':
		return p.basicString()
	case p.has("'''"):
		return p.multiLiteralString()
	case c == '\'':
		return p.literalString()
	case c == '[':
		return p.arrayValue()
	case c == '{':
		return p.inlineTable()
	case c == '\n' || c == '\r' || c == '#':
		return nil, p.fail("a value is missing")
	}
	start := p.pos
	for !p.eof() && !strings.ContainsRune(" \t\r\n,]}#", rune(p.src[p.pos])) {
		p.pos++
	}
	return p.scalar(p.src[start:p.pos])
}

// scalar reads a boolean or a number.
func (p *parser) scalar(word string) (any, error) {
	switch word {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "inf", "+inf":
		return math.Inf(1), nil
	case "-inf":
		return math.Inf(-1), nil
	case "nan", "+nan", "-nan":
		return math.NaN(), nil
	}
	if looksLikeDate(word) {
		return nil, p.fail("%s: dates and times are not supported here; write it as a string (in quotes)", word)
	}
	if n, ok := integer(word); ok {
		return n, nil
	}
	if f, ok := float(word); ok {
		return f, nil
	}
	if word == "" {
		return nil, p.fail("a value is missing")
	}
	return nil, p.fail("%s is not a value (strings are in quotes)", quoteNext(word))
}

// looksLikeDate: 1979-05-27, 07:32:00 or 1979-05-27 07:32:00, which TOML
// reads as dates and times.
func looksLikeDate(word string) bool {
	digits := func(s string, at ...int) bool {
		for _, i := range at {
			if i >= len(s) || s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	date := len(word) >= 10 && digits(word, 0, 1, 2, 3, 5, 6, 8, 9) && word[4] == '-' && word[7] == '-'
	clock := len(word) >= 8 && digits(word, 0, 1, 3, 4, 6, 7) && word[2] == ':' && word[5] == ':'
	return date || clock
}

func integer(word string) (int64, bool) {
	body, sign := word, ""
	if strings.HasPrefix(body, "+") || strings.HasPrefix(body, "-") {
		sign, body = body[:1], body[1:]
	}
	base := 10
	if len(body) > 2 && body[0] == '0' {
		switch body[1] {
		case 'x':
			base = 16
		case 'o':
			base = 8
		case 'b':
			base = 2
		}
		if base != 10 {
			if sign != "" {
				return 0, false
			}
			body = body[2:]
		}
	}
	if !underscoresBetweenDigits(body, base) {
		return 0, false
	}
	digits := strings.ReplaceAll(body, "_", "")
	if base == 10 && len(digits) > 1 && digits[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseInt(sign+digits, base, 64)
	return n, err == nil
}

// underscoresBetweenDigits: s is digits of base with each _ between two.
func underscoresBetweenDigits(s string, base int) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' {
			if i == 0 || i == len(s)-1 || s[i-1] == '_' {
				return false
			}
			continue
		}
		if !digitOf(c, base) {
			return false
		}
	}
	return true
}

func digitOf(c byte, base int) bool {
	switch base {
	case 2:
		return c == '0' || c == '1'
	case 8:
		return c >= '0' && c <= '7'
	case 16:
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
	}
	return c >= '0' && c <= '9'
}

// float reads 3.14, -0.01, 5e+22, 6.626e-34: an integer part, then a
// fraction, an exponent or both, each part digits with _ between them.
func float(word string) (float64, bool) {
	body := strings.TrimLeft(word, "+-")
	if len(word)-len(body) > 1 {
		return 0, false
	}
	whole, exp, hasExp := strings.Cut(strings.ToLower(body), "e")
	whole, frac, hasFrac := strings.Cut(whole, ".")
	if !hasExp && !hasFrac {
		return 0, false
	}
	if !underscoresBetweenDigits(whole, 10) || len(whole) > 1 && whole[0] == '0' {
		return 0, false
	}
	if hasFrac && !underscoresBetweenDigits(frac, 10) {
		return 0, false
	}
	if hasExp && !underscoresBetweenDigits(strings.TrimLeft(exp, "+-"), 10) || len(exp)-len(strings.TrimLeft(exp, "+-")) > 1 {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.ReplaceAll(word, "_", ""), 64)
	return f, err == nil
}

// arrayValue reads [ value, ... ]: line endings, comments and a trailing
// comma allowed.
func (p *parser) arrayValue() (any, error) {
	p.pos++
	items := []any{}
	for {
		if err := p.blank(); err != nil {
			return nil, err
		}
		if p.peek() == ']' {
			p.pos++
			return &array{items: items}, nil
		}
		if p.eof() {
			return nil, p.fail("an array without its closing ]")
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		items = append(items, v)
		if err := p.blank(); err != nil {
			return nil, err
		}
		switch p.peek() {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return &array{items: items}, nil
		default:
			if p.eof() {
				return nil, p.fail("an array without its closing ]")
			}
			return nil, p.fail("%s in an array; values are separated by commas", quoteNext(p.src[p.pos:]))
		}
	}
}

// inlineTable reads { key = value, ... } on one line, no trailing comma.
func (p *parser) inlineTable() (any, error) {
	p.pos++
	t := newTable()
	p.spaces()
	if p.peek() == '}' {
		p.pos++
		t.inline = true
		return t, nil
	}
	for {
		p.spaces()
		if p.eof() || p.peek() == '\n' || p.peek() == '\r' {
			return nil, p.fail("an inline table { ... } stays on one line and ends with }")
		}
		if err := p.keyValue(t); err != nil {
			return nil, err
		}
		p.spaces()
		switch p.peek() {
		case ',':
			p.pos++
			p.spaces()
			if p.peek() == '}' {
				return nil, p.fail("an inline table has no comma after its last value")
			}
		case '}':
			p.pos++
			closeInline(t)
			return t, nil
		default:
			return nil, p.fail("an inline table { ... } stays on one line, its values separated by commas, and ends with }")
		}
	}
}

// closeInline marks an inline table and the tables in it closed.
func closeInline(t *table) {
	t.inline = true
	for _, v := range t.values {
		if inner, ok := v.(*table); ok {
			closeInline(inner)
		}
	}
}

// escape reads one escape after a backslash in a basic string.
func (p *parser) escape(b *strings.Builder) error {
	if p.eof() {
		return p.fail("a string without its closing quote")
	}
	c := p.src[p.pos]
	p.pos++
	switch c {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case '"':
		b.WriteByte('"')
	case '\\':
		b.WriteByte('\\')
	case 'u', 'U':
		size := 4
		if c == 'U' {
			size = 8
		}
		if p.pos+size > len(p.src) {
			return p.fail("\\%c needs %d hex digits", c, size)
		}
		n, err := strconv.ParseUint(p.src[p.pos:p.pos+size], 16, 32)
		if err != nil || !utf8.ValidRune(rune(n)) {
			return p.fail("\\%c%s is not a Unicode scalar value", c, p.src[p.pos:p.pos+size])
		}
		p.pos += size
		b.WriteRune(rune(n))
	default:
		return p.fail("\\%c is an escape TOML does not have (\\b \\t \\n \\f \\r \\\" \\\\ \\uXXXX \\UXXXXXXXX)", c)
	}
	return nil
}

func controlChar(c byte) bool { return c < 0x20 && c != '\t' || c == 0x7f }

func (p *parser) basicString() (string, error) {
	p.pos++
	var b strings.Builder
	for {
		if p.eof() || p.peek() == '\n' || p.peek() == '\r' {
			return "", p.fail("a string without its closing quote (\"...\" stays on one line; \"\"\"...\"\"\" spans lines)")
		}
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c == '\\':
			p.pos++
			if err := p.escape(&b); err != nil {
				return "", err
			}
		case controlChar(c):
			return "", p.fail("a control character in a string (write it as an escape)")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
}

func (p *parser) literalString() (string, error) {
	p.pos++
	start := p.pos
	for {
		if p.eof() || p.peek() == '\n' || p.peek() == '\r' {
			return "", p.fail("a string without its closing quote ('...' stays on one line; '''...''' spans lines)")
		}
		c := p.src[p.pos]
		if c == '\'' {
			p.pos++
			return p.src[start : p.pos-1], nil
		}
		if controlChar(c) {
			return "", p.fail("a control character in a string")
		}
		p.pos++
	}
}

// closing: at delim, which closes a multi-line string; up to two more
// quotes right before it belong to the string ("""a"""" is a").
func (p *parser) closing(delim string, b *strings.Builder) bool {
	if !p.has(delim) {
		return false
	}
	extra := 0
	for extra < 2 && p.pos+3+extra < len(p.src) && p.src[p.pos+3+extra] == delim[0] {
		extra++
	}
	b.WriteString(p.src[p.pos : p.pos+extra])
	p.pos += 3 + extra
	return true
}

func (p *parser) multiBasicString() (string, error) {
	start := p.line
	p.pos += 3
	p.newline()
	var b strings.Builder
	for {
		if p.eof() {
			return "", &Error{Line: start, Msg: `a """ string without its closing """`}
		}
		if p.closing(`"""`, &b) {
			return b.String(), nil
		}
		c := p.src[p.pos]
		switch {
		case c == '\\':
			// A backslash at the end of a line joins the next one,
			// leaving out the line ending and the spaces after it.
			rest := p.pos + 1
			for rest < len(p.src) && (p.src[rest] == ' ' || p.src[rest] == '\t') {
				rest++
			}
			if rest < len(p.src) && (p.src[rest] == '\n' || strings.HasPrefix(p.src[rest:], "\r\n")) {
				p.pos = rest
				for p.newline() || p.peek() == ' ' || p.peek() == '\t' {
					if p.peek() == ' ' || p.peek() == '\t' {
						p.pos++
					}
				}
				continue
			}
			p.pos++
			if err := p.escape(&b); err != nil {
				return "", err
			}
		case c == '\n' || p.has("\r\n"):
			p.newline()
			b.WriteByte('\n')
		case controlChar(c):
			return "", p.fail("a control character in a string (write it as an escape)")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
}

func (p *parser) multiLiteralString() (string, error) {
	start := p.line
	p.pos += 3
	p.newline()
	var b strings.Builder
	for {
		if p.eof() {
			return "", &Error{Line: start, Msg: "a ''' string without its closing '''"}
		}
		if p.closing("'''", &b) {
			return b.String(), nil
		}
		c := p.src[p.pos]
		switch {
		case c == '\n' || p.has("\r\n"):
			p.newline()
			b.WriteByte('\n')
		case controlChar(c):
			return "", p.fail("a control character in a string")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
}

// plain turns what was read into plain Go values.
func plain(v any) any {
	switch v := v.(type) {
	case *table:
		out := make(map[string]any, len(v.values))
		for k, inner := range v.values {
			out[k] = plain(inner)
		}
		return out
	case *array:
		out := make([]any, len(v.items))
		for i, inner := range v.items {
			out[i] = plain(inner)
		}
		return out
	}
	return v
}

// plainTable is plain for the root.
func plainTable(t *table) map[string]any { return plain(t).(map[string]any) }
