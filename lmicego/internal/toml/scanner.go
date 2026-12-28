package toml

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// NewScanner starts a Scanner at the start of text.
func NewScanner(text string) *Scanner { return &Scanner{text: text} }

// Scanner reads TOML text a key or a header at a time, for a caller that
// walks a small file itself (a [table], then its keys), where Parse would
// give the whole document. It knows a subset: bare keys, [table] and
// [[array]] headers, strings (basic, literal and multi-line), integers,
// booleans and lists of them. Anything else is an error naming it.
//
//	p := toml.NewScanner(text)
//	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
//		if p.Peek() == '[' { header, err := p.Header(); ... continue }
//		key, value, err := p.KeyValue()
//	}
type Scanner struct {
	text string
	at   int
}

// Done: the whole text is read.
func (p *Scanner) Done() bool { return p.at >= len(p.text) }

// Peek is the next byte; Done must be false.
func (p *Scanner) Peek() byte { return p.text[p.at] }

// skipSpace skips spaces and tabs.
func (p *Scanner) skipSpace() {
	for !p.Done() && (p.Peek() == ' ' || p.Peek() == '\t') {
		p.at++
	}
}

// SkipBlank skips blanks, line ends and comments.
func (p *Scanner) SkipBlank() {
	for !p.Done() {
		switch p.Peek() {
		case ' ', '\t', '\r', '\n':
			p.at++
		case '#':
			for !p.Done() && p.Peek() != '\n' {
				p.at++
			}
		default:
			return
		}
	}
}

// endOfLine: only blanks and a comment may follow a value or a header.
func (p *Scanner) endOfLine() error {
	p.skipSpace()
	if !p.Done() && p.Peek() == '#' {
		for !p.Done() && p.Peek() != '\n' {
			p.at++
		}
	}
	if !p.Done() && p.Peek() == '\r' {
		p.at++
	}
	if !p.Done() && p.Peek() != '\n' {
		return fmt.Errorf("unexpected %q", p.text[p.at:min(len(p.text), p.at+20)])
	}
	return nil
}

// Header reads [name] (as "name") or [[name]] (as "[name]").
func (p *Scanner) Header() (string, error) {
	end := strings.IndexByte(p.text[p.at:], '\n')
	if end < 0 {
		end = len(p.text) - p.at
	}
	line := p.text[p.at : p.at+end]
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	double := strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]")
	name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "["), "]"))
	if double {
		name = strings.TrimSpace(line[2 : len(line)-2])
	}
	if !bareKey(name) {
		return "", fmt.Errorf("a table this reader does not know: %s", line)
	}
	p.at += end
	if double {
		return "[" + name + "]", nil
	}
	return name, nil
}

func bareKey(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !(r == '_' || r == '-' || '0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z') {
			return false
		}
	}
	return true
}

// KeyValue reads key = value and the end of its line.
func (p *Scanner) KeyValue() (string, any, error) {
	start := p.at
	for !p.Done() && p.Peek() != '=' && p.Peek() != ' ' && p.Peek() != '\t' && p.Peek() != '\n' {
		p.at++
	}
	key := p.text[start:p.at]
	if !bareKey(key) {
		return "", nil, fmt.Errorf("a key this reader does not know: %q", key)
	}
	p.skipSpace()
	if p.Done() || p.Peek() != '=' {
		return "", nil, fmt.Errorf("%s needs = and a value", key)
	}
	p.at++
	p.skipSpace()
	value, err := p.value()
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", key, err)
	}
	return key, value, p.endOfLine()
}

func (p *Scanner) value() (any, error) {
	if p.Done() {
		return nil, errors.New("no value")
	}
	switch c := p.Peek(); {
	case c == '"' || c == '\'':
		return p.str()
	case c == '[':
		p.at++
		list := []any{}
		for {
			p.SkipBlank()
			if p.Done() {
				return nil, errors.New("a list without its ]")
			}
			if p.Peek() == ']' {
				p.at++
				return list, nil
			}
			item, err := p.value()
			if err != nil {
				return nil, err
			}
			list = append(list, item)
			p.SkipBlank()
			if !p.Done() && p.Peek() == ',' {
				p.at++
			} else if p.Done() || p.Peek() != ']' {
				return nil, errors.New("list items are separated by commas")
			}
		}
	}
	start := p.at
	for !p.Done() && !strings.ContainsRune(" \t\r\n,]#", rune(p.Peek())) {
		p.at++
	}
	word := p.text[start:p.at]
	switch word {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	digits := strings.TrimLeft(word, "+-")
	if digits == "" || strings.HasPrefix(digits, "_") || strings.HasSuffix(digits, "_") || strings.Contains(digits, "__") || len(digits) > 1 && digits[0] == '0' || len(word)-len(digits) > 1 {
		return nil, fmt.Errorf("a value this reader does not know: %q", word)
	}
	n, err := strconv.ParseInt(strings.ReplaceAll(word, "_", ""), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("a value this reader does not know: %q", word)
	}
	return n, nil
}

// blankToLineEnd: only spaces and tabs stand between here and a line break.
func (p *Scanner) blankToLineEnd() bool {
	end := strings.IndexByte(p.text[p.at:], '\n')
	return end >= 0 && strings.Trim(p.text[p.at:p.at+end], " \t\r") == ""
}

// str reads a "basic" string with its escapes or a 'literal' one, on one
// line, or a multi-line one in three double or single quotes (what lmice's Rust
// side writes for a text with line breaks, such as a vault note).
func (p *Scanner) str() (string, error) {
	quote := p.Peek()
	multi := strings.HasPrefix(p.text[p.at:], strings.Repeat(string(quote), 3))
	if multi {
		p.at += 3
		// A line break right after the opening quotes is not part of it.
		if strings.HasPrefix(p.text[p.at:], "\r\n") {
			p.at += 2
		} else if !p.Done() && p.Peek() == '\n' {
			p.at++
		}
	} else {
		p.at++
	}
	var b strings.Builder
	for !p.Done() {
		c := p.Peek()
		p.at++
		switch {
		case multi && c == quote && strings.HasPrefix(p.text[p.at:], strings.Repeat(string(quote), 2)):
			// Up to two more quotes just before the closing three are text.
			extra := 0
			for extra < 2 && strings.HasPrefix(p.text[p.at+2:], strings.Repeat(string(quote), extra+1)) {
				extra++
			}
			b.WriteString(strings.Repeat(string(quote), extra))
			p.at += 2 + extra
			return b.String(), nil
		case !multi && c == quote:
			return b.String(), nil
		case c == '\n' && multi:
			b.WriteByte(c)
		case c == '\n':
			return "", errors.New("a string ends on its line")
		case multi && c == '\\' && quote == '"' && p.blankToLineEnd():
			// A backslash at a line's end: the break and the blanks after
			// it are left out.
			for !p.Done() && strings.ContainsRune(" \t\r\n", rune(p.Peek())) {
				p.at++
			}
		case c == '\\' && quote == '"':
			if p.Done() {
				return "", errors.New("a string without its end")
			}
			e := p.Peek()
			p.at++
			switch e {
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
			case '"', '\\':
				b.WriteByte(e)
			case 'u', 'U':
				size := 4
				if e == 'U' {
					size = 8
				}
				if p.at+size > len(p.text) {
					return "", errors.New("a short \\u escape")
				}
				code, err := strconv.ParseUint(p.text[p.at:p.at+size], 16, 32)
				if err != nil || !utf8.ValidRune(rune(code)) {
					return "", errors.New("a bad \\u escape")
				}
				b.WriteRune(rune(code))
				p.at += size
			default:
				return "", fmt.Errorf("an unknown escape \\%c", e)
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", errors.New("a string without its end")
}
