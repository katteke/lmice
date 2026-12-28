package probe

import (
	"reflect"
	"testing"
)

func TestLinesReadsKeyValueLinesAndTheirFields(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []KV
	}{
		{"empty", "", nil},
		{"only newlines", "\n\n\r\n", nil},
		{"no =", "hello\nworld\n", nil},
		{"one line, no last newline", "os=linux", []KV{{"os", "linux", []string{"linux"}}}},
		{"fields", "disk=/|ext4|51200\n", []KV{{"disk", "/|ext4|51200", []string{"/", "ext4", "51200"}}}},
		{"empty fields kept", "x=|a||\n", []KV{{"x", "|a||", []string{"", "a", "", ""}}}},
		{"= in the value", "env=PATH=/usr/bin\n", []KV{{"env", "PATH=/usr/bin", []string{"PATH=/usr/bin"}}}},
		{"empty key and value", "=\n", []KV{{"", "", []string{""}}}},
		{"repeats kept in order", "dev=a\nnote\ndev=b\n", []KV{{"dev", "a", []string{"a"}}, {"dev", "b", []string{"b"}}}},
		{"spaces kept", "  key = value  \n", []KV{{"  key ", " value  ", []string{" value  "}}}},
		{"CRLF", "a=1\r\nb=2|3\r\n", []KV{{"a", "1", []string{"1"}}, {"b", "2|3", []string{"2", "3"}}}},
		{"a last CR with no newline stays", "a=1\r\nb=2\r", []KV{{"a", "1", []string{"1"}}, {"b", "2\r", []string{"2\r"}}}},
		{"only the CR before a newline goes", "a=1\r\r\n", []KV{{"a", "1\r", []string{"1\r"}}}},
		{"blank lines between", "a=1\n\n\nb=2\n\n", []KV{{"a", "1", []string{"1"}}, {"b", "2", []string{"2"}}}},
		{"a block's lines are read too", "x<<END\nk=v\nEND\n", []KV{{"k", "v", []string{"v"}}}},
	}
	for _, c := range cases {
		if got := Lines(c.text); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Lines(%q) = %q, want %q", c.name, c.text, got, c.want)
		}
	}
}

func TestTrimmedLinesDropsTheSpacesAroundEachLine(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []KV
	}{
		{"empty", "", nil},
		{"spaces only", "  \n\t\r\n", nil},
		{"no =", "  hello  \n", nil},
		{"spaces around the line", "  key=value  \n", []KV{{"key", "value", []string{"value"}}}},
		{"spaces around the = stay", " key = a | b \n", []KV{{"key ", " a | b", []string{" a ", " b"}}}},
		{"CRLF", "a=1\r\nb=2\r", []KV{{"a", "1", []string{"1"}}, {"b", "2", []string{"2"}}}},
		{"every CR at a line's end", "a=1\r\r\n", []KV{{"a", "1", []string{"1"}}}},
		{"= in the value", "\tenv=PATH=/usr/bin \n", []KV{{"env", "PATH=/usr/bin", []string{"PATH=/usr/bin"}}}},
		{"a key of only spaces is empty", "  =x\n", []KV{{"", "x", []string{"x"}}}},
	}
	for _, c := range cases {
		if got := TrimmedLines(c.text); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: TrimmedLines(%q) = %q, want %q", c.name, c.text, got, c.want)
		}
	}
}

func TestBlocksReadsNamedBlocks(t *testing.T) {
	cases := []struct {
		name string
		text string
		want map[string]string
	}{
		{"empty", "", map[string]string{}},
		{"no blocks", "a=1\nb=2\n", map[string]string{}},
		{"one block", "os=linux\nself<<END\n{\"a\": 1}\n\nEND\nafter=1\n",
			map[string]string{"self": "{\"a\": 1}\n\n"}},
		{"two blocks, an empty one", "a<<END\nEND\nb<<END\nx\ny\nEND\n",
			map[string]string{"a": "", "b": "x\ny\n"}},
		{"CRLF", "a<<END\r\nx\r\nEND\r\n", map[string]string{"a": "x\n"}},
		{"END with spaces around it", "a<<END\nx\n  END  \n", map[string]string{"a": "x\n"}},
		{"END after JSON on its last line", "a<<END\n{\"k\": [1]}END\nb<<END\n[1]END\n",
			map[string]string{"a": "{\"k\": [1]}\n", "b": "[1]\n"}},
		{"END after other text is a body line", "a<<END\nTHE END\nEND\n", map[string]string{"a": "THE END\n"}},
		{"= lines in a body stay in it", "a<<END\nk=v\nEND\n", map[string]string{"a": "k=v\n"}},
		{"a later block of the same name wins", "a<<END\n1\nEND\na<<END\n2\nEND\n", map[string]string{"a": "2\n"}},
		{"unterminated", "a<<END\nx\ny\n", map[string]string{}},
		{"an unterminated block after a closed one", "a<<END\nx\nEND\nb<<END\ny\n", map[string]string{"a": "x\n"}},
		{"<<END inside a body is a body line", "a<<END\nb<<END\nEND\n", map[string]string{"a": "b<<END\n"}},
		{"no last newline", "a<<END\nx\nEND", map[string]string{"a": "x\n"}},
	}
	for _, c := range cases {
		if got := Blocks(c.text); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Blocks(%q) = %q, want %q", c.name, c.text, got, c.want)
		}
	}
}

func TestLinesWithBareKeysReadsABareKeyAsKeyWithEmptyValue(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []KV
	}{
		{"empty", "", nil},
		{"blank lines give nothing", "\n\r\n\n", nil},
		{"bare key", "psk\n", []KV{{"psk", "", []string{""}}}},
		{"bare key, no last newline", "a=1\ncertificate", []KV{{"a", "1", []string{"1"}}, {"certificate", "", []string{""}}}},
		{"bare key with spaces inside", "two words\n", []KV{{"two words", "", []string{""}}}},
		{"bare key with spaces around, kept", "  key  \n", []KV{{"  key  ", "", []string{""}}}},
		{"key=value still reads", "a=b|c\n", []KV{{"a", "b|c", []string{"b", "c"}}}},
		{"= in the value stays", "env=PATH=/x\n", []KV{{"env", "PATH=/x", []string{"PATH=/x"}}}},
		{"empty value after =", "k=\n", []KV{{"k", "", []string{""}}}},
		{"CRLF bare key loses its CR", "tool\r\nk=v\r\n", []KV{{"tool", "", []string{""}}, {"k", "v", []string{"v"}}}},
		{"a last CR with no newline stays", "tool\r", []KV{{"tool\r", "", []string{""}}}},
		{"order and repeats kept", "x\na=1\nx\n", []KV{{"x", "", []string{""}}, {"a", "1", []string{"1"}}, {"x", "", []string{""}}}},
	}
	for _, c := range cases {
		if got := LinesWithBareKeys(c.text); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: LinesWithBareKeys(%q) = %q, want %q", c.name, c.text, got, c.want)
		}
	}
}

func TestBareKeyLinesReadsLinesAsGiven(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  []KV
	}{
		{"no lines", nil, nil},
		{"blank line gives nothing", []string{""}, nil},
		{"bare key, a \\r at its end kept", []string{"tool\r", "k=v"}, []KV{{"tool\r", "", []string{""}}, {"k", "v", []string{"v"}}}},
		{"spaces kept, not trimmed", []string{"  bare  ", "  k=v"}, []KV{{"  bare  ", "", []string{""}}, {"  k", "v", []string{"v"}}}},
		{"= in the value", []string{"env=PATH=/x"}, []KV{{"env", "PATH=/x", []string{"PATH=/x"}}}},
	}
	for _, c := range cases {
		if got := BareKeyLines(c.lines); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: BareKeyLines(%q) = %q, want %q", c.name, c.lines, got, c.want)
		}
	}
}

func TestTrimmedLinesWithBareKeysTrimsThenReadsBareKeys(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []KV
	}{
		{"empty", "", nil},
		{"spaces and tabs only give nothing", "  \n\t\r\n", nil},
		{"bare key trimmed", "  identity  \n", []KV{{"identity", "", []string{""}}}},
		{"bare key with spaces inside", "  two words \r\n", []KV{{"two words", "", []string{""}}}},
		{"key=value trimmed, spaces around = stay", " key = a | b \n", []KV{{"key ", " a | b", []string{" a ", " b"}}}},
		{"CRLF", "signed\r\nb=2\r", []KV{{"signed", "", []string{""}}, {"b", "2", []string{"2"}}}},
		{"= in the value", "\tenv=PATH=/usr/bin \n", []KV{{"env", "PATH=/usr/bin", []string{"PATH=/usr/bin"}}}},
	}
	for _, c := range cases {
		if got := TrimmedLinesWithBareKeys(c.text); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: TrimmedLinesWithBareKeys(%q) = %q, want %q", c.name, c.text, got, c.want)
		}
	}
}
