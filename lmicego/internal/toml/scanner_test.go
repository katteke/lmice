package toml

import (
	"reflect"
	"testing"
)

// Quote writes what TOML reads back: control characters as \uXXXX (TOML
// has no \x), invalid UTF-8 replaced.
func TestQuote(t *testing.T) {
	if q := Quote("a\x1bb\xffc"); q != "\"a\\u001bb\uFFFDc\"" {
		t.Errorf("Quote: %s", q)
	}
	if q := Quote("say \"hi\"\\\n\t"); q != `"say \"hi\"\\\n\t"` {
		t.Errorf("Quote: %s", q)
	}
	text := "k = " + Quote("line\none \"q\" \x01") + "\n"
	doc, err := Parse(text)
	if err != nil || doc["k"] != "line\none \"q\" \x01" {
		t.Fatalf("Parse(%q) = %v, %v", text, doc, err)
	}
}

// A Scanner walks headers and keys in the order of the text, as its
// callers (the vault's files) read them.
func TestScanner(t *testing.T) {
	text := "# top\nname = \"a\"\ncount = 3\n\n[agents]\nok = true\n\n[[targets]]\nlist = ['x', \"y\"] # c\nnote = \"\"\"\ntwo\nlines\"\"\"\n"
	var got []any
	p := NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		if p.Peek() == '[' {
			header, err := p.Header()
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, "header "+header)
			continue
		}
		key, value, err := p.KeyValue()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, key, value)
	}
	want := []any{"name", "a", "count", int64(3), "header agents", "ok", true, "header [targets]", "list", []any{"x", "y"}, "note", "two\nlines"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	for _, bad := range []string{"a.b = 1\n", "k = 1 2\n", "k = \"open\n", "k\n", "[a.b]\n"} {
		p := NewScanner(bad)
		p.SkipBlank()
		var err error
		if p.Peek() == '[' {
			_, err = p.Header()
		} else {
			_, _, err = p.KeyValue()
		}
		if err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
