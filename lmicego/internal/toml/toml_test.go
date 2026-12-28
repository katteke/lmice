package toml

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

// Every part of TOML the fleet file and lmice's settings use, read as TOML
// says.
func TestTheDocumentIsReadAsTOMLSays(t *testing.T) {
	cases := []struct {
		name, text string
		want       map[string]any
	}{
		{"empty", "", map[string]any{}},
		{"comments and blank lines", "# top\n\n  # indented\na = 1 # after\n", map[string]any{"a": int64(1)}},
		{"crlf", "a = 1\r\nb = \"x\"\r\n", map[string]any{"a": int64(1), "b": "x"}},
		{"bom", "\ufeffa = true", map[string]any{"a": true}},
		{"strings", `a = "q \"x\" \\ \t \u00e9 \U0001F600"` + "\nb = 'C:\\path\\no escapes'\nc = \"#not a comment\"\n",
			map[string]any{"a": "q \"x\" \\ \t é 😀", "b": `C:\path\no escapes`, "c": "#not a comment"}},
		{"multi-line basic", "a = \"\"\"\nline one\n  line two \\\n    joined\"\"\"\nb = \"\"\"one \"quote\" and two \"\"\"\"\"\n",
			map[string]any{"a": "line one\n  line two joined", "b": `one "quote" and two ""`}},
		{"multi-line literal", "a = '''\nset -eu\necho \"$HOME\" \\n\n'''\n", map[string]any{"a": "set -eu\necho \"$HOME\" \\n\n"}},
		{"integers", "a = 0\nb = -17\nc = +5\nd = 1_000\ne = 0xff\nf = 0o17\ng = 0b101\n",
			map[string]any{"a": int64(0), "b": int64(-17), "c": int64(5), "d": int64(1000), "e": int64(255), "f": int64(15), "g": int64(5)}},
		{"floats", "a = 3.5\nb = -0.25\nc = 5e+2\nd = 1_0.5E-1\n", map[string]any{"a": 3.5, "b": -0.25, "c": 500.0, "d": 1.05}},
		{"booleans", "a = true\nb = false\n", map[string]any{"a": true, "b": false}},
		{"arrays over lines with comments and a trailing comma", "a = [\n  \"x\", # one\n  # between\n  \"y\",\n]\nb = []\nc = [[1, 2], [\"m\"]]\n",
			map[string]any{"a": []any{"x", "y"}, "b": []any{}, "c": []any{[]any{int64(1), int64(2)}, []any{"m"}}}},
		{"inline tables", "s = { a = \"1\", b.c = 2, \"x y\" = {} }\n",
			map[string]any{"s": map[string]any{"a": "1", "b": map[string]any{"c": int64(2)}, "x y": map[string]any{}}}},
		{"tables, dotted and quoted keys", "[fleet]\nname = \"k\"\n[a.\"b c\".d]\ne = 1\n[x]\ny.z = 1\ny.w = 2\n",
			map[string]any{"fleet": map[string]any{"name": "k"}, "a": map[string]any{"b c": map[string]any{"d": map[string]any{"e": int64(1)}}}, "x": map[string]any{"y": map[string]any{"z": int64(1), "w": int64(2)}}}},
		{"an implicit table defined later", "[a.b]\nc = 1\n[a]\nd = 2\n", map[string]any{"a": map[string]any{"b": map[string]any{"c": int64(1)}, "d": int64(2)}}},
		{"arrays of tables, nested", "[[device]]\nname = \"a\"\n[[device]]\nname = \"b\"\n[[fleet.restore]]\npart = \"p\"\n[[guide.task]]\ntask = \"t\"\n[device.extra]\nk = 1\n",
			map[string]any{
				"device": []any{map[string]any{"name": "a"}, map[string]any{"name": "b", "extra": map[string]any{"k": int64(1)}}},
				"fleet":  map[string]any{"restore": []any{map[string]any{"part": "p"}}},
				"guide":  map[string]any{"task": []any{map[string]any{"task": "t"}}},
			}},
		{"spaces around dots and equals", "a . b   =   1\n[ c . d ]\n", map[string]any{"a": map[string]any{"b": int64(1)}, "c": map[string]any{"d": map[string]any{}}}},
	}
	for _, c := range cases {
		got, err := Parse(c.text)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%s:\n got %#v\nwant %#v", c.name, got, c.want)
		}
	}
	special, err := Parse("a = inf\nb = -inf\nc = nan\n")
	if err != nil || !math.IsInf(special["a"].(float64), 1) || !math.IsInf(special["b"].(float64), -1) || !math.IsNaN(special["c"].(float64)) {
		t.Fatalf("%v %v", special, err)
	}
}

// What TOML does not allow, and dates and times, which this reader does
// not support, are refused with the line they are on.
func TestWhatIsNotTOMLIsRefusedWithItsLine(t *testing.T) {
	cases := []struct {
		text string
		line int
		says string
	}{
		{"a = 1\na = 2\n", 2, "a is set twice"},
		{"[t]\n[t]\n", 2, "defined twice"},
		{"[t.x]\n[t]\n[t]\n", 3, "defined twice"},
		{"a = { b = 1 }\n[a]\n", 2, "defined twice"},
		{"a = { b = 1 }\n[a.c]\n", 2, "inline table"},
		{"a.b = 1\n[a]\n", 2, "defined twice"},
		{"[a.b]\n[a]\nb.c = 1\n", 3, "defined elsewhere"},
		{"a = 1\na.b = 2\n", 2, "not a table"},
		{"a = [1]\n[[a]]\n", 2, "array of values"},
		{"[[a]]\n[a]\n", 2, "not a table"},
		{"a = \"open\n", 1, "closing quote"},
		{"a = 'open\n", 1, "closing quote"},
		{"a = \"\"\"never closed\n", 1, "closing"},
		{"a = \"\\x\"\n", 1, "escape TOML does not have"},
		{"a = \"\\uD800\"\n", 1, "Unicode scalar"},
		{"x = 1\nwhen = 1979-05-27\n", 2, "dates and times"},
		{"at = 07:32:00\n", 1, "dates and times"},
		{"at = 1979-05-27T07:32:00Z\n", 1, "dates and times"},
		{"a = yes\n", 1, "not a value"},
		{"a = 01\n", 1, "not a value"},
		{"a = 1__0\n", 1, "not a value"},
		{"a = -0x1\n", 1, "not a value"},
		{"a = .5\n", 1, "not a value"},
		{"a = 1.\n", 1, "not a value"},
		{"a = 99999999999999999999\n", 1, "not a value"},
		{"a =\n", 1, "value is missing"},
		{"= 1\n", 1, "not a key"},
		{"a b = 1\n", 1, "needs ="},
		{"a = 1 b = 2\n", 1, "one key = value"},
		{"a = [1 2]\n", 1, "separated by commas"},
		{"a = [1,\n", 2, "closing ]"},
		{"a = { b = 1,\n c = 2 }\n", 1, "one line"},
		{"a = { b = 1, }\n", 1, "no comma after its last"},
		{"[t\n", 1, "ends with ]"},
		{"[[t]\n", 1, "ends with ]]"},
		{"a = \"tab\tok but bell\a\"\n", 1, "control character"},
		{"# bell \a\n", 1, "control character"},
		{"a = 1\n\"\"\"k\"\"\" = 1\n", 2, "not a multi-line string"},
		{"a = 1\nb = \"\xff\"\n", 2, "not UTF-8"},
		{"a = 1\r", 1, "one key = value"},
	}
	for _, c := range cases {
		_, err := Parse(c.text)
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("%q: want a refusal, got %v", c.text, err)
		}
		if e.Line != c.line || !strings.Contains(e.Msg, c.says) {
			t.Fatalf("%q: got line %d %q, want line %d with %q", c.text, e.Line, e.Msg, c.line, c.says)
		}
	}
}

type sample struct {
	Name    string            `toml:"name"`
	Count   int               `toml:"count"`
	Limit   *uint64           `toml:"limit"`
	On      bool              `toml:"on"`
	Ratio   float64           `toml:"ratio"`
	Words   []string          `toml:"words"`
	Sources map[string]string `toml:"sources"`
	Items   []sampleItem      `toml:"item"`
	Raw     []map[string]any  `toml:"raw"`
	Inner   struct {
		Path string `toml:"path"`
	} `toml:"inner"`
	NotRead string
}

type sampleItem struct {
	Name string `toml:"name"`
	Size int64  `toml:"size"`
}

// Decode fills a struct by its tags and names, not refuses, a key it has
// no field for; a wrong type is refused with its key.
func TestDecodeFillsByTagAndNamesUnknownKeys(t *testing.T) {
	doc, err := Parse(`name = "n"
count = 3
limit = 1000
on = true
ratio = 2
words = ["a", "b"]
sources = { x = "u" }
future = 1
NotRead = "x"
raw = [{ any = 1, thing = "y" }]
[inner]
path = "/p"
later = true
[[item]]
name = "first"
size = 1
extra = 2
[[item]]
size = 2
extra = 3
`)
	if err != nil {
		t.Fatal(err)
	}
	var s sample
	s.Name = "default"
	unknown, err := Decode(doc, &s)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "n" || s.Count != 3 || s.Limit == nil || *s.Limit != 1000 || !s.On || s.Ratio != 2 || len(s.Words) != 2 || s.Sources["x"] != "u" || s.Inner.Path != "/p" || len(s.Items) != 2 || s.Items[1].Size != 2 || s.Raw[0]["thing"] != "y" || s.NotRead != "" {
		t.Fatalf("%+v", s)
	}
	want := []string{"NotRead", "future", "inner.later", "item.1.extra", "item.first.extra"}
	if !reflect.DeepEqual(unknown, want) {
		t.Fatalf("unknown %v, want %v", unknown, want)
	}
	var missing sample
	missing.Name = "default"
	if _, err := Decode(map[string]any{}, &missing); err != nil || missing.Name != "default" || missing.Limit != nil {
		t.Fatalf("%+v %v", missing, err)
	}
	for text, says := range map[string]string{
		"name = 5":                               "name is a string, not an integer",
		"limit = -1":                             "limit is a whole number",
		"on = \"yes\"":                           "on is true or false, not a string",
		"words = \"a\"":                          "words is an array, not a string",
		"words = [1]":                            "words.0 is a string, not an integer",
		"[[item]]\nname = \"x\"\nsize = \"big\"": "item.x.size is an integer",
		"sources = { x = 1 }":                    "sources.x is a string",
		"inner = 1":                              "inner is a table, not an integer",
		"ratio = \"1\"":                          "ratio is a number",
	} {
		doc, err := Parse(text)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		var s sample
		if _, err := Decode(doc, &s); err == nil || !strings.Contains(err.Error(), says) {
			t.Fatalf("%q: got %v, want %q", text, err, says)
		}
	}
	if _, err := Decode(doc, s); err == nil {
		t.Fatal("Decode into a struct value, not a pointer, is refused")
	}
}

// No input makes the reader panic or loop, and every refusal is an *Error
// with a line inside the text.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"", "a = 1", "[fleet]\nname = \"k\"\n[[device]]\nname = \"x\"\nfiles = [\n \"~/a\", # c\n]\n",
		"s = { a = \"1\", b.c = [1, 2.5, true] }", "a = \"\"\"\nx \\\n  y\"\"\"\"", "a = '''\n'''''",
		"[a.b]\n[a]\n[[c]]\n[[c.d]]\n", "x = 1979-05-27", "a = \"\\U0001F600\"", "a = 0x_1",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		_, err := Parse(text)
		if err == nil {
			return
		}
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("%q: %T %v", text, err, err)
		}
		if e.Line < 1 || e.Line > strings.Count(text, "\n")+1 {
			t.Fatalf("%q: line %d is outside the text", text, e.Line)
		}
	})
}
