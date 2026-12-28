package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Products are data: a product lmice sets up is described in
// components/NAME.toml, and lmice's code does not name it. Older code still
// does in a few files; testdata/product-names.lock lists those pairs, and
// this test refuses a new one. A pair that is gone must leave the lock too,
// so the list only shrinks.
const productNamesLock = "testdata/product-names.lock"

// notProductWords come out of an id but are lmice itself or plain words.
var notProductWords = []string{"linuxmice", "lmice", "actions", "identity"}

var componentID = regexp.MustCompile(`(?m)^id\s*=\s*"([^"]+)"`)

// productWords reads each component's product word from its id: the last
// part after the dot, up to its first dash ("rustdesk.rustdesk-server" is
// rustdesk).
func productWords(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../components/*.toml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no components: %v", err)
	}
	var words []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := componentID.FindSubmatch(raw)
		if m == nil {
			continue
		}
		id := string(m[1])
		w := id[strings.LastIndex(id, ".")+1:]
		w, _, _ = strings.Cut(w, "-")
		if len(w) >= 4 && !slices.Contains(notProductWords, w) && !slices.Contains(words, w) {
			words = append(words, w)
		}
	}
	sort.Strings(words)
	return words
}

// goSources are the Go files of main and of its packages in internal/: a
// check of lmice's own code reads a file moved into a package as before.
func goSources(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	inner, err := filepath.Glob(filepath.Join("internal", "*", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	return append(files, inner...)
}

func productNamePairs(t *testing.T) []string {
	t.Helper()
	files := goSources(t)
	words := productWords(t)
	var pairs []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ToLower(string(raw))
		for _, w := range words {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(w) + `\b`).MatchString(text) {
				pairs = append(pairs, w+" "+f)
			}
		}
	}
	sort.Strings(pairs)
	return pairs
}

func TestCodeNamesNoNewProduct(t *testing.T) {
	got := productNamePairs(t)
	if os.Getenv("LMICE_WRITE_PRODUCT_NAMES") == "1" {
		if err := os.WriteFile(productNamesLock, []byte(strings.Join(got, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(productNamesLock)
	if err != nil {
		t.Fatal(err)
	}
	words := productWords(t)
	locked := strings.Fields(strings.ReplaceAll(string(raw), " ", "|"))
	for _, p := range got {
		if !slices.Contains(locked, strings.ReplaceAll(p, " ", "|")) {
			t.Errorf("%s names the product %q: describe the product in components/%s*.toml and read it from there (ADR 0114), not in lmice's code", strings.Fields(p)[1], strings.Fields(p)[0], strings.Fields(p)[0])
		}
	}
	for _, l := range locked {
		pair := strings.ReplaceAll(l, "|", " ")
		word := strings.Fields(pair)[0]
		if !slices.Contains(words, word) {
			continue
		}
		if !slices.Contains(got, pair) {
			t.Errorf("%s no longer names a product: take it out of %s (cd lmicego && LMICE_WRITE_PRODUCT_NAMES=1 go test -run TestCodeNamesNoNewProduct .)", pair, productNamesLock)
		}
	}
}

func TestProductWordsComeFromTheComponents(t *testing.T) {
	words := productWords(t)
	want := []string{"openclaw", "vaultwarden"}
	if _, err := os.Stat("../components/rustdesk-oss.toml"); err == nil {
		want = append(want, "rustdesk")
	}
	for _, w := range want {
		if !slices.Contains(words, w) {
			t.Errorf("product word %q not read from components/: %v", w, words)
		}
	}
}
