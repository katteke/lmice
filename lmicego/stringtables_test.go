package main

import (
	"fmt"
	"testing"
)

func TestStringTableParsersKeepTheirErrors(t *testing.T) {
	parsers := []struct {
		table, article string
		parse          func(string) error
	}{
		{"admin", "an", func(s string) error { _, err := parseKnownAdmins(s); return err }},
		{"threat", "a", func(s string) error { _, err := parseKnownThreats(s); return err }},
		{"unused", "an", func(s string) error { _, err := parseUnused(s); return err }},
		{"key", "a", func(s string) error { _, err := parseKnownKeys(s); return err }},
		{"lost", "a", func(s string) error { _, err := parseLost(s); return err }},
	}
	for _, p := range parsers {
		t.Run(p.table, func(t *testing.T) {
			header := "[[" + p.table + "]]"
			cases := []struct{ input, want string }{
				{"# comment\nx = \"y\"", fmt.Sprintf("line 2: want %s or KEY = \"VALUE\" in %s %s, got %q", header, p.article, header, `x = "y"`)},
				{header + "\nx = bare", "line 2: x wants one \"string\""},
			}
			for _, c := range cases {
				if err := p.parse(c.input); err == nil || err.Error() != c.want {
					t.Errorf("%q: got %v, want %s", c.input, err, c.want)
				}
			}
		})
	}
}
