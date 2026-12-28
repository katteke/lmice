package main

// The help page of one subcommand of a command this program answers
// (`lmice ports kex --help`, `lmice help attention notify`). A command has
// one page (main.go's About, Details and Example); a subcommand's page is
// the part of it that names the subcommand, so the two never disagree.

import (
	"fmt"
	"slices"
	"strings"
)

// helpExitCodes ends every command's help page.
const helpExitCodes = "Exit codes: 0 done, 1 failed, 2 usage error, 3 needs approval, 4 found something\n"

// helpSub is the subcommand a help asks about: the first word of rest that
// is not an option or "help"; "" for the command's own page.
func helpSub(rest []string) string {
	for _, arg := range rest {
		if arg == "--" {
			return ""
		}
		if arg == "help" || strings.HasPrefix(arg, "-") {
			continue
		}
		return arg
	}
	return ""
}

// subHelpPage is the page of one subcommand, taken from the command's own
// page: the sentences and clauses that name it (`lmice NAME SUB`, `SUB ...`,
// else the word on its own) and its examples, then the command's options
// (options, as its own page prints them) and exit codes. ok is false when
// the page names no such subcommand.
func subHelpPage(c Command, sub, options string) (page string, ok bool) {
	text := c.About
	if c.Details != "" {
		text += "\n\n" + c.Details
	}
	var pieces []string
	for _, para := range strings.Split(text, "\n\n") {
		for _, s := range splitSentences(para) {
			pieces = append(pieces, strings.Split(s, "; ")...)
		}
	}
	pick := func(from []string, match func(string) bool) []string {
		var kept []string
		for _, s := range from {
			if s = strings.TrimSpace(s); s != "" && match(s) && !slices.Contains(kept, s) {
				kept = append(kept, s)
			}
		}
		return kept
	}
	full := "lmice " + c.Name + " " + sub
	named := pick(pieces, func(s string) bool {
		return strings.Contains(s, full) || strings.Contains(s, "`"+sub+" ") || strings.Contains(s, "`"+sub+"`") || strings.HasPrefix(s, sub+" ")
	})
	if len(named) == 0 {
		named = pick(pieces, func(s string) bool { return hasWord(s, sub) })
	}
	examples := pick(strings.Split(c.Example, "; "), func(ex string) bool {
		return ex == full || strings.HasPrefix(ex, full+" ")
	})
	// Some commands describe their verbs only in the options printed below.
	if len(named) == 0 && len(examples) == 0 && !strings.Contains("\n"+options, "\n  "+sub+" ") {
		return "", false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "lmice %s %s:\n", c.Name, sub)
	for _, s := range named {
		fmt.Fprintf(&b, "  %s\n", s)
	}
	if len(examples) > 0 {
		fmt.Fprintf(&b, "\nExamples:\n  %s\n", strings.Join(examples, "\n  "))
	}
	fmt.Fprintf(&b, "\n%s%s\nThe whole command: lmice help %s\n", options, helpExitCodes, c.Name)
	return b.String(), true
}

// splitSentences splits a paragraph after each ". " that ends a sentence
// (the next word starts with a capital or a backtick).
func splitSentences(para string) []string {
	var out []string
	start := 0
	for i := 0; i+2 < len(para); i++ {
		if para[i] != '.' || para[i+1] != ' ' {
			continue
		}
		if next := para[i+2]; next >= 'A' && next <= 'Z' || next == '`' {
			out = append(out, strings.TrimSpace(para[start:i+1]))
			start = i + 2
		}
	}
	if rest := strings.TrimSpace(para[start:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

// hasWord: s holds word on its own, not inside a longer word.
func hasWord(s, word string) bool {
	inWord := func(b byte) bool {
		return b == '-' || b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
	}
	for i := 0; i <= len(s); {
		j := strings.Index(s[i:], word)
		if j < 0 {
			return false
		}
		j += i
		end := j + len(word)
		if (j == 0 || !inWord(s[j-1])) && (end == len(s) || !inWord(s[end])) {
			return true
		}
		i = j + 1
	}
	return false
}
