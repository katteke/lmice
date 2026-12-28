// age files as lmice reads them without opening one: a file's header (its
// recipient stanzas, never its body), a public key's form, and an age
// identity's line. The vault, lmice setup save's copy, the backups and
// lmice ports kex read them through here.
package agefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// secretKey is an age identity: AGE-SECRET-KEY-1..., and the post-quantum
// one with its own word before the 1 (AGE-SECRET-KEY-PQ-1).
var secretKey = regexp.MustCompile(`(?i)AGE-SECRET-KEY-(?:[A-Z0-9]+-)*1[A-Z0-9]+`)

// headerLimit is how much of an age file its header may take.
const headerLimit = 64 << 10

// Stanzas reads an age file's header and gives its recipient stanzas'
// types (X25519, scrypt, ...), never its body. An error when the file does
// not start as an age file or its header does not end.
func Stanzas(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head, err := io.ReadAll(io.LimitReader(f, headerLimit))
	if err != nil {
		return nil, err
	}
	stanzas, err := Header(head)
	var types []string
	for _, s := range stanzas {
		types = append(types, s[0])
	}
	return types, err
}

// Header reads an age file's header from its bytes: each recipient
// stanza's words (its type, then its arguments), never its body. An error
// when the bytes do not start as an age file or the header does not end.
func Header(raw []byte) ([][]string, error) {
	if len(raw) > headerLimit {
		raw = raw[:headerLimit]
	}
	first, rest, ok := strings.Cut(string(raw), "\n")
	if !ok || first != "age-encryption.org/v1" {
		return nil, errors.New("not an age file")
	}
	var stanzas [][]string
	for {
		line, more, ok := strings.Cut(rest, "\n")
		if strings.HasPrefix(line, "---") {
			return stanzas, nil
		}
		if words, isStanza := strings.CutPrefix(line, "-> "); isStanza {
			if fields := strings.Fields(words); len(fields) > 0 {
				stanzas = append(stanzas, fields)
			}
		}
		if !ok {
			return stanzas, errors.New("an age file whose header does not end")
		}
		rest = more
	}
}

// RecipientText is a public half file's one age recipient, and whether
// it is one: a single age1... line, post-quantum (age1pq1..., 1959
// characters) or X25519.
func RecipientText(raw []byte) (string, bool) {
	r := strings.TrimSpace(string(raw))
	return r, len(raw) <= 4<<10 && RecipientForm(r)
}

// RecipientForm: r has an age public key's form, one word of age1 and
// Bech32's lowercase letters and digits: age1... (X25519, 62 characters) or
// age1pq1... (post-quantum, 1959). Longer than any is refused.
func RecipientForm(r string) bool {
	if !strings.HasPrefix(r, "age1") || len(r) <= 4 || len(r) > 2100 {
		return false
	}
	for _, c := range r {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// RecipientPQ: r is a post-quantum age recipient (age1pq1..., HPKE with
// a hybrid ML-KEM-768 + X25519 KEM).
func RecipientPQ(r string) bool {
	return strings.HasPrefix(r, "age1pq1") && RecipientForm(r)
}

// Classical: an age file's stanzas hold a classical recipient's.
func Classical(types []string) bool {
	for _, t := range types {
		if t == "X25519" || t == "ssh-ed25519" || t == "ssh-rsa" {
			return true
		}
	}
	return false
}

// PQ: an age file's stanzas hold a post-quantum recipient's (age 1.3's
// hybrid ML-KEM-768 + X25519).
func PQ(types []string) bool {
	for _, t := range types {
		if strings.Contains(strings.ToLower(t), "mlkem") {
			return true
		}
	}
	return false
}

// CountEntries reads each NAME.age's header in dir (never a body): how
// many it read and how many of those have a classical stanza.
func CountEntries(dir string) (entries, classical int) {
	files, _ := os.ReadDir(dir)
	for _, e := range files {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".age") || strings.Contains(name, ".bak-") {
			continue
		}
		types, err := Stanzas(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		entries++
		if Classical(types) {
			classical++
		}
	}
	return entries, classical
}

// SecretLine: a line (spaces around it aside) is an age identity.
func SecretLine(line string) bool {
	line = strings.TrimSpace(line)
	loc := secretKey.FindStringIndex(line)
	return loc != nil && loc[0] == 0 && loc[1] == len(line)
}
