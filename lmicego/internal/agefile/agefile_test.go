package agefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHeaderAndCount(t *testing.T) {
	dir := t.TempDir()
	classical := "age-encryption.org/v1\n-> X25519 abc\nbody\n--- mac\nBODY"
	pq := "age-encryption.org/v1\n-> mlkem768x25519 abc\nbody\n--- mac\nBODY"
	for name, text := range map[string]string{"a.age": classical, "b.age": pq, "c.age.bak-2026-12-01": classical, "d.toml": "x", "e.age": "not age"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	types, err := Stanzas(filepath.Join(dir, "a.age"))
	if err != nil || len(types) != 1 || types[0] != "X25519" || !Classical(types) || PQ(types) {
		t.Fatalf("Stanzas = %v, %v", types, err)
	}
	if types, _ := Stanzas(filepath.Join(dir, "b.age")); Classical(types) || !PQ(types) {
		t.Fatalf("post-quantum stanzas = %v", types)
	}
	if _, err := Header([]byte("age-encryption.org/v1\n-> X25519 abc\n")); err == nil {
		t.Fatal("a header that does not end is an error")
	}
	if entries, n := CountEntries(dir); entries != 2 || n != 1 {
		t.Fatalf("CountEntries = %d, %d; want 2 entries, 1 classical", entries, n)
	}
}

func TestRecipientsAndIdentities(t *testing.T) {
	x := "age1" + strings.Repeat("q", 58)
	if !RecipientForm(x) || RecipientPQ(x) || RecipientForm("age1") || RecipientForm("age1ABC") {
		t.Fatal("RecipientForm")
	}
	if !RecipientPQ("age1pq1" + strings.Repeat("q", 100)) {
		t.Fatal("RecipientPQ")
	}
	if r, ok := RecipientText([]byte(" " + x + "\n")); !ok || r != x {
		t.Fatalf("RecipientText = %q, %v", r, ok)
	}
	if !SecretLine("  AGE-SECRET-KEY-1QQQQ ") || !SecretLine("AGE-SECRET-KEY-PQ-1QQQQ") || SecretLine("key: AGE-SECRET-KEY-1QQQQ") {
		t.Fatal("SecretLine")
	}
}
