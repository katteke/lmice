//go:build !windows

// The vault on Linux (RunLinux, handed over by the Rust lmice). lmice.exe
// answers vault itself (vault.Run, main.go), so these tests, with their
// Unix file modes and the Rust lmice's recorded answers, do not run there.

package vault

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// vault run and http on Linux scrub lmice.exe's forms: every form the Rust
// lmice scrubbed (vault_use.rs's every_form_of_a_secret_is_known: the
// value, its Base64, Basic auth's user:value, the URL-encoded value) and
// more (Base64 unpadded and URL-safe, lower-case and +-encoded, inside a
// JSON string, as HTML), none shorter than four bytes.
func TestRunScrubsMoreThanTheRustLmiceDid(t *testing.T) {
	forms := vaultVariants("s3cr+t/x", "user")
	for _, want := range []string{"s3cr+t/x", "czNjcit0L3g=", "dXNlcjpzM2NyK3QveA==", "s3cr%2Bt%2Fx", "czNjcit0L3g", "s3cr%2bt%2fx", `s3cr+t\/x`} {
		if !slices.Contains(forms, want) {
			t.Errorf("%q is not scrubbed: %q", want, forms)
		}
	}
	if forms := vaultVariants("abc", ""); !slices.Equal(forms, []string{"YWJj"}) {
		t.Errorf("a short value: %q", forms)
	}
	var out bytes.Buffer
	rustScrub(strings.NewReader("token=hunter22\nok\nlast aHVudGVyMjI="), &out, [][2]string{{"hunter22", "[vault:work/x]"}, {"aHVudGVyMjI=", "[vault:work/x]"}})
	if out.String() != "token=[vault:work/x]\nok\nlast [vault:work/x]" {
		t.Errorf("scrubbed %q", out.String())
	}
}

// Output that is not UTF-8 is read as Rust's from_utf8_lossy reads it: one
// U+FFFD for each longest start of a sequence that could have been valid.
func TestRunReadsOutputAsRustDid(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                    "plain",
		"a\xff\xfeb":               "a��b",
		"\xe2\x82c":                "�c",
		"\xf0\x9f\x98d":            "�d",
		"\xed\xa0\x80e":            "���e",
		"\xc0\xaff":                "��f",
		"\xe0\x80\x80":             "���",
		"\xf4\x90\x80\x80":         "����",
		"\xf1\x80\x80":             "�",
		"ok \xef\xbf\xbd stays":    "ok � stays",
		"\xe2\x82":                 "�",
		"\xf0\x9f\x98\x80 is fine": "\U0001F600 is fine",
	} {
		if got := rustLossy([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
