package minisign

import (
	"bytes"
	"strings"
	"testing"
)

func TestSignVerifyAndSecret(t *testing.T) {
	k, err := NewKey(bytes.NewReader(bytes.Repeat([]byte{7}, 40)))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign([]byte("data"), "lmice release data")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{k.PublicFile(), k.PublicLine()} {
		if c, err := Verify(key, []byte("data"), sig); err != nil || c != "lmice release data" {
			t.Fatalf("Verify = %q, %v", c, err)
		}
	}
	if _, err := Verify(k.PublicLine(), []byte("other"), sig); err == nil {
		t.Fatal("a changed file verified")
	}
	back, err := ParseSecret(k.Secret())
	if err != nil || back.IDText() != k.IDText() || back.PublicLine() != k.PublicLine() {
		t.Fatalf("ParseSecret: %v", err)
	}
	if !strings.HasPrefix(k.Secret(), SecretPrefix) {
		t.Fatal("the vault's line starts with SecretPrefix")
	}
	back.Wipe()
	if !bytes.Equal(back.priv, make([]byte, len(back.priv))) {
		t.Fatal("Wipe left the private key")
	}
	if got := Lines(" a\r\n\n b \n"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("Lines = %q", got)
	}
}
