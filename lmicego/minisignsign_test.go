package main

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/minisign"
)

// A key lmice makes signs what lmice's own checker accepts, survives the
// vault's line, and is refused by another key.
func TestMinisignSignRoundTrip(t *testing.T) {
	k, err := minisign.NewKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	again, err := minisign.ParseSecret(k.Secret())
	if err != nil || again.IDText() != k.IDText() || again.PublicLine() != k.PublicLine() {
		t.Fatalf("the vault's line did not give the key back: %v", err)
	}
	file := "lmice-2026.11.28-abc-linux-x86_64.tar.gz"
	checksum := []byte(strings.Repeat("a", 64) + "  " + file + "\n")
	sig, err := again.Sign(checksum, "lmice release "+file)
	if err != nil {
		t.Fatal(err)
	}
	if err := releaseSignatureCheck(k.PublicFile(), file, checksum, sig); err != nil {
		t.Fatalf("lmice's checker refused lmice's signature: %v", err)
	}
	if err := releaseSignatureCheck(k.PublicLine(), file, checksum, sig); err != nil {
		t.Fatalf("the bare key line: %v", err)
	}
	if err := releaseSignatureCheck(k.PublicFile(), file, bytes.Replace(checksum, []byte("a"), []byte("b"), 1), sig); err == nil {
		t.Fatal("a changed checksum passed")
	}
	other, _ := minisign.NewKey(rand.Reader)
	if err := releaseSignatureCheck(other.PublicFile(), file, checksum, sig); err == nil {
		t.Fatal("another key's check passed")
	}
	if _, err := k.Sign(checksum, "two\nlines"); err == nil {
		t.Fatal("a trusted comment of two lines was signed")
	}
	for _, bad := range []string{"", "lmice-release-key-v1 !!", "something else"} {
		if _, err := minisign.ParseSecret(bad); err == nil {
			t.Errorf("%q read as a key", bad)
		}
	}
}
