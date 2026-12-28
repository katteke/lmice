// Signing in minisign's format, for a fleet that signs its own releases with
// a key of its own, with no release host of lmice's: crypto/ed25519 and the in-house BLAKE2b-512 that
// Verify checks with, so no minisign program and no outside package.
// The signature is the prehashed form ("ED") the release host's minisign
// makes and every verifier of lmice's accepts (verify.go, install.sh,
// install.ps1, crates/lmice/src/security/release_signature.rs).
//
// The secret key is kept in lmice's vault as one line, "lmice-release-key-v1
// BASE64", BASE64 the key id (8) and the Ed25519 seed (32); never minisign's
// own encrypted key file, as the vault encrypts it already.
package minisign

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SecretPrefix starts the line the vault keeps for a release key.
const SecretPrefix = "lmice-release-key-v1 "

// Key is a release key: its id and its Ed25519 private key.
type Key struct {
	id   [8]byte
	priv ed25519.PrivateKey
}

// NewKey makes a key from random bytes (crypto/rand outside tests).
func NewKey(random io.Reader) (Key, error) {
	var k Key
	if _, err := io.ReadFull(random, k.id[:]); err != nil {
		return k, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return k, err
	}
	k.priv = ed25519.NewKeyFromSeed(seed)
	clear(seed)
	return k, nil
}

// Secret is the line the vault keeps.
func (k Key) Secret() string {
	return SecretPrefix + base64.StdEncoding.EncodeToString(append(append([]byte{}, k.id[:]...), k.priv.Seed()...))
}

// ParseSecret reads the vault's line back.
func ParseSecret(line string) (Key, error) {
	var k Key
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), SecretPrefix)
	if !ok {
		return k, errors.New("the secret is not a release key lmice made (lmice tools release-key)")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil || len(raw) != 8+ed25519.SeedSize {
		return k, errors.New("the release key in the vault is damaged")
	}
	copy(k.id[:], raw[:8])
	k.priv = ed25519.NewKeyFromSeed(raw[8:])
	clear(raw)
	return k, nil
}

// Wipe zeroes the private key's bytes in place, for a holder done with it
// (the vault broker when it stops).
func (k Key) Wipe() {
	clear(k.priv)
}

// IDText is the key id as minisign prints it (its bytes as a little-endian
// number, in hexadecimal capitals).
func (k Key) IDText() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(k.id[:]))
}

// PublicLine is the public key's base64 line ("Ed", the id, the key).
func (k Key) PublicLine() string {
	pub := k.priv.Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), k.id[:]...), pub...))
}

// PublicFile is the public key as minisign writes a .pub file.
func (k Key) PublicFile() string {
	return "untrusted comment: minisign public key " + k.IDText() + "\n" + k.PublicLine() + "\n"
}

// Sign is a .minisig file for data with the trusted comment.
func (k Key) Sign(data []byte, trusted string) (string, error) {
	if strings.ContainsAny(trusted, "\r\n") {
		return "", errors.New("a trusted comment is one line")
	}
	sum := Blake2b512(data)
	sig := ed25519.Sign(k.priv, sum[:])
	line := append(append([]byte("ED"), k.id[:]...), sig...)
	global := ed25519.Sign(k.priv, append(append([]byte{}, sig...), trusted...))
	return "untrusted comment: signature from lmice release key " + k.IDText() + "\n" +
		base64.StdEncoding.EncodeToString(line) + "\n" +
		"trusted comment: " + trusted + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n", nil
}
