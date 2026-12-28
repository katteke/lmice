// minisign signatures checked in-process (crypto/ed25519 and an in-house
// BLAKE2b-512 from RFC 7693), so a release's signature is checked wherever
// lmice-go runs, with or without the minisign program: a check that passed
// because minisign was not installed was no check (a head's install site
// built on a Debian server, which has no minisign).
// The same format and rules as the Rust verifier
// (crates/lmice/src/security/release_signature.rs): a public key is
// "Ed" + key id (8) + Ed25519 key (32); a signature line is "ED" (the
// file's BLAKE2b-512 signed, minisign's default and what the release host
// makes) + key id + signature (64); the trusted comment is signed with the
// signature by the global signature. The legacy "Ed" form (the file itself
// signed) is refused: minisign's format says "support for the legacy one is
// optional and should not be done by default".
package minisign

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/bits"
	"strings"
)

// Verify checks SIG (a .minisig file's text) over DATA with KEY (a
// minisign public key: its base64 line, or the whole .pub file) and returns
// the trusted comment.
func Verify(key string, data []byte, sig string) (string, error) {
	keyLine := strings.TrimSpace(key)
	if lines := Lines(key); len(lines) >= 2 && strings.HasPrefix(lines[0], "untrusted comment:") {
		keyLine = lines[1]
	}
	pk, err := base64.StdEncoding.DecodeString(keyLine)
	if err != nil || len(pk) != 42 || string(pk[:2]) != "Ed" {
		return "", errors.New("the release key is not a minisign Ed25519 key")
	}
	lines := Lines(sig)
	if len(lines) < 4 || !strings.HasPrefix(lines[0], "untrusted comment:") {
		return "", errors.New("the signature file is not a minisign signature")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(raw) != 74 {
		return "", errors.New("the signature line is not a minisign signature")
	}
	if string(raw[2:10]) != string(pk[2:10]) {
		return "", errors.New("signed with another key than lmice's release key")
	}
	var message []byte
	switch string(raw[:2]) {
	case "ED":
		sum := Blake2b512(data)
		message = sum[:]
	case "Ed":
		return "", errors.New("the signature is minisign's legacy, non-prehashed format, which lmice does not accept")
	default:
		return "", errors.New("the signature's algorithm is not one minisign makes")
	}
	pub := ed25519.PublicKey(pk[10:42])
	if !ed25519.Verify(pub, message, raw[10:74]) {
		return "", errors.New("the signature does not match the file")
	}
	comment, ok := strings.CutPrefix(lines[2], "trusted comment: ")
	if !ok {
		return "", errors.New("the signature has no trusted comment")
	}
	global, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil || len(global) != 64 {
		return "", errors.New("the signature's global signature is not 64 bytes")
	}
	covered := append(append([]byte{}, raw[10:74]...), comment...)
	if !ed25519.Verify(pub, covered, global) {
		return "", errors.New("the trusted comment was changed")
	}
	return comment, nil
}

// Lines are a minisign file's lines, trimmed, blank ones dropped.
func Lines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// BLAKE2b-512, unkeyed (RFC 7693): what minisign hashes a file with before
// signing it ("ED"). Checked against the RFC's vectors in lmicego's minisign_test.go.
var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [12][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
}

func blake2bCompress(h *[8]uint64, block []byte, counter uint64, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[i*8:])
	}
	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], blake2bIV[:])
	v[12] ^= counter // the high 64 bits of the counter stay 0 below 2^64 bytes
	if last {
		v[14] = ^v[14]
	}
	g := func(a, b, c, d int, x, y uint64) {
		v[a] += v[b] + x
		v[d] = bits.RotateLeft64(v[d]^v[a], -32)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -24)
		v[a] += v[b] + y
		v[d] = bits.RotateLeft64(v[d]^v[a], -16)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -63)
	}
	for _, s := range blake2bSigma {
		g(0, 4, 8, 12, m[s[0]], m[s[1]])
		g(1, 5, 9, 13, m[s[2]], m[s[3]])
		g(2, 6, 10, 14, m[s[4]], m[s[5]])
		g(3, 7, 11, 15, m[s[6]], m[s[7]])
		g(0, 5, 10, 15, m[s[8]], m[s[9]])
		g(1, 6, 11, 12, m[s[10]], m[s[11]])
		g(2, 7, 8, 13, m[s[12]], m[s[13]])
		g(3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := range h {
		h[i] ^= v[i] ^ v[i+8]
	}
}

// Blake2b512 is the 64-byte BLAKE2b digest of DATA.
func Blake2b512(data []byte) [64]byte {
	h := blake2bIV
	// Parameter block: digest length 64, no key, fanout 1, depth 1.
	h[0] ^= 0x01010000 ^ 64
	var counter uint64
	// Every block but the last is compressed as it comes; the last one
	// (full or not, or empty for empty input) carries the final flag.
	for len(data) > 128 {
		counter += 128
		blake2bCompress(&h, data[:128], counter, false)
		data = data[128:]
	}
	var last [128]byte
	copy(last[:], data)
	counter += uint64(len(data))
	blake2bCompress(&h, last[:], counter, true)
	var out [64]byte
	for i, w := range h {
		binary.LittleEndian.PutUint64(out[i*8:], w)
	}
	return out
}
