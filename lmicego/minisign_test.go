package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/minisign"
)

// signer signs like the release host: minisign's format over the .sha256
// (prehashed, "ED", minisign's default), with the trusted comment naming
// the file. Its key is made in the test, never the release key; minisign
// (where it is installed) checks what it signs in TestMinisignAgreesWithMinisign.
type signer struct {
	pub  string // the public key's base64 line, as siteKey gives it
	priv ed25519.PrivateKey
	id   [8]byte
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &signer{priv: priv}
	if _, err := rand.Read(s.id[:]); err != nil {
		t.Fatal(err)
	}
	s.pub = base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), s.id[:]...), pub...))
	return s
}

// signAs signs DATA with the algorithm ALG ("ED" prehashed, "Ed" legacy).
func (s *signer) signAs(alg string, data []byte, comment string) []byte {
	message := data
	if alg == "ED" {
		sum := minisign.Blake2b512(data)
		message = sum[:]
	}
	sig := ed25519.Sign(s.priv, message)
	global := ed25519.Sign(s.priv, append(append([]byte{}, sig...), comment...))
	line := base64.StdEncoding.EncodeToString(append(append([]byte(alg), s.id[:]...), sig...))
	return []byte("untrusted comment: signature from a test key\n" + line + "\ntrusted comment: " + comment + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}

func (s *signer) sign(t *testing.T, data []byte, comment string) []byte {
	return s.signAs("ED", data, comment)
}

func TestBlake2b512Vectors(t *testing.T) {
	for in, want := range map[string]string{
		// RFC 7693, Appendix A, and the empty input.
		"abc": "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
		"":    "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
		"The quick brown fox jumps over the lazy dog": "a8add4bdddfd93e4877d2746e62817b116364a1fa7bc148d95090bc7333b3673f82401cf7aa2e4cb1ecd90296e3f14cb5413f8ed77be73045b13914cdcd6a918",
		// Python's hashlib.blake2b(b"a" * n): block boundaries.
		strings.Repeat("a", 128):  "fc6c71f688f43ea7d60817478808f3cac753e61571865c95adbc2d9122c943a76b92c2cb1047ef3fe7bf6e436ec1d0a99a9e5b216780bf7fed9d7ca91d3a8f3b",
		strings.Repeat("a", 129):  "55e6e0eb418149a8af92fd9ddc99254781b2f522a131b4f4d984404b71a00e1167b8124d5dcddd4c6977b299392335d6edd303da6d344d74bbef2d38101b232b",
		strings.Repeat("a", 256):  "0eee13d0c73a2710c5015a8b4be0a16120bb88f826b662951ffe4b3b81441cfdce1f712c58e237dba72a0dad7f9c86b9745ea0b4b3b850ff3a260fb7df9d3e81",
		strings.Repeat("a", 1000): "d6a69459fe93fc6b9537ed4336e5099e0dcca3e97290a412500ed7a0daffb03d80cf3650a20e0591f748e10c3c534945ee83d5f2c9722f1a68d98b8c01af23fd",
	} {
		got := minisign.Blake2b512([]byte(in))
		if hex.EncodeToString(got[:]) != want {
			t.Errorf("blake2b512 of %d bytes: %x", len(in), got)
		}
	}
}

// install.ps1 checks a release's signature in PowerShell itself where the
// PC has no lmice.exe and no minisign.exe yet (a first install), so nothing
// is installed on a checksum alone: the same answers as
// minisignVerify, read by PowerShell, for a good signature, a legacy one refused, and
// for each way one is wrong.
func TestTheInstallLineChecksSignaturesInPowerShell(t *testing.T) {
	t.Parallel()
	s, other := newSigner(t), newSigner(t)
	file := "lmice-2026.11.20-aaaaaaaaaa-windows-x86_64.tar.gz"
	sum := []byte(strings.Repeat("ab", 32) + "  " + file + "\n")
	comment := "lmice release " + file
	good := s.sign(t, sum, comment)
	lines := strings.Split(string(good), "\n")
	changedComment := strings.Join([]string{lines[0], lines[1], "trusted comment: lmice release other.tar.gz", lines[3], ""}, "\n")
	flipped := []byte(lines[1])
	flipped[20] ^= 1
	cases := []struct {
		name, key, sig string
		data           []byte
		want           string
	}{
		{"prehashed", s.pub, string(good), sum, "ok " + comment},
		{"legacy", s.pub, string(s.signAs("Ed", sum, comment)), sum, "refused a legacy"},
		{"another key", s.pub, string(other.sign(t, sum, comment)), sum, "refused signed with another key"},
		{"another file", s.pub, string(good), []byte(strings.Repeat("cd", 32) + "  " + file + "\n"), "refused the signature does not match"},
		{"comment changed", s.pub, changedComment, sum, "refused the trusted comment was changed"},
		{"signature changed", s.pub, strings.Join([]string{lines[0], string(flipped), lines[2], lines[3], ""}, "\n"), sum, "refused"},
		{"not a signature", s.pub, "hello", sum, "refused the signature file is not"},
	}
	var script strings.Builder
	for _, c := range cases {
		fmt.Fprintf(&script, "try { 'ok ' + (Test-Minisign '%s' ([Convert]::FromBase64String('%s')) ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')))) } catch { 'refused ' + $_.Exception.Message }\n",
			c.key, base64.StdEncoding.EncodeToString(c.data), base64.StdEncoding.EncodeToString([]byte(c.sig)))
	}
	// BLAKE2b-512 against the RFC's vector and a block boundary.
	script.WriteString("-join ((Get-Blake2b512 ([Text.Encoding]::ASCII.GetBytes('abc'))) | ForEach-Object { $_.ToString('x2') })\n")
	script.WriteString("-join ((Get-Blake2b512 ([Text.Encoding]::ASCII.GetBytes(('a' * 129)))) | ForEach-Object { $_.ToString('x2') })\n")
	out := strings.Split(strings.TrimSpace(runPs1Section(t, "sigcheck", "", script.String())), "\n")
	if len(out) != len(cases)+2 {
		t.Fatalf("%d answers:\n%s", len(out), strings.Join(out, "\n"))
	}
	for i, c := range cases {
		if got := strings.TrimSpace(out[i]); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	abc, a129 := minisign.Blake2b512([]byte("abc")), minisign.Blake2b512([]byte(strings.Repeat("a", 129)))
	if strings.TrimSpace(out[len(cases)]) != hex.EncodeToString(abc[:]) || strings.TrimSpace(out[len(cases)+1]) != hex.EncodeToString(a129[:]) {
		t.Errorf("BLAKE2b-512 in PowerShell: %s / %s", out[len(cases)], out[len(cases)+1])
	}
}

// Lengths around the 128-byte block, input byte i being i%251, against
// coreutils `b2sum -l 512` run on 2026-11-23:
// python3 -c "import sys; sys.stdout.buffer.write(bytes(i%251 for i in range(N)))" | b2sum -l 512
func TestBlake2b512BlockBoundaries(t *testing.T) {
	for n, want := range map[int]string{
		0:    "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
		1:    "2fa3f686df876995167e7c2e5d74c4c7b6e48f8068fe0e44208344d480f7904c36963e44115fe3eb2a3ac8694c28bcb4f5a0f3276f2e79487d8219057a506e4b",
		127:  "b6292669ccd38d5f01caae96ba272c76a879a45743afa0725d83b9ebb26665b731f1848c52f11972b6644f554c064fa90780dbbbf3a89d4fc31f67df3e5857ef",
		128:  "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115",
		129:  "f59711d44a031d5f97a9413c065d1e614c417ede998590325f49bad2fd444d3e4418be19aec4e11449ac1a57207898bc57d76a1bcf3566292c20c683a5c4648f",
		255:  "fe2c02da499516b0e9fb2dd70c49eb3629039f632e20a880946fb7bc97a7ab09deb7d48774d7f0648141c9d9ede19ae6e0dbf07863a128cf4b00195f0f179f74",
		256:  "93463ac058b6163eb43be3f5bb32b28541498f4e3366f1effe253ad44e1e076e41c3616046027c82a7124f8f4746668ad10b12e8e25a95ac8f3151df01cd5a93",
		257:  "9ca40e2ddee9436dbbd08efc65dbaf4870059f5eb3d76efd20241ae5bf13c60f250b882ea5c564838257a3fc95c496819ace2c6490b55b268535208dfc31822c",
		1024: "8d1090909017add40e749df2d0ebac43273d6fc816bc4ffaf2a6dfabe4206dea13677d2002399e4a38e700d8083db4af8341ee9b3a5147110b6a963a3894e4e2",
	} {
		in := make([]byte, n)
		for i := range in {
			in[i] = byte(i % 251)
		}
		got := minisign.Blake2b512(in)
		if hex.EncodeToString(got[:]) != want {
			t.Errorf("blake2b512 of %d bytes: %x", n, got)
		}
	}
}

// A signature made by the real minisign program (0.11), kept so the check
// runs where minisign is not installed. Made on 2026-11-23 with a throwaway
// key whose secret half was deleted at once:
//
//	minisign -G -W -p k.pub -s k.key
//	printf '%s  %s\n' 000...0 (64 zeros) FILE > f.sha256
//	minisign -S -s k.key -m f.sha256 -t "lmice release FILE" -x f.sha256.minisig
const (
	fixtureFile = "lmice-2026.11.23-fixture-linux-x86_64.tar.gz"
	fixturePub  = "untrusted comment: minisign public key 5A5177A22ABCB03B\nRWQ7sLwqondRWnmHtk+btzYVbzhrCY1mJ/sl7S2AuGA8S6um9jWSICP0\n"
	fixtureSig  = "untrusted comment: signature from minisign secret key\n" +
		"RUQ7sLwqondRWvALygHRpIoPj/WON+REOZagkyLHHtjpflXdMmWCEZl8cq6W2qMYiFc/eFRgt7jtbZIkm+5f/Qxs33KVmZzXEw0=\n" +
		"trusted comment: lmice release " + fixtureFile + "\n" +
		"vZy9x7pchL8XnkvSrGjV9LwymCqRod+wCgcjPLtg4AKu/vzxOcWZD2hYaLj2ddYvCBkkxDqmDocfQAChDpRSAA==\n"
)

func fixtureSum() []byte {
	return []byte(strings.Repeat("0", 64) + "  " + fixtureFile + "\n")
}

func TestMinisignFixture(t *testing.T) {
	if err := releaseSignatureCheck(fixturePub, fixtureFile, fixtureSum(), fixtureSig); err != nil {
		t.Fatalf("minisign's own signature: %v", err)
	}
	sigLines := strings.Split(fixtureSig, "\n")
	raw, err := base64.StdEncoding.DecodeString(sigLines[1])
	if err != nil {
		t.Fatal(err)
	}
	withLine := func(b []byte) string {
		l := append([]string{}, sigLines...)
		l[1] = base64.StdEncoding.EncodeToString(b)
		return strings.Join(l, "\n")
	}
	changed := func(i int, b byte) []byte {
		c := append([]byte{}, raw...)
		c[i] = b
		return c
	}
	bad := map[string]struct {
		sum  []byte
		sig  string
		want string
	}{
		"a tampered checksum":    {[]byte(strings.Repeat("0", 63) + "1  " + fixtureFile + "\n"), fixtureSig, "does not match"},
		"one more byte":          {append(fixtureSum(), ' '), fixtureSig, "does not match"},
		"a tampered comment":     {fixtureSum(), strings.Replace(fixtureSig, "x86_64.tar.gz", "x86_64.tar.gz.", 1), "trusted comment was changed"},
		"another key id":         {fixtureSum(), withLine(changed(2, raw[2]^1)), "another key"},
		"a flipped signature":    {fixtureSum(), withLine(changed(40, raw[40]^1)), "does not match"},
		"marked legacy":          {fixtureSum(), withLine(changed(1, 'd')), "legacy"},
		"an unknown algorithm":   {fixtureSum(), withLine(changed(1, 'X')), "not one minisign makes"},
		"no global signature":    {fixtureSum(), strings.Join(sigLines[:3], "\n"), "not a minisign signature"},
		"a short global":         {fixtureSum(), strings.Replace(fixtureSig, sigLines[3], "AAAA", 1), "not 64 bytes"},
		"no trusted comment tag": {fixtureSum(), strings.Replace(fixtureSig, "\ntrusted comment: ", "\ncomment: ", 1), "no trusted comment"},
	}
	for name, c := range bad {
		if err := releaseSignatureCheck(fixturePub, fixtureFile, c.sum, c.sig); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// FuzzVerify: no input panics minisignVerify, and with the fixture's key
// nothing passes but the fixture's own checksum and trusted comment.
func FuzzVerify(f *testing.F) {
	f.Add(fixtureSum(), fixtureSig)
	f.Add([]byte(""), "")
	f.Add([]byte("x"), "untrusted comment: x\nRUQ=\ntrusted comment: y\nAA==\n")
	f.Fuzz(func(t *testing.T, data []byte, sig string) {
		comment, err := minisign.Verify(fixturePub, data, sig)
		if err != nil {
			return
		}
		if string(data) != string(fixtureSum()) || comment != "lmice release "+fixtureFile {
			t.Fatalf("accepted %q with comment %q", data, comment)
		}
	})
}

func TestReleaseSignatureCheck(t *testing.T) {
	s := newSigner(t)
	file := "lmice-2026.11.20-aaaaaaaaaa-linux-x86_64.tar.gz"
	sum := []byte(strings.Repeat("0", 64) + "  " + file + "\n")
	if err := releaseSignatureCheck(s.pub, file, sum, string(s.signAs("ED", sum, "lmice release "+file))); err != nil {
		t.Fatalf("a good signature: %v", err)
	}
	// minisign's legacy form ("Ed", the file signed as is) is refused even
	// when the signature itself is good.
	if err := releaseSignatureCheck(s.pub, file, sum, string(s.signAs("Ed", sum, "lmice release "+file))); err == nil || !strings.Contains(err.Error(), "legacy") {
		t.Fatalf("a legacy signature: %v", err)
	}
	good := string(s.sign(t, sum, "lmice release "+file))
	other := newSigner(t)
	bad := map[string]struct {
		key, sig string
		sum      []byte
		want     string
	}{
		"no signature":       {s.pub, "", sum, "not a minisign signature"},
		"garbage":            {s.pub, "untrusted comment: x\nnot base64!\ntrusted comment: y\nAA==\n", sum, "not a minisign signature"},
		"another key":        {s.pub, string(other.sign(t, sum, "lmice release "+file)), sum, "another key"},
		"another key's id":   {other.pub, good, sum, "another key"},
		"a changed checksum": {s.pub, good, []byte(strings.Repeat("1", 64) + "  " + file + "\n"), "does not match"},
		"another file":       {s.pub, string(s.sign(t, sum, "lmice release other.tar.gz")), sum, "is for"},
		"a changed comment":  {s.pub, strings.Replace(good, "lmice release ", "lmice release evil ", 1), sum, "trusted comment was changed"},
		"no key":             {"", good, sum, "not a minisign Ed25519 key"},
	}
	for name, c := range bad {
		err := releaseSignatureCheck(c.key, file, c.sum, c.sig)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A signature with the same key id but another key's Ed25519 key.
	forged := newSigner(t)
	forged.id = s.id
	if err := releaseSignatureCheck(s.pub, file, sum, string(forged.sign(t, sum, "lmice release "+file))); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("a forged key id: %v", err)
	}
}

// checkRelease refuses an unsigned or wrongly signed build whether or not
// minisign is installed.
func TestCheckReleaseFailsClosedWithoutMinisign(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := newSigner(t)
	old := siteKey
	siteKey = func() string { return s.pub }
	t.Cleanup(func() { siteKey = old })
	dir := t.TempDir()
	file := "lmice-2026.11.20-aaaaaaaaaa-linux-x86_64.tar.gz"
	archive := []byte("archive")
	h := sha256.Sum256(archive)
	sum := []byte(hex.EncodeToString(h[:]) + "  " + file + "\n")
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(file, archive)
	write(file+".sha256", sum)
	write(file+".sha256.minisig", s.sign(t, sum, "lmice release "+file))
	if err := checkRelease(dir, "lmice", file); err != nil {
		t.Fatalf("a good build: %v", err)
	}
	write(file+".sha256.minisig", newSigner(t).sign(t, sum, "lmice release "+file))
	if err := checkRelease(dir, "lmice", file); err == nil || !strings.Contains(err.Error(), "not the release key's") {
		t.Fatalf("another key: %v", err)
	}
	write(file+".sha256.minisig", s.sign(t, sum, "lmice release other.tar.gz"))
	if err := checkRelease(dir, "lmice", file); err == nil || !strings.Contains(err.Error(), "for another file") {
		t.Fatalf("another file: %v", err)
	}
	write(file+".sha256.minisig", []byte("untrusted comment: none\nRWQ=\ntrusted comment: lmice release "+file+"\nAA==\n"))
	if err := checkRelease(dir, "lmice", file); err == nil {
		t.Fatal("a made-up signature passed")
	}
	_ = os.Remove(filepath.Join(dir, file+".sha256.minisig"))
	if err := checkRelease(dir, "lmice", file); err == nil || !strings.Contains(err.Error(), "is not signed") {
		t.Fatalf("no signature: %v", err)
	}
}

// What this signs, minisign itself accepts, and what minisign signs, this
// accepts (where minisign is installed; keys made in the test).
func TestMinisignAgreesWithMinisign(t *testing.T) {
	if _, err := exec.LookPath("minisign"); err != nil {
		t.Skip("no minisign here")
	}
	dir := t.TempDir()
	data := []byte(strings.Repeat("x", 300))
	_ = os.WriteFile(filepath.Join(dir, "data"), data, 0o644)
	s := newSigner(t)
	_ = os.WriteFile(filepath.Join(dir, "data.minisig"), s.sign(t, data, "lmice release data"), 0o644)
	if out, err := exec.Command("minisign", "-V", "-P", s.pub, "-m", filepath.Join(dir, "data")).CombinedOutput(); err != nil {
		t.Fatalf("minisign refused ours: %v %s", err, out)
	}
	if out, err := exec.Command("minisign", "-G", "-W", "-p", filepath.Join(dir, "k.pub"), "-s", filepath.Join(dir, "k.key")).CombinedOutput(); err != nil {
		t.Fatalf("minisign -G: %v %s", err, out)
	}
	cmd := exec.Command("minisign", "-S", "-s", filepath.Join(dir, "k.key"), "-m", filepath.Join(dir, "data"), "-t", "lmice release data", "-x", filepath.Join(dir, "m.minisig"))
	cmd.Stdin = strings.NewReader("")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("minisign -S: %v %s", err, out)
	}
	pub, _ := os.ReadFile(filepath.Join(dir, "k.pub"))
	sig, _ := os.ReadFile(filepath.Join(dir, "m.minisig"))
	if c, err := minisign.Verify(string(pub), data, string(sig)); err != nil || c != "lmice release data" {
		t.Fatalf("minisign's signature: %q %v", c, err)
	}
	if _, err := minisign.Verify(string(pub), append(data, 'y'), string(sig)); err == nil {
		t.Fatal("minisign's signature over other data passed")
	}
}
