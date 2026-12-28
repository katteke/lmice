package main

// Secrets lmice never passes back. Output that lmice brings from another
// machine or a file (fleet exec, windows run, an MCP tool's answer) goes to
// whoever runs lmice: a person, a script or an AI agent, whose log keeps
// it. A private key printed there is a key to rotate, however the command
// was phrased (a grep that left a bare .key file whole printed one). So
// every secret that is unambiguous by its shape is replaced before the
// output leaves lmice, by
//
//	[secret withheld by lmice: KIND, sha256 FIRST8]
//
// FIRST8 being the first 8 hex digits of the secret's SHA-256, enough to
// tell two keys apart and nothing to rebuild one from. The exit code stays
// the command's own. A key is moved with cp or mv and used through lmice
// vault; none needs printing. This file is the one owner of the patterns
// but an age identity's (internal/agefile, SecretLine): setupwindows.go asks
// holdsSecret, secretsscan.go secretSpans.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"regexp"
	"sort"
	"strings"
)

// withheldMark starts every placeholder; a value that starts with it is
// one already withheld, so withholding twice counts nothing new.
const withheldMark = "[secret withheld by lmice: "

var (
	// pemBegin and pemEnd frame a PEM or OpenSSH private key (RSA, EC,
	// OPENSSH, ENCRYPTED, PKCS#8) and a PGP private key block.
	pemBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----`)
	pemEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----`)
	// pemBody is a line inside a PEM block: base64, a header (Proc-Type:,
	// DEK-Info:, PGP's Version: and Comment:) or blank.
	pemBody = regexp.MustCompile(`^(?:[A-Za-z0-9+/=]*|(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset): .*)\r?$`)
)

// secretValue is a pattern whose first group is the secret, the rest of
// the match kept as it was. A token is a provider's prefixed format: one
// whose part after the prefix is a stand-in (fewer than 6 different
// characters, or EXAMPLE) is no secret, as the push check reads it.
type secretValue struct {
	kind  string
	re    *regexp.Regexp
	token bool
}

var secretValues = []secretValue{
	// A real identity's part after the 1 is 58 characters (X25519) or far
	// more (post-quantum): a shorter one is a name in a comment or a
	// test's stand-in (AGE-SECRET-KEY-PQ-1X), no key.
	{"age secret key", regexp.MustCompile(`((?i)AGE-SECRET-KEY-(?:[A-Z0-9]+-)*1[A-Z0-9]{50,})`), false},
	// WireGuard's configuration (wg-quick, wg showconf), any case or
	// spacing; PublicKey lines are not secrets and pass.
	{"WireGuard private key", regexp.MustCompile(`(?im)^[ \t]*PrivateKey[ \t]*=[ \t]*(\S[^\r\n]*?)[ \t]*\r?$`), false},
	{"WireGuard preshared key", regexp.MustCompile(`(?im)^[ \t]*PresharedKey[ \t]*=[ \t]*(\S[^\r\n]*?)[ \t]*\r?$`), false},
	// wg show with its keys shown.
	{"WireGuard private key", regexp.MustCompile(`(?im)^[ \t]*private key:[ \t]*([A-Za-z0-9+/]{43}=)`), false},
	{"WireGuard preshared key", regexp.MustCompile(`(?im)^[ \t]*preshared key:[ \t]*([A-Za-z0-9+/]{43}=)`), false},
	// A line that is only a 32-byte key in base64, as wg genkey writes a
	// private key and a .key file holds one: its shape does not say
	// private or public, so it is withheld either way.
	{"WireGuard key", regexp.MustCompile(`(?m)^[ \t]*([A-Za-z0-9+/]{43}=)[ \t]*\r?$`), false},
	// Providers' tokens: the formats the push check refuses (the git
	// integration's own list, which reads a push where lmice is not); a format added
	// there is added here. Each has its documented prefix, length and
	// alphabet, between word boundaries.
	{"Supabase access token", regexp.MustCompile(`\b(sbp_[0-9a-f]{40})\b`), true},
	{"Supabase secret key", regexp.MustCompile(`\b(sb_secret_[A-Za-z0-9_-]{20,})`), true},
	{"GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,})\b`), true},
	{"GitHub token", regexp.MustCompile(`\b(github_pat_[A-Za-z0-9_]{60,})\b`), true},
	{"Anthropic key", regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9_-]{20,})`), true},
	{"OpenAI key", regexp.MustCompile(`\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})`), true},
	{"OpenAI key", regexp.MustCompile(`\b(sk-[A-Za-z0-9]{48})\b`), true},
	{"AWS access key id", regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`), true},
	{"Google API key", regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})`), true},
	{"Stripe live key", regexp.MustCompile(`\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b`), true},
	{"Slack token", regexp.MustCompile(`\b(xox[abpr]-[0-9]+-[0-9A-Za-z-]{10,})`), true},
	{"Hugging Face token", regexp.MustCompile(`\b(hf_[A-Za-z]{34})\b`), true},
}

// tokenStandIn: a token's part after its prefix is a stand-in, as
// documentation writes one ("xxxx...", "0000...", EXAMPLE), the push
// check's rule.
func tokenStandIn(value string) bool {
	body := value
	if i := strings.LastIndexAny(value[:min(len(value), 12)], "_-"); i >= 0 {
		body = value[i+1:]
	}
	if strings.Contains(strings.ToLower(body), "example") {
		return true
	}
	distinct := map[byte]bool{}
	for i := 0; i < len(body); i++ {
		distinct[body[i]] = true
	}
	return len(distinct) < 6
}

// secretSpan is where a secret is in a text, and what kind it looks like.
type secretSpan struct {
	Kind       string
	Start, End int
}

// secretSpans are the secrets withholdSecrets would replace in text, in
// order, each with its place: for a reader that says where a secret is
// (lmice secrets) and never what it is.
func secretSpans(text string) []secretSpan {
	var out []secretSpan
	for from := 0; ; {
		loc := pemBegin.FindStringIndex(text[from:])
		if loc == nil {
			break
		}
		start := from + loc[0]
		end := max(pemSpanEnd(text, from+loc[1]), from+loc[1])
		out = append(out, secretSpan{"private key", start, end})
		from = end
	}
	for _, v := range secretValues {
		for _, m := range v.re.FindAllStringSubmatchIndex(text, -1) {
			if v.token && tokenStandIn(text[m[2]:m[3]]) {
				continue
			}
			out = append(out, secretSpan{v.kind, m[2], m[3]})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// withheld is the placeholder for one secret.
func withheld(kind, secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return fmt.Sprintf("%s%s, sha256 %s]", withheldMark, kind, hex.EncodeToString(sum[:4]))
}

// withholdSecrets is text with every secret replaced by its placeholder,
// and how many were replaced.
func withholdSecrets(text string) (string, int) {
	text, n := withholdPEM(text)
	for _, v := range secretValues {
		if !v.re.MatchString(text) {
			continue
		}
		var b strings.Builder
		last := 0
		for _, m := range v.re.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[2], m[3]
			secret := text[start:end]
			if strings.HasPrefix(secret, withheldMark) || v.token && tokenStandIn(secret) {
				continue
			}
			b.WriteString(text[last:start])
			b.WriteString(withheld(v.kind, secret))
			last = end
			n++
		}
		b.WriteString(text[last:])
		text = b.String()
	}
	return text, n
}

// holdsSecret: text holds a secret withholdSecrets would replace.
func holdsSecret(text string) bool {
	_, n := withholdSecrets(text)
	return n > 0
}

// withholdPEM replaces each private key block, BEGIN through END. A block
// cut short (the head of a key file) ends at its last line that looks like
// one: base64, a header or blank.
func withholdPEM(text string) (string, int) {
	n := 0
	var b strings.Builder
	for {
		loc := pemBegin.FindStringIndex(text)
		if loc == nil {
			break
		}
		end := pemSpanEnd(text, loc[1])
		b.WriteString(text[:loc[0]])
		b.WriteString(withheld("private key", text[loc[0]:end]))
		text = text[end:]
		n++
	}
	if n == 0 {
		return text, 0
	}
	b.WriteString(text)
	return b.String(), n
}

// pemSpanEnd is where the block whose BEGIN marker ends at from ends: after
// its END marker, else after its last body line (the newline after it
// left in place).
func pemSpanEnd(text string, from int) int {
	// The rest of the BEGIN line is the block's, wherever its END is.
	lineEnd := strings.IndexByte(text[from:], '\n')
	if lineEnd < 0 {
		lineEnd = len(text) - from
	}
	if m := pemEnd.FindStringIndex(text[from : from+lineEnd]); m != nil {
		return from + m[1]
	}
	end := from + lineEnd
	for end < len(text) {
		next := end + 1
		stop := strings.IndexByte(text[next:], '\n')
		if stop < 0 {
			stop = len(text) - next
		}
		line := text[next : next+stop]
		if m := pemEnd.FindStringIndex(line); m != nil {
			return next + m[1]
		}
		if !pemBody.MatchString(line) {
			break
		}
		end = next + stop
	}
	// Blank lines before the text that follows are that text's.
	return max(from, len(strings.TrimRight(text[:end], "\r\n")))
}

// withholdOutput is a command's output with its secrets withheld: a JSON
// document (lmice's -o json) has each of its strings read, so a line in a
// value is a line; any other output is read as text.
func withholdOutput(text string) (string, int) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var doc any
		if dec.Decode(&doc) == nil && !dec.More() {
			n := 0
			doc = withholdJSON(doc, &n)
			if n == 0 {
				return text, 0
			}
			var b bytes.Buffer
			if cli.WriteJSON(&b, doc) == nil {
				return b.String(), n
			}
		}
	}
	return withholdSecrets(text)
}

// withholdJSON withholds the secrets in every string of a decoded document.
func withholdJSON(v any, n *int) any {
	switch v := v.(type) {
	case string:
		text, k := withholdSecrets(v)
		*n += k
		return text
	case []any:
		for i := range v {
			v[i] = withholdJSON(v[i], n)
		}
	case map[string]any:
		for key := range v {
			v[key] = withholdJSON(v[key], n)
		}
	}
	return v
}

// withheldNote is the line lmice writes on stderr once when it withheld n
// secrets from an output.
func withheldNote(n int) string {
	return fmt.Sprintf("lmice withheld %d secret(s) from this output; handle secrets unseen: move a key with cp or mv, use one through lmice vault (docs/security-model.md)", n)
}

// noteWithheld writes withheldNote to w when n is not 0.
func noteWithheld(w io.Writer, n int) {
	if n > 0 {
		fmt.Fprintln(w, withheldNote(n))
	}
}

// secretFilter passes a stream on with its secrets withheld, a line at a
// time: a line is written once it is whole, and a private key block is
// held from its BEGIN line until its END (or its last body line), so a key
// split over several reads is still caught. Close writes what is left.
type secretFilter struct {
	out  io.Writer
	held []byte
	// inPEM: held has a BEGIN line whose block has not ended yet.
	inPEM bool
	// dropping: a block withheld at heldLimit goes on; its lines are
	// dropped up to its END.
	dropping bool
	// Withheld counts the secrets withheld so far.
	Withheld int
}

// heldLimit is the most a held key block grows to before it is withheld
// whole and the rest of it dropped up to its END.
const heldLimit = 1 << 20

// newSecretFilter is a secretFilter writing to out.
func newSecretFilter(out io.Writer) *secretFilter { return &secretFilter{out: out} }

func (f *secretFilter) Write(p []byte) (int, error) {
	f.held = append(f.held, p...)
	start := 0
	if f.inPEM {
		// Lines already held were read when they came.
		start = bytes.LastIndexByte(f.held[:len(f.held)-len(p)], '\n') + 1
	}
	for {
		nl := bytes.IndexByte(f.held[start:], '\n')
		if nl < 0 {
			break
		}
		line := string(f.held[start : start+nl])
		start += nl + 1
		if f.dropping {
			// The rest of a block withheld at heldLimit.
			f.held, start = f.held[start:], 0
			if pemEnd.MatchString(line) || pemBody.MatchString(line) {
				f.dropping = !pemEnd.MatchString(line)
				continue
			}
			f.dropping = false
			if err := f.flush([]byte(line + "\n")); err != nil {
				return len(p), err
			}
			continue
		}
		switch {
		case f.inPEM && pemEnd.MatchString(line):
			f.inPEM = false
		case f.inPEM && !pemBody.MatchString(line):
			f.inPEM = false
		case !f.inPEM:
			if loc := pemBegin.FindStringIndex(line); loc != nil && !pemEnd.MatchString(line[loc[1]:]) {
				f.inPEM = true
			}
		}
		if !f.inPEM {
			if err := f.flush(f.held[:start]); err != nil {
				return len(p), err
			}
			f.held = f.held[start:]
			start = 0
		}
	}
	if f.inPEM && len(f.held) > heldLimit {
		// No key is this long: what is held is withheld whole, as a
		// block cut short, and the rest dropped up to its END.
		f.inPEM, f.dropping = false, true
		if err := f.flush(f.held); err != nil {
			return len(p), err
		}
		f.held = nil
	}
	return len(p), nil
}

// flush writes b with its secrets withheld.
func (f *secretFilter) flush(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	text, n := withholdSecrets(string(b))
	f.Withheld += n
	_, err := io.WriteString(f.out, text)
	return err
}

// Close writes what is still held, a line not ended and a block cut short
// included.
func (f *secretFilter) Close() error {
	err := f.flush(f.held)
	f.held, f.inPEM, f.dropping = nil, false, false
	return err
}
