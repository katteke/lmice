package vault

// lmice vault add and target on Linux, as vault.rs did them: a secret's
// value read from the terminal without echo, from stdin, or as JSON from
// stdin (the GUI's form, read as serde_json read it, its errors too),
// sealed to the vault's key and the backup key, the old one kept; and the
// places a secret is copied to. add --from DEVICE:PATH stays the Rust
// part's (it reads a file as root on a fleet device).

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"linuxmice/lmicego/internal/agefile"
)

// ---------------------------------------------------------------- TOML as serde wrote it

// rustTOMLString is a string as the toml crate (toml_writer's
// as_default) wrote it: plain "..." when it can be, else '...', else
// """...""" or ”'...”' over lines, else escaped.
func rustTOMLString(s string) string {
	var maxSingle, maxDouble, single, double int
	var escape, codes, newline bool
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\'' {
			single++
			maxSingle = max(maxSingle, single)
		} else {
			single = 0
		}
		if b == '"' {
			double++
			maxDouble = max(maxDouble, double)
		} else {
			double = 0
		}
		switch {
		case b == '\\':
			escape = true
		case b == '\t':
		case b == '\n':
			newline = true
		case b <= 0x1f || b == 0x7f:
			codes = true
		}
	}
	switch {
	case !codes && !escape && maxDouble == 0 && !newline:
		return tomlWritten(s, `"`, true, false)
	case !codes && maxSingle == 0 && !newline:
		return tomlWritten(s, `'`, false, false)
	case !codes && !escape && maxDouble <= 2:
		return tomlWritten(s, `"""`, true, newline)
	case !codes && maxSingle <= 2:
		return tomlWritten(s, `'''`, false, newline)
	case newline:
		return tomlWritten(s, `"""`, true, true)
	}
	return tomlWritten(s, `"`, true, false)
}

// tomlWritten is toml_writer's write_toml_value.
func tomlWritten(s, delimiter string, escaped, newline bool) string {
	ml := len(delimiter) == 3
	var b strings.Builder
	b.WriteString(delimiter)
	if newline && ml {
		b.WriteString("\n")
	}
	if !escaped {
		b.WriteString(s)
		b.WriteString(delimiter)
		return b.String()
	}
	maxDouble := 0
	if ml {
		maxDouble = 2
	}
	doubles := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			doubles++
			if doubles > maxDouble {
				b.WriteString(`\"`)
				// toml_writer starts its count again after an escape.
				doubles = 0
				continue
			}
		} else {
			doubles = 0
		}
		switch {
		case c == 0x8:
			b.WriteString(`\b`)
		case c == 0x9:
			b.WriteString(`\t`)
		case c == 0xa && !ml:
			b.WriteString(`\n`)
		case c == 0xc:
			b.WriteString(`\f`)
		case c == 0xd:
			b.WriteString(`\r`)
		case c == '\\':
			b.WriteString(`\\`)
		case c != 0xa && (c <= 0x1f || c == 0x7f):
			fmt.Fprintf(&b, `\u%04X`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString(delimiter)
	return b.String()
}

// rustTOMLList is a list of strings as the toml crate wrote it.
func rustTOMLList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = rustTOMLString(s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// rustPayloadTOML is a secret's sealed part as serde's toml wrote
// vault.rs's Payload: vault, name and sites only when set.
func rustPayloadTOML(p Payload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "password = %s\ntotp = %s\nnote = %s\n", rustTOMLString(p.Password), rustTOMLString(p.TOTP), rustTOMLString(p.Note))
	if p.Vault != "" {
		fmt.Fprintf(&b, "vault = %s\n", rustTOMLString(p.Vault))
	}
	if p.Name != "" {
		fmt.Fprintf(&b, "name = %s\n", rustTOMLString(p.Name))
	}
	if len(p.Sites) > 0 {
		fmt.Fprintf(&b, "sites = %s\n", rustTOMLList(p.Sites))
	}
	return b.String()
}

// ---------------------------------------------------------------- the payload as serde_json read it

// payloadFields are Payload's fields, in its order.
var payloadFields = []string{"password", "totp", "note", "vault", "name", "sites"}

// serdeReader reads JSON as serde_json read it into vault.rs's Payload
// (deny_unknown_fields, every field defaulted), each error in its words
// and at its line and column (bytes).
type serdeReader struct {
	in   string
	at   int
	line int
	col  int
}

type serdeError struct {
	msg       string
	line, col int
}

func (e serdeError) Error() string {
	return fmt.Sprintf("%s at line %d column %d", e.msg, e.line, e.col)
}

func (r *serdeReader) fail(msg string) error { return serdeError{msg, r.line, r.col} }

// failNext is an error at the next byte, which is not taken.
func (r *serdeReader) failNext(msg string) error {
	if r.at < len(r.in) && r.in[r.at] == '\n' {
		return serdeError{msg, r.line + 1, 0}
	}
	return serdeError{msg, r.line, r.col + 1}
}

func (r *serdeReader) take() byte {
	c := r.in[r.at]
	r.at++
	if c == '\n' {
		r.line++
		r.col = 0
	} else {
		r.col++
	}
	return c
}

func (r *serdeReader) blank() {
	for r.at < len(r.in) && strings.IndexByte(" \t\n\r", r.in[r.at]) >= 0 {
		r.take()
	}
}

func (r *serdeReader) peek() (byte, bool) {
	if r.at < len(r.in) {
		return r.in[r.at], true
	}
	return 0, false
}

// str reads a string after its opening quote.
func (r *serdeReader) str() (string, error) {
	var b strings.Builder
	for {
		if r.at >= len(r.in) {
			return "", r.fail("EOF while parsing a string")
		}
		c := r.take()
		switch {
		case c == '"':
			return b.String(), nil
		case c == '\\':
			if r.at >= len(r.in) {
				return "", r.fail("EOF while parsing a string")
			}
			e := r.take()
			switch e {
			case '"', '\\', '/':
				b.WriteByte(e)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				n, err := r.hex4()
				if err != nil {
					return "", err
				}
				if n >= 0xD800 && n < 0xDC00 {
					// A surrogate pair: its second half must follow.
					if r.at+1 < len(r.in) && r.in[r.at] == '\\' && r.in[r.at+1] == 'u' {
						r.take()
						r.take()
						low, err := r.hex4()
						if err != nil {
							return "", err
						}
						if low < 0xDC00 || low > 0xDFFF {
							return "", r.fail("lone leading surrogate in hex escape")
						}
						n = 0x10000 + (n-0xD800)<<10 + (low - 0xDC00)
					} else {
						return "", r.fail("lone leading surrogate in hex escape")
					}
				} else if n >= 0xDC00 && n <= 0xDFFF {
					return "", r.fail("lone leading surrogate in hex escape")
				}
				b.WriteRune(rune(n))
			default:
				return "", r.fail("invalid escape")
			}
		case c < 0x20:
			return "", r.fail("control character (\\u0000-\\u001F) found while parsing a string")
		default:
			b.WriteByte(c)
		}
	}
}

func (r *serdeReader) hex4() (int, error) {
	n := 0
	for range 4 {
		if r.at >= len(r.in) {
			return 0, r.fail("EOF while parsing a string")
		}
		c := r.take()
		d := strings.IndexByte("0123456789abcdef", byte(unicode.ToLower(rune(c))))
		if d < 0 {
			return 0, r.fail("invalid escape")
		}
		n = n*16 + d
	}
	return n, nil
}

// other reads a value that is not what was expected, for the error that
// names it: its kind as serde's Unexpected says it, and where.
func (r *serdeReader) other(expected string) error {
	c, ok := r.peek()
	if !ok {
		return r.fail("EOF while parsing a value")
	}
	switch {
	case c == '[':
		return r.fail("invalid type: sequence, expected " + expected)
	case c == '{':
		return r.fail("invalid type: map, expected " + expected)
	case c == '"':
		r.take()
		s, err := r.str()
		if err != nil {
			return err
		}
		return r.fail(fmt.Sprintf("invalid type: string %s, expected %s", rustDebugString(s), expected))
	case c == 'n', c == 't', c == 'f':
		for _, word := range []string{"null", "true", "false"} {
			if strings.HasPrefix(r.in[r.at:], word) {
				for range word {
					r.take()
				}
				if word == "null" {
					return r.fail("invalid type: null, expected " + expected)
				}
				return r.fail(fmt.Sprintf("invalid type: boolean `%s`, expected %s", word, expected))
			}
		}
		return r.word()
	case c == '-' || c >= '0' && c <= '9':
		start := r.at
		for r.at < len(r.in) && strings.IndexByte("+-.eE0123456789", r.in[r.at]) >= 0 {
			r.take()
		}
		text := r.in[start:r.at]
		if i, err := strconv.ParseUint(text, 10, 64); err == nil {
			return r.fail(fmt.Sprintf("invalid type: integer `%d`, expected %s", i, expected))
		}
		if i, err := strconv.ParseInt(text, 10, 64); err == nil {
			return r.fail(fmt.Sprintf("invalid type: integer `%d`, expected %s", i, expected))
		}
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return r.fail("invalid number")
		}
		shown := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.ContainsAny(shown, ".eEIN") {
			shown += ".0"
		}
		return r.fail(fmt.Sprintf("invalid type: floating point `%s`, expected %s", shown, expected))
	}
	return r.word()
}

// word is serde_json's error for a value that is none: a misspelt word.
func (r *serdeReader) word() error {
	r.take()
	return r.fail("expected value")
}

// field reads one field's value: a string, or for sites a list of them.
func (r *serdeReader) field(name string, p *Payload) error {
	r.blank()
	if name == "sites" {
		c, ok := r.peek()
		if !ok || c != '[' {
			return r.other("a sequence")
		}
		r.take()
		sites := []string{}
		for first := true; ; first = false {
			r.blank()
			c, ok := r.peek()
			if !ok {
				return r.fail("EOF while parsing a list")
			}
			if c == ']' {
				r.take()
				p.Sites = sites
				return nil
			}
			if !first {
				if c != ',' {
					return r.failNext("expected `,` or `]`")
				}
				r.take()
				r.blank()
				if c, ok := r.peek(); ok && c == ']' {
					return r.failNext("trailing comma")
				}
			}
			r.blank()
			s, err := r.string("a string")
			if err != nil {
				return err
			}
			sites = append(sites, s)
		}
	}
	s, err := r.string("a string")
	if err != nil {
		return err
	}
	switch name {
	case "password":
		p.Password = s
	case "totp":
		p.TOTP = s
	case "note":
		p.Note = s
	case "vault":
		p.Vault = s
	case "name":
		p.Name = s
	}
	return nil
}

func (r *serdeReader) string(expected string) (string, error) {
	if c, ok := r.peek(); ok && c == '"' {
		r.take()
		return r.str()
	}
	return "", r.other(expected)
}

// readPayloadJSON is serde_json::from_str::<Payload>: an object of its
// fields, or a list of them in order.
func readPayloadJSON(text string) (Payload, error) {
	r := &serdeReader{in: text, line: 1}
	var p Payload
	r.blank()
	c, ok := r.peek()
	switch {
	case !ok:
		return p, r.fail("EOF while parsing a value")
	case c == '{':
		r.take()
		seen := map[string]bool{}
		for first := true; ; first = false {
			r.blank()
			c, ok := r.peek()
			if !ok {
				return p, r.fail("EOF while parsing an object")
			}
			if c == '}' {
				r.take()
				break
			}
			if !first {
				if c != ',' {
					return p, r.failNext("expected `,` or `}`")
				}
				r.take()
				r.blank()
				c, ok = r.peek()
				if !ok {
					return p, r.fail("EOF while parsing a value")
				}
				if c == '}' {
					return p, r.failNext("trailing comma")
				}
			}
			if c != '"' {
				return p, r.failNext("key must be a string")
			}
			r.take()
			key, err := r.str()
			if err != nil {
				return p, err
			}
			if !slices.Contains(payloadFields, key) {
				return p, r.fail(fmt.Sprintf("unknown field `%s`, expected one of `password`, `totp`, `note`, `vault`, `name`, `sites`", key))
			}
			if seen[key] {
				return p, r.fail(fmt.Sprintf("duplicate field `%s`", key))
			}
			seen[key] = true
			r.blank()
			c, ok = r.peek()
			if !ok {
				return p, r.fail("EOF while parsing an object")
			}
			if c != ':' {
				return p, r.failNext("expected `:`")
			}
			r.take()
			if err := r.field(key, &p); err != nil {
				return p, err
			}
		}
	case c == '[':
		r.take()
		for i := 0; ; i++ {
			r.blank()
			c, ok := r.peek()
			if !ok {
				return p, r.fail("EOF while parsing a list")
			}
			if c == ']' {
				r.take()
				break
			}
			if i > 0 {
				if c != ',' {
					return p, r.failNext("expected `,` or `]`")
				}
				r.take()
				r.blank()
				if c, ok := r.peek(); ok && c == ']' {
					return p, r.failNext("trailing comma")
				}
			}
			if i >= len(payloadFields) {
				return p, r.failNext("trailing characters")
			}
			if err := r.field(payloadFields[i], &p); err != nil {
				return p, err
			}
		}
	default:
		return p, r.other("struct Payload")
	}
	r.blank()
	if r.at < len(r.in) {
		return p, r.failNext("trailing characters")
	}
	return p, nil
}

// rustDebugString is a string as Rust's {:?} wrote it.
func rustDebugString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range s {
		switch {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&b, `\u{%x}`, c)
		default:
			b.WriteRune(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ---------------------------------------------------------------- add

// fromLimit is the most add reads from stdin: a secret, not a file.
const fromLimit = 64 * 1024

// readPayload is vault.rs's read_payload: JSON from stdin (the GUI's
// form), else a secret from the terminal without echo, else stdin
// without its trailing new lines.
func (u *use) readPayload(json bool, prompt string) (Payload, error) {
	read := func() (string, error) {
		raw, err := io.ReadAll(io.LimitReader(u.in, fromLimit))
		if err != nil {
			return "", err
		}
		defer Wipe(raw)
		if !utf8.Valid(raw) {
			return "", errors.New("stream did not contain valid UTF-8")
		}
		return string(raw), nil
	}
	if json {
		text, err := read()
		if err != nil {
			return Payload{}, err
		}
		p, err := readPayloadJSON(text)
		if err != nil {
			return Payload{}, fmt.Errorf("the payload JSON: %w", err)
		}
		return p, nil
	}
	var value string
	if stdinTerminal() {
		fmt.Fprint(os.Stderr, prompt)
		stty := func(arg string) {
			cmd := exec.Command("stty", arg)
			cmd.Stdin = os.Stdin
			_ = cmd.Run()
		}
		stty("-echo")
		line, err := u.in.ReadString('\n')
		stty("echo")
		fmt.Fprintln(os.Stderr)
		if err != nil && line == "" {
			return Payload{}, err
		}
		value = line
	} else {
		text, err := read()
		if err != nil {
			return Payload{}, err
		}
		value = text
	}
	return Payload{Password: strings.TrimRight(value, "\n\r")}, nil
}

// add is `lmice vault add VAULT/NAME [--user U] [--domain D]...
// [--stdin json]`. Replacing a stored secret is the owner's: an agent's
// could point it at a site of its own.
func (u *use) add(spec, user string, domains []string, json bool) (string, error) {
	v, name, _, err := linuxSpec(spec)
	if err != nil {
		return "", err
	}
	for _, d := range domains {
		if !rustPlain(d) || !strings.Contains(d, ".") {
			return "", errors.New("sites are plain host names, e.g. github.com")
		}
	}
	if strings.ContainsFunc(user, unicode.IsControl) || len(user) > 200 {
		return "", errors.New("the user name is one line")
	}
	secret, _ := Files(v, name)
	exists := fileExists(secret)
	question := fmt.Sprintf("Add %s/%s to the %s vault?", v, name, v)
	if exists {
		if err := ownerOnly("replacing a stored secret"); err != nil {
			return "", err
		}
		question = fmt.Sprintf("Replace the secret %s/%s? The old one is kept.", v, name)
	}
	if err := u.approved(question); err != nil {
		return "", err
	}
	existingUser := ""
	if exists {
		existingUser = ReadMeta(v, name).User
	}
	p, err := u.readPayload(json, vaultAddPrompt(user, existingUser))
	if err != nil {
		return "", err
	}
	defer func() { p.Password, p.TOTP, p.Note = "", "", "" }()
	if err := storeAdded(v, name, Meta{User: user, Domains: domains}, p); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s/%s is in the %s vault", v, name, v), nil
}

// rustPlain is vault.rs's plain: a name of letters, digits, . _ -, not
// starting with a dot, at most 64 bytes.
func rustPlain(word string) bool {
	if word == "" || len(word) > 64 || strings.HasPrefix(word, ".") {
		return false
	}
	return !strings.ContainsFunc(word, func(r rune) bool {
		return !(r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._-", r)))
	})
}

// storeAdded stores an added secret: over a stored one a blank field keeps
// what is stored, and so do its targets, its ask and its date added.
func storeAdded(v, name string, m Meta, p Payload) error {
	unlock, err := vaultLock(v)
	if err != nil {
		return err
	}
	defer unlock()
	secret, _ := Files(v, name)
	if fileExists(secret) {
		stored, err := linuxDecrypt(v, name)
		if err != nil {
			return err
		}
		if p.Password == "" {
			p.Password = stored.Password
		}
		if p.TOTP == "" {
			p.TOTP = stored.TOTP
		}
		if p.Note == "" {
			p.Note = stored.Note
		}
		stored.Password, stored.TOTP, stored.Note = "", "", ""
	}
	if p.Password == "" && p.Note == "" {
		return errors.New("no password or note given")
	}
	if strings.TrimSpace(p.TOTP) != "" {
		if _, err := linuxTOTP(p.TOTP); err != nil {
			return fmt.Errorf("the one-time code secret: %w", err)
		}
	}
	old := ReadMeta(v, name)
	if m.Domains == nil {
		m.Domains = []string{}
	}
	if len(m.Targets) == 0 {
		m.Targets = old.Targets
	}
	m.Ask = m.Ask || old.Ask
	m.HasTOTP = strings.TrimSpace(p.TOTP) != ""
	today := time.Now().Format("2006-01-02")
	m.Added = old.Added
	if m.Added == "" {
		m.Added = today
	}
	m.Changed = today
	if m.Kind == "" {
		switch {
		case m.User != "":
			m.Kind = "login"
		case p.Password == "":
			m.Kind = "note"
		default:
			m.Kind = "token"
		}
	}
	return linuxStore(v, name, p, m)
}

// linuxRecipient is a vault's own public key (vault_key.rs's
// own_recipient): its .pub beside the key (a protected vault's), else the
// key's public half.
func linuxRecipient(v string) (string, error) {
	if raw, err := os.ReadFile(PubPath(v)); err == nil {
		if r, ok := agefile.RecipientText(raw); ok {
			return r, nil
		}
		return "", fmt.Errorf("%s is not an age public key", PubPath(v))
	}
	out, err := exec.Command("age-keygen", "-y", KeyPath(v)).Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return "", errors.New("the `age-keygen` command is missing (apt install age, pacman -S age)")
	}
	own := strings.TrimSpace(string(out))
	if err != nil || !strings.HasPrefix(own, "age1") {
		return "", fmt.Errorf("no key for the %s vault: lmice vault init", v)
	}
	return own, nil
}

// linuxStore is vault.rs's store: the secret sealed to the vault's key and
// the backup key (not on a device whose data stays on it), bound to its
// vault, name and sites; the old one kept as .age.bak-DATE; then its plain
// part.
func linuxStore(v, name string, p Payload, m Meta) error {
	unlock, err := vaultLock(v)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := linuxConfig()
	if err != nil {
		return err
	}
	own, err := linuxRecipient(v)
	if err != nil {
		return err
	}
	args, err := vaultRecipientArgs(v, own, c)
	if err != nil {
		return err
	}
	p.Vault, p.Name, p.Sites = v, name, m.Domains
	plain := []byte(rustPayloadTOML(p))
	encrypted, err := Age(args, plain)
	Wipe(plain)
	if err != nil {
		return err
	}
	secret, meta := Files(v, name)
	if err := privateDir(filepath.Dir(secret)); err != nil {
		return err
	}
	if fileExists(secret) {
		backup := BakName(secret + ".bak-" + time.Now().Format("2006-01-02"))
		if err := os.Rename(secret, backup); err != nil {
			return err
		}
	}
	temporary := strings.TrimSuffix(secret, ".age") + ".age.new"
	if err := writePrivateFile(temporary, encrypted); err != nil {
		return err
	}
	if err := os.Rename(temporary, secret); err != nil {
		return err
	}
	return writePrivateFile(meta, []byte(rustMetaTOML(m)))
}

// ---------------------------------------------------------------- target

// validKey is a settings line's KEY: A-Z, 0-9, _, at most 64.
func validKey(key string) bool {
	if key == "" || len(key) > 64 {
		return false
	}
	return !strings.ContainsFunc(key, func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') })
}

// parseTarget is DEVICE:FILE[:KEY], checked.
func parseTarget(target string) (device, file, key string, err error) {
	parts := strings.SplitN(target, ":", 3)
	if len(parts) < 2 {
		return "", "", "", errors.New("a target is DEVICE:FILE:KEY (a line in a settings file, e.g. server1:~/app/.env:API_TOKEN) or DEVICE:FILE (a file that is the secret whole, e.g. server1:/etc/credstore/app/api-token)")
	}
	device, file = parts[0], parts[1]
	if len(parts) == 3 {
		key = parts[2]
	}
	if !rustPlain(device) || !(strings.HasPrefix(file, "~/") || strings.HasPrefix(file, "/")) || strings.HasSuffix(file, "/") || strings.Contains(file, "..") ||
		strings.ContainsFunc(file, func(r rune) bool { return unicode.IsControl(r) || r == '\'' || r == '"' }) || len(parts) == 3 && !validKey(key) {
		return "", "", "", errors.New("DEVICE is a fleet name, FILE starts with ~/ or / (no .., no quotes, not a folder), KEY (when given) is A-Z, 0-9, _")
	}
	return device, file, key, nil
}

// target is `lmice vault target VAULT/NAME DEVICE:FILE[:KEY] [--restart
// CMD] [--remove]`. Adding a place is the owner's, or an agent's when the
// vault's policy passes the value; stopping a copy is anyone's.
func (u *use) target(spec, target, restart string, remove bool) (string, error) {
	v, name, _, err := linuxSpec(spec)
	if err != nil {
		return "", err
	}
	if remove {
		device, file, _ := strings.Cut(target, ":")
		if i := strings.LastIndex(file, ":"); i >= 0 && validKey(file[i+1:]) {
			file = file[:i]
		}
		m := ReadMeta(v, name)
		before := len(m.Targets)
		m.Targets = slices.DeleteFunc(m.Targets, func(t vaultTarget) bool { return t.Device == device && t.File == file })
		if len(m.Targets) == before {
			return "", fmt.Errorf("%s/%s is not copied to %s:%s", v, name, device, file)
		}
		if err := u.approved(fmt.Sprintf("Stop copying %s/%s to %s:%s? The file itself is left as it is.", v, name, device, file)); err != nil {
			return "", err
		}
		unlock, err := vaultLock(v)
		if err != nil {
			return "", err
		}
		defer unlock()
		m = ReadMeta(v, name)
		m.Targets = slices.DeleteFunc(m.Targets, func(t vaultTarget) bool { return t.Device == device && t.File == file })
		if err := writeLinuxMeta(v, name, m); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s/%s has %d target(s)", v, name, len(m.Targets)), nil
	}
	device, file, key, err := parseTarget(target)
	if err != nil {
		return "", err
	}
	if secret, _ := Files(v, name); !fileExists(secret) {
		return "", fmt.Errorf("no secret %s/%s", v, name)
	}
	if Protected(v) {
		return "", fmt.Errorf("the %s vault is protected and agents never open it, so it holds no copies in settings files: keep that token in %s (lmice vault add %s/%s)", v, Org(), Org(), name)
	}
	by := ""
	if whoAsks() == askAgent {
		if strings.TrimSpace(restart) != "" {
			return "", errors.New("an agent may not attach a --restart command to a vault target; set --restart from a terminal or the GUI")
		}
		passed, _, err := policyDecision(v, name)
		if err != nil {
			return "", err
		}
		if passed == "" {
			c, _ := ReadConfig()
			return "", fmt.Errorf("where a secret is copied to is the owner's to set, from a terminal or the GUI, not an agent's, unless the owner's policy for the vault lets it through: lmice vault policy %s test-keys allow (a recognised test key) or lmice vault policy %s keys allow-except-live (any key but a recognised live one). The %s vault's policy is %s, and %s/%s's value does not pass it", v, v, v, policyWords(testKeys(c, v)), v, name)
		}
		by = passed
	}
	place := fmt.Sprintf("%s:%s (%s)", device, file, key)
	if key == "" {
		place = fmt.Sprintf("%s:%s (the whole file)", device, file)
	}
	m := ReadMeta(v, name)
	if err := u.approved(fmt.Sprintf("Copy %s/%s to %s whenever it changes?", v, name, place)); err != nil {
		return "", err
	}
	unlock, err := vaultLock(v)
	if err != nil {
		return "", err
	}
	defer unlock()
	m = ReadMeta(v, name)
	m.Targets = slices.DeleteFunc(m.Targets, func(t vaultTarget) bool { return t.Device == device && t.File == file })
	m.Targets = append(m.Targets, vaultTarget{Device: device, File: file, Key: key, Restart: restart})
	if err := writeLinuxMeta(v, name, m); err != nil {
		return "", err
	}
	if by != "" {
		recordChange("vault.target", fmt.Sprintf("lmice vault target %s/%s %s", v, name, target), fmt.Sprintf("%s/%s is copied to %s%s", v, name, place, by))
	}
	return fmt.Sprintf("%s/%s has %d target(s)%s", v, name, len(m.Targets), by), nil
}
