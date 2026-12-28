package vault

// `lmice vault add VAULT/NAME --from DEVICE:PATH [--note TEXT]`: a secret that
// lives in a root-only file on a fleet device or server, read there as root
// and stored as the secret's password, never shown to the person or agent who
// asked, nor put in an argument, a file outside the vault or the change log.
// Ported from crates/lmice/src/features/vault.rs.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// TargetInfo describes a fleet device or server for vault add --from and sudo.
type TargetInfo struct {
	Found   bool
	Server  bool
	Windows bool
	Stays   bool
	Away    string
	Known   []string
}

// DeviceTarget looks up device in the fleet inventory and servers
// (attention.toml). Wired by main; alone, the vault package knows this device.
var DeviceTarget = func(device string) (TargetInfo, error) {
	this := platform.DeviceName("")
	if device == this {
		return TargetInfo{Found: true, Stays: KeepsDataHere(), Known: []string{this}}, nil
	}
	return TargetInfo{Known: []string{this}}, nil
}

const fromNotATarget = "not made a target: a target is either one KEY=value line in a settings file (DEVICE:FILE:KEY) or a file that is the secret whole (DEVICE:FILE, such as a systemd credential); to have push and rotate write this file back, add it as a whole-file target: lmice vault target VAULT/NAME DEVICE:FILE"

// AddFromReport is what `vault add --from` did: never the value, only its
// length and the start of its SHA-256, so two copies can be compared.
type AddFromReport struct {
	SchemaVersion string `json:"schema_version"`
	Secret        string `json:"secret"`
	Device        string `json:"device"`
	Path          string `json:"path"`
	Replaced      bool   `json:"replaced"`
	Bytes         int    `json:"bytes"`
	SHA256Prefix  string `json:"sha256_prefix"`
	Target        string `json:"target"`
	Uses          string `json:"uses,omitempty"`
}

func fromSource(from string) (device, path string, err error) {
	wrong := cli.UsageError("--from is DEVICE:PATH: DEVICE a fleet device or server (attention.toml) by name, PATH absolute (it starts with /), one line, without ..")
	device, path, ok := strings.Cut(from, ":")
	if !ok || !rustPlain(device) || !strings.HasPrefix(path, "/") || len(path) > 4096 ||
		slices.Contains(strings.Split(path, "/"), "..") ||
		strings.ContainsFunc(path, unicode.IsControl) {
		return "", "", wrong
	}
	return device, path, nil
}

const fromAsRoot = `if [ -L "$1" ]; then echo lmice-from=link; exit 0; fi
if [ ! -e "$1" ]; then echo lmice-from=missing; exit 0; fi
if [ ! -f "$1" ]; then echo lmice-from=not-regular; exit 0; fi
s=$(wc -c < "$1") || { echo lmice-from=unreadable; exit 0; }
s=$(echo $s)
if [ "$s" -gt 65536 ]; then echo "lmice-from=too-big $s"; exit 0; fi
if [ "$s" -eq 0 ]; then echo lmice-from=empty; exit 0; fi
echo lmice-from=ok
exec head -c 65537 "$1"
`

func fromScript(path string) string {
	return "p=" + ShellPath(path) + "\n" +
		"if [ \"$(id -u)\" = 0 ]; then r=; else\n" +
		"command -v sudo >/dev/null 2>&1 || { echo lmice-from=no-sudo; exit 0; }\n" +
		"sudo -n true </dev/null >/dev/null 2>&1 || { echo lmice-from=no-root; exit 0; }\n" +
		"r='sudo -n'\n" +
		"fi\n" +
		"exec $r sh -c '" + fromAsRoot + "' sh \"$p\" </dev/null\n"
}

func fromValue(stdout []byte, at string) (string, error) {
	defer Wipe(stdout)
	end := bytes.IndexByte(stdout, '\n')
	if end < 0 {
		return "", fmt.Errorf("nothing readable came back from %s", at)
	}
	header := string(stdout[:end])
	val := append([]byte(nil), stdout[end+1:]...)
	refused := func(why string) (string, error) {
		Wipe(val)
		return "", fmt.Errorf("%s; nothing was stored", why)
	}
	status, ok := strings.CutPrefix(header, "lmice-from=")
	if !ok {
		return refused("nothing readable came back from " + at)
	}
	switch {
	case status == "ok":
	case status == "no-sudo":
		return refused(at + ": lmice runs there as an account that is not root, and there is no sudo")
	case status == "no-root":
		return refused(at + ": root there needs the account's password (sudo -n was refused), so nothing was read")
	case status == "link":
		return refused(at + " is a symbolic link: give the file it points to")
	case status == "missing":
		return refused("there is no " + at)
	case status == "not-regular":
		return refused(at + " is not a regular file")
	case status == "unreadable":
		return refused("root could not read " + at)
	case status == "empty":
		return refused(at + " is empty")
	case strings.HasPrefix(status, "too-big "):
		return refused(fmt.Sprintf("%s is %s bytes; a secret read with --from is at most 64 KiB", at, status[8:]))
	default:
		return refused("nothing readable came back from " + at)
	}
	if len(val) > fromLimit {
		return refused(at + " grew past 64 KiB while it was read")
	}
	if len(val) > 0 && val[len(val)-1] == '\n' {
		val = val[:len(val)-1]
		if len(val) > 0 && val[len(val)-1] == '\r' {
			val = val[:len(val)-1]
		}
	}
	if len(val) == 0 {
		return refused(at + " holds only a newline")
	}
	if !utf8.Valid(val) {
		return refused(at + " is not UTF-8 text, and a secret's password is text")
	}
	s := string(val)
	Wipe(val)
	return s, nil
}

// limitedBuffer captures up to max bytes and notes truncation.
type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		l.truncated = true
		l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (u *use) addFrom(spec, from, note, user string, domains []string, uses string, usesGiven bool, out io.Writer) error {
	v, name, _, err := linuxSpec(spec)
	if err != nil {
		return err
	}
	for _, d := range domains {
		if !rustPlain(d) || !strings.Contains(d, ".") {
			return errors.New("sites are plain host names, e.g. github.com")
		}
	}
	if strings.ContainsFunc(user, unicode.IsControl) || len(user) > 200 {
		return errors.New("the user name is one line")
	}
	if strings.ContainsFunc(note, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }) || len(note) > 4096 {
		return errors.New("the note is text of at most 4 KiB")
	}
	device, path, err := fromSource(from)
	if err != nil {
		return err
	}
	if _, err := linuxConfig(); err != nil {
		return err
	}
	info, err := DeviceTarget(device)
	if err != nil {
		return err
	}
	if !info.Found {
		known := "none"
		if len(info.Known) > 0 {
			sorted := slices.Clone(info.Known)
			slices.Sort(sorted)
			known = strings.Join(sorted, ", ")
		}
		return cli.UsageError(fmt.Sprintf("no device or server %s in the fleet; its devices: %s", device, known))
	}
	if info.Windows {
		return fmt.Errorf("%s is a Windows PC: --from reads a file on a Linux or macOS device", device)
	}
	this := platform.DeviceName("")
	if !info.Server && device != this && (info.Stays || KeepsDataHere()) {
		return fmt.Errorf("%s and this device keep their data apart (data = \"local\"): a secret of %s goes into its own vault, there; nothing was read", device, device)
	}
	secret, _ := Files(v, name)
	replaced := fileExists(secret)
	if replaced {
		if err := ownerOnly("replacing a stored secret"); err != nil {
			return err
		}
	}
	suffix := ", a new secret"
	if replaced {
		suffix = ", replacing the stored one (kept as .bak)"
	}
	question := fmt.Sprintf("Read %s:%s as root and store it as the password of %s/%s%s? The value is never shown.", device, path, v, name, suffix)
	if err := u.approved(question); err != nil {
		return err
	}
	at := device + ":" + path
	cmd, err := ShellOn(device, fromScript(path))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	runCmd := exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)
	runCmd.Env = cmd.Env
	runCmd.Dir = cmd.Dir
	stdout := &limitedBuffer{max: fromLimit + 4096}
	stderr := &limitedBuffer{max: 64 * 1024}
	runCmd.Stdout = stdout
	runCmd.Stderr = stderr
	runErr := runCmd.Run()
	if ctx.Err() == context.DeadlineExceeded || stdout.truncated || runErr != nil {
		Wipe(stdout.buf.Bytes())
		said := ""
		lines := strings.Split(stderr.buf.String(), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.TrimSpace(lines[i]) != "" {
				said = lines[i]
				break
			}
		}
		why := ""
		if ctx.Err() == context.DeadlineExceeded {
			why = ": no answer within 60 s"
		} else if said != "" {
			why = ": " + said
		} else {
			code := -1
			var exit *exec.ExitError
			if errors.As(runErr, &exit) {
				code = exit.ExitCode()
			}
			why = fmt.Sprintf(" (exit %d)", code)
		}
		return fmt.Errorf("%s was not read%s; nothing was stored", at, why)
	}
	value, err := fromValue(stdout.buf.Bytes(), at)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(value))
	shaPrefix := hex.EncodeToString(sum[:6])
	nBytes := len(value)
	p := Payload{Password: value, Note: note}
	err = storeAdded(v, name, Meta{User: user, Domains: domains}, p)
	p.Password, p.Note = "", ""
	if err != nil {
		return err
	}
	report := AddFromReport{
		SchemaVersion: "linuxmice.vault-add-from.v1",
		Secret:        v + "/" + name,
		Device:        device,
		Path:          path,
		Replaced:      replaced,
		Bytes:         nBytes,
		SHA256Prefix:  shaPrefix,
		Target:        fromNotATarget,
	}
	if usesGiven {
		said, err := setUses(spec, uses)
		if err != nil {
			return err
		}
		report.Uses = said
	}
	if u.opts.JSON {
		u.jsonSaid = true
		return writeRustJSON(out, report, true)
	}
	_, err = fmt.Fprintln(out, textAddFrom(report))
	return err
}

func textAddFrom(r AddFromReport) string {
	rep := ""
	if r.Replaced {
		rep = " (the stored one replaced, kept as .bak)"
	}
	text := fmt.Sprintf("%s is in the vault%s: %d bytes read as root from %s:%s, sha256 %s…\n%s",
		r.Secret, rep, r.Bytes, r.Device, r.Path, r.SHA256Prefix, r.Target)
	if r.Uses != "" {
		text += "\n" + r.Uses
	}
	return text
}
