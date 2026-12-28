package vault

// `lmice vault run` on Linux, as vault.rs's run: the values in a command's
// environment, its output scrubbed of them the way Rust scrubbed it.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"linuxmice/lmicego/internal/cli"
)

// dryRun is the Rust lmice's -n for a command that runs something (app's
// dry run, which the Rust lmice says before it hands a line over): the line
// it would run, without -n and -y before --, on stderr (as JSON on stdout
// with -o json); nothing run, nothing recorded.
func dryRun(opts cli.Options, out io.Writer) error {
	args := linuxArgs()
	words := []string{"lmice"}
	for i, w := range args {
		if w == "--" {
			words = append(words, args[i:]...)
			break
		}
		if w != "-n" && w != "--dry-run" && w != "-y" && w != "--yes" {
			words = append(words, w)
		}
	}
	would := strings.Join(words, " ")
	if opts.JSON {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(map[string]any{"dry_run": true, "executed": false, "would_run": would}); err != nil {
			return err
		}
		_, err := out.Write(b.Bytes())
		return err
	}
	fmt.Fprintln(os.Stderr, "dry run, would run:", would)
	return nil
}

// run is `lmice vault run --env VAR=VAULT/NAME[:field]... -- COMMAND`:
// each secret checked and approved, then the command started with the
// values in its environment and stdin its own; its output and errors come
// back line by line with every form of a value (vaultVariants, lmice.exe's
// forms) replaced by
// [vault:VAULT/NAME]. Its exit code is passed on.
func (u *use) run(env, command []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(command) == 0 {
		return errors.New("give the command after --")
	}
	type pair struct{ variable, v, name, which string }
	var pairs []pair
	for _, item := range env {
		variable, spec, ok := strings.Cut(item, "=")
		if !ok {
			return errors.New("--env takes VAR=VAULT/NAME[:field]")
		}
		if variable == "" || strings.ContainsFunc(variable, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' }) {
			return errors.New("environment names are A-Z, 0-9 and _")
		}
		v, name, which, err := linuxSpec(spec)
		if err != nil {
			return err
		}
		pairs = append(pairs, pair{variable, v, name, which})
	}
	purpose := strings.Join(command, " ")
	// The one-time code's seed and the note (often recovery codes) go to a
	// person at a terminal only, as lmice.exe's run: an agent's, a
	// program's or the GUI's run gets the password or the user name, and a
	// one-time code is lmice vault code. (The Rust lmice gave them to
	// anyone its uses let run.) Every pair is looked at before any is asked
	// for.
	for _, p := range pairs {
		if (p.which == "totp" || p.which == "note") && whoAsks() != askPerson {
			return fmt.Errorf("%s/%s:%s is the owner's to read; an agent's run gets a secret's password or user name (a one-time code: lmice vault code %s/%s)", p.v, p.name, p.which, p.v, p.name)
		}
	}
	for _, p := range pairs {
		mustAsk, err := linuxCheck(p.v, p.name, "run")
		if err != nil {
			return err
		}
		if err := u.approve(p.v+"/"+p.name, purpose, u.opts.Yes, true, mustAsk); err != nil {
			return err
		}
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = os.Environ()
	var forms [][2]string
	for _, p := range pairs {
		value, err := linuxValue(p.v, p.name, p.which)
		if err != nil {
			return err
		}
		label := "[vault:" + p.v + "/" + p.name + "]"
		for _, f := range vaultVariants(value, ReadMeta(p.v, p.name).User) {
			forms = append(forms, [2]string{f, label})
		}
		// The last of a name counts: one set already is the secret's.
		cmd.Env = append(cmd.Env, p.variable+"="+value)
	}
	cmd.Stdin = stdin
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %s", command[0], rustIOError(err))
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); rustScrub(outPipe, stdout, forms) }()
	go func() { defer wg.Done(); rustScrub(errPipe, stderr, forms) }()
	wg.Wait()
	code := 0
	if err := cmd.Wait(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return err
		}
		// Ended by a signal: 1, as Rust's status.code() of none.
		if code = exit.ExitCode(); code < 0 {
			code = 1
		}
	}
	if code != 0 {
		return cli.CommandExit{Code: min(max(code, 1), 255), Msg: "the command failed"}
	}
	return nil
}

// rustScrub copies a stream a line at a time, each line read as text as
// Rust's from_utf8_lossy reads it (rustLossy) and every form replaced by
// its label in turn.
func rustScrub(from io.Reader, to io.Writer, forms [][2]string) {
	r := bufio.NewReader(from)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			text := rustLossy(line)
			for _, f := range forms {
				text = strings.ReplaceAll(text, f[0], f[1])
			}
			io.WriteString(to, text)
		}
		if err != nil {
			return
		}
	}
}

// rustLossy is bytes as text, each invalid sequence one U+FFFD: the
// longest start of a sequence that could still have been valid, else one
// byte (Unicode's maximal subpart, as Rust's String::from_utf8_lossy).
func rustLossy(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var s strings.Builder
	for len(b) > 0 {
		if r, size := utf8.DecodeRune(b); r != utf8.RuneError || size > 1 {
			s.Write(b[:size])
			b = b[size:]
			continue
		}
		s.WriteRune(utf8.RuneError)
		b = b[maximalSubpart(b):]
	}
	return s.String()
}

// maximalSubpart is how many bytes of an invalid sequence at b's start
// make one U+FFFD.
func maximalSubpart(b []byte) int {
	lo, hi := byte(0x80), byte(0xBF)
	need := 0
	switch c := b[0]; {
	case c >= 0xC2 && c <= 0xDF:
		need = 1
	case c == 0xE0:
		need, lo = 2, 0xA0
	case c == 0xED:
		need, hi = 2, 0x9F
	case c >= 0xE1 && c <= 0xEF:
		need = 2
	case c == 0xF0:
		need, lo = 3, 0x90
	case c == 0xF4:
		need, hi = 3, 0x8F
	case c >= 0xF1 && c <= 0xF3:
		need = 3
	default:
		return 1
	}
	n := 1
	for i := 1; i <= need && i < len(b) && b[i] >= lo && b[i] <= hi; i++ {
		n++
		lo, hi = 0x80, 0xBF
	}
	return n
}

// rustIOError is a start's error as Rust's io::Error says it: the system's
// words and their number.
func rustIOError(err error) string {
	var errno syscall.Errno
	switch {
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, fs.ErrNotExist):
		errno = syscall.ENOENT
	case errors.Is(err, fs.ErrPermission):
		errno = syscall.EACCES
	case !errors.As(err, &errno):
		return err.Error()
	}
	words := errno.Error()
	if words != "" {
		words = strings.ToUpper(words[:1]) + words[1:]
	}
	return fmt.Sprintf("%s (os error %d)", words, int(errno))
}
