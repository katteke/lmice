package vault

// `lmice vault sudo VAULT/NAME -d DEVICE [--stdin] -- lmice ARGS`: one command
// of DEVICE's own lmice as root, with VAULT/NAME as that account's sudo
// password. Ported from crates/lmice/src/features/vault_use.rs.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const findLmiceShell = `lmice=
for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$l" ] && [ -x "$l" ]; then lmice=$l; break; fi
done`

var sudoRefused = []string{
	"fleet exec",
	"windows run",
	"vault",
	"shell",
	"tests run",
	"ios build",
}

func sudoCommandWords(args []string) []string {
	var words []string
	skip := false
	for _, w := range args {
		if w == "--" {
			break
		}
		if skip {
			skip = false
			continue
		}
		switch w {
		case "-o", "--format", "-d", "--device", "--in", "--config":
			skip = true
			continue
		}
		if !strings.HasPrefix(w, "-") {
			words = append(words, w)
		}
	}
	return words
}

func sudoRefusal(command []string) string {
	if len(command) == 0 {
		return "give the command after --: lmice and its arguments"
	}
	program, args := command[0], command[1:]
	if program != "lmice" {
		return fmt.Sprintf("vault sudo runs the device's own lmice and nothing else (-- lmice ARGS), not %s", program)
	}
	if len(args) == 0 {
		return "give lmice's arguments after -- lmice"
	}
	for _, w := range command {
		if strings.ContainsFunc(w, unicode.IsControl) {
			return "an argument holds a control character (a new line?)"
		}
	}
	for _, w := range args {
		if w == "--" {
			break
		}
		if w == "--config" || strings.HasPrefix(w, "--config=") {
			return "vault sudo uses the device's own fleet config, not --config"
		}
	}
	words := sudoCommandWords(args)
	for _, verb := range sudoRefused {
		parts := strings.Split(verb, " ")
		if len(words) >= len(parts) && slices.Equal(words[:len(parts)], parts) {
			return fmt.Sprintf("`lmice %s` runs whatever it is given, so it never runs as root through vault sudo; run that root step in a terminal on the device", verb)
		}
	}
	return ""
}

func sudoShellQuote(word string) string {
	return "'" + strings.ReplaceAll(word, "'", `'"'"'`) + "'"
}

func sudoRootScript(args []string, withInput bool) string {
	quoted := make([]string, len(args))
	for i, w := range args {
		quoted[i] = sudoShellQuote(w)
	}
	words := strings.Join(quoted, " ")
	run := fmt.Sprintf("if sudo -n true </dev/null >/dev/null 2>&1; then exec sudo -n -- \"$lmice\" %s </dev/null; fi\nexec sudo -k -S -p '' -- \"$lmice\" %s\n", words, words)
	if withInput {
		run = fmt.Sprintf("if sudo -n true </dev/null >/dev/null 2>&1; then IFS= read -r _; exec sudo -n -- \"$lmice\" %s; fi\nexec sudo -k -S -p '' -- \"$lmice\" %s\n", words, words)
	}
	return findLmiceShell + "\n[ -n \"$lmice\" ] || { echo 'lmice is not installed there' >&2; exit 127; }\n" +
		"PATH=\"$PATH:/usr/bin:/bin:/usr/sbin:/sbin\"; export PATH\n" +
		"command -v sudo >/dev/null 2>&1 || { echo 'sudo is not installed there' >&2; exit 127; }\n" +
		run
}

func sudoFormatLine(args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, "lmice")
	for _, w := range args {
		plain := w != "" && !strings.ContainsFunc(w, func(r rune) bool {
			return !(r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_./:=@,+", r)))
		})
		if plain {
			parts = append(parts, w)
		} else {
			parts = append(parts, sudoShellQuote(w))
		}
	}
	return strings.Join(parts, " ")
}

func (u *use) sudoLinux(spec, device string, command []string, readStdin bool, out, errOut io.Writer) error {
	var input []byte
	if readStdin {
		var err error
		input, err = io.ReadAll(io.LimitReader(u.in, 1024*1024+1))
		if err != nil {
			return err
		}
		if len(input) > 1024*1024 {
			return errors.New("--stdin takes at most 1 MiB; nothing was run")
		}
	}
	v, name, which, err := linuxSpec(spec)
	if err != nil {
		return err
	}
	if which != "password" {
		return errors.New("sudo uses the secret itself (VAULT/NAME, no :field): the device account's password")
	}
	if !rustPlain(device) {
		return errors.New("-d names a fleet device (a word, as lmice fleet status lists them)")
	}
	if why := sudoRefusal(command); why != "" {
		return errors.New(why + "; nothing was run")
	}
	secret := v + "/" + name
	if f, _ := Files(v, name); !fileExists(f) {
		return fmt.Errorf("no secret %s", secret)
	}
	this := platform.DeviceName("")
	var target TargetInfo
	if device != this {
		target, err = DeviceTarget(device)
		if err != nil {
			return err
		}
		if !target.Found || target.Server {
			return fmt.Errorf("%s is not a device in the fleet file", device)
		}
		if target.Windows {
			return fmt.Errorf("%s is a Windows PC and sudo is Linux's and macOS's; an administrator's PowerShell there is lmice windows run -d %s", device, device)
		}
		if target.Stays {
			return fmt.Errorf("%s keeps its data on it (data = \"local\"): `lmice vault sudo` would reach it from another device; nothing was run", device)
		}
	} else if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" || os.Getenv("LMICE_LINK") != "" {
		selfTarget, selfErr := DeviceTarget(this)
		if KeepsDataHere() || (selfErr == nil && selfTarget.Stays) {
			return fmt.Errorf("%s keeps its data on it (data = \"local\"): `lmice vault sudo` was asked over SSH, so its answer would leave it; nothing was run", this)
		}
	}
	mustAsk, err := linuxCheck(v, name, "sudo")
	if err != nil {
		return err
	}
	args := command[1:]
	line := sudoFormatLine(args)
	question := fmt.Sprintf("Run `%s` as root on %s, with %s as its sudo password (never shown)?", line, device, secret)
	if err := u.approved(question); err != nil {
		return err
	}
	if err := u.approve(secret, fmt.Sprintf("root on %s: %s", device, line), u.opts.Yes, false, mustAsk); err != nil {
		return err
	}
	if device != this && target.Away != "" {
		return fmt.Errorf("%s; nothing was run", target.Away)
	}
	value, err := linuxValue(v, name, "password")
	if err != nil {
		return err
	}
	if value == "" || strings.ContainsAny(value, "\n\r") {
		return fmt.Errorf("%s holds no one-line password; nothing was run", secret)
	}
	// Recorded before the password leaves, and not given when it cannot be.
	if err := changes.Append(
		changes.Path(),
		"vault.sudo",
		fmt.Sprintf("lmice vault sudo %s -d %s -- %s", secret, device, line),
		fmt.Sprintf("the password of %s given to sudo on %s for `%s`, asked by %s", secret, device, line, askedBy()),
		platform.DeviceName(""),
		nil,
		time.Now(),
	); err != nil {
		return fmt.Errorf("not given out: it could not be written to the change log (%v)", err)
	}
	script := sudoRootScript(args, readStdin)
	cmd, err := ShellOn(device, script)
	if err != nil {
		return fmt.Errorf("reach %s: %w", device, err)
	}
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("reach %s: %w", device, err)
	}
	pwLine := []byte(value + "\n")
	_, _ = stdinPipe.Write(pwLine)
	Wipe(pwLine)
	if readStdin && len(input) > 0 {
		_, _ = stdinPipe.Write(input)
	}
	_ = stdinPipe.Close()

	label := "[vault:" + secret + "]"
	var forms [][2]string
	for _, f := range vaultVariants(value, "") {
		forms = append(forms, [2]string{f, label})
	}
	forms = append(forms, [2]string{value, label})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); rustScrub(outPipe, out, forms) }()
	go func() { defer wg.Done(); rustScrub(errPipe, errOut, forms) }()
	wg.Wait()
	code := 0
	if err := cmd.Wait(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return err
		}
		if code = exit.ExitCode(); code < 0 {
			code = 1
		}
	}
	if code != 0 {
		return cli.CommandExit{Code: min(max(code, 1), 255), Msg: fmt.Sprintf("lmice as root on %s ended with exit %d", device, code)}
	}
	return nil
}
