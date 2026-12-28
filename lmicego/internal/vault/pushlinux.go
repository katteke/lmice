package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// ShellOn is the command that runs script with sh on device: here itself,
// else over the fleet's SSH, else for a server from attention.toml over its
// own SSH alias (transport.rs's shell_on). lmice-go's main sets it; alone,
// the vault package reaches this device only.
var ShellOn = func(device, script string) (*exec.Cmd, error) {
	if device == platform.DeviceName("") {
		return exec.Command("sh", "-c", script), nil
	}
	return nil, fmt.Errorf("unknown fleet device: %s", device)
}

// ShellPath is a path for a device's shell: ~/... as "$HOME"/'...', any
// other single-quoted (transport.rs's shell_path).
func ShellPath(path string) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return `"$HOME"/` + quote(rest)
	}
	return quote(path)
}

// pushTarget is one place a push wrote, or did not.
type pushTarget struct {
	Device string `json:"device"`
	File   string `json:"file"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// pushReport is `lmice vault push` and `rotate` with -o json.
type pushReport struct {
	SchemaVersion string       `json:"schema_version"`
	Secret        string       `json:"secret"`
	Rotated       bool         `json:"rotated"`
	Targets       []pushTarget `json:"targets"`
}

// keyLineScript writes KEY=value into a settings file (backup first): the
// value is the first line on stdin and reaches awk through the
// environment, never an argument.
func keyLineScript(t vaultTarget) string {
	return "set -eu\numask 077\nf=" + ShellPath(t.File) + "\n[ ! -L \"$f\" ] && [ -f \"$f\" ] || { echo \"no such file\"; exit 3; }\nIFS= read -r V\nexport V\n" +
		"cp -p \"$f\" \"$f.bak-rotate-$(date +%Y%m%d-%H%M%S)\"\n" +
		"t=\"$f.lmice-new\"; rm -f \"$t\"; cp -p \"$f\" \"$t\"\n" +
		"awk -v k=" + t.Key + " 'BEGIN{n=0} index($0, k\"=\")==1 {print k\"=\"ENVIRON[\"V\"]; n=1; next} {print} END{if(!n) print k\"=\"ENVIRON[\"V\"]}' \"$f\" > \"$t\"\n" +
		"mv \"$t\" \"$f\"\nunset V\n" + t.Restart + "\necho written\n"
}

// wholeFileSteps make the file $1 the value on stdin, exactly: an existing
// file is kept as .bak-rotate-DATE and the new content keeps its owner and
// mode; a new file is made 0600. The folder must exist already.
const wholeFileSteps = `set -eu
f="$1"
d="${f%/*}"; d="${d:-/}"
[ -d "$d" ] || { echo "no folder $d: it is made by its app or its owner, never by lmice"; exit 3; }
if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then echo "$f is not a regular file"; exit 3; fi
t="$f.lmice-new"
rm -f "$t"
if [ -f "$f" ]; then
  cp -p "$f" "$f.bak-rotate-$(date +%Y%m%d-%H%M%S)"
  cp -p "$f" "$t"
  cat > "$t"
else
  (umask 077; cat > "$t")
fi
mv "$t" "$f"
echo stored
`

// wholeFileScript writes a whole-file target: wholeFileSteps as the login
// when it may write the file's folder, else through sudo -n, then the
// restart command. The value is the whole of stdin, never an argument.
func wholeFileScript(t vaultTarget) string {
	return "set -eu\nf=" + ShellPath(t.File) + "\nd=\"${f%/*}\"; d=\"${d:-/}\"\nw=" + ShellPath(wholeFileSteps) + "\n" +
		"if [ -d \"$d\" ] && [ -w \"$d\" ] && [ -x \"$d\" ]; then sh -c \"$w\" lmice-write \"$f\"\n" +
		"else\n" +
		"command -v sudo >/dev/null 2>&1 || { echo \"$(id -un) may not write the folder of $f and there is no sudo\"; exit 3; }\n" +
		"sudo -n true 2>/dev/null || { echo \"$(id -un) may not write the folder of $f, and sudo -n was refused (root needs a password here)\"; exit 3; }\n" +
		"sudo -n sh -c \"$w\" lmice-write \"$f\"\nfi\n" + t.Restart + "\necho written\n"
}

// writeTarget writes the value into a target's file: one KEY=value line,
// or the whole file when the target has no key. The value travels on
// stdin; what comes back has it replaced by [vault].
func writeTarget(t vaultTarget, value string) pushTarget {
	result := pushTarget{Device: t.Device, File: t.File}
	// A secret of a device whose data stays on it is written there only
	// (ADR 0120).
	if KeepsDataHere() && t.Device != platform.DeviceName("") {
		result.Detail = fmt.Sprintf("not written: this device keeps its data on it (data = \"local\"), so its secrets go into its own files only, not %s's", t.Device)
		return result
	}
	whole := t.Key == ""
	script, input := keyLineScript(t), value+"\n"
	if whole {
		script, input = wholeFileScript(t), value
	}
	cmd, err := ShellOn(t.Device, script)
	if err != nil {
		result.Detail = err.Error()
		return result
	}
	var output bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(input), &output, &output
	if err := cmd.Start(); err != nil {
		result.Detail = err.Error()
		return result
	}
	waited := cmd.Wait()
	var exit *exec.ExitError
	if waited != nil && !errors.As(waited, &exit) {
		result.Detail = waited.Error()
		return result
	}
	text := strings.ReplaceAll(output.String(), value, "[vault]")
	result.OK = waited == nil && strings.Contains(text, "written")
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			result.Detail = strings.TrimSuffix(lines[i], "\r")
			break
		}
	}
	return result
}

// push is `lmice vault push VAULT/NAME` or `rotate`: the (new) value
// written to every target, those with a restart last.
func (u *use) push(spec string, rotate bool, out io.Writer) error {
	v, name, _, err := linuxSpec(spec)
	if err != nil {
		return err
	}
	secret := v + "/" + name
	m := ReadMeta(v, name)
	if len(m.Targets) == 0 {
		return fmt.Errorf("%s has no targets: lmice vault target %s DEVICE:FILE:KEY (a line in a settings file) or DEVICE:FILE (the whole file)", secret, secret)
	}
	if whoAsks() == askAgent {
		purpose := "push"
		if rotate {
			purpose = "rotate"
		}
		if err := u.approve(secret, purpose, u.opts.Yes, true, false); err != nil {
			return err
		}
	} else {
		question := fmt.Sprintf("Write %s to its %d place(s)?", secret, len(m.Targets))
		if rotate {
			question = fmt.Sprintf("Replace %s with a new random value and write it to %d place(s)? Old files are kept as .bak-rotate-*.", secret, len(m.Targets))
		}
		if err := u.approved(question); err != nil {
			return err
		}
	}
	p, err := linuxDecrypt(v, name)
	if err != nil {
		return err
	}
	if rotate {
		random := make([]byte, 32)
		if _, err := rand.Read(random); err != nil {
			return err
		}
		p.Password = hex.EncodeToString(random)
		m.Changed = time.Now().Format("2006-01-02")
		if err := linuxStore(v, name, p, m); err != nil {
			return err
		}
	}
	targets := slices.Clone(m.Targets)
	slices.SortStableFunc(targets, func(a, b vaultTarget) int {
		switch {
		case a.Restart == "" && b.Restart != "":
			return -1
		case a.Restart != "" && b.Restart == "":
			return 1
		}
		return 0
	})
	report := pushReport{SchemaVersion: vaultSchema, Secret: secret, Rotated: rotate, Targets: []pushTarget{}}
	failed := false
	for _, t := range targets {
		r := writeTarget(t, p.Password)
		failed = failed || !r.OK
		report.Targets = append(report.Targets, r)
	}
	if u.opts.JSON {
		err, u.jsonSaid = writeRustJSON(out, report, true), true
	} else {
		done := "written"
		if rotate {
			done = "rotated"
		}
		lines := []string{secret + " " + done}
		for _, t := range report.Targets {
			mark := "ok  "
			if !t.OK {
				mark = "FAIL"
			}
			lines = append(lines, fmt.Sprintf("  %s %s:%s %s", mark, t.Device, t.File, t.Detail))
		}
		_, err = fmt.Fprintln(out, strings.Join(lines, "\n"))
	}
	if err != nil {
		return err
	}
	if failed && rotate {
		return errors.New("rotated, but a target was not written; fix it, then lmice vault push")
	}
	if failed {
		return errors.New("a target was not written")
	}
	return nil
}
