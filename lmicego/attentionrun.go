package main

// How the fleet's Attention (attentionfleet.go) runs the readers written in
// Go: each as this program by its lmice-go name, in a process of its own
// (run keeps its state in the package, so readers side by side in one
// process would share it), with -o json, as Attention ran them when it was
// written in Rust.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/fleetfile"
)

// attentionBatchDir is this run's folder of batched Windows reads (lmice-go
// batch), handed to every reader the run starts as LINUXMICE_BATCH; "" for
// none. Set before the readers start, read only after.
var attentionBatchDir string

// attentionGoOutputLimit is the most of a reader's answer that is read.
const attentionGoOutputLimit = 8 << 20

// attentionGoJSON runs a read-only command of this program (args, with
// --format json among them) and reads its JSON answer into v; exit 4 (found
// something) is an answer. A test replaces it.
var attentionGoJSON = func(args []string, timeout time.Duration, v any) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, args...)
	// By its lmice-go name: the Go part as it always was, never handed on.
	cmd.Args[0] = "lmice-go"
	cmd.Env = os.Environ()
	if attentionBatchDir != "" {
		cmd.Env = append(cmd.Env, "LINUXMICE_BATCH="+attentionBatchDir)
	}
	out, stderr := &limitedBuffer{limit: attentionGoOutputLimit}, &limitedBuffer{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, stderr
	// A grandchild that kept the pipes open cannot hold Wait past the limit.
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	what := "lmice-go " + strings.Join(args, " ")
	if ctx.Err() != nil {
		return fmt.Errorf("%s timed out", what)
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err != nil {
		// With --format json an error is {"error": {"message": ...}} on
		// stdout (ADR 0111): that, not a parse error.
		var answer struct {
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(out.buf.Bytes(), &answer) == nil && answer.Error != nil && answer.Error.Message != "" {
			return fmt.Errorf("%s: %s", what, answer.Error.Message)
		}
	}
	if jerr := json.Unmarshal(out.buf.Bytes(), v); jerr != nil {
		return fmt.Errorf("%s: %s: %v", what, strings.TrimSpace(stderr.String()), jerr)
	}
	return nil
}

// attentionModules is this device's modules (modules.go): the modules off
// here, and the module of each GUI page and command word.
type attentionModules struct {
	Off      []string
	Pages    map[string]string
	Commands map[string]string
}

// on says whether a module is on here (the core and unknown names are).
func (m attentionModules) on(id string) bool { return !slices.Contains(m.Off, id) }

// commandOn says whether a top-level command word belongs to the core or a
// module that is on here.
func (m attentionModules) commandOn(cmd string) bool {
	if id, ok := m.Commands[cmd]; ok {
		return m.on(id)
	}
	return true
}

// pageOn says whether a GUI page belongs to no module that is off here.
func (m attentionModules) pageOn(page string) bool {
	module, ok := m.Pages[page]
	return !ok || m.on(module)
}

// lineOn says whether every `lmice WORD` a line names (one per ;-separated
// part, in backticks or not) is the core or a module that is on here: a
// reminder that names lmice vault is left out where the vault is off.
func (m attentionModules) lineOn(line string) bool {
	for _, part := range strings.Split(line, ";") {
		var words []string
		for _, w := range strings.Fields(part) {
			words = append(words, strings.TrimFunc(w, func(r rune) bool {
				return !(r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-'))
			}))
		}
		for i, w := range words {
			if w != "lmice" {
				continue
			}
			if i+1 < len(words) {
				if module, ok := m.Commands[words[i+1]]; ok && !m.on(module) {
					return false
				}
			}
			break
		}
	}
	return true
}

// fleetSetUp says whether a fleet folder is there (a link to a missing
// repository counts: it was set up and is broken). A fresh install has none
// and is a fleet of one, so Attention says nothing about a fleet file then.
func fleetSetUp() bool {
	_, err := os.Lstat(fleetfile.Dir())
	return err == nil
}
