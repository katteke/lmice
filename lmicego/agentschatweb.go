package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
)

// The local client is trusted code. Only its path, model and vault reference
// are saved. A checkout's configuration must never select the program.
type chatProfile struct {
	Client string
	Model  string
	Key    string
}

func (p chatProfile) args() []string {
	return []string{"--model", p.Model, "--key", p.Key}
}

func chatWeb(opts cli.Options, out io.Writer) error {
	if opts.JSON {
		return cli.UsageError("interactive chat needs text output")
	}
	path := filepath.Join(filepath.Dir(vault.ConfigPath()), "chat.json")
	var p chatProfile
	setup := len(opts.Rest) > 1
	if setup {
		if len(opts.Rest) < 3 {
			return cli.UsageError("chat setup needs a trusted client script, --model and --key")
		}
		a, err := parseChatArgs(opts.Rest[3:])
		if err != nil {
			return err
		}
		p = chatProfile{opts.Rest[2], a.Models[0], a.Key}
	} else {
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("no local chat client configured. Run lmice agents chat setup /absolute/path/to/server.js --model MODEL --key VAULT/NAME -y")
		}
		if err != nil {
			return err
		}
		if json.Unmarshal(raw, &p) != nil {
			return errors.New("invalid local chat profile")
		}
		if _, err := parseChatArgs(p.args()); err != nil {
			return err
		}
	}
	if !filepath.IsAbs(p.Client) {
		return cli.UsageError("chat needs an absolute client script path")
	}
	if f, err := os.Stat(p.Client); err != nil || !f.Mode().IsRegular() {
		return errors.New("local chat client script is missing")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		return errors.New("local chat requires Node.js on PATH")
	}
	// The browser chat is the owner's: setup picks the program it runs, and
	// the chat opens their desktop's browser and sends what is typed there.
	// An agent or a program does neither.
	if !opts.DryRun && !vault.Person() {
		return errors.New("lmice agents chat sets up and opens your browser chat: run it yourself at a terminal, not from an agent or a script")
	}
	if setup {
		if err := cli.Approve(opts, fmt.Sprintf("Trust %s as the local chat client for %s using %s?", p.Client, p.Model, p.Key)); err != nil {
			return err
		}
		raw, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			return err
		}
		if err = writeNewFile(path, append(raw, '\n')); err != nil {
			return err
		}
		fmt.Fprintln(out, "Saved. Run lmice agents chat to open the browser.")
		return nil
	}
	if err := cli.Approve(opts, "Open local browser chat with "+p.Model+" using "+p.Key+", run by "+p.Client+"?"); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{p.Client, "--session", p.Model, self, "agents", "chat"}
	args = append(args, p.args()...)
	cmd := exec.Command(node, append(args, "-y")...)
	cmd.Dir = filepath.Dir(p.Client)
	return openChatSession(cmd, out)
}

// Never pass arbitrary client output to the OS browser or to the terminal.
var chatLink = regexp.MustCompile(`^.* listening on (http://127\.0\.0\.1:[1-9][0-9]{3,4}/#session=[A-Za-z0-9_-]{43})$`)

// chatFirstLine is the client's standard output: its first line (up to 1
// KiB) goes to ready, everything after it is read and dropped, so the
// client never blocks on a full pipe and nothing of it reaches the terminal.
type chatFirstLine struct {
	mu    sync.Mutex
	buf   []byte
	sent  bool
	ready chan string
}

func (c *chatFirstLine) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sent {
		return len(p), nil
	}
	c.buf = append(c.buf, p...)
	if i := bytes.IndexByte(c.buf, '\n'); i >= 0 && i <= 1024 {
		c.send(strings.TrimSuffix(string(c.buf[:i]), "\r"))
	} else if len(c.buf) > 1024 {
		c.send("")
	}
	return len(p), nil
}

func (c *chatFirstLine) send(line string) {
	c.sent, c.buf = true, nil
	c.ready <- line
}

func openChatSession(cmd *exec.Cmd, out io.Writer) error {
	first := &chatFirstLine{ready: make(chan string, 1)}
	cmd.Stdout = first
	// A helper the client starts may keep its output open after the client
	// ends: Wait stops reading it 5 s after the client exits.
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	ready := first.ready
	var line string
	select {
	case line = <-ready:
	case <-time.After(15 * time.Second):
	}
	match := chatLink.FindStringSubmatch(line)
	if match == nil || desktopBrowser(match[1]) != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return errors.New("could not start browser chat. Check the client and run from your desktop")
	}
	fmt.Fprintln(out, "Chat opened. Keep this terminal open. Ctrl+C ends the session. It expires in 30 minutes.")
	if err := cmd.Wait(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return err
	}
	return nil
}
