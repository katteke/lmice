//go:build !windows

package lmiceroot

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// passwdFile lists the accounts.
var passwdFile = "/etc/passwd"

// account is a line of /etc/passwd with a login shell.
type account struct {
	name, home, shell string
	uid, gid          uint32
}

// loginAccounts are the accounts in /etc/passwd whose shell lets them log
// in, as describe's probe picks them.
func loginAccounts() ([]account, error) {
	file, err := os.Open(passwdFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var list []account
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		f := strings.Split(scan.Text(), ":")
		if len(f) != 7 || !accountName(f[0]) {
			continue
		}
		switch shell := f[6]; {
		case strings.HasSuffix(shell, "nologin"), strings.HasSuffix(shell, "false"), strings.HasSuffix(shell, "sync"), strings.HasSuffix(shell, "halt"), strings.HasSuffix(shell, "shutdown"):
			continue
		}
		uid, uerr := strconv.ParseUint(f[2], 10, 32)
		gid, gerr := strconv.ParseUint(f[3], 10, 32)
		if uerr != nil || gerr != nil || !strings.HasPrefix(f[5], "/") {
			continue
		}
		list = append(list, account{name: f[0], uid: uint32(uid), gid: uint32(gid), home: f[5], shell: f[6]})
	}
	return list, scan.Err()
}

// runFacts prints the root-only facts: the machine's as root, then each
// account's own files read as that account (its uid, its group, no other
// groups), so a link in a home folder to another account's file, or to
// /etc/shadow, reads as nothing.
func runFacts(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("facts takes no arguments")
	}
	sh := program("sh")
	if sh == "" {
		return os.ErrNotExist
	}
	ctx := c.ctx
	cmd := exec.CommandContext(ctx, sh, "-c", FactsScript, "sh")
	cmd.Env, cmd.Dir = env(), "/"
	cmd.Stdout, cmd.Stderr = c.stdout, nil
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return err
	}
	accounts, err := loginAccounts()
	if err != nil {
		return err
	}
	for _, a := range accounts {
		// Each account gets 20 seconds: a pipe it left where a file is
		// read stops its own line, not the others' or the whole read.
		one, cancel := context.WithTimeout(ctx, 20*time.Second)
		cmd := exec.CommandContext(one, sh, "-c", UserFactsScript, "sh", a.name, strconv.FormatUint(uint64(a.uid), 10), a.home, a.shell)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=" + a.home}
		cmd.Dir = "/"
		cmd.Stdout = &limitWriter{w: c.stdout, left: 1 << 20}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: a.uid, Gid: a.gid, Groups: []uint32{}}}
		cmd.WaitDelay = 5 * time.Second
		// One account's files that cannot be read leave its line out; the
		// others still answer.
		_ = cmd.Run()
		cancel()
	}
	return nil
}

// limitWriter passes on at most left bytes and drops the rest: what an
// account's own process prints is the account's to make up, never more
// than this.
type limitWriter struct {
	w    interface{ Write([]byte) (int, error) }
	left int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > l.left {
		p = p[:l.left]
	}
	l.left -= len(p)
	if len(p) > 0 {
		if _, err := l.w.Write(p); err != nil {
			return 0, err
		}
	}
	return n, nil
}
