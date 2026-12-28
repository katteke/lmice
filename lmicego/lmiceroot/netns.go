//go:build !windows

package lmiceroot

// The network namespaces' multipath TCP (ADR 0123 part a, lmice harden's
// containers): every container has its own network namespace, which starts
// with multipath TCP on whatever the host says, and lmice harden reads each
// one's setting and listeners. Entering a namespace needs CAP_SYS_ADMIN,
// which the snapshot's service does not get, so lmice-netns.service runs
// this verb in a sandbox of its own every 15 minutes, as
// lmice-disk-wear.service does for the disks. It enters each namespace
// only to run two fixed reads there (sysctl and ss), takes no input, and
// never asks Docker: lmice harden matches a container's process to its
// namespace here. The GUI's harden view asked sudo for two nsenter commands
// per container every hour before (about 900 a week on a server).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NetnsFile holds what lmice-netns.service read, one fact a line:
//
//	taken EPOCH          when (the first line; this file is not the
//	                     snapshot's and is judged fresh by itself)
//	pid PID NS           a process whose parent is in another namespace
//	                     (a container's first process), and its namespace
//	mptcp NS VALUE       net.mptcp.enabled there, or absent
//	listener NS ADDRESS  a multipath TCP listener there
//
// NS is the namespace's inode number. The host's own namespace is not
// listed (the snapshot's listeners --mptcp is the host's).
const NetnsFile = "netns"

// procDir is the process table (tests point it elsewhere); netnsRead runs
// one fixed read inside a process's network namespace (a variable: a test
// runs no program).
var (
	procDir   = "/proc"
	netnsRead = func(ctx context.Context, pid int, argv ...string) ([]byte, error) {
		return snapshotRead(ctx, append([]string{"nsenter", "-t", strconv.Itoa(pid), "-n"}, argv...))
	}
)

// netnsMost is how many namespaces are read at most.
const netnsMost = 200

func runNetns(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("netns takes no arguments (lmice-netns.service runs it)")
	}
	if err := os.MkdirAll(SnapshotDir, 0o750); err != nil {
		return err
	}
	text, err := takeNetns(c.ctx)
	if err != nil {
		os.Remove(filepath.Join(SnapshotDir, NetnsFile))
		return err
	}
	return writeWhole(filepath.Join(SnapshotDir, NetnsFile), []byte(text))
}

func takeNetns(ctx context.Context) (string, error) {
	host := nsOf(1)
	if host == "" {
		return "", fmt.Errorf("cannot read %s/1/ns/net", procDir)
	}
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return "", err
	}
	ns, parent := map[int]string{}, map[int]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if n := nsOf(pid); n != "" {
			ns[pid], parent[pid] = n, ppidOf(pid)
		}
	}
	// A namespace's roots: its processes whose parent is elsewhere.
	roots := map[string][]int{}
	for pid, n := range ns {
		if n != host && ns[parent[pid]] != n {
			roots[n] = append(roots[n], pid)
		}
	}
	var spaces []string
	for n := range roots {
		sort.Ints(roots[n])
		spaces = append(spaces, n)
	}
	sort.Strings(spaces)
	if len(spaces) > netnsMost {
		spaces = spaces[:netnsMost]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "taken %d\n", time.Now().Unix())
	for _, n := range spaces {
		for _, pid := range roots[n] {
			fmt.Fprintf(&b, "pid %d %s\n", pid, n)
		}
		pid := roots[n][0]
		read := func(argv ...string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			return netnsRead(ctx, pid, argv...)
		}
		value := "absent"
		if out, err := read("sysctl", "-n", "net.mptcp.enabled"); err == nil && plainWord(strings.TrimSpace(string(out)), 8) {
			value = strings.TrimSpace(string(out))
		}
		fmt.Fprintf(&b, "mptcp %s %s\n", n, value)
		if out, err := read("ss", "-H", "-Mln"); err == nil {
			for _, line := range lines(string(out)) {
				if f := strings.Fields(line); len(f) >= 4 && !strings.ContainsAny(f[3], "\t ") {
					fmt.Fprintf(&b, "listener %s %s\n", n, f[3])
				}
			}
		}
	}
	return b.String(), nil
}

// nsOf is a process's network namespace (the inode of net:[N]), "" when
// it cannot be read (gone, or a kernel thread's).
func nsOf(pid int) string {
	link, err := os.Readlink(filepath.Join(procDir, strconv.Itoa(pid), "ns", "net"))
	if err != nil {
		return ""
	}
	n, ok := strings.CutPrefix(link, "net:[")
	if n, ok = strings.CutSuffix(n, "]"); !ok || n == "" || strings.Trim(n, "0123456789") != "" {
		return ""
	}
	return n
}

// ppidOf is a process's parent, from /proc/PID/stat (after the name in
// parentheses, which may hold spaces: state, then the parent).
func ppidOf(pid int) int {
	raw, err := os.ReadFile(filepath.Join(procDir, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	s := string(raw)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}
