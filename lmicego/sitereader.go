package main

// A company site read through an account that can only read (ADR 0130,
// lmice server site): the fleet's head logs in to a site as lmice-reader,
// whose one key line is in root's file for it (/etc/ssh/authorized_keys/
// lmice-reader) as restrict,from="HUB",command="... site-read". sshd runs
// that forced command whatever the head asks; it answers a fixed list of
// named reads, each with the site's own copy of the script lmice runs on any
// machine for that read, as lmice-reader (no password, no sudo, in no group
// that is root), with the site's work withheld (LMICE_DATA=local, ADR 0120).
// Anything else is refused and logged. Root's reads come from the probe
// service's snapshot (ADR 0123 part a), readable by lmice-reader's group.
//
// The head's side is runOn's: a read for a machine reached as lmice-reader
// is sent as its name (lmice-read NAME [ARGS]), never as a script, and a
// read that is not on the list is refused here before anything is sent.
//
// Extends the probes every read already sends (health, services, deps,
// describe, tweaks, hardware: one script each, the same functions on both
// sides) and fleet join's version check; searched for an existing forced
// command or read-only account in lmice: none (the head's own account, ADR
// 0130's addendum, is a login with a shell on the hub, not a gate).

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// readerAccount is the site's read-only account; readerGate is where lmice
// server site puts root's copy of lmice-go that sshd runs as the forced
// command.
const (
	readerAccount = "lmice-reader"
	readerGate    = "/usr/libexec/linuxmice/lmice-go"
	readerVerb    = "lmice-read"
)

// readerFixed are the reads whose script takes nothing from the head: the
// head recognizes its own script by these, the site runs its own copy.
var readerFixed = []struct {
	name   string
	script func() string
}{
	{"health", healthRemoteScript},
	{"services", servicesRemoteScript},
	{"describe", describeScript},
	{"hardware", hardwareScript},
}

// readerReads names every read the gate answers, for its messages.
const readerReads = "version, hostkey, health, services, deps, describe, tweaks DAYS and hardware"

// readerSite: lmice reaches m as the site's read-only account (the SSH
// command's destination, its last word, is lmice-reader@HOST).
func readerSite(m Machine) bool {
	return len(m.SSH) > 0 && strings.HasPrefix(m.SSH[len(m.SSH)-1], readerAccount+"@")
}

// readerPrefix: the lines a deps probe gets in front of its script (its work
// withheld, the checkouts' folder), which the site sets itself.
var readerPrefix = regexp.MustCompile(`^(LMICE_DATA=local; export LMICE_DATA|LMICE_CHECKOUTS=[^\n]*; export LMICE_CHECKOUTS)$`)

// readerRequest turns what runOn would send a machine into the named read
// a site's gate answers: argv lmice-read NAME [ARGS], and stdin its data
// (none but tweaks' items). A command already in that form passes as it is;
// any other is refused here, before anything is sent.
func readerRequest(m Machine, argv []string, stdin string) ([]string, string, error) {
	if len(argv) > 0 && argv[0] == readerVerb {
		return argv, stdin, nil
	}
	refused := fmt.Errorf("%s is read as %s, which answers only %s (lmice server site): this read is not one of them", m.ID, readerAccount, readerReads)
	if len(argv) != 2 || argv[0] != "sh" || argv[1] != "-s" {
		return nil, "", refused
	}
	for _, r := range readerFixed {
		if stdin == shellBlock(r.script()) {
			return []string{readerVerb, r.name}, "", nil
		}
	}
	inner, ok := strings.CutPrefix(stdin, "{\n")
	if ok {
		inner, ok = strings.CutSuffix(inner, "\ntrue\n} </dev/null\n")
	}
	if rest, deps := strings.CutSuffix(inner, depsProbe); ok && deps {
		for _, line := range strings.Split(strings.TrimSuffix(rest, "\n"), "\n") {
			if line != "" && !readerPrefix.MatchString(line) {
				return nil, "", refused
			}
		}
		return []string{readerVerb, "deps"}, "", nil
	}
	return nil, "", refused
}

// readerTweaksRequest is tweaks' read of a site: the days its restarts are
// read for, and the tweaks' items as data, one KIND<TAB>ITEM line each,
// whose presence the site's own script asks.
func readerTweaksRequest(days int, tweaks []Tweak) ([]string, string) {
	var b strings.Builder
	for _, t := range tweaks {
		for _, item := range itemsOf(t) {
			if strings.ContainsAny(item.Item, "\t\n") {
				continue
			}
			fmt.Fprintf(&b, "%s\t%s\n", item.Kind, item.Item)
		}
	}
	return []string{readerVerb, "tweaks", strconv.Itoa(days)}, b.String()
}

// readerTweaks is runProbe for tweaks' read of a site reached as
// lmice-reader.
func readerTweaks(m Machine, this string, days int, tweaks []Tweak) (string, error) {
	if m.leftAlone() != "" {
		return "", fmt.Errorf("%s: %s", m.ID, m.leftAlone())
	}
	argv, stdin := readerTweaksRequest(days, tweaks)
	r := runOn(m, this, argv, stdin, 90*time.Second)
	if r.TimedOut {
		return r.Stdout, fmt.Errorf("%s: no answer within 90s", m.ID)
	}
	if r.Err != nil && r.Stdout == "" {
		return "", fmt.Errorf("%s: %s", m.ID, firstLine(cmp.Or(strings.TrimSpace(r.Stderr), fmt.Sprint(r.Err))))
	}
	return r.Stdout, nil
}

// readerItemsLimit bounds tweaks' items a gate reads.
const readerItemsLimit = 256 << 10

// readerScript is the site's own script for a named read, from the words
// sshd passed (SSH_ORIGINAL_COMMAND) and, for tweaks, its items on stdin.
func readerScript(words []string, stdin io.Reader) (string, error) {
	refuse := func() (string, error) {
		return "", fmt.Errorf("refused: lmice-read answers only %s", readerReads)
	}
	if len(words) < 2 || words[0] != readerVerb {
		return refuse()
	}
	name, args := words[1], words[2:]
	for _, r := range readerFixed {
		if name == r.name && len(args) == 0 {
			return r.script(), nil
		}
	}
	switch {
	case name == "version" && len(args) == 0:
		return "echo " + shellQuote("lmice "+Version), nil
	case name == "hostkey" && len(args) == 0:
		return `awk 'NR == 1 { print $1 " " $2 }' /etc/ssh/ssh_host_ed25519_key.pub`, nil
	case name == "deps" && len(args) == 0:
		return workWithheld + checkoutsLine() + depsProbe, nil
	case name == "tweaks" && len(args) == 1:
		days, err := strconv.Atoi(args[0])
		if err != nil || days < 1 || days > 365 || args[0] != strconv.Itoa(days) {
			return refuse()
		}
		items, err := readerItems(stdin)
		if err != nil {
			return "", err
		}
		return describeScript() + restartScript(days) + presenceScript(items) + copiesProbe() + tweaksWSLScript(), nil
	}
	return refuse()
}

// readerItems reads tweaks' items, KIND<TAB>ITEM per line, as one tweak
// holding them; presenceScript quotes each and leaves one it will not put
// in a probe unknown.
func readerItems(stdin io.Reader) ([]Tweak, error) {
	raw, err := io.ReadAll(io.LimitReader(stdin, readerItemsLimit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > readerItemsLimit {
		return nil, errors.New("refused: more tweaks' items than lmice-read takes")
	}
	var t Tweak
	for _, line := range strings.Split(string(raw), "\n") {
		kind, item, ok := strings.Cut(line, "\t")
		if !ok || item == "" {
			continue
		}
		switch kind {
		case "path":
			t.Paths = append(t.Paths, item)
		case "unit":
			t.Units = append(t.Units, item)
		case "package":
			t.Packages = append(t.Packages, item)
		case "kernel":
			t.Kernel = append(t.Kernel, item)
		}
	}
	return []Tweak{t}, nil
}

// readerLog says what the gate answered or refused, in the system's log
// (tag lmice-read); a refusal also on stderr, for the head.
func readerLog(allowed bool, words []string) {
	what := strings.Join(words, " ")
	if len(what) > 200 {
		what = what[:200] + "…"
	}
	from, _, _ := strings.Cut(os.Getenv("SSH_CLIENT"), " ")
	line := fmt.Sprintf("from %s: %q", cmp.Or(from, "?"), what)
	if allowed {
		systemLog(false, "answered "+line)
	} else {
		systemLog(true, "refused "+line)
	}
}

// runSiteRead is the forced command (lmice-go site-read): the read the
// words in SSH_ORIGINAL_COMMAND name, as its script on the site, or a
// refusal. It returns the exit code.
func runSiteRead(stdin io.Reader, stdout, stderr io.Writer) int {
	words := strings.Fields(os.Getenv("SSH_ORIGINAL_COMMAND"))
	script, err := readerScript(words, stdin)
	if err != nil {
		readerLog(false, words)
		fmt.Fprintln(stderr, "lmice-read:", err)
		return 1
	}
	readerLog(true, words)
	path := "/usr/sbin:/usr/bin:/sbin:/bin"
	if exe, err := os.Executable(); err == nil {
		// The scripts look for lmice-go on PATH: this copy answers them.
		path = filepath.Dir(exe) + ":" + path
	}
	home := os.Getenv("HOME")
	cmd := exec.Command("/bin/sh", "-s")
	cmd.Env = []string{"PATH=" + path, "HOME=" + home, "USER=" + readerAccount, "LOGNAME=" + readerAccount, "LC_ALL=C", "LMICE_DATA=local"}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(shellBlock(script))
	w := bufio.NewWriter(stdout)
	cmd.Stdout, cmd.Stderr = w, stderr
	err = cmd.Run()
	_ = w.Flush()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		fmt.Fprintln(stderr, "lmice-read:", err)
		return 1
	}
	return 0
}
