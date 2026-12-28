//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// portsFacts reads this Linux machine's listeners and firewall as
// ports-probe.sh does and returns the same facts in the same order. It asks
// what the shell probe asks (ss, iptables, ip6tables, nft, ip and ufw, each
// through lmice-root where it is installed, else through sudo -n where the
// shell probe used it, after the same `sudo -n true`; ADR 0108), each chain
// once where the shell probe listed DOCKER-USER twice,
// and at once where the calls cannot get in each other's way: the shell
// probe asks one after another (0.40 s against 0.15 s on a machine with
// ufw and Docker, half of it ufw's two answers). WSL keeps the shell
// probe for now.
func portsFacts(limit time.Duration) ([]string, error) {
	if kernelIsWSL() {
		return nil, noGoProbe{"ports", "WSL"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	facts := newPortsScan(ctx, os.Getenv("PATH")+":/usr/sbin:/sbin").facts()
	if ctx.Err() != nil {
		// What had not answered by then is missing: no answer rather than
		// a short one.
		return nil, fmt.Errorf("the ports probe stopped at its time limit (%s)", limit)
	}
	return facts, nil
}

// portsScan is one reading of a machine's listeners and firewall.
type portsScan struct {
	ctx context.Context
	env []string
	// dirs are where a tool is looked for: PATH, then /usr/sbin and /sbin,
	// as the shell probe's `export PATH="$PATH:/usr/sbin:/sbin"`; its
	// commands get that PATH too.
	dirs []string
	// access is how this account reaches root (lmiceroot.ReadAccess:
	// snapshot, helper, sudo, root or ""), the shell probe's $lmr; sudo is
	// the sudo it asks.
	access, sudo string
	// apart: iptables is the legacy one, whose readers (ufw's among them)
	// fail at once while another holds the xtables lock, so every call
	// that reads iptables waits for the one before, as in the shell probe.
	// iptables-nft takes no lock.
	apart bool
}

// newPortsScan is a reading that looks for its tools in path, asks once how
// this user reaches root (the probe service's fresh snapshot without asking
// sudo anything, else lmice-root, else sudo -n, as the shell probe's
// caller.sh does), and sees which iptables there is.
func newPortsScan(ctx context.Context, path string) portsScan {
	s := portsScan{ctx: ctx, env: probeEnv("PATH=" + path), dirs: filepath.SplitList(path)}
	if s.sudo = s.find("sudo"); s.sudo != "" || os.Geteuid() == 0 || lmiceroot.SnapshotReadable() {
		s.access = lmiceroot.ReadAccess(ctx, s.sudo)
	}
	v4, v6 := s.find("iptables"), s.find("ip6tables")
	s.apart = !(isNftBinary(v4) && isNftBinary(v6))
	return s
}

// find is the shell's `command -v NAME` for a program: its path in dirs,
// or "".
func (s portsScan) find(name string) string {
	for _, dir := range s.dirs {
		if dir == "" {
			dir = "."
		}
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return path
		}
	}
	return ""
}

// isNftBinary: the program at path is iptables-nft (xtables-nft-multi),
// through the links Debian's alternatives make.
func isNftBinary(path string) bool {
	if path == "" {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	return err == nil && strings.Contains(filepath.Base(real), "nft")
}

// root is what one of lmice-root's reads printed on stdout, whatever its
// exit, as the shell probe's `lmroot WORDS` gives it: lmice-root's answer,
// else the same command through sudo -n, else as this user.
func (s portsScan) root(words ...string) string {
	argv, err := lmiceroot.ReadArgv(s.access, words...)
	if err != nil {
		return ""
	}
	switch argv[0] {
	case "sudo":
		argv[0] = s.sudo
	case lmiceroot.Path:
	default:
		if argv[0] = s.find(argv[0]); argv[0] == "" {
			return ""
		}
	}
	return commandOutput(s.ctx, s.env, argv[0], argv[1:]...)
}

// run is what a command printed on stdout, whatever its exit, as the shell
// probe's pipes take it: the program found in dirs, as this user.
func (s portsScan) run(name string, args ...string) string {
	path := s.find(name)
	if path == "" {
		return ""
	}
	return commandOutput(s.ctx, s.env, path, args...)
}

// atOnce runs the parts at the same time, or one after another when apart.
func atOnce(apart bool, parts ...func()) {
	if apart {
		for _, part := range parts {
			part()
		}
		return
	}
	var wg sync.WaitGroup
	for _, part := range parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			part()
		}()
	}
	wg.Wait()
}

// facts are the shell probe's lines in its order: the listeners, Docker's
// DOCKER-USER rules, nftables' own tables, the global IPv6 addresses and
// ufw's state and rules.
func (s portsScan) facts() []string {
	var listening, docker, nft, ipv6, ufw []string
	atOnce(false,
		func() { listening = s.listening() },
		func() { nft = s.nftTables() },
		func() { ipv6 = s.ipv6() },
		// Both read iptables (ufw to see whether it is loaded).
		func() { atOnce(s.apart, func() { docker = s.dockerUser() }, func() { ufw = s.ufw() }) },
	)
	var facts []string
	for _, part := range [][]string{listening, docker, nft, ipv6, ufw} {
		facts = append(facts, part...)
	}
	return facts
}

// listening is the shell probe's port= lines: ss's listeners (through
// sudo -n, which names other users' processes too) as
// PROTO|ADDRESS:PORT|PROCESS, else lsof's TCP listeners, else missing=ss.
func (s portsScan) listening() []string {
	var facts []string
	switch {
	case s.find("ss") != "":
		for _, line := range shellLines(s.root("listeners")) {
			f := awkFields(line)
			// awk's sub(/^users:\(\("/,"",p); sub(/".*/,"",p) on $7.
			p := strings.TrimPrefix(awkField(f, 7), `users:(("`)
			if quote := strings.IndexByte(p, '"'); quote >= 0 {
				p = p[:quote]
			}
			facts = append(facts, "port="+awkField(f, 1)+"|"+awkField(f, 5)+"|"+p)
		}
	case s.find("lsof") != "":
		for i, line := range shellLines(s.run("lsof", "-nP", "-iTCP", "-sTCP:LISTEN")) {
			if i > 0 {
				f := awkFields(line)
				facts = append(facts, "port=tcp|"+awkField(f, 9)+"|"+awkField(f, 1))
			}
		}
	default:
		facts = append(facts, "missing=ss")
	}
	return facts
}

// dockerUser is the shell probe's docker_user= lines, Docker's DOCKER-USER
// chain and each chain it jumps to (iptables -S, through sudo -n only),
// and where Docker is installed docker_user6=, how many rules the same
// chains have for IPv6, and docker_nat6=, the ports Docker forwards over
// IPv6 (dockerNAT6), when ip6tables' nat table could be read.
func (s portsScan) dockerUser() []string {
	if s.access == "" || s.find("iptables") == "" {
		return nil
	}
	var v4, v6 []string
	walk := func(tool string) []string {
		top := shellLines(s.root("firewall", tool, "DOCKER-USER"))
		rules := withoutNewChain(top)
		for _, chain := range jumpTargets(top) {
			rules = append(rules, withoutNewChain(shellLines(s.root("firewall", tool, chain)))...)
		}
		return rules
	}
	docker := s.find("docker") != ""
	var nat6 string
	atOnce(s.apart, func() { v4 = walk("iptables") }, func() {
		if docker {
			v6 = walk("ip6tables")
			nat6 = strings.TrimRight(s.root("firewall", "ip6tables-nat"), "\n")
		}
	})
	facts := make([]string, 0, len(v4)+2)
	for _, rule := range v4 {
		facts = append(facts, "docker_user="+rule)
	}
	if docker {
		facts = append(facts, "docker_user6="+strconv.Itoa(len(v6)))
		if nat6 != "" {
			facts = append(facts, "docker_nat6="+dockerNAT6(nat6))
		}
	}
	return facts
}

// dockerNAT6 are the ports Docker's DOCKER chain forwards in ip6tables -t
// nat -S (its -j DNAT rules), PORT/PROTO joined by commas, once each in
// the order they come, as the shell probe's awk writes them.
func dockerNAT6(rules string) string {
	var ports []string
	for _, line := range shellLines(rules) {
		f := awkFields(line)
		if awkField(f, 1) != "-A" || awkField(f, 2) != "DOCKER" || !strings.Contains(line, " -j DNAT") {
			continue
		}
		var proto, port string
		for i := 2; i < len(f)-1; i++ {
			switch f[i] {
			case "-p":
				proto = f[i+1]
			case "--dport":
				port = f[i+1]
			}
		}
		if proto != "" && port != "" && !slices.Contains(ports, port+"/"+proto) {
			ports = append(ports, port+"/"+proto)
		}
	}
	return strings.Join(ports, ",")
}

// withoutNewChain drops iptables -S's -N CHAIN lines (grep -v '^-N ').
func withoutNewChain(lines []string) []string {
	kept := []string{}
	for _, line := range lines {
		if !strings.HasPrefix(line, "-N ") {
			kept = append(kept, line)
		}
	}
	return kept
}

// jumpTargets are the chains the rules jump to (a rule that ends in -j
// NAME), but ACCEPT, DROP, RETURN and REJECT, in byte order and once each,
// as the shell probe's sed, grep -v -x and sort -u name them.
func jumpTargets(rules []string) []string {
	var names []string
	for _, rule := range rules {
		at := strings.LastIndex(rule, " -j ")
		if at < 0 {
			continue
		}
		name := rule[at+4:]
		if name == "" || !onlyBytes(name, func(c byte) bool { return isAlnum(c) || c == '_' || c == '-' }) {
			continue
		}
		switch name {
		case "ACCEPT", "DROP", "RETURN", "REJECT":
			continue
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// nftTables is the shell probe's nft_table= lines: nftables tables
// (through sudo -n only) but the ones iptables and ufw make.
func (s portsScan) nftTables() []string {
	if s.access == "" || s.find("nft") == "" {
		return nil
	}
	var facts []string
	for _, line := range shellLines(s.root("firewall", "nft-tables")) {
		f := awkFields(line)
		fact := "nft_table=" + awkField(f, 2) + " " + awkField(f, 3)
		own := false
		for _, name := range []string{"filter", "nat", "mangle", "raw", "security", "ufw"} {
			own = own || strings.HasSuffix(fact, " "+name)
		}
		if !own {
			facts = append(facts, fact)
		}
	}
	return facts
}

// ipv6 is the shell probe's ipv6= lines: each global IPv6 address with its
// interface (ip -o -6 addr show scope global, no sudo), then its ipv4=
// lines, each global IPv4 address the same way.
func (s portsScan) ipv6() []string {
	var facts []string
	for _, family := range []string{"6", "4"} {
		for _, line := range shellLines(s.run("ip", "-o", "-"+family, "addr", "show", "scope", "global")) {
			f := awkFields(line)
			facts = append(facts, "ipv"+family+"="+awkField(f, 2)+" "+awkField(f, 4))
		}
	}
	return append(facts, s.links()...)
}

// links is the shell probe's link= lines (each link's name, its state,
// UNKNOWN when ip names none, and its flags) and its default_route= line,
// the link of the main table's IPv4 default route.
func (s portsScan) links() []string {
	if s.find("ip") == "" {
		return nil
	}
	var facts []string
	for _, line := range shellLines(s.run("ip", "-o", "link", "show")) {
		f := awkFields(line)
		name, _, _ := strings.Cut(strings.TrimSuffix(awkField(f, 2), ":"), "@")
		state := "UNKNOWN"
		for i := 3; i < len(f); i++ {
			if f[i-1] == "state" {
				state = f[i]
				break
			}
		}
		facts = append(facts, "link="+name+" "+state+" "+awkField(f, 3))
	}
	for _, line := range shellLines(s.run("ip", "-4", "route", "show", "default", "table", "main")) {
		f := awkFields(line)
		for i := 1; i < len(f); i++ {
			if f[i-1] == "dev" {
				return append(facts, "default_route="+f[i])
			}
		}
	}
	return facts
}

// ufw is the shell probe's ufw=, incoming= and rule= lines from ufw status
// verbose and ufw status (through sudo -n when there is one), or that ufw
// is there but its state needs sudo.
func (s portsScan) ufw() []string {
	if s.find("ufw") == "" {
		return nil
	}
	var verbose, plain string
	if s.apart {
		verbose = s.root("firewall", "ufw")
		if strings.TrimRight(verbose, "\n") != "" {
			plain = s.root("firewall", "ufw-rules")
		}
	} else {
		// Read together; the second is used only when the first answered,
		// as in the shell probe.
		atOnce(false, func() { verbose = s.root("firewall", "ufw") }, func() { plain = s.root("firewall", "ufw-rules") })
	}
	state := strings.TrimRight(verbose, "\n")
	if state == "" {
		return []string{"ufw=present, its state needs sudo to read"}
	}
	var status, incoming []string
	for _, line := range shellLines(state) {
		if value, ok := strings.CutPrefix(line, "Status: "); ok {
			status = append(status, value)
		}
		// sed 's/^Default: \([a-z]*\) (incoming).*/\1/p'
		if value, ok := strings.CutPrefix(line, "Default: "); ok {
			word := len(value) - len(strings.TrimLeft(value, "abcdefghijklmnopqrstuvwxyz"))
			if strings.HasPrefix(value[word:], " (incoming)") {
				incoming = append(incoming, value[:word])
			}
		}
	}
	// echo "ufw=$(... | sed ...)": the lines sed printed, without the
	// newlines at the end.
	facts := []string{
		"ufw=" + strings.TrimRight(strings.Join(status, "\n"), "\n"),
		"incoming=" + strings.TrimRight(strings.Join(incoming, "\n"), "\n"),
	}
	for i, line := range shellLines(plain) {
		// awk 'NR>4 && NF'
		if i >= 4 && len(awkFields(line)) > 0 {
			facts = append(facts, "rule="+line)
		}
	}
	return facts
}

// shellLines are text's lines as awk, grep and sed read them: split at
// \n, a last line without one included, nothing after a final \n.
func shellLines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// awkFields is awk's default split of a line: at runs of spaces and tabs.
func awkFields(line string) []string {
	return strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
}

// awkField is awk's $n: the nth field, "" past the last.
func awkField(fields []string, n int) string {
	if n <= len(fields) {
		return fields[n-1]
	}
	return ""
}
