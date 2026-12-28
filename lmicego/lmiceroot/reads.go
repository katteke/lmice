//go:build !windows

package lmiceroot

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ReadCommand is the program and arguments a read verb runs as root, after
// its words were checked: the same command a caller ran through `sudo -n`
// before lmice-root, so what it prints is unchanged. lmice-root runs it;
// lmice-go's fallback (Run) runs the same through sudo -n where lmice-root
// is not installed. The words are the verb and its arguments, as given to
// lmice-root.
func ReadCommand(words []string) ([]string, error) {
	if len(words) == 0 {
		return nil, refuse("which read?")
	}
	rest := words[1:]
	switch words[0] {
	case "listeners":
		switch {
		case len(rest) == 0:
			return []string{"ss", "-H", "-ltnup"}, nil
		case len(rest) == 1 && rest[0] == "--mptcp":
			return []string{"ss", "-H", "-Mlnp"}, nil
		}
		return nil, refuse("listeners takes --mptcp or nothing")
	case "memory-slots":
		if len(rest) > 0 {
			return nil, refuse("memory-slots takes no arguments")
		}
		return []string{"dmidecode", "-t", "memory"}, nil
	case "sshd-config":
		if len(rest) > 0 {
			return nil, refuse("sshd-config takes no arguments")
		}
		return []string{"sshd", "-T"}, nil
	case "firewall":
		return firewallCommand(rest)
	}
	return nil, refuse("%q is not one of lmice-root's reads", words[0])
}

func firewallCommand(rest []string) ([]string, error) {
	if len(rest) == 0 {
		return nil, refuse("firewall what? ufw, ufw-rules, ufw-added, nft-tables, nft-ruleset, nft-table FAMILY NAME, iptables [CHAIN], iptables-nat, ip6tables [CHAIN], ip6tables-nat")
	}
	what, args := rest[0], rest[1:]
	fixed := map[string][]string{
		"ufw":         {"ufw", "status", "verbose"},
		"ufw-rules":   {"ufw", "status"},
		"ufw-added":   {"ufw", "show", "added"},
		"nft-tables":  {"nft", "list", "tables"},
		"nft-ruleset": {"nft", "list", "ruleset"},
		// IPv6's nat table: the ports Docker forwards over IPv6 (DNAT),
		// which pass its DOCKER-USER chain instead of ufw's input rules.
		"ip6tables-nat": {"ip6tables", "-t", "nat", "-S"},
		// IPv4's nat table: a company site's masquerade (lmice server
		// site), which its health read checks is still loaded.
		"iptables-nat": {"iptables", "-t", "nat", "-S"},
	}
	if argv, ok := fixed[what]; ok {
		if len(args) > 0 {
			return nil, refuse("firewall %s takes no arguments", what)
		}
		return argv, nil
	}
	switch what {
	case "nft-table":
		if len(args) != 2 || !nftFamily(args[0]) || !plainWord(args[1], 64) {
			return nil, refuse("firewall nft-table takes a family (ip, ip6, inet, arp, bridge, netdev) and a table name (letters, digits, _ and -)")
		}
		return []string{"nft", "list", "table", args[0], args[1]}, nil
	case "iptables", "ip6tables":
		switch {
		case len(args) == 0:
			return []string{what, "-S"}, nil
		case len(args) == 1 && plainWord(args[0], 28):
			return []string{what, "-S", args[0]}, nil
		}
		return nil, refuse("firewall %s takes one chain name (letters, digits, _ and -, up to 28) or nothing", what)
	}
	return nil, refuse("firewall %q: not one of ufw, ufw-rules, ufw-added, nft-tables, nft-ruleset, nft-table, iptables, iptables-nat, ip6tables, ip6tables-nat", what)
}

func nftFamily(word string) bool {
	switch word {
	case "ip", "ip6", "inet", "arp", "bridge", "netdev":
		return true
	}
	return false
}

// plainWord: letters, digits, _ and -, starting with a letter or digit (so
// never an option), at most max long.
func plainWord(word string, max int) bool {
	if word == "" || len(word) > max || !isAlnum(word[0]) {
		return false
	}
	for i := 0; i < len(word); i++ {
		if !isAlnum(word[i]) && word[i] != '_' && word[i] != '-' {
			return false
		}
	}
	return true
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// runRead runs one read verb: its fixed command, output passed through.
func runRead(c *call, args []string) error {
	argv, err := ReadCommand(append([]string{c.words[0]}, args...))
	if err != nil {
		return err
	}
	return c.run(argv[0], argv[1:]...)
}

// RAPLEnergy is the CPU package's energy counter (Intel RAPL), root-only
// since the kernel closed it to others (CVE-2020-8694).
var RAPLEnergy = "/sys/class/powercap/intel-rapl:0/energy_uj"

// raplInterval is how long cpu-watts averages over.
var raplInterval = 2 * time.Second

// runCPUWatts prints cpu_watts=N, the average over two seconds, as the
// hardware probe computed it; nothing where there is no counter. Only that
// average leaves: one number per two seconds is far too coarse for the
// power side channel the kernel closed the counter against.
func runCPUWatts(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("cpu-watts takes no arguments")
	}
	read := func() (int64, bool) {
		raw, err := os.ReadFile(RAPLEnergy)
		if err != nil {
			return 0, false
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		return n, err == nil
	}
	a, ok := read()
	if !ok {
		return nil
	}
	select {
	case <-time.After(raplInterval):
	case <-c.ctx.Done():
		return c.ctx.Err()
	}
	if b, ok := read(); ok && b > a {
		fmt.Fprintf(c.stdout, "cpu_watts=%d\n", (b-a+1000000)/2000000)
	}
	return nil
}
