package lmiceroot

// lmice-root hosts (privacy comes first, and an app without a privacy
// setting still gets one): where an app reports to
// an outside host and has no setting that stops it, the machine's own name
// lookup sends that host
// nowhere. One marked section of /etc/hosts maps each name to 0.0.0.0 and
// ::, which every program on Linux and macOS reads before any DNS server
// (the platform's own mechanism: nss's files source, systemd-resolved, and
// macOS's mDNSResponder all read it). It is lmice's alone: written whole,
// between two marker lines; the rest of the file is never touched, the file
// before the first change of a day is kept as hosts.bak-DATE, and `off`
// takes the section out again. A name holds no wildcard (the file cannot):
// each host is named.
//
//	lmice-root hosts block HOST...   the section is these hosts, no others
//	lmice-root hosts off             the section taken out
//	lmice-root hosts status          the hosts in the section (a read)

import (
	"fmt"
	"sort"
	"strings"
)

// HostsFile is the file the block lives in (a variable: tests use a copy).
var HostsFile = "/etc/hosts"

const (
	// The section's marker lines: the privacy integration reads them to
	// tell what is blocked, so they name no tool (since it left lmice);
	// the old lines are still taken out when a block is
	// written or removed, so a machine never holds two sections.
	hostsBegin    = "# >>> egress block: these names reach nothing from this machine"
	hostsEnd      = "# <<< egress block"
	hostsOldBegin = "# >>> lmice egress block: these names reach nothing from this machine (lmice egress block; lmice egress block --off takes them out)"
	hostsOldEnd   = "# <<< lmice egress block"
	// HostsMax bounds one block: a list, not a blocklist service.
	HostsMax = 200
)

// HostName says whether a word is a host name a block may hold: a DNS name
// of letters, digits and hyphens with at least one dot, lower case.
func HostName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if b := label[i]; !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	return true
}

// HostsBlocked are the hosts in the section of a hosts file's text.
func HostsBlocked(text string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		switch {
		case line == hostsBegin, line == hostsOldBegin:
			in = true
		case line == hostsEnd, line == hostsOldEnd:
			in = false
		case in:
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "0.0.0.0" && !seenHost(out, f[1]) {
				out = append(out, f[1])
			}
		}
	}
	return out
}

// HostsWithBlock is the text with the section holding exactly these
// hosts (none: no section), everything else as it was.
func HostsWithBlock(text string, hosts []string) (string, error) {
	if len(hosts) > HostsMax {
		return "", fmt.Errorf("at most %d hosts in one block", HostsMax)
	}
	seen := map[string]bool{}
	var list []string
	for _, h := range hosts {
		if !HostName(h) {
			return "", fmt.Errorf("%q is not a host name (letters, digits and -, with a dot; no wildcard)", h)
		}
		if !seen[h] {
			seen[h] = true
			list = append(list, h)
		}
	}
	sort.Strings(list)
	var kept []string
	in := false
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		switch {
		case line == hostsBegin, line == hostsOldBegin:
			in = true
		case line == hostsEnd, line == hostsOldEnd:
			in = false
		case !in:
			kept = append(kept, line)
		}
	}
	for len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}
	if len(list) > 0 {
		kept = append(kept, "", hostsBegin)
		for _, h := range list {
			kept = append(kept, "0.0.0.0 "+h, ":: "+h)
		}
		kept = append(kept, hostsEnd)
	}
	return strings.Join(kept, "\n") + "\n", nil
}

func seenHost(list []string, h string) bool {
	for _, x := range list {
		if x == h {
			return true
		}
	}
	return false
}
