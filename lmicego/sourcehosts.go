package main

// The SSH hosts of the fleet file's [fleet] sources (ssh://git@HOST:PORT/...
// or git@HOST:PATH), for a controller PC's clones (agentssetup.go): Git for
// Windows would otherwise use its own bundled ssh, which knows neither the
// PC's fleet key nor the host. `lmice fleet reach PC --controller` copies
// each such host's ed25519 key into the PC's pinned host keys
// (reachcontroller.go), taken from this controller's own known_hosts:
// the controller pulls from those sources already (by the URL's name, or by
// an SSH alias naming its address), so its pin is the trust
// the fleet has in them, where a fresh ssh-keyscan from either machine
// would trust whatever answered first. Each clone on the PC then uses
// Windows' OpenSSH with the fleet key and that pin in its own
// core.sshCommand (git clone -c), never a global setting.

import (
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// sshHostPattern is a host name or address as a known_hosts line names it
// (never a leading dash, which ssh would read as an option).
var sshHostPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9.:_-]*$`)

// sourceSSHHost is the known_hosts name of a git URL's SSH host: "host" on
// port 22, "[host]:port" otherwise; "" for a URL that is not over SSH.
func sourceSSHHost(u string) string {
	if strings.HasPrefix(u, "ssh://") {
		p, err := url.Parse(u)
		if err != nil || p.Hostname() == "" || !sshHostPattern.MatchString(p.Hostname()) {
			return ""
		}
		if port := p.Port(); port != "" && port != "22" {
			return "[" + p.Hostname() + "]:" + port
		}
		return p.Hostname()
	}
	if strings.Contains(u, "://") {
		return ""
	}
	// scp's form, [user@]host:path (a path with no colon before a slash).
	host, _, ok := strings.Cut(u, ":")
	if !ok || strings.Contains(host, "/") {
		return ""
	}
	if _, h, at := strings.Cut(host, "@"); at {
		host = h
	}
	if host == "" || !sshHostPattern.MatchString(host) {
		return ""
	}
	return host
}

// sourceSSHHosts are the SSH hosts of a fleet file's sources, sorted, once
// each.
func sourceSSHHosts(fleetText string) []string {
	seen := map[string]bool{}
	var out []string
	for _, u := range fleetSources(fleetText) {
		if h := sourceSSHHost(u); h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// trustedHostKey is the ed25519 key ("ssh-ed25519 BASE64") this
// controller's own ~/.ssh/known_hosts holds for host, hashed or not
// (ssh-keygen -F); "" when it holds none. A variable: a test reads no real
// known_hosts.
var trustedHostKey = func(host string) string {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return ""
	}
	file := filepath.Join(fleetHome(), ".ssh", "known_hosts")
	if _, err := os.Stat(file); err != nil {
		return ""
	}
	out, err := exec.Command(keygen, "-F", host, "-f", file).Output()
	if err != nil {
		return ""
	}
	return ed25519HostKeyIn(string(out))
}

// ed25519HostKeyIn is the first plain ed25519 key line in known_hosts text
// (no @cert-authority or @revoked line), as "ssh-ed25519 BASE64".
func ed25519HostKeyIn(text string) string {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "@") {
			continue
		}
		if f := strings.Fields(l); len(f) >= 3 && f[1] == "ssh-ed25519" && ed25519Blob(f[2]) {
			return f[1] + " " + f[2]
		}
	}
	return ""
}

// resolveHost is a host name's addresses as this machine resolves it (a
// variable: a test asks no resolver).
var resolveHost = net.LookupHost

// trustedSourceKey is the key this controller trusts for host: under that
// name, else under one of its addresses (a controller that pulls through an
// SSH alias pinned the server by the address the alias names, and the URL's
// name resolves to that same server here).
func trustedSourceKey(host string) string {
	if k := trustedHostKey(host); k != "" {
		return k
	}
	name, port := host, ""
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]:"); i > 0 {
			name, port = host[1:i], host[i+2:]
		}
	}
	if net.ParseIP(name) != nil {
		return ""
	}
	addrs, err := resolveHost(name)
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		at := a
		if port != "" {
			at = "[" + a + "]:" + port
		}
		if k := trustedHostKey(at); k != "" {
			return k
		}
	}
	return ""
}

// sourceHostLines are the known_hosts lines for the fleet file's SSH
// sources this controller trusts, and the hosts it holds no key for.
func sourceHostLines(fleetText string) (lines, missing []string) {
	for _, h := range sourceSSHHosts(fleetText) {
		if k := trustedSourceKey(h); k != "" {
			lines = append(lines, h+" "+k)
		} else {
			missing = append(missing, h)
		}
	}
	return lines, missing
}

// pinnedHost: known_hosts text has a line for host by that exact name.
func pinnedHost(knownText, host string) bool {
	for _, l := range strings.Split(knownText, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == host {
			return true
		}
	}
	return false
}
