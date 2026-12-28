//go:build !windows

package lmiceroot

import (
	"archive/tar"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Where https apply writes: the TLS files nginx reads, and its sites.
var (
	tlsDir      = "/etc/lmice/tls"
	nginxConfD  = "/etc/nginx/conf.d"
	nginxConf   = "/etc/nginx/nginx.conf"
	nginxSites  = "/etc/nginx/sites-enabled/default"
	movedSite   = "/etc/nginx/default-site-moved-by-lmice"
	httpsBundle = int64(1 << 20)
)

// reservedPorts are refused outright, as https.toml's own check does.
var reservedPorts = map[int]bool{22: true, 53: true, 80: true, 443: true}

// httpsSite is one checked site: nginx listens on Port with the device's
// certificate and forwards to To.
type httpsSite struct {
	Name   string
	Port   int
	To     string
	BodyMB int
}

// httpsRequest is the bundle https apply reads on stdin, checked whole
// before anything is done.
type httpsRequest struct {
	Host  string
	Sites []httpsSite
	CA    []byte
	// Key, Cert and SAN come together, when the caller issued a new
	// certificate (missing, under 30 days, or new names).
	Key, Cert, SAN []byte
}

// readHTTPSBundle reads the tar: `sites` and `ca.crt`, and `server.key`,
// `server.crt` and `san` together or not at all. Regular files only, each
// once, nothing else.
func readHTTPSBundle(r io.Reader) (httpsRequest, error) {
	var req httpsRequest
	files := map[string][]byte{}
	limits := map[string]int64{"sites": 64 << 10, "ca.crt": 64 << 10, "server.key": 16 << 10, "server.crt": 64 << 10, "san": 4 << 10}
	tr := tar.NewReader(io.LimitReader(r, httpsBundle))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return req, refuse("the bundle on stdin is not a tar archive: %v", err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if name == "" && h.Typeflag == tar.TypeDir {
			continue
		}
		limit, known := limits[name]
		switch {
		case !known:
			return req, refuse("the bundle has %q; it takes sites, ca.crt, server.key, server.crt and san", h.Name)
		case h.Typeflag != tar.TypeReg:
			return req, refuse("%s in the bundle is not a plain file", name)
		case files[name] != nil:
			return req, refuse("%s is in the bundle twice", name)
		case h.Size > limit:
			return req, refuse("%s in the bundle is larger than %d bytes", name, limit)
		}
		data, err := io.ReadAll(io.LimitReader(tr, limit))
		if err != nil {
			return req, refuse("reading %s from the bundle: %v", name, err)
		}
		files[name] = append([]byte{}, data...)
	}
	if files["sites"] == nil || files["ca.crt"] == nil {
		return req, refuse("the bundle needs sites and ca.crt")
	}
	issued := 0
	for _, name := range []string{"server.key", "server.crt", "san"} {
		if files[name] != nil {
			issued++
		}
	}
	if issued != 0 && issued != 3 {
		return req, refuse("server.key, server.crt and san come together")
	}
	var err error
	if req.Host, req.Sites, err = parseSites(string(files["sites"])); err != nil {
		return req, err
	}
	if err := checkCA(files["ca.crt"]); err != nil {
		return req, err
	}
	req.CA = files["ca.crt"]
	if issued == 3 {
		if _, err := tls.X509KeyPair(files["server.crt"], files["server.key"]); err != nil {
			return req, refuse("server.crt and server.key are not a certificate and its key: %v", err)
		}
		san := string(files["san"])
		if san == "" || len(san) > 2048 || strings.Trim(san, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:.,-") != "" {
			return req, refuse("san holds names and addresses only (DNS:NAME,IP:ADDRESS,...)")
		}
		req.Key, req.Cert, req.SAN = files["server.key"], files["server.crt"], files["san"]
	}
	return req, nil
}

// checkCA: one PEM certificate, of a certificate authority.
func checkCA(raw []byte) error {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return refuse("ca.crt is not one PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		return refuse("ca.crt is not a certificate authority's certificate")
	}
	return nil
}

// parseSites reads `host NAME` once and `site NAME PORT TO BODY_MB` lines,
// and checks each as https.toml is checked: a lowercase name, its own port
// of 1024 or above, forwarding to http://IPV4:PORT on a loopback, private
// or tailnet address, a body limit of 1 to 4096 MB.
func parseSites(text string) (string, []httpsSite, error) {
	host := ""
	var sites []httpsSite
	names, ports := map[string]bool{}, map[int]bool{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
			continue
		case f[0] == "host" && len(f) == 2 && host == "":
			if !HostName(f[1]) {
				return "", nil, refuse("host %q is not a DNS name", f[1])
			}
			host = f[1]
		case f[0] == "site" && len(f) == 5:
			port, perr := strconv.Atoi(f[2])
			body, berr := strconv.Atoi(f[4])
			switch {
			case !siteName(f[1]) || names[f[1]]:
				return "", nil, refuse("site names are lowercase words, each once: %q", f[1])
			case perr != nil || port < 1024 || port > 65535 || reservedPorts[port] || ports[port]:
				return "", nil, refuse("%s needs its own port of 1024 or above", f[1])
			case !upstream(f[3]):
				return "", nil, refuse("%s must forward to http://PRIVATE-IP:PORT on this device", f[1])
			case berr != nil || body < 1 || body > 4096:
				return "", nil, refuse("%s: the body limit is 1 to 4096 MB", f[1])
			}
			names[f[1]], ports[port] = true, true
			sites = append(sites, httpsSite{Name: f[1], Port: port, To: f[3], BodyMB: body})
		default:
			return "", nil, refuse("sites: %q is neither `host NAME` nor `site NAME PORT TO BODY_MB`", strings.TrimSpace(line))
		}
	}
	if host == "" {
		return "", nil, refuse("sites names no host")
	}
	if len(sites) > 64 {
		return "", nil, refuse("at most 64 sites")
	}
	return host, sites, nil
}

func siteName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if b := name[i]; !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
			return false
		}
	}
	return true
}

// upstream: http://IPV4:PORT and nothing more, with a loopback, private or
// tailnet (100.64.0.0/10) address.
func upstream(to string) bool {
	rest, ok := strings.CutPrefix(to, "http://")
	if !ok {
		return false
	}
	ap, err := netip.ParseAddrPort(rest)
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 || ap.String() != rest {
		return false
	}
	a := ap.Addr()
	return a.IsLoopback() || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// siteConf is one site's nginx file, the same text the Rust fallback writes
// (testdata/https-site.conf is both sides' check). HTTP/1.1 only: the sites
// behind it (a GUI, git, push notices) need nothing of HTTP/2, which is where
// nginx's remote code execution of 2026-11-18 lived (CVE-2026-123007 and
// CVE-2026-123633). Without `http2` on the listen
// line every nginx from 1.9.5 on serves HTTP/1.1 only.
func siteConf(host string, s httpsSite) string {
	return fmt.Sprintf(`# lmice https: %[1]s (managed by `+"`lmice https apply`"+`; edit https.toml instead)
server {
    listen %[2]d ssl;
    server_name %[3]s;
    ssl_certificate /etc/lmice/tls/server.crt;
    ssl_certificate_key /etc/lmice/tls/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:lmice:1m;
    client_max_body_size %[4]dm;
    location / {
        proxy_pass %[5]s;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 600s;
        proxy_buffering off;
    }
}
`, s.Name, s.Port, host, s.BodyMB, s.To)
}

const upgradeConf = "# lmice https: WebSocket upgrades (managed by `lmice https apply`)\nmap $http_upgrade $connection_upgrade { default upgrade; '' close; }\n"

// siteConfs are the files /etc/nginx/conf.d/lmice-*.conf should hold.
func siteConfs(req httpsRequest) map[string]string {
	confs := map[string]string{"lmice-upgrade.conf": upgradeConf}
	for _, s := range req.Sites {
		confs["lmice-"+s.Name+".conf"] = siteConf(req.Host, s)
	}
	return confs
}

func runHTTPS(c *call, args []string) error {
	if len(args) != 1 || args[0] != "apply" {
		return refuse("https apply, with the bundle on stdin")
	}
	req, err := readHTTPSBundle(c.stdin)
	if err != nil {
		return err
	}
	c.words = append(c.words, "apply")
	for _, s := range req.Sites {
		c.words = append(c.words, s.Name+":"+strconv.Itoa(s.Port))
	}
	host, _ := os.Hostname()
	if program("nginx") == "" && program("apt-get") == "" && program("pacman") != "" {
		// Arch and Omarchy: -S --needed without -y installs from the lists
		// as they are (no partial upgrade), which Omarchy's update guard
		// lets pass.
		if err := c.quiet("pacman", "-S", "--needed", "--noconfirm", "nginx"); err != nil {
			return fmt.Errorf("pacman -S nginx: %w", err)
		}
		c.say("installed", "nginx")
	}
	if program("nginx") == "" {
		if program("apt-get") == "" {
			return fmt.Errorf("nginx is not installed on %s and neither apt-get nor pacman is there to install it", host)
		}
		apt := func(args ...string) error {
			cmd, err := c.command("apt-get", args...)
			if err != nil {
				return err
			}
			cmd.Env = env("DEBIAN_FRONTEND=noninteractive")
			cmd.Stdout = nil
			return cmd.Run()
		}
		// A machine whose package lists were never read (a fresh image)
		// has them read once.
		if err := apt("install", "-y", "-q", "nginx"); err != nil {
			if err := apt("update", "-q"); err != nil {
				return fmt.Errorf("apt-get update: %w", err)
			}
			if err := apt("install", "-y", "-q", "nginx"); err != nil {
				return fmt.Errorf("apt-get install nginx: %w", err)
			}
		}
		// Debian's default site listens on port 80 everywhere; move it aside.
		if info, err := os.Lstat(nginxSites); err == nil && info.Mode()&os.ModeSymlink != 0 {
			if err := os.Rename(nginxSites, movedSite); err != nil {
				return err
			}
		}
		c.say("installed", "nginx")
	}
	if err := os.MkdirAll(tlsDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(nginxConfD, 0o755); err != nil {
		return err
	}
	included, err := includeConfD()
	if err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(tlsDir), 0o755); err != nil {
		return err
	}
	changed := included
	if req.Key != nil {
		for _, f := range []struct {
			name string
			data []byte
			mode os.FileMode
		}{{"server.key", req.Key, 0o600}, {"server.crt", req.Cert, 0o644}, {"san", req.SAN, 0o644}} {
			if err := writeFile(filepath.Join(tlsDir, f.name), string(f.data), f.mode); err != nil {
				return err
			}
		}
		c.say("issued", req.Host)
		changed = true
	}
	if old, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt")); err != nil || !bytes.Equal(old, req.CA) {
		if err := writeFile(filepath.Join(tlsDir, "ca.crt"), string(req.CA), 0o644); err != nil {
			return err
		}
		changed = true
	}
	// A port another program holds (tailscale serve, a service) is refused.
	for _, s := range req.Sites {
		out, _ := c.output("ss", "-ltnpH", "sport = :"+strconv.Itoa(s.Port))
		for _, line := range lines(out) {
			if !strings.Contains(line, `"nginx"`) {
				_, after, _ := strings.Cut(line, `users:(("`)
				who, _, _ := strings.Cut(after, `"`)
				return fmt.Errorf("port %d is already in use on %s: %s", s.Port, host, who)
			}
		}
	}
	confs := siteConfs(req)
	current, err := filepath.Glob(filepath.Join(nginxConfD, "lmice-*.conf"))
	if err != nil {
		return err
	}
	same := len(current) == len(confs)
	for _, path := range current {
		old, err := os.ReadFile(path)
		same = same && err == nil && confs[filepath.Base(path)] == string(old)
	}
	if !same {
		if err := swapConfs(c, current, confs); err != nil {
			return err
		}
		changed = true
	}
	_ = c.quiet("systemctl", "enable", "--now", "nginx")
	if changed {
		if err := c.quiet("systemctl", "reload", "nginx"); err != nil {
			return err
		}
	}
	if err := openPorts(c, req.Sites); err != nil {
		return err
	}
	now, _ := filepath.Glob(filepath.Join(nginxConfD, "lmice-*.conf"))
	c.say("applied", strconv.Itoa(len(now)))
	return nil
}

// includeConfD makes nginx read the sites' folder: Debian's nginx.conf
// includes conf.d already, Arch's has no such line, so there it goes in
// at the top of the http block (nginx.conf kept as .bak-DATE). True when
// it was added.
func includeConfD() (bool, error) {
	text, err := os.ReadFile(nginxConf)
	if err != nil {
		return false, nil
	}
	if confDIncluded(string(text)) {
		return false, nil
	}
	out, ok := withConfD(string(text))
	if !ok {
		return false, fmt.Errorf("%s has no http block to include %s/*.conf in", nginxConf, nginxConfD)
	}
	if err := keepAside(nginxConf, out); err != nil {
		return false, err
	}
	return true, writeFile(nginxConf, out, 0o644)
}

// confDIncluded: a line, not a comment, includes the sites' folder.
func confDIncluded(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "include") && (strings.Contains(line, nginxConfD+"/*.conf") || strings.Contains(line, " conf.d/*.conf")) {
			return true
		}
	}
	return false
}

// withConfD is text with the include line after the first `http {`.
func withConfD(text string) (string, bool) {
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		fields := strings.Fields(strings.ReplaceAll(line, "{", " { "))
		if len(fields) >= 2 && fields[0] == "http" && fields[1] == "{" {
			add := "    include " + nginxConfD + "/*.conf;  # lmice https\n"
			if !strings.HasSuffix(line, "\n") {
				add = "\n" + add
			}
			return strings.Join(lines[:i+1], "") + add + strings.Join(lines[i+1:], ""), true
		}
	}
	return text, false
}

// swapConfs puts the new site files in place only if nginx accepts them:
// the old ones wait in lmice-previous and come back when it does not.
func swapConfs(c *call, current []string, confs map[string]string) error {
	previous := filepath.Join(nginxConfD, "lmice-previous")
	if err := os.MkdirAll(previous, 0o755); err != nil {
		return err
	}
	for _, path := range current {
		if err := os.Rename(path, filepath.Join(previous, filepath.Base(path))); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(confs))
	for name := range confs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeFile(filepath.Join(nginxConfD, name), confs[name], 0o644); err != nil {
			return err
		}
	}
	cmd, err := c.command("nginx", "-t")
	if err != nil {
		return err
	}
	var test bytes.Buffer
	cmd.Stdout, cmd.Stderr = nil, &test
	if err := cmd.Run(); err != nil {
		for _, name := range names {
			os.Remove(filepath.Join(nginxConfD, name))
		}
		back, _ := filepath.Glob(filepath.Join(previous, "lmice-*.conf"))
		for _, path := range back {
			os.Rename(path, filepath.Join(nginxConfD, filepath.Base(path)))
		}
		os.Remove(previous)
		why := ""
		for _, line := range lines(test.String()) {
			why = line
			if strings.Contains(line, "emerg") || strings.Contains(line, "error") {
				break
			}
		}
		return fmt.Errorf("nginx refused the configuration: %s", why)
	}
	return os.RemoveAll(previous)
}

// openPorts lets the sites' ports in on LinuxMice's WireGuard (lmice0) when
// ufw is on; the tailnet is open already, the LAN never. A rule it made
// before (comment lmice-https, on any interface: a rebuild may have put one
// on the LAN) whose port no site has any more is deleted, IPv4 and IPv6 in
// one ufw delete, as the shell fallback does.
func openPorts(c *call, sites []httpsSite) error {
	if program("ufw") == "" {
		return nil
	}
	status, err := c.output("ufw", "status")
	if err != nil || !strings.Contains(status, "Status: active") {
		return nil
	}
	keep := map[string]bool{}
	for _, s := range sites {
		port := strconv.Itoa(s.Port)
		keep[port] = true
		if strings.Contains("\n"+status, "\n"+port+"/tcp on lmice0 ") {
			continue
		}
		if err := c.quiet("ufw", "allow", "in", "on", "lmice0", "to", "any", "port", port, "proto", "tcp", "comment", "lmice-https"); err != nil {
			return err
		}
	}
	added, err := c.output("ufw", "show", "added")
	if err != nil {
		return fmt.Errorf("ufw show added: %w", err)
	}
	for _, line := range lines(added) {
		iface, port, ok := httpsRule(line)
		if !ok || keep[port] {
			continue
		}
		if err := c.quiet("ufw", "delete", "allow", "in", "on", iface, "to", "any", "port", port, "proto", "tcp", "comment", "lmice-https"); err != nil {
			return err
		}
		c.say("closed", port+" on "+iface)
	}
	return nil
}

// httpsRule reads a rule openPorts made, as `ufw show added` prints it:
// `ufw allow in on IFACE to any port PORT proto tcp comment 'lmice-https'`.
func httpsRule(line string) (iface, port string, ok bool) {
	f := strings.Fields(line)
	if len(f) != 13 || strings.Join(f[:4], " ") != "ufw allow in on" || strings.Join(f[5:8], " ") != "to any port" || strings.Join(f[9:], " ") != "proto tcp comment 'lmice-https'" {
		return "", "", false
	}
	iface, port = f[4], f[8]
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", "", false
	}
	if iface[0] == '-' || strings.Trim(iface, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
		return "", "", false
	}
	return iface, port, true
}
