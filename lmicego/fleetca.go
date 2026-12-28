package main

// The install lines over the fleet's own certificate authority (a fleet's
// head without Tailscale: until the fleet's domain has a
// certificate of its own, the head's HTTPS is lmice https's, signed by the
// fleet's own authority, which curl and PowerShell do not trust, and
// `lmice https trust` needs lmice already there).
//
// `lmice tools installer build` copies the authority's certificate
// (~/.config/linuxmice/ca/ca.crt, which lmice https makes) into the site as
// ca.crt when the authority may sign for the site's address (its name
// constraints permit the host: lmice https constrains it to the fleet's
// domain and the private ranges, so a site on a public certificate, such as
// Tailscale Serve's, never gets one), and keeps the file's SHA-256 in
// site.json. Every line printed for that site then carries that SHA-256:
//
//	Linux, macOS:  sh -c 'curl -fsSko lmice-ca.crt BASE/ca.crt && SHA-256 of
//	               it is SUM || stop; curl -fsSL --cacert lmice-ca.crt
//	               BASE/install.sh | LMICE_CACERT=$PWD/lmice-ca.crt sh'
//	Windows:       curl.exe -fsSko TEMP\lmice-ca.crt BASE/ca.crt; if its
//	               SHA-256 is SUM, Import-Certificate into the user's own
//	               Trusted Root (Windows asks the person once) and irm ... | iex
//
// The authority's certificate is the one thing fetched before it is
// trusted, and it is kept only when its SHA-256 is the one the line names,
// which came from the head itself (its GUI, or lmice tools installer over
// SSH): the same pin kubeadm's join takes for a cluster's authority. Every
// script and build after it is fetched with TLS checked against it, and
// every build is still checked against lmice's release key. The authority
// is name-constrained, so trusting it lets it vouch for the fleet's own
// names and private addresses only.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// caSiteFile is the authority's certificate in the install site, and
// caLineFile the name the lines keep it under where they run.
const (
	caSiteFile = "ca.crt"
	caLineFile = "lmice-ca.crt"
)

// fleetCAFile is the fleet's own authority lmice https made here.
func fleetCAFile(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "ca", "ca.crt")
}

// tlsAuthorityFile is the authority's certificate lmice https apply put
// beside this machine's site certificate, readable by every account: on a
// fleet's head the authority is the sudo account's (lmice https runs as
// that account) while the install site is the head account's.
var tlsAuthorityFile = "/etc/lmice/tls/ca.crt"

// siteAuthority is the fleet's authority's certificate (PEM, as lmice
// https wrote it) and its SHA-256, when the authority may sign for base's
// host; nothing otherwise (no authority here, or a site on a certificate of
// another issuer).
func siteAuthority(home, base string) ([]byte, string) {
	raw, err := os.ReadFile(fleetCAFile(home))
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = os.ReadFile(tlsAuthorityFile)
	}
	if err != nil || len(raw) > 64<<10 {
		return nil, ""
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, ""
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		return nil, ""
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || !authorityPermits(ca, u.Hostname()) {
		return nil, ""
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

// authorityPermits: the authority's name constraints permit host (a name
// in a permitted domain, an address in a permitted range). An authority
// without constraints permits nothing here: it is not lmice https's.
func authorityPermits(ca *x509.Certificate, host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		for _, r := range ca.PermittedIPRanges {
			if r.Contains(net.IP(a.AsSlice())) {
				return true
			}
		}
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range ca.PermittedDNSDomains {
		d = strings.ToLower(d)
		if strings.HasPrefix(d, ".") {
			if strings.HasSuffix(host, d) {
				return true
			}
		} else if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// pinnedUnix is a Linux and macOS line ("curl -fsSL URL | sh ...") that
// first takes the fleet's authority from base, keeps it only when its
// SHA-256 is sum, and fetches the script and every build with TLS checked
// against it. The line as it was when sum is "".
func pinnedUnix(line, base, sum string) string {
	rest, ok := strings.CutPrefix(line, "curl -fsSL ")
	address, tail, piped := strings.Cut(rest, " | sh")
	if sum == "" || !ok || !piped {
		return line
	}
	return "sh -c 'curl -fsSko " + caLineFile + " " + base + "/" + caSiteFile +
		" && (sha256sum || shasum -a 256) <" + caLineFile + " | grep -q ^" + sum +
		" || { echo \"lmice: " + base + "/" + caSiteFile + " is not the fleet authority this line names, or could not be read; nothing was installed\" >&2; exit 1; }" +
		"; curl -fsSL --cacert " + caLineFile + " " + address + " | LMICE_CACERT=$PWD/" + caLineFile + " sh" + tail + "'"
}

// pinnedWindows is a Windows line that first takes the fleet's authority
// from base and, when its SHA-256 is sum, adds it to the user's own Trusted
// Root (Windows asks the person once; no administrator), then runs the
// line. The line as it was when sum is "". A refused import (No in
// Windows' question, or an organisation's policy) stops the line there
// with Windows' own reason, instead of the line going on to fail on a
// certificate nobody trusts.
func pinnedWindows(line, base, sum string) string {
	if sum == "" || line == "" {
		return line
	}
	file := `"$env:TEMP\` + caLineFile + `"`
	return "curl.exe -fsSko " + file + " " + base + "/" + caSiteFile + "; if ((Get-FileHash " + file + ").Hash -eq '" + sum + "') { Import-Certificate " + file + " -CertStoreLocation Cert:\\CurrentUser\\Root -ErrorAction Stop | Out-Null; " + line + " } else { 'lmice: " + base + "/" + caSiteFile + " is not the fleet authority this line names, or could not be read; nothing was installed' }"
}

// pinLines makes every line of the report fetch over the fleet's
// authority, when the site carries one (sum).
func (r *InstallerReport) pinLines(base, sum string) {
	if sum == "" {
		return
	}
	r.CASHA256 = sum
	for _, l := range []*string{&r.Unix, &r.UnixWith, &r.UnixUninstall} {
		*l = pinnedUnix(*l, base, sum)
	}
	for _, l := range []*string{&r.Windows, &r.WindowsStandalone, &r.WindowsReach, &r.WindowsWith, &r.WindowsUninstall} {
		*l = pinnedWindows(*l, base, sum)
	}
	if site, ok := strings.CutSuffix(base, "/install"); ok && r.WindowsReach != "" && reachSiteURL.MatchString(site) {
		r.WindowsReachExe = "lmice fleet reach " + site + " --ca " + sum + " -y"
	}
}
