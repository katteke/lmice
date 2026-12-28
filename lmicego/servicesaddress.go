package main

// A service's address to open, as lmice https serves it. A services
// integration reports the address a service listens on
// (http://HOST:3000); where `lmice https` (ADR 0066) serves that port
// behind nginx with the fleet's certificate, the service's own settings
// name the HTTPS address, and the plain one shows a warning or breaks its
// sign-in. So every service row that lmice reports (lmice selfhost, lmice
// find, lmice services --fleet, and the GUI over them) carries the site's
// address instead: https://DEVICE.DOMAIN:PORT, the name `lmice https`
// gives the device's certificate.
//
// The sites are the device's own https.toml (~/.config/linuxmice/https.toml
// there, the file `lmice https` reads and writes), read by the same script
// that asks the integration, so a site on one device never applies to
// another. The domain is the fleet file's https_domain, as `lmice https`
// reads it, else fleet.internal.

import (
	"net/url"
	"strconv"
	"strings"

	"linuxmice/lmicego/internal/toml"
)

// The lines around https.toml in the declared script's output.
const (
	sitesBegin = "https=begin"
	sitesEnd   = "https=end"
)

// sitesScript prints the device's https.toml between sitesBegin and
// sitesEnd, when it has one.
const sitesScript = `f="$HOME/.config/linuxmice/https.toml"
if [ -f "$f" ]; then echo "` + sitesBegin + `"; head -c 65536 "$f"; echo; echo "` + sitesEnd + `"; fi
`

// defaultHTTPSDomain is the private domain of the sites when the fleet
// file names none (https.rs's domain()).
const defaultHTTPSDomain = "fleet.internal"

// fleetHTTPSDomain is the fleet file's https_domain, else fleet.internal;
// a variable the tests replace.
var fleetHTTPSDomain = func() string {
	l, err := loadFleetFile()
	if err != nil || !dnsDomain(l.File.Fleet.HTTPSDomain) {
		return defaultHTTPSDomain
	}
	return l.File.Fleet.HTTPSDomain
}

// dnsDomain: lowercase letters, digits, dots and hyphens, as a host name.
func dnsDomain(name string) bool {
	if name == "" || len(name) > 200 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// servedSite is one lmice https site: it listens on Port and forwards to
// the port Upstream.
type servedSite struct {
	Port     int
	Upstream int
}

// httpsSites reads https.toml's sites; what it cannot read is no site
// (`lmice https` itself says what is wrong with the file).
func httpsSites(text string) []servedSite {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	table, err := toml.Parse(text)
	if err != nil {
		return nil
	}
	var file struct {
		Site []struct {
			Port int    `toml:"port"`
			To   string `toml:"to"`
		} `toml:"site"`
	}
	if _, err := toml.Decode(table, &file); err != nil {
		return nil
	}
	var out []servedSite
	for _, s := range file.Site {
		u, err := url.Parse(s.To)
		if err != nil || u.Scheme != "http" {
			continue
		}
		upstream, err := strconv.Atoi(u.Port())
		if err != nil || upstream < 1 || upstream > 65535 || s.Port < 1024 || s.Port > 65535 {
			continue
		}
		out = append(out, servedSite{Port: s.Port, Upstream: upstream})
	}
	return out
}

// siteAddresses gives each row served by a site that site's address on
// host: a row whose plain http address is on the port a site forwards to,
// or, without an address, one listening on that port over TCP. An https
// address (Tailscale Serve's, a site's own) already opens as it is and is
// kept.
func siteAddresses(rows []serviceRow, host string, sites []servedSite) {
	if len(sites) == 0 || !dnsDomain(host) {
		return
	}
	siteFor := func(port int) (servedSite, bool) {
		for _, s := range sites {
			if s.Upstream == port {
				return s, true
			}
		}
		return servedSite{}, false
	}
	for i := range rows {
		row := &rows[i]
		if row.URL != "" {
			u, err := url.Parse(row.URL)
			if err != nil || u.Scheme != "http" {
				continue
			}
			port, err := strconv.Atoi(u.Port())
			if err != nil {
				continue
			}
			if s, ok := siteFor(port); ok {
				u.Scheme, u.Host = "https", host+":"+strconv.Itoa(s.Port)
				row.URL = u.String()
			}
			continue
		}
		for _, p := range row.Ports {
			number, rest, _ := strings.Cut(p, "/")
			port, err := strconv.Atoi(number)
			if err != nil || !strings.HasPrefix(rest, "tcp") {
				continue
			}
			if s, ok := siteFor(port); ok {
				row.URL = "https://" + host + ":" + strconv.Itoa(s.Port)
				break
			}
		}
	}
}
