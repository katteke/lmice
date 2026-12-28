package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var vpnSiteSuffix = regexp.MustCompile(`^[a-zA-Z]`)
var vpnSiteLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validateVPNSite(host string) error {
	if len(host) > 253 {
		return fmt.Errorf("--site needs a DNS hostname such as example.org")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 || !vpnSiteSuffix.MatchString(labels[len(labels)-1]) {
		return fmt.Errorf("--site needs a DNS hostname such as example.org")
	}
	for _, label := range labels {
		if !vpnSiteLabel.MatchString(label) {
			return fmt.Errorf("--site needs a DNS hostname such as example.org")
		}
	}
	return nil
}

func checkVPNSite(m Machine, this, iface, host string) vpnCheck {
	c := vpnCheck{Name: "site", State: "broken", Detail: host + " could not be checked through " + iface}
	if err := validateVPNSite(host); err != nil {
		c.Detail = err.Error()
		return c
	}
	if !vpnIfacePattern.MatchString(iface) {
		c.Detail = "invalid VPN interface"
		return c
	}
	// curl has no config file, proxy, redirect, or response body; bind to the
	// named interface and bound the complete operation.
	script := fmt.Sprintf("curl -q --noproxy '*' --interface %s --silent --show-error --max-time 12 --output /dev/null --write-out 'http=%%{http_code}\\n' https://%s/", "if!"+iface, host)
	out, err := vpnRun(m, this, script, "", 15*time.Second)
	code := strings.TrimSpace(vpnSaid(out, "http"))
	status, parseErr := strconv.Atoi(code)
	if err != nil || parseErr != nil || len(code) != 3 || status < 100 || status > 599 {
		return c
	}
	c.Detail = fmt.Sprintf("%s returned HTTP %d through %s", host, status, iface)
	if status >= 200 && status < 300 {
		c.State = "ok"
	}
	return c
}
