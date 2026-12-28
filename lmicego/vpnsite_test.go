package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidateVPNSite(t *testing.T) {
	for _, host := range []string{"example.com", "vpn.example.co.uk", "a-b.example"} {
		if err := validateVPNSite(host); err != nil {
			t.Errorf("%q: %v", host, err)
		}
	}
	for _, host := range []string{"", "localhost", "https://example.com", "example.com/path", "127.0.0.1", "[::1]", "-bad.example", "bad..example", "example.com;id", "--help.example"} {
		if err := validateVPNSite(host); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
}

func TestVPNSiteResponse(t *testing.T) {
	old := vpnRun
	t.Cleanup(func() { vpnRun = old })
	for _, tc := range []struct {
		reply string
		err   error
		ok    bool
	}{
		{"http=204", nil, true}, {"http=301", nil, false}, {"http=403", nil, false}, {"http=200", errors.New("transfer timed out"), false}, {"http=000", nil, false}, {"garbage", nil, false},
	} {
		vpnRun = func(m Machine, this, sh, ps string, timeout time.Duration) (string, error) {
			if !strings.Contains(sh, "curl -q --noproxy '*' --interface if!vpn0") || !strings.HasSuffix(sh, " https://example.org/") || strings.Contains(sh, "--location") {
				t.Fatalf("unexpected request %s", sh)
			}
			return tc.reply, tc.err
		}
		c := checkVPNSite(Machine{}, "", "vpn0", "example.org")
		if (c.State == "ok") != tc.ok {
			t.Errorf("%q (%v): %+v", tc.reply, tc.err, c)
		}
	}
}
