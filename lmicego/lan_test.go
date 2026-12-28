package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const lanProbeOutput = `@@host homeserver
@@route
[{"dst":"default","gateway":"192.0.2.1","dev":"eno1"}]
@@iface eno1
@@addr
[{"ifname":"eno1","address":"00:23:24:aa:bb:cc","addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64},{"family":"inet","local":"192.0.2.190","prefixlen":24}]}]
@@dhcp
DHCP4.OPTION[3]:dhcp_lease_time = 86400
DHCP4.OPTION[4]:dhcp_server_identifier = 192.0.2.1
DHCP4.OPTION[6]:domain_name_servers = 192.0.2.1
DHCP4.OPTION[7]:expiry = 1793555904
DHCP4.OPTION[9]:ip_address = 192.0.2.190
@@sweep
swept 192.0.2.190/24
@@neigh
[{"dst":"192.0.2.1","lladdr":"3c:f7:5d:00:00:01","state":["REACHABLE"]},{"dst":"192.0.2.50","lladdr":"aa:aa:aa:aa:aa:01","state":["STALE"]},{"dst":"192.0.2.65","lladdr":"cc:cc:cc:cc:cc:01","state":["STALE"]},{"dst":"192.0.2.9","state":["FAILED"]}]
@@names
192.0.2.50 homepc
`

func lanTestRouter() *lanRouterView {
	return &lanRouterView{
		SchemaVersion: lanReaderSchema,
		Router:        "192.0.2.1",
		Model:         "test router",
		Pool: &lanPool{
			Start:        "192.0.2.2",
			End:          "192.0.2.60",
			LeaseSeconds: 86400,
		},
		Reservations: []lanReservation{
			{MAC: "00:23:24:aa:bb:cc", IP: "192.0.2.190", Enabled: true},
			{MAC: "bb:bb:bb:bb:bb:02", IP: "192.0.2.202", Name: "till-2", Enabled: true},
		},
		Hosts: []lanRouterHost{
			{MAC: "aa:aa:aa:aa:aa:01", IP: "192.0.2.50", Name: "HomePC", Source: "dhcp", Link: "Ethernet"},
			{MAC: "dd:dd:dd:dd:dd:01", IP: "192.0.2.50", Name: "phone", Source: "dhcp", Link: "Wi-Fi 2.4GHz"},
			{MAC: "bb:bb:bb:bb:bb:02", IP: "192.0.2.9", Name: "till-2", Source: "dhcp", Link: "Ethernet"},
		},
	}
}

func TestLanProbeIsParsed(t *testing.T) {
	view := parseLanProbe(lanProbeOutput)
	if view.hostname != "homeserver" || view.iface != "eno1" || view.address != "192.0.2.190/24" || view.gateway != "192.0.2.1" {
		t.Fatalf("view = %+v", view)
	}
	if view.lease == nil || view.lease.Seconds != 86400 || view.lease.Server != "192.0.2.1" {
		t.Fatalf("lease = %+v", view.lease)
	}
	if len(view.neighbours) != 3 {
		t.Fatalf("neighbours = %+v (FAILED must be dropped)", view.neighbours)
	}
	if view.names["192.0.2.50"] != "homepc" || view.sweep != "swept 192.0.2.190/24" {
		t.Fatalf("names/sweep = %+v %q", view.names, view.sweep)
	}
}

func TestLanDisagreementsAreNamed(t *testing.T) {
	view := parseLanProbe(lanProbeOutput)
	devices, findings := lanJudge(view, lanTestRouter())
	count := func(code string) int {
		n := 0
		for _, f := range findings {
			if f.Code == code {
				n++
			}
		}
		return n
	}
	for _, want := range []struct {
		code string
		n    int
	}{
		{"ip-conflict", 1},
		{"reservation-ignored", 1},
		{"reservation-kept", 1},
		{"outside-pool", 1},
		{"unknown-to-router", 1},
		{"pool-usage", 1},
	} {
		if got := count(want.code); got != want.n {
			t.Errorf("%s: got %d, want %d", want.code, got, want.n)
		}
	}
	if findings[0].Severity != "warn" {
		t.Fatalf("warnings must come first, got %s", findings[0].Severity)
	}
	var own, till *lanSeen
	for i := range devices {
		if devices[i].ThisDevice {
			own = &devices[i]
		}
		if devices[i].IP == "192.0.2.9" {
			till = &devices[i]
		}
	}
	if own == nil || !own.Reserved || own.InPool == nil || *own.InPool {
		t.Fatalf("own = %+v", own)
	}
	if till == nil || len(till.SeenBy) != 1 || till.SeenBy[0] != "router" {
		t.Fatalf("till = %+v", till)
	}
}

func TestLanWithoutRouterAndErrors(t *testing.T) {
	view := parseLanProbe(lanProbeOutput)
	devices, findings := lanJudge(view, nil)
	if len(devices) != 4 {
		t.Fatalf("devices = %d", len(devices))
	}
	hasNoReader := false
	for _, f := range findings {
		if f.Code == "no-router-reader" {
			hasNoReader = true
		}
		if f.Severity == "warn" {
			t.Fatalf("unexpected warn: %+v", f)
		}
	}
	if !hasNoReader {
		t.Fatal("missing no-router-reader")
	}
	errView := parseLanProbe("@@error no ip command (not Linux?)\n")
	if errView.errText != "no ip command (not Linux?)" {
		t.Fatalf("errText = %q", errView.errText)
	}
}

func TestLanRangesSubnetsAndReservationDefault(t *testing.T) {
	pool := &lanPool{Start: "10.0.0.10", End: "10.0.0.20"}
	if in := lanInRange("10.0.0.15", pool); in == nil || !*in {
		t.Fatal("10.0.0.15 should be in pool")
	}
	if in := lanInRange("10.0.0.21", pool); in == nil || *in {
		t.Fatal("10.0.0.21 should be outside pool")
	}
	if lanInRange("nonsense", pool) != nil {
		t.Fatal("nonsense should return nil")
	}
	if !lanInSubnet("192.0.2.65", "192.0.2.190/24") || lanInSubnet("198.51.100.65", "192.0.2.190/24") {
		t.Fatal("subnet check failed")
	}
	if lanHours(86400) != "1 day" || lanHours(7200) != "2 h" {
		t.Fatal("hours mismatch")
	}
	var res lanReservation
	if err := json.Unmarshal([]byte(`{"mac":"aa:bb","ip":"10.0.0.2"}`), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Enabled {
		t.Fatal("reservation enabled should default to true")
	}
	if err := json.Unmarshal([]byte(`{"mac":"aa:bb","ip":"10.0.0.2","enabled":false}`), &res); err != nil {
		t.Fatal(err)
	}
	if res.Enabled {
		t.Fatal("reservation enabled=false should stay false")
	}
	if !strings.Contains(textLan(lanReport{Device: "box", RouterStatus: "none"}), "not read") {
		t.Fatal("textLan missing router hint")
	}
}
