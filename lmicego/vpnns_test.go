package main

import (
	"strings"
	"testing"
)

// vpnNSLines is a namespace read as vpn-probe.sh prints it: its tunnel
// wgt the default route, a veth to the host, a NAT-PMP unit's port.
const vpnNSLines = `ns=tun1
ns_unit_tun1=client-tun1.service
ns_unit_tun1=tun1-natpmp.service
ns_route_tun1=wgt 00000000 00000000 0001 00000000
ns_route_tun1=veth-n 00C8C80A 00000000 0001 FCFFFFFF
ns_rx_tun1=wgt 4461992
ns_natpmp_tun1=tun1-natpmp.service
ns_port_tun1=40001 3600
`

func TestVPNNamespaceIsARowOfItsOwn(t *testing.T) {
	rows := judgeVPNNamespaces("box1", parseVPNProbe(vpnNSLines))
	if len(rows) != 1 {
		t.Fatalf("%+v", rows)
	}
	row := rows[0]
	if row.Namespace != "tun1" || row.Interface != "wgt" || row.Status != "on" || row.ForwardedPort != "40001" || row.broken() ||
		strings.Join(row.Routes, "; ") != "default dev wgt; 10.200.200.0/30 dev veth-n" {
		t.Fatalf("%+v", row)
	}
	if c := vpnCheckNamed(row, "route"); c.State != "ok" || c.Detail != "the only way out is wgt; veth-n reaches only its own network (no gateway)" {
		t.Fatalf("%+v", c)
	}
	if c := vpnCheckNamed(row, "handshake"); c.State != "unknown" || !strings.Contains(c.Detail, "wgt has received 4 MB") {
		t.Fatalf("%+v", c)
	}
	if c := vpnCheckNamed(row, "port"); c.State != "ok" || c.Detail != "40001 (tun1-natpmp.service logged it 1 h ago)" {
		t.Fatalf("%+v", c)
	}
	if len(vpnFindings(row)) != 0 || !strings.HasPrefix(textVPN(row), "box1, namespace tun1: on: only wgt leads out\n") {
		t.Fatalf("%s", textVPN(row))
	}
	// A failure logged after the port, and a live handshake.
	row = judgeVPNNamespaces("box1", parseVPNProbe(vpnNSLines+"ns_port_failed_tun1=600\nns_handshake_tun1=wgt 40\nns_wg_tun1=wgt\n"))[0]
	if c := vpnCheckNamed(row, "port"); c.State != "unknown" || !strings.Contains(c.Detail, "a failure 10 min ago, after that") {
		t.Fatalf("%+v", c)
	}
	if c := vpnCheckNamed(row, "handshake"); c.State != "ok" || row.broken() {
		t.Fatalf("%+v", c)
	}
}

func TestVPNNamespaceWithAnotherWayOutIsBroken(t *testing.T) {
	// A route through a gateway on the veth: traffic may leave without the
	// tunnel.
	row := judgeVPNNamespaces("box1", parseVPNProbe(vpnNSLines+"ns_route_tun1=veth-n 00000000 02C8C80A 0003 00000080\n"))[0]
	if row.Status != "broken" || !row.broken() || vpnCheckNamed(row, "route").State != "broken" || !strings.Contains(row.Detail, "0.0.0.0/1 via 10.200.200.2 dev veth-n") {
		t.Fatalf("%+v", row)
	}
	f := vpnFindings(row)
	if len(f) != 1 || f[0].Subject != "box1/tun1" || f[0].Code != "namespace" || f[0].Action != nil || !strings.Contains(f[0].Detail, "via 10.200.200.2") {
		t.Fatalf("%+v", f)
	}
	// The tunnel without a default route: nothing leaves.
	row = judgeVPNNamespaces("box1", parseVPNProbe(strings.Replace(vpnNSLines, "ns_route_tun1=wgt 00000000 00000000 0001 00000000\n", "", 1)+"ns_wg_tun1=wgt\n"))[0]
	if row.Status != "broken" || !strings.Contains(vpnCheckNamed(row, "route").Detail, "no default route through wgt") {
		t.Fatalf("%+v", row)
	}
	// A namespace with no tunnel is no VPN: no row. One whose routes were
	// not read says so, and needs no one.
	if rows := judgeVPNNamespaces("box1", parseVPNProbe("ns=plain\nns_route_plain=eth0 00000000 0100000A 0003 00000000\n")); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
	if rows := judgeVPNNamespaces("box1", parseVPNProbe("ns=dark\n")); len(rows) != 1 || rows[0].Status != "n/a" || rows[0].broken() {
		t.Fatalf("%+v", rows)
	}
}
