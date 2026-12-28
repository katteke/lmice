//go:build !windows

package lmiceroot

// The snapshot's WireGuard read (ADR 0123 part a), for lmice vpn's probe
// (vpn-probe.sh), which Attention and the GUI's VPN page run: which of
// /etc/wireguard's configs carry lmice's hook and its kill switch (the
// folder is root's alone), each link's newest handshake and its peers'
// endpoints (wg needs CAP_NET_ADMIN), and the bytes each link had received
// when they were read. About 650 sudo commands a day on a server before.
//
// No key leaves: of a config only whether two words are in it, of wg only
// the time and the endpoint, never a peer's key.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// WireGuardFile is the snapshot's WireGuard read, one fact a line:
//
//	conf IFACE HOOK KILL      a config in /etc/wireguard: 1 when it names
//	                          lmice's hook, 1 when it has the kill switch
//	handshake IFACE EPOCH     the link's newest handshake (0: none)
//	endpoint IFACE HOST:PORT  one peer's endpoint, as wg prints it
//	rx IFACE BYTES            what the link had received when read
const WireGuardFile = "wireguard"

// wireguardDir and sysClassNet are where configs and links are read (tests
// point them elsewhere).
var (
	wireguardDir = "/etc/wireguard"
	sysClassNet  = "/sys/class/net"
)

// takeWireGuard reads it now. A machine without WireGuard gets a file with
// no lines, so its readers ask sudo nothing; a wg that fails is an error
// (its readers fall back to sudo -n).
func takeWireGuard(ctx context.Context) (string, error) {
	var b strings.Builder
	confs, _ := filepath.Glob(filepath.Join(wireguardDir, "*.conf"))
	sort.Strings(confs)
	for _, c := range confs {
		raw, err := os.ReadFile(c)
		if err != nil {
			return "", err
		}
		name := strings.TrimSuffix(filepath.Base(c), ".conf")
		if !plainWord(name, 15) {
			continue
		}
		fmt.Fprintf(&b, "conf %s %s %s\n", name, bit(bytes.Contains(raw, []byte("lmice-vpn-beside"))), bit(bytes.Contains(raw, []byte("--kill-switch"))))
	}
	if program("wg") == "" {
		return b.String(), nil
	}
	read := func(what string) ([][]string, error) {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, err := snapshotRead(ctx, []string{"wg", "show", "all", what})
		if err != nil {
			return nil, fmt.Errorf("wg show all %s: %v", what, err)
		}
		var rows [][]string
		for _, line := range lines(string(out)) {
			// IFACE PEER-KEY VALUE: the key is dropped here.
			if f := strings.Fields(line); len(f) == 3 && plainWord(f[0], 15) {
				rows = append(rows, []string{f[0], f[2]})
			}
		}
		return rows, nil
	}
	shakes, err := read("latest-handshakes")
	if err != nil {
		return "", err
	}
	ends, err := read("endpoints")
	if err != nil {
		return "", err
	}
	newest := map[string]int64{}
	var links []string
	for _, r := range shakes {
		n, _ := strconv.ParseInt(r[1], 10, 64)
		if _, seen := newest[r[0]]; !seen {
			links = append(links, r[0])
		}
		if n > newest[r[0]] {
			newest[r[0]] = n
		}
	}
	for _, l := range links {
		fmt.Fprintf(&b, "handshake %s %d\n", l, newest[l])
		if raw, err := os.ReadFile(filepath.Join(sysClassNet, l, "statistics", "rx_bytes")); err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil {
				fmt.Fprintf(&b, "rx %s %d\n", l, n)
			}
		}
	}
	for _, r := range ends {
		if r[1] != "(none)" && !strings.ContainsAny(r[1], " \t") {
			fmt.Fprintf(&b, "endpoint %s %s\n", r[0], r[1])
		}
	}
	return b.String(), nil
}

func bit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
