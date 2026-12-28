//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// A hub's made-up firewall (iptables -S), ufw and WireGuard, recorded.
const (
	hubIptables = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N DOCKER-USER\n-N lmice-docker\n-N lmice-forward\n-N lmice-out\n" +
		"-A FORWARD -i lmice0 -p icmp -j lmice-forward\n-A FORWARD -j DOCKER-USER\n-A OUTPUT -o lmice0 -j lmice-out\n-A DOCKER-USER -j lmice-docker\n" +
		"-A lmice-docker -i lmice0 -j DROP\n-A lmice-forward -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n-A lmice-forward -j DROP\n-A lmice-out -o lmice0 -d 10.78.0.0/24 -j DROP\n"
	hubUfwVerbose = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n22/tcp on lmice0           ALLOW IN    10.78.0.2                  # lmice-admin\n"
	hubUfwAdded   = "Added user rules (see 'ufw status' for running firewall):\nufw allow in on lmice0 from 10.78.0.2 to any port 22 proto tcp comment 'lmice-admin'\nufw allow 51820/udp\n"
	hubConfText   = "[Interface]\nAddress = 10.78.0.1/24\nListenPort = 51820\nPrivateKey = SECRETPRIVATEKEYhub=\n\n" +
		"# laptop (admin, lmice server members add, 2026-11-18)\n[Peer]\nPublicKey = cGVlcmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\nAllowedIPs = 10.78.0.2/32\n\n" +
		"# phone (person, lmice server members add, 2026-11-19)\n[Peer]\nPublicKey = cGVlcmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=\nPresharedKey = SECRETPSKphone=\nAllowedIPs = 10.78.0.3/32\n"
	hubWGDump = "SECRETPRIVATEKEYhub=\taHViaHViaHViaHViaHViaHViaHViaHViaHViaHViaHU=\t51820\toff\n" +
		"cGVlcmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\t(none)\t198.51.100.7:40000\t10.78.0.2/32\t1765000000\t1000\t2000\toff\n" +
		"cGVlcmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=\tSECRETPSKphone=\t(none)\t10.78.0.3/32\t0\t0\t0\t25\n"
)

// hubStandIns is a folder of stand-ins for a hub: sudo writes what it was
// asked and runs it with /etc/wireguard/ moved to the hub's own folder, and
// wg, iptables, ufw, ip and systemctl answer from the recorded state.
func hubStandIns(t *testing.T) (bin, asked string) {
	t.Helper()
	bin, dir := t.TempDir(), t.TempDir()
	asked = filepath.Join(bin, "asked")
	wg := filepath.Join(dir, "wireguard")
	os.Mkdir(wg, 0o700)
	os.WriteFile(filepath.Join(wg, "lmice0.conf"), []byte(hubConfText), 0o600)
	for name, body := range map[string]string{"iptables-S": hubIptables, "ufw-verbose": hubUfwVerbose, "ufw-added": hubUfwAdded, "dump": hubWGDump} {
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
	}
	scripts := map[string]string{
		"sudo": `echo "$*" >> ` + asked + `
[ "$1" = -n ] && shift
n=$#
for a; do set -- "$@" "$(printf '%s' "$a" | sed "s#/etc/wireguard/#` + wg + `/#g")"; done
shift "$n"
exec "$@"`,
		"wg": `case "$*" in
"show lmice0 public-key") echo aHViaHViaHViaHViaHViaHViaHViaHViaHViaHViaHU= ;;
"show lmice0 dump") cat ` + filepath.Join(dir, "dump") + ` ;;
*) exit 1 ;;
esac`,
		"iptables": `f=` + filepath.Join(dir, "iptables-S") + `
case "$1" in
-S) awk -v c="$2" '($1 == "-N" || $1 == "-A" || $1 == "-P") && $2 == c { print; n++ } END { exit n ? 0 : 1 }' "$f" ;;
-C) shift; grep -qxF -- "-A $*" "$f" ;;
-n) [ "$2" = -L ] && grep -qxF -- "-N $3" "$f" ;;
*) exit 2 ;;
esac`,
		"ufw": `case "$*" in
"status verbose") cat ` + filepath.Join(dir, "ufw-verbose") + ` ;;
"show added") cat ` + filepath.Join(dir, "ufw-added") + ` ;;
*) exit 1 ;;
esac`,
		"ip":        `case "$*" in "link show lmice0") exit 0 ;; "link show"*) exit 1 ;; esac`,
		"systemctl": `echo enabled`,
	}
	for name, body := range scripts {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	return bin, asked
}

// lmice server members' read-only callers (lmice intrusion naming a login
// from the fleet's WireGuard network, lmice ports kex) read the hub from a
// fresh snapshot and ask sudo nothing, with the same facts as the live read
// through sudo; lmice server members itself, and a read-only caller without
// a fresh snapshot, ask sudo as before.
func TestTheHubsMembersReadOnlyReadAsksSudoNothing(t *testing.T) {
	needsPOSIXShell(t)
	if os.Geteuid() == 0 {
		t.Skip("needs an account that is not root")
	}
	bin, asked := hubStandIns(t)
	env := []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + t.TempDir()}
	members := serverVars("members", "lmice0", "", "", nil) + serverSetupScript

	live := runWith(t, members, env...)
	b, _ := os.ReadFile(asked)
	if !strings.HasPrefix(string(b), "-n true\n") || !strings.Contains(string(b), "-n wg show lmice0 dump\n") || !strings.Contains(string(b), "-n ufw show added\n") {
		t.Fatalf("live: sudo asked %q\n%s", b, live)
	}
	if strings.Contains(live, "SECRET") {
		t.Fatalf("a key in the live read:\n%s", live)
	}

	// The snapshot: wireguard-confs as the probe takes it (its lines are
	// the live read's own, lmiceroot's test proves), and the firewall reads.
	var confs []string
	for _, l := range strings.Split(live, "\n") {
		k, _, _ := strings.Cut(l, "=")
		if slices.Contains([]string{"wg_file", "wg_secret", "wg_conf", "wg_psk", "wg_sum", "wg_pub", "wg_live", "wg_rules"}, k) {
			confs = append(confs, "lmice0 "+l)
		}
	}
	snap := freshSnapshot(t, map[string]string{
		"wireguard-confs":    strings.Join(confs, "\n") + "\n",
		"firewall-iptables":  hubIptables,
		"firewall-ufw":       hubUfwVerbose,
		"firewall-ufw-added": hubUfwAdded,
	})
	caller := strings.ReplaceAll(lmiceroot.CallerScript, testSnapshotDir, snap)
	os.Remove(asked)
	fromSnap := runWith(t, lmiceroot.SnapshotReadOnly+caller+members, env...)
	if b, _ := os.ReadFile(asked); len(b) > 0 {
		t.Fatalf("sudo asked %q\n%s", b, fromSnap)
	}
	same := func(raw string) []string {
		var out []string
		for _, l := range strings.Split(raw, "\n") {
			if !strings.HasPrefix(l, "root=") && !strings.HasPrefix(l, "now=") {
				out = append(out, l)
			}
		}
		slices.Sort(out)
		return out
	}
	if a, b := same(live), same(fromSnap); !slices.Equal(a, b) {
		t.Fatalf("live\n%s\nfrom the snapshot\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
	// The two probes can straddle a second. Compare handshake ages at
	// the same instant, one minute after the recorded handshake.
	const clock = "\nnow=1765000060\n"
	lf, sf := parseServerFacts(live+clock), parseServerFacts(fromSnap+clock)
	if !sf.root || !strings.Contains(fromSnap, "root=snapshot\n") || !reflect.DeepEqual(lf.hub, sf.hub) || fmt.Sprint(lf.ufwRules) != fmt.Sprint(sf.ufwRules) || lf.dockerUser != sf.dockerUser || lf.ufw != sf.ufw {
		t.Fatalf("live %+v\nfrom the snapshot %+v", lf, sf)
	}
	if len(sf.hub.members) != 2 || sf.hub.members[0].Name != "laptop" || sf.hub.members[1].Address != "10.78.0.3" || !sf.hub.fwdJump || !sf.hub.outJump || sf.hub.rulesLive != 4 || sf.dockerUser != "jump" || sf.hub.publicKey == "" {
		t.Fatalf("from the snapshot: %+v\n%s", sf.hub, fromSnap)
	}

	if age := sf.hub.members[0].SeenSecondsAgo; age == nil || *age != 60 {
		t.Fatal("expected a handshake 60 seconds before the comparison")
	}

	// A stale snapshot: caller.sh's access check and the live read, as before.
	os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprint(time.Now().Add(-time.Hour).Unix())), 0o640)
	os.Remove(asked)
	runWith(t, lmiceroot.SnapshotReadOnly+caller+members, env...)
	if b, _ := os.ReadFile(asked); !strings.HasPrefix(string(b), "-n true\n") || !strings.Contains(string(b), "-n wg show lmice0 dump\n") {
		t.Fatalf("stale: sudo asked %q", b)
	}
}
