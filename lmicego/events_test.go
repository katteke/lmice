package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The probe runs with the machine's own sh and awk on journal lines written
// the way `journalctl -o short-unix --no-hostname` writes them.
func TestEventsProbeCountsWithoutLines(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	now := time.Now()
	at := func(minutesAgo int) string {
		return fmt.Sprintf("%d.123456", now.Add(-time.Duration(minutesAgo)*time.Minute).Unix())
	}
	journal := []string{
		at(300) + " NetworkManager[812]: <info>  [1730.1] policy: set 'Wired connection 1' (eno1) as default for IPv4 routing and DNS",
		at(299) + " NetworkManager[812]: <info>  [1730.2] policy: set 'home' (wlp1s0) as default for IPv4 routing and DNS",
		at(299) + " NetworkManager[812]: <info>  [1730.2] policy: set 'home' (wlp1s0) as default for IPv6 routing and DNS",
		at(298) + " tailscaled[901]: LinkChange: major, rebinding. New state: interfaces.State{defaultRoute=eno1}",
		at(297) + " tailscaled[901]: LinkChange: major, rebinding: old: interfaces.State{defaultRoute=eno1} new: interfaces.State{defaultRoute=eno1} diff: numInterfaces: 26->27; numInterfaceIPs: 26->27; if br-a1c34ffc6dfa: added; ips br-a1c34ffc6dfa: added [172.29.0.1/16] rebind-reason=[ips-changed]",
		at(296) + " tailscaled[901]: LinkChange: major, rebinding: old: interfaces.State{defaultRoute=eno1} new: interfaces.State{defaultRoute=eno1} diff: HaveV6: true->false; if br-a1c34ffc6dfa flags: broadcast|multicast->up|broadcast|multicast|running; if veth0a1b2c3: added; ips veth0a1b2c3: added [fe80::1/64] rebind-reason=[ips-changed]",
		at(296) + " tailscaled[901]: LinkChange: major, rebinding: old: interfaces.State{defaultRoute=eno1} new: interfaces.State{defaultRoute=eno1} diff: numInterfaces: 9->10; numInterfaceIPs: 9->10; if lmvmtap1: added; ips lmvmtap1: added [192.168.251.1/24] rebind-reason=[ips-changed]",
		at(296) + " tailscaled[901]: LinkChange: major, rebinding: old: interfaces.State{defaultRoute=eno1} new: interfaces.State{defaultRoute=eno1} diff: if lmvmtap1 flags: broadcast|multicast->up|broadcast|multicast; if lmvmtap1 hwaddr: fe:8a:6c:4c:4a:d6->da:67:a1:ae:6c:66 rebind-reason=[ips-changed]",
		at(296) + " tailscaled[901]: LinkChange: major, rebinding: old: interfaces.State{defaultRoute=eno1} new: interfaces.State{defaultRoute=eno1} diff: numInterfaces: 12->10; if tap0: removed; if virbr0: removed; ips vnet3: [fe80::1/64]->[] rebind-reason=[ips-changed]",
		at(295) + " tailscaled[901]: LinkChange: major, rebinding: old: interfaces.State{defaultRoute=eno1} new: interfaces.State{defaultRoute=wlp1s0} diff: DefaultRoute: \"eno1\"->\"wlp1s0\"; ips wlp1s0: [] -> [192.0.2.10/24] rebind-reason=[default-route-changed]",
		at(294) + " tailscaled[901]: LinkChange: major, rebinding: old: interfaces.State{defaultRoute=eno1} new: interfaces.State{defaultRoute=eno1} diff: numInterfaces: 27->28; if vpn0: added; ips vpn0: added [10.2.0.2/32] rebind-reason=[ips-changed]",
		at(250) + " systemd[1]: foo.service: Scheduled restart job, restart counter is at 1.",
		at(240) + " systemd[1]: foo.service: Scheduled restart job, restart counter is at 2.",
		at(230) + " systemd[1]: foo.service: Scheduled restart job, restart counter is at 3.",
		at(220) + " systemd[1]: foo.service: Scheduled restart job, restart counter is at 4.",
		at(210) + " systemd[1]: foo.service: Scheduled restart job, restart counter is at 5.",
		at(205) + " systemd[2210]: bar.service: Failed with result 'exit-code'.",
		at(200) + " kernel: tmux: server[11729]: segfault at 10 ip 0000607522556c05 sp 00007ffc5c6d0af0 error 4 in tmux[8fc05,6075224e4000+af000]",
		at(200) + " systemd-coredump[11738]: Process 11729 (tmux: server) of user 1000 dumped core.",
		"                                         Stack trace of thread 11729:",
		"                                         #0  0x0000607522556c05 n/a (tmux + 0x8fc05) dumped core",
		at(190) + " kernel: tmux: server[11999]: segfault at 10 ip 0000607522556c05 sp 00007ffc5c6d0af0 error 4 in tmux[8fc05,6075224e4000+af000]",
		at(190) + " systemd-coredump[12001]: Process 11999 (tmux: server) of user 1000 dumped core.",
		"0 lmice-container-crash 31337",
		at(185) + " systemd-coredump[31340]: Process 31337 (Hyprland) of user 1000 dumped core.",
		at(180) + " kernel: Out of memory: Killed process 4242 (node) total-vm:9000kB",
		at(170) + " kernel: blk_update_request: I/O error, dev sda, sector 123 op 0x0:(READ)",
		at(169) + " kernel: blk_update_request: I/O error, dev loop3, sector 9 op 0x0:(READ)",
		at(160) + " kernel: e1000e 0000:00:1f.6 eno1: NIC Link is Down",
		at(160) + " kernel: e1000e 0000:00:1f.6 eno1: NIC Link is Up 1000 Mbps Half Duplex, Flow Control: None",
		at(159) + " kernel: e1000e 0000:00:1f.6 eno1: NIC Link is Down",
		at(159) + " kernel: e1000e 0000:00:1f.6 eno1: NIC Link is Up 1000 Mbps Full Duplex, Flow Control: None",
		at(158) + " kernel: e1000e 0000:00:1f.6 eno1: NIC Link is Down",
		at(150) + " sshd[777]: Failed password for invalid user alice from 10.9.8.7 port 4242 ssh2",
		at(149) + " sshd[777]: Invalid user bob from 10.9.8.7 port 4243",
		at(140) + " kernel: CPU3: Core temperature above threshold, cpu clock throttled (total events = 1)",
	}
	fixture := filepath.Join(dir, "journal.txt")
	if err := os.WriteFile(fixture, []byte(strings.Join(journal, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(dir, ".local/share/logs/RustDesk/server")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	rd := func(minutesAgo int, what string) string {
		return fmt.Sprintf("[%s.082103 %s] INFO [src/server/connection.rs:4798] #1085 Connection closed: %s",
			now.Add(-time.Duration(minutesAgo)*time.Minute).Format("2006-01-02 15:04:05"),
			now.Format("-07:00"), what)
	}
	rustdesk := []string{
		rd(60*30, "Timeout"), // outside the window
		rd(120, "Timeout"),
		rd(90, "Connection reset by peer"),
		rd(30, "Peer close"), // a person ended it
	}
	if err := os.WriteFile(filepath.Join(logs, "rustdesk_rCURRENT.log"), []byte(strings.Join(rustdesk, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader("HOURS=24\n" + eventsProbe)
	cmd.Env = append(os.Environ(), "EVENTS_FIXTURE="+fixture, "EVENTS_SYS="+dir, "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	for _, leak := range []string{"alice", "bob", "10.9.8.7", "Wired connection", "total-vm", "sector"} {
		if strings.Contains(string(out), leak) {
			t.Fatalf("the probe let %q out:\n%s", leak, out)
		}
	}
	d := parseEvents("box", string(out), 24)
	if d.Status != "ok" {
		t.Fatalf("status %s: %s", d.Status, d.Detail)
	}
	got := map[string]Event{}
	for _, e := range d.Events {
		got[e.Rule+" "+e.Key] = e
	}
	want := map[string]struct {
		count     int
		attention bool
	}{
		"route-change ":            {2, false},
		"tailscale-relink ":        {3, false}, // the container and VM networks not counted
		"unit-restart foo.service": {5, true},
		"unit-failed bar.service":  {1, false},
		"crash tmux: server":       {2, false},
		"oom ":                     {1, true},
		"storage sda":              {1, true},
		"link-down eno1":           {3, true},
		"ssh-failed ":              {2, false},
		"thermal ":                 {1, true},
		"remote-desktop-drop ":     {2, true},
	}
	for key, w := range want {
		e, ok := got[key]
		if !ok {
			t.Errorf("no %q in %+v", key, got)
			continue
		}
		if e.Count != w.count || e.Attention != w.attention {
			t.Errorf("%s: count %d attention %v, want %d %v", key, e.Count, e.Attention, w.count, w.attention)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d events, want %d: %+v", len(got), len(want), got)
	}
	if p := got["route-change "].Parts; p != "eno1 1, wlp1s0 1" {
		t.Errorf("route-change parts %q", p)
	}
	if p := got["remote-desktop-drop "].Parts; p != "reset 1, timeout 1" {
		t.Errorf("remote-desktop-drop parts %q", p)
	}
	if !strings.Contains(got["link-down eno1"].Detail, "half duplex 1 times") {
		t.Errorf("link-down detail %q", got["link-down eno1"].Detail)
	}
	if e := got["storage sda"]; e.Severity != "critical" || !strings.Contains(e.Fix, "smartctl -a /dev/sda") {
		t.Errorf("storage %+v", e)
	}
	if e := got["unit-restart foo.service"]; e.Title != "box: foo.service restarted 5 times in 24 h" || e.Fix != "lmice services logs foo.service --device box" {
		t.Errorf("unit-restart %+v", e)
	}
}

func TestEventsSaysWhatItCannotRead(t *testing.T) {
	d := parseEvents("vps", "now=1\nsince=1\nuser=alex\njournal=no-access\n", 24)
	if d.Status != "no-access" || !strings.Contains(d.Detail, "lmice fleet exec vps -- sudo usermod -aG systemd-journal alex") {
		t.Fatalf("%+v", d)
	}
	// A device whose data stays on it refuses fleet exec: its fix is at
	// the device itself.
	site := parseEvents("north", "now=1\nsince=1\nuser=admin\njournal=no-access\n", 24)
	journalFixAtTheDevice(&site)
	if strings.Contains(site.Detail, "fleet exec north") || !strings.Contains(site.Detail, "give it read access: at north itself (its data stays on it, so lmice fleet exec does not run there): sudo usermod -aG systemd-journal admin") {
		t.Fatalf("a local device's fix: %s", site.Detail)
	}
	// On a fleet's head lmice has no root: the fix is the owner's, in their
	// own terminal there.
	head := parseEvents("head", "now=1\nsince=1\nuser=lmice\njournal=no-access\n", 24)
	journalFixOnAHead(&head)
	if strings.Contains(head.Detail, "fleet exec") || !strings.Contains(head.Detail, "give it read access: the owner's choice, as lmice has no root on a fleet's head: in their own terminal on head, sudo -v, then sudo usermod -aG systemd-journal lmice") {
		t.Fatalf("a head's fix: %s", head.Detail)
	}
	d = parseEvents("mac", "unsupported=Darwin keeps its log elsewhere\n", 24)
	if d.Status != "unsupported" {
		t.Fatalf("%+v", d)
	}
	d = parseEvents("box", "now=1\nsince=1\nuser=x\njournal=ok\nevent=bogus|line\nevent=unit-failed|a.service|x|1|2\n", 24)
	if d.Status != "ok" || len(d.Events) != 0 {
		t.Fatalf("malformed lines must be skipped: %+v", d)
	}
}

func TestEventsHours(t *testing.T) {
	for _, bad := range [][]string{{"--hours", "0"}, {"--hours", "745"}, {"--hours", "x"}, {"--hours"}, {"--since", "1h"}} {
		if _, err := eventsHours(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	for args, want := range map[string]int{"": 24, "--hours 6": 6, "--hours=168": 168, "--hours 744": 744} {
		got, err := eventsHours(strings.Fields(args))
		if err != nil || got != want {
			t.Errorf("%q: %d %v, want %d", args, got, err, want)
		}
	}
}

// The fix in lmice events' own output does not send the reader to lmice
// events again.
func TestAnEventsFixDoesNotPointAtItself(t *testing.T) {
	for in, want := range map[string]string{
		"lmice events --device box shows when; turn the check off": "turn the check off",
		"reseat the cable; lmice events --device box shows when":   "reseat the cable",
		"lmice events --device other shows when; x":                "lmice events --device other shows when; x",
	} {
		if got := withoutItself(in, "box"); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// A stop without a shutdown is judged from each boot's own journal: the boot
// before a new one in the window either reached systemd-shutdown or not.
func TestEventsFindsAStopWithoutAShutdown(t *testing.T) {
	needsPOSIXShell(t)
	now := time.Now()
	at := func(minutesAgo int, rest string) string {
		return fmt.Sprintf("%d.500000 %s", now.Add(-time.Duration(minutesAgo)*time.Minute).Unix(), rest)
	}
	clean := []string{
		at(3000, "kernel: Linux version 7.0.0"),
		at(2000, "systemd[1]: Reached target poweroff.target - System Power Off."),
		at(2000, "systemd-shutdown[1]: Syncing filesystems and block devices."),
		at(2000, "systemd-journald[299]: Journal stopped"),
	}
	unclean := []string{
		at(1900, "kernel: Linux version 7.0.0"),
		at(1900, "systemd-journald[300]: Journal stopped"), // a journald restart, no shutdown
		at(1900, "systemd-journald[301]: Journal started"),
		at(600, "kernel: [UFW BLOCK] IN=eth0"),
	}
	current := []string{at(590, "kernel: Linux version 7.0.0"), at(1, "systemd[1]: Started x.service.")}
	run := func(boots ...[]string) DeviceEvents {
		t.Helper()
		dir := t.TempDir()
		fixture := filepath.Join(dir, "journal.txt")
		if err := os.WriteFile(fixture, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for i, b := range boots {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprint(i)), []byte(strings.Join(b, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader("HOURS=24\n" + eventsProbe)
		cmd.Env = append(os.Environ(), "EVENTS_FIXTURE="+fixture, "EVENTS_BOOTS="+dir, "EVENTS_SYS="+dir, "HOME="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("probe: %v\n%s", err, out)
		}
		return parseEvents("server1", string(out), 24)
	}
	stops := func(d DeviceEvents) []Event {
		var out []Event
		for _, e := range d.Events {
			if e.Rule == "unclean-stop" {
				out = append(out, e)
			}
		}
		return out
	}

	// Unclean: the boot before the current one ends on a firewall line.
	got := stops(run(current, unclean, clean))
	if len(got) != 1 {
		t.Fatalf("unclean: %+v", got)
	}
	e := got[0]
	heard, back := stamp(now.Add(-600*time.Minute).Unix()), stamp(now.Add(-590*time.Minute).Unix())
	if !e.Attention || e.Severity != "warn" || e.First != heard || e.Last != back || e.Count != 1 {
		t.Fatalf("unclean: %+v", e)
	}
	if e.Title != "server1: stopped without shutting down, last heard "+heard+", back "+back {
		t.Errorf("title %q", e.Title)
	}
	if e.Fix != "lmice services --device server1 (what runs now) and lmice health --device server1" || strings.Contains(e.Detail, " First ") {
		t.Errorf("fix %q detail %q", e.Fix, e.Detail)
	}
	if text := textEvents(EventsReport{Devices: []DeviceEvents{{Device: "server1", Status: "ok", Events: got}}}); !strings.Contains(text, heard+" to "+back) {
		t.Errorf("text:\n%s", text)
	}

	// Clean reboot: the boot before reached systemd-shutdown.
	shutDown := append(append([]string{}, unclean...), at(595, "systemd-shutdown[1]: Syncing filesystems and block devices."))
	if got := stops(run(current, shutDown, clean)); len(got) != 0 {
		t.Fatalf("clean: %+v", got)
	}
	// One boot: nothing to judge.
	if got := stops(run(current)); len(got) != 0 {
		t.Fatalf("one boot: %+v", got)
	}
	// A boot that began before the window: the stop before it is not in it.
	old := []string{at(2*24*60, "kernel: Linux version 7.0.0"), at(1, "systemd[1]: Started x.service.")}
	if got := stops(run(old, unclean)); len(got) != 0 {
		t.Fatalf("outside the window: %+v", got)
	}
}

func TestTransientFailuresUseJournalInsteadOfFoldedName(t *testing.T) {
	for _, key := range []string{"run-pN-iN.service", "worker.service"} {
		raw := "now=7\nsince=1\nuser=test\njournal=ok\nevent=unit-failed|" + key + "|4|2|6\n"
		d := parseEvents("host", raw, 12)
		if len(d.Events) != 1 || !d.Events[0].Attention || d.Events[0].Count != 4 {
			t.Fatalf("lost failures: %+v", d)
		}
		e := d.Events[0]
		if key == "worker.service" {
			if e.Fix != "lmice services logs worker.service --device host" {
				t.Fatal(e.Fix)
			}
			continue
		}
		if strings.Contains(e.Title+e.Fix, key) || !strings.Contains(e.Fix, "journalctl --since=-12h --unit='run-p*-i*.service'") {
			t.Fatalf("transient failures: %+v", e)
		}
		journalFixAtTheDevice(&d)
		if !strings.HasPrefix(d.Events[0].Fix, "at host itself: journalctl") {
			t.Fatal(d.Events[0].Fix)
		}
	}
}
