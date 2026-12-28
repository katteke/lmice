package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A command is judged by its program and the listed words among its
// arguments; a wrapper by the program it ran.
func TestRootKind(t *testing.T) {
	cases := []struct {
		program, inner, words, want string
	}{
		{"head", "", "", kindRead},
		{"iptables", "", "-S", kindRead},
		{"iptables", "", "-nvL -n -v -L", kindRead},
		{"iptables", "", "-A", kindChange},
		{"iptables", "", "-L -Z", kindChange},
		{"iptables", "", "", kindUnknown},
		{"nft", "", "list", kindRead},
		{"nft", "", "-c -f", kindRead},
		{"nft", "", "-f", kindChange},
		{"ufw", "", "status", kindRead},
		{"ufw", "", "", kindChange},
		{"systemctl", "", "is-active", kindRead},
		{"systemctl", "", "", kindChange},
		{"docker", "", "ps", kindRead},
		{"docker", "", "compose ps", kindRead},
		{"docker", "", "exec ls", kindRuns},
		{"docker", "", "restart logs", kindChange},
		{"tailscale", "", "serve status", kindRead},
		{"tailscale", "", "set", kindChange},
		{"tar", "", "-czf -c -z -f", kindRead},
		{"tar", "", "-x", kindChange},
		{"sysctl", "", "=", kindChange},
		{"sysctl", "", "", kindRead},
		{"find", "", "-delete", kindChange},
		{"find", "", "-exec", kindRuns},
		{"sh", "", "", kindRuns},
		{"env", "", "", kindRuns},
		{"nsenter", "ss", "", kindRead},
		{"nsenter", "nft", "-f", kindChange},
		{"env", "apt-get", "", kindChange},
		{"pacman", "", "-Qkk", kindRead},
		{"pacman", "", "-Qqo", kindRead},
		{"pacman", "", "-Syu --noconfirm", kindChange},
		{"pacman", "", "-S --needed nginx", kindChange},
		{"pacman", "", "-Xyz", kindChange},
		{"checkupdates", "", "", kindRead},
		{"omarchy", "", "update -y", kindChange},
		{"sudo -l", "", "", kindRead},
		{"lmice-root", "", "harden status", kindRead},
		{"lmice-root", "", "harden apply", kindChange},
		{"some-script.sh", "", "", kindUnknown},
		// A program that is not a wrapper keeps its own judgement.
		{"cat", "ss", "", kindRead},
	}
	for _, c := range cases {
		if got := rootKind(c.program, c.inner, strings.Fields(c.words)); got != c.want {
			t.Errorf("%s (%s) [%s]: %s, want %s", c.program, c.inner, c.words, got, c.want)
		}
	}
}

// The probe's header: every word and program is one shell word inside single
// quotes, so the lists cannot break the script.
func TestRootProbeHeader(t *testing.T) {
	h := rootProbeHeader(7)
	if !strings.HasPrefix(h, "DAYS=7\nPROGRAMS='") || !strings.Contains(h, " nsenter ") || !strings.Contains(h, "WORDS='") {
		t.Fatalf("header:\n%s", h)
	}
	for _, line := range strings.Split(strings.TrimSpace(h), "\n")[1:] {
		_, value, _ := strings.Cut(line, "=")
		if strings.Count(value, "'") != 2 || strings.ContainsAny(strings.Trim(value, "'"), "'\"\\$`\n") {
			t.Errorf("not one quoted list: %s", line)
		}
	}
	for _, w := range []string{"status", "-S", "restart", "="} {
		if !strings.Contains(h, " "+w+" ") && !strings.Contains(h, "'"+w+" ") {
			t.Errorf("word %q missing from the header", w)
		}
	}
}

// sudo's journal lines as journalctl -o json writes them, escapes included.
const rootuseJournal = `{"__REALTIME_TIMESTAMP":"1794099720995513","_SYSTEMD_UNIT":"user@1000.service","_SYSTEMD_USER_UNIT":"tmux-spawn-abe7276c-f92c-47d3-b386-af947b818a8d.scope","MESSAGE":"   ops : PWD=/home/u/secret-project ; USER=root ; COMMAND=/usr/sbin/iptables -w -nvL INPUT"}
{"__REALTIME_TIMESTAMP":"1794099720996468","_SYSTEMD_UNIT":"user@1000.service","_SYSTEMD_USER_UNIT":"tmux-spawn-abe7276c-f92c-47d3-b386-af947b818a8d.scope","MESSAGE":"pam_unix(sudo:session): session opened for user root(uid=0) by sleep(uid=1000)"}
{"__REALTIME_TIMESTAMP":"1794099730000000","_SYSTEMD_UNIT":"user@1000.service","_SYSTEMD_USER_UNIT":"lmice-attention.service","MESSAGE":"ops : PWD=/home/u ; USER=root ; COMMAND=/usr/bin/nsenter -t 4242 -n /usr/bin/ss -H -ltnp"}
{"__REALTIME_TIMESTAMP":"1794099740000000","_SYSTEMD_UNIT":"user@1000.service","_SYSTEMD_USER_UNIT":"lmice-attention.service","MESSAGE":"ops : PWD=/home/u ; USER=root ; COMMAND=/usr/bin/curl -H Authorization: Bearer hunter2-token https://example.invalid/x"}
{"__REALTIME_TIMESTAMP":"1794099750000000","_SYSTEMD_UNIT":"session-12.scope","MESSAGE":"ops : TTY=pts/3 ; PWD=/etc ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx.service"}
{"__REALTIME_TIMESTAMP":"1794099760000000","_SYSTEMD_UNIT":"session-12.scope","MESSAGE":"ops : TTY=pts/3 ; PWD=/etc ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx.service"}
{"__REALTIME_TIMESTAMP":"1794099770000000","_SYSTEMD_UNIT":"session-12.scope","MESSAGE":"lmagent : a password is required ; TTY=unknown ; PWD=/srv/work ; USER=root ; COMMAND=/usr/bin/apt-get install evil-package"}
{"__REALTIME_TIMESTAMP":"1794099780000000","_SYSTEMD_UNIT":"cron.service","MESSAGE":"root : PWD=/ ; USER=ops ; COMMAND=/bin/sh -c echo \"quoted ; COMMAND=/bin/rm\" > /tmp/x"}
{"__REALTIME_TIMESTAMP":"1794099790000000","_SYSTEMD_UNIT":"cron.service","MESSAGE":[115,117,100,111]}
{"__REALTIME_TIMESTAMP":"1794099800000000","_SYSTEMD_UNIT":"user@1000.service","_SYSTEMD_USER_UNIT":"lmice-https.service","MESSAGE":"ops : PWD=/home/u ; USER=root ; COMMAND=/usr/sbin/sysctl net.mptcp.enabled=0"}
{"__REALTIME_TIMESTAMP":"1794099810000000","_SYSTEMD_UNIT":"user@1000.service","MESSAGE":"ops : PWD=/home/u ; USER=root ; COMMAND=list"}
`

// The probe counts what sudo ran and sends only program names, listed
// words, units and accounts: a token, a working folder or a unit name in an
// argument never leaves.
func TestTheRootUseProbe(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	journal := filepath.Join(dir, "journal.json")
	if err := os.WriteFile(journal, []byte(rootuseJournal), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runScripts(t, rootProbeHeader(7)+rootuseProbe, "ROOTUSE_FIXTURE="+journal)
	// The probe's own clock (now=, since=) is not from the journal: on
	// 2026-11-18 around 19:10 UTC since= was 17944242xx and held "4242",
	// the fixture's process id, and the release check failed on it.
	var fromJournal []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "now=") && !strings.HasPrefix(line, "since=") {
			fromJournal = append(fromJournal, line)
		}
	}
	for _, secret := range []string{"hunter2", "Bearer", "secret-project", "example.invalid", "nginx.service", "evil-package", "4242", "INPUT", "/srv/work", "quoted", "/tmp/x"} {
		if strings.Contains(strings.Join(fromJournal, "\n"), secret) {
			t.Errorf("%q left the machine:\n%s", secret, out)
		}
	}
	for _, want := range []string{
		"journal=ok",
		"ran=iptables||-w -v -L|0|tmux-spawn-*.scope|ops|root|1|1794099720",
		"ran=nsenter|ss|-l -t -p|0|lmice-attention.service|ops|root|1|1794099730",
		"ran=curl|||0|lmice-attention.service|ops|root|1|1794099740",
		"ran=systemctl||restart|1|session-N.scope|ops|root|2|1794099760",
		"ran=sh||-c =|0|cron.service|root|ops|1|1794099780",
		"ran=sysctl||=|0|lmice-https.service|ops|root|1|1794099800",
		"ran=sudo -l|||0|user@N.service|ops|root|1|1794099810",
		"refused=apt-get|0|session-N.scope|lmagent|a password is required|1|1794099770",
		"unread=1",
		"done=ok",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	d := parseRootUse("box", out, 7)
	if d.Status != "ok" || d.Commands != 8 || d.Terminal != 2 || d.NoTerminal != 6 || d.Unread != 1 {
		t.Fatalf("counts: %+v", d)
	}
	if d.Read != 3 || d.Change != 3 || d.Runs != 1 || d.Unknown != 1 {
		t.Errorf("kinds: read %d change %d runs %d unknown %d", d.Read, d.Change, d.Runs, d.Unknown)
	}
	if p := d.Programs[0]; p.Program != "systemctl" || p.Commands != 2 || p.Change != 2 || p.Terminal != 2 || p.Last == "" {
		t.Errorf("first program: %+v", p)
	}
	units := map[string]RootUnit{}
	for _, u := range d.Units {
		units[u.Unit] = u
	}
	if u := units["lmice-attention.service"]; !u.LinuxMice || u.Commands != 2 || u.Read != 1 || u.Unknown != 1 {
		t.Errorf("attention's unit: %+v", u)
	}
	if units["session-N.scope"].LinuxMice || units["lmice-https.service"].Change != 1 {
		t.Errorf("units: %+v", d.Units)
	}
	if len(d.Refused) != 1 || d.Refused[0].By != "lmagent" || d.Refused[0].Terminal {
		t.Errorf("refused: %+v", d.Refused)
	}
	if len(d.As) != 2 || d.As[0].Name != "root" || d.As[0].Count != 7 {
		t.Errorf("as: %+v", d.As)
	}
	text := textRootUse(RootUseReport{Days: 7, Devices: []RootUseDevice{d}})
	for _, want := range []string{"box: 8 root commands through sudo in 7 days (1.1 a day): 2 from a terminal, 6 without one", "nsenter > ss", "lmice-attention.service *", "refused 1: apt-get by lmagent without a terminal"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// A journal the account cannot read is said, with the fix, never shown as
// zero commands.
func TestRootUseWithoutTheJournal(t *testing.T) {
	d := parseRootUse("sparebox", "user=sam\njournal=no-access\ndone=ok\n", 7)
	if d.Status != "unread" || !strings.Contains(d.Fix, "usermod -aG systemd-journal sam") {
		t.Errorf("no access: %+v", d)
	}
	if d := parseRootUse("mac", "unsupported=Darwin keeps sudo's lines elsewhere\n", 7); d.Status != "unsupported" {
		t.Errorf("macOS: %+v", d)
	}
	if d := parseRootUse("cut", "user=a\njournal=ok\nran=ls|||0|-|a|root|3|1\n", 7); d.Status != "error" || d.Commands != 3 {
		t.Errorf("cut short: %+v", d)
	}
}

func TestRootUseDays(t *testing.T) {
	if d, err := rootuseDays(nil); err != nil || d != 7 {
		t.Errorf("default: %d %v", d, err)
	}
	if d, err := rootuseDays([]string{"--days", "14"}); err != nil || d != 14 {
		t.Errorf("14: %d %v", d, err)
	}
	for _, bad := range [][]string{{"--days", "0"}, {"--days=91"}, {"--days", "x"}, {"--since", "1d"}} {
		if _, err := rootuseDays(bad); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
