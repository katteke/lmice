package main

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A fresh Debian 13 server as a provider hands it over, read by
// server-setup.sh's check: only root, no private network yet,
// no firewall, no automatic updates.
const freshServerFacts = `as=root
uid=0
root=yes
os=debian|13|Debian GNU/Linux 13 (trixie)
apt=yes
ssh_via=172.17.0.2
private=tailscale0|missing
public_if=eth0
ufw=missing
upgrades=missing
harden_options=no-nft
harden_boot=
mptcp=1
sctp=loadable
`

func stepOf(t *testing.T, steps []ServerStep, name string) ServerStep {
	t.Helper()
	for _, s := range steps {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no step %s in %+v", name, steps)
	return ServerStep{}
}

func TestServerJudgesAFreshProviderServer(t *testing.T) {
	f := parseServerFacts(freshServerFacts)
	if !f.uid0 || !f.root || !f.apt || !f.privateMissing || f.os != "Debian GNU/Linux 13 (trixie)" || f.via != "172.17.0.2" || len(f.publicIf) != 1 {
		t.Fatalf("%+v", f)
	}
	ssh := serverSSH{host: SSHServer{Password: SSHSetting{Value: "yes"}, RootLogin: SSHSetting{Value: "yes"}}, keysPlan: keysOnlyPlan{dropIn: "/etc/ssh/sshd_config.d/10-lmice-keys-only.conf", unit: "ssh.service"}}
	steps := serverJudge("box", f, ssh, serverOpts{})
	for name, want := range map[string]string{"admin": "blocked", "keys-only": "todo", "root-login": "blocked", "firewall": "blocked", "updates": "todo", "harden": "todo", "docker": "ok"} {
		if got := stepOf(t, steps, name).State; got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if fix := stepOf(t, steps, "admin").Fix; !strings.Contains(fix, "--admin NAME") {
		t.Errorf("admin's fix: %q", fix)
	}
	if fix := stepOf(t, steps, "firewall").Fix; !strings.Contains(fix, "tailscale up") {
		t.Errorf("firewall's fix: %q", fix)
	}
	// With --admin the account is setup's to add; root login still waits
	// until lmice logs in as it.
	steps = serverJudge("box", f, ssh, serverOpts{admin: "ops"})
	if s := stepOf(t, steps, "admin"); s.State != "todo" || !strings.Contains(s.Fix, "/etc/sudoers.d/90-lmice-ops") {
		t.Errorf("admin with --admin: %+v", s)
	}
	if stepOf(t, steps, "root-login").State != "blocked" {
		t.Error("root login went ahead while lmice logs in as root")
	}
	// Once an account with sudo and a key exists, lmice logging in as root is
	// a warning that says whom to log in as.
	f.admins["ops"] = 2
	if s := stepOf(t, serverJudge("box", f, ssh, serverOpts{}), "admin"); s.State != "warn" || !strings.Contains(s.Fix, "log lmice in as ops") {
		t.Errorf("admin made: %+v", s)
	}
	// On the server itself as root (a new server, before any account):
	// the install line's root run is the
	// next step, never "lmice logs in as root"; once an account is there,
	// root on the server itself (through sudo) is fine.
	delete(f.admins, "ops")
	f.local = true
	if s := stepOf(t, serverJudge("box", f, ssh, serverOpts{}), "admin"); s.State != "blocked" || strings.Contains(s.Detail, "logs in as root") || !strings.Contains(s.Fix, "sh -s -- --admin NAME") {
		t.Errorf("a new server read on itself: %+v", s)
	}
	f.admins["ops"] = 2
	if s := stepOf(t, serverJudge("box", f, ssh, serverOpts{}), "admin"); s.State != "ok" {
		t.Errorf("root on the server itself with an admin there: %+v", s)
	}
	if s := stepOf(t, serverJudge("box", f, ssh, serverOpts{}), "root-login"); s.State != "todo" {
		t.Errorf("root login, lmice on the server itself with an admin there: %+v", s)
	}
}

// A setup run without --head on a head's server, by an account with no
// fleet folder (the owner's), takes the head the server records, so its
// tweaks are noted in the head's record.
func TestServerSetupTakesTheRecordedHead(t *testing.T) {
	yes, no := func() bool { return true }, func() bool { return false }
	f := serverFacts{hub: serverHub{head: "lmice"}}
	if got := serverImpliedHead(serverOpts{}, f, no); got != "lmice" {
		t.Errorf("the owner's run: %q", got)
	}
	if got := serverImpliedHead(serverOpts{head: "other"}, f, no); got != "" {
		t.Errorf("--head given: %q", got)
	}
	if got := serverImpliedHead(serverOpts{}, f, yes); got != "" {
		t.Errorf("an account with its own fleet folder: %q", got)
	}
	if got := serverImpliedHead(serverOpts{}, serverFacts{}, no); got != "" {
		t.Errorf("no head recorded: %q", got)
	}
}

// Without --private the server names its private network. An account
// without root cannot see /etc/wireguard, so lmice0 being up says it (the
// head's read once named tailscale0); Tailscale
// still comes first.
func TestServerNamesItsWireGuardWithoutRoot(t *testing.T) {
	start := strings.Index(serverSetupScript, `if [ -z "$PRIVATE" ]; then`)
	if start < 0 {
		t.Fatal("server-setup.sh: no block naming the private network")
	}
	block := serverSetupScript[start:]
	block = block[:strings.Index(block, "\nfi\n")+4]
	bin := t.TempDir()
	// ip answers for the links in $LINKS; sudo -n is refused, as for the head.
	for name, body := range map[string]string{
		"ip":   "#!/bin/sh\ncase \" $LINKS \" in *\" $3 \"*) exit 0 ;; esac\nexit 1\n",
		"sudo": "#!/bin/sh\nexit 1\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for links, want := range map[string]string{"tailscale0 lmice0": "tailscale0", "lmice0": "lmice0", "": "tailscale0"} {
		cmd := exec.Command("sh", "-c", "s=\"sudo -n\"; PRIVATE=\n"+block+`echo "$PRIVATE"`)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LINKS="+links)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("links %q: %v: %s", links, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("links %q: %q, want %q", links, got, want)
		}
	}
}

// The firewall's rules: only those that let SSH in from anywhere go; a rule
// for one network, another interface (a second tunnel) or the private one
// stays; and lmice coming in another way stops the step.
func TestServerFirewallKeepsWhatIsSomeonesChoice(t *testing.T) {
	f := parseServerFacts(strings.Join([]string{
		"as=ops", "uid=1000", "root=yes", "apt=yes",
		"ssh_via=100.64.0.5",
		"private=tailscale0|100.64.0.5 fd7a::5 ",
		"public_if=eth0 ",
		"ufw=active", "ufw_default=deny",
		"ufw_rule=ufw allow 22/tcp comment 'from the provider'",
		"ufw_rule=ufw allow OpenSSH",
		"ufw_rule=ufw limit ssh",
		"ufw_rule=ufw allow in on eth0 to any port 22 proto tcp",
		"ufw_rule=ufw allow from 192.168.1.0/24 to any port 22 proto tcp",
		"ufw_rule=ufw allow in on wg1 to any port 22 proto tcp",
		"ufw_rule=ufw allow in on tailscale0 to any port 22 proto tcp",
		"ufw_rule=ufw allow 443/tcp",
		"ufw_rule=ufw deny 22",
		"upgrades=on", "upgrades_security=yes",
	}, "\n"))
	want := "ufw allow 22/tcp|ufw allow OpenSSH|ufw limit ssh|ufw allow in on eth0 to any port 22 proto tcp"
	if got := strings.Join(f.publicSSH(), "|"); got != want {
		t.Errorf("public:\n got %s\nwant %s", got, want)
	}
	s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
	if s.State != "todo" || !strings.Contains(s.Fix, "remove ufw allow 22/tcp, ufw allow OpenSSH") || strings.Contains(s.Fix, "192.168") || strings.Contains(s.Fix, "let SSH in") {
		t.Errorf("todo: %+v", s)
	}
	// Coming in over the public address, the firewall waits.
	f.via = "203.0.113.7"
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" || !strings.Contains(s.Detail, "close lmice out") {
		t.Errorf("via the public address: %+v", s)
	}
	// Nothing open to everyone, SSH accepted on the private interface by
	// Tailscale's own chain: ok, the kept rules named.
	f.via, f.privateAccept = "100.64.0.5", true
	f.ufwRules = []string{"ufw allow from 192.168.1.0/24 to any port 22 proto tcp", "ufw allow 443/tcp"}
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "ok" || !strings.Contains(s.Detail, "allow from 192.168.1.0/24") {
		t.Errorf("ok: %+v", s)
	}
	// A rule in a form ufw delete is not handed (a quote in an app name).
	f.privateAccept = false
	f.ufwRules = []string{"ufw allow \"Open SSH\" 22"}
	f.ufwRules = append(f.ufwRules, "ufw allow 22/tcp`x`")
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "blocked" || !strings.Contains(s.Fix, "by hand") {
		t.Errorf("unsafe rule: %+v", s)
	}
}

// Docker's daemon.json: setup's two settings added, everything else kept
// as it was (numbers too), another log driver left alone, broken JSON
// refused.
func TestServerMergesDockerSettings(t *testing.T) {
	merged, added, err := mergedDockerJSON([]byte(`{"default-address-pools":[{"base":"10.10.0.0/16","size":24}],"max-concurrent-downloads":3}`))
	if err != nil || strings.Join(added, ",") != "live-restore,log max-file,log max-size" {
		t.Fatal(added, err)
	}
	for _, want := range []string{`"live-restore": true`, `"max-size": "10m"`, `"max-file": "3"`, `"size": 24`, `"max-concurrent-downloads": 3`, `"base": "10.10.0.0/16"`} {
		if !strings.Contains(string(merged), want) {
			t.Errorf("missing %s in\n%s", want, merged)
		}
	}
	if _, added, _ := mergedDockerJSON(merged); len(added) != 0 {
		t.Errorf("a second merge added %v", added)
	}
	// Logs capped already (as on a real server): only
	// live-restore is missing, and the step says so.
	capped := []byte(`{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}`)
	if _, added, _ := mergedDockerJSON(capped); strings.Join(added, ",") != "live-restore" {
		t.Errorf("capped: %v", added)
	}
	if s := stepOf(t, serverJudge("box", serverFacts{docker: "active", dockerLive: "false", dockerJSON: capped}, serverSSH{}, serverOpts{}), "docker"); s.State != "todo" || !strings.HasSuffix(s.Detail, "lacks live-restore") {
		t.Errorf("capped step: %+v", s)
	}
	merged, _, _ = mergedDockerJSON([]byte(`{"log-driver":"journald","live-restore":true}`))
	if strings.Contains(string(merged), "max-size") {
		t.Errorf("journald got a json-file cap: %s", merged)
	}
	if _, _, err := mergedDockerJSON(nil); err != nil {
		t.Errorf("no file: %v", err)
	}
	if _, _, err := mergedDockerJSON([]byte(`{"live-restore": tru`)); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Errorf("broken: %v", err)
	}
	// A daemon.json that is set already but a Docker that has not read it.
	f := serverFacts{docker: "active", dockerLive: "false", dockerJSONSet: true}
	f.dockerJSON, _, _ = mergedDockerJSON(nil)
	if s := stepOf(t, serverJudge("box", f, serverSSH{}, serverOpts{}), "docker"); s.State != "todo" {
		t.Errorf("not read yet: %+v", s)
	}
}

func TestServerArgsRefuse(t *testing.T) {
	for _, c := range []struct {
		args  []string
		setup bool
		want  string
	}{
		{[]string{"--admin", "root"}, true, "not root"},
		{[]string{"--admin", "Ops;rm"}, true, "lower case"},
		{[]string{"--private", "eth0; reboot"}, false, "interface's name"},
		{[]string{"--why", "two\nlines"}, true, "one line"},
		{[]string{"--admin", "ops"}, false, "setup's"},
		{[]string{"--private"}, false, "needs a value"},
		{[]string{"--network", "10.78.0.0/8"}, true, "/16 to /30"},
		{[]string{"--network", "fd00::/64"}, true, "IPv4"},
		{[]string{"--network", "10.78.0.0/24;x"}, true, "IPv4"},
		{[]string{"--network", "10.78.0.0/24"}, false, "setup's"},
		{[]string{"--port", "0"}, true, "1 to 65535"},
		{[]string{"--port", "51820x"}, true, "1 to 65535"},
		{[]string{"--port", "65536"}, true, "1 to 65535"},
		{[]string{"--private", "tailscale0", "--port", "51821"}, true, "not Tailscale's"},
	} {
		if _, err := serverArgs(c.args, c.setup); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	o, err := serverArgs([]string{"--private", "wg0", "--admin", "ops", "--why", "the company's server"}, true)
	if err != nil || o.private != "wg0" || o.admin != "ops" || o.why != "the company's server" || o.network != serverWGNetwork || o.port != serverWGPort {
		t.Errorf("%+v %v", o, err)
	}
	// No --private: the server names it; --network alone means lmice0, its
	// host bits dropped.
	if o, err := serverArgs(nil, false); err != nil || o.private != "" {
		t.Errorf("%+v %v", o, err)
	}
	if o, err := serverArgs([]string{"--network", "10.90.3.7/24", "--port", "51900"}, true); err != nil || o.private != "lmice0" || o.network != "10.90.3.0/24" || o.port != 51900 {
		t.Errorf("%+v %v", o, err)
	}
}

// The no-root-login drop-in: planned like keys-only's (a drop-in that lets
// root in is moved aside) and its script checks sshd -T for it.
func TestNoRootLoginDropIn(t *testing.T) {
	needsPOSIXShell(t)
	host := parseSSHFacts("box", strings.Join([]string{
		"ssh_as=root",
		"ssh_server=host|/usr/sbin/sshd|OpenSSH_10.0p2|/lib64/ld-linux-x86-64.so.2",
		"ssh_unit=host|ssh.service",
		"ssh_t=host|permitrootlogin|yes",
		"ssh_conf=host|/etc/ssh/sshd_config|12|Include /etc/ssh/sshd_config.d/*.conf",
		"ssh_include=host|/etc/ssh/sshd_config|12|/etc/ssh/sshd_config.d/50-cloud-init.conf",
		"ssh_conf=host|/etc/ssh/sshd_config.d/50-cloud-init.conf|1|PermitRootLogin yes",
	}, "\n")).servers[0]
	p, err := planDropIn(host, noRootLoginDropIn)
	if err != nil || strings.Join(p.move, " ") != "/etc/ssh/sshd_config.d/50-cloud-init.conf" || p.dropIn != "/etc/ssh/sshd_config.d/10-lmice-no-root-login.conf" {
		t.Fatalf("%+v %v", p, err)
	}
	run := func(sshdTT string) (string, string) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		os.Mkdir(bin, 0o755)
		drop := filepath.Join(dir, "sshd_config.d")
		os.Mkdir(drop, 0o755)
		cloud := filepath.Join(drop, "50-cloud-init.conf")
		os.WriteFile(cloud, []byte("PermitRootLogin yes\n"), 0o644)
		for name, body := range map[string]string{
			"sudo":      "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n",
			"sshd":      "#!/bin/sh\ncase \"$1\" in -t) true ;; -T) printf '" + sshdTT + "' ;; esac\n",
			"systemctl": "#!/bin/sh\nexit 0\n",
		} {
			os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
		}
		plan := keysOnlyPlan{move: []string{cloud}, dropIn: filepath.Join(drop, noRootLoginDropIn.file), unit: "ssh.service", of: noRootLoginDropIn}
		cmd := exec.Command("sh", "-c", keysOnlyScript(plan, "2026-11-15"))
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.CombinedOutput()
		var names []string
		entries, _ := os.ReadDir(drop)
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return string(out), strings.Join(names, " ")
	}
	out, files := run(`permitrootlogin no\npasswordauthentication no\n`)
	if !strings.Contains(out, "norootlogin=") || files != "10-lmice-no-root-login.conf 50-cloud-init.conf.bak-2026-11-15" {
		t.Errorf("done: %q, files %q", out, files)
	}
	out, files = run(`permitrootlogin yes\n`)
	if !strings.Contains(out, "error=sshd -T still says permitrootlogin yes") || files != "10-lmice-no-root-login.conf.bak-2026-11-15 50-cloud-init.conf" {
		t.Errorf("refused: %q, files %q", out, files)
	}
}

// The script parses as sh with its settings above it, and shellcheck (when
// installed) finds nothing.
// The harden step: lmice harden's own reading (ADR 0101), the same verdict.
func TestServerHardenStep(t *testing.T) {
	ssh := serverSSH{}
	judge := func(facts string) ServerStep {
		return stepOf(t, serverJudge("box", parseServerFacts("as=ops\nroot=yes\n"+facts), ssh, serverOpts{}), "harden")
	}
	if s := judge("harden_options=no-nft\nmptcp=1\nsctp=loadable\n"); s.State != "todo" || !strings.Contains(s.Detail, "nftables is not installed") || !strings.Contains(s.Detail, "multipath TCP is on") || !strings.Contains(s.Detail, "SCTP can load") || !strings.Contains(s.Fix, "/etc/modprobe.d/lmice-harden.conf") {
		t.Errorf("a fresh server: %+v", s)
	}
	if s := judge("harden_options=on\nharden_fragments=on\nharden_boot=disabled\nmptcp=0\nsctp=blocked\n"); s.State != "todo" || s.Detail != "the nft rules are not loaded again at boot" {
		t.Errorf("not at boot: %+v", s)
	}
	if s := judge("harden_options=on\nharden_fragments=on\nharden_boot=enabled\nmptcp=0\nsctp=loaded\n"); s.State != "todo" || s.Detail != "SCTP is loaded" {
		t.Errorf("SCTP loaded: %+v", s)
	}
	for sctp, says := range map[string]string{"blocked": "SCTP blocked", "builtin": "cannot block", "absent": "no SCTP"} {
		if s := judge("harden_options=on\nharden_fragments=on\nharden_boot=enabled\nmptcp=absent\nsctp=" + sctp + "\n"); s.State != "ok" || !strings.Contains(s.Detail, says) {
			t.Errorf("sctp=%s: %+v", sctp, s)
		}
	}
	// A server hardened before the IPv6 fragments rule existed: apply again.
	if s := judge("harden_options=on\nharden_fragments=off\nharden_boot=enabled\nmptcp=0\nsctp=blocked\n"); s.State != "todo" || !strings.Contains(s.Detail, "IPv6 fragments are not dropped") || !strings.Contains(s.Detail, "CVE-2026-139281") || !strings.Contains(s.Fix, "ip6 lmice_harden6") {
		t.Errorf("no fragments rule: %+v", s)
	}
	if s := judge(""); s.State != "warn" {
		t.Errorf("not read: %+v", s)
	}
	// The files are lmice harden's own, byte for byte, the unit with nft's
	// path left to the server.
	got := map[string]string{}
	for _, v := range serverHardenVars() {
		name, value, _ := strings.Cut(v, "=")
		b, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatal(name, err)
		}
		got[name] = string(b)
	}
	if !strings.Contains(got["HARDEN_NFT"], "ip hdrlength gt 5 counter drop") || !strings.Contains(got["HARDEN_NFT"], "iif != lo exthdr frag exists counter drop") || !strings.Contains(got["HARDEN_UNIT"], "ExecStart=@NFT@ -f /etc/linuxmice/harden.nft") || !strings.Contains(got["HARDEN_UNIT"], "ExecStop=-@NFT@ delete table ip6 lmice_harden6") || !strings.Contains(got["HARDEN_SYSCTL"], "net.mptcp.enabled = 0") || !strings.HasSuffix(got["HARDEN_MODPROBE"], "install sctp /bin/false\n") {
		t.Errorf("files: %q", got)
	}
	if tw := serverTweak("harden", "lmice0", []string{"wrote=/etc/linuxmice/harden.nft", "wrote=/etc/modprobe.d/lmice-harden.conf"}, nil, nil); tw.Name != "network-hardening" || len(tw.Paths) != 4 || !strings.Contains(tw.What, "SCTP kept from loading") || !strings.Contains(tw.What, "IPv6 fragments") {
		t.Errorf("tweak: %+v", tw)
	}
	if i, j := slices.Index(serverOrder, "harden"), slices.Index(serverOrder, "updates"); i != j+1 {
		t.Errorf("harden runs right after updates: %v", serverOrder)
	}
}

func TestServerScriptParses(t *testing.T) {
	t.Parallel()
	needsPOSIXShell(t)
	script := serverVars("apply", "tailscale0", "ops", "2026-11-15", []string{"admin", "harden", "firewall"}, append([]string{"REMOVE=" + shellQuote("allow 22/tcp\nallow OpenSSH")}, serverHardenVars()...)...) + serverSetupScript
	if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	if _, err := exec.LookPath("shellcheck"); err == nil {
		if out, err := exec.Command("shellcheck", "-s", "sh", "server-setup.sh").CombinedOutput(); err != nil {
			t.Fatalf("shellcheck: %v\n%s", err, out)
		}
	}
}

// With --head, an account without a fleet folder says where each tweak
// goes (the head's own record), not "not recorded" for each step.
func TestServerHeadRecordSaysWhereOnce(t *testing.T) {
	none, here := func() bool { return false }, func() bool { return true }
	if got := serverHeadRecord("lmice", "not recorded (no fleet file)", none); !strings.Contains(got, "lmice's fleet folder") {
		t.Errorf("%q", got)
	}
	for _, c := range []struct {
		head, said string
		here       func() bool
	}{{"", "not recorded (no fleet file)", none}, {"lmice", "not recorded (a lock)", here}, {"lmice", "recorded in x", none}} {
		if got := serverHeadRecord(c.head, c.said, c.here); got != c.said {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// What one finished step is recorded as, its paths once.
func TestServerTweaks(t *testing.T) {
	tw := serverTweak("updates", "tailscale0", []string{"aside=/etc/apt/apt.conf.d/20auto-upgrades|/etc/apt/apt.conf.d/20auto-upgrades.bak-2026-11-15", "wrote=/etc/apt/apt.conf.d/20auto-upgrades"}, nil, nil)
	if tw.Name != "security-updates" || len(tw.Paths) != 1 || !strings.Contains(tw.What, "old copy /etc/apt/apt.conf.d/20auto-upgrades.bak-2026-11-15") {
		t.Errorf("%+v", tw)
	}
	tw = serverTweak("firewall", "tailscale0", nil, []string{"ufw allow 22/tcp"}, []string{"allow in on tailscale0 to any port 22 proto tcp"})
	if tw.Name != "firewall" || !strings.Contains(tw.What, "removed: ufw allow 22/tcp") || !strings.Contains(tw.What, "SSH only on tailscale0") {
		t.Errorf("%+v", tw)
	}
	done, failed := serverApplied("box", "added=ops\nwrote=/etc/sudoers.d/90-lmice-ops\ndone=admin\nfailed=updates|apt-get install unattended-upgrades failed\n", "tailscale0", func(s string) string { return "because " + s })
	if len(done) != 1 || !strings.Contains(done[0], "server-admin not recorded (a test)") || len(failed) != 1 || !strings.HasPrefix(failed[0], "updates: ") {
		t.Errorf("done %q, failed %q", done, failed)
	}
}

// Rules that open more than SSH alone to everyone
// are named, never "ok" and never removed; sshd's own port counts.
func TestServerFirewallNamesBroadRules(t *testing.T) {
	base := []string{
		"as=ops", "uid=1000", "root=yes", "apt=yes", "ssh_via=100.64.0.5",
		"private=tailscale0|100.64.0.5 ", "private_accept=yes", "public_if=eth0 ",
		"ufw=active", "ufw_default=deny", "upgrades=on", "upgrades_security=yes",
	}
	for _, rule := range []string{"ufw allow 22,443/tcp", "ufw allow from any", "ufw allow in on eth0", "ufw allow 20:30/tcp", "ufw allow proto tcp from any to any port 22,80"} {
		f := parseServerFacts(strings.Join(append(base[:len(base):len(base)], "ufw_rule="+rule), "\n"))
		s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall")
		if s.State != "warn" || !strings.Contains(s.Detail, strings.TrimPrefix(rule, "ufw ")) || len(f.publicSSH()) != 0 {
			t.Errorf("%s: %+v (removed: %v)", rule, s, f.publicSSH())
		}
	}
	// Not broad: one other port, another network, another interface, the
	// private one, outgoing.
	for _, rule := range []string{"ufw allow 443/tcp", "ufw allow from 192.168.1.0/24", "ufw allow in on wg1", "ufw allow in on tailscale0", "ufw allow out 53"} {
		f := parseServerFacts(strings.Join(append(base[:len(base):len(base)], "ufw_rule="+rule), "\n"))
		if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "firewall"); s.State != "ok" {
			t.Errorf("%s: %+v", rule, s)
		}
	}
	// sshd on 2222: its rule from anywhere is public SSH (removed), and the
	// private rule must name 2222, not 22.
	f := parseServerFacts(strings.Join(append(base[:len(base):len(base)], "ufw_rule=ufw allow 2222/tcp", "ufw_rule=ufw allow 22/tcp"), "\n"))
	f.sshPorts, f.privateAccept = []int{2222}, false
	if got := strings.Join(f.publicSSH(), "|"); got != "ufw allow 2222/tcp" {
		t.Errorf("public SSH on 2222: %s", got)
	}
	f.ufwRules = append(f.ufwRules, "ufw allow in on tailscale0 to any port 22 proto tcp")
	if f.privateSSH() {
		t.Error("a rule for 22 counted as SSH on the private network while sshd listens on 2222")
	}
	f.ufwRules = append(f.ufwRules, "ufw allow in on tailscale0 to any port 2222 proto tcp")
	if !f.privateSSH() {
		t.Error("the rule for 2222 on the private network was not seen")
	}
}

func TestServerAdminRefusesASystemAccount(t *testing.T) {
	f := parseServerFacts("as=root\nuid=0\nroot=yes\napt=yes\naccount=33|/usr/sbin/nologin\n")
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{admin: "www-data"}), "admin"); s.State != "blocked" || !strings.Contains(s.Detail, "system account") {
		t.Errorf("www-data: %+v", s)
	}
	f.account = "1001|/bin/bash"
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{admin: "ops"}), "admin"); s.State != "todo" || !strings.Contains(s.Fix, "existing account ops") {
		t.Errorf("a person's account: %+v", s)
	}
}

func TestServerPrivateNetworkStep(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	base := "as=ops\nuid=1000\nroot=yes\napt=yes\nprivate=tailscale0|100.64.0.5 \nprivate_accept=yes\nufw=active\n"
	f := parseServerFacts(base + "tailscale_json=" + enc(`{"Self":{"HostName":"vps","KeyExpiry":"2027-05-14T10:00:00Z"}}`) + "\n")
	s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "private-network")
	if s.State != "warn" || !strings.Contains(s.Detail, "not tagged") || !strings.Contains(s.Detail, "2027-05-14") || !strings.Contains(s.Fix, "--advertise-tags") {
		t.Errorf("untagged, expiring: %+v", s)
	}
	f = parseServerFacts(base + "tailscale_json=" + enc(`{"Self":{"Tags":["tag:server"]}}`) + "\n")
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "private-network"); s.State != "ok" || !strings.Contains(s.Detail, "tag:server") {
		t.Errorf("tagged: %+v", s)
	}
	// Without Tailscale's own accept rule, ufw alone decides: named.
	f.privateAccept = false
	if s := stepOf(t, serverJudge("vps", f, serverSSH{}, serverOpts{}), "private-network"); s.State != "warn" || !strings.Contains(s.Detail, "port 443") {
		t.Errorf("no accept rule: %+v", s)
	}
	// Another private network, or no read: no step.
	f.private = "wg0"
	for _, st := range serverJudge("vps", f, serverSSH{}, serverOpts{}) {
		if st.Name == "private-network" {
			t.Errorf("a step for wg0: %+v", st)
		}
	}
}

// A project's compose file caps each container's log while its own tooling
// owns daemon.json (as on a production server): the
// step is satisfied, and setup leaves daemon.json alone.
func TestServerDockerLogsCappedByEachContainer(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	base := "docker=active\ndocker_live=true\ndocker_json=" + enc(`{"live-restore":true,"builder":{"gc":{"enabled":true}}}`) + "\ndocker_logs_read=yes\n"
	judge := func(logs string) ServerStep {
		return stepOf(t, serverJudge("box", parseServerFacts(base+logs), serverSSH{}, serverOpts{}), "docker")
	}
	if s := judge("docker_log=app-proxy-1|json-file|10m\ndocker_log=app-web-1|json-file|10m\ndocker_log=app-db-1|local|\n"); s.State != "ok" || !strings.Contains(s.Detail, "each of the 3 container(s) caps its own") {
		t.Errorf("capped by each: %+v", s)
	}
	for name, logs := range map[string]string{
		"one uncapped":  "docker_log=app-proxy-1|json-file|10m\ndocker_log=stray|json-file|\n",
		"no value":      "docker_log=stray|json-file|<no value>\n",
		"other driver":  "docker_log=x|fluentd|\n",
		"no containers": "",
		"a broken line": "docker_log=x\n",
	} {
		if s := judge(logs); s.State != "todo" || !strings.Contains(s.Detail, "lacks log max-file, log max-size") {
			t.Errorf("%s: %+v", name, s)
		}
	}
	// Live-restore off: the step stays, whatever the containers cap.
	f := parseServerFacts(strings.Replace(base, "docker_live=true", "docker_live=false", 1) + "docker_log=a|json-file|10m\n")
	if s := stepOf(t, serverJudge("box", f, serverSSH{}, serverOpts{}), "docker"); s.State != "todo" {
		t.Errorf("live-restore off: %+v", s)
	}
}
