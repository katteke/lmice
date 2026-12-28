package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What the SSH part of a read prints on a spare Linux machine (shape as
// ssh-probe.sh and ssh-server.sh write it), with lmice ports' lines.
var spareboxSSHSample = strings.Join([]string{
	"port=tcp|0.0.0.0:22|sshd",
	"port=tcp|[::]:22|sshd",
	"port=tcp|100.64.0.92:2222|docker-proxy",
	"port=tcp|127.0.0.1:631|cupsd",
	"ufw=active", "incoming=deny",
	"rule=22/tcp on wlp2s0b1 ALLOW 192.168.1.0/24 # lan-ssh",
	"ssh_as=root",
	"ssh_server=host|/usr/sbin/sshd|OpenSSH_9.6p1 Ubuntu-3ubuntu13.20|/lib64/ld-linux-x86-64.so.2",
	"ssh_unit=host|ssh.service",
	"ssh_t=host|port|22",
	"ssh_t=host|passwordauthentication|yes",
	"ssh_t=host|kbdinteractiveauthentication|yes",
	"ssh_t=host|permitrootlogin|without-password",
	"ssh_t=host|permitemptypasswords|no",
	"ssh_t=host|usepam|yes",
	"ssh_conf=host|/etc/ssh/sshd_config|12|Include /etc/ssh/sshd_config.d/*.conf",
	"ssh_conf=host|/etc/ssh/sshd_config|71|KbdInteractiveAuthentication no",
	"ssh_conf=host|/etc/ssh/sshd_config|94|UsePAM yes",
	"ssh_include=host|/etc/ssh/sshd_config|12|/etc/ssh/sshd_config.d/99-phone.conf",
	"ssh_conf=host|/etc/ssh/sshd_config.d/99-phone.conf|2|PasswordAuthentication yes",
	"ssh_conf=host|/etc/ssh/sshd_config.d/99-phone.conf|4|KbdInteractiveAuthentication yes",
	"ssh_server=container selfhost-forgejo|/usr/sbin/sshd|OpenSSH_10.2p1|/lib/ld-musl-x86_64.so.1",
	"ssh_t=container selfhost-forgejo|port|22",
	"ssh_t=container selfhost-forgejo|passwordauthentication|no",
	"ssh_t=container selfhost-forgejo|kbdinteractiveauthentication|no",
	"ssh_t=container selfhost-forgejo|permitrootlogin|no",
	"ssh_t=container selfhost-forgejo|permitemptypasswords|no",
	"ssh_conf=container selfhost-forgejo|/etc/ssh/sshd_config|33|PasswordAuthentication no",
	"ssh_publish=container selfhost-forgejo|22/tcp|100.64.0.92:2222",
	"ssh_done=ok",
}, "\n")

func TestSSHFactsFromARead(t *testing.T) {
	f := parseSSHFacts("sparebox", spareboxSSHSample)
	if !f.done || f.readAs != "root" || len(f.servers) != 2 {
		t.Fatalf("%+v", f)
	}
	host, forgejo := f.servers[0], f.servers[1]
	if host.Where != "host" || host.Libc != "glibc" || host.Source != "sshd -T" || host.Unit != "ssh.service" {
		t.Errorf("host: %+v", host)
	}
	if host.Password != (SSHSetting{Value: "yes", SetIn: "/etc/ssh/sshd_config.d/99-phone.conf:2"}) {
		t.Errorf("password: %+v", host.Password)
	}
	// The drop-in is read first (Include at line 12), so its yes wins over
	// the main file's no at line 71.
	if host.Keyboard.SetIn != "/etc/ssh/sshd_config.d/99-phone.conf:4" || host.Keyboard.Value != "yes" {
		t.Errorf("keyboard: %+v", host.Keyboard)
	}
	if host.RootLogin != (SSHSetting{Value: "prohibit-password", SetIn: "OpenSSH's default"}) || host.PAM.SetIn != "/etc/ssh/sshd_config:94" {
		t.Errorf("root %+v pam %+v", host.RootLogin, host.PAM)
	}
	if len(host.Reach) != 2 || host.Reach[0].Reach != "every interface" || len(host.Reach[0].Rules) != 1 || !host.reachable() {
		t.Errorf("reach: %+v", host.Reach)
	}
	if forgejo.Libc != "musl" || forgejo.PAM != (SSHSetting{Value: "no", SetIn: "this sshd has no PAM (sshd -T does not list UsePAM)"}) {
		t.Errorf("forgejo: %+v", forgejo)
	}
	if len(forgejo.Reach) != 1 || forgejo.Reach[0].Reach != "tailnet" || forgejo.Reach[0].Port != 2222 {
		t.Errorf("forgejo reach: %+v", forgejo.Reach)
	}
	tweaks := []Tweak{{Name: "phone-password-login", Paths: []string{"/etc/ssh/sshd_config.d/99-phone.conf"}}}
	servers := withTweaks(f.servers, tweaks)
	if servers[0].Password.Tweak != "phone-password-login" || servers[1].Password.Tweak != "" {
		t.Errorf("tweaks: %+v / %+v", servers[0].Password, servers[1].Password)
	}
}

// sshd's own rules: the first value wins, Include is read in its place, a
// Match block applies only to what it matches and ends with its file or
// at Match all, comments and = are allowed, and the old names count.
func TestSSHConfigRules(t *testing.T) {
	var c sshConfig
	c.add("/m", 1, "Port 22")
	c.add("/m", 2, "Include /d/*.conf")
	c.add("/m", 9, "PasswordAuthentication yes")
	c.add("/m", 10, "Port 2222")
	c.add("/m", 20, "Match User git")
	c.add("/m", 21, "PasswordAuthentication yes")
	c.add("/m", 22, "Match all")
	c.add("/m", 23, "PermitRootLogin without-password")
	c.include("/m", 2, "/d/10-a.conf")
	c.include("/m", 2, "/d/20-b.conf")
	c.add("/d/10-a.conf", 3, "PasswordAuthentication = NO   # keys only")
	c.add("/d/20-b.conf", 1, "Match Address 10.0.0.0/8")
	c.add("/d/20-b.conf", 2, "ChallengeResponseAuthentication yes")
	c.add("/d/20-b.conf", 5, "KbdInteractiveAuthentication=no")
	e := c.eval()
	if v := e.global["passwordauthentication"]; v.value != "no" || v.file != "/d/10-a.conf" || v.line != 3 {
		t.Errorf("password: %+v", v)
	}
	// 20-b.conf's lines are all inside its Match block; it ends with the
	// file, so nothing there is global.
	if v, ok := e.global["kbdinteractiveauthentication"]; ok {
		t.Errorf("keyboard set globally from a Match block: %+v", v)
	}
	if v := e.global["permitrootlogin"]; v.value != "prohibit-password" || v.line != 23 {
		t.Errorf("Match all is global again: %+v", v)
	}
	if len(e.multi["port"]) != 2 {
		t.Errorf("ports: %+v", e.multi["port"])
	}
	var got []string
	for _, m := range e.matches {
		got = append(got, m.Match+"|"+m.Setting+"|"+m.Value+"|"+m.SetIn)
	}
	want := "Address 10.0.0.0/8|kbdinteractiveauthentication|yes|/d/20-b.conf:2;Address 10.0.0.0/8|kbdinteractiveauthentication|no|/d/20-b.conf:5;User git|passwordauthentication|yes|/m:21"
	if strings.Join(got, ";") != want {
		t.Errorf("matches:\n%s\nwant\n%s", strings.Join(got, ";"), want)
	}
	// A Match that turns passwords on counts, for every server kind.
	s := SSHServer{Password: SSHSetting{Value: "no"}, Keyboard: SSHSetting{Value: "no"}, Matches: []SSHMatch{{Match: "User git", Setting: "passwordauthentication", Value: "yes"}}}
	if !s.passwordsOn() {
		t.Error("a Match block's yes was not seen")
	}
	// Without sshd -T the files decide, and OpenSSH's defaults fill in.
	only := settle(&rawServer{s: SSHServer{Where: "host", conf: c}, t: map[string][]string{}, tErr: "sshd: no hostkeys available -- exiting."}, PortsReport{})
	if only.Source != "config files" || !strings.Contains(only.SourceNote, "no hostkeys") || only.Password.Value != "no" || only.Keyboard != (SSHSetting{Value: "yes", SetIn: "OpenSSH's default"}) {
		t.Errorf("config only: %+v", only)
	}
	if len(only.Ports) != 2 || only.Ports[1] != 2222 || len(only.Reach) != 0 || only.reachable() {
		t.Errorf("ports %v reach %+v", only.Ports, only.Reach)
	}
}

func TestSSHFindings(t *testing.T) {
	everywhere := []SSHReach{{Address: "0.0.0.0", Port: 22, Reach: "every interface"}}
	host := SSHServer{Where: "host", Version: "OpenSSH_9.6p1", Libc: "glibc", Password: SSHSetting{Value: "yes", SetIn: "/etc/ssh/sshd_config.d/99-phone.conf:2", Tweak: "phone-password-login"}, Keyboard: SSHSetting{Value: "no"}, RootLogin: SSHSetting{Value: "prohibit-password"}, Empty: SSHSetting{Value: "no"}, PAM: SSHSetting{Value: "yes"}, Reach: everywhere}
	phone := []SSHSource{{Source: "100.64.0.20", Users: []string{"sam"}, Methods: []string{"keyboard-interactive/pam"}, Count: 18, Last: "2026-09-30 17:57"}}
	f := judgeSSH("sparebox", []SSHServer{host}, phone, "ok", 90)
	if len(f) != 1 || f[0].Rule != "ssh-password-on" || f[0].Severity != "warn" {
		t.Fatalf("%+v", f)
	}
	for _, want := range []string{"99-phone.conf:2, tweak phone-password-login", "100.64.0.20 18x", "never with a key"} {
		if !strings.Contains(f[0].Detail, want) {
			t.Errorf("detail lacks %q: %s", want, f[0].Detail)
		}
	}
	if !strings.HasPrefix(f[0].Fix, "first let 100.64.0.20 log in with a key: lmice ssh allow") || !strings.Contains(f[0].Fix, "lmice ssh keys-only -d sparebox -y") {
		t.Errorf("fix: %s", f[0].Fix)
	}
	// A key login from the same address clears the order; a shorter
	// window (intrusion's 7 days) says nothing about who uses passwords.
	phone[0].KeyLogins = 3
	if f := judgeSSH("sparebox", []SSHServer{host}, phone, "ok", 90); !strings.HasPrefix(f[0].Fix, "lmice ssh keys-only -d sparebox -y (no address") {
		t.Errorf("fix with key logins: %s", f[0].Fix)
	}
	if f := judgeSSH("sparebox", []SSHServer{host}, nil, "ok", 7); !strings.HasPrefix(f[0].Fix, "lmice ssh -d sparebox lists who logged in by password over the last 90 days") {
		t.Errorf("7-day fix: %s", f[0].Fix)
	}
	if f := judgeSSH("sparebox", []SSHServer{host}, nil, "no-access", 90); !strings.Contains(f[0].Detail, "could not be read") || !strings.HasPrefix(f[0].Fix, "let lmice read the journal") {
		t.Errorf("no journal: %+v", f[0])
	}
	// Only on loopback, or keys only: nothing to say.
	loop := host
	loop.Reach = []SSHReach{{Address: "127.0.0.1", Port: 22, Reach: "this device"}}
	keys := host
	keys.Password = SSHSetting{Value: "no"}
	if f := judgeSSH("x", []SSHServer{loop, keys}, nil, "ok", 90); len(f) != 0 {
		t.Errorf("loopback or keys only: %+v", f)
	}
	// Root and empty passwords with passwords on are critical.
	root := host
	root.RootLogin, root.Empty = SSHSetting{Value: "yes", SetIn: "/etc/ssh/sshd_config:30"}, SSHSetting{Value: "yes"}
	rules := map[string]string{}
	for _, x := range judgeSSH("x", []SSHServer{root}, nil, "ok", 90) {
		rules[x.Rule] = x.Severity
	}
	if rules["ssh-root-password"] != "critical" || rules["ssh-empty-password"] != "critical" || rules["ssh-password-on"] != "warn" {
		t.Errorf("rules: %v", rules)
	}
	// musl without PAM before 10.6p2 with passwords on: the CVE, by name;
	// fixed, or with passwords off, it is not raised. A container's fix is
	// its own config.
	box := SSHServer{Where: "container selfhost-forgejo", Version: "OpenSSH_10.2p1", Libc: "musl", Password: SSHSetting{Value: "yes"}, Keyboard: SSHSetting{Value: "no"}, PAM: SSHSetting{Value: "no"}, Reach: []SSHReach{{Address: "100.64.0.10", Port: 2222, Reach: "tailnet"}}}
	got := judgeSSH("homeserver", []SSHServer{box}, nil, "ok", 90)
	if len(got) != 2 || got[1].Rule != "ssh-musl-no-pam" || !strings.Contains(got[1].Title, "CVE-2026-123158") || !strings.Contains(got[1].Fix, "10.6p2") {
		t.Fatalf("musl: %+v", got)
	}
	if !strings.Contains(got[0].Fix, "in selfhost-forgejo: PasswordAuthentication no") {
		t.Errorf("container fix: %s", got[0].Fix)
	}
	box.Version = "OpenSSH_10.6p2"
	if got := judgeSSH("homeserver", []SSHServer{box}, nil, "ok", 90); len(got) != 1 {
		t.Errorf("10.6p2 is fixed: %+v", got)
	}
	box.Password.Value = "no"
	if got := judgeSSH("homeserver", []SSHServer{box}, nil, "ok", 90); len(got) != 0 {
		t.Errorf("passwords off: %+v", got)
	}
	// Not published: only the containers on its network reach it.
	box.Password.Value, box.Reach = "yes", []SSHReach{{Address: "its container network", Port: 22, Reach: "docker"}}
	if got := judgeSSH("x", []SSHServer{box}, nil, "ok", 90); len(got) != 0 {
		t.Errorf("unpublished container: %+v", got)
	}
}

func TestOpenSSHVersions(t *testing.T) {
	for version, before := range map[string]bool{
		"OpenSSH_10.2p1": true, "OpenSSH_10.6p1": true, "OpenSSH_10.6p2": false, "OpenSSH_10.7p1": false,
		"OpenSSH_9.6p1 Ubuntu-3ubuntu13.20": true, "OpenSSH_11.0": false, "": true, "Dropbear": true,
	} {
		if got := opensshBefore(version, 10, 6, 2); got != before {
			t.Errorf("%q before 10.6p2: %v, want %v", version, got, before)
		}
	}
}

func TestPasswordSourcesCountKeyLoginsFromTheSameAddress(t *testing.T) {
	got := passwordSources([]Login{
		{User: "sam", Source: "100.64.0.20", Method: "keyboard-interactive/pam", Count: 5, Last: "2026-09-14 08:01"},
		{User: "sam", Source: "100.64.0.20", Method: "password", Count: 1, Last: "2026-09-30 17:57"},
		{User: "sam", Source: "192.168.1.9", Method: "password", Count: 9, Last: "2026-11-01 10:00"},
		{User: "sam", Source: "192.168.1.9", Method: "publickey", Key: fpPhone, Count: 2},
		{User: "sam", Source: "100.64.0.10", Method: "publickey", Key: fpFleet, Count: 900},
	})
	if len(got) != 2 || got[0].Source != "192.168.1.9" || got[0].KeyLogins != 2 || got[1].Count != 6 || got[1].Last != "2026-09-30 17:57" || got[1].KeyLogins != 0 || len(got[1].Methods) != 2 {
		t.Errorf("%+v", got)
	}
}

// A spare's config: keys-only moves 99-phone.conf aside and adds its own
// drop-in, and refuses what a drop-in cannot fix.
func TestKeysOnlyPlan(t *testing.T) {
	needsPOSIXShell(t)
	host := parseSSHFacts("sparebox", spareboxSSHSample).servers[0]
	p, err := planKeysOnly(host)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.move, " ") != "/etc/ssh/sshd_config.d/99-phone.conf" || p.dropIn != "/etc/ssh/sshd_config.d/10-lmice-keys-only.conf" || p.unit != "ssh.service" {
		t.Errorf("%+v", p)
	}
	refuse := func(name string, change func(c *sshConfig), want string) {
		t.Helper()
		s := parseSSHFacts("sparebox", spareboxSSHSample).servers[0]
		change(&s.conf)
		if _, err := planKeysOnly(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	refuse("set before the Include", func(c *sshConfig) {
		c.files[c.main] = append([]confLine{{5, "PasswordAuthentication yes"}}, c.files[c.main]...)
	}, "would still be yes (/etc/ssh/sshd_config:5")
	refuse("no Include", func(c *sshConfig) { c.files[c.main] = c.files[c.main][1:] }, "has no Include of a drop-in folder")
	refuse("a Match in the main file", func(c *sshConfig) {
		c.files[c.main] = append(c.files[c.main], confLine{120, "Match Address 192.168.1.0/24"}, confLine{121, "PasswordAuthentication yes"})
	}, "a Match block turns passwords on (Match Address 192.168.1.0/24, /etc/ssh/sshd_config:121)")
	refuse("a file outside the drop-ins", func(c *sshConfig) {
		c.include(c.main, 12, "/opt/other.conf")
		c.add("/opt/other.conf", 1, "PasswordAuthentication yes")
	}, "/opt/other.conf turns passwords on and is not a drop-in")
	s := parseSSHFacts("sparebox", spareboxSSHSample).servers[0]
	s.Unit = ""
	if _, err := planKeysOnly(s); err == nil || !strings.Contains(err.Error(), "no macOS launchd job runs sshd") {
		t.Errorf("no unit: %v", err)
	}
	// A Mac (macOS 26), as read: launchd's sshd, Include DIR/*,
	// passwords on by OpenSSH's default.
	mac := parseSSHFacts("macbox", strings.Join([]string{
		"ssh_as=root",
		"ssh_server=host|/usr/sbin/sshd|OpenSSH_10.2p1|",
		"ssh_unit=host|" + sshLaunchd,
		"ssh_t=host|passwordauthentication|yes",
		"ssh_t=host|kbdinteractiveauthentication|yes",
		"ssh_t=host|usepam|yes",
		"ssh_conf=host|/etc/ssh/sshd_config|19|Include /etc/ssh/sshd_config.d/*",
		"ssh_include=host|/etc/ssh/sshd_config|19|/etc/ssh/sshd_config.d/100-macos.conf",
		"ssh_conf=host|/etc/ssh/sshd_config.d/100-macos.conf|2|UsePAM yes",
	}, "\n")).servers[0]
	p, err = planKeysOnly(mac)
	if err != nil || len(p.move) != 0 || p.dropIn != "/etc/ssh/sshd_config.d/10-lmice-keys-only.conf" || p.unit != sshLaunchd {
		t.Errorf("macOS: %+v %v", p, err)
	}
}

// keys-only's script, on files a test owns, with sudo, sshd and systemctl
// standing in: done, it moved the drop-in aside and added its own; refused
// by sshd -t or sshd -T, everything is back as it was.
func TestKeysOnlyScript(t *testing.T) {
	unit := "ssh.service"
	run := func(sshdT, sshdTT string) (string, string, string) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		os.Mkdir(bin, 0o755)
		drop := filepath.Join(dir, "sshd_config.d")
		os.Mkdir(drop, 0o755)
		phoneConf := filepath.Join(drop, "99-phone.conf")
		os.WriteFile(phoneConf, []byte("PasswordAuthentication yes\n"), 0o644)
		for name, body := range map[string]string{
			"sudo":      "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n",
			"sshd":      "#!/bin/sh\ncase \"$1\" in -t) " + sshdT + " ;; -T) printf '" + sshdTT + "' ;; esac\n",
			"systemctl": "#!/bin/sh\necho \"$*\" >>\"$(dirname \"$0\")/systemctl.log\"\n",
		} {
			os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
		}
		p := keysOnlyPlan{move: []string{phoneConf}, dropIn: filepath.Join(drop, sshKeysOnlyFile), unit: unit}
		cmd := exec.Command("sh", "-c", keysOnlyScript(p, "2026-11-08"))
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.CombinedOutput()
		var names []string
		entries, _ := os.ReadDir(drop)
		for _, e := range entries {
			names = append(names, e.Name())
		}
		log, _ := os.ReadFile(filepath.Join(bin, "systemctl.log"))
		return string(out), strings.Join(names, " "), string(log)
	}
	out, files, log := run("true", `passwordauthentication no\nkbdinteractiveauthentication no\n`)
	if !strings.Contains(out, "keysonly=") || files != "10-lmice-keys-only.conf 99-phone.conf.bak-2026-11-08" || log != "try-reload-or-restart ssh.service\n" {
		t.Errorf("done: %q, files %q, systemctl %q", out, files, log)
	}
	out, files, log = run("echo 'line 3: Bad configuration option' >&2; false", `passwordauthentication no\n`)
	if !strings.Contains(out, "error=sshd -t refused the result") || files != "10-lmice-keys-only.conf.bak-2026-11-08 99-phone.conf" || log != "" {
		t.Errorf("sshd -t refused: %q, files %q, systemctl %q", out, files, log)
	}
	out, files, _ = run("true", `passwordauthentication yes\nkbdinteractiveauthentication no\n`)
	if !strings.Contains(out, "error=sshd -T still says") || files != "10-lmice-keys-only.conf.bak-2026-11-08 99-phone.conf" {
		t.Errorf("sshd -T disagreed: %q, files %q", out, files)
	}
	// macOS: nothing to reload, systemctl never asked.
	unit = sshLaunchd
	out, files, log = run("true", `passwordauthentication no\nkbdinteractiveauthentication no\n`)
	if !strings.Contains(out, "keysonly=") || strings.Contains(out, "error=") || files != "10-lmice-keys-only.conf 99-phone.conf.bak-2026-11-08" || log != "" {
		t.Errorf("macOS: %q, files %q, systemctl %q", out, files, log)
	}
}

// The server script itself, on config files a test writes, with a stand-in
// sshd: settings lines and Include in sshd's order, nested and globbed, a
// comment and an unreadable file, the C library from the binary.
func TestTheSSHServerScript(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	// A stand-in sshd whose first bytes name musl's loader, as a musl
	// binary's ELF interpreter does.
	os.WriteFile(filepath.Join(bin, "sshd"), []byte("#!/bin/sh\n# /lib/ld-musl-x86_64.so.1\ncase \"$1\" in -V) echo 'OpenSSH_10.2p1, OpenSSL 3.5.4 30 Sep 2025' >&2 ;; -T) echo 'sshd: no hostkeys available -- exiting.' >&2; exit 1 ;; esac\n"), 0o755)
	d := filepath.Join(dir, "d")
	os.Mkdir(d, 0o755)
	main := filepath.Join(dir, "sshd_config")
	os.WriteFile(main, []byte("# PasswordAuthentication yes\nInclude "+d+"/*.conf\n\tPasswordAuthentication   no\nUsePAM no\nMatch User git\n  PasswordAuthentication yes\n"), 0o644)
	os.WriteFile(filepath.Join(d, "20-b.conf"), []byte("KbdInteractiveAuthentication yes\n"), 0o644)
	os.WriteFile(filepath.Join(d, "10-a.conf"), []byte("Include "+filepath.Join(dir, "nested.conf")+"\nPermitRootLogin no\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "nested.conf"), []byte("PasswordAuthentication=yes # from nested\n"), 0o644)
	locked := filepath.Join(d, "30-locked.conf")
	os.WriteFile(locked, []byte("PasswordAuthentication no\n"), 0o000)
	cmd := exec.Command("sh", "-c", sshServerScript, "sh", "host")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "SSHD_CONFIG=" + main}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	wants := []string{
		"ssh_server=host|" + filepath.Join(bin, "sshd") + "|OpenSSH_10.2p1|/lib/ld-musl-x86_64.so.1",
		"ssh_t_error=host|sshd: no hostkeys available -- exiting.",
		"ssh_conf=host|" + main + "|2|Include " + d + "/*.conf",
		"ssh_include=host|" + main + "|2|" + filepath.Join(d, "10-a.conf"),
		"ssh_include=host|" + filepath.Join(d, "10-a.conf") + "|1|" + filepath.Join(dir, "nested.conf"),
		"ssh_conf=host|" + filepath.Join(dir, "nested.conf") + "|1|PasswordAuthentication=yes # from nested",
		"ssh_include=host|" + main + "|2|" + filepath.Join(d, "20-b.conf"),
		"ssh_conf=host|" + main + "|3|PasswordAuthentication   no",
		"ssh_conf=host|" + main + "|6|PasswordAuthentication yes",
	}
	last := -1
	for _, want := range wants {
		i := strings.Index(out, want)
		if i < 0 {
			t.Errorf("the script did not print %q:\n%s", want, out)
			continue
		}
		if strings.HasPrefix(want, "ssh_include") || strings.HasPrefix(want, "ssh_conf=host|"+filepath.Join(dir, "nested")) {
			if i < last {
				t.Errorf("%q out of sshd's order:\n%s", want, out)
			}
			last = i
		}
	}
	if strings.Contains(out, "|1|# PasswordAuthentication") {
		t.Errorf("a comment was printed:\n%s", out)
	}
	if os.Geteuid() != 0 && !strings.Contains(out, "ssh_unread=host|"+locked) {
		t.Errorf("the unreadable file was not named:\n%s", out)
	}
	// Read with sshd's rules: the nested file's yes comes first.
	f := parseSSHFacts("x", out+"\nssh_done=ok\n")
	s := f.servers[0]
	if s.Libc != "musl" || s.Source != "config files" || s.Password.Value != "yes" || s.Password.SetIn != filepath.Join(dir, "nested.conf")+":1" || s.RootLogin.Value != "no" || s.PAM.Value != "no" || len(s.Matches) != 1 {
		t.Errorf("%+v", s)
	}
	if !judgeSSHRaisesMusl(s) {
		t.Error("musl, no PAM, passwords on, 10.2p1 and reachable is the CVE")
	}
	// No sshd: one line, nothing else (the script adds the sbin folders
	// itself, so only where none holds an sshd).
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd", "/usr/local/sbin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return
		}
	}
	cmd = exec.Command("sh", "-c", sshServerScript, "sh", "container x")
	cmd.Env = []string{"PATH=" + dir + ":/nonexistent"}
	raw, _ = cmd.Output()
	if strings.TrimSpace(string(raw)) != "ssh_none=container x" {
		t.Errorf("without sshd: %q", raw)
	}
}

func judgeSSHRaisesMusl(s SSHServer) bool {
	s.Reach = []SSHReach{{Address: "0.0.0.0", Port: 22, Reach: "every interface"}}
	for _, f := range judgeSSH("x", []SSHServer{s}, nil, "ok", 90) {
		if f.Rule == "ssh-musl-no-pam" {
			return true
		}
	}
	return false
}

// The intrusion probe sees keyboard-interactive/pam logins (sshd writes the
// method with its submethod), and SSH_ONLY stops after the keys.
func TestTheProbeSeesKeyboardInteractiveAndStopsForSSH(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	journal := filepath.Join(dir, "journal")
	os.WriteFile(journal, []byte("1793470249.1 sshd-session[1]: Accepted keyboard-interactive/pam for sam from 100.64.0.20 port 60469 ssh2\n"), 0o644)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(intrusionProbe)
	cmd.Env = append(os.Environ(), "DAYS=90", "SSH_ONLY=1", "INTRUSION_FIXTURE="+journal)
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	if !strings.Contains(out, "login=keyboard-interactive/pam|sam|100.64.0.20||1|1793470249|1793470249") || !strings.HasSuffix(strings.TrimSpace(out), "done=ok") {
		t.Errorf("%s", out)
	}
	for _, later := range []string{"pkg=", "uid0=", "admin="} {
		if strings.Contains(out, later) {
			t.Errorf("SSH_ONLY went on to %s:\n%s", later, out)
		}
	}
	d := parseIntrusion("sparebox", out)
	if len(d.Logins) != 1 || !passwordMethod(d.Logins[0].Method) {
		t.Errorf("%+v", d.Logins)
	}
}

func TestKeyFingerprintsAndTheKeyScripts(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("needs ssh-keygen")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "old-phone-key", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pub, _ := os.ReadFile(key + ".pub")
	line := strings.TrimSpace(string(pub))
	out, _ := exec.Command("ssh-keygen", "-lf", key+".pub").Output()
	want := strings.Fields(string(out))[1]
	if got, ok := keyFingerprint(line); !ok || got != want {
		t.Fatalf("fingerprint %q, ssh-keygen says %q", got, want)
	}
	if got, ok := keyFingerprint(`from="100.64.0.0/10",no-agent-forwarding ` + line); !ok || got != want {
		t.Errorf("with options: %q", got)
	}
	if keyComment(line) != "old-phone-key" || keyTweakName(keyComment(line), want) != "ssh-key-old-phone-key" || !strings.HasPrefix(keyTweakName("", want), "ssh-key-") || len(keyTweakName("", want)) != 20 {
		t.Errorf("comment %q, names %q %q", keyComment(line), keyTweakName(keyComment(line), want), keyTweakName("", want))
	}
	if _, ok := keyFingerprint("ssh-ed25519 not-base64!"); ok {
		t.Error("a broken line got a fingerprint")
	}
	// allow's script: added once, the old file kept; again: already there.
	home := filepath.Join(dir, "home")
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	os.WriteFile(keys, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF other"), 0o600)
	sh := func(script string) string {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "AKF_SNAPSHOT=" + filepath.Join(dir, "none"), "AKF_DROPIN=" + filepath.Join(dir, "none")}
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	add := "FP=" + shellQuote(want) + "\nLINE=" + shellQuote(line) + "\nD=2026-11-08\n" + sshAddScript
	if out := sh(add); !strings.Contains(out, "added="+keys+"|"+keys+".bak-2026-11-08") {
		t.Fatalf("add: %s", out)
	}
	raw, _ := os.ReadFile(keys)
	if !strings.HasSuffix(string(raw), "other\n"+line+"\n") {
		t.Errorf("the file: %q", raw)
	}
	if out := sh(add); !strings.Contains(out, "already="+keys) {
		t.Errorf("twice: %s", out)
	}
	find := parseKeyFind("sparebox", sh("FP="+shellQuote(want)+"\n"+sshFindScript))
	if find.err != "" || find.line != line || len(find.authorized()) != 1 {
		t.Errorf("find: %+v", find)
	}
	// revoke's script: the line out, the whole file kept first.
	os.Remove(keys + ".bak-2026-11-08")
	if out := sh("FP=" + shellQuote(want) + "\nD=2026-11-08\n" + sshRevokeScript); !strings.Contains(out, "removed="+keys+"|1|"+keys+".bak-2026-11-08") || !strings.Contains(out, "done=ok") {
		t.Fatalf("revoke: %s", out)
	}
	raw, _ = os.ReadFile(keys)
	kept, _ := os.ReadFile(keys + ".bak-2026-11-08")
	if strings.Contains(string(raw), line) || !strings.Contains(string(raw), "other") || !strings.Contains(string(kept), line) {
		t.Errorf("after revoke %q, kept %q", raw, kept)
	}
	// This machine's own keys (what lmice reaches the others with): a .pub
	// with its private half beside it, and only then.
	os.WriteFile(filepath.Join(home, ".ssh", "lone.pub"), pub, 0o644)
	setTestHome(t, home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Setenv("LINUXMICE_FLEET_KEY", key)
	own := thisMachineKeys()
	if own[want] != key+".pub" || len(own) != 1 {
		t.Errorf("own keys: %v", own)
	}
}

func TestSSHChangeWordsAreChecked(t *testing.T) {
	usage := "lmice ssh allow SHA256:... -d D"
	for _, args := range [][]string{{}, {"SHA256:short"}, {fpPhone, "--why", "two\nlines"}, {fpPhone, "--holder", "x"}, {fpPhone, "extra"}} {
		if _, _, err := sshChangeArgs(args, true, usage); err == nil {
			t.Errorf("%q was taken", args)
		}
	}
	if fp, why, err := sshChangeArgs([]string{fpPhone, "--why", " Alex, 2026-11-08: \"add it\" "}, true, usage); err != nil || fp != fpPhone || why != `Alex, 2026-11-08: "add it"` {
		t.Errorf("%q %q %v", fp, why, err)
	}
	if _, _, err := sshChangeArgs([]string{fpPhone}, false, usage); err == nil {
		t.Error("keys-only took a fingerprint")
	}
	if _, err := sshDays([]string{"--days", "400"}); err == nil {
		t.Error("--days 400 was taken")
	}
	if d, err := sshDays(nil); err != nil || d != sshKeysOnlyDays {
		t.Errorf("%d %v", d, err)
	}
}

func TestSSHScriptsAreValidSh(t *testing.T) {
	p := keysOnlyPlan{move: []string{"/etc/ssh/sshd_config.d/99-phone.conf"}, dropIn: "/etc/ssh/sshd_config.d/" + sshKeysOnlyFile, unit: "ssh.service"}
	for name, script := range map[string]string{
		"ssh-server.sh": sshServerScript, "ssh-probe.sh": sshProbeText, "the read": sshScript("SSH_ONLY=1\nDAYS=90\n"+intrusionProbe, true), "keys-only read": sshScript("SSH_ONLY=1\nDAYS=90\n"+intrusionProbe, false), "steps": stepsProbe(nil),
		"find": sshFindScript, "add": sshAddScript, "revoke": sshRevokeScript, "keys-only": keysOnlyScript(p, "2026-11-08"), "root add": sshRootAddScript, "root revoke": sshRootRevokeScript, "account find": sshAccountFindScript,
	} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
	// The read changes nothing.
	for _, word := range []string{" mv ", "tee ", " rm -rf", "chmod", ">>"} {
		if strings.Contains(sshServerScript+sshProbeText, word) {
			t.Errorf("the read holds %q", word)
		}
	}
}

// Keys-only on a machine whose account cannot read the journal names the
// exact command, not another command.
func TestKeysOnlyNamesTheJournalCommand(t *testing.T) {
	d := IntrusionDevice{User: "alex", Journal: "no-access", ssh: parseSSHFacts("box", spareboxSSHSample)}
	_, _, _, err := keysOnlyReady(Machine{ID: "box"}, d, nil)
	if err == nil || !strings.Contains(err.Error(), "sudo usermod -aG systemd-journal alex") || strings.Contains(err.Error(), "lmice intrusion") {
		t.Fatalf("%v", err)
	}
	d.Journal = "none"
	if _, _, _, err := keysOnlyReady(Machine{ID: "box"}, d, nil); err == nil || !strings.Contains(err.Error(), "lmice intrusion -d box") {
		t.Fatalf("%v", err)
	}
}

// The find script reads the files sshd takes keys from in the probe's
// snapshot of sshd -T, and in the head step's drop-in when that is newer:
// the probe runs every 15 minutes, and a snapshot from before the head step
// named the home files, so fleet reach wrote where sshd no longer reads.
func TestSSHFindPrefersANewerHeadDropIn(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o700)
	snap, dropin := filepath.Join(dir, "sshd-config"), filepath.Join(dir, "10-lmice-authorized-keys.conf")
	os.WriteFile(snap, []byte("authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n"), 0o644)
	os.WriteFile(dropin, []byte("# lmice\nAuthorizedKeysFile /etc/ssh/authorized_keys/%u\n"), 0o644)
	find := func() keyFind {
		cmd := exec.Command("sh", "-c", "FP=SHA256:x\n"+sshFindScript)
		cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "AKF_SNAPSHOT=" + snap, "AKF_DROPIN=" + dropin}
		out, _ := cmd.CombinedOutput()
		return parseKeyFind("head", string(out))
	}
	old := time.Now().Add(-10 * time.Minute)
	os.Chtimes(snap, old, old)
	if k := find(); k.err != "" || !strings.HasPrefix(k.rootFile(), "/etc/ssh/authorized_keys/") {
		t.Errorf("a snapshot older than the drop-in: %+v", k)
	}
	// A snapshot taken after the drop-in is sshd's own word.
	os.Chtimes(dropin, old.Add(-time.Minute), old.Add(-time.Minute))
	if k := find(); k.rootFile() != "" {
		t.Errorf("a newer snapshot: %+v", k)
	}
}
