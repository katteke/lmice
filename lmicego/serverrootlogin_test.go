package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// --root-login: without it no and forced-commands-only are both safe; with
// forced-commands-only a server at no is to do (its drop-in moving
// lmice's no-root-login one aside), and with no a server at
// forced-commands-only is.
func TestServerRootLoginForcedCommands(t *testing.T) {
	f := serverFacts{as: "ops", root: true, apt: true, admins: map[string]int{"ops": 1}, private: "tailscale0"}
	judge := func(value, want string) ServerStep {
		ssh := serverSSH{host: SSHServer{RootLogin: SSHSetting{Value: value}, Password: SSHSetting{Value: "no"}}, keysDone: true,
			rootPlan: keysOnlyPlan{dropIn: "/etc/ssh/sshd_config.d/" + serverOpts{rootLogin: want}.rootDropIn().file, unit: "ssh.service", of: serverOpts{rootLogin: want}.rootDropIn()}}
		return stepOf(t, serverJudge("box", f, ssh, serverOpts{rootLogin: want}), "root-login")
	}
	for _, c := range []struct{ value, want, state, detail string }{
		{"no", "", "ok", "root cannot log in"},
		{"forced-commands-only", "", "ok", "forced commands"},
		{"forced-commands-only", "forced-commands-only", "ok", "forced commands"},
		{"no", "forced-commands-only", "todo", "--root-login forced-commands-only lets it run"},
		{"yes", "forced-commands-only", "todo", "root can log in"},
		{"forced-commands-only", "no", "todo", "root can log in"},
		{"no", "no", "ok", "root cannot log in"},
	} {
		s := judge(c.value, c.want)
		if s.State != c.state || !strings.Contains(s.Detail, c.detail) {
			t.Errorf("%s wanting %q: %+v", c.value, c.want, s)
		}
		if s.State == "todo" && c.want == "forced-commands-only" && !strings.Contains(s.Fix, "10-lmice-root-forced-commands.conf") {
			t.Errorf("the fix names another drop-in: %q", s.Fix)
		}
	}
	// lmice logging in as root: still blocked, whatever is wanted.
	root := f
	root.uid0, root.as = true, "root"
	ssh := serverSSH{host: SSHServer{RootLogin: SSHSetting{Value: "yes"}}}
	if s := stepOf(t, serverJudge("box", root, ssh, serverOpts{rootLogin: "forced-commands-only"}), "root-login"); s.State != "blocked" {
		t.Errorf("as root: %+v", s)
	}

	// The drop-in: lmice's own no-root-login one is moved aside, and the
	// script checks sshd -T says forced-commands-only.
	needsPOSIXShell(t)
	host := parseSSHFacts("box", strings.Join([]string{
		"ssh_as=ops",
		"ssh_server=host|/usr/sbin/sshd|OpenSSH_10.0p2|/lib64/ld-linux-x86-64.so.2",
		"ssh_unit=host|ssh.service",
		"ssh_t=host|permitrootlogin|no",
		"ssh_conf=host|/etc/ssh/sshd_config|12|Include /etc/ssh/sshd_config.d/*.conf",
		"ssh_include=host|/etc/ssh/sshd_config|12|/etc/ssh/sshd_config.d/10-lmice-no-root-login.conf",
		"ssh_conf=host|/etc/ssh/sshd_config.d/10-lmice-no-root-login.conf|2|PermitRootLogin no",
	}, "\n")).servers[0]
	p, err := planDropIn(host, rootForcedCommandsDropIn)
	if err != nil || strings.Join(p.move, " ") != "/etc/ssh/sshd_config.d/10-lmice-no-root-login.conf" || p.dropIn != "/etc/ssh/sshd_config.d/10-lmice-root-forced-commands.conf" {
		t.Fatalf("%+v %v", p, err)
	}
	if name, what := rootLoginTweak(p); name != "ssh-root-forced-commands" || !strings.Contains(what, "PermitRootLogin forced-commands-only") {
		t.Errorf("tweak %q: %q", name, what)
	}
	if name, _ := rootLoginTweak(keysOnlyPlan{of: noRootLoginDropIn}); name != "ssh-no-root-login" {
		t.Errorf("the default's tweak: %q", name)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	drop := filepath.Join(dir, "sshd_config.d")
	os.Mkdir(drop, 0o755)
	old := filepath.Join(drop, noRootLoginDropIn.file)
	os.WriteFile(old, []byte("PermitRootLogin no\n"), 0o644)
	for name, body := range map[string]string{
		"sudo":      "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n",
		"sshd":      "#!/bin/sh\ncase \"$1\" in -t) true ;; -T) printf 'permitrootlogin forced-commands-only\\n' ;; esac\n",
		"systemctl": "#!/bin/sh\nexit 0\n",
	} {
		os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
	}
	plan := keysOnlyPlan{move: []string{old}, dropIn: filepath.Join(drop, rootForcedCommandsDropIn.file), unit: "ssh.service", of: rootForcedCommandsDropIn}
	cmd := exec.Command("sh", "-c", keysOnlyScript(plan, "2026-12-03"))
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	raw, _ := os.ReadFile(plan.dropIn)
	if !strings.Contains(string(out), "rootforcedcommands=") || !strings.Contains(string(raw), "PermitRootLogin forced-commands-only") {
		t.Errorf("script: %s; file %q", out, raw)
	}
	if _, err := os.Stat(old + ".bak-2026-12-03"); err != nil {
		t.Errorf("the no-root-login drop-in was not kept: %v", err)
	}
}

// --step and --root-login are read and refused like setup's other options.
func TestServerArgsStepAndRootLogin(t *testing.T) {
	for _, c := range []struct {
		args  []string
		setup bool
		want  string
	}{
		{[]string{"--root-login", "yes"}, true, "no or forced-commands-only"},
		{[]string{"--root-login", "prohibit-password"}, false, "no or forced-commands-only"},
		{[]string{"--root-login"}, true, "needs a value"},
		{[]string{"--step", "everything"}, true, "one of setup's steps"},
		{[]string{"--step", "root-login;reboot"}, true, "one of setup's steps"},
		{[]string{"--step", "admin"}, false, "setup's"},
		{[]string{"--step"}, true, "needs a value"},
	} {
		if _, err := serverArgs(c.args, c.setup); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	o, err := serverArgs([]string{"--step", "root-login", "--step", "admin", "--step", "root-login", "--root-login", "forced-commands-only"}, true)
	if err != nil || strings.Join(o.steps, " ") != "root-login admin" || o.rootLogin != "forced-commands-only" {
		t.Errorf("%+v %v", o, err)
	}
	if o, err := serverArgs([]string{"--root-login", "no"}, false); err != nil || o.rootLogin != "no" {
		t.Errorf("the read: %+v %v", o, err)
	}
}

// --step runs the named steps alone, in setup's order; without it every
// step to do.
func TestServerPlanOneStep(t *testing.T) {
	steps := []ServerStep{
		{Name: "admin", State: "ok"},
		{Name: "keys-only", State: "todo", Fix: "keys"},
		{Name: "root-login", State: "todo", Fix: "root"},
		{Name: "updates", State: "todo", Fix: "upgrades"},
		{Name: "firewall", State: "blocked"},
	}
	todo, plan := serverPlan(steps, nil)
	if len(todo) != 3 || strings.Join(plan, "|") != "keys-only: keys|root-login: root|updates: upgrades" {
		t.Errorf("all: %v %q", todo, plan)
	}
	todo, plan = serverPlan(steps, []string{"updates", "root-login"})
	if _, ok := todo["keys-only"]; ok || len(todo) != 2 || strings.Join(plan, "|") != "root-login: root|updates: upgrades" {
		t.Errorf("two: %v %q", todo, plan)
	}
	if todo, plan = serverPlan(steps, []string{"firewall"}); len(todo) != 0 || len(plan) != 0 {
		t.Errorf("a blocked step alone: %v %q", todo, plan)
	}
}

// After --admin, the next step names where lmice's way in is written: a
// server's alias in ~/.ssh/config, a USER@HOST in the server list or the
// fleet file.
func TestServerAdminHandOver(t *testing.T) {
	setup := "lmice server setup -d box"
	for _, c := range []struct {
		f    serverFacts
		want []string
	}{
		{serverFacts{reach: "box", server: true}, []string{"in ~/.ssh/config, under Host box", "set User ops", "lmice fleet exec box -- id -un answers ops", setup + " -y turns root login off"}},
		{serverFacts{reach: "root@box.example", server: true}, []string{"the server list's ssh for box", "make root@box.example ops@box.example"}},
		{serverFacts{reach: "root@192.0.2.10"}, []string{"the fleet file's ssh for box", "ops@192.0.2.10"}},
		{serverFacts{}, []string{"point lmice's SSH login for box at ops"}},
	} {
		got := c.f.handOver("box", "ops", setup)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%+v: missing %q in %q", c.f, w, got)
			}
		}
	}
	f := serverFacts{as: "root", uid0: true, root: true, apt: true, admins: map[string]int{"ops": 1}, reach: "box", server: true}
	if s := stepOf(t, serverJudge("box", f, serverSSH{}, serverOpts{}), "admin"); s.State != "warn" || !strings.Contains(s.Fix, "under Host box") {
		t.Errorf("the admin step: %+v", s)
	}
	// The next run repeats --root-login, so it is not dropped on the way.
	s := stepOf(t, serverJudge("box", f, serverSSH{}, serverOpts{rootLogin: "forced-commands-only"}), "admin")
	if !strings.Contains(s.Fix, "lmice server setup -d box --root-login forced-commands-only -y turns root login off") {
		t.Errorf("with --root-login: %q", s.Fix)
	}
}
