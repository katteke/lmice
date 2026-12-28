package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// probeFields keeps every value of each key, in order, with an = in a value
// kept and a \r at its end dropped; a key with a space in it, an empty key
// and a line without = are left out.
func TestProbeFieldsKeepsEveryValueOfEachKey(t *testing.T) {
	got := probeFields("user=box1\r\nagent_link=/home/NAME/a|/x\nagent_link=b|c=d\n=x\nbad key=1\nnoise\n")
	want := map[string][]string{"user": {"box1"}, "agent_link": {"/home/NAME/a|/x", "b|c=d"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%#v, want %#v", got, want)
	}
}

// A probe's answer for a machine with no account yet; extra lines are added.
// agentHomeForTest is the agents' account home, as setup derives it.
var agentHomeForTest = "/home/" + agentUser

func agentsRaw(extra ...string) string {
	return strings.Join(append([]string{
		"os=Linux", "owner=user", "owner_group=user", "home=/home/user", "owner_home_mode=750", "host=box1",
		"share=checkouts|/home/user/Documents/github", "share=notes|/home/user/.config/linuxmice/notes",
		"unit=checkouts|/srv/agents/github|srv-agents-github.mount||inactive",
		"unit=notes|/srv/agents/notes|srv-agents-notes.mount||inactive",
		"owner_git_name=Jane Doe", "owner_git_email=jane@example.com",
		"lmice=/home/user/.local/bin/lmice",
	}, extra...), "\n") + "\n"
}

// Every setup step done, as the probe says it.
func agentsReadyRaw(extra ...string) string {
	gate := agentGateScript("user", "/home/user/.local/bin/lmice")
	return agentsRaw(append([]string{
		"agent=lmagent:x:1001:1001::" + agentHomeForTest + ":/bin/bash", "agent_groups=lmagent", "agent_home_mode=710", "linger=yes",
		"reach_agent=yes", "owner_line=yes", "gate_line=yes", "gate_sha=" + sha256Hex(gate),
		"unit=checkouts|/srv/agents/github|srv-agents-github.mount|enabled|active", "mounted=checkouts",
		"unit=notes|/srv/agents/notes|srv-agents-notes.mount|enabled|active", "mounted=notes",
		"acl=checkouts|rwx", "dacl=checkouts|rwx", "acl=notes|rwx", "dacl=notes|rwx", "hooks_acl=r-x",
		"agent_link=Documents/github|/srv/agents/github", "agent_link=.config/linuxmice/notes|/srv/agents/notes",
		"agent_lmice=yes", "agent_safe=yes", "agent_git_name=Jane Doe", "agent_git_email=jane@example.com",
		"agent_gc=yes", "owner_reads=yes", "agent_quiet=yes",
	}, extra...)...)
}

func stepState(steps []AgentsAcctStep, name string) string {
	for _, s := range steps {
		if s.Name == name {
			return s.State
		}
	}
	return "(none)"
}

func TestAgentsAccountStatesFromTheProbe(t *testing.T) {
	setTestHome(t, t.TempDir())
	a := judgeAgentsAccount("box1", agentsRaw())
	if a.State != "absent" || stepState(a.Steps, "account") != "todo" || stepState(a.Steps, "owner home") != "done" {
		t.Fatalf("absent: %+v", a)
	}
	if len(a.Shares) != 2 || a.Shares[0].Where != "/srv/agents/github" || a.Shares[1].ReadOnly != "/home/user/.config/linuxmice/notes/agents/hooks" {
		t.Fatalf("shares: %+v", a.Shares)
	}
	ready := judgeAgentsAccount("box1", agentsReadyRaw())
	if ready.State != "ready" {
		for _, s := range ready.Steps {
			t.Logf("%s %s", s.State, s.Name)
		}
		t.Fatalf("ready: %s %s", ready.State, ready.Detail)
	}
	// The logins are not moved yet, and gh may not add keys.
	if stepState(ready.Logins, "claude login") != "refused" || !strings.Contains(ready.Detail, "logins") {
		t.Fatalf("logins: %+v", ready.Logins)
	}
	if mac := judgeAgentsAccount("m", "os=Darwin\nowner=user\n"); mac.State != "not Linux" {
		t.Fatalf("mac: %+v", mac)
	}
	if missing := judgeAgentsAccount("box1", agentsRaw("missing=setfacl")); missing.State != "refused" || !strings.Contains(missing.Detail, "setfacl") {
		t.Fatalf("missing: %+v", missing)
	}
	if self := judgeAgentsAccount("box1", strings.Replace(agentsRaw(), "owner=user", "owner=lmagent", 1)); self.State != "refused" {
		t.Fatalf("as lmagent: %+v", self)
	}
	// A home others may enter is closed first.
	if open := judgeAgentsAccount("box1", strings.Replace(agentsRaw(), "owner_home_mode=750", "owner_home_mode=755", 1)); stepState(open.Steps, "owner home") != "todo" {
		t.Fatalf("open home: %+v", open.Steps)
	}
}

// An account of that name in an admin group, a system account, or one with
// another shell is reported, never fixed silently.
func TestAgentsAccountRefusesAnAccountItMustNotTakeOver(t *testing.T) {
	setTestHome(t, t.TempDir())
	for name, lines := range map[string][]string{
		"sudo":   {"agent=lmagent:x:1001:1001::" + agentHomeForTest + ":/bin/bash", "agent_groups=lmagent sudo"},
		"docker": {"agent=lmagent:x:1001:1001::" + agentHomeForTest + ":/bin/bash", "agent_groups=lmagent docker"},
		"owner":  {"agent=lmagent:x:1001:1001::" + agentHomeForTest + ":/bin/bash", "agent_groups=lmagent user"},
		"system": {"agent=lmagent:x:998:998::" + agentHomeForTest + ":/bin/bash", "agent_groups=lmagent"},
		"shell":  {"agent=lmagent:x:1001:1001::" + agentHomeForTest + ":/usr/sbin/nologin", "agent_groups=lmagent"},
	} {
		a := judgeAgentsAccount("box1", agentsRaw(lines...))
		if a.State != "refused" || !strings.Contains(a.Detail, "will not take over") || len(a.Steps) != 0 {
			t.Errorf("%s: %s %s", name, a.State, a.Detail)
		}
	}
}

func TestAgentsAccountLoginsAreMovedNotCopied(t *testing.T) {
	setTestHome(t, t.TempDir())
	a := judgeAgentsAccount("box1", agentsReadyRaw("owner_claude=yes", "owner_codex=yes", "gh=yes", "gh_scopes='repo', 'admin:public_key'"))
	var claude AgentsAcctStep
	for _, s := range a.Logins {
		if s.Name == "claude login" {
			claude = s
		}
	}
	line := claude.Commands[0].Line
	if claude.State != "todo" || claude.Commands[0].As != "root" ||
		!strings.Contains(line, "mv -n /home/user/.claude/.credentials.json "+agentHomeForTest+"/.claude/.credentials.json") ||
		!strings.Contains(line, "cp -p /home/user/.claude/.credentials.json /root/lmice-moved/.claude_.credentials.json.bak-") ||
		!strings.Contains(line, "chmod 0600 "+agentHomeForTest+"/.claude/.credentials.json") ||
		strings.Contains(line, "cat ") {
		t.Fatalf("%+v", claude)
	}
	if stepState(a.Logins, "ssh key") != "todo" || stepState(a.Logins, "github key") != "todo" || stepState(a.Logins, "github host keys") != "todo" {
		t.Fatalf("%+v", a.Logins)
	}
	// gh without the scope to add keys: the one line for the owner.
	noScope := judgeAgentsAccount("box1", agentsReadyRaw("gh=yes", "gh_scopes='repo'", "agent_key=ssh-ed25519 AAAAkey"))
	for _, s := range noScope.Logins {
		if s.Name == "github key" && (s.State != "refused" || !strings.Contains(s.Detail, "gh auth refresh -h github.com -s admin:public_key")) {
			t.Fatalf("%+v", s)
		}
	}
	// No gh at all.
	noGh := judgeAgentsAccount("box1", agentsReadyRaw())
	if stepState(noGh.Logins, "github key") != "refused" {
		t.Fatalf("%+v", noGh.Logins)
	}
	// The key already on GitHub.
	added := judgeAgentsAccount("box1", agentsReadyRaw("gh=yes", "gh_scopes='repo'", "agent_key=ssh-ed25519 AAAAkey", "gh_key=ssh-ed25519 AAAAkey", "agent_known=yes"))
	if stepState(added.Logins, "github key") != "done" || stepState(added.Logins, "ssh key") != "done" {
		t.Fatalf("%+v", added.Logins)
	}
}

// Claude Code's settings file (~/.claude.json, its first-run state, not
// the login) is copied as lmagent's own, 0600, by install: never printed.
func TestAgentsAccountCopiesClaudeSettingsUnread(t *testing.T) {
	setTestHome(t, t.TempDir())
	todo := judgeAgentsAccount("box1", agentsReadyRaw("owner_claude_json=yes"))
	var s AgentsAcctStep
	for _, l := range todo.Logins {
		if l.Name == "claude settings" {
			s = l
		}
	}
	if s.State != "todo" || len(s.Commands) != 1 || s.Commands[0].As != "root" ||
		s.Commands[0].Line != "install -o lmagent -g lmagent -m 0600 /home/user/.claude.json "+agentHomeForTest+"/.claude.json" {
		t.Fatalf("%+v", s)
	}
	if got := stepState(judgeAgentsAccount("box1", agentsReadyRaw("owner_claude_json=yes", "agent_claude_json=yes")).Logins, "claude settings"); got != "done" {
		t.Fatal(got)
	}
	if got := stepState(judgeAgentsAccount("box1", agentsReadyRaw()).Logins, "claude settings"); got != "skipped" {
		t.Fatal(got)
	}
}

// The sudoers lines pass visudo; the gate sudo names is the one written.
func TestAgentsAccountSudoersLinesAreValid(t *testing.T) {
	setTestHome(t, t.TempDir())
	visudo, err := exec.LookPath("visudo")
	if err != nil {
		if _, err := os.Stat("/usr/sbin/visudo"); err != nil {
			t.Skip("no visudo here")
		}
		visudo = "/usr/sbin/visudo"
	}
	a := judgeAgentsAccount("box1", agentsRaw())
	var line string
	for _, s := range a.Steps {
		if s.Name == "sudoers" {
			line = s.Commands[0].Line
		}
	}
	start := strings.Index(line, "<<'EOF'\n") + len("<<'EOF'\n")
	body := line[start:strings.Index(line, "EOF\nvisudo")]
	if !strings.Contains(body, "user ALL=(lmagent) NOPASSWD: ALL\n") || !strings.Contains(body, "lmagent ALL=(user) NOPASSWD: "+agentGate+"\n") {
		t.Fatal(body)
	}
	file := filepath.Join(t.TempDir(), "drop-in")
	writeText(t, file, body)
	if out, err := exec.Command(visudo, "-cqf", file).CombinedOutput(); err != nil {
		t.Fatalf("visudo: %v %s", err, out)
	}
}

// fakeAgentsBin puts stand-ins for the system's account, ACL, systemd,
// sudo and gh programs first on PATH; each logs its words to calls.log.
// sudo runs nothing (root's and lmagent's steps are logged only).
func fakeAgentsBin(t *testing.T, groups string, agent string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "bin")
	os.MkdirAll(bin, 0o755)
	log := filepath.Join(bin, "calls.log")
	fake := func(name, body string) {
		writeText(t, filepath.Join(bin, name), "#!/bin/sh\nprintf '%s %s\\n' "+name+" \"$*\" >>"+log+"\n"+body+"\n")
		os.Chmod(filepath.Join(bin, name), 0o755)
	}
	fake("sudo", `case " $* " in *" -l "*) exit 0 ;; *" -u lmagent true "*) exit 1 ;; esac; exit 0`)
	if agent == "" {
		fake("getent", "exit 2")
	} else {
		fake("getent", "echo '"+agent+"'")
	}
	fake("id", `[ "$1" = -nG ] && { echo '`+groups+`'; exit 0; }; exec /usr/bin/id "$@"`)
	fake("systemd-escape", `printf '%s.mount\n' "$(printf '%s' "$3" | sed 's|^/||; s|/|-|g')"`)
	fake("systemctl", "exit 1")
	fake("getfacl", "exit 0")
	fake("setfacl", "exit 0")
	fake("useradd", "exit 0")
	fake("loginctl", "exit 0")
	fake("visudo", "exit 0")
	fake("gh", `[ "$1 $2" = "auth status" ] && echo "  - Token scopes: 'repo'"; exit 0`)
	// The integration that provides the agents' skills, and its settings.
	fake("skilltool", `[ "$1 $2 $3" = "skills settings --json" ] && printf '{\n  "path": "%s/.config/skilltool/skills.toml",\n  "exists": true\n}\n' "$HOME"; exit 0`)
	os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".config", "skilltool"), 0o755)
	was := agentSkillsTool
	agentSkillsTool = func() string { return "skilltool" }
	t.Cleanup(func() { agentSkillsTool = was })
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(os.Getenv("HOME"), ".gitconfig"))
	return log
}

func readCalls(t *testing.T, log string) string {
	raw, _ := os.ReadFile(log)
	return string(raw)
}

func TestAgentsAccountSetupRunsItsPlanOnFakes(t *testing.T) {
	needsPOSIXShell(t)
	reportMachines(t, machinesJSON(t, Machine{ID: "here", Kind: "device"}))
	home := os.Getenv("HOME")
	os.MkdirAll(filepath.Join(home, "Documents", "github", "proj", ".git", "hooks"), 0o755)
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice", "notes", "agents", "hooks"), 0o755)
	os.Chmod(home, 0o755)
	audit := filepath.Join(t.TempDir(), "events.jsonl")
	t.Setenv("LINUXMICE_AUDIT_LOG", audit)
	log := fakeAgentsBin(t, "", "")

	var plan strings.Builder
	if err := run([]string{"agents", "account", "setup", "-n"}, &plan); cli.ExitCode(err) != 0 {
		t.Fatalf("-n: %v\n%s", err, plan.String())
	}
	for _, want := range []string{
		"todo     account:", "useradd --create-home --home-dir " + agentHomeForTest + " --shell /bin/bash --user-group lmagent",
		"as root (sudo -n):", "chmod o-rwx " + home, "loginctl enable-linger lmagent",
		"setfacl -P -m u:lmagent:rwX,d:u:lmagent:rwX,d:u:", "What=" + filepath.Join(home, "Documents", "github"),
		"Where=/srv/agents/github", "systemctl enable --now srv-agents-github.mount", "Where=/srv/agents/notes",
		"setfacl -R -P -m u:lmagent:rX,d:u:lmagent:rX " + filepath.Join(home, ".config/linuxmice/notes/agents/hooks"),
		"ALL=(lmagent) NOPASSWD: ALL", "lmagent ALL=(", agentGate, "exec sudo -n -u ",
		"safe.directory '*'", "as lmagent (sudo -n -u lmagent, in its home):",
		"skilltool harnesses --update --only claude,codex -y", "skilltool skills install --all -y", "mkdir -p .config/skilltool",
		"/.config/skilltool/*.toml", agentHomeForTest + "/.local/bin/skilltool",
	} {
		if !strings.Contains(plan.String(), want) {
			t.Errorf("the plan lacks %q", want)
		}
	}
	if strings.Contains(readCalls(t, log), "sh -c") || strings.Contains(readCalls(t, log), "setfacl") {
		t.Fatalf("-n ran something:\n%s", readCalls(t, log))
	}
	// No terminal, no -y: nothing runs, exit 3.
	if err := run([]string{"agents", "account", "setup"}, new(strings.Builder)); cli.ExitCode(err) != 3 {
		t.Fatalf("unapproved: %v", err)
	}

	var out strings.Builder
	if err := run([]string{"agents", "account", "setup", "-y"}, &out); err != nil {
		t.Fatalf("-y: %v\n%s", err, out.String())
	}
	calls := readCalls(t, log)
	for _, want := range []string{
		"sudo -n sh -c useradd --create-home", "sudo -n sh -c chmod 0700 " + agentHomeForTest, "sudo -n sh -c loginctl enable-linger lmagent",
		"setfacl -P -m u:lmagent:rwX", "sudo -n -u lmagent -H sh -c cd || exit 1",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("-y did not run %q:\n%s", want, calls)
		}
	}
	// The owner's own steps ran as the owner: the home closed to others.
	// The owner's git is never told to trust what lmagent owns.
	if info, _ := os.Stat(home); info.Mode().Perm()&0o007 != 0 {
		t.Errorf("home %v", info.Mode())
	}
	if gitconfig, _ := os.ReadFile(filepath.Join(home, ".gitconfig")); strings.Contains(string(gitconfig), "safe") {
		t.Errorf("gitconfig: %s", gitconfig)
	}
	if !strings.Contains(calls, "setfacl -m u:lmagent:rX,d:u:lmagent:rX") {
		t.Errorf("git protected did not run:\n%s", calls)
	}
	if !strings.Contains(out.String(), "done account") || !strings.Contains(out.String(), "the account is absent") {
		t.Errorf("%s", out.String())
	}
	if raw, _ := os.ReadFile(audit); !strings.Contains(string(raw), "agents.account.setup") {
		t.Errorf("not in the change log: %s", raw)
	}
}

func TestAgentsAccountSetupReportsAWrongAccountAndChangesNothing(t *testing.T) {
	needsPOSIXShell(t)
	reportMachines(t, machinesJSON(t, Machine{ID: "here", Kind: "device"}))
	os.MkdirAll(filepath.Join(os.Getenv("HOME"), "Documents", "github"), 0o755)
	log := fakeAgentsBin(t, "lmagent sudo docker", "lmagent:x:1001:1001::"+agentHomeForTest+":/bin/bash")
	err := run([]string{"agents", "account", "setup", "-y"}, new(strings.Builder))
	if cli.ExitCode(err) != 1 || !strings.Contains(err.Error(), "in the group sudo") || !strings.Contains(err.Error(), "in the group docker") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("%v", err)
	}
	if calls := readCalls(t, log); strings.Contains(calls, "sh -c") || strings.Contains(calls, "setfacl") {
		t.Fatalf("ran:\n%s", calls)
	}
	// The state says the same, read only.
	var out strings.Builder
	if err := run([]string{"agents", "account", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var a AgentsAccount
	if err := json.Unmarshal([]byte(out.String()), &a); err != nil || a.State != "refused" || a.Schema != "linuxmice.agents.account.v1" {
		t.Fatalf("%v %+v", err, a)
	}
}

func TestAgentsAccountRefusesWhatItCannotDo(t *testing.T) {
	needsPOSIXShell(t)
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: sshStub(t, "exit 1")}
	mac := Machine{ID: "mac", Kind: "device", SSH: sshStub(t, "printf 'os=Darwin\\nowner=m\\n'")}
	reportMachines(t, machinesJSON(t, Machine{ID: "here", Kind: "device"}, pc, mac))
	fakeAgentsBin(t, "", "")
	for _, c := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"agents", "account", "-d", "nowhere"}, 1, "no machine called"},
		{[]string{"agents", "account", "nonsense"}, 2, "unexpected"},
		{[]string{"agents", "account", "setup", "extra"}, 2, "unexpected"},
		{[]string{"agents", "account", "--fleet"}, 2, "one machine"},
		{[]string{"agents", "account", "-d", "pc"}, 1, "Windows"},
		{[]string{"agents", "account", "setup", "-d", "mac", "-y"}, 1, "for Linux"},
		{[]string{"agents", "account", "logins", "-y"}, 1, "setup -d here -y first"},
	} {
		err := run(c.args, new(strings.Builder))
		if cli.ExitCode(err) != c.code || err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%v: exit %d, %v", c.args, cli.ExitCode(err), err)
		}
	}
	var help strings.Builder
	if err := run([]string{"agents", "account", "--help"}, &help); err != nil || !strings.Contains(help.String(), "lmice agents account setup") {
		t.Errorf("%v %s", err, help.String())
	}
}

// The run stops at the first step that fails; nothing after it runs.
func TestAgentsAccountRunStopsAtAFailure(t *testing.T) {
	needsPOSIXShell(t)
	mark := filepath.Join(t.TempDir(), "after")
	script := agentsRunScript([]AgentsAcctStep{
		{Name: "one", Commands: []AcctCommand{{"owner", "true"}}},
		{Name: "two", Commands: []AcctCommand{{"owner", "false"}}},
		{Name: "three", Commands: []AcctCommand{{"owner", "touch " + mark}}},
	})
	out, _ := exec.Command("sh", "-c", script).CombinedOutput()
	if !strings.Contains(string(out), "done=one") || !strings.Contains(string(out), "error=two:") || strings.Contains(string(out), "done=two") {
		t.Fatalf("%s", out)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("a step after the failure ran")
	}
}

// The gate lets lmagent run lmice's read commands as the owner and nothing
// else: no change, no fleet exec, no vault, no odd name.
func TestTheAgentGateRunsOnlyReadCommands(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	lmice := filepath.Join(dir, "lmice")
	writeText(t, lmice, "#!/bin/sh\necho \"ran: $* via=$LMICE_VIA\"\n")
	os.Chmod(lmice, 0o755)
	gate := filepath.Join(dir, "gate")
	writeText(t, gate, agentGateScript("user", lmice))
	allowed := [][]string{
		{"describe", "-d", "box1", "-o", "json"}, {"attention"}, {"health", "--fleet"}, {"fleet", "list"},
		{"agents", "account", "-d", "box1"}, {"rootuse", "-d", "x", "--days", "3"}, {"describe", "--part", "firewall"}, {"tweaks", "-d", "a.b-c"},
	}
	for _, args := range allowed {
		out, err := exec.Command("sh", append([]string{gate}, args...)...).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "ran: "+strings.Join(args, " ")+" via=agent-gate") {
			t.Errorf("%v: %v %s", args, err, out)
		}
	}
	refused := [][]string{
		{}, {"fleet", "exec", "box1", "--", "id"}, {"vault", "list"}, {"mcp"}, {"tweaks", "note", "x"}, {"services", "restart", "x"},
		{"describe", "-d", "-x"}, {"describe", "-d", "a;b"}, {"describe", "-d", "$(id)"}, {"describe", "--config", "/etc/shadow"},
		{"attention", "-y"}, {"attention", "--yes"}, {"hold", "set", "x"}, {"fleet"}, {"agents", "account", "setup"},
		{"describe", "-o", "yaml"}, {"rootuse", "--days", "1;id"}, {"windows", "run"}, {"private", "add", "x"}, {"describe", "-d"},
	}
	for _, args := range refused {
		out, err := exec.Command("sh", append([]string{gate}, args...)...).CombinedOutput()
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || strings.Contains(string(out), "ran:") {
			t.Errorf("%v: %v %s", args, err, out)
		}
	}
}

// What only lmagent sees is read as lmagent: its logins (named, never
// read), its key, its links, its git.
func TestAgentsAccountReadsItsSideAsIt(t *testing.T) {
	needsPOSIXShell(t)
	reportMachines(t, machinesJSON(t, Machine{ID: "here", Kind: "device"}))
	os.MkdirAll(filepath.Join(os.Getenv("HOME"), "Documents", "github"), 0o755)
	agentHome := filepath.Join(t.TempDir(), "lmagent")
	os.MkdirAll(filepath.Join(agentHome, ".claude"), 0o700)
	os.MkdirAll(filepath.Join(agentHome, "Documents"), 0o700)
	writeText(t, filepath.Join(agentHome, ".claude", ".credentials.json"), "{}")
	os.Symlink("/srv/agents/github", filepath.Join(agentHome, "Documents", "github"))
	log := fakeAgentsBin(t, "lmagent", "lmagent:x:1001:1001::"+agentHomeForTest+":/bin/bash")
	bin := filepath.Dir(log)
	// This sudo runs lmagent's reads, in its home.
	writeText(t, filepath.Join(bin, "sudo"), "#!/bin/sh\nwhile [ $# -gt 0 ]; do case $1 in -n|-H) shift ;; -u) shift 2 ;; -l) exit 0 ;; *) break ;; esac; done\nHOME="+agentHome+" exec \"$@\"\n")
	var out strings.Builder
	if err := run([]string{"agents", "account", "-o", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	var a AgentsAccount
	if err := json.Unmarshal([]byte(out.String()), &a); err != nil {
		t.Fatal(err)
	}
	if stepState(a.Logins, "claude login") != "done" || stepState(a.Logins, "codex login") != "refused" {
		t.Errorf("%+v", a.Logins)
	}
	if a.State != "partial" || stepState(a.Steps, "account") != "done" || stepState(a.Steps, "links") != "todo" {
		t.Errorf("%s %s %+v", a.State, a.Detail, a.Steps)
	}
}

// A path on the owner's private list that other accounts may read keeps
// both access steps to do, so the next setup closes it.
func TestAgentsAccountAPrivatePathOpenToOthersIsNotDone(t *testing.T) {
	for _, open := range []string{"0", "2"} {
		a := judgeAgentsAccount("box1", agentsReadyRaw("private_open="+open))
		for _, step := range a.Steps {
			if !strings.HasPrefix(step.Name, "access ") {
				continue
			}
			if done := step.State == "done"; done != (open == "0") {
				t.Errorf("private_open=%s: %s is %s", open, step.Name, step.State)
			}
		}
	}
}
