package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A server after the admin step, lmice logged in as ops with sudo without
// a password, read with --head lmice: no head account yet, keys in the
// home folders, no probe, ops with a password.
const headFreshFacts = `as=ops
uid=1000
root=yes
os=debian|13|Debian GNU/Linux 13 (trixie)
apt=yes
head_account=missing
akf=.ssh/authorized_keys .ssh/authorized_keys2
keys_user=root|1|0
keys_user=ops|2|0
systemd=yes
probe_src=/home/ops/.local/opt/lmice/current/libexec/lmice-root
polkit=yes
sudoer=ops|P|ops,sudo
sudo_rule=/etc/sudoers.d/90-lmice-ops|lmice-nopasswd
owner_lmice=/home/ops/.local/opt/lmice/2026.11.17-aaaaaaaaaa/bin/lmice
owner_micedale=yes
git=yes
`

// The head's own lmice, as head-lmice leaves it.
const headLmiceDone = `head_lmice=/home/lmice/.local/opt/lmice/2026.11.17-aaaaaaaaaa/bin/lmice
head_fleet=yes
head_fleetkey=yes
head_linger=yes
head_attention=yes
head_micedale=yes
head_gui=yes
`

func headJudge(t *testing.T, raw string, o serverOpts, s serverSSH) []ServerStep {
	t.Helper()
	f := parseServerFacts(raw)
	f.head = parseHeadFacts(raw)
	if o.head == "" {
		o.head = "lmice"
	}
	var steps []ServerStep
	for _, st := range judgeHead("vps", f, s, o) {
		steps = append(steps, st)
	}
	holdHeadSudo(steps)
	return steps
}

var headPlan = serverSSH{akfPlan: keysOnlyPlan{dropIn: "/etc/ssh/sshd_config.d/10-lmice-authorized-keys.conf", unit: "ssh.service", of: authorizedKeysDropIn}}

func TestHeadJudgesAServerAfterTheAdminStep(t *testing.T) {
	steps := headJudge(t, headFreshFacts, serverOpts{headKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF head"}, headPlan)
	for name, want := range map[string]string{"head-account": "todo", "head-keys": "todo", "head-probe": "todo", "head-lmice": "todo", "head-sudo": "todo"} {
		if got := stepOf(t, steps, name); got.State != want {
			t.Errorf("%s: %+v, want %s", name, got, want)
		}
	}
	for _, s := range steps {
		if s.Name == "head-polkit" {
			t.Errorf("no --restart and no file: no polkit step, got %+v", s)
		}
	}
	if fix := stepOf(t, steps, "head-keys").Fix; !strings.Contains(fix, "root (1), ops (2)") || !strings.Contains(fix, "10-lmice-authorized-keys.conf") || !strings.Contains(fix, "3 minutes") {
		t.Errorf("head-keys: %q", fix)
	}
	if fix := stepOf(t, steps, "head-probe").Fix; !strings.Contains(fix, "group lmice") {
		t.Errorf("head-probe: %q", fix)
	}
	if fix := stepOf(t, steps, "head-sudo").Fix; !strings.Contains(fix, "timestamp_type=tty") || !strings.Contains(fix, "no root here") {
		t.Errorf("head-sudo: %q", fix)
	}
}

func TestHeadNeverLocksTheOwnerOut(t *testing.T) {
	// No password: sudo by password would leave ops no root.
	raw := strings.Replace(headFreshFacts, "sudoer=ops|P|", "sudoer=ops|L|", 1)
	if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-sudo"); s.State != "blocked" || !strings.Contains(s.Fix, "sudo passwd ops") {
		t.Errorf("no password: %+v", s)
	}
	// A NOPASSWD rule lmice did not write is never changed.
	raw = headFreshFacts + "sudo_rule=/etc/sudoers.d/90-cloud-init-users|nopasswd\n"
	if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-sudo"); s.State != "blocked" || !strings.Contains(s.Detail, "90-cloud-init-users") {
		t.Errorf("someone else's rule: %+v", s)
	}
	// Another step blocked: head-sudo waits, as lmice would lose its root.
	raw = strings.Replace(headFreshFacts, "probe_src=/home/ops/.local/opt/lmice/current/libexec/lmice-root\n", "", 1)
	steps := headJudge(t, raw, serverOpts{}, headPlan)
	if s := stepOf(t, steps, "head-probe"); s.State != "blocked" || !strings.Contains(s.Fix, "install lmice as ops with the install line") {
		t.Errorf("no build: %+v", s)
	}
	if s := stepOf(t, steps, "head-sudo"); s.State != "blocked" || !strings.Contains(s.Detail, "head-probe") {
		t.Errorf("held: %+v", s)
	}
	// lmice logs in as root and no --admin: whose sudo is not known.
	raw = strings.Replace(strings.Replace(headFreshFacts, "as=ops\nuid=1000", "as=root\nuid=0", 1), "sudoer=ops|P|ops,sudo\n", "", 1)
	if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-sudo"); s.State != "blocked" || !strings.Contains(s.Fix, "--admin NAME") {
		t.Errorf("as root: %+v", s)
	}
	// The ssh read or the drop-in plan refused: head-keys is blocked.
	if s := stepOf(t, headJudge(t, headFreshFacts, serverOpts{}, serverSSH{akfErr: errors.New("a Match block names other authorized keys files")}), "head-keys"); s.State != "blocked" {
		t.Errorf("plan refused: %+v", s)
	}
	moved := headPlan
	moved.akfPlan.move = []string{"/etc/ssh/sshd_config.d/50-keys.conf"}
	if s := stepOf(t, headJudge(t, headFreshFacts, serverOpts{}, moved), "head-keys"); s.State != "blocked" {
		t.Errorf("another drop-in sets it: %+v", s)
	}
}

func TestHeadAccountMustHaveNoRights(t *testing.T) {
	for _, c := range []struct{ account, want, why string }{
		{"head_account=1001|/bin/bash|lmice,docker", "blocked", "docker"},
		{"head_account=1001|/bin/bash|lmice,sudo", "blocked", "sudo"},
		{"head_account=998|/usr/sbin/nologin|lmice", "blocked", "system account"},
		{"head_account=1001|/bin/bash|lmice\nhead_record=lmice", "ok", "no sudo"},
		{"head_account=1001|/bin/bash|lmice", "todo", "/etc/linuxmice/head does not name it"},
	} {
		raw := strings.Replace(headFreshFacts, "head_account=missing", c.account, 1)
		if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-account"); s.State != c.want || !strings.Contains(s.Detail, c.why) {
			t.Errorf("%s: %+v", c.account, s)
		}
	}
	raw := strings.Replace(headFreshFacts, "head_account=missing", "head_account=1001|/bin/bash|lmice\nhead_sudoers=/etc/sudoers.d/lmice", 1)
	if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-account"); s.State != "blocked" {
		t.Errorf("named in sudoers: %+v", s)
	}
	// The owner's own account is never the head.
	if s := stepOf(t, headJudge(t, headFreshFacts, serverOpts{head: "ops"}, headPlan), "head-account"); s.State != "blocked" {
		t.Errorf("ops as the head: %+v", s)
	}
	// Its key not in root's file yet: to do.
	raw = strings.Replace(headFreshFacts, "head_account=missing", "head_account=1001|/bin/bash|lmice\nhead_key=out", 1)
	if s := stepOf(t, headJudge(t, raw, serverOpts{headKey: "ssh-ed25519 AAAA"}, headPlan), "head-account"); s.State != "todo" {
		t.Errorf("key out: %+v", s)
	}
}

func TestHeadDoneIsOk(t *testing.T) {
	units := []string{"vaultwarden.service"}
	raw := strings.NewReplacer(
		"head_account=missing", "head_account=1001|/bin/bash|lmice\nhead_record=lmice",
		"akf=.ssh/authorized_keys .ssh/authorized_keys2", "akf=/etc/ssh/authorized_keys/%u",
		"keys_user=root|1|0\nkeys_user=ops|2|0", "keys_user=root|1|1\nkeys_user=ops|2|2",
		"systemd=yes", "systemd=yes\nprobe_timer=yes\nprobe_group=lmice\nsurface_record=yes\npolkit_sum="+sha256Hex(headPolkit("lmice", units)),
		"lmice-nopasswd", "lmice-password",
	).Replace(headFreshFacts) + headLmiceDone
	for _, s := range headJudge(t, raw, serverOpts{restart: units}, serverSSH{}) {
		if s.State != "ok" {
			t.Errorf("%+v", s)
		}
	}
	// Another unit asked for: the rules file is rewritten.
	if s := stepOf(t, headJudge(t, raw, serverOpts{restart: []string{"ntfy.service"}}, serverSSH{}), "head-polkit"); s.State != "todo" {
		t.Errorf("%+v", s)
	}
}

// head-lmice: what the head lacks, from the owner's install; blocked with
// no owner's build to copy, which holds head-sudo (after it lmice has no
// root to finish it).
// The head's own record: each tweak one note, every value quoted, a name
// that is not plain left out.
func TestHeadNoteScript(t *testing.T) {
	script := headNoteScript("lmice", []Tweak{{Name: "ssh-keys-only", What: "it's \"quoted\" $(not run)", Why: "lmice server setup: why", Since: "2026-11-17", Paths: []string{"/etc/ssh/sshd_config.d/10-lmice-keys-only.conf", "/home/lmice/.local/opt/lmice/v"}}, {Name: "bad name;"}})
	if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("%v %s\n%s", err, out, script)
	}
	for _, want := range []string{"note 'ssh-keys-only' --what ", "--path '/etc/ssh/sshd_config.d/10-lmice-keys-only.conf'", "--path '~/.local/opt/lmice/v'", "HEAD='lmice'"} {
		if !strings.Contains(script, want) {
			t.Fatalf("no %q in\n%s", want, script)
		}
	}
	if strings.Contains(script, "bad name") || strings.Index(script, "HEAD=") > strings.Index(script, "note '") {
		t.Fatal(script)
	}
}

func TestHeadLmice(t *testing.T) {
	s := stepOf(t, headJudge(t, headFreshFacts, serverOpts{}, headPlan), "head-lmice")
	if s.State != "todo" || !strings.Contains(s.Detail, "lmice, its fleet folder, linger") || !strings.Contains(s.Fix, "copy ops's lmice 2026.11.17-aaaaaaaaaa and micedale") ||
		!strings.Contains(s.Fix, "lmice fleet standalone --gui -y") || !strings.Contains(s.Fix, "lmice schedules on attention -y") || strings.Contains(s.Fix, "install git") {
		t.Errorf("fresh: %+v", s)
	}
	raw := strings.Replace(headFreshFacts, "git=yes\n", "", 1)
	if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-lmice"); !strings.HasPrefix(s.Fix, "install git") {
		t.Errorf("no git: %+v", s)
	}
	raw = strings.Replace(headFreshFacts, "owner_lmice=/home/ops/.local/opt/lmice/2026.11.17-aaaaaaaaaa/bin/lmice\n", "owner_lmice=\n", 1)
	steps := headJudge(t, raw, serverOpts{}, headPlan)
	if s := stepOf(t, steps, "head-lmice"); s.State != "blocked" || !strings.Contains(s.Fix, "--admin ops") {
		t.Errorf("no owner's build: %+v", s)
	}
	if s := stepOf(t, steps, "head-sudo"); s.State != "blocked" || !strings.Contains(s.Detail, "head-lmice") {
		t.Errorf("head-sudo not held: %+v", s)
	}
	// Done but the GUI: to do, naming only that.
	raw = headFreshFacts + strings.Replace(headLmiceDone, "head_gui=yes\n", "", 1)
	if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-lmice"); s.State != "todo" || s.Detail != "lmice lacks the GUI (micedale) as its service" {
		t.Errorf("no GUI: %+v", s)
	}
	// Nobody has micedale: the GUI is still missing, never counted as done.
	raw = headFreshFacts + strings.NewReplacer("head_gui=yes\n", "", "head_micedale=yes\n", "").Replace(headLmiceDone)
	raw = strings.Replace(raw, "owner_micedale=yes\n", "", -1)
	if s := stepOf(t, headJudge(t, raw, serverOpts{}, headPlan), "head-lmice"); s.State != "todo" || !strings.Contains(s.Detail, "the GUI (micedale)") || !strings.Contains(s.Fix, "lmice tools install micedale -y") {
		t.Errorf("no micedale anywhere: %+v", s)
	}
	if headBuild("/home/lmice/.local/opt/lmice/2026.11.17-aaaaaaaaaa/bin/lmice") != "2026.11.17-aaaaaaaaaa" {
		t.Error("headBuild")
	}
	done := headSaid("head_said=lmice schedules on attention -y: on\nwrote=/x\n")
	if len(done) != 1 || done[0] != "head-lmice, as the head: lmice schedules on attention -y: on" {
		t.Errorf("headSaid: %q", done)
	}
}

func TestHeadPolkitNamesOnlyItsUnits(t *testing.T) {
	text := headPolkit("lmice", []string{"vaultwarden.service", "ntfy.service"})
	for _, want := range []string{`subject.user == "lmice"`, `action.lookup("verb") == "restart"`, `["vaultwarden.service", "ntfy.service"]`, "org.freedesktop.systemd1.manage-units"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s in\n%s", want, text)
		}
	}
}

func TestHeadArgs(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--head", "root"}, "not root"},
		{[]string{"--head", "Lmice;x"}, "lower case"},
		{[]string{"--head-key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF x"}, "--head NAME first"},
		{[]string{"--head", "lmice", "--head-key", "not a key"}, "one public key line"},
		{[]string{"--head", "lmice", "--head-key", "-----BEGIN OPENSSH PRIVATE KEY-----"}, "one public key line"},
		{[]string{"--head", "lmice", "--restart", "x; reboot"}, "unit's full name"},
		{[]string{"--head", "ops", "--admin", "ops"}, "two accounts"},
	} {
		if _, err := serverArgs(c.args, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDdEpJEoOPtYtCoErg7UUFK1MuWqiNxaG2u8sc5sD8fF head@laptop"
	o, err := serverArgs([]string{"--head", "lmice", "--head-key", key, "--restart", "vaultwarden.service", "--restart", "vaultwarden.service"}, true)
	if err != nil || o.head != "lmice" || o.headKey != key || len(o.restart) != 1 {
		t.Errorf("%+v %v", o, err)
	}
	// The read takes them too (it judges, changes nothing).
	if _, err := serverArgs([]string{"--head", "lmice"}, false); err != nil {
		t.Error(err)
	}
}

// The head step's script parses as sh above setup's, and shellcheck (when
// installed) finds nothing.
func TestServerHeadScriptParses(t *testing.T) {
	needsPOSIXShell(t)
	script := serverVars("apply", "lmice0", "", "2026-11-17", headSteps, headVars(serverOpts{head: "lmice", headKey: "ssh-ed25519 AAAA x"}, "ops")...) + serverHeadScript + serverSetupScript
	if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	if _, err := exec.LookPath("shellcheck"); err == nil {
		if out, err := exec.Command("shellcheck", "-s", "sh", "server-head.sh").CombinedOutput(); err != nil {
			t.Fatalf("shellcheck: %v\n%s", err, out)
		}
	}
}

// The authorized keys drop-in is planned like lmice's others, and its
// script checks sshd -T for it.
func TestAuthorizedKeysDropIn(t *testing.T) {
	host := parseSSHFacts("vps", strings.Join([]string{
		"ssh_as=root",
		"ssh_server=host|/usr/sbin/sshd|OpenSSH_10.0p2|/lib64/ld-linux-x86-64.so.2",
		"ssh_unit=host|ssh.service",
		"ssh_conf=host|/etc/ssh/sshd_config|12|Include /etc/ssh/sshd_config.d/*.conf",
	}, "\n")).servers[0]
	p, err := planDropIn(host, authorizedKeysDropIn)
	if err != nil || len(p.move) != 0 || p.dropIn != "/etc/ssh/sshd_config.d/10-lmice-authorized-keys.conf" {
		t.Fatalf("%+v %v", p, err)
	}
	script := keysOnlyScript(p, "2026-11-17")
	if !strings.Contains(script, "AuthorizedKeysFile /etc/ssh/authorized_keys/%u") || !strings.Contains(script, `'authorizedkeysfile /etc/ssh/authorized_keys/%u'`) {
		t.Errorf("%s", script)
	}
	// A Match block that names other files: refused, nothing changed.
	host = parseSSHFacts("vps", strings.Join([]string{
		"ssh_as=root",
		"ssh_server=host|/usr/sbin/sshd|OpenSSH_10.0p2|/lib64/ld-linux-x86-64.so.2",
		"ssh_unit=host|ssh.service",
		"ssh_conf=host|/etc/ssh/sshd_config|12|Include /etc/ssh/sshd_config.d/*.conf",
		"ssh_conf=host|/etc/ssh/sshd_config|20|Match User git",
		"ssh_conf=host|/etc/ssh/sshd_config|21|AuthorizedKeysFile /srv/git/keys",
	}, "\n")).servers[0]
	if _, err := planDropIn(host, authorizedKeysDropIn); err == nil {
		t.Error("a Match block's AuthorizedKeysFile was not refused")
	}
}

func TestHeadTweaks(t *testing.T) {
	done, failed := serverApplied("vps", "added=lmice\nwrote=/etc/ssh/authorized_keys/lmice\ndone=head-account\naside=/etc/sudoers.d/90-lmice-ops|/etc/sudoers.d/90-lmice-ops.bak-2026-11-17\nwrote=/etc/sudoers.d/90-lmice-ops\ndone=head-sudo\n", "lmice0", func(s string) string { return s })
	if len(failed) != 0 || len(done) != 2 || !strings.Contains(done[0], "tweak head-account") || !strings.Contains(done[1], "tweak server-admin") {
		t.Errorf("done %q failed %q", done, failed)
	}
	tw := serverTweak("head-sudo", "lmice0", []string{"aside=/etc/sudoers.d/90-lmice-ops|/etc/sudoers.d/90-lmice-ops.bak-2026-11-17", "wrote=/etc/sudoers.d/90-lmice-ops"}, nil, nil)
	if !strings.Contains(tw.What, "old copy /etc/sudoers.d/90-lmice-ops.bak-2026-11-17") || tw.Paths[0] != "/etc/sudoers.d/90-lmice-ops" {
		t.Errorf("%+v", tw)
	}
}

func TestFreshLoginSharesNoConnection(t *testing.T) {
	m := freshLogin(Machine{ID: "vps", SSH: []string{"ssh", "-o", "BatchMode=yes", "ops@vps"}})
	if strings.Join(m.SSH, " ") != "ssh -o ControlMaster=no -o ControlPath=none -o BatchMode=yes ops@vps" {
		t.Errorf("%q", m.SSH)
	}
}

// Without root (the fleet's head), lmice server members reads the list any
// account may read: the members are there, and a change is refused.
func TestHeadReadsTheMembersList(t *testing.T) {
	raw := strings.Join([]string{
		"as=lmice", "uid=1002", "root=no", "wg_list=/etc/linuxmice/lmice0.members",
		"wg_conf=# lmice server: the members of lmice0 (names, roles, addresses; no key), from /etc/wireguard/lmice0.conf.",
		"wg_conf=[Interface]", "wg_conf=Address = 10.78.0.1/24", "wg_conf=ListenPort = 51820",
		"wg_conf=# laptop (admin, lmice server members add, 2026-11-17)", "wg_conf=[Peer]", "wg_conf=AllowedIPs = 10.78.0.2/32",
	}, "\n")
	f := parseServerFacts(raw)
	if f.root || f.hub.list != "/etc/linuxmice/lmice0.members" || !f.hub.file || len(f.hub.members) != 1 || f.hub.members[0].Name != "laptop" || f.hub.members[0].Address != "10.78.0.2" || !f.hub.members[0].Admin {
		t.Fatalf("%+v", f.hub)
	}
	if name, err := memberAt(f.hub, netip.MustParsePrefix("10.78.0.0/24"), "10.78.0.2"); err != nil || name != "laptop" {
		t.Errorf("%q %v", name, err)
	}
	// The list holds no keys: whether the laptop has a preshared key is not
	// known here, so it is absent, never false.
	if f.hub.members[0].PresharedKey != nil {
		t.Errorf("preshared key read as %v without root", *f.hub.members[0].PresharedKey)
	}
	if b, _ := json.Marshal(f.hub.members[0]); strings.Contains(string(b), "preshared_key") {
		t.Errorf("the JSON says %s", b)
	}
	// head-members: to do while the list is missing or says otherwise.
	for state, want := range map[string]string{"stale": "todo", "ok": "ok"} {
		raw := headFreshFacts + "members_list=" + state + "\n"
		f := parseServerFacts(raw)
		f.head, f.private = parseHeadFacts(raw), "lmice0"
		if s := stepOf(t, judgeHead("vps", f, headPlan, serverOpts{head: "lmice"}), "head-members"); s.State != want || !strings.Contains(s.Detail+s.Fix, "/etc/linuxmice/lmice0.members") {
			t.Errorf("%s: %+v", state, s)
		}
	}
	// No hub of its own (Tailscale): no step.
	for _, s := range headJudge(t, headFreshFacts, serverOpts{}, headPlan) {
		if s.Name == "head-members" {
			t.Errorf("%+v", s)
		}
	}
}

// Every step setup records as a tweak has its reason, never an empty why
// (the head steps once had none).
func TestEveryServerStepHasItsReason(t *testing.T) {
	for _, step := range append([]string{"admin", "keys-only", "root-login", "firewall", "updates", "docker", "wireguard"}, headSteps...) {
		if serverReasons[step] == "" {
			t.Errorf("%s has no reason", step)
		}
	}
}

// The next step of a read with --head keeps --head, so the plan it names
// judges the head steps too.
func TestTheNextStepKeepsTheHead(t *testing.T) {
	r := ServerReport{Status: "ok", Device: "vps", Private: "lmice0", Head: "lmice", Steps: []ServerStep{{Name: "head-lmice", State: "todo"}}}
	if text := textServer(r); !strings.Contains(text, "lmice server setup -d vps --private lmice0 --head lmice -n") {
		t.Errorf("%s", text)
	}
}

// ... and the head's reach key, its units and its backup recipient: a plan
// without them would leave the head's key and backup out.
func TestTheNextStepKeepsTheHeadsOptions(t *testing.T) {
	o, err := serverArgs([]string{"--private", "lmice0", "--head", "lmice", "--head-key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILhKLuAd1S5M7vpbNoNBaLUtoqpgo200S4MYIEU6ZOp+ laptop-reach", "--restart", "app.service", "--backup-to", "age1h3cg3l95he7x5hxwav8vvt7eur2xruqjcyq4ftmes9v6cwjw4ffqxxa8rc"}, false)
	if err != nil {
		t.Fatal(err)
	}
	r := ServerReport{Status: "ok", Device: "vps", Private: "lmice0", Head: "lmice", Steps: []ServerStep{{Name: "head-lmice", State: "todo"}}, headArgs: o.headArgs()}
	want := "lmice server setup -d vps --private lmice0 --head lmice --head-key 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILhKLuAd1S5M7vpbNoNBaLUtoqpgo200S4MYIEU6ZOp+ laptop-reach' --restart app.service --backup-to age1h3cg3l95he7x5hxwav8vvt7eur2xruqjcyq4ftmes9v6cwjw4ffqxxa8rc -n"
	if text := textServer(r); !strings.Contains(text, want) {
		t.Errorf("%s", text)
	}
}

// The keys head-keys carried are recorded in the head's keys.toml through
// its own lmice, as each account's login; a key keys.toml names already
// keeps its holder, and a copy kept aside is not read.
func TestHeadKnowKeysRecordsEachAccountsLogin(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	home, bin, kd := filepath.Join(dir, "home"), filepath.Join(dir, "bin"), filepath.Join(dir, "keys")
	for _, d := range []string{filepath.Join(home, ".local/bin"), filepath.Join(home, ".config/linuxmice/fleet/.git"), bin, kd} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key := func(name string) (string, string) {
		f := filepath.Join(dir, name)
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", f).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		pub, _ := os.ReadFile(f + ".pub")
		out, _ := exec.Command("ssh-keygen", "-lf", f+".pub").Output()
		return strings.TrimSpace(string(pub)), strings.Fields(string(out))[1]
	}
	ownerPub, ownerFP := key("owner")
	headPub, headFP := key("head")
	oldPub, oldFP := key("old")
	_, asideFP := key("aside")
	write := func(path, text string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(kd, "alex"), "from=\"10.78.0.2\",restrict "+ownerPub+"\n"+oldPub+"\n", 0o644)
	write(filepath.Join(kd, "lmice"), headPub+"\n", 0o644)
	asidePub, _ := os.ReadFile(filepath.Join(dir, "aside.pub"))
	write(filepath.Join(kd, "alex.bak-2026-11-19"), string(asidePub), 0o644)
	write(filepath.Join(home, ".config/linuxmice/fleet/keys.toml"), "[[key]]\nfingerprint = \""+oldFP+"\"\nholder = \"alex's old laptop\"\n", 0o644)
	calls := filepath.Join(dir, "calls")
	write(filepath.Join(home, ".local/bin/lmice"), "#!/bin/sh\necho \"$*\" >> "+calls+"\n", 0o755)
	// root here: sudo and runuser run the command as it is.
	write(filepath.Join(bin, "sudo"), "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n", 0o755)
	write(filepath.Join(bin, "runuser"), "#!/bin/sh\nshift 3\nexec \"$@\"\n", 0o755)
	write(filepath.Join(bin, "getent"), "#!/bin/sh\necho \"lmice:x:1:1::"+home+":/bin/sh\"\n", 0o755)
	write(filepath.Join(bin, "hostname"), "#!/bin/sh\necho companyvps.example\n", 0o755)
	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	if err := os.Symlink(sshKeygen, filepath.Join(bin, "ssh-keygen")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", headKnowKeysScript("lmice", "2026-11-19"))
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "KEYDIR=" + kd, "HOME=" + dir}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, _ := os.ReadFile(calls)
	if !strings.Contains(string(got), "intrusion known "+ownerFP+" --holder alex's login on companyvps (in "+kd+"/alex when lmice server setup's head step carried it, 2026-11-19) -y") ||
		!strings.Contains(string(got), "intrusion known "+headFP+" --holder lmice's login on companyvps") ||
		strings.Contains(string(got), oldFP) || strings.Contains(string(got), asideFP) {
		t.Fatalf("calls:\n%s\nout:\n%s", got, out)
	}
	line := headKnew(string(out), "lmice")
	if !strings.Contains(line, ownerFP+" (alex)") || !strings.Contains(line, headFP+" (lmice)") || strings.Contains(line, "not recorded") {
		t.Fatalf("headKnew: %s", line)
	}
	if headKnew("skipped=yes\n", "lmice") != "" {
		t.Fatal("nothing new should say nothing")
	}
}

// head-lmice installs the GUI from the releases first and then runs
// standalone --gui once, so the head never prints a line about a GUI that
// is installed a moment later.
func TestHeadLmiceRunsStandaloneOnceAfterTheGUI(t *testing.T) {
	body := serverHeadScript[strings.Index(serverHeadScript, "head_lmice() {"):]
	body = body[:strings.Index(body, "\n}\n")]
	install, standalone := strings.Index(body, "lmice tools install micedale -y)"), strings.Index(body, "head_as lmice fleet standalone --gui -y")
	if install < 0 || standalone < install || strings.Count(body, "fleet standalone --gui -y") != 1 {
		t.Fatalf("install at %d, standalone at %d, %d standalone runs", install, standalone, strings.Count(body, "fleet standalone --gui -y"))
	}
}

// A fresh head has no fleet file before head-lmice's standalone writes one:
// the install line's record names the release source then, so the GUI and
// the daily update come from it.
func TestHeadSourceReadsTheInstallRecordOnAFreshHead(t *testing.T) {
	fn := serverHeadScript[strings.Index(serverHeadScript, "head_source() {"):]
	fn = fn[:strings.Index(fn, "\n}\n")+3]
	dir := t.TempDir()
	fleet, record := filepath.Join(dir, "fleet"), filepath.Join(dir, "github-releases")
	run := func() string {
		out, err := exec.Command("sh", "-c", "s=\n"+fn+"head_source \"$1\" \"$2\"", "sh", fleet, record).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run(); got != "" {
		t.Fatalf("no fleet file and no record: %q", got)
	}
	for record0, want := range map[string]string{"acme/lmice-releases\n": "acme/lmice-releases", "acme\n": "", "a/b/c\n": "", "acme/x;rm\n": ""} {
		if err := os.WriteFile(record, []byte(record0), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := run(); got != want {
			t.Fatalf("record %q: %q, want %q", record0, got, want)
		}
	}
	if err := os.MkdirAll(fleet, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fleet, "head.toml"), []byte("[fleet]\ngithub_releases = \"acme/lmice-releases\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != "fleet" {
		t.Fatalf("a fleet file naming the source: %q", got)
	}
	body := serverHeadScript[strings.Index(serverHeadScript, "head_lmice() {"):]
	// And the release host with it: the Rust registry refuses a repository
	// without one, which standalone writes only after (else the fresh
	// head has no GUI).
	if !strings.Contains(body[:strings.Index(body, "\n}\n")], "${repo:+LMICE_GITHUB_RELEASES=$repo} ${rhost:+LMICE_RELEASE_HOST=$rhost} lmice tools install micedale -y") {
		t.Fatal("head-lmice does not hand the record's repository and this machine as release host to tools install")
	}
}

// sudoers.d is root's alone (0750 on Debian): a glob of it as the login
// account stays the literal pattern, and the owner's no-password rule went
// unseen, so head-sudo said ok. Every read of it lists the folder as root.
func TestHeadReadsTheSudoersFolderAsRoot(t *testing.T) {
	for _, line := range strings.Split(serverHeadScript, "\n") {
		if strings.Contains(line, "/etc/sudoers.d/*") && !strings.Contains(line, "$s sh -c '") {
			t.Errorf("a glob of /etc/sudoers.d as the login account: %s", strings.TrimSpace(line))
		}
	}
}

// --backup-to takes an X25519 recipient (age1, 58 more) and a post-quantum
// one (age1pq1, 1952 more; age-keygen -pq), nothing between.
func TestBackupToTakesAPostQuantumRecipient(t *testing.T) {
	pq := "age1pq1" + strings.Repeat("q", 1952)
	for _, tc := range []struct {
		r  string
		ok bool
	}{
		{"age1h3cg3l95he7x5hxwav8vvt7eur2xruqjcyq4ftmes9v6cwjw4ffqxxa8rc", true},
		{pq, true},
		{pq[:len(pq)-1], false},
		{pq + "q", false},
		{"age1pq1" + strings.Repeat("b", 1952), false}, // b is not Bech32
		{"AGE-SECRET-KEY-1" + strings.Repeat("Q", 58), false},
	} {
		_, err := serverArgs([]string{"--private", "lmice0", "--head", "lmice", "--backup-to", tc.r}, false)
		if (err == nil) != tc.ok {
			t.Errorf("--backup-to %.20s... (%d characters): err %v, want ok %v", tc.r, len(tc.r), err, tc.ok)
		}
	}
}
