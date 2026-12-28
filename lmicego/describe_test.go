package main

import (
	"encoding/json"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/lmiceroot"
)

// A probe's output as the VPS printed it (shortened), tabs and all.
const probeSample = "system\tos\tUbuntu 24.04.5 LTS\n" +
	"system\thost\tvps-1\n" +
	"system\tarch\taarch64\n" +
	"system\tmemory_mb\t7680\n" +
	"access\tuser\talex\t1000\tbash\t2\tsudo,docker\talex@oldlaptop, mac@macbox-fleet\n" +
	"access\tsudoers\twebapps-agent\tcodex\t12\t12\n" +
	"network\tlisten\ttcp\t0.0.0.0:22\tsshd\n" +
	"network\tlisten\ttcp\t[::]:22\tsshd\n" +
	"network\tlisten\tudp\t0.0.0.0:51820\t\n" +
	"network\tlisten\tudp\t127.0.0.53%lo:53\tsystemd-resolve\n" +
	"network\tnft\tip lmice_harden\n" +
	"network\tdocker_user\tip\t-j WEBAPPS-CF\tRETURN 17, DROP 1\n" +
	"custom\tetc_unowned\t/etc/sysctl.d\t2\t90-lmice-harden.conf,99-webapps-memory.conf\n" +
	"custom\tsrv\t/srv/webapps-data\n" +
	"runs\tunit\twebapps-backup.service\tDescription=Backup\tActiveState=inactive\tSubState=dead\tResult=success\tExecMainExitTimestamp=Mon 2026-11-02 07:58:03 UTC\n" +
	"runs\tunit\twebapps-pull-deploy.timer\tDescription=Pull deploys\tActiveState=active\tSubState=waiting\tUnitFileState=enabled\tNextElapseUSecRealtime=Mon 2026-11-02 14:12:00 UTC\tLastTriggerUSec=Mon 2026-11-02 14:10:01 UTC\n" +
	"runs\tunit\tlmice-harden.service\tDescription=Hardening\tActiveState=inactive\tSubState=dead\tResult=exit-code\n" +
	"runs\tcontainer\twebapps-shop-1\tshop:latest\tUp 5 hours\twebapps\n" +
	"custom\tprogram\t/usr/local/libexec/webapps-stripe\n" +
	"custom\tetc_unowned\t/etc/webapps/secrets\t55\t(secrets, not read)\n" +
	"custom\tetc_unowned\t/etc/sudoers.d\t2\twebapps-agent,webapps-operator\n" +
	"custom\tetc_from_install\t42\n" +
	"changes\tfile\t2026-11-02 12:39\t/usr/local/libexec/webapps-stripe\n" +
	"meta\tsudo\tno\n" +
	"garbage line without tabs\n"

func vps() Machine {
	return Machine{ID: "web-vps", Kind: "server", Does: "webapps production",
		Owners: []Owner{{Project: "webapps", Prefix: []string{"webapps", "/etc/webapps", "/srv/webapps"}, Docs: "webapps deploy/infrastructure.md"}}}
}

func TestParseKeepsEveryPartAndSkipsNoise(t *testing.T) {
	d := parseDescription(probeSample, vps())
	if got := len(d.Parts["system"]); got != 4 {
		t.Fatalf("system facts = %d, want 4", got)
	}
	if len(d.Notes) != 1 || !strings.Contains(d.Notes[0], "sudo") {
		t.Fatalf("missing-sudo note not kept: %v", d.Notes)
	}
	if _, ok := d.Parts["meta"]; ok {
		t.Fatal("meta lines are notes, not a part")
	}
}

func TestOwnersFollowPrefixesByNamePathAndComposeProject(t *testing.T) {
	d := parseDescription(probeSample, vps())
	owner := map[string]string{}
	for _, facts := range d.Parts {
		for _, f := range facts {
			owner[f.Key+" "+f.Fields[0]] = f.Owner
		}
	}
	for item, want := range map[string]string{
		"unit webapps-pull-deploy.timer":            "webapps",
		"unit lmice-harden.service":                 "linuxmice",
		"container webapps-shop-1":                  "webapps",
		"program /usr/local/libexec/webapps-stripe": "webapps",
		"etc_unowned /etc/webapps/secrets":          "webapps",
		"etc_unowned /etc/sudoers.d":                "",
		"sudoers webapps-agent":                     "webapps",
		"nft ip lmice_harden":                       "linuxmice",
		"user alex":                                 "",
	} {
		if owner[item] != want {
			t.Errorf("%s: owner %q, want %q", item, owner[item], want)
		}
	}
	// "/etc/webapps" must not claim "/etc/webappsfoo".
	f := Fact{Key: "etc_unowned", Fields: []string{"/etc/webappsfoo"}}
	if got := ownerOf([]Owner{{Project: "p", Prefix: []string{"/etc/webapps"}}}, f); got != "" {
		t.Errorf("path prefix matched a longer name: %q", got)
	}
}

func TestTextShowsEachPartOnceAndOwnersWithDocs(t *testing.T) {
	m := vps()
	d := parseDescription(probeSample, m)
	d.Owners = ownerSummaries(d, m)
	text := textDescription(d)
	for _, want := range []string{
		"web-vps: webapps production (server; host vps-1)",
		"belong to webapps; its docs: webapps deploy/infrastructure.md",
		"user alex: bash, 2 key(s), groups sudo,docker: alex@oldlaptop, mac@macbox-fleet",
		"sudo rules webapps-agent: for codex, 12 rule(s), 12 without password [webapps]",
		"listening on every address: 22/tcp sshd, 51820/udp kernel",
		"systemd-resolve local:53/udp",
		"webapps-pull-deploy.timer: active (waiting), next 2026-11-02 14:12, last 2026-11-02 14:10 - Pull deploys [webapps]",
		"lmice-harden.service: inactive, last result exit-code - Hardening [linuxmice]",
		"/etc/webapps/secrets (55: (secrets, not read)) [webapps]",
		"42 more such files came with the install image",
		"note: no passwordless sudo",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q\n%s", want, text)
		}
	}
	if strings.Count(text, "22/tcp sshd") != 1 {
		t.Error("the IPv4 and IPv6 sshd sockets should be one entry")
	}
}

func TestPartSelection(t *testing.T) {
	parts, withText, err := describeSelection([]string{"--part", "access,network", "--with-text", "--part=runs"})
	if err != nil || strings.Join(parts, ",") != "access,network,runs" || !withText {
		t.Fatalf("parts = %v, text %v, %v", parts, withText, err)
	}
	if _, _, err := describeSelection([]string{"--part", "secrets"}); err == nil || !strings.Contains(err.Error(), "parts: what, system") {
		t.Fatalf("an unknown part must be refused with the list: %v", err)
	}
	if _, _, err := describeSelection([]string{"--force"}); err == nil {
		t.Fatal("an unknown flag must be refused")
	}
	d := parseDescription(probeSample, vps())
	d.Selected = []string{"access"}
	text := textDescription(d)
	if !strings.Contains(text, "user alex") || strings.Contains(text, "runs:") || strings.Contains(text, "system:") {
		t.Fatalf("--part access shows other parts:\n%s", text)
	}
}

func TestFindMachineListsTheNamesItKnows(t *testing.T) {
	_, err := findMachine([]Machine{{ID: "homeserver"}, {ID: "web-vps"}}, "vps-1")
	if err == nil || !strings.Contains(err.Error(), "homeserver, web-vps") {
		t.Fatalf("error = %v", err)
	}
}

func TestDescribeWithoutADeviceReadsThisMachine(t *testing.T) {
	// This machine runs Windows here, so the answer names it without a probe.
	reportMachines(t, machinesJSON(t, Machine{ID: "here", Windows: true}, Machine{ID: "there"}))
	if err := runDescribe(cli.Options{}, io.Discard); err == nil || !strings.HasPrefix(err.Error(), "here runs Windows") {
		t.Fatalf("without --device: %v", err)
	}
	if err := runDescribe(cli.Options{Devices: []string{"here", "there"}}, io.Discard); err == nil || !strings.Contains(err.Error(), "reads one machine") {
		t.Fatalf("two devices: %v", err)
	}
}

func TestChangeLogMatchesTheMachineAsAWord(t *testing.T) {
	if !mentions("fleet.exec web-vps", "web-vps") || mentions("fleet.exec web-vps-wg", "web-vps") {
		t.Fatal("mentions must match whole words only")
	}
}

func TestProbeIsValidShAndOneBlock(t *testing.T) {
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(describeProbe)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
	// sudo with use_pty reads stdin; the whole script must be parsed before
	// it runs (one { } block) and run with stdin from /dev/null.
	body := strings.TrimSpace(describeProbe)
	if !strings.Contains(describeProbe, "\n{\nexec </dev/null\n") || !strings.HasSuffix(body, "}") {
		t.Fatal("the probe must be one { } block that starts with exec </dev/null")
	}
}

// probePart is the root facts' text (lmiceroot/facts.sh, which describe's
// probe carries) from the line holding start to the next line holding end,
// both included: a pipeline to run on its own.
func probePart(t *testing.T, start, end string) string {
	t.Helper()
	script := lmiceroot.FactsScript
	i := strings.Index(script, start)
	if i < 0 {
		t.Fatalf("the probe has no %q", start)
	}
	i = strings.LastIndex(script[:i], "\n") + 1
	j := strings.Index(script[i:], end)
	if j < 0 {
		t.Fatalf("the probe has no %q after %q", end, start)
	}
	j += i + len(end)
	return script[i:j]
}

// The probe carries lmice-root's own facts scripts, whole, for machines
// without lmice-root, and asks lmice-root first where it is.
func TestProbeCarriesTheRootFactsWhole(t *testing.T) {
	needsPOSIXShell(t)
	if strings.Contains(describeProbe, "@FACTS@") || strings.Contains(describeProbe, "@USER_FACTS@") {
		t.Fatal("a placeholder is left")
	}
	set := describeProbe[strings.Index(describeProbe, "\nFACTS="):strings.Index(describeProbe, "\n# --- system")]
	for name, want := range map[string]string{"FACTS": lmiceroot.FactsScript, "USER_FACTS": lmiceroot.UserFactsScript} {
		out, err := exec.Command("sh", "-c", set+"\nprintf '%s' \"$"+name+"\"").Output()
		if err != nil || string(out) != want {
			t.Errorf("$%s is not the script lmice-root runs (%v)", name, err)
		}
	}
	for _, want := range []string{`sudo -n "$R" facts`, `sudo -n sh -c "$FACTS" sh "$USER_FACTS"`} {
		if !strings.Contains(describeProbe, want) {
			t.Errorf("the probe lacks %s", want)
		}
	}
}

func runSh(t *testing.T, script, input string) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", "export LC_ALL=C\n"+script)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return string(out)
}

func TestSudoSettingsWithoutRulesAndAnAppFolderAreOneLineEach(t *testing.T) {
	// Linux Mint's /etc/sudoers.d/0pwfeedback holds one setting and no rule;
	// describe printed "sudo rules 0pwfeedback: for -, 0 rule(s)".
	names := probePart(t, "grep -E '^[[:space:]]*Defaults'", "paste -sd' ' -")
	names = strings.TrimSpace(strings.Replace(names, "grep -E '^[[:space:]]*Defaults' \"$f\" 2>/dev/null", "grep -E '^[[:space:]]*Defaults'", 1))
	got := runSh(t, names, "Defaults\tpwfeedback\n# a comment\nDefaults:alice env_keep+=\"A B\",!lecture, secure_path=\"/x:/y\"\n")
	if strings.TrimSpace(got) != "!lecture env_keep pwfeedback secure_path" {
		t.Fatalf("setting names = %q", got)
	}
	// 800 files of one app under /opt are one line.
	group := "awk '{\n" + probePart(t, "ts = $1; p = substr($0", "f[k]) }'")
	got = runSh(t, group, "100 /opt/Grok Bot/a\n300 /opt/Grok Bot/resources/b.node\n200 /usr/local/bin/tool\n50 /usr/local/lib/node_modules/npm/x.js\n60 /usr/local/lib/node_modules/npm/y.js\n70 /opt/Signal/chrome-sandbox\n")
	for _, want := range []string{"300 /opt/Grok Bot (2 files)", "200 /usr/local/bin/tool", "60 /usr/local/lib/node_modules (2 files)", "70 /opt/Signal/chrome-sandbox"} {
		if !strings.Contains(got, want) {
			t.Errorf("grouped lacks %q:\n%s", want, got)
		}
	}
	d := parseDescription("access\tsudo_defaults\t0pwfeedback\tpwfeedback\n", vps())
	if text := textDescription(d); !strings.Contains(text, "sudo settings, no rules: 0pwfeedback (pwfeedback)") || strings.Contains(text, "for -") {
		t.Fatalf("text:\n%s", text)
	}
}

func TestAnOfflineMachineIsNotTried(t *testing.T) {
	// A command that would hang for SSH's timeout if it were run.
	m := Machine{ID: "oldlaptop", SSH: []string{"sleep", "30"}, Offline: "oldlaptop is offline (Tailscale; last seen 2026-10-06)"}
	start := time.Now()
	_, err := runProbe(m, "homeserver", "echo hi", 20*time.Second)
	if err == nil || err.Error() != "oldlaptop: oldlaptop is offline (Tailscale; last seen 2026-10-06)" {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("an offline machine was tried")
	}
	// This device is never skipped: it runs here, without SSH.
	if out, err := runProbe(Machine{ID: "homeserver", Offline: "stale"}, "homeserver", "echo hi", 5*time.Second); err != nil || strings.TrimSpace(out) != "hi" {
		t.Fatalf("local probe = %q, %v", out, err)
	}
}

func TestRunOnDoesNotTryAnOfflineMachine(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	// A reader that does not check first (a Windows PC's event log) gets
	// the offline answer at once, not after SSH's timeout.
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: []string{"sleep", "30"}, Offline: "pc is offline (Tailscale; last seen 2026-10-30)"}
	start := time.Now()
	r := runOn(pc, "homeserver", []string{"powershell"}, "Get-Date", 20*time.Second)
	if r.Started || r.Err == nil || r.Err.Error() != pc.Offline {
		t.Fatalf("ran = %+v", r)
	}
	if d := readWindowsEvents(pc, "homeserver", 24); d.Status != "unreachable" || d.Detail != "pc: "+pc.Offline {
		t.Fatalf("events = %+v", d)
	}
	if time.Since(start) > time.Second {
		t.Fatal("an offline machine was tried")
	}
	// A server (attention.toml) has no Tailscale state of lmice's to go by.
	srv := Machine{ID: "vps", Kind: "server", SSH: []string{"sh", "-c", "exec \"$@\"", "ssh"}, Offline: "stale"}
	if r := runOn(srv, "homeserver", []string{"echo", "hi"}, "", 5*time.Second); strings.TrimSpace(r.Stdout) != "hi" {
		t.Fatalf("server = %+v", r)
	}
}

func TestJSONNamesEveryField(t *testing.T) {
	raw, err := json.Marshal(Fact{Key: "user", Fields: []string{"alex", "1000", "bash", "2", "sudo", "a, b"}})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["name"] != "alex" || got["keys"] != "2" || got["key_names"] != "a, b" || got["key"] != "user" {
		t.Fatalf("user fact = %v", got)
	}
	raw, _ = json.Marshal(Fact{Key: "unit", Fields: []string{"x.service", "ActiveState=active", "Result=success"}, Owner: "p"})
	got = nil
	_ = json.Unmarshal(raw, &got)
	if got["name"] != "x.service" || got["ActiveState"] != "active" || got["owner"] != "p" {
		t.Fatalf("unit fact = %v", got)
	}
	raw, _ = json.Marshal(Fact{Key: "os", Fields: []string{"Ubuntu"}})
	if !strings.Contains(string(raw), `"value":"Ubuntu"`) {
		t.Fatalf("single-field fact = %s", raw)
	}
}

func TestTextShowsDockerFirewallSrvLastRunAndPerNameOwners(t *testing.T) {
	m := vps()
	d := parseDescription(probeSample, m)
	d.Reach = reachedAs(Machine{ID: "web-vps", Kind: "server", SSH: []string{"ssh", "-o", "BatchMode=yes", "web-vps-admin"}}, "homeserver")
	text := textDescription(d)
	for _, want := range []string{
		"reached as: ssh web-vps-admin (an alias in ~/.ssh/config)",
		"ports Docker publishes skip ufw",
		"ip: -j WEBAPPS-CF (that chain: RETURN 17, DROP 1)",
		"/etc/sysctl.d (2: 90-lmice-harden.conf [linuxmice], 99-webapps-memory.conf [webapps])",
		"/srv: /srv/webapps-data [webapps]",
		"webapps-backup.service: inactive, last ran 2026-11-02 07:58 - Backup [webapps]",
		"without a [project] tag are the Linux layer lmice manages",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q\n%s", want, text)
		}
	}
	if got := reachedAs(Machine{ID: "homeserver"}, "homeserver"); got != "this device (no SSH)" {
		t.Errorf("local machine reached as %q", got)
	}
}
