package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// macboxDescribe is describe's probe as a Mac answers it (made-up values in
// a real probe's shape): read as the account, no root, no MDM.
func macboxDescribe(t *testing.T, extra string) Description {
	t.Helper()
	raw, err := os.ReadFile("testdata/macos/macbox-describe.txt")
	if err != nil {
		t.Fatal(err)
	}
	return parseDescription(string(raw)+extra, Machine{ID: "macbox", Kind: "device"})
}

func TestAMacIsDescribedWithItsOwnTools(t *testing.T) {
	text := textDescription(macboxDescribe(t, ""))
	for _, want := range []string{
		"parts without a [project] tag are the macOS layer lmice manages",
		"note: login items are not read: they need root (sudo sfltool dumpbtm)",
		"user jane: zsh, 3 key(s), groups admin",
		"sshd: Remote Login on (launchd's sshd, port 22); PasswordAuthentication yes (OpenSSH's default)",
		"MDM: Enrolled via DEP: No; MDM enrollment: No",
		"addresses: en0 192.168.1.40/24; utun4 100.64.0.9/32",
		"firewall: macOS firewall on, signed apps (built-in and downloaded) let in by themselves, stealth mode off",
		"22/tcp (root's)",
		"launchd jobs outside Apple's own (6):",
		"com.linuxmice.nightly-pull (user agent, loaded, exit 0): /Users/jane/.local/bin/nightly-pull [linuxmice]",
		"Homebrew, asked for by name: age git",
		"Homebrew casks (apps): docker-desktop",
		"power: pmset disablesleep 1, sleep off altogether",
		"files in /etc beyond the system's own: /etc/hosts (2 line(s) added)",
		"added to jane ~/.zshrc: alias gs",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("lacks %q:\n%s", want, text)
		}
	}
}

// lmice tweaks checks a Mac: its launchd jobs are files a tweak's paths
// cover (its home is /Users), pmset's sleep switch a mac item, Homebrew's
// formulae and casks software, and an MDM's profiles the organisation's.
func TestAMacsTweaksAreChecked(t *testing.T) {
	tweaks, err := parseTweaks(`[[tweak]]
name = "power-lid"
what = "sleep off altogether"
why = ""
mac = ["pmset:disablesleep"]

[[tweak]]
name = "tiler"
what = "a tiling window manager"
why = ""
paths = ["~/Library/LaunchAgents/org.example.tiler.plist"]
`)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/macos/macbox-describe.txt")
	if err != nil {
		t.Fatal(err)
	}
	mdm := "access\tmdm\tEnrolled via DEP: Yes; MDM enrollment: Yes (User Approved)\ncustom\tmanaged\tcom.apple.screensaver.plist\n"
	mt := linuxTweaksFrom(MachineTweaks{Machine: "macbox", State: "ok", Tweaks: []TweakState{}, Unexplained: []Change{}}, Machine{ID: "macbox"}, string(raw)+mdm, tweaks, nil, 7)
	if mt.State != "ok" || mt.Packages != 10 {
		t.Fatalf("state %q, packages %d", mt.State, mt.Packages)
	}
	if mt.Tweaks[0].Covers != 1 || mt.Tweaks[0].Missing != 0 || !mt.Tweaks[0].Items[0].Present {
		t.Fatalf("power-lid: %+v", mt.Tweaks[0])
	}
	if mt.Tweaks[1].Covers != 1 {
		t.Fatalf("tiler: %+v", mt.Tweaks[1])
	}
	if mt.Owned[mdmOwner] != 1 || mt.Owned["linuxmice"] != 1 {
		t.Fatalf("owned: %v", mt.Owned)
	}
	groups := map[string]int{}
	for _, c := range mt.Unexplained {
		groups[c.Group]++
		if c.Kind == "pmset" || strings.Contains(c.Item, "tiler") || c.Kind == "profile" {
			t.Fatalf("explained, still listed: %+v", c)
		}
	}
	if groups["example"] != 2 || groups["docker"] != 2 || groups["/etc"] != 1 {
		t.Fatalf("groups: %v", groups)
	}
	text := textTweaks(TweaksReport{Machines: []MachineTweaks{mt}})
	if !strings.Contains(text, "configuration profiles (the organisation's MDM) set 1 preference domain(s) on this Mac") {
		t.Fatalf("text: %s", text)
	}
	// Back to sleeping: the tweak's item is gone.
	off := strings.Replace(string(raw), "custom\tpmset\tdisablesleep", "custom\tnot-pmset\tdisablesleep", 1)
	mt = linuxTweaksFrom(MachineTweaks{Machine: "macbox", State: "ok", Tweaks: []TweakState{}, Unexplained: []Change{}}, Machine{ID: "macbox"}, off, tweaks, nil, 7)
	if mt.Tweaks[0].Missing != 1 {
		t.Fatalf("power-lid once sleep is on again: %+v", mt.Tweaks[0])
	}
	for _, bad := range []string{"pmset", "pmset:", "pmset:*", "launchd:x", "pmset:a b", "pmset:!x"} {
		if checkMacItem(bad) == nil {
			t.Fatalf("%q taken as a mac item", bad)
		}
	}
	if stem("com.example.Remote_server.plist") != "example" || stem("homebrew.mxcl.postgresql.plist") != "homebrew" || stem("plugroot-web.service") != "plugroot" {
		t.Fatal("stems")
	}
}

// A configuration profile that sets Energy Saver is shown as the
// organisation's, and lmice power offers no change there.
func TestAProfilesPowerSettingsAreNotOffered(t *testing.T) {
	r := parseHealth("os=Darwin\nmac_sleep_disabled=No\npmset=ac|sleep|10\nmac_power_managed=com.apple.MCX.plist\n")
	text := textMacPower("laptop", *r.MacPower)
	if !strings.Contains(text, "set by a configuration profile (com.apple.MCX.plist, the organisation's MDM)") || strings.Contains(text, "lmice power lid") || strings.Contains(text, "lmice power sleep") {
		t.Fatalf("%s", text)
	}
}

// macOS's /bin/sh is bash, which reads a ' inside "${x:-...}" as a quote
// that dash does not (describe's Mac part once failed there). Every
// probe a Mac runs must parse in bash.
func TestTheMacProbesParseInBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash here")
	}
	clean, err := cleanScript([]string{".npm/_cacache"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{
		"describe": describeScript(), "health": healthShellProbe, "ports": portsShellProbe,
		"space": spaceShellScript(true), "clean": clean, "power": macPowerScript([]string{"-a", "disablesleep", "1"}),
	} {
		cmd := exec.Command(bash, "-n")
		cmd.Stdin = strings.NewReader(shellBlock(script))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
}
