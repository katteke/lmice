package main

import (
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Linux's administrators are judged as Windows' are: the first read is the
// starting point, an account that appears after it and nobody recorded is
// critical, with Linux's step to take it out.
func TestAdministratorsAppearingSinceTheFirstRead(t *testing.T) {
	d := parseIntrusion("vps", "user=alex\njournal=ok\npkg=ok\nadmin=sudo|alex\nadmin=docker|alex\nadmin=sudo|backdoor\ndone=ok\n")
	if len(d.Admins) != 2 || strings.Join(d.Admins[0].Groups, ",") != "sudo,docker" {
		t.Fatalf("%+v", d.Admins)
	}
	// Read before admins were judged: the keys' starting point is there,
	// the administrators' is not, so this read is theirs.
	seen := map[string]map[string]string{"vps": {fpOld: "2026-11-07"}}
	judgeAdmins(&d, nil, seen["vps"+adminsSeen])
	if len(d.Findings) != 0 {
		t.Fatalf("a machine's first administrators were raised: %+v", d.Findings)
	}
	seen = rememberKeys(seen, []IntrusionDevice{d}, "2026-11-08")
	if seen["vps"+adminsSeen]["backdoor"] != "2026-11-08" || len(seen["vps"]) != 1 {
		t.Fatalf("%v", seen)
	}
	later := parseIntrusion("vps", "user=alex\njournal=ok\npkg=ok\nadmin=sudo|alex\nadmin=sudo|backdoor\nadmin=wheel|toor\ndone=ok\n")
	judgeAdmins(&later, nil, seen["vps"+adminsSeen])
	if len(later.Findings) != 1 || later.Findings[0].Rule != "admin-new" || !strings.Contains(later.Findings[0].Title, "toor (wheel)") || !strings.Contains(later.Findings[0].Fix, "gpasswd -d") {
		t.Fatalf("%+v", later.Findings)
	}
	if !strings.Contains(adminsText(later.Admins), "toor (wheel; new, nobody said whose)") {
		t.Errorf("%s", adminsText(later.Admins))
	}
	mac := parseIntrusion("macbox", "os=macos\nuser=alex\njournal=ok\nadmin=admin|root\nadmin=admin|alex\nadmin=admin|helper\ndone=ok\n")
	judgeAdmins(&mac, nil, map[string]string{"root": "2026-11-08", "alex": "2026-11-08"})
	if len(mac.Findings) != 1 || !strings.Contains(mac.Findings[0].Fix, "dseditgroup -o edit -d ACCOUNT -t user admin") || !strings.Contains(mac.Findings[0].Fix, "known --admin 'helper' -d macbox --holder") {
		t.Errorf("%+v", mac.Findings)
	}
	wsl := parseIntrusion("gamepc-wsl/windows", "os=windows\nuser=alex\nadmin=Administrators|helper\ndone=ok\n")
	judgeAdmins(&wsl, nil, map[string]string{})
	if len(wsl.Findings) != 1 || !strings.Contains(wsl.Findings[0].Fix, "-d gamepc-wsl --windows --holder") {
		t.Errorf("%+v", wsl.Findings)
	}
}

func TestKnownAdministratorsFile(t *testing.T) {
	text := renderKnownAdmins([]KnownAdmin{
		{Machine: "tvpc", Account: `DESKTOP-EXAMPLE1\alex`, Holder: `Alex's "own" account`, Confirmed: "2026-11-08"},
		{Machine: "gamepc-wsl/windows", Account: "AzureAD\\Sam Example", Holder: "Alex"},
	})
	admins, err := parseKnownAdmins(text)
	if err != nil || len(admins) != 2 || admins[0].Account != `DESKTOP-EXAMPLE1\alex` || admins[0].Holder != `Alex's "own" account` || admins[1].Machine != "gamepc-wsl/windows" || admins[1].Account != `AzureAD\Sam Example` {
		t.Fatalf("%v %+v\n%s", err, admins, text)
	}
	for _, bad := range []string{
		"machine = \"tvpc\"",
		"[[admin]]\nmachine = \"tvpc\"\naccount = \"\"",
		"[[admin]]\nmachine = \"tv box\"\naccount = \"alex\"",
		"[[admin]]\nmachine = \"tvpc/linux\"\naccount = \"alex\"",
		"[[admin]]\nmachine = \"tvpc\"\naccount = \"a|b\"",
		"[[admin]]\nmachine = \"tvpc\"\naccount = \"alex\"\nowner = \"x\"",
		"[[key]]\nfingerprint = \"" + fpPhone + "\"",
	} {
		if _, err := parseKnownAdmins(bad); err == nil {
			t.Errorf("read: %q", bad)
		}
	}
}

func TestKnownAdministratorIsAskedAndChecked(t *testing.T) {
	needsPOSIXShell(t)
	dir := fakeFleet(t)
	for _, args := range [][]string{
		{"intrusion", "known", "--admin"},
		{"intrusion", "known", "--admin", "helper", "--holder", "x"},
		{"intrusion", "known", "--admin", "helper", "-d", "sparebox"},
		{"intrusion", "known", "--admin", "helper", "-d", "sparebox", "--holder", "a\nb"},
		{"intrusion", "known", "--admin", "a|b", "-d", "sparebox", "--holder", "x"},
		{"intrusion", "known", "--admin", "helper", "-d", "sparebox", "--holder", "x", "--anywhere"},
		{"intrusion", "known", "--admin", "helper", "-d", "sparebox/windows", "--holder", "x"},
		{"intrusion", "known", "--admin", "helper", "-d", "nosuch", "--holder", "x", "-y"},
	} {
		if err := run(args, new(strings.Builder)); cli.ExitCode(err) != 2 {
			t.Errorf("%q: %v", args, err)
		}
	}
	// Asked first, then written in intrusion/admins.toml in the fleet
	// folder, beside (never in) keys.toml.
	opts := cli.Options{Devices: []string{"sparebox"}}
	if err := confirmAdmin(opts, []string{"--admin", "helper", "--holder", "Alex's backup account"}, new(strings.Builder)); cli.ExitCode(err) != 3 {
		t.Fatalf("not asked first: %v", err)
	}
	opts.Yes = true
	var out strings.Builder
	if err := confirmAdmin(opts, []string{"--admin", "helper", "--windows", "--holder", "Alex's backup account"}, &out); err != nil {
		t.Fatalf("%v", err)
	}
	file, admins, err := loadKnownAdmins()
	if err != nil || file != filepath.Join(dir, "intrusion", "admins.toml") || len(admins) != 1 || admins[0].Machine != "sparebox/windows" || admins[0].Account != "helper" {
		t.Fatalf("%v %s %+v", err, file, admins)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys.toml")); err == nil {
		t.Errorf("keys.toml was written")
	}
	out.Reset()
	if err := confirmAdmin(opts, []string{"--admin", "HELPER", "--windows", "--holder", "Alex's backup account"}, &out); err != nil || !strings.Contains(out.String(), "already known") {
		t.Errorf("%v %s", err, out.String())
	}
	// Another holder replaces it; the same account on the Linux side is
	// another machine.
	if err := confirmAdmin(opts, []string{"--admin", "helper", "--holder", "Alex"}, &out); err != nil {
		t.Fatal(err)
	}
	if _, admins, _ := loadKnownAdmins(); len(admins) != 2 {
		t.Errorf("%+v", admins)
	}
}
