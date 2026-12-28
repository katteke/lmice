package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// reachSiteBox is a stand-in install site over HTTPS with its own
// authority, a test HOME, and stand-ins for ssh-keygen, ssh-add, the
// OpenSSH check and this PC's addresses: nothing reaches a device or the
// real profile.
type reachSiteBox struct {
	home, site, sum string
	reachTxt        string
	answer          int
	answerBody      string
	handed          []map[string]string
	ran             []string
	// Task Scheduler is a map (a rename carries the name to lmice's tasks,
	// fleetname.go); registering failTask fails.
	tasks    map[string]string
	failTask string
}

const (
	reachSiteTestBlob = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	reachSiteTestTxt  = "fleet acme\nlabel Acme\ncolor #3366cc\ncontroller head\nnetworks 10.78.0.0/24\nhead lmice@10.78.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHeadHostKey\n"
)

func newReachSiteBox(t *testing.T) *reachSiteBox {
	t.Helper()
	b := &reachSiteBox{home: t.TempDir(), answer: http.StatusOK, answerBody: `{"ok": true, "let_in": false}`, reachTxt: reachSiteTestTxt}
	var ca []byte
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/install/ca.crt":
			w.Write(ca)
		case r.URL.Path == "/install/reach.txt":
			io.WriteString(w, b.reachTxt)
		case r.URL.Path == "/install/reach" && r.Method == http.MethodPost:
			var got map[string]string
			json.NewDecoder(r.Body).Decode(&got)
			b.handed = append(b.handed, got)
			w.WriteHeader(b.answer)
			io.WriteString(w, b.answerBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	sum := sha256.Sum256(ca)
	b.site, b.sum = ts.URL, strings.ToUpper(hex.EncodeToString(sum[:]))

	t.Setenv("HOME", b.home)
	t.Setenv("USERPROFILE", b.home)
	t.Setenv("APPDATA", filepath.Join(b.home, "AppData", "Roaming"))
	wasNative, wasAddrs, wasRun, wasTools, wasTTY := platform.NativeWindows, reachSiteAddrs, reachSiteRun, reachSiteTools, reachTTY
	wasDef, wasAdd, wasStart, wasRuns, wasStop := taskDefinition, taskAdd, taskStart, linkRuns, linkStopRunning
	t.Cleanup(func() {
		platform.NativeWindows, reachSiteAddrs, reachSiteRun, reachSiteTools, reachTTY = wasNative, wasAddrs, wasRun, wasTools, wasTTY
		taskDefinition, taskAdd, taskStart, linkRuns, linkStopRunning = wasDef, wasAdd, wasStart, wasRuns, wasStop
	})
	b.tasks = map[string]string{}
	taskDefinition = func(name string) string { return b.tasks[name] }
	taskAdd = func(name, xml string, run bool) error {
		if name == b.failTask {
			return errors.New("refused by the test")
		}
		b.tasks[name] = xml
		return nil
	}
	taskStart = func(string) error { return nil }
	linkRuns = func() bool { return false }
	linkStopRunning = func() {}
	platform.NativeWindows = true
	reachSiteAddrs = func() []string { return []string{"192.0.2.10", "10.78.0.5"} }
	reachSiteTools = func() error { return nil }
	reachTTY = func() bool { return false }
	reachSiteRun = func(attached bool, name string, args ...string) (int, string, error) {
		b.ran = append(b.ran, name+" "+strings.Join(args, " "))
		if name == "ssh-keygen" && len(args) > 0 && args[0] == "-q" {
			key := args[len(args)-1]
			os.WriteFile(key, []byte("private"), 0o600)
			os.WriteFile(key+".pub", []byte("ssh-ed25519 "+reachSiteTestBlob+" someone@pc\n"), 0o644)
		}
		return 0, "", nil
	}
	return b
}

func (b *reachSiteBox) run(t *testing.T, json bool, words ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := fleetReachSite(cli.Options{Yes: true, JSON: json}, words, &out)
	return out.String(), err
}

func TestFleetReachSiteReachesWithThePinnedAuthority(t *testing.T) {
	b := newReachSiteBox(t)
	name := platform.DeviceName("")
	shown, err := b.run(t, false, b.site, "--ca", b.sum)
	if err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(b.home, ".config", "linuxmice", "reach.toml")
	text, _ := os.ReadFile(list)
	if !strings.Contains(string(text), `name = "acme"`) || !strings.Contains(string(text), `gui = "`+b.site+`"`) || !strings.Contains(string(text), `ssh = "lmice@10.78.0.1"`) {
		t.Fatalf("reach list:\n%s", text)
	}
	fleetName, _, devices, err := parseReachFleet(string(text))
	if err != nil || fleetName != "acme" || len(devices) != 1 || devices[0].Name != "head" {
		t.Fatalf("lmice reads it back as %q %v (%v)", fleetName, devices, err)
	}
	known, _ := os.ReadFile(filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "known_hosts"))
	if string(known) != "head ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHeadHostKey\n" {
		t.Fatalf("known_hosts: %q", known)
	}
	if ca, _ := os.ReadFile(filepath.Join(b.home, ".local", "state", "linuxmice", "fleet", "ca.crt")); !strings.Contains(string(ca), "BEGIN CERTIFICATE") || !strings.Contains(shown, "Import-Certificate") {
		t.Fatalf("the authority was not kept beside the key, or the browser step not named:\n%s", shown)
	}
	if len(b.handed) != 1 || b.handed[0]["name"] != name || b.handed[0]["key"] != "ssh-ed25519 "+reachSiteTestBlob+" lmice-reach@"+name {
		t.Fatalf("handed in: %v", b.handed)
	}
	if !strings.Contains(shown, "lmice fleet reach "+name+" -y") || !strings.Contains(shown, "from 10.78.0.5 only") || !strings.Contains(shown, "no passphrase") {
		t.Fatalf("said:\n%s", shown)
	}
	// Twice: the same files, nothing kept aside, the key not made again.
	if _, err := b.run(t, false, b.site+"/install", "--ca="+strings.ToLower(b.sum)); err != nil {
		t.Fatal(err)
	}
	if baks, _ := filepath.Glob(list + ".bak-*"); len(baks) != 0 {
		t.Fatalf("kept aside on a second run with nothing changed: %v", baks)
	}
	made := 0
	for _, r := range b.ran {
		if strings.HasPrefix(r, "ssh-keygen -q") {
			made++
		}
	}
	if made != 1 {
		t.Fatalf("key made %d times: %v", made, b.ran)
	}
	// A changed list: the old one kept aside.
	b.reachTxt += "nas lmice@10.78.0.2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINasHostKey\n"
	if _, err := b.run(t, false, b.site, "--ca", b.sum); err != nil {
		t.Fatal(err)
	}
	if baks, _ := filepath.Glob(list + ".bak-*"); len(baks) != 1 {
		t.Fatalf("the replaced list was not kept aside: %v", baks)
	}
}

func TestFleetReachSiteRefusesAnotherAuthority(t *testing.T) {
	b := newReachSiteBox(t)
	wrong := strings.Repeat("A", 64)
	if _, err := b.run(t, false, b.site, "--ca", wrong); err == nil || !strings.Contains(err.Error(), "is not the fleet authority") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.home, ".config", "linuxmice", "reach.toml")); err == nil || len(b.handed) != 0 || len(b.ran) != 0 {
		t.Fatal("something was written, run or handed in with a wrong authority")
	}
	for _, bad := range [][]string{{b.site}, {b.site, "--ca", "123"}, {"http://box.example", "--ca", b.sum}, {"https://box.example/x;y", "--ca", b.sum}} {
		if _, err := b.run(t, false, bad...); err == nil {
			t.Fatalf("%v taken", bad)
		}
	}
}

func TestFleetReachSiteSaysTheControllersRefusal(t *testing.T) {
	b := newReachSiteBox(t)
	b.answer, b.answerBody = http.StatusForbidden, `{"error": "an address off the fleet's networks <script>"}`
	shown, err := b.run(t, true, b.site, "--ca", b.sum)
	if err != nil {
		t.Fatal(err)
	}
	var r ReachSiteResult
	if err := json.Unmarshal([]byte(shown), &r); err != nil {
		t.Fatal(err)
	}
	if r.Handed || r.Refusal != "an address off the fleet's networks script" || r.From != "10.78.0.5" || r.Controller != "head" {
		t.Fatalf("%+v", r)
	}
	text := reachSiteText(r, "pc1")
	if !strings.Contains(text, "lmice fleet reach pc1 --key '"+r.Key+"' --from 10.78.0.5 -y") {
		t.Fatalf("no line for the controller:\n%s", text)
	}
}

func TestFleetReachSiteTakesOnlyTheControllerLine(t *testing.T) {
	b := newReachSiteBox(t)
	name := platform.DeviceName("")
	b.answerBody = `{"ok": true, "next": "lmice fleet reach ` + name + ` --controller -y; rm -rf /"}`
	shown, err := b.run(t, true, b.site, "--ca", b.sum)
	var r ReachSiteResult
	if err != nil || json.Unmarshal([]byte(shown), &r) != nil || r.Next != "lmice fleet reach "+name+" -y" {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestFleetReachSiteNeedsAnAddressOnTheNetworks(t *testing.T) {
	b := newReachSiteBox(t)
	reachSiteAddrs = func() []string { return []string{"192.0.2.10"} }
	if _, err := b.run(t, false, b.site, "--ca", b.sum); err == nil || !strings.Contains(err.Error(), "no address on") || len(b.ran) != 0 {
		t.Fatalf("got %v, ran %v", err, b.ran)
	}
}

func TestParseReachSiteHoldsEachLineToItsPattern(t *testing.T) {
	d := parseReachSite("controller head; Remove-Item x\nnetworks 10.0.0.0/8 999.1\nfleet a b\nbox lmice@10.0.0.2 ssh-ed25519 AAAA$(x)\nbox lmice@10.0.0.2 ssh-ed25519 AAAAok\n", "site.example")
	if d.Controller != "site.example" || len(d.Networks) != 1 || d.Networks[0] != netip.MustParsePrefix("10.0.0.0/8") || d.Fleet != "" || len(d.Devices) != 1 {
		t.Fatalf("%+v", d)
	}
	if d := parseReachSite("", "x"); d.Networks[0] != netip.MustParsePrefix("100.64.0.0/10") {
		t.Fatalf("default network: %v", d.Networks)
	}
}

func TestReachSiteFilesKeepEachFleetApart(t *testing.T) {
	home := t.TempDir()
	first := filepath.Join(home, ".config", "linuxmice", "reach.toml")
	if l, _, err := reachSiteFiles(home, "acme", "head"); err != nil || l != first {
		t.Fatalf("%s %v", l, err)
	}
	os.MkdirAll(filepath.Dir(first), 0o700)
	os.WriteFile(first, []byte("[fleet]\nname = \"home\"\n\n[[device]]\nname = \"server\"\nssh = \"lmice@server\"\n"), 0o600)
	if l, _, err := reachSiteFiles(home, "home", "server"); err != nil || l != first {
		t.Fatalf("the same fleet again: %s %v", l, err)
	}
	if l, s, err := reachSiteFiles(home, "acme", "head"); err != nil || l != filepath.Join(home, ".config", "linuxmice", "reach", "acme.toml") || !strings.HasSuffix(s, filepath.Join("reach", "acme")) {
		t.Fatalf("a second fleet: %s %s %v", l, s, err)
	}
	if _, _, err := reachSiteFiles(home, "", "head"); err == nil {
		t.Fatal("a second fleet without a name took the first's place")
	}
}

// The head's fleet renamed (its site now names another fleet, the same head
// with the same host key): the reach line carries this PC's record to the
// new name, its key kept, rather than a second list and key beside it. A
// site of another head under a new name stays a fleet of its own.
func TestFleetReachSiteFollowsARenamedHead(t *testing.T) {
	b := newReachSiteBox(t)
	if _, err := b.run(t, false, b.site, "--ca", b.sum); err != nil {
		t.Fatal(err)
	}
	backups := pulledDir(b.home, "acme")
	os.MkdirAll(backups, 0o700)
	b.reachTxt = strings.Replace(reachSiteTestTxt, "fleet acme", "fleet acmeco", 1)
	shown, err := b.run(t, true, b.site, "--ca", b.sum)
	if err != nil {
		t.Fatal(err)
	}
	var r ReachSiteResult
	if json.Unmarshal([]byte(shown), &r) != nil || r.RenamedFrom != "acme" || r.Fleet != "acmeco" {
		t.Fatalf("%s", shown)
	}
	list := filepath.Join(b.home, ".config", "linuxmice", "reach.toml")
	if text, _ := os.ReadFile(list); !strings.Contains(string(text), `name = "acmeco"`) || r.List != list {
		t.Fatalf("reach list %s:\n%s", r.List, text)
	}
	if pathExists(filepath.Join(b.home, ".config", "linuxmice", "reach", "acmeco.toml")) || fileops.IsDir(backups) || !fileops.IsDir(pulledDir(b.home, "acmeco")) {
		t.Fatal("a second list beside the first, or the backups not moved")
	}
	made := 0
	for _, ran := range b.ran {
		if strings.HasPrefix(ran, "ssh-keygen -q") {
			made++
		}
	}
	if made != 1 {
		t.Fatalf("a new key made for the renamed fleet: %v", b.ran)
	}
	// Another head (another host key) under a new name: a fleet of its own.
	b.reachTxt = strings.Replace(strings.Replace(reachSiteTestTxt, "fleet acme", "fleet other", 1), "IHeadHostKey", "IOtherHostKy", 1)
	if _, err := b.run(t, false, b.site, "--ca", b.sum); err != nil {
		t.Fatal(err)
	}
	if text, _ := os.ReadFile(list); !strings.Contains(string(text), `name = "acmeco"`) || !pathExists(filepath.Join(b.home, ".config", "linuxmice", "reach", "other.toml")) {
		t.Fatalf("another head took the first fleet's place:\n%s", text)
	}
}

// A head of a reach list of its own renamed, and the reach line's rename
// here stopped after its key folder moved (registering a task failed): the
// reach line run again finds the fleet by the host key pinned under the new
// name and finishes, one list and the same key, no second fleet.
func TestFleetReachSiteFinishesARenameThatStopped(t *testing.T) {
	b := newReachSiteBox(t)
	if _, err := b.run(t, false, b.site, "--ca", b.sum); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(reachSiteTestTxt, "IHeadHostKey", "IOtherHostKy", 1)
	b.reachTxt = strings.Replace(other, "fleet acme", "fleet other", 1)
	if _, err := b.run(t, false, b.site, "--ca", b.sum); err != nil {
		t.Fatal(err)
	}
	oldList, oldKey, _ := reachFleetFiles(b.home, "other")
	newList, newKey, _ := reachFleetFiles(b.home, "otherco")
	b.tasks[pullTaskName] = taskWithArgs("server backup pull --in other --yes")
	b.failTask = pullTaskName
	b.reachTxt = strings.Replace(other, "fleet acme", "fleet otherco", 1)
	if _, err := b.run(t, false, b.site, "--ca", b.sum); err == nil {
		t.Fatal("the rename should stop at the task")
	}
	if !pathExists(oldList) || pathExists(oldKey) || !pathExists(newKey) || pathExists(newList) {
		t.Fatal("not stopped after the key folder moved")
	}
	b.failTask = ""
	shown, err := b.run(t, true, b.site, "--ca", b.sum)
	if err != nil {
		t.Fatal(err)
	}
	var r ReachSiteResult
	if json.Unmarshal([]byte(shown), &r) != nil || r.RenamedFrom != "other" || r.List != newList {
		t.Fatalf("%s", shown)
	}
	if pathExists(oldList) || !pathExists(newList) || !strings.Contains(b.tasks[pullTaskName], "--in otherco") {
		t.Fatal("the run again did not finish the rename")
	}
	made := 0
	for _, ran := range b.ran {
		if strings.HasPrefix(ran, "ssh-keygen -q") {
			made++
		}
	}
	if made != 2 {
		t.Fatalf("a new key made for the renamed fleet: %v", b.ran)
	}
	fleets, err := allReachFleets()
	if err != nil || len(fleets) != 2 {
		t.Fatalf("%+v %v", fleets, err)
	}
}

func TestInstallerReportNamesTheLmiceExeReach(t *testing.T) {
	r := InstallerReport{WindowsReach: "irm https://box.example:7346/reach | iex", Reach: []string{"head"}}
	r.pinLines("https://box.example:7346/install", strings.Repeat("ab", 32))
	if r.WindowsReachExe != "lmice fleet reach https://box.example:7346 --ca "+strings.Repeat("ab", 32)+" -y" || !strings.Contains(reachText(r), r.WindowsReachExe) {
		t.Fatalf("%q\n%s", r.WindowsReachExe, reachText(r))
	}
	other := InstallerReport{WindowsReach: "irm https://box.example/x/reach.ps1 | iex"}
	other.pinLines("https://box.example/x", strings.Repeat("ab", 32))
	if other.WindowsReachExe != "" {
		t.Fatalf("a site not at /install got %q", other.WindowsReachExe)
	}
}

func TestFleetReachOtherWordsStayTheFleetDevices(t *testing.T) {
	was := platform.NativeWindows
	t.Cleanup(func() { platform.NativeWindows = was })
	platform.NativeWindows = true
	site := cli.Options{Rest: []string{"reach", "https://head.example:7346", "--ca", strings.Repeat("a", 64)}}
	for _, rest := range [][]string{{"reach", "pc2"}, {"reach", "pc2", "--controller"}, {"reach", "pc2", "--key", "k", "--from", "192.0.2.1"}} {
		o := cli.Options{Rest: rest}
		if reachSiteWords(o) || !reachWanted("fleet", o) || fleetFree("fleet", o) {
			t.Fatalf("%v is not passed on to the fleet as before", rest)
		}
	}
	if !reachSiteWords(site) || reachWanted("fleet", site) || !fleetFree("fleet", site) {
		t.Fatal("fleet reach https://... is not this PC's own")
	}
	if d := parseReachSite("fleet ..\nfleet .hidden\n", "x"); d.Fleet != "" {
		t.Fatalf("a dotted fleet name taken: %q", d.Fleet)
	}
}

// Windows' own OpenSSH comes before one on PATH (a Git Bash's ssh knows no
// Windows ssh-agent): Program Files first, then System32, PATH last.
func TestReachSiteProgramPrefersWindowsOpenSSH(t *testing.T) {
	pf, root, onPath := t.TempDir(), t.TempDir(), t.TempDir()
	put := func(dir string) string {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "ssh.exe")
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	put(onPath)
	sys := put(filepath.Join(root, "System32", "OpenSSH"))
	was := windowsFolder
	t.Cleanup(func() { windowsFolder = was })
	windowsFolder = func(name string) string {
		return map[string]string{"ProgramFiles": pf, "System": filepath.Join(root, "System32")}[name]
	}
	// %ProgramFiles% and %SystemRoot% are not read: Windows names its folders.
	t.Setenv("ProgramFiles", onPath)
	t.Setenv("SystemRoot", onPath)
	t.Setenv("PATH", onPath)
	if got, err := reachSiteProgram("ssh"); err != nil || got != sys {
		t.Errorf("without Program Files' OpenSSH: %q %v, want %s", got, err, sys)
	}
	mine := put(filepath.Join(pf, "OpenSSH"))
	if got, err := reachSiteProgram("ssh"); err != nil || got != mine {
		t.Errorf("with Program Files' OpenSSH: %q %v, want %s", got, err, mine)
	}
	if got, err := serverJoinSSHProgram(); err != nil || got != mine {
		t.Errorf("server join's ssh: %q, want %s", got, mine)
	}
}
