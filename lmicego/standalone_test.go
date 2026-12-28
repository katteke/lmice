package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeGHMain stands in for gh (a stand-in, standin_test.go): GitHub is a
// folder of bare repositories under $FAKE_GH/remotes, deploy keys a file per
// repository, each call a line in $FAKE_GH/calls; nothing leaves the
// machine.
func fakeGHMain(c standInCall, stdout, stderr io.Writer) int {
	s, args := os.Getenv("FAKE_GH"), c.Args
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	if f, err := os.OpenFile(filepath.Join(s, "calls"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		f.WriteString(strings.Join(args, " ") + "\n")
		f.Close()
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	switch two := arg(0) + " " + arg(1); {
	case two == "auth status":
		if exists(filepath.Join(s, "signed-out")) {
			fmt.Fprintln(stderr, "not logged in")
			return 1
		}
	case two == "api user":
		fmt.Fprintln(stdout, `{"login":"owner","id":42}`)
	case two == "api meta":
		fmt.Fprintln(stdout, `{"ssh_keys":["ssh-ed25519 AAAAhostkey","ecdsa-sha2-nistp256 AAAAother"]}`)
	case two == "repo view":
		r := filepath.Join(s, "remotes", arg(2)+".git")
		if !exists(r) {
			fmt.Fprintf(stderr, "GraphQL: Could not resolve to a Repository with the name '%s'.\n", arg(2))
			return 1
		}
		refs, _ := exec.Command("git", "-C", r, "for-each-ref").Output()
		fmt.Fprintf(stdout, "{\"isPrivate\":%t,\"isEmpty\":%t}\n", !exists(r+".public"), len(bytes.TrimSpace(refs)) == 0)
	case two == "repo create":
		if arg(3) != "--private" {
			fmt.Fprintln(stderr, "not private")
			return 1
		}
		r := filepath.Join(s, "remotes", arg(2)+".git")
		if out, err := exec.Command("git", "init", "-q", "--bare", r).CombinedOutput(); err != nil {
			stderr.Write(out)
			return 1
		}
		os.WriteFile(r+".keys", []byte("[]\n"), 0o644)
	case arg(0) == "api" && strings.HasPrefix(arg(1), "repos/"):
		k := filepath.Join(s, "remotes", strings.TrimSuffix(strings.TrimPrefix(arg(1), "repos/"), "/keys")) + ".git.keys"
		if len(args) == 2 {
			raw, _ := os.ReadFile(k)
			stdout.Write(raw)
			return 0
		}
		var keys []string
		for _, a := range args {
			for _, line := range strings.Split(a, "\n") {
				if key, ok := strings.CutPrefix(line, "key="); ok {
					keys = append(keys, key)
				}
			}
		}
		os.WriteFile(k, []byte(fmt.Sprintf("[{\"key\":\"%s\",\"read_only\":false}]\n", strings.Join(keys, "\n"))), 0o644)
	default:
		fmt.Fprintf(stderr, "fake gh: %s\n", strings.Join(args, " "))
		return 2
	}
	return 0
}

func init() { standInFakes["gh"] = fakeGHMain }

type standaloneBox struct {
	t        *testing.T
	home, gh string
	remote   string
	folder   string
	device   string
}

func newStandaloneBox(t *testing.T) *standaloneBox {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	home := t.TempDir()
	gh := filepath.Join(home, "fakegh")
	if err := os.MkdirAll(gh, 0o755); err != nil {
		t.Fatal(err)
	}
	ghProgram := standIn(t, gh, "gh", standInSpec{Fake: "gh"})
	setTestHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(home, "changes.jsonl"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, "gitconfig"))
	t.Setenv("FAKE_GH", gh)
	t.Setenv("LMICE_FLEET", "")
	oldGH, oldRemote := standaloneGH, standaloneRemotePrefix
	standaloneGH = ghProgram
	standaloneRemotePrefix = filepath.Join(gh, "remotes") + "/"
	t.Cleanup(func() { standaloneGH, standaloneRemotePrefix = oldGH, oldRemote })
	return &standaloneBox{t: t, home: home, gh: gh, remote: filepath.Join(gh, "remotes", "owner", "linuxmice-laptop.git"), folder: filepath.Join(home, ".config", "linuxmice", "fleet"), device: platform.DeviceName("")}
}

func (b *standaloneBox) run(args ...string) (StandaloneReport, error) {
	var out bytes.Buffer
	err := run(append([]string{"fleet", "standalone", "-o", "json"}, args...), &out)
	var r StandaloneReport
	if err == nil {
		if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
			b.t.Fatalf("%v: %s", jerr, out.String())
		}
	}
	return r, err
}

func TestFleetStandaloneSetsUpOnceAndThenNothing(t *testing.T) {
	b := newStandaloneBox(t)

	// Read-only first: nothing set up, the command to do it named.
	r, err := b.run()
	if err != nil || r.FleetFile != "" || !strings.Contains(r.Detail, "lmice fleet standalone --local -y") || !strings.Contains(r.Detail, "--repo OWNER/NAME") {
		t.Fatalf("read: %+v %v", r, err)
	}
	// Without approval nothing changes.
	if _, err := b.run("--repo", "owner/linuxmice-laptop", "--local"); err != cli.ErrNeedsApproval {
		t.Fatalf("unapproved: %v", err)
	}
	if _, err := os.Stat(b.folder); !os.IsNotExist(err) {
		t.Fatal("an unapproved run made the fleet folder")
	}

	r, err = b.run("--repo", "owner/linuxmice-laptop", "--local", "-y")
	if err != nil {
		t.Fatalf("set up: %v", err)
	}
	joined := strings.Join(r.Done, "\n")
	for _, want := range []string{"made a key here", "made the private repository owner/linuxmice-laptop", "deploy key", "SSH host keys", "made its fleet folder", "data mark", "committed", "pushed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing step %q in:\n%s", want, joined)
		}
	}
	if !r.Local || !r.KeyMade || len(r.Devices) != 1 || r.Devices[0] != b.device || filepath.Clean(r.Remote) != b.remote {
		t.Fatalf("report: %+v", r)
	}
	text, _ := os.ReadFile(filepath.Join(b.folder, b.device+".toml"))
	if names, local := fleetDevices(string(text), b.device); len(names) != 1 || !local {
		t.Fatalf("fleet file:\n%s", text)
	}
	info, err := os.Stat(filepath.Join(b.home, ".config", "linuxmice", "data.toml"))
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) { // Windows has no Unix modes
		t.Fatalf("mark: %v %v", info, err)
	}
	// The commit is in the "GitHub" repository, by the account's no-reply
	// address (this machine's git has no name).
	log, err := exec.Command("git", "-C", b.remote, "log", "--format=%ae %s", "main").Output()
	if err != nil || !strings.Contains(string(log), "42+owner@users.noreply.github.com lmice fleet standalone: "+b.device) {
		t.Fatalf("remote log: %s %v", log, err)
	}
	keys, _ := os.ReadFile(b.remote + ".keys")
	pub, _ := os.ReadFile(filepath.Join(b.home, ".local", "state", "linuxmice", "standalone", "id_ed25519.pub"))
	if !strings.Contains(string(keys), strings.Join(strings.Fields(string(pub))[:2], " ")) {
		t.Fatalf("deploy key %s not registered: %s", pub, keys)
	}
	known, _ := os.ReadFile(filepath.Join(b.home, ".local", "state", "linuxmice", "standalone", "known_hosts"))
	if string(known) != "github.com ssh-ed25519 AAAAhostkey\ngithub.com ecdsa-sha2-nistp256 AAAAother\n" {
		t.Fatalf("known hosts: %q", known)
	}
	ssh, _ := exec.Command("git", "-C", b.folder, "config", "core.sshCommand").Output()
	if !strings.Contains(string(ssh), "IdentitiesOnly=yes") || !strings.Contains(string(ssh), "StrictHostKeyChecking=yes") {
		t.Fatalf("ssh command: %s", ssh)
	}

	// The second run: nothing missing, no question, nothing done.
	calls, _ := os.ReadFile(filepath.Join(b.gh, "calls"))
	r, err = b.run("--repo", "owner/linuxmice-laptop", "--local")
	if err != nil || len(r.Done) != 0 {
		t.Fatalf("second run: %+v %v", r, err)
	}
	after, _ := os.ReadFile(filepath.Join(b.gh, "calls"))
	if strings.Contains(strings.TrimPrefix(string(after), string(calls)), "repo create") || strings.Contains(strings.TrimPrefix(string(after), string(calls)), "-f key=") {
		t.Fatal("the second run changed something on GitHub")
	}

	// The same machine set up again (a new install): its folder comes back
	// from the repository instead of a new one.
	if err := os.Rename(b.folder, b.folder+".old"); err != nil {
		t.Fatal(err)
	}
	r, err = b.run("--repo", "owner/linuxmice-laptop", "--local", "-y")
	if err != nil || !strings.Contains(strings.Join(r.Done, "\n"), "brought back its fleet folder") {
		t.Fatalf("again: %+v %v", r, err)
	}
	again, _ := os.ReadFile(filepath.Join(b.folder, b.device+".toml"))
	if string(again) != string(text) {
		t.Fatal("the folder brought back differs")
	}
}

func TestFleetStandaloneRefuses(t *testing.T) {
	b := newStandaloneBox(t)
	_ = os.WriteFile(filepath.Join(b.gh, "signed-out"), nil, 0o644)
	if _, err := b.run("--repo", "owner/linuxmice-laptop", "-y"); err == nil || !strings.Contains(err.Error(), "gh auth login") {
		t.Fatalf("signed out: %v", err)
	}
	_ = os.Remove(filepath.Join(b.gh, "signed-out"))

	// A public repository: refused, nothing made.
	if out, err := exec.Command(standaloneGH, "repo", "create", "owner/open", "--private").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	_ = os.WriteFile(filepath.Join(b.gh, "remotes", "owner", "open.git.public"), nil, 0o644)
	if _, err := b.run("--repo", "owner/open", "-y"); err == nil || !strings.Contains(err.Error(), "is public") {
		t.Fatalf("public: %v", err)
	}
	if _, err := os.Stat(b.folder); !os.IsNotExist(err) {
		t.Fatal("a refused run made the folder")
	}

	// A machine of a fleet of several: refused.
	_ = os.MkdirAll(b.folder, 0o755)
	_ = os.WriteFile(filepath.Join(b.folder, "home.toml"), []byte("[fleet]\nname = \"home\"\n\n[[device]]\nname = \"server1\"\n\n[[device]]\nname = \""+b.device+"\"\n"), 0o644)
	if _, err := b.run("--repo", "owner/linuxmice-laptop", "-y"); err == nil || !strings.Contains(err.Error(), "not this machine") {
		t.Fatalf("fleet of several: %v", err)
	}
	// A repository without its owner is refused: lmice never picks the
	// signed-in account (the owner's own) for a machine by itself.
	for _, args := range [][]string{{"--repo", "a b"}, {"--repo", "owner/.hidden"}, {"--repo", "linuxmice-laptop"}, {"--repo", "a/b/c"}, {"--repo", "-x/y"}, {"--repo", "owner/x", "-d", "server1"}, {"extra"}} {
		if _, err := b.run(args...); err == nil {
			t.Fatalf("%v was taken", args)
		}
	}
	if _, err := b.run("--repo", "linuxmice-laptop", "-y"); err == nil || !strings.Contains(err.Error(), "OWNER/NAME") {
		t.Fatalf("no owner: %v", err)
	}
}

// Without --repo the fleet folder stays on this machine alone: no key, no
// remote, gh never asked, commits under lmice's own name (a work
// laptop's settings belong on it, not on a personal GitHub).
func TestFleetStandaloneLocalStaysOnTheMachine(t *testing.T) {
	b := newStandaloneBox(t)
	if _, err := b.run("--local"); err != cli.ErrNeedsApproval {
		t.Fatalf("unapproved: %v", err)
	}
	if _, err := os.Stat(b.folder); !os.IsNotExist(err) {
		t.Fatal("an unapproved run made the fleet folder")
	}
	r, err := b.run("--local", "-y")
	if err != nil {
		t.Fatalf("set up: %v", err)
	}
	joined := strings.Join(r.Done, "\n")
	for _, want := range []string{"made its fleet folder", "data mark", "committed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing step %q in:\n%s", want, joined)
		}
	}
	if r.Remote != "" || r.KeyMade || !r.Local || !strings.Contains(r.Detail, "on this machine only") {
		t.Fatalf("report: %+v", r)
	}
	if calls, _ := os.ReadFile(filepath.Join(b.gh, "calls")); len(calls) != 0 {
		t.Fatalf("gh was asked: %s", calls)
	}
	if remotes, _ := exec.Command("git", "-C", b.folder, "remote").Output(); strings.TrimSpace(string(remotes)) != "" {
		t.Fatalf("a remote: %s", remotes)
	}
	log, _ := exec.Command("git", "-C", b.folder, "log", "--format=%an %ae").Output()
	if !strings.HasPrefix(string(log), "lmice lmice@") || !strings.Contains(string(log), ".invalid") {
		t.Fatalf("identity: %s", log)
	}
	if r, err := b.run("--local"); err != nil || len(r.Done) != 0 {
		t.Fatalf("second run: %+v %v", r, err)
	}

	// Later, a backup in the organization's private repository: the folder
	// made here goes there whole, with its history.
	r, err = b.run("--local", "--repo", "example-org/lmice-laptop", "-y")
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	backup := filepath.Join(b.gh, "remotes", "example-org", "lmice-laptop.git")
	if filepath.Clean(r.Remote) != backup || !strings.Contains(strings.Join(r.Done, "\n"), "pushed it to example-org/lmice-laptop") || !strings.Contains(r.Detail, "backed up to") {
		t.Fatalf("backup report: %+v", r)
	}
	if got, _ := exec.Command("git", "-C", backup, "log", "--format=%ae", "main").Output(); !strings.Contains(string(got), ".invalid") {
		t.Fatalf("the backup lacks the history made here: %s", got)
	}
}

func TestWithLocalAddsToTheRightDevice(t *testing.T) {
	text := "[fleet]\nname = \"x\"\n\n[[device]]\nname = \"other\"\n\n[[device]]\nname = \"laptop\"\ndoes = \"y\"\n"
	got, err := withLocal(text, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if names, local := fleetDevices(got, "laptop"); len(names) != 2 || !local {
		t.Fatalf("%s", got)
	}
	if _, local := fleetDevices(got, "other"); local {
		t.Fatal("the other device was marked")
	}
	if _, err := withLocal(text, "nobody"); err == nil {
		t.Fatal("a device that is not there")
	}
	if !strings.Contains(standaloneFleetFile("laptop", true), "data = \"local\"") || strings.Contains(standaloneFleetFile("laptop", false), "data =") {
		t.Fatal("fleet file of one")
	}
}

// A tweak goes to the fleet folder's live home at once, never to a GitHub
// copy: that is a backup, pushed when a piece of work is finished
// (a push to GitHub is deliberate and complete, never one per change).
func TestATweakIsNotPushedToAGitHubCopy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(dir, "gitconfig"))
	git := func(args ...string) {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	bare, work := filepath.Join(dir, "home.git"), filepath.Join(dir, "fleet")
	git("init", "-q", "--bare", bare)
	git("init", "-q", "-b", "main", work)
	git("-C", work, "config", "user.name", "t")
	git("-C", work, "config", "user.email", "t@example.invalid")
	commit := func(n string) {
		os.WriteFile(filepath.Join(work, n+".toml"), []byte(n+"\n"), 0o644)
		git("-C", work, "add", n+".toml")
		git("-C", work, "commit", "-q", "-m", n)
	}
	commit("a")
	if got := pushTweaks(work); got != "" {
		t.Fatalf("no remote: %q", got)
	}
	git("-C", work, "remote", "add", "origin", bare)
	git("-C", work, "push", "-q", "-u", "origin", "main")
	commit("b")
	if got := pushTweaks(work); got != "pushed" {
		t.Fatalf("live home: %q", got)
	}
	git("-C", work, "remote", "set-url", "--push", "origin", "git@github.com:owner/fleet.git")
	commit("c")
	if got := pushTweaks(work); got != "backup" {
		t.Fatalf("GitHub copy: %q", got)
	}
	for url, want := range map[string]bool{
		"git@github.com:o/r.git":                           true,
		"https://github.com/o/r.git":                       true,
		"ssh://git@github.com/o/r.git":                     true,
		"git-alias:owner/project.git":                      false,
		"ssh://git@homeserver.example.ts.net:2222/k/l.git": false,
		"https://github.company.example/o/r.git":           false,
	} {
		if isGitHubURL(url) != want {
			t.Fatalf("%s: %v", url, !want)
		}
	}
}

// The first device of a fleet to come (the GUI's Start a fleet): --gui,
// --releases and --runs write gui_device, release_host and its runs; with
// a role, --name does not make its data local; a second run changes nothing.
func TestStandaloneWritesWhatTheFirstDeviceDoesForTheOthers(t *testing.T) {
	b := newStandaloneBox(t)
	shippedComponents(t)
	// plugroot "installed" here: a stand-in on PATH.
	bin := filepath.Join(b.home, "bin")
	os.MkdirAll(bin, 0o755)
	standIn(t, bin, "plugroot", standInSays("", 0))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	r, err := b.run()
	if err != nil || r.FleetFile != "" || len(r.Runnable) != 1 || r.Runnable[0].ID != "plugroot" || r.Runnable[0].Name != "Plugroot" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := b.run("--runs", "gitdcy", "-y"); cli.ExitCode(err) != 2 {
		t.Fatalf("an integration without services.status: %v", err)
	}
	if _, err := b.run("--runs", "../plugroot", "-y"); cli.ExitCode(err) != 2 {
		t.Fatalf("a path: %v", err)
	}
	if _, err := b.run("--name", "home", "--gui", "--releases", "--runs", "plugroot"); cli.ExitCode(err) != 3 {
		t.Fatalf("without -y: %v", err)
	}
	r, err = b.run("--new", "--name", "home", "--gui", "--releases", "--runs", "plugroot", "--runs", "plugroot", "-y")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "home" || r.GUIDevice != b.device || r.ReleaseHost != b.device || strings.Join(r.Runs, ",") != "plugroot" || r.Local {
		t.Fatalf("%+v", r)
	}
	raw, _ := os.ReadFile(r.FleetFile)
	text := string(raw)
	if strings.Contains(text, `data = "local"`) || !strings.Contains(text, `runs = ["plugroot"]`) || !strings.Contains(text, "gui_device = "+toml.Quote(b.device)) {
		t.Fatalf("fleet file:\n%s", text)
	}
	again, err := b.run("--name", "home", "--gui", "--releases", "--runs", "plugroot", "-y")
	if err != nil || len(again.Done) != 0 {
		t.Fatalf("a second run: %+v %v", again, err)
	}
	// --new (the GUI's Start a fleet) refuses once a fleet file is there.
	if _, err := b.run("--new", "--name", "home", "--gui", "-y"); err == nil || !strings.Contains(err.Error(), "fleet file already") {
		t.Fatalf("--new on a machine with a fleet file: %v", err)
	}
	// Two fleet files refuse --new too.
	os.WriteFile(filepath.Join(b.folder, "second.toml"), []byte("[[device]]\nname = \"x\"\n"), 0o644)
	if _, err := b.run("--new", "--name", "home", "-y"); err == nil || !strings.Contains(err.Error(), "fleet file already") {
		t.Fatalf("--new beside two fleet files: %v", err)
	}
	os.Remove(filepath.Join(b.folder, "second.toml"))
	// --name alone still keeps the data here, as before.
	if !strings.Contains(standaloneFleetFile("x", true), `data = "local"`) {
		t.Fatal("standaloneFleetFile")
	}
}

func TestDeviceRunsReadsAndWritesOneDevicesList(t *testing.T) {
	text := "[fleet]\nname = \"f\"\n\n[[device]]\nname = \"a\"\nruns = [\"x\", \"y\"] # two\n\n[[device]]\nname = \"b\"\n"
	if runs, ok := deviceRuns(text, "a"); !ok || strings.Join(runs, ",") != "x,y" {
		t.Fatalf("a: %v %v", runs, ok)
	}
	if runs, ok := deviceRuns(text, "b"); !ok || runs != nil {
		t.Fatalf("b: %v %v", runs, ok)
	}
	out, err := withDeviceRuns(text, "b", []string{"z"})
	if err != nil || !strings.HasSuffix(out, "name = \"b\"\nruns = [\"z\"]\n") {
		t.Fatalf("%q %v", out, err)
	}
	out, err = withDeviceRuns(text, "a", []string{"x", "y", "z"})
	if err != nil || !strings.Contains(out, "name = \"a\"\nruns = [\"x\", \"y\", \"z\"]\n") {
		t.Fatalf("%q %v", out, err)
	}
	if _, ok := deviceRuns("[[device]]\nname = \"a\"\nruns = [\n  \"x\",\n]\n", "a"); ok {
		t.Fatal("a list over several lines was read as one")
	}
}
