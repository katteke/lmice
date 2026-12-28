package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A Mac as lmice ios reads it: Xcode 27.2 without its components, a free
// team, one paired iPhone on the cable (devicectl's older fields) and a
// simulator, one app received and built.
const iosMacOutput = `macos=26.6.2
xcode=27.2
first_launch=69
session=yes
identities=1
certificate=AB12CD34EF|Sep 22 10:37:05 2027 GMT
teams={"16EE":[{"teamID":"AB12CD34EF","teamName":"A Person (Personal Team)","isFreeProvisioningTeam":true,"teamType":"Personal Team"}]}
devices={"result":{"devices":[{"identifier":"PHONE-ID","hardwareProperties":{"platform":"iOS","productType":"iPhone14,5","marketingName":"iPhone 13","reality":"physical","udid":"00008110-0001"},"deviceProperties":{"name":"Alex's iPhone","osVersionNumber":"26.6.2","developerModeStatus":"enabled"},"connectionProperties":{"pairingState":"paired","tunnelState":"disconnected","transportType":"wired"}},{"identifier":"SIM","properties":{"hardware":{"platform":"iOS","reality":"simulated"}}}]}}
app=hello|13b60d4|2026-11-12T09:45:29+01:00
built=hello|result|ok
built=hello|expires|2026-11-19T08:32:04Z
built=hello|built|2026-11-12T09:45:45+0100
`

func TestStatusReadsXcodeTeamPhonesAndApps(t *testing.T) {
	s := parseIOSStatus("mac", iosMacOutput)
	if s.Xcode != "27.2" || s.FirstLaunch || !s.Session || s.Identities != 1 {
		t.Fatalf("%+v", s)
	}
	if len(s.Certificates) != 1 || s.Certificates[0] != "AB12CD34EF until 2027-09-22" {
		t.Fatalf("certificates %v", s.Certificates)
	}
	if len(s.Teams) != 1 || !s.Teams[0].Free || s.Teams[0].ID != "AB12CD34EF" {
		t.Fatalf("teams %+v", s.Teams)
	}
	if len(s.Phones) != 1 || s.Phones[0].Name != "Alex's iPhone" || !s.Phones[0].Paired || !s.Phones[0].Reachable || s.Phones[0].UDID != "00008110-0001" || s.Phones[0].DeveloperMode != "enabled" {
		t.Fatalf("phones %+v", s.Phones)
	}
	if len(s.Apps) != 1 || s.Apps[0].Commit != "13b60d4" || s.Apps[0].Built["result"] != "ok" {
		t.Fatalf("apps %+v", s.Apps)
	}
	// The components are the one thing in the way, with both fixes.
	if len(s.Blockers) != 1 || !strings.Contains(s.Blockers[0], "sudo xcodebuild -runFirstLaunch") || !strings.Contains(s.Blockers[0], "lmice ios setup -y") {
		t.Fatalf("blockers %v", s.Blockers)
	}
	text := iosText(s)
	for _, want := range []string{"a free personal team", "no TestFlight", "reachable (wired)", "runs until 2026-11-19"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text lacks %q:\n%s", want, text)
		}
	}
	// A person's name in the team is never shown.
	if strings.Contains(text, "A Person") {
		t.Fatal("the team's name was shown")
	}
}

// devicectl's newer properties dictionary reads the same; a phone with no
// transport is paired but away.
func TestPhonesFromThePropertiesDictionary(t *testing.T) {
	got := parseIOSPhones(`{"result":{"devices":[{"identifier":"P","properties":{"connection":{"pairingState":"paired","state":"disconnected"},"hardware":{"platform":"iOS","reality":"physical","udid":"U","marketingName":"iPhone 13"},"software":{"osVersionNumber":{"stringValue":"26.6.2"}},"state":{"name":"phone"}}}]}}`)
	if len(got) != 1 || got[0].Name != "phone" || got[0].OS != "26.6.2" || !got[0].Paired || got[0].Reachable {
		t.Fatalf("%+v", got)
	}
	if len(parseIOSPhones("not json")) != 0 {
		t.Fatal("garbage gave phones")
	}
}

func TestNothingPairedNoSessionNoAccountAreBlockers(t *testing.T) {
	s := parseIOSStatus("mac", "xcode=27.2\nfirst_launch=0\nsession=no\nidentities=0\n")
	all := strings.Join(s.Blockers, "\n")
	for _, want := range []string{"nobody is signed in", "no Apple account", "no iPhone is paired"} {
		if !strings.Contains(all, want) {
			t.Fatalf("lacks %q: %v", want, s.Blockers)
		}
	}
	if s := parseIOSStatus("mac", "error=notmac\n"); !s.notMac {
		t.Fatal("not a Mac not seen")
	}
}

func TestProjectAndSchemeAreFoundOrAskedFor(t *testing.T) {
	cases := []struct {
		found []string
		want  string
		ok    bool
	}{
		{[]string{"ios/App/App.xcodeproj"}, "ios/App/App.xcodeproj", true},
		{[]string{"ios/App/App.xcodeproj", "ios/App/App.xcworkspace"}, "ios/App/App.xcworkspace", true},
		{[]string{"a/A.xcodeproj", "b/B.xcodeproj"}, "", false},
		{[]string{"a/A.xcworkspace", "b/B.xcworkspace"}, "", false},
		{nil, "", false},
	}
	for _, c := range cases {
		if got, ok := iosProject(c.found); got != c.want || ok != c.ok {
			t.Fatalf("%v: %q %v", c.found, got, ok)
		}
	}
	if got := iosSchemes(`{"project":{"name":"Hello","schemes":["Hello"]}}`); len(got) != 1 || got[0] != "Hello" {
		t.Fatalf("%v", got)
	}
	if got := iosSchemes(`{"workspace":{"schemes":["App","Capacitor"]}}`); len(got) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestPhoneAndTeamChoice(t *testing.T) {
	s := parseIOSStatus("mac", iosMacOutput)
	if p, err := iosPhoneFor(s, ""); err != nil || p.ID != "PHONE-ID" {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := iosPhoneFor(s, "alex's iphone"); err != nil || p.ID != "PHONE-ID" {
		t.Fatalf("by name: %+v %v", p, err)
	}
	if _, err := iosPhoneFor(s, "other"); err == nil {
		t.Fatal("an unknown phone was taken")
	}
	if _, err := iosPhoneFor(iosStatus{Device: "mac"}, ""); err == nil || !strings.Contains(err.Error(), "Trust This Computer") {
		t.Fatalf("no phone: %v", err)
	}
	if tm, err := iosTeamFor(s, ""); err != nil || tm.ID != "AB12CD34EF" {
		t.Fatalf("%+v %v", tm, err)
	}
	two := iosStatus{Device: "mac", Teams: []iosTeam{{ID: "AAAAAAAAAA"}, {ID: "BBBBBBBBBB"}}}
	if _, err := iosTeamFor(two, ""); err == nil || !strings.Contains(err.Error(), "--team") {
		t.Fatalf("two teams: %v", err)
	}
	if tm, err := iosTeamFor(two, "BBBBBBBBBB"); err != nil || tm.ID != "BBBBBBBBBB" {
		t.Fatalf("%+v %v", tm, err)
	}
}

// fakeIOSMac answers lmice ios's scripts for a Mac and records which ran.
func fakeIOSMac(t *testing.T, status string, answer func(script string) string) *[]string {
	t.Helper()
	t.Setenv("LMICE_FLEET", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	oldRun, oldMachine, oldRoot, oldGit := iosRun, iosMachine, iosAsRoot, iosGit
	t.Cleanup(func() { iosRun, iosMachine, iosAsRoot, iosGit = oldRun, oldMachine, oldRoot, oldGit })
	iosAsRoot = func() bool { return false }
	iosMachine = func(cli.Options) (string, Machine, error) {
		return "homeserver", Machine{ID: "mac", SSH: []string{"ssh", "-i", "/k/id ed25519", "--", "mac@100.64.0.2"}}, nil
	}
	ran := &[]string{}
	iosRun = func(m Machine, this, script string, timeout time.Duration) (string, error) {
		switch {
		case strings.Contains(script, "checkFirstLaunchStatus >/dev/null 2>&1; echo"):
			*ran = append(*ran, "status")
			return status, nil
		case strings.Contains(script, "LMICE_JOB"):
			if strings.Contains(script, "devicectl --timeout") {
				*ran = append(*ran, "install")
			} else {
				*ran = append(*ran, "job")
			}
		case strings.Contains(script, "checkout -q -f main"):
			*ran = append(*ran, "checkout")
		default:
			*ran = append(*ran, "other")
		}
		return answer(script), nil
	}
	iosGit = func(env []string, args ...string) (string, error) {
		t.Fatalf("git ran: %v", args)
		return "", nil
	}
	return ran
}

const iosReady = "xcode=27.2\nfirst_launch=0\nsession=yes\nidentities=1\n" +
	`teams={"x":[{"teamID":"AB12CD34EF","isFreeProvisioningTeam":true}]}` + "\n" +
	`devices={"result":{"devices":[{"identifier":"PHONE-ID","hardwareProperties":{"platform":"iOS","reality":"physical","udid":"00008110-0001"},"deviceProperties":{"name":"phone","developerModeStatus":"enabled"},"connectionProperties":{"pairingState":"paired","transportType":"localNetwork"}}]}}` + "\n" +
	"app=hello|13b60d4|2026-11-12T09:45:29+01:00\n"

func TestABuildWithoutApprovalOnlyReads(t *testing.T) {
	ran := fakeIOSMac(t, iosReady, func(string) string { return "" })
	err := runIOS(cli.Options{Rest: []string{"build", "hello"}}, &strings.Builder{})
	if !errors.Is(err, cli.ErrNeedsApproval) || strings.Join(*ran, ",") != "status" {
		t.Fatalf("%v, ran %v", err, *ran)
	}
}

func TestABuildNeedsTheSignedInSessionAndTheCode(t *testing.T) {
	ran := fakeIOSMac(t, strings.Replace(iosReady, "session=yes", "session=no", 1), func(string) string { return "" })
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello"}}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "nobody is signed in") || len(*ran) != 1 {
		t.Fatalf("%v, ran %v", err, *ran)
	}
	ran = fakeIOSMac(t, iosReady, func(string) string { return "" })
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "other"}}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "push it first") || len(*ran) != 1 {
		t.Fatalf("%v, ran %v", err, *ran)
	}
}

func TestABuildAndInstallRunInTheSessionForThatPhone(t *testing.T) {
	var job string
	ran := fakeIOSMac(t, iosReady, func(script string) string {
		switch {
		case strings.Contains(script, "checkout -q -f main"):
			return "commit=13b60d45870a75a3225aaa8448dc47b58df209aa\ncandidate=Hello.xcodeproj\nschemes=Hello.xcodeproj|{\"project\":{\"schemes\":[\"Hello\"]}}\n"
		case strings.Contains(script, "devicectl --timeout"):
			return "result=ok\n"
		case strings.Contains(script, "LMICE_JOB"):
			job = script
			return "result=ok\nexit=0\napp=/Users/jane/Developer/lmice-ios/hello.derived/Build/Products/Debug-iphoneos/Hello.app\nbundle_id=com.example.hello\nexpires=2026-11-19T08:32:04Z\nseconds=5\n"
		}
		return ""
	})
	var out strings.Builder
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello", "--install"}}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*ran, ",") != "status,checkout,job,install" {
		t.Fatalf("ran %v", *ran)
	}
	// Built for the phone (so Xcode registers it), with the Mac's team, in
	// the signed-in session (a LaunchAgent in gui/UID), never with a password.
	for _, want := range []string{"-destination 'id=00008110-0001'", "DEVELOPMENT_TEAM=AB12CD34EF", "-scheme 'Hello'", "-project 'Hello.xcodeproj'", "-allowProvisioningUpdates", `launchctl bootstrap "gui/$u"`} {
		if !strings.Contains(job, want) {
			t.Fatalf("job lacks %q:\n%s", want, job)
		}
	}
	if strings.Contains(job, "unlock-keychain") {
		t.Fatal("a build unlocks the keychain")
	}
	if !strings.Contains(out.String(), "installed it on phone") || !strings.Contains(out.String(), "VPN & Device Management") {
		t.Fatalf("%s", out.String())
	}
}

// A build says its low point in memory, for --prepare and for Xcode, as
// a small Mac may have 8 GB; once it swapped, it says so.
func TestABuildSaysItsLowPointInMemory(t *testing.T) {
	var job, checkout string
	fakeIOSMac(t, iosReady, func(script string) string {
		switch {
		case strings.Contains(script, "checkout -q -f main"):
			checkout = script
			return "commit=13b60d45870a75a3225aaa8448dc47b58df209aa\nprepare_free_low=35%\nprepare_swap_mb=0\nprepare=0\ncandidate=Hello.xcodeproj\nschemes=Hello.xcodeproj|{\"project\":{\"schemes\":[\"Hello\"]}}\n"
		case strings.Contains(script, "LMICE_JOB"):
			job = script
			return "result=ok\nexit=0\napp=/x/Hello.app\nbundle_id=com.example.hello\nexpires=2026-11-19T08:32:04Z\nseconds=5\nfree_low=41%\nswap_mb=120\n"
		}
		return ""
	})
	var out strings.Builder
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello", "--prepare", "npm ci"}}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(job, "memwatch") || !strings.Contains(checkout, "memwatch") {
		t.Fatal("a step is not measured")
	}
	if want := "memory: --prepare lowest free 35%; Xcode lowest free 41%, 120 MB swapped (the Mac ran short"; !strings.Contains(out.String(), want) {
		t.Fatalf("lacks %q:\n%s", want, out.String())
	}
	if got := iosMemory(map[string]string{}, map[string]string{"free_low": "52%", "swap_mb": "0"}); got != "memory: Xcode lowest free 52%" {
		t.Fatalf("%q", got)
	}
	if got := iosMemory(map[string]string{}, map[string]string{"free_low": "%"}); got != "" {
		t.Fatalf("an unmeasured build says %q", got)
	}
}

// --bundle-id builds the app under an ID of its own (a development copy
// beside the store app) without touching the project; a bad ID is refused
// before anything runs on the Mac.
func TestABuildUnderItsOwnBundleID(t *testing.T) {
	var job string
	ran := fakeIOSMac(t, iosReady, func(script string) string {
		switch {
		case strings.Contains(script, "checkout -q -f main"):
			return "commit=13b60d45870a75a3225aaa8448dc47b58df209aa\ncandidate=Hello.xcodeproj\nschemes=Hello.xcodeproj|{\"project\":{\"schemes\":[\"Hello\"]}}\n"
		case strings.Contains(script, "LMICE_JOB"):
			job = script
			return "result=ok\nexit=0\napp=/x/Hello.app\nbundle_id=com.example.hello.dev\nseconds=5\n"
		}
		return ""
	})
	var out strings.Builder
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello", "--bundle-id", "com.example.hello.dev"}}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(job, "PRODUCT_BUNDLE_IDENTIFIER='com.example.hello.dev'") || !strings.Contains(out.String(), "com.example.hello.dev") {
		t.Fatalf("%s\n%s", job, out.String())
	}
	*ran = nil
	for _, bad := range []string{"hello", "com.example.hello;rm -rf ~", "com..x", "com.example.hello dev", "-x.y", strings.Repeat("a.", 80) + "b"} {
		err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello", "--bundle-id", bad}}, &strings.Builder{})
		var usage cli.UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if len(*ran) != 0 {
		t.Fatalf("a refused ID ran %v", *ran)
	}
}

func TestAFailedBuildSaysWhatXcodeSaid(t *testing.T) {
	fakeIOSMac(t, iosReady, func(script string) string {
		switch {
		case strings.Contains(script, "checkout -q -f main"):
			return "commit=13b60d45870a75a3225aaa8448dc47b58df209aa\ncandidate=Hello.xcodeproj\nschemes=Hello.xcodeproj|{\"project\":{\"schemes\":[\"Hello\"]}}\n"
		case strings.Contains(script, "LMICE_JOB"):
			return "result=failed\nexit=65\nlog=/x/log\nsays=HelloApp.swift:11:9: error: Expected expression\n"
		}
		return ""
	})
	err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello"}}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "Expected expression") || !strings.Contains(err.Error(), "exit 65") {
		t.Fatalf("%v", err)
	}
}

func TestTwoProjectsAskWhichOne(t *testing.T) {
	ran := fakeIOSMac(t, iosReady, func(script string) string {
		if strings.Contains(script, "checkout -q -f main") {
			return "commit=abc\ncandidate=a/A.xcodeproj\ncandidate=b/B.xcodeproj\n"
		}
		return ""
	})
	err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello"}}, &strings.Builder{})
	var usage cli.UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "a/A.xcodeproj, b/B.xcodeproj") || strings.Join(*ran, ",") != "status,checkout" {
		t.Fatalf("%v, ran %v", err, *ran)
	}
}

func TestRefusedInputs(t *testing.T) {
	fakeIOSMac(t, iosReady, func(string) string { return "" })
	for _, args := range [][]string{
		{"build", "../x"},
		{"build", ".hidden"},
		{"build", "a", "b"},
		{"build", "hello", "--project", "/etc/x.xcodeproj"},
		{"build", "hello", "--project", "a/../../x.xcodeproj"},
		{"build", "hello", "--project", "Makefile"},
		{"build", "hello", "--nope"},
		{"build"},
		{"frobnicate"},
	} {
		var usage cli.UsageError
		if err := runIOS(cli.Options{Yes: true, Rest: args}, &strings.Builder{}); !errors.As(err, &usage) {
			t.Fatalf("%v: %v", args, err)
		}
	}
	// As root (lmice vault sudo) only setup runs.
	iosAsRoot = func() bool { return true }
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"build", "hello"}}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "never as root") {
		t.Fatalf("%v", err)
	}
}

func TestPushUsesThisMachinesSSHForTheMac(t *testing.T) {
	ran := fakeIOSMac(t, iosReady, func(script string) string {
		if strings.Contains(script, "git init -q --bare") {
			return "ready=yes\n"
		}
		return ""
	})
	t.Setenv(reachedVar, "")
	var pushed []string
	var pushEnv []string
	iosGit = func(env []string, args ...string) (string, error) {
		switch {
		case slices.Contains(args, "--show-toplevel"):
			return "/code/hello", nil
		case slices.Contains(args, "rev-parse"):
			return "abc1234", nil
		case slices.Contains(args, "status"):
			return "", nil
		case slices.Contains(args, "push"):
			pushed, pushEnv = args, env
		}
		return "", nil
	}
	if err := runIOS(cli.Options{Rest: []string{"push", "hello", "--from", "/code/hello"}}, &strings.Builder{}); !errors.Is(err, cli.ErrNeedsApproval) || pushed != nil || len(*ran) != 1 {
		t.Fatalf("without -y: %v, pushed %v, ran %v", err, pushed, *ran)
	}
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"push", "hello", "--from", "/code/hello"}}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(pushed, " ") != "-C /code/hello push --force --quiet mac@100.64.0.2:Developer/lmice-ios/hello.git HEAD:refs/heads/main" {
		t.Fatalf("pushed %v", pushed)
	}
	if len(pushEnv) != 1 || pushEnv[0] != `GIT_SSH_COMMAND='ssh' '-i' '/k/id ed25519'` {
		t.Fatalf("env %v", pushEnv)
	}
	// Passed on from a PC, the code is not here: refused, with the PC's way.
	t.Setenv(reachedVar, "1")
	if err := runIOS(cli.Options{Yes: true, Rest: []string{"push", "hello"}}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "git line") {
		t.Fatalf("%v", err)
	}
}

// The PC's guide gives, per device, the git line that pushes a checkout to
// that Mac with this PC's key, and the steps after it.
func TestTheReachingPCsGuideHasThePushLine(t *testing.T) {
	reachHome(t, twoDevices)
	var all []string
	for _, task := range windowsGuide().Tasks {
		all = append(all, task.Command)
	}
	text := strings.Join(all, "\n")
	for _, want := range []string{
		"mac@100.64.0.2 git init -q --bare Developer/lmice-ios/NAME.git && c=HEAD && ",
		"&& GIT_SSH_COMMAND='ssh.exe -F none",
		`git push --force mac@100.64.0.2:Developer/lmice-ios/NAME.git "$c:refs/heads/main"`,
		`if [ -n "${WITH:-}" ]`,
		"lmice ios build NAME -d MAC --install -y",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("guide lacks %q:\n%s", want, text)
		}
	}
}

func TestTheScriptsAreValidSh(t *testing.T) {
	for name, script := range map[string]string{
		"status":   iosStatusScript,
		"checkout": iosCheckoutScript("hello", "npm ci && npx cap sync ios", "", true),
		"project":  iosCheckoutScript("hello", "", "ios/App/App.xcworkspace", false),
		"build":    iosJobScript(iosBuildBody("hello", "ios/App/App.xcworkspace", "App", "AB12CD34EF", "generic/platform=iOS", "abc", "com.example.app.dev"), time.Hour),
		"install":  iosJobScript(iosInstallBody("hello", "PHONE-ID"), 5*time.Minute),
	} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: sh -n: %v %s", name, err, out)
		}
	}
	// The job's own script is quoted into its file whole: a prepare step
	// with quotes and $ stays one argument.
	got := iosCheckoutScript("hello", `echo "$HOME" 'x'`, "", false)
	if !strings.Contains(got, `prep='echo "$HOME" '\''x'\'''`) {
		t.Fatalf("%s", got)
	}
}

// gitRepo makes a checkout with one commit and an ignored, built folder.
func gitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("out/\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "app.txt"), []byte("code\n"), 0o644)
	run("add", ".")
	run("commit", "-q", "-m", "first")
	os.MkdirAll(filepath.Join(dir, "out"), 0o755)
	os.WriteFile(filepath.Join(dir, "out", "index.html"), []byte("built\n"), 0o644)
	return dir
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// --with: the commit pushed holds HEAD's files and the built folder git
// ignores; the checkout's branch, index and status are as before.
func TestWithCommitAddsTheBuiltFolderAndLeavesTheCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := gitRepo(t)
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@t")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@t")
	head, status := gitOut(t, dir, "rev-parse", "HEAD"), gitOut(t, dir, "status", "--porcelain", "--ignored")
	commit, err := iosWithCommit(dir, "out")
	if err != nil {
		t.Fatal(err)
	}
	if files := gitOut(t, dir, "ls-tree", "-r", "--name-only", commit); files != ".gitignore\napp.txt\nout/index.html" {
		t.Fatalf("the commit holds %q", files)
	}
	if gitOut(t, dir, "rev-parse", commit+"^") != head || gitOut(t, dir, "rev-parse", "HEAD") != head || gitOut(t, dir, "status", "--porcelain", "--ignored") != status {
		t.Fatal("the checkout changed")
	}
	if _, err := iosWithCommit(dir, "missing"); err == nil {
		t.Fatal("a missing folder made a commit")
	}
}

func TestPushRefusesAWithOutsideTheCheckout(t *testing.T) {
	needsPOSIXShell(t)
	fakeIOSMac(t, iosReady, func(string) string { return "" })
	t.Setenv(reachedVar, "")
	for _, with := range []string{"/etc", "../x", "a/../../b", "-rf"} {
		err := runIOS(cli.Options{Yes: true, Rest: []string{"push", "hello", "--with", with}}, &strings.Builder{})
		var usage cli.UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("%q: %v", with, err)
		}
	}
}

// The PC's line, run for real in bash with a stand-in for ssh.exe that runs
// the command in a home folder here: without WITH it pushes HEAD, with
// WITH=out HEAD and the built folder; the checkout stays as it was.
func TestThePCsPushLineSendsTheBuiltFolderWithWITH(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	dir, mac, bin := gitRepo(t), t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(bin, "ssh.exe"), []byte("#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -F|-i|-o|-p) shift 2;; -*) shift;; *) break;; esac; done\nshift\ncd \"$MAC_HOME\" && exec sh -c \"$*\"\n"), 0o755)
	// The stand-in by its full path: Git for Windows puts its own usr\bin,
	// and its ssh.exe, first on the PATH of what it starts (the push's ssh)
	// when it runs outside Git Bash.
	stand := filepath.ToSlash(filepath.Join(bin, "ssh.exe"))
	line := strings.ReplaceAll(strings.ReplaceAll(iosPushLine("-F none -i k", "mac@mac"), "NAME", "hello"), "ssh.exe", stand)
	for _, with := range []string{"", "out"} {
		cmd := exec.Command("bash", "-c", line)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "MAC_HOME="+mac, "WITH="+with, "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("WITH=%q: %v %s", with, err, out)
		}
		files := gitOut(t, filepath.Join(mac, "Developer/lmice-ios/hello.git"), "ls-tree", "-r", "--name-only", "main")
		want := ".gitignore\napp.txt"
		if with != "" {
			want += "\nout/index.html"
		}
		if files != want {
			t.Fatalf("WITH=%q: the Mac has %q", with, files)
		}
	}
	if gitOut(t, dir, "status", "--porcelain") != "" {
		t.Fatal("the checkout changed")
	}
}
