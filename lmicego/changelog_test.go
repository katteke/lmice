package main

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
)

// testIsolations run once before the tests, given the tests' own folder
// (removed after them) to make what they need in.
var testIsolations []func(dir string)

// testsOwnFolder is that folder (lmicego-audit-NNN in the system's
// temporary folder).
var testsOwnFolder string

// helperExit ends a helper test that this test binary was started again
// for (os.Args[0]) with code, its own folder removed as TestMain would.
func helperExit(code int) {
	if testsOwnFolder != "" {
		os.RemoveAll(testsOwnFolder)
	}
	os.Exit(code)
}

// No test writes to the owner's own change log: every test of the package
// gets a log of its own unless it sets one itself.
func TestMain(m *testing.M) {
	// Started as a test's stand-in (standin_test.go), or its PowerShell
	// (testhome_test.go): that, and no test.
	if code, ok := standInMain(); ok {
		os.Exit(code)
	}
	if isPowerShellStandIn() {
		os.Exit(powershellStandIn())
	}
	dir, err := os.MkdirTemp("", "lmicego-audit-")
	if err != nil {
		panic(err)
	}
	testsOwnFolder = dir
	// Nor its home: one of its own (testhome_test.go), first, as it drops
	// the LMICE_ settings of the shell that started the tests.
	throwawayHome(dir)
	os.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(dir, "events.jsonl"))
	// The isolations that need folders of their own get them in this one,
	// which goes when the tests end: a stand-in started as this binary
	// (exited above) makes none, so none is left behind.
	for _, isolate := range testIsolations {
		isolate(dir)
	}
	// Nor runs the machine's own git settings: its global pre-push hook asks
	// the live push check, which refused a test's scratch push for its test
	// author once the rules named who may author. A test
	// that needs settings of its own sets its own GIT_CONFIG_GLOBAL.
	gitconfig := filepath.Join(dir, "gitconfig")
	if err := os.WriteFile(gitconfig, nil, 0o644); err != nil {
		panic(err)
	}
	os.Setenv("GIT_CONFIG_GLOBAL", gitconfig)
	// Nor reads the machine's Docker, journal or /tmp through lmice space's
	// probe (space-system.sh): a test of those sets its own stand-ins.
	os.Setenv("LMICE_SPACE_NO_SYSTEM", "1")
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// Nor asks the GUI running on this machine, nor the devices' browsers
	// (lmice sso's reminders).
	askGUI = func() (guiSession, bool) { return guiSession{}, false }
	// Nor waits before a dropped SSH connection's second try (runOn).
	sshRetryWait = 0
	extensionProfiles = func() []string { return nil }
	// Nor restarts the GUI or writes the fleet folder (lmice sso gui).
	restartGUI = func(bool) error { return errors.New("a test restarted the GUI") }
	noteGUITweak = func(string) error { return errors.New("a test recorded a tweak") }
	insideGUIUnit = func() bool { return false }
	// Nor starts a program for Attention's readers (attentionlocal.go): in
	// a test that program is the test binary itself, which would run every
	// test again, each of them starting more.
	attentionRun = func([]string) ([]byte, error) { return nil, errors.New("a test ran Attention's readers") }
	// Nor connects to a machine's public address (lmice ports outside),
	// nor asks a provider's API (lmice ports wall); the tests that need
	// them set their own.
	outsideDial = func(string) bool { return false }
	// Nor reads this machine's own WireGuard interface as a network of the
	// fleet's (fleetNetworksHere); a test that needs one sets its own.
	ownWireGuardNetworks = func() []netip.Prefix { return nil }
	wallHTTP = func(string, string, string, string) (string, error) {
		return "", errors.New("a test asked a provider's API")
	}
	// Nor shows a notification on this machine.
	attentionToast = func(string, string) error { return errors.New("a test showed a notification") }
	toastAppSet = func(bool) error { return errors.New("a test wrote the registry") }
	// Nor asks this machine's systemd whether Attention's timer is on
	// (lmice attention last); the tests that need it set their own.
	attentionTimerEnabled = func() bool { return false }
	// Nor asks winget what is installed (lmice setup, setupwindows.go).
	wingetPackages = func() ([]string, error) { return nil, errors.New("a test asked winget") }
	// Nor runs winget or reads a file's signature (lmice setup install,
	// setupinstall.go).
	wingetRun = func(...string) (string, error) { return "", errors.New("a test ran winget") }
	authenticodeOf = func(string) (string, string, error) { return "", "", errors.New("a test read a signature") }
	// Nor joins a server's network: no SSH, wg.exe, wireguard.exe, service,
	// Windows' prompt or dial (lmice server join, serverjoin.go).
	serverJoinSSH = func(serverJoinRequest, string, string, time.Duration) (string, error) {
		return "", errors.New("a test used SSH")
	}
	serverJoinWG = func(string, ...string) (string, error) { return "", errors.New("a test ran wg.exe") }
	serverJoinWireGuard = func(...string) (string, error) { return "", errors.New("a test ran wireguard.exe") }
	serverJoinService = func(string) (bool, bool) { return false, false }
	serverJoinStartService = func(string) {}
	serverJoinElevate = func([]string) error { return errors.New("a test asked for an administrator") }
	serverJoinDial = func(string) bool { return false }
	serverJoinFirewall = func(string) (string, error) { return "", errors.New("a test set a firewall rule") }
	// Nor reads Node's release list (lmice deps, depsnode.go).
	nodeReleases = func() ([]nodeRelease, error) { return nil, errors.New("a test read Node's releases") }
	// Nor reads the fleet file or asks a device what it declares (lmice
	// services --fleet); the tests that need them set their own.
	declaredDevices = func() ([]fleetfile.Device, error) { return nil, errors.New("a test read the fleet file") }
	// Nor asks this machine's Tailscale which devices are offline (lmice
	// fleet list, read in lmice-go since 2026-11-29); the tests that need
	// it set their own.
	fleetTailnetStatus = func() []byte { return nil }
	// Nor reads this machine's own fleet list: a test gives its own
	// (useFleetList), or a home of its own that the list is read from.
	realFleetList := readFleetInventory
	readFleetInventory = func(config string) (fleetInventory, error) {
		if !strings.HasPrefix(os.Getenv("HOME"), os.TempDir()) {
			return fleetInventory{}, errors.New("a test read this machine's fleet list (give it its own: useFleetList, or setTestHome)")
		}
		return realFleetList(config)
	}
	// The fleet's networks are the tailnet's, as in a fleet file without
	// [fleet] networks; the tests of a WireGuard network set their own.
	fleetNetworks = func() ([]netip.Prefix, error) { return []netip.Prefix{tailnetPrefix}, nil }
	hubMemberAt = func(p netip.Prefix, address string) (string, error) {
		return "", errors.New("a test read a hub")
	}
	tailnetWhois = func(address string) (string, error) { return "", errors.New("a test asked Tailscale") }
	// Nor lists Forgejo or GitHub (lmice github status and push); their
	// remotes are a test's own folders.
	githubForgejoRepos = func(ghpConfig, string) ([]string, error) { return nil, errors.New("a test listed Forgejo") }
	githubGitHubRepos = func(string) ([]string, error) { return nil, errors.New("a test listed GitHub") }
	githubRemoteURL = func(ghpConfig, string, string, string) string { return "/nonexistent/a-test-reached-a-remote" }
	// Nor finds a GitHub releases repository (status's releases part); the
	// tests of the copy set theirs, a fake API's.
	githubReleaseRegistries = func(string) (registry, registry, error) { return registry{}, registry{}, errNoReleasesRepo }
	declaredRun = func(m Machine, _, _ string) (string, error) { return "", errors.New("a test asked " + m.ID) }
	stopsRun = func(m Machine, _, _ string) (string, error) { return "", errors.New("a test asked " + m.ID) }
	// Nor reads a device, the vault or the fleet folder for lmice steps.
	stepsRead = func(m Machine, _ string, _ []componentStep) stepsDevice {
		return stepsDevice{Device: m.ID, Status: "unreachable", Detail: "a test", Steps: map[string]string{}}
	}
	stepsSecrets = func() map[string]bool { return nil }
	stepsRunOn = func(Machine, string, componentStep) (string, error) { return "", errors.New("a test ran a step") }
	stepsTweak = func(string, Tweak, string, bool) string { return "not recorded (a test)" }
	serverSave = func(string, Tweak, string, bool) string { return "not recorded (a test)" }
	serverRecordsHere = func() bool { return true }
	// Nor keeps a hardware read or a seen line where the person's are, nor
	// reads a device's hardware beside its health; the tests that need them
	// set their own.
	hardwareKeptDir = func() string { return filepath.Join(dir, "hardware") }
	seenDir = func() string { return filepath.Join(dir, "seen") }
	// Nor walks this PC's drive, asks DISM, WSL or the running programs,
	// reads or trims the person's Go caches, or empties a recycle bin (lmice
	// space and clean on lmice.exe, spacewin.go): a drive of its own, 100
	// GiB with 60 free, and Go's caches in the test's folder. Nor counts the
	// packaged app the test binary may run in.
	testDrive := filepath.Join(dir, "drive")
	_ = os.MkdirAll(testDrive, 0o755)
	spaceDriveRoot = func(string) string { return testDrive + string(filepath.Separator) }
	spaceDiskFree = func(string) (uint64, uint64, error) { return 100 << 20, 60 << 20, nil }
	spaceDism = func() (string, error) { return "", errors.New("a test asked DISM") }
	spaceRunningImages = func() []string { return nil }
	spaceGoDirs = func() (string, string) { return filepath.Join(dir, "go-cache"), filepath.Join(dir, "go-mod") }
	spaceEmptyBin = func(string) error { return errors.New("a test emptied a recycle bin") }
	spaceWSLDistros = func() []wslDistro { return nil }
	spaceWSLRunning = func() []string { return nil }
	spaceWSLRun = func(time.Duration, ...string) (string, error) { return "", errors.New("a test ran wsl.exe") }
	packagedHere = func() string { return "" }
	keepHardwareOf = func(m Machine, _ string) string { return m.ID + ": not read in a test" }
	// Nor reads root's backup recipient or the probe's root parts, nor
	// reaches a head, nor runs age (serverbackup.go).
	headBackupRecipient = filepath.Join(dir, "none", "backup-recipient")
	headRootParts = filepath.Join(dir, "none", "root-parts.tar.age")
	// Nor this machine's head record, nor the release registry for a head's
	// newer releases (headupdates.go).
	headRecord = filepath.Join(dir, "none", "head")
	headNewest = func([]string) (map[string]string, string, error) {
		return nil, "", errors.New("a test asked the registry")
	}
	// Nor this machine's lmice https authority (fleetca.go).
	tlsAuthorityFile = filepath.Join(dir, "none", "ca.crt")
	// Nor this machine's WireGuard hubs' members lists (standalonegui.go).
	hubMembersGlob = filepath.Join(dir, "none", "*.members")
	reachCapture = func(f reachFleet, _ []string, _ io.Writer) error { return errors.New("a test reached " + f.label()) }
	ageEncryptStream = func(string, io.Writer, func(io.Writer) ([]string, error)) ([]string, error) {
		return nil, errors.New("a test ran age")
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// A record of changes.RecordApproved names this machine as the fleet does
// (main sets the hook at startup).
func TestApprovedChangesNameThisDevice(t *testing.T) {
	if got, want := changes.ThisDevice(), platform.DeviceName(""); got != want || got == "" {
		t.Fatalf("changes.ThisDevice() = %q, want %q", got, want)
	}
}
