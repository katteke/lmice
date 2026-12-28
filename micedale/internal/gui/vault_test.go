package gui

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVaultRefSpecAcceptsOnlyPlainNames(t *testing.T) {
	good := map[vaultRef]string{
		{Vault: "work", Name: "github"}:                        "work/github",
		{Vault: "personal", Name: "dash-token", Field: "totp"}: "personal/dash-token:totp",
	}
	for ref, want := range good {
		if got, err := ref.spec(); err != nil || got != want {
			t.Fatalf("%+v: got %q, %v", ref, got, err)
		}
	}
	for _, ref := range []vaultRef{
		{Vault: "work", Name: "../x"},
		{Vault: "Work", Name: "x"},
		{Vault: "work", Name: "-flag"},
		{Vault: "work", Name: "x", Field: "secret"},
	} {
		if _, err := ref.spec(); err == nil {
			t.Fatalf("%+v should be refused", ref)
		}
	}
}

// A password read from a file on a device: lmice vault add --from, with no
// value in the request or on lmice's stdin.
func TestVaultAddFromAFileOnADevice(t *testing.T) {
	args, payload, err := vaultAddArgs(vaultAddRequest{Vault: "work", Name: "db", FromDevice: "server1", FromPath: "/etc/app/secrets/db", Domains: []string{"db.example.com"}})
	want := []string{"--yes", "--format", "json", "vault", "add", "work/db", "--from", "server1:/etc/app/secrets/db", "--domain", "db.example.com"}
	if err != nil || !slices.Equal(args, want) || payload != nil {
		t.Fatalf("got %q, %q, %v", args, payload, err)
	}
	for _, req := range []vaultAddRequest{
		{Vault: "work", Name: "db", FromDevice: "server1", FromPath: "etc/x"},
		{Vault: "work", Name: "db", FromDevice: "server1", FromPath: "/etc/../root/x"},
		{Vault: "work", Name: "db", FromDevice: "server1", FromPath: "/etc/x\ny"},
		{Vault: "work", Name: "db", FromDevice: "-o", FromPath: "/etc/x"},
		{Vault: "work", Name: "db", FromPath: "/etc/x"},
		{Vault: "work", Name: "db", FromDevice: "server1", FromPath: "/etc/x", Password: "typed"},
		{Vault: "work", Name: "db", FromDevice: "server1", FromPath: "/etc/x", Note: "a note"},
	} {
		if _, _, err := vaultAddArgs(req); err == nil {
			t.Fatalf("%+v should be refused", req)
		}
	}
}

func TestVaultTargetIsALineOrAWholeFile(t *testing.T) {
	ref := vaultRef{Vault: "work", Name: "app-key"}
	for _, c := range []struct {
		req  vaultTargetRequest
		want []string
	}{
		{vaultTargetRequest{vaultRef: ref, Device: "server1", File: "~/app/.env", Key: "API_KEY", Restart: "systemctl --user restart app"}, []string{"--yes", "vault", "target", "work/app-key", "server1:~/app/.env:API_KEY", "--restart", "systemctl --user restart app"}},
		{vaultTargetRequest{vaultRef: ref, Device: "server1", File: "/etc/credstore/app/api-key"}, []string{"--yes", "vault", "target", "work/app-key", "server1:/etc/credstore/app/api-key"}},
		{vaultTargetRequest{vaultRef: ref, Device: "server1", File: "/etc/credstore/app/api-key", Remove: true}, []string{"--yes", "vault", "target", "work/app-key", "server1:/etc/credstore/app/api-key", "--remove"}},
	} {
		got, err := vaultTargetArgs(c.req)
		if err != nil || !slices.Equal(got, c.want) {
			t.Fatalf("%+v: got %q, %v", c.req, got, err)
		}
	}
	for _, req := range []vaultTargetRequest{
		{vaultRef: ref, Device: "server1", File: "etc/x"},
		{vaultRef: ref, Device: "server1", File: "/etc/../root/x"},
		{vaultRef: ref, Device: "server1", File: "/etc/x:y"},
		{vaultRef: ref, Device: "server1", File: "/etc/credstore/"},
		{vaultRef: ref, Device: "server1", File: "/etc/x", Key: "lower"},
		{vaultRef: ref, Device: "-o", File: "/etc/x"},
		{vaultRef: ref, Device: "server1", File: "/etc/x", Restart: "a\nb"},
	} {
		if _, err := vaultTargetArgs(req); err == nil {
			t.Fatalf("%+v should be refused", req)
		}
	}
}

func TestTokenSourceRereadsTheEnvFileWhenItChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("OTHER=1\nMICEDALE_TOKEN=first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := newTokenSource(path, "fallback")
	if got := source.current(); got != "first" {
		t.Fatalf("got %q", got)
	}
	if err := os.WriteFile(path, []byte("MICEDALE_TOKEN=\"second\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(path, later, later)
	if got := source.current(); got != "second" {
		t.Fatalf("after rotation got %q", got)
	}
}

func TestVaultActionsNeedASignedInPersonEvenLocally(t *testing.T) {
	t.Setenv("MICEDALE_ACTIONS", "1")
	s := &Server{linuxmice: &linuxmiceCache{}}
	for _, path := range []string{"/v1/vault/reveal", "/v1/vault/add", "/v1/vault/rotate", "/v1/vault/decide", "/v1/vault/answer"} {
		r := httptest.NewRequest("POST", path, nil)
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "127.0.0.1:5000"
		w := httptest.NewRecorder()
		s.handleVault(w, r)
		if w.Code != 403 {
			t.Fatalf("%s from loopback without a session: %d", path, w.Code)
		}
	}
}

func TestHTTPSJobsTakeOnlyPlainNamesPortsAndPrivateUpstreams(t *testing.T) {
	good := LinuxMiceJobRequest{Kind: "https-add", ID: "dash", A: "7443", B: "http://127.0.0.1:7345"}
	if args, changes, err := linuxmiceJobArgs(good); err != nil || !changes || args[len(args)-1] != "http://127.0.0.1:7345" {
		t.Fatalf("good request: %v %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "https-add", ID: "dash", A: "80", B: "http://127.0.0.1:7345"},
		{Kind: "https-add", ID: "Dash", A: "7443", B: "http://127.0.0.1:7345"},
		{Kind: "https-add", ID: "dash", A: "7443", B: "http://example.com:80"},
		{Kind: "https-add", ID: "dash", A: "7443", B: "http://127.0.0.1:7345; rm -rf /"},
		{Kind: "https-remove", ID: "--yes"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Fatalf("%+v should be refused", bad)
		}
	}
}

func TestFleetJobsTakeOnlyAPlainDevice(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "fleet-apply", Device: "server"})
	if err != nil || !changes || args[len(args)-1] != "server" {
		t.Fatalf("fleet-apply: %v %v %v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "fleet-apply", Device: "--as"}); err == nil {
		t.Fatal("a flag must not pass as a device")
	}
	if args, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "fleet-capture"}); err != nil || args[len(args)-1] != "--commit" {
		t.Fatalf("fleet-capture: %v %v", args, err)
	}
}

func TestModuleJobsTakeOnlyAPlainID(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "module-off", ID: "vault"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes modules off vault" {
		t.Fatalf("module-off: %v %v %v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "module-on", ID: "--yes"}); err == nil {
		t.Fatal("a flag must not pass as a module")
	}
}

func TestServiceRestartTakesOnlyPlainNames(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "service-restart", ID: "selfhost-ntfy", Device: "server"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes services restart selfhost-ntfy --device server" {
		t.Fatalf("service-restart: %v %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "service-restart", ID: "--all", Device: "server"},
		{Kind: "service-restart", ID: "x; reboot", Device: "server"},
		{Kind: "service-restart", ID: "ntfy", Device: "-oProxyCommand"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Fatalf("%+v should be refused", bad)
		}
	}
}

func TestDisplayJobsTakeOnlyADevice(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "display-on", Device: "server"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes display virtual on --device server" {
		t.Fatalf("display-on: %v %v %v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "display-off", Device: "-oProxyCommand=x"}); err == nil {
		t.Fatal("a flag must not pass as a device")
	}
}

func TestNetJobsTakeOnlyPlainNames(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "net-join", Device: "sparebox"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes net join --device sparebox" {
		t.Fatalf("net-join: %v %v %v", args, changes, err)
	}
	args, changes, err = linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "net-ssh-allow", Device: "sparebox"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes net ssh-allow sparebox" {
		t.Fatalf("net-ssh-allow: %v %v %v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "net-ssh-allow", Device: "--all"}); err == nil {
		t.Fatal("a flag must not pass as a member")
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "net-remove", ID: "--all"}); err == nil {
		t.Fatal("a flag must not pass as a member")
	}
}

func TestCheckoutUpdateJobTakesAnOptionalPlainDevice(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "checkouts-update"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes --format json checkouts update" {
		t.Fatalf("all: %v %v %v", args, changes, err)
	}
	if _, _, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "checkouts-update", Device: "--all"}); err == nil {
		t.Fatal("a flag must not pass as a device")
	}
}

func TestPowerSetJobTakesOnlyAKnownProfile(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "power-set", Device: "homeserver", ID: "power-saver"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes power set power-saver --device homeserver" {
		t.Fatalf("got %v %v %v", args, changes, err)
	}
	for _, req := range []LinuxMiceJobRequest{
		{Kind: "power-set", Device: "homeserver", ID: "turbo"},
		{Kind: "power-set", Device: "homeserver", ID: "power-saver; reboot"},
		{Kind: "power-set", Device: "--all", ID: "balanced"},
		{Kind: "power-set", Device: "", ID: "balanced"},
	} {
		if _, _, err := linuxmiceJobArgs(req); err == nil {
			t.Fatalf("accepted %+v", req)
		}
	}
}

// The Debloat page's plan and change run lmice debloat's own words on one
// PC: an item, or every one; anything else is refused before lmice runs.
func TestDebloatJobsTakeOnlyTheirWords(t *testing.T) {
	for _, c := range []struct {
		req     LinuxMiceJobRequest
		want    string
		changes bool
	}{
		{LinuxMiceJobRequest{Kind: "debloat-apply-plan", Device: "pc1", ID: "telemetry"}, "--dry-run --format json debloat apply telemetry --device pc1", false},
		{LinuxMiceJobRequest{Kind: "debloat-apply", Device: "pc1", A: "essential"}, "--yes --format json debloat apply --level essential --device pc1", true},
		{LinuxMiceJobRequest{Kind: "debloat-undo", Device: "pc1", ID: "widgets"}, "--yes --format json debloat undo widgets --device pc1", true},
		{LinuxMiceJobRequest{Kind: "debloat-undo-plan", Device: "pc1", A: "all"}, "--dry-run --format json debloat undo --all --device pc1", false},
	} {
		args, changes, err := linuxmiceJobArgs(c.req)
		if err != nil || changes != c.changes || strings.Join(args, " ") != c.want {
			t.Fatalf("%+v: %v %v %v", c.req, args, changes, err)
		}
	}
	for _, req := range []LinuxMiceJobRequest{
		{Kind: "debloat-apply", Device: "pc1", A: "all"},
		{Kind: "debloat-undo", Device: "pc1", A: "essential"},
		{Kind: "debloat-apply", Device: "pc1", ID: "telemetry", A: "essential"},
		{Kind: "debloat-apply", Device: "pc1", ID: "--all"},
		{Kind: "debloat-apply", Device: "pc1", ID: "x; reboot"},
		{Kind: "debloat-apply", Device: "", ID: "telemetry"},
		{Kind: "debloat-apply", Device: "pc 1", ID: "telemetry"},
	} {
		if _, _, err := linuxmiceJobArgs(req); err == nil {
			t.Fatalf("accepted %+v", req)
		}
	}
}

// Lid, sleep and Low Power Mode from the GUI run lmice power's own words
// with -d; anything else is refused before lmice runs.
func TestPowerLidSleepAndLowPowerJobsTakeOnlyTheirWords(t *testing.T) {
	for _, c := range []struct {
		req  LinuxMiceJobRequest
		want string
	}{
		{LinuxMiceJobRequest{Kind: "power-lid", Device: "pc1", ID: "stay-on"}, "--yes power lid stay-on --device pc1"},
		{LinuxMiceJobRequest{Kind: "power-lid", Device: "mac1", ID: "sleep"}, "--yes power lid sleep --device mac1"},
		{LinuxMiceJobRequest{Kind: "power-screen", Device: "pc1", ID: "5"}, "--yes power screen 5 --device pc1"},
		{LinuxMiceJobRequest{Kind: "power-lock", Device: "pc1", ID: "screen"}, "--yes power lock screen --device pc1"},
		{LinuxMiceJobRequest{Kind: "power-sleep", Device: "pc1", ID: "never"}, "--yes power sleep never --device pc1"},
		{LinuxMiceJobRequest{Kind: "power-sleep", Device: "pc1", ID: "1440"}, "--yes power sleep 1440 --device pc1"},
		{LinuxMiceJobRequest{Kind: "power-lowpower", Device: "mac1", ID: "on", A: "battery"}, "--yes power lowpower on --battery --device mac1"},
		{LinuxMiceJobRequest{Kind: "power-lowpower", Device: "mac1", ID: "off", A: "always"}, "--yes power lowpower off --always --device mac1"},
	} {
		args, changes, err := linuxmiceJobArgs(c.req)
		if err != nil || !changes || strings.Join(args, " ") != c.want {
			t.Fatalf("%+v: %v %v %v", c.req, args, changes, err)
		}
	}
	for _, req := range []LinuxMiceJobRequest{
		{Kind: "power-lid", Device: "pc1", ID: "hibernate"},
		{Kind: "power-lid", Device: "--all", ID: "sleep"},
		{Kind: "power-lid", Device: "", ID: "sleep"},
		{Kind: "power-screen", Device: "pc1", ID: "1441"},
		{Kind: "power-lock", Device: "pc1", ID: "never"},
		{Kind: "power-sleep", Device: "pc1", ID: "0"},
		{Kind: "power-sleep", Device: "pc1", ID: "1441"},
		{Kind: "power-sleep", Device: "pc1", ID: "010"},
		{Kind: "power-sleep", Device: "pc1", ID: "5; reboot"},
		{Kind: "power-sleep", Device: "pc1", ID: "-5"},
		{Kind: "power-lowpower", Device: "mac1", ID: "on", A: ""},
		{Kind: "power-lowpower", Device: "mac1", ID: "on", A: "sometimes"},
		{Kind: "power-lowpower", Device: "mac1", ID: "max", A: "battery"},
		{Kind: "power-lowpower", Device: "mac 1", ID: "on", A: "battery"},
	} {
		if _, _, err := linuxmiceJobArgs(req); err == nil {
			t.Fatalf("accepted %+v", req)
		}
	}
}

func TestIOSJobsTakeAPlainAppAndAMac(t *testing.T) {
	for kind, want := range map[string]string{
		"ios-build":         "--yes ios build hello --device mac",
		"ios-build-install": "--yes ios build hello --device mac --install",
		"ios-build-link":    "--yes ios build hello --device mac --link",
		"ios-install":       "--yes ios install hello --device mac",
	} {
		args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: kind, Device: "mac", ID: "hello"})
		if err != nil || !changes || strings.Join(args, " ") != want {
			t.Fatalf("%s: got %v %v %v", kind, args, changes, err)
		}
	}
	for _, req := range []LinuxMiceJobRequest{
		{Kind: "ios-build", Device: "mac", ID: "--prepare"},
		{Kind: "ios-build", Device: "mac", ID: "../x"},
		{Kind: "ios-build", Device: "mac", ID: "a b"},
		{Kind: "ios-install", Device: "--fleet", ID: "hello"},
		{Kind: "ios-install", Device: "mac", ID: ""},
	} {
		if _, _, err := linuxmiceJobArgs(req); err == nil {
			t.Fatalf("accepted %+v", req)
		}
	}
}

func TestRemoveAndGithubJobsAreFixed(t *testing.T) {
	args, changes, err := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "remove", ID: "opencode", Device: "sparebox", A: "data"})
	if err != nil || !changes || strings.Join(args, " ") != "--yes --format json remove opencode --device sparebox --with-data" {
		t.Fatalf("got %v %v %v", args, changes, err)
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "remove", ID: "-rf", Device: "sparebox"},
		{Kind: "remove", ID: "a b", Device: "sparebox"},
		{Kind: "remove", ID: "opencode", Device: "--fleet"},
		{Kind: "remove", ID: "opencode"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if args, _, _ := linuxmiceJobArgs(LinuxMiceJobRequest{Kind: "github-mirror"}); strings.Join(args, " ") != "--yes --format json github mirror" {
		t.Fatalf("github-mirror: %v", args)
	}
	// lmice github push: one repository, one branch, or every one.
	for want, req := range map[string]LinuxMiceJobRequest{
		"--yes --format json github push linuxmice":                   {Kind: "github-push", ID: "linuxmice"},
		"--yes --format json github push octo/app --branch feature/x": {Kind: "github-push", ID: "octo/app", B: "feature/x"},
		"--yes --format json github push --all":                       {Kind: "github-push"},
		"--yes --format json github push --releases":                  {Kind: "github-push", A: "releases"},
	} {
		if args, _, err := linuxmiceJobArgs(req); err != nil || strings.Join(args, " ") != want {
			t.Errorf("%+v: %v %v, want %s", req, args, err, want)
		}
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "github-push", ID: "--force"},
		{Kind: "github-push", ID: "a/b/c"},
		{Kind: "github-push", ID: "app", B: "a..b"},
		{Kind: "github-push", ID: "app", B: "-f"},
		{Kind: "github-push", B: "main"},
		{Kind: "github-push", A: "releases", ID: "linuxmice"},
		{Kind: "github-push", A: "releases", B: "main"},
		{Kind: "github-push", A: "--force"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestNewFleetJobsCheckTheirInputs(t *testing.T) {
	good := map[string]LinuxMiceJobRequest{
		"--yes schedules off tests --device homeserver":                 {Kind: "schedule-off", ID: "tests", Device: "homeserver"},
		"--yes fleet send ~/a.txt ~/b.txt -d sparebox":                  {Kind: "fleet-send", Device: "sparebox", A: "~/a.txt", B: "~/b.txt"},
		"--yes fleet fetch ~/b.txt /tmp/a.txt -d sparebox":              {Kind: "fleet-fetch", Device: "sparebox", A: "/tmp/a.txt", B: "~/b.txt"},
		"--yes net add box --key " + strings.Repeat("A", 43) + "=":      {Kind: "net-add", ID: "box", A: strings.Repeat("A", 43) + "="},
		"--yes --format json tools roll lmice":                          {Kind: "tools-roll", ID: "lmice"},
		"--yes fleet join box --target alex@100.1.2.3 --via homeserver": {Kind: "fleet-join", ID: "box", A: "alex@100.1.2.3", B: "homeserver"},
		"--yes https trust --device sparebox":                           {Kind: "https-trust", Device: "sparebox"},
		"--yes windows ssh on --device tvpc":                            {Kind: "windows-ssh-open", Device: "tvpc"},
		"--yes windows ssh off --device tvpc":                           {Kind: "windows-ssh-lock", Device: "tvpc"},
		"--yes windows ssh --device tvpc":                               {Kind: "windows-ssh", Device: "tvpc"},
		"--yes --format json signin app --on sparebox":                  {Kind: "signin-app", Device: "sparebox"},
		"--yes --format json signin app --on sparebox --remove":         {Kind: "signin-app-remove", Device: "sparebox"},
		"--yes app update sample":                                       {Kind: "app-update", ID: "sample"},
	}
	for want, req := range good {
		args, changes, err := linuxmiceJobArgs(req)
		if err != nil || !changes || strings.Join(args, " ") != want {
			t.Fatalf("%+v: got %q %v %v", req, strings.Join(args, " "), changes, err)
		}
	}
	for _, bad := range []LinuxMiceJobRequest{
		{Kind: "schedule-on", ID: "rm -rf"},
		{Kind: "fleet-send", Device: "sparebox", A: "relative", B: "~/b"},
		{Kind: "fleet-send", Device: "sparebox", A: "~/../etc/passwd", B: "~/b"},
		{Kind: "fleet-fetch", Device: "-x", A: "~/a", B: "~/b"},
		{Kind: "net-add", ID: "box", A: "short"},
		{Kind: "net-add", ID: "box", A: strings.Repeat("A", 43) + "=", B: "not-an-ip"},
		{Kind: "tools-roll", ID: "--all"},
		{Kind: "fleet-join", ID: "box", A: "-oProxyCommand=x"},
	} {
		if _, _, err := linuxmiceJobArgs(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// The GUI proves to the lmice it starts that it is the GUI with a proof it
// makes at every start (0600, in a 0700 folder), not LMICE_VIA alone; the
// proof never goes on a command line (systemd-run takes it by name).
func TestTheGUIProvesItselfWithAProofOfItsStart(t *testing.T) {
	linuxOnly(t, "Unix file modes")
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Cleanup(func() { guiProof.Lock(); guiProof.value = ""; guiProof.Unlock() })
	if err := WriteGUIProof(); err != nil {
		t.Fatal(err)
	}
	first := guiProofEnv()
	raw, err := os.ReadFile(GUIProofFile())
	info, _ := os.Stat(GUIProofFile())
	folder, _ := os.Stat(filepath.Dir(GUIProofFile()))
	if err != nil || len(strings.TrimSpace(string(raw))) != 48 || "LMICE_GUI_PROOF="+strings.TrimSpace(string(raw)) != first {
		t.Fatalf("proof %q, env %q: %v", raw, first, err)
	}
	if info.Mode().Perm() != 0o600 || folder.Mode().Perm() != 0o700 {
		t.Fatalf("modes: %v %v", info.Mode(), folder.Mode())
	}
	if WriteGUIProof() != nil || guiProofEnv() == first {
		t.Fatal("a new start keeps the old proof")
	}
	t.Setenv("INVOCATION_ID", "")
	cmd := lmiceCommand(t.Context(), "/x/lmice", []string{"vault", "reveal", "work/a"}, false)
	if !slices.Contains(cmd.Env, guiProofEnv()) || !slices.Contains(cmd.Env, "LMICE_VIA=gui") {
		t.Fatalf("direct: %v", cmd.Env)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "systemd-run"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	t.Setenv("PATH", dir)
	t.Setenv("INVOCATION_ID", "test")
	t.Setenv("MICEDALE_RUNNER", "")
	old := userBus
	t.Cleanup(func() { userBus = old })
	userBus = func(int) bool { return true }
	cmd = lmiceCommand(t.Context(), "/x/lmice", []string{"vault", "approve", "x"}, true)
	value := strings.TrimPrefix(guiProofEnv(), "LMICE_GUI_PROOF=")
	if !slices.Contains(cmd.Args, "--setenv=LMICE_GUI_PROOF") || strings.Contains(strings.Join(cmd.Args, " "), value) || !slices.Contains(cmd.Env, guiProofEnv()) {
		t.Fatalf("systemd-run: %v", cmd.Args)
	}
}

// A change runs as a transient unit only where systemd-run reaches the
// user's manager over its D-Bus; a server without dbus-user-session (a
// company head) runs it directly, never a command that cannot start.
func TestChangesRunDirectlyWithoutTheUsersBus(t *testing.T) {
	linuxOnly(t, "the user's D-Bus and systemd-run")
	dir := t.TempDir()
	run := filepath.Join(dir, "systemd-run")
	os.WriteFile(run, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	t.Setenv("PATH", dir)
	t.Setenv("INVOCATION_ID", "test")
	t.Setenv("MICEDALE_RUNNER", "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	old := userBus
	t.Cleanup(func() { userBus = old })
	userBus = func(int) bool { return false }
	if cmd := lmiceCommand(t.Context(), "/x/lmice", []string{"ssh", "allow"}, true); filepath.Base(cmd.Path) != "lmice" {
		t.Errorf("without a bus: %v", cmd.Args)
	}
	userBus = func(int) bool { return true }
	if cmd := lmiceCommand(t.Context(), "/x/lmice", []string{"ssh", "allow"}, true); filepath.Base(cmd.Path) != "systemd-run" {
		t.Errorf("with the bus: %v", cmd.Args)
	}
	userBus = func(int) bool { return false }
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	if cmd := lmiceCommand(t.Context(), "/x/lmice", []string{"ssh", "allow"}, true); filepath.Base(cmd.Path) != "systemd-run" {
		t.Errorf("with a session bus address: %v", cmd.Args)
	}
}
