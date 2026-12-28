package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
)

func testFleetDevice() fleetfile.Device {
	return fleetfile.Device{
		Name:      "homeserver",
		Home:      "/home/alice",
		Linuxmice: []string{"https"},
		Runs:      []string{"plugroot"},
		Files: []string{
			"~/.config/systemd/user/x.service",
			"/etc/a/b.conf",
		},
	}
}

func testRestoringFleet() fleetfile.Fleet {
	return fleetfile.Fleet{
		Restore: []fleetfile.RestorePart{
			{Part: "services/notes", To: "/srv/state/services/notes", Drill: true},
			{Part: "services/mail/data", To: "~/mail", Drill: false},
		},
	}
}

func TestFleetApplyPlanSaysWhatDiffers(t *testing.T) {
	makeDrift := func(state string, files int) FleetDrift {
		var list [][2]string
		for i := 0; i < files; i++ {
			list = append(list, [2]string{"f" + string(rune('0'+i)), "changed"})
		}
		return FleetDrift{
			Device:  "box",
			State:   state,
			Files:   list,
			Missing: []string{"pkg:jq"},
		}
	}
	if got := fleetDiffers(makeDrift("drifted", 1)); got != " (1 file(s) differ, 1 missing: f0 changed, pkg:jq missing)" {
		t.Fatalf("got %q", got)
	}
	if got := fleetDiffers(makeDrift("drifted", 7)); !strings.HasSuffix(got, "pkg:jq missing, 2 more)") {
		t.Fatalf("got %q", got)
	}
	if got := fleetDiffers(makeDrift("same", 0)); got != " (it matches already: nothing differs)" {
		t.Fatalf("got %q", got)
	}
	if got := fleetDiffers(makeDrift("unknown", 0)); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestFleetCaptureNamesUnknownsFound(t *testing.T) {
	ans := map[string]any{
		"schema_version": "linuxmice.inventory.v1",
		"device":         "box",
		"unknown": map[string]any{
			"repos":    []any{"scratch"},
			"programs": []any{"flutter", "act"},
			"odd":      []any{"x"},
		},
		"count": 3,
	}
	want := []string{"programs: flutter", "programs: act", "repos: scratch"}
	if got := fleetUnknownItems(ans); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := fleetUnknownItems(map[string]any{"unknown": map[string]any{}}); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestFleetCaptureLeftPartOutIsIncomplete(t *testing.T) {
	captured := func(name string, notSaved []string) FleetCaptured {
		return FleetCaptured{Device: name, State: "captured", Files: 1, NotSaved: notSaved}
	}
	st, _ := fleetCaptureStatus([]FleetCaptured{captured("a", nil), captured("b", nil)})
	if st != "ok" {
		t.Fatalf("got %q", st)
	}
	st, detail := fleetCaptureStatus([]FleetCaptured{captured("a", nil), captured("b", []string{"global tools"})})
	if st != "incomplete" || !strings.Contains(detail, "b (global tools)") || !strings.Contains(detail, "rebuild") {
		t.Fatalf("got %q %q", st, detail)
	}
	off := captured("c", nil)
	off.State = "skipped"
	st, detail = fleetCaptureStatus([]FleetCaptured{off})
	if st != "partial" || !strings.Contains(detail, "not reached: c") {
		t.Fatalf("got %q %q", st, detail)
	}
	plain := fleetfile.Device{Name: "laptop", OS: "linux"}
	if !fleetSavesGlobalTools(plain) {
		t.Fatal("linux device should save global tools")
	}
	win := plain
	win.OS = "windows"
	if fleetSavesGlobalTools(win) {
		t.Fatal("windows device should not save global tools")
	}
}

func TestFleetDeclaredPathsLandInOwnPlaces(t *testing.T) {
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	items := fleetItems(testFleetDevice())
	if len(items) == 0 || items[0].InRepo != "devices/homeserver/linuxmice/https.toml" {
		t.Fatalf("items[0] = %+v", items)
	}
	has := func(rel string) bool {
		for _, it := range items {
			if it.InRepo == rel {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		"devices/homeserver/plugroot/local",
		"devices/homeserver/files/home/.config/systemd/user/x.service",
		"devices/homeserver/files/root/etc/a/b.conf",
	} {
		if !has(want) {
			t.Errorf("missing %q in %+v", want, items)
		}
	}
}

func TestFleetDiffReadsKeptFilesNotDeclared(t *testing.T) {
	dir := t.TempDir()
	files := filepath.Join(dir, "devices", "homeserver", "files")
	for _, kept := range []string{
		"root/etc/systemd/system/p2p.service",
		"root/etc/a/b.conf",
		"home/.config/x/y.toml",
	} {
		p := filepath.Join(files, filepath.FromSlash(kept))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := fleetKeptUndeclared(dir, testFleetDevice())
	want := []string{"/etc/systemd/system/p2p.service", "~/.config/x/y.toml"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestFleetSecretsRefusedAndOrdinarySettingsNot(t *testing.T) {
	if got := fleetSecretLines("token = \"abcdefghijklmnopqrstu\"\nname = \"x\""); !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("-----BEGIN OPENSSH PRIVATE KEY-----"); !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("token_file = \"~/.config/x/token\"\nbackup_recipient = \"age1qqqqqqqqqqqqqqqqqqqqqq\""); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("EnvironmentFile=%h/.config/x.env\npassword_hash_cost = 3"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("    token = data.get(\"accessToken\")"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("token = read_token(path)"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("password = Tr0ub(4dor)2026xyz"); !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("password = abcdefgh(ijklmnop)"); !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("got %v", got)
	}
	if got := fleetSecretLines("PrivateKey = aGVsbG8gd29ybGQgdGhpcyBpcyBhIGtleQ=="); !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("wireguard PrivateKey got %v", got)
	}
	if got := fleetSecretLines("PresharedKey = ab/cdefghijklmnopqrstuvwxyz0123456789+/AB="); !reflect.DeepEqual(got, []int{1}) {
		t.Fatalf("wireguard PresharedKey got %v", got)
	}
}

func TestFleetCaptureLeavesOutEnvAndNonText(t *testing.T) {
	root := t.TempDir()
	compose := filepath.Join(root, "devices", "server", "app", "local", "compose", "vault")
	if err := os.MkdirAll(filepath.Join(compose, "backups"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeText(t, filepath.Join(compose, ".env"), "ADMIN_TOKEN='$argon2id$v=19$m=1'\n")
	writeText(t, filepath.Join(root, "devices", "server", "app", "site.env"), "KEY=x\n")
	if err := os.WriteFile(filepath.Join(compose, "backups", "data.tar.gz"), []byte{0x1f, 0x8b, 0xff, 0x00}, 0o644); err != nil {
		t.Fatal(err)
	}
	writeText(t, filepath.Join(compose, "compose.yaml"), "services: {}\n")
	left, err := fleetLeaveOut(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"devices/server/app/local/compose/vault/.env",
		"devices/server/app/local/compose/vault/backups/data.tar.gz",
		"devices/server/app/site.env",
	}
	if !reflect.DeepEqual(left, want) {
		t.Fatalf("got %v, want %v", left, want)
	}
	if _, err := os.Stat(filepath.Join(compose, "compose.yaml")); err != nil {
		t.Fatal("compose.yaml removed")
	}
}

func TestFleetPathUnderCapturedFolderIsKept(t *testing.T) {
	items := []fleetItem{
		{OnDevice: "~/.config/linuxmice/router.toml"},
		{OnDevice: "/opt/app-state/local"},
	}
	for _, p := range []string{
		"~/.config/linuxmice/router.toml",
		"/home/u/.config/linuxmice/router.toml",
		"/root/.config/linuxmice/router.toml",
		"/opt/app-state/local/compose/x/compose.yaml",
	} {
		if !fleetKeptByItems(items, p) {
			t.Errorf("expected kept: %s", p)
		}
	}
	if !fleetCovers("/home/u/.config/app/", "~/.config/app/x.toml") || fleetCovers("~/.config/app", "/etc/app/x.toml") {
		t.Fatal("covers check failed")
	}
	if fleetKeptByItems(items, "/opt/app-state/localother") || fleetKeptByItems(items, "~/.config/linuxmice/other.toml") {
		t.Fatal("unexpectedly kept")
	}
	homeItems := []fleetItem{{OnDevice: "/home/alice"}}
	if !fleetKeptByItems(homeItems, "/home/alice/notes.txt") || !fleetKeptByItems(homeItems, "~/notes.txt") || fleetKeptByItems(homeItems, "/srv/notes.txt") {
		t.Fatal("home folder covers failed")
	}
}

func TestFleetMovedDeviceIsNeverAsked(t *testing.T) {
	file, _, err := fleetfile.Parse(
		"[fleet]\nname = \"t\"\n[[device]]\nname = \"pc-wsl\"\nmoved_to = \"pc\"\n[[device]]\nname = \"pc\"\nssh = \"u@100.64.0.9\"\nos = \"windows\"\n",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	names := func(devices []string) []string {
		var out []string
		for _, d := range fleetAsked(file, devices) {
			out = append(out, d.Name)
		}
		return out
	}
	if !reflect.DeepEqual(names(nil), []string{"pc"}) {
		t.Fatalf("all: %v", names(nil))
	}
	if len(names([]string{"pc-wsl"})) != 0 {
		t.Fatalf("moved: %v", names([]string{"pc-wsl"}))
	}
	if !reflect.DeepEqual(names([]string{"pc"}), []string{"pc"}) {
		t.Fatalf("pc: %v", names([]string{"pc"}))
	}
}

func TestFleetLocalDeviceKeepsOnlySettings(t *testing.T) {
	file, _, err := fleetfile.Parse(
		"[fleet]\nname = \"test\"\n[[device]]\nname = \"laptop\"\ndata = \"local\"\nlinuxmice = [\"modules\"]\nfiles = [\"~/work/notes.txt\"]\n[[device]]\nname = \"server\"\nfiles = [\"~/x\"]\n",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	kept := fleetItems(file.Device[0])
	if len(kept) != 1 || kept[0].OnDevice != "~/.config/linuxmice/modules.toml" {
		t.Fatalf("kept = %+v", kept)
	}
	if len(fleetItems(file.Device[1])) != 1 {
		t.Fatalf("server items = %+v", fleetItems(file.Device[1]))
	}
}

func TestFleetEveryExportedServiceFolderRestored(t *testing.T) {
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	fleet := testRestoringFleet()
	exported := []string{
		"services/notes",
		"linuxmice-identity/config",
		"linuxmice-identity/state/identity.sqlite3",
		"linuxmice-identity/state/identity.json",
	}
	has := func(m [][2]string, part string) bool {
		for _, pair := range m {
			if pair[0] == part {
				return true
			}
		}
		return false
	}
	for _, drill := range []bool{true, false} {
		m := fleetRestoreMap(fleet, drill)
		for _, part := range exported {
			if !has(m, part) {
				t.Errorf("%s not restored (drill=%v)", part, drill)
			}
		}
	}
	if !has(fleetRestoreMap(fleet, false), "services/mail/data") || has(fleetRestoreMap(fleet, true), "services/mail/data") {
		t.Fatal("drill=false restore part mismatch")
	}
	bare := fleetRestoreMap(fleetfile.Fleet{}, false)
	if has(bare, "services/notes") || !has(bare, "linuxmice/config") {
		t.Fatal("bare restore map mismatch")
	}
	own := testRestoringFleet()
	own.Restore = append(own.Restore, fleetfile.RestorePart{Part: "linuxmice-identity/config", To: "/srv/identity", Drill: true})
	var places []string
	for _, pair := range fleetRestoreMap(own, false) {
		if pair[0] == "linuxmice-identity/config" {
			places = append(places, pair[1])
		}
	}
	if !reflect.DeepEqual(places, []string{"/srv/identity"}) {
		t.Fatalf("places = %v", places)
	}
}

func TestFleetDrillNeverRestoresNetworkKeysOrVault(t *testing.T) {
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	f := testRestoringFleet()
	for _, pair := range fleetRestoreMap(f, true) {
		if strings.HasPrefix(pair[0], "linuxmice/") || pair[0] == "wireguard" {
			t.Fatalf("drill restored %v", pair)
		}
	}
	script := fleetRestoreScript(fleetRestoreMap(f, true), "/home/alice", true, "host", []string{"echo done=rehomed"})
	for _, want := range []string{
		`sudo -n test -d "$t/host" ||`,
		"SRC_HOME=$src_home; export SRC_HOME\n(\necho done=rehomed\n)\n",
		"pre-restore-$stamp",
		`rec="$HOME/.local/state/linuxmice/drill.record"`,
		`printf 'restored=%s|%s\n' "$dst" "$aside" >>"$rec"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing %q in:\n%s", want, script)
		}
	}
	if strings.Contains(script, `rm -rf "$dst`) || strings.Contains(script, `[ -e "$src" ]`) {
		t.Fatal("unexpected destructive or unprivileged check")
	}
	if !strings.Contains(fleetRestoreScript(fleetRestoreMap(f, false), "/home/alice", false, "", nil), "rec=''\n") {
		t.Fatal("non-drill should set empty rec")
	}
}

func TestFleetRenameUserPreservesCommands(t *testing.T) {
	text := "owner = \"sync:sync\"\nowner = \"root:sync\"\nUser=sync\nGroup=sync\ninstall -d -o root -g sync -m 0750 x\nchown root:sync \"$f\"\nsync\nsync -f /\n"
	got := fleetRenameUser(text, fleetUserOf("/srv/sync"), fleetUserOf("/srv/sam/"))
	want := "owner = \"sam:sam\"\nowner = \"root:sam\"\nUser=sam\nGroup=sam\ninstall -d -o root -g sam -m 0750 x\nchown root:sam \"$f\"\nsync\nsync -f /\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestFleetFirewallRulesCarryNoShell(t *testing.T) {
	text := "# tailnet 100.64.0.10\nufw allow in on tailscale0 comment 'tailnet'\nufw allow from 172.21.0.0/16 to 100.64.0.10 port 8443 proto tcp comment 'x'\n"
	script, err := fleetFirewallScript(text, "sparebox", nil, "lmice0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "to SOURCE_TAILNET port 8443") || strings.Contains(script, "100.64.0.10") {
		t.Fatalf("unexpected script:\n%s", script)
	}
	for _, bad := range []string{"ufw allow 22; rm -rf /\n", "ufw allow $(id)\n", "ufw route allow $(id)\n"} {
		if _, err := fleetFirewallScript(bad, "sparebox", nil, "lmice0"); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := fleetFirewallScript("ufw route allow in on tailscale0 comment 'x'\n", "sparebox", nil, "lmice0"); err != nil {
		t.Fatal(err)
	}
}

func TestFleetOnlyLanInterfaceMovesToTargetLan(t *testing.T) {
	wg := []string{"lmice0", "wl-office"}
	for _, lan := range []string{"eno1", "enp3s0", "eth0", "wlp1s0", "wlan0"} {
		if _, priv := fleetBringUp(lan, "sparebox", wg, "lmice0"); priv {
			t.Errorf("%s treated as private", lan)
		}
	}
	for _, priv := range []string{"lmice0", "tailscale0", "wg0", "docker0", "br-1a2b", "wl-office"} {
		if _, ok := fleetBringUp(priv, "sparebox", wg, "lmice0"); !ok {
			t.Errorf("%s treated as LAN", priv)
		}
	}
	if h, _ := fleetBringUp("wl-office", "sparebox", wg, "lmice0"); h != "sudo systemctl enable --now wg-quick@wl-office" {
		t.Fatalf("got %q", h)
	}
}

func TestFleetTailscaleServeNeverTurnsOnFunnel(t *testing.T) {
	raw := `{"TCP":{"7346":{"HTTPS":true}},"Web":{"homeserver.x.ts.net:7346":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:7345"}}}}}`
	script, err := fleetServeScript(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "--https=7346 'http://127.0.0.1:7345'") {
		t.Fatalf("got:\n%s", script)
	}
	if _, err := fleetServeScript(`{"AllowFunnel":{"x:443":true}}`); err == nil {
		t.Fatal("Funnel accepted")
	}
	if _, err := fleetServeScript(`{"Web":{"x:1":{"Handlers":{"/":{"Proxy":"http://a; rm -rf /"}}}}}`); err == nil {
		t.Fatal("shell injection accepted")
	}
}

func TestFleetRebuildQuestions(t *testing.T) {
	spare := fleetfile.Device{Name: "sparebox"}
	q := fleetRebuildQuestion("new", spare, true, false, true)
	if !strings.Contains(q, "sparebox has no backup to restore") || strings.Contains(q, "restores the newest backup") {
		t.Fatalf("q = %q", q)
	}
	restored := testFleetDevice()
	restored.Restore = true
	if !strings.Contains(fleetRebuildQuestion("new", restored, false, false, true), "restores the newest backup") {
		t.Fatal("missing backup phrase")
	}

	plan := func(s string) string { p, _, _ := strings.Cut(s, "?"); return p }
	torn := fleetRebuildQuestion("spare", restored, true, false, true)
	if plan(torn) != "Drill: rebuild spare as homeserver (without its network keys, vault or timers), then take down everything it started (lmice drill end)" {
		t.Fatalf("torn plan: %q", plan(torn))
	}
	if !strings.Contains(torn, "removes the restored copies (what was there before is put back), whether the drill passed or not") {
		t.Fatalf("torn: %q", torn)
	}
	kept := fleetRebuildQuestion("spare", restored, true, true, true)
	if !strings.HasSuffix(plan(kept), "and keep it up afterwards as a standby on purpose (--keep, recorded as the tweak rebuild-drill)") {
		t.Fatalf("kept plan: %q", plan(kept))
	}
	if !strings.HasSuffix(kept, "lmice drill end -d spare -y takes it down later.") {
		t.Fatalf("kept: %q", kept)
	}
	rb := fleetRebuildQuestion("spare", restored, false, false, true)
	if strings.Contains(rb, "drill") || plan(rb) != "Rebuild spare as homeserver" {
		t.Fatalf("rebuild: %q", rb)
	}
}

func TestFleetRunnerStepGateAlways(t *testing.T) {
	states := func(r *fleetRunner) []string {
		out := make([]string, len(r.steps))
		for i, s := range r.steps {
			out[i] = s.State
		}
		return out
	}
	r := newFleetRunner()
	r.gate("prerequisites", func() (string, error) { return "ready", nil })
	r.step("setup", func() (string, error) { return "", errors.New("1 failed (failed: app: clone failed)") })
	r.step("system services", func() (string, error) { return "on: a.service", nil })
	r.step("firewall", func() (string, error) { return "ok", nil })
	r.always("teardown", func() (string, error) { return "taken down", nil })
	if !reflect.DeepEqual(states(r), []string{"done", "failed", "done", "done", "done"}) || !r.failed {
		t.Fatalf("got %v failed=%v", states(r), r.failed)
	}

	g := newFleetRunner()
	g.gate("prerequisites", func() (string, error) { return "", errors.New("needs passwordless sudo") })
	g.step("files", func() (string, error) { return "x", nil })
	g.always("teardown", func() (string, error) { return "taken down", nil })
	g.step("checks", func() (string, error) { return "x", nil })
	if !reflect.DeepEqual(states(g), []string{"failed", "skipped", "done", "skipped"}) || g.steps[1].Detail != "needs prerequisites, which failed" {
		t.Fatalf("gated: %+v", g.steps)
	}

	c := newFleetRunner()
	c.always("teardown", func() (string, error) { return "", errors.New("could not") })
	if !c.failed {
		t.Fatal("failed always should mark run failed")
	}
}

func TestFleetRunEndsWithFailuresAndByHandNotes(t *testing.T) {
	r := newFleetRunner()
	r.step("setup", func() (string, error) { return "", errors.New("repos: clone failed") })
	r.step("files", func() (string, error) { return "3 file(s)", nil })
	r.step("system services", func() (string, error) {
		return fleetUnitsStarted("on=a.service\noff=b.timer\n", func(string) string { return "missing" })
	})
	rep := r.finish("spare", "homeserver", false)
	if rep.Status != "failed" {
		t.Fatalf("status = %q", rep.Status)
	}
	text := textFleetRun(rep)
	wantEnd := "failed (2):\n  setup: repos: clone failed\n  system services: on: a.service; not starting: b.timer"
	if !strings.HasSuffix(text, wantEnd) {
		t.Fatalf("text:\n%s", text)
	}

	ff := "[fleet]\nname = \"t\"\n\n[[device]]\nby_hand = [\n  \"claude\",  # curl -fsSL https://example.org/install.sh | bash\n  \"zed\",\n  \"a\", \"b\",  # shared\n]\nname = \"homeserver\"\n\n[[device]]\nby_hand = [\"zed\"]  # the other device's\nname = \"other\"\n"
	items := []string{"claude", "zed", "a", "b"}
	notes := fleetByHandNotes(ff, "homeserver", items)
	var got []string
	for _, n := range notes {
		got = append(got, n.Name+"="+n.Note)
	}
	if !reflect.DeepEqual(got, []string{"claude=curl -fsSL https://example.org/install.sh | bash", "zed=", "a=", "b="}) {
		t.Fatalf("notes = %v", got)
	}
	if one := fleetByHandNotes(ff, "other", []string{"zed"}); one[0].Note != "the other device's" {
		t.Fatalf("one = %+v", one)
	}
	above := "[[device]]\nname = \"one\"\n# Claude Code: its own installer,\n# then sign in\nby_hand = [\"claude\"]\n\n[[device]]\nname = \"two\"\n# above\nby_hand = [\"claude\"]  # after\n\n[[device]]\nname = \"three\"\n# cut off\n\nby_hand = [\"claude\"]\n\n[[device]]\nname = \"four\"\nby_hand = [\n  # on its own line\n  \"claude\",\n  \"zed\",\n]\n"
	if n := fleetByHandNotes(above, "one", []string{"claude"})[0].Note; n != "Claude Code: its own installer, then sign in" {
		t.Fatalf("one = %q", n)
	}
	if n := fleetByHandNotes(above, "two", []string{"claude"})[0].Note; n != "after" {
		t.Fatalf("two = %q", n)
	}
	if n := fleetByHandNotes(above, "three", []string{"claude"})[0].Note; n != "" {
		t.Fatalf("three = %q", n)
	}
	four := fleetByHandNotes(above, "four", []string{"claude", "zed"})
	if four[0].Note != "on its own line" || four[1].Note != "" {
		t.Fatalf("four = %+v", four)
	}
	if len(fleetByHandNotes("", "homeserver", items)) != 4 {
		t.Fatal("empty text should still return all items")
	}

	r2 := newFleetRunner()
	r2.step("files", func() (string, error) { return "3 file(s)", nil })
	rep2 := r2.finish("spare", "homeserver", false)
	rep2.ByHand = fleetByHandNotes(ff, "homeserver", items[:2])
	end := textFleetRun(rep2)
	wantBH := "by hand (2, the entry's by_hand; lmice installs none of them):\n  claude: curl -fsSL https://example.org/install.sh | bash\n  zed: no note in the fleet file (write how to install it as a comment after it in by_hand)"
	if !strings.HasSuffix(end, wantBH) {
		t.Fatalf("end:\n%s", end)
	}
	rep2.ByHand = nil
	if strings.Contains(textFleetRun(rep2), "by hand") {
		t.Fatal("unexpected by hand section")
	}
}

func TestFleetComposeOutcomeEveryProjectNamed(t *testing.T) {
	entries := []string{
		"gatus:~/.local/share/gatus/compose.yaml",
		"shop:~/shop/compose.yaml,~/shop/test.yaml",
		"ntfy-agents:~/.local/share/ntfy-agents/compose.yaml",
		"ntfy:~/ntfy/compose.yaml",
		"app:~/app/compose.yaml",
	}
	output := "failed=gatus: env file /home/u/.local/share/gatus/.env not found\nmissing=shop: ~/shop/compose.yaml\nmissing=shop: ~/shop/test.yaml\nup=ntfy\nbuilt=lmice-fix/app:1\nup=app\nnofix=lmice-fix/gone:1\n"
	_, err := fleetComposeOutcome(entries, output)
	want := "up: ntfy, app; built again from its kept Dockerfile: lmice-fix/app:1; not up: gatus: env file /home/u/.local/share/gatus/.env not found; shop: ~/shop/compose.yaml, ~/shop/test.yaml is missing; ntfy-agents: the step gave no answer for it; lmice-fix/gone:1: no Dockerfile kept to build it again"
	if err == nil || err.Error() != want {
		t.Fatalf("got:  %v\nwant: %s", err, want)
	}
	if _, err := fleetComposeOutcome(entries[3:4], "failed=ntfy: \n"); err == nil || !strings.HasSuffix(err.Error(), "not up: ntfy: docker compose up failed") {
		t.Fatalf("got %v", err)
	}
	if got, err := fleetComposeOutcome(entries[3:], "up=ntfy\nup=app\n"); err != nil || got != "up: ntfy, app" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestFleetSetupOutcomeAndToReview(t *testing.T) {
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	item := func(name, state, detail string) fleetSetupItem {
		return fleetSetupItem{Kind: "repo", Name: name, State: state, Detail: detail}
	}
	items := []fleetSetupItem{
		item("a", "added", ""),
		item("app", "failed", "clone failed (no access from this device?)"),
		item("web", "failed", "clone failed (no access from this device?)"),
		item("~/.x", "failed", "not copied from homeserver"),
	}
	counts := fleetSetupCounts{Added: 139, Ok: 7, Failed: 3}
	if _, err := fleetSetupOutcome(counts, items, "", ""); err == nil || !strings.HasSuffix(err.Error(), "(failed: app, web: clone failed (no access from this device?); ~/.x: not copied from homeserver)") {
		t.Fatalf("err = %v", err)
	}
	fine := fleetSetupCounts{Added: 1}
	if _, err := fleetSetupOutcome(fine, items[:1], "", ""); err != nil {
		t.Fatal(err)
	}
	left := []fleetSetupItem{
		item("a", "added", ""),
		{Kind: "language", Name: "ruby", State: "skipped", Detail: fleetNotCarriedDetail + `; carry = ["ruby"] in its entry brings it`},
	}
	if got, err := fleetSetupOutcome(fine, left, "", ""); err != nil || !strings.HasSuffix(got, "; not carried (workbench, ADR 0142; carry in its entry brings one): language ruby") {
		t.Fatalf("got %q %v", got, err)
	}

	// Carried repos
	repos := []string{"~/Documents/github/linuxmice", "~/Documents/github/gitdcy", "~/Documents/github/mobailmux", "~/Documents/github/rustopviewer"}
	sent, wb := fleetCarriedRepos(repos, []string{"linuxmice", "mobailmux", "gitdcy-rules", "myskills"})
	if !reflect.DeepEqual(sent, []string{"~/Documents/github/linuxmice", "~/Documents/github/mobailmux"}) || !reflect.DeepEqual(wb, []string{"gitdcy", "rustopviewer"}) {
		t.Fatalf("sent=%v wb=%v", sent, wb)
	}
	sent, wb = fleetCarriedRepos(repos, nil)
	if len(sent) != 0 || !reflect.DeepEqual(wb, []string{"linuxmice", "gitdcy", "mobailmux", "rustopviewer"}) {
		t.Fatalf("none carried: sent=%v wb=%v", sent, wb)
	}

	// to_review with carried units
	dir := t.TempDir()
	kept := filepath.Join(dir, "devices", "server", "files")
	put := func(rel, text string) {
		p := filepath.Join(kept, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		writeText(t, p, text)
	}
	put("root/etc/systemd/system/tunnel.service", "[Service]\nExecStart=/usr/local/libexec/tunnel up\n")
	put("root/usr/local/libexec/tunnel", "#!/bin/sh\nwg-quick strip \"$CONF\" | wg setconf wgx /dev/stdin\n")
	put("root/etc/systemd/system/torrent.service", "[Service]\nExecStart=/usr/bin/qbittorrent-nox\n")
	put("root/etc/systemd/system/port.service", "[Service]\nExecStart=-/usr/local/libexec/port\n")
	put("root/usr/local/libexec/port", "natpmpc -a 1 0 udp 60\n")
	put("root/etc/systemd/system/web.service", "[Service]\nExecStart=/usr/sbin/nginx\n")
	put("home/.config/systemd/user/scan.service", "[Service]\nExecStart=/usr/bin/clamscan -r /srv\n")

	spec := fleetfile.Device{
		Name:           "server",
		SystemServices: []string{"tunnel.service", "torrent.service", "port.service", "missing.service", "nginx.service", "clamav-freshclam.service"},
		Services:       []string{"scan"},
	}
	rev := func(name, target string) fleetSetupItem {
		return fleetSetupItem{Kind: "package", Name: name, Target: target, State: "review"}
	}
	revItems := []fleetSetupItem{
		rev("wireguard-tools", "wireguard-tools"),
		rev("qbittorrent-nox", "qbittorrent-nox"),
		rev("natpmpc", "natpmpc"),
		rev("nginx", "nginx"),
		rev("clamav", "clamav"),
		rev("clamav-freshclam", "clamav-freshclam"),
	}
	gotRev := fleetToReview(dir, spec, revItems, "lmice setup confirm wireguard-tools --for arch -d server")
	wantRev := "to review, not installed until confirmed: wireguard-tools as wireguard-tools (needed by tunnel.service), qbittorrent-nox as qbittorrent-nox (needed by torrent.service), natpmpc as natpmpc (needed by port.service), nginx as nginx (needed by nginx.service), clamav as clamav (needed by scan.service), clamav-freshclam as clamav-freshclam (needed by clamav-freshclam.service); confirm them once: lmice setup confirm wireguard-tools --for arch -d server"
	if gotRev != wantRev {
		t.Fatalf("got:  %s\nwant: %s", gotRev, wantRev)
	}
	if fleetToReview(dir, spec, revItems, "") != "" {
		t.Fatal("empty command should return empty")
	}
	if line, err := fleetSetupOutcome(fleetSetupCounts{Review: 5}, nil, gotRev, ""); err != nil || !strings.HasPrefix(line, "0 added, 0 there already, 0 failed, 0 not available, 5 to review (to review, not installed until confirmed: wireguard-tools as") {
		t.Fatalf("line = %q err=%v", line, err)
	}
	confirmed := "confirmed by lmice in the official repositories: oathtool → oath-toolkit (extra, A Packager <a@example.org>)"
	if line, err := fleetSetupOutcome(fleetSetupCounts{}, nil, "", confirmed); err != nil || line != "0 added, 0 there already, 0 failed, 0 not available, 0 to review ("+confirmed+")" {
		t.Fatalf("line = %q err=%v", line, err)
	}
}

func TestFleetAnsweredAndStageAndSshPolicy(t *testing.T) {
	if !fleetAnswered("200") || !fleetAnswered("302") || !fleetAnswered("401") || fleetAnswered("000") || fleetAnswered("502") || fleetAnswered("") {
		t.Fatal("fleetAnswered failed")
	}

	dir := t.TempDir()
	repo := filepath.Join(dir, "repo", "devices", "homeserver", "linuxmice")
	os.MkdirAll(repo, 0o755)
	writeText(t, filepath.Join(repo, "https.toml"), "x = \"/home/alice/y\"\n")
	out := filepath.Join(dir, "out")
	count, skipped, err := fleetStage(filepath.Join(dir, "repo"), testFleetDevice(), "/srv/target", "sam", out, false)
	if err != nil || count != 1 || len(skipped) != 0 {
		t.Fatalf("stage: count=%d skipped=%v err=%v", count, skipped, err)
	}
	written, err := os.ReadFile(filepath.Join(out, "srv", "target", ".config", "linuxmice", "https.toml"))
	if err != nil || string(written) != "x = \"/srv/target/y\"\n" {
		t.Fatalf("written=%q err=%v", written, err)
	}

	// SSH server policy preservation when accounts differ
	sshDir := t.TempDir()
	sshRepo := filepath.Join(sshDir, "repo", "devices", "homeserver", "files", "root", "etc", "ssh")
	os.MkdirAll(filepath.Join(sshRepo, "sshd_config.d"), 0o755)
	writeText(t, filepath.Join(sshRepo, "sshd_config"), "AllowUsers alice\n")
	writeText(t, filepath.Join(sshRepo, "sshd_config.d", "10-access.conf"), "AllowUsers alice\n")
	writeText(t, filepath.Join(sshRepo, "ssh_config"), "Host *\n")
	spec := fleetfile.Device{
		Name:  "homeserver",
		Home:  "/home/alice",
		SSH:   "alice@source",
		Files: []string{"/etc/ssh"},
	}
	for _, drill := range []bool{false, true} {
		outDir := filepath.Join(sshDir, "out-"+map[bool]string{false: "false", true: "true"}[drill])
		target := filepath.Join(outDir, "etc", "ssh", "sshd_config.d", "10-access.conf")
		os.MkdirAll(filepath.Dir(target), 0o755)
		writeText(t, target, "AllowUsers bob\n")
		c, sk, err := fleetStage(filepath.Join(sshDir, "repo"), spec, "/home/alice", "bob", outDir, drill)
		if err != nil || c != 1 || !reflect.DeepEqual(sk, []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10-access.conf"}) {
			t.Fatalf("drill=%v: c=%d sk=%v err=%v", drill, c, sk, err)
		}
		if raw, _ := os.ReadFile(target); string(raw) != "AllowUsers bob\n" {
			t.Fatalf("target overwritten: %q", raw)
		}
		if _, err := os.Stat(filepath.Join(outDir, "etc", "ssh", "sshd_config")); !os.IsNotExist(err) {
			t.Fatal("sshd_config should not be installed")
		}
		if _, err := os.Stat(filepath.Join(outDir, "etc", "ssh", "ssh_config")); err != nil {
			t.Fatal("ssh_config should be installed")
		}
	}
	single := fleetfile.Device{Name: "homeserver", Files: []string{"/etc/ssh/sshd_config.d/10-access.conf"}}
	if c, sk, err := fleetStage(filepath.Join(sshDir, "repo"), single, "/srv/guest", "bob", filepath.Join(sshDir, "single"), false); err != nil || c != 0 || !reflect.DeepEqual(sk, []string{"/etc/ssh/sshd_config.d/10-access.conf"}) {
		t.Fatalf("single: c=%d sk=%v err=%v", c, sk, err)
	}
	sameDir := filepath.Join(sshDir, "same")
	if c, sk, err := fleetStage(filepath.Join(sshDir, "repo"), spec, "/home/alice", "alice", sameDir, false); err != nil || c != 3 || len(sk) != 0 {
		t.Fatalf("same: c=%d sk=%v err=%v", c, sk, err)
	}
}

func TestFleetKeptElsewhereAndKeyringsAndDeclarations(t *testing.T) {
	if fleetKeptElsewhere("/etc/ssh/sshd_config.d/99-x.conf.bak-2026-11-08") != fleetKeptHistory {
		t.Fatal("bak not history")
	}
	if fleetKeptElsewhere("/etc/systemd/system/a.service.retired-2026-11-12") != fleetKeptHistory {
		t.Fatal("retired not history")
	}
	if fleetKeptElsewhere("~/.ssh/authorized_keys") != fleetKeptKeys {
		t.Fatal("authorized_keys")
	}
	if fleetKeptElsewhere("~/Documents/github/app/.git/config") != fleetKeptClones {
		t.Fatal(".git/config")
	}
	if fleetKeptElsewhere("/etc/ufw/user.rules") != fleetKeptFirewall {
		t.Fatal("ufw")
	}
	if fleetKeptElsewhere("/etc/mbpfan.conf") != "" || fleetKeptElsewhere("~/.config/mpv/mpv.conf") != "" {
		t.Fatal("ordinary file marked kept elsewhere")
	}

	if !fleetAptKeyring("/usr/share/keyrings/vendor-archive-keyring.gpg") || !fleetAptKeyring("/etc/apt/keyrings/vendor.asc") || fleetAptKeyring("/usr/local/bin/tool.gpg") || fleetAptKeyring("/usr/share/keyrings/readme.txt") {
		t.Fatal("apt keyring check failed")
	}
	if n, u, ok := fleetUnitFile("/etc/systemd/system/fan.service"); !ok || n != "fan.service" || u {
		t.Fatalf("fan.service: %q %v %v", n, u, ok)
	}
	if n, u, ok := fleetUnitFile("~/.config/systemd/user/viewer.service"); !ok || n != "viewer.service" || !u {
		t.Fatalf("viewer.service: %q %v %v", n, u, ok)
	}
	if _, _, ok := fleetUnitFile("/etc/systemd/system/docker.service.d/x.conf"); ok {
		t.Fatal("drop-in matched unitFile")
	}
	if _, _, ok := fleetUnitFile("/etc/systemd/system/a;b.service"); ok {
		t.Fatal("shell unit matched unitFile")
	}

	// Declarations written in place and read back
	text := "[fleet]\nname = \"t\"\n\n[[device]]\nname = \"server\"\nfiles = [\n  # mine\n  \"~/.npmrc\",\n]\n\n[[device]]\nname = \"box\"\nssh = \"u@192.0.2.10\"\nservices = [\"viewer\"]\nfirewall = false\n\n[[device]]\nname = \"other\"\n"
	dec := fleetDeclared{
		Files: []string{"/etc/fan.conf", "/etc/systemd/system/fan.service"},
		NotKept: []fleetNotKeptGroup{
			{Reason: fleetKeptSecret, Paths: []string{"~/.ssh/id_ed25519"}},
			{Reason: fleetKeptFirewall, Paths: []string{"/etc/ufw/user.rules"}},
		},
		Services:       []string{"display"},
		SystemServices: []string{"fan.service"},
		Schedules:      []string{"tools"},
		Settings:       []string{"harden"},
		Dirs:           []string{"/srv/data 2775 svc:svc"},
		Firewall:       true,
		Compose:        []string{"app:~/Documents/github/app/compose.yaml"},
	}
	out, err := fleetDeclareInText(text, "box", dec, "2026-01-02")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err := fleetfile.Parse(out, nil)
	if err != nil {
		t.Fatal(err)
	}
	boxed, err := fleetFindDevice(parsed, "box")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(boxed.Schedules, []string{"tools"}) ||
		!reflect.DeepEqual(boxed.Settings, []string{"harden"}) ||
		!reflect.DeepEqual(boxed.Files, []string{"/etc/fan.conf", "/etc/systemd/system/fan.service"}) ||
		!reflect.DeepEqual(boxed.NotKept, []string{"~/.ssh/id_ed25519", "/etc/ufw/user.rules"}) ||
		!reflect.DeepEqual(boxed.Services, []string{"viewer", "display"}) ||
		!reflect.DeepEqual(boxed.SystemServices, []string{"fan.service"}) ||
		!reflect.DeepEqual(boxed.Dirs, []string{"/srv/data 2775 svc:svc"}) ||
		!reflect.DeepEqual(boxed.Compose, []string{"app:~/Documents/github/app/compose.yaml"}) ||
		!boxed.Firewall {
		t.Fatalf("boxed = %+v", boxed)
	}
	if !strings.Contains(out, "  # lmice fleet capture, 2026-01-02: "+fleetKeptSecret) || !strings.Contains(out, "  # mine\n") {
		t.Fatalf("out:\n%s", out)
	}
	again, err := fleetDeclareInText(out, "box", fleetDeclared{Files: []string{"/etc/b.conf"}}, "2026-01-03")
	if err != nil {
		t.Fatal(err)
	}
	p2, _, _ := fleetfile.Parse(again, nil)
	b2, _ := fleetFindDevice(p2, "box")
	if len(b2.Files) != 3 || b2.Files[2] != "/etc/b.conf" {
		t.Fatalf("b2.Files = %v", b2.Files)
	}
	if _, err := fleetDeclareInText(text, "missing", fleetDeclared{Files: []string{"/etc/b.conf"}}, "2026-01-03"); err == nil {
		t.Fatal("missing device accepted")
	}

	// Comments kept when fleet is in lmice.toml
	home := t.TempDir()
	rawSettings := "# lmice's settings\n[skills]\ncollections = [] # mine\n\n# The fleet\n[fleet]\nname = \"example\"\n\n[[device]]\nname = \"server\"\n# how to install it: see the vendor's page\nby_hand = [\"tool\"]\nfiles = [\n  \"~/.profile\",\n  # the web server\n  \"/etc/example/web.conf\",\n  # retired 2026-01-01: \"/etc/systemd/system/old.service\",\n  \"/etc/hosts\",\n]\nnot_kept = [\n  \"~/.ssh/id_ed25519\",\n]\ncarry = [\"tool\"]\n\n[[device]]\nname = \"laptop\"\n\n[guide]\nrules = [\"x\"]\n\n[backups]\nkeep = 3\n"
	os.MkdirAll(filepath.Join(home, ".config", "linuxmice"), 0o755)
	writeText(t, filepath.Join(home, ".config", "linuxmice", "lmice.toml"), rawSettings)
	ftBytes, _, err := config.FleetText(home, fleetfile.RecordsDir(home))
	if err != nil {
		t.Fatal(err)
	}
	ft := string(ftBytes)
	out2, err := fleetDeclareInText(ft, "server", fleetDeclared{
		NotKept: []fleetNotKeptGroup{{Reason: fleetKeptSecret, Paths: []string{"/etc/example/key"}}},
	}, "2026-01-02")
	if err != nil {
		t.Fatal(err)
	}
	wantAdded := []string{"  # lmice fleet capture, 2026-01-02: " + fleetKeptSecret, `  "/etc/example/key",`}
	var newLines []string
	oldLines := splitRustLines(ft)
	for _, l := range splitRustLines(out2) {
		if !slices.Contains(oldLines, l) {
			newLines = append(newLines, l)
		}
	}
	if !reflect.DeepEqual(newLines, wantAdded) {
		t.Fatalf("newLines = %v, want %v", newLines, wantAdded)
	}
}

func TestFleetDrillTimersSettingsAndOwnStateAndKeepWrittenHere(t *testing.T) {
	spec := fleetfile.Device{
		Name:           "homeserver",
		SystemServices: []string{"wifi.service", "energy.timer"},
		Schedules:      []string{"tools"},
		Settings:       []string{"harden", "virtual-display"},
	}
	if got := fleetDrillLeavesOffTimers(spec); got != "a drill turns on no timers (no backups, notices or renewals from the copy); a rebuild would turn on: energy.timer, lmice-tools (lmice tools schedule on)" {
		t.Fatalf("timers: %q", got)
	}
	if got := fleetDrillLeavesOffSettings(spec); got != "a drill turns on none of lmice's own settings; a rebuild would turn on: harden (lmice harden apply), virtual-display (lmice display virtual on)" {
		t.Fatalf("settings: %q", got)
	}
	if got := fleetDrillLeavesOffTimers(fleetfile.Device{}); got != "a drill turns on no timers (no backups, notices or renewals from the copy)" {
		t.Fatalf("empty timers: %q", got)
	}

	s2 := fleetfile.Device{Schedules: []string{"attention"}}
	scheds, sets := fleetOwnStateFrom("systemd\nsetting=harden\nsetting=other\n", []string{"tools", "attention"}, s2)
	if !reflect.DeepEqual(scheds, []string{"tools"}) || !reflect.DeepEqual(sets, []string{"harden"}) {
		t.Fatalf("ownState: %v %v", scheds, sets)
	}

	// Compose projects parsing
	ans := `[{"Name":"app","Status":"exited(2)","ConfigFiles":"/home/u/Documents/github/app/compose.yaml"},{"Name":"two","Status":"running(1)","ConfigFiles":"/srv/two/a.yaml,/srv/two/b.yaml"}]`
	projs := fleetComposeProjects(ans + "\n")
	if len(projs) != 2 || projs[0].Name != "app" || !reflect.DeepEqual(projs[0].Files, []string{"~/Documents/github/app/compose.yaml"}) || projs[1].Name != "two" || !reflect.DeepEqual(projs[1].Files, []string{"/srv/two/a.yaml", "/srv/two/b.yaml"}) {
		t.Fatalf("projs = %+v", projs)
	}
	if len(fleetComposeProjects("")) != 0 {
		t.Fatal("empty compose projects")
	}
	script := fleetComposeScript([]string{"app:~/Documents/github/app/compose.yaml"})
	if !strings.Contains(script, `if { [ -f "$HOME"/'Documents/github/app/compose.yaml' ] || { echo 'missing=app: ~/Documents/github/app/compose.yaml'; false; }; }; then lm_fix_images "$HOME"/'Documents/github/app/compose.yaml'; if o=$($D compose -p app -f "$HOME"/'Documents/github/app/compose.yaml' up -d`) {
		t.Fatalf("compose script:\n%s", script)
	}

	// keep_written_here preserves globals.toml
	base := t.TempDir()
	oldDir, newDir := filepath.Join(base, "old"), filepath.Join(base, "new")
	os.MkdirAll(oldDir, 0o755)
	os.MkdirAll(newDir, 0o755)
	writeText(t, filepath.Join(oldDir, "globals.toml"), "[[tool]]\n")
	writeText(t, filepath.Join(oldDir, "firewall.rules"), "old\n")
	if err := fleetKeepWrittenHere(oldDir, newDir); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(newDir, "globals.toml")); err != nil || string(raw) != "[[tool]]\n" {
		t.Fatalf("globals.toml: %q %v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(newDir, "firewall.rules")); !os.IsNotExist(err) {
		t.Fatal("firewall.rules should not be copied over")
	}
}
