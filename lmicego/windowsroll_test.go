package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// rollFleet is a controller whose fleet has a Linux device, two Windows
// PCs and a held one; the install site and the PC's answer are replaced,
// so nothing reaches a device.
func rollFleet(t *testing.T, answer func(m Machine) (string, ran, error)) (scripts *sync.Map) {
	t.Helper()
	dir := t.TempDir()
	setTestHome(t, dir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	list := `{"this_device": "here", "machines": [` +
		`{"id": "here", "kind": "device", "windows": false, "ssh": ["false"]},` +
		`{"id": "box", "kind": "device", "windows": false, "ssh": ["false"]},` +
		`{"id": "pc", "kind": "device", "windows": true, "ssh": ["false"]},` +
		`{"id": "pc2", "kind": "device", "windows": true, "ssh": ["false"]},` +
		`{"id": "tv", "kind": "device", "windows": true, "ssh": ["false"], "offline": "tv is held until 2026-12-01 (for the TV only)"}]}`
	bin := filepath.Join(dir, "bin")
	standIn(t, bin, "lmice", standInSays(list+"\n", 0))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	useFleetList(t, list)
	oldRun, oldSite := windowsRollRun, windowsRollSite
	t.Cleanup(func() { windowsRollRun, windowsRollSite = oldRun, oldSite })
	windowsRollSite = func() (siteState, error) {
		return siteState{Base: "https://controller.example.ts.net:7346/install", Version: "2026.11.16-abc1234567", Targets: []string{"linux-x86_64", "windows-x86_64"}}, nil
	}
	scripts = &sync.Map{}
	windowsRollRun = func(m Machine, this, sh, ps string, timeout time.Duration) (string, ran, error) {
		scripts.Store(m.ID, ps)
		return answer(m)
	}
	return scripts
}

// windowsInstallRun is `lmice tools install` as the Go part alone and a
// roll run it: straight to the Windows PCs (on Linux the whole lmice sends
// only -d PC there; --fleet and a Linux device are its install from the
// release, toolscmd.go).
func windowsInstallRun(args []string, out *strings.Builder) error {
	_, opts, err := cli.Parse(args)
	if err != nil {
		return err
	}
	return windowsInstall(opts, opts.Rest[1:], out)
}

const rolledOK = "Installed: C:\\Users\\alex\\AppData\\Local\\lmice\\lmice.exe (lmice 2026.11.16-abc1234567)\nlmice-update: installed 2026.11.16-abc1234567\nlmice-update: start C:\\Users\\alex\\AppData\\Local\\lmice\\lmice.exe|\nlmice-update: running lmice 2026.11.16-abc1234567\n"

// The roll's call: every native Windows PC, none of the Linux devices; the
// held one skipped with its hold and never run; the PC runs the install
// line's script with the update ending and the site's address.
func TestWindowsInstallRollsEveryWindowsPC(t *testing.T) {
	scripts := rollFleet(t, func(m Machine) (string, ran, error) {
		if m.ID == "pc2" {
			return "", ran{}, errors.New("pc2: ssh: connect to host 100.64.0.9 port 22: Connection timed out")
		}
		return rolledOK, ran{Started: true}, nil
	})
	out := &strings.Builder{}
	if err := windowsInstallRun([]string{"tools", "install", "lmice", "--fleet", "-y", "-o", "json"}, out); err != nil {
		t.Fatal(err)
	}
	var report windowsRollReport
	if err := json.Unmarshal([]byte(out.String()), &report); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got := map[string]windowsRolled{}
	for _, d := range report.Devices {
		got[d.Device] = d
	}
	if len(got) != 3 || got["pc"].State != "installed" || got["pc2"].State != "skipped" || got["tv"].State != "skipped" {
		t.Fatalf("%+v", report.Devices)
	}
	if !strings.Contains(got["tv"].Detail, "held until") || !strings.Contains(got["pc2"].Detail, "not reached") {
		t.Errorf("%+v", report.Devices)
	}
	if !strings.Contains(got["pc"].Detail, "the Start entry starts lmice.exe itself") {
		t.Errorf("pc: %s", got["pc"].Detail)
	}
	if _, ran := scripts.Load("tv"); ran {
		t.Error("the held PC was run")
	}
	ps, _ := scripts.Load("pc")
	script := ps.(string)
	if !strings.Contains(script, "$ending = 'update'") || !strings.Contains(script, "$base = 'https://controller.example.ts.net:7346/install'") || strings.Contains(script, "@LMICE_") {
		t.Error("the PC did not get the install line's script with the update ending and the site")
	}
}

// -d names one PC; a Linux device is refused (its lmice is lmice's own
// install), and -n changes nothing.
func TestWindowsInstallOnePC(t *testing.T) {
	scripts := rollFleet(t, func(m Machine) (string, ran, error) { return rolledOK, ran{Started: true}, nil })
	if err := windowsInstallRun([]string{"tools", "install", "lmice", "-d", "box", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "not a native Windows PC") {
		t.Fatalf("box: %v", err)
	}
	if err := run([]string{"tools", "install", "lmice", "-d", "pc", "-n"}, &strings.Builder{}); err != nil && !errors.Is(err, cli.ErrPlanned) {
		t.Fatal(err)
	}
	if _, ran := scripts.Load("pc"); ran {
		t.Fatal("-n ran the update")
	}
	if err := run([]string{"tools", "install", "lmice", "-d", "pc", "--version", "2026.11.01-0000000000", "-y"}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "offers lmice 2026.11.16-abc1234567") {
		t.Fatalf("another version: %v", err)
	}
	out := &strings.Builder{}
	if err := run([]string{"tools", "install", "lmice", "-d", "pc", "-y"}, out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "pc             installed") {
		t.Errorf("%q", out)
	}
}

// Smart App Control refusing the new build: reported as blocked (exit 1),
// the build kept aside, the old one running, and tried once only.
func TestWindowsInstallBlockedIsSaidOnce(t *testing.T) {
	runs := 0
	rollFleet(t, func(m Machine) (string, ran, error) {
		runs++
		return "lmice install: this build of lmice does not run on this PC (it answered: 'An Application Control policy has blocked this file'); ...\nlmice-update: blocked 2026.11.16-abc1234567\nlmice-update: running lmice 2026.11.14-be8f4b3c87\n", ran{Started: true}, nil
	})
	out := &strings.Builder{}
	err := run([]string{"tools", "install", "lmice", "-d", "pc", "-y", "-o", "json"}, out)
	var exit cli.RemoteExit
	if !errors.As(err, &exit) || exit.Code != 1 {
		t.Fatalf("exit: %v", err)
	}
	if runs != 1 {
		t.Errorf("tried %d times", runs)
	}
	var report windowsRollReport
	_ = json.Unmarshal([]byte(out.String()), &report)
	d := report.Devices[0]
	if d.State != "blocked" || d.Running != "2026.11.14-be8f4b3c87" || !strings.Contains(d.Detail, `blocked\2026.11.16-abc1234567`) || !strings.Contains(d.Detail, "stays as it was (2026.11.14-be8f4b3c87)") {
		t.Errorf("%+v", d)
	}
}

func TestParseWindowsRoll(t *testing.T) {
	const v = "2026.11.16-abc1234567"
	for _, c := range []struct{ answer, state, detail string }{
		{"lmice-update: current " + v + "\nlmice-update: start C:\\Users\\a\\AppData\\Local\\lmice\\lmice.exe|\nlmice-update: running lmice " + v, "current", "already " + v + "; the Start entry starts lmice.exe itself"},
		{"lmice-update: installed " + v + "\nlmice-update: start C:\\Users\\a\\.lmice\\lmice.exe|\nlmice-update: running lmice " + v, "installed", "the Start entry starts lmice.exe itself"},
		{"lmice install: could not read https://x/install/lmice/latest; check that this PC reaches that address", "failed", "could not read https://x/install/lmice/latest"},
		{"", "failed", "the install script gave no answer"},
		{"lmice-update: installed " + v + "\nlmice-update: start none\nlmice-update: running lmice " + v, "installed", "no Start entry"},
		{"lmice-update: installed " + v + "\nlmice-update: start C:\\Windows\\System32\\wscript.exe|x.vbs\nlmice-update: running lmice " + v, "installed", "not lmice.exe alone"},
		{"lmice-update: installed " + v + "\nlmice-update: running lmice 2026.11.14-be8f4b3c87", "failed", "answers \"2026.11.14-be8f4b3c87\""},
		// A refusal carries what the build answered when it was started.
		{"lmice-update: said An Application Control policy has blocked this file.\nlmice-update: blocked " + v + "\nlmice-update: running lmice 2026.11.14-be8f4b3c87", "blocked", `it answered "An Application Control policy has blocked this file."; Smart App Control`},
		// lmice.exe that could not be swapped is a failure with its reason,
		// never a refusal (a leftover lmice.exe.old, say).
		{"lmice install: lmice " + v + " runs here, but could not take lmice.exe's place (Cannot create a file when that file already exists.); the lmice.exe in use stays (2026.11.14-be8f4b3c87), and the next run tries again.\nlmice-update: running lmice 2026.11.14-be8f4b3c87", "failed", "could not take lmice.exe's place (Cannot create a file"},
	} {
		got := parseWindowsRoll("pc", c.answer, v)
		if got.State != c.state || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%q: %+v", c.answer, got)
		}
	}
}

// The update ending stops before health and every ending, so a roll
// changes nothing a rerun of the line would not; the products beside
// lmice.exe come first, so a build of lmice Windows refuses
// does not hold them back.
func TestInstallScriptUpdateEnding(t *testing.T) {
	ps := renderPowerShell("https://controller.example.ts.net:7346/install", "here", nil, []string{"agentdesk"}, nil, "update")
	start := strings.Index(ps, "$look.Phase = 'START MENU ENTRY'")
	stop := strings.Index(ps, "if ($update) {\n      # What the Start entry starts")
	health := strings.Index(ps, "UNIT SELF-CHECK")
	if start < 0 || stop < start || health < stop || !strings.Contains(ps[stop:health], "return") {
		t.Fatal("the update ending does not return between the Start entry and health")
	}
	early := strings.Index(ps, "foreach ($p in $picked) { $null = Add-Product $p }")
	lmice := strings.Index(ps, `if ((Test-Path $exe) -and (Get-Said $exe) -eq "lmice $version") {`)
	if early < 0 || lmice < early {
		t.Error("an update does not bring the products before lmice itself")
	}
	if !strings.Contains(ps, "$want += @(Get-ChildItem -Path (Join-Path $env:USERPROFILE '.lmice\\products'), (Join-Path $env:LOCALAPPDATA 'lmice\\products') -Directory") || !strings.Contains(ps, "$want += $offer") {
		t.Error("an update does not bring the products installed here and those the roll names")
	}
}

// The swap of lmice.exe clears an lmice.exe.old an earlier update left
// (deleted, or renamed while it runs) before it moves the running one aside,
// and a swap that fails is said as such, not as a refusal, in both places
// that install a build (a leftover lmice.exe.old once made every update
// on a PC fail, reported as Smart App Control).
func TestInstallScriptSwapClearsOldAndSaysWhy(t *testing.T) {
	ps := renderPowerShell("https://controller.example.ts.net:7346/install", "here", nil, nil, nil, "update")
	clear := strings.Index(ps, `Get-ChildItem -LiteralPath $dir -Filter 'lmice.exe.old*'`)
	rename := strings.Index(ps, `Rename-Item -LiteralPath "$exe.old" "lmice.exe.old-$(Get-Random)"`)
	move := strings.Index(ps, `Move-Item -Force $exe "$exe.old" -ErrorAction Stop`)
	if clear < 0 || rename < clear || move < rename {
		t.Fatal("the swap does not clear a leftover lmice.exe.old before moving lmice.exe aside")
	}
	if strings.Count(ps, "} elseif ($swap.Error) {") != 2 {
		t.Error("a failed swap is not told apart from a refusal where a build is installed")
	}
	if !strings.Contains(ps, `Write-Host "lmice-update: said $($swap.Said)"`) || !strings.Contains(ps, `Write-Host "lmice-update: said $said"`) {
		t.Error("a refusal does not pass on what the build answered")
	}
}

// A build kept aside before is tried once the newest is refused: when it
// runs now it is installed; the report is one line, whatever the order of
// the lines.
func TestParseWindowsRollKeptAside(t *testing.T) {
	const v, old = "2026.11.16-bbbbbbbbbb", "2026.11.16-aaaaaaaaaa"
	start := "lmice-update: start C:\\Users\\a\\AppData\\Local\\lmice\\lmice.exe|\n"
	for _, c := range []struct{ answer, state, version, detail string }{
		{"lmice-update: aside-installed " + old + " 2026-11-16 10:51\nlmice-update: blocked " + v + "\n" + start + "lmice-update: running lmice " + old,
			"installed", old, "installed " + old + " (kept aside since 2026-11-16 10:51); the newest " + v + " blocked, kept aside; the Start entry starts lmice.exe itself"},
		{"lmice-update: aside-installed " + old + " 2026-11-16 10:51\nlmice-update: installed " + v + "\n" + start + "lmice-update: running lmice " + v,
			"installed", v, "first " + old + " (kept aside since 2026-11-16 10:51), which ran"},
		{"lmice-update: aside-blocked " + old + " 2026-11-16 10:51\nlmice-update: blocked " + v + "\nlmice-update: running lmice 2026.11.14-be8f4b3c87",
			"blocked", v, "the newest " + v + " blocked, kept aside; still refused: " + old + " (kept aside since 2026-11-16 10:51); the lmice.exe in use stays as it was (2026.11.14-be8f4b3c87)"},
		{"lmice-update: aside-installed " + old + " 2026-11-16 10:51\nlmice-update: blocked " + v + "\n" + start + "lmice-update: running lmice 2026.11.14-be8f4b3c87",
			"failed", old, "after installing " + old},
		// The order install.ps1 says them in: the newest
		// refused first, then the build kept aside that runs now.
		{"lmice-update: blocked " + v + "\nlmice-update: aside-installed " + old + " 2026-11-16 10:51\n" + start + "lmice-update: running lmice " + old,
			"installed", old, "installed " + old + " (kept aside since 2026-11-16 10:51); the newest " + v + " blocked, kept aside; the Start entry starts lmice.exe itself"},
		// Two kept aside: the one waiting longest runs now, the newer is
		// still refused, and the site's newest is blocked.
		{"lmice-update: aside-installed " + old + " 2026-11-16 11:09\nlmice-update: aside-blocked 2026.11.16-cccccccccc 2026-11-16 14:00\nlmice-update: blocked " + v + "\n" + start + "lmice-update: running lmice " + old,
			"installed", old, "installed " + old + " (kept aside since 2026-11-16 11:09); still refused: 2026.11.16-cccccccccc (kept aside since 2026-11-16 14:00); the newest " + v + " blocked, kept aside"},
	} {
		got := parseWindowsRoll("pc", c.answer, v)
		if got.State != c.state || got.Version != c.version || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%q:\n%+v", c.answer, got)
		}
	}
}

// In every ending the site's newest is downloaded and tried first, and a
// build kept aside only once Windows refused the newest (a roll once
// tried a refused build kept aside before the newest, which ran, and Windows
// showed one more block notice); a newest blocked does not stop the rest
// (PATH, the Settings entry, the Start entry) for a kept-aside build that
// runs.
func TestInstallScriptTriesTheNewestFirst(t *testing.T) {
	for _, ending := range []string{"", "solo", "reach", "update"} {
		ps := renderPowerShell("https://controller.example.ts.net:7346/install", "here", nil, nil, nil, ending)
		download := strings.Index(ps, "Get-Build 'lmice' $version")
		refused := strings.Index(ps, `if ($said -ne "lmice $version") {`)
		aside := strings.Index(ps, "Install-Lmice $kept.FullName")
		blocked := strings.Index(ps, "if (-not $asideIn) {")
		start := strings.Index(ps, "$look.Phase = 'START MENU ENTRY'")
		if download < 0 || refused < download || aside < refused || blocked < aside || start < blocked || strings.Count(ps, "Install-Lmice $kept.FullName") != 1 {
			t.Errorf("ending %q: a build kept aside is tried before the newest is refused", ending)
		}
	}
	// A new block keeps the build waiting longest beside it and the time of
	// its first refusal (replacing it would restart Smart App Control's
	// clock at every roll).
	ps := renderPowerShell("https://controller.example.ts.net:7346/install", "here", nil, nil, nil, "update")
	if strings.Contains(ps, "Get-ChildItem $blocked -Directory -ErrorAction SilentlyContinue | Remove-Item") ||
		!strings.Contains(ps, "Sort-Object { Get-Since $_ }, Name | Select-Object -First 1") ||
		!strings.Contains(ps, "if (-not (Test-Path (Join-Path $place 'lmice.exe'))) {") {
		t.Error("a block clears the build waiting longest, or restarts its time")
	}
}

// A Windows PC's health names the build kept aside there, for Attention.
func TestHealthReadsTheBuildKeptAside(t *testing.T) {
	r := parseHealth("lmice=2026.11.14-be8f4b3c87\r\nlmice_kept_aside=2026.11.16-d914c72ddf|2026-11-16 10:51\r\n")
	if r.LmiceKeptAside != "2026.11.16-d914c72ddf|2026-11-16 10:51" {
		t.Errorf("%q", r.LmiceKeptAside)
	}
	if !strings.Contains(healthWindowsProbe, "lmice_kept_aside=") {
		t.Error("the Windows health probe does not say what is kept aside")
	}
}

// A script that cannot go on stdin is never sent; the roll names why
// (never only "the install script gave no answer").
func TestRollWindowsPCSaysWhyAScriptIsNotSent(t *testing.T) {
	old := windowsRollRun
	defer func() { windowsRollRun = old }()
	windowsRollRun = func(Machine, string, string, string, time.Duration) (string, ran, error) {
		t.Fatal("the PC was reached with a script stdin cannot carry")
		return "", ran{}, nil
	}
	got := rollWindowsPC(Machine{ID: "pc", Windows: true, Kind: "device"}, "hub", "$x = @'\none\n\ntwo\n'@\n", "2026.11.21-abc1234567")
	if got.State != "failed" || !strings.Contains(got.Detail, "blank line inside a here-string") || !strings.Contains(got.Detail, "stays as it was") {
		t.Fatalf("%+v", got)
	}
}

// A manual Attention run must not compare the previous Windows build
// against the new controller for the rest of the batch cache lifetime.
func TestRollDropsOnlyTheUpdatedPCsBatch(t *testing.T) {
	rollFleet(t, func(m Machine) (string, ran, error) {
		if m.ID == "offline" {
			return "", ran{}, errors.New("offline")
		}
		return rolledOK, ran{Started: true}, nil
	})
	kept := attentionHome(batchKeptDir)
	if err := os.MkdirAll(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	files := func(m Machine) []string {
		paths := []string{batchUnreachedPath(kept, m.ID)}
		for _, k := range batchKeys(m, "here") {
			paths = append(paths, filepath.Join(kept, k+".json"))
		}
		return paths
	}
	pc := Machine{ID: "pc", Kind: "device", Windows: true}
	other := Machine{ID: "offline", Kind: "device", Windows: true}
	for _, m := range []Machine{pc, other} {
		for _, path := range files(m) {
			writeText(t, path, "{}")
		}
	}
	for _, m := range []Machine{pc, other} {
		got := rollWindowsPC(m, "here", "update", "2026.11.16-abc1234567")
		if (got.State == "installed") != (m.ID == pc.ID) {
			t.Fatalf("unexpected roll: %+v", got)
		}
		for _, path := range files(m) {
			_, err := os.Stat(path)
			if m.ID == pc.ID && !os.IsNotExist(err) || m.ID != pc.ID && err != nil {
				t.Errorf("%s after %s: %v", path, got.State, err)
			}
		}
	}
}
