package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// movedDeviceFleet is a fleet folder for an old device "oldbox" as a capture
// leaves it: its fleet file entry, setup file, global tools, kept
// programs and unit files. fleet is added to [fleet].
func movedDeviceFleet(t *testing.T, fleetLines, entry string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LMICE_COMPONENTS", filepath.Join("..", "components"))
	fleet := filepath.Join(home, "fleet")
	t.Setenv("LMICE_FLEET", fleet)
	writeAt(t, filepath.Join(fleet, "test.toml"), "[fleet]\nname = \"test\"\n"+fleetLines+"\n[[device]]\nname = \"oldbox\"\nhome = \"/home/u\"\n"+entry)
	box := filepath.Join(fleet, "devices", "oldbox")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), `device = "oldbox"
system = "debian"
packages = ["jq"]
languages = ["go", "ruby"]
runtimes = ["bun@1.3.0", "ruby@3.4.8"]

[repos]
"public-app" = "https://forge.example/me/public-app.git"
"private-app" = "https://forge.example/me/private-app.git"
"scratch" = "https://forge.example/me/scratch.git"

[downloaded."vendor-deb"]
version = "1.0"
source = "https://vendor.example"
url = "https://vendor.example/vendor-deb_1.0_amd64.deb"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[downloaded."old-build"]
version = "0.1.0"
source = ""

[downloaded."agent-cli"]
version = "2026.1"
source = "https://agent.example"
bin = "agent-cli"

[downloaded."checked-cli"]
version = "1"
url = "https://tools.example/checked-cli.tar.gz"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
bin = "checked-cli"
`)
	writeAt(t, filepath.Join(box, "globals.toml"), "[[tool]]\nkind = \"npm\"\nname = \"@acme/coder\"\nversion = \"1.0.0\"\nbins = [\"coder\"]\n\n[[tool]]\nkind = \"npm\"\nname = \"served\"\nversion = \"2.0.0\"\nbins = [\"served\"]\n")
	writeAt(t, filepath.Join(box, "files", "home", ".local", "bin", "my-script"), "#!/bin/sh\n")
	writeAt(t, filepath.Join(box, "files", "root", "usr", "local", "sbin", "net-watch"), "#!/bin/sh\n")
	// The units the capture kept: what they run is the job's.
	writeAt(t, filepath.Join(box, "files", "home", ".config", "systemd", "user", "shop.service"), "[Service]\nWorkingDirectory=%h/Documents/github/private-app\nExecStart=%h/.local/bin/served --port 80\nExecStartPre=-/usr/bin/env bun run migrate.ts\n")
	writeAt(t, filepath.Join(box, "files", "root", "etc", "systemd", "system", "watch.service"), "[Service]\nExecStart=\"/home/u/.local/bin/agent-cli\" watch\nExecStartPost=/usr/local/bin/needed-tool --once\n")
	return box
}

const moveEntry = `settings = ["harden"]
schedules = ["tools"]
system_services = ["net-watch.service", "health.timer", "watch.service"]
services = ["audio-keepalive", "shop"]
compose = ["shop:~/Documents/github/compose-app/compose.yaml", "gatus:~/.local/share/gatus/compose.yaml"]
by_hand = ["hand-tool", "/usr/local/bin/vendor-thing"]
carry = ["flutter", "coder"]
`

// What only the old device has is sorted as a move's verdict (ADR 0139,
// 0142): kernel and firmware packages, git, declared timers and lmice's own
// settings are no miss; the job (packages, Flatpaks, services, declared
// compose projects, kept and lmice's own programs, and what a captured
// unit or compose file needs) is lmice's to bring, a miss its bug; the
// workbench (runtimes, global tools, programs from their own installers,
// apps, checkouts nothing needs) is listed and never fails the move; what
// the job needs and nothing brings back is unknown and fails it.
func TestAMoveCarriesTheJobNotTheWorkbench(t *testing.T) {
	movedDeviceFleet(t, "", moveEntry)
	old := parseInventory("oldbox", strings.Join([]string{
		"packages=jq|1", "packages=git|1", "packages=linux-firmware-intel-graphics|1", "packages=linux-image-7.0.0-28-generic|1",
		"packages=firmware-b43-installer|1", "packages=vendor-deb|1.0", "packages=old-build|0.1.0", "packages=htop|3",
		"apps=flatpak:org.example.Viewer|1", "apps=snap:odd|1",
		"services=system:lmice-harden.service|", "services=system:health.timer|", "services=user:lmice-tools.timer|",
		"services=system:net-watch.service|", "services=user:audio-keepalive.service|", "services=system:mystery.service|",
		"containers=shop-web-1|shop-web", "containers=gatus|gatus", "containers=loose|nginx",
		"programs=agent-cli|", "programs=checked-cli|", "programs=hand-tool|", "programs=/usr/local/bin/vendor-thing|",
		"programs=coder|", "programs=served|", "programs=my-script|", "programs=/usr/local/sbin/net-watch|", "programs=2to3-3.11|",
		"programs=lmice|248c107185", "programs=lmice-go|", "programs=flutter|", "programs=/usr/local/bin/odd|", "programs=/usr/local/bin/needed-tool|",
		"repos=public-app|abc", "repos=private-app|def", "repos=compose-app|1", "repos=scratch|123", "repos=shared|1",
		"runtimes=node (version manager)|24.1.0", "runtimes=bun @~/.bun|1.3.0", "runtimes=go @/usr/local/go|1.26", "runtimes=electron @/opt/Chat|40", "runtimes=node|24.1.0",
		"runtimes=chromium @~/.cache/ms-playwright/chromium-1/chrome-linux64|150",
	}, "\n"))
	// The new device has jq and one repository, as a rebuild left it.
	newer := parseInventory("newbox", "packages=jq|1\nrepos=shared|1\nruntimes=node|24.1.0\n")
	c := compareInventoriesFor(old, newer, loadMoveContext("oldbox"))
	byCategory := map[string]CategoryDiff{}
	for _, d := range c.Categories {
		byCategory[d.Category] = d
	}
	check := func(category, group string, got, want []string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s %s: %q, want %q", category, group, got, want)
		}
	}
	p := byCategory["packages"]
	check("packages", "lmice", p.LmiceMiss, []string{"htop", "vendor-deb"})
	check("packages", "by hand", p.ByHand, []string{"old-build"})
	check("packages", "unknown", p.Unknown, []string{})
	if p.NotAMiss != 4 || p.ACount != 4 || p.Both != 1 || len(p.LeftOut) != 4 || !strings.Contains(strings.Join(p.LeftOut, "\n"), "oldbox: git: lmice needs it") {
		t.Errorf("packages: %+v", p)
	}
	// A Flatpak is the job's; any other app is the workbench.
	check("apps", "lmice", byCategory["apps"].LmiceMiss, []string{"flatpak:org.example.Viewer"})
	check("apps", "workbench", byCategory["apps"].Workbench, []string{"snap:odd"})
	check("apps", "unknown", byCategory["apps"].Unknown, []string{})
	s := byCategory["services"]
	// A unit no entry declares is a package's own: a capture declares
	// those put there by hand.
	check("services", "lmice", s.LmiceMiss, []string{"system:mystery.service", "system:net-watch.service", "user:audio-keepalive.service"})
	if s.NotAMiss != 3 {
		t.Errorf("services: %+v", s)
	}
	// A declared project's container is carried, named PROJECT-... or
	// the project's own name; one no entry declares is unknown.
	check("containers", "lmice", byCategory["containers"].LmiceMiss, []string{"gatus", "shop-web-1"})
	check("containers", "unknown", byCategory["containers"].Unknown, []string{"loose"})
	g := byCategory["programs"]
	// served: a global tool a unit runs; coder: one carry names;
	// checked-cli: a download no unit runs, the workbench; agent-cli: a
	// download a unit runs with no checkable source, by hand;
	// needed-tool: a unit runs it and nothing brings it back.
	check("programs", "lmice", g.LmiceMiss, []string{"/usr/local/sbin/net-watch", "coder", "lmice", "lmice-go", "my-script", "served"})
	check("programs", "by hand", g.ByHand, []string{"/usr/local/bin/vendor-thing", "agent-cli", "hand-tool"})
	check("programs", "workbench", g.Workbench, []string{"/usr/local/bin/odd", "2to3-3.11", "checked-cli"})
	check("programs", "unknown", g.Unknown, []string{"/usr/local/bin/needed-tool", "flutter"})
	r := byCategory["repos"]
	// private-app: a unit's WorkingDirectory; compose-app: holds a
	// declared compose file but no remote is recorded for it.
	check("repos", "after sign-in", r.AfterSignIn, []string{"private-app"})
	check("repos", "workbench", r.Workbench, []string{"public-app", "scratch"})
	check("repos", "unknown", r.Unknown, []string{"compose-app"})
	rt := byCategory["runtimes"]
	// bun: a unit runs it; node: it installs served, a global tool a
	// unit runs; the rest is the workbench.
	check("runtimes", "lmice", rt.LmiceMiss, []string{"node (version manager)"})
	check("runtimes", "workbench", rt.Workbench, []string{"electron @/opt/Chat", "go @/usr/local/go"})
	check("runtimes", "unknown", rt.Unknown, []string{"bun @~/.bun"})
	if rt.NotAMiss != 1 {
		t.Errorf("runtimes: %+v", rt)
	}
	m := c.Move
	if m.Passes || m.LmiceMisses != 15 || m.Unknown != 5 || m.ByHand != 4 || m.AfterSignIn != 1 || m.Workbench != 8 || m.NotAMiss != 8 {
		t.Errorf("%+v", m)
	}
	text := textInventoryComparison(c)
	for _, want := range []string{
		"workbench no miss unknown",
		"  by hand (programs, 3): /usr/local/bin/vendor-thing, agent-cli, hand-tool",
		"  after sign-in (repos, 1): private-app",
		"  not carried (workbench) (repos, 2): public-app, scratch",
		"  unknown (programs, 2): /usr/local/bin/needed-tool, flutter",
		"  move: the move from oldbox to newbox fails: 15 lmice miss(es), 5 unknown; 4 by hand, 1 after sign-in, 8 not carried (workbench), 8 not a miss. Secrets and keys",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q not in\n%s", want, text)
		}
	}
	// The JSON adds its fields and keeps the old ones.
	raw, _ := json.Marshal(c)
	var back map[string]any
	json.Unmarshal(raw, &back)
	if back["move"].(map[string]any)["passes"] != false || back["move"].(map[string]any)["workbench"] != float64(8) || back["categories"].([]any)[0].(map[string]any)["only_a"] == nil {
		t.Errorf("%s", raw)
	}
}

// The workbench never fails a move: a device whose only gaps are
// runtimes, global tools, programs from their own installers and checkouts
// nothing needs passes (before ADR 0142 each was an lmice miss or unknown
// that failed it).
func TestTheWorkbenchNeverFailsAMove(t *testing.T) {
	movedDeviceFleet(t, "", "")
	old := parseInventory("oldbox", "packages=git|1\nprograms=coder|\nprograms=flutter|\nprograms=deno|\nrepos=scratch|1\nrepos=public-app|1\nruntimes=go @/usr/local/go|1.26\nruntimes=ruby (version manager)|3.4.8\napps=snap:odd|1\n")
	c := compareInventoriesFor(old, parseInventory("newbox", "packages=extra|1\n"), loadMoveContext("oldbox"))
	if !c.Move.Passes || c.Move.Workbench != 8 || c.Move.LmiceMisses != 0 || c.Move.Unknown != 0 || !strings.Contains(c.Move.Detail, "passes; 0 by hand, 0 after sign-in, 8 not carried (workbench), 1 not a miss") {
		t.Fatalf("%+v", c.Move)
	}
}

// A unit's program and folders are the job's, from the units the capture
// kept, written with %h, the entry's home or quoted; env's program counts
// as the one it starts.
func TestWhatAUnitRunsIsCarried(t *testing.T) {
	movedDeviceFleet(t, "", moveEntry)
	ctx := loadMoveContext("oldbox")
	for _, c := range []struct {
		category, name string
		carried        bool
	}{
		{"programs", "served", true},
		{"programs", "agent-cli", true},
		{"programs", "/usr/local/bin/needed-tool", true},
		{"programs", "checked-cli", false},
		{"programs", "coder", true},
		{"repos", "private-app", true},
		{"repos", "compose-app", true},
		{"repos", "scratch", false},
		{"runtimes", "bun @~/.bun", true},
		{"runtimes", "bun", true},
		{"runtimes", "ruby (version manager)", false},
	} {
		if got := ctx.carried(c.category, c.name); got != c.carried {
			t.Errorf("%s %s carried: %v, want %v", c.category, c.name, got, c.carried)
		}
	}
	if !ctx.runs["served"] || !ctx.runs["bun"] || ctx.runs["env"] {
		t.Errorf("runs %v", ctx.runs)
	}
}

// The release host carries its release checkouts ([fleet] checkouts) and
// the toolchains its release builds use; another device does not.
func TestTheReleaseHostCarriesItsBuilds(t *testing.T) {
	inv := parseInventory("oldbox", "repos=public-app|1\nruntimes=go @/usr/local/go|1.26\nruntimes=rustc|1.90\nprograms=cargo|\nprograms=go|\n")
	movedDeviceFleet(t, "release_host = \"oldbox\"\ncheckouts = \"public-app, other\"\n", "")
	u := unknownItems(inv, loadMoveContext("oldbox"))
	// go unpacked in /usr/local/go has no way back: carried, so unknown.
	if u.Count != 1 || !slices.Equal(u.Unknown["runtimes"], []string{"go @/usr/local/go"}) || u.WorkbenchCount != 0 {
		t.Fatalf("release host: %+v", u)
	}
	movedDeviceFleet(t, "release_host = \"elsewhere\"\ncheckouts = \"public-app\"\n", "")
	if u := unknownItems(inv, loadMoveContext("oldbox")); u.Count != 0 || u.WorkbenchCount != 5 {
		t.Fatalf("another device: %+v", u)
	}
}

// A cargo subcommand built by hand from a checkout is no part of Rust,
// even on the release host whose builds carry Rust: it is the workbench,
// never lmice's miss. rustup's own cargo-NAME programs come with Rust.
func TestAHandBuiltCargoSubcommandIsTheWorkbench(t *testing.T) {
	movedDeviceFleet(t, "release_host = \"oldbox\"\n", moveEntry)
	ctx := loadMoveContext("oldbox")
	c := compareInventoriesFor(
		parseInventory("oldbox", "programs=cargo|\nprograms=cargo-clippy|\nprograms=cargo-fmt|\nprograms=rustdoc|\nprograms=cargo-sometool|\nprograms=rustyhelper|\n"),
		parseInventory("newbox", "programs=cargo|\n"),
		ctx,
	)
	if c.Move.LmiceMisses != 3 || c.Move.Workbench != 2 {
		t.Fatalf("%+v", c.Move)
	}
	for name, want := range map[string]string{"cargo-sometool": groupWorkbench, "rustyhelper": groupWorkbench, "cargo-fmt": groupLmice, "rustdoc": groupLmice} {
		if got := ctx.moveGroup("programs", name, ""); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// A global tool that needs its own install script is left out of a move
// (deps globals apply: by-hand), so its link missing on the new device is
// by hand, never an lmice miss that fails the move, once the job needs it.
func TestAToolThatNeedsItsInstallScriptIsByHandInAMove(t *testing.T) {
	movedDeviceFleet(t, "", moveEntry)
	writeAt(t, globalsFile("oldbox"), "[[tool]]\nkind = \"npm\"\nname = \"coder-ai\"\nversion = \"1.0.0\"\nprefix = \".local/agent-tools/coder\"\nbins = [\"coder\"]\ninstall_script = true\n")
	c := compareInventoriesFor(parseInventory("oldbox", "programs=coder|\n"), parseInventory("newbox", ""), loadMoveContext("oldbox"))
	if !c.Move.Passes || c.Move.ByHand != 1 || c.Move.LmiceMisses != 0 {
		t.Fatalf("%+v", c.Move)
	}
}

// inventory unknown names what the job needs in no group, from the same
// sorting, so the by_hand list is complete before the machine is wiped;
// the workbench is listed apart and is never unknown.
func TestUnknownItemsAreWhatNoGroupTakes(t *testing.T) {
	movedDeviceFleet(t, "", moveEntry)
	r := parseInventory("oldbox", "packages=htop|3\npackages=linux-firmware-misc|1\nprograms=hand-tool|\nprograms=flutter|\nprograms=zed|\nservices=system:mystery.service|\nservices=system:health.timer|\nrepos=private-app|1\nrepos=scratch|1\nruntimes=chromium @~/.cache/ms-playwright/chromium-1/chrome-linux64|150\n")
	u := unknownItems(r, loadMoveContext("oldbox"))
	if u.Count != 1 || !slices.Equal(u.Unknown["programs"], []string{"flutter"}) || u.Unknown["repos"] != nil || u.WorkbenchCount != 2 || !slices.Equal(u.Workbench["programs"], []string{"zed"}) || !slices.Equal(u.Workbench["repos"], []string{"scratch"}) {
		t.Fatalf("%+v", u)
	}
	text := textUnknown(u)
	if !strings.HasPrefix(text, "1 item(s) oldbox's job needs that lmice does not reinstall") || !strings.Contains(text, "\n  programs    flutter\nnot carried (workbench):\n  programs    zed\n  repos       scratch") {
		t.Fatalf("%q", text)
	}
	// A device with no fleet file entry says so.
	if u := unknownItems(parseInventory("stranger", "containers=x|y\n"), loadMoveContext("stranger")); u.Count != 1 || !strings.HasSuffix(u.Detail, "stranger has no entry in the fleet file") {
		t.Fatalf("%+v", u)
	}
	if _, _, _, err := inventoryArgs([]string{"unknown"}); err == nil {
		t.Fatal("unknown without a device was taken")
	}
	if verb, a, _, err := inventoryArgs([]string{"unknown", "oldbox"}); err != nil || verb != "unknown" || a != "oldbox" {
		t.Fatal(verb, a, err)
	}
	if verb, a, _, err := inventoryArgs([]string{"carried", "oldbox"}); err != nil || verb != "carried" || a != "oldbox" {
		t.Fatal(verb, a, err)
	}
	if _, _, _, err := inventoryArgs([]string{"carried", "a/b"}); err == nil {
		t.Fatal("carried took a path")
	}
}

// inventory carried sorts the setup file's workbench parts for a rebuild:
// a language or runtime a unit runs (bun) or carry names, a checkout a
// unit uses, a downloaded program a unit runs; the rest is left out, its
// mise defaults with it.
func TestASetupsWorkbenchIsLeftOutOfAMove(t *testing.T) {
	movedDeviceFleet(t, "", moveEntry)
	r := carriedSetup("oldbox", loadMoveContext("oldbox"))
	ref := func(items []SetupItemRef) []string {
		var out []string
		for _, it := range items {
			out = append(out, it.Kind+" "+it.Name)
		}
		return out
	}
	if want := []string{"program mise", "runtime bun@1.3.0", "default bun", "repo private-app", "program agent-cli"}; !slices.Equal(ref(r.Carried), want) {
		t.Errorf("carried %q, want %q", ref(r.Carried), want)
	}
	if want := []string{"language go", "language ruby", "runtime ruby@3.4.8", "default ruby", "repo public-app", "repo scratch", "program checked-cli"}; !slices.Equal(ref(r.Workbench), want) {
		t.Errorf("workbench %q, want %q", ref(r.Workbench), want)
	}
	// carry brings a language and its runtimes.
	movedDeviceFleet(t, "", "carry = [\"ruby\"]\n")
	r = carriedSetup("oldbox", loadMoveContext("oldbox"))
	if got := ref(r.Carried); !slices.Contains(got, "language ruby") || !slices.Contains(got, "runtime ruby@3.4.8") || !slices.Contains(got, "default ruby") {
		t.Errorf("carry ruby: %q", got)
	}
	if !strings.HasPrefix(textCarried(r), "a move to oldbox's role installs 8 of") {
		t.Errorf("%q", textCarried(r))
	}
}

// deps globals apply (a rebuild's global tools step) installs only the
// tools a move carries: one a unit runs or carry names; the rest is
// marked workbench and never checked or installed.
func TestAMoveInstallsOnlyTheCarriedGlobalTools(t *testing.T) {
	movedDeviceFleet(t, "", moveEntry)
	tools, err := readGlobalsFile(globalsFile("oldbox"))
	if err != nil {
		t.Fatal(err)
	}
	tools = append(tools, GlobalTool{Kind: "npm", Name: "idle", Version: "1", Bins: []string{"idle"}}, GlobalTool{Kind: "pipx", Name: "notes", Version: "3"})
	globalsWorkbench(tools, loadMoveContext("oldbox"))
	var states []string
	for _, g := range tools {
		states = append(states, g.Name+":"+g.State)
	}
	if want := []string{"@acme/coder:", "served:", "idle:workbench", "notes:workbench"}; !slices.Equal(states, want) {
		t.Fatalf("%q, want %q", states, want)
	}
	if !strings.Contains(tools[2].Detail, `carry = ["idle"]`) {
		t.Errorf("%q", tools[2].Detail)
	}
}

// A carried uv tool saved with no links (a list saved before they were
// read) is its program of its own name, brought back by deps globals
// apply, never unknown; and the move carries what installs it: uv, the
// setup file's mise runtime, so a rebuild's setup step installs uv
// before deps globals apply runs uv tool install.
func TestACarriedGlobalToolCarriesItsInstaller(t *testing.T) {
	box := movedDeviceFleet(t, "", "carry = [\"yt-dlp\"]\n")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), "device = \"oldbox\"\nsystem = \"debian\"\nlanguages = [\"python\"]\nruntimes = [\"python@3.13.1\", \"uv@0.13.4\"]\n")
	writeAt(t, globalsFile("oldbox"), "[[tool]]\nkind = \"uv\"\nname = \"yt-dlp\"\nversion = \"2026.10.26\"\n\n[[tool]]\nkind = \"pipx\"\nname = \"notes\"\nversion = \"3\"\n")
	ctx := loadMoveContext("oldbox")
	u := unknownItems(parseInventory("oldbox", "programs=yt-dlp|\nprograms=uv|\nprograms=notes|\nprograms=pipx|\n"), ctx)
	if u.Count != 0 || !slices.Equal(u.Workbench["programs"], []string{"notes", "pipx"}) {
		t.Fatalf("%+v", u)
	}
	c := compareInventoriesFor(parseInventory("oldbox", "programs=yt-dlp|\nprograms=uv|\n"), parseInventory("newbox", ""), ctx)
	for _, d := range c.Categories {
		if d.Category == "programs" && !slices.Equal(d.LmiceMiss, []string{"uv", "yt-dlp"}) {
			t.Fatalf("programs: %+v", d)
		}
	}
	r := carriedSetup("oldbox", ctx)
	var carried []string
	for _, it := range r.Carried {
		carried = append(carried, it.Kind+" "+it.Name)
	}
	if want := []string{"program mise", "runtime uv@0.13.4", "default uv"}; !slices.Equal(carried, want) {
		t.Errorf("carried %q, want %q", carried, want)
	}
	tools, _ := readGlobalsFile(globalsFile("oldbox"))
	globalsWorkbench(tools, ctx)
	if tools[0].State != "" || tools[1].State != "workbench" {
		t.Errorf("%+v", tools)
	}
	// Not carried, the tool leaves uv in the workbench.
	box = movedDeviceFleet(t, "", "")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), "device = \"oldbox\"\nsystem = \"debian\"\nruntimes = [\"uv@0.13.4\"]\n")
	writeAt(t, globalsFile("oldbox"), "[[tool]]\nkind = \"uv\"\nname = \"yt-dlp\"\n")
	if r := carriedSetup("oldbox", loadMoveContext("oldbox")); len(r.Carried) != 0 {
		t.Errorf("%+v", r.Carried)
	}
}

// mise installs the setup file's runtimes: when a move carries one, it
// carries mise too (a fresh machine has none, and every mise version and
// the uv tools after it would fail), counted as lmice's in the move check
// and named first by inventory carried. With nothing of mise's carried,
// mise is the workbench; a setup file that downloads mise itself stands
// for it.
func TestAMoveCarriesMiseWithWhatItInstalls(t *testing.T) {
	box := movedDeviceFleet(t, "", "carry = [\"yt-dlp\"]\n")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), "device = \"oldbox\"\nsystem = \"arch\"\nruntimes = [\"uv@0.13.4\", \"ruby@3.4.8\"]\n")
	writeAt(t, globalsFile("oldbox"), "[[tool]]\nkind = \"uv\"\nname = \"yt-dlp\"\nversion = \"2026.10.26\"\n")
	ctx := loadMoveContext("oldbox")
	old := parseInventory("oldbox", "programs=mise|\nprograms=uv|\nprograms=yt-dlp|\n")
	if u := unknownItems(old, ctx); u.Count != 0 || len(u.Workbench["programs"]) != 0 {
		t.Fatalf("mise is the job's: %+v", u)
	}
	c := compareInventoriesFor(old, parseInventory("newbox", ""), ctx)
	for _, d := range c.Categories {
		if d.Category == "programs" && !slices.Equal(d.LmiceMiss, []string{"mise", "uv", "yt-dlp"}) {
			t.Fatalf("programs: %+v", d)
		}
	}
	r := carriedSetup("oldbox", ctx)
	if len(r.Carried) == 0 || r.Carried[0] != (SetupItemRef{"program", "mise"}) {
		t.Fatalf("carried %+v", r.Carried)
	}
	if !strings.Contains(textCarried(r), "carried: program mise, runtime uv@0.13.4") {
		t.Errorf("%q", textCarried(r))
	}

	// Nothing of mise's carried: mise is the workbench, never installed.
	box = movedDeviceFleet(t, "", "")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), "device = \"oldbox\"\nsystem = \"arch\"\nruntimes = [\"ruby@3.4.8\"]\n")
	ctx = loadMoveContext("oldbox")
	if u := unknownItems(parseInventory("oldbox", "programs=mise|\n"), ctx); !slices.Equal(u.Workbench["programs"], []string{"mise"}) {
		t.Errorf("%+v", u)
	}
	if r := carriedSetup("oldbox", ctx); len(r.Carried) != 0 || r.Workbench[0] != (SetupItemRef{"program", "mise"}) {
		t.Errorf("%+v", r)
	}
	// carry names mise: carried with nothing else.
	box = movedDeviceFleet(t, "", "carry = [\"mise\"]\n")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), "device = \"oldbox\"\nsystem = \"arch\"\nruntimes = [\"ruby@3.4.8\"]\n")
	if r := carriedSetup("oldbox", loadMoveContext("oldbox")); len(r.Carried) != 1 || r.Carried[0].Name != "mise" {
		t.Errorf("%+v", r.Carried)
	}
	// The setup file downloads mise: that entry is the one item.
	box = movedDeviceFleet(t, "", "carry = [\"uv\"]\n")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), "device = \"oldbox\"\nsystem = \"arch\"\nruntimes = [\"uv@0.13.4\"]\n\n[downloaded.mise-release]\nversion = \"1\"\nurl = \"https://tools.example/mise.tar.gz\"\nsha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\nbin = \"mise\"\n")
	r = carriedSetup("oldbox", loadMoveContext("oldbox"))
	var carried []string
	for _, it := range r.Carried {
		carried = append(carried, it.Kind+" "+it.Name)
	}
	if want := []string{"runtime uv@0.13.4", "default uv", "program mise-release"}; !slices.Equal(carried, want) {
		t.Errorf("carried %q, want %q", carried, want)
	}
}

// A tool the setup file lists whose recipe has a release build comes back
// from the install site, built by hand there or not; one with no release
// build and no lmice commit stays unknown when a unit runs it.
func TestASetupToolWithAReleaseIsCarried(t *testing.T) {
	box := movedDeviceFleet(t, "", "services = [\"chat\", \"notes\"]\n")
	t.Setenv("XDG_CONFIG_HOME", "")
	writeAt(t, toolSettingsPath(), "[[tool]]\nname = \"chat\"\nbinary = \"~/.local/bin/chat\"\nrepo = \"{checkouts}/chat\"\nrelease = \"true\"\n\n[[tool]]\nname = \"notes\"\nbinary = \"~/.local/bin/notes\"\nrepo = \"{checkouts}/notes\"\nupdate = \"true\"\n")
	writeAt(t, filepath.Join(box, "linuxmice", "setup.toml"), "device = \"oldbox\"\nsystem = \"debian\"\ntools = [\"chat\", \"notes\"]\n")
	writeAt(t, filepath.Join(box, "files", "home", ".config", "systemd", "user", "chat.service"), "[Service]\nExecStart=%h/.local/bin/chat serve\n")
	writeAt(t, filepath.Join(box, "files", "home", ".config", "systemd", "user", "notes.service"), "[Service]\nExecStart=%h/.local/bin/notes serve\n")
	u := unknownItems(parseInventory("oldbox", "programs=chat|\nprograms=notes|\n"), loadMoveContext("oldbox"))
	if u.Count != 1 || !slices.Equal(u.Unknown["programs"], []string{"notes"}) {
		t.Fatalf("%+v", u)
	}
}
