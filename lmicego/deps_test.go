package main

import (
	"errors"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// What the probe prints on a machine (shape as deps-probe.sh writes it).
var depsSample = strings.Join([]string{
	"user=alex", "tool=npm", "tool=pnpm", "tool=uv", "tool=cargo",
	"setting=npm|ignore-scripts|true",
	"setting=npm|min-release-age|7",
	"source=cargo|/home/alex/Documents/github/tool/Cargo.lock",
	"p=crypto-bigint|0.5.5", "p=serde|1.0.219", "p=dev-only|0.1.0",
	"built=tool|crypto-bigint|0.5.5", "built=tool|serde|1.0.219", "built=tool|tool|1.0.0",
	"source=npm|/srv/app/package-lock.json",
	"p=evil-pkg|1.0.0", "p=left-pad|1.3.0", "p=fresh|2.0.0",
	"source=pip|/srv/app/requirements.txt",
	"p=Django|4.2.0",
	"source=go-binary|/home/alex/.local/bin/x",
	"p=stdlib|1.26.3",
	"source=nonsense|/x", "p=ignored|1.0",
	"p=broken",
	"unread=what tool2 is built from in /home/alex/Documents/github/tool2 (cargo tree --frozen could not read it offline)",
	"done=ok",
}, "\n")

func sampleAdvisories() map[string]map[string][]advisory {
	upTo := func(fixed string) []osvRange {
		return []osvRange{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}}
	}
	return map[string]map[string][]advisory{
		"crates.io": {
			"crypto-bigint": {{ID: "RUSTSEC-2026-0387", Aliases: []string{"GHSA-cb"}, Summary: "timing", Ranges: upTo("0.7.6")}, {ID: "GHSA-cb", Aliases: []string{"RUSTSEC-2026-0387"}, Severity: "MODERATE", Ranges: upTo("0.7.6")}},
			"dev-only":      {{ID: "RUSTSEC-2026-0001", Summary: "only in tests", Ranges: upTo("0.2.0")}},
			"serde":         {{ID: "RUSTSEC-2026-0002", Info: "unmaintained", Summary: "nobody", Ranges: upTo("9.0.0")}},
		},
		"npm": {
			"evil-pkg": {{ID: "MAL-2026-1", Aliases: []string{"GHSA-ev"}, Summary: "Malicious code in evil-pkg (npm)", Versions: []string{"1.0.0"}}, {ID: "GHSA-ev", Aliases: []string{"MAL-2026-1"}, Severity: "CRITICAL", Ranges: upTo("9.9.9")}},
			"left-pad": {{ID: "GHSA-lp1", Severity: "CRITICAL", Summary: "one", Ranges: upTo("1.4.0")}, {ID: "GHSA-lp2", Severity: "LOW", Summary: "two", Ranges: upTo("1.5.0")}, {ID: "GHSA-old", Ranges: upTo("1.0.0")}},
		},
		"PyPI": {
			"django": {{ID: "PYSEC-1", Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "4.0"}, {"fixed": "4.2.1"}}}}}},
		},
	}
}

func TestDepsReadsAndJudgesAMachine(t *testing.T) {
	d := parseDeps("vps", depsSample)
	if d.Status != "ok" || d.User != "alex" || len(d.Sources) != 4 || d.Packages != 8 || len(d.Unread) != 1 {
		t.Fatalf("%+v", d)
	}
	if s := d.Sources[0]; s.Kind != "cargo" || s.Ecosystem != "crates.io" || s.Packages != 3 || strings.Join(s.Built, ",") != "tool" {
		t.Errorf("%+v", s)
	}
	wanted := wantedPackages([]DepsDevice{d})
	if !wanted["PyPI"]["django"] || !wanted["npm"]["evil-pkg"] || wanted["npm"]["ignored"] {
		t.Errorf("%v", wanted)
	}
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	seen := &depsSeen{Devices: map[string]string{"vps": "2026-11-01"}, Versions: map[string]string{
		"npm|fresh|2.0.0":     now.Add(-3 * 24 * time.Hour).Format(time.RFC3339),
		"npm|left-pad|1.3.0":  "2018-04-09T01:10:45Z",
		"npm|evil-pkg|1.0.0":  depsNoDate,
		"crates.io|serde|1.0": "",
	}}
	judgeDeps(&d, sampleAdvisories(), seen, nil, now)
	byKey := map[string]DepsFinding{}
	for _, f := range d.Findings {
		byKey[f.Rule+" "+f.Package] = f
	}
	mal := byKey["malware evil-pkg"]
	if mal.Severity != "critical" || mal.Advisory != "MAL-2026-1" || strings.Join(mal.Aliases, ",") != "GHSA-ev" || !strings.Contains(mal.Fix, "rotate") {
		t.Errorf("malware: %+v", mal)
	}
	if _, twice := byKey["vulnerability evil-pkg"]; twice {
		t.Error("the malware's GHSA twin became a second finding")
	}
	lp := byKey["vulnerability left-pad"]
	if lp.Severity != "critical" || strings.Join(lp.Advisories, ",") != "GHSA-lp1,GHSA-lp2" || lp.Fixed != "1.5.0" || !strings.Contains(lp.Title, "2 known vulnerabilities") {
		t.Errorf("left-pad: %+v", lp)
	}
	cb := byKey["vulnerability crypto-bigint"]
	if cb.Severity != "warn" || cb.Advisory != "RUSTSEC-2026-0387" || strings.Join(cb.Built, ",") != "tool" || !strings.Contains(cb.Detail, "Compiled into tool") {
		t.Errorf("crypto-bigint: %+v", cb)
	}
	// In the lockfile, not in what the installed binary compiles: info.
	if dev := byKey["vulnerability dev-only"]; dev.Severity != "info" || !strings.Contains(dev.Detail, "Only in a lockfile") {
		t.Errorf("dev-only: %+v", dev)
	}
	if n := byKey["notice serde"]; n.Severity != "info" || !strings.Contains(n.Title, "unmaintained") {
		t.Errorf("serde: %+v", n)
	}
	if dj := byKey["vulnerability Django"]; dj.Severity != "warn" || dj.Fixed != "4.2.1" {
		t.Errorf("Django (PyPI names are matched normalised): %+v", dj)
	}
	if y := byKey["young fresh"]; y.Severity != "warn" || !strings.Contains(y.Title, "3 day(s) ago") || !strings.Contains(y.Fix, "2026-11-18") {
		t.Errorf("fresh: %+v", y)
	}
	if _, ok := byKey["young left-pad"]; ok {
		t.Error("an old version was called young")
	}
	settings := 0
	for _, f := range d.Findings {
		if f.Rule == "setting" {
			settings++
			if !strings.Contains(f.Fix, "lmice tweaks note") {
				t.Errorf("a setting's fix records it: %+v", f)
			}
		}
	}
	// npm's age is 7 (want 14), pnpm and uv have none; cargo has no setting.
	if settings != 3 || len(d.Settings) != 4 {
		t.Errorf("%d setting findings, settings %+v", settings, d.Settings)
	}
	if d.Findings[0].Severity != "critical" || d.Findings[len(d.Findings)-1].Severity != "info" {
		t.Errorf("not ordered by severity: %+v", d.Findings)
	}
	r := DepsReport{Devices: []DepsDevice{d}}
	if !depsFound(r) {
		t.Error("findings to act on: exit 4")
	}
	text := textDeps(r)
	for _, want := range []string{"malicious package npm evil-pkg 1.0.0", "in lockfiles only, not compiled into what is installed: 1", "unmaintained or unsound crates: 1", "settings: npm ignore-scripts true; npm min-release-age 7; pnpm minimumReleaseAge not set; uv exclude-newer not set", "first read 2026-11-01"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	if depsFound(DepsReport{Devices: []DepsDevice{{Findings: []DepsFinding{{Severity: "info"}}}}}) {
		t.Error("info alone is not something to act on")
	}
}

func TestDepsStatuses(t *testing.T) {
	if d := parseDeps("box", "unsupported=FreeBSD is not read, so none of its packages are checked\n"); d.Status != "unsupported" {
		t.Errorf("%+v", d)
	}
	if d := parseDeps("x", "user=a\nsource=npm|/a/package-lock.json\np=a|1.0.0\n"); d.Status != "error" {
		t.Errorf("a probe cut short is an error: %+v", d)
	}
	if d := readDeps(Machine{ID: "tvpc", Windows: true, Offline: "not seen for 3 days", SSH: []string{"ssh"}}, "homeserver", ""); d.Status != "offline" || !strings.Contains(d.Detail, "not seen") {
		t.Errorf("a Windows PC that is off is offline, as any device: %+v", d)
	}
	if d := readDeps(Machine{ID: "work", Refused: "keeps its data on it"}, "homeserver", ""); d.Status != "refused" {
		t.Errorf("%+v", d)
	}
	if d := readDeps(Machine{ID: "gamepc-wsl", Offline: "held until 23:34 (gaming)", SSH: []string{"ssh"}}, "homeserver", ""); d.Status != "offline" || !strings.Contains(d.Detail, "held") {
		t.Errorf("a held device is skipped with its reason: %+v", d)
	}
	if d := readDeps(Machine{ID: "vps", Kind: "server", SSH: []string{"false"}}, "homeserver", ""); d.Status != "unreachable" {
		t.Errorf("a device that should have answered and did not is unreachable: %+v", d)
	}
	if err := run([]string{"deps", "--days", "3"}, &strings.Builder{}); err == nil || cli.ExitCode(err) != 2 {
		t.Errorf("an unknown option is a usage error: %v", err)
	}
	if cli.ExitCode(cli.ErrFound) != 4 {
		t.Error("cli.ErrFound is exit 4")
	}
}

func TestDepsFixSaysWhatToDoWhereItIs(t *testing.T) {
	lock := depsFix("npm", "tar", "7.5.19", []string{"bun: /srv/app/bun.lock"})
	if !strings.Contains(lock, "raise tar to 7.5.19 or later") || strings.Contains(lock, "global") {
		t.Errorf("%q", lock)
	}
	global := depsFix("npm", "tar", "", []string{"npm-global: /usr/lib/node_modules"})
	if strings.Contains(global, "package.json") || !strings.Contains(global, "global package") {
		t.Errorf("%q", global)
	}
	if both := depsFix("crates.io", "rustls", "0.23.46", []string{"cargo: /a/Cargo.lock", "cargo-install: ~/.cargo/.crates.toml"}); !strings.Contains(both, "cargo update -p rustls") || !strings.Contains(both, "cargo install rustls again") {
		t.Errorf("%q", both)
	}
	if stdlib := depsFix("Go", "stdlib", "1.26.10", []string{"go-binary: /x"}); stdlib != "build the program again with Go 1.26.10 or later" {
		t.Errorf("%q", stdlib)
	}
}

func TestDepsSettings(t *testing.T) {
	for v, ok := range map[string]bool{"14 days": true, "2 weeks": true, "1 week": false, "13 days": false, "1 month": true, "2026-10-01T00:00:00Z": true, "2026-10-01": true, "": false, "soon": false, "x days": false} {
		if uvAgeOK(v) != ok {
			t.Errorf("uv exclude-newer %q: want %v", v, ok)
		}
	}
	d := DepsDevice{Device: "box", Tools: []string{"bun"}, Settings: []DepsSetting{{Tool: "bun", Key: "minimumReleaseAge", Value: "1209600"}}}
	judgeSettings(&d)
	if len(d.Findings) != 0 || len(d.Settings) != 1 || !d.Settings[0].OK {
		t.Errorf("%+v", d)
	}
}

func TestDepsDatesAreAskedOnceAfterTheFirstRead(t *testing.T) {
	seen := &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}
	box := parseDeps("box", "user=a\nsource=npm|/a/package-lock.json\np=a|1.0.0\np=b|2.0.0\nsource=go-binary|/x\np=stdlib|1.26.3\ndone=ok\n")
	// The first read: everything is the starting point, nothing is asked.
	plan := planDates(seen, []DepsDevice{box})
	if len(plan.ask) != 0 || len(plan.baseline) != 3 || strings.Join(plan.first, ",") != "box" {
		t.Fatalf("%+v", plan)
	}
	applyDates(seen, plan, nil, "2026-11-07")
	// Later: a new version is asked, the old ones and Go's stdlib are not.
	box = parseDeps("box", "user=a\nsource=npm|/a/package-lock.json\np=a|1.0.0\np=b|2.1.0\nsource=go-binary|/x\np=stdlib|1.26.4\ndone=ok\n")
	plan = planDates(seen, []DepsDevice{box})
	if strings.Join(plan.ask, ",") != "npm|b|2.1.0" || len(plan.first) != 0 {
		t.Fatalf("%+v", plan)
	}
	var asked []string
	var mu sync.Mutex // askDates asks in parallel
	dates, left := askDates(append(plan.ask, "npm|down|1.0.0", "bad"), time.Minute, func(eco, name, version string) (string, error) {
		mu.Lock()
		asked = append(asked, eco+" "+name+" "+version)
		mu.Unlock()
		if name == "down" {
			return "", errors.New("registry down")
		}
		return "2026-11-06T00:00:00Z", nil
	})
	if left != 1 || dates["npm|b|2.1.0"] != "2026-11-06T00:00:00Z" || len(asked) != 2 {
		t.Errorf("dates %v left %d asked %v", dates, left, asked)
	}
	// What another run wrote meanwhile stays.
	seen.Versions["npm|c|1.0.0"] = "2020-01-01T00:00:00Z"
	applyDates(seen, plan, dates, "2026-11-08")
	if seen.Versions["npm|c|1.0.0"] == "" || seen.Versions["npm|b|2.1.0"] == "" || seen.Devices["box"] != "2026-11-07" {
		t.Errorf("%+v", seen)
	}
	// A budget that is over asks nothing more and says how many are left.
	dates, left = askDates([]string{"npm|x|1.0.0", "npm|y|1.0.0"}, -time.Second, func(string, string, string) (string, error) { return "never", nil })
	if len(dates) != 0 || left != 2 {
		t.Errorf("%v %d", dates, left)
	}
	if goProxyEscape("github.com/BurntSushi/toml") != "github.com/!burnt!sushi/toml" {
		t.Error(goProxyEscape("github.com/BurntSushi/toml"))
	}
	for _, name := range []string{"left-pad", "@types/node", "a.b_c~d"} {
		if !npmName.MatchString(name) {
			t.Errorf("%q is an npm name", name)
		}
	}
	for _, name := range []string{"a/b/c", "a b", "a?b", "@s/x/../y"} {
		if npmName.MatchString(name) {
			t.Errorf("%q is not an npm name", name)
		}
	}
	if got, _ := registryDate("npm", "../../etc/passwd", "1.0.0"); got != depsNoDate {
		t.Errorf("a name that is not one is not asked: %q", got)
	}
}

func TestDepsSeenFile(t *testing.T) {
	needsPOSIXShell(t)
	path := filepath.Join(t.TempDir(), "deps-seen.json")
	t.Setenv("LINUXMICE_DEPS_SEEN", path)
	seen := loadDepsSeen()
	seen.Devices["a"] = "2026-11-07"
	seen.Versions["npm|a|1.0.0"] = ""
	if err := saveDepsSeen(seen); err != nil {
		t.Fatal(err)
	}
	again := loadDepsSeen()
	if again.Devices["a"] != "2026-11-07" || len(again.Versions) != 1 {
		t.Errorf("%+v", again)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info, err)
	}
}

// The probe itself, on lockfiles the test writes: every format, the
// settings by key only, and a requirements file's index URL never printed.
func TestTheDepsProbe(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write := func(rel, text string) {
		path := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte(text), 0o644)
	}
	write("proj/Cargo.lock", "version = 4\n\n[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"x\"\n\n[[package]]\nname = \"gitdep\"\nversion = \"0.1.0\"\nsource = \"git+https://example.org/x#abc\"\n")
	// replace: to a local path leaves the module out, to module@version
	// puts that in; one with a version on its left covers that version only.
	write("proj/go.mod", "module x\n\ngo 1.24\n\nrequire golang.org/x/sys v0.30.0\n\nrequire (\n\tgithub.com/a/b v1.2.3 // indirect\n\tgithub.com/c/d v0.0.0-20210101000000-abcdef123456\n\texample.com/own v1.0.0\n\texample.com/old v0.1.0\n\texample.com/tool v1.5.0\n)\n\nreplace example.com/own => ../own\n\nreplace (\n\texample.com/old v0.1.0 => example.com/fork v0.2.0 // patched\n\tgithub.com/a/b v9.9.9 => github.com/a/b v9.9.10\n)\n\nreplace example.com/tool => example.com/tool v1.6.1\n")
	write("proj/web/package-lock.json", "{\n  \"name\": \"web\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\n      \"name\": \"web\",\n      \"version\": \"1.0.0\"\n    },\n    \"node_modules/@scope/pkg\": {\n      \"version\": \"2.0.0\",\n      \"dependencies\": {\n        \"x\": \"1\"\n      }\n    },\n    \"node_modules/a/node_modules/b\": {\n      \"version\": \"3.1.4\"\n    },\n    \"node_modules/linked\": {\n      \"resolved\": \"../linked\",\n      \"link\": true\n    }\n  }\n}\n")
	write("proj/web/node_modules/hidden/package-lock.json", "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"node_modules/never\": {\n      \"version\": \"1.0.0\"\n    }\n  }\n}\n")
	write("proj/old/package-lock.json", "{\n  \"lockfileVersion\": 1,\n  \"dependencies\": {}\n}\n")
	write("proj/bun.lock", "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"@alloc/quick-lru\": [\"@alloc/quick-lru@5.2.0\", \"\", {}, \"sha512-x\"],\n\n    \"app\": [\"app@workspace:apps/app\"],\n\n    \"a/b\": [\"b@1.0.1\", \"\", {}, \"sha512-y\"],\n  }\n}\n")
	write("proj/pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      x:\n        version: 1.0.0\n\npackages:\n\n  '@babel/runtime@7.29.7':\n    resolution: {integrity: sha512-x}\n\n  next@14.2.16(react@18.3.1):\n    resolution: {integrity: sha512-y}\n\nsnapshots:\n\n  zzz@9.9.9:\n    dependencies: {}\n")
	write("proj/uv.lock", "version = 1\n\n[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource = { registry = \"https://pypi.org/simple\" }\n")
	write("proj/requirements.txt", "--index-url https://user:SECRET@pypi.example/simple\nDjango==4.2.0\nflask[async] == 3.0.0 ; python_version > '3.8'\nrequests>=2\n# six==1.0\n")
	write("proj/app/pubspec.lock", "packages:\n  async:\n    dependency: transitive\n    description:\n      name: async\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"2.11.0\"\n  flutter:\n    dependency: \"direct main\"\n    description: flutter\n    source: sdk\n    version: \"0.0.0\"\nsdks:\n  dart: \">=3.0.0\"\n")
	write("proj/.claude/worktrees/x/Cargo.lock", "[[package]]\nname = \"never\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n")
	closed := filepath.Join(dir, "proj", "closed")
	os.MkdirAll(closed, 0o755)
	os.Chmod(closed, 0)
	t.Cleanup(func() { os.Chmod(closed, 0o755) })
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	os.WriteFile(filepath.Join(home, ".npmrc"), []byte("//registry.npmjs.org/:_authToken=npm_SECRET\nignore-scripts=true\nmin-release-age = 14\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".bunfig.toml"), []byte("[install]\nminimumReleaseAge = 1209600\n"), 0o644)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = append(os.Environ(), "HOME="+home, "DEPS_ROOTS="+filepath.Join(dir, "proj")+"/", "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "DEPS_SYSROOT="+filepath.Join(dir, "no-system"), "DEPS_RUNTIMES=")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	for _, want := range []string{
		"home=" + home + "\n",
		"setting=npm|ignore-scripts|true", "setting=npm|min-release-age|14", "setting=bun|minimumReleaseAge|1209600",
		"source=cargo|" + dir + "/proj/Cargo.lock\np=serde|1.0.219\n",
		"p=golang.org/x/sys|v0.30.0", "p=github.com/a/b|v1.2.3", "p=example.com/fork|v0.2.0", "p=example.com/tool|v1.6.1", "p=github.com/c/d|v0.0.0-20210101000000-abcdef123456",
		"p=@scope/pkg|2.0.0", "p=b|3.1.4",
		"p=@alloc/quick-lru|5.2.0", "p=b|1.0.1",
		"p=@babel/runtime|7.29.7", "p=next|14.2.16",
		"p=requests|2.32.3",
		"p=Django|4.2.0", "p=flask|3.0.0",
		"p=async|2.11.0",
		"unread=" + dir + "/proj/old/package-lock.json is an npm 6 lockfile",
		"unread=" + closed + " (this account may not look in)",
		"done=ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"SECRET", "p=gitdep|", "p=linked|", "p=never|", "p=app|", "p=zzz|", "p=proj|", "p=flutter|", "p=six|", "requests|2\n", "_authToken", "p=example.com/own|", "p=example.com/old|", "p=example.com/tool|v1.5.0", "v9.9.10"} {
		if strings.Contains(out, never) {
			t.Errorf("the probe printed %q:\n%s", never, out)
		}
	}
	// The work withheld (ADR 0120): no project is read.
	cmd = exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(workWithheld + depsProbe))
	cmd.Env = append(os.Environ(), "HOME="+home, "DEPS_ROOTS="+filepath.Join(dir, "proj")+"/", "DEPS_SYSROOT="+filepath.Join(dir, "no-system"), "DEPS_RUNTIMES=")
	raw, _ = cmd.Output()
	if strings.Contains(string(raw), "source=cargo") || !strings.Contains(string(raw), "done=ok") {
		t.Errorf("a local device's projects were read:\n%s", raw)
	}
}

// A go.mod's replace: a local directory (one line, in a block, with OLD's
// version) is the owner's copy, said as not read; a module and version
// replace is what is checked; a go.mod without replace is unchanged.
func TestDepsGoModReplaces(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write := func(rel, text string) {
		path := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte(text), 0o644)
	}
	write("one/go.mod", "module example.com/one\n\ngo 1.24\n\nrequire (\n\texample.com/line v1.0.0\n\texample.com/block v1.0.0\n\texample.com/pinned v1.0.0\n\texample.com/module v1.0.0\n)\n\nreplace example.com/line => ../_third_party/line\n\nreplace (\n\texample.com/block => ./block\n\texample.com/pinned v1.0.0 => ../pinned\n)\n\nreplace example.com/module => example.com/fork v1.2.3\n")
	write("two/go.mod", "module example.com/two\n\ngo 1.24\n\nrequire example.com/plain v1.0.0\n")
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = append(os.Environ(), "HOME="+home, "DEPS_ROOTS="+dir+"/", "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "DEPS_SYSROOT="+filepath.Join(dir, "no-system"), "DEPS_RUNTIMES=")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	for _, want := range []string{
		"p=example.com/fork|v1.2.3\n",
		"unread=example.com/line is a local copy at ../_third_party/line (replaced in " + dir + "/one/go.mod), not checked against advisories\n",
		"unread=example.com/block is a local copy at ./block (replaced in " + dir + "/one/go.mod)",
		"unread=example.com/pinned is a local copy at ../pinned (replaced in " + dir + "/one/go.mod)",
		"p=example.com/plain|v1.0.0\n",
		"done=ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"p=example.com/line|", "p=example.com/block|", "p=example.com/pinned|", "p=example.com/module|", "unread=example.com/plain"} {
		if strings.Contains(out, never) {
			t.Errorf("the probe printed %q:\n%s", never, out)
		}
	}
}

// A flaw inside the npm Node's Windows installer put beside node.exe is
// fixed by a newer Node, not by installing the package again: npm install
// -g lands in the user's own folder, after Node's on the machine's PATH.
func TestDepsFixNamesNodeForNodesOwnNpm(t *testing.T) {
	own := depsFix("npm", "glob", "14.0.2", []string{`npm-global: C:\Program Files\nodejs\node_modules`})
	if !strings.Contains(own, "comes with Node") || !strings.Contains(own, "OpenJS.NodeJS.LTS") || strings.Contains(own, "install the global package") {
		t.Fatal(own)
	}
	user := depsFix("npm", "glob", "14.0.2", []string{`npm-global: C:\Users\alex\AppData\Roaming\npm\node_modules`})
	if !strings.Contains(user, "install the global package") || strings.Contains(user, "comes with Node") {
		t.Fatal(user)
	}
}
