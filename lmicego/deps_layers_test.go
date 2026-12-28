package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func TestDpkgOrder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.1.0-2+b7", "1.1.0-2+deb13u1", -1},
		{"1.1.0-2build2", "1.1.0-2ubuntu0.1", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc1-1", "1.0~rc2-1", -1},
		{"1.0", "1.0-0", 0},
		{"1:0.9", "2.0", 1},
		{"0:2.0", "2.0", 0},
		{"2.0+dfsg-1", "2.0-1", 1},
		{"3.0.13-0ubuntu3.5", "3.0.13-0ubuntu3.10", -1},
		{"1.2.3-1~24.04.1", "1.2.3-1", -1},
		{"1.2a", "1.2+", -1},
		{"10.0", "9.9", 1},
		{"1.0-1", "1.0-1", 0},
	} {
		if got := compareDpkg(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d, want %d", c.a, c.b, got, c.want)
		}
		if got := compareDpkg(c.b, c.a); got != -c.want {
			t.Errorf("%s vs %s: %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestApkOrder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.0-r0", "1.2.1-r0", -1},
		{"1.1.0-r2", "1.1.1-r0", -1},
		{"1.1.0-r2", "1.1.0-r10", -1},
		{"1.1_rc1", "1.1", -1},
		{"1.0", "1.0_p1", -1},
		{"1.0_alpha1", "1.0_beta1", -1},
		{"1.10", "1.9", 1},
		{"1.2a", "1.2", 1},
		{"1.2a", "1.2b", -1},
		{"1.01", "1.1", -1},
		{"2.38.1-r0", "2.38.1-r0", 0},
		{"3.0.15-r1", "3.0.15-r0", 1},
	} {
		if got := compareApk(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d, want %d", c.a, c.b, got, c.want)
		}
		if got := compareApk(c.b, c.a); got != -c.want {
			t.Errorf("%s vs %s: %d, want %d", c.b, c.a, got, -c.want)
		}
	}
	// A distribution's range is ordered its own way.
	a := advisory{ID: "ALPINE-CVE-1", Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.1.0-r10"}}}}}
	if hit, fixed := a.affects("Alpine:v3.23", "1.1.0-r9"); !hit || fixed != "1.1.0-r10" {
		t.Errorf("%v %q", hit, fixed)
	}
	d := advisory{ID: "DEBIAN-CVE-1", Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.1.0-2+deb13u1"}}}}}
	if hit, _ := d.affects("Debian:13", "1.1.0-2+b7"); !hit {
		t.Error("a binNMU before the security update is affected")
	}
	if hit, _ := d.affects("Debian:13", "1.1.0-2+deb13u1"); hit {
		t.Error("the security update is not")
	}
}

func TestOSEcosystem(t *testing.T) {
	for _, c := range []struct {
		line, want string
	}{
		{"linuxmint|22.2|ubuntu debian|noble||Linux Mint 22.2|24.04", "Ubuntu:24.04:LTS"},
		{"ubuntu|25.10|debian|questing||Ubuntu 25.10|", "Ubuntu:25.10"},
		{"ubuntu|24.04|debian|noble||Ubuntu 24.04.3 LTS|", "Ubuntu:24.04:LTS"},
		{"debian|13|||trixie|Debian GNU/Linux 13 (trixie)|", "Debian:13"},
		{"debian|12.11|||bookworm|Debian 12|", "Debian:12"},
		{"linuxmint|7|debian||bookworm|LMDE 7|12", "Debian:12"},
		{"alpine|3.23.7||||Alpine Linux v3.23|", "Alpine:v3.23"},
		{"ubuntu|../../x|debian|||evil|", ""},
		{"linuxmint|22|ubuntu debian|noble||Linux Mint|../24.04", ""},
		{"debian||||forky|Debian forky|", ""},
		{"arch|||||Arch Linux|", ""},
	} {
		o := osFromLine(strings.Split(c.line, "|"))
		if o.Ecosystem != c.want || (c.want == "") != (o.Unread != "") {
			t.Errorf("%s: %q (%s), want %q", c.line, o.Ecosystem, o.Unread, c.want)
		}
	}
}

// goBlob is what a Go program holds from its build info mark on (Go 1.18
// and later): the 32-byte header, then the Go version and the module list,
// each after its length.
func goBlob(t *testing.T, goVersion string, info *debug.BuildInfo, flags byte) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("\xff Go buildinf:")
	b.WriteByte(8)
	b.WriteByte(flags)
	b.Write(make([]byte, 16))
	put := func(s string) {
		var n [binary.MaxVarintLen64]byte
		b.Write(n[:binary.PutUvarint(n[:], uint64(len(s)))])
		b.WriteString(s)
	}
	put(goVersion)
	mod := ""
	if info != nil {
		sentinel := "0123456789abcdef"
		mod = sentinel + info.String() + sentinel
	}
	put(mod)
	return b.Bytes()
}

func sampleBuildInfo() *debug.BuildInfo {
	return &debug.BuildInfo{
		Path: "example.org/app/cmd/app",
		Main: debug.Module{Path: "example.org/app", Version: "v1.4.0"},
		Deps: []*debug.Module{
			{Path: "github.com/andybalholm/brotli", Version: "v1.1.0", Sum: "h1:x"},
			{Path: "golang.org/x/net", Version: "v0.30.0", Sum: "h1:y", Replace: &debug.Module{Path: "example.org/fork/net", Version: "v0.30.1", Sum: "h1:z"}},
		},
	}
}

func TestGoBuildInfo(t *testing.T) {
	blob := goBlob(t, "go1.25.1", sampleBuildInfo(), 2)
	pkgs, err := goBuildInfo(base64.StdEncoding.EncodeToString(append(blob, "trailing bytes of the program"...)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range pkgs {
		got[p[0]] = p[1]
	}
	for name, version := range map[string]string{"stdlib": "1.25.1", "example.org/app": "v1.4.0", "github.com/andybalholm/brotli": "v1.1.0", "golang.org/x/net": "v0.30.0", "example.org/fork/net": "v0.30.1"} {
		if got[name] != version {
			t.Errorf("%s: %q, want %q (%v)", name, got[name], version, pkgs)
		}
	}
	// Built outside a module: its Go alone.
	if pkgs, err := goBuildInfo(base64.StdEncoding.EncodeToString(goBlob(t, "go1.26.3", nil, 2))); err != nil || len(pkgs) != 1 || pkgs[0] != [2]string{"stdlib", "1.26.3"} {
		t.Errorf("%v %v", pkgs, err)
	}
	for name, encoded := range map[string]string{
		"not base64":  "%%%",
		"no mark":     base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 64)),
		"an older Go": base64.StdEncoding.EncodeToString(goBlob(t, "go1.17", nil, 0)),
		"cut short":   base64.StdEncoding.EncodeToString(blob[:40]),
	} {
		if _, err := goBuildInfo(encoded); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

// What the probe prints on a machine with containers (shape as
// deps-probe.sh writes it).
func layersSample(t *testing.T) string {
	goinfo := base64.StdEncoding.EncodeToString(goBlob(t, "go1.25.1", sampleBuildInfo(), 2))
	return strings.Join([]string{
		"user=svc",
		"os=linuxmint|22.2|ubuntu debian|noble||Linux Mint 22.2|24.04",
		"source=dpkg|/var/lib/dpkg/status",
		"p=brotli|1.1.0-2build2|libbrotli1", "p=brotli|1.1.0-2build2|libbrotli-dev",
		"p=openssl|3.0.13-0ubuntu3.5|libssl3t64", "p=bash|5.2.21-2ubuntu4|bash",
		"p=linux-hwe-7.0|7.0.0-31.31~24.04.1|linux-headers-7.0.0-31-generic", "p=linux-hwe-7.0|7.0.0-31.31~24.04.1|linux-modules-7.0.0-31-generic",
		"p=linux-firmware|20240318.git3b128b60-0ubuntu2.19|linux-firmware",
		"runtime=docker|4",
		"container=media|example/media:12",
		"os=debian|13|||trixie|Debian GNU/Linux 13 (trixie)|",
		"source=dpkg|/var/lib/dpkg/status",
		"p=brotli|1.1.0-2+b7|libbrotli1",
		"source=dotnet|/app/media.runtimeconfig.json",
		"p=Microsoft.NETCore.App|10.0.10", "p=Microsoft.AspNetCore.App|10.0.10",
		"program=/app/helper|it carries no list of what it is built from",
		"program=/usr/bin/tini|it carries no list of what it is built from",
		"container=music|example/music:latest",
		"os=alpine|3.22.2||||Alpine Linux v3.22|",
		"source=apk|/lib/apk/db/installed",
		"p=brotli|1.1.0-r2|brotli-libs",
		"source=go-binary|/app/music",
		"goinfo=" + goinfo,
		"container=remote|example/remote:1",
		"program=/usr/bin/remote-server|it carries no list of what it is built from",
		"container=web|example/web:3",
		"os=arch|||||Arch Linux|",
		"source=runtime-env|its image's environment",
		"p=NODE_VERSION|22.1.0",
		"done=ok",
	}, "\n")
}

func layersAdvisories() map[string]map[string][]advisory {
	upTo := func(fixed string) []osvRange {
		return []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}}
	}
	cve := []string{"CVE-2026-111497"}
	return map[string]map[string][]advisory{
		"Ubuntu:24.04:LTS": {
			"brotli":        {{ID: "UBUNTU-CVE-2026-111497", Aliases: cve, Severity: "HIGH", Summary: "brotli decoder", Ranges: upTo("1.1.0-2ubuntu0.1")}},
			"linux-hwe-7.0": {{ID: "UBUNTU-CVE-2026-9", Severity: "HIGH", Ranges: upTo("7.0.0-43.43~24.04.1")}},
			"openssl":       {{ID: "UBUNTU-CVE-2026-2", Aliases: []string{"CVE-2026-2"}, Severity: "LOW", Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}}}}}},
		},
		"Debian:13": {
			"brotli": {{ID: "DEBIAN-CVE-2026-111497", Aliases: cve, Ranges: upTo("1.1.0-2+deb13u1")}},
		},
		"Go": {
			"github.com/andybalholm/brotli": {{ID: "GO-2026-6888", Aliases: cve, Ranges: []osvRange{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.2.7"}}}}}},
		},
		"Bitnami": {
			"dotnet": {{ID: "BIT-dotnet-2026-111497", Aliases: cve, Severity: "CRITICAL", Ranges: []osvRange{{Type: "SEMVER", Events: []map[string]string{{"introduced": "10.0.0"}, {"fixed": "10.0.14"}}}}}},
		},
	}
}

func TestDepsReadsTheSystemAndContainers(t *testing.T) {
	d := parseDeps("box", layersSample(t))
	if d.Status != "ok" || d.OS == nil || d.OS.Ecosystem != "Ubuntu:24.04:LTS" || d.OS.Packages != 4 || strings.Join(d.OS.Kernel, ",") != "linux-hwe-7.0 7.0.0-31.31~24.04.1" || len(d.Containers) != 4 || len(d.Runtimes) != 1 || d.Runtimes[0].Running != 4 {
		t.Fatalf("%+v", d)
	}
	media, music, remote, web := d.Containers[0], d.Containers[1], d.Containers[2], d.Containers[3]
	if media.OS.Ecosystem != "Debian:13" || media.Packages != 3 || len(media.Read) != 2 || strings.Join(media.Unread, ";") != "program /app/helper: it carries no list of what it is built from" {
		t.Errorf("media: %+v", media)
	}
	if music.OS.Ecosystem != "Alpine:v3.22" || !strings.Contains(strings.Join(music.Read, ";"), "Go program /app/music: 5 module(s) and its Go") {
		t.Errorf("music: %+v", music)
	}
	if len(remote.Read) != 0 || len(remote.Unread) != 1 || !strings.HasPrefix(remote.Unread[0], "program /usr/bin/remote-server") {
		t.Errorf("remote (a program in /usr/bin, no system read): %+v", remote)
	}
	if web.OS.Ecosystem != "" || !strings.Contains(strings.Join(web.Unread, ";"), "its system's packages (Arch Linux): Arch's own packages: OSV keeps no advisory list for Arch") {
		t.Errorf("web: %+v", web)
	}
	if got := strings.Join(osvNeeded([]DepsDevice{d}), ","); got != "Alpine:v3.22,Bitnami,Debian:13,Ubuntu:24.04:LTS" {
		t.Errorf("needed: %s", got)
	}
	if got := strings.Join(osvHeld([]DepsDevice{d}), ","); got != "Go" {
		t.Errorf("held: %s", got)
	}
	wanted := wantedPackages([]DepsDevice{d})
	if !wanted["Bitnami"]["dotnet"] || !wanted["Bitnami"]["aspnet-core"] || !wanted["Bitnami"]["node"] || !wanted["Go"]["github.com/andybalholm/brotli"] || !wanted["Debian:13"]["brotli"] {
		t.Errorf("%v", wanted)
	}
	// Nothing in a system or a container is dated at a registry.
	if plan := planDates(&depsSeen{Devices: map[string]string{"box": "2026-11-01"}, Versions: map[string]string{}}, []DepsDevice{d}); len(plan.ask) != 0 || len(plan.baseline) != 0 {
		t.Errorf("%+v", plan)
	}

	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	judgeDeps(&d, layersAdvisories(), &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}, nil, now)
	by := map[string]DepsFinding{}
	for _, f := range d.Findings {
		by[f.Rule+" "+f.Container+" "+f.Package] = f
	}
	host := by["vulnerability  brotli"]
	if host.Severity != "warn" || host.Fixed != "1.1.0-2ubuntu0.1" || strings.Join(host.Aliases, ",") != "CVE-2026-111497" ||
		!strings.Contains(host.Detail, "binary packages libbrotli1, libbrotli-dev") || !strings.HasPrefix(host.Fix, "lmice deps fix -d "+d.Device+" -n: it asks the machine's archive (apt-cache policy) whether libbrotli1 libbrotli-dev 1.1.0-2ubuntu0.1 is published") {
		t.Errorf("the system's brotli: %+v", host)
	}
	// No fixed build: no apt command, which would do nothing.
	if o := by["vulnerability  openssl"]; o.Severity != "info" || !strings.Contains(o.Detail, "no fixed build yet") || strings.Contains(o.Fix, "apt") {
		t.Errorf("an advisory its distribution has not fixed: %+v", o)
	}
	if _, ok := by["vulnerability  linux-hwe-7.0"]; ok {
		t.Error("an old kernel's packages were judged here, not by lmice cve")
	}
	mb := by["vulnerability media brotli"]
	if mb.Image != "example/media:12" || mb.Fixed != "1.1.0-2+deb13u1" || !strings.Contains(mb.Title, "in container media (example/media:12): Debian:13 brotli 1.1.0-2+b7") ||
		!strings.Contains(mb.Fix, "a newer image of media (example/media:12), one with brotli 1.1.0-2+deb13u1 or later") {
		t.Errorf("media's brotli: %+v", mb)
	}
	if dn := by["vulnerability media dotnet"]; dn.Severity != "critical" || dn.Fixed != "10.0.14" || !strings.Contains(dn.Fix, "a newer image of media") {
		t.Errorf("media's .NET: %+v", dn)
	}
	if _, ok := by["vulnerability media aspnet-core"]; ok {
		t.Error("an advisory for dotnet matched aspnet-core")
	}
	if g := by["vulnerability music github.com/andybalholm/brotli"]; g.Fixed != "1.2.7" || !strings.Contains(g.Fix, "a newer image of music (example/music:latest)") {
		t.Errorf("music's Go brotli: %+v", g)
	}
	unread := map[string]DepsFinding{}
	for _, f := range d.Findings {
		if f.Rule == "unread" {
			unread[f.Container] = f
		}
	}
	if f := unread["remote"]; f.Severity != "warn" || !strings.Contains(f.Title, "not read: program /usr/bin/remote-server") {
		t.Errorf("a container nothing of which was read: %+v", f)
	}
	if f := unread["web"]; f.Severity != "warn" || !strings.Contains(f.Detail, "Read: runtimes its image declares: node 22.1.0") {
		t.Errorf("a container whose system is not matched: %+v", f)
	}
	if f := unread["media"]; f.Severity != "info" || !strings.Contains(f.Detail, "/app/helper") || strings.Contains(f.Detail, "tini") {
		t.Errorf("a program not listed, in a container whose system was read: %+v", f)
	}
	if _, ok := unread["music"]; ok {
		t.Error("a container read whole has an unread finding")
	}
	if d.Findings[0].Severity != "critical" {
		t.Errorf("not ordered: %+v", d.Findings[0])
	}

	r := DepsReport{MinAgeDays: depsMinAge, Devices: []DepsDevice{d}}
	text := textDeps(r)
	for _, want := range []string{
		", the system's 4, 4 container(s)",
		"system: Linux Mint 22.2, 4 package(s) against Ubuntu:24.04:LTS; the kernel's 1 (linux-hwe-7.0 7.0.0-31.31~24.04.1) are lmice cve's",
		"container media (example/media:12): read dpkg: 1 package(s) (Debian:13)",
		"container remote (example/remote:1): not read: program /usr/bin/remote-server",
		"whose distribution has no fixed build yet: 1",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"os":{"name":"Linux Mint 22.2","ecosystem":"Ubuntu:24.04:LTS","packages":4,"kernel":["linux-hwe-7.0 7.0.0-31.31~24.04.1"]}`, `"container_runtimes":[{"name":"docker","running":4}]`, `"containers":[{"name":"media"`, `"container":"media","image":"example/media:12"`} {
		if !bytes.Contains(raw, []byte(key)) {
			t.Errorf("the JSON lacks %s:\n%s", key, raw)
		}
	}

	// --advisory: what is about it (by id or alias), and where lmice could
	// not look.
	onlyAdvisory(&d, "cve-2026-111497")
	kept := map[string]bool{}
	for _, f := range d.Findings {
		kept[f.Rule+" "+f.Container+" "+f.Package] = true
	}
	for _, want := range []string{"vulnerability  brotli", "vulnerability media brotli", "vulnerability media dotnet", "vulnerability music github.com/andybalholm/brotli", "unread remote ", "unread web "} {
		if !kept[want] {
			t.Errorf("--advisory dropped %q: %v", want, kept)
		}
	}
	if kept["vulnerability  openssl"] {
		t.Error("--advisory kept another advisory's finding")
	}
}

func TestDepsContainerRuntimeRefused(t *testing.T) {
	d := parseDeps("box", "user=svc\nruntime=docker|error|permission denied while trying to connect to the docker API at unix:///var/run/docker.sock\nruntime=podman|0\ndone=ok\n")
	judgeDeps(&d, nil, &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}, nil, time.Now())
	if len(d.Findings) != 1 || d.Findings[0].Rule != "unread" || d.Findings[0].Severity != "warn" || !strings.Contains(d.Findings[0].Title, "its containers (docker) could not be read") || !strings.Contains(d.Findings[0].Detail, "svc may not ask docker") {
		t.Errorf("%+v", d.Findings)
	}
	if text := textDeps(DepsReport{Devices: []DepsDevice{d}}); !strings.Contains(text, "containers (docker): not asked: permission denied") {
		t.Error(text)
	}
	// A machine with no runtime and no release (a Mac) says nothing of them.
	d = parseDeps("mac", "user=svc\ndone=ok\n")
	judgeDeps(&d, nil, &depsSeen{Devices: map[string]string{}, Versions: map[string]string{}}, nil, time.Now())
	if len(d.Findings) != 0 || d.OS != nil || d.Containers != nil {
		t.Errorf("%+v", d)
	}
}

// A version younger than the 14 days is not raised when it is the fixed
// version of an advisory of its package: taken at once.
func TestDepsYoungFixIsKept(t *testing.T) {
	d := parseDeps("box", "source=npm-global|/usr/lib/node_modules\np=tar|7.5.19\np=fresh|1.0.0\ndone=ok\n")
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	young := now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)
	seen := &depsSeen{Devices: map[string]string{"box": "2026-11-01"}, Versions: map[string]string{"npm|tar|7.5.19": young, "npm|fresh|1.0.0": young}}
	advisories := map[string]map[string][]advisory{"npm": {"tar": {{ID: "GHSA-tar", Ranges: []osvRange{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "7.5.19"}}}}}}}}
	judgeDeps(&d, advisories, seen, nil, now)
	by := map[string]DepsFinding{}
	for _, f := range d.Findings {
		by[f.Rule+" "+f.Package] = f
	}
	if f := by["young tar"]; f.Severity != "info" || f.Advisory != "GHSA-tar" || f.Fix != "nothing: keep it" {
		t.Errorf("the fix of a known vulnerability: %+v", f)
	}
	if f := by["young fresh"]; f.Severity != "warn" {
		t.Errorf("a young version that fixes nothing: %+v", f)
	}
	if _, ok := by["vulnerability tar"]; ok {
		t.Error("the fixed version was called vulnerable")
	}
	// The fix text takes the fixed version now, not one 14 days old.
	if fix := depsFix("npm", "tar", "7.5.19", []string{"npm: /srv/app/package-lock.json"}); !strings.Contains(fix, "raise tar to 7.5.19 or later") || !strings.Contains(fix, ", now (") || strings.Contains(fix, "at least") {
		t.Errorf("%q", fix)
	}
}

// The probe on a machine with a system and two containers: a stand-in
// root and a stand-in docker (ps, cp, top, inspect over a folder per
// container); nothing of the real machine is read.
func TestTheDepsProbeReadsTheSystemAndContainers(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write := func(rel string, data []byte, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	// The machine's own system.
	write("sys/etc/os-release", []byte("NAME=\"Linux Mint\"\nVERSION_ID=\"22.2\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nPRETTY_NAME=\"Linux Mint 22.2\"\nUBUNTU_CODENAME=noble\n"), 0o644)
	write("sys/usr/share/distro-info/ubuntu.csv", []byte("version,codename,series,created,release,eol\n22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2027-06-01\n24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31\n"), 0o644)
	write("sys/var/lib/dpkg/status", []byte("Package: libbrotli1\nStatus: install ok installed\nSource: brotli\nVersion: 1.1.0-2build2\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n\nPackage: libfoo2\nStatus: install ok installed\nSource: foo (2.0-1)\nVersion: 2.0-1build1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2.21-2ubuntu4\n"), 0o644)
	// Container one: Debian, a wrapper script that runs a Go program, and
	// a .NET program.
	write("ctr/c1/usr/lib/os-release", []byte("ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nDEBIAN_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "ctr/c1/etc"), 0o755)
	if err := os.Symlink("../usr/lib/os-release", filepath.Join(dir, "ctr/c1/etc/os-release")); err != nil {
		t.Fatal(err)
	}
	write("ctr/c1/var/lib/dpkg/status", []byte("Package: libbrotli1\nStatus: install ok installed\nSource: brotli\nVersion: 1.1.0-2+b7\n"), 0o644)
	write("ctr/c1/app/run.sh", []byte("#!/bin/sh\nexec -a \"$0\" /app/real \"$@\"\n"), 0o755)
	program := append([]byte("\x7fELF"), make([]byte, 60)...)
	program = append(program, goBlob(t, "go1.25.1", sampleBuildInfo(), 2)...)
	program = append(program, bytes.Repeat([]byte{0}, 4096)...)
	write("ctr/c1/app/real", program, 0o755)
	write("ctr/c1/usr/bin/dotnet", append([]byte("\x7fELF"), make([]byte, 128)...), 0o755)
	write("ctr/c1/app/media.dll", []byte("MZ"), 0o644)
	write("ctr/c1/app/media.runtimeconfig.json", []byte("{\n  \"runtimeOptions\": {\n    \"tfm\": \"net10.0\",\n    \"includedFrameworks\": [\n      {\n        \"name\": \"Microsoft.NETCore.App\",\n        \"version\": \"10.0.10\"\n      },\n      {\n        \"name\": \"Microsoft.AspNetCore.App\",\n        \"version\": \"10.0.10\"\n      }\n    ]\n  }\n}\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "ctr/c1/data/volume"), 0o755)
	// Container two: a lone program that is no Go one, nothing else.
	write("ctr/c2/server", append([]byte("\x7fELF"), make([]byte, 128)...), 0o755)
	// The stand-in docker: what each container runs, and its environment
	// (a secret in it is never printed).
	write("bin/docker", []byte(`#!/bin/sh
root=`+filepath.Join(dir, "ctr")+`
case "$1" in
  ps) printf 'c1|media|example/media:12\nc2|bare|example/bare:1\n' ;;
  cp) [ "$2" = -L ] && shift; id=${2%%:*}; p=${2#*:}
    [ -e "$root/$id$p" ] || { echo "Error: no such file" >&2; exit 1; }
    tar -chf - -C "$root/$id$(dirname "$p")" "$(basename "$p")" ;;
  top) case "$2" in
      c1) printf 'PID COMMAND\n1 /app/run.sh --token=hunter2\n9 /app/real serve\n12 dotnet /app/media.dll --password hunter2\n13 /data/volume\n' ;;
      c2) printf 'PID COMMAND\n1 /server\n' ;;
    esac ;;
  inspect) case "$4" in
      c1) printf 'PATH=/usr/local/bin:/usr/bin:/bin\nDOTNET_VERSION=10.0.10\nAPI_SECRET=hunter2\nNODE_VERSION=not-a-version\n' ;;
      c2) printf 'PATH=/\n' ;;
    esac ;;
  *) exit 1 ;;
esac
`), 0o755)
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "LMICE_DATA=local", "DEPS_SYSROOT=" + filepath.Join(dir, "sys"), "DEPS_RUNTIMES=" + filepath.Join(dir, "bin/docker")}
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := string(raw)
	for _, want := range []string{
		"os=linuxmint|22.2|ubuntu debian|noble||Linux Mint 22.2|24.04\n",
		"source=dpkg|/var/lib/dpkg/status\np=bash|5.2.21-2ubuntu4|bash\np=brotli|1.1.0-2build2|libbrotli1\np=foo|2.0-1|libfoo2\n",
		"runtime=docker|2\n",
		"container=media|example/media:12\nos=debian|13|||trixie|Debian GNU/Linux 13 (trixie)|\nsource=dpkg|/var/lib/dpkg/status\np=brotli|1.1.0-2+b7|libbrotli1\n",
		"source=go-binary|/app/real\ngoinfo=",
		"source=dotnet|/app/media.runtimeconfig.json\np=Microsoft.NETCore.App|10.0.10\np=Microsoft.AspNetCore.App|10.0.10\n",
		"program=/usr/bin/dotnet|",
		"source=runtime-env|its image's environment\np=DOTNET_VERSION|10.0.10\n",
		"container=bare|example/bare:1\nprogram=/server|",
		"done=ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the probe did not print %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"hunter2", "token", "password", "API_SECRET", "p=gone|", "not-a-version", "/data/volume", "source=go-binary|/app/run.sh"} {
		if strings.Contains(out, never) {
			t.Errorf("the probe printed %q:\n%s", never, out)
		}
	}
	if strings.Count(out, "source=go-binary|/app/real") != 1 {
		t.Errorf("the program the script names was read twice:\n%s", out)
	}
	if left, _ := filepath.Glob(filepath.Join(home, ".cache/linuxmice/deps-read.*")); len(left) != 0 {
		t.Errorf("the probe left %v", left)
	}
	d := parseDeps("box", out)
	if d.OS == nil || d.OS.Ecosystem != "Ubuntu:24.04:LTS" || len(d.Containers) != 2 {
		t.Fatalf("%+v", d)
	}
	var goPkgs [][2]string
	for _, s := range d.Sources {
		if s.Kind == "go-binary" && s.Container == "media" {
			goPkgs = s.pkgs
		}
	}
	if len(goPkgs) != 5 || goPkgs[0] != [2]string{"stdlib", "1.25.1"} {
		t.Errorf("the Go program's build info: %v", goPkgs)
	}
	if bare := d.Containers[1]; len(bare.Read) != 0 || len(bare.Unread) != 1 || !strings.HasPrefix(bare.Unread[0], "program /server") {
		t.Errorf("%+v", bare)
	}
	// deps fix --container bare: that container alone, read as above, and
	// nothing of the machine (a project in DEPS_ROOTS, its system).
	write("proj/app/go.mod", []byte("module example.com/app\n\nrequire example.com/lib v1.0.0\n"), 0o644)
	cmd = exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DEPS_ROOTS=" + filepath.Join(dir, "proj") + "/", "DEPS_SYSROOT=" + filepath.Join(dir, "sys"), "DEPS_RUNTIMES=" + filepath.Join(dir, "bin/docker"), "DEPS_CONTAINER=bare"}
	if raw, err = cmd.Output(); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	one := string(raw)
	bareBlock := out[strings.Index(out, "container=bare|"):strings.Index(out, "done=ok")]
	if !strings.Contains(one, "runtime=docker|1\n"+bareBlock+"done=ok") || strings.Contains(one, "media") || strings.Contains(one, "os=linuxmint") || strings.Contains(one, "gomod") || strings.Contains(one, "source=dpkg") {
		t.Errorf("--container bare read more or other than bare:\n%s", one)
	}
}

// A candidate image (created, never started) whose entrypoint names only a
// supervisor: the programs the running container it would replace runs
// are looked for in the candidate, through their wrapper scripts, as deps
// reads a running one; without a running container only the entrypoint is.
func TestTheDepsProbeReadsACandidateByWhatTheRunningContainerRuns(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	write := func(rel string, data []byte, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("ctr/cand/usr/bin/entrypoint", []byte("#!/bin/sh\nexec /usr/bin/svscan /etc/svc\n"), 0o755)
	write("ctr/cand/usr/bin/svscan", append([]byte("\x7fELF"), make([]byte, 128)...), 0o755)
	write("ctr/cand/usr/local/bin/app", []byte("#!/bin/sh\nAPP=/app/srv/app\nexec -a \"$0\" \"$APP\" \"$@\"\n"), 0o755)
	program := append([]byte("\x7fELF"), make([]byte, 60)...)
	program = append(program, goBlob(t, "go1.25.1", sampleBuildInfo(), 2)...)
	program = append(program, bytes.Repeat([]byte{0}, 4096)...)
	write("ctr/cand/app/srv/app", program, 0o755)
	write("bin/docker", []byte(`#!/bin/sh
root=`+filepath.Join(dir, "ctr")+`
case "$1" in
  cp) [ "$2" = -L ] && shift; id=${2%%:*}; p=${2#*:}
    [ -e "$root/$id$p" ] || { echo "Error: no such file" >&2; exit 1; }
    tar -chf - -C "$root/$id$(dirname "$p")" "$(basename "$p")" ;;
  top) case "$2" in
      running) printf 'PID COMMAND\n1 /usr/bin/svscan /etc/svc\n7 svsupervise app\n8 /usr/local/bin/app web --token=hunter2\n' ;;
    esac ;;
  inspect) case "$3" in
      *Entrypoint*) echo "0 /usr/bin/entrypoint /usr/bin/svscan /etc/svc " ;;
      *Env*) printf 'PATH=/usr/local/bin:/usr/bin:/bin\n' ;;
    esac ;;
  *) exit 1 ;;
esac
`), 0o755)
	home := filepath.Join(dir, "home")
	os.MkdirAll(home, 0o755)
	read := func(candidates string) string {
		t.Helper()
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(shellBlock(depsProbe))
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "LMICE_DATA=local", "DEPS_SYSROOT=" + filepath.Join(dir, "sys"), "DEPS_RUNTIMES=" + filepath.Join(dir, "bin/docker"), "DEPS_CANDIDATES=" + candidates}
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s", err, raw)
		}
		return string(raw)
	}
	out := read("cand|lmice-candidate|example/app:17|running")
	if !strings.Contains(out, "container=lmice-candidate|example/app:17\n") || strings.Count(out, "source=go-binary|/app/srv/app\ngoinfo=") != 1 || strings.Contains(out, "hunter2") {
		t.Fatalf("the candidate's Go program was not read once:\n%s", out)
	}
	if out := read("cand|lmice-candidate|example/app:17"); strings.Contains(out, "go-binary") {
		t.Errorf("read without a running container:\n%s", out)
	}
}
