package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/lmiceroot"
)

func testCveTracker(t *testing.T) cveTracker {
	t.Helper()
	const raw = `{"priority":"high","cvss3":9.8,"published":"2026-10-15T00:00:00","updated_at":"2026-10-30T12:00:00",
		"description":"In the Linux kernel, the following vulnerability has been resolved:\n\nipv4: free inet_opt and ireq_opt after an RCU grace period\n\nmore",
		"packages":[
		  {"name":"linux","statuses":[{"release_codename":"noble","status":"pending","description":"6.8.0-149.149"},{"release_codename":"jammy","status":"released","description":"5.15.0-203.213"},{"release_codename":"trusty","status":"not-affected","description":"3.11.0-12.19"}]},
		  {"name":"linux-hwe-7.0","statuses":[{"release_codename":"noble","status":"needed","description":""},{"release_codename":"jammy","status":"DNE","description":""}]},
		  {"name":"linux-hwe-6.8","statuses":[{"release_codename":"jammy","status":"released","description":"6.8.0-149.149~22.04.1"}]},
		  {"name":"linux-aws","statuses":[{"release_codename":"noble","status":"released","description":"6.8.0-1069.74"}]},
		  {"name":"linux-hwe-6.5","statuses":[{"release_codename":"jammy","status":"ignored","description":"superseded by linux-hwe-6.8"}]}
		]}`
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	return cveParseTracker(m)
}

func testCvePackageTracker(t *testing.T) cveTracker {
	t.Helper()
	const raw = `{"priority":"high","cvss3":9.8,"published":"2026-10-23T00:00:00","updated_at":"2026-10-29T21:21:35",
		"description":"A buffer overflow in the Brotli decoder",
		"packages":[
		  {"name":"brotli","statuses":[{"release_codename":"upstream","status":"needs-triage","description":""},{"release_codename":"jammy","status":"released","description":"1.0.9-2ubuntu0.1"},{"release_codename":"noble","status":"released","description":"1.1.0-2ubuntu0.1"},{"release_codename":"focal","status":"released","description":"1.0.7-6ubuntu0.1+esm1"}]},
		  {"name":"nodejs","statuses":[{"release_codename":"noble","status":"not-affected","description":"uses system brotli"},{"release_codename":"focal","status":"needed","description":""}]},
		  {"name":"python-brotlicffi","statuses":[{"release_codename":"noble","status":"needed","description":""}]},
		  {"name":"dotnet8","statuses":[{"release_codename":"jammy","status":"pending","description":"8.0.133-8.0.33-0ubuntu1~22.04.1"},{"release_codename":"noble","status":"needed","description":""}]},
		  {"name":"dotnet7","statuses":[{"release_codename":"jammy","status":"ignored","description":"see notes"},{"release_codename":"noble","status":"DNE","description":""}]}
		]}`
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	return cveParseTracker(m)
}

func testCveDevice(name string) CveDeviceVerdict {
	return CveDeviceVerdict{Device: name, Kind: "device", Packages: []CvePackageVerdict{}}
}

const testDebian98432 = `<table>
<tr><td><b>Name</b></td><td>CVE-2026-98432</td></tr>
<tr><td><b>References</b></td><td><a href="/tracker/DLA-4841-1">DLA-4841-1</a>, <a href="/tracker/DLA-4850-1">DLA-4850-1</a>, <a href="/tracker/DSA-6568-1">DSA-6568-1</a></td></tr></table><h2>Vulnerable and fixed packages</h2><table>
<tr><th>Source Package</th><th>Release</th><th>Version</th><th>Status</th></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a> (<a href="https://tracker.debian.org/pkg/linux">PTS</a>)</td><td>bookworm</td><td><span class="red">6.1.176-1</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>bookworm (security)</td><td>6.1.190-1</td><td>fixed</td></tr>
<tr><td></td><td>trixie</td><td><span class="red">6.12.107-1</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>trixie (security)</td><td>6.12.116-1</td><td>fixed</td></tr>
<tr><td></td><td>forky</td><td>7.2.15-1</td><td>fixed</td></tr>
<tr><td></td><td>sid</td><td>7.3.3-1</td><td>fixed</td></tr>
<tr><td><a href="/tracker/source-package/linux-6.12">linux-6.12</a> (<a href="https://tracker.debian.org/pkg/linux-6.12">PTS</a>)</td><td>bookworm (security)</td><td>6.12.115-2~deb12u1</td><td>fixed</td></tr></table><table>
<tr><th>Package</th><th>Type</th><th>Release</th><th>Fixed Version</th><th>Urgency</th><th>Origin</th><th>Debian Bugs</th></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>source</td><td>bookworm</td><td>6.1.190-1</td><td></td><td><a href="/tracker/DLA-4841-1">DLA-4841-1</a></td><td></td></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>source</td><td>trixie</td><td>6.12.113-1</td><td></td><td><a href="/tracker/DSA-6568-1">DSA-6568-1</a></td><td></td></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>source</td><td>(unstable)</td><td>7.2.10-1</td><td></td><td></td><td></td></tr>
<tr><td><a href="/tracker/source-package/linux-6.12">linux-6.12</a></td><td>source</td><td>bookworm</td><td>6.12.113-1~deb12u1</td><td></td><td><a href="/tracker/DLA-4850-1">DLA-4850-1</a></td><td></td></tr></table>`

const testDebianStates = `<table>
<tr><th>Source Package</th><th>Release</th><th>Version</th><th>Status</th></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>bullseye, bullseye (security)</td><td><span class="red">5.10.240-1</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>bookworm, bookworm (security)</td><td>6.1.176-1</td><td>fixed</td></tr>
<tr><td></td><td>trixie</td><td><span class="red">6.12.107-1</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>trixie (security)</td><td><span class="red">6.12.116-1</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>sid</td><td><span class="purple">7.3.3-1</span></td><td><span class="purple">undetermined</span></td></tr></table><table>
<tr><th>Package</th><th>Type</th><th>Release</th><th>Fixed Version</th><th>Urgency</th><th>Origin</th><th>Debian Bugs</th></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>source</td><td>bullseye</td><td><span class="red">(unfixed)</span></td><td><span class="purple">end-of-life</span></td><td></td><td></td></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>source</td><td>bookworm</td><td>(not affected)</td><td></td><td></td><td></td></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>source</td><td>trixie</td><td><span class="red">(unfixed)</span></td><td>low &amp; slow</td><td></td><td></td></tr>
<tr><td><a href="/tracker/source-package/linux">linux</a></td><td>source</td><td>(unstable)</td><td><span class="red">(unfixed)</span></td><td></td><td></td><td></td></tr></table>`

const testDebian111497 = `<table>
<tr><th>Source Package</th><th>Release</th><th>Version</th><th>Status</th></tr>
<tr><td><a href="/tracker/source-package/brotli">brotli</a></td><td>bookworm</td><td><span class="red">1.0.9-2</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>bookworm (security)</td><td>1.0.9-2+deb12u1</td><td>fixed</td></tr>
<tr><td></td><td>trixie</td><td><span class="red">1.1.0-2</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>trixie (security)</td><td>1.1.0-2+deb13u1</td><td>fixed</td></tr>
<tr><td></td><td>forky, sid</td><td>1.2.0-4.1</td><td>fixed</td></tr>
<tr><td><a href="/tracker/source-package/edk2">edk2</a></td><td>bookworm</td><td><span class="red">2022.11-6+deb12u2</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>trixie</td><td><span class="red">2025.02-8+deb13u1</span></td><td><span class="red">vulnerable</span></td></tr>
<tr><td></td><td>forky, sid</td><td>2026.08+ds-3</td><td>fixed</td></tr>
<tr><td><a href="/tracker/source-package/nodejs">nodejs</a></td><td>trixie</td><td><span class="red">20.19.2+dfsg-1+deb13u2</span></td><td><span class="red">vulnerable</span></td></tr>
</table><table>
<tr><th>Package</th><th>Type</th><th>Release</th><th>Fixed Version</th><th>Urgency</th><th>Origin</th><th>Debian Bugs</th></tr>
<tr><td><a href="/tracker/source-package/brotli">brotli</a></td><td>source</td><td>bookworm</td><td>1.0.9-2+deb12u1</td><td></td><td><a href="/tracker/DLA-4855-1">DLA-4855-1</a></td><td></td></tr>
<tr><td><a href="/tracker/source-package/brotli">brotli</a></td><td>source</td><td>trixie</td><td>1.1.0-2+deb13u1</td><td></td><td><a href="/tracker/DSA-6582-1">DSA-6582-1</a></td><td></td></tr>
<tr><td><a href="/tracker/source-package/brotli">brotli</a></td><td>source</td><td>(unstable)</td><td>1.2.0-4.1</td><td></td><td></td><td>1151690</td></tr>
<tr><td><a href="/tracker/source-package/edk2">edk2</a></td><td>source</td><td>(unstable)</td><td>2026.08+ds-3</td><td></td><td></td><td>1151700</td></tr>
<tr><td><a href="/tracker/source-package/nodejs">nodejs</a></td><td>source</td><td>(unstable)</td><td>24.22.1+dfsg+~cs24.19.2-1</td><td>unimportant</td><td></td><td></td></tr>
</table>`

const testKernelRecord = `{"dataType":"CVE_RECORD","dataVersion":"5.2",
  "cveMetadata":{"cveId":"CVE-2026-98432","assignerShortName":"Linux","state":"PUBLISHED"},
  "containers":{"cna":{"providerMetadata":{"shortName":"Linux"},
    "affected":[
      {"product":"Linux","vendor":"Linux","defaultStatus":"unaffected",
       "versions":[
         {"version":"079096f103faca2dd87342cca6f23d4b34da8871","lessThan":"b3b027ef0cd322bfa839b9aaf5b27551eea54cf6","status":"affected","versionType":"git"}]},
      {"product":"Linux","vendor":"Linux","defaultStatus":"affected",
       "versions":[
         {"version":"4.4","status":"affected"},
         {"version":"0","lessThan":"4.4","status":"unaffected","versionType":"semver"},
         {"version":"5.10.272","lessThanOrEqual":"5.10.*","status":"unaffected","versionType":"semver"},
         {"version":"5.15.223","lessThanOrEqual":"5.15.*","status":"unaffected","versionType":"semver"},
         {"version":"6.1.190","lessThanOrEqual":"6.1.*","status":"unaffected","versionType":"semver"},
         {"version":"6.6.159","lessThanOrEqual":"6.6.*","status":"unaffected","versionType":"semver"},
         {"version":"6.12.113","lessThanOrEqual":"6.12.*","status":"unaffected","versionType":"semver"},
         {"version":"6.18.56","lessThanOrEqual":"6.18.*","status":"unaffected","versionType":"semver"},
         {"version":"7.2.10","lessThanOrEqual":"7.2.*","status":"unaffected","versionType":"semver"},
         {"version":"7.3","lessThanOrEqual":"*","status":"unaffected","versionType":"original_commit_for_fix"}]}]}}}`

const testLibraryRecord = `{"dataType":"CVE_RECORD","dataVersion":"5.2",
  "cveMetadata":{"cveId":"CVE-2026-111497","state":"PUBLISHED"},
  "containers":{"cna":{"affected":[
    {"vendor":"Example","product":"Brotli","defaultStatus":"unaffected",
     "versions":[{"version":"0","lessThan":"1.2.0","status":"affected","versionType":"semver"},
                 {"version":"abc123","lessThan":"def456","status":"affected","versionType":"git"}]},
    {"vendor":"Example","product":"Example Appliance","defaultStatus":"affected",
     "versions":[{"version":"3.0","status":"unaffected"}]}]}}}`

const testDepsJSON = `{"schema_version":"linuxmice.deps.v1","devices":[
  {"device":"server1","status":"ok","findings":[
    {"rule":"vulnerability","severity":"critical","ecosystem":"PyPI","package":"brotli","version":"1.2.0","advisory":"PYSEC-2026-4322","advisories":["PYSEC-2026-4322"],"aliases":["CVE-2026-111497","GHSA-xxxx"],"fixed":"1.2.1","where":["uv tool: ~/.local/share/uv/tools/yt-dlp"],"title":"t","detail":"d","fix":"uv tool upgrade yt-dlp"},
    {"rule":"vulnerability","severity":"info","ecosystem":"npm","package":"brotli-wasm","version":"3.0.0","advisory":"CVE-2026-111497","fixed":"3.0.1","where":["package-lock: /srv/app/package-lock.json (unused)","x"],"unused":"not used (2026-11-08)","title":"t","detail":"d","fix":"npm"},
    {"rule":"vulnerability","severity":"warn","ecosystem":"Go","package":"golang.org/x/net","version":"v0.1.0","advisory":"GO-2026-1","aliases":["CVE-2026-1"],"fixed":"0.2.0","where":["gomod: /srv/x/go.mod"],"title":"t","detail":"d","fix":"go get"}
  ]},
  {"device":"server2","status":"unreachable","findings":[
    {"rule":"vulnerability","severity":"critical","ecosystem":"PyPI","package":"brotli","version":"1.2.0","aliases":["CVE-2026-111497"],"fixed":"1.2.1","title":"t","detail":"d","fix":"f"}
  ]},
  {"device":"server3","status":"ok","findings":[
    {"rule":"vulnerability","severity":"warn","ecosystem":"crates.io","package":"brotli-decompressor","version":"4.0.1","advisories":["RUSTSEC-2026-0100","CVE-2026-111497"],"title":"t","detail":"d","fix":""}
  ]}
]}`

const testNoble = "os=Linux\nkernel=7.0.0-43-generic\nid=ubuntu\ncodename=noble\ninstalled=7.0.0-43-generic\n"

func TestCveIDsAndKernelParsing(t *testing.T) {
	if !cveValidID("CVE-2026-98432") || cveValidID("cve-2026-98432") || cveValidID("CVE-2026") || cveValidID("CVE-2026-98432; rm -rf /") {
		t.Fatal("cveValidID mismatch")
	}
	k, ok := cveParseKernel("7.0.0-38-generic")
	if !ok || k.Series != "7.0" || k.ABI != 38 || k.Flavour != "generic" {
		t.Fatalf("parse kernel: %+v %v", k, ok)
	}
	if k, ok := cveParseKernel("5.15.0-1112-kvm"); !ok || k.Flavour != "kvm" {
		t.Fatalf("kvm: %+v %v", k, ok)
	}
	if _, ok := cveParseKernel("6.6.87.2-microsoft-standard-WSL2"); ok {
		t.Fatal("WSL kernel must not parse as Ubuntu kernel")
	}
	if _, ok := cveParseKernel("25.1.0"); ok {
		t.Fatal("macOS kernel must not parse")
	}
	if s, abi, ok := cveParseFixed("6.8.0-149.149~22.04.1"); !ok || s != "6.8" || abi != 149 {
		t.Fatalf("parse fixed: %s %d %v", s, abi, ok)
	}
	tr := testCveTracker(t)
	if tr.Summary != "ipv4: free inet_opt and ireq_opt after an RCU grace period" || tr.Published != "2026-10-15" {
		t.Fatalf("summary/published: %q %q", tr.Summary, tr.Published)
	}
	if name, st, ok := cvePickPackage(tr, "noble", cveKernel{"7.0", 38, "generic"}); !ok || name != "linux-hwe-7.0" || st.Status != "needed" {
		t.Fatalf("hwe 7.0: %s %+v %v", name, st, ok)
	}
	if name, _, ok := cvePickPackage(tr, "noble", cveKernel{"6.8", 147, "generic"}); !ok || name != "linux" {
		t.Fatalf("noble 6.8: %s %v", name, ok)
	}
	if name, _, ok := cvePickPackage(tr, "noble", cveKernel{"6.8", 1069, "aws"}); !ok || name != "linux-aws" {
		t.Fatalf("aws: %s %v", name, ok)
	}
	if name, _, ok := cvePickPackage(tr, "jammy", cveKernel{"6.8", 140, "generic"}); !ok || name != "linux-hwe-6.8" {
		t.Fatalf("jammy hwe 6.8: %s %v", name, ok)
	}
}

func TestCveProbeReadsHardenFromSnapshotWithoutSudo(t *testing.T) {
	needsPOSIXShell(t)
	dir := t.TempDir()
	snap, bin := filepath.Join(dir, "snap"), filepath.Join(dir, "bin")
	_ = os.MkdirAll(snap, 0o755)
	_ = os.MkdirAll(bin, 0o755)
	logFile := filepath.Join(dir, "asked")
	_ = os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\necho \"$*\" >> "+logFile+"\nexit 1\n"), 0o755)
	_ = os.WriteFile(filepath.Join(snap, "firewall-nft-ruleset"), []byte("table ip filter {\n}\ntable ip lmice_harden {\n\tcounter packets 1 bytes 2 drop\n}\n"), 0o644)
	script := strings.ReplaceAll(cveProbeScript(nil, nil), lmiceroot.SnapshotDir, snap)
	if !strings.HasPrefix(script, "lmr_reads=1\n") || strings.Contains(script, "sudo -n nft") {
		t.Fatal("probe must use lmr_reads=1 and not call sudo -n nft directly")
	}
	run := func(taken int64) (string, string) {
		_ = os.Remove(logFile)
		_ = os.WriteFile(filepath.Join(snap, "taken"), []byte(fmt.Sprintf("%d", taken)), 0o644)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		out, _ := cmd.Output()
		asked, _ := os.ReadFile(logFile)
		return string(out), string(asked)
	}
	now := time.Now().Unix()
	out, asked := run(now)
	if !strings.Contains(out, "harden=on\n") || asked != "" {
		t.Fatalf("fresh snapshot: out=%q asked=%q", out, asked)
	}
	out, asked = run(now - 3600)
	if strings.Contains(out, "harden=on") || !strings.Contains(asked, "-n true") {
		t.Fatalf("stale snapshot: out=%q asked=%q", out, asked)
	}
}

func TestCveUbuntuVerdictsAndFindings(t *testing.T) {
	tr := testCveTracker(t)
	v := cveJudge(tr, testCveDevice("vps"), cveParseAnswer("os=Linux\nkernel=6.8.0-147-generic\nid=ubuntu\ncodename=noble\ninstalled=6.8.0-147-generic\n"))
	if v.Verdict != "waiting" || !strings.Contains(v.Detail, "6.8.0-149.149") {
		t.Fatalf("noble pending: %+v", v)
	}
	v = cveJudge(tr, testCveDevice("old"), cveParseAnswer("os=Linux\nkernel=6.8.0-140-generic\nid=ubuntu\ncodename=jammy\ninstalled=6.8.0-140-generic\n"))
	if v.Verdict != "update" || !strings.Contains(v.Fix, "lmice fleet exec old") {
		t.Fatalf("jammy old: %+v", v)
	}
	v = cveJudge(tr, testCveDevice("staged"), cveParseAnswer("os=Linux\nkernel=6.8.0-140-generic\nid=ubuntu\ncodename=jammy\ninstalled=6.8.0-150-generic\n"))
	if v.Verdict != "reboot" {
		t.Fatalf("staged: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("new"), cveParseAnswer("os=Linux\nkernel=6.8.0-149-generic\ncodename=jammy\n")); v.Verdict != "fixed" {
		t.Fatalf("fixed: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("eol"), cveParseAnswer("os=Linux\nkernel=6.5.0-44-generic\ncodename=jammy\n")); v.Verdict != "ignored" {
		t.Fatalf("eol: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("mint"), cveParseAnswer("os=Linux\nkernel=7.0.0-38-generic\nid=linuxmint\ncodename=noble\npretty=Linux Mint 22.3\n")); v.Verdict != "waiting" || v.Package != "linux-hwe-7.0" {
		t.Fatalf("mint: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("wsl"), cveParseAnswer("os=Linux\nkernel=6.6.87.2-microsoft-standard-WSL2\nid=ubuntu\ncodename=noble\n")); v.Verdict != "no-tracker" {
		t.Fatalf("wsl: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("mac"), cveParseAnswer("os=Darwin\nkernel=25.1.0\n")); v.Verdict != "no-tracker" {
		t.Fatalf("mac: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("other"), cveParseAnswer("os=Linux\nkernel=6.17.5-300.fc43.x86_64\nid=fedora\ncodename=\npretty=Fedora Linux 43\n")); v.Verdict != "no-tracker" || !strings.Contains(v.Detail, "Fedora Linux") {
		t.Fatalf("fedora: %+v", v)
	}

	srv := testCveDevice("vps")
	srv.Kind = "server"
	if v := cveJudge(tr, srv, cveParseAnswer("os=Linux\nkernel=6.8.0-140-generic\ncodename=jammy\n")); v.Fix != "lmice servers update -d vps" {
		t.Fatalf("server fix: %q", v.Fix)
	}

	// Pick servers skips route unless explicitly named
	all := []cveServer{{Name: "vps", SSH: "vps"}, {Name: "vps-wg", SSH: "vps-wg", Route: true}}
	if got := cvePickServers(all, nil); len(got) != 1 || got[0].Name != "vps" {
		t.Fatalf("pick default: %+v", got)
	}
	if got := cvePickServers(all, []string{"vps-wg"}); len(got) != 1 || got[0].Name != "vps-wg" {
		t.Fatalf("pick route: %+v", got)
	}

	// Findings & harden severity
	pending := cveParseAnswer("os=Linux\nkernel=6.8.0-147-generic\nid=ubuntu\ncodename=noble\ninstalled=6.8.0-147-generic\n")
	openDev := cveJudge(tr, testCveDevice("open"), pending)
	heldDev := cveJudge(tr, testCveDevice("held"), pending)
	heldDev.Hardened = "on, at boot (" + cveHardenRules(true) + ")"
	found := cveFindings(CveAdvisory{ID: "CVE-2026-98432", Devices: []CveDeviceVerdict{openDev, heldDev}})
	if len(found) != 2 || found[0].Severity != "warn" || found[1].Severity != "info" {
		t.Fatalf("findings: %+v", found)
	}
	if !strings.HasPrefix(found[0].Fix, "until then, for a bug in IPv4 options handling: lmice harden apply --device open; when Ubuntu ships it: ") {
		t.Fatalf("open fix: %q", found[0].Fix)
	}
}

func TestCveDpkgCmpAndDebianTracker(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"6.12.113-1", "6.12.107-1", 1},
		{"6.12.113-1", "6.12.113-1", 0},
		{"6.12.113-1~deb12u1", "6.12.113-1", -1},
		{"6.12.115-2~deb12u1", "6.12.113-1~deb12u1", 1},
		{"6.12.9-1", "6.12.10-1", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0a-1", "1.0-1", 1},
		{"1.0+b1", "1.0", 1},
		{"1.1.0-2ubuntu0.1", "1.1.0-2", 1},
		{"1.1.0-2+deb13u1", "1.1.0-2+deb13u2", -1},
		{"0:1.0-1", "1.0-1", 0},
		{"1.0~~", "1.0~", -1},
		{"1.0~rc1", "1.0~beta1", 1},
		{"1.0.7-6ubuntu0.1", "1.0.7-6ubuntu0.1+esm1", -1},
		{"8.0.133-8.0.33-0ubuntu1~24.04.1", "8.0.133-8.0.33-0ubuntu1", -1},
	}
	for _, c := range cases {
		if got := cveDpkgCmp(c.a, c.b); got != c.want {
			t.Errorf("dpkgCmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := cveDpkgCmp(c.b, c.a); got != -c.want {
			t.Errorf("dpkgCmp(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}

	d := cveParseDebian(testDebian98432)
	if len(d.Suites) != 7 || cveDebianStable(d, "linux") != "trixie" {
		t.Fatalf("debian parse: %d suites, stable=%q", len(d.Suites), cveDebianStable(d, "linux"))
	}
	side := cveDebianSide(d, "linux", "trixie")
	if side.Status != "fixed" || side.FixedVersion != "6.12.113-1" || side.Shipped != "6.12.116-1" || side.Origin != "DSA-6568-1" {
		t.Fatalf("trixie side: %+v", side)
	}
	if forky := cveDebianSide(d, "linux", "forky"); forky.Status != "fixed" || forky.FixedVersion != "7.2.10-1" {
		t.Fatalf("forky side: %+v", forky)
	}
	if buster := cveDebianSide(d, "linux", "buster"); buster.Status != "absent" {
		t.Fatalf("buster side: %+v", buster)
	}

	ds := cveParseDebian(testDebianStates)
	if ds.Fixes[2].Urgency != "low & slow" {
		t.Fatalf("html entity unescape: %q", ds.Fixes[2].Urgency)
	}
	if cveDebianSide(ds, "linux", "bullseye").Status != "end-of-life" ||
		cveDebianSide(ds, "linux", "bookworm").Status != "not-affected" ||
		cveDebianSide(ds, "linux", "trixie").Status != "vulnerable" ||
		cveDebianSide(ds, "linux", "sid").Status != "undetermined" {
		t.Fatal("debian states mismatch")
	}

	// Debian device + Ubuntu sees Debian ahead
	tr := testCveTracker(t)
	tr.Debian = &d
	trixie := "os=Linux\nkernel=6.12.43+deb13-arm64\nid=debian\ncodename=trixie\nbuild=#1 SMP PREEMPT_DYNAMIC Debian 6.12.107-1 (2026-10-01)\ninstalled_version=6.12.107-1\n"
	if v := cveJudge(tr, testCveDevice("srv"), cveParseAnswer(trixie)); v.Verdict != "update" || v.Tracker != "debian" || v.Package != "linux" {
		t.Fatalf("debian update: %+v", v)
	}
	lmde := "os=Linux\nkernel=6.12.43+deb13-amd64\nid=linuxmint\ncodename=gigi\ndebian=trixie\nbuild=#1 SMP PREEMPT_DYNAMIC Debian 6.12.43-1 (2025-08-27)\n"
	if v := cveJudge(tr, testCveDevice("lmde"), cveParseAnswer(lmde)); v.Verdict != "update" || v.Release != "trixie" {
		t.Fatalf("lmde: %+v", v)
	}
	vps := testCveDevice("vps")
	vps.Kind = "server"
	uv := cveJudge(tr, vps, cveParseAnswer("os=Linux\nkernel=6.8.0-147-generic\nid=ubuntu\ncodename=noble\ninstalled=6.8.0-147-generic\n"))
	adv := CveAdvisory{
		ID:      "CVE-2026-98432",
		Status:  "ok",
		Devices: []CveDeviceVerdict{uv},
		Debian:  CveDebianAdvisory{Status: "ok", Stable: "trixie", Fixes: d.Fixes},
	}
	found := cveFindings(adv)
	if len(found) != 1 || !strings.HasSuffix(found[0].Text, "; Debian trixie has shipped the fix (6.12.113-1, DSA-6568-1)") {
		t.Fatalf("debian ahead finding: %+v", found)
	}
	if s := cveSummarize(adv); !strings.Contains(s, "Debian trixie has shipped the fix (6.12.113-1, DSA-6568-1), which Ubuntu has not for vps") {
		t.Fatalf("debian ahead summary: %q", s)
	}
}

func TestCveLibraryPackagesPinsAndDeps(t *testing.T) {
	tr := testCvePackageTracker(t)
	d := cveParseDebian(testDebian111497)
	tr.Debian = &d

	// Fixed brotli
	v := cveJudge(tr, testCveDevice("server1"), cveParseAnswer(testNoble+"deb:libbrotli1:amd64=brotli 1.1.0-2ubuntu0.1\n"))
	if v.Verdict != "fixed" || v.Package != "brotli" || cveDebianCell(v.Debian) != "trixie: fixed 1.1.0-2+deb13u1" {
		t.Fatalf("fixed brotli: %+v", v)
	}
	// Pinned-out derivative build
	v = cveJudge(tr, testCveDevice("laptop"), cveParseAnswer(testNoble+"deb:libbrotli1:amd64=brotli 1.1.0-2deriv1\ndebpolicy:libbrotli1:amd64=1.1.0-2deriv1 1.1.0-2deriv1@700 1.1.0-2ubuntu0.1@500 1.1.0-2@500\n"))
	if v.Verdict != "update" || v.Fix != "lmice fleet exec laptop -- 'sudo apt-get install libbrotli1:amd64=1.1.0-2ubuntu0.1'" {
		t.Fatalf("pinned out: %+v", v)
	}
	// None installed
	v = cveJudge(tr, testCveDevice("server1"), cveParseAnswer(testNoble))
	if v.Verdict != "not-affected" || v.Detail != "none of brotli, dotnet8 is installed" {
		t.Fatalf("none installed: %+v", v)
	}
	// ESM fix
	v = cveJudge(tr, testCveDevice("older"), cveParseAnswer("os=Linux\nkernel=5.4.0-200-generic\nid=ubuntu\ncodename=focal\ndeb:libbrotli1=brotli 1.0.7-6ubuntu0.1\n"))
	if v.Verdict != "update" || !strings.Contains(v.Detail, "Ubuntu Pro's ESM") {
		t.Fatalf("esm: %+v", v)
	}

	// Deps matching + merging onto a fixed device
	var dr cveDepsReport
	if err := json.Unmarshal([]byte(testDepsJSON), &dr); err != nil {
		t.Fatal(err)
	}
	ids := []string{"CVE-2026-111497", "CVE-2026-1"}
	hits := cveDepsHits(dr, ids)
	if len(hits[cveDepsKey{"server1", "CVE-2026-111497"}]) != 2 || len(hits[cveDepsKey{"server2", "CVE-2026-111497"}]) != 0 {
		t.Fatalf("deps hits: %+v", hits)
	}
	fixed := cveJudge(tr, testCveDevice("server1"), cveParseAnswer(testNoble+"deb:libbrotli1:amd64=brotli 1.1.0-2ubuntu0.1\n"))
	merged := cveAddDeps(fixed, hits[cveDepsKey{"server1", "CVE-2026-111497"}], false)
	if merged.Verdict != "update" || merged.Tracker != "osv" || merged.Fix != "uv tool upgrade yt-dlp" || merged.Debian != nil {
		t.Fatalf("merged deps: %+v", merged)
	}

	// Deps lookup called once, skipped when runner == nil
	var asked [][]string
	st, gotHits := cveDepsLookup(func(args []string) (cveDepsReport, error) {
		asked = append(asked, args)
		return dr, nil
	}, ids, nil)
	if st.Status != "ok" || len(asked) != 1 || !slices.Equal(asked[0], []string{"deps", "--fleet", "--format", "json"}) || len(gotHits) == 0 {
		t.Fatalf("deps lookup: st=%+v asked=%v", st, asked)
	}
	st, gotHits = cveDepsLookup(nil, ids, nil)
	if st.Status != "skipped" || len(gotHits) != 0 {
		t.Fatalf("deps skipped: st=%+v", st)
	}
}

func TestCveArchAndOmarchyRecordJudging(t *testing.T) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(testKernelRecord), &raw); err != nil {
		t.Fatal(err)
	}
	rec := cveParseRecord(raw)
	tr := cveTracker{Record: &rec}
	arch := func(kernel, extra string) map[string]string {
		return cveParseAnswer("os=Linux\nkernel=" + kernel + "\nid=arch\ncodename=\npretty=Arch Linux\n" + extra)
	}
	if v := cveJudge(tr, testCveDevice("laptop"), arch("7.2.14-arch1-1", "kmod:7.2.14-arch1-1=linux\n")); v.Verdict != "fixed" || v.Tracker != "cve-record" || v.FixedVersion != "7.2.10" {
		t.Fatalf("arch fixed: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("laptop"), arch("7.2.9-arch1-1", "pac:linux=7.2.9.arch1-1\nkmod:7.2.9-arch1-1=linux\n")); v.Verdict != "update" || v.Fix != "lmice fleet exec laptop -- 'sudo pacman -Syu'" {
		t.Fatalf("arch update: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("laptop"), arch("7.2.9-arch1-1", "pac:linux=7.2.14.arch1-1\n")); v.Verdict != "reboot" || v.Fix != "restart laptop" {
		t.Fatalf("arch reboot: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("old"), arch("6.17.5-arch1-1", "")); v.Verdict != "waiting" || v.TrackerStatus != "no-fix-in-series" {
		t.Fatalf("arch no-fix-in-series: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("ancient"), arch("4.1.3-1-arch", "")); v.Verdict != "not-affected" {
		t.Fatalf("arch ancient: %+v", v)
	}
	if v := cveJudge(tr, testCveDevice("new"), arch("7.3.2-arch1-1", "")); v.Verdict != "fixed" || v.FixedVersion != "7.3" {
		t.Fatalf("arch mainline: %+v", v)
	}

	// Omarchy update command
	om := cveJudge(tr, testCveDevice("laptop"), cveParseAnswer("os=Linux\nkernel=7.2.9-omarchy1-1\nid=omarchy\nid_like=arch\npretty=Omarchy\nkmod:7.2.9-omarchy1-1=linux-omarchy\n"))
	if om.Verdict != "update" || om.Fix != `lmice fleet exec laptop -- 'bash -lc "omarchy update -y"'` {
		t.Fatalf("omarchy: %+v", om)
	}

	// Arch library package by exact name
	var libRaw map[string]any
	if err := json.Unmarshal([]byte(testLibraryRecord), &libRaw); err != nil {
		t.Fatal(err)
	}
	libRec := cveParseRecord(libRaw)
	libTr := cveTracker{Record: &libRec}
	if v := cveJudge(libTr, testCveDevice("laptop"), arch("7.2.14-arch1-1", "pac:brotli=1.1.0-2\n")); v.Verdict != "update" || v.FixedVersion != "1.2.0" || !strings.Contains(v.Detail, "Example Example Appliance") {
		t.Fatalf("arch lib update: %+v", v)
	}
	if v := cveJudge(libTr, testCveDevice("laptop"), arch("7.2.14-arch1-1", "pac:brotli=1:1.2.0-1\n")); v.Verdict != "fixed" {
		t.Fatalf("arch lib fixed: %+v", v)
	}
	if v := cveJudge(libTr, testCveDevice("laptop"), arch("7.2.14-arch1-1", "pac:openssl=3.5.0-1\n")); v.Verdict != "unknown" || !strings.Contains(v.Detail, "not judged:") {
		t.Fatalf("arch lib unmatched: %+v", v)
	}
}

func TestCveFetchUbuntuRetriesOnReset(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"priority":"medium","published":"2026-10-01T00:00:00","updated_at":"2026-10-02T00:00:00","description":"desc","packages":[]}`))
	}))
	defer srv.Close()

	oldURL := cveUbuntuBaseURL
	oldWait := cveRetryWait
	cveUbuntuBaseURL = srv.URL
	cveRetryWait = time.Millisecond
	t.Cleanup(func() {
		cveUbuntuBaseURL = oldURL
		cveRetryWait = oldWait
	})

	tr, err := cveFetchUbuntu("CVE-2026-98432")
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if attempts.Load() < 2 || tr.Priority != "medium" {
		t.Fatalf("attempts=%d priority=%q", attempts.Load(), tr.Priority)
	}
}

func TestCveRunCLIAndNoDepsFlag(t *testing.T) {
	oldUbuntu := cveFetchUbuntuFn
	oldDebian := cveFetchDebianFn
	oldRecord := cveFetchRecordFn
	oldFleet := cveLoadFleetFn
	oldServers := cveLoadServersFn
	oldProbe := cveProbeDeviceFn
	oldDeps := cveRunDepsFunc
	t.Cleanup(func() {
		cveFetchUbuntuFn = oldUbuntu
		cveFetchDebianFn = oldDebian
		cveFetchRecordFn = oldRecord
		cveLoadFleetFn = oldFleet
		cveLoadServersFn = oldServers
		cveProbeDeviceFn = oldProbe
		cveRunDepsFunc = oldDeps
	})

	tr := testCveTracker(t)
	d := cveParseDebian(testDebian98432)
	cveFetchUbuntuFn = func(id string) (cveTracker, error) { return tr, nil }
	cveFetchDebianFn = func(id string) (cveDebianTracker, error) { return d, nil }
	cveFetchRecordFn = func(id string) (cveRecord, error) { return cveRecord{}, errors.New("404") }
	cveLoadFleetFn = func(config string) (string, []cveFleetTarget, error) {
		return "box", []cveFleetTarget{{ID: "box"}}, nil
	}
	cveLoadServersFn = func() ([]cveServer, error) { return nil, nil }
	cveProbeDeviceFn = func(this string, target cveFleetTarget, script string) (string, error) {
		return "os=Linux\nkernel=6.8.0-140-generic\nid=ubuntu\ncodename=jammy\ninstalled=6.8.0-140-generic\n", nil
	}
	depsCalled := false
	cveRunDepsFunc = func(args []string) (cveDepsReport, error) {
		depsCalled = true
		return cveDepsReport{}, nil
	}

	var buf bytes.Buffer
	if err := runCve(cli.Options{JSON: true, Rest: []string{"--no-deps", "CVE-2026-98432"}}, &buf); err != nil {
		t.Fatalf("runCve --no-deps: %v", err)
	}
	if depsCalled {
		t.Fatal("--no-deps must not call lmice deps")
	}
	var report CveReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("json parse: %v\n%s", err, buf.String())
	}
	if report.SchemaVersion != "linuxmice.cve.v1" || len(report.Advisories) != 1 || report.Advisories[0].Deps.Status != "skipped" {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(report.Advisories[0].Devices) != 1 || report.Advisories[0].Devices[0].Verdict != "update" {
		t.Fatalf("unexpected verdict: %+v", report.Advisories[0].Devices)
	}

	buf.Reset()
	if err := runCve(cli.Options{Rest: []string{"CVE-2026-98432"}}, &buf); err != nil {
		t.Fatalf("runCve text: %v", err)
	}
	if !depsCalled {
		t.Fatal("normal cve run must ask lmice deps")
	}
	if !strings.Contains(buf.String(), "CVE-2026-98432") || !strings.Contains(buf.String(), "1 can update") {
		t.Fatalf("unexpected text:\n%s", buf.String())
	}
}
