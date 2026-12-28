//go:build !windows

package lmiceroot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hardenSandbox puts harden's files and the multipath TCP switch into a
// temporary folder, with nft and systemctl faked.
func hardenSandbox(t *testing.T, nft string) string {
	t.Helper()
	dir := sandbox(t)
	fake(t, dir, "nft", nft)
	fake(t, dir, "systemctl", "")
	fake(t, dir, "modprobe", "")
	old := []string{hardenFile, hardenRunFile, hardenUnit, hardenSysctl, mptcpKnob, hardenModprobe, hardenRunModprobe, sctpLoaded}
	hardenFile, hardenRunFile = filepath.Join(dir, "etc", "harden.nft"), filepath.Join(dir, "run", "harden.nft")
	hardenUnit, hardenSysctl, mptcpKnob = filepath.Join(dir, "etc", "lmice-harden.service"), filepath.Join(dir, "etc", "90-lmice-harden.conf"), filepath.Join(dir, "mptcp")
	hardenModprobe, hardenRunModprobe, sctpLoaded = filepath.Join(dir, "etc", "modprobe.d", "lmice-harden.conf"), filepath.Join(dir, "run", "modprobe.d", "lmice-harden.conf"), filepath.Join(dir, "sys-module-sctp")
	os.WriteFile(mptcpKnob, []byte("1\n"), 0o644)
	t.Cleanup(func() {
		hardenFile, hardenRunFile, hardenUnit, hardenSysctl, mptcpKnob = old[0], old[1], old[2], old[3], old[4]
		hardenModprobe, hardenRunModprobe, sctpLoaded = old[5], old[6], old[7]
	})
	return dir
}

func TestHardenApplyAndOff(t *testing.T) {
	dir := hardenSandbox(t, "")
	code, out, errb := run(nil, "harden", "apply")
	if code != 0 || out != "applied=yes\n" {
		t.Fatalf("apply: %d %q %q", code, out, errb)
	}
	nft := filepath.Join(dir, "bin", "nft")
	if raw, _ := os.ReadFile(hardenFile); string(raw) != HardenRules {
		t.Errorf("rules: %q", raw)
	}
	if raw, _ := os.ReadFile(hardenUnit); !strings.Contains(string(raw), "ExecStart="+nft+" -f /etc/linuxmice/harden.nft\n") {
		t.Errorf("unit: %q", raw)
	}
	if raw, _ := os.ReadFile(hardenSysctl); string(raw) != HardenSysctlText {
		t.Errorf("sysctl: %q", raw)
	}
	if raw, _ := os.ReadFile(mptcpKnob); string(raw) != "0\n" {
		t.Errorf("mptcp: %q", raw)
	}
	if raw, _ := os.ReadFile(hardenModprobe); string(raw) != HardenModprobeText {
		t.Errorf("modprobe: %q", raw)
	}
	log := calls(dir)
	if strings.Contains(log, "modprobe -r") {
		t.Errorf("unloaded an SCTP that was not loaded:\n%s", log)
	}
	for _, want := range []string{"nft -c -f " + hardenFile + ".new", "systemctl daemon-reload", "systemctl enable lmice-harden.service", "nft -f " + hardenFile} {
		if !strings.Contains(log, want) {
			t.Errorf("did not run %q:\n%s", want, log)
		}
	}
	code, out, _ = run(nil, "harden", "off")
	day := time.Now().Format("20060102")
	if code != 0 || out != "off=yes\n" || !exists(hardenFile+".bak-"+day) || !exists(hardenUnit+".bak-"+day) || exists(hardenFile) || exists(hardenModprobe) || !exists(hardenModprobe+".bak-"+day) {
		t.Errorf("off: %d %q", code, out)
	}
	if raw, _ := os.ReadFile(mptcpKnob); string(raw) != "1\n" {
		t.Errorf("mptcp after off: %q", raw)
	}
	r := records(t)
	if len(r) != 2 || r[0]["action"] != "root.harden.apply" || r[1]["action"] != "root.harden.off" {
		t.Errorf("records: %v", r)
	}
}

// The IPv6 fragments table (CVE-2026-139281) comes with the IPv4 one: in
// the rules, deleted when the unit stops and by off; a rules file and unit
// from before it are kept as .bak-DATE, and applying again keeps nothing
// more.
func TestHardenDropsIPv6FragmentsAndKeepsWhatItReplaces(t *testing.T) {
	dir := hardenSandbox(t, "")
	for _, want := range []string{"table ip6 lmice_harden6 {", "type filter hook prerouting priority -450; policy accept;", "iif != lo exthdr frag exists counter drop", "delete table ip6 lmice_harden6\n"} {
		if !strings.Contains(HardenRules, want) {
			t.Errorf("rules lack %q", want)
		}
	}
	nft := filepath.Join(dir, "bin", "nft")
	unit := HardenUnitText(nft)
	for _, want := range []string{"ExecStop=-" + nft + " delete table ip lmice_harden\n", "ExecStop=-" + nft + " delete table ip6 lmice_harden6\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	// A device hardened before: the IPv4 table alone, and the old unit.
	oldRules := HardenRules[:strings.Index(HardenRules, "# Drop incoming IPv6")]
	os.MkdirAll(filepath.Dir(hardenFile), 0o755)
	os.WriteFile(hardenFile, []byte(oldRules), 0o644)
	os.WriteFile(hardenUnit, []byte("[Unit]\nold\n"), 0o644)
	if code, out, errb := run(nil, "harden", "apply", "--keep-mptcp", "--keep-sctp"); code != 0 || !strings.HasSuffix(out, "applied=yes\n") {
		t.Fatalf("apply: %d %q %q", code, out, errb)
	}
	day := time.Now().Format("20060102")
	if raw, _ := os.ReadFile(hardenFile + ".bak-" + day); string(raw) != oldRules {
		t.Errorf("old rules not kept: %q", raw)
	}
	if raw, _ := os.ReadFile(hardenUnit + ".bak-" + day); string(raw) != "[Unit]\nold\n" {
		t.Errorf("old unit not kept: %q", raw)
	}
	if raw, _ := os.ReadFile(hardenFile); string(raw) != HardenRules {
		t.Errorf("rules: %q", raw)
	}
	// Twice is the same: nothing new kept aside.
	if code, _, _ := run(nil, "harden", "apply", "--keep-mptcp", "--keep-sctp"); code != 0 {
		t.Fatal("second apply failed")
	}
	if baks, _ := filepath.Glob(filepath.Join(filepath.Dir(hardenFile), "*.bak-*")); len(baks) != 2 {
		t.Errorf("applying twice kept more: %v", baks)
	}
	// A rules file changed by hand since: kept again, under its own name.
	os.WriteFile(hardenFile, []byte("# by hand\n"), 0o644)
	run(nil, "harden", "apply", "--keep-mptcp", "--keep-sctp")
	if raw, _ := os.ReadFile(hardenFile + ".bak-" + day + "-2"); string(raw) != "# by hand\n" {
		t.Errorf("hand change not kept: %q", raw)
	}
	run(nil, "harden", "off")
	if raw, _ := os.ReadFile(hardenFile + ".bak-" + day); string(raw) != oldRules {
		t.Errorf("off overwrote the copy apply kept: %q", raw)
	}
	if raw, _ := os.ReadFile(hardenFile + ".bak-" + day + "-3"); string(raw) != HardenRules {
		t.Errorf("off did not keep the rules beside it: %q", raw)
	}
	if log := calls(dir); !strings.Contains(log, "nft delete table ip lmice_harden\n") || !strings.Contains(log, "nft delete table ip6 lmice_harden6\n") {
		t.Errorf("off did not delete both tables:\n%s", log)
	}
}

func TestHardenUntilRebootWritesNothingThatLasts(t *testing.T) {
	hardenSandbox(t, "")
	if code, out, _ := run(nil, "harden", "apply", "--until-reboot", "--keep-mptcp"); code != 0 || out != "mptcp=kept (--keep-mptcp)\napplied=yes\n" {
		t.Errorf("apply: %d %q", code, out)
	}
	if exists(hardenFile) || exists(hardenUnit) || exists(hardenSysctl) || exists(hardenModprobe) || !exists(hardenRunFile) || !exists(hardenRunModprobe) {
		t.Error("wrote a lasting file")
	}
	if raw, _ := os.ReadFile(mptcpKnob); string(raw) != "1\n" {
		t.Errorf("--keep-mptcp changed it: %q", raw)
	}
}

func TestHardenSCTPLoadedIsUnloadedAndKeptWhenAsked(t *testing.T) {
	dir := hardenSandbox(t, "")
	os.MkdirAll(sctpLoaded, 0o755)
	if code, out, _ := run(nil, "harden", "apply"); code != 0 || out != "applied=yes\n" {
		t.Fatalf("apply: %d %q", code, out)
	}
	if !strings.Contains(calls(dir), "modprobe -r sctp") {
		t.Errorf("a loaded SCTP was not unloaded:\n%s", calls(dir))
	}
	dir = hardenSandbox(t, "")
	if code, out, _ := run(nil, "harden", "apply", "--keep-sctp"); code != 0 || out != "sctp=kept (--keep-sctp)\napplied=yes\n" {
		t.Errorf("apply --keep-sctp: %d %q", code, out)
	}
	if exists(hardenModprobe) || strings.Contains(calls(dir), "modprobe") {
		t.Error("--keep-sctp blocked or unloaded SCTP")
	}
}

func TestHardenRulesNftRefusesAreNotLoaded(t *testing.T) {
	dir := hardenSandbox(t, `[ "$1" = -c ] && exit 1; true`)
	code, out, _ := run(nil, "harden", "apply")
	if code != 1 || !strings.HasPrefix(out, "error=nft refused the rules") {
		t.Errorf("apply: %d %q", code, out)
	}
	if exists(hardenFile) || exists(hardenFile+".new") || strings.Contains(calls(dir), "nft -f") {
		t.Error("loaded or kept rules nft refused")
	}
}

func TestHardenStatusReadsAsTheProbeDid(t *testing.T) {
	dir := hardenSandbox(t, `[ "$1 $2 $3 $4" = "list table ip lmice_harden" ] && printf 'table ip lmice_harden {\n\tchain prerouting {\n\t\tmeta l4proto tcp ip hdrlength gt 5 counter packets 7 bytes 420 drop\n\t}\n}\n' && exit 0
[ "$1 $2 $3 $4" = "list table ip6 lmice_harden6" ] && printf 'table ip6 lmice_harden6 {\n\tchain prerouting {\n\t\tiif != "lo" exthdr frag exists counter packets 3 bytes 3900 drop\n\t}\n}\n' && exit 0
exit 1`)
	fake(t, dir, "ss", `echo 'LISTEN 0 4096 *:8090 *:* users:(("pocketbase",pid=9,fd=7))'`)
	code, out, _ := run(nil, "harden", "status")
	if code != 0 || out != "options=on\ndropped=7\nfragments=on\nfragments_dropped=3\nlistener=*:8090|pocketbase\n" {
		t.Errorf("status: %d %q", code, out)
	}
	dir = hardenSandbox(t, `exit 1`)
	fake(t, dir, "ss", "")
	if _, out, _ := run(nil, "harden", "status"); out != "options=off\nfragments=off\n" {
		t.Errorf("off: %q", out)
	}
	// Hardened before the fragments rule: the IPv4 table alone.
	dir = hardenSandbox(t, `[ "$3" = ip ] && exit 0; exit 1`)
	fake(t, dir, "ss", "")
	if _, out, _ := run(nil, "harden", "status"); out != "options=on\ndropped=\nfragments=off\n" {
		t.Errorf("IPv4 only: %q", out)
	}
	if r := records(t); len(r) != 0 {
		t.Errorf("status was logged: %v", r)
	}
}
