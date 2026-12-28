package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/lmiceroot"
)

// wearSample is one of lmiceroot's smartctl samples as the service keeps
// it, read an hour ago.
func wearSample(t *testing.T, name string) lmiceroot.DiskWear {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("lmiceroot", "testdata", "smartctl", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	w := lmiceroot.ParseSmartctl(raw)
	w.Read = time.Now().Add(-time.Hour).Unix()
	return w
}

// wearFacts are health's facts of a probe service that read these disks.
func wearFacts(t *testing.T, disks ...lmiceroot.DiskWear) string {
	t.Helper()
	raw, err := json.Marshal(lmiceroot.DiskWearRead{T: time.Now().Add(-time.Hour).Unix(), Disks: disks})
	if err != nil {
		t.Fatal(err)
	}
	return "disk_wear_probe=1\ndisk_wear_read=" + string(raw) + "\n"
}

func TestTheDisksWearIsJudged(t *testing.T) {
	worn := judgeDiskWear(wearSample(t, "hdd-worn"))
	why := strings.Join(worn.Why, "; ")
	if worn.Judgment != "warn" || !strings.Contains(why, "12 reallocated sectors, 13 reallocation events") || !strings.Contains(why, "Load_Cycle_Count 2992121, its normalized value down to 1 (threshold 0)") || len(worn.Why) != 2 {
		t.Fatalf("worn: %+v", worn)
	}
	if !strings.Contains(worn.Meaning, "do not keep the only copy of anything on it") {
		t.Fatalf("worn meaning: %s", worn.Meaning)
	}
	failing := judgeDiskWear(wearSample(t, "hdd-failing"))
	why = strings.Join(failing.Why, "; ")
	for _, want := range []string{"FAILED", "2104 sectors pending", "2104 sectors the disk's own scan could not read", "412 errors it could not correct", "last self-test (Extended offline, at hour 47801) failed: Completed: read failure", "3912 reallocated sectors"} {
		if !strings.Contains(why, want) {
			t.Errorf("failing: no %q in %s", want, why)
		}
	}
	// Seagate's spin retries sit at 100 against 97 from new, and a
	// temperature's value is the temperature: neither is wear.
	if failing.Judgment != "fail" || strings.Contains(why, "Spin_Retry") || strings.Contains(why, "Airflow") || !strings.HasPrefix(failing.Meaning, "failing: copy what is on it") {
		t.Fatalf("failing: %+v", failing)
	}
	for _, name := range []string{"ssd-ok", "nvme"} {
		if ok := judgeDiskWear(wearSample(t, name)); ok.Judgment != "ok" || len(ok.Why) != 0 || ok.Meaning != "no sign of wear" {
			t.Errorf("%s: %+v", name, ok)
		}
	}

	nvme := wearSample(t, "nvme")
	nvme.NVMe.PercentageUsed, nvme.NVMe.AvailableSpare = 85, 15
	if r := judgeDiskWear(nvme); r.Judgment != "warn" || strings.Join(r.Why, "; ") != "spare blocks at 15%, near their threshold of 10%; 85% of its rated writes used" {
		t.Fatalf("nvme worn: %+v", r)
	}
	nvme.NVMe.CriticalWarning, nvme.NVMe.AvailableSpare = 0x05, 5
	if r := judgeDiskWear(nvme); r.Judgment != "fail" || !strings.Contains(strings.Join(r.Why, "; "), "NVMe critical warning: spare below its threshold, reliability degraded; spare blocks at 5%, below their threshold of 10%") {
		t.Fatalf("nvme failing: %+v", r)
	}

	cable := wearSample(t, "ssd-ok")
	crc := uint64(240)
	cable.CRCErrors = &crc
	if r := judgeDiskWear(cable); r.Judgment != "warn" || !strings.HasPrefix(r.Meaning, "its link to the computer") {
		t.Fatalf("cable: %+v", r)
	}
	asleep := lmiceroot.DiskWear{Name: "sdd", Asleep: true}
	if r := judgeDiskWear(asleep); r.Judgment != "unknown" || !strings.Contains(r.Meaning, "standby") {
		t.Fatalf("asleep: %+v", r)
	}
}

// Health: one line a disk, a worn or failing disk a finding with what to
// do, and the JSON's fields.
func TestHealthShowsEachDisksWear(t *testing.T) {
	r := parseHealth("os=Linux\n" + wearFacts(t, wearSample(t, "hdd-worn"), wearSample(t, "nvme"), wearSample(t, "hdd-failing")))
	r.Device = "laptop"
	evaluateHealth(&r)
	if r.Status != "critical" || len(r.DiskWear) != 3 {
		t.Fatalf("%s %s %d", r.Status, r.Detail, len(r.DiskWear))
	}
	var codes []string
	for _, f := range r.Findings {
		codes = append(codes, f.Code+":"+f.Severity)
		if f.Code == "disk-wear-sda" && (!strings.HasPrefix(f.Detail, "sda (WDC WD5000LPVX-22V0TT0, HDD, 500 GB) is wearing out") || !strings.Contains(f.Fix, "lmice hardware --device laptop")) {
			t.Errorf("sda: %+v", f)
		}
	}
	if strings.Join(codes, " ") != "disk-wear-sda:warn disk-wear-sdb:critical" {
		t.Fatalf("findings: %v", codes)
	}
	text := textHealth(r)
	for _, want := range []string{
		"  disk     sda (WDC WD5000LPVX-22V0TT0, HDD, 500 GB), 32921 h on: warn - 12 reallocated sectors",
		"; wearing out: it still works, but do not keep the only copy of anything on it, and plan to replace it",
		"  disk     nvme0 (Samsung SSD 970 EVO Plus 1TB, NVMe, 1000 GB), 6411 h on: ok\n",
		"  disk     sdb (ST1000DM003-1CH162, HDD, 1000 GB), 47830 h on: fail - SMART's own overall result is FAILED",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	raw, _ := json.Marshal(r)
	var back struct {
		DiskWear []map[string]any `json:"disk_wear"`
	}
	json.Unmarshal(raw, &back)
	if d := back.DiskWear[0]; d["judgment"] != "warn" || d["reallocated_sectors"] != 12.0 || d["power_on_hours"] != 32921.0 || d["smart_passed"] != true || d["name"] != "sda" {
		t.Fatalf("json: %v", d)
	}
	// Read back from a device's report, the caller judges it again.
	var again HealthReport
	json.Unmarshal(raw, &again)
	again.DiskWear[0].Judgment = "ok"
	evaluateHealth(&again)
	if again.DiskWear[0].Judgment != "warn" {
		t.Fatalf("not judged again: %+v", again.DiskWear[0])
	}

	// Attention lists each as an item of its own.
	var fleet attHealthFleet
	raw, _ = json.Marshal(FleetHealthReport{Devices: []HealthReport{r}})
	json.Unmarshal(raw, &fleet)
	items, _ := attentionHealthReportItems(fleet)
	var titles []string
	for _, it := range items {
		if strings.Contains(it.ID, "disk-wear") {
			titles = append(titles, it.Severity+" "+it.Title)
		}
	}
	if strings.Join(titles, ", ") != "warn laptop: disk wear sda, critical laptop: disk wear sdb" {
		t.Fatalf("attention: %v", titles)
	}
}

func TestHealthSaysWhyTheDisksWearIsNotRead(t *testing.T) {
	judge := func(facts string) HealthReport {
		r := parseHealth("os=Linux\n" + facts)
		r.Device = "laptop"
		evaluateHealth(&r)
		return r
	}
	r := judge(`disk_wear_probe=1` + "\n" + `disk_wear_read={"t":1764756000,"missing":"smartctl","disks":[]}` + "\n")
	if r.Status != "ok" || len(r.Findings) != 1 || r.Findings[0].Code != "disk-wear-unread" || !strings.Contains(r.Findings[0].Fix, "sudo apt install smartmontools (Debian, Ubuntu) or sudo pacman -S smartmontools (Arch)") {
		t.Fatalf("no smartctl: %s %+v", r.Status, r.Findings)
	}
	if r := judge("disk_wear_probe=1\n"); len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Detail, "older than this lmice") {
		t.Fatalf("old probe: %+v", r.Findings)
	}
	if r := judge("disk_wear_probe=0\n"); len(r.Findings) != 0 || !strings.Contains(strings.Join(r.Notes, "\n"), "lmice root install -d laptop --probe -y") {
		t.Fatalf("no probe: %+v %v", r.Findings, r.Notes)
	}
	// A Mac or a Windows PC: nothing said.
	if r := judge(""); len(r.Findings) != 0 || len(r.Notes) != 0 || strings.Contains(textHealth(r), "wear") {
		t.Fatalf("no disk facts: %+v %v", r.Findings, r.Notes)
	}
	old := lmiceroot.DiskWearRead{T: time.Now().AddDate(0, 0, -5).Unix(), Disks: []lmiceroot.DiskWear{wearSample(t, "ssd-ok")}}
	raw, _ := json.Marshal(old)
	if r := judge("disk_wear_probe=1\ndisk_wear_read=" + string(raw) + "\n"); !strings.Contains(strings.Join(r.Notes, "\n"), "lmice-disk-wear.timer has not run since") {
		t.Fatalf("stale: %v", r.Notes)
	}
}

func TestTheGoProbeReadsTheDisksWear(t *testing.T) {
	old := lmiceroot.SnapshotDir
	t.Cleanup(func() { lmiceroot.SnapshotDir = old })
	lmiceroot.SnapshotDir = t.TempDir()
	if got := diskWearFacts(); strings.Join(got, "\n") != "disk_wear_probe=0" {
		t.Fatalf("no probe: %v", got)
	}
	os.WriteFile(filepath.Join(lmiceroot.SnapshotDir, "taken"), []byte("1\n"), 0o640)
	os.WriteFile(filepath.Join(lmiceroot.SnapshotDir, lmiceroot.DiskWearFile), []byte(`{"t":1,"disks":[]}`+"\n"), 0o640)
	if got := diskWearFacts(); strings.Join(got, "\n") != "disk_wear_probe=1\ndisk_wear_read={\"t\":1,\"disks\":[]}" {
		t.Fatalf("read: %v", got)
	}
}

// Hardware: every number, from the shell probe's facts.
func TestHardwareShowsEveryWearNumber(t *testing.T) {
	facts := strings.Replace(wearFacts(t, wearSample(t, "hdd-worn"), wearSample(t, "nvme")), "disk_wear_probe=1", "probe=1", 1)
	r := parseHardware("laptop", "os=linux\narch=x86_64\ndmi_product_name=Laptop\ncpu=Some CPU\ndisk=sda|500107862016|1|sata|WDC WD5000LPVX\n"+facts, nil)
	text := textHardware(r)
	for _, want := range []string{
		"  wear     sda (WDC WD5000LPVX-22V0TT0, HDD, 500 GB): warn, read ",
		"           SMART overall PASSED, power-on 32921 h (3.8 years), reallocated 12, reallocation events 13, pending 0, offline uncorrectable 0, CRC errors 0",
		"           Start_Stop_Count 86993 (normalized 92, threshold 0), Load_Cycle_Count 2992121 (normalized 1, threshold 0)",
		"           last self-test: Short offline, Completed without error, at hour 32850",
		"           wearing out: it still works, but do not keep the only copy of anything on it, and plan to replace it",
		"  wear     nvme0 (Samsung SSD 970 EVO Plus 1TB, NVMe, 1000 GB): ok, read ",
		"           SMART overall PASSED, power-on 6411 h (0.7 years), 3% of rated writes used, spare 100% (threshold 10%), media errors 0, critical warning none",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	raw, _ := json.Marshal(r)
	if !strings.Contains(string(raw), `"disk_wear":[{"name":"sda"`) || !strings.Contains(string(raw), `"load`) && !strings.Contains(string(raw), `"Load_Cycle_Count"`) {
		t.Fatalf("json: %s", raw)
	}
	if r := parseHardware("laptop", "os=linux\n", nil); r.DiskWearUnread != "no-probe" || !strings.Contains(textHardware(r), "lmice root install -d laptop --probe -y") {
		t.Fatalf("no probe: %+v", r.DiskWearState)
	}
	if r := parseHardware("pc", "os=linux\nwsl=1\n", nil); r.DiskWearUnread != "" {
		t.Fatalf("wsl: %+v", r.DiskWearState)
	}
	smartctlless := `probe=1` + "\n" + `disk_wear_read={"t":1,"missing":"smartctl","disks":[]}` + "\n"
	if r := parseHardware("laptop", "os=linux\n"+smartctlless, nil); !strings.Contains(textHardware(r), "smartctl is not installed: sudo apt install smartmontools") {
		t.Fatalf("no smartctl: %s", textHardware(r))
	}
}

func TestDiskWearSkippedOnVirtualMachine(t *testing.T) {
	orig := isVirtualMachine
	t.Cleanup(func() { isVirtualMachine = orig })
	isVirtualMachine = func() bool { return true }
	if facts := diskWearFacts(); len(facts) != 0 {
		t.Fatalf("expected no disk wear facts on VM, got %v", facts)
	}
	if !strings.Contains(diskWearShellProbe, "systemd-detect-virt --vm --quiet") {
		t.Fatalf("shell probe should skip virtual machines")
	}
}
