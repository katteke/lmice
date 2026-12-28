//go:build !windows

package lmiceroot

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func smartctlSample(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "smartctl", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseSmartctlKeepsTheWearOfEachKindOfDisk(t *testing.T) {
	w := ParseSmartctl(smartctlSample(t, "hdd-worn"))
	if w.Name != "sda" || w.Protocol != "ATA" || w.Model != "WDC WD5000LPVX-22V0TT0" || w.RPM != 5400 || w.Bytes != 500107862016 || w.Asleep || w.Error != "" {
		t.Fatalf("worn disk: %+v", w)
	}
	if w.Passed == nil || !*w.Passed || *w.PowerOnHours != 32921 || *w.Reallocated != 12 || *w.ReallocatedEvents != 13 || *w.Pending != 0 || *w.OfflineUncorrectable != 0 || *w.CRCErrors != 0 || w.ReportedUncorrectable != nil {
		t.Fatalf("worn disk's counts: %+v", w)
	}
	var load WearAttribute
	for _, a := range w.Attributes {
		if a.ID == 193 {
			load = a
		}
	}
	if load.Raw != 2992121 || load.Value != 1 || load.Thresh != 0 || len(w.Attributes) != 17 {
		t.Fatalf("load cycles: %+v (%d attributes)", load, len(w.Attributes))
	}
	if w.SelfTest == nil || !w.SelfTest.Passed || w.SelfTest.Type != "Short offline" || w.SelfTest.Hours != 32850 {
		t.Fatalf("self-test: %+v", w.SelfTest)
	}

	f := ParseSmartctl(smartctlSample(t, "hdd-failing"))
	if f.Passed == nil || *f.Passed || *f.Pending != 2104 || *f.ReportedUncorrectable != 412 || f.SelfTest == nil || f.SelfTest.Passed || f.SelfTest.Status != "Completed: read failure" {
		t.Fatalf("failing disk: %+v %+v", f, f.SelfTest)
	}

	n := ParseSmartctl(smartctlSample(t, "nvme"))
	if n.Name != "nvme0" || n.Protocol != "NVMe" || n.Bytes != 1000204886016 || n.RPM != 0 || n.NVMe == nil || n.NVMe.PercentageUsed != 3 || n.NVMe.AvailableSpare != 100 || n.NVMe.AvailableSpareThreshold != 10 || *n.PowerOnHours != 6411 {
		t.Fatalf("nvme: %+v %+v", n, n.NVMe)
	}
	if n.SelfTest == nil || !n.SelfTest.Passed || n.SelfTest.Type != "Short" {
		t.Fatalf("nvme self-test: %+v", n.SelfTest)
	}

	if s := ParseSmartctl(smartctlSample(t, "ssd-ok")); s.SelfTest != nil || s.RPM != 0 || *s.Reallocated != 0 {
		t.Fatalf("ssd: %+v", s)
	}
	if a := ParseSmartctl(smartctlSample(t, "standby")); !a.Asleep || a.Name != "sda" || a.Passed != nil {
		t.Fatalf("standby: %+v", a)
	}
	if e := ParseSmartctl([]byte("not json")); e.Error == "" {
		t.Fatalf("not JSON: %+v", e)
	}
}

// The service reads each disk the scan names (never a name that is not a
// device), tells smartctl not to wake a sleeping disk, keeps an asleep
// disk's last numbers, and says where smartctl is missing.
func TestTheDiskWearServiceReadsEveryDiskAndKeepsAnAsleepOnesNumbers(t *testing.T) {
	old, oldRun := SnapshotDir, smartctl
	t.Cleanup(func() { SnapshotDir, smartctl = old, oldRun })
	SnapshotDir = t.TempDir()
	var asked []string
	sda := "hdd-worn"
	smartctl = func(_ context.Context, args ...string) ([]byte, error) {
		asked = append(asked, strings.Join(args, " "))
		switch args[len(args)-1] {
		case "-j":
			return smartctlSample(t, "scan"), nil
		case "/dev/sda":
			return smartctlSample(t, sda), nil
		case "/dev/nvme0":
			return smartctlSample(t, "nvme"), nil
		}
		t.Fatalf("asked for %v", args)
		return nil, nil
	}
	read := func() DiskWearRead {
		var out bytes.Buffer
		if err := runDiskWear(&call{ctx: context.Background(), stdout: &out}, nil); err != nil {
			t.Fatal(err)
		}
		var r DiskWearRead
		raw, _ := os.ReadFile(filepath.Join(SnapshotDir, DiskWearFile))
		if err := json.Unmarshal(raw, &r); err != nil || bytes.Count(raw, []byte("\n")) != 1 {
			t.Fatalf("%v %q", err, raw)
		}
		return r
	}
	r := read()
	if strings.Join(asked, "; ") != "--scan -j; -j -a -n standby /dev/sda; -j -a -n standby -d nvme /dev/nvme0" {
		t.Fatalf("asked: %q", asked)
	}
	if len(r.Disks) != 2 || r.Disks[0].Name != "sda" || r.Disks[0].Read == 0 || r.Disks[1].Name != "nvme0" || r.Missing != "" {
		t.Fatalf("read: %+v", r)
	}
	first := r.Disks[0].Read
	sda = "standby"
	r = read()
	if d := r.Disks[0]; !d.Asleep || d.Read != first || d.Reallocated == nil || *d.Reallocated != 12 {
		t.Fatalf("asleep: %+v", d)
	}
	// Asleep from the first look: nothing read yet, said so.
	os.Remove(filepath.Join(SnapshotDir, DiskWearFile))
	if d := read().Disks[0]; !d.Asleep || d.Read != 0 || d.Name != "sda" {
		t.Fatalf("asleep, never read: %+v", d)
	}
	smartctl = func(context.Context, ...string) ([]byte, error) { return nil, errNoSmartctl }
	if r := read(); r.Missing != "smartctl" || len(r.Disks) != 0 {
		t.Fatalf("no smartctl: %+v", r)
	}
	if err := runDiskWear(&call{ctx: context.Background()}, []string{"/dev/sda"}); err == nil {
		t.Fatal("an argument was taken")
	}
}
