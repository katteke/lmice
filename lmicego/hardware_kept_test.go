package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A list's [[owned]] tables are machines owned and not enrolled: a name,
// and a model, where it is and a note where given; a later list replaces
// one with the same name; anything else is refused.
func TestOwnedMachinesAreRead(t *testing.T) {
	models, owned, err := readHardwareList(`
[[model]]
id = "big"
name = "Big Desktop"
match = []
idle_watts = 50
busy_watts = 200
memory = "4 DIMM slots"
storage = []
expansion = "PCIe x16"
models = "CUDA"
upgrades = []

[[owned]]
name = "oldpc"
model = "big"
where = "in the attic"

[[owned]]
name = "spare"
note = "8 GB, CPU not written down"
`)
	if err != nil || len(models) != 1 || len(owned) != 2 || owned[0] != (OwnedMachine{Name: "oldpc", Model: "big", Where: "in the attic"}) || owned[1].Note != "8 GB, CPU not written down" {
		t.Fatalf("%v %+v %+v", err, models, owned)
	}
	for _, bad := range []string{"[[owned]]\nmodel = \"big\"\n", "[[owned]]\nname = \"a\"\ncolour = \"red\"\n", "[[owned]]\nname = 5\n", "[owned]\nname = \"a\"\n"} {
		if _, _, err := readHardwareList(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
	_, merged := mergeLists("[[owned]]\nname = \"oldpc\"\n", []string{"[[owned]]\nname = \"oldpc\"\nwhere = \"sold\"\n", "not toml ["})
	if len(merged) != 1 || merged[0].Where != "sold" {
		t.Fatalf("%+v", merged)
	}
	if got := notEnrolled(owned, []string{"spare"}, models); len(got) != 1 || got[0].Name != "oldpc" || got[0].Known == nil || got[0].Known.Name != "Big Desktop" {
		t.Fatalf("%+v", got)
	}
}

// A read that answers is kept, one file a device; a device that is off
// afterwards shows that read with its date (no "drawing now"); one never
// read says so, with its [[owned]] model where it has one; compare puts the
// groups in order and costs each at what is known.
func TestHardwareKeepsTheLastRead(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	fleet := t.TempDir()
	t.Setenv("LMICE_FLEET", fleet)
	writeText(t, filepath.Join(fleet, "hardware.toml"), "[[owned]]\nname = \"box\"\nnote = \"Check drive height\"\n\n[[owned]]\nname = \"newpc\"\nmodel = \"thinkcentre-m720q-tiny\"\n\n[[owned]]\nname = \"atticpc\"\nnote = \"second-hand, 8 GB\"\nwhere = \"in the attic\"\n")
	answers := filepath.Join(t.TempDir(), "answer")
	writeText(t, answers, "os=linux\narch=x86_64\ndmi_product_name=10T7000AMH\ndmi_product_version=ThinkCentre M720q\ncpu=Intel(R) Core(TM) i5-8500T\nmemory_bytes=17179869184\n")
	box := Machine{ID: "box", Kind: "device", SSH: sshStub(t, `[ -s "`+answers+`" ] || exit 255; cat "`+answers+`"`)}
	newpc := Machine{ID: "newpc", Kind: "device", Offline: "last seen 2026-11-01"}
	reportMachines(t, machinesJSON(t, box, newpc))
	oldNow := hardwareNow
	hardwareNow = func() time.Time { return time.Date(2026, 11, 12, 9, 30, 0, 0, time.Local) }
	t.Cleanup(func() { hardwareNow = oldNow })
	read := func(args ...string) map[string]any {
		t.Helper()
		var out strings.Builder
		if err := run(append(args, "-o", "json"), &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var answer map[string]any
		json.Unmarshal([]byte(out.String()), &answer)
		return answer
	}
	if r := read("hardware", "-d", "box"); r["owner_note"] != "Check drive height" || r["status"] != "ok" || r["read_at"] != "2026-11-12T09:30:00+01:00" && !strings.HasPrefix(r["read_at"].(string), "2026-11-12T09:30:00") {
		t.Fatal(r)
	}
	kept, ok := keptHardware("box")
	if !ok || kept.OwnerNote != "" || kept.CPU != "Intel(R) Core(TM) i5-8500T" {
		t.Fatalf("%+v", kept)
	}
	// Off now: its last read.
	writeText(t, answers, "")
	hardwareNow = func() time.Time { return time.Date(2026, 11, 14, 9, 30, 0, 0, time.Local) }
	r := read("hardware", "-d", "box")
	if r["status"] == "ok" || r["cpu"] != "Intel(R) Core(TM) i5-8500T" || !strings.HasSuffix(r["detail"].(string), "; as last read 2026-11-12 09:30") || r["cpu_watts"] != nil {
		t.Fatal(r)
	}
	var text strings.Builder
	if err := run([]string{"hardware", "-d", "box"}, &text); err != nil || !strings.Contains(text.String(), "owner    Check drive height") {
		t.Fatalf("missing offline note: %v, %s", err, text.String())
	}
	text.Reset()
	run([]string{"hardware", "--fleet"}, &text)
	if strings.Contains(text.String(), "Check drive height") {
		t.Fatal("single-device note leaked into fleet output")
	}
	for _, want := range []string{
		"box: Lenovo ThinkCentre M720q Tiny (",
		"as last read 2026-11-12 09:30)\n  cpu      Intel(R) Core(TM) i5-8500T",
		"newpc: Lenovo ThinkCentre M720q Tiny (offline - last seen 2026-11-01; never read: read when it is next on)\n  power    about 10 W idle, 35 W busy at the wall (the model's figures)\n  slots",
		"Owned, not enrolled in lmice (the hardware lists' [[owned]]):\n  atticpc: second-hand, 8 GB; in the attic",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("lacks %q:\n%s", want, text.String())
		}
	}
	// compare: the enrolled, the owned, no candidates in the built-in list.
	c := read("hardware", "compare", "--price", "0.30")
	var groups []string
	for _, row := range c["rows"].([]any) {
		row := row.(map[string]any)
		groups = append(groups, row["group"].(string)+":"+row["device"].(string))
	}
	if strings.Join(groups, " ") != "enrolled:box enrolled:newpc owned:atticpc" {
		t.Fatal(groups)
	}
}

// An enrolled device's row: at its estimated wall power where its CPU was
// measured, for the share lmice health saw it on; no watts known is no
// cost, never a made-up one.
func TestCompareCostsEachDeviceAtWhatIsKnown(t *testing.T) {
	model := HardwareModel{Name: "Small PC", IdleWatts: 10, BusyWatts: 35}
	wall := decimal(8)
	measured := HardwareReport{Device: "server", Status: "ok", Known: &model, Power: HardwarePower{WallWattsEstimated: &wall}, On: &OnTime{Share30d: 1, KnownHours30d: 700}}
	row := deviceRow(measured, 0.30)
	if row.Group != "enrolled" || row.WattsFrom != "cpu-measured" || *row.Watts != 8 || row.OnFrom != "seen" || *row.YearlyEUR != 21 {
		t.Fatalf("%+v", row)
	}
	seen := HardwareReport{Device: "laptop", Status: "offline", Known: &model, On: &OnTime{Share30d: 0.25, KnownHours30d: 300}}
	row = deviceRow(seen, 0.30)
	if row.WattsFrom != "idle" || row.OnShare != 0.25 || *row.YearlyEUR != 7 {
		t.Fatalf("%+v", row)
	}
	unknown := HardwareReport{Device: "pc", Status: "offline", On: &OnTime{}}
	row = deviceRow(unknown, 0.30)
	if row.Watts != nil || row.YearlyEUR != nil || row.OnFrom != "24/7" {
		t.Fatalf("%+v", row)
	}
	text := textHardwareComparison(compareHardware([]HardwareReport{measured, seen}, nil, nil, 0.30))
	for _, want := range []string{"8 W, CPU measured  on 100%           21 euro/year", "10 W idle          on 25%             7 euro/year"} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q:\n%s", want, text)
		}
	}
}
