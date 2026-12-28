package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The tests ported from the Rust hardware (once crates/lmice/src/features/
// hardware.rs), then the facts as lmice read them, the JSON
// and text as they were, the model lists (merged, and what makes one
// unreadable), the scripts sent to a WSL device and a Windows PC, each
// kind of machine and the command line.

const homeserverFacts = "os=linux\narch=x86_64\ndmi_sys_vendor=LENOVO\ndmi_product_name=10T7000AMH\ndmi_product_version=ThinkCentre M720q\ndmi_product_family=ThinkCentre M720q\ncpu=Intel(R) Core(TM) i5-8500T CPU @ 2.10GHz\nthreads=4\ncores=4\navx2=1\nmemory_bytes=16777216000\ndisk=sda|256060514304|0|sata|EXAMPLE SSD 256GB\nslot=ChannelA-DIMM0|8 GB|DDR4|2133 MT/s\nslot=ChannelB-DIMM0|No Module Installed|Unknown|Unknown\nmemory_max=32 GB\ncpu_watts=3\n"

// The tests read common models as a fleet folder's list would hold them
// (testdata/hardware.toml); shippedHardwareModels is the list lmice ships.
var shippedHardwareModels = hardwareModels

//go:embed testdata/hardware.toml
var hardwareTestModels string

func init() { hardwareModels = hardwareTestModels }

func TestTheCatalogueParsesAndAThinkCentreIsRecognised(t *testing.T) {
	setTestHome(t, t.TempDir())
	t.Setenv("LMICE_FLEET", t.TempDir())
	models := hardwareCatalogue()
	if len(models) < 4 {
		t.Fatal(len(models))
	}
	r := parseHardware("homeserver", homeserverFacts, models)
	if r.Machine != "LENOVO ThinkCentre M720q" || r.Known == nil || r.Known.ID != "thinkcentre-m720q-tiny" {
		t.Fatalf("%+v", r)
	}
	empty := 0
	for _, slot := range r.Slots {
		if slot.Size == "" {
			empty++
		}
	}
	if empty != 1 || r.Disks[0].Kind != "ssd" || !strings.Contains(textHardware(r), "1 of 2 slots used") {
		t.Fatalf("%+v\n%s", r, textHardware(r))
	}
}

func entry(id string, watts int) string {
	return "[[model]]\nid = \"" + id + "\"\nname = \"" + id + "\"\nmatch = []\nidle_watts = " + itoa(watts) + "\nbusy_watts = 1\nmemory = \"\"\nstorage = []\nexpansion = \"\"\nmodels = \"\"\nupgrades = []\n"
}

func itoa(n int) string { raw, _ := json.Marshal(n); return string(raw) }

func TestALocalListAddsModelsAndReplacesByID(t *testing.T) {
	models := mergeModels(entry("a", 1)+entry("b", 2), []string{entry("b", 9) + entry("c", 3)})
	var ids []string
	for _, m := range models {
		ids = append(ids, m.ID)
	}
	if strings.Join(ids, " ") != "a b c" || models[1].IdleWatts != 9 {
		t.Fatalf("%v %+v", ids, models)
	}
}

func TestYearlyCostIsIdleWattsAllYear(t *testing.T) {
	if yearlyEUR(10, 0.27) != 24 || yearlyEUR(140, 0.27) != 331 || yearlyEUR(10, -1) != 0 {
		t.Fatal(yearlyEUR(10, 0.27), yearlyEUR(140, 0.27))
	}
}

// The local lists are the fleet repository's hardware.toml, then
// ~/.config/linuxmice/hardware.toml; a list lmice could not read adds
// nothing, the others still count.
func TestTheLocalListsAreReadFromTheFleetAndThisDevice(t *testing.T) {
	home, fleet := t.TempDir(), t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", fleet)
	mkdir(t, filepath.Join(home, ".config/linuxmice"))
	writeText(t, filepath.Join(fleet, "hardware.toml"), entry("thinkcentre-m720q-tiny", 12)+entry("fleet-only", 5))
	writeText(t, filepath.Join(home, ".config/linuxmice/hardware.toml"), entry("broken", 1)+"surprise = 1\n")
	models := hardwareCatalogue()
	last := models[len(models)-1]
	if last.ID != "fleet-only" || models[len(models)-2].ID != "thinkcentre-m720q-tiny" || models[len(models)-2].IdleWatts != 12 {
		t.Fatalf("%+v", models)
	}
	for _, m := range models {
		if m.ID == "broken" {
			t.Fatal("an unreadable list added a model")
		}
	}
	// Without LMICE_FLEET the fleet folder is ~/.config/linuxmice/fleet.
	os.Unsetenv("LMICE_FLEET")
	mkdir(t, filepath.Join(home, ".config/linuxmice/fleet"))
	writeText(t, filepath.Join(home, ".config/linuxmice/fleet/hardware.toml"), entry("home-fleet", 5))
	if models := hardwareCatalogue(); models[len(models)-1].ID != "home-fleet" {
		t.Fatalf("%+v", models[len(models)-1])
	}
}

// The lists' TOML: what the built-in and the fleet's lists use is read;
// a model with an unknown key, a missing field, a field of the wrong kind,
// a number out of range or TOML this reader does not know makes the list
// unreadable, as it made lmice's.
func TestTheModelListsAreReadAsLmiceReadThem(t *testing.T) {
	text := "# a comment\ntitle = 'ignored'\n\n[[model]]\nid = \"x\" # trailing\nname = 'Literal \\n stays'\nmatch = [\n  \"A\", # one\n  \"B\",\n]\ncandidate = true\nprice_eur = 1_200\nlisting = \"https://example.com/a#b\"\nidle_watts = 0\nbusy_watts = 4294967295\nmemory = \"tab\\there \\\"quoted\\\" \\u00e9\"\nstorage = []\nexpansion = \"\"\nmodels = \"\"\nupgrades = [\"one\"]\n\n[other]\nanything = [1, 2]\n"
	models, err := readModels(text)
	if err != nil || len(models) != 1 {
		t.Fatal(err, models)
	}
	m := models[0]
	if m.Name != `Literal \n stays` || strings.Join(m.Match, ",") != "A,B" || !m.Candidate || *m.PriceEUR != 1200 || *m.Listing != "https://example.com/a#b" || m.BusyWatts != 4294967295 || m.Memory != "tab\there \"quoted\" é" || m.Storage == nil {
		t.Fatalf("%+v", m)
	}
	// lmice ships no one's machines: its own list is the format alone.
	if models, err := readModels(shippedHardwareModels); err != nil || len(models) != 0 || !strings.Contains(shippedHardwareModels, "[[model]]") {
		t.Fatal(err, models)
	}
	if models, err := readModels(hardwareModels); err != nil || len(models) < 4 || models[0].PriceEUR != nil || models[0].Listing != nil || models[0].Candidate {
		t.Fatal(err, models)
	}
	if fleet, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".config/linuxmice/fleet/hardware.toml")); err == nil {
		if models, err := readModels(string(fleet)); err != nil || len(models) == 0 {
			t.Fatalf("this device's fleet list: %v", err)
		}
	}
	for _, bad := range []string{
		entry("x", 1) + "colour = \"red\"\n",
		strings.Replace(entry("x", 1), "memory = \"\"\n", "", 1),
		strings.Replace(entry("x", 1), "idle_watts = 1", "idle_watts = \"1\"", 1),
		strings.Replace(entry("x", 1), "idle_watts = 1", "idle_watts = -1", 1),
		strings.Replace(entry("x", 1), "idle_watts = 1", "idle_watts = 4294967296", 1),
		strings.Replace(entry("x", 1), "idle_watts = 1", "idle_watts = 1.5", 1),
		strings.Replace(entry("x", 1), "idle_watts = 1", "idle_watts = 01", 1),
		strings.Replace(entry("x", 1), "match = []", "match = [1]", 1),
		strings.Replace(entry("x", 1), "match = []", "match = [\"a\" \"b\"]", 1),
		entry("x", 1) + "id = \"again\"\n",
		"[model]\nid = \"x\"\n",
		"[[model]]\nname = \"\"\"multi\"\"\"\n",
		"[[model]]\nid = \"open\n",
		"[[model]]\nid = \"x\" y\n",
	} {
		if _, err := readModels(bad); err == nil {
			t.Errorf("read: %q", bad)
		}
	}
}

// The facts as lmice read them: disks by kind, slots, the model's name from
// the firmware's fields, numbers that do not read.
func TestTheHardwareFactsAreReadAsBefore(t *testing.T) {
	r := parseHardware("box", "os=linux\narch=aarch64\ndmi_sys_vendor=Raspberry\ndmi_product_name=Pi 5\ndmi_product_version=None\ndmi_product_family=Raspberry\ncores=99999999999\nthreads=x\nmemory_bytes=8589934592\nmemory_max=8 GB\nmemory_max=16 GB\ncpu_watts=nope\ndisk=nvme0n1|1000204886016|0||WD Blue\ndisk=sdb|4000787030016|1|usb|  Big Disk  \ndisk=sdc|500|0|NVMe|M.2\ndisk=bad|1|0\nslot=A|No Module Installed|Unknown|Unknown\nslot=B|4 GB|LPDDR4|4267 MT/s\nslot=C|x\ngpu=VideoCore\ngpu=Other\n", nil)
	if r.Machine != "Raspberry Pi 5" || r.Cores != 0 || r.Threads != 0 || r.MemoryMax != "8 GB" || r.CPUWatts != nil || r.Known != nil {
		t.Fatalf("%+v", r)
	}
	if len(r.Disks) != 3 || r.Disks[0].Kind != "nvme" || r.Disks[1].Kind != "hdd" || r.Disks[1].Model != "Big Disk" || r.Disks[2].Kind != "nvme" {
		t.Fatalf("%+v", r.Disks)
	}
	if len(r.Slots) != 2 || r.Slots[0] != (MemorySlot{Locator: "A"}) || r.Slots[1].Size != "4 GB" || strings.Join(r.GPUs, ",") != "VideoCore,Other" {
		t.Fatalf("%+v", r.Slots)
	}
	if r.Detail != "Raspberry Pi 5, 8 GB memory, 3 disk(s)" {
		t.Fatal(r.Detail)
	}
	// Nothing from the firmware but a product name; nothing at all.
	if r := parseHardware("pc", "dmi_product_name=Not Specified\ndmi_sys_vendor=1.0\n", nil); r.Machine != "Not Specified" {
		t.Fatalf("%q", r.Machine)
	}
	if r := parseHardware("mac", "os=macos\nproduct=Mac17,5\nvendor=Apple\n", nil); r.Machine != "Apple Mac17,5" {
		t.Fatalf("%q", r.Machine)
	}
	// Windows: a Lenovo's model is in the product's version (the product
	// name alone reads "LENOVO 20VE"); an MSI board's "1.0" names
	// nothing, so its product name stays the model.
	if r := parseHardware("pc", "os=windows\ndmi_sys_vendor=LENOVO\ndmi_product_name=20VE\ndmi_product_version=ThinkBook 15 G2 ITL\n", nil); r.Machine != "LENOVO ThinkBook 15 G2 ITL" || r.Product != "20VE" {
		t.Fatalf("%q %q", r.Machine, r.Product)
	}
	if r := parseHardware("pc", "os=windows\ndmi_sys_vendor=MSI\ndmi_product_name=MS-7A38\ndmi_product_version=1.0\n", nil); r.Machine != "MSI MS-7A38" {
		t.Fatalf("%q", r.Machine)
	}
}

// A Windows PC's probe says avx2=1 when Windows has it, and nothing under
// Constrained Language Mode, where it cannot ask: that reads as unknown,
// never "no AVX2".
func TestAWindowsPCsAVX2IsReadAndAnUnknownOneIsNotNo(t *testing.T) {
	read := "os=windows\r\narch=amd64\r\ncpu=Intel(R) Core(TM) i5-7500 CPU @ 3.40GHz\r\ncores=4\r\nthreads=4\r\n"
	r := parseHardware("pc", read+"avx2=1\r\nmemory_bytes=8589934592\r\n", nil)
	if !r.AVX2 || !strings.Contains(factLines(r)[0], "(4 cores, 4 threads, AVX2)") {
		t.Fatalf("%v %q", r.AVX2, factLines(r))
	}
	r = parseHardware("pc", read+"memory_bytes=8589934592\r\n", nil)
	if r.AVX2 || strings.Contains(factLines(r)[0], "AVX2") {
		t.Fatalf("%v %q", r.AVX2, factLines(r))
	}
	r = parseHardware("box", "os=linux\narch=x86_64\ncpu=Old\ncores=2\nthreads=2\n", nil)
	if !strings.Contains(factLines(r)[0], ", no AVX2)") {
		t.Fatalf("%q", factLines(r))
	}
}

// hardware.ps1 run twice in one session in each language mode: its AVX2
// ask (Add-Type, which Constrained Language Mode refuses, and a kernel32
// call this Linux cannot make) prints nothing but the probe's own lines.
func TestTheWindowsProbesAVX2AskIsQuietInEitherLanguageMode(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	dir := t.TempDir()
	probe := filepath.Join(dir, "hardware.ps1")
	if err := os.WriteFile(probe, []byte(hardwareWindowsProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		out, err := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", "$ExecutionContext.SessionState.LanguageMode = '"+mode+"'; & '"+probe+"'; & '"+probe+"'; 'end'")
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off"}
			return cmd
		})
		if err != nil {
			t.Fatalf("%s: %v\n%s", mode, err, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if lines[len(lines)-1] != "end" || strings.Count(string(out), "threads=") != 2 {
			t.Fatalf("%s:\n%s", mode, out)
		}
		for _, line := range lines[:len(lines)-1] {
			if key, _, ok := strings.Cut(line, "="); !ok || strings.ContainsAny(key, " :") {
				t.Fatalf("%s: not a probe line: %q\n%s", mode, line, out)
			}
		}
	}
}

func TestTheHardwareJSONIsWrittenAsBefore(t *testing.T) {
	setTestHome(t, t.TempDir())
	t.Setenv("LMICE_FLEET", t.TempDir())
	var b strings.Builder
	cli.WriteJSON(&b, HardwareReport{Schema: hardwareSchema, Device: "nosuch", Status: "offline", Detail: "nosuch is offline", Slots: []MemorySlot{}, Disks: []HardwareDisk{}, GPUs: []string{}})
	want := `{
  "schema_version": "linuxmice.hardware.v1",
  "device": "nosuch",
  "status": "offline",
  "detail": "nosuch is offline",
  "os": "",
  "arch": "",
  "machine": "",
  "product": "",
  "cpu": "",
  "cores": 0,
  "threads": 0,
  "avx2": false,
  "memory_bytes": 0,
  "memory_max": "",
  "slots": [],
  "disks": [],
  "gpus": [],
  "cpu_watts": null,
  "known": null,
  "read_at": "",
  "power": {
    "measured": "",
    "cpu_24h": null,
    "cpu_7d": null,
    "wall_watts_estimated": null
  },
  "on": null
}
`
	if b.String() != want {
		t.Fatalf("%s", b.String())
	}
	b.Reset()
	models := hardwareCatalogue()
	cli.WriteJSON(&b, compareHardware([]HardwareReport{parseHardware("homeserver", homeserverFacts, models)}, append(models, HardwareModel{ID: "n100", Name: "N100", Match: []string{}, Candidate: true, PriceEUR: new(uint32), IdleWatts: 6, Storage: []string{}, Upgrades: []string{"NVMe"}}), nil, 0.27))
	out := b.String()
	for _, want := range []string{
		"{\n  \"schema_version\": \"linuxmice.hardware.v1\",\n  \"price_per_kwh\": 0.27,\n  \"rows\": [\n    {\n      \"name\": \"Lenovo ThinkCentre M720q Tiny\",\n      \"device\": \"homeserver\",\n      \"price_eur\": null,\n      \"idle_watts\": 10,\n      \"busy_watts\": 35,\n      \"yearly_eur\": 24,\n      \"memory\": \"2 SO-DIMM slots, DDR4, up to 32 GB\",\n      \"models\": \"CPU only (AVX2): 1 to 3B models slowly\",\n      \"upgrades\": [\n",
		"      \"listing\": null,\n      \"group\": \"enrolled\",\n      \"watts\": 10.0,\n      \"watts_from\": \"idle\",\n      \"on_share\": 1.0,\n      \"on_from\": \"24/7\"\n    },\n    {\n      \"name\": \"N100\",\n      \"device\": \"\",\n      \"price_eur\": 0,\n      \"idle_watts\": 6,\n      \"busy_watts\": 0,\n      \"yearly_eur\": 14,\n",
		"      \"group\": \"candidate\",\n",
		"\n  \"devices\": [\n    {\n      \"schema_version\": \"linuxmice.hardware.v1\",\n      \"device\": \"homeserver\",\n      \"status\": \"ok\",\n      \"detail\": \"Lenovo ThinkCentre M720q Tiny, 16 GB memory, 1 disk(s)\",\n",
		"      \"cpu_watts\": 3,\n      \"known\": {\n        \"id\": \"thinkcentre-m720q-tiny\",\n        \"name\": \"Lenovo ThinkCentre M720q Tiny\",\n        \"match\": [\n          \"10T7\",\n          \"10T8\",\n          \"10SU\"\n        ],\n        \"candidate\": false,\n        \"price_eur\": null,\n        \"listing\": null,\n        \"idle_watts\": 10,\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}
	b.Reset()
	cli.WriteJSON(&b, compareHardware([]HardwareReport{}, nil, nil, 1))
	if b.String() != "{\n  \"schema_version\": \"linuxmice.hardware.v1\",\n  \"price_per_kwh\": 1.0,\n  \"rows\": [],\n  \"devices\": []\n}\n" {
		t.Fatalf("%s", b.String())
	}
}

func TestTheHardwareTextIsWrittenAsBefore(t *testing.T) {
	setTestHome(t, t.TempDir())
	t.Setenv("LMICE_FLEET", t.TempDir())
	models := hardwareCatalogue()
	r := parseHardware("homeserver", homeserverFacts, models)
	want := "homeserver: Lenovo ThinkCentre M720q Tiny\n" +
		"  cpu      Intel(R) Core(TM) i5-8500T CPU @ 2.10GHz (4 cores, 4 threads, AVX2), drawing 3 W now\n" +
		"  memory   16 GB, 1 of 2 slots used (8 GB DDR4, empty), firmware reports max 32 GB\n" +
		"  disk     sda 256 GB ssd EXAMPLE SSD 256GB\n" +
		"  wear     not read: the disks' SMART is root's, and the probe service that reads it is not installed (lmice root install -d homeserver --probe -y, a person's step, once)\n" +
		"  power    about 10 W idle, 35 W busy at the wall (the model's figures)\n" +
		"  measured nothing: no CPU energy counter here (none in a virtual machine, nor on a CPU without RAPL)\n" +
		"  on       no record yet (lmice health notes who answers each run; compare costs it 24/7 until then)\n" +
		"  slots    2 SO-DIMM slots, DDR4, up to 32 GB; one 2.5-inch SATA bay; one M.2 2280 slot\n" +
		"  models   CPU only (AVX2): 1 to 3B models slowly\n" +
		"  upgrade  memory to 32 GB: 2 x 16 GB DDR4 SO-DIMM\n" +
		"  upgrade  a second SSD in the M.2 slot, next to the 2.5-inch one"
	if got := textHardware(r); got != want {
		t.Fatalf("%q", got)
	}
	mac := parseHardware("macbook", "os=macos\narch=arm64\nproduct=Mac99,1\nvendor=Apple\ncpu=Apple M9\ncores=10\nthreads=10\nmemory_bytes=17179869184\ndisk=disk0|2000398934016|0|Apple Fabric|APPLE SSD\ngpu=Apple M9\n", models)
	if got := textHardware(mac); got != "macbook: Apple Mac99,1\n  cpu      Apple M9 (10 cores, 10 threads)\n  memory   16 GB\n  disk     disk0 2.0 TB ssd APPLE SSD\n  gpu      Apple M9\n  measured nothing: macOS gives lmice no energy counter to read\n  on       no record yet (lmice health notes who answers each run; compare costs it 24/7 until then)\n  (no upgrade notes for Mac99,1 yet: add it to hardware.toml in the fleet repository)" {
		t.Fatalf("%q", got)
	}
	off := HardwareReport{Device: "pc", Status: "offline", Detail: "pc: DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)"}
	owned := []HardwareOwned{{OwnedMachine: OwnedMachine{Name: "oldpc", Where: "at a repair shop"}, Known: &HardwareModel{Name: "Big Desktop", IdleWatts: 50, Models: "CUDA"}}, {OwnedMachine: OwnedMachine{Name: "spare", Note: "8 GB, CPU not written down"}}}
	if got := textFleetHardware(FleetHardware{Devices: []HardwareReport{off, mac}, Owned: owned}); got != "pc: offline - pc: DESKTOP-1 is offline (Tailscale; last seen 2026-10-30)\n\n"+textHardware(mac)+"\n\nOwned, not enrolled in lmice (the hardware lists' [[owned]]):\n  oldpc: Big Desktop; at a repair shop\n  spare: 8 GB, CPU not written down" {
		t.Fatalf("%q", got)
	}
	price := uint32(300)
	c := compareHardware([]HardwareReport{r, off}, []HardwareModel{{Name: "HP Z440 workstation (2014), one Xeon E5-1650 v3, RX 580 8 GB", Candidate: true, PriceEUR: &price, IdleWatts: 140, Models: "RX 580"}}, owned, 0.3)
	if got := textHardwareComparison(c); got != "Enrolled in lmice (the fleet file): a year at 0.30 euro per kWh for the share of the last 30 days lmice health saw each on, at its measured power where there is one:\n"+
		"  homeserver   Lenovo ThinkCentre M720q Tiny                                    10 W idle          24/7, no record   26 euro/year\n"+
		"               models: CPU only (AVX2): 1 to 3B models slowly\n"+
		"  pc           (never read: read when it is next on)                            watts not known    24/7, no record\n"+
		"Owned, not enrolled (the hardware lists' [[owned]]): 24/7 at idle, if it ran all year:\n"+
		"  oldpc        Big Desktop; at a repair shop                                    50 W idle          24/7             131 euro/year\n"+
		"               models: CUDA\n"+
		"  spare        8 GB, CPU not written down                                       watts not known    24/7\n"+
		"Could buy (candidate = true): 24/7 at idle:\n"+
		"  could buy    HP Z440 workstation (2014), one Xeon E5-1650 v3, RX 580 8 GB     140 W idle         24/7             368 euro/year  (about 300 euro)\n"+
		"               models: RX 580" {
		t.Fatalf("%q", got)
	}
}

// A WSL device asks its Windows with the PowerShell lmice sent, on stdin
// as a native PC gets it; a Windows PC gets it with its system, its
// architecture and its board first.
func TestTheScriptsAskWhatLmiceAsked(t *testing.T) {
	script := hardwareScript()
	if strings.Contains(script, "@WINDOWS@") || strings.Count(script, wslPowerShellLine(hardwareWindowsProbe, 45)) != 1 || strings.Contains(script, "EncodedCommand") {
		t.Fatal("the WSL part does not send hardware.ps1 on stdin")
	}
	if !strings.HasPrefix(hardwareWindowsScript(), "\"os=windows\"\n\"arch=$($env:PROCESSOR_ARCHITECTURE.ToLower())\"\n\"dmi_board_name=$((Get-CimInstance Win32_BaseBoard).Product)\"\n$ErrorActionPreference = 'SilentlyContinue'\n") {
		t.Fatal(hardwareWindowsScript())
	}
	for _, word := range []string{"rm ", "mv ", "kill", "tee ", "Remove-", "Set-", "Stop-", "Restart-"} {
		if strings.Contains(script, word) || strings.Contains(hardwareWindowsScript(), word) {
			t.Errorf("a probe contains %q", word)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(shellBlock(script))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v %s", err, out)
	}
}

// The shell probe runs here; without sudo it reads no slots and samples
// no power, so it answers at once. It sends the CPU energy readings lmice
// heat recorded (a HOME of the test's own), from which the CPU's measured
// power is worked out.
func TestTheHardwareProbeRunsHere(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the probe's Linux part")
	}
	stubs := t.TempDir()
	writeText(t, filepath.Join(stubs, "sudo"), "#!/bin/sh\nexit 1\n")
	os.Chmod(filepath.Join(stubs, "sudo"), 0o755)
	t.Setenv("PATH", stubs+":"+os.Getenv("PATH"))
	home := t.TempDir()
	setTestHome(t, home)
	now := time.Now().Unix()
	heat := filepath.Join(home, ".local", "state", "linuxmice", "heat")
	os.MkdirAll(heat, 0o700)
	writeText(t, filepath.Join(heat, "2026-11-01.jsonl"), fmt.Sprintf(`{"t":%d,"cpu_c":40,"cpu_energy":{"t":%d,"boot":"b1","uj":1000000000,"max_uj":262143328850}}
{"t":%d,"cpu_c":41}
{"t":%d,"cpu_c":40,"cpu_energy":{"t":%d,"boot":"b1","uj":10000000000,"max_uj":262143328850}}
`, now-1800, now-1800, now-1700, now-900, now-900))
	// A plain Linux kernel, wherever the suite runs: on WSL the probe asks
	// Windows' PowerShell for the hardware instead (hardware-probe.sh).
	release := filepath.Join(stubs, "osrelease")
	writeText(t, release, "6.12.0-lmice-test\n")
	script := strings.Replace(hardwareScript(), "/proc/sys/kernel/osrelease", release, 1)
	if script == hardwareScript() {
		t.Fatal("the probe no longer reads /proc/sys/kernel/osrelease: change how this test hides WSL")
	}
	start := time.Now()
	r := runOn(Machine{ID: "here"}, "here", []string{"sh", "-s"}, shellBlock(script), hardwareTimeout)
	h := parseHardware("here", r.Stdout, nil)
	if r.Err != nil || h.OS != "linux" || h.Arch == "" || h.CPU == "" || h.Threads == 0 || h.MemoryBytes == 0 || time.Since(start) > 10*time.Second {
		t.Fatalf("%v %q %+v", r.Err, r.Stdout, h)
	}
	if !strings.Contains(r.Stdout, "\nheat=1\n") || h.Power.Measured != "cpu package" || h.Power.CPU7d == nil || h.Power.CPU7d.Watts != 10 || h.Power.CPU7d.Hours != 0.3 {
		t.Fatalf("%q %+v %+v", r.Stdout, h.Power, h.Power.CPU7d)
	}
}

// lmice hardware reads this device, the ones -d names or with --fleet
// every fleet device; compare every fleet device unless -d names some; a
// Windows PC in PowerShell, a server over its alias; anything else on the
// command line is a usage error (exit 2).
func TestHardwareReadsItsWordsAsBefore(t *testing.T) {
	box := Machine{ID: "box", Kind: "device", SSH: sshStub(t, "printf 'os=linux\\narch=x86_64\\ndmi_product_name=10T7000AMH\\ndmi_product_version=ThinkCentre M720q\\nmemory_bytes=17179869184\\n'")}
	sparebox := Machine{ID: "sparebox", Kind: "device", SSH: sshStub(t, "printf 'os=linux\\narch=x86_64\\ndmi_product_name=MacBookPro12,1\\ndmi_sys_vendor=Apple Inc.\\n'")}
	pc := Machine{ID: "pc", Kind: "device", Windows: true, SSH: sshStub(t, `[ "$8 $9" = "-Command -" ] || exit 9
printf 'os=windows\r\narch=amd64\r\ndmi_board_name=B450M PRO-VDH (MS-7A38)\r\ndmi_product_name=MS-7A38\r\n'`)}
	locked := Machine{ID: "lockedpc", Kind: "device", Windows: true, SSH: sshStub(t, `printf 'locked: LinuxMice access is off\r\n'`)}
	vps := Machine{ID: "vps", Kind: "server", SSH: sshStub(t, "printf 'os=linux\\narch=aarch64\\ndmi_product_name=KVM\\n'")}
	reportMachines(t, machinesJSON(t, box, sparebox, pc, locked, vps))
	t.Setenv("LMICE_FLEET", t.TempDir())
	for _, args := range [][]string{{"hardware", "extra"}, {"hardware", "--price", "1"}, {"hardware", "compare", "--price"}, {"hardware", "compare", "--price", "cheap"}, {"hardware", "compare", "--price", "1", "--price=2"}, {"hardware", "compare", "extra"}} {
		if err := run(args, new(strings.Builder)); cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := run([]string{"hardware", "-d", "nosuch"}, new(strings.Builder)); cli.ExitCode(err) != 1 || !strings.HasPrefix(err.Error(), `no machine called "nosuch"`) {
		t.Fatal(err)
	}
	jsonOf := func(args ...string) map[string]any {
		t.Helper()
		var out strings.Builder
		if err := run(append(args, "-o", "json"), &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var answer map[string]any
		if err := json.Unmarshal([]byte(out.String()), &answer); err != nil {
			t.Fatalf("%v: %v %s", args, err, out.String())
		}
		return answer
	}
	known := func(r any) string {
		if k, ok := r.(map[string]any)["known"].(map[string]any); ok {
			return k["id"].(string)
		}
		return ""
	}
	if r := jsonOf("hardware", "-d", "pc"); r["os"] != "windows" || known(r) != "msi-b450m-pro-vdh" {
		t.Fatal(r)
	}
	if r := jsonOf("hardware", "-d", "lockedpc"); r["status"] != "offline" || r["detail"] != "lockedpc is locked (lmice access off); unlock it: lmice windows ssh on --device lockedpc; never read: read when it is next on" {
		t.Fatal(r)
	}
	if r := jsonOf("hardware", "-d", "vps"); r["status"] != "ok" || known(r) != "kvm-cloud-server" {
		t.Fatal(r)
	}
	var names []string
	for _, d := range jsonOf("hardware", "--fleet", "-d", "vps")["devices"].([]any) {
		names = append(names, d.(map[string]any)["device"].(string)+"="+known(d))
	}
	if strings.Join(names, " ") != "box=thinkcentre-m720q-tiny sparebox=macbook-pro-2015 pc=msi-b450m-pro-vdh lockedpc= vps=kvm-cloud-server" {
		t.Fatal(names)
	}
	c := jsonOf("hardware", "compare", "--price=0.30")
	if c["price_per_kwh"] != 0.3 || len(c["rows"].([]any)) != 5 || len(c["devices"].([]any)) != 5 {
		t.Fatal(c)
	}
	if c := jsonOf("hardware", "compare", "-d", "vps", "--price", "1"); len(c["rows"].([]any)) != 1 || c["rows"].([]any)[0].(map[string]any)["device"] != "vps" {
		t.Fatal(c)
	}
	var text strings.Builder
	if err := run([]string{"hardware", "-d", "box", "-d", "sparebox"}, &text); err != nil || !strings.HasPrefix(text.String(), "box: Lenovo ThinkCentre M720q Tiny\n") || !strings.Contains(text.String(), "\n\nsparebox: Apple MacBook Pro (13-inch, Early 2015)\n") {
		t.Fatalf("%v %s", err, text.String())
	}
	var help strings.Builder
	if err := run([]string{"hardware", "compare", "--help"}, &help); err != nil || !strings.Contains(help.String(), "      --price EURO ") || !strings.HasPrefix(help.String(), "lmice hardware compare:\n") {
		t.Fatalf("%v %s", err, help.String())
	}
}

// A list that is there but cannot be read adds nothing, and every form of
// lmice hardware says so: one line naming its path, the entry and the error,
// in the text and as unread_lists in the JSON; read lists give none.
func TestAnUnreadableListIsNamedNotDroppedSilently(t *testing.T) {
	home, fleet := t.TempDir(), t.TempDir()
	setTestHome(t, home)
	t.Setenv("LMICE_FLEET", fleet)
	box := Machine{ID: "box", Kind: "device", SSH: sshStub(t, "printf 'os=linux\\narch=x86_64\\ndmi_product_name=10T7000AMH\\nmemory_bytes=17179869184\\n'")}
	reportMachines(t, machinesJSON(t, box))
	forms := [][]string{{"hardware", "-d", "box"}, {"hardware", "--fleet"}, {"hardware", "compare"}}
	output := func(args ...string) string {
		t.Helper()
		var out strings.Builder
		if err := run(args, &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	list := filepath.Join(fleet, "hardware.toml")
	writeText(t, list, entry("fine", 1))
	for _, args := range forms {
		if text := output(args...); strings.Contains(text, "Not read") {
			t.Errorf("%v: a read list named:\n%s", args, text)
		}
		if js := output(append(args, "-o", "json")...); strings.Contains(js, "unread_lists") {
			t.Errorf("%v: a read list in the JSON: %s", args, js)
		}
	}
	writeText(t, list, entry("fine", 1)+strings.NewReplacer("memory = \"\"\n", "", "\"fine\"", "\"gap\"").Replace(entry("fine", 1)))
	want := list + " (the fleet repository): a model needs memory, a string (model gap): its models and owned machines are left out until it is fixed"
	for _, args := range forms {
		if text := output(args...); !strings.HasSuffix(text, "\n\nNot read: "+want+"\n") {
			t.Errorf("%v: lacks the line:\n%s", args, text)
		}
		var answer struct {
			Unread []string `json:"unread_lists"`
		}
		js := output(append(args, "-o", "json")...)
		if err := json.Unmarshal([]byte(js), &answer); err != nil || len(answer.Unread) != 1 || answer.Unread[0] != want {
			t.Errorf("%v: %v %s", args, err, js)
		}
	}
	// An entry without its id or name is named by its place.
	if _, _, err := readHardwareList("[[owned]]\nname = \"a\"\n[[owned]]\nwhere = \"attic\"\n"); err == nil || err.Error() != "an owned machine needs name, a string (owned machine number 2)" {
		t.Fatal(err)
	}
}
