package lmiceroot

// The probe service's reading of the CPU package's energy counter
// declared on every system: lmice heat records it and lmice
// hardware averages it, and both are lmice-go's on Windows and macOS too,
// where there is no such reading and they say so. The service that takes it
// is Linux's (snapshot.go).

// SnapshotDir is where the probe service keeps its reads (systemd's
// StateDirectory=lmice-probe), root's and the group's to read.
var SnapshotDir = "/var/lib/lmice-probe"

// EnergyFile is the snapshot's reading of the CPU package's energy
// counter (Intel RAPL, which AMD's Zen CPUs answer too), one Energy as
// JSON, taken with the other reads every 15 minutes. It is not there where
// the machine has no counter (a virtual machine, an older CPU, a Mac).
const EnergyFile = "cpu-energy"

// Energy is one reading of the CPU package's energy counter.
type Energy struct {
	// T is when it was read (Unix seconds), Boot the boot it was read in
	// (/proc/sys/kernel/random/boot_id): the counter starts again at boot.
	T    int64  `json:"t"`
	Boot string `json:"boot"`
	// UJ is the counter in microjoules; it starts again at 0 after MaxUJ
	// (about 262 kJ on Intel: every 4 to 5 hours at 15 W).
	UJ    uint64 `json:"uj"`
	MaxUJ uint64 `json:"max_uj"`
}
