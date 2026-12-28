package main

// `lmice.exe probe health`: health-probe.ps1's read done by lmice.exe
// itself on a Windows PC, in Go, so lmice health costs no PowerShell there.
// The same lines in the script's order, from the system's own calls instead
// of CIM (healthwindows_read_windows.go reads them; this file writes them
// as the script does):
//
//	os, kernel, arch, cores,     RtlGetVersion, the native machine,
//	uptime_seconds, memory       GetActiveProcessorCount, GetTickCount64,
//	                             GlobalMemoryStatusEx
//	lmice, lmice_committed,      %LOCALAPPDATA%\lmice\lmice.exe --version
//	lmice_kept_aside             (this program's own when it is that file)
//	                             and its blocked\ folders
//	disk                         each fixed drive, GetDiskFreeSpaceExW
//	battery                      GetSystemPowerStatus
//	reboot_required              the same two registry keys and Session
//	                             Manager's PendingFileRenameOperations
//	cpu_percent, process         GetSystemTimes and the process list
//	                             (NtQuerySystemInformation), sampled over
//	                             the script's one second
//	sign_in                      the token's account, NetUserGetInfo
//
// What only WMI or COM tell is not read here: temperatures
// (MSAcpi_ThermalZoneTemperature), Defender's real-time protection and
// definitions' age (MSFT_MpComputerStatus), the system drive's encryption
// (the shell's BitLocker property) and whether the firewall is off
// (Get-NetFirewallProfile's merged policy). Their registry traces are not
// the same answer (a policy, an MDM setting and a third antivirus each
// change it), so they are not guessed: health-security.ps1 reads them in
// the PowerShell that started this probe (healthWindowsReader), so their
// findings are raised as before.
//
// The answer is written whole at the end, so a run that fails part way
// prints nothing and the PowerShell fallback answers alone.

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// winHealth is what the system's calls gave; healthWindowsLines writes it.
type winHealth struct {
	Kernel, Arch string
	Cores        uint64
	UptimeMillis uint64
	// MemoryTotal and MemoryFree in bytes: Win32_OperatingSystem's
	// TotalVisibleMemorySize and FreePhysicalMemory are the same in KiB.
	MemoryTotal, MemoryFree uint64
	Disks                   []winDisk
	Battery                 *winBattery
	RebootPending           bool
	// CPUPercent: the whole PC busy over the sample; CPURead false when
	// it could not be sampled.
	CPUPercent float64
	CPURead    bool
	Processes  []winProcess
	// NoPasswordAccount: the local account this runs as, when Windows lets
	// it sign in without a password.
	NoPasswordAccount string
}

type winDisk struct {
	Drive      string // C:
	Size, Free uint64 // bytes
}

type winBattery struct {
	Percent uint64
	OnAC    bool
	// Charging: Windows says it charges now (on AC power it may not).
	Charging bool
}

// winProcess is one process over the sample: Busy is percent of one CPU,
// as the performance counter's PercentProcessorTime.
type winProcess struct {
	Name         string // the image name, chrome.exe
	PID          uint32
	Busy         float64
	PrivateBytes uint64 // its private working set
}

// winHealthReader reads the PC; a test replaces it.
var winHealthReader = readWinHealth

// healthWindowsFacts is health-probe.ps1's answer, read in Go (all but
// health-security.ps1's part).
func healthWindowsFacts() ([]string, error) {
	w, err := winHealthReader()
	if err != nil {
		return nil, err
	}
	return healthWindowsLines(w, healthLmiceLines(), os.Getpid(), os.Getenv("NUMBER_OF_PROCESSORS")), nil
}

// healthWindowsLines writes the readings as the script does, probe=go
// first.
func healthWindowsLines(w winHealth, lmice []string, self int, processors string) []string {
	out := []string{"probe=go", "os=Windows", "kernel=" + w.Kernel, "arch=" + w.Arch,
		"cores=" + strconv.FormatUint(w.Cores, 10),
		"uptime_seconds=" + strconv.FormatFloat(math.RoundToEven(float64(w.UptimeMillis)/1000), 'f', 0, 64),
		"memory=" + strconv.FormatUint(w.MemoryTotal/1024, 10) + "|" + strconv.FormatUint(w.MemoryFree/1024, 10)}
	out = append(out, lmice...)
	for _, d := range w.Disks {
		out = append(out, "disk="+d.Drive+"|"+psKiB(d.Size)+"|"+psKiB(d.Free))
	}
	if b := w.Battery; b != nil {
		// On AC power a battery is charging or not (a full one, or one a
		// laptop's battery care holds below full): Linux's words, as the
		// script says them from Win32_Battery's BatteryStatus.
		state := "Discharging"
		switch {
		case b.Charging:
			state = "Charging"
		case b.OnAC:
			state = "Not charging"
		}
		out = append(out, "battery="+strconv.FormatUint(b.Percent, 10)+"|"+state)
	}
	if w.RebootPending {
		out = append(out, "reboot_required=0|")
	}
	if w.CPURead {
		out = append(out, "cpu_percent="+strconv.FormatFloat(math.RoundToEven(w.CPUPercent), 'f', 0, 64))
	}
	if w.NoPasswordAccount != "" {
		out = append(out, "sign_in=nopassword|"+w.NoPasswordAccount)
	}
	out = append(out, healthWindowsProcesses(w.Processes, self, processors)...)
	return out
}

// psKiB is [int64](bytes / 1KB): rounded half to even.
func psKiB(bytes uint64) string {
	return strconv.FormatFloat(math.RoundToEven(float64(bytes)/1024), 'f', 0, 64)
}

// multiStringNonEmpty: a REG_MULTI_SZ value (UTF-16, each string ended by
// a 0, the list by another) holds a string that is not empty, as the
// scripts' @($value | Where-Object { $_ }).Count -gt 0 reads it.
func multiStringNonEmpty(b []uint16) bool {
	for _, c := range b {
		if c != 0 {
			return true
		}
	}
	return false
}

// healthLeftOut are the script's own processes it leaves out of the
// busiest (its powershell, the CIM host, the SSH session and its console);
// lmice.exe leaves itself out by its process id.
var healthLeftOut = regexp.MustCompile(`(?i)^(powershell|WmiPrvSE|sshd|conhost)$`)

// healthWindowsProcesses: the six busiest, as the script's process lines:
// percent of the whole PC with one decimal, the private working set in KiB,
// and the name without .exe (the counter's instance name).
func healthWindowsProcesses(ps []winProcess, self int, processors string) []string {
	n, _ := strconv.Atoi(strings.TrimSpace(processors))
	if n < 1 {
		n = 1
	}
	var kept []winProcess
	for _, p := range ps {
		p.Name = strings.TrimSuffix(p.Name, filepath.Ext(p.Name))
		if p.PID == 0 || int(p.PID) == self || p.Name == "" || healthLeftOut.MatchString(p.Name) {
			continue
		}
		kept = append(kept, p)
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].Busy > kept[j].Busy })
	var out []string
	for i, p := range kept {
		if i == 6 {
			break
		}
		busy := math.RoundToEven(math.RoundToEven(p.Busy)*10/float64(n)) / 10
		out = append(out, "process="+strconv.FormatFloat(busy, 'f', -1, 64)+"|"+psKiB(p.PrivateBytes)+"|"+p.Name)
	}
	return out
}

// healthLmiceLines: the lmice build where the install line put it
// (installedLmiceExe), its commit time, and the build Windows has refused
// longest, kept aside in blocked\ beside it with since when. This
// program's own version when it is that file; else that file's --version.
func healthLmiceLines() []string {
	exe := installedLmiceExe()
	if exe == "" {
		return nil
	}
	var version []string
	if self, err := probeSelf(); err == nil && isSameFile(self, exe) {
		version = []string{"lmice " + Version}
		if Committed != "" {
			version = append(version, "committed "+Committed)
		}
	} else {
		version = depsRun(exe, "--version")
	}
	first := ""
	if len(version) > 0 {
		f := strings.Fields(version[0])
		if len(f) > 0 {
			first = f[len(f)-1]
		}
	}
	out := []string{"lmice=" + first}
	for _, line := range version {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "committed ") {
			f := strings.Fields(line)
			out = append(out, "lmice_committed="+f[len(f)-1])
			break
		}
	}
	if k := lmiceKeptAside(filepath.Join(filepath.Dir(exe), "blocked")); k != "" {
		out = append(out, k)
	}
	return out
}

// lmiceKeptAside: the build kept aside longest, "lmice_kept_aside=NAME|SINCE",
// SINCE from its since.txt's first line, else its folder's time.
func lmiceKeptAside(dir string) string {
	entries, _ := os.ReadDir(dir)
	var all []string
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if !depsIsDir(path) || depsHidden(path, e) {
			continue
		}
		since := ""
		if lines := depsLines(filepath.Join(path, "since.txt")); len(lines) > 0 {
			since = strings.TrimSpace(lines[0])
		}
		if since == "" {
			if info, err := e.Info(); err == nil {
				since = info.ModTime().Format("2006-01-02 15:04")
			}
		}
		all = append(all, since+"|"+e.Name())
	}
	if len(all) == 0 {
		return ""
	}
	sort.Strings(all)
	since, name, _ := strings.Cut(all[0], "|")
	return "lmice_kept_aside=" + name + "|" + since
}

// isSameFile: two paths name one file.
func isSameFile(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// errNotWindows: the readings are Windows' alone.
var errNotWindows = errors.New("lmice probe health and services on a PC are lmice.exe's, on Windows")
