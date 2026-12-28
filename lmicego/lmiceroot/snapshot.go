//go:build !windows

package lmiceroot

// The probe service's snapshot (ADR 0123 part a): every
// fixed root read, taken by lmice-probe.service as root inside systemd's
// sandbox every 15 minutes, into SnapshotDir, readable by the group of the
// account lmice's commands run as. Callers (caller.sh's lmroot, ReadArgv)
// read a fresh snapshot instead of calling sudo; a missing or stale one sends
// them to sudo -n as before, so nothing breaks while it is not installed.
//
// lmice used sudo for about 3,100 commands a day on a server (lmice
// rootuse over 7 days), two thirds of them these reads.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SnapshotDir (energy.go) is where the probe service keeps its reads.

// SnapshotFresh is how old a snapshot may be and still be read: the timer
// runs every 15 minutes.
const SnapshotFresh = 20 * time.Minute

// snapshotReads are the reads the snapshot takes, as the words of
// ReadCommand; each lands in a file named by its words joined with "-".
// cpu-watts is live by nature and stays a direct read; the energy counter
// itself is kept beside them (takeEnergy). sshd-config (sshd -T):
// lmice ssh, intrusion and steps read it every Attention run, two sudo
// commands each before.
var snapshotReads = [][]string{
	{"listeners"}, {"listeners", "--mptcp"}, {"memory-slots"}, {"sshd-config"},
	{"firewall", "ufw"}, {"firewall", "ufw-rules"}, {"firewall", "ufw-added"},
	{"firewall", "nft-tables"}, {"firewall", "nft-ruleset"},
	{"firewall", "iptables"}, {"firewall", "iptables-nat"}, {"firewall", "ip6tables"}, {"firewall", "ip6tables-nat"},
}

// SnapshotFile is the file a read's answer is kept in, or "" when the
// snapshot does not take it.
func SnapshotFile(words ...string) string {
	for _, r := range snapshotReads {
		if strings.Join(r, " ") == strings.Join(words, " ") {
			return filepath.Join(SnapshotDir, strings.ReplaceAll(strings.Join(r, "-"), "--", ""))
		}
	}
	return ""
}

// SnapshotTaken is when the snapshot was taken, zero without one this
// account can read.
func SnapshotTaken() time.Time {
	raw, err := os.ReadFile(filepath.Join(SnapshotDir, "taken"))
	if err != nil {
		return time.Time{}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// snapshotTakes are the snapshot's reads of its own, each into its file:
// WireGuard's configs and links (wireguard.go), for lmice vpn's probe; the
// units' acts (actors.go), for describe, services and tweaks; the
// firmware's power-loss setting (powerloss.go), for lmice power recover;
// the USB devices USBGuard blocked (usbblocked.go), for lmice health;
// each WireGuard file's and link's facts without a key (wireguardconfs.go),
// for lmice server members' read-only callers. One that fails is removed, so its callers fall back to sudo -n.
var snapshotTakes = []struct {
	file string
	read func(context.Context) (string, error)
}{{WireGuardFile, takeWireGuard}, {ActorsFile, takeActors}, {PowerLossFile, takePowerLoss}, {USBBlockedFile, takeUSBBlocked}, {WireGuardConfsFile, takeWireGuardConfs}}

// snapshotRead runs one read for the snapshot (a variable: a test runs no
// program).
var snapshotRead = func(ctx context.Context, argv []string) ([]byte, error) {
	cmd, err := (&call{ctx: ctx}).command(argv[0], argv[1:]...)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, nil
	err = cmd.Run()
	return out.Bytes(), err
}

// runSnapshot takes every read into SnapshotDir: each file written whole
// (a new file renamed over the old), one whose program failed or is not
// installed removed so its callers fall back, then `taken`, last.
func runSnapshot(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("snapshot takes no arguments (lmice-probe.service runs it)")
	}
	if err := os.MkdirAll(SnapshotDir, 0o750); err != nil {
		return err
	}
	var failed []string
	for _, words := range snapshotReads {
		argv, err := ReadCommand(words)
		if err != nil {
			return err
		}
		file := SnapshotFile(words...)
		ctx, cancel := context.WithTimeout(c.ctx, time.Minute)
		out, err := snapshotRead(ctx, argv)
		cancel()
		if err != nil {
			os.Remove(file)
			failed = append(failed, strings.Join(words, " ")+": "+err.Error())
			continue
		}
		if err := writeWhole(file, out); err != nil {
			return err
		}
	}
	if err := takeEnergy(); err != nil {
		failed = append(failed, EnergyFile+": "+err.Error())
	}
	// The login surface (surface.go), for lmice intrusion's watch on a head.
	if text, err := takeSurface(c.ctx); err != nil {
		os.Remove(filepath.Join(SnapshotDir, SurfaceFile))
		failed = append(failed, SurfaceFile+": "+err.Error())
	} else if err := writeWhole(filepath.Join(SnapshotDir, SurfaceFile), []byte(text)); err != nil {
		return err
	}
	for _, take := range snapshotTakes {
		if text, err := take.read(c.ctx); err != nil {
			os.Remove(filepath.Join(SnapshotDir, take.file))
			failed = append(failed, take.file+": "+err.Error())
		} else if err := writeWhole(filepath.Join(SnapshotDir, take.file), []byte(text)); err != nil {
			return err
		}
	}
	// The root parts of a head's backup, where the owner named a recipient.
	if err := takeRootParts(c.ctx); err != nil {
		failed = append(failed, RootPartsFile+": "+err.Error())
	}
	for _, f := range failed {
		fmt.Fprintln(c.stdout, "not taken:", f)
	}
	return writeWhole(filepath.Join(SnapshotDir, "taken"), []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"))
}

// RAPLMax and BootID are the counter's range and this boot's id, read
// beside it (tests point them elsewhere).
var (
	RAPLMax = "/sys/class/powercap/intel-rapl:0/max_energy_range_uj"
	BootID  = "/proc/sys/kernel/random/boot_id"
)

// takeEnergy keeps the CPU package's energy counter beside the reads
// (EnergyFile), so lmice heat records the CPU's real draw every 15 minutes
// and lmice hardware averages it over a day and a week. The
// kernel closed the counter to all but root against a power side channel
// that needs thousands of readings a second (CVE-2020-8694); one reading
// every 15 minutes, for the one group, gives nothing of that. Where there is
// no counter nothing is written and nothing is said; one that cannot be read
// is said, and its old reading removed.
func takeEnergy() error {
	file := filepath.Join(SnapshotDir, EnergyFile)
	raw, err := os.ReadFile(RAPLEnergy)
	if errors.Is(err, os.ErrNotExist) {
		os.Remove(file)
		return nil
	}
	e := Energy{T: time.Now().Unix()}
	if err == nil {
		e.UJ, err = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	}
	if err == nil {
		var boot []byte
		if boot, err = os.ReadFile(BootID); err == nil {
			if e.Boot = strings.TrimSpace(string(boot)); e.Boot == "" {
				err = errors.New("no boot id in " + BootID)
			}
		}
	}
	if err != nil {
		os.Remove(file)
		return err
	}
	// The range only says where the counter starts again; without it a
	// reader takes no reading across that point.
	if max, err := os.ReadFile(RAPLMax); err == nil {
		e.MaxUJ, _ = strconv.ParseUint(strings.TrimSpace(string(max)), 10, 64)
	}
	data, _ := json.Marshal(e)
	return writeWhole(file, append(data, '\n'))
}

// writeWhole writes a file so a reader sees the old one or the new one,
// never half (mode 0640; the service's group and umask set who reads it).
func writeWhole(path string, data []byte) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
