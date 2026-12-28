//go:build !windows

package lmiceroot

// lmice-disk-wear.service's read (probe-install.sh): every physical disk's
// SMART through smartctl, as root in its own sandbox (only the disks, no
// network), once a day, into SnapshotDir. It is a unit of its own, apart
// from the 15-minute snapshot, so the snapshot keeps no access to a disk.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// errNoSmartctl: smartctl is not installed here.
var errNoSmartctl = errors.New("smartctl is not installed here")

// smartctl runs smartctl as root and returns what it printed on stdout.
// Its exit code is a bit mask that is not 0 for a worn disk too, so it
// only fails when nothing came out. A variable: a test runs no program.
var smartctl = func(ctx context.Context, args ...string) ([]byte, error) {
	if program("smartctl") == "" {
		return nil, errNoSmartctl
	}
	cmd, err := (&call{ctx: ctx}).command("smartctl", args...)
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = nil, nil
	out, err := cmd.Output()
	if len(out) > 0 {
		return out, nil
	}
	return nil, err
}

// diskName is a device path smartctl's scan may give: /dev/ and a plain
// name, never an option or a path that climbs out.
var diskName = regexp.MustCompile(`^/dev/[a-z][a-z0-9]{1,15}$`)

// diskType is a scan's -d type (sat, nvme, usbjmicron, ...).
var diskType = regexp.MustCompile(`^[a-z][a-z0-9_,]{0,31}$`)

// runDiskWear reads every disk into DiskWearFile. A disk in standby is not
// woken (-n standby): its last numbers stay, marked asleep.
func runDiskWear(c *call, args []string) error {
	if len(args) > 0 {
		return refuse("disk-wear takes no arguments (lmice-disk-wear.service runs it)")
	}
	if err := os.MkdirAll(SnapshotDir, 0o750); err != nil {
		return err
	}
	read := takeDiskWear(c.ctx, time.Now())
	for _, d := range read.Disks {
		if d.Error != "" {
			fmt.Fprintf(c.stdout, "not read: %s: %s\n", d.Name, d.Error)
		}
	}
	data, _ := json.Marshal(read)
	return writeWhole(filepath.Join(SnapshotDir, DiskWearFile), append(data, '\n'))
}

// takeDiskWear reads every disk smartctl's scan names.
func takeDiskWear(ctx context.Context, now time.Time) DiskWearRead {
	read := DiskWearRead{T: now.Unix(), Disks: []DiskWear{}}
	scanCtx, cancel := context.WithTimeout(ctx, time.Minute)
	out, err := smartctl(scanCtx, "--scan", "-j")
	cancel()
	if errors.Is(err, errNoSmartctl) {
		read.Missing = "smartctl"
		return read
	}
	var scan struct {
		Devices []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"devices"`
	}
	if err == nil {
		err = json.Unmarshal(out, &scan)
	}
	if err != nil {
		read.Disks = append(read.Disks, DiskWear{Name: "scan", Error: "smartctl --scan: " + err.Error()})
		return read
	}
	before := previousDiskWear()
	for _, d := range scan.Devices {
		if !diskName.MatchString(d.Name) {
			continue
		}
		args := []string{"-j", "-a", "-n", "standby"}
		// scsi is the scan's guess for a SATA disk too: smartctl finds
		// the SAT layer itself when not told.
		if d.Type != "" && d.Type != "scsi" && diskType.MatchString(d.Type) {
			args = append(args, "-d", d.Type)
		}
		diskCtx, cancel := context.WithTimeout(ctx, time.Minute)
		out, err := smartctl(diskCtx, append(args, d.Name)...)
		cancel()
		name := filepath.Base(d.Name)
		var w DiskWear
		if err != nil {
			w = DiskWear{Name: name, Error: err.Error()}
		} else {
			w = ParseSmartctl(out)
		}
		if w.Name == "" {
			w.Name = name
		}
		switch {
		case w.Asleep:
			if old, ok := before[w.Name]; ok && old.Read > 0 {
				old.Asleep = true
				w = old
			}
		case w.Error == "":
			w.Read = now.Unix()
		}
		read.Disks = append(read.Disks, w)
	}
	return read
}

// previousDiskWear is the last read's disks by name, for one asleep now.
func previousDiskWear() map[string]DiskWear {
	raw, err := os.ReadFile(filepath.Join(SnapshotDir, DiskWearFile))
	if err != nil {
		return nil
	}
	var r DiskWearRead
	if json.Unmarshal(raw, &r) != nil {
		return nil
	}
	m := map[string]DiskWear{}
	for _, d := range r.Disks {
		m[d.Name] = d
	}
	return m
}
