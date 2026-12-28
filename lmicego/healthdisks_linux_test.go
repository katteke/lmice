package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// One btrfs file system mounted as six subvolumes and an install medium
// left in: Omarchy's layout, read by df -kPl.
const btrfsDF = `Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/mapper/root  61865984 9123456  52000000      15% /
/dev/mapper/root  61865984 9123456  52000000      15% /var/cache/pacman/pkg
/dev/mapper/root  61865984 9123456  52000000      15% /var/log
/dev/mapper/root  61865984 9123456  52000000      15% /home
/dev/mapper/root  61865984 9123456  52000000      15% /var/lib/omarchy/boot
/dev/vda1          2097152   400000   1697152      20% /boot
/dev/sr0           6287660  6287660         0     100% /run/media/kim/OMARCHY_202612
/dev/sdb1        976000000 1000000 975000000       1% /srv/data
`

const btrfsMounts = `/dev/mapper/root / btrfs rw,noatime,subvol=/@ 0 0
/dev/mapper/root /var/cache/pacman/pkg btrfs rw,noatime,subvol=/@pkg 0 0
/dev/mapper/root /var/log btrfs rw,noatime,subvol=/@log 0 0
/dev/mapper/root /home btrfs rw,noatime,subvol=/@home 0 0
/dev/mapper/root /var/lib/omarchy/boot btrfs rw,noatime,subvol=/@omarchy-boot 0 0
/dev/vda1 /boot vfat rw 0 0
/dev/sr0 /run/media/kim/OMARCHY_202612 iso9660 ro,nosuid,nodev 0 0
/dev/sdb1 /srv/data ext4 rw 0 0
`

var wantDisks = []string{"disk=/|61865984|52000000", "disk=/srv/data|976000000|975000000"}

func TestAFileSystemCountsOnceAndAnInstallMediumNever(t *testing.T) {
	if got := diskLines(btrfsDF, btrfsMounts); strings.Join(got, "\n") != strings.Join(wantDisks, "\n") {
		t.Errorf("go probe: %q", got)
	}
}

func TestTheShellProbeCountsDisksAsTheGoProbeDoes(t *testing.T) {
	needsPOSIXShell(t)
	block := regexp.MustCompile(`(?m)^ *df -kPl 2>/dev/null \| awk [\s\S]*?print "disk="[^\n]*\n`).FindString(healthShellProbe)
	if block == "" {
		t.Fatal("no df block in health-probe.sh")
	}
	mounts := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mounts, []byte(btrfsMounts), 0o644); err != nil {
		t.Fatal(err)
	}
	dfOut := filepath.Join(t.TempDir(), "df.txt")
	if err := os.WriteFile(dfOut, []byte(btrfsDF), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := fakeBin(t, map[string]string{"df": "cat " + dfOut})
	cmd := exec.Command("sh", "-c", strings.ReplaceAll(block, "/proc/mounts", mounts))
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != strings.Join(wantDisks, "\n") {
		t.Errorf("shell probe:\n%s", got)
	}
}
