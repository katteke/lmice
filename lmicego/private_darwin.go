//go:build darwin

package main

import (
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/fileops"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// On macOS the open folder is a RAM disk, macOS's own: hdiutil attach
// -nomount ram://SECTORS makes the device in memory, diskutil erasevolume
// APFS gives it a volume, mounted at /Volumes/lmice-private (0700, not
// indexed by Spotlight). close detaches the device, which frees its memory.
// The close after the time given is a detached sleeper (private_unix.go):
// it runs while the Mac is on, and a restart takes the RAM disk away too.

const privateVolume = "lmice-private"

func privateMount() string { return filepath.Join("/Volumes", privateVolume) }

func ramFind() (string, bool) {
	p := privateMount()
	return p, fileops.IsDir(p)
}

func ramMake(bytes int64) (string, string, error) {
	if fileops.IsDir(privateMount()) {
		return "", "", fmt.Errorf("%s is there already", privateMount())
	}
	size := bytes*2 + 64<<20
	if size < 128<<20 {
		size = 128 << 20
	}
	out, err := exec.Command("hdiutil", "attach", "-nomount", fmt.Sprintf("ram://%d", size/512)).Output()
	if err != nil {
		return "", "", fmt.Errorf("hdiutil made no RAM disk: %v", err)
	}
	device := strings.TrimSpace(string(out))
	if !strings.HasPrefix(device, "/dev/disk") || strings.ContainsAny(device, " \t\n") {
		return "", "", fmt.Errorf("hdiutil answered %q, not a device", device)
	}
	if out, err := exec.Command("diskutil", "erasevolume", "APFS", privateVolume, device).CombinedOutput(); err != nil {
		_ = exec.Command("hdiutil", "detach", device, "-force").Run()
		return "", "", fmt.Errorf("diskutil made no volume on the RAM disk: %s", strings.TrimSpace(string(out)))
	}
	p := privateMount()
	if !fileops.IsDir(p) {
		_ = exec.Command("hdiutil", "detach", device, "-force").Run()
		return "", "", errors.New("the RAM disk's volume is not at " + p)
	}
	_ = os.Chmod(p, 0o700)
	_ = os.WriteFile(filepath.Join(p, ".metadata_never_index"), nil, 0o600)
	_ = exec.Command("mdutil", "-i", "off", p).Run()
	return p, device, nil
}

func ramRelease(folder, device string) error {
	if folder != privateMount() {
		return fmt.Errorf("%s is not the open private volume", folder)
	}
	if device == "" {
		device = folder
	}
	if out, err := exec.Command("hdiutil", "detach", device, "-force").CombinedOutput(); err != nil {
		return fmt.Errorf("hdiutil did not detach %s: %s", device, strings.TrimSpace(string(out)))
	}
	return nil
}

func scheduleClose(after time.Duration) (string, error) {
	exe, err := privateSelf()
	if err != nil {
		return "", err
	}
	return privateSleeper(exe, after)
}

func cancelClose(handle string) { privateStopSleeper(handle) }
