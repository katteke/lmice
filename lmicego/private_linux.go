//go:build linux

package main

import (
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/fileops"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// On Linux the open folder is $XDG_RUNTIME_DIR/lmice-private: systemd's
// /run/user/UID, a tmpfs of this account's own (0700) that lives in memory
// and is gone at the last logout or a restart. A runtime folder that is not
// in memory is refused: open never writes a decrypted file to a disk.

// privateTmpfs: path is on tmpfs or ramfs.
func privateTmpfs(path string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false
	}
	t := int64(st.Type)
	return t == 0x01021994 || t == 0x858458f6
}

func privateRAMPlace() (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" || !fileops.IsDir(base) {
		return "", errors.New("no XDG_RUNTIME_DIR here (systemd's /run/user/UID, in memory): open the store in a login session of your own")
	}
	if !privateTmpfs(base) {
		return "", fmt.Errorf("%s is not in memory (tmpfs), and open never writes decrypted files to a disk", base)
	}
	return filepath.Join(base, "lmice-private"), nil
}

func ramFind() (string, bool) {
	p, err := privateRAMPlace()
	if err != nil {
		return "", false
	}
	return p, fileops.IsDir(p)
}

func ramMake(int64) (string, string, error) {
	p, err := privateRAMPlace()
	if err != nil {
		return "", "", err
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		return "", "", err
	}
	return p, "", os.Chmod(p, 0o700)
}

func ramRelease(folder, _ string) error {
	if filepath.Base(folder) != "lmice-private" {
		return fmt.Errorf("%s is not an open private folder", folder)
	}
	return os.RemoveAll(folder)
}

// scheduleClose sets `lmice private close -y` as a transient systemd user
// timer (systemd-run --user --on-active), which runs while the person is
// logged in; without systemd's user manager, a detached sleeper.
func scheduleClose(after time.Duration) (string, error) {
	exe, err := privateSelf()
	if err != nil {
		return "", err
	}
	if _, err := exec.LookPath("systemd-run"); err == nil {
		unit := fmt.Sprintf("lmice-private-close-%d", time.Now().Unix())
		out, err := exec.Command("systemd-run", "--user", "--quiet", "--collect", "--unit", unit,
			fmt.Sprintf("--on-active=%ds", int(after.Seconds())), "--timer-property=AccuracySec=1s",
			exe, "private", "close", "-y").CombinedOutput()
		if err == nil {
			return "systemd:" + unit, nil
		}
		fmt.Fprintf(os.Stderr, "lmice: systemd-run set no timer (%s); a sleeper closes it instead\n", strings.TrimSpace(string(out)))
	}
	return privateSleeper(exe, after)
}

func cancelClose(handle string) {
	if unit, ok := strings.CutPrefix(handle, "systemd:"); ok {
		_ = exec.Command("systemctl", "--user", "stop", unit+".timer").Run()
		return
	}
	privateStopSleeper(handle)
}
