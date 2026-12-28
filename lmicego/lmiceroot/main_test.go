//go:build !windows

package lmiceroot

import (
	"context"
	"os"
	"testing"
)

// TestMain points the snapshot at an empty folder: on a machine where the
// probe service runs, the tests would read its
// real reads instead of their own. A test that wants a snapshot sets its own.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lmiceroot-snapshot-")
	if err != nil {
		panic(err)
	}
	SnapshotDir = dir
	// The login surface and the root parts read the machine's own files:
	// none of them here (surface_test.go makes its own).
	none := dir + "/none"
	SurfaceRecord, BackupRecipient, BackupOwner = none+"/login-surface", none+"/backup-recipient", none+"/backup-owner"
	sudoersFile, sudoersDir, rootKeysDir, rootPartsDirs = none+"/sudoers", none+"/sudoers.d", none+"/keys", []string{none + "/wireguard"}
	// The disks' wear runs no smartctl (diskwear_test.go sets its own).
	smartctl = func(context.Context, ...string) ([]byte, error) { return nil, errNoSmartctl }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
