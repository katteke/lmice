// The change log itself (its file, path and records, and RecordApproved)
// is the package internal/changes; lmice changes, which reads it, is
// changes.go.
package main

import (
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/platform"
)

// A record of changes.RecordApproved names this machine as the fleet does.
func init() {
	changes.ThisDevice = func() string { return platform.DeviceName("") }
}
