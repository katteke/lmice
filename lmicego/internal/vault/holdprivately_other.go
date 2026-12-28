//go:build !linux && !windows

package vault

// holdPrivately: nothing to set on this system.
func holdPrivately() {}
