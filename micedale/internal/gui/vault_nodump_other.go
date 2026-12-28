//go:build !linux

package gui

// notDumpable: Linux only; elsewhere the vault does not run.
func notDumpable() {}
