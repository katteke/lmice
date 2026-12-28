//go:build !windows && !darwin

package main

import "io/fs"

// cloudOnly: Linux's cloud clients keep every synced file here.
func cloudOnly(fs.FileInfo) bool { return false }

// fileInUse: only Windows says a file is held open with no sharing; here it
// is never known, so a data file is taken for an export.
func fileInUse(string) bool { return false }
