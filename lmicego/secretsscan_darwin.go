package main

import (
	"io/fs"
	"syscall"
)

// cloudOnly: a file the cloud keeps online only (iCloud Drive, a File
// Provider folder of ~/Library/CloudStorage): macOS marks it dataless
// (SF_DATALESS), and opening it would download it, so it is judged by its
// name.
func cloudOnly(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Flags&0x40000000 != 0
}

// fileInUse: only Windows says a file is held open with no sharing; here it
// is never known, so a data file is taken for an export.
func fileInUse(string) bool { return false }
