package main

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// cloudOnly: a file the cloud keeps online only (OneDrive's Files On-Demand,
// Dropbox's online-only files): opening it would download it, so it is
// judged by its name. Windows marks it with RECALL_ON_DATA_ACCESS,
// RECALL_ON_OPEN or OFFLINE.
func cloudOnly(info fs.FileInfo) bool {
	d, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && d.FileAttributes&(0x400000|0x40000|0x1000) != 0
}

// fileInUse: a program holds path open with no sharing, as Outlook holds a
// data file it has open: Windows refuses to open it (ERROR_SHARING_VIOLATION,
// 32). Nothing is read.
func fileInUse(path string) bool {
	f, err := os.Open(path)
	if err == nil {
		f.Close()
		return false
	}
	return errors.Is(err, syscall.Errno(32))
}
