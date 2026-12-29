//go:build windows

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// spaceHomeWalkBudget bounds `lmice probe space-home` so walking a large user
// profile never hangs interactive/GUI disk queries indefinitely.
var spaceHomeWalkBudget = 20 * time.Second

// Windows file attributes the walk reads (fileapi.h): a reparse point (a
// junction or link: what it points to is counted where it lives), and a
// file that is offline or only in the cloud (OneDrive's placeholders count
// as nothing here, as space-windows.ps1 counts them).
const (
	fileAttributeReparsePoint = 0x400
	fileAttributeCloudOnly    = 0x441000
)

// spaceHomeFacts are space-windows.ps1's home lines, read by lmice.exe in
// Go: home=KIB|NAME for each file and folder directly in the profile. The
// script walks the profile one PowerShell call per folder (98 s for a
// profile of 300 GB on a laptop); this walk reads each top-level folder in
// parallel (6 workers), preserving the original entry order.
func spaceHomeFacts() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		return nil, err
	}
	var deadline time.Time
	if spaceHomeWalkBudget > 0 {
		deadline = time.Now().Add(spaceHomeWalkBudget)
	}
	lines := make([]string, len(entries))
	slots := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, e := range entries {
		attrs := windowsAttributes(e)
		if attrs&fileAttributeReparsePoint != 0 {
			continue
		}
		wg.Add(1)
		go func(idx int, entry fs.DirEntry, a uint32) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			n := spaceSizeOfUntil(filepath.Join(home, entry.Name()), entry, a, deadline)
			lines[idx] = fmt.Sprintf("home=%d|%s", (n+512)/1024, entry.Name())
		}(i, e, attrs)
	}
	wg.Wait()
	facts := make([]string, 0, len(entries))
	for _, l := range lines {
		if l != "" {
			facts = append(facts, l)
		}
	}
	return facts, nil
}

// spaceSizeOf is a file's size, or a folder's whole size, in bytes: reparse
// points and cloud-only files count nothing, a folder it may not read counts
// what it could.
func spaceSizeOf(path string, e fs.DirEntry, attrs uint32) int64 {
	return spaceSizeOfUntil(path, e, attrs, time.Time{})
}

func spaceSizeOfUntil(path string, e fs.DirEntry, attrs uint32, deadline time.Time) int64 {
	if attrs&fileAttributeReparsePoint != 0 {
		return 0
	}
	if !e.IsDir() {
		if attrs&fileAttributeCloudOnly != 0 {
			return 0
		}
		if info, err := e.Info(); err == nil {
			return info.Size()
		}
		return 0
	}
	var n int64
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return filepath.SkipAll
		}
		if err != nil || p == path {
			return nil
		}
		a := windowsAttributes(d)
		if a&fileAttributeReparsePoint != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() && a&fileAttributeCloudOnly == 0 {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// windowsAttributes are an entry's Windows file attributes, as the folder's
// listing gave them.
func windowsAttributes(e fs.DirEntry) uint32 {
	info, err := e.Info()
	if err != nil {
		return 0
	}
	if data, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return data.FileAttributes
	}
	return 0
}

// infoReparse: the file or folder is a reparse point (a junction, a link, a
// mount point), read from its Lstat; setupvault.go follows none.
func infoReparse(info fs.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && data.FileAttributes&fileAttributeReparsePoint != 0
}
