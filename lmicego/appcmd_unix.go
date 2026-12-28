//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func trustedAdapterFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cannot inspect file: %w", err)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("file is group-writable or other-writable")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return errors.New("file has no executable bit")
	}
	if strings.HasPrefix(path, "/usr/") {
		if !strings.HasPrefix(path, "/usr/libexec/linuxmice/application/") {
			return errors.New("installed adapter is outside the lmice adapter root")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return errors.New("installed adapter is not owned by root")
		}
		for dir := filepath.Dir(path); dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			di, err := os.Lstat(dir)
			if err != nil {
				return fmt.Errorf("cannot inspect adapter directory: %w", err)
			}
			if di.Mode()&os.ModeSymlink != 0 {
				return errors.New("installed adapter directory is a symbolic link")
			}
			if !di.IsDir() {
				return errors.New("installed adapter parent is not a directory")
			}
			if di.Mode().Perm()&0o022 != 0 {
				return errors.New("installed adapter directory is group-writable or other-writable")
			}
			dst, ok := di.Sys().(*syscall.Stat_t)
			if !ok || dst.Uid != 0 {
				return errors.New("installed adapter directory is not owned by root")
			}
		}
	}
	return nil
}
