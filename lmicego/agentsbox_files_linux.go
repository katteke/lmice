package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// boxSelectedFiles checks the selection (dst empty) and says each file's
// size and SHA-256, for the plan; given dst and what the check found
// (want), it copies each file there and refuses one that is no longer what
// was checked. Each copy opens the file again the same way, so a link put
// in after the check cannot redirect a read.
func boxSelectedFiles(dir, dst string, files []string, want []boxFile) ([]boxFile, error) {
	if dst != "" && len(want) != len(files) {
		return nil, fmt.Errorf("the selection was not checked before the copy")
	}
	root, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var found []boxFile
	var total int64
	for i, name := range files {
		if !filepath.IsLocal(name) || filepath.Clean(name) != name || strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
			return nil, fmt.Errorf("choose a visible file relative to the project: %q", name)
		}
		f, err := boxSelectedFile(int(root.Fd()), dst, name)
		if err != nil {
			return nil, fmt.Errorf("cannot select %q: %w", name, err)
		}
		if dst != "" && f != want[i] {
			return nil, fmt.Errorf("%q changed after it was checked (%d bytes, sha256 %s, now %d bytes, sha256 %s); nothing was started", name, want[i].Size, want[i].SHA256, f.Size, f.SHA256)
		}
		if total += f.Size; total > boxFilesMax {
			return nil, fmt.Errorf("the selected files hold more than %d bytes together; choose fewer", boxFilesMax)
		}
		found = append(found, f)
	}
	return found, nil
}

// boxSelectedFile reads one file, beneath root only, never through a link:
// its size and SHA-256, and its copy into dst when dst is given.
func boxSelectedFile(root int, dst, name string) (boxFile, error) {
	fd, err := unix.Openat2(root, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return boxFile{}, err
	}
	src := os.NewFile(uintptr(fd), name)
	defer src.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return boxFile{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return boxFile{}, fmt.Errorf("expected a regular file with no other links")
	}
	if st.Size > boxFileMax {
		return boxFile{}, fmt.Errorf("it holds %d bytes, more than %d", st.Size, boxFileMax)
	}
	h := sha256.New()
	w := io.Writer(h)
	var out *os.File
	if dst != "" {
		path := filepath.Join(dst, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return boxFile{}, err
		}
		if out, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err != nil {
			return boxFile{}, err
		}
		w = io.MultiWriter(out, h)
	}
	// One byte over the cap shows a file that grew since its size was read.
	n, err := io.Copy(w, io.LimitReader(src, boxFileMax+1))
	if out != nil {
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return boxFile{}, err
	}
	if n > boxFileMax {
		return boxFile{}, fmt.Errorf("it grew past %d bytes while it was read", boxFileMax)
	}
	return boxFile{Name: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}
