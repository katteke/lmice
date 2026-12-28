//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// More than 32 KiB of names forces several directory reads. Check every
// matching name, regardless of the order the filesystem returns them in.
func TestSpaceProbeImagesAcrossBatches(t *testing.T) {
	dir := t.TempDir()
	var want []string
	for i := range 400 {
		path := filepath.Join(dir, fmt.Sprintf("%0100d.ISO", i))
		write(t, path, 0)
		if i%2 == 0 {
			if err := os.Truncate(path, 50<<20+1); err != nil {
				t.Fatal(err)
			}
			want = append(want, path)
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	images := &diskImageFinds{dev: uint64(st.Dev)}
	if _, _, ok := diskUsageFinding(context.Background(), dir, true, images); !ok {
		t.Fatal("could not measure directory")
	}
	if got := images.sorted(); !slices.Equal(got, want) {
		t.Fatalf("image paths differ: got %d, want %d", len(got), len(want))
	}
}

// Codex releases sort as `sort -t. -k1,1n -k2,2n -k3,3n` sorts them: by
// number, then by the whole name.
func TestCodexReleasesSortByNumber(t *testing.T) {
	for _, c := range [][2]string{{"0.9.0", "0.10.0"}, {"0.159.3-x86_64", "0.160.0-x86_64"}, {"1.2", "1.2.1"}, {"1.2.3-a", "1.2.3-b"}, {"-1.0.0", "0.0.0"}, {"x", "0.0.1"}} {
		if !versionBefore(c[0], c[1]) || versionBefore(c[1], c[0]) {
			t.Errorf("%s before %s", c[0], c[1])
		}
	}
	for _, c := range [][2]string{{"", ""}, {"releases/0.12.0", "0.12.0"}, {"/a/b/", "b"}, {"//", "/"}} {
		if got := baseName(c[0]); got != c[1] {
			t.Errorf("basename %q: %q", c[0], got)
		}
	}
}
