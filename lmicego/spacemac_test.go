package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Homebrew's and Brave's caches are listed by both probes alike, and Docker
// Desktop's disk is shown, never as something clean takes.
func TestHomebrewBraveAndDockerAreListed(t *testing.T) {
	dir := home(t)
	shellEnv(t, dir, true)
	write(t, filepath.Join(dir, "Library/Caches/Homebrew/downloads/a.tar.gz"), 64*1024)
	write(t, filepath.Join(dir, "Library/Caches/BraveSoftware/Brave-Browser/Default/Cache/data_1"), 32*1024)
	write(t, filepath.Join(dir, "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"), 128*1024)
	write(t, filepath.Join(dir, "Documents/x/notes.txt"), 4096)
	r := scans(t, true, 14, nowSeconds())
	kinds := map[string]string{}
	for _, e := range r.Entries {
		kinds[e.Kind] = e.Path
	}
	if kinds["homebrew-cache"] != "Library/Caches/Homebrew" || kinds["brave-cache"] != "Library/Caches/BraveSoftware" {
		t.Fatalf("entries: %+v", r.Entries)
	}
	if r.DockerDisk == nil || r.DockerDisk.Path != "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw" || r.DockerDisk.KiB < 128 {
		t.Fatalf("docker disk: %+v", r.DockerDisk)
	}
	for _, e := range r.Entries {
		if strings.Contains(e.Path, "Docker") {
			t.Fatalf("Docker's disk listed as removable: %+v", e)
		}
	}
	if !strings.Contains(textSpace(r), "Docker Desktop's disk: ") {
		t.Fatalf("text: %s", textSpace(r))
	}
	// Every file and folder in the home folder, measured four at a time.
	names := map[string]bool{}
	for _, h := range r.Home {
		names[h.Path] = true
	}
	if !names["Library"] || !names["Documents"] || len(r.Home) != 2 {
		t.Fatalf("home: %+v", r.Home)
	}
	if _, err := cleanScript([]string{"Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"}, 0); err == nil {
		t.Fatal("clean took Docker's disk")
	}
}

// clean empties Homebrew's cache with brew's own cleanup and Brave's only
// while no Brave runs (a stand-in brew and pgrep here).
func TestHomebrewAndBraveCachesGoTheirOwnWay(t *testing.T) {
	dir := home(t)
	shellEnv(t, dir, true)
	bin := t.TempDir()
	brew := filepath.Join(dir, "Library/Caches/Homebrew")
	brave := filepath.Join(dir, "Library/Caches/BraveSoftware")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("brew", `[ "$1 $2 $3" = "cleanup -s --prune=all" ] && rm -rf "$HOME/Library/Caches/Homebrew"`)
	stub("pgrep", "exit 0")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	write(t, filepath.Join(brew, "downloads/a.tar.gz"), 8192)
	write(t, filepath.Join(brave, "Brave-Browser/Default/Cache/data_1"), 8192)
	out := cleans(t, "Library/Caches/Homebrew", "Library/Caches/BraveSoftware")
	if !strings.Contains(out, "|Library/Caches/Homebrew") || exists(brew) {
		t.Fatalf("brew cleanup: %q", out)
	}
	if !strings.Contains(out, "skipped=Library/Caches/BraveSoftware") || !exists(brave) {
		t.Fatalf("Brave running, its cache went: %q", out)
	}
	stub("pgrep", "exit 1")
	if out := cleans(t, "Library/Caches/BraveSoftware"); !strings.Contains(out, "removed=") || exists(brave) {
		t.Fatalf("Brave closed: %q", out)
	}
}
