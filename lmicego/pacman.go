package main

// pacman.go: what lmice reads of an Arch family system (Arch Linux,
// Omarchy) in Go: the packages pacman never upgrades and whether the
// running kernel is still installed. The shell probes read the same with
// lmiceroot/pacman.sh.

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"linuxmice/lmicego/internal/probe"
)

// pacmanConf is pacman's settings file.
var pacmanConf = "/etc/pacman.conf"

// pacmanIgnored is what pacman.conf's [options] tell pacman never to
// upgrade: each IgnorePkg name, and each IgnoreGroup as @GROUP.
func pacmanIgnored(conf string) []string {
	var names []string
	section := ""
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section != "options" {
			continue
		}
		prefix := ""
		switch strings.TrimSpace(key) {
		case "IgnorePkg":
		case "IgnoreGroup":
			prefix = "@"
		default:
			continue
		}
		for _, name := range strings.Fields(value) {
			names = append(names, prefix+name)
		}
	}
	return names
}

// archRebootDue: an Arch kernel update removes the running kernel's
// modules, so a reboot is due when no kernel installed under modDir
// (/usr/lib/modules) is release (uname -r). It returns the newest
// installed kernel's folder name and when it came; ok is false when the
// running kernel is installed or no kernel is.
func archRebootDue(modDir, release string) (kernel string, since time.Time, ok bool) {
	if release != "" {
		if _, err := os.Stat(filepath.Join(modDir, release, "modules.builtin")); err == nil {
			return "", time.Time{}, false
		}
	}
	found, _ := filepath.Glob(filepath.Join(modDir, "*", "modules.builtin"))
	for _, path := range found {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if !ok || info.ModTime().After(since) {
			kernel, since, ok = filepath.Base(filepath.Dir(path)), info.ModTime(), true
		}
	}
	return kernel, since, ok
}

// omarchyRebootMarker is the file Omarchy's update leaves in a user's home
// when it asks for a reboot.
const omarchyRebootMarker = ".local/state/omarchy/reboot-required"

// osRelease reads /etc/os-release's KEY=VALUE lines, quotes taken off.
func osRelease(text string) map[string]string {
	out := map[string]string{}
	for _, kv := range probe.TrimmedLines(text) {
		key, value := kv.Key, kv.Value
		if strings.HasPrefix(key, "#") {
			continue
		}
		out[key] = strings.Trim(value, `"'`)
	}
	return out
}

// archFamily: whether /etc/os-release names an Arch family system: ID=arch,
// or arch among ID_LIKE's words (Omarchy, EndeavourOS, Manjaro).
func archFamily(release map[string]string) bool {
	if release["ID"] == "arch" || release["ID"] == "omarchy" {
		return true
	}
	for _, word := range strings.Fields(release["ID_LIKE"]) {
		if word == "arch" {
			return true
		}
	}
	return false
}
