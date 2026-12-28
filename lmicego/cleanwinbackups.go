package main

// The settings backups lmice clean takes on a Windows PC (kind
// settings-backup). Each change of a settings file keeps the one before
// beside it as NAME.bak-DATE, and nothing else removes them. Clean takes a
// file directly in ~/.config/linuxmice whose name says it is such a copy,
// settingsBackupDays after the date in its name, never the newest copy of a
// file, and only while the file itself is there and not empty. The folders in
// it (the vaults with their keys, the fleet folder, a git repository of its
// own) are never looked into.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	settingsBackupKind = "settings-backup"
	settingsBackupDays = 14
)

// settingsBackupName is NAME.bak-2006-01-02 (a number after it for a second
// one that day) or NAME.bak-20060102-150405.
var settingsBackupName = regexp.MustCompile(`^(.+)\.bak-(\d{4})-?(\d{2})-?(\d{2})(-\d+)?$`)

// settingsBackups are the copies clean may remove at now. --older-than does
// not shorten their days: they are left out of the list until then.
func settingsBackups(home string, now time.Time) []SpaceEntry {
	dir := filepath.Join(home, ".config", "linuxmice")
	entries, _ := os.ReadDir(dir)
	type copyOf struct {
		name, live string
		kib        uint64
		at         time.Time
	}
	var all []copyOf
	newest := map[string]time.Time{}
	for _, e := range entries {
		m := settingsBackupName.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		day, derr := time.ParseInLocation("20060102", m[2]+m[3]+m[4], time.Local)
		if err != nil || derr != nil {
			continue
		}
		// The later of the two: a copy may keep the time of the file it is of.
		at := info.ModTime()
		if day.After(at) {
			at = day
		}
		live := strings.ToLower(m[1])
		all = append(all, copyOf{e.Name(), m[1], uint64(info.Size()+1023) / 1024, at})
		if at.After(newest[live]) {
			newest[live] = at
		}
	}
	var out []SpaceEntry
	for _, c := range all {
		if !c.at.Before(newest[strings.ToLower(c.live)]) || now.Sub(c.at) < settingsBackupDays*24*time.Hour {
			continue
		}
		if info, err := os.Lstat(filepath.Join(dir, c.live)); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			continue
		}
		at := uint64(c.at.Unix())
		out = append(out, SpaceEntry{Path: ".config/linuxmice/" + c.name, Kind: settingsBackupKind, KiB: c.kib, LastUsed: at, Changed: at})
	}
	return out
}

// removeSettingsBackup removes a planned copy that is still one clean may
// remove, unchanged since the plan; false leaves it.
func removeSettingsBackup(home string, e SpaceEntry) (bool, error) {
	for _, now := range settingsBackups(home, time.Now()) {
		if now.Path == e.Path && now.LastUsed == e.LastUsed {
			return true, os.Remove(filepath.Join(home, filepath.FromSlash(e.Path)))
		}
	}
	return false, nil
}
