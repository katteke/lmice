package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The tests never reach the desktop of whoever runs them.
func init() {
	notifyDesktop = func(title, body string) { desktopNotified = append(desktopNotified, title) }
}

// desktopNotified holds what the code under test would have shown.
var desktopNotified []string

// usbFixture is a machine with a backup folder and a fake drive in a
// temporary folder: the drive holds other files (it may be shared
// with other things), lmice's folder with
// its note and an older copy, and a file of the person's own in lmice's
// folder too.
type usbFixture struct {
	home, from, drive string
	// others are the drive's files that are not lmice's, with their
	// content, to prove they are untouched.
	others map[string]string
}

func writeBackup(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	if err := os.WriteFile(filepath.Join(dir, name+".sha256"), []byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
}

func newUSBFixture(t *testing.T) usbFixture {
	t.Helper()
	root := t.TempDir()
	oldMounts := mountinfoPath
	mountinfoPath = filepath.Join(root, "mountinfo")
	t.Cleanup(func() { mountinfoPath = oldMounts })
	f := usbFixture{home: filepath.Join(root, "home"), from: filepath.Join(root, "outgoing"), drive: filepath.Join(root, "media", "u", "STICK")}
	setTestHome(t, f.home)
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(root, "events.jsonl"))
	for _, dir := range []string{filepath.Join(f.home, ".config", "linuxmice"), f.from, filepath.Join(f.drive, "photos")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(usbSettingsPath(f.home), []byte("# the nightly export\nfrom = \""+f.from+"\"\npattern = \"backup-*.tar.age\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeBackup(t, f.from, "backup-20261107T030000Z.tar.age", "yesterday's encrypted bytes")
	writeBackup(t, f.from, "backup-20261108T030000Z.tar.age", "tonight's encrypted bytes, a little longer")
	old := time.Now().Add(-24 * time.Hour)
	os.Chtimes(filepath.Join(f.from, "backup-20261107T030000Z.tar.age"), old, old)
	if err := markDrive(f.drive, time.Now()); err != nil {
		t.Fatal(err)
	}
	writeBackup(t, filepath.Join(f.drive, usbFolder), "backup-20261101T030000Z.tar.age", "last week's copy")
	f.others = map[string]string{
		"photos/cat.jpg":                  "a cat",
		"notes.txt":                       "my notes",
		"backup-20260101T000000Z.tar.age": "a file of the person's own beside lmice's folder, matching the pattern",
		usbFolder + "/mine.txt":           "the person's own file inside lmice's folder",
	}
	for name, content := range f.others {
		if err := os.WriteFile(filepath.Join(f.drive, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	free := usbFree
	usbFree = func(string) (int64, error) { return 1 << 40, nil }
	t.Cleanup(func() { usbFree = free })
	fakeKitSources(t, f.home, root)
	return f
}

func (f usbFixture) othersUntouched(t *testing.T) {
	t.Helper()
	for name, want := range f.others {
		got, err := os.ReadFile(filepath.Join(f.drive, name))
		if err != nil || string(got) != want {
			t.Errorf("%s was touched: %q %v", name, got, err)
		}
	}
}

func (f usbFixture) lmiceFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.drive, usbFolder))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// The copy: the newest backup and its checksum go into lmice's folder, are
// checked there, and only then does the older copy go; nothing else on the
// drive is read or changed, and the copy is recorded.
func TestUSBCopyReplacesTheOlderCopyOnceTheNewOneIsChecked(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	var out bytes.Buffer
	if err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--drive", f.drive}}, &out); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.lmiceFiles(t), " ")
	if want := "README.txt RESTORE.sh backup-20261108T030000Z.tar.age backup-20261108T030000Z.tar.age.sha256 lmice-drive.txt mine.txt restore-kit"; got != want {
		t.Fatalf("lmice's folder holds %q, want %q\n%s", got, want, out.String())
	}
	copy, _ := os.ReadFile(filepath.Join(f.drive, usbFolder, "backup-20261108T030000Z.tar.age"))
	if string(copy) != "tonight's encrypted bytes, a little longer" {
		t.Fatalf("the copy holds %q", copy)
	}
	f.othersUntouched(t)
	if !strings.Contains(out.String(), "matches its checksum; removed the older copy: backup-20261101T030000Z.tar.age, backup-20261101T030000Z.tar.age.sha256") {
		t.Errorf("the answer:\n%s", out.String())
	}
	state := loadUSBState(f.home)
	if state.Last == nil || state.Last.File != "backup-20261108T030000Z.tar.age" || state.Last.Drive != f.drive || !state.Last.Copied {
		t.Fatalf("the record: %+v", state.Last)
	}
	// Again: it is on the drive, read back and checked, nothing copied.
	out.Reset()
	if err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--drive", f.drive}}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "it is on the drive already") || loadUSBState(f.home).Last.Copied || !strings.Contains(out.String(), "the restore kit on the drive is up to date") {
		t.Errorf("a second run:\n%s", out.String())
	}
	f.othersUntouched(t)
}

// The device data backups this machine holds go beside the nightly
// backup: the newest of each device, checked on the drive, and that
// device's older copy there goes only then. (They once lived only on the
// machine that made them.)
func TestUSBCopiesTheNewestDeviceDataToo(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	src := filepath.Join(f.home, dataBackupDir, "box")
	mkdir(t, src)
	writeBackup(t, src, "box-20261101-120000-home.tar.gz.age", "older")
	writeBackup(t, src, "box-20261206-120000-home.tar.gz.age", "newest home")
	writeBackup(t, src, "box-20261206-120000-root.tar.gz.age", "newest root")
	onDrive := filepath.Join(f.drive, usbFolder, usbDeviceDataDir, "box")
	mkdir(t, onDrive)
	writeBackup(t, onDrive, "box-20261101-120000-home.tar.gz.age", "older")
	var out bytes.Buffer
	if err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--drive", f.drive}}, &out); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(onDrive)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if got, want := strings.Join(names, " "), "box-20261206-120000-home.tar.gz.age box-20261206-120000-home.tar.gz.age.sha256 box-20261206-120000-root.tar.gz.age box-20261206-120000-root.tar.gz.age.sha256"; got != want {
		t.Fatalf("the drive's device data: %q, want %q\n%s", got, want, out.String())
	}
	if got, _ := os.ReadFile(filepath.Join(onDrive, "box-20261206-120000-root.tar.gz.age")); string(got) != "newest root" {
		t.Errorf("the copy holds %q", got)
	}
	if !strings.Contains(out.String(), "the newest data backup of box is on the drive too") {
		t.Errorf("the answer:\n%s", out.String())
	}
	f.othersUntouched(t)
}

func TestUSBDeviceDataChecksExistingCopyBeforeRemovingOlder(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	src := filepath.Join(f.home, dataBackupDir, "box")
	dst := filepath.Join(f.drive, usbFolder, usbDeviceDataDir, "box")
	mkdir(t, src)
	mkdir(t, dst)
	old := "box-20261101-120000-home.tar.gz.age"
	newest := "box-20261206-120000-home.tar.gz.age"
	writeBackup(t, src, newest, "good")
	writeBackup(t, dst, newest, "good")
	writeBackup(t, dst, old, "older")
	if err := os.WriteFile(filepath.Join(dst, newest), []byte("bad"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, newest), []byte("bad source"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := usbDeviceData(f.home, filepath.Join(f.drive, usbFolder)); err == nil {
		t.Fatal("accepted corrupt copies")
	}
	if got, err := os.ReadFile(filepath.Join(dst, old)); err != nil || string(got) != "older" {
		t.Fatalf("older copy lost: %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(src, newest), []byte("good"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := usbDeviceData(f.home, filepath.Join(f.drive, usbFolder)); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, newest)); err != nil || string(got) != "good" {
		t.Fatalf("newest copy: %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dst, old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("older copy remains after verified replacement: %v", err)
	}
}

// -n says what it would do and changes nothing.
func TestUSBDryRunChangesNothing(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	var out bytes.Buffer
	err := runBackups(cli.Options{DryRun: true, Rest: []string{"usb", "--drive", f.drive}}, &out)
	if !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("got %v", err)
	}
	if got := strings.Join(f.lmiceFiles(t), " "); got != "backup-20261101T030000Z.tar.age backup-20261101T030000Z.tar.age.sha256 lmice-drive.txt mine.txt" {
		t.Fatalf("a dry run changed the drive: %s", got)
	}
	for _, want := range []string{"backup: backup-20261108T030000Z.tar.age", "copy it and its .sha256 into lmice-backup/", "then remove the older copy"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the plan lacks %q:\n%s", want, out.String())
		}
	}
	if loadUSBState(f.home).Last != nil {
		t.Error("a dry run recorded a copy")
	}
}

// A drive without the room for the new copy next to the old one: it says
// how much is needed and touches nothing.
func TestUSBRefusesADriveWithoutRoom(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	usbFree = func(string) (int64, error) { return 10, nil }
	err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--drive", f.drive}}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not enough room on the drive") || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "make 1.0 MB more room") {
		t.Fatalf("got %v", err)
	}
	if got := strings.Join(f.lmiceFiles(t), " "); got != "backup-20261101T030000Z.tar.age backup-20261101T030000Z.tar.age.sha256 lmice-drive.txt mine.txt" {
		t.Fatalf("a refused copy changed the drive: %s", got)
	}
	f.othersUntouched(t)
}

// A copy that does not match its checksum is removed and the older copy
// kept.
func TestUSBKeepsTheOlderCopyWhenTheNewOneDoesNotMatch(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	bad := strings.Repeat("0", 64) + "  backup-20261108T030000Z.tar.age\n"
	if err := os.WriteFile(filepath.Join(f.from, "backup-20261108T030000Z.tar.age.sha256"), []byte(bad), 0o640); err != nil {
		t.Fatal(err)
	}
	err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--drive", f.drive}}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "does not match its checksum") || !strings.Contains(err.Error(), "the older copy is kept") {
		t.Fatalf("got %v", err)
	}
	if got := strings.Join(f.lmiceFiles(t), " "); got != "backup-20261101T030000Z.tar.age backup-20261101T030000Z.tar.age.sha256 lmice-drive.txt mine.txt" {
		t.Fatalf("after a bad copy the folder holds %s", got)
	}
	f.othersUntouched(t)
	if loadUSBState(f.home).Last != nil {
		t.Error("a bad copy was recorded")
	}
}

// What an earlier copy did not finish is removed first, and its room
// counts.
func TestUSBRemovesAnUnfinishedCopyFirst(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	leftover := filepath.Join(f.drive, usbFolder, ".backup-20261108T030000Z.tar.age.part")
	if err := os.WriteFile(leftover, bytes.Repeat([]byte("x"), 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	usbFree = func(string) (int64, error) { return 100, nil }
	b, err := newestBackup(usbSettings{From: f.from, Pattern: "backup-*.tar.age"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := planUSB(usbSettings{From: f.from, Pattern: "backup-*.tar.age"}, f.drive, b)
	if err != nil {
		t.Fatalf("the leftover's room was not counted: %v", err)
	}
	if strings.Join(p.Leftovers, " ") != ".backup-20261108T030000Z.tar.age.part" {
		t.Fatalf("leftovers %v", p.Leftovers)
	}
	if err := doUSB(&p, usbSettings{From: f.from, Pattern: "backup-*.tar.age"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leftover); !errors.Is(err, os.ErrNotExist) {
		t.Error("the leftover is still there")
	}
	f.othersUntouched(t)
}

// No marked drive, several, a folder that is not marked: each refusal says
// what to do.
func TestUSBFindsOnlyAMarkedDrive(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	if _, err := findUSBDrive("", nil); err == nil || !strings.Contains(err.Error(), "no marked USB drive is mounted") || !strings.Contains(err.Error(), "lmice backups usb mark /media/") {
		t.Fatalf("no drive: %v", err)
	}
	unmarked := []usbMount{{Path: "/media/u/KINGSTON", Device: "/dev/sdb1", FSType: "exfat"}, {Path: "/run/user/1000/gvfs", Device: "gvfsd-fuse", FSType: "fuse"}, {Path: "/", Device: "/dev/sda2", FSType: "ext4"}}
	if _, err := findUSBDrive("", unmarked); err == nil || !strings.Contains(err.Error(), "plugged in but not marked: /media/u/KINGSTON (lmice backups usb mark /media/u/KINGSTON)") {
		t.Fatalf("an unmarked drive: %v", err)
	}
	if _, err := findUSBDrive(filepath.Join(f.drive, "photos"), nil); err == nil || !strings.Contains(err.Error(), "is not marked for lmice") {
		t.Fatalf("a folder that is not marked: %v", err)
	}
	places := usbPlaces
	usbPlaces = append([]string{filepath.Dir(filepath.Dir(f.drive)) + "/"}, places...)
	t.Cleanup(func() { usbPlaces = places })
	second := filepath.Join(filepath.Dir(f.drive), "OTHER")
	os.MkdirAll(second, 0o755)
	if err := markDrive(second, time.Now()); err != nil {
		t.Fatal(err)
	}
	two := []usbMount{{Path: f.drive, Device: "/dev/sdb1"}, {Path: second, Device: "/dev/sdc1"}}
	if _, err := findUSBDrive("", two); err == nil || !strings.Contains(err.Error(), "name one with --drive PATH") {
		t.Fatalf("two drives: %v", err)
	}
	if got, err := findUSBDrive("", two[:1]); err != nil || got != f.drive {
		t.Fatalf("one drive: %q %v", got, err)
	}
}

// The automatic copy: quiet when the drive is not in, copies when it is,
// and leaves a copy that is there already alone.
func TestUSBAutomaticCopy(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	info := filepath.Join(t.TempDir(), "mountinfo")
	path := mountinfoPath
	mountinfoPath = info
	t.Cleanup(func() { mountinfoPath = path })
	os.WriteFile(info, []byte("26 1 8:2 / / rw - ext4 /dev/sda2 rw\n"), 0o600)
	saveUSBState(f.home, usbState{Mount: f.drive})
	var out bytes.Buffer
	if err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--auto"}}, &out); err != nil || !strings.Contains(out.String(), "mounted at "+f.drive+": nothing to do") {
		t.Fatalf("drive out: %v %s", err, out.String())
	}
	os.WriteFile(info, []byte("26 1 8:2 / / rw - ext4 /dev/sda2 rw\n90 26 8:17 / "+f.drive+" rw,nosuid - exfat /dev/sdb1 rw\n"), 0o600)
	out.Reset()
	desktopNotified = nil
	if err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--auto"}}, &out); err != nil || loadUSBState(f.home).Last == nil {
		t.Fatalf("drive in: %v %s", err, out.String())
	}
	if len(desktopNotified) != 1 || desktopNotified[0] != "lmice: the backup is on the USB drive" {
		t.Fatalf("the automatic copy says it is done on the desktop (silenced in tests): %q", desktopNotified)
	}
	out.Reset()
	if err := runBackups(cli.Options{DryRun: true, Rest: []string{"usb", "--auto"}}, &out); !errors.Is(err, cli.ErrPlanned) {
		t.Fatalf("plan on current drive: %v %s", err, out.String())
	}
	out.Reset()
	if err := runBackups(cli.Options{Yes: true, Rest: []string{"usb", "--auto"}}, &out); err != nil || !strings.Contains(out.String(), "is on the drive at "+f.drive+" already") {
		t.Fatalf("again: %v %s", err, out.String())
	}
	f.othersUntouched(t)
}

// Marking: a folder with a note on a drive that holds other files, which
// stay as they are; a place that is not a drive, or a folder of that name
// lmice did not make, is refused.
func TestUSBMarkAddsOnlyItsFolder(t *testing.T) {
	needsPOSIXShell(t)
	root := t.TempDir()
	setTestHome(t, filepath.Join(root, "home"))
	drive := filepath.Join(root, "STICK")
	os.MkdirAll(filepath.Join(drive, "music"), 0o755)
	os.WriteFile(filepath.Join(drive, "music", "song.mp3"), []byte("la"), 0o644)
	if err := markDrive(drive, time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	note, _ := os.ReadFile(filepath.Join(drive, usbFolder, usbMarker))
	for _, want := range []string{"lmice reads and writes only this folder", "needs no encryption of its own", "marked: 2026-11-08T20:00:00Z"} {
		if !strings.Contains(string(note), want) {
			t.Errorf("the note lacks %q:\n%s", want, note)
		}
	}
	if song, _ := os.ReadFile(filepath.Join(drive, "music", "song.mp3")); string(song) != "la" {
		t.Error("marking touched the drive's files")
	}
	if !usbMarked(drive) {
		t.Error("not marked")
	}
	info := filepath.Join(root, "mountinfo")
	path := mountinfoPath
	mountinfoPath = info
	t.Cleanup(func() { mountinfoPath = path })
	os.WriteFile(info, []byte("26 1 8:2 / / rw - ext4 /dev/sda2 rw\n90 26 8:17 / /media/u/OTHER rw - vfat /dev/sdb1 rw\n"), 0o600)
	err := runBackups(cli.Options{DryRun: true, Rest: []string{"usb", "mark", drive}}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "is not where a drive is mounted") || !strings.Contains(err.Error(), "plugged in now: /media/u/OTHER") {
		t.Fatalf("not a drive: %v", err)
	}
	places := usbPlaces
	usbPlaces = append([]string{root + "/"}, places...)
	t.Cleanup(func() { usbPlaces = places })
	foreign := filepath.Join(root, "FOREIGN")
	os.MkdirAll(filepath.Join(foreign, usbFolder), 0o755)
	os.WriteFile(info, []byte("90 26 8:17 / "+foreign+" rw - vfat /dev/sdb1 rw\n"), 0o600)
	err = runBackups(cli.Options{DryRun: true, Rest: []string{"usb", "mark", foreign}}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "that lmice did not make") {
		t.Fatalf("a folder lmice did not make: %v", err)
	}
	fresh := filepath.Join(root, "FRESH")
	os.MkdirAll(fresh, 0o755)
	os.WriteFile(info, []byte("90 26 8:17 / "+fresh+" rw - exfat /dev/sdb1 rw\n"), 0o600)
	err = runBackups(cli.Options{DryRun: true, Rest: []string{"usb", "mark", fresh}}, &bytes.Buffer{})
	if !errors.Is(err, cli.ErrPlanned) || usbMarked(fresh) {
		t.Fatalf("a dry run of mark: %v, marked %v", err, usbMarked(fresh))
	}
	// A drive marked before: -n plans the automatic copy and records nothing.
	os.WriteFile(info, []byte("90 26 8:17 / "+drive+" rw - exfat /dev/sdb1 rw\n"), 0o600)
	var out bytes.Buffer
	err = runBackups(cli.Options{DryRun: true, Rest: []string{"usb", "mark", drive}}, &out)
	if !errors.Is(err, cli.ErrPlanned) || !strings.Contains(out.String(), "is marked already") || loadUSBState(os.Getenv("HOME")).Mount != "" {
		t.Fatalf("a dry run of mark on a marked drive: %v %s", err, out.String())
	}
}

// The reminder: none while nothing is set up, "Copy the backup to the USB
// drive" when no copy was made or the last is older than 14 days, with the
// Backups page and the command.
func TestUSBReminder(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	now := time.Now()
	st := usbStatus(f.home, now)
	if st.State != "never" || len(st.Reminders) != 1 {
		t.Fatalf("never copied: %+v", st)
	}
	// No drive marked here yet: not "the marked drive is not mounted".
	if !strings.Contains(st.Detail, "no drive is marked yet") || strings.Contains(st.Detail, "the marked drive") {
		t.Fatalf("no drive marked: %q", st.Detail)
	}
	r := st.Reminders[0]
	if r.Title != "Copy the backup to the USB drive" || r.Page != "backups" || !strings.Contains(r.Fix, "Copy to USB now…") || !strings.Contains(r.Fix, "lmice backups usb -y") || !strings.Contains(r.Detail, "was ever made") {
		t.Fatalf("the reminder: %+v", r)
	}
	saveUSBState(f.home, usbState{Mount: f.drive, Last: &usbLast{At: now.Add(-20 * 24 * time.Hour).UTC().Format(time.RFC3339), File: "backup-x.tar.age", Drive: f.drive}})
	if st = usbStatus(f.home, now); st.State != "due" || len(st.Reminders) != 1 || !strings.Contains(st.Reminders[0].Detail, "20 day(s) ago") || !strings.Contains(st.Detail, "the marked drive is not mounted") {
		t.Fatalf("20 days: %+v", st)
	}
	saveUSBState(f.home, usbState{Mount: f.drive, Last: &usbLast{At: now.Add(-2 * 24 * time.Hour).UTC().Format(time.RFC3339), File: "backup-x.tar.age", Drive: f.drive}})
	if st = usbStatus(f.home, now); st.State != "ok" || len(st.Reminders) != 0 {
		t.Fatalf("2 days: %+v", st)
	}
	os.Remove(usbSettingsPath(f.home))
	if st = usbStatus(f.home, now); st.SetUp || st.State != "not-set-up" || len(st.Reminders) != 0 {
		t.Fatalf("not set up: %+v", st)
	}
}

// writeReceipt leaves the receipt another machine's pull writes here.
func writeReceipt(t *testing.T, home, stamp, body string) {
	t.Helper()
	dir := offsiteReceipts(home)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "linuxmice-offdevice-transfer-"+stamp+".receipt.toml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Copies elsewhere: another machine's pull leaves a receipt here, so its
// copy and its age show even while that machine is off; one reminder when
// no copy off this machine (that machine's or the drive's) is newer than a
// week, in the drive's reminder's place, naming both ways to a new one.
func TestOffsiteCopies(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	receipt := func(file, to, at string, verified bool) string {
		return fmt.Sprintf("archive = %q\ncopied_to = %q\nverified_sha256 = %t\ncopied_at = %q\n", file, to, verified, at)
	}
	writeReceipt(t, f.home, "20261116T115714Z", receipt("backup-20261116T030000Z.tar.age", "laptop:/home/u/Backups/server", "20261116T115714Z", true))
	writeReceipt(t, f.home, "20261115T115714Z", receipt("backup-20261115T030000Z.tar.age", "laptop:/home/u/Backups/server", "20261115T115714Z", true))
	writeReceipt(t, f.home, "20261119T120000Z", receipt("backup-20261119T030000Z.tar.age", "spare:/srv/copies", "20261119T120000Z", false))
	writeReceipt(t, f.home, "garbled", "archive = \n")
	os.WriteFile(filepath.Join(offsiteReceipts(f.home), "notes.txt"), []byte("not a receipt"), 0o644)

	st := usbStatus(f.home, now)
	if len(st.Elsewhere) != 1 || st.Elsewhere[0].Device != "laptop" || st.Elsewhere[0].File != "backup-20261116T030000Z.tar.age" || st.Elsewhere[0].Path != "/home/u/Backups/server" || st.Elsewhere[0].At != "2026-11-16T11:57:14Z" {
		t.Fatalf("the newest checked copy per machine: %+v", st.Elsewhere)
	}
	if !strings.Contains(st.Detail, "laptop's copy: 4 day(s) ago") {
		t.Fatalf("its age in the detail: %q", st.Detail)
	}
	// Fresh elsewhere, never on the drive: the drive's own reminder only.
	if len(st.Reminders) != 1 || st.Reminders[0].Code != "usb-copy" {
		t.Fatalf("a fresh copy elsewhere: %+v", st.Reminders)
	}

	// Ten days on, and never on the drive: one reminder, with both ways.
	later := now.Add(6 * 24 * time.Hour)
	st = usbStatus(f.home, later)
	if len(st.Reminders) != 1 {
		t.Fatalf("one reminder: %+v", st.Reminders)
	}
	r := st.Reminders[0]
	if r.Code != "offsite-old" || r.Page != "backups" || !strings.Contains(r.Title, "newer than 7 days") || !strings.Contains(r.Detail, "laptop's copy (backup-20261116T030000Z.tar.age) was made 10 day(s) ago") || !strings.Contains(r.Detail, "none was ever made on a USB drive") || !strings.Contains(r.Fix, "lmice backups usb -y") || !strings.Contains(r.Fix, "turn laptop on") {
		t.Fatalf("the reminder: %+v", r)
	}

	// A recent copy on the drive is a copy off this machine too.
	saveUSBState(f.home, usbState{Mount: f.drive, Last: &usbLast{At: later.Add(-2 * 24 * time.Hour).Format(time.RFC3339), File: "backup-x.tar.age", Drive: f.drive}})
	if st = usbStatus(f.home, later); len(st.Reminders) != 0 {
		t.Fatalf("a 2-day-old drive copy: %+v", st.Reminders)
	}
	// Both old: one reminder, naming the drive's age too.
	saveUSBState(f.home, usbState{Mount: f.drive, Last: &usbLast{At: later.Add(-9 * 24 * time.Hour).Format(time.RFC3339), File: "backup-x.tar.age", Drive: f.drive}})
	if st = usbStatus(f.home, later); len(st.Reminders) != 1 || st.Reminders[0].Code != "offsite-old" || !strings.Contains(st.Reminders[0].Detail, "the USB drive's (backup-x.tar.age) 9 day(s) ago") {
		t.Fatalf("both old: %+v", st.Reminders)
	}
}

// The settings: from and pattern, nothing else.
func TestUSBSettings(t *testing.T) {
	needsPOSIXShell(t)
	s, err := parseUSBSettings("from = \"~/outgoing\"\npattern = \"nightly-*.tar.age\"\n", "/home/u")
	if err != nil || s.From != "/home/u/outgoing" || s.Pattern != "nightly-*.tar.age" {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []string{
		"from = \"/\"\npattern = \"x-*\"\n",
		"from = \"relative\"\npattern = \"x-*\"\n",
		"from = \"/x\"\npattern = \"../x\"\n",
		"from = \"/x\"\npattern = \"x-*.sha256\"\n",
		"from = \"/x\"\npattern = \"x-*\"\nto = \"/media\"\n",
		"[usb]\nfrom = \"/x\"\n",
	} {
		if _, err := parseUSBSettings(bad, "/home/u"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := parseSum([]byte(strings.Repeat("a", 64)+"  other.tar.age\n"), "this.tar.age"); err == nil {
		t.Error("a checksum of another file was accepted")
	}
}

// The mounts as the kernel lists them, a space in a name included; only a
// block device in a drive's place counts as a drive.
func TestUSBReadsTheMounts(t *testing.T) {
	mounts := parseMountinfo("26 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n90 26 8:17 / /media/u/MY\\040STICK rw,nosuid shared:50 - exfat /dev/sdb1 rw\n91 26 0:50 / /run/user/1000/gvfs rw - fuse.gvfsd-fuse gvfsd-fuse rw\n92 26 0:51 / /media/u/net rw - cifs //nas/share rw\n")
	drives := driveMounts(mounts)
	if len(mounts) != 4 || len(drives) != 1 || drives[0].Path != "/media/u/MY STICK" || drives[0].Device != "/dev/sdb1" || drives[0].FSType != "exfat" {
		t.Fatalf("%+v\n%+v", mounts, drives)
	}
}

// The automatic copy's units: the service the drive's mount starts (its
// unit named as systemd names it), a daily timer, a sandbox that may write
// only the drive's lmice folder and lmice's records.
func TestUSBAutomaticCopyUnits(t *testing.T) {
	needsPOSIXShell(t)
	j := usbJobFor("/home/u", "/media/u/MY-STICK")
	if err := j.check(); err != nil {
		t.Fatal(err)
	}
	units := j.units("%h/.local/bin/lmice-go")
	service, timer := units["lmice-backup-usb.service"], units["lmice-backup-usb.timer"]
	for _, want := range []string{
		"After=media-u-MY\\x2dSTICK.mount\n",
		"RestrictAddressFamilies=AF_UNIX\n",
		"ExecStartPre=" + unitLmiceGo("/home/u") + " backups usb auto mount --yes\n",
		"ExecStart=%h/.local/bin/lmice-go backups usb --auto --yes\n",
		// strict leaves /home to ProtectHome: both, so the only writable
		// places are the two below (checked under systemd-run).
		"ProtectSystem=strict\nProtectHome=read-only\n",
		"ReadWritePaths=\"-/media/u/MY-STICK/lmice-backup\" \"-%h/.local/state/linuxmice\"\n",
		"\n[Install]\nWantedBy=media-u-MY\\x2dSTICK.mount\n",
	} {
		if !strings.Contains(service, want) {
			t.Errorf("the service lacks %q:\n%s", want, service)
		}
	}
	if !strings.Contains(timer, "OnCalendar=*-*-* 05:30\n") || !strings.Contains(timer, "Persistent=true\n") {
		t.Errorf("the timer:\n%s", timer)
	}
	// A mount alone is a job too; a mount a unit file cannot name is not.
	if len((job{Name: "x", Does: "d", When: "w", Args: []string{"x"}, Mount: "/media/u/X"}).units("p")) != 1 {
		t.Error("a mount-only job wrote a timer")
	}
	for _, bad := range []string{"/media/u/50%", "relative", "/media/u/a\"b", "/media/u/x/../y"} {
		if (job{Name: "x", Does: "d", When: "w", Args: []string{"x"}, Mount: bad}).check() == nil {
			t.Errorf("accepted the mount %q", bad)
		}
	}
	if (job{Name: "x", Does: "d", When: "w", Args: []string{"x"}}).check() == nil {
		t.Error("a job with no timer and no mount was accepted")
	}
}

// mountUnit names a mount as systemd-escape does.
func TestMountUnitIsSystemdsName(t *testing.T) {
	needsPOSIXShell(t)
	cases := map[string]string{
		"/media/u/LMICE-BACKUP":  `media-u-LMICE\x2dBACKUP.mount`,
		"/media/u/.x/a-b c/é%":   `media-u-.x-a\x2db\x20c-\xc3\xa9\x25.mount`,
		"/":                      "-.mount",
		"/run/media/u/0123-4567": `run-media-u-0123\x2d4567.mount`,
	}
	for path, want := range cases {
		if got := mountUnit(path); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
		if escape, err := exec.LookPath("systemd-escape"); err == nil {
			out, err := exec.Command(escape, "--path", "--suffix=mount", path).Output()
			if err == nil && strings.TrimSpace(string(out)) != want {
				t.Errorf("systemd-escape says %s for %s", out, path)
			}
		}
	}
}

func TestOffsiteArchiveFreshness(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	receipt := func(file, at string) string {
		return fmt.Sprintf("archive = %q\ncopied_to = %q\nverified_sha256 = true\ncopied_at = %q\n", file, "laptop:/copies", at)
	}
	writeReceipt(t, f.home, "1", receipt("backup-20261118T030000Z.tar.age", "20261118T120000Z"))
	writeReceipt(t, f.home, "2", receipt("backup-20261101T030000Z.tar.age", "20261120T110000Z"))
	writeReceipt(t, f.home, "3", receipt("backup-20261121T030000Z.tar.age", "20261120T110000Z"))
	writeReceipt(t, f.home, "4", receipt("backup-20261119T030000Z.tar.age", "20261121T110000Z"))
	st := usbStatus(f.home, now)
	if len(st.Elsewhere) != 1 || st.Elsewhere[0].File != "backup-20261118T030000Z.tar.age" || !offsiteFresh(st) {
		t.Fatalf("newest valid archive must win over newer transfers: %+v", st.Elsewhere)
	}
	later := now.Add(10 * 24 * time.Hour)
	saveUSBState(f.home, usbState{Mount: f.drive, Last: &usbLast{At: later.Add(-time.Hour).Format(time.RFC3339), File: "backup-20261101T030000Z.tar.age", Drive: f.drive}})
	st = usbStatus(f.home, later)
	if offsiteFresh(st) || len(st.Reminders) != 1 || st.Reminders[0].Code != "offsite-old" {
		t.Fatalf("recent check of an old archive is not fresh: %+v", st)
	}
	saveUSBState(f.home, usbState{Mount: f.drive, Last: &usbLast{At: later.Add(time.Hour).Format(time.RFC3339), File: "backup-x.tar.age", Drive: f.drive}})
	st = usbStatus(f.home, later)
	if offsiteFresh(st) || st.State != "due" {
		t.Fatalf("future USB check is not fresh: %+v", st)
	}
}

func TestBackupReceiptDates(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		file  string
		age   int64
		valid bool
	}{
		{"backup-20261118T120000Z.tar.age", 2 * 86400, true},
		{"legacy.tar.age", 3600, true},
		{"backup-20261120T113000Z.tar.age", 0, false},
		{"backup-20261340T000000Z.tar.age", 0, false},
		{"", 0, false},
	} {
		got, ok := archiveAge(tc.file, now.Add(-time.Hour), now)
		if got != tc.age || ok != tc.valid {
			t.Errorf("%s: got (%d, %t), want (%d, %t)", tc.file, got, ok, tc.age, tc.valid)
		}
	}
}

func TestUSBRegisteredDrive(t *testing.T) {
	needsPOSIXShell(t)
	f := newUSBFixture(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	for name, body := range map[string]string{
		"lsblk":     `echo "{\"blockdevices\":[$DISKS]}"`,
		"udisksctl": `echo "$@" > "$HOME/mounted"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	const disk = `{"path":"/dev/sdx1","uuid":"abc","hotplug":true}`
	t.Setenv("DISKS", disk)
	state := usbState{Mount: f.drive, UUID: registeredUUID("/dev/sdx1")}
	if state.UUID != "abc" {
		t.Fatal(state)
	}
	if err := saveUSBState(f.home, state); err != nil {
		t.Fatal(err)
	}
	if st := usbStatus(f.home, time.Now()); st.UnmountedDevice != "/dev/sdx1" || !strings.Contains(st.Detail, "connected but not mounted") {
		t.Fatal(st.Detail)
	}
	var out bytes.Buffer
	mount := func(dry bool) error {
		return runBackups(cli.Options{Rest: []string{"usb", "auto", "mount"}, Yes: !dry, DryRun: dry}, &out)
	}
	if err := mount(true); !errors.Is(err, cli.ErrPlanned) {
		t.Fatal(err)
	}
	if err := runBackups(cli.Options{Rest: []string{"usb"}, DryRun: true}, &out); err == nil || !strings.Contains(err.Error(), "connected but not mounted") {
		t.Fatalf("unmounted preview: %v", err)
	}
	t.Setenv("DISKS", "")
	if err := mount(false); err != nil {
		t.Fatal(err)
	}
	if st := usbStatus(f.home, time.Now()); !strings.Contains(st.Detail, "disconnected") {
		t.Fatal(st.Detail)
	}
	for _, bad := range []string{disk + "," + disk, strings.Replace(disk, "true", "false", 1)} {
		t.Setenv("DISKS", bad)
		if err := mount(false); err == nil {
			t.Fatal("unsafe device accepted")
		}
	}
	t.Setenv("DISKS", disk)
	called := filepath.Join(f.home, "mounted")
	if _, err := os.Stat(called); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected mount")
	}
	if err := mount(false); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(called); err != nil || string(b) != "mount --no-user-interaction -b /dev/sdx1\n" {
		t.Fatalf("mount: %s %v", b, err)
	}
	auto := func() error { return runBackups(cli.Options{Rest: []string{"usb", "--auto"}, Yes: true}, &out) }
	if err := auto(); err == nil {
		t.Fatal("wrote to bare directory")
	}
	mounted := func(device string) {
		if err := os.WriteFile(mountinfoPath, []byte("90 26 8:17 / "+f.drive+" rw - exfat "+device+" rw\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	mounted("/dev/sdy1")
	if err := auto(); err == nil {
		t.Fatal("accepted a different drive")
	}
	mounted("/dev/sdx1")
	if err := os.Remove(filepath.Join(f.drive, usbFolder, usbMarker)); err != nil {
		t.Fatal(err)
	}
	if err := auto(); err == nil {
		t.Fatal("ignored missing marker")
	}
	if err := os.WriteFile(filepath.Join(f.drive, usbFolder, usbMarker), []byte("marked"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := auto(); err != nil || loadUSBState(f.home).Last == nil {
		t.Fatalf("registered copy: %v", err)
	}
	if err := os.WriteFile(mountinfoPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MOUNTS", mountinfoPath)
	t.Setenv("TARGET", f.drive)
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(`#!/bin/sh
case "$2" in
is-enabled) echo enabled;;
start) echo "90 26 8:17 / $TARGET rw - exfat /dev/sdx1 rw" > "$MOUNTS";;
*) exit 1;;
esac
`), 0755); err != nil {
		t.Fatal(err)
	}
	if err := runBackups(cli.Options{Rest: []string{"usb"}, Yes: true}, &out); err != nil {
		t.Fatal(err)
	}
	f.othersUntouched(t)
}
