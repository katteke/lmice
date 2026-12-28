package main

// lmice backups usb: the off-device copy of the nightly backup on a USB
// drive plugged into this machine (a USB drive, not a paid storage box),
// one copy only (one backup that takes the latest every day,
// not a pile of copies). It extends `lmice backups`, which
// pulls copies from other machines (crates/lmice backups.rs): that command
// lists this one's state beside its pulls, and hands `backups usb` to here.
//
// A drive is marked once by a folder on it, lmice-backup/, with a note
// inside (lmice-drive.txt); everything lmice does on the drive stays inside
// that folder, so the drive can hold anything else (a drive may be shared
// with other files). A folder, not a
// file system label: a label needs root and a tool per file system, may
// mean unmounting, and claims the whole drive. The backup is encrypted
// before it is written, so the drive needs no encryption of its own; lmice
// copies and checksums the file and never opens it.
//
// A copy: the newest file in `from` matching `pattern`, and its .sha256
// (~/.config/linuxmice/backups-usb.toml), goes into lmice-backup/ under a
// temporary name, is read back from the drive (its pages dropped from the
// cache first) and checked against the checksum, then takes its name; only
// then does the drive's older copy go. The drive must hold the new copy next
// to the old one until then; when it cannot, nothing is touched.
//
// Beside it go the device data backups this machine holds (lmice space
// data save's, ~/Backups/device-data/DEVICE): the newest of each device,
// into lmice-backup/device-data/DEVICE/, each file checked on the drive
// before that device's older ones there go (usbDeviceData).
//
// Marking also turns on the automatic copy (jobs.go): a user service the
// drive's mount starts, systemd's own way, and a daily timer for a drive
// that stays in; both run `lmice backups usb --auto`, which copies only to
// the drive at the place it was marked and says so on the desktop.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	usbSchema = "linuxmice.backups-usb.v1"
	// usbFolder is lmice's folder on the drive, and usbMarker the note in
	// it that marks the drive.
	usbFolder = "lmice-backup"
	usbMarker = "lmice-drive.txt"
	// usbJob is the automatic copy's job (lmice-backup-usb.service, .timer),
	// and usbSwitch the command that switches it.
	usbJob    = "backup-usb"
	usbSwitch = "lmice backups usb auto"
	// usbRemindAfter: Attention's reminder while the last copy is older.
	usbRemindAfter = 14 * 24 * time.Hour
	// usbMargin is room kept free beyond the copy and its checksum.
	usbMargin = 1 << 20
)

// usbPlaces are where drives are mounted: the desktop's automount
// (/media/USER, /run/media/USER) and the usual place by hand (/mnt).
var usbPlaces = []string{"/media/", "/run/media/", "/mnt/"}

// mountinfoPath is where the mounts are read; usbFree and dropCache are
// the platform's (backupsusb_linux.go); tests replace them.
var (
	mountinfoPath = "/proc/self/mountinfo"
	usbFree       = freeBytes
)

type usbSettings struct {
	Path    string
	From    string
	Pattern string
}

// usbBackup is the newest backup to copy.
type usbBackup struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	Made  string `json:"made"`
	// Sum is the SHA-256 its .sha256 names.
	Sum string `json:"sha256"`
	// sumText is the .sha256 file as it is, copied beside it.
	sumText []byte
}

// usbLast is the last copy that was made, or found and checked.
type usbLast struct {
	At    string `json:"at"`
	File  string `json:"file"`
	Bytes int64  `json:"bytes"`
	Drive string `json:"drive"`
	// Copied is false when the backup was on the drive already and was
	// only checked again.
	Copied bool `json:"copied"`
}

// usbState is kept in ~/.local/state/linuxmice/backups-usb.json, beside
// backup-verify.json.
type usbState struct {
	// Mount is where the marked drive was mounted when it was marked: the
	// automatic copy watches that place.
	Mount  string   `json:"mount,omitempty"`
	UUID   string   `json:"uuid,omitempty"`
	Marked string   `json:"marked,omitempty"`
	Last   *usbLast `json:"last,omitempty"`
}

type usbMount struct {
	Path   string `json:"path"`
	Device string `json:"device"`
	FSType string `json:"fstype"`
}

// USBCopy is a copy's plan and, after it, what was done.
type USBCopy struct {
	Schema string    `json:"schema_version"`
	Device string    `json:"device"`
	Drive  string    `json:"drive"`
	Folder string    `json:"folder"`
	Backup usbBackup `json:"backup"`
	// OnDrive: the backup is on the drive already, only checked again.
	OnDrive bool `json:"on_drive"`
	// Remove are the older copies, removed once the new one is checked;
	// Leftovers a copy an earlier run did not finish, removed first.
	Remove    []string `json:"remove"`
	Leftovers []string `json:"leftovers"`
	NeedBytes int64    `json:"need_bytes"`
	FreeBytes int64    `json:"free_bytes"`
	Done      bool     `json:"done"`
	Checked   bool     `json:"checked"`
	Removed   []string `json:"removed"`
	Detail    string   `json:"detail"`
	// Kit is the restore kit beside the backup (backupsusbkit.go): RESTORE.sh
	// and what a fresh machine needs to come back as this one.
	Kit *usbKit `json:"restore_kit,omitempty"`
	// DeviceData are the device data backups copied beside it, DEV/NAME.
	DeviceData []string `json:"device_data,omitempty"`
	// leftoverBytes is what the leftovers hold.
	leftoverBytes int64
}

// USBStatus is `lmice backups usb status`, and what `lmice backups` and
// Attention show.
type USBStatus struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	SetUp  bool   `json:"set_up"`
	// State: not-set-up, never, due (older than 14 days) or ok.
	State       string     `json:"state"`
	Detail      string     `json:"detail"`
	Settings    string     `json:"settings"`
	From        string     `json:"from,omitempty"`
	Pattern     string     `json:"pattern,omitempty"`
	Backup      *usbBackup `json:"backup,omitempty"`
	BackupError string     `json:"backup_error,omitempty"`
	// Drive is the marked drive plugged in now, with its room and copies.
	Drive           string   `json:"drive,omitempty"`
	UnmountedDevice string   `json:"unmounted_device,omitempty"`
	DriveFree       int64    `json:"drive_free_bytes,omitempty"`
	DriveCopies     []string `json:"drive_copies,omitempty"`
	// DriveDeviceData are the device data backups on it, DEV/NAME.
	DriveDeviceData []string `json:"drive_device_data,omitempty"`
	// Unmarked are drives plugged in without lmice's folder.
	Unmarked []string `json:"unmarked_drives"`
	// Marked is where the drive was mounted when it was marked.
	Marked string `json:"marked,omitempty"`
	// RestoreScript is RESTORE.sh on the marked drive plugged in now.
	RestoreScript        string   `json:"restore_script,omitempty"`
	Last                 *usbLast `json:"last,omitempty"`
	LastAgeSeconds       *int64   `json:"last_age_seconds,omitempty"`
	LastBackupAgeSeconds *int64   `json:"last_backup_age_seconds,omitempty"`
	Auto                 bool     `json:"auto"`
	// Elsewhere are the copies of this machine's backup that other machines
	// keep, newest per machine, from the receipt each copy leaves here
	// (offsiteCopies); a machine that is off for weeks keeps its last one.
	Elsewhere []offsiteCopy `json:"elsewhere"`
	Reminders []reminder    `json:"reminders"`
}

// offsiteCopy is one machine's newest copy of this machine's backup, as its
// receipt says: which file, where, and when it was copied and checked.
type offsiteCopy struct {
	Device           string `json:"device"`
	Path             string `json:"path"`
	File             string `json:"file"`
	At               string `json:"at"`
	AgeSeconds       int64  `json:"age_seconds"`
	BackupAgeSeconds int64  `json:"backup_age_seconds"`
}

const usbUsage = "lmice backups usb [-n|-y] [--drive PATH]; lmice backups usb status [-o json]; lmice backups usb mark PATH [-n|-y]; lmice backups usb auto on|off [-n|-y]"

const usbOptions = "Options: -n (show the plan, change nothing), -y (do it), -o json, --drive PATH (the marked drive, when more than one is plugged in); mark PATH: where the drive is mounted (/media/USER/NAME); auto on|off: the automatic copy (on mount and daily at 05:30, mounting the registered removable drive if needed).\nWhat is copied: the newest file in `from` matching `pattern`, with its .sha256, from ~/.config/linuxmice/backups-usb.toml:\n  from = \"/var/backups/outgoing\"\n  pattern = \"backup-*.tar.age\"\nBeside it, the newest device data backup of each device this machine holds (lmice space data save's, ~/Backups/device-data/DEVICE) goes into lmice-backup/device-data/DEVICE/, checked on the drive before that device's older copy there goes.\nThe backup is encrypted before it is copied, so the drive needs no encryption of its own; lmice never formats or erases a drive, and reads and writes only its folder lmice-backup/ on it.\nBeside the backup each copy keeps RESTORE.sh and restore-kit/ (lmice, the GUI and sign-in, the services integration's code, age; never the key), written when they changed: on any Linux machine, sh /media/USER/DRIVE/lmice-backup/RESTORE.sh brings this machine back (--check: a drill that changes nothing).\n"

// cmdBackups is `lmice backups` in the command table (main.go): its help and how it runs.
var cmdBackups = Command{
	Name:    "backups",
	About:   "Backups pulled from other machines, verified with the backup key, or copied to a USB drive (pull, schedule on|off, verify, usb)",
	Details: "Shows every backup pull configured in ~/.config/linuxmice/backups.toml on the device, its copies, age and retention, plus the nightly export and USB copy where set up.\n\nSubcommands:\n  pull [NAME]             fetch missing kept copies, check checksums, prune older copies\n  schedule on|off         enable or disable the daily backup pull systemd user timer\n  verify                  test-decrypt the newest copies with the backup key (on the key device)\n  usb [status|mark PATH|auto on|off]   one copy on a marked USB drive in lmice-backup/ (lmice backups usb --help)",
	Example: "lmice backups; lmice backups pull -n; lmice backups pull -y; lmice backups schedule on -y; lmice backups verify; lmice backups usb -n; lmice backups usb status",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d/--device DEVICE, --config FILE, -n (show the plan, change nothing), -y (do it), -o json\n" + usbOptions,
	run:     runBackups,
}

func runBackups(opts cli.Options, out io.Writer) error {
	return runBackupsCmd(opts, out)
}

func runBackupsUSB(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) == 0 || opts.Rest[0] != "usb" {
		return cli.UsageError("lmice backups usb: " + usbUsage)
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice backups usb works on the machine the drive is plugged into: " + usbUsage)
	}
	if len(opts.Devices) == 1 {
		this, _, err := loadMachines()
		if err != nil {
			this = platform.DeviceName("")
		}
		if opts.Devices[0] != this {
			return fmt.Errorf("lmice backups usb works on the machine the drive is plugged into (this is %s): run it on %s", this, opts.Devices[0])
		}
	}
	verb, drive, auto := "", "", false
	var args []string
	rest := opts.Rest[1:]
	for i := 0; i < len(rest); i++ {
		switch a := rest[i]; {
		case a == "--drive" && i+1 < len(rest):
			i++
			drive = rest[i]
		case strings.HasPrefix(a, "--drive="):
			drive = strings.TrimPrefix(a, "--drive=")
		case a == "--auto":
			auto = true
		case strings.HasPrefix(a, "-"):
			return cli.UsageError(fmt.Sprintf("lmice backups usb: %q is not an option it takes (%s)", a, usbUsage))
		case verb == "" && len(args) == 0 && (a == "status" || a == "mark" || a == "auto"):
			verb = a
		default:
			args = append(args, a)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	switch {
	case verb == "" && len(args) == 0:
		return usbCopyCommand(opts, out, home, drive, auto)
	case verb == "status" && len(args) == 0:
		return usbStatusCommand(opts, out, home)
	case verb == "mark" && len(args) == 1:
		return usbMarkCommand(opts, out, home, args[0])
	case verb == "auto" && len(args) == 1 && args[0] == "mount":
		return mountBackupUSB(opts, out, loadUSBState(home))
	case verb == "auto" && len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		return usbAutoCommand(opts, out, home, args[0] == "on")
	}
	return cli.UsageError(fmt.Sprintf("lmice backups usb: unexpected %q (%s)", strings.Join(rest, " "), usbUsage))
}

// --- settings and state ---------------------------------------------------------

func usbSettingsPath(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "backups-usb.toml")
}

func usbStatePath(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "backups-usb.json")
}

func usbNotSetUp(path string) error {
	return fmt.Errorf("the USB copy is not set up on this machine: write %s with two lines, from = \"FOLDER\" (where the nightly backup is written) and pattern = \"NAME-*.tar.age\" (its file name, * for the date)", path)
}

func loadUSBSettings(home string) (usbSettings, error) {
	path := usbSettingsPath(home)
	raw, err := settingsFile("backups_usb", path)
	if errors.Is(err, os.ErrNotExist) {
		return usbSettings{Path: path}, usbNotSetUp(path)
	}
	if err != nil {
		return usbSettings{Path: path}, err
	}
	s, err := parseUSBSettings(string(raw), home)
	s.Path = path
	if err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// parseUSBSettings reads `from` and `pattern`; anything else is refused, so
// a typo is never half understood.
func parseUSBSettings(text, home string) (usbSettings, error) {
	var s usbSettings
	p := toml.NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		if p.Peek() == '[' {
			return s, errors.New("it has no tables, only from = \"...\" and pattern = \"...\"")
		}
		key, value, err := p.KeyValue()
		if err != nil {
			return s, err
		}
		text, ok := value.(string)
		if !ok {
			return s, fmt.Errorf("%s is a quoted text", key)
		}
		switch key {
		case "from":
			s.From = text
		case "pattern":
			s.Pattern = text
		default:
			return s, fmt.Errorf("a key it does not have: %s (it has from and pattern)", key)
		}
	}
	if strings.HasPrefix(s.From, "~/") {
		s.From = filepath.Join(home, s.From[2:])
	}
	if !filepath.IsAbs(s.From) || filepath.Clean(s.From) == "/" {
		return s, errors.New(`from is the folder the backup is written to: from = "/var/backups/outgoing" (absolute, or ~/...)`)
	}
	s.From = filepath.Clean(s.From)
	if !usbPattern(s.Pattern) {
		return s, errors.New(`pattern is the backup's file name with * for what changes: pattern = "backup-*.tar.age" (letters, digits, . _ - and *)`)
	}
	return s, nil
}

func usbPattern(pattern string) bool {
	if pattern == "" || strings.HasPrefix(pattern, ".") || strings.HasSuffix(pattern, ".sha256") {
		return false
	}
	for _, r := range pattern {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == '*') {
			return false
		}
	}
	_, err := filepath.Match(pattern, "")
	return err == nil
}

func loadUSBState(home string) usbState {
	var s usbState
	raw, err := os.ReadFile(usbStatePath(home))
	if err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func saveUSBState(home string, s usbState) error {
	path := usbStatePath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".part", append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".part", path)
}

// --- drives -----------------------------------------------------------------------

// parseMountinfo reads /proc/self/mountinfo: each mount's place, device and
// file system type (the place unescaped: \040 is a space).
func parseMountinfo(text string) []usbMount {
	var mounts []usbMount
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		dash := -1
		for i, f := range fields {
			if f == "-" && i >= 6 {
				dash = i
				break
			}
		}
		if dash < 0 || dash+2 >= len(fields) {
			continue
		}
		mounts = append(mounts, usbMount{Path: unescapeMount(fields[4]), FSType: fields[dash+1], Device: unescapeMount(fields[dash+2])})
	}
	return mounts
}

func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func readMounts() []usbMount {
	raw, _ := os.ReadFile(mountinfoPath)
	return parseMountinfo(string(raw))
}

// driveMounts are the mounts in a drive's place with a block device behind
// them: plugged-in drives, never the system's own file systems.
func driveMounts(mounts []usbMount) []usbMount {
	var drives []usbMount
	for _, m := range mounts {
		if !strings.HasPrefix(m.Device, "/dev/") {
			continue
		}
		for _, place := range usbPlaces {
			if strings.HasPrefix(m.Path, place) && len(m.Path) > len(place) {
				drives = append(drives, m)
				break
			}
		}
	}
	return drives
}

// usbMarked: the drive at path has lmice's folder with its note.
func usbMarked(path string) bool {
	info, err := os.Stat(filepath.Join(path, usbFolder, usbMarker))
	return err == nil && info.Mode().IsRegular()
}

func mountedAt(path string, mounts []usbMount) bool {
	for _, m := range mounts {
		if m.Path == path {
			return true
		}
	}
	return false
}

// Only hot-pluggable filesystems are candidates for unattended mounting.
// Older registrations stay mount-only until the owner marks the drive again.
type usbDisk struct {
	Path, UUID string
	Hotplug    bool
}

func usbDisks() ([]usbDisk, error) {
	b, err := exec.Command("lsblk", "-Jlp", "-o", "PATH,UUID,HOTPLUG").Output()
	if err != nil {
		return nil, err
	}
	var list struct{ Blockdevices []usbDisk }
	err = json.Unmarshal(b, &list)
	return list.Blockdevices, err
}

func registeredUUID(device string) string {
	disks, _ := usbDisks()
	for _, d := range disks {
		if d.Path == device && d.Hotplug {
			return d.UUID
		}
	}
	return ""
}

// pendingMount returns a device only when it is present, unique and unmounted.
// Check again in the copy process, after the mount helper has exited.
func (s usbState) pendingMount(mounts []usbMount) (string, error) {
	if s.UUID == "" || s.Mount == "" {
		return "", nil
	}
	disks, err := usbDisks()
	if err != nil {
		return "", fmt.Errorf("check backup drive: %w", err)
	}
	dev := ""
	for _, d := range disks {
		if d.UUID != s.UUID {
			continue
		}
		if dev != "" || !d.Hotplug || !strings.HasPrefix(d.Path, "/dev/") {
			return "", errors.New("cannot identify a unique removable backup drive")
		}
		dev = d.Path
	}
	for _, m := range mounts {
		if m.Path == s.Mount {
			if dev == "" || m.Device != dev {
				return "", fmt.Errorf("another drive occupies %s", s.Mount)
			}
			if !usbMarked(s.Mount) {
				return "", fmt.Errorf("backup marker missing at %s", s.Mount)
			}
			return "", nil
		}
		if dev != "" && m.Device == dev && !strings.HasPrefix(m.Path, s.Mount+"/") {
			return "", fmt.Errorf("backup drive is mounted at %s instead of %s", m.Path, s.Mount)
		}
	}
	return dev, nil
}

// Each service command gets a fresh sandbox. Mount before the copy starts
// so its writable directory exists when systemd applies ReadWritePaths.
func mountBackupUSB(opts cli.Options, out io.Writer, state usbState) error {
	dev, err := state.pendingMount(readMounts())
	if err != nil || dev == "" {
		return err
	}
	if err := cli.Approve(opts, fmt.Sprintf("Mount the registered backup drive %s?", dev)); err != nil {
		return err
	}
	b, err := exec.Command("udisksctl", "mount", "--no-user-interaction", "-b", dev).CombinedOutput()
	if err != nil {
		return fmt.Errorf("mount backup drive: %w %s", err, strings.TrimSpace(string(b)))
	}
	fmt.Fprintln(out, strings.TrimSpace(string(b)))
	return nil
}

// findUSBDrive is the marked drive to copy to: the one named, else the one
// plugged in; none or several is a refusal that says what to do.
func findUSBDrive(drive string, mounts []usbMount) (string, error) {
	if drive != "" {
		drive = filepath.Clean(drive)
		if !usbMarked(drive) {
			return "", fmt.Errorf("%s is not marked for lmice (no %s/%s there): lmice backups usb mark %s", drive, usbFolder, usbMarker, drive)
		}
		return drive, nil
	}
	var marked, unmarked []string
	for _, m := range driveMounts(mounts) {
		if usbMarked(m.Path) {
			marked = append(marked, m.Path)
		} else {
			unmarked = append(unmarked, m.Path)
		}
	}
	switch len(marked) {
	case 1:
		return marked[0], nil
	case 0:
		return "", fmt.Errorf("%w: %s", errUSBNotMounted, noUSBDrive(unmarked))
	}
	return "", fmt.Errorf("%d marked drives are plugged in (%s): name one with --drive PATH", len(marked), strings.Join(marked, ", "))
}

var errUSBNotMounted = errors.New("no marked USB drive is mounted")

func noUSBDrive(unmarked []string) string {
	text := "mount the drive under /media; a drive used for the first time is marked once with lmice backups usb mark /media/" + userName() + "/DRIVE (it may hold other files)"
	switch len(unmarked) {
	case 0:
	case 1:
		text += fmt.Sprintf("; plugged in but not marked: %s (lmice backups usb mark %s)", unmarked[0], unmarked[0])
	default:
		text += "; plugged in but not marked: " + strings.Join(unmarked, ", ")
	}
	return text
}

func userName() string {
	if u := os.Getenv("USER"); cli.PlainName(u) {
		return u
	}
	return "USER"
}

// --- the backup -------------------------------------------------------------------

// newestBackup is the newest file in from matching pattern (by time, then
// name), with the checksum its .sha256 names; a backup without one is not
// copied (the export writes it last).
func newestBackup(s usbSettings) (usbBackup, error) {
	entries, err := os.ReadDir(s.From)
	if err != nil {
		return usbBackup{}, fmt.Errorf("the backup folder %s: %v", s.From, err)
	}
	var best os.FileInfo
	for _, e := range entries {
		if !usbCopyName(s.Pattern, e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if best == nil || info.ModTime().After(best.ModTime()) || info.ModTime().Equal(best.ModTime()) && info.Name() > best.Name() {
			best = info
		}
	}
	if best == nil {
		return usbBackup{}, fmt.Errorf("no backup in %s matching %s", s.From, s.Pattern)
	}
	b := usbBackup{Name: best.Name(), Bytes: best.Size(), Made: best.ModTime().UTC().Format(time.RFC3339)}
	b.sumText, err = readSmall(filepath.Join(s.From, b.Name+".sha256"))
	if err != nil {
		return b, fmt.Errorf("%s has no checksum file %s.sha256 yet (the export writes it last): %v", b.Name, b.Name, err)
	}
	if b.Sum, err = parseSum(b.sumText, b.Name); err != nil {
		return b, fmt.Errorf("%s.sha256: %v", b.Name, err)
	}
	return b, nil
}

// usbCopyName: a backup's own name (not its checksum, not a temporary one).
func usbCopyName(pattern, name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".part") {
		return false
	}
	ok, _ := filepath.Match(pattern, name)
	return ok
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 4096))
}

// parseSum reads sha256sum's line: 64 hex digits, then the file's name,
// which must be this one's when it is there.
func parseSum(text []byte, name string) (string, error) {
	line, _, _ := strings.Cut(string(text), "\n")
	fields := strings.Fields(line)
	if len(fields) == 0 || len(fields[0]) != 64 {
		return "", errors.New("not a SHA-256 line (64 hex digits, then the file's name)")
	}
	sum := strings.ToLower(fields[0])
	if _, err := hex.DecodeString(sum); err != nil {
		return "", errors.New("not a SHA-256 line (64 hex digits, then the file's name)")
	}
	if len(fields) > 1 && strings.TrimPrefix(fields[1], "*") != name {
		return "", fmt.Errorf("it names %s, not %s", fields[1], name)
	}
	return sum, nil
}

// --- the copy ---------------------------------------------------------------------

// planUSB says what a copy of b to the marked drive at drive does, and
// refuses, touching nothing, when the drive lacks the room.
func planUSB(s usbSettings, drive string, b usbBackup) (USBCopy, error) {
	folder := filepath.Join(drive, usbFolder)
	p := USBCopy{Schema: usbSchema, Device: platform.DeviceName(""), Drive: drive, Folder: folder, Backup: b, Remove: []string{}, Leftovers: []string{}, Removed: []string{}}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return p, fmt.Errorf("the drive's folder %s: %v", folder, err)
	}
	have := map[string]os.FileInfo{}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			have[e.Name()] = info
		}
	}
	for name, info := range have {
		switch {
		case name == b.Name || name == b.Name+".sha256":
		case strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".part") && usbCopyName(s.Pattern, strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "."), ".part"), ".sha256")):
			p.Leftovers = append(p.Leftovers, name)
			p.leftoverBytes += info.Size()
		case usbCopyName(s.Pattern, name) || strings.HasSuffix(name, ".sha256") && usbCopyName(s.Pattern, strings.TrimSuffix(name, ".sha256")):
			p.Remove = append(p.Remove, name)
		}
	}
	sort.Strings(p.Remove)
	sort.Strings(p.Leftovers)
	if copy, ok := have[b.Name]; ok && copy.Size() == b.Bytes {
		if sum, err := readSmall(filepath.Join(folder, b.Name+".sha256")); err == nil && string(sum) == string(b.sumText) {
			p.OnDrive = true
		}
	}
	if p.FreeBytes, err = usbFree(folder); err != nil {
		return p, fmt.Errorf("the room on the drive at %s: %v", drive, err)
	}
	if !p.OnDrive {
		p.NeedBytes = b.Bytes + int64(len(b.sumText)) + usbMargin
		if p.FreeBytes+p.leftoverBytes < p.NeedBytes {
			short := p.NeedBytes - p.FreeBytes - p.leftoverBytes
			return p, fmt.Errorf("not enough room on the drive at %s: the new copy (%s) must fit next to the old one until it is checked, and %s is free; make %s more room on the drive and run it again (nothing was changed)", drive, human(p.NeedBytes), human(p.FreeBytes+p.leftoverBytes), human(short))
		}
	}
	return p, nil
}

func (p USBCopy) question() string {
	older := ""
	if len(p.Remove) > 0 {
		older = ", then remove the older copy (" + strings.Join(p.Remove, ", ") + ")"
	}
	if p.OnDrive {
		return fmt.Sprintf("Check the copy of %s on the USB drive at %s again%s?", p.Backup.Name, p.Drive, older)
	}
	return fmt.Sprintf("Copy %s (%s) to the USB drive at %s, check it there%s?", p.Backup.Name, human(p.Backup.Bytes), p.Drive, older)
}

func writeUSBPlan(out io.Writer, p USBCopy) {
	fmt.Fprintf(out, "USB copy on %s:\n", p.Device)
	fmt.Fprintf(out, "  backup: %s, %s, made %s\n", p.Backup.Name, human(p.Backup.Bytes), p.Backup.Made)
	on := "nothing of lmice's yet"
	if len(p.Remove) > 0 || p.OnDrive {
		var copies []string
		if p.OnDrive {
			copies = append(copies, p.Backup.Name)
		}
		on = strings.Join(append(copies, p.Remove...), ", ")
	}
	fmt.Fprintf(out, "  drive:  %s, %s free; in %s/: %s\n", p.Drive, human(p.FreeBytes), usbFolder, on)
	switch {
	case p.OnDrive:
		fmt.Fprintf(out, "  plan:   it is on the drive already: read it back and check it against its checksum")
	default:
		fmt.Fprintf(out, "  plan:   copy it and its .sha256 into %s/, read it back from the drive and check it against the checksum", usbFolder)
	}
	if len(p.Remove) > 0 {
		fmt.Fprintf(out, ", then remove the older copy")
	}
	fmt.Fprintln(out)
	if len(p.Leftovers) > 0 {
		fmt.Fprintf(out, "          first remove what an earlier copy did not finish: %s\n", strings.Join(p.Leftovers, ", "))
	}
	fmt.Fprintf(out, "          and keep %s/%s beside it, with what a fresh Linux machine needs to come back as %s (lmice, the GUI and sign-in, the services integration's code; never the key), written when it changed\n", usbFolder, usbRestoreSh, p.Device)
}

// doUSB carries the plan out. Only names inside the drive's lmice-backup
// folder are written or removed; the new copy is checked before the older
// one goes, and a copy that does not match is removed, the older one kept.
func doUSB(p *USBCopy, s usbSettings) error {
	kept := ""
	if len(p.Remove) > 0 {
		kept = " (the older copy is kept)"
	}
	for _, name := range p.Leftovers {
		if err := os.Remove(filepath.Join(p.Folder, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	final := filepath.Join(p.Folder, p.Backup.Name)
	check := final
	part, sumPart := filepath.Join(p.Folder, "."+p.Backup.Name+".part"), filepath.Join(p.Folder, "."+p.Backup.Name+".sha256.part")
	if !p.OnDrive {
		if err := copyToDrive(filepath.Join(s.From, p.Backup.Name), part); err != nil {
			os.Remove(part)
			return fmt.Errorf("copying %s to %s: %v%s", p.Backup.Name, p.Drive, err, kept)
		}
		if err := writeSynced(sumPart, p.Backup.sumText); err != nil {
			os.Remove(part)
			os.Remove(sumPart)
			return fmt.Errorf("writing %s.sha256 to %s: %v%s", p.Backup.Name, p.Drive, err, kept)
		}
		check = part
	}
	sum, err := sumOnDrive(check)
	if err == nil && sum != p.Backup.Sum {
		err = fmt.Errorf("its SHA-256 is %s, the backup's %s", sum, p.Backup.Sum)
	}
	if err != nil {
		if p.OnDrive {
			// The newest copy is damaged: it is worth nothing, and the
			// next run copies it again.
			os.Remove(final)
			os.Remove(final + ".sha256")
			return fmt.Errorf("the copy of %s on the drive at %s does not match its checksum (%v): it was removed%s; run lmice backups usb -y again to copy it fresh", p.Backup.Name, p.Drive, err, kept)
		}
		os.Remove(part)
		os.Remove(sumPart)
		return fmt.Errorf("the copy of %s read back from the drive at %s does not match its checksum (%v): it was removed%s; check the drive (a failing drive or a pulled plug) and run it again", p.Backup.Name, p.Drive, err, kept)
	}
	p.Checked = true
	if !p.OnDrive {
		if err := os.Rename(part, final); err != nil {
			return err
		}
		if err := os.Rename(sumPart, final+".sha256"); err != nil {
			return err
		}
		syncDir(p.Folder)
	}
	for _, name := range p.Remove {
		if err := os.Remove(filepath.Join(p.Folder, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the new copy is on the drive and checked, but the older %s could not be removed: %v", name, err)
		}
		p.Removed = append(p.Removed, name)
	}
	syncDir(p.Folder)
	p.Done = true
	return nil
}

// copyToDrive copies from to to and makes sure it is on the drive (fsync).
func copyToDrive(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.CopyBuffer(out, in, make([]byte, 4<<20)); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// sumOnDrive is the SHA-256 of the file as the drive holds it: its pages
// are dropped from the cache first, so it is read from the drive, not
// from memory.
func sumOnDrive(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	dropCache(f)
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, 4<<20)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func syncDir(path string) {
	if d, err := os.Open(path); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

func usbCopyCommand(opts cli.Options, out io.Writer, home, drive string, auto bool) (err error) {
	s, err := loadUSBSettings(home)
	if err != nil {
		return err
	}
	state := loadUSBState(home)
	mounts := readMounts()
	var at string
	if auto {
		// The timer and the drive's mount: only the drive at the place it
		// was marked (the service may write only there), and quiet when
		// it is not in.
		if dev, err := state.pendingMount(mounts); err != nil {
			return err
		} else if dev != "" {
			return fmt.Errorf("backup drive %s failed to mount at %s", dev, state.Mount)
		}
		if state.Mount == "" || !mountedAt(state.Mount, mounts) || !usbMarked(state.Mount) {
			fmt.Fprintf(out, "no marked USB drive mounted at %s: nothing to do\n", orNone(state.Mount))
			return nil
		}
		at = state.Mount
	} else if at, err = findUSBDrive(drive, mounts); err != nil {
		if !errors.Is(err, errUSBNotMounted) {
			return err
		}
		dev, e := state.pendingMount(mounts)
		if e != nil {
			return e
		}
		if dev == "" {
			return err
		}
		if !opts.Yes || opts.DryRun {
			return fmt.Errorf("backup drive %s is connected but not mounted at %s: mount it to preview the copy", dev, state.Mount)
		}
		// Use the same job as the timer so the mount and button cannot race
		// on the same .part file. Then read back the copy as usual.
		if on, _ := jobOn(job{Name: usbJob}, home); on {
			if b, e := userSystemctl("start", job{Name: usbJob}.service()).CombinedOutput(); e != nil {
				return fmt.Errorf("start USB copy: %w %s", e, strings.TrimSpace(string(b)))
			}
		} else if e := mountBackupUSB(opts, io.Discard, state); e != nil {
			return e
		}
		mounts = readMounts()
		if _, e := state.pendingMount(mounts); e != nil {
			return e
		}
		if !mountedAt(state.Mount, mounts) {
			return fmt.Errorf("backup drive %s did not mount at %s", dev, state.Mount)
		}
		at = state.Mount
	}
	fail := func(err error) error {
		if auto {
			notifyDesktop("lmice: the backup was not copied to the USB drive", err.Error())
		}
		return err
	}
	b, err := newestBackup(s)
	if err != nil {
		return fail(err)
	}
	p, err := planUSB(s, at, b)
	if err != nil {
		return fail(err)
	}
	if auto && !opts.DryRun && p.OnDrive && len(p.Remove) == 0 && state.Last != nil && state.Last.File == b.Name && state.Last.Drive == at {
		// The backup is there; the kit follows lmice's own updates.
		kit, err := refreshKit(p.Folder, home, s.Pattern)
		if err != nil {
			return fail(err)
		}
		said := kit.Detail
		if _, detail, err := usbDeviceData(home, p.Folder); err != nil {
			return fail(err)
		} else if detail != "" {
			said += "; " + detail
		}
		fmt.Fprintf(out, "%s is on the drive at %s already (checked %s); %s\n", b.Name, at, state.Last.At, said)
		return nil
	}
	question := p.question()
	if !opts.JSON {
		writeUSBPlan(out, p)
	}
	if asked := cli.Approve(opts, question); asked != nil {
		if opts.JSON {
			if err := cli.WriteJSON(out, p); err != nil {
				return err
			}
		}
		if errors.Is(asked, cli.ErrPlanned) {
			return asked
		}
		return cli.Answered{Err: asked}
	}
	defer func() { changes.RecordApproved("backups.usb.copy", question, err) }()
	if err = doUSB(&p, s); err != nil {
		return fail(err)
	}
	state.Last = &usbLast{At: time.Now().UTC().Format(time.RFC3339), File: b.Name, Bytes: b.Bytes, Drive: at, Copied: !p.OnDrive}
	if err = saveUSBState(home, state); err != nil {
		return fail(fmt.Errorf("the copy is on the drive and checked, but its record could not be written: %v", err))
	}
	p.Detail = fmt.Sprintf("%s (%s) is on the USB drive at %s and matches its checksum", b.Name, human(b.Bytes), at)
	if len(p.Removed) > 0 {
		p.Detail += "; removed the older copy: " + strings.Join(p.Removed, ", ")
	}
	kit, err := refreshKit(p.Folder, home, s.Pattern)
	if err != nil {
		return fail(fmt.Errorf("%s, but %v", p.Detail, err))
	}
	p.Kit = &kit
	p.Detail += "; " + kit.Detail
	copied, detail, err := usbDeviceData(home, p.Folder)
	p.DeviceData = copied
	if err != nil {
		return fail(fmt.Errorf("%s, but %v", p.Detail, err))
	}
	if detail != "" {
		p.Detail += "; " + detail
	}
	if auto {
		notifyDesktop("lmice: the backup is on the USB drive", p.Detail+". Eject the drive before you unplug it.")
	}
	if opts.JSON {
		return cli.WriteJSON(out, p)
	}
	fmt.Fprintln(out, p.Detail)
	return nil
}

// usbDeviceDataDir is the device data backups' folder in lmice-backup/.
const usbDeviceDataDir = "device-data"

// usbDeviceData copies the newest backup of each device's data this
// machine holds into folder/device-data/DEVICE/: each file not there yet
// as a temporary name, read back from the drive and checked against its
// .sha256, then named; only then do that device's older files there go.
// It says what it copied, and a line; nothing when there is no device data.
func usbDeviceData(home, folder string) ([]string, string, error) {
	newest := map[string]dataSet{}
	var devices []string
	for _, set := range dataKept(filepath.Join(home, dataBackupDir)) {
		if _, ok := newest[set.Device]; !ok {
			newest[set.Device] = set
			devices = append(devices, set.Device)
		}
	}
	if len(devices) == 0 {
		return nil, "", nil
	}
	sort.Strings(devices)
	var copied []string
	for _, dev := range devices {
		set := newest[dev]
		src := filepath.Join(home, dataBackupDir, dev)
		dir := filepath.Join(folder, usbDeviceDataDir, dev)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return copied, "", err
		}
		keep := map[string]bool{}
		names := make([]string, 0, len(set.Files))
		for _, name := range set.Files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			keep[name], keep[name+".sha256"] = true, true
			sumText, err := readSmall(filepath.Join(src, name+".sha256"))
			if err != nil {
				return copied, "", fmt.Errorf("%s has no .sha256 beside it: not copied", name)
			}
			want, err := parseSum(sumText, name)
			if err != nil {
				return copied, "", fmt.Errorf("%s.sha256: %v", name, err)
			}
			final := filepath.Join(dir, name)
			if old, err := readSmall(final + ".sha256"); err == nil && string(old) == string(sumText) && fileThere(final) {
				if sum, err := sumOnDrive(final); err == nil && sum == want {
					continue
				}
			}
			info, err := os.Stat(filepath.Join(src, name))
			if err != nil {
				return copied, "", err
			}
			if free, err := usbFree(dir); err != nil || free < info.Size()+usbMargin {
				return copied, "", fmt.Errorf("not enough room on the drive for %s (%s): make room and run it again", name, human(info.Size()))
			}
			part := filepath.Join(dir, "."+name+".part")
			if err := copyToDrive(filepath.Join(src, name), part); err != nil {
				os.Remove(part)
				return copied, "", fmt.Errorf("copying %s to the drive: %v", name, err)
			}
			if sum, err := sumOnDrive(part); err != nil || sum != want {
				os.Remove(part)
				return copied, "", fmt.Errorf("the copy of %s read back from the drive does not match its checksum: it was removed; check the drive and run it again", name)
			}
			if err := os.Rename(part, final); err != nil {
				return copied, "", err
			}
			if err := writeSynced(final+".sha256", sumText); err != nil {
				return copied, "", err
			}
			copied = append(copied, dev+"/"+name)
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			name := e.Name()
			if keep[name] || !(dataArchiveName.MatchString(name) || strings.HasSuffix(name, ".sha256") && dataArchiveName.MatchString(strings.TrimSuffix(name, ".sha256"))) {
				continue
			}
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return copied, "", err
			}
		}
		syncDir(dir)
	}
	return copied, fmt.Sprintf("the newest data backup of %s is on the drive too (%s/%s/; %d file(s) copied now)", strings.Join(devices, ", "), usbFolder, usbDeviceDataDir, len(copied)), nil
}

func orNone(s string) string {
	if s == "" {
		return "(no drive was marked on this machine)"
	}
	return s
}

// notifyDesktop says it on this machine's desktop, when it has one; the
// automatic copy runs with nobody watching, and the drive should not be
// pulled before it is done. A variable so the tests can silence it: the
// test of the automatic copy once put "the backup is on the USB drive" on
// the desktop of the machine running the tests at every run.
var notifyDesktop = desktopNotification

func desktopNotification(title, body string) {
	path, err := exec.LookPath("notify-send")
	if err != nil {
		return
	}
	cmd := exec.Command(path, "--app-name=lmice", title, body)
	if cmd.Start() == nil {
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
		}
	}
}

// --- status and the reminder ------------------------------------------------------

func usbStatus(home string, now time.Time) USBStatus {
	st := USBStatus{Schema: usbSchema, Device: platform.DeviceName(""), Settings: usbSettingsPath(home), Unmarked: []string{}, Elsewhere: []offsiteCopy{}, Reminders: []reminder{}}
	if _, err := os.Stat(st.Settings); err != nil {
		st.State, st.Detail = "not-set-up", fmt.Sprintf("not set up on this machine (%s)", st.Settings)
		return st
	}
	st.SetUp = true
	state := loadUSBState(home)
	st.Marked, st.Last = state.Mount, state.Last
	st.Auto, _ = jobOn(job{Name: usbJob}, home)
	s, err := loadUSBSettings(home)
	if err != nil {
		st.BackupError = err.Error()
	} else {
		st.From, st.Pattern = s.From, s.Pattern
		if b, err := newestBackup(s); err != nil {
			st.BackupError = err.Error()
		} else {
			st.Backup = &b
		}
	}
	mounts := readMounts()
	for _, m := range driveMounts(mounts) {
		if !usbMarked(m.Path) {
			st.Unmarked = append(st.Unmarked, m.Path)
			continue
		}
		if st.Drive != "" {
			continue
		}
		st.Drive = m.Path
		st.DriveFree, _ = usbFree(filepath.Join(m.Path, usbFolder))
		if script := filepath.Join(m.Path, usbFolder, usbRestoreSh); fileThere(script) {
			st.RestoreScript = script
		}
		if entries, err := os.ReadDir(filepath.Join(m.Path, usbFolder)); err == nil {
			for _, e := range entries {
				if s.Pattern != "" && usbCopyName(s.Pattern, e.Name()) {
					st.DriveCopies = append(st.DriveCopies, e.Name())
				}
			}
		}
		for _, set := range dataKept(filepath.Join(m.Path, usbFolder, usbDeviceDataDir)) {
			for _, name := range set.Files {
				st.DriveDeviceData = append(st.DriveDeviceData, set.Device+"/"+name)
			}
		}
		sort.Strings(st.DriveDeviceData)
	}
	// One fact for the drive, the same the automatic copy's line reads: no
	// drive marked is not a marked drive left out.
	plugged := "the marked drive is not mounted"
	switch {
	case st.Drive != "":
		plugged = "the marked drive is plugged in at " + st.Drive
	case st.Marked == "":
		plugged = "no drive is marked yet (lmice backups usb mark PATH)"
	case state.UUID != "":
		if dev, err := state.pendingMount(mounts); err != nil {
			plugged = err.Error()
		} else if dev == "" {
			plugged = "the registered backup drive is disconnected"
		} else {
			st.UnmountedDevice = dev
			plugged = "the backup drive " + dev + " is connected but not mounted at " + state.Mount
		}
	}
	if st.Last == nil {
		st.State, st.Detail = "never", "no copy on a USB drive yet; "+plugged
	} else {
		st.State = "due"
		if at, err := time.Parse(time.RFC3339, st.Last.At); err == nil && !at.After(now) {
			age := int64(now.Sub(at).Seconds())
			st.LastAgeSeconds = &age
			if backupAge, ok := archiveAge(st.Last.File, at, now); ok {
				st.LastBackupAgeSeconds = &backupAge
				if time.Duration(backupAge)*time.Second <= usbRemindAfter {
					st.State = "ok"
				}
			}
			st.Detail = fmt.Sprintf("last checked %s on %s (%s); %s", ago(0, uint64(age)), st.Last.Drive, st.Last.File, plugged)
			if st.LastBackupAgeSeconds != nil && archiveTimestamp.MatchString(filepath.Base(st.Last.File)) {
				st.Detail += fmt.Sprintf("; backup made %s", ago(0, uint64(*st.LastBackupAgeSeconds)))
			}
		} else {
			st.Detail = "last USB copy has an invalid or future check time; " + plugged
		}
	}
	if st.BackupError != "" {
		st.Detail += "; " + st.BackupError
	}
	st.Elsewhere = offsiteCopies(home, now)
	for _, c := range st.Elsewhere {
		if archiveTimestamp.MatchString(filepath.Base(c.File)) {
			st.Detail += fmt.Sprintf("; %s's copy: %s (%s), checked %s", c.Device, ago(0, uint64(max(c.BackupAgeSeconds, 0))), c.File, ago(0, uint64(max(c.AgeSeconds, 0))))
		} else {
			st.Detail += fmt.Sprintf("; %s's copy: %s, checked %s; backup age unknown", c.Device, c.File, ago(0, uint64(max(c.AgeSeconds, 0))))
		}
	}
	// One reminder about the copies off this machine: when another machine
	// pulls them too, none of them (that machine's or the drive's) newer
	// than a week; otherwise the drive's own.
	switch {
	case len(st.Elsewhere) > 0 && !offsiteFresh(st):
		st.Reminders = append(st.Reminders, offsiteReminder(st))
	case st.State == "never" || st.State == "due":
		st.Reminders = append(st.Reminders, usbReminder(st))
	}
	return st
}

// offsiteRemindAfter: when every copy off this machine is older than this,
// its backup is a week or more from being lost with it.
const offsiteRemindAfter = 7 * 24 * time.Hour

// offsiteReceipts is where another machine's pull leaves a receipt for each
// copy it made and checked (linuxmice-offdevice-transfer-STAMP.receipt.toml,
// which lmice rescue status reads too): archive, copied_to = "DEVICE:PATH",
// verified_sha256 and copied_at = "YYYYMMDDTHHMMSSZ".
func offsiteReceipts(home string) string {
	return filepath.Join(home, ".local", "share", "linuxmice", "rescue")
}

// offsiteCopies reads the receipts: the newest checked copy per machine,
// newest first. The receipts are on this machine, so a machine that is off
// still shows its last copy and its age.
func offsiteCopies(home string, now time.Time) []offsiteCopy {
	entries, _ := os.ReadDir(offsiteReceipts(home))
	newest := map[string]offsiteCopy{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "linuxmice-offdevice-transfer-") || !strings.HasSuffix(name, ".receipt.toml") {
			continue
		}
		text, err := readSmall(filepath.Join(offsiteReceipts(home), name))
		if err != nil {
			continue
		}
		c, ok := parseReceipt(string(text), now)
		if !ok {
			continue
		}
		had, seen := newest[c.Device]
		if !seen || c.BackupAgeSeconds < had.BackupAgeSeconds ||
			(c.BackupAgeSeconds == had.BackupAgeSeconds && c.AgeSeconds < had.AgeSeconds) {
			newest[c.Device] = c
		}
	}
	out := make([]offsiteCopy, 0, len(newest))
	for _, c := range newest {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].BackupAgeSeconds != out[j].BackupAgeSeconds {
			return out[i].BackupAgeSeconds < out[j].BackupAgeSeconds
		}
		return out[i].Device < out[j].Device
	})
	return out
}

// parseReceipt reads one receipt; one whose checksum was not checked, or
// that names no machine or time, is no copy.
func parseReceipt(text string, now time.Time) (offsiteCopy, bool) {
	var c offsiteCopy
	verified, to := false, ""
	p := toml.NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		key, value, err := p.KeyValue()
		if err != nil {
			return c, false
		}
		switch v := value.(type) {
		case string:
			switch key {
			case "archive":
				c.File = v
			case "copied_to":
				to = v
			case "copied_at":
				c.At = v
			}
		case bool:
			if key == "verified_sha256" {
				verified = v
			}
		}
	}
	device, path, ok := strings.Cut(to, ":")
	at, err := time.Parse("20060102T150405Z", c.At)
	if !verified || !ok || device == "" || strings.TrimSpace(path) == "" || strings.ContainsAny(device, "/ ") || c.File == "" || err != nil || at.After(now) {
		return c, false
	}
	c.Device, c.Path, c.At = device, path, at.UTC().Format(time.RFC3339)
	c.AgeSeconds = int64(now.Sub(at).Seconds())
	var valid bool
	c.BackupAgeSeconds, valid = archiveAge(c.File, at, now)
	return c, valid
}

// A timestamped archive carries its own creation time. Older names without a
// timestamp retain the transfer-time fallback used by previous versions.
var archiveTimestamp = regexp.MustCompile(`[0-9]{8}T[0-9]{6}Z`)

func archiveAge(name string, checked, now time.Time) (int64, bool) {
	if checked.After(now) || strings.TrimSpace(name) == "" {
		return 0, false
	}
	at := checked
	if stamp := archiveTimestamp.FindString(filepath.Base(name)); stamp != "" {
		var err error
		at, err = time.Parse("20060102T150405Z", stamp)
		if err != nil || at.After(checked) {
			return 0, false
		}
	}
	return int64(now.Sub(at).Seconds()), true
}

// offsiteFresh: a copy off this machine, another machine's or the drive's,
// is newer than offsiteRemindAfter.
func offsiteFresh(st USBStatus) bool {
	if st.LastBackupAgeSeconds != nil && *st.LastBackupAgeSeconds >= 0 && time.Duration(*st.LastBackupAgeSeconds)*time.Second <= offsiteRemindAfter {
		return true
	}
	for _, c := range st.Elsewhere {
		if c.BackupAgeSeconds >= 0 && time.Duration(c.BackupAgeSeconds)*time.Second <= offsiteRemindAfter {
			return true
		}
	}
	return false
}

// offsiteReminder: no copy of this machine's backup off it is newer than a
// week. It says how old each is and the two ways to a new one: the marked
// drive, or turning on the machine that pulls (a machine that is off is
// fine; only the copy's age is a reason to act). It takes the drive's
// reminder's place, so there is one.
func offsiteReminder(st USBStatus) reminder {
	var parts []string
	var pullers []string
	for _, c := range st.Elsewhere {
		if archiveTimestamp.MatchString(filepath.Base(c.File)) {
			parts = append(parts, fmt.Sprintf("%s's copy (%s) was made %s (checked %s)", c.Device, c.File, ago(0, uint64(max(c.BackupAgeSeconds, 0))), ago(0, uint64(max(c.AgeSeconds, 0)))))
		} else {
			parts = append(parts, fmt.Sprintf("%s's copy (%s) was checked %s; backup age unknown", c.Device, c.File, ago(0, uint64(max(c.AgeSeconds, 0)))))
		}
		pullers = append(pullers, c.Device)
	}
	if st.Last != nil && st.LastBackupAgeSeconds != nil {
		parts = append(parts, fmt.Sprintf("the USB drive's (%s) %s", st.Last.File, ago(0, uint64(max(*st.LastBackupAgeSeconds, 0)))))
	} else if st.Last != nil {
		parts = append(parts, "the USB drive copy has an invalid or future date")
	} else {
		parts = append(parts, "none was ever made on a USB drive")
	}
	detail := fmt.Sprintf("Every copy of %s's backup outside it is older than %d days: %s. Until a newer one exists, losing %s loses that much.", st.Device, int(offsiteRemindAfter.Hours()/24), strings.Join(parts, "; "), st.Device)
	fix := usbFix(st) + fmt.Sprintf("; or turn %s on: its own pull copies the newest", strings.Join(pullers, " or "))
	return reminder{Code: "offsite-old", Subject: st.Device, Title: fmt.Sprintf("No copy of the backup outside %s is newer than %d days", st.Device, int(offsiteRemindAfter.Hours()/24)), Detail: detail, Fix: fix, Page: "backups", PageName: "Backups", Section: "usb"}
}

// usbReminder: "Copy the backup to the USB drive", with the GUI's button and
// the command; it goes away once a copy is made.
func usbReminder(st USBStatus) reminder {
	detail := "No copy of the nightly backup was ever made on a USB drive."
	if st.Last != nil && st.LastAgeSeconds == nil {
		detail = "The last USB check has an invalid or future date."
	}
	if st.Last != nil && st.LastAgeSeconds != nil {
		detail = fmt.Sprintf("The last copy on the USB drive was checked %s (%s).", ago(0, uint64(max(*st.LastAgeSeconds, 0))), st.Last.File)
		if st.LastBackupAgeSeconds != nil && archiveTimestamp.MatchString(filepath.Base(st.Last.File)) {
			detail += fmt.Sprintf(" The backup was made %s.", ago(0, uint64(*st.LastBackupAgeSeconds)))
		} else if st.LastBackupAgeSeconds == nil {
			detail += " Its backup date is invalid or in the future."
		}
	}
	return reminder{Code: "usb-copy", Subject: st.Device, Title: "Copy the backup to the USB drive", Detail: detail, Fix: usbFix(st), Page: "backups", PageName: "Backups", Section: "usb"}
}

// usbFix is how a copy reaches the drive from here: marking one first when
// none is, by itself when the automatic copy is on.
func usbFix(st USBStatus) string {
	where := "lmice GUI, Backups page, Copy to USB now…; or in a terminal: lmice backups usb -y"
	switch {
	case st.Marked == "":
		return fmt.Sprintf("Plug a USB drive into %s and mark it once: lmice backups usb mark /media/%s/DRIVE -y (it may hold other files; lmice uses only its folder %s/ on it); then %s", st.Device, userName(), usbFolder, where)
	case st.UnmountedDevice != "":
		return fmt.Sprintf("Drive %s is connected. Use %s", st.UnmountedDevice, where)
	case st.Auto:
		return fmt.Sprintf("Plug the marked drive into %s: the copy starts by itself; or %s", st.Device, where)
	default:
		return fmt.Sprintf("Plug the marked drive into %s, then %s", st.Device, where)
	}
}

func usbStatusCommand(opts cli.Options, out io.Writer, home string) error {
	st := usbStatus(home, time.Now())
	if opts.JSON {
		return cli.WriteJSON(out, st)
	}
	fmt.Fprintf(out, "USB copy of the backup on %s: %s\n", st.Device, st.Detail)
	if !st.SetUp {
		return nil
	}
	if st.Backup != nil {
		fmt.Fprintf(out, "  backup: %s, %s, made %s (%s)\n", st.Backup.Name, human(st.Backup.Bytes), st.Backup.Made, st.From)
	}
	if st.Drive != "" {
		holds := "nothing of lmice's yet"
		if len(st.DriveCopies) > 0 {
			holds = strings.Join(st.DriveCopies, ", ")
		}
		fmt.Fprintf(out, "  drive:  %s, %s free; holds %s\n", st.Drive, human(st.DriveFree), holds)
		if st.RestoreScript != "" {
			fmt.Fprintf(out, "  restore: on any Linux machine, sh %s (a drill that changes nothing: add --check)\n", st.RestoreScript)
		}
	}
	if len(st.Unmarked) > 0 {
		fmt.Fprintf(out, "  plugged in, not marked: %s\n", strings.Join(st.Unmarked, ", "))
	}
	for _, c := range st.Elsewhere {
		fmt.Fprintf(out, "  elsewhere: %s keeps %s in %s, copied and checked %s\n", c.Device, c.File, c.Path, ago(0, uint64(max(c.AgeSeconds, 0))))
	}
	switch {
	case st.Marked == "":
		fmt.Fprintln(out, "  automatic copy: no drive marked yet (lmice backups usb mark PATH)")
	case st.Auto:
		fmt.Fprintf(out, "  automatic copy: on, at %s and daily at 05:30\n", st.Marked)
	default:
		fmt.Fprintln(out, "  automatic copy: off (lmice backups usb auto on)")
	}
	for _, r := range st.Reminders {
		fmt.Fprintf(out, "For you to do: %s\n  %s\n  %s\n", r.Title, r.Detail, r.Fix)
	}
	return nil
}

// --- marking a drive and the automatic copy ---------------------------------------

func usbMarkCommand(opts cli.Options, out io.Writer, home, path string) (err error) {
	path = filepath.Clean(path)
	var drive *usbMount
	drives := driveMounts(readMounts())
	for i := range drives {
		if drives[i].Path == path {
			drive = &drives[i]
		}
	}
	if drive == nil {
		var places []string
		for _, d := range drives {
			places = append(places, d.Path)
		}
		listed := "none is mounted now"
		if len(places) > 0 {
			listed = "plugged in now: " + strings.Join(places, ", ")
		}
		return fmt.Errorf("%s is not where a drive is mounted (a drive under /media, /run/media or /mnt; %s)", path, listed)
	}
	if !unitPath(path) {
		return fmt.Errorf("%s has a character the automatic copy's unit cannot name (\" \\ %% or a control character): give the drive another name and plug it in again", path)
	}
	folder := filepath.Join(path, usbFolder)
	already := usbMarked(path)
	if _, err := os.Stat(folder); err == nil && !already {
		return fmt.Errorf("%s has a folder %s that lmice did not make (no %s in it): rename that folder, then mark the drive again", path, usbFolder, usbMarker)
	}
	if already {
		// Marked before (here or on another machine): the automatic copy
		// for this place, and the place recorded once it is on.
		fmt.Fprintf(out, "%s is marked already (%s/%s)\n", path, usbFolder, usbMarker)
		if err := scheduleHere(opts, out, usbJob, true, func(home string) (job, error) { return usbJobFor(home, path), nil }); err != nil {
			return err
		}
		state := loadUSBState(home)
		if opts.DryRun {
			return nil
		}
		state.Mount = path
		state.UUID = registeredUUID(drive.Device)
		return saveUSBState(home, state)
	}
	free, _ := usbFree(path)
	question := fmt.Sprintf("Mark the drive at %s (%s, %s, %s free) for lmice's backup copy? Makes the folder %s/ on it with a note inside; nothing else on the drive is read or changed. Also turns on the automatic copy: whenever this drive is mounted at %s, and daily at 05:30 while it stays in.", path, drive.Device, drive.FSType, human(free), usbFolder, path)
	if s, err := loadUSBSettings(home); err == nil {
		if b, err := newestBackup(s); err == nil && free < b.Bytes+int64(len(b.sumText))+usbMargin {
			fmt.Fprintf(out, "note: the drive has %s free and the backup is %s: make room before the first copy\n", human(free), human(b.Bytes))
		}
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("backups.usb.mark", question, err) }()
	if err := markDrive(path, time.Now()); err != nil {
		return err
	}
	state := loadUSBState(home)
	state.UUID = registeredUUID(drive.Device)
	state.Mount, state.Marked = path, time.Now().UTC().Format(time.RFC3339)
	if err := saveUSBState(home, state); err != nil {
		return err
	}
	fmt.Fprintf(out, "marked %s for lmice's backup copy (%s/%s)\n", path, usbFolder, usbMarker)
	yes := opts
	yes.Yes = true
	if err := scheduleHere(yes, out, usbJob, true, func(home string) (job, error) { return usbJobFor(home, path), nil }); err != nil {
		return fmt.Errorf("the drive is marked, but the automatic copy did not go on: %v (lmice backups usb auto on)", err)
	}
	fmt.Fprintln(out, "copy now: lmice backups usb -y (lmice GUI: Backups, Copy to USB now…)")
	return nil
}

// markDrive makes lmice's folder on the drive at path with its note; it
// adds, and touches nothing else on the drive.
func markDrive(path string, now time.Time) error {
	folder := filepath.Join(path, usbFolder)
	if err := os.Mkdir(folder, 0o700); err != nil {
		return err
	}
	note := fmt.Sprintf("This folder holds lmice's copy of the nightly backup (lmice backups usb).\nlmice reads and writes only this folder; the rest of the drive is yours.\nThe backup is encrypted before it is copied, so the drive needs no encryption of its own.\nDelete this folder to stop lmice from using the drive.\n\nmarked: %s\nby: %s\n", now.UTC().Format(time.RFC3339), platform.DeviceName(""))
	if err := writeSynced(filepath.Join(folder, usbMarker), []byte(note)); err != nil {
		return err
	}
	syncDir(folder)
	return nil
}

func usbAutoCommand(opts cli.Options, out io.Writer, home string, on bool) error {
	if !on {
		return switchJob(opts, out, job{Name: usbJob, Switch: usbSwitch}, home, false)
	}
	mount := loadUSBState(home).Mount
	if mount == "" {
		return fmt.Errorf("no drive was marked on this machine yet: plug it in and run lmice backups usb mark /media/%s/DRIVE", userName())
	}
	return scheduleHere(opts, out, usbJob, true, func(home string) (job, error) { return usbJobFor(home, mount), nil })
}

// usbJobFor is the automatic copy: whenever the drive is mounted at mount,
// and daily after the night's backup while it stays in; it reads the backup
// and may write only the drive's lmice-backup folder and lmice's records.
func usbJobFor(home, mount string) job {
	return job{
		Name:     usbJob,
		Does:     "copy the newest backup to the marked USB drive (lmice backups usb)",
		When:     "copy the backup to the USB drive daily at 05:30 while it is plugged in (lmice backups usb auto)",
		Args:     []string{"backups", "usb", "--auto", "--yes"},
		Calendar: "*-*-* 05:30",
		Spread:   15 * time.Minute,
		Mount:    mount,
		Dirs:     []string{filepath.Dir(usbStatePath(home))},
		Service: `ExecStartPre=` + unitLmiceGo(home) + ` backups usb auto mount --yes
TimeoutStartSec=2h
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
# It reads the backup and writes only the drive's lmice-backup folder and lmice's own records.
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths="-` + filepath.Join(mount, usbFolder) + `" "-%h/.local/state/linuxmice"
`,
		Switch: usbSwitch,
		Ask:    fmt.Sprintf("Copy the backup to the marked USB drive by itself: whenever it is mounted at %s, and daily at 05:30 while it stays in? The timer asks UDisks to mount the registered removable filesystem if needed. Writes lmice-backup-usb.service and .timer; it runs as this account, without the network, and may write only %s and lmice's records.", mount, filepath.Join(mount, usbFolder)),
	}
}
