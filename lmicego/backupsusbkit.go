package main

// The USB stick's restore kit (recovery rests on the nightly
// backup, carried on a USB stick with one script on it that brings things
// back up, so only one server needs to run 24/7). It extends
// `lmice backups usb` (backupsusb.go): every copy also keeps, beside the
// encrypted backup in the stick's lmice-backup/ folder, what a fresh Linux
// machine needs to come back as this one, and nothing secret:
//
//	RESTORE.sh, README.txt              the one script to run, and what to do
//	restore-kit/restore-backup.sh       the script `lmice fleet rebuild` runs
//	                                    to put the backup in place (`lmice
//	                                    fleet restore --as THIS --script`), so
//	                                    the stick restores exactly as a rebuild
//	restore-kit/install/                the install site's lmice release for
//	                                    Linux with its signature (install.sh
//	                                    checks it offline, LMICE_BASE=file://)
//	restore-kit/programs/NAME-VER.tar.gz the GUI and the sign-in service as
//	                                    installed here (micedale, and the service's)
//	restore-kit/units/                  their user units
//	restore-kit/services/               the services integration's code and
//	                                    its command (the backup holds only
//	                                    its commit), from its component
//	restore-kit/age                     age, for a machine without it
//	restore-kit/SHA256SUMS              what RESTORE.sh checks first
//
// The backup key is never written: RESTORE.sh asks for it. The kit is
// written only when it changed (its SHA256SUMS differ), into a new folder
// read back from the drive before it takes the old one's place.
//
// RESTORE.sh runs on a fresh machine before lmice is there, so what it needs
// of the services integration (ADR 0114: the first component answering
// services.status with a code folder) and of the fleet file (restore_first,
// the service started before the rest; backup_marker) is written into it
// when the kit is made.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed usbrestore.sh
var usbRestoreTemplate string

//go:embed usbreadme.txt
var usbReadmeTemplate string

const (
	usbKitDir     = "restore-kit"
	usbRestoreSh  = "RESTORE.sh"
	usbReadme     = "README.txt"
	usbKitSums    = "SHA256SUMS"
	usbKitScript  = "restore-backup.sh"
	usbKitMargin  = 1 << 20
	usbKitProgram = "programs"
)

// What the kit is made of on this machine (variables: the tests replace
// them, so a test never reads /opt or runs lmice).
var (
	// usbRoot goes before the services integration's code folder and its
	// command's path where the kit reads them (the tests' own folder).
	usbRoot = ""
	// usbFleet is the fleet file's [fleet] settings.
	usbFleet = fleetSettings
	// usbKitTools are the essentials' programs, as installed in
	// ~/.local/opt/NAME/VERSION: the GUI and the sign-in service (the
	// integration answering identity.access, ADR 0114), and usbKitUnits
	// their user units.
	usbKitTools = func() []string {
		tools := []string{"micedale"}
		if a, ok := bridgeFor(componentsDir(), "identity.access", nil); ok {
			tools = append(tools, a.Command)
		}
		return tools
	}
	usbKitUnits = []string{"micedale.service", "linuxmice-identity.service"}
	// usbRestoreScript is the script `lmice fleet rebuild` runs on the
	// target to put a backup in place, read from the whole lmice.
	usbRestoreScript = func(role string) ([]byte, error) {
		out, err := exec.Command(lmiceBinary(), "fleet", "restore", "--as", role, "--script").Output()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) && len(exit.Stderr) > 0 {
				return nil, fmt.Errorf("lmice fleet restore --as %s --script: %s", role, strings.TrimSpace(string(exit.Stderr)))
			}
			return nil, fmt.Errorf("lmice fleet restore --as %s --script: %v", role, err)
		}
		return out, nil
	}
	usbAgePath = func() (string, error) { return exec.LookPath("age") }
)

// kitFile is one file of the kit, its path relative to restore-kit/ (or to
// lmice-backup/ for the top ones).
type kitFile struct {
	Path string
	Data []byte
	Exec bool
}

// usbKit is what a copy did with the kit (USBCopy.Kit).
type usbKit struct {
	Written bool     `json:"written"`
	Files   int      `json:"files"`
	Bytes   int64    `json:"bytes"`
	Lmice   string   `json:"lmice,omitempty"`
	Missing []string `json:"missing"`
	Detail  string   `json:"detail"`
}

// buildKit gathers the kit in memory (about 40 MB), from this machine.
func buildKit(home, role, pattern string) (kit, top []kitFile, info usbKit, err error) {
	info.Missing = []string{}
	script, err := usbRestoreScript(role)
	if err != nil {
		return nil, nil, info, err
	}
	kit = append(kit, kitFile{Path: usbKitScript, Data: script})
	site := defaultSiteDir(home)
	install, version, err := kitInstall(site)
	if err != nil {
		return nil, nil, info, err
	}
	info.Lmice = version
	kit = append(kit, install...)
	for _, tool := range usbKitTools() {
		f, err := kitProgram(home, tool)
		if err != nil {
			return nil, nil, info, err
		}
		if f == nil {
			info.Missing = append(info.Missing, tool)
			continue
		}
		kit = append(kit, *f)
	}
	for _, unit := range usbKitUnits {
		data, err := os.ReadFile(filepath.Join(home, ".config", "systemd", "user", unit))
		if errors.Is(err, fs.ErrNotExist) {
			info.Missing = append(info.Missing, unit)
			continue
		}
		if err != nil {
			return nil, nil, info, err
		}
		kit = append(kit, kitFile{Path: "units/" + unit, Data: data})
	}
	values := map[string]string{}
	if a, ok := kitServices(); ok {
		code := usbRoot + a.Code
		if st, err := os.Stat(code); err == nil && st.IsDir() {
			data, err := tarGz(code, filepath.Base(a.Code), func(rel string) bool {
				// This archive is readable without the backup key.
				name := filepath.Base(rel)
				switch name {
				case ".git", "target", "node_modules", ".cache", ".env":
					return true
				}
				return strings.HasPrefix(name, ".env.") && name != ".env.example"
			})
			if err != nil {
				return nil, nil, info, fmt.Errorf("%s's code (%s): %v", a.Name, a.Code, err)
			}
			kit = append(kit, kitFile{Path: "services/code.tar.gz", Data: data})
			values = map[string]string{"NAME": a.Name, "COMMAND": a.Command, "CODE": a.Code, "STATE": a.State, "PROGRAM": strings.Join(a.Copies["program"], ""),
				"START": strings.Join(a.Caps[servicesStart], " "), "STOP": strings.Join(a.Caps[servicesStop], " "), "LOGS": strings.Join(a.Caps[servicesLogs], " ")}
			for _, dir := range []string{"/usr/local/bin", "/usr/bin"} {
				if wrapper, err := os.ReadFile(usbRoot + dir + "/" + a.Command); err == nil {
					kit = append(kit, kitFile{Path: "services/command", Data: wrapper, Exec: true})
					values["WRAPPER"] = dir + "/" + a.Command
					break
				}
			}
		} else {
			info.Missing = append(info.Missing, a.Name+"'s code")
		}
	}
	settings := usbFleet()
	values["MARKER"], values["FIRST"] = settings["backup_marker"], settings["restore_first"]
	for key, v := range values {
		if strings.ContainsAny(v, "'\n\\") {
			return nil, nil, info, fmt.Errorf("the restore kit's %s (%q) would break RESTORE.sh: a quote, backslash or line in it", strings.ToLower(key), v)
		}
	}
	if path, err := usbAgePath(); err == nil {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, info, err
		}
		kit = append(kit, kitFile{Path: "age", Data: data, Exec: true})
	} else {
		info.Missing = append(info.Missing, "age")
	}
	sort.Slice(kit, func(i, j int) bool { return kit[i].Path < kit[j].Path })
	var sums strings.Builder
	for _, f := range kit {
		h := sha256.Sum256(f.Data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), f.Path)
	}
	kit = append(kit, kitFile{Path: usbKitSums, Data: []byte(sums.String())})
	pairs := []string{"@ROLE@", role, "@SOURCE_HOME@", home, "@PATTERN@", pattern}
	for _, key := range []string{"NAME", "COMMAND", "CODE", "STATE", "PROGRAM", "WRAPPER", "START", "STOP", "LOGS", "FIRST", "MARKER"} {
		pairs = append(pairs, "@"+key+"@", values[key])
	}
	r := strings.NewReplacer(pairs...)
	top = []kitFile{
		{Path: usbRestoreSh, Data: []byte(r.Replace(usbRestoreTemplate)), Exec: true},
		{Path: usbReadme, Data: []byte(r.Replace(usbReadmeTemplate))},
	}
	for _, f := range append(kit, top...) {
		info.Files++
		info.Bytes += int64(len(f.Data))
	}
	return kit, top, info, nil
}

// kitServices is the services integration a stick restore brings back:
// the first component answering services.status with its code and state
// folders and its program in that code folder ([bridge.copies] program).
func kitServices() (bridgeAnswer, bool) {
	for _, a := range bridgesFor(componentsDir(), servicesStatus, nil) {
		program := strings.Join(a.Copies["program"], "")
		if strings.HasPrefix(a.Code, "/") && strings.HasPrefix(a.State, "/") && program != "" && !strings.HasPrefix(program, "/") && !strings.Contains(program, "..") {
			return a, true
		}
	}
	return bridgeAnswer{}, false
}

// kitInstall is the install site's install.sh and its newest lmice for
// Linux, with `latest` naming only those builds.
func kitInstall(site string) ([]kitFile, string, error) {
	raw, err := os.ReadFile(filepath.Join(site, siteTool, "latest"))
	if err != nil {
		return nil, "", fmt.Errorf("no lmice release on this machine's install site (%s): lmice tools installer build -y makes it", site)
	}
	lines := strings.Fields(string(raw))
	if len(lines) < 2 || !cli.PlainName(lines[0]) {
		return nil, "", fmt.Errorf("%s names no version", filepath.Join(site, siteTool, "latest"))
	}
	version := lines[0]
	var targets []string
	for _, t := range lines[1:] {
		if strings.HasPrefix(t, "linux-") && cli.PlainName(t) {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return nil, "", fmt.Errorf("the install site's lmice %s has no build for Linux", version)
	}
	script, err := os.ReadFile(filepath.Join(site, "install.sh"))
	if err != nil {
		return nil, "", fmt.Errorf("the install site has no install.sh (%v): lmice tools installer build -y makes it", err)
	}
	files := []kitFile{
		{Path: "install/install.sh", Data: script},
		{Path: "install/" + siteTool + "/latest", Data: []byte(version + "\n" + strings.Join(targets, "\n") + "\n")},
	}
	for _, t := range targets {
		for _, part := range []string{"", ".sha256", ".sha256.minisig"} {
			name := fmt.Sprintf("%s-%s-%s.tar.gz%s", siteTool, version, t, part)
			data, err := os.ReadFile(filepath.Join(site, siteTool, version, name))
			if err != nil {
				return nil, "", fmt.Errorf("the install site lacks %s: %v", name, err)
			}
			files = append(files, kitFile{Path: "install/" + siteTool + "/" + version + "/" + name, Data: data})
		}
	}
	return files, version, nil
}

// kitProgram is a program as installed here (~/.local/bin/NAME a link into
// ~/.local/opt/NAME/VERSION/bin), packed as NAME-VERSION.tar.gz; nil when
// it is not installed.
func kitProgram(home, tool string) (*kitFile, error) {
	link, err := os.Readlink(filepath.Join(home, ".local", "bin", tool))
	if err != nil {
		return nil, nil
	}
	if !filepath.IsAbs(link) {
		link = filepath.Join(home, ".local", "bin", link)
	}
	dir := filepath.Dir(filepath.Dir(link))
	version := filepath.Base(dir)
	if filepath.Base(filepath.Dir(link)) != "bin" || filepath.Dir(dir) != filepath.Join(home, ".local", "opt", tool) || !cli.PlainName(version) {
		return nil, nil
	}
	data, err := tarGz(dir, "", nil)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %v", tool, version, err)
	}
	return &kitFile{Path: usbKitProgram + "/" + tool + "-" + version + ".tar.gz", Data: data}, nil
}

// tarGz packs dir (its regular files, folders and links) under prefix, the
// same bytes for the same files: names sorted, owners left out, gzip without
// a time, so an unchanged kit is seen as unchanged.
func tarGz(dir, prefix string, skip func(rel string) bool) ([]byte, error) {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if skip != nil && skip(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		name := rel
		if prefix != "" {
			name = prefix + "/" + rel
		}
		hdr := &tar.Header{Name: name, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime().UTC().Truncate(1e9), Format: tar.FormatPAX}
		switch {
		case d.IsDir():
			hdr.Typeflag, hdr.Name = tar.TypeDir, name+"/"
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, target
		case info.Mode().IsRegular():
			hdr.Typeflag, hdr.Size = tar.TypeReg, info.Size()
		default:
			return nil
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeKit puts the kit on the drive's lmice-backup folder when it differs
// from the one there: into .restore-kit.new, each file read back from the
// drive and checked, then in the old one's place; RESTORE.sh and README.txt
// each through a new name. Nothing outside the folder is touched.
func writeKit(folder string, kit, top []kitFile, info *usbKit) error {
	same := true
	for _, f := range append([]kitFile{kit[len(kit)-1]}, top...) {
		path := filepath.Join(folder, usbKitDir, f.Path)
		if f.Path == usbRestoreSh || f.Path == usbReadme {
			path = filepath.Join(folder, f.Path)
		}
		if have, err := os.ReadFile(path); err != nil || !bytes.Equal(have, f.Data) {
			same = false
			break
		}
	}
	// SHA256SUMS alone could be right over damaged files: they are checked too.
	if same {
		for _, f := range kit[:len(kit)-1] {
			sum, err := sumOnDrive(filepath.Join(folder, usbKitDir, filepath.FromSlash(f.Path)))
			h := sha256.Sum256(f.Data)
			if err != nil || sum != hex.EncodeToString(h[:]) {
				same = false
				break
			}
		}
	}
	if same {
		info.Detail = "the restore kit on the drive is up to date"
		return nil
	}
	free, err := usbFree(folder)
	if err != nil {
		return fmt.Errorf("the room on the drive: %v", err)
	}
	if need := info.Bytes + usbKitMargin; free < need {
		return fmt.Errorf("the restore kit (%s) does not fit on the drive (%s free); make room and run it again (the backup's copy stands)", human(need), human(free))
	}
	work := filepath.Join(folder, ".restore-kit.new")
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	for _, f := range kit {
		path := filepath.Join(work, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := writeSynced(path, f.Data); err != nil {
			os.RemoveAll(work)
			return fmt.Errorf("writing the restore kit's %s: %v", f.Path, err)
		}
		if f.Exec {
			_ = os.Chmod(path, 0o755)
		}
	}
	for _, f := range kit {
		sum, err := sumOnDrive(filepath.Join(work, filepath.FromSlash(f.Path)))
		h := sha256.Sum256(f.Data)
		if err != nil || sum != hex.EncodeToString(h[:]) {
			os.RemoveAll(work)
			return fmt.Errorf("the restore kit's %s read back from the drive does not match (%v): it was removed; check the drive and run it again", f.Path, err)
		}
	}
	final, old := filepath.Join(folder, usbKitDir), filepath.Join(folder, ".restore-kit.old")
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if _, err := os.Stat(final); err == nil {
		if err := os.Rename(final, old); err != nil {
			return err
		}
	}
	if err := os.Rename(work, final); err != nil {
		return err
	}
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	for _, f := range top {
		part := filepath.Join(folder, "."+f.Path+".part")
		if err := writeSynced(part, f.Data); err != nil {
			os.Remove(part)
			return err
		}
		if f.Exec {
			_ = os.Chmod(part, 0o755)
		}
		if err := os.Rename(part, filepath.Join(folder, f.Path)); err != nil {
			return err
		}
	}
	syncDir(folder)
	info.Written = true
	info.Detail = fmt.Sprintf("the restore kit is on the drive (%s, %d files; lmice %s): sh %s", human(info.Bytes), info.Files, info.Lmice, filepath.Join(folder, usbRestoreSh))
	return nil
}

// refreshKit builds the kit for this machine and writes it to the drive's
// folder when it changed.
func refreshKit(folder, home, pattern string) (usbKit, error) {
	kit, top, info, err := buildKit(home, platform.DeviceName(""), pattern)
	if err != nil {
		return info, fmt.Errorf("the restore kit: %v", err)
	}
	if err := writeKit(folder, kit, top, &info); err != nil {
		return info, err
	}
	if len(info.Missing) > 0 {
		info.Detail += "; not on this machine, so not in the kit: " + strings.Join(info.Missing, ", ")
	}
	return info, nil
}
