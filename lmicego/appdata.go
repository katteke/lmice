// lmice appdata on lmice.exe: what packaged apps hid in their own copy of
// AppData. Windows keeps a new file that a packaged app (an MSIX app, such
// as a coding agent's desktop app) or any program it starts writes under
// AppData in that app's own folder (Packages\APP\LocalCache\Local or
// Roaming) and shows it to that app alone: a program installed, a setting
// written or a log kept from inside one is missing for every other program
// on the PC (learn.microsoft.com/windows/msix/desktop/desktop-to-uwp-behind-the-scenes,
// read 2026-11-27). lmice appdata lists, per app and folder, the files
// there that the real AppData does not have; lmice appdata copy APP FOLDER
// copies them out, never over a file that is there, the app's copy kept.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const appDataSchema = "linuxmice.appdata.v1"

// HiddenFolder is one folder of a packaged app's AppData copy.
type HiddenFolder struct {
	App string `json:"app"`
	// Folder is Local\NAME or Roaming\NAME.
	Folder string `json:"folder"`
	Files  int    `json:"files"`
	// HiddenOnly are the files the real AppData does not have.
	HiddenOnly int    `json:"hidden_only"`
	Bytes      int64  `json:"hidden_bytes"`
	Newest     string `json:"newest"`
	// Own: the folder bears the app's own name (Roaming\Codex of
	// OpenAI.Codex_...), the app's own data, which other programs do not
	// need; listed, not counted as found.
	Own  bool   `json:"own"`
	Copy string `json:"copy,omitempty"`
}

// AppDataReport is lmice appdata's answer.
type AppDataReport struct {
	SchemaVersion string         `json:"schema_version"`
	Device        string         `json:"device"`
	Status        string         `json:"status"`
	Detail        string         `json:"detail"`
	Folders       []HiddenFolder `json:"folders"`
}

// appDataRoots is where the AppData copies are, and the real AppData each
// part stands for; "" when Windows' variables do not say.
type appDataRoots struct {
	packages, local, roaming string
}

func appDataRootsHere() appDataRoots {
	local := os.Getenv("LOCALAPPDATA")
	r := appDataRoots{local: local, roaming: os.Getenv("APPDATA")}
	if local != "" {
		r.packages = filepath.Join(local, "Packages")
	}
	return r
}

// appDataParts are the parts of AppData Windows keeps a copy of.
var appDataParts = []string{"Local", "Roaming"}

func (r appDataRoots) real(part string) string {
	if part == "Local" {
		return r.local
	}
	return r.roaming
}

// packagedHere is the packaged app this program runs inside, "" when none
// (appdata_windows.go asks Windows).
var packagedHere = currentPackage

// errPackagedHere: inside a packaged app Windows shows AppData merged with
// that app's copy, so nothing can be told apart, a file copied out lands
// in the copy again, and what is removed may be the app's copy only;
// command is what to run in a PowerShell of the person's own.
func errPackagedHere(app, command string) error {
	return fmt.Errorf("this lmice.exe runs inside the packaged app %s: Windows shows it AppData merged with that app's own copy, so what is there cannot be told apart here; run %s in a PowerShell of your own (Start, PowerShell)", app, command)
}

// cmdAppdata is `lmice appdata` in the command table (main.go): its help and how it runs.
var cmdAppdata = Command{
	Name:       "appdata",
	About:      "What packaged apps hid in their own copy of this Windows PC's AppData: Windows keeps a new file that a packaged app (an MSIX app such as a coding agent's desktop app) or a program it starts writes under AppData in that app's folder and shows it to that app alone, so a program installed, a setting written or a log kept from inside one is missing for every other program; per app and folder the files only it sees, and the line that copies them out (never over a file that is there, the app's copy kept). Run in a PowerShell of your own: inside a packaged app Windows shows the two merged",
	Example:    "lmice appdata; lmice appdata -o json; lmice appdata copy APP Roaming\\NAME -n; lmice appdata copy APP Roaming\\NAME -y",
	Data:       dataShows,
	words:      true,
	options:    "Options: -o json; copy APP FOLDER (FOLDER as Local\\NAME or Roaming\\NAME, as the list names it), -n, -y\n",
	run:        runAppData,
	ownMachine: true,
	Systems:    []string{"windows"},
}

func runAppData(opts cli.Options, out io.Writer) error {
	if !platform.NativeWindows {
		return cli.UsageError("lmice appdata is lmice.exe's: it reads what packaged apps hid in their copy of a Windows PC's AppData")
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice appdata on %s reads this PC alone", platform.GoOnlyName()))
	}
	if app := packagedHere(); app != "" {
		return errPackagedHere(app, "lmice appdata")
	}
	roots := appDataRootsHere()
	if roots.packages == "" || roots.roaming == "" {
		return errors.New("LOCALAPPDATA or APPDATA is not set, so this PC's AppData is not known")
	}
	switch {
	case len(opts.Rest) == 0:
		return appDataList(opts, out, roots)
	case opts.Rest[0] == "copy" && len(opts.Rest) == 3:
		return appDataCopy(opts, out, roots, opts.Rest[1], opts.Rest[2])
	}
	return cli.UsageError("lmice appdata lists; lmice appdata copy APP FOLDER -y copies one folder out (APP and FOLDER as the list names them, FOLDER as Local\\NAME or Roaming\\NAME)")
}

// hiddenFolders reads every packaged app's AppData copy: per top folder of
// Local and Roaming, its files and those the real AppData does not have.
// A folder whose files are all there too is left out.
func hiddenFolders(r appDataRoots) ([]HiddenFolder, error) {
	apps, err := os.ReadDir(r.packages)
	if err != nil {
		return nil, err
	}
	var found []HiddenFolder
	for _, app := range apps {
		if !app.IsDir() {
			continue
		}
		for _, part := range appDataParts {
			cache := filepath.Join(r.packages, app.Name(), "LocalCache", part)
			tops, err := os.ReadDir(cache)
			if err != nil {
				continue
			}
			for _, top := range tops {
				if !top.IsDir() {
					continue
				}
				h := HiddenFolder{App: app.Name(), Folder: part + `\` + top.Name(), Own: ownFolder(app.Name(), top.Name())}
				var newest time.Time
				_ = filepath.WalkDir(filepath.Join(cache, top.Name()), func(path string, d fs.DirEntry, err error) error {
					if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
						return nil
					}
					h.Files++
					rel, _ := filepath.Rel(cache, path)
					if _, err := os.Lstat(filepath.Join(r.real(part), rel)); err == nil {
						return nil
					}
					h.HiddenOnly++
					if info, err := d.Info(); err == nil {
						h.Bytes += info.Size()
						if info.ModTime().After(newest) {
							newest = info.ModTime()
						}
					}
					return nil
				})
				if h.HiddenOnly == 0 {
					continue
				}
				h.Newest = newest.Format("2006-01-02 15:04")
				h.Copy = fmt.Sprintf(`lmice appdata copy %s %s -y`, h.App, h.Folder)
				found = append(found, h)
			}
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].Newest > found[j].Newest })
	return found, nil
}

// ownFolder: a folder named as its app is (Claude in Claude_HASH, Codex
// in OpenAI.Codex_HASH), the app's own data.
func ownFolder(app, folder string) bool {
	name := strings.ToLower(strings.SplitN(app, "_", 2)[0])
	folder = strings.ToLower(folder)
	for _, word := range strings.FieldsFunc(name, func(r rune) bool { return r == '.' || r == '-' }) {
		if len(word) > 2 && word == folder {
			return true
		}
	}
	return false
}

func appDataList(opts cli.Options, out io.Writer, r appDataRoots) error {
	found, err := hiddenFolders(r)
	if err != nil {
		return err
	}
	report := AppDataReport{SchemaVersion: appDataSchema, Device: platform.DeviceName(""), Status: "ok", Folders: found}
	if found == nil {
		report.Folders = []HiddenFolder{}
	}
	others := 0
	for _, h := range found {
		if !h.Own {
			others++
		}
	}
	report.Detail = "no packaged app keeps a file in its AppData copy that the real AppData lacks, beyond its own data"
	if others > 0 {
		report.Status = "found"
		report.Detail = fmt.Sprintf("%d folders hold files only a packaged app sees: what a program started from inside it installed, set or wrote; each one's copy line brings its files out where every program sees them, the app's copy kept", others)
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "AppData hidden by packaged apps on %s: %s\n", report.Device, report.Detail)
		for _, own := range []bool{false, true} {
			if own && len(found) > others {
				fmt.Fprintf(out, "\nEach app's own data, which other programs do not need:\n")
			}
			for _, h := range found {
				if h.Own != own {
					continue
				}
				fmt.Fprintf(out, "\n  %s  %s\n    %d of %d files only there (%s), newest %s\n", h.App, h.Folder, h.HiddenOnly, h.Files, humanBytes(h.Bytes), h.Newest)
				if !own {
					fmt.Fprintf(out, "    %s\n", h.Copy)
				}
			}
		}
	}
	if others > 0 {
		return cli.ErrFound
	}
	return nil
}

// appNamePattern is a package's folder name (Name_PublisherHash), a folder
// one of its top folders' names: nothing that climbs out.
var (
	appNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	appFolderPattern = regexp.MustCompile(`^(Local|Roaming)[\\/]([^\\/:*?"<>|]+)$`)
)

func appDataCopy(opts cli.Options, out io.Writer, r appDataRoots, app, folder string) (err error) {
	m := appFolderPattern.FindStringSubmatch(folder)
	if !appNamePattern.MatchString(app) || m == nil || m[2] == "." || m[2] == ".." {
		return cli.UsageError(fmt.Sprintf("%s %s is not an app and folder lmice appdata lists (FOLDER is Local\\NAME or Roaming\\NAME)", app, folder))
	}
	part, name := m[1], m[2]
	from := filepath.Join(r.packages, app, "LocalCache", part, name)
	to := filepath.Join(r.real(part), name)
	var files []string
	var bytes int64
	_ = filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, _ := filepath.Rel(from, path)
		if _, err := os.Lstat(filepath.Join(to, rel)); err == nil {
			return nil
		}
		files = append(files, rel)
		if info, err := d.Info(); err == nil {
			bytes += info.Size()
		}
		return nil
	})
	if len(files) == 0 {
		fmt.Fprintf(out, "Nothing to copy: %s holds no file that %s lacks.\n", from, to)
		return nil
	}
	question := fmt.Sprintf("Copy %d files (%s) that only %s sees from %s to %s, where every program sees them? A file already there is never replaced, and the app's copy stays as it is", len(files), humanBytes(bytes), app, from, to)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() {
		changes.Record("appdata.copy", changes.Command(os.Args[1:]), question, platform.DeviceName(""), err)
	}()
	copied := 0
	for _, rel := range files {
		dst := filepath.Join(to, rel)
		if err := copyNew(filepath.Join(from, rel), dst); err != nil {
			return fmt.Errorf("%d of %d copied; %s: %v", copied, len(files), dst, err)
		}
		copied++
	}
	fmt.Fprintf(out, "Copied %d files to %s; %s keeps its own copy.\n", copied, to, app)
	return nil
}

// copyNew copies one file to a path that is not there, keeping its time;
// it never replaces a file (O_EXCL).
func copyNew(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, in); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chtimes(to, info.ModTime(), info.ModTime())
}
