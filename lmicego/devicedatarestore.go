package main

// lmice space data restore and lmice space data pull: a device's data,
// backed up by lmice space data save (devicedata.go), back on a machine,
// and its copies off the machine that made them.
//
//	lmice space data restore -d NEW --from D [--key-on H] [-y|-n] [-o json]
//	lmice space data pull [--from HOST] [-y|-n] [-o json]
//
// restore takes D's newest backup in this machine's ~/Backups/device-data/D
// (its home archive and, where save could read as root, its root archive),
// checks each against its .sha256, and streams it, still encrypted, into
// age -d with the backup key, here when this machine holds it, else on H
// over the fleet's SSH (the key never leaves the device it is on, as
// lmice backups verify and lmice standby take-over --key-on do), and the
// plaintext straight on into tar on NEW over the fleet's SSH. Nothing is
// written in the clear anywhere but on NEW. There each archive unpacks
// into a folder of its own beside the places (home: ~/.local/share/
// linuxmice/restore-STAMP-home; root: /var/lib/linuxmice-restore-STAMP-
// root), and each place in the archive's list (dataPlacesFile) is moved
// into its own place: what is there is kept beside it as
// PLACE.pre-restore-STAMP, as lmice's other restores do; nothing is
// overwritten or deleted (an empty folder in its way, such as the one
// docker volume create makes, is taken away). A Docker volume is made
// again by its name with its compose labels, its data put into its mount
// point; the containers of its compose project are stopped while that
// happens and started again, and a compose project the archive names
// whose compose file is on NEW and that has no containers there is
// brought up (docker compose up -d).
//
// pull copies the backups save made on HOST (the fleet's release host by
// default) into this machine's ~/Backups/device-data, run on the machine
// that holds the backup key, so a device's data is off the machine that
// made it: the newest two backups of each device, each file checked
// against its .sha256 before it takes its name; older copies here go
// (HOST keeps its own). lmice backups pull runs it on a machine that holds
// the key, and lmice backups shows the copies.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dataRestoreSchema = "linuxmice.space.data.restore.v1"
	dataPullSchema    = "linuxmice.space.data.pull.v1"
	// dataPullKeep is how many backups of each device a pull keeps here.
	dataPullKeep = 2
)

// dataArchiveName is a save's file: DEVICE-STAMP-PART.tar.gz.age.
var dataArchiveName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,63})-([0-9]{8}-[0-9]{6})-(home|root)\.tar\.gz\.age$`)

// dataSet is one backup of a device: its stamp and its archives (home,
// root), as names in its folder.
type dataSet struct {
	Device string            `json:"device"`
	Stamp  string            `json:"stamp"`
	Files  map[string]string `json:"files"`
}

// dataSets are the backups in a device's folder of names, newest first.
func dataSets(device string, names []string) []dataSet {
	by := map[string]*dataSet{}
	for _, name := range names {
		m := dataArchiveName.FindStringSubmatch(name)
		if m == nil || m[1] != device {
			continue
		}
		s := by[m[2]]
		if s == nil {
			s = &dataSet{Device: device, Stamp: m[2], Files: map[string]string{}}
			by[m[2]] = s
		}
		s.Files[m[3]] = name
	}
	out := make([]dataSet, 0, len(by))
	for _, s := range by {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Stamp > out[j].Stamp })
	return out
}

// dataRestoreArgs reads restore's words: --from D and --key-on H.
func dataRestoreArgs(rest []string) (from, keyOn string, err error) {
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		switch {
		case (w == "--from" || w == "--key-on") && i+1 < len(rest) && cli.PlainName(rest[i+1]):
			i++
			if w == "--from" {
				from = rest[i]
			} else {
				keyOn = rest[i]
			}
		default:
			return "", "", cli.UsageError(fmt.Sprintf("lmice space data restore: unexpected %q (lmice space data restore -d NEW --from D [--key-on H] [-y|-n])", w))
		}
	}
	if from == "" {
		return "", "", cli.UsageError("whose data comes back? lmice space data restore -d NEW --from D")
	}
	return from, keyOn, nil
}

// DataRestored is what a restore did, part by part.
type DataRestored struct {
	Schema string `json:"schema_version"`
	From   string `json:"from"`
	Device string `json:"device"`
	Stamp  string `json:"stamp"`
	// OpenedOn is where the backup key opened it.
	OpenedOn string            `json:"opened_on"`
	Parts    []DataRestorePart `json:"parts"`
}

// DataRestorePart is one archive's restore on the device.
type DataRestorePart struct {
	Part     string   `json:"part"`
	File     string   `json:"file"`
	Restored []string `json:"restored"`
	// Aside: what was there before, kept as .pre-restore-STAMP.
	Aside   []string `json:"aside"`
	Started []string `json:"started,omitempty"`
	Failed  []string `json:"failed,omitempty"`
	// Left is the unpacking folder when something stayed in it.
	Left string `json:"left,omitempty"`
}

// dataRestoreScript is NEW's side of one archive: unpack standard input
// into STAGE, then move each listed place into BASE/PLACE, keeping what
// is there. Lines: restored=, aside=, stopped=, started=, failed=,
// missing=, left=, error=.
func dataRestoreScript(stamp, part string) string {
	base, stage := `$HOME`, `$HOME/.local/share/linuxmice/restore-`+stamp+`-home`
	if part == "root" {
		base, stage = ``, `/var/lib/linuxmice-restore-`+stamp+`-root`
	}
	return `set -u
stamp=` + stamp + `
base="` + base + `"
s="` + stage + `"
[ -e "$s" ] && { echo "error=$s is there already, left by an earlier restore: look inside, then move it away"; exit 3; }
mkdir -p "$s" && chmod 700 "$s" || { echo "error=$s could not be made"; exit 3; }
tar -xzf - -C "$s" || { echo "error=tar could not unpack the archive; what arrived is in $s"; exit 3; }
[ -f "$s/` + dataPlacesFile + `" ] || { echo "error=the archive holds no list of its places; what arrived is in $s"; exit 3; }
D=
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1 </dev/null; then D=docker; elif sudo -n docker info >/dev/null 2>&1 </dev/null; then D="sudo -n docker"; fi
fi
stopped=
tab=$(printf '\t')
while IFS="$tab" read -r kind rel name project key; do
  case "$kind" in
  compose)
    # rel is the project, name its compose files (~/ is this home).
    [ -n "$D" ] || continue
    [ -n "$($D ps -aq --filter "label=com.docker.compose.project=$rel" </dev/null)" ] && continue
    args=; ok=1
    for f in $(printf '%s' "$name" | tr ',' ' '); do
      case "$f" in "~/"*) f="$H/${f#"~/"}" ;; esac
      [ -f "$f" ] || ok=
      args="$args -f $f"
    done
    if [ -n "$ok" ] && [ -n "$args" ] && $D compose -p "$rel" $args up -d >/dev/null 2>&1 </dev/null; then echo "started=$rel"; else echo "failed=compose project $rel: its compose file is not here or it did not start"; fi
    continue ;;
  path|volume) ;;
  *) continue ;;
  esac
  case "/$rel/" in */../*|//*) echo "failed=$rel: refused"; continue ;; esac
  { [ -e "$s/$rel" ] || [ -L "$s/$rel" ]; } || { echo "missing=$rel"; continue; }
  t="$base/$rel"
  if [ "$kind" = volume ] && [ -n "$D" ]; then
    if [ -n "$project" ]; then
      ids=$($D ps -q --filter "label=com.docker.compose.project=$project" </dev/null)
      if [ -n "$ids" ] && $D stop $ids >/dev/null </dev/null; then stopped="$stopped $ids"; echo "stopped=$project"; fi
      $D volume inspect "$name" >/dev/null 2>&1 </dev/null || $D volume create --label "com.docker.compose.project=$project" --label "com.docker.compose.volume=$key" "$name" >/dev/null </dev/null
    else
      $D volume inspect "$name" >/dev/null 2>&1 </dev/null || $D volume create "$name" >/dev/null </dev/null
    fi
    m=$($D volume inspect -f '{{.Mountpoint}}' "$name" 2>/dev/null </dev/null) && [ -n "$m" ] && t=$m
  fi
  if [ -d "$t" ] && [ ! -L "$t" ] && [ -z "$(ls -A "$t" 2>/dev/null)" ]; then
    rmdir "$t"
  elif [ -e "$t" ] || [ -L "$t" ]; then
    # A name an earlier restore took gets a number: mv would move the
    # place into that folder.
    a="$t.pre-restore-$stamp"; n=1
    while [ -e "$a" ] || [ -L "$a" ]; do n=$((n + 1)); a="$t.pre-restore-$stamp-$n"; done
    mv "$t" "$a" || { echo "failed=$t: what is there could not be moved aside"; continue; }
    echo "aside=$a"
  fi
  if mkdir -p "$(dirname "$t")" && mv "$s/$rel" "$t"; then echo "restored=$t"; else echo "failed=$t"; fi
done < "$s/` + dataPlacesFile + `"
if [ -n "$stopped" ]; then $D start $stopped >/dev/null </dev/null && echo "started=the stopped containers"; fi
rm -f "$s/` + dataPlacesFile + `"
find "$s" -depth -type d -empty -exec rmdir {} \; 2>/dev/null
[ -e "$s" ] && echo "left=$s"
exit 0
`
}

// dataPipe runs script on m with sh -c (under sudo -n for root, with H
// the account's home), stdin as its input and its output into stdout; a
// variable the tests replace.
var dataPipe = func(m Machine, this, script string, root bool, stdin io.Reader, stdout io.Writer) (int, string, error) {
	line := "H=\"$HOME\" sh -c " + shellQuote(script)
	if root {
		line = "h=\"$HOME\"; sudo -n env H=\"$h\" sh -c " + shellQuote(script)
	}
	var cmd *exec.Cmd
	if m.ID == this {
		cmd = exec.Command("sh", "-c", line)
	} else {
		if len(m.SSH) == 0 {
			return -1, "", errors.New("lmice fleet list gives no SSH command")
		}
		cmd = exec.Command(m.SSH[0], append(append([]string{}, m.SSH[1:]...), line)...)
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	var stderr limitedBuffer
	stderr.limit = 64 << 10
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	timer := time.AfterFunc(dataSaveTimeout, func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	defer timer.Stop()
	var err error
	if m.ID == this {
		err = cmd.Run()
	} else {
		err = runSSHClient(cmd)
	}
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return code, stderr.String(), err
}

// dataDecryptScript opens an age file on standard input with the backup
// key of the account it runs as (Homebrew's age where PATH lacks it).
const dataDecryptScript = `PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
k="$HOME/` + verifyKey + `"
[ -r "$k" ] || { echo "no backup key at ~/` + verifyKey + `" >&2; exit 4; }
exec age -d -i "$k"`

// runSpaceDataRestore is `lmice space data restore`.
func runSpaceDataRestore(opts cli.Options, out io.Writer, rest []string) (err error) {
	from, keyOn, err := dataRestoreArgs(rest)
	if err != nil {
		return err
	}
	if opts.Fleet || len(opts.Devices) != 1 {
		return cli.UsageError("lmice space data restore puts the data on one device: -d NEW --from D")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	target, err := findMachine(machines, opts.Devices[0])
	if err != nil {
		return err
	}
	switch {
	case target.Windows:
		return errors.New(notForWindows(target.ID))
	case target.Held != "":
		return fmt.Errorf("%s is held (%s): a restore changes it, so it waits (lmice hold)", target.ID, target.Held)
	case target.ID != this && target.Offline != "":
		return fmt.Errorf("%s: %s", target.ID, target.Offline)
	case target.Data == dataLocal:
		return errors.New(dataRefusal(dataMoves, "space", target.ID, false))
	}
	if src, ferr := findMachine(machines, from); ferr == nil && src.Data == dataLocal {
		return errors.New(dataRefusal(dataMoves, "space", from, false))
	}
	folder := filepath.Join(home, dataBackupDir, from)
	entries, _ := os.ReadDir(folder)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sets := dataSets(from, names)
	if len(sets) == 0 {
		return fmt.Errorf("no backup of %s's data in ~/%s/%s on %s: lmice space data save -d %s made one on the machine it ran on; lmice space data pull copies them here", from, dataBackupDir, from, this, from)
	}
	set := sets[0]
	// Each archive whole and as saved, before anything is asked.
	parts := []string{}
	var size int64
	for _, part := range []string{"home", "root"} {
		name, ok := set.Files[part]
		if !ok {
			continue
		}
		path := filepath.Join(folder, name)
		text, rerr := readSmall(path + ".sha256")
		if rerr != nil {
			return fmt.Errorf("%s has no .sha256 beside it: it is not known to be whole", name)
		}
		want, perr := parseSum(text, name)
		if perr != nil {
			return fmt.Errorf("%s.sha256: %v", name, perr)
		}
		if got, serr := dataFileSHA256(path); serr != nil || got != want {
			return fmt.Errorf("%s does not match its .sha256: it is not restored", name)
		}
		st, _ := os.Stat(path)
		size += st.Size()
		parts = append(parts, part)
	}
	// Where the backup key opens it.
	opener := Machine{ID: this}
	if keyOn != "" && keyOn != this {
		if opener, err = findMachine(machines, keyOn); err != nil {
			return err
		}
		if opener.Windows || opener.leftAlone() != "" {
			return fmt.Errorf("%s cannot open the backup: %s", keyOn, cmp.Or(opener.leftAlone(), "a Windows PC holds no backup key"))
		}
	} else if _, serr := os.Stat(filepath.Join(home, verifyKey)); serr != nil {
		return cli.UsageError(fmt.Sprintf("%s holds no backup key (~/%s): run it on the machine that does, or name it, which opens the backup and streams it on (the key stays there): --key-on DEVICE", this, verifyKey))
	}
	if set.Files["root"] != "" {
		if got := runOn(target, this, []string{"sh", "-s"}, shellBlock("sudo -n true 2>/dev/null && echo sudo=yes"), time.Minute); !strings.Contains(got.Stdout, "sudo=yes") {
			return fmt.Errorf("%s's backup has a root archive (state folders, Docker volumes) and %s does not let lmice use sudo -n: give the account passwordless sudo (as lmice fleet rebuild does), then run it again", from, target.ID)
		}
	}
	question := fmt.Sprintf("Restore %s's data from its backup of %s (%s: %s) onto %s, opened with the backup key on %s and streamed to %s over the fleet's SSH? Each place goes back where it was; what is there is kept beside it as PLACE.pre-restore-%s, nothing is overwritten or deleted. Docker volumes are made again with their compose labels, their compose project's containers stopped meanwhile and started again.",
		from, set.Stamp, strings.Join(parts, " and "), humanBytes(size), target.ID, opener.ID, target.ID, set.Stamp)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("space.data.restore", question, err) }()
	done := DataRestored{Schema: dataRestoreSchema, From: from, Device: target.ID, Stamp: set.Stamp, OpenedOn: opener.ID, Parts: []DataRestorePart{}}
	var failed []string
	for _, part := range parts {
		r, perr := dataRestorePart(opener, target, this, filepath.Join(folder, set.Files[part]), filepath.Join(home, verifyKey), set.Stamp, part)
		done.Parts = append(done.Parts, r)
		if perr != nil {
			failed = append(failed, perr.Error())
			continue
		}
		if len(r.Failed) > 0 {
			failed = append(failed, fmt.Sprintf("%s: %s", part, strings.Join(r.Failed, "; ")))
		}
	}
	if werr := writeDataRestored(opts, out, done); werr != nil {
		return werr
	}
	if len(failed) > 0 {
		return cli.Answered{Err: errors.New(strings.Join(failed, "; "))}
	}
	return nil
}

// dataRestorePart streams one archive: the file into age -d (here, or on
// opener), its plaintext into the restore script on target.
func dataRestorePart(opener, target Machine, this, path, key, stamp, part string) (DataRestorePart, error) {
	r := DataRestorePart{Part: part, File: filepath.Base(path), Restored: []string{}, Aside: []string{}}
	file, err := os.Open(path)
	if err != nil {
		return r, err
	}
	defer file.Close()
	plain, pw := io.Pipe()
	var decErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var code int
		var stderr string
		if opener.ID == this {
			cmd := exec.Command(ageCommand(), "-d", "-i", key)
			cmd.Stdin, cmd.Stdout = file, pw
			var e limitedBuffer
			e.limit = 16 << 10
			cmd.Stderr = &e
			decErr = cmd.Run()
			stderr = e.String()
		} else {
			code, stderr, decErr = dataPipe(opener, this, dataDecryptScript, false, file, pw)
			if decErr == nil && code != 0 {
				decErr = fmt.Errorf("exit %d", code)
			}
		}
		if decErr != nil {
			decErr = fmt.Errorf("the backup did not open on %s: %v %s", opener.ID, decErr, firstLine(stderr))
		}
		pw.CloseWithError(decErr)
	}()
	var answer limitedBuffer
	answer.limit = 1 << 20
	code, stderr, runErr := dataPipe(target, this, dataRestoreScript(stamp, part), part == "root", plain, &answer)
	plain.CloseWithError(io.ErrClosedPipe)
	wg.Wait()
	for _, line := range strings.Split(answer.String(), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "restored":
			r.Restored = append(r.Restored, value)
		case "aside":
			r.Aside = append(r.Aside, value)
		case "started":
			r.Started = append(r.Started, value)
		case "failed", "missing":
			r.Failed = append(r.Failed, value)
		case "left":
			r.Left = value
		case "error":
			return r, fmt.Errorf("%s on %s: %s", part, target.ID, value)
		}
	}
	switch {
	case decErr != nil:
		return r, decErr
	case code != 0:
		return r, fmt.Errorf("%s on %s did not finish (exit %d): %v %s", part, target.ID, code, runErr, firstLine(stderr))
	}
	return r, nil
}

func writeDataRestored(opts cli.Options, out io.Writer, d DataRestored) error {
	if opts.JSON {
		return cli.WriteJSON(out, d)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s's data of %s, opened on %s, restored on %s:\n", d.From, d.Stamp, d.OpenedOn, d.Device)
	for _, p := range d.Parts {
		fmt.Fprintf(&b, "  %s (%s): %d place(s) back, %d kept aside as .pre-restore-%s\n", p.Part, p.File, len(p.Restored), len(p.Aside), d.Stamp)
		for _, a := range p.Aside {
			fmt.Fprintf(&b, "    kept aside: %s\n", a)
		}
		for _, s := range p.Started {
			fmt.Fprintf(&b, "    started: %s\n", s)
		}
		for _, f := range p.Failed {
			fmt.Fprintf(&b, "    not restored: %s\n", f)
		}
		if p.Left != "" {
			fmt.Fprintf(&b, "    left in %s: look inside, then remove it\n", p.Left)
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// --- pull ---------------------------------------------------------------

// DataPulled is what a pull fetched and kept.
type DataPulled struct {
	Schema  string   `json:"schema_version"`
	From    string   `json:"from"`
	Folder  string   `json:"folder"`
	Fetched []string `json:"fetched"`
	Pruned  []string `json:"pruned"`
	// Kept are the backups here afterwards, per device.
	Kept   []dataSet `json:"kept"`
	Failed []string  `json:"failed,omitempty"`
}

// dataPullArgs reads pull's words: --from HOST.
func dataPullArgs(rest []string) (string, error) {
	from := ""
	for i := 0; i < len(rest); i++ {
		if rest[i] == "--from" && i+1 < len(rest) && cli.PlainName(rest[i+1]) {
			i++
			from = rest[i]
			continue
		}
		return "", cli.UsageError(fmt.Sprintf("lmice space data pull: unexpected %q (lmice space data pull [--from HOST] [-y|-n])", rest[i]))
	}
	return from, nil
}

// dataListScript lists HOST's backups of device data: file=SIZE|DEV/NAME.
const dataListScript = `d="$HOME/` + dataBackupDir + `"
[ -d "$d" ] || exit 0
cd "$d" || exit 0
for f in */*.tar.gz.age; do
  [ -f "$f" ] && [ -f "$f.sha256" ] || continue
  printf 'file=%s|%s\n' "$(wc -c < "$f" | tr -d ' ')" "$f"
done`

// runSpaceDataPull is `lmice space data pull`.
func runSpaceDataPull(opts cli.Options, out io.Writer, rest []string) (err error) {
	from, err := dataPullArgs(rest)
	if err != nil {
		return err
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice space data pull copies here, from the machine save ran on: --from HOST (the release host by default)")
	}
	if from == "" {
		from = fleetSettings()["release_host"]
	}
	if !cli.PlainName(from) {
		return cli.UsageError("from which machine? lmice space data pull --from HOST")
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if from == this {
		return cli.UsageError(fmt.Sprintf("%s made these backups itself: run lmice space data pull on the machine that holds the backup key", this))
	}
	host, err := findMachine(machines, from)
	if err != nil {
		return err
	}
	if host.Windows || host.leftAlone() != "" {
		return fmt.Errorf("%s: %s", from, cmp.Or(host.leftAlone(), "a Windows PC keeps no device data backups"))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	got := runOn(host, this, []string{"sh", "-s"}, shellBlock(dataListScript), time.Minute)
	if got.Err != nil || got.Code != 0 {
		return fmt.Errorf("%s's backups could not be listed: %s", from, firstLine(cmp.Or(got.Stderr, fmt.Sprint(got.Err))))
	}
	remote := map[string]map[string]int64{}
	for _, line := range strings.Split(got.Stdout, "\n") {
		v, ok := strings.CutPrefix(line, "file=")
		if !ok {
			continue
		}
		size, rel, ok := strings.Cut(v, "|")
		dev, name, ok2 := strings.Cut(rel, "/")
		n, perr := strconv.ParseInt(size, 10, 64)
		if !ok || !ok2 || perr != nil || !cli.PlainName(dev) || dataArchiveName.FindStringSubmatch(name) == nil {
			continue
		}
		if remote[dev] == nil {
			remote[dev] = map[string]int64{}
		}
		remote[dev][name] = n
	}
	root := filepath.Join(home, dataBackupDir)
	type fetch struct {
		dev, name string
		size      int64
	}
	var fetches []fetch
	var prunes []string
	var need int64
	devices := make([]string, 0, len(remote))
	for dev := range remote {
		devices = append(devices, dev)
	}
	local := map[string][]string{}
	if entries, rerr := os.ReadDir(root); rerr == nil {
		for _, e := range entries {
			if e.IsDir() && cli.PlainName(e.Name()) {
				if _, ok := remote[e.Name()]; !ok {
					devices = append(devices, e.Name())
				}
			}
		}
	}
	sort.Strings(devices)
	for _, dev := range devices {
		have := map[string]bool{}
		entries, _ := os.ReadDir(filepath.Join(root, dev))
		for _, e := range entries {
			have[e.Name()] = true
			local[dev] = append(local[dev], e.Name())
		}
		names := append([]string{}, local[dev]...)
		for name := range remote[dev] {
			names = append(names, name)
		}
		for i, s := range dataSets(dev, names) {
			for _, name := range s.Files {
				switch {
				case i < dataPullKeep && !have[name] && remote[dev][name] > 0:
					fetches = append(fetches, fetch{dev, name, remote[dev][name]})
					need += remote[dev][name]
				case i >= dataPullKeep && have[name] && remote[dev][name] > 0:
					// A copy here that HOST still holds goes; one HOST no
					// longer has is the last copy, and stays.
					prunes = append(prunes, filepath.Join(dev, name))
				}
			}
		}
	}
	sort.Slice(fetches, func(i, j int) bool { return fetches[i].dev+fetches[i].name < fetches[j].dev+fetches[j].name })
	sort.Strings(prunes)
	pulled := DataPulled{Schema: dataPullSchema, From: from, Folder: root, Fetched: []string{}, Pruned: []string{}, Kept: []dataSet{}}
	if len(fetches)+len(prunes) == 0 {
		pulled.Kept = dataKept(root)
		return writeDataPulled(opts, out, pulled, "every backup of device data on "+from+" that is kept here is here already")
	}
	if free, ferr := freeBytes(home); ferr == nil && free < need {
		return fmt.Errorf("this machine has %s free, under the %s to copy: make room", humanBytes(free), humanBytes(need))
	}
	question := fmt.Sprintf("Copy %d backup file(s) of device data (%s, encrypted) from %s into ~/%s, each checked against its .sha256, and remove %d older copy(ies) here that %s still holds (the newest %d of each device stay)?", len(fetches), humanBytes(need), from, dataBackupDir, len(prunes), from, dataPullKeep)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("space.data.pull", question, err) }()
	for _, f := range fetches {
		if ferr := dataFetch(host, this, root, f.dev, f.name); ferr != nil {
			pulled.Failed = append(pulled.Failed, ferr.Error())
			continue
		}
		pulled.Fetched = append(pulled.Fetched, filepath.Join(f.dev, f.name))
	}
	for _, rel := range prunes {
		p := filepath.Join(root, rel)
		if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			pulled.Failed = append(pulled.Failed, rerr.Error())
			continue
		}
		os.Remove(p + ".sha256")
		pulled.Pruned = append(pulled.Pruned, rel)
	}
	pulled.Kept = dataKept(root)
	if err := writeDataPulled(opts, out, pulled, ""); err != nil {
		return err
	}
	if len(pulled.Failed) > 0 {
		return cli.Answered{Err: errors.New(strings.Join(pulled.Failed, "; "))}
	}
	return nil
}

// dataFetch copies one archive and its .sha256 from host into root/dev,
// as .partial until its SHA-256 matches.
func dataFetch(host Machine, this, root, dev, name string) error {
	dir := filepath.Join(root, dev)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	src := `"$HOME"/` + shellQuote(dataBackupDir+"/"+dev+"/"+name)
	var sumText limitedBuffer
	sumText.limit = 4096
	if code, stderr, err := dataStream(host, this, "exec cat "+src+".sha256\n", &sumText); err != nil || code != 0 {
		return fmt.Errorf("%s.sha256 from %s: %v %s", name, host.ID, err, firstLine(stderr))
	}
	want, err := parseSum([]byte(sumText.String()), name)
	if err != nil {
		return fmt.Errorf("%s.sha256: %v", name, err)
	}
	final := filepath.Join(dir, name)
	partial := final + ".partial"
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	code, stderr, runErr := dataStream(host, this, "exec cat "+src+"\n", f)
	f.Close()
	if runErr != nil || code != 0 {
		os.Remove(partial)
		return fmt.Errorf("%s from %s: %v %s", name, host.ID, runErr, firstLine(stderr))
	}
	if got, err := dataFileSHA256(partial); err != nil || got != want {
		os.Remove(partial)
		return fmt.Errorf("%s from %s does not match its .sha256: not kept", name, host.ID)
	}
	if err := os.Rename(partial, final); err != nil {
		return err
	}
	return os.WriteFile(final+".sha256", []byte(want+"  "+name+"\n"), 0o600)
}

// dataKept are the backups in root, per device, newest first.
func dataKept(root string) []dataSet {
	out := []dataSet{}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(root, e.Name()))
		names := make([]string, 0, len(files))
		for _, f := range files {
			names = append(names, f.Name())
		}
		out = append(out, dataSets(e.Name(), names)...)
	}
	return out
}

func writeDataPulled(opts cli.Options, out io.Writer, p DataPulled, note string) error {
	if opts.JSON {
		return cli.WriteJSON(out, p)
	}
	var b strings.Builder
	if note != "" {
		b.WriteString(note + "\n")
	} else {
		fmt.Fprintf(&b, "device data from %s: %d file(s) copied and checked, %d older copy(ies) removed\n", p.From, len(p.Fetched), len(p.Pruned))
	}
	for _, s := range p.Kept {
		fmt.Fprintf(&b, "  %s %s (%d archive(s))\n", s.Device, s.Stamp, len(s.Files))
	}
	for _, f := range p.Failed {
		fmt.Fprintf(&b, "  failed: %s\n", f)
	}
	_, err := io.WriteString(out, b.String())
	return err
}
