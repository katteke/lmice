package main

// lmice server backup: a fleet head's own backup, pulled by its owner
// (backups leave the server by being pulled). Extends the home fleet's way
// (a laptop pulls the controller's encrypted nightly export; `lmice backups pull`
// keeps a server's encrypted copies): the same age encryption to a key only
// the owner holds, and the same direction, the copy pulled by the machine
// that keeps it, so the head can never delete a copy it does not hold.
//
// On the head, as its own account (no root):
//
//	lmice server backup [-o json]                 what it holds, its copies
//	lmice server backup make [-y|-n]              tonight's copy, now
//	lmice server backup schedule on|off [-y|-n]   nightly, a user timer (jobs.go)
//	lmice server backup send NAME                 one copy on stdout (the pull)
//
// What a head needs to be rebuilt goes in one tar.gz, streamed into age and
// encrypted to the recipient in /etc/linuxmice/backup-recipient (root's,
// written by `lmice server setup --head NAME --backup-to AGE1...`), so no
// plain copy is ever on disk: ~/.config/linuxmice (the fleet folder, the
// fleet's certificate authority in ca/, the GUI's settings), the standalone
// fleet's key, the fleet key (~/.local/state/linuxmice/fleet, whose public
// half is the install site's fleet.pub, so joined machines keep trusting a
// rebuilt head) and lmice's change log, and the root parts: /etc/wireguard
// (the hub's key), /etc/linuxmice and /etc/lmice/tls (lmice https's site
// certificate and key), which the head cannot read, encrypted to the same
// recipient inside the probe service as root (lmice-root's surface.go,
// root-parts.tar.age). On a company head lmice https runs as the owner's
// admin account, so the fleet's authority (its key) is in that account's
// ca/, which the head cannot read: the probe takes it into the root parts,
// as the owner /etc/linuxmice/backup-owner names (the head-backup step).
// A restore streams the root parts, opened on the owner's machine, into
// tar -x -C / as root on the rebuilt head, each file back at its path with
// its mode and owner.
//
// On the owner's machine (lmice.exe on a Windows PC, or Linux), through the
// fleet it reaches one way (reach.go), with its reach key:
//
//	lmice server backup pull [--in FLEET] [-y|-n] [-o json]
//	lmice server backup pull schedule on|off [-y|-n]
//
// pull asks the head for its newest copy, takes it whole, checks its size,
// its SHA-256 and that it is an age file, and keeps it under a name of the
// laptop's own date in ~/Backups/lmice-head-FLEET: 7 newest and the newest
// of each of the last 12 months stay. The head is told nothing and can
// delete nothing there. Its schedule is Task Scheduler on Windows (a task
// that starts the signed lmice.exe itself, daily and at logon, caught up
// when the PC was off) and a user timer on Linux.

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/agefile"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

const headBackupSchema = "linuxmice.server-backup.v1"

// Where the head keeps its copies and finds the root parts and the
// recipient (tests point them elsewhere).
var (
	headBackupRecipient = "/etc/linuxmice/backup-recipient"
	headRootParts       = "/var/lib/lmice-probe/root-parts.tar.age"
)

// headBackupKeep is how many of its own copies the head keeps.
const headBackupKeep = 3

// headCopyName is a copy's name on the head; pulledName on the owner's.
var (
	headCopyName = regexp.MustCompile(`^head-[0-9]{8}-[0-9]{6}\.tar\.gz\.age$`)
	pulledName   = regexp.MustCompile(`^head-([0-9]{4}-[0-9]{2}-[0-9]{2})(-[0-9]+)?\.tar\.gz\.age$`)
)

// HeadBackupCopy is one copy.
type HeadBackupCopy struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Made   string `json:"made"`
}

// HeadBackupReport is `lmice server backup` on the head.
type HeadBackupReport struct {
	Schema    string           `json:"schema_version"`
	Folder    string           `json:"folder"`
	Recipient string           `json:"recipient,omitempty"`
	RootParts string           `json:"root_parts,omitempty"`
	Holds     []string         `json:"holds"`
	Not       []string         `json:"not_in_it"`
	Copies    []HeadBackupCopy `json:"copies"`
	Schedule  string           `json:"schedule"`
	Findings  []string         `json:"findings"`
}

// headBackupDir is where the head keeps its copies.
func headBackupDir(home string) string {
	return filepath.Join(home, ".local", "share", "linuxmice", "head-backup")
}

// headBackupSources are the head's own folders a copy holds, under its home.
var headBackupSources = []string{".config/linuxmice", ".local/state/linuxmice/standalone", ".local/state/linuxmice/fleet", ".local/state/linuxmice/fleet-records", ".local/state/linuxmice/audit"}

// headBackupNot is what a copy does not hold, said every time.
var headBackupNot = []string{
	"the services' own data (a password manager's, any component's): their backups are made as root by each component and stay root's; copy them off the server as the owner",
	"the head's programs (lmice's releases put them back) and its logs",
}

func runServerBackup(opts cli.Options, args []string, out io.Writer) error {
	if len(args) == 0 {
		return headBackupStatus(opts, out)
	}
	switch args[0] {
	case "make":
		if len(args) > 1 {
			return cli.UsageError("lmice server backup make takes no words: -y makes the copy, -n says what it would hold")
		}
		return headBackupMake(opts, out)
	case "send":
		if len(args) != 2 {
			return cli.UsageError("lmice server backup send NAME (the pull runs it)")
		}
		return headBackupSend(args[1], out)
	case "schedule":
		if len(args) != 2 || args[1] != "on" && args[1] != "off" {
			return cli.UsageError("lmice server backup schedule on|off")
		}
		return scheduleHere(opts, out, "head-backup", args[1] == "on", headBackupJob)
	case "pull":
		if len(args) == 3 && args[1] == "schedule" && (args[2] == "on" || args[2] == "off") {
			return pullSchedule(opts, args[2] == "on", out)
		}
		if len(args) > 1 {
			return cli.UsageError("lmice server backup pull [--in FLEET] -y, or pull schedule on|off")
		}
		return headBackupPull(opts, out)
	}
	return cli.UsageError(fmt.Sprintf("lmice server backup: unexpected %q (make, send, schedule, pull)", args[0]))
}

// readRecipient is the owner's recipient, when root's file holds one.
func readRecipient() string {
	raw, err := os.ReadFile(headBackupRecipient)
	if err != nil {
		return ""
	}
	r := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
	if !ageRecipient(r) {
		return ""
	}
	return r
}

// sumOf is a .sha256 file's sum, "" when it holds none.
func sumOf(raw []byte) string {
	if f := strings.Fields(string(raw)); len(f) > 0 {
		return f[0]
	}
	return ""
}

// headCopies are the head's copies, newest first.
func headCopies(dir string) []HeadBackupCopy {
	entries, _ := os.ReadDir(dir)
	var copies []HeadBackupCopy
	for _, e := range entries {
		if !headCopyName.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		sum, _ := os.ReadFile(filepath.Join(dir, e.Name()+".sha256"))
		copies = append(copies, HeadBackupCopy{Name: e.Name(), Size: info.Size(), SHA256: sumOf(sum), Made: info.ModTime().UTC().Format(time.RFC3339)})
	}
	// Newest first by name, except a copy named after tomorrow: it was made
	// while the clock was wrong, so it goes last, where it is neither the
	// copy a pull takes nor one that pushes real copies out of the keep.
	future := func(c HeadBackupCopy) bool { return copyFromFuture(c.Name, backupNow()) }
	sort.SliceStable(copies, func(i, j int) bool {
		if fi, fj := future(copies[i]), future(copies[j]); fi != fj {
			return fj
		}
		return copies[i].Name > copies[j].Name
	})
	return copies
}

// backupNow is the clock the copies' names are read against (tests set it).
var backupNow = time.Now

// copyFromFuture says whether a copy's name holds a time after tomorrow.
func copyFromFuture(name string, now time.Time) bool {
	t, err := time.Parse("20060102-150405", strings.TrimSuffix(strings.TrimPrefix(name, "head-"), ".tar.gz.age"))
	return err == nil && t.After(now.Add(24*time.Hour))
}

func headBackupReport(home string) HeadBackupReport {
	r := HeadBackupReport{Schema: headBackupSchema, Folder: headBackupDir(home), Recipient: readRecipient(), Not: headBackupNot, Copies: headCopies(headBackupDir(home))}
	for _, s := range headBackupSources {
		if _, err := os.Stat(filepath.Join(home, s)); err == nil {
			r.Holds = append(r.Holds, "~/"+s)
		}
	}
	if info, err := os.Stat(headRootParts); err == nil {
		r.RootParts = info.ModTime().UTC().Format(time.RFC3339)
		r.Holds = append(r.Holds, "/etc/wireguard, /etc/linuxmice, /etc/lmice/tls and the owner's fleet authority and https site list (~/.config/linuxmice/ca and https.toml, when /etc/linuxmice/backup-owner names them), encrypted as root by the probe service")
	}
	r.Schedule = map[bool]string{true: "on", false: "off"}[func() bool { on, _ := jobOn(job{Name: "head-backup"}, home); return on }()]
	switch {
	case r.Recipient == "":
		r.Findings = append(r.Findings, "no recipient: the owner names their age recipient once, as root: lmice server setup --head NAME --backup-to AGE1... -y")
	case r.RootParts == "":
		r.Findings = append(r.Findings, "the root parts (/etc/wireguard, /etc/linuxmice) are not taken: the probe service takes them once the recipient is there (sudo systemctl start lmice-probe.service)")
	}
	for _, c := range r.Copies {
		if copyFromFuture(c.Name, backupNow()) {
			r.Findings = append(r.Findings, c.Name+" is named in the future (the clock was wrong when it was made): it is listed last and goes at the next copies; timedatectl shows whether the clock is kept right now")
		}
	}
	if len(r.Copies) == 0 {
		r.Findings = append(r.Findings, "no copy yet: lmice server backup make -y, and lmice server backup schedule on -y for every night")
	} else if made, err := time.Parse(time.RFC3339, r.Copies[0].Made); err == nil && time.Since(made) > 26*time.Hour {
		r.Findings = append(r.Findings, "the newest copy is from "+r.Copies[0].Made+": lmice server backup schedule on -y")
	}
	return r
}

func headBackupStatus(opts cli.Options, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	r := headBackupReport(home)
	if opts.JSON {
		err = cli.WriteJSON(out, r)
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "The head's backup, encrypted to %s, in %s (nightly: %s)\n", cmp.Or(r.Recipient, "no recipient yet"), r.Folder, r.Schedule)
		fmt.Fprintf(&b, "  holds: %s\n", cmp.Or(strings.Join(r.Holds, "; "), "nothing yet"))
		for _, n := range r.Not {
			fmt.Fprintf(&b, "  not in it: %s\n", n)
		}
		for _, c := range r.Copies {
			fmt.Fprintf(&b, "  %s  %s  %s\n", c.Name, byteSize(c.Size), c.Made)
		}
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "  to do: %s\n", f)
		}
		b.WriteString("The owner pulls the newest copy: lmice server backup pull -y on the laptop (the head never sends it anywhere itself).\n")
		_, err = io.WriteString(out, b.String())
	}
	if err == nil && len(r.Findings) > 0 {
		return cli.ErrFound
	}
	return err
}

// headBackupMake writes tonight's copy: a tar.gz streamed into age, so no
// plain copy touches the disk; then its .sha256, and the oldest of the
// head's own copies beyond headBackupKeep removed.
func headBackupMake(opts cli.Options, out io.Writer) (err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	recipient := readRecipient()
	if recipient == "" {
		return fmt.Errorf("no recipient in %s: the owner names their age recipient once, as root: lmice server setup --head NAME --backup-to AGE1... -y; nothing was written", headBackupRecipient)
	}
	dir := headBackupDir(home)
	name := "head-" + time.Now().UTC().Format("20060102-150405") + ".tar.gz.age"
	question := fmt.Sprintf("Write the head's backup %s in %s, encrypted to %s (~/.config/linuxmice, the standalone fleet's key, the fleet key the install site's fleet.pub names, lmice's change log, and the root parts the probe service encrypted), keeping the newest %d?", name, dir, recipient, headBackupKeep)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.backup.make", question, err) }()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	part, err := os.OpenFile(path+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(path + ".part")
	sum := sha256.New()
	held, err := ageEncryptStream(headBackupRecipient, io.MultiWriter(part, sum), func(w io.Writer) ([]string, error) {
		return writeHeadTar(w, home)
	})
	if cerr := part.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return headBackupFull(dir, err)
	}
	if err := os.Rename(path+".part", path); err != nil {
		return err
	}
	hexsum := hex.EncodeToString(sum.Sum(nil))
	if err := os.WriteFile(path+".sha256", []byte(hexsum+"  "+name+"\n"), 0o600); err != nil {
		return err
	}
	copies := headCopies(dir)
	for _, c := range copies[min(headBackupKeep, len(copies)):] {
		os.Remove(filepath.Join(dir, c.Name))
		os.Remove(filepath.Join(dir, c.Name+".sha256"))
	}
	info, _ := os.Stat(path)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"name": name, "size": info.Size(), "sha256": hexsum, "holds": held})
	}
	_, err = fmt.Fprintf(out, "%s: %s, sha256 %s, holds %s\n", path, byteSize(info.Size()), hexsum, strings.Join(held, "; "))
	return err
}

// headBackupFull names a full disk as the reason a copy failed: age then
// dies of a broken pipe, which said nothing.
// The older copies are kept either way.
func headBackupFull(dir string, err error) error {
	if free, ferr := backupFreeBytes(dir); ferr == nil && free < 1<<20 {
		return fmt.Errorf("the disk of %s is full (%s free), so tonight's copy could not be written (%v); nothing was kept of it, the older copies stay: lmice space shows what fills it", dir, byteSize(free), err)
	}
	return err
}

// backupFreeBytes is the space left where the copies are written (a
// variable: a test fills no disk).
var backupFreeBytes = freeBytes

// ageEncryptStream runs the system's age with the recipients file, feeding
// it what write writes, its output to w (a variable: a test runs no
// program).
var ageEncryptStream = func(recipients string, w io.Writer, write func(io.Writer) ([]string, error)) ([]string, error) {
	cmd := exec.Command(ageCommand(), "-R", recipients)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = w, &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("the `age` command could not start (%v): the owner installs it with lmice server setup --head NAME --backup-to AGE1... -y", err)
	}
	held, werr := write(in)
	in.Close()
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("age: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	return held, werr
}

// writeHeadTar writes the copy's tar.gz: the head's own folders under
// home/ and the root parts as root/root-parts.tar.age; it returns what it
// holds. A link is kept as a link; the fleet folder, when it is one, is also
// taken whole from where it points.
func writeHeadTar(w io.Writer, home string) ([]string, error) {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	var held []string
	add := func(root, prefix string) error {
		return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					return nil
				}
				return err
			}
			rel, _ := filepath.Rel(root, path)
			name := filepath.ToSlash(filepath.Join(prefix, rel))
			info, err := os.Lstat(path)
			if err != nil {
				return nil
			}
			link := ""
			if info.Mode()&fs.ModeSymlink != 0 {
				link, _ = os.Readlink(path)
			}
			hdr, err := tar.FileInfoHeader(info, link)
			if err != nil {
				return nil
			}
			hdr.Name = name
			if info.IsDir() {
				hdr.Name += "/"
			}
			if !info.Mode().IsRegular() {
				return tw.WriteHeader(hdr)
			}
			// Opened before its header, so a file that cannot be read
			// stops the copy whole, never leaves a header without it.
			f, err := os.Open(path)
			if err != nil {
				return fmt.Errorf("%s: %w (nothing was kept)", path, err)
			}
			defer f.Close()
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			return err
		})
	}
	for _, s := range headBackupSources {
		p := filepath.Join(home, s)
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if err := add(p, "home/"+s); err != nil {
			return nil, err
		}
		held = append(held, "~/"+s)
	}
	fleet := filepath.Join(home, ".config", "linuxmice", "fleet")
	if info, err := os.Lstat(fleet); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		if target, err := filepath.EvalSymlinks(fleet); err == nil {
			if err := add(target, "fleet"); err != nil {
				return nil, err
			}
			held = append(held, "the fleet folder ("+target+")")
		}
	}
	if raw, err := os.ReadFile(headRootParts); err == nil {
		// The probe service takes the root parts every 15 minutes, so a
		// root change of the last minutes (a member, the site's authority)
		// is in the next copy, not this one: the copy says when they were
		// taken (a copy right after setup's step 9 held the parts of
		// setup's time, without the fleet's authority).
		taken := time.Now()
		if info, err := os.Stat(headRootParts); err == nil {
			taken = info.ModTime()
		}
		if err := tw.WriteHeader(&tar.Header{Name: "root/root-parts.tar.age", Mode: 0o600, Size: int64(len(raw)), ModTime: taken, Typeflag: tar.TypeReg}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(raw); err != nil {
			return nil, err
		}
		held = append(held, fmt.Sprintf("/etc/wireguard, /etc/linuxmice, /etc/lmice/tls and the owner's fleet authority and https site list (encrypted as root, taken %s UTC by the probe service, every 15 minutes: a root change since then is in the next copy)", taken.UTC().Format("2006-01-02 15:04")))
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return held, gz.Close()
}

// headBackupSend writes one copy to out: the pull's other end.
func headBackupSend(name string, out io.Writer) error {
	if !headCopyName.MatchString(name) {
		return cli.UsageError("not a copy's name: " + name)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(headBackupDir(home), name))
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(out, f)
	return err
}

func headBackupJob(home string) (job, error) {
	if readRecipient() == "" {
		return job{}, fmt.Errorf("no recipient in %s yet: the owner names it first, as root: lmice server setup --head NAME --backup-to AGE1... -y", headBackupRecipient)
	}
	return job{
		Name:     "head-backup",
		Does:     "the head's nightly backup, encrypted to its owner (lmice server backup make)",
		When:     "write the head's backup every night at 02:30 UTC (lmice server backup schedule)",
		Args:     []string{"server", "backup", "make", "--yes"},
		Calendar: "*-*-* 02:30:00 UTC",
		Spread:   10 * time.Minute,
		Dirs:     []string{headBackupDir(home)},
		Service:  "NoNewPrivileges=yes\nTimeoutStartSec=30min\n" + backgroundPriority,
		Switch:   "lmice server backup schedule",
	}, nil
}

// --- the owner's end

// PulledCopy is one copy the owner holds.
type PulledCopy struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// HeadPullReport is what a pull did.
type HeadPullReport struct {
	Fleet   string       `json:"fleet"`
	Folder  string       `json:"folder"`
	Pulled  string       `json:"pulled,omitempty"`
	Same    bool         `json:"already_held,omitempty"`
	Removed []string     `json:"removed,omitempty"`
	Held    []PulledCopy `json:"held"`
}

// reachCapture runs a command on the fleet's device over its reach line,
// its output to w, nothing asked on a terminal (a variable: a test reaches
// no device).
var reachCapture = func(f reachFleet, args []string, w io.Writer) error {
	ssh, err := sshProgram()
	if err != nil {
		return err
	}
	d, err := f.firstAnswer(reachProbe, io.Discard)
	if err != nil {
		return err
	}
	if d == nil {
		return fmt.Errorf("none of %s answered or let this machine in with its reach key (%s): the company's WireGuard tunnel up, and the key in ssh-agent when it has a passphrase", f.deviceNames(), f.Key)
	}
	var stderr bytes.Buffer
	cmd := exec.Command(ssh, reachSSHArgs(f.Key, f.Known, *d, false, remoteLmice(args))...)
	cmd.Stdout, cmd.Stderr = w, &stderr
	hideWindow(cmd)
	if err := runSSHClient(cmd); err != nil {
		return fmt.Errorf("%s: lmice %s: %v %s", d.Name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// pulledDir is where the owner keeps a fleet's head copies.
func pulledDir(home, fleet string) string {
	return filepath.Join(home, "Backups", "lmice-head-"+fleet)
}

func headBackupPull(opts cli.Options, out io.Writer) (err error) {
	fleets, err := reachFleets()
	if err != nil {
		return err
	}
	if len(fleets) == 0 {
		return errors.New("this machine reaches no fleet's head one way: the reach line from the head's install site first (irm https://HEAD:7346/reach | iex on Windows)")
	}
	f, err := chooseReachFleet(fleets, opts)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return pullFrom(opts, f, home, out)
}

// pullFrom takes f's head's newest copy into home's Backups.
func pullFrom(opts cli.Options, f reachFleet, home string, out io.Writer) (err error) {
	dir := pulledDir(home, f.selector())
	var listing bytes.Buffer
	if err := reachCapture(f, []string{"server", "backup", "--format", "json"}, &listing); err != nil && listing.Len() == 0 {
		return err
	}
	var r HeadBackupReport
	if err := json.Unmarshal(listing.Bytes(), &r); err != nil || r.Schema != headBackupSchema {
		return fmt.Errorf("%s: the head did not list its backup (%v): lmice there is older than lmice server backup, or not the fleet's head", f.label(), cmp.Or(fmt.Sprint(err), "another answer"))
	}
	if len(r.Copies) == 0 {
		return fmt.Errorf("%s has no backup copy yet: on the head, lmice server backup make -y and lmice server backup schedule on -y", f.label())
	}
	newest := r.Copies[0]
	if !headCopyName.MatchString(newest.Name) || len(newest.SHA256) != 64 || newest.Size <= 0 {
		return fmt.Errorf("%s: the head named a copy that is not one (%q)", f.label(), newest.Name)
	}
	report := HeadPullReport{Fleet: f.label(), Folder: dir}
	held := pulledCopies(dir)
	for _, h := range held {
		if h.SHA256 == newest.SHA256 {
			report.Same, report.Held = true, held
			return writePull(opts, out, report)
		}
	}
	question := fmt.Sprintf("Take %s's newest backup (%s, %s) into %s, checked (size, SHA-256, an age file), keeping the 7 newest and one a month for a year?", f.label(), newest.Name, byteSize(newest.Size), dir)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("server.backup.pull", question, err) }()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	part := filepath.Join(dir, ".pull.part")
	file, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(part)
	sum := sha256.New()
	counted := &countWriter{}
	err = reachCapture(f, []string{"server", "backup", "send", newest.Name}, io.MultiWriter(file, sum, counted))
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	got := hex.EncodeToString(sum.Sum(nil))
	switch {
	case counted.n != newest.Size:
		return fmt.Errorf("%s: %s came as %d bytes, the head listed %d; nothing kept", f.label(), newest.Name, counted.n, newest.Size)
	case got != newest.SHA256:
		return fmt.Errorf("%s: %s's SHA-256 is %s, the head listed %s; nothing kept", f.label(), newest.Name, got, newest.SHA256)
	}
	if err := checkAgeFile(part); err != nil {
		return fmt.Errorf("%s: %s: %v; nothing kept", f.label(), newest.Name, err)
	}
	name := freePulledName(dir, time.Now())
	if err := os.Rename(part, filepath.Join(dir, name)); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".sha256"), []byte(got+"  "+name+"\n"), 0o600); err != nil {
		return err
	}
	report.Pulled = name
	report.Removed = prunePulled(dir, time.Now())
	report.Held = pulledCopies(dir)
	return writePull(opts, out, report)
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// checkAgeFile: an age file with at least one key recipient stanza
// (X25519 or post-quantum ML-KEM-768 + X25519).
func checkAgeFile(path string) error {
	types, err := agefile.Stanzas(path)
	if err != nil {
		return err
	}
	if !slices.Contains(types, "X25519") && !agefile.PQ(types) {
		return errors.New("an age file with no age key recipient (neither X25519 nor post-quantum)")
	}
	return nil
}

// freePulledName is today's name, -2, -3 ... when a copy of today is held.
func freePulledName(dir string, now time.Time) string {
	base := "head-" + now.Format("2006-01-02")
	name := base + ".tar.gz.age"
	for n := 2; ; n++ {
		if _, err := os.Stat(filepath.Join(dir, name)); errors.Is(err, os.ErrNotExist) {
			return name
		}
		name = fmt.Sprintf("%s-%d.tar.gz.age", base, n)
	}
}

// pulledCopies are the copies held, newest first.
func pulledCopies(dir string) []PulledCopy {
	entries, _ := os.ReadDir(dir)
	var held []PulledCopy
	for _, e := range entries {
		if !pulledName.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		sum, _ := os.ReadFile(filepath.Join(dir, e.Name()+".sha256"))
		held = append(held, PulledCopy{Name: e.Name(), Size: info.Size(), SHA256: sumOf(sum)})
	}
	sort.Slice(held, func(i, j int) bool { return pulledLess(held[j].Name, held[i].Name) })
	return held
}

// pulledLess orders two names by day, then by their -N.
func pulledLess(a, b string) bool {
	ma, mb := pulledName.FindStringSubmatch(a), pulledName.FindStringSubmatch(b)
	if ma[1] != mb[1] {
		return ma[1] < mb[1]
	}
	na, nb := 1, 1
	fmt.Sscanf(strings.TrimPrefix(ma[2], "-"), "%d", &na)
	fmt.Sscanf(strings.TrimPrefix(mb[2], "-"), "%d", &nb)
	return na < nb
}

// prunePulled keeps the 7 newest and the newest of each of the last 12
// months; only this machine's own names are ever removed, so whatever the
// head sends, the copies of a month ago stay.
func prunePulled(dir string, now time.Time) []string {
	held := pulledCopies(dir)
	keep := map[string]bool{}
	for i, h := range held {
		if i < 7 {
			keep[h.Name] = true
		}
	}
	months := map[string]bool{}
	oldest := now.AddDate(-1, 0, 0).Format("2006-01")
	for _, h := range held {
		month := pulledName.FindStringSubmatch(h.Name)[1][:7]
		if month >= oldest && !months[month] {
			months[month], keep[h.Name] = true, true
		}
	}
	var removed []string
	for _, h := range held {
		if !keep[h.Name] {
			os.Remove(filepath.Join(dir, h.Name))
			os.Remove(filepath.Join(dir, h.Name+".sha256"))
			removed = append(removed, h.Name)
		}
	}
	return removed
}

func writePull(opts cli.Options, out io.Writer, r HeadPullReport) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	var b strings.Builder
	switch {
	case r.Same:
		fmt.Fprintf(&b, "%s: its newest backup is held already (%s)\n", r.Fleet, r.Folder)
	default:
		fmt.Fprintf(&b, "%s: pulled %s into %s\n", r.Fleet, r.Pulled, r.Folder)
	}
	for _, n := range r.Removed {
		fmt.Fprintf(&b, "  removed (past the 7 newest and one a month): %s\n", n)
	}
	fmt.Fprintf(&b, "  %d copies held; only the owner's age key opens them (age -d -i KEY FILE | tar -tzf -)\n", len(r.Held))
	_, err := io.WriteString(out, b.String())
	return err
}

// pullSchedule switches the daily pull: Task Scheduler on Windows (the
// signed lmice.exe itself), a user timer on Linux.
func pullSchedule(opts cli.Options, on bool, out io.Writer) error {
	switch {
	case platform.NativeWindows:
		return pullTaskSwitch(opts, on, out)
	case runtime.GOOS == "linux":
		return scheduleHere(opts, out, "head-backup-pull", on, func(home string) (job, error) {
			return job{
				Name:     "head-backup-pull",
				Does:     "pull the fleet head's newest backup (lmice server backup pull)",
				When:     "pull the head's backup every day at 08:00, caught up when this machine was off (lmice server backup pull schedule)",
				Args:     []string{"server", "backup", "pull", "--yes"},
				Calendar: "*-*-* 08:00:00",
				Spread:   10 * time.Minute,
				Service:  "NoNewPrivileges=yes\nTimeoutStartSec=30min\n" + backgroundPriority,
				Switch:   "lmice server backup pull schedule",
			}, nil
		})
	}
	return fmt.Errorf("the daily pull is a Task Scheduler task on Windows or a user timer on Linux; on %s run lmice server backup pull -y by hand", runtime.GOOS)
}

// pullTaskName is the daily pull's task, in lmice's own folder (uninstall
// removes every task there).
const pullTaskName = `\LinuxMice\lmice head backup pull`

// pullTaskArgs are the task's command line: on a machine of several fleets
// it names the fleet whose head it pulls (fleetword.go), as every command
// there must.
func pullTaskArgs() string {
	if chosenFleet != nil && chosenFleet.Reach != nil {
		return "server backup pull --in " + chosenFleet.Name + " --yes"
	}
	return "server backup pull --yes"
}

// pullTaskXML is the task: daily at 08:00 and at this user's logon, as this
// user with the least rights, started when it was missed (the laptop was
// off), one at a time, stopped after an hour; it starts lmice.exe with args
// through lmicew.exe, as every lmice job's task does, so no console window
// opens on the user's desktop at each run (schedulejobs.go).
func pullTaskXML(sid, exe, start, args string) string {
	return lmiceTaskXML(taskJob{
		About:      "lmice server backup pull: takes the fleet head's newest encrypted backup into Backups in this profile, checked; the head cannot delete anything here. lmice server backup pull schedule off -y removes this task.",
		Args:       args,
		Daily:      true,
		LogonDelay: "PT10M",
		Limit:      "PT1H",
		Network:    true,
	}, sid, exe, start)
}

func pullTaskSwitch(opts cli.Options, on bool, out io.Writer) (err error) {
	question := "Pull the fleet head's backup every day at 08:00 and 10 minutes after each logon, as this user (Task Scheduler, " + pullTaskName + ", no administrator; it starts lmice.exe with no window)?"
	if !on {
		question = "Remove the daily pull's task (" + pullTaskName + ")? The copies held stay."
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() {
		changes.RecordApproved("server.backup.pull.schedule."+map[bool]string{true: "on", false: "off"}[on], question, err)
	}()
	if !on {
		if err := taskRemove(pullTaskName); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "The daily pull is off; the copies held stay.")
		return err
	}
	sid, exe, err := jobTaskUser()
	if err != nil {
		return err
	}
	start := time.Now().Format("2006-01-02") + "T08:00:00"
	if err := taskAdd(pullTaskName, pullTaskXML(sid, exe, start, pullTaskArgs()), false); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(out, "The head's backup is pulled every day at 08:00 and after each logon (caught up when the PC was off); lmice server backup pull -y does it now."); err != nil {
		return err
	}
	// The task runs with nobody to type a passphrase: say so now, not at
	// its first silent failure.
	if fleets, ferr := reachFleets(); ferr == nil {
		for _, f := range fleets {
			if why := reachKeyUnattended(f.Key); why != "" {
				fmt.Fprintf(out, "Not unattended yet for %s: %s\n", f.label(), why)
			}
		}
	}
	return nil
}

// reachKeyUnattended is "" when a task can use the reach key with nobody
// there: it has no passphrase, or the user's ssh-agent holds it (Windows'
// ssh-agent keeps it for the user across logons). Otherwise what to do.
// Windows' own OpenSSH asks Windows' ssh-agent, not PATH's (a Git Bash's,
// which knows none): reachSiteProgram. A variable: a test reads no real
// key or agent.
var reachKeyUnattended = func(key string) string {
	keygen, err := reachSiteProgram("ssh-keygen")
	if err != nil {
		return ""
	}
	open := exec.Command(keygen, "-y", "-P", "", "-f", key)
	hideWindow(open)
	if open.Run() == nil {
		return ""
	}
	list := exec.Command(keygen, "-l", "-E", "sha256", "-f", key+".pub")
	hideWindow(list)
	raw, _ := list.Output()
	print := ""
	for _, w := range strings.Fields(string(raw)) {
		if strings.HasPrefix(w, "SHA256:") {
			print = w
			break
		}
	}
	if add, err := reachSiteProgram("ssh-add"); err == nil && print != "" {
		held := exec.Command(add, "-l", "-E", "sha256")
		hideWindow(held)
		if got, _ := held.Output(); strings.Contains(string(got), " "+print+" ") {
			return ""
		}
	}
	return reachKeyAgentHint(key)
}

// reachKeyAgentHint: the key has a passphrase and no ssh-agent holds it.
func reachKeyAgentHint(key string) string {
	if platform.NativeWindows {
		return "its reach key " + key + " has a passphrase and Windows' ssh-agent does not hold it, so every run fails (lmice runs ssh in batch mode). Once, as administrator: Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent. Then, as yourself: ssh-add \"" + key + "\" (the reach line does both when it runs again)"
	}
	return "its reach key " + key + " has a passphrase and no ssh-agent of this session holds it, and a timer has none: every run fails until the key is in an agent the timer reaches"
}
