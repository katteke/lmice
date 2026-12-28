package main

// `lmice batch --into DIR`: Attention's reads of each Windows PC in one SSH
// session and one PowerShell. Every 30 minutes Attention read a Windows PC
// with health, services and intrusion, each its own lmice-go, its own SSH
// login and its own powershell.exe: on a PC running a game (4 cores, the
// game holding them at 87 to 100%) about 8 s of CPU in a 2-second burst, a
// stutter every half hour (measured; the aim: light enough that a PC running
// a game needs no hold).
//
// So Attention runs this beside its other reads (a Windows PC's readers
// wait for it, batchReady): for each Windows PC it reaches, the three
// readers go as one PowerShell, each in a scope of its own, and each answer
// is written into DIR under the exact command its reader would have run.
// Attention's own health, services and intrusion runs carry DIR in
// LINUXMICE_BATCH, and runOn hands a reader its answer from there (once,
// while young) instead of logging in again. An answer the batch did not get
// (the PC off, locked, Constrained Language Mode, a script that failed) is
// simply not there: that reader reads the PC itself, as before.
//
// The batch's PowerShell starts the PC's own lmice.exe for
// health and services (probe health, probe services; lmiceFirstScript),
// their scripts only the fallback; after lmice.exe's health it runs
// health-security.ps1, what only WMI and COM tell (Defender, BitLocker,
// the firewall, temperatures). PowerShell still starts once, in the same
// login, for that and for intrusion: one login, one PowerShell, two short
// lmice.exe.
//
// A run a person starts (lmice attention, the GUI's page) does not wait on
// a PC for that: every batch keeps each PC's answers (batchKeptDir), and a
// person's run takes them while younger than batchKeptFor (lmice batch
// --kept) and says how old they are. Only a PC with no such answer is read
// then, as before. The scheduled run (lmice attention notify, every 30
// minutes) always reads the PCs, so what it records and pushes is as of
// its own run, and no PC is read more often than before.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// batchEnv names the folder a run's batched answers are in.
const batchEnv = "LINUXMICE_BATCH"

// batchFresh is how long a batched answer stands: one Attention run.
const batchFresh = 10 * time.Minute

// batchKeptDir is where each PC's last batched answers are kept, under
// the same names as in a run's folder.
const batchKeptDir = ".cache/linuxmice/attention-batch"

// batchKeptFor is how long a kept answer stands for a run a person
// started: the scheduled run's 30 minutes and its own time.
const batchKeptFor = 40 * time.Minute

// batchReady names the file Attention writes into the folder once its
// batch has ended. The batch runs beside the run's other reads, so a
// Windows PC's reader waits for it (at most batchTimeout and a little)
// before it looks for its answer.
const batchReady = "ready"

// batchTimeout is the longest Attention gives the batch.
const batchTimeout = 240 * time.Second

// batchWaitStep is how often a reader looks for batchReady (a variable for
// tests).
var batchWaitStep = 100 * time.Millisecond

// batchDone waits for dir's batch to end: false when the folder went or
// the batch's time ran out.
func batchDone(dir string) bool {
	deadline := time.Now().Add(batchTimeout + 10*time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, batchReady)); err == nil {
			return true
		}
		if _, err := os.Stat(dir); err != nil || time.Now().After(deadline) {
			return false
		}
		time.Sleep(batchWaitStep)
	}
}

// intrusionDefaultDays is lmice intrusion's window without --days, the one
// Attention reads.
const intrusionDefaultDays = 7

// batchPart is one reader in the batch: what runs in the batch's
// PowerShell, and the command line and stdin its own reader sends, which
// names its answer.
type batchPart struct {
	script  string
	command func(m Machine, this string) ([]string, string)
}

// windowsBatchScripts are the readers Attention runs on a Windows PC:
// health as its reader runs it (lmice.exe's probe health, then the part
// only WMI and COM tell, healthWindowsReader), services by lmice.exe first
// (its reader's own line needs no PowerShell; here PowerShell runs
// anyway), intrusion in PowerShell.
func windowsBatchScripts() []batchPart {
	health := healthWindowsReader()
	intrusion := windowsIntrusionReader(intrusionDefaultDays)
	return []batchPart{
		{health, func(m Machine, this string) ([]string, string) { return windowsCommandOn(m, this, health) }},
		{lmiceFirstScript("services", servicesWindowsProbe, ""), func(Machine, string) ([]string, string) {
			return exeFirstCommand("services", servicesWindowsProbe)
		}},
		{intrusion, func(m Machine, this string) ([]string, string) { return windowsCommandOn(m, this, intrusion) }},
	}
}

type batchAnswer struct {
	// Only reuse readings kept by this release. The previous controller
	// may have installed the update without clearing its own cache.
	Release string `json:"release,omitempty"`
	At      int64  `json:"at"`
	Stdout  string `json:"stdout"`
	Stderr  string `json:"stderr"`
	// Code and Device are set for a PC SSH could not connect to
	// (batchUnreachedPath): 255, as SSH ended.
	Code   int    `json:"code,omitempty"`
	Device string `json:"device,omitempty"`
}

// batchKey names one reader's command on one machine.
func batchKey(id string, argv []string, stdin string) string {
	h := sha256.New()
	io.WriteString(h, id)
	for _, a := range argv {
		h.Write([]byte{0})
		io.WriteString(h, a)
	}
	h.Write([]byte{0, 0})
	io.WriteString(h, stdin)
	return hex.EncodeToString(h.Sum(nil))
}

// batchKeys names each batched reader's answer on m, in the batch's order.
func batchKeys(m Machine, this string) []string {
	parts := windowsBatchScripts()
	keys := make([]string, len(parts))
	for i, p := range parts {
		argv, stdin := p.command(m, this)
		keys[i] = batchKey(m.ID, argv, stdin)
	}
	return keys
}

// batchCarries says whether the batch reads this command on m: only such a
// reader waits for it.
func batchCarries(m Machine, this string, argv []string, stdin string) bool {
	key := batchKey(m.ID, argv, stdin)
	for _, k := range batchKeys(m, this) {
		if k == key {
			return true
		}
	}
	return false
}

// batchedAnswer is the answer this run's batch already read for exactly
// this command on m, taken once (the file goes). A command the batch does
// not read (events, deps...) never waits for it.
func batchedAnswer(m Machine, this string, argv []string, stdin string) (ran, bool) {
	dir := os.Getenv(batchEnv)
	if dir == "" || !m.Windows || m.ID == this || !batchCarries(m, this, argv, stdin) || !batchDone(dir) {
		return ran{}, false
	}
	path := filepath.Join(dir, batchKey(m.ID, argv, stdin)+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return ran{}, false
	}
	os.Remove(path)
	var a batchAnswer
	if json.Unmarshal(raw, &a) != nil || time.Since(time.Unix(a.At, 0)) > batchFresh {
		return ran{}, false
	}
	return ran{Started: true, Stdout: a.Stdout, Stderr: a.Stderr}, true
}

// batchScript runs each script in a scope of its own and prints one line
// per script: "lmice-batch N STDOUT STDERR", each base64 of UTF-8. Each
// script is in it as it is, a script block of its own ({ SCRIPT }), never
// base64 decoded and run (the shape Defender's ClickFix detection looks
// for).
func batchScript(parts []batchPart) string {
	var b strings.Builder
	b.WriteString("$parts = @(\n")
	for i, p := range parts {
		if i > 0 {
			b.WriteString(",\n")
		}
		b.WriteString("{\n" + strings.TrimSuffix(p.script, "\n") + "\n}")
	}
	b.WriteString(`
)
function B64($s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$s")) }
for ($i = 0; $i -lt $parts.Count; $i++) {
  $out = ''
  # No try around it: inside one, an error that ends a statement (a
  # parameter that cannot bind) would end the whole reader, which on its
  # own goes on to its next line.
  $o = @(& $parts[$i] 2>&1)
  $text = @($o | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | Out-String -Stream -Width 4096)
  if ($text.Count) { $out = ($text -join "` + "`" + `n") + "` + "`" + `n" }
  $err = @($o | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "` + "`" + `n"
  "lmice-batch $i $(B64 $out) $(B64 $err)"
}
`)
	return b.String()
}

// parseBatch reads batchScript's lines: each script's stdout and stderr by
// its number; a line it cannot read is left out.
func parseBatch(stdout string, n int) map[int]batchAnswer {
	got := map[int]batchAnswer{}
	for _, line := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			// An empty stderr is no field (base64 of nothing).
			f = append(f, "")
		}
		if len(f) != 4 || f[0] != "lmice-batch" {
			continue
		}
		i, err := strconv.Atoi(f[1])
		if err != nil || i < 0 || i >= n {
			continue
		}
		out, err1 := base64.StdEncoding.DecodeString(f[2])
		errText, err2 := base64.StdEncoding.DecodeString(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		got[i] = batchAnswer{Stdout: string(out), Stderr: string(errText)}
	}
	return got
}

// batchRead is one PC's batch, written into dir; it returns how many
// answers it wrote and why none, if so.
func batchRead(m Machine, this, dir string, now time.Time) (int, string) {
	parts := windowsBatchScripts()
	argv, stdin := windowsCommandOn(m, this, batchScript(parts))
	r := runOn(m, this, argv, stdin, 3*time.Minute)
	if batchUnreached(r) {
		batchUnreachedWrite(dir, batchAnswer{At: now.Unix(), Stderr: r.Stderr, Code: 255, Device: m.ID})
	}
	switch {
	case !r.Started:
		return 0, fmt.Sprint(r.Err)
	case r.Code == 255 || r.TimedOut || r.Truncated:
		return 0, strings.TrimSpace(quietSSH(r.Stderr) + " (code " + strconv.Itoa(r.Code) + ")")
	}
	wrote := 0
	for i, a := range parseBatch(r.Stdout, len(parts)) {
		readerArgv, readerStdin := parts[i].command(m, this)
		a.At = now.Unix()
		raw, err := json.Marshal(a)
		if err != nil {
			continue
		}
		if os.WriteFile(filepath.Join(dir, batchKey(m.ID, readerArgv, readerStdin)+".json"), raw, 0o600) == nil {
			wrote++
		}
	}
	if wrote == 0 {
		return 0, "no answer came back (" + strings.TrimSpace(firstLine(r.Stdout+r.Stderr)) + ")"
	}
	return wrote, ""
}

// readBatchAnswer reads one answer file; false when it is not there or
// does not read.
func readBatchAnswer(path string) (batchAnswer, bool) {
	var a batchAnswer
	raw, err := os.ReadFile(path)
	return a, err == nil && json.Unmarshal(raw, &a) == nil
}

// writeBatchAnswer writes one answer file whole: a reader never sees half
// of one.
func writeBatchAnswer(path string, a batchAnswer) bool {
	raw, err := json.Marshal(a)
	if err != nil {
		return false
	}
	part := fmt.Sprintf("%s.%d.part", path, os.Getpid())
	if os.WriteFile(part, raw, 0o600) != nil {
		return false
	}
	return os.Rename(part, path) == nil
}

// batchKeep keeps m's answers just written into dir in kept, in place of
// the ones kept before: a part this batch did not get is not kept from an
// older batch.
func batchKeep(m Machine, this, dir, kept string) {
	if os.MkdirAll(kept, 0o700) != nil {
		return
	}
	for _, key := range batchKeys(m, this) {
		name := key + ".json"
		if a, ok := readBatchAnswer(filepath.Join(dir, name)); ok {
			a.Release = Version
			writeBatchAnswer(filepath.Join(kept, name), a)
		} else {
			os.Remove(filepath.Join(kept, name))
		}
	}
}

// A verified install makes this PC's previous version and reachability
// stale. Let the next Attention read refresh the batch in one connection.
func forgetInstalledBatch(m Machine, this string) {
	kept := attentionHome(batchKeptDir)
	if !filepath.IsAbs(kept) {
		return
	}
	for _, key := range batchKeys(m, this) {
		os.Remove(filepath.Join(kept, key+".json"))
	}
	os.Remove(batchUnreachedPath(kept, m.ID))
}

// batchFromKept puts m's kept answers younger than batchKeptFor into dir,
// marked as read now for this run's readers; it returns how many, and when
// the oldest of them was read.
func batchFromKept(m Machine, this, dir, kept string, now time.Time) (int, time.Time) {
	n, oldest := 0, time.Time{}
	for _, key := range batchKeys(m, this) {
		name := key + ".json"
		a, ok := readBatchAnswer(filepath.Join(kept, name))
		at := time.Unix(a.At, 0)
		if !ok || a.Release != Version || now.Sub(at) > batchKeptFor || at.After(now.Add(time.Minute)) {
			continue
		}
		a.At = now.Unix()
		if writeBatchAnswer(filepath.Join(dir, name), a) {
			n++
			if oldest.IsZero() || at.Before(oldest) {
				oldest = at
			}
		}
	}
	return n, oldest
}

// cmdBatch is `lmice batch` in the command table (main.go): its help and how it runs.
var cmdBatch = Command{
	Name:    "batch",
	About:   "Plumbing for Attention's run: each Windows PC's health, services and intrusion reads in one SSH session and one PowerShell, written into DIR for that run's own reads (LINUXMICE_BATCH), so a PC someone games on is logged in to once per run; each PC's answers are kept, and with --kept (a run a person started) a PC whose kept answers are under 40 minutes old is not read, they are used",
	Example: "lmice batch --into DIR --fleet; lmice batch --into DIR --kept --fleet",
	Data:    dataMachine,
	words:   true,
	run:     runBatch,
}

// runBatch: `lmice batch --into DIR [--kept] [--fleet | -d D]`, plumbing
// for Attention's run (never a person's): every Windows PC it reaches now.
// Each PC's answers are kept (batchKeptDir); with --kept a PC whose kept
// answers are young is not read, its kept answers go into DIR.
func runBatch(opts cli.Options, out io.Writer) error {
	// The batch reads the PCs itself: it never waits for a batch, its own
	// included.
	os.Unsetenv(batchEnv)
	dir, useKept := "", false
	for i := 0; i < len(opts.Rest); i++ {
		if opts.Rest[i] == "--kept" {
			useKept = true
			continue
		}
		if opts.Rest[i] == "--into" && i+1 < len(opts.Rest) {
			dir = opts.Rest[i+1]
			i++
			continue
		}
		return cli.UsageError(fmt.Sprintf("unexpected %q: lmice batch --into DIR [--kept] [--fleet | -d D]", opts.Rest[i]))
	}
	if !filepath.IsAbs(dir) {
		return cli.UsageError("lmice batch --into DIR: DIR is an absolute folder (Attention's own)")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	if len(opts.Devices) > 0 {
		if machines, err = machinesFor(this, machines, opts); err != nil {
			return err
		}
	}
	var pcs []Machine
	for _, m := range machines {
		if m.Windows && m.Kind == "device" && m.ID != this && m.Refused == "" && m.leftAlone() == "" {
			pcs = append(pcs, m)
		}
	}
	now := time.Now()
	lines := eachMachine(pcs, func(m Machine) batchLine {
		return batchOne(m, this, dir, attentionHome(batchKeptDir), useKept, now, batchRead)
	})
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": "linuxmice.batch.v1", "devices": lines})
	}
	for _, l := range lines {
		if l.KeptAt != 0 {
			l.Detail = fmt.Sprintf("(kept, read %d min ago)", int(now.Sub(time.Unix(l.KeptAt, 0)).Minutes()))
		}
		fmt.Fprintf(out, "%s: %d answers %s\n", l.Device, l.Answers, l.Detail)
	}
	return nil
}

// batchLine is one PC's line in lmice batch's answer.
type batchLine struct {
	Device  string `json:"device"`
	Answers int    `json:"answers"`
	// KeptAt is when kept answers were read (--kept), absent when the PC
	// was read now.
	KeptAt int64  `json:"kept_at,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// batchOne answers one PC into dir: from its kept answers when useKept and
// they are young (a PC that is off now is not answered for), else read
// now with read, whose answers are then kept.
//
// A PC SSH could not connect to (batchUnreached) is kept the same way: a
// run a person started takes that answer while young instead of waiting on
// the PC again, and every reader of the run gets it (unreachedInRun).
func batchOne(m Machine, this, dir, kept string, useKept bool, now time.Time, read func(Machine, string, string, time.Time) (int, string)) batchLine {
	if useKept && m.Offline == "" {
		if a, ok := batchUnreachedKept(m.ID, kept, now); ok {
			at := a.At
			a.At = now.Unix()
			batchUnreachedWrite(dir, a)
			return batchLine{Device: m.ID, KeptAt: at, Detail: unreachedDetail}
		}
		if n, at := batchFromKept(m, this, dir, kept, now); n > 0 {
			return batchLine{Device: m.ID, Answers: n, KeptAt: at.Unix()}
		}
	}
	n, why := read(m, this, dir, now)
	if n > 0 {
		batchKeep(m, this, dir, kept)
	}
	// Whether SSH could connect is kept as this read found it.
	if a, ok := readBatchAnswer(batchUnreachedPath(dir, m.ID)); ok && a.Code == 255 {
		if os.MkdirAll(kept, 0o700) == nil {
			a.Release = Version
			writeBatchAnswer(batchUnreachedPath(kept, m.ID), a)
		}
	} else {
		os.Remove(batchUnreachedPath(kept, m.ID))
	}
	return batchLine{Device: m.ID, Answers: n, Detail: why}
}

// unreachedDetail is a batch line's detail for a PC SSH could not connect
// to, as kept.
const unreachedDetail = "unreachable"

// batchUnreachedPath is where dir says SSH could not connect to device:
// one file a device, named as lmice-rust reads it too (fleet_access.rs,
// unreached_in_run).
func batchUnreachedPath(dir, device string) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, device)
	return filepath.Join(dir, "unreached-"+safe+".json")
}

// batchUnreached says whether r is SSH that never connected to the machine
// (no route, refused, or its ConnectTimeout passed): exit 255, nothing on
// stdout and SSH's own words for it. Every other reader of the machine
// would wait the same seconds for the same answer.
func batchUnreached(r ran) bool {
	return r.Started && r.Code == 255 && r.Stdout == "" && !r.TimedOut && strings.Contains(r.Stderr, "ssh: connect to host ")
}

// batchUnreachedWrite records in dir that SSH could not connect to
// a.Device.
func batchUnreachedWrite(dir string, a batchAnswer) {
	writeBatchAnswer(batchUnreachedPath(dir, a.Device), a)
}

// batchUnreachedKept is the kept answer that SSH could not connect to
// device, while younger than batchKeptFor.
func batchUnreachedKept(device, kept string, now time.Time) (batchAnswer, bool) {
	a, ok := readBatchAnswer(batchUnreachedPath(kept, device))
	return a, ok && batchUnreachedYoung(a, now)
}

func batchUnreachedYoung(a batchAnswer, now time.Time) bool {
	at := time.Unix(a.At, 0)
	return a.Release == Version && a.Code == 255 && a.Device != "" && now.Sub(at) <= batchKeptFor && !at.After(now.Add(time.Minute))
}

// batchUnreachedFromKept puts every kept "could not connect" younger than
// batchKeptFor into dir, marked as found now: a run a person started does
// so before it starts its readers, so none of them waits on that PC. It
// returns those devices, sorted.
func batchUnreachedFromKept(kept, dir string, now time.Time) []string {
	paths, _ := filepath.Glob(filepath.Join(kept, "unreached-*.json"))
	var devices []string
	for _, path := range paths {
		a, ok := readBatchAnswer(path)
		if !ok || !batchUnreachedYoung(a, now) {
			continue
		}
		a.At = now.Unix()
		if writeBatchAnswer(batchUnreachedPath(dir, a.Device), a) {
			devices = append(devices, a.Device)
		}
	}
	sort.Strings(devices)
	return devices
}

// unreachedInRun is this Attention run's answer for m when its batch, or
// the kept answer of an earlier one, found SSH could not connect to m: the
// same exit code and SSH's words, at once, for every command on m.
func unreachedInRun(m Machine, this string) (ran, bool) {
	dir := os.Getenv(batchEnv)
	if dir == "" || !m.Windows || m.ID == this {
		return ran{}, false
	}
	a, ok := readBatchAnswer(batchUnreachedPath(dir, m.ID))
	if !ok || a.Code != 255 || time.Since(time.Unix(a.At, 0)) > batchFresh {
		return ran{}, false
	}
	return ran{Started: true, Code: 255, Stderr: a.Stderr, Err: errors.New("exit status 255")}, true
}
