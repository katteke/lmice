// lmice clean journal-cap [SIZE]: the systemd journal's lasting cap. A
// drop-in, /etc/systemd/journald.conf.d/60-lmice-journal-cap.conf, sets
// SystemMaxUse (SIZE, else the device's own default: a 400th of the disk
// the journal is on, between 128 MB and 1 GB), and journald, restarted,
// keeps the journal under it from then on. A file it replaces is kept as
// .bak-DATE; the change is recorded as the tweak journal-cap. As root
// (sudo -n). `lmice clean --kind journal` trims the journal to its cap once.
package main

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"strings"
	"time"
)

// journalCapFile is the drop-in, below LMICE_SPACE_ROOT in a test.
const journalCapFile = "/etc/systemd/journald.conf.d/60-lmice-journal-cap.conf"

// journalReadScript prints journal=KIB|DISKKIB|SYSTEMMAXUSE as
// space-system.sh does, and root=yes|no (root, or sudo -n).
const journalReadScript = `command -v journalctl >/dev/null 2>&1 || { echo journal=none; exit 0; }
k=$(journal_kib)
fs=$(df -kP "$sys_root/var/log" 2>/dev/null | awk 'NR == 2 { print $2 }')
cap=$(cat "$sys_root"/usr/lib/systemd/journald.conf.d/*.conf "$sys_root"/etc/systemd/journald.conf "$sys_root"/etc/systemd/journald.conf.d/*.conf 2>/dev/null |
  sed -n 's/^[[:space:]]*SystemMaxUse[[:space:]]*=[[:space:]]*//p' | tail -n 1)
printf 'journal=%s|%s|%s\n' "${k:-0}" "${fs:-0}" "$cap"
if [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; then echo root=yes; else echo root=no; fi
`

// JournalCap is what journal-cap read and, once approved, did.
type JournalCap struct {
	Schema   string `json:"schema_version"`
	Device   string `json:"device"`
	Executed bool   `json:"executed"`
	File     string `json:"file"`
	// Cap is SystemMaxUse as written (596M); Was the cap before, if any.
	Cap        string `json:"cap"`
	Was        string `json:"was,omitempty"`
	JournalKiB uint64 `json:"journal_kib"`
	// AfterKiB is the journal's size after journald's restart.
	AfterKiB uint64 `json:"after_kib,omitempty"`
	Tweak    string `json:"tweak,omitempty"`
}

func journalCap(opts cli.Options, out io.Writer) error {
	args := opts.Rest[1:]
	why := ""
	var size string
	for i := 0; i < len(args); i++ {
		switch flag, value, inline := strings.Cut(args[i], "="); {
		case flag == "--why":
			if !inline {
				if i+1 >= len(args) {
					return cli.UsageError("--why needs a value")
				}
				i++
				value = args[i]
			}
			why = value
		case size == "" && !strings.HasPrefix(args[i], "-"):
			size = args[i]
		default:
			return cli.UsageError("lmice clean journal-cap [SIZE] [--why TEXT] [-d D] [-y|-n]: SIZE as journald reads it (512M, 1G); without it a 400th of the journal's disk, between 128M and 1G")
		}
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice clean journal-cap changes one device: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		return fmt.Errorf("%s: %s", m.ID, notForWindows(m.ID))
	}
	return journalCapMachine(opts, out, m, this, size, why)
}

// journalCapMachine reads the machine, asks, writes the drop-in, restarts
// journald and records the tweak.
func journalCapMachine(opts cli.Options, out io.Writer, m Machine, this, size, why string) (err error) {
	read := func() (journalFacts, error) {
		answer, status, detail := answerOn(m, this, runOn(m, this, []string{"sh", "-s"}, shellBlock("export LC_ALL=C\n"+spaceCommonShell+journalReadScript), time.Minute))
		if status != "" {
			return journalFacts{}, fmt.Errorf("%s: %s", m.ID, detail)
		}
		return parseJournalFacts(answer), nil
	}
	f, err := read()
	if err != nil {
		return err
	}
	if !f.found {
		return fmt.Errorf("%s: no systemd journal here (journalctl is not installed)", m.ID)
	}
	kib, ok := journalDefaultCap(f.diskKiB), true
	if size != "" {
		kib, ok = systemdSizeKiB(size)
		if !ok || kib < 16*1024 {
			return cli.UsageError(fmt.Sprintf("%q is not a size for the journal: 16M or more, as journald reads it (512M, 1G)", size))
		}
	}
	r := JournalCap{Schema: "linuxmice.clean.journal-cap.v1", Device: m.ID, File: journalCapFile, Cap: fmt.Sprintf("%dM", kib/1024), Was: f.cap, JournalKiB: f.kib}
	write := func() error {
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err := fmt.Fprintln(out, textJournalCap(r))
		return err
	}
	if was, set := systemdSizeKiB(f.cap); set && was/1024 == kib/1024 {
		return write()
	}
	question := fmt.Sprintf("On %s: write %s (SystemMaxUse=%s) and restart systemd-journald, which then keeps the journal under %s (it is %s now)? A file it replaces is kept as .bak-%s; the tweak journal-cap records it.", m.ID, journalCapFile, r.Cap, humanKiB(kib/1024*1024), humanKiB(f.kib), backupDate())
	if !opts.DryRun && !f.root {
		return fmt.Errorf("%s: writing %s needs root, and sudo -n asks for a password there: lmice vault sudo VAULT/NAME -d %s -- lmice clean journal-cap %s -y", m.ID, journalCapFile, m.ID, r.Cap)
	}
	if asked := cli.Approve(opts, question); asked != nil {
		if err := write(); err != nil {
			return err
		}
		if asked == cli.ErrPlanned {
			return nil
		}
		return cli.Answered{Err: asked}
	}
	defer func() { changes.RecordApproved("clean.journal-cap", question, err) }()
	script := fmt.Sprintf(`set -e
f="${LMICE_SPACE_ROOT:-}%s"
mkdir -p "${f%%/*}"
if [ -f "$f" ]; then
  b="$f.bak-%s"; n=1
  while [ -e "$b" ]; do b="$f.bak-%s-$n"; n=$((n + 1)); done
  cp -p "$f" "$b"
fi
printf '[Journal]\nSystemMaxUse=%s\n' > "$f"
chmod 644 "$f"
systemctl restart systemd-journald
`, journalCapFile, backupDate(), backupDate(), r.Cap)
	run := runOn(m, this, []string{"sh", "-s"}, shellBlock(`s=; [ "$(id -u)" = 0 ] || s="sudo -n"; $s sh -c `+shellQuote(script)), time.Minute)
	if _, status, detail := answerOn(m, this, run); status != "" {
		return fmt.Errorf("%s: %s", m.ID, detail)
	}
	if run.Code != 0 {
		return fmt.Errorf("%s: writing %s failed: %s", m.ID, journalCapFile, strings.TrimSpace(run.Stderr))
	}
	r.Executed = true
	if after, err := read(); err == nil {
		r.AfterKiB = after.kib
	}
	if why == "" {
		why = "journald's own cap is a tenth of the disk, up to 4 GB; the journal above a smaller cap is old logs nobody reads"
	}
	r.Tweak = saveTweak(m.ID, Tweak{Name: "journal-cap", What: "journald keeps the journal under " + r.Cap + " (SystemMaxUse in a drop-in, lmice clean journal-cap)", Why: why,
		Paths: []string{journalCapFile}, Undo: "remove " + journalCapFile + " and run systemctl restart systemd-journald"}, "lmice clean journal-cap", false)
	return write()
}

type journalFacts struct {
	found        bool
	kib, diskKiB uint64
	cap          string
	root         bool
}

func parseJournalFacts(answer string) journalFacts {
	var f journalFacts
	for _, kv := range probe.TrimmedLinesWithBareKeys(answer) {
		switch key, value := kv.Key, kv.Value; key {
		case "journal":
			p := strings.Split(value, "|")
			if len(p) == 3 {
				f.found = true
				f.kib, _ = parseUint(p[0])
				f.diskKiB, _ = parseUint(p[1])
				f.cap = p[2]
			}
		case "root":
			f.root = value == "yes"
		}
	}
	return f
}

func textJournalCap(r JournalCap) string {
	switch {
	case r.Executed:
		return fmt.Sprintf("%s: the journal's cap is %s (%s); the journal is %s (was %s); tweak journal-cap %s", r.Device, r.Cap, r.File, humanKiB(r.AfterKiB), humanKiB(r.JournalKiB), r.Tweak)
	case r.Was != "" && r.Cap != "":
		if was, ok := systemdSizeKiB(r.Was); ok {
			if c, _ := systemdSizeKiB(r.Cap); was/1024 == c/1024 {
				return fmt.Sprintf("%s: the journal's cap is %s already; the journal is %s", r.Device, r.Was, humanKiB(r.JournalKiB))
			}
		}
	}
	was := "journald's own (a tenth of the disk, up to 4 GB)"
	if r.Was != "" {
		was = r.Was
	}
	return fmt.Sprintf("%s: would cap the journal at %s (now %s; the journal is %s) in %s and restart systemd-journald", r.Device, r.Cap, was, humanKiB(r.JournalKiB), r.File)
}
