package main

// Who may administer a machine, as lmice intrusion judges it: sudo, admin,
// wheel and docker on Linux, admin on macOS, Administrators on Windows. As
// with keys, the accounts a machine had when its administrators were first
// read are its starting point, listed and not raised; one that appears
// after that and that nobody recorded is critical, since an extra
// administrator is how a break-in keeps its way back in. A person records
// whose an account is with `lmice intrusion known --admin ACCOUNT -d D`,
// kept in intrusion/admins.toml in the fleet folder: per machine, since an
// account name means a different person on another machine. In a folder,
// not at the top, so no new .toml sits beside the fleet file (a new one
// made every lmice use its cached fleet file), and an lmice
// not yet rolled, which reads keys.toml strictly, never meets a table it
// does not know.

import (
	"cmp"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// AdminAccount is one account that may administer a machine.
type AdminAccount struct {
	Account string   `json:"account"`
	Groups  []string `json:"groups"`
	// Holder: whose it is, from intrusion/admins.toml; empty when nobody
	// recorded it.
	Holder string `json:"holder,omitempty"`
	// FirstSeen: when lmice intrusion first read it there; New: it appeared
	// after the machine's administrators were first read.
	FirstSeen string `json:"first_seen,omitempty"`
	New       bool   `json:"new,omitempty"`
	// Builtin: Windows' built-in Administrator (its SID ends in -500,
	// whatever its name). Disabled: it cannot sign in, so it administers
	// nothing: listed, never raised, and not remembered, so turning it on
	// later is a new administrator.
	Builtin  bool `json:"builtin,omitempty"`
	Disabled bool `json:"disabled,omitempty"`
}

// KnownAdmin is one administrator a person recorded.
type KnownAdmin struct {
	// Machine: the device, or DEVICE/windows for a WSL device's Windows.
	Machine   string `json:"machine"`
	Account   string `json:"account"`
	Holder    string `json:"holder"`
	Confirmed string `json:"confirmed,omitempty"`
}

// adminsSeen follows a machine's name in intrusion-keys-seen.json for its
// administrators' first reads.
const adminsSeen = "#admins"

var (
	adminMachine = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}(/windows)?$`)
	adminAccount = matchOnDemand(`^[^\x00-\x1f\x7f|-][^\x00-\x1f\x7f|]{0,255}$`)
)

// addAdmin adds a group to an account, the account at its first group.
func (d *IntrusionDevice) addAdmin(group, account string) {
	for i := range d.Admins {
		if d.Admins[i].Account == account {
			if !slices.Contains(d.Admins[i].Groups, group) {
				d.Admins[i].Groups = append(d.Admins[i].Groups, group)
			}
			return
		}
	}
	d.Admins = append(d.Admins, AdminAccount{Account: account, Groups: []string{group}})
}

// markAdmin sets what Windows' reader marked an account (builtin,
// disabled; separated by commas).
func (d *IntrusionDevice) markAdmin(account, marks string) {
	for i := range d.Admins {
		if d.Admins[i].Account == account {
			for _, m := range strings.Split(marks, ",") {
				switch m {
				case "builtin":
					d.Admins[i].Builtin = true
				case "disabled":
					d.Admins[i].Disabled = true
				}
			}
		}
	}
}

// judgeAdmins says whose each administrator is and which appeared since the
// machine's first read (seen: its DEVICE#admins entry), and raises those
// nobody recorded.
func judgeAdmins(d *IntrusionDevice, known []KnownAdmin, seen map[string]string) {
	if d.facts.adminsUnread {
		return
	}
	var appeared []AdminAccount
	var builtin *AdminAccount
	for i := range d.Admins {
		a := &d.Admins[i]
		for _, k := range known {
			if k.Machine == d.Device && strings.EqualFold(k.Account, a.Account) {
				a.Holder = cmp.Or(k.Holder, "recorded")
			}
		}
		if a.Disabled {
			continue
		}
		if seen != nil {
			a.FirstSeen = seen[a.Account]
			a.New = a.FirstSeen == ""
		}
		switch {
		case a.New && a.Holder == "":
			appeared = append(appeared, *a)
		case a.Builtin && a.Holder == "":
			builtin = a
		}
	}
	device, windows := strings.CutSuffix(d.Device, "/windows")
	flag := ""
	if windows {
		flag = " --windows"
	}
	// Windows' built-in Administrator turned on, there since the first
	// read: off on a stock Windows, and the account a guess tries first
	// (its SID ends in -500 whatever its name).
	if builtin != nil {
		d.add("admin-builtin", fmt.Sprintf("Windows' built-in Administrator (%s) is turned on, and nobody said why", builtin.Account),
			"Off on a stock Windows; its SID ends in -500 whatever its name, so it is the administrator a guess tries first.",
			fmt.Sprintf("if it is meant (a recovery account, Windows LAPS): lmice intrusion known --admin %s -d %s%s --holder 'WHOSE' -y; if not: Disable-LocalUser -Name %s, in an administrator PowerShell on that PC", shellQuote(builtin.Account), device, flag, shellQuote(builtin.Account)), "")
	}
	if len(appeared) == 0 {
		return
	}
	var names []string
	for _, a := range appeared {
		names = append(names, fmt.Sprintf("%s (%s)", a.Account, strings.Join(a.Groups, ", ")))
	}
	record := fmt.Sprintf("lmice intrusion known --admin %s -d %s%s --holder 'WHOSE' -y", shellQuote(appeared[0].Account), device, flag)
	title := "a new account may administer it, and nobody said whose: " + names[0]
	if len(appeared) > 1 {
		title = fmt.Sprintf("%d new accounts may administer it, and nobody said whose", len(appeared))
		record = fmt.Sprintf("lmice intrusion known --admin ACCOUNT -d %s%s --holder 'WHOSE' -y for each", device, flag)
	}
	remove := "take it out of the group (Linux: sudo gpasswd -d ACCOUNT GROUP) and look at how it got there (lmice changes, the journal)"
	switch d.System {
	case "windows":
		remove = "take it out (Remove-LocalGroupMember -SID S-1-5-32-544 -Member ACCOUNT, in an administrator PowerShell on that PC) and look at how it got there (Windows' event log)"
	case "macos":
		remove = "take it out (sudo dseditgroup -o edit -d ACCOUNT -t user admin) and look at how it got there"
	}
	d.add("admin-new", title,
		strings.Join(names, ", ")+": added since the administrators there were first read; nobody recorded whose.",
		"whose is it? if it is meant: "+record+"; if not: "+remove, "")
}

// adminsText lists the administrators in one line.
func adminsText(admins []AdminAccount) string {
	var parts []string
	for _, a := range admins {
		about := []string{strings.Join(a.Groups, ", ")}
		if a.Builtin {
			about = append(about, "the built-in Administrator")
		}
		if a.Disabled {
			about = append(about, "disabled")
		}
		if a.Holder != "" {
			about = append(about, a.Holder)
		}
		if a.New && a.Holder == "" {
			about = append(about, "new, nobody said whose")
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", a.Account, strings.Join(about, "; ")))
	}
	return strings.Join(parts, "; ")
}

// adminsFilePath is intrusion/admins.toml in the fleet folder.
func adminsFilePath() (string, error) {
	fleetFile, err := fleetFilePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(fleetFile), "intrusion", "admins.toml"), nil
}

// loadKnownAdmins reads the recorded administrators; no fleet folder or no
// file is none.
func loadKnownAdmins() (string, []KnownAdmin, error) {
	file, err := adminsFilePath()
	if err != nil {
		return "", nil, nil
	}
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return file, nil, nil
	}
	if err != nil {
		return file, nil, err
	}
	admins, err := parseKnownAdmins(string(raw))
	if err != nil {
		return file, nil, fmt.Errorf("%s: %w", file, err)
	}
	return file, admins, nil
}

// parseKnownAdmins reads [[admin]] tables of "string" values (the tweaks
// file's strict subset of TOML).
func parseKnownAdmins(text string) ([]KnownAdmin, error) {
	admins, err := readStringTables(text, "admin", "an", func(a *KnownAdmin, n int, name, s string) error {
		switch name {
		case "machine":
			a.Machine = s
		case "account":
			a.Account = s
		case "holder":
			a.Holder = s
		case "confirmed":
			a.Confirmed = s
		default:
			return fmt.Errorf("line %d: unknown key %q (machine, account, holder, confirmed)", n, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, a := range admins {
		if !adminMachine.MatchString(a.Machine) {
			return nil, fmt.Errorf("%q is not a machine (DEVICE, or DEVICE/windows)", a.Machine)
		}
		if !adminAccount(a.Account) {
			return nil, fmt.Errorf("%q is not an account name", a.Account)
		}
	}
	return admins, nil
}

const adminsHeader = `# Accounts that may administer a machine and whose each is (lmice
# intrusion known --admin). lmice intrusion raises an administrator that
# appeared since the machine's administrators were first read when it is
# not here. machine: the device, or DEVICE/windows for the Windows a WSL
# device runs on; account: as lmice intrusion lists it.
`

func renderKnownAdmins(admins []KnownAdmin) string {
	var b strings.Builder
	b.WriteString(adminsHeader)
	for _, a := range admins {
		fmt.Fprintf(&b, "\n[[admin]]\nmachine = %s\naccount = %s\nholder = %s\n", toml.Quote(a.Machine), toml.Quote(a.Account), toml.Quote(a.Holder))
		if a.Confirmed != "" {
			fmt.Fprintf(&b, "confirmed = %s\n", toml.Quote(a.Confirmed))
		}
	}
	return b.String()
}

// confirmAdmin records whose an administrator is, committed and pushed in
// the fleet folder as keys.toml is.
func confirmAdmin(opts cli.Options, args []string, out io.Writer) (err error) {
	usage := "lmice intrusion known --admin ACCOUNT -d D [--windows] --holder TEXT -y (--windows: the Windows a WSL device runs on)"
	a := KnownAdmin{Confirmed: time.Now().Format("2006-01-02")}
	windows := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--admin" && i+1 < len(args):
			i++
			a.Account = strings.TrimSpace(args[i])
		case args[i] == "--holder" && i+1 < len(args):
			i++
			a.Holder = strings.TrimSpace(args[i])
		case args[i] == "--windows":
			windows = true
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", args[i], usage))
		}
	}
	if !adminAccount(a.Account) {
		return cli.UsageError("which account? its name as lmice intrusion lists it under \"may administer it\": " + usage)
	}
	if len(opts.Devices) != 1 {
		return cli.UsageError("which machine? one -d D: " + usage)
	}
	if a.Holder == "" || strings.ContainsAny(a.Holder, "\x00\r\n") || len(a.Holder) > 200 {
		return cli.UsageError("--holder says whose the account is, in one line (a person, a service): " + usage)
	}
	a.Machine = opts.Devices[0]
	if _, machines, err := loadMachinesFrom(opts.Config); err == nil {
		if _, err := findMachine(machines, a.Machine); err != nil {
			return cli.UsageError(err.Error())
		}
	}
	if windows {
		a.Machine += "/windows"
	}
	file, err := adminsFilePath()
	if err != nil {
		return err
	}
	unlock, err := lockFile(file)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	admins, err := parseKnownAdmins(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	var kept []KnownAdmin
	for _, old := range admins {
		if old.Machine == a.Machine && strings.EqualFold(old.Account, a.Account) {
			if old.Holder == a.Holder {
				if opts.JSON {
					return cli.WriteJSON(out, map[string]any{"admin": old, "file": file, "changed": false})
				}
				fmt.Fprintf(out, "%s on %s is already known (%s); nothing to change\n", a.Account, a.Machine, old.Holder)
				return nil
			}
			continue
		}
		kept = append(kept, old)
	}
	question := fmt.Sprintf("Record %s as a known administrator of %s (%s), in %s?", a.Account, a.Machine, a.Holder, file)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("intrusion.admin", question, err) }()
	text := renderKnownAdmins(append(kept, a))
	if _, err := parseKnownAdmins(text); err != nil {
		return fmt.Errorf("intrusion/admins.toml would not read back (%v); nothing written", err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return err
	}
	dir := filepath.Dir(filepath.Dir(file))
	committed := commitTweaks(dir, file, fmt.Sprintf("intrusion: %s on %s recorded as a known administrator (lmice intrusion known --admin)", a.Account, a.Machine))
	push := ""
	if committed {
		push = pushTweaks(dir)
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"admin": a, "file": file, "committed": committed, "pushed": push == "pushed", "changed": true})
	}
	fmt.Fprintf(out, "%s on %s recorded as a known administrator (%s) in %s", a.Account, a.Machine, a.Holder, file)
	switch {
	case push == "pushed":
		fmt.Fprint(out, ", committed and pushed")
	case push == "failed":
		fmt.Fprint(out, " and committed; the push failed, so it is on this machine only (git push in the fleet folder)")
	case committed:
		fmt.Fprint(out, " and committed")
	}
	fmt.Fprintln(out)
	return nil
}
