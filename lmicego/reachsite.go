package main

// `lmice fleet reach https://CONTROLLER:7346 --ca SHA256 -y` on a Windows PC
// whose lmice.exe is there already: the reach line's ending (install.ps1,
// the reach-data to reach-next blocks) done by lmice.exe itself, so no
// script from the site runs on the PC (no `irm ... | iex`, the shape
// Defender's ClickFix detection looks for, and nothing an execution policy
// has to allow). It reads the site's ca.crt and keeps it only when its
// SHA-256 is the one given (the authority the site's `lmice tools installer
// build` printed), and trusts that authority for this command alone, never
// in Windows' certificate store. Then, as the reach line: the reach list
// from BASE/reach.txt as data (every line held to the same patterns), the
// PC's own key made with Windows' ssh-keygen (a passphrase offered at a
// terminal, ssh-agent asked to hold it), the reach list and the pinned host
// keys written (the files there kept aside first), and the public key
// handed to the controller at BASE/reach, which answers whether it let the
// PC in or which command lets it in.

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	reachSiteURL      = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
	reachSiteSum      = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
	reachSiteDevLine  = regexp.MustCompile(`^[A-Za-z0-9._-]+ [A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+ ssh-ed25519 [A-Za-z0-9+/=]+$`)
	reachSiteCtrl     = regexp.MustCompile(`^controller [A-Za-z0-9._-]{1,64}$`)
	reachSiteNets     = matchOnDemand(`^networks [0-9./ ]{9,400}$`)
	reachSiteNet      = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$`)
	reachSiteFleet    = regexp.MustCompile(`^fleet [A-Za-z0-9._-]+$`)
	reachSiteColor    = regexp.MustCompile(`^color #[0-9a-fA-F]{6}$`)
	reachSiteLabel    = regexp.MustCompile(`^label [A-Za-z0-9 ._-]{1,40}$`)
	reachSitePubBlob  = regexp.MustCompile(`^AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}$`)
	reachSiteRefusing = regexp.MustCompile(`[^A-Za-z0-9 .,:;@/()_='-]`)
)

// reachSiteWords is true for `fleet reach https://...` on Windows: the PC's
// own reach over an install site. Any other `fleet reach` (a PC let in,
// --controller, --key) is a fleet device's, passed on or refused as before.
func reachSiteWords(opts cli.Options) bool {
	return platform.NativeWindows && len(opts.Rest) > 1 && opts.Rest[0] == "reach" && strings.HasPrefix(opts.Rest[1], "https://")
}

// reachSiteData is what BASE/reach.txt says, every line held to its pattern.
type reachSiteData struct {
	Controller string
	Fleet      string
	Label      string
	Color      string
	Networks   []netip.Prefix
	Devices    []reachSiteDevice
}

type reachSiteDevice struct{ Name, SSH, HostKey string }

// parseReachSite reads reach.txt as install.ps1's reach-data block does:
// first of each, anything else ignored.
func parseReachSite(text, controller string) reachSiteData {
	d := reachSiteData{Controller: controller}
	var ctrl, nets bool
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case reachSiteCtrl.MatchString(l) && !ctrl:
			d.Controller, ctrl = l[len("controller "):], true
		case reachSiteNets(l) && !nets:
			for _, n := range strings.Fields(l[len("networks "):]) {
				if p, err := netip.ParsePrefix(n); err == nil && reachSiteNet.MatchString(n) {
					d.Networks = append(d.Networks, p)
				}
			}
			nets = len(d.Networks) > 0
		case reachSiteFleet.MatchString(l) && d.Fleet == "" && !strings.HasPrefix(l[len("fleet "):], "."):
			d.Fleet = l[len("fleet "):]
		case reachSiteColor.MatchString(l) && d.Color == "":
			d.Color = l[len("color "):]
		case reachSiteLabel.MatchString(l) && d.Label == "":
			d.Label = l[len("label "):]
		case reachSiteDevLine.MatchString(l):
			f := strings.Fields(l)
			d.Devices = append(d.Devices, reachSiteDevice{Name: f[0], SSH: f[1], HostKey: f[2] + " " + f[3]})
		}
	}
	if len(d.Networks) == 0 {
		// The reach line's own default: the tailnet's range.
		d.Networks = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	}
	return d
}

// reachSiteFiles is the reach list and the folder of the key and the pinned
// host keys: the first fleet's (reach.toml), or a named fleet's beside it,
// as install.ps1's Get-LmiceReachPlace picks them, so a second fleet's
// reach never replaces the first's.
func reachSiteFiles(home, fleet, firstDevice string) (list, state string, err error) {
	firstList, firstKey, _ := reachFiles(home)
	first := func() (string, string, error) { return firstList, filepath.Dir(firstKey), nil }
	var namedList, namedState string
	if fleet != "" {
		l, k, _ := reachFleetFiles(home, fleet)
		namedList, namedState = l, filepath.Dir(k)
		if _, err := os.Stat(namedList); err == nil {
			return namedList, namedState, nil
		}
	}
	text, err := settingsFile("reach", firstList)
	if errors.Is(err, fs.ErrNotExist) {
		return first()
	}
	was, _, devices, _ := parseReachFleet(string(text))
	wasDevice := ""
	if len(devices) > 0 {
		wasDevice = devices[0].Name
	}
	if (was != "" && was == fleet) || (was == "" && wasDevice == firstDevice) {
		return first()
	}
	if fleet != "" {
		return namedList, namedState, nil
	}
	return "", "", fmt.Errorf("this PC reaches another fleet already (%s), and this install site names no fleet; each fleet keeps a list and a key of its own, so its controller's fleet file needs [fleet] name first", firstList)
}

// reachSiteList is the reach list's text, as the reach line writes it.
func reachSiteList(d reachSiteData, gui string) string {
	lines := []string{"# The fleet devices lmice.exe runs lmice on, the first that answers first (lmice fleet reach SITE writes this file anew)."}
	var table []string
	if d.Fleet != "" {
		table = append(table, `name = "`+d.Fleet+`"`)
	}
	if d.Label != "" {
		table = append(table, `label = "`+d.Label+`"`)
	}
	if d.Color != "" {
		table = append(table, `color = "`+d.Color+`"`)
	}
	table = append(table, `gui = "`+gui+`"`)
	lines = append(append(lines, "", "[fleet]"), table...)
	for _, dev := range d.Devices {
		lines = append(lines, "", "[[device]]", `name = "`+dev.Name+`"`, `ssh = "`+dev.SSH+`"`)
	}
	return strings.Join(lines, "\n") + "\n"
}

// reachSiteKnown is the pinned host keys, one line a device.
func reachSiteKnown(d reachSiteData) string {
	var b strings.Builder
	for _, dev := range d.Devices {
		b.WriteString(dev.Name + " " + dev.HostKey + "\n")
	}
	return b.String()
}

// reachSiteClient fetches the site's authority over an unchecked connection,
// keeps it only when its SHA-256 is sum (as the printed line checks the file
// it downloads), and returns a client that trusts that authority alone.
func reachSiteClient(base, sum string) (*http.Client, []byte, error) {
	peek := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}} // #nosec: only read, its hash checked below
	resp, err := peek.Get(base + "/" + caSiteFile)
	if err != nil {
		return nil, nil, fmt.Errorf("could not read %s/%s (%v): check that this PC reaches that address (is the fleet's WireGuard tunnel up, or Tailscale signed in?)", base, caSiteFile, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("could not read %s/%s (%s)", base, caSiteFile, cmp.Or(resp.Status, fmt.Sprint(err)))
	}
	got := sha256.Sum256(raw)
	if !strings.EqualFold(hex.EncodeToString(got[:]), sum) {
		return nil, nil, fmt.Errorf("%s/%s is not the fleet authority --ca names (its SHA-256 is %s): check the line the site printed; nothing was changed", base, caSiteFile, hex.EncodeToString(got[:]))
	}
	pool := x509.NewCertPool()
	for rest := raw; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			pool.AddCert(c)
		}
	}
	if pool.Equal(x509.NewCertPool()) {
		return nil, nil, fmt.Errorf("%s/%s holds no certificate", base, caSiteFile)
	}
	return &http.Client{Timeout: 180 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}, raw, nil
}

// reachSiteAddrs are this PC's IPv4 addresses (a variable: a test brings
// its own).
var reachSiteAddrs = func() []string {
	addrs, _ := net.InterfaceAddrs()
	var out []string
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			out = append(out, n.IP.String())
		}
	}
	return out
}

// reachSiteProgram finds one of Windows' OpenSSH client programs.
//
// Windows' own come first, as they use Windows' ssh-agent service, which
// holds a key's passphrase: Win32-OpenSSH in Program Files (a newer one,
// with post-quantum key exchange, when installed), then Windows' own in
// System32, PATH last. A Git Bash's PATH finds Git's ssh.exe first, which
// knows no Windows ssh-agent, so a key with a passphrase fails there.
func reachSiteProgram(name string) (string, error) {
	if p, err := windowsOpenSSH(name); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", windowsOpenSSHMissing(name)
}

// windowsOpenSSH is Windows' OpenSSH client program by a fixed path alone:
// Program Files' OpenSSH, then System32's, each folder as Windows names it
// (windowsFolder), never through PATH or an environment variable. What an
// administrator's step runs (lmice server join) is found this way.
func windowsOpenSSH(name string) (string, error) {
	for _, p := range []string{
		filepath.Join(windowsFolder("ProgramFiles"), "OpenSSH", name+".exe"),
		filepath.Join(windowsFolder("System"), "OpenSSH", name+".exe"),
	} {
		if reachSiteHas(p) {
			return p, nil
		}
	}
	return "", windowsOpenSSHMissing(name)
}

func windowsOpenSSHMissing(name string) error {
	return fmt.Errorf("Windows' OpenSSH client (%s.exe) is not on this PC: Settings, System, Optional features, add OpenSSH Client, then run the command again; nothing was changed", name)
}

func reachSiteHas(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// reachSiteTools checks that Windows' OpenSSH client is here (a variable:
// a test machine may have none).
var reachSiteTools = func() error {
	if _, err := reachSiteProgram("ssh-keygen"); err != nil {
		return err
	}
	_, err := sshProgram()
	return err
}

// reachSiteRun runs ssh-keygen or ssh-add: attached to this terminal (a
// passphrase typed by the person), or with its output read. A variable: a
// test never runs them.
var reachSiteRun = func(attached bool, name string, args ...string) (int, string, error) {
	prog, err := reachSiteProgram(name)
	if err != nil {
		return -1, "", err
	}
	cmd := exec.Command(prog, args...)
	var out bytes.Buffer
	if attached {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	} else {
		cmd.Stdout, cmd.Stderr = &out, &out
	}
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), out.String(), nil
	}
	if err != nil {
		return -1, out.String(), err
	}
	return 0, out.String(), nil
}

// ReachSiteResult is `lmice fleet reach SITE` done.
type ReachSiteResult struct {
	Fleet string `json:"fleet,omitempty"`
	// RenamedFrom: the name this PC reached the fleet by before its head
	// was renamed (fleetname.go).
	RenamedFrom string   `json:"renamed_from,omitempty"`
	Controller  string   `json:"controller"`
	Devices     []string `json:"devices"`
	From        string   `json:"from"`
	Key         string   `json:"key"`
	KeyMade     bool     `json:"key_made"`
	Passphrase  bool     `json:"passphrase"`
	List        string   `json:"list"`
	KnownHosts  string   `json:"known_hosts"`
	Handed      bool     `json:"handed"`
	LetIn       bool     `json:"let_in"`
	Next        string   `json:"next"`
	Refusal     string   `json:"refusal,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

// fleetReachSite is `lmice fleet reach https://CONTROLLER:PORT --ca SHA256`.
func fleetReachSite(opts cli.Options, words []string, out io.Writer) (err error) {
	usage := "lmice fleet reach https://CONTROLLER:7346 --ca SHA256 [-n|-y] [-o json]: this PC reaches the fleet whose install site that is, with the authority's SHA-256 its lmice tools installer build printed"
	site, sum := "", ""
	for i := 0; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--ca" && i+1 < len(words):
			sum = words[i+1]
			i++
		case strings.HasPrefix(w, "--ca="):
			sum = w[len("--ca="):]
		case site == "" && !strings.HasPrefix(w, "-"):
			site = w
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q; %s", w, usage))
		}
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet reach SITE is this PC's own: no -d or --fleet")
	}
	site = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(site, "/"), "/reach"), "/install")
	if !reachSiteURL.MatchString(site) {
		return cli.UsageError(fmt.Sprintf("%q is no install site's address (https://HOST or https://HOST:PORT); %s", site, usage))
	}
	if !reachSiteSum.MatchString(sum) {
		return cli.UsageError("--ca: the SHA-256 of the site's authority, 64 hex digits, as its lmice tools installer build printed it; " + usage)
	}
	name := platform.DeviceName("")
	if !cli.PlainName(name) {
		return fmt.Errorf("this PC's name %q is not a plain name (letters, digits, . _ -), which a fleet needs; nothing was changed", name)
	}
	base := site + "/install"
	client, caPEM, err := reachSiteClient(base, sum)
	if err != nil {
		return err
	}
	text, err := reachSiteGet(client, base+"/reach.txt")
	if err != nil {
		return err
	}
	host := strings.TrimPrefix(site, "https://")
	if h, _, e := net.SplitHostPort(host); e == nil {
		host = h
	}
	d := parseReachSite(text, host)
	if len(d.Devices) == 0 {
		return fmt.Errorf("%s names no fleet devices to reach (lmice tools installer build on %s writes them in, from its fleet file's [fleet] reach); nothing was changed", base, d.Controller)
	}
	if err := reachSiteTools(); err != nil {
		return err
	}
	from := pcFleetAddress(d.Networks, reachSiteAddrs())
	if from == "" {
		return fmt.Errorf("this PC has no address on %s, so it cannot reach %s's fleet: bring the fleet's WireGuard tunnel up or sign in to Tailscale here, and run the command again; nothing was changed", networksText(d.Networks), d.Controller)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	// A fleet this PC reaches already under another name, its head renamed
	// (the same first device, its host key pinned here): its record here
	// takes the new name, its key kept (fleetname.go), never a second list
	// and key beside it.
	var renameSteps []nameStep
	var renameNotes []string
	renamed, wasRenamed := reachSiteRenamed(d)
	var list, state string
	if wasRenamed {
		now := time.Now()
		// The moves and tasks first, the reach list last, as fleetname.go
		// does them: a run that stopped partway finds the fleet under its
		// old name again and does what is left.
		moves, record, err := reachedRenameSteps(home, renamed, d.Fleet, now)
		if err != nil {
			return err
		}
		carry, notes := nameCarrySteps(home, []string{renamed.selector()}, d.Fleet, now, oneFleetAfter(&renamed, d.Fleet))
		renameSteps = append(append(moves, carry...), record...)
		if step, ok := linkRestartStep([]string{renamed.selector()}, d.Fleet, true); ok {
			renameSteps = append(renameSteps, step)
		}
		renameNotes = notes
		firstList, firstKey, _ := reachFiles(home)
		list, state = firstList, filepath.Dir(firstKey)
		if !sameFolder(renamed.File, firstList) && renamed.File != firstList {
			l, k, _ := reachFleetFiles(home, d.Fleet)
			list, state = l, filepath.Dir(k)
		}
	} else if list, state, err = reachSiteFiles(home, d.Fleet, d.Devices[0].Name); err != nil {
		return err
	}
	key, known := filepath.Join(state, "id_ed25519"), filepath.Join(state, "known_hosts")
	names := make([]string, len(d.Devices))
	for i, dev := range d.Devices {
		names[i] = dev.Name
	}
	keyWhat := "make this PC's key at " + key + " with Windows' ssh-keygen (ed25519, the private key never leaves the PC)"
	if reachSiteHas(key) || wasRenamed && reachSiteHas(renamed.Key) {
		keyWhat = "use this PC's key at " + key
	}
	plan := fmt.Sprintf("reach %s's fleet from this PC: %s, write %s and %s (%s, with the host keys the site names pinned; files there kept aside first), and hand the public key to %s at %s/reach, to let it in from %s only", d.Controller, keyWhat, list, known, strings.Join(names, ", "), d.Controller, base, from)
	if wasRenamed {
		var what []string
		for _, st := range renameSteps {
			what = append(what, st.what)
		}
		plan = fmt.Sprintf("the fleet this PC reaches as %s is the one this site calls %s (the same %s, its host key pinned here), so first: %s; then %s", renamed.selector(), d.Fleet, d.Devices[0].Name, strings.Join(what, "; "), plan)
		for _, n := range renameNotes {
			plan += " (" + n + ")"
		}
	}
	if err := cli.Approve(opts, plan+"?"); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.reach", plan, err) }()

	r := ReachSiteResult{Fleet: d.Fleet, Controller: d.Controller, Devices: names, From: from, List: list, KnownHosts: known}
	for _, st := range renameSteps {
		if err := st.do(); err != nil {
			return fmt.Errorf("%s: %w", st.what, err)
		}
	}
	if wasRenamed {
		r.RenamedFrom = renamed.selector()
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	if !reachSiteHas(key) {
		if code, said, err := reachSiteRun(false, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lmice-reach@"+name, "-f", key); err != nil || code != 0 || !reachSiteHas(key+".pub") {
			return fmt.Errorf("ssh-keygen made no key at %s (%s); nothing else was changed", key, cmp.Or(strings.TrimSpace(said), fmt.Sprint(err)))
		}
		r.KeyMade = true
	}
	pubText, err := os.ReadFile(key + ".pub")
	if err != nil {
		return fmt.Errorf("%s.pub: %v (ssh-keygen -y -f %s writes it again)", key, err, key)
	}
	f := strings.Fields(string(pubText))
	if len(f) < 2 || f[0] != "ssh-ed25519" || !reachSitePubBlob.MatchString(f[1]) {
		return fmt.Errorf("%s.pub is no ed25519 key line; nothing else was changed", key)
	}
	r.Key = "ssh-ed25519 " + f[1] + " lmice-reach@" + name
	r.Passphrase, r.Notes = reachSiteGuard(key, f[1])
	if r.RenamedFrom != "" {
		r.Notes = append(r.Notes, "The fleet this PC reached as "+r.RenamedFrom+" is called "+d.Fleet+" now: its reach list, key and pulled backups here carry the new name.")
		if own := platform.OwnFleetName(); own != "" && !strings.EqualFold(own, d.Fleet) {
			r.Notes = append(r.Notes, "This PC's own fleet is called "+own+": lmice fleet standalone --name "+d.Fleet+" --reached "+d.Fleet+" -y makes the two one fleet.")
		}
	}

	// The authority is kept beside the key, as data: lmice trusted it for
	// this command alone; a browser showing the fleet's GUI trusts it once
	// the person imports it (the note says how).
	caFile := filepath.Join(state, caSiteFile)
	r.Notes = append(r.Notes, "The fleet's GUI ("+site+") is signed by the fleet's own authority, trusted here for this command alone; for your browser, once: Import-Certificate -FilePath '"+caFile+"' -CertStoreLocation Cert:\\CurrentUser\\Root")
	for _, w := range []struct{ path, text string }{{list, reachSiteList(d, site)}, {known, reachSiteKnown(d)}, {caFile, string(caPEM)}} {
		if err := reachSiteWrite(w.path, w.text); err != nil {
			return err
		}
		// The first fleet's list is lmice.toml's [reach] too, when it is there.
		if w.path == list {
			if err := settingsFileWritten("reach", list, []byte(w.text)); err != nil {
				return err
			}
		}
	}

	r.Handed, r.LetIn, r.Next, r.Refusal = reachSiteHand(client, base, name, r.Key)
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	fmt.Fprint(out, reachSiteText(r, name))
	return nil
}

// reachSiteGet reads one small text file from the site over the pinned
// client.
func reachSiteGet(client *http.Client, url string) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("could not read %s (%v); nothing was changed", url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("could not read %s (%s); nothing was changed", url, cmp.Or(resp.Status, fmt.Sprint(err)))
	}
	return string(raw), nil
}

// reachSiteWrite writes a file, the one there kept aside first when it
// differs, so running the command twice changes nothing.
func reachSiteWrite(path, text string) error {
	old, err := os.ReadFile(path)
	if err == nil && string(old) == text {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	part := path + ".part"
	if err := os.WriteFile(part, []byte(text), 0o600); err != nil {
		os.Remove(part)
		return err
	}
	if old != nil {
		if _, err := keepAside(path, time.Now()); err != nil {
			os.Remove(part)
			return fmt.Errorf("%s: keeping it aside: %v", path, err)
		}
	}
	return os.Rename(part, path)
}

// reachSiteGuard offers the key a passphrase at a terminal, and has
// Windows' ssh-agent hold a key that has one (lmice.exe runs ssh in batch
// mode, which never asks). Without a terminal it changes nothing and says
// what to run.
func reachSiteGuard(key, blob string) (bool, []string) {
	open := func() bool {
		code, _, err := reachSiteRun(false, "ssh-keygen", "-y", "-P", "", "-f", key)
		return err == nil && code == 0
	}
	tty := reachTTY()
	if open() {
		if !tty {
			return false, []string{"The key has no passphrase (nobody was at a terminal to type one): ssh-keygen -p -f " + key + " adds one, then ssh-add " + key + " has Windows' ssh-agent hold it."}
		}
		fmt.Fprintln(os.Stderr, "This PC's key opens a command line on the fleet's devices and has no passphrase. Type one to protect it (asked twice; Windows' ssh-agent keeps it unlocked while you are signed in), or press Enter twice to leave it as it is.")
		_, _, _ = reachSiteRun(true, "ssh-keygen", "-p", "-q", "-P", "", "-f", key)
		if open() {
			return false, nil
		}
	}
	code, said, err := reachSiteRun(false, "ssh-add", "-L")
	if err == nil && code == 0 && strings.Contains(said, blob) {
		return true, nil
	}
	if err != nil || code == 2 {
		return true, []string{"Windows' ssh-agent is not running, so the key's passphrase would be asked by nothing: an administrator runs, once, in an administrator PowerShell: Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service; then, in yours: ssh-add " + key}
	}
	if !tty {
		return true, []string{"Windows' ssh-agent does not hold the key yet: ssh-add " + key + " (it asks the passphrase once)."}
	}
	fmt.Fprintln(os.Stderr, "Type the key's passphrase once more, for Windows' ssh-agent (it then holds the key while you are signed in, also for lmice's own tasks):")
	_, _, _ = reachSiteRun(true, "ssh-add", key)
	return true, nil
}

// reachSiteHand hands the public key to the controller, which keeps it as
// a request from this PC's own address (or lets it in at once, for a PC its
// fleet file names), and reads its answer as data.
func reachSiteHand(client *http.Client, base, name, pub string) (handed, letIn bool, next, refusal string) {
	next = "lmice fleet reach " + name + " -y"
	body, _ := json.Marshal(map[string]string{"name": name, "key": pub})
	resp, err := client.Post(base+"/reach", "application/json", bytes.NewReader(body))
	if err != nil {
		return false, false, next, reachSiteClean(err.Error())
	}
	defer resp.Body.Close()
	var answer struct {
		OK    bool   `json:"ok"`
		LetIn bool   `json:"let_in"`
		Next  string `json:"next"`
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&answer)
	if resp.StatusCode != http.StatusOK || !answer.OK {
		return false, false, next, reachSiteClean(cmp.Or(answer.Error, resp.Status))
	}
	// Only one other line is taken from its answer: a Windows PC of its
	// fleet becomes a second controller.
	if answer.Next == "lmice fleet reach "+name+" --controller -y" {
		next = answer.Next
	}
	return true, answer.LetIn, next, ""
}

func reachSiteClean(s string) string {
	s = reachSiteRefusing.ReplaceAllString(s, "")
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}

// reachSiteText says what happened and the one step left, as the reach
// line does.
func reachSiteText(r ReachSiteResult, name string) string {
	var b strings.Builder
	names := strings.Join(r.Devices, ", ")
	for _, n := range r.Notes {
		fmt.Fprintln(&b, n)
	}
	switch {
	case r.LetIn:
		fmt.Fprintf(&b, "Done: %s let this PC in on %s, from %s only. Nothing else to do.\nTry: lmice health --fleet   (and lmice guide: every command)\n", r.Controller, names, r.From)
	case strings.HasSuffix(r.Next, " --controller -y"):
		fmt.Fprintf(&b, "Last step, on %s: it has this PC's key now, and this PC is a device of its fleet; this command there makes it a second controller of the fleet (its key on every device, from %s only):\n  %s\n", r.Controller, r.From, r.Next)
	case r.Handed:
		fmt.Fprintf(&b, "This PC reaches %s's fleet one way once it is let in: every lmice command it does not run here runs with the whole lmice of the first of %s that answers.\nLast step, on %s: it has this PC's key now; this command there lets it in on %s, from %s only:\n  %s\n", r.Controller, names, r.Controller, names, r.From, r.Next)
	default:
		if r.Refusal != "" {
			fmt.Fprintf(&b, "%s did not take this PC's key: %s\n", r.Controller, r.Refusal)
		}
		fmt.Fprintf(&b, "Last step, on %s (it lets this PC's key in on %s, from %s only):\n  lmice fleet reach %s --key '%s' --from %s -y\n", r.Controller, names, r.From, name, r.Key, r.From)
	}
	return b.String()
}
