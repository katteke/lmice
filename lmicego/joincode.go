package main

// A new machine joins with one line and a click. It extends
// what exists: the install line puts lmice on the machine, `fleet join`
// does the rest, and micedale, which already takes a PC's key (POST
// /install/reach), takes the machine's ask.
//
//	lmice fleet code [--os linux|macos|windows] [--minutes N] -y
//	                                  a code that works once (15 minutes by
//	                                  default, 1 to 60), and the line to paste
//	lmice fleet asked                 the machines waiting to join
//	lmice fleet asked let-in NAME -y  lmice fleet join NAME --target USER@ADDRESS -y
//	lmice fleet asked refuse NAME -y  its ask moved aside, nothing let in
//
// The code is a file of its own, ~/.local/state/linuxmice/join-codes/
// CODE.json (0600, in a 0700 folder: code, created, expires), on the machine
// that serves the GUI: micedale (micedale/internal/gui/join.go) serves the
// install line with the code in it at /install/join/CODE.sh and CODE.ps1,
// and takes POST /install/join from the new machine: the code (once,
// unexpired), its system and user, from an address of the fleet's networks
// (fleetnetworks.go: the tailnet unless [fleet] networks names others); its
// name is the one Tailscale gives that address (or the fleet's WireGuard
// hub, for an address of its network), and no fleet device may have it
// already.
// Then the code file is gone and the ask is join-requests/NAME.json (0600:
// name, os, user, address, asked); the machine gets the fleet's public key
// for its authorized_keys and waits. Nothing is let in until someone lets it
// in: in the GUI only from a browser session signed in to it (micedale
// refuses the API's bearer token and a request without a session for these
// buttons, and gives the code to that session alone), here only with lmice's
// own approval (a terminal's question, or -y). Such a session is not proof
// of a person: this device's token or a local process can start one, as a
// local process can run these commands with -y itself. Once a person's
// sign-in (password and authenticator) is set up, micedale's s.person(r) is
// the stricter gate for these buttons. The code says who started it;
// letting in is the approval. Before the join, let-in checks again that the name is no fleet
// device's, that the ask is under 24 hours old, and that the network still
// names the ask's address so. A done or refused ask moves to
// join-requests/done/ or refused/, never deleted.

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	joinCodeSchema  = "linuxmice.fleet.code.v1"
	joinAskedSchema = "linuxmice.fleet.asked.v1"
	// The sign-in codes' alphabet (micedale's signin.go): no 0/O, 1/I/L.
	joinCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	joinCodeDefault  = 15
	joinCodeMost     = 60
)

var (
	// A join code as `fleet code` makes it, like K7QM-X2PA.
	joinCodePattern = regexp.MustCompile(`^[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}$`)
	// A machine's name as micedale's /install/reach and /install/join take it.
	joinNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// A Linux or macOS account; a Windows one may also have capitals and dots.
	joinUserPattern        = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	joinWindowsUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	joinSystems            = []string{"linux", "macos", "windows"}
)

// joinCode is one CODE.json.
type joinCode struct {
	Code    string `json:"code"`
	Created string `json:"created"`
	Expires string `json:"expires"`
}

// joinRequest is one join-requests/NAME.json, as micedale writes it.
type joinRequest struct {
	Name    string `json:"name"`
	OS      string `json:"os"`
	User    string `json:"user"`
	Address string `json:"address"`
	Asked   string `json:"asked"`
}

// target is the request's USER@ADDRESS, or why it is not one fleet join takes.
func (r joinRequest) target() (string, error) {
	user := joinUserPattern
	if r.OS == "windows" {
		user = joinWindowsUserPattern
	}
	ip := net.ParseIP(r.Address)
	nets, err := fleetNetworks()
	switch {
	case !joinNamePattern.MatchString(r.Name):
		return "", fmt.Errorf("%q is not a machine name", r.Name)
	case !slices.Contains(joinSystems, r.OS):
		return "", fmt.Errorf("%s: %q is not linux, macos or windows", r.Name, r.OS)
	case !user.MatchString(r.User):
		return "", fmt.Errorf("%s: %q is not an account name", r.Name, r.User)
	case err != nil:
		return "", fmt.Errorf("%s: %w", r.Name, err)
	case ip == nil || !fleetAddress(nets, ip):
		return "", fmt.Errorf("%s: %q is not an address of %s", r.Name, r.Address, networksText(nets))
	}
	if ip.To4() == nil {
		// An IPv6 address in brackets, as fleet join takes one.
		return r.User + "@[" + ip.String() + "]", nil
	}
	return r.User + "@" + ip.String(), nil
}

// joinState is ~/.local/state/linuxmice/PART (XDG_STATE_HOME when set), the
// folder micedale reads and writes too.
func joinState(part string) string {
	state := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(state) {
		home, _ := os.UserHomeDir()
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(state, "linuxmice", part)
}

// newJoinCode is eight characters of the alphabet from crypto/rand, without
// the bias of a plain modulo (bytes from 248 up are drawn again).
func newJoinCode() (string, error) {
	limit := byte(256 - 256%len(joinCodeAlphabet))
	picked := make([]byte, 0, 8)
	buf := make([]byte, 16)
	for len(picked) < 8 {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b < limit && len(picked) < 8 {
				picked = append(picked, joinCodeAlphabet[int(b)%len(joinCodeAlphabet)])
			}
		}
	}
	return string(picked[:4]) + "-" + string(picked[4:]), nil
}

// joinSite is the install site this machine serves (micedale's /install):
// its base, and the line for each system with the code in its address.
func joinSite() (base, caSum string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	dir := defaultSiteDir(home)
	s, ok := readSite(dir)
	switch {
	case !ok:
		return "", "", fmt.Errorf("no install site on this machine yet (%s): join codes are served by this machine's GUI with its install site, so build it here first: lmice tools installer build --base https://THIS-MACHINE:PORT/install -y", dir)
	case !strings.HasSuffix(s.Base, "/install"):
		return "", "", fmt.Errorf("the install site here is served at %s, not at the GUI's own address plus /install, and only the GUI serves join codes: lmice tools installer build --base https://THIS-MACHINE:PORT/install -y", s.Base)
	}
	if _, err := os.Stat(filepath.Join(dir, "fleet.pub")); err != nil {
		return "", "", fmt.Errorf("the install site has no fleet.pub (this machine's public fleet key, which a joining machine lets in): lmice tools installer build -y here writes it")
	}
	// The line the GUI writes the code into (micedale's join.go).
	for file, marker := range map[string]string{"install.sh": "LMICE_JOIN=${LMICE_JOIN:-}", "install.ps1": `$join = "$env:LMICE_JOIN"`} {
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || !strings.Contains(string(raw), marker) {
			return "", "", fmt.Errorf("the install site's %s was built before join codes: lmice tools installer build -y here builds it again", file)
		}
	}
	return s.Base, s.CASHA256, nil
}

// joinLines are the lines to paste, by system; on a site served on the
// fleet's own authority, each first takes that authority, checked against
// caSum (fleetca.go).
func joinLines(base, code, caSum string) map[string]string {
	unix := pinnedUnix("curl -fsSL "+base+"/join/"+code+".sh | sh", base, caSum)
	return map[string]string{"linux": unix, "macos": unix, "windows": pinnedWindows("irm "+base+"/join/"+code+".ps1 | iex", base, caSum)}
}

// runFleetCode is `lmice fleet code`.
func runFleetCode(opts cli.Options, words []string, out io.Writer) (err error) {
	if len(words) > 0 && words[0] == "cancel" {
		return runFleetCodeCancel(opts, words[1:], out)
	}
	usage := "lmice fleet code [--os linux|macos|windows] [--minutes N] [-o json] -y | lmice fleet code cancel CODE|--all -y"
	system, minutes := "", joinCodeDefault
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--os" && i+1 < len(words):
			i++
			system = words[i]
		case words[i] == "--minutes" && i+1 < len(words):
			i++
			n, err := strconv.Atoi(words[i])
			if err != nil || n < 1 || n > joinCodeMost {
				return cli.UsageError(fmt.Sprintf("--minutes %q: how long the code works, 1 to %d (default %d)", words[i], joinCodeMost, joinCodeDefault))
			}
			minutes = n
		default:
			return cli.UsageError(fmt.Sprintf("unexpected %q: %s", words[i], usage))
		}
	}
	if system != "" && !slices.Contains(joinSystems, system) {
		return cli.UsageError(fmt.Sprintf("--os %q: linux, macos or windows (the new machine's system)", system))
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet code makes the code on this machine, where the GUI serves it: no -d or --fleet")
	}
	base, caSum, err := joinSite()
	if err != nil {
		return err
	}
	which := "a new machine"
	if system != "" {
		which = map[string]string{"linux": "a new Linux machine", "macos": "a new Mac", "windows": "a new Windows PC"}[system]
	}
	question := fmt.Sprintf("Make a join code that works once, for %d minutes, so %s installs lmice and asks to join this fleet with one line (%s/join/CODE); it waits for a person to let it in?", minutes, which, base)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.code", question, err) }()
	dir := joinState("join-codes")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	now := time.Now().UTC()
	pruneJoinCodes(dir, now)
	var code string
	var f *os.File
	for tries := 0; ; tries++ {
		if code, err = newJoinCode(); err != nil {
			return err
		}
		f, err = os.OpenFile(filepath.Join(dir, code+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || tries > 3 {
			return err
		}
	}
	expires := now.Add(time.Duration(minutes) * time.Minute)
	raw, _ := json.MarshalIndent(joinCode{Code: code, Created: now.Format(time.RFC3339), Expires: expires.Format(time.RFC3339)}, "", "  ")
	_, werr := f.Write(append(raw, '\n'))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(f.Name())
		return werr
	}
	lines := joinLines(base, code, caSum)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": joinCodeSchema, "code": code, "expires": expires.Format(time.RFC3339), "minutes": minutes, "lines": lines})
	}
	fmt.Fprintf(out, "A join code that works once, until %s (%d minutes). On the new machine, paste:\n", expires.Local().Format("15:04"), minutes)
	switch system {
	case "":
		fmt.Fprintf(out, "  Linux, macOS:  %s\n  Windows:       %s\n", lines["linux"], lines["windows"])
	default:
		fmt.Fprintf(out, "  %s\n", lines[system])
	}
	fmt.Fprintln(out, "It installs lmice there and asks to join under the machine's own name; nothing is let in until you click Let it in on the GUI's Devices page, or run: lmice fleet asked let-in NAME -y")
	return nil
}

// runFleetCodeCancel: `lmice fleet code cancel CODE|--all`: a line made
// and not used opens nothing any more (before, only its 15 minutes ended
// it). The change log says how many, never a code.
func runFleetCodeCancel(opts cli.Options, words []string, out io.Writer) (err error) {
	usage := "lmice fleet code cancel CODE|--all [-y|-n]"
	if len(words) != 1 {
		return cli.UsageError(usage)
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("a join code lives on this machine, where the GUI serves it: no -d or --fleet")
	}
	dir := joinState("join-codes")
	var codes []string
	if words[0] == "--all" {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if c, ok := strings.CutSuffix(e.Name(), ".json"); ok && joinCodePattern.MatchString(c) {
				codes = append(codes, c)
			}
		}
	} else {
		c := strings.ToUpper(words[0])
		if !joinCodePattern.MatchString(c) {
			return cli.UsageError(fmt.Sprintf("%q is not a join code (8 characters like K7QM-X2PA): %s", words[0], usage))
		}
		if _, err := os.Stat(filepath.Join(dir, c+".json")); err != nil {
			return fmt.Errorf("no live join code %s here: it was used, has expired or was cancelled", c)
		}
		codes = []string{c}
	}
	if len(codes) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"schema_version": joinCodeSchema, "cancelled": 0})
		}
		fmt.Fprintln(out, "no live join code here")
		return nil
	}
	question := fmt.Sprintf("Cancel %d join code(s), so their lines open nothing?", len(codes))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.code.cancel", question, err) }()
	for _, c := range codes {
		if err := os.Remove(filepath.Join(dir, c+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": joinCodeSchema, "cancelled": len(codes)})
	}
	fmt.Fprintf(out, "cancelled %d join code(s): their lines open nothing now\n", len(codes))
	return nil
}

// pruneJoinCodes removes codes past their time: a spent code opens nothing
// and is no record (a used one micedale removes when it is used).
func pruneJoinCodes(dir string, now time.Time) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || !joinCodePattern.MatchString(strings.TrimSuffix(name, ".json")) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var c joinCode
		if json.Unmarshal(raw, &c) != nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, c.Expires); err == nil && now.After(t) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// askExpiry is how long an ask waits: an older one is listed as expired and
// never let in (its machine asks again with a new line).
const askExpiry = 24 * time.Hour

// joinAsk is an ask as lmice fleet asked lists it: the request, whether its
// name is a fleet device's already (never let in under it), and whether it
// has expired.
type joinAsk struct {
	joinRequest
	InFleet bool `json:"in_fleet"`
	Expired bool `json:"expired"`
}

func (r joinRequest) expired(now time.Time) bool {
	asked, err := time.Parse(time.RFC3339, r.Asked)
	return err != nil || now.Sub(asked) > askExpiry
}

// fleetDeviceNames are the names the fleet already uses, in lower case: this
// machine's fleet list (lmice fleet list), the fleet file's [[device]]
// names, and the server list's names and aliases (route servers included);
// an error when any of them is there and cannot be read. A variable: a test
// never runs lmice.
var fleetDeviceNames = func() ([]string, error) {
	_, machines, err := loadMachines()
	if err != nil {
		return nil, fmt.Errorf("the fleet's devices could not be read (lmice fleet list: %v)", err)
	}
	var names []string
	for _, m := range machines {
		names = append(names, strings.ToLower(m.ID))
	}
	home, _ := os.UserHomeDir()
	folder := newStandalone(home).folder
	files, err := fleetFilesIn(folder)
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, err
	case len(files) > 1:
		return nil, fmt.Errorf("%s holds %d fleet files; keep one", folder, len(files))
	case len(files) == 1:
		raw, err := os.ReadFile(files[0])
		if err != nil {
			return nil, err
		}
		inFile, _ := fleetDevices(string(raw), "")
		for _, n := range inFile {
			names = append(names, strings.ToLower(n))
		}
	}
	// The servers too, route servers included (lmice fleet list leaves those
	// out): a join never takes a name lmice reaches anything by.
	servers, err := serverListNames(home)
	if err != nil {
		return nil, err
	}
	names = append(names, servers...)
	sort.Strings(names)
	return names, nil
}

// askedAgain says whether name, a name the fleet uses already, is this
// ask's own let-in that stopped part way: lmice fleet join's first step put
// it into this machine's fleet list (lmice fleet list's devices) with the
// ask's own USER@ADDRESS, and it is in neither the fleet file nor the server
// list (the let-in writes the fleet file only when the join finished). Then
// letting it in again joins the same machine (its address was asked of the
// network again), never takes over another device. Any other entry, or one
// that cannot be read, is false: refused as before. A variable: a test never
// runs lmice.
var askedAgain = func(name, target string) bool {
	list, err := readFleetInventory("")
	if err != nil {
		return false
	}
	same := false
	for _, d := range list.Devices {
		if strings.EqualFold(d.ID, name) {
			if d.Target != target {
				return false
			}
			same = true
		}
	}
	if !same {
		return false
	}
	home, _ := os.UserHomeDir()
	files, err := fleetFilesIn(newStandalone(home).folder)
	if (err != nil && !errors.Is(err, os.ErrNotExist)) || len(files) > 1 {
		return false
	}
	if len(files) == 1 {
		raw, err := os.ReadFile(files[0])
		if err != nil {
			return false
		}
		inFile, _ := fleetDevices(string(raw), "")
		for _, n := range inFile {
			if strings.EqualFold(n, name) {
				return false
			}
		}
	}
	servers, err := serverListNames(home)
	return err == nil && !slices.Contains(servers, strings.ToLower(name))
}

// serverListNames are every server's name and SSH alias in the server list
// (~/.config/linuxmice/attention.toml's [[server]] tables, as lmice reads
// them), route servers included, in lower case; none without the file, an
// error when it is there and cannot be read (then no ask is let in).
func serverListNames(home string) ([]string, error) {
	path := filepath.Join(home, ".config", "linuxmice", "attention.toml")
	raw, err := settingsFile("attention", path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the server list %s could not be read: %v", path, err)
	}
	var names []string
	inServer := false
	for i, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(trimmed, "[") {
			inServer = trimmed == "[[server]]"
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		key = strings.TrimSpace(key)
		if !inServer || !ok || (key != "name" && key != "ssh") {
			continue
		}
		value = strings.TrimSpace(value)
		v, rest, err := readString(value)
		if literal, ok := strings.CutPrefix(value, "'"); ok {
			// A TOML literal string: no escapes, up to the next quote.
			var closed bool
			v, rest, closed = strings.Cut(literal, "'")
			err = nil
			if !closed {
				err = errors.New("unclosed")
			}
		}
		if err != nil || strings.TrimSpace(rest) != "" {
			return nil, fmt.Errorf("the server list %s could not be read: line %d, its %s is not one plain string", path, i+1, key)
		}
		// An SSH alias, or user@host: the host part.
		if at := strings.LastIndex(v, "@"); at >= 0 {
			v = v[at+1:]
		}
		if v != "" {
			names = append(names, strings.ToLower(v))
		}
	}
	return names, nil
}

// askedWhois names the machine that has an address of the fleet's networks
// now (networkMachine, fleetnetworks.go; a variable: a test never asks
// Tailscale or a hub).
var askedWhois = func(address string) (string, error) {
	nets, err := fleetNetworks()
	if err != nil {
		return "", err
	}
	return networkMachine(nets, address)
}

// tailnetWhois names the tailnet machine that has an address now (a
// variable: a test never asks Tailscale).
var tailnetWhois = func(address string) (string, error) {
	out, err := exec.Command("tailscale", "whois", "--json", address).Output()
	if err != nil {
		return "", fmt.Errorf("tailscale whois %s: %w", address, err)
	}
	var who struct {
		Node struct{ ComputedName string } `json:"Node"`
	}
	if err := json.Unmarshal(out, &who); err != nil || who.Node.ComputedName == "" {
		return "", fmt.Errorf("tailscale whois %s named no machine", address)
	}
	return who.Node.ComputedName, nil
}

// joinAsks are the asks waiting in join-requests/, oldest first, each
// marked; one that cannot be read is named in skipped. Without the fleet's
// names, every ask is marked as a fleet device's (none is offered).
func joinAsks(now time.Time) (asks []joinAsk, skipped, devices []string, devicesErr error) {
	devices, devicesErr = fleetDeviceNames()
	dir := joinState("join-requests")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		r, err := readJoinRequest(dir, strings.TrimSuffix(name, ".json"))
		if err != nil {
			skipped = append(skipped, name+" ("+err.Error()+")")
			continue
		}
		inFleet := devicesErr != nil || slices.Contains(devices, r.Name)
		if inFleet && devicesErr == nil {
			if target, err := r.target(); err == nil && askedAgain(r.Name, target) {
				inFleet = false
			}
		}
		asks = append(asks, joinAsk{joinRequest: r, InFleet: inFleet, Expired: r.expired(now)})
	}
	sort.Slice(asks, func(i, j int) bool { return asks[i].Asked < asks[j].Asked })
	return asks, skipped, devices, devicesErr
}

func readJoinRequest(dir, name string) (joinRequest, error) {
	if !joinNamePattern.MatchString(name) {
		return joinRequest{}, fmt.Errorf("%q is not a machine name", name)
	}
	raw, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		return joinRequest{}, cli.UsageError(fmt.Sprintf("%s has not asked to join (no %s): its line from lmice fleet code asks; lmice fleet asked lists who has", name, filepath.Join(dir, name+".json")))
	}
	var r joinRequest
	if err := json.Unmarshal(raw, &r); err != nil || r.Name != name {
		return joinRequest{}, fmt.Errorf("%s.json is not an ask of %s", name, name)
	}
	if _, err := r.target(); err != nil {
		return joinRequest{}, err
	}
	return r, nil
}

// askedJoin runs lmice fleet join for a request (a variable: a test never
// runs lmice or reaches a machine).
var askedJoin = func(name, target string) (string, error) {
	got, err := exec.Command(lmiceBinary(), "fleet", "join", name, "--target", target, "-y").CombinedOutput()
	return string(got), err
}

// fleetKeyWhere says where the fleet's key went on a machine the join line
// ran on, and how it comes out there again.
func fleetKeyWhere(r joinRequest) string {
	key := "the fleet's public key (this device's fleet.pub)"
	if fp, ok := keyFingerprint(fleetPublicKey()); ok {
		key = "the fleet's public key " + fp
	}
	if r.OS == "windows" {
		return key + " stays in " + r.Name + "'s C:\\ProgramData\\ssh\\administrators_authorized_keys until it is taken out there: lmice's uninstall on it (Settings, Apps, lmice) takes it out"
	}
	return key + " stays in " + r.Name + "'s ~/.ssh/authorized_keys (account " + r.User + ") until it is taken out there: delete its line (ssh-keygen -lf ~/.ssh/authorized_keys shows which)"
}

// runFleetAsked is `lmice fleet asked [let-in NAME | refuse NAME]`.
func runFleetAsked(opts cli.Options, words []string, out io.Writer) (err error) {
	usage := "lmice fleet asked [-o json]; lmice fleet asked let-in NAME -y; lmice fleet asked refuse NAME -y"
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet asked reads the asks this machine's GUI took: no -d or --fleet")
	}
	now := time.Now()
	if len(words) == 0 {
		asks, skipped, devices, devicesErr := joinAsks(now)
		return writeAsked(opts, out, asks, skipped, devices, devicesErr)
	}
	if len(words) != 2 || (words[0] != "let-in" && words[0] != "refuse") {
		return cli.UsageError(usage)
	}
	verb, name := words[0], strings.ToLower(words[1])
	dir := joinState("join-requests")
	r, err := readJoinRequest(dir, name)
	if err != nil {
		return err
	}
	target, _ := r.target()
	if verb == "refuse" {
		question := fmt.Sprintf("Refuse %s's ask to join (%s, %s, asked %s): its ask moves to %s and nothing is let in here; %s?", name, r.OS, target, r.Asked, filepath.Join(dir, "refused"), fleetKeyWhere(r))
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("fleet.asked.refuse", question, err) }()
		kept, err := moveJoinRequest(dir, name, "refused")
		if err != nil {
			return err
		}
		return askedDone(opts, out, name, "refused", "its ask is kept as "+kept+"; nothing was let in; "+fleetKeyWhere(r), "")
	}
	if platform.GoOnly() {
		return fmt.Errorf("lmice fleet join is the whole lmice's, and here lmice is its Go part alone: let %s in on the GUI's device", name)
	}
	if r.expired(now) {
		return fmt.Errorf("%s asked at %s, more than 24 hours ago: its ask has expired and is not let in; refuse it, and make a new line for it (lmice fleet code -y)", name, r.Asked)
	}
	devices, err := fleetDeviceNames()
	if err != nil {
		return fmt.Errorf("%v; nothing is let in without knowing them", err)
	}
	if slices.Contains(devices, name) && !askedAgain(name, target) {
		return fmt.Errorf("%s is a fleet device's or server's name already, and a join line never takes over one: refuse this ask; if it is that device, join it again by hand here: lmice fleet join %s --target USER@ADDRESS -y", name, name)
	}
	question := fmt.Sprintf("Let %s into the fleet (%s, asked %s from %s): lmice fleet join %s --target %s -y. %s gets a fleet key of its own, and that key goes, unrestricted (a full login: no from= address, no command limit), into the authorized_keys of every fleet device lmice reaches, so %s can log in to each of them; this device's key goes into %s's authorized_keys, and it gets a matching lmice and the checks. Then its ask moves to %s?", name, r.OS, r.Asked, r.Address, name, target, name, name, name, filepath.Join(dir, "done"))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("fleet.asked.let-in", question, err) }()
	// The network is asked again just before (Tailscale, or the fleet's
	// WireGuard hub for an address of its; one in none of the fleet's
	// networks is refused): the address must still be the machine that
	// asked.
	if machine, err := askedWhois(r.Address); err != nil || !strings.EqualFold(machine, name) {
		why := fmt.Sprintf("the network now names it %q", machine)
		if err != nil {
			why = err.Error()
		}
		return fmt.Errorf("%s asked from %s, and %s: not let in; refuse this ask, and make a new line if it is still that machine", name, r.Address, why)
	}
	output, joinErr := askedJoin(name, target)
	if joinErr != nil {
		if !opts.JSON {
			fmt.Fprint(out, output)
		}
		return cli.Answered{Err: fmt.Errorf("lmice fleet join %s --target %s did not finish (%s); its ask is kept: fix what it says, then Let it in again", name, target, cmp.Or(lastLine(output), joinErr.Error()))}
	}
	// The fleet file too, where the fleet's other devices, roles and holds
	// read it; this device's own list has it from the join.
	inFile := ""
	if file, err := fleetFilePath(); err == nil {
		if raw, err := readFleetFile(file); err == nil {
			if text, added := withFleetDevice(string(raw), name, target, r.OS == "windows", "", ""); added {
				if err := writeCommitted(file, text, 0o644, "fleet asked: "+name+" let in"); err != nil {
					inFile = "; not written into the fleet file " + file + ": " + err.Error()
				} else {
					inFile = "; added to the fleet file " + file
				}
			}
		}
	}
	kept, err := moveJoinRequest(dir, name, "done")
	if err != nil {
		return err
	}
	return askedDone(opts, out, name, "let in", "joined; its ask is kept as "+kept+inFile, output)
}

func writeAsked(opts cli.Options, out io.Writer, asks []joinAsk, skipped, devices []string, devicesErr error) error {
	waiting := 0
	for _, a := range asks {
		if !a.InFleet && !a.Expired {
			waiting++
		}
	}
	detail := "no machine waits to join; lmice fleet code makes the line a new one asks with"
	if waiting > 0 {
		detail = fmt.Sprintf("%d machine(s) wait to join: lmice fleet asked let-in NAME -y, or refuse NAME -y", waiting)
	}
	devicesNote := ""
	if devicesErr != nil {
		devicesNote = devicesErr.Error()
		detail += "; " + devicesNote + ", so none is offered"
	}
	if asks == nil {
		asks = []joinAsk{}
	}
	if skipped == nil {
		skipped = []string{}
	}
	if devices == nil {
		devices = []string{}
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": joinAskedSchema, "requests": asks, "skipped": skipped, "devices": devices, "devices_error": devicesNote, "detail": detail})
	}
	for _, a := range asks {
		target, _ := a.target()
		mark := ""
		switch {
		case a.InFleet:
			mark = " (a fleet device's name already: refuse it)"
		case a.Expired:
			mark = " (expired: refuse it)"
		}
		fmt.Fprintf(out, "  %-16s %-8s %s, asked %s%s\n", a.Name, a.OS, target, a.Asked, mark)
	}
	for _, s := range skipped {
		fmt.Fprintln(out, "  not read: "+s)
	}
	fmt.Fprintln(out, detail+".")
	return nil
}

func askedDone(opts cli.Options, out io.Writer, name, state, detail, output string) error {
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": joinAskedSchema, "name": name, "state": state, "detail": detail, "output": strings.TrimSpace(output)})
	}
	if output != "" {
		fmt.Fprint(out, output)
		if !strings.HasSuffix(output, "\n") {
			fmt.Fprintln(out)
		}
	}
	fmt.Fprintf(out, "%s: %s.\n", name, detail)
	return nil
}

// moveJoinRequest moves NAME.json into the folder WHERE beside it, under
// NAME-DATE-TIME.json, never over another; the path it went to.
func moveJoinRequest(dir, name, where string) (string, error) {
	into := filepath.Join(dir, where)
	if err := os.MkdirAll(into, 0o700); err != nil {
		return "", err
	}
	stamp := time.Now().Format("2006-01-02-150405")
	to := filepath.Join(into, name+"-"+stamp+".json")
	for n := 2; ; n++ {
		if _, err := os.Lstat(to); errors.Is(err, os.ErrNotExist) {
			break
		}
		to = filepath.Join(into, fmt.Sprintf("%s-%s-%d.json", name, stamp, n))
	}
	if err := os.Rename(filepath.Join(dir, name+".json"), to); err != nil {
		return "", err
	}
	return to, nil
}
