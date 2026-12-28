package main

// The fleet's device list, in Go, for every system (Go as much as possible,
// ADR 0102's addendum; lmice fleet list, status and
// exec are this program's on Linux too, handed over by the Rust lmice as
// fleet reach is). Until then lmice-go asked the Rust lmice for it; a
// Go-only lmice (lmice.exe, lmice on macOS) had no list and was a fleet of
// one. Now one list serves both:
//
//   - this device's own list, ~/.config/linuxmice/fleet.toml ([[devices]]
//     id, target, via, windows; owner-only), a fleet of one (this device)
//     when there is none;
//   - the fleet file's [[device]] entries with an ssh, which win over the
//     own list for the same name (its os = "windows", its via, its does,
//     role and data);
//   - the servers in ~/.config/linuxmice/attention.toml ([[server]], route
//     servers left out), reached through their SSH alias;
//
// each with the fleet's SSH command: the fleet key, the host key the fleet
// pinned under the device's name (HostKeyAlias), no config file, no
// forwarding, the jump through another device (via) with the same key.
// What `lmice fleet list` adds besides: why a device is not tried now (a
// person's hold, or Tailscale saying it is offline).
//
// On a Go-only machine the list is used when the fleet file names this
// machine in [fleet] controllers (controller.go): a second controller of the
// fleet, with its own key. Otherwise it stays the fleet of one it was.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
)

// fleetDevice is one entry of this device's own list, or of the fleet
// file, as `lmice fleet list` shows it.
type fleetDevice struct {
	ID      string `json:"id"`
	Target  string `json:"target"`
	Via     string `json:"via,omitempty"`
	Windows bool   `json:"windows,omitempty"`
	// viaTarget is the jump device's target, filled in when the list is read.
	viaTarget string
}

// fleetInventory is `lmice fleet list -o json`, field for field as the
// Rust lmice wrote it.
type fleetInventory struct {
	SchemaVersion int           `json:"schema_version"`
	ConfigPath    string        `json:"config_path"`
	KeyPath       string        `json:"key_path"`
	KeyExists     bool          `json:"key_exists"`
	Devices       []fleetDevice `json:"devices"`
	ThisDevice    string        `json:"this_device"`
	Machines      []listMachine `json:"machines"`
	// AliasSSH is the SSH command to a machine by its SSH alias, up to the
	// alias (the alias, appended, holds the host key and the login): a
	// server's, a route server's (not in Machines) and an org.toml device's.
	// The Rust lmice takes it from here instead of building its own.
	AliasSSH []string `json:"alias_ssh"`
}

// listMachine is a Machine as `lmice fleet list` writes it (offline and
// data only when set).
type listMachine struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Windows bool     `json:"windows"`
	Does    string   `json:"does"`
	SSH     []string `json:"ssh"`
	Owners  []Owner  `json:"owners"`
	Offline string   `json:"offline,omitempty"`
	Held    string   `json:"held,omitempty"`
	Data    string   `json:"data,omitempty"`
	Role    string   `json:"role,omitempty"`
	// Forms are the fleet's other SSH commands to a device (fleetSSHForms),
	// asked with --forms: the Rust lmice's tunnel, terminal, scp, first
	// contact, join and wrapper.
	Forms map[string][]string `json:"forms,omitempty"`
}

func (m listMachine) machine() Machine {
	return Machine{ID: m.ID, Kind: m.Kind, Windows: m.Windows, Does: m.Does, SSH: m.SSH, Owners: m.Owners, Offline: m.Offline, Held: m.Held, Data: m.Data, Role: m.Role}
}

const fleetListSchema = 1

// fleetHome is the home folder as lmice reads it: HOME, else the profile
// (plain PowerShell on Windows sets no HOME).
func fleetHome() string {
	if home := os.Getenv("HOME"); home != "" {
		return home
	}
	home, _ := os.UserHomeDir()
	return home
}

// absEnv is an XDG folder from the environment when it is absolute ("" for
// an empty or relative one, as the XDG spec says).
func absEnv(name string) string {
	if v := os.Getenv(name); filepath.IsAbs(v) {
		return v
	}
	return ""
}

// fleetConfigPath is this device's own list: --config, LINUXMICE_FLEET_CONFIG,
// else ~/.config/linuxmice/fleet.toml.
func fleetConfigPath(config string) string {
	if config != "" {
		return config
	}
	if path := os.Getenv("LINUXMICE_FLEET_CONFIG"); path != "" {
		return path
	}
	root := absEnv("XDG_CONFIG_HOME")
	if root == "" {
		root = filepath.Join(fleetHome(), ".config")
	}
	return filepath.Join(root, "linuxmice", "fleet.toml")
}

// fleetKeyPath is this device's fleet key: LINUXMICE_FLEET_KEY, else
// ~/.local/state/linuxmice/fleet/id_ed25519 (where the reach line also puts
// a PC's own key).
func fleetKeyPath() string {
	if path := os.Getenv("LINUXMICE_FLEET_KEY"); path != "" {
		return path
	}
	root := absEnv("XDG_STATE_HOME")
	if root == "" {
		root = filepath.Join(fleetHome(), ".local", "state")
	}
	return filepath.Join(root, "linuxmice", "fleet", "id_ed25519")
}

// fleetKnownHosts are the host keys the fleet pinned, beside its key.
func fleetKnownHosts(key string) string {
	return filepath.Join(filepath.Dir(key), "known_hosts")
}

// sshBinary is the OpenSSH client the fleet's SSH command starts:
// LINUXMICE_SSH_BIN, else ssh (Windows' own ssh.exe on a PC, as lmice.exe
// puts Windows' OpenSSH before Git's on its PATH: winpath.go).
func sshBinary() string {
	if bin := os.Getenv("LINUXMICE_SSH_BIN"); bin != "" {
		return bin
	}
	return "ssh"
}

// nullFile is "no file" in an SSH option: /dev/null, and none on Windows,
// whose OpenSSH reads no /dev/null.
func nullFile() string {
	if platform.NativeWindows {
		return "none"
	}
	return "/dev/null"
}

// sshPath is a path as an SSH option's value: as it is, and on Windows in
// double quotes with forward slashes, so a profile folder with a space in
// its name stays one value.
func sshPath(path string) string {
	if platform.NativeWindows {
		return `"` + filepath.ToSlash(path) + `"`
	}
	return path
}

// fleetSSH is the fleet's SSH command to a device up to and including its
// target: pinned host key under the device's name, no config file, the
// fleet key alone, no forwarding, a jump through another device with the
// same key. The Rust lmice reaches a pinned device with this argv (`fleet
// list -o json`'s machines[].ssh, its base_ssh_command) and every other way
// with fleetSSHForms'; it builds none, and refuses one that pins less
// (testdata/fleet-ssh.json is the golden both parts test against).
func fleetSSH(key string, d fleetDevice) []string {
	return fleetSSHWith(key, d, "yes", "ClearAllForwardings=yes", "RequestTTY=no")
}

// fleetSSHWith is fleetSSH with its first StrictHostKeyChecking value
// (accept-new for a first contact), its forwarding word (a tunnel's
// ExitOnForwardFailure=yes in place of ClearAllForwardings=yes) and its
// terminal word (RequestTTY=yes for a terminal) given.
func fleetSSHWith(key string, d fleetDevice, first, forwarding, tty string) []string {
	known := fleetKnownHosts(key)
	// Each option once: ssh takes an option's first value, so a second
	// would only hide which one is used (the Rust lmice refuses that).
	argv := []string{sshBinary(),
		"-F", nullFile(), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ConnectionAttempts=1",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", "-o", "StrictHostKeyChecking=" + first,
		"-o", "IdentitiesOnly=yes", "-o", forwarding, "-o", "ControlMaster=no", "-o", "ControlPath=none",
		"-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no", "-o", tty,
		"-i", key, "-o", "UserKnownHostsFile=" + sshPath(known), "-o", "GlobalKnownHostsFile=" + nullFile(),
		"-o", "HostKeyAlias=" + d.ID}
	argv = append(argv, fleetJump(key, d)...)
	return append(argv, "--", d.Target)
}

// fleetJump is the option that reaches d through its jump device (via):
// the same fleet key, the jump host's own pinned key. None without one.
func fleetJump(key string, d fleetDevice) []string {
	if d.Via == "" || d.viaTarget == "" {
		return nil
	}
	q := func(p string) string { return "'" + p + "'" }
	if platform.NativeWindows {
		q = func(p string) string { return `"` + filepath.ToSlash(p) + `"` }
	}
	return []string{"-o", fmt.Sprintf("ProxyCommand=%s -F %s -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o ForwardAgent=no -i %s -o %s -o GlobalKnownHostsFile=%s -o HostKeyAlias=%s -W %%h:%%p %s",
		sshBinary(), nullFile(), q(key), q("UserKnownHostsFile="+fleetKnownHosts(key)), nullFile(), d.Via, d.viaTarget)}
}

// fleetJoinSSH is the SSH command to a device whose host key the fleet has
// not pinned yet: the person's own known_hosts and ssh config, the fleet
// key alone (a Windows sshd allows six tries, and an agent holding eight
// keys used them up first), no forwarding. A join's first login takes the
// host key (accept-new, or ask in a terminal) and may ask for a password
// (BatchMode=no); the mesh reaches a device enrolled before the fleet's
// known_hosts with it strictly (yes, yes).
func fleetJoinSSH(key string, d fleetDevice, batch, strict string) []string {
	argv := []string{sshBinary(), "-o", "BatchMode=" + batch, "-o", "ConnectTimeout=8", "-o", "ConnectionAttempts=1",
		"-o", "StrictHostKeyChecking=" + strict, "-o", "IdentitiesOnly=yes", "-o", "ClearAllForwardings=yes",
		"-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
		"-o", "PermitLocalCommand=no", "-o", "RequestTTY=no", "-i", key}
	argv = append(argv, fleetJump(key, d)...)
	return append(argv, "--", d.Target)
}

// scpBinary is the scp the fleet copies with: LINUXMICE_SCP_BIN, else scp.
func scpBinary() string {
	if bin := os.Getenv("LINUXMICE_SCP_BIN"); bin != "" {
		return bin
	}
	return "scp"
}

// fleetWrapperDir is the fleet folder in the wrapper's words, a variable
// the shell on the device that runs it sets to that device's own.
const fleetWrapperDir = "$LINUXMICE_FLEET_DIR"

// fleetSSHForms are the fleet's other SSH commands to d (`lmice fleet list
// --forms -o json`'s machines[].forms), so the Rust lmice builds none:
//
//   - tunnel: fleetSSH with ExitOnForwardFailure=yes for
//     ClearAllForwardings=yes; the caller puts its -L before the "--";
//   - terminal: fleetSSH with a terminal (RequestTTY=yes, as ssh -t);
//   - scp: scp with fleetSSH's options, without "--" and the target;
//   - first_contact: fleetSSH taking a new host key (accept-new first);
//   - unpinned, join, join_password, join_asking: fleetJoinSSH, the mesh's
//     strict fallback and a join's first login without and with a password,
//     and in a terminal that asks for the host key;
//   - wrapper (Linux and macOS): fleetSSH's options as a shell on another
//     device runs them, its ssh, with the fleet folder fleetWrapperDir, no
//     jump and no target (the shell's "$@" follows).
func fleetSSHForms(key string, d fleetDevice) map[string][]string {
	options := func(argv []string) []string { return slices.Clone(argv[1 : len(argv)-2]) }
	forms := map[string][]string{
		"tunnel":        fleetSSHWith(key, d, "yes", "ExitOnForwardFailure=yes", "RequestTTY=no"),
		"terminal":      fleetSSHWith(key, d, "yes", "ClearAllForwardings=yes", "RequestTTY=yes"),
		"scp":           append([]string{scpBinary()}, options(fleetSSH(key, d))...),
		"first_contact": fleetSSHWith(key, d, "accept-new", "ClearAllForwardings=yes", "RequestTTY=no"),
		"unpinned":      fleetJoinSSH(key, d, "yes", "yes"),
		"join":          fleetJoinSSH(key, d, "yes", "accept-new"),
		"join_password": fleetJoinSSH(key, d, "no", "accept-new"),
		"join_asking":   fleetJoinSSH(key, d, "no", "ask"),
	}
	if !platform.NativeWindows {
		far := fleetDevice{ID: d.ID, Target: d.Target}
		forms["wrapper"] = append([]string{"ssh"}, options(fleetSSH(fleetWrapperDir+"/id_ed25519", far))...)
	}
	return forms
}

// validDeviceID: letters, digits, - _ . (as lmice's).
func validDeviceID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if !(r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r))) {
			return false
		}
	}
	return true
}

// validTarget: [user@]host, as lmice's validate_target.
func validTarget(target string) bool {
	user, host, hasUser := "", target, false
	if i := strings.LastIndex(target, "@"); i >= 0 {
		user, host, hasUser = target[:i], target[i+1:], true
	}
	if hasUser && !validDeviceID(user) {
		return false
	}
	if host == "" || strings.HasPrefix(host, "-") {
		return false
	}
	for _, r := range host {
		if !(r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.:[]%", r))) {
			return false
		}
	}
	if strings.Contains(host, ":") {
		return strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) > 2
	}
	return !strings.ContainsAny(host, "[]")
}

// thisDeviceEntry is a fresh install's fleet of one: this device, as
// USER@localhost.
func thisDeviceEntry(this string) fleetDevice {
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("LOGNAME")
	}
	if user == "" {
		user = "root"
	}
	return fleetDevice{ID: this, Target: user + "@localhost"}
}

// readOwnList reads this device's own list (fleet.toml): schema_version 1
// and [[devices]] tables. A missing file is a fleet of one.
func readOwnList(path, this string) ([]fleetDevice, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return []fleetDevice{thisDeviceEntry(this)}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect fleet config %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("fleet config must be a regular file, not a symlink: %s", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("fleet config must be owner-only (mode 0600): %s", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read fleet config %s: %w", path, err)
	}
	return parseOwnList(string(raw), path)
}

// parseOwnList is fleet.toml's text read as lmice reads it.
func parseOwnList(text, path string) ([]fleetDevice, error) {
	var devices []fleetDevice
	schema, inDevice := -1, false
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripComment(raw))
		switch {
		case line == "":
			continue
		case line == "[[devices]]":
			devices = append(devices, fleetDevice{})
			inDevice = true
			continue
		case line == "[[device]]":
			return nil, fmt.Errorf("parse fleet config %s: line %d: unexpected table [[device]] (fleet.toml uses [[devices]] for the SSH target list; [[device]] and data = \"local\" belong in the fleet file, ~/.config/linuxmice/fleet/NAME.toml or lmice.toml; lmice fleet file shows it)", path, n+1)
		case strings.HasPrefix(line, "["):
			return nil, fmt.Errorf("parse fleet config %s: line %d: unexpected table %s", path, n+1, line)
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok {
			return nil, fmt.Errorf("parse fleet config %s: line %d: %q is not key = value", path, n+1, line)
		}
		if !inDevice {
			if key != "schema_version" {
				return nil, fmt.Errorf("parse fleet config %s: line %d: unknown setting %s", path, n+1, key)
			}
			if _, err := fmt.Sscan(value, &schema); err != nil {
				return nil, fmt.Errorf("parse fleet config %s: line %d: schema_version is a number", path, n+1)
			}
			continue
		}
		d := &devices[len(devices)-1]
		switch key {
		case "windows":
			if value != "true" && value != "false" {
				return nil, fmt.Errorf("parse fleet config %s: line %d: windows is true or false", path, n+1)
			}
			d.Windows = value == "true"
		case "id", "target", "via":
			v, rest, err := readString(value)
			if err != nil || strings.TrimSpace(rest) != "" {
				return nil, fmt.Errorf("parse fleet config %s: line %d: %s is one string", path, n+1, key)
			}
			switch key {
			case "id":
				d.ID = v
			case "target":
				d.Target = v
			default:
				d.Via = v
			}
		case "data":
			return nil, fmt.Errorf("parse fleet config %s: line %d: unknown field data (fleet.toml is only the SSH target list: id, target, via, windows; data = \"local\" belongs in the fleet file's [[device]] entry, ~/.config/linuxmice/fleet/NAME.toml or lmice.toml; lmice fleet file shows it)", path, n+1)
		default:
			return nil, fmt.Errorf("parse fleet config %s: line %d: unknown field %s", path, n+1, key)
		}
	}
	if schema < 0 {
		return nil, fmt.Errorf("parse fleet config %s: missing field `schema_version`", path)
	}
	if schema != fleetListSchema {
		return nil, fmt.Errorf("unsupported fleet config schema %d; expected %d", schema, fleetListSchema)
	}
	ids, targets := map[string]bool{}, map[string]bool{}
	for _, d := range devices {
		switch {
		case !validDeviceID(d.ID):
			return nil, fmt.Errorf("invalid fleet device id: %q", d.ID)
		case !validTarget(d.Target):
			return nil, fmt.Errorf("invalid SSH target: %q", d.Target)
		case ids[d.ID]:
			return nil, fmt.Errorf("duplicate fleet device id: %s", d.ID)
		case targets[d.Target]:
			return nil, fmt.Errorf("duplicate fleet SSH target: %s", d.Target)
		}
		ids[d.ID], targets[d.Target] = true, true
	}
	if len(devices) == 0 {
		return nil, errors.New("fleet init requires at least one --device ID or --device ID=TARGET")
	}
	return devices, nil
}

// fileDevice is one [[device]] of the fleet file, the fields the list reads.
type fileDevice struct{ Name, SSH, Via, OS, Does, Role, Data string }

// fleetFileDevices are the fleet file's [[device]] entries, in order, read
// by the one TOML reader (internal/fleetfile's Decode: the TOML and each
// value's type checked, the rules not, so a file being written is read
// too); none when it is not TOML or a value has the wrong type.
func fleetFileDevices(text string) []fileDevice {
	devices, _ := fleetDecode(text)
	var out []fileDevice
	for _, d := range devices {
		out = append(out, fileDevice{d.Name, d.SSH, d.Via, d.OS, d.Does, d.Role, d.Data})
	}
	return out
}

// listFleetFile is the fleet file's text (the one NAME.toml in the fleet
// folder, LMICE_FLEET or ~/.config/linuxmice/fleet), "" without one.
func listFleetFile() string {
	if text, _, ok, err := fleetFromSettings(fleetfile.Dir()); err == nil && ok {
		return text
	}
	path, err := fleetfile.Path(fleetfile.Dir())
	if err != nil {
		return ""
	}
	raw, err := readFleetFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

// dataMarkedHere: this device carries its own mark, data = "local" in
// ~/.config/linuxmice/data.toml (LINUXMICE_DATA_CONFIG in tests), as lmice
// reads it (ADR 0120).
// lmice.toml's [data] when it holds it; LINUXMICE_DATA_CONFIG names the one
// file read.
func dataMarkedHere() bool {
	path := os.Getenv("LINUXMICE_DATA_CONFIG")
	var raw []byte
	var err error
	if path != "" {
		raw, err = os.ReadFile(path)
	} else {
		root := absEnv("XDG_CONFIG_HOME")
		if root == "" {
			root = filepath.Join(fleetHome(), ".config")
		}
		raw, err = config.PartText(fleetHome(), "data", filepath.Join(root, "linuxmice", "data.toml"))
	}
	if err != nil {
		return false
	}
	// As Rust's marked_here reads it: a leading byte-order mark, and a
	// literal string ('local') as well as a basic one.
	text := strings.TrimPrefix(string(raw), "\ufeff")
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(stripComment(line), "=")
		if !ok || strings.TrimSpace(k) != "data" {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			return v[1:len(v)-1] == dataLocal
		}
		if s, _, err := readString(v); err == nil {
			return s == dataLocal
		}
	}
	return false
}

// listServer is one [[server]] of attention.toml.
type listServer struct {
	Name, SSH, Does string
	Owners          []Owner
}

// readServers are attention.toml's servers, route servers left out; none
// without the file. Read and checked as lmice fleet file reads them
// (internal/fleetfile's Servers).
func readServers() ([]listServer, error) {
	servers, err := fleetfile.Servers(fleetHome())
	if err != nil {
		return nil, err
	}
	var out []listServer
	for _, s := range servers {
		owners := []Owner{}
		for _, o := range s.Owner {
			prefix := o.Prefix
			if prefix == nil {
				prefix = []string{}
			}
			owners = append(owners, Owner{Project: o.Project, Prefix: prefix, Docs: o.Docs})
		}
		out = append(out, listServer{Name: s.Name, SSH: s.SSH, Does: s.Does, Owners: owners})
	}
	return out, nil
}

// aliasSSH is the SSH command to an SSH alias, up to it (the alias holds
// the host key and the login).
func aliasSSH() []string {
	return []string{"ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"}
}

// listServerSSH is the SSH command to a server, up to and including its
// alias.
func listServerSSH(s listServer) []string {
	return append(aliasSSH(), s.SSH)
}

// goFleetList is `lmice fleet list` without what is offline now: this
// device's own list with the fleet file's devices in it, and the servers.
func goFleetList(config string) (fleetInventory, error) {
	this := platform.DeviceName("")
	path := fleetConfigPath(config)
	devices, err := readOwnList(path, this)
	if err != nil {
		return fleetInventory{}, err
	}
	fileText := listFleetFile()
	described := fleetFileDevices(fileText)
	for _, f := range described {
		if f.SSH == "" || !validDeviceID(f.Name) || !validTarget(f.SSH) {
			continue
		}
		kept := devices[:0]
		for _, d := range devices {
			if d.ID != f.Name {
				kept = append(kept, d)
			}
		}
		devices = append(kept, fleetDevice{ID: f.Name, Target: f.SSH, Via: f.Via, Windows: f.OS == "windows"})
	}
	targets := map[string]string{}
	for _, d := range devices {
		targets[d.ID] = d.Target
	}
	for i, d := range devices {
		if d.Via == "" {
			continue
		}
		if d.Via == d.ID {
			return fleetInventory{}, fmt.Errorf("fleet device %s cannot be reached through itself", d.ID)
		}
		t, ok := targets[d.Via]
		if !ok {
			return fleetInventory{}, fmt.Errorf("fleet device %s goes via unknown device %s", d.ID, d.Via)
		}
		devices[i].viaTarget = t
	}
	local := map[string]bool{}
	if dataMarkedHere() {
		local[this] = true
	}
	byName := map[string]fileDevice{}
	for _, f := range described {
		if f.Data == dataLocal {
			local[f.Name] = true
		}
		if _, seen := byName[f.Name]; !seen {
			byName[f.Name] = f
		}
	}
	key := fleetKeyPath()
	_, keyErr := os.Stat(key)
	inv := fleetInventory{SchemaVersion: fleetListSchema, ConfigPath: path, KeyPath: key, KeyExists: keyErr == nil, Devices: devices, ThisDevice: this, Machines: []listMachine{}, AliasSSH: aliasSSH()}
	for _, d := range devices {
		m := listMachine{ID: d.ID, Kind: "device", Windows: d.Windows, Does: byName[d.ID].Does, SSH: fleetSSH(key, d), Owners: []Owner{}, Role: byName[d.ID].Role}
		if local[d.ID] {
			m.Data = dataLocal
		}
		inv.Machines = append(inv.Machines, m)
	}
	servers, _ := readServers()
	for _, s := range servers {
		inv.Machines = append(inv.Machines, listMachine{ID: s.Name, Kind: "server", Does: s.Does, SSH: listServerSSH(s), Owners: s.Owners})
	}
	return inv, nil
}

// markOffline gives each device other than this one why it is not tried
// now: a person's hold, else Tailscale saying it is offline (lmice fleet
// list's own step; asking Tailscale takes about 30 ms).
func markOffline(inv *fleetInventory) {
	peers := tailnetOffline()
	for i, m := range inv.Machines {
		if m.Kind != "device" || m.ID == inv.ThisDevice {
			continue
		}
		target := ""
		for _, d := range inv.Devices {
			if d.ID == m.ID {
				target = d.Target
			}
		}
		inv.Machines[i].Offline = away(m.ID, target, peers)
		inv.Machines[i].Held = heldNow(m.ID)
	}
}

// away says why a device is not read now: a hold kept until hold off, else
// its host among Tailscale's offline peers; "" when it is tried. A timed
// hold is no reason (it stops changes only: Machine.Held, runOn).
func away(id, target string, peers map[string]string) string {
	if why := heldAway(id); why != "" {
		return why
	}
	host := target[strings.LastIndex(target, "@")+1:]
	return peers[host]
}

// fleetTailnetStatus is `tailscale status --json` here (a variable: a test reads
// no Tailscale).
var fleetTailnetStatus = func() []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, _ := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	return raw
}

// tailnetOffline are the offline peers in Tailscale's status, each address
// and DNS name with why: a peer that still talks to this one directly (a
// direct address, or a handshake in the last ten minutes) or was seen in the
// last hour is tried.
func tailnetOffline() map[string]string {
	return offlinePeers(fleetTailnetStatus(), time.Now())
}

func offlinePeers(raw []byte, now time.Time) map[string]string {
	out := map[string]string{}
	var status struct {
		Peer map[string]struct {
			Online        *bool
			CurAddr       string
			LastHandshake string
			LastSeen      string
			HostName      string
			DNSName       string
			TailscaleIPs  []string
		}
	}
	if json.Unmarshal(raw, &status) != nil {
		return out
	}
	recent := func(stamp string, within time.Duration) bool {
		t, err := time.Parse(time.RFC3339, stamp)
		return err == nil && now.Sub(t) < within
	}
	for _, p := range status.Peer {
		if p.Online == nil || *p.Online {
			continue
		}
		if p.CurAddr != "" || recent(p.LastHandshake, 10*time.Minute) || recent(p.LastSeen, time.Hour) {
			continue
		}
		name := p.HostName
		if name == "" {
			name = "device"
		}
		last := p.LastSeen
		if len(last) > 10 {
			last = last[:10]
		}
		reason := name + " is offline (Tailscale)"
		if last != "" && !strings.HasPrefix(last, "0001") {
			reason = name + " is offline (Tailscale; last seen " + last + ")"
		}
		for _, ip := range p.TailscaleIPs {
			out[ip] = reason
		}
		if p.DNSName != "" {
			out[strings.TrimSuffix(p.DNSName, ".")] = reason
		}
	}
	return out
}

// readFleetInventory is `lmice fleet list`'s answer: goFleetList with
// what is offline now marked (a variable: a test gives its own machines).
var readFleetInventory = func(config string) (fleetInventory, error) {
	inv, err := goFleetList(config)
	if err != nil {
		return inv, err
	}
	markOffline(&inv)
	return inv, nil
}

// fleetListMachines is the list as lmice-go's commands read it: offline
// marked, and what the running command may not read refused.
func fleetListMachines(config string) (string, []Machine, error) {
	inv, err := readFleetInventory(config)
	if err != nil {
		return "", nil, err
	}
	machines := make([]Machine, len(inv.Machines))
	for i, m := range inv.Machines {
		machines[i] = m.machine()
		machines[i].Refused = boundary(running, runningName, machines[i], inv.ThisDevice, overSSH())
	}
	return inv.ThisDevice, machines, nil
}

// runFleetList is `lmice fleet list [--config PATH] [--forms] [-o json]`;
// --forms adds each device's other SSH commands (fleetSSHForms) to the JSON.
func runFleetList(opts cli.Options, words []string, out io.Writer) error {
	forms := len(words) > 0 && words[0] == "--forms"
	if forms {
		words = words[1:]
	}
	if len(words) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice fleet list: unexpected %q (lmice fleet list [--config PATH] [--forms] [-o json])", words[0]))
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet list lists every device: no -d or --fleet")
	}
	inv, err := readFleetInventory(opts.Config)
	if err != nil {
		return err
	}
	if forms {
		for i, m := range inv.Machines {
			for _, d := range inv.Devices {
				if m.Kind == "device" && d.ID == m.ID {
					inv.Machines[i].Forms = fleetSSHForms(inv.KeyPath, d)
				}
			}
		}
	}
	if opts.JSON {
		return cli.WriteJSON(out, inv)
	}
	state := "missing"
	if inv.KeyExists {
		state = "present"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "lmice fleet\nConfig: %s\nKey: %s (%s)\n", inv.ConfigPath, inv.KeyPath, state)
	var lines []string
	for _, d := range inv.Devices {
		lines = append(lines, "- "+d.ID+": "+d.Target)
	}
	for _, m := range inv.Machines {
		if m.Kind == "server" {
			lines = append(lines, "- "+m.ID+": "+m.SSH[len(m.SSH)-1]+" (a server, attention.toml)")
		}
	}
	b.WriteString(strings.Join(lines, "\n"))
	b.WriteString("\n")
	_, err = io.WriteString(out, b.String())
	return err
}
