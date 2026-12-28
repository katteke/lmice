// Package fleetfile is the fleet file in Go (ADR 0068, ADR 0132 step 1):
// the one NAME.toml at the top of the fleet folder (~/.config/linuxmice/fleet,
// a git repository) that says what every device is for and what it runs.
// lmice-go reads it here, with the one TOML reader (internal/toml), for
// `lmice fleet file` and for every Go command that needs it; the Rust
// lmice's own reader (crates/lmice/src/features/fleetfile.rs) gives the same
// answer for its modules until they move to Go.
//
// Decode reads a file's settings as they are (TOML and the type of each
// setting checked); Parse also checks what must be there and every rule a
// value must meet, as `lmice fleet file` does; Load finds the file, parses
// it and, when it cannot, falls back to the last copy that could be read.
//
// A setting this lmice has no place for is not an error: a setting a newer
// lmice added must not make an older lmice on another device lose the whole
// fleet (as a Windows PC's `os` once did). Decode names those settings
// (`device.tv.os`), and `lmice fleet file` shows them.
package fleetfile

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"linuxmice/lmicego/internal/toml"
)

// Schema is the schema of `lmice fleet file -o json`.
const Schema = "linuxmice.fleet.file.v1"

// File is the fleet file.
type File struct {
	Fleet  Fleet    `toml:"fleet"`
	Device []Device `toml:"device"`
	// Guide: the owner's own lines for `lmice guide` and the MCP server's
	// instructions (ADR 0106).
	Guide Guide `toml:"guide"`
	// Page: pages a machine writes, shown in the GUI ([[page]], ADR 0129):
	// kept as they are here, so a mistake in one never makes the whole
	// file unreadable (lmice-go's pages reads and checks each one).
	Page []map[string]any `toml:"page"`
}

// Guide is [guide]: rules every agent reads first, and tasks added to the
// list.
type Guide struct {
	Rules []string    `toml:"rules"`
	Tasks []GuideTask `toml:"task"`
}

// GuideTask is one [[guide.task]].
type GuideTask struct {
	Task    string `toml:"task"`
	Command string `toml:"command"`
}

// Fleet is [fleet], the fleet-wide settings. Each one's meaning is where it
// is used; fleetfile.rs's Fleet describes them all.
type Fleet struct {
	Name string `toml:"name"`
	// Backups is the folder of the nightly backup copies on the key device;
	// BackupPattern the backup file pattern in it (default *.tar.age).
	Backups       string `toml:"backups"`
	BackupPattern string `toml:"backup_pattern"`
	// Restore: what a rebuild puts back from that backup, part by part.
	Restore      []RestorePart     `toml:"restore"`
	CheckoutRoot string            `toml:"checkout_root"`
	InboxFolder  string            `toml:"inbox_folder"`
	Sources      map[string]string `toml:"sources"`
	Checkouts    string            `toml:"checkouts"`
	Controllers  string            `toml:"controllers"`
	BackupMarker string            `toml:"backup_marker"`
	RestoreFirst string            `toml:"restore_first"`
	ReleaseHost  string            `toml:"release_host"`
	ForgejoURL   string            `toml:"forgejo_url"`
	ForgejoOwner string            `toml:"forgejo_owner"`
	// ForgejoRepoToken is the vault secret (VAULT/NAME) that lmice forgejo
	// repo create uses through lmice vault http.
	ForgejoRepoToken string  `toml:"forgejo_repo_token"`
	GitHubReleases   string  `toml:"github_releases"`
	HTTPSDomain      string  `toml:"https_domain"`
	CADevice         string  `toml:"ca_device"`
	GUIDevice        string  `toml:"gui_device"`
	VaultDevice      string  `toml:"vault_device"`
	UploadLimitKBps  *uint64 `toml:"upload_limit_kbps"`
	Reach            string  `toml:"reach"`
	ReachAuto        string  `toml:"reach_auto"`
	Networks         string  `toml:"networks"`
	Sleep            string  `toml:"sleep"`
	ScreenMinutes    int     `toml:"screen_minutes"`
	Debloat          string  `toml:"debloat"`
	Display          string  `toml:"display"`
}

// DefaultBackupPattern: an age-encrypted tar, as the backup check reads one.
const DefaultBackupPattern = "*.tar.age"

// DefaultCheckoutRoot is the checkouts folder when the fleet file names none.
const DefaultCheckoutRoot = "~/Documents/github"

// OwnSetting is one of lmice's own settings that leaves a boot unit behind:
// its name in a device's settings list, its system unit, and the command on
// the device that turns it on again.
type OwnSetting struct {
	Name    string
	Unit    string
	Command string
}

// OwnSettings are lmice's own settings that leave a boot unit behind.
// Capture declares the ones whose unit is enabled; a rebuild runs their
// command so the rules are this lmice's, never a stale copy of the files.
var OwnSettings = []OwnSetting{
	{Name: "harden", Unit: "lmice-harden.service", Command: "harden apply"},
	{Name: "virtual-display", Unit: "lmice-virtual-display.service", Command: "display virtual on"},
}

// UnitName reports whether name is a systemd unit name safe to hand a shell:
// letters, digits and @._-, not starting with -, ending in .service, .timer,
// .socket or .path.
func UnitName(name string) bool {
	if name == "" || strings.HasPrefix(name, "-") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("@._-", c) >= 0) {
			return false
		}
	}
	for _, ext := range []string{".service", ".timer", ".socket", ".path"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// ComposeEntry parses a device's compose entry (NAME:FILE[,FILE]): lowercase
// letters, digits, - and _ starting with a lowercase letter or digit, followed
// by one or more ~/... or /... paths without .., shell syntax or colons.
func ComposeEntry(entry string) (name string, files []string, ok bool) {
	name, rawFiles, found := strings.Cut(entry, ":")
	if !found || name == "" {
		return "", nil, false
	}
	first := name[0]
	if !(first >= 'a' && first <= 'z' || first >= '0' && first <= '9') {
		return "", nil, false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", nil, false
		}
	}
	parts := strings.Split(rawFiles, ",")
	if len(parts) == 0 {
		return "", nil, false
	}
	for _, p := range parts {
		if !(strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "/")) || strings.Contains(p, "..") || strings.ContainsAny(p, "'\"\n$`\\:") {
			return "", nil, false
		}
	}
	return name, parts, true
}

// DirSpec is a folder a rebuild makes empty when it is not there (an entry's
// dirs, PATH MODE USER:GROUP): its contents are no part of the move, but a
// service's ReadWritePaths= needs the folder itself.
type DirSpec struct {
	Path  string
	Mode  string
	User  string
	Group string
}

// ParseDirSpec parses a dirs entry (PATH MODE USER:GROUP); returns ok=false
// for anything a shell could take for more than a path, an octal mode and
// two plain names.
func ParseDirSpec(entry string) (DirSpec, bool) {
	parts := strings.Split(entry, " ")
	if len(parts) != 3 {
		return DirSpec{}, false
	}
	path, mode, owner := parts[0], parts[1], parts[2]
	user, group, found := strings.Cut(owner, ":")
	if !found {
		return DirSpec{}, false
	}
	validName := func(n string) bool {
		if n == "" || len(n) > 32 || strings.HasPrefix(n, "-") {
			return false
		}
		for i := 0; i < len(n); i++ {
			c := n[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._-", c) >= 0) {
				return false
			}
		}
		return true
	}
	if !strings.HasPrefix(path, "/") || len(path) <= 1 || strings.HasSuffix(path, "/") || strings.Contains(path, "//") {
		return DirSpec{}, false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return DirSpec{}, false
		}
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._@+-", c) >= 0) {
			return DirSpec{}, false
		}
	}
	if len(mode) < 3 || len(mode) > 4 {
		return DirSpec{}, false
	}
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return DirSpec{}, false
		}
	}
	if !validName(user) || !validName(group) {
		return DirSpec{}, false
	}
	return DirSpec{Path: path, Mode: mode, User: user, Group: group}, true
}

// Entry formats d as PATH MODE USER:GROUP.
func (d DirSpec) Entry() string {
	return fmt.Sprintf("%s %s %s:%s", d.Path, d.Mode, d.User, d.Group)
}

// RestorePart is one [[fleet.restore]]: a path inside the backup and where
// a rebuild puts it; a drill restores it too unless drill = false.
type RestorePart struct {
	Part  string `toml:"part"`
	To    string `toml:"to"`
	Drill bool   `toml:"drill"`
}

// Device is one [[device]], in `lmice fleet file -o json` field for field
// as the Rust lmice writes it (the lists always, the words after checkouts
// only when set).
type Device struct {
	Name      string   `toml:"name" json:"name"`
	SSH       string   `toml:"ssh" json:"ssh"`
	Via       string   `toml:"via" json:"via"`
	OS        string   `toml:"os" json:"os"`
	Does      string   `toml:"does" json:"does"`
	Home      string   `toml:"home" json:"home"`
	Linuxmice []string `toml:"linuxmice" json:"linuxmice"`
	Runs      []string `toml:"runs" json:"runs"`
	Files     []string `toml:"files" json:"files"`
	NotKept   []string `toml:"not_kept" json:"not_kept"`
	// Dirs are the folders its tweaks name whose contents no move carries,
	// PATH MODE USER:GROUP: a rebuild makes each missing one empty (the
	// Rust lmice reads and checks them).
	Dirs     []string `toml:"dirs" json:"dirs,omitempty"`
	Services []string `toml:"services" json:"services"`
	// SystemServices are system units to enable, with their type
	// (name.service, name.timer); lmice fleet capture declares them.
	SystemServices []string `toml:"system_services" json:"system_services,omitempty"`
	NotInDrill     []string `toml:"not_in_drill" json:"not_in_drill"`
	Schedules      []string `toml:"schedules" json:"schedules"`
	// Settings are lmice's own settings a rebuild turns on by their own
	// command (harden, virtual-display; the Rust lmice reads and checks them).
	Settings       []string `toml:"settings" json:"settings,omitempty"`
	Tools          []string `toml:"tools" json:"tools"`
	Restore        bool     `toml:"restore" json:"restore"`
	Firewall       bool     `toml:"firewall" json:"firewall"`
	TailscaleServe bool     `toml:"tailscale_serve" json:"tailscale_serve"`
	Wireguard      []string `toml:"wireguard" json:"wireguard"`
	Apps           []string `toml:"apps" json:"apps"`
	Checks         []string `toml:"checks" json:"checks"`
	Checkouts      []string `toml:"checkouts" json:"checkouts"`
	// Compose are its Docker compose projects, NAME:FILE[,FILE]: lmice
	// fleet capture declares them and a rebuild brings them up (the Rust
	// lmice reads and checks them).
	Compose []string `toml:"compose" json:"compose,omitempty"`
	Data    string   `toml:"data" json:"data,omitempty"`
	Role    string   `toml:"role" json:"role,omitempty"`
	MovedTo string   `toml:"moved_to" json:"moved_to,omitempty"`
	Sleep   string   `toml:"sleep" json:"sleep,omitempty"`
	Debloat string   `toml:"debloat" json:"debloat,omitempty"`
	Display string   `toml:"display" json:"display,omitempty"`
	// PublicPorts are the ports meant to be open to anyone (PublicPort):
	// lmice services --fleet raises no finding for them.
	PublicPorts []string `toml:"public_ports" json:"public_ports,omitempty"`
	// ByHand are the programs the owner reinstalls himself, as lmice
	// inventory names them (ADR 0139): a move that lacks one still
	// passes, and lmice inventory compare names it as by hand.
	ByHand []string `toml:"by_hand" json:"by_hand,omitempty"`
	// Carry are workbench items a move brings anyway, named as lmice
	// inventory names them (ADR 0142): a language or runtime, a global
	// tool, a program or a checkout no service needs. A move carries the
	// device's job and nothing else unless this names it.
	Carry []string `toml:"carry" json:"carry,omitempty"`
}

// DataLocal is data = "local": the device's data stays on it (ADR 0120).
const DataLocal = "local"

// Roles are the device roles the fleet file knows.
var Roles = []string{"gaming"}

// Decode reads a fleet file's settings as they are: the TOML and the type
// of each setting are checked, nothing else (a fleet file being written, a
// partial one in a test). It returns the settings this lmice has no place
// for, sorted.
func Decode(text string) (File, []string, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return File{}, nil, err
	}
	return decodeTable(doc)
}

func decodeTable(doc map[string]any) (File, []string, error) {
	file := File{Fleet: Fleet{BackupPattern: DefaultBackupPattern}}
	unknown, err := toml.Decode(doc, &file)
	if err != nil {
		return File{}, nil, err
	}
	// drill is true unless a part says otherwise.
	if fleet, ok := doc["fleet"].(map[string]any); ok {
		parts, _ := fleet["restore"].([]any)
		for i, raw := range parts {
			if _, set := raw.(map[string]any)["drill"]; !set && i < len(file.Fleet.Restore) {
				file.Fleet.Restore[i].Drill = true
			}
		}
	}
	if file.Device == nil {
		file.Device = []Device{}
	}
	for i := range file.Device {
		d := &file.Device[i]
		for _, list := range []*[]string{&d.Linuxmice, &d.Runs, &d.Files, &d.NotKept, &d.Services, &d.NotInDrill, &d.Schedules, &d.Tools, &d.Wireguard, &d.Apps, &d.Checks, &d.Checkouts} {
			if *list == nil {
				*list = []string{}
			}
		}
	}
	return file, unknown, nil
}

// Integrations says whether id names an integration (a component file with
// a [bridge], built in or the owner's own) and its display name; nil when
// the component files cannot be found, so runs is not checked.
type Integrations func(id string) (name string, ok bool)

// Parse reads a fleet file as `lmice fleet file` does: Decode, then the
// settings that must be there and every rule of each value (validate).
func Parse(text string, integrations Integrations) (File, []string, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return File{}, nil, err
	}
	if err := required(doc); err != nil {
		return File{}, nil, err
	}
	file, unknown, err := decodeTable(doc)
	if err != nil {
		return File{}, nil, err
	}
	if err := validate(file, integrations); err != nil {
		return File{}, nil, err
	}
	return file, unknown, nil
}

// required: [fleet] with its name, each device's name, each restore part's
// part and to, each guide task's task and command.
func required(doc map[string]any) error {
	has := func(t any, key string) bool {
		m, ok := t.(map[string]any)
		if !ok {
			return true // a wrong type is Decode's to name
		}
		_, ok = m[key]
		return ok
	}
	if _, ok := doc["fleet"]; !ok {
		return errors.New("fleet file: [fleet] is missing (it holds the fleet's name)")
	}
	if !has(doc["fleet"], "name") {
		return errors.New("fleet file: [fleet] needs name")
	}
	list := func(t any, key string) []any {
		m, _ := t.(map[string]any)
		items, _ := m[key].([]any)
		return items
	}
	for i, d := range list(doc, "device") {
		if !has(d, "name") {
			return fmt.Errorf("fleet file: device %d needs a name", i+1)
		}
	}
	for i, part := range list(doc["fleet"], "restore") {
		if !has(part, "part") || !has(part, "to") {
			return fmt.Errorf("fleet file: restore part %d needs part and to", i+1)
		}
	}
	for i, task := range list(doc["guide"], "task") {
		if !has(task, "task") || !has(task, "command") {
			return fmt.Errorf("fleet file: guide task %d needs task and command", i+1)
		}
	}
	return nil
}

// PublicPort: an entry of public_ports, PORT/PROTO (443/tcp, 41641/udp)
// or PORT for both protocols, the port 1 to 65535.
func PublicPort(entry string) bool {
	port, proto, slash := strings.Cut(entry, "/")
	if slash && proto != "tcp" && proto != "udp" || port == "" || len(port) > 5 || port[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n <= 65535
}

// Plain: a plain name (letters, digits, - _ .), 64 bytes at most.
func Plain(word string) bool {
	if word == "" || len(word) > 64 {
		return false
	}
	for i := 0; i < len(word); i++ {
		c := word[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.", c) >= 0) {
			return false
		}
	}
	return true
}

// ByHandName is a by_hand entry: an item's name as lmice inventory gives
// it (a program, /usr/local/bin/NAME, system:NAME.service, flatpak:ID), as
// fleetfile.rs's by_hand_name checks it.
func ByHandName(name string) bool {
	if name == "" || len(name) > 200 || strings.ContainsAny(name, `"\`) {
		return false
	}
	for _, r := range name {
		if r < ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// CheckoutEntry is a device's checkout as the fleet file writes it,
// `~/path` or `windows:~/path`: whether it is on the Windows side and the
// path under the home; false when it is neither.
func CheckoutEntry(entry string) (windows bool, path string, ok bool) {
	if rest, found := strings.CutPrefix(entry, "windows:"); found {
		windows, entry = true, rest
	}
	rest, found := strings.CutPrefix(entry, "~/")
	if !found || rest == "" {
		return false, "", false
	}
	for _, part := range strings.Split(rest, "/") {
		if part == "" || part == ".." {
			return false, "", false
		}
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_./ ", c) >= 0) {
			return false, "", false
		}
	}
	return windows, rest, true
}

// PrivateNetwork: a private IPv4 network from /8 to /30 written as its
// network address, in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or
// 100.64.0.0/10.
func PrivateNetwork(text string) bool {
	p, err := netip.ParsePrefix(text)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 || p.Masked() != p {
		return false
	}
	for _, r := range privateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// validate is every rule of the fleet file's values, as fleetfile.rs's
// validate checks them.
func validate(file File, integrations Integrations) error {
	if file.Fleet.ScreenMinutes < 0 || file.Fleet.ScreenMinutes > 1440 {
		return errors.New("fleet file: screen_minutes must be between 0 and 1440")
	}
	names := map[string]bool{}
	for _, d := range file.Device {
		if !Plain(d.Name) || names[d.Name] {
			return errors.New("fleet file: device names are plain words and appear once")
		}
		names[d.Name] = true
		for _, list := range [][]string{d.Linuxmice, d.Services, d.NotInDrill, d.Wireguard, d.Apps, d.Schedules, d.Tools} {
			for _, word := range list {
				if !Plain(word) {
					return fmt.Errorf("fleet file: %s: %q is not a plain name", d.Name, word)
				}
			}
		}
		for _, setting := range d.Settings {
			if !slices.ContainsFunc(OwnSettings, func(o OwnSetting) bool { return o.Name == setting }) {
				names := make([]string, len(OwnSettings))
				for i, o := range OwnSettings {
					names[i] = o.Name
				}
				return fmt.Errorf("fleet file: %s: setting %q is not one of lmice's own: %s", d.Name, setting, strings.Join(names, ", "))
			}
		}
		for _, unit := range d.SystemServices {
			if !UnitName(unit) {
				return fmt.Errorf("fleet file: %s: system service %q is a unit name with its type (name.service, name.timer)", d.Name, unit)
			}
		}
		for _, entry := range d.Compose {
			if _, _, ok := ComposeEntry(entry); !ok {
				return fmt.Errorf("fleet file: %s: compose %q is NAME:FILE[,FILE], a compose project's name and its ~/... or /... files", d.Name, entry)
			}
		}
		for _, entry := range d.Dirs {
			if _, ok := ParseDirSpec(entry); !ok {
				return fmt.Errorf("fleet file: %s: dirs %q is PATH MODE USER:GROUP, an absolute folder, its octal mode and its owner (lmice fleet capture writes them)", d.Name, entry)
			}
		}
		for _, name := range d.ByHand {
			if !ByHandName(name) {
				return fmt.Errorf("fleet file: %s: by_hand %q is an item's name as lmice inventory gives it (up to 200 bytes, no quote, backslash or control character)", d.Name, name)
			}
		}
		for _, name := range d.Carry {
			if !ByHandName(name) {
				return fmt.Errorf("fleet file: %s: carry %q is an item's name as lmice inventory gives it (up to 200 bytes, no quote, backslash or control character)", d.Name, name)
			}
		}
		for _, c := range d.Checkouts {
			if _, _, ok := CheckoutEntry(c); !ok {
				return fmt.Errorf("fleet file: %s: checkout %q must be ~/path or windows:~/path", d.Name, c)
			}
		}
		for _, path := range append(append([]string{}, d.Files...), d.NotKept...) {
			if !(strings.HasPrefix(path, "~/") || strings.HasPrefix(path, "/")) || strings.Contains(path, "..") || strings.ContainsAny(path, "'\"\n$`\\") {
				return fmt.Errorf("fleet file: %s: files and not_kept are ~/... or /... paths", d.Name)
			}
		}
		for _, check := range d.Checks {
			if !(strings.HasPrefix(check, "http://") || strings.HasPrefix(check, "https://")) || strings.ContainsAny(check, "'\" `$") {
				return fmt.Errorf("fleet file: %s: checks are http(s) URLs", d.Name)
			}
		}
		for _, port := range d.PublicPorts {
			if !PublicPort(port) {
				return fmt.Errorf("fleet file: %s: public_ports are PORT/tcp, PORT/udp or PORT (%q)", d.Name, port)
			}
		}
		// A misspelt role must not leave a gaming machine judged as an
		// ordinary one quietly.
		if d.Role != "" && !slices.Contains(Roles, d.Role) {
			return fmt.Errorf("fleet file: %s: role is one of %s or left out", d.Name, strings.Join(Roles, ", "))
		}
		// A misspelt value must not leave a device's data unguarded quietly.
		if d.Data != "" && d.Data != DataLocal {
			return fmt.Errorf("fleet file: %s: data is \"local\" (its data stays on it) or left out", d.Name)
		}
		if d.Data == DataLocal && d.Restore {
			return fmt.Errorf("fleet file: %s: data = \"local\" and restore = true disagree: a rebuild never brings another device's backup onto it", d.Name)
		}
	}
	clean := func(path string) bool {
		if path == "" {
			return false
		}
		for _, piece := range strings.Split(path, "/") {
			if piece == ".." {
				return false
			}
		}
		for i := 0; i < len(path); i++ {
			c := path[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._-~", c) >= 0) {
				return false
			}
		}
		return true
	}
	f := file.Fleet
	if f.BackupMarker != "" && !Plain(f.BackupMarker) {
		return fmt.Errorf("fleet file: backup_marker %q is a folder's plain name", f.BackupMarker)
	}
	if f.RestoreFirst != "" && !Plain(f.RestoreFirst) {
		return fmt.Errorf("fleet file: restore_first %q is a service's plain name", f.RestoreFirst)
	}
	ids := make([]string, 0, len(f.Sources))
	for id := range f.Sources {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		source := f.Sources[id]
		if !Plain(id) || source == "" || strings.ContainsAny(source, "'\"\n$`\\ ") {
			return fmt.Errorf("fleet file: sources: %q = %q is an integration's id and a git URL", id, source)
		}
	}
	if integrations != nil {
		for _, d := range file.Device {
			for _, id := range d.Runs {
				if _, ok := integrations(id); !ok {
					return fmt.Errorf("fleet file: %s: runs %q names no integration (a component file with a [bridge]; lmice integrations lists them)", d.Name, id)
				}
			}
		}
	}
	for _, net := range strings.FieldsFunc(f.Networks, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if !PrivateNetwork(net) {
			return fmt.Errorf("fleet file: networks: %q is not a private IPv4 network from /8 to /30 written as its network address (in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10, such as 100.64.0.0/10 for the tailnet or 10.78.0.0/24 for lmice server's WireGuard)", net)
		}
	}
	folder := func(path string) bool {
		return clean(path) && !strings.HasSuffix(path, "/") && (strings.HasPrefix(path, "/") || strings.HasPrefix(path, "~/"))
	}
	if f.CheckoutRoot != "" && !folder(f.CheckoutRoot) {
		return fmt.Errorf("fleet file: checkout_root %q is a /... or ~/... folder", f.CheckoutRoot)
	}
	if f.InboxFolder != "" && !folder(f.InboxFolder) {
		return fmt.Errorf("fleet file: inbox_folder %q is a /... or ~/... folder", f.InboxFolder)
	}
	for _, part := range f.Restore {
		if !clean(part.Part) || strings.HasPrefix(part.Part, "/") || strings.HasPrefix(part.Part, "~") {
			return fmt.Errorf("fleet file: restore part %q is a path inside the backup (letters, digits, / . _ -)", part.Part)
		}
		if !clean(part.To) || !(strings.HasPrefix(part.To, "/") || strings.HasPrefix(part.To, "~/")) {
			return fmt.Errorf("fleet file: restore part %s: to %q is a /... or ~/... path", part.Part, part.To)
		}
	}
	return nil
}
