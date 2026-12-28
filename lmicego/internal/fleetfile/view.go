package fleetfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/toml"
)

// View is `lmice fleet file -o json`: what the fleet file declares, and the
// servers beside it; field for field as the Rust lmice wrote it, with
// unknown_settings and fallback added.
type View struct {
	SchemaVersion string   `json:"schema_version"`
	FleetFile     string   `json:"fleet_file"`
	Name          string   `json:"name"`
	Devices       []Device `json:"devices"`
	// Servers: the servers LinuxMice manages from attention.toml's
	// [[server]] (a VPS): shown so every machine is in one list, but not
	// declared in the fleet file, so a rebuild or a capture does not know
	// them.
	Servers []ServerView `json:"servers"`
	// UnknownSettings: settings in the fleet file this lmice has no place
	// for, ignored here (a newer lmice wrote them, or a typo).
	UnknownSettings []string `json:"unknown_settings"`
	// Fallback: why the fleet file itself can't be read, when what is
	// shown is the last copy that could be.
	Fallback string `json:"fallback,omitempty"`
}

// ServerView is one server in the view.
type ServerView struct {
	Name string `json:"name"`
	// SSH is the SSH alias it is reached through.
	SSH  string `json:"ssh"`
	Does string `json:"does"`
	// Owners: projects that own part of it (ADR 0105).
	Owners []string `json:"owners"`
}

// NewView is the view of what Load read, with the servers beside it.
func NewView(l Loaded, servers []Server) View {
	unknown := l.Unknown
	if unknown == nil {
		unknown = []string{}
	}
	// Where the fleet's tables were read: lmice.toml where it holds them,
	// else the fleet file.
	source := l.Path
	if l.From != "" {
		source = l.From
	}
	v := View{SchemaVersion: Schema, FleetFile: source, Name: l.File.Fleet.Name, Devices: l.File.Device, Servers: []ServerView{}, UnknownSettings: unknown, Fallback: l.Fallback}
	for _, s := range servers {
		owners := []string{}
		for _, o := range s.Owner {
			owners = append(owners, o.Project)
		}
		v.Servers = append(v.Servers, ServerView{Name: s.Name, SSH: s.SSH, Does: s.Does, Owners: owners})
	}
	return v
}

// Text is the view for a person, as the Rust lmice wrote it (unknown
// settings and a fallback are said on stderr, by the command); name gives an
// integration's display name (nil: its id).
func Text(v View, name func(id string) string) string {
	lines := []string{fmt.Sprintf("%s (%s)", v.Name, v.FleetFile)}
	// Every column as wide as the longest name.
	width := 12
	for _, d := range v.Devices {
		width = max(width, len(d.Name))
	}
	for _, s := range v.Servers {
		width = max(width, len(s.Name))
	}
	row := func(first, rest string) string { return fmt.Sprintf("  %-*s %s", width, first, rest) }
	for _, d := range v.Devices {
		lines = append(lines, row(d.Name, d.Does))
		var parts []string
		if len(d.Linuxmice) > 0 {
			parts = append(parts, "settings "+strings.Join(d.Linuxmice, " "))
		}
		for _, id := range d.Runs {
			shown := id
			if name != nil {
				if n := name(id); n != "" {
					shown = n
				}
			}
			parts = append(parts, shown+" services")
		}
		if len(d.Schedules) > 0 {
			parts = append(parts, "timers "+strings.Join(d.Schedules, " "))
		}
		if len(d.Tools) > 0 {
			parts = append(parts, "tools "+strings.Join(d.Tools, " "))
		}
		if len(d.Files) > 0 {
			parts = append(parts, "files "+strings.Join(d.Files, " "))
		}
		if d.Restore {
			parts = append(parts, "restored from the backup")
		}
		if len(parts) > 0 {
			lines = append(lines, row("", strings.Join(parts, "; ")))
		}
		if d.Data == DataLocal {
			lines = append(lines, row("", `data = "local": its data stays on it; lmice manages it and copies or shows none of its files, repositories, history or screen elsewhere`))
		}
	}
	if len(v.Servers) > 0 {
		lines = append(lines, "Servers (attention.toml [[server]], not declared in the fleet file: no capture or rebuild):")
		for _, s := range v.Servers {
			lines = append(lines, row(s.Name, s.Does))
			parts := []string{"reached through the SSH alias " + s.SSH}
			if len(s.Owners) > 0 {
				parts = append(parts, "its applications belong to "+strings.Join(s.Owners, ", "))
			}
			lines = append(lines, row("", strings.Join(parts, "; ")))
		}
	}
	return strings.Join(lines, "\n")
}

// Server is one [[server]] of ~/.config/linuxmice/attention.toml: a
// machine LinuxMice manages that is not a fleet device (a VPS), reached
// through its SSH alias.
type Server struct {
	Name string `toml:"name"`
	SSH  string `toml:"ssh"`
	// Route: a spare route to a server listed elsewhere, left out.
	Route     bool        `toml:"route"`
	Installed []Installed `toml:"installed"`
	Does      string      `toml:"does"`
	// Owner: parts of the server another project owns and documents
	// (ADR 0105).
	Owner []Owner `toml:"owner"`
	// PublicPorts: the ports meant to be open to anyone, as a fleet
	// device's (PublicPort).
	PublicPorts []string `toml:"public_ports"`
	// Wall: the provider's firewall in front of the server, when it has
	// one lmice keeps (lmice ports wall).
	Wall Wall `toml:"wall"`
}

// Wall is a provider's firewall in front of a server, reached over the
// provider's API with a token from lmice's vault: lmice ports wall keeps
// its rules for the web front's ports to the ranges the web front's own
// firewall keeps on the server. The addresses, the token and the lists'
// folder are the fleet's settings; lmice's code names no provider,
// firewall or token.
type Wall struct {
	// Lists: the folder on the server with the web front's last good
	// lists, one range a line (ips-v4, ips-v6), and its ports (ports,
	// 80,443 when missing).
	Lists string `toml:"lists"`
	// Rules: the https address that answers the firewall with its rules
	// (GET: {"firewall": {"rules": [...]}}).
	Rules string `toml:"rules"`
	// Set: the https address that replaces its rules (POST {"rules": [...]}).
	Set string `toml:"set"`
	// Secret: the API token, named "vault:VAULT/NAME" and used unseen
	// through lmice vault http.
	Secret string `toml:"secret"`
}

// WallURL: an https address with plain characters only, as a wall's
// rules and set are.
func WallURL(u string) bool {
	rest, ok := strings.CutPrefix(u, "https://")
	if !ok || rest == "" || strings.Contains(u, "..") {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._-", c) >= 0) {
			return false
		}
	}
	return true
}

// Installed is a script a server runs from an installed copy.
type Installed struct {
	Source string `toml:"source"`
	Copy   string `toml:"copy"`
	Fix    string `toml:"fix"`
}

// Owner is a project that owns part of a server: its units, programs,
// containers and paths whose name starts with one of Prefix.
type Owner struct {
	Project string   `toml:"project"`
	Prefix  []string `toml:"prefix"`
	Docs    string   `toml:"docs"`
}

// ReadSettings reads a part of lmice's settings whose own file is own:
// own's text here; lmice's main sets it to read lmice.toml's part first.
var ReadSettings = func(name, own string) ([]byte, error) { return os.ReadFile(own) }

// Servers are attention.toml's servers in home, route servers left out;
// none without the file. attention.toml has more tables; only [[server]]
// is read, and checked as the Rust lmice checks it: names and aliases are
// plain words, installed copies absolute plain paths, an owner and an
// installed copy have no settings besides their own.
func Servers(home string) ([]Server, error) {
	path := filepath.Join(home, ".config", "linuxmice", "attention.toml")
	raw, err := ReadSettings("attention", path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var list struct {
		Server []Server `toml:"server"`
	}
	unknown, err := toml.Decode(map[string]any{"server": doc["server"]}, &list)
	if doc["server"] == nil {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	servers, _ := doc["server"].([]any)
	for i, s := range servers {
		t, _ := s.(map[string]any)
		if _, ok := t["name"]; !ok {
			return nil, fmt.Errorf("parse %s: server %d needs a name", path, i+1)
		}
		if _, ok := t["ssh"]; !ok {
			return nil, fmt.Errorf("parse %s: server %d needs ssh", path, i+1)
		}
	}
	for _, k := range unknown {
		// [[server]] may hold more; its owner and installed tables not.
		parts := strings.Split(k, ".")
		if len(parts) > 3 && (parts[2] == "owner" || parts[2] == "installed" || parts[2] == "wall") {
			return nil, fmt.Errorf("parse %s: unknown field %s", path, k)
		}
	}
	if err := requiredInside(servers); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var out []Server
	for _, s := range list.Server {
		if s.Route {
			continue
		}
		if !plainWord(s.Name) || !plainWord(s.SSH) {
			return nil, errors.New("attention.toml: server names and ssh aliases are plain words")
		}
		for _, in := range s.Installed {
			if !plainPath(in.Source) || !plainPath(in.Copy) {
				return nil, errors.New("attention.toml: installed source and copy are absolute plain paths")
			}
		}
		for _, port := range s.PublicPorts {
			if !PublicPort(port) {
				return nil, fmt.Errorf("attention.toml: %s: public_ports are PORT/tcp, PORT/udp or PORT (%q)", s.Name, port)
			}
		}
		if s.Wall != (Wall{}) {
			vault, name, _ := strings.Cut(strings.TrimPrefix(s.Wall.Secret, "vault:"), "/")
			if !WallURL(s.Wall.Rules) || !WallURL(s.Wall.Set) || !strings.HasPrefix(s.Wall.Secret, "vault:") || !plainWord(vault) || !plainWord(name) || !plainPath(s.Wall.Lists) {
				return nil, fmt.Errorf("attention.toml: %s: a wall has rules and set, https addresses, secret = \"vault:VAULT/NAME\" and lists, an absolute plain path", s.Name)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// requiredInside: each owner has project and prefix, each installed copy
// source and copy.
func requiredInside(servers []any) error {
	for _, s := range servers {
		t, _ := s.(map[string]any)
		for _, need := range []struct {
			table string
			keys  []string
		}{{"owner", []string{"project", "prefix"}}, {"installed", []string{"source", "copy"}}} {
			items, _ := t[need.table].([]any)
			for _, item := range items {
				m, _ := item.(map[string]any)
				for _, k := range need.keys {
					if _, ok := m[k]; !ok {
						return fmt.Errorf("a server's %s needs %s", need.table, k)
					}
				}
			}
		}
	}
	return nil
}

func plainWord(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._-", c) >= 0) {
			return false
		}
	}
	return true
}

func plainPath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._-", c) >= 0) {
			return false
		}
	}
	return true
}
