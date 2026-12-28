package main

// `lmice fleet file`, in Go for every system (ADR 0132 step 1): what the
// fleet file declares, and the servers beside it. The fleet file is read by
// internal/fleetfile with the one TOML reader (internal/toml); every Go
// command reads it there too, never through `lmice fleet file --format
// json`. The Rust lmice hands `fleet file` over to here, as it does fleet
// list; its own reader (fleetfile.rs) stays for its modules until they move.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
)

// fleetIntegrations checks a fleet file's runs as the Rust lmice does: an
// id names an integration when its component file has a [bridge] with a
// plain command, the owner's own in the fleet folder's components/ first
// (it replaces a built-in file of the same name), then this build's
// (componentsDir). nil when this build has no component files at all: then
// runs cannot be judged here, and a fleet file is not refused for it.
func fleetIntegrations(dir string) fleetfile.Integrations {
	built := componentsDir()
	if built == "" {
		return nil
	}
	own := ownComponentsDir(dir)
	return func(id string) (string, bool) {
		if !cli.PlainName(id) {
			return "", false
		}
		folder := built
		if ownComponent(filepath.Join(own, id+".toml")) {
			folder = own
		}
		a, ok := componentNamed(folder, id)
		return a.Name, ok
	}
}

// ownComponentsDir is the owner's own component files for the fleet folder
// dir: its components/, or for this home's own fleet folder after lmice
// config move, ~/.config/linuxmice/components (fleetfile.OwnFile).
func ownComponentsDir(dir string) string {
	if fleetfile.HomeFolder(fleetfile.Home(), dir) {
		return filepath.Dir(fleetfile.OwnFile("components/x.toml"))
	}
	return filepath.Join(dir, "components")
}

// ownComponent: the owner's own component file is read only when it is a
// regular file (a link is not followed) this account owns and nobody else
// may write (a group only when it is the account's own group), as the Rust
// lmice reads it: a component file names commands lmice runs.
func ownComponent(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && ownedHere(info)
}

// fleetDecode is a fleet file's devices, read by the one TOML reader with
// each value's type checked but not the rules (internal/fleetfile's
// Decode): for the Go code that reads a fleet file being written, or
// another fleet's.
func fleetDecode(text string) ([]fleetfile.Device, error) {
	file, _, err := fleetfile.Decode(text)
	return file.Device, err
}

// tomlTable is a TOML file's top table, empty when it is not TOML.
func tomlTable(text string) map[string]any {
	doc, err := toml.Parse(text)
	if err != nil {
		return map[string]any{}
	}
	return doc
}

// loadFleetFile is the fleet file of this machine's fleet folder, read as
// `lmice fleet file` reads it.
func loadFleetFile() (fleetfile.Loaded, error) {
	dir := fleetfile.Dir()
	return fleetfile.Load(dir, fleetIntegrations(dir))
}

// runFleetFile is `lmice fleet file [-o json]`.
func runFleetFile(opts cli.Options, words []string, out io.Writer) error {
	if len(words) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice fleet file: unexpected %q (lmice fleet file [-o json])", words[0]))
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet file shows the whole fleet file: no -d or --fleet")
	}
	dir := fleetfile.Dir()
	integrations := fleetIntegrations(dir)
	l, err := fleetfile.Load(dir, integrations)
	if err != nil {
		return err
	}
	if l.Path == "" {
		// The last good copy, but no fleet file to name: the folder's
		// own error, as the Rust lmice answered.
		if _, err := fleetfile.Place(dir); err != nil {
			return err
		}
	}
	// What the Rust lmice said on stderr, once, where stdout stays JSON.
	if l.Fallback != "" {
		fmt.Fprintf(os.Stderr, "lmice: %s\n", l.Fallback)
	} else if len(l.Unknown) > 0 {
		fmt.Fprint(os.Stderr, fleetNamed(fmt.Sprintf("lmice: the fleet file has settings this lmice doesn't know, so they are ignored here: %s. A newer lmice wrote them; update this one with: lmice tools update lmice\n", strings.Join(l.Unknown, ", "))))
	}
	// A server list that cannot be read is no list, as before.
	servers, _ := fleetfile.Servers(fleetHome())
	v := fleetfile.NewView(l, servers)
	if opts.JSON {
		return cli.WriteJSON(out, v)
	}
	name := func(id string) string {
		if integrations == nil {
			return ""
		}
		n, _ := integrations(id)
		return n
	}
	_, err = fmt.Fprintln(out, fleetfile.Text(v, name))
	return err
}
