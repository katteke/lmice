package main

// lmice open --terminal-menu: every device this PC reaches in Windows
// Terminal's profile menu (the arrow beside its new-tab button), each one a
// tab that runs lmice open DEVICE terminal.slots there. Windows Terminal's
// own mechanism for a program to add profiles, a JSON fragment in the
// person's Fragments folder (Windows Terminal's JSON fragment extensions); the
// person's own settings file is never touched, and Terminal's default
// profile stays the PC's own shell, so the PC is the first tab and every
// other tab is named after its device.

import (
	"bytes"
	sha1sum "crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
)

// terminalFragmentNamespace is Windows Terminal's namespace for profiles
// that plugins and fragments create (Microsoft Learn, JSON fragment
// extensions).
const terminalFragmentNamespace = "f65ddb7e-706b-4499-8a50-40313caf510a"

// terminalMenuApp names the fragment's folder and is the application name
// in its profiles' GUIDs.
const terminalMenuApp = "lmice"

type terminalProfile struct {
	GUID                     string `json:"guid"`
	Name                     string `json:"name"`
	Commandline              string `json:"commandline"`
	TabTitle                 string `json:"tabTitle"`
	SuppressApplicationTitle bool   `json:"suppressApplicationTitle"`
}

type terminalFragment struct {
	Profiles []terminalProfile `json:"profiles"`
}

// uuid5 is an RFC 4122 version 5 UUID: SHA-1 of the namespace's 16 bytes and
// the name, with the version and variant bits set.
func uuid5(namespace [16]byte, name []byte) [16]byte {
	h := sha1sum.New()
	h.Write(namespace[:])
	h.Write(name)
	var u [16]byte
	copy(u[:], h.Sum(nil))
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	return u
}

func parseUUID(s string) ([16]byte, error) {
	var u [16]byte
	hex := strings.ReplaceAll(strings.Trim(s, "{}"), "-", "")
	if len(hex) != 32 {
		return u, fmt.Errorf("not a UUID: %q", s)
	}
	for i := 0; i < 16; i++ {
		var b byte
		if _, err := fmt.Sscanf(hex[2*i:2*i+2], "%02x", &b); err != nil {
			return u, fmt.Errorf("not a UUID: %q", s)
		}
		u[i] = b
	}
	return u, nil
}

func formatUUID(u [16]byte) string {
	return fmt.Sprintf("{%x-%x-%x-%x-%x}", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// utf16le is a name as Windows Terminal hashes it: UTF-16, little-endian.
func utf16le(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return out
}

// terminalProfileGUID is the GUID Windows Terminal expects for a profile a
// fragment of app adds: so the person's own changes to it (a colour, a
// font) stay attached when the fragment is written again.
func terminalProfileGUID(app, profile string) string {
	ns, _ := parseUUID(terminalFragmentNamespace)
	appNS := uuid5(ns, utf16le(app))
	return formatUUID(uuid5(appNS, utf16le(profile)))
}

// terminalFragmentPath is the per-user fragment file, under LOCALAPPDATA.
func terminalFragmentPath() (string, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return "", fmt.Errorf("LOCALAPPDATA is not set, so Windows Terminal's Fragments folder is unknown")
	}
	return filepath.Join(local, "Microsoft", "Windows Terminal", "Fragments", terminalMenuApp, "devices.json"), nil
}

// terminalMenu is the fragment for these devices: each runs lmice.exe open
// DEVICE terminal.slots (its slot sidebar, terminal a where it has none).
func terminalMenu(exe string, devices []reachDevice) ([]byte, error) {
	var f terminalFragment
	for _, d := range devices {
		f.Profiles = append(f.Profiles, terminalProfile{
			GUID:                     terminalProfileGUID(terminalMenuApp, d.Name),
			Name:                     d.Name,
			Commandline:              `"` + exe + `" open ` + d.Name + ` terminal.slots`,
			TabTitle:                 d.Name,
			SuppressApplicationTitle: true,
		})
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func openTerminalMenu(opts cli.Options, out io.Writer) (err error) {
	if !platform.NativeWindows {
		return cli.UsageError("Windows Terminal's menu is for lmice.exe on a Windows PC; run lmice open --terminal-menu there")
	}
	devices, err := desktopDevices(platform.DeviceName(""))
	if err != nil {
		return err
	}
	if len(devices) == 0 {
		return cli.UsageError("this PC reaches no fleet device yet: its reach list names none (the install line's reach ending writes it)")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path, err := terminalFragmentPath()
	if err != nil {
		return err
	}
	want, err := terminalMenu(exe, devices)
	if err != nil {
		return err
	}
	names := make([]string, len(devices))
	for i, d := range devices {
		names[i] = d.Name
	}
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, want) {
		fmt.Fprintf(out, "Windows Terminal's menu lists %s already (%s).\n", strings.Join(names, ", "), path)
		return nil
	}
	question := fmt.Sprintf("Add %s to Windows Terminal's menu (the arrow beside its new-tab button), each a tab running lmice open DEVICE terminal.slots, through Windows Terminal's own fragment file %s? An older file there is kept aside as .bak-DATE; Terminal's own settings are not touched.", strings.Join(names, ", "), path)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("open.terminal-menu", question, err) }()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		aside := path + ".bak-" + time.Now().Format("2006-01-02")
		for n := 2; fileThere(aside); n++ {
			aside = fmt.Sprintf("%s.bak-%s-%d", path, time.Now().Format("2006-01-02"), n)
		}
		if err := os.Rename(path, aside); err != nil {
			return err
		}
		fmt.Fprintf(out, "The file that was there is kept as %s.\n", aside)
	}
	if err := os.WriteFile(path, want, 0o644); err != nil {
		return err
	}
	var back terminalFragment
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &back)
	}
	if err != nil || len(back.Profiles) != len(devices) {
		return fmt.Errorf("%s does not read back as %d profiles: %v", path, len(devices), err)
	}
	fmt.Fprintf(out, "Windows Terminal's menu now lists %s (%s). Terminal reads it only when it starts, and all its windows are one program: close every Terminal window first if one is open. Then open Terminal (Windows key, type terminal, Enter), click the arrow beside + and pick a device; its tab runs lmice open DEVICE terminal.slots. The first tab stays this PC's own shell.\n", strings.Join(names, ", "), path)
	return nil
}
