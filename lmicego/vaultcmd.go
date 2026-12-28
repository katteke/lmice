package main

// `lmice vault` on Linux: top-level command table entry, help text, and fleet
// hooks for internal/vault (forwarding to vault_device, device/server lookup
// for add --from and sudo, component lookup for backup_recipient and
// identity.client.rotate, and local data boundary checks).

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/internal/vault"
)

var cmdVault = Command{
	Name:    "vault",
	About:   "Your own secrets vault: logins and tokens for you and for agents (values never in agent output)",
	Details: "Secrets kept encrypted and used without being shown, by people and agents alike. Separate vaults, each with its own key (vault.toml lists them; a new install makes personal, business and work, business named after the fleet when the fleet file has a name); every secret is an age file also encrypted to the fleet backup key. `lmice vault` lists names and metadata, never values.\n\nSubcommands:\n  list [--vault VAULT]              every secret's name and metadata, never values\n  init -n | -y                      a key per vault and vault.toml; tightens modes and binds older secrets\n  add VAULT/NAME [--user U] [--domain SITE]... [--stdin json | --from DEVICE:PATH [--note TEXT]] [--uses LIST]\n  import FILE --from proton|bitwarden|chrome|firefox [--vault VAULT]\n  protect VAULT [--agents-to VAULT] keep a vault's key only encrypted with a passphrase\n  open VAULT                        verify the passphrase and open a protected vault (for the GUI)\n  show VAULT/NAME[:field]           a value, only to a person's terminal\n  reveal VAULT/NAME[:field] [--site HOST]   for the GUI's copy button only\n  code VAULT/NAME                   the current one-time code\n  fill VAULT/NAME --field F --url U | VAULT --list\n  run --env VAR=VAULT/NAME[:field]... -- COMMAND\n  http VAULT/NAME URL [--method M] [--data D] [--auth bearer|basic|header:NAME|query:NAME]\n  sudo VAULT/NAME -d DEVICE [--stdin] -- lmice ARGS\n  uses VAULT/NAME LIST|default      how agents may use a secret (http, fill, code, run, sudo, none, default)\n  agents [VAULT use|ask|never]      whether agents may use a vault\n  policy [VAULT test-keys|keys allow|allow-except-live|ask]\n  ask VAULT/NAME on|off             ask before each use\n  requests                          agents' requests waiting for the owner\n  answer ID CODE allow|hour|deny    answer a request (the GUI's Vault page)\n  remove VAULT/NAME                 moved to .removed/, never deleted\n  target VAULT/NAME DEVICE:FILE[:KEY] [--restart CMD] [--remove]\n  push VAULT/NAME                   write the secret to every target\n  rotate VAULT/NAME                 replace with a new random value and push\n  find VAULT/NAME --key KEY [--add] find settings files setting KEY across the fleet\n  rotate-client CLIENT --key KEY [--service NAME] [--restart CMD]",
	Example: "lmice vault init -y; lmice vault add work/github --user you@example.com --domain github.com; lmice vault http work/github-token https://api.github.com/user; lmice vault uses work/github-token http,run; lmice vault sudo personal/mac-login -d mac -y -- lmice ssh keys-only -d mac -y; lmice vault protect personal -n",
	Changes: true,
	Data:    dataSettings,
	words:   true,
	run: func(opts cli.Options, out io.Writer) error {
		if platform.NativeWindows {
			return vault.Run(opts, os.Stdin, out)
		}
		return vault.RunLinux(opts, os.Stdin, out)
	},
}

func init() {
	vault.KeepsDataHere = vaultHereKeepsData
	vault.RemoteDevice = vaultRemoteDevice
	vault.ForwardOn = vaultForwardOn
	vault.DeviceTarget = vaultDeviceTarget
	vault.BackupRecipientPath = vaultBackupRecipientPath
	vault.IdentityRotateCmd = vaultIdentityRotateCmd
}

// vaultHereKeepsData reports whether this device keeps its data on it
// (data = "local" in data.toml or in the fleet file).
func vaultHereKeepsData() bool {
	if dataMarkedHere() || keepsDataHere() {
		return true
	}
	this := platform.DeviceName("")
	if loaded, err := fleetfile.Load(fleetfile.Dir(), nil); err == nil {
		for _, d := range loaded.File.Device {
			if d.Name == this && d.Data == dataLocal {
				return true
			}
		}
	}
	return false
}

// vaultRemoteDevice returns the fleet's vault device when this device has no
// vault.toml and does not keep its data on it.
func vaultRemoteDevice() string {
	if _, err := os.Stat(vault.ConfigPath()); err == nil {
		return ""
	}
	if vaultHereKeepsData() {
		return ""
	}
	loaded, err := fleetfile.Load(fleetfile.Dir(), nil)
	if err != nil {
		return ""
	}
	device := loaded.File.Fleet.VaultDevice
	if device == "" {
		device = loaded.File.Fleet.ReleaseHost
	}
	if device == "" || device == platform.DeviceName("") {
		return ""
	}
	return device
}

// vaultForwardOn runs `lmice ARGS` on the vault's device over fleet SSH.
func vaultForwardOn(device string, args []string, timeout time.Duration) (bool, string, error) {
	if loaded, err := fleetfile.Load(fleetfile.Dir(), nil); err == nil {
		for _, d := range loaded.File.Device {
			if d.Name == device && d.Data == dataLocal {
				return false, "", fmt.Errorf("the vault is on %s, which keeps its data on it (data = \"local\"): its vault answers only there; nothing was asked", device)
			}
		}
	}
	script := vault.LmiceForwardCommand(args)
	if device != platform.DeviceName("") {
		if err := requireFleetKey(fleetKeyPath()); err != nil {
			return false, "", fmt.Errorf("the vault is on %s, which is not reachable: %v", device, err)
		}
	}
	ok, output, away := newToolsFleet("").run(device, script, timeout)
	if away != nil {
		return false, "", fmt.Errorf("the vault is on %s, which is not reachable: %s", device, away.detail)
	}
	return ok, output, nil
}

// vaultDeviceTarget looks up a fleet device or server for vault add --from
// and vault sudo.
func vaultDeviceTarget(device string) (vault.TargetInfo, error) {
	inv, err := goFleetList("")
	if err != nil {
		this := platform.DeviceName("")
		if device == this {
			return vault.TargetInfo{Found: true, Stays: vaultHereKeepsData(), Known: []string{this}}, nil
		}
		return vault.TargetInfo{}, err
	}
	var known []string
	for _, d := range inv.Devices {
		known = append(known, d.ID)
	}
	slices.Sort(known)
	if d, m, ok := deviceOf(inv, device); ok {
		awayReason := m.Held
		if awayReason == "" {
			awayReason = m.Offline
		}
		return vault.TargetInfo{
			Found:   true,
			Windows: d.Windows || m.Windows,
			Stays:   m.Data == dataLocal,
			Away:    awayReason,
			Known:   known,
		}, nil
	}
	if m, ok := serverOf(inv, device); ok {
		return vault.TargetInfo{
			Found:  true,
			Server: true,
			Stays:  m.Data == dataLocal,
			Known:  known,
		}, nil
	}
	return vault.TargetInfo{Known: known}, nil
}

// vaultBackupRecipientPath reads [bridge] backup_recipient from components/*.toml.
func vaultBackupRecipientPath() string {
	dir := componentsDir()
	if dir == "" {
		return ""
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.toml"))
	slices.Sort(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		doc, err := toml.Parse(string(raw))
		if err != nil {
			continue
		}
		bridge, _ := doc["bridge"].(map[string]any)
		if p, ok := bridge["backup_recipient"].(string); ok && p != "" {
			return p
		}
	}
	return ""
}

// vaultIdentityRotateCmd reads [bridge.capabilities] "identity.client.rotate"
// from components/*.toml, returning the shell invocation.
func vaultIdentityRotateCmd() (string, error) {
	dir := componentsDir()
	if dir != "" {
		files, _ := filepath.Glob(filepath.Join(dir, "*.toml"))
		slices.Sort(files)
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			doc, err := toml.Parse(string(raw))
			if err != nil {
				continue
			}
			bridge, _ := doc["bridge"].(map[string]any)
			cmdName, _ := bridge["command"].(string)
			caps, _ := bridge["capabilities"].(map[string]any)
			if cmdName == "" || caps == nil {
				continue
			}
			words := vault.TOMLStrings(caps["identity.client.rotate"])
			if len(words) == 0 {
				continue
			}
			quoted := make([]string, len(words))
			for i, w := range words {
				quoted[i] = "'" + strings.ReplaceAll(w, "'", "") + "'"
			}
			return fmt.Sprintf("\"$HOME/.local/bin/%s\" %s", cmdName, strings.Join(quoted, " ")), nil
		}
	}
	return "", errors.New("no sign-in service answers identity.client.rotate here (an integration's component says it does; lmice integrations names the ones this lmice knows)")
}
