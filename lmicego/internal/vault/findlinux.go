package vault

// lmice vault find on Linux, as vault.rs did it: every settings file in
// the fleet that sets a key, and with --add those files as the secret's
// targets.

import (
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/platform"
)

// FleetDevices are the fleet's devices a vault find reads, RunOn runs a
// script with sh on one of them (its output, or why it was not reached),
// and CheckoutRoot is the fleet file's checkout_root: fleet_access.rs's
// load_inventory, transport.rs's run_on and fleetfile.rs's checkout_root.
// lmice-go's main sets them; alone, the vault package knows this device.
var (
	FleetDevices = func() []string { return []string{platform.DeviceName("")} }
	RunOn        = func(device, script string, timeout time.Duration) (string, error) {
		if device != platform.DeviceName("") {
			return "", fmt.Errorf("unknown fleet device: %s", device)
		}
		out, _ := exec.Command("sh", "-c", script).CombinedOutput()
		return string(out), nil
	}
	CheckoutRoot = func() string { return "~/Documents/github" }
)

// findScript looks where settings files usually live: apps' own folders on
// every device, and the Windows side of WSL devices. Only paths come back,
// never values.
const findScript = `k="$1"
for f in "$c"/*/.env "$HOME"/.config/*/.env "$HOME"/.config/*/*.env /mnt/c/Users/*/"$w"/*/.env /mnt/c/Users/*/Documents/GitHub/*/.env; do
  [ -f "$f" ] || continue
  case "$f" in *.bak*|*.lmice-new) continue ;; esac
  if grep -q "^$k=" "$f" 2>/dev/null; then
    case "$f" in "$HOME"/*) echo "found=~${f#"$HOME"}" ;; *) echo "found=$f" ;; esac
  fi
done
`

// findOn is the settings files on device that set key.
func findOn(device, key string) ([]string, error) {
	root := CheckoutRoot()
	windows, ok := strings.CutPrefix(root, "~/")
	if !ok {
		windows = "Documents/github"
	}
	script := "set -- '" + key + "'\nc=" + ShellPath(root) + "\nw=" + ShellPath(windows) + "\n" + findScript
	output, err := RunOn(device, script, 60*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", device, err)
	}
	var found []string
	for line := range strings.Lines(output) {
		if path, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "found="); ok {
			found = append(found, path)
		}
	}
	slices.SortStableFunc(found, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return slices.CompactFunc(found, func(a, b string) bool { return strings.ToLower(a) == strings.ToLower(b) }), nil
}

// find is `lmice vault find VAULT/NAME --key KEY [--add]`: every settings
// file in the fleet that sets KEY; with --add they become the secret's
// targets, each approved with the one question.
func (u *use) find(spec, key string, add bool) (string, error) {
	v, name, _, err := linuxSpec(spec)
	if err != nil {
		return "", err
	}
	if !validKey(key) {
		return "", errors.New("the key must look like NAME_OF_SETTING")
	}
	known := ReadMeta(v, name).Targets
	var lines, fresh []string
	for _, device := range FleetDevices() {
		files, err := findOn(device, key)
		if err != nil {
			lines = append(lines, fmt.Sprintf("  %s: not checked (%v)", device, err))
			continue
		}
		for _, file := range files {
			target := device + ":" + file + ":" + key
			if slices.ContainsFunc(known, func(t vaultTarget) bool { return t.Device == device && t.File == file }) {
				lines = append(lines, "  "+target+"  (a target already)")
				continue
			}
			lines = append(lines, "  "+target)
			fresh = append(fresh, target)
		}
	}
	switch {
	case add && len(fresh) > 0:
		if err := u.approved(fmt.Sprintf("Add %d target(s) to %s/%s?", len(fresh), v, name)); err != nil {
			return "", err
		}
		yes := u.opts.Yes
		u.opts.Yes = true
		defer func() { u.opts.Yes = yes }()
		for _, target := range fresh {
			if _, err := u.target(spec, target, "", false); err != nil {
				return "", err
			}
		}
		lines = append(lines, fmt.Sprintf("added %d target(s)", len(fresh)))
	case len(fresh) > 0:
		lines = append(lines, fmt.Sprintf("%d not a target yet; add them with --add", len(fresh)))
	}
	return "Files that set " + key + ":\n" + strings.Join(lines, "\n"), nil
}
