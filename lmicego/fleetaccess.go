package main

// `lmice fleet add`, plus the fleet inventory, enrollment and SSH-mesh
// operations shared with `lmice fleet join` (fleetjoin.go).
//
// Everything runs over the fleet's own SSH command shapes (fleetlist.go)
// with zero third-party packages; a test replaces fleetAccessRun,
// fleetKeygenRun and fleetKeyscanRun so nothing touches a real host.

import (
	"bytes"
	"context"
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

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

// fleetAddResult is `lmice fleet add -o json`, field for field as the Rust
// lmice wrote it.
type fleetAddResult struct {
	Action     string        `json:"action"`
	ConfigPath string        `json:"config_path"`
	Device     fleetDevice   `json:"device"`
	Change     string        `json:"change"`
	Warning    *string       `json:"warning"`
	Executed   bool          `json:"executed"`
	Success    *bool         `json:"success"`
	Devices    []fleetDevice `json:"devices"`
	AuditIDs   []string      `json:"audit_ids"`
	AuditError *string       `json:"audit_error"`
}

// fleetEnrollmentDeviceResult is one device's enrollment outcome.
type fleetEnrollmentDeviceResult struct {
	ID       string `json:"id"`
	Target   string `json:"target"`
	Executed bool   `json:"executed"`
	Success  *bool  `json:"success"`
	ExitCode *int   `json:"exit_code"`
	Stderr   string `json:"stderr"`
}

// fleetEnrollmentResult is the outcome of enrolling the fleet key.
type fleetEnrollmentResult struct {
	Action      string                        `json:"action"`
	Interactive bool                          `json:"interactive"`
	Devices     []fleetEnrollmentDeviceResult `json:"devices"`
}

// fleetMeshDeviceResult is one device's outcome during mesh reconciliation.
type fleetMeshDeviceResult struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// fleetMeshResult is the outcome of reconciling the fleet SSH mesh.
type fleetMeshResult struct {
	Action      string                  `json:"action"`
	Interactive bool                    `json:"interactive"`
	Executed    bool                    `json:"executed"`
	Devices     []fleetMeshDeviceResult `json:"devices"`
}

// fleetConfigEntry is a fleetDevice with whether it came from the fleet file
// (never written back to this device's own fleet.toml).
type fleetConfigEntry struct {
	fleetDevice
	fromFile bool
}

// Variables replaced in tests so nothing touches real SSH, ssh-keygen or
// ssh-keyscan.
var (
	fleetAccessRun = func(argv []string, stdin io.Reader, timeout time.Duration) (string, string, int, error) {
		return fleetRun(argv, stdin, timeout)
	}
	fleetAccessTerminal = func() bool {
		return cli.Terminal(os.Stdin)
	}
	fleetKeygenRun = func(args []string, stdin []byte) (string, string, int, error) {
		bin := os.Getenv("LINUXMICE_SSH_KEYGEN_BIN")
		if bin == "" {
			bin = "ssh-keygen"
		}
		cmd := exec.Command(bin, args...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
				err = nil
			} else {
				code = -1
			}
		}
		return stdout.String(), stderr.String(), code, err
	}
	fleetKeyscanRun = func(host string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "ssh-keyscan", "-T", "5", "--", host)
		cmd.Stderr = nil
		return cmd.Output()
	}
)

// readerTarget reports whether target logs in as the site's read-only account.
func readerTarget(target string) bool {
	return strings.HasPrefix(target, readerAccount+"@")
}

// sshHost returns the host portion of user@host (or target itself).
func sshHost(target string) string {
	if i := strings.LastIndex(target, "@"); i >= 0 {
		return target[i+1:]
	}
	return target
}

// fleetKeyDisplay returns the fleet private key path with HOME shortened to ~.
func fleetKeyDisplay() string {
	path := fleetKeyPath()
	home := fleetHome()
	if home != "" && strings.HasPrefix(path, home) {
		return "~" + path[len(home):]
	}
	return path
}

func publicKeyPath(privateKey string) string {
	return privateKey + ".pub"
}

func authorizedKeysPath() (string, error) {
	if path := os.Getenv("LINUXMICE_AUTHORIZED_KEYS"); path != "" {
		return path, nil
	}
	home := fleetHome()
	if home == "" {
		return "", errors.New("HOME is not set")
	}
	return filepath.Join(home, ".ssh", "authorized_keys"), nil
}

// publicKeyParts checks that publicKey is a single-line ssh-ed25519 key and
// returns its algorithm and base64 key material.
func publicKeyParts(publicKey string) (algo, material string, ok bool) {
	if strings.ContainsAny(publicKey, "\r\n") {
		return "", "", false
	}
	for _, r := range publicKey {
		if r < 0x20 || r == 0x7f {
			return "", "", false
		}
	}
	fields := strings.Fields(publicKey)
	if len(fields) < 2 {
		return "", "", false
	}
	algo, material = fields[0], fields[1]
	if algo != "ssh-ed25519" || material == "" {
		return "", "", false
	}
	for _, r := range material {
		if !(r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("+/=", r))) {
			return "", "", false
		}
	}
	return algo, material, true
}

func validPublicKey(publicKey string) bool {
	_, _, ok := publicKeyParts(publicKey)
	return ok
}

// letsIn reports whether authorizedKeys already contains publicKey (matched by
// its key material so lines with options or another comment count).
func letsIn(authorizedKeys, publicKey string) bool {
	_, material, ok := publicKeyParts(strings.TrimSpace(publicKey))
	if !ok {
		return false
	}
	for _, line := range strings.Split(authorizedKeys, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if slices.Contains(strings.Fields(trimmed), material) {
			return true
		}
	}
	return false
}

// ownKeyAuthorized reports whether this device's authorized_keys lets its own
// fleet key in.
func ownKeyAuthorized(keyPath string) bool {
	pub, err := os.ReadFile(publicKeyPath(keyPath))
	if err != nil {
		return false
	}
	akPath, err := authorizedKeysPath()
	if err != nil {
		return false
	}
	ak, err := os.ReadFile(akPath)
	if err != nil {
		return false
	}
	return letsIn(string(ak), string(pub))
}

// controllerOnly returns this device's name when it is in the fleet list
// (non-Windows) without authorizing its own fleet key locally (a fresh
// install's join never touches this device's authorized_keys).
func controllerOnly(entries []fleetConfigEntry, keyPath, this string) string {
	for _, e := range entries {
		if e.ID == this && !e.Windows {
			if !ownKeyAuthorized(keyPath) {
				return this
			}
			return ""
		}
	}
	return ""
}

// managedHostIsPinned reports whether known_hosts beside keyPath pins deviceID.
func managedHostIsPinned(keyPath, deviceID string) bool {
	raw, err := os.ReadFile(fleetKnownHosts(keyPath))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == deviceID {
			return true
		}
	}
	return false
}

// fleetAccessLoadEntries reads fleet.toml plus any [[device]] entries from the
// fleet file (marked fromFile = true so they are never written back to
// fleet.toml), resolving viaTarget references.
func fleetAccessLoadEntries(configPath, this string, includeFleetFile bool) ([]fleetConfigEntry, error) {
	own, err := readOwnList(configPath, this)
	if err != nil {
		return nil, err
	}
	entries := make([]fleetConfigEntry, 0, len(own))
	for _, d := range own {
		entries = append(entries, fleetConfigEntry{fleetDevice: d})
	}
	if includeFleetFile {
		described := fleetFileDevices(listFleetFile())
		for _, f := range described {
			if f.SSH == "" || !validDeviceID(f.Name) || !validTarget(f.SSH) {
				continue
			}
			kept := entries[:0]
			for _, e := range entries {
				if e.ID != f.Name {
					kept = append(kept, e)
				}
			}
			entries = append(kept, fleetConfigEntry{
				fleetDevice: fleetDevice{
					ID:      f.Name,
					Target:  f.SSH,
					Via:     f.Via,
					Windows: f.OS == "windows",
				},
				fromFile: true,
			})
		}
	}
	if err := resolveViaTargets(entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func resolveViaTargets(entries []fleetConfigEntry) error {
	targets := make(map[string]string, len(entries))
	for _, e := range entries {
		targets[e.ID] = e.Target
	}
	for i := range entries {
		if entries[i].Via == "" {
			entries[i].viaTarget = ""
			continue
		}
		if entries[i].Via == entries[i].ID {
			return fmt.Errorf("fleet device %s cannot be reached through itself", entries[i].ID)
		}
		t, ok := targets[entries[i].Via]
		if !ok {
			return fmt.Errorf("fleet device %s goes via unknown device %s", entries[i].ID, entries[i].Via)
		}
		entries[i].viaTarget = t
	}
	return nil
}

func entriesToDevices(entries []fleetConfigEntry) []fleetDevice {
	out := make([]fleetDevice, len(entries))
	for i, e := range entries {
		out[i] = e.fleetDevice
	}
	return out
}

// formatFleetConfigTOML renders fleet.toml (schema_version = 1 and [[devices]]
// tables) with windows written only when true and via written only when set.
func formatFleetConfigTOML(devices []fleetDevice) string {
	var b strings.Builder
	fmt.Fprintf(&b, "schema_version = %d\n", fleetListSchema)
	for _, d := range devices {
		b.WriteString("\n[[devices]]\n")
		fmt.Fprintf(&b, "id = %q\n", d.ID)
		fmt.Fprintf(&b, "target = %q\n", d.Target)
		if d.Via != "" {
			fmt.Fprintf(&b, "via = %q\n", d.Via)
		}
		if d.Windows {
			b.WriteString("windows = true\n")
		}
	}
	return b.String()
}

// ownDevicesOnly strips devices that came from the fleet file so they are
// never written back into this device's own fleet.toml.
func ownDevicesOnly(entries []fleetConfigEntry) []fleetDevice {
	var own []fleetDevice
	for _, e := range entries {
		if !e.fromFile {
			own = append(own, e.fleetDevice)
		}
	}
	return own
}

// writeFleetPrivateFile atomically writes an owner-only (0600) file, creating
// a missing parent directory with mode 0700.
func writeFleetPrivateFile(path string, contents []byte) error {
	parent := filepath.Dir(path)
	info, statErr := os.Stat(parent)
	parentExisted := statErr == nil && info.IsDir()
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create configuration directory %s: %w", parent, err)
	}
	if !parentExisted && runtime.GOOS != "windows" {
		if err := os.Chmod(parent, 0o700); err != nil {
			return fmt.Errorf("set permissions on %s: %w", parent, err)
		}
	}
	tmp := filepath.Join(parent, fmt.Sprintf(".%s.tmp-%d-%d", filepath.Base(path), os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write temporary fleet config %s: %w", tmp, err)
	}
	if _, err := f.Write(contents); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install fleet config %s: %w", path, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("set permissions on %s: %w", path, err)
		}
	}
	return nil
}

// writeFleetConfig writes this device's fleet.toml, settling fresh module
// defaults first when this is the device's very first fleet.toml.
func writeFleetConfig(path string, entries []fleetConfigEntry) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := settleModules(); err != nil {
			return err
		}
	}
	text := formatFleetConfigTOML(ownDevicesOnly(entries))
	return writeFleetPrivateFile(path, []byte(text))
}

// ensureFleetKey makes sure the Ed25519 fleet keypair exists at path (0600).
// Returns true if a new keypair was generated.
func ensureFleetKey(path string) (bool, error) {
	pub := publicKeyPath(path)
	privInfo, privErr := os.Stat(path)
	pubInfo, pubErr := os.Stat(pub)
	if privErr == nil && privInfo.Mode().IsRegular() && pubErr == nil && pubInfo.Mode().IsRegular() {
		if runtime.GOOS != "windows" {
			if err := os.Chmod(path, 0o600); err != nil {
				return false, fmt.Errorf("set permissions on %s: %w", path, err)
			}
		}
		return false, nil
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return false, fmt.Errorf("create fleet key directory %s: %w", parent, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(parent, 0o700); err != nil {
			return false, fmt.Errorf("set permissions on %s: %w", parent, err)
		}
	}
	if privErr == nil || pubErr == nil {
		return false, fmt.Errorf("incomplete fleet keypair at %s; remove or repair it explicitly", path)
	}
	hostname := os.Getenv("HOSTNAME")
	if hostname == "" {
		hostname = "device"
	}
	_, _, code, err := fleetKeygenRun([]string{"-q", "-t", "ed25519", "-N", "", "-C", "linuxmice-fleet@" + hostname, "-f", path}, nil)
	if err != nil {
		return false, fmt.Errorf("start ssh-keygen: %w", err)
	}
	privInfo, privErr = os.Stat(path)
	pubInfo, pubErr = os.Stat(pub)
	if code != 0 || privErr != nil || !privInfo.Mode().IsRegular() || pubErr != nil || !pubInfo.Mode().IsRegular() {
		return false, errors.New("ssh-keygen did not create a complete fleet keypair")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return false, fmt.Errorf("set permissions on %s: %w", path, err)
		}
	}
	return true, nil
}

// parseDeviceSpecs parses ID or ID=TARGET specifications with strict validation.
func parseDeviceSpecs(specs []string) ([]fleetDevice, error) {
	if len(specs) == 0 {
		return nil, errors.New("fleet init requires at least one --device ID or --device ID=TARGET")
	}
	seenIDs := map[string]bool{}
	seenTargets := map[string]bool{}
	devices := make([]fleetDevice, 0, len(specs))
	for _, spec := range specs {
		id, target, hasEq := strings.Cut(spec, "=")
		if !hasEq {
			id, target = spec, spec
		}
		if !validDeviceID(id) {
			return nil, fmt.Errorf("invalid fleet device id: %q", id)
		}
		if !validTarget(target) {
			return nil, fmt.Errorf("invalid SSH target: %q", target)
		}
		if seenIDs[id] {
			return nil, fmt.Errorf("duplicate fleet device id: %s", id)
		}
		if seenTargets[target] {
			return nil, fmt.Errorf("duplicate fleet SSH target: %s", target)
		}
		seenIDs[id] = true
		seenTargets[target] = true
		devices = append(devices, fleetDevice{ID: id, Target: target})
	}
	return devices, nil
}

// firstFleet builds the initial fleet.toml for a fresh install's first join:
// this device (so health --fleet and other views still include it) plus the
// joining device.
func firstFleet(spec, this string) ([]fleetConfigEntry, error) {
	joined, err := parseDeviceSpecs([]string{spec})
	if err != nil {
		return nil, err
	}
	var entries []fleetConfigEntry
	self := thisDeviceEntry(this)
	replaced := false
	for _, j := range joined {
		if j.ID == self.ID {
			replaced = true
			break
		}
	}
	if !replaced {
		entries = append(entries, fleetConfigEntry{fleetDevice: self})
	}
	for _, j := range joined {
		entries = append(entries, fleetConfigEntry{fleetDevice: j})
	}
	return entries, nil
}

// detectWindows probes a newly added device to tell whether it is plain Windows
// (PowerShell over OpenSSH) vs a Unix shell.
func detectWindows(keyPath string, d fleetDevice) bool {
	if keyPath == "" {
		return false
	}
	first := fleetSSHForms(keyPath, d)["first_contact"]
	stdout, _, code, err := fleetAccessRun(append(append([]string{}, first...), "uname -s"), nil, 20*time.Second)
	if err == nil && code == 0 && len(stdout) > 0 {
		return false
	}
	remote := powershellArgv()
	input := powershellStdin(powershellPrelude + "[Environment]::OSVersion.Platform")
	stdout, _, _, err = fleetAccessRun(append(append([]string{}, first...), remote...), strings.NewReader(input), 20*time.Second)
	return err == nil && strings.Contains(stdout, "Win32NT")
}

// addFleetDeviceVia adds or updates one device in fleet.toml (without writing
// when execute is false).
func addFleetDeviceVia(configOverride, spec, via string, execute bool) (fleetAddResult, error) {
	configPath := fleetConfigPath(configOverride)
	id, target, hasEq := strings.Cut(spec, "=")
	if !hasEq {
		return fleetAddResult{}, errors.New("fleet add requires ID=SSH_TARGET")
	}
	if !validDeviceID(id) {
		return fleetAddResult{}, fmt.Errorf("invalid fleet device id: %q", id)
	}
	if !validTarget(target) {
		return fleetAddResult{}, fmt.Errorf("invalid SSH target: %q", target)
	}
	this := platform.DeviceName("")
	entries, err := fleetAccessLoadEntries(configPath, this, true)
	if err != nil {
		return fleetAddResult{}, err
	}
	viaTarget := ""
	if via != "" {
		found := false
		for _, e := range entries {
			if e.ID == via && e.ID != id {
				viaTarget = e.Target
				found = true
				break
			}
		}
		if !found {
			return fleetAddResult{}, fmt.Errorf("--via %s: not another device in the fleet", via)
		}
	}
	dev := fleetDevice{
		ID:        id,
		Target:    target,
		Via:       via,
		viaTarget: viaTarget,
	}
	if execute {
		dev.Windows = detectWindows(fleetKeyPath(), dev)
	}
	for _, e := range entries {
		if e.ID != id && e.Target == target {
			return fleetAddResult{}, fmt.Errorf("SSH target is already assigned to another fleet device: %s", target)
		}
	}
	change := "added"
	foundIdx := -1
	for i := range entries {
		if entries[i].ID == id {
			foundIdx = i
			break
		}
	}
	if foundIdx >= 0 {
		ex := entries[foundIdx]
		if ex.Target == target && ex.Via == dev.Via && ex.Windows == dev.Windows {
			change = "unchanged"
		} else {
			entries[foundIdx] = fleetConfigEntry{fleetDevice: dev, fromFile: false}
			change = "updated"
		}
	} else {
		entries = append(entries, fleetConfigEntry{fleetDevice: dev, fromFile: false})
	}
	var warning *string
	if change == "updated" {
		w := "target updated; mesh will verify the existing host-key pin and fail closed for a replacement device; enroll replacements under a new device id"
		warning = &w
	}
	if execute && change != "unchanged" {
		if err := writeFleetConfig(configPath, entries); err != nil {
			return fleetAddResult{}, err
		}
	}
	var success *bool
	if execute {
		t := true
		success = &t
	}
	return fleetAddResult{
		Action:     "fleet.add",
		ConfigPath: configPath,
		Device:     dev,
		Change:     change,
		Warning:    warning,
		Executed:   execute,
		Success:    success,
		Devices:    entriesToDevices(entries),
		AuditIDs:   []string{},
	}, nil
}

// addJoiningDevice adds a device for `fleet join`: starts fleet.toml when
// absent (keeping this device in it) and ensures the fleet keypair exists.
func addJoiningDevice(configOverride, spec, via string) (fleetAddResult, error) {
	configPath := fleetConfigPath(configOverride)
	var result fleetAddResult
	var err error
	if _, statErr := os.Stat(configPath); statErr == nil {
		result, err = addFleetDeviceVia(configOverride, spec, via, true)
		if err != nil {
			return fleetAddResult{}, err
		}
	} else {
		this := platform.DeviceName("")
		entries, ferr := firstFleet(spec, this)
		if ferr != nil {
			return fleetAddResult{}, ferr
		}
		if err := writeFleetConfig(configPath, entries); err != nil {
			return fleetAddResult{}, err
		}
		t := true
		devices := entriesToDevices(entries)
		result = fleetAddResult{
			Action:     "fleet.add",
			ConfigPath: configPath,
			Device:     devices[len(devices)-1],
			Change:     "created",
			Executed:   true,
			Success:    &t,
			Devices:    devices,
			AuditIDs:   []string{},
		}
	}
	if _, err := ensureFleetKey(fleetKeyPath()); err != nil {
		return fleetAddResult{}, err
	}
	return result, nil
}

// textFleetAdd formats fleetAddResult as plain text, matching Rust's
// presentation::fleet::text_fleet_add.
func textFleetAdd(result fleetAddResult) string {
	state := "failed"
	switch {
	case !result.Executed:
		state = "planned"
	case result.Success != nil && *result.Success:
		state = "applied"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Fleet device %s: %s=%s (%s)\nConfig: %s\nDevices: %d",
		state,
		result.Device.ID,
		result.Device.Target,
		result.Change,
		result.ConfigPath,
		len(result.Devices),
	)
	if result.Warning != nil && *result.Warning != "" {
		b.WriteString("\nWarning: ")
		b.WriteString(*result.Warning)
	}
	if result.AuditError != nil && *result.AuditError != "" {
		b.WriteString("\nAudit error: ")
		b.WriteString(*result.AuditError)
	}
	return b.String()
}

// runFleetAdd is `lmice fleet add ID=SSH_TARGET [--config PATH] [-y|-n] [-o json]`.
func runFleetAdd(opts cli.Options, words []string, out io.Writer) error {
	usage := "lmice fleet add ID=SSH_TARGET [--config PATH] [-y|-n] [-o json]"
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice fleet add takes ID=SSH_TARGET directly (no -d or --fleet): " + usage)
	}
	if len(words) != 1 || strings.HasPrefix(words[0], "-") {
		return cli.UsageError("give one ID=SSH_TARGET: " + usage)
	}
	spec := words[0]
	question := fmt.Sprintf("Add or update %s in the fleet inventory?", spec)
	approval := cli.Approve(opts, question)
	result, err := addFleetDeviceVia(opts.Config, spec, "", false)
	if err != nil {
		return err
	}
	if approval != nil {
		if err := emitFleetAdd(opts, out, result); err != nil {
			return err
		}
		if errors.Is(approval, cli.ErrPlanned) {
			return nil
		}
		return cli.Answered{Err: approval}
	}
	details := func(phase string) map[string]string {
		return map[string]string{
			"phase":        phase,
			"change":       result.Change,
			"device_count": fmt.Sprint(len(result.Devices)),
		}
	}
	logPath := changes.Path()
	started, err := changes.AppendPlanned(logPath, "fleet.add", result.Device.ID, details("started"), time.Now())
	if err != nil {
		return fmt.Errorf("record fleet add start: %w", err)
	}
	applied, applyErr := addFleetDeviceVia(opts.Config, spec, "", true)
	if applyErr != nil {
		f := false
		result.Executed = true
		result.Success = &f
	} else {
		result = applied
	}
	result.AuditIDs = []string{started}
	completed, recErr := changes.AppendOutcome(logPath, "fleet.add", result.Device.ID, details("completed"), applyErr, time.Now())
	if recErr != nil {
		msg := recErr.Error()
		result.AuditError = &msg
		_ = emitFleetAdd(opts, out, result)
		return cli.Answered{Err: fmt.Errorf("record fleet add outcome: %w", errors.Join(applyErr, recErr))}
	}
	result.AuditIDs = append(result.AuditIDs, completed)
	if applyErr != nil {
		_ = emitFleetAdd(opts, out, result)
		return cli.Answered{Err: fmt.Errorf("apply fleet inventory addition: %w", applyErr)}
	}
	return emitFleetAdd(opts, out, result)
}

func emitFleetAdd(opts cli.Options, out io.Writer, result fleetAddResult) error {
	if opts.JSON {
		return cli.WriteJSON(out, result)
	}
	_, err := fmt.Fprintln(out, textFleetAdd(result))
	return err
}

// joinForm selects the fleetSSHForms entry for enrollment.
func joinForm(interactive, asks bool) string {
	switch {
	case asks:
		return "join_asking"
	case interactive:
		return "join_password"
	default:
		return "join"
	}
}

// firstContactLine turns `ssh-keygen -lf -` output into the one-line
// fingerprint notice printed before an unattended accept-new connection.
func firstContactLine(host, listed string) string {
	var keys []string
	for _, line := range strings.Split(listed, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if !strings.HasPrefix(fields[1], "SHA256:") {
			continue
		}
		kind := strings.Trim(fields[len(fields)-1], "()")
		keys = append(keys, kind+" "+fields[1])
	}
	if len(keys) == 0 {
		return ""
	}
	return fmt.Sprintf("first contact with %s: its host key is %s; taken without asking (no terminal to ask in). Compare it with the device's own: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub there",
		host, strings.Join(keys, ", "))
}

// firstContactNote scans host's SSH key when it is not yet in the user's
// known_hosts.
func firstContactNote(target string) string {
	host := sshHost(target)
	if host == "" || strings.HasPrefix(host, "-") {
		return ""
	}
	out, _, code, err := fleetKeygenRun([]string{"-F", host}, nil)
	if err == nil && code == 0 && len(out) > 0 {
		return ""
	}
	scanned, err := fleetKeyscanRun(host)
	if err != nil || len(scanned) == 0 {
		return ""
	}
	listed, _, _, err := fleetKeygenRun([]string{"-l", "-f", "-"}, scanned)
	if err != nil {
		return ""
	}
	return firstContactLine(host, listed)
}

// awayForChange reports why a change step must leave a device alone: any
// running hold, else Tailscale saying it is offline.
func awayForChange(id, target string, peers map[string]string) string {
	if why := heldNow(id); why != "" {
		return why
	}
	return peers[sshHost(target)]
}

const (
	// keyMissing opens an `if` when $key is not in authorized_keys yet,
	// judged by its key material so narrowed lines (from="...") count.
	keyMissingShell = `m=$(printf '%s' "$key" | awk '{ print $2 }'); if ! awk -v m="$m" '!/^[[:space:]]*#/ { for (i = 1; i <= NF; i++) if ($i == m) f = 1 } END { exit !f }' "$HOME/.ssh/authorized_keys"; then`
	// recordKey records every key lmice added for `lmice uninstall`.
	recordKeyShell = ` a="$HOME/.local/state/linuxmice/added.txt"; mkdir -p "${a%/*}"; grep -qxF -- "key $key" "$a" 2>/dev/null || printf 'key %s\n' "$key" >> "$a";`
	// remoteHostKeyCommand reads only the device's Ed25519 host key.
	remoteHostKeyCommand = `awk 'NR == 1 { print $1 " " $2 }' /etc/ssh/ssh_host_ed25519_key.pub`
	// remoteKeyGenerationCommand ensures the device's fleet keypair and prints
	// its public key followed by its Ed25519 host key.
	remoteKeyGenerationCommand = `set -eu; umask 077; state_home=${XDG_STATE_HOME:-$HOME/.local/state}; key="$state_home/linuxmice/fleet/id_ed25519"; host_key=/etc/ssh/ssh_host_ed25519_key.pub; mkdir -p "$(dirname "$key")"; if [ ! -f "$key" ]; then ssh-keygen -q -t ed25519 -N '' -C "linuxmice-fleet@$(hostname)" -f "$key"; fi; chmod 600 "$key"; test -r "$host_key"; cat "$key.pub"; awk 'NR == 1 { print $1 " " $2 }' "$host_key"`
)

func enrollmentCommand(publicKey string) string {
	return fmt.Sprintf(
		`umask 077; mkdir -p "$HOME/.ssh"; touch "$HOME/.ssh/authorized_keys"; chmod 700 "$HOME/.ssh"; chmod 600 "$HOME/.ssh/authorized_keys"; key=%s; %s if [ -s "$HOME/.ssh/authorized_keys" ] && [ "$(tail -c 1 "$HOME/.ssh/authorized_keys" | wc -l)" -eq 0 ]; then printf '\n' >> "$HOME/.ssh/authorized_keys"; fi; printf '%%s\n' "$key" >> "$HOME/.ssh/authorized_keys";%s fi`,
		shellQuote(publicKey),
		keyMissingShell,
		recordKeyShell,
	)
}

func windowsAuthorizeCommand(keys []string) ([]string, string) {
	var quoted []string
	for _, k := range keys {
		if validPublicKey(strings.TrimSpace(k)) {
			quoted = append(quoted, psQuoted(strings.TrimSpace(k)))
		}
	}
	script := fmt.Sprintf(
		"$ErrorActionPreference = 'Stop'\n$f = Join-Path $env:ProgramData 'ssh\\administrators_authorized_keys'\n$a = Join-Path $env:ProgramData 'LinuxMice\\added.txt'\nforeach ($k in @(%s)) { if (-not (Test-Path $f) -or -not (Select-String -Path $f -SimpleMatch $k -Quiet)) { Add-Content -Path $f -Value $k; New-Item -ItemType Directory -Force (Split-Path $a) | Out-Null; if (@(Get-Content $a -ErrorAction SilentlyContinue) -notcontains \"key $k\") { Add-Content -Path $a -Value \"key $k\" } } }\nicacls $f /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null",
		strings.Join(quoted, ", "),
	)
	return powershellArgv(), powershellStdin(powershellPrelude + script)
}

func remoteMeshInstallCommand(publicKeys, knownHosts []string, configText, modulesText string) string {
	var b strings.Builder
	fmt.Fprintf(&b,
		`set -eu; umask 077; config_home=${XDG_CONFIG_HOME:-$HOME/.config}; state_home=${XDG_STATE_HOME:-$HOME/.local/state}; fleet_config="$config_home/linuxmice/fleet.toml"; modules_config="$HOME/.config/linuxmice/modules.toml"; fleet_state="$state_home/linuxmice/fleet"; mkdir -p "$HOME/.ssh" "$(dirname "$fleet_config")" "$fleet_state"; touch "$HOME/.ssh/authorized_keys"; chmod 700 "$HOME/.ssh" "$(dirname "$fleet_config")" "$fleet_state"; chmod 600 "$HOME/.ssh/authorized_keys"; if [ ! -e "$fleet_config" ] && [ ! -e "$modules_config" ]; then mkdir -p "$(dirname "$modules_config")"; printf '%%s' %s > "$modules_config"; fi; if [ -f "$fleet_config" ]; then cp -p "$fleet_config" "$fleet_config.previous"; fi; printf '%%s' %s > "$fleet_config"; chmod 600 "$fleet_config";`,
		shellQuote(modulesText),
		shellQuote(configText),
	)
	for _, pk := range publicKeys {
		fmt.Fprintf(&b,
			` key=%s; %s if [ -s "$HOME/.ssh/authorized_keys" ] && [ "$(tail -c 1 "$HOME/.ssh/authorized_keys" | wc -l)" -eq 0 ]; then printf '\n' >> "$HOME/.ssh/authorized_keys"; fi; printf '%%s\n' "$key" >> "$HOME/.ssh/authorized_keys";%s fi;`,
			shellQuote(pk),
			keyMissingShell,
			recordKeyShell,
		)
	}
	b.WriteString(` : > "$fleet_state/known_hosts";`)
	for _, kh := range knownHosts {
		fmt.Fprintf(&b, ` printf '%%s\n' %s >> "$fleet_state/known_hosts";`, shellQuote(kh))
	}
	b.WriteString(` chmod 600 "$fleet_state/known_hosts";`)
	return b.String()
}

func selectFleetEntries(entries []fleetConfigEntry, id string) ([]fleetConfigEntry, error) {
	if id == "" || id == "all" {
		return entries, nil
	}
	for _, e := range entries {
		if e.ID == id {
			return []fleetConfigEntry{e}, nil
		}
	}
	return nil, fmt.Errorf("unknown fleet device: %s", id)
}

func enrollFleetExcept(configOverride, device string, interactive, execute bool, except string) (fleetEnrollmentResult, error) {
	configPath := fleetConfigPath(configOverride)
	keyPath := fleetKeyPath()
	if err := requireFleetKey(keyPath); err != nil {
		return fleetEnrollmentResult{}, err
	}
	pubPath := publicKeyPath(keyPath)
	rawPub, err := os.ReadFile(pubPath)
	if err != nil {
		return fleetEnrollmentResult{}, fmt.Errorf("read fleet public key %s: %w", pubPath, err)
	}
	pubKey := strings.TrimSpace(string(rawPub))
	if !validPublicKey(pubKey) {
		return fleetEnrollmentResult{}, fmt.Errorf("fleet public key is not a valid Ed25519 key: %s", pubPath)
	}
	entries, err := fleetAccessLoadEntries(configPath, platform.DeviceName(""), true)
	if err != nil {
		return fleetEnrollmentResult{}, err
	}
	selected, err := selectFleetEntries(entries, device)
	if err != nil {
		return fleetEnrollmentResult{}, err
	}
	peers := tailnetOffline()
	results := make([]fleetEnrollmentDeviceResult, 0, len(selected))
	for _, target := range selected {
		if except != "" && target.ID == except {
			continue
		}
		leftAlone := ""
		if execute {
			leftAlone = awayForChange(target.ID, target.Target, peers)
		}
		if !execute || leftAlone != "" {
			results = append(results, fleetEnrollmentDeviceResult{
				ID:       target.ID,
				Target:   target.Target,
				Executed: false,
				Stderr:   leftAlone,
			})
			continue
		}
		var remote []string
		var stdin io.Reader
		switch {
		case target.Windows:
			var input string
			remote, input = windowsAuthorizeCommand([]string{pubKey})
			stdin = strings.NewReader(input)
		case readerTarget(target.Target):
			remote = []string{"lmice-read version"}
		default:
			remote = []string{enrollmentCommand(pubKey)}
		}
		asks := interactive && fleetAccessTerminal()
		if !asks && target.Via == "" && os.Getenv("LINUXMICE_SSH_BIN") == "" {
			if line := firstContactNote(target.Target); line != "" {
				fmt.Fprintln(os.Stderr, line)
			}
		}
		sshArgv := fleetSSHForms(keyPath, target.fleetDevice)[joinForm(interactive, asks)]
		_, stderr, code, runErr := fleetAccessRun(append(append([]string{}, sshArgv...), remote...), stdin, 0)
		if runErr != nil && code < 0 {
			return fleetEnrollmentResult{}, fmt.Errorf("start SSH enrollment for %s: %w", target.ID, runErr)
		}
		ok := runErr == nil && code == 0
		var exitCode *int
		if code >= 0 {
			c := code
			exitCode = &c
		}
		results = append(results, fleetEnrollmentDeviceResult{
			ID:       target.ID,
			Target:   target.Target,
			Executed: true,
			Success:  &ok,
			ExitCode: exitCode,
			Stderr:   strings.TrimSpace(stderr),
		})
	}
	return fleetEnrollmentResult{
		Action:      "fleet.enroll",
		Interactive: interactive,
		Devices:     results,
	}, nil
}

func meshSSHArgv(keyPath string, d fleetDevice) []string {
	if managedHostIsPinned(keyPath, d.ID) {
		return fleetSSH(keyPath, d)
	}
	return fleetSSHForms(keyPath, d)["unpinned"]
}

func thisDeviceInMesh(d fleetDevice) fleetMeshDeviceResult {
	return fleetMeshDeviceResult{
		ID:     d.ID,
		Target: d.Target,
		State:  "this-device",
		Detail: "this device: it reaches the others with its own key; they do not log in to it",
	}
}

func meshFailure(entries []fleetConfigEntry, failedID, detail string, interactive bool) fleetMeshResult {
	devices := make([]fleetMeshDeviceResult, 0, len(entries))
	for _, e := range entries {
		if e.ID == failedID {
			devices = append(devices, fleetMeshDeviceResult{
				ID:     e.ID,
				Target: e.Target,
				State:  "failed",
				Detail: detail,
			})
		} else {
			devices = append(devices, fleetMeshDeviceResult{
				ID:     e.ID,
				Target: e.Target,
				State:  "not-applied",
				Detail: "mesh reconciliation stopped before installation",
			})
		}
	}
	return fleetMeshResult{
		Action:      "fleet.mesh",
		Interactive: interactive,
		Executed:    true,
		Devices:     devices,
	}
}

// localDataDevices returns the set of device IDs whose data stays on them
// (this device's own data.toml mark plus any [[device]] with data = "local"
// in the fleet file).
func localDataDevices(this string) map[string]bool {
	local := map[string]bool{}
	if dataMarkedHere() || os.Getenv(linkVar) != "" {
		if this != "" {
			local[this] = true
		}
	}
	for _, d := range fleetFileDevices(listFleetFile()) {
		if d.Data == dataLocal {
			local[d.Name] = true
		}
	}
	return local
}

// fleetFileMarksLocal reports whether the fleet file marks device data = "local".
func fleetFileMarksLocal(device string) bool {
	for _, d := range fleetFileDevices(listFleetFile()) {
		if d.Name == device && d.Data == dataLocal {
			return true
		}
	}
	return false
}

// meshReachableFleet reconciles the SSH mesh among every reachable device,
// skipping held, offline or unreachable devices and giving data = "local"
// devices no fleet key and no other device's keys.
func meshReachableFleet(configOverride string) (fleetMeshResult, error) {
	return meshFleetWith(configOverride, false, true, true)
}

func meshFleetWith(configOverride string, interactive, execute, skipUnreachable bool) (fleetMeshResult, error) {
	configPath := fleetConfigPath(configOverride)
	keyPath := fleetKeyPath()
	if err := requireFleetKey(keyPath); err != nil {
		return fleetMeshResult{}, err
	}
	this := platform.DeviceName("")
	entries, err := fleetAccessLoadEntries(configPath, this, true)
	if err != nil {
		return fleetMeshResult{}, err
	}
	controller := controllerOnly(entries, keyPath, this)
	isController := func(id string) bool { return controller != "" && controller == id }
	if !execute {
		devices := make([]fleetMeshDeviceResult, 0, len(entries))
		for _, e := range entries {
			if isController(e.ID) {
				devices = append(devices, thisDeviceInMesh(e.fleetDevice))
			} else {
				devices = append(devices, fleetMeshDeviceResult{
					ID:     e.ID,
					Target: e.Target,
					State:  "planned",
					Detail: "would generate a device key and reconcile the public-key roster",
				})
			}
		}
		return fleetMeshResult{Action: "fleet.mesh", Interactive: interactive, Executed: false, Devices: devices}, nil
	}
	bootstrap, err := enrollFleetExcept(configOverride, "all", interactive, true, controller)
	if err != nil {
		return fleetMeshResult{}, err
	}
	leftOut := map[string]string{}
	for _, d := range bootstrap.Devices {
		succeeded := d.Success != nil && *d.Success
		if !d.Executed || (skipUnreachable && !succeeded) {
			if d.Executed {
				leftOut[d.ID] = "unreachable"
			} else {
				leftOut[d.ID] = d.Stderr
			}
		}
	}
	for _, d := range bootstrap.Devices {
		succeeded := d.Success != nil && *d.Success
		if !succeeded {
			if _, skipped := leftOut[d.ID]; !skipped {
				devices := make([]fleetMeshDeviceResult, 0, len(bootstrap.Devices))
				for _, bd := range bootstrap.Devices {
					ok := bd.Success != nil && *bd.Success
					state, detail := "failed", bd.Stderr
					if ok {
						state = "bootstrap-ready"
					}
					if detail == "" {
						detail = "initial controller key installed"
					}
					devices = append(devices, fleetMeshDeviceResult{ID: bd.ID, Target: bd.Target, State: state, Detail: detail})
				}
				return fleetMeshResult{Action: "fleet.mesh", Interactive: interactive, Executed: true, Devices: devices}, nil
			}
		}
	}
	prevKnownRaw, _ := os.ReadFile(fleetKnownHosts(keyPath))
	prevKnown := string(prevKnownRaw)
	localStays := localDataDevices(this)

	var publicKeys []string
	var knownHosts []string
	for _, e := range entries {
		_, skipped := leftOut[e.ID]
		if skipped || isController(e.ID) {
			for _, line := range strings.Split(prevKnown, "\n") {
				if fields := strings.Fields(line); len(fields) > 0 && fields[0] == e.ID {
					knownHosts = append(knownHosts, line)
					break
				}
			}
			continue
		}
		if e.Windows {
			remote := powershellArgv()
			input := powershellStdin(powershellPrelude + "Get-Content (Join-Path $env:ProgramData 'ssh\\ssh_host_ed25519_key.pub')")
			stdout, stderr, _, runErr := fleetAccessRun(append(append([]string{}, meshSSHArgv(keyPath, e.fleetDevice)...), remote...), strings.NewReader(input), 0)
			if runErr != nil {
				return fleetMeshResult{}, fmt.Errorf("read the host key of %s: %w", e.ID, runErr)
			}
			algo, material, found := "", "", false
			for _, line := range strings.Split(stdout, "\n") {
				if a, m, ok := publicKeyParts(strings.TrimSpace(line)); ok {
					algo, material, found = a, m, true
					break
				}
			}
			if !found {
				return meshFailure(entries, e.ID, fmt.Sprintf("Windows device returned no Ed25519 SSH host key: %s", strings.TrimSpace(quietSSH(stderr))), interactive), nil
			}
			knownHosts = append(knownHosts, fmt.Sprintf("%s %s %s linuxmice-fleet", e.ID, algo, material))
			continue
		}
		if localStays[e.ID] || readerTarget(e.Target) {
			cmdStr := remoteHostKeyCommand
			if readerTarget(e.Target) {
				cmdStr = "lmice-read hostkey"
			}
			stdout, _, _, runErr := fleetAccessRun(append(append([]string{}, meshSSHArgv(keyPath, e.fleetDevice)...), cmdStr), nil, 0)
			if runErr != nil {
				return fleetMeshResult{}, fmt.Errorf("read the host key of %s: %w", e.ID, runErr)
			}
			firstLine := strings.SplitN(stdout, "\n", 2)[0]
			algo, material, ok := publicKeyParts(strings.TrimSpace(firstLine))
			if !ok {
				return meshFailure(entries, e.ID, "remote device returned an invalid Ed25519 SSH host key", interactive), nil
			}
			knownHosts = append(knownHosts, fmt.Sprintf("%s %s %s linuxmice-fleet", e.ID, algo, material))
			continue
		}
		stdout, stderr, code, runErr := fleetAccessRun(append(append([]string{}, meshSSHArgv(keyPath, e.fleetDevice)...), remoteKeyGenerationCommand), nil, 0)
		if runErr != nil {
			return fleetMeshResult{}, fmt.Errorf("generate fleet key on %s: %w", e.ID, runErr)
		}
		if code != 0 {
			return meshFailure(entries, e.ID, strings.TrimSpace(stderr), interactive), nil
		}
		lines := rustLines(stdout)
		pubKey, hostPubKey := "", ""
		if len(lines) >= 1 {
			pubKey = strings.TrimSpace(lines[0])
		}
		if len(lines) >= 2 {
			hostPubKey = strings.TrimSpace(lines[1])
		}
		if !validPublicKey(pubKey) {
			return meshFailure(entries, e.ID, "remote device returned an invalid Ed25519 public key", interactive), nil
		}
		algo, material, ok := publicKeyParts(hostPubKey)
		if !ok {
			return meshFailure(entries, e.ID, "remote device returned an invalid Ed25519 SSH host key", interactive), nil
		}
		if len(lines) > 2 {
			return meshFailure(entries, e.ID, "remote device returned unexpected key-generation output", interactive), nil
		}
		publicKeys = append(publicKeys, pubKey)
		knownHosts = append(knownHosts, fmt.Sprintf("%s %s %s linuxmice-fleet", e.ID, algo, material))
	}

	configText := fmt.Sprintf("# Written by lmice fleet mesh from %s; the fleet file is the source.\n%s",
		this, formatFleetConfigTOML(entriesToDevices(entries)))
	knownHostsText := strings.Join(knownHosts, "\n") + "\n"
	if err := writeFleetPrivateFile(fleetKnownHosts(keyPath), []byte(knownHostsText)); err != nil {
		return fleetMeshResult{}, err
	}
	install := remoteMeshInstallCommand(publicKeys, knownHosts, configText, modulesFreshFile())

	results := make([]fleetMeshDeviceResult, 0, len(entries))
	for _, e := range entries {
		if isController(e.ID) {
			results = append(results, thisDeviceInMesh(e.fleetDevice))
			continue
		}
		if why, skipped := leftOut[e.ID]; skipped {
			results = append(results, fleetMeshDeviceResult{
				ID:     e.ID,
				Target: e.Target,
				State:  "skipped",
				Detail: fmt.Sprintf("%s; keeps its previous roster, and the others leave its key out, until the next `fleet mesh` that reaches it", why),
			})
			continue
		}
		if !e.Windows && (localStays[e.ID] || readerTarget(e.Target)) {
			results = append(results, fleetMeshDeviceResult{
				ID:     e.ID,
				Target: e.Target,
				State:  "local",
				Detail: "its data stays on it: only this device's key reaches it; it holds no fleet key and gets no other device's key, host keys or the fleet's list",
			})
			continue
		}
		sshArgv := meshSSHArgv(keyPath, e.fleetDevice)
		var stderr string
		var code int
		var runErr error
		if e.Windows {
			remote, input := windowsAuthorizeCommand(publicKeys)
			_, stderr, code, runErr = fleetAccessRun(append(append([]string{}, sshArgv...), remote...), strings.NewReader(input), 0)
		} else {
			_, stderr, code, runErr = fleetAccessRun(append(append([]string{}, sshArgv...), install), nil, 0)
		}
		if runErr != nil {
			return fleetMeshResult{}, fmt.Errorf("install fleet roster on %s: %w", e.ID, runErr)
		}
		if code == 0 {
			results = append(results, fleetMeshDeviceResult{
				ID:     e.ID,
				Target: e.Target,
				State:  "ready",
				Detail: "device key, public-key roster, host-key roster, and inventory installed",
			})
		} else {
			results = append(results, fleetMeshDeviceResult{
				ID:     e.ID,
				Target: e.Target,
				State:  "failed",
				Detail: strings.TrimSpace(stderr),
			})
		}
	}
	return fleetMeshResult{Action: "fleet.mesh", Interactive: interactive, Executed: true, Devices: results}, nil
}
