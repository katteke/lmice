package main

// Fleet file operations (`lmice fleet capture`, `schedule`, `diff`, `apply`,
// `restore`, `rebuild`, ADR 0068): shared model, transport, host-key pinning,
// data-boundary helpers, secret/binary filtering, and step runner.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	fleetFileSchema   = fleetfile.Schema
	fleetStepTimeout  = 45 * time.Minute
	fleetQuickTimeout = 120 * time.Second
	fleetSetupTimeout = 6 * time.Hour

	// fleetLMICE runs lmice on a device even when a non-interactive SSH shell
	// has no ~/.local/bin on PATH.
	fleetLMICE = `"$( [ -x "$HOME/.local/bin/lmice" ] && echo "$HOME/.local/bin/lmice" || command -v lmice)"`

	// fleetFindLmiceShell locates lmice on a device inside a remote script.
	fleetFindLmiceShell = `lmice=
for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$l" ] && [ -x "$l" ]; then lmice=$l; break; fi
done`

	// fleetSSHDropped describes an SSH exit 255 with no message.
	fleetSSHDropped = "the SSH connection ended without a message (exit 255); the device or the network may have dropped it, try again"

	// fleetDataMarkCheckScript checks whether a device carries data.toml.
	fleetDataMarkCheckScript = `f="${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/data.toml"
if grep -qx 'data = "local"' "$f" 2>/dev/null; then echo data-mark=yes; else echo data-mark=no; fi
`
	// fleetDataUnmarkScript moves a device's data.toml aside.
	fleetDataUnmarkScript = `set -eu
f="${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/data.toml"
if [ -f "$f" ]; then mv "$f" "$f.bak-fleet-$(date +%Y%m%d-%H%M%S)"; echo data-mark=removed; else echo data-mark=none; fi
`
)

// fleetSkipPatterns are leftovers and moved-aside copies never captured.
var fleetSkipPatterns = []string{"*.bak*", "*.pre-*", "*.stale*", "*.moved*", "*.orig", "*~"}

// fleetItem is one declared path: where it lives on the device and in the
// fleet repository.
type fleetItem struct {
	OnDevice string
	InRepo   string
}

// fleetDeviceRun pairs an integration product with its rebuild steps.
type fleetDeviceRun struct {
	Product *bridgeProduct
	Steps   *componentRebuildShape
}

// fleetDeviceRuns returns the integrations a device runs that declare
// [bridge.rebuild], in the fleet file's order.
func fleetDeviceRuns(spec fleetfile.Device) []fleetDeviceRun {
	products := bridgeProducts()
	byID := make(map[string]*bridgeProduct, len(products))
	for i := range products {
		byID[products[i].ID] = &products[i]
	}
	var out []fleetDeviceRun
	for _, id := range spec.Runs {
		p, ok := byID[id]
		if !ok || p.Bridge.Rebuild == nil {
			continue
		}
		out = append(out, fleetDeviceRun{Product: p, Steps: p.Bridge.Rebuild})
	}
	return out
}

// fleetWithEnv prefixes a rebuild step's script with exported environment
// settings.
func fleetWithEnv(settings [][2]string, script string) string {
	var b strings.Builder
	for _, kv := range settings {
		fmt.Fprintf(&b, "%s=%s; export %s\n", kv[0], fleetShellPath(kv[1]), kv[0])
	}
	b.WriteString(script)
	b.WriteByte('\n')
	return b.String()
}

// fleetFilesKept reports whether capture, diff or apply may read a device's
// declared files (false for data = "local", whose lmice settings alone are kept).
func fleetFilesKept(spec fleetfile.Device) bool {
	return spec.Data != fleetfile.DataLocal
}

// fleetItems returns where each declared path of spec goes in the repository.
// A device whose data stays on it keeps its LinuxMice settings only.
func fleetItems(spec fleetfile.Device) []fleetItem {
	base := "devices/" + spec.Name
	items := make([]fleetItem, 0, len(spec.Linuxmice)+len(spec.Files))
	for _, name := range spec.Linuxmice {
		items = append(items, fleetItem{
			OnDevice: fmt.Sprintf("~/.config/linuxmice/%s.toml", name),
			InRepo:   fmt.Sprintf("%s/linuxmice/%s.toml", base, name),
		})
	}
	if !fleetFilesKept(spec) {
		return items
	}
	for _, run := range fleetDeviceRuns(spec) {
		for _, pair := range run.Steps.Capture {
			if len(pair) < 2 {
				continue
			}
			items = append(items, fleetItem{
				OnDevice: pair[0],
				InRepo:   fmt.Sprintf("%s/%s/%s", base, run.Product.ID, pair[1]),
			})
		}
	}
	for _, p := range spec.Files {
		var rel string
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			rel = "home/" + rest
		} else {
			rel = "root" + p
		}
		items = append(items, fleetItem{
			OnDevice: p,
			InRepo:   fmt.Sprintf("%s/files/%s", base, rel),
		})
	}
	return items
}

// fleetShellPath quotes a path for sh, letting only $HOME expand for ~/.
func fleetShellPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return `"$HOME"/'` + strings.ReplaceAll(rest, "'", `'\''`) + `'`
	}
	return `'` + strings.ReplaceAll(path, "'", `'\''`) + `'`
}

// fleetDevicePath quotes a device path for sh (~/x -> "$HOME"/'x').
func fleetDevicePath(path string) string {
	return fleetShellPath(path)
}

// fleetLmiceUnit generates sh that writes a systemd user unit to file,
// replacing @LMICE@ with %h/.local/bin/lmice or the device's PATH lmice.
func fleetLmiceUnit(file, body string) string {
	parts := strings.Split(body, "@LMICE@")
	quoted := make([]string, len(parts))
	for i, part := range parts {
		quoted[i] = shellQuote(part)
	}
	return fmt.Sprintf("%s\ncase $lmice in \"\" | \"$HOME/.local/bin/lmice\") unit_lmice=%%h/.local/bin/lmice ;; *) unit_lmice=$lmice ;; esac\nprintf '%%s' %s > %s\n",
		fleetFindLmiceShell, strings.Join(quoted, ` "$unit_lmice" `), file)
}

// fleetFindDevice looks up a device by name in a loaded fleet file.
func fleetFindDevice(file fleetfile.File, name string) (fleetfile.Device, error) {
	for _, d := range file.Device {
		if d.Name == name {
			return d, nil
		}
	}
	return fleetfile.Device{}, fmt.Errorf("the fleet file has no device %s", name)
}

// fleetAsked returns the devices capture or diff asks: those named (all when
// none), skipping devices that moved (moved_to is history).
func fleetAsked(file fleetfile.File, devices []string) []fleetfile.Device {
	var out []fleetfile.Device
	for _, d := range file.Device {
		if d.MovedTo != "" {
			continue
		}
		if len(devices) == 0 || slices.Contains(devices, d.Name) {
			out = append(out, d)
		}
	}
	return out
}

// fleetShellCommand builds an exec.Cmd running script under sh -c on device
// (locally when device is this machine, else over fleet SSH or server alias).
func fleetShellCommand(ctx context.Context, device, script string) (*exec.Cmd, error) {
	this := platform.DeviceName("")
	if device == this {
		return exec.CommandContext(ctx, "sh", "-c", script), nil
	}
	inv, err := goFleetList("")
	if err != nil {
		return nil, err
	}
	if d, m, ok := deviceOf(inv, device); ok {
		if d.Windows {
			return nil, fmt.Errorf("%s: not for Windows", device)
		}
		if err := requireFleetKey(inv.KeyPath); err != nil {
			return nil, err
		}
		if len(m.SSH) == 0 {
			return nil, fmt.Errorf("%s: no SSH command in fleet list", device)
		}
		args := append(append([]string{}, m.SSH[1:]...), "sh -c "+fleetShellPath(script))
		return exec.CommandContext(ctx, m.SSH[0], args...), nil
	}
	if s, ok := serverOf(inv, device); ok {
		if len(s.SSH) == 0 {
			return nil, fmt.Errorf("%s: no SSH command for server", device)
		}
		args := append(append([]string{}, s.SSH[1:]...), "sh -c "+fleetShellPath(script))
		return exec.CommandContext(ctx, s.SSH[0], args...), nil
	}
	return nil, fmt.Errorf("unknown fleet device %q", device)
}

// fleetRunOn runs script on device with sh -c, returning (ok, combinedOutput, err).
// A variable so tests can stub remote execution cleanly.
var fleetRunOn = func(device, script string, timeout time.Duration) (bool, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd, err := fleetShellCommand(ctx, device, script)
	if err != nil {
		return false, "", err
	}
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = runSSHClient(cmd)
	if ctx.Err() == context.DeadlineExceeded {
		return false, "", fmt.Errorf("%s: timed out", device)
	}
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if device != platform.DeviceName("") && code == 255 {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = fleetSSHDropped
		}
		return false, "", fmt.Errorf("%s: %s", device, detail)
	}
	combined := stdout.String() + stderr.String()
	if err != nil && !errors.As(err, new(*exec.ExitError)) {
		return false, "", fmt.Errorf("%s: %w", device, err)
	}
	return code == 0, combined, nil
}

// fleetRunQuick runs a short script on device and returns its combined output.
func fleetRunQuick(device, script string) (string, error) {
	ok, out, err := fleetRunOn(device, script, fleetQuickTimeout)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%s: %s", device, lastNonEmptyOr(out, "failed"))
	}
	return out, nil
}

// fleetRunLong runs a long step script on device, checking error= lines and exit.
func fleetRunLong(device, script string) (string, error) {
	ok, out, err := fleetRunOn(device, script, fleetStepTimeout)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if msg, found := strings.CutPrefix(line, "error="); found {
			return "", errors.New(msg)
		}
	}
	if !ok {
		return "", errors.New(lastNonEmptyOr(out, "failed"))
	}
	return out, nil
}

// fleetBytesFrom runs script on device and returns its raw stdout.
var fleetBytesFrom = func(device, script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fleetStepTimeout)
	defer cancel()
	cmd, err := fleetShellCommand(ctx, device, script)
	if err != nil {
		return nil, err
	}
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := runSSHClient(cmd); err != nil {
		return nil, fmt.Errorf("%s: %s", device, lastNonEmptyOr(stderr.String(), err.Error()))
	}
	return stdout.Bytes(), nil
}

// fleetFeed runs script on device with input on stdin and returns stdout+stderr.
var fleetFeed = func(device, script string, input []byte) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fleetStepTimeout)
	defer cancel()
	cmd, err := fleetShellCommand(ctx, device, script)
	if err != nil {
		return "", err
	}
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = runSSHClient(cmd)
	text := stdout.String() + stderr.String()
	if err != nil {
		return "", fmt.Errorf("%s: %s", device, lastNonEmptyOr(text, "failed"))
	}
	return text, nil
}

func lastNonEmptyOr(text, fallback string) string {
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			return s
		}
	}
	return fallback
}

// fleetSelfJSON runs another lmice command in Go and decodes its JSON output.
// A variable so unit tests can stub sub-invocations cleanly.
var fleetSelfJSON = func(args []string, timeout time.Duration, dst any) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate lmice: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	// Invoke as lmice-go so frontDoor stays inside Go without handing over.
	cmd.Args[0] = "lmice-go"
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("lmice %s timed out", strings.Join(args, " "))
	}
	if err != nil {
		var errDoc struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(stdout.Bytes(), &errDoc) == nil && errDoc.Error.Message != "" {
			return fmt.Errorf("lmice %s: %s", strings.Join(args, " "), errDoc.Error.Message)
		}
		return fmt.Errorf("lmice %s: %s", strings.Join(args, " "), strings.TrimSpace(stderr.String()))
	}
	if err := json.Unmarshal(stdout.Bytes(), dst); err != nil {
		return fmt.Errorf("lmice %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// fleetTempDir creates a scratch folder under ~/.cache/lmice-fleet outside the
// fleet repository.
func fleetTempDir(what string) (string, error) {
	dir := filepath.Join(fleetfile.Home(), ".cache", "lmice-fleet", fmt.Sprintf("%s-%d-%d", what, os.Getpid(), time.Now().UnixNano()))
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

// fleetWalk returns all regular files and symlinks under root, sorted, never
// following a symlink to a directory.
func fleetWalk(root string) []string {
	var files []string
	stack := []string{root}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := os.ReadDir(dir)
		if err != nil {
			if info, serr := os.Lstat(dir); serr == nil && info.Mode().IsRegular() {
				files = append(files, dir)
			}
			continue
		}
		for _, entry := range entries {
			p := filepath.Join(dir, entry.Name())
			// os.DirEntry.Type() uses lstat, so a symlink to a folder is not IsDir().
			if entry.Type().IsDir() {
				stack = append(stack, p)
			} else {
				files = append(files, p)
			}
		}
	}
	sort.Strings(files)
	return files
}

// fleetSecretLines returns 1-based line numbers in text that look like a
// secret: private keys, known token prefixes, WireGuard keys, or a
// password/secret/token key with a long literal value.
func fleetSecretLines(text string) []int {
	shapes := []string{
		"PRIVATE KEY-----",
		"AGE-SECRET-KEY-",
		"ghp_",
		"github_pat_",
		"glpat-",
		"xoxb-",
		"sk-ant-",
		"sk_live_",
	}
	secretKeys := []string{
		"privatekey",
		"presharedkey",
		"password",
		"passwd",
		"secret",
		"token",
		"api_key",
		"apikey",
		"private_key",
	}
	var out []int
	for i, line := range splitRustLines(text) {
		matched := false
		for _, shape := range shapes {
			if strings.Contains(line, shape) {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, i+1)
			continue
		}
		lower := strings.ToLower(line)
		sep := strings.IndexAny(lower, "=:")
		if sep < 0 {
			continue
		}
		key := strings.TrimSpace(lower[:sep])
		val := strings.Trim(strings.TrimSpace(lower[sep+1:]), `"'`)
		// WireGuard keys are base64 and may hold '/'.
		if (strings.HasSuffix(key, "privatekey") || strings.HasSuffix(key, "presharedkey")) && len(val) >= 32 {
			out = append(out, i+1)
			continue
		}
		keyHit := false
		for _, word := range secretKeys {
			if strings.HasSuffix(key, word) {
				keyHit = true
				break
			}
		}
		if keyHit && len(val) >= 16 && !strings.ContainsAny(val, "${/ ") && !fleetLooksLikeCall(val) {
			out = append(out, i+1)
		}
	}
	return out
}

// splitRustLines splits text into lines like Rust's str::lines (strips a final
// trailing newline, handles \r\n).
func splitRustLines(text string) []string {
	if text == "" {
		return nil
	}
	text = strings.TrimSuffix(text, "\n")
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}

// fleetLooksLikeCall recognizes data.get("x") or read_token() without falsely
// matching a password containing parentheses like tr0ub(4dor)x.
func fleetLooksLikeCall(value string) bool {
	value = strings.TrimSuffix(value, ";")
	name, _, ok := strings.Cut(value, "(")
	if !ok || name == "" || !strings.HasSuffix(value, ")") {
		return false
	}
	hasAlpha, hasDotOrUnder := false, false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			hasAlpha = true
		} else if c == '.' || c == '_' {
			hasDotOrUnder = true
		} else if !(c >= '0' && c <= '9') {
			return false
		}
	}
	return hasAlpha && hasDotOrUnder
}

// fleetLeftOut reports whether capture leaves file out because line checking
// cannot judge it (.env files, or non-UTF-8 files other than apt keyrings).
// Symlinks are never left out (they are not read).
func fleetLeftOut(file string) bool {
	info, err := os.Lstat(file)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	name := filepath.Base(file)
	isEnv := name == ".env" || strings.HasSuffix(name, ".env")
	slashed := filepath.ToSlash(file)
	isKeyring := false
	if _, rest, ok := strings.Cut(slashed, "/files/root/"); ok {
		isKeyring = fleetAptKeyring("/" + rest)
	}
	if isEnv {
		return true
	}
	if isKeyring {
		return false
	}
	raw, err := os.ReadFile(file)
	return err != nil || !utf8.Valid(raw)
}

// fleetLeaveOut removes files matching fleetLeftOut under root and returns
// their relative paths sorted.
func fleetLeaveOut(root string) ([]string, error) {
	var out []string
	for _, file := range fleetWalk(root) {
		if !fleetLeftOut(file) {
			continue
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			rel = file
		}
		rel = filepath.ToSlash(rel)
		if err := os.Remove(file); err != nil {
			return nil, fmt.Errorf("leave %s out of the capture: %w", rel, err)
		}
		out = append(out, rel)
	}
	sort.Strings(out)
	return out, nil
}

// fleetHomeRelative normalizes /home/USER/x, /Users/USER/x and /root/x to ~/x.
func fleetHomeRelative(path string) string {
	path = strings.TrimRight(path, "/")
	if !strings.HasPrefix(path, "/") {
		return path
	}
	parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
	switch {
	case len(parts) == 3 && (parts[0] == "home" || parts[0] == "Users"):
		return "~/" + parts[2]
	case len(parts) == 2 && (parts[0] == "home" || parts[0] == "Users"):
		return "~"
	case len(parts) == 1 && parts[0] == "root":
		return "~"
	case len(parts) >= 2 && parts[0] == "root":
		return "~/" + strings.Join(parts[1:], "/")
	default:
		return path
	}
}

// fleetCovers reports whether declared path kept covers path (same path or a
// parent folder, normalized across home forms).
func fleetCovers(kept, path string) bool {
	k, p := fleetHomeRelative(kept), fleetHomeRelative(path)
	return p == k || strings.HasPrefix(p, k+"/")
}

// fleetKeptByItems reports whether any declared item covers path.
func fleetKeptByItems(items []fleetItem, path string) bool {
	for _, it := range items {
		if fleetCovers(it.OnDevice, path) {
			return true
		}
	}
	return false
}

// fleetRefuseSecrets scans every readable file under root and fails if any
// line looks like a secret.
func fleetRefuseSecrets(root string) error {
	var found []string
	for _, file := range fleetWalk(root) {
		raw, err := os.ReadFile(file)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			rel = file
		}
		rel = filepath.ToSlash(rel)
		for _, line := range fleetSecretLines(string(raw)) {
			found = append(found, fmt.Sprintf("%s:%d", rel, line))
		}
	}
	if len(found) > 0 {
		return fmt.Errorf("refused: these lines look like secrets and would go into git (move them to the vault or the backup, or into a file the fleet file does not list): %s", strings.Join(found, ", "))
	}
	return nil
}

// fleetGit runs git -C dir args... and returns trimmed stdout.
func fleetGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// fleetHasUpstream reports whether dir's git branch tracks an upstream remote.
func fleetHasUpstream(dir string) bool {
	_, err := fleetGit(dir, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
	return err == nil
}

// fleetNetInterface returns [net.hub].interface from net.toml or lmice.toml,
// defaulting to "lmice0".
func fleetNetInterface() string {
	dir := fleetfile.Dir()
	home := fleetfile.Home()
	var text string
	if fleetfile.HomeFolder(home, dir) {
		if raw, err := settingsFile("net", filepath.Join(home, ".config", "linuxmice", "net.toml")); err == nil {
			text = string(raw)
		}
	}
	if text == "" {
		if raw, err := os.ReadFile(filepath.Join(dir, "net.toml")); err == nil {
			text = string(raw)
		}
	}
	if text != "" {
		if doc, err := toml.Parse(text); err == nil {
			if hub, ok := doc["hub"].(map[string]any); ok {
				if iface, ok := hub["interface"].(string); ok && len(iface) > 0 && len(iface) <= 32 {
					valid := true
					for i := 0; i < len(iface); i++ {
						c := iface[i]
						if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
							valid = false
							break
						}
					}
					if valid {
						return iface
					}
				}
			}
		}
	}
	return "lmice0"
}

// fleetWrittenText returns the fleet file's text as written with comments kept
// (lmice.toml when the fleet's tables live there, else the fleet file).
func fleetWrittenText() string {
	dir := fleetfile.Dir()
	home := fleetfile.Home()
	if fleetfile.HomeFolder(home, dir) && fleetfile.SettingsHoldFleet(home) {
		if raw, err := os.ReadFile(filepath.Join(home, ".config", "linuxmice", "lmice.toml")); err == nil {
			return string(raw)
		}
	}
	if path, err := fleetfile.Place(dir); err == nil {
		if raw, err := readFleetFile(path); err == nil {
			return string(raw)
		}
	}
	return ""
}

// fleetReadText reads the fleet file's text (from lmice.toml when it holds the
// fleet, else path).
func fleetReadText(path string) (string, error) {
	raw, err := readFleetFile(path)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// fleetWriteText writes the updated fleet text to path and/or lmice.toml.
func fleetWriteText(path, text string) error {
	return writeFleetFile(path, []byte(text), 0o644)
}

// --- Data boundary helpers ---

// fleetDeviceStays reports whether device keeps its data on it (data.toml here
// or data = "local" in the fleet file).
func fleetDeviceStays(device string) bool {
	if device == platform.DeviceName("") && dataMarkedHere() {
		return true
	}
	if l, err := loadFleetFile(); err == nil {
		for _, d := range l.File.Device {
			if d.Name == device && d.Data == fleetfile.DataLocal {
				return true
			}
		}
	}
	return false
}

// fleetMovingSchedules returns the schedule names whose timer moves data.
func fleetMovingSchedules() []string {
	names := []string{"backups", "github"}
	for _, entry := range bridgeWords() {
		if entry.Word.Nightly == nil {
			continue
		}
		data, _ := bridgeWordData([]string{entry.Name, "schedule", "on"})
		if data == dataMoves || entry.Word.Data == dataMoves || slices.Contains(entry.Word.Moves, "schedule") {
			if !slices.Contains(names, entry.Name) {
				names = append(names, entry.Name)
			}
		}
	}
	return names
}

// fleetMovingJobsScript returns sh that prints moves=UNIT for each moving timer
// or unit enabled on a device.
func fleetMovingJobsScript() string {
	var b strings.Builder
	b.WriteString("export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"\n")
	units := make([]string, 0, len(fleetMovingSchedules())+1)
	for _, name := range fleetMovingSchedules() {
		units = append(units, fmt.Sprintf("lmice-%s.timer", name))
	}
	units = append(units, "lmice-inbox.service")
	for _, u := range units {
		fmt.Fprintf(&b, "systemctl --user is-enabled %s >/dev/null 2>&1 && echo \"moves=%s\"\n", u, u)
	}
	b.WriteString("true\n")
	return b.String()
}

// fleetDataCarried checks whether device carries ~/.config/linuxmice/data.toml.
// Returns nil when the device could not be reached.
func fleetDataCarried(device string) *bool {
	_, out, err := fleetRunOn(device, fleetDataMarkCheckScript, 30*time.Second)
	if err != nil {
		return nil
	}
	if strings.Contains(out, "data-mark=yes") {
		v := true
		return &v
	}
	if strings.Contains(out, "data-mark=no") {
		v := false
		return &v
	}
	return nil
}

// fleetDataMark writes ~/.config/linuxmice/data.toml on device.
func fleetDataMark(device string) (string, error) {
	ok, out, err := fleetRunOn(device, dataMarkScript, 60*time.Second)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%s: the mark could not be written: %s", device, strings.TrimSpace(out))
	}
	if strings.Contains(out, "data-mark=kept") {
		return fmt.Sprintf(`%s carries its data boundary (~/.config/linuxmice/data.toml, data = "local")`, device), nil
	}
	return fmt.Sprintf(`%s carries its data boundary now: ~/.config/linuxmice/data.toml (data = "local", mode 0600), so its own runs refuse to move its data without a fleet file there`, device), nil
}

// fleetDataUnmark moves ~/.config/linuxmice/data.toml aside on device.
func fleetDataUnmark(device string) (string, error) {
	ok, out, err := fleetRunOn(device, fleetDataUnmarkScript, 60*time.Second)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%s: the mark could not be moved aside: %s", device, strings.TrimSpace(out))
	}
	if strings.Contains(out, "data-mark=removed") {
		return fmt.Sprintf("%s's data boundary ended: its data.toml was moved aside (.bak-fleet-*)", device), nil
	}
	return fmt.Sprintf("%s carried no data boundary", device), nil
}

// --- Host-key pinning for rebuild & apply ---

// fleetHostKeyPinned reports whether the fleet's known_hosts pins id (this
// device, unlisted devices and Windows PCs count as pinned).
func fleetHostKeyPinned(id string) bool {
	this := platform.DeviceName("")
	if id == this {
		return true
	}
	entries, err := fleetAccessLoadEntries(fleetConfigPath(""), this, true)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if e.ID == id {
			if e.Windows {
				return true
			}
			return managedHostIsPinned(fleetKeyPath(), id)
		}
	}
	return true
}

func fleetDrillPinsPath(keyPath string) string {
	return filepath.Join(filepath.Dir(fleetKnownHosts(keyPath)), "known_hosts.drill")
}

// fleetPinnedByDrill reports whether id's pinned host key was pinned by a drill.
func fleetPinnedByDrill(id string) bool {
	return fleetDrillPinned(fleetKeyPath(), id)
}

func fleetDrillPinned(keyPath, id string) bool {
	if !managedHostIsPinned(keyPath, id) {
		return false
	}
	raw, err := os.ReadFile(fleetDrillPinsPath(keyPath))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == id {
			return true
		}
	}
	return false
}

// fleetSetAsidePins comments out every known_hosts line pinning id, returning
// the updated text and count of lines commented out.
func fleetSetAsidePins(text, id, date string) (string, int) {
	count := 0
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		fields := strings.Fields(line)
		hosts := ""
		if len(fields) > 0 {
			hosts = fields[0]
		}
		pins := false
		if hosts != "" && !strings.HasPrefix(hosts, "#") && !strings.HasPrefix(hosts, "|") {
			for _, h := range strings.Split(hosts, ",") {
				if h == id || strings.HasPrefix(h, "["+id+"]:") {
					pins = true
					break
				}
			}
		}
		if pins {
			count++
			lines[i] = fmt.Sprintf("# %s's host key, pinned by an earlier drill, set aside on %s: %s", id, date, line)
		}
	}
	return strings.Join(lines, "\n"), count
}

func fleetSetAsideDrillPin(keyPath, id, date string) (bool, error) {
	if !fleetDrillPinned(keyPath, id) {
		return false, nil
	}
	known := fleetKnownHosts(keyPath)
	raw, err := os.ReadFile(known)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", known, err)
	}
	aside, count := fleetSetAsidePins(string(raw), id, date)
	if count == 0 {
		return false, nil
	}
	bak := fmt.Sprintf("%s.bak-%s", known, date)
	for n := 2; ; n++ {
		if _, err := os.Stat(bak); os.IsNotExist(err) {
			break
		}
		bak = fmt.Sprintf("%s.bak-%s-%d", known, date, n)
	}
	if err := os.WriteFile(bak, raw, 0o600); err != nil {
		return false, fmt.Errorf("write %s: %w", bak, err)
	}
	if err := os.WriteFile(known, []byte(aside), 0o600); err != nil {
		return false, fmt.Errorf("write %s: %w", known, err)
	}
	return true, nil
}

func fleetMarkDrillPin(keyPath, id string) error {
	p := fleetDrillPinsPath(keyPath)
	raw, _ := os.ReadFile(p)
	text := string(raw)
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == id {
			return nil
		}
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += id + "\n"
	return os.WriteFile(p, []byte(text), 0o600)
}

func fleetKeyscanThrough(keyPath string, jump fleetDevice, host string) string {
	if host == "" {
		return ""
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".-:_", c) >= 0) {
			return ""
		}
	}
	argv := append(fleetSSH(keyPath, jump), fmt.Sprintf("ssh-keyscan -T 5 -- %s 2>/dev/null", host))
	scanned, _, _, err := fleetRun(argv, nil, 30*time.Second)
	if err != nil || scanned == "" {
		return ""
	}
	listed, _, _, err := fleetKeygenRun([]string{"-l", "-f", "-"}, []byte(scanned))
	if err != nil {
		return ""
	}
	return firstContactLine(host, listed)
}

// fleetPinOnFirstContact pins id's host key on first contact, reading it
// through its jump host when it has one. Returns ("", false, nil) if already pinned.
func fleetPinOnFirstContact(id string) (string, bool, error) {
	if fleetHostKeyPinned(id) {
		return "", false, nil
	}
	keyPath := fleetKeyPath()
	this := platform.DeviceName("")
	entries, err := fleetAccessLoadEntries(fleetConfigPath(""), this, true)
	if err != nil {
		return "", false, err
	}
	var dev fleetDevice
	found := false
	for _, e := range entries {
		if e.ID == id {
			dev = e.fleetDevice
			found = true
			break
		}
	}
	if !found {
		return "", false, fmt.Errorf("unknown fleet device %q", id)
	}
	host := sshHost(dev.Target)
	note := ""
	if dev.Via != "" {
		for _, e := range entries {
			if e.ID == dev.Via {
				note = fleetKeyscanThrough(keyPath, e.fleetDevice, host)
				break
			}
		}
	} else if os.Getenv("LINUXMICE_SSH_BIN") == "" {
		note = firstContactNote(dev.Target)
	}
	argv := append(fleetSSHWith(keyPath, dev, "accept-new", "ClearAllForwardings=yes", "RequestTTY=no"), "true")
	_, stderr, code, err := fleetRun(argv, nil, 30*time.Second)
	if err != nil || code != 0 || !managedHostIsPinned(keyPath, dev.ID) {
		detail := strings.TrimSpace(stderr)
		if detail == "" && err != nil {
			detail = err.Error()
		}
		return "", false, fmt.Errorf("could not reach %s to pin its host key: %s", id, detail)
	}
	via := ""
	if dev.Via != "" {
		via = " through " + dev.Via
	}
	if note != "" {
		return strings.ReplaceAll(note, "taken without asking (no terminal to ask in)", fmt.Sprintf("pinned%s on first contact, as a join does", via)), true, nil
	}
	return fmt.Sprintf("first contact with %s: its host key is pinned%s, as a join does", host, via), true, nil
}

// fleetPinForDrill sets aside an earlier drill pin for id, pins its current
// host key on first contact, and records the pin as a drill pin.
func fleetPinForDrill(id string) (string, bool, error) {
	keyPath := fleetKeyPath()
	aside, err := fleetSetAsideDrillPin(keyPath, id, time.Now().UTC().Format("2006-01-02"))
	if err != nil {
		return "", false, err
	}
	line, pinned, err := fleetPinOnFirstContact(id)
	if err != nil || !pinned {
		return line, pinned, err
	}
	if err := fleetMarkDrillPin(keyPath, id); err != nil {
		return "", false, err
	}
	if aside {
		line += "; the key an earlier drill pinned for it was set aside (known_hosts.bak-DATE kept)"
	}
	return line, true, nil
}

// --- Step runner & RunReport ---

// FleetStep is one step in `lmice fleet apply` or `lmice fleet rebuild`.
type FleetStep struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Detail  string `json:"detail"`
	Seconds uint64 `json:"seconds"`
}

// FleetByHand is a by_hand item with its fleet-file comment note.
type FleetByHand struct {
	Name string `json:"name"`
	Note string `json:"note"`
}

// FleetRunReport is the JSON/text output of `lmice fleet apply` and `rebuild`.
type FleetRunReport struct {
	SchemaVersion string        `json:"schema_version"`
	Target        string        `json:"target"`
	RoleOf        string        `json:"role_of"`
	Drill         bool          `json:"drill"`
	Status        string        `json:"status"`
	Steps         []FleetStep   `json:"steps"`
	ByHand        []FleetByHand `json:"by_hand,omitempty"`
}

// fleetRunner executes apply/rebuild steps in order. A failed step fails the
// run without skipping later steps; only a failed gate skips non-always steps.
type fleetRunner struct {
	steps   []FleetStep
	failed  bool
	blocked string
}

func newFleetRunner() *fleetRunner {
	return &fleetRunner{steps: []FleetStep{}}
}

func (r *fleetRunner) step(name string, fn func() (string, error)) {
	if r.blocked != "" {
		r.steps = append(r.steps, FleetStep{
			Name:   name,
			State:  "skipped",
			Detail: fmt.Sprintf("needs %s, which failed", r.blocked),
		})
		return
	}
	started := time.Now()
	detail, err := fn()
	state := "done"
	if err != nil {
		r.failed = true
		state = "failed"
		detail = err.Error()
	}
	r.steps = append(r.steps, FleetStep{
		Name:    name,
		State:   state,
		Detail:  detail,
		Seconds: uint64(time.Since(started).Seconds()),
	})
}

func (r *fleetRunner) gate(name string, fn func() (string, error)) {
	r.step(name, fn)
	if r.blocked == "" && len(r.steps) > 0 && r.steps[len(r.steps)-1].State == "failed" {
		r.blocked = name
	}
}

func (r *fleetRunner) always(name string, fn func() (string, error)) {
	blocked := r.blocked
	r.blocked = ""
	r.step(name, fn)
	r.blocked = blocked
}

func (r *fleetRunner) skip(name, why string) {
	r.steps = append(r.steps, FleetStep{
		Name:   name,
		State:  "skipped",
		Detail: why,
	})
}

func (r *fleetRunner) finish(target, role string, drill bool) FleetRunReport {
	status := "ok"
	if r.failed {
		status = "failed"
	}
	return FleetRunReport{
		SchemaVersion: fleetFileSchema,
		Target:        target,
		RoleOf:        role,
		Drill:         drill,
		Status:        status,
		Steps:         r.steps,
	}
}

// fleetSummary collects lines starting with key (up to 4 shown, rest counted).
func fleetSummary(output, key string) string {
	var lines []string
	for _, line := range splitRustLines(output) {
		if rest, ok := strings.CutPrefix(line, key); ok {
			lines = append(lines, rest)
		}
	}
	switch {
	case len(lines) == 0:
		return "nothing to change"
	case len(lines) <= 4:
		return strings.Join(lines, ", ")
	default:
		return fmt.Sprintf("%s (%d more)", strings.Join(lines[:4], ", "), len(lines)-4)
	}
}

// fleetDrillStep runs `lmice drill VERB --device TARGET ... --yes -o json`.
func fleetDrillStep(verb, target string, more ...string) (string, error) {
	args := []string{"drill", verb, "--device", target}
	args = append(args, more...)
	args = append(args, "--yes", "--format", "json")
	var answer struct {
		Status  string `json:"status"`
		Summary string `json:"summary"`
	}
	if err := fleetSelfJSON(args, fleetStepTimeout, &answer); err != nil {
		return "", err
	}
	summary := answer.Summary
	if summary == "" {
		summary = "done"
	}
	if answer.Status == "failed" {
		return "", errors.New(summary)
	}
	return summary, nil
}
