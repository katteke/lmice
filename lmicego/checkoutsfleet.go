package main

// `lmice checkouts` and `lmice checkouts update` across fleet devices (ADR
// 0075): git checkouts the fleet file lists (`checkouts = ["~/path", ...]`,
// `windows:~/path` for the Windows side of a WSL device). On a native
// Windows PC `~/path` is read without fetching (`git.checkouts.cached`),
// because git's fetch through Windows' ssh.exe hangs in an SSH session.
// The git work is always the integration answering `git.checkouts.*`
// (ADR 0113, ADR 0114); lmice never runs git itself here.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	checkoutsFleetTimeout = 180 * time.Second
	checkoutsNotFetched   = "read without fetching (a Windows PC over SSH): behind as of its last fetch"
	bridgeMissingMarker   = "lmice-bridge=missing"
	bridgeDisabledMarker  = "lmice-bridge=disabled"
	bridgeOldMarker       = "lmice-bridge=old"
	wslInteropEnd         = "LMICE_PS1_END"
)

// wslInteropFn runs a PowerShell script through WSL interop, restoring
// binfmt_misc registration when another distribution dropped it.
const wslInteropFn = `pw=powershell.exe; command -v "$pw" >/dev/null 2>&1 || pw=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
b=/proc/sys/fs/binfmt_misc
if [ -d "$b" ] && [ ! -e "$b/WSLInterop" ] && [ ! -e "$b/WSLInterop-late" ]; then
  if [ -x /usr/libexec/linuxmice/lmice-root ]; then sudo -n /usr/libexec/linuxmice/lmice-root wsl-interop >/dev/null 2>&1
  else sudo -n sh -c "echo ':WSLInterop:M::MZ::/init:PF' > $b/register" 2>/dev/null; fi
fi
if [ -z "${WSL_INTEROP:-}" ]; then
  for s in $(ls -t /run/WSL/*_interop 2>/dev/null); do export WSL_INTEROP="$s"; break; done
fi
win() { timeout 45 "$pw" -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -Command - 2>/dev/null | tr -d '\r'; }
`

type checkoutDeviceEntries struct {
	device  string
	entries []string
}

type checkoutBridgeAnswer struct {
	json json.RawMessage
	text string
}

type checkoutBridgeRefused struct {
	state  string // "off", "unreachable", "error"
	detail string
}

func (e *checkoutBridgeRefused) Error() string { return e.detail }

// parseCheckoutEntry parses `~/path` or `windows:~/path` with only plain
// path characters. side is "device" or "windows".
func parseCheckoutEntry(entry string) (side, path string, ok bool) {
	side = "device"
	p := entry
	if rest, isWin := strings.CutPrefix(entry, "windows:"); isWin {
		side = "windows"
		p = rest
	}
	rest, hasTilde := strings.CutPrefix(p, "~/")
	if !hasTilde || rest == "" {
		return "", "", false
	}
	for _, part := range strings.Split(rest, "/") {
		if part == "" || part == ".." {
			return "", "", false
		}
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		plain := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '/' || c == ' '
		if !plain {
			return "", "", false
		}
	}
	return side, rest, true
}

func checkoutRow(device, entry, state, detail string) CheckoutRow {
	return CheckoutRow{
		Device: device,
		Entry:  entry,
		State:  state,
		Detail: detail,
	}
}

// declaredCheckouts reads the fleet file's checkouts per device.
func declaredCheckouts(device string) ([]checkoutDeviceEntries, error) {
	devices, err := fleetDecode(listFleetFile())
	if err != nil {
		return nil, fmt.Errorf("the fleet file: %w", err)
	}
	var list []checkoutDeviceEntries
	for _, d := range devices {
		if len(d.Checkouts) == 0 {
			continue
		}
		if device != "" && d.Name != device {
			continue
		}
		list = append(list, checkoutDeviceEntries{device: d.Name, entries: d.Checkouts})
	}
	if device != "" && len(list) == 0 {
		return nil, fmt.Errorf("the fleet file lists no checkouts for %s (checkouts = [\"~/path\"])", device)
	}
	return list, nil
}

// readCheckoutsAnswer converts a bridge response into one row per asked entry.
func readCheckoutsAnswer(device string, asked []string, ans checkoutBridgeAnswer, err error) ([]CheckoutRow, string, string) {
	if err != nil {
		var ref *checkoutBridgeRefused
		if errors.As(err, &ref) {
			return nil, ref.state, ref.detail
		}
		return nil, "error", err.Error()
	}
	var payload struct {
		Checkouts []struct {
			Path     string `json:"path"`
			State    string `json:"state"`
			Branch   string `json:"branch"`
			Behind   int    `json:"behind"`
			Ahead    int    `json:"ahead"`
			Changed  int    `json:"changed"`
			Head     string `json:"head"`
			Upstream string `json:"upstream"`
			Detail   string `json:"detail"`
		} `json:"checkouts"`
	}
	if len(ans.json) == 0 || json.Unmarshal(ans.json, &payload) != nil || payload.Checkouts == nil || len(payload.Checkouts) != len(asked) {
		return nil, "error", fmt.Sprintf("no answer on %s that lmice can read: %s", device, strings.TrimSpace(ans.text))
	}
	rows := make([]CheckoutRow, len(asked))
	for i, c := range payload.Checkouts {
		rows[i] = CheckoutRow{
			Device:   device,
			Entry:    asked[i],
			State:    c.State,
			Branch:   c.Branch,
			Behind:   c.Behind,
			Ahead:    c.Ahead,
			Changed:  c.Changed,
			Head:     c.Head,
			Upstream: c.Upstream,
			Detail:   c.Detail,
		}
	}
	return rows, "", ""
}

// checkoutsPC asks a native Windows PC over SSH using git.checkouts.cached.
func checkoutsProbePC(config, device string, entries []string) []CheckoutRow {
	var rows []CheckoutRow
	var asked, paths []string
	for _, entry := range entries {
		side, p, ok := parseCheckoutEntry(entry)
		if ok && side == "device" {
			asked = append(asked, entry)
			paths = append(paths, "~/"+p)
		} else {
			rows = append(rows, checkoutRow(device, entry, "error",
				fmt.Sprintf("%s is a native Windows PC: its checkouts are ~/path in its user's home (windows:~/path is for a WSL device's Windows side)", device)))
		}
	}
	if len(asked) == 0 {
		return rows
	}
	ans, err := checkoutsBridgeAskPC(config, device, checkoutsCached, paths, checkoutsFleetTimeout)
	found, state, detail := readCheckoutsAnswer(device, asked, ans, err)
	if state != "" {
		for _, e := range asked {
			rows = append(rows, checkoutRow(device, e, state, detail))
		}
		return rows
	}
	for _, c := range found {
		rows = append(rows, checkoutPCRow(c))
	}
	return rows
}

// checkoutPCRow marks a row read without fetching so a stale "current" is
// reported as "not-fetched".
func checkoutPCRow(c CheckoutRow) CheckoutRow {
	c.NotFetched = true
	switch {
	case c.State == "current":
		c.State = "not-fetched"
		c.Detail = fmt.Sprintf("level with its last fetch there, which may be old (read over SSH without fetching); its own task pulls it: lmice checkouts schedule on -d %s", c.Device)
	case c.Detail == "":
		c.Detail = checkoutsNotFetched
	default:
		c.Detail = c.Detail + "; " + checkoutsNotFetched
	}
	return c
}

// checkoutsProbeDevice asks a Linux/macOS device and its WSL Windows side for
// `windows:` entries.
func checkoutsProbeDevice(config, device string, entries []string, update bool) []CheckoutRow {
	capability := checkoutsRead
	if update {
		capability = checkoutsUpdate
	}
	var rows []CheckoutRow
	for _, side := range []string{"device", "windows"} {
		var asked, paths []string
		for _, entry := range entries {
			s, p, ok := parseCheckoutEntry(entry)
			if ok && s == side {
				asked = append(asked, entry)
				paths = append(paths, "~/"+p)
			}
		}
		if len(asked) == 0 {
			continue
		}
		ans, err := checkoutsBridgeAsk(config, device, capability, paths, side, checkoutsFleetTimeout)
		found, state, detail := readCheckoutsAnswer(device, asked, ans, err)
		if state != "" {
			for _, e := range asked {
				rows = append(rows, checkoutRow(device, e, state, detail))
			}
			continue
		}
		rows = append(rows, found...)
	}
	return rows
}

// Replaceable in tests so unit tests never touch SSH or real devices.
var (
	checkoutsBridgeAsk   = bridgeAskDefault
	checkoutsBridgeAskPC = bridgeAskPCDefault
	checkoutsIsWindows   = func(config, device string) bool {
		_, machines, err := loadMachinesFrom(config)
		if err != nil {
			return false
		}
		m, err := findMachine(machines, device)
		return err == nil && m.Windows
	}
	checkoutsOriginLookup = func(config string, devices []string) (OriginFleet, error) {
		args := []string{"checkouts", "origin"}
		for _, d := range devices {
			args = append(args, "-d", d)
		}
		if config != "" {
			args = append(args, "--config", config)
		}
		args = append(args, "--format", "json")
		exe, err := os.Executable()
		if err != nil {
			return OriginFleet{}, err
		}
		cmd := exec.Command(exe, args...)
		cmd.Args[0] = "lmice-go"
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return OriginFleet{}, err
		}
		var fleet OriginFleet
		raw := stdout.Bytes()
		if i := bytes.IndexByte(raw, '{'); i >= 0 {
			raw = raw[i:]
		}
		if err := json.Unmarshal(raw, &fleet); err != nil {
			return OriginFleet{}, err
		}
		return fleet, nil
	}
)

func bridgeOffMessage(a bridgeAnswer, device, side, why, said string) string {
	place := device
	install := a.Install
	if side == "windows" {
		place = "the Windows side of " + device
		if a.InstallWindows != "" {
			install = a.InstallWindows
		}
	}
	what := cmp.Or(a.Off, "git management")
	name := cmp.Or(a.Name, a.Command)
	id := cmp.Or(a.ID, a.File)
	switch why {
	case "missing":
		return fmt.Sprintf("%s is off on %s: %s is not installed there; install it with %s",
			what, place, name, strings.ReplaceAll(install, "{device}", device))
	case "disabled":
		return fmt.Sprintf("%s is off on %s: the %s integration is turned off there (lmice integrations enable %s --device %s)",
			what, place, name, id, device)
	default:
		extra := ""
		if said != "" {
			extra = " (" + said + ")"
		}
		return fmt.Sprintf("%s is off on %s: its %s is too old for this%s; update it with %s",
			what, place, a.Command, extra, a.Update)
	}
}

func bridgeSwitchLine(id, say string) string {
	return fmt.Sprintf("if sed -n 's/^disabled *= *//p' \"${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice/integrations.toml\" 2>/dev/null | grep -q '\"%s\"'; then %s; exit 127; fi\n", id, say)
}

func bridgeFindScript(a bridgeAnswer, then string) string {
	c := a.Command
	return bridgeSwitchLine(a.ID, "echo "+bridgeDisabledMarker) + fmt.Sprintf(`b=""
for f in "$(command -v %s 2>/dev/null)" "$HOME/.local/bin/%s" "$HOME/.cargo/bin/%s" "$HOME/go/bin/%s" /opt/homebrew/bin/%s /usr/local/bin/%s /usr/bin/%s; do
  if [ -n "$f" ] && [ -x "$f" ]; then b=$f; break; fi
done
if [ -z "$b" ]; then echo %s; exit 127; fi
%s
`, c, c, c, c, c, c, c, bridgeMissingMarker, then)
}

func bridgeWindowsScript(a bridgeAnswer, args []string, side string) string {
	c := a.Command
	var words, quoted []string
	for _, arg := range args {
		quoted = append(quoted, psQuoted(arg))
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			break
		}
		words = append(words, psQuoted(arg))
	}
	then := fmt.Sprintf("  & $b %s\n  exit $LASTEXITCODE", strings.Join(quoted, " "))
	if side == "windows" {
		then = fmt.Sprintf("  & $b %s --help *> $null\n  if ($LASTEXITCODE -ne 0) { '%s' } else { & $b %s }",
			strings.Join(words, " "), bridgeOldMarker, strings.Join(quoted, " "))
	}
	return fmt.Sprintf(`$ErrorActionPreference = 'SilentlyContinue'
$b = (Get-Command %s -CommandType Application | Select-Object -First 1).Path
if (-not $b) { foreach ($d in '.local\bin', '.cargo\bin', 'go\bin', '.lmice') { $f = Join-Path $HOME "$d\%s.exe"; if (Test-Path $f) { $b = $f; break } } }
if (-not $b -and $env:LOCALAPPDATA) { $f = Join-Path $env:LOCALAPPDATA "lmice\%s.exe"; if (Test-Path $f) { $b = $f } }
if (-not $b) { '%s' } else {
%s
}
`, c, c, c, bridgeMissingMarker, then)
}

func bridgeParseAnswer(a bridgeAnswer, device, side string, code int, stdout, stderr string) (checkoutBridgeAnswer, error) {
	for _, marker := range []struct{ text, why string }{
		{bridgeMissingMarker, "missing"},
		{bridgeDisabledMarker, "disabled"},
		{bridgeOldMarker, "old"},
	} {
		for _, line := range strings.Split(stdout, "\n") {
			if strings.TrimSpace(line) == marker.text {
				return checkoutBridgeAnswer{}, &checkoutBridgeRefused{
					state:  "off",
					detail: bridgeOffMessage(a, device, side, marker.why, ""),
				}
			}
		}
	}
	lastLine := func() string {
		lines := append(strings.Split(stderr, "\n"), strings.Split(stdout, "\n")...)
		for i := len(lines) - 1; i >= 0; i-- {
			if t := strings.TrimSpace(lines[i]); t != "" {
				return t
			}
		}
		return "no answer"
	}
	var values []json.RawMessage
	if start := strings.IndexByte(stdout, '{'); start >= 0 {
		dec := json.NewDecoder(strings.NewReader(stdout[start:]))
		for {
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				break
			}
			values = append(values, v)
		}
	}
	var errMsg string
	var chosen json.RawMessage
	for _, v := range values {
		var probe struct {
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(v, &probe) == nil && probe.Error != nil {
			if errMsg == "" {
				errMsg = cmp.Or(probe.Error.Message, lastLine())
			}
			continue
		}
		if chosen == nil {
			chosen = v
		}
	}
	if chosen == nil {
		if errMsg != "" {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "error", detail: errMsg}
		}
		usageExit := a.UsageExit
		if usageExit == 0 {
			usageExit = 2
		}
		if code == usageExit {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{
				state:  "off",
				detail: bridgeOffMessage(a, device, side, "old", lastLine()),
			}
		}
		if code == 0 {
			said := strings.TrimSpace(strings.TrimSpace(stdout) + "\n" + strings.TrimSpace(stderr))
			raw, _ := json.Marshal(map[string]string{"output": said})
			return checkoutBridgeAnswer{json: raw, text: said}, nil
		}
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "error", detail: fmt.Sprintf("%s: %s", device, lastLine())}
	}
	text := strings.TrimSpace(stderr)
	if a.Text != "" {
		var obj map[string]json.RawMessage
		if json.Unmarshal(chosen, &obj) == nil {
			if raw, ok := obj[a.Text]; ok {
				var s string
				if json.Unmarshal(raw, &s) == nil {
					text = s
				}
			}
		}
	}
	if a.Result != "" {
		var obj map[string]json.RawMessage
		if json.Unmarshal(chosen, &obj) == nil {
			if raw, ok := obj[a.Result]; ok && string(bytes.TrimSpace(raw)) != "null" {
				chosen = raw
			}
		}
	}
	return checkoutBridgeAnswer{json: chosen, text: text}, nil
}

func bridgeCheckLocalData(config, device, capability string) error {
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		if dataMarkedHere() && device == platform.DeviceName("") && overSSH() {
			return &checkoutBridgeRefused{state: "unreachable", detail: dataRefusal(dataShows, "checkouts", device, true)}
		}
		return nil
	}
	m, err := findMachine(machines, device)
	if err != nil {
		return nil
	}
	if msg := boundary(dataShows, "checkouts", m, this, overSSH()); msg != "" {
		return &checkoutBridgeRefused{state: "unreachable", detail: msg}
	}
	return nil
}

func bridgeAskDefault(config, device, capability string, args []string, side string, timeout time.Duration) (checkoutBridgeAnswer, error) {
	home, _ := os.UserHomeDir()
	a, ok := bridgeFor(componentsDir(), capability, disabledIntegrations(home))
	if !ok {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{
			state:  "off",
			detail: fmt.Sprintf("nothing answers %s here: no integration in components/ provides it", capability),
		}
	}
	if err := bridgeCheckLocalData(config, device, capability); err != nil {
		return checkoutBridgeAnswer{}, err
	}
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: err.Error()}
	}
	m := Machine{ID: device}
	if found, ferr := findMachine(machines, device); ferr == nil {
		m = found
	} else if device != this {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: ferr.Error()}
	}
	effectiveSide := side
	if side == "device" && device != this && m.Windows {
		effectiveSide = "pc"
	}
	if effectiveSide != "device" && !a.Windows {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{
			state:  "unreachable",
			detail: fmt.Sprintf("%s runs on Linux and macOS devices", cmp.Or(a.Off, "git management")),
		}
	}
	all := append(append([]string{}, a.Words...), args...)
	all = append(all, a.JSON...)
	if effectiveSide == "pc" {
		script := bridgeWindowsScript(a, all, effectiveSide)
		argv, stdin := windowsCommandOn(m, this, script)
		stdout, stderr, r, runErr := commandOn(m, this, argv, stdin, timeout)
		if runErr != nil {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: runErr.Error()}
		}
		return bridgeParseAnswer(a, device, effectiveSide, r.Code, stdout, stderr)
	}
	var script string
	if effectiveSide == "windows" {
		ps := bridgeWindowsScript(a, all, effectiveSide)
		script = bridgeSwitchLine(a.ID, "echo "+bridgeDisabledMarker) + wslInteropFn +
			"win <<" + "'" + wslInteropEnd + "'\n" + powershellStdin(ps) + wslInteropEnd + "\n"
	} else {
		var q []string
		for _, w := range all {
			q = append(q, shellQuote(w))
		}
		script = bridgeFindScript(a, "exec \"$b\" "+strings.Join(q, " "))
	}
	var stdout, stderr string
	var r ran
	if device == this {
		cmd := exec.Command("sh", "-c", script)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: err.Error()}
		}
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					r.Code = ee.ExitCode()
				} else {
					return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: err.Error()}
				}
			}
			stdout, stderr = outBuf.String(), errBuf.String()
		case <-time.After(timeout):
			_ = cmd.Process.Kill()
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: fmt.Sprintf("no answer within %d s", int(timeout.Seconds()))}
		}
	} else {
		var runErr error
		stdout, stderr, r, runErr = commandOn(m, this, []string{"sh", "-s"}, script, timeout)
		if runErr != nil {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: runErr.Error()}
		}
	}
	return bridgeParseAnswer(a, device, effectiveSide, r.Code, stdout, stderr)
}

func bridgeAskPCDefault(config, device, capability string, args []string, timeout time.Duration) (checkoutBridgeAnswer, error) {
	home, _ := os.UserHomeDir()
	a, ok := bridgeFor(componentsDir(), capability, disabledIntegrations(home))
	if !ok {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{
			state:  "off",
			detail: fmt.Sprintf("nothing answers %s here: no integration in components/ provides it", capability),
		}
	}
	if err := bridgeCheckLocalData(config, device, capability); err != nil {
		return checkoutBridgeAnswer{}, err
	}
	if !a.Windows {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{
			state:  "unreachable",
			detail: fmt.Sprintf("%s runs on Linux and macOS devices", cmp.Or(a.Off, "git management")),
		}
	}
	this, machines, err := loadMachinesFrom(config)
	if err != nil {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: err.Error()}
	}
	m, err := findMachine(machines, device)
	if err != nil {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: err.Error()}
	}
	all := append(append([]string{}, a.Words...), args...)
	all = append(all, a.JSON...)
	script := bridgeWindowsScript(a, all, "pc")
	argv, stdin := windowsCommandOn(m, this, script)
	stdout, stderr, r, runErr := commandOn(m, this, argv, stdin, timeout)
	if runErr != nil {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "unreachable", detail: runErr.Error()}
	}
	return bridgeParseAnswer(a, device, "pc", r.Code, stdout, stderr)
}

func collectFleetCheckouts(config, device string, update bool) ([]CheckoutRow, error) {
	list, err := declaredCheckouts(device)
	if err != nil {
		return nil, err
	}
	var rows []CheckoutRow
	for _, item := range list {
		if checkoutsIsWindows(config, item.device) {
			rows = append(rows, checkoutsProbePC(config, item.device, item.entries)...)
		} else {
			rows = append(rows, checkoutsProbeDevice(config, item.device, item.entries, update)...)
		}
	}
	return rows, nil
}

func checkoutsFleetReport(rows []CheckoutRow) CheckoutsReport {
	if rows == nil {
		rows = []CheckoutRow{}
	}
	count := func(state string) int {
		n := 0
		for _, c := range rows {
			if c.State == state {
				n++
			}
		}
		return n
	}
	current := count("current") + count("followed")
	behind := count("behind")
	rewritten := count("rewritten")
	notFetched := count("not-fetched")
	rewrittenPart := ""
	if rewritten > 0 {
		rewrittenPart = fmt.Sprintf("%d with a rewritten upstream that update follows, ", rewritten)
	}
	notFetchedPart := ""
	if notFetched > 0 {
		notFetchedPart = fmt.Sprintf("%d not fetched (as of an older fetch), ", notFetched)
	}
	attention := len(rows) - current - behind - rewritten - notFetched
	return CheckoutsReport{
		SchemaVersion: checkoutsSchema,
		Checkouts:     rows,
		Detail: fmt.Sprintf("%d checkout(s): %d up to date, %d behind, %s%s%d need attention",
			len(rows), current, behind, rewrittenPart, notFetchedPart, attention),
	}
}

func markOldCheckouts(rows []CheckoutRow, fleet OriginFleet) {
	for _, d := range fleet.Devices {
		for _, row := range d.Checkouts {
			if row.State != "old" {
				continue
			}
			for i := range rows {
				c := &rows[i]
				if c.Device == d.Device && c.Entry == row.Path &&
					!slices.Contains([]string{"missing", "error", "unreachable", "off"}, c.State) {
					c.State = "old-remote"
					c.Detail = row.Detail
					break
				}
			}
		}
	}
}

func markOldCheckoutRemotes(config string, rows []CheckoutRow) {
	var devices []string
	for _, c := range rows {
		side, _, ok := parseCheckoutEntry(c.Entry)
		if !c.NotFetched && ok && side == "device" && !slices.Contains(devices, c.Device) {
			devices = append(devices, c.Device)
		}
	}
	if len(devices) == 0 {
		return
	}
	if fleet, err := checkoutsOriginLookup(config, devices); err == nil {
		markOldCheckouts(rows, fleet)
	}
}

func checkoutFastForwardable(c CheckoutRow) bool {
	return ((c.State == "behind" && c.Changed == 0) || c.State == "rewritten") && !c.NotFetched
}

func checkoutNotFetchedNote(rows []CheckoutRow) string {
	var order []string
	counts := map[string]int{}
	for _, c := range rows {
		if !c.NotFetched {
			continue
		}
		if _, seen := counts[c.Device]; !seen {
			order = append(order, c.Device)
		}
		counts[c.Device]++
	}
	if len(order) == 0 {
		return ""
	}
	var parts []string
	for _, d := range order {
		parts = append(parts, fmt.Sprintf("%d on %s", counts[d], d))
	}
	return fmt.Sprintf("not from here: %s, read without fetching; a Windows PC's own task pulls its checkouts (lmice checkouts schedule on -d PC)",
		strings.Join(parts, ", "))
}

func checkoutsFleetText(r CheckoutsReport) string {
	lines := []string{r.Detail}
	for _, c := range r.Checkouts {
		lines = append(lines, fmt.Sprintf("  %-14s %-40s %-11s %s", c.Device, c.Entry, c.State, c.Detail))
		if c.Upstream != "" {
			lines = append(lines, fmt.Sprintf("  %-14s %-40s %-11s newest: %s", "", "", "", c.Upstream))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func checkoutsFleetStatus(config, device string) (CheckoutsReport, error) {
	rows, err := collectFleetCheckouts(config, device, false)
	if err != nil {
		return CheckoutsReport{}, err
	}
	markOldCheckoutRemotes(config, rows)
	return checkoutsFleetReport(rows), nil
}

func runCheckoutsFleet(opts cli.Options, out io.Writer, update bool) error {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice checkouts takes at most one device: -d D")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	if !update {
		r, err := checkoutsFleetStatus(opts.Config, device)
		if err != nil {
			return err
		}
		if opts.JSON {
			if err := cli.WriteJSON(out, r); err != nil {
				return err
			}
		} else {
			if _, err := io.WriteString(out, checkoutsFleetText(r)); err != nil {
				return err
			}
		}
		for _, c := range r.Checkouts {
			if !slices.Contains([]string{"current", "behind", "rewritten", "followed"}, c.State) {
				return cli.Answered{Err: cli.ErrFound}
			}
		}
		return nil
	}
	before, err := checkoutsFleetStatus(opts.Config, device)
	if err != nil {
		return err
	}
	var behind []CheckoutRow
	for _, c := range before.Checkouts {
		if checkoutFastForwardable(c) {
			behind = append(behind, c)
		}
	}
	pcs := checkoutNotFetchedNote(before.Checkouts)
	var after CheckoutsReport
	if len(behind) == 0 {
		if pcs != "" {
			fmt.Fprintf(os.Stderr, "lmice: %s\n", pcs)
		}
		after = before
	} else {
		var parts []string
		for _, c := range behind {
			if c.State == "rewritten" {
				parts = append(parts, fmt.Sprintf("%s on %s (follow its rewritten upstream; the old history to a bundle beside it)", c.Entry, c.Device))
			} else {
				parts = append(parts, fmt.Sprintf("%s on %s (%d commit(s))", c.Entry, c.Device, c.Behind))
			}
		}
		extra := ""
		if pcs != "" {
			extra = " (" + pcs + ")"
		}
		question := fmt.Sprintf("Fast-forward %s%s?", strings.Join(parts, ", "), extra)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		var uerr error
		defer func() { changes.RecordApproved("checkouts.update", question, uerr) }()
		rows, rerr := collectFleetCheckouts(opts.Config, device, true)
		if rerr != nil {
			uerr = rerr
			return rerr
		}
		after = checkoutsFleetReport(rows)
	}
	if opts.JSON {
		return cli.WriteJSON(out, after)
	}
	_, err = io.WriteString(out, checkoutsFleetText(after))
	return err
}
