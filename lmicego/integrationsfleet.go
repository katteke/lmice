// lmice integrations on Linux: every integration in components/ (this
// build's, then the owner's own beside the fleet file), each installed or
// not, turned off or on, its one read-only health check and what it found;
// -d DEVICE and --fleet ask each device's own lmice; enable|disable ID turns
// one on or off (asked first, recorded). Its text and JSON are those of the
// Rust lmice's integrations.rs (goldens in testdata/integrations), whose
// schema the Go-only lmice's own report (integrationslocal.go) shares.
// Every product is data: its component file's [bridge] and [health];
// nothing here names one.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const integrationsFleetSchema = "linuxmice.integrations.fleet.v1"

// The health check's limits: a QA tool's check starts a browser (about a
// second at full speed, 4.9 s on a server in power-saver with a build
// running), and a slow machine is not a broken tool.
const (
	integrationProbeTimeout = 30 * time.Second
	integrationDetailMax    = 160
	integrationsRemoteWait  = 30 * time.Second
)

// FleetIntegrationsReport is lmice integrations -d/--fleet's answer.
type FleetIntegrationsReport struct {
	SchemaVersion string               `json:"schema_version"`
	Devices       []DeviceIntegrations `json:"devices"`
}

// DeviceIntegrations is one device's answer: ok, offline,
// endpoint-outdated, no lmice, not for Windows or error.
type DeviceIntegrations struct {
	Device string              `json:"device"`
	Status string              `json:"status"`
	Detail string              `json:"detail"`
	Report *IntegrationsReport `json:"report"`
}

// integrationProduct is what a component file's [bridge] and [health] say
// for lmice integrations.
type integrationProduct struct {
	// ID is the component file's name, the id lmice integrations uses.
	ID, Name string
	bridge   integrationBridge
	// check is its [health] when that declares one (command or http).
	check *integrationCheck
}

// integrationBridge is the part of a component's [bridge] read here.
type integrationBridge struct {
	Command string   `toml:"command"`
	Setup   string   `toml:"setup"`
	Health  []string `toml:"health"`
	// DetailLine: only the health line starting with it is shown, so a
	// status that also prints codes or tokens never leaks them.
	DetailLine string `toml:"detail_line"`
	// BrokenWhen: health output with it means the tool cannot do its work.
	BrokenWhen string   `toml:"broken_when"`
	Repair     string   `toml:"repair"`
	Config     []string `toml:"config"`
	Purpose    string   `toml:"purpose"`
	Agent      string   `toml:"agent"`
}

// integrationCheck is a component's [health].
type integrationCheck struct {
	Kind      string `toml:"kind"`
	ReadOnly  bool   `toml:"read_only"`
	TimeoutMS int64  `toml:"timeout_ms"`
	Command   struct {
		Executable string   `toml:"executable"`
		Args       []string `toml:"args"`
	} `toml:"command"`
	HTTP struct {
		URL            string `toml:"url"`
		ExpectedStatus int64  `toml:"expected_status"`
	} `toml:"http"`
}

// probe is the arguments of its health command: [health.command]'s, else
// [bridge] health's; none for an HTTP check.
func (p integrationProduct) probe() []string {
	if p.check != nil {
		if p.check.Kind == "command" {
			return p.check.Command.Args
		}
		return nil
	}
	return p.bridge.Health
}

// integrationProductIn reads one component file; nil without a [bridge],
// an error for one lmice cannot use (said on stderr, as the Rust lmice
// did, and left out).
func integrationProductIn(id, text string) (*integrationProduct, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("components/%s.toml: %v", id, err)
	}
	// Keys the Rust lmice did not know, or needed and are missing, before
	// anything else, as its serde read of the whole file refused them.
	if why := componentShapeError(doc); why != "" {
		return nil, fmt.Errorf("components/%s.toml: %s", id, why)
	}
	table, ok := doc["bridge"].(map[string]any)
	if !ok {
		return nil, nil
	}
	p := integrationProduct{ID: id}
	p.Name, _ = doc["display_name"].(string)
	if _, err := toml.Decode(table, &p.bridge); err != nil {
		return nil, fmt.Errorf("components/%s.toml: [bridge] %v", id, err)
	}
	if !cli.PlainName(id) || !cli.PlainName(p.bridge.Command) {
		return nil, fmt.Errorf("components/%s.toml: [bridge] command %q is not a plain name", id, p.bridge.Command)
	}
	if health, ok := doc["health"].(map[string]any); ok {
		c := integrationCheck{}
		c.HTTP.ExpectedStatus = 200
		if _, err := toml.Decode(health, &c); err != nil {
			return nil, fmt.Errorf("components/%s.toml: [health] %v", id, err)
		}
		if why := c.invalid(); why != "" {
			return nil, fmt.Errorf("components/%s.toml: [health] %s", id, why)
		}
		if c.Kind != "none" {
			p.check = &c
		}
	}
	if p.check != nil && len(p.bridge.Health) > 0 {
		return nil, fmt.Errorf("components/%s.toml: [bridge] health is read only when [health] kind is none; keep one of the two", id)
	}
	return &p, nil
}

// isAbsCrossPlatform reports whether p is an absolute path on either POSIX
// (leading '/') or the current OS, so built-in Linux component manifests
// validate cleanly when parsed on Windows.
func isAbsCrossPlatform(p string) bool {
	return strings.HasPrefix(p, "/") || filepath.IsAbs(p)
}

// invalid says why a [health] cannot be run, as the component format's
// rules (linuxmice-component's HealthCheck::validate) say it.
func (c integrationCheck) invalid() string {
	command, http := c.Command.Executable != "", c.HTTP.URL != ""
	secret := slices.ContainsFunc(c.Command.Args, func(a string) bool {
		a = strings.ToLower(a)
		return slices.ContainsFunc([]string{"password", "token", "secret", "api-key", "api_key", "apikey"}, func(m string) bool { return strings.Contains(a, m) })
	})
	switch {
	case c.Kind != "none" && c.Kind != "command" && c.Kind != "http":
		return fmt.Sprintf("unknown health kind %q", c.Kind)
	case !c.ReadOnly:
		return "health probe must declare read_only = true"
	case c.TimeoutMS < 50 || c.TimeoutMS > 5000:
		return "health timeout_ms must be between 50 and 5000"
	case c.Kind == "none" && (command || http):
		return "health kind none cannot include command or http configuration"
	case c.Kind == "command" && http:
		return "command health probe cannot include http configuration"
	case c.Kind == "command" && !command:
		return "command health probe requires health.command"
	case c.Kind == "command" && !isAbsCrossPlatform(c.Command.Executable):
		return "health command executable must be an absolute path"
	case c.Kind == "command" && (strings.ContainsRune(c.Command.Executable, 0) || slices.ContainsFunc(c.Command.Args, func(a string) bool { return strings.ContainsRune(a, 0) })):
		return "health command contains a NUL byte"
	case c.Kind == "command" && secret:
		return "health command arguments must not name or carry secret values"
	case c.Kind == "http" && command:
		return "HTTP health probe cannot include command configuration"
	case c.Kind == "http" && !http:
		return "HTTP health probe requires health.http"
	case c.Kind == "http" && (c.HTTP.ExpectedStatus < 100 || c.HTTP.ExpectedStatus > 599):
		return "health HTTP expected_status must be between 100 and 599"
	case c.Kind == "http" && !loopbackHTTPURL(c.HTTP.URL):
		return "health HTTP URL must use plain HTTP on localhost, 127.0.0.1, or [::1]"
	}
	return ""
}

// loopbackHTTPURL: plain HTTP on localhost, 127.0.0.1 or [::1], a port if
// any from 1 to 65535, no query or fragment.
func loopbackHTTPURL(url string) bool {
	rest, ok := strings.CutPrefix(url, "http://")
	if !ok || strings.ContainsAny(url, "\r\n\x00?#") {
		return false
	}
	authority, _, _ := strings.Cut(rest, "/")
	host, port, hasPort := strings.Cut(authority, ":")
	if inner, ok := strings.CutPrefix(authority, "["); ok {
		var suffix string
		if host, suffix, ok = strings.Cut(inner, "]"); !ok {
			return false
		}
		if port, hasPort = strings.CutPrefix(suffix, ":"); suffix != "" && !hasPort {
			return false
		}
	}
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false
	}
	if !hasPort {
		return true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0 && strings.Trim(port, "0123456789") == ""
}

// integrationProducts is every integration in components/, in the bridge's
// order (toolComponentFiles: this build's, then the owner's own).
var integrationProducts = func() []integrationProduct {
	var out []integrationProduct
	for _, path := range toolComponentFiles() {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		p, err := integrationProductIn(strings.TrimSuffix(filepath.Base(path), ".toml"), string(raw))
		if err != nil {
			fmt.Fprintln(os.Stderr, "lmice:", err)
		}
		if p != nil {
			out = append(out, *p)
		}
	}
	return out
}

// integrationsSettingsPath is where integrations are turned off:
// LINUXMICE_INTEGRATIONS_CONFIG, else integrations.toml in the XDG config
// folder (lmice.toml's [integrations] after lmice config move, settings.go).
func integrationsSettingsPath(home string) string {
	if path := os.Getenv("LINUXMICE_INTEGRATIONS_CONFIG"); path != "" {
		return path
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "linuxmice", "integrations.toml")
}

// integrationsDisabled is the ids turned off in the settings at path; none
// when there are none.
func integrationsDisabled(path string) ([]string, error) {
	raw, err := settingsFile("integrations", path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var s struct {
		Disabled []string `toml:"disabled"`
	}
	doc, err := toml.Parse(string(raw))
	if err == nil {
		_, err = toml.Decode(doc, &s)
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return s.Disabled, nil
}

// integrationsHere is this device's report.
func integrationsHere(home, device string) (IntegrationsReport, error) {
	path := integrationsSettingsPath(home)
	disabled, err := integrationsDisabled(path)
	if err != nil {
		return IntegrationsReport{}, err
	}
	report := IntegrationsReport{SchemaVersion: integrationsSchema, Device: device, Settings: path, Integrations: []IntegrationState{}}
	for _, p := range integrationProducts() {
		report.Integrations = append(report.Integrations, inspectIntegration(p, home, slices.Contains(disabled, p.ID)))
	}
	return report, nil
}

// integrationBinary looks on PATH and in the usual per-user and system
// folders, as fleet commands run without a login shell's PATH.
func integrationBinary(name, home string) string {
	dirs := filepath.SplitList(os.Getenv("PATH"))
	dirs = append(dirs, filepath.Join(home, ".local/bin"), filepath.Join(home, ".cargo/bin"), filepath.Join(home, "go/bin"), "/usr/local/bin", "/usr/bin")
	candidates := []string{name}
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		candidates = []string{name + ".exe", name}
	}
	for _, dir := range dirs {
		for _, cand := range candidates {
			if path := filepath.Join(dir, cand); integrationExecutable(path) {
				// As Rust's Path::join gives it: an empty PATH entry is the
				// name alone.
				if dir == "" {
					return cand
				}
				return path
			}
		}
	}
	return ""
}

func integrationExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode()&0o111 != 0
}

func inspectIntegration(p integrationProduct, home string, disabled bool) IntegrationState {
	s := IntegrationState{ID: p.ID, DisplayName: p.Name, Purpose: p.bridge.Purpose, Agent: p.bridge.Agent}
	s.Configured = len(p.bridge.Config) == 0
	for _, c := range p.bridge.Config {
		if !filepath.IsAbs(c) {
			c = filepath.Join(home, c)
		}
		if _, err := os.Stat(c); err == nil {
			s.Configured = true
		}
	}
	binary := integrationBinary(p.bridge.Command, home)
	if binary == "" && p.check != nil && p.check.Kind == "command" && integrationExecutable(p.check.Command.Executable) {
		binary = p.check.Command.Executable
	}
	switch {
	case binary == "":
		s.State, s.Detail, s.Hint = "not-installed", p.bridge.Command+" is not on this device", p.bridge.Setup
		return s
	case disabled:
		s.State, s.Detail, s.Hint = "disabled", "turned off for lmice on this device", "lmice integrations enable "+p.ID
	default:
		detail, findings, failed := checkIntegration(binary, p, home)
		if failed == nil {
			s.State, s.Detail, s.Hint, s.Findings = "active", detail, "lmice integrations disable "+p.ID, findings
			break
		}
		s.State, s.Detail, s.Hint = failed.state, failed.detail, failed.byHand
		if p.bridge.Repair != "" {
			s.Hint = p.bridge.Repair
		}
	}
	s.Binary = &binary
	return s
}

// integrationFailed is a failed check: the state, why, and the command
// that shows it by hand.
type integrationFailed struct{ state, detail, byHand string }

// checkIntegration runs the tool's one health check: the component file's
// [health] when it declares one, else [bridge] health with the bridge's
// command found at binary. Its detail and, when it answers in JSON, its
// findings.
func checkIntegration(binary string, p integrationProduct, home string) (string, []HealthFinding, *integrationFailed) {
	probe := p.probe()
	byHand := func(program string) string {
		return strings.TrimRightFunc("run "+program+" "+strings.Join(probe, " "), unicode.IsSpace)
	}
	unhealthy := func(detail, program string) *integrationFailed {
		return &integrationFailed{"unhealthy", detail, byHand(program)}
	}
	c := p.check
	switch {
	case c == nil && len(probe) == 0:
		return "", nil, nil
	case c == nil:
		detail, findings, err := runIntegrationProbe(binary, p, integrationProbeTimeout)
		if err != nil {
			return "", nil, unhealthy(err.Error(), p.bridge.Command)
		}
		return detail, findings, nil
	case c.Kind == "http":
		state, detail := integrationHTTP(c.HTTP.URL, int(c.HTTP.ExpectedStatus), time.Duration(c.TimeoutMS)*time.Millisecond)
		switch state {
		case "healthy":
			return detail, nil, nil
		case "unavailable":
			// Nothing answers: the program is here but its service does not
			// run (a device that keeps it for a rebuild, or a service that
			// stopped). Not an Attention item, as a device may keep a
			// service off by choice; a wrong answer is unhealthy.
			return "", nil, &integrationFailed{"stopped", detail, "curl -sS " + c.HTTP.URL}
		}
		return "", nil, &integrationFailed{"unhealthy", detail, "curl -sS " + c.HTTP.URL}
	}
	program := integrationHealthProgram(c.Command.Executable, home)
	if program == "" {
		return "", nil, unhealthy(c.Command.Executable+" is not on this device", c.Command.Executable)
	}
	detail, findings, err := runIntegrationProbe(program, p, time.Duration(c.TimeoutMS)*time.Millisecond)
	if err != nil {
		return "", nil, unhealthy(err.Error(), program)
	}
	return detail, findings, nil
}

// integrationHealthProgram is where [health.command]'s program is here: its
// declared absolute path (where a package puts it) when that is an
// executable file, else the same file name where integrationBinary looks
// (where lmice's own installs put a tool): never a path from elsewhere.
func integrationHealthProgram(executable, home string) string {
	if integrationExecutable(executable) {
		return executable
	}
	return integrationBinary(filepath.Base(executable), home)
}

// runIntegrationProbe runs a health command (p's probe with program): its
// detail and, when it answers in JSON, its findings; an error says why it
// does not work.
func runIntegrationProbe(program string, p integrationProduct, timeout time.Duration) (string, []HealthFinding, error) {
	a, err := integrationsHealth(program, p.probe(), timeout)
	var exit *exec.ExitError
	switch {
	case a.timedOut:
		return "", nil, fmt.Errorf("probe timed out after %dms", timeout.Milliseconds())
	case err != nil && !errors.As(err, &exit):
		return "", nil, errors.New("start bounded command: " + rustIOError(err))
	}
	stdout := strings.ToValidUTF8(string(a.stdout), "�")
	text := stdout + strings.ToValidUTF8(a.stderr, "�")
	// A health command that answers in JSON: its detail and findings.
	if detail, findings, ok := integrationHealthJSON(stdout); ok {
		if detail == "" {
			detail = "answers"
		} else {
			detail = integrationFirstLine(detail)
		}
		if err != nil {
			return "", nil, errors.New(detail)
		}
		if p.bridge.BrokenWhen != "" && strings.Contains(stdout, p.bridge.BrokenWhen) {
			return "", nil, errors.New(detail)
		}
		return detail, findings, nil
	}
	detail := integrationFirstLine(text)
	if prefix := p.bridge.DetailLine; prefix != "" {
		detail = ""
		for _, line := range strings.Split(text, "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, prefix) {
				detail = integrationFirstLine(line)
				break
			}
		}
		if err != nil {
			return "", nil, errors.New("status command failed")
		}
	}
	if err != nil {
		return "", nil, errors.New(detail)
	}
	if p.bridge.BrokenWhen != "" && strings.Contains(detail, p.bridge.BrokenWhen) {
		return "", nil, errors.New(detail)
	}
	return detail, nil, nil
}

// integrationHealthJSON is a health command's answer in JSON: its detail
// and findings; false when stdout does not start with a JSON object. A second
// trailing JSON object (such as a tool's {"error":...} trailer on exit 4)
// is allowed; when detail is empty, failing checks or the trailing error
// message are used so callers do not fall back to a raw "{".
func integrationHealthJSON(stdout string) (string, []HealthFinding, bool) {
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(stdout)))
	var answer map[string]json.RawMessage
	if dec.Decode(&answer) != nil || answer == nil {
		return "", nil, false
	}
	var detail string
	_ = json.Unmarshal(answer["detail"], &detail)
	if strings.TrimSpace(detail) == "" {
		var checks []struct {
			Name   string `json:"name"`
			Detail string `json:"detail"`
			OK     bool   `json:"ok"`
		}
		if json.Unmarshal(answer["checks"], &checks) == nil {
			var bad []string
			for _, c := range checks {
				if !c.OK {
					if c.Name != "" && c.Detail != "" {
						bad = append(bad, c.Name+": "+c.Detail)
					} else if c.Detail != "" {
						bad = append(bad, c.Detail)
					} else if c.Name != "" {
						bad = append(bad, c.Name)
					}
				}
			}
			detail = strings.Join(bad, "; ")
		}
	}
	var trailer struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if strings.TrimSpace(detail) == "" && dec.Decode(&trailer) == nil {
		detail = trailer.Error.Message
	}
	var findings []HealthFinding
	if json.Unmarshal(answer["findings"], &findings) != nil {
		findings = nil
	}
	return detail, findings, true
}

// integrationFirstLine is text's first line that is not blank, trimmed, at most
// integrationDetailMax characters.
func integrationFirstLine(text string) string {
	line := ""
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			line = l
			break
		}
	}
	if r := []rune(line); len(r) > integrationDetailMax {
		return string(r[:integrationDetailMax]) + "…"
	}
	return line
}

// rustIOError is an operating system error as the Rust lmice said it
// ("No such file or directory (os error 2)").
func rustIOError(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err.Error()
	}
	text := errno.Error()
	if text != "" {
		text = strings.ToUpper(text[:1]) + text[1:]
	}
	return fmt.Sprintf("%s (os error %d)", text, int(errno))
}

// integrationHTTP is one GET to the loopback address of a [health.http]:
// healthy, unhealthy (another status) or unavailable (nothing answers
// there), and a detail line, as linuxmice-component's probe_http.
func integrationHTTP(url string, expected int, timeout time.Duration) (string, string) {
	rest, ok := strings.CutPrefix(url, "http://")
	if !ok || strings.ContainsAny(url, "\r\n\x00") {
		return "unavailable", "declared HTTP target is invalid"
	}
	authority, path, found := strings.Cut(rest, "/")
	path = "/" + path
	if !found {
		path = "/"
	}
	if authority == "" {
		return "unavailable", "declared HTTP target is invalid"
	}
	hasPort := strings.Contains(authority, ":")
	if inner, ok := strings.CutPrefix(authority, "["); ok {
		_, suffix, closed := strings.Cut(inner, "]")
		hasPort = closed && strings.HasPrefix(suffix, ":")
	}
	if !hasPort {
		authority += ":80"
	}
	address := ""
	if host, port, err := net.SplitHostPort(authority); err == nil {
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			ips, _ := net.LookupIP(host)
			for _, ip := range ips {
				if ip.IsLoopback() {
					address = net.JoinHostPort(ip.String(), port)
					break
				}
			}
		}
	}
	if address == "" {
		return "unavailable", "declared HTTP target did not resolve to loopback"
	}
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return "unavailable", "declared HTTP endpoint is unavailable: " + rustNetError(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	request := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: lmice/%s\r\n\r\n", path, authority, Version)
	if _, err := io.WriteString(conn, request); err != nil {
		return "unavailable", "declared HTTP probe write failed: " + rustNetError(err)
	}
	first, err := bufio.NewReader(io.LimitReader(conn, 1024)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "unavailable", "declared HTTP probe read failed: " + rustNetError(err)
	}
	fields := strings.Fields(first)
	status := -1
	if len(fields) > 1 {
		if n, err := strconv.ParseUint(fields[1], 10, 16); err == nil {
			status = int(n)
		}
	}
	switch {
	case status == expected:
		return "healthy", fmt.Sprintf("declared HTTP endpoint returned %d", status)
	case status >= 0:
		return "unhealthy", fmt.Sprintf("declared HTTP endpoint returned %d; expected %d", status, expected)
	}
	return "unavailable", "declared HTTP endpoint returned an invalid status line"
}

// rustNetError is a socket error as the Rust lmice said it: a timeout as
// its connect or its read did.
func rustNetError(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Timeout() {
		if op.Op == "dial" {
			return "connection timed out"
		}
		return rustIOError(syscall.EAGAIN)
	}
	return rustIOError(err)
}

// integrationChange is enable|disable ID.
type integrationChange struct {
	id      string
	enabled bool
}

// setIntegration turns one integration on or off for this device and
// returns the new report.
func setIntegration(home, device string, change integrationChange) (IntegrationsReport, error) {
	if err := knownIntegration(change.id); err != nil {
		return IntegrationsReport{}, err
	}
	path := integrationsSettingsPath(home)
	disabled, err := integrationsDisabled(path)
	if err != nil {
		return IntegrationsReport{}, err
	}
	disabled = slices.DeleteFunc(disabled, func(id string) bool { return id == change.id })
	if !change.enabled {
		disabled = append(disabled, change.id)
		slices.Sort(disabled)
	}
	quoted := make([]string, len(disabled))
	for i, id := range disabled {
		quoted[i] = toml.Quote(id)
	}
	text := []byte("# Optional LinuxMice integrations this device should not use.\ndisabled = [" + strings.Join(quoted, ", ") + "]\n")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return IntegrationsReport{}, fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, text, 0o644); err != nil {
		return IntegrationsReport{}, fmt.Errorf("write %s: %w", path, err)
	}
	// lmice.toml's [integrations] too, when it is there (settings.go).
	if err := settingsFileWritten("integrations", path, text); err != nil {
		return IntegrationsReport{}, err
	}
	return integrationsHere(home, device)
}

func knownIntegration(id string) error {
	var ids []string
	for _, p := range integrationProducts() {
		if p.ID == id {
			return nil
		}
		ids = append(ids, p.ID)
	}
	return fmt.Errorf("unknown integration %q; known: %s", id, strings.Join(ids, ", "))
}

// integrationsOnDevices asks each device (every fleet device when none is
// named) at once, making change there first when one is given; a device
// that does not answer never fails the whole view.
func integrationsOnDevices(fleet *toolsFleet, home string, devices []string, change *integrationChange) (FleetIntegrationsReport, error) {
	if len(devices) == 0 {
		names, err := fleet.devices()
		if err != nil {
			return FleetIntegrationsReport{}, err
		}
		devices = names
	}
	// The fleet is read once, before the devices are asked at once.
	if slices.ContainsFunc(devices, func(d string) bool { return d != fleet.this }) {
		_ = fleet.load()
	}
	report := FleetIntegrationsReport{SchemaVersion: integrationsFleetSchema, Devices: make([]DeviceIntegrations, len(devices))}
	var wg sync.WaitGroup
	for i, d := range devices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report.Devices[i] = deviceIntegrations(fleet, home, d, change)
		}()
	}
	wg.Wait()
	return report, nil
}

// integrationsRun runs the line on a device that asks its lmice (a
// variable for tests).
var integrationsRun = runOn

// deviceIntegrations is one device's report: this device's read here, any
// other's from its own lmice over the fleet's SSH.
func deviceIntegrations(fleet *toolsFleet, home, device string, change *integrationChange) DeviceIntegrations {
	failed := func(status, detail string) DeviceIntegrations {
		return DeviceIntegrations{Device: device, Status: status, Detail: detail}
	}
	if device == fleet.this {
		var report IntegrationsReport
		var err error
		if change != nil {
			report, err = setIntegration(home, device, *change)
		} else {
			report, err = integrationsHere(home, device)
		}
		if err != nil {
			return failed("error", err.Error())
		}
		return DeviceIntegrations{Device: device, Status: "ok", Report: &report}
	}
	var m *Machine
	if err := fleet.load(); err != nil {
		return failed("offline", err.Error())
	}
	for i := range fleet.machines {
		// A fleet device of that name before a server of it.
		if fleet.machines[i].ID == device && (m == nil || m.Kind == "server") {
			m = &fleet.machines[i]
		}
	}
	switch {
	case m == nil:
		return failed("offline", "unknown fleet device: "+device)
	case runOnAway(*m, fleet.this) != "":
		// Offline or held before what it is, as the Rust lmice's fleet
		// exec said.
		return failed("offline", runOnAway(*m, fleet.this))
	case m.Windows && m.Kind != "server":
		return failed("not for Windows", device+" is a Windows device (PowerShell over SSH, no Linux side): this lmice command needs Linux. On it work: fleet status, exec, send, fetch and join; windows (run, space, ssh); health; hardware; services (logs, restart); ports; inventory; tweaks; intrusion; space; ssh; browsers; schedules")
	}
	// The id is a known one before it reaches this line.
	arguments := "integrations --format json"
	if change != nil {
		// Approved here already: the device's lmice must not ask again.
		arguments = fmt.Sprintf("--yes integrations %s %s --format json", map[bool]string{true: "enable", false: "disable"}[change.enabled], change.id)
	}
	script := fmt.Sprintf(`for path in "$HOME/.local/bin/lmice" /usr/local/bin/lmice /usr/bin/lmice; do if test -x "$path"; then exec "$path" %s; fi; done; echo 'lmice is not installed' >&2; exit 127`, arguments)
	r := integrationsRun(*m, fleet.this, []string{"sh -c " + shellQuote(script)}, "", integrationsRemoteWait)
	switch {
	case !r.Started:
		return failed("offline", r.Err.Error())
	case r.Code == 255:
		// ssh itself exits 255 when the device cannot be reached.
		return failed("offline", integrationFirstLine(r.Stderr))
	case r.Code == 127:
		// A server lmice reaches without running there (a VPS) has no
		// lmice of its own to report what it has.
		return failed("no lmice", device+" has no lmice: its integrations are what the lmice installed there finds")
	case r.Err != nil || r.TimedOut:
		return failed("endpoint-outdated", "install a current lmice on "+device+": "+integrationFirstLine(r.Stderr))
	}
	var report IntegrationsReport
	if json.Unmarshal([]byte(r.Stdout), &report) != nil || report.SchemaVersion != integrationsSchema {
		return failed("endpoint-outdated", device+" returned an unrecognised integrations report")
	}
	report.Device = device
	return DeviceIntegrations{Device: device, Status: "ok", Report: &report}
}

// runIntegrationsLinux is lmice integrations on Linux.
func runIntegrationsLinux(opts cli.Options, out io.Writer) (err error) {
	usage := " (usage: lmice integrations [enable|disable ID] [-d DEVICE]... [--fleet] [-o json])"
	var change *integrationChange
	switch {
	case len(opts.Rest) == 0:
	case opts.Rest[0] != "enable" && opts.Rest[0] != "disable":
		return cli.UsageError(fmt.Sprintf("lmice integrations: unexpected %q%s", opts.Rest[0], usage))
	case len(opts.Rest) != 2:
		return cli.UsageError(fmt.Sprintf("lmice integrations %s takes one ID%s", opts.Rest[0], usage))
	default:
		change = &integrationChange{opts.Rest[1], opts.Rest[0] == "enable"}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	fleet := newToolsFleet(opts.Config)
	if change != nil {
		place := "this device"
		switch {
		case opts.Fleet:
			place = "every device"
		case len(opts.Devices) > 0:
			place = strings.Join(opts.Devices, ", ")
		}
		verb := map[bool]string{true: "Let lmice use", false: "Stop lmice using"}[change.enabled]
		question := fmt.Sprintf("%s %s on %s?", verb, change.id, place)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		defer func() { changes.RecordApproved("integrations."+opts.Rest[0], question, err) }()
	}
	if opts.Fleet || len(opts.Devices) > 0 {
		if change != nil {
			if err := knownIntegration(change.id); err != nil {
				return err
			}
		}
		report, err := integrationsOnDevices(fleet, home, opts.Devices, change)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, textFleetIntegrations(report))
		return err
	}
	var report IntegrationsReport
	if change != nil {
		report, err = setIntegration(home, fleet.this, *change)
	} else {
		report, err = integrationsHere(home, fleet.this)
	}
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, textIntegrations(report))
	return err
}

func textIntegrations(r IntegrationsReport) string {
	lines := []string{"Integrations on " + r.Device}
	for _, s := range r.Integrations {
		lines = append(lines, integrationText(s))
	}
	lines = append(lines, "",
		"Each is a program of its own that works without lmice; lmice finds it, checks it, installs and updates it (lmice tools update ID), and offers what it can do to AI agents while it is on.",
		fmt.Sprintf("All are optional. Turn one off with `lmice integrations disable ID` (%s).", r.Settings))
	return strings.Join(lines, "\n")
}

func textFleetIntegrations(r FleetIntegrationsReport) string {
	var lines []string
	for _, d := range r.Devices {
		if d.Report == nil {
			lines = append(lines, fmt.Sprintf("%s: %s (%s)", d.Device, d.Status, d.Detail))
			continue
		}
		lines = append(lines, d.Device+":")
		for _, s := range d.Report.Integrations {
			lines = append(lines, "  "+integrationText(s))
		}
	}
	return strings.Join(lines, "\n")
}

// integrationText is one integration's line, and under it its detail.
func integrationText(s IntegrationState) string {
	// Wide enough for a long id and the longest state (not-installed).
	const indent = "\n                               "
	var b bytes.Buffer
	fmt.Fprintf(&b, "  %-13s %-14s %s", s.ID, s.State, s.Purpose)
	if s.State != "active" {
		b.WriteString(indent + s.Detail + " -> " + s.Hint)
		return b.String()
	}
	if s.Detail != "" {
		b.WriteString(indent + s.Detail)
	}
	if !s.Configured {
		b.WriteString(indent + "installed but not set up on this device")
	}
	if s.Agent != "" {
		b.WriteString(indent + "for AI agents: " + s.Agent)
	}
	return b.String()
}

// runIntegrations picks lmice integrations' reader: this machine's alone
// where lmice is its Go part alone (integrationslocal.go), else the Linux
// lmice's.
func runIntegrations(opts cli.Options, out io.Writer) error {
	if platform.GoOnly() {
		return runIntegrationsLocal(opts, out)
	}
	return runIntegrationsLinux(opts, out)
}
