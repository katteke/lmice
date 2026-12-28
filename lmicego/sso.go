package main

// `lmice sso`: single sign-on through this device's sign-in service
// (the integration answering the identity.* capabilities, ADR 0114) for
// the apps the services integration runs (the one answering
// services.status, whose [bridge] state holds their files), and the switch
// that moves one
// from its Rust build and local password to its Go build signing in through
// that service (ADR 0125: no password at every app, the sign-in is
// remembered).
//
// The apps are data, not code (ADR 0114): an `[sso]` table in their
// components/NAME.toml says which unit runs them, their settings' prefix,
// their files and the HTTPS port Tailscale Serve gives them. The switch
// itself is sso-switch.sh, built into this program; it runs as the user the
// app's service runs as, its root steps through `sudo -n` (ADR 0123 phase 4
// replaces that with a polkit-allowed unit, as the ADR says). The app's
// client secret goes from the service into the app's settings file through a
// pipe: never printed, never in a command line or another file.
//
// The apps themselves know nothing of LinuxMice: each is a plain OpenID
// Connect client configured by environment, with the local password as its
// default.

import (
	"bufio"
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed sso-switch.sh
var ssoSwitchScript string

const ssoSchema = "linuxmice.sso.v1"

// ssoApp is one app's `[sso]` table.
type ssoApp struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Unit      string `json:"unit"`
	Prefix    string `json:"env_prefix"`
	Listening string `json:"-"`
	Database  string `json:"-"`
	Store     string `json:"-"`
	Blobs     string `json:"-"`
	Source    string `json:"source"`
	HTTPSPort int    `json:"https_port"`
	// HTTPPort is the app's own port, from its component's health check
	// ([health.http] url): where it answers before Tailscale Serve
	// publishes its HTTPS port.
	HTTPPort int `json:"http_port,omitempty"`
}

var (
	ssoPrefixPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,40}$`)
	ssoFilePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$`)
	ssoUnitPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]{0,80}\.service$`)
	ssoTextPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,80}$`)
	ssoPathPattern   = regexp.MustCompile(`^(~|/)[A-Za-z0-9._/-]{0,300}$`)
	// What may stand in a value the switch puts into a shell line: a URL,
	// a subject list, a path; never a quote, $, backslash or a space.
	ssoValuePattern = matchOnDemand(`^[A-Za-z0-9._~:/?#@!&()*+,;=%\[\]-]{1,1000}$`)
	ssoUUIDPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ssoComponentsDir is where the component files are read: this build's
// (componentsDir: LMICE_COMPONENTS, or the ones its release carries), else
// the LinuxMice checkout a device built its tools from.
func ssoComponentsDir() string {
	if dir := componentsDir(); dir != "" {
		return dir
	}
	return filepath.Join(checkoutsFolder(fleetHome()), "linuxmice", "components")
}

// loadSSOApps reads every component file's [sso] table, by id.
func loadSSOApps(dir string) ([]ssoApp, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.toml"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no component files in %s (lmice sso reads the [sso] tables there; LMICE_COMPONENTS names another folder)", dir)
	}
	var apps []ssoApp
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		text := string(raw)
		section, found := tomlSection(text, "sso")
		if !found {
			continue
		}
		app, err := ssoAppFrom(section, topString(text, "display_name"))
		if err != nil {
			return nil, fmt.Errorf("%s: [sso]: %w", filepath.Base(path), err)
		}
		app.ID = strings.TrimSuffix(filepath.Base(path), ".toml")
		if health, ok := tomlSection(text, "health.http"); ok {
			if u, err := url.Parse(topString(health, "url")); err == nil {
				app.HTTPPort, _ = strconv.Atoi(u.Port())
			}
		}
		apps = append(apps, app)
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].ID < apps[j].ID })
	return apps, nil
}

// tomlSection is the text of one [name] table, to the next table.
func tomlSection(text, name string) (string, bool) {
	var b strings.Builder
	in, found := false, false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			in = trimmed == "["+name+"]"
			found = found || in
			continue
		}
		if in {
			b.WriteString(line + "\n")
		}
	}
	return b.String(), found
}

// topString is a top-level `key = "value"` of a component file.
func topString(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			return ""
		}
		name, value, found := strings.Cut(trimmed, "=")
		if found && strings.TrimSpace(name) == key {
			return strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	return ""
}

func ssoAppFrom(section, name string) (ssoApp, error) {
	table := map[string]any{}
	p := toml.NewScanner(section)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		key, value, err := p.KeyValue()
		if err != nil {
			return ssoApp{}, err
		}
		table[key] = value
	}
	app := ssoApp{Name: name}
	text := func(key string, into *string, pattern *regexp.Regexp, required bool) error {
		v, given := table[key]
		if !given && !required {
			return nil
		}
		s, ok := v.(string)
		if !ok || !pattern.MatchString(s) {
			return fmt.Errorf("%s is missing or not plain", key)
		}
		*into = s
		return nil
	}
	checks := []error{
		text("unit", &app.Unit, ssoUnitPattern, true),
		text("env_prefix", &app.Prefix, ssoPrefixPattern, true),
		text("listening", &app.Listening, ssoTextPattern, true),
		text("database", &app.Database, ssoFilePattern, true),
		text("store", &app.Store, ssoFilePattern, true),
		text("blobs", &app.Blobs, ssoFilePattern, false),
		text("source", &app.Source, ssoPathPattern, true),
	}
	for _, err := range checks {
		if err != nil {
			return ssoApp{}, err
		}
	}
	port, ok := table["https_port"].(int64)
	if !ok || port < 1 || port > 65535 {
		return ssoApp{}, errors.New("https_port is a port number")
	}
	app.HTTPSPort = int(port)
	if !ssoTextPattern.MatchString(app.Name) {
		return ssoApp{}, errors.New("the component's display_name is not plain")
	}
	return app, nil
}

// ssoIdentity is this device's sign-in service as the admin commands reach
// it: the program, the words of what lmice asks it (from its component,
// ADR 0114), its own settings (its settings file's lines, passed whole in
// its environment, never printed; lmice names none of them) and the issuer
// the service announces.
type ssoIdentity struct {
	Daemon   string
	Words    map[string][]string
	Settings []string
	Issuer   string
}

func findIdentity() (ssoIdentity, error) {
	home := fleetHome()
	envFile := filepath.Join(home, ".config", "linuxmice-identity", "identity.env")
	if path := os.Getenv("LMICE_IDENTITY_ENV"); path != "" {
		envFile = path
	}
	id := ssoIdentity{Words: map[string][]string{}}
	raw, err := os.ReadFile(envFile)
	if err != nil {
		return id, fmt.Errorf("the sign-in service does not run on this device (no %s); run this where it does", envFile)
	}
	id.Settings = envSettings(string(raw))
	if len(id.Settings) == 0 {
		return id, fmt.Errorf("%s holds no settings for the sign-in service", envFile)
	}
	disabled := disabledIntegrations(home)
	for _, capability := range ssoIdentityCapabilities {
		a, ok := bridgeFor(componentsDir(), capability, disabled)
		if !ok {
			return id, fmt.Errorf("no sign-in service answers %s here (an integration's component file says it does; lmice integrations names the ones this lmice knows)", capability)
		}
		for _, w := range a.Words {
			if !ssoWordPattern.MatchString(w) {
				return id, fmt.Errorf("%s: the word %q is not plain", capability, w)
			}
		}
		id.Words[capability] = a.Words
		if id.Daemon == "" {
			id.Daemon = filepath.Join(home, ".local", "bin", a.Command)
		}
	}
	if path := os.Getenv("LMICE_IDENTITY_DAEMON"); path != "" {
		id.Daemon = path
	}
	daemon := id.Daemon
	if info, err := os.Stat(daemon); err != nil || info.Mode()&0o111 == 0 {
		return id, fmt.Errorf("the sign-in service's program is not at %s (lmice integrations says how to install it)", daemon)
	}
	id.Issuer = os.Getenv("LMICE_IDENTITY_ISSUER")
	if id.Issuer == "" {
		out, _ := exec.Command("systemctl", "--user", "show", "-p", "ExecStart", "--value", "linuxmice-identity.service").Output()
		id.Issuer = issuerFrom(string(out))
	}
	if !ssoValuePattern(id.Issuer) {
		return id, errors.New("the sign-in service's issuer was not found (linuxmice-identity.service's --issuer)")
	}
	return id, nil
}

// ssoIdentityCapabilities are what lmice sso asks the sign-in service:
// its access report, and an app's registration (add, a callback, a new
// secret), which sso-switch.sh runs.
var ssoIdentityCapabilities = []string{"identity.access", "identity.client.add", "identity.client.redirect", "identity.client.rotate"}

// A word of the service's that sso-switch.sh may put in a shell line as
// it is.
var ssoWordPattern = regexp.MustCompile(`^-{0,2}[A-Za-z0-9][A-Za-z0-9._=-]*$`)

// scriptEnv is the service's program and words as sso-switch.sh reads
// them.
func (id ssoIdentity) scriptEnv() []string {
	words := func(capability string) string { return strings.Join(id.Words[capability], " ") }
	return []string{"SSO_DAEMON=" + id.Daemon, "SSO_ACCESS=" + words("identity.access"),
		"SSO_CLIENT_ADD=" + words("identity.client.add"), "SSO_CLIENT_REDIRECT=" + words("identity.client.redirect"),
		"SSO_CLIENT_ROTATE=" + words("identity.client.rotate")}
}

// envValue is KEY's value in an env file (quotes taken off).
// envNamePattern is a variable name a settings file may set.
var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// envSettings is a settings file's NAME=VALUE lines in the shell's form
// (export, quotes), for a command's environment.
func envSettings(text string) []string {
	var settings []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		name, value, found := strings.Cut(line, "=")
		if !found || !envNamePattern.MatchString(name) {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		settings = append(settings, name+"="+value)
	}
	return settings
}

func envValue(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		name, value, found := strings.Cut(line, "=")
		if !found || name != key {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		return value
	}
	return ""
}

// issuerFrom takes --issuer URL out of a unit's ExecStart as systemctl
// shows it ("{ path=... ; argv[]=... --issuer https://... ; ... }").
func issuerFrom(execStart string) string {
	fields := strings.Fields(execStart)
	for i, field := range fields {
		if field == "--issuer" && i+1 < len(fields) {
			return strings.TrimRight(fields[i+1], "/;")
		}
		if value, found := strings.CutPrefix(field, "--issuer="); found {
			return strings.TrimRight(value, "/;")
		}
	}
	return ""
}

// ssoAccess is what the switch reads from the sign-in service's secret-free access
// report: the accounts' subjects and the registered apps.
type ssoAccess struct {
	Organization struct {
		Slug string `json:"slug"`
	} `json:"organization"`
	Users   []ssoUser `json:"users"`
	Clients []struct {
		ID        string   `json:"client_id"`
		Callbacks []string `json:"redirect_uris"`
		Enabled   bool     `json:"enabled"`
	} `json:"clients"`
}

// ssoUser is one account in the access report.
type ssoUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Admin    bool   `json:"is_admin"`
	Enabled  bool   `json:"enabled"`
	// TOTP: on, pending (set up, never confirmed) or off.
	TOTP string `json:"totp"`
	// PasswordChanged is null when the password was never changed at the
	// service, a time when it was, and absent from a service older than
	// the field (then nothing is said about it).
	PasswordChanged json.RawMessage `json:"password_changed_at"`
}

func (id ssoIdentity) access() (ssoAccess, error) {
	var report struct {
		Data ssoAccess `json:"data"`
	}
	cmd := exec.Command(id.Daemon, append(append([]string{}, id.Words["identity.access"]...), "--hours", "1")...)
	cmd.Env = append(os.Environ(), id.Settings...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return report.Data, fmt.Errorf("the sign-in service's access report failed: %s", strings.TrimSpace(messageLine(stderr.String())))
	}
	if err := json.Unmarshal(out, &report); err != nil {
		return report.Data, fmt.Errorf("the sign-in service's access report: %w", err)
	}
	return report.Data, nil
}

func messageLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, `"message"`) {
			return line
		}
	}
	return text
}

// subjects are the enabled administrators' ids: who may sign in to the app.
func (a ssoAccess) subjects() []string {
	var ids []string
	for _, u := range a.Users {
		if u.Admin && u.Enabled && ssoUUIDPattern.MatchString(u.ID) {
			ids = append(ids, u.ID)
		}
	}
	return ids
}

func (a ssoAccess) hasClient(id string) bool {
	for _, c := range a.Clients {
		if c.ID == id {
			return true
		}
	}
	return false
}

// ssoURL is the app's HTTPS address: the issuer's host (the same device,
// published by Tailscale Serve) on the app's own port.
func ssoURL(issuer string, port int) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("the issuer %q has no host", issuer)
	}
	return "https://" + u.Hostname() + ":" + strconv.Itoa(port), nil
}

// ssoListening are the TCP ports something listens on here, each with
// the address it listens on ("*" for every address). A variable: a test
// never reads this machine.
var ssoListening = func() map[int]string {
	out, err := exec.Command("ss", "-Htln").Output()
	if err != nil {
		return nil
	}
	ports := map[int]string{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		at := strings.LastIndex(fields[3], ":")
		port, err := strconv.Atoi(fields[3][at+1:])
		if at < 0 || err != nil {
			continue
		}
		addr, _, _ := strings.Cut(strings.Trim(fields[3][:at], "[]"), "%")
		if addr == "0.0.0.0" || addr == "::" || addr == "*" {
			addr = "*"
		}
		if _, seen := ports[port]; !seen || addr == "*" {
			ports[port] = addr
		}
	}
	return ports
}

// ssoAddress is the address an app answers on now: its HTTPS address when
// something listens on its HTTPS port (Tailscale Serve, after a switch),
// else its own HTTP port where that listens, with a note that the HTTPS
// port is not served. listening nil (ss could not be read): the HTTPS
// address, unchecked.
func ssoAddress(app ssoApp, issuer string, listening map[int]string) (address, note string) {
	base, err := ssoURL(issuer, app.HTTPSPort)
	if err != nil || listening == nil {
		return base, ""
	}
	if _, ok := listening[app.HTTPSPort]; ok {
		return base, ""
	}
	note = fmt.Sprintf("nothing serves https port %d here yet", app.HTTPSPort)
	addr, ok := listening[app.HTTPPort]
	if app.HTTPPort == 0 || !ok {
		return "", note
	}
	if addr == "*" {
		u, _ := url.Parse(issuer)
		addr = u.Hostname()
	}
	if strings.Contains(addr, ":") {
		addr = "[" + addr + "]"
	}
	return "http://" + addr + ":" + strconv.Itoa(app.HTTPPort), note
}

// ssoRecord is the last switch of an app, kept for its rollback.
type ssoRecord struct {
	App string `json:"app"`
	// State: done, or partial while a switch that changed the settings
	// has not finished (it stopped half way, or runs now).
	State      string `json:"state"`
	SwitchedAt string `json:"switched_at"`
	Previous   string `json:"previous"`
	Release    string `json:"release"`
	EnvBackup  string `json:"env_backup"`
	URL        string `json:"url"`
	ServePort  string `json:"serve_port"`
}

func ssoRecordPath(app string) string {
	if dir := os.Getenv("LMICE_SSO_STATE"); dir != "" {
		return filepath.Join(dir, app+".json")
	}
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "linuxmice", "sso", app+".json")
	}
	return filepath.Join(fleetHome(), ".local", "state", "linuxmice", "sso", app+".json")
}

func loadSSORecord(app string) (*ssoRecord, error) {
	raw, err := os.ReadFile(ssoRecordPath(app))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record ssoRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, fmt.Errorf("%s: %w", ssoRecordPath(app), err)
	}
	return &record, nil
}

// ssoStatus is one app in `lmice sso`.
type ssoStatus struct {
	ssoApp
	Installed bool `json:"installed"`
	// State: local (its own password), switched (signs in through the
	// sign-in service), partial (a switch stopped half way: roll it back)
	// or not-installed.
	State string `json:"state"`
	URL   string `json:"url"`
	// URLNote says why URL is not the HTTPS address (its port is not
	// served here).
	URLNote      string `json:"url_note,omitempty"`
	Client       bool   `json:"client_registered"`
	IdentityMode string `json:"identity_mode,omitempty"`
	SwitchedAt   string `json:"switched_at,omitempty"`
	Previous     string `json:"previous_release,omitempty"`
	Next         string `json:"next"`
}

// cmdSso is `lmice sso` in the command table (main.go): its help and how it runs.
var cmdSso = Command{
	Name:    "sso",
	About:   "Single sign-on through this device's sign-in service (the integration answering identity.access) for the apps the services integration runs (an [sso] table in their component file, their files in its [bridge] state): each app's state, address and whether it is registered; `switch APP` moves it to its Go build signing in through the service, no password asked (its client secret goes from the service into its settings file through a pipe, never shown; the password line is commented out, not deleted; HTTPS through Tailscale Serve), `rollback APP` goes back; `gui` does the same for lmice's own GUI (micedale): registers its client at the sign-in service with the callbacks of the addresses it is reached at, writes the secret into its settings file through that pipe and sets MICEDALE_OIDC_*, records a tweak and restarts micedale, so a person can sign in there with the password and the authenticator app and open the vault; a second run changes nothing",
	Example: "lmice sso; lmice sso switch APP -n; lmice sso switch APP -y; lmice sso rollback APP -y; lmice sso gui -n; lmice sso gui -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -o json; switch APP: --source DIR (the app's Go checkout; its component file's source otherwise), -y, -n (prints every command, runs none); rollback APP: -y, -n; gui: -y, -n\n",
	run:     runSSO,
}

func runSSO(opts cli.Options, out io.Writer) (err error) {
	verb := ""
	rest := opts.Rest
	if len(rest) > 0 {
		verb, rest = rest[0], rest[1:]
	}
	apps, err := loadSSOApps(ssoComponentsDir())
	if err != nil {
		return err
	}
	switch verb {
	case "":
		if len(rest) > 0 {
			return cli.UsageError("lmice sso takes switch APP, rollback APP or gui")
		}
		return ssoList(opts, out, apps)
	case "gui":
		if len(rest) > 0 {
			return cli.UsageError(fmt.Sprintf("lmice sso gui takes no more words (unexpected %q)", rest[0]))
		}
		return ssoGUI(opts, out)
	case "switch", "rollback":
		app, source, err := ssoArgs(rest, apps)
		if err != nil {
			return err
		}
		if verb == "switch" {
			return ssoSwitch(opts, out, app, source)
		}
		return ssoRollback(opts, out, app)
	}
	return cli.UsageError(fmt.Sprintf("lmice sso: unknown %q (switch APP, rollback APP, gui)", verb))
}

func ssoArgs(rest []string, apps []ssoApp) (ssoApp, string, error) {
	var name, source string
	for i := 0; i < len(rest); i++ {
		switch arg := rest[i]; {
		case arg == "--source" && i+1 < len(rest):
			source = rest[i+1]
			i++
		case strings.HasPrefix(arg, "--source="):
			source = strings.TrimPrefix(arg, "--source=")
		case name == "" && !strings.HasPrefix(arg, "-"):
			name = arg
		default:
			return ssoApp{}, "", cli.UsageError(fmt.Sprintf("lmice sso: unexpected %q", arg))
		}
	}
	var known []string
	for _, app := range apps {
		known = append(known, app.ID)
		if app.ID == name {
			if source != "" && !ssoPathPattern.MatchString(source) {
				return app, "", cli.UsageError("--source is a folder: ~/... or /..., letters, digits, . _ / -")
			}
			return app, source, nil
		}
	}
	return ssoApp{}, "", cli.UsageError(fmt.Sprintf("which app? one of: %s", strings.Join(known, ", ")))
}

func ssoList(opts cli.Options, out io.Writer, apps []ssoApp) error {
	id, idErr := findIdentity()
	var access ssoAccess
	if idErr == nil {
		access, idErr = id.access()
	}
	var rows []ssoStatus
	listening := ssoListening()
	for _, app := range apps {
		row := ssoStatus{ssoApp: app, State: "local"}
		row.Installed = exec.Command("systemctl", "cat", app.Unit).Run() == nil
		if !row.Installed {
			row.State = "not-installed"
		}
		if idErr == nil {
			row.URL, row.URLNote = ssoAddress(app, id.Issuer, listening)
			row.Client = access.hasClient(app.ID)
		}
		if record, _ := loadSSORecord(app.ID); record != nil {
			row.State, row.SwitchedAt, row.Previous = "switched", record.SwitchedAt, record.Previous
			if record.State == "partial" {
				row.State = "partial"
			}
			if record.URL != "" {
				row.URL, row.URLNote = record.URL, ""
			}
			row.IdentityMode = identityMode(row.URL)
		}
		switch row.State {
		case "switched", "partial":
			row.Next = "lmice sso rollback " + app.ID
		case "local":
			row.Next = "lmice sso switch " + app.ID
		default:
			row.Next = "the services integration does not run " + app.Unit + " here"
			if services, err := ssoServices(); err == nil {
				row.Next = cmp.Or(services.Name, services.File) + " does not run " + app.Unit + " here"
			}
		}
		rows = append(rows, row)
	}
	detail := fmt.Sprintf("%d app(s) can sign in through this device's sign-in service", len(rows))
	issuer := ""
	reminders := []reminder{}
	if idErr != nil {
		detail = idErr.Error()
	} else {
		issuer = id.Issuer
		gui, guiHere := askGUI()
		var steps []reminder
		if guiHere {
			steps = guiSteps(gui, extensionProfiles)
		}
		reminders = ssoReminders(access, rows, platform.DeviceName(""), gui.PasswordPerson, steps)
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": ssoSchema, "issuer": issuer, "organization": access.Organization.Slug,
			"apps": orEmptyStatus(rows), "reminders": reminders, "detail": detail})
	}
	fmt.Fprintf(out, "Single sign-on: %s\n", detail)
	for _, r := range rows {
		mode := ""
		if r.IdentityMode != "" {
			mode = ", identity_mode " + r.IdentityMode
		}
		at := r.URL
		switch {
		case at == "":
			at = "no address (" + r.URLNote + ")"
		case r.URLNote != "":
			at += " (" + r.URLNote + ")"
		}
		fmt.Fprintf(out, "  %-10s %s at %s%s; next: %s\n", r.ID, r.State, at, mode, r.Next)
	}
	if len(reminders) > 0 {
		fmt.Fprintln(out, "For you to do (lmice attention lists these until they are done):")
		for _, r := range reminders {
			fmt.Fprintf(out, "  [] %s\n     %s\n     where: %s\n", r.Title, r.Detail, r.Fix)
		}
	}
	return nil
}

// reminder is a step only the person can take, derived from a fact that
// ends it once it is done: Attention lists it (kind reminder, never pushed)
// with the GUI page that does it. Every command's reminders have this shape
// (`reminders` in its JSON): the sign-in service's and the USB copy's.
type reminder struct {
	Code    string `json:"code"`
	Subject string `json:"subject"`
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	// Fix is where: the GUI page, its section and button, then the command.
	Fix string `json:"fix"`
	// Page is the GUI page (its tab) and PageName what it is called there.
	Page     string `json:"page"`
	PageName string `json:"page_name"`
	// Section is the part of that page where it is done or explained: the
	// GUI's button opens #PAGE/SECTION and scrolls there.
	Section string `json:"section,omitempty"`
	// Job: the step's one-click run in the GUI, when lmice can run it.
	Job *reminderJob `json:"job,omitempty"`
}

// reminderJob is a step the GUI runs with one click: micedale's job of
// fixed words (its kind, with the device and id it takes), the lmice
// command that is, as typed, and what the person sees before and while it
// runs (a dialog on another screen, a window to click in).
type reminderJob struct {
	Kind    string `json:"kind"`
	ID      string `json:"id,omitempty"`
	Device  string `json:"device,omitempty"`
	Label   string `json:"label"`
	Command string `json:"command"`
	Note    string `json:"note"`
}

// ssoReminders are the sign-in service's steps for its administrators, in
// the order to take them: each one's sign-in setup, while the password was
// never changed at the service (it is still the one the account was made or
// imported with) or the authenticator app is off or not confirmed, one
// guided command for all of it (lmice identity setup); then the GUI's
// own steps (gui: guiSteps, such as connecting LinuxMice Passwords);
// then each app that still asks for its own password. A sign-in service
// that does not report password changes yet gives no password reminder.
//
// The setup runs in a terminal on device:
// a browser signed in as the device (the token, lmice signin, a link) never
// sets them, and a person's sign-in needs the app already on (ADR 0107's
// addenda). Where the GUI on this device takes the password alone as the
// person (passwordPerson, its MICEDALE_OIDC_PASSWORD_PERSON), an account
// without the app is no step: only the password is, set with lmice
// identity password.
func ssoReminders(access ssoAccess, rows []ssoStatus, device string, passwordPerson bool, gui []reminder) []reminder {
	found := []reminder{}
	add := func(code, subject, section, title, detail, fix string) {
		found = append(found, reminder{Code: code, Subject: subject, Title: title, Detail: detail, Fix: fix, Page: "identity", PageName: "Sign-in", Section: section})
	}
	terminal := "In a terminal on " + device + ": "
	for _, u := range access.Users {
		if !u.Admin || !u.Enabled {
			continue
		}
		name := u.Username
		if name == "" {
			name = u.Email
		}
		if !ssoTextPattern.MatchString(strings.ReplaceAll(name, "@", ".")) {
			continue
		}
		// One guided command does every part that is left (lmice identity
		// setup), in a terminal only: a browser of the device never sets them.
		var left []string
		if strings.TrimSpace(string(u.PasswordChanged)) == "null" {
			left = append(left, "the password at the sign-in service is still the one the account was made or imported with")
		}
		if passwordPerson {
			if len(left) > 0 {
				add("setup", "account/"+name, "password", "Set your sign-in password ("+name+")",
					strings.Join(left, "; ")+"; the Vault page and LinuxMice Passwords open for you signed in with your own password",
					terminal+"lmice identity password --user "+name+" (on a PC that reaches the fleet: lmice.exe identity password --user "+name+"), or the lmice GUI's Sign-in page. It asks your new password twice; no authenticator app is needed here")
			}
			continue
		}
		switch u.TOTP {
		case "off":
			left = append(left, "no authenticator app, so a stolen password is enough")
		case "pending":
			left = append(left, "an authenticator app was set up but never confirmed with a code")
		}
		if len(left) > 0 {
			add("setup", "account/"+name, "password", "Set up your sign-in ("+name+")",
				strings.Join(left, "; ")+"; the Vault page and LinuxMice Passwords open only for you signed in with your own password and the app",
				terminal+"lmice identity setup --user "+name+" (on a PC that reaches the fleet: lmice.exe identity setup --user "+name+"). It asks your new password twice, shows a QR code for your phone's authenticator app and asks the code it shows, shows recovery codes once, then binds the vault's secrets. A terminal only, on purpose: a browser signed in as the device never sets them")
		}
	}
	found = append(found, gui...)
	for _, r := range rows {
		if r.State != "local" {
			continue
		}
		after := ""
		if r.URL != "" {
			after = ", at " + r.URL
		}
		add("switch", "app/"+r.ID, "apps", "Move "+r.Name+" to lmice sign-in",
			r.Name+" still asks for its own password; through the sign-in service it lets you in without one"+after,
			"lmice GUI, Sign-in page, Apps that sign in through it: Move "+r.Name+" to Go with lmice sign-in…; or in a terminal: lmice sso switch "+r.ID+" -y")
	}
	return found
}

func orEmptyStatus(rows []ssoStatus) []ssoStatus {
	if rows == nil {
		return []ssoStatus{}
	}
	return rows
}

// identityMode asks a switched app's status endpoint how it signs in.
func identityMode(base string) string {
	if base == "" {
		return ""
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(base + "/.well-known/linuxmice/component")
	if err != nil {
		return "unreachable"
	}
	defer resp.Body.Close()
	var status struct {
		IdentityMode string `json:"identity_mode"`
		Data         struct {
			IdentityMode string `json:"identity_mode"`
		} `json:"data"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&status) != nil {
		return "unknown"
	}
	if status.IdentityMode != "" {
		return status.IdentityMode
	}
	return status.Data.IdentityMode
}

// ssoEnv is the switch's environment: the app's facts and this device's
// sign-in service; values that reach a shell line are checked first.
func ssoEnv(app ssoApp, source string, id ssoIdentity, subjects []string, serve bool) ([]string, error) {
	base, err := ssoURL(id.Issuer, app.HTTPSPort)
	if err != nil {
		return nil, err
	}
	if source == "" {
		source = app.Source
	}
	if strings.HasPrefix(source, "~") {
		source = filepath.Join(fleetHome(), strings.TrimPrefix(source, "~"))
	}
	if override := os.Getenv("LMICE_SSO_URL"); override != "" {
		base = override
	}
	joined := strings.Join(subjects, ",")
	values := []string{id.Issuer, base, joined, source, id.Daemon}
	for _, setting := range id.Settings {
		_, value, _ := strings.Cut(setting, "=")
		values = append(values, value)
	}
	for _, value := range values {
		if !ssoValuePattern(value) {
			return nil, fmt.Errorf("a value the switch would put in a shell line is not plain: %q", value)
		}
	}
	port := strconv.Itoa(app.HTTPSPort)
	if !serve {
		port = ""
	}
	services, err := ssoServices()
	if err != nil {
		return nil, err
	}
	env := append(os.Environ(), "SSO_STATE="+services.State,
		"SSO_APP="+app.ID, "SSO_NAME="+app.Name, "SSO_UNIT="+app.Unit, "SSO_PREFIX="+app.Prefix,
		"SSO_LISTENING="+app.Listening, "SSO_DB="+app.Database, "SSO_STORE="+app.Store, "SSO_BLOBS="+app.Blobs,
		"SSO_SOURCE="+source, "SSO_ISSUER="+id.Issuer, "SSO_URL="+base, "SSO_SERVE_PORT="+port,
		"SSO_SUBJECTS="+joined, "SSO_RECORD="+ssoRecordPath(app.ID))
	env = append(env, id.Settings...)
	env = append(env, id.scriptEnv()...)
	module, err := moduleOf(source)
	if err == nil {
		env = append(env, "SSO_MODULE="+module)
	} else {
		env = append(env, "SSO_MODULE=the-module-of-"+app.ID)
	}
	// Tests run the root steps as themselves.
	if root, given := os.LookupEnv("LMICE_SSO_ROOT"); given {
		env = append(env, "ROOT="+root)
	}
	return env, nil
}

// ssoServices is the integration that runs the apps: the one answering
// services.status here, its [bridge] state the root of their files.
func ssoServices() (bridgeAnswer, error) {
	home, _ := os.UserHomeDir()
	a, ok := bridgeFor(ssoComponentsDir(), servicesStatus, disabledIntegrations(home))
	switch {
	case !ok:
		return a, fmt.Errorf("no integration answers %s here, so lmice does not know where the apps' files are (a component file's [bridge] state)", servicesStatus)
	case !ssoPathPattern.MatchString(a.State) || !strings.HasPrefix(a.State, "/"):
		return a, fmt.Errorf("%s's [bridge] state %q is not a plain folder", a.Name, a.State)
	}
	return a, nil
}

// moduleOf is the module path go.mod in the source folder declares.
func moduleOf(source string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(source, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if module, found := strings.CutPrefix(strings.TrimSpace(line), "module "); found {
			module = strings.TrimSpace(module)
			if ssoValuePattern(module) {
				return module, nil
			}
		}
	}
	return "", errors.New("go.mod names no module")
}

// ssoStep is one step of the switch as it ran: its name, the commands it
// printed and whether it finished.
type ssoStep struct {
	Step     string   `json:"step"`
	OK       bool     `json:"ok"`
	Commands []string `json:"commands"`
}

// ssoSteps reads the switch's output: "== step" starts a step, "+ cmd" is a
// command, "FAILED at step" ends it badly; the rest is said as it came.
func ssoSteps(output string, failed bool) ([]ssoStep, []string) {
	var steps []ssoStep
	var notes []string
	for _, line := range strings.Split(output, "\n") {
		switch {
		case strings.HasPrefix(line, "== "):
			steps = append(steps, ssoStep{Step: strings.TrimPrefix(line, "== "), OK: true, Commands: []string{}})
		case strings.HasPrefix(line, "+ ") && len(steps) > 0:
			steps[len(steps)-1].Commands = append(steps[len(steps)-1].Commands, strings.TrimPrefix(line, "+ "))
		case strings.TrimSpace(line) != "":
			notes = append(notes, line)
		}
	}
	if failed && len(steps) > 0 {
		steps[len(steps)-1].OK = false
	}
	return steps, notes
}

// runSwitchScript runs sso-switch.sh with words, streaming its output to a
// person (text) or keeping it for the JSON answer.
func runSwitchScript(opts cli.Options, out io.Writer, env []string, words ...string) (string, error) {
	cmd := exec.Command("sh", append([]string{"-c", ssoSwitchScript, "sso-switch"}, words...)...)
	cmd.Env = env
	cmd.Stdin = nil
	var all bytes.Buffer
	if opts.JSON {
		cmd.Stdout, cmd.Stderr = &all, &all
		err := cmd.Run()
		return all.String(), err
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return "", err
	}
	scanner := bufio.NewScanner(pipe)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		fmt.Fprintln(out, scanner.Text())
		all.WriteString(scanner.Text() + "\n")
	}
	return all.String(), cmd.Wait()
}

func ssoAnswer(opts cli.Options, out io.Writer, action string, app ssoApp, output string, runErr error, extra map[string]any) error {
	steps, notes := ssoSteps(output, runErr != nil)
	if opts.JSON {
		answer := map[string]any{"schema_version": ssoSchema, "action": action, "app": app.ID, "name": app.Name,
			"ok": runErr == nil, "steps": steps, "said": notes}
		for k, v := range extra {
			answer[k] = v
		}
		if err := cli.WriteJSON(out, answer); err != nil {
			return err
		}
	}
	if runErr != nil {
		return cli.Answered{Err: fmt.Errorf("lmice sso %s %s failed: %s", action, app.ID, lastFailure(notes))}
	}
	return nil
}

func lastFailure(notes []string) string {
	for i := len(notes) - 1; i >= 0; i-- {
		if strings.HasPrefix(notes[i], "FAILED at step") {
			return strings.TrimSpace(notes[i])
		}
	}
	return "see its steps"
}

func ssoSwitch(opts cli.Options, out io.Writer, app ssoApp, source string) (err error) {
	id, err := findIdentity()
	if err != nil {
		return err
	}
	access, err := id.access()
	if err != nil {
		return err
	}
	subjects := access.subjects()
	if len(subjects) == 0 && len(access.Users) > 0 && access.Users[0].ID == "" {
		return errors.New("this sign-in service is older than lmice sso (its access report has no account ids): update it (lmice integrations says how), then switch again")
	}
	if len(subjects) == 0 {
		return errors.New("the sign-in service has no enabled administrator to let in (lmice identity)")
	}
	_, skipServe := os.LookupEnv("LMICE_SSO_NO_SERVE")
	env, err := ssoEnv(app, source, id, subjects, !skipServe)
	if err != nil {
		return err
	}
	base, _ := ssoURL(id.Issuer, app.HTTPSPort)
	question := fmt.Sprintf("Move %s to its Go build, signing in through this device's sign-in service at %s? Its password line is commented out, not deleted; lmice sso rollback %s goes back.", app.Name, base, app.ID)
	if opts.DryRun {
		output, runErr := runSwitchScript(opts, out, env, "switch", "--dry-run")
		if opts.JSON {
			return ssoAnswer(opts, out, "switch-plan", app, output, runErr, map[string]any{"url": base})
		}
		return cli.Approve(opts, question)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("sso.switch", question, err) }()
	output, runErr := runSwitchScript(opts, out, env, "switch")
	return ssoAnswer(opts, out, "switch", app, output, runErr, map[string]any{"url": base, "rollback": "lmice sso rollback " + app.ID})
}

func ssoRollback(opts cli.Options, out io.Writer, app ssoApp) (err error) {
	record, err := loadSSORecord(app.ID)
	if err != nil {
		return err
	}
	if record == nil {
		return fmt.Errorf("no switch of %s is recorded here (%s): nothing to roll back", app.ID, ssoRecordPath(app.ID))
	}
	if !regexp.MustCompile(`^[0-9]{1,20}$`).MatchString(record.Previous) || !ssoValuePattern(record.EnvBackup) {
		return fmt.Errorf("%s does not name a release and a settings backup", ssoRecordPath(app.ID))
	}
	services, err := ssoServices()
	if err != nil {
		return err
	}
	env := append(os.Environ(), "SSO_STATE="+services.State,
		"SSO_APP="+app.ID, "SSO_NAME="+app.Name, "SSO_UNIT="+app.Unit, "SSO_PREFIX="+app.Prefix,
		"SSO_LISTENING="+app.Listening, "SSO_DB="+app.Database, "SSO_STORE="+app.Store, "SSO_BLOBS="+app.Blobs,
		"SSO_MODULE=-", "SSO_SERVE_PORT="+record.ServePort, "SSO_RECORD="+ssoRecordPath(app.ID))
	if root, given := os.LookupEnv("LMICE_SSO_ROOT"); given {
		env = append(env, "ROOT="+root)
	}
	if record.ServePort != "" {
		if _, err := strconv.Atoi(record.ServePort); err != nil {
			return fmt.Errorf("%s: serve_port is not a port", ssoRecordPath(app.ID))
		}
	}
	question := fmt.Sprintf("Move %s back to release %s and its local password? The sign-in settings are commented out, not deleted.", app.Name, record.Previous)
	if opts.DryRun {
		output, runErr := runSwitchScript(opts, out, env, "rollback", record.Previous, record.EnvBackup, "--dry-run")
		if opts.JSON {
			return ssoAnswer(opts, out, "rollback-plan", app, output, runErr, nil)
		}
		return cli.Approve(opts, question)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("sso.rollback", question, err) }()
	output, runErr := runSwitchScript(opts, out, env, "rollback", record.Previous, record.EnvBackup)
	return ssoAnswer(opts, out, "rollback", app, output, runErr, nil)
}
