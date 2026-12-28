package main

// `lmice sso gui`: lmice's own GUI (micedale) signs people in through this
// device's sign-in service, as `lmice sso switch` does for an app: only a
// person signed in that way, with the password and the authenticator app,
// opens the Vault page and connects LinuxMice Passwords (ADR 0107's
// addendum). Before this nothing set it up; the client secret had stayed in
// the GUI's earlier program's settings when the GUI moved.
//
// It reuses the switch's mechanism (sso-switch.sh gui): the client micedale
// registered at the sign-in service, or given the callbacks it lacks; a new secret
// only when the GUI's settings file has none, from the service on a pipe
// into the same rewrite that sets the MICEDALE_OIDC_* lines, never printed;
// the file copied to .bak-DATE first. Then a tweak is recorded and micedale
// restarted. A second run finds everything in place and changes nothing.
//
// Its facts: the issuer and the people's subjects from the sign-in service
// (what the switch reads), the callbacks from the addresses the GUI itself
// says it is reached at (GET /v1/session), and which sign-in lines the
// settings file has. Of that file only the four plain lines' values and
// whether the secret's line is set are read; no value is printed.

import (
	"errors"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	guiClientID   = "micedale"
	guiClientName = "lmice GUI"
	guiUnit       = "micedale.service"
	guiSecretKey  = "MICEDALE_OIDC_CLIENT_SECRET"
)

// guiPlainKeys are the sign-in lines besides the secret, in the order the
// rewrite writes them.
var guiPlainKeys = []string{"MICEDALE_OIDC_ISSUER", "MICEDALE_OIDC_CLIENT_ID", "MICEDALE_OIDC_REDIRECT_URL", "MICEDALE_OIDC_ALLOWED_SUBJECTS"}

// guiSettingsFile is where the GUI keeps its settings, as micedale finds it.
func guiSettingsFile() string {
	if path := strings.TrimSpace(os.Getenv("MICEDALE_ENV_FILE")); path != "" {
		return path
	}
	return filepath.Join(fleetHome(), ".config", "linuxmice", "micedale.env")
}

// guiSettingsNow reads the GUI's settings file: the plain sign-in lines'
// values and whether the secret's line has one. Every other line, and the
// secret's value, is passed over and never kept. The first line of a key
// counts, as micedale reads it.
func guiSettingsNow(path string) (map[string]string, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("the GUI's settings file %s: %w", path, err)
	}
	plain := map[string]string{}
	secret, seen := false, map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !found || seen[key] {
			continue
		}
		if key == guiSecretKey {
			seen[key], secret = true, strings.Trim(strings.TrimSpace(value), `"'`) != ""
			continue
		}
		for _, want := range guiPlainKeys {
			if key == want {
				seen[key], plain[key] = true, strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
	}
	return plain, secret, nil
}

// guiSignin is what `lmice sso gui` finds and would do.
type guiSignin struct {
	Settings  string   `json:"settings"`
	Issuer    string   `json:"issuer"`
	Client    string   `json:"client"`
	Callbacks []string `json:"callbacks"`
	Subjects  []string `json:"subjects"`
	// Register: add (a new client), callbacks (it lacks some) or kept.
	Register string `json:"register"`
	// Secret: new (from client-add or a rotation) or kept (its line is set).
	Secret string `json:"secret"`
	// Lines: the plain sign-in lines that change.
	Lines []string `json:"lines"`
	// Restart: micedale reads its settings only when it starts.
	Restart bool `json:"restart"`
	// On: the GUI says its password sign-in is on now.
	On bool `json:"password_sign_in"`
}

// writes says whether the settings or the sign-in service change.
func (g guiSignin) writes() bool {
	return g.Register != "kept" || g.Secret != "kept" || len(g.Lines) > 0
}

// guiCallbacks are the GUI's callbacks, one per address it is reached at.
func guiCallbacks(addresses []string) ([]string, error) {
	var out []string
	for _, address := range addresses {
		u, err := url.Parse(strings.TrimSpace(address))
		if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
			return nil, fmt.Errorf("the GUI names an address that is not an origin: %q", address)
		}
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())) {
			return nil, fmt.Errorf("the GUI's address %s is not https (a callback must be)", address)
		}
		callback := u.Scheme + "://" + u.Host + "/auth/oidc/callback"
		if !ssoValuePattern(callback) {
			return nil, fmt.Errorf("the GUI's address is not plain: %q", address)
		}
		if !slices.Contains(out, callback) {
			out = append(out, callback)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the GUI names no address people reach it at (MICEDALE_PUBLIC_URL in its settings, e.g. https://HOST:7346): a callback needs one")
	}
	return out, nil
}

// planGUISignin compares what is with what the GUI's sign-in needs.
func planGUISignin(access ssoAccess, gui guiSession, issuer, settings string, plain map[string]string, secretSet bool) (guiSignin, error) {
	callbacks, err := guiCallbacks(gui.Addresses)
	if err != nil {
		return guiSignin{}, err
	}
	subjects := access.subjects()
	sort.Strings(subjects)
	if len(subjects) == 0 {
		return guiSignin{}, errors.New("the sign-in service has no enabled administrator to let in (lmice identity)")
	}
	for _, value := range append([]string{issuer, settings, strings.Join(subjects, ",")}, callbacks...) {
		if !ssoValuePattern(value) {
			return guiSignin{}, fmt.Errorf("a value the settings would hold is not plain: %q", value)
		}
	}
	g := guiSignin{Settings: settings, Issuer: issuer, Client: guiClientID, Callbacks: callbacks, Subjects: subjects,
		Register: "add", Secret: "new", On: gui.Password}
	for _, c := range access.Clients {
		if c.ID != guiClientID {
			continue
		}
		g.Register = "kept"
		for _, cb := range callbacks {
			if !slices.Contains(c.Callbacks, cb) {
				g.Register = "callbacks"
			}
		}
		if secretSet {
			g.Secret = "kept"
		}
	}
	want := map[string]string{
		"MICEDALE_OIDC_ISSUER": issuer, "MICEDALE_OIDC_CLIENT_ID": guiClientID,
		"MICEDALE_OIDC_REDIRECT_URL": strings.Join(callbacks, ","), "MICEDALE_OIDC_ALLOWED_SUBJECTS": strings.Join(subjects, ","),
	}
	for _, key := range guiPlainKeys {
		if plain[key] != want[key] {
			g.Lines = append(g.Lines, key)
		}
	}
	g.Restart = g.writes() || !gui.Password
	return g, nil
}

// guiScriptEnv is sso-switch.sh gui's environment.
func guiScriptEnv(g guiSignin, id ssoIdentity) []string {
	env := append(os.Environ(),
		"SSO_APP="+guiClientID, "SSO_NAME="+guiClientName, "SSO_UNIT="+guiUnit, "SSO_PREFIX=MICEDALE",
		"SSO_LISTENING=-", "SSO_MODULE=-", "SSO_DB=-", "SSO_STORE=-", "SSO_ENV_FILE="+g.Settings,
		"SSO_ISSUER="+g.Issuer, "SSO_CALLBACKS="+strings.Join(g.Callbacks, ","), "SSO_SUBJECTS="+strings.Join(g.Subjects, ","),
		"SSO_SECRET="+g.Secret,
		// The GUI's settings are its user's own file: no root step.
		"ROOT=")
	env = append(env, id.Settings...)
	return append(env, id.scriptEnv()...)
}

// insideGUIUnit: this runs in micedale's own service (its Sign-in page's
// button), so restarting micedale ends it too.
var insideGUIUnit = func() bool {
	raw, _ := os.ReadFile("/proc/self/cgroup")
	return strings.Contains(string(raw), "/"+guiUnit)
}

// restartGUI restarts micedale; wait false only queues it (from inside it).
// A variable: no test restarts a running GUI.
var restartGUI = func(wait bool) error {
	args := []string{"--user", "restart", guiUnit}
	if !wait {
		args = []string{"--user", "--no-block", "restart", guiUnit}
	}
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

// noteGUITweak records the change as a tweak of this machine (ADR 0112). A
// variable: no test writes the fleet folder.
var noteGUITweak = func(settings string) error {
	return noteTweak(cli.Options{Yes: true, Devices: []string{platform.DeviceName("")}}, []string{"micedale-password-sign-in",
		"--what", "lmice's GUI (micedale) signs people in through this device's sign-in service: the client micedale at the sign-in service and MICEDALE_OIDC_* in its settings file (lmice sso gui)",
		"--why", "only a person signed in with the password and the authenticator app opens the Vault page and connects LinuxMice Passwords",
		"--path", homeRelative(settings)}, io.Discard)
}

func ssoGUI(opts cli.Options, out io.Writer) (err error) {
	id, err := findIdentity()
	if err != nil {
		return err
	}
	access, err := id.access()
	if err != nil {
		return err
	}
	gui, ok := askGUI()
	if !ok {
		return fmt.Errorf("no lmice GUI answers on this device (micedale at %s): run this where it runs", guiLoopback(os.Getenv("MICEDALE_LISTEN")))
	}
	settings := guiSettingsFile()
	plain, secretSet, err := guiSettingsNow(settings)
	if err != nil {
		return err
	}
	g, err := planGUISignin(access, gui, id.Issuer, settings, plain, secretSet)
	if err != nil {
		return err
	}
	app := ssoApp{ID: guiClientID, Name: guiClientName}
	extra := map[string]any{"gui": g}
	if !g.Restart {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"schema_version": ssoSchema, "action": "gui", "app": app.ID, "name": app.Name, "ok": true, "changed": false, "gui": g})
		}
		fmt.Fprintf(out, "The lmice GUI's password sign-in is on already (client %s at %s, %d callback(s), %d person(s) let in): nothing to change.\n", guiClientID, g.Issuer, len(g.Callbacks), len(g.Subjects))
		return nil
	}
	var parts []string
	switch g.Register {
	case "add":
		parts = append(parts, "register the client "+guiClientID+" at the sign-in service ("+g.Issuer+") with "+strings.Join(g.Callbacks, ", "))
	case "callbacks":
		parts = append(parts, "give the client "+guiClientID+" the callbacks "+strings.Join(g.Callbacks, ", "))
	}
	if g.Secret == "new" && g.Register != "add" {
		parts = append(parts, "give it a new secret")
	}
	if g.writes() {
		parts = append(parts, "write "+strings.Join(append(append([]string{}, guiPlainKeys...), guiSecretKey), ", ")+" into "+homeRelative(settings)+" (the secret without being shown; the file kept as .bak-DATE first)")
	}
	parts = append(parts, "restart micedale")
	question := fmt.Sprintf("Turn on the lmice GUI's password sign-in: %s?", strings.Join(parts, "; "))
	env := guiScriptEnv(g, id)
	if opts.DryRun {
		if g.writes() {
			output, runErr := runSwitchScript(opts, out, env, "gui", "--dry-run")
			if opts.JSON {
				return ssoAnswer(opts, out, "gui-plan", app, output, runErr, extra)
			}
		} else if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"schema_version": ssoSchema, "action": "gui-plan", "app": app.ID, "ok": true, "steps": []ssoStep{}, "said": []string{"restart micedale"}, "gui": g})
		}
		return cli.Approve(opts, question)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	output := ""
	if g.writes() {
		var runErr error
		output, runErr = runSwitchScript(opts, out, env, "gui")
		if runErr != nil {
			changes.RecordApproved("sso.gui", question, runErr)
			return ssoAnswer(opts, out, "gui", app, output, runErr, extra)
		}
		if err := noteGUITweak(settings); err != nil {
			output += "\nThe tweak was not recorded: " + err.Error() + "\n"
			if !opts.JSON {
				fmt.Fprintf(out, "The tweak was not recorded: %v\n", err)
			}
		}
	}
	// Recorded before the restart: from the GUI's own button the restart
	// ends this process with micedale.
	changes.RecordApproved("sso.gui", question, nil)
	inside := insideGUIUnit()
	if !opts.JSON {
		fmt.Fprintln(out, "Restarting micedale…")
	}
	if err := restartGUI(!inside); err != nil {
		return err
	}
	if inside {
		return ssoAnswer(opts, out, "gui", app, output+"\nmicedale restarts now; its Sign-in page shows the password sign-in once it is back.\n", nil, extra)
	}
	for i := 0; i < 20; i++ {
		if now, ok := askGUI(); ok && now.Password {
			g.On = true
			break
		}
		time.Sleep(time.Second)
	}
	extra["gui"] = g
	if !g.On {
		return ssoAnswer(opts, out, "gui", app, output+"\nFAILED at step \"check\": micedale does not say its password sign-in is on (lmice services logs micedale)\n", errors.New("not on"), extra)
	}
	if !opts.JSON {
		fmt.Fprintf(out, "Done: the lmice GUI's password sign-in is on (%s/auth/oidc/start signs in through %s).\n", strings.TrimSuffix(g.Callbacks[0], "/auth/oidc/callback"), g.Issuer)
	}
	return ssoAnswer(opts, out, "gui", app, output, nil, extra)
}
