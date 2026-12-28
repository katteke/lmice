package main

// `lmice steps`: the steps a person takes once on a device, each offered in
// the GUI's "For you to do" with one click (one command to install, and the
// rest is done from inside lmice itself). Read-only, one call
// per device, and each step goes away when the device says it is done:
//
//   - a Mac whose lmice programs are not signed with lmice's own identity
//     (lmice tools signing, ADR 0128): macOS asks again after every update;
//   - a device whose SSH takes passwords while root there needs the
//     account's password (sudo is not open to lmice): first that password
//     into the vault (the Vault page, a person's), then keys only through
//     lmice vault sudo;
//   - each integration's own setup steps, from its component file's
//     [[step]] tables (ADR 0114: the product's words are its file's, not
//     lmice's code): whether one applies and whether it is done are the
//     file's read-only checks, run as the device's account.
//
// `lmice steps run COMPONENT/STEP -d D -y` runs an integration's step: on a
// Mac with session = "desktop" in the person's desktop session (a one-shot
// LaunchAgent, as lmice tools signing shows its dialog), so its window
// opens on that screen; it waits for the step's check to say done.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const stepsSchema = "linuxmice.steps.v1"

// componentStep is one [[step]] of a component file.
type componentStep struct {
	Component string   `json:"component"`
	ID        string   `json:"id"`
	Platforms []string `json:"platforms"`
	// Present: a check that it applies on the device; Done: that it is done.
	// Both read-only shell, run as the device's account, exit 0 for yes.
	Present string `json:"-"`
	Done    string `json:"-"`
	// Run: what the button runs; Session "desktop": in the person's
	// desktop session (macOS), so its windows open on that screen.
	Run     string   `json:"-"`
	Session string   `json:"session,omitempty"`
	Wait    int      `json:"wait_seconds"`
	Title   string   `json:"title"`
	Detail  string   `json:"detail"`
	Label   string   `json:"label"`
	Note    string   `json:"note"`
	Paths   []string `json:"paths,omitempty"`
}

func (s componentStep) key() string { return s.Component + "/" + s.ID }

// words fills {device} in a step's text.
func (s componentStep) words(text, device string) string {
	return strings.ReplaceAll(text, "{device}", device)
}

var stepIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// loadComponentSteps reads every component file's [[step]] tables.
func loadComponentSteps(dir string) ([]componentStep, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.toml"))
	if err != nil {
		return nil, err
	}
	var steps []componentStep
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		component := strings.TrimSuffix(filepath.Base(path), ".toml")
		for _, section := range tomlArrayTables(string(raw), "step") {
			step, err := componentStepFrom(section)
			if err != nil {
				return nil, fmt.Errorf("%s: [[step]]: %w", filepath.Base(path), err)
			}
			step.Component = component
			steps = append(steps, step)
		}
	}
	sort.Slice(steps, func(i, j int) bool { return steps[i].key() < steps[j].key() })
	return steps, nil
}

// tomlArrayTables are the texts of each [[name]] table, to the next table.
func tomlArrayTables(text, name string) []string {
	var out []string
	var b *strings.Builder
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			if b != nil {
				out = append(out, b.String())
				b = nil
			}
			if trimmed == "[["+name+"]]" {
				b = &strings.Builder{}
			}
			continue
		}
		if b != nil {
			b.WriteString(line + "\n")
		}
	}
	if b != nil {
		out = append(out, b.String())
	}
	return out
}

func componentStepFrom(section string) (componentStep, error) {
	var s componentStep
	p := toml.NewScanner(section)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		key, value, err := p.KeyValue()
		if err != nil {
			return s, err
		}
		text, _ := value.(string)
		switch key {
		case "id":
			s.ID = text
		case "present":
			s.Present = text
		case "done":
			s.Done = text
		case "run":
			s.Run = text
		case "session":
			s.Session = text
		case "title":
			s.Title = text
		case "detail":
			s.Detail = text
		case "label":
			s.Label = text
		case "note":
			s.Note = text
		case "wait_seconds":
			n, _ := value.(int64)
			s.Wait = int(n)
		case "platforms", "paths":
			list, _ := value.([]any)
			for _, item := range list {
				if word, ok := item.(string); ok {
					if key == "platforms" {
						s.Platforms = append(s.Platforms, word)
					} else {
						s.Paths = append(s.Paths, word)
					}
				}
			}
		default:
			return s, fmt.Errorf("%s is not a key of a step", key)
		}
	}
	switch {
	case !stepIDPattern.MatchString(s.ID):
		return s, fmt.Errorf("id %q is not a plain name", s.ID)
	case s.Done == "" || s.Run == "" || s.Title == "" || s.Label == "":
		return s, fmt.Errorf("%s needs done, run, title and label", s.ID)
	case s.Session != "" && s.Session != "desktop":
		return s, fmt.Errorf("%s: session is desktop or nothing", s.ID)
	}
	for _, p := range s.Platforms {
		if p != "linux" && p != "macos" {
			return s, fmt.Errorf("%s: platform %q (linux, macos)", s.ID, p)
		}
	}
	if s.Wait <= 0 || s.Wait > 900 {
		s.Wait = 120
	}
	return s, nil
}

// stepsPlatform is uname -s as a step's platform.
func stepsPlatform(uname string) string {
	switch uname {
	case "Darwin":
		return "macos"
	case "Linux":
		return "linux"
	}
	return ""
}

// stepsProbe is one device's read: its system, on a Mac the code signing's
// state, its SSH server's settings (lmice ssh's read, read-only), and each
// integration step's checks. Whether sudo lets lmice in without a password
// comes from how the SSH read ran (parseStepsDevice); the probe used to ask
// sudo -n true for it on its own, once more in every Attention run.
func stepsProbe(steps []componentStep) string {
	var b strings.Builder
	b.WriteString("os=$(uname -s); echo \"os=$os\"\n")
	b.WriteString("if [ \"$os\" = Darwin ]; then (\n" + macSigningStep("status") + "\n) | sed 's/^/signing_/'; fi\n")
	b.WriteString("(\n" + sshRead(true) + ")\n")
	for _, s := range steps {
		var on []string
		for _, p := range s.Platforms {
			on = append(on, map[string]string{"linux": "Linux", "macos": "Darwin"}[p])
		}
		cond := "true"
		if len(on) > 0 {
			cond = "case \"$os\" in " + strings.Join(on, "|") + ") true;; *) false;; esac"
		}
		present := "true"
		if s.Present != "" {
			present = "(" + s.Present + ") </dev/null >/dev/null 2>&1"
		}
		fmt.Fprintf(&b, "if %s && %s; then if (%s) </dev/null >/dev/null 2>&1; then echo 'step=%s done'; else echo 'step=%s todo'; fi; fi\n", cond, present, s.Done, s.key(), s.key())
	}
	return b.String()
}

// stepsDevice is what one device's read says.
type stepsDevice struct {
	Device string `json:"device"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	OS     string `json:"os,omitempty"`
	// SudoOpen: sudo lets lmice in without a password there.
	SudoOpen bool `json:"sudo_open"`
	// SudoNotAsked: the SSH read came from the probe service's snapshot
	// (ADR 0123 part a), so sudo was not asked: stepsRead asks it only where
	// the server takes passwords, the one case it decides (SudoOpen is false
	// while it was not asked).
	SudoNotAsked bool `json:"sudo_not_asked,omitempty"`
	// Signing: a Mac's code signing (lmice tools signing).
	Signing *macSigning `json:"signing,omitempty"`
	// Passwords: its own SSH server takes passwords.
	Passwords bool              `json:"ssh_passwords"`
	Steps     map[string]string `json:"steps"`
}

func parseStepsDevice(device, raw string) stepsDevice {
	d := stepsDevice{Device: device, Status: "ok", Steps: map[string]string{}}
	var signing []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		key, value, _ := strings.Cut(line, "=")
		switch {
		case key == "os":
			d.OS = value
		case strings.HasPrefix(line, "signing_"):
			signing = append(signing, strings.TrimPrefix(line, "signing_"))
		case key == "step":
			name, state, _ := strings.Cut(value, " ")
			d.Steps[name] = state
		}
	}
	if d.OS == "Darwin" && len(signing) > 0 {
		m := parseMacSigning(strings.Join(signing, "\n"))
		d.Signing = &m
	}
	ssh := parseSSHFacts(device, raw)
	for _, s := range ssh.servers {
		if s.Where == "host" && s.passwordsOn() {
			d.Passwords = true
		}
	}
	// How the SSH read ran says whether sudo is open: as root through sudo
	// -n (or as root itself), as the account where sudo refused; from the
	// snapshot it asked sudo nothing (sshRead), so a server that takes
	// passwords asks it once more (stepsRead) and any other leaves it.
	switch ssh.readAs {
	case "root":
		d.SudoOpen = true
	case "snapshot":
		d.SudoNotAsked = true
	}
	return d
}

// stepsSudoProbe asks whether sudo lets lmice in without a password.
const stepsSudoProbe = "if sudo -n true </dev/null >/dev/null 2>&1; then echo sudo=open; else echo sudo=password; fi\n"

// stepsRead reads one device (a variable: no test reaches a device).
var stepsRead = func(m Machine, this string, steps []componentStep) stepsDevice {
	switch {
	case m.Refused != "":
		return stepsDevice{Device: m.ID, Status: "refused", Detail: m.Refused, Steps: map[string]string{}}
	case m.Windows:
		return stepsDevice{Device: m.ID, Status: "unsupported", Detail: "a Windows PC's steps are not read yet", Steps: map[string]string{}}
	}
	raw, _, err := scriptOn(m, this, stepsProbe(steps), "", 60*time.Second)
	if err != nil && raw == "" {
		return stepsDevice{Device: m.ID, Status: "unreachable", Detail: err.Error(), Steps: map[string]string{}}
	}
	d := parseStepsDevice(m.ID, raw)
	if d.SudoNotAsked && d.Passwords {
		answer, _, _ := scriptOn(m, this, stepsSudoProbe, "", 30*time.Second)
		answer = strings.TrimSpace(answer)
		d.SudoOpen, d.SudoNotAsked = answer == "sudo=open", answer == ""
	}
	return d
}

// stepsSecrets are the vault's secrets by VAULT/NAME (no values), for the
// keys-only step; a variable: no test reads the vault.
var stepsSecrets = func() map[string]bool {
	raw, err := lmiceJSON("vault")
	if err != nil {
		return nil
	}
	var report struct {
		AgentsVault string `json:"agents_vault"`
		Entries     []struct {
			Vault string `json:"vault"`
			Name  string `json:"name"`
		} `json:"entries"`
	}
	if json.Unmarshal(raw, &report) != nil {
		return nil
	}
	have := map[string]bool{}
	for _, e := range report.Entries {
		have[e.Vault+"/"+e.Name] = true
	}
	if cli.PlainName(report.AgentsVault) {
		have[agentsVaultKey+report.AgentsVault] = true
	}
	return have
}

// agentsVaultKey marks, in stepsSecrets' answer, the vault agents' secrets
// live in (`lmice vault`'s agents_vault).
const agentsVaultKey = "agents-vault:"

// stepsLoginSecret is where a device's account password for root steps
// lives: the agents' vault (ADR 0107 phase 1: personal is closed to agents),
// or wherever it already is.
func stepsLoginSecret(device string, secrets map[string]bool) string {
	vault := "business"
	for key := range secrets {
		if v, ok := strings.CutPrefix(key, agentsVaultKey); ok {
			vault = v
		}
	}
	// DEVICE-login is the name the Vault page gives; DEVICE-sudo is the
	// name lmice net join's --sudo examples use: either is the one.
	for _, suffix := range []string{"-login", "-sudo"} {
		for key := range secrets {
			if strings.HasSuffix(key, "/"+device+suffix) && !strings.HasPrefix(key, agentsVaultKey) {
				return key
			}
		}
	}
	return vault + "/" + device + "-login"
}

// stepsReminders are the steps left on the devices read.
func stepsReminders(devices []stepsDevice, steps []componentStep, secrets map[string]bool) []reminder {
	found := []reminder{}
	byKey := map[string]componentStep{}
	for _, s := range steps {
		byKey[s.key()] = s
	}
	for _, d := range devices {
		if d.Status != "ok" {
			continue
		}
		name := d.Device
		if m := d.Signing; m != nil && (m.Identity == "" || !m.Trusted || len(m.unsigned()) > 0) {
			found = append(found, reminder{
				Code: "signing", Subject: name, Title: "Keep " + name + "'s permissions across updates",
				Detail: "macOS asks again for Documents, Screen Recording and Accessibility after every update of lmice's programs on " + name + ", since each build carries only an ad-hoc signature; signed with lmice's own identity, each program asks once",
				Fix:    "lmice GUI, For you to do: Keep " + name + "'s permissions…, then type the Mac's password in the macOS dialog on " + name + "'s screen (once); or in a terminal: lmice tools signing -d " + name + " -y",
				Job: &reminderJob{Kind: "tools-signing", Device: name, Label: "Keep " + name + "'s permissions…",
					Command: "lmice tools signing -d " + name + " -y",
					Note:    "lmice makes its own code-signing identity on " + name + " (once; its key never leaves the Mac) and asks macOS to trust it for code signing only: a password dialog shows on " + name + "'s screen now, type the Mac's password there. This waits up to 3 minutes for it, then signs lmice's programs there. Someone must be signed in on " + name + " to see the dialog."},
			})
		}
		if d.Passwords && !d.SudoOpen {
			secret := stepsLoginSecret(name, secrets)
			if !secrets[secret] {
				found = append(found, reminder{
					Code: "sudo-password", Subject: name, Title: "Give lmice " + name + "'s login password for root steps",
					Detail: name + "'s SSH still takes passwords; turning that off is a root step, and sudo there asks for the account's password, which the vault keeps (" + secret + ") and gives sudo without showing it",
					Fix:    "lmice GUI, Vault page (signed in with your password), A device's login password for root steps: " + name + ", type it, Save; then Keys only on " + name + " here",
					Page:   "vault", PageName: "Vault", Section: "sudo",
				})
			} else {
				found = append(found, reminder{
					Code: "keys-only", Subject: name, Title: "Make " + name + "'s SSH take keys only",
					Detail: name + "'s SSH still takes password and keyboard-interactive logins; with keys only, a guessed or stolen password lets nobody in",
					Fix:    "lmice GUI, For you to do: Keys only on " + name + "… (signed in with your password); or in a terminal: lmice vault sudo " + secret + " -d " + name + " -y -- lmice ssh keys-only -d " + name + " -y",
					Job: &reminderJob{Kind: "ssh-keys-only-sudo", ID: strings.SplitN(secret, "/", 2)[0], Device: name, Label: "Keys only on " + name + "…",
						Command: "lmice vault sudo " + secret + " -d " + name + " -y -- lmice ssh keys-only -d " + name + " -y",
						Note:    "keys-only first checks that every address that logged in by password over the last 90 days also logged in with a key (else it changes nothing and says who), then turns password logins off in a drop-in, the old settings kept, and checks sshd's config; sudo on " + name + " gets its login password from the vault, never shown."},
				})
			}
		}
		keys := make([]string, 0, len(d.Steps))
		for key, state := range d.Steps {
			if state == "todo" {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			s, ok := byKey[key]
			if !ok {
				continue
			}
			found = append(found, reminder{
				Code: "step-" + s.ID, Subject: s.Component + "/" + name, Title: s.words(s.Title, name), Detail: s.words(s.Detail, name),
				Fix: "lmice GUI, For you to do: " + s.words(s.Label, name) + "; or in a terminal: lmice steps run " + key + " -d " + name + " -y",
				Job: &reminderJob{Kind: "steps-run", ID: key, Device: name, Label: s.words(s.Label, name),
					Command: "lmice steps run " + key + " -d " + name + " -y", Note: s.words(s.Note, name)},
			})
		}
	}
	return found
}

// cmdSteps is `lmice steps` in the command table (main.go): its help and how it runs.
var cmdSteps = Command{
	Name:    "steps",
	About:   "The steps a person takes once on a device, each offered in the GUI's For you to do with one click, read-only (one call per device): a Mac whose lmice programs are not signed with lmice's own identity (lmice tools signing), a device whose SSH takes passwords while root there needs the account's password (its login password into the vault first, then keys only through lmice vault sudo), and each integration's setup steps from its component file's [[step]] tables (whether one applies and whether it is done are the file's own read-only checks); each goes away once the device says it is done; `run COMPONENT/STEP -d D` runs an integration's step, on a Mac with session = \"desktop\" in the person's desktop session so its window opens there, and waits for its check",
	Example: "lmice steps --fleet; lmice steps -d D -o json; lmice steps run COMPONENT/STEP -d D -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: -d/--device D (repeatable), --fleet (every device and server), -o json; run COMPONENT/STEP: -d D (one), -y, -n\n",
	run:     runSteps,
}

func runSteps(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "run" {
		return stepsRun(opts, opts.Rest[1:], out)
	}
	if len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice steps: unexpected %q (lmice steps [-d D]... [--fleet] [-o json]; lmice steps run COMPONENT/STEP -d D -y)", opts.Rest[0]))
	}
	steps, err := loadComponentSteps(ssoComponentsDir())
	if err != nil {
		return err
	}
	this, targets, err := reportTargets(opts, true)
	if err != nil {
		return err
	}
	devices := eachMachine(targets, func(m Machine) stepsDevice { return stepsRead(m, this, steps) })
	var secrets map[string]bool
	for _, d := range devices {
		if d.Passwords && !d.SudoOpen {
			secrets = stepsSecrets()
			break
		}
	}
	reminders := stepsReminders(devices, steps, secrets)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": stepsSchema, "devices": devices, "steps": steps, "reminders": reminders})
	}
	for _, d := range devices {
		if d.Status != "ok" {
			fmt.Fprintf(out, "%s: %s (%s)\n", d.Device, d.Status, d.Detail)
		}
	}
	if len(reminders) == 0 {
		fmt.Fprintln(out, "No step left on the devices read.")
		return nil
	}
	fmt.Fprintln(out, "For you to do (the GUI's For you to do runs each with one click):")
	for _, r := range reminders {
		fmt.Fprintf(out, "  [] %s\n     %s\n     where: %s\n", r.Title, r.Detail, r.Fix)
	}
	return nil
}

// stepsRunScript runs a step's command in the person's desktop session on
// a Mac (a one-shot LaunchAgent, as lmice tools signing's trust), then
// waits for its check to say done; elsewhere it runs it as the account.
func stepsRunScript(s componentStep) string {
	label := "com.linuxmice.step." + s.Component + "." + s.ID
	check := fmt.Sprintf("i=0; while [ $i -lt %d ]; do if (%s) </dev/null >/dev/null 2>&1; then echo step=done; break; fi; sleep 2; i=$((i+2)); done; [ $i -lt %d ] || echo step=waited\n", s.Wait, s.Done, s.Wait)
	if s.Session == "desktop" {
		return `set -u
if (` + s.Done + `) </dev/null >/dev/null 2>&1; then echo step=already; exit 0; fi
[ "$(uname -s)" = Darwin ] || { echo "error=a desktop step runs on a Mac"; exit 0; }
u=$(id -u)
launchctl print "gui/$u" >/dev/null 2>&1 || { echo step=nobody; exit 0; }
d="$HOME/.local/state/linuxmice/steps"; mkdir -p "$d"
p="$d/` + label + `.plist"; log="$d/` + label + `.log"; : > "$log"
cmd=` + shellQuote(s.Run) + `
cat > "$p" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + label + `</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>$(printf '%s' "$cmd" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')</string></array>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>$log</string>
<key>StandardErrorPath</key><string>$log</string>
</dict></plist>
PLIST
launchctl bootout "gui/$u/` + label + `" 2>/dev/null
launchctl bootstrap "gui/$u" "$p" 2>/dev/null || { echo "error=launchctl bootstrap failed"; exit 0; }
echo step=started
` + check + `launchctl bootout "gui/$u/` + label + `" 2>/dev/null
echo "said=$(tail -1 "$log" | tr -d '\n')"
`
	}
	return "set -u\nif (" + s.Done + ") </dev/null >/dev/null 2>&1; then echo step=already; exit 0; fi\n(" + s.Run + ") </dev/null\n" + check
}

// stepsTweak records a done step as the device's tweak (a variable: no
// test writes the fleet folder).
var stepsTweak = saveTweak

// stepsMachine is the device -d names (a variable: tests never read the
// fleet).
var stepsMachine = oneMachine

// stepsRunOn runs it on the device (a variable: no test reaches one).
var stepsRunOn = func(m Machine, this string, s componentStep) (string, error) {
	output, _, err := scriptOn(m, this, stepsRunScript(s), "", time.Duration(s.Wait+60)*time.Second)
	return output, err
}

// stepsNotHere is the refusal of a step that does not apply on the device:
// another system, or its own check says what it needs is not there.
func stepsNotHere(s componentStep, device, uname string) error {
	if platform := stepsPlatform(uname); len(s.Platforms) > 0 && !slices.Contains(s.Platforms, platform) {
		return fmt.Errorf("%s is a step for %s; %s runs %s, so it does not apply there (lmice steps -d %s lists what does)", s.key(), strings.Join(s.Platforms, ", "), device, cmp.Or(uname, "an unknown system"), device)
	}
	return fmt.Errorf("%s does not apply on %s: its check (%s) says what it needs is not there (lmice steps -d %s lists what does)", s.key(), device, cmp.Or(s.Present, "present"), device)
}

// stepsRun is `lmice steps run COMPONENT/STEP -d D`.
func stepsRun(opts cli.Options, words []string, out io.Writer) (err error) {
	if len(words) != 1 {
		return cli.UsageError("lmice steps run COMPONENT/STEP -d D -y (lmice steps lists them)")
	}
	steps, err := loadComponentSteps(ssoComponentsDir())
	if err != nil {
		return err
	}
	var step componentStep
	var known []string
	for _, s := range steps {
		known = append(known, s.key())
		if s.key() == words[0] {
			step = s
		}
	}
	if step.ID == "" {
		return cli.UsageError(fmt.Sprintf("no step %q; the component files have: %s", words[0], cmp.Or(strings.Join(known, ", "), "none")))
	}
	this, m, err := stepsMachine(opts)
	if err != nil {
		return err
	}
	// The device is read first, as lmice steps reads it: a step for another
	// system, one whose check says it is not there, or one done already is
	// said at once, never planned or run (a run of it would wait out its
	// check or refuse late).
	d := stepsRead(m, this, []componentStep{step})
	if d.Status != "ok" {
		return fmt.Errorf("%s: %s (%s)", m.ID, d.Status, d.Detail)
	}
	switch d.Steps[step.key()] {
	case "done":
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": m.ID, "step": step.key(), "state": "already"})
		}
		fmt.Fprintf(out, "%s: %s: done already\n", m.ID, step.key())
		return nil
	case "todo":
	default:
		return stepsNotHere(step, m.ID, d.OS)
	}
	question := fmt.Sprintf("On %s: %s (%s)?", m.ID, step.words(step.Label, m.ID), step.Run)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("steps.run", question, err) }()
	if !opts.JSON {
		fmt.Fprintln(out, step.words(step.Note, m.ID))
	}
	output, err := stepsRunOn(m, this, step)
	if err != nil {
		return err
	}
	values := lineValues(output)
	state := ""
	for _, word := range []string{"done", "already", "nobody", "waited"} {
		if strings.Contains(output, "step="+word+"\n") || strings.HasSuffix(output, "step="+word) {
			state = word
			break
		}
	}
	answer := map[string]any{"device": m.ID, "step": step.key(), "state": state, "said": values["said"]}
	switch {
	case values["error"] != "":
		return fmt.Errorf("%s: %s", m.ID, values["error"])
	case state == "nobody":
		return fmt.Errorf("%s: nobody is signed in there, so its window cannot open: run it again while someone is", m.ID)
	case state == "waited":
		return fmt.Errorf("%s: not done within %d seconds (%s): run it again when it is", m.ID, step.Wait, cmp.Or(values["said"], "no answer"))
	case state == "":
		return fmt.Errorf("%s: the step did not say how it went: %s", m.ID, cmp.Or(strings.TrimSpace(output), "no output"))
	case state == "done":
		t := Tweak{Name: step.Component + "-" + step.ID, What: step.words(step.Title, m.ID) + " (lmice steps run " + step.key() + ")", Why: step.words(step.Detail, m.ID), Since: backupDate(), Paths: step.Paths}
		answer["tweak"], answer["recorded"] = t.Name, stepsTweak(m.ID, t, "lmice steps run", true)
	}
	if opts.JSON {
		return cli.WriteJSON(out, answer)
	}
	fmt.Fprintf(out, "%s: %s: %s\n", m.ID, step.key(), map[string]string{"done": "done", "already": "done already"}[state])
	return nil
}
