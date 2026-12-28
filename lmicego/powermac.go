package main

// lmice power on a Mac (lmice handles macOS well, taking what it needs from
// Quiet Impact and Headroom): what
// closing the lid does, when it sleeps and the screen goes off on each power
// source, what keeps it awake now and how soon the screen locks, read with
// macOS's own pmset (power-mac.sh, part of health's shell probe on a Mac),
// and the same `lid` and `sleep` words a Windows PC takes:
//
//	lmice power lid stay-on|sleep|ac-only  pmset -a disablesleep 1|0 (ac-only: LaunchDaemon flips it on AC/Battery)
//	lmice power sleep never|MINUTES        pmset -c sleep 0|MINUTES (plugged in)
//	lmice power screen never|MINUTES       pmset -c displaysleep 0|MINUTES (plugged in)
//
// macOS has one switch for the lid: disablesleep turns sleep off
// altogether, plugged in and on battery, so the question says so (Windows
// keeps a closed laptop on only when plugged in). pmset needs root: through
// sudo -n where it lets the account in without a password, else the answer
// is the exact command for a terminal on the Mac, after which the same lmice
// command records it. Each change is recorded as a tweak (power-lid,
// power-sleep) with the value it replaced and how to take it back, as Quiet
// Impact kept the old values before its pmset changes.

import (
	_ "embed"
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"slices"
	"strconv"
	"strings"
)

//go:embed power-mac.sh
var powerMacProbe string

// MacPower is a Mac's power settings, as pmset and ioreg report them.
type MacPower struct {
	// SleepDisabled: pmset's disablesleep, sleep off altogether: closing
	// the lid does not sleep it, plugged in or on battery.
	SleepDisabled bool `json:"sleep_disabled"`
	// LidACOnly: com.linuxmice.lid-ac LaunchDaemon is loaded to keep
	// disablesleep=1 on AC power and disablesleep=0 on battery.
	LidACOnly bool `json:"lid_ac_only,omitempty"`
	// LidClosed: whether the lid is closed now (nil: a Mac without one).
	LidClosed *bool `json:"lid_closed,omitempty"`
	// Source is what it draws from now: "AC Power" or "Battery Power".
	Source string `json:"source,omitempty"`
	// Settings are pmset's own per power source ("ac", "battery", "ups"):
	// sleep and displaysleep in minutes (0: never), womp, powernap, ...
	Settings map[string]map[string]string `json:"settings"`
	// Awake are pmset's assertions by process: what holds sleep or the
	// screen off now.
	Awake []MacAssertion `json:"awake"`
	// ScreenLock: how soon the password is asked once the screen goes off
	// ("immediately", "after 5 seconds", "off"); empty when unread.
	ScreenLock string `json:"screen_lock,omitempty"`
	// ManagedBy names the managed preferences file of a configuration
	// profile (the organisation's MDM) that sets Energy Saver: lmice shows
	// those settings and changes none of them.
	ManagedBy string `json:"managed_by,omitempty"`
}

// MacAssertion is one process holding one kind of assertion.
type MacAssertion struct {
	Process string `json:"process"`
	Kind    string `json:"kind"`
	// For is how long it has held it (hh:mm:ss).
	For  string `json:"for"`
	Name string `json:"name"`
}

// macPower is the report's MacPower, made on its first fact.
func (r *HealthReport) macPower() *MacPower {
	if r.MacPower == nil {
		r.MacPower = &MacPower{Settings: map[string]map[string]string{}, Awake: []MacAssertion{}}
	}
	return r.MacPower
}

// parseMacPower reads one of power-mac.sh's facts into the report; false
// when the key is not one of them.
func parseMacPower(r *HealthReport, key, value string) bool {
	switch key {
	case "mac_sleep_disabled":
		r.macPower().SleepDisabled = value == "Yes"
	case "mac_lid_ac_only":
		r.macPower().LidACOnly = value == "Yes"
	case "mac_lid_closed":
		closed := value == "Yes"
		r.macPower().LidClosed = &closed
	case "power_source":
		r.macPower().Source = value
	case "pmset":
		f := strings.SplitN(value, "|", 3)
		if len(f) != 3 || f[0] == "" || f[1] == "" {
			return true
		}
		p := r.macPower()
		if p.Settings[f[0]] == nil {
			p.Settings[f[0]] = map[string]string{}
		}
		p.Settings[f[0]][f[1]] = f[2]
	case "awake":
		if f := strings.SplitN(value, "|", 4); len(f) == 4 {
			p := r.macPower()
			p.Awake = append(p.Awake, MacAssertion{Process: f[0], Kind: f[1], For: f[2], Name: f[3]})
		}
	case "screen_lock":
		r.macPower().ScreenLock = screenLockText(value)
	case "mac_power_managed":
		r.macPower().ManagedBy = value
	default:
		return false
	}
	return true
}

// screenLockText reads sysadminctl's "delay is immediate", "delay is 5
// seconds" and "is off".
func screenLockText(said string) string {
	switch {
	case said == "delay is immediate":
		return "immediately"
	case said == "is off":
		return "off"
	case strings.HasPrefix(said, "delay is "):
		return "after " + strings.TrimPrefix(said, "delay is ")
	}
	return said
}

// macIdle is a pmset timer in minutes as words: never, after 5 min.
func macIdle(minutes string) string {
	switch minutes {
	case "0":
		return "never"
	case "":
		return "?"
	}
	return "after " + minutes + " min"
}

// bySource is one pmset setting plugged in and on battery: "after 1 min
// plugged in, never on battery"; a Mac without a battery has one.
func (p MacPower) bySource(key string) string {
	var parts []string
	for _, s := range []struct{ source, words string }{{"ac", "plugged in"}, {"battery", "on battery"}, {"ups", "on a UPS"}} {
		if v, ok := p.Settings[s.source][key]; ok {
			parts = append(parts, macIdle(v)+" "+s.words)
		}
	}
	return strings.Join(parts, ", ")
}

// keptAwakeBy are the processes that hold sleep or the screen off now,
// each with what it holds. powerd's own "Prevent sleep while display is on"
// only says the screen is on, and UserIsActive is a person at it: neither
// is listed.
func (p MacPower) keptAwakeBy() []string {
	kinds := map[string]string{
		"PreventUserIdleSystemSleep":  "idle sleep",
		"PreventSystemSleep":          "all sleep",
		"PreventUserIdleDisplaySleep": "screen off",
		"NoIdleSleepAssertion":        "idle sleep",
		"NoDisplaySleepAssertion":     "screen off",
		"PreventDiskIdle":             "disk idle",
	}
	var order []string
	held := map[string][]string{}
	for _, a := range p.Awake {
		what, ok := kinds[a.Kind]
		if !ok || strings.Contains(a.Name, "while display is on") {
			continue
		}
		if _, seen := held[a.Process]; !seen {
			order = append(order, a.Process)
		}
		if !slices.Contains(held[a.Process], what) {
			held[a.Process] = append(held[a.Process], what)
		}
	}
	out := make([]string, len(order))
	for i, name := range order {
		out[i] = name + " (" + strings.Join(held[name], ", ") + ")"
	}
	return out
}

// lidClosedNow is "; the lid is closed now" when it is.
func (p MacPower) lidClosedNow() string {
	if p.LidClosed != nil && *p.LidClosed {
		return "; the lid is closed now"
	}
	return ""
}

// macPowerSummary is health's one power line for a Mac.
func macPowerSummary(p MacPower) string {
	if p.LidACOnly {
		return "lid closed: stays on plugged in, sleeps on battery" + p.lidClosedNow()
	}
	if p.SleepDisabled {
		return "sleep off altogether: stays on with the lid closed, on battery too" + p.lidClosedNow()
	}
	return "lid closed: sleeps; idle sleep " + p.bySource("sleep") + p.lidClosedNow()
}

// textMacPower is a Mac's lines of `lmice power`.
func textMacPower(device string, p MacPower) string {
	var lines []string
	switch {
	case p.LidACOnly:
		lines = append(lines, "lid closed: stays on plugged in, sleeps on battery (com.linuxmice.lid-ac)"+p.lidClosedNow())
		if s := p.bySource("sleep"); s != "" {
			lines = append(lines, "on battery it sleeps when idle: "+s)
		}
	case p.SleepDisabled:
		lines = append(lines, "sleep is off altogether (pmset disablesleep): it stays on with the lid closed, plugged in and on battery, and never sleeps when idle"+p.lidClosedNow())
		if s := p.bySource("sleep"); s != "" {
			lines = append(lines, "once sleep is on again it sleeps when idle: "+s)
		}
	default:
		lines = append(lines, "lid closed: sleeps"+p.lidClosedNow())
		if s := p.bySource("sleep"); s != "" {
			lines = append(lines, "sleeps when idle: "+s)
		}
	}
	if s := p.bySource("displaysleep"); s != "" {
		lines = append(lines, "screen off: "+s)
	}
	if lp := p.lowPower(); lp != "" {
		lines = append(lines, "Low Power Mode: "+lp)
	}
	if p.Source != "" {
		lines = append(lines, "draws from "+p.Source+" now")
	}
	if awake := p.keptAwakeBy(); len(awake) > 0 {
		lines = append(lines, "kept awake now by: "+strings.Join(awake, ", "))
	}
	switch p.ScreenLock {
	case "":
	case "off":
		lines = append(lines, "asks for no password after the screen sleeps or the screen saver starts: lock it yourself (Control+Command+Q)")
	default:
		lines = append(lines, "asks for its password "+p.ScreenLock+" after the screen sleeps or the screen saver starts")
	}
	if p.ManagedBy != "" {
		lines = append(lines, "set by a configuration profile ("+p.ManagedBy+", the organisation's MDM): changed where the profile is made, not here")
		return fmt.Sprintf("%-14s %s", device, strings.Join(lines, "\n"+strings.Repeat(" ", 15)))
	}
	hints := []string{"lmice power lid ac-only", "lmice power lid stay-on"}
	if p.LidACOnly {
		hints = []string{"lmice power lid sleep", "lmice power lid stay-on"}
	} else if p.SleepDisabled {
		hints = []string{"lmice power lid ac-only", "lmice power lid sleep"}
	}
	if p.Settings["ac"]["sleep"] == "0" {
		hints = append(hints, "lmice power sleep MINUTES")
	} else {
		hints = append(hints, "lmice power sleep never")
	}
	switch lp := p.lowPower(); {
	case lp == "off":
		hints = append(hints, "lmice power lowpower on [--battery|--always]")
	case lp != "":
		hints = append(hints, "lmice power lowpower off --always")
	}
	lines = append(lines, "("+strings.Join(hints, "; ")+"; sleep is plugged in only)")
	return fmt.Sprintf("%-14s %s", device, strings.Join(lines, "\n"+strings.Repeat(" ", 15)))
}

// macPowerChange is what one `lid` or `sleep` word does on a Mac.
type macPowerChange struct {
	tweak string
	// pmset are pmset's arguments: fixed words and a number, never input.
	pmset []string
	// script overrides macPowerScript(pmset) when a LaunchDaemon must also
	// be installed or removed; manualCmd is shown when sudo -n is refused.
	script, manualCmd string
	// now and was say the new and the old setting; undo is the word that
	// takes it back.
	now, was, undo string
	// defaultNow: the new setting is macOS's own default (sleep on).
	defaultNow bool
	done       func(MacPower) bool
	// mac are the tweak's items: what describe sees while it holds.
	mac []string
	// note is said in the question after the change; foundUndo the words
	// that take back a setting found so (lmice did not set it).
	note, foundUndo string
	// undoLine, when set, is the whole way back (more than one command).
	undoLine string
}

func macLidText(stayOn bool) string {
	if stayOn {
		return "sleep is off altogether: it stays on with the lid closed, plugged in and on battery, and never sleeps when idle (pmset disablesleep 1)"
	}
	return "closing the lid sleeps it (pmset disablesleep 0, macOS's default)"
}

func macSleepText(minutes string) string {
	if minutes == "0" {
		return "plugged in, it never sleeps when idle"
	}
	return "plugged in, it sleeps " + macIdle(minutes) + " idle"
}

func macScreenText(source, minutes string) string {
	if minutes == "0" {
		return source + ", the screen never turns off when idle"
	}
	return source + ", the screen turns off " + macIdle(minutes) + " idle"
}

func macLidStateText(p MacPower) string {
	if p.LidACOnly {
		return "lid closed stays on plugged in and sleeps on battery (com.linuxmice.lid-ac)"
	}
	return macLidText(p.SleepDisabled)
}

const macLidACDaemonInstall = `mkdir -p /usr/local/libexec /Library/LaunchDaemons
cat <<'EOF' >/usr/local/libexec/lmice-lid-ac
#!/bin/sh
apply() {
  case "$1" in
    *"AC Power"*) /usr/bin/pmset -a disablesleep 1 >/dev/null 2>&1 ;;
    *"Battery Power"*) /usr/bin/pmset -a disablesleep 0 >/dev/null 2>&1 ;;
  esac
}
apply "$(/usr/bin/pmset -g batt 2>/dev/null | head -n 1)"
/usr/bin/pmset -g pslog 2>/dev/null | while IFS= read -r line; do
  apply "$line"
done
EOF
chmod 755 /usr/local/libexec/lmice-lid-ac
cat <<'EOF' >/Library/LaunchDaemons/com.linuxmice.lid-ac.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.linuxmice.lid-ac</string>
  <key>ProgramArguments</key><array><string>/usr/local/libexec/lmice-lid-ac</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
EOF
chmod 644 /Library/LaunchDaemons/com.linuxmice.lid-ac.plist
/bin/launchctl bootout system/com.linuxmice.lid-ac 2>/dev/null || true
/bin/launchctl bootstrap system /Library/LaunchDaemons/com.linuxmice.lid-ac.plist`

const macLidACDaemonRemove = `/bin/launchctl bootout system/com.linuxmice.lid-ac 2>/dev/null || true
rm -f /Library/LaunchDaemons/com.linuxmice.lid-ac.plist /usr/local/libexec/lmice-lid-ac`

func macLidACScript(body string) string {
	return `PATH="$PATH:/usr/sbin:/usr/bin"; export PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
if ! $s true 2>/dev/null </dev/null; then echo "error=root"; exit 3; fi
$s /bin/sh <<'LMICE_LID_EOF' 2>&1 | sed 's/^/pmset_said=/'
` + body + `
LMICE_LID_EOF
` + powerMacProbe
}

// macChangeFor turns a parsed `lid`, `sleep` or `screen` word into pmset's change.
func macChangeFor(c windowsPowerChange, p MacPower) macPowerChange {
	if c.setting == "lid-ac-only" {
		undo := "lid sleep"
		if p.SleepDisabled && !p.LidACOnly {
			undo = "lid stay-on"
		}
		return macPowerChange{
			tweak:     "power-lid",
			pmset:     []string{"com.linuxmice.lid-ac"},
			script:    macLidACScript(macLidACDaemonInstall),
			manualCmd: "sudo ~/.local/bin/lmice power lid ac-only -y",
			mac:       []string{"pmset:disablesleep"},
			now:       "lid closed stays on plugged in and sleeps on battery (com.linuxmice.lid-ac)",
			was:       macLidStateText(p),
			undo:      undo,
			foundUndo: "lid sleep",
			done:      func(q MacPower) bool { return q.LidACOnly },
		}
	}
	if c.setting == "lid" {
		stayOn := c.value == 0
		value, undo := "0", "lid sleep"
		word := "lid sleep"
		if stayOn {
			value = "1"
			word = "lid stay-on"
		}
		if p.LidACOnly {
			undo = "lid ac-only"
		} else if p.SleepDisabled {
			undo = "lid stay-on"
		}
		ch := macPowerChange{
			tweak: "power-lid", pmset: []string{"-a", "disablesleep", value}, mac: []string{"pmset:disablesleep"},
			now: macLidText(stayOn), was: macLidStateText(p), undo: undo, defaultNow: !stayOn, foundUndo: "lid sleep",
			done: func(q MacPower) bool { return !q.LidACOnly && q.SleepDisabled == stayOn },
		}
		if p.LidACOnly {
			body := macLidACDaemonRemove + "\n/usr/bin/pmset -a disablesleep " + value
			ch.script = macLidACScript(body)
			ch.manualCmd = "sudo ~/.local/bin/lmice power " + word + " -y"
		}
		return ch
	}
	if c.setting == "display" || c.setting == "battery-display" {
		source, flag, label, suffix, tweak := "ac", "-c", "plugged in", "", "power-screen"
		if c.setting == "battery-display" {
			source, flag, label, suffix, tweak = "battery", "-b", "on battery", " --battery", "power-screen-battery"
		}
		minutes := strconv.FormatUint(c.value/60, 10)
		old := p.Settings[source]["displaysleep"]
		undo := old
		if old == "0" {
			undo = "never"
		}
		return macPowerChange{tweak: tweak, pmset: []string{flag, "displaysleep", minutes},
			now: macScreenText(label, minutes), was: macScreenText(label, old),
			undo: "screen " + undo + suffix, foundUndo: "screen MINUTES" + suffix,
			done: func(q MacPower) bool { return q.Settings[source]["displaysleep"] == minutes },
		}
	}
	minutes := strconv.FormatUint(c.value/60, 10)
	old := p.Settings["ac"]["sleep"]
	undo := "sleep " + old
	if old == "0" {
		undo = "sleep never"
	}
	return macPowerChange{
		tweak: "power-sleep", pmset: []string{"-c", "sleep", minutes},
		now: macSleepText(minutes), was: macSleepText(old), undo: undo, foundUndo: "sleep MINUTES",
		done: func(q MacPower) bool { return q.Settings["ac"]["sleep"] == minutes },
	}
}

// macPowerScript runs pmset as root (sudo -n where it lets the account in
// without a password) and reads the settings again.
func macPowerScript(args []string) string {
	return `PATH="$PATH:/usr/sbin:/usr/bin"; export PATH
s=; [ "$(id -u)" = 0 ] || s="sudo -n"
if ! $s true 2>/dev/null </dev/null; then echo "error=root"; exit 3; fi
$s /usr/bin/pmset ` + strings.Join(args, " ") + ` </dev/null 2>&1 | sed 's/^/pmset_said=/'
` + powerMacProbe
}

// macPowerArgs splits `--why TEXT` off the words.
func macPowerArgs(words []string) ([]string, string, error) {
	for i, w := range words {
		if w != "--why" {
			continue
		}
		if i+1 >= len(words) {
			return nil, "", cli.UsageError("--why needs a reason")
		}
		why := strings.TrimSpace(words[i+1])
		if strings.ContainsAny(why, "\x00\r\n") || len(why) > 1000 {
			return nil, "", cli.UsageError("--why is one line of at most 1000 characters")
		}
		return slices.Concat(words[:i], words[i+2:]), why, nil
	}
	return words, "", nil
}
