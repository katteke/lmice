package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
)

// Cinnamon drives monitor power itself. Changing X server timers directly
// bypasses its playback inhibitors and does not survive the next login.
type cinnamonIdle struct {
	Screen   uint64 `json:"display_seconds"`
	Sleep    uint64 `json:"sleep_seconds"`
	Delay    uint64 `json:"idle_seconds"`
	Grace    uint64 `json:"lock_delay_seconds"`
	Activate bool   `json:"idle_activation"`
	Lock     bool   `json:"lock_enabled"`
}

func (p cinnamonIdle) lockText() string {
	if !p.Activate || !p.Lock || p.Delay == 0 {
		return "off on idle"
	}
	return idle(p.Delay + p.Grace)
}

const cinnamonSession = `set -e
pgrep -xu "$(id -u)" cinnamon >/dev/null || exit 1
export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u)/bus"
power=org.cinnamon.settings-daemon.plugins.power
saver=org.cinnamon.desktop.screensaver
session=org.cinnamon.desktop.session
`
const cinnamonRead = `
gsettings get "$power" sleep-display-ac
gsettings get "$power" sleep-inactive-ac-timeout
gsettings get "$session" idle-delay
gsettings get "$saver" lock-delay
gsettings get "$saver" idle-activation-enabled
gsettings get "$saver" lock-enabled
`

func readCinnamonIdle(m Machine, this, change string) (*cinnamonIdle, error) {
	text, _, err := scriptOn(m, this, cinnamonSession+change+cinnamonRead, "", 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%s: need a running Cinnamon desktop with accessible settings: %w", m.ID, err)
	}
	return parseCinnamonIdle(text)
}

func parseCinnamonIdle(text string) (*cinnamonIdle, error) {
	var p cinnamonIdle
	if strings.Count(strings.TrimSpace(text), "\n") != 5 {
		return nil, fmt.Errorf("expected six Cinnamon settings")
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(text), "%d\n%d\nuint32 %d\nuint32 %d\n%t\n%t", &p.Screen, &p.Sleep, &p.Delay, &p.Grace, &p.Activate, &p.Lock); err != nil {
		return nil, fmt.Errorf("could not read Cinnamon idle settings: %w", err)
	}
	return &p, nil
}

// Load the four user settings together so a partial change cannot leave
// the desktop blanking without its requested lock.
func (p cinnamonIdle) lockScript() string {
	return fmt.Sprintf(`dconf load /org/cinnamon/ <<'END'
[desktop/session]
idle-delay=uint32 %d
[desktop/screensaver]
lock-delay=uint32 %d
idle-activation-enabled=%t
lock-enabled=%t
END
`, p.Delay, p.Grace, p.Activate, p.Lock)
}

func (p cinnamonIdle) idleChange(word string, seconds uint64) (cinnamonIdle, string, string) {
	next := p
	if word == "lock" {
		next.Activate, next.Lock, next.Delay, next.Grace = true, true, seconds, 0
		return next, `[ "$(gsettings get org.cinnamon.desktop.lockdown disable-lock-screen)" = false ] || exit 1
` + next.lockScript(), p.lockScript()
	}
	key, old := "sleep-display-ac", p.Screen
	if word == "sleep" {
		key, old = "sleep-inactive-ac-timeout", p.Sleep
		next.Sleep = seconds
	} else {
		next.Screen = seconds
	}
	set := func(sec uint64) string {
		return fmt.Sprintf("gsettings set org.cinnamon.settings-daemon.plugins.power %s %d", key, sec)
	}
	script := set(seconds)
	if word == "sleep" && seconds > 0 {
		script = `[ "$(gsettings get "$power" sleep-inactive-ac-type)" = "'suspend'" ] || exit 1
` + script
	}
	return next, script, set(old)
}

func setLinuxIdle(opts cli.Options, m Machine, this string, words []string, why string, out io.Writer) (err error) {
	word := words[0]
	timer := word
	if timer == "lock" {
		timer = "screen"
	}
	c, err := windowsPowerWord([]string{timer, words[1]})
	if err != nil {
		return err
	}
	before, err := readCinnamonIdle(m, this, "")
	if err != nil {
		return err
	}
	want, script, undo := before.idleChange(word, c.value)
	detail := "on AC, " + c.say(c.value)
	if word == "lock" {
		detail = "lock the session on AC and battery " + idle(c.value) + " idle"
	}
	if *before == want {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": m.ID, "changed": false, "cinnamon": before})
		}
		fmt.Fprintf(out, "%s: already set: %s\n", m.ID, detail)
		return nil
	}
	question := fmt.Sprintf("%s: %s?", m.ID, detail)
	if err = cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("power."+word, question, err) }()
	after, err := readCinnamonIdle(m, this, script)
	if err != nil {
		return err
	}
	if *after != want {
		return fmt.Errorf("%s: Cinnamon settings differ after change (%+v), expected %+v", m.ID, *after, want)
	}
	if why == "" {
		why = "user's idle power preference"
	}
	t := Tweak{Name: "power-" + word, What: detail, Why: why, Since: backupDate(), Undo: undo}
	saved := saveTweak(m.ID, t, "lmice power", true)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": m.ID, "changed": true, "cinnamon": after, "recorded": saved})
	}
	fmt.Fprintf(out, "%s: %s; verified, tweak %s %s\n", m.ID, detail, t.Name, saved)
	return nil
}
