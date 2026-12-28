package main

// lmice tools schedule on|off: a systemd user timer (lmice-tools) that
// installs newer releases of lmice and every tool installed here from one,
// daily and a few minutes after every start, so a device that was off
// catches up by itself. A Mac gets the same as a launchd LaunchAgent
// (com.linuxmice.lmice-tools). --if-on rewrites the job only where it is on
// and differs from this lmice's: every install of lmice runs that, through
// the newly installed lmice.

import (
	"errors"
	"fmt"
	"strings"
)

const (
	updateTimer = "lmice-tools"
	updateAgent = "com.linuxmice.lmice-tools"
)

func xmlEscape(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// updateAgentPlist is the LaunchAgent that keeps a Mac's lmice and the
// other tools it has from a release current (lmice first, so a new lmice
// installs the rest): daily at 05:40 (launchd runs a time missed while the
// Mac slept when it wakes) and at login, then it exits; nothing stays
// resident. Its lmice is the Go part alone, which hands tools install to
// the whole lmice of a fleet device: that one checks the release's
// signature and checksum and installs it here over the fleet's SSH.
func updateAgentPlist(device string) string {
	job := `exec >>"$HOME/Library/Logs/lmice-tools.log" 2>&1; date; l="$HOME/.local/bin/lmice"; "$l" --yes tools install lmice --update -d ` + device + `; "$l" --yes tools install --update -d ` + device
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + updateAgent + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>` + xmlEscape(job) + `</string>
	</array>
	<key>StartCalendarInterval</key>
	<dict>
		<key>Hour</key>
		<integer>5</integer>
		<key>Minute</key>
		<integer>40</integer>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>ProcessType</key>
	<string>Background</string>
	<key>LowPriorityIO</key>
	<true/>
	<key>Nice</key>
	<integer>10</integer>
</dict>
</plist>
`
}

func boolDigit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// updateAgentScript is the schedule's script for a Mac; it ends before the
// systemd part, which a Mac does not have.
func updateAgentScript(device string, on, ifOn bool) string {
	path := "$HOME/Library/LaunchAgents/" + updateAgent + ".plist"
	if !on {
		// launchctl disable is systemctl disable's counterpart: the job
		// stays off across logins, its file kept.
		return `if [ "$(uname -s)" = Darwin ]; then u=$(id -u); launchctl bootout "gui/$u/` + updateAgent + `" 2>/dev/null || true; launchctl disable "gui/$u/` + updateAgent + `" 2>/dev/null || true; echo 'lmice no longer updates itself here'; exit 0; fi` + "\n"
	}
	return `if [ "$(uname -s)" = Darwin ]; then
command -v launchctl >/dev/null 2>&1 || { echo "error=no launchctl here"; exit 3; }
if [ ` + boolDigit(ifOn) + ` = 1 ] && { [ ! -f "` + path + `" ] || launchctl print-disabled "gui/$(id -u)" 2>/dev/null | grep -Eq '"` + updateAgent + `" => (true|disabled)'; }; then echo "lmice's daily update is off on ` + device + `: left off"; exit 0; fi
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
cat > "` + path + `.new" <<'PLIST'
` + updateAgentPlist(device) + `PLIST
if cmp -s "` + path + `.new" "` + path + `"; then rm -f "` + path + `.new"; echo "lmice's daily update job on ` + device + ` is current"; exit 0; fi
mv -f "` + path + `.new" "` + path + `"
u=$(id -u)
launchctl bootout "gui/$u/` + updateAgent + `" 2>/dev/null || true
launchctl enable "gui/$u/` + updateAgent + `" 2>/dev/null || true
if launchctl bootstrap "gui/$u" "` + path + `" 2>/dev/null; then
  echo "lmice updates itself daily at 05:40 and at login on ` + device + ` (launchd: ` + updateAgent + `, ~/Library/Logs/lmice-tools.log)"
else
  echo "lmice updates itself daily at 05:40 and at login on ` + device + ` once ` + updateAgent + ` is loaded: nobody is signed in there now, so it loads at the next login"
fi
exit 0
fi
`
}

// scheduleScript is the whole on|off script for a device.
func scheduleScript(device string, on, ifOn bool) (string, error) {
	mac := updateAgentScript(device, on, ifOn)
	if !on {
		return mac + `export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user disable --now ` + updateTimer + `.timer >/dev/null 2>&1 || true; echo 'lmice no longer updates itself here'` + "\n", nil
	}
	// Where releases come from, written into the job: a device without
	// the fleet file still knows. Turning it off needs no source.
	reg, err := releaseFrom()
	if err != nil {
		return "", err
	}
	env := ""
	for _, kv := range [][2]string{{"LMICE_RELEASE_HOST", reg.host}, {"LMICE_FORGEJO_URL", reg.url}, {"LMICE_FORGEJO_OWNER", reg.owner}, {"LMICE_GITHUB_RELEASES", reg.github}} {
		plain := kv[1] != ""
		for _, c := range kv[1] {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(":/._-", c)) {
				plain = false
			}
		}
		if plain {
			env += "Environment=" + kv[0] + "=" + kv[1] + "\n"
		}
	}
	p, i := packagedBin, boolDigit(ifOn)
	return mac + `set -eu
command -v systemctl >/dev/null 2>&1 || { echo "error=neither systemd nor launchd here"; exit 3; }
if [ ! -e "$HOME/.local/bin/lmice" ] && [ -x ` + p + `/lmice ]; then echo "error=lmice here is the system package's (` + p + `/lmice), which the package manager updates; this timer updates lmice's own install in ~/.local/bin, so it is not needed"; exit 3; fi
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
if [ ` + i + ` = 1 ] && ! systemctl --user is-enabled --quiet ` + updateTimer + `.timer 2>/dev/null; then echo "lmice's daily update is off on $(hostname): left off"; exit 0; fi
d="$HOME/.config/systemd/user"; mkdir -p "$d"
# Each file is replaced only when it differs, so running this again (every
# lmice install does, with --if-on) changes nothing that is current.
changed=0
put() { cat > "$1.new"; if cmp -s "$1.new" "$1"; then rm -f "$1.new"; else mv -f "$1.new" "$1"; changed=1; fi; }
put "$d/` + updateTimer + `.service" <<'UNIT'
[Unit]
Description=LinuxMice: install newer releases of lmice and the tools installed here from one (lmice tools install --update), then each tool's daily step
After=network-online.target

[Service]
Type=oneshot
Nice=10
` + env + `ExecStart=/bin/sh -c '"$HOME/.local/bin/lmice" --yes tools install lmice --update; "$HOME/.local/bin/lmice" --yes tools install --update'
UNIT
put "$d/` + updateTimer + `.timer" <<'UNIT'
[Unit]
Description=LinuxMice: keep lmice and its release-installed tools current, daily and after a restart

[Timer]
OnBootSec=5min
OnCalendar=*-*-* 05:40
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
UNIT
[ "$changed" = 0 ] || systemctl --user daemon-reload
systemctl --user enable --now ` + updateTimer + `.timer >/dev/null
if [ ` + i + ` = 1 ] && [ "$changed" = 0 ]; then echo "lmice's daily update job on $(hostname) is current"
elif [ ` + i + ` = 1 ]; then echo "lmice's daily update job on $(hostname) rewritten to this lmice's"
else echo "lmice updates itself daily and after every restart on $(hostname)"; fi
`, nil
}

// toolsScheduleState is whether the daily update is on on device: "on",
// "off", or "" when it could not be read. It reads only (systemd's
// is-enabled; on a Mac, the LaunchAgent's file and launchd's disabled list).
func toolsScheduleState(f *toolsFleet, device string) string {
	script := `if [ "$(uname -s)" = Darwin ]; then
  p="$HOME/Library/LaunchAgents/` + updateAgent + `.plist"
  if [ -f "$p" ] && ! launchctl print-disabled "gui/$(id -u)" 2>/dev/null | grep -Eq '"` + updateAgent + `" => (true|disabled)'; then echo state=on; else echo state=off; fi
  exit 0
fi
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
if systemctl --user is-enabled --quiet ` + updateTimer + `.timer 2>/dev/null; then echo state=on; else echo state=off; fi
`
	_, out, away := f.run(device, script, queryTime)
	if away != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		if state, found := strings.CutPrefix(strings.TrimSpace(line), "state="); found {
			return state
		}
	}
	return ""
}

// updateSchedule turns the daily update on or off on device.
func updateSchedule(f *toolsFleet, device string, on, ifOn bool) (string, error) {
	// The device's fleet name goes into the Mac's job as a word of its own.
	if !validVersion(device) {
		return "", fmt.Errorf("%q is not a device name", device)
	}
	script, err := scheduleScript(device, on, ifOn)
	if err != nil {
		return "", err
	}
	ok, out, away := f.run(device, script, queryTime)
	if away != nil {
		return "", fmt.Errorf("%s: %s", device, away.detail)
	}
	for _, line := range strings.Split(out, "\n") {
		if e, found := strings.CutPrefix(line, "error="); found {
			return "", errors.New(device + ": " + e)
		}
	}
	if !ok {
		return "", fmt.Errorf("%s: %s", device, lastLinesOf(out, 6))
	}
	return strings.TrimSpace(out), nil
}
