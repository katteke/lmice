package main

// `lmice servers`: servers that aren't fleet devices (a VPS, say), from the
// `[[server]]` list in `~/.config/linuxmice/attention.toml`.
//
// `lmice servers` shows each one's reboot, update, service, disk and container
// state; `lmice servers update -d NAME` installs the pending updates due by the
// fleet's release-age rule (`lmice deps updates`) and `lmice servers reboot -d
// NAME` restarts it. Both run detached on the server (`systemd-run`), so a
// Tailscale or SSH restart in the middle can't cut them off, and both need
// passwordless sudo there.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/lmiceroot"
)

const (
	serversSchema       = "linuxmice.servers.v1"
	serversChangeSchema = "linuxmice.servers.change.v1"
	serversSettingsRel  = ".config/linuxmice/attention.toml"
)

var cmdServers = Command{
	Name:    "servers",
	About:   "Servers outside the fleet (a VPS): reboot, updates, services, disk, containers; update or reboot one",
	Details: "Servers listed as [[server]] in ~/.config/linuxmice/attention.toml, reached through their SSH alias. `lmice servers` shows each one's state; `update -d NAME` installs the pending updates due by the fleet's rule (a security release at once, a routine one once 14 days old; --all every one) and `reboot -d NAME` restarts it and waits until it answers. Both run detached on the server, so a Tailscale restart can't cut them off, and need passwordless sudo there. If a server can't be reached at all, its provider's web console (the hosting provider's console for a VPS) still works.\n\n`lmice servers update -d NAME`: install a server's pending updates that are due by the fleet's rule (a security release at once, a routine one once 14 days old, one whose day is unknown or still phased held); `-n` shows the plan (`lmice deps updates -d NAME`); `--all` installs every pending update instead (apt-get update and upgrade). A server without apt (Arch, Omarchy) updates as a whole.\n\n`lmice servers reboot -d NAME`: restart a server and wait until it answers again; asks first.",
	Example: "lmice servers; lmice servers update -d vps1 -n; lmice servers update -d vps1 -y; lmice servers update -d vps1 --all -y; lmice servers reboot -d vps1 -y",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	options: "Options: update [-d NAME] [--all], reboot [-d NAME], -n (show the plan, change nothing), -y (approve without asking), -o json\n",
	run:     runServers,
}

// ServerState is one server's status in `lmice servers`.
type ServerState struct {
	Name            string   `json:"name"`
	SSH             string   `json:"ssh"`
	Status          string   `json:"status"`
	Detail          string   `json:"detail"`
	RebootRequired  bool     `json:"reboot_required"`
	Updates         uint64   `json:"updates"`
	SecurityUpdates uint64   `json:"security_updates"`
	Family          string   `json:"family,omitempty"`
	FailedUnits     []string `json:"failed_units"`
	DiskPercent     uint64   `json:"disk_percent"`
	Unhealthy       []string `json:"unhealthy"`
	Restarting      []string `json:"restarting"`
	UptimeSeconds   uint64   `json:"uptime_seconds"`
	Kernel          string   `json:"kernel"`
	Outdated        []string `json:"outdated"`
	Uncheckable     []string `json:"uncheckable"`
}

// ServersReport is `lmice servers -o json`.
type ServersReport struct {
	SchemaVersion string        `json:"schema_version"`
	Servers       []ServerState `json:"servers"`
}

// ServerUpdatePlan is `lmice servers update -d NAME -n -o json`.
type ServerUpdatePlan struct {
	Device     string                `json:"device"`
	System     string                `json:"system"`
	MinAgeDays uint64                `json:"min_age_days"`
	Updates    []ServerPlannedUpdate `json:"updates"`
	Now        []string              `json:"now"`
	Notes      []string              `json:"notes,omitempty"`
}

// ServerPlannedUpdate is one pending update in ServerUpdatePlan.
type ServerPlannedUpdate struct {
	Name      string `json:"name"`
	From      string `json:"from"`
	To        string `json:"to"`
	Origin    string `json:"origin"`
	Action    string `json:"action"`
	Why       string `json:"why"`
	Published string `json:"published,omitempty"`
	HeldUntil string `json:"held_until,omitempty"`
}

// ServerChange is `lmice servers update|reboot -o json`.
type ServerChange struct {
	SchemaVersion string `json:"schema_version"`
	Server        string `json:"server"`
	Action        string `json:"action"`
	Success       bool   `json:"success"`
	Output        string `json:"output"`
}

const serverProbeScript = `export LC_ALL=C
d() { docker "$@" 2>/dev/null || sudo -n docker "$@" 2>/dev/null; }
if command -v pacman >/dev/null 2>&1 && ! command -v apt >/dev/null 2>&1; then
  # Arch and Omarchy: an update removes the running kernel's modules (or
  # Omarchy leaves its marker); checkupdates (pacman-contrib) reads pending
  # updates from its own copy of the lists, never a partial upgrade. Arch
  # marks no update as a security one.
  r=0
  if ls /usr/lib/modules/*/modules.builtin >/dev/null 2>&1 && [ ! -f "/usr/lib/modules/$(uname -r)/modules.builtin" ]; then r=1; fi
  [ -f "$HOME/.local/state/omarchy/reboot-required" ] && r=1
  echo "reboot=$r"
  if command -v checkupdates >/dev/null 2>&1; then echo "updates=$(checkupdates 2>/dev/null | wc -l)"; else echo "updates_unread=checkupdates is not installed (pacman-contrib)"; fi
  if grep -Eq '^ID="?omarchy"?$' /etc/os-release 2>/dev/null || command -v omarchy >/dev/null 2>&1; then echo "family=omarchy"; else echo "family=arch"; fi
else
echo "reboot=$([ -f /var/run/reboot-required ] && echo 1 || echo 0)"
echo "updates=$(apt list --upgradable 2>/dev/null | tail -n +2 | wc -l)"
echo "security=$(apt list --upgradable 2>/dev/null | grep -c -- '-security')"
fi
echo "failed=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
echo "disk=$(df -P / | awk 'NR==2{print $5}' | tr -d %)"
echo "unhealthy=$(d ps --filter health=unhealthy --format '{{.Names}}' | tr '\n' ' ')"
echo "restarting=$(d ps --filter status=restarting --format '{{.Names}}' | tr '\n' ' ')"
echo "uptime=$(cut -d. -f1 /proc/uptime)"
echo "kernel=$(uname -r)"
`

// serverOmarchyUpdateRun is the Omarchy update wrapper (ADR 0143): no single
// quote in it, because serverUpdateStart places it between single quotes.
const serverOmarchyUpdateRun = `sudo -n true 2>/dev/null || { echo "no passwordless sudo now (a timed grant Omarchy revoked?): no update ran, none waits at a prompt"; exit 3; }
log=${LMICE_PACMAN_LOG:-/var/log/pacman.log}
n0=$(sudo -n snapper -c root --csvout list --columns number 2>/dev/null | tail -n 1)
l0=$(wc -l < "$log" 2>/dev/null || echo 0)
g=$(mktemp -d) || exit 1
printf "%s\n" "#!/bin/sh" "# lmice: Omarchy update mise step under a 14-day release age, ADR 0143" "command -v mise >/dev/null 2>&1 || exit 0" "echo \"lmice: mise up, releases younger than 14 days held back (ADR 0143)\"" "MISE_MINIMUM_RELEASE_AGE=14d exec mise up" > "$g/omarchy-update-mise"
printf "%s\n" "#!/bin/sh" "# lmice: no AUR step in Omarchy update, ADR 0143" "echo \"lmice: Omarchy AUR step skipped, yay not run (ADR 0143); lmice attention lists each foreign package\"" > "$g/omarchy-update-aur-pkgs"
chmod 755 "$g/omarchy-update-mise" "$g/omarchy-update-aur-pkgs"
f=$(pacman -Qqm 2>/dev/null | tr "\n" " ")
f=${f% }
echo "lmice: foreign packages: ${f:-none}; the AUR step runs no yay either way (ADR 0143)"
PATH="$g:$PATH" "$1" update -y </dev/null
r=$?
rm -rf "$g"
case $n0 in "" | *[!0-9]*) exit "$r" ;; esac
tail -n +"$((l0 + 1))" "$log" 2>/dev/null | grep -q "\[ALPM\] transaction started" && exit "$r"
for n in $(sudo -n snapper -c root --csvout list --columns number 2>/dev/null | awk -F, -v n0="$n0" "NR > 1 && \$1 ~ /^[0-9]+\$/ && \$1 + 0 > n0 + 0 { print \$1 }"); do
  sudo -n snapper -c root delete "$n" && echo "the update changed no package: deleted its snapshot $n"
done
exit "$r"`

const serverUpdateStart = `set -e
p='@PACKAGES@'
if [ "$lmr" = helper ] && ! command -v omarchy >/dev/null 2>&1; then $lmr_run updates $p >/dev/null; echo started; exit 0; fi
sudo -n true || { echo 'passwordless sudo is needed on @NAME@'; exit 3; }
sudo -n systemctl reset-failed @UNIT@ 2>/dev/null || true
if command -v apt-get >/dev/null 2>&1 && [ -n "$p" ]; then
  sudo -n systemd-run --unit @UNIT@ --collect --setenv=DEBIAN_FRONTEND=noninteractive apt-get -y -q -o Dpkg::Options::=--force-confold install --only-upgrade $p >/dev/null
elif command -v apt-get >/dev/null 2>&1; then
  sudo -n systemd-run --unit @UNIT@ --collect --setenv=DEBIAN_FRONTEND=noninteractive sh -c 'apt-get update -q && apt-get -y -q -o Dpkg::Options::=--force-confold --with-new-pkgs upgrade' >/dev/null
elif o=$(command -v omarchy 2>/dev/null) || { [ -x "$HOME/.local/share/omarchy/bin/omarchy" ] && o=$HOME/.local/share/omarchy/bin/omarchy; }; then
  b=/usr/share/omarchy/default/bash/env-bootstrap
  if [ -r "$b" ]; then . "$b"; else OMARCHY_PATH=${OMARCHY_PATH:-$HOME/.local/share/omarchy}; fi
  w='` + serverOmarchyUpdateRun + `'
  sudo -n systemd-run --unit @UNIT@ --collect --property=RuntimeMaxSec=3h --uid="$(id -u)" --gid="$(id -g)" --setenv=HOME="$HOME" --setenv=PATH="$PATH" --setenv=OMARCHY_PATH="$OMARCHY_PATH" --setenv=OMARCHY_UPDATE_UNATTENDED=1 sh -c "$w" lmice-update "$o" >/dev/null
elif command -v pacman >/dev/null 2>&1; then
  sudo -n systemd-run --unit @UNIT@ --collect pacman -Syu --noconfirm >/dev/null
else
  echo 'neither apt-get nor pacman is on @NAME@'; exit 3
fi
echo started
`

// Replaced by tests so they never reach SSH, sleep, or live systems.
var (
	serverSSHFunc        = serversSSH
	serverHostFunc       = serverHost
	serverUpdatePlanFunc = serverUpdatePlan
	serverSleepFunc      = time.Sleep
	serverNowFunc        = time.Now
)

func serverPlainPath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/._-", c) >= 0) {
			return false
		}
	}
	return true
}

// serverInstalledScript compares each installed copy with its source.
func serverInstalledScript(installed []fleetfile.Installed) string {
	var b strings.Builder
	b.WriteString("if sudo -n true 2>/dev/null; then s=1; else s=; fi\n")
	for _, item := range installed {
		if !serverPlainPath(item.Source) || !serverPlainPath(item.Copy) {
			continue
		}
		fmt.Fprintf(&b,
			"if [ -n \"$s\" ]; then sudo -n cmp -s '%s' '%s'; r=$?; else r=2; fi\n"+
				"case $r in 0) ;; 1) echo 'outdated=%s' ;; *) echo 'uncheckable=%s' ;; esac\n",
			item.Source, item.Copy, item.Copy, item.Copy)
	}
	return b.String()
}

// serverScriptBlock wraps a script as one `{ }` block with stdin from /dev/null
// while preserving the script's own exit status.
func serverScriptBlock(script string) string {
	return "{\n" + script + "\n} </dev/null\n"
}

func serverMachine(s fleetfile.Server) Machine {
	owners := make([]Owner, 0, len(s.Owner))
	for _, o := range s.Owner {
		prefix := o.Prefix
		if prefix == nil {
			prefix = []string{}
		}
		owners = append(owners, Owner{Project: o.Project, Prefix: prefix, Docs: o.Docs})
	}
	return Machine{
		ID:     s.Name,
		Kind:   "server",
		Does:   s.Does,
		SSH:    append(aliasSSH(), s.SSH),
		Owners: owners,
	}
}

func serversSSH(s fleetfile.Server, input string, timeout time.Duration) (string, error) {
	if s.SSH == "" || strings.HasPrefix(s.SSH, "-") {
		return "", fmt.Errorf("%q is not an SSH alias", s.SSH)
	}
	m := serverMachine(s)
	r := runOn(m, "", []string{"sh", "-s"}, serverScriptBlock(input), timeout)
	if r.TimedOut {
		return "", fmt.Errorf("%s: timed out", s.Name)
	}
	text := r.Stdout + r.Stderr
	if !r.Started || r.Code != 0 || r.Err != nil {
		msg := strings.TrimSpace(text)
		if msg == "" && r.Err != nil {
			msg = r.Err.Error()
		}
		return "", errors.New(msg)
	}
	return text, nil
}

// serverHost returns the hostname a server's SSH alias resolves to via local
// `ssh -G` (nothing is contacted). Empty when ssh can't say.
func serverHost(s fleetfile.Server) string {
	if s.SSH == "" || strings.HasPrefix(s.SSH, "-") {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshBinary(), "-G", s.SSH)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return ""
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, "hostname "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// serverUpdateWord checks NAME=VERSION for Debian/Ubuntu apt-get install.
func serverUpdateWord(word string) bool {
	name, version, ok := strings.Cut(word, "=")
	if !ok || name == "" || version == "" {
		return false
	}
	c0 := name[0]
	if !(c0 >= 'a' && c0 <= 'z' || c0 >= '0' && c0 <= '9') {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("+.-", c) >= 0) {
			return false
		}
	}
	v0 := version[0]
	if !(v0 >= 'a' && v0 <= 'z' || v0 >= 'A' && v0 <= 'Z' || v0 >= '0' && v0 <= '9') {
		return false
	}
	for i := 0; i < len(version); i++ {
		c := version[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".+~:-", c) >= 0) {
			return false
		}
	}
	return true
}

func serverProbe(s fleetfile.Server) ServerState {
	state := ServerState{
		Name:        s.Name,
		SSH:         s.SSH,
		Status:      "ok",
		FailedUnits: []string{},
		Unhealthy:   []string{},
		Restarting:  []string{},
		Outdated:    []string{},
		Uncheckable: []string{},
	}
	script := serverProbeScript + serverInstalledScript(s.Installed)
	text, err := serverSSHFunc(s, script, 40*time.Second)
	if err != nil {
		state.Status = "unreachable"
		state.Detail = err.Error()
		return state
	}
	return parseServerProbe(state, text)
}

func parseServerProbe(state ServerState, text string) ServerState {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		values[k] = v
		switch k {
		case "outdated":
			state.Outdated = append(state.Outdated, v)
		case "uncheckable":
			state.Uncheckable = append(state.Uncheckable, v)
		}
	}
	num := func(k string) uint64 {
		n, _ := strconv.ParseUint(values[k], 10, 64)
		return n
	}
	words := func(k string) []string {
		f := strings.Fields(values[k])
		if f == nil {
			return []string{}
		}
		return f
	}
	state.RebootRequired = values["reboot"] == "1"
	state.Updates = num("updates")
	state.SecurityUpdates = num("security")
	state.Family = values["family"]
	unread := values["updates_unread"]
	state.FailedUnits = words("failed")
	state.DiskPercent = num("disk")
	state.Unhealthy = words("unhealthy")
	state.Restarting = words("restarting")
	state.UptimeSeconds = num("uptime")
	state.Kernel = values["kernel"]

	updatesText := fmt.Sprintf("%d update(s)", state.Updates)
	if unread != "" {
		updatesText = "updates not read: " + unread
	}
	rebootText := ""
	if state.RebootRequired {
		rebootText = ", reboot needed"
	}
	failedText := ""
	if len(state.FailedUnits) > 0 {
		failedText = ", failed: " + strings.Join(state.FailedUnits, " ")
	}
	outdatedText := ""
	if len(state.Outdated) > 0 {
		outdatedText = ", outdated: " + strings.Join(state.Outdated, " ")
	}
	state.Detail = fmt.Sprintf("kernel %s, disk %d%%, %s%s%s%s",
		state.Kernel, state.DiskPercent, updatesText, rebootText, failedText, outdatedText)
	return state
}

func serversStatus() (ServersReport, error) {
	servers, err := fleetfile.Servers(fleetHome())
	if err != nil {
		return ServersReport{}, err
	}
	states := make([]ServerState, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func(i int, s fleetfile.Server) {
			defer wg.Done()
			states[i] = serverProbe(s)
		}(i, s)
	}
	wg.Wait()
	return ServersReport{SchemaVersion: serversSchema, Servers: states}, nil
}

func serverFind(name string) (fleetfile.Server, error) {
	servers, err := fleetfile.Servers(fleetHome())
	if err != nil {
		return fleetfile.Server{}, err
	}
	names := make([]string, 0, len(servers))
	for _, s := range servers {
		if s.Name == name {
			return s, nil
		}
		names = append(names, s.Name)
	}
	return fleetfile.Server{}, fmt.Errorf("no server %q in ~/%s; servers: %s", name, serversSettingsRel, strings.Join(names, ", "))
}

func serverUpdatePlan(name string) (ServerUpdatePlan, error) {
	s, err := serverFind(name)
	if err != nil {
		return ServerUpdatePlan{}, err
	}
	m := serverMachine(s)
	depsPlan, err := readDepsUpdates(m, "", serverNowFunc(), func() (DepsReport, error) {
		return collectDeps("", []Machine{m}, false, "", "")
	})
	if err != nil {
		return ServerUpdatePlan{}, fmt.Errorf("%s: the update plan (lmice deps updates -d %s): %w", name, name, err)
	}
	plan := ServerUpdatePlan{
		Device:     depsPlan.Device,
		System:     depsPlan.System,
		MinAgeDays: uint64(depsPlan.MinAgeDays),
		Updates:    make([]ServerPlannedUpdate, 0, len(depsPlan.Updates)),
		Now:        make([]string, 0, len(depsPlan.Now)),
		Notes:      depsPlan.Notes,
	}
	for _, u := range depsPlan.Updates {
		plan.Updates = append(plan.Updates, ServerPlannedUpdate{
			Name:      u.Name,
			From:      u.From,
			To:        u.To,
			Origin:    u.Origin,
			Action:    u.Action,
			Why:       u.Why,
			Published: u.Published,
			HeldUntil: u.HeldUntil,
		})
	}
	for _, word := range depsPlan.Now {
		if !serverUpdateWord(word) {
			return ServerUpdatePlan{}, fmt.Errorf("%s: the plan names %q, not a package's NAME=VERSION", name, word)
		}
		plan.Now = append(plan.Now, word)
	}
	return plan, nil
}

func serverUpdate(name string, packages []string) (ServerChange, error) {
	s, err := serverFind(name)
	if err != nil {
		return ServerChange{}, err
	}
	for _, word := range packages {
		if !serverUpdateWord(word) {
			return ServerChange{}, fmt.Errorf("%s: %q is not a package's NAME=VERSION", name, word)
		}
	}
	const unit = "lmice-update"
	start := lmiceroot.CallerScript + serverUpdateStart
	start = strings.ReplaceAll(start, "@NAME@", name)
	start = strings.ReplaceAll(start, "@UNIT@", unit)
	start = strings.ReplaceAll(start, "@PACKAGES@", strings.Join(packages, " "))
	if _, err := serverSSHFunc(s, start, 60*time.Second); err != nil {
		return ServerChange{}, err
	}
	check := fmt.Sprintf("if systemctl is-active -q %s; then echo running; else echo finished; journalctl -u %s -n 4 --no-pager -o cat 2>/dev/null; fi\n", unit, unit)
	deadline := serverNowFunc().Add(30 * time.Minute)
	for {
		serverSleepFunc(10 * time.Second)
		text, err := serverSSHFunc(s, check, 30*time.Second)
		if err == nil && strings.HasPrefix(text, "finished") {
			after := serverProbe(s)
			return ServerChange{
				SchemaVersion: serversChangeSchema,
				Server:        name,
				Action:        "update",
				Success:       after.Status == "ok",
				Output:        fmt.Sprintf("%s\nnow: %s", strings.TrimSpace(strings.TrimPrefix(text, "finished")), after.Detail),
			}, nil
		}
		if serverNowFunc().Before(deadline) {
			continue
		}
		if err != nil {
			return ServerChange{}, err
		}
		return ServerChange{}, fmt.Errorf("%s: the update is still running after 30 minutes: %s", name, strings.TrimSpace(text))
	}
}

func serverReboot(name string) (ServerChange, error) {
	s, err := serverFind(name)
	if err != nil {
		return ServerChange{}, err
	}
	before := serverProbe(s)
	const script = "sudo -n true || { echo 'passwordless sudo is needed'; exit 3; }\nsudo -n systemd-run --on-active=2 systemctl reboot >/dev/null && echo rebooting\n"
	if _, err := serverSSHFunc(s, script, 30*time.Second); err != nil {
		return ServerChange{}, err
	}
	serverSleepFunc(30 * time.Second)
	deadline := serverNowFunc().Add(10 * time.Minute)
	threshold := max(before.UptimeSeconds, 60)
	for {
		state := serverProbe(s)
		if state.Status == "ok" && state.UptimeSeconds < threshold {
			return ServerChange{
				SchemaVersion: serversChangeSchema,
				Server:        name,
				Action:        "reboot",
				Success:       len(state.Unhealthy) == 0 && len(state.Restarting) == 0,
				Output:        "back after the reboot: " + state.Detail,
			}, nil
		}
		if serverNowFunc().After(deadline) {
			return ServerChange{}, fmt.Errorf("%s did not answer within 10 minutes of the reboot; use the provider's console", name)
		}
		serverSleepFunc(10 * time.Second)
	}
}

func textServers(r ServersReport) string {
	if len(r.Servers) == 0 {
		return "No servers listed in ~/.config/linuxmice/attention.toml."
	}
	lines := make([]string, 0, len(r.Servers))
	for _, s := range r.Servers {
		status := s.Status
		if s.Status == "ok" && (len(s.FailedUnits) > 0 || s.RebootRequired || len(s.Unhealthy) > 0) {
			status = "needs attention"
		}
		lines = append(lines, fmt.Sprintf("%s: %s - %s", s.Name, status, s.Detail))
	}
	return strings.Join(lines, "\n")
}

func textServerUpdatePlan(plan ServerUpdatePlan) string {
	now := len(plan.Now)
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d pending update(s), %d to install now, %d held (a security release at once, a routine one once %d days old)\n",
		plan.Device, len(plan.Updates), now, len(plan.Updates)-now, plan.MinAgeDays)
	for _, u := range plan.Updates {
		fmt.Fprintf(&b, "  %-4s  %s %s (from %s): %s\n", u.Action, u.Name, u.To, u.From, u.Why)
	}
	for _, note := range plan.Notes {
		fmt.Fprintf(&b, "note: %s\n", note)
	}
	return b.String()
}

func textServerChange(c ServerChange) string {
	status := "needs a look"
	if c.Success {
		status = "done"
	}
	return fmt.Sprintf("%s %s: %s\n%s", c.Server, c.Action, status, strings.TrimSpace(c.Output))
}

func serverDeviceNeeded(devices []string, positional, usage string) (string, error) {
	if len(devices) > 1 {
		return "", cli.UsageError("one server at a time: " + usage)
	}
	if len(devices) == 1 {
		if positional != "" {
			return "", cli.UsageError(fmt.Sprintf("unexpected %q (server %q already named with -d)", positional, devices[0]))
		}
		return devices[0], nil
	}
	if positional != "" {
		return deviceNeeded("", positional, usage)
	}
	return "", cli.UsageError("name a server: " + usage)
}

func runServers(opts cli.Options, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice servers takes no --fleet")
	}
	if len(opts.Rest) == 0 {
		if len(opts.Devices) > 0 {
			return cli.UsageError("lmice servers reads all servers in attention.toml; use update -d NAME or reboot -d NAME for one")
		}
		report, err := serversStatus()
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, textServers(report))
		return err
	}
	kind := opts.Rest[0]
	if kind != "update" && kind != "reboot" {
		return cli.UsageError(fmt.Sprintf("lmice servers: unknown subcommand %q (expected update or reboot)", kind))
	}
	var all bool
	var positional string
	for _, arg := range opts.Rest[1:] {
		switch {
		case arg == "--all" && kind == "update":
			all = true
		case strings.HasPrefix(arg, "-"):
			return cli.UsageError(fmt.Sprintf("lmice servers %s: unknown option %q", kind, arg))
		case positional == "":
			positional = arg
		default:
			return cli.UsageError(fmt.Sprintf("lmice servers %s: unexpected %q", kind, arg))
		}
	}
	name, err := serverDeviceNeeded(opts.Devices, positional, fmt.Sprintf("lmice servers %s -d D", kind))
	if err != nil {
		return err
	}
	var plan *ServerUpdatePlan
	if kind == "update" && !all {
		p, err := serverUpdatePlanFunc(name)
		if err != nil {
			return err
		}
		if p.System == "apt" {
			plan = &p
		}
	} else if !opts.DryRun {
		if _, err := serverFind(name); err != nil {
			return err
		}
	}
	var question string
	switch {
	case plan != nil:
		if !opts.Yes || opts.DryRun {
			if opts.JSON {
				if err := cli.WriteJSON(out, plan); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprint(out, textServerUpdatePlan(*plan)); err != nil {
					return err
				}
			}
		}
		if len(plan.Now) == 0 {
			if !opts.JSON {
				fmt.Fprintf(os.Stderr, "Nothing to install on %s now: every pending update is held to its day (--all installs them anyway).\n", name)
			}
			return nil
		}
		question = fmt.Sprintf("Install %d update(s) on %s now, %d held to their day? Services may restart briefly.",
			len(plan.Now), name, len(plan.Updates)-len(plan.Now))
	case kind == "update" && all:
		question = fmt.Sprintf("Install every pending update on %s, routine releases younger than 14 days too? Services may restart briefly.", name)
	case kind == "update":
		question = fmt.Sprintf("Install pending updates on %s? Services may restart briefly.", name)
	default:
		question = fmt.Sprintf("Reboot %s? It is down for about a minute.", name)
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	var runErr error
	defer func() { changes.RecordApproved("servers."+kind, question, runErr) }()
	fmt.Fprintf(os.Stderr, "Working on %s…\n", name)
	var change ServerChange
	if kind == "update" {
		var pkgs []string
		if plan != nil {
			pkgs = plan.Now
		}
		change, runErr = serverUpdate(name, pkgs)
	} else {
		change, runErr = serverReboot(name)
	}
	if runErr != nil {
		return runErr
	}
	if opts.JSON {
		if err := cli.WriteJSON(out, change); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(out, textServerChange(change)); err != nil {
			return err
		}
	}
	if !change.Success {
		runErr = cli.Answered{Err: errors.New("the server did not come back clean; see above")}
		return runErr
	}
	return nil
}
