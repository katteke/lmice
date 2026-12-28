package main

// Boot readers in lmice health: what did not come back after a restart, and
// what will not come back after the next one. Read in the same probe as the
// rest of health (one SSH round trip, no root, no network) and judged with
// a fix line each, so Attention shows every one as an item.
//
// Once a server restarted for a kernel fix and two things stayed
// down: a nightly job whose sign-in lives in the login keyring, which a
// desktop that logs in by itself leaves locked, and a container that
// mounted a secrets file from an agent's scratchpad under /tmp, which the
// boot clears. Health said the job failed but not why; nothing said the
// container was down, and nothing had said beforehand that it would be.
//
//   - units-failed, lmice-job-failed: the unit's own last log line since the
//     boot, as why (unit_down);
//   - unit-not-started: an enabled unit the boot's own targets want that
//     has not started since the boot (a dependency failed, a mount missing);
//   - containers-down: a container whose restart policy says it runs,
//     stopped with an error (docker inspect's State.Error, or its exit code);
//   - keyring-locked: autologin left the login keyring locked while a
//     sign-in something here uses is kept in it (gh's), and
//     keyring-locks-at-boot, information while it is unlocked: the next
//     restart locks it again;
//   - wiped-path: a container's bind mount or a unit's program, environment
//     file, working folder or writable folder under /tmp, /var/tmp,
//     /run/user/UID or an agent's scratchpad, which breaks at the next boot
//     (a secret never belongs in a scratchpad). The path is named; the file
//     is never read.
//
// Linux first; a Mac reads its containers the same way (Docker Desktop), and
// its own jobs are upkeep's (job-failed). A Windows PC has none of these.

import (
	"context"
	_ "embed"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed health-boot.sh
var healthBootProbe string

// UnitDown is a unit that failed, or an enabled one that has not started
// since the boot.
type UnitDown struct {
	// Scope: system or user.
	Scope string `json:"scope"`
	Unit  string `json:"unit"`
	// State: failed or not-started.
	State string `json:"state"`
	// Result is systemd's (exit-code, signal, timeout, ...) for a failed one.
	Result string `json:"result,omitempty"`
	// Line is the last line it, or systemd about it, logged since the boot.
	Line string `json:"line,omitempty"`
}

// ContainerDown is a container whose restart policy says it runs and that
// stopped with an error.
type ContainerDown struct {
	Name     string `json:"name"`
	Policy   string `json:"policy"`
	Status   string `json:"status"`
	ExitCode int    `json:"exit_code"`
	// Finished: when it stopped (UTC, RFC 3339), empty when Docker has none.
	Finished string `json:"finished,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Keyring is the login keyring on a desktop that logs in by itself, read
// where a sign-in something uses is kept in it.
type Keyring struct {
	// State: locked, unlocked or unknown.
	State string `json:"state"`
	// Autologin: the display manager that logs in by itself.
	Autologin string `json:"autologin"`
	// Users: what keeps its sign-in there (gh).
	Users []string `json:"users"`
}

// WipedPath is something a container or unit needs in a place that is
// wiped at boot (or by age).
type WipedPath struct {
	// Kind: container or unit; Name: the container, or SCOPE:UNIT.
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Field: bind, ExecStart, EnvironmentFile, WorkingDirectory or
	// ReadWritePaths.
	Field string `json:"field"`
	Path  string `json:"path"`
}

// Boot is embedded in HealthReport: every field is left out of the JSON
// when nothing was found.
type Boot struct {
	UnitsDown      []UnitDown      `json:"units_down,omitempty"`
	ContainersDown []ContainerDown `json:"containers_down,omitempty"`
	Keyring        *Keyring        `json:"keyring,omitempty"`
	WipedPaths     []WipedPath     `json:"wiped_paths,omitempty"`
	// ContainersUnread: why the containers were not read (docker needs root).
	ContainersUnread string `json:"containers_unread,omitempty"`
}

// bootFacts runs the boot readers on this machine (the Go probe), the same
// text the shell probe runs.
func bootFacts(ctx context.Context, env []string) []string {
	cmd := exec.CommandContext(ctx, "sh", "-c", healthBootProbe)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	out, _ := cmd.Output()
	text := strings.TrimSpace(string(out))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// parseBoot reads one boot fact; false when the key is not one.
func parseBoot(r *HealthReport, key string, fields []string) bool {
	field := func(i int) string {
		if i < len(fields) {
			return fields[i]
		}
		return ""
	}
	// rest is the fields from i on, as the probe wrote them: an error or a
	// log line may hold a |.
	rest := func(i int) string {
		if i < len(fields) {
			return strings.Join(fields[i:], "|")
		}
		return ""
	}
	switch key {
	case "unit_down":
		if field(1) != "" {
			r.UnitsDown = append(r.UnitsDown, UnitDown{Scope: field(0), Unit: field(1), State: field(2), Result: field(3), Line: rest(4)})
		}
	case "container":
		name := strings.TrimPrefix(field(0), "/")
		exit, _ := strconv.Atoi(field(3))
		c := ContainerDown{Name: name, Policy: field(1), Status: field(2), ExitCode: exit, Error: rest(5)}
		if t, err := time.Parse(time.RFC3339Nano, field(4)); err == nil && t.Year() > 1 {
			c.Finished = t.UTC().Format(time.RFC3339)
		}
		if name != "" && containerDown(c) {
			r.ContainersDown = append(r.ContainersDown, c)
		}
	case "container_bind":
		if p := field(1); wipedPlace(p) != "" {
			r.WipedPaths = append(r.WipedPaths, WipedPath{Kind: "container", Name: strings.TrimPrefix(field(0), "/"), Field: "bind", Path: p})
		}
	case "wiped":
		if p := rest(3); p != "" {
			if field(2) == "ReadWritePaths" && (p == "/tmp" || p == "/var/tmp") {
				return true
			}
			r.WipedPaths = append(r.WipedPaths, WipedPath{Kind: field(0), Name: field(1), Field: field(2), Path: p})
		}
	case "keyring":
		users := []string{}
		for _, u := range strings.Split(field(2), ",") {
			if u != "" {
				users = append(users, u)
			}
		}
		r.Keyring = &Keyring{State: field(0), Autologin: field(1), Users: users}
	case "containers_unread":
		r.ContainersUnread = rest(0)
	default:
		return false
	}
	return true
}

// containerDown: its restart policy says it runs (always, unless-stopped;
// on-failure when it failed), it does not run, and it stopped with an error
// or an exit code a person's stop does not give (0, 137, 143), or it keeps
// restarting.
func containerDown(c ContainerDown) bool {
	switch c.Status {
	case "running", "paused":
		return false
	case "restarting":
		return true
	}
	failed := c.Error != "" || (c.ExitCode != 0 && c.ExitCode != 137 && c.ExitCode != 143)
	switch {
	case c.Policy == "always" || c.Policy == "unless-stopped":
		return failed
	case strings.HasPrefix(c.Policy, "on-failure"):
		return c.Error != ""
	}
	return false
}

// wipedPlace says why a path does not last, or "" when it does.
func wipedPlace(p string) string {
	under := func(dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
	switch {
	case strings.HasPrefix(p, "/tmp/claude-") || strings.Contains(p, "/scratchpad/") && (under("/tmp") || under("/private/tmp")):
		return "an agent's scratchpad, which the boot clears"
	case under("/tmp") || under("/private/tmp"):
		return "/tmp, which the boot clears"
	case under("/var/tmp"):
		return "/var/tmp, which is cleared by age"
	case strings.HasPrefix(p, "/run/user/"):
		return "/run/user, which exists only while its user is logged in and is empty after a boot"
	}
	return ""
}

// unitWhy is a down unit's last log line since the boot, or "".
func unitWhy(r HealthReport, unit string) string {
	for _, u := range r.UnitsDown {
		if u.Unit == unit && u.Line != "" {
			return u.Line
		}
	}
	return ""
}

// bootFindings judges the boot readings.
func bootFindings(r HealthReport) []Finding {
	var out []Finding
	d := r.Device
	severity := "warn"
	if r.Server {
		severity = "critical"
	}
	var notStarted, whys []string
	first := ""
	for _, u := range r.UnitsDown {
		if u.State != "not-started" {
			continue
		}
		name := u.Unit
		if u.Scope == "user" {
			name += " (user)"
		}
		notStarted = append(notStarted, name)
		if u.Line != "" {
			whys = append(whys, u.Unit+": "+u.Line)
		}
		if first == "" {
			first = strings.TrimSuffix(u.Unit, ".service")
		}
	}
	if len(notStarted) > 0 {
		detail := "enabled but not started since the boot: " + strings.Join(notStarted, ", ")
		if len(whys) > 0 {
			detail += "; " + strings.Join(whys, "; ")
		} else {
			detail += "; nothing in its log since the boot (a target it waits for, or a dependency that failed)"
		}
		out = append(out, Finding{Severity: severity, Code: "unit-not-started", Detail: detail,
			Fix: fmt.Sprintf("why: lmice services logs %s -d %s; once fixed: lmice services restart %s -d %s", first, d, first, d)})
	}
	if len(r.ContainersDown) > 0 {
		var parts []string
		for _, c := range r.ContainersDown {
			part := fmt.Sprintf("%s (restart %s) %s with code %d", c.Name, c.Policy, c.Status, c.ExitCode)
			if c.Finished != "" {
				part += " at " + strings.Replace(strings.TrimSuffix(c.Finished, "Z"), "T", " ", 1) + " UTC"
			}
			if c.Error != "" {
				part += ": " + c.Error
			}
			parts = append(parts, part)
		}
		name := r.ContainersDown[0].Name
		out = append(out, Finding{Severity: severity, Code: "containers-down",
			Detail: "should run but did not come back: " + strings.Join(parts, "; "),
			Fix:    fmt.Sprintf("why: lmice services logs %s -d %s (docker inspect %s shows its mounts); once fixed: lmice services restart %s -d %s", name, d, name, name, d)})
	}
	if k := r.Keyring; k != nil && len(k.Users) > 0 {
		users := strings.Join(k.Users, ", ")
		switch k.State {
		case "locked":
			out = append(out, Finding{Severity: "warn", Code: "keyring-locked",
				Detail: fmt.Sprintf("the login keyring is locked: %s logs in by itself, which never unlocks it, and %s keeps its sign-in there, so what uses it (a nightly GitHub copy) fails until it is unlocked", k.Autologin, users),
				Fix:    fmt.Sprintf("type the account's password once at %s's desktop (or unlock \"Login\" in Passwords and Keys), then run again what failed: lmice health -d %s lists it", d, d)})
		case "unlocked":
			out = append(out, Finding{Severity: "info", Code: "keyring-locks-at-boot",
				Detail: fmt.Sprintf("after the next restart the login keyring stays locked: %s logs in by itself, which never unlocks it, and %s keeps its sign-in there", k.Autologin, users),
				Fix:    fmt.Sprintf("after a restart, type the account's password once at %s's desktop; for good, the keyring needs an unlock at login or the sign-in another home", d)})
		}
	}
	if len(r.WipedPaths) > 0 {
		var parts []string
		secret := false
		for _, w := range r.WipedPaths {
			what := "container " + w.Name + " mounts"
			if w.Kind == "unit" {
				what = "unit " + w.Name + "'s " + w.Field + " is"
			}
			place := wipedPlace(w.Path)
			if strings.HasPrefix(place, "an agent's") {
				secret = true
			}
			parts = append(parts, fmt.Sprintf("%s %s, in %s", what, w.Path, place))
		}
		sort.Strings(parts)
		detail := "breaks at the next boot: " + strings.Join(parts, "; ")
		if secret {
			detail += "; a secret never belongs in a scratchpad"
		}
		out = append(out, Finding{Severity: "warn", Code: "wiped-path", Detail: detail,
			Fix: "move what it needs to a place that lasts (a secret to the project's own secret store, never a scratchpad), then recreate the container or point the unit there; record it: lmice tweaks note NAME -d " + d + " --what ... --why ... --path P -y"})
	}
	return out
}
