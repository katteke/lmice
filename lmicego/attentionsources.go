// The fleet's Attention (attentionfleet.go): its readers of lmice's Go
// commands. Each runs one command of this program with --format json
// (attentionGoJSON) and turns its answer into items, with the title,
// detail and fix the command wrote where it wrote them, and one source
// line that says whether the reading worked. Which run where (modules) and
// how long an answer is kept are the orchestrator's; these only read.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"linuxmice/lmicego/internal/config"
	"linuxmice/lmicego/internal/platform"
)

// attentionErrorSource is a source's line when its reading failed.
func attentionErrorSource(name string, err error) []AttentionSource {
	return []AttentionSource{attentionSourceLine(name, "error", err.Error())}
}

// A short outage can start and end between two scheduled runs. Only
// read the last matching event, never the rest of the daemon journal.
var recentCoordinationLoss = func() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "journalctl", "-u", "tailscaled", "--since", "24 hours ago", "--grep=not-in-map-poll.*error:", "-n", "1", "--no-pager", "-o", "short-iso").Output()
	if err != nil {
		return ""
	}
	stamp, _, _ := strings.Cut(string(out), " ")
	// short-iso may use either +01:00 or +0100 for the same offset.
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05-0700"} {
		if _, err := time.Parse(layout, stamp); err == nil {
			return stamp
		}
	}
	return ""
}

// attentionTailnetCoordination reads the local Tailscale health warnings.
func attentionTailnetCoordination() ([]AttentionItem, []AttentionSource) {
	const source = "tailnet-coordination"
	raw, err := lostTailnet()
	if err != nil {
		return nil, attentionErrorSource(source, err)
	}
	var status struct{ Health []string }
	if err := json.Unmarshal(raw, &status); err != nil {
		return nil, attentionErrorSource(source, err)
	}
	for _, health := range status.Health {
		if strings.Contains(strings.ToLower(health), "coordination server") || strings.Contains(health, "not-in-map-poll") {
			device := platform.DeviceName("")
			item := attentionItem(source, device, "unavailable", "warn",
				device+": Tailscale cannot reach its coordination server", health,
				"check tailscale status and this device's internet; lmice net shows the fallback tunnel's last handshake")
			return []AttentionItem{item}, []AttentionSource{attentionSourceLine(source, "ok", "coordination server unavailable")}
		}
	}
	if at := recentCoordinationLoss(); at != "" {
		device := platform.DeviceName("")
		item := attentionItem(source, device, "recent", "info", device+": Tailscale reported a coordination outage in the last day",
			"Last warning at "+at+". No current coordination warning.",
			"journalctl -u tailscaled --since '24 hours ago' --grep=not-in-map-poll shows the outage and recovery")
		return []AttentionItem{item}, []AttentionSource{attentionSourceLine(source, "ok", "recent coordination outage")}
	}
	return nil, []AttentionSource{attentionSourceLine(source, "ok", "no coordination warning")}
}

// attentionHomeFile says whether a file under the home folder is there.
// attentionHomePart: lmice.toml in this account's home holds part name.
func attentionHomePart(name string) bool {
	home, err := os.UserHomeDir()
	return err == nil && home != "" && config.HasPart(home, name)
}

func attentionHomeFile(rel string) bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	_, err = os.Stat(filepath.Join(home, filepath.FromSlash(rel)))
	return err == nil
}

// attentionSeverity is critical when the command said critical, else a
// warning.
func attentionSeverity(severity string) string {
	if severity == "critical" {
		return "critical"
	}
	return "warn"
}

// attHealthFleet is `lmice health --fleet -o json`, the parts Attention
// reads.
type attHealthFleet struct {
	Devices []attHealthDevice `json:"devices"`
}

// attHealthDevice is one device's health report, as Attention reads it.
type attHealthDevice struct {
	Device string `json:"device"`
	// Status is ok, warn, critical, offline, locked or error.
	Status string `json:"status"`
	Detail string `json:"detail"`
	OS     string `json:"os"`
	// The lmice build on the device and when its commit was made (Unix
	// seconds); empty and 0 on a device without lmice.
	Lmice          string `json:"lmice"`
	LmiceCommitted uint64 `json:"lmice_committed"`
	// On a Windows PC, a build Windows refused to start that the install
	// line kept aside: "VERSION|YYYY-MM-DDTHH:MM".
	LmiceKeptAside string `json:"lmice_kept_aside"`
	WSL            bool   `json:"wsl"`
	// NetworkService brings the network up where there is no default
	// route (NetworkManager, systemd-networkd).
	NetworkService string             `json:"network_service"`
	TailnetLock    *bool              `json:"tailnet_lock"`
	RebootPending  *attRebootPending  `json:"reboot_pending"`
	Findings       []attHealthFinding `json:"findings"`
	// ReleasesBehind is health's list of the device's releases older than
	// the controller's, read loosely: a shape it does not expect is none.
	ReleasesBehind json.RawMessage `json:"releases_behind"`
}

// attRebootPending is a reboot an update asked for.
type attRebootPending struct {
	// Since is the day the request appeared, YYYY-MM-DD.
	Since          string   `json:"since"`
	WaitingSeconds uint64   `json:"waiting_seconds"`
	Packages       []string `json:"packages"`
}

// attHealthFinding is one of health's findings.
type attHealthFinding struct {
	// Severity is warn or critical.
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Detail   string `json:"detail"`
	// Fix is the command or step that fixes it, where the reading knows it
	// (the upkeep readers, healthupkeep.go).
	Fix string `json:"fix"`
}

// attentionFixedCodes are the codes attentionHealthFix has its own fix
// for; each must be a code health emits (a test reads health.go), so a
// renamed finding cannot leave a fix that never matches, as `disk-low`,
// `swap-high` and `memory-high` once did.
var attentionFixedCodes = []string{
	"disk-full",
	"disk-filling",
	"boot-logger",
	"windows-unreachable",
	"windows-security",
	"disk-unencrypted",
	"reboot-pending",
	"packages-held",
	"units-failed",
	"swapping",
	"memory-low",
	"busy",
	"hot",
	"warm",
	"fan-loud",
}

// attentionKeptAsideNote is what lmice-old adds for a Windows PC with a
// build kept aside ("VERSION|SINCE" from health): Windows refused it, and
// since when.
func attentionKeptAsideNote(kept string) string {
	version, since, ok := strings.Cut(kept, "|")
	if !ok || version == "" {
		return ""
	}
	return fmt.Sprintf("; Windows refused to start lmice %s (Smart App Control on Windows 11, or a policy), kept aside on it since %s", version, since)
}

// attentionHealthFix is what to do about one of health's findings on a
// device.
func attentionHealthFix(code, device string, windowsDrive, plainWindows bool) string {
	switch {
	case (code == "disk-full" || code == "disk-filling") && windowsDrive:
		return fmt.Sprintf("lmice windows space --device %s (what fills C:, including runaway boot traces)", device)
	case code == "disk-full":
		return fmt.Sprintf("the 5-minute disk check (lmice clean schedule on -d %[1]s) and the 30-minute run clear rebuildable build output on their own, oldest first (lmice clean --emergency --device %[1]s); what fills it, biggest first: lmice space --device %[1]s", device)
	case code == "disk-filling":
		return fmt.Sprintf("see what fills it, biggest first: lmice space --device %[1]s; old rebuildable build output and finished agent worktrees' builds: lmice clean --device %[1]s -n", device)
	case code == "boot-logger":
		return fmt.Sprintf("lmice windows space --device %s shows its size; stop it in an administrator PowerShell on that laptop: logman stop NAME -ets, then set Start to 0 under HKLM:\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\NAME (export the key first)", device)
	case code == "windows-unreachable":
		return fmt.Sprintf("lmice windows --device %s adds it back (passwordless sudo); otherwise wsl --shutdown on the laptop", device)
	case code == "windows-security":
		return fmt.Sprintf("lmice windows --device %s shows Defender and the firewall; turn them back on in Windows Security there", device)
	case code == "disk-unencrypted" && (windowsDrive || plainWindows):
		return fmt.Sprintf("on %[1]s's Windows: Settings, Privacy & security, Device encryption (Windows Home) or BitLocker (Pro); keep the recovery key in your Microsoft account; lmice health --device %[1]s shows it after", device)
	case code == "disk-unencrypted":
		return fmt.Sprintf("a Linux disk is encrypted when it is installed (LUKS): back %s up, reinstall it with encryption and put it back (lmice fleet rebuild); on a Mac, turn on FileVault", device)
	case code == "reboot-pending" && plainWindows:
		return fmt.Sprintf("restart %s in a quiet moment (Windows Update is waiting for it)", device)
	case code == "reboot-pending":
		return fmt.Sprintf("restart %s in a quiet moment (on a WSL device: wsl --shutdown in Windows)", device)
	case code == "packages-held":
		return fmt.Sprintf("update them by hand now and then: lmice health --device %s lists them", device)
	case code == "units-failed":
		return fmt.Sprintf("lmice services logs NAME --device %s shows why (look, then fix or disable the unit)", device)
	case code == "swapping" || code == "memory-low" || code == "busy":
		return fmt.Sprintf("lmice health --device %s shows the busiest processes", device)
	case code == "hot" || code == "warm" || code == "fan-loud":
		return fmt.Sprintf("lmice health --device %[1]s (temperature and fans); lmice events --device %[1]s shows whether it throttled; clean the vents and check the fan", device)
	}
	return fmt.Sprintf("lmice health --device %s", device)
}

// attentionCleanAction is a critical Linux disk's emergency clean: the
// scheduled run starts it on its own and the GUI offers it as a button. A
// Windows drive has none (lmice clean has no Windows side).
func attentionCleanAction(code, severity, device string, windows bool) *AttentionAction {
	if code == "disk-full" && severity == "critical" && !windows {
		return attentionButton("clean-emergency", "", device, "Clear build output now")
	}
	return nil
}

// attentionRebootWaiting is a reboot an update asked for, in its first
// days: health makes it a warning only after three (a quiet moment can wait
// that long), so until then it is listed for later under the same id
// (describe once showed a machine's pending reboot while Attention said
// nothing).
func attentionRebootWaiting(device attHealthDevice) *AttentionItem {
	pending := device.RebootPending
	if pending == nil {
		return nil
	}
	for _, f := range device.Findings {
		if f.Code == "reboot-pending" {
			return nil
		}
	}
	since := "since " + pending.Since
	if pending.Since == "" {
		since = fmt.Sprintf("for %d hour(s)", pending.WaitingSeconds/3600)
	}
	packages := ""
	if len(pending.Packages) > 0 {
		packages = " for " + strings.Join(pending.Packages, ", ")
	}
	plainWindows := device.OS == "Windows"
	it := attentionItem("health", device.Device, "reboot-pending", "info",
		device.Device+": reboot pending",
		fmt.Sprintf("a reboot has waited %s%s; installed fixes run after it (a warning after three days)", since, packages),
		attentionHealthFix("reboot-pending", device.Device, false, plainWindows))
	return &it
}

// attentionReleaseBehind says whether health already found this device's
// release of a tool older than the controller's (its `tools-behind`
// finding, which names the install): then lmice's own age is not said
// twice.
func attentionReleaseBehind(device attHealthDevice, name string) bool {
	var list []map[string]any
	if json.Unmarshal(device.ReleasesBehind, &list) != nil {
		return false
	}
	for _, behind := range list {
		if s, ok := behind["name"].(string); ok && s == name {
			return true
		}
	}
	return false
}

// attentionHealth is every fleet device's health (`lmice health --fleet`,
// with --config when one is given) as items.
func attentionHealth(config string) ([]AttentionItem, []AttentionSource) {
	args := []string{"health", "--fleet"}
	if config != "" {
		args = append(args, "--config", config)
	}
	args = append(args, "--format", "json")
	var report attHealthFleet
	// A probe answers within 20 s; the fleet's run is all at once.
	if err := attentionGoJSON(args, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("health", err)
	}
	items, offline := attentionHealthReportItems(report)
	detail := fmt.Sprintf("%d devices", len(report.Devices))
	if len(offline) > 0 {
		detail += "; offline: " + strings.Join(offline, ", ")
		items = append(items, attentionSitesDown(report, attentionSites(config))...)
	}
	return items, []AttentionSource{attentionSourceLine("health", "ok", detail)}
}

// attentionSites are the fleet's sites (lmice server site): the devices it
// reads as lmice-reader. A var for tests.
var attentionSites = func(config string) map[string]bool {
	sites := map[string]bool{}
	inv, err := goFleetList(config)
	if err != nil {
		return sites
	}
	for _, d := range inv.Devices {
		if strings.HasPrefix(d.Target, readerAccount+"@") {
			sites[d.ID] = true
		}
	}
	return sites
}

// attentionSitesDown is a warning for each site that did not answer. A site
// is a box at a company location that is never switched off: unlike a
// laptop that is away, one that does not answer has lost its power, its
// network or its tunnel, and the people of that location their way in.
func attentionSitesDown(report attHealthFleet, sites map[string]bool) []AttentionItem {
	var items []AttentionItem
	for _, d := range report.Devices {
		if d.Status != "offline" || !sites[d.Device] {
			continue
		}
		items = append(items, attentionItem("health", d.Device, "site-down", "warn",
			d.Device+": the site does not answer",
			"a site box is always on; without it nobody reaches its location through the tunnel ("+d.Detail+")",
			"lmice health -d "+d.Device+" reads it again; at the location, its power and network cable; a dead box is replaced by a spare (docs/fleet/company-fleet-trouble.md, \"A site box replaced by a spare\")"))
	}
	return items
}

// attentionTweakNamed: the device's tweaks hold one of that name (a
// setting the owner chose and lmice recorded). A var for tests.
var attentionTweakNamed = func(device, name string) bool {
	path, err := fleetFilePath()
	if err != nil {
		return false
	}
	tweaks, err := loadTweaks(path, device)
	if err != nil {
		return false
	}
	for _, t := range tweaks {
		if t.Name == name {
			return true
		}
	}
	return false
}

// attentionHealthReportItems is each device's health findings as items,
// with the fleet's own (an older lmice, Tailnet Lock off), and the devices
// that were offline.
func attentionHealthReportItems(report attHealthFleet) (items []AttentionItem, offline []string) {
	for _, device := range report.Devices {
		if device.Status == "offline" {
			offline = append(offline, device.Device)
			continue
		}
		for _, finding := range device.Findings {
			plainWindows := device.OS == "Windows"
			windowsDrive := (device.WSL || plainWindows) && strings.Contains(finding.Detail, ":")
			// A reading that knows its fix says it (health's upkeep
			// readers); the rest by its code.
			fix := finding.Fix
			if fix == "" {
				fix = attentionHealthFix(finding.Code, device.Device, windowsDrive, plainWindows)
			}
			severity, detail := finding.Severity, finding.Detail
			if finding.Code == "lid-closed-awake" && attentionTweakNamed(device.Device, "power-lid") {
				// Sleep off is the owner's choice, recorded by lmice power
				// lid stay-on: worth knowing, not a thing to do.
				severity, detail = "info", detail+" (sleep off on purpose: tweak power-lid)"
			}
			title := device.Device + ": " + strings.ReplaceAll(finding.Code, "-", " ")
			if name, ok := strings.CutPrefix(finding.Code, foreignCode); ok {
				// A foreign package: named, with what the AUR says of it.
				title = device.Device + ": foreign package " + name
				detail += aurState(name)
			}
			it := attentionItem("health", device.Device, finding.Code, severity, title, detail, fix)
			it.Action = attentionCleanAction(finding.Code, finding.Severity, device.Device, windowsDrive || plainWindows)
			if finding.Code == "no-default-route" {
				// Restarting the service that brings the network up asks
				// for the address and the route again.
				it.Network = true
				if device.NetworkService != "" {
					it.Action = attentionButton("service-restart", device.NetworkService, device.Device, "Restart "+device.NetworkService)
				}
			}
			items = append(items, it)
		}
		if it := attentionRebootWaiting(device); it != nil {
			items = append(items, *it)
		}
		// The newest lmice in the fleet (the last of equals, as Rust's
		// max_by_key took it).
		var newest *attHealthDevice
		for i := range report.Devices {
			if newest == nil || report.Devices[i].LmiceCommitted >= newest.LmiceCommitted {
				newest = &report.Devices[i]
			}
		}
		if newest != nil && device.LmiceCommitted > 0 && newest.LmiceCommitted > device.LmiceCommitted && !attentionReleaseBehind(device, "lmice") {
			fix := fmt.Sprintf("lmice tools install lmice --device %[1]s (and lmice tools schedule on --device %[1]s so it keeps itself current)", device.Device)
			if strings.EqualFold(device.OS, "windows") {
				// A roll and `tools install` reach a native Windows PC
				// (windowsroll.go).
				fix = fmt.Sprintf("lmice tools install lmice -d %s -y", device.Device)
			}
			items = append(items, attentionItem("health", device.Device, "lmice-old", "warn",
				device.Device+": lmice is older",
				fmt.Sprintf("%s runs lmice %s, %s runs %s; an older lmice can read the fleet differently%s",
					device.Device, device.Lmice, newest.Device, newest.Lmice, attentionKeptAsideNote(device.LmiceKeptAside)),
				fix))
		}
		if device.TailnetLock != nil && !*device.TailnetLock && !attentionHasItem(items, "health:tailnet:lock-off") {
			items = append(items, attentionItem("health", "tailnet", "lock-off", "info",
				"Tailnet Lock is off",
				"Tailscale's servers could add a device to the tailnet; Tailnet Lock lets only devices you sign join.",
				"tailscale lock init (the tailnet's owner, with 2-3 trusted devices; keep the disablement secrets offline)"))
		}
	}
	return items, offline
}

// attentionHasItem says whether items hold one with this id.
func attentionHasItem(items []AttentionItem, id string) bool {
	for _, it := range items {
		if it.ID == id {
			return true
		}
	}
	return false
}

// attentionEOL is every runtime past its end of life on the fleet's
// devices (`lmice eol --fleet`), one warning each.
func attentionEOL() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Devices []struct {
			Device   string `json:"device"`
			Status   string `json:"status"`
			Runtimes []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Where   string `json:"where"`
				Status  string `json:"status"`
				EOL     string `json:"eol"`
				Cycle   string `json:"cycle"`
				Note    string `json:"note"`
				System  bool   `json:"system"`
			} `json:"runtimes"`
		} `json:"devices"`
	}
	if err := attentionGoJSON([]string{"eol", "--fleet", "--format", "json"}, 240*time.Second, &report); err != nil {
		return nil, attentionErrorSource("eol", err)
	}
	var items []AttentionItem
	ended, system := 0, 0
	for _, device := range report.Devices {
		if device.Status != "ok" {
			continue
		}
		for _, r := range device.Runtimes {
			if r.Status != "end-of-life" {
				continue
			}
			// The system's own copy (macOS's /usr) is the system's update
			// to wait for: lmice eol shows it, nothing here can act on it.
			if r.System {
				system++
				continue
			}
			ended++
			place := ""
			if r.Where != "" {
				place = " (" + r.Where + ")"
			}
			items = append(items, attentionItem("eol",
				fmt.Sprintf("%s/%s %s%s", device.Device, r.Name, r.Version, place),
				"end-of-life", "warn",
				fmt.Sprintf("%s: %s %s%s is past its end of life", device.Device, r.Name, r.Version, place),
				strings.TrimSpace(fmt.Sprintf("its release line %s ended %s. %s", r.Cycle, r.EOL, r.Note)),
				fmt.Sprintf("remove it if nothing uses it, else update it; lmice eol --device %s lists the rest", device.Device)))
		}
	}
	return items, []AttentionSource{attentionSourceLine("eol", "ok", eolSourceDetail(ended, system))}
}

// eolSourceDetail is the eol source's line: the runtimes raised, and the
// system's own copies left to the system's updates.
func eolSourceDetail(ended, system int) string {
	detail := fmt.Sprintf("%d runtime(s) past end of life", ended)
	if system > 0 {
		detail += fmt.Sprintf(", %d more the system's own (its updates replace them)", system)
	}
	return detail
}

// attentionTweaks is the changes from a stock install that no tweak
// explains (ADR 0112), one item per machine, from `tweaks --fleet`; and a
// warning of its own for each unit a person added that acts on others
// (restarts units, takes the network down ...) while nothing explains it,
// with how often the journal shows it acting (a server's watchdog restarted
// tailscaled about daily for 40 days, one of 79 info lines); and a warning
// for each installed file that differs from the copy it is installed from.
func attentionTweaks() ([]AttentionItem, []AttentionSource) {
	// Tweaks are kept in the fleet folder: without one (a fresh install)
	// there is nothing to read them from yet.
	if !fleetSetUp() {
		return nil, nil
	}
	var report struct {
		Machines []struct {
			Machine     string `json:"machine"`
			State       string `json:"state"`
			Error       string `json:"error"`
			Unexplained []struct {
				Kind string `json:"kind"`
				Item string `json:"item"`
			} `json:"unexplained"`
			Actors []struct {
				Unit      string `json:"unit"`
				Explained bool   `json:"explained"`
				Title     string `json:"title"`
				Detail    string `json:"detail"`
				Fix       string `json:"fix"`
			} `json:"actors"`
			// An installed file and the copy it is installed from
			// (copies.go judges them; warn when they differ or the copy
			// is gone).
			InstalledCopies []struct {
				Installed string `json:"installed"`
				Warn      bool   `json:"warn"`
				Title     string `json:"title"`
				Detail    string `json:"detail"`
				Fix       string `json:"fix"`
			} `json:"installed_copies"`
		} `json:"machines"`
	}
	if err := attentionGoJSON([]string{"tweaks", "--fleet", "--format", "json"}, 240*time.Second, &report); err != nil {
		return nil, attentionErrorSource("tweaks", err)
	}
	var items []AttentionItem
	open := 0
	// A tweaks file that does not read (a typo in a hand edit) would hide
	// every one of the machine's changes: that is a warning, not silence.
	for _, m := range report.Machines {
		if m.State != "error" {
			continue
		}
		items = append(items, attentionItem("tweaks", m.Machine, "unreadable", "warn",
			m.Machine+": its tweaks file could not be read", m.Error,
			"fix the file it names, then: lmice tweaks --device "+m.Machine))
	}
	for _, m := range report.Machines {
		if m.State != "ok" {
			continue
		}
		for _, a := range m.Actors {
			if a.Explained {
				continue
			}
			items = append(items, attentionItem("tweaks", m.Machine+"/"+a.Unit, "actor", "warn", a.Title, a.Detail, a.Fix))
		}
		// An installed file that differs from the copy it is installed
		// from (a backup rule once lived three weeks only in a server's
		// installed export script).
		for _, c := range m.InstalledCopies {
			if !c.Warn {
				continue
			}
			items = append(items, attentionItem("tweaks", m.Machine+c.Installed, "copy-differs", "warn", c.Title, c.Detail, c.Fix))
		}
		if len(m.Unexplained) == 0 {
			continue
		}
		open += len(m.Unexplained)
		var first []string
		for i, change := range m.Unexplained {
			if i == 5 {
				break
			}
			first = append(first, change.Kind+" "+change.Item)
		}
		items = append(items, attentionItem("tweaks", m.Machine, "unexplained", "info",
			fmt.Sprintf("%s: %d change(s) from a stock install nobody explained", m.Machine, len(m.Unexplained)),
			"among them: "+strings.Join(first, ", "),
			fmt.Sprintf("say what each is for and why: lmice tweaks --device %[1]s lists them, lmice tweaks note NAME --device %[1]s --what ... --why ... --path P records one", m.Machine)))
	}
	return items, []AttentionSource{attentionSourceLine("tweaks", "ok", fmt.Sprintf("%d change(s) nobody explained", open))}
}

// attentionDebloat is lmice debloat's drift check (ADR 0131): every
// Windows PC with a recorded debloat item, compared with what Windows holds
// now; debloat judges and words each item (`debloat --fleet`, exit 4 when
// one went back). A warning only: lmice never sets a value again by itself.
func attentionDebloat() ([]AttentionItem, []AttentionSource) {
	if !fleetSetUp() {
		return nil, nil
	}
	var report struct {
		Devices []struct {
			Status string `json:"status"`
		} `json:"devices"`
		Attention []struct {
			Subject  string `json:"subject"`
			Code     string `json:"code"`
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Detail   string `json:"detail"`
			Fix      string `json:"fix"`
		} `json:"attention"`
	}
	if err := attentionGoJSON([]string{"debloat", "--fleet", "--format", "json"}, 300*time.Second, &report); err != nil {
		return nil, attentionErrorSource("debloat", err)
	}
	var items []AttentionItem
	for _, f := range report.Attention {
		items = append(items, attentionItem("debloat", f.Subject, f.Code, f.Severity, f.Title, f.Detail, f.Fix))
	}
	read := 0
	for _, d := range report.Devices {
		if d.Status == "ok" {
			read++
		}
	}
	return items, []AttentionSource{attentionSourceLine("debloat", "ok",
		fmt.Sprintf("%d of %d PC(s) with debloat items read, %d went back", read, len(report.Devices), len(report.Attention)))}
}

// attentionVPN is lmice vpn --fleet: each device with lmice's VPN recorded,
// read again; a combination that broke (the tailnet, the LAN, a forwarded
// port or another WireGuard link lost beside the VPN, the VPN's server
// silent) or a kill switch that holds the internet off is a warning, worded
// by the command. A device with no VPN recorded is not read.
func attentionVPN() ([]AttentionItem, []AttentionSource) {
	if !fleetSetUp() {
		return nil, nil
	}
	var report struct {
		Devices []struct {
			Status string `json:"status"`
		} `json:"devices"`
		Attention []vpnFinding `json:"attention"`
	}
	if err := attentionGoJSON([]string{"vpn", "--fleet", "--format", "json"}, 120*time.Second, &report); err != nil {
		return nil, attentionErrorSource("vpn", err)
	}
	var items []AttentionItem
	for _, f := range report.Attention {
		it := attentionItem("vpn", f.Subject, f.Code, attentionSeverity(f.Severity), f.Title, f.Detail, f.Fix)
		it.Action, it.Network = f.Action, true
		items = append(items, it)
	}
	return items, []AttentionSource{attentionSourceLine("vpn", "ok",
		fmt.Sprintf("%d device(s) with a VPN read, %d not working with the fleet", len(report.Devices), len(report.Attention)))}
}

// attentionEvents is what happened between two checks (a link that
// dropped, a service restarted more than the limit in the last days:
// `lmice events`): the rules over their threshold become items, with the
// title, detail and fix the command wrote. A device whose account cannot
// read the journal is an item too, so a blind spot is never a quiet one.
// Offline devices are health's to report.
func attentionEvents() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Devices []struct {
			Device string `json:"device"`
			Status string `json:"status"`
			Detail string `json:"detail"`
			Events []struct {
				Rule      string `json:"rule"`
				Key       string `json:"key"`
				Attention bool   `json:"attention"`
				Severity  string `json:"severity"`
				Title     string `json:"title"`
				Detail    string `json:"detail"`
				Fix       string `json:"fix"`
			} `json:"events"`
		} `json:"devices"`
	}
	if err := attentionGoJSON([]string{"events", "--fleet", "--format", "json"}, 180*time.Second, &report); err != nil {
		return nil, attentionErrorSource("events", err)
	}
	var items []AttentionItem
	read, found := 0, 0
	for _, device := range report.Devices {
		switch device.Status {
		case "ok":
			read++
		case "no-access":
			fix := device.Detail
			if _, after, ok := strings.Cut(device.Detail, "give it read access: "); ok {
				fix = after
			}
			items = append(items, attentionItem("events", device.Device, "journal-unreadable", "warn",
				device.Device+": its journal cannot be read",
				"so what happens there between two checks (drops, restarts, crashes) is not counted",
				fix))
			continue
		default:
			continue
		}
		for _, e := range device.Events {
			if !e.Attention {
				continue
			}
			found++
			subject := device.Device + "/" + e.Rule
			if e.Key != "" {
				subject += "/" + e.Key
			}
			items = append(items, attentionItem("events", subject, e.Rule, attentionSeverity(e.Severity), e.Title, e.Detail, e.Fix))
		}
	}
	return items, []AttentionSource{attentionSourceLine("events", "ok",
		fmt.Sprintf("%d event(s) over their threshold in the last day, %d device(s) read", found, read))}
}

// attentionIntrusion is signs of a break-in on every device and server,
// Linux, macOS and Windows (`lmice intrusion`; a WSL device's Windows is
// DEVICE/windows): each sign is an item, with the title, detail and fix the
// command wrote, critical where it said so. Blind spots (a journal it
// cannot read) are events' items already; offline devices are health's.
func attentionIntrusion() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Devices []struct {
			Device   string `json:"device"`
			Status   string `json:"status"`
			Findings []struct {
				Rule     string `json:"rule"`
				Severity string `json:"severity"`
				Title    string `json:"title"`
				Detail   string `json:"detail"`
				Fix      string `json:"fix"`
				Key      string `json:"key"`
			} `json:"findings"`
		} `json:"devices"`
	}
	if err := attentionGoJSON([]string{"intrusion", "--fleet", "--format", "json"}, 180*time.Second, &report); err != nil {
		return nil, attentionErrorSource("intrusion", err)
	}
	var items []AttentionItem
	read, found := 0, 0
	for _, device := range report.Devices {
		if device.Status != "ok" {
			continue
		}
		read++
		for _, f := range device.Findings {
			found++
			subject := device.Device + "/" + f.Rule
			if f.Key != "" {
				subject += "/" + f.Key
			}
			items = append(items, attentionItem("intrusion", subject, f.Rule, attentionSeverity(f.Severity), f.Title, f.Detail, f.Fix))
		}
	}
	return items, []AttentionSource{attentionSourceLine("intrusion", "ok",
		fmt.Sprintf("%d sign(s) of a break-in, %d machine(s) read", found, read))}
}

// attentionStandby is the standby for the controller (`lmice standby
// --fleet`): a takeover that stands is critical (the controller's Forgejo
// is stopped by the standby whenever it answers, so pushes go to the
// standby until the hand-back), a copy that is old or failed is a warning.
// The finding's title, detail and fix are the command's.
func attentionStandby() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Findings []struct {
			Device   string `json:"device"`
			Rule     string `json:"rule"`
			Severity string `json:"severity"`
			Title    string `json:"title"`
			Detail   string `json:"detail"`
			Fix      string `json:"fix"`
		} `json:"findings"`
	}
	if err := attentionGoJSON([]string{"standby", "--fleet", "--format", "json"}, 120*time.Second, &report); err != nil {
		return nil, attentionErrorSource("standby", err)
	}
	var items []AttentionItem
	for _, f := range report.Findings {
		items = append(items, attentionItem("standby", f.Device+"/"+f.Rule, f.Rule, attentionSeverity(f.Severity), f.Title, f.Detail, f.Fix))
	}
	return items, []AttentionSource{attentionSourceLine("standby", "ok", fmt.Sprintf("%d standby finding(s)", len(report.Findings)))}
}

// attRecoverReport is `power recover --fleet -o json`
// (lmice.power.recover.v1), the parts Attention reads.
type attRecoverReport struct {
	Devices []struct {
		Device string `json:"device"`
		Parts  []struct {
			Name     string           `json:"name"`
			Adapters []recoverAdapter `json:"adapters"`
		} `json:"parts"`
	} `json:"devices"`
}

// attentionRecover is the adapter part of `lmice power recover --fleet`:
// critical when the USB network adapter that holds a machine's default
// route did not reach its gateway at its last check (the last 10
// minutes), the machine being off the network until the adapter is reset;
// info when the adapter was reset in the last day because it could not
// send.
func attentionRecover() ([]AttentionItem, []AttentionSource) {
	var report attRecoverReport
	if err := attentionGoJSON([]string{"power", "recover", "--fleet", "--format", "json"}, 120*time.Second, &report); err != nil {
		return nil, attentionErrorSource("recover", err)
	}
	return attentionRecoverFrom(report)
}

func attentionRecoverFrom(report attRecoverReport) ([]AttentionItem, []AttentionSource) {
	var items []AttentionItem
	watched := 0
	for _, d := range report.Devices {
		for _, part := range d.Parts {
			if part.Name != "adapter" {
				continue
			}
			for _, a := range part.Adapters {
				watched++
				subject := d.Device + "/" + a.Interface
				if c := a.LastCheck; c != nil && c.Result == "fail" && a.DefaultRoute && c.AgeSeconds <= 600 {
					// The device's internet is down: the Network section,
					// first on the Attention page.
					it := attentionItem("recover", subject, "gateway", "critical",
						fmt.Sprintf("%s: %s, its default route, cannot reach its gateway %s", d.Device, a.Interface, c.Gateway),
						fmt.Sprintf("%s (%d failed check(s) in a row, the last %s ago)", c.Detail, a.Failures, recoverAge(c.AgeSeconds)),
						"lmice-netreset resets the adapter on its USB port after 2 failed checks in a row (journalctl -t lmice-netreset on "+d.Device+"); if it stays, plug the adapter in again")
					it.Network = true
					items = append(items, it)
				}
				resets := a.Resets
				if len(resets) == 0 && a.LastReset != nil {
					// An older program keeps only its last reset.
					resets = []recoverReset{*a.LastReset}
				}
				for _, r := range resets {
					if r.AgeSeconds >= 86400 {
						continue
					}
					items = append(items, attentionRepairItem(d.Device, a.Interface, r))
				}
			}
		}
	}
	return items, []AttentionSource{attentionSourceLine("recover", "ok",
		fmt.Sprintf("%d USB network adapter(s) watched, %d finding(s)", watched, len(items)))}
}

// attentionRepairItem is one automatic reset of a USB network adapter by
// lmice-netreset in the last day: an item of its own (its time in its id),
// marked a repair, so Attention's regular run records it in the change log
// when it first sees it (no push: a repair is no danger).
func attentionRepairItem(device, iface string, r recoverReset) AttentionItem {
	why := "it was connected but could not send"
	if r.Rule == "connect" {
		why = "NetworkManager could not connect it"
	}
	title := fmt.Sprintf("%s: %s was reset automatically %s ago: %s", device, iface, recoverAge(r.AgeSeconds), why)
	switch r.Outcome {
	case "back":
		title += fmt.Sprintf("; back after %d s", r.Seconds)
	case "down":
		title += "; not back within 90 s"
	}
	it := attentionItem("recover", device+"/"+iface, fmt.Sprintf("reset-%d", r.At), "info", title,
		r.Why+" (lmice-netreset, lmice power recover's adapter part, reset it on its USB port by itself; journalctl -t lmice-netreset on "+device+")",
		"nothing when it is back; a reset more often than once a day is an adapter failing: try a USB extension cable away from the machine, another port, or another adapter")
	if r.Outcome == "down" {
		it.Severity = "warn"
		it.Fix = "plug the adapter in again; lmice power recover -d " + device + " says what the program saw"
	}
	it.Repair = true
	return it
}

// attentionActions is GitHub Actions locked to a commit on every device
// (`lmice guard actions --fleet`, actionslock.go): one warning per device
// naming its repositories whose workflows run an action at a tag or branch
// that GitHub's actions.lock does not list.
func attentionActions() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Findings []struct {
			Device string `json:"device"`
			Rule   string `json:"rule"`
			Key    string `json:"key"`
			Title  string `json:"title"`
			Detail string `json:"detail"`
			Fix    string `json:"fix"`
		} `json:"findings"`
	}
	if err := attentionGoJSON([]string{"guard", "actions", "--fleet", "--format", "json"}, 150*time.Second, &report); err != nil {
		return nil, attentionErrorSource("actions", err)
	}
	var items []AttentionItem
	for _, f := range report.Findings {
		items = append(items, attentionItem("actions", f.Device+"/"+f.Rule+"/"+f.Key, f.Rule, "warn", f.Title, f.Detail, f.Fix))
	}
	return items, []AttentionSource{attentionSourceLine("actions", "ok",
		fmt.Sprintf("%d device(s) with GitHub Actions not locked to a commit", len(report.Findings)))}
}

// attServicesReport is `services --fleet -o json`
// (linuxmice.services.fleet.v1), the parts Attention reads.
type attServicesReport struct {
	Devices []struct {
		Status string `json:"status"`
	} `json:"devices"`
	Findings []attServicesFinding `json:"findings"`
	// Detail is the whole in one line (an older lmice-go has none).
	Detail string `json:"detail"`
}

// attServicesFinding is one finding of services.
type attServicesFinding struct {
	Rule  string `json:"rule"`
	Key   string `json:"key"`
	Title string `json:"title"`
	// Severity is warn for a duplicate, critical for a stopped service or
	// a check that does not answer; empty from an older lmice-go (a
	// warning).
	Severity  string                `json:"severity"`
	Detail    string                `json:"detail"`
	Fix       string                `json:"fix"`
	Instances []attServicesInstance `json:"instances"`
	Action    *AttentionAction      `json:"action"`
}

// attServicesInstance is one copy of a service: where, of what kind, and
// its units or containers.
type attServicesInstance struct {
	Device string   `json:"device"`
	Kind   string   `json:"kind"`
	Names  []string `json:"names"`
}

// attentionStoppedUnit is a unit of a declared service that has stopped,
// and the item that says so.
type attentionStoppedUnit struct {
	Device, Unit, Item string
}

// attentionServices is what runs where (`lmice services --fleet`): the same
// self-hosted service on more than one device is a warning, with each
// copy's start and use the command wrote (a spare's second Forgejo,
// Jellyfin, Navidrome and RustDesk once ran for weeks unseen). The whole
// fleet answered in 1.4 s, so it runs every time.
//
// The same command judges what each device declares (the services of the
// integrations the fleet file says it runs, the fleet file's services and
// checks): a declared service that has stopped, or a check that does not
// answer, is critical with its severity, its fix and the GUI's start button
// from the command (Attention had not warned when a server's service, the
// password server, stopped). The units of the stopped services are
// returned, so health's failed-unit item does not say the same again.
// Offline devices are health's.
func attentionServices() ([]AttentionItem, []AttentionSource, []attentionStoppedUnit) {
	var report attServicesReport
	if err := attentionGoJSON([]string{"services", "--fleet", "--format", "json"}, 180*time.Second, &report); err != nil {
		return nil, attentionErrorSource("services", err), nil
	}
	return attentionServicesReport(report)
}

// attentionServicesReport is services' answer as items, its source line and
// the units of the stopped services.
func attentionServicesReport(report attServicesReport) ([]AttentionItem, []AttentionSource, []attentionStoppedUnit) {
	var items []AttentionItem
	var stopped []attentionStoppedUnit
	for _, f := range report.Findings {
		severity := f.Severity
		if severity != "critical" && severity != "info" {
			severity = "warn"
		}
		it := attentionItem("services", f.Key, f.Rule, severity, f.Title, f.Detail, f.Fix)
		it.Action = f.Action
		if f.Rule == "stopped" {
			for _, in := range f.Instances {
				if in.Kind == "system" || in.Kind == "user" || in.Kind == "container" {
					for _, unit := range in.Names {
						stopped = append(stopped, attentionStoppedUnit{Device: in.Device, Unit: unit, Item: it.ID})
					}
				}
			}
		}
		items = append(items, it)
	}
	read := 0
	for _, d := range report.Devices {
		if d.Status == "ok" {
			read++
		}
	}
	detail := report.Detail
	if detail == "" {
		detail = fmt.Sprintf("%d service(s) running on more than one device, %d machine(s) read", len(report.Findings), read)
	}
	return items, []AttentionSource{attentionSourceLine("services", "ok", detail)}, stopped
}

// attDepsFinding is one finding of `lmice deps -o json` (deps.go,
// DepsFinding), as Attention reads it.
type attDepsFinding struct {
	Rule       string   `json:"rule"`
	Severity   string   `json:"severity"`
	Title      string   `json:"title"`
	Ecosystem  string   `json:"ecosystem"`
	Package    string   `json:"package"`
	Version    string   `json:"version"`
	Advisory   string   `json:"advisory"`
	Advisories []string `json:"advisories"`
	Aliases    []string `json:"aliases"`
	Fixed      string   `json:"fixed"`
	Places     []string `json:"where"`
	Detail     string   `json:"detail"`
	Fix        string   `json:"fix"`
	// FixCommand is the `lmice deps fix` line that moves it on, when deps
	// fix can do it on that machine (a global npm or pnpm tool, pip's user
	// packages, a container).
	FixCommand string `json:"fix_command"`
}

// attentionDepsFixAction is the button on a critical package's item, when
// `lmice deps fix` can move it itself: the advisory as deps named it in its
// fix line (a "take the fix now" button on a critical item, so a person
// decides each case with one click).
func attentionDepsFixAction(device, fixCommand string) *AttentionAction {
	words := strings.Fields(fixCommand)
	for i := 0; i+1 < len(words); i++ {
		if words[i] == "--advisory" {
			return attentionButton("deps-fix", words[i+1], device, "Fix now")
		}
	}
	return nil
}

// attentionDepsDeviceItems is one machine's findings as items. A critical
// finding (a malicious package, a vulnerability rated critical) is an item
// of its own, keyed by its ecosystem and package so a new version of the
// same package stays the same item, its title naming the package, version,
// where it is, the advisory and the fixed version (brotli's out-of-bounds
// write, CVSS 9.8, sat 25 days inside one machine's "88 package versions
// with known vulnerabilities", whose severity rose without a word). The
// rest to act on (a known vulnerability, a version younger than 14 days, a
// missing release-age setting) is one warning per machine, its first
// findings in the detail. Information only (a crate only in a lockfile, an
// unmaintained crate) is not raised.
func attentionDepsDeviceItems(device string, findings []attDepsFinding) []AttentionItem {
	var items []AttentionItem
	var critical, rest []attDepsFinding
	for _, f := range findings {
		switch f.Severity {
		case "info":
		case "critical":
			critical = append(critical, f)
		default:
			rest = append(rest, f)
		}
	}
	for _, f := range critical {
		malware := f.Rule == "malware"
		kind := "critical"
		if malware {
			kind = "malware"
		}
		code := kind + ":" + f.Ecosystem + ":" + f.Package
		place := attentionDepsWhere(f.Places)
		if place != "" {
			place = " in " + place
		}
		// A second version of the same package: one more line in its item.
		id := "deps:" + device + ":" + code
		if i := attentionItemIndex(items, id); i >= 0 {
			items[i].Detail = fmt.Sprintf("%s Also %s %s%s.", items[i].Detail, f.Package, f.Version, place)
			continue
		}
		what := f.Ecosystem + " " + f.Package + " " + f.Version
		advisory := attentionDepsAdvisory(f)
		var title string
		switch {
		case f.Package == "":
			title = f.Title
		case malware:
			title = fmt.Sprintf("%s: %s%s is malicious (%s)", device, what, place, advisory)
		default:
			fixed := "no fixed version yet"
			if f.Fixed != "" {
				fixed = "fixed in " + f.Fixed
			}
			rated := "critical"
			if advisory != "" {
				rated = advisory + ", critical"
			}
			title = fmt.Sprintf("%s: %s%s (%s): %s", device, what, place, rated, fixed)
		}
		// A critical fix is taken now, not after the 14-day release-age
		// rule (a known vulnerability is fixed right away): the fix names
		// the version and drops deps' "(one at least 14 days old)".
		how := attentionDepsWithoutWait(f.Fix)
		// What lmice does itself comes first: `lmice deps fix` plans it
		// with -n and applies it with -y.
		switch {
		case f.FixCommand == "":
		case how == "":
			how = f.FixCommand
		default:
			how = fmt.Sprintf("%s (-n shows the plan; by hand: %s)", f.FixCommand, how)
		}
		var fix string
		switch {
		case how == "":
			fix = fmt.Sprintf("lmice deps -d %s lists it with its fix", device)
		case malware:
			fix = how
		case f.Fixed != "":
			fix = fmt.Sprintf("take %s or later now: %s", f.Fixed, how)
		default:
			fix = "no fixed version is named yet: " + how
		}
		it := attentionItem("deps", device, code, "critical", title, f.Detail, fix)
		it.Action = attentionDepsFixAction(device, f.FixCommand)
		items = append(items, it)
	}
	if len(rest) == 0 {
		return items
	}
	var parts []string
	for _, r := range [][3]string{
		{"malware", "malicious package", "malicious packages"},
		{"vulnerability", "package version with a known vulnerability", "package versions with known vulnerabilities"},
		{"young", "version younger than 14 days", "versions younger than 14 days"},
		{"setting", "release-age setting missing", "release-age settings missing"},
		{"unread", "layer not read", "layers not read"},
		{"runtime", "language runtime behind or past its end of life", "language runtimes behind or past their end of life"},
		{"trust", "trust store with a root the system distrusts", "trust stores with a root the system distrusts"},
	} {
		n := 0
		for _, f := range rest {
			if f.Rule == r[0] {
				n++
			}
		}
		switch n {
		case 0:
		case 1:
			parts = append(parts, "1 "+r[1])
		default:
			parts = append(parts, fmt.Sprintf("%d %s", n, r[2]))
		}
	}
	var detail []string
	for i, f := range rest {
		if i == 5 {
			break
		}
		detail = append(detail, strings.TrimPrefix(f.Title, device+": "))
	}
	if len(rest) > 5 {
		detail = append(detail, fmt.Sprintf("and %d more", len(rest)-5))
	}
	return append(items, attentionItem("deps", device, "packages", "warn",
		device+": "+strings.Join(parts, ", "),
		strings.Join(detail, "; "),
		fmt.Sprintf("lmice deps -d %s lists each with its fix (-o json for every place it is in)", device)))
}

// attentionItemIndex is the index of the item with this id, or -1.
func attentionItemIndex(items []AttentionItem, id string) int {
	for i, it := range items {
		if it.ID == id {
			return i
		}
	}
	return -1
}

// attentionDepsWithoutWait is deps' fix without its release-age wait
// (" (one at least 14 days old)"), which a critical fix does not keep.
func attentionDepsWithoutWait(fix string) string {
	for {
		start := strings.Index(fix, " (one at least ")
		if start < 0 {
			return fix
		}
		end := strings.Index(fix[start:], " days old)")
		if end < 0 {
			return fix
		}
		fix = fix[:start] + fix[start+end+len(" days old)"):]
	}
}

// attentionDepsAdvisory is the advisory a critical finding is named by: its
// CVE when it has one advisory with a CVE alias, else the ecosystem's own
// id, and how many more.
func attentionDepsAdvisory(f attDepsFinding) string {
	name := f.Advisory
	if len(f.Advisories) > 0 {
		name = f.Advisories[0]
	}
	more := 0
	if len(f.Advisories) > 1 {
		more = len(f.Advisories) - 1
	}
	if more == 0 {
		for _, alias := range f.Aliases {
			if strings.HasPrefix(alias, "CVE-") {
				name = alias
				break
			}
		}
		return name
	}
	return fmt.Sprintf("%s and %d more", name, more)
}

// attentionDepsWhere is where a package is, in a few words: the first place
// deps names (`KIND: PATH`) as its kind and name ("the uv tool yt-dlp"; a
// file's folder names it), and how many places more.
func attentionDepsWhere(places []string) string {
	if len(places) == 0 {
		return ""
	}
	first := strings.TrimSuffix(places[0], " (unused)")
	kind, path, ok := strings.Cut(first, ": ")
	if !ok {
		kind, path = "", first
	}
	segs := strings.Split(strings.TrimRight(path, "/"), "/")
	name := segs[len(segs)-1]
	if strings.Contains(name, ".") {
		name = ""
		if len(segs) > 1 {
			name = segs[len(segs)-2]
		}
	}
	var what string
	switch kind {
	case "uv-tool":
		what = "the uv tool " + name
	case "pipx":
		what = "the pipx tool " + name
	case "uv", "pip":
		what = "the Python project " + name
	case "pip-user":
		what = "pip's user packages"
	case "cargo":
		what = "the Rust project " + name
	case "cargo-install":
		what = "cargo's installed programs"
	case "gomod":
		what = "the Go module " + name
	case "go-binary":
		what = "the Go program " + name
	case "npm", "bun", "pnpm":
		what = "the JavaScript project " + name
	case "npm-global", "bun-global", "pnpm-global":
		what = "the global JavaScript packages"
	case "pub":
		what = "the Dart project " + name
	case "":
		what = name
	default:
		what = kind + " " + name
	}
	switch len(places) {
	case 1:
		return what
	case 2:
		return what + " and 1 more place"
	}
	return fmt.Sprintf("%s and %d more places", what, len(places)-1)
}

// attentionDeps is third-party packages against the advisory lists (`lmice
// deps`): per machine, each critical finding its own item and the rest to
// act on one warning (attentionDepsDeviceItems).
func attentionDeps() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Devices []struct {
			Device   string           `json:"device"`
			Status   string           `json:"status"`
			Detail   string           `json:"detail"`
			Findings []attDepsFinding `json:"findings"`
		} `json:"devices"`
		Advisories []struct {
			Ecosystem string `json:"ecosystem"`
			Entries   uint64 `json:"entries"`
			Error     string `json:"error"`
			Busy      bool   `json:"busy"`
		} `json:"advisories"`
	}
	// The first run downloads the advisory lists (275 MB, 88 s on a
	// server; with the distributions' lists about 925 MB, 181 to 207 s);
	// every later run reads them as kept.
	if err := attentionGoJSON([]string{"deps", "--fleet", "--format", "json"}, 600*time.Second, &report); err != nil {
		return nil, attentionErrorSource("deps", err)
	}
	var items []AttentionItem
	read, raised, layers := 0, 0, 0
	for _, device := range report.Devices {
		if device.Status != "ok" {
			continue
		}
		read++
		for _, f := range device.Findings {
			if f.Rule == "unread" && f.Severity != "info" {
				layers++
			}
		}
		found := attentionDepsDeviceItems(device.Device, device.Findings)
		if len(found) > 0 {
			raised++
		}
		items = append(items, found...)
	}
	// A list another lmice run was refreshing (its lock held) is said as
	// that, never as one that could not be brought up to date.
	var busy, failed, unread []string
	for _, a := range report.Advisories {
		if a.Busy {
			busy = append(busy, a.Ecosystem)
		}
	}
	for _, a := range report.Advisories {
		if !a.Busy && (a.Error != "" || a.Entries == 0) {
			failed = append(failed, a.Ecosystem)
		}
	}
	// A machine that should have answered and did not (one offline or held
	// is not) is one lookup item: its findings stay as last seen, each
	// saying since when (attentionFleetDiff), while every other machine's
	// are read as they are now.
	for _, d := range report.Devices {
		if d.Status == "unreachable" || d.Status == "error" {
			unread = append(unread, d.Device)
			items = append(items, attentionItem("deps", d.Device, "lookup", "info",
				d.Device+": its packages could not be read, so its package findings are as last seen",
				d.Detail, "lmice deps -d "+d.Device+" reads it again and says why it did not answer"))
		}
	}
	source := attentionDepsSource(read, raised, failed, busy, unread)
	// A layer of a machine that answered and could not be read (a container
	// runtime it may not ask, a container nothing of which was read) is a
	// blind spot, said in the source's line as well as in its machine's
	// item.
	if layers > 0 {
		source.Detail += fmt.Sprintf("; %d layer(s) not read (lmice deps -d D names each and why)", layers)
	}
	return items, []AttentionSource{source}
}

// attentionDepsSource is deps' line among the sources. An advisory list not
// brought up to date, or one another lmice run was refreshing (busy),
// makes it an error: Attention then neither keeps the answer nor takes any
// item as resolved. A machine that should have answered and did not
// (unread) is named; its own lookup item keeps only its items as they were.
func attentionDepsSource(read, raised int, failed, busy, unread []string) AttentionSource {
	detail := fmt.Sprintf("%d machine(s) read, %d with something to act on", read, raised)
	if len(failed) > 0 {
		detail += fmt.Sprintf("; the advisory list of %s could not be brought up to date (lmice deps --refresh says why)", strings.Join(failed, ", "))
	}
	if len(busy) > 0 {
		detail += fmt.Sprintf("; another lmice run is refreshing the advisory list of %s now, so this answer is not kept and the next run reads it", strings.Join(busy, ", "))
	}
	if len(unread) > 0 {
		detail += "; not read, its findings as last seen: " + strings.Join(unread, ", ")
	}
	status := "ok"
	if len(failed) > 0 || len(busy) > 0 {
		status = "error"
	}
	return attentionSourceLine("deps", status, detail)
}

// attentionGithubBranch is one branch of `lmice github status`: its
// repository, name, state and how many commits Forgejo lacks.
type attentionGithubBranch struct {
	Repo, Branch, State string
	Behind              uint64
}

// attentionWall is a server whose provider firewall in front (lmice ports
// wall) differs from the web front's ranges and its public_ports: one
// warning each; a wall that could not be read fails the source, so its
// item stays as last seen.
func attentionWall() ([]AttentionItem, []AttentionSource) {
	var r WallFleet
	if err := attentionGoJSON([]string{"ports", "wall", "--fleet", "--format", "json"}, 120*time.Second, &r); err != nil {
		return nil, attentionErrorSource("wall", err)
	}
	return attentionWallItems(r)
}

func attentionWallItems(r WallFleet) ([]AttentionItem, []AttentionSource) {
	var items []AttentionItem
	var failed []string
	for _, w := range r.Walls {
		switch w.Status {
		case "error":
			failed = append(failed, w.Device+": "+w.Detail)
		case "differs":
			var fix []string
			if len(w.Ports) > 0 {
				fix = append(fix, fmt.Sprintf("lmice ports wall apply -d %s -n shows what it sets to the web front's ranges, then -y", w.Device))
			}
			if len(w.Open) > 0 || len(w.Closed) > 0 {
				fix = append(fix, "the other rules are a person's to change in the provider's firewall (lmice ports wall -d "+w.Device+" lists them), or public_ports to correct")
			}
			items = append(items, attentionItem("wall", w.Device, "differs", "warn",
				w.Device+": the provider's firewall in front differs from the web front's ranges", w.Detail, strings.Join(fix, "; ")))
		}
	}
	if len(failed) > 0 {
		return items, []AttentionSource{attentionSourceLine("wall", "error", strings.Join(failed, "; "))}
	}
	if len(r.Walls) == 0 {
		return items, nil
	}
	return items, []AttentionSource{attentionSourceLine("wall", "ok", fmt.Sprintf("%d provider firewall(s) compared with the web front", len(r.Walls)))}
}

// attentionGithubAhead is a branch with commits on GitHub that Forgejo
// lacks (`lmice github status`, on the device with github.toml): `lmice
// github push` holds it, and those commits had no checks here, until it is
// merged on Forgejo. On 2026-11-26 such a branch waited a day unseen, with
// four failing tests. The items' source is the source's own name, so a run
// where the compare failed (the source, or one repository) keeps them
// instead of resolving.
func attentionGithubAhead() ([]AttentionItem, []AttentionSource) {
	if !attentionHomeFile(".config/linuxmice/github.toml") && !attentionHomePart("github") {
		return nil, nil
	}
	var status struct {
		Repos []struct {
			Name     string `json:"name"`
			State    string `json:"state"`
			Branches []struct {
				Name   string `json:"name"`
				State  string `json:"state"`
				Behind uint64 `json:"behind"`
			} `json:"branches"`
		} `json:"repos"`
	}
	// --branches: the branches alone; asking the rules about each
	// repository only on Forgejo (an SSH fetch and a check each) and
	// reading the releases took 7 to 11 s of a run, for nothing it lists.
	if err := attentionGoJSON([]string{"github", "status", "--branches", "--format", "json"}, 120*time.Second, &status); err != nil {
		return nil, attentionErrorSource("github-ahead", err)
	}
	var branches []attentionGithubBranch
	var unread []string
	for _, repo := range status.Repos {
		for _, b := range repo.Branches {
			branches = append(branches, attentionGithubBranch{Repo: repo.Name, Branch: b.Name, State: b.State, Behind: b.Behind})
		}
		if repo.State == "error" {
			unread = append(unread, repo.Name)
		}
	}
	items := attentionGithubStatusItems(platform.DeviceName(""), branches)
	if len(unread) > 0 {
		return items, []AttentionSource{attentionSourceLine("github-ahead", "error", "not compared with GitHub: "+strings.Join(unread, ", "))}
	}
	return items, []AttentionSource{attentionSourceLine("github-ahead", "ok", fmt.Sprintf("%d repositories compared with GitHub", len(status.Repos)))}
}

// attentionGithubStatusItems is one item per branch GitHub is ahead on.
func attentionGithubStatusItems(device string, branches []attentionGithubBranch) []AttentionItem {
	var items []AttentionItem
	for _, b := range branches {
		if b.State != "behind" && b.State != "diverged" {
			continue
		}
		items = append(items, attentionItem("github-ahead", device, b.Repo+":"+b.Branch, "warn",
			fmt.Sprintf("%s: GitHub's %s has %d commit(s) Forgejo lacks", b.Repo, b.Branch, b.Behind),
			fmt.Sprintf("made on GitHub (%s); lmice github push %s holds the branch, and those commits have had no checks here, until it is merged on Forgejo", b.State, b.Repo),
			fmt.Sprintf("in the checkout: git fetch GitHub's %s, merge it, run the tests, push to Forgejo, then lmice github push %s -y", b.Branch, b.Repo)))
	}
	return items
}

// attentionMalware is the daily malware scan of the folders where files
// arrive (`lmice malware`, a trial): it reads the scan's own record and
// never scans. A match is critical (one item per file), a failed run, a
// schedule that stopped running and old signatures are warnings, each with
// the command's title, detail and fix. Asked only where the malware module
// is on, which is where its folders are set up.
func attentionMalware() ([]AttentionItem, []AttentionSource) {
	var report struct {
		Runs     uint64 `json:"runs"`
		Findings []struct {
			Code     string `json:"code"`
			Severity string `json:"severity"`
			Subject  string `json:"subject"`
			Title    string `json:"title"`
			Detail   string `json:"detail"`
			Fix      string `json:"fix"`
		} `json:"findings"`
	}
	if err := attentionGoJSON([]string{"malware", "--format", "json"}, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("malware", err)
	}
	var items []AttentionItem
	for _, f := range report.Findings {
		items = append(items, attentionItem("malware", f.Subject, f.Code, attentionSeverity(f.Severity), f.Title, f.Detail, f.Fix))
	}
	return items, []AttentionSource{attentionSourceLine("malware", "ok",
		fmt.Sprintf("%d scan(s) kept, %d finding(s) from the last", report.Runs, len(report.Findings)))}
}

// attPagesReport is `lmice pages -o json`, as Attention reads it.
type attPagesReport struct {
	Pages    []json.RawMessage `json:"pages"`
	Findings []struct {
		Code    string `json:"code"`
		Subject string `json:"subject"`
		Title   string `json:"title"`
		Detail  string `json:"detail"`
		Fix     string `json:"fix"`
	} `json:"findings"`
}

// attentionPages is the pages the fleet file declares (`lmice pages`, ADR
// 0129): it reads the copies' own record here and never fetches. A page
// older than its stale_days, a fetch that failed, a page without a copy and
// an entry that cannot be used are warnings, each with the command's title,
// detail and fix. Asked only where the pages module is on.
func attentionPages() ([]AttentionItem, []AttentionSource) {
	var report attPagesReport
	if err := attentionGoJSON([]string{"pages", "--format", "json"}, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("pages", err)
	}
	return attentionPagesFrom(report)
}

// attentionPagesFrom is pages' answer as warnings and its source line.
func attentionPagesFrom(report attPagesReport) ([]AttentionItem, []AttentionSource) {
	var items []AttentionItem
	for _, f := range report.Findings {
		items = append(items, attentionItem("pages", f.Subject, f.Code, "warn", f.Title, f.Detail, f.Fix))
	}
	return items, []AttentionSource{attentionSourceLine("pages", "ok",
		fmt.Sprintf("%d page(s) declared, %d to act on", len(report.Pages), len(report.Findings)))}
}

// attentionGoReminder is a reminder as a command of this program gives it
// (`reminders` in its JSON: the sign-in service's, the USB copy's, the
// steps').
type attentionGoReminder struct {
	Code     string `json:"code"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
	Page     string `json:"page"`
	PageName string `json:"page_name"`
	// Section is the part of the page where it is done.
	Section string `json:"section"`
	// Job is a step the GUI runs with one click: a job of fixed words.
	Job *attentionGoJob `json:"job"`
}

// attentionGoJob is a reminder's job: micedale's job kind with its id and
// device, the command it runs, its button and what the person sees.
type attentionGoJob struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Device  string `json:"device"`
	Label   string `json:"label"`
	Command string `json:"command"`
	Note    string `json:"note"`
}

// item is the reminder as an item of source: its button opens its page (at
// its section), or, with a job, runs the job while the title still opens
// the page.
func (r attentionGoReminder) item(source string) AttentionItem {
	route := r.Page
	if r.Page != "" && r.Section != "" {
		route = r.Page + "/" + r.Section
	}
	it := attentionReminderItem(source, r.Subject, r.Code, r.Title, r.Detail, r.Fix, route, r.PageName)
	if j := r.Job; j != nil {
		it.Action = &AttentionAction{Kind: j.Kind, ID: j.ID, Device: j.Device, Label: j.Label, Command: j.Command, Note: j.Note, Page: route}
	}
	return it
}

// attentionRemindersItems is a JSON `reminders` array (as a command of this
// program writes it) as items of source; one that does not read is none,
// as the USB copy's reminders always were.
func attentionRemindersItems(source string, raw json.RawMessage) []AttentionItem {
	var reminders []attentionGoReminder
	if json.Unmarshal(raw, &reminders) != nil {
		return nil
	}
	items := make([]AttentionItem, 0, len(reminders))
	for _, r := range reminders {
		items = append(items, r.item(source))
	}
	return items
}

// attentionSignin is the sign-in service's reminders (`lmice sso`): an
// administrator's password never changed there, the authenticator app off,
// an app that still asks for its own password. sso derives each from the
// service's own record and the apps' state, so it goes away once done.
// Asked only on the device where the sign-in service runs.
func attentionSignin() ([]AttentionItem, []AttentionSource) {
	if !attentionHomeFile(".config/linuxmice-identity/identity.env") {
		return nil, nil
	}
	var report struct {
		Reminders []attentionGoReminder `json:"reminders"`
	}
	if err := attentionGoJSON([]string{"sso", "--format", "json"}, 60*time.Second, &report); err != nil {
		return nil, attentionErrorSource("sign-in", err)
	}
	var items []AttentionItem
	for _, r := range report.Reminders {
		items = append(items, r.item("sign-in"))
	}
	return items, []AttentionSource{attentionSourceLine("sign-in", "ok", fmt.Sprintf("%d reminder(s)", len(report.Reminders)))}
}

// attentionSteps is the steps a person takes once on a device (`lmice
// steps`): a Mac keeping its permissions (code signing), SSH keys only
// where root needs the account's password, and each integration's own setup
// steps from its component file. Each carries its job, so the GUI runs it
// with one click, and goes once its fact says it is done. Nothing where no
// device has one.
func attentionSteps(mods attentionModules) ([]AttentionItem, []AttentionSource) {
	var report struct {
		Reminders []attentionGoReminder `json:"reminders"`
	}
	if err := attentionGoJSON([]string{"steps", "--fleet", "--format", "json"}, 120*time.Second, &report); err != nil {
		return nil, attentionErrorSource("steps", err)
	}
	// A step done on a page or with a command of a module that is off here
	// (the vault's, on a fresh install) is not one to remind anyone of.
	var items []AttentionItem
	for _, r := range report.Reminders {
		if attentionReminderOn(r, mods) {
			items = append(items, r.item("steps"))
		}
	}
	return items, []AttentionSource{attentionSourceLine("steps", "ok", fmt.Sprintf("%d step(s) left", len(items)))}
}

// attentionReminderOn says whether a reminder's page and its command belong
// to the core or to modules that are on here.
func attentionReminderOn(r attentionGoReminder, mods attentionModules) bool {
	return mods.pageOn(r.Page) && (r.Job == nil || mods.lineOn(r.Job.Command))
}
