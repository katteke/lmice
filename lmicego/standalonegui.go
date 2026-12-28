package main

// What `lmice fleet standalone` does beyond the fleet folder on the first
// device of a fleet (without it a person still put the GUI's unit in place
// by hand, and wrote the release source into the fleet file):
//
//   - --gui on Linux: micedale, the GUI, as this account's systemd service
//     (micedale.service, the unit micedale/deploy ships: written when this
//     account has none, enabled and started), and linger on, so it runs with
//     nobody logged in (one's own linger needs no root);
//   - a machine installed from a GitHub releases repository (the install
//     line with LMICE_GITHUB_RELEASES, which records it in
//     ~/.config/linuxmice/github-releases): the fleet file's
//     github_releases and release_host, so lmice's updates come from there,
//     unless the fleet file already names a release source;
//   - a machine that is a WireGuard hub (lmice server setup's members list,
//     /etc/linuxmice/IFACE.members): the fleet file's networks, the hub's
//     network (and the tailnet when this machine is on it), so the install
//     lines and fleet reach take a PC's address there, unless the fleet
//     file already names its networks (else a person wrote it by hand,
//     after the site was built).

import (
	"fmt"
	"linuxmice/lmicego/internal/cli"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// micedaleUnit is micedale/deploy/micedale.service (a test keeps them the
// same).
const micedaleUnit = `# micedale: the LinuxMice GUI, as a user service (systemd --user).
# Install: lmice tools install micedale (or update), then
#   cp deploy/micedale.service ~/.config/systemd/user/
#   systemctl --user enable --now micedale.service
# Settings and the token: ~/.config/linuxmice/micedale.env (0600), made on
# first start; ` + "`micedale token`" + ` prints the token. It listens on
# 127.0.0.1:7347; put it on the tailnet with
#   tailscale serve --bg --https=7346 http://127.0.0.1:7347
# A user service needs ` + "`loginctl enable-linger USER`" + ` to run without a login.
[Unit]
Description=micedale: the LinuxMice GUI
After=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/micedale serve
Restart=on-failure
RestartSec=3
UMask=0077
Nice=10
CPUWeight=25
IOWeight=25

[Install]
WantedBy=default.target
`

// guiServiceStep is the plan's line for startGUI.
const guiServiceStep = "micedale, the GUI, as this account's service (micedale.service: its unit written when there is none, started now and at boot, with this account's linger on)"

var (
	// The programs startGUI runs; a test points them at stand-ins.
	standaloneSystemctl = "systemctl"
	standaloneLoginctl  = "loginctl"
)

// githubReleasesRecord is where the install line, run with
// LMICE_GITHUB_RELEASES, records the repository it came from (OWNER/NAME;
// the token beside it is github-releases-token).
func githubReleasesRecord(home string) string {
	return filepath.Join(home, ".config", "linuxmice", "github-releases")
}

// guiState is micedale as this account's service: "on" (enabled), "off",
// "absent" (micedale is not installed here); "" where there is no systemd
// user manager to run it (not Linux).
func (s standalone) guiState() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if _, err := os.Stat(filepath.Join(s.home, ".local", "bin", "micedale")); err != nil {
		return "absent"
	}
	if _, err := os.Lstat(filepath.Join(s.home, ".config", "systemd", "user", "default.target.wants", "micedale.service")); err == nil {
		return "on"
	}
	return "off"
}

// startGUI writes micedale's unit when this account has none (a packaged
// one in /usr/lib/systemd/user is used as it is), enables and starts it,
// and turns this account's linger on.
func (s standalone) startGUI() (string, error) {
	unit := filepath.Join(s.home, ".config", "systemd", "user", "micedale.service")
	wrote := ""
	_, own := os.Stat(unit)
	_, pkg := os.Stat("/usr/lib/systemd/user/micedale.service")
	if own != nil && pkg != nil {
		if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(unit, []byte(micedaleUnit), 0o644); err != nil {
			return "", err
		}
		wrote = "wrote " + unit + "; "
	}
	for _, args := range [][]string{{"--user", "daemon-reload"}, {"--user", "enable", "--now", "micedale.service"}} {
		if got, err := exec.Command(standaloneSystemctl, args...).CombinedOutput(); err != nil {
			return "", fmt.Errorf("systemctl %s: %s (%v)", strings.Join(args, " "), firstLine(string(got)), err)
		}
	}
	linger := "this account's linger was on already"
	if got, _ := exec.Command(standaloneLoginctl, "show-user", currentUser(), "-p", "Linger", "--value").Output(); strings.TrimSpace(string(got)) != "yes" {
		if got, err := exec.Command(standaloneLoginctl, "enable-linger").CombinedOutput(); err != nil {
			linger = "linger could not be turned on (" + firstLine(string(got)) + "), so it stops at this account's last logout: sudo loginctl enable-linger " + currentUser()
		} else {
			linger = "turned this account's linger on, so it runs with nobody logged in"
		}
	}
	return wrote + "started micedale.service (the GUI, at 127.0.0.1:7347) and enabled it at boot; " + linger, nil
}

// currentUser is this account's name.
func currentUser() string {
	if u := os.Getenv("USER"); cli.PlainName(u) {
		return u
	}
	if got, err := exec.Command("id", "-un").Output(); err == nil {
		return strings.TrimSpace(string(got))
	}
	return ""
}

// hubMembersGlob are the members lists lmice server setup writes for each
// WireGuard hub here, readable by every account (a variable: a test never
// reads the machine's).
var hubMembersGlob = "/etc/linuxmice/*.members"

// hubNetworks is the fleet file's text with [fleet] networks when it names
// none and this machine is a WireGuard hub: the hubs' networks, after the
// tailnet when this machine has an address on it; and one line saying so.
// text unchanged and "" otherwise.
func (s standalone) hubNetworks(text string) (string, string) {
	if parseFleetTable(text)["networks"] != "" {
		return text, ""
	}
	var nets []netip.Prefix
	files, _ := filepath.Glob(hubMembersGlob)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if _, p, err := parseHubConf(strings.Split(string(raw), "\n")).hubAddr(); err == nil && !slices.Contains(nets, p) {
			nets = append(nets, p)
		}
	}
	if len(nets) == 0 {
		return text, ""
	}
	for _, a := range localInterfaceAddrs() {
		if tailnetPrefix.Contains(a.addr) {
			nets = append([]netip.Prefix{tailnetPrefix}, nets...)
			break
		}
	}
	list := strings.ReplaceAll(networksList(nets), " ", ", ")
	if _, err := parseFleetNetworks(list); err != nil {
		return text, ""
	}
	return withFleetKey(text, "networks", list), "networks = " + list + " (this machine's WireGuard hub: the install lines and fleet reach take a PC's address there)"
}

// releaseSource is the fleet file's text with the release source the
// install line recorded (github_releases, and release_host this machine,
// which reads it), and one line saying so; text unchanged and "" when
// nothing was recorded or the fleet file names a source of its own. An
// empty text is a fleet file still to be made.
func (s standalone) releaseSource(text string) (string, string) {
	raw, err := os.ReadFile(githubReleasesRecord(s.home))
	repo := strings.TrimSpace(string(raw))
	if err != nil || !githubRepoPattern.MatchString(repo) {
		return text, ""
	}
	settings := parseFleetTable(text)
	if settings["forgejo_url"] != "" || settings["github_releases"] != "" {
		return text, ""
	}
	what := "github_releases = " + repo + " (lmice's updates come from that GitHub releases repository, as its install did)"
	text = withFleetKey(text, "github_releases", repo)
	if settings["release_host"] == "" {
		text = withFleetKey(text, "release_host", s.device)
		what += " and release_host = " + s.device + " (it reads them, with its token)"
	}
	return text, what
}
