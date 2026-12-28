package main

// The GUI's own step for its person, among `lmice sso`'s reminders:
// connecting LinuxMice Passwords (ADR 0086). Since ADR 0107's addendum
// only a person, signed in to the GUI with the password and the
// authenticator app (or the password alone where the GUI says
// password_person), connects it, and an extension connected before is
// refused, so each browser connects once more (the vault page and password
// extension steps are a notice inside the GUI, so the person knows how to
// do them later).
//
// Both facts are read, never ticked: the GUI on this device says which
// browsers and extensions are signed in and whether its password sign-in is
// on (GET /v1/session, a local request, the answer `lmice signin list`
// shows), and `lmice browsers --fleet` says which browser profiles have the
// extension. The step goes away once one browser has it connected by a
// person, and there is none where no profile has the extension or no GUI
// runs here.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// guiExtensionHow is how the GUI names a LinuxMice Passwords session.
const guiExtensionHow = "LinuxMice Passwords extension"

// guiSession is the GUI's answer about signing in.
type guiSession struct {
	// Password: its password sign-in (through the sign-in service) is on;
	// without it nobody signs in there as a person.
	Password bool `json:"password"`
	// PasswordPerson: the password alone makes a person there (its
	// MICEDALE_OIDC_PASSWORD_PERSON), so no step asks for an
	// authenticator app.
	PasswordPerson bool `json:"password_person"`
	// Addresses: where people reach it (its MICEDALE_PUBLIC_URL and the
	// callbacks it signs in at), each an origin.
	Addresses []string `json:"addresses"`
	Browsers  []struct {
		How    string `json:"how"`
		Person bool   `json:"person"`
	} `json:"browsers"`
}

// askGUI asks the GUI on this device; false when none answers here. A
// variable: no test reaches a running GUI.
var askGUI = func() (guiSession, bool) {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + guiLoopback(os.Getenv("MICEDALE_LISTEN")) + "/v1/session")
	if err != nil {
		return guiSession{}, false
	}
	defer resp.Body.Close()
	var gui guiSession
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&gui) != nil {
		return guiSession{}, false
	}
	return gui, true
}

// guiLoopback is where the GUI answers on this machine: the port of
// MICEDALE_LISTEN (set when the GUI itself runs lmice), else its default.
func guiLoopback(listen string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listen))
	if n, convErr := strconv.Atoi(port); err != nil || convErr != nil || n < 1 || n > 65535 {
		return "127.0.0.1:7347"
	}
	if host == "::1" || host == "::" {
		return "[::1]:" + port
	}
	return "127.0.0.1:" + port
}

// extensionProfiles are the browser profiles LinuxMice Passwords is in, on
// every device. A variable: no test reaches a device.
var extensionProfiles = func() []string {
	path := filepath.Join(filepath.Dir(cacheDir()), "browsers-fleet.json")
	return passwordsProfiles(keptRead(path, browsersKept, time.Now(), func() ([]byte, error) {
		return lmiceJSON("browsers", "--fleet")
	}))
}

// browsersKept is how long one read of every device's browsers answers: a
// profile's extensions change rarely, and the read logs in to every device
// (a Windows PC someone games on felt each Attention run's).
const browsersKept = 6 * time.Hour

// keptRead answers from path while it is younger than keep, else reads
// anew and keeps an answer that is JSON; a failed read falls back to the
// kept one, however old.
func keptRead(path string, keep time.Duration, now time.Time, read func() ([]byte, error)) []byte {
	kept, err := os.ReadFile(path)
	if info, statErr := os.Stat(path); err == nil && statErr == nil && now.Sub(info.ModTime()) < keep {
		return kept
	}
	raw, readErr := read()
	if readErr != nil || !json.Valid(raw) {
		return kept
	}
	if os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
	return raw
}

// passwordsProfiles reads `lmice browsers --fleet`: "LibreWolf default on
// server" for each profile that has the extension switched on.
func passwordsProfiles(raw []byte) []string {
	var report struct {
		Devices []struct {
			Device   string `json:"device"`
			Browsers []struct {
				Name     string `json:"name"`
				Profiles []struct {
					Name    string `json:"name"`
					Catalog []struct {
						Extension string `json:"extension"`
						State     string `json:"state"`
					} `json:"catalog"`
				} `json:"profiles"`
			} `json:"browsers"`
		} `json:"devices"`
	}
	if json.Unmarshal(raw, &report) != nil {
		return nil
	}
	var found []string
	for _, d := range report.Devices {
		for _, b := range d.Browsers {
			for _, p := range b.Profiles {
				for _, c := range p.Catalog {
					// installed, outdated (an older copy) or elsewhere (loaded
					// from another folder): there and on; missing, disabled
					// and unsupported are not.
					if c.Extension == "linuxmice-passwords" && (c.State == "installed" || c.State == "outdated" || c.State == "elsewhere") {
						found = append(found, fmt.Sprintf("%s %s on %s", b.Name, p.Name, d.Device))
					}
				}
			}
		}
	}
	return found
}

// guiSteps: "Connect LinuxMice Passwords" while a profile has it and no
// browser has it connected by a person; profiles is asked only then.
func guiSteps(gui guiSession, profiles func() []string) []reminder {
	for _, b := range gui.Browsers {
		if b.How == guiExtensionHow && b.Person {
			return nil
		}
	}
	where := profiles()
	if len(where) == 0 {
		return nil
	}
	in := where[0]
	if len(where) > 1 {
		in = fmt.Sprintf("%s and %d more", where[0], len(where)-1)
	}
	signIn, by := "sign in to this GUI with your password and the app's code", "signed in with your password and authenticator app"
	if gui.PasswordPerson {
		signIn, by = "sign in to this GUI with your password", "signed in with your password"
	}
	steps := "after the steps above, " + signIn + "; in that browser click LinuxMice Passwords in the toolbar, Connect, then Allow its code on the Sign-in page (Browsers waiting to sign in)"
	fix, section := "lmice GUI: "+steps, "browsers"
	if !gui.Password {
		// The first thing to do then is the GUI's own sign-in.
		fix, section = "First this GUI's password sign-in: lmice GUI, Sign-in page, This GUI's password sign-in: Turn it on…; or in a terminal: lmice sso gui -y. Then "+steps, "gui-signin"
	}
	return []reminder{{
		Code: "extension", Subject: "extension/linuxmice-passwords",
		Title:  "Connect LinuxMice Passwords to the vault",
		Detail: "It is in " + in + " but not connected by you, so it fills nothing; only you, " + by + ", connect it",
		Fix:    fix, Page: "identity", PageName: "Sign-in", Section: section,
	}}
}
