package vault

// `lmice vault rotate-client CLIENT --key KEY [--service NAME] [--restart CMD]`:
// a new secret for a sign-in client of this device's identity server, written
// into the one settings file here that sets KEY. Never printed.
// Ported from crates/lmice/src/features/vault.rs.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"unicode"

	"linuxmice/lmicego/internal/platform"
)

const identitySettingsShell = "set -a; . \"$HOME/.config/linuxmice-identity/identity.env\"; set +a\n"

// IdentityRotateCmd returns the shell invocation for the integration answering
// `identity.client.rotate` (components/*.toml). Wired by main.
var IdentityRotateCmd = func() (string, error) {
	return "", errors.New("no sign-in service answers identity.client.rotate here (an integration's component says it does; lmice integrations names the ones this lmice knows)")
}

func (u *use) rotateClient(client, key, service, restart string) (string, error) {
	if client == "" || strings.ContainsFunc(client, func(r rune) bool {
		return !(r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_'))
	}) {
		return "", fmt.Errorf("not a client id: %s", client)
	}
	if !validKey(key) {
		return "", errors.New("the key must look like NAME_OF_SETTING")
	}
	here := platform.DeviceName("")
	serviceFile := ""
	if service != "" {
		if strings.ContainsFunc(service, func(r rune) bool {
			return !(r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_.@", r)))
		}) {
			return "", fmt.Errorf("not a service name: %s", service)
		}
		found := false
		for _, pair := range [][2]string{{"--system", "sudo -n "}, {"--user", ""}} {
			scope, sudoPrefix := pair[0], pair[1]
			out, err := exec.Command("systemctl", scope, "show", service, "-p", "EnvironmentFiles", "--value").Output()
			if err != nil {
				continue
			}
			fields := strings.Fields(string(out))
			if len(fields) > 0 && strings.HasPrefix(fields[0], "/") {
				p := fields[0]
				if home := os.Getenv("HOME"); home != "" {
					if rest, ok := strings.CutPrefix(p, home+"/"); ok {
						p = "~/" + rest
					}
				}
				serviceFile = p
				if restart == "" {
					restart = fmt.Sprintf("%ssystemctl %s restart %s", sudoPrefix, scope, service)
				}
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("service %s loads no settings file", service)
		}
	}
	foundFiles, err := findOn(here, key)
	if err != nil {
		return "", err
	}
	if serviceFile != "" {
		if slices.Contains(foundFiles, serviceFile) {
			foundFiles = []string{serviceFile}
		} else {
			return "", fmt.Errorf("%s (loaded by the service) does not set %s", serviceFile, key)
		}
	}
	var file string
	switch len(foundFiles) {
	case 0:
		return "", fmt.Errorf("no settings file on %s sets %s", here, key)
	case 1:
		file = foundFiles[0]
	default:
		return "", fmt.Errorf("more than one settings file on %s sets %s: %s", here, key, strings.Join(foundFiles, ", "))
	}
	restartNote := ""
	if restart != "" {
		restartNote = ", then run " + restart
	}
	question := fmt.Sprintf("Give sign-in client %s a new secret and write it to %s in %s%s?", client, key, file, restartNote)
	if err := u.approved(question); err != nil {
		return "", err
	}
	invocation, err := IdentityRotateCmd()
	if err != nil {
		return "", err
	}
	script := fmt.Sprintf("set -eu\n%s%s --client-id '%s' --env-file %s --env-key '%s'\n%s\n",
		identitySettingsShell, invocation, client, ShellPath(file), key, restart)
	cmd := exec.Command("sh", "-c", script)
	combined, runErr := cmd.CombinedOutput()
	text := string(combined)
	if runErr != nil || !strings.Contains(text, `"rotated"`) {
		msg := strings.TrimSpace(text)
		lines := strings.Split(text, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.Contains(lines[i], "message") {
				msg = lines[i]
				break
			}
		}
		return "", fmt.Errorf("rotating %s failed: %s", client, msg)
	}
	restarted := ""
	if restart != "" {
		restarted = "; restarted"
	}
	return fmt.Sprintf("%s has a new secret in %s (%s); it was not shown%s", client, key, file, restarted), nil
}
