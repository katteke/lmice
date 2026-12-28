package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
)

// carried is a settings file's text as lmice config import carries it into
// lmice.toml: its keys under [name], [x] as [name.x], [[x]] as [[name.x]].
func carried(name, text string) string {
	var b strings.Builder
	b.WriteString("# lmice.toml\n[" + name + "]\n")
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "[["):
			line = "[[" + name + "." + strings.TrimPrefix(trim, "[[")
		case strings.HasPrefix(trim, "["):
			line = "[" + name + "." + strings.TrimPrefix(trim, "[")
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

// [attention]: every Go reader of attention.toml gives the same from it and
// from lmice.toml.
func TestSettingsAttention(t *testing.T) {
	own := "# Attention.\nnotify = \"https://ntfy.example/topic\"\nrestart_limit = 9\nemergency_clean = false\n\n[[server]]\nname = \"box\"\nssh = \"box\"\n"
	settingsBothWays(t, ".config/linuxmice/attention.toml", own, carried("attention", own), func(home string) any {
		limit, days := restartSettings()
		names, _ := serverListNames(home)
		servers, _ := fleetfile.Servers(home)
		notify, _ := attentionSettings()
		return fmt.Sprint(limit, days, names, len(servers), notify, autoRefusal("pc", time.Now()) != "")
	})
}

// [github] and [integrations].
func TestSettingsGithubAndIntegrations(t *testing.T) {
	settingsBothWays(t, ".config/linuxmice/github.toml", ghpTestSettings, carried("github", ghpTestSettings), func(home string) any {
		c, err := ghpLoadConfig(home)
		return fmt.Sprintf("%+v %v %v", c, err, attentionHomePart("github"))[:40]
	})
	own := "disabled = [\"example.tool\"]\n"
	settingsBothWays(t, ".config/linuxmice/integrations.toml", own, carried("integrations", own), func(home string) any {
		return fmt.Sprint(disabledIntegrations(home))
	})
}

// [hardware]: this device's own list.
func TestSettingsHardware(t *testing.T) {
	own := "[[owned]]\nname = \"oldpc\"\nwhere = \"attic\"\n"
	settingsBothWays(t, ".config/linuxmice/hardware.toml", own, carried("hardware", own), func(home string) any {
		t.Setenv("LMICE_FLEET", filepath.Join(home, "no-fleet"))
		_, owned, unread := hardwareLists()
		return fmt.Sprint(len(owned), unread)
	})
}

// [backups] and [backups_usb].
func TestSettingsBackups(t *testing.T) {
	own := "# copies\n[[verify]]\nname = \"ours\"\npath = \"~/Backups\"\npattern = \"ours-*.tar.age\"\n"
	settingsBothWays(t, ".config/linuxmice/backups.toml", own, carried("backups", own), func(home string) any {
		_, err := newestOwnBackup(home, "pc")
		raw, _ := settingsFile("backups", filepath.Join(home, ".config", "linuxmice", "backups.toml"))
		entries, _ := parseVerify(string(raw))
		return fmt.Sprint(len(entries), err != nil && strings.Contains(err.Error(), "no backups.toml"))
	})
	usb := "from = \"~/outgoing\"\npattern = \"nightly-*.tar.age\"\n"
	settingsBothWays(t, ".config/linuxmice/backups-usb.toml", usb, carried("backups_usb", usb), func(home string) any {
		s, err := loadUSBSettings(home)
		return fmt.Sprint(s.From, s.Pattern, err)
	})
}

// [tools], [malware] and [reach].
func TestSettingsToolsMalwareReach(t *testing.T) {
	tools := "[[tool]]\nname = \"mytool\"\nbinary = \"mytool\"\nrepo = \"mytool\"\n"
	settingsBothWays(t, ".config/linuxmice/tools.toml", tools, carried("tools", tools), func(home string) any {
		raw, err := settingsFile("tools", toolSettingsPath())
		recipes, perr := parseToolSettings(string(raw))
		return fmt.Sprint(len(recipes), err, perr)
	})
	t.Setenv("LINUXMICE_MALWARE_CONFIG", "")
	malware := "folders = [\"~/Downloads\"]\n"
	settingsBothWays(t, ".config/linuxmice/malware.toml", malware, carried("malware", malware), func(home string) any {
		c, err := loadMalwareConfig(home)
		return fmt.Sprint(c, err)
	})
	settingsBothWays(t, ".config/linuxmice/reach.toml", workfleetList, carried("reach", workfleetList), func(home string) any {
		list, _, _ := reachFiles(home)
		raw, err := settingsFile("reach", list)
		name, members, devices, perr := parseReachFleet(string(raw))
		return fmt.Sprint(name, members, len(devices), err, perr)
	})
}

// [modules]: read from either place, and lmice modules on|off writes both.
func TestSettingsModules(t *testing.T) {
	t.Setenv("LINUXMICE_MODULES_CONFIG", "")
	own := "# modules\noff = []\non = [\"vault\"]\n"
	settingsBothWays(t, ".config/linuxmice/modules.toml", own, carried("modules", own), func(home string) any {
		return fmt.Sprintf("%+v %v", readModuleSettings(), noModuleFiles())
	})
	home := t.TempDir()
	t.Setenv("HOME", home)
	testWrite(t, lmiceTomlOf(home), "[modules]\n# mine\noff = []\non = []\n\n[skills]\ncollections = [] # kept\n")
	if err := writeModuleSettings(moduleSettings{on: []string{"vault"}}); err != nil {
		t.Fatal(err)
	}
	if got := readModuleSettings(); fmt.Sprint(got.on) != "[vault]" {
		t.Fatalf("%+v", got)
	}
	if lm := readFile(t, lmiceTomlOf(home)); !strings.Contains(lm, "\"vault\"") || !strings.Contains(lm, "collections = [] # kept") {
		t.Fatalf("%s", lm)
	}
	if !strings.Contains(readFile(t, modulesPath()), "\"vault\"") {
		t.Fatal("modules.toml not written")
	}
}

// lmice config get PART -o json: the part as the commands read it, the
// words never.
func TestConfigGet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LMICE_FLEET", "")
	testWrite(t, lmiceTomlOf(home), "[attention]\nnotify = \"desktop\"\nntfy_token = \"tk\"\n\n[private]\nwords = [\"Example BV\"]\n")
	var out bytes.Buffer
	if err := runConfig(cli.Options{JSON: true, Rest: []string{"get", "attention"}}, &out); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Schema string         `json:"schema_version"`
		Source string         `json:"source"`
		Values map[string]any `json:"values"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Schema != "linuxmice.config.get.v1" || got.Source != lmiceTomlOf(home) || got.Values["notify"] != "desktop" || got.Values["ntfy_token"] != "(hidden)" {
		t.Fatalf("%s %v", out.String(), err)
	}
	if err := runConfig(cli.Options{JSON: true, Rest: []string{"get", "private"}}, &out); err == nil {
		t.Fatal("the words were given")
	}
	if err := runConfig(cli.Options{JSON: true, Rest: []string{"get", "nothing"}}, &out); err == nil {
		t.Fatal("no such part, yet no error")
	}
}
