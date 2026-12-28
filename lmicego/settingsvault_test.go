package main

import (
	"fmt"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/vault"
)

// [vault]: vault.toml alone and lmice.toml alone, and a change written goes
// into both.
func TestSettingsVault(t *testing.T) {
	settingsBothWays(t, ".config/linuxmice/vault.toml", "vaults = [\"personal\", \"work\"]\nbackup_recipient = \"\"\ngui = \"\"\n\n[agents]\nwork = \"ask\"\n", "[vault]\nvaults = [\"personal\", \"work\"] # two\nbackup_recipient = \"\"\ngui = \"\"\n\n[vault.agents]\nwork = \"ask\"\n", func(home string) any {
		t.Setenv("USERPROFILE", home)
		c, err := vault.ReadConfig()
		if err != nil {
			return err.Error()
		}
		return fmt.Sprint(c, vault.Here())
	})
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	testWrite(t, lmiceTomlOf(home), "[vault]\nvaults = [\"personal\"]\n")
	if err := vault.ConfigUpdate(func(c *vault.Config, _ error) (bool, error) {
		*c = vault.Config{Vaults: []string{"personal", "work"}, Agents: map[string]string{"work": "never"}}
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	c, err := vault.ReadConfig()
	if err != nil || strings.Join(c.Vaults, ",") != "personal,work" || c.Agents["work"] != "never" {
		t.Fatalf("%+v %v", c, err)
	}
	if !strings.Contains(readFile(t, vault.ConfigPath()), "work = \"never\"") {
		t.Fatal("vault.toml not written")
	}
}
