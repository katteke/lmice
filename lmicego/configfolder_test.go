package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"linuxmice/lmicego/internal/config"
)

// lmice config's header reads the export's own program for its list: the
// settings folder copied (by itself or a folder holding it) and where.
func TestConfigHeaderSaysWhereTheSettingsAreKept(t *testing.T) {
	home := "/home/NAME"
	dir := home + "/.config/linuxmice"
	script := `#!/bin/bash
staging_root=$(mktemp -d)
archive_name="example-critical-${timestamp}.tar.age"
# rsync -a /home/NAME/.config/linuxmice/ "${staging_root}/old/"
if [[ -d /home/NAME/.config/linuxmice ]]; then
  rsync -aH --numeric-ids /home/NAME/.config/linuxmice/ "${staging_root}/linuxmice/config/"
fi
`
	if ok, under := exportCopies(script, dir, home); !ok || under != "linuxmice/config" {
		t.Errorf("own folder: %v %q", ok, under)
	}
	if ok, under := exportCopies(`rsync -a "$HOME/.config/" "$out/home-config/"`, dir, home); !ok || under != "home-config/linuxmice" {
		t.Errorf("a folder holding it: %v %q", ok, under)
	}
	if ok, _ := exportCopies("rsync -a /home/NAME/.local/share/linuxmice/ \"$s/share/\"\n[[ -d /home/NAME/.config/linuxmice ]]", dir, home); ok {
		t.Error("a test of the folder is no copy of it")
	}

	// The unit is found by its program writing the export's pattern.
	units := t.TempDir()
	prog := filepath.Join(units, "export.sh")
	os.WriteFile(prog, []byte(script), 0o755)
	os.WriteFile(filepath.Join(units, "other.service"), []byte("[Service]\nExecStart=/bin/true\n"), 0o644)
	os.WriteFile(filepath.Join(units, "example-export.service"), []byte("[Service]\nType=oneshot\nExecStart=-"+prog+" --nightly\n"), 0o644)
	was := exportUnitDirs
	exportUnitDirs = []string{units}
	t.Cleanup(func() { exportUnitDirs = was })
	v := config.View{File: filepath.Join(t.TempDir(), "lmice.toml"), Parts: []config.Part{{Name: "backups_usb", Values: map[string]any{"from": "/srv/backups/outgoing", "pattern": "example-critical-*.tar.age"}}}}
	f := readConfigFolder(v, home)
	if f.Git || f.Export == nil || f.Export.Program != prog || f.Export.Unit != "example-export.service" {
		t.Fatalf("folder %+v export %+v", f, f.Export)
	}
	// The temporary folder is not /home/NAME/.config/linuxmice: not copied.
	if f.Export.Includes || !strings.Contains(f.Export.Detail, "does NOT include it") {
		t.Errorf("export %+v", f.Export)
	}
	e := readExport(v, dir, home)
	if !e.Includes || e.Under != "linuxmice/config" {
		t.Errorf("export %+v", e)
	}
	var out bytes.Buffer
	writeConfigFolder(&out, configFolder{Path: dir, Export: e})
	want := "settings folder: /home/NAME/.config/linuxmice, not a git repository\nnightly export: includes it under linuxmice/config (read from " + prog + ", run by example-export.service)\n"
	if out.String() != want {
		t.Errorf("text %q, want %q", out.String(), want)
	}
	if e := readExport(config.View{}, dir, home); e.Includes || !strings.Contains(e.Detail, "names none") {
		t.Errorf("no export %+v", e)
	}
}
