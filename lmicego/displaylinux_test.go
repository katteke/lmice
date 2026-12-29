package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"os/exec"
	"strings"
	"testing"
)

func TestDisplayEDIDValidAndDescribesSize(t *testing.T) {
	for _, timing := range displayLinuxTimings {
		e := displayEDID(timing)
		wantHeader := []byte{0, 255, 255, 255, 255, 255, 255, 0}
		if !bytes.Equal(e[:8], wantHeader) {
			t.Fatalf("%dx%d header mismatch", timing.width, timing.height)
		}
		var sum byte
		for _, b := range e {
			sum += b
		}
		if sum != 0 {
			t.Fatalf("%dx%d checksum %d != 0", timing.width, timing.height, sum)
		}
		width := uint16(e[56]) | (uint16(e[58]>>4) << 8)
		height := uint16(e[59]) | (uint16(e[61]>>4) << 8)
		if width != timing.width || height != timing.height {
			t.Fatalf("got %dx%d, want %dx%d", width, height, timing.width, timing.height)
		}
		clock := uint32(binary.LittleEndian.Uint16(e[54:56])) * 10
		total := uint32(timing.width+timing.hBlank) * uint32(timing.height+timing.vBlank)
		refresh := clock * 1000 / total
		diff := int(refresh) - int(timing.refresh)
		if diff < -1 || diff > 1 {
			t.Fatalf("%dx%d refresh %d, want %d", timing.width, timing.height, refresh, timing.refresh)
		}
	}
	e := displayEDID(displayLinuxTimings[1])
	if string(e[95:105]) != "LinuxMice\n" {
		t.Fatalf("name = %q", string(e[95:105]))
	}
	if base64.StdEncoding.EncodeToString([]byte("Man")) != "TWFu" {
		t.Fatal("base64 mismatch")
	}
}

func TestDisplayStatusMarksVirtualConnector(t *testing.T) {
	report := parseDisplayLinux("homeserver",
		"connector=DP-2|connected|enabled\nconnector=HDMI-A-1|connected|enabled\nconf_connector=HDMI-A-1\nconf_size=1920x1080\nat_boot=1\nsupported=1\n")
	if !report.Connectors[1].VirtualScreen || report.Connectors[0].VirtualScreen {
		t.Fatalf("virtual flags: %+v", report.Connectors)
	}
	if !strings.Contains(report.Detail, "HDMI-A-1") {
		t.Fatalf("detail: %s", report.Detail)
	}
	if displayValidConnector("HDMI-A-1; rm") || !displayValidConnector("HDMI-A-1") {
		t.Fatal("connector validation failed")
	}
}

func TestDisplayPortNamedAsKernelConnector(t *testing.T) {
	connectors := parseDisplayLinux("box",
		"connector=HDMI-A-1|connected|enabled\nconnector=HDMI-A-3|connected|enabled\nconnector=DP-1|disconnected|disabled\nconnector=DVI-I-1|disconnected|disabled\nconnector=DVI-D-1|disconnected|disabled\n").Connectors
	cases := [][2]string{
		{"HDMI-3", "HDMI-A-3"},
		{"HDMI3", "HDMI-A-3"},
		{"HDMI-A-3", "HDMI-A-3"},
		{"DP-1", "DP-1"},
		{"DVI-1", "DVI-1"},
		{"DVI-I-1-1", "DVI-I-1-1"},
	}
	for _, c := range cases {
		if got := displayKernelName(c[0], connectors); got != c[1] {
			t.Errorf("%s: got %s, want %s", c[0], got, c[1])
		}
	}
	base := "connector=HDMI-A-1|connected|enabled\nconnector=HDMI-A-3|connected|enabled\nconf_connector=HDMI-A-1\nconf_size=1920x1080\nat_boot=1\n"
	mirrored := parseDisplayLinux("box", base+"layout=mirrors|HDMI-3\n")
	if !strings.HasSuffix(mirrored.Detail, "mirroring HDMI-A-3") {
		t.Fatalf("detail: %s", mirrored.Detail)
	}
}

func TestDisplayStatusLayoutAndWayland(t *testing.T) {
	base := "connector=HDMI-A-1|connected|enabled\nconnector=HDMI-A-3|connected|enabled\nconf_connector=HDMI-A-1\nconf_size=1920x1080\nat_boot=1\n"
	lost := parseDisplayLinux("sparebox", base+"layout=extends|HDMI-3\n")
	if lost.ExtendsNextTo == nil || *lost.ExtendsNextTo != "HDMI-A-3" {
		t.Fatalf("extends: %v", lost.ExtendsNextTo)
	}
	if !strings.Contains(lost.Detail, "windows get lost") || !strings.Contains(lost.Detail, "--device sparebox") {
		t.Fatalf("detail: %s", lost.Detail)
	}
	aside := parseDisplayLinux("sparebox", base+"layout=aside|DVI-I-1-1\n")
	if aside.AsideFor == nil || *aside.AsideFor != "DVI-I-1-1" || !strings.HasSuffix(aside.Detail, "out of the desktop while DVI-I-1-1 is connected") {
		t.Fatalf("aside: %+v", aside)
	}
	wayland := parseDisplayLinux("laptop",
		"connector=HDMI-A-1|connected|enabled\nconf_connector=HDMI-A-1\nconf_size=1920x1080\nat_boot=1\ndesktop=wayland\n")
	if !strings.Contains(wayland.Detail, "neither X11 nor Hyprland") {
		t.Fatalf("wayland detail: %s", wayland.Detail)
	}
}

func TestDisplayLinuxArgs(t *testing.T) {
	cases := []struct {
		rest                    []string
		action, connector, size string
		bad                     bool
	}{
		{nil, "status", "", "1920x1080", false},
		{[]string{"virtual", "on"}, "on", "", "1920x1080", false},
		{[]string{"virtual", "on", "--connector", "HDMI-A-2", "--size", "2560x1440"}, "on", "HDMI-A-2", "2560x1440", false},
		{[]string{"virtual", "on", "--connector=DP-1", "--size=3840x2160"}, "on", "DP-1", "3840x2160", false},
		{[]string{"virtual", "off"}, "off", "", "1920x1080", false},
		{[]string{"virtual", "on", "--size", "1600x900"}, "", "", "", true},
		{[]string{"virtual", "maybe"}, "", "", "", true},
		{[]string{"virtual"}, "", "", "", true},
		{[]string{"virtual", "on", "--bogus"}, "", "", "", true},
	}
	for _, c := range cases {
		a, conn, sz, err := displayLinuxArgs(c.rest)
		if c.bad {
			if err == nil {
				t.Errorf("%q: expected error", c.rest)
			}
			continue
		}
		if err != nil || a != c.action || conn != c.connector || sz != c.size {
			t.Errorf("%q: got (%q,%q,%q,%v), want (%q,%q,%q)", c.rest, a, conn, sz, err, c.action, c.connector, c.size)
		}
	}
}

func displayHyprSample(virtualDisabled, dock bool) string {
	id := "1"
	dis := "false"
	if virtualDisabled {
		id = "-1"
		dis = "true"
	}
	out := "Monitor eDP-1 (ID 0):\n\t1920x1200@60.00100 at 0x0\n\tdescription: BOE NE160WUM-NX2\n\tmake: BOE\n\tmodel: NE160WUM-NX2\n\tserial: \n\tactive workspace: 1 (1)\n\tscale: 1.25\n\tfocused: yes\n\tdisabled: false\n\tmirrorOf: none\n\n"
	out += "Monitor HDMI-A-1 (ID " + id + "):\n\t1920x1080@60.00000 at 1536x0\n\tdescription: LMC LinuxMice\n\tmake: LMC\n\tmodel: LinuxMice\n\tserial: \n\tscale: 1.00\n\tfocused: no\n\tdisabled: " + dis + "\n\tmirrorOf: none\n\n"
	if dock {
		out += "Monitor DP-3 (ID 2):\n\t2560x1440@59.95100 at 3456x0\n\tdescription: Dell Inc. DELL U2719D\n\tmake: Dell Inc.\n\tmodel: DELL U2719D\n\tdisabled: false\n\tmirrorOf: none\n\n"
	}
	return out
}

func displayWithFakeHyprctl(t *testing.T, sample, body string, args ...string) (string, string) {
	t.Helper()
	script := "hyprctl() {\n  case \"$1\" in\n    monitors) printf '%s' \"$LMICE_SAMPLE\" ;;\n    keyword) echo \"keyword $2 $3\" >&2 ;;\n  esac\n}\n" +
		displayXRandrFunctions + displayHyprFunctions + body
	cmd := exec.Command("sh", append([]string{"-c", script, "sh"}, args...)...)
	cmd.Env = []string{"LMICE_SAMPLE=" + sample, "HYPRLAND_INSTANCE_SIGNATURE=test", "PATH=/usr/bin:/bin"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("sh failed: %v (stderr: %s)", err, stderr.String())
	}
	return stdout.String(), stderr.String()
}

func TestDisplayOnScriptAndShellFunctions(t *testing.T) {
	edid := displayEDID(displayLinuxTimings[1])
	script := displayOnScript("HDMI-A-1", "1920x1080", edid[:])
	for _, want := range []string{
		"lmice_virt()", "--output $virt --off",
		"udevadm monitor --udev --subsystem-match=drm",
		"lmice_ghosts()", "$(lmice_ghosts)",
		"virtual-display-mirror.sh follow",
		"/etc/xdg/autostart/lmice-virtual-display.desktop",
		"lmice_hadapt()",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("on script missing %q", want)
		}
	}
	if strings.Contains(script, "%!") {
		t.Fatalf("format error in on script")
	}
	needsPOSIXShell(t)
	for _, s := range []string{
		script,
		displayStatusProbe + displayXRandrFunctions + displayHyprFunctions + displayLayoutProbe,
		displayXRandrFunctions + displayHyprFunctions + displayMirrorScript,
		displayOffScript,
	} {
		cmd := exec.Command("sh", "-n", "-c", s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed: %v\n%s", err, out)
		}
	}
	out, _ := displayWithFakeHyprctl(t, displayHyprSample(true, true), "lmice_hmon")
	if out != "eDP-1|0|no|none\nHDMI-A-1|1|yes|none\nDP-3|0|no|none\n" {
		t.Fatalf("hmon = %q", out)
	}
	out, _ = displayWithFakeHyprctl(t, displayHyprSample(false, false), `lmice_hpick "$(lmice_hmon)"; echo "$virt $vdis $vmir $real"`)
	if out != "HDMI-A-1 no none eDP-1\n" {
		t.Fatalf("hpick = %q", out)
	}
	_, errOut := displayWithFakeHyprctl(t, displayHyprSample(false, true), displayMirrorScript, "now")
	if errOut != "keyword monitor HDMI-A-1,disable\n" {
		t.Fatalf("disable = %q", errOut)
	}
	_, errOut = displayWithFakeHyprctl(t, displayHyprSample(true, true), displayMirrorScript, "now")
	if errOut != "" {
		t.Fatalf("already disabled = %q", errOut)
	}
	alone := "Monitor HDMI-A-1 (ID -1):\n\tdescription: LMC LinuxMice\n\tmodel: LinuxMice\n\tdisabled: true\n\tmirrorOf: none\n"
	_, errOut = displayWithFakeHyprctl(t, alone, displayMirrorScript, "now")
	if errOut != "keyword monitor HDMI-A-1,preferred,auto,1\n" {
		t.Fatalf("enable = %q", errOut)
	}
	out, _ = displayWithFakeHyprctl(t, displayHyprSample(true, false), displayLayoutProbe)
	if out != "desktop=hyprland\nlayout=aside|eDP-1\n" {
		t.Fatalf("aside layout = %q", out)
	}
	out, _ = displayWithFakeHyprctl(t, displayHyprSample(false, false), displayLayoutProbe)
	if out != "desktop=hyprland\nlayout=extends|eDP-1\n" {
		t.Fatalf("extends layout = %q", out)
	}
}
