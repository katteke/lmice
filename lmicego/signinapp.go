package main

// `lmice signin app`: a clickable LinuxMice app on a device (ADR 0082).
//
// Clicking it runs `lmice signin --device GUI --notify`: a one-time link to the
// LinuxMice GUI, opened in the device's browser, already signed in. On a
// failure the person sees a message instead of nothing.
//
// - Linux: ~/.local/share/applications/linuxmice.desktop (the app menu),
//   a copy on the desktop when there is one, and the icon in
//   ~/.local/share/icons/hicolor;
// - macOS: ~/Applications/LinuxMice.app (Launchpad, Spotlight, the Dock);
// - WSL: a Start menu and desktop shortcut on the Windows it runs on that
//   starts `wsl.exe -d DISTRO -e lmice signin --notify`.
//
// `--remove` takes them away again; `--on DEVICE` does either on another
// fleet device through its own lmice.

import (
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"linuxmice/lmicego/internal/platform"
)

const (
	signinAppSchema  = "linuxmice.signin-app.v1"
	signinAppComment = "Open the LinuxMice GUI, signed in"
)

//go:embed linuxmice.png
var signinAppPNG []byte

//go:embed linuxmice.svg
var signinAppSVG []byte

// signinAppReport is `lmice signin app -o json`.
type signinAppReport struct {
	SchemaVersion string            `json:"schema_version"`
	Devices       []signinAppDevice `json:"devices"`
}

type signinAppDevice struct {
	Device string `json:"device"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// signinAppTellFunc shows a failure to a person who clicked the app; a
// variable so tests never send real desktop notifications.
var signinAppTellFunc = signinAppTell

func signinAppWSL() bool {
	raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && strings.Contains(strings.ToLower(string(raw)), "microsoft")
}

func signinAppHome() (string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return "", errors.New("HOME is not set")
	}
	return home, nil
}

func signinAppWrite(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

// signinAppThisLmice returns a stable path the launcher can start without PATH:
// ~/.local/bin/lmice (the symlink updates switch) if it exists, else this
// running binary.
func signinAppThisLmice() (string, error) {
	if home := os.Getenv("HOME"); home != "" {
		own := filepath.Join(home, ".local", "bin", "lmice")
		if info, err := os.Stat(own); err == nil && info.Mode().IsRegular() {
			if strings.ContainsAny(own, "\"'\\\n%") {
				return "", fmt.Errorf("lmice is at a path a launcher can't name safely: %s", own)
			}
			return own, nil
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(exe, "\"'\\\n%") {
		return "", fmt.Errorf("lmice is at a path a launcher can't name safely: %s", exe)
	}
	return exe, nil
}

func signinAppDesktopDir(home string) string {
	dir := ""
	if out, err := exec.Command("xdg-user-dir", "DESKTOP").Output(); err == nil {
		candidate := strings.TrimSpace(string(out))
		if candidate != "" && candidate != home {
			dir = candidate
		}
	}
	if dir == "" {
		dir = filepath.Join(home, "Desktop")
	}
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir
	}
	return ""
}

// signinAppPinCinnamon pins (or unpins) the launcher on Cinnamon's taskbar
// (`pinned-apps`), backing up each file it changes once a day. The applet is
// not reloaded live (ADR 0040).
func signinAppPinCinnamon(home string, pin bool) string {
	dir := filepath.Join(home, ".config", "cinnamon", "spices", "grouped-window-list@cinnamon.org")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	changed := 0
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if filepath.Ext(path) != ".json" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		pinned, ok := doc["pinned-apps"].(map[string]any)
		if !ok {
			continue
		}
		list, ok := pinned["value"].([]any)
		if !ok {
			continue
		}
		has := false
		for _, v := range list {
			if s, ok := v.(string); ok && s == "linuxmice.desktop" {
				has = true
				break
			}
		}
		if has == pin {
			continue
		}
		if pin {
			list = append(list, "linuxmice.desktop")
		} else {
			filtered := make([]any, 0, len(list))
			for _, v := range list {
				if s, ok := v.(string); !ok || s != "linuxmice.desktop" {
					filtered = append(filtered, v)
				}
			}
			list = filtered
		}
		pinned["value"] = list
		day := time.Now().Format("2006-01-02")
		backup := path + ".bak-" + day
		if _, err := os.Stat(backup); os.IsNotExist(err) {
			if err := os.WriteFile(backup, raw, 0o644); err != nil {
				continue
			}
		}
		if out, err := json.MarshalIndent(doc, "", "  "); err == nil {
			if os.WriteFile(path, out, 0o644) == nil {
				changed++
			}
		}
	}
	if changed == 0 {
		return ""
	}
	if pin {
		return "pinned it to the taskbar (it shows after you log in again, or right-click its icon while it is open and Pin to panel)"
	}
	return "unpinned it from the taskbar"
}

func signinAppLinux(remove bool, run string) (string, error) {
	home, err := signinAppHome()
	if err != nil {
		return "", err
	}
	menu := filepath.Join(home, ".local", "share", "applications", "linuxmice.desktop")
	png := filepath.Join(home, ".local", "share", "icons", "hicolor", "256x256", "apps", "linuxmice.png")
	svg := filepath.Join(home, ".local", "share", "icons", "hicolor", "scalable", "apps", "linuxmice.svg")
	deskDir := signinAppDesktopDir(home)
	desk := ""
	if deskDir != "" {
		desk = filepath.Join(deskDir, "linuxmice.desktop")
	}
	if remove {
		for _, p := range []string{menu, png, svg, desk} {
			if p != "" {
				_ = os.Remove(p)
			}
		}
		detail := "removed LinuxMice from the app menu and the desktop"
		if pin := signinAppPinCinnamon(home, false); pin != "" {
			detail += "; " + pin
		}
		return detail, nil
	}
	lmice, err := signinAppThisLmice()
	if err != nil {
		return "", err
	}
	entry := fmt.Sprintf(
		"[Desktop Entry]\nType=Application\nName=LinuxMice\nComment=%s\nExec=\"%s\" %s\nIcon=linuxmice\nTerminal=false\nCategories=System;\nStartupNotify=false\nStartupWMClass=%s\n",
		signinAppComment, lmice, run, signinAppClass,
	)
	if err := signinAppWrite(png, signinAppPNG, 0o644); err != nil {
		return "", err
	}
	if err := signinAppWrite(svg, signinAppSVG, 0o644); err != nil {
		return "", err
	}
	if err := signinAppWrite(menu, []byte(entry), 0o755); err != nil {
		return "", err
	}
	detail := "added LinuxMice to the app menu"
	if desk != "" {
		if err := signinAppWrite(desk, []byte(entry), 0o755); err != nil {
			return "", err
		}
		_ = exec.Command("gio", "set", desk, "metadata::trusted", "true").Run()
		detail += " and the desktop"
	}
	_ = exec.Command("update-desktop-database", filepath.Join(home, ".local", "share", "applications")).Run()
	if pin := signinAppPinCinnamon(home, true); pin != "" {
		detail += "; " + pin
	}
	return detail, nil
}

func signinAppMacOS(remove bool, run string) (string, error) {
	home, err := signinAppHome()
	if err != nil {
		return "", err
	}
	app := filepath.Join(home, "Applications", "LinuxMice.app")
	if remove {
		if _, err := os.Stat(app); err == nil {
			if err := os.RemoveAll(app); err != nil {
				return "", err
			}
		}
		return "removed ~/Applications/LinuxMice.app", nil
	}
	lmice, err := signinAppThisLmice()
	if err != nil {
		return "", err
	}
	contents := filepath.Join(app, "Contents")
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>LinuxMice</string>
  <key>CFBundleDisplayName</key><string>LinuxMice</string>
  <key>CFBundleIdentifier</key><string>com.linuxmice.app</string>
  <key>CFBundleExecutable</key><string>LinuxMice</string>
  <key>CFBundleIconFile</key><string>linuxmice</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>%s</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
`, Version)
	launcher := fmt.Sprintf("#!/bin/sh\nexec '%s' %s\n", lmice, run)
	if err := signinAppWrite(filepath.Join(contents, "Info.plist"), []byte(plist), 0o644); err != nil {
		return "", err
	}
	execPath := filepath.Join(contents, "MacOS", "LinuxMice")
	if err := signinAppWrite(execPath, []byte(launcher), 0o755); err != nil {
		return "", err
	}
	png := filepath.Join(contents, "Resources", "linuxmice.png")
	if err := signinAppWrite(png, signinAppPNG, 0o644); err != nil {
		return "", err
	}
	icns := filepath.Join(contents, "Resources", "linuxmice.icns")
	made := exec.Command("sips", "-s", "format", "icns", png, "--out", icns).Run() == nil
	_ = os.Remove(png)
	_ = exec.Command("codesign", "-s", "-", "--force", app).Run()
	_ = exec.Command("touch", app).Run()
	note := ""
	if !made {
		note = ", without its icon (sips failed)"
	}
	return "added ~/Applications/LinuxMice.app (Launchpad, Spotlight; drag it to the Dock to keep it; the first click asks to open Documents, where the fleet file is: allow it)" + note, nil
}

// signinAppICO wraps the PNG in a single-entry ICO (Windows Vista and newer).
func signinAppICO() []byte {
	out := make([]byte, 22+len(signinAppPNG))
	out[2] = 1
	out[4] = 1
	out[10] = 1
	out[12] = 32
	binary.LittleEndian.PutUint32(out[14:18], uint32(len(signinAppPNG)))
	binary.LittleEndian.PutUint32(out[18:22], 22)
	copy(out[22:], signinAppPNG)
	return out
}

func signinAppWindowsPS(script string) (string, error) {
	sh := wslPowerShell("", script, 45)
	// Strip the marker line so only PowerShell's output remains.
	out, err := exec.Command("sh", "-c", sh).Output()
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 0 && lines[0] == "" {
		lines = lines[1:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n")), nil
}

func signinAppWSLWindows(remove bool, run string) (string, error) {
	distro := os.Getenv("WSL_DISTRO_NAME")
	if distro == "" {
		if out, err := exec.Command("wslpath", "-w", "/").Output(); err == nil {
			root := strings.TrimRight(strings.TrimSpace(string(out)), `\`)
			if idx := strings.LastIndexByte(root, '\\'); idx >= 0 {
				distro = root[idx+1:]
			} else {
				distro = root
			}
		}
	}
	validDistro := distro != ""
	for i := 0; i < len(distro) && validDistro; i++ {
		c := distro[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
			validDistro = false
		}
	}
	if !remove && !validDistro {
		return "", errors.New("this WSL does not say its distribution name (WSL_DISTRO_NAME)")
	}
	folder, err := signinAppWindowsPS("[Environment]::GetFolderPath('LocalApplicationData') + '\\LinuxMice'")
	if err != nil || !strings.Contains(folder, `:\`) {
		return "", errors.New("Windows did not answer from this WSL (is interop on?)")
	}
	var script string
	if remove {
		script = fmt.Sprintf(
			"foreach ($p in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop'))) { Remove-Item -LiteralPath (Join-Path $p 'LinuxMice.lnk') -ErrorAction SilentlyContinue }\nRemove-Item -LiteralPath '%s\\linuxmice.ico' -ErrorAction SilentlyContinue\n'ok'",
			folder,
		)
	} else {
		out, err := exec.Command("wslpath", "-u", folder).Output()
		unix := strings.TrimSpace(string(out))
		if err != nil || !strings.HasPrefix(unix, "/") {
			return "", errors.New("wslpath could not name the Windows folder")
		}
		if err := signinAppWrite(filepath.Join(unix, "linuxmice.ico"), signinAppICO(), 0o644); err != nil {
			return "", err
		}
		lmice, err := signinAppThisLmice()
		if err != nil {
			return "", err
		}
		script = fmt.Sprintf(
			"$s = New-Object -ComObject WScript.Shell\nforeach ($p in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop'))) {\n  $l = $s.CreateShortcut((Join-Path $p 'LinuxMice.lnk'))\n  $l.TargetPath = Join-Path $env:WINDIR 'System32\\wsl.exe'\n  $l.Arguments = '-d %s -e %s %s'\n  $l.IconLocation = '%s\\linuxmice.ico'\n  $l.WindowStyle = 7\n  $l.Description = '%s'\n  $l.Save()\n}\n'ok'",
			distro, lmice, run, folder, signinAppComment,
		)
	}
	answer, err := signinAppWindowsPS(script)
	if err != nil || strings.TrimSpace(lastLinesOf(answer, 1)) != "ok" {
		return "", errors.New("Windows did not make the shortcuts")
	}
	if remove {
		return "removed LinuxMice from the Windows Start menu and desktop", nil
	}
	return "added LinuxMice to the Windows Start menu and desktop", nil
}

func signinAppHere(remove bool, gui string) (string, error) {
	window := ""
	if runtime.GOOS == "linux" && !signinAppWSL() {
		window = " --window"
	}
	run := "signin --notify" + window
	if gui != "" {
		run = "signin --device " + gui + " --notify" + window
	}
	switch {
	case runtime.GOOS == "macos", runtime.GOOS == "darwin":
		return signinAppMacOS(remove, run)
	case signinAppWSL():
		return signinAppWSLWindows(remove, run)
	default:
		return signinAppLinux(remove, run)
	}
}

func signinApp(config, gui string, on []string, remove bool) signinAppReport {
	if resolved, err := signinGUIDevice(gui); err == nil {
		valid := true
		for i := 0; i < len(resolved); i++ {
			c := resolved[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
				valid = false
				break
			}
		}
		if valid {
			gui = resolved
		} else {
			gui = ""
		}
	} else {
		gui = ""
	}

	report := signinAppReport{
		SchemaVersion: signinAppSchema,
		Devices:       []signinAppDevice{},
	}
	me := platform.DeviceName("")
	targets := on
	if len(targets) == 0 {
		targets = []string{me}
	}
	for _, dev := range targets {
		if dev == me {
			detail, err := signinAppHere(remove, gui)
			if err != nil {
				report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: false, Detail: err.Error()})
			} else {
				report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: true, Detail: detail})
			}
			continue
		}
		args := []string{"--yes", "--format", "json", "signin", "app"}
		if remove {
			args = append(args, "--remove")
		}
		if gui != "" {
			args = append(args, "--device", gui)
		}
		this, machines, err := loadMachinesFrom(config)
		if err != nil {
			report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: false, Detail: err.Error()})
			continue
		}
		m, err := findMachine(machines, dev)
		if err != nil {
			report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: false, Detail: err.Error()})
			continue
		}
		r := runOn(m, this, []string{"sh", "-s"}, remoteLmice(args), 90*time.Second)
		if r.Err != nil {
			report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: false, Detail: r.Err.Error()})
			continue
		}
		if r.TimedOut {
			report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: false, Detail: "timed out"})
			continue
		}
		detail, aerr := signinAppAnswer(r.Code == 0, r.Stdout+r.Stderr)
		if aerr != nil {
			report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: false, Detail: aerr.Error()})
		} else {
			report.Devices = append(report.Devices, signinAppDevice{Device: dev, OK: true, Detail: detail})
		}
	}
	return report
}

// signinAppAnswer extracts the first device's detail from a remote JSON report,
// or falls back to the last non-empty line.
func signinAppAnswer(ok bool, output string) (string, error) {
	if start := strings.IndexByte(output, '{'); start >= 0 {
		dec := json.NewDecoder(strings.NewReader(output[start:]))
		var report signinAppReport
		if err := dec.Decode(&report); err == nil && len(report.Devices) > 0 && report.Devices[0].Detail != "" {
			d := report.Devices[0]
			if ok && d.OK {
				return d.Detail, nil
			}
			return "", errors.New(d.Detail)
		}
	}
	last := strings.TrimSpace(lastLinesOf(strings.TrimSpace(output), 1))
	if last == "" {
		last = "no answer"
	}
	return "", errors.New(last)
}

func textSigninApp(report signinAppReport) string {
	lines := make([]string, 0, len(report.Devices))
	for _, dev := range report.Devices {
		prefix := ""
		if !dev.OK {
			prefix = "FAILED "
		}
		lines = append(lines, fmt.Sprintf("%s: %s%s", dev.Device, prefix, dev.Detail))
	}
	return strings.Join(lines, "\n")
}

func signinAppTell(message string) {
	var clean strings.Builder
	count := 0
	for _, r := range message {
		if r < 0x20 || r == 0x7f {
			continue
		}
		clean.WriteRune(r)
		count++
		if count >= 400 {
			break
		}
	}
	msg := clean.String()
	switch {
	case runtime.GOOS == "darwin":
		text := strings.NewReplacer(`"`, `'`, `\`, `'`).Replace(msg)
		_ = exec.Command("osascript", "-e", fmt.Sprintf(`display alert "LinuxMice could not sign in" message "%s"`, text)).Run()
	case signinAppWSL():
		text := psQuoted(msg)
		_, _ = signinAppWindowsPS(fmt.Sprintf("Add-Type -AssemblyName PresentationFramework; [void][System.Windows.MessageBox]::Show(%s, 'LinuxMice could not sign in')", text))
	default:
		_ = exec.Command("notify-send", "-a", "LinuxMice", "-i", "linuxmice", "LinuxMice could not sign in", msg).Run()
	}
}
