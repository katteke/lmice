package gui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// isLmiceReaderRefusal reports whether a device detail string reflects a
// read-only lmice-reader endpoint refusing an unsupported command (meaning
// the host answered over SSH, not that it is offline or unreachable).
func isLmiceReaderRefusal(detail string) bool {
	return strings.Contains(detail, "lmice-read: refused:") ||
		strings.Contains(detail, "lmice-read answers only") ||
		strings.Contains(detail, "is read as lmice-reader")
}

// normalizeLinuxMiceView applies backend-level view normalizations for
// lmice-reader rows, local device visibility, asked deduplication, and
// remote-head rescue attribution. Every normalization is idempotent.
func (s *Server) normalizeLinuxMiceView(view LinuxMiceView) LinuxMiceView {
	if len(view.Data) == 0 {
		return view
	}
	switch view.View {
	case "devices":
		return normalizeDevicesView(view, s.localDeviceName(), runtime.GOOS)
	case "asked":
		return normalizeAskedView(view)
	case "events":
		return normalizeEventsView(view)
	case "root":
		return normalizeRootView(view)
	case "rescue":
		return normalizeRescueView(view, s.remoteFleetHead(), runtime.GOOS)
	default:
		return view
	}
}

func normalizeDevicesView(view LinuxMiceView, localDevice, goos string) LinuxMiceView {
	var payload map[string]json.RawMessage
	if json.Unmarshal(view.Data, &payload) != nil {
		return view
	}
	rawDevices, ok := payload["devices"]
	if !ok {
		return view
	}
	var rows []map[string]any
	if json.Unmarshal(rawDevices, &rows) != nil {
		return view
	}
	changed := false
	readerLimited := false
	allHealthyOrLimited := true
	hasLocal := false
	for _, row := range rows {
		id, _ := row["id"].(string)
		if localDevice != "" && strings.EqualFold(id, localDevice) {
			hasLocal = true
		}
		state, _ := row["state"].(string)
		detail, _ := row["detail"].(string)
		if isLmiceReaderRefusal(detail) {
			if state == "unreachable" || state == "offline" || state == "error" || state == "" {
				row["state"] = "limited"
				state = "limited"
				changed = true
			}
			if ro, _ := row["read_only"].(bool); !ro {
				row["read_only"] = true
				changed = true
			}
			readerLimited = true
		}
		switch state {
		case "online", "ok", "locked", "limited":
		default:
			allHealthyOrLimited = false
		}
	}
	if localDevice != "" && !hasLocal && len(rows) > 0 {
		entry := map[string]any{
			"id":     localDevice,
			"state":  "ok",
			"local":  true,
			"os":     goos,
			"target": "this PC (local)",
			"detail": "local device (this machine)",
		}
		if goos == "windows" {
			entry["windows"] = true
		}
		rows = append(rows, entry)
		changed = true
	}
	if readerLimited && allHealthyOrLimited && view.ExitCode != 0 {
		view.ExitCode = 0
	}
	if !changed {
		return view
	}
	updated, err := json.Marshal(rows)
	if err != nil {
		return view
	}
	payload["devices"] = updated
	out, err := json.Marshal(payload)
	if err != nil {
		return view
	}
	view.Data = out
	return view
}

func normalizeAskedView(view LinuxMiceView) LinuxMiceView {
	var payload map[string]json.RawMessage
	if json.Unmarshal(view.Data, &payload) != nil {
		return view
	}
	rawDevices, ok := payload["devices"]
	if !ok {
		return view
	}
	var devices []string
	if json.Unmarshal(rawDevices, &devices) != nil || len(devices) < 2 {
		return view
	}
	seen := make(map[string]bool, len(devices))
	deduped := make([]string, 0, len(devices))
	for _, d := range devices {
		if seen[d] {
			continue
		}
		seen[d] = true
		deduped = append(deduped, d)
	}
	if len(deduped) == len(devices) {
		return view
	}
	updated, err := json.Marshal(deduped)
	if err != nil {
		return view
	}
	payload["devices"] = updated
	out, err := json.Marshal(payload)
	if err != nil {
		return view
	}
	view.Data = out
	return view
}

func normalizeEventsView(view LinuxMiceView) LinuxMiceView {
	var payload map[string]json.RawMessage
	if json.Unmarshal(view.Data, &payload) != nil {
		return view
	}
	rawDevices, ok := payload["devices"]
	if !ok {
		return view
	}
	var rows []map[string]any
	if json.Unmarshal(rawDevices, &rows) != nil {
		return view
	}
	changed := false
	for _, row := range rows {
		detail, _ := row["detail"].(string)
		errText, _ := row["error"].(string)
		if !isLmiceReaderRefusal(detail) && !isLmiceReaderRefusal(errText) {
			continue
		}
		status, _ := row["status"].(string)
		if status == "unreachable" || status == "offline" || status == "" {
			row["status"] = "limited"
			changed = true
		}
		if ro, _ := row["read_only"].(bool); !ro {
			row["read_only"] = true
			changed = true
		}
	}
	if !changed {
		return view
	}
	updated, err := json.Marshal(rows)
	if err != nil {
		return view
	}
	payload["devices"] = updated
	out, err := json.Marshal(payload)
	if err != nil {
		return view
	}
	view.Data = out
	return view
}

func normalizeRootView(view LinuxMiceView) LinuxMiceView {
	var payload map[string]json.RawMessage
	if json.Unmarshal(view.Data, &payload) != nil {
		return view
	}
	rawMachines, ok := payload["machines"]
	if !ok {
		return view
	}
	var rows []map[string]any
	if json.Unmarshal(rawMachines, &rows) != nil {
		return view
	}
	changed := false
	for _, row := range rows {
		detail, _ := row["detail"].(string)
		if !isLmiceReaderRefusal(detail) {
			continue
		}
		state, _ := row["state"].(string)
		if state == "offline" || state == "unreachable" || state == "" {
			row["state"] = "limited"
			changed = true
		}
		if ro, _ := row["read_only"].(bool); !ro {
			row["read_only"] = true
			changed = true
		}
	}
	if !changed {
		return view
	}
	updated, err := json.Marshal(rows)
	if err != nil {
		return view
	}
	payload["machines"] = updated
	out, err := json.Marshal(payload)
	if err != nil {
		return view
	}
	view.Data = out
	return view
}

func normalizeRescueView(view LinuxMiceView, remoteHead, goos string) LinuxMiceView {
	if goos != "windows" {
		return view
	}
	var payload map[string]any
	if json.Unmarshal(view.Data, &payload) != nil {
		return view
	}
	scope, _ := payload["scope"].(string)
	if scope != "local-node" {
		return view
	}
	if host, _ := payload["host"].(string); strings.TrimSpace(host) != "" {
		return view
	}
	raw := string(view.Data)
	looksLinux := strings.Contains(raw, "systemctl") ||
		strings.Contains(raw, "/home/") ||
		strings.Contains(raw, "/etc/") ||
		strings.Contains(raw, ".service")
	if !looksLinux && remoteHead == "" {
		return view
	}
	payload["host"] = firstNonEmpty(remoteHead, "remote fleet head")
	out, err := json.Marshal(payload)
	if err != nil {
		return view
	}
	view.Data = out
	return view
}

// remoteFleetHead inspects the already-cached devices view (never blocking
// on lmice) and returns the id of a remote head device that reports itself as
// localhost / "this device" when that id differs from this local machine.
func (s *Server) remoteFleetHead() string {
	args, ok := linuxmiceViews["devices"]
	if !ok {
		return ""
	}
	view, _, ok := s.linuxmice.getAny(strings.Join(args, "\x00"))
	if !ok || len(view.Data) == 0 {
		return ""
	}
	var payload struct {
		Devices []struct {
			ID     string `json:"id"`
			Target string `json:"target"`
			Detail string `json:"detail"`
			Local  bool   `json:"local"`
		} `json:"devices"`
	}
	if json.Unmarshal(view.Data, &payload) != nil {
		return ""
	}
	local := s.localDeviceName()
	for _, d := range payload.Devices {
		if d.Local || d.ID == "" || strings.EqualFold(d.ID, local) {
			continue
		}
		if strings.Contains(d.Target, "@localhost") || strings.Contains(d.Detail, "this device") {
			return d.ID
		}
	}
	return ""
}

// isRemoteFleetDevice reports whether device appears in the cached fleet
// status as a non-injected fleet entry.
func (s *Server) isRemoteFleetDevice(device string) bool {
	args, ok := linuxmiceViews["devices"]
	if !ok {
		return false
	}
	view, _, ok := s.linuxmice.getAny(strings.Join(args, "\x00"))
	if !ok || len(view.Data) == 0 {
		return false
	}
	var payload struct {
		Devices []struct {
			ID    string `json:"id"`
			Local bool   `json:"local"`
		} `json:"devices"`
	}
	if json.Unmarshal(view.Data, &payload) != nil {
		return false
	}
	for _, d := range payload.Devices {
		if !d.Local && strings.EqualFold(d.ID, device) {
			return true
		}
	}
	return false
}

type localFileEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Folder   bool   `json:"folder"`
	Bytes    int64  `json:"bytes"`
	Modified int64  `json:"modified"`
}

// listLocalFilesAt reads a directory strictly within homeDir (with symlink
// and path-traversal checks) and returns a LinuxMiceView matching lmice files.
func listLocalFilesAt(device, reqPath, homeDir string) LinuxMiceView {
	start := time.Now()
	view := LinuxMiceView{
		View:        "files",
		Available:   true,
		Command:     "lmice files --device " + device + " " + reqPath + " --format json",
		GeneratedAt: start.UTC().Format(time.RFC3339),
	}
	homeClean := filepath.Clean(homeDir)
	if homeClean == "" || homeClean == "." || !filepath.IsAbs(homeClean) {
		view.ExitCode = 1
		view.Error = "home directory is not available"
		return view
	}
	homeReal, err := filepath.EvalSymlinks(homeClean)
	if err != nil {
		homeReal = homeClean
	}
	var target string
	switch {
	case reqPath == "~":
		target = homeClean
	case strings.HasPrefix(reqPath, "~/"):
		sub := strings.TrimPrefix(reqPath, "~/")
		target = filepath.Join(homeClean, filepath.FromSlash(sub))
	default:
		target = filepath.Clean(filepath.FromSlash(reqPath))
	}
	targetClean := filepath.Clean(target)
	if !pathWithin(homeClean, targetClean) {
		view.ExitCode = 1
		view.Error = "path is outside the home folder"
		return view
	}
	targetReal, err := filepath.EvalSymlinks(targetClean)
	if err != nil {
		view.ExitCode = 1
		if os.IsNotExist(err) {
			view.Error = "no such folder: " + reqPath
		} else {
			view.Error = "cannot resolve path within home folder"
		}
		return view
	}
	if !pathWithin(homeReal, targetReal) {
		view.ExitCode = 1
		view.Error = "path is outside the home folder"
		return view
	}
	targetClean = targetReal
	dirEntries, err := os.ReadDir(targetClean)
	view.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		view.ExitCode = 1
		if os.IsNotExist(err) {
			view.Error = "no such folder: " + reqPath
		} else {
			view.Error = err.Error()
		}
		return view
	}
	rel, err := filepath.Rel(homeReal, targetClean)
	if err != nil {
		rel, _ = filepath.Rel(homeClean, targetClean)
	}
	displayPath := "~"
	parentPath := ""
	if rel != "." && rel != "" {
		slashRel := filepath.ToSlash(rel)
		displayPath = "~/" + slashRel
		if idx := strings.LastIndex(slashRel, "/"); idx >= 0 {
			parentPath = "~/" + slashRel[:idx]
		} else {
			parentPath = "~"
		}
	}
	entries := make([]localFileEntry, 0, len(dirEntries))
	for _, entry := range dirEntries {
		info, infoErr := entry.Info()
		var size, mod int64
		if infoErr == nil {
			if !entry.IsDir() {
				size = info.Size()
			}
			mod = info.ModTime().Unix()
		}
		entries = append(entries, localFileEntry{
			Name:     entry.Name(),
			Path:     displayPath + "/" + entry.Name(),
			Folder:   entry.IsDir(),
			Bytes:    size,
			Modified: mod,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Folder != entries[j].Folder {
			return entries[i].Folder
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	raw, err := json.Marshal(map[string]any{
		"schema_version": "linuxmice.files.v1",
		"device":         device,
		"path":           displayPath,
		"parent":         parentPath,
		"entries":        entries,
	})
	if err != nil {
		view.ExitCode = 1
		view.Error = err.Error()
		return view
	}
	view.Data = raw
	return view
}

func pathWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
