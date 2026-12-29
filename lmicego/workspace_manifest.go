package main

// Workspace continuity manifest, validation, identity, endpoint loading,
// workstation profile parsing, rebuildable-junk classification (files.junk),
// Git repository facts (git.checkouts.facts), and ancestry relation
// (git.relate). Read-only.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	wsManifestSchema         = "linuxmice.workspace.manifest.v1"
	wsStateDirEnv            = "LINUXMICE_CONTINUITY_STATE_DIR"
	wsLocalDeviceEnv         = "LINUXMICE_DEVICE_ID"
	wsWorkstationProfileEnv  = "LINUXMICE_WORKSTATION_PROFILE"
	wsDefaultRepositoryRoot  = "~/Documents/github"
	wsMaxRoots               = 32
	wsMaxEntries             = 150_000
	wsMaxFastEntries         = 2_000_000
	wsMaxFastManifestOutput  = 768 * 1024 * 1024
	wsFastRemoteTimeout      = 1800 * time.Second
	wsMaxRepositoryFacts     = 64
	wsMaxDirtyFingerprints   = 4096
	wsMaxWarnings            = 200
	wsFastManifestCapability = "workspace.manifest.fast"
	wsRetireFactsCapability  = "workspace.retire-facts"
	wsMaxPackages            = 4096
	wsMaxManifestOutput      = 8 * 1024 * 1024
	wsMaxCommandOutput       = 1024 * 1024
	wsCommandTimeout         = 30 * time.Second
	wsRemoteCommandTimeout   = 300 * time.Second
	wsPartialDir             = ".linuxmice-partial"
	wsJunkCapability         = "files.junk"
	wsJunkOutputLimit        = 64 * 1024 * 1024
	wsJunkTimeout            = 600 * time.Second
	wsGitFactsCapability     = "git.checkouts.facts"
	wsGitOffPrefix           = "git management is off: "
	wsGitFactsBatch          = 256
	wsGitFactsOutputLimit    = 256 * 1024 * 1024
	wsGitFactsTimeout        = 1800 * time.Second
	wsRelateCapability       = "git.relate"
	wsRelateTimeout          = 300 * time.Second
)

// wsTransferExcludes are folders left out by name where the files.junk
// integration did not judge the root.
var wsTransferExcludes = []string{
	".git",
	".cache",
	".dart_tool",
	".gradle",
	".venv",
	"__pycache__",
	"build",
	"dist",
	"node_modules",
	wsPartialDir,
	"target",
	"vendor",
}

// ContinuityRoot is one declared root in a WorkspaceManifest.
type ContinuityRoot struct {
	ID           string `json:"id"`
	Path         string `json:"path"`
	RelativeHome string `json:"relative_home"`
	Kind         string `json:"kind"`
	Present      bool   `json:"present"`
}

// ManifestEntry is one file, directory, symlink or special entry in a WorkspaceManifest.
type ManifestEntry struct {
	RootID                string  `json:"root_id"`
	Path                  string  `json:"path"`
	Kind                  string  `json:"kind"`
	Size                  uint64  `json:"size"`
	Digest                *string `json:"digest"`
	ModifiedAtUnixSeconds *uint64 `json:"modified_at_unix_seconds"`
	Mode                  *uint32 `json:"mode"`
}

// GitRepository is one repository record in a WorkspaceManifest.
type GitRepository struct {
	RootID            string   `json:"root_id"`
	Path              string   `json:"path"`
	Head              *string  `json:"head"`
	Branch            *string  `json:"branch"`
	Dirty             bool     `json:"dirty"`
	ChangedEntries    uint64   `json:"changed_entries"`
	UntrackedEntries  uint64   `json:"untracked_entries"`
	Ahead             uint64   `json:"ahead"`
	Behind            uint64   `json:"behind"`
	Upstream          *string  `json:"upstream"`
	Remote            *string  `json:"remote"`
	Error             *string  `json:"error"`
	StashEntries      uint64   `json:"stash_entries,omitempty"`
	LocalOnlyCommits  uint64   `json:"local_only_commits,omitempty"`
	LocalOnlyTips     []string `json:"local_only_tips,omitempty"`
	IgnoredState      []string `json:"ignored_state,omitempty"`
	DirtyFingerprints []string `json:"dirty_fingerprints,omitempty"`
	StashCommits      []string `json:"stash_commits,omitempty"`
	DirtyTree         *string  `json:"dirty_tree,omitempty"`
	CarryTrees        []string `json:"carry_trees,omitempty"`
}

// WorkspaceManifest is the continuity manifest for one endpoint.
type WorkspaceManifest struct {
	SchemaVersion         string           `json:"schema_version"`
	Device                string           `json:"device"`
	ObservedAtUnixSeconds uint64           `json:"observed_at_unix_seconds"`
	Home                  string           `json:"home"`
	Capabilities          []string         `json:"capabilities"`
	Roots                 []ContinuityRoot `json:"roots"`
	Entries               []ManifestEntry  `json:"entries"`
	EntryCount            uint64           `json:"entry_count"`
	FileCount             uint64           `json:"file_count"`
	DirectoryCount        uint64           `json:"directory_count"`
	ByteCount             uint64           `json:"byte_count"`
	Repositories          []GitRepository  `json:"repositories"`
	RepositoryCount       uint64           `json:"repository_count"`
	PackageManager        *string          `json:"package_manager"`
	InstalledPackages     []string         `json:"installed_packages"`
	InstalledPackageCount uint64           `json:"installed_package_count"`
	DeclaredPackages      []string         `json:"declared_packages"`
	DeclaredPackageCount  uint64           `json:"declared_package_count"`
	Warnings              []string         `json:"warnings"`
	Complete              bool             `json:"complete"`
}

// wsNowFunc returns current Unix timestamp seconds; replaceable in tests.
var wsNowFunc = func() uint64 {
	return uint64(time.Now().Unix())
}

func wsObservedAtUnixSeconds() uint64 {
	return wsNowFunc()
}

// wsEndpointCapable is true when an endpoint's manifest capabilities cover
// everything workspace retire, carry and sync rely on.
func wsEndpointCapable(capabilities []string) bool {
	return slices.Contains(capabilities, wsRetireFactsCapability) &&
		slices.Contains(capabilities, wsFastManifestCapability)
}

func wsManifestEntryLimit(m *WorkspaceManifest) int {
	if slices.Contains(m.Capabilities, wsFastManifestCapability) {
		return wsMaxFastEntries
	}
	return wsMaxEntries
}

func wsValidateDeviceName(value string) error {
	if len(value) == 0 || len(value) > 128 {
		return fmt.Errorf("invalid continuity device name: %q", value)
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
		if !ok {
			return fmt.Errorf("invalid continuity device name: %q", value)
		}
	}
	return nil
}

func wsIsObjectID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return false
		}
	}
	return true
}

func wsHasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func wsValidateRelativePath(value, label string) error {
	if value == "" || strings.HasPrefix(value, "/") || wsHasControl(value) {
		return fmt.Errorf("invalid %s path", label)
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid %s path", label)
		}
	}
	return nil
}

func wsValidateDigest(value string) error {
	if meta, ok := strings.CutPrefix(value, "meta:"); ok {
		parts := strings.Split(meta, ":")
		if len(parts) != 2 {
			return errors.New("invalid continuity metadata digest")
		}
		if _, err := strconv.ParseUint(parts[0], 10, 64); err != nil {
			return errors.New("invalid continuity metadata digest")
		}
		if _, err := strconv.ParseUint(parts[1], 10, 64); err != nil {
			return errors.New("invalid continuity metadata digest")
		}
		return nil
	}
	if len(value) != 71 || !strings.HasPrefix(value, "sha256:") {
		return errors.New("invalid continuity digest")
	}
	for i := 7; i < len(value); i++ {
		b := value[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return errors.New("invalid continuity digest")
		}
	}
	return nil
}

func wsValidPackageName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '+' || b == ':' || b == '-'
		if !ok {
			return false
		}
	}
	return true
}

func wsSanitizeRemote(remote string) (string, bool) {
	if remote == "" || len(remote) > 2048 {
		return "", false
	}
	for _, r := range remote {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", false
		}
	}
	if scheme, rest, ok := strings.Cut(remote, "://"); ok && scheme != "" {
		schemeOK := true
		for i := 0; i < len(scheme); i++ {
			b := scheme[i]
			if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '+' || b == '.' || b == '-') {
				schemeOK = false
				break
			}
		}
		if schemeOK {
			end := strings.IndexAny(rest, "/?#")
			if end < 0 {
				end = len(rest)
			}
			authority, path := rest[:end], rest[end:]
			host := authority
			if at := strings.LastIndexByte(authority, '@'); at >= 0 {
				host = authority[at+1:]
			}
			return fmt.Sprintf("%s://%s%s", scheme, host, path), true
		}
	}
	if user, _, ok := strings.Cut(remote, "@"); ok {
		if user == "" || strings.Contains(user, ":") {
			return "", false
		}
	}
	return remote, true
}

func wsValidateRepository(r *GitRepository) error {
	if r.Path != "" {
		if err := wsValidateRelativePath(r.Path, "Git repository"); err != nil {
			return err
		}
	}
	if r.Head != nil && !wsIsObjectID(*r.Head) {
		return errors.New("Git repository head is not a commit id")
	}
	if r.Remote != nil {
		clean, ok := wsSanitizeRemote(*r.Remote)
		if !ok || clean != *r.Remote {
			return errors.New("Git repository remote contains credentials or unsafe characters")
		}
	}
	if len(r.LocalOnlyTips) > wsMaxRepositoryFacts {
		return errors.New("Git repository local-only tips are not commit ids")
	}
	for _, tip := range r.LocalOnlyTips {
		if !wsIsObjectID(tip) {
			return errors.New("Git repository local-only tips are not commit ids")
		}
	}
	if len(r.CarryTrees) > wsMaxRepositoryFacts {
		return errors.New("Git repository tree ids are not object ids")
	}
	for _, tree := range r.CarryTrees {
		if !wsIsObjectID(tree) {
			return errors.New("Git repository tree ids are not object ids")
		}
	}
	if r.DirtyTree != nil && !wsIsObjectID(*r.DirtyTree) {
		return errors.New("Git repository tree ids are not object ids")
	}
	if len(r.StashCommits) > wsMaxRepositoryFacts {
		return errors.New("Git repository stash entries are not commit ids")
	}
	for _, commit := range r.StashCommits {
		if !wsIsObjectID(commit) {
			return errors.New("Git repository stash entries are not commit ids")
		}
	}
	if r.DirtyFingerprints != nil {
		if len(r.DirtyFingerprints) > wsMaxDirtyFingerprints {
			return errors.New("Git repository dirty fingerprints exceed their safety limit")
		}
		for _, fp := range r.DirtyFingerprints {
			digest, path, ok := strings.Cut(fp, " ")
			if !ok {
				return errors.New("Git repository dirty fingerprint is malformed")
			}
			if digest != "dir" && !strings.HasPrefix(digest, "link:") {
				if err := wsValidateDigest(digest); err != nil {
					return err
				}
			}
			if err := wsValidateRelativePath(strings.TrimRight(path, "/"), "dirty Git path"); err != nil {
				return err
			}
		}
	}
	if len(r.IgnoredState) > wsMaxRepositoryFacts {
		return errors.New("Git repository ignored-state list exceeds its safety limit")
	}
	for _, path := range r.IgnoredState {
		if err := wsValidateRelativePath(path, "ignored Git state"); err != nil {
			return err
		}
	}
	return nil
}

func wsIsAbs(p string) bool {
	return strings.HasPrefix(p, "/") || filepath.IsAbs(p)
}

func wsValidateManifest(m *WorkspaceManifest) error {
	if m.SchemaVersion != wsManifestSchema {
		return fmt.Errorf("unsupported continuity manifest schema %s", m.SchemaVersion)
	}
	if err := wsValidateDeviceName(m.Device); err != nil {
		return err
	}
	if !wsIsAbs(m.Home) {
		return errors.New("continuity manifest home must be absolute")
	}
	if len(m.Roots) > wsMaxRoots {
		return errors.New("continuity manifest contains an invalid root count")
	}
	maxEntries := wsManifestEntryLimit(m)
	if len(m.Entries) > maxEntries ||
		m.EntryCount > uint64(maxEntries) ||
		m.FileCount > uint64(maxEntries) ||
		m.DirectoryCount > uint64(maxEntries) {
		return errors.New("continuity manifest exceeds the entry safety limit")
	}
	if len(m.DeclaredPackages) > wsMaxPackages ||
		len(m.InstalledPackages) > wsMaxPackages ||
		m.RepositoryCount > uint64(maxEntries) ||
		m.InstalledPackageCount > wsMaxPackages ||
		m.DeclaredPackageCount > wsMaxPackages {
		return errors.New("continuity manifest exceeds the package safety limit")
	}
	if len(m.Capabilities) > 64 || len(m.Warnings) > wsMaxWarnings+56 {
		return errors.New("continuity manifest contains too much metadata")
	}
	for _, v := range append(slices.Clone(m.Capabilities), m.Warnings...) {
		if v == "" || len(v) > 1024 || wsHasControl(v) {
			return errors.New("continuity manifest contains invalid metadata")
		}
	}
	rootIDs := map[string]bool{}
	for _, root := range m.Roots {
		if err := wsValidateRelativePath(root.RelativeHome, "continuity root"); err != nil {
			return err
		}
		if root.Kind != "workspace" && root.Kind != "data" {
			return fmt.Errorf("unsupported continuity root kind: %s", root.Kind)
		}
		expectedID := root.Kind + ":" + root.RelativeHome
		if root.ID != expectedID || rootIDs[root.ID] {
			return errors.New("continuity root id does not match its declared path")
		}
		rootIDs[root.ID] = true
		if filepath.Clean(root.Path) != filepath.Clean(filepath.Join(m.Home, root.RelativeHome)) {
			return errors.New("continuity root path is not endpoint-local to its home")
		}
	}
	for _, entry := range m.Entries {
		if !rootIDs[entry.RootID] {
			return errors.New("continuity entry refers to an unknown root")
		}
		if err := wsValidateRelativePath(entry.Path, "continuity entry"); err != nil {
			return err
		}
		if entry.Kind != "file" && entry.Kind != "directory" && entry.Kind != "symlink" && entry.Kind != "special" {
			return fmt.Errorf("unsupported continuity entry kind: %s", entry.Kind)
		}
		if entry.Digest != nil {
			if err := wsValidateDigest(*entry.Digest); err != nil {
				return err
			}
		}
	}
	for i := range m.Repositories {
		if !rootIDs[m.Repositories[i].RootID] {
			return errors.New("Git repository refers to an unknown continuity root")
		}
		if err := wsValidateRepository(&m.Repositories[i]); err != nil {
			return err
		}
	}
	for _, pkg := range append(slices.Clone(m.DeclaredPackages), m.InstalledPackages...) {
		if !wsValidPackageName(pkg) {
			return errors.New("continuity manifest contains an invalid package name")
		}
	}
	return nil
}

// --- Identity & Path Helpers ---

func wsNormalizeRemote(remote string) string {
	withoutScheme := remote
	if _, rest, ok := strings.Cut(remote, "://"); ok {
		withoutScheme = rest
	}
	withoutUser := withoutScheme
	if _, rest, ok := strings.Cut(withoutScheme, "@"); ok {
		withoutUser = rest
	}
	trimmed := strings.TrimRight(withoutUser, "/")
	trimmed = strings.TrimSuffix(trimmed, ".git")
	path := trimmed
	if idx := strings.IndexAny(trimmed, ":/"); idx >= 0 {
		path = trimmed[idx+1:]
	}
	path = strings.TrimLeftFunc(path, func(r rune) bool {
		return (r >= '0' && r <= '9') || r == '/'
	})
	return strings.ToLower(path)
}

func wsRemoteIdentity(remote string) (string, bool) {
	if remote == "" {
		return "", false
	}
	if strings.HasPrefix(remote, "/") || strings.HasPrefix(remote, ".") || strings.HasPrefix(remote, "~") || strings.HasPrefix(remote, "file:") {
		return "", false
	}
	id := wsNormalizeRemote(remote)
	return id, id != ""
}

func wsHomeRelative(p, home string) (string, bool) {
	var rel string
	if after, ok := strings.CutPrefix(p, "~/"); ok {
		rel = after
	} else if home != "" && wsIsAbs(p) {
		cleanHome := filepath.Clean(home)
		cleanP := filepath.Clean(p)
		prefix := cleanHome + string(os.PathSeparator)
		if !strings.HasPrefix(cleanP, prefix) {
			return "", false
		}
		rel = filepath.ToSlash(strings.TrimPrefix(cleanP, prefix))
	} else {
		return "", false
	}
	rel = strings.TrimRight(rel, "/")
	if rel == "" {
		return "", false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." {
			return "", false
		}
	}
	return rel, true
}

func wsHomeRelativePath(m *WorkspaceManifest, rootID, p string) string {
	rootRel := ""
	for _, root := range m.Roots {
		if root.ID == rootID {
			rootRel = root.RelativeHome
			break
		}
	}
	switch {
	case rootRel == "":
		return p
	case p == "":
		return rootRel
	default:
		return rootRel + "/" + p
	}
}

func wsHomeRelativeRepo(m *WorkspaceManifest, r *GitRepository) string {
	return wsHomeRelativePath(m, r.RootID, r.Path)
}

func wsRepoDirectory(m *WorkspaceManifest, r *GitRepository) string {
	rootPath := m.Home
	for _, root := range m.Roots {
		if root.ID == r.RootID {
			rootPath = root.Path
			break
		}
	}
	if r.Path == "" {
		return rootPath
	}
	return filepath.Join(rootPath, r.Path)
}

func wsHumanBytes(b uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	val := float64(b)
	unit := 0
	for val >= 1024.0 && unit+1 < len(units) {
		val /= 1024.0
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", b)
	}
	return fmt.Sprintf("%.1f %s", val, units[unit])
}

func wsIsInsideRepository(rootID, p string, repos []GitRepository) bool {
	for i := range repos {
		r := &repos[i]
		if r.RootID != rootID {
			continue
		}
		if r.Path == "" || p == r.Path || strings.HasPrefix(p, r.Path+"/") {
			return true
		}
	}
	return false
}

// --- Journal & Private File Helpers ---

func wsStateDir() string {
	if p := os.Getenv(wsStateDirEnv); p != "" {
		return p
	}
	if p := os.Getenv("XDG_STATE_HOME"); p != "" {
		return filepath.Join(p, "linuxmice", "continuity")
	}
	home := os.Getenv("HOME")
	if home == "" {
		home = "."
	}
	return filepath.Join(home, ".local", "state", "linuxmice", "continuity")
}

func wsTemporarySuffix() string {
	return fmt.Sprintf("new-%x-%d", time.Now().UnixNano(), os.Getpid())
}

func wsWritePrivateFile(path string, contents []byte) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(parent, 0o700); err != nil {
			return err
		}
	}
	tmp := path + "." + wsTemporarySuffix()
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
	}
	if _, err := f.Write(contents); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// --- Workstation Profile Parser (matching linuxmice-core/src/continuity.rs) ---

type wsWorkstationProfile struct {
	SchemaVersion      uint8
	Roles              []string
	RepositoryRoot     string
	Repositories       []string
	ForgeURL           string
	Externals          []string
	Components         []string
	DataPaths          []string
	Pins               []string
	ShellPaths         []string
	PanelHeight        *uint16
	GroupWindows       *bool
	WindowTitleDisplay string
	PanelIconSize      string
	GTKTheme           string
	GTKIconTheme       string
	Autostarts         []string
	DisabledAutostarts []string
}

func wsDefaultWorkstationProfilePath() string {
	if p := os.Getenv(wsWorkstationProfileEnv); p != "" {
		return p
	}
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		if home := os.Getenv("HOME"); home != "" {
			configHome = filepath.Join(home, ".config")
		} else {
			configHome = ".config"
		}
	}
	return filepath.Join(configHome, "linuxmice", "workstation.profile")
}

func wsLoadWorkstationProfile(path string) (wsWorkstationProfile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return wsWorkstationProfile{}, fmt.Errorf("read workstation profile %s: %w", path, err)
	}
	p, err := wsParseWorkstationProfile(string(raw))
	if err != nil {
		return wsWorkstationProfile{}, fmt.Errorf("invalid workstation profile %s: %w", path, err)
	}
	return p, nil
}

func wsParseWorkstationProfile(contents string) (wsWorkstationProfile, error) {
	p := wsWorkstationProfile{
		RepositoryRoot: wsDefaultRepositoryRoot,
	}
	lines := strings.Split(contents, "\n")
	for i, srcLine := range lines {
		lineNum := i + 1
		line := strings.TrimSpace(srcLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return wsWorkstationProfile{}, fmt.Errorf("line %d: expected one directive and one value", lineNum)
		}
		dir, val := fields[0], fields[1]
		switch dir {
		case "schema":
			if p.SchemaVersion != 0 {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: duplicate schema", lineNum)
			}
			if val != "1" {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: unsupported schema %s", lineNum, val)
			}
			p.SchemaVersion = 1
		case "role":
			if val != "workstation" && val != "development" && val != "laptop" && val != "server" {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: unknown role %s", lineNum, val)
			}
			p.Roles = append(p.Roles, val)
		case "repo-root":
			p.RepositoryRoot = val
		case "repo":
			if !wsProfileValidRepo(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: invalid repository %s", lineNum, val)
			}
			p.Repositories = append(p.Repositories, val)
		case "forgejo-url":
			if !wsProfileValidForgeURL(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: forgejo-url is ssh://git@HOST[:PORT] or https://HOST[/PATH]: %s", lineNum, val)
			}
			p.ForgeURL = val
		case "external":
			if !wsProfilePlainName(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: invalid external %s", lineNum, val)
			}
			p.Externals = append(p.Externals, val)
		case "component":
			if !wsProfilePlainName(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: invalid component %s", lineNum, val)
			}
			p.Components = append(p.Components, val)
		case "data":
			belowHome := strings.HasPrefix(val, "~/")
			if !belowHome && wsIsAbs(val) {
				if home := os.Getenv("HOME"); home != "" {
					cleanHome := filepath.Clean(home)
					cleanVal := filepath.Clean(val)
					belowHome = cleanVal != cleanHome && strings.HasPrefix(cleanVal, cleanHome+string(os.PathSeparator))
				}
			}
			if !belowHome {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: data paths must stay below the current home", lineNum)
			}
			for _, seg := range strings.Split(val, "/") {
				if seg == ".." {
					return wsWorkstationProfile{}, fmt.Errorf("line %d: data paths must not contain '..'", lineNum)
				}
			}
			p.DataPaths = append(p.DataPaths, val)
		case "pin":
			if !wsProfileLauncherName(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: invalid pin %s", lineNum, val)
			}
			p.Pins = append(p.Pins, val)
		case "shell-path":
			if val != "~/.local/bin" && val != "~/.bun/bin" && val != "~/.grok/bin" {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: unknown shell-path %s", lineNum, val)
			}
			p.ShellPaths = append(p.ShellPaths, val)
		case "panel-height":
			if !wsAllASCIIDigits(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: panel-height must be a decimal number", lineNum)
			}
			n, err := strconv.ParseUint(val, 10, 16)
			if err != nil {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: panel-height must be a decimal number", lineNum)
			}
			if n < 20 || n > 200 {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: panel-height must be between 20 and 200", lineNum)
			}
			h := uint16(n)
			p.PanelHeight = &h
		case "group-windows":
			var b bool
			switch val {
			case "true":
				b = true
			case "false":
				b = false
			default:
				return wsWorkstationProfile{}, fmt.Errorf("line %d: group-windows must be true or false", lineNum)
			}
			p.GroupWindows = &b
		case "window-title-display":
			if val != "none" && val != "application" && val != "window" && val != "focused-window" {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: window-title-display must be none, application, window, or focused-window", lineNum)
			}
			p.WindowTitleDisplay = val
		case "panel-icon-size":
			if val != "auto" && val != "16" && val != "22" && val != "24" && val != "32" && val != "48" {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: panel-icon-size must be auto, 16, 22, 24, 32, or 48", lineNum)
			}
			p.PanelIconSize = val
		case "gtk-theme":
			if val != "Mint-Y" && val != "Adwaita" {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: unknown gtk-theme %s", lineNum, val)
			}
			p.GTKTheme = val
		case "gtk-icon-theme":
			if val != "Mint-Y" && val != "Adwaita" {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: unknown gtk-icon-theme %s", lineNum, val)
			}
			p.GTKIconTheme = val
		case "autostart":
			if !wsProfileDesktopEntry(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: invalid autostart %s", lineNum, val)
			}
			p.Autostarts = append(p.Autostarts, val)
		case "autostart-disabled":
			if !wsProfileDesktopEntry(val) {
				return wsWorkstationProfile{}, fmt.Errorf("line %d: invalid autostart-disabled %s", lineNum, val)
			}
			p.DisabledAutostarts = append(p.DisabledAutostarts, val)
		default:
			return wsWorkstationProfile{}, fmt.Errorf("line %d: unknown directive %s", lineNum, dir)
		}
	}
	if p.SchemaVersion != 1 {
		return wsWorkstationProfile{}, errors.New("schema 1 is required")
	}
	if len(p.Roles) == 0 {
		return wsWorkstationProfile{}, errors.New("at least one role is required")
	}
	for _, a := range p.Autostarts {
		if slices.Contains(p.DisabledAutostarts, a) {
			return wsWorkstationProfile{}, errors.New("autostart and autostart-disabled cannot declare the same entry")
		}
	}
	if p.ForgeURL == "" {
		for _, r := range p.Repositories {
			if strings.HasPrefix(r, "forgejo/") {
				return wsWorkstationProfile{}, errors.New("forgejo repositories need forgejo-url")
			}
		}
	}
	needsMise := len(p.Components) > 0 || slices.Contains(p.Externals, "opencode") || slices.Contains(p.Externals, "pi")
	if needsMise && !slices.Contains(p.Externals, "mise") {
		return wsWorkstationProfile{}, errors.New("agent tools and component builds require external mise")
	}
	return p, nil
}

func wsAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func wsProfilePlainName(v string) bool {
	if len(v) == 0 || len(v) > 64 || v[0] < 'a' || v[0] > 'z' {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
			return false
		}
	}
	return true
}

func wsProfileDesktopEntry(v string) bool {
	name, ok := strings.CutSuffix(v, ".desktop")
	return ok && wsProfilePlainName(name)
}

func wsProfileLauncherName(v string) bool {
	if len(v) > 110 {
		return false
	}
	name, ok := strings.CutSuffix(v, ".desktop")
	if !ok || len(name) == 0 {
		return false
	}
	first := name[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

func wsProfileValidForgeURL(v string) bool {
	safe := func(part, extra string) bool {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			b := part[i]
			alnum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
			if !alnum && strings.IndexByte(extra, b) < 0 {
				return false
			}
		}
		return true
	}
	var rest string
	switch {
	case strings.HasPrefix(v, "ssh://"):
		rest = strings.TrimPrefix(v, "ssh://")
	case strings.HasPrefix(v, "https://"):
		rest = strings.TrimPrefix(v, "https://")
	default:
		return false
	}
	authority, path, hasPath := strings.Cut(rest, "/")
	hostPort := authority
	if user, hp, ok := strings.Cut(authority, "@"); ok {
		if !safe(user, "._-") {
			return false
		}
		hostPort = hp
	}
	var hostOK bool
	if host, port, ok := strings.Cut(hostPort, ":"); ok {
		_, err := strconv.ParseUint(port, 10, 16)
		hostOK = safe(host, ".-") && len(port) <= 5 && safe(port, "") && err == nil
	} else {
		hostOK = safe(hostPort, ".-")
	}
	if !hostOK {
		return false
	}
	if hasPath {
		for _, seg := range strings.Split(path, "/") {
			if !safe(seg, "._-") {
				return false
			}
		}
	}
	return true
}

func wsProfileValidRepo(v string) bool {
	parts := strings.Split(v, "/")
	var names []string
	switch len(parts) {
	case 2:
		names = parts
	case 3:
		if parts[0] != "github" && parts[0] != "gitlab" && parts[0] != "forgejo" {
			return false
		}
		names = parts[1:]
	default:
		return false
	}
	for _, n := range names {
		if n == "" {
			return false
		}
		for i := 0; i < len(n); i++ {
			b := n[i]
			ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// --- Rebuildable Junk Integration (files.junk) ---

type wsJunk struct {
	Paths    map[string]string
	Dirs     map[string]bool
	Judged   map[string]bool
	Unjudged [][2]string
	By       string
	Absent   string
}

func wsNewJunk() wsJunk {
	return wsJunk{
		Paths:  map[string]string{},
		Dirs:   map[string]bool{},
		Judged: map[string]bool{},
	}
}

func wsJunkJoin(rel, p string) string {
	if rel == "" {
		return p
	}
	return rel + "/" + p
}

func (j *wsJunk) take(rel, said string) error {
	var answer struct {
		SchemaVersion string `json:"schema_version"`
		Junk          []struct {
			Path string `json:"path"`
			Rule string `json:"rule"`
			Dir  bool   `json:"dir"`
		} `json:"junk"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(said)), &answer); err != nil {
		return fmt.Errorf("its answer is no classify JSON (%v)", err)
	}
	if !strings.HasSuffix(answer.SchemaVersion, ".classify.v1") {
		return fmt.Errorf("it answered %s", answer.SchemaVersion)
	}
	type item struct {
		full string
		rule string
		dir  bool
	}
	var found []item
	for _, entry := range answer.Junk {
		p := entry.Path
		if p != "." {
			if strings.HasPrefix(p, "/") {
				return fmt.Errorf("it named %q, not a path under ~/%s", p, rel)
			}
			for _, part := range strings.Split(p, "/") {
				if part == "" || part == "." || part == ".." {
					return fmt.Errorf("it named %q, not a path under ~/%s", p, rel)
				}
			}
		}
		full := rel
		if p != "." {
			full = wsJunkJoin(rel, p)
		}
		if full == "" {
			return errors.New("it called the whole home folder junk")
		}
		found = append(found, item{full: full, rule: entry.Rule, dir: entry.Dir})
	}
	if j.Paths == nil {
		j.Paths = map[string]string{}
	}
	if j.Dirs == nil {
		j.Dirs = map[string]bool{}
	}
	if j.Judged == nil {
		j.Judged = map[string]bool{}
	}
	for _, it := range found {
		if it.dir {
			j.Dirs[it.full] = true
		}
		j.Paths[it.full] = it.rule
	}
	j.Judged[rel] = true
	return nil
}

func (j *wsJunk) leftOut(root, rel string) bool {
	if !j.Judged[root] {
		return false
	}
	_, ok := j.Paths[rel]
	return ok
}

func (j *wsJunk) foldersUnder(root string) []string {
	if !j.Judged[root] {
		return nil
	}
	prefix := wsJunkJoin(root, "")
	var out []string
	for dir := range j.Dirs {
		if dir == root || strings.HasPrefix(dir, prefix) {
			out = append(out, dir)
		}
	}
	sort.Strings(out)
	return out
}

func (j *wsJunk) byLine() string {
	own := "lmice's own list"
	if j.By == "" {
		if j.Absent != "" {
			return fmt.Sprintf("%s (%s)", own, j.Absent)
		}
		return fmt.Sprintf("%s (no integration answers %s)", own, wsJunkCapability)
	}
	if len(j.Unjudged) == 0 {
		return j.By
	}
	type reasonGroup struct {
		why  string
		rels []string
	}
	var reasons []reasonGroup
	for _, item := range j.Unjudged {
		rel, why := item[0], item[1]
		idx := -1
		for i := range reasons {
			if reasons[i].why == why {
				idx = i
				break
			}
		}
		if idx >= 0 {
			reasons[idx].rels = append(reasons[idx].rels, "~/"+rel)
		} else {
			reasons = append(reasons, reasonGroup{why: why, rels: []string{"~/" + rel}})
		}
	}
	var parts []string
	for _, r := range reasons {
		parts = append(parts, fmt.Sprintf("%s: %s", strings.Join(r.rels, ", "), r.why))
	}
	whyStr := strings.Join(parts, "; ")
	if len(j.Judged) == 0 {
		return fmt.Sprintf("%s (%s could not judge %s)", own, j.By, whyStr)
	}
	return fmt.Sprintf("%s, and %s where it could not (%s)", j.By, own, whyStr)
}

func wsJunkProgram(home, command string) string {
	if env, ok := os.LookupEnv("LMICE_JUNK_TOOL"); ok {
		return env
	}
	installed := filepath.Join(home, ".local", "bin", command)
	if info, err := os.Stat(installed); err == nil && !info.IsDir() {
		return installed
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, command)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func wsJunkHere(home string, rels []string, outputLimit int, timeout time.Duration) wsJunk {
	junk := wsNewJunk()
	a, ok := bridgeFor(componentsDir(), wsJunkCapability, disabledIntegrations(home))
	if !ok {
		return junk
	}
	prog := wsJunkProgram(home, a.Command)
	if prog == "" {
		junk.Absent = bridgeOffMessage(a, platform.DeviceName(""), "device", "missing", "")
		return junk
	}
	junk.By = cmp.Or(a.Name, a.Command)
	for _, rel := range rels {
		full := filepath.Join(home, rel)
		if _, err := os.Lstat(full); err != nil {
			continue
		}
		args := append(slices.Clone(a.Words), full)
		res := wsRunBoundedCmd(exec.Command(prog, args...), outputLimit, timeout)
		if res.err != nil {
			junk.Unjudged = append(junk.Unjudged, [2]string{rel, res.err.Error()})
			continue
		}
		if res.code != 0 || res.truncated || res.timedOut {
			exitStr := strconv.Itoa(res.code)
			if res.signaled {
				exitStr = "by a signal"
			}
			junk.Unjudged = append(junk.Unjudged, [2]string{
				rel,
				fmt.Sprintf("it does not classify here (exit %s); %s", exitStr, a.Update),
			})
			continue
		}
		if err := junk.take(rel, res.stdout); err != nil {
			junk.Unjudged = append(junk.Unjudged, [2]string{rel, err.Error()})
		}
	}
	return junk
}

// --- Bounded Command Execution ---

type wsBoundedResult struct {
	code      int
	stdout    string
	stderr    string
	truncated bool
	timedOut  bool
	signaled  bool
	err       error
}

type wsLimitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (w *wsLimitedBuffer) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		return w.buf.Write(p)
	}
	rem := w.limit - w.buf.Len()
	if rem <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		w.truncated = true
		_, _ = w.buf.Write(p[:rem])
		return len(p), nil
	}
	return w.buf.Write(p)
}

func wsRunBoundedCmd(cmd *exec.Cmd, outputLimit int, timeout time.Duration) wsBoundedResult {
	var outBuf, errBuf wsLimitedBuffer
	outBuf.limit = outputLimit
	errBuf.limit = outputLimit
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return wsBoundedResult{code: 1, err: err}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	var timedOut bool
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case waitErr = <-done:
		case <-timer.C:
			timedOut = true
			_ = cmd.Process.Kill()
			waitErr = <-done
		}
	} else {
		waitErr = <-done
	}
	code := 0
	signaled := false
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			code = ee.ExitCode()
			if code < 0 {
				signaled = true
				code = 1
			}
		} else {
			return wsBoundedResult{code: 1, err: waitErr}
		}
	}
	return wsBoundedResult{
		code:      code,
		stdout:    outBuf.buf.String(),
		stderr:    errBuf.buf.String(),
		truncated: outBuf.truncated || errBuf.truncated,
		timedOut:  timedOut,
		signaled:  signaled,
	}
}

// --- Bridge Helpers for Workspace (local, shell, ask_here with stdin) ---

type wsBridgeLocalTool struct {
	Program string
	Words   []string
	Bridge  bridgeAnswer
}

func wsFindBinary(command, home string) string {
	if p, err := exec.LookPath(command); err == nil {
		return p
	}
	for _, dir := range []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".cargo", "bin"),
		filepath.Join(home, "go", "bin"),
		"/opt/homebrew/bin",
		"/usr/local/bin",
		"/usr/bin",
	} {
		candidate := filepath.Join(dir, command)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	return ""
}

func wsBridgeLocal(capability string) (*wsBridgeLocalTool, error) {
	home := os.Getenv("HOME")
	all := bridgesFor(componentsDir(), capability, nil)
	if len(all) == 0 {
		return nil, fmt.Errorf("no integration in components/ provides %s", capability)
	}
	a := all[0]
	prog := wsFindBinary(a.Command, home)
	if prog == "" {
		return nil, fmt.Errorf("%s is not installed on this device; install it with: %s", cmp.Or(a.Name, a.Command), a.Setup)
	}
	disabled := disabledIntegrations(home)
	if slices.Contains(disabled, a.ID) || slices.Contains(disabled, a.File) {
		return nil, fmt.Errorf("the %s integration is turned off on this device; turn it on with: lmice integrations enable %s", cmp.Or(a.Name, a.Command), a.ID)
	}
	words := append(slices.Clone(a.Words), a.JSON...)
	return &wsBridgeLocalTool{
		Program: prog,
		Words:   words,
		Bridge:  a,
	}, nil
}

func wsBridgeShell(capability, device string, args []string) (string, error) {
	a, ok := bridgeFor(componentsDir(), capability, nil)
	if !ok {
		return "", fmt.Errorf("no integration in components/ provides %s", capability)
	}
	say := func(why string) string {
		return "echo " + shellQuote(bridgeOffMessage(a, device, "device", why, "")) + " >&2"
	}
	var quotedWords, quotedAll []string
	for _, w := range a.Words {
		quotedWords = append(quotedWords, shellQuote(w))
		quotedAll = append(quotedAll, shellQuote(w))
	}
	for _, arg := range args {
		quotedAll = append(quotedAll, shellQuote(arg))
	}
	then := fmt.Sprintf("if ! \"$b\" %s --help >/dev/null 2>&1; then %s; exit 127; fi\n\"$b\" %s",
		strings.Join(quotedWords, " "),
		say("old"),
		strings.Join(quotedAll, " "),
	)
	c := a.Command
	return bridgeSwitchLine(a.ID, say("disabled")) + fmt.Sprintf(`b=""
for f in "$(command -v %s 2>/dev/null)" "$HOME/.local/bin/%s" "$HOME/.cargo/bin/%s" "$HOME/go/bin/%s" /opt/homebrew/bin/%s /usr/local/bin/%s /usr/bin/%s; do
  if [ -n "$f" ] && [ -x "$f" ]; then b=$f; break; fi
done
if [ -z "$b" ]; then %s; exit 127; fi
%s
`, c, c, c, c, c, c, c, say("missing"), then), nil
}

// wsBridgeAskHere runs a capability on device (locally when here is true, over
// fleet SSH otherwise), with optional stdin.
func wsBridgeAskHere(config, device string, here bool, capability string, args []string, stdin string, timeout time.Duration) (checkoutBridgeAnswer, error) {
	home := os.Getenv("HOME")
	a, ok := bridgeFor(componentsDir(), capability, disabledIntegrations(home))
	if !ok {
		return checkoutBridgeAnswer{}, &checkoutBridgeRefused{
			state:  "off",
			detail: fmt.Sprintf("nothing answers %s here: no integration in components/ provides it", capability),
		}
	}
	all := append(slices.Clone(a.Words), args...)
	all = append(all, a.JSON...)
	var q []string
	for _, w := range all {
		q = append(q, shellQuote(w))
	}
	script := bridgeFindScript(a, "exec \"$b\" "+strings.Join(q, " "))
	var stdout, stderr string
	var code int
	if here {
		cmd := exec.Command("sh", "-c", script)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		res := wsRunBoundedCmd(cmd, wsMaxFastManifestOutput, timeout)
		if res.err != nil {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "error", detail: res.err.Error()}
		}
		if res.timedOut {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "error", detail: fmt.Sprintf("no answer within %d s", int(timeout.Seconds()))}
		}
		stdout, stderr, code = res.stdout, res.stderr, res.code
	} else {
		res, err := wsFleetExecBounded(config, device, []string{"sh", "-c", script}, stdin, wsMaxFastManifestOutput, timeout)
		if err != nil {
			return checkoutBridgeAnswer{}, &checkoutBridgeRefused{state: "error", detail: err.Error()}
		}
		stdout, stderr, code = res.stdout, res.stderr, res.code
	}
	return bridgeParseAnswer(a, device, "device", code, stdout, stderr)
}

// --- Git Repository Facts (git.checkouts.facts) ---

type wsFoundRepo struct {
	RootID string
	Path   string
	Dir    string
}

type wsGitFactsAnswer struct {
	Path  string           `json:"path"`
	State string           `json:"state"`
	Facts *wsGitFactsEntry `json:"facts"`
}

type wsGitFactsEntry struct {
	Head            *string  `json:"head"`
	Branch          *string  `json:"branch"`
	Upstream        *string  `json:"upstream"`
	Ahead           uint64   `json:"ahead"`
	Behind          uint64   `json:"behind"`
	Origin          *string  `json:"origin"`
	StatusError     *string  `json:"status_error"`
	Changed         uint64   `json:"changed"`
	Untracked       uint64   `json:"untracked"`
	Stashes         []string `json:"stashes"`
	UnpushedCommits uint64   `json:"unpushed_commits"`
	UnpushedTips    []string `json:"unpushed_tips"`
	IgnoredState    []string `json:"ignored_state"`
	Fingerprints    []string `json:"fingerprints"`
	Tree            *string  `json:"tree"`
	CarryTrees      []string `json:"carry_trees"`
}

func wsGitRepositories(found []wsFoundRepo, warnings *[]string) []GitRepository {
	if len(found) == 0 {
		return []GitRepository{}
	}
	local, err := wsBridgeLocal(wsGitFactsCapability)
	if err != nil {
		return wsReadGitReposWith(nil, wsGitOffPrefix+err.Error(), found, warnings)
	}
	return wsReadGitReposWith(local, "", found, warnings)
}

func wsReadGitReposWith(local *wsBridgeLocalTool, offErr string, found []wsFoundRepo, warnings *[]string) []GitRepository {
	repos := make([]GitRepository, 0, len(found))
	var firstOff string
	for start := 0; start < len(found); start += wsGitFactsBatch {
		end := min(start+wsGitFactsBatch, len(found))
		batch := found[start:end]
		var answers []wsGitFactsAnswer
		var err error
		if local != nil {
			answers, err = wsAskGitFacts(local, batch)
		} else {
			err = errors.New(offErr)
		}
		if err != nil {
			msg := err.Error()
			for _, f := range batch {
				repos = append(repos, wsUnreadableRepo(f.RootID, f.Path, msg))
			}
			if firstOff == "" {
				firstOff = msg
			}
			continue
		}
		for i, f := range batch {
			if repo, ok := wsRepoFromFacts(f.RootID, f.Path, answers[i]); ok {
				repos = append(repos, repo)
			}
		}
	}
	if firstOff != "" {
		*warnings = append(*warnings, firstOff)
	}
	return repos
}

func wsAskGitFacts(local *wsBridgeLocalTool, batch []wsFoundRepo) ([]wsGitFactsAnswer, error) {
	fail := func(said string) error {
		line := ""
		for _, l := range strings.Split(said, "\n") {
			if t := strings.TrimSpace(l); t != "" {
				line = t
				break
			}
		}
		extra := ""
		if line != "" {
			extra = " (" + line + ")"
		}
		return fmt.Errorf("%s%s here gave no repository facts lmice can read%s; update it with: %s",
			wsGitOffPrefix, cmp.Or(local.Bridge.Name, local.Bridge.Command), extra, local.Bridge.Update)
	}
	args := append(slices.Clone(local.Words), "--")
	for _, f := range batch {
		args = append(args, f.Dir)
	}
	cmd := exec.Command(local.Program, args...)
	cmd.Dir = "/"
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}
	for _, name := range []string{"HOME", "TMPDIR"} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	cmd.Env = env
	res := wsRunBoundedCmd(cmd, wsGitFactsOutputLimit, wsGitFactsTimeout)
	if res.err != nil {
		return nil, fail(res.err.Error())
	}
	if res.timedOut || res.truncated {
		return nil, fail("it did not finish within its limits")
	}
	ans, err := bridgeParseAnswer(local.Bridge, platform.DeviceName(""), "device", res.code, res.stdout, res.stderr)
	if err != nil {
		var refused *checkoutBridgeRefused
		if errors.As(err, &refused) && refused.state == "off" {
			msg := refused.detail
			if _, rest, ok := strings.Cut(msg, ": "); ok {
				msg = rest
			}
			return nil, errors.New(wsGitOffPrefix + msg)
		}
		return nil, fail(err.Error())
	}
	var data struct {
		Checkouts []wsGitFactsAnswer `json:"checkouts"`
	}
	if err := json.Unmarshal(ans.json, &data); err != nil || len(data.Checkouts) != len(batch) {
		return nil, fail(res.stderr)
	}
	for i, c := range data.Checkouts {
		if filepath.Clean(c.Path) != filepath.Clean(batch[i].Dir) {
			return nil, fail(res.stderr)
		}
	}
	return data.Checkouts, nil
}

func wsRepoFromFacts(rootID, p string, answer wsGitFactsAnswer) (GitRepository, bool) {
	if answer.State == "missing" {
		return GitRepository{}, false
	}
	if answer.Facts == nil {
		return wsUnreadableRepo(rootID, p, fmt.Sprintf("%sthe tool answering %s here is too old to report repository facts; update it (lmice integrations shows which)", wsGitOffPrefix, wsGitFactsCapability)), true
	}
	f := answer.Facts
	capList := func(list []string) []string {
		if len(list) > wsMaxRepositoryFacts {
			return slices.Clone(list[:wsMaxRepositoryFacts])
		}
		return slices.Clone(list)
	}
	stashCommits := slices.Clone(f.Stashes)
	if len(stashCommits) > wsMaxRepositoryFacts {
		stashCommits = nil
	}
	repo := GitRepository{
		RootID:            rootID,
		Path:              p,
		Head:              f.Head,
		Branch:            f.Branch,
		Dirty:             f.Changed > 0 || f.StatusError != nil,
		ChangedEntries:    f.Changed,
		UntrackedEntries:  f.Untracked,
		Ahead:             f.Ahead,
		Behind:            f.Behind,
		Upstream:          f.Upstream,
		Remote:            f.Origin,
		Error:             f.StatusError,
		StashEntries:      uint64(len(f.Stashes)),
		LocalOnlyCommits:  f.UnpushedCommits,
		LocalOnlyTips:     capList(f.UnpushedTips),
		IgnoredState:      capList(f.IgnoredState),
		DirtyFingerprints: f.Fingerprints,
		StashCommits:      stashCommits,
		DirtyTree:         f.Tree,
		CarryTrees:        capList(f.CarryTrees),
	}
	if err := wsValidateRepository(&repo); err != nil {
		return wsUnreadableRepo(rootID, p, fmt.Sprintf("the answer had facts lmice cannot use: %v", err)), true
	}
	return repo, true
}

func wsUnreadableRepo(rootID, p, errMsg string) GitRepository {
	return GitRepository{
		RootID: rootID,
		Path:   p,
		Dirty:  true,
		Error:  &errMsg,
	}
}

// --- Ancestry Relation (git.relate) ---

type wsRelateQuestion struct {
	Path string
	A    string
	B    string
}

type wsRelateCommit struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
}

type wsRelation struct {
	Relation string           `json:"relation"`
	Ahead    uint64           `json:"ahead"`
	Behind   uint64           `json:"behind"`
	OnlyA    []wsRelateCommit `json:"only_a"`
	OnlyB    []wsRelateCommit `json:"only_b"`
}

func (r wsRelation) holdsBoth() bool {
	return r.Relation != "" && r.Relation != "missing"
}

func (r wsRelation) aInB() bool {
	return r.Relation == "equal" || r.Relation == "behind"
}

func wsRelateLines(questions []wsRelateQuestion) (string, []int) {
	fits := func(field string) bool {
		return field != "" && !strings.ContainsAny(field, "\t\n\r") && !strings.HasPrefix(field, "-")
	}
	var b strings.Builder
	var asked []int
	for i, q := range questions {
		if fits(q.Path) && fits(q.A) && fits(q.B) {
			b.WriteString(q.Path)
			b.WriteByte('\t')
			b.WriteString(q.A)
			b.WriteByte('\t')
			b.WriteString(q.B)
			b.WriteByte('\n')
			asked = append(asked, i)
		}
	}
	return b.String(), asked
}

var wsRelateFunc = wsRelateDefault

func wsRelate(config, device string, here bool, questions []wsRelateQuestion, listLimit int) ([]wsRelation, error) {
	return wsRelateFunc(config, device, here, questions, listLimit)
}

func wsRelateDefault(config, device string, here bool, questions []wsRelateQuestion, listLimit int) ([]wsRelation, error) {
	lines, asked := wsRelateLines(questions)
	answers := make([]wsRelation, len(questions))
	for i := range answers {
		answers[i] = wsRelation{Relation: "missing"}
	}
	if len(asked) == 0 {
		return answers, nil
	}
	args := []string{"--stdin"}
	if listLimit > 0 {
		args = append(args, "--list", strconv.Itoa(listLimit))
	}
	ans, err := wsBridgeAskHere(config, device, here, wsRelateCapability, args, lines, wsRelateTimeout)
	if err != nil {
		return nil, err
	}
	var data struct {
		Relations []wsRelation `json:"relations"`
	}
	if err := json.Unmarshal(ans.json, &data); err != nil || len(data.Relations) != len(asked) {
		return nil, fmt.Errorf("%s: the answer to %s could not be read", device, wsRelateCapability)
	}
	for i, idx := range asked {
		answers[idx] = data.Relations[i]
	}
	return answers, nil
}

// --- Local Manifest Collection ---

type wsRootCandidate struct {
	Path string
	Kind string
}

type wsLocalManifestOptions struct {
	Device string
	Roots  []string
	Fast   bool
}

func wsCollectManifest(roots []string, details, fast bool) (WorkspaceManifest, error) {
	device := wsLocalDeviceName()
	m, err := wsCollectLocalManifest(wsLocalManifestOptions{
		Device: device,
		Roots:  roots,
		Fast:   fast,
	})
	if err != nil {
		return WorkspaceManifest{}, err
	}
	if details {
		return m, nil
	}
	return wsSummaryManifest(m), nil
}

func wsSummaryManifest(m WorkspaceManifest) WorkspaceManifest {
	m.Home = "<endpoint-home>"
	roots := make([]ContinuityRoot, len(m.Roots))
	copy(roots, m.Roots)
	for i := range roots {
		roots[i].Path = "<endpoint-local>"
	}
	m.Roots = roots
	m.Entries = []ManifestEntry{}
	m.Repositories = []GitRepository{}
	m.InstalledPackages = []string{}
	m.DeclaredPackages = []string{}
	return m
}

func wsHomeDir() (string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return "", errors.New("HOME is not set")
	}
	if !wsIsAbs(home) {
		return "", errors.New("HOME must be an absolute path")
	}
	return filepath.Clean(home), nil
}

func wsExpandPath(p, home string) (string, error) {
	var expanded string
	switch {
	case p == "~":
		expanded = home
	case strings.HasPrefix(p, "~/"):
		expanded = filepath.Join(home, strings.TrimPrefix(p, "~/"))
	case wsIsAbs(p):
		expanded = p
	default:
		return "", errors.New("continuity paths must be absolute or start with ~/")
	}
	norm := filepath.Clean(expanded)
	cleanHome := filepath.Clean(home)
	if norm == cleanHome || !strings.HasPrefix(norm, cleanHome+string(os.PathSeparator)) {
		return "", errors.New("continuity paths must stay below the current home")
	}
	return norm, nil
}

func wsInferRootKind(p string) string {
	if filepath.Base(p) == "github" {
		return "workspace"
	}
	return "data"
}

func wsTypedProfilePath(home string) string {
	if p := os.Getenv("LINUXMICE_HOST_PROFILE"); p != "" {
		return p
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "linuxmice", "linuxmice.toml")
	}
	return filepath.Join(home, ".config", "linuxmice", "linuxmice.toml")
}

func wsAddTypedProfileRoots(path string, candidates map[string]string, home string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read typed host profile %s: %w", path, err)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return fmt.Errorf("parse typed host profile %s: %w", path, err)
	}
	var cfg struct {
		Continuity struct {
			Roots []string `toml:"roots"`
		} `toml:"continuity"`
	}
	if _, err := toml.Decode(doc, &cfg); err != nil {
		return fmt.Errorf("parse typed host profile %s: %w", path, err)
	}
	for _, r := range cfg.Continuity.Roots {
		exp, err := wsExpandPath(r, home)
		if err != nil {
			return err
		}
		candidates[exp] = wsInferRootKind(r)
	}
	return nil
}

func wsContinuityRoots(home string, requested []string) ([]wsRootCandidate, error) {
	candidates := map[string]string{}
	if len(requested) == 0 {
		if prof, err := wsLoadWorkstationProfile(wsDefaultWorkstationProfilePath()); err == nil {
			if exp, err := wsExpandPath(prof.RepositoryRoot, home); err == nil {
				candidates[exp] = wsInferRootKind(prof.RepositoryRoot)
			} else {
				return nil, err
			}
			for _, dp := range prof.DataPaths {
				exp, err := wsExpandPath(dp, home)
				if err != nil {
					return nil, err
				}
				candidates[exp] = wsInferRootKind(dp)
			}
		}
		if tp := wsTypedProfilePath(home); tp != "" {
			if info, err := os.Stat(tp); err == nil && !info.IsDir() {
				if err := wsAddTypedProfileRoots(tp, candidates, home); err != nil {
					return nil, err
				}
			}
		}
	} else {
		for _, r := range requested {
			exp, err := wsExpandPath(r, home)
			if err != nil {
				return nil, err
			}
			candidates[exp] = wsInferRootKind(r)
		}
	}
	values := make([]wsRootCandidate, 0, len(candidates))
	for p, k := range candidates {
		values = append(values, wsRootCandidate{Path: p, Kind: k})
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Path < values[j].Path })
	if len(values) > wsMaxRoots {
		return nil, fmt.Errorf("continuity accepts at most %d roots", wsMaxRoots)
	}
	var selected []wsRootCandidate
	for _, cand := range values {
		nested := false
		for _, sel := range selected {
			if cand.Path == sel.Path || strings.HasPrefix(cand.Path, sel.Path+string(os.PathSeparator)) {
				nested = true
				break
			}
		}
		if !nested {
			selected = append(selected, cand)
		}
	}
	return selected, nil
}

func wsRootIsPresent(p string) bool {
	info, err := os.Lstat(p)
	if err != nil {
		return false
	}
	return info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func wsDeclaredPackages(home string) []string {
	tp := wsTypedProfilePath(home)
	raw, err := os.ReadFile(tp)
	if err != nil {
		return []string{}
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return []string{}
	}
	var cfg struct {
		Packages struct {
			Include []string `toml:"include"`
		} `toml:"packages"`
	}
	if _, err := toml.Decode(doc, &cfg); err != nil {
		return []string{}
	}
	out := []string{}
	for _, pkg := range cfg.Packages.Include {
		if wsValidPackageName(pkg) {
			out = append(out, pkg)
			if len(out) >= wsMaxPackages {
				break
			}
		}
	}
	return out
}

func wsInstalledPackages() (*string, []string, string) {
	managers := []struct {
		name string
		cmd  string
		args []string
	}{
		{"apt", "dpkg-query", []string{"-W", "-f=${Package}\n"}},
		{"pacman", "pacman", []string{"-Qq"}},
		{"brew", "brew", []string{"list", "--formula", "-1"}},
		{"rpm", "rpm", []string{"-qa", "--qf", "%{NAME}\n"}},
	}
	for _, mgr := range managers {
		res := wsRunBoundedCmd(exec.Command(mgr.cmd, mgr.args...), wsMaxCommandOutput, wsCommandTimeout)
		if res.err != nil {
			continue
		}
		name := mgr.name
		if res.code != 0 || res.truncated || res.timedOut {
			return &name, []string{}, "installed package inventory was incomplete"
		}
		pkgs := []string{}
		for _, line := range strings.Split(res.stdout, "\n") {
			if wsValidPackageName(line) {
				pkgs = append(pkgs, line)
				if len(pkgs) >= wsMaxPackages {
					break
				}
			}
		}
		return &name, pkgs, ""
	}
	return nil, []string{}, "no supported package manager was detected"
}

func wsHashFile(path string) (*string, uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return nil, 0, err
	}
	d := "sha256:" + hex.EncodeToString(h.Sum(nil))
	return &d, uint64(n), nil
}

func wsDigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func wsRebuildableJunk(home string, roots []ContinuityRoot, warnings *[]string) wsJunk {
	var rels []string
	for _, r := range roots {
		if r.Present {
			rels = append(rels, r.RelativeHome)
		}
	}
	junk := wsJunkHere(home, rels, wsJunkOutputLimit, wsJunkTimeout)
	by := cmp.Or(junk.By, wsJunkCapability)
	for _, item := range junk.Unjudged {
		rel, why := item[0], item[1]
		said := fmt.Sprintf("%s could not judge the junk in ~/%s, so lmice's own list of rebuildable folders was used there: %s", by, rel, why)
		var b strings.Builder
		for _, r := range said {
			if b.Len()+len(string(r)) > 1000 {
				break
			}
			if unicode.IsControl(r) {
				b.WriteByte(' ')
			} else {
				b.WriteRune(r)
			}
		}
		*warnings = append(*warnings, b.String())
	}
	return junk
}

type wsScanOptions struct {
	Fast       bool
	MaxEntries int
	Junk       wsJunk
}

func wsScanRoot(
	root ContinuityRoot,
	scan *wsScanOptions,
	entries *[]ManifestEntry,
	foundRepos *[]wsFoundRepo,
	warnings *[]string,
	complete *bool,
	entryCount, fileCount, dirCount, byteCount *uint64,
) error {
	meta, err := os.Lstat(root.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			*warnings = append(*warnings, fmt.Sprintf("continuity root %s is not present", root.ID))
			if root.Present {
				*complete = false
			}
			return nil
		}
		return err
	}
	if meta.Mode()&os.ModeSymlink != 0 || !meta.IsDir() {
		*warnings = append(*warnings, fmt.Sprintf("continuity root %s is not a directory", root.ID))
		if root.Present {
			*complete = false
		}
		return nil
	}
	judged := scan.Junk.Judged[root.RelativeHome]
	type workItem struct {
		dir string
		rel string
	}
	pending := []workItem{{dir: root.Path, rel: ""}}
	for len(pending) > 0 {
		cur := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		marker := filepath.Join(cur.dir, ".git")
		if mi, err := os.Stat(marker); err == nil && (mi.IsDir() || mi.Mode().IsRegular()) {
			*foundRepos = append(*foundRepos, wsFoundRepo{
				RootID: root.ID,
				Path:   cur.rel,
				Dir:    cur.dir,
			})
		}
		children, err := os.ReadDir(cur.dir)
		if err != nil {
			if cur.rel != "" {
				*complete = false
				*warnings = append(*warnings, fmt.Sprintf("unreadable directory %s/%s: %s", root.ID, cur.rel, wsErrKind(err)))
				continue
			}
			return fmt.Errorf("read continuity directory %s: %w", cur.dir, err)
		}
		sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
		for _, child := range children {
			if len(*entries) >= scan.MaxEntries {
				*complete = false
				*warnings = append(*warnings, fmt.Sprintf("manifest exceeded the %d entry safety limit", scan.MaxEntries))
				return nil
			}
			name := child.Name()
			if name == ".git" || name == wsPartialDir {
				continue
			}
			childRel := name
			if cur.rel != "" {
				childRel = cur.rel + "/" + name
			}
			isDir := child.IsDir()
			if judged {
				homeRel := childRel
				if root.RelativeHome != "" {
					homeRel = root.RelativeHome + "/" + childRel
				}
				if _, isJunk := scan.Junk.Paths[homeRel]; isJunk {
					continue
				}
			} else if isDir && slices.Contains(wsTransferExcludes, name) {
				continue
			}
			if scan.Fast && (name == ".DS_Store" || name == ".localized" || strings.HasPrefix(name, "._")) {
				continue
			}
			fullPath := filepath.Join(cur.dir, name)
			info, err := os.Lstat(fullPath)
			if err != nil {
				*complete = false
				*warnings = append(*warnings, "one continuity entry disappeared during the scan")
				continue
			}
			mode := info.Mode()
			var kind string
			var size uint64
			var digest *string
			switch {
			case mode&os.ModeSymlink != 0:
				target, err := os.Readlink(fullPath)
				if err != nil {
					*complete = false
					*warnings = append(*warnings, "one continuity symlink could not be read")
					continue
				}
				kind = "symlink"
				size = uint64(len(target))
				d := "sha256:" + wsDigestBytes([]byte("symlink:"+target))
				digest = &d
			case info.IsDir():
				pending = append(pending, workItem{dir: fullPath, rel: childRel})
				kind = "directory"
				*dirCount++
			case mode.IsRegular() && scan.Fast:
				*fileCount++
				size = uint64(info.Size())
				*byteCount += size
				mod := wsModifiedAt(info)
				d := fmt.Sprintf("meta:%d:%d", size, mod)
				digest = &d
				kind = "file"
			case mode.IsRegular():
				*fileCount++
				d, sz, err := wsHashFile(fullPath)
				if err != nil {
					*complete = false
					*warnings = append(*warnings, "one continuity file could not be hashed")
					size = uint64(info.Size())
				} else {
					digest = d
					size = sz
				}
				*byteCount += size
				kind = "file"
			default:
				*complete = false
				*warnings = append(*warnings, "one special filesystem entry was not transferred")
				kind = "special"
			}
			*entryCount++
			modVal := wsModifiedAt(info)
			var modPtr *uint64
			if modVal > 0 || info.ModTime().Unix() >= 0 {
				v := modVal
				modPtr = &v
			}
			var modePtr *uint32
			if runtime.GOOS != "windows" {
				mv := wsUnixFileMode(info)
				modePtr = &mv
			}
			*entries = append(*entries, ManifestEntry{
				RootID:                root.ID,
				Path:                  childRel,
				Kind:                  kind,
				Size:                  size,
				Digest:                digest,
				ModifiedAtUnixSeconds: modPtr,
				Mode:                  modePtr,
			})
		}
	}
	return nil
}

func wsErrKind(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	case errors.Is(err, os.ErrNotExist):
		return "entity not found"
	default:
		return err.Error()
	}
}

func wsModifiedAt(info os.FileInfo) uint64 {
	sec := info.ModTime().Unix()
	if sec < 0 {
		return 0
	}
	return uint64(sec)
}

func wsUnixFileMode(info os.FileInfo) uint32 {
	m := uint32(info.Mode().Perm())
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		m |= 0o120000
	case info.IsDir():
		m |= 0o040000
	case info.Mode().IsRegular():
		m |= 0o100000
	}
	return m
}

func wsCollectLocalManifest(opts wsLocalManifestOptions) (WorkspaceManifest, error) {
	home, err := wsHomeDir()
	if err != nil {
		return WorkspaceManifest{}, err
	}
	candidates, err := wsContinuityRoots(home, opts.Roots)
	if err != nil {
		return WorkspaceManifest{}, err
	}
	roots := make([]ContinuityRoot, 0, len(candidates))
	for _, cand := range candidates {
		rel, err := filepath.Rel(home, cand.Path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return WorkspaceManifest{}, errors.New("continuity roots must stay below the current home")
		}
		relSlash := filepath.ToSlash(rel)
		roots = append(roots, ContinuityRoot{
			ID:           cand.Kind + ":" + relSlash,
			Path:         cand.Path,
			RelativeHome: relSlash,
			Kind:         cand.Kind,
			Present:      wsRootIsPresent(cand.Path),
		})
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].ID < roots[j].ID })

	declaredPkgs := wsDeclaredPackages(home)
	pkgMgr, installedPkgs, pkgWarn := wsInstalledPackages()
	entries := []ManifestEntry{}
	var foundRepos []wsFoundRepo
	warnings := []string{}
	complete := true
	if len(roots) == 0 {
		warnings = append(warnings, "no continuity roots are declared; use --root or declare [continuity].roots in the host profile")
	}
	var entryCount, fileCount, dirCount, byteCount uint64
	junk := wsRebuildableJunk(home, roots, &warnings)
	judged := junk.By != ""
	if judged {
		for _, r := range roots {
			if r.Present && !junk.Judged[r.RelativeHome] {
				judged = false
				break
			}
		}
	}
	maxEntries := wsMaxEntries
	if opts.Fast {
		maxEntries = wsMaxFastEntries
	}
	scan := wsScanOptions{
		Fast:       opts.Fast,
		MaxEntries: maxEntries,
		Junk:       junk,
	}
	for _, root := range roots {
		if err := wsScanRoot(root, &scan, &entries, &foundRepos, &warnings, &complete, &entryCount, &fileCount, &dirCount, &byteCount); err != nil {
			complete = false
			warnings = append(warnings, fmt.Sprintf("root %s could not be scanned safely: %v", root.ID, err))
		}
	}
	sort.Slice(foundRepos, func(i, j int) bool {
		if foundRepos[i].RootID != foundRepos[j].RootID {
			return foundRepos[i].RootID < foundRepos[j].RootID
		}
		return foundRepos[i].Path < foundRepos[j].Path
	})
	repos := wsGitRepositories(foundRepos, &warnings)
	if pkgWarn != "" {
		warnings = append(warnings, pkgWarn)
		if len(declaredPkgs) > 0 {
			complete = false
		}
	}
	if len(entries) > scan.MaxEntries {
		entries = entries[:scan.MaxEntries]
		complete = false
		warnings = append(warnings, fmt.Sprintf("manifest exceeded the %d entry safety limit", scan.MaxEntries))
	}
	if len(warnings) > wsMaxWarnings {
		omitted := len(warnings) - wsMaxWarnings
		warnings = append(warnings[:wsMaxWarnings], fmt.Sprintf("%d further warnings omitted", omitted))
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].RootID != entries[j].RootID {
			return entries[i].RootID < entries[j].RootID
		}
		return entries[i].Path < entries[j].Path
	})
	caps := []string{
		"workspace.manifest",
		"workspace.compare",
		"workspace.prepare",
		"workspace.move",
		"workspace.profile-adopt",
		wsRetireFactsCapability,
	}
	if opts.Fast {
		caps = append(caps, wsFastManifestCapability)
	}
	if judged {
		caps = append(caps, wsJunkCapability)
	}
	m := WorkspaceManifest{
		SchemaVersion:         wsManifestSchema,
		Device:                opts.Device,
		ObservedAtUnixSeconds: wsObservedAtUnixSeconds(),
		Home:                  home,
		Capabilities:          caps,
		Roots:                 roots,
		Entries:               entries,
		EntryCount:            entryCount,
		FileCount:             fileCount,
		DirectoryCount:        dirCount,
		ByteCount:             byteCount,
		Repositories:          repos,
		RepositoryCount:       uint64(len(repos)),
		PackageManager:        pkgMgr,
		InstalledPackages:     installedPkgs,
		InstalledPackageCount: uint64(len(installedPkgs)),
		DeclaredPackages:      declaredPkgs,
		DeclaredPackageCount:  uint64(len(declaredPkgs)),
		Warnings:              warnings,
		Complete:              complete,
	}
	if err := wsValidateManifest(&m); err != nil {
		return WorkspaceManifest{}, err
	}
	return m, nil
}

// --- Endpoint & Fleet Transport Helpers ---

func wsLocalDeviceName() string {
	val := os.Getenv(wsLocalDeviceEnv)
	if val == "" {
		val = os.Getenv("HOSTNAME")
	}
	if val == "" {
		val = "local"
	}
	if wsValidateDeviceName(val) == nil {
		return val
	}
	return "local"
}

var wsIsLocalDeviceFunc = wsIsLocalDeviceDefault

func wsIsLocalDevice(config, device string) (bool, error) {
	return wsIsLocalDeviceFunc(config, device)
}

func wsIsLocalDeviceDefault(config, device string) (bool, error) {
	if env := os.Getenv(wsLocalDeviceEnv); env != "" && env == device {
		return true, nil
	}
	if out, err := exec.Command("hostname").Output(); err == nil {
		host := strings.TrimSpace(string(out))
		if host == device {
			return true, nil
		}
		short, _, _ := strings.Cut(host, ".")
		if strings.EqualFold(short, device) {
			return true, nil
		}
	}
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("scutil", "--get", "LocalHostName").Output(); err == nil {
			if strings.EqualFold(strings.TrimSpace(string(out)), device) {
				return true, nil
			}
		}
	}
	return false, nil
}

func wsRemoteManifestScript(roots []string, fast bool) string {
	var b strings.Builder
	b.WriteString("workspace manifest --details --format json")
	if fast {
		b.WriteString(" --fast")
	}
	for _, r := range roots {
		b.WriteString(" --root ")
		b.WriteString(shellQuote(r))
	}
	return fmt.Sprintf(
		"set -eu; for path in \"$HOME/.local/bin/lmice\" /usr/local/bin/lmice /usr/bin/lmice; do if test -x \"$path\"; then exec \"$path\" %s; fi; done; echo 'lmice continuity endpoint is not installed' >&2; exit 127",
		b.String(),
	)
}

type wsExecResult struct {
	success bool
	code    int
	stdout  string
	stderr  string
}

var wsFleetExecBoundedFunc = wsFleetExecBoundedDefault

func wsFleetExecBounded(config, device string, argv []string, stdin string, outputLimit int, timeout time.Duration) (wsExecResult, error) {
	return wsFleetExecBoundedFunc(config, device, argv, stdin, outputLimit, timeout)
}

func wsFleetExecBoundedDefault(config, device string, argv []string, stdin string, outputLimit int, timeout time.Duration) (wsExecResult, error) {
	remote := wsShellJoin(argv)
	sshArgv, err := fleetSSHCommandArgv(config, device, remote)
	if err != nil {
		return wsExecResult{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshArgv[0], sshArgv[1:]...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	res := wsRunBoundedCmd(cmd, outputLimit, timeout)
	if res.err != nil {
		return wsExecResult{}, res.err
	}
	return wsExecResult{
		success: res.code == 0 && !res.timedOut && !res.truncated,
		code:    res.code,
		stdout:  res.stdout,
		stderr:  res.stderr,
	}, nil
}

func wsShellJoin(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shellQuote(a)
	}
	return strings.Join(parts, " ")
}

var wsLoadManifestFunc = wsLoadManifestForDeviceDefault

func wsLoadManifestForDevice(config, device string, roots []string, fast bool) (WorkspaceManifest, error) {
	return wsLoadManifestFunc(config, device, roots, fast)
}

func wsLoadManifestForDeviceDefault(config, device string, roots []string, fast bool) (WorkspaceManifest, error) {
	local, err := wsIsLocalDevice(config, device)
	if err != nil {
		return WorkspaceManifest{}, err
	}
	if local {
		m, err := wsCollectLocalManifest(wsLocalManifestOptions{
			Device: device,
			Roots:  roots,
			Fast:   fast,
		})
		if err != nil {
			return WorkspaceManifest{}, err
		}
		m.Device = device
		return m, nil
	}
	outputLimit := wsMaxManifestOutput
	timeout := wsRemoteCommandTimeout
	if fast {
		outputLimit = wsMaxFastManifestOutput
		timeout = wsFastRemoteTimeout
	}
	res, err := wsFleetExecBounded(config, device, []string{"sh", "-c", wsRemoteManifestScript(roots, fast)}, "", outputLimit, timeout)
	if err != nil {
		return WorkspaceManifest{}, err
	}
	if !res.success {
		msg := strings.TrimSpace(res.stderr)
		if msg == "" {
			msg = "remote command failed"
		}
		return WorkspaceManifest{}, fmt.Errorf("%s: continuity manifest unavailable; install or start a matching lmice endpoint: %s", device, msg)
	}
	if len(res.stdout) > outputLimit {
		return WorkspaceManifest{}, fmt.Errorf("%s: continuity manifest exceeded the output safety limit", device)
	}
	var m WorkspaceManifest
	dec := json.NewDecoder(strings.NewReader(res.stdout))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return WorkspaceManifest{}, fmt.Errorf("parse continuity manifest from %s: %w", device, err)
	}
	// The endpoint must return a single detailed manifest. A missing list
	// cannot establish that the retiring device has nothing left to copy.
	if strings.TrimSpace(res.stdout[dec.InputOffset():]) != "" {
		return WorkspaceManifest{}, fmt.Errorf("%s: trailing data after continuity manifest", device)
	}
	if m.Roots == nil || m.Entries == nil || m.Repositories == nil ||
		m.Capabilities == nil || m.Warnings == nil || m.InstalledPackages == nil || m.DeclaredPackages == nil {
		return WorkspaceManifest{}, fmt.Errorf("%s: missing continuity manifest lists", device)
	}
	if m.Complete && (m.EntryCount != uint64(len(m.Entries)) || m.RepositoryCount != uint64(len(m.Repositories))) {
		return WorkspaceManifest{}, fmt.Errorf("%s: continuity manifest counts do not match details", device)
	}
	if m.SchemaVersion != wsManifestSchema {
		return WorkspaceManifest{}, fmt.Errorf("%s: unsupported continuity manifest schema %s", device, m.SchemaVersion)
	}
	m.Device = device
	if err := wsValidateManifest(&m); err != nil {
		return WorkspaceManifest{}, err
	}
	// Only the endpoint knows its profile defaults. For explicit requests,
	// require the same scope the collector would scan, including absent
	// paths. A missing root is different from a root with Present=false.
	if len(roots) > 0 {
		expected, err := wsContinuityRoots(m.Home, roots)
		if err != nil {
			return WorkspaceManifest{}, fmt.Errorf("%s: invalid requested roots: %w", device, err)
		}
		reported := make(map[string]bool, len(m.Roots))
		for _, root := range m.Roots {
			reported[filepath.Clean(root.Path)] = true
		}
		for _, root := range expected {
			if !reported[root.Path] {
				return WorkspaceManifest{}, fmt.Errorf("%s: continuity manifest omitted requested root %s", device, root.Path)
			}
		}
		if len(m.Roots) != len(expected) {
			return WorkspaceManifest{}, fmt.Errorf("%s: continuity manifest contains extra roots", device)
		}
	}
	return m, nil
}

var wsRunDeviceScriptFunc = wsRunDeviceScriptDefault

func wsRunDeviceScript(config, device string, local bool, script string, outputLimit int, timeout time.Duration) (string, error) {
	return wsRunDeviceScriptFunc(config, device, local, script, outputLimit, timeout)
}

func wsRunDeviceScriptDefault(config, device string, local bool, script string, outputLimit int, timeout time.Duration) (string, error) {
	if local {
		res := wsRunBoundedCmd(exec.Command("sh", "-c", script), outputLimit, timeout)
		if res.err != nil {
			return "", res.err
		}
		if res.timedOut || res.truncated {
			return "", fmt.Errorf("%s: local probe did not finish", device)
		}
		return res.stdout, nil
	}
	res, err := wsFleetExecBounded(config, device, []string{"sh", "-c", script}, "", outputLimit, timeout)
	if err != nil {
		return "", err
	}
	if !res.success {
		return "", fmt.Errorf("%s: probe failed: %s", device, strings.TrimSpace(res.stderr))
	}
	return res.stdout, nil
}

// wsFleetDeviceTarget returns the user@host SSH target for a fleet device.
func wsFleetDeviceTarget(config, id string) (string, error) {
	inv, err := goFleetList(config)
	if err != nil {
		return "", err
	}
	for _, m := range inv.Machines {
		if m.ID == id && len(m.SSH) > 0 {
			return m.SSH[len(m.SSH)-1], nil
		}
	}
	return "", fmt.Errorf("unknown fleet device %q", id)
}

// wsFleetSSHPrelude generates the shell prelude writing $LINUXMICE_SSH for
// scripts on one fleet device that reach destinationID.
func wsFleetSSHPrelude(config, destinationID string) (string, error) {
	inv, err := goFleetList(config)
	if err != nil {
		return "", err
	}
	var wrapper []string
	found := false
	for _, m := range inv.Machines {
		if m.ID == destinationID {
			found = true
			forms := m.Forms
			if len(forms) == 0 && len(m.SSH) > 0 {
				forms = fleetSSHForms(inv.KeyPath, fleetDevice{ID: m.ID, Target: m.SSH[len(m.SSH)-1]})
			}
			wrapper = forms["wrapper"]
			break
		}
	}
	if !found {
		return "", fmt.Errorf("unknown fleet device %q", destinationID)
	}
	if len(wrapper) == 0 {
		return "", fmt.Errorf("no SSH wrapper for %s", destinationID)
	}
	for _, w := range wrapper {
		if strings.ContainsAny(w, " \t\n\r'\"\\;`$|&<>()") && !strings.Contains(w, fleetWrapperDir) {
			return "", fmt.Errorf("lmice-go's wrapper for %s is not plain", destinationID)
		}
	}
	wrapperScript := fmt.Sprintf("#!/bin/sh\nexec %s \"$@\"\n", strings.Join(wrapper, " "))
	return fmt.Sprintf(
		"state_home=${XDG_STATE_HOME:-$HOME/.local/state}; LINUXMICE_FLEET_DIR=\"$state_home/linuxmice/fleet\"; test -f \"$LINUXMICE_FLEET_DIR/id_ed25519\"; test -f \"$LINUXMICE_FLEET_DIR/known_hosts\"; export LINUXMICE_FLEET_DIR; LINUXMICE_SSH=$(mktemp \"${TMPDIR:-/tmp}/linuxmice-ssh.XXXXXX\"); trap 'rm -f \"$LINUXMICE_SSH\"' 0; cat > \"$LINUXMICE_SSH\" <<'LINUXMICE_RSYNC_SSH'\n%sLINUXMICE_RSYNC_SSH\nchmod 600 \"$LINUXMICE_SSH\"\n",
		wrapperScript,
	), nil
}

// wsIsWindowsDevice returns true when device is marked windows = true in the fleet.
func wsIsWindowsDevice(config, device string) bool {
	_, machines, err := fleetListMachines(config)
	if err != nil {
		return false
	}
	m, err := findMachine(machines, device)
	return err == nil && m.Windows
}

// wsSplitLinesInclusive splits text keeping trailing '\n' on each line, like Rust split_inclusive('\n').
func wsSplitLinesInclusive(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
