// Guard scanning, rule matching, and Attention scan caching (guard.go).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

func guardLoad(path string) (guardFile, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return guardFile{}, nil
	}
	if err != nil {
		return guardFile{}, fmt.Errorf("%s: %w", path, err)
	}
	doc, err := toml.Parse(string(raw))
	if err != nil {
		return guardFile{}, fmt.Errorf("%s: %w", path, err)
	}
	var f guardFile
	if _, err := toml.Decode(doc, &f); err != nil {
		return guardFile{}, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

func guardGit(repo string, args ...string) (string, error) {
	full := append([]string{"-C", repo, "--no-pager", "-c", "core.hooksPath=/dev/null"}, args...)
	cmd := exec.Command("git", full...)
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", fmt.Errorf("running git: %w", err)
	}
	return string(out), nil
}

func guardToplevel(path string) (string, error) {
	dir := path
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		dir = filepath.Dir(path)
	}
	if out, err := guardGit(dir, "rev-parse", "--show-toplevel"); err == nil {
		return strings.TrimSpace(out), nil
	}
	bare, err := guardGit(dir, "rev-parse", "--is-bare-repository")
	if err != nil {
		return "", fmt.Errorf("%s is not inside a git repository: %w", path, err)
	}
	if strings.TrimSpace(bare) != "true" {
		return "", fmt.Errorf("%s is not inside a git repository", path)
	}
	out, err := guardGit(dir, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func guardCanonical(p string) string {
	if abs, err := filepath.EvalSymlinks(p); err == nil {
		if clean, err := filepath.Abs(abs); err == nil {
			return clean
		}
		return abs
	}
	if clean, err := filepath.Abs(p); err == nil {
		return clean
	}
	return filepath.Clean(p)
}

func guardFolderOf(file guardFile, repo string) *guardFolder {
	repoCanon := guardCanonical(repo)
	for i := range file.Folder {
		fp := guardCanonical(guardExpand(file.Folder[i].Path))
		if repoCanon == fp || strings.HasPrefix(repoCanon, fp+string(filepath.Separator)) {
			cp := file.Folder[i]
			return &cp
		}
	}
	return nil
}

func guardURLUnder(url, pattern string) bool {
	pattern = strings.TrimRight(pattern, "/")
	if pattern == "" {
		return false
	}
	return url == pattern || strings.HasPrefix(url, pattern+"/")
}

func guardHostOf(normalized string) string {
	host, _, _ := strings.Cut(normalized, "/")
	if h, _, ok := strings.Cut(host, ":"); ok && strings.LastIndex(host, ":") == strings.Index(host, ":") {
		return h
	}
	if idx := strings.LastIndex(host, ":"); idx >= 0 {
		return host[:idx]
	}
	return host
}

// guardSSHHostname resolves an SSH alias via `ssh -G` (a variable so tests can stub it).
var guardSSHHostname = func(alias string) string {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return ""
	}
	for i := 0; i < len(alias); i++ {
		c := alias[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
		if !ok {
			return ""
		}
	}
	out, err := exec.Command("ssh", "-G", alias).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if h, ok := strings.CutPrefix(line, "hostname "); ok {
			return strings.ToLower(strings.TrimSpace(h))
		}
	}
	return ""
}

func guardFleetHosts() map[string]bool {
	hosts := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	if _, machines, err := loadMachines(); err == nil {
		for _, m := range machines {
			if m.Kind != "device" {
				continue
			}
			hosts[strings.ToLower(m.ID)] = true
			if len(m.SSH) > 0 {
				target := m.SSH[len(m.SSH)-1]
				if _, h, ok := strings.Cut(target, "@"); ok {
					target = h
				}
				hosts[strings.ToLower(target)] = true
			}
		}
	}
	return hosts
}

func guardRemoteAllowed(folder *guardFolder, url *string, fleet map[string]bool) bool {
	if folder == nil || url == nil {
		return true
	}
	rawURL := *url
	normalized := strings.ToLower(pushURL(rawURL))
	listed := func(u string) bool {
		for _, pat := range folder.Remotes {
			if guardURLUnder(u, strings.ToLower(pushURL(pat))) {
				return true
			}
		}
		return false
	}
	if listed(normalized) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	local := !strings.Contains(rawURL, "://") && !strings.Contains(rawURL, ":")
	ssh := !local &&
		!strings.HasPrefix(lower, "http://") &&
		!strings.HasPrefix(lower, "https://") &&
		!strings.HasPrefix(lower, "git://") &&
		!strings.HasPrefix(lower, "file://")
	if ssh {
		host := guardHostOf(normalized)
		if real := guardSSHHostname(host); real != "" && real != host {
			_, pathPart, _ := strings.Cut(normalized, "/")
			if listed(real + "/" + pathPart) {
				return true
			}
		}
	}
	switch deref(folder.Tag) {
	case "nowhere":
		return false
	case "selfhosted":
		if !strings.Contains(rawURL, "://") && !strings.Contains(rawURL, ":") {
			return true
		}
		host := guardHostOf(normalized)
		if fleet[host] {
			return true
		}
		if !strings.HasPrefix(rawURL, "http") {
			if real := guardSSHHostname(host); real != "" && fleet[real] {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func guardProtectedIn(folder *guardFolder, branches []string) []string {
	if folder == nil {
		return []string{}
	}
	out := []string{}
	for _, br := range branches {
		if slices.Contains(folder.Protected, br) {
			out = append(out, br)
		}
	}
	return out
}

func guardAddressAt(line string, at int) string {
	isLocal := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("._%+-", c) >= 0
	}
	isDomain := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
	}
	start := at
	for start > 0 && isLocal(line[start-1]) {
		start--
	}
	if start == at {
		return ""
	}
	end := at + 1
	for end < len(line) && isDomain(line[end]) {
		end++
	}
	if end == at+1 {
		return ""
	}
	addr := strings.TrimRight(line[start:end], ".")
	if !strings.Contains(addr, "@") {
		return ""
	}
	return addr
}

func guardPersonalIn(line string, words []string, allowed map[string]bool) []string {
	var out []string
	lower := strings.ToLower(line)
	for i := 0; i < len(lower); i++ {
		if lower[i] != '@' {
			continue
		}
		addr := guardAddressAt(lower, i)
		if addr == "" {
			continue
		}
		idx := strings.LastIndexByte(addr, '@')
		domain := ""
		if idx >= 0 {
			domain = addr[idx+1:]
		}
		if slices.Contains(guardConsumerMail, domain) && !allowed[addr] {
			out = append(out, addr)
		}
	}
	for _, w := range words {
		lw := strings.ToLower(w)
		if lw != "" && strings.Contains(lower, lw) && !slices.Contains(out, lw) {
			out = append(out, lw)
		}
	}
	return out
}

func guardOwnIdentities(repo string, file guardFile) map[string]bool {
	set := map[string]bool{}
	for _, a := range file.Allow {
		set[strings.ToLower(a)] = true
	}
	for _, args := range [][]string{
		{"config", "--get-all", "user.email"},
		{"config", "--global", "--get-all", "user.email"},
	} {
		if out, err := guardGit(repo, args...); err == nil {
			for _, line := range strings.Split(out, "\n") {
				if trimmed := strings.ToLower(strings.TrimSpace(line)); trimmed != "" {
					set[trimmed] = true
				}
			}
		}
	}
	return set
}

func guardScanGit(repo string, revRange []string, file guardFile) (int, []guardFinding, error) {
	allowed := guardOwnIdentities(repo, file)
	args := append([]string{
		"log", "-p", "-U0", "--no-color", "--no-renames",
		"--format=%x1e%h%x1f%an <%ae>%x1f%cn <%ce>%x1f%B%x1f",
	}, revRange...)
	logText, err := guardGit(repo, args...)
	if err != nil {
		return 0, nil, err
	}
	findings := []guardFinding{}
	commits := 0
	records := strings.Split(logText, "\x1e")
	for _, record := range records[1:] {
		commits++
		parts := strings.SplitN(record, "\x1f", 5)
		if len(parts) < 5 {
			continue
		}
		hash, author, committer, message, diff := parts[0], parts[1], parts[2], parts[3], parts[4]
		note := func(place, text string) {
			for _, found := range guardPersonalIn(text, file.Personal, allowed) {
				findings = append(findings, guardFinding{Commit: hash, Place: place, Found: found})
			}
		}
		note("author", author)
		note("committer", committer)
		note("message", message)
		path := ""
		lineNo := 0
		for _, line := range strings.Split(diff, "\n") {
			if f, ok := strings.CutPrefix(line, "+++ b/"); ok {
				path = f
			} else if hunk, ok := strings.CutPrefix(line, "@@ "); ok {
				fields := strings.Fields(hunk)
				if len(fields) >= 2 {
					plus := strings.TrimPrefix(fields[1], "+")
					numStr, _, _ := strings.Cut(plus, ",")
					lineNo, _ = strconv.Atoi(numStr)
				}
			} else if added, ok := strings.CutPrefix(line, "+"); ok && !strings.HasPrefix(line, "+++") {
				note(fmt.Sprintf("%s:%d", path, lineNo), added)
				lineNo++
			}
		}
	}
	return commits, findings, nil
}

func guardDefaultRange(repo string) []string {
	for _, upstream := range []string{"@{push}", "@{upstream}"} {
		if _, err := guardGit(repo, "rev-parse", "--verify", "-q", upstream); err == nil {
			return []string{upstream + "..HEAD"}
		}
	}
	return []string{"HEAD", "--not", "--remotes"}
}

func guardPushURL(repo, remote string) *string {
	out, err := guardGit(repo, "remote", "get-url", "--push", remote)
	if err != nil {
		return nil
	}
	u := strings.TrimSpace(out)
	if u == "" {
		return nil
	}
	return &u
}

func guardOwnHooksPath(repo string) *string {
	out, err := guardGit(repo, "config", "--local", "--get", "core.hooksPath")
	if err != nil {
		return nil
	}
	p := strings.TrimSpace(out)
	if p == "" {
		return nil
	}
	return &p
}

func guardGuardedRepoFor(repo string, folder *guardFolder, fleet map[string]bool) guardGuardedRepo {
	u := guardPushURL(repo, "origin")
	return guardGuardedRepo{
		Path:      repo,
		PushURL:   u,
		Allowed:   guardRemoteAllowed(folder, u, fleet),
		HooksPath: guardOwnHooksPath(repo),
	}
}

func guardRepositoriesUnder(root string, depth int, out *[]string) {
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		*out = append(*out, root)
		return
	}
	if depth == 0 {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	var dirs []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(root, e.Name())
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			dirs = append(dirs, p)
		}
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		guardRepositoriesUnder(d, depth-1, out)
	}
}

// --- Integration scan & Attention kept-scan cache ---

func guardAskScanHere(args []string) (any, error) {
	here := platform.DeviceName("")
	ans, ref := bridgeAsk("", here, guardCapScan, args, bridgeSideDevice, guardScanTimeout)
	if ref == nil {
		return ans.JSON, nil
	}
	if ref.Kind == bridgeRefusedOff {
		if _, _, held := guardRulesHeld(); held {
			return nil, errors.New(ref.Detail)
		}
		return nil, nil
	}
	_, detail := ref.statusDetail()
	return nil, fmt.Errorf("%s: %s", guardHeldBy(), detail)
}

func guardReadHeldScan(val any) (*guardHeldScan, error) {
	raw, err := json.Marshal(val)
	if err != nil {
		return nil, fmt.Errorf("its scan did not read as expected: %v", err)
	}
	var held guardHeldScan
	if err := json.Unmarshal(raw, &held); err != nil {
		return nil, fmt.Errorf("its scan did not read as expected: %v", err)
	}
	return &held, nil
}

func guardHeldScanHere(since string) (*guardHeldScan, error) {
	var args []string
	if since != "" {
		args = []string{"--since", since}
	}
	val, err := guardAskScanHere(args)
	if err != nil || val == nil {
		return nil, err
	}
	return guardReadHeldScan(val)
}

// guardGitState returns the git metadata paths whose mtimes reflect commits,
// branches, pushes, fetches, or remotes (not uncommitted worktree edits).
func guardGitState(repo string) []string {
	dot := filepath.Join(repo, ".git")
	var gitDir string
	if info, err := os.Stat(dot); err == nil && info.IsDir() {
		gitDir = dot
	} else {
		raw, err := os.ReadFile(dot)
		if err != nil {
			return []string{dot}
		}
		d, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir:")
		if !ok {
			return []string{dot}
		}
		d = strings.TrimSpace(d)
		if filepath.IsAbs(d) {
			gitDir = d
		} else {
			gitDir = filepath.Join(repo, d)
		}
	}
	common := gitDir
	if raw, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		c := strings.TrimSpace(string(raw))
		if filepath.IsAbs(c) {
			common = c
		} else {
			common = filepath.Join(gitDir, c)
		}
	}
	paths := []string{
		filepath.Join(gitDir, "HEAD"),
		filepath.Join(common, "config"),
		filepath.Join(common, "packed-refs"),
		filepath.Join(common, "reftable"),
	}
	var folders []string
	next := []string{filepath.Join(common, "refs")}
	for len(next) > 0 {
		folder := next[len(next)-1]
		next = next[:len(next)-1]
		if entries, err := os.ReadDir(folder); err == nil {
			for _, e := range entries {
				p := filepath.Join(folder, e.Name())
				if info, err := os.Stat(p); err == nil && info.IsDir() {
					next = append(next, p)
				}
			}
		}
		folders = append(folders, folder)
	}
	sort.Strings(folders)
	return append(paths, folders...)
}

// guardStampFiles fingerprints a list of paths by mtime + size (matching Rust attention::stamp).
func guardStampFiles(paths []string) string {
	h := sha256.New()
	for _, p := range paths {
		if info, err := os.Stat(p); err == nil {
			fmt.Fprintf(h, "%s:%d:%d\n", p, info.ModTime().UnixNano(), info.Size())
		} else {
			fmt.Fprintf(h, "%s:missing\n", p)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

type guardKeptScan struct {
	At     uint64            `json:"at"`
	Base   string            `json:"base"`
	States map[string]string `json:"states"`
	Scan   any               `json:"scan"`
}

func guardChangedCheckouts(read, now map[string]string) []string {
	var changed []string
	for given, st := range now {
		if read[given] != st {
			changed = append(changed, given)
		}
	}
	sort.Strings(changed)
	return changed
}

func guardMergeCheckouts(scan, some any) {
	scanObj, ok := scan.(map[string]any)
	if !ok {
		return
	}
	all, ok := scanObj["checkouts"].([]any)
	if !ok {
		return
	}
	someObj, ok := some.(map[string]any)
	if !ok {
		return
	}
	incoming, ok := someObj["checkouts"].([]any)
	if !ok {
		return
	}
	pathOf := func(v any) string {
		if m, ok := v.(map[string]any); ok {
			if p, ok := m["path"].(string); ok {
				return p
			}
		}
		return ""
	}
	for _, c := range incoming {
		cp := pathOf(c)
		replaced := false
		for i, old := range all {
			if pathOf(old) == cp {
				all[i] = c
				replaced = true
				break
			}
		}
		if !replaced {
			all = append(all, c)
		}
	}
	scanObj["checkouts"] = all
}

func guardScanHereKept() (*guardHeldScan, int, error) {
	path := filepath.Join(guardHome(), guardKeptScanRel)
	now := bridgeNow()
	tool := ""
	if local, err := bridgeLocal(guardCapScan); err == nil {
		tool = local.Program
	}
	base := fmt.Sprintf("%d:%s", now/86400, guardStampFiles([]string{
		guardSettingsPath(""),
		fleetfile.OwnFile("repos.toml"),
		tool,
	}))
	stateOf := func(given string) string {
		return guardStampFiles(guardGitState(guardExpand(given)))
	}
	var kept *guardKeptScan
	if raw, err := os.ReadFile(path); err == nil {
		var k guardKeptScan
		if json.Unmarshal(raw, &k) == nil && k.Base == base && now >= k.At && now-k.At < guardRescanEvery {
			kept = &k
		}
	}
	var scan any
	var at uint64
	var states map[string]string
	var reused int
	if kept != nil {
		states = make(map[string]string, len(kept.States))
		for given := range kept.States {
			states[given] = stateOf(given)
		}
		changed := guardChangedCheckouts(kept.States, states)
		if len(changed) == 0 {
			held, err := guardReadHeldScan(kept.Scan)
			if err != nil {
				return nil, 0, err
			}
			return held, len(states), nil
		}
		answer, err := guardAskScanHere(changed)
		if err != nil || answer == nil {
			return nil, 0, err
		}
		guardMergeCheckouts(kept.Scan, answer)
		scan, at, reused = kept.Scan, kept.At, len(kept.States)-len(changed)
	} else {
		answer, err := guardAskScanHere(nil)
		if err != nil || answer == nil {
			return nil, 0, err
		}
		held, err := guardReadHeldScan(answer)
		if err != nil {
			return nil, 0, err
		}
		states = make(map[string]string, len(held.Checkouts))
		for _, c := range held.Checkouts {
			states[c.Path] = stateOf(c.Path)
		}
		scan, at, reused = answer, now, 0
	}
	held, err := guardReadHeldScan(scan)
	if err != nil {
		return nil, 0, err
	}
	saved := guardKeptScan{At: at, Base: base, States: states, Scan: scan}
	if raw, err := json.Marshal(saved); err == nil {
		if os.MkdirAll(filepath.Dir(path), 0o755) == nil {
			tmp := fmt.Sprintf("%s.%d.part", path, os.Getpid())
			if os.WriteFile(tmp, raw, 0o644) == nil {
				if err := os.Rename(tmp, path); err != nil {
					_ = os.Remove(tmp)
				}
			}
		}
	}
	return held, reused, nil
}

func guardScanReportFromHeld(device string, held *guardHeldScan, here bool) guardScanReport {
	by := guardHeldBy()
	rf := held.RulesFile
	repos := 0
	commits := 0
	for _, c := range held.Checkouts {
		if c.State == "ok" {
			repos++
		}
		commits += c.PushedCommits
	}
	rep := guardScanReport{
		SchemaVersion:  guardSchema,
		Device:         device,
		Since:          held.Since,
		Repositories:   repos,
		Commits:        commits,
		Findings:       []guardPushedFinding{},
		WrongRemotes:   []guardGuardedRepo{},
		Unhooked:       []guardGuardedRepo{},
		HookInstalled:  true,
		HookCurrent:    true,
		HeldBy:         &by,
		RulesFile:      &rf,
		RulesFileFound: held.RulesFileFound,
	}
	if here {
		dir := guardHooksDir()
		rep.HookInstalled = guardHookInstalled(dir)
		rep.HookCurrent = guardHookCurrent(dir)
	}
	for _, c := range held.Checkouts {
		if c.State != "ok" {
			continue
		}
		repository := c.Repository
		if repository == "" {
			repository = c.Path
		}
		var origin *string
		for _, r := range c.Remotes {
			if r.Name == "origin" {
				origin = r.URL
				break
			}
		}
		for _, r := range c.Forbidden {
			rep.WrongRemotes = append(rep.WrongRemotes, guardGuardedRepo{
				Path:    repository,
				PushURL: r.URL,
				Allowed: false,
			})
		}
		if c.Hook != nil && !c.Hook.doesRun() {
			hp := deref(c.Hook.HooksPath)
			rep.Unhooked = append(rep.Unhooked, guardGuardedRepo{
				Path:      repository,
				PushURL:   origin,
				Allowed:   true,
				HooksPath: &hp,
			})
		}
		for _, f := range c.PushedFindings {
			rep.Findings = append(rep.Findings, guardPushedFinding{
				Repository: repository,
				Remote:     origin,
				Commit:     f.Commit,
				Place:      f.Place,
				Found:      f.Shown,
			})
		}
		if c.Hygiene != nil && len(c.Hygiene.Reminders) > 0 {
			rep.Reminders = append(rep.Reminders, guardRepoReminders{
				Repository: repository,
				Reminders:  c.Hygiene.Reminders,
			})
		}
	}
	return rep
}

func guardScanPushed(config, since string) (guardScanReport, error) {
	held, err := guardHeldScanHere(since)
	if err != nil {
		return guardScanReport{}, err
	}
	if held != nil {
		return guardScanReportFromHeld(platform.DeviceName(""), held, true), nil
	}
	return guardScanOwn(config, since)
}

func guardScanOwn(config, since string) (guardScanReport, error) {
	file, err := guardLoad(guardSettingsPath(config))
	if err != nil {
		return guardScanReport{}, err
	}
	if since == "" {
		since = guardScanSince
	} else if len(since) == 10 {
		bareDay := true
		for i := 0; i < len(since); i++ {
			c := since[i]
			if !((c >= '0' && c <= '9') || c == '-') {
				bareDay = false
				break
			}
		}
		if bareDay {
			since = since + " 00:00"
		}
	}
	fleet := guardFleetHosts()
	var repos []string
	guardRepositoriesUnder(filepath.Join(guardHome(), guardScanRoot), guardScanDepth, &repos)
	sinceArg := "--since=" + since
	findings := []guardPushedFinding{}
	wrongRemotes := []guardGuardedRepo{}
	unhooked := []guardGuardedRepo{}
	commits := 0
	for _, repo := range repos {
		var url *string
		if folder := guardFolderOf(file, repo); folder != nil {
			g := guardGuardedRepoFor(repo, folder, fleet)
			url = g.PushURL
			if g.HooksPath != nil {
				unhooked = append(unhooked, g)
			}
			if !g.Allowed {
				wrongRemotes = append(wrongRemotes, g)
			}
		}
		n, found, err := guardScanGit(repo, []string{"--remotes", sinceArg}, file)
		if err != nil {
			continue
		}
		if len(found) > 0 && url == nil {
			url = guardPushURL(repo, "origin")
		}
		commits += n
		for _, f := range found {
			findings = append(findings, guardPushedFinding{
				Repository: repo,
				Remote:     url,
				Commit:     f.Commit,
				Place:      f.Place,
				Found:      f.Found,
			})
		}
	}
	dir := guardHooksDir()
	return guardScanReport{
		SchemaVersion: guardSchema,
		Device:        platform.DeviceName(""),
		Since:         since,
		Repositories:  len(repos),
		Commits:       commits,
		Findings:      findings,
		WrongRemotes:  wrongRemotes,
		Unhooked:      unhooked,
		HookInstalled: guardHookInstalled(dir),
		HookCurrent:   guardHookCurrent(dir),
	}, nil
}

type guardDeviceScan struct {
	Device string
	Status string // "ok", "off", "offline", "error", "data stays", ...
	Detail string
	Report *guardScanReport
}

func guardFleetScans(config string, every uint64) []guardDeviceScan {
	here := platform.DeviceName("")
	keep := newBridgeKeep(
		"guard-scan",
		every,
		fmt.Sprintf("%d:%s", bridgeNow()/86400, guardStampFiles([]string{
			guardSettingsPath(""),
			fleetfile.OwnFile("repos.toml"),
		})),
	)
	var local guardDeviceScan
	var remote []bridgeFleetAnswer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		held, reused, err := guardScanHereKept()
		switch {
		case err != nil:
			local = guardDeviceScan{Device: here, Status: "error", Detail: err.Error()}
		case held != nil:
			rep := guardScanReportFromHeld(here, held, true)
			rep.Reused = reused
			local = guardDeviceScan{Device: here, Status: "ok", Report: &rep}
		default:
			rep, err := guardScanOwn("", "")
			if err != nil {
				local = guardDeviceScan{Device: here, Status: "error", Detail: err.Error()}
			} else {
				local = guardDeviceScan{Device: here, Status: "ok", Report: &rep}
			}
		}
	}()
	go func() {
		defer wg.Done()
		answers, err := bridgeAskFleet(config, guardCapScan, nil, guardScanTimeout, here, keep)
		if err == nil {
			remote = answers
		}
	}()
	wg.Wait()

	scans := make([]guardDeviceScan, 0, 1+len(remote))
	scans = append(scans, local)
	for _, ans := range remote {
		if ans.Refused != nil {
			status, detail := ans.Refused.statusDetail()
			scans = append(scans, guardDeviceScan{Device: ans.Device, Status: status, Detail: detail})
			continue
		}
		held, err := guardReadHeldScan(ans.Answer.JSON)
		if err != nil {
			scans = append(scans, guardDeviceScan{Device: ans.Device, Status: "error", Detail: err.Error()})
			continue
		}
		rep := guardScanReportFromHeld(ans.Device, held, false)
		rep.askedAgo = ans.Age
		scans = append(scans, guardDeviceScan{Device: ans.Device, Status: "ok", Report: &rep})
	}
	return scans
}
