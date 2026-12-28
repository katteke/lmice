package main

// `lmice handover purge`, its extras (`[handover.purge]`: folders, Docker
// containers and volumes, Forgejo repositories, and system extras via
// `lmice handover-system`), and cleanup of lmice's own bootstrap profiles
// (`~/.config/linuxmice/*.profile`).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fleetfile"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/internal/vault"
)

const (
	handoverForgejoOutput = 16 * 1024 * 1024
	handoverForgejoPages  = 400
)

func handoverItem(kind, name, state, detail string) HandoverExtra {
	return HandoverExtra{
		Kind:   kind,
		Name:   name,
		State:  state,
		Detail: detail,
		Heads:  []HandoverHead{},
	}
}

func handoverFirstLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			rs := []rune(t)
			if len(rs) > 300 {
				return string(rs[:300])
			}
			return t
		}
	}
	return "no answer"
}

// handoverDeleteRetired deletes one of LinuxMice's own moved-aside folders.
// Files a container wrote as root inside the user's folders cannot be deleted
// by the user: then the folder is given back to the user with
// `sudo -n chown -R --no-dereference`, only inside ~/.local/share/linuxmice/retired.
func handoverDeleteRetired(copyPath string) error {
	err := os.RemoveAll(copyPath)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrPermission) {
		return err
	}
	retiredBase, rerr := handoverRetiredDir()
	if rerr != nil {
		return err
	}
	retired, rerr := filepath.EvalSymlinks(retiredBase)
	if rerr != nil {
		return err
	}
	resolved, rerr := filepath.EvalSymlinks(copyPath)
	if rerr != nil {
		return err
	}
	rel, rerr := filepath.Rel(retired, resolved)
	if rerr != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return err
	}
	user := os.Getenv("USER")
	cmd := exec.Command("sudo", "-n", "chown", "-R", "--no-dereference", user+":", "--", resolved)
	if cerr := cmd.Run(); cerr != nil {
		return fmt.Errorf("%v: some files there belong to root (a container wrote them) and this account has no passwordless sudo to take them back; run: sudo chown -R %s: %s", err, user, resolved)
	}
	return os.RemoveAll(resolved)
}

// ---------------------------------------------------------------- extras

func handoverLook(home string, extras *HandoverExtras, commits map[string]bool) []HandoverExtra {
	found := make([]HandoverExtra, 0, len(extras.Containers)+len(extras.Volumes)+len(extras.Folders)+len(extras.Forgejo))
	for _, name := range extras.Containers {
		found = append(found, handoverLookContainer(name))
	}
	for _, name := range extras.Volumes {
		found = append(found, handoverLookVolume(name, extras.Containers))
	}
	for _, folder := range extras.Folders {
		found = append(found, handoverLookFolder(home, folder))
	}
	fg, fgErrState, fgErrDetail := handoverLoadForge(home, extras)
	for _, repo := range extras.Forgejo {
		found = append(found, handoverLookForgejo(fg, fgErrState, fgErrDetail, repo, commits))
	}
	return found
}

func handoverLookOne(home string, extras *HandoverExtras, commits map[string]bool, kind, name string) HandoverExtra {
	switch kind {
	case "container":
		return handoverLookContainer(name)
	case "volume":
		return handoverLookVolume(name, extras.Containers)
	case "folder":
		return handoverLookFolder(home, name)
	default:
		fg, fgErrState, fgErrDetail := handoverLoadForge(home, extras)
		return handoverLookForgejo(fg, fgErrState, fgErrDetail, name, commits)
	}
}

// handoverDocker runs docker, falling back to `sudo -n docker` on permission
// denied. Returns (ran, found, err) where found==false means no docker binary.
func handoverDocker(args ...string) (ran, bool, error) {
	r := handoverRunLocal("docker", args, "", 1<<20, 2*time.Minute)
	if !r.Started && r.Err != nil {
		if errors.Is(r.Err, exec.ErrNotFound) {
			return ran{}, false, nil
		}
		return ran{}, false, r.Err
	}
	if r.Code != 0 && strings.Contains(r.Stderr, "permission denied") {
		sudoArgs := append([]string{"-n", "docker"}, args...)
		again := handoverRunLocal("sudo", sudoArgs, "", 1<<20, 2*time.Minute)
		if again.Started && (again.Code == 0 || !strings.Contains(again.Stderr, "password")) {
			return again, true, nil
		}
	}
	return r, true, nil
}

func handoverDockerInspect(what, name, format string) (string, bool, error) {
	r, ok, err := handoverDocker(what, "inspect", "--format", format, name)
	if err != nil || !ok {
		return "", false, err
	}
	if r.Code == 0 && !r.TimedOut {
		return strings.TrimSpace(r.Stdout), true, nil
	}
	if strings.Contains(strings.ToLower(r.Stderr), "no such") {
		return "", false, nil
	}
	return "", false, fmt.Errorf("docker %s inspect: %s", what, handoverFirstLine(r.Stderr))
}

func handoverContainerHere(name string) (id, status string, ok bool, err error) {
	answer, found, err := handoverDockerInspect("container", name, "{{.Id}} {{.Name}} {{.State.Status}}")
	if err != nil || !found {
		return "", "", false, err
	}
	words := strings.Fields(answer)
	if len(words) < 2 {
		return "", "", false, nil
	}
	cid, named := words[0], words[1]
	st := ""
	if len(words) >= 3 {
		st = words[2]
	}
	if (named == "/"+name || named == name) && len(cid) == 64 && handoverIsHex(cid) {
		return cid, st, true, nil
	}
	return "", "", false, nil
}

func handoverLookContainer(name string) HandoverExtra {
	_, status, ok, err := handoverContainerHere(name)
	if err != nil {
		return handoverItem("container", name, "unknown", err.Error())
	}
	if !ok {
		return handoverItem("container", name, "gone", "not on this device")
	}
	return handoverItem("container", name, "present", status)
}

func handoverVolumeUsers(name string) ([]string, error) {
	r, ok, err := handoverDocker("ps", "--all", "--no-trunc", "--filter", "volume="+name, "--format", "{{.Names}} {{.Mounts}}")
	if err != nil || !ok {
		return nil, err
	}
	if r.Code != 0 || r.TimedOut {
		return nil, fmt.Errorf("docker ps: %s", handoverFirstLine(r.Stderr))
	}
	var users []string
	for _, raw := range strings.Split(r.Stdout, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		names, mounts, _ := strings.Cut(line, " ")
		for _, m := range strings.Split(mounts, ",") {
			if strings.TrimSpace(m) == name {
				users = append(users, names)
				break
			}
		}
	}
	return users, nil
}

func handoverLookVolume(name string, purged []string) HandoverExtra {
	foundName, ok, err := handoverDockerInspect("volume", name, "{{.Name}}")
	if err != nil {
		return handoverItem("volume", name, "unknown", err.Error())
	}
	if !ok || foundName != name {
		return handoverItem("volume", name, "gone", "not on this device")
	}
	users, err := handoverVolumeUsers(name)
	if err != nil {
		return handoverItem("volume", name, "unknown", err.Error())
	}
	var others []string
	for _, user := range users {
		inPurged := false
		for _, one := range strings.Split(user, ",") {
			for _, c := range purged {
				if c == one {
					inPurged = true
					break
				}
			}
		}
		if !inPurged {
			others = append(others, user)
		}
	}
	if len(others) > 0 {
		return handoverItem("volume", name, "refused", fmt.Sprintf("in use by %s, which this purge does not delete", strings.Join(others, ", ")))
	}
	if len(users) == 0 {
		return handoverItem("volume", name, "present", "no container uses it")
	}
	return handoverItem("volume", name, "present", fmt.Sprintf("used by %s, deleted first", strings.Join(users, ", ")))
}

func handoverOwnFolders() []string {
	var out []string
	if p, err := handoverSettingsPath(); err == nil {
		out = append(out, filepath.Dir(p))
	}
	if p, err := handoverStateDir("x"); err == nil {
		out = append(out, filepath.Dir(filepath.Dir(p)))
	}
	if p, err := handoverRetiredDir(); err == nil {
		out = append(out, filepath.Dir(p))
	}
	return out
}

func handoverPathContains(parent, child string) bool {
	p := filepath.Clean(parent)
	c := filepath.Clean(child)
	return c == p || strings.HasPrefix(c, p+string(filepath.Separator))
}

type handoverTally struct {
	files      uint64
	bytes      uint64
	unreadable uint64
	checkout   string
}

func handoverTallyDir(dir string, t *handoverTally) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.unreadable++
		return
	}
	for _, e := range entries {
		if e.Name() == ".git" {
			t.checkout = dir
			return
		}
		p := filepath.Join(dir, e.Name())
		info, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if info.IsDir() {
			handoverTallyDir(p, t)
			if t.checkout != "" {
				return
			}
		} else {
			t.files++
			t.bytes += uint64(info.Size())
		}
	}
}

func handoverLookFolder(home, folder string) HandoverExtra {
	say := func(state, detail string) HandoverExtra {
		return handoverItem("folder", folder, state, detail)
	}
	rel, err := handoverRelative(folder)
	if err != nil {
		return say("refused", err.Error())
	}
	parts := strings.Split(rel, "/")
	at := home
	for i, part := range parts {
		at = filepath.Join(at, part)
		shown := "~/" + strings.Join(parts[:i+1], "/")
		last := i+1 == len(parts)
		info, lerr := os.Lstat(at)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return say("gone", "not on this device")
			}
			return say("unknown", fmt.Sprintf("%s: %v", shown, lerr))
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return say("refused", fmt.Sprintf("%s is a link; purge never follows one", shown))
		}
		if !info.IsDir() {
			if last {
				return say("refused", "not a folder (purge deletes folders only)")
			}
			return say("gone", "not on this device")
		}
	}
	for i := len(parts) - 1; i >= 0; i-- {
		sub := strings.Join(parts[:i+1], "/")
		if _, lerr := os.Lstat(filepath.Join(home, filepath.FromSlash(sub), ".git")); lerr == nil {
			return say("refused", fmt.Sprintf("~/%s is a git checkout; a checkout goes in paths, where the receiver's receipt checks its commits", sub))
		}
	}
	for _, own := range handoverOwnFolders() {
		if handoverPathContains(at, own) || handoverPathContains(own, at) {
			return say("refused", fmt.Sprintf("it is in or holds lmice's own %s", own))
		}
	}
	var t handoverTally
	handoverTallyDir(at, &t)
	if t.checkout != "" {
		relCheck := t.checkout
		if r, rerr := filepath.Rel(home, t.checkout); rerr == nil {
			relCheck = filepath.ToSlash(r)
		}
		return say("refused", fmt.Sprintf("it holds the git checkout ~/%s; a checkout goes in paths, where the receiver's receipt checks its commits", relCheck))
	}
	unread := ""
	if t.unreadable > 0 {
		unread = fmt.Sprintf(", %d folder(s) this user cannot read", t.unreadable)
	}
	return say("present", fmt.Sprintf("%d file(s), %s%s", t.files, handoverHuman(t.bytes), unread))
}

// ---------------------------------------------------------------- Forgejo rules & API

type handoverRulesFile struct {
	Repo []handoverRule `toml:"repo"`
}

type handoverRule struct {
	Name    string   `toml:"name"`
	Remotes []string `toml:"remotes"`
	Note    string   `toml:"note"`
	Push    any      `toml:"push"`
}

func (r handoverRule) movedOff() bool {
	s, ok := r.Push.(string)
	return ok && s == "nowhere"
}

func handoverRemoteRepository(url string) (string, bool) {
	var p string
	if _, rest, ok := strings.Cut(url, "://"); ok {
		_, after, ok := strings.Cut(rest, "/")
		if !ok {
			return "", false
		}
		p = after
	} else if strings.HasPrefix(url, "/") {
		p = url
	} else if _, after, ok := strings.Cut(url, ":"); ok {
		p = after
	} else {
		return "", false
	}
	var parts []string
	for _, part := range strings.Split(p, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) < 2 {
		return "", false
	}
	owner := parts[len(parts)-2]
	name := strings.TrimSuffix(parts[len(parts)-1], ".git")
	return strings.ToLower(owner + "/" + name), true
}

func handoverCoveringRule(rules []handoverRule, repository string) *handoverRule {
	wanted := strings.ToLower(repository)
	name := wanted
	if i := strings.LastIndexByte(wanted, '/'); i >= 0 {
		name = wanted[i+1:]
	}
	for i := range rules {
		r := &rules[i]
		if strings.EqualFold(r.Name, name) {
			return r
		}
		for _, remote := range r.Remotes {
			if found, ok := handoverRemoteRepository(remote); ok && found == wanted {
				return r
			}
		}
	}
	return nil
}

type handoverForge struct {
	url   string
	token string
	rules []handoverRule
}

func handoverLoadForge(home string, extras *HandoverExtras) (*handoverForge, string, string) {
	if len(extras.Forgejo) == 0 {
		return nil, "gone", ""
	}
	shown := extras.ForgejoTokenFile
	rel, err := handoverRelative(shown)
	if err != nil {
		return nil, "refused", err.Error()
	}
	tokenPath := filepath.Join(home, filepath.FromSlash(rel))
	if _, err := os.Lstat(tokenPath); err != nil {
		return nil, "elsewhere", fmt.Sprintf("no token file %s on this device; the purge on the device that holds it deletes it", shown)
	}
	rulesPath := fleetfile.OwnFile("repos.toml")
	rawRules, err := os.ReadFile(rulesPath)
	if err != nil {
		return nil, "refused", fmt.Sprintf("the fleet's repository rules (%s) cannot be read; a Forgejo repository is deleted only when no rule there covers it", rulesPath)
	}
	doc, err := toml.Parse(string(rawRules))
	if err != nil {
		return nil, "refused", fmt.Sprintf("the fleet's repository rules (%s) cannot be read; a Forgejo repository is deleted only when no rule there covers it", rulesPath)
	}
	var rf handoverRulesFile
	if _, err := toml.Decode(doc, &rf); err != nil {
		return nil, "refused", fmt.Sprintf("the fleet's repository rules (%s) cannot be read; a Forgejo repository is deleted only when no rule there covers it", rulesPath)
	}
	url := strings.TrimSpace(os.Getenv("LMICE_FORGEJO_URL"))
	if url == "" {
		if loaded, lerr := loadFleetFile(); lerr == nil {
			url = strings.TrimSpace(loaded.File.Fleet.ForgejoURL)
		}
	}
	url = strings.TrimRight(url, "/")
	tokenRaw, _ := os.ReadFile(tokenPath)
	token := strings.TrimSpace(string(tokenRaw))
	return &handoverForge{url: url, token: token, rules: rf.Repo}, "", ""
}

func handoverForgejoRequest(fg *handoverForge, method, repository, rest string) (int, []byte, error) {
	if !(strings.HasPrefix(fg.url, "http://") || strings.HasPrefix(fg.url, "https://")) {
		return 0, nil, fmt.Errorf("no usable forgejo_url in the fleet file's [fleet] (got %q)", fg.url)
	}
	for i := 0; i < len(fg.url); i++ {
		b := fg.url[i]
		if b <= 0x20 || b >= 0x7f || b == '"' || b == '\\' {
			return 0, nil, fmt.Errorf("no usable forgejo_url in the fleet file's [fleet] (got %q)", fg.url)
		}
	}
	if fg.token == "" {
		return 0, nil, errors.New("the token file holds no Forgejo token")
	}
	for i := 0; i < len(fg.token); i++ {
		b := fg.token[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.') {
			return 0, nil, errors.New("the token file holds no Forgejo token")
		}
	}
	if _, _, err := handoverForgejoName(repository); err != nil {
		return 0, nil, err
	}
	reqURL := fmt.Sprintf("%s/api/v1/repos/%s%s", fg.url, repository, rest)
	req, err := http.NewRequest(method, reqURL, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("Forgejo at %s could not be reached: %s", fg.url, strings.ReplaceAll(err.Error(), fg.token, "[token]"))
	}
	req.Header.Set("Authorization", "token "+fg.token)
	req.Header.Set("User-Agent", userAgent())
	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("Forgejo at %s could not be reached: %s", fg.url, strings.ReplaceAll(err.Error(), fg.token, "[token]"))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, handoverForgejoOutput+1))
	if err != nil {
		return 0, nil, fmt.Errorf("Forgejo at %s could not be reached: %s", fg.url, strings.ReplaceAll(err.Error(), fg.token, "[token]"))
	}
	if len(body) > handoverForgejoOutput {
		return 0, nil, fmt.Errorf("Forgejo at %s answered more than %s", fg.url, handoverHuman(handoverForgejoOutput))
	}
	return resp.StatusCode, body, nil
}

func handoverIsCommitID(id string) bool {
	return (len(id) == 40 || len(id) == 64) && handoverIsHex(id)
}

func handoverForgejoHeads(fg *handoverForge, repository string) ([]HandoverHead, error) {
	heads := []HandoverHead{}
	specs := []struct {
		kind, list, field string
	}{
		{"branch", "branches", "id"},
		{"tag", "tags", "sha"},
	}
	for _, sp := range specs {
		for page := 1; ; page++ {
			if page > handoverForgejoPages {
				return nil, fmt.Errorf("Forgejo lists more than %d pages of %s", handoverForgejoPages, sp.list)
			}
			code, body, err := handoverForgejoRequest(fg, http.MethodGet, repository, fmt.Sprintf("/%s?limit=50&page=%d", sp.list, page))
			if err != nil {
				return nil, err
			}
			if code != http.StatusOK {
				return nil, fmt.Errorf("%s answered HTTP %d for its %s", fg.url, code, sp.list)
			}
			var items []map[string]any
			if err := json.Unmarshal(body, &items); err != nil {
				return nil, fmt.Errorf("%s's list of %s is not JSON: %w", fg.url, sp.list, err)
			}
			if len(items) == 0 {
				break
			}
			for _, it := range items {
				name, _ := it["name"].(string)
				commitObj, _ := it["commit"].(map[string]any)
				commit, _ := commitObj[sp.field].(string)
				if name == "" || !handoverIsCommitID(commit) {
					return nil, fmt.Errorf("%s's list of %s names one without a commit id", fg.url, sp.list)
				}
				heads = append(heads, HandoverHead{
					Kind:      sp.kind,
					Name:      name,
					Commit:    strings.ToLower(commit),
					Confirmed: false,
				})
			}
		}
	}
	return heads, nil
}

func handoverHeadsCount(heads []HandoverHead) string {
	branches, tags := 0, 0
	for _, h := range heads {
		switch h.Kind {
		case "branch":
			branches++
		case "tag":
			tags++
		}
	}
	bSuf, tSuf := "es", "s"
	if branches == 1 {
		bSuf = ""
	}
	if tags == 1 {
		tSuf = ""
	}
	return fmt.Sprintf("%d branch%s and %d tag%s", branches, bSuf, tags, tSuf)
}

func handoverHeadLine(h HandoverHead) string {
	short := h.Commit
	if len(short) > 12 {
		short = short[:12]
	}
	return fmt.Sprintf("%s %s (%s)", h.Kind, h.Name, short)
}

func handoverLookForgejo(fg *handoverForge, fgErrState, fgErrDetail, repository string, commits map[string]bool) HandoverExtra {
	say := func(state, detail string) HandoverExtra {
		return handoverItem("forgejo", repository, state, detail)
	}
	if fg == nil {
		return say(fgErrState, fgErrDetail)
	}
	movedOff := ""
	if rule := handoverCoveringRule(fg.rules, repository); rule != nil {
		if !rule.movedOff() {
			note := ""
			if rule.Note != "" {
				note = ": " + rule.Note
			}
			return say("refused", fmt.Sprintf("the fleet's repos.toml has a rule for it (%s%s); its home is there, so a handover never deletes it (only a rule with push = \"nowhere\" lets it go, once received)", rule.Name, note))
		}
		movedOff = fmt.Sprintf("; the fleet's repos.toml rule %s says push = \"nowhere\": the owner moved it off this fleet's servers", rule.Name)
	}
	code, body, err := handoverForgejoRequest(fg, http.MethodGet, repository, "")
	if err != nil {
		return say("unknown", err.Error())
	}
	switch code {
	case http.StatusOK:
	case http.StatusNotFound:
		return say("gone", "not on "+fg.url)
	default:
		return say("unknown", fmt.Sprintf("%s answered HTTP %d", fg.url, code))
	}
	heads, err := handoverForgejoHeads(fg, repository)
	if err != nil {
		return say("unknown", fmt.Sprintf("its branches and tags could not be read: %v", err))
	}
	var lacking []HandoverHead
	for i := range heads {
		heads[i].Confirmed = commits[heads[i].Commit]
		if !heads[i].Confirmed {
			lacking = append(lacking, heads[i])
		}
	}
	var repoMeta struct {
		Empty bool `json:"empty"`
	}
	_ = json.Unmarshal(body, &repoMeta)
	var found HandoverExtra
	switch {
	case len(heads) == 0 && !repoMeta.Empty:
		found = say("unknown", fmt.Sprintf("%s lists no branch or tag of it, yet does not call it empty", fg.url))
	case len(heads) == 0:
		found = say("present", fmt.Sprintf("on %s; empty: no branch or tag to receive%s", fg.url, movedOff))
	case len(lacking) == 0:
		found = say("present", fmt.Sprintf("on %s; received: a receipt holds the commit of each of its %s%s", fg.url, handoverHeadsCount(heads), movedOff))
	default:
		limit := min(len(lacking), 5)
		names := make([]string, limit)
		for i := 0; i < limit; i++ {
			names[i] = handoverHeadLine(lacking[i])
		}
		more := ""
		if len(lacking) > 5 {
			more = fmt.Sprintf(" and %d more", len(lacking)-5)
		}
		found = say("refused", fmt.Sprintf("not received: no receipt holds %d of its %s: %s%s; the receiver keeps a clone with every branch and tag and sends its receipt (the checklist lists each head)%s",
			len(lacking), handoverHeadsCount(heads), strings.Join(names, ", "), more, movedOff))
	}
	found.Heads = heads
	found.URL = fmt.Sprintf("%s/%s.git", fg.url, repository)
	return found
}

func handoverDeleteExtra(home string, extras *HandoverExtras, commits map[string]bool, found *HandoverExtra) (string, error) {
	again := handoverLookOne(home, extras, commits, found.Kind, found.Name)
	switch again.State {
	case "present":
	case "gone":
		return "already gone", nil
	case "unknown":
		return "", fmt.Errorf("could not be checked: %s", again.Detail)
	default:
		return "", fmt.Errorf("%s: %s", again.State, again.Detail)
	}
	switch found.Kind {
	case "container":
		id, _, ok, err := handoverContainerHere(found.Name)
		if err != nil {
			return "", err
		}
		if !ok {
			return "already gone", nil
		}
		r, hasDocker, err := handoverDocker("rm", "--force", id)
		if err != nil {
			return "", err
		}
		if !hasDocker {
			return "", errors.New("docker is not here")
		}
		if r.Code != 0 || r.TimedOut {
			return "", fmt.Errorf("docker rm: %s", handoverFirstLine(r.Stderr))
		}
	case "volume":
		users, err := handoverVolumeUsers(found.Name)
		if err != nil {
			return "", err
		}
		if len(users) > 0 {
			return "", fmt.Errorf("still in use by %s", strings.Join(users, ", "))
		}
		r, hasDocker, err := handoverDocker("volume", "rm", found.Name)
		if err != nil {
			return "", err
		}
		if !hasDocker {
			return "", errors.New("docker is not here")
		}
		if r.Code != 0 || r.TimedOut {
			return "", fmt.Errorf("docker volume rm: %s", handoverFirstLine(r.Stderr))
		}
	case "folder":
		rel, err := handoverRelative(found.Name)
		if err != nil {
			return "", err
		}
		if err := os.RemoveAll(filepath.Join(home, filepath.FromSlash(rel))); err != nil {
			return "", err
		}
	default:
		fg, _, fgErrDetail := handoverLoadForge(home, extras)
		if fg == nil {
			return "", errors.New(fgErrDetail)
		}
		code, _, err := handoverForgejoRequest(fg, http.MethodDelete, found.Name, "")
		if err != nil {
			return "", err
		}
		switch code {
		case http.StatusNoContent, http.StatusOK:
		case http.StatusNotFound:
			return "already gone", nil
		default:
			return "", fmt.Errorf("%s answered HTTP %d", fg.url, code)
		}
	}
	return "deleted", nil
}

func handoverPurgeProblem(state *HandoverDeviceState) string {
	var problems []string
	refused := false
	for _, ex := range state.Extras {
		if ex.State == "refused" {
			refused = true
		}
		if ex.State == "refused" || strings.HasPrefix(ex.Result, "failed") {
			why := ex.Result
			if why == "" {
				why = ex.Detail
			}
			problems = append(problems, fmt.Sprintf("%s %s: %s", ex.Kind, ex.Name, why))
		}
	}
	if len(problems) == 0 {
		return ""
	}
	prefix := "not all purged:"
	if refused {
		prefix = "nothing purged, extras refused:"
	}
	return fmt.Sprintf("%s handover %s on %s: %s", prefix, state.Name, state.Device, strings.Join(problems, "; "))
}

func handoverPurgeQuestion(name, device string, looked *HandoverDeviceState) string {
	if looked != nil {
		var present []string
		for _, ex := range looked.Extras {
			if ex.State == "present" {
				present = append(present, ex.Kind+" "+ex.Name)
			}
		}
		if len(present) == 0 {
			return fmt.Sprintf("Delete for good what handover %s left on %s: the moved-aside copies, the packages and its state, and none of the extras [handover.purge] names, as none is still there?", name, device)
		}
		return fmt.Sprintf("Delete for good what handover %s left on %s: the moved-aside copies, the packages and its state, and the %d extra(s) of [handover.purge] still there (%s)?",
			name, device, len(present), strings.Join(present, ", "))
	}
	var extras HandoverExtras
	if def, err := handoverDefinition(name); err == nil {
		extras = def.Purge
	}
	counts := []struct {
		n    int
		what string
	}{
		{len(extras.Folders), "folder(s)"},
		{len(extras.Containers), "Docker container(s)"},
		{len(extras.Volumes), "Docker volume(s)"},
		{len(extras.Forgejo), "Forgejo repositor(ies)"},
		{len(extras.Units), "system unit(s)"},
		{len(extras.Files), "file(s)"},
		{len(extras.Images), "Docker image(s)"},
	}
	var counted []string
	for _, c := range counts {
		if c.n > 0 {
			counted = append(counted, fmt.Sprintf("%d %s", c.n, c.what))
		}
	}
	extra := ""
	if len(counted) > 0 {
		extra = fmt.Sprintf(", and of the %s [handover.purge] names, the ones still there", strings.Join(counted, ", "))
	}
	return fmt.Sprintf("Delete for good what handover %s left on %s: the moved-aside copies, the packages and its state%s?", name, device, extra)
}

func handoverPurgeHere(name string, rels, extra []string, extras *HandoverExtras) (HandoverDeviceState, error) {
	home, err := handoverHome()
	if err != nil {
		return HandoverDeviceState{}, err
	}
	for _, rel := range rels {
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(rel))); err == nil {
			return HandoverDeviceState{}, fmt.Errorf("not purged: the paths are still here; clear them first (lmice handover clear %s)", name)
		}
	}
	statePath, err := handoverStateDir(name)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	receipts := handoverLoadReceipts(statePath)
	found := handoverLook(home, extras, receipts.commits)
	refused := 0
	for _, ex := range found {
		if ex.State == "refused" {
			refused++
		}
	}
	if refused > 0 {
		sc, err := handoverScanLocal(name, rels, extra)
		if err != nil {
			return HandoverDeviceState{}, err
		}
		state := sc.state
		state.Extras = found
		if m, merr := handoverMentions(rels, extras.Forgejo); merr == nil {
			state.Settings = m
		}
		state.Result = fmt.Sprintf("not purged, nothing was deleted: %d extra(s) refused, each says why (a Forgejo repository not received waits for the receiver's receipt; anything else comes out of handover %s's [handover.purge] in handover.toml)", refused, name)
		return state, nil
	}
	var deleted []string
	copies, err := handoverRetiredCopies(name)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	for _, copyPath := range copies {
		if err := handoverDeleteRetired(copyPath); err != nil {
			return HandoverDeviceState{}, fmt.Errorf("delete %s: %w", copyPath, err)
		}
		deleted = append(deleted, copyPath)
	}
	for _, pack := range handoverLoadPacks(statePath) {
		readmeRaw, err := os.ReadFile(filepath.Join(pack.Dir, "README.txt"))
		if err != nil || !strings.Contains(string(readmeRaw), "package "+pack.ID) {
			continue
		}
		tarPath := pack.Dir + ".tar"
		if handoverIsPackageTar(tarPath) {
			if err := os.Remove(tarPath); err != nil {
				return HandoverDeviceState{}, fmt.Errorf("delete %s: %w", tarPath, err)
			}
			deleted = append(deleted, tarPath)
		}
		if err := os.RemoveAll(pack.Dir); err != nil {
			return HandoverDeviceState{}, fmt.Errorf("delete %s: %w", pack.Dir, err)
		}
		deleted = append(deleted, pack.Dir)
	}
	failed := 0
	for i := range found {
		if found[i].State == "elsewhere" {
			continue
		}
		res, derr := handoverDeleteExtra(home, extras, receipts.commits, &found[i])
		if derr != nil {
			found[i].Result = "failed: " + derr.Error()
			failed++
		} else {
			found[i].Result = res
			if res == "deleted" {
				deleted = append(deleted, found[i].Kind+" "+found[i].Name)
			}
		}
	}
	if failed == 0 {
		if _, err := os.Stat(statePath); err == nil {
			if err := os.RemoveAll(statePath); err != nil {
				return HandoverDeviceState{}, err
			}
			deleted = append(deleted, statePath)
		}
	}
	settings, err := handoverDropMentions(rels, extras.Forgejo)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	after, err := handoverScanLocal(name, rels, extra)
	if err != nil {
		return HandoverDeviceState{}, err
	}
	state := after.state
	kept := ""
	if failed > 0 {
		if _, err := os.Stat(statePath); err == nil {
			kept = fmt.Sprintf("; %d extra(s) could not be deleted, so the handover's state (%s) stays for the next purge", failed, statePath)
		}
	}
	switch {
	case len(deleted) == 0 && failed == 0:
		state.Result = "nothing left to delete"
	case len(deleted) == 0:
		state.Result = "nothing deleted" + kept
	default:
		state.Result = fmt.Sprintf("deleted %s%s", strings.Join(deleted, ", "), kept)
	}
	state.Result += handoverSettingsSaid(settings)
	state.Extras = found
	state.Settings = settings
	return state, nil
}

// ---------------------------------------------------------------- system extras (lmice handover-system)

type handoverSystemAnswer struct {
	Extras []HandoverExtra `json:"extras"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func handoverSystemWords(verb string, extras *HandoverExtras, pick func(kind, name string) bool) []string {
	words := []string{"handover-system", verb}
	groups := []struct {
		flag, kind string
		values     []string
	}{
		{"--unit", "unit", extras.Units},
		{"--file", "file", extras.Files},
		{"--image", "image", extras.Images},
	}
	for _, g := range groups {
		for _, v := range g.values {
			if pick(g.kind, v) {
				words = append(words, g.flag, v)
			}
		}
	}
	return words
}

func handoverLookSystemExtras(config, device string, extras *HandoverExtras) []HandoverExtra {
	want := systemWanted{
		units:  extras.Units,
		files:  extras.Files,
		images: extras.Images,
	}
	m, this, err := handoverMachine(config, device)
	if err != nil {
		if device == handoverDeviceName() {
			this = device
			m = Machine{ID: device, Kind: "device"}
		} else {
			out := make([]HandoverExtra, 0, len(want.units)+len(want.files)+len(want.images))
			for _, u := range want.units {
				out = append(out, handoverItem("unit", u, "unknown", err.Error()))
			}
			for _, f := range want.files {
				out = append(out, handoverItem("file", f, "unknown", err.Error()))
			}
			for _, im := range want.images {
				out = append(out, handoverItem("image", im, "unknown", err.Error()))
			}
			return out
		}
	}
	raw := lookSystem(m, this, want)
	out := make([]HandoverExtra, 0, len(raw))
	for _, e := range raw {
		out = append(out, HandoverExtra{
			Kind:   e.Kind,
			Name:   e.Name,
			State:  e.State,
			Detail: e.Detail,
			Result: e.Result,
			Heads:  []HandoverHead{},
		})
	}
	return out
}

func handoverUnansweredFailed(done []HandoverExtra) []HandoverExtra {
	for i := range done {
		if done[i].State == "present" && done[i].Result == "" {
			done[i].Result = "failed: the device's answer did not name it, so it was not deleted"
		}
	}
	return done
}

func handoverRootLmice(config, sudo, device string, command []string) (string, error) {
	if sudo != "" {
		var out bytes.Buffer
		opts := cli.Options{
			Yes:     true,
			Devices: []string{device},
			Config:  config,
			Rest:    append([]string{"sudo", sudo, "--"}, command...),
		}
		err := vault.RunLinux(opts, strings.NewReader(""), &out)
		if err != nil && out.Len() == 0 {
			return "", err
		}
		return out.String(), nil
	}
	if len(command) < 2 || command[0] != "lmice" {
		return "", errors.New("vault sudo runs the device's own lmice and nothing else; nothing was run")
	}
	quoted := make([]string, len(command)-1)
	for i, w := range command[1:] {
		quoted[i] = shellQuote(w)
	}
	script := `lmice=
for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$l" ] && [ -x "$l" ]; then lmice=$l; break; fi
done
[ -n "$lmice" ] || { echo 'lmice is not installed there' >&2; exit 127; }
PATH="$PATH:/usr/bin:/bin:/usr/sbin:/sbin"; export PATH
command -v sudo >/dev/null 2>&1 || { echo 'sudo is not installed there' >&2; exit 127; }
sudo -n true </dev/null >/dev/null 2>&1 || { echo "error=root on $(hostname) needs its password: give --sudo VAULT/NAME (its login password, kept with lmice vault add VAULT/NAME --uses sudo)"; exit 3; }
exec sudo -n -- "$lmice" ` + strings.Join(quoted, " ")
	r, err := handoverExecBounded(config, device, []string{"sh", "-c", script}, 512*1024, 2*time.Minute)
	if err != nil {
		return "", err
	}
	return r.Stdout + r.Stderr, nil
}

func handoverSystemDeleteExtras(config, sudo, device string, extras *HandoverExtras, found []HandoverExtra) ([]HandoverExtra, error) {
	present := func(kind, name string) bool {
		for _, ex := range found {
			if ex.Kind == kind && ex.Name == name && ex.State == "present" {
				return true
			}
		}
		return false
	}
	isHome := func(kind, name string) bool {
		return kind == "file" && strings.HasPrefix(name, "~/")
	}
	done := make([]HandoverExtra, len(found))
	copy(done, found)
	type runSpec struct {
		asRoot bool
		words  []string
	}
	var runs []runSpec
	rootWords := handoverSystemWords("delete", extras, func(kind, name string) bool {
		return present(kind, name) && !isHome(kind, name)
	})
	if len(rootWords) > 2 {
		runs = append(runs, runSpec{asRoot: true, words: rootWords})
	}
	ownWords := handoverSystemWords("delete", extras, func(kind, name string) bool {
		return present(kind, name) && isHome(kind, name)
	})
	if len(ownWords) > 2 {
		runs = append(runs, runSpec{asRoot: false, words: ownWords})
	}
	for _, spec := range runs {
		words := append(spec.words, "--yes", "--format", "json")
		var said string
		var err error
		if spec.asRoot {
			cmd := append([]string{"lmice"}, words...)
			said, err = handoverRootLmice(config, sudo, device, cmd)
			if err != nil {
				return nil, err
			}
		} else if device == handoverDeviceName() {
			var buf bytes.Buffer
			opts := cli.Options{Yes: true, JSON: true, Config: config, Rest: words[1:]}
			_ = runHandoverSystem(opts, &buf)
			said = buf.String()
		} else {
			script := handoverRemoteLmiceScript(words)
			r, rerr := handoverExecBounded(config, device, []string{"sh", "-c", script}, 1<<20, 10*time.Minute)
			if rerr != nil {
				return nil, rerr
			}
			said = r.Stdout + r.Stderr
		}
		var answer handoverSystemAnswer
		parsed := false
		if idx := strings.IndexByte(said, '{'); idx >= 0 {
			dec := json.NewDecoder(strings.NewReader(said[idx:]))
			if derr := dec.Decode(&answer); derr == nil {
				parsed = true
			}
		}
		if !parsed {
			return nil, fmt.Errorf("lmice handover-system on %s: %s", device, handoverFirstLine(said))
		}
		if answer.Error != nil {
			return nil, fmt.Errorf("lmice handover-system on %s: %s", device, answer.Error.Message)
		}
		for _, ex := range answer.Extras {
			if ex.Heads == nil {
				ex.Heads = []HandoverHead{}
			}
			for i := range done {
				if done[i].Kind == ex.Kind && done[i].Name == ex.Name {
					done[i] = ex
					break
				}
			}
		}
	}
	return handoverUnansweredFailed(done), nil
}

// ---------------------------------------------------------------- lmice's settings (bootstrap profiles)

func handoverDefaultWorkstationProfile() string {
	if p := os.Getenv("LINUXMICE_WORKSTATION_PROFILE"); p != "" {
		return p
	}
	if p, err := handoverSettingsPath(); err == nil {
		return filepath.Join(filepath.Dir(p), "workstation.profile")
	}
	return ""
}

func handoverProfiles() ([]string, error) {
	sp, err := handoverSettingsPath()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(sp)
	var found []string
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".profile" {
				found = append(found, filepath.Join(dir, e.Name()))
			}
		}
	}
	if named := handoverDefaultWorkstationProfile(); named != "" {
		present := false
		for _, f := range found {
			if f == named {
				present = true
				break
			}
		}
		if !present {
			found = append(found, named)
		}
	}
	var kept []string
	for _, f := range found {
		if handoverIsRegularFile(f) {
			kept = append(kept, f)
		}
	}
	sort.Strings(kept)
	return kept, nil
}

type handoverProfileHit struct {
	line int
	what string
}

func handoverProfileMentions(text, home string, rels, forgejo []string) []handoverProfileHit {
	parseFields := func(line string) (string, string, bool) {
		f := strings.Fields(line)
		if len(f) == 2 && !strings.HasPrefix(f[0], "#") {
			return f[0], f[1], true
		}
		return "", "", false
	}
	lines := strings.Split(text, "\n")
	rawRoot := "~/Documents/github"
	for _, line := range lines {
		if dir, val, ok := parseFields(line); ok && dir == "repo-root" {
			rawRoot = val
		}
	}
	root := ""
	hasRoot := false
	if rest, ok := strings.CutPrefix(rawRoot, "~/"); ok {
		root, hasRoot = rest, true
	} else if r, err := filepath.Rel(home, rawRoot); err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		root, hasRoot = filepath.ToSlash(r), true
	}
	var hits []handoverProfileHit
	for idx, line := range lines {
		dir, val, ok := parseFields(line)
		if !ok || dir != "repo" {
			continue
		}
		source, slug := "github", val
		if s, rest, ok := strings.Cut(val, "/"); ok && (s == "github" || s == "gitlab" || s == "forgejo") {
			source, slug = s, rest
		}
		base := slug
		if i := strings.LastIndexByte(slug, '/'); i >= 0 {
			base = slug[i+1:]
		}
		if base == "" {
			continue
		}
		checkout := ""
		hasCheckout := false
		if source == "github" {
			if hasRoot {
				checkout = strings.TrimRight(root, "/") + "/" + base
				hasCheckout = true
			}
		} else {
			checkout = fmt.Sprintf("Documents/%s/%s", source, base)
			hasCheckout = true
		}
		matched := ""
		if hasCheckout {
			for _, rel := range rels {
				if checkout == rel || strings.HasPrefix(checkout, rel+"/") {
					matched = "~/" + rel
					break
				}
			}
		}
		if matched == "" && source == "forgejo" {
			for _, name := range forgejo {
				if strings.EqualFold(name, slug) {
					matched = "forgejo/" + name
					break
				}
			}
		}
		if matched != "" {
			hits = append(hits, handoverProfileHit{line: idx + 1, what: matched})
		}
	}
	return hits
}

func handoverMentions(rels, forgejo []string) ([]HandoverMention, error) {
	home, err := handoverHome()
	if err != nil {
		return nil, err
	}
	profiles, err := handoverProfiles()
	if err != nil {
		return nil, err
	}
	found := []HandoverMention{}
	for _, p := range profiles {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		text := string(raw)
		lines := strings.Split(text, "\n")
		for _, hit := range handoverProfileMentions(text, home, rels, forgejo) {
			lineText := ""
			if hit.line-1 < len(lines) {
				lineText = strings.TrimSpace(lines[hit.line-1])
			}
			found = append(found, HandoverMention{
				File:       p,
				Line:       hit.line,
				Text:       lineText,
				Repository: hit.what,
			})
		}
	}
	return found, nil
}

func handoverKeepBackup(file string) (string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(file)
	if err != nil {
		return "", err
	}
	base := fmt.Sprintf("%s.bak-%s", file, handoverToday())
	for n := 1; ; n++ {
		candidate := base
		if n > 1 {
			candidate = fmt.Sprintf("%s-%d", base, n)
		}
		f, err := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		_, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil {
			return "", werr
		}
		if cerr != nil {
			return "", cerr
		}
		return candidate, nil
	}
}

func handoverDropMentions(rels, forgejo []string) ([]HandoverMention, error) {
	found, err := handoverMentions(rels, forgejo)
	if err != nil {
		return nil, err
	}
	fileSet := map[string]bool{}
	var files []string
	for _, m := range found {
		if !fileSet[m.File] {
			fileSet[m.File] = true
			files = append(files, m.File)
		}
	}
	sort.Strings(files)
	for _, file := range files {
		dropLines := map[int]bool{}
		for _, m := range found {
			if m.File == file {
				dropLines[m.Line] = true
			}
		}
		result := func() string {
			raw, err := os.ReadFile(file)
			if err != nil {
				return "failed: " + err.Error()
			}
			text := string(raw)
			var kept strings.Builder
			lineNo := 1
			for len(text) > 0 {
				var chunk string
				if i := strings.IndexByte(text, '\n'); i >= 0 {
					chunk = text[:i+1]
					text = text[i+1:]
				} else {
					chunk = text
					text = ""
				}
				if !dropLines[lineNo] {
					kept.WriteString(chunk)
				}
				lineNo++
			}
			backup, err := handoverKeepBackup(file)
			if err != nil {
				return "failed: " + err.Error()
			}
			info, err := os.Stat(file)
			perm := os.FileMode(0o644)
			if err == nil {
				perm = info.Mode().Perm()
			}
			if err := os.WriteFile(file, []byte(kept.String()), perm); err != nil {
				return "failed: " + err.Error()
			}
			return "removed, kept " + backup
		}()
		for i := range found {
			if found[i].File == file {
				found[i].Result = result
			}
		}
	}
	return found, nil
}

func handoverSettingsSaid(settings []HandoverMention) string {
	if len(settings) == 0 {
		return ""
	}
	parts := make([]string, len(settings))
	for i, m := range settings {
		parts[i] = fmt.Sprintf("%s:%d `%s` %s", m.File, m.Line, m.Text, m.Result)
	}
	return "; settings naming a repository moved away: " + strings.Join(parts, ", ")
}
