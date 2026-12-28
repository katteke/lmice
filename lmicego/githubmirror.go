package main

// lmice github (no subcommand), lmice github mirror, and lmice github
// schedule on|off: a copy of every repository you own on GitHub, kept on a
// device you control and, optionally, in your own Forgejo (ADR 0076).
//
// For being locked out of GitHub, or a repository being deleted or
// rewritten there. The device in charge (~/.config/linuxmice/github.toml
// there) fetches each repository of the listed owners with GitHub's own
// gh sign-in into a bare copy under ~/Mirrors/github/OWNER/NAME.git.
// Nothing is ever lost: branches deleted on GitHub stay, and every
// overwritten branch tip stays in the copy's reflog, which never expires.
// With a Forgejo token (~/.config/linuxmice/forgejo-mirror-token, made
// once by the operator) each copy is also pushed to a private Forgejo
// organization, so it is browsable and rides along in Forgejo's backups.
// Code only: issues, pull requests and wikis stay on GitHub.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
)

const (
	ghmSchema       = "linuxmice.github.v1"
	ghmState        = ".local/state/linuxmice/github-mirror"
	ghmRoot         = "Mirrors/github"
	ghmTimer        = "lmice-github"
	ghmStaleSeconds = uint64(2 * 86400)
	ghmQueryTimeout = 60 * time.Second
	ghmRunTimeout   = 4 * time.Hour
	ghmFindLmice    = `lmice=
for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$l" ] && [ -x "$l" ]; then lmice=$l; break; fi
done`
)

// ghmForgejo is the [forgejo] table of github.toml.
type ghmForgejo struct {
	URL  string
	SSH  string
	Org  string
	Work string
}

// ghmSettings is github.toml as the mirror validates and uses it.
type ghmSettings struct {
	Owners  []string
	Forks   []string
	Skip    []string
	SSH     string
	Forgejo *ghmForgejo
}

// GitHubMirrorRepo is one repository entry in a mirror report.
type GitHubMirrorRepo struct {
	Name    string `json:"name"`
	Fetched string `json:"fetched"`
	Pushed  string `json:"pushed"`
	KiB     uint64 `json:"kib"`
	Detail  string `json:"detail"`
}

// Failed reports whether fetching, pushing, or holding this copy needs attention.
func (r GitHubMirrorRepo) Failed() bool {
	return r.Fetched == "failed" || r.Pushed == "failed" || r.Pushed == "held"
}

// GitHubMirrorReport is `lmice github -o json` and `lmice github mirror -o json`.
type GitHubMirrorReport struct {
	SchemaVersion string             `json:"schema_version"`
	Device        string             `json:"device"`
	Status        string             `json:"status"`
	Detail        string             `json:"detail"`
	Owners        []string           `json:"owners"`
	ForksKept     []string           `json:"forks_kept"`
	ForksSkipped  uint64             `json:"forks_skipped"`
	Forgejo       string             `json:"forgejo"`
	ForgejoReady  bool               `json:"forgejo_ready"`
	Scheduled     bool               `json:"scheduled"`
	Started       *uint64            `json:"started"`
	Finished      *uint64            `json:"finished"`
	TotalKiB      uint64             `json:"total_kib"`
	Repos         []GitHubMirrorRepo `json:"repos"`
	OwnerErrors   []string           `json:"owner_errors"`
}

// Replaced by tests so they never reach SSH, systemd, or the network.
var (
	ghmNowFunc    = func() uint64 { return uint64(time.Now().Unix()) }
	ghmRunFunc    = ghmRunOn
	ghmBridgeFunc = func(home, capability string) (bridgeAnswer, bool) {
		return bridgeFor(componentsDir(), capability, disabledIntegrations(home))
	}
)

func ghmRunOn(config, device, script string, timeout time.Duration) (bool, string, error) {
	this := platform.DeviceName("")
	if loadedThis, machines, err := loadMachinesFrom(config); err == nil {
		if m, findErr := findMachine(machines, device); findErr == nil {
			r := runOn(m, loadedThis, []string{"sh", "-s"}, script, timeout)
			if r.TimedOut {
				return false, "", fmt.Errorf("timed out after %s", timeout)
			}
			if r.Err != nil {
				return false, "", r.Err
			}
			out := r.Stdout
			if r.Code != 0 && strings.TrimSpace(out) == "" {
				out = r.Stderr
			}
			return r.Code == 0, out, nil
		}
	}
	if device != this {
		return false, "", fmt.Errorf("device %s is not in the fleet file", device)
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return false, "", fmt.Errorf("timed out after %s", timeout)
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			out := stdout.String()
			if strings.TrimSpace(out) == "" {
				out = stderr.String()
			}
			return false, out, nil
		}
		return false, "", err
	}
	return true, stdout.String(), nil
}

func ghmParseStringList(key string, value any) ([]string, error) {
	list, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("github.toml: %s is a list of names", key)
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("github.toml: %s: %v is not a name", key, item)
		}
		out = append(out, s)
	}
	return out, nil
}

func ghmURLAllowed(url string) bool {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return false
	}
	for i := range len(url) {
		b := url[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte(":/.-_[]", b) >= 0) {
			return false
		}
	}
	return true
}

func ghmParseSettings(text string) (ghmSettings, error) {
	var s ghmSettings
	var f ghmForgejo
	hasForgejo := false
	hasSSHTop := false
	hasURL, hasSSH, hasOrg, hasWork := false, false, false, false
	table := ""
	p := toml.NewScanner(text)
	for p.SkipBlank(); !p.Done(); p.SkipBlank() {
		if p.Peek() == '[' {
			name, err := p.Header()
			if err != nil {
				return s, fmt.Errorf("github.toml: %w", err)
			}
			if name != "forgejo" {
				return s, fmt.Errorf("github.toml: unknown table [%s]", name)
			}
			hasForgejo = true
			table = name
			continue
		}
		key, value, err := p.KeyValue()
		if err != nil {
			return s, fmt.Errorf("github.toml: %w", err)
		}
		str, isStr := value.(string)
		switch table + "." + key {
		case ".owners":
			list, err := ghmParseStringList("owners", value)
			if err != nil {
				return s, err
			}
			s.Owners = list
		case ".forks":
			list, err := ghmParseStringList("forks", value)
			if err != nil {
				return s, err
			}
			s.Forks = list
		case ".skip":
			list, err := ghmParseStringList("skip", value)
			if err != nil {
				return s, err
			}
			s.Skip = list
		case ".ssh":
			if !isStr {
				return s, errors.New(`github.toml: ssh is where git reaches GitHub over SSH: ssh = "git@github.com" or an SSH alias, plain characters only`)
			}
			s.SSH = str
			hasSSHTop = true
		case "forgejo.url":
			if !isStr {
				return s, errors.New(`github.toml: [forgejo] url must be a string`)
			}
			f.URL = str
			hasURL = true
		case "forgejo.ssh":
			if !isStr {
				return s, errors.New(`github.toml: [forgejo] ssh must be a string`)
			}
			f.SSH = str
			hasSSH = true
		case "forgejo.org":
			if !isStr {
				return s, errors.New(`github.toml: [forgejo] org must be a string`)
			}
			f.Org = str
			hasOrg = true
		case "forgejo.work":
			if !isStr {
				return s, errors.New(`github.toml: [forgejo] work must be a string`)
			}
			f.Work = str
			hasWork = true
		default:
			if table == "" {
				return s, fmt.Errorf("github.toml: unknown field %q", key)
			}
			return s, fmt.Errorf("github.toml: unknown field [%s].%s", table, key)
		}
	}
	if len(s.Owners) == 0 {
		return s, errors.New(`github.toml: list at least one owner, e.g. owners = ["octocat"]`)
	}
	for _, owner := range s.Owners {
		if !ghpPlainName(owner) {
			return s, fmt.Errorf("github.toml: %q is not a GitHub user or organization name", owner)
		}
	}
	for _, fork := range s.Forks {
		if !ghpPlainName(fork) {
			return s, fmt.Errorf("github.toml: forks: %q is not a repository name", fork)
		}
	}
	for _, name := range s.Skip {
		if !ghpPlainName(name) {
			return s, fmt.Errorf("github.toml: skip: %q is not a repository name", name)
		}
	}
	if hasSSHTop && !ghpSSHTarget(s.SSH) {
		return s, errors.New(`github.toml: ssh is where git reaches GitHub over SSH: ssh = "git@github.com" or an SSH alias, plain characters only`)
	}
	if hasForgejo {
		if !hasURL || !hasSSH || !hasOrg || !ghmURLAllowed(f.URL) || !ghpSSHTarget(f.SSH) || !ghpPlainName(f.Org) {
			return s, errors.New(`github.toml: [forgejo] needs url = "http(s)://host:port", ssh = "git@host" (an SSH alias works) and a plain org name`)
		}
		if hasWork && (!ghpPlainName(f.Work) || strings.EqualFold(f.Work, f.Org)) {
			return s, fmt.Errorf("github.toml: [forgejo] work is the working repositories' organization, a plain name other than org (%s): the mirror pushes GitHub's state into org with --mirror", f.Org)
		}
		s.Forgejo = &f
	}
	return s, nil
}

func ghmReadScript() string {
	return fmt.Sprintf(`export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
if [ -f "$HOME/%s" ]; then echo "settings=1"; sed 's/^/toml:/' "$HOME/%s"; fi
[ -s "$HOME/%s" ] && echo "token=1"
systemctl --user is-enabled %s.timer >/dev/null 2>&1 && echo "scheduled=1"
[ -f "$HOME/%s/last" ] && cat "$HOME/%s/last"
[ -d "$HOME/%s" ] && du -sk "$HOME/%s" 2>/dev/null | awk '{print "total="$1}'
true
`, ghpSettings, ghpSettings, ghpTokenFile, ghmTimer, ghmState, ghmState, ghmRoot, ghmRoot)
}

func ghmParseReport(device, output string) (GitHubMirrorReport, error) {
	report := GitHubMirrorReport{
		SchemaVersion: ghmSchema,
		Device:        device,
		Owners:        []string{},
		ForksKept:     []string{},
		Repos:         []GitHubMirrorRepo{},
		OwnerErrors:   []string{},
	}
	var tomlBuf strings.Builder
	hasSettings := false
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if rest, ok := strings.CutPrefix(line, "toml:"); ok {
			tomlBuf.WriteString(rest)
			tomlBuf.WriteByte('\n')
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields := strings.Split(value, "|")
		switch key {
		case "settings":
			hasSettings = true
		case "token":
			report.ForgejoReady = true
		case "scheduled":
			report.Scheduled = true
		case "started":
			if n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64); err == nil {
				report.Started = &n
			}
		case "finished":
			if n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64); err == nil {
				report.Finished = &n
			}
		case "total":
			if n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64); err == nil {
				report.TotalKiB = n
			}
		case "skipped":
			if len(fields) >= 2 {
				if n, err := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 64); err == nil {
					report.ForksSkipped += n
				}
			}
		case "owner":
			if len(fields) >= 2 {
				reason := "the repository list could not be read"
				if len(fields) >= 3 {
					reason = fields[2]
				}
				report.OwnerErrors = append(report.OwnerErrors, fmt.Sprintf("%s: %s", fields[0], reason))
			}
		case "repo":
			if len(fields) >= 4 {
				kib, _ := strconv.ParseUint(strings.TrimSpace(fields[3]), 10, 64)
				detail := ""
				if len(fields) >= 5 {
					detail = strings.TrimSpace(fields[4])
				}
				report.Repos = append(report.Repos, GitHubMirrorRepo{
					Name:    fields[0],
					Fetched: fields[1],
					Pushed:  fields[2],
					KiB:     kib,
					Detail:  detail,
				})
			}
		}
	}
	if !hasSettings {
		report.Status = "unset"
		report.Detail = fmt.Sprintf(`no ~/%s on %s; write owners = ["YOUR-GITHUB-NAME"] there to start`, ghpSettings, device)
		return report, nil
	}
	settings, err := ghmParseSettings(tomlBuf.String())
	if err != nil {
		return report, err
	}
	report.Owners = append([]string{}, settings.Owners...)
	if settings.Forks != nil {
		report.ForksKept = append([]string{}, settings.Forks...)
	}
	if settings.Forgejo != nil {
		report.Forgejo = fmt.Sprintf("%s at %s", settings.Forgejo.Org, settings.Forgejo.URL)
	}
	failed, unchanged := 0, 0
	for _, repo := range report.Repos {
		if repo.Failed() {
			failed++
		}
		if repo.Fetched == "unchanged" {
			unchanged++
		}
	}
	now := ghmNowFunc()
	switch {
	case report.Finished == nil:
		report.Status = "never"
		report.Detail = "never mirrored yet"
	case now > *report.Finished && now-*report.Finished > ghmStaleSeconds:
		report.Status = "stale"
		report.Detail = fmt.Sprintf("last mirrored %d days ago", (now-*report.Finished)/86400)
	case failed > 0 || len(report.OwnerErrors) > 0:
		report.Status = "failing"
		extra := ""
		if len(report.OwnerErrors) > 0 {
			extra = "; " + strings.Join(report.OwnerErrors, "; ")
		}
		report.Detail = fmt.Sprintf("%d of %d repositories failed%s", failed, len(report.Repos), extra)
	default:
		report.Status = "ok"
		extra := ""
		if unchanged > 0 {
			extra = fmt.Sprintf(" (%d unchanged on GitHub, not fetched)", unchanged)
		}
		report.Detail = fmt.Sprintf("%d repositories copied%s", len(report.Repos), extra)
	}
	return report, nil
}

func ghmStatus(config, device string) (GitHubMirrorReport, error) {
	if device == "" {
		device = platform.DeviceName("")
	}
	_, output, err := ghmRunFunc(config, device, ghmReadScript(), ghmQueryTimeout)
	if err != nil {
		return GitHubMirrorReport{
			SchemaVersion: ghmSchema,
			Device:        device,
			Status:        "error",
			Detail:        err.Error(),
			Owners:        []string{},
			ForksKept:     []string{},
			Repos:         []GitHubMirrorRepo{},
			OwnerErrors:   []string{},
		}, nil
	}
	return ghmParseReport(device, output)
}

func ghmKeptElsewhere(home string) string {
	a, ok := ghmBridgeFunc(home, "git.rules.where")
	if !ok {
		return "kept_elsewhere() { return 1; }"
	}
	quoted := make([]string, len(a.Words))
	for i, w := range a.Words {
		quoted[i] = "'" + strings.ReplaceAll(w, "'", "'\\''") + "'"
	}
	return fmt.Sprintf(
		"kept_elsewhere() {\n  c=\"$HOME/.local/bin/%s\"; [ -x \"$c\" ] || c=$(command -v %s) || return 1\n  \"$c\" %s --repo \"$1\" forgejo \"$2\" 2>/dev/null | grep -Eq '\"remote_allowed\": *false'\n}",
		a.Command, a.Command, strings.Join(quoted, " "),
	)
}

func ghmMirrorScript(settings ghmSettings, home string) string {
	owners := strings.Join(settings.Owners, " ")
	keptElsewhere := ghmKeptElsewhere(home)
	keep := strings.Join(settings.Forks, " ")
	never := strings.Join(settings.Skip, " ")
	url, ssh, org := "", "", ""
	if settings.Forgejo != nil {
		url = strings.TrimRight(settings.Forgejo.URL, "/")
		ssh = settings.Forgejo.SSH
		org = settings.Forgejo.Org
	}
	origin := "https://github.com/$owner/$name.git"
	switchLine := ""
	if settings.SSH != "" {
		origin = settings.SSH + ":$owner/$name.git"
		switchLine = "\n    [ \"$(git -C \"$dir\" remote get-url origin 2>/dev/null)\" = \"$origin\" ] || git -C \"$dir\" remote set-url origin \"$origin\""
	}
	return fmt.Sprintf(`set -u
export LC_ALL=C
root="$HOME/%s"; state="$HOME/%s"; token="$HOME/%s"
mkdir -p "$root" "$state"
if command -v flock >/dev/null 2>&1; then exec 9>"$state/lock"; flock -n 9 || { echo "error=a mirror run is already going on $(hostname)"; exit 5; }; fi
command -v gh >/dev/null 2>&1 || { echo "error=gh, GitHub's CLI signed in to your account, is needed on $(hostname)"; exit 3; }
free=$(df -Pk "$HOME" | awk 'NR==2 {print $4}')
[ "${free:-0}" -gt 5242880 ] || { echo "error=less than 5 GB free on $(hostname)"; exit 4; }
work=$(mktemp -d "${TMPDIR:-/tmp}/lmice-github.XXXXXX"); trap 'rm -rf "$work"' 0
url='%s'; ssh='%s'; org='%s'; forgejo=0
if [ -n "$url" ] && [ -s "$token" ]; then
  h="$work/header"; (umask 077; printf 'Authorization: token %%s\n' "$(cat "$token")" > "$h")
  code=$(curl -s -o /dev/null -w '%%{http_code}' -H @"$h" -H 'Content-Type: application/json' -d "{\"username\":\"$org\",\"visibility\":\"private\"}" "$url/api/v1/orgs")
  case "$code" in 201|422) forgejo=1 ;; *) echo "forgejo=error|making the organization $org answered HTTP $code" ;; esac
fi
%s
out="$state/run.new"
echo "started=$(date +%%s)" > "$out"
for owner in %s; do
  if ! gh repo list "$owner" --limit 5000 --json name,isFork,pushedAt --jq '.[] | "\(.name)|\(.isFork)|\(.pushedAt)"' > "$work/list" 2> "$work/err"; then
    err=$(tail -n 1 "$work/err" | tr '|' ' ')
    # gh keeps its sign-in in the login keyring when there is one. A desktop that
    # logs in by itself never unlocks it after a restart, and gh then says to
    # sign in again although it is signed in.
    if grep -q 'gh auth login' "$work/err" && command -v busctl >/dev/null 2>&1 &&
      busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked 2>/dev/null | grep -q true; then
      err="gh's sign-in is in the login keyring, which is locked (a desktop that logs in by itself never unlocks it): unlock it at the desktop, then lmice services restart lmice-github -d $(hostname)"
    fi
    echo "owner=$owner|failed|$err" >> "$out"; continue
  fi
  skipped=0
  while IFS='|' read -r name fork pushed_at; do
    case "$name" in ''|-*|.*|*[!A-Za-z0-9._-]*) continue ;; esac
    # Never copied: github.toml's skip.
    case " %s " in *" $name "*) continue ;; esac
    # Forks are skipped unless github.toml lists them under forks.
    if [ "$fork" = true ]; then case " %s " in *" $name "*) ;; *) skipped=$((skipped + 1)); continue ;; esac; fi
    dir="$root/$owner/$name.git"
    # Asked only when GitHub has a push since this repository's last full copy
    # (and Forgejo is as it was then), so a quiet night asks GitHub for the list alone.
    seen="$state/pushed-at/$owner/$name"; mark="$pushed_at forgejo=$forgejo"
    if [ -d "$dir" ] && [ -n "$pushed_at" ] && [ "$(cat "$seen" 2>/dev/null)" = "$mark" ]; then
      echo "repo=$owner/$name|unchanged|-|$(du -sk "$dir" | cut -f1)|" >> "$out"; continue
    fi
    origin="%s"
    if [ ! -d "$dir" ]; then
      mkdir -p "$root/$owner" && git init -q --bare "$dir" &&
      git -C "$dir" config core.logAllRefUpdates always &&
      git -C "$dir" config gc.reflogExpire never &&
      git -C "$dir" config gc.reflogExpireUnreachable never &&
      git -C "$dir" remote add origin "$origin"
    fi%s
    pushed=-; detail=
    # No pruning: a branch deleted on GitHub stays here. gh's sign-in answers
    # an HTTPS origin; over SSH git never asks a credential helper.
    if timeout 1800 git -C "$dir" -c credential.helper= -c 'credential.helper=!gh auth git-credential' fetch -q origin '+refs/heads/*:refs/heads/*' '+refs/tags/*:refs/tags/*' < /dev/null > "$work/err" 2>&1; then
      fetched=ok
      if [ "$forgejo" = 1 ] && kept_elsewhere "$dir" "$ssh:$org/$name.git"; then
        pushed=elsewhere; detail="its rules keep it out of $org"
      elif [ "$forgejo" = 1 ]; then
        code=$(curl -s -o /dev/null -w '%%{http_code}' -H @"$h" -H 'Content-Type: application/json' -d "{\"name\":\"$name\",\"private\":true,\"description\":\"Copy of github.com/$owner/$name (lmice github)\"}" "$url/api/v1/orgs/$org/repos")
        if [ "$code" != 201 ] && [ "$code" != 409 ]; then pushed=failed; detail="making the Forgejo repository answered HTTP $code"
        elif [ -z "$(git -C "$dir" for-each-ref --count=1)" ]; then pushed=ok
        # A branch of the Forgejo copy whose commit this copy lacks was pushed
        # there while GitHub was down (lmice checkouts origin mirror): --mirror
        # would undo it, so the copy is held until a checkout sends it to GitHub.
        elif new=$(timeout 300 git -C "$dir" ls-remote --heads "$ssh:$org/$name.git" < /dev/null 2> "$work/err" | while read -r sha ref; do git -C "$dir" cat-file -e "$sha^{commit}" 2>/dev/null || printf '%%s ' "${ref#refs/heads/}"; done) && [ -n "$new" ]; then
          pushed=held; detail="the Forgejo copy has commits GitHub lacks on $new(pushed there while GitHub was down): lmice checkouts origin github on a device that has them sends them to GitHub"
        elif timeout 1800 git -C "$dir" push -q --mirror "$ssh:$org/$name.git" < /dev/null > "$work/err" 2>&1; then pushed=ok
        else pushed=failed; detail=$(tail -n 1 "$work/err")
        fi
      fi
    else
      fetched=failed; detail=$(tail -n 1 "$work/err")
    fi
    if [ "$fetched" = ok ] && [ "$pushed" != failed ] && [ "$pushed" != held ]; then mkdir -p "$state/pushed-at/$owner" && printf '%%s\n' "$mark" > "$seen"; fi
    echo "repo=$owner/$name|$fetched|$pushed|$(du -sk "$dir" | cut -f1)|$(printf '%%s' "$detail" | tr '|\n' '  ')" >> "$out"
  done < "$work/list"
  echo "skipped=$owner|$skipped" >> "$out"
done
echo "finished=$(date +%%s)" >> "$out"
mv "$out" "$state/last"
`, ghmRoot, ghmState, ghpTokenFile, url, ssh, org, keptElsewhere, owners, never, keep, origin, switchLine)
}

func ghmPlan(config, device string) (string, error) {
	before, err := ghmStatus(config, device)
	if err != nil {
		return "", err
	}
	if before.Status == "unset" || before.Status == "error" {
		return "", fmt.Errorf("%s: %s", before.Device, before.Detail)
	}
	forgejo := ""
	if before.Forgejo != "" {
		forgejo = fmt.Sprintf(", and push them to Forgejo (%s)", before.Forgejo)
	}
	return fmt.Sprintf(
		"Copy every GitHub repository of %s on %s now (%d repositories, %d KiB kept from the last run): new ones cloned, the others fetched%s? Nothing is ever deleted from the copies.",
		strings.Join(before.Owners, ", "),
		before.Device,
		len(before.Repos),
		before.TotalKiB,
		forgejo,
	), nil
}

func ghmLmiceCommand(args string) string {
	return fmt.Sprintf("%s\n[ -n \"$lmice\" ] || { echo 'lmice is not installed there' >&2; exit 127; }\n\"$lmice\" %s", ghmFindLmice, args)
}

func ghmLmiceUnit(file, body string) string {
	parts := strings.Split(body, "@LMICE@")
	for i, part := range parts {
		parts[i] = shellQuote(part)
	}
	return fmt.Sprintf("%s\ncase $lmice in \"\" | \"$HOME/.local/bin/lmice\") unit_lmice=%%h/.local/bin/lmice ;; *) unit_lmice=$lmice ;; esac\nprintf '%%s' %s > %s\n",
		ghmFindLmice, strings.Join(parts, " \"$unit_lmice\" "), file)
}

func ghmMirror(config, device, home string) (GitHubMirrorReport, error) {
	before, err := ghmStatus(config, device)
	if err != nil {
		return GitHubMirrorReport{}, err
	}
	if before.Status == "unset" || before.Status == "error" {
		return GitHubMirrorReport{}, fmt.Errorf("%s: %s", before.Device, before.Detail)
	}
	_, raw, err := ghmRunFunc(config, before.Device, fmt.Sprintf(`cat "$HOME/%s"`, ghpSettings), ghmQueryTimeout)
	if err != nil {
		return GitHubMirrorReport{}, fmt.Errorf("%s: %v", before.Device, err)
	}
	settings, err := ghmParseSettings(raw)
	if err != nil {
		return GitHubMirrorReport{}, err
	}
	ok, output, err := ghmRunFunc(config, before.Device, ghmMirrorScript(settings, home), ghmRunTimeout)
	if err != nil {
		return GitHubMirrorReport{}, fmt.Errorf("%s: %v", before.Device, err)
	}
	for _, line := range strings.Split(output, "\n") {
		if msg, found := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "error="); found {
			return GitHubMirrorReport{}, fmt.Errorf("%s: %s", before.Device, msg)
		}
	}
	if !ok {
		last := strings.TrimSpace(lastLinesOf(strings.TrimSpace(output), 1))
		if last == "" {
			last = "no message"
		}
		return GitHubMirrorReport{}, fmt.Errorf("%s: the mirror run failed: %s", before.Device, last)
	}
	after, err := ghmStatus(config, before.Device)
	if err != nil {
		return GitHubMirrorReport{}, err
	}
	// Scan copies for personal data only when GitHub was reached cleanly:
	// when gh failed (for example a locked keyring), visibility is unknown
	// and scanning every private mirror wastes CPU and flags private repos.
	if after.Status == "ok" && len(after.OwnerErrors) == 0 {
		_, _, _ = ghmRunFunc(config, before.Device, ghmLmiceCommand("github scan >/dev/null 2>&1 || true"), ghmRunTimeout)
	}
	return after, nil
}

func ghmSchedule(config, device string, on bool) (bool, string, error) {
	if device == "" {
		device = platform.DeviceName("")
	}
	var script string
	if on {
		service := ghmLmiceUnit(
			fmt.Sprintf(`"$d/%s.service"`, ghmTimer),
			"[Unit]\nDescription=LinuxMice: copy your GitHub repositories (lmice github mirror)\n\n[Service]\nType=oneshot\nExecStart=@LMICE@ github mirror --yes\n",
		)
		script = fmt.Sprintf(`set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d="$HOME/.config/systemd/user"; mkdir -p "$d"
%scat > "$d/%s.timer" <<'EOF'
[Unit]
Description=LinuxMice: copy your GitHub repositories nightly

[Timer]
OnCalendar=*-*-* 02:30
RandomizedDelaySec=20m
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now %s.timer >/dev/null
echo "GitHub repositories are copied nightly at about 02:30 on $(hostname)"
`, service, ghmTimer, ghmTimer)
	} else {
		script = fmt.Sprintf(
			`export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user disable --now %s.timer >/dev/null 2>&1 || true; echo 'nightly GitHub copies are off; the copies stay'`+"\n",
			ghmTimer,
		)
	}
	ok, output, err := ghmRunFunc(config, device, script, ghmQueryTimeout)
	if err != nil {
		return false, "", fmt.Errorf("%s: %v", device, err)
	}
	return ok, strings.TrimSpace(output), nil
}

func ghmSize(kib uint64) string {
	if kib >= 1024*1024 {
		return fmt.Sprintf("%.1f GB", float64(kib)/1024.0/1024.0)
	}
	return fmt.Sprintf("%.0f MB", float64(kib)/1024.0)
}

func ghmText(report GitHubMirrorReport) string {
	lines := []string{fmt.Sprintf("GitHub copies on %s: %s - %s", report.Device, report.Status, report.Detail)}
	if report.Status == "unset" || report.Status == "error" {
		return strings.Join(lines, "\n")
	}
	sched := "not scheduled (lmice github schedule on)"
	if report.Scheduled {
		sched = "nightly"
	}
	lines = append(lines, fmt.Sprintf("  owners    %s; %s in ~/%s; %s",
		strings.Join(report.Owners, ", "), ghmSize(report.TotalKiB), ghmRoot, sched))
	kept := `none (forks = ["NAME"] in github.toml)`
	if len(report.ForksKept) > 0 {
		kept = strings.Join(report.ForksKept, ", ")
	}
	lines = append(lines, fmt.Sprintf("  forks     %d skipped (other people's projects); copied anyway: %s", report.ForksSkipped, kept))
	fj := "off (copies stay on this device only)"
	switch {
	case report.Forgejo != "" && report.ForgejoReady:
		fj = fmt.Sprintf("%s (private)", report.Forgejo)
	case report.Forgejo != "":
		fj = fmt.Sprintf("%s: waiting for a token in ~/%s (a GitHub token with read access to the owners' repositories)", report.Forgejo, ghpTokenFile)
	}
	lines = append(lines, fmt.Sprintf("  forgejo   %s", fj))
	var elsewhere []string
	for _, repo := range report.Repos {
		if repo.Failed() {
			lines = append(lines, fmt.Sprintf("  failed    %s (fetch %s, push %s): %s", repo.Name, repo.Fetched, repo.Pushed, repo.Detail))
		}
		if repo.Pushed == "elsewhere" {
			elsewhere = append(elsewhere, repo.Name)
		}
	}
	if len(elsewhere) > 0 {
		lines = append(lines, fmt.Sprintf("  skipped   %s: their rules keep them out of the Forgejo organization (copied on this device only)", strings.Join(elsewhere, ", ")))
	}
	for _, e := range report.OwnerErrors {
		lines = append(lines, fmt.Sprintf("  failed    %s", e))
	}
	return strings.Join(lines, "\n")
}

func runGitHubMirrorStatus(opts cli.Options, out io.Writer) error {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice github takes one --device")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	report, err := ghmStatus(opts.Config, device)
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, report)
	}
	_, err = fmt.Fprintln(out, ghmText(report))
	return err
}

func runGitHubMirror(opts cli.Options, out io.Writer, home string) (err error) {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice github mirror takes one --device")
	}
	if len(opts.Rest) > 1 {
		return cli.UsageError("lmice github mirror takes no extra words")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	if opts.DryRun {
		plan, err := ghmPlan(opts.Config, device)
		if err != nil {
			return err
		}
		dry := opts
		dry.Yes = false
		return cli.Approve(dry, plan)
	}
	question := "Copy every GitHub repository now? New ones are cloned; nothing is ever deleted from the copies."
	// Copies only, never deletes: logged, not asked.
	defer func() { changes.RecordApproved("github.mirror", question, err) }()
	report, err := ghmMirror(opts.Config, device, home)
	if err != nil {
		return err
	}
	if opts.JSON {
		if werr := cli.WriteJSON(out, report); werr != nil {
			return werr
		}
	} else if _, werr := fmt.Fprintln(out, ghmText(report)); werr != nil {
		return werr
	}
	if report.Status != "ok" {
		return cli.CommandExit{Code: 1, Msg: "some repositories were not copied"}
	}
	return nil
}

func runGitHubSchedule(opts cli.Options, out io.Writer) (err error) {
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice github schedule takes one --device")
	}
	if len(opts.Rest) != 2 || (opts.Rest[1] != "on" && opts.Rest[1] != "off") {
		return cli.UsageError("lmice github schedule on|off [-d DEVICE]")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	on := opts.Rest[1] == "on"
	question := "Stop the nightly GitHub copies? The copies stay."
	if on {
		question = "Copy your GitHub repositories nightly (a systemd user timer)?"
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("github.schedule", question, err) }()
	ok, output, err := ghmSchedule(opts.Config, device, on)
	if err != nil {
		return err
	}
	if opts.JSON {
		if werr := cli.WriteJSON(out, map[string]any{"message": output}); werr != nil {
			return werr
		}
	} else if _, werr := fmt.Fprintln(out, output); werr != nil {
		return werr
	}
	if !ok {
		return cli.CommandExit{Code: 1, Msg: "scheduling failed"}
	}
	return nil
}
