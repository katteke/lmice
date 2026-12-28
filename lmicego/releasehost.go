package main

// Prebuilt releases on the fleet's Forgejo (ADR 0056), written in Go since
// ADR 0132 step 5.
//
// `lmice tools publish NAME` builds a tool once, on the release host (the
// device holding the Forgejo token), for every target (linux-x86_64,
// darwin-arm64, and windows-x86_64 where the recipe says windows) and
// uploads NAME-VERSION-TARGET.tar.gz with its .sha256 and the .sha256.minisig
// signature to Forgejo's generic package registry. VERSION is the commit
// date and short hash, so it sorts and names the source exactly. The
// archive is packed by the release host's own tar from the folder the
// recipe's release script filled; the checksum's signature is made there by
// minisign with the release host's key file, which never leaves it and is
// never read by lmice. `--out DIR` builds the same archives on this
// machine instead, from its checkout (or --from-source CHECKOUT), with
// their checksums but unsigned and uploaded nowhere: to look at what a
// release would hold.
//
// The registry listing is the index: the newest upload of a package is its
// latest release.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	publishSchema = "linuxmice.tools.publish.v1"
	publishTime   = 30 * time.Minute
	queryTime     = time.Minute
	// releaseTokenFile: read on the release host only.
	releaseTokenFile = "$HOME/.config/linuxmice/forgejo-token"
	// githubTokenShell: a GitHub releases repository's token, where one
	// holds releases (or gh's own on the release host).
	githubTokenShell = "$HOME/.config/linuxmice/github-releases-token"
	githubAPI        = "https://api.github.com"
	// releaseSigningKey: the minisign key releases are signed with, on the
	// release host only; its public half is built into lmice.
	releaseSigningKey = "$HOME/.config/linuxmice/release-signing.key"
	windowsTarget     = "windows-x86_64"
)

// releaseTargetList are the targets every release recipe builds.
var releaseTargetList = []string{"linux-x86_64", "darwin-arm64"}

// targetsOf is what lmice tools publish NAME builds.
func targetsOf(r toolRecipe) []string {
	t := append([]string{}, releaseTargetList...)
	if r.Windows {
		t = append(t, windowsTarget)
	}
	return t
}

// goOnlyTarget: name on target is lmice's Go part alone (lmice.exe on
// Windows, lmice on macOS): it comes from its release only, so a roll never
// builds it from a checkout there.
func goOnlyTarget(name, target string) bool {
	return name == "lmice" && (strings.HasPrefix(target, "darwin-") || strings.HasPrefix(target, "windows-"))
}

// relRegistry is where releases live: a Forgejo package registry, a
// private GitHub repository's releases, or both (GitHub's then a copy made
// by hand, lmice github push --releases, never by publish). A fleet with
// Forgejo reads from it; one with GitHub alone reads there.
type relRegistry struct {
	host, url, owner, github, api string
}

// releaseFrom is the registry: LMICE_RELEASE_HOST, LMICE_FORGEJO_URL,
// LMICE_FORGEJO_OWNER and LMICE_GITHUB_RELEASES first, then the fleet
// file's release_host, forgejo_url, forgejo_owner and github_releases.
func releaseFrom() (relRegistry, error) {
	settings := fleetSettings()
	get := func(env, key string) string {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return os.Getenv(env)
		}
		return settings[key]
	}
	api := githubAPI
	if v := strings.TrimSpace(os.Getenv("LMICE_GITHUB_API")); v != "" {
		api = os.Getenv("LMICE_GITHUB_API")
	}
	r := relRegistry{
		host:   get("LMICE_RELEASE_HOST", "release_host"),
		url:    strings.TrimRight(get("LMICE_FORGEJO_URL", "forgejo_url"), "/"),
		owner:  get("LMICE_FORGEJO_OWNER", "forgejo_owner"),
		github: get("LMICE_GITHUB_RELEASES", "github_releases"),
		api:    strings.TrimRight(api, "/"),
	}
	return r, r.check()
}

func (r relRegistry) check() error {
	forgejo := r.url != "" && r.owner != ""
	if r.host == "" || (!forgejo && r.github == "") {
		return errors.New("releases need release_host and forgejo_url with forgejo_owner, or github_releases (OWNER/NAME), in the fleet file's [fleet] (or LMICE_RELEASE_HOST, LMICE_FORGEJO_URL, LMICE_FORGEJO_OWNER, LMICE_GITHUB_RELEASES)")
	}
	if !forgejo && (r.url != "" || r.owner != "") {
		return errors.New("forgejo_url and forgejo_owner go together in the fleet file's [fleet]")
	}
	if r.github != "" && !githubRepoName(r.github) {
		return fmt.Errorf("github_releases %q is not OWNER/NAME (letters, digits, -, _ and .)", r.github)
	}
	plain := true
	for _, c := range r.api {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(":/._-", c)) {
			plain = false
		}
	}
	if !plain || !(strings.HasPrefix(r.api, "https://") || strings.HasPrefix(r.api, "http://")) {
		return fmt.Errorf("LMICE_GITHUB_API %q is not a plain web address", r.api)
	}
	return nil
}

// githubRepoName is OWNER/NAME as GitHub allows it: nothing a URL or a
// shell could misread.
func githubRepoName(text string) bool {
	part := func(p string) bool {
		if p == "" || len(p) > 100 || strings.HasPrefix(p, ".") {
			return false
		}
		for _, c := range p {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
				return false
			}
		}
		return true
	}
	owner, name, ok := strings.Cut(text, "/")
	return ok && part(owner) && part(name)
}

// readsGitHub: the fleet has no Forgejo, so releases are read from GitHub.
func (r relRegistry) readsGitHub() bool { return r.url == "" }

// source is where releases are read from, in words.
func (r relRegistry) source() string {
	if r.readsGitHub() {
		return "GitHub " + r.github
	}
	return r.url
}

func (r relRegistry) packageURL(name, version, file string) string {
	return r.url + "/api/packages/" + r.owner + "/generic/" + name + "/" + version + "/" + file
}

// headerPrelude makes the private folder $work and writes the auth headers
// into it, Forgejo's to $h and GitHub's to $g (as asked), so no token is
// in a command line or the output.
func (r relRegistry) headerPrelude(forgejo, github bool) string {
	p := "set -eu\nwork=$(mktemp -d \"${TMPDIR:-/tmp}/lmice-release.XXXXXX\"); trap 'rm -rf \"$work\"' 0\n"
	if forgejo {
		p += "[ -s \"" + releaseTokenFile + "\" ] || { echo \"error=no Forgejo token at ~/.config/linuxmice/forgejo-token on $(hostname)\"; exit 3; }\n" +
			"h=\"$work/header\"; (umask 077; printf 'Authorization: token %s\\n' \"$(cat \"" + releaseTokenFile + "\")\" > \"$h\")\n"
	}
	if github {
		p += "g=\"$work/github\"; (umask 077; if [ -s \"" + githubTokenShell + "\" ]; then t=$(cat \"" + githubTokenShell + "\"); else t=$(gh auth token 2>/dev/null) || t=; fi; if [ -n \"$t\" ]; then printf 'Authorization: Bearer %s\\n' \"$t\"; fi > \"$g\")\n" +
			"[ -s \"$g\" ] || { echo \"error=no token for the GitHub releases repository on $(hostname): ~/.config/linuxmice/github-releases-token (0600), or gh auth login\"; exit 3; }\n"
	}
	return p
}

// readPrelude is the one header reading releases needs.
func (r relRegistry) readPrelude() string { return r.headerPrelude(!r.readsGitHub(), r.readsGitHub()) }

// listingScript prints the listing of releases, one JSON array a page:
// Forgejo's packages named like name (every page: the search is by
// substring and a page holds 50), or every release of the GitHub
// repository (the tags say whose).
func (r relRegistry) listingScript(name string) string {
	if r.readsGitHub() {
		return r.readPrelude() + "p=1; while [ $p -le 40 ]; do o=$(curl -fsS -H @\"$g\" -H 'Accept: application/vnd.github+json' \"" + r.api + "/repos/" + r.github + "/releases?per_page=100&page=$p\") || { " + githubRefused(r.api, r.github) + " exit 1; }; printf '%s\\n' \"$o\"; [ \"$(printf '%s' \"$o\" | tr -d ' \\t\\r\\n')\" != '[]' ] && [ -n \"$o\" ] || break; p=$((p+1)); done\n"
	}
	return r.readPrelude() + "p=1; while [ $p -le 40 ]; do o=$(curl -fsS -H @\"$h\" \"" + r.url + "/api/v1/packages/" + r.owner + "?type=generic&q=" + name + "&limit=50&page=$p\") || exit 1; printf '%s\\n' \"$o\"; case \"$o\" in '[]'|'') break ;; esac; p=$((p+1)); done\n"
}

// fetchCommand writes one published file to its output: from Forgejo by
// its path, from GitHub by its asset's API address; "" when GitHub holds
// no such file.
func (r relRegistry) fetchCommand(assets map[string]string, name, version, file string) string {
	if r.readsGitHub() {
		u, ok := assets[file]
		if !ok {
			return ""
		}
		return "curl -fsSL -H @\"$g\" -H 'Accept: application/octet-stream' " + shellPath(u)
	}
	return "curl -fsS -H @\"$h\" " + shellPath(r.packageURL(name, version, file))
}

// githubRefused asks GitHub's answer once more after the listing failed
// and says it as the next step, a refused token above all.
func githubRefused(api, repo string) string {
	return "c=$(curl -s -o /dev/null -w '%{http_code}' -H @\"$g\" -H 'Accept: application/vnd.github+json' \"" + api + "/repos/" + repo + "/releases?per_page=1\"); case $c in " +
		"401) echo \"error=GitHub refused the token in " + githubTokenShell + " (401: expired or revoked): a new fine-grained token for " + repo + " alone (Contents: Read-only) goes there, 0600\" ;; " +
		"403) echo \"error=GitHub answered 403 for " + repo + ": its rate limit (it passes within the hour) or a token without Contents read access\" ;; " +
		"404) echo \"error=GitHub answered 404 for " + repo + ": the token in " + githubTokenShell + " cannot see that repository\" ;; " +
		"000) echo \"error=$(hostname) did not reach " + api + "\" ;; " +
		"esac;"
}

// PublishReport is one publish, planned or done.
type PublishReport struct {
	Schema   string   `json:"schema_version"`
	Tool     string   `json:"tool"`
	Host     string   `json:"host"`
	Executed bool     `json:"executed"`
	Version  *string  `json:"version"`
	Uploaded []string `json:"uploaded"`
	// Existing: files this version already had (a publish of the same
	// commit).
	Existing []string `json:"existing"`
	Success  *bool    `json:"success"`
	Detail   string   `json:"detail"`
	// Site: the install site on the release host after publishing lmice
	// (refreshed, failed), when it has one.
	Site *string `json:"site,omitempty"`
	// Pruned: the registry's older releases after a publish (lmice tools
	// prune): its first line, or failed: ...
	Pruned *string `json:"pruned,omitempty"`
	// Out and Built: a build with --out, its folder and the files written
	// there (unsigned, uploaded nowhere).
	Out   string   `json:"out,omitempty"`
	Built []string `json:"built,omitempty"`
}

// checkStep runs the recipe's check in the checkout before any target is
// built: on failure the error with nothing built, the failing tests' and
// panics' lines first, then the last lines. A Go build is offline
// (GOPROXY=off), so modules missing from the cache get the command that
// brings them back.
func checkStep(check string) string {
	if check == "" {
		return ""
	}
	return "( " + check + " ) > \"$work/check.log\" 2>&1 || { echo \"error=the release check failed on $(hostname), so nothing was built or uploaded: $(grep -q 'module lookup disabled by GOPROXY=off' \"$work/check.log\" && echo 'its Go modules are not in the module cache here (lmice clean empties it): run go mod download in its checkout (only the versions its go.sum pins), then roll again; ')$(grep -E -e '--- FAIL|^panic:|_test.go:[0-9]+:|FAILED' \"$work/check.log\" | head -n 8 | tr '\\n' ' ')... $(tail -n 12 \"$work/check.log\" | tr '\\n' ' ')\"; exit 4; }\n"
}

// recipeHash names what a release of r is built by: its Release script
// and its targets. A commit published under another recipe is built again
// (recipeStep).
func recipeHash(r toolRecipe) string {
	sum := sha256.Sum256([]byte(r.Release + "\n" + strings.Join(targetsOf(r), " ")))
	return hex.EncodeToString(sum[:])
}

// recipeShell sets $rec to the release host's record of the recipe each
// published version of name was built by (one file a version).
func recipeShell(name string) string {
	return `case "${XDG_STATE_HOME:-}" in /*) rec="$XDG_STATE_HOME/linuxmice/released/` + name + `" ;; *) rec="$HOME/.local/state/linuxmice/released/` + name + `" ;; esac`
}

// recipeStep, before any target is built: when version $v was published
// by a recipe other than r's (or by one never recorded, a release made
// before the record), $stale says so. Nothing is asked of the registry
// yet: a build that fails leaves the published version as it was.
func recipeStep(r toolRecipe) string {
	return recipeShell(r.Name) + "\nrh=" + recipeHash(r) + "\nstale=\n" +
		"if [ \"$(cat \"$rec/$v\" 2>/dev/null)\" != \"$rh\" ]; then stale=1; fi\n"
}

// recipeLetGo, before the first upload of a $stale version: the registry
// lets the version built by the older recipe go, once, so every target is
// uploaded again.
func recipeLetGo(reg relRegistry, r toolRecipe) string {
	return "if [ -n \"$stale\" ]; then stale=\n" +
		"code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H @\"$h\" \"" + reg.url + "/api/v1/packages/" + reg.owner + "/generic/" + r.Name + "/$v\")\n" +
		"case $code in 200|204) echo \"rebuilt=$v\" ;; 404) ;; *) echo \"error=letting $v go, built by an older recipe, returned HTTP $code\"; exit 4 ;; esac\n" +
		"fi\n"
}

// recipeDone records the recipe $v was published by, after every upload.
const recipeDone = "mkdir -p \"$rec\" && printf '%s\\n' \"$rh\" > \"$rec/$v\" || true\n"

// publishScript builds every target in the release host's checkout,
// packs, uploads and signs each. With out (a folder on this machine) it
// builds here instead: no token, no key, no fetch, no check, and each
// archive and its checksum go into OUT/NAME/VERSION/.
func publishScript(reg relRegistry, r toolRecipe, out string) string {
	base := reg.packageURL(r.Name, "$v", "")
	var b strings.Builder
	if out == "" {
		b.WriteString(reg.headerPrelude(true, false))
	} else {
		b.WriteString(reg.headerPrelude(false, false))
	}
	b.WriteString("export PATH=\"$HOME/.local/bin:$HOME/go/bin:/usr/local/go/bin:$HOME/.cargo/bin:$PATH\"\n")
	b.WriteString("unset GOROOT GOBIN\n")
	if out == "" {
		b.WriteString("command -v minisign >/dev/null && [ -s \"" + releaseSigningKey + "\" ] || { echo \"error=no release signing key on $(hostname) (minisign and ~/.config/linuxmice/release-signing.key)\"; exit 3; }\n")
	}
	b.WriteString("cd " + shellPath(r.Repo) + "\n")
	b.WriteString("[ -z \"$(git status --porcelain)\" ] || { echo \"error=the checkout on $(hostname) has uncommitted changes\"; exit 3; }\n")
	if out == "" {
		b.WriteString("if git rev-parse -q --verify '@{u}' >/dev/null; then git fetch -q 2>/dev/null; git merge -q --ff-only '@{u}' >/dev/null 2>&1 || { echo \"error=the checkout on $(hostname) has diverged from its upstream\"; exit 3; }; fi\n")
	}
	b.WriteString("v=$(git log -1 --format=%cd --date=format:%Y.%m.%d)-$(git rev-parse --short=10 HEAD)\n")
	b.WriteString("c=$(git log -1 --format=%ct)\n")
	b.WriteString("echo \"version=$v\"\n")
	if out == "" && r.Check != "" {
		// The check runs once per commit: lmice roll's record of the
		// repository's checks (COMMIT.repo), or this tool's own from an
		// earlier publish of the same commit (COMMIT.NAME), stands for it.
		b.WriteString(checksPassedShell + "\nfull=$(git rev-parse HEAD)\n")
		b.WriteString("if [ -f \"$passed/$full.repo\" ] || [ -f \"$passed/$full." + r.Name + "\" ]; then echo \"checked=$full\"; else\n")
		b.WriteString(checkStep(r.Check))
		b.WriteString("mkdir -p \"$passed\" && date > \"$passed/$full." + r.Name + "\" || true\nfi\n")
	} else if out != "" {
		b.WriteString("dest=" + shellQuote(filepath.Join(out, r.Name)) + "/$v\n")
		b.WriteString("[ ! -e \"$dest\" ] || { echo \"error=$dest is there already: a release folder is never replaced\"; exit 3; }\n")
	}
	if out == "" {
		b.WriteString(recipeStep(r))
	}
	b.WriteString("for target in " + strings.Join(targetsOf(r), " ") + "; do\n")
	b.WriteString("os=${target%-*}; arch=${target#*-}\n")
	b.WriteString("case $arch in x86_64) goarch=amd64 ;; *) goarch=$arch ;; esac\n")
	b.WriteString("OUT=\"$work/$target\"; TARGET=$target; GOOS=$os; GOARCH=$goarch\n")
	b.WriteString("mkdir -p \"$OUT/bin\"; export OUT TARGET GOOS GOARCH\n")
	b.WriteString("( " + r.Release + " ) >&2\n")
	b.WriteString("[ -n \"$(ls -A \"$OUT/bin\")\" ] || { echo \"skipped=$target\"; continue; }\n")
	b.WriteString("file=" + r.Name + "-$v-$target.tar.gz\n")
	b.WriteString("tar -czf \"$work/$file\" -C \"$OUT\" .\n")
	b.WriteString("sum=$( (sha256sum \"$work/$file\" 2>/dev/null || shasum -a 256 \"$work/$file\") | cut -d' ' -f1)\n")
	b.WriteString("printf '%s  %s\\n' \"$sum\" \"$file\" > \"$work/$file.sha256\"\n")
	if out != "" {
		b.WriteString("mkdir -p \"$dest\"; cp \"$work/$file\" \"$work/$file.sha256\" \"$dest/\"; echo \"built=$file\"; echo \"built=$file.sha256\"\n")
		b.WriteString("done\n")
		return b.String()
	}
	b.WriteString(recipeLetGo(reg, r))
	b.WriteString("code=$(curl -s -o /dev/null -w '%{http_code}' -H @\"$h\" --upload-file \"$work/$file\" \"" + base + "$file\")\n")
	b.WriteString("case $code in\n")
	b.WriteString("201) echo \"uploaded=$file\" ;;\n")
	b.WriteString("409) echo \"exists=$file\"; curl -fsS -H @\"$h\" -o \"$work/$file.sha256\" \"" + base + "$file.sha256\" || { echo \"error=$file is published without its checksum\"; exit 4; } ;;\n")
	b.WriteString("*) echo \"error=upload of $file returned HTTP $code\"; exit 4 ;;\n")
	b.WriteString("esac\n")
	b.WriteString("minisign -S -s \"" + releaseSigningKey + "\" -m \"$work/$file.sha256\" -t \"lmice release $file\" -x \"$work/$file.sha256.minisig\" >/dev/null || { echo \"error=signing $file failed\"; exit 4; }\n")
	b.WriteString("for f in \"$file.sha256\" \"$file.sha256.minisig\"; do\n")
	b.WriteString("code=$(curl -s -o /dev/null -w '%{http_code}' -H @\"$h\" --upload-file \"$work/$f\" \"" + base + "$f\")\n")
	b.WriteString("case $code in 201) echo \"uploaded=$f\" ;; 409) echo \"exists=$f\" ;; *) echo \"error=upload of $f returned HTTP $code\"; exit 4 ;; esac\n")
	b.WriteString("done\n")
	b.WriteString("done\n")
	b.WriteString(recipeDone)
	return b.String()
}

// publishTool plans or publishes one tool's release from the release
// host's checkout; with out, builds it on this machine into out.
func publishTool(f *toolsFleet, name string, execute bool, out, source string) (PublishReport, error) {
	reg, err := releaseFrom()
	if err != nil && out == "" {
		return PublishReport{}, err
	}
	recipe, err := findToolRecipe(name)
	if err != nil {
		return PublishReport{}, err
	}
	if recipe.Release == "" {
		return PublishReport{}, fmt.Errorf("%s has no release recipe yet; it still updates from source with `lmice tools update %s`", name, name)
	}
	host := reg.host
	if out != "" {
		host = f.this
		if source != "" {
			recipe.Repo = source
		}
	}
	r := PublishReport{Schema: publishSchema, Tool: name, Host: host, Executed: execute, Uploaded: []string{}, Existing: []string{}}
	if out != "" {
		r.Out = filepath.Join(out, name)
		r.Detail = fmt.Sprintf("build %s for %s on %s from %s into %s, unsigned and uploaded nowhere", name, strings.Join(targetsOf(recipe), ", "), host, recipe.Repo, r.Out)
	} else {
		r.Detail = fmt.Sprintf("build %s for %s on %s and upload it to %s, keeping its newest releases there (lmice tools prune)", name, strings.Join(targetsOf(recipe), ", "), reg.host, reg.url)
		if reg.github != "" {
			r.Detail += fmt.Sprintf("; GitHub %s gets a copy by lmice github push --releases, run once the release is checked", reg.github)
		}
		if reg.readsGitHub() {
			return PublishReport{}, fmt.Errorf("publishing needs the fleet's Forgejo (forgejo_url and forgejo_owner in the fleet file's [fleet]); github_releases (%s) holds a copy of what it publishes, made by hand with lmice github push --releases", reg.github)
		}
	}
	if !execute {
		return r, nil
	}
	ok, output, away := f.run(host, publishScript(reg, recipe, out), publishTime)
	if away != nil {
		return r, fmt.Errorf("%s: %s", host, away.detail)
	}
	failure, checkedBefore, rebuilt := "", false, false
	for _, line := range strings.Split(output, "\n") {
		switch {
		case strings.HasPrefix(line, "version="):
			r.Version = strPtr(strings.TrimPrefix(line, "version="))
		case strings.HasPrefix(line, "uploaded="):
			r.Uploaded = append(r.Uploaded, strings.TrimPrefix(line, "uploaded="))
		case strings.HasPrefix(line, "exists="):
			r.Existing = append(r.Existing, strings.TrimPrefix(line, "exists="))
		case strings.HasPrefix(line, "built="):
			r.Built = append(r.Built, strings.TrimPrefix(line, "built="))
		case strings.HasPrefix(line, "error="):
			failure = strings.TrimPrefix(line, "error=")
		case strings.HasPrefix(line, "checked="):
			checkedBefore = true
		case strings.HasPrefix(line, "rebuilt="):
			rebuilt = true
		}
	}
	success := ok && failure == ""
	r.Success = &success
	switch {
	case failure != "":
		r.Detail = failure
	case ok && out != "":
		r.Detail = fmt.Sprintf("built %d file(s) into %s, unsigned and uploaded nowhere", len(r.Built), r.Out)
	case ok && len(r.Uploaded) == 0:
		r.Detail = "this commit was already published; nothing uploaded"
	case ok:
		r.Detail = fmt.Sprintf("published %d file(s)", len(r.Uploaded))
	default:
		r.Detail = lastLinesOf(output, 12)
	}
	if out != "" || !success {
		return r, nil
	}
	if checkedBefore {
		r.Detail += "; its check passed for this commit before, so it did not run again"
	}
	if rebuilt {
		r.Detail += "; this commit was published before by another recipe, so it was built and uploaded again"
	}
	// The install site carries lmice and, beside it, the products its last
	// build named: a tool a Windows PC takes from there is offered in its
	// new build before a roll reaches the PCs.
	if name == "lmice" || recipe.Windows {
		switch state := siteRefreshState(f, reg.host); state {
		case "none":
		case "refreshed":
			r.Detail += "; the install site offers it now (lmice tools installer)"
			r.Site = &state
		default:
			r.Detail += "; the install site still offers the build before it: lmice fleet exec " + reg.host + " -- lmice tools installer build -y"
			r.Site = &state
		}
	}
	pruneAfterPublish(f, reg.host, name, &r)
	return r, nil
}

// pruneAfterPublish lets the registry's older releases of name go, with the
// release host's lmice (lmice tools prune): every publish uploads a version
// for every target and nothing else removes old ones. A failure is said and
// never fails the publish.
func pruneAfterPublish(f *toolsFleet, host, name string, r *PublishReport) {
	script := `l="$HOME/.local/bin/lmice"; [ -x "$l" ] || l=$(command -v lmice) || { echo "prune=failed: no lmice on $(hostname)"; exit 0; }
if o=$("$l" --yes tools prune ` + shellPath(name) + ` 2>&1); then echo "prune=$(printf '%s
' "$o" | head -n 1)"; else echo "prune=failed: $(printf '%s
' "$o" | tail -n 1)"; fi
`
	_, answer, _ := f.run(host, script, 5*time.Minute)
	state := "failed: no answer"
	for _, line := range strings.Split(answer, "\n") {
		if v, ok := strings.CutPrefix(line, "prune="); ok {
			state = v
			break
		}
	}
	if strings.HasPrefix(state, "failed") {
		r.Detail += fmt.Sprintf("; its older releases stay in the registry (%s): lmice fleet exec %s -- lmice tools prune %s -y", state, host, name)
	}
	r.Pruned = &state
}

// siteRefresh rebuilds the install site (lmice tools installer build) on
// the release host, so curl ... | sh offers the new build; where the host
// has no site, nothing happens.
const siteRefresh = `[ -f "$HOME/.local/share/linuxmice/install/site.json" ] || { echo site=none; exit 0; }
l="$HOME/.local/bin/lmice"; [ -x "$l" ] || l=$(command -v lmice) || { echo site=failed; exit 0; }
if "$l" --yes tools installer build >/dev/null 2>&1; then echo site=refreshed; else echo site=failed; fi
`

// siteRefreshState is the refresh's answer on host: none, refreshed or
// failed.
func siteRefreshState(f *toolsFleet, host string) string {
	_, answer, _ := f.run(host, siteRefresh, 10*time.Minute)
	for _, line := range strings.Split(answer, "\n") {
		if v, ok := strings.CutPrefix(line, "site="); ok {
			return v
		}
	}
	return "failed"
}

// textPublish is a publish's lines.
func textPublish(r PublishReport) string {
	var lines []string
	switch {
	case r.Success == nil:
		lines = append(lines, "Would "+r.Detail+".")
	case *r.Success:
		version := "?"
		if r.Version != nil {
			version = *r.Version
		}
		lines = append(lines, r.Tool+" "+version+": "+r.Detail)
	default:
		lines = append(lines, r.Tool+": publishing failed: "+r.Detail)
	}
	for _, f := range r.Uploaded {
		lines = append(lines, "  uploaded "+f)
	}
	for _, f := range r.Built {
		lines = append(lines, "  built "+filepath.Join(r.Out, versionOr(r.Version), f))
	}
	if r.Pruned != nil {
		lines = append(lines, "  older releases: "+*r.Pruned)
	}
	return strings.Join(lines, "\n")
}

func versionOr(v *string) string {
	if v == nil {
		return "?"
	}
	return *v
}
