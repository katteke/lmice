package main

// The tools' recipes (ADR 0132 step 5): how lmice's own tools and the
// integrations' are built from a checkout, published as releases and kept
// current. lmice's own two are built in here; an integration's come with
// its component file's [[bridge.tool]] (ADR 0114: lmice's code names no
// product), while its module is on; ~/.config/linuxmice/tools.toml adds
// or replaces one:
//
//	[[tool]]
//	name = "mytool"
//	binary = "~/.local/bin/mytool"
//	repo = "~/Documents/github/mytool"
//	update = "cargo build --release && install -m 755 target/release/mytool ~/.local/bin/"
//
// A release is packed by the running lmice's recipe: the release script
// below is what the release host runs to fill each target's folder, which
// its own tar packs (releasehost.go). Its words are the ones the Rust
// part's recipe had, so a release packed by either holds the same files.
// The Rust part asks this list with `lmice-go tools recipes -o json`, so
// it is written once.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/toml"
)

// toolRecipe is one tool's recipe.
type toolRecipe struct {
	Name   string `json:"name" toml:"name"`
	Binary string `json:"binary" toml:"binary"`
	Repo   string `json:"repo" toml:"repo"`
	// Update: shell run inside the checkout; $TOOL_BINARY is the installed
	// path (lmice tools update).
	Update string `json:"update,omitempty" toml:"update"`
	// Restart: shell run after every install and build (a release's
	// install and an update alike): it restarts the tool where it ran, or
	// keeps a setting the tool needs. It runs inside the install's set -eu
	// script, so it never exits and catches its own failures.
	Restart string `json:"restart,omitempty" toml:"restart"`
	// Daily: shell the daily job runs on the device after its updates,
	// whether or not this tool changed; a failure is named in its result.
	Daily string `json:"daily,omitempty" toml:"daily"`
	// Release: shell run inside the checkout that builds a release for
	// $TARGET (also $GOOS/$GOARCH) into $OUT/bin.
	Release string `json:"release,omitempty" toml:"release"`
	// Windows: release also builds windows-x86_64.
	Windows bool `json:"windows" toml:"windows"`
	// Watch: in a repository with several tools, only commits to these
	// paths make this one outdated.
	Watch string `json:"watch,omitempty" toml:"watch"`
	// Check: shell run inside the checkout before any target is built:
	// the tool's own tests; a failure stops the publish.
	Check string `json:"check,omitempty" toml:"check"`
	// Needs: the system packages its release build needs at run time, by
	// package manager (`pacman`, `apt`): a release install adds those
	// missing before it links the tool, and names them.
	Needs map[string][]string `json:"needs,omitempty" toml:"needs"`
}

// restartMicedale restarts the GUI where it runs as a user service; a
// change started from the GUI runs as its own transient unit, so this
// restart does not cut it off.
const restartMicedale = `systemctl --user try-restart micedale.service 2>/dev/null && systemctl --user is-active --quiet micedale.service && echo 'restarted micedale.service'; true`

// lmiceUpdate builds lmice from the device's checkout: pure Go `lmice`
// with `lmice-go` linked to it and `lmice-root` on Linux (ADR 0132). On a
// Mac lmice is installed from the darwin release and never built there.
// The integrations' data goes to ~/.local/share/linuxmice/components, where
// lmice in ~/.local/bin looks.
const lmiceUpdate = `set -eu; if [ "$(uname -s)" = Darwin ]; then echo 'lmice on macOS is installed from its release and never built there: lmice tools install lmice -d DEVICE -y (lmice tools roll lmice does it)' >&2; exit 1; fi; v=$(git log -1 --format=%cd --date=format:%Y.%m.%d)-$(git rev-parse --short=10 HEAD); d="$HOME/.local/bin"; (cd lmicego && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=$v -X main.Committed=$(git log -1 --format=%ct)" -o "$d/lmice.go-new" .); r="$HOME/.local/libexec/lmice-root"; if [ "$(uname -s)" = Linux ]; then mkdir -p "${r%/*}"; (cd lmicego && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=$v" -o "$r.new" ./cmd/lmice-root); fi; if [ -f "$d/lmice" ]; then cp -p "$d/lmice" "$d/lmice.bak-$(date +%Y%m%d)"; fi; mv -f "$d/lmice.go-new" "$d/lmice"; ln -sfn lmice "$d/lmice-go.lmice-new"; mv -f "$d/lmice-go.lmice-new" "$d/lmice-go"; if [ -f "$r.new" ]; then mv -f "$r.new" "$r"; fi; c="$HOME/.local/share/linuxmice/components"; mkdir -p "$c"; cp components/*.toml "$c/"`

// lmiceRestart restarts the running services that are lmice (the inbox's
// receiver): without it a roll left them on the deleted old build for
// days. A oneshot that is running an update itself is "activating", not
// "running", so it is never restarted under its own feet.
const lmiceRestart = `for u in $(systemctl --user list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}'); do case "$(systemctl --user show -p ExecStart --value "$u" 2>/dev/null)" in *'/.local/bin/lmice ;'*|*'/.local/bin/lmice-go ;'*) systemctl --user try-restart "$u" && echo "restarted $u" ;; esac; done; true`

// lmiceRelease fills one target's folder of lmice's release. Every
// system's archive holds the integrations' data (share/linuxmice/
// components). Windows: lmice.exe and lmicew.exe, the tasks' launcher
// (cmd/lmicew), each with its version resource built from a temporary copy
// of lmicego so the checkout keeps its committed one. macOS: bin/lmice and
// bin/lmice-go linked to it. Linux: bin/lmice, bin/lmice-go linked to it,
// and libexec/lmice-root. Every build carries its commit time
// (main.Committed).
const lmiceRelease = `mkdir -p "$OUT/share/linuxmice/components"; cp components/*.toml "$OUT/share/linuxmice/components/"; if [ "$GOOS" = windows ]; then s=$(mktemp -d) || exit 1; r=0; { cp -R lmicego "$s/" && (cd lmicego && env -u GOOS -u GOARCH go run ./cmd/winres -version "$v" -o "$s/lmicego/rsrc_windows_amd64.syso") && (cd "$s/lmicego" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=$v -X main.Committed=$c" -o "$OUT/bin/lmice.exe" .) && (cd lmicego && env -u GOOS -u GOARCH go run ./cmd/winres -name lmicew -version "$v" -o "$s/lmicego/cmd/lmicew/rsrc_windows_amd64.syso") && (cd "$s/lmicego" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -H=windowsgui" -o "$OUT/bin/lmicew.exe" ./cmd/lmicew); } || r=1; rm -rf "$s"; exit $r; fi; if [ "$GOOS" = darwin ]; then (cd lmicego && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=$v -X main.Committed=$c" -o "$OUT/bin/lmice" .) || exit 1; ln -s lmice "$OUT/bin/lmice-go"; exit 0; fi; set -eu; (cd lmicego && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=$v -X main.Committed=$c" -o "$OUT/bin/lmice" .); ln -s lmice "$OUT/bin/lmice-go"; if [ "$GOOS" = linux ]; then mkdir -p "$OUT/libexec"; (cd lmicego && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=$v" -o "$OUT/libexec/lmice-root" ./cmd/lmice-root); fi`

// toolCatalog is lmice's own tools, whatever is switched on.
func toolCatalog() []toolRecipe {
	linuxmice := checkoutsSetting() + "/linuxmice"
	return []toolRecipe{
		{
			Name: "lmice", Binary: "~/.local/bin/lmice", Repo: linuxmice,
			Update: lmiceUpdate, Restart: lmiceRestart, Release: lmiceRelease,
			// lmice.exe: the Windows target of lmice's own release.
			Windows: true,
			Watch:   "components lmicego",
			// The owner's words may not rise above their recorded counts,
			// then go vet and the Go tests with PowerShell required (the
			// release host is where they must not be skipped).
			// tools/go-test.sh splits lmicego's own package over the CPUs
			// as separate processes: in one process it took about twice as
			// long.
			Check: `(cd lmicego && go run ./cmd/owner-words && go vet ./... && GOOS=windows go vet ./...) && LMICE_REQUIRE_PWSH=1 tools/go-test.sh lmicego`,
		},
		{
			// The GUI (ADR 0098): a Go module inside this repository.
			Name: "micedale", Binary: "~/.local/bin/micedale", Repo: linuxmice,
			Update:  `set -eu; v=$(git log -1 --format=%cd --date=format:%Y.%m.%d)-$(git rev-parse --short=10 HEAD); t=$(mktemp "${TMPDIR:-/tmp}/micedale.XXXXXX"); trap 'rm -f "$t"' EXIT; cd micedale; CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X linuxmice/micedale/internal/gui.Version=$v" -o "$t" .; cp -p "$TOOL_BINARY" "$TOOL_BINARY.bak-$(date +%Y%m%d)" 2>/dev/null || true; install -m 755 "$t" "$TOOL_BINARY.new"; mv -f "$TOOL_BINARY.new" "$TOOL_BINARY"`,
			Restart: restartMicedale,
			Release: `cd micedale; CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X linuxmice/micedale/internal/gui.Version=$v" -o "$OUT/bin/micedale" .`,
			Watch:   "micedale",
			Check:   `(cd lmicego && go run ./cmd/owner-words) && (cd micedale && go vet ./... && go test -count=1 ./...) && (cd micedale/app && CGO_ENABLED=0 go vet -tags "purego gtk3" ./... && CGO_ENABLED=0 go test -tags "purego gtk3" -count=1 ./...)`,
		},
	}
}

// toolComponent is a component file's tools and the module that offers
// them ([bridge] module, the integrations module when it names none).
type toolComponent struct {
	module string
	tools  []toolRecipe
}

// toolComponentFiles is the component files a recipe can come from, in
// lmice's bridge order: this build's (componentsDir) by name, the owner's
// own (the fleet folder's components/, read only when this account owns
// it and nobody else may write it) after them, one of the owner's
// replacing a built-in file of the same name.
var toolComponentFiles = func() []string {
	var files []string
	own := ""
	if path, err := fleetFilePath(); err == nil {
		own = ownComponentsDir(filepath.Dir(path))
	}
	ownNames := map[string]bool{}
	var owned []string
	if own != "" {
		entries, _ := os.ReadDir(own)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".toml") && ownComponent(filepath.Join(own, e.Name())) {
				ownNames[e.Name()] = true
				owned = append(owned, filepath.Join(own, e.Name()))
			}
		}
	}
	if dir := componentsDir(); dir != "" {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".toml") && !ownNames[e.Name()] {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	sort.Strings(files)
	sort.Strings(owned)
	return append(files, owned...)
}

// componentTools reads one component file's [[bridge.tool]] recipes;
// {checkouts} at the start of a repo is the fleet's checkouts folder.
func componentTools(text string) (toolComponent, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return toolComponent{}, err
	}
	bridge, ok := doc["bridge"].(map[string]any)
	if !ok {
		return toolComponent{}, nil
	}
	c := toolComponent{module: "integrations"}
	if m, ok := bridge["module"].(string); ok && m != "" {
		c.module = m
	}
	list, _ := bridge["tool"].([]any)
	for _, item := range list {
		t, ok := item.(map[string]any)
		if !ok {
			return toolComponent{}, errors.New("[[bridge.tool]] is not a table")
		}
		var r toolRecipe
		if _, err := toml.Decode(t, &r); err != nil {
			return toolComponent{}, err
		}
		if rest, ok := strings.CutPrefix(r.Repo, "{checkouts}"); ok {
			r.Repo = checkoutsSetting() + rest
		}
		c.tools = append(c.tools, r)
	}
	return c, nil
}

// toolRecipes is every recipe this install knows: lmice's own, the
// integrations' while their module is on (a new install starts with
// lmice's own, ADR 0106), then tools.toml's.
func toolRecipes() ([]toolRecipe, error) {
	recipes := toolCatalog()
	here := readModulesHere()
	for _, file := range toolComponentFiles() {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		c, err := componentTools(string(raw))
		if err != nil {
			fmt.Fprintf(os.Stderr, "lmice: %s: %v\n", filepath.Base(file), err)
			continue
		}
		if len(c.tools) > 0 && here.on(c.module) {
			recipes = append(recipes, c.tools...)
		}
	}
	path := toolSettingsPath()
	raw, err := settingsFile("tools", path)
	if errors.Is(err, os.ErrNotExist) {
		return recipes, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %v", path, err)
	}
	own, err := parseToolSettings(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %v", path, err)
	}
	for _, t := range own {
		if err := validToolName(t.Name); err != nil {
			return nil, err
		}
		kept := recipes[:0]
		for _, r := range recipes {
			if r.Name != t.Name {
				kept = append(kept, r)
			}
		}
		recipes = append(kept, t)
	}
	return recipes, nil
}

// parseToolSettings reads tools.toml's [[tool]] tables; name, binary and
// repo are required.
func parseToolSettings(text string) ([]toolRecipe, error) {
	doc, err := toml.Parse(text)
	if err != nil {
		return nil, err
	}
	list, _ := doc["tool"].([]any)
	var out []toolRecipe
	for _, item := range list {
		t, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("tool is not an array of tables")
		}
		var r toolRecipe
		if _, err := toml.Decode(t, &r); err != nil {
			return nil, err
		}
		for key, value := range map[string]string{"name": r.Name, "binary": r.Binary, "repo": r.Repo} {
			if value == "" {
				return nil, fmt.Errorf("a [[tool]] has no %s", key)
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// toolSettingsPath is ~/.config/linuxmice/tools.toml (XDG_CONFIG_HOME
// first).
func toolSettingsPath() string {
	config := os.Getenv("XDG_CONFIG_HOME")
	if config == "" {
		config = filepath.Join(fleetHome(), ".config")
	}
	return filepath.Join(config, "linuxmice", "tools.toml")
}

// validToolName: letters, digits, - _ and ., at most 64.
func validToolName(name string) error {
	ok := name != "" && len(name) <= 64
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			ok = false
		}
	}
	if !ok {
		return fmt.Errorf("invalid tool name %q", name)
	}
	return nil
}

// unknownTool names the tools there are.
func unknownTool(name string, recipes []toolRecipe) error {
	names := make([]string, len(recipes))
	for i, r := range recipes {
		names[i] = r.Name
	}
	return fmt.Errorf("unknown tool %q; known: %s", name, strings.Join(names, ", "))
}

// findToolRecipe is one tool's recipe by name.
func findToolRecipe(name string) (toolRecipe, error) {
	if err := validToolName(name); err != nil {
		return toolRecipe{}, err
	}
	recipes, err := toolRecipes()
	if err != nil {
		return toolRecipe{}, err
	}
	for _, r := range recipes {
		if r.Name == name {
			return r, nil
		}
	}
	return toolRecipe{}, unknownTool(name, recipes)
}

// toolsRecipesReport is `lmice-go tools recipes -o json`, for the Rust part.
type toolsRecipesReport struct {
	Schema string       `json:"schema_version"`
	Tools  []toolRecipe `json:"tools"`
}

func runToolsRecipes(opts cli.Options, out io.Writer) error {
	recipes, err := toolRecipes()
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, toolsRecipesReport{Schema: "linuxmice.tools.recipes.v1", Tools: recipes})
	}
	for _, r := range recipes {
		fmt.Fprintln(out, r.Name)
	}
	return nil
}
