// `lmice agents box`: a coding agent and a model nobody vouches for, in a
// box that reaches nothing of the person's (ADR 0146). The box is
// bubblewrap with every namespace of its own, the network included: one
// folder bound read-write, the system's programs read-only, an empty home
// in memory. Its only way out is a relay this program runs outside the box
// on a unix socket bound into it: the relay lets through a provider's chat
// completions for the models named, adds the key from the vault (never
// written into the box) and the provider's no-data-collection routing, and
// records each call in the change log. Inside, this same program listens
// on 127.0.0.1 in the box's own network and forwards to that socket, so the
// tool gets an ordinary base URL.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/fileops"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

// agentsBoxHelp is `lmice agents box --help`.
const agentsBoxHelp = `lmice agents box DIR --model MODEL --key VAULT/NAME: a coding agent run with a model you do not trust, in a box that reaches nothing of yours (Linux, bubblewrap).

For an offline shell use lmice agents box DIR --offline --file PATH -y. Only selected copies are available under /work. No provider, key or relay is used. Words after -- go to sh. Standard input and output still connect to your terminal.

Use --file PATH (repeatable) to review only named files in a disposable copy. Choose ordinary visible files relative to DIR. Links are refused. Review their contents before sending. Each file stays under 1 MiB and all of them under 8 MiB; the plan shows each one's size and SHA-256, and a file that changes before it is copied stops the run. Changes to the copy are discarded on exit. Without --file the tool can read and change the entire folder.

The box sees the selected copy or DIR (read-write, as /work), the system's programs read-only (/usr), a few files of /etc (the dynamic linker's cache, nsswitch.conf, alternatives) and an empty home in memory: no ~/.ssh, ~/.config, ~/Documents, no SSH agent, vault, browser profile or other folder of yours, and none of your environment. It has a network of its own with only its loopback: no internet, no LAN, no tailnet, and none of this machine's own services on localhost. Unless --offline is set, its one way out is lmice's relay, outside the box on a unix socket: the tool inside talks to http://127.0.0.1:4000/v1 as an OpenAI-compatible provider with a dummy key, and the relay

  - lets through POST /v1/chat/completions (and answers GET /v1/models itself) and refuses every other path;
  - refuses every model but the ones --model names, with an error the tool shows;
  - adds the key from the vault for that call (lmice vault's own checks: the secret allows http and lists the provider's site), never written into the box, never printed;
  - blocks hosted tools even when data collection is allowed. --only-provider SLUG restricts OpenRouter to one provider without fallbacks. Pinned requests accept text and local function tools only. A base slug can include multiple regions. Use the full endpoint slug for a narrower route.
  - requires OpenRouter provider.data_collection = "deny" and provider.zdr = true by default. Set the account or guardrail to ZDR only to exclude Safety Retention. --allow-data-collection explicitly leaves both to the tool and account. The selected provider still sees submitted content.
  - records each call in lmice changes (the model, status and token counts, never the prompt).

The tool is a table: opencode (the default; its config is written into the box's home, pointing at the relay, with autoupdate, sharing, model lists and downloads off) and shell (sh, for looking around inside the box). Words after -- go to the tool: lmice agents box DIR ... -y -- run "fix the failing test" runs opencode run without its screen.

DIR must not overlap a listed private path. Without --file everything inside DIR, including untracked files and Git history, is visible to the tool. Use a disposable project copy with only reviewed files. DIR may not be your home, a folder above it, or one inside a hidden folder of your home (~/.ssh, ~/.config, ...). A worktree's .git file points outside DIR, which the box does not see: use a clone. The tool's sessions and settings live in the box's home and are gone when it ends.

Examples:
  lmice agents box ~/scratch/toy --model meta/muse-ember-1.1:free --key business/openrouter-api-key -n
  lmice agents box ~/scratch/toy --model meta/muse-ember-1.1:free --key business/openrouter-api-key -y
  lmice agents box ~/scratch/toy --model meta/muse-ember-1.1:free --key business/openrouter-api-key -y -- run "make the tests pass"
  lmice agents box ~/scratch/toy --model meta/muse-ember-1.1:free --key business/openrouter-api-key --tool shell -y -- -c 'ls -la ~ /work'

Options: DIR, --offline, --file PATH (repeatable), --model MODEL (repeatable; the first is the tool's default), --key VAULT/NAME, --tool opencode|shell, --provider openrouter, --only-provider SLUG, --allow-data-collection, -n (the plan: the box's bubblewrap line, the relay's rules), -y, -o json; -- then the tool's own words
Exit codes: 0 done (else the tool's own exit code), 1 failed, 2 usage error, 3 needs approval
`

// boxPort is the port the tool reaches the relay on, in the box's own
// network (nothing else listens there).
const boxPort = 4000

// boxInsideWord is the hidden first word of this program inside the box:
// the forwarder from 127.0.0.1:PORT to the relay's socket, then the tool.
const boxInsideWord = "agents-box-inside"

// Paths inside the box.
const (
	boxWork   = "/work"
	boxUser   = "user"
	boxHome   = "/home/" + boxUser
	boxBin    = "/opt/lmice-box/bin"
	boxSocket = "/run/lmice-box/relay.sock"
)

// boxProvider is a model provider the relay forwards to.
type boxProvider struct {
	// Base is its OpenAI-compatible API, https.
	Base string
	// DenyCollection enforces the provider's request-level privacy controls.
	DenyCollection func(body map[string]any) error
}

// boxProviders are the providers the relay knows (a variable: a test's
// provider is its own server).
var boxProviders = map[string]boxProvider{
	"openrouter": {
		Base: "https://openrouter.ai/api/v1",
		// OpenRouter can still allow safety retention under the account policy.
		// https://openrouter.ai/docs/guides/features/zdr
		DenyCollection: func(body map[string]any) error {
			p, _ := body["provider"].(map[string]any)
			if raw, ok := body["provider"]; ok && p == nil && raw != nil {
				return errors.New("provider is not an object")
			}
			if p == nil {
				p = map[string]any{}
			}
			p["data_collection"] = "deny"
			p["zdr"] = true
			body["store"] = false
			body["provider"] = p
			return nil
		},
	},
}

func boxClientTools(body map[string]any) error {
	for _, field := range []string{"web_search_options", "server_tools", "preset", "presets"} {
		if body[field] != nil {
			return errors.New("hosted tools and presets are not allowed in the box")
		}
	}
	// Provider routing does not cover server-side tool backends.
	// Ordinary function definitions run in the local client.
	for _, field := range []string{"plugins", "tools"} {
		if body[field] == nil {
			continue
		}
		items, ok := body[field].([]any)
		if !ok {
			return fmt.Errorf("%s must be an array", field)
		}
		for _, item := range items {
			tool, _ := item.(map[string]any)
			if field != "tools" || tool["type"] != "function" {
				return errors.New("private routing permits only client-side function tools")
			}
		}
	}
	return nil
}

// Keep routing extensions and remote media fetches out of pinned text chats.
func boxPinnedChat(body map[string]any) error {
	for k := range body {
		switch k {
		case "model", "messages", "tools", "tool_choice", "parallel_tool_calls", "provider", "store",
			"stream", "stream_options", "max_tokens", "max_completion_tokens", "temperature", "top_p", "stop",
			"seed", "frequency_penalty", "presence_penalty", "response_format", "reasoning", "reasoning_effort":
		default:
			return errors.New("unsupported field in pinned chat")
		}
	}
	messages, ok := body["messages"].([]any)
	if !ok {
		return errors.New("pinned chat requires a messages array")
	}
	for _, msg := range messages {
		m, ok := msg.(map[string]any)
		if !ok || m["audio"] != nil || m["images"] != nil {
			return errors.New("pinned chat requires text messages")
		}
		switch content := m["content"].(type) {
		case string, nil:
		case []any:
			for _, part := range content {
				p, _ := part.(map[string]any)
				if _, ok := p["text"].(string); !ok || p["type"] != "text" {
					return errors.New("pinned chat accepts only text parts")
				}
			}
		default:
			return errors.New("pinned chat requires text content")
		}
	}
	return nil
}

var boxSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*){0,3}$`)

func boxSpecificModel(model string) bool {
	parts := strings.Split(strings.ToLower(model), ":")
	return parts[0] != "openrouter/auto" && parts[0] != "openrouter/free" && !slices.Contains(parts[1:], "online")
}

// boxTool is a coding agent the box can start.
type boxTool struct {
	// Program is looked up on this machine's PATH; a program under /usr is
	// used where it is, another is bound read-only into the box's bin.
	Program string
	// Env is what the tool reads besides the box's own variables.
	Env []string
	// Config is the tool's settings file under the box's home, pointing at
	// the relay: its path in the home and its contents ("" for none).
	Config func(base string, models []string) (string, []byte, error)
}

// boxTools are the tools; another (Codex, ...) is one more entry.
var boxTools = map[string]boxTool{
	"opencode": {
		Program: "opencode",
		Env: []string{
			"OPENCODE_DISABLE_AUTOUPDATE=1", "OPENCODE_DISABLE_SHARE=1",
			"OPENCODE_DISABLE_MODELS_FETCH=1", "OPENCODE_DISABLE_LSP_DOWNLOAD=1",
			"OPENCODE_DISABLE_DEFAULT_PLUGINS=1", "OPENCODE_DISABLE_CLAUDE_CODE=1",
		},
		Config: opencodeBoxConfig,
	},
	"shell": {Program: "sh"},
}

// opencodeBoxConfig is OpenCode's settings in the box: one provider, the
// relay, with the models named and a key that is no key.
func opencodeBoxConfig(base string, models []string) (string, []byte, error) {
	entries := map[string]any{}
	for _, m := range models {
		entries[m] = map[string]any{"name": m}
	}
	config := map[string]any{
		"$schema":    "https://opencode.ai/config.json",
		"autoupdate": false,
		"share":      "disabled",
		"provider": map[string]any{
			"lmice-box": map[string]any{
				"npm":  "@ai-sdk/openai-compatible",
				"name": "lmice agents box",
				"options": map[string]any{
					"baseURL": base,
					"apiKey":  boxDummyKey,
				},
				"models": entries,
			},
		},
		"enabled_providers": []string{"lmice-box"},
		"model":             "lmice-box/" + models[0],
		"small_model":       "lmice-box/" + models[0],
	}
	data, err := json.MarshalIndent(config, "", "  ")
	return ".config/opencode/opencode.json", append(data, '\n'), err
}

// boxDummyKey is the key the tool sends; the relay drops it.
const boxDummyKey = "lmice-box-no-key"

// boxModel is a model's name as providers write it.
var boxModel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)

// boxFile is one selected file as it was read: its size and SHA-256.
type boxFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// The selected files are for a model to read: one stays under 1 MiB, all
// of them under 8 MiB.
const (
	boxFileMax  = 1 << 20
	boxFilesMax = 8 << 20
)

// boxArgs is the command line of agents box; Checked is what the check of
// its --file selection read, which the copy must find again.
type boxArgs struct {
	Offline      bool
	Files        []string
	Checked      []boxFile
	Dir          string
	Models       []string
	Key          string
	Tool         string
	Provider     string
	OnlyProvider string
	Collect      bool
	Words        []string
}

// parseBoxArgs reads the words after `agents box`.
func parseBoxArgs(rest []string) (boxArgs, error) {
	var a boxArgs
	var hasProviderOptions, explicitTool bool
	a.Provider = "openrouter"
	usage := "lmice agents box DIR --model MODEL --key VAULT/NAME [--file PATH] [--tool opencode|shell] [--allow-data-collection] -n|-y [-- WORDS]"
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		value := func() (string, error) {
			if i+1 >= len(rest) {
				return "", cli.UsageError(arg + " needs a value: " + usage)
			}
			i++
			return rest[i], nil
		}
		var err error
		var v string
		switch {
		case arg == "--":
			a.Words = slices.Clone(rest[i+1:])
			i = len(rest)
		case arg == "--offline":
			a.Offline = true
		case arg == "--file":
			if v, err = value(); err == nil {
				if v == "" || slices.Contains(a.Files, v) {
					return a, cli.UsageError("each --file needs a distinct nonempty path")
				}
				a.Files = append(a.Files, v)
			}
		case arg == "--model":
			hasProviderOptions = true
			if v, err = value(); err == nil {
				a.Models = append(a.Models, v)
			}
		case arg == "--key":
			hasProviderOptions = true
			a.Key, err = value()
		case arg == "--tool":
			explicitTool = true
			a.Tool, err = value()
		case arg == "--only-provider":
			hasProviderOptions = true
			if a.OnlyProvider != "" {
				return a, cli.UsageError("use --only-provider once")
			}
			a.OnlyProvider, err = value()
			if len(a.OnlyProvider) > 128 || !boxSlug.MatchString(a.OnlyProvider) {
				return a, cli.UsageError("--only-provider needs one OpenRouter provider slug")
			}
		case arg == "--provider":
			hasProviderOptions = true
			a.Provider, err = value()
		case arg == "--allow-data-collection":
			hasProviderOptions = true
			a.Collect = true
		case strings.HasPrefix(arg, "-"):
			return a, cli.UsageError(fmt.Sprintf("%s: unknown option; %s", arg, usage))
		case a.Dir == "":
			a.Dir = arg
		default:
			return a, cli.UsageError(fmt.Sprintf("%s: one folder only; %s", arg, usage))
		}
		if err != nil {
			return a, err
		}
	}
	switch {
	case a.Dir == "":
		return a, cli.UsageError("which folder? " + usage)
	case a.Offline:
		if len(a.Files) == 0 || hasProviderOptions || explicitTool && a.Tool != "shell" {
			return a, cli.UsageError("--offline needs at least one --file, uses only shell and accepts no provider options")
		}
		a.Provider = ""
		a.Tool = "shell"
		return a, nil
	case len(a.Models) == 0:
		return a, cli.UsageError("which model? --model MODEL (repeatable): " + usage)
	case a.Key == "":
		return a, cli.UsageError("which key? --key VAULT/NAME, the provider's API key in lmice vault: " + usage)
	}
	if a.OnlyProvider != "" && (a.Provider != "openrouter" || a.Collect) {
		return a, cli.UsageError("--only-provider requires OpenRouter with data collection denied")
	}
	if !explicitTool {
		a.Tool = "opencode"
	}
	for _, m := range a.Models {
		if !boxSpecificModel(m) {
			return a, cli.UsageError("choose a specific model without server-side search")
		}
		if !boxModel.MatchString(m) {
			return a, cli.UsageError(fmt.Sprintf("%q is not a model's name", m))
		}
	}
	if v, name, _ := strings.Cut(a.Key, "/"); !vault.Plain(v) || !vault.Plain(name) {
		return a, cli.UsageError(fmt.Sprintf("--key %s: VAULT/NAME, the secret itself (no :field)", a.Key))
	}
	if _, ok := boxTools[a.Tool]; !ok {
		return a, cli.UsageError(fmt.Sprintf("--tool %s: one of %s", a.Tool, strings.Join(slices.Sorted(maps.Keys(boxTools)), ", ")))
	}
	if _, ok := boxProviders[a.Provider]; !ok {
		return a, cli.UsageError(fmt.Sprintf("--provider %s: one of %s", a.Provider, strings.Join(slices.Sorted(maps.Keys(boxProviders)), ", ")))
	}
	return a, nil
}

// boxFolder is DIR resolved, refused where it would show the box what is
// not the project's: the home itself, a folder above it, a hidden folder of
// the home (keys, settings, the vault) or anything in one.
func boxFolder(dir, home string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%s: no such folder", dir)
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return "", fmt.Errorf("%s is not a folder", dir)
	}
	if err := boxPrivateFolder(real, home); err != nil {
		return "", err
	}
	if realHome, err := filepath.EvalSymlinks(home); err == nil {
		home = realHome
	}
	home = filepath.Clean(home)
	if real == home || strings.HasPrefix(home+"/", strings.TrimSuffix(real, "/")+"/") {
		return "", fmt.Errorf("%s is your home or holds it: the box gets a project's folder, never the home", dir)
	}
	if rel, err := filepath.Rel(home, real); err == nil && !strings.HasPrefix(rel, "..") {
		if strings.HasPrefix(strings.Split(rel, "/")[0], ".") {
			return "", fmt.Errorf("%s is inside a hidden folder of your home (%s), where keys and settings live: give the box a project's folder", dir, strings.Split(rel, "/")[0])
		}
	}
	return real, nil
}

// boxPrivateFolder compares both sides of each policy boundary, resolving
// existing symlinks even when the last part of a listed path does not exist.
func boxPrivateFolder(folder, home string) error {
	paths, err := privatePathRules(home)
	if err != nil {
		return err
	}
	for _, p := range paths {
		p, err = filepath.Abs(p)
		if err != nil {
			return errors.New("cannot resolve private path policy; the box was not started")
		}
		p, err = boxResolveMissing(p)
		if err != nil {
			return errors.New("cannot resolve private path policy; the box was not started")
		}
		if boxContains(folder, p) || boxContains(p, folder) {
			return errors.New("the folder overlaps a private path; the box was not started")
		}
	}
	return nil
}

func boxContains(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func boxResolveMissing(path string) (string, error) {
	path = filepath.Clean(path)
	var missing []string
	for {
		real, err := filepath.EvalSymlinks(path)
		if err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				real = filepath.Join(real, missing[i])
			}
			return real, nil
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(path) == path {
			return "", err
		}
		if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", err
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return "", statErr
		}
		missing = append(missing, filepath.Base(path))
		path = filepath.Dir(path)
	}
}

// boxSetup is what one box is made of.
type boxSetup struct {
	Offline  bool
	Dir      string   // the project, bound read-write at /work
	Stage    string   // the relay's private folder outside the box
	Lmice    string   // this program, bound read-only
	Program  string   // the tool's program outside
	Inside   string   // the tool's program inside
	Config   string   // the tool's settings file in the box's home ("" none)
	Env      []string // the box's whole environment
	Words    []string // the tool's words
	Etc      []string // files of /etc bound read-only
	Symlinks map[string]string
}

// boxEtc are the files of /etc the box sees: what a program needs to find
// its libraries and alternatives, nothing about this machine or person.
var boxEtc = []string{"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/nsswitch.conf", "/etc/alternatives", "/etc/localtime"}

// boxRootLinks are the top folders that are links into /usr on a merged
// system (Debian, Ubuntu, Fedora, Arch); one that is a folder is bound.
var boxRootLinks = []string{"/bin", "/sbin", "/lib", "/lib64", "/lib32"}

// boxBwrap is the bubblewrap line: every namespace its own (the network
// too), no environment but the one given, the project read-write, the
// rest read-only or in memory.
func boxBwrap(s boxSetup) []string {
	args := []string{
		"--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
		"--hostname", "box",
		"--ro-bind", "/usr", "/usr",
	}
	for _, p := range boxRootLinks {
		if target, ok := s.Symlinks[p]; ok {
			args = append(args, "--symlink", target, p)
		} else if fileops.IsDir(p) {
			args = append(args, "--ro-bind", p, p)
		}
	}
	for _, p := range s.Etc {
		args = append(args, "--ro-bind", p, p)
	}
	args = append(args,
		"--ro-bind", filepath.Join(s.Stage, "etc", "passwd"), "/etc/passwd",
		"--ro-bind", filepath.Join(s.Stage, "etc", "group"), "/etc/group",
		"--ro-bind", filepath.Join(s.Stage, "etc", "hosts"), "/etc/hosts",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		"--tmpfs", boxHome,
	)
	if s.Config != "" {
		args = append(args, "--ro-bind", filepath.Join(s.Stage, "config"), filepath.Join(boxHome, s.Config))
	}
	if !s.Offline {
		args = append(args, "--ro-bind", s.Lmice, boxBin+"/lmice", "--bind", filepath.Join(s.Stage, "relay.sock"), boxSocket)
	}
	if s.Inside != s.Program {
		args = append(args, "--ro-bind", s.Program, s.Inside)
	}
	args = append(args,
		"--bind", s.Dir, boxWork,
		"--chdir", boxWork,
	)
	for _, e := range s.Env {
		k, v, _ := strings.Cut(e, "=")
		args = append(args, "--setenv", k, v)
	}
	if s.Offline {
		return append(append(args, "--", s.Inside), s.Words...)
	}
	args = append(args, "--", boxBin+"/lmice", boxInsideWord, strconv.Itoa(boxPort), boxSocket, "--", s.Inside)
	return append(args, s.Words...)
}

// boxEnv is the box's whole environment: a plain one, the terminal's type,
// and the tool's own.
func boxEnv(tool boxTool) []string {
	shell := "/bin/sh"
	if _, err := os.Stat("/usr/bin/bash"); err == nil {
		shell = "/bin/bash"
	}
	env := []string{
		"HOME=" + boxHome, "USER=" + boxUser, "LOGNAME=" + boxUser, "SHELL=" + shell,
		"PATH=" + boxBin + ":/usr/local/bin:/usr/bin:/bin",
		"LANG=C.UTF-8", "TMPDIR=/tmp",
	}
	for _, k := range []string{"TERM", "COLORTERM"} {
		if v := os.Getenv(k); v != "" && boxPlainValue(v) {
			env = append(env, k+"="+v)
		}
	}
	return append(env, tool.Env...)
}

// boxPlainValue: a terminal's type is a word, never a path or a secret.
func boxPlainValue(v string) bool {
	return len(v) <= 64 && regexp.MustCompile(`^[A-Za-z0-9._+-]+$`).MatchString(v)
}

// BoxPlan is what agents box will do, for -n and -o json.
type BoxPlan struct {
	Offline        bool      `json:"offline,omitempty"`
	Files          []string  `json:"files,omitempty"`
	FileSums       []boxFile `json:"file_sums,omitempty"`
	Schema         string    `json:"schema_version"`
	Dir            string    `json:"dir"`
	Tool           string    `json:"tool"`
	Program        string    `json:"program"`
	Provider       string    `json:"provider"`
	OnlyProvider   string    `json:"only_provider,omitempty"`
	Upstream       string    `json:"upstream"`
	Models         []string  `json:"models"`
	Key            string    `json:"key"`
	DataCollection string    `json:"data_collection"`
	RequestZDR     bool      `json:"request_zdr"`
	BaseURL        string    `json:"base_url_in_box"`
	Bwrap          []string  `json:"bwrap"`
}

// BoxCall is one call the relay answered or refused.
type BoxCall struct {
	Model            string  `json:"model,omitempty"`
	Path             string  `json:"path"`
	Status           int     `json:"status"`
	Refused          string  `json:"refused,omitempty"`
	PromptTokens     int     `json:"prompt_tokens,omitempty"`
	CompletionTokens int     `json:"completion_tokens,omitempty"`
	Seconds          float64 `json:"seconds"`
}

// BoxReport is what a box's run did.
type BoxReport struct {
	Offline bool      `json:"offline,omitempty"`
	Schema  string    `json:"schema_version"`
	Dir     string    `json:"dir"`
	Tool    string    `json:"tool"`
	Exit    int       `json:"exit"`
	Calls   []BoxCall `json:"calls"`
	Seconds float64   `json:"seconds"`
}

// agentsBoxAsked: the line is `lmice agents box ...`.
func agentsBoxAsked(name string, rest []string) bool {
	return name == "agents" && len(rest) > 0 && rest[0] == "box"
}

// boxLookPath finds a tool's program (a variable: a test's is its own).
var boxLookPath = exec.LookPath

// boxBwrapProgram is bubblewrap (a variable: a test's is a stand-in).
var boxBwrapProgram = "/usr/bin/bwrap"

// runAgentsBox is `lmice agents box`.
func runAgentsBox(opts cli.Options, out io.Writer) (err error) {
	if cli.WantsHelp(opts.Rest[1:], true) {
		_, err := io.WriteString(out, agentsBoxHelp)
		return err
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice agents box runs on this machine (no -d, no --fleet)")
	}
	// What the tool reads goes to a provider outside: never from a device
	// whose data stays on it (ADR 0120; data_boundary.rs's DATA says moves).
	if moveGuard(Command{Name: "agents box", Data: dataMoves}) != nil {
		return fmt.Errorf("%s keeps its data on it (data = \"local\"): lmice agents box sends what the tool reads in its folder to a model provider outside, so it does not run here; nothing was started", platform.DeviceName(""))
	}
	if runtime.GOOS != "linux" {
		return errors.New("lmice agents box needs Linux (bubblewrap); run it on a Linux device of the fleet")
	}
	a, err := parseBoxArgs(opts.Rest[1:])
	if err != nil {
		return err
	}
	if _, err := os.Stat(boxBwrapProgram); err != nil {
		return fmt.Errorf("bubblewrap (%s) is not installed: sudo apt install bubblewrap (or the distribution's package), then run this again", boxBwrapProgram)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir, err := boxFolder(a.Dir, home)
	if err != nil {
		return err
	}
	if len(a.Files) > 0 {
		if a.Checked, err = boxSelectedFiles(dir, "", a.Files, nil); err != nil {
			return err
		}
	}
	setup, err := boxSetupFor(a, dir, "STAGE")
	if err != nil {
		return err
	}
	provider := boxProviders[a.Provider]
	plan := BoxPlan{
		Files: a.Files, FileSums: a.Checked, Schema: "linuxmice.agents-box.plan.v1", Dir: dir, Tool: a.Tool, Program: setup.Program,
		Provider: a.Provider, OnlyProvider: a.OnlyProvider, Upstream: provider.Base, Models: a.Models, Key: a.Key,
		DataCollection: "deny", RequestZDR: !a.Collect, BaseURL: boxBaseURL(), Bwrap: append([]string{boxBwrapProgram}, boxBwrap(setup)...),
	}
	if a.Offline {
		plan.Offline = true
		plan.BaseURL = ""
		plan.DataCollection = "offline"
		plan.RequestZDR = false
	}
	if a.Collect {
		plan.DataCollection = "the provider account's setting"
	}
	if opts.JSON && !opts.Yes {
		if err := cli.WriteJSON(out, plan); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, boxPlanText(plan))
	}
	question := fmt.Sprintf("Start %s in a box on %s with %s through %s (key %s)?", a.Tool, dir, strings.Join(a.Models, ", "), a.Provider, a.Key)
	if a.OnlyProvider != "" {
		question += " Restrict routing to " + a.OnlyProvider + " only, without fallbacks."
	}
	if a.Offline {
		question = fmt.Sprintf("Start an offline shell on disposable copies of %d selected file(s) in %s?", len(a.Files), dir)
	}
	if err := cli.Approve(opts, question); err != nil {
		if opts.JSON && err != cli.ErrPlanned {
			return cli.Answered{Err: err}
		}
		return err
	}
	defer func() {
		// The command without the tool's words: a prompt is the person's,
		// not the change log's.
		changes.Record("agents.box", boxCommandLine(os.Args[1:]), question, platform.DeviceName(""), err)
	}()
	report, err := boxRun(opts, a, dir)
	if report != nil {
		if opts.JSON {
			cli.WriteJSON(out, report)
		} else {
			fmt.Fprint(os.Stderr, boxReportText(*report))
		}
	}
	if err != nil {
		return err
	}
	if report.Exit != 0 {
		return cli.CommandExit{Code: report.Exit, Msg: fmt.Sprintf("%s ended with exit code %d", a.Tool, report.Exit)}
	}
	return nil
}

// boxCommandLine is the command as the change log keeps it: the words
// given to the tool after -- are left out.
func boxCommandLine(args []string) string {
	args = slices.Clone(args)
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		if args[i] == "--file" && i+1 < len(args) {
			i++
			args[i] = "(selected file)"
		}
	}
	if at := slices.Index(args, "--"); at >= 0 {
		return changes.Command(args[:at]) + " -- (the tool's words)"
	}
	return changes.Command(args)
}

// boxBaseURL is the relay's address as the tool inside sees it.
func boxBaseURL() string { return fmt.Sprintf("http://127.0.0.1:%d/v1", boxPort) }

// boxSetupFor is the box for these arguments, its private folder stage.
func boxSetupFor(a boxArgs, dir, stage string) (boxSetup, error) {
	tool := boxTools[a.Tool]
	if a.Offline {
		tool.Program = "/usr/bin/sh"
	}
	program, err := boxLookPath(tool.Program)
	if err != nil {
		return boxSetup{}, fmt.Errorf("%s is not installed here (%s not on PATH)", a.Tool, tool.Program)
	}
	if program, err = filepath.EvalSymlinks(program); err != nil {
		return boxSetup{}, err
	}
	inside := program
	if !strings.HasPrefix(program, "/usr/") {
		inside = boxBin + "/" + filepath.Base(tool.Program)
	}
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return boxSetup{}, fmt.Errorf("lmice's own program can't be found: %v", err)
	}
	if len(a.Files) > 0 {
		dir = filepath.Join(stage, "project")
	}
	s := boxSetup{
		Offline: a.Offline, Dir: dir, Stage: stage, Lmice: self, Program: program, Inside: inside,
		Env: boxEnv(tool), Words: a.Words, Symlinks: map[string]string{},
	}
	if tool.Config != nil {
		s.Config, _, err = tool.Config(boxBaseURL(), a.Models)
		if err != nil {
			return s, err
		}
	}
	for _, p := range boxEtc {
		if _, err := os.Stat(p); err == nil {
			s.Etc = append(s.Etc, p)
		}
	}
	for _, p := range boxRootLinks {
		if target, err := os.Readlink(p); err == nil {
			s.Symlinks[p] = target
		}
	}
	return s, nil
}

func boxPlanText(p BoxPlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "lmice agents box: %s in a box\n", p.Tool)
	if len(p.Files) > 0 {
		fmt.Fprintf(&b, "  disposable copy in %s from %s (edits discarded), copied only as read now:\n", boxWork, p.Dir)
		for _, f := range p.FileSums {
			fmt.Fprintf(&b, "    %q  %d bytes  sha256 %s\n", f.Name, f.Size, f.SHA256)
		}
	} else {
		fmt.Fprintf(&b, "  folder (read-write as %s): %s\n", boxWork, p.Dir)
	}
	fmt.Fprintf(&b, "  tool: %s (read-only)\n", p.Program)
	if p.Offline {
		fmt.Fprintln(&b, "  network: isolated, no provider or relay")
	} else {
		fmt.Fprintf(&b, "  network: the box's own, loopback only; the tool's base URL %s goes to lmice's relay outside\n", p.BaseURL)
		fmt.Fprintf(&b, "  relay: POST chat/completions to %s, models %s only, key %s added outside, data collection: %s; every call in lmice changes\n", p.Upstream, strings.Join(p.Models, ", "), p.Key, p.DataCollection)
	}
	if p.OnlyProvider != "" {
		fmt.Fprintf(&b, "  requested provider: %s only, no fallback\n", p.OnlyProvider)
	}
	if p.RequestZDR {
		fmt.Fprintln(&b, "  ZDR requested. Select ZDR only in the provider account to exclude safety retention.")
	}
	quoted := make([]string, len(p.Bwrap))
	for i, w := range p.Bwrap {
		quoted[i] = shellQuote(w)
	}
	fmt.Fprintf(&b, "  box: %s\n", strings.Join(quoted, " "))
	return b.String()
}

func boxReportText(r BoxReport) string {
	var b strings.Builder
	if r.Offline {
		return fmt.Sprintf("\nlmice agents box: offline shell exited %d after %.0fs, copy discarded\n", r.Exit, r.Seconds)
	}
	fmt.Fprintf(&b, "\nlmice agents box: %s ended (exit %d) after %.0fs; %d call(s) through the relay\n", r.Tool, r.Exit, r.Seconds, len(r.Calls))
	for _, c := range r.Calls {
		if c.Refused != "" {
			fmt.Fprintf(&b, "  refused %s %s: %s\n", c.Path, c.Model, c.Refused)
			continue
		}
		fmt.Fprintf(&b, "  %s %s: %d, %d+%d tokens, %.1fs\n", c.Path, c.Model, c.Status, c.PromptTokens, c.CompletionTokens, c.Seconds)
	}
	return b.String()
}

// boxRun makes the box's private folder, starts the relay on its socket,
// runs the box and waits for it; the folder goes when it ends.
func boxRun(opts cli.Options, a boxArgs, dir string) (*BoxReport, error) {
	var relay *boxRelay
	if !a.Offline {
		var err error
		relay, err = newBoxRelay(opts, a)
		if err != nil {
			return nil, err
		}
		// The key's gates before anything starts: a refusal says why now,
		// not as the tool's first error.
		if err := relay.check(); err != nil {
			return nil, err
		}
	}
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" || !fileops.IsDir(base) {
		base = os.TempDir()
	}
	stage, err := os.MkdirTemp(base, "lmice-box-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o700); err != nil {
		return nil, err
	}
	setup, err := boxSetupFor(a, dir, stage)
	if err != nil {
		return nil, err
	}
	if len(a.Files) > 0 {
		if _, err := boxSelectedFiles(dir, setup.Dir, a.Files, a.Checked); err != nil {
			return nil, err
		}
	}
	if err := boxStage(setup, a); err != nil {
		return nil, err
	}
	if relay != nil {
		ln, err := net.Listen("unix", filepath.Join(stage, "relay.sock"))
		if err != nil {
			return nil, err
		}
		server := &http.Server{Handler: relay, ReadHeaderTimeout: 30 * time.Second}
		go server.Serve(ln)
		defer server.Close()

	}
	start := time.Now()
	cmd := exec.Command(boxBwrapProgram, boxBwrap(setup)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = []string{}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("bubblewrap did not start: %v", err)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer close(signals)
	defer signal.Stop(signals)
	go func() {
		for range signals {
			cmd.Process.Signal(syscall.SIGTERM)
		}
	}()
	waitErr := cmd.Wait()
	report := &BoxReport{Schema: "linuxmice.agents-box.v1", Dir: dir, Tool: a.Tool, Offline: a.Offline, Seconds: time.Since(start).Seconds()}
	if relay != nil {
		report.Calls = relay.done()
	}
	var exit *exec.ExitError
	switch {
	case errors.As(waitErr, &exit):
		report.Exit = exit.ExitCode()
		if report.Exit < 0 {
			report.Exit = 128 + int(syscall.SIGTERM)
		}
	case waitErr != nil:
		return report, waitErr
	}
	return report, nil
}

// boxStage writes the files the box reads from the private folder: its
// passwd, group and hosts, and the tool's settings (no key in any).
func boxStage(s boxSetup, a boxArgs) error {
	etc := filepath.Join(s.Stage, "etc")
	if err := os.MkdirAll(etc, 0o700); err != nil {
		return err
	}
	uid, gid := os.Getuid(), os.Getgid()
	files := map[string]string{
		"passwd": fmt.Sprintf("%s:x:%d:%d:%s:%s:/bin/sh\n", boxUser, uid, gid, boxUser, boxHome),
		"group":  fmt.Sprintf("%s:x:%d:\n", boxUser, gid),
		"hosts":  "127.0.0.1 localhost box\n::1 localhost\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(etc, name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	if tool := boxTools[a.Tool]; tool.Config != nil {
		_, data, err := tool.Config(boxBaseURL(), a.Models)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(s.Stage, "config"), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- the relay

// boxRelay is the box's one way out, outside it.
type boxRelay struct {
	command      string
	opts         cli.Options
	vault        string
	name         string
	upstream     string
	host         string
	provider     boxProvider
	models       []string
	collect      bool
	onlyProvider string
	mu           sync.Mutex
	calls        []BoxCall
}

// boxClient makes the relay's requests: no proxy from the environment, no
// redirects, no limit on how long a model may write (a variable: a test's
// provider is its own server).
var boxClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: func() *http.Transport {
		t := vault.Transport()
		t.ResponseHeaderTimeout = 10 * time.Minute
		return t
	}(),
}

// boxBodyLimit is the most a request may carry (a long conversation with
// files in it, not more).
const boxBodyLimit = 32 << 20

func newBoxRelay(opts cli.Options, a boxArgs) (*boxRelay, error) {
	v, name, _, err := vault.Spec(a.Key)
	if err != nil {
		return nil, err
	}
	p := boxProviders[a.Provider]
	host := vault.HostOf(p.Base)
	if !strings.HasPrefix(p.Base, "https://") || host == "" {
		return nil, fmt.Errorf("the provider %s has no https address", a.Provider)
	}
	return &boxRelay{opts: opts, vault: v, name: name, upstream: strings.TrimSuffix(p.Base, "/"), host: host, provider: p, models: a.Models, collect: a.Collect, onlyProvider: a.OnlyProvider}, nil
}

func (r *boxRelay) commandName() string {
	if r.command == "" {
		return "agents box"
	}
	return r.command
}

// key is the secret's value for one call, through the vault's gates each
// time (a use the owner takes back stops the next call); asked: a
// person's yes for the session was had at its start.
func (r *boxRelay) key(asked bool) (string, error) {
	if broker := vault.Broker(); broker != "" && !vault.Local(r.vault) {
		return "", fmt.Errorf("%s/%s is in a vault this account reaches through a broker; agents box uses this account's own vault", r.vault, r.name)
	}
	p, err := vault.ForSite(r.opts, r.vault, r.name, r.host, "POST "+r.host+" chat/completions (lmice "+r.commandName()+")", asked)
	if err != nil {
		return "", err
	}
	if p.Password == "" {
		return "", fmt.Errorf("%s/%s holds no value", r.vault, r.name)
	}
	return p.Password, nil
}

// check is the key's gates once, before the box starts.
func (r *boxRelay) check() error {
	_, err := r.key(false)
	return err
}

func (r *boxRelay) done() []BoxCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

func (r *boxRelay) add(c BoxCall) {
	r.mu.Lock()
	r.calls = append(r.calls, c)
	r.mu.Unlock()
}

// boxRefuse answers the tool with an OpenAI-shaped error it shows.
func boxRefuse(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "lmice agents box: " + message, "type": "lmice_box", "code": status}})
}

// checkBody is the relay's rules for a request's body, before the key is
// opened: a JSON object, one of the allowed models, no fallback list, the
// provider's data collection denied. It gives the body as it goes out, or
// the status and why it is refused.
func (r *boxRelay) checkBody(raw []byte) (out []byte, model string, status int, why string) {
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, "", http.StatusBadRequest, "the request is not a JSON object"
	}
	model, _ = body["model"].(string)
	if !boxSpecificModel(model) || !slices.Contains(r.models, model) {
		return nil, "", http.StatusForbidden, "the model is not one this box may use"
	}
	if _, fallback := body["models"]; fallback {
		return nil, model, http.StatusBadRequest, "model fallback lists are not allowed in the box"
	}
	if err := boxClientTools(body); err != nil {
		return nil, model, http.StatusBadRequest, err.Error()
	}
	if r.onlyProvider != "" {
		if err := boxPinnedChat(body); err != nil {
			return nil, model, http.StatusBadRequest, err.Error()
		}
		if r.collect || r.provider.DenyCollection == nil {
			return nil, model, http.StatusBadRequest, "provider pin requires privacy controls"
		}
		p, _ := body["provider"].(map[string]any)
		if p == nil {
			if body["provider"] != nil {
				return nil, model, http.StatusBadRequest, "provider is not an object"
			}
			p = map[string]any{}
		}
		p["only"] = []string{r.onlyProvider}
		p["order"] = []string{r.onlyProvider}
		p["allow_fallbacks"] = false
		body["provider"] = p
	}
	if !r.collect && r.provider.DenyCollection != nil {
		if err := r.provider.DenyCollection(body); err != nil {
			return nil, model, http.StatusBadRequest, err.Error()
		}
	}
	out, err := json.Marshal(body)
	if err != nil {
		return nil, model, http.StatusBadRequest, "the request could not be written again"
	}
	return out, model, 0, ""
}

func (r *boxRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	start := time.Now()
	call := BoxCall{Path: "unapproved request"}
	refuse := func(status int, why string) {
		call.Status, call.Refused, call.Seconds = status, why, time.Since(start).Seconds()
		r.add(call)
		boxRefuse(w, status, why)
	}
	switch {
	case req.URL.Path == "/v1/models" && req.Method == http.MethodGet:
		data := []map[string]any{}
		for _, m := range r.models {
			data = append(data, map[string]any{"id": m, "object": "model", "owned_by": "lmice-box"})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
		return
	case req.URL.Path != "/v1/chat/completions":
		refuse(http.StatusNotFound, "this path does not go out of the box: only POST /v1/chat/completions does")
		return
	case req.Method != http.MethodPost:
		refuse(http.StatusMethodNotAllowed, "only POST goes out")
		return
	}
	call.Path = "POST /v1/chat/completions"
	raw, err := io.ReadAll(http.MaxBytesReader(w, req.Body, boxBodyLimit))
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge, fmt.Sprintf("the request is over %d MiB or could not be read", boxBodyLimit>>20))
		return
	}
	out, model, status, why := r.checkBody(raw)
	call.Model = model
	if why != "" {
		refuse(status, why)
		return
	}
	key, err := r.key(true)
	if err != nil {
		refuse(http.StatusBadGateway, "the key was not used: "+err.Error())
		return
	}
	up, err := http.NewRequestWithContext(req.Context(), http.MethodPost, r.upstream+"/chat/completions", bytes.NewReader(out))
	if err != nil {
		refuse(http.StatusBadGateway, "the provider's address can't be used")
		return
	}
	up.Header.Set("Content-Type", "application/json")
	up.Header.Set("Authorization", "Bearer "+key)
	if req.Header.Get("Accept") == "text/event-stream" {
		up.Header.Set("Accept", "text/event-stream")
	}
	resp, err := boxClient.Do(up)
	key = ""
	if err != nil {
		call.Status, call.Seconds = http.StatusBadGateway, time.Since(start).Seconds()
		r.add(call)
		r.record(call, errors.New("the provider did not answer"))
		boxRefuse(w, http.StatusBadGateway, "the provider did not answer")
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	tail := &boxTail{}
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			tail.Write(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
	call.Status, call.Seconds = resp.StatusCode, time.Since(start).Seconds()
	call.PromptTokens, call.CompletionTokens = tail.usage()
	r.add(call)
	var failure error
	if resp.StatusCode >= 400 {
		failure = fmt.Errorf("the provider answered %d", resp.StatusCode)
	}
	r.record(call, failure)
}

// record writes one call to the change log, as a vault http use is: who,
// which secret, for what; the model and tokens, never the prompt.
func (r *boxRelay) record(c BoxCall, failure error) {
	change := fmt.Sprintf("%s used %s/%s for POST %s/chat/completions through lmice %s: model %s, %d, %d prompt + %d completion tokens, %.1fs",
		vault.Who(), r.vault, r.name, r.host, r.commandName(), c.Model, c.Status, c.PromptTokens, c.CompletionTokens, c.Seconds)
	if r.onlyProvider != "" {
		change += ", requested provider " + r.onlyProvider + " only"
	}
	if !r.collect {
		change += ", data collection denied, ZDR requested"
	}
	changes.Record("vault.http", "lmice "+r.commandName()+" --key "+r.vault+"/"+r.name+" --model "+c.Model, change, platform.DeviceName(""), failure)
}

// boxTail keeps the end of an answer, where the token counts are (the
// last event of a stream, the end of a JSON answer).
type boxTail struct{ b []byte }

func (t *boxTail) Write(p []byte) {
	t.b = append(t.b, p...)
	if len(t.b) > 64<<10 {
		t.b = slices.Clone(t.b[len(t.b)-(64<<10):])
	}
}

var (
	boxPromptTokens     = regexp.MustCompile(`"prompt_tokens"\s*:\s*(\d+)`)
	boxCompletionTokens = regexp.MustCompile(`"completion_tokens"\s*:\s*(\d+)`)
)

// usage is the last counts the answer gave, 0 where it gave none.
func (t *boxTail) usage() (prompt, completion int) {
	last := func(re *regexp.Regexp) int {
		all := re.FindAllSubmatch(t.b, -1)
		if len(all) == 0 {
			return 0
		}
		n, _ := strconv.Atoi(string(all[len(all)-1][1]))
		return n
	}
	return last(boxPromptTokens), last(boxCompletionTokens)
}

// ---------------------------------------------------------------- inside

// runBoxInside is this program inside the box: 127.0.0.1:PORT of the box's
// own network forwarded to the relay's socket, then the tool, whose exit
// code is the box's. args: PORT SOCKET -- PROGRAM WORDS...
func runBoxInside(args []string, stderr io.Writer) int {
	if len(args) < 4 || args[2] != "--" {
		fmt.Fprintln(stderr, "lmice "+boxInsideWord+" PORT SOCKET -- PROGRAM [WORDS]: inside lmice agents box only")
		return 2
	}
	port, socket, program := args[0], args[1], args[3:]
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintln(stderr, "lmice agents box: the relay's port in the box:", err)
		return 1
	}
	go boxForward(ln, socket)
	cmd := exec.Command(program[0], program[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "lmice agents box:", err)
		return 127
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range signals {
			cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if code := exit.ExitCode(); code >= 0 {
			return code
		}
		return 128 + int(syscall.SIGTERM)
	}
	if err != nil {
		return 1
	}
	return 0
}

// boxForward joins each connection on ln to the relay's socket.
func boxForward(ln net.Listener, socket string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			u, err := net.Dial("unix", socket)
			if err != nil {
				return
			}
			defer u.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(u, c); u.(*net.UnixConn).CloseWrite(); done <- struct{}{} }()
			go func() { io.Copy(c, u); c.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
			<-done
			<-done
		}()
	}
}
