package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// globalsShell runs a script with only the plain tools it needs on PATH
// (and the stand-ins in extra), in its own HOME: nothing of the machine's
// own npm, uv or cargo is asked.
func globalsShell(t *testing.T, home, extra, script string) string {
	t.Helper()
	linuxDeviceOnly(t, "the global tools probe and its apply (sh with sed, awk and readlink linked into a PATH of its own, npm's and uv's symbolic links)")
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "sed", "awk", "paste", "readlink", "tr", "head", "tail", "mkdir", "ln", "grep", "cat", "printf", "dirname"} {
		if p, err := exec.LookPath(tool); err == nil {
			os.Symlink(p, filepath.Join(bin, tool))
		}
	}
	path := bin
	if extra != "" {
		path = extra + ":" + bin
	}
	cmd := exec.Command(filepath.Join(bin, "sh"), "-c", script)
	cmd.Env = []string{"HOME=" + home, "PATH=" + path}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

func writeGlobalFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGlobalToolsAreReadByNameVersionAndLinks(t *testing.T) {
	// A spare's agent CLIs: one under an old nvm Node, one in an npm
	// --prefix folder reached by a link in ~/.local/bin, a bun global, a uv
	// and a pipx tool and a cargo install. None came back on a rebuild.
	home := t.TempDir()
	writeGlobalFiles(t, home, map[string]string{
		".nvm/versions/node/v24.1.0/lib/node_modules/@acme/coder/package.json":                             "{\n  \"name\": \"@acme/coder\",\n  \"version\": \"0.9.1\",\n  \"scripts\": {\n    \"test\": \"node test.js\"\n  },\n  \"dependencies\": {\n    \"install\": \"^0.13.0\"\n  }\n}",
		".nvm/versions/node/v24.1.0/lib/node_modules/@acme/coder/bin/coder.js":                             "",
		".nvm/versions/node/v24.1.0/lib/node_modules/npm/package.json":                                     `{"version": "11.0.0"}`,
		".local/agent-tools/helper/lib/node_modules/helper-ai/package.json":                                "{\n  \"name\": \"helper-ai\",\n  \"version\": \"1.18.3\",\n  \"scripts\": {\n    \"postinstall\": \"node ./postinstall.mjs\"\n  }\n}",
		".local/agent-tools/helper/lib/node_modules/helper-ai/bin/helper":                                  "",
		".local/agent-tools/helper/lib/node_modules/helper-ai-linux/package.json":                          `{"version": "1.18.3"}`,
		".bun/install/global/package.json":                                                                 "{\n  \"dependencies\": {\n    \"quick-cli\": \"^2.0.0\"\n  }\n}",
		".bun/install/global/node_modules/quick-cli/package.json":                                          `{"version": "2.1.0"}`,
		".local/share/uv/tools/web-agent/lib/python3.12/site-packages/web_agent-0.13.8.dist-info/METADATA": "",
		".local/share/uv/tools/web-agent/lib/python3.12/site-packages/httpx-0.28.1.dist-info/METADATA":     "",
		".local/share/pipx/venvs/notes/lib/python3.11/site-packages/notes-3.2.dist-info/METADATA":          "",
		".local/share/uv/tools/web-agent/bin/web-agent":                                                    "",
		".local/share/pipx/venvs/notes/bin/notes":                                                          "",
		".cargo/.crates.toml": "[v1]\n\"ripsearch 14.1.1 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"rs\", \"rs-index\"]\n\"localtool 0.1.0 (path+file:///x)\" = [\"lt\"]\n",
	})
	os.MkdirAll(filepath.Join(home, ".local/bin"), 0o755)
	// The links uv and pipx made for their tools' programs.
	os.Symlink(filepath.Join(home, ".local/share/uv/tools/web-agent/bin/web-agent"), filepath.Join(home, ".local/bin/web-agent"))
	os.Symlink(filepath.Join(home, ".local/share/pipx/venvs/notes/bin/notes"), filepath.Join(home, ".local/bin/notes"))
	os.Symlink(filepath.Join(home, ".nvm/versions/node/v24.1.0/lib/node_modules/@acme/coder/bin/coder.js"), filepath.Join(home, ".local/bin/coder"))
	os.Symlink(filepath.Join(home, ".local/agent-tools/helper/lib/node_modules/helper-ai/bin/helper"), filepath.Join(home, ".local/bin/helper"))
	// npm's own link in its prefix's bin folder, as npm makes it.
	os.MkdirAll(filepath.Join(home, ".local/agent-tools/helper/bin"), 0o755)
	os.Symlink("../lib/node_modules/helper-ai/bin/helper", filepath.Join(home, ".local/agent-tools/helper/bin/helper"))
	// A tool whose link was renamed to make room for a wrapper of its
	// name: the link is helper2-real, npm named it helper2, and the
	// wrapper ~/.local/bin/helper2 is a file of its own.
	writeGlobalFiles(t, home, map[string]string{
		".local/agent-tools/helper2/lib/node_modules/@acme/helper2/package.json": `{"version": "1.1.0"}`,
		".local/agent-tools/helper2/lib/node_modules/@acme/helper2/dist/cli.js":  "",
		".local/bin/helper2": "#!/bin/sh\nexec node \"$HOME/.local/bin/helper2-real\" \"$@\"\n",
	})
	os.MkdirAll(filepath.Join(home, ".local/agent-tools/helper2/bin"), 0o755)
	os.Symlink("../lib/node_modules/@acme/helper2/dist/cli.js", filepath.Join(home, ".local/agent-tools/helper2/bin/helper2"))
	os.Symlink(filepath.Join(home, ".local/agent-tools/helper2/lib/node_modules/@acme/helper2/dist/cli.js"), filepath.Join(home, ".local/bin/helper2-real"))
	got := parseGlobals(globalsShell(t, home, "", depsGlobalsProbe))
	want := []GlobalTool{
		{Kind: "npm", Name: "@acme/coder", Version: "0.9.1", Bins: []string{"coder"}},
		{Kind: "npm", Name: "helper-ai", Version: "1.18.3", Prefix: ".local/agent-tools/helper", Bins: []string{"helper"}, InstallScript: true},
		{Kind: "npm", Name: "@acme/helper2", Version: "1.1.0", Prefix: ".local/agent-tools/helper2", Bins: []string{"helper2-real=helper2"}},
		{Kind: "bun", Name: "quick-cli", Version: "2.1.0"},
		{Kind: "uv", Name: "web-agent", Version: "0.13.8", Bins: []string{"web-agent"}},
		{Kind: "pipx", Name: "notes", Version: "3.2", Bins: []string{"notes"}},
		{Kind: "cargo", Name: "ripsearch", Version: "14.1.1", Bins: []string{"rs", "rs-index"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("global tools:\n got %+v\nwant %+v", got, want)
	}

	// Saved and read back as the same list.
	path := filepath.Join(t.TempDir(), "globals.toml")
	if err := os.WriteFile(path, []byte(globalsText("sparebox", got, time.Now())), 0o600); err != nil {
		t.Fatal(err)
	}
	back, err := readGlobalsFile(path)
	if err != nil || !reflect.DeepEqual(back, want) {
		t.Fatalf("read back: %+v %v", back, err)
	}
}

func TestAGlobalToolWithShellInItIsNeverTaken(t *testing.T) {
	raw := strings.Join([]string{
		"tool=npm|ok-tool|1.0.0|||",
		"tool=npm|$(touch x)|1.0.0|||",
		"tool=npm|a|1.0;rm|||",
		"tool=npm|b|1.0|../../etc||",
		"tool=npm|c|1.0|.local/x|bad bin|",
		"tool=uv|@scope/x|1|||",
		"tool=gem|rails|7|||",
		"tool=npm|ok-tool|1.0.0|||",
	}, "\n")
	got := parseGlobals(raw)
	if len(got) != 1 || got[0].Name != "ok-tool" {
		t.Fatalf("taken: %+v", got)
	}
	path := filepath.Join(t.TempDir(), "globals.toml")
	os.WriteFile(path, []byte("[[tool]]\nkind = \"npm\"\nname = \"x; rm -rf ~\"\n"), 0o600)
	if _, err := readGlobalsFile(path); err == nil {
		t.Fatal("a saved list with shell in it was read")
	}
}

func TestApplyInstallsWhatIsMissingAtItsVersionAndPutsBackTheLinks(t *testing.T) {
	home := t.TempDir()
	stand := filepath.Join(t.TempDir(), "stand")
	log := filepath.Join(home, "calls")
	// npm and uv stand-ins: they log their words and make what a real
	// install would leave.
	writeGlobalFiles(t, stand, map[string]string{
		"npm": "#!/bin/sh\necho \"npm $*\" >> \"$HOME/calls\"\ncase \"$1\" in root) echo \"$HOME/node/lib/node_modules\";; prefix) echo \"$HOME/node\";; install) p=\"$HOME/node\"; [ \"$3\" = --prefix ] && p=$4 && shift 2; n=${3%@*}; mkdir -p \"$p/lib/node_modules/$n\" \"$p/bin\"; echo '{}' > \"$p/lib/node_modules/$n/package.json\";; esac\n",
		"uv":  "#!/bin/sh\necho \"uv $*\" >> \"$HOME/calls\"\nexit 1\n",
	})
	os.Chmod(filepath.Join(stand, "npm"), 0o755)
	os.Chmod(filepath.Join(stand, "uv"), 0o755)
	writeGlobalFiles(t, home, map[string]string{"node/lib/node_modules/already/package.json": "{}"})
	tools := []GlobalTool{
		{Kind: "npm", Name: "already", Version: "1.0.0"},
		{Kind: "npm", Name: "@acme/coder", Version: "0.9.1", Bins: []string{"coder"}},
		{Kind: "npm", Name: "helper-ai", Version: "1.18.3", Prefix: ".local/agent-tools/helper", Bins: []string{"helper"}},
		{Kind: "npm", Name: "@acme/helper2", Version: "1.1.0", Prefix: ".local/agent-tools/helper2", Bins: []string{"helper2-real=helper2"}},
		{Kind: "uv", Name: "web-agent", Version: "0.13.8"},
		{Kind: "pipx", Name: "notes", Version: "3.2"},
	}
	var check strings.Builder
	check.WriteString(globalsPath)
	for _, g := range tools {
		check.WriteString(g.check())
	}
	globalsAnswers(tools, globalsShell(t, home, stand, check.String()), map[string]string{"ok": "ok", "missing": "missing", "none": "unavailable"})
	var states []string
	for _, g := range tools {
		states = append(states, g.State)
	}
	if want := []string{"ok", "missing", "missing", "missing", "missing", "unavailable"}; !reflect.DeepEqual(states, want) {
		t.Fatalf("checked: %v, want %v", states, want)
	}
	var script strings.Builder
	script.WriteString(globalsPath)
	for _, g := range tools {
		if g.State == "missing" {
			script.WriteString(g.install())
		}
	}
	globalsAnswers(tools, globalsShell(t, home, stand, script.String()), map[string]string{"added": "added", "failed": "failed"})
	states = nil
	for _, g := range tools {
		states = append(states, g.State)
	}
	if want := []string{"ok", "added", "added", "added", "failed", "unavailable"}; !reflect.DeepEqual(states, want) {
		t.Fatalf("applied: %v, want %v (%+v)", states, want, tools)
	}
	calls, _ := os.ReadFile(log)
	for _, want := range []string{"npm install --global @acme/coder@0.9.1", "npm install --global --prefix " + home + "/.local/agent-tools/helper helper-ai@1.18.3", "uv tool install web-agent==0.13.8"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("no %q in:\n%s", want, calls)
		}
	}
	if strings.Contains(string(calls), "already") {
		t.Errorf("a tool already there was installed again:\n%s", calls)
	}
	// A renamed link goes back under its own name, to the tool's own bin.
	for link, to := range map[string]string{"coder": home + "/node/bin/coder", "helper": home + "/.local/agent-tools/helper/bin/helper", "helper2-real": home + "/.local/agent-tools/helper2/bin/helper2"} {
		if got, err := os.Readlink(filepath.Join(home, ".local/bin", link)); err != nil || got != to {
			t.Errorf("link %s: %q %v, want %s", link, got, err, to)
		}
	}
}

// A wrapper in ~/.local/bin copied from the old machine runs an npm the new
// one lacks; the install takes mise's npm before it.
func TestApplyTakesMisesNpmBeforeACopiedWrapper(t *testing.T) {
	home := t.TempDir()
	stand := filepath.Join(t.TempDir(), "stand")
	os.MkdirAll(stand, 0o755)
	writeGlobalFiles(t, home, map[string]string{
		".local/bin/npm":              "#!/bin/sh\nexec \"$HOME/.nvm/versions/node/v1/bin/npm\" \"$@\"\n",
		".local/share/mise/shims/npm": "#!/bin/sh\necho \"npm $*\" >> \"$HOME/calls\"\ncase \"$1\" in prefix) echo \"$HOME/node\";; install) mkdir -p \"$HOME/node/lib/node_modules/$3\";; esac\n",
	})
	os.Chmod(filepath.Join(home, ".local/bin/npm"), 0o755)
	os.Chmod(filepath.Join(home, ".local/share/mise/shims/npm"), 0o755)
	tools := []GlobalTool{{Kind: "npm", Name: "coder", Version: "1.0.0"}}
	tools[0].State = "missing"
	script := globalsPath + tools[0].install()
	globalsAnswers(tools, globalsShell(t, home, stand, script), map[string]string{"added": "added", "failed": "failed"})
	if tools[0].State != "added" {
		t.Fatalf("state %q, want added", tools[0].State)
	}
}

// With npm's ignore-scripts on, a tool whose own install script puts its
// program in place (opencode-ai copies its native binary) is installed but
// does not run: apply says so, with the one command that runs that script,
// and never runs it unasked. A tool with no install script is added.
func TestApplyNamesAToolWhoseInstallScriptDidNotRun(t *testing.T) {
	home := t.TempDir()
	stand := filepath.Join(t.TempDir(), "stand")
	os.MkdirAll(stand, 0o755)
	writeGlobalFiles(t, stand, map[string]string{
		"npm": "#!/bin/sh\necho \"npm $*\" >> \"$HOME/calls\"\ncase \"$1\" in config) echo true;; prefix) echo \"$HOME/node\";; root) echo \"$HOME/node/lib/node_modules\";; install) p=\"$HOME/node\"; [ \"$3\" = --prefix ] && p=$4 && shift 2; n=${3%@*}; mkdir -p \"$p/lib/node_modules/$n\" \"$p/bin\"; s='{}'; [ \"$n\" = coder-ai ] && s='{\"scripts\": {\"postinstall\": \"node postinstall.mjs\"}}'; echo \"$s\" > \"$p/lib/node_modules/$n/package.json\";; esac\n",
	})
	os.Chmod(filepath.Join(stand, "npm"), 0o755)
	tools := []GlobalTool{
		{Kind: "npm", Name: "coder-ai", Version: "1.18.3", Prefix: ".local/agent-tools/coder", Bins: []string{"coder"}},
		{Kind: "npm", Name: "plain", Version: "2.0.0"},
	}
	script := globalsPath
	for i := range tools {
		tools[i].State = "missing"
		script += tools[i].install()
	}
	globalsAnswers(tools, globalsShell(t, home, stand, script), map[string]string{"added": "added", "failed": "failed"})
	if tools[0].State != "failed" || tools[0].Detail != "installed, but its own install script did not run (npm's ignore-scripts is on); once trusted: npm rebuild --global --prefix ~/.local/agent-tools/coder 'coder-ai' --ignore-scripts=false" {
		t.Fatalf("coder-ai: %q %q", tools[0].State, tools[0].Detail)
	}
	if tools[1].State != "added" {
		t.Fatalf("plain: %q %q", tools[1].State, tools[1].Detail)
	}
	if calls, _ := os.ReadFile(filepath.Join(home, "calls")); strings.Contains(string(calls), "rebuild") {
		t.Fatalf("an install script was run unasked:\n%s", calls)
	}
}

// A move never runs a tool's own install script and installs nothing half
// working: with npm's ignore-scripts on, a tool saved as needing its
// install script is left out (by-hand), never installed, with the one
// command to install it yourself; it is no failure. With ignore-scripts
// off it is installed as any other.
func TestApplyLeavesOutAToolThatNeedsItsInstallScript(t *testing.T) {
	stand := filepath.Join(t.TempDir(), "stand")
	writeGlobalFiles(t, stand, map[string]string{
		"npm": "#!/bin/sh\necho \"npm $*\" >> \"$HOME/calls\"\ncase \"$1\" in config) cat \"$HOME/ignore-scripts\";; prefix) echo \"$HOME/node\";; root) echo \"$HOME/node/lib/node_modules\";; install) p=\"$HOME/node\"; [ \"$3\" = --prefix ] && p=$4 && shift 2; n=${3%@*}; mkdir -p \"$p/lib/node_modules/$n\" \"$p/bin\"; echo '{}' > \"$p/lib/node_modules/$n/package.json\";; esac\n",
	})
	os.Chmod(filepath.Join(stand, "npm"), 0o755)
	for _, ignore := range []string{"true", "false"} {
		home := t.TempDir()
		writeGlobalFiles(t, home, map[string]string{"ignore-scripts": ignore + "\n"})
		tools := []GlobalTool{
			{Kind: "npm", Name: "coder-ai", Version: "1.18.3", Prefix: ".local/agent-tools/coder", Bins: []string{"coder"}, InstallScript: true},
			{Kind: "npm", Name: "@acme/fetcher", Version: "3.0.1", InstallScript: true},
			{Kind: "npm", Name: "plain", Version: "2.0.0"},
		}
		check := globalsPath
		for _, g := range tools {
			check += g.check()
		}
		globalsChecked(tools, globalsShell(t, home, stand, check))
		script := globalsPath
		for _, g := range tools {
			if g.State == "missing" {
				script += g.install()
			}
		}
		globalsAnswers(tools, globalsShell(t, home, stand, script), map[string]string{"added": "added", "failed": "failed"})
		if ignore == "false" {
			for _, g := range tools {
				if g.State != "added" {
					t.Errorf("ignore-scripts off: %s %q %q, want added", g.Name, g.State, g.Detail)
				}
			}
			continue
		}
		want := map[string][2]string{
			"coder-ai":      {"by-hand", "needs its own install script, which a move never runs (npm's ignore-scripts is on); to install it yourself: npm install --global --prefix ~/.local/agent-tools/coder coder-ai@1.18.3 --ignore-scripts=false"},
			"@acme/fetcher": {"by-hand", "needs its own install script, which a move never runs (npm's ignore-scripts is on); to install it yourself: npm install --global @acme/fetcher@3.0.1 --ignore-scripts=false"},
			"plain":         {"added", ""},
		}
		for _, g := range tools {
			if w := want[g.Name]; g.State != w[0] || g.Detail != w[1] {
				t.Errorf("%s: %q %q, want %q %q", g.Name, g.State, g.Detail, w[0], w[1])
			}
		}
		calls, _ := os.ReadFile(filepath.Join(home, "calls"))
		for _, never := range []string{"coder-ai", "fetcher", "rebuild", "ignore-scripts=false"} {
			if strings.Contains(string(calls), never) {
				t.Errorf("%q was run:\n%s", never, calls)
			}
		}
		if text := textGlobals(GlobalsReport{Source: "old", Device: "new", Tools: tools}); !strings.Contains(text, "npm:.local/agent-tools/coder:coder-ai 1.18.3 (~/.local/bin: coder): by-hand, needs its own install script") {
			t.Errorf("apply's text:\n%s", text)
		}
	}
}
