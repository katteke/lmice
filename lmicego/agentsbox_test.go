package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/vault"
)

// boxTestProvider is a provider of the test's own (a TLS server on
// 127.0.0.1) and the relay's client for it; got has each request it was
// sent, with its Authorization header.
func boxTestProvider(t *testing.T, answer string) (got func() []http.Header, bodies func() []map[string]any) {
	t.Helper()
	var mu sync.Mutex
	var headers []http.Header
	var sent []map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		json.Unmarshal(raw, &body)
		mu.Lock()
		headers = append(headers, r.Header.Clone())
		sent = append(sent, body)
		mu.Unlock()
		if r.URL.Path != "/api/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	providers, client := boxProviders, boxClient
	t.Cleanup(func() { boxProviders, boxClient = providers, client })
	boxProviders = map[string]boxProvider{"test": {Base: server.URL + "/api/v1", DenyCollection: providers["openrouter"].DenyCollection}}
	boxClient = server.Client()
	return func() []http.Header {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(headers)
		}, func() []map[string]any {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(sent)
		}
}

func boxTestRelay(t *testing.T, a boxArgs) *boxRelay {
	t.Helper()
	a.Provider = "test"
	r, err := newBoxRelay(cli.Options{}, a)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func boxPost(r http.Handler, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+boxDummyKey)
	r.ServeHTTP(w, req)
	return w
}

// The relay lets one path and the models named out, adds the key and the
// provider's no-data-collection routing, and records the call without the
// prompt or the key.
func TestBoxRelayAddsTheKeyAndPrivacyForTheModelsNamed(t *testing.T) {
	home := vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "sk-test-0123456789", "--domain", "127.0.0.1")
	headers, bodies := boxTestProvider(t, `{"choices":[{"message":{"content":"done"}}],"usage":{"prompt_tokens":12,"completion_tokens":3}}`)
	r := boxTestRelay(t, boxArgs{Key: "work/router", Models: []string{"vendor/model-a:free"}})
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	w := boxPost(r, "/v1/chat/completions", `{"model":"vendor/model-a:free","messages":[{"role":"user","content":"a secret plan"}],"store":true,"tools":[{"type":"function"}],"provider":{"order":["x"],"zdr":false,"data_collection":"allow"}}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"done"`) {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	h, b := headers(), bodies()
	if len(h) != 1 || h[0].Get("Authorization") != "Bearer sk-test-0123456789" {
		t.Fatalf("the provider got %v", h)
	}
	provider, _ := b[0]["provider"].(map[string]any)
	if provider["data_collection"] != "deny" || provider["zdr"] != true || b[0]["store"] != false || provider["order"] == nil {
		t.Fatalf("the provider's routing: %v", b[0]["provider"])
	}
	calls := r.done()
	if len(calls) != 1 || calls[0].PromptTokens != 12 || calls[0].CompletionTokens != 3 || calls[0].Status != 200 {
		t.Fatalf("calls: %+v", calls)
	}
	raw, err := os.ReadFile(filepath.Join(home, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	if !strings.Contains(log, `"vault.http"`) || !strings.Contains(log, "vendor/model-a:free") || !strings.Contains(log, "12 prompt + 3 completion tokens") {
		t.Fatalf("the change log: %s", log)
	}
	if strings.Contains(log, "a secret plan") || strings.Contains(log, "sk-test-0123456789") {
		t.Fatalf("the change log holds the prompt or the key: %s", log)
	}

	boxPost(r, "/v1/chat/completions", `{"model":"vendor/model-a:free","messages":[]}`)
	if sent := bodies(); len(sent) != 2 || sent[1]["provider"].(map[string]any)["zdr"] != true {
		t.Fatalf("missing default ZDR routing: %v", sent)
	}

	// --allow-data-collection leaves the routing as the tool sent it.
	r = boxTestRelay(t, boxArgs{Key: "work/router", Models: []string{"vendor/model-a:free"}, Collect: true})
	boxPost(r, "/v1/chat/completions", `{"model":"vendor/model-a:free","messages":[]}`)
	if b := bodies(); b[len(b)-1]["provider"] != nil {
		t.Fatalf("collection allowed, yet: %v", b[len(b)-1]["provider"])
	}
}

func TestBoxRelayRefusesOtherModelsAndPaths(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "sk-test-0123456789", "--domain", "127.0.0.1")
	headers, _ := boxTestProvider(t, `{}`)
	r := boxTestRelay(t, boxArgs{Key: "work/router", Models: []string{"vendor/model-a:free"}})
	cases := []struct {
		method, path, body string
		code               int
		says               string
	}{
		{"POST", "/v1/chat/completions", `{"model":"vendor/model-a:free","models":["other"]}`, 400, "fallback"},
		{"POST", "/v1/chat/completions", `{"model":"vendor/model-a:free","plugins":[{"id":"web"}]}`, 400, "client-side"},
		{"POST", "/v1/chat/completions", `{"model":"vendor/model-a:free","tools":[{"type":"openrouter:web_search"}]}`, 400, "client-side"},
		{"POST", "/v1/chat/completions", `{"model":"vendor/expensive","messages":[]}`, 403, `not one this box may use`},
		{"POST", "/v1/chat/completions", `{"messages":[]}`, 403, `not one this box may use`},
		{"POST", "/v1/chat/completions", `not json`, 400, `not a JSON object`},
		{"POST", "/v1/chat/completions", `{"model":"vendor/model-a:free","provider":"anyone"}`, 400, `provider is not an object`},
		{"GET", "/v1/chat/completions", ``, 405, `only POST`},
		{"POST", "/v1/completions", `{"model":"vendor/model-a:free"}`, 404, `does not go out of the box`},
		{"GET", "/v1/auth/key", ``, 404, `does not go out of the box`},
		{"POST", "/v1/chat/completions/../../credits", `{}`, 404, `does not go out`},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(c.method, "/", strings.NewReader(c.body))
		req.URL.Path = c.path
		r.ServeHTTP(w, req)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.says) {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, w.Code, w.Body)
		}
	}
	if len(headers()) != 0 {
		t.Fatalf("a refused call reached the provider: %v", headers())
	}
	// The models list is answered here, with the models named alone.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/v1/models", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "vendor/model-a:free") || len(headers()) != 0 {
		t.Fatalf("models: %d %s", w.Code, w.Body)
	}
}

// Without a key the agent may use for the provider's site, the box does
// not start and no call goes out.
func TestBoxRelayWithoutAKeyItMayUse(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "sk-test-0123456789", "--domain", "127.0.0.1")
	vaultAddTestSecret(t, "elsewhere", "sk-test-9876543210", "--domain", "api.example.com")
	vaultAddTestSecret(t, "nositeskey", "sk-test-5555555555")
	headers, _ := boxTestProvider(t, `{}`)
	for key, says := range map[string]string{
		"work/missing":    "may not be used for http",
		"work/elsewhere":  "belongs to api.example.com",
		"work/nositeskey": "has no sites",
	} {
		r := boxTestRelay(t, boxArgs{Key: key, Models: []string{"m"}})
		if err := r.check(); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", key, err)
		}
		w := boxPost(r, "/v1/chat/completions", `{"model":"m"}`)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "the key was not used") {
			t.Errorf("%s: %d %s", key, w.Code, w.Body)
		}
	}
	// A use the owner did not give: http taken out of its uses.
	person := vault.Person
	vault.Person = func() bool { return true }
	if _, err := vaultCmd(t, "", "uses", "work/router", "code", "-y"); err != nil {
		t.Fatal(err)
	}
	vault.Person = person
	r := boxTestRelay(t, boxArgs{Key: "work/router", Models: []string{"m"}})
	if err := r.check(); err == nil || !strings.Contains(err.Error(), "may not be used for http") {
		t.Errorf("http not allowed: %v", err)
	}
	if len(headers()) != 0 {
		t.Fatalf("a call went out: %v", headers())
	}
}

// The box shares no namespace with this machine, the network included,
// starts with no environment, and binds nothing of the home but the
// project (read-write) and the two programs (read-only, as files).
func TestBoxBwrapBindsOnlyTheProject(t *testing.T) {
	boxLinuxOnly(t)
	home := "/home/someone"
	s := boxSetup{
		Dir: home + "/src/project", Stage: "/run/user/1000/lmice-box-1",
		Lmice: home + "/.local/opt/lmice/1/bin/lmice", Program: home + "/.local/bin/opencode", Inside: boxBin + "/opencode",
		Config: ".config/opencode/opencode.json", Env: []string{"HOME=" + boxHome}, Words: []string{"run", "-y"},
		Etc: []string{"/etc/ld.so.cache"}, Symlinks: map[string]string{"/bin": "usr/bin"},
	}
	args := boxBwrap(s)
	for _, want := range []string{"--unshare-all", "--die-with-parent", "--new-session", "--clearenv"} {
		if !slices.Contains(args, want) {
			t.Errorf("no %s in %v", want, args)
		}
	}
	for _, never := range []string{"--share-net", "--bind-try", "--dev-bind", "--ro-bind-try"} {
		if slices.Contains(args, never) {
			t.Errorf("%s in %v", never, args)
		}
	}
	end := slices.Index(args, "--")
	for i := 0; i < end; i++ {
		switch args[i] {
		case "--bind":
			if src := args[i+1]; src != s.Dir && src != s.Stage+"/relay.sock" {
				t.Errorf("read-write: %s", src)
			}
		case "--ro-bind":
			src := args[i+1]
			if strings.HasPrefix(src, home) && src != s.Lmice && src != s.Program {
				t.Errorf("of the home, read-only: %s", src)
			}
		case "--setenv":
			if strings.Contains(args[i+2], home) {
				t.Errorf("the environment names the home: %s=%s", args[i+1], args[i+2])
			}
		}
	}
	for i, a := range args[:end] {
		if strings.HasPrefix(a, "/home/") && a != boxHome && !strings.HasPrefix(a, boxHome+"/") && args[i-1] != "--bind" && args[i-1] != "--ro-bind" {
			t.Errorf("a path of the home as a destination: %s", a)
		}
	}
	tail := args[end:]
	if !slices.Equal(tail, []string{"--", boxBin + "/lmice", boxInsideWord, "4000", boxSocket, "--", boxBin + "/opencode", "run", "-y"}) {
		t.Errorf("the box runs %v", tail)
	}
}

// The tool's settings point at the relay with a key that is no key, and
// nothing the box gets (its files, its environment, its command line)
// holds the vault's value.
func TestBoxNeverHoldsTheKey(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "sk-test-0123456789", "--domain", "127.0.0.1")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("OPENROUTER_API_KEY", "sk-test-0123456789")
	fake := filepath.Join(t.TempDir(), "opencode")
	os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755)
	look := boxLookPath
	boxLookPath = func(string) (string, error) { return fake, nil }
	t.Cleanup(func() { boxLookPath = look })
	a := boxArgs{Dir: t.TempDir(), Key: "work/router", Models: []string{"vendor/m:free"}, Tool: "opencode", Provider: "openrouter", Words: []string{"run", "hi"}}
	stage := t.TempDir()
	s, err := boxSetupFor(a, a.Dir, stage)
	if err != nil {
		t.Fatal(err)
	}
	if err := boxStage(s, a); err != nil {
		t.Fatal(err)
	}
	everything := strings.Join(boxBwrap(s), "\n")
	filepath.Walk(stage, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			raw, _ := os.ReadFile(path)
			everything += "\n" + string(raw)
		}
		return nil
	})
	if strings.Contains(everything, "sk-test-0123456789") || strings.Contains(everything, "OPENROUTER_API_KEY") {
		t.Fatalf("the key reached the box:\n%s", everything)
	}
	config, _ := os.ReadFile(filepath.Join(stage, "config"))
	for _, want := range []string{`"baseURL": "http://127.0.0.1:4000/v1"`, `"apiKey": "` + boxDummyKey + `"`, `"model": "lmice-box/vendor/m:free"`, `"autoupdate": false`} {
		if !strings.Contains(string(config), want) {
			t.Errorf("the tool's settings lack %s:\n%s", want, config)
		}
	}
	if !strings.Contains(everything, "TERM\nxterm-256color") {
		t.Errorf("the terminal's type is not passed on")
	}
}

func TestBoxFolderRefusesTheHomeAndItsHiddenFolders(t *testing.T) {
	boxLinuxOnly(t)
	home := t.TempDir()
	for _, d := range []string{".ssh/keys", ".config/app", "src/project"} {
		os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	for _, dir := range []string{home, filepath.Dir(home), "/", filepath.Join(home, ".ssh"), filepath.Join(home, ".config/app"), filepath.Join(home, "nothere")} {
		if _, err := boxFolder(dir, home); err == nil {
			t.Errorf("%s was taken", dir)
		}
	}
	if got, err := boxFolder(filepath.Join(home, "src/project"), home); err != nil || !strings.HasSuffix(got, "src/project") {
		t.Errorf("a project: %q %v", got, err)
	}
}

func TestBoxFolderPrivatePolicy(t *testing.T) {
	boxLinuxOnly(t)
	home := t.TempDir()
	private := filepath.Join(home, "projects", "sensitive")
	child := filepath.Join(private, "child")
	safe := filepath.Join(home, "projects", "sensitive-other")
	for _, dir := range []string{child, safe} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(home, "alias")
	if err := os.Symlink(private, alias); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(policy, []byte("# synthetic\n~/projects/sensitive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LMICE_PRIVATE_PATHS", policy)
	for _, dir := range []string{private, child, filepath.Dir(private), alias, filepath.Join(alias, "child")} {
		if _, err := boxFolder(dir, home); err == nil || strings.Contains(err.Error(), private) {
			t.Errorf("private boundary accepted or disclosed: %v", err)
		}
	}
	if _, err := boxFolder(safe, home); err != nil {
		t.Fatalf("unrelated folder: %v", err)
	}
	if err := os.WriteFile(policy, []byte(alias+"/future\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := boxFolder(private, home); err == nil {
		t.Fatal("ancestor of missing aliased private path accepted")
	}
	t.Setenv("LMICE_PRIVATE_PATHS", filepath.Join(home, "missing-policy"))
	if _, err := boxFolder(safe, home); err == nil {
		t.Fatal("missing explicit policy accepted")
	}
}

func TestBoxArgs(t *testing.T) {
	name, opts, err := cli.ParseExecAware([]string{"agents", "box", "dir", "--model", "a/b:free", "--key", "v/k", "-y", "--", "run", "-y", "--help"})
	if err != nil || name != "agents" || !opts.Yes || !agentsBoxAsked(name, opts.Rest) {
		t.Fatalf("%q %+v %v", name, opts, err)
	}
	if cli.WantsHelp(opts.Rest[1:], true) {
		t.Fatal("the tool's --help taken as the box's")
	}
	a, err := parseBoxArgs(opts.Rest[1:])
	if err != nil || a.Dir != "dir" || !slices.Equal(a.Models, []string{"a/b:free"}) || a.Key != "v/k" || a.Tool != "opencode" || !slices.Equal(a.Words, []string{"run", "-y", "--help"}) {
		t.Fatalf("%+v %v", a, err)
	}
	for _, bad := range [][]string{
		{"dir", "--key", "v/k"},
		{"dir", "--model", "m"},
		{"--model", "m", "--key", "v/k"},
		{"dir", "--model", "m", "--key", "v/k:password"},
		{"dir", "--model", "openrouter/auto", "--key", "v/k"},
		{"dir", "--model", "openrouter/free", "--key", "v/k"},
		{"dir", "--model", "a/b:online", "--key", "v/k"},
		{"dir", "--model", "m; rm", "--key", "v/k"},
		{"dir", "--model", "m", "--key", "v/k", "--tool", "other"},
		{"dir", "--model", "m", "--key", "v/k", "--provider", "other"},
		{"dir", "other", "--model", "m", "--key", "v/k"},
	} {
		if _, err := parseBoxArgs(bad); err == nil || cli.ExitCode(err) != 2 {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// Inside the box a connection to the port reaches the relay's socket.
func TestBoxForwardJoinsThePortToTheSocket(t *testing.T) {
	boxLinuxOnly(t)
	sock := filepath.Join(t.TempDir(), "relay.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go http.Serve(ul, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "relay:"+r.URL.Path) }))
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go boxForward(tl, sock)
	resp, err := http.Get("http://" + tl.Addr().String() + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "relay:/v1/models" {
		t.Fatalf("%q", body)
	}
}

// A device whose data stays on it never sends a folder to a provider.
func TestBoxRefusedOnADeviceWhoseDataStays(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	mark := filepath.Join(home, "data.toml")
	os.WriteFile(mark, []byte("data = \"local\"\n"), 0o600)
	t.Setenv("LINUXMICE_DATA_CONFIG", mark)
	name, opts, _ := cli.ParseExecAware([]string{"agents", "box", home, "--model", "m", "--key", "v/k", "-n"})
	err := runAgentsBox(opts, io.Discard)
	if name != "agents" || err == nil || !strings.Contains(err.Error(), "keeps its data on it") {
		t.Fatalf("%v", err)
	}
}

// boxLinuxOnly skips a test of the box's Linux side (bubblewrap's paths, a
// Unix socket, a Linux home) on another system, where the box refuses to run.
func boxLinuxOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("lmice agents box runs on Linux only (bubblewrap)")
	}
}

func TestBoxSelectedFiles(t *testing.T) {
	boxLinuxOnly(t)
	dir, stage := t.TempDir(), t.TempDir()
	writeTree(t, map[string]string{filepath.Join(dir, "src", "demo.go"): "sample", filepath.Join(dir, ".git", "config"): "history", filepath.Join(dir, "other"): "unselected"})
	args := []string{dir, "--file", "src/demo.go", "--model", "example", "--key", "v/k", "--tool", "shell"}
	a, err := parseBoxArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	setup, err := boxSetupFor(a, dir, stage)
	if err != nil {
		t.Fatal(err)
	}
	if setup.Dir != filepath.Join(stage, "project") || slices.Contains(boxBwrap(setup), dir) || strings.Contains(boxCommandLine(args), "demo.go") {
		t.Fatal("exposed original project or logged selection")
	}
	checked, err := boxSelectedFiles(dir, "", a.Files, nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("sample"))
	if len(checked) != 1 || checked[0] != (boxFile{Name: "src/demo.go", Size: 6, SHA256: hex.EncodeToString(sum[:])}) {
		t.Fatalf("checked: %+v", checked)
	}
	if _, err := os.Stat(filepath.Join(setup.Dir, "src")); !os.IsNotExist(err) {
		t.Fatal("the check copied a file")
	}
	if _, err := boxSelectedFiles(dir, setup.Dir, a.Files, nil); err == nil {
		t.Fatal("copied a selection that was not checked")
	}
	if _, err := boxSelectedFiles(dir, setup.Dir, a.Files, checked); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(setup.Dir, "src", "demo.go"))
	if err != nil || string(data) != "sample" {
		t.Fatal("missing selected file")
	}
	if entries, err := os.ReadDir(setup.Dir); err != nil || len(entries) != 1 {
		t.Fatal("unselected file copied")
	}
	if err := os.Symlink("src", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "other"), filepath.Join(dir, "hard")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../outside", "/etc/hosts", ".git/config", "src/../other", "alias/demo.go", "hard", "src", ""} {
		if _, err := boxSelectedFiles(dir, "", []string{bad}, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// A file changed between its check and its copy is not copied as it is
	// now: what the plan said is what goes in, or nothing starts.
	again := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "src", "demo.go"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := boxSelectedFiles(dir, again, a.Files, checked); err == nil || !strings.Contains(err.Error(), "changed after it was checked") {
		t.Fatalf("a changed file: %v", err)
	}
	// One file over 1 MiB, or more than 8 MiB in all, is refused.
	big := strings.Repeat("x", boxFileMax+1)
	writeTree(t, map[string]string{filepath.Join(dir, "big"): big})
	if _, err := boxSelectedFiles(dir, "", []string{"big"}, nil); err == nil {
		t.Error("accepted a file over the cap")
	}
	var many []string
	for i := range boxFilesMax/boxFileMax + 1 {
		name := fmt.Sprintf("part%d", i)
		writeTree(t, map[string]string{filepath.Join(dir, name): big[:boxFileMax]})
		many = append(many, name)
	}
	if _, err := boxSelectedFiles(dir, "", many, nil); err == nil || !strings.Contains(err.Error(), "together") {
		t.Errorf("a selection over the total cap: %v", err)
	}
}

func TestBoxOffline(t *testing.T) {
	boxLinuxOnly(t)
	for _, bad := range []string{"dir --offline", "dir --file a --offline --model m", "dir --offline --file a --provider openrouter", "dir --offline --file a --tool opencode", "dir --key v/k --offline --file a", "dir --file a --offline --allow-data-collection"} {
		if _, err := parseBoxArgs(strings.Fields(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	_, opts, err := cli.ParseExecAware([]string{"agents", "box", "dir", "--offline", "--file", "probe", "-y", "--", "-c", "exit 17"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := parseBoxArgs(opts.Rest[1:])
	if err != nil || !opts.Yes || !a.Offline || a.Tool != "shell" || a.Provider != "" || !slices.Equal(a.Words, []string{"-c", "exit 17"}) {
		t.Fatalf("%+v %v", a, err)
	}
	setup, err := boxSetupFor(a, "dir", "stage")
	if err != nil {
		t.Fatal(err)
	}
	args := boxBwrap(setup)
	if slices.Contains(args, boxSocket) || slices.Contains(args, boxInsideWord) || slices.Contains(args, setup.Lmice) || !slices.Contains(args, "--unshare-all") || !slices.Contains(args, "stage/project") {
		t.Fatal(args)
	}
}

func TestBoxOnlyProvider(t *testing.T) {
	base := []string{"dir", "--key", "work/router", "--model", "vendor/model", "--only-provider"}
	for _, bad := range [][]string{{""}, {"*"}, {"a,b"}, {"a//b"}, {"../b"}, {"vendor", "--only-provider", "other"}, {"vendor", "--allow-data-collection"}, {"vendor", "--model", "vendor/model:Online:free"}, {"vendor", "--model", "OpenRouter/auto:free"}} {
		if _, err := parseBoxArgs(append(slices.Clone(base), bad...)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, err := parseBoxArgs([]string{"dir", "--offline", "--file", "sample", "--only-provider", "vendor"}); err == nil {
		t.Fatal("offline provider")
	}
	a, err := parseBoxArgs(append(base, "vendor/us"))
	if err != nil {
		t.Fatal(err)
	}
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "sk-test-0123456789", "--domain", "127.0.0.1")
	_, bodies := boxTestProvider(t, `{}`)
	r := boxTestRelay(t, a)
	for _, bad := range []string{`"messages":[],"extra_route":"other"`, `"messages":[],"provider":true`, `"messages":[{"content":[{"type":"image_url"}]}]`} {
		if w := boxPost(r, "/v1/chat/completions", `{"model":"vendor/model",`+bad+`}`); w.Code != 400 {
			t.Errorf("accepted %s", bad)
		}
	}
	w := boxPost(r, "/v1/chat/completions", `{"model":"vendor/model","messages":[{"role":"user","content":[{"type":"text","text":"test"}]}],"tools":[{"type":"function"}],"provider":{"order":["other"],"only":["other"],"allow_fallbacks":true,"zdr":false,"data_collection":"allow"},"store":true}`)
	if w.Code != 200 || len(bodies()) != 1 {
		t.Fatal(w.Code, w.Body)
	}
	body := bodies()[0]
	p := body["provider"].(map[string]any)
	if fmt.Sprint(p["only"]) != "[vendor/us]" || fmt.Sprint(p["order"]) != "[vendor/us]" || p["allow_fallbacks"] != false || p["zdr"] != true || p["data_collection"] != "deny" || body["store"] != false {
		t.Fatalf("routing: %v", body)
	}
}

func TestBoxCollectionDoesNotAllowHostedTools(t *testing.T) {
	vaultTestSetup(t, false)
	vaultAddTestSecret(t, "router", "sk-test-0123456789", "--domain", "127.0.0.1")
	headers, _ := boxTestProvider(t, `{}`)
	r := boxTestRelay(t, boxArgs{Key: "work/router", Models: []string{"vendor/model"}, Collect: true})
	for _, field := range []string{`"plugins":[{"id":"web"}]`, `"web_search_options":{}`, `"tools":[{"type":"web_search"}]`, `"preset":"sample"`, `"server_tools":[]`} {
		w := boxPost(r, "/v1/chat/completions", `{"model":"vendor/model",`+field+`}`)
		if w.Code != 400 {
			t.Errorf("%s: %d", field, w.Code)
		}
	}
	boxPost(r, "/v1/private-marker", `{}`)
	boxPost(r, "/v1/chat/completions", `{"model":"private-marker"}`)
	if len(headers()) != 0 || strings.Contains(fmt.Sprint(r.done()), "private-marker") {
		t.Fatal("refusal reached provider or exposed client input")
	}
}
