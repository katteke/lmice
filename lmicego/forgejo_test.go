package main

import (
	"encoding/json"
	"errors"
	"io"
	"linuxmice/lmicego/internal/cli"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const forgejoTestToken = "fjtok-0123456789abcdef"

// forgejoStandIn is a Forgejo of the test's own (over TLS, as the vault
// asks it): organizations, the repositories in them, and every request it
// was sent; and a vault in front of it that holds the token.
type forgejoStandIn struct {
	mu    sync.Mutex
	orgs  map[string]bool
	repos map[string]map[string]any
	// keys is each repository's deploy keys.
	keys     map[string][]map[string]any
	requests []string
	posted   []map[string]any
	// vaultArgs are the words of every lmice vault http call.
	vaultArgs [][]string
	token     string
	// refuse answers every request with this status and message.
	refuse     int
	refuseText string
	server     *httptest.Server
}

func newForgejoStandIn(t *testing.T) *forgejoStandIn {
	t.Helper()
	f := &forgejoStandIn{orgs: map[string]bool{"acme": true}, repos: map[string]map[string]any{}, keys: map[string][]map[string]any{}, token: forgejoTestToken}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	setTestHome(t, t.TempDir())
	t.Setenv("LINUXMICE_AUDIT_LOG", filepath.Join(t.TempDir(), "events.jsonl"))
	oldSettings, oldList, oldHTTP, oldMachines, oldSites := forgejoSettings, forgejoVaultList, forgejoVaultHTTP, forgejoMachines, forgejoReadSites
	forgejoSettings = func() map[string]string {
		return map[string]string{"forgejo_url": f.server.URL + "/", "forgejo_repo_token": "acme/forgejo-repos"}
	}
	forgejoVaultList = func() ([]byte, error) { return nil, errors.New("no vault in a test") }
	forgejoVaultHTTP = f.vault
	forgejoMachines = func() (string, []Machine, error) { return "", nil, errors.New("no fleet in a test") }
	forgejoReadSites = func(Machine, string) (string, error) { return "", errors.New("no device in a test") }
	t.Cleanup(func() {
		forgejoSettings, forgejoVaultList, forgejoVaultHTTP, forgejoMachines, forgejoReadSites = oldSettings, oldList, oldHTTP, oldMachines, oldSites
	})
	return f
}

// vault is lmice vault http's stand-in: https only, the token in a Bearer
// header, the token taken out of the answer.
func (f *forgejoStandIn) vault(secret, method, address, data string, yes bool) (int, []byte, error) {
	f.mu.Lock()
	f.vaultArgs = append(f.vaultArgs, []string{"vault", "http", secret, address, "--method", method, "--data", data})
	f.mu.Unlock()
	if !strings.HasPrefix(address, "https://") {
		return 0, nil, errors.New("web requests go to https:// addresses only")
	}
	req, _ := http.NewRequest(method, address, strings.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+f.token)
	resp, err := f.server.Client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, []byte(strings.ReplaceAll(string(body), f.token, "[vault:"+secret+"]")), nil
}

func (f *forgejoStandIn) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+forgejoTestToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.refuse != 0 {
		w.WriteHeader(f.refuse)
		json.NewEncoder(w).Encode(map[string]string{"message": f.refuseText})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	switch {
	case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "orgs" && parts[2] == "repos":
		if !f.orgs[parts[1]] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		list := []map[string]any{}
		if r.URL.Query().Get("page") == "1" {
			for full := range f.repos {
				if owner, name, _ := strings.Cut(full, "/"); owner == parts[1] {
					list = append(list, map[string]any{"name": name})
				}
			}
		}
		json.NewEncoder(w).Encode(list)
	case len(parts) == 4 && parts[0] == "repos" && parts[3] == "keys":
		full := parts[1] + "/" + parts[2]
		if _, ok := f.repos[full]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPost {
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			f.posted = append(f.posted, body)
			fp, _ := keyFingerprint(body["key"].(string))
			k := map[string]any{"fingerprint": fp, "title": body["title"], "read_only": body["read_only"], "key": body["key"]}
			f.keys[full] = append(f.keys[full], k)
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(k)
			return
		}
		list := f.keys[full]
		if list == nil {
			list = []map[string]any{}
		}
		json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "repos":
		repo, ok := f.repos[parts[1]+"/"+parts[2]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(repo)
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "orgs":
		if !f.orgs[parts[1]] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"username": parts[1]})
	case r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "orgs" && parts[2] == "repos":
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.posted = append(f.posted, body)
		full := parts[1] + "/" + body["name"].(string)
		f.repos[full] = map[string]any{
			"full_name": full, "private": body["private"], "empty": true, "description": body["description"],
			"clone_url": "https://forgejo.example/" + full + ".git", "ssh_url": "git@forgejo.example:" + full + ".git",
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(f.repos[full])
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *forgejoStandIn) posts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.posted)
}

// noToken fails when the token was in any word lmice vault http was given.
func (f *forgejoStandIn) noToken(t *testing.T) {
	t.Helper()
	for _, args := range f.vaultArgs {
		if strings.Contains(strings.Join(args, " "), forgejoTestToken) {
			t.Fatalf("the token in a command line: %v", args)
		}
	}
}

// forgejoRun runs lmice forgejo with its output and stderr caught.
func forgejoRun(t *testing.T, args ...string) (string, error) {
	t.Helper()
	stderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	out := new(strings.Builder)
	runErr := run(append([]string{"forgejo"}, args...), out)
	w.Close()
	os.Stderr = stderr
	said, _ := io.ReadAll(r)
	return out.String() + string(said), runErr
}

func TestForgejoRepoCreatePlansWithoutYesAndChangesNothing(t *testing.T) {
	f := newForgejoStandIn(t)
	text, err := forgejoRun(t, "repo", "create", "acme/notes")
	if cli.ExitCode(err) != 3 || f.posts() != 0 {
		t.Fatalf("exit %d, %d posts: %v\n%s", cli.ExitCode(err), f.posts(), err, text)
	}
	text, err = forgejoRun(t, "repo", "create", "acme/notes", "-n")
	if cli.ExitCode(err) != 0 || f.posts() != 0 || !strings.Contains(text, "Visibility:  private") || !strings.Contains(text, f.server.URL) {
		t.Fatalf("exit %d, %d posts: %v\n%s", cli.ExitCode(err), f.posts(), err, text)
	}
	raw, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if strings.Contains(string(raw), "forgejo.repo-create") {
		t.Fatalf("a plan was recorded as a change: %s", raw)
	}
	f.noToken(t)
}

func TestForgejoRepoCreateLeavesAnExistingRepositoryAlone(t *testing.T) {
	f := newForgejoStandIn(t)
	f.repos["acme/notes"] = map[string]any{"full_name": "acme/notes", "private": true, "empty": false, "ssh_url": "git@forgejo.example:acme/notes.git"}
	out := new(strings.Builder)
	err := run([]string{"forgejo", "repo", "create", "acme/notes", "-n", "-o", "json"}, out)
	var r ForgejoRepoReport
	if err != nil || json.Unmarshal([]byte(out.String()), &r) != nil || r.Result != "exists" || r.Empty || f.posts() != 0 {
		t.Fatalf("%v %+v %d posts\n%s", err, r, f.posts(), out)
	}
}

func TestForgejoRepoCreateMakesAPrivateRepositoryByDefault(t *testing.T) {
	f := newForgejoStandIn(t)
	out := new(strings.Builder)
	err := run([]string{"forgejo", "repo", "create", "acme/notes", "--description", "Notes", "-y", "-o", "json"}, out)
	var r ForgejoRepoReport
	if err != nil || json.Unmarshal([]byte(out.String()), &r) != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.posts() != 1 || f.posted[0]["private"] != true || f.posted[0]["auto_init"] != false || f.posted[0]["name"] != "notes" || f.posted[0]["description"] != "Notes" {
		t.Fatalf("posted %+v", f.posted)
	}
	if r.Result != "created" || r.FullName != "acme/notes" || !r.Private || !r.Empty || r.SSHURL != "git@forgejo.example:acme/notes.git" || r.CloneURL == "" {
		t.Fatalf("%+v", r)
	}
	raw, _ := os.ReadFile(os.Getenv("LINUXMICE_AUDIT_LOG"))
	if !strings.Contains(string(raw), "forgejo.repo-create") || strings.Contains(string(raw), forgejoTestToken) {
		t.Fatalf("change log: %s", raw)
	}
	// A second run changes nothing.
	if _, err := forgejoRun(t, "repo", "create", "acme/notes", "-y"); err != nil || f.posts() != 1 {
		t.Fatalf("%v, %d posts", err, f.posts())
	}
	f.noToken(t)
}

func TestForgejoRepoCreatePublicOnlyWhenAskedAndSaysSo(t *testing.T) {
	f := newForgejoStandIn(t)
	text, err := forgejoRun(t, "repo", "create", "acme/site", "--public", "-n")
	if cli.ExitCode(err) != 0 || !strings.Contains(text, "PUBLIC") || f.posts() != 0 {
		t.Fatalf("%v %d\n%s", err, f.posts(), text)
	}
	text, err = forgejoRun(t, "repo", "create", "acme/site", "--public", "-y")
	if err != nil || f.posts() != 1 || f.posted[0]["private"] != false || !strings.Contains(text, "PUBLIC") {
		t.Fatalf("%v %+v\n%s", err, f.posted, text)
	}
}

func TestForgejoRepoCreateRefusesBadNamesBeforeAnyRequest(t *testing.T) {
	f := newForgejoStandIn(t)
	for _, name := range []string{"notes", "acme/", "/notes", "acme/no tes", "-acme/notes", "acme-/notes", "ac--me/notes", "acme/notes.git", "acme/x.Wiki", "acme/..", "acme/-", "acme/a/b", "acme/$(id)", strings.Repeat("a", 41) + "/n", "acme/" + strings.Repeat("n", 101)} {
		if _, err := forgejoRun(t, "repo", "create", name, "-y"); cli.ExitCode(err) != 2 {
			t.Errorf("%q: exit %d: %v", name, cli.ExitCode(err), err)
		}
	}
	for _, args := range [][]string{{"repo"}, {"repo", "delete", "acme/n"}, {"repo", "create", "acme/n", "--force"}, {"repo", "create", "acme/n", "--description", "two\nlines"}} {
		if _, err := forgejoRun(t, args...); cli.ExitCode(err) != 2 {
			t.Errorf("%v: exit %d: %v", args, cli.ExitCode(err), err)
		}
	}
	if len(f.requests) != 0 || len(f.vaultArgs) != 0 {
		t.Fatalf("asked Forgejo: %v %v", f.requests, f.vaultArgs)
	}
	for _, good := range []string{"acme/notes", "Acme.Org/my_repo-2", "a/.hidden"} {
		if _, err := forgejoParse([]string{good}); err != nil {
			t.Errorf("%s refused: %v", good, err)
		}
	}
}

func TestForgejoRepoCreateNamesAMissingScope(t *testing.T) {
	f := newForgejoStandIn(t)
	f.refuse, f.refuseText = http.StatusForbidden, "token does not have at least one of required scope(s), required=[read:repository], token scope=read:user"
	text, err := forgejoRun(t, "repo", "create", "acme/notes", "-y")
	if cli.ExitCode(err) != 1 || !strings.Contains(err.Error(), "lacks the scope read:repository") || !strings.Contains(err.Error(), "/vault") || f.posts() != 0 {
		t.Fatalf("exit %d: %v\n%s", cli.ExitCode(err), err, text)
	}
	// The POST's own scope too.
	f.refuse = 0
	inner := forgejoVaultHTTP
	forgejoVaultHTTP = func(secret, method, address, data string, yes bool) (int, []byte, error) {
		if method == http.MethodPost {
			return http.StatusForbidden, []byte(`{"message":"token does not have at least one of required scope(s): [write:organization]"}`), nil
		}
		return inner(secret, method, address, data, yes)
	}
	_, err = forgejoRun(t, "repo", "create", "acme/notes", "-y")
	if err == nil || !strings.Contains(err.Error(), "lacks the scope write:organization") {
		t.Fatalf("%v", err)
	}
}

func TestForgejoRepoCreateNeverShowsTheToken(t *testing.T) {
	f := newForgejoStandIn(t)
	f.refuse, f.refuseText = http.StatusInternalServerError, "bad token "+forgejoTestToken
	text, err := forgejoRun(t, "repo", "create", "acme/notes", "-y", "-o", "json")
	if err == nil || strings.Contains(err.Error(), forgejoTestToken) || strings.Contains(text, forgejoTestToken) {
		t.Fatalf("%v\n%s", err, text)
	}
	f.refuse = 0
	text, err = forgejoRun(t, "repo", "create", "acme/notes", "-y")
	if err != nil || strings.Contains(text, forgejoTestToken) {
		t.Fatalf("%v\n%s", err, text)
	}
	f.noToken(t)
	// A token Forgejo does not take is said as such.
	f.token = "zz-other-token"
	_, err = forgejoRun(t, "repo", "create", "acme/other", "-y")
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "zz-other-token") {
		t.Fatalf("%v", err)
	}
}

func TestForgejoRepoCreateSaysWhatTheVaultRefused(t *testing.T) {
	f := newForgejoStandIn(t)
	forgejoVaultHTTP = func(string, string, string, string, bool) (int, []byte, error) {
		return forgejoVaultAnswer(`{"error": {"code": "failed", "message": "acme/forgejo-repos may not be used for http by agents (it allows: nothing)"}}`, "", errors.New("exit status 1"))
	}
	_, err := forgejoRun(t, "repo", "create", "acme/notes", "-n")
	if err == nil || !strings.Contains(err.Error(), "may not be used for http") || !strings.Contains(err.Error(), "forgejo_repo_token") {
		t.Fatalf("%v", err)
	}
	// A secret the vault does not list: the setting and the Vault page.
	forgejoVaultList = func() ([]byte, error) {
		return []byte(`{"entries": [{"vault": "acme", "name": "other"}]}`), nil
	}
	_, err = forgejoRun(t, "repo", "create", "acme/notes", "-n")
	if err == nil || !strings.Contains(err.Error(), "forgejo_repo_token") || !strings.Contains(err.Error(), "/vault") {
		t.Fatalf("%v", err)
	}
	// No setting: what to add.
	forgejoSettings = func() map[string]string { return map[string]string{"forgejo_url": f.server.URL} }
	_, err = forgejoRun(t, "repo", "create", "acme/notes", "-n")
	if err == nil || !strings.Contains(err.Error(), `forgejo_repo_token = "VAULT/NAME"`) {
		t.Fatalf("%v", err)
	}
	if code, body, err := forgejoVaultAnswer("{\"id\": 1}\n[http 201]\n", "", nil); err != nil || code != 201 || string(body) != `{"id": 1}` {
		t.Fatalf("%d %q %v", code, body, err)
	}
}

func TestForgejoPlainAddressBecomesItsHTTPSSite(t *testing.T) {
	newForgejoStandIn(t)
	old := fleetHTTPSDomain
	fleetHTTPSDomain = func() string { return "fleet.example" }
	defer func() { fleetHTTPSDomain = old }()
	forgejoMachines = func() (string, []Machine, error) {
		return "laptop", []Machine{{ID: "laptop"}, {ID: "server", SSH: []string{"admin@192.0.2.10"}}}, nil
	}
	sites := "noise\n" + sitesBegin + "\n[[site]]\nname = \"forgejo\"\nport = 3443\nto = \"http://tailnet:3000\"\n[[site]]\nport = 7443\nto = \"http://127.0.0.1:7347\"\n" + sitesEnd + "\n"
	var asked []string
	forgejoReadSites = func(m Machine, this string) (string, error) {
		asked = append(asked, m.ID)
		return sites, nil
	}
	for plain, want := range map[string]string{
		"http://server.tailnet.example:3000": "https://server.fleet.example:3443",
		"http://192.0.2.10:3000":             "https://server.fleet.example:3443",
		"http://server:3000/":                "https://server.fleet.example:3443",
		"https://forgejo.example":            "https://forgejo.example",
	} {
		got, err := forgejoHTTPSBase(strings.TrimRight(plain, "/"))
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", plain, got, err, want)
		}
	}
	for plain, says := range map[string]string{
		"http://server:4000":     "no lmice https site in front of port 4000",
		"http://elsewhere:3000":  "no device of the fleet is elsewhere",
		"ftp://server:3000":      "not an http(s)",
		"http://user@server:300": "not an http(s)",
	} {
		if _, err := forgejoHTTPSBase(plain); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", plain, err, says)
		}
	}
	if _, err := forgejoHTTPSBase("http://server:4000"); err == nil || !strings.Contains(err.Error(), "lmice https") {
		t.Errorf("%v", err)
	}
	if strings.Join(asked, ",") == "" || strings.Contains(strings.Join(asked, ","), "laptop") {
		t.Errorf("sites asked of %v", asked)
	}
}
