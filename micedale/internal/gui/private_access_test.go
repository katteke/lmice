package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateAccessEndpoints(t *testing.T) {
	linuxOnly(t, "lmice as an sh stand-in")
	binary := filepath.Join(t.TempDir(), "lmice")
	script := `#!/bin/sh
case "$*" in
 'private access -o json') echo '{"pending":[{"id":"0123456789abcdef","thread":"thread-1","expires":"2026-01-01T00:00:00Z"}],"history":[]}' ;;
 'private revoke 0123456789abcdef -y') exit 0 ;;
 'private revoke fedcba9876543210 -y') echo 'error: request missing' >&2; exit 1 ;;
 *) echo 'error: unexpected command' >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MICEDALE_LMICE", binary)
	t.Setenv("MICEDALE_ACTIONS", "1")
	t.Setenv("MICEDALE_RUNNER", "direct")
	server := linuxmiceTestServer(t)
	handler := server.Handler()
	person := personSession(t, server, handler)
	call := func(method, path, body string, cookie *http.Cookie, origin bool) *httptest.ResponseRecorder {
		req := signinRequest(method, path, body, tailnetBrowser)
		req.Host = "homeserver.example.ts.net:7346"
		if origin {
			req.Header.Set("Origin", "https://homeserver.example.ts.net:7346")
		} else {
			req.Header.Set("Origin", "https://other.example")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	get := call("GET", "/v1/vault/private-access", "", person, true)
	if get.Code != 200 || !strings.Contains(get.Body.String(), "0123456789abcdef") || get.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("access: %d %s", get.Code, get.Body)
	}
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"id":"0123456789abcdef"}`, 200}, {`{"id":"fedcba9876543210"}`, 502}, {`{"id":"0123456789abcdeF"}`, 400}, {`{"id":"-y"}`, 400}, {`{`, 400},
	} {
		rec := call("POST", "/v1/vault/private-revoke", c.body, person, true)
		if rec.Code != c.code {
			t.Errorf("%s: %d %s", c.body, rec.Code, rec.Body)
		}
	}
	if rec := call("POST", "/v1/vault/private-revoke", `{"id":"0123456789abcdef"}`, person, false); rec.Code != 403 {
		t.Errorf("cross origin: %d", rec.Code)
	}
	if rec := call("GET", "/v1/vault/private-access", "", nil, true); rec.Code != 401 {
		t.Errorf("anonymous: %d", rec.Code)
	}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\necho 'error: unavailable' >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if rec := call("GET", "/v1/vault/private-access", "", person, true); rec.Code != 502 {
		t.Errorf("failed access: %d %s", rec.Code, rec.Body)
	}
}

func TestPrivateAccessPanelInBundledPage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	start := strings.Index(fleetHTML, "    function privateAccessPanel(")
	end := strings.Index(fleetHTML, "    // A device's login password")
	if start < 0 || end <= start {
		t.Fatal("private access panel missing from embedded page")
	}
	script := `const state={vault:{}}; function esc(x){return String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}` + fleetHTML[start:end] + `
state.vault.privateAccess={pending:[{id:"0123456789abcdef",thread:"<thread>",expires:"soon"}],history:[{id:"0123456789abcdef",thread:"thread",at:"then",event:"shared",items:["item"]}]};
const good=privateAccessPanel(true); state.vault.privateAccess=null; state.vault.privateError="unavailable <test>"; console.log(JSON.stringify([good,privateAccessPanel(true)]));`
	cmd := exec.Command(node, "--input-type=commonjs")
	cmd.Stdin = strings.NewReader(script)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v %s", err, raw)
	}
	var pages []string
	if err = json.Unmarshal(raw, &pages); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"0123456789abcdef", "&lt;thread&gt;", "data-private-revoke", "shared", "item", "lmice private share"} {
		if !strings.Contains(pages[0], want) {
			t.Errorf("healthy page lacks %q", want)
		}
	}
	if !strings.Contains(pages[1], "unavailable &lt;test&gt;") {
		t.Errorf("failed page: %s", pages[1])
	}
}
