//go:build !windows

// The vault on Linux (RunLinux, handed over by the Rust lmice). lmice.exe
// answers vault itself (vault.Run, main.go), so these tests, with their
// Unix file modes and the Rust lmice's recorded answers, do not run there.

package vault

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// vault http through the real curl to a made-up site on 127.0.0.1 (a TLS
// server of this test, its certificate given to curl in CURL_CA_BUNDLE):
// the secret reaches the server as the bearer token and never comes back
// in the answer, which the server echoes.
func TestHTTPGoesOutThroughCurlAndComesBackScrubbed(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	template := useTemplateHome(t)
	home := filepath.Join(t.TempDir(), "run")
	copyTree(t, filepath.Join(template, "home"), home)
	asWho(t, "agent", template)
	setTestHome(t, home)
	// A made-up secret of this server's address, encrypted to work's key.
	keys := filepath.Join(home, ".config", "linuxmice", "vault")
	pub, err := exec.Command("age-keygen", "-y", filepath.Join(keys, "work.key")).Output()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".local", "share", "linuxmice", "vault", "work")
	writeAt(t, filepath.Join(dir, "local.toml"), "kind = \"token\"\nuser = \"\"\ndomains = [\"127.0.0.1\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nuses = [\"http\"]\ntargets = []\n")
	seal := exec.Command("age", "-r", strings.TrimSpace(string(pub)), "-o", filepath.Join(dir, "local.age"))
	seal.Stdin = strings.NewReader("password = \"tok-local-4321\"\ntotp = \"\"\nnote = \"\"\nvault = \"work\"\nname = \"local\"\nsites = [\"127.0.0.1\"]\n")
	if out, err := seal.CombinedOutput(); err != nil {
		t.Fatalf("age: %v %s", err, out)
	}
	var got struct{ method, auth, kind, body string }
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got.method, got.auth, got.kind, got.body = r.Method, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)
		io.WriteString(w, "you sent "+r.Header.Get("Authorization")+"\n")
	}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeAt(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	t.Setenv("CURL_CA_BUNDLE", ca)
	for _, proxy := range []string{"https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"} {
		unsetEnv(t, proxy)
	}
	// Dead proxy env vars must be ignored (--noproxy '*').
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	t.Setenv("LMICE_VAULT_WAIT_SECONDS", "0")
	out, said, code := runUse(t, home, "agent", []string{"vault", "http", "work/local", server.URL + "/items", "--method", "post", "--data", `{"a":1}`}, "")
	if code != 0 || said != "" {
		t.Fatalf("exit %d, %q", code, said)
	}
	if out != "you sent Bearer [vault:work/local]\n\n[http 200]\n" {
		t.Errorf("the answer: %q", out)
	}
	if got.method != "POST" || got.auth != "Bearer tok-local-4321" || got.kind != "application/json" || got.body != `{"a":1}` {
		t.Errorf("the server got %+v", got)
	}
	if log := useLog(t, home); !strings.Contains(log, `vault.http success {"change": "Claude used work/local for POST 127.0.0.1:`) {
		t.Errorf("not recorded: %s", log)
	}
	// Another site's address, or plain http, is never asked.
	for _, url := range []string{"https://127.0.0.2:1/", strings.Replace(server.URL, "https://", "http://", 1)} {
		got.auth = ""
		if _, _, code := runUse(t, home, "agent", []string{"vault", "http", "work/local", url}, ""); code != 1 || got.auth != "" {
			t.Errorf("%s: exit %d, the server got %q", url, code, got.auth)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "curl.txt")); err == nil {
		t.Error("the stand-in curl ran, not curl")
	}
}
