package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// The pinned Unix line with the real curl against a site whose certificate
// no machine trusts: the authority the line names is taken and the script
// fetched over it, with LMICE_CACERT set; another authority stops it
// before the script is fetched.
func TestThePinnedUnixLineWithRealCurl(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	// The handler runs on the server's goroutines: what it shares with the
	// test is read and written under one lock (the race detector).
	var mu sync.Mutex
	fetched := 0
	var authority []byte
	count := func() int { mu.Lock(); defer mu.Unlock(); return fetched }
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/install/ca.crt":
			mu.Lock()
			body := authority
			mu.Unlock()
			_, _ = w.Write(body)
		case "/install/install.sh":
			mu.Lock()
			fetched++
			mu.Unlock()
			_, _ = w.Write([]byte("echo \"installed, cacert $(basename \"$LMICE_CACERT\")\"\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	// httptest's certificate is its own authority (IsCA): the stand-in for
	// the fleet's.
	mu.Lock()
	authority = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: site.Certificate().Raw})
	sum := sha256.Sum256(authority)
	mu.Unlock()
	base := site.URL + "/install"
	line := pinnedUnix("curl -fsSL "+base+"/install.sh | sh", base, hex.EncodeToString(sum[:]))
	runLine := func() (string, error) {
		cmd := exec.Command("sh", "-c", line)
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := runLine(); err != nil || !strings.Contains(out, "installed, cacert lmice-ca.crt") || count() != 1 {
		t.Fatalf("the right authority: %v %s", err, out)
	}
	// Plain curl (no --cacert) refuses the same site: the check is real.
	if out, err := exec.Command("curl", "-fsS", base+"/install.sh").CombinedOutput(); err == nil {
		t.Fatalf("curl trusted the site without the authority: %s", out)
	}
	mu.Lock()
	authority = append(authority, '\n')
	mu.Unlock()
	if out, err := runLine(); err == nil || !strings.Contains(out, "is not the fleet authority this line names") || count() != 1 {
		t.Fatalf("another authority: %v %s", err, out)
	}
}
