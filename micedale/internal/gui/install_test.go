package gui

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The install site answers without signing in, only its own files, only
// to reads, and only from the networks micedale answers at all.
func TestTheInstallSiteAnswersWithoutSigningIn(t *testing.T) {
	server := linuxmiceTestServer(t)
	dir := t.TempDir()
	t.Setenv("MICEDALE_INSTALL_DIR", dir)
	tailnet := "100.64.0.42:12345"
	proxied := map[string]string{"X-Forwarded-For": "100.64.0.9"}

	// Not built yet: the scripts say how.
	w := call(server, "GET", "/install/install.sh", "127.0.0.1:5", proxied)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "lmice tools installer build") {
		t.Fatalf("not built: %d %s", w.Code, w.Body.String())
	}

	version := "2026.11.08-abcdef1234"
	files := map[string]string{
		"install.sh":    "#!/bin/sh\n",
		"install.ps1":   "& { }\n",
		"reach.ps1":     "& { 'reach' }\n",
		"reach.txt":     "fleet acme\n",
		"solo.ps1":      "& { 'solo' }\n",
		"uninstall.ps1": "& { 'off' }\n",
		"uninstall.sh":  "#!/bin/sh\n# off\n",
		"fleet.pub":     "ssh-ed25519 AAAA linuxmice-fleet@device\n",
		"ca.crt":        "-----BEGIN CERTIFICATE-----\n",
		"lmice/latest":  version + "\nlinux-x86_64\n",
		"lmice/" + version + "/lmice-" + version + "-linux-x86_64.tar.gz":                "archive",
		"lmice/" + version + "/lmice-" + version + "-linux-x86_64.tar.gz.sha256":         "sum",
		"lmice/" + version + "/lmice-" + version + "-linux-x86_64.tar.gz.sha256.minisig": "sig",
		"site.json":                       "{}",
		"lmice/" + version + "/notes.txt": "x",
		// A product the site offers beside lmice, laid out the same.
		"widget/latest": version + "\nlinux-x86_64\n",
		"widget/" + version + "/widget-" + version + "-linux-x86_64.tar.gz":                "widget archive",
		"widget/" + version + "/widget-" + version + "-linux-x86_64.tar.gz.sha256.minisig": "widget sig",
		"widget/" + version + "/lmice-" + version + "-linux-x86_64.tar.gz":                 "another tool's name",
		"widget/notes": "x",
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A tool named in capitals is refused even when its files are there;
	// where names differ only by case (Windows, a Mac), that file would be
	// widget's own, so it is written only where the file system tells them
	// apart.
	if _, err := os.Stat(filepath.Join(dir, "WIDGET", "latest")); err != nil {
		_ = os.MkdirAll(filepath.Join(dir, "Widget"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "Widget", "latest"), []byte("x"), 0o644)
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(dir, "lmice", version, "lmice-x.tar.gz"))

	for _, c := range []struct {
		path, remote string
		header       map[string]string
		want         int
		body, kind   string
	}{
		{"/install/install.sh", "127.0.0.1:5", proxied, http.StatusOK, "#!/bin/sh\n", "text/plain; charset=utf-8"},
		{"/install/install.ps1", tailnet, nil, http.StatusOK, "& { }\n", "text/plain; charset=utf-8"},
		// The one-line addresses: the same scripts, each with its ending.
		{"/reach", "127.0.0.1:5", proxied, http.StatusOK, "& { 'reach' }\n", "text/plain; charset=utf-8"},
		{"/solo", tailnet, nil, http.StatusOK, "& { 'solo' }\n", "text/plain; charset=utf-8"},
		// The reach list as data, for the reach script run from a clone.
		{"/install/reach.txt", tailnet, nil, http.StatusOK, "fleet acme\n", "text/plain; charset=utf-8"},
		{"/join", tailnet, nil, http.StatusOK, "& { }\n", "text/plain; charset=utf-8"},
		{"/uninstall", tailnet, nil, http.StatusOK, "& { 'off' }\n", "text/plain; charset=utf-8"},
		{"/install/uninstall.ps1", tailnet, nil, http.StatusOK, "& { 'off' }\n", "text/plain; charset=utf-8"},
		{"/install/uninstall.sh", "127.0.0.1:5", proxied, http.StatusOK, "#!/bin/sh\n# off\n", "text/plain; charset=utf-8"},
		{"/install/fleet.pub", tailnet, nil, http.StatusOK, "ssh-ed25519 AAAA linuxmice-fleet@device\n", "text/plain; charset=utf-8"},
		// The fleet's own authority, which the lines check by its SHA-256.
		{"/install/ca.crt", "127.0.0.1:5", proxied, http.StatusOK, "-----BEGIN CERTIFICATE-----\n", "text/plain; charset=utf-8"},
		{"/install/lmice/latest", tailnet, nil, http.StatusOK, version + "\nlinux-x86_64\n", "text/plain; charset=utf-8"},
		{"/install/lmice/" + version + "/lmice-" + version + "-linux-x86_64.tar.gz", tailnet, nil, http.StatusOK, "archive", "application/gzip"},
		{"/install/lmice/" + version + "/lmice-" + version + "-linux-x86_64.tar.gz.sha256.minisig", tailnet, nil, http.StatusOK, "sig", "text/plain; charset=utf-8"},
		// A product's, by the same patterns.
		{"/install/widget/latest", tailnet, nil, http.StatusOK, version + "\nlinux-x86_64\n", "text/plain; charset=utf-8"},
		{"/install/widget/" + version + "/widget-" + version + "-linux-x86_64.tar.gz", tailnet, nil, http.StatusOK, "widget archive", "application/gzip"},
		{"/install/widget/" + version + "/widget-" + version + "-linux-x86_64.tar.gz.sha256.minisig", tailnet, nil, http.StatusOK, "widget sig", "text/plain; charset=utf-8"},
		// Not another tool's file in its folder, nor other names.
		{"/install/widget/" + version + "/lmice-" + version + "-linux-x86_64.tar.gz", tailnet, nil, http.StatusNotFound, "", ""},
		{"/install/widget/notes", tailnet, nil, http.StatusNotFound, "", ""},
		{"/install/Widget/latest", tailnet, nil, http.StatusNotFound, "", ""},
		{"/install/widget/2026.11.01-other/widget-" + version + "-linux-x86_64.tar.gz", tailnet, nil, http.StatusNotFound, "", ""},
		// What the folder holds for lmice itself, other names and a link out
		// of it are not served.
		{"/install/site.json", tailnet, nil, http.StatusNotFound, "", ""},
		{"/install/lmice/" + version + "/notes.txt", tailnet, nil, http.StatusNotFound, "", ""},
		{"/install/lmice/" + version + "/lmice-x.tar.gz", tailnet, nil, http.StatusNotFound, "", ""},
		{"/install/", tailnet, nil, http.StatusNotFound, "", ""},
		{"/install/lmice/", tailnet, nil, http.StatusNotFound, "", ""},
		// The internet is still refused.
		{"/install/install.sh", "8.8.8.8:1", nil, http.StatusForbidden, "", ""},
	} {
		w := call(server, "GET", c.path, c.remote, c.header)
		if w.Code != c.want {
			t.Errorf("%s from %s: got %d, want %d", c.path, c.remote, w.Code, c.want)
			continue
		}
		if c.body != "" && (w.Body.String() != c.body || w.Header().Get("Content-Type") != c.kind) {
			t.Errorf("%s: got %q (%s)", c.path, w.Body.String(), w.Header().Get("Content-Type"))
		}
	}
	// A path that climbs out is cleaned by the mux (a redirect to /etc/passwd,
	// which is not a route): never served.
	if w := call(server, "GET", "/install/lmice/../../etc/passwd", tailnet, nil); w.Code == http.StatusOK {
		t.Fatal("a climbing path was served")
	}
	// Reads only: a post is refused before anything else, and is not a way
	// past the sign-in.
	if w := call(server, "POST", "/install/install.sh", tailnet, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("post: %d", w.Code)
	}
	if w := call(server, "HEAD", "/install/install.sh", tailnet, nil); w.Code != http.StatusOK {
		t.Fatalf("head: %d", w.Code)
	}
}
