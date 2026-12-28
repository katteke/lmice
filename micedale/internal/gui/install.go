package gui

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The install site (lmice tools installer, LinuxMice ADR 0122 addendum):
// micedale serves the folder `lmice tools installer build` writes at
// /install/, so another machine installs lmice with one line:
//
//	curl -fsSL https://HOST:PORT/install/install.sh | sh
//	irm https://HOST:PORT/install/install.ps1 | iex
//
// These are the only routes that answer without signing in, besides the
// sign-in page itself: the scripts hold nothing secret (an address and the
// release key's public half), fleet.pub is the controller's public fleet
// key (a Windows PC's install lets it log in), ca.crt the fleet's own
// authority's certificate where the site is served on one it signed (the
// lines take it only when its SHA-256 is the one they name: LinuxMice
// lmicego/fleetca.go), and every build carries its
// signature, which the scripts check. Only GET and HEAD, only the names the folder holds,
// never a listing, and still only from the networks MICEDALE_SCOPE allows
// (on the tailnet, through Tailscale Serve). MICEDALE_INSTALL_DIR names the
// folder (default ~/.local/share/linuxmice/install).
//
// The products the site offers beside lmice (`installer build --with`) are
// laid out as lmice is, NAME/latest and NAME/VERSION/NAME-VERSION-...;
// they are served by the same patterns, a product's name being a plain
// lower-case word as the release registry names it.

var (
	installTool    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	installVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	installBuild   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.tar\.gz(\.sha256(\.minisig)?)?$`)
)

// InstallDir is the folder micedale serves at /install/.
func InstallDir() string {
	if dir := strings.TrimSpace(os.Getenv("MICEDALE_INSTALL_DIR")); dir != "" {
		return dir
	}
	return filepath.Join(homeDir(), ".local", "share", "linuxmice", "install")
}

// shortInstall are the one-line addresses (one short command, and done):
// `irm SITE/reach | iex` is the install script with its reach ending
// written in.
var shortInstall = map[string]string{"/join": "install.ps1", "/reach": "reach.ps1", "/solo": "solo.ps1", "/uninstall": "uninstall.ps1"}

func isInstallRoute(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && (strings.HasPrefix(r.URL.Path, "/install/") || shortInstall[r.URL.Path] != "")
}

// installFile is the file a path names, or "" for anything else.
func installFile(path string) string {
	if file := shortInstall[path]; file != "" {
		return file
	}
	rest := strings.TrimPrefix(path, "/install/")
	switch rest {
	case "install.sh", "install.ps1", "reach.ps1", "reach.txt", "solo.ps1", "uninstall.ps1", "uninstall.sh", "fleet.pub", "ca.crt":
		return rest
	}
	// lmice's builds and each product's: TOOL/latest, and
	// TOOL/VERSION/TOOL-VERSION-TARGET.tar.gz with its checksum and signature.
	parts := strings.Split(rest, "/")
	if len(parts) == 2 && installTool.MatchString(parts[0]) && parts[1] == "latest" {
		return rest
	}
	if len(parts) == 3 && installTool.MatchString(parts[0]) && installVersion.MatchString(parts[1]) && !strings.Contains(parts[1], "..") {
		if build, ok := strings.CutPrefix(parts[2], parts[0]+"-"+parts[1]+"-"); ok && installBuild.MatchString(build) {
			return rest
		}
	}
	return ""
}

func (s *Server) handleInstall(w http.ResponseWriter, r *http.Request) {
	if !isInstallRoute(r) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := installFile(r.URL.Path)
	if name == "" {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(InstallDir(), filepath.FromSlash(name))
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		if strings.HasSuffix(name, ".sh") || strings.HasSuffix(name, ".ps1") {
			http.Error(w, "the install site is not built on this machine yet: lmice tools installer build --base URL -y\n", http.StatusNotFound)
			return
		}
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	if strings.HasSuffix(name, ".tar.gz") {
		w.Header().Set("Content-Type", "application/gzip")
	} else {
		// Text a browser shows and PowerShell reads as UTF-8 (it is ASCII).
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "", info.ModTime(), f)
}
