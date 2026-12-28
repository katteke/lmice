package gui

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// micedale serves the LinuxMice GUI: every page is one or more `lmice`
// commands whose JSON it passes through (linuxmice.go), behind a sign-in
// (signin.go). It listens on loopback; Tailscale Serve (or nginx) puts it on
// the tailnet with HTTPS. It is its own program since LinuxMice ADR 0098.

var tailscaleNetworks = []*net.IPNet{
	mustCIDR("100.64.0.0/10"),
	mustCIDR("fd7a:115c:a1e0::/48"),
}

var privateNetworks = []*net.IPNet{
	mustCIDR("10.0.0.0/8"),
	mustCIDR("172.16.0.0/12"),
	mustCIDR("192.168.0.0/16"),
	mustCIDR("169.254.0.0/16"),
	mustCIDR("fc00::/7"),
	mustCIDR("fe80::/10"),
}

type Server struct {
	cfg       Config
	mux       *http.ServeMux
	linuxmice *linuxmiceCache
	oidc      *oidcRuntime
	sessions  *sessionStore
	token     *tokenSource
}

func NewServer(cfg Config) *Server {
	s := &Server{
		cfg: cfg, mux: http.NewServeMux(),
		linuxmice: &linuxmiceCache{dir: viewsDir(cfg.DataDir)},
		oidc:      newOIDCRuntime(cfg.OIDC),
		sessions:  newSessionStore(cfg.DataDir),
		token:     newTokenSource(cfg.EnvFile, cfg.Token),
	}
	s.sessions.deviceToken = func() string { return s.token.current() }
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.authMiddleware(s.mux)
}

func (s *Server) ListenAndServeContext(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	return s.Serve(ctx, listener)
}

// Serve runs the GUI on a listener the caller opened (the desktop app's
// own loopback port) until ctx ends, and closes the listener.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	// A new proof that lmice was started by this GUI (vault.go).
	if err := WriteGUIProof(); err != nil {
		log.Printf("micedale: could not write %s (%v): the Vault page's copy button and approvals will be refused", GUIProofFile(), err)
	}
	// The main pages' views are made on their cycle while micedale runs
	// (warm.go), and stop with it.
	warmCtx, stopWarm := context.WithCancel(ctx)
	warmDone := make(chan struct{})
	go func() {
		defer close(warmDone)
		s.linuxmice.KeepWarm(warmCtx)
	}()
	defer func() {
		stopWarm()
		<-warmDone
	}()
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(listener)
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return err
		}
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.handleRoot)
	s.mux.HandleFunc("/fleet", s.handleFleetPage)
	s.mux.HandleFunc("/healthz", s.handleHealth)
	// lmice in one line on another machine (install.go): no sign-in.
	s.mux.HandleFunc("/install/", s.handleInstall)
	s.mux.HandleFunc("/install/reach", s.handleInstallReach)
	// A new machine's line with its join code, and its ask (join.go).
	s.mux.HandleFunc("/install/join/", s.handleJoinScript)
	s.mux.HandleFunc("/install/join", s.handleJoinAsk)
	for path := range shortInstall {
		s.mux.HandleFunc(path, s.handleInstall)
	}
	s.mux.HandleFunc("/auth/oidc/start", s.handleOIDCStart)
	s.mux.HandleFunc("/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("/signin", s.handleSigninPage)
	s.mux.HandleFunc("/auth/link/", s.handleSigninLink)
	s.mux.HandleFunc("/auth/link", s.handleSigninLink)
	s.mux.HandleFunc("/auth/wait", s.handleSigninWait)
	s.mux.HandleFunc("/auth/signout", s.handleSignout)
	s.mux.HandleFunc("/auth/token", s.handleSigninToken)
	s.mux.HandleFunc("/v1/session", s.handleSession)
	s.mux.HandleFunc("/v1/session/", s.handleSession)
	s.mux.HandleFunc("/v1/linuxmice/", s.handleLinuxMice)
	s.mux.HandleFunc("/v1/pages/", s.handlePage)
	s.mux.HandleFunc("/v1/voice", s.handleVoice)
	s.mux.HandleFunc("/v1/vault", s.handleVault)
	s.mux.HandleFunc("/v1/vault/", s.handleVault)
	s.mux.HandleFunc("/v1/passwords/", s.handlePasswords)
}

// handleRoot sends the bare address to the GUI; anything else is unknown.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	// A tab by its plain name (/vault, /backups) opens that tab of the one
	// page; only the page's own tab names, never an address from a link.
	if view := strings.Trim(r.URL.Path, "/"); guiViews[view] {
		http.Redirect(w, r, "/fleet#"+view, http.StatusFound)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/fleet", http.StatusFound)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": Version})
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !remoteNetworkAllowed(r, s.cfg.Scope) {
			writeError(w, http.StatusForbidden, errors.New("micedale answers loopback and private-network addresses only (MICEDALE_SCOPE)"))
			return
		}
		if !s.knownHost(r) {
			writeError(w, http.StatusMisdirectedRequest, fmt.Errorf("micedale does not answer to the name %q: add its address to MICEDALE_PUBLIC_URL", hostOnly(r.Host)))
			return
		}
		if r.URL.Path == "/healthz" || isInstallRoute(r) || isReachRoute(r) || isJoinRoute(r) || isShellRequest(r) || isOIDCRoute(r) || isSigninRoute(r) || isTrustedLoopbackRequest(r) || isPasswordsRoute(r) {
			// The passwords routes check their own bearer token.
			next.ServeHTTP(w, r)
			return
		}
		if s.signedIn(r) {
			next.ServeHTTP(w, r)
			return
		}
		token := s.token.current()
		if token != "" && validBearerToken(r.Header.Get("Authorization"), token) {
			next.ServeHTTP(w, r)
			return
		}
		// The page sends the person to /signin.
		w.Header().Set("X-LinuxMice-Signin", "/signin")
		writeError(w, http.StatusUnauthorized, errors.New("sign in first on /signin"))
	})
}

// isShellRequest is the page itself, or a tab's plain name that only
// redirects to it: they hold no data, and the page's first API call sends
// a signed-out browser to /signin.
func isShellRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/fleet" || guiViews[strings.Trim(r.URL.Path, "/")])
}

func remoteNetworkAllowed(r *http.Request, scope string) bool {
	ip := requestIP(r)
	if ip == nil {
		return false
	}
	switch scope {
	case "loopback":
		return ip.IsLoopback()
	case "tailnet":
		return ip.IsLoopback() || isTailscaleIP(ip)
	default:
		return ip.IsLoopback() || isPrivateNetworkIP(ip)
	}
}

func isLoopbackRequest(r *http.Request) bool {
	ip := requestIP(r)
	return ip != nil && ip.IsLoopback()
}

func isDirectLoopbackRequest(r *http.Request) bool {
	return isLoopbackRequest(r) &&
		r.Header.Get("Forwarded") == "" &&
		r.Header.Get("X-Forwarded-For") == "" &&
		r.Header.Get("X-Forwarded-Host") == "" &&
		r.Header.Get("X-Forwarded-Proto") == ""
}

// isTrustedLoopbackRequest is a direct loopback request that cannot have
// come from a web page (`lmice signin` asks this way, over SSH): a page in a
// browser on this machine could otherwise reach 127.0.0.1 and act without
// signing in. The Host must name loopback (no DNS rebinding), an Origin must
// be loopback too, browsers' cross-site requests are refused, and changes
// must be JSON (which a cross-origin page cannot send without a preflight
// this server never grants). Requests through Tailscale Serve or nginx carry
// X-Forwarded-For and are never trusted this way.
func isTrustedLoopbackRequest(r *http.Request) bool {
	if !isDirectLoopbackRequest(r) || !isLoopbackHost(r.Host) {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || !isLoopbackHost(parsed.Host) {
			return false
		}
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
}

// knownHost refuses DNS rebinding: a web page whose own name an attacker
// points at this machine (or at 127.0.0.1) reaches micedale as that name.
// Taken: an address itself (rebinding needs a name), localhost, this
// machine's own name, a Tailscale name (*.ts.net: only Tailscale gives
// those), MICEDALE_PUBLIC_URL's and the sign-in callbacks' names, and
// any name the proxy in front forwards (root's Tailscale Serve or nginx,
// which serve HTTPS under their own certificate: a borrowed name fails
// there).
func (s *Server) knownHost(r *http.Request) bool {
	host := hostOnly(r.Host)
	if host == "" || host == "localhost" || net.ParseIP(host) != nil || strings.HasSuffix(host, ".ts.net") {
		return true
	}
	if name, err := os.Hostname(); err == nil && strings.EqualFold(name, host) {
		return true
	}
	for _, base := range s.publicURLs() {
		if parsed, err := url.Parse(base); err == nil && strings.EqualFold(parsed.Hostname(), host) {
			return true
		}
	}
	return fromProxy(r)
}

// hostOnly is a Host header's name, lowercase, without port or brackets.
func hostOnly(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func requestIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}

func isTailscaleIP(ip net.IP) bool {
	for _, network := range tailscaleNetworks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func isPrivateNetworkIP(ip net.IP) bool {
	if isTailscaleIP(ip) {
		return true
	}
	for _, network := range privateNetworks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func validBearerToken(header string, token string) bool {
	if token == "" || !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	got := strings.TrimPrefix(header, "Bearer ")
	if len(got) != len(token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func mustCIDR(value string) *net.IPNet {
	_, network, err := net.ParseCIDR(value)
	if err != nil {
		panic(err)
	}
	return network
}

// jsonPost refuses a browser's cross-site post before a JSON handler reads
// it. The session cookie is SameSite=Lax, so a page on another port of the
// same host could otherwise post text/plain with the cookie attached. lmice
// sends application/json and no Origin, which sameOriginJSON accepts.
func jsonPost(w http.ResponseWriter, r *http.Request) bool {
	if sameOriginJSON(r) {
		return true
	}
	writeError(w, http.StatusForbidden, errors.New("this endpoint needs a same-origin JSON request"))
	return false
}

func writeResult(w http.ResponseWriter, v any, err error) {
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// writeView sends a view compact, and gzipped to a browser that takes it
// when it is over a kilobyte: the views are JSON a page asks for again and
// again (Attention's is about 190 KB, 20 KB gzipped). Only views go this
// way, never the vault's answers.
func writeView(w http.ResponseWriter, r *http.Request, view LinuxMiceView) {
	body, err := json.Marshal(view)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	var gz []byte
	if len(body) >= 1024 && acceptsGzip(r) {
		gz = gzipped(body, gzip.DefaultCompression)
	}
	writeViewBody(w, r, body, gz)
}

// writeViewBody sends an encoded view: gz (body gzipped, nil under a
// kilobyte) to a browser that takes it, else body.
func writeViewBody(w http.ResponseWriter, r *http.Request, body, gz []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Add("Vary", "Accept-Encoding")
	if gz == nil || !acceptsGzip(r) {
		_, _ = w.Write(body)
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	_, _ = w.Write(gz)
}

// gzipped is data compressed with gzip.
func gzipped(data []byte, level int) []byte {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, level)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return buf.Bytes()
}

func cleanArg(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// Shorten cuts s to limit bytes, marking the cut.
func Shorten(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}
