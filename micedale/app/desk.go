package main

// Built-in Operator tab for lmice-app (Wails v3): local-only loopback server
// inside the desktop app for release signing (vault passphrase) and remote
// root commands over SSH (sudo password). Runs strictly on the operator's PC
// (127.0.0.1:0) even when the primary LinuxMice tab is connected to a remote
// fleet micedale URL, so secrets never leave this machine.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"linuxmice/micedale/internal/gui"
)

//go:embed desk_ui.html
var deskUIHTML string

const (
	remoteHealthTimeout  = 2 * time.Second
	remoteHealthCacheTTL = 30 * time.Second
)

var (
	deskSSHTargetPattern   = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)
	deskKeySpecPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	deskVaultPlainPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	deskVaultDomainPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	deskAllowedVaultUses   = map[string]bool{"http": true, "code": true, "run": true, "fill": true, "sudo": true, "sign": true}

	deskFindBinary   = gui.LinuxMiceBinary
	deskRunSSH       = deskExecSSH
	deskRunPublish   = deskExecPublish
	deskRunPushGH    = deskExecPushGitHub
	deskReadInfo     = deskQueryPublishInfo
	deskReadVault    = deskQueryVaultStatus
	deskRunVaultAdd  = deskExecVaultAdd
	deskProbeHealthz = defaultProbeRemoteHealthz
)

type deskPrefill struct {
	Action     string `json:"action,omitempty"` // sign or sudo
	Key        string `json:"key,omitempty"`
	Checkout   string `json:"checkout,omitempty"`
	PushGitHub bool   `json:"push_github"`
	Target     string `json:"target,omitempty"`
	Command    string `json:"command,omitempty"`
	Why        string `json:"why,omitempty"`
}

func (p deskPrefill) hasAny() bool {
	return p.Action != "" || p.Key != "" || p.Checkout != "" || p.PushGitHub || p.Target != "" || p.Command != "" || p.Why != ""
}

type deskSigningKey struct {
	Spec      string `json:"spec"`
	Vault     string `json:"vault"`
	Name      string `json:"name"`
	Protected bool   `json:"protected"`
}

type deskPublishInfo struct {
	Device           string           `json:"device"`
	Fleet            string           `json:"fleet"`
	Version          string           `json:"lmice_version"`
	Checkout         string           `json:"checkout"`
	CheckoutVersion  string           `json:"checkout_version,omitempty"`
	CheckoutBranch   string           `json:"checkout_branch,omitempty"`
	CheckoutDirty    bool             `json:"checkout_dirty,omitempty"`
	CheckoutError    string           `json:"checkout_error,omitempty"`
	AlreadyPublished bool             `json:"already_published,omitempty"`
	GitHubRepo       string           `json:"github_repo,omitempty"`
	SigningKeys      []deskSigningKey `json:"signing_keys"`
}

type deskTarget struct {
	Target string `json:"target"`
	Label  string `json:"label"`
	Source string `json:"source"`
}

type deskRemoteHealth struct {
	URL           string `json:"url"`
	Reachable     bool   `json:"reachable"`
	RemoteVersion string `json:"remote_version,omitempty"`
	LocalVersion  string `json:"local_version,omitempty"`
	Behind        bool   `json:"behind,omitempty"`
	Error         string `json:"error,omitempty"`
	CheckedAt     string `json:"checked_at,omitempty"`
}

type deskVaultEntry struct {
	Vault     string   `json:"vault"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind,omitempty"`
	User      string   `json:"user,omitempty"`
	Domains   []string `json:"domains,omitempty"`
	Added     string   `json:"added,omitempty"`
	Changed   string   `json:"changed,omitempty"`
	Ask       bool     `json:"ask,omitempty"`
	HasTOTP   bool     `json:"has_totp,omitempty"`
	Uses      []string `json:"uses,omitempty"`
	AgentsMay []string `json:"agents_may,omitempty"`
	AgentsUse bool     `json:"agents_use,omitempty"`
}

type deskVaultStatus struct {
	Ready       bool              `json:"ready"`
	Detail      string            `json:"detail,omitempty"`
	Vaults      []string          `json:"vaults"`
	Protected   []string          `json:"protected"`
	Agents      map[string]string `json:"agents"`
	AgentsVault string            `json:"agents_vault,omitempty"`
	Entries     []deskVaultEntry  `json:"entries"`
	Error       string            `json:"error,omitempty"`
}

type deskState struct {
	Device           string            `json:"device"`
	Fleet            string            `json:"fleet"`
	Version          string            `json:"lmice_version"`
	PrimaryURL       string            `json:"primary_url,omitempty"`
	CanSwitchServer  bool              `json:"can_switch_server,omitempty"`
	RemoteHealth     *deskRemoteHealth `json:"remote_health,omitempty"`
	Checkout         string            `json:"checkout"`
	CheckoutVersion  string            `json:"checkout_version,omitempty"`
	CheckoutBranch   string            `json:"checkout_branch,omitempty"`
	CheckoutDirty    bool              `json:"checkout_dirty,omitempty"`
	CheckoutError    string            `json:"checkout_error,omitempty"`
	AlreadyPublished bool              `json:"already_published,omitempty"`
	GitHubRepo       string            `json:"github_repo,omitempty"`
	SigningKeys      []deskSigningKey  `json:"signing_keys"`
	SSHTargets       []deskTarget      `json:"ssh_targets"`
	Prefill          deskPrefill       `json:"prefill"`
	ActiveJobID      string            `json:"active_job_id,omitempty"`
	Recent           []deskRecent      `json:"recent"`
	CSRFToken        string            `json:"csrf_token"`
}

type deskStatusSummary struct {
	Device       string            `json:"device"`
	Version      string            `json:"lmice_version,omitempty"`
	PrimaryURL   string            `json:"primary_url,omitempty"`
	RemoteHealth *deskRemoteHealth `json:"remote_health,omitempty"`
	ActiveJobID  string            `json:"active_job_id,omitempty"`
}

type deskRecent struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Summary  string `json:"summary"`
	Status   string `json:"status"`
	ExitCode int    `json:"exit_code"`
	At       string `json:"at"`
}

type deskJob struct {
	mu       sync.Mutex
	id       string
	kind     string
	summary  string
	status   string
	exitCode int
	errText  string
	started  time.Time
	finished time.Time
	log      bytes.Buffer
	scrub    []byte
}

type deskJobView struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Summary  string `json:"summary"`
	Status   string `json:"status"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
	Output   string `json:"output"`
	Started  string `json:"started"`
	Finished string `json:"finished,omitempty"`
}

func deskWipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func (j *deskJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	const maxLog = 2 << 20
	if j.log.Len() >= maxLog {
		return len(p), nil
	}
	prevLen := j.log.Len()
	chunk := p
	if rem := maxLog - prevLen; len(chunk) > rem {
		chunk = chunk[:rem]
	}
	j.log.Write(chunk)
	if len(j.scrub) > 0 {
		start := prevLen - len(j.scrub) + 1
		if start < 0 {
			start = 0
		}
		buf := j.log.Bytes()
		if bytes.Contains(buf[start:], j.scrub) {
			replaced := bytes.ReplaceAll(buf[start:], j.scrub, []byte("***"))
			j.log.Truncate(start)
			j.log.Write(replaced)
		}
	}
	return len(p), nil
}

func (j *deskJob) view() deskJobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := deskJobView{
		ID:       j.id,
		Kind:     j.kind,
		Summary:  j.summary,
		Status:   j.status,
		ExitCode: j.exitCode,
		Error:    j.errText,
		Output:   j.log.String(),
		Started:  j.started.Format("15:04:05"),
	}
	if !j.finished.IsZero() {
		v.Finished = j.finished.Format("15:04:05")
	}
	return v
}

type deskServer struct {
	home        string
	lmiceBin    string
	origin      string
	host        string
	basePath    string // "/_desk-<32-hex>/" — scopes cookie away from all other 127.0.0.1 ports
	cookieName  string
	cookieToken string
	csrfToken   string
	prefill     deskPrefill
	jobCtx      context.Context
	jobCancel   context.CancelFunc
	wg          sync.WaitGroup

	onBootstrap    func(launchURL string)
	onSwitchServer func()

	mu             sync.Mutex
	primaryURL     string
	launchToken    string
	launchExpires  time.Time
	activeJob      *deskJob
	jobs           map[string]*deskJob
	recent         []deskRecent
	remoteCacheURL string
	remoteCacheAt  time.Time
	remoteCache    *deskRemoteHealth
}

func deskRandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newDeskServer(home, lmiceBin, origin string, prefill deskPrefill) (*deskServer, error) {
	pathRand, err := deskRandomHex(16)
	if err != nil {
		return nil, err
	}
	cookieRand, err := deskRandomHex(4)
	if err != nil {
		return nil, err
	}
	cookie, err := deskRandomHex(32)
	if err != nil {
		return nil, err
	}
	csrf, err := deskRandomHex(32)
	if err != nil {
		return nil, err
	}
	jobCtx, jobCancel := context.WithCancel(context.Background())
	return &deskServer{
		home:        home,
		lmiceBin:    lmiceBin,
		origin:      origin,
		host:        strings.TrimPrefix(strings.TrimPrefix(origin, "http://"), "https://"),
		basePath:    "/_desk-" + pathRand + "/",
		cookieName:  "lmice_desk_" + cookieRand,
		cookieToken: cookie,
		csrfToken:   csrf,
		prefill:     prefill,
		jobCtx:      jobCtx,
		jobCancel:   jobCancel,
		jobs:        map[string]*deskJob{},
		recent:      []deskRecent{},
	}, nil
}

// baseURL is the tokenless URL safe to place in sidebar navigation.
func (ds *deskServer) baseURL() string {
	return ds.origin + ds.basePath
}

// setPrimaryURL records the validated primary micedale URL so the unified
// sidebar on the Operator page navigates directly back to any micedale page.
func (ds *deskServer) setPrimaryURL(raw string) {
	clean, err := ValidateURL(raw)
	if err != nil {
		return
	}
	ds.mu.Lock()
	if ds.primaryURL != clean {
		ds.remoteCacheURL = ""
		ds.remoteCacheAt = time.Time{}
		ds.remoteCache = nil
	}
	ds.primaryURL = clean
	ds.mu.Unlock()
}

// setPrefill updates the form prefill when a second instance focuses this window.
func (ds *deskServer) setPrefill(p deskPrefill) {
	ds.mu.Lock()
	ds.prefill = p
	ds.mu.Unlock()
}

func (ds *deskServer) currentPrefill() deskPrefill {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.prefill
}

// mintLaunchURL creates a fresh short-lived single-use launch URL for
// direct navigation by the Wails Go host (never placed into page DOM).
func (ds *deskServer) mintLaunchURL() (string, error) {
	tok, err := deskRandomHex(32)
	if err != nil {
		return "", err
	}
	ds.mu.Lock()
	ds.launchToken = tok
	ds.launchExpires = time.Now().Add(15 * time.Second)
	ds.mu.Unlock()
	return ds.origin + ds.basePath + "?t=" + tok, nil
}

func startDeskServer(home, exePath string, prefill deskPrefill) (ds *deskServer, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	origin := "http://" + ln.Addr().String()
	ds, err = newDeskServer(home, resolveDeskLmiceBinary(exePath), origin, prefill)
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           ds.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	stopFn := func() {
		ds.jobCancel()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		done := make(chan struct{})
		go func() {
			ds.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	return ds, stopFn, nil
}

func resolveDeskLmiceBinary(exePath string) string {
	if deskFindBinary != nil {
		if bin := strings.TrimSpace(deskFindBinary()); bin != "" {
			return bin
		}
	}
	name := "lmice"
	if runtime.GOOS == "windows" {
		name = "lmice.exe"
	}
	if exePath != "" {
		cand := filepath.Join(filepath.Dir(exePath), name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return name
}

func defaultProbeRemoteHealthz(ctx context.Context, primaryURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(primaryURL))
	if err != nil || u.Host == "" {
		return "", errors.New("invalid remote URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("invalid remote URL scheme")
	}
	healthURL := scheme + "://" + u.Host + "/healthz"
	reqCtx, cancel := context.WithTimeout(ctx, remoteHealthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, healthURL, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Timeout: remoteHealthTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var payload struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode /healthz: %w", err)
	}
	if !payload.OK {
		return "", errors.New("remote reported not ok")
	}
	return strings.TrimSpace(payload.Version), nil
}

func parseVersionParts(raw string) (nums []int, suffix string, ok bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if s == "" || strings.EqualFold(s, "dev") {
		return nil, "", false
	}
	core, suf, _ := strings.Cut(s, "-")
	fields := strings.Split(core, ".")
	nums = make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, "", false
		}
		nums = append(nums, n)
	}
	return nums, suf, len(nums) > 0
}

// compareRemoteVersion compares a remote micedale version against the local
// checkout HEAD version (preferred) or local lmice version.
func compareRemoteVersion(remoteVer, localVer, checkoutVer string) (localRef string, behind bool) {
	clean := func(v string) string {
		v = strings.TrimSpace(v)
		if strings.EqualFold(v, "dev") {
			return ""
		}
		return v
	}
	localRef = clean(checkoutVer)
	if localRef == "" {
		localRef = clean(localVer)
	}
	rem := clean(remoteVer)
	if rem == "" || localRef == "" || rem == localRef {
		return localRef, false
	}
	rNums, rSuf, rOK := parseVersionParts(rem)
	lNums, lSuf, lOK := parseVersionParts(localRef)
	if rOK && lOK {
		maxLen := len(rNums)
		if len(lNums) > maxLen {
			maxLen = len(lNums)
		}
		for i := 0; i < maxLen; i++ {
			rv, lv := 0, 0
			if i < len(rNums) {
				rv = rNums[i]
			}
			if i < len(lNums) {
				lv = lNums[i]
			}
			if rv < lv {
				return localRef, true
			}
			if rv > lv {
				return localRef, false
			}
		}
		if rSuf != lSuf {
			return localRef, true
		}
		return localRef, false
	}
	return localRef, rem != localRef
}

func (ds *deskServer) checkRemoteHealth(ctx context.Context, primaryURL, localVer, checkoutVer string, force bool) *deskRemoteHealth {
	primaryURL = strings.TrimSpace(primaryURL)
	if primaryURL == "" || isLoopbackURL(primaryURL) {
		return nil
	}
	u, err := url.Parse(primaryURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	healthURL := u.Scheme + "://" + u.Host + "/healthz"

	ds.mu.Lock()
	if !force && ds.remoteCache != nil && ds.remoteCacheURL == primaryURL && time.Since(ds.remoteCacheAt) < remoteHealthCacheTTL {
		cp := *ds.remoteCache
		ds.mu.Unlock()
		if cp.Reachable {
			cp.LocalVersion, cp.Behind = compareRemoteVersion(cp.RemoteVersion, localVer, checkoutVer)
		}
		return &cp
	}
	ds.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, remoteHealthTimeout)
	defer cancel()
	ver, probeErr := deskProbeHealthz(probeCtx, primaryURL)
	res := &deskRemoteHealth{
		URL:       healthURL,
		CheckedAt: time.Now().Format("15:04:05"),
	}
	if probeErr != nil {
		res.Reachable = false
		res.Error = probeErr.Error()
	} else {
		res.Reachable = true
		res.RemoteVersion = ver
		res.LocalVersion, res.Behind = compareRemoteVersion(ver, localVer, checkoutVer)
	}

	ds.mu.Lock()
	if ds.primaryURL == primaryURL {
		cp := *res
		ds.remoteCacheURL = primaryURL
		ds.remoteCacheAt = time.Now()
		ds.remoteCache = &cp
	}
	ds.mu.Unlock()
	return res
}

func deskConstantTimeEqual(a, b string) bool {
	return len(a) > 0 && len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (ds *deskServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(ds.basePath, ds.handleRoot)
	mux.HandleFunc(ds.basePath+"api/state", ds.handleState)
	mux.HandleFunc(ds.basePath+"api/status", ds.handleStatus)
	mux.HandleFunc(ds.basePath+"api/switch-server", ds.handleSwitchServer)
	mux.HandleFunc(ds.basePath+"api/vault", ds.handleVaultList)
	mux.HandleFunc(ds.basePath+"api/vault/add", ds.handleVaultAdd)
	mux.HandleFunc(ds.basePath+"api/sign", ds.handleSign)
	mux.HandleFunc(ds.basePath+"api/sudo", ds.handleSudo)
	mux.HandleFunc(ds.basePath+"api/job/", ds.handleJob)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if ds.host != "" && r.Host != ds.host {
			deskWriteError(w, http.StatusForbidden, "host mismatch")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (ds *deskServer) hasSession(r *http.Request) bool {
	c, err := r.Cookie(ds.cookieName)
	return err == nil && deskConstantTimeEqual(c.Value, ds.cookieToken)
}

func (ds *deskServer) requireAuth(w http.ResponseWriter, r *http.Request, writeOp bool) bool {
	if !ds.hasSession(r) {
		deskWriteError(w, http.StatusUnauthorized, "session required: open Operator tab from lmice-app")
		return false
	}
	if writeOp {
		if r.Method != http.MethodPost {
			deskWriteError(w, http.StatusMethodNotAllowed, "POST required")
			return false
		}
		if r.Header.Get("Origin") != ds.origin {
			deskWriteError(w, http.StatusForbidden, "origin mismatch")
			return false
		}
		if !deskConstantTimeEqual(r.Header.Get("X-LMICE-CSRF"), ds.csrfToken) {
			deskWriteError(w, http.StatusForbidden, "invalid CSRF token")
			return false
		}
	} else if r.Method != http.MethodGet {
		deskWriteError(w, http.StatusMethodNotAllowed, "GET required")
		return false
	}
	return true
}

func (ds *deskServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != ds.basePath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		deskWriteError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	// If the Wails webview already holds the path-scoped session cookie, strip
	// any query string and serve the UI with a fresh per-response CSP nonce.
	if ds.hasSession(r) {
		if r.URL.RawQuery != "" {
			http.Redirect(w, r, ds.basePath, http.StatusFound)
			return
		}
		nonce, err := deskRandomHex(16)
		if err != nil {
			deskWriteError(w, http.StatusInternalServerError, "could not generate script nonce")
			return
		}
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, strings.ReplaceAll(deskUIHTML, "<script>", `<script nonce="`+nonce+`">`))
		return
	}
	if tok := r.URL.Query().Get("t"); tok != "" {
		ds.mu.Lock()
		expected := ds.launchToken
		valid := expected != "" && time.Now().Before(ds.launchExpires) && deskConstantTimeEqual(tok, expected)
		if valid {
			ds.launchToken = ""
			ds.launchExpires = time.Time{}
		}
		ds.mu.Unlock()
		if !valid {
			deskWriteError(w, http.StatusUnauthorized, "invalid or expired launch token")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     ds.cookieName,
			Value:    ds.cookieToken,
			Path:     ds.basePath,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, ds.basePath, http.StatusFound)
		return
	}
	// Top-level navigation to the tokenless tab URL from inside lmice-app:
	// cross-origin fetch(..., {mode:'no-cors'}) cannot forge Sec-Fetch-Mode: navigate,
	// and the freshly minted one-time launch token is handed strictly in-process
	// to Wails win.SetURL (never returned in the HTTP response).
	if ds.onBootstrap != nil && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document" {
		if launchURL, err := ds.mintLaunchURL(); err == nil {
			go ds.onBootstrap(launchURL)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<!doctype html><html><body style="background:#050403"></body></html>`)
		return
	}
	deskWriteError(w, http.StatusUnauthorized, "open the Operator tab inside lmice-app")
}

func (ds *deskServer) handleState(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, false) {
		return
	}
	prefill := ds.currentPrefill()
	forceRemote := r.URL.Query().Get("force") == "1"

	ds.mu.Lock()
	primaryURL := ds.primaryURL
	var activeJobID string
	if ds.activeJob != nil {
		activeJobID = ds.activeJob.id
	}
	recent := append([]deskRecent(nil), ds.recent...)
	ds.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	// Probe remote /healthz concurrently with local publish-info lookup so
	// healthy remotes add zero latency and offline remotes never block beyond 2s.
	remoteCh := make(chan *deskRemoteHealth, 1)
	go func() {
		remoteCh <- ds.checkRemoteHealth(ctx, primaryURL, "", "", forceRemote)
	}()

	info, err := deskReadInfo(ctx, ds.lmiceBin, prefill.Checkout)
	if err != nil {
		host, _ := os.Hostname()
		info = deskPublishInfo{
			Device:        host,
			Checkout:      prefill.Checkout,
			CheckoutError: err.Error(),
			SigningKeys:   []deskSigningKey{},
		}
	}
	if info.SigningKeys == nil {
		info.SigningKeys = []deskSigningKey{}
	}

	remoteHealth := <-remoteCh
	if remoteHealth != nil && remoteHealth.Reachable {
		remoteHealth.LocalVersion, remoteHealth.Behind = compareRemoteVersion(remoteHealth.RemoteVersion, info.Version, info.CheckoutVersion)
	}

	st := deskState{
		Device:           info.Device,
		Fleet:            info.Fleet,
		Version:          info.Version,
		PrimaryURL:       primaryURL,
		CanSwitchServer:  ds.onSwitchServer != nil,
		RemoteHealth:     remoteHealth,
		Checkout:         info.Checkout,
		CheckoutVersion:  info.CheckoutVersion,
		CheckoutBranch:   info.CheckoutBranch,
		CheckoutDirty:    info.CheckoutDirty,
		CheckoutError:    info.CheckoutError,
		AlreadyPublished: info.AlreadyPublished,
		GitHubRepo:       info.GitHubRepo,
		SigningKeys:      info.SigningKeys,
		SSHTargets:       discoverDeskSSHTargets(ds.home),
		Prefill:          prefill,
		ActiveJobID:      activeJobID,
		Recent:           recent,
		CSRFToken:        ds.csrfToken,
	}

	deskWriteJSON(w, http.StatusOK, st)
}

func (ds *deskServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, false) {
		return
	}
	forceRemote := r.URL.Query().Get("force") == "1"
	ds.mu.Lock()
	primaryURL := ds.primaryURL
	var activeJobID string
	if ds.activeJob != nil {
		activeJobID = ds.activeJob.id
	}
	ds.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	info, err := deskReadInfo(ctx, ds.lmiceBin, ds.currentPrefill().Checkout)
	host := info.Device
	if err != nil || host == "" {
		host, _ = os.Hostname()
	}
	remoteHealth := ds.checkRemoteHealth(ctx, primaryURL, info.Version, info.CheckoutVersion, forceRemote)
	deskWriteJSON(w, http.StatusOK, deskStatusSummary{
		Device:       host,
		Version:      info.Version,
		PrimaryURL:   primaryURL,
		RemoteHealth: remoteHealth,
		ActiveJobID:  activeJobID,
	})
}

func (ds *deskServer) handleSwitchServer(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, true) {
		return
	}
	if ds.onSwitchServer == nil {
		deskWriteError(w, http.StatusServiceUnavailable, "server switching is unavailable in this mode")
		return
	}
	go ds.onSwitchServer()
	deskWriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type deskVaultAddRequest struct {
	Vault  string `json:"vault"`
	Name   string `json:"name"`
	Secret string `json:"secret"`
	User   string `json:"user,omitempty"`
	Domain string `json:"domain,omitempty"`
	Uses   string `json:"uses,omitempty"`
}

func validateDeskVaultAdd(req deskVaultAddRequest, secretBytes []byte, protectedVaults []string, agentsVault string) (spec, user string, domains []string, uses string, err error) {
	v := strings.TrimSpace(req.Vault)
	name := strings.TrimSpace(req.Name)
	if !deskVaultPlainPattern.MatchString(v) {
		return "", "", nil, "", errors.New("pick a valid local vault name")
	}
	if !deskVaultPlainPattern.MatchString(name) {
		return "", "", nil, "", errors.New("entry name must start with a letter or digit and use only letters, digits, . _ -")
	}
	if len(secretBytes) == 0 {
		return "", "", nil, "", errors.New("enter a secret value")
	}
	if bytes.ContainsAny(secretBytes, "\r\n\x00") {
		return "", "", nil, "", errors.New("secret value must be a single line with no NUL bytes")
	}
	user = strings.TrimSpace(req.User)
	if len(user) > 200 || strings.ContainsFunc(user, unicode.IsControl) {
		return "", "", nil, "", errors.New("username must be one plain line (200 characters max)")
	}
	if rawDomains := strings.TrimSpace(req.Domain); rawDomains != "" {
		for _, part := range strings.FieldsFunc(rawDomains, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			d := strings.TrimSpace(part)
			if d == "" {
				continue
			}
			if !deskVaultDomainPattern.MatchString(d) || !strings.Contains(d, ".") {
				return "", "", nil, "", fmt.Errorf("invalid site/domain %q (use plain hostnames like api.example.com)", d)
			}
			if !slices.Contains(domains, d) {
				domains = append(domains, d)
			}
		}
	}

	rawUses := strings.TrimSpace(req.Uses)
	isProtected := slices.Contains(protectedVaults, v)
	if isProtected {
		if rawUses != "" && rawUses != "default" && rawUses != "none" {
			targetVault := agentsVault
			if targetVault == "" {
				targetVault = "the agents' vault"
			} else {
				targetVault = fmt.Sprintf("the agents' vault (%s)", targetVault)
			}
			return "", "", nil, "", fmt.Errorf("protected vault %q is for your own terminal use via lmice vault run — agent-usable entries belong in %s", v, targetVault)
		}
		uses = ""
	} else if rawUses != "" && rawUses != "default" {
		if rawUses == "none" {
			uses = "none"
		} else {
			var cleanUses []string
			for _, part := range strings.Split(rawUses, ",") {
				u := strings.TrimSpace(part)
				if u == "" || u == "none" {
					continue
				}
				if !deskAllowedVaultUses[u] {
					return "", "", nil, "", fmt.Errorf("unsupported --uses value %q", u)
				}
				if !slices.Contains(cleanUses, u) {
					cleanUses = append(cleanUses, u)
				}
			}
			if len(cleanUses) == 0 {
				uses = "none"
			} else {
				uses = strings.Join(cleanUses, ",")
			}
		}
	}
	return v + "/" + name, user, domains, uses, nil
}

func deskQueryVaultStatus(ctx context.Context, lmiceBin string) (deskVaultStatus, error) {
	cmd := exec.CommandContext(ctx, lmiceBin, "vault", "list", "--format", "json")
	hideChildWindow(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return deskVaultStatus{
			Vaults:    []string{},
			Protected: []string{},
			Agents:    map[string]string{},
			Entries:   []deskVaultEntry{},
			Error:     msg,
		}, errors.New(msg)
	}
	var st deskVaultStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		return deskVaultStatus{
			Vaults:    []string{},
			Protected: []string{},
			Agents:    map[string]string{},
			Entries:   []deskVaultEntry{},
			Error:     fmt.Sprintf("parse local vault list: %v", err),
		}, err
	}
	if st.Vaults == nil {
		st.Vaults = []string{}
	}
	if st.Protected == nil {
		st.Protected = []string{}
	}
	if st.Agents == nil {
		st.Agents = map[string]string{}
	}
	if st.Entries == nil {
		st.Entries = []deskVaultEntry{}
	}
	return st, nil
}

func deskScrubString(text string, secrets ...[]byte) string {
	out := text
	for _, s := range secrets {
		if len(s) > 0 {
			out = strings.ReplaceAll(out, string(s), "***")
		}
	}
	return out
}

func deskExecVaultAdd(ctx context.Context, lmiceBin, spec, user string, domains []string, uses string, secret []byte) (string, error) {
	// Keep a local copy only for output scrubbing, wiping both before return.
	scrubCopy := append([]byte(nil), secret...)
	defer deskWipe(scrubCopy)
	defer deskWipe(secret)

	args := []string{"vault", "add", spec}
	if user != "" {
		args = append(args, "--user="+user)
	}
	for _, d := range domains {
		args = append(args, "--domain", d)
	}
	if uses != "" {
		args = append(args, "--uses", uses)
	}
	args = append(args, "-y")

	cmd := exec.CommandContext(ctx, lmiceBin, args...)
	hideChildWindow(cmd)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		return "", err
	}
	stdinBuf := make([]byte, 0, len(secret)+1)
	stdinBuf = append(stdinBuf, secret...)
	stdinBuf = append(stdinBuf, '\n')
	_, _ = stdinPipe.Write(stdinBuf)
	_ = stdinPipe.Close()
	deskWipe(stdinBuf)
	deskWipe(secret)

	waitErr := cmd.Wait()
	outText := strings.TrimSpace(deskScrubString(outBuf.String(), scrubCopy))
	if waitErr != nil {
		if outText != "" {
			return "", errors.New(outText)
		}
		return "", errors.New(deskScrubString(waitErr.Error(), scrubCopy))
	}
	if outText == "" {
		outText = spec + " saved in local vault"
	}
	return outText, nil
}

func (ds *deskServer) handleVaultList(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, false) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	st, err := deskReadVault(ctx, ds.lmiceBin)
	if err != nil && st.Error == "" {
		st.Error = err.Error()
	}
	if st.Vaults == nil {
		st.Vaults = []string{}
	}
	if st.Protected == nil {
		st.Protected = []string{}
	}
	if st.Agents == nil {
		st.Agents = map[string]string{}
	}
	if st.Entries == nil {
		st.Entries = []deskVaultEntry{}
	}
	deskWriteJSON(w, http.StatusOK, st)
}

func (ds *deskServer) handleVaultAdd(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, true) {
		return
	}
	var req deskVaultAddRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		deskWriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	secretBytes := []byte(req.Secret)
	req.Secret = ""
	defer deskWipe(secretBytes)

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	st, _ := deskReadVault(ctx, ds.lmiceBin)
	if st.Ready && len(st.Vaults) > 0 && !slices.Contains(st.Vaults, strings.TrimSpace(req.Vault)) {
		deskWriteError(w, http.StatusBadRequest, fmt.Sprintf("unknown local vault %q", strings.TrimSpace(req.Vault)))
		return
	}

	spec, user, domains, uses, err := validateDeskVaultAdd(req, secretBytes, st.Protected, st.AgentsVault)
	if err != nil {
		deskWriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	scrubSecret := append([]byte(nil), secretBytes...)
	defer deskWipe(scrubSecret)

	detail, err := deskRunVaultAdd(ctx, ds.lmiceBin, spec, user, domains, uses, secretBytes)
	deskWipe(secretBytes)
	if err != nil {
		deskWriteError(w, http.StatusBadRequest, deskScrubString(err.Error(), scrubSecret))
		return
	}
	deskWriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"spec":   spec,
		"detail": deskScrubString(detail, scrubSecret),
	})
}

func (ds *deskServer) handleJob(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, false) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, ds.basePath+"api/job/")
	ds.mu.Lock()
	job := ds.jobs[id]
	ds.mu.Unlock()
	if job == nil {
		deskWriteError(w, http.StatusNotFound, "unknown job")
		return
	}
	deskWriteJSON(w, http.StatusOK, job.view())
}

func (ds *deskServer) hasRunningJob() bool {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.activeJob == nil {
		return false
	}
	ds.activeJob.mu.Lock()
	defer ds.activeJob.mu.Unlock()
	return ds.activeJob.status == "running"
}

func (ds *deskServer) startJob(kind, summary string, scrub []byte) (*deskJob, error) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.activeJob != nil {
		ds.activeJob.mu.Lock()
		running := ds.activeJob.status == "running"
		ds.activeJob.mu.Unlock()
		if running {
			return nil, errors.New("another job is already running; wait for it to finish")
		}
	}
	id, err := deskRandomHex(8)
	if err != nil {
		return nil, err
	}
	var scrubCopy []byte
	if len(scrub) > 0 {
		scrubCopy = append([]byte(nil), scrub...)
	}
	job := &deskJob{
		id:      id,
		kind:    kind,
		summary: summary,
		status:  "running",
		started: time.Now(),
		scrub:   scrubCopy,
	}
	ds.activeJob = job
	ds.jobs[id] = job
	ds.recent = append([]deskRecent{{
		ID:      id,
		Kind:    kind,
		Summary: summary,
		Status:  "running",
		At:      job.started.Format("15:04:05"),
	}}, ds.recent...)
	if len(ds.recent) > 15 {
		for _, old := range ds.recent[15:] {
			delete(ds.jobs, old.ID)
		}
		ds.recent = ds.recent[:15]
	}
	return job, nil
}

func (ds *deskServer) finishJob(job *deskJob, exitCode int, err error) {
	job.mu.Lock()
	job.finished = time.Now()
	job.exitCode = exitCode
	if err != nil {
		job.status = "failed"
		msg := err.Error()
		if len(job.scrub) > 0 {
			msg = strings.ReplaceAll(msg, string(job.scrub), "***")
		}
		job.errText = msg
	} else {
		job.status = "ok"
	}
	deskWipe(job.scrub)
	job.scrub = nil
	status := job.status
	job.mu.Unlock()

	ds.mu.Lock()
	for i := range ds.recent {
		if ds.recent[i].ID == job.id {
			ds.recent[i].Status = status
			ds.recent[i].ExitCode = exitCode
			break
		}
	}
	ds.mu.Unlock()
}

type deskSignRequest struct {
	Key        string `json:"key"`
	Checkout   string `json:"checkout"`
	Passphrase string `json:"passphrase"`
	PushGitHub bool   `json:"push_github"`
}

func (ds *deskServer) handleSign(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, true) {
		return
	}
	var req deskSignRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		deskWriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.ContainsAny(req.Passphrase, "\r\n\x00") {
		req.Passphrase = ""
		deskWriteError(w, http.StatusBadRequest, "vault passphrase cannot contain newlines or NUL bytes")
		return
	}
	passBytes := []byte(req.Passphrase)
	req.Passphrase = ""

	key := strings.TrimSpace(req.Key)
	if !deskKeySpecPattern.MatchString(key) {
		deskWipe(passBytes)
		deskWriteError(w, http.StatusBadRequest, "pick a signing key (VAULT/NAME)")
		return
	}
	checkout := strings.TrimSpace(req.Checkout)
	if checkout == "" || strings.ContainsRune(checkout, 0) {
		deskWipe(passBytes)
		deskWriteError(w, http.StatusBadRequest, "give the path to the lmice checkout")
		return
	}
	if ds.hasRunningJob() {
		deskWipe(passBytes)
		deskWriteError(w, http.StatusConflict, "another job is already running; wait for it to finish")
		return
	}

	summary := fmt.Sprintf("Sign lmice (%s)", key)
	if req.PushGitHub {
		summary += " + push"
	}
	job, err := ds.startJob("sign", summary, passBytes)
	if err != nil {
		deskWipe(passBytes)
		deskWriteError(w, http.StatusConflict, err.Error())
		return
	}

	pushGH := req.PushGitHub
	ds.wg.Add(1)
	go func(pw []byte) {
		defer ds.wg.Done()
		defer deskWipe(pw)
		fmt.Fprintf(job, "== Signing & publishing release with %s\n", key)
		ctx, cancel := context.WithTimeout(ds.jobCtx, 25*time.Minute)
		defer cancel()
		code, err := deskRunPublish(ctx, ds.lmiceBin, key, checkout, pw, job)
		if err == nil && pushGH {
			fmt.Fprintln(job, "\n== Pushing signed release to GitHub releases...")
			code, err = deskRunPushGH(ctx, ds.lmiceBin, job)
		}
		if err != nil {
			fmt.Fprintf(job, "\n[exit %d] %v\n", code, err)
			ds.finishJob(job, code, err)
			return
		}
		fmt.Fprintln(job, "\nDONE: release built, signed, and verified.")
		ds.finishJob(job, 0, nil)
	}(passBytes)

	deskWriteJSON(w, http.StatusAccepted, map[string]string{"job_id": job.id})
}

func deskQueryPublishInfo(ctx context.Context, lmiceBin, checkout string) (deskPublishInfo, error) {
	args := []string{"tools", "publish", "--info", "-o", "json"}
	if strings.TrimSpace(checkout) != "" {
		args = append(args, "--from-source", strings.TrimSpace(checkout))
	}
	cmd := exec.CommandContext(ctx, lmiceBin, args...)
	hideChildWindow(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return deskPublishInfo{}, errors.New(msg)
	}
	var info deskPublishInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		return deskPublishInfo{}, fmt.Errorf("parse lmice publish info: %w", err)
	}
	return info, nil
}

func deskExecPublish(ctx context.Context, lmiceBin, key, checkout string, passphrase []byte, out io.Writer) (int, error) {
	defer deskWipe(passphrase)
	args := []string{"tools", "publish", "lmice", "--key", key, "--from-source", checkout, "--passphrase-stdin", "-y"}
	cmd := exec.CommandContext(ctx, lmiceBin, args...)
	hideChildWindow(cmd)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		return 1, err
	}
	stdinBuf := make([]byte, 0, len(passphrase)+1)
	stdinBuf = append(stdinBuf, passphrase...)
	stdinBuf = append(stdinBuf, '\n')
	_, _ = stdinPipe.Write(stdinBuf)
	_ = stdinPipe.Close()
	deskWipe(stdinBuf)
	deskWipe(passphrase)

	if err := cmd.Wait(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), fmt.Errorf("lmice tools publish exited %d", exit.ExitCode())
		}
		return 1, err
	}
	return 0, nil
}

func deskExecPushGitHub(ctx context.Context, lmiceBin string, out io.Writer) (int, error) {
	cmd := exec.CommandContext(ctx, lmiceBin, "github", "push", "--releases", "-y")
	hideChildWindow(cmd)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), fmt.Errorf("lmice github push exited %d", exit.ExitCode())
		}
		return 1, err
	}
	return 0, nil
}

type deskSudoRequest struct {
	Target   string `json:"target"`
	Command  string `json:"command"`
	Password string `json:"password"`
	Why      string `json:"why"`
}

func validateDeskSudoRequest(req deskSudoRequest) (target, command string, err error) {
	target = strings.TrimSpace(req.Target)
	if !deskSSHTargetPattern.MatchString(target) || strings.HasPrefix(target, "-") {
		return "", "", errors.New("target must be a plain SSH alias or user@host (no spaces, flags, or shell characters)")
	}
	command = strings.TrimSpace(req.Command)
	if command == "" {
		return "", "", errors.New("enter the command to run as root")
	}
	if len(command) > 16<<10 {
		return "", "", errors.New("command exceeds 16 KB limit")
	}
	if strings.ContainsRune(command, 0) {
		return "", "", errors.New("command contains a NUL byte")
	}
	return target, command, nil
}

func deskSudoRemoteScript(command string) string {
	quoted := "'" + strings.ReplaceAll(command, "'", `'"'"'`) + "'"
	return "if sudo -n true </dev/null >/dev/null 2>&1; then exec sudo -n -- sh -c " + quoted + " </dev/null; fi\n" +
		"exec sudo -k -S -p '' -- sh -c " + quoted
}

func deskSSHProgram() (string, error) {
	if runtime.GOOS == "windows" {
		for _, cand := range []string{
			filepath.Join(os.Getenv("ProgramFiles"), "OpenSSH", "ssh.exe"),
			filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe"),
		} {
			if cand != "" {
				if _, err := os.Stat(cand); err == nil {
					return cand, nil
				}
			}
		}
	}
	return exec.LookPath("ssh")
}

func deskExecSSH(ctx context.Context, target, remoteScript string, password []byte, out io.Writer) (int, error) {
	defer deskWipe(password)
	ssh, err := deskSSHProgram()
	if err != nil {
		return 1, err
	}
	args := []string{
		"-T",
		"-o", "RequestTTY=no",
		"-o", "BatchMode=yes",
		"-o", "ClearAllForwardings=yes",
		"-o", "ConnectTimeout=15",
		"--",
		target,
		remoteScript,
	}
	cmd := exec.CommandContext(ctx, ssh, args...)
	hideChildWindow(cmd)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		return 1, err
	}
	stdinBuf := make([]byte, 0, len(password)+1)
	stdinBuf = append(stdinBuf, password...)
	stdinBuf = append(stdinBuf, '\n')
	_, _ = stdinPipe.Write(stdinBuf)
	_ = stdinPipe.Close()
	deskWipe(stdinBuf)
	deskWipe(password)

	err = cmd.Wait()
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), fmt.Errorf("remote command exited %d", exit.ExitCode())
	}
	return 1, err
}

// deskAuditEvent matches lmicego/internal/changes.Event JSONL format exactly so
// `lmice changes` reads and verifies the SHA-256 chain without breakage.
type deskAuditEvent struct {
	Product     string            `json:"product"`
	ID          string            `json:"id"`
	UnixSeconds int64             `json:"unix_seconds"`
	Component   string            `json:"component"`
	Action      string            `json:"action"`
	Outcome     string            `json:"outcome"`
	Target      *string           `json:"target"`
	DryRun      bool              `json:"dry_run"`
	Details     map[string]string `json:"details"`
}

func deskAuditPath(home string) string {
	if p := os.Getenv("LINUXMICE_AUDIT_LOG"); p != "" {
		return p
	}
	root := filepath.Join("private", "state")
	switch state := os.Getenv("XDG_STATE_HOME"); {
	case runtime.GOOS == "windows" && home != "":
		return filepath.Join(home, ".local", "state", "linuxmice", "audit", "events.jsonl")
	case runtime.GOOS == "darwin" && home != "":
		root = filepath.Join(home, "Library", "Application Support", "LinuxMice")
	case filepath.IsAbs(state):
		root = filepath.Join(state, "linuxmice")
	case home != "":
		root = filepath.Join(home, ".local", "state", "linuxmice")
	}
	return filepath.Join(root, "audit", "events.jsonl")
}

func deskLastLogLine(f *os.File) string {
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	start := info.Size() - 64<<10
	if start < 0 {
		start = 0
	}
	tail, err := io.ReadAll(io.NewSectionReader(f, start, info.Size()-start))
	if err != nil {
		return ""
	}
	lines := strings.Split(string(tail), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return strings.TrimSuffix(lines[i], "\r")
		}
	}
	return ""
}

func deskAppendAudit(home, action, target, command, change, outcome string, errText string) error {
	path := deskAuditPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := deskLockFile(f); err != nil {
		return err
	}
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("USERNAME")
	}
	if user == "" {
		user = "unknown"
	}
	host, _ := os.Hostname()
	details := map[string]string{
		"command": command,
		"via":     "gui",
		"user":    user,
		"device":  host,
	}
	if change != "" {
		details["change"] = change
	}
	if errText != "" {
		if len(errText) > 300 {
			errText = errText[:300]
		}
		details["error"] = errText
	}
	if prev := deskLastLogLine(f); prev != "" {
		sum := sha256.Sum256([]byte(strings.TrimRightFunc(prev, unicode.IsSpace)))
		details["prev"] = hex.EncodeToString(sum[:8])
	}
	now := time.Now()
	ev := deskAuditEvent{
		Product:     "LinuxMice",
		ID:          fmt.Sprintf("lm-audit-%d-%09d", now.Unix(), now.Nanosecond()),
		UnixSeconds: now.Unix(),
		Component:   "lmice",
		Action:      action,
		Outcome:     outcome,
		Details:     details,
	}
	if target != "" {
		ev.Target = &target
	}
	var line strings.Builder
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return err
	}
	if _, err := f.WriteString(line.String()); err != nil {
		return err
	}
	return f.Sync()
}

func (ds *deskServer) handleSudo(w http.ResponseWriter, r *http.Request) {
	if !ds.requireAuth(w, r, true) {
		return
	}
	var req deskSudoRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		deskWriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	target, command, err := validateDeskSudoRequest(req)
	if err != nil {
		deskWriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.ContainsAny(req.Password, "\r\n\x00") {
		req.Password = ""
		deskWriteError(w, http.StatusBadRequest, "sudo password cannot contain newlines or NUL bytes")
		return
	}
	passBytes := []byte(req.Password)
	req.Password = ""

	if ds.hasRunningJob() {
		deskWipe(passBytes)
		deskWriteError(w, http.StatusConflict, "another job is already running; wait for it to finish")
		return
	}

	why := strings.TrimSpace(req.Why)
	if strings.ContainsFunc(why, unicode.IsControl) {
		why = ""
	}
	shortCmd := strings.SplitN(command, "\n", 2)[0]
	if len(shortCmd) > 64 {
		shortCmd = shortCmd[:64] + "..."
	}
	auditNote := fmt.Sprintf("started remote sudo on %s (%s)", target, shortCmd)
	if why != "" {
		auditNote += " — " + why
	}
	if err := deskAppendAudit(ds.home, "app.desk.sudo", target, "lmice-app --tab desk --sudo "+target, auditNote, "planned", ""); err != nil {
		deskWipe(passBytes)
		deskWriteError(w, http.StatusInternalServerError, fmt.Sprintf("could not record sudo run in audit log: %v", err))
		return
	}

	summary := fmt.Sprintf("sudo on %s: %s", target, shortCmd)
	job, err := ds.startJob("sudo", summary, passBytes)
	if err != nil {
		deskWipe(passBytes)
		deskWriteError(w, http.StatusConflict, err.Error())
		return
	}

	remoteScript := deskSudoRemoteScript(command)

	ds.wg.Add(1)
	go func(pw []byte) {
		defer ds.wg.Done()
		defer deskWipe(pw)
		fmt.Fprintf(job, "== Target: %s\n", target)
		if why != "" {
			fmt.Fprintf(job, "== Reason: %s\n", why)
		}
		fmt.Fprintf(job, "== Command:\n%s\n== Output:\n", command)
		ctx, cancel := context.WithTimeout(ds.jobCtx, 10*time.Minute)
		defer cancel()
		code, err := deskRunSSH(ctx, target, remoteScript, pw, job)
		doneNote := fmt.Sprintf("finished remote sudo on %s (%s): exit %d", target, shortCmd, code)
		if why != "" {
			doneNote += " — " + why
		}
		outcome, errStr := "success", ""
		if err != nil {
			outcome, errStr = "failure", err.Error()
		}
		_ = deskAppendAudit(ds.home, "app.desk.sudo", target, "lmice-app --tab desk --sudo "+target, doneNote, outcome, errStr)
		if err != nil {
			fmt.Fprintf(job, "\n[exit %d] %v\n", code, err)
			ds.finishJob(job, code, err)
			return
		}
		fmt.Fprintln(job, "\n[exit 0]")
		ds.finishJob(job, 0, nil)
	}(passBytes)

	deskWriteJSON(w, http.StatusAccepted, map[string]string{"job_id": job.id})
}

// discoverDeskSSHTargets lists SSH targets from ~/.ssh/config and local
// ~/.config/linuxmice fleet/reach TOML files (read-only, never reads secrets).
func discoverDeskSSHTargets(home string) []deskTarget {
	seen := map[string]bool{}
	var out []deskTarget
	add := func(target, label, source string) {
		target = strings.TrimSpace(target)
		if target == "" || seen[target] || !deskSSHTargetPattern.MatchString(target) {
			return
		}
		seen[target] = true
		out = append(out, deskTarget{Target: target, Label: label, Source: source})
	}

	// 1. Parse ~/.ssh/config Host blocks.
	if raw, err := os.ReadFile(filepath.Join(home, ".ssh", "config")); err == nil {
		var curHosts []string
		var curUser, curHostName string
		flush := func() {
			for _, h := range curHosts {
				low := strings.ToLower(h)
				if strings.ContainsAny(h, "*?!") || strings.HasPrefix(low, "github") || strings.HasPrefix(low, "git.") {
					continue
				}
				label := h
				if curUser != "" && curHostName != "" {
					label = fmt.Sprintf("%s (%s@%s)", h, curUser, curHostName)
				} else if curHostName != "" {
					label = fmt.Sprintf("%s (%s)", h, curHostName)
				}
				add(h, label, "~/.ssh/config")
			}
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch strings.ToLower(fields[0]) {
			case "host":
				flush()
				curHosts = fields[1:]
				curUser, curHostName = "", ""
			case "user":
				curUser = fields[1]
			case "hostname":
				curHostName = fields[1]
			}
		}
		flush()
	}

	// 2. Parse [[device]] blocks in ~/.config/linuxmice/fleet/*.toml and reach.toml.
	cfgDir := filepath.Join(home, ".config", "linuxmice")
	var tomlFiles []string
	tomlFiles = append(tomlFiles, filepath.Join(cfgDir, "reach.toml"))
	if entries, err := os.ReadDir(filepath.Join(cfgDir, "fleet")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".toml") {
				tomlFiles = append(tomlFiles, filepath.Join(cfgDir, "fleet", e.Name()))
			}
		}
	}
	for _, f := range tomlFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		inDev := false
		var devName, devSSH string
		flushDev := func() {
			if !inDev || devSSH == "" {
				return
			}
			host := devSSH
			if i := strings.IndexByte(host, '@'); i >= 0 {
				host = host[i+1:]
			}
			name := devName
			if name == "" {
				name = host
			}
			if host != "" {
				add("admin@"+host, fmt.Sprintf("%s admin (admin@%s)", name, host), "fleet")
			}
			add(devSSH, fmt.Sprintf("%s (%s)", name, devSSH), "fleet")
		}
		for _, rawLine := range strings.Split(string(raw), "\n") {
			line := stripTOMLComment(strings.TrimSpace(rawLine))
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
				flushDev()
				inDev = strings.TrimSpace(line[2:len(line)-2]) == "device"
				devName, devSSH = "", ""
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				flushDev()
				inDev = false
				continue
			}
			if !inDev {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			if str, isStr := unquoteTOMLString(strings.TrimSpace(v)); isStr {
				switch strings.TrimSpace(k) {
				case "name":
					devName = strings.TrimSpace(str)
				case "ssh":
					devSSH = strings.TrimSpace(str)
				}
			}
		}
		flushDev()
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Target < out[j].Target
	})
	if out == nil {
		out = []deskTarget{}
	}
	return out
}

func deskWriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func deskWriteError(w http.ResponseWriter, code int, msg string) {
	deskWriteJSON(w, code, map[string]string{"error": msg})
}
