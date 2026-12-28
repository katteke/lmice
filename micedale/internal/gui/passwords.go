package gui

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// LinuxMice Passwords (LinuxMice ADR 0086): the browser extension's API.
//
// The extension pairs like a browser signs in: it shows an approval code,
// and a person allows it with Allow on the Sign-in page, signed in with the
// password and the authenticator app (ADR 0107's addendum):
// `lmice signin CODE`, a local request and the device token cannot, since
// any process on this machine can make those. It then holds a bearer token,
// which is a session in the same store, named after that person, listed on
// the Sign-in page and ended there like any browser. Only that token works
// on these routes: no cookie (so no cross-site request can use a signed-in
// browser) and not the shared device token (so agents cannot read passwords
// through here).
//
//	POST /v1/passwords/pair      {"browser": "Brave on Linux"} → id, code, secret
//	GET  /v1/passwords/pair      ?id=&secret= → status, and the token once approved
//	GET  /v1/passwords/logins    ?site=HOST, or ?all=1: names, users, sites; never values
//	POST /v1/passwords/reveal    {"vault","name","field": password|user|code,"site": HOST}
//	                             given only for one of the login's own sites
//	                             (lmice checks it)
//	POST /v1/passwords/save      a new login, as the Vault tab's add
//	GET  /v1/passwords/generate  ?length=24
//	POST /v1/passwords/signout   ends this extension's session
//
// Values travel only in a reveal's answer and a save's body, exactly as on
// the Vault tab: never in a URL, a job, a log line or an error.

const (
	extensionHow           = "LinuxMice Passwords extension"
	passwordAlphabetLetter = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"
	passwordAlphabetDigit  = "23456789"
	passwordAlphabetSymbol = "-_.!@#%+="
)

func isPasswordsRoute(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/v1/passwords/")
}

type passwordLogin struct {
	Vault   string   `json:"vault"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	User    string   `json:"user"`
	Domains []string `json:"domains"`
	HasTOTP bool     `json:"has_totp"`
}

func (s *Server) handlePasswords(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	action := strings.TrimPrefix(r.URL.Path, "/v1/passwords/")
	if action == "pair" {
		s.passwordsPair(w, r)
		return
	}
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	session, ok := s.sessions.extensionSession(token)
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || !ok {
		writeError(w, http.StatusUnauthorized, errors.New("connect LinuxMice Passwords again: this browser is not allowed (any more)"))
		return
	}
	if r.Method == http.MethodPost && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, errors.New("send JSON"))
		return
	}
	switch {
	case action == "logins" && r.Method == http.MethodGet:
		s.passwordsLogins(w, r)
	case action == "generate" && r.Method == http.MethodGet:
		length, _ := strconv.Atoi(r.URL.Query().Get("length"))
		value, err := generatePassword(length)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"value": value})
	case action == "reveal" && r.Method == http.MethodPost:
		s.passwordsReveal(w, r, askedBy(session, "with "+session.Browser))
	case action == "save" && r.Method == http.MethodPost:
		s.passwordsSave(w, r)
	case action == "signout" && r.Method == http.MethodPost:
		s.sessions.endToken(token)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) passwordsPair(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		// JSON from this GUI's own page or LinuxMice Passwords itself: a
		// web page elsewhere cannot send it without a preflight this server
		// never grants, so it cannot fill the Sign-in page with waits.
		if !pairOrigin(r) {
			writeError(w, http.StatusForbidden, errors.New("send JSON from LinuxMice Passwords (Content-Type: application/json)"))
			return
		}
		var body struct {
			Browser string `json:"browser"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		browser := cleanBrowserName(body.Browser)
		if browser == "" {
			browser = shortBrowser(r.UserAgent())
		}
		// The real caller, as the proxy names it (behind Tailscale Serve the
		// connection's own address is loopback), so the person sees
		// which machine asks before Allow; "this machine" for a local one.
		address := "this machine"
		if ip := callerIP(r); ip != nil && !ip.IsLoopback() {
			address = ip.String()
		}
		wait, secret, err := s.sessions.newExtensionWait(browser, address)
		if err != nil {
			writeError(w, http.StatusTooManyRequests, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id": wait.ID, "code": wait.Code, "secret": secret,
			"expires_in": int(signinWaitTTL.Seconds()),
		})
	case http.MethodGet:
		q := r.URL.Query()
		status, wait := s.sessions.collectKind(q.Get("id"), q.Get("secret"), true)
		if status != "approved" || !wait.By.Person {
			writeJSON(w, http.StatusOK, map[string]string{"status": status})
			return
		}
		// The token is named after the person who allowed it.
		token, err := s.sessions.add(storedSession{
			Subject: wait.By.Subject, Name: wait.By.Name, Person: true,
			How: extensionHow, Browser: wait.Browser,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": status, "token": token})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// pairOrigin: a JSON body, and an Origin (when sent) of this host or a
// browser extension's.
func pairOrigin(r *http.Request) bool {
	if sameOriginJSON(r) {
		return true
	}
	origin := strings.ToLower(r.Header.Get("Origin"))
	return strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") &&
		(strings.HasPrefix(origin, "chrome-extension://") || strings.HasPrefix(origin, "moz-extension://") || strings.HasPrefix(origin, "safari-web-extension://"))
}

// cleanBrowserName keeps a short, printable name the extension gives.
func cleanBrowserName(name string) string {
	name = strings.TrimSpace(name)
	if len(name) > 60 {
		return ""
	}
	for _, c := range name {
		if !unicode.IsPrint(c) {
			return ""
		}
	}
	return name
}

// vaultReport is the part of `lmice vault --format json` the passwords
// routes read: the vaults (each one in vault.toml, an empty one too) and
// the entries.
type vaultReport struct {
	Vaults  []string        `json:"vaults"`
	Entries []passwordLogin `json:"entries"`
}

func (s *Server) vaultReport(r *http.Request) (vaultReport, error) {
	out, errOut, err := runLmice(r.Context(), []string{"vault", "--format", "json"}, nil, false, 30*time.Second)
	var report vaultReport
	if len(out) == 0 || json.Unmarshal(out, &report) != nil {
		return vaultReport{}, lmiceError(errOut, err)
	}
	return report, nil
}

func (s *Server) vaultEntries(r *http.Request) ([]passwordLogin, error) {
	report, err := s.vaultReport(r)
	return report.Entries, err
}

// passwordsLogins answers the logins for a site (or all of them) and the
// vaults, which the extension offers to save a login into.
func (s *Server) passwordsLogins(w http.ResponseWriter, r *http.Request) {
	report, err := s.vaultReport(r)
	entries := report.Entries
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	site := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("site")))
	all := r.URL.Query().Get("all") == "1"
	logins := []passwordLogin{}
	for _, entry := range entries {
		if entry.Kind == "note" {
			continue
		}
		if entry.Domains == nil {
			entry.Domains = []string{}
		}
		if all || siteMatches(site, entry.Domains) {
			logins = append(logins, entry)
		}
	}
	vaults := report.Vaults
	if vaults == nil {
		vaults = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"site": site, "logins": logins, "vaults": vaults})
}

// siteMatches: the host is one of the login's sites; a leading www. is
// ignored. A subdomain only when the login lists it: github.com is not
// gist.github.com, since a site's other hosts may serve other people's
// pages (ADR 0107's addendum; the extension matches the same).
// Agents' desktops still fill subdomains (lmice's vault.rs site_matches).
func siteMatches(host string, domains []string) bool {
	plain := func(name string) string {
		return strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(name), "."), "www.")
	}
	host = plain(host)
	if host == "" {
		return false
	}
	for _, domain := range domains {
		if plain(domain) == host {
			return true
		}
	}
	return false
}

// passwordsReveal gives one field for one site; lmice gives it only when
// the site is one of the login's own (the sites inside its encryption) and
// records it with who asked and for which site.
func (s *Server) passwordsReveal(w http.ResponseWriter, r *http.Request, asked []string) {
	if !LinuxMiceActionsEnabled() {
		writeError(w, http.StatusForbidden, errors.New("the vault is read-only on this node (MICEDALE_ACTIONS)"))
		return
	}
	var req struct {
		vaultRef
		Site string `json:"site"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid request"))
		return
	}
	ref := req.vaultRef
	site := strings.ToLower(strings.TrimSpace(req.Site))
	if !vaultSitePattern.MatchString(site) {
		writeError(w, http.StatusBadRequest, errors.New("a value is given for the site it fills or copies for: open one of the login's sites (or copy it on the GUI's Vault page)"))
		return
	}
	field := ref.Field
	ref.Field = ""
	spec, err := ref.spec()
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	switch field {
	case "", "password":
	case "user":
		spec += ":user"
	case "code", "totp":
		// The current one-time code, never its seed.
		spec += ":code"
	default:
		writeError(w, http.StatusBadRequest, errors.New("fields are password, user and code"))
		return
	}
	out, errOut, err := s.runVaultLmice(r.Context(), ref.Vault, asked, []string{"vault", "reveal", spec, "--site", site}, nil, false, 30*time.Second)
	defer wipeBytes(out)
	if err != nil {
		writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"value": strings.TrimRight(string(out), "\r\n")})
}

func (s *Server) passwordsSave(w http.ResponseWriter, r *http.Request) {
	if !LinuxMiceActionsEnabled() {
		writeError(w, http.StatusForbidden, errors.New("changes are turned off on this node (MICEDALE_ACTIONS)"))
		return
	}
	var req vaultAddRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid request"))
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, errors.New("give a password"))
		return
	}
	args, payload, err := vaultAddArgs(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// Saving never replaces: lmice add would, keeping the old one aside.
	entries, err := s.vaultEntries(r)
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	for _, entry := range entries {
		if entry.Vault == req.Vault && entry.Name == req.Name {
			writeError(w, http.StatusConflict, errors.New(req.Vault+"/"+req.Name+" exists already; pick another name (change a login on the Vault page)"))
			return
		}
	}
	s.vaultChange(w, r, args, payload)
}

// generatePassword makes a password from letters, digits and a few
// symbols without look-alikes, with at least one of each.
func generatePassword(length int) (string, error) {
	if length == 0 {
		length = 24
	}
	if length < 12 {
		length = 12
	}
	if length > 128 {
		length = 128
	}
	alphabet := passwordAlphabetLetter + passwordAlphabetDigit + passwordAlphabetSymbol
	for {
		out := make([]byte, length)
		for i := range out {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			if err != nil {
				return "", err
			}
			out[i] = alphabet[n.Int64()]
		}
		value := string(out)
		if strings.ContainsAny(value, "abcdefghijkmnpqrstuvwxyz") &&
			strings.ContainsAny(value, "ABCDEFGHJKLMNPQRSTUVWXYZ") &&
			strings.ContainsAny(value, passwordAlphabetDigit) &&
			strings.ContainsAny(value, passwordAlphabetSymbol) {
			return value, nil
		}
	}
}
