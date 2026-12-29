package gui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Signing in. Where the password sign-in (the sign-in service, OIDC) is
// set up, it is the sign-in page's one main action: only it opens the vault
// (below). The other ways in sit under "Other ways in", and are the page's
// first way where there is no password sign-in: the device's micedale
// token, pasted on /signin (handleSigninToken). Without the token, someone
// who can already reach this device approves the browser:
//
//   - a one-time link: `lmice signin` on any device asks this one (over SSH,
//     a local request) for a link that opens signed in;
//   - an approval code: the sign-in page shows a code, and `lmice signin
//     CODE` or a signed-in browser (LinuxMice → Sign-in) allows it. The
//     waiting browser alone collects the session (a cookie binds it), so
//     knowing the code is not enough to take it.
//
// Sessions last 30 days and survive a restart: only their SHA-256 hashes
// are written, to DataDir/sessions.json.
//
// Two kinds of session (LinuxMice ADR 0107's addendum). Every way
// above makes a device session: whatever runs on this machine can make one
// itself (a local request, the token in micedale's settings file), so it
// opens what such a process could do anyway, the GUI's views and changes,
// and never a secret. A person session comes only from the password
// sign-in with the authenticator app (the sign-in service's amr says mfa):
// only it opens the vault, allows LinuxMice Passwords, and changes the
// sign-in's password or authenticator once the authenticator app is on.

const (
	sessionCookie    = "micedale_session"
	signinWaitCookie = "micedale_signin_wait"
	sessionTTL       = 30 * 24 * time.Hour
	signinLinkTTL    = 5 * time.Minute
	signinWaitTTL    = 10 * time.Minute
	maxSessions      = 64
	maxSigninWaits   = 16
	maxSigninLinks   = 16
	// DeviceSubject marks a session a device approved (not a password).
	deviceSubject = "device"
	// Codes avoid look-alike characters (no 0/O, 1/I/L).
	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
)

type storedSession struct {
	Subject   string    `json:"subject"`
	How       string    `json:"how"`
	Browser   string    `json:"browser"`
	Created   time.Time `json:"created"`
	ExpiresAt time.Time `json:"expires_at"`
	// Person: signed in with the password and the authenticator app; for
	// LinuxMice Passwords, allowed by such a session.
	Person bool `json:"person,omitempty"`
	// Name: that person's username at the sign-in service.
	Name string `json:"name,omitempty"`
	// Token: for a session signed in with the device token (tokenHow), the
	// start of that token's SHA-256; a new token ends it (tokenStamp).
	Token string `json:"token,omitempty"`
}

// tokenHow is a session signed in by pasting the device's micedale token.
const tokenHow = "micedale token"

// tokenStamp names a device token in a session without keeping it.
func tokenStamp(token string) string {
	return hashHex(token)[:16]
}

type signinWait struct {
	ID         string
	Code       string
	secretHash [32]byte
	Browser    string
	Address    string
	Created    time.Time
	ExpiresAt  time.Time
	Approved   bool
	// Extension: LinuxMice Passwords waits for this approval, not a
	// browser page; it collects a bearer token instead of a cookie.
	Extension bool
	// By: the person session that allowed an extension.
	By storedSession
}

type sessionStore struct {
	mu       sync.Mutex
	path     string
	sessions map[string]storedSession // hex SHA-256 of the cookie value
	links    map[[32]byte]time.Time
	waits    map[string]*signinWait // by ID
	// deviceToken is the device's micedale token now (tokenSource): a
	// session made with an older one is over.
	deviceToken func() string
}

func newSessionStore(dataDir string) *sessionStore {
	store := &sessionStore{
		sessions: map[string]storedSession{},
		links:    map[[32]byte]time.Time{},
		waits:    map[string]*signinWait{},
	}
	if dataDir != "" {
		store.path = filepath.Join(dataDir, "sessions.json")
		if data, err := os.ReadFile(store.path); err == nil {
			_ = json.Unmarshal(data, &store.sessions)
		}
	}
	return store
}

func hashHex(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// save writes the session hashes; the caller holds mu.
func (st *sessionStore) save() {
	if st.path == "" {
		return
	}
	data, err := json.Marshal(st.sessions)
	if err == nil {
		temp := st.path + ".tmp"
		if err = os.WriteFile(temp, data, 0o600); err == nil {
			err = os.Rename(temp, st.path)
		}
	}
	if err != nil {
		// Sign-ins keep working until a restart, which then forgets them.
		log.Printf("micedale: could not save the sign-ins to %s (they last until micedale restarts): %v", st.path, err)
	}
}

// prune drops what expired; the caller holds mu.
func (st *sessionStore) prune(now time.Time) {
	for key, session := range st.sessions {
		if !session.ExpiresAt.After(now) {
			delete(st.sessions, key)
		}
	}
	for key, expires := range st.links {
		if !expires.After(now) {
			delete(st.links, key)
		}
	}
	for id, wait := range st.waits {
		if !wait.ExpiresAt.After(now) {
			delete(st.waits, id)
		}
	}
}

func (st *sessionStore) issue(subject, how, browser string) (string, error) {
	return st.add(storedSession{Subject: subject, How: how, Browser: shortBrowser(browser)})
}

// add starts a session as given (subject, how, browser, person, name) for
// 30 days and returns its token.
func (st *sessionStore) add(session storedSession) (string, error) {
	token, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	st.prune(now)
	if len(st.sessions) >= maxSessions {
		// The oldest goes, so a new sign-in always works.
		oldest := ""
		for key, session := range st.sessions {
			if oldest == "" || session.Created.Before(st.sessions[oldest].Created) {
				oldest = key
			}
		}
		delete(st.sessions, oldest)
	}
	session.Created, session.ExpiresAt = now.UTC(), now.Add(sessionTTL).UTC()
	st.sessions[hashHex(token)] = session
	st.save()
	return token, nil
}

// sessionCookieValue is the session cookie's value.
func sessionCookieValue(r *http.Request) string {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		return cookie.Value
	}
	return ""
}

// cookieSession is the request's browser session. An extension's token is
// not a browser session: as a cookie it signs nothing in.
func (st *sessionStore) cookieSession(r *http.Request) (storedSession, bool) {
	value := sessionCookieValue(r)
	if value == "" {
		return storedSession{}, false
	}
	session, ok := st.lookup(value)
	if !ok || session.How == extensionHow {
		return storedSession{}, false
	}
	return session, true
}

// subject is the signed-in subject of the request's session, or "".
func (st *sessionStore) subject(r *http.Request) string {
	session, _ := st.cookieSession(r)
	return session.Subject
}

// extensionSession is the session of a LinuxMice Passwords bearer token
// that a person allowed. A browser's cookie value is not accepted here,
// nor an extension paired before a person had to allow it: it connects
// again.
func (st *sessionStore) extensionSession(token string) (storedSession, bool) {
	if token == "" {
		return storedSession{}, false
	}
	session, ok := st.lookup(token)
	if !ok || session.How != extensionHow || !session.Person {
		return storedSession{}, false
	}
	return session, true
}

// endToken signs out the session a token belongs to.
func (st *sessionStore) endToken(token string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.sessions, hashHex(token))
	st.save()
}

func (st *sessionStore) lookup(token string) (storedSession, bool) {
	current := ""
	if st.deviceToken != nil {
		current = st.deviceToken()
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	key := hashHex(token)
	session, ok := st.sessions[key]
	if !ok {
		return storedSession{}, false
	}
	// Signed in with a device token that has been replaced since (lmice
	// vault rotate, micedale token --new): signed out, like the token.
	stale := session.How == tokenHow && (current == "" || session.Token != tokenStamp(current))
	if stale || !session.ExpiresAt.After(time.Now()) {
		delete(st.sessions, key)
		st.save()
		return storedSession{}, false
	}
	return session, true
}

func (st *sessionStore) end(r *http.Request) {
	value := sessionCookieValue(r)
	if value == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.sessions, hashHex(value))
	st.save()
}

func (st *sessionStore) newLink() (string, error) {
	code, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.prune(time.Now())
	if len(st.links) >= maxSigninLinks {
		return "", errors.New("too many sign-in links waiting; wait five minutes")
	}
	st.links[sha256.Sum256([]byte(code))] = time.Now().Add(signinLinkTTL)
	return code, nil
}

func (st *sessionStore) takeLink(code string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	key := sha256.Sum256([]byte(code))
	expires, ok := st.links[key]
	delete(st.links, key)
	return ok && expires.After(time.Now())
}

func newApprovalCode() (string, error) {
	buffer := make([]byte, 8)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	code := make([]byte, 0, 9)
	for i, b := range buffer {
		if i == 4 {
			code = append(code, '-')
		}
		code = append(code, codeAlphabet[int(b)%len(codeAlphabet)])
	}
	return string(code), nil
}

// normalCode accepts "k7qm x2pa", "K7QMX2PA" and "K7QM-X2PA".
func normalCode(code string) string {
	var out []byte
	for _, c := range strings.ToUpper(code) {
		if strings.ContainsRune(codeAlphabet, c) {
			out = append(out, byte(c))
		}
	}
	if len(out) != 8 {
		return ""
	}
	return string(out[:4]) + "-" + string(out[4:])
}

func (st *sessionStore) newWait(browser, address string) (*signinWait, string, error) {
	return st.startWait(shortBrowser(browser), address, false)
}

// newExtensionWait is a wait for LinuxMice Passwords: the same code, allowed
// the same way (lmice signin CODE, Allow on the Sign-in page).
func (st *sessionStore) newExtensionWait(browser, address string) (*signinWait, string, error) {
	return st.startWait("LinuxMice Passwords in "+browser, address, true)
}

func (st *sessionStore) startWait(name, address string, extension bool) (*signinWait, string, error) {
	id, err := randomURLToken(24)
	if err != nil {
		return nil, "", err
	}
	secret, err := randomURLToken(32)
	if err != nil {
		return nil, "", err
	}
	code, err := newApprovalCode()
	if err != nil {
		return nil, "", err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	st.prune(now)
	if len(st.waits) >= maxSigninWaits {
		return nil, "", errors.New("too many browsers are waiting to sign in; wait ten minutes")
	}
	wait := &signinWait{
		ID: id, Code: code, secretHash: sha256.Sum256([]byte(secret)),
		Browser: name, Address: address,
		Created: now, ExpiresAt: now.Add(signinWaitTTL), Extension: extension,
	}
	st.waits[id] = wait
	copied := *wait
	return &copied, secret, nil
}

// approve allows the waiting browser that shows code.
var (
	errNoWait = errors.New("no browser is waiting with that code; codes last ten minutes")
	// errNeedsPerson: LinuxMice Passwords gets a token that opens passwords,
	// so what any process here can do (a local request, lmice signin, the
	// device token) does not allow it.
	errNeedsPerson = errors.New("LinuxMice Passwords is allowed only on the GUI's Sign-in page by you signed in with your password and authenticator app (Sign in with a password); lmice signin, a local request or the device token cannot allow it")
)

// approve allows the waiting browser that shows code; by is the session
// that allows it, and a LinuxMice Passwords wait needs a person.
func (st *sessionStore) approve(code string, by storedSession) (signinWait, error) {
	code = normalCode(code)
	if code == "" {
		return signinWait{}, errNoWait
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.prune(time.Now())
	for _, wait := range st.waits {
		if subtle.ConstantTimeCompare([]byte(wait.Code), []byte(code)) == 1 {
			if wait.Extension && !by.Person {
				return signinWait{}, errNeedsPerson
			}
			wait.Approved, wait.By = true, by
			return *wait, nil
		}
	}
	return signinWait{}, errNoWait
}

// collect returns "pending", "approved" (and removes the wait) or "gone".
func (st *sessionStore) collect(id, secret string) string {
	status, _ := st.collectKind(id, secret, false)
	return status
}

// collectKind is collect for a browser page (extension false) or for
// LinuxMice Passwords (true); a wait only answers its own kind. Approved,
// it also returns the wait: the browser's name and who allowed it.
func (st *sessionStore) collectKind(id, secret string, extension bool) (string, signinWait) {
	st.mu.Lock()
	defer st.mu.Unlock()
	wait, ok := st.waits[id]
	if !ok || !wait.ExpiresAt.After(time.Now()) {
		delete(st.waits, id)
		return "gone", signinWait{}
	}
	got := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(got[:], wait.secretHash[:]) != 1 || wait.Extension != extension {
		return "gone", signinWait{}
	}
	if !wait.Approved {
		return "pending", signinWait{}
	}
	delete(st.waits, id)
	return "approved", *wait
}

type waitingBrowser struct {
	// Code stays empty: it is typed, never taken from the list.
	Code    string `json:"code"`
	Browser string `json:"browser"`
	Address string `json:"address"`
	Since   string `json:"since"`
	// Extension: LinuxMice Passwords, which only a person may allow.
	Extension bool `json:"extension"`
}

// waiting lists the browsers waiting to be allowed, without their codes:
// the person types the code their own browser or extension shows, so a
// look-alike row another program or machine started (same browser name)
// is never allowed by one click on it.
func (st *sessionStore) waiting() []waitingBrowser {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.prune(time.Now())
	out := []waitingBrowser{}
	for _, wait := range st.waits {
		if !wait.Approved {
			out = append(out, waitingBrowser{
				Browser: wait.Browser, Address: wait.Address,
				Since: wait.Created.UTC().Format(time.RFC3339), Extension: wait.Extension,
			})
		}
	}
	return out
}

type signedInBrowser struct {
	How     string `json:"how"`
	Browser string `json:"browser"`
	Since   string `json:"since"`
	Until   string `json:"until"`
	This    bool   `json:"this"`
	// Person: signed in, or for LinuxMice Passwords allowed, by a person
	// (lmice sso's reminder to connect the extension reads it).
	Person bool `json:"person,omitempty"`
}

func (st *sessionStore) list(r *http.Request) []signedInBrowser {
	this := ""
	if value := sessionCookieValue(r); value != "" {
		this = hashHex(value)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.prune(time.Now())
	out := []signedInBrowser{}
	for key, session := range st.sessions {
		out = append(out, signedInBrowser{
			How: session.How, Browser: session.Browser,
			Since: session.Created.Format(time.RFC3339), Until: session.ExpiresAt.Format(time.RFC3339),
			This: key == this, Person: session.Person,
		})
	}
	return out
}

// endOthers signs every browser out except the one asking.
func (st *sessionStore) endOthers(r *http.Request) int {
	this := ""
	if value := sessionCookieValue(r); value != "" {
		this = hashHex(value)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ended := 0
	for key := range st.sessions {
		if key != this {
			delete(st.sessions, key)
			ended++
		}
	}
	st.save()
	return ended
}

// shortBrowser names a browser from its User-Agent ("Chrome on Mac").
func shortBrowser(agent string) string {
	name := "A browser"
	for _, candidate := range []struct{ token, name string }{
		{"Edg/", "Edge"}, {"Brave", "Brave"}, {"Firefox/", "Firefox"},
		{"Chrome/", "Chrome"}, {"Safari/", "Safari"},
	} {
		if strings.Contains(agent, candidate.token) {
			name = candidate.name
			break
		}
	}
	system := ""
	for _, candidate := range []struct{ token, name string }{
		{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"},
		{"Mac OS X", "Mac"}, {"Windows", "Windows"}, {"Linux", "Linux"},
	} {
		if strings.Contains(agent, candidate.token) {
			system = candidate.name
			break
		}
	}
	if system == "" {
		return name
	}
	return name + " on " + system
}

// signedIn is a person's browser session (password or device-approved),
// not the device token and not a local request.
func (s *Server) signedIn(r *http.Request) bool {
	subject := s.sessions.subject(r)
	if subject == "" {
		return false
	}
	if subject == deviceSubject {
		return true
	}
	if s.oidc == nil {
		return false
	}
	_, allowed := s.oidc.config.AllowedSubjects[subject]
	return allowed
}

// person is the request's session when it is a person's: signed in with
// the password and the authenticator app, by a subject still allowed. A
// device session, a local request and the device token never are.
func (s *Server) person(r *http.Request) (storedSession, bool) {
	session, ok := s.sessions.cookieSession(r)
	if !ok || !session.Person || s.oidc == nil {
		return storedSession{}, false
	}
	if _, allowed := s.oidc.config.AllowedSubjects[session.Subject]; !allowed {
		return storedSession{}, false
	}
	return session, true
}

// passwordIsPerson: a password sign-in is a person session here, without
// the authenticator app (MICEDALE_OIDC_PASSWORD_PERSON).
func (s *Server) passwordIsPerson() bool {
	return s.oidc != nil && s.oidc.config.PasswordIsPerson
}

// notPerson is the answer where only a person may go, in step with what
// makes a person here.
func (s *Server) notPerson(what string) error {
	how := "your password and authenticator app"
	if s.passwordIsPerson() {
		how = "your password"
	}
	return errors.New(what + " needs you signed in with " + how + " (Sign in with a password on the Sign-in page); the device token, lmice signin or a local request is not enough")
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/",
		MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: s.secureRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// secureRequest: the browser reached us over HTTPS (Tailscale Serve or
// nginx in front), so cookies get Secure. X-Forwarded-Proto counts only on
// a loopback request from that proxy or micedale's own account
// (joinProxyTrusted): a client could send any.
func (s *Server) secureRequest(r *http.Request) bool {
	if r.TLS != nil || (s.oidc != nil && s.oidc.secureCookie()) {
		return true
	}
	ip := requestIP(r)
	return ip != nil && ip.IsLoopback() && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") && joinProxyTrusted(r)
}

// publicURLs are the addresses browsers reach this GUI at: MICEDALE_PUBLIC_URL
// (comma-separated), else the origins of the sign-in callbacks.
func (s *Server) publicURLs() []string {
	out := []string{}
	add := func(raw string) {
		parsed, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
			return
		}
		origin := parsed.Scheme + "://" + parsed.Host
		for _, have := range out {
			if have == origin {
				return
			}
		}
		out = append(out, origin)
	}
	for _, raw := range strings.Split(os.Getenv("MICEDALE_PUBLIC_URL"), ",") {
		add(raw)
	}
	if s.oidc != nil {
		for _, raw := range s.oidc.config.RedirectURLs {
			add(raw)
		}
	}
	return out
}

func isSigninRoute(r *http.Request) bool {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && (path == "/signin" || strings.HasPrefix(path, "/auth/link/")):
		return true
	case path == "/auth/link" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		return true
	case path == "/auth/wait" && (r.Method == http.MethodPost || r.Method == http.MethodGet):
		return true
	case path == "/auth/signout" && r.Method == http.MethodPost:
		return true
	case path == "/auth/token" && r.Method == http.MethodPost:
		return true
	}
	return false
}

// POST /auth/token {"token": "..."}: the owner pastes this device's
// micedale token (MICEDALE_TOKEN) and the browser is signed in like any other
// way in. Only reachable from loopback or the tailnet (authMiddleware's
// network check runs first); compared in constant time; a wrong token is
// answered after a second.
func (s *Server) handleSigninToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOriginJSON(r) {
		writeError(w, http.StatusForbidden, errors.New("needs a same-origin JSON request"))
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("send the token as {\"token\": \"...\"}"))
		return
	}
	given := strings.TrimSpace(body.Token)
	if !validBearerToken("Bearer "+given, s.token.current()) {
		time.Sleep(time.Second)
		writeError(w, http.StatusUnauthorized, errors.New("that is not this device's micedale token"))
		return
	}
	session, err := s.sessions.add(storedSession{Subject: deviceSubject, How: tokenHow, Browser: shortBrowser(r.UserAgent()), Token: tokenStamp(given)})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	s.setSessionCookie(w, r, session)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// GET /signin[?view=VIEW]: VIEW, one of the GUI's own views (guiView), is
// where a sign-in returns to; anything else returns to the default view.
func (s *Server) handleSigninPage(w http.ResponseWriter, r *http.Request) {
	view := guiView(r.URL.Query().Get("view"))
	if s.signedIn(r) && r.URL.Query().Get("stay") == "" {
		http.Redirect(w, r, oidcReturnPath(view), http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	// Which fleet's sign-in this is, said before a password is typed.
	_, _ = w.Write([]byte(withFleetBand(s.signinPage(view, r.Host), s.fleetIdentity(r.Context()))))
}

func hostWithoutPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return h
	}
	return raw
}

// passwordSigninLabel is the password sign-in's button: "Sign in with" the
// sign-in service's name (MICEDALE_OIDC_NAME), else with "your password".
func (s *Server) passwordSigninLabel() string {
	if s.oidc != nil && s.oidc.config.Name != "" {
		return "Sign in with " + s.oidc.config.Name
	}
	return "Sign in with your password"
}

// signinPage is signin.html for this GUI. With a password sign-in, that is
// the page's one main action, as only it opens the vault (a person
// session); the zero-token approval flow and the fallback device token move
// under "Other ways in", since they make a device session. Without one,
// the zero-token approval flow (lmice signin CODE and lmice gui open) comes
// first above the fallback token input.
func (s *Server) signinPage(view, host string) string {
	page := signinHTML
	hostLabel := firstNonEmpty(s.localDeviceName(), hostWithoutPort(host), "this device")
	hint := `On <code>` + html.EscapeString(hostLabel) + `</code>, run <code>micedale token</code> (or <code>lmice gui open</code> to sign in without a token).`
	page = strings.Replace(page, "<!-- token-hint -->", hint, 1)
	if s.oidc == nil {
		return page
	}
	start := "/auth/oidc/start"
	if view = guiView(view); view != "" {
		start += "?view=" + view
	}
	way := `<p class="lede">Sign in with your username and password. Only this way opens the vault; this browser stays signed in for 30 days.</p>
    <p><a class="button go" id="password-go" href="` + html.EscapeString(start) + `">` + html.EscapeString(s.passwordSigninLabel()) + `</a></p>`
	page = strings.Replace(page, "<!-- password-way -->", way, 1)
	page = strings.Replace(page, "<!-- other-open -->",
		`<details class="way" id="other">`+"\n    <summary>Other ways in (for a device or a terminal)</summary>\n    <p>These open lmice's views, but not the vault.</p>", 1)
	page = strings.Replace(page, "<!-- other-close -->", "</details>", 1)
	return page
}

// signinLinkPage is GET /auth/link: the LinuxMice app window's one address
// (lmice signin --window opens /auth/link#CODE). The browser keeps an app
// window's place and names its window by the address without the part
// after #, so the window keeps its place from one sign-in to the next and
// the code is in neither; the code never reaches a server log or another
// page's Referer. The page takes the code out of its address and redeems
// it with POST /auth/link.
const signinLinkPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>LinuxMice</title></head>
<body><p>Signing in…</p>
<script>
(async () => {
  const code = location.hash.slice(1);
  history.replaceState(null, "", "/auth/link");
  let ok = false;
  if (code) {
    try {
      const res = await fetch("/auth/link", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
      ok = res.ok;
    } catch (_) { ok = false; }
  }
  location.replace(ok ? "/fleet" : "/signin?link=used");
})();
</script></body></html>
`

// GET /auth/link/CODE: a one-time link from `lmice signin`. GET /auth/link
// is the app window's page (signinLinkPage); POST /auth/link {"code": CODE}
// redeems the code that page read, as a same-origin JSON request.
func (s *Server) handleSigninLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.URL.Path == "/auth/link" {
		s.handleSigninLinkWindow(w, r)
		return
	}
	code := strings.TrimPrefix(r.URL.Path, "/auth/link/")
	if code == "" || !s.sessions.takeLink(code) {
		http.Redirect(w, r, "/signin?link=used", http.StatusSeeOther)
		return
	}
	token, err := s.sessions.issue(deviceSubject, "link from a device", r.UserAgent())
	if err != nil {
		http.Error(w, "Could not sign in", http.StatusInternalServerError)
		return
	}
	s.setSessionCookie(w, r, token)
	http.Redirect(w, r, "/fleet", http.StatusSeeOther)
}

func (s *Server) handleSigninLinkWindow(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		_, _ = w.Write([]byte(signinLinkPage))
	case http.MethodPost:
		if !sameOriginJSON(r) {
			writeError(w, http.StatusForbidden, errors.New("needs a same-origin JSON request"))
			return
		}
		var body struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil || body.Code == "" || !s.sessions.takeLink(body.Code) {
			writeError(w, http.StatusForbidden, errors.New("this sign-in link was used or has expired; run lmice signin again"))
			return
		}
		token, err := s.sessions.issue(deviceSubject, "link from a device", r.UserAgent())
		if err != nil {
			writeError(w, http.StatusInternalServerError, errors.New("could not sign in"))
			return
		}
		s.setSessionCookie(w, r, token)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// POST /auth/wait starts waiting for approval; GET /auth/wait?id= collects.
func (s *Server) handleSigninWait(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if !sameOriginJSON(r) {
			writeError(w, http.StatusForbidden, errors.New("needs a same-origin JSON request"))
			return
		}
		address := ""
		if ip := requestIP(r); ip != nil && !ip.IsLoopback() {
			address = ip.String()
		}
		wait, secret, err := s.sessions.newWait(r.UserAgent(), address)
		if err != nil {
			writeError(w, http.StatusTooManyRequests, err)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: signinWaitCookie, Value: secret, Path: "/auth/wait",
			MaxAge: int(signinWaitTTL.Seconds()), HttpOnly: true, Secure: s.secureRequest(r),
			SameSite: http.SameSiteStrictMode,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"id": wait.ID, "code": wait.Code,
			"expires_in": int(signinWaitTTL.Seconds()),
			"password":   s.oidc != nil,
		})
		return
	}
	cookie, err := r.Cookie(signinWaitCookie)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "gone"})
		return
	}
	status := s.sessions.collect(r.URL.Query().Get("id"), cookie.Value)
	if status == "approved" {
		token, err := s.sessions.issue(deviceSubject, "approved from a device", r.UserAgent())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.setSessionCookie(w, r, token)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": status})
}

func (s *Server) handleSignout(w http.ResponseWriter, r *http.Request) {
	if !sameOriginJSON(r) {
		writeError(w, http.StatusForbidden, errors.New("needs a same-origin JSON request"))
		return
	}
	s.sessions.end(r)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: s.secureRequest(r), SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// /v1/session/...: behind authMiddleware.
//
//	GET  /v1/session            this browser, the signed-in browsers and the waiting ones
//	POST /v1/session/link       a one-time sign-in link (a local request or a signed-in browser)
//	POST /v1/session/approve    {"code": "K7QM-X2PA"} allows a waiting browser;
//	                            LinuxMice Passwords only by a person
//	POST /v1/session/end-others signs every other browser out
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/v1/session"), "/")
	// Who may approve or make links: someone on this device (lmice over
	// SSH, a local request) or a person already signed in. Not the shared
	// device token.
	trusted := isTrustedLoopbackRequest(r) || s.signedIn(r)
	if action == "" && r.Method == http.MethodGet {
		_, person := s.person(r)
		// password_only: this browser signed in with the password but
		// without the authenticator app, so the vault stays closed to it.
		session, _ := s.sessions.cookieSession(r)
		passwordOnly := !person && s.oidc != nil && session.How == "password"
		if passwordOnly {
			_, passwordOnly = s.oidc.config.AllowedSubjects[session.Subject]
		}
		name := ""
		if passwordOnly {
			name = session.Name
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"name":          name,
			"signed_in":     s.signedIn(r),
			"person":        person,
			"password_only": passwordOnly,
			"browsers":      s.sessions.list(r),
			"waiting":       s.sessions.waiting(),
			"addresses":     s.publicURLs(),
			"password":      s.oidc != nil,
			// password_person: the password alone opens the vault here
			// (MICEDALE_OIDC_PASSWORD_PERSON).
			"password_person": s.passwordIsPerson(),
			// password_label: the password sign-in's button, as the
			// sign-in page says it.
			"password_label": s.passwordSigninLabel(),
		})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !sameOriginJSON(r) {
		writeError(w, http.StatusForbidden, errors.New("needs a same-origin JSON request"))
		return
	}
	if !trusted {
		writeError(w, http.StatusForbidden, errors.New("sign-in links and approvals come from a device you own (lmice signin) or a signed-in browser"))
		return
	}
	switch action {
	case "link":
		code, err := s.sessions.newLink()
		if err != nil {
			writeError(w, http.StatusTooManyRequests, err)
			return
		}
		var links []string
		for _, base := range s.publicURLs() {
			links = append(links, base+"/auth/link/"+code)
		}
		if len(links) == 0 {
			scheme := "http"
			if s.secureRequest(r) {
				scheme = "https"
			}
			links = append(links, scheme+"://"+r.Host+"/auth/link/"+code)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"url": links[0], "urls": links, "expires_in": int(signinLinkTTL.Seconds()),
		})
	case "approve":
		var body struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		by, _ := s.person(r)
		wait, err := s.sessions.approve(body.Code, by)
		if errors.Is(err, errNeedsPerson) {
			writeError(w, http.StatusForbidden, err)
			return
		}
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"approved": true, "code": wait.Code, "browser": wait.Browser, "address": wait.Address,
		})
	case "end-others":
		// From a browser: every other one; from lmice: all of them.
		writeJSON(w, http.StatusOK, map[string]int{"signed_out": s.sessions.endOthers(r)})
	default:
		http.NotFound(w, r)
	}
}
