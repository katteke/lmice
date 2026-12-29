package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type setupHandler struct {
	configPath     string
	localURL       string
	initialURL     string
	cancelURL      string
	operatorURL    string
	unreachableURL string
	unreachableErr string
	unreachableAt  string
	expectedHost   string
	basePath       string
	sessionToken   string
	csrfToken      string
	launchToken    string
	launchExpires  time.Time
	mu             sync.Mutex
	// startLocal resolves or starts a local micedale when the user chooses
	// local mode from the setup page.
	startLocal func(ctx context.Context) (string, error)
	// probeRemote tests whether a remote target URL is reachable on Retry.
	// Defaults to probeRemoteTarget when nil.
	probeRemote func(ctx context.Context, rawURL string) error
	// onURLChange notifies the host window when setup selects a primary URL.
	onURLChange func(primaryURL string)
	// onBootstrap is invoked when the webview navigates directly to the
	// unauthenticated basePath (e.g. clicking "Switch server…" in micedale's
	// sidebar) so the Go host can navigate via a fresh single-use launch URL
	// without ever putting tokens in the DOM.
	onBootstrap func(launchURL string)
	// onOpenOperator navigates the host window to the local Operator desk
	// via a freshly minted single-use launch URL.
	onOpenOperator func()
	// onNavigate navigates the host window to a validated target URL without
	// relying on a cross-origin POST redirect (blocked by form-action 'self'
	// in Chromium/WebView2).
	onNavigate func(targetURL string)
}

const setupCookieName = "lmice_setup"

type setupViewData struct {
	CSRFToken  string
	ConfigPath string
	LocalURL   string
	URLValue   string
	CancelURL  string
	ErrorMsg   string
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "::1" || host == "127.0.0.1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// setCurrentURL updates the active primary URL so opening "Switch server…" from
// a running session pre-fills a remote URL and offers a Back link.
func (h *setupHandler) setCurrentURL(raw string) {
	clean, err := ValidateURL(raw)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cancelURL = clean
	if isLoopbackURL(clean) {
		h.initialURL = ""
	} else {
		h.initialURL = clean
	}
}

func (h *setupHandler) snapshot() (initialURL, cancelURL string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.initialURL, h.cancelURL
}

func (h *setupHandler) setOnBootstrap(fn func(string)) {
	h.mu.Lock()
	h.onBootstrap = fn
	h.mu.Unlock()
}

func (h *setupHandler) setOnOpenOperator(fn func()) {
	h.mu.Lock()
	h.onOpenOperator = fn
	h.mu.Unlock()
}

func (h *setupHandler) setOnNavigate(fn func(string)) {
	h.mu.Lock()
	h.onNavigate = fn
	h.mu.Unlock()
}

func (h *setupHandler) setUnreachable(targetURL, errMsg string) {
	clean, err := ValidateURL(targetURL)
	if err != nil {
		return
	}
	h.mu.Lock()
	h.unreachableURL = clean
	h.unreachableErr = strings.TrimSpace(errMsg)
	h.unreachableAt = time.Now().Format("15:04:05")
	h.mu.Unlock()
}

func (h *setupHandler) clearUnreachable() {
	h.mu.Lock()
	h.unreachableURL = ""
	h.unreachableErr = ""
	h.unreachableAt = ""
	h.mu.Unlock()
}

func (h *setupHandler) unreachableSnapshot() (targetURL, errMsg, checkedAt string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	targetURL = h.unreachableURL
	if targetURL == "" {
		targetURL = h.initialURL
	}
	if targetURL == "" {
		targetURL = h.cancelURL
	}
	return targetURL, h.unreachableErr, h.unreachableAt
}

var setupPageTmpl = template.Must(template.New("setup").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="lmice-app-setup" content="1">
<title>lmice — Connect Server</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #050403;
    --surface: #0c0a08;
    --surface-2: #17110a;
    --line: #4a3214;
    --line-soft: #33230f;
    --text: #f4e9d8;
    --muted: #a8916f;
    --accent: #ff7a00;
    --ok: #3dff7a;
    --warn: #ffb000;
    --bad: #ff3030;
    --bad-bg: #160505;
    --on-accent: #000000;
    --title-text: #ffffff;
    --cut: 8px;
    --hazard: repeating-linear-gradient(-45deg, #ffb000 0 8px, #050403 8px 16px);
    --readout: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --title: "Times New Roman", "Noto Serif", "DejaVu Serif", Georgia, serif;
    --sans: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }
  *, *::before, *::after { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background-color: var(--bg);
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='56' height='97' viewBox='0 0 56 97'%3E%3Cpath d='M28 0L56 16v32L28 64 0 48V16zM28 64v33' fill='none' stroke='%23ff7a00' stroke-opacity='.055'/%3E%3C/svg%3E");
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    justify-content: space-between;
    padding: 12px 18px 17px;
    background: #000;
    border-bottom: 2px solid var(--accent);
    position: relative;
  }
  header::after {
    content: "";
    position: absolute;
    left: 0; right: 0; bottom: 0;
    height: 5px;
    background: var(--hazard);
    opacity: .88;
  }
  header h1 {
    margin: 0;
    font-family: var(--title);
    font-weight: 900;
    font-size: 22px;
    text-transform: uppercase;
    letter-spacing: -.01em;
    color: var(--title-text);
    line-height: 1;
  }
  header h1 small {
    display: block;
    font: 600 10px/1.4 var(--readout);
    letter-spacing: .22em;
    color: var(--accent);
    text-transform: uppercase;
    margin-top: 3px;
  }
  .back-link {
    display: inline-flex;
    align-items: center;
    padding: 6px 12px;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--text);
    text-decoration: none;
    font-family: var(--readout);
    font-size: 12px;
    letter-spacing: .06em;
    text-transform: uppercase;
  }
  .back-link:hover { border-color: var(--accent); color: var(--accent); background: var(--surface-2); }
  .stage {
    flex: 1 1 auto;
    display: grid;
    place-items: center;
    padding: 28px 18px;
  }
  .panel {
    width: 100%;
    max-width: 560px;
    background: var(--surface);
    border: 1px solid var(--line);
    border-left: 3px solid var(--accent);
    border-radius: 0;
    padding: 24px 26px;
    clip-path: polygon(0 0, calc(100% - 14px) 0, 100% 14px, 100% 100%, 14px 100%, 0 calc(100% - 14px));
  }
  .panel h2 {
    margin: 0 0 6px;
    font-family: var(--title);
    font-weight: 900;
    font-size: 24px;
    letter-spacing: -.01em;
    color: var(--title-text);
  }
  .lead {
    margin: 0 0 18px;
    color: var(--muted);
    font-size: 13.5px;
  }
  .choice {
    background: var(--bg);
    border: 1px solid var(--line-soft);
    border-left: 2px solid var(--line);
    padding: 14px 16px;
    margin-bottom: 14px;
  }
  .choice.primary-choice { border-left-color: var(--accent); }
  .choice-head {
    margin: 0 0 4px;
    font-family: var(--readout);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: .14em;
    text-transform: uppercase;
    color: var(--accent);
  }
  .choice p {
    margin: 0 0 12px;
    color: var(--muted);
    font-size: 13px;
  }
  label {
    display: block;
    font-family: var(--readout);
    font-size: 11px;
    letter-spacing: .1em;
    text-transform: uppercase;
    color: var(--muted);
    margin-bottom: 6px;
  }
  input[type="url"] {
    width: 100%;
    padding: 10px 11px;
    border-radius: 0;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--text);
    font-family: var(--readout);
    font-size: 13px;
  }
  input[type="url"]:focus { outline: none; border-color: var(--accent); }
  .error {
    margin: 12px 0 0;
    padding: 10px 12px;
    border: 1px solid var(--bad);
    border-left: 3px solid var(--bad);
    background: var(--bad-bg);
    color: var(--text);
    font-family: var(--readout);
    font-size: 12.5px;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 12px;
  }
  button {
    padding: 9px 16px;
    border-radius: 0;
    border: 1px solid var(--line);
    font-family: var(--readout);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: .08em;
    text-transform: uppercase;
    cursor: pointer;
    clip-path: polygon(var(--cut) 0, 100% 0, 100% calc(100% - var(--cut)), calc(100% - var(--cut)) 100%, 0 100%, 0 var(--cut));
  }
  .primary { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
  .primary:hover { filter: brightness(1.08); }
  .secondary { background: var(--surface-2); color: var(--text); border-color: var(--line); }
  .secondary:hover { border-color: var(--accent); color: var(--accent); }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .meta {
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid var(--line);
    color: var(--muted);
    font-family: var(--readout);
    font-size: 11.5px;
    line-height: 1.55;
    word-break: break-all;
  }
  .meta::before { content: "▶ "; color: var(--accent); }
  code { font-family: var(--readout); color: var(--text); }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
  }
</style>
</head>
<body>
  <header>
    <h1>lmice<small>MAGI SYSTEM · SERVER TARGET</small></h1>
    {{if .CancelURL}}<a class="back-link" href="{{.CancelURL}}">← Back to current server</a>{{end}}
  </header>
  <div class="stage">
    <main class="panel">
      <h2>Choose your LinuxMice server</h2>
      <p class="lead">Connect to a remote fleet controller or run <code>micedale</code> locally on this PC. You can change this anytime from the sidebar with <strong>Switch server…</strong>.</p>
      <form method="post" action="save">
        <input type="hidden" name="csrf" value="{{.CSRFToken}}">
        <div class="choice primary-choice">
          <div class="choice-head">Remote fleet</div>
          <p>Connect to your VPS or fleet controller URL over HTTPS or your tailnet.</p>
          <label for="url">Remote controller URL</label>
          <input id="url" name="url" type="url" required autofocus placeholder="https://host.example:7347/" value="{{.URLValue}}">
          {{if .ErrorMsg}}<div class="error" role="alert">{{.ErrorMsg}}</div>{{end}}
          <div class="actions">
            <button class="primary" type="submit">Save &amp; Connect</button>
          </div>
        </div>
        <div class="choice">
          <div class="choice-head">This PC (local mode)</div>
          <p>Use the local <code>micedale</code> on this machine{{if .LocalURL}} (<code>{{.LocalURL}}</code>){{end}} — no remote server required.</p>
          <div class="actions">
            <button class="secondary" type="submit" formaction="use-local" formnovalidate>Use this PC (local mode)</button>
          </div>
        </div>
      </form>
      <div class="meta">
        Saved to <code>{{.ConfigPath}}</code>. Overrides: <code>--url URL</code> or <code>LMICE_APP_URL</code>.
      </div>
    </main>
  </div>
</body>
</html>
`))

func newCSRFToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (h *setupHandler) initAuth() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.basePath == "" {
		prefix, err := newCSRFToken()
		if err != nil {
			return err
		}
		h.basePath = "/_setup-" + prefix + "/"
	}
	if h.sessionToken == "" {
		tok, err := newCSRFToken()
		if err != nil {
			return err
		}
		h.sessionToken = tok
	}
	if h.csrfToken == "" {
		tok, err := newCSRFToken()
		if err != nil {
			return err
		}
		h.csrfToken = tok
	}
	return nil
}

func (h *setupHandler) baseURL() string {
	h.mu.Lock()
	host := h.expectedHost
	base := h.basePath
	h.mu.Unlock()
	if base == "" {
		base = "/"
	}
	return "http://" + host + base
}

// mintLaunchURL creates a short-lived single-use launch URL for direct
// in-process navigation by the Wails Go host (never placed into page DOM).
func (h *setupHandler) mintLaunchURL() (string, error) {
	return h.mintLaunchURLFor("")
}

// mintUnreachableLaunchURL creates a short-lived single-use launch URL for
// the authenticated loopback Server unreachable fallback page.
func (h *setupHandler) mintUnreachableLaunchURL() (string, error) {
	return h.mintLaunchURLFor("unreachable")
}

func (h *setupHandler) mintLaunchURLFor(subPath string) (string, error) {
	tok, err := newCSRFToken()
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	h.launchToken = tok
	h.launchExpires = time.Now().Add(15 * time.Second)
	host := h.expectedHost
	base := h.basePath
	h.mu.Unlock()
	if base == "" {
		base = "/"
	}
	return "http://" + host + base + subPath + "?t=" + tok, nil
}

func (h *setupHandler) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(setupCookieName)
	if err != nil || c == nil || c.Value == "" {
		return false
	}
	h.mu.Lock()
	want := h.sessionToken
	h.mu.Unlock()
	return len(want) > 0 && subtle.ConstantTimeCompare([]byte(c.Value), []byte(want)) == 1
}

func (h *setupHandler) consumeLaunchToken(got string) bool {
	if got == "" {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.launchToken == "" || time.Now().After(h.launchExpires) {
		h.launchToken = ""
		return false
	}
	ok := subtle.ConstantTimeCompare([]byte(got), []byte(h.launchToken)) == 1
	if ok {
		h.launchToken = ""
		h.launchExpires = time.Time{}
	}
	return ok
}

func (h *setupHandler) checkPostGuards(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !h.hasValidSession(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	if h.expectedHost != "" {
		origin := r.Header.Get("Origin")
		if origin == "" || origin != "http://"+h.expectedHost {
			http.Error(w, "origin mismatch", http.StatusForbidden)
			return false
		}
	}
	if err := r.ParseForm(); err != nil {
		h.render(w, http.StatusBadRequest, "", "Invalid form submission.")
		return false
	}
	if !h.validCSRF(r.FormValue("csrf")) {
		http.Error(w, "invalid session token", http.StatusForbidden)
		return false
	}
	return true
}

func (h *setupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if h.expectedHost != "" && r.Host != h.expectedHost {
		http.Error(w, "host mismatch", http.StatusForbidden)
		return
	}

	h.mu.Lock()
	base := h.basePath
	sessionTok := h.sessionToken
	onBootstrap := h.onBootstrap
	h.mu.Unlock()
	if base == "" {
		base = "/"
	}
	if !strings.HasPrefix(r.URL.Path, base) {
		http.NotFound(w, r)
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, base)

	switch sub {
	case "":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if tok := r.URL.Query().Get("t"); tok != "" {
			if !h.consumeLaunchToken(tok) {
				http.Error(w, "invalid or expired launch token", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     setupCookieName,
				Value:    sessionTok,
				Path:     base,
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, base, http.StatusSeeOther)
			return
		}
		if !h.hasValidSession(r) {
			if onBootstrap != nil && strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "navigate") {
				if launchURL, err := h.mintLaunchURL(); err == nil {
					go onBootstrap(launchURL)
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("<!doctype html><meta charset=utf-8><body style='background:#050403;color:#a8916f;font-family:monospace;padding:24px'>Opening server setup…</body>"))
					return
				}
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		initialURL, _ := h.snapshot()
		h.render(w, http.StatusOK, initialURL, "")
	case "unreachable":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if tok := r.URL.Query().Get("t"); tok != "" {
			if !h.consumeLaunchToken(tok) {
				http.Error(w, "invalid or expired launch token", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     setupCookieName,
				Value:    sessionTok,
				Path:     base,
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, base+"unreachable", http.StatusSeeOther)
			return
		}
		if !h.hasValidSession(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.renderUnreachable(w, http.StatusOK)
	case "retry":
		if !h.checkPostGuards(w, r) {
			return
		}
		targetURL, _, _ := h.unreachableSnapshot()
		cleanURL, err := ValidateURL(targetURL)
		if err != nil {
			http.Redirect(w, r, base, http.StatusSeeOther)
			return
		}
		probe := h.probeRemote
		if probe == nil {
			probe = func(c context.Context, raw string) error {
				return probeRemoteTarget(c, raw, nil)
			}
		}
		if probeErr := probe(r.Context(), cleanURL); probeErr != nil {
			h.setUnreachable(cleanURL, friendlyProbeError(probeErr))
			http.Redirect(w, r, base+"unreachable", http.StatusSeeOther)
			return
		}
		h.clearUnreachable()
		h.setCurrentURL(cleanURL)
		if h.onURLChange != nil {
			h.onURLChange(cleanURL)
		}
		h.finishNavigate(w, r, cleanURL, "Connecting", "Server is reachable — opening "+cleanURL+"…")
	case "open-operator":
		if !h.checkPostGuards(w, r) {
			return
		}
		h.mu.Lock()
		onOpenOp := h.onOpenOperator
		opURL := h.operatorURL
		h.mu.Unlock()
		if onOpenOp != nil {
			go onOpenOp()
			h.renderTransition(w, "Opening Operator", "Opening local Operator…", "", "")
			return
		}
		if cleanOp, err := ValidateURL(opURL); err == nil {
			http.Redirect(w, r, cleanOp, http.StatusSeeOther)
			return
		}
		http.Error(w, "local operator is unavailable", http.StatusServiceUnavailable)
	case "save":
		if !h.checkPostGuards(w, r) {
			return
		}
		rawURL := strings.TrimSpace(r.FormValue("url"))
		cleanURL, err := ValidateURL(rawURL)
		if err != nil {
			h.render(w, http.StatusBadRequest, rawURL, err.Error())
			return
		}
		cfg, _, err := LoadAppConfig(h.configPath)
		if err != nil {
			cfg = AppConfig{}
		}
		cfg.URL = cleanURL
		if err := SaveAppConfig(h.configPath, cfg); err != nil {
			h.render(w, http.StatusInternalServerError, cleanURL, fmt.Sprintf("Could not save config: %v", err))
			return
		}
		h.clearUnreachable()
		h.setCurrentURL(cleanURL)
		if h.onURLChange != nil {
			h.onURLChange(cleanURL)
		}
		h.finishNavigate(w, r, cleanURL, "Connecting", "Saved server — opening "+cleanURL+"…")
	case "use-local":
		if !h.checkPostGuards(w, r) {
			return
		}
		initialURL, _ := h.snapshot()
		if h.startLocal == nil {
			h.render(w, http.StatusServiceUnavailable, initialURL, "Local micedale is unavailable in this mode. Enter a remote fleet URL.")
			return
		}
		localURL, err := h.startLocal(r.Context())
		if err != nil {
			h.render(w, http.StatusServiceUnavailable, initialURL, fmt.Sprintf("Could not open local micedale: %v", err))
			return
		}
		cfg, _, err := LoadAppConfig(h.configPath)
		if err != nil {
			cfg = AppConfig{}
		}
		cfg.URL = ""
		if err := SaveAppConfig(h.configPath, cfg); err != nil {
			h.render(w, http.StatusInternalServerError, initialURL, fmt.Sprintf("Could not save config: %v", err))
			return
		}
		h.clearUnreachable()
		h.setCurrentURL(localURL)
		if h.onURLChange != nil {
			h.onURLChange(localURL)
		}
		h.finishNavigate(w, r, localURL, "Opening local mode", "Opening local micedale…")
	default:
		http.NotFound(w, r)
	}
}

func (h *setupHandler) validCSRF(got string) bool {
	return len(got) > 0 && subtle.ConstantTimeCompare([]byte(got), []byte(h.csrfToken)) == 1
}

func (h *setupHandler) render(w http.ResponseWriter, status int, urlVal, errMsg string) {
	_, cancelURL := h.snapshot()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = setupPageTmpl.Execute(w, setupViewData{
		CSRFToken:  h.csrfToken,
		ConfigPath: h.configPath,
		LocalURL:   h.localURL,
		URLValue:   urlVal,
		CancelURL:  cancelURL,
		ErrorMsg:   errMsg,
	})
}

func (h *setupHandler) renderUnreachable(w http.ResponseWriter, status int) {
	targetURL, errMsg, checkedAt := h.unreachableSnapshot()
	h.mu.Lock()
	base := h.basePath
	hasOperator := h.onOpenOperator != nil || strings.TrimSpace(h.operatorURL) != ""
	h.mu.Unlock()
	if base == "" {
		base = "/"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = unreachablePageTmpl.Execute(w, unreachableViewData{
		CSRFToken:   h.csrfToken,
		BasePath:    base,
		ConfigPath:  h.configPath,
		TargetURL:   targetURL,
		ErrorMsg:    errMsg,
		CheckedAt:   checkedAt,
		HasOperator: hasOperator,
	})
}

func (h *setupHandler) finishNavigate(w http.ResponseWriter, r *http.Request, destURL, title, message string) {
	h.mu.Lock()
	onNavigate := h.onNavigate
	h.mu.Unlock()
	if onNavigate != nil {
		go onNavigate(destURL)
		h.renderTransition(w, title, message, destURL, "Open server now")
		return
	}
	http.Redirect(w, r, destURL, http.StatusSeeOther)
}

func (h *setupHandler) renderTransition(w http.ResponseWriter, title, message, fallbackURL, fallbackLabel string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = transitionPageTmpl.Execute(w, transitionViewData{
		Title:         title,
		Message:       message,
		FallbackURL:   fallbackURL,
		FallbackLabel: fallbackLabel,
	})
}

func startSetupServer(h *setupHandler) (string, func(), error) {
	if err := h.initAuth(); err != nil {
		return "", nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	h.expectedHost = ln.Addr().String()
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	return h.baseURL(), stop, nil
}
