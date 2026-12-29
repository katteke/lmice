package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	startupProbeTimeout = 1800 * time.Millisecond

	wsaENetUnreach  syscall.Errno = 10051
	wsaETimedOut    syscall.Errno = 10060
	wsaEConnRefused syscall.Errno = 10061
	wsaEHostUnreach syscall.Errno = 10065
)

func hasErrno(err error, posix, win syscall.Errno) bool {
	if errors.Is(err, posix) {
		return true
	}
	if runtime.GOOS == "windows" {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == win {
			return true
		}
	}
	return false
}

type probeStatusError struct {
	StatusCode int
}

func (e *probeStatusError) Error() string {
	return fmt.Sprintf("HTTP %d (%s)", e.StatusCode, http.StatusText(e.StatusCode))
}

// shouldProbeStartup reports whether lmice-app should verify remote
// reachability before loading the primary URL in the webview.
func shouldProbeStartup(target TargetResult, flagTab string) bool {
	if target.NeedsSetup || target.NeedsLocal {
		return false
	}
	if tab := strings.TrimSpace(flagTab); tab != "" && !strings.EqualFold(tab, primaryTabID) {
		return false
	}
	raw := strings.TrimSpace(target.URL)
	if raw == "" || isLoopbackURL(raw) {
		return false
	}
	return true
}

// probeRemoteTarget performs a fast reachability check against a remote
// controller URL. It checks GET <origin>/healthz first and falls back to
// HEAD <rawURL> on 404/405 (for reverse proxies mounted under a subpath).
// Redirects are never followed and TLS verification is always respected.
func probeRemoteTarget(ctx context.Context, rawURL string, client *http.Client) error {
	cleanURL, err := ValidateURL(rawURL)
	if err != nil {
		return err
	}
	u, err := url.Parse(cleanURL)
	if err != nil {
		return err
	}

	probeCtx, cancel := context.WithTimeout(ctx, startupProbeTimeout)
	defer cancel()

	httpClient := &http.Client{
		Timeout: startupProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if client != nil {
		cp := *client
		if cp.Timeout <= 0 || cp.Timeout > startupProbeTimeout {
			cp.Timeout = startupProbeTimeout
		}
		cp.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		httpClient = &cp
	}

	doProbe := func(method, target string) (int, error) {
		req, reqErr := http.NewRequestWithContext(probeCtx, method, target, nil)
		if reqErr != nil {
			return 0, reqErr
		}
		resp, doErr := httpClient.Do(req)
		if doErr != nil {
			return 0, doErr
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}

	healthURL := u.Scheme + "://" + u.Host + "/healthz"
	code, err := doProbe(http.MethodGet, healthURL)
	if err != nil {
		return err
	}
	if isGatewayUnavailable(code) {
		return &probeStatusError{StatusCode: code}
	}
	if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
		headCode, headErr := doProbe(http.MethodHead, cleanURL)
		if headErr != nil {
			return headErr
		}
		if isGatewayUnavailable(headCode) {
			return &probeStatusError{StatusCode: headCode}
		}
	}
	return nil
}

func isGatewayUnavailable(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

// friendlyProbeError translates transport and gateway probe errors into a
// concise, plain-language explanation with practical recovery hints.
func friendlyProbeError(err error) string {
	if err == nil {
		return ""
	}
	var statusErr *probeStatusError
	if errors.As(err, &statusErr) {
		switch statusErr.StatusCode {
		case http.StatusBadGateway:
			return "Server returned HTTP 502 (Bad Gateway) — the remote micedale service may be restarting."
		case http.StatusServiceUnavailable:
			return "Server returned HTTP 503 (Service Unavailable) — the remote service may still be starting."
		case http.StatusGatewayTimeout:
			return "Server returned HTTP 504 (Gateway Timeout) — the remote host did not answer in time."
		default:
			return fmt.Sprintf("Server returned HTTP %d — the remote service is unavailable.", statusErr.StatusCode)
		}
	}

	if errors.Is(err, context.DeadlineExceeded) || hasErrno(err, syscall.ETIMEDOUT, wsaETimedOut) {
		return "Connection timed out — check your VPN / tailnet connection or whether the remote server is online."
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "Connection timed out — check your VPN / tailnet connection or whether the remote server is online."
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "Could not resolve hostname — check your DNS, internet, or VPN / tailnet connection."
	}

	var (
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		recErr      tls.RecordHeaderError
	)
	lower := strings.ToLower(err.Error())
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) || errors.As(err, &recErr) ||
		strings.Contains(lower, "tls:") || strings.Contains(lower, "x509:") {
		return "TLS handshake failed — check the server certificate and HTTPS URL."
	}

	if hasErrno(err, syscall.ECONNREFUSED, wsaEConnRefused) ||
		strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "actively refused") {
		return "Connection refused — the remote micedale service may be stopped or restarting."
	}
	if hasErrno(err, syscall.ENETUNREACH, wsaENetUnreach) ||
		hasErrno(err, syscall.EHOSTUNREACH, wsaEHostUnreach) ||
		strings.Contains(lower, "no route to host") ||
		strings.Contains(lower, "network is unreachable") ||
		strings.Contains(lower, "host is unreachable") ||
		strings.Contains(lower, "unreachable network") ||
		strings.Contains(lower, "unreachable host") {
		return "Network unreachable — check your VPN / tailnet or internet connection."
	}

	msg := strings.TrimSpace(err.Error())
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		msg = strings.TrimSpace(urlErr.Err.Error())
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 220 {
		msg = msg[:217] + "..."
	}
	if msg == "" {
		return "Could not connect to the remote server."
	}
	return msg
}

type startupProbeOptions struct {
	Target      TargetResult
	FlagTab     string
	InitialOpen string
	Probe       func(ctx context.Context, rawURL string) error
	Setup       *setupHandler
}

// resolveStartupOpenURL returns the initial URL to load in the desktop window.
// Reachable remote targets open directly; unreachable remote targets fall back
// to the authenticated loopback Server unreachable page.
func resolveStartupOpenURL(ctx context.Context, opts startupProbeOptions) (openURL string, fallback bool) {
	if !shouldProbeStartup(opts.Target, opts.FlagTab) || opts.Setup == nil {
		return opts.InitialOpen, false
	}
	probe := opts.Probe
	if probe == nil {
		probe = func(c context.Context, raw string) error {
			return probeRemoteTarget(c, raw, nil)
		}
	}
	if err := probe(ctx, opts.Target.URL); err != nil {
		friendly := friendlyProbeError(err)
		log.Printf("lmice-app: remote %s unreachable (%s); showing retry page", opts.Target.URL, friendly)
		opts.Setup.setUnreachable(opts.Target.URL, friendly)
		if launchURL, launchErr := opts.Setup.mintUnreachableLaunchURL(); launchErr == nil {
			return launchURL, true
		}
		return opts.Setup.baseURL() + "unreachable", true
	}
	opts.Setup.clearUnreachable()
	return opts.InitialOpen, false
}

type unreachableViewData struct {
	CSRFToken   string
	BasePath    string
	ConfigPath  string
	TargetURL   string
	ErrorMsg    string
	CheckedAt   string
	HasOperator bool
}

type transitionViewData struct {
	Title         string
	Message       string
	FallbackURL   string
	FallbackLabel string
}

var unreachablePageTmpl = template.Must(template.New("unreachable").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="lmice-app-setup" content="1">
<title>lmice — Server Unreachable</title>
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
  .status-pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 10px;
    border: 1px solid var(--bad);
    background: var(--bad-bg);
    color: var(--text);
    font-family: var(--readout);
    font-size: 11px;
    font-weight: 700;
    letter-spacing: .12em;
    text-transform: uppercase;
  }
  .status-dot {
    width: 7px;
    height: 7px;
    background: var(--bad);
  }
  .stage {
    flex: 1 1 auto;
    display: grid;
    place-items: center;
    padding: 28px 18px;
  }
  .panel {
    width: 100%;
    max-width: 580px;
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
  .target-box {
    background: var(--bg);
    border: 1px solid var(--line-soft);
    border-left: 2px solid var(--accent);
    padding: 14px 16px;
    margin-bottom: 16px;
  }
  .target-label {
    margin: 0 0 4px;
    font-family: var(--readout);
    font-size: 11px;
    font-weight: 700;
    letter-spacing: .14em;
    text-transform: uppercase;
    color: var(--accent);
  }
  .target-url {
    margin: 0;
    font-family: var(--readout);
    font-size: 13.5px;
    color: var(--title-text);
    word-break: break-all;
  }
  .error {
    margin: 12px 0 0;
    padding: 10px 12px;
    border: 1px solid var(--bad);
    border-left: 3px solid var(--bad);
    background: var(--bad-bg);
    color: var(--text);
    font-family: var(--readout);
    font-size: 12.5px;
    word-break: break-word;
  }
  .checked {
    margin: 8px 0 0;
    color: var(--muted);
    font-family: var(--readout);
    font-size: 11px;
    letter-spacing: .06em;
    text-transform: uppercase;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 16px;
  }
  button, .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 9px 16px;
    border-radius: 0;
    border: 1px solid var(--line);
    font-family: var(--readout);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: .08em;
    text-transform: uppercase;
    text-decoration: none;
    cursor: pointer;
    clip-path: polygon(var(--cut) 0, 100% 0, 100% calc(100% - var(--cut)), calc(100% - var(--cut)) 100%, 0 100%, 0 var(--cut));
  }
  .primary { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
  .primary:hover { filter: brightness(1.08); }
  .secondary { background: var(--surface-2); color: var(--text); border-color: var(--line); }
  .secondary:hover { border-color: var(--accent); color: var(--accent); }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .local-note {
    margin-top: 16px;
    padding: 12px 14px;
    background: var(--bg);
    border: 1px solid var(--line-soft);
    border-left: 2px solid var(--line);
    color: var(--muted);
    font-size: 12.5px;
  }
  .local-note strong { color: var(--text); }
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
    <h1>lmice<small>MAGI SYSTEM · CONNECTION STATUS</small></h1>
    <span class="status-pill"><span class="status-dot" aria-hidden="true"></span>Server unreachable</span>
  </header>
  <div class="stage">
    <main class="panel">
      <h2>Server unreachable</h2>
      <p class="lead">Could not reach your remote LinuxMice controller. Your VPN or tailnet may be disconnected, or the remote server may be restarting.</p>
      <div class="target-box">
        <div class="target-label">Target server</div>
        <p class="target-url"><code>{{.TargetURL}}</code></p>
        {{if .ErrorMsg}}<div class="error" role="alert">{{.ErrorMsg}}</div>{{end}}
        {{if .CheckedAt}}<p class="checked">Last checked {{.CheckedAt}}</p>{{end}}
      </div>
      <form method="post" action="retry">
        <input type="hidden" name="csrf" value="{{.CSRFToken}}">
        <div class="actions">
          <button class="primary" type="submit" autofocus>Retry now</button>
          {{if .HasOperator}}<button class="secondary" type="submit" formaction="open-operator">Open Operator (local)</button>{{end}}
          <a class="btn secondary" href="{{.BasePath}}">Switch server…</a>
        </div>
      </form>
      <div class="local-note">
        <strong>Local Operator</strong> (Local Vault, Remote Sudo, Sign &amp; Publish) runs on this PC and stays available even while the remote server is offline.
      </div>
      <div class="meta">
        Saved in <code>{{.ConfigPath}}</code>. Use <strong>Switch server…</strong> to switch to local mode or another server URL.
      </div>
    </main>
  </div>
</body>
</html>
`))

var transitionPageTmpl = template.Must(template.New("transition").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="lmice-app-setup" content="1">
<title>lmice — {{.Title}}</title>
<style>
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    background: #050403;
    color: #f4e9d8;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    padding: 24px;
  }
  .box {
    max-width: 520px;
    background: #0c0a08;
    border: 1px solid #4a3214;
    border-left: 3px solid #ff7a00;
    padding: 18px 20px;
  }
  p { margin: 0 0 12px; color: #a8916f; font-size: 13px; }
  a { color: #ff7a00; font-size: 12px; text-transform: uppercase; letter-spacing: .08em; }
</style>
</head>
<body>
  <div class="box">
    <p>{{.Message}}</p>
    {{if .FallbackURL}}<a href="{{.FallbackURL}}">{{.FallbackLabel}}</a>{{end}}
  </div>
</body>
</html>
`))
