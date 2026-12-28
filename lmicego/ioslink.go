package main

// lmice ios build NAME --link: the app on the iPhone over Tailscale instead
// of the Mac's cable. Apple's devicectl reaches a phone only on the Mac's
// cable or its Wi-Fi; an install link works over any network the phone has,
// Tailscale included (for a phone not in reach of the Mac's cable or
// Wi-Fi).
//
// On the Mac, in the signed-in session: Xcode archives the app and exports
// it as a development build with an install manifest (export method
// "debugging", the team's own profile, so it runs on the iPhones registered
// with the team). Then lmice's own program there (`lmice ios serve-link`,
// a LaunchAgent) serves exactly that build:
//
//   - on the Mac's loopback only, behind Tailscale Serve's HTTPS on the Mac's
//     tailnet name (a certificate iOS trusts); tailnet only, never Funnel;
//   - at /lmice-ios/TOKEN, a random 128-bit part, so only who has the link
//     can fetch it, and four fixed files: the page, the manifest, the app
//     and its icon (no folder listing, nothing else of the Mac);
//   - until the time given (20 minutes by default, 120 at most) or a minute
//     after the app was downloaded once, whichever comes first; then the
//     Tailscale route is removed and the exported copy deleted.
//
// Tailscale's macOS app cannot serve a folder itself ("Path serving is not
// supported on macOS due to sandbox restrictions"), so it passes requests to
// the loopback server. Every request is logged in NAME.link.log beside the
// code (time, path, answer) for `lmice ios -d MAC` to say what happened.

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/png"
	"io"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// iosLinkLabel is the link server's LaunchAgent: one link at a time, apart
// from the build and install job (iosLabel).
const iosLinkLabel = "com.linuxmice.ios.link"

const (
	iosLinkMinutes    = 20
	iosLinkMaxMinutes = 120
	// iosLinkGrace is how long a link stays after the app was downloaded
	// once (iOS may ask for the manifest again while it installs).
	iosLinkGrace = time.Minute
)

var iosTokenPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// iosIcon is a small PNG for the manifest's two images (iOS shows it while
// it installs), made with Go's own encoder.
var iosIcon = func() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 57, 57))
	for x := 0; x < 57; x++ {
		for y := 0; y < 57; y++ {
			img.Set(x, y, color.RGBA{0x2f, 0x6f, 0x4f, 0xff})
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}()

// iosLinkToken is the random part of a link's address.
var iosLinkToken = func() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// iosTailnetScript reads the Mac's Tailscale: its CLI, its status (its
// tailnet name and the names it has certificates for), and whether its lmice
// can serve a link.
const iosTailnetScript = `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
T=/Applications/Tailscale.app/Contents/MacOS/Tailscale
[ -x "$T" ] || T=$(command -v tailscale) || { echo "error=notailscale"; exit 0; }
"$HOME/.local/bin/lmice" ios serve-link --probe 2>/dev/null | grep -q '^serve-link=yes' || echo "error=oldlmice"
echo "status=$("$T" status --json 2>/dev/null | tr -d '\n')"
exit 0
`

// iosTailnetName is the Mac's tailnet name with an HTTPS certificate, from
// tailscale status --json.
func iosTailnetName(device, output string) (string, error) {
	v := lineValues(output)
	switch v["error"] {
	case "notmac":
		return "", cli.UsageError(device + " is not a Mac")
	case "notailscale":
		return "", fmt.Errorf("%s has no Tailscale command (an install link goes over Tailscale)", device)
	case "oldlmice":
		return "", fmt.Errorf("%s's lmice cannot serve an install link yet: lmice tools roll lmice -d %s -y", device, device)
	}
	var st struct {
		Self struct {
			DNSName string `json:"DNSName"`
		} `json:"Self"`
		CertDomains []string `json:"CertDomains"`
	}
	if err := json.Unmarshal([]byte(v["status"]), &st); err != nil {
		return "", fmt.Errorf("%s: tailscale status --json could not be read: %v", device, err)
	}
	name := strings.TrimSuffix(st.Self.DNSName, ".")
	for _, d := range st.CertDomains {
		if d == name && name != "" {
			return name, nil
		}
	}
	return "", fmt.Errorf("%s has no Tailscale HTTPS certificate for %q: turn on HTTPS in Tailscale's admin console (DNS, HTTPS Certificates), which iOS needs for an install link", device, cmp.Or(name, "its name"))
}

// iosLinkBody is the job: Xcode archives the app for an iPhone and exports
// it as a development build with an install manifest whose addresses are
// base/app.ipa and base/icon.png, into NAME.link/export.
func iosLinkBody(name, project, scheme, team, commit, bundleID, base string) string {
	kind := "-project"
	if strings.HasSuffix(project, ".xcworkspace") {
		kind = "-workspace"
	}
	bundle := ""
	if bundleID != "" {
		bundle = " PRODUCT_BUNDLE_IDENTIFIER=" + shellQuote(bundleID)
	}
	return `set -u
root="` + iosRoot + `"; n=` + shellQuote(name) + `; src="$root/$n"; dd="$root/$n.derived"; l="$root/$n.link"; r="$root/.job/result"
cd "$src" || { echo "result=failed" > "$r"; exit 1; }
rm -rf "$l"; mkdir -p "$l" || { echo "result=failed" > "$r"; exit 1; }
s=$(date +%s)
` + iosMemWatch + `
memwatch "$root/.job/mem" & w=$!
xcodebuild ` + kind + ` ` + shellQuote(project) + ` -scheme ` + shellQuote(scheme) + ` -configuration Debug -destination 'generic/platform=iOS' -archivePath "$l/app.xcarchive" -derivedDataPath "$dd" -allowProvisioningUpdates DEVELOPMENT_TEAM=` + team + ` CODE_SIGN_STYLE=Automatic` + bundle + ` archive </dev/null
x=$?
y=1
if [ "$x" = 0 ]; then
  cat > "$l/options.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>method</key><string>debugging</string>
<key>teamID</key><string>` + team + `</string>
<key>signingStyle</key><string>automatic</string>
<key>manifest</key><dict>
<key>appURL</key><string>` + base + `/app.ipa</string>
<key>displayImageURL</key><string>` + base + `/icon.png</string>
<key>fullSizeImageURL</key><string>` + base + `/icon.png</string>
</dict>
</dict></plist>
PLIST
  xcodebuild -exportArchive -archivePath "$l/app.xcarchive" -exportOptionsPlist "$l/options.plist" -exportPath "$l/export" -allowProvisioningUpdates </dev/null
  y=$?
fi
kill "$w" 2>/dev/null; wait "$w" 2>/dev/null
lo=; sw=; read -r lo sw < "$root/.job/mem" 2>/dev/null || true
ipa=$(ls "$l"/export/*.ipa 2>/dev/null | head -1)
res=failed; [ "$x" = 0 ] && [ "$y" = 0 ] && [ -n "$ipa" ] && [ -f "$l/export/manifest.plist" ] && res=ok
{
  echo "result=$res"; echo "exit=$x"; echo "export=$y"; echo "commit=` + commit + `"; echo "built=$(date +%Y-%m-%dT%H:%M:%S%z)"; echo "team=` + team + `"
  echo "seconds=$(( $(date +%s) - s ))"; echo "free_low=$lo%"; echo "swap_mb=$sw"
  if [ "$res" = ok ]; then
    echo "bundle_id=$(/usr/bin/plutil -extract items.0.metadata.bundle-identifier raw -o - "$l/export/manifest.plist" 2>/dev/null)"
    a=$(ls -d "$l"/app.xcarchive/Products/Applications/*.app 2>/dev/null | head -1)
    echo "expires=$(security cms -D -i "$a/embedded.mobileprovision" 2>/dev/null | plutil -extract ExpirationDate raw -o - - 2>/dev/null)"
    echo "ipa_bytes=$(stat -f %z "$ipa")"
  fi
} > "$r"
rm -rf "$l/app.xcarchive"
exit 0
`
}

// iosLinkStartScript starts the link server on the Mac as a LaunchAgent (an
// older link ends first) and waits until it says it serves, or why not. The
// job's program is /bin/sh with lmice its child: run as a launchd job's own
// program, lmice's calls to Tailscale's CLI got "The Tailscale GUI failed to
// start" (Tailscale.CLIError error 3; measured on a Mac), the
// same calls under /bin/sh work, as they do over SSH.
func iosLinkStartScript(name, token string, minutes int) string {
	return `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
u=$(id -u); root="` + iosRoot + `"; d="$root/.link"; label=` + iosLinkLabel + `
launchctl print "gui/$u" >/dev/null 2>&1 || { echo "error=nobody"; exit 0; }
mkdir -p "$d" || { echo "error=cannot write $d"; exit 0; }
if launchctl print "gui/$u/$label" >/dev/null 2>&1; then launchctl bootout "gui/$u/$label" 2>/dev/null; sleep 2; fi
rm -f "$d/ready" "$d/failed"
lm="$HOME/.local/bin/lmice"
cat > "$d/link.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>"\$0" "\$@"</string><string>$lm</string><string>ios</string><string>serve-link</string><string>` + name + `</string><string>--token</string><string>` + token + `</string><string>--minutes</string><string>` + strconv.Itoa(minutes) + `</string></array>
<key>StandardOutPath</key><string>$d/out.log</string>
<key>StandardErrorPath</key><string>$d/out.log</string>
<key>RunAtLoad</key><true/>
</dict></plist>
PLIST
launchctl bootstrap "gui/$u" "$d/link.plist" 2>/dev/null || { echo "error=launchctl bootstrap failed"; exit 0; }
i=0
while [ ! -f "$d/ready" ] && [ ! -f "$d/failed" ] && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
if [ -f "$d/ready" ]; then echo "ready=$(cat "$d/ready")"
elif [ -f "$d/failed" ]; then echo "error=$(head -1 "$d/failed")"
else echo "error=the link server did not start: $(tail -n 2 "$d/out.log" 2>/dev/null | tr '\n' ' ')"; fi
exit 0
`
}

// iosTailscale is the Tailscale CLI on this Mac.
func iosTailscale() string {
	if p := "/Applications/Tailscale.app/Contents/MacOS/Tailscale"; iosExists(p) {
		return p
	}
	if p, err := exec.LookPath("tailscale"); err == nil {
		return p
	}
	return ""
}

// iosLinkPage is the page the phone opens: one button, the manifest's
// address in Apple's itms-services link.
func iosLinkPage(name, base string, until time.Time) string {
	install := "itms-services://?action=download-manifest&url=" + url.QueryEscape(base+"/manifest.plist")
	return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Install ` + html.EscapeString(name) + `</title></head>
<body style="font-family:-apple-system,sans-serif;padding:24px;max-width:34rem">
<h1>` + html.EscapeString(name) + `</h1>
<p>A development build from your Mac, signed with your own team. Tap to install it on this iPhone (Tailscale on):</p>
<p><a style="font-size:22px" href="` + html.EscapeString(install) + `">Install ` + html.EscapeString(name) + `</a></p>
<p style="color:#666">This link closes at ` + until.Format("15:04") + `, or a minute after the app was downloaded. A first install may ask you to trust the developer: Settings, General, VPN &amp; Device Management.</p>
</body></html>
`
}

// iosLinkHandler serves the four files of a link and calls done once the
// app was sent whole (a GET without a range, every byte).
func iosLinkHandler(export, name, base string, until time.Time, logf func(r *http.Request, code int), done func()) http.Handler {
	page := iosLinkPage(name, base, until)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			logf(r, http.StatusMethodNotAllowed)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/", "/index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			logf(r, http.StatusOK)
			io.WriteString(w, page)
		case "/manifest.plist":
			w.Header().Set("Content-Type", "text/xml")
			logf(r, http.StatusOK)
			http.ServeFile(w, r, filepath.Join(export, "manifest.plist"))
		case "/icon.png":
			w.Header().Set("Content-Type", "image/png")
			logf(r, http.StatusOK)
			w.Write(iosIcon)
		case "/app.ipa":
			ipas, _ := filepath.Glob(filepath.Join(export, "*.ipa"))
			if len(ipas) != 1 {
				logf(r, http.StatusNotFound)
				http.NotFound(w, r)
				return
			}
			f, err := os.Open(ipas[0])
			if err != nil {
				logf(r, http.StatusNotFound)
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil {
				logf(r, http.StatusInternalServerError)
				http.Error(w, "cannot read the app", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			logf(r, http.StatusOK)
			counted := &iosCountingWriter{ResponseWriter: w}
			http.ServeContent(counted, r, "app.ipa", st.ModTime(), f)
			if r.Method == http.MethodGet && r.Header.Get("Range") == "" && counted.n == st.Size() {
				done()
			}
		default:
			logf(r, http.StatusNotFound)
			http.NotFound(w, r)
		}
	})
}

type iosCountingWriter struct {
	http.ResponseWriter
	n int64
}

func (c *iosCountingWriter) Write(b []byte) (int, error) {
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	return n, err
}

// iosServeLink is `lmice ios serve-link NAME --token T --minutes N`, which
// the LaunchAgent runs on the Mac (lmice ios build --link starts it there).
func iosServeLink(rest []string, out io.Writer) error {
	if len(rest) == 1 && rest[0] == "--probe" {
		fmt.Fprintln(out, "serve-link=yes")
		return nil
	}
	if !platform.NativeMac {
		return cli.UsageError("lmice ios serve-link runs on the Mac itself; lmice ios build NAME -d MAC --link starts it there")
	}
	name, flags, err := iosFlags("serve-link", rest, map[string]bool{"token": true, "minutes": true})
	if err != nil {
		return err
	}
	token := flags["token"]
	minutes, err := strconv.Atoi(flags["minutes"])
	if !iosTokenPattern.MatchString(token) || err != nil || minutes < 1 || minutes > iosLinkMaxMinutes {
		return cli.UsageError("lmice ios serve-link NAME --token HEX32 --minutes 1-120")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	root := filepath.Join(home, "Developer", "lmice-ios")
	state := filepath.Join(root, ".link")
	link := filepath.Join(root, name+".link")
	export := filepath.Join(link, "export")
	fail := func(err error) error {
		os.MkdirAll(state, 0o700)
		os.WriteFile(filepath.Join(state, "failed"), []byte(err.Error()+"\n"), 0o600)
		return err
	}
	if !iosExists(filepath.Join(export, "manifest.plist")) {
		return fail(fmt.Errorf("no exported build of %s to serve (%s)", name, export))
	}
	ts := iosTailscale()
	if ts == "" {
		return fail(errors.New("no Tailscale command on this Mac"))
	}
	var st struct {
		Self struct {
			DNSName string `json:"DNSName"`
		} `json:"Self"`
	}
	var stderr bytes.Buffer
	status := exec.Command(ts, "status", "--json")
	status.Stderr = &stderr
	raw, err := status.Output()
	if json.Unmarshal(raw, &st) != nil || st.Self.DNSName == "" {
		said := strings.TrimSpace(stderr.String() + " " + string(raw))
		if len(said) > 300 {
			said = said[:300]
		}
		return fail(fmt.Errorf("tailscale status --json named no name for this Mac (%v: %s)", err, cmp.Or(said, "nothing")))
	}
	mount := "/lmice-ios/" + token
	base := "https://" + strings.TrimSuffix(st.Self.DNSName, ".") + mount
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(err)
	}
	until := time.Now().Add(time.Duration(minutes) * time.Minute)
	logFile, _ := os.OpenFile(filepath.Join(root, name+".link.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	var logMu sync.Mutex
	logf := func(format string, args ...any) {
		if logFile == nil {
			return
		}
		logMu.Lock()
		defer logMu.Unlock()
		fmt.Fprintf(logFile, "%s %s\n", time.Now().Format(time.RFC3339), fmt.Sprintf(format, args...))
	}
	closed := false
	cleanup := func(why string) {
		if closed {
			return
		}
		closed = true
		exec.Command(ts, "serve", "--https=443", "--set-path", mount, "off").Run()
		os.RemoveAll(link)
		os.Remove(filepath.Join(state, "open"))
		os.Remove(filepath.Join(state, "ready"))
		logf("closed: %s; the route is off and the exported copy removed", why)
	}
	if said, err := exec.Command(ts, "serve", "--bg", "--https=443", "--set-path", mount, "http://"+ln.Addr().String()).CombinedOutput(); err != nil {
		ln.Close()
		cleanup("Tailscale Serve refused")
		return fail(fmt.Errorf("tailscale serve: %s", cmp.Or(strings.TrimSpace(string(said)), err.Error())))
	}
	logf("open for %s until %s at %s/ (tailnet only)", name, until.Format("15:04"), "https://"+strings.TrimSuffix(st.Self.DNSName, ".")+"/lmice-ios/[token]")
	stop := make(chan string, 4)
	var once sync.Once
	handler := iosLinkHandler(export, name, base, until, func(r *http.Request, code int) {
		logf("%s %s %d", r.Method, r.URL.Path, code)
	}, func() {
		once.Do(func() {
			logf("the app was downloaded whole; closing in %s", iosLinkGrace)
			time.AfterFunc(iosLinkGrace, func() { stop <- "the app was downloaded" })
		})
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			stop <- "the server stopped: " + err.Error()
		}
	}()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	go func() { s := <-signals; stop <- "stopped (" + s.String() + ")" }()
	timer := time.AfterFunc(time.Until(until), func() { stop <- "its time was up" })
	os.MkdirAll(state, 0o700)
	os.WriteFile(filepath.Join(state, "open"), []byte(name+"|"+until.Format(time.RFC3339)+"\n"), 0o600)
	os.WriteFile(filepath.Join(state, "ready"), []byte(base+"/|"+until.Format(time.RFC3339)+"\n"), 0o600)
	why := <-stop
	timer.Stop()
	server.Close()
	cleanup(why)
	return nil
}

// iosLinkReady reads the start script's ready=URL|UNTIL.
func iosLinkReady(device, output string) (string, time.Time, error) {
	v := lineValues(output)
	if e := v["error"]; e != "" {
		if e == "nobody" {
			return "", time.Time{}, errors.New(device + ": nobody is signed in on the Mac's screen, so the link server cannot start in that session: sign in there")
		}
		return "", time.Time{}, fmt.Errorf("%s: the install link did not open: %s", device, e)
	}
	link, at, _ := strings.Cut(v["ready"], "|")
	until, err := time.Parse(time.RFC3339, at)
	if !strings.HasPrefix(link, "https://") || err != nil {
		return "", time.Time{}, fmt.Errorf("%s: the link server said %q", device, strings.TrimSpace(output))
	}
	return link, until, nil
}

// iosLinkBuild is build --link after the checkout: the archive and export
// job, then the link server, then the link said (never pushed to a phone:
// an install link is no danger; open it there from this output or the GUI).
func iosLinkBuild(opts cli.Options, out io.Writer, m Machine, this string, s iosStatus, name, project, scheme string, team iosTeam, commit string, flags map[string]string, host, token string, minutes int, prep map[string]string) error {
	base := "https://" + host + "/lmice-ios/" + token
	built, err := iosRun(m, this, iosJobScript(iosLinkBody(name, project, scheme, team.ID, commit, flags["bundle-id"], base), 60*time.Minute), 62*time.Minute)
	if err != nil {
		return err
	}
	b := lineValues(built)
	if e := iosJobError(s.Device, b["error"]); e != nil {
		return e
	}
	if b["result"] != "ok" {
		return fmt.Errorf("%s: the archive or its export failed (xcodebuild exit %s, export %s; the whole log: %s there). It says:\n%s", s.Device, cmp.Or(b["exit"], "?"), cmp.Or(b["export"], "?"), b["log"], iosLines(built, "says="))
	}
	started, err := iosRun(m, this, iosLinkStartScript(name, token, minutes), 90*time.Second)
	if err != nil {
		return err
	}
	link, until, err := iosLinkReady(s.Device, started)
	if err != nil {
		return err
	}
	result := map[string]any{"device": s.Device, "app": name, "commit": commit, "project": project, "scheme": scheme, "team": team.ID, "free_team": team.Free, "bundle_id": b["bundle_id"], "runs_until": b["expires"], "seconds": b["seconds"], "memory_free_lowest": b["free_low"], "swap_mb_most": b["swap_mb"], "prepare_memory_free_lowest": prep["prepare_free_low"], "prepare_swap_mb_most": prep["prepare_swap_mb"], "link": link, "link_open_until": until.Format(time.RFC3339)}
	if opts.JSON {
		return cli.WriteJSON(out, result)
	}
	memory := iosMemory(prep, b)
	if memory != "" {
		memory = "\n  " + memory
	}
	fmt.Fprintf(out, "%s: built %s (%s, team %s) in %s s for an install link; it runs until %s on the iPhone%s\n  open on the iPhone, Tailscale on: %s\n  tailnet only, until %s or a minute after the download; then the address closes and the exported copy is removed\n", s.Device, name, b["bundle_id"], team.ID, b["seconds"], cmp.Or(b["expires"], "?"), memory, link, until.Local().Format("15:04"))
	return nil
}

func iosExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
