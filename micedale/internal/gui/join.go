package gui

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A new machine joins with one line and a click (lmicego/joincode.go makes the code):
//
//	GET  /install/join/CODE.sh, CODE.ps1   the install site's install.sh or
//	                                       install.ps1 with the code written in
//	POST /install/join                     {"code", "os", "user"}: the
//	                                       machine's ask, answered with the
//	                                       fleet's public key and the name it
//	                                       asked under
//
// Both answer without signing in, as the install site does: the code is the
// credential, and it lets nothing in. The ask is taken only with a code
// that exists, has not expired and was not used (compared in constant
// time), a plain system and user, from an address of the fleet's network (as
// /install/reach takes a key). Its name is the one its network gives that
// address (fleetMachine: tailscale whois, or the fleet's WireGuard hub),
// never one the request names, so a machine asks only as itself;
// it must be a plain name and no fleet device's already (lmice fleet asked
// says which are: a join line never takes over a fleet device, which lmice
// fleet join would rewrite). Then the code file is gone (one use) and the
// ask waits in join-requests/NAME.json until a person lets it in (lmice
// fleet asked let-in NAME, the Devices page's Let it in). A refusal says
// nothing of which part failed, except a name that is a fleet device's,
// said to the machine that holds a good code; every caller address gets 10
// tries a minute at both routes. The code is never logged or echoed.

var (
	joinScriptRoute = regexp.MustCompile(`^/install/join/([A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4})\.(sh|ps1)$`)
	joinCodeFormat  = regexp.MustCompile(`^[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}$`)
	// A Linux or macOS account; a Windows one may also have capitals and dots.
	joinUser        = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	joinWindowsUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
)

// The line in each install script the code is written into (the scripts
// read LMICE_JOIN otherwise): served as LMICE_JOIN='CODE' and $join = 'CODE'.
var joinMarkers = map[string][2]string{
	"sh":  {"LMICE_JOIN=${LMICE_JOIN:-}", "LMICE_JOIN='%s'"},
	"ps1": {`$join = "$env:LMICE_JOIN"`, "$join = '%s'"},
}

const joinPerMinute = 10

// joinRefused is the one answer to an ask not taken.
var joinRefused = errors.New("not taken: make a new line on the GUI's Devices page and run it on the new machine itself, on the fleet's network (signed in to the tailnet, or its WireGuard tunnel up)")

// joinState is ~/.local/state/linuxmice/PART (XDG_STATE_HOME when set),
// where lmice fleet code and lmice fleet asked read and write.
func joinState(part string) string {
	state := strings.TrimSpace(os.Getenv("XDG_STATE_HOME"))
	if !filepath.IsAbs(state) {
		state = filepath.Join(homeDir(), ".local", "state")
	}
	return filepath.Join(state, "linuxmice", part)
}

// joinLimiter counts each caller address's tries in the last minute.
type joinLimiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
}

var joinLimit = &joinLimiter{seen: map[string][]time.Time{}}

func (l *joinLimiter) allow(ip net.IP, now time.Time) bool {
	key := "unknown"
	if ip != nil {
		key = ip.String()
	}
	cut := now.Add(-time.Minute)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.seen) > 1024 {
		for k, times := range l.seen {
			if len(times) == 0 || !times[len(times)-1].After(cut) {
				delete(l.seen, k)
			}
		}
		if len(l.seen) > 1024 {
			return false
		}
	}
	kept := l.seen[key][:0]
	for _, t := range l.seen[key] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= joinPerMinute {
		l.seen[key] = kept
		return false
	}
	l.seen[key] = append(kept, now)
	return true
}

// findJoinCode is the file of a code that exists and has not expired. Every
// code file is read and compared in constant time, so how long it takes
// says nothing about how close a guess was.
func findJoinCode(code string, now time.Time) (string, bool) {
	dir := joinState("join-codes")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	found := ""
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(raw) > 4096 {
			continue
		}
		var c struct {
			Code    string `json:"code"`
			Expires string `json:"expires"`
		}
		if json.Unmarshal(raw, &c) != nil {
			continue
		}
		same := subtle.ConstantTimeCompare([]byte(c.Code), []byte(code)) == 1
		expires, err := time.Parse(time.RFC3339, c.Expires)
		if same && err == nil && now.Before(expires) && name == c.Code+".json" {
			found = filepath.Join(dir, name)
		}
	}
	return found, found != ""
}

// joinFleetNames are the fleet's device names, as lmice fleet asked lists
// them (its fleet list and the fleet file); an error when lmice cannot say,
// and then no ask is taken. A variable: a test never runs lmice.
var joinFleetNames = func(ctx context.Context) ([]string, error) {
	out, errOut, err := runLmice(ctx, []string{"fleet", "asked", "--format", "json"}, nil, false, 30*time.Second)
	var v struct {
		Schema       string    `json:"schema_version"`
		Devices      *[]string `json:"devices"`
		DevicesError string    `json:"devices_error"`
	}
	switch {
	case json.Unmarshal(bytes.TrimSpace(out), &v) != nil || v.Schema != "linuxmice.fleet.asked.v1":
		return nil, fmt.Errorf("lmice fleet asked: %v", lmiceError(errOut, err))
	case v.Devices == nil:
		return nil, errors.New("this lmice lists no fleet devices with its asks (older than join codes)")
	case v.DevicesError != "":
		return nil, errors.New(v.DevicesError)
	}
	return *v.Devices, nil
}

// loopbackPeerUID is the account that owns the other end of a loopback
// connection, read from /proc/net/tcp and tcp6 (Linux, little-endian: x86-64
// and arm64); false where it cannot be told. A variable: a test sets it.
var loopbackPeerUID = func(r *http.Request) (int, bool) {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return 0, false
	}
	server, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return 0, false
	}
	client, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return 0, false
	}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(table)
		if err != nil {
			continue
		}
		if uid, ok := peerUIDIn(string(raw), client, server); ok {
			return uid, true
		}
	}
	return 0, false
}

// peerUIDIn is the uid column of the line in a /proc/net/tcp table whose
// local end is client and remote end server, only while that connection is
// established (state 01): a socket its owner closed already (FIN_WAIT2,
// TIME_WAIT and the like) shows uid 0 there, so another account that sends
// and hangs up at once would read as root.
func peerUIDIn(table string, client, server netip.AddrPort) (int, bool) {
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	lines := strings.Split(table, "\n")
	for _, line := range lines[min(1, len(lines)):] {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		from, ok1 := procNetAddr(f[1])
		to, ok2 := procNetAddr(f[2])
		if !ok1 || !ok2 || from != client || to != server {
			continue
		}
		if f[3] != "01" {
			return 0, false
		}
		uid, err := strconv.Atoi(f[7])
		return uid, err == nil
	}
	return 0, false
}

// procNetAddr reads an address of /proc/net/tcp (0100007F:1F9B is
// 127.0.0.1:8091): each 32-bit word of the address in the machine's own
// byte order (little-endian here), the port in hexadecimal.
func procNetAddr(field string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(field, ":")
	port, err := strconv.ParseUint(p, 16, 16)
	raw, herr := hex.DecodeString(h)
	if !ok || err != nil || herr != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

// joinProxyTrusted: a request that reached micedale over loopback came from
// the proxy it sits behind (Tailscale Serve, which runs as root; or nginx,
// lmice https's front on a fleet without Tailscale, whose workers run as
// the account root's own nginx.conf names) or from micedale's own account
// (whose processes can write an ask's file themselves), never from another
// local account, which could send any X-Forwarded-For. A request from
// elsewhere is its own address. So a GUI behind another proxy, or on a
// system without /proc/net/tcp (macOS), refuses every join that reaches it
// over loopback.
func joinProxyTrusted(r *http.Request) bool {
	ip := requestIP(r)
	if ip == nil || !ip.IsLoopback() {
		return true
	}
	uid, ok := loopbackPeerUID(r)
	return ok && (uid == os.Getuid() || proxyAccount(uid))
}

// proxyAccount: uid is the account of the proxy micedale sits behind, root
// (Tailscale Serve) or nginx's workers; never micedale's own account, which
// a browser on this machine also runs as.
func proxyAccount(uid int) bool {
	if uid == 0 {
		return true
	}
	proxy, ok := nginxWorkerUID()
	return ok && uid == proxy && uid != os.Getuid()
}

// fromProxy: a loopback request whose other end is the proxy's account.
func fromProxy(r *http.Request) bool {
	ip := requestIP(r)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	uid, ok := loopbackPeerUID(r)
	return ok && proxyAccount(uid)
}

// nginxConf is root's nginx settings, whose user line names the account
// nginx's workers run as.
var nginxConf = "/etc/nginx/nginx.conf"

// nginxUserLine is nginx's `user NAME;` or `user NAME GROUP;`.
var nginxUserLine = regexp.MustCompile(`^\s*user\s+([a-z_][a-z0-9_-]{0,31})(\s+[a-z_][a-z0-9_-]{0,31})?\s*;`)

// nginxWorkerUID is the account nginx's workers run as (lmice https puts
// nginx in front of micedale where a fleet's head has no Tailscale
// Serve): read from nginx.conf only when root owns it and nobody
// else may write it, so no other account can name itself the proxy. A
// variable: a test never reads the machine's own.
var nginxWorkerUID = func() (int, bool) {
	info, err := os.Lstat(nginxConf)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || !ownedByRoot(info) {
		return 0, false
	}
	raw, err := os.ReadFile(nginxConf)
	if err != nil {
		return 0, false
	}
	return nginxUser(string(raw))
}

// nginxUser is the uid of the account nginx.conf's user line names.
func nginxUser(conf string) (int, bool) {
	for _, line := range strings.Split(conf, "\n") {
		m := nginxUserLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		u, err := user.Lookup(m[1])
		if err != nil {
			return 0, false
		}
		uid, err := strconv.Atoi(u.Uid)
		return uid, err == nil
	}
	return 0, false
}

func isJoinRoute(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == "/install/join"
}

// installScript reads install.sh or install.ps1 from the install site.
func installScript(name string) ([]byte, time.Time, bool) {
	path := filepath.Join(InstallDir(), name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, time.Time{}, false
	}
	raw, err := os.ReadFile(path)
	return raw, info.ModTime(), err == nil
}

// handleJoinScript serves the install line's script with the code in it;
// serving does not use the code up.
func (s *Server) handleJoinScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	if !joinLimit.allow(callerIP(r), now) {
		writeError(w, http.StatusTooManyRequests, errors.New("too many tries from this address: wait a minute"))
		return
	}
	m := joinScriptRoute.FindStringSubmatch(r.URL.Path)
	if m == nil {
		http.NotFound(w, r)
		return
	}
	marker := joinMarkers[m[2]]
	raw, modified, ok := installScript("install." + m[2])
	if !ok || !bytes.Contains(raw, []byte(marker[0])) {
		// Said whatever the code: it tells nothing about one.
		http.Error(w, "the install site here is not built for join codes yet: lmice tools installer build -y on this machine\n", http.StatusNotFound)
		return
	}
	if _, ok := findJoinCode(m[1], now); !ok {
		http.NotFound(w, r)
		return
	}
	body := bytes.Replace(raw, []byte(marker[0]), []byte(strings.Replace(marker[1], "%s", m[1], 1)), 1)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", modified, bytes.NewReader(body))
}

// handleJoinAsk takes a new machine's ask (POST /install/join).
func (s *Server) handleJoinAsk(w http.ResponseWriter, r *http.Request) {
	if !isJoinRoute(r) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// JSON only: a web page elsewhere cannot send it without a preflight
	// this server never grants.
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, errors.New("send JSON (Content-Type: application/json)"))
		return
	}
	now := time.Now()
	ip := callerIP(r)
	if !joinLimit.allow(ip, now) {
		writeError(w, http.StatusTooManyRequests, errors.New("too many tries from this address: wait a minute"))
		return
	}
	// A name in the request is not used: the machine's name is its network's.
	var req struct{ Code, OS, User string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusForbidden, joinRefused)
		return
	}
	code, system, user := strings.TrimSpace(req.Code), strings.TrimSpace(req.OS), strings.TrimSpace(req.User)
	users := joinUser
	if system == "windows" {
		users = joinWindowsUser
	}
	path, found := findJoinCode(code, now)
	plain := joinCodeFormat.MatchString(code) && users.MatchString(user) && (system == "linux" || system == "macos" || system == "windows")
	if !found || !plain || ip == nil || !(isTailscaleIP(ip) || ip.To4() != nil && isPrivateNetworkIP(ip)) || !joinProxyTrusted(r) {
		writeError(w, http.StatusForbidden, joinRefused)
		return
	}
	// Its name is the one its network gives its address: Tailscale, or the
	// fleet's WireGuard hub (fleetMachine, reach.go).
	machine, err := fleetMachine(ip)
	name := strings.ToLower(strings.TrimSpace(machine))
	if err != nil || !reachName.MatchString(name) {
		writeError(w, http.StatusForbidden, joinRefused)
		return
	}
	devices, err := joinFleetNames(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("the GUI could not read the fleet's devices just now; run the line again in a minute"))
		return
	}
	for _, d := range devices {
		if strings.EqualFold(d, name) {
			writeError(w, http.StatusConflict, fmt.Errorf("%s is a fleet device's or server's name already, and a join line never takes over one. If this machine is that device, join it again by hand on the GUI's device: lmice fleet join %s --target USER@ADDRESS -y; otherwise give it another name (in Tailscale, or as a member of the fleet's WireGuard network) and make a new line", name, name))
			return
		}
	}
	key, err := fleetKeyLine()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	// One use: whoever removes the file has the code.
	if err := os.Remove(path); err != nil {
		writeError(w, http.StatusForbidden, joinRefused)
		return
	}
	if err := keepJoinRequest(name, system, user, ip.String(), now); err != nil {
		writeError(w, http.StatusInternalServerError, errors.New("the ask could not be kept on the GUI's device; make a new line and run it again"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"fleet_key": key, "name": name})
}

// fleetKeyLine is the install site's fleet.pub: the public key the new
// machine lets in (one ssh-ed25519 line).
func fleetKeyLine() (string, error) {
	raw, _, ok := installScript("fleet.pub")
	line := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
	if !ok || !reachKey.MatchString(line) {
		return "", errors.New("the install site here has no fleet.pub lmice takes: lmice tools installer build -y on this machine")
	}
	return line, nil
}

// keepJoinRequest writes join-requests/NAME.json (0600 in a 0700 folder);
// an earlier ask of the same name is kept beside it as .bak-DATE-TIME.
func keepJoinRequest(name, system, user, address string, now time.Time) error {
	dir := joinState("join-requests")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, name+".json")
	data, _ := json.MarshalIndent(map[string]string{"name": name, "os": system, "user": user, "address": address, "asked": now.UTC().Format(time.RFC3339)}, "", "  ")
	if _, err := os.Lstat(path); err == nil {
		if err := os.Rename(path, path+".bak-"+now.Format("2006-01-02-150405")); err != nil {
			return err
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
