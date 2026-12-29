package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// POST /install/reach: a Windows PC's install line (its reach ending,
// LinuxMice ADR 0122) hands this machine its public key, so nobody copies
// it across (copy and paste through a remote desktop can fail, and a
// printed command may not reach the controller). It is kept as
// a request and lets nothing in: `lmice fleet reach NAME -y` here does,
// after its own question. Taken only from an address of the fleet's own
// network whose machine is NAME (fleetMachine: Tailscale's `tailscale
// whois`, or the fleet's WireGuard hub's member list), so another device
// cannot hand in a key under the PC's name.

var (
	reachName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	reachKey  = regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}( [A-Za-z0-9 +/=@._-]{0,100})?$`)
)

// fleetMachine names the machine that has this address on the fleet's own
// network: on the tailnet the machine Tailscale names; on a private IPv4
// network the member of this machine's own WireGuard hub that holds it
// (lmice server members, lmice server setup --private lmice0: WireGuard
// takes from each member its own address only), so a company fleet
// without Tailscale hands in keys and asks to join too. lmice
// fleet reach and lmice fleet asked check the address against the fleet
// file's [fleet] networks before anything is let in. A variable: a test
// never asks Tailscale or a hub.
var fleetMachine = func(ip net.IP) (string, error) {
	if isTailscaleIP(ip) {
		return tailnetWhois(ip)
	}
	if ip.To4() == nil || !isPrivateNetworkIP(ip) {
		return "", fmt.Errorf("%s is on no network of the fleet's", ip)
	}
	return hubMember(ip)
}

// hubMember is the member of this machine's WireGuard hub that holds ip:
// the hub read is the interface here whose network holds ip (lmice server
// setup --private may name it anything), lmice server's own default when
// none does.
func hubMember(ip net.IP) (string, error) {
	args := []string{"server", "members", "--format", "json"}
	if iface := hubInterface(ip); iface != "" {
		args = append(args, "--private", iface)
	}
	view := RunLinuxMiceView(context.Background(), "server-members", args, time.Minute)
	if !view.Available || view.ExitCode != 0 {
		return "", fmt.Errorf("this machine's WireGuard hub could not be read (lmice server members): %s", strings.TrimSpace(view.Error+" "+view.Hint))
	}
	var hub struct {
		Members []struct{ Name, Address string } `json:"members"`
	}
	if err := json.Unmarshal(view.Data, &hub); err != nil {
		return "", fmt.Errorf("lmice server members: %w", err)
	}
	for _, m := range hub.Members {
		if m.Address == ip.String() && m.Name != "" {
			return m.Name, nil
		}
	}
	return "", fmt.Errorf("no member of this machine's WireGuard hub holds %s", ip)
}

// hubIfaceName is an interface name lmice server takes.
var hubIfaceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// hubInterface is the interface of this machine whose own network holds
// ip ("" for none); a variable, so a test never reads the machine's own.
var hubInterface = func(ip net.IP) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, i := range ifaces {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && n.Contains(ip) && hubIfaceName.MatchString(i.Name) {
				return i.Name
			}
		}
	}
	return ""
}

// tailnetWhois names the tailnet machine that has this address.
func tailnetWhois(ip net.IP) (string, error) {
	cmd := exec.Command("tailscale", "whois", "--json", ip.String())
	hideConsoleWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("tailscale whois %s: %w", ip, err)
	}
	var who struct {
		Node struct{ ComputedName string } `json:"Node"`
	}
	if err := json.Unmarshal(out, &who); err != nil || who.Node.ComputedName == "" {
		return "", fmt.Errorf("tailscale whois %s named no machine", ip)
	}
	return who.Node.ComputedName, nil
}

// ReachRequestDir holds the keys PCs handed in, one NAME.json each; lmice
// fleet reach reads the same folder.
func ReachRequestDir() string {
	state := strings.TrimSpace(os.Getenv("XDG_STATE_HOME"))
	if state == "" {
		state = filepath.Join(homeDir(), ".local", "state")
	}
	return filepath.Join(state, "linuxmice", "reach-requests")
}

// callerIP is the machine that sent the request: Tailscale Serve (and
// nginx) proxy from loopback and append the caller to X-Forwarded-For, so
// the last entry is theirs; anything before it is what the caller sent and
// is never trusted (the first entry would let a caller name another
// machine). A request that reaches micedale directly is its own
// address.
//
// The X-Forwarded-For of a loopback request counts only from the proxy
// micedale sits behind or its own account (joinProxyTrusted, join.go):
// another local account could name any address. Such a request has no
// caller address (nil), so it is refused.
func callerIP(r *http.Request) net.IP {
	ip := requestIP(r)
	if ip != nil && ip.IsLoopback() {
		if !joinProxyTrusted(r) {
			return nil
		}
		entries := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		return net.ParseIP(strings.TrimSpace(entries[len(entries)-1]))
	}
	return ip
}

func isReachRoute(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == "/install/reach"
}

func (s *Server) handleInstallReach(w http.ResponseWriter, r *http.Request) {
	if !isReachRoute(r) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// JSON only: a web page elsewhere cannot send it without a preflight
	// this server never grants.
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, errors.New("send JSON (Content-Type: application/json)"))
		return
	}
	var req struct{ Name, Key string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, errors.New(`send {"name": "PC", "key": "ssh-ed25519 ..."}`))
		return
	}
	name, key := strings.ToLower(strings.TrimSpace(req.Name)), strings.TrimSpace(req.Key)
	if !reachName.MatchString(name) || !reachKey.MatchString(key) {
		writeError(w, http.StatusBadRequest, errors.New("a plain PC name and one ssh-ed25519 public key line"))
		return
	}
	ip := callerIP(r)
	if ip == nil || !(isTailscaleIP(ip) || ip.To4() != nil && isPrivateNetworkIP(ip)) {
		writeError(w, http.StatusForbidden, errors.New("a key is taken from an address of the fleet's own network only (the tailnet, or its WireGuard network)"))
		return
	}
	machine, err := fleetMachine(ip)
	if err != nil {
		writeError(w, http.StatusForbidden, fmt.Errorf("could not tell which machine of the fleet's network sent this: %w", err))
		return
	}
	if !strings.EqualFold(machine, name) {
		writeError(w, http.StatusForbidden, fmt.Errorf("%s is the machine %q on the fleet's network, not %q: a PC hands in its own key only", ip, machine, name))
		return
	}
	if err := keepReachRequest(name, key, ip.String(), machine); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// A PC the fleet file names (reach_auto) is let in at once, so its
	// one line is the whole enrollment (one command and done);
	// lmice decides, not this.
	letIn, detail := reachApprove(r.Context(), name)
	answer := map[string]any{"ok": true, "name": name, "from": ip.String(), "let_in": letIn, "detail": detail}
	if !letIn {
		answer["next"] = reachNext(name, detail)
	}
	writeJSON(w, http.StatusOK, answer)
}

// reachNext is the command a person runs on the controller to let the PC
// in: a PC outside the fleet reaches it one way; a Windows PC of the fleet
// (lmice's --auto answer names it so) becomes a second controller, as
// fleet reach without --controller refuses a fleet device.
func reachNext(name, detail string) string {
	controller := "lmice fleet reach " + name + " --controller -y"
	if strings.Contains(detail, controller) {
		return controller
	}
	return "lmice fleet reach " + name + " -y"
}

// reachApprove runs `lmice fleet reach NAME --auto`: it lets the key in
// only when the fleet file pre-approves NAME (a variable: a test never runs
// lmice or reaches a device).
var reachApprove = func(ctx context.Context, name string) (bool, string) {
	view := runLinuxMiceWith(ctx, LinuxMiceBinary(), "reach", []string{"fleet", "reach", name, "--auto", "-o", "json"}, 2*time.Minute, true)
	switch {
	case !view.Available:
		return false, "lmice is not installed where micedale runs"
	case view.ExitCode == 0:
		return true, "let in on the fleet's reach devices"
	case view.ExitCode == 3 && strings.Contains(string(view.Data)+view.Error, "lmice fleet reach "+name+" --controller -y"):
		return false, "a Windows PC of the fleet: a person on the controller makes it a second controller with lmice fleet reach " + name + " --controller -y"
	case view.ExitCode == 3:
		return false, "waits for a person on the controller (not in the fleet file's reach_auto)"
	}
	// Its report names each device that did not let the key in and why:
	// on a fleet's head a key for root's file is the owner's, with their
	// lines (else the answer names none).
	if d := reachNotLetIn(view.Data); d != "" {
		return false, d
	}
	detail := strings.TrimSpace(view.Error)
	if detail == "" {
		detail = fmt.Sprintf("lmice fleet reach ended with exit %d", view.ExitCode)
	}
	return false, detail
}

// reachNotLetIn is `lmice fleet reach -o json`'s devices that did not let
// the key in, each with its detail ("" when none or no report).
func reachNotLetIn(data json.RawMessage) string {
	var report struct {
		Devices []struct{ Device, State, Detail string } `json:"devices"`
	}
	if len(data) == 0 || json.Unmarshal(data, &report) != nil {
		return ""
	}
	var parts []string
	for _, d := range report.Devices {
		switch d.State {
		case "added", "renewed", "already":
			continue
		}
		parts = append(parts, d.Device+" ("+d.State+"): "+d.Detail)
	}
	return strings.Join(parts, "; ")
}

// keepReachRequest writes NAME.json; an earlier request with another key
// or address is kept beside it as .bak-DATE-TIME.
func keepReachRequest(name, key, from, machine string) error {
	dir := ReachRequestDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, name+".json")
	now := time.Now()
	data, _ := json.MarshalIndent(map[string]string{"name": name, "key": key, "from": from, "machine": machine, "at": now.UTC().Format(time.RFC3339)}, "", "  ")
	if old, err := os.ReadFile(path); err == nil {
		var was struct{ Key, From string }
		if json.Unmarshal(old, &was) != nil || was.Key != key || was.From != from {
			if err := os.Rename(path, path+".bak-"+now.Format("2006-01-02-150405")); err != nil {
				return err
			}
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
