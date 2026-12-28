package vault

// lmice vault serve: the vault broker. It runs in the vault owner's account
// and lets agents, in an account of their own that cannot read the vault,
// use a secret without holding the vault: a web request (http) and a
// one-time code (code) are made here and only the answer goes back; a
// command's secrets (run) are handed to the agent's account for a secret
// the owner gave run. Every caller counts as an agent, so the gates the
// owner set (vault agents, vault uses, a protected vault) hold for each.
// One grant goes past them, and only when the owner starts the broker with
// it: --sign VAULT/NAME opens that release key once (a protected vault's
// passphrase typed by the owner, at the broker's start) and keeps it in the
// broker's memory until the broker stops, so an agent can sign a release's
// checksum lines (sign) without ever holding the key; nothing else.
// The socket lives in a folder only the two accounts reach: the folder's
// ACL is the boundary (docs/research/2026-11-30-agents-own-account-windows.md).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/minisign"
	"linuxmice/lmicego/internal/platform"
)

const (
	vaultBrokerSchema = "linuxmice.vault.broker.v1"
	// vaultBrokerLimit bounds a web answer the broker passes on.
	vaultBrokerLimit = 16 << 20
)

// BrokerRequest is one use asked through the broker.
type BrokerRequest struct {
	Schema  string   `json:"schema_version"`
	Op      string   `json:"op"` // code, http, run, held, sign
	Secret  string   `json:"secret,omitempty"`
	URL     string   `json:"url,omitempty"`
	Method  string   `json:"method,omitempty"`
	Data    string   `json:"data,omitempty"`
	Auth    string   `json:"auth,omitempty"`
	Env     []string `json:"env,omitempty"`
	Purpose string   `json:"purpose,omitempty"` // run: the command, as the agent names it
	Trusted string   `json:"trusted,omitempty"` // sign: the signature's trusted comment
}

type vaultBrokerReply struct {
	Schema string          `json:"schema_version"`
	Error  string          `json:"error,omitempty"`
	Usage  bool            `json:"usage,omitempty"`
	Code   string          `json:"code,omitempty"`
	Body   []byte          `json:"body,omitempty"` // as it came, Base64 in the JSON
	Values []vaultRunValue `json:"values,omitempty"`
	KeyID  string          `json:"key_id,omitempty"`    // held: the id of the release key the broker holds
	Sig    string          `json:"signature,omitempty"` // sign: the .minisig file's text
}

// vaultHeld is the release key the owner opened for this broker's run
// (serve --sign), wiped when the broker stops.
var vaultHeld struct {
	spec string
	key  minisign.Key
}

// vaultArgs is the command line a use is recorded with (the broker gives
// each request's own).
var vaultArgs = func() []string { return os.Args[1:] }

// vaultCaller names the caller when the process serves agents.
var vaultCaller = ""

// vaultSocketPrivate refuses a socket's folder, or the socket, that more
// accounts reach than the owner's and the agents' (a variable: a test's
// folders are its machine's).
var vaultSocketPrivate = vaultSocketPrivateOS

// vaultServing: this process is the broker; it never forwards to one.
var vaultServing atomic.Bool

// Broker is the broker's socket this account's settings name, "" for
// none.
func Broker() string {
	if vaultServing.Load() {
		return ""
	}
	c, err := ReadConfig()
	if err != nil {
		return ""
	}
	return c.Broker
}

// Local: the vault is one of this account's own.
func Local(v string) bool {
	c, err := ReadConfig()
	if err != nil {
		return false
	}
	for _, own := range c.Vaults {
		if own == v {
			return true
		}
	}
	return false
}

// vaultOfSpec is the vault VAULT/NAME[:field] names (the broker checks the
// rest).
func vaultOfSpec(spec string) string {
	path, _, _ := strings.Cut(spec, ":")
	v, _, _ := strings.Cut(path, "/")
	return v
}

// vaultRunLocal: every secret of a run is in this account's own vaults (or
// the list is wrong, which the local run says); false: none is. A run that
// mixes both is refused: a name of the one kind is never looked up in the
// other's vault.
func vaultRunLocal(env []string) (bool, error) {
	local, other := 0, 0
	for _, item := range env {
		_, spec, ok := strings.Cut(item, "=")
		if !ok {
			return true, nil
		}
		if Local(vaultOfSpec(spec)) {
			local++
		} else {
			other++
		}
	}
	if local > 0 && other > 0 {
		return false, cli.UsageError("a run takes secrets of this account's own vaults or of the vault broker's, not both")
	}
	return other == 0, nil
}

// ---------------------------------------------------------------- the agent's side

// BrokerWait is how long an agent waits for an answer: longer than
// the broker takes for one (a web request's 60 s), with room for the uses
// before it.
const BrokerWait = 5 * time.Minute

// BrokerCall sends one request and reads its answer.
func BrokerCall(broker string, req BrokerRequest, wait time.Duration) (vaultBrokerReply, error) {
	var reply vaultBrokerReply
	req.Schema = vaultBrokerSchema
	conn, err := net.DialTimeout("unix", broker, 5*time.Second)
	if err != nil {
		return reply, fmt.Errorf("the vault broker at %s does not answer (lmice vault serve runs in the vault owner's account): %v", broker, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(wait))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return reply, fmt.Errorf("the vault broker at %s: %v", broker, err)
	}
	// A body comes as Base64: 4 bytes for each 3.
	if err := json.NewDecoder(io.LimitReader(conn, vaultBrokerLimit/3*4+1<<20)).Decode(&reply); err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return reply, fmt.Errorf("the vault broker at %s did not answer within %v; the use may have been made all the same (lmice changes, in the vault owner's account, says)", broker, wait)
		}
		return reply, fmt.Errorf("the vault broker at %s gave no answer lmice can read: %v", broker, err)
	}
	switch {
	case reply.Usage:
		return reply, cli.UsageError(reply.Error)
	case reply.Error != "":
		return reply, errors.New(reply.Error + " (the vault broker)")
	}
	return reply, nil
}

func vaultCodeThroughBroker(broker, spec string) (string, error) {
	r, err := BrokerCall(broker, BrokerRequest{Op: "code", Secret: spec}, BrokerWait)
	return r.Code, err
}

func vaultHTTPThroughBroker(broker, spec, rawURL, method, data, auth string, out io.Writer) error {
	r, err := BrokerCall(broker, BrokerRequest{Op: "http", Secret: spec, URL: rawURL, Method: method, Data: data, Auth: auth}, BrokerWait)
	if err != nil {
		return err
	}
	_, err = out.Write(r.Body)
	return err
}

func vaultRunThroughBroker(broker string, env, command []string, stdout, stderr io.Writer) (err error) {
	purpose := strings.Join(command, " ")
	r, err := BrokerCall(broker, BrokerRequest{Op: "run", Env: env, Purpose: Clip(purpose, 300)}, BrokerWait)
	if err != nil {
		return err
	}
	var used []string
	for _, v := range r.Values {
		used = append(used, v.Secret)
	}
	defer func() {
		changes.Record("vault.run", changes.Command(vaultArgs()), fmt.Sprintf("%s used %s through the vault broker for %s", Who(), strings.Join(used, ", "), Clip(purpose, 160)), platform.DeviceName(""), err)
	}()
	return vaultRunCommand(r.Values, command, stdout, stderr)
}

// vaultSetBroker names the broker this account's vault uses for vaults it
// does not have; "off" forgets it.
func vaultSetBroker(opts cli.Options, socket string) (string, error) {
	c, err := ReadConfig()
	if err != nil && Here() {
		return "", err
	}
	if socket == "off" {
		socket = ""
	} else if !filepath.IsAbs(socket) {
		return "", cli.UsageError("lmice vault broker takes the socket's full path, or off")
	}
	if c.Broker == socket {
		return "nothing to change", nil
	}
	question := "Forget the vault broker?"
	if socket != "" {
		question = fmt.Sprintf("Send this account's vault uses of a vault it does not have (code, http, run), and a release's signing with a key an agent cannot open, to the vault broker at %s?", socket)
	}
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	// Written to vault.toml as it is now, under its lock: a change made
	// while the question was open is kept.
	err = ConfigUpdate(func(now *Config, readErr error) (bool, error) {
		if readErr != nil && Here() {
			return false, readErr
		}
		now.Broker = socket
		return true, nil
	})
	changes.RecordApproved("vault.broker", question, err)
	if err != nil {
		return "", err
	}
	if socket == "" {
		return "the vault broker is forgotten", nil
	}
	return "vault uses of other vaults go to " + socket, nil
}

// ---------------------------------------------------------------- the broker

// Serve runs the broker until Ctrl+C; sign, when given, is the release
// key it opens once and signs with for agents (vaultBrokerSign).
func Serve(opts cli.Options, socket, sign string, out io.Writer) error {
	if socket == "" || !filepath.IsAbs(socket) {
		return cli.UsageError("lmice vault serve --socket PATH takes the socket's full path, in a folder only you and the agents' account reach")
	}
	if !Here() {
		return errors.New("this account has no vault to serve: lmice vault init")
	}
	dir := filepath.Dir(socket)
	if rel, err := filepath.Rel(Home(), dir); err == nil && !strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%s is inside your profile, which the agents' account cannot open; the socket goes in a folder outside it", dir)
	}
	// A missing folder is made, closed to all but this account and SYSTEM
	// (an agents' account is let in by hand: the fix line of the check).
	info, err := os.Stat(dir)
	makeDir := errors.Is(err, os.ErrNotExist)
	if !makeDir && (err != nil || !info.IsDir()) {
		return fmt.Errorf("%s is not a folder; the socket's folder is made first, closed to every account but yours and the agents'", dir)
	}
	if makeDir {
		if parent, err := os.Stat(filepath.Dir(dir)); err != nil || !parent.IsDir() {
			return fmt.Errorf("%s is not a folder: serve makes the socket's own folder, not the folders above it", filepath.Dir(dir))
		}
	} else if err := vaultSocketPrivate(dir); err != nil {
		// The folder's access list is the boundary: checked, not assumed.
		return err
	}
	if err := vaultOwnerOnly("serving the vault to agents"); err != nil {
		return err
	}
	signV, signName := "", ""
	if sign != "" {
		var err error
		if signV, signName, _, err = Spec(sign); err != nil || strings.Contains(sign, ":") {
			return cli.UsageError("--sign VAULT/NAME: the release key lmice tools release-key made")
		}
		if kind := ReadMeta(signV, signName).Kind; kind != "signing" {
			return fmt.Errorf("%s is not a release key (its kind is %q; lmice tools release-key makes one): the broker signs with release keys only", sign, kind)
		}
	}
	question := fmt.Sprintf("Serve the vault to agents through %s until Ctrl+C: every caller counts as an agent, so each use passes the gates you set (vault agents, vault uses; a protected vault never, a secret that asks first is refused); a web request and a one-time code are made here and only the answer goes back, a run's values go to the agent's account for a secret you gave run; every use is in lmice changes?", socket)
	if sign != "" {
		question = fmt.Sprintf("Serve the vault to agents through %s until Ctrl+C, and open the release key %s now (a protected vault asks for its passphrase once) and keep it in this window's memory until it stops, so agents can sign release checksums with it without holding it: anything that reaches the socket can have a release signed while this runs. Every signature and every other use is in lmice changes; every other use passes the gates you set (vault agents, vault uses; a protected vault never, a secret that asks first is refused)?", socket, sign)
	}
	if makeDir {
		question = fmt.Sprintf("Make %s, closed to every account but yours and SYSTEM. ", dir) + question
	}
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	if makeDir {
		if err := vaultMakeSocketDir(dir); err != nil {
			changes.RecordApproved("vault.serve", question, err)
			return err
		}
		if err := vaultSocketPrivate(dir); err != nil {
			changes.RecordApproved("vault.serve", question, err)
			return err
		}
	}
	if sign != "" {
		p, err := Decrypt(signV, signName)
		if err != nil {
			changes.RecordApproved("vault.serve", question, err)
			return err
		}
		k, err := minisign.ParseSecret(p.Password)
		Wipe([]byte(p.Password))
		if err != nil {
			changes.RecordApproved("vault.serve", question, err)
			return err
		}
		vaultHeld.spec, vaultHeld.key = signV+"/"+signName, k
		defer func() {
			// A signature still being made finishes first.
			vaultBrokerTurn.Lock()
			defer vaultBrokerTurn.Unlock()
			vaultHeld.key.Wipe()
			vaultHeld.spec, vaultHeld.key = "", minisign.Key{}
		}()
	}
	if err := vaultClearStaleSocket(socket); err != nil {
		return err
	}
	ln, err := net.Listen("unix", socket)
	if err == nil {
		// What the socket took from its folder.
		if err = vaultSocketPrivate(socket); err != nil {
			ln.Close()
			os.Remove(socket)
		}
	}
	changes.RecordApproved("vault.serve", question, err)
	if err != nil {
		return fmt.Errorf("listen on %s: %v", socket, err)
	}
	defer os.Remove(socket)

	// From here no caller is a person: the broker's own console is not
	// theirs.
	vaultServing.Store(true)
	Person = func() bool { return false }
	vaultCaller = "an agent through the vault broker"

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	var closing atomic.Bool
	go func() {
		<-stop
		closing.Store(true)
		ln.Close()
	}()
	fmt.Fprintf(out, "Serving the vault to agents at %s; Ctrl+C stops it.\n", socket)
	if vaultHeld.spec != "" {
		fmt.Fprintf(out, "Release key %s (%s) is open for signing until this stops; closing this window locks it again.\n", vaultHeld.spec, vaultHeld.key.IDText())
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if closing.Load() {
				fmt.Fprintln(out, "The vault broker stopped.")
				return nil
			}
			return err
		}
		go vaultBrokerHandle(conn, out)
	}
}

// vaultBrokerTurn lets one use run at a time (the gates and the change log
// read process-wide settings); reading a request and writing its answer
// happen outside it, so a caller slow to send or to read holds up nobody.
var vaultBrokerTurn sync.Mutex

// vaultBrokerHandle is one connection: one request, one answer.
func vaultBrokerHandle(conn net.Conn, log io.Writer) {
	defer conn.Close()
	var req BrokerRequest
	defer func() {
		// A fault in one use ends that use, not the broker.
		if r := recover(); r != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_ = json.NewEncoder(conn).Encode(vaultBrokerReply{Schema: vaultBrokerSchema, Error: "the vault broker failed on this request"})
			fmt.Fprintf(log, "%s  %s  failed: %s\n", time.Now().Format("15:04:05"), cli.Printable(req.Op), cli.Printable(Clip(fmt.Sprint(r), 300)))
		}
	}()
	var reply vaultBrokerReply
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&req); err != nil {
		reply = vaultBrokerReply{Error: "the request can't be read", Usage: true}
	} else {
		reply = vaultBrokerTurnAnswer(req)
	}
	reply.Schema = vaultBrokerSchema
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	what := "done"
	if reply.Error != "" {
		what = "refused: " + reply.Error
	}
	if err := json.NewEncoder(conn).Encode(reply); err != nil {
		what = "not delivered, the agent was gone: " + what
		if req.Op == "run" && reply.Error == "" {
			changes.Record("vault.run", changes.Command([]string{"vault", "run", "(through the vault broker)"}), "the values handed for a run did not reach the agent (the connection was gone)", platform.DeviceName(""), err)
		}
	}
	subject := req.Secret + strings.Join(req.Env, " ")
	if req.Op == "sign" {
		subject += " " + strings.TrimPrefix(req.Trusted, "lmice release ")
	}
	fmt.Fprintf(log, "%s  %s %s  %s\n", time.Now().Format("15:04:05"), cli.Printable(req.Op), cli.Printable(Clip(subject, 160)), cli.Printable(Clip(what, 300)))
}

// vaultBrokerTurnAnswer answers when it is this request's turn.
func vaultBrokerTurnAnswer(req BrokerRequest) vaultBrokerReply {
	vaultBrokerTurn.Lock()
	defer vaultBrokerTurn.Unlock()
	return vaultBrokerAnswer(req)
}

// vaultBrokerAnswer does what one request asks, through the same functions
// and gates as lmice vault itself.
func vaultBrokerAnswer(req BrokerRequest) (reply vaultBrokerReply) {
	defer func() {
		vaultArgs = func() []string { return os.Args[1:] }
	}()
	fail := func(err error) vaultBrokerReply {
		var usage cli.UsageError
		return vaultBrokerReply{Error: err.Error(), Usage: errors.As(err, &usage)}
	}
	if req.Schema != vaultBrokerSchema {
		return fail(cli.UsageError("the request is not " + vaultBrokerSchema))
	}
	switch req.Op {
	case "code":
		vaultArgs = func() []string { return []string{"vault", "code", req.Secret, "(through the vault broker)"} }
		code, err := vaultCode(cli.Options{}, req.Secret)
		if err != nil {
			return fail(err)
		}
		return vaultBrokerReply{Code: code}
	case "http":
		vaultArgs = func() []string {
			return []string{"vault", "http", req.Secret, req.URL, "--method", req.Method, "(through the vault broker)"}
		}
		var body limitedWriter
		body.limit = vaultBrokerLimit
		if err := HTTP(cli.Options{}, req.Secret, req.URL, req.Method, req.Data, req.Auth, &body); err != nil {
			return fail(err)
		}
		return vaultBrokerReply{Body: body.Bytes()}
	case "run":
		purpose := Clip(strings.TrimSpace(req.Purpose), 300)
		if purpose == "" {
			return fail(cli.UsageError("a run names its command"))
		}
		values, err := vaultRunValues(cli.Options{}, req.Env, purpose)
		var used []string
		for _, v := range values {
			used = append(used, v.Secret)
		}
		changes.Record("vault.run", changes.Command([]string{"vault", "run", "(through the vault broker)", "--", purpose}), fmt.Sprintf("%s was handed %s for a command it names %q", Who(), strings.Join(used, ", "), Clip(purpose, 160)), platform.DeviceName(""), err)
		if err != nil {
			return fail(err)
		}
		return vaultBrokerReply{Values: values}
	case "held":
		if vaultHeld.spec == "" || req.Secret != vaultHeld.spec {
			return fail(vaultNotHeld(req.Secret))
		}
		return vaultBrokerReply{KeyID: vaultHeld.key.IDText()}
	case "sign":
		sig, err := vaultBrokerSign(req.Secret, req.Data, req.Trusted)
		if err != nil {
			return fail(err)
		}
		return vaultBrokerReply{Sig: sig}
	}
	return fail(cli.UsageError("the vault broker answers code, http, run, held and sign"))
}

func vaultNotHeld(spec string) error {
	return fmt.Errorf("the vault broker holds no opened key %s: its owner starts it with lmice vault serve --socket PATH --sign %s -y, at a terminal", spec, spec)
}

// vaultChecksumLine is what the broker signs: a release file's .sha256
// text, as lmice tools publish writes it, and nothing else.
var vaultChecksumLine = regexp.MustCompile(`^[0-9a-f]{64}  ([A-Za-z0-9][A-Za-z0-9._+-]{0,199})\n$`)

// vaultBrokerSign signs one checksum line with the held release key for an
// agent, its trusted comment "lmice release FILE" as publish gives it; the
// signature is recorded before it leaves (not recorded, not given).
func vaultBrokerSign(spec, data, trusted string) (string, error) {
	if vaultHeld.spec == "" || spec != vaultHeld.spec {
		return "", vaultNotHeld(spec)
	}
	m := vaultChecksumLine.FindStringSubmatch(data)
	if m == nil {
		return "", cli.UsageError("the vault broker signs a release's checksum line only: 64 hex digits, two spaces, the file's name, a newline")
	}
	if trusted != "lmice release "+m[1] {
		return "", cli.UsageError(fmt.Sprintf("the trusted comment of %s is %q", m[1], "lmice release "+m[1]))
	}
	sig, err := vaultHeld.key.Sign([]byte(data), trusted)
	if err != nil {
		return "", err
	}
	if err := changes.Append(changes.Path(), "vault.sign", "lmice vault serve --sign "+spec, fmt.Sprintf("%s signed %s (sha256 %s) for %s", spec, m[1], data[:64], Who()), platform.DeviceName(""), nil, time.Now()); err != nil {
		return "", fmt.Errorf("not signed: the signature could not be written to the change log (%v)", err)
	}
	return sig, nil
}

// limitedWriter keeps at most limit bytes and says when it cut.
type limitedWriter struct {
	bytes.Buffer
	limit int
	cut   bool
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if room := w.limit - w.Len(); len(p) > room {
		if room > 0 {
			w.Buffer.Write(p[:room])
		}
		if !w.cut {
			w.cut = true
			fmt.Fprintf(&w.Buffer, "\n(cut at %d MB by the vault broker)\n", w.limit>>20)
		}
		return len(p), nil
	}
	return w.Buffer.Write(p)
}

// vaultACE is one entry of a Windows access list: its type (0 allows, 1
// denies), its account and whether that account is a user (not a group).
type vaultACE struct {
	Type byte
	SID  string
	User bool
}

// vaultSecurity is who owns a file or folder and who its list lets in.
type vaultSecurity struct {
	Owner    string
	NullDACL bool
	ACEs     []vaultACE
}

// vaultACLVerdict: only the owner, SYSTEM, the Administrators (who can read
// every profile anyway) and one other user, the agents' account, are let
// in; a group (Users, Authenticated Users, Everyone, a domain group) never.
func vaultACLVerdict(path string, sd vaultSecurity, owner string) error {
	trusted := map[string]bool{owner: true, "S-1-5-18": true, "S-1-5-32-544": true}
	// Accounts by SID: the line works in any shell and any language.
	fix := fmt.Sprintf(`close it to all but you and the agents' account: icacls "%s" /inheritance:r /grant:r "*%s:(OI)(CI)F" "agents:(OI)(CI)(RX,W)" "*S-1-5-18:(OI)(CI)F"`, path, owner)
	if sd.NullDACL {
		return fmt.Errorf("%s lets every account in (it has no access list); %s", path, fix)
	}
	if sd.Owner != "" && !trusted[sd.Owner] {
		return fmt.Errorf("%s is owned by %s, who can change who reaches it; the broker's folder is yours", path, sd.Owner)
	}
	other := ""
	for _, ace := range sd.ACEs {
		switch {
		case ace.Type == 1:
			continue
		case ace.Type != 0:
			return fmt.Errorf("%s has an access entry of a kind lmice does not read (type %d); %s", path, ace.Type, fix)
		case trusted[ace.SID] || ace.SID == "S-1-3-0": // CREATOR OWNER: the owner of what is made inside
			continue
		case !ace.User:
			return fmt.Errorf("%s lets the group %s in; %s", path, ace.SID, fix)
		case other != "" && other != ace.SID:
			return fmt.Errorf("%s lets two accounts besides you in (%s, %s); only the agents' account may be; %s", path, other, ace.SID, fix)
		}
		other = ace.SID
	}
	return nil
}

// vaultClearStaleSocket removes a socket file left by a broker that ended
// without removing it; one that answers is a broker running already, and a
// file of another kind is left alone.
func vaultClearStaleSocket(socket string) error {
	info, err := os.Lstat(socket)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if conn, err := net.DialTimeout("unix", socket, time.Second); err == nil {
		conn.Close()
		return fmt.Errorf("a vault broker serves at %s already", socket)
	}
	if info.Mode().IsRegular() && info.Size() > 0 || info.IsDir() {
		return fmt.Errorf("%s is a file or folder, not a socket; lmice leaves it alone", socket)
	}
	return os.Remove(socket)
}
