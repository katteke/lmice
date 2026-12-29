package gui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// The Vault tab (LinuxMice ADR 0064): every action is one `lmice vault`
// command. Values only travel as a request body into lmice's stdin, or as
// the body of a copy request back to the signed-in browser; they are never
// in a job, a URL, a log line or an error.

var (
	vaultNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	vaultSecretPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	vaultSitePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\.[A-Za-z]{2,}$`)
	vaultHexPattern    = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
)

type vaultAddRequest struct {
	Vault    string   `json:"vault"`
	Name     string   `json:"name"`
	User     string   `json:"user"`
	Domains  []string `json:"domains"`
	Password string   `json:"password"`
	TOTP     string   `json:"totp"`
	Note     string   `json:"note"`
	// FromDevice and FromPath: the password is a root-only file on a fleet
	// device, which lmice reads there unseen (lmice vault add --from); the
	// browser never has it.
	FromDevice string `json:"from_device"`
	FromPath   string `json:"from_path"`
}

// vaultTargetRequest is the Vault page's "Copied to" form: a place the
// secret is written to, or (Remove) one it stops being written to.
type vaultTargetRequest struct {
	vaultRef
	Device  string `json:"device"`
	File    string `json:"file"`
	Key     string `json:"key"`
	Restart string `json:"restart"`
	Remove  bool   `json:"remove"`
}

// vaultTargetArgs checks the form and gives lmice's arguments: DEVICE:FILE:KEY
// for a line in a settings file, DEVICE:FILE (no key) for a file that is the
// secret whole (a systemd credential).
func vaultTargetArgs(req vaultTargetRequest) ([]string, error) {
	req.Field = ""
	spec, err := req.vaultRef.spec()
	if err != nil {
		return nil, err
	}
	if !linuxmiceDevicePattern.MatchString(req.Device) || len(req.File) > 512 || !(strings.HasPrefix(req.File, "~/") || strings.HasPrefix(req.File, "/")) || strings.HasSuffix(req.File, "/") || strings.Contains(req.File, "..") || strings.ContainsAny(req.File, ":\x00\r\n'\"") {
		return nil, errors.New("pick a device and a file starting with ~/ or /")
	}
	args := []string{"--yes", "vault", "target", spec}
	if req.Remove {
		return append(args, req.Device+":"+req.File, "--remove"), nil
	}
	place := req.Device + ":" + req.File
	if req.Key != "" {
		if !regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`).MatchString(req.Key) {
			return nil, errors.New("the key is the variable name in the file, like MICEDALE_TOKEN, or empty when the whole file is the secret")
		}
		place += ":" + req.Key
	}
	args = append(args, place)
	if restart := strings.TrimSpace(req.Restart); restart != "" {
		if len(restart) > 300 || strings.ContainsAny(restart, "\x00\r\n") {
			return nil, errors.New("the restart command is one line")
		}
		args = append(args, "--restart", restart)
	}
	return args, nil
}

type vaultRef struct {
	Vault string `json:"vault"`
	Name  string `json:"name"`
	Field string `json:"field"`
}

// vaultAddArgs checks an add and makes its lmice arguments; the values go
// in the payload, for lmice's stdin.
func vaultAddArgs(req vaultAddRequest) ([]string, []byte, error) {
	spec, err := vaultRef{Vault: req.Vault, Name: req.Name}.spec()
	if err != nil {
		return nil, nil, err
	}
	from := req.FromDevice != "" || req.FromPath != ""
	if from {
		if req.Password != "" || req.TOTP != "" || req.Note != "" {
			return nil, nil, errors.New("a secret read from a file on a device takes no password, code or note here: edit it afterwards for those")
		}
		if !vaultSecretPattern.MatchString(req.FromDevice) || !strings.HasPrefix(req.FromPath, "/") || len(req.FromPath) > 4096 ||
			slices.Contains(strings.Split(req.FromPath, "/"), "..") || strings.ContainsFunc(req.FromPath, unicode.IsControl) {
			return nil, nil, errors.New("pick the device and give the file's full path (it starts with /)")
		}
	} else if req.Password == "" && req.Note == "" {
		return nil, nil, errors.New("give a password or a note")
	}
	args := []string{"--yes", "vault", "add", spec, "--stdin", "json"}
	if from {
		args = []string{"--yes", "--format", "json", "vault", "add", spec, "--from", req.FromDevice + ":" + req.FromPath}
	}
	if user := strings.TrimSpace(req.User); user != "" {
		if len(user) > 200 || strings.ContainsAny(user, "\r\n\x00") {
			return nil, nil, errors.New("the user name is one line")
		}
		args = append(args, "--user", user)
	}
	for _, domain := range req.Domains {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" {
			continue
		}
		if !vaultSitePattern.MatchString(domain) {
			return nil, nil, fmt.Errorf("%q is not a site (example: github.com)", domain)
		}
		args = append(args, "--domain", domain)
	}
	if from {
		return args, nil, nil
	}
	payload, _ := json.Marshal(map[string]string{"password": req.Password, "totp": req.TOTP, "note": req.Note})
	return args, payload, nil
}

func (ref vaultRef) spec() (string, error) {
	if !vaultNamePattern.MatchString(ref.Vault) || !vaultSecretPattern.MatchString(ref.Name) {
		return "", errors.New("pick a vault and a secret")
	}
	spec := ref.Vault + "/" + ref.Name
	switch ref.Field {
	case "", "password":
	case "totp", "note":
		spec += ":" + ref.Field
	default:
		return "", errors.New("fields are password, totp and note")
	}
	return spec, nil
}

// runLmice runs one lmice command. Under systemd, changes run as their own
// transient unit in the user's manager, so a change that restarts micedale
// (rolling it, an upkeep) is not killed with it.
func runLmice(ctx context.Context, args []string, stdin []byte, changes bool, timeout time.Duration) (stdout, stderr []byte, err error) {
	return runLmiceEnv(ctx, nil, args, stdin, changes, timeout)
}

// runLmiceEnv is runLmice with settings for lmice in env (KEY=VALUE).
func runLmiceEnv(ctx context.Context, env []string, args []string, stdin []byte, changes bool, timeout time.Duration) (stdout, stderr []byte, err error) {
	binary := LinuxMiceBinary()
	if binary == "" {
		return nil, nil, errors.New("lmice is not installed on this node")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := lmiceCommand(cctx, binary, args, changes, env...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	release, err := takeLmiceSlot(cctx)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	err = cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// lmiceWaitDelay: once a run is stopped (cancelled, past its time), Run
// waits at most this long for the output a child of lmice (ssh) may still
// hold open, so the run returns and gives its slot back (takeLmiceSlot).
const lmiceWaitDelay = 5 * time.Second

// lmiceCommand builds the command; see runLmice. env goes to lmice only.
func lmiceCommand(ctx context.Context, binary string, args []string, changes bool, env ...string) *exec.Cmd {
	if changes && underSystemd() {
		uid := os.Getuid()
		home, _ := os.UserHomeDir()
		path := filepath.Join(home, ".local", "bin") + ":/usr/local/bin:/usr/bin:/bin"
		runner := []string{
			"--user", "--wait", "--pipe", "--quiet", "--collect",
			"--setenv=LMICE_VIA=gui",
			"--setenv=HOME=" + home,
			"--setenv=PATH=" + path,
		}
		// The proof by name only: systemd-run takes its value from its own
		// environment, so it is never on a command line others can read.
		proof := guiProofEnv()
		if proof != "" {
			runner = append(runner, "--setenv=LMICE_GUI_PROOF")
			if os.Getenv("XDG_STATE_HOME") != "" {
				runner = append(runner, "--setenv=XDG_STATE_HOME")
			}
		}
		for _, setting := range env {
			runner = append(runner, "--setenv="+setting)
		}
		runner = append(runner, "--", binary)
		cmd := exec.CommandContext(ctx, "systemd-run", append(runner, args...)...)
		cmd.Env = append(os.Environ(), fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid))
		if proof != "" {
			cmd.Env = append(cmd.Env, proof)
		}
		cmd.WaitDelay = lmiceWaitDelay
		hideConsoleWindow(cmd)
		return cmd
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.WaitDelay = lmiceWaitDelay
	hideConsoleWindow(cmd)
	// lmice's change log records who started a change (LMICE_VIA); the
	// vault's gates believe the proof only (guiProof).
	cmd.Env = append(append(os.Environ(), "LMICE_VIA=gui"), env...)
	if proof := guiProofEnv(); proof != "" {
		cmd.Env = append(cmd.Env, proof)
	}
	return cmd
}

// guiProof is the random proof micedale wrote at its start (WriteGUIProof):
// lmice compares LMICE_GUI_PROOF with the file and only then takes a
// command as the GUI's (its vault reveal, approve and answer). Any process
// of this account can read the file too, so while agents run as the
// owner's own account this is advisory; an agent in an account of its own
// (the agent account) cannot read it, and then it is a boundary.
var guiProof struct {
	sync.Mutex
	value string
}

func guiProofEnv() string {
	guiProof.Lock()
	defer guiProof.Unlock()
	if guiProof.value == "" {
		return ""
	}
	return "LMICE_GUI_PROOF=" + guiProof.value
}

// GUIProofFile is where the proof is kept: ~/.local/state/linuxmice/gui-proof
// (XDG_STATE_HOME when set), the file lmice reads.
func GUIProofFile() string {
	return joinState("gui-proof")
}

// WriteGUIProof makes a new proof at every start, in a 0600 file in a
// 0700 folder, replacing the last one (the old micedale's jobs are over).
func WriteGUIProof() error {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	value := hex.EncodeToString(raw)
	path := GUIProofFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".gui-proof-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.WriteString(value + "\n"); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return err
	}
	guiProof.Lock()
	guiProof.value = value
	guiProof.Unlock()
	return nil
}

// askedBy tells lmice who asked for a value, for the change log (lmice
// vault reveal and code record it, never the value): the person and where,
// "alex with LinuxMice Passwords in Brave on Linux".
func askedBy(session storedSession, where string) []string {
	who := session.Name
	if who == "" {
		who = session.Subject
	}
	text := strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, who+" "+where)
	return []string{"LMICE_ASKED_BY=" + Shorten(text, 150)}
}

// underSystemd reports whether micedale runs as a systemd unit whose
// user manager systemd-run can reach: it needs the user's D-Bus (its
// socket in the runtime folder, or DBUS_SESSION_BUS_ADDRESS), which a
// server without dbus-user-session lacks (there every change from the GUI
// would fail). MICEDALE_RUNNER=direct turns the
// transient-unit route off.
func underSystemd() bool {
	if os.Getenv("INVOCATION_ID") == "" || strings.EqualFold(os.Getenv("MICEDALE_RUNNER"), "direct") {
		return false
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false
	}
	return os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" || userBus(os.Getuid())
}

// userBus: the user's D-Bus socket is in its runtime folder.
var userBus = func(uid int) bool {
	info, err := os.Stat(fmt.Sprintf("/run/user/%d/bus", uid))
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func lmiceError(stderr []byte, err error) error {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" && !strings.HasPrefix(line, "audit:") && !strings.Contains(line, "approval flag accepted") {
			return errors.New(strings.TrimPrefix(line, "error: "))
		}
	}
	if err != nil {
		return err
	}
	return errors.New("lmice failed")
}

func (s *Server) handleVault(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimPrefix(r.URL.Path, "/v1/vault")
	action = strings.TrimPrefix(action, "/")
	// A person: signed in with the password and the authenticator app. Not
	// a device session (the device token, lmice signin, a link), not the
	// token itself and not a local request, which every program on this
	// machine (an agent too) could make (ADR 0107's addendum).
	person, ok := s.person(r)
	if !ok {
		writeError(w, http.StatusForbidden, s.notPerson("the vault"))
		return
	}
	asked := askedBy(person, "on the Vault page in "+person.Browser)
	if action == "" && r.Method == http.MethodGet {
		out, errOut, err := runLmice(r.Context(), []string{"vault", "--format", "json"}, nil, false, 30*time.Second)
		var report map[string]json.RawMessage
		if len(out) == 0 || json.Unmarshal(out, &report) != nil {
			writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
			return
		}
		// Which protected vaults are open here, until when (ADR 0107 phase 1).
		report["opened"], _ = json.Marshal(s.openVaults().status())
		report["open_minutes"], _ = json.Marshal(int(vaultOpenFor.Minutes()))
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, report)
		return
	}
	if action == "private-access" && r.Method == http.MethodGet {
		out, errOut, err := runLmice(r.Context(), []string{"private", "access", "-o", "json"}, nil, false, 30*time.Second)
		var report map[string]json.RawMessage
		if err != nil || json.Unmarshal(out, &report) != nil {
			writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, report)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !sameOriginJSON(r) {
		writeError(w, http.StatusForbidden, errors.New("vault actions need a same-origin JSON request"))
		return
	}
	if !LinuxMiceActionsEnabled() {
		writeError(w, http.StatusForbidden, errors.New("changes are turned off on this node (MICEDALE_ACTIONS)"))
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	switch action {
	case "private-revoke":
		var req struct {
			ID string `json:"id"`
		}
		if json.NewDecoder(body).Decode(&req) != nil || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(req.ID) {
			writeError(w, http.StatusBadRequest, errors.New("invalid access ID"))
			return
		}
		_, errOut, err := runLmice(r.Context(), []string{"private", "revoke", req.ID, "-y"}, nil, true, 30*time.Second)
		if err != nil {
			writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	case "open", "close", "protect":
		raw, err := io.ReadAll(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		s.handleVaultKey(w, r, action, person, raw)
		wipeBytes(raw)
	case "add":
		var req vaultAddRequest
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		args, payload, err := vaultAddArgs(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		s.vaultChangeIn(w, r, req.Vault, args, payload)
	case "remove", "rotate", "push":
		var ref vaultRef
		if err := json.NewDecoder(body).Decode(&ref); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		ref.Field = ""
		spec, err := ref.spec()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		s.vaultChangeIn(w, r, ref.Vault, []string{"--yes", "vault", action, spec, "--format", "json"}, nil)
	case "code":
		var ref vaultRef
		if err := json.NewDecoder(body).Decode(&ref); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		ref.Field = ""
		spec, err := ref.spec()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		out, errOut, err := s.runVaultLmice(r.Context(), ref.Vault, asked, []string{"vault", "code", spec}, nil, true, 30*time.Second)
		if err != nil {
			writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]string{"value": strings.TrimSpace(string(out))})
	case "ask":
		var req struct {
			vaultRef
			On bool `json:"on"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		req.Field = ""
		spec, err := req.vaultRef.spec()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		state := "off"
		if req.On {
			state = "on"
		}
		s.vaultChange(w, r, []string{"--yes", "vault", "ask", spec, state}, nil)
	case "uses":
		// How agents may use one secret (LinuxMice ADR 0080).
		var req struct {
			vaultRef
			Uses []string `json:"uses"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		req.Field = ""
		spec, err := req.vaultRef.spec()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		list := []string{}
		for _, use := range req.Uses {
			switch use {
			case "http", "fill", "code", "run", "sudo":
				list = append(list, use)
			default:
				writeError(w, http.StatusBadRequest, fmt.Errorf("%q is not a use (http, fill, code, run, sudo)", use))
				return
			}
		}
		uses := "none"
		if len(list) > 0 {
			uses = strings.Join(list, ",")
		}
		s.vaultChange(w, r, []string{"--yes", "vault", "uses", spec, uses}, nil)
	case "agents":
		var req struct {
			Vault  string `json:"vault"`
			Policy string `json:"policy"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil || !vaultNamePattern.MatchString(req.Vault) {
			writeError(w, http.StatusBadRequest, errors.New("give a vault"))
			return
		}
		if req.Policy != "use" && req.Policy != "ask" && req.Policy != "never" {
			writeError(w, http.StatusBadRequest, errors.New("agents may use, ask or never"))
			return
		}
		s.vaultChange(w, r, []string{"--yes", "vault", "agents", req.Vault, req.Policy}, nil)
	case "policy":
		// The owner's standing policy for agents' changes of a key's uses:
		// test-keys allow|ask or keys allow-except-live|ask.
		var req struct {
			Vault   string `json:"vault"`
			Setting string `json:"setting"`
			Value   string `json:"value"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil || !vaultNamePattern.MatchString(req.Vault) {
			writeError(w, http.StatusBadRequest, errors.New("give a vault"))
			return
		}
		switch req.Setting + " " + req.Value {
		case "test-keys allow", "test-keys ask", "keys allow-except-live", "keys ask":
		default:
			writeError(w, http.StatusBadRequest, errors.New("the policy is test-keys allow, keys allow-except-live or ask"))
			return
		}
		s.vaultChange(w, r, []string{"--yes", "vault", "policy", req.Vault, req.Setting, req.Value}, nil)
	case "target":
		var req vaultTargetRequest
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		args, err := vaultTargetArgs(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		s.vaultChange(w, r, args, nil)
	case "reveal":
		var ref vaultRef
		if err := json.NewDecoder(body).Decode(&ref); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		spec, err := ref.spec()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		out, errOut, err := s.runVaultLmice(r.Context(), ref.Vault, asked, []string{"vault", "reveal", spec}, nil, false, 30*time.Second)
		defer wipeBytes(out)
		if err != nil {
			writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]string{"value": string(out)})
	case "find":
		// Every settings file in the fleet that sets KEY (paths only);
		// with add, they become places the secret is copied to.
		var req struct {
			vaultRef
			Key string `json:"key"`
			Add bool   `json:"add"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		req.vaultRef.Field = ""
		spec, err := req.vaultRef.spec()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if !vaultEnvKeyPattern.MatchString(req.Key) {
			writeError(w, http.StatusBadRequest, errors.New("the key is a settings name like MICEDALE_TOKEN"))
			return
		}
		args := []string{"vault", "find", spec, "--key", req.Key}
		if req.Add {
			args = append([]string{"--yes"}, append(args, "--add")...)
		}
		out, errOut, err := runLmice(r.Context(), args, nil, req.Add, 5*time.Minute)
		if err != nil && len(bytes.TrimSpace(out)) == 0 {
			writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
			return
		}
		if req.Add {
			s.linuxmice.mu.Lock()
			s.linuxmice.entries = nil
			s.linuxmice.mu.Unlock()
		}
		writeJSON(w, http.StatusOK, map[string]string{"detail": strings.TrimSpace(string(out))})
	case "rotate-client":
		// A new secret for a sign-in client of this machine's identity
		// server, written into its settings file; it is never shown.
		var req struct {
			Client  string `json:"client"`
			Key     string `json:"key"`
			Service string `json:"service"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		if !vaultClientPattern.MatchString(req.Client) || !vaultEnvKeyPattern.MatchString(req.Key) || (req.Service != "" && !vaultClientPattern.MatchString(req.Service)) {
			writeError(w, http.StatusBadRequest, errors.New("name the client, the settings key and optionally the service"))
			return
		}
		args := []string{"--yes", "vault", "rotate-client", req.Client, "--key", req.Key, "--format", "json"}
		if req.Service != "" {
			args = append(args, "--service", req.Service)
		}
		s.vaultChange(w, r, args, nil)
	case "decide":
		// The Vault tab's own Allow/Deny: the signed-in session is the
		// authorisation (lmice accepts "-" for the code only from the GUI).
		var req struct {
			ID     string `json:"id"`
			Answer string `json:"answer"`
		}
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		s.vaultAnswer(w, r, req.ID, req.Answer)
	default:
		writeError(w, http.StatusNotFound, errors.New("unknown vault action"))
	}
}

var (
	// A settings (environment) name, such as MICEDALE_TOKEN.
	vaultEnvKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	// A sign-in client id or a systemd service name.
	vaultClientPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)
)

func (s *Server) vaultChange(w http.ResponseWriter, r *http.Request, args []string, stdin []byte) {
	s.vaultChangeIn(w, r, "", args, stdin)
}

// vaultChangeIn is vaultChange for a change that may read VAULT (an edit,
// a rotate, a push): its opened key goes with it when it is open here.
func (s *Server) vaultChangeIn(w http.ResponseWriter, r *http.Request, vault string, args []string, stdin []byte) {
	out, errOut, err := s.runVaultLmice(r.Context(), vault, nil, args, stdin, true, 5*time.Minute)
	if err != nil && !json.Valid(out) {
		writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
		return
	}
	s.linuxmice.mu.Lock()
	s.linuxmice.entries = nil
	s.linuxmice.mu.Unlock()
	if json.Valid(out) && len(bytes.TrimSpace(out)) > 0 {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"detail": strings.TrimSpace(string(out))})
}

// vaultAnswer is the Vault page's Allow / Allow 1 h / Deny: the signed-in
// session is the authorisation. No answer comes from a phone any more (a
// vault request is never pushed), so there is no route without a session.
func (s *Server) vaultAnswer(w http.ResponseWriter, r *http.Request, id, answer string) {
	if !vaultHexPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, errors.New("unknown request"))
		return
	}
	switch answer {
	case "allow", "hour", "deny":
	default:
		writeError(w, http.StatusBadRequest, errors.New("answers are allow, hour or deny"))
		return
	}
	out, errOut, err := runLmice(r.Context(), []string{"vault", "answer", id, "-", answer}, nil, true, 30*time.Second)
	if err != nil {
		writeError(w, http.StatusBadRequest, lmiceError(errOut, err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"detail": strings.TrimSpace(string(out))})
}

// tokenSource re-reads MICEDALE_TOKEN from micedale's env file whenever the
// file changes, so `lmice vault rotate` or `micedale token --new` takes
// effect without a restart.
type tokenSource struct {
	mu       sync.Mutex
	path     string
	modified time.Time
	token    string
}

func newTokenSource(path, fallback string) *tokenSource {
	return &tokenSource{path: path, token: fallback}
}

func (t *tokenSource) current() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.path == "" {
		return t.token
	}
	info, err := os.Stat(t.path)
	if err != nil || info.ModTime().Equal(t.modified) {
		return t.token
	}
	t.modified = info.ModTime()
	if token := readEnvValue(t.path, "MICEDALE_TOKEN"); token != "" {
		t.token = token
	}
	return t.token
}

func readEnvValue(path, key string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		line = strings.TrimPrefix(line, "export ")
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	return ""
}
