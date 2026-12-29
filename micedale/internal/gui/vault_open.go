package gui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// A protected vault (LinuxMice ADR 0107 phase 1): its key is kept only
// encrypted with a passphrase. A person signed in with the password and the
// authenticator app opens it here with that passphrase; micedale keeps the
// opened key in its memory for vaultOpenFor, hands it to each lmice command
// that reads the vault on stdin (LMICE_VAULT_OPENED, never an argument, the
// environment, a file or a log), and wipes it when that time is up or the
// person closes it. Nothing an agent or a device session can reach gives it
// out: these routes are person-only, and the opened key never leaves this
// process except into lmice's stdin.

// vaultOpenFor is how long an opened vault stays open (lmice's
// keys::OPEN_MINUTES says the same to the person).
var vaultOpenFor = 15 * time.Minute

type openVault struct {
	key   []byte
	until time.Time
	by    string
	timer *time.Timer
}

type openVaults struct {
	mu   sync.Mutex
	open map[string]*openVault
}

// serverOpenVaults holds each Server's opened vaults, beside the Server
// rather than in it.
var serverOpenVaults sync.Map

func (s *Server) openVaults() *openVaults {
	held, _ := serverOpenVaults.LoadOrStore(s, &openVaults{open: map[string]*openVault{}})
	return held.(*openVaults)
}

// wipeBytes overwrites a buffer with zeros.
func wipeBytes(buffer []byte) {
	for i := range buffer {
		buffer[i] = 0
	}
	runtime.KeepAlive(buffer)
}

// put keeps an opened key until the time is up; a key opened before is
// wiped.
func (o *openVaults) put(vault string, key []byte, by string) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeLocked(vault)
	until := time.Now().Add(vaultOpenFor)
	held := &openVault{key: key, until: until, by: by}
	held.timer = time.AfterFunc(vaultOpenFor, func() { o.close(vault) })
	o.open[vault] = held
	return until
}

// key is a copy of the opened key for one command (the caller wipes it),
// or nil when the vault is closed.
func (o *openVaults) key(vault string) []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	held, ok := o.open[vault]
	if !ok {
		return nil
	}
	if !time.Now().Before(held.until) {
		o.closeLocked(vault)
		return nil
	}
	return append([]byte(nil), held.key...)
}

func (o *openVaults) close(vault string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeLocked(vault)
}

func (o *openVaults) closeLocked(vault string) {
	held, ok := o.open[vault]
	if !ok {
		return
	}
	if held.timer != nil {
		held.timer.Stop()
	}
	wipeBytes(held.key)
	delete(o.open, vault)
}

// status is each open vault's time left and who opened it.
func (o *openVaults) status() map[string]map[string]any {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]map[string]any{}
	for vault, held := range o.open {
		if time.Now().Before(held.until) {
			out[vault] = map[string]any{"until": held.until.Unix(), "by": held.by}
		}
	}
	return out
}

// runVaultLmice runs one lmice command that may read VAULT: when it is
// open here, its opened key goes first on lmice's stdin, and every copy of
// it is wiped afterwards.
func (s *Server) runVaultLmice(ctx context.Context, vault string, env, args []string, stdin []byte, changes bool, timeout time.Duration) (stdout, stderr []byte, err error) {
	key := s.openVaults().key(vault)
	if key == nil {
		return runLmiceEnv(ctx, env, args, stdin, changes, timeout)
	}
	input := make([]byte, 0, len(key)+1+len(stdin))
	input = append(append(append(input, key...), '\n'), stdin...)
	wipeBytes(key)
	defer wipeBytes(input)
	return runLmiceEnv(ctx, append(append([]string(nil), env...), "LMICE_VAULT_OPENED="+vault), args, input, changes, timeout)
}

// vaultOfSpec is the vault a VAULT/NAME[:field] spec names.
func vaultOfSpec(spec string) string {
	vault, _, _ := strings.Cut(spec, "/")
	return vault
}

// handleVaultKey is the Vault page's protect, open and close (a person,
// checked by handleVault before it gets here).
func (s *Server) handleVaultKey(w http.ResponseWriter, r *http.Request, action string, person storedSession, body []byte) {
	var req struct {
		Vault      string `json:"vault"`
		Passphrase string `json:"passphrase"`
	}
	err := json.Unmarshal(body, &req)
	passphrase := []byte(req.Passphrase)
	req.Passphrase = ""
	defer wipeBytes(passphrase)
	if err != nil || !vaultNamePattern.MatchString(req.Vault) {
		writeError(w, http.StatusBadRequest, errors.New("name the vault"))
		return
	}
	asked := askedBy(person, "on the Vault page in "+person.Browser)
	switch action {
	case "close":
		s.openVaults().close(req.Vault)
		writeJSON(w, http.StatusOK, map[string]any{"open": false, "detail": "the " + req.Vault + " vault is closed"})
		return
	case "open", "protect":
	default:
		http.NotFound(w, r)
		return
	}
	if len(passphrase) == 0 || bytes.ContainsAny(passphrase, "\r\n") {
		writeError(w, http.StatusBadRequest, errors.New("type the passphrase (one line)"))
		return
	}
	input := append(append([]byte(nil), passphrase...), '\n')
	defer wipeBytes(input)
	if action == "protect" {
		out, errOut, err := runLmiceEnv(r.Context(), asked, []string{"--yes", "vault", "protect", req.Vault, "--format", "json"}, input, true, 5*time.Minute)
		s.linuxmice.mu.Lock()
		s.linuxmice.entries = nil
		s.linuxmice.mu.Unlock()
		if first := firstJSON(out); first != nil {
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusConflict)
			}
			_, _ = w.Write(first)
			return
		}
		writeError(w, http.StatusBadGateway, lmiceError(errOut, err))
		return
	}
	// Open: lmice checks the passphrase and prints the opened key, which
	// only this process reads.
	notDumpable()
	out, errOut, err := runLmiceEnv(r.Context(), asked, []string{"vault", "open", req.Vault}, input, false, time.Minute)
	defer wipeBytes(out)
	key := bytes.TrimSpace(out)
	if err != nil || !isAgeSecretKey(key) {
		writeError(w, http.StatusForbidden, lmiceError(errOut, err))
		return
	}
	until := s.openVaults().put(req.Vault, append([]byte(nil), key...), firstNonEmpty(person.Name, person.Subject))
	writeJSON(w, http.StatusOK, map[string]any{
		"open": true, "until": until.Unix(),
		"detail": "the " + req.Vault + " vault is open until " + until.Format("15:04") + ", then it closes by itself",
	})
}

var ageSecretKeyRE = regexp.MustCompile(`^AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]+$`)

// isAgeSecretKey validates a single-line classic or post-quantum age secret key.
func isAgeSecretKey(key []byte) bool {
	return ageSecretKeyRE.Match(key)
}

// firstJSON is the first JSON value lmice printed (an error may follow it).
func firstJSON(out []byte) []byte {
	decoder := json.NewDecoder(bytes.NewReader(out))
	var first json.RawMessage
	if decoder.Decode(&first) != nil {
		return nil
	}
	return first
}
