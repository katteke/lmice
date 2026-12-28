package vault

// `lmice-go vault` on Linux: the vault's commands written in Go so far,
// each answered as the Rust lmice's vault.rs answered it, in the same
// files. The Rust lmice still checks a line first (its data boundary, its
// risks) and asks the vault's device when this one has none, then hands
// the line to lmice-go (vault.rs's cli_local). What is here: the list
// (`lmice vault [--vault VAULT]`) and the agents' requests waiting for the
// owner (`lmice vault requests`), and the uses of a secret that give its
// value to the one asking, a command or a web request (code, show,
// reveal, fill, run, http; runlinux.go, with the
// asker, requests and grants in uselinux.go). Every other verb is still
// the Rust lmice's, and lmice-go refuses it here rather than answer it
// differently.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// linuxMoved are all the Linux vault's verbs answered by lmice-go
// ("" and "list" are the list).
var linuxMoved = []string{
	"", "list", "requests", "code", "show", "reveal", "fill", "run", "http",
	"ask", "uses", "agents", "policy", "answer", "remove", "add", "target",
	"push", "rotate", "find",
	"protect", "open", "init", "import", "rotate-client", "sudo",
}

// usesRequest is a request's kind when an agent asks to change a secret's
// uses (vault.rs's USES_REQUEST); empty is a use of the secret.
const usesRequest = "uses"

// approvalWait is how long a use's request waits, and so when a request
// written before `expires` existed closes (vault.rs's APPROVAL_WAIT).
const approvalWait = 120

// linuxUses are the uses an agent's change may ask for on Linux
// (vault_use.rs's USES): sign is lmice-go's own and not among them.
var linuxUses = []string{"http", "fill", "code", "run", "sudo"}

// Request is an agent's request waiting for the owner, as vault.rs writes
// it in ~/.local/state/linuxmice/vault/requests/ID.json.
type Request struct {
	ID      string `json:"id"`
	Secret  string `json:"secret"`
	Purpose string `json:"purpose"`
	Via     string `json:"via"`
	At      uint64 `json:"at"`
	// Answer: empty while waiting; allow, hour or deny.
	Answer string `json:"answer"`
	// Kind: empty for a use of the secret, uses for a change of its uses.
	Kind string `json:"kind,omitempty"`
	// Change: for a uses request, the change asked for, as typed.
	Change string `json:"change,omitempty"`
	// Expires: when it closes unanswered (Unix seconds).
	Expires uint64 `json:"expires"`
}

// linuxNow is the time in Unix seconds (a variable for tests).
var linuxNow = func() uint64 { return uint64(time.Now().Unix()) }

// closes is when the request closes; one written before expires existed
// closes after the wait it had then.
func (r Request) closes() uint64 {
	if r.Expires > 0 {
		return r.Expires
	}
	return r.At + approvalWait
}

// open: unanswered and not expired, so the owner may still answer it.
func (r Request) open() bool {
	return r.Answer == "" && linuxNow() < r.closes()
}

func requestsDir() string {
	return filepath.Join(Home(), ".local", "state", "linuxmice", "vault", "requests")
}

// readRequest reads one request file as vault.rs's serde did: id, secret,
// purpose, via and at must be there with their types; the rest default.
func readRequest(raw []byte) (Request, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return Request{}, false
	}
	for _, k := range []string{"id", "secret", "purpose", "via", "at"} {
		if _, ok := fields[k]; !ok {
			return Request{}, false
		}
	}
	var r Request
	if json.Unmarshal(raw, &r) != nil {
		return Request{}, false
	}
	return r, true
}

// loadRequests are the requests the owner may still answer, oldest first:
// open ones, without a change of uses that is in place already.
func loadRequests() []Request {
	out := []Request{}
	files, _ := os.ReadDir(requestsDir())
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(requestsDir(), f.Name()))
		if err != nil {
			continue
		}
		r, ok := readRequest(raw)
		if !ok || !r.open() {
			continue
		}
		if r.Kind == usesRequest && r.Change != "" && usesInPlace(r.Secret, r.Change) {
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out
}

// usesInPlace: a uses request's change is set already (by the owner since,
// or under the vault's policy), so it asks nothing any more.
func usesInPlace(secret, change string) bool {
	v, name, uses, err := askedUses(secret, change)
	return err == nil && slices.Equal(ReadMeta(v, name).Uses, uses)
}

// span is a time as a person reads it: "23 h 59 min", "5 min", "40 s".
func span(seconds uint64) string {
	switch {
	case seconds < 60:
		return fmt.Sprintf("%d s", seconds)
	case seconds < 3600:
		return fmt.Sprintf("%d min", seconds/60)
	case seconds%3600/60 == 0:
		return fmt.Sprintf("%d h", seconds/3600)
	}
	return fmt.Sprintf("%d h %d min", seconds/3600, seconds%3600/60)
}

// requestLine is one open request as lmice vault and lmice vault requests
// say it.
func requestLine(r Request) string {
	var left uint64
	if c, now := r.closes(), linuxNow(); c > now {
		left = c - now
	}
	if r.Kind == usesRequest {
		return fmt.Sprintf("waiting: %s asks to %s (open %s more; Allow or Deny on the GUI's Vault page)", r.Via, r.Purpose, span(left))
	}
	return fmt.Sprintf("waiting: %s wants %s for %s (open %s more)", r.Via, r.Secret, r.Purpose, span(left))
}

// keyPolicies are a vault's standing policies for agents' changes of
// uses, each with the setting that sets it (vault_use.rs's KEY_POLICIES).
var keyPolicies = [][2]string{{"ask", ""}, {"allow", "test-keys"}, {"allow-except-live", "keys"}}

// testKeys is a vault's standing policy for agents' changes of uses: ask
// (the default), allow (test keys) or allow-except-live.
func testKeys(c Config, v string) string {
	p := c.TestKeys[v]
	for _, k := range keyPolicies {
		if k[0] == p {
			return p
		}
	}
	return "ask"
}

// policyWords is a policy as the words that set it ("test-keys allow").
func policyWords(p string) string {
	for _, k := range keyPolicies {
		if k[0] == p && k[1] != "" {
			return k[1] + " " + p
		}
	}
	return "ask"
}

// vaultTextLinux is the list as vault.rs's text_vault says it.
func vaultTextLinux(r VaultReport) string {
	lines := []string{"vault: " + r.Detail}
	if len(r.Protected) > 0 {
		lines = append(lines, "  protected with a passphrase (agents never open them): "+strings.Join(r.Protected, ", "))
	}
	names := make([]string, 0, len(r.Agents))
	for v := range r.Agents {
		names = append(names, v)
	}
	sort.Strings(names)
	var agents, allowed []string
	for _, v := range names {
		agents = append(agents, v+" "+r.Agents[v])
	}
	if len(agents) > 0 {
		lines = append(lines, "  agents: "+strings.Join(agents, ", "))
	}
	names = names[:0]
	for v := range r.TestKeys {
		names = append(names, v)
	}
	sort.Strings(names)
	for _, v := range names {
		if p := r.TestKeys[v]; p != "ask" {
			allowed = append(allowed, v+" "+policyWords(p))
		}
	}
	if len(allowed) > 0 {
		lines = append(lines, "  keys agents change without asking you: "+strings.Join(allowed, ", "))
	}
	for _, e := range r.Entries {
		parts := []string{e.Kind}
		if e.User != "" {
			parts = append(parts, e.User)
		}
		if len(e.Domains) > 0 {
			parts = append(parts, strings.Join(e.Domains, " "))
		}
		if len(e.Targets) > 0 {
			parts = append(parts, fmt.Sprintf("%d target(s)", len(e.Targets)))
		}
		if len(e.AgentsMay) == 0 {
			parts = append(parts, "agents: no")
		} else {
			parts = append(parts, "agents: "+strings.Join(e.AgentsMay, " "))
		}
		for _, q := range r.Requests {
			if q.Kind == usesRequest && q.Secret == e.Vault+"/"+e.Name {
				parts = append(parts, fmt.Sprintf("asked: %s, waiting for the owner", q.Change))
			}
		}
		lines = append(lines, fmt.Sprintf("  %-30s %s", e.Vault+"/"+e.Name, strings.Join(parts, ", ")))
	}
	for _, q := range r.Requests {
		lines = append(lines, "  "+requestLine(q))
	}
	return strings.Join(lines, "\n")
}

// RequestsReport is lmice vault requests.
type RequestsReport struct {
	SchemaVersion string    `json:"schema_version"`
	Requests      []Request `json:"requests"`
}

// UsesRequest is a request's kind when an agent asks to change a secret's uses.
const UsesRequest = usesRequest

// OpenMinutes is how long the GUI keeps a protected vault open.
const OpenMinutes = openMinutes

// LoadRequests returns open requests the owner may still answer, oldest first.
func LoadRequests() []Request { return loadRequests() }
