//go:build !windows

// The vault on Linux (RunLinux, handed over by the Rust lmice). lmice.exe
// answers vault itself (vault.Run, main.go), so these tests, with their
// Unix file modes and the Rust lmice's recorded answers, do not run there.

package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"linuxmice/lmicego/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

// recordedUmask sets the umask the lines were recorded with (002), so the
// modes of the files a line leaves, a backup that keeps its first mode
// among them, do not depend on the umask of whoever runs the test.
func recordedUmask(t *testing.T) {
	old := syscall.Umask(0o002)
	t.Cleanup(func() { syscall.Umask(old) })
}

// shq quotes one word for sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// The vault's changing verbs on Linux, each line recorded from lmice-rust
// in this test's own throwaway home (the made-up vault of useVaultHome,
// and for answer's lines the owner's requests of useRequests) and kept in
// testdata/linux/changes.json: its output, stderr, exit code, change log
// and every file of the vault it wrote. lmice-go answers each the same.

// changeLine is one recorded line: who runs it (useLine's askers), its
// words, and extra: "requests" lays the owner's requests over the home.
type changeLine struct {
	Name, Who, Extra string
	Args             []string
	Stdin            string
}

// changeLines are the lines recorded, verb by verb.
var changeLines = []changeLine{
	// ask
	{Name: "ask-on-y", Who: "person", Args: []string{"vault", "-y", "ask", "work/token", "on"}},
	{Name: "ask-off-y", Who: "person", Args: []string{"vault", "-y", "ask", "work/asks", "off"}},
	{Name: "ask-on-again", Who: "person", Args: []string{"vault", "-y", "ask", "work/asks", "on"}},
	{Name: "ask-on-n", Who: "person", Args: []string{"vault", "-n", "ask", "work/token", "on"}},
	{Name: "ask-on-noyes", Who: "program", Args: []string{"vault", "ask", "work/token", "on"}},
	{Name: "ask-on-person-yes", Who: "person", Args: []string{"vault", "ask", "work/token", "on"}, Stdin: "y\n"},
	{Name: "ask-on-person-no", Who: "person", Args: []string{"vault", "ask", "work/token", "on"}, Stdin: "n\n"},
	{Name: "ask-on-agent", Who: "agent", Args: []string{"vault", "-y", "ask", "work/token", "on"}},
	{Name: "ask-on-gui", Who: "gui", Args: []string{"vault", "-y", "ask", "work/token", "on"}},
	{Name: "ask-on-json", Who: "person", Args: []string{"vault", "-y", "ask", "work/token", "on", "-o", "json"}},
	{Name: "ask-nosuch", Who: "person", Args: []string{"vault", "-y", "ask", "work/nosuch", "on"}},
	{Name: "ask-novault", Who: "person", Args: []string{"vault", "-y", "ask", "other/x", "on"}},
	{Name: "ask-field", Who: "person", Args: []string{"vault", "-y", "ask", "work/token:user", "on"}},
	{Name: "ask-protected", Who: "person", Args: []string{"vault", "-y", "ask", "personal/bank", "off"}},
	{Name: "ask-targets", Who: "person", Args: []string{"vault", "-y", "ask", "work/deploy", "on"}},
	{Name: "ask-n-json", Who: "person", Args: []string{"vault", "-n", "ask", "work/token", "on", "-o", "json"}},
	{Name: "ask-noyes-person", Who: "person", Args: []string{"vault", "ask", "work/token", "on", "-o", "json"}},
	// uses
	{Name: "uses-targets", Who: "person", Args: []string{"vault", "-y", "uses", "work/deploy", "run,http"}},
	{Name: "uses-noyes-json", Who: "program", Args: []string{"vault", "uses", "work/token", "run", "-o", "json"}},
	{Name: "uses-agent-policy", Who: "agent", Extra: "policy", Args: []string{"vault", "-y", "uses", "work/token", "run,http,code"}},
	{Name: "uses-agent-policy-router", Who: "agent", Extra: "policy", Args: []string{"vault", "-y", "uses", "work/router", "http,run"}},
	{Name: "uses-agent-policy-json", Who: "agent", Extra: "policy", Args: []string{"vault", "-y", "uses", "work/token", "none", "-o", "json"}},
	{Name: "uses-person", Who: "person", Args: []string{"vault", "-y", "uses", "work/site", "fill,http,run"}},
	{Name: "uses-gui", Who: "gui", Args: []string{"vault", "-y", "uses", "work/site", "run,run, ,http"}},
	{Name: "uses-default", Who: "person", Args: []string{"vault", "-y", "uses", "work/token", "default"}},
	{Name: "uses-none", Who: "person", Args: []string{"vault", "-y", "uses", "work/token", "none"}},
	{Name: "uses-empty", Who: "person", Args: []string{"vault", "-y", "uses", "work/token", ","}},
	{Name: "uses-bad", Who: "person", Args: []string{"vault", "-y", "uses", "work/token", "fly"}},
	{Name: "uses-sign", Who: "person", Args: []string{"vault", "-y", "uses", "work/token", "sign"}},
	{Name: "uses-n", Who: "person", Args: []string{"vault", "-n", "uses", "work/token", "run"}},
	{Name: "uses-noyes", Who: "program", Args: []string{"vault", "uses", "work/token", "run"}},
	{Name: "uses-nosuch", Who: "person", Args: []string{"vault", "-y", "uses", "work/nosuch", "run"}},
	{Name: "uses-protected", Who: "person", Args: []string{"vault", "-y", "uses", "personal/bank", "http"}},
	{Name: "uses-protected-none", Who: "person", Args: []string{"vault", "-y", "uses", "personal/bank", "none"}},
	{Name: "uses-json", Who: "person", Args: []string{"vault", "-y", "uses", "work/token", "code", "-o", "json"}},
	{Name: "uses-agent", Who: "agent", Args: []string{"vault", "-y", "uses", "work/token", "run,http,code"}},
	{Name: "uses-agent-same", Who: "agent", Args: []string{"vault", "-y", "uses", "work/token", "run,http"}},
	{Name: "uses-agent-router", Who: "agent", Args: []string{"vault", "-y", "uses", "work/router", "http,run"}},
	{Name: "uses-agent-protected", Who: "agent", Args: []string{"vault", "-y", "uses", "personal/bank", "http"}},
	{Name: "uses-agent-open", Who: "program", Extra: "requests", Args: []string{"vault", "-y", "uses", "work/token", "run,http,code"}},
	{Name: "uses-agent-json", Who: "agent", Args: []string{"vault", "-y", "uses", "work/token", "code", "-o", "json"}},
	// agents
	{Name: "agents-list", Who: "person", Args: []string{"vault", "agents"}},
	{Name: "agents-list-json", Who: "person", Args: []string{"vault", "agents", "-o", "json"}},
	{Name: "agents-one", Who: "person", Args: []string{"vault", "agents", "work"}},
	{Name: "agents-set", Who: "person", Args: []string{"vault", "-y", "agents", "work", "ask"}},
	{Name: "agents-set-gui", Who: "gui", Args: []string{"vault", "-y", "agents", "business", "use"}},
	{Name: "agents-set-json", Who: "person", Args: []string{"vault", "-y", "agents", "work", "never", "-o", "json"}},
	{Name: "agents-set-agent", Who: "agent", Args: []string{"vault", "-y", "agents", "work", "never"}},
	{Name: "agents-set-bad", Who: "person", Args: []string{"vault", "-y", "agents", "work", "maybe"}},
	{Name: "agents-set-novault", Who: "person", Args: []string{"vault", "-y", "agents", "other", "use"}},
	{Name: "agents-set-n", Who: "person", Args: []string{"vault", "-n", "agents", "work", "never"}},
	{Name: "agents-set-noyes", Who: "program", Args: []string{"vault", "agents", "work", "never"}},
	{Name: "agents-set-protected", Who: "person", Args: []string{"vault", "-y", "agents", "personal", "use"}},
	{Name: "agents-set-protected-never", Who: "person", Args: []string{"vault", "-y", "agents", "personal", "never"}},
	// policy
	{Name: "policy-list-set", Who: "person", Extra: "policy", Args: []string{"vault", "policy"}},
	{Name: "policy-set-ask-work", Who: "person", Extra: "policy", Args: []string{"vault", "-y", "policy", "work", "keys", "ask"}},
	{Name: "policy-list", Who: "person", Args: []string{"vault", "policy"}},
	{Name: "policy-list-json", Who: "person", Args: []string{"vault", "policy", "-o", "json"}},
	{Name: "policy-one", Who: "person", Args: []string{"vault", "policy", "work"}},
	{Name: "policy-one-bad", Who: "person", Args: []string{"vault", "policy", "other"}},
	{Name: "policy-set-tk", Who: "person", Args: []string{"vault", "-y", "policy", "work", "test-keys", "allow"}},
	{Name: "policy-set-keys", Who: "person", Args: []string{"vault", "-y", "policy", "work", "keys", "allow-except-live"}},
	{Name: "policy-set-ask", Who: "person", Args: []string{"vault", "-y", "policy", "business", "test-keys", "ask"}},
	{Name: "policy-set-json", Who: "person", Args: []string{"vault", "-y", "policy", "work", "test-keys", "allow", "-o", "json"}},
	{Name: "policy-set-bad", Who: "person", Args: []string{"vault", "-y", "policy", "work", "keys", "allow"}},
	{Name: "policy-set-bad2", Who: "person", Args: []string{"vault", "-y", "policy", "work", "colours", "allow"}},
	{Name: "policy-set-agent", Who: "agent", Args: []string{"vault", "-y", "policy", "work", "test-keys", "allow"}},
	{Name: "policy-set-novault", Who: "person", Args: []string{"vault", "-y", "policy", "other", "test-keys", "allow"}},
	{Name: "policy-set-n", Who: "person", Args: []string{"vault", "-n", "policy", "work", "test-keys", "allow"}},
	{Name: "policy-set-two", Who: "person", Args: []string{"vault", "-y", "policy", "work", "test-keys"}},
	// add
	{Name: "add-json-gui", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--user", "nina@example.com", "--domain", "new.example.com", "--domain", "www.new.example.com"}, Stdin: `{"password": "pw-new-1", "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "note": "two\nlines \"quoted\" and 'single'"}`},
	{Name: "add-json-agent", Who: "agent", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": "tok-new-2"}`},
	{Name: "add-json-program-noyes", Who: "program", Args: []string{"vault", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": "tok-new-2"}`},
	{Name: "add-json-n", Who: "gui", Args: []string{"vault", "-n", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": "tok-new-2"}`},
	{Name: "add-json-output", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "-o", "json"}, Stdin: `{"password": "tok-new-2"}`},
	{Name: "add-json-note-only", Who: "gui", Args: []string{"vault", "-y", "add", "work/memo", "--stdin", "json"}, Stdin: `{"note": "just a note"}`},
	{Name: "add-json-empty", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{}`},
	{Name: "add-json-badtotp", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": "pw", "totp": "not-base32!"}`},
	{Name: "add-json-otpauth", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": "pw", "totp": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60"}`},
	{Name: "add-json-unknown", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": "pw", "colour": "red"}`},
	{Name: "add-json-invalid", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": `},
	{Name: "add-json-wrongtype", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": 5}`},
	{Name: "add-json-null", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": null}"},
	{Name: "add-json-seq", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": [\"a\"]}"},
	{Name: "add-json-map", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": {\"a\": 1}}"},
	{Name: "add-json-bool", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"note\": true}"},
	{Name: "add-json-float", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"note\": -1.5e3}"},
	{Name: "add-json-trailing", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"pw\"} x"},
	{Name: "add-json-colon", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\" \"pw\"}"},
	{Name: "add-json-comma", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"pw\",}"},
	{Name: "add-json-notobject", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "[\"pw\"]"},
	{Name: "add-json-string", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "\"pw\""},
	{Name: "add-json-emptyin", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: ""},
	{Name: "add-json-keynum", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{1: \"pw\"}"},
	{Name: "add-json-sep", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"pw\" \"note\": \"n\"}"},
	{Name: "add-json-dup", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"a\", \"password\": \"b\"}"},
	{Name: "add-json-eofobj", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"pw\""},
	{Name: "add-json-eofstr", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"pw"},
	{Name: "add-json-ctrl", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"p\x01w\"}"},
	{Name: "add-json-escape", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"p\\u00e9\\n\\\"w\\\\\"}"},
	{Name: "add-json-badesc", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"p\\qw\"}"},
	{Name: "add-json-sites", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"pw\", \"sites\": \"a\"}"},
	{Name: "add-json-sitesnum", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"password\": \"pw\", \"sites\": [1]}"},
	{Name: "add-json-multiline", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\n  \"password\": 5\n}"},
	{Name: "add-json-unicode", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: "{\"pässword\": \"pw\"}"},
	{Name: "add-json-bound", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--domain", "a.example.com"}, Stdin: `{"password": "pw", "vault": "other", "name": "x", "sites": ["evil.example.com"]}`},
	{Name: "add-pipe", Who: "program", Args: []string{"vault", "-y", "add", "work/piped"}, Stdin: "pw-piped\r\n\n"},
	{Name: "add-terminal", Who: "person", Args: []string{"vault", "-y", "add", "work/typed"}, Stdin: "typed-pw\n"},
	{Name: "add-replace-agent", Who: "agent", Args: []string{"vault", "-y", "add", "work/token", "--stdin", "json"}, Stdin: `{"password": "x"}`},
	{Name: "add-replace-gui-keep", Who: "gui", Args: []string{"vault", "-y", "add", "work/site", "--stdin", "json"}, Stdin: `{"note": "a new note"}`},
	{Name: "add-replace-gui-sites", Who: "gui", Args: []string{"vault", "-y", "add", "work/asks", "--stdin", "json", "--user", "bea", "--domain", "other.example.com"}, Stdin: `{"password": "pw-asks-2"}`},
	{Name: "add-replace-targets", Who: "gui", Args: []string{"vault", "-y", "add", "work/token", "--stdin", "json"}, Stdin: `{"password": "tok-2"}`},
	{Name: "add-replace-n", Who: "gui", Args: []string{"vault", "-n", "add", "work/token", "--stdin", "json"}, Stdin: `{"password": "tok-2"}`},
	{Name: "add-bad-domain", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--domain", "localhost"}, Stdin: `{"password": "pw"}`},
	{Name: "add-bad-domain2", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--domain", "https://a.example.com"}, Stdin: `{"password": "pw"}`},
	{Name: "add-bad-user", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--user", "a\tb"}, Stdin: `{"password": "pw"}`},
	{Name: "add-novault", Who: "gui", Args: []string{"vault", "-y", "add", "other/new", "--stdin", "json"}, Stdin: `{"password": "pw"}`},
	{Name: "add-badname", Who: "gui", Args: []string{"vault", "-y", "add", "work/.hidden", "--stdin", "json"}, Stdin: `{"password": "pw"}`},
	{Name: "add-field", Who: "gui", Args: []string{"vault", "-y", "add", "work/new:user", "--stdin", "json"}, Stdin: `{"password": "pw"}`},
	{Name: "add-uses-gui", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--uses", "run,http"}, Stdin: `{"password": "pw"}`},
	{Name: "add-uses-agent", Who: "agent", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--uses", "run"}, Stdin: `{"password": "pw"}`},
	{Name: "add-uses-bad", Who: "gui", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json", "--uses", "fly"}, Stdin: `{"password": "pw"}`},
	{Name: "add-protected-gui", Who: "gui", Args: []string{"vault", "-y", "add", "personal/new", "--stdin", "json"}, Stdin: `{"password": "pw-personal"}`},
	{Name: "add-protected-uses", Who: "gui", Args: []string{"vault", "-y", "add", "personal/new", "--stdin", "json", "--uses", "http"}, Stdin: `{"password": "pw-personal"}`},
	{Name: "add-protected-replace", Who: "guiopen", Args: []string{"vault", "-y", "add", "personal/bank", "--stdin", "json"}, Stdin: `{"note": "added note"}`},
	{Name: "add-backup", Who: "gui", Extra: "backup", Args: []string{"vault", "-y", "add", "work/new", "--stdin", "json"}, Stdin: `{"password": "pw-backed"}`},
	// target
	{Name: "target-key", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1:~/app/.env:API_TOKEN", "--restart", "systemctl --user restart app"}},
	{Name: "target-whole", Who: "gui", Args: []string{"vault", "-y", "target", "work/token", "server1:/etc/credstore/app/token"}},
	{Name: "target-replace", Who: "person", Args: []string{"vault", "-y", "target", "work/deploy", "server:/srv/app/.env:OTHER_TOKEN"}},
	{Name: "target-second", Who: "person", Args: []string{"vault", "-y", "target", "work/deploy", "box2:/srv/app/.env:API_TOKEN"}},
	{Name: "target-json", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1:~/app/.env:API_TOKEN", "-o", "json"}},
	{Name: "target-n", Who: "person", Args: []string{"vault", "-n", "target", "work/token", "server1:~/app/.env:API_TOKEN"}},
	{Name: "target-noyes", Who: "program", Args: []string{"vault", "target", "work/token", "server1:~/app/.env:API_TOKEN"}},
	{Name: "target-bad-nofile", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1"}},
	{Name: "target-bad-relative", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1:app/.env:KEY"}},
	{Name: "target-bad-dots", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1:/srv/../etc/x:KEY"}},
	{Name: "target-bad-key", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1:/srv/.env:lower"}},
	{Name: "target-bad-folder", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1:/srv/"}},
	{Name: "target-bad-quote", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "server1:/srv/a'b"}},
	{Name: "target-bad-device", Who: "person", Args: []string{"vault", "-y", "target", "work/token", "bad host:/srv/x"}},
	{Name: "target-nosuch", Who: "person", Args: []string{"vault", "-y", "target", "work/nosuch", "server1:/srv/x"}},
	{Name: "target-protected", Who: "person", Args: []string{"vault", "-y", "target", "personal/bank", "server1:/srv/x"}},
	{Name: "target-agent", Who: "agent", Args: []string{"vault", "-y", "target", "work/token", "server1:/srv/x"}},
	{Name: "target-agent-policy", Who: "agent", Extra: "policy", Args: []string{"vault", "-y", "target", "work/token", "server1:/srv/x:TOKEN"}},
	{Name: "target-agent-policy-router", Who: "agent", Extra: "policy", Args: []string{"vault", "-y", "target", "work/router", "server1:/srv/x"}},
	{Name: "target-remove", Who: "person", Args: []string{"vault", "-y", "target", "work/deploy", "server:/srv/app/.env", "--remove"}},
	{Name: "target-remove-key", Who: "agent", Args: []string{"vault", "-y", "target", "work/deploy", "server:/srv/app/.env:API_TOKEN", "--remove"}},
	{Name: "target-remove-none", Who: "person", Args: []string{"vault", "-y", "target", "work/deploy", "server:/srv/other", "--remove"}},
	{Name: "target-remove-n", Who: "person", Args: []string{"vault", "-n", "target", "work/deploy", "server:/srv/app/.env", "--remove"}},
	{Name: "target-remove-bare", Who: "person", Args: []string{"vault", "-y", "target", "work/deploy", "server", "--remove"}},
	// push and rotate
	{Name: "push-person", Who: "person", Extra: "push", Args: []string{"vault", "-y", "push", "work/token"}},
	{Name: "push-site", Who: "person", Extra: "push", Args: []string{"vault", "-y", "push", "work/site"}},
	{Name: "push-site-json", Who: "gui", Extra: "push", Args: []string{"vault", "-y", "push", "work/site", "-o", "json"}},
	{Name: "push-token-json", Who: "gui", Extra: "push", Args: []string{"vault", "-y", "push", "work/token", "-o", "json"}},
	{Name: "push-agent", Who: "agent", Extra: "push", Args: []string{"vault", "push", "work/site"}},
	{Name: "push-agent-asks", Who: "agent", Extra: "push", Args: []string{"vault", "-y", "push", "work/asks"}},
	{Name: "push-program", Who: "program", Extra: "push", Args: []string{"vault", "push", "work/site"}},
	{Name: "push-n", Who: "person", Extra: "push", Args: []string{"vault", "-n", "push", "work/site"}},
	{Name: "push-noyes", Who: "gui", Extra: "push", Args: []string{"vault", "push", "work/site"}},
	{Name: "push-notargets", Who: "person", Extra: "push", Args: []string{"vault", "-y", "push", "work/router"}},
	{Name: "push-nosuch", Who: "person", Extra: "push", Args: []string{"vault", "-y", "push", "work/nosuch"}},
	{Name: "rotate-site", Who: "person", Extra: "push", Args: []string{"vault", "-y", "rotate", "work/site"}},
	{Name: "rotate-token", Who: "gui", Extra: "push", Args: []string{"vault", "-y", "rotate", "work/token"}},
	{Name: "rotate-json", Who: "gui", Extra: "push", Args: []string{"vault", "-y", "rotate", "work/site", "-o", "json"}},
	{Name: "rotate-agent", Who: "agent", Extra: "push", Args: []string{"vault", "-y", "rotate", "work/site"}},
	{Name: "rotate-n", Who: "person", Extra: "push", Args: []string{"vault", "-n", "rotate", "work/site"}},
	{Name: "rotate-notargets", Who: "person", Extra: "push", Args: []string{"vault", "-y", "rotate", "work/router"}},
	// find
	{Name: "find-list", Who: "person", Extra: "find", Args: []string{"vault", "find", "work/token", "--key", "API_TOKEN"}},
	{Name: "find-add", Who: "person", Extra: "find", Args: []string{"vault", "-y", "find", "work/token", "--key", "API_TOKEN", "--add"}},
	{Name: "find-add-n", Who: "person", Extra: "find", Args: []string{"vault", "-n", "find", "work/token", "--key", "API_TOKEN", "--add"}},
	{Name: "find-add-asked", Who: "person", Extra: "find", Args: []string{"vault", "find", "work/token", "--key", "API_TOKEN", "--add"}, Stdin: "y\n"},
	{Name: "find-add-gui", Who: "gui", Extra: "find", Args: []string{"vault", "find", "work/token", "--key", "API_TOKEN", "--add"}},
	{Name: "find-add-agent", Who: "agent", Extra: "find", Args: []string{"vault", "-y", "find", "work/token", "--key", "API_TOKEN", "--add"}},
	{Name: "find-json", Who: "gui", Extra: "find", Args: []string{"vault", "find", "work/token", "--key", "API_TOKEN", "-o", "json"}},
	{Name: "find-none", Who: "person", Extra: "find", Args: []string{"vault", "find", "work/token", "--key", "NOT_SET"}},
	{Name: "find-badkey", Who: "person", Extra: "find", Args: []string{"vault", "find", "work/token", "--key", "api_token"}},
	{Name: "find-nosuch", Who: "person", Extra: "find", Args: []string{"vault", "-y", "find", "work/nosuch", "--key", "API_TOKEN", "--add"}},
	{Name: "find-fleet", Who: "person", Extra: "find-fleet", Args: []string{"vault", "find", "work/token", "--key", "API_TOKEN"}},
	{Name: "find-fleet-add", Who: "gui", Extra: "find-fleet", Args: []string{"vault", "-y", "find", "work/token", "--key", "API_TOKEN", "--add"}},
	// remove
	{Name: "remove-y", Who: "person", Args: []string{"vault", "-y", "remove", "work/old"}},
	{Name: "remove-agent", Who: "agent", Args: []string{"vault", "-y", "remove", "work/old"}},
	{Name: "remove-gui", Who: "gui", Args: []string{"vault", "-y", "remove", "work/token"}},
	{Name: "remove-json", Who: "person", Args: []string{"vault", "-y", "remove", "work/old", "-o", "json"}},
	{Name: "remove-n", Who: "person", Args: []string{"vault", "-n", "remove", "work/old"}},
	{Name: "remove-noyes", Who: "program", Args: []string{"vault", "remove", "work/old"}},
	{Name: "remove-nosuch", Who: "person", Args: []string{"vault", "-y", "remove", "work/nosuch"}},
	{Name: "remove-field", Who: "person", Args: []string{"vault", "-y", "remove", "work/old:user"}},
	{Name: "remove-protected", Who: "person", Args: []string{"vault", "-y", "remove", "personal/bank"}},
	// answer
	{Name: "answer-allow", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "-", "allow"}},
	{Name: "answer-hour", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "-", "hour"}},
	{Name: "answer-deny", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "-", "deny"}},
	{Name: "answer-uses-allow", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "1111111111111111", "-", "allow"}},
	{Name: "answer-uses-hour", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "1111111111111111", "-", "hour"}},
	{Name: "answer-uses-deny", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "1111111111111111", "-", "deny"}},
	{Name: "answer-closed", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "2222222222222222", "-", "allow"}},
	{Name: "answer-answered", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "3333333333333333", "-", "allow"}},
	{Name: "answer-bad", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "-", "maybe"}},
	{Name: "answer-code", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "123456", "allow"}},
	{Name: "answer-badid", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "0123", "-", "allow"}},
	{Name: "answer-noid", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "aaaaaaaaaaaaaaaa", "-", "allow"}},
	{Name: "answer-person", Who: "person", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "-", "allow"}},
	{Name: "answer-agent", Who: "agent", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "-", "allow"}},
	{Name: "answer-uses-protected", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "4444444444444444", "-", "allow"}},
	{Name: "answer-json", Who: "gui", Extra: "requests", Args: []string{"vault", "answer", "0123456789abcdef", "-", "deny", "-o", "json"}},
}

// changeRecorded is a line as lmice-rust answered it.
type changeRecorded struct {
	changeLine
	Exit                 int
	Out, Err, Log, Files string
	Differs              string `json:",omitempty"`
}

// useRequests writes the owner's requests answer's lines answer, made
// now (lmice says how long ago one was asked): a use of work/asks, a
// change of work/token's uses, one closed long ago, one answered, and a
// change of a protected vault's secret.
func useRequests(t *testing.T, home string) {
	t.Helper()
	dir := filepath.Join(home, ".local", "state", "linuxmice", "vault", "requests")
	now := time.Now().Unix()
	at, open, closed := now-630, now+7230, now-3600
	for id, text := range map[string]string{
		"0123456789abcdef": fmt.Sprintf(`{"id":"0123456789abcdef","secret":"work/asks","purpose":"a one-time code","via":"Claude","at":%d,"answer":"","expires":%d}`, at, open),
		"1111111111111111": fmt.Sprintf(`{"id":"1111111111111111","secret":"work/token","purpose":"let agents use work/token for: run, http, code (was: run, http). Unknown kind of key. Advice: Allow only if you asked an agent for this today.","via":"a program","at":%d,"answer":"","kind":"uses","change":"run,http,code","expires":%d}`, at, open),
		"2222222222222222": fmt.Sprintf(`{"id":"2222222222222222","secret":"work/asks","purpose":"a one-time code","via":"Claude","at":%d,"answer":"","expires":%d}`, closed-120, closed),
		"3333333333333333": fmt.Sprintf(`{"id":"3333333333333333","secret":"work/asks","purpose":"a one-time code","via":"Claude","at":%d,"answer":"deny","expires":%d}`, at, open),
		"4444444444444444": fmt.Sprintf(`{"id":"4444444444444444","secret":"personal/bank","purpose":"let agents use personal/bank for: http","via":"Claude","at":%d,"answer":"","kind":"uses","change":"http","expires":%d}`, at, open),
	} {
		writeAt(t, filepath.Join(dir, id+".json"), text)
	}
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

var (
	changeRotateStamp = regexp.MustCompile(`bak-rotate-\d{8}-\d{6}`)
	changeRandom      = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
)

// changeNorm is useNorm, with this device's name, a target's backup stamp
// and a rotated value as words.
func changeNorm(text, home string) string {
	text = useNorm(text, home)
	if this := platform.DeviceName(""); len(this) > 2 {
		text = regexp.MustCompile(`\b`+regexp.QuoteMeta(this)+`\b`).ReplaceAllString(text, "THIS-DEVICE")
	}
	text = changeRotateStamp.ReplaceAllString(text, "bak-rotate-STAMP")
	return changeRandom.ReplaceAllString(text, "RANDOM")
}

// changeTemplate is the made-up vault the lines start from, with one
// secret more: work/deploy, copied to a server (its plain part has
// targets; its sealed part is never opened by these lines).
func changeTemplate(t *testing.T) string {
	t.Helper()
	template := useTemplateHome(t)
	dir := filepath.Join(template, "home", ".local", "share", "linuxmice", "vault", "work")
	writeAt(t, filepath.Join(dir, "deploy.toml"), "kind = \"token\"\nuser = \"\"\ndomains = []\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nuses = [\"http\"]\n\n[[targets]]\ndevice = \"server\"\nfile = \"/srv/app/.env\"\nkey = \"API_TOKEN\"\nrestart = \"systemctl restart app\"\n")
	writeAt(t, filepath.Join(dir, "deploy.age"), "not opened by these lines\n")
	// A stand-in ssh: it runs the remote command here, in the device's
	// home of its own (.remote in the line's home), as a server reached by
	// its SSH alias would.
	writeAt(t, filepath.Join(template, "bin", "ssh"), "#!/bin/sh\nfor a; do last=$a; done\nHOME=\"$HOME/.remote\" exec sh -c \"$last\"\n")
	if err := os.Chmod(filepath.Join(template, "bin", "ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A made-up backup key beside the home, for the lines whose vault.toml
	// names it (extra "backup").
	if out, err := exec.Command("age-keygen", "-o", filepath.Join(template, "backup.key")).CombinedOutput(); err != nil {
		t.Fatalf("age-keygen: %v %s", err, out)
	}
	return template
}

// changeHomes makes one line's homes: base, what it starts from (the
// made-up vault, with the owner's requests when extra says so), and run,
// a copy of it the line runs in.
func changeHomes(t *testing.T, template, extra string) (base, run string) {
	t.Helper()
	base = filepath.Join(t.TempDir(), "base")
	copyTree(t, filepath.Join(template, "home"), base)
	switch extra {
	case "requests":
		useRequests(t, base)
	case "backup":
		out, err := exec.Command("age-keygen", "-y", filepath.Join(template, "backup.key")).Output()
		if err != nil {
			t.Fatal(err)
		}
		writeAt(t, filepath.Join(base, ".config", "linuxmice", "vault.toml"), "vaults = [\"personal\", \"business\", \"work\"]\nbackup_recipient = \""+strings.TrimSpace(string(out))+"\"\n\n[agents]\nbusiness = \"never\"\n")
	case "push":
		// work/token is copied to a server (srv1, by its SSH alias), to this
		// device, to a file that is missing and to a device nobody knows;
		// work/site only where it can be written.
		this := platform.DeviceName("")
		writeAt(t, filepath.Join(base, ".config", "linuxmice", "attention.toml"), "[[server]]\nname = \"srv1\"\nssh = \"srv1-alias\"\n")
		data := filepath.Join(base, ".local", "share", "linuxmice", "vault", "work")
		targets := func(ts ...[4]string) string {
			var b strings.Builder
			for _, t := range ts {
				fmt.Fprintf(&b, "\n[[targets]]\ndevice = %q\nfile = %q\nkey = %q\nrestart = %q\n", t[0], t[1], t[2], t[3])
			}
			return b.String()
		}
		writeAt(t, filepath.Join(data, "token.toml"), "kind = \"token\"\nuser = \"\"\ndomains = [\"api.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nuses = [\"run\", \"http\"]\n"+targets(
			[4]string{"srv1", "~/app/.env", "API_TOKEN", "echo restarted app"},
			[4]string{"srv1", "~/cred/token", "", ""},
			[4]string{this, "~/.remote/local.env", "TOKEN", ""},
			[4]string{"srv1", "~/missing/.env", "API_TOKEN", ""},
			[4]string{"nosuch", "/srv/x", "", ""}))
		writeAt(t, filepath.Join(data, "site.toml"), "kind = \"login\"\nuser = \"alice@example.com\"\ndomains = [\"example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nhas_totp = true\n"+targets(
			[4]string{"srv1", "~/app/.env", "SITE_PASSWORD", ""},
			[4]string{this, "~/.remote/local.env", "SITE_PASSWORD", "echo restarted here"}))
		writeAt(t, filepath.Join(data, "asks.toml"), "kind = \"login\"\nuser = \"bob\"\ndomains = [\"ask.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nask = true\nhas_totp = true\nuses = [\"fill\", \"code\", \"http\", \"run\"]\n"+targets(
			[4]string{"srv1", "~/app/.env", "ASKS", ""}))
		remote := filepath.Join(base, ".remote")
		writeAt(t, filepath.Join(remote, "app", ".env"), "A=1\nAPI_TOKEN=old-token\nB=2\n")
		writeAt(t, filepath.Join(remote, "local.env"), "TOKEN=old\n")
		if err := os.MkdirAll(filepath.Join(remote, "cred"), 0o700); err != nil {
			t.Fatal(err)
		}
	case "policy":
		writeAt(t, filepath.Join(base, ".config", "linuxmice", "vault.toml"), "vaults = [\"personal\", \"business\", \"work\"]\nbackup_recipient = \"\"\n\n[agents]\nbusiness = \"never\"\n\n[test_keys]\nwork = \"allow-except-live\"\n")
	case "find", "find-fleet":
		// Settings files in the checkouts' folder and in apps' own folders,
		// one of them a target of work/token already; with find-fleet a
		// fleet file names a second device this one has no key for.
		this := platform.DeviceName("")
		for file, text := range map[string]string{
			"Documents/github/app1/.env":  "A=1\nAPI_TOKEN=one\n",
			"Documents/github/App0/.env":  "API_TOKEN=two\n",
			"Documents/github/Zed/.env":   "API_TOKEN=last\n",
			"Documents/github/app2/.env":  "OTHER=1\n",
			"Documents/github/app3/x.env": "API_TOKEN=three\n",
			".config/svc/.env":            "API_TOKEN=four\n",
			".config/svc/extra.env":       "API_TOKEN=five\n",
			".config/svc/old.env.bak":     "API_TOKEN=six\n",
		} {
			writeAt(t, filepath.Join(base, filepath.FromSlash(file)), text)
		}
		writeAt(t, filepath.Join(base, ".local", "share", "linuxmice", "vault", "work", "token.toml"), "kind = \"token\"\nuser = \"\"\ndomains = [\"api.example.com\"]\nadded = \"2026-01-02\"\nchanged = \"2026-01-02\"\nuses = [\"run\", \"http\"]\n\n[[targets]]\ndevice = \""+this+"\"\nfile = \"~/.config/svc/.env\"\nkey = \"API_TOKEN\"\nrestart = \"\"\n")
		if extra == "find-fleet" {
			fleet := filepath.Join(base, ".config", "linuxmice", "fleet.toml")
			writeAt(t, fleet, "schema_version = 1\n\n[[devices]]\nid = \""+this+"\"\ntarget = \"u@localhost\"\n\n[[devices]]\nid = \"box2\"\ntarget = \"u@192.0.2.10\"\n")
			if err := os.Chmod(fleet, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	run = filepath.Join(t.TempDir(), "run")
	copyTree(t, base, run)
	return base, run
}

var (
	changeRequestID = regexp.MustCompile(`[0-9a-f]{16}`)
	changeBak       = regexp.MustCompile(`\.bak-\d{4}-\d\d-\d\d`)
	changeStamp     = regexp.MustCompile(`\d{4}-\d\d-\d\d-\d{10}`)
	changeTime      = regexp.MustCompile(`\b1[7-9]\d{8}\b|\b[2-4]\d{9}\b`)
	changeDate      = regexp.MustCompile(`"20\d\d-\d\d-\d\d"`)
)

// changedFiles are the vault's files under run that are not base's (new,
// changed or gone; keys and sealed secrets left out), each with its mode
// and text, a request's id and times and a written date as words.
// sealedText is what a sealed file holds, opened with the made-up keys:
// the vault's own (a protected vault's as the GUI would hand it over) and
// the backup key when there is one, each that opens it named.
func sealedText(t *testing.T, template, run, rel, path string) string {
	t.Helper()
	parts := strings.Split(filepath.ToSlash(rel), "/")
	v := ""
	for i, part := range parts {
		if part == "vault" && i+1 < len(parts) {
			v = parts[i+1]
		}
	}
	keys := []struct{ name, path string }{
		{v, filepath.Join(run, ".config", "linuxmice", "vault", v+".key")},
		{v, filepath.Join(template, "opened-"+v+".key")},
		{"backup", filepath.Join(template, "backup.key")},
	}
	var opens []string
	plain := ""
	for _, k := range keys {
		if _, err := os.Stat(k.path); err != nil {
			continue
		}
		out, err := exec.Command("age", "-d", "-i", k.path, path).Output()
		if err != nil {
			continue
		}
		opens = append(opens, k.name)
		plain = string(out)
	}
	if len(opens) == 0 {
		return "(sealed; no made-up key opens it)\n"
	}
	return "(sealed; opens with " + strings.Join(opens, ", ") + ")\n" + plain
}

func changedFiles(t *testing.T, template, base, run string) string {
	t.Helper()
	list := func(root string) map[string]string {
		out := map[string]string{}
		for _, place := range []string{".config/linuxmice", ".local/share/linuxmice/vault", ".local/state/linuxmice/vault", ".remote"} {
			filepath.WalkDir(filepath.Join(root, place), func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				rel, _ := filepath.Rel(root, path)
				if strings.HasSuffix(rel, ".key") || strings.HasSuffix(rel, "gui-proof") {
					return nil
				}
				out[rel] = path
				return nil
			})
		}
		return out
	}
	before, after := list(base), list(run)
	var names []string
	for rel := range before {
		names = append(names, rel)
	}
	for rel := range after {
		if _, ok := before[rel]; !ok {
			names = append(names, rel)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, rel := range names {
		path, ok := after[rel]
		if !ok {
			fmt.Fprintf(&b, "== gone %s\n", changeStamp.ReplaceAllString(rel, "STAMP"))
			continue
		}
		raw, _ := os.ReadFile(path)
		if old, err := os.ReadFile(before[rel]); err == nil && bytes.Equal(old, raw) {
			continue
		}
		info, _ := os.Stat(path)
		text := string(raw)
		shown := changeBak.ReplaceAllString(changeStamp.ReplaceAllString(rel, "STAMP"), ".bak-DATE")
		if strings.Contains(rel, ".age") {
			text = sealedText(t, template, run, rel, path)
		}
		if strings.Contains(rel, "/requests/") {
			shown = changeRequestID.ReplaceAllString(shown, "ID")
			text = changeRequestID.ReplaceAllString(text, "ID")
		}
		text = changeTime.ReplaceAllString(text, "TIME")
		text = changeDate.ReplaceAllString(text, `"DATE"`)
		fmt.Fprintf(&b, "== %o %s\n%s", info.Mode().Perm(), shown, text)
		if !strings.HasSuffix(text, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String()
}

// TestRecordLinuxVaultChanges records changeLines from the lmice-rust in
// RECORD_RUST_LMICE (a build whose vault still answers them), with the
// lmice-go in RECORD_GO_LMICE for what it hands over, into
// testdata/linux/changes.json.
func TestRecordLinuxVaultChanges(t *testing.T) {
	recordedUmask(t)
	rust, goBin := os.Getenv("RECORD_RUST_LMICE"), os.Getenv("RECORD_GO_LMICE")
	if rust == "" || goBin == "" {
		t.Skip("RECORD_RUST_LMICE and RECORD_GO_LMICE name no programs")
	}
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("script(1) is not installed")
	}
	template := changeTemplate(t)
	modules := filepath.Join(t.TempDir(), "modules.toml")
	writeAt(t, modules, "on = [\"vault\"]\n")
	var recorded []changeRecorded
	for _, line := range changeLines {
		base, home := changeHomes(t, template, line.Extra)
		env := []string{"PATH=" + filepath.Join(template, "bin") + ":/usr/bin:/bin", "HOME=" + home, "USER=alice", "LINUXMICE_GO_BIN=" + goBin, "LINUXMICE_AUDIT_LOG=" + filepath.Join(home, "audit.jsonl"), "LINUXMICE_MODULES_CONFIG=" + modules, "LMICE_VAULT_WAIT_SECONDS=1", "LMICE_FLEET=/nonexistent"}
		stdin := line.Stdin
		switch line.Who {
		case "agent":
			env = append(env, "CLAUDECODE=1")
		case "gui":
			env = append(env, "LMICE_VIA=gui", "LMICE_GUI_PROOF="+useGUIProof)
		case "guiopen":
			env = append(env, "LMICE_VIA=gui", "LMICE_GUI_PROOF="+useGUIProof, "LMICE_VAULT_OPENED=personal")
			key, err := os.ReadFile(filepath.Join(template, "opened-personal.key"))
			if err != nil {
				t.Fatal(err)
			}
			stdin = string(key) + stdin
		}
		var out, errOut bytes.Buffer
		var cmd *exec.Cmd
		stderrFile := filepath.Join(t.TempDir(), "stderr")
		if line.Who == "person" {
			// A person at a terminal: script(1)'s, stderr to a file.
			quoted := make([]string, len(line.Args)+1)
			quoted[0] = shq(rust)
			for i, a := range line.Args {
				quoted[i+1] = shq(a)
			}
			cmd = exec.Command("script", "-qec", strings.Join(quoted, " ")+" 2>"+shq(stderrFile), "/dev/null")
		} else {
			cmd = exec.Command(rust, line.Args...)
			cmd.Stderr = &errOut
		}
		cmd.Env = env
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Stdout = &out
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("%s: %v", line.Name, err)
		}
		said := errOut.String()
		shown := out.String()
		if line.Who == "person" {
			raw, _ := os.ReadFile(stderrFile)
			said = string(raw)
			shown = strings.ReplaceAll(shown, "\r", "")
			// script(1) echoes what was typed at the terminal.
			shown = strings.TrimPrefix(shown, strings.ReplaceAll(stdin, "\r", ""))
		}
		recorded = append(recorded, changeRecorded{changeLine: line, Exit: code,
			Out: changeNorm(shown, home), Err: changeNorm(said, home), Log: changeNorm(changeLog(t, home), home),
			Files: changeNorm(changedFiles(t, template, base, home), home)})
	}
	raw, err := json.MarshalIndent(recorded, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join("testdata", "linux", "changes.json"), string(raw)+"\n")
}

// changeLog is the change log as useLog reads it, without the state
// folder's listing (the files are compared whole).
func changeLog(t *testing.T, home string) string {
	t.Helper()
	log := useLog(t, home)
	if i := strings.LastIndex(log, "\n"); i >= 0 {
		return log[:i+1]
	}
	return ""
}

// Every recorded line of the changing verbs gives the same output,
// stderr, exit code, change log and written files from lmice-go (a line
// marked differs is lmice-go's own answer, on purpose; why is in it).
func TestLinuxVaultChangesAnswerAsTheRustLmiceDid(t *testing.T) {
	recordedUmask(t)
	raw, err := os.ReadFile(filepath.Join("testdata", "linux", "changes.json"))
	if err != nil {
		t.Skip("nothing recorded yet")
	}
	var cases []changeRecorded
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	template := changeTemplate(t)
	// The vault package alone reaches this device only; lmice-go's main
	// reaches the fleet and the servers (reach.go's vaultShellOn, with its
	// own test). Here srv1 is attention.toml's server, through the
	// stand-in ssh, and another device is what the fleet says without its
	// key.
	shellOn := ShellOn
	t.Cleanup(func() { ShellOn = shellOn })
	ShellOn = func(device, script string) (*exec.Cmd, error) {
		switch device {
		case "srv1":
			return exec.Command("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "srv1-alias", "sh -c "+ShellPath(script)), nil
		case platform.DeviceName(""):
			return shellOn(device, script)
		}
		return nil, fmt.Errorf("fleet private key is missing: %s; the first `lmice fleet join NAME --target USER@HOST` makes it", filepath.Join(os.Getenv("HOME"), ".local", "state", "linuxmice", "fleet", "id_ed25519"))
	}
	// A find's fleet the same way (reach.go's, with its own test): this
	// device, and box2 when the line's fleet file names it.
	devices, runOn := FleetDevices, RunOn
	t.Cleanup(func() { FleetDevices, RunOn = devices, runOn })
	FleetDevices = func() []string {
		if fileExists(filepath.Join(os.Getenv("HOME"), ".config", "linuxmice", "fleet.toml")) {
			return []string{platform.DeviceName(""), "box2"}
		}
		return devices()
	}
	RunOn = func(device, script string, timeout time.Duration) (string, error) {
		if device == "box2" {
			_, err := ShellOn(device, script)
			return "", err
		}
		return runOn(device, script, timeout)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.Exit == 2 && strings.HasPrefix(c.Err, "error: invalid value") {
				t.Skip("the Rust lmice's clap refuses it before lmice-go is started")
			}
			t.Setenv("LMICE_VAULT_WAIT_SECONDS", "1")
			t.Setenv("PATH", filepath.Join(template, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
			base, home := changeHomes(t, template, c.Extra)
			stdin := asWho(t, c.Who, template) + c.Stdin
			out, said, code := runUse(t, home, c.Who, c.Args, stdin)
			if out = changeNorm(out, home); out != c.Out {
				t.Errorf("stdout:\n%q\nthe Rust lmice's:\n%q", out, c.Out)
			}
			if said = changeNorm(said, home); said != c.Err {
				t.Errorf("stderr:\n%q\nthe Rust lmice's:\n%q", said, c.Err)
			}
			if code != c.Exit {
				t.Errorf("exit %d, the Rust lmice's %d", code, c.Exit)
			}
			if log := changeNorm(changeLog(t, home), home); log != c.Log {
				t.Errorf("change log:\n%s\nthe Rust lmice's:\n%s", log, c.Log)
			}
			if files := changeNorm(changedFiles(t, template, base, home), home); files != c.Files {
				t.Errorf("files:\n%s\nthe Rust lmice's:\n%s", files, c.Files)
			}
		})
	}
}

// Classification must not decrypt a secret whose use needs approval.
func TestPolicyDecisionRespectsAgentUseGate(t *testing.T) {
	home := vaultTestSetup(t, false)
	linuxVaultHome(t, home)
	config := filepath.Join(home, ".config", "linuxmice", "vault.toml")
	meta := filepath.Join(home, ".local", "share", "linuxmice", "vault", "work", "mail.toml")
	calls := 0
	Age = func(args []string, input []byte) ([]byte, error) {
		calls++
		return []byte("password = \"synthetic-key\"\n"), nil
	}
	for _, tc := range []struct {
		policy      string
		ask         bool
		wantDecrypt bool
	}{
		{"never", false, false},
		{"ask", false, false},
		{"use", true, false},
		{"use", false, true},
	} {
		writeAt(t, config, "vaults = [\"work\"]\n[agents]\nwork = \""+tc.policy+"\"\n[test_keys]\nwork = \"allow-except-live\"\n")
		ask := "false"
		if tc.ask {
			ask = "true"
		}
		writeAt(t, meta, "kind = \"token\"\nask = "+ask+"\n")
		calls = 0
		by, _, err := policyDecision("work", "mail")
		if err != nil {
			t.Fatalf("%s ask=%v: %v", tc.policy, tc.ask, err)
		}
		if (calls > 0) != tc.wantDecrypt || (by != "") != tc.wantDecrypt {
			t.Errorf("%s ask=%v: decrypts=%d, policy approval=%q", tc.policy, tc.ask, calls, by)
		}
	}
	// A plain part that can't be read is not taken for one that does not
	// ask: nothing is opened.
	writeAt(t, config, "vaults = [\"work\"]\n[agents]\nwork = \"use\"\n[test_keys]\nwork = \"allow-except-live\"\n")
	for _, broken := range []string{"ask = [not toml\n", "kind = \"token\"\nask = \"yes\"\n", "", "user = \"\"\nask = false\n"} {
		writeAt(t, meta, broken)
		calls = 0
		if by, _, err := policyDecision("work", "mail"); err != nil || calls != 0 || by != "" {
			t.Errorf("plain part %q: decrypts=%d, policy approval=%q, %v", broken, calls, by, err)
		}
	}
	if err := os.Remove(meta); err != nil {
		t.Fatal(err)
	}
	calls = 0
	if by, _, err := policyDecision("work", "mail"); err != nil || calls != 0 || by != "" {
		t.Errorf("no plain part: decrypts=%d, policy approval=%q, %v", calls, by, err)
	}
}
