package main

// How lmice server join reaches the server over SSH, in both of its steps:
// the owner's own and the one Windows' prompt (UAC) lets run as
// administrator.
//
// The administrator's ssh reads no file a program of the owner's account
// could change: an ssh config in %USERPROFILE%\.ssh may hold ProxyCommand,
// LocalCommand or Match exec, each a command ssh runs, so a config planted
// there by any program of the owner's would run as administrator. So every
// ssh of a join runs with -F none and its options on its command line:
//
//   - the server's name, port and account, which the owner's own step
//     resolves (ssh -G USER@HOST, an alias in his config included) and
//     passes on;
//   - the server's host key as lmice's reach pinned it (else as the
//     owner's known_hosts holds it), written into a known_hosts file of the
//     step's own: the administrator's step writes it in a folder it makes
//     in ProgramData, which only administrators may write;
//   - the identity (--identity, else the IdentityFile ssh -G names), and a
//     post-quantum key exchange alone (mlkem768x25519, sntrup761x25519), as
//     the ssh found offers it.
//
// The ssh program itself is Windows' OpenSSH by a fixed path, its folder
// as Windows names it (windowsOpenSSH), never one found through PATH.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	knownsha1 "crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// serverJoinHostAlias is the name the join's known_hosts gives the server
// (HostKeyAlias), so a line holds the key and nothing of the server's name.
const serverJoinHostAlias = "lmice-join"

var (
	// A host key as a known_hosts line holds it after the name: its type
	// and its key in base64 (60 to 6,000 base64 chars, covering post-quantum
	// composite ML-DSA-87/P-384 keys; RE2 caps {n,m} at 1000).
	serverJoinHostKeyPattern = matchOnDemand(`^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|ssh-mldsa44-ed25519|ssh-mldsa87-p384|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp(256|384)@openssh\.com) ([A-Za-z0-9+/]+={0,2})$`)
	serverJoinHostKey        = func(s string) bool {
		_, blob, ok := strings.Cut(s, " ")
		return ok && len(blob) >= 60 && len(blob) <= 6000 && serverJoinHostKeyPattern(s)
	}
	// The folder the administrator's step makes in ProgramData.
	serverJoinDirName = regexp.MustCompile(`^lmice-join-[0-9a-f]{16}$`)
	// A Windows account's SID, which may read and remove the step's result.
	serverJoinSID = regexp.MustCompile(`^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$`)
)

// serverJoinSSHProgram is Windows' OpenSSH client by its fixed path
// (windowsOpenSSH): Program Files' OpenSSH, a newer one with post-quantum
// key exchange when installed, else System32's. Never one on PATH, such as
// Git's, which knows no Windows ssh-agent.
func serverJoinSSHProgram() (string, error) {
	return windowsOpenSSH("ssh")
}

// serverJoinKex is the post-quantum key exchange the join's ssh offers,
// those of sshPQKex its ssh -Q kex lists (it reads no config); an ssh with
// none is refused. A variable: a test brings its own.
var serverJoinKex = func() (string, error) {
	program, err := serverJoinSSHProgram()
	if err != nil {
		return "", err
	}
	cmd := exec.Command(program, "-Q", "kex")
	hideWindow(cmd)
	cmd.Env = serverJoinSSHEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s -Q kex: %v", program, err)
	}
	return serverJoinPQKex(string(out), program)
}

// serverJoinPQKex picks the post-quantum ones out of ssh -Q kex's list.
func serverJoinPQKex(list, program string) (string, error) {
	offered := map[string]bool{}
	for _, k := range strings.Fields(list) {
		offered[k] = true
	}
	var pq []string
	for _, k := range sshPQKex {
		if offered[k] {
			pq = append(pq, k)
		}
	}
	if len(pq) == 0 {
		return "", fmt.Errorf("%s offers no post-quantum key exchange (mlkem768x25519 or sntrup761x25519): OpenSSH 9.0 or newer has one (lmice setup install Microsoft.OpenSSH.Preview -y); nothing was changed", program)
	}
	return strings.Join(pq, ","), nil
}

// serverJoinSSHArgs are the options of every ssh of a join, before the
// server's name: no config file, the resolved port and account, the
// identities alone, the pinned host key alone, a post-quantum key exchange,
// no forwarding and no local command.
func serverJoinSSHArgs(r serverJoinRequest) ([]string, error) {
	switch {
	case r.Host == "" || r.Port == 0 || r.User == "" || len(r.HostKeys) == 0:
		return nil, errors.New("the server was not resolved (ssh -G) and its host key not pinned: nothing was changed")
	case r.known == "":
		return nil, errors.New("the join's known_hosts was not written: nothing was changed")
	}
	kex, err := serverJoinKex()
	if err != nil {
		return nil, err
	}
	args := []string{"-F", "none"}
	for _, id := range r.Identities {
		args = append(args, "-i", id)
	}
	return append(args,
		"-o", "IdentitiesOnly=yes",
		// In double quotes and with forward slashes, as reach writes it: a
		// folder with a space in its name stays one value.
		"-o", `UserKnownHostsFile="`+filepath.ToSlash(r.known)+`"`, "-o", "GlobalKnownHostsFile=none",
		"-o", "HostKeyAlias="+serverJoinHostAlias, "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no",
		"-o", "KexAlgorithms="+kex,
		"-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
		// A security key's provider is a DLL ssh loads, named by
		// SSH_SK_PROVIDER when not here; a PKCS#11 one likewise. BatchMode:
		// ssh itself asks nothing (no passphrase, no host key, so never
		// SSH_ASKPASS); a sudo window's password is the server's question,
		// on its terminal.
		"-o", "SecurityKeyProvider=internal", "-o", "PKCS11Provider=none", "-o", "BatchMode=yes",
		"-o", "ConnectTimeout=15", "-p", strconv.Itoa(r.Port), "-l", r.User), nil
}

// serverJoinSSHEnv is the whole environment of every ssh of a join, of
// the PowerShell that opens the sudo window or asks for the administrator's
// step, and of the step's wg.exe, wireguard.exe and sc.exe
// (serverJoinProgram): an elevated process gets the
// owner's own variables (HKCU\Environment, which his programs may write),
// and ssh reads some as settings (SSH_SK_PROVIDER, SSH_ASKPASS), PowerShell
// its modules' folders (PSModulePath). Windows' OpenSSH needs SystemRoot
// and ProgramData (without the latter it ends at once, saying nothing).
func serverJoinSSHEnv() []string {
	system := windowsFolder("System")
	return []string{
		"SystemRoot=" + filepath.Dir(system),
		"ProgramData=" + windowsFolder("ProgramData"),
		"PSModulePath=" + filepath.Join(system, "WindowsPowerShell", "v1.0", "Modules"),
	}
}

// serverJoinWriteKnown writes the join's known_hosts, the pinned host keys
// under serverJoinHostAlias, in dir, and points r at it.
func serverJoinWriteKnown(r *serverJoinRequest, dir string) error {
	var b strings.Builder
	for _, k := range r.HostKeys {
		if !serverJoinHostKey(k) {
			return fmt.Errorf("a host key of %s is not one (type and base64): nothing was changed", r.Target)
		}
		b.WriteString(serverJoinHostAlias + " " + k + "\n")
	}
	path := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return err
	}
	r.known = path
	return nil
}

// checkResolved checks what the owner's step resolved, in the
// administrator's step: what reaches ssh's command line is checked first.
func (r serverJoinRequest) checkResolved() error {
	switch {
	case !serverEndpointHost.MatchString(r.Host):
		return errors.New("the request's host is not a name or address")
	case r.Port < 1 || r.Port > 65535:
		return errors.New("the request's port is not one")
	case !serverJoinUser.MatchString(r.User):
		return errors.New("the request's account is not a name")
	case len(r.HostKeys) == 0:
		return errors.New("the request has no host key")
	}
	for _, k := range r.HostKeys {
		if !serverJoinHostKey(k) {
			return errors.New("a host key of the request is not one")
		}
	}
	for _, id := range r.Identities {
		if id == "" || strings.ContainsAny(id, "\"\r\n") || !filepath.IsAbs(id) || !fileThere(id) {
			return errors.New("an identity of the request is not a key file")
		}
	}
	return nil
}

// serverJoinSSHConfig is ssh -G TARGET's answer: what the owner's own ssh
// would use, read in his own step (the administrator's never reads his
// config). A variable: a test brings its own.
var serverJoinSSHConfig = func(target string) (string, error) {
	program, err := serverJoinSSHProgram()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, "-G", target)
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("ssh -G %s: %v", target, err)
	}
	return string(out), nil
}

// serverJoinHostKeysFor are the host keys pinned for the server: in lmice's
// own reach (the known_hosts of a fleet whose device is reached at that
// host, under the device's name), else in the owner's known_hosts files
// ssh -G names. A variable: a test brings its own.
var serverJoinHostKeysFor = func(r serverJoinRequest, g map[string][]string) []string {
	host := strings.ToLower(r.Host)
	typed := strings.ToLower(r.host())
	if fleets, err := allReachFleets(); err == nil {
		for _, f := range fleets {
			raw, err := os.ReadFile(f.Known)
			if err != nil {
				continue
			}
			for _, d := range f.Devices {
				_, at, _ := strings.Cut(d.SSH, "@")
				if at = strings.ToLower(at); at != host && at != typed {
					continue
				}
				if keys := knownHostKeys(string(raw), d.Name, at); len(keys) > 0 {
					return keys
				}
			}
		}
	}
	names := []string{r.Host}
	if r.Port != 22 {
		names = []string{"[" + r.Host + "]:" + strconv.Itoa(r.Port)}
	}
	if a := first(g["hostkeyalias"]); a != "" && a != "none" {
		names = []string{a}
	}
	home, _ := os.UserHomeDir()
	for _, files := range g["userknownhostsfile"] {
		for _, file := range strings.Fields(files) {
			file = strings.Trim(file, `"`)
			if rest, ok := strings.CutPrefix(filepath.ToSlash(file), "~/"); ok && home != "" {
				file = filepath.Join(home, filepath.FromSlash(rest))
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				continue
			}
			if keys := knownHostKeys(string(raw), names...); len(keys) > 0 {
				return keys
			}
		}
	}
	return nil
}

func first(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// parseSSHConfig reads ssh -G's lines, "key value", each key lower case;
// a key ssh repeats (identityfile) keeps every value in order.
func parseSSHConfig(text string) map[string][]string {
	values := map[string][]string{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			k = strings.ToLower(k)
			values[k] = append(values[k], strings.TrimSpace(v))
		}
	}
	return values
}

// serverJoinResolve is the owner's own step's part before any SSH: the
// server's name, port and account as his ssh resolves them, the identities
// and the pinned host keys, all put in r for both steps.
var serverJoinResolve = func(r *serverJoinRequest) error {
	text, err := serverJoinSSHConfig(r.Target)
	if err != nil {
		return fmt.Errorf("%s was not resolved (%v): nothing was changed", r.Target, err)
	}
	g := parseSSHConfig(text)
	for _, k := range []string{"proxyjump", "proxycommand"} {
		if v := first(g[k]); v != "" && v != "none" {
			return fmt.Errorf("%s is reached through %s (%s in your ssh config): the join's ssh reads no config and goes to the server directly, as administrator, so it does not run a proxy; give the server's own address (USER@ADDRESS); nothing was changed", r.Target, v, k)
		}
	}
	r.Host, r.User = first(g["hostname"]), first(g["user"])
	r.Port, _ = strconv.Atoi(first(g["port"]))
	if r.User == "" {
		r.User, _, _ = strings.Cut(r.Target, "@")
	}
	if r.Port == 0 {
		r.Port = 22
	}
	switch {
	case !serverEndpointHost.MatchString(r.Host):
		return fmt.Errorf("%s: ssh -G names its host as %q, not a name or address: nothing was changed", r.Target, r.Host)
	case !serverJoinUser.MatchString(r.User):
		return fmt.Errorf("%s: ssh -G names its account as %q: nothing was changed", r.Target, r.User)
	case r.Port < 1 || r.Port > 65535:
		return fmt.Errorf("%s: ssh -G names no port: nothing was changed", r.Target)
	}
	r.Identities = nil
	if r.Identity != "" {
		r.Identities = []string{r.Identity}
	} else {
		home, _ := os.UserHomeDir()
		for _, id := range g["identityfile"] {
			id = strings.Trim(id, `"`)
			if rest, ok := strings.CutPrefix(filepath.ToSlash(id), "~/"); ok && home != "" {
				id = filepath.Join(home, filepath.FromSlash(rest))
			}
			if filepath.IsAbs(id) && fileThere(id) && !strings.ContainsAny(id, "\"\r\n") {
				r.Identities = append(r.Identities, id)
			}
		}
	}
	if len(r.Identities) == 0 {
		return fmt.Errorf("%s: no key file to log in with (ssh -G names none that is there): --identity FILE names the key the server takes; nothing was changed", r.Target)
	}
	r.HostKeys = serverJoinHostKeysFor(*r, g)
	if len(r.HostKeys) == 0 {
		return fmt.Errorf("%s: no host key is pinned for %s (in lmice's reach, nor in your known_hosts): ssh %s once in your own terminal pins it, its fingerprint checked against the server's (its provider's console); nothing was changed", r.Target, r.Host, r.Target)
	}
	return nil
}

// knownHostKeys are the keys ("TYPE BASE64") known_hosts text pins for one
// of names: a plain line naming it (in a comma list, [host]:port too) or a
// hashed one (|1|salt|hash, HMAC-SHA1 of the name); a line with a
// wildcard or a negation is not read, an @cert-authority line is not a
// host key, and a key an @revoked line names for it is left out.
func knownHostKeys(text string, names ...string) []string {
	var keys []string
	revoked := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		marker := ""
		if strings.HasPrefix(f[0], "@") {
			marker, f = f[0], f[1:]
		}
		if len(f) < 3 || !knownHostsNames(f[0], names) {
			continue
		}
		key := f[1] + " " + f[2]
		switch {
		case marker == "@revoked":
			revoked[key] = true
		case marker == "" && serverJoinHostKey(key) && hostKeyBlob(f[1], f[2]):
			keys = append(keys, key)
		}
	}
	var out []string
	for _, k := range keys {
		if !revoked[k] {
			out = append(out, k)
		}
	}
	return out
}

// knownHostsNames: a known_hosts line's names field names one of names.
func knownHostsNames(field string, names []string) bool {
	if rest, ok := strings.CutPrefix(field, "|1|"); ok {
		salt64, hash64, ok := strings.Cut(rest, "|")
		salt, err1 := base64.StdEncoding.DecodeString(salt64)
		hash, err2 := base64.StdEncoding.DecodeString(hash64)
		if !ok || err1 != nil || err2 != nil {
			return false
		}
		for _, n := range names {
			m := hmac.New(knownsha1.New, salt)
			m.Write([]byte(n))
			if hmac.Equal(m.Sum(nil), hash) {
				return true
			}
		}
		return false
	}
	if strings.ContainsAny(field, "*?!") {
		return false
	}
	for _, p := range strings.Split(field, ",") {
		for _, n := range names {
			if n != "" && strings.EqualFold(p, n) {
				return true
			}
		}
	}
	return false
}

// hostKeyBlob: the base64 key is a key of that type (its blob starts with
// the type's name).
func hostKeyBlob(typ, b64 string) bool {
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(blob) < 4 {
		return false
	}
	n := binary.BigEndian.Uint32(blob)
	return int(n) == len(typ) && len(blob) >= 4+len(typ) && string(blob[4:4+len(typ)]) == typ
}

// serverJoinStepDir is a new folder name for the administrator's step, in
// ProgramData as Windows names it.
func serverJoinStepDir() (string, error) {
	programData, err := serverJoinProgramData()
	if err != nil {
		return "", err
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return filepath.Join(programData, "lmice-join-"+hex.EncodeToString(b)), nil
}

// serverJoinSweep removes the empty folders earlier steps left in
// ProgramData (the owner's step removes the result, not the folder, which
// only an administrator may); a folder with anything in it stays.
func serverJoinSweep() {
	matches, _ := filepath.Glob(filepath.Join(windowsFolder("ProgramData"), "lmice-join-*"))
	for _, m := range matches {
		if fi, err := os.Lstat(m); err == nil && fi.IsDir() && serverJoinDirName.MatchString(filepath.Base(m)) {
			os.Remove(m)
		}
	}
}

// windowsCommandLine is args as one Windows command line, each quoted as
// a Windows program's C runtime reads it back (syscall.EscapeArg's rules,
// here on every system, so a test reads it).
func windowsCommandLine(args []string) string {
	quoted := make([]string, len(args))
	for i, s := range args {
		quoted[i] = windowsArg(s)
	}
	return strings.Join(quoted, " ")
}

func windowsArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"\\") {
		return s
	}
	space := strings.ContainsAny(s, " \t")
	var b strings.Builder
	if space {
		b.WriteByte('"')
	}
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(s[i])
	}
	if space {
		b.WriteString(strings.Repeat(`\`, slashes))
		b.WriteByte('"')
	}
	return b.String()
}

// cleanText is a server's words as lmice prints them: control characters
// (an escape sequence moves the cursor, rewrites a line or the window's
// title) and Unicode's direction marks (which turn shown text around) are
// taken out, a line break (Unicode's line and paragraph separators too)
// or tab becomes a space. The server's answers are data, never terminal
// commands.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || r == 0x2028 || r == 0x2029:
			return ' '
		case unicode.IsControl(r), r == utf8.RuneError, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return -1
		}
		return r
	}, s)
}
