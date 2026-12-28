package main

// lmice github keys: every device reaches GitHub over SSH with its own key,
// signed in once for the whole fleet (ADR 0141).
//
// Each device's key is made on that device and never leaves it: lmice reads
// only its public half (the .pub beside the key ssh offers GitHub) and adds
// it to the GitHub account through GitHub's API (POST /user/keys), with one
// token kept in the vault and used only through `lmice vault http`, so the
// token is in no command line, file or output, and no device holds it. Git
// then reaches GitHub over SSH (a post-quantum hybrid key exchange with a
// current OpenSSH) and no device needs gh's sign-in for git.
//
// What exists and is used, not built twice: the fleet's devices and their
// SSH (runOn), a Windows PC's PowerShell on stdin (windowsCommandOn), the
// vault's web request (throughVault, as lmice forgejo and lmice lost use
// it), the fleet file's checkouts (which devices need GitHub), the change
// log and the tweaks file. GitHub's answers are kept in no file.
//
// Read first, always: which key each device's ssh offers GitHub, whether
// GitHub lists it on the account, how GitHub answers the device's own
// `ssh -T` (accepted as the account, denied, or github.com's host key not
// known there), and whether its key exchange is post-quantum. With -y, the
// missing keys are added (a device with no key makes one first, ed25519,
// on the device), github.com's published host keys (GitHub's /meta) go into
// a device's known_hosts where they are missing, and each device is read
// again. Nothing is removed: other keys on the account are listed only.

import (
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

const (
	ghkSchema = "linuxmice.github.keys.v1"
	// ghkSecretName is the vault secret lmice github keys uses unless
	// --token names another: a GitHub token whose site is ghkHost.
	ghkSecretName = "github-keys"
	ghkHost       = "api.github.com"
	ghkAPI        = "https://" + ghkHost
	// ghkSSH is where git reaches GitHub on a device without a github.toml
	// of its own, as lmice checkouts origin github points it.
	ghkSSH         = "git@github.com"
	ghkGitHub      = "github.com"
	ghkTimeout     = 90 * time.Second
	ghkParallel    = 6
	ghkTweakName   = "github-ssh"
	githubKeysHelp = "lmice github keys [-d D...|--fleet] [-n|-y] [-o json] [--token VAULT/NAME] [--github-ssh TARGET]"
)

const githubKeysOptions = "keys: which devices reach GitHub over SSH with a key the account accepts, and with -y the missing ones added. This device, -d D (repeatable, a server too), or --fleet (every device, not server, whose fleet file entry lists checkouts). Per device: the key its ssh offers GitHub (the first IdentityFile of ssh -G TARGET with a .pub beside it; only the .pub is read), whether the account lists it, GitHub's answer to the device's own ssh -T (accepted as the account, denied, or github.com's host key unknown there), and its key exchange (post-quantum: sntrup761x25519 or mlkem768x25519). -n shows the plan; -y adds each missing key to the account (POST /user/keys, titled DEVICE (lmice)), first makes one on a device that has none (ed25519 at ~/.ssh/id_ed25519, or the file its ssh config names; the key never leaves the device), adds github.com's published host keys (GitHub's /meta) to a device's known_hosts where they are missing (the file kept as .bak-DATE first), records a tweak (github-ssh) for what changed on a device, then reads each device again. Nothing is removed: the account's other keys are listed. Exit 4 when a device does not reach GitHub yet (read or plan), 1 when a step failed.\n" +
	"The token: the vault secret github-keys (in any vault agents may use; the agents' vault first), or --token VAULT/NAME; its site api.github.com; a fine-grained GitHub token with the account permission Git SSH keys (read and write) and no repository access, or a classic one with admin:public_key. It is used only through lmice vault http, never shown. Without it the read still runs (ssh -T answers whether GitHub accepts each device) and -y refuses.\n" +
	"TARGET: git@github.com on every device, or on this device github.toml's ssh (an alias of its own SSH config), as lmice checkouts origin github points the checkouts; --github-ssh TARGET for all.\n"

// GitHubKeyRow is one device.
type GitHubKeyRow struct {
	Device  string `json:"device"`
	Windows bool   `json:"windows"`
	// Target is where its git reaches GitHub (git@github.com or an alias).
	Target string `json:"target"`
	// Key is the key file its ssh offers GitHub, or the one -y makes.
	Key         string `json:"key,omitempty"`
	Type        string `json:"type,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// OnGitHub: the account lists this key; GitHubTitle is its title there.
	OnGitHub    bool   `json:"on_github"`
	GitHubTitle string `json:"github_title,omitempty"`
	SSH         string `json:"ssh,omitempty"`
	// PostQuantum is the post-quantum key exchange its ssh offers first, or
	// "" when it offers none (a classical exchange only).
	PostQuantum string `json:"post_quantum"`
	// Auth is GitHub's answer to its ssh -T: ok (as Login), denied,
	// host-key (github.com's host key not known there), error, or "" (not
	// read).
	Auth  string `json:"auth"`
	Login string `json:"login,omitempty"`
	// State: ok (GitHub accepts it as the account), add (planned),
	// added (done, and GitHub accepts it now), refused (a person's step,
	// in Detail), unreachable (not read), failed.
	State string `json:"state"`
	// Steps are its planned or done steps: make-key, add-key, known-hosts.
	Steps  []string `json:"steps,omitempty"`
	Detail string   `json:"detail"`
	Tweak  string   `json:"tweak,omitempty"`
	// pub is the public key line ("TYPE BASE64"), sent to GitHub.
	pub string
	// host is the HostName its ssh reaches for TARGET.
	host string
	// noPub: Key is there without a .pub beside it.
	noPub bool
}

// GitHubAccountKey is a key on the account that no device read here offers.
type GitHubAccountKey struct {
	ID          int64  `json:"id"`
	Title       string `json:"title"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// GitHubKeysReport is lmice github keys.
type GitHubKeysReport struct {
	SchemaVersion string `json:"schema_version"`
	// Account is the login the token belongs to; "" without a token.
	Account string         `json:"account"`
	Secret  string         `json:"secret,omitempty"`
	DryRun  bool           `json:"dry_run"`
	Detail  string         `json:"detail"`
	Devices []GitHubKeyRow `json:"devices"`
	// Other are the account's keys no device read here offers: listed,
	// never removed.
	Other []GitHubAccountKey `json:"other"`
}

// Replaced by the tests: they read no vault, fleet or device and reach no
// network.
var (
	githubKeysVaultList = func() ([]byte, error) { return lmiceJSON("vault") }
	githubKeysVault     = throughVault
	githubKeysMachines  = loadMachines
	githubKeysFleetText = listFleetFile
	githubKeysThisSSH   = func() string {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		if c, err := ghpLoadConfig(home); err == nil {
			return c.GitHubSSH
		}
		return ""
	}
	// githubKeysRun runs a script on a device (sh, or PowerShell on a
	// Windows PC) and gives back what it printed.
	githubKeysRun   = ghkRunScript
	githubKeysTweak = func(machine string, t Tweak) string { return saveTweak(machine, t, "lmice github keys", true) }
)

// ghkRequest is what lmice github keys was asked besides the common options.
type ghkRequest struct {
	token, target string
}

func ghkParse(words []string) (ghkRequest, error) {
	var r ghkRequest
	for i := 0; i < len(words); i++ {
		w := words[i]
		name, value, inline := strings.Cut(w, "=")
		if name != "--token" && name != "--github-ssh" {
			return r, cli.UsageError(fmt.Sprintf("lmice github keys: %q is not an option it takes (%s)", w, githubKeysHelp))
		}
		if !inline {
			if i+1 >= len(words) {
				return r, cli.UsageError(name + " needs a value: " + githubKeysHelp)
			}
			i++
			value = words[i]
		}
		switch name {
		case "--token":
			if !ghkSecretSpec(value) {
				return r, cli.UsageError("--token is VAULT/NAME, a secret of the vault (lmice vault lists them)")
			}
			r.token = value
		case "--github-ssh":
			if !ghpSSHTarget(value) {
				return r, cli.UsageError("--github-ssh is git@github.com or an SSH alias, plain characters only")
			}
			r.target = value
		}
	}
	return r, nil
}

var ghkSecretPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

func ghkSecretSpec(s string) bool { return ghkSecretPattern.MatchString(s) }

func runGitHubKeys(opts cli.Options, out io.Writer, words []string) (err error) {
	req, err := ghkParse(words)
	if err != nil {
		return err
	}
	this, machines, err := githubKeysMachines()
	if err != nil {
		return err
	}
	chosen, err := ghkChoose(opts, this, machines)
	if err != nil {
		return err
	}
	report := GitHubKeysReport{SchemaVersion: ghkSchema, DryRun: !opts.Yes || opts.DryRun, Devices: []GitHubKeyRow{}, Other: []GitHubAccountKey{}}
	report.Secret = req.token
	if report.Secret == "" {
		if raw, lerr := githubKeysVaultList(); lerr == nil {
			report.Secret = vaultSecretNamed(raw, ghkSecretName)
		}
	}
	var account []ghkAccountKey
	if report.Secret != "" {
		if report.Account, account, err = ghkReadAccount(report.Secret, opts.Yes); err != nil {
			return err
		}
	}
	report.Devices = ghkReadAll(chosen, this, req.target, githubKeysThisSSH())
	for i := range report.Devices {
		ghkJudge(&report.Devices[i], report.Account, account)
	}
	ghkSameKey(report.Devices)
	report.Other = ghkOther(account, report.Devices)
	question := ghkQuestion(report)
	say := func() error {
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		ghkWrite(out, report)
		return nil
	}
	if report.Secret == "" {
		report.Detail = ghkNoToken()
	}
	if question == "" || report.DryRun {
		if question != "" && opts.DryRun {
			fmt.Fprintln(os.Stderr, "dry run, would:", strings.TrimSuffix(question, "?"))
		}
		if werr := say(); werr != nil {
			return werr
		}
		return ghkExit(report)
	}
	if report.Secret == "" {
		if werr := say(); werr != nil {
			return werr
		}
		return errors.New(ghkNoToken())
	}
	if aerr := cli.Approve(opts, question); aerr != nil {
		report.DryRun = true
		if werr := say(); werr != nil {
			return werr
		}
		return originAnswered(aerr)
	}
	defer func() {
		changes.Record("github.keys", changes.Command(os.Args[1:]), question, platform.DeviceName(this), err)
	}()
	report.DryRun = false
	var hostKeys []string
	for _, row := range report.Devices {
		if slices.Contains(row.Steps, "known-hosts") {
			if hostKeys, err = ghkHostKeys(report.Secret); err != nil {
				return err
			}
			break
		}
	}
	byID := map[string]Machine{}
	for _, m := range chosen {
		byID[m.ID] = m
	}
	for i, row := range report.Devices {
		if row.State == "add" {
			report.Devices[i] = ghkAct(byID[row.Device], this, row, report, hostKeys)
		}
	}
	if werr := say(); werr != nil {
		return werr
	}
	return ghkExit(report)
}

// ghkChoose is the devices asked for: this one, -d's, or --fleet's (every
// device, not server, whose fleet file entry lists checkouts).
func ghkChoose(opts cli.Options, this string, machines []Machine) ([]Machine, error) {
	var chosen []Machine
	seen := map[string]bool{}
	add := func(m Machine) {
		if !seen[m.ID] {
			seen[m.ID] = true
			chosen = append(chosen, m)
		}
	}
	if opts.Fleet {
		text := githubKeysFleetText()
		for _, m := range machines {
			if m.Kind == "server" {
				continue
			}
			if text != "" {
				if paths, err := fleetCheckouts(text, m.ID); err == nil && len(paths) == 0 {
					continue
				}
			}
			add(m)
		}
	}
	for _, d := range opts.Devices {
		m, err := findMachine(machines, d)
		if err != nil {
			return nil, err
		}
		add(m)
	}
	if len(opts.Devices) == 0 && !opts.Fleet {
		m, err := findMachine(machines, this)
		if err != nil {
			m = Machine{ID: this, Windows: platform.NativeWindows}
		}
		add(m)
	}
	if len(chosen) == 0 {
		return nil, errors.New("no device to read: the fleet file lists checkouts for none (lmice github keys -d D names one)")
	}
	return chosen, nil
}

func ghkNoToken() string {
	return fmt.Sprintf("no GitHub token in the vault for this: add on the lmice GUI's Vault page (/vault) a secret named %s (in the vault agents use, or any vault whose agents may use it for http), its site %s, holding a GitHub token: fine-grained, with the account permission Git SSH keys set to read and write and no repository access (or classic, with the scope admin:public_key); then run lmice github keys again", ghkSecretName, ghkHost)
}

// --- GitHub's side ------------------------------------------------------------------

// ghkAccountKey is one key of GET /user/keys.
type ghkAccountKey struct {
	ID    int64  `json:"id"`
	Key   string `json:"key"`
	Title string `json:"title"`
}

// ghkReadAccount is the token's login and every key on the account.
func ghkReadAccount(secret string, yes bool) (string, []ghkAccountKey, error) {
	status, body, err := githubKeysVault(secret, http.MethodGet, ghkAPI+"/user", "", yes)
	if err != nil {
		return "", nil, err
	}
	if status != http.StatusOK {
		return "", nil, ghkRefusal(status, body, "reading the token's account", secret)
	}
	var user struct {
		Login string `json:"login"`
	}
	if json.Unmarshal(body, &user) != nil || !ghpPlainName(user.Login) {
		return "", nil, fmt.Errorf("GitHub's answer to /user names no login")
	}
	var keys []ghkAccountKey
	for page := 1; page <= 50; page++ {
		status, body, err := githubKeysVault(secret, http.MethodGet, fmt.Sprintf("%s/user/keys?per_page=100&page=%d", ghkAPI, page), "", yes)
		if err != nil {
			return "", nil, err
		}
		if status != http.StatusOK {
			return "", nil, ghkRefusal(status, body, "listing the account's SSH keys", secret)
		}
		var got []ghkAccountKey
		if err := json.Unmarshal(body, &got); err != nil {
			return "", nil, fmt.Errorf("GitHub's list of SSH keys: %v", err)
		}
		keys = append(keys, got...)
		if len(got) < 100 {
			break
		}
	}
	return user.Login, keys, nil
}

// ghkRefusal says what GitHub's refusal means and the next step.
func ghkRefusal(status int, body []byte, doing, secret string) error {
	var answer struct {
		Message string `json:"message"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	said := ""
	if json.Unmarshal(body, &answer) == nil {
		parts := []string{answer.Message}
		for _, e := range answer.Errors {
			parts = append(parts, e.Message)
		}
		said = strings.Trim(strings.Join(parts, "; "), "; ")
	}
	if said != "" {
		said = ": " + vault.Clip(said, 200)
	}
	switch status {
	case http.StatusUnauthorized:
		return fmt.Errorf("GitHub refused the token %s while %s (HTTP 401%s): it is not valid, has expired or was revoked; make a new one (GitHub, Settings, Developer settings) and replace the secret on the lmice GUI's Vault page (/vault)", secret, doing, said)
	case http.StatusForbidden, http.StatusNotFound:
		return fmt.Errorf("the token %s may not do this while %s (HTTP %d%s): it needs the account permission Git SSH keys, read and write (fine-grained), or admin:public_key (classic); replace it on the lmice GUI's Vault page (/vault)", secret, doing, status, said)
	}
	return fmt.Errorf("GitHub answered HTTP %d while %s%s", status, doing, said)
}

// ghkHostKeys are github.com's SSH host keys as GitHub publishes them
// (GET /meta, ssh_keys), each "TYPE BASE64".
func ghkHostKeys(secret string) ([]string, error) {
	status, body, err := githubKeysVault(secret, http.MethodGet, ghkAPI+"/meta", "", true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, ghkRefusal(status, body, "reading github.com's published host keys", secret)
	}
	var meta struct {
		SSHKeys []string `json:"ssh_keys"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, fmt.Errorf("GitHub's /meta: %v", err)
	}
	var keys []string
	for _, k := range meta.SSHKeys {
		if typ, blob, ok := ghkPublicKey(k); ok {
			keys = append(keys, typ+" "+blob)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("GitHub's /meta lists no SSH host key lmice can read")
	}
	return keys, nil
}

// ghkAddKey adds a public key to the account.
func ghkAddKey(secret, title, pub string) error {
	data, _ := json.Marshal(map[string]string{"title": title, "key": pub})
	status, body, err := githubKeysVault(secret, http.MethodPost, ghkAPI+"/user/keys", string(data), true)
	if err != nil {
		return err
	}
	if status == http.StatusCreated {
		return nil
	}
	if status == http.StatusUnprocessableEntity && strings.Contains(string(body), "already in use") {
		return errors.New("GitHub has this key already, on another account or as a repository's deploy key; a key can be on one place only: take it off there, or give the device a key of its own")
	}
	return ghkRefusal(status, body, "adding the key", secret)
}

// --- keys ---------------------------------------------------------------------------

// ghkAccepted are the key types GitHub takes for an account.
var ghkAccepted = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

var ghkBlob = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// ghkPublicKey reads "TYPE BASE64 [COMMENT]": its type and blob.
func ghkPublicKey(line string) (typ, blob string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 2 || !ghkAccepted[f[0]] || !ghkBlob.MatchString(f[1]) {
		return "", "", false
	}
	if _, err := base64.StdEncoding.DecodeString(f[1]); err != nil {
		return "", "", false
	}
	return f[0], f[1], true
}

// ghkFingerprint is OpenSSH's SHA256 fingerprint of a key's blob.
func ghkFingerprint(blob string) string {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ghkOther are the account's keys no device read here offers.
func ghkOther(account []ghkAccountKey, rows []GitHubKeyRow) []GitHubAccountKey {
	offered := map[string]bool{}
	for _, r := range rows {
		if _, blob, ok := ghkPublicKey(r.pub); ok {
			offered[blob] = true
		}
	}
	other := []GitHubAccountKey{}
	for _, k := range account {
		f := strings.Fields(k.Key)
		if len(f) < 2 || offered[f[1]] {
			continue
		}
		other = append(other, GitHubAccountKey{ID: k.ID, Title: k.Title, Type: f[0], Fingerprint: ghkFingerprint(f[1])})
	}
	return other
}

// --- the devices --------------------------------------------------------------------

// ghkProbe is what the probe printed on one device.
type ghkProbe struct {
	ssh, host, kex, auth string
	noSSH                bool
	// files are ssh -G's IdentityFiles in order: path, exists, .pub exists.
	files []ghkFile
	// pubs are the public key lines beside the files that have both.
	pubs map[string]string
}

type ghkFile struct {
	path     string
	key, pub bool
}

func ghkParseProbe(text string) ghkProbe {
	p := ghkProbe{pubs: map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.SplitN(line, "\t", 4)
		switch {
		case f[0] == "nossh":
			p.noSSH = true
		case f[0] == "ssh" && len(f) > 1:
			p.ssh = strings.TrimSpace(f[1])
		case f[0] == "host" && len(f) > 1:
			p.host = strings.TrimSpace(f[1])
		case f[0] == "kex" && len(f) > 1:
			p.kex = strings.TrimSpace(f[1])
		case f[0] == "auth" && len(f) > 1:
			p.auth = strings.TrimSpace(strings.Join(f[1:], " "))
		case f[0] == "idfile" && len(f) == 4:
			p.files = append(p.files, ghkFile{path: f[1], key: f[2] == "1", pub: f[3] == "1"})
		case f[0] == "pub" && len(f) >= 3:
			p.pubs[f[1]] = strings.Join(f[2:], "\t")
		}
	}
	return p
}

// ghkPostQuantum is the first post-quantum hybrid key exchange in a kex
// list, or "".
func ghkPostQuantum(kex string) string {
	for _, k := range strings.Split(kex, ",") {
		if strings.HasPrefix(k, "mlkem768x25519") || strings.HasPrefix(k, "sntrup761x25519") {
			return k
		}
	}
	return ""
}

var ghkGreeting = regexp.MustCompile(`^Hi ([A-Za-z0-9-]+)(/[A-Za-z0-9._-]+)?! You've successfully authenticated`)

// ghkAuth reads the first line of ssh -T's answer.
func ghkAuth(line string) (auth, login string) {
	switch {
	case line == "":
		return "error", ""
	case ghkGreeting.MatchString(line):
		m := ghkGreeting.FindStringSubmatch(line)
		if m[2] != "" {
			// A deploy key answers with the repository.
			return "deploy-key", m[1] + m[2]
		}
		return "ok", m[1]
	case strings.Contains(line, "Permission denied"):
		return "denied", ""
	case strings.Contains(line, "Host key verification failed"), strings.Contains(line, "No ED25519 host key is known"), strings.Contains(line, "host key for") && strings.Contains(line, "has changed"):
		return "host-key", ""
	}
	return "error", ""
}

// ghkTargetFor is where the device's git reaches GitHub.
func ghkTargetFor(m Machine, this, flag, thisSSH string) string {
	switch {
	case flag != "":
		return flag
	case m.ID == this && thisSSH != "":
		return thisSSH
	}
	return ghkSSH
}

// ghkReadAll reads every device, a few at a time.
func ghkReadAll(chosen []Machine, this, flag, thisSSH string) []GitHubKeyRow {
	rows := make([]GitHubKeyRow, len(chosen))
	var wg sync.WaitGroup
	slots := make(chan struct{}, ghkParallel)
	for i, m := range chosen {
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			rows[i] = ghkRead(m, this, ghkTargetFor(m, this, flag, thisSSH))
		}(i, m)
	}
	wg.Wait()
	return rows
}

// ghkRead is one device as its probe finds it, not yet judged.
func ghkRead(m Machine, this, target string) GitHubKeyRow {
	row := GitHubKeyRow{Device: m.ID, Windows: m.Windows, Target: target}
	if m.Refused != "" {
		row.State, row.Detail = "unreachable", m.Refused
		return row
	}
	if m.ID != this && m.Offline != "" {
		row.State, row.Detail = "unreachable", m.Offline
		return row
	}
	text, err := githubKeysRun(m, this, ghkProbeScript(m.Windows, target))
	if err != nil {
		row.State, row.Detail = "unreachable", err.Error()
		return row
	}
	ghkFill(&row, ghkParseProbe(text))
	return row
}

// ghkFill puts a probe's findings into a row.
func ghkFill(row *GitHubKeyRow, p ghkProbe) {
	if p.noSSH {
		row.State, row.Detail = "refused", "no OpenSSH client (ssh) here: install it with the system's package manager (on Windows: the optional feature OpenSSH Client)"
		return
	}
	row.SSH, row.host = p.ssh, p.host
	row.PostQuantum = ghkPostQuantum(p.kex)
	row.Auth, row.Login = ghkAuth(p.auth)
	if p.auth == "" {
		row.Auth = ""
	}
	for _, f := range p.files {
		if !f.key {
			continue
		}
		if pub, ok := p.pubs[f.path]; ok && f.pub {
			row.Key, row.pub, row.noPub = f.path, pub, false
			break
		}
		if row.Key == "" {
			// A key without its .pub: lmice never reads the key itself.
			row.Key, row.noPub = f.path, true
		}
	}
	if row.pub != "" {
		if typ, blob, ok := ghkPublicKey(row.pub); ok {
			row.Type, row.Fingerprint = typ, ghkFingerprint(blob)
		} else {
			row.Type = strings.Fields(row.pub)[0]
		}
		return
	}
	if row.noPub {
		return
	}
	// No key: -y makes one where ssh looks first for ed25519.
	for _, f := range p.files {
		if strings.HasSuffix(strings.ReplaceAll(f.path, `\`, "/"), "/.ssh/id_ed25519") {
			row.Key = f.path
			return
		}
	}
	if len(p.files) > 0 {
		row.Key = p.files[0].path
	}
}

// ghkJudge sets a read row's state and steps against the account.
func ghkJudge(row *GitHubKeyRow, account string, keys []ghkAccountKey) {
	if row.State != "" {
		return
	}
	_, blob, valid := ghkPublicKey(row.pub)
	if valid {
		for _, k := range keys {
			if f := strings.Fields(k.Key); len(f) >= 2 && f[1] == blob {
				row.OnGitHub, row.GitHubTitle = true, k.Title
			}
		}
	}
	hostKey := row.Auth == "host-key"
	switch {
	case row.Auth == "ok" && (account == "" || strings.EqualFold(row.Login, account)):
		row.State, row.Detail = "ok", "GitHub accepts it as "+row.Login
		if !row.OnGitHub && account != "" && row.pub != "" {
			row.Detail += " (with a key other than " + row.Key + ", such as one in its ssh-agent)"
		}
		return
	case row.Auth == "ok":
		row.State, row.Detail = "refused", fmt.Sprintf("GitHub greets it as %s, not %s: the first key its ssh offers (%s) is on that account; give %s its own key in its SSH config (IdentityFile, IdentitiesOnly yes) for %s", row.Login, account, cmp.Or(row.Key, "its first key"), row.Target, row.Device)
		return
	case row.Auth == "deploy-key":
		row.State, row.Detail = "refused", fmt.Sprintf("its first key is a deploy key of %s, which reaches that one repository only: give %s a key of its own for GitHub in its SSH config (IdentityFile, IdentitiesOnly yes)", row.Login, row.Target)
		return
	case row.Auth == "error":
		row.State, row.Detail = "failed", "its ssh -T to "+row.Target+" did not answer as GitHub does: is GitHub reachable from it?"
		return
	case row.noPub:
		row.State, row.Detail = "refused", row.Key+" has no .pub beside it, and lmice reads no private key: write the .pub on the device (ssh-keygen -y -f KEY > KEY.pub)"
		return
	case row.pub != "" && !valid:
		row.State, row.Detail = "refused", fmt.Sprintf("%s is a %s key, which GitHub does not take: make an ed25519 key on the device", row.Key, row.Type)
		return
	case row.Key == "":
		row.State, row.Detail = "refused", "its ssh -G names no IdentityFile for "+row.Target
		return
	}
	row.State = "add"
	var why []string
	switch {
	case row.pub == "":
		row.Steps = append(row.Steps, "make-key", "add-key")
		why = append(why, "no key yet: makes "+row.Key+" (ed25519) there and adds it")
	case !row.OnGitHub:
		row.Steps = append(row.Steps, "add-key")
		why = append(why, "adds "+row.Key+" to the account")
	}
	if hostKey {
		if row.host != ghkGitHub {
			row.State, row.Detail = "refused", fmt.Sprintf("github.com's host key is not known there and its ssh reaches %s for %s: add that host's key to its known_hosts", row.host, row.Target)
			return
		}
		row.Steps = append(row.Steps, "known-hosts")
		why = append(why, "adds github.com's published host keys to its known_hosts")
	}
	if len(row.Steps) == 0 {
		// On the account, host key known, and still denied.
		row.State, row.Detail = "refused", fmt.Sprintf("the account lists %s and GitHub still denies it: its ssh offers another key first, or the key needs a passphrase no agent holds; check ssh -v %s on the device", row.Key, row.Target)
		return
	}
	row.Detail = strings.Join(why, "; ")
}

// ghkSameKey refuses a key that two devices offer: a key moved from one
// device to another, which a device of its own replaces.
func ghkSameKey(rows []GitHubKeyRow) {
	by := map[string][]int{}
	for i, r := range rows {
		if r.Fingerprint != "" {
			by[r.Fingerprint] = append(by[r.Fingerprint], i)
		}
	}
	for fp, list := range by {
		if len(list) < 2 {
			continue
		}
		var names []string
		for _, i := range list {
			names = append(names, rows[i].Device)
		}
		for _, i := range list {
			if rows[i].State == "add" {
				rows[i].State, rows[i].Steps = "refused", nil
				rows[i].Detail = fmt.Sprintf("%s offer the same key (%s), moved from one device to another: move it aside (KEY and KEY.pub to KEY.bak-DATE) on each device but the one it was made on, and lmice github keys -y makes each of those a key of its own", strings.Join(names, " and "), fp)
			}
		}
	}
}

// ghkQuestion is the plan as one question, or "" with nothing to do.
func ghkQuestion(r GitHubKeysReport) string {
	var parts []string
	for _, row := range r.Devices {
		if row.State != "add" {
			continue
		}
		var does []string
		for _, s := range row.Steps {
			switch s {
			case "make-key":
				does = append(does, "make "+row.Key+" there")
			case "add-key":
				what := row.Key
				if row.Fingerprint != "" {
					what += " (" + row.Fingerprint + ")"
				}
				does = append(does, "add "+what+" to GitHub as "+ghkTitle(row.Device))
			case "known-hosts":
				does = append(does, "add github.com's host keys to its known_hosts")
			}
		}
		parts = append(parts, row.Device+": "+strings.Join(does, ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	account := r.Account
	if account == "" {
		account = "the token's account"
	}
	return fmt.Sprintf("For GitHub account %s: %s? Nothing is removed", account, strings.Join(parts, "; "))
}

func ghkTitle(device string) string { return device + " (lmice)" }

// ghkAct does one device's steps, then reads it again.
func ghkAct(m Machine, this string, row GitHubKeyRow, r GitHubKeysReport, hostKeys []string) GitHubKeyRow {
	if m.ID == "" {
		m = Machine{ID: row.Device, Windows: row.Windows}
	}
	if why := m.leftAlone(); m.ID != this && why != "" {
		row.State, row.Detail = "unreachable", why
		return row
	}
	var changed []string
	fail := func(why string) GitHubKeyRow {
		row.State, row.Detail = "failed", why
		row.Tweak = ghkRecord(m.ID, changed)
		return row
	}
	if slices.Contains(row.Steps, "make-key") {
		text, err := githubKeysRun(m, this, ghkKeygenScript(m.Windows, row.Key, m.ID))
		if err != nil {
			return fail("making " + row.Key + ": " + err.Error())
		}
		p := ghkParseProbe(text)
		pub, ok := p.pubs[row.Key]
		typ, blob, valid := ghkPublicKey(pub)
		if !ok || !valid {
			return fail("made " + row.Key + ", but its .pub was not read back")
		}
		changed = append(changed, row.Key, row.Key+".pub")
		row.pub, row.Type, row.Fingerprint = pub, typ, ghkFingerprint(blob)
	}
	if slices.Contains(row.Steps, "add-key") {
		typ, blob, _ := ghkPublicKey(row.pub)
		if err := ghkAddKey(r.Secret, ghkTitle(row.Device), typ+" "+blob); err != nil {
			return fail(err.Error())
		}
		row.OnGitHub, row.GitHubTitle = true, ghkTitle(row.Device)
	}
	if slices.Contains(row.Steps, "known-hosts") {
		text, err := githubKeysRun(m, this, ghkKnownHostsScript(m.Windows, hostKeys, backupDate()))
		if err != nil {
			return fail("github.com's host keys into known_hosts: " + err.Error())
		}
		if file := ghkDoneFile(text); file != "" {
			changed = append(changed, file)
		}
	}
	row.Tweak = ghkRecord(m.ID, changed)
	again := ghkRead(m, this, row.Target)
	row.Auth, row.Login, row.PostQuantum = again.Auth, again.Login, again.PostQuantum
	if again.Auth == "ok" && strings.EqualFold(again.Login, r.Account) {
		row.State, row.Detail = "added", "GitHub accepts it as "+again.Login+" now"
		return row
	}
	row.State = "failed"
	row.Detail = fmt.Sprintf("done, but GitHub's answer to its ssh -T is still %s: check ssh -v %s on the device", cmp.Or(again.Auth, "not read: "+again.Detail), row.Target)
	return row
}

// ghkRecord records what changed on a device as its github-ssh tweak.
func ghkRecord(device string, changed []string) string {
	if len(changed) == 0 {
		return ""
	}
	return githubKeysTweak(device, Tweak{
		Name:  ghkTweakName,
		What:  "its own SSH key for GitHub and github.com's published host keys, where they were missing",
		Why:   "git reaches GitHub over SSH with the device's own key, added to the account by lmice github keys (ADR 0141)",
		Since: backupDate(),
		Paths: changed,
	})
}

// ghkDoneFile is the file a step script says it changed ("changed\tPATH").
func ghkDoneFile(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if f := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 2); len(f) == 2 && f[0] == "changed" {
			return f[1]
		}
	}
	return ""
}

func ghkExit(r GitHubKeysReport) error {
	for _, row := range r.Devices {
		if row.State == "failed" && !r.DryRun {
			return cli.RemoteExit{Code: 1}
		}
	}
	for _, row := range r.Devices {
		if row.State != "ok" && row.State != "added" {
			return cli.ErrFound
		}
	}
	return nil
}

// --- the scripts --------------------------------------------------------------------

//go:embed github-keys.ps1
var githubKeysScript string

// ghkWindowsFor is github-keys.ps1 filled in for one step, its comment
// lines left out (as reachKeyFor does). Every value is quoted for
// PowerShell (psQuoted).
func ghkWindowsFor(step, target, file, name, date string, lines []string) string {
	var code []string
	for _, line := range strings.Split(githubKeysScript, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}
	quoted := make([]string, len(lines))
	for i, l := range lines {
		quoted[i] = psQuoted(l)
	}
	return strings.NewReplacer("@STEP@", psQuoted(step), "@TARGET@", psQuoted(target), "@FILE@", psQuoted(file), "@NAME@", psQuoted(name), "@DATE@", psQuoted(date), "@LINES@", strings.Join(quoted, ", ")).Replace(strings.Join(code, "\n"))
}

// ghkRunScript runs a script on a device: sh, or PowerShell on a Windows PC.
func ghkRunScript(m Machine, this, script string) (string, error) {
	if !m.Windows {
		return runProbe(m, this, script, ghkTimeout)
	}
	argv, stdin := windowsCommandOn(m, this, script)
	r := runOn(m, this, argv, stdin, ghkTimeout)
	if r.TimedOut {
		return r.Stdout, fmt.Errorf("%s: no answer within %s", m.ID, ghkTimeout)
	}
	if r.Err != nil && r.Stdout == "" {
		return "", fmt.Errorf("%s: %s", m.ID, firstLine(cmp.Or(strings.TrimSpace(r.Stderr), r.Err.Error())))
	}
	return r.Stdout, nil
}

// ghkProbeScript reads the key ssh offers for target (only its .pub), the
// key exchange, and GitHub's answer to ssh -T. On Windows, ssh.exe started
// from a PowerShell over SSH printed GitHub's refusal and then did not end
// (OpenSSH for Windows 9.5, 2026-12-06): it is started on its own, its
// first line of answer read, and stopped. ssh.exe -G with 2>$null did not
// end either there, so its stderr is left alone.
func ghkProbeScript(windows bool, target string) string {
	if windows {
		return ghkWindowsFor("probe", target, "", "", "", nil)
	}
	return "t=" + shellWord(target) + "\n" + ghkProbeSh
}

const ghkProbeSh = `command -v ssh >/dev/null 2>&1 || { printf 'nossh\n'; exit 0; }
printf 'ssh\t%s\n' "$(ssh -V 2>&1 | head -n 1)"
ssh -G "$t" 2>/dev/null | while read -r k v; do
  case "$k" in
  hostname) printf 'host\t%s\n' "$v" ;;
  kexalgorithms) printf 'kex\t%s\n' "$v" ;;
  identityfile)
    case "$v" in "~/"*) f="$HOME/${v#"~/"}" ;; *) f="$v" ;; esac
    e=0; p=0; [ -f "$f" ] && e=1; [ -f "$f.pub" ] && p=1
    printf 'idfile\t%s\t%s\t%s\n' "$f" "$e" "$p"
    [ "$e$p" = 11 ] && printf 'pub\t%s\t%s\n' "$f" "$(head -n 1 "$f.pub")" ;;
  esac
done
a=$(ssh -n -T -o BatchMode=yes -o ConnectTimeout=10 "$t" 2>&1 | grep -v '^Pseudo-terminal' | head -n 1)
printf 'auth\t%s\n' "$a"
`

// ghkKeygenScript makes an ed25519 key at path, never over one that is
// there, and prints its .pub. path comes from the device's own ssh -G and
// comment is the device's name; neither may hold a quote.
func ghkKeygenScript(windows bool, path, comment string) string {
	if strings.ContainsAny(path, "\"'`$\n\r") || !ghpPlainName(comment) {
		return ghkRefuseScript(windows, "a key path with a quote or $, or a device name with other than letters, digits, . _ -, is not used")
	}
	if windows {
		return ghkWindowsFor("keygen", "", path, comment, "", nil)
	}
	return "f=" + shellWord(path) + "\nc=" + shellWord(comment) + "\n" + ghkKeygenSh
}

func ghkRefuseScript(windows bool, why string) string {
	if windows {
		return "Write-Error " + psQuoted(why) + "\nexit 1\n"
	}
	return "echo " + shellQuote(why) + " >&2\nexit 1\n"
}

const ghkKeygenSh = `[ -e "$f" ] && { echo "$f is there already: lmice makes no key over it" >&2; exit 1; }
d=$(dirname "$f")
[ -d "$d" ] || { mkdir -p "$d" && chmod 700 "$d"; } || exit 1
ssh-keygen -q -t ed25519 -N '' -C "$c" -f "$f" </dev/null || exit 1
printf 'pub\t%s\t%s\n' "$f" "$(head -n 1 "$f.pub")"
`

// ghkKnownHostsScript adds github.com's host keys to the account's
// known_hosts where they are missing, the file kept as .bak-DATE first.
func ghkKnownHostsScript(windows bool, keys []string, date string) string {
	var lines []string
	for _, k := range keys {
		if typ, blob, ok := ghkPublicKey(k); ok {
			lines = append(lines, ghkGitHub+" "+typ+" "+blob)
		}
	}
	sort.Strings(lines)
	if windows {
		return ghkWindowsFor("knownhosts", "", "", "", date, lines)
	}
	quoted := make([]string, len(lines))
	for i, l := range lines {
		quoted[i] = shellQuote(l)
	}
	return "set -- " + strings.Join(quoted, " ") + "\ndate=" + shellWord(date) + "\n" + ghkKnownHostsSh
}

const ghkKnownHostsSh = `d="$HOME/.ssh"; f="$d/known_hosts"
[ -d "$d" ] || { mkdir -p "$d" && chmod 700 "$d"; } || exit 1
if [ -f "$f" ] && [ ! -e "$f.bak-$date" ]; then cp -p "$f" "$f.bak-$date" || exit 1; fi
for l in "$@"; do
  [ -f "$f" ] && grep -qxF "$l" "$f" && continue
  printf '%s\n' "$l" >> "$f" || exit 1
done
printf 'changed\t%s\n' "$f"
`

// --- text ---------------------------------------------------------------------------

func ghkWrite(out io.Writer, r GitHubKeysReport) {
	if r.Account != "" {
		fmt.Fprintf(out, "GitHub account %s (token %s, used through the vault)\n", r.Account, r.Secret)
	}
	for _, row := range r.Devices {
		fmt.Fprintf(out, "%s: %s", row.Device, row.State)
		if row.Key != "" {
			fmt.Fprintf(out, ", %s", row.Key)
			if row.Fingerprint != "" {
				fmt.Fprintf(out, " (%s %s)", row.Type, row.Fingerprint)
			}
		}
		fmt.Fprintln(out)
		if row.Detail != "" {
			fmt.Fprintf(out, "  %s\n", row.Detail)
		}
		if row.SSH != "" {
			kex := "classical key exchange only (its ssh offers neither mlkem768x25519 nor sntrup761x25519)"
			if row.PostQuantum != "" {
				kex = "post-quantum key exchange " + row.PostQuantum
			}
			fmt.Fprintf(out, "  %s to %s, %s\n", row.SSH, row.Target, kex)
		}
		if row.Tweak != "" {
			fmt.Fprintf(out, "  tweak %s: %s\n", ghkTweakName, row.Tweak)
		}
	}
	if len(r.Other) > 0 {
		var names []string
		for _, k := range r.Other {
			names = append(names, fmt.Sprintf("%s (%s)", k.Title, k.Fingerprint))
		}
		fmt.Fprintf(out, "Other keys on the account, offered by no device read here (nothing is removed): %s\n", strings.Join(names, ", "))
	}
	if r.Detail != "" {
		fmt.Fprintln(out, r.Detail)
	}
	if r.DryRun && ghkQuestion(r) != "" {
		fmt.Fprintln(out, "Plan only; with -y lmice does the steps above.")
	}
}
