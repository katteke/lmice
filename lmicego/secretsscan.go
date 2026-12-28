package main

// lmice secrets: secrets lying where they should not, on the machine it runs
// on. A reader of files at rest, not of a push: lmice guard reads what
// leaves in a commit, lmice vault keeps what is put in it, lmice intrusion
// reads signs of a break-in, lmice malware what a virus scanner finds; none
// of them reads the files a person leaves behind (a key in the cloud
// folder, a password manager's export in Downloads, backup codes on the
// Desktop, a password typed to a coding agent and kept in its transcript).
// So it is a command of its own, in the vault's module, whose fixes all
// end in the vault. The shapes of secrets are redact.go's (secretSpans),
// the one list lmice has; this file adds only what a file's name, header
// or place says.
//
//	lmice secrets [scan] [--time 60s] [PATH]...
//	lmice secrets forget FILE:LINE -n | -y
//
// It reads, with a time budget: the cloud-synced folders (OneDrive,
// Dropbox, Google Drive, iCloud Drive, found the platform's way), Desktop,
// Downloads, Documents, lmice's own settings folder and the coding agents'
// transcripts and prompt histories (Claude Code's and Codex's
// history.jsonl, where every prompt typed is kept). A file the cloud keeps online
// only is judged by its name, never opened, so nothing is downloaded. A
// file whose size and time are unchanged since the last run, judged by the
// same rules (secretsRules), is not read again (the cache in lmice's state
// folder holds kinds and places, never a value). A run stopped by its
// budget is taken up where it stopped by the next one, which goes round to
// it, so every place is read within a few runs. lmice's own keys (the
// vault's, the fleet's) are where they belong; a vault key kept without a
// passphrase is said, with the vault's fix, and a token lmice reads from a
// file is said for later (info). A value published as an example or a
// shared default (secretsPublicExamples) is no finding. It never prints a
// secret: only where it is and what it looks like.
//
// A transcript is read for what the person typed alone (a user message):
// what a tool printed is the tool's (lmice withholds its own, redact.go),
// and a coding session on code is full of test keys. forget takes the
// values of the line a finding names and replaces each by [removed] in
// that line and in every other line where it stands as a word of its own
// (a tool or the agent may have repeated it), never inside a transcript's
// ids, and on the line itself only inside what was typed (never its cwd or
// another path). It keeps no copy of the file before (that copy would hold
// the very secret it removes) and removes one an earlier forget kept (by
// the exact name it gave it): rewriting is safe because only those values
// change, each changed line is checked to still be valid JSON, the file is
// replaced whole at once (a new file, synced, renamed over it), a
// transcript written in the last 10 minutes (a session still open) is
// refused, and so is one that changed after it was read.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const secretsSchema = "linuxmice.secrets.v1"

const secretsHelp = `lmice secrets: secrets lying where they should not on this machine, each with its fix (never the value)

It reads the cloud-synced folders (OneDrive, Dropbox, Google Drive, iCloud
Drive), Desktop, Downloads, Documents, lmice's settings folder and the coding
agents' transcripts and prompt histories (Claude Code, Codex) for: private keys, age keys,
WireGuard keys, providers' tokens, password managers' exports, an unlocked
folder vault, files named like backup or recovery codes or a password list,
pictures of passwords, Outlook data files and mailbox exports, and in a
transcript a message that looks like a password typed alone. A file the
cloud keeps online only is judged by its name and never opened. lmice's own
keys (the vault's, the fleet's) are not reported, except a vault key kept
without a passphrase (lmice vault protect VAULT); a token lmice reads from a
file is info. Published examples and shared defaults (wg(8)'s example keys,
the Supabase CLI's local keys) are no finding; a Google API key (Gemini's
too) is warn, except on a saved web page (.html, .htm, .js, .css), where it
is info (a browser key, restricted in the console). An Outlook data file in
use is info, except in a cloud folder, which uploads it.
Exit 4 when something critical or warn is found; info alone exits 0.

Usage:
  lmice secrets [scan] [--time 60s] [PATH]... [-o json]
      --time D      the time budget (default 60s, at most 1h); a run that
                    stops at it says so, and the next run starts where it
                    stopped, so every place is read within a few runs
      PATH          read these folders or files instead of the usual places
  lmice secrets forget FILE:LINE -n | -y
                    in a transcript: the secret on that line replaced by
                    [removed] there and wherever it stands as a word of its
                    own in another line; no copy of the file before is kept
                    (it would hold the secret), and one an earlier forget
                    kept (FILE.bak-YYYY-MM-DD) is removed; any other .bak-
                    file is left and named
`

// secretsTimeDefault is the time budget without --time; Attention's run
// waits 4 minutes for an answer (attentionlocal.go).
const secretsTimeDefault = 60 * time.Second

// secretsReadMax is the most of an ordinary file read; a larger one is
// judged by its name. A transcript is read whole, a line at a time.
const secretsReadMax = 4 << 20

// secretsRecent: a transcript written this recently may belong to a session
// still open, which would write over a rewrite.
const secretsRecent = 10 * time.Minute

// SecretsReport is what lmice secrets scan says.
type SecretsReport struct {
	SchemaVersion string          `json:"schema_version"`
	Device        string          `json:"device"`
	Status        string          `json:"status"`
	Detail        string          `json:"detail"`
	Places        []SecretsPlace  `json:"places"`
	Findings      []SecretFinding `json:"findings"`
	// Files read for their content this run; Cached judged from the
	// cache; Online judged by name (kept online by the cloud); Large
	// judged by name (over secretsReadMax).
	Read    int  `json:"read"`
	Cached  int  `json:"cached"`
	Online  int  `json:"online"`
	Large   int  `json:"large"`
	TookMS  int  `json:"took_ms"`
	Budget  int  `json:"budget_seconds"`
	Stopped bool `json:"stopped"`
}

// SecretsPlace is one place read.
type SecretsPlace struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Cloud bool   `json:"cloud"`
	// read, missing, inside (read as part of another place) or stopped.
	State string `json:"state"`
	Files int    `json:"files"`
}

// SecretFinding is one secret found: its kind, where, how old, the fix.
type SecretFinding struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
	// Line is the line in the file (1 is the first), 0 for the whole file.
	Line int `json:"line,omitempty"`
	// Place is the place it was found in; Cloud: a cloud-synced folder.
	Place    string `json:"place"`
	Cloud    bool   `json:"cloud"`
	Modified string `json:"modified"`
	AgeDays  int    `json:"age_days"`
	Fix      string `json:"fix"`
}

// secretHit is a finding as a file's read gives it, before its place:
// what is cached.
type secretHit struct {
	Kind string `json:"kind"`
	Line int    `json:"line,omitempty"`
	// At is a transcript line's own time (RFC 3339), when it has one.
	At string `json:"at,omitempty"`
	// Severity, when what was found says it (an Outlook data file in use),
	// else add's rule.
	Severity string `json:"severity,omitempty"`
}

// The kinds a finding can be. keyKinds and exportKinds are the ones a
// cloud folder makes critical.
const (
	kindKey          = "private key"
	kindKeyProtected = "private key, passphrase-protected"
	kindAge          = "age secret key"
	kindExport       = "password manager export"
	// kindFolderVault is an encrypted folder vault's archive left
	// unlocked (a tar holding its manifest, folderVaultManifest).
	kindFolderVault  = "unlocked folder vault"
	kindCodes        = "backup or recovery codes"
	kindPasswordFile = "password list or picture of a password"
	kindMailbox      = "mailbox export"
	kindOutlook      = "Outlook data file or export"
	kindTyped        = "password typed in a chat"
	kindVaultKey     = "vault key kept without a passphrase"
	kindLmiceToken   = "token lmice reads from a file, outside the vault"
	// kindGoogleKey is redact.go's name for an AIza key.
	kindGoogleKey = "Google API key"
)

func secretKeyKind(kind string) bool {
	return kind == kindKey || kind == kindAge || kind == kindVaultKey || strings.HasPrefix(kind, "WireGuard")
}

// lmiceOwnFile: path is one of lmice's own keys or tokens, kept where it is
// by design and so no secret lying outside the vault, as their owners name
// them: the vault's keys (vault.KeyDir: VAULT.key, VAULT.key.age, the old key
// vault protect keeps as VAULT.key.bak-DATE.age, VAULT.pub and the wrong
// one vault fix-pub keeps as VAULT.pub.bad-DATE), this device's
// fleet and reach key (fleetKeyPath, reachFiles), and on a release host its
// signing key and tokens (releasehost.go, githubTokenFile, githubpush.go),
// each with a .bak- copy beside it. kind is what of it is still said (""
// for nothing): a vault's key kept unprotected where vault protect would
// seal it with a passphrase (the agents' vault, vault.Org, stays plain by
// design, as protect refuses it), and a token lmice reads from a file
// (info). Any other file in the vault's key folder (VAULT.key.wiping, the
// plain key an interrupted protect left, or a stray copy) is no file of
// lmice's: it is said as a vault key, never passed over.
func lmiceOwnFile(path string) (own bool, kind string) {
	if pathWithin(path, vault.KeyDir()) {
		base := filepath.Base(path)
		if v, ok := strings.CutSuffix(base, ".key"); ok && vault.Plain(v) {
			if v != vault.Org() {
				return true, kindVaultKey
			}
			return true, ""
		}
		for _, suffix := range []string{".key.age", ".pub"} {
			if v, ok := strings.CutSuffix(base, suffix); ok && vault.Plain(v) {
				return true, ""
			}
		}
		if rest, ok := strings.CutSuffix(base, ".age"); ok {
			if v, _, ok := strings.Cut(rest, ".key.bak-"); ok && vault.Plain(v) {
				return true, ""
			}
		}
		// A wrong public half vault fix-pub kept aside: a public key, no
		// secret.
		if v, _, ok := strings.Cut(base, ".pub.bad-"); ok && vault.Plain(v) {
			return true, ""
		}
		// A stopped vault rekey's new public half and its swap record: no
		// secret. Its new key (VAULT.key.rekey-new) is said, with its fix.
		for _, suffix := range []string{".pub.rekey-new", ".rekey-commit"} {
			if v, ok := strings.CutSuffix(base, suffix); ok && vault.Plain(v) {
				return true, ""
			}
		}
		return false, kindVaultKey
	}
	home := vault.Home()
	shell := func(p string) string { return filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(p, "$HOME/"))) }
	_, reach, _ := reachFiles(home)
	lower := strings.ToLower(path)
	is := func(f string) bool {
		f = strings.ToLower(filepath.Clean(f))
		return lower == f || strings.HasPrefix(lower, f+".bak-")
	}
	for _, f := range []string{fleetKeyPath(), reach, shell(releaseSigningKey)} {
		if is(f) {
			return true, ""
		}
	}
	for _, f := range []string{shell(releaseTokenFile), githubTokenFile(home), shell(ghpTokenFile)} {
		if is(f) {
			return true, kindLmiceToken
		}
	}
	return false, ""
}

func secretExportKind(kind string) bool { return kind == kindExport || kind == kindFolderVault }

// secretsPlace is a place to read, before it is read.
type secretsPlace struct {
	name, path string
	cloud      bool
}

// secretsPlaces are the places read on this machine: the cloud folders
// first (a Desktop or Documents moved into one is read there, as a cloud
// folder), then the home folders, lmice's settings and the transcripts.
func secretsPlaces(home string) []secretsPlace {
	var out []secretsPlace
	add := func(name, path string, cloud bool) {
		if path == "" {
			return
		}
		path = filepath.Clean(path)
		for _, p := range out {
			if strings.EqualFold(p.path, path) {
				return
			}
		}
		out = append(out, secretsPlace{name, path, cloud})
	}
	for _, c := range cloudFolders(home) {
		add(c.name, c.path, true)
	}
	for _, d := range []string{"Desktop", "Downloads", "Documents"} {
		add(d, filepath.Join(home, d), false)
	}
	add("lmice settings", filepath.Join(home, ".config", "linuxmice"), false)
	for _, t := range transcriptFolders(home) {
		add(t.name, t.path, false)
	}
	return out
}

// cloudFolders are the cloud-synced folders here, each found the way its
// own client says: OneDrive's environment variables (OneDrive,
// OneDriveCommercial, OneDriveConsumer, which its client sets for the
// account) and folders named OneDrive or "OneDrive - ORG" in the home;
// Dropbox's info.json; Google Drive's and iCloud Drive's home folders; on a
// Mac every folder of ~/Library/CloudStorage and iCloud's Mobile
// Documents.
func cloudFolders(home string) []secretsPlace {
	var out []secretsPlace
	add := func(name, path string) {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			out = append(out, secretsPlace{name, path, true})
		}
	}
	if platform.NativeWindows {
		for _, v := range []string{"OneDriveCommercial", "OneDriveConsumer", "OneDrive"} {
			if p := os.Getenv(v); p != "" {
				add(filepath.Base(p), p)
			}
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(home, "OneDrive*")); len(matches) > 0 {
		for _, m := range matches {
			add(filepath.Base(m), m)
		}
	}
	for _, info := range []string{
		filepath.Join(os.Getenv("APPDATA"), "Dropbox", "info.json"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Dropbox", "info.json"),
		filepath.Join(home, ".dropbox", "info.json"),
	} {
		for _, p := range dropboxFolders(info) {
			add("Dropbox", p)
		}
	}
	add("Dropbox", filepath.Join(home, "Dropbox"))
	add("Google Drive", filepath.Join(home, "Google Drive"))
	add("iCloud Drive", filepath.Join(home, "iCloudDrive"))
	if platform.NativeMac || runtime.GOOS == "darwin" {
		if matches, _ := filepath.Glob(filepath.Join(home, "Library", "CloudStorage", "*")); len(matches) > 0 {
			for _, m := range matches {
				add(filepath.Base(m), m)
			}
		}
		add("iCloud Drive", filepath.Join(home, "Library", "Mobile Documents", "com~apple~CloudDocs"))
	}
	return out
}

// dropboxFolders are the folders Dropbox's info.json names (personal and
// business accounts).
func dropboxFolders(info string) []string {
	raw, err := os.ReadFile(info)
	if err != nil || len(raw) > 1<<20 {
		return nil
	}
	var accounts map[string]struct {
		Path string `json:"path"`
	}
	if json.Unmarshal(raw, &accounts) != nil {
		return nil
	}
	var out []string
	for _, a := range accounts {
		if a.Path != "" && filepath.IsAbs(a.Path) {
			out = append(out, a.Path)
		}
	}
	sort.Strings(out)
	return out
}

// agentHomes are Claude Code's folder (CLAUDE_CONFIG_DIR, else ~/.claude)
// and Codex's (CODEX_HOME, else ~/.codex).
func agentHomes(home string) (claude, codex string) {
	if claude = os.Getenv("CLAUDE_CONFIG_DIR"); claude == "" {
		claude = filepath.Join(home, ".claude")
	}
	if codex = os.Getenv("CODEX_HOME"); codex == "" {
		codex = filepath.Join(home, ".codex")
	}
	return claude, codex
}

// transcriptFolders are the coding agents' transcripts: Claude Code's
// projects folder and Codex's sessions, and each one's prompt history
// (history.jsonl, every prompt typed, kept apart from the sessions).
func transcriptFolders(home string) []secretsPlace {
	claude, codex := agentHomes(home)
	return []secretsPlace{
		{"Claude Code transcripts", filepath.Join(claude, "projects"), false},
		{"Codex transcripts", filepath.Join(codex, "sessions"), false},
		{"Claude Code prompt history", filepath.Join(claude, "history.jsonl"), false},
		{"Codex prompt history", filepath.Join(codex, "history.jsonl"), false},
	}
}

// historyFile: path is a coding agent's prompt history (history.jsonl in
// Claude Code's or Codex's own folder).
func historyFile(path string) bool {
	if filepath.Base(path) != "history.jsonl" {
		return false
	}
	dir := filepath.ToSlash(filepath.Dir(path))
	if strings.HasSuffix(dir, "/.claude") || strings.HasSuffix(dir, "/.codex") {
		return true
	}
	for _, v := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME"} {
		if c := os.Getenv(v); c != "" && dir == filepath.ToSlash(filepath.Clean(c)) {
			return true
		}
	}
	return false
}

// transcriptFile: path is a coding agent's transcript (or a .bak- copy of
// one), or its prompt history, read for what the person typed.
func transcriptFile(path string) bool {
	if historyFile(path) {
		return true
	}
	slash := filepath.ToSlash(path)
	inside := strings.Contains(slash, "/.claude/projects/") || strings.Contains(slash, "/.codex/sessions/")
	if c := os.Getenv("CLAUDE_CONFIG_DIR"); c != "" && strings.HasPrefix(slash, filepath.ToSlash(filepath.Join(c, "projects"))+"/") {
		inside = true
	}
	if c := os.Getenv("CODEX_HOME"); c != "" && strings.HasPrefix(slash, filepath.ToSlash(filepath.Join(c, "sessions"))+"/") {
		inside = true
	}
	base := filepath.Base(path)
	return inside && (strings.HasSuffix(base, ".jsonl") || strings.Contains(base, ".jsonl.bak-"))
}

// forgetCopySuffix is what an earlier forget put after a transcript's name
// for the copy it kept: .bak-YYYY-MM-DD, or .bak-YYYY-MM-DD-HHMMSS when that
// day's was taken. Any other .bak- file is someone else's.
var forgetCopySuffix = regexp.MustCompile(`^\.bak-\d{4}-\d{2}-\d{2}(?:-\d{6})?$`)

// forgetCopyOf: name is the copy an earlier forget kept of the transcript
// base.
func forgetCopyOf(base, name string) bool {
	rest, ok := strings.CutPrefix(name, base)
	return ok && strings.HasSuffix(base, ".jsonl") && forgetCopySuffix.MatchString(rest)
}

// forgetCopy: path is the copy an earlier forget kept of a transcript.
func forgetCopy(path string) bool {
	base := filepath.Base(path)
	at := strings.LastIndex(base, ".jsonl.bak-")
	return at > 0 && forgetCopyOf(base[:at+len(".jsonl")], base)
}

// secretsSkipDirs are folders never read: rebuildable output and caches,
// a checkout's history and code's test data. Outlook's own folder
// (Documents\Outlook Files) is read: it is where Outlook writes an export
// too (backup.pst).
var secretsSkipDirs = []string{".git", "node_modules", "target", ".venv", "venv", "__pycache__", ".cache", ".Trash", "testdata", "fixtures"}

// secretsCodeMarks make a folder code: a checkout's history, or a Go,
// Node, Rust or Python project, also when copied without its .git (a cloud
// folder's mirror of one). The keys its source and tests hold are code's,
// for the push check where it is pushed, and would drown the list.
var secretsCodeMarks = []string{".git", "go.mod", "package.json", "Cargo.toml", "pyproject.toml"}

// secretsLogic is bumped when the code that judges a file's content
// changes (what is read, typedPassword, exportKind, the code folders,
// secretsPublicExamples, the prompt histories); the patterns count by
// themselves (secretsRules).
const secretsLogic = "4"

// secretsPublicExamples are values that have a secret's shape and are
// published for everyone: examples in a manual and the defaults a tool
// gives every user alike. Found, they are no finding (a saved copy of the
// manual, a QA report of a local stack). Each is kept as the SHA-256 of
// the value and compared whole, never by a prefix, so a real key that
// starts alike is still found, and this file holds nothing the push check
// would take for a secret. A value is added with its source.
var secretsPublicExamples = map[string]string{
	// wg(8), CONFIGURATION FILE FORMAT EXAMPLE: the PrivateKey of its
	// example configuration (the man page wg(8), as WireGuard's tools ship it).
	"ea1ca3e25b35a51ea7c8c9e5434d6faa6d49963d09845fb49028aaa4f6a2e709": "wg(8) example PrivateKey",
	// wg-quick(8), EXAMPLES: its example's PrivateKey and PresharedKey
	// (the man page wg-quick(8)).
	"31bd5694cf5e601e9ea977e532b85adc5ab72a57deba87bb3268ab73cf2e9d7c": "wg-quick(8) example PrivateKey",
	"f00f15c9bc65f1cf6db14145c9ad5da3e4eee128e7e2ae831850af38e8d64606": "wg-quick(8) example PresharedKey",
	// The Supabase CLI's local stack (supabase start), the same on every
	// machine: DEFAULT_LOCAL_SECRET_KEY and DEFAULT_LOCAL_PUBLISHABLE_KEY in
	// github.com/supabase/cli packages/stack/src/Defaults.ts, and the
	// legacy demo JWTs (iss supabase-demo) for the anon and service_role
	// roles, as its start command gives them (apps/cli/src/commands/start/
	// testdata/config-precedence/start/no-overrides.json, commit c447bcea)
	// and Supabase's examples' .env.example.
	"c85debb55f2f204d868cc1552c42faa143b4c675f61363ab040dd50b5b5304cd": "Supabase CLI local secret key",
	"9705102db0d5f99ee08daa19a73e510d9877a2a9add9369da247cbbe6c2a0140": "Supabase CLI local publishable key",
	"bf1725a8f98bea37e88618702e725ba84bd8acdb2647c5e0ed638bfd685791cf": "Supabase CLI local anon JWT",
	"70541e07fd4f900b66e289f5be55c85f9bef1def4924a5b0c518c45ea1688c12": "Supabase CLI local service_role JWT",
}

// secretPublicExample: value is one of secretsPublicExamples, whole.
func secretPublicExample(value string) bool {
	sum := sha256.Sum256([]byte(value))
	_, ok := secretsPublicExamples[hex.EncodeToString(sum[:])]
	return ok
}

// secretsRules names the rules a cached read was judged by: secretsLogic
// and every pattern a file's content is read with (redact.go's and this
// file's). A cache of other rules is dropped, so a new pattern reaches the
// files read before it.
func secretsRules() string {
	h := sha256.New()
	io.WriteString(h, secretsLogic)
	for _, re := range []*regexp.Regexp{pemBegin, pemEnd, pemBody, passwordLead, folderVaultManifest} {
		io.WriteString(h, "\x00"+re.String())
	}
	for _, v := range secretValues {
		fmt.Fprintf(h, "\x00%s\x00%s\x00%v", v.kind, v.re, v.token)
	}
	for _, sum := range slices.Sorted(maps.Keys(secretsPublicExamples)) {
		io.WriteString(h, "\x00"+sum)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// secretsCacheEntry is one file's last read.
type secretsCacheEntry struct {
	Size int64       `json:"size"`
	Mod  int64       `json:"mod"`
	Hits []secretHit `json:"hits,omitempty"`
}

// secretsResume is where a run stopped at its time budget: the place and
// the file it had not read yet. The next run starts there and goes round
// to it.
type secretsResume struct {
	Place string `json:"place"`
	File  string `json:"file"`
}

// secretsCachePath is where the cache is kept.
func secretsCachePath(home string) string {
	return filepath.Join(home, ".local", "state", "linuxmice", "secrets-scan.json")
}

// loadSecretsCache is the cache's files, none when they were judged by
// other rules, and where earlier runs stopped: a place's path to the file
// its run had not read yet, one per place, so a stopped run of other
// places (lmice secrets PATH) leaves the usual places' own.
func loadSecretsCache(path string) (map[string]secretsCacheEntry, map[string]string) {
	out, resume := map[string]secretsCacheEntry{}, map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, resume
	}
	var doc struct {
		Rules  string                       `json:"rules"`
		Resume map[string]string            `json:"resume_at"`
		Files  map[string]secretsCacheEntry `json:"files"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return out, resume
	}
	if doc.Files != nil && doc.Rules == secretsRules() {
		out = doc.Files
	}
	if doc.Resume != nil {
		resume = doc.Resume
	}
	return out, resume
}

func saveSecretsCache(path string, files map[string]secretsCacheEntry, resume map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(map[string]any{"schema_version": "linuxmice.secrets.cache.v1", "rules": secretsRules(), "resume_at": resume, "files": files})
	if err != nil {
		return err
	}
	// A file of its own: Attention's run and a person's may overlap.
	f, err := os.CreateTemp(filepath.Dir(path), "secrets-scan-*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// secretsScanner is one run.
type secretsScanner struct {
	deadline time.Time
	now      time.Time
	old, new map[string]secretsCacheEntry
	report   *SecretsReport
	stopped  bool
	// resume is where this run stopped reading; code, the folders found to
	// be code; seen, the files judged this run.
	resume *secretsResume
	code   map[string]bool
	seen   map[string]bool
	// cached: this stretch judges by name and cache alone, and leaves a
	// file to read for when the run comes round to it.
	cached bool
}

// secretsLeg is one stretch of a run: a place, from the file from and
// before the file until in the walk's order ("" for its start or end);
// cached: judged by name and cache alone.
type secretsLeg struct {
	place       int
	from, until string
	cached      bool
}

// scanSecrets reads places within budget, with the cache at cachePath.
// Every file is judged first by name and cache alone (a stat each, so all
// the cache knows is said however early the run stops); then what needs
// reading is read, from where the last run stopped round to it.
func scanSecrets(places []secretsPlace, budget time.Duration, cachePath string, now time.Time) SecretsReport {
	start := time.Now()
	r := SecretsReport{SchemaVersion: secretsSchema, Device: platform.DeviceName(""), Budget: int(budget / time.Second), Places: []SecretsPlace{}, Findings: []SecretFinding{}}
	old, resumes := loadSecretsCache(cachePath)
	s := &secretsScanner{deadline: start.Add(budget), now: now, old: old, new: map[string]secretsCacheEntry{}, report: &r, code: map[string]bool{}, seen: map[string]bool{}}
	var clouds []string
	for _, p := range places {
		if p.cloud {
			clouds = append(clouds, p.path)
		}
	}
	// A place inside one before it (a Desktop moved into a cloud folder) is
	// read as part of that one.
	infos := make([]fs.FileInfo, len(places))
	for i, p := range places {
		place := SecretsPlace{Name: p.name, Path: p.path, Cloud: p.cloud}
		info, err := os.Stat(p.path)
		switch {
		case err != nil:
			place.State = "missing"
		case slices.ContainsFunc(r.Places, func(q SecretsPlace) bool { return q.State != "missing" && pathWithin(p.path, q.Path) }):
			place.State = "inside"
		}
		infos[i] = info
		r.Places = append(r.Places, place)
	}
	// Where an earlier run of these places stopped: the first of them that
	// has a resume point.
	at := slices.IndexFunc(places, func(p secretsPlace) bool { _, ok := resumes[p.path]; return ok })
	resume := &secretsResume{}
	if at >= 0 {
		resume = &secretsResume{Place: places[at].path, File: resumes[places[at].path]}
	}
	// First every place by name and cache alone, then the reading.
	var legs []secretsLeg
	for i := range places {
		legs = append(legs, secretsLeg{place: i, cached: true})
	}
	if at < 0 {
		for i := range places {
			legs = append(legs, secretsLeg{place: i})
		}
	} else {
		legs = append(legs, secretsLeg{place: at, from: resume.File})
		for i := at + 1; i < len(places); i++ {
			legs = append(legs, secretsLeg{place: i})
		}
		for i := 0; i < at; i++ {
			legs = append(legs, secretsLeg{place: i})
		}
		legs = append(legs, secretsLeg{place: at, until: resume.File})
	}
	for _, l := range legs {
		p, place, info := places[l.place], &r.Places[l.place], infos[l.place]
		switch {
		case place.State == "missing" || place.State == "inside":
		case s.stopped:
			place.State = "stopped"
		default:
			cloud := p.cloud || slices.ContainsFunc(clouds, func(c string) bool { return pathWithin(p.path, c) })
			place.Cloud = cloud
			s.cached = l.cached
			if info.IsDir() {
				place.Files += s.walk(p, cloud, l.from, l.until)
			} else if l.until == "" && !s.seen[p.path] {
				s.file(p, cloud, p.path, info)
				if s.seen[p.path] {
					place.Files = 1
				}
			}
			switch {
			case s.stopped:
				place.State = "stopped"
			case !l.cached:
				// A place judged by cache alone so far is read when the
				// run comes round to it.
				place.State = "read"
			}
		}
	}
	for i := range r.Places {
		if r.Places[i].State == "" {
			r.Places[i].State = "stopped"
		}
	}
	// What was not reached keeps its last read for the next run, and so
	// does what lies outside this run's places (lmice secrets PATH): only
	// a file gone from a place read whole is forgotten.
	for k, v := range s.old {
		if _, ok := s.new[k]; !ok && (s.stopped || !slices.ContainsFunc(places, func(p secretsPlace) bool { return pathWithin(k, p.path) })) {
			s.new[k] = v
		}
	}
	// This run's places lose their resume points and a stopped run sets its
	// own; another run's (lmice secrets PATH, or the usual places after
	// one) stay as they were.
	for _, p := range places {
		delete(resumes, p.path)
	}
	if s.stopped && s.resume != nil {
		resumes[s.resume.Place] = s.resume.File
	}
	_ = saveSecretsCache(cachePath, s.new, resumes)
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
	r.Stopped = s.stopped
	r.TookMS = int(time.Since(start) / time.Millisecond)
	r.Status, r.Detail = "ok", "nothing found"
	crit, warn, info := 0, 0, 0
	for _, f := range r.Findings {
		switch f.Severity {
		case "critical":
			crit++
		case "warn":
			warn++
		default:
			info++
		}
	}
	switch {
	case crit > 0:
		r.Status = "critical"
	case warn > 0:
		r.Status = "warn"
	}
	if crit+warn+info > 0 {
		r.Detail = fmt.Sprintf("%d critical, %d warn, %d info", crit, warn, info)
	}
	if s.stopped {
		r.Detail += fmt.Sprintf("; stopped at the time budget (%s): the rest is read first next run, or give --time", budget)
	}
	return r
}

// pathWithin: path is dir or inside it (case ignored, as on Windows and macOS).
func pathWithin(path, dir string) bool {
	rel, err := filepath.Rel(strings.ToLower(dir), strings.ToLower(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// walkBefore: a comes before b in filepath.WalkDir's order (each folder's
// names sorted, a folder before what it holds).
func walkBefore(a, b string) bool {
	as, bs := strings.Split(a, string(filepath.Separator)), strings.Split(b, string(filepath.Separator))
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] != bs[i] {
			return as[i] < bs[i]
		}
	}
	return len(as) < len(bs)
}

// overBudget: the time budget is spent and this run has read a file. The
// passes by name and cache run whole and may take the whole budget on a
// large tree; a run that then read nothing would never move on, so each
// run reads at least one file.
func (s *secretsScanner) overBudget() bool {
	return s.report.Read > 0 && time.Now().After(s.deadline)
}

// walk reads one folder, its files from the file from and before the file
// until ("" for none); the number of files seen.
func (s *secretsScanner) walk(p secretsPlace, cloud bool, from, until string) int {
	n := 0
	_ = filepath.WalkDir(p.path, func(path string, d fs.DirEntry, err error) error {
		if s.stopped {
			return filepath.SkipAll
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != p.path && slices.Contains(secretsSkipDirs, d.Name()) {
				return filepath.SkipDir
			}
			if path != p.path {
				// A checkout's files are the push check's (lmice guard),
				// and its test keys would drown the list.
				if _, err := os.Lstat(filepath.Join(path, ".git")); err == nil {
					return filepath.SkipDir
				}
				// A folder wholly before where this stretch starts.
				if from != "" && walkBefore(path, from) && !strings.HasPrefix(from, path+string(filepath.Separator)) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if from != "" && walkBefore(path, from) {
			return nil
		}
		if until != "" && !walkBefore(path, until) {
			return filepath.SkipAll
		}
		if s.seen[path] {
			return nil
		}
		// A stretch judged by cache alone reads nothing (a stat a file)
		// and runs whole, so what the cache knows is always said.
		if !s.cached && s.overBudget() {
			s.stopped = true
			s.resume = &secretsResume{Place: p.path, File: path}
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if s.file(p, cloud, path, info); s.seen[path] {
			n++
		}
		return nil
	})
	return n
}

// file judges one file: by its name always, by its content when it is
// here (not online only), small enough and not read before as it is now.
// A file judged is marked seen; one left to read later is not.
func (s *secretsScanner) file(p secretsPlace, cloud bool, path string, info fs.FileInfo) {
	if own, kind := lmiceOwnFile(path); own || kind != "" {
		s.seen[path] = true
		if kind != "" {
			s.add(p, cloud, path, info, []secretHit{{Kind: kind}})
		}
		return
	}
	var hits []secretHit
	if kind := secretNameKind(filepath.Base(path)); kind != "" {
		h := secretHit{Kind: kind}
		if kind == kindOutlook && !cloud && !cloudOnly(info) && (strings.EqualFold(filepath.Ext(path), ".ost") || fileInUse(path)) {
			// Outlook's own data file: an offline cache (.ost), or a .pst
			// Outlook holds open now. A .pst not open may be an export, so
			// it stays warn, and so does one in a cloud folder, which
			// uploads it as Outlook writes it.
			h.Severity = "info"
		}
		hits = append(hits, h)
	}
	transcript := transcriptFile(path)
	switch {
	case cloudOnly(info):
		s.report.Online++
	case !transcript && info.Size() > secretsReadMax:
		s.report.Large++
	case !transcript && !secretReadable(filepath.Base(path)):
	default:
		key := path
		e, ok := s.old[key]
		if ok && e.Size == info.Size() && e.Mod == info.ModTime().UnixNano() {
			s.report.Cached++
			hits = append(hits, e.Hits...)
			s.new[key] = e
			break
		}
		if s.cached {
			return
		}
		var found []secretHit
		var complete bool
		if transcript {
			found, complete = s.readTranscript(path)
		} else {
			found, complete = readSecretFile(path)
		}
		if !complete {
			if s.stopped {
				// Cut off partway: the next run starts with this file.
				s.resume = &secretsResume{Place: p.path, File: path}
			}
			return
		}
		s.report.Read++
		s.new[key] = secretsCacheEntry{Size: info.Size(), Mod: info.ModTime().UnixNano(), Hits: found}
		hits = append(hits, found...)
	}
	s.seen[path] = true
	if len(hits) > 0 && !secretFileByName(filepath.Base(path)) && s.inCode(p.path, path) {
		// In code, a key's shape in its source or tests is code's: a hit
		// on a line (a pattern in the content) goes. What the name says,
		// an export, an unlocked folder vault, and an .env or id_ file's
		// keys stay.
		hits = slices.DeleteFunc(hits, func(h secretHit) bool { return h.Line > 0 })
	}
	s.add(p, cloud, path, info, hits)
}

// secretFileByName: a file whose name says it holds secrets and no code:
// .env and its kin, an SSH key (id_..., its .pub aside).
func secretFileByName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, ".env") || strings.HasPrefix(lower, "id_") && filepath.Ext(lower) != ".pub"
}

// secretSiteFile: a file of a saved web page or a site's export (.html,
// .htm, .js, .css), where a Google API key is a browser key the page
// embeds. Anywhere else an AIza key may as well be a program's (a Gemini
// key bills its owner), so only these make it info.
func secretSiteFile(name string) bool {
	return slices.Contains([]string{"html", "htm", "js", "css"}, strings.TrimPrefix(strings.ToLower(filepath.Ext(name)), "."))
}

// inCode: path lies in a folder of code below the place root (one that
// holds a secretsCodeMarks file), asked only of a file with a finding.
func (s *secretsScanner) inCode(root, path string) bool {
	for dir := filepath.Dir(path); dir != root && pathWithin(dir, root); dir = filepath.Dir(dir) {
		code, ok := s.code[dir]
		if !ok {
			code = slices.ContainsFunc(secretsCodeMarks, func(m string) bool {
				_, err := os.Lstat(filepath.Join(dir, m))
				return err == nil
			})
			s.code[dir] = code
		}
		if code {
			return true
		}
	}
	return false
}

// add turns a file's hits into findings, one per kind and line.
func (s *secretsScanner) add(p secretsPlace, cloud bool, path string, info fs.FileInfo, hits []secretHit) {
	seen := map[string]bool{}
	if slices.ContainsFunc(hits, func(h secretHit) bool { return h.Kind == kindExport }) {
		// Its content said what its name guessed.
		seen[kindPasswordFile+"\x000"] = true
	}
	for _, h := range hits {
		id := h.Kind + "\x00" + strconv.Itoa(h.Line)
		if seen[id] {
			continue
		}
		seen[id] = true
		mod := info.ModTime()
		if t, err := time.Parse(time.RFC3339Nano, h.At); err == nil {
			mod = t
		}
		f := SecretFinding{Kind: h.Kind, Severity: "warn", Path: path, Line: h.Line, Place: p.name, Cloud: cloud,
			Modified: mod.UTC().Format(time.RFC3339), AgeDays: max(0, int(s.now.Sub(mod).Hours()/24))}
		switch {
		case h.Severity != "":
			f.Severity = h.Severity
		case cloud && (secretKeyKind(h.Kind) || secretExportKind(h.Kind)):
			f.Severity = "critical"
		case h.Kind == kindLmiceToken:
			f.Severity = "info"
		case h.Kind == kindGoogleKey && !transcriptFile(path) && secretSiteFile(path):
			// A browser key, as a web page embeds one (Maps, Firebase):
			// Google has it restricted to a site and its APIs, not kept
			// secret. Anywhere else (a note, a settings file, a chat) it may
			// be a program's, a Gemini key among them, and stays warn.
			f.Severity = "info"
		}
		f.Fix = secretFix(f)
		s.report.Findings = append(s.report.Findings, f)
	}
}

// secretFix is what to do about a finding.
func secretFix(f SecretFinding) string {
	where := "this file"
	if f.Cloud {
		where = "this file and its copy in the cloud's recycle bin (and version history)"
	}
	base := filepath.Base(f.Path)
	switch {
	case f.Kind == kindVaultKey && strings.HasSuffix(base, ".key.wiping"):
		v := strings.TrimSuffix(base, ".key.wiping")
		return fmt.Sprintf("the plain key a stopped lmice vault protect left behind: run lmice vault protect %s -y again at a terminal, which overwrites and removes it", v)
	case f.Kind == kindVaultKey && strings.HasSuffix(base, ".rekey-new"):
		v, _, _ := strings.Cut(base, ".key")
		return fmt.Sprintf("the new key a stopped lmice vault rekey left beside the vault's own: run lmice vault rekey %s --pq -y again at a terminal, which finishes the rekey or removes it", v)
	case f.Kind == kindVaultKey && !strings.HasSuffix(base, ".key"):
		return "a file in the vault's key folder that is none of its keys: a copy of a vault's key opens that vault's secrets as the key does; find out what it is, then delete it: " + deleteCommand(f.Path)
	case f.Kind == kindVaultKey:
		// Never deleted: the vault's secrets open with this key alone.
		v := strings.TrimSuffix(base, ".key")
		return fmt.Sprintf("keep it, sealed with a passphrase only you hold: lmice vault protect %s -y at a terminal (or the GUI's Vault page, Protect); never delete it, the %s vault's secrets open with it alone", v, v)
	case f.Kind == kindLmiceToken:
		return "lmice reads this token from this file (readable by you alone), not yet from the vault: keep the folder out of any cloud sync, and give the token the least rights its command needs"
	case forgetCopy(f.Path):
		return "a copy an earlier lmice secrets forget kept, with the secret it removed: delete it (" + deleteCommand(f.Path) + "); a forget on the transcript removes it too"
	case strings.Contains(base, ".jsonl.bak-"):
		return "a copy of a transcript that lmice did not make, with the secret in it: check what it is, then delete it (" + deleteCommand(f.Path) + ")"
	case f.Kind == kindTyped || transcriptFile(f.Path) && f.Line > 0:
		// Before the Google key's case: in a chat it is a key someone
		// typed, whatever its kind.
		return fmt.Sprintf("change it where it is used (a transcript is kept as long as the agent's settings say, and read by whatever reads them), put the new one in the vault (lmice vault add VAULT/NAME -y), then take it out of the transcript: lmice secrets forget %s:%d -y", f.Path, f.Line)
	case f.Kind == kindGoogleKey && f.Severity == "info":
		return "a browser key as web pages embed one, not secret by Google's design: restrict it to its site and APIs in the Google Cloud console (APIs & Services, Credentials)"
	case f.Kind == kindOutlook && f.Cloud:
		return "an Outlook data file in a cloud folder is uploaded as Outlook writes it: move it out of the synced folder (Outlook: File, Account Settings, Data Files; or close Outlook and move it), and keep an export only in an encrypted place"
	case f.Kind == kindOutlook && f.Severity == "info":
		return "Outlook's own data file (its mail, open in Outlook now): keep it; an export of it belongs in an encrypted place"
	case secretKeyKind(f.Kind) || f.Kind == kindKeyProtected:
		return "a key that sat here may have been copied: make a new one and remove the old one where it is trusted; keep a key only in ~/.ssh or the vault (lmice vault add VAULT/NAME -y, at the hidden prompt), then delete " + where
	case secretExportKind(f.Kind):
		return "import it into the vault (lmice vault import FILE --from bitwarden|chrome|firefox|proton on a fleet device's lmice; on lmice.exe lmice vault add VAULT/NAME -y for each), then delete " + where
	case f.Kind == kindCodes:
		return "keep the codes in the vault (lmice vault add VAULT/NAME --stdin json, the codes as its note) or in an encrypted folder vault, then delete " + where
	case f.Kind == kindMailbox || f.Kind == kindOutlook:
		return "move it into an encrypted place (an encrypted folder vault, an encrypted disk) or delete it once its mail is where it belongs; if it is a data file Outlook uses, keep it and close Outlook first before moving it"
	case f.Kind == kindPasswordFile:
		return "if it holds a password, put that in the vault (lmice vault add VAULT/NAME -y) and delete " + where
	}
	return "rotate it at its provider (it sat in a file), keep the new one in the vault (lmice vault add VAULT/NAME -y), then delete it from " + where
}

// deleteCommand is the shell's command that deletes path.
func deleteCommand(path string) string {
	if platform.NativeWindows {
		return "Remove-Item -LiteralPath '" + strings.ReplaceAll(path, "'", "''") + "'"
	}
	return "rm -- '" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

var (
	// secretCodesName: a file named like backup or recovery codes (English
	// and Dutch), its name made lower case with letters and digits alone.
	secretCodesName = regexp.MustCompile(`backupcode|recoverycode|herstelcode|reservecode|backupsleutel|recoverykey|herstelsleutel|2facode|mfacode|otpcode`)
	// secretCodesWord: a word that makes "codes" in a name sign-in codes,
	// not postcodes, error or article codes.
	secretCodesWord = regexp.MustCompile(`backup|recovery|herstel|reserve|2fa|mfa|otp|twofactor|tweestaps|authenticator`)
	// secretPasswordName: a file named like a password list.
	secretPasswordName = regexp.MustCompile(`password|passwd|wachtwoord|inloggegevens|credentials`)
	// secretNotPassword: a password's name, about something else.
	secretNotPassword = regexp.MustCompile(`policy|beleid|reset|guide|handleiding|manual|instructie|howto|template|sjabloon|manager`)
)

// secretNameKind is what a file's name says it holds, "" for nothing.
func secretNameKind(name string) string {
	lower := strings.ToLower(name)
	ext := strings.TrimPrefix(filepath.Ext(lower), ".")
	stem := strings.TrimSuffix(lower, filepath.Ext(lower))
	plain := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, stem)
	doc := slices.Contains([]string{"txt", "pdf", "png", "jpg", "jpeg", "heic", "webp", "docx", "doc", "csv", "xlsx", "xls", "md", "odt", "rtf"}, ext)
	switch {
	case ext == "1pux" || ext == "1pif":
		return kindExport
	case ext == "pst" || ext == "ost":
		// Outlook's data file in use, or an export (File, Open & Export).
		return kindOutlook
	case ext == "mbox" || ext == "olm":
		return kindMailbox
	case ext == "ppk":
		// PuTTY's; whether it has a passphrase is in it (readSecretFile).
		return ""
	case doc && (secretCodesName.MatchString(plain) || strings.Contains(plain, "codes") && secretCodesWord.MatchString(plain)):
		return kindCodes
	case doc && ext != "md" && ext != "rtf" && secretPasswordName.MatchString(plain) && !secretNotPassword.MatchString(plain):
		// A note written about passwords (Markdown) is read for its
		// content instead: its name says what it is about, not what it holds.
		return kindPasswordFile
	}
	return ""
}

// secretReadable: a file whose content is read (text, keys, exports, a
// tar that may be an unlocked folder vault); a picture or a document is
// judged by its name.
func secretReadable(name string) bool {
	lower := strings.ToLower(name)
	ext := strings.TrimPrefix(filepath.Ext(lower), ".")
	if ext == "" || strings.HasPrefix(lower, ".env") || strings.HasPrefix(lower, "id_") && ext != "pub" {
		return true
	}
	return slices.Contains([]string{"txt", "md", "env", "json", "yml", "yaml", "toml", "ini", "conf", "cfg", "csv", "log", "pem", "key", "ppk", "ps1", "sh", "xml", "properties", "config", "tar", "rdp", "ovpn", "netrc", "pgpass", "tfvars", "kdbx-export", "html", "htm", "js", "css"}, ext)
}

// folderVaultManifest is the manifest an encrypted folder vault keeps
// inside its archive (NAME-MANIFEST.sha256, its product's name in capitals):
// found in a plain tar, the archive is lying unlocked.
var folderVaultManifest = regexp.MustCompile(`(?:^|[^A-Za-z0-9])[A-Z][A-Z0-9]*-MANIFEST\.sha256`)

// readSecretFile reads one ordinary file's content for secrets; complete
// is false when it could not be read.
func readSecretFile(path string) ([]secretHit, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if strings.EqualFold(filepath.Ext(path), ".tar") {
		// A folder vault's archive, unlocked: its manifest is inside the tar.
		if folderVaultManifest.Match(raw) {
			return []secretHit{{Kind: kindFolderVault}}, true
		}
		return nil, true
	}
	if bytes.IndexByte(raw[:min(len(raw), 8192)], 0) >= 0 {
		return nil, true
	}
	text := string(raw)
	var hits []secretHit
	if kind := exportKind(path, text); kind != "" {
		hits = append(hits, secretHit{Kind: kind})
	}
	if strings.HasPrefix(text, "PuTTY-User-Key-File-") && strings.Contains(text, "Private-Lines:") {
		kind := kindKeyProtected
		if strings.Contains(text, "\nEncryption: none") {
			kind = kindKey
		}
		hits = append(hits, secretHit{Kind: kind, Line: 1})
	}
	for _, sp := range secretSpans(text) {
		if sp.Kind == "WireGuard key" || secretPublicExample(text[sp.Start:sp.End]) {
			// A bare 32-byte key (a public key has the same shape), or a
			// published example.
			continue
		}
		kind := sp.Kind
		if kind == kindKey && pemProtected(text[sp.Start:sp.End]) {
			kind = kindKeyProtected
		}
		hits = append(hits, secretHit{Kind: kind, Line: 1 + strings.Count(text[:sp.Start], "\n")})
	}
	return hits, true
}

// pemProtected: a private key block that needs a passphrase: an
// ENCRYPTED block, an old-style one with Proc-Type, or an OpenSSH key
// whose cipher is not "none".
func pemProtected(block string) bool {
	if strings.Contains(block, "ENCRYPTED") {
		return true
	}
	if !strings.Contains(block, "OPENSSH PRIVATE KEY") {
		return false
	}
	var body string
	for i, l := range strings.Split(strings.ReplaceAll(block, "\r", ""), "\n") {
		if i == 0 {
			continue
		}
		if strings.HasPrefix(l, "-----") || i > 3 {
			break
		}
		body += strings.TrimSpace(l)
	}
	body = body[:len(body)/4*4]
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		raw, _ = base64.StdEncoding.DecodeString(strings.TrimRight(body, "="))
	}
	const magic = "openssh-key-v1\x00"
	if len(raw) < len(magic)+4 || string(raw[:len(magic)]) != magic {
		return false
	}
	n := int(raw[len(magic)])<<24 | int(raw[len(magic)+1])<<16 | int(raw[len(magic)+2])<<8 | int(raw[len(magic)+3])
	at := len(magic) + 4
	if n <= 0 || at+n > len(raw) {
		return false
	}
	return string(raw[at:at+n]) != "none"
}

// exportKind: text is a password manager's export: a CSV whose header has
// a password column beside a name, user or address column (Bitwarden,
// Chrome, Firefox, 1Password, KeePass, LastPass, Proton), or Bitwarden's
// unencrypted JSON.
func exportKind(path, text string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".csv":
		head, _, _ := strings.Cut(strings.TrimPrefix(text, "\ufeff"), "\n")
		var password, other bool
		for _, col := range strings.Split(strings.ToLower(head), ",") {
			col = strings.Trim(strings.TrimSpace(col), `"`)
			switch {
			case col == "password" || strings.HasSuffix(col, "_password") || col == "wachtwoord":
				password = true
			case slices.Contains([]string{"username", "user", "login", "login_username", "login name", "url", "login_uri", "title", "name", "account", "web site", "website", "email"}, col):
				other = true
			}
		}
		if password && other {
			return kindExport
		}
	case ".json":
		if strings.Contains(text, `"encrypted": false`) || strings.Contains(text, `"encrypted":false`) {
			if strings.Contains(text, `"items"`) && strings.Contains(text, `"login"`) {
				return kindExport
			}
		}
	}
	return ""
}

// transcriptLine is the part of a transcript's line that says who wrote
// it: Claude Code's ({"type":"user","message":{"role","content"}}) and
// Codex's ({"type":"response_item","payload":{"type":"message","role",
// "content"}}, and its older lines with role and content at the top).
type transcriptLine struct {
	Type      string          `json:"type"`
	Timestamp string          `json:"timestamp"`
	IsMeta    bool            `json:"isMeta"`
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	Message   *struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"message"`
	Payload *struct {
		Type    string          `json:"type"`
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"payload"`
}

// typedTexts are what the person typed in one transcript line, and its time.
func typedTexts(line []byte) ([]string, string) {
	// Most of a transcript's bytes are tools' output in the person's turn
	// (Claude Code's tool_result): left undecoded, a 5 GB folder is read
	// in a third of the time.
	if !bytes.Contains(line, []byte(`"user"`)) || bytes.Contains(line, []byte(`"tool_result"`)) {
		return nil, ""
	}
	var l transcriptLine
	if json.Unmarshal(line, &l) != nil || l.IsMeta {
		return nil, ""
	}
	var content json.RawMessage
	switch {
	case l.Type == "user" && l.Message != nil && l.Message.Role == "user":
		content = l.Message.Content
	case l.Type == "response_item" && l.Payload != nil && l.Payload.Type == "message" && l.Payload.Role == "user":
		content = l.Payload.Content
	case l.Type == "message" && l.Role == "user":
		content = l.Content
	default:
		return nil, ""
	}
	var texts []string
	var one string
	if json.Unmarshal(content, &one) == nil {
		texts = append(texts, one)
	} else {
		var parts []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(content, &parts) == nil {
			for _, p := range parts {
				if p.Type == "text" || p.Type == "input_text" {
					texts = append(texts, p.Text)
				}
			}
		}
	}
	return typedOnly(texts), l.Timestamp
}

// typedOnly are texts without what the agent's program put in the
// person's turn (a command's output, the environment, instructions), which
// starts with a tag.
func typedOnly(texts []string) []string {
	var out []string
	for _, t := range texts {
		if t = strings.TrimSpace(t); t != "" && !strings.HasPrefix(t, "<") {
			out = append(out, t)
		}
	}
	return out
}

// historyLine is a line of a prompt history: Claude Code's history.jsonl
// ({"display": the prompt as typed, "pastedContents": {"1": {"type":
// "text", "content": what was pasted}}, "timestamp": milliseconds,
// "project"}) and Codex's ({"session_id", "ts": seconds, "text": the
// prompt}). Each line is one prompt the person sent, so the whole of
// display, a pasted text and text is what they typed.
type historyLine struct {
	Display   *string                    `json:"display"`
	Pasted    map[string]json.RawMessage `json:"pastedContents"`
	Timestamp json.RawMessage            `json:"timestamp"`
	Text      *string                    `json:"text"`
	TS        json.RawMessage            `json:"ts"`
}

// historyTexts are what the person typed in one prompt history line, and
// its time (RFC 3339, "" when it has none).
func historyTexts(line []byte) ([]string, string) {
	var l historyLine
	if json.Unmarshal(line, &l) != nil {
		return nil, ""
	}
	var texts []string
	at := ""
	unix := func(raw json.RawMessage, perSecond int64) string {
		var n int64
		if json.Unmarshal(raw, &n) != nil || n <= 0 {
			return ""
		}
		return time.UnixMilli(n * (1000 / perSecond)).UTC().Format(time.RFC3339Nano)
	}
	switch {
	case l.Display != nil:
		texts = append(texts, *l.Display)
		for _, k := range slices.Sorted(maps.Keys(l.Pasted)) {
			var p struct {
				Type    string `json:"type"`
				Content string `json:"content"`
			}
			if json.Unmarshal(l.Pasted[k], &p) == nil && p.Type == "text" {
				texts = append(texts, p.Content)
			}
		}
		at = unix(l.Timestamp, 1000)
	case l.Text != nil:
		texts = append(texts, *l.Text)
		at = unix(l.TS, 1)
	}
	return typedOnly(texts), at
}

// typedIn is what the person typed in a line of path: a prompt history's
// or a transcript's.
func typedIn(path string, line []byte) ([]string, string) {
	if historyFile(path) {
		return historyTexts(line)
	}
	return typedTexts(line)
}

// typedFields are where in a line of path what the person typed is, as
// the keys to it: a transcript's message content (Claude Code's, Codex's,
// Codex's older lines), a prompt history's prompt and pasted texts.
func typedFields(path string) [][]string {
	if historyFile(path) {
		return [][]string{{"display"}, {"pastedContents"}, {"text"}}
	}
	return [][]string{{"message", "content"}, {"payload", "content"}, {"content"}}
}

// jsonValueSpan is where the value at keys (an object's key, then that
// value's key, and so on) is in line, as byte offsets; ok is false when it
// is not there.
func jsonValueSpan(line []byte, keys []string) (start, end int, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(line))
	for depth, key := range keys {
		if t, err := dec.Token(); err != nil || t != json.Delim('{') {
			return 0, 0, false
		}
		found := false
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return 0, 0, false
			}
			var raw json.RawMessage
			if k, _ := t.(string); k == key {
				if depth < len(keys)-1 {
					found = true
					break
				}
				if dec.Decode(&raw) != nil {
					return 0, 0, false
				}
				end := int(dec.InputOffset())
				return end - len(raw), end, true
			}
			if dec.Decode(&raw) != nil {
				return 0, 0, false
			}
		}
		if !found {
			return 0, 0, false
		}
	}
	return 0, 0, false
}

// typedSpans are where in line (of path) what the person typed is, in
// order; none when the line is no message of theirs.
func typedSpans(path string, line []byte) [][2]int {
	var spans [][2]int
	for _, keys := range typedFields(path) {
		if start, end, ok := jsonValueSpan(line, keys); ok {
			spans = append(spans, [2]int{start, end})
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	return spans
}

// forgetWithin is forgetValue on the parts of line in spans alone; the
// rest of the line (its ids, cwd and other paths) is left as it is.
func forgetWithin(line, enc []byte, word bool, spans [][2]int) ([]byte, int) {
	var b bytes.Buffer
	last, n := 0, 0
	for _, sp := range spans {
		if sp[0] < last {
			continue
		}
		b.Write(line[last:sp[0]])
		part, k := forgetValue(line[sp[0]:sp[1]], enc, word)
		b.Write(part)
		n += k
		last = sp[1]
	}
	if n == 0 {
		return line, 0
	}
	b.Write(line[last:])
	return b.Bytes(), n
}

// typedSecrets are the secrets in what a person typed, each as its kind
// and its value (kept in memory alone: forget replaces it, scan counts it).
func typedSecrets(text string) []secretSpan {
	var out []secretSpan
	for _, sp := range secretSpans(text) {
		if sp.Kind != "WireGuard key" && !secretPublicExample(text[sp.Start:sp.End]) {
			out = append(out, sp)
		}
	}
	if start, end, ok := typedPassword(text); ok {
		out = append(out, secretSpan{kindTyped, start, end})
	}
	return out
}

// passwordLead is a message that starts by saying a password follows.
var passwordLead = regexp.MustCompile(`(?i)^(?:(?:my|mijn|the|het)\s+)?(?:password|passwd|pw|wachtwoord|ww)(?:\s+is)?(?:\s*[:=]\s*|\s+)`)

// typedPassword: text, a message typed alone, looks like a password: one
// word after "password:" (or "wachtwoord", "pw") with two kinds of
// character, or alone with lower and upper case letters, a digit and a
// sign, and none of the shapes of a name, a path, an address or a flag.
// Its place in text when it does.
func typedPassword(text string) (int, int, bool) {
	lead := passwordLead.FindStringIndex(text)
	start := 0
	if lead != nil {
		start = lead[1]
	}
	word := strings.TrimRight(text[start:], " \t\r\n")
	if word == "" || strings.ContainsAny(word, " \t\r\n") || len(word) > 64 {
		return 0, 0, false
	}
	if strings.Contains(word, "://") || strings.ContainsAny(word[:1], `-/\$%#<[({@'"`+"`") {
		return 0, 0, false
	}
	var lower, upper, digit, sign bool
	for _, r := range word {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		case !strings.ContainsRune(`_-./\:@`, r):
			sign = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, sign} {
		if b {
			classes++
		}
	}
	end := start + len(word)
	if lead != nil {
		return start, end, len(word) >= 6 && classes >= 2 && (upper || digit || sign)
	}
	// Alone, a path or code (a call, an index) is no password.
	code := strings.ContainsAny(word, `/\`) || strings.Contains(word, "(") && strings.Contains(word, ")") ||
		strings.Contains(word, "[") && strings.Contains(word, "]") || strings.Contains(word, "{") && strings.Contains(word, "}")
	return start, end, len(word) >= 8 && lower && upper && digit && sign && !code
}

// readTranscript reads a transcript a line at a time; complete is false
// when the time budget ran out in it.
func (s *secretsScanner) readTranscript(path string) ([]secretHit, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var hits []secretHit
	r := bufio.NewReaderSize(f, 64<<10)
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if n%256 == 0 && s.overBudget() {
				s.stopped = true
				return nil, false
			}
			texts, at := typedIn(path, line)
			for _, t := range texts {
				for _, sp := range typedSecrets(t) {
					hits = append(hits, secretHit{Kind: sp.Kind, Line: n, At: at})
				}
			}
		}
		if err == io.EOF {
			return hits, true
		}
		if err != nil {
			return nil, false
		}
	}
}

// cmdSecrets is `lmice secrets` in the command table (main.go): its help and how it runs.
var cmdSecrets = Command{
	Name:    "secrets",
	About:   "Secrets lying where they should not on this machine, never their values: private keys, age and WireGuard keys, providers' tokens, password managers' exports, an encrypted folder vault left open, files named like backup codes or a password list, mailbox exports, in the cloud-synced folders (OneDrive, Dropbox, Google Drive, iCloud Drive), Desktop, Downloads, Documents, lmice's settings and the coding agents' transcripts (a password typed alone); each with its place, age and fix, critical for a key or an export in a cloud folder; forget takes one out of a transcript; exit 4 when something is found",
	Example: "lmice secrets; lmice secrets --time 5m -o json; lmice secrets scan ~/Downloads; lmice secrets forget ~/.claude/projects/P/S.jsonl:12 -n",
	Changes: true,
	// It names files on this machine, never a value.
	Data:    dataShows,
	words:   true,
	options: "Options: -o json; scan (the default): --time D (default 60s, at most 1h), PATH... (read these instead of the usual places); forget FILE:LINE -n | -y (a transcript's line, the value replaced by [removed], the file before kept as FILE.bak-DATE)\n",
	run:     runSecrets,
	Systems: []string{"windows", "mac"},
}

// runSecrets is lmice secrets.
func runSecrets(opts cli.Options, out io.Writer) error {
	if cli.WantsHelp(opts.Rest, true) {
		_, err := io.WriteString(out, secretsHelp)
		return err
	}
	if len(opts.Devices) > 0 || opts.Fleet {
		return cli.UsageError("lmice secrets reads the machine it runs on; run it there (lmice fleet exec D -- lmice secrets)")
	}
	words := opts.Rest
	verb := "scan"
	if len(words) > 0 && (words[0] == "scan" || words[0] == "forget") {
		verb, words = words[0], words[1:]
	}
	if verb == "forget" {
		if len(words) != 1 {
			return cli.UsageError("lmice secrets forget FILE:LINE -n | -y")
		}
		return secretsForget(opts, words[0], time.Now(), out)
	}
	budget := secretsTimeDefault
	var paths []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		key, value, inline := strings.Cut(w, "=")
		switch {
		case w == "--time" || inline && key == "--time":
			if !inline {
				if i+1 >= len(words) {
					return cli.UsageError("--time needs a duration (60s, 5m)")
				}
				value = words[i+1]
				i++
			}
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 || d > time.Hour {
				return cli.UsageError(fmt.Sprintf("--time %q: a duration from 1s to 1h (60s, 5m)", value))
			}
			budget = d
		case strings.HasPrefix(w, "-"):
			return cli.UsageError(fmt.Sprintf("lmice secrets does not take %s (lmice secrets --help)", w))
		default:
			abs, err := filepath.Abs(w)
			if err != nil {
				return cli.UsageError(fmt.Sprintf("%s: %v", w, err))
			}
			if _, err := os.Stat(abs); err != nil {
				return cli.UsageError(fmt.Sprintf("%s: no such file or folder", w))
			}
			paths = append(paths, abs)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	places := secretsPlaces(home)
	if len(paths) > 0 {
		places = nil
		for _, p := range paths {
			cloud := slices.ContainsFunc(cloudFolders(home), func(c secretsPlace) bool { return pathWithin(p, c.path) })
			places = append(places, secretsPlace{p, p, cloud})
		}
	}
	r := scanSecrets(places, budget, secretsCachePath(home), time.Now())
	if opts.JSON {
		if err := cli.WriteJSON(out, r); err != nil {
			return err
		}
	} else if _, err := io.WriteString(out, secretsText(r)); err != nil {
		return err
	}
	if r.Status != "ok" {
		return cli.ErrFound
	}
	return nil
}

// secretsText is the report for a person.
func secretsText(r SecretsReport) string {
	var b strings.Builder
	if len(r.Findings) == 0 {
		b.WriteString("Nothing that looks like a secret where it should not be.\n")
	} else {
		fmt.Fprintf(&b, "%s: %s\n", r.Device, r.Detail)
	}
	for _, f := range r.Findings {
		mark := map[string]string{"critical": "!!", "warn": "! "}[f.Severity]
		if mark == "" {
			mark = "- "
		}
		where := f.Path
		if f.Line > 0 {
			where += fmt.Sprintf(" line %d", f.Line)
		}
		synced := ""
		if f.Cloud {
			synced = ", synced to the cloud"
		}
		fmt.Fprintf(&b, "\n%s looks like a %s: %s\n   %d day(s) old, in %s%s\n   fix: %s\n", mark, f.Kind, where, f.AgeDays, f.Place, synced, f.Fix)
	}
	fmt.Fprintf(&b, "\nRead %d file(s), %d unchanged since the last run, %d kept online by the cloud and %d over %d MB judged by name, in %.1f s", r.Read, r.Cached, r.Online, r.Large, secretsReadMax>>20, float64(r.TookMS)/1000)
	if r.Stopped {
		fmt.Fprintf(&b, "; stopped at the time budget (%d s): the rest is read first next run, or give --time", r.Budget)
	}
	b.WriteString(".\n")
	for _, p := range r.Places {
		if p.State == "missing" {
			continue
		}
		fmt.Fprintf(&b, "  %-24s %-8s %s\n", p.Name, p.State, p.Path)
	}
	return b.String()
}

// secretsForget takes every secret in what the person typed on the line
// place (FILE:LINE) of a transcript and replaces it by [removed] in every
// line of the file that holds it as written there.
func secretsForget(opts cli.Options, place string, now time.Time, out io.Writer) error {
	at := strings.LastIndexByte(place, ':')
	if at <= 0 {
		return cli.UsageError("lmice secrets forget FILE:LINE (the place lmice secrets names)")
	}
	path, lineText := place[:at], place[at+1:]
	line, err := strconv.Atoi(lineText)
	if err != nil || line < 1 {
		return cli.UsageError(fmt.Sprintf("%q: LINE is a line number from 1", lineText))
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if !transcriptFile(path) || strings.Contains(filepath.Base(path), ".bak-") {
		return cli.UsageError(fmt.Sprintf("%s is not a coding agent's transcript (a .jsonl in ~/.claude/projects or ~/.codex/sessions, or their history.jsonl): lmice secrets forget rewrites those alone; any other file is yours to edit", path))
	}
	began := time.Now()
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%s: not a file here", path)
	}
	recent := func(mod time.Time, at time.Time) error {
		if at.Sub(mod) < secretsRecent {
			return fmt.Errorf("%s was written %s ago: its session may still be open and would write over the change; close that session, then run this again", path, at.Sub(mod).Round(time.Second))
		}
		return nil
	}
	// info is the file as it was read: the rename checks it is unchanged.
	raw, info, err := readWithInfo(path)
	if err != nil {
		return err
	}
	if err := recent(info.ModTime(), now); err != nil {
		return err
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	if line > len(lines) || len(lines[line-1]) == 0 {
		return cli.UsageError(fmt.Sprintf("%s has no line %d", path, line))
	}
	target := bytes.TrimRight(lines[line-1], "\r\n")
	// On the line itself only what the person typed changes, never its
	// ids, cwd or other paths.
	spans := typedSpans(path, target)
	texts, _ := typedIn(path, target)
	var values []string
	var kinds []string
	for _, t := range texts {
		for _, sp := range typedSecrets(t) {
			values = append(values, t[sp.Start:sp.End])
			if !slices.Contains(kinds, sp.Kind) {
				kinds = append(kinds, sp.Kind)
			}
		}
	}
	if len(values) == 0 {
		return fmt.Errorf("%s line %d: nothing there looks like a secret any more", path, line)
	}
	var encs [][]byte
	for _, v := range values {
		enc, err := jsonInner(v)
		if err != nil {
			return err
		}
		if _, n := forgetWithin(target, enc, false, spans); n == 0 {
			return fmt.Errorf("%s line %d: the value is written another way in the line; edit that line yourself", path, line)
		}
		encs = append(encs, enc)
	}
	// The same value in every other line too (an agent's or a tool's
	// repeat of it) where it stands as a word of its own, each line checked
	// to stay valid JSON where it was.
	changed := make([][]byte, len(lines))
	count := 0
	for i, l := range lines {
		changed[i] = l
		body := bytes.TrimRight(l, "\r\n")
		after, n := body, 0
		for _, enc := range encs {
			var k int
			if i == line-1 {
				// Each replacement moves what follows: the spans are found
				// again in the line as it now is.
				after, k = forgetWithin(after, enc, false, typedSpans(path, after))
			} else {
				after, k = forgetValue(after, enc, true)
			}
			n += k
		}
		if n == 0 {
			continue
		}
		if json.Valid(body) && !json.Valid(after) {
			return fmt.Errorf("%s line %d: replacing the value would break the line; nothing changed, edit it yourself", path, i+1)
		}
		changed[i] = append(after, l[len(body):]...)
		count++
	}
	// Copies an earlier forget kept hold the very secrets it removed; they
	// are known by the exact name it gave them. Any other .bak- file beside
	// it is someone else's: left, and named.
	dir, base := filepath.Dir(path), filepath.Base(path)
	var copies, kept []string
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), base+".bak-") {
				continue
			}
			if forgetCopyOf(base, e.Name()) && e.Type().IsRegular() {
				copies = append(copies, filepath.Join(dir, e.Name()))
			} else {
				kept = append(kept, filepath.Join(dir, e.Name()))
			}
		}
	}
	question := fmt.Sprintf("Rewrite %s: %d value(s) on line %d that look like a %s replaced by [removed] in the %d line(s) that hold them, keeping no copy of the file before (it would hold the secret; nothing else in the file changes)", path, len(values), line, strings.Join(kinds, " and a "), count)
	if len(copies) > 0 {
		question += fmt.Sprintf(", and the %d copy(ies) an earlier forget kept removed (%s)", len(copies), strings.Join(copies, ", "))
	}
	if len(kept) > 0 {
		question += fmt.Sprintf("; kept, as no forget wrote them: %s", strings.Join(kept, ", "))
	}
	question += "?"
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	err = func() error {
		// A new file renamed over the old one: the transcript is the old
		// one or the new one, never half of each.
		f, err := os.CreateTemp(dir, "."+base+".lmice-*.tmp")
		if err != nil {
			return err
		}
		tmp := f.Name()
		_, err = f.Write(bytes.Join(changed, nil))
		if err == nil {
			// On disk before it takes the transcript's name.
			err = f.Sync()
		}
		if err == nil {
			err = f.Chmod(info.Mode().Perm())
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			// Again right before the rename: a session that wrote to the
			// transcript since it was read would lose what it wrote.
			forgetBeforeCheck(path)
			cur, serr := os.Lstat(path)
			switch {
			case serr != nil:
				err = serr
			case cur.Size() != info.Size() || !cur.ModTime().Equal(info.ModTime()):
				err = fmt.Errorf("%s changed after it was read (its session may be open): nothing changed; close that session, then run this again", path)
			default:
				err = recent(cur.ModTime(), now.Add(time.Since(began)))
			}
		}
		if err == nil {
			err = os.Rename(tmp, path)
		}
		if err != nil {
			// A read-only transcript made the copy read-only too, which
			// Windows will not delete as it is.
			_ = os.Chmod(tmp, 0o600)
			_ = os.Remove(tmp)
			return err
		}
		for _, c := range copies {
			if err := os.Remove(c); err != nil {
				return fmt.Errorf("the transcript is rewritten, but the copy %s could not be removed: %v; delete it: %s", c, err, deleteCommand(c))
			}
		}
		return nil
	}()
	changes.RecordApproved("secrets.forget", question, err)
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("%s: %d value(s) of line %d replaced by [removed] in %d line(s); no copy of the file before was kept.", path, len(values), line, count)
	if len(copies) > 0 {
		msg += fmt.Sprintf(" Removed the copy(ies) an earlier forget kept: %s.", strings.Join(copies, ", "))
	}
	if len(kept) > 0 {
		msg += fmt.Sprintf(" Kept, as no forget wrote them (check them yourself; they may hold the secret): %s.", strings.Join(kept, ", "))
	}
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"schema_version": "linuxmice.message.v1", "detail": msg, "removed": copies, "kept": kept})
	}
	_, err = fmt.Fprintln(out, msg)
	return err
}

// readWithInfo is path's content and its size and time as it was read.
func readWithInfo(path string) ([]byte, fs.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	if int64(len(raw)) != info.Size() {
		return nil, nil, fmt.Errorf("%s changed while it was read (its session may be open): close that session, then run this again", path)
	}
	return raw, info, nil
}

// forgetBeforeCheck runs right before forget checks the transcript is
// unchanged (a test writes to it there).
var forgetBeforeCheck = func(string) {}

// secretsIDField is a transcript's id: Claude Code's uuid, parentUuid,
// leafUuid, sessionId, requestId, toolUseID, a message's id, Codex's
// session_id and call_id, and any other key ending in Id, ID, Uuid or _id:
// the chain of a session, which a value replaced inside would break while
// the line stays valid JSON.
var secretsIDField = regexp.MustCompile(`"(?:id|uuid|[A-Za-z0-9_]*(?:Id|ID|Uuid|_id))"\s*:\s*"(?:[^"\\]|\\.)*"`)

// forgetValue is line with enc replaced by [removed], and how often:
// never inside an id (secretsIDField), and when word, only where enc
// stands as a word of its own (no letter or digit just before or after
// it), so a short value inside a longer one (base64, a hash) is left.
func forgetValue(line, enc []byte, word bool) ([]byte, int) {
	if len(enc) == 0 {
		return line, 0
	}
	ids := secretsIDField.FindAllIndex(line, -1)
	alnum := func(c byte) bool { return c < 0x80 && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c))) }
	var b bytes.Buffer
	last, n := 0, 0
	for i := 0; i <= len(line)-len(enc); {
		j := bytes.Index(line[i:], enc)
		if j < 0 {
			break
		}
		at, end := i+j, i+j+len(enc)
		ok := !slices.ContainsFunc(ids, func(id []int) bool { return at < id[1] && end > id[0] })
		if word {
			ok = ok && (at == 0 || !alnum(line[at-1])) && (end == len(line) || !alnum(line[end]))
		}
		if !ok {
			i = at + 1
			continue
		}
		b.Write(line[last:at])
		b.WriteString("[removed]")
		last, i = end, end
		n++
	}
	if n == 0 {
		return line, 0
	}
	b.Write(line[last:])
	return b.Bytes(), n
}

// jsonInner is v as it is written inside a JSON string (no quotes).
func jsonInner(v string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	s := bytes.TrimSpace(b.Bytes())
	if len(s) < 2 {
		return nil, errors.New("empty value")
	}
	return s[1 : len(s)-1], nil
}

// secretsAttentionItems reads lmice secrets' answer for Attention: one
// item per file, at the worst of its findings (critical: a key or a vault
// export in a cloud folder; info: for later), its fix the first finding's.
func secretsAttentionItems(raw []byte) ([]AttentionItem, string, error) {
	var r SecretsReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, "", err
	}
	if r.SchemaVersion != secretsSchema {
		return nil, "", fmt.Errorf("lmice secrets answered %q", r.SchemaVersion)
	}
	byPath := map[string][]SecretFinding{}
	var order []string
	for _, f := range r.Findings {
		if _, ok := byPath[f.Path]; !ok {
			order = append(order, f.Path)
		}
		byPath[f.Path] = append(byPath[f.Path], f)
	}
	var items []AttentionItem
	for _, path := range order {
		fs := byPath[path]
		severity, kinds, lines := "info", []string{}, []string{}
		for _, f := range fs {
			if severityRank(f.Severity) > severityRank(severity) {
				severity = f.Severity
			}
			if !slices.Contains(kinds, f.Kind) {
				kinds = append(kinds, f.Kind)
			}
			if f.Line > 0 {
				lines = append(lines, strconv.Itoa(f.Line))
			}
		}
		title := fmt.Sprintf("%s: what looks like a %s in %s", r.Device, strings.Join(kinds, " and a "), path)
		detail := fmt.Sprintf("in %s, %d day(s) old", fs[0].Place, fs[0].AgeDays)
		if fs[0].Cloud {
			detail += ", synced to the cloud"
		}
		if len(lines) > 0 {
			detail += "; line(s) " + strings.Join(lines, ", ")
		}
		items = append(items, attentionItem("secrets", r.Device, path, severity, title, detail, fs[0].Fix))
	}
	source := fmt.Sprintf("%d file(s) with what looks like a secret", len(items))
	if r.Stopped {
		source += " (stopped at the time budget; the rest next run)"
	}
	return items, source, nil
}
