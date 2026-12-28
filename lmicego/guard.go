// Guarded folders: pushes that leave the fleet are read first.
//
// One global git pre-push hook (written by `lmice guard install` into the
// core.hooksPath folder, so it runs for every push on the device, whichever
// tool pushes) calls `lmice guard push`, which checks personal data, repository
// rules (via the rules integration when installed, or guard.toml), and locked
// GitHub Actions workflows (actionslock.go). Refusals and passes on purpose
// (LMICE_GUARD=allow) are recorded in `lmice changes`.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
)

const (
	guardSettingsRel       = ".config/linuxmice/guard.toml"
	guardScanRoot          = "Documents"
	guardScanDepth         = 6
	guardScanSince         = "7 days ago"
	guardSchema            = "linuxmice.guard.v1"
	guardHookMark          = "lmice guard"
	guardCapRules          = "git.rules.read"
	guardCapCheck          = "git.rules.check"
	guardCapScan           = "git.rules.scan"
	guardCheckTimeout      = 120 * time.Second
	guardScanTimeout       = 180 * time.Second
	guardKeptScanRel       = ".cache/linuxmice/guard-scan.json"
	guardRescanEvery       = 6 * 3600
	guardUnknownPullReqs   = "pull-requests-unknown"
	guardRemoteCmdTimeout  = 120 * time.Second
	guardAttentionProbeCmd = "guard-attention"
)

// guardConsumerMail lists consumer mail providers whose addresses should not
// leak into company repositories unless they are the committer's own identity.
var guardConsumerMail = []string{
	"gmail.com",
	"googlemail.com",
	"hotmail.com",
	"hotmail.nl",
	"hotmail.be",
	"outlook.com",
	"outlook.be",
	"live.com",
	"live.nl",
	"live.be",
	"icloud.com",
	"me.com",
	"yahoo.com",
	"yahoo.nl",
	"ymail.com",
	"protonmail.com",
	"proton.me",
	"pm.me",
	"gmx.com",
	"gmx.de",
	"gmx.net",
	"ziggo.nl",
	"kpnmail.nl",
	"hetnet.nl",
	"planet.nl",
	"home.nl",
	"xs4all.nl",
	"upcmail.nl",
	"telfort.nl",
	"casema.nl",
	"quicknet.nl",
	"telenet.be",
}

// cmdGuard is `lmice guard` in the command table (main.go).
var cmdGuard = Command{
	Name:  "guard",
	About: "Every push is checked before it leaves: personal data, and where each repository may go",
	Details: "Each repository's rules (where it may go, protected branches, the personal words and allowed addresses, the identities that may push) are the rules integration's (the git.rules capability; `lmice integrations` names the tool), declared once in the owner's rules file and changed there: its `rules` command in a checkout shows the file and the rule that applies. lmice has no command that writes them.\n\n" +
		"lmice keeps what the integration does not do: `lmice guard install` writes the global git pre-push hook (once per device; an existing hook is kept and chained), which hands every push to the integration's check whichever tool pushes; the record of what it refused or passed on purpose in lmice changes; and the views: `lmice guard` shows every checkout here with its rule and the remotes it forbids; `lmice guard scan` reads what already reached a remote in the last week (`--since DATE`); `lmice guard check` asks its check for a repository without pushing (`[PATH] [--range RANGE] [--remote NAME]`); `lmice guard actions` checks that GitHub Actions workflows lock every action to a commit (`--fleet`, `-d D`). `LMICE_GUARD=allow git push ...` passes a refused push once, on purpose. `--device D` runs the same command on another device's lmice.\n\n" +
		"Without the integration on a device, its push is read by lmice's older check (consumer mail addresses, and an existing ~/.config/linuxmice/guard.toml), until it is installed there.\n\n" +
		"Its reminders about work left lying around (a dirty tree, a pull not done, commits on no remote from before today, a branch not merged after a few days, open pull requests) are printed before a push and are warnings in Attention, never a refusal.",
	Example: "lmice guard; lmice guard install; lmice guard check; lmice guard scan --since 2026-10-24; lmice guard actions",
	Changes: true,
	Data:    dataShows,
	words:   true,
	options: "Options: install | check [PATH] [--range RANGE] [--remote NAME] | scan [--since DATE] | actions [--fleet]; -d/--device D, --config FILE, -o json, -y, -n\n",
	run:     runGuard,
}

// --- JSON & data types (exact parity with Rust guard.rs) ---

type guardHeldScan struct {
	RulesFile         string              `json:"rules_file"`
	RulesFileFound    bool                `json:"rules_file_found"`
	Since             string              `json:"since"`
	Hygiene           json.RawMessage     `json:"hygiene"`
	PersonalWords     int                 `json:"personal_words"`
	MessageWords      int                 `json:"message_words"`
	AllowedAddresses  int                 `json:"allowed_addresses"`
	AllowedIdentities []string            `json:"allowed_identities"`
	Checkouts         []guardHeldCheckout `json:"checkouts"`
}

type guardHeldCheckout struct {
	Path           string             `json:"path"`
	State          string             `json:"state"`
	Detail         string             `json:"detail"`
	Repository     string             `json:"repository"`
	Rule           *string            `json:"rule"`
	Push           *string            `json:"push"`
	Conflicts      []string           `json:"conflicts"`
	Remotes        []guardHeldRemote  `json:"remotes"`
	Forbidden      []guardHeldRemote  `json:"forbidden"`
	Hook           *guardHeldHook     `json:"hook"`
	PushedCommits  int                `json:"pushed_commits"`
	PushedFindings []guardHeldFinding `json:"pushed_findings"`
	Hygiene        *guardHeldDishes   `json:"hygiene"`
}

type guardHeldRemote struct {
	Name    string  `json:"name"`
	URL     *string `json:"url"`
	Allowed bool    `json:"allowed"`
}

type guardHeldHook struct {
	Runs      *bool   `json:"runs"`
	HooksPath *string `json:"hooks_path"`
}

func (h *guardHeldHook) doesRun() bool {
	return h == nil || h.Runs == nil || *h.Runs
}

type guardHeldFinding struct {
	Commit string `json:"commit"`
	Place  string `json:"place"`
	Shown  string `json:"shown"`
}

type guardHeldDishes struct {
	Reminders []guardReminder `json:"reminders"`
}

type guardReminder struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
	Fix  string `json:"fix"`
}

type guardHeldCheck struct {
	Repository        string             `json:"repository"`
	URL               *string            `json:"url"`
	Rule              *string            `json:"rule"`
	Push              *string            `json:"push"`
	RemoteAllowed     *bool              `json:"remote_allowed"`
	ProtectedBranches []string           `json:"protected_branches"`
	Range             string             `json:"range"`
	Commits           int                `json:"commits"`
	Findings          []guardHeldFinding `json:"findings"`
	Refused           bool               `json:"refused"`
	Reasons           []string           `json:"reasons"`
	Reminders         []guardReminder    `json:"reminders"`
}

type guardFile struct {
	Folder   []guardFolder `toml:"folder"`
	Personal []string      `toml:"personal"`
	Allow    []string      `toml:"allow"`
}

type guardFolder struct {
	Path      string   `json:"path" toml:"path"`
	Tag       *string  `json:"tag,omitempty" toml:"tag"`
	Remotes   []string `json:"remotes,omitempty" toml:"remotes"`
	Protected []string `json:"protected,omitempty" toml:"protected"`
}

type guardFinding struct {
	Commit string `json:"commit"`
	Place  string `json:"place"`
	Found  string `json:"found"`
}

type guardCheckReport struct {
	SchemaVersion     string          `json:"schema_version"`
	Repository        string          `json:"repository"`
	Range             string          `json:"range"`
	Commits           int             `json:"commits"`
	Remote            *string         `json:"remote"`
	Folder            *guardFolder    `json:"folder"`
	RemoteAllowed     bool            `json:"remote_allowed"`
	ProtectedBranches []string        `json:"protected_branches"`
	Findings          []guardFinding  `json:"findings"`
	Refused           bool            `json:"refused"`
	PassedOnPurpose   bool            `json:"passed_on_purpose"`
	CheckedBy         *string         `json:"checked_by,omitempty"`
	Rule              *string         `json:"rule,omitempty"`
	Reasons           []string        `json:"reasons,omitempty"`
	Reminders         []guardReminder `json:"reminders,omitempty"`
}

type guardGuardedRepo struct {
	Path      string  `json:"path"`
	PushURL   *string `json:"push_url"`
	Allowed   bool    `json:"allowed"`
	HooksPath *string `json:"hooks_path,omitempty"`
}

type guardFolderStatus struct {
	Path         string             `json:"path"`
	Exists       bool               `json:"exists"`
	Tag          *string            `json:"tag"`
	Remotes      []string           `json:"remotes"`
	Protected    []string           `json:"protected"`
	Repositories []guardGuardedRepo `json:"repositories"`
}

type guardStatusReport struct {
	SchemaVersion string              `json:"schema_version"`
	Device        string              `json:"device"`
	Settings      string              `json:"settings"`
	Hook          *string             `json:"hook"`
	HookInstalled bool                `json:"hook_installed"`
	HookCurrent   bool                `json:"hook_current"`
	Folders       []guardFolderStatus `json:"folders"`
	Personal      []string            `json:"personal"`
	Allowed       []string            `json:"allowed"`
	Rules         *guardHeldRules     `json:"rules,omitempty"`
}

type guardHeldRules struct {
	HeldBy            string           `json:"held_by"`
	File              string           `json:"file"`
	FileFound         bool             `json:"file_found"`
	Checkouts         int              `json:"checkouts"`
	Repositories      []guardRuledRepo `json:"repositories"`
	Unreadable        []string         `json:"unreadable"`
	PersonalWords     int              `json:"personal_words"`
	AllowedAddresses  int              `json:"allowed_addresses"`
	MessageWords      int              `json:"message_words"`
	AllowedIdentities []string         `json:"allowed_identities"`
	RemindersOn       bool             `json:"reminders_on"`
}

type guardRuledRepo struct {
	Path      string            `json:"path"`
	Rule      *string           `json:"rule"`
	Push      *string           `json:"push"`
	Conflicts []string          `json:"conflicts"`
	Remotes   []guardHeldRemote `json:"remotes"`
	Checked   bool              `json:"checked"`
	HooksPath *string           `json:"hooks_path,omitempty"`
}

type guardRepoReminders struct {
	Repository string          `json:"repository"`
	Reminders  []guardReminder `json:"reminders"`
}

type guardPushedFinding struct {
	Repository string  `json:"repository"`
	Remote     *string `json:"remote"`
	Commit     string  `json:"commit"`
	Place      string  `json:"place"`
	Found      string  `json:"found"`
}

type guardScanReport struct {
	SchemaVersion  string               `json:"schema_version"`
	Device         string               `json:"device"`
	Since          string               `json:"since"`
	Repositories   int                  `json:"repositories"`
	Commits        int                  `json:"commits"`
	Findings       []guardPushedFinding `json:"findings"`
	WrongRemotes   []guardGuardedRepo   `json:"wrong_remotes"`
	Unhooked       []guardGuardedRepo   `json:"unhooked"`
	HookInstalled  bool                 `json:"hook_installed"`
	HookCurrent    bool                 `json:"hook_current"`
	HeldBy         *string              `json:"held_by,omitempty"`
	RulesFile      *string              `json:"rules_file,omitempty"`
	RulesFileFound bool                 `json:"rules_file_found"`
	Reminders      []guardRepoReminders `json:"reminders,omitempty"`
	Reused         int                  `json:"reused,omitempty"`
	askedAgo       *uint64
}

// guardAttentionReport is the JSON returned by `lmice-go probe guard-attention`.
type guardAttentionReport struct {
	HookInstalled bool                      `json:"hook_installed"`
	HookCurrent   bool                      `json:"hook_current"`
	SetUp         bool                      `json:"set_up"`
	Scans         []guardAttentionScanEntry `json:"scans"`
}

type guardAttentionScanEntry struct {
	Device   string           `json:"device"`
	Status   string           `json:"status"`
	Detail   string           `json:"detail,omitempty"`
	Report   *guardScanReport `json:"report,omitempty"`
	AskedAgo *uint64          `json:"asked_ago,omitempty"`
}

// --- Hook ---

func guardHook() string {
	var b strings.Builder
	b.WriteString(`#!/usr/bin/env bash
# lmice guard: every push is read for personal data first, and a repository in a
# guarded folder only goes to the remotes allowed for it (lmice guard --help).
# LMICE_GUARD=allow git push ... passes once, on purpose. Written by lmice guard install.
input="$(cat)"
`)
	rc, rw, hasRules := bridgeCommandLine(guardCapRules)
	_, kw, hasCheck := bridgeCommandLine(guardCapCheck)
	var mark string
	if p, ok := bridgeProviderOf(guardCapCheck); ok && p.Bridge.HookMark != nil {
		mark = *p.Bridge.HookMark
	}
	if hasRules && hasCheck {
		fmt.Fprintf(&b, `# %s holds each repository's rules and the personal-data check (ADR 0113):
# lmice guard asks it and records a refusal in lmice changes; without lmice,
# %s checks on its own.
if command -v lmice >/dev/null 2>&1; then
  printf '%%s\n' "$input" | lmice guard push "$1" "$2" || exit 1
elif command -v %s >/dev/null 2>&1 && %s %s --help >/dev/null 2>&1; then
  if ! printf '%%s\n' "$input" | %s %s "$1" "$2"; then
    if [ "${LMICE_GUARD:-}" = allow ]; then
      echo "lmice guard: refused by %s, passed on purpose (LMICE_GUARD=allow)" >&2
    else
      exit 1
    fi
  fi
else
  echo "lmice guard: neither lmice nor %s is installed here, so this push was not read" >&2
fi
`, rc, rc, rc, rc, rw, rc, kw, rc, rc)
	} else {
		b.WriteString(`if command -v lmice >/dev/null 2>&1; then
  printf '%s\n' "$input" | lmice guard push "$1" "$2" || exit 1
else
  echo "lmice guard: lmice is not installed here, so this push was not read" >&2
fi
`)
	}
	b.WriteString(`GIT_DIR="$(git rev-parse --git-dir 2>/dev/null || true)"
if [ -n "$GIT_DIR" ]; then
  for candidate in "$(dirname "$0")/pre-push.before-lmice-guard" "$GIT_DIR/hooks/pre-push" "$(git rev-parse --show-toplevel 2>/dev/null)/.husky/pre-push"; do
`)
	if hasCheck && mark != "" {
		fmt.Fprintf(&b, "    # A checkout's own %s hook ran its check above already.\n    if [ -f \"$candidate\" ] && grep -q '^%s' \"$candidate\" 2>/dev/null; then continue; fi\n", rc, mark)
	}
	b.WriteString(`    if [ -x "$candidate" ]; then printf '%s\n' "$input" | "$candidate" "$@" || exit 1
    elif [ -f "$candidate" ]; then printf '%s\n' "$input" | bash "$candidate" "$@" || exit 1
    fi
  done
fi
exit 0
`)
	return b.String()
}

func guardHome() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "/"
}

func guardExpand(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return filepath.Join(guardHome(), rest)
	}
	if path == "~" {
		return guardHome()
	}
	return path
}

func guardSettingsPath(config string) string {
	if config != "" {
		return config
	}
	return filepath.Join(guardHome(), guardSettingsRel)
}

func guardHooksDir() string {
	out, err := exec.Command("git", "config", "--global", "--get", "core.hooksPath").Output()
	if err != nil {
		return ""
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return ""
	}
	return guardExpand(trimmed)
}

func guardHookInstalled(dir string) bool {
	if dir == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pre-push"))
	return err == nil && strings.Contains(string(raw), guardHookMark)
}

func guardHookCurrent(dir string) bool {
	if dir == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pre-push"))
	return err == nil && string(raw) == guardHook()
}

func guardSetUp() bool {
	if _, err := os.Stat(filepath.Join(guardHome(), guardSettingsRel)); err == nil {
		return true
	}
	return guardHooksDir() != ""
}

func guardHookState() (installed, current bool) {
	dir := guardHooksDir()
	return guardHookInstalled(dir), guardHookCurrent(dir)
}

func guardHeldBy() string {
	if p, ok := bridgeProviderOf(guardCapScan); ok {
		return p.Name
	}
	if p, ok := bridgeProviderOf(guardCapCheck); ok {
		return p.Name
	}
	return "the rules tool"
}

func guardRulesCommand() string {
	if c, w, ok := bridgeCommandLine(guardCapRules); ok {
		return fmt.Sprintf("`%s %s` in a checkout", c, w)
	}
	return "the rules integration's, lmice integrations names it"
}

func guardRulesHeld() (string, string, bool) {
	c, w, ok := bridgeCommandLine(guardCapRules)
	if !ok {
		return "", "", false
	}
	program := c
	if env := os.Getenv("LMICE_RULES_TOOL"); env != "" {
		program = env
	}
	args := append(strings.Fields(w), "--help")
	cmd := exec.Command(program, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Run(); err != nil {
		return "", "", false
	}
	return c, w, true
}

func guardNote(action, detail string) {
	changes.Record("guard."+action, "lmice guard "+action, detail, platform.DeviceName(""), nil)
}

// --- Status & Install ---

func guardRulesView(held *guardHeldScan) *guardHeldRules {
	checkouts := 0
	repos := []guardRuledRepo{}
	unreadable := []string{}
	for _, c := range held.Checkouts {
		if c.State == "ok" {
			checkouts++
			if c.Rule != nil || len(c.Forbidden) > 0 || len(c.Conflicts) > 0 {
				path := c.Repository
				if path == "" {
					path = c.Path
				}
				conflicts := c.Conflicts
				if conflicts == nil {
					conflicts = []string{}
				}
				remotes := c.Remotes
				if remotes == nil {
					remotes = []guardHeldRemote{}
				}
				checked := c.Hook.doesRun()
				var hp *string
				if !checked && c.Hook != nil {
					hp = c.Hook.HooksPath
				}
				repos = append(repos, guardRuledRepo{
					Path:      path,
					Rule:      c.Rule,
					Push:      c.Push,
					Conflicts: conflicts,
					Remotes:   remotes,
					Checked:   checked,
					HooksPath: hp,
				})
			}
		} else if c.State == "error" {
			unreadable = append(unreadable, fmt.Sprintf("%s: %s", c.Path, c.Detail))
		}
	}
	identities := held.AllowedIdentities
	if identities == nil {
		identities = []string{}
	}
	remindersOn := len(held.Hygiene) > 0 && string(bytes.TrimSpace(held.Hygiene)) != "null"
	return &guardHeldRules{
		HeldBy:            guardHeldBy(),
		File:              held.RulesFile,
		FileFound:         held.RulesFileFound,
		Checkouts:         checkouts,
		Repositories:      repos,
		Unreadable:        unreadable,
		PersonalWords:     held.PersonalWords,
		AllowedAddresses:  held.AllowedAddresses,
		MessageWords:      held.MessageWords,
		AllowedIdentities: identities,
		RemindersOn:       remindersOn,
	}
}

func guardStatus(config string) (guardStatusReport, error) {
	settings := guardSettingsPath(config)
	dir := guardHooksDir()
	var hookPath *string
	if dir != "" {
		p := filepath.Join(dir, "pre-push")
		hookPath = &p
	}
	held, err := guardHeldScanHere("")
	if err != nil {
		return guardStatusReport{}, err
	}
	if held != nil {
		return guardStatusReport{
			SchemaVersion: guardSchema,
			Device:        platform.DeviceName(""),
			Settings:      settings,
			Hook:          hookPath,
			HookInstalled: guardHookInstalled(dir),
			HookCurrent:   guardHookCurrent(dir),
			Folders:       []guardFolderStatus{},
			Personal:      []string{},
			Allowed:       []string{},
			Rules:         guardRulesView(held),
		}, nil
	}
	file, err := guardLoad(settings)
	if err != nil {
		return guardStatusReport{}, err
	}
	fleet := guardFleetHosts()
	folders := make([]guardFolderStatus, 0, len(file.Folder))
	for _, folder := range file.Folder {
		p := guardExpand(folder.Path)
		info, statErr := os.Stat(p)
		exists := statErr == nil && info.IsDir()
		var repos []string
		guardRepositoriesUnder(p, 3, &repos)
		guarded := make([]guardGuardedRepo, 0, len(repos))
		for _, r := range repos {
			guarded = append(guarded, guardGuardedRepoFor(r, &folder, fleet))
		}
		remotes := folder.Remotes
		if remotes == nil {
			remotes = []string{}
		}
		protected := folder.Protected
		if protected == nil {
			protected = []string{}
		}
		folders = append(folders, guardFolderStatus{
			Path:         folder.Path,
			Exists:       exists,
			Tag:          folder.Tag,
			Remotes:      remotes,
			Protected:    protected,
			Repositories: guarded,
		})
	}
	personal := file.Personal
	if personal == nil {
		personal = []string{}
	}
	allowed := file.Allow
	if allowed == nil {
		allowed = []string{}
	}
	return guardStatusReport{
		SchemaVersion: guardSchema,
		Device:        platform.DeviceName(""),
		Settings:      settings,
		Hook:          hookPath,
		HookInstalled: guardHookInstalled(dir),
		HookCurrent:   guardHookCurrent(dir),
		Folders:       folders,
		Personal:      personal,
		Allowed:       allowed,
	}, nil
}

func guardInstall() (guardStatusReport, error) {
	dir := guardHooksDir()
	if dir == "" {
		dir = filepath.Join(guardHome(), ".config", "git", "hooks")
		rel, err := filepath.Rel(guardHome(), dir)
		shown := "~/" + filepath.ToSlash(rel)
		if err != nil || strings.HasPrefix(rel, "..") {
			shown = dir
		}
		if err := exec.Command("git", "config", "--global", "core.hooksPath", shown).Run(); err != nil {
			return guardStatusReport{}, errors.New("could not set core.hooksPath")
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return guardStatusReport{}, err
	}
	hookFile := filepath.Join(dir, "pre-push")
	if _, err := os.Stat(hookFile); err == nil && !guardHookInstalled(dir) {
		if err := os.Rename(hookFile, filepath.Join(dir, "pre-push.before-lmice-guard")); err != nil {
			return guardStatusReport{}, err
		}
	}
	if err := os.WriteFile(hookFile, []byte(guardHook()), 0o755); err != nil {
		return guardStatusReport{}, err
	}
	_ = os.Chmod(hookFile, 0o755)
	guardNote("install", fmt.Sprintf("pre-push hook written at %s", hookFile))
	return guardStatus("")
}

// --- Check & Push ---

func guardFromHeld(held guardHeldCheck, remote *string) guardCheckReport {
	rem := held.URL
	if rem == nil {
		rem = remote
	}
	allowed := true
	if held.RemoteAllowed != nil {
		allowed = *held.RemoteAllowed
	}
	protected := held.ProtectedBranches
	if protected == nil {
		protected = []string{}
	}
	findings := make([]guardFinding, 0, len(held.Findings))
	for _, f := range held.Findings {
		findings = append(findings, guardFinding{Commit: f.Commit, Place: f.Place, Found: f.Shown})
	}
	by := guardHeldBy()
	return guardCheckReport{
		SchemaVersion:     guardSchema,
		Repository:        held.Repository,
		Range:             held.Range,
		Commits:           held.Commits,
		Remote:            rem,
		Folder:            nil,
		RemoteAllowed:     allowed,
		ProtectedBranches: protected,
		Findings:          findings,
		Refused:           held.Refused,
		PassedOnPurpose:   false,
		CheckedBy:         &by,
		Rule:              held.Rule,
		Reasons:           held.Reasons,
		Reminders:         held.Reminders,
	}
}

func guardRefusalSummary(report *guardCheckReport, push *string) string {
	var parts []string
	if report.Rule != nil && *report.Rule != "" {
		parts = append(parts, "rule "+*report.Rule)
	}
	if len(report.Findings) > 0 {
		parts = append(parts, fmt.Sprintf("%d finding(s)", len(report.Findings)))
	}
	if !report.RemoteAllowed {
		if push != nil && *push != "" {
			parts = append(parts, fmt.Sprintf("remote not allowed (push: %s)", *push))
		} else {
			parts = append(parts, "remote not allowed")
		}
	}
	if len(report.ProtectedBranches) > 0 {
		parts = append(parts, "protected: "+strings.Join(report.ProtectedBranches, " "))
	}
	for _, r := range report.Reasons {
		if strings.HasPrefix(r, "workflow actions not locked") {
			parts = append(parts, "workflow actions not locked to a commit")
			break
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "refused")
	}
	return strings.Join(parts, ", ")
}

func guardHeldCheckCall(args []string, input string) (*guardCheckReport, *string, error) {
	here := platform.DeviceName("")
	ans, ref := bridgeAskInput("", here, guardCapCheck, args, input, guardCheckTimeout)
	if ref != nil {
		if ref.Kind == bridgeRefusedOff {
			return nil, nil, nil
		}
		_, detail := ref.statusDetail()
		return nil, nil, fmt.Errorf("%s's rules check could not run, so this push is refused: %s", guardHeldBy(), detail)
	}
	raw, err := json.Marshal(ans.JSON)
	if err != nil {
		return nil, nil, fmt.Errorf("%s's rules check did not read as expected, so this push is refused: %v", guardHeldBy(), err)
	}
	var held guardHeldCheck
	if err := json.Unmarshal(raw, &held); err != nil {
		return nil, nil, fmt.Errorf("%s's rules check did not read as expected, so this push is refused: %v", guardHeldBy(), err)
	}
	rep := guardFromHeld(held, nil)
	return &rep, held.Push, nil
}

func guardBranchPushInput(repo, remote string) (string, error) {
	headOut, err := guardGit(repo, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	head := strings.TrimSpace(headOut)
	branchOut, _ := guardGit(repo, "symbolic-ref", "--short", "-q", "HEAD")
	branch := strings.TrimSpace(branchOut)
	theirs := strings.Repeat("0", len(head))
	if branch != "" {
		if out, err := guardGit(repo, "rev-parse", "--verify", "-q", "refs/remotes/"+remote+"/"+branch); err == nil {
			if sha := strings.TrimSpace(out); sha != "" {
				theirs = sha
			}
		}
	}
	name := "HEAD"
	if branch != "" {
		name = "refs/heads/" + branch
	}
	return fmt.Sprintf("%s %s %s %s\n", name, head, name, theirs), nil
}

func guardCheck(config, path, revRange, remote string) (guardCheckReport, error) {
	target := path
	if target == "" {
		target = "."
	}
	repo, err := guardToplevel(target)
	if err != nil {
		return guardCheckReport{}, err
	}
	remoteName := remote
	if remoteName == "" {
		remoteName = "origin"
	}
	if _, hasProvider := bridgeProviderOf(guardCapCheck); hasProvider {
		if input, err := guardBranchPushInput(repo, remoteName); err == nil {
			args := []string{"--repo", repo, remoteName}
			if u := guardPushURL(repo, remoteName); u != nil {
				args = append(args, *u)
			}
			rep, _, err := guardHeldCheckCall(args, input)
			if err != nil {
				return guardCheckReport{}, err
			}
			if rep != nil {
				if revRange != "" {
					return guardCheckReport{}, fmt.Errorf("%s holds the rules here and reads what a push of the branch sends; --range is guard.toml's check (lmice guard check without it)", guardHeldBy())
				}
				return *rep, nil
			}
		}
	}
	file, err := guardLoad(guardSettingsPath(config))
	if err != nil {
		return guardCheckReport{}, err
	}
	var rangeWords []string
	if revRange != "" {
		rangeWords = []string{revRange}
	} else {
		rangeWords = guardDefaultRange(repo)
	}
	commits, findings, err := guardScanGit(repo, rangeWords, file)
	if err != nil {
		return guardCheckReport{}, err
	}
	url := guardPushURL(repo, remoteName)
	folder := guardFolderOf(file, repo)
	remoteAllowed := true
	if url != nil {
		remoteAllowed = guardRemoteAllowed(folder, url, guardFleetHosts())
	}
	branchOut, _ := guardGit(repo, "rev-parse", "--abbrev-ref", "HEAD")
	protected := []string{}
	if url != nil {
		protected = guardProtectedIn(folder, []string{strings.TrimSpace(branchOut)})
	}
	if findings == nil {
		findings = []guardFinding{}
	}
	return guardCheckReport{
		SchemaVersion:     guardSchema,
		Repository:        repo,
		Range:             strings.Join(rangeWords, " "),
		Commits:           commits,
		Remote:            url,
		Folder:            folder,
		RemoteAllowed:     remoteAllowed,
		ProtectedBranches: protected,
		Findings:          findings,
		Refused:           len(findings) > 0 || !remoteAllowed || len(protected) > 0,
	}, nil
}

func guardRecordPush(remote, url string, report *guardCheckReport, summary string) {
	action := "guard.refused"
	if report.PassedOnPurpose {
		action = "guard.passed"
	}
	changes.Record(action, "git push "+remote+" "+pushURL(url), fmt.Sprintf("%s: %s", report.Repository, summary), platform.DeviceName(""), nil)
}

type guardActionsAnswer struct {
	Refused bool     `json:"refused"`
	Lines   []string `json:"lines"`
	Fix     string   `json:"fix"`
}

// guardApplyActions adds unlocked workflow actions to the push report.
func guardApplyActions(report *guardCheckReport, answer *guardActionsAnswer) bool {
	if answer == nil || !answer.Refused {
		return false
	}
	report.Reasons = append(report.Reasons, "workflow actions not locked to a commit:")
	for _, line := range answer.Lines {
		report.Reasons = append(report.Reasons, "  "+line)
	}
	if answer.Fix != "" {
		report.Reasons = append(report.Reasons, "fix: "+answer.Fix)
	}
	report.Refused = true
	return true
}

// guardCheckActionsForPush runs actionslock.go directly in-process.
var guardCheckActionsForPush = func(repo string, input []byte) *guardActionsAnswer {
	if repo == "" {
		return nil
	}
	p, err := guardActionsPush(repo, input)
	if err != nil || !p.Refused {
		return nil
	}
	return &guardActionsAnswer{Refused: true, Lines: p.Lines, Fix: p.Fix}
}

func guardPushLinux(config, remote, url string) (guardCheckReport, error) {
	rawInput, err := io.ReadAll(guardStdin)
	if err != nil {
		return guardCheckReport{}, err
	}
	input := string(rawInput)
	repo, repoErr := guardToplevel(".")
	actionsAns := guardCheckActionsForPush(repo, rawInput)

	rep, push, err := guardHeldCheckCall([]string{remote, url}, input)
	if err != nil {
		return guardCheckReport{}, err
	}
	if rep != nil {
		guardApplyActions(rep, actionsAns)
		if rep.Refused {
			rep.PassedOnPurpose = os.Getenv("LMICE_GUARD") == "allow"
			rep.Refused = !rep.PassedOnPurpose
			summary := fmt.Sprintf("%s (checked by %s)", guardRefusalSummary(rep, push), guardHeldBy())
			guardRecordPush(remote, url, rep, summary)
		}
		return *rep, nil
	}
	if repoErr != nil {
		return guardCheckReport{}, repoErr
	}
	file, err := guardLoad(guardSettingsPath(config))
	if err != nil {
		return guardCheckReport{}, err
	}
	isZero := func(sha string) bool {
		return sha != "" && strings.Trim(sha, "0") == ""
	}
	var ranges [][]string
	var branches []string
	for _, line := range strings.Split(input, "\n") {
		words := strings.Fields(line)
		if len(words) != 4 {
			continue
		}
		localSHA, remoteRef, remoteSHA := words[1], words[2], words[3]
		if isZero(localSHA) {
			continue
		}
		if branch, ok := strings.CutPrefix(remoteRef, "refs/heads/"); ok {
			branches = append(branches, branch)
		}
		if isZero(remoteSHA) {
			ranges = append(ranges, []string{localSHA, "--not", "--remotes"})
		} else {
			ranges = append(ranges, []string{remoteSHA + ".." + localSHA})
		}
	}
	commits := 0
	findings := []guardFinding{}
	for i := range ranges {
		n, found, err := guardScanGit(repo, ranges[i], file)
		if err != nil && len(ranges[i]) == 1 {
			parts := strings.Split(ranges[i][0], "..")
			local := parts[len(parts)-1]
			if local == "" {
				local = "HEAD"
			}
			ranges[i] = []string{local, "--not", "--remotes"}
			n, found, err = guardScanGit(repo, ranges[i], file)
		}
		if err != nil {
			return guardCheckReport{}, err
		}
		commits += n
		findings = append(findings, found...)
	}
	folder := guardFolderOf(file, repo)
	u := url
	remoteAllowed := guardRemoteAllowed(folder, &u, guardFleetHosts())
	protected := guardProtectedIn(folder, branches)
	var actionsReport guardCheckReport
	unlocked := guardApplyActions(&actionsReport, actionsAns)
	refused := len(findings) > 0 || !remoteAllowed || len(protected) > 0 || unlocked
	passed := refused && os.Getenv("LMICE_GUARD") == "allow"
	rangeStrs := make([]string, len(ranges))
	for i, r := range ranges {
		rangeStrs[i] = strings.Join(r, " ")
	}
	report := guardCheckReport{
		SchemaVersion:     guardSchema,
		Repository:        repo,
		Range:             strings.Join(rangeStrs, ", "),
		Commits:           commits,
		Remote:            &u,
		Folder:            folder,
		RemoteAllowed:     remoteAllowed,
		ProtectedBranches: protected,
		Findings:          findings,
		Refused:           refused && !passed,
		PassedOnPurpose:   passed,
		Reasons:           actionsReport.Reasons,
	}
	if refused {
		prefix := ""
		if unlocked {
			prefix = "workflow actions not locked to a commit, "
		}
		remText := "not allowed for this folder"
		if remoteAllowed {
			remText = "allowed"
		}
		protText := ""
		if len(report.ProtectedBranches) > 0 {
			protText = ", protected: " + strings.Join(report.ProtectedBranches, " ")
		}
		summary := fmt.Sprintf("%s%d finding(s), remote %s%s", prefix, len(report.Findings), remText, protText)
		guardRecordPush(remote, url, &report, summary)
	}
	return report, nil
}

// --- Text formatting (exact parity with guard.rs) ---

func guardReminderLine(reminders []guardReminder) string {
	if len(reminders) == 0 {
		return ""
	}
	parts := make([]string, len(reminders))
	for i, r := range reminders {
		parts[i] = r.Text
	}
	return strings.Join(parts, "; ")
}

func guardHookLine(report *guardStatusReport) string {
	switch {
	case report.Hook != nil && report.HookInstalled && report.HookCurrent:
		return fmt.Sprintf("  pre-push hook: %s\n", *report.Hook)
	case report.Hook != nil && report.HookInstalled:
		return fmt.Sprintf("  pre-push hook: %s is an older one (lmice guard install)\n", *report.Hook)
	case report.Hook != nil:
		return fmt.Sprintf("  pre-push hook: not installed at %s (lmice guard install)\n", *report.Hook)
	default:
		return "  pre-push hook: none; git has no global core.hooksPath (lmice guard install sets one)\n"
	}
}

func guardTextHeld(report *guardStatusReport, rules *guardHeldRules) string {
	var b strings.Builder
	notFound := ""
	if !rules.FileFound {
		notFound = ", not on this device"
	}
	fmt.Fprintf(&b, "Guard on %s: each repository's rules are %s's (%s%s)\n", report.Device, rules.HeldBy, rules.File, notFound)
	b.WriteString(guardHookLine(report))
	pw := ""
	if rules.PersonalWords > 0 {
		pw = fmt.Sprintf(" and %d personal word(s)", rules.PersonalWords)
	}
	mw := ""
	if rules.MessageWords > 0 {
		mw = fmt.Sprintf(", commit messages for %d word(s)", rules.MessageWords)
	}
	aa := ""
	if rules.AllowedAddresses > 0 {
		aa = fmt.Sprintf(", %d allowed address(es)", rules.AllowedAddresses)
	}
	rem := ""
	if rules.RemindersOn {
		rem = "; reminders about work left lying around are on"
	}
	fmt.Fprintf(&b, "  every push is checked by %s: consumer mail addresses%s%s%s; %d checkout(s) read here%s\n",
		rules.HeldBy, pw, mw, aa, rules.Checkouts, rem)
	if len(rules.AllowedIdentities) > 0 {
		fmt.Fprintf(&b, "  only these identities may author and commit a push (a rule may hold its own): %s\n", strings.Join(rules.AllowedIdentities, ", "))
	}
	if len(rules.Repositories) == 0 {
		b.WriteString("  no checkout here has a rule: pushes may go anywhere, read for personal data\n")
	}
	for _, repo := range rules.Repositories {
		desc := "no rule"
		if repo.Rule != nil && repo.Push != nil {
			desc = fmt.Sprintf("rule %s, push %s", *repo.Rule, *repo.Push)
		} else if repo.Rule != nil {
			desc = fmt.Sprintf("rule %s", *repo.Rule)
		}
		conflicts := ""
		if len(repo.Conflicts) > 0 {
			conflicts = fmt.Sprintf("; rules %s all match it: its pushes are refused until one is left", strings.Join(repo.Conflicts, ", "))
		}
		fmt.Fprintf(&b, "  %s: %s%s\n", repo.Path, desc, conflicts)
		for _, remote := range repo.Remotes {
			verdict := "REFUSED"
			if remote.Allowed {
				verdict = "ok"
			}
			fmt.Fprintf(&b, "    %s -> %s %s\n", remote.Name, cmp.Or(deref(remote.URL), "(no URL)"), verdict)
		}
		if !repo.Checked {
			fmt.Fprintf(&b, "    git runs hooks from %s there, which skips the check\n", cmp.Or(deref(repo.HooksPath), "elsewhere"))
		}
	}
	for _, u := range rules.Unreadable {
		fmt.Fprintf(&b, "  could not be read: %s\n", u)
	}
	fmt.Fprintf(&b, "  guard.toml (%s) is not read while %s holds the rules; change a rule in %s\n", report.Settings, rules.HeldBy, rules.File)
	return b.String()
}

func guardTextStatus(report *guardStatusReport) string {
	if report.Rules != nil {
		return guardTextHeld(report, report.Rules)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Guard on %s (%s)\n", report.Device, report.Settings)
	b.WriteString(guardHookLine(report))
	pw := ""
	if len(report.Personal) > 0 {
		pw = fmt.Sprintf(" and %d personal word(s)", len(report.Personal))
	}
	aa := ""
	if len(report.Allowed) > 0 {
		aa = fmt.Sprintf("; %d allowed address(es)", len(report.Allowed))
	}
	fmt.Fprintf(&b, "  every push is read for consumer mail addresses%s%s\n", pw, aa)
	if len(report.Folders) == 0 {
		fmt.Fprintf(&b, "  guarded folders: none (a repository's rules are kept by the rules integration: %s)\n", guardRulesCommand())
	}
	for _, folder := range report.Folders {
		var whereTo []string
		switch deref(folder.Tag) {
		case "selfhosted":
			whereTo = append(whereTo, "fleet hosts only (never public infrastructure)")
		case "nowhere":
			whereTo = append(whereTo, "nowhere")
		default:
			if len(folder.Remotes) == 0 {
				whereTo = append(whereTo, "nowhere")
			}
		}
		whereTo = append(whereTo, folder.Remotes...)
		missing := ""
		if !folder.Exists {
			missing = " (not on this device)"
		}
		prot := ""
		if len(folder.Protected) > 0 {
			prot = fmt.Sprintf("; only through a pull request: %s", strings.Join(folder.Protected, ", "))
		}
		fmt.Fprintf(&b, "  %s%s may push to: %s%s\n", folder.Path, missing, strings.Join(whereTo, ", "), prot)
		expanded := guardExpand(folder.Path)
		for _, repo := range folder.Repositories {
			inside := strings.TrimPrefix(strings.TrimPrefix(repo.Path, expanded), "/")
			if inside == "" {
				inside = "(the folder itself)"
			}
			verdict := "REFUSED"
			if repo.Allowed {
				verdict = "ok"
			}
			hp := ""
			if repo.HooksPath != nil {
				hp = fmt.Sprintf(" (own core.hooksPath %s: git skips the guard here)", *repo.HooksPath)
			}
			fmt.Fprintf(&b, "    %s -> %s %s%s\n", inside, cmp.Or(deref(repo.PushURL), "(no origin)"), verdict, hp)
		}
	}
	return b.String()
}

func guardTextCheck(report *guardCheckReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d commit(s) in %s\n", report.Repository, report.Commits, report.Range)
	if report.CheckedBy != nil {
		ruleStr := ""
		if report.Rule != nil && *report.Rule != "" {
			ruleStr = ", rule " + *report.Rule
		}
		fmt.Fprintf(&b, "  checked by %s%s\n", *report.CheckedBy, ruleStr)
		for _, f := range report.Findings {
			fmt.Fprintf(&b, "  %s %s: %s\n", f.Commit, f.Place, f.Found)
		}
		for _, r := range report.Reasons {
			fmt.Fprintf(&b, "  %s\n", r)
		}
		switch {
		case report.PassedOnPurpose:
			b.WriteString("  passed on purpose (LMICE_GUARD=allow); recorded in lmice changes\n")
		case report.Refused:
			b.WriteString("  REFUSED\n")
		default:
			b.WriteString("  clean\n")
		}
		if line := guardReminderLine(report.Reminders); line != "" {
			fmt.Fprintf(&b, "  left lying around: %s\n", line)
		}
		return b.String()
	}
	switch {
	case report.Folder != nil && report.Remote != nil:
		verdict := fmt.Sprintf("NOT allowed (the rules: %s)", guardRulesCommand())
		if report.RemoteAllowed {
			verdict = "allowed"
		}
		fmt.Fprintf(&b, "  guarded folder %s: push to %s %s\n", report.Folder.Path, pushURL(*report.Remote), verdict)
	case report.Remote == nil:
		extra := ""
		if report.Folder != nil {
			extra = fmt.Sprintf(" (guarded folder %s: its rules apply then)", report.Folder.Path)
		}
		fmt.Fprintf(&b, "  no push remote: nothing leaves this repository until one is added%s\n", extra)
	}
	for _, br := range report.ProtectedBranches {
		fmt.Fprintf(&b, "  branch %s is protected: it is only reached through a pull request\n", br)
	}
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "  %s %s: %s\n", f.Commit, f.Place, f.Found)
	}
	for _, r := range report.Reasons {
		fmt.Fprintf(&b, "  %s\n", r)
	}
	onlyActions := len(report.Findings) == 0 && report.RemoteAllowed && len(report.ProtectedBranches) == 0 && len(report.Reasons) > 0
	switch {
	case report.PassedOnPurpose:
		b.WriteString("  passed on purpose (LMICE_GUARD=allow); recorded in lmice changes\n")
	case report.Refused && onlyActions:
		b.WriteString("  REFUSED: lock the workflow's actions (the fix above) or, on purpose: LMICE_GUARD=allow git push ...\n")
	case report.Refused && len(report.Findings) == 0:
		b.WriteString("  REFUSED: this push does not go there; on purpose: LMICE_GUARD=allow git push ...\n")
	case report.Refused:
		b.WriteString("  REFUSED: take the personal data out (amend or squash the commits) or, on purpose: LMICE_GUARD=allow git push ...\n")
	default:
		b.WriteString("  clean\n")
	}
	return b.String()
}

func guardTextScan(report *guardScanReport) string {
	var b strings.Builder
	byPart := ""
	if report.HeldBy != nil && report.RulesFile != nil {
		if report.RulesFileFound {
			byPart = fmt.Sprintf(", read by %s against %s", *report.HeldBy, *report.RulesFile)
		} else {
			byPart = fmt.Sprintf(", read by %s, which found no rules file here (%s is not on this device), so no repository's rule was read", *report.HeldBy, *report.RulesFile)
		}
	}
	fmt.Fprintf(&b, "Pushed since %s on %s: %d commit(s) in %d repositories%s\n",
		report.Since, report.Device, report.Commits, report.Repositories, byPart)
	if !report.HookInstalled {
		b.WriteString("  pre-push hook not installed here: lmice guard install\n")
	} else if !report.HookCurrent {
		b.WriteString("  pre-push hook is an older one: lmice guard install\n")
	}
	for _, repo := range report.Unhooked {
		fmt.Fprintf(&b, "  %s has its own core.hooksPath (%s), so git skips the guard there\n", repo.Path, deref(repo.HooksPath))
	}
	for _, repo := range report.WrongRemotes {
		why := "its guarded folder does not allow"
		if report.HeldBy != nil {
			why = "its rule does not allow: a push there is refused"
		}
		fmt.Fprintf(&b, "  %s has a remote %s %s\n", repo.Path, cmp.Or(deref(repo.PushURL), "(no origin)"), why)
	}
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "  %s %s %s: %s\n", f.Repository, f.Commit, f.Place, f.Found)
	}
	if len(report.Findings) == 0 && len(report.WrongRemotes) == 0 && len(report.Unhooked) == 0 {
		b.WriteString("  clean\n")
	}
	var unknown *guardReminder
	type repoDishes struct {
		repo      string
		reminders []guardReminder
	}
	var dishes []repoDishes
	for _, rr := range report.Reminders {
		var kept []guardReminder
		for _, r := range rr.Reminders {
			if r.Kind == guardUnknownPullReqs {
				if unknown == nil {
					cp := r
					unknown = &cp
				}
				continue
			}
			kept = append(kept, r)
		}
		if len(kept) > 0 {
			dishes = append(dishes, repoDishes{repo: rr.Repository, reminders: kept})
		}
	}
	if len(dishes) > 0 || unknown != nil {
		b.WriteString("Left lying around:\n")
	}
	if unknown != nil {
		fmt.Fprintf(&b, "  %s (%s)\n", unknown.Text, unknown.Fix)
	}
	for _, d := range dishes {
		fmt.Fprintf(&b, "  %s: %s\n", d.repo, guardReminderLine(d.reminders))
	}
	return b.String()
}

// --- CLI Entry Point ---

// guardDataBoundary enforces data = "local" for guard subcommands.
func guardDataBoundary(sub, targetDevice, config string) error {
	data := dataShows
	switch sub {
	case "install":
		data = dataSettings
	case "push":
		data = dataMachine
	}
	if data != dataShows {
		return nil
	}
	this := platform.DeviceName("")
	dev := targetDevice
	if dev == "" {
		dev = this
	}
	if !bridgeDeviceStays(dev, config) {
		return nil
	}
	here := dev == this
	if here && !overSSH() {
		return nil
	}
	cmd := "guard"
	if sub != "" {
		cmd = "guard " + sub
	}
	return errors.New(dataRefusal(dataShows, cmd, dev, here))
}

// guardRemoteRun delegates `lmice guard ...` to another device's own lmice.
var guardRemoteRun = func(config, device string, words []string) ran {
	m, this, err := bridgeFindMachine(config, device)
	if err != nil {
		return ran{Code: -1, Err: err}
	}
	if m.Windows && m.Kind != "server" {
		return ran{Code: 1, Err: fmt.Errorf("%s is a Windows device: this lmice command needs Linux", device)}
	}
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	script := fmt.Sprintf(`for path in "$HOME/.local/bin/lmice" /usr/local/bin/lmice /usr/bin/lmice; do if test -x "$path"; then exec "$path" %s; fi; done; echo 'lmice is not installed' >&2; exit 127`, strings.Join(quoted, " "))
	return bridgeRunRemote(m, this, []string{"sh", "-c", shellQuote(script)}, "", guardRemoteCmdTimeout)
}

func runGuard(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "actions" {
		return runGuardActions(opts, out)
	}
	if opts.Fleet {
		return cli.UsageError("lmice guard does not take --fleet (only `lmice guard actions --fleet` does)")
	}
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice guard takes at most one -d/--device")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	sub := ""
	if len(opts.Rest) > 0 && !strings.HasPrefix(opts.Rest[0], "-") {
		sub = opts.Rest[0]
	}
	switch sub {
	case "", "install", "check", "scan", "push":
	default:
		return cli.UsageError(fmt.Sprintf("lmice guard has no %q subcommand (lmice help guard)", sub))
	}
	if sub == "" && len(opts.Rest) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice guard: unexpected %q", opts.Rest[0]))
	}
	if err := guardDataBoundary(sub, device, opts.Config); err != nil {
		return err
	}
	on := "this device"
	if device != "" {
		on = device
	}
	if sub == "install" {
		if len(opts.Rest) > 1 {
			return cli.UsageError(fmt.Sprintf("lmice guard install: unexpected %q", opts.Rest[1]))
		}
		if err := cli.Approve(opts, fmt.Sprintf("Write the global pre-push hook on %s (an existing hook is kept)?", on)); err != nil {
			return err
		}
	}
	if device != "" && device != platform.DeviceName("") {
		words := []string{"guard"}
		words = append(words, opts.Rest...)
		if opts.JSON {
			words = append(words, "--format", "json")
		}
		if sub == "install" || opts.Yes {
			words = append([]string{"--yes"}, words...)
		}
		if opts.DryRun {
			words = append([]string{"--dry-run"}, words...)
		}
		r := guardRemoteRun(opts.Config, device, words)
		if !r.Started {
			return fmt.Errorf("%s (offline): %v", device, r.Err)
		}
		if r.Stdout != "" {
			_, _ = io.WriteString(out, r.Stdout)
		}
		if r.Stderr != "" {
			_, _ = io.WriteString(os.Stderr, r.Stderr)
		}
		if r.Code != 0 {
			return cli.RemoteExit{Code: r.Code}
		}
		return nil
	}

	switch sub {
	case "":
		rep, err := guardStatus(opts.Config)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, rep)
		}
		_, err = io.WriteString(out, guardTextStatus(&rep))
		return err

	case "install":
		rep, err := guardInstall()
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, rep)
		}
		_, err = io.WriteString(out, guardTextStatus(&rep))
		return err

	case "check":
		var path, revRange, remote string
		rest := opts.Rest[1:]
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--range" && i+1 < len(rest):
				i++
				revRange = rest[i]
			case strings.HasPrefix(a, "--range="):
				revRange = strings.TrimPrefix(a, "--range=")
			case a == "--remote" && i+1 < len(rest):
				i++
				remote = rest[i]
			case strings.HasPrefix(a, "--remote="):
				remote = strings.TrimPrefix(a, "--remote=")
			case strings.HasPrefix(a, "-"):
				return cli.UsageError(fmt.Sprintf("lmice guard check: unknown option %q", a))
			case path == "":
				path = a
			default:
				return cli.UsageError(fmt.Sprintf("lmice guard check: unexpected %q", a))
			}
		}
		rep, err := guardCheck(opts.Config, path, revRange, remote)
		if err != nil {
			return err
		}
		if opts.JSON {
			if err := cli.WriteJSON(out, rep); err != nil {
				return err
			}
		} else if _, err := io.WriteString(out, guardTextCheck(&rep)); err != nil {
			return err
		}
		if rep.Refused {
			return cli.ErrFound
		}
		return nil

	case "scan":
		since := ""
		rest := opts.Rest[1:]
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--since" && i+1 < len(rest):
				i++
				since = rest[i]
			case strings.HasPrefix(a, "--since="):
				since = strings.TrimPrefix(a, "--since=")
			default:
				return cli.UsageError(fmt.Sprintf("lmice guard scan: unexpected %q", a))
			}
		}
		rep, err := guardScanPushed(opts.Config, since)
		if err != nil {
			return err
		}
		dirty := len(rep.Findings) > 0 || len(rep.WrongRemotes) > 0 || len(rep.Unhooked) > 0
		if opts.JSON {
			if err := cli.WriteJSON(out, rep); err != nil {
				return err
			}
		} else if _, err := io.WriteString(out, guardTextScan(&rep)); err != nil {
			return err
		}
		if dirty {
			return cli.ErrFound
		}
		return nil

	case "push":
		if len(opts.Rest) != 3 {
			return cli.UsageError("lmice guard push REMOTE URL, with git's lines on stdin: the pre-push hook's entry")
		}
		rep, err := guardPushLinux(opts.Config, opts.Rest[1], opts.Rest[2])
		if err != nil {
			return err
		}
		if rep.Refused || rep.PassedOnPurpose {
			fmt.Fprintf(os.Stderr, "lmice guard: %s", guardTextCheck(&rep))
		} else if line := guardReminderLine(rep.Reminders); line != "" {
			fmt.Fprintf(os.Stderr, "lmice guard: left lying around in %s: %s\n", rep.Repository, line)
		}
		if rep.Refused {
			return cli.CommandExit{Code: 1, Msg: "push refused by lmice guard"}
		}
		return nil
	}
	return nil
}

// runGuardAttentionProbe serves `lmice-go probe guard-attention [--config FILE] [--every SECS]`
// for crates/lmice/src/features/attention.rs.
func runGuardAttentionProbe(opts cli.Options, out io.Writer) error {
	var every uint64
	config := opts.Config
	rest := opts.Rest[1:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--every":
			if i+1 >= len(rest) {
				return cli.UsageError("--every needs a value")
			}
			i++
			v, err := strconv.ParseUint(rest[i], 10, 64)
			if err != nil {
				return cli.UsageError("--every: " + err.Error())
			}
			every = v
		case "--config":
			if i+1 >= len(rest) {
				return cli.UsageError("--config needs a value")
			}
			i++
			config = rest[i]
		}
	}
	installed, current := guardHookState()
	scans := guardFleetScans(config, every)
	entries := make([]guardAttentionScanEntry, 0, len(scans))
	for _, s := range scans {
		entry := guardAttentionScanEntry{
			Device: s.Device,
			Status: s.Status,
			Detail: s.Detail,
		}
		if s.Report != nil {
			entry.Report = s.Report
			entry.AskedAgo = s.Report.askedAgo
		}
		entries = append(entries, entry)
	}
	return cli.WriteJSON(out, guardAttentionReport{
		HookInstalled: installed,
		HookCurrent:   current,
		SetUp:         guardSetUp(),
		Scans:         entries,
	})
}

// Ensure slices import is used.
var _ = slices.Contains[[]string, string]
