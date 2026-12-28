// `lmice agents account`: coding agents (Claude Code, Codex) run in an
// account of their own, lmagent, instead of the owner's (ADR 0108 phase 3,
// as built in ADR 0148). The account is a normal user with a 0700 home, in
// no admin group, with its own user manager (linger). The owner's checkouts
// reach it only through a bind mount under /srv/agents with POSIX ACLs on
// the tree, never through the owner's home. Its logins are the owner's,
// moved (not copied) into its home; its GitHub key is its own. It reaches a
// read-only, listed set of lmice commands as the owner through one gate
// (lmice-agent-gate), never the owner's fleet key, settings or vault.
//
//	lmice agents account [-d D] [-o json]
//	lmice agents account setup  [-d D] -n|-y
//	lmice agents account logins [-d D] -n|-y
//	lmice agents account remove [-d D] -n|-y
//
// Every step is read first and done only when it is not done yet, so a
// second run changes nothing. Root steps go through sudo -n there, as lmice
// root install's do; the account's own steps run as it (sudo -u), the
// owner's as the owner. -n shows each command as it would run.
package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// agentUser is the agents' account.
const agentUser = "lmagent"

// agentPrivatePrune is shell that sets $prune to find's words that leave out
// every path on the owner's private list (the list secret-guard reads:
// $LMICE_PRIVATE_PATHS, else agents/private-paths.txt in lmice's notes
// folder; one path a line, ~ for the home). The access walk also leaves out
// whatever its owner closed to everyone else (no group or other bits), and
// all below such a folder: the agents' account is given nothing the owner
// kept to himself (ADR 0148). A listed path is closed to other accounts
// (chmod o-rwx): through the bind mount, a file anyone may read would stay
// readable without an ACL entry.
const agentPrivatePrune = `list=${LMICE_PRIVATE_PATHS:-$HOME/.config/linuxmice/notes/agents/private-paths.txt}
prune= left=0
if [ -f "$list" ]; then
  while IFS= read -r p || [ -n "$p" ]; do
    case $p in ''|'#'*) continue ;; esac
    case $p in '~'/*) p=$HOME/${p#'~'/} ;; '~') p=$HOME ;; esac
    q=$(printf '%s' "$p" | sed "s/'/'\\\\''/g")
    prune="$prune \\( -path '$q' -prune \\) -o"
    # Listed as private: closed to every other account on disk too, or a
    # file anyone may read stays readable through the bind mount.
    [ ! -e "$p" ] || { chmod -R o-rwx "$p" 2>/dev/null; left=$((left + $(find "$p" ! -type l -perm /007 2>/dev/null | wc -l))); }
  done <"$list"
fi
`

// agentAccessWalk is the owner's shell that gives acl on everything below
// src that the owner has not closed or listed as private (agentPrivatePrune),
// never following a link; files of another owner are left and counted.
func agentAccessWalk(src, acl, owner string) string {
	return agentPrivatePrune +
		"e=$(mktemp) && eval \"set -- $prune\" && nice -n 19 ionice -c3 find " + src + " -mindepth 1 \\( ! -perm /077 -prune \\) -o \"$@\" \\( -type d -exec setfacl -P -m " + acl + " {} + \\) -o \\( -type f -exec setfacl -P -m " + agentAccessOnly(acl) + " {} + \\) 2>\"$e\"; " +
		"[ \"$left\" = 0 ] || echo \"note=chmod left $left entries on the private list open to other accounts (not " + owner + "'s); the step's root command closes them\"; " +
		"[ -s \"$e\" ] && echo \"note=setfacl left $(wc -l <\"$e\") file(s) under " + src + " as they are (not " + owner + "'s): $(head -n 1 \"$e\")\"; rm -f \"$e\"\n"
}

// agentAccessOnly is acl without its default entries (d:...): a file takes
// only access entries, and setfacl refuses the whole call for a file given a
// default one.
func agentAccessOnly(acl string) string {
	var keep []string
	for _, entry := range strings.Split(acl, ",") {
		if !strings.HasPrefix(entry, "d:") {
			keep = append(keep, entry)
		}
	}
	return strings.Join(keep, ",")
}

// agentShares is where the owner's folders appear for the agents' account.
const agentShares = "/srv/agents"

// agentGate is the one program the agents' account may run as the owner.
const agentGate = "/usr/local/libexec/linuxmice/lmice-agent-gate"

// agentSudoers is the drop-in with the two lines between the accounts.
const agentSudoers = "/etc/sudoers.d/lmice-agent-account"

// agentMoved is where a moved login's original is kept, root's only.
const agentMoved = "/root/lmice-moved"

// agentAdminGroups are groups that make an account an administrator, or
// let it read what the owner's account guards (docker is root; adm and
// systemd-journal read every log).
var agentAdminGroups = []string{"sudo", "wheel", "admin", "root", "docker", "adm", "lxd", "incus-admin", "libvirt", "disk", "shadow", "systemd-journal"}

const agentsAccountHelp = `lmice agents account: coding agents (Claude Code, Codex) in an account of their own, lmagent, instead of yours (Linux; ADR 0148).

  lmice agents account [-d D] [-o json]       the state, read only
  lmice agents account setup  [-d D] -n|-y    the account and its access
  lmice agents account logins [-d D] -n|-y    its sign-ins, without signing in again
  lmice agents account remove [-d D] -n|-y    take the access back; its home stays

setup makes lmagent a normal account (its own home folder, 0700, bash, in no admin group, its own user manager through linger, so its own tmux server too). Your checkouts (the fleet file's checkout_root) and lmice's notes folder appear for it at /srv/agents/NAME through a systemd bind mount, and it may read and write them through POSIX ACLs on the tree (rwX, plus default ACLs so a file either account makes stays usable by both); the hooks folder of the notes is read-only for it. Your home stays closed to it: nothing is granted on it, and a home others may enter is closed (chmod o-rwx). In every checkout, what your git would run something from stays read-only for lmagent: the .git folder itself, its config, hooks/, info/ and modules/ (submodules' config and hooks), and your own worktrees' folders; objects, refs, logs and worktrees of its own stay its to write, so it commits and makes branches in a worktree of its own, and a git config write of its fails with git's own error. A checkout cloned later is open until setup runs again; the state lists each such path under watch. lmagent's git trusts your checkouts (safe.directory), commits with your git name and address and runs no automatic gc; your git is not told to trust what lmagent owns. Two sudoers lines: you may run anything as lmagent (so a terminal slot can start an agent as it), and lmagent may run one program as you, lmice-agent-gate, which runs only lmice's read commands (attention, describe, health, services, ports, tweaks, changes, ...) with -d, -o, --fleet, --part and --days; never fleet exec, the vault, mcp or a change. lmagent's lmice is that gate. The integration that provides the agents' skills (lmice skills) is copied into its home with your settings for it, and installs Claude Code, Codex, the skills, hooks and instructions there.

logins moves (never copies: two accounts refreshing one login sign each other out) Claude Code's login (~/.claude/.credentials.json) and Codex's (~/.codex/auth.json) into lmagent's home, 0600, its own, and copies Claude Code's settings and first-run state (~/.claude.json) so its first start asks nothing; the content is never read or printed, and the original is kept root-only in /root/lmice-moved/ as NAME.bak-DATE. Your own Claude Code and Codex are then signed out. lmagent makes its own ed25519 key, and lmice adds its public half to your GitHub with your gh sign-in (gh ssh-key add, titled lmagent@HOST; gh needs the admin:public_key scope), with GitHub's host keys from gh api meta.

remove stops and disables the mounts, takes lmagent's ACL entries off the tree, and moves the sudoers lines and the gate aside (.bak-DATE); the account, its home and the logins in it stay.

Root steps run through sudo -n there; -n shows every command as it would run, as whom. Each step runs only when it is not done, so a second run changes nothing. Every run is recorded in lmice changes.

Examples:
  lmice agents account
  lmice agents account -d homeserver -o json
  lmice agents account setup -d homeserver -n
  lmice agents account setup -d homeserver -y
  lmice agents account logins -d homeserver -y
  lmice agents account remove -d homeserver -n

Options: -d D (one machine; without it this one), -n, -y, -o json
Exit codes: 0 done, 1 failed or refused, 2 usage error, 3 needs approval
`

// AgentsAccount is `lmice agents account` for one machine.
type AgentsAccount struct {
	Schema  string `json:"schema_version"`
	Device  string `json:"device"`
	Account string `json:"account"`
	Owner   string `json:"owner,omitempty"`
	// State: ready (every setup step done), partial, absent (no account),
	// refused (an account of that name that setup must not take over),
	// not Linux.
	State  string           `json:"state"`
	Detail string           `json:"detail"`
	Shares []AgentShare     `json:"shares,omitempty"`
	Steps  []AgentsAcctStep `json:"steps,omitempty"`
	Logins []AgentsAcctStep `json:"logins,omitempty"`
	Watch  []string         `json:"watch,omitempty"`
}

// AgentShare is one owner's folder the agents' account reaches.
type AgentShare struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Where    string `json:"where"`
	Unit     string `json:"unit"`
	Mounted  bool   `json:"mounted"`
	ACL      bool   `json:"acl"`
	ReadOnly string `json:"read_only,omitempty"`
}

// AgentsAcctStep is one step: done, todo or refused, and its commands.
type AgentsAcctStep struct {
	Name     string        `json:"name"`
	State    string        `json:"state"`
	Detail   string        `json:"detail"`
	Commands []AcctCommand `json:"commands,omitempty"`
}

// AcctCommand is one shell line and the account it runs as: root (sudo
// -n), agent (sudo -n -u lmagent, in its home) or owner (as lmice runs).
type AcctCommand struct {
	As   string `json:"as"`
	Line string `json:"line"`
}

// agentsAccountAsked: the line is `lmice agents account ...`.
func agentsAccountAsked(name string, rest []string) bool {
	return name == "agents" && len(rest) > 0 && rest[0] == "account"
}

// runAgentsAccount is `lmice agents account`.
func runAgentsAccount(opts cli.Options, out io.Writer) (err error) {
	args := opts.Rest[1:]
	if cli.WantsHelp(args, true) {
		_, err := io.WriteString(out, agentsAccountHelp)
		return err
	}
	verb := ""
	if len(args) > 0 {
		verb = args[0]
		args = args[1:]
	}
	if len(args) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice agents account %s: unexpected %q", verb, args[0]))
	}
	switch verb {
	case "", "status", "setup", "logins", "remove":
	default:
		return cli.UsageError(fmt.Sprintf("lmice agents account: unexpected %q (status, setup, logins or remove)", verb))
	}
	if len(opts.Devices) > 1 || opts.Fleet {
		return cli.UsageError("lmice agents account reads or sets up one machine at a time: -d D")
	}
	this, m, err := oneMachine(opts)
	if err != nil {
		return err
	}
	if m.Windows {
		return fmt.Errorf("%s is a Windows PC: lmice agents account is for Linux", m.ID)
	}
	a, err := readAgentsAccount(m, this, verb == "logins")
	if err != nil {
		return err
	}
	if verb == "" || verb == "status" {
		if opts.JSON {
			return cli.WriteJSON(out, a)
		}
		_, err := io.WriteString(out, agentsAccountText(a))
		return err
	}
	if a.State == "not Linux" {
		return fmt.Errorf("%s: %s", m.ID, a.Detail)
	}
	if a.State == "refused" {
		return fmt.Errorf("%s: %s; nothing was changed", m.ID, a.Detail)
	}
	steps := a.Steps
	switch verb {
	case "logins":
		if a.State != "ready" {
			return fmt.Errorf("%s: the account is %s (%s): lmice agents account setup -d %s -y first", m.ID, a.State, a.Detail, m.ID)
		}
		steps = a.Logins
	case "remove":
		steps = agentsRemoveSteps(a)
	}
	var todo []AgentsAcctStep
	var refused []string
	for _, s := range steps {
		switch s.State {
		case "todo":
			todo = append(todo, s)
		case "refused":
			refused = append(refused, s.Name+": "+s.Detail)
		}
	}
	if len(refused) > 0 && verb != "logins" {
		return fmt.Errorf("%s: %s; nothing was changed", m.ID, strings.Join(refused, "; "))
	}
	if opts.JSON && opts.DryRun {
		if err := cli.WriteJSON(out, struct {
			Schema string           `json:"schema_version"`
			Device string           `json:"device"`
			Verb   string           `json:"verb"`
			Steps  []AgentsAcctStep `json:"steps"`
		}{"linuxmice.agents.account.plan.v1", m.ID, verb, steps}); err != nil {
			return err
		}
	} else if !opts.JSON {
		io.WriteString(out, agentsPlanText(m.ID, verb, steps))
	}
	if len(todo) == 0 {
		if len(refused) > 0 {
			return fmt.Errorf("%s: %s", m.ID, strings.Join(refused, "; "))
		}
		if opts.JSON {
			return cli.WriteJSON(out, a)
		}
		fmt.Fprintf(out, "%s: nothing to do\n", m.ID)
		return nil
	}
	names := make([]string, len(todo))
	for i, s := range todo {
		names[i] = s.Name
	}
	question := fmt.Sprintf("lmice agents account %s on %s: %s for the account %s, root steps through sudo -n there?", verb, m.ID, strings.Join(names, ", "), agentUser)
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("agents.account."+verb, question, err) }()
	text, r, err := scriptOn(m, this, agentsRunScript(todo), "", 30*time.Minute)
	if err != nil {
		return err
	}
	var failed string
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, "note="); ok {
			fmt.Fprintf(out, "%s: %s\n", m.ID, v)
		}
		if v, ok := strings.CutPrefix(line, "done="); ok {
			fmt.Fprintf(out, "%s: done %s\n", m.ID, v)
		}
		if v, ok := strings.CutPrefix(line, "error="); ok && failed == "" {
			failed = v
		}
	}
	if failed != "" || !r.clean() {
		if failed == "" {
			lines := rustLines(strings.TrimSpace(text))
			failed = "the run did not finish (sudo -n there needs passwordless sudo)"
			if len(lines) > 0 {
				failed = lines[len(lines)-1]
			}
		}
		return fmt.Errorf("%s: %s", m.ID, failed)
	}
	after, err := readAgentsAccount(m, this, verb == "logins")
	if err != nil {
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, after)
	}
	fmt.Fprintf(out, "%s: the account is %s: %s\n", m.ID, after.State, after.Detail)
	if len(refused) > 0 {
		return fmt.Errorf("%s: %s", m.ID, strings.Join(refused, "; "))
	}
	return nil
}

// agentPrivateOpen counts the paths on the owner's private list that another
// account may still read or enter (a mode bit for others). A link is left
// out: its own mode is always 0777 and is never checked, so it would count
// as open forever; what it points to is checked where it is listed.
const agentPrivateOpen = `list=${LMICE_PRIVATE_PATHS:-$HOME/.config/linuxmice/notes/agents/private-paths.txt}
if [ -f "$list" ]; then
  po=0
  while IFS= read -r p || [ -n "$p" ]; do
    case $p in ''|'#'*) continue ;; esac
    case $p in '~'/*) p=$HOME/${p#'~'/} ;; esac
    [ -e "$p" ] && [ -n "$(find "$p" ! -type l -perm /007 -print -quit 2>/dev/null)" ] && po=$((po+1))
  done <"$list"
  echo "private_open=$po"
fi
`

// agentsAccountProbe reads, as the machine's own account (the owner), what
// the steps need; nothing in it is root. What only lmagent sees is read as
// lmagent (sudo -n -u), and only file names and states, never a login's
// content. With LMICE_LOGINS=1 it also asks gh whether the key is on
// GitHub (a network call, so only for logins).
const agentsAccountProbe = agentGitDirs + agentGitOpen + `A=lmagent
S=/srv/agents
echo "os=$(uname -s)"
echo "owner=$(id -un)"
echo "owner_group=$(id -gn)"
echo "home=$HOME"
echo "owner_home_mode=$(stat -c %a "$HOME" 2>/dev/null)"
echo "host=$(hostname 2>/dev/null || uname -n)"
for p in useradd setfacl getfacl systemd-escape loginctl visudo; do
  PATH="$PATH:/usr/sbin:/sbin" command -v "$p" >/dev/null 2>&1 || echo "missing=$p"
done
c=${LMICE_CHECKOUTS:-$HOME/Documents/github}
n="$HOME/.config/linuxmice/notes"
[ -d "$c" ] && echo "share=checkouts|$c"
[ -d "$n" ] && echo "share=notes|$n"
share() {
  name=$1 src=$2 where="$S/$(basename "$src")"
  u=$(systemd-escape -p --suffix=mount "$where" 2>/dev/null)
  echo "unit=$name|$where|$u|$(systemctl is-enabled "$u" 2>/dev/null)|$(systemctl is-active "$u" 2>/dev/null)"
  [ -d "$where" ] && [ "$where" -ef "$src" ] && echo "mounted=$name"
  getfacl -p --omit-header -- "$src" 2>/dev/null | sed -n "s/^user:$A:\(...\).*/acl=$name|\1/p; s/^default:user:$A:\(...\).*/dacl=$name|\1/p"
}
[ -d "$c" ] && share checkouts "$c"
[ -d "$n" ] && share notes "$n"
[ -d "$n/agents/hooks" ] && getfacl -p --omit-header -- "$n/agents/hooks" 2>/dev/null | sed -n "s/^user:$A:\(...\).*/hooks_acl=\1/p"
` + agentPrivateOpen + `if p=$(getent passwd "$A"); then
  echo "agent=$p"
  echo "agent_groups=$(id -nG "$A")"
  h=$(printf '%s' "$p" | cut -d: -f6)
  [ -d "$h" ] && echo "agent_home_mode=$(stat -c %a "$h" 2>/dev/null)"
  [ -e "/var/lib/systemd/linger/$A" ] && echo linger=yes
  if sudo -n -u "$A" true 2>/dev/null; then
    echo reach_agent=yes
    sudo -n -u "$A" -H sh -c 'cd || exit 0
[ -f .claude/.credentials.json ] && echo agent_claude=yes
[ -f .codex/auth.json ] && echo agent_codex=yes
[ -f .ssh/id_ed25519.pub ] && echo "agent_key=$(cut -d" " -f1,2 .ssh/id_ed25519.pub)"
grep -q "^github.com " .ssh/known_hosts 2>/dev/null && echo agent_known=yes
echo "agent_git_name=$(git config --global user.name 2>/dev/null)"
echo "agent_git_email=$(git config --global user.email 2>/dev/null)"
git config --global --get-all safe.directory 2>/dev/null | grep -qx "\*" && echo agent_safe=yes
[ "$(git config --global gc.auto 2>/dev/null)" = 0 ] && [ "$(git config --global maintenance.auto 2>/dev/null)" = false ] && echo agent_gc=yes
[ -f .claude.json ] && echo agent_claude_json=yes
[ -x .local/bin/lmice ] && grep -q lmice-agent-gate .local/bin/lmice && echo agent_lmice=yes
[ "$(readlink .config/systemd/user/wireplumber.service 2>/dev/null)" = /dev/null ] && echo agent_quiet=yes
[ -n "$3" ] && [ -x ".local/bin/$3" ] && echo agent_tool=yes
[ -n "$4" ] && [ -d "$4" ] && echo agent_tool_settings=yes
for l in $2; do l=${l%%=*}; [ -L "$l" ] && echo "agent_link=$l|$(readlink "$l")"; done
sudo -n -l 2>/dev/null | grep -q lmice-agent-gate && echo gate_line=yes
getfacl -p --omit-header . 2>/dev/null | grep -q "^user:$1:" && echo owner_reads=yes
true' sh "$OWNER" "$LINKS" "$TOOL" "$TOOL_SETTINGS" </dev/null 2>/dev/null
  fi
fi
sudo -n -l 2>/dev/null | grep -q "($A) NOPASSWD: ALL" && echo owner_line=yes
[ -f /usr/local/libexec/linuxmice/lmice-agent-gate ] && echo "gate_sha=$(sha256sum </usr/local/libexec/linuxmice/lmice-agent-gate | cut -c1-64)"
[ -f "$HOME/.claude/.credentials.json" ] && echo owner_claude=yes
[ -f "$HOME/.codex/auth.json" ] && echo owner_codex=yes
echo "owner_git_name=$(git config --global user.name 2>/dev/null)"
echo "owner_git_email=$(git config --global user.email 2>/dev/null)"
[ -f "$HOME/.claude.json" ] && echo owner_claude_json=yes
# The owner's own lmice first: a shell over ssh has no ~/.local/bin on its
# PATH, and a packaged /usr/bin/lmice may be an old build.
if [ -x "$HOME/.local/bin/lmice" ]; then echo "lmice=$HOME/.local/bin/lmice"
else g=$(command -v lmice 2>/dev/null) && echo "lmice=$g"; fi
if [ -n "$TOOL" ] && f=$(command -v "$TOOL" 2>/dev/null); then
  echo "tool=$(readlink -f "$f")"
  [ -n "$TOOL_SETTINGS" ] && [ -d "$HOME/$TOOL_SETTINGS" ] && echo owner_tool_settings=yes
fi
if command -v gh >/dev/null 2>&1; then
  echo gh=yes
  echo "gh_scopes=$(gh auth status 2>&1 | sed -n "s/.*[Tt]oken scopes: *//p" | head -n 1)"
  if [ "${LMICE_LOGINS:-}" = 1 ]; then
    gh api user/keys --jq '.[].key' 2>/dev/null | sed 's/^/gh_key=/'
  fi
fi
if getent passwd "$A" >/dev/null && [ -d "$c" ]; then
  # A checkout's git settings or hooks lmagent wrote: the owner's git runs them.
  find "$c" -maxdepth 4 \( -path '*/.git/config' -o -path '*/.git/hooks/*' \) -user "$A" 2>/dev/null | head -n 20 | sed 's/^/watch=/'
  # Every git folder's place where something the owner's git runs could
  # be written, that lmagent may still write (its ACL entry, after the mask).
  agent_gitopen "$A" "$c" | head -n 50
fi
`

// agentGitDirs lists the git folders of a tree's checkouts: each
// top-level checkout's .git, and its submodules' git folders under
// .git/modules (each a git folder of its own, with config and hooks).
const agentGitDirs = `agent_gitdirs() {
  find "$1" -mindepth 2 -maxdepth 2 -name .git -type d 2>/dev/null | while IFS= read -r g; do
    printf '%s\n' "$g"
    [ -d "$g/modules" ] && find "$g/modules" -name config -type f ! -path '*/worktrees/*' 2>/dev/null | sed 's|/config$||'
  done
}
`

// agentGitOpen prints gitopen=PATH for each place in a git folder under
// $2 that account $1 may still write and the owner's git would run
// something from (agentGitProtect's list), by its ACL entry after the mask.
// The owner's own paths only: one the account owns is its own folder,
// which the owner's git refuses.
const agentGitOpen = `agent_gitopen() {
  agent_gitdirs "$2" | while IFS= read -r g; do
    for p in "$g" "$g/config" "$g/config.worktree" "$g/hooks" "$g/info" "$g/modules" "$g/worktrees" "$g"/hooks/* "$g"/info/* "$g"/worktrees/* "$g"/worktrees/*/commondir "$g"/worktrees/*/gitdir; do
      [ -e "$p" ] && [ -O "$p" ] || continue
      # worktrees/ itself may take its new folders; what it gives them
      # by default may not be write.
      case $p in "$g/worktrees") k="default:user:" ;; *) k="user:" ;; esac
      getfacl -p --omit-header -- "$p" 2>/dev/null | awk -v e="$k$1:" -v p="$p" '
        index($0, e) == 1 {
          m = substr($1, length($1) - 2, 3)
          if (match($0, /#effective:.../)) m = substr($0, RSTART + 11, 3)
          if (m ~ /w/) print "gitopen=" p
        }'
    done
  done
}
`

// agentGitProtect closes, for one account ($1), every git folder under a
// tree ($2) to writes that would make the owner's git run something: the
// git folder itself (so no file in it can be made, renamed or replaced:
// config, config.worktree, commondir, HEAD, packed-refs), its config,
// hooks/ and info/ (attributes name filter drivers), modules/, and the
// owner's own worktrees' folders (their commondir and gitdir). objects/,
// refs/ and logs/ stay read-write and worktrees/ may take new folders, so
// the account commits, makes branches and adds worktrees of its own; the
// owner's git refuses a git folder the account owns (safe.directory). Run
// as the owner: it changes only the owner's files, and follows no link.
const agentGitProtect = agentGitDirs + `a=$1 src=$2 me=$(id -un)
agent_gitdirs "$src" | while IFS= read -r g; do
  [ -L "$g" ] && { echo "note=$g is a link: left as it is"; continue; }
  setfacl -m "u:$a:rX,d:u:$a:rX" "$g" || exit 1
  find "$g" -mindepth 1 -maxdepth 1 -type f -user "$me" -exec setfacl -m "u:$a:r" {} + || exit 1
  for d in hooks info modules; do
    [ -L "$g/$d" ] && { echo "note=$g/$d is a link: left as it is"; continue; }
    [ -d "$g/$d" ] || [ "$d" = modules ] || mkdir "$g/$d" || exit 1
    [ -d "$g/$d" ] || continue
    if [ "$d" = modules ]; then setfacl -m "u:$a:rX,d:u:$a:rX" "$g/$d"; else setfacl -R -P -m "u:$a:rX,d:u:$a:rX" "$g/$d"; fi || exit 1
  done
  if [ ! -L "$g/worktrees" ]; then
    [ -d "$g/worktrees" ] || mkdir "$g/worktrees" || exit 1
    setfacl -m "u:$a:rwX,d:u:$a:rX" "$g/worktrees" || exit 1
    find "$g/worktrees" -mindepth 1 -maxdepth 1 -type d -user "$me" -exec setfacl -R -P -m "u:$a:rX,d:u:$a:rX" {} + || exit 1
  fi
done
`

// readAgentsAccount reads one machine and judges every step.
func readAgentsAccount(m Machine, this string, logins bool) (AgentsAccount, error) {
	a := AgentsAccount{Schema: "linuxmice.agents.account.v1", Device: m.ID, Account: agentUser}
	tool := agentSkillsTool()
	pre := checkoutsLine() + "OWNER=$(id -un); export OWNER\n" +
		"LINKS=" + shellQuote(strings.Join(agentLinks(checkoutsSetting()), " ")) + "; export LINKS\n" +
		"TOOL=" + shellQuote(tool) + "; TOOL_SETTINGS=\n" +
		// The integration's own settings folder, home-relative, as it says.
		`if [ -n "$TOOL" ] && command -v "$TOOL" >/dev/null 2>&1; then
  d=$("$TOOL" skills settings --json </dev/null 2>/dev/null | sed -n 's/^ *"path": *"\(.*\)",*$/\1/p' | head -n 1)
  d=$(dirname "$d" 2>/dev/null)
  case $d in "$HOME"/?*) TOOL_SETTINGS=${d#"$HOME"/} ;; esac
  echo "tool_settings=$TOOL_SETTINGS"
fi
`
	if logins {
		pre += "LMICE_LOGINS=1\n"
	}
	raw, err := runProbe(m, this, pre+agentsAccountProbe, 2*time.Minute)
	if err != nil {
		return a, err
	}
	return judgeAgentsAccount(m.ID, raw), nil
}

// agentSkillsTool is the command of the integration that provides the
// agents' skills (its component file's bridge; ADR 0114: lmice names no
// integrated product), "" when none does. A variable, so a test names its
// own.
var agentSkillsTool = func() string {
	p, ok := rollProviderOf("agents.skills")
	if !ok || !regexp.MustCompile(`^[A-Za-z0-9_.-]+$`).MatchString(p.command) {
		return ""
	}
	return p.command
}

// agentLinks are the links in lmagent's home that make the owner's
// home-relative paths (the checkouts, the notes) work for it too, as
// LINK=TARGET, relative to its home.
func agentLinks(checkouts string) []string {
	var links []string
	if rest, ok := strings.CutPrefix(checkouts, "~/"); ok && agentPlainPath.MatchString(rest) {
		links = append(links, rest+"="+agentShares+"/"+agentShareName("checkouts", rest))
	}
	return append(links, ".config/linuxmice/notes="+agentShares+"/notes")
}

// agentPlainPath is a path lmice writes into a unit file and a command line
// as it is: no spaces, quotes or other special characters.
var agentPlainPath = regexp.MustCompile(`^[A-Za-z0-9_./@+-]+$`)

// agentShareName is a share's folder under /srv/agents: the source's own
// name when it is a plain word, else the share's kind.
func agentShareName(kind, source string) string {
	base := path.Base(source)
	if regexp.MustCompile(`^[A-Za-z0-9_]+$`).MatchString(base) {
		return base
	}
	return kind
}

// probeFields is a probe's key=value lines: every value of each key.
func probeFields(raw string) map[string][]string {
	f := map[string][]string{}
	for _, kv := range probe.Lines(raw) {
		if kv.Key != "" && !strings.ContainsAny(kv.Key, " \t") {
			f[kv.Key] = append(f[kv.Key], strings.TrimRight(kv.Value, "\r"))
		}
	}
	return f
}

// judgeAgentsAccount turns the probe's answer into the state and steps.
func judgeAgentsAccount(device, raw string) AgentsAccount {
	j := &agentsJudging{f: probeFields(raw), device: device}
	a := AgentsAccount{Schema: "linuxmice.agents.account.v1", Device: device, Account: agentUser, Owner: j.one("owner")}
	j.a = &a
	if j.refused() {
		return a
	}
	j.date = time.Now().Format("2006-01-02")
	j.host = j.one("host")
	if !regexp.MustCompile(`^[A-Za-z0-9.-]+$`).MatchString(j.host) {
		j.host = device
	}
	if !j.takeOver() {
		return a
	}
	// Each part adds its steps, shares, logins or watch lines, in the order
	// they are shown; the last says the state.
	for _, part := range []func(){j.setupSteps, j.shares, j.ownSide, j.logins, j.state} {
		part()
	}
	return a
}

// agentsJudging is one judgeAgentsAccount run: the probe's fields, the
// account so far, and what its parts read: the owner and the owner's home,
// today's date for the .bak names, the host for the key's title, the
// agents' account's home (H) and whether that account exists.
type agentsJudging struct {
	f                                  map[string][]string
	a                                  *AgentsAccount
	device, owner, home, date, host, H string
	exists                             bool
}

// one is the last value of a key.
func (j *agentsJudging) one(k string) string {
	if v := j.f[k]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

func (j *agentsJudging) yes(k string) bool { return j.one(k) == "yes" }

// add adds a setup step: done, or todo with its commands.
func (j *agentsJudging) add(name string, done bool, detail string, cmds ...AcctCommand) {
	s := AgentsAcctStep{Name: name, State: "done", Detail: detail}
	if !done {
		s.State, s.Commands = "todo", cmds
	}
	j.a.Steps = append(j.a.Steps, s)
}

// A command run as root, as the agents' account or as the owner.
func acctRoot(line string) AcctCommand  { return AcctCommand{"root", line} }
func acctAgent(line string) AcctCommand { return AcctCommand{"agent", line} }
func acctOwn(line string) AcctCommand   { return AcctCommand{"owner", line} }

// refused says whether the account is not judged further: not Linux, an
// owner or home that is not plain, or programs missing.
func (j *agentsJudging) refused() bool {
	f, a, one := j.f, j.a, j.one
	if one("os") != "Linux" {
		a.State, a.Detail = "not Linux", "lmice agents account is for Linux; "+cmp.Or(one("os"), "this system")+" is not"
		return true
	}
	j.owner, j.home = a.Owner, one("home")
	owner, home := j.owner, j.home
	switch {
	case owner == agentUser:
		a.State, a.Detail = "refused", "lmice runs as "+agentUser+" here: the owner's account sets the agents' account up"
		return true
	case !rootAccount(owner):
		a.State, a.Detail = "refused", fmt.Sprintf("the owner's account %q is not a plain account name", owner)
		return true
	case !strings.HasPrefix(home, "/") || !agentPlainPath.MatchString(home):
		a.State, a.Detail = "refused", fmt.Sprintf("the owner's home %q is not a plain path", home)
		return true
	}
	if missing := f["missing"]; len(missing) > 0 {
		a.State, a.Detail = "refused", "missing programs there: "+strings.Join(missing, ", ")+" (sudo apt install acl passwd systemd sudo)"
		return true
	}
	return false
}

// takeOver reads the agents' account as it is (exists, and its home) and
// says whether setup may take it over.
func (j *agentsJudging) takeOver() bool {
	a, one := j.a, j.one
	agentHome := "/home/" + agentUser
	j.exists = one("agent") != ""
	if j.exists {
		parts := strings.Split(one("agent"), ":")
		if len(parts) >= 7 {
			agentHome = parts[5]
			var problems []string
			uid := 0
			fmt.Sscan(parts[2], &uid)
			if uid < 1000 {
				problems = append(problems, fmt.Sprintf("it is a system account (uid %d)", uid))
			}
			for _, g := range strings.Fields(one("agent_groups")) {
				if slices.Contains(agentAdminGroups, g) || g == one("owner_group") && g != agentUser {
					problems = append(problems, "it is in the group "+g)
				}
			}
			if path.Base(parts[6]) != "bash" {
				problems = append(problems, "its shell is "+parts[6]+", not bash")
			}
			if !agentPlainPath.MatchString(agentHome) || !strings.HasPrefix(agentHome, "/") {
				problems = append(problems, "its home "+agentHome+" is not a plain path")
			}
			if len(problems) > 0 {
				a.State = "refused"
				a.Detail = "an account " + agentUser + " is there that setup will not take over: " + strings.Join(problems, "; ") +
					" (fix it by hand, for a group: sudo gpasswd -d " + agentUser + " GROUP; or remove that account)"
				return false
			}
		}
	}
	j.H = agentHome
	return true
}

// setupSteps: the account, its home, linger, quiet, the owner's home, the
// sudoers file and the gate.
func (j *agentsJudging) setupSteps() {
	one, yes, add, owner, home, date, exists, H := j.one, j.yes, j.add, j.owner, j.home, j.date, j.exists, j.H
	root, agent, own := acctRoot, acctAgent, acctOwn
	add("account", exists, "the account "+agentUser+": a normal user, bash, in no admin group",
		root("useradd --create-home --home-dir "+H+" --shell /bin/bash --user-group "+agentUser))
	mode := one("agent_home_mode")
	add("home", exists && len(mode) == 3 && mode[2] == '0' && mode[1] <= '1', "its home "+H+" closed to others (0700; the owner may enter it to read its agents' transcripts)",
		root("chmod 0700 "+H))
	add("linger", yes("linger"), "its own user manager (linger): its own tmux server and services, apart from the owner's",
		root("loginctl enable-linger "+agentUser))
	// A user manager starts the desktop's sound and its message bus for every
	// account; the agents' account needs no sound: masked, and stopped.
	add("quiet", yes("agent_quiet"), "no desktop sound for it (PipeWire and WirePlumber masked in its user manager): nothing it does not use runs as it",
		agent("mkdir -p .config/systemd/user && for u in pipewire.service pipewire.socket pipewire-pulse.service pipewire-pulse.socket wireplumber.service filter-chain.service; do ln -sfn /dev/null .config/systemd/user/$u; done; XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user daemon-reload 2>/dev/null; XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user stop pipewire.service pipewire.socket pipewire-pulse.service pipewire-pulse.socket wireplumber.service filter-chain.service 2>/dev/null; true"))
	ownerMode := one("owner_home_mode")
	add("owner home", len(ownerMode) == 3 && ownerMode[2] == '0', "the owner's home "+home+" closed to other accounts (no read or enter for others)",
		own("chmod o-rwx "+home))
	sudoers := "# Written by lmice agents account setup (ADR 0148).\n" +
		owner + " ALL=(" + agentUser + ") NOPASSWD: ALL\n" +
		agentUser + " ALL=(" + owner + ") NOPASSWD: " + agentGate + "\n"
	add("sudoers", yes("owner_line") && yes("gate_line"), agentSudoers+": "+owner+" may run anything as "+agentUser+"; "+agentUser+" may run only "+agentGate+" as "+owner,
		root("t=$(mktemp) && cat >\"$t\" <<'EOF'\n"+sudoers+"EOF\n"+
			"visudo -cqf \"$t\" && { [ ! -f "+agentSudoers+" ] || cmp -s \"$t\" "+agentSudoers+" || cp -p "+agentSudoers+" "+agentSudoers+".bak-"+date+"; } && install -o root -g root -m 0440 \"$t\" "+agentSudoers+"; r=$?; rm -f \"$t\"; exit $r"))
	lmicePath := one("lmice")
	if !strings.HasPrefix(lmicePath, "/") || !agentPlainPath.MatchString(lmicePath) {
		lmicePath = home + "/.local/bin/lmice"
	}
	gate := agentGateScript(owner, lmicePath)
	sum := sha256.Sum256([]byte(gate))
	add("gate", one("gate_sha") == hex.EncodeToString(sum[:]), agentGate+": lmice's read commands, run as "+owner+" for "+agentUser+" ("+lmicePath+")",
		root("install -d -o root -g root -m 0755 "+path.Dir(agentGate)+" && t=$(mktemp) && cat >\"$t\" <<'EOF'\n"+gate+"EOF\n"+
			"{ [ ! -f "+agentGate+" ] || cmp -s \"$t\" "+agentGate+" || cp -p "+agentGate+" "+agentGate+".bak-"+date+"; } && install -o root -g root -m 0755 \"$t\" "+agentGate+"; r=$?; rm -f \"$t\"; exit $r"))

}

// shares: a bind mount each, and the ACLs on the source tree.
func (j *agentsJudging) shares() {
	f, a, one, add, owner, home, date, exists := j.f, j.a, j.one, j.add, j.owner, j.home, j.date, j.exists
	root, own := acctRoot, acctOwn
	units := map[string][]string{}
	for _, u := range f["unit"] {
		p := strings.Split(u, "|")
		if len(p) == 5 {
			units[p[0]] = p
		}
	}
	acl := map[string]string{}
	for _, v := range f["acl"] {
		k, val, _ := strings.Cut(v, "|")
		acl[k] = val
	}
	dacl := map[string]string{}
	for _, v := range f["dacl"] {
		k, val, _ := strings.Cut(v, "|")
		dacl[k] = val
	}
	for _, sh := range f["share"] {
		kind, src, _ := strings.Cut(sh, "|")
		if !strings.HasPrefix(src, "/") || !agentPlainPath.MatchString(src) || strings.Contains(src, "..") {
			a.Steps = append(a.Steps, AgentsAcctStep{Name: "mount " + kind, State: "refused", Detail: fmt.Sprintf("%q is not a plain path lmice writes into a unit file", src)})
			continue
		}
		if !strings.HasPrefix(src, home+"/") {
			// A folder outside the owner's home needs no bind mount to
			// be reached; it is left to the owner.
			continue
		}
		name := agentShareName(kind, src)
		where := agentShares + "/" + name
		unit := strings.TrimPrefix(where, "/")
		unit = strings.ReplaceAll(unit, "/", "-") + ".mount"
		if u, ok := units[kind]; ok && u[2] != "" {
			unit = u[2]
		}
		enabled := units[kind] != nil && units[kind][3] == "enabled"
		share := AgentShare{Name: kind, Source: src, Where: where, Unit: unit, Mounted: slices.Contains(f["mounted"], kind) && enabled,
			// A path on the owner's private list that other accounts may
			// read is open through the mount: access is not done.
			ACL: strings.HasPrefix(acl[kind], "rw") && strings.HasPrefix(dacl[kind], "rw") && (one("private_open") == "" || one("private_open") == "0")}
		unitText := "# Written by lmice agents account setup (ADR 0148): " + src + " for the account " + agentUser + ",\n" +
			"# which reaches the owner's folder only here, never through the owner's home.\n" +
			"[Unit]\nDescription=" + src + " for the agents' account (lmice agents account)\nRequiresMountsFor=" + src + "\n\n" +
			"[Mount]\nWhat=" + src + "\nWhere=" + where + "\nType=none\nOptions=bind\n\n" +
			"[Install]\nWantedBy=multi-user.target\n"
		// The owner sets the ACLs on the owner's own files: never root,
		// whose walk a symbolic link swapped in mid-way could lead out of
		// the tree. It runs before the mount (until then lmagent cannot
		// reach the tree) and is refused while the tree is mounted and
		// lmagent runs anything but its user manager. The folder itself
		// is done last, so its entry says the walk below it finished and
		// a second run walks nothing.
		acl := "u:" + agentUser + ":rwX,d:u:" + agentUser + ":rwX,d:u:" + owner + ":rwX"
		add("access "+kind, share.ACL, agentUser+" may read and write "+src+" (ACL rwX, and default ACLs for both accounts); files of other owners are left as they are",
			own("if [ -d "+where+" ] && [ "+where+" -ef "+src+" ] && ps -u "+agentUser+" -o comm= | grep -qvxE 'systemd|\\(sd-pam\\)|dbus-daemon'; then echo 'error=access "+kind+": "+agentUser+" runs programs while "+where+" is mounted; stop them first (sudo loginctl terminate-user "+agentUser+")'; exit 1; fi\n"+
				agentAccessWalk(src, acl, owner)+
				"setfacl -m "+acl+" "+src),
			// What the owner's chmod could not close (an entry of another
			// account under a listed path) root closes: it only takes the
			// bits of others away, never follows a listed path that is a
			// link, and reads nothing but the list's own lines.
			root("home="+shellQuote(home)+"\nrh=$(realpath -m -- \"$home\")\nlist="+shellQuote(home+"/.config/linuxmice/notes/agents/private-paths.txt")+"\n[ -f \"$list\" ] || exit 0\n"+
				"while IFS= read -r p || [ -n \"$p\" ]; do\n  case $p in ''|'#'*) continue ;; esac\n  case $p in '~'/*) p=\"$home/${p#'~'/}\" ;; esac\n"+
				"  [ -e \"$p\" ] && [ ! -L \"$p\" ] || continue\n"+
				"  rp=$(realpath -e -- \"$p\" 2>/dev/null) || continue\n"+
				"  case $rp in \"$rh\"|\"$rh\"/*) chmod -R o-rwx \"$rp\" ;; esac\ndone <\"$list\"\nexit 0"))
		if kind == "checkouts" {
			open := f["gitopen"]
			detail := agentUser + " may not write what the owner's git runs in any checkout: each .git folder, its config, hooks/, info/ and modules/, and the owner's worktrees' folders (read-only for it); objects, refs, logs and worktrees of its own stay its to write. A checkout cloned later is open until setup runs again"
			if len(open) > 0 {
				detail += fmt.Sprintf("; open now: %d path(s), first %s", len(open), open[0])
			}
			add("git protected", exists && len(open) == 0, detail,
				own("set -- "+agentUser+" "+src+"\n"+agentGitProtect))
		}
		if kind == "notes" {
			hooks := src + "/agents/hooks"
			privateList := src + "/agents/private-paths.txt"
			share.ReadOnly = hooks
			add("hooks read-only", one("hooks_acl") == "r-x", hooks+" only read by "+agentUser+": the hooks that guard it are not its to change",
				own("{ [ ! -d "+hooks+" ] || setfacl -R -P -m u:"+agentUser+":rX,d:u:"+agentUser+":rX "+hooks+"; } && { [ ! -f "+privateList+" ] || setfacl -m u:"+agentUser+":r "+privateList+"; }"))
		}
		file := "/etc/systemd/system/" + unit
		add("mount "+kind, share.Mounted, src+" at "+where+" ("+unit+", enabled)",
			root("install -d -o root -g root -m 0755 "+agentShares+" "+where+" && t=$(mktemp) && cat >\"$t\" <<'EOF'\n"+unitText+"EOF\n"+
				"{ [ ! -f "+file+" ] || cmp -s \"$t\" "+file+" || cp -p "+file+" "+file+".bak-"+date+"; } && install -o root -g root -m 0644 \"$t\" "+file+"; r=$?; rm -f \"$t\"; [ $r = 0 ] || exit $r\n"+
				"systemd-analyze verify "+file+" && systemctl daemon-reload && systemctl enable --now "+unit))
		a.Shares = append(a.Shares, share)
	}

}

// ownSide: links, git, lmice through the gate, agent tools.
func (j *agentsJudging) ownSide() {
	f, one, yes, add, owner, home, H := j.f, j.one, j.yes, j.add, j.owner, j.home, j.H
	root, agent := acctRoot, acctAgent
	var linkCmds []string
	linked := true
	for _, l := range agentLinks(checkoutsSetting()) {
		link, target, _ := strings.Cut(l, "=")
		if !slices.Contains(f["agent_link"], link+"|"+target) {
			linked = false
		}
		linkCmds = append(linkCmds, "mkdir -p "+path.Dir(link)+" && { [ -e "+link+" ] || [ -L "+link+" ] || ln -s "+target+" "+link+"; }")
	}
	add("links", linked, "in its home, the owner's paths lead to /srv/agents (checkouts, notes), so instructions and settings written for ~ hold",
		agent(strings.Join(linkCmds, " && ")))
	add("lmice", yes("agent_lmice"), "its lmice is the gate: ~/.local/bin/lmice runs sudo -n -u "+owner+" "+agentGate,
		agent("mkdir -p .local/bin && cat > .local/bin/lmice <<'EOF'\n#!/bin/sh\n# lmice for the agents' account: lmice's read commands, run as "+owner+" through the gate (ADR 0148).\nexec sudo -n -u "+owner+" "+agentGate+" \"$@\"\nEOF\nchmod 0755 .local/bin/lmice && grep -qs '.local/bin' .profile || printf '%s\\n' 'PATH=\"$HOME/.local/bin:$PATH\"' >> .profile"))
	gitCmd := "{ git config --global --get-all safe.directory | grep -qx '\\*' || git config --global --add safe.directory '*'; } && git config --global gc.auto 0 && git config --global maintenance.auto false"
	gitDone := yes("agent_safe") && yes("agent_gc")
	if n, e := one("owner_git_name"), one("owner_git_email"); n != "" && e != "" {
		gitCmd += " && git config --global user.name " + shellQuote(n) + " && git config --global user.email " + shellQuote(e)
		gitDone = gitDone && one("agent_git_name") == n && one("agent_git_email") == e
	}
	// The owner's git is not told to trust what lmagent owns: its
	// safe.directory refusal of a git folder lmagent made is the guard.
	add("git", gitDone, "its git trusts the owner's checkouts (safe.directory), commits with the owner's name and address, and runs no automatic gc (packed-refs is the owner's)", agent(gitCmd))
	add("owner reads transcripts", yes("owner_reads"), "the owner may read its Claude Code and Codex sessions and transcripts (a terminal slot manager reads them); nothing else of its home",
		agent("mkdir -p .claude/projects .claude/sessions .codex/sessions && setfacl -m u:"+owner+":x . .claude .codex && setfacl -R -m u:"+owner+":rX,d:u:"+owner+":rX .claude/projects .claude/sessions .codex/sessions"))
	tool, toolSettings := path.Base(one("tool")), one("tool_settings")
	if fb := one("tool"); strings.HasPrefix(fb, "/") && agentPlainPath.MatchString(fb) && agentPlainPath.MatchString(toolSettings) && !strings.Contains(toolSettings, "..") {
		cmds := []AcctCommand{root("install -d -o " + agentUser + " -g " + agentUser + " -m 0755 " + H + "/.local " + H + "/.local/bin && install -o " + agentUser + " -g " + agentUser + " -m 0755 " + fb + " " + H + "/.local/bin/" + tool)}
		if toolSettings != "" && yes("owner_tool_settings") {
			// Its settings folder, made as lmagent's, then the owner's
			// settings files in it (*.toml: the lists, never state).
			cmds = append(cmds, agent("mkdir -p "+toolSettings),
				root("for f in "+home+"/"+toolSettings+"/*.toml; do [ -f \"$f\" ] && install -o "+agentUser+" -g "+agentUser+" -m 0644 \"$f\" "+H+"/"+toolSettings+"/; done; true"))
		}
		cmds = append(cmds, agent("PATH=$HOME/.local/bin:$PATH; "+tool+" harnesses --update --only claude,codex -y </dev/null; "+tool+" skills install --all -y </dev/null && "+tool+" hooks install --all -y </dev/null"))
		add("agent tools", yes("agent_tool") && (toolSettings == "" || yes("agent_tool_settings")), tool+" (the integration that provides the agents' skills) in its home, with the owner's settings for it: it installs Claude Code and Codex, the skills, hooks and instructions there", cmds...)
	}

}

// logins: moved, never copied; Claude Code's settings, the SSH key and
// GitHub.
func (j *agentsJudging) logins() {
	f, a, one, yes, home, date, host, H := j.f, j.a, j.one, j.yes, j.home, j.date, j.host, j.H
	root, agent, own := acctRoot, acctAgent, acctOwn
	codexHome := ".codex"
	type login struct{ name, owner, agent, fact string }
	for _, l := range []login{
		{"claude login", home + "/.claude/.credentials.json", H + "/.claude/.credentials.json", "claude"},
		{"codex login", home + "/" + codexHome + "/auth.json", H + "/" + codexHome + "/auth.json", "codex"},
	} {
		s := AgentsAcctStep{Name: l.name}
		bak := agentMoved + "/" + strings.ReplaceAll(strings.TrimPrefix(l.owner, home+"/"), "/", "_") + ".bak-" + date
		switch {
		case yes("agent_" + l.fact):
			s.State, s.Detail = "done", agentUser+" is signed in ("+l.agent+")"
			if yes("owner_" + l.fact) {
				s.Detail += "; the owner's own login is still there too, left as it is"
			}
		case !yes("owner_" + l.fact):
			s.State, s.Detail = "refused", "no login to move: "+l.owner+" is not there (sign in once as "+agentUser+": sudo -u "+agentUser+" -i "+l.fact+")"
		default:
			s.State, s.Detail = "todo", "move "+l.owner+" to "+l.agent+" (0600, "+agentUser+"'s); the original kept root-only as "+bak+"; the owner's own "+l.fact+" is signed out after"
			s.Commands = []AcctCommand{root("install -d -o root -g root -m 0700 " + agentMoved + " && cp -p " + l.owner + " " + bak + " && chown root:root " + bak + " && chmod 0600 " + bak +
				" && { [ -d " + path.Dir(l.agent) + " ] || install -d -o " + agentUser + " -g " + agentUser + " -m 0700 " + path.Dir(l.agent) + "; }" +
				" && mv -n " + l.owner + " " + l.agent + " && [ ! -e " + l.owner + " ] && chown " + agentUser + ":" + agentUser + " " + l.agent + " && chmod 0600 " + l.agent)}
		}
		a.Logins = append(a.Logins, s)
	}
	settings := AgentsAcctStep{Name: "claude settings", State: "done", Detail: agentUser + " has Claude Code's settings and first-run state (~/.claude.json)"}
	switch {
	case yes("agent_claude_json"):
	case !yes("owner_claude_json"):
		settings.State, settings.Detail = "skipped", "no ~/.claude.json of the owner's to copy: Claude Code asks its first-run questions as "+agentUser
	default:
		settings.State = "todo"
		settings.Detail = "copy " + home + "/.claude.json (Claude Code's settings and first-run state, not the login) to " + H + "/.claude.json, 0600, " + agentUser + "'s, unread"
		settings.Commands = []AcctCommand{root("install -o " + agentUser + " -g " + agentUser + " -m 0600 " + home + "/.claude.json " + H + "/.claude.json")}
	}
	a.Logins = append(a.Logins, settings)
	key := one("agent_key")
	keyStep := AgentsAcctStep{Name: "ssh key", State: "done", Detail: agentUser + " has its own ed25519 key"}
	if key == "" {
		keyStep.State = "todo"
		keyStep.Detail = agentUser + " makes its own ed25519 key in its home (never leaves it)"
		keyStep.Commands = []AcctCommand{agent("install -d -m 0700 .ssh && { [ -f .ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C " + agentUser + "@" + host + " -f .ssh/id_ed25519; }")}
	}
	a.Logins = append(a.Logins, keyStep)
	known := AgentsAcctStep{Name: "github host keys", State: "done", Detail: "its known_hosts has GitHub's host keys"}
	gh := AgentsAcctStep{Name: "github key", Detail: "the key's public half on the owner's GitHub, titled " + agentUser + "@" + host}
	switch {
	case !yes("gh"):
		known.State, known.Detail = "refused", "gh is not installed: it brings GitHub's host keys and adds the key (sudo apt install gh, then gh auth login once)"
		gh.State, gh.Detail = "refused", known.Detail
	default:
		if !yes("agent_known") {
			known.State, known.Detail = "todo", "GitHub's host keys from gh api meta (over the owner's signed-in gh) into its ~/.ssh/known_hosts"
			known.Commands = []AcctCommand{own("t=$(mktemp) && gh api meta --jq '.ssh_keys[]' | sed 's/^/github.com /' >\"$t\" && [ -s \"$t\" ] && sudo -n -u " + agentUser + " -H sh -c 'cd && install -d -m 0700 .ssh && cat >> .ssh/known_hosts' <\"$t\"; r=$?; rm -f \"$t\"; exit $r")}
		}
		scopes := one("gh_scopes")
		switch {
		case key != "" && slices.Contains(f["gh_key"], key):
			gh.State = "done"
		case !strings.Contains(scopes, "admin:public_key"):
			gh.State = "refused"
			gh.Detail = "gh's sign-in may not add keys (its scopes: " + cmp.Or(scopes, "none read") + "); the owner runs once, in a terminal: gh auth refresh -h github.com -s admin:public_key"
		default:
			gh.State = "todo"
			gh.Commands = []AcctCommand{own("t=$(mktemp) && sudo -n -u " + agentUser + " -H sh -c 'cat ~/.ssh/id_ed25519.pub' >\"$t\" && gh ssh-key add \"$t\" --title " + agentUser + "@" + host + "; r=$?; rm -f \"$t\"; exit $r")}
		}
	}
	a.Logins = append(a.Logins, known, gh)
}

// state: the watch lines, then the state and its detail.
func (j *agentsJudging) state() {
	f, a, device, exists := j.f, j.a, j.device, j.exists
	for _, w := range f["watch"] {
		a.Watch = append(a.Watch, w+" was written by "+agentUser+": the owner's git in that checkout runs what it says")
	}
	for _, w := range f["gitopen"] {
		a.Watch = append(a.Watch, agentUser+" may write "+w+": lmice agents account setup -d "+device+" -y closes it")
	}

	todo := 0
	for _, s := range a.Steps {
		if s.State != "done" {
			todo++
		}
	}
	switch {
	case !exists:
		a.State, a.Detail = "absent", "no account "+agentUser+" here: lmice agents account setup -d "+device+" -y"
	case todo > 0:
		a.State, a.Detail = "partial", fmt.Sprintf("%d of %d setup steps to do: lmice agents account setup -d %s -n", todo, len(a.Steps), device)
	default:
		a.State, a.Detail = "ready", "agents can run as "+agentUser+" in "+agentShares
		for _, s := range a.Logins {
			if s.State != "done" {
				a.Detail += "; its logins: lmice agents account logins -d " + device + " -n"
				break
			}
		}
	}
}

// firstShare is the source of the share of that kind, "" when none.
func firstShare(shares []AgentShare, kind string) string {
	for _, s := range shares {
		if s.Name == kind {
			return s.Source
		}
	}
	return ""
}

// agentsRemoveSteps takes back what setup gave, keeping the account, its
// home and the logins in it.
func agentsRemoveSteps(a AgentsAccount) []AgentsAcctStep {
	date := time.Now().Format("2006-01-02")
	var steps []AgentsAcctStep
	for _, s := range a.Shares {
		file := "/etc/systemd/system/" + s.Unit
		steps = append(steps, AgentsAcctStep{Name: "mount " + s.Name, State: "todo", Detail: "stop and disable " + s.Unit + "; its unit file kept as .bak-" + date,
			Commands: []AcctCommand{{"root", "systemctl disable --now " + s.Unit + " 2>/dev/null; [ ! -f " + file + " ] || mv " + file + " " + file + ".bak-" + date + "; systemctl daemon-reload"}}})
		steps = append(steps, AgentsAcctStep{Name: "access " + s.Name, State: "todo", Detail: "take " + agentUser + "'s ACL entries off " + s.Source,
			Commands: []AcctCommand{{"owner", "nice -n 19 ionice -c3 setfacl -R -P -x u:" + agentUser + ",d:u:" + agentUser + " " + s.Source + " 2>/dev/null; true"}}})
	}
	for _, p := range []string{agentSudoers, agentGate} {
		steps = append(steps, AgentsAcctStep{Name: "aside " + path.Base(p), State: "todo", Detail: p + " moved aside as .bak-" + date + " (sudo skips a name with a dot)",
			Commands: []AcctCommand{{"root", "[ ! -f " + p + " ] || mv " + p + " " + p + ".bak-" + date}}})
	}
	steps = append(steps, AgentsAcctStep{Name: "linger off", State: "todo", Detail: "its user manager stops when nothing of it runs",
		Commands: []AcctCommand{{"root", "loginctl disable-linger " + agentUser}}})
	if a.State == "absent" {
		for i := range steps {
			steps[i].State, steps[i].Commands = "done", nil
		}
	}
	return steps
}

// agentsRunScript is the todo steps as one script for the machine: each
// command as its account, stopping at the first that fails.
func agentsRunScript(steps []AgentsAcctStep) string {
	var b strings.Builder
	for _, s := range steps {
		for _, c := range s.Commands {
			var run string
			switch c.As {
			case "root":
				run = "sudo -n sh -c " + shellQuote(c.Line)
			case "agent":
				run = "sudo -n -u " + agentUser + " -H sh -c " + shellQuote("cd || exit 1\n"+c.Line)
			default:
				run = "sh -c " + shellQuote(c.Line)
			}
			fmt.Fprintf(&b, "%s </dev/null || { echo %s; exit 1; }\n", run, shellQuote("error="+s.Name+": the step failed; nothing after it was done"))
		}
		fmt.Fprintf(&b, "echo %s\n", shellQuote("done="+s.Name))
	}
	return b.String()
}

// agentsPlanText is -n's plan: each step, and what a todo one runs as whom.
func agentsPlanText(device, verb string, steps []AgentsAcctStep) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: lmice agents account %s\n", device, verb)
	for _, s := range steps {
		fmt.Fprintf(&b, "  %-8s %s: %s\n", s.State, s.Name, s.Detail)
		for _, c := range s.Commands {
			who := map[string]string{"root": "root (sudo -n)", "agent": agentUser + " (sudo -n -u " + agentUser + ", in its home)", "owner": "the owner"}[c.As]
			fmt.Fprintf(&b, "           as %s:\n", who)
			for _, line := range strings.Split(c.Line, "\n") {
				fmt.Fprintf(&b, "             %s\n", line)
			}
		}
	}
	return b.String()
}

// agentsAccountText is the state as text.
func agentsAccountText(a AgentsAccount) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s is %s: %s\n", a.Device, a.Account, a.State, a.Detail)
	for _, s := range a.Shares {
		fmt.Fprintf(&b, "  share %s: %s at %s, mounted %s, access %s\n", s.Name, s.Source, s.Where, yesNo(s.Mounted), yesNo(s.ACL))
	}
	for _, group := range [][]AgentsAcctStep{a.Steps, a.Logins} {
		for _, s := range group {
			fmt.Fprintf(&b, "  %-8s %s: %s\n", s.State, s.Name, s.Detail)
		}
	}
	for _, w := range a.Watch {
		fmt.Fprintf(&b, "  watch    %s\n", w)
	}
	return b.String()
}

// agentGateScript is lmice-agent-gate, root's, which sudo runs as the owner
// for lmagent: lmice's read commands only, with a fixed environment and
// stdin closed. Words are checked, never given to a shell.
func agentGateScript(owner, lmice string) string {
	return `#!/bin/sh
# lmice-agent-gate: lmice's read commands for the agents' account, run as
# ` + owner + ` (sudoers: ` + agentUser + ` ALL=(` + owner + `) NOPASSWD: this file). Written by
# lmice agents account setup (ADR 0148); root's, 0755. Never fleet exec,
# the vault, mcp, or a command that changes something.
set -u
lmice=` + lmice + `
refuse() { echo "lmice-agent-gate: $*; lmagent reaches lmice's read commands only: attention, backups, changes, describe, guide, hardware, health, hold, inventory, ports, root, rootuse, services, space, tweaks, fleet list, agents account; options -d/--device NAME, -o json|text, --fleet, --part NAME, --days N" >&2; exit 2; }
plain() { case $1 in ''|-*|*[!A-Za-z0-9._-]*) return 1 ;; esac; [ ${#1} -le 64 ]; }
[ $# -ge 1 ] || refuse "name a command"
first=$1; shift
second=
case $first in
  attention|backups|changes|describe|guide|hardware|health|hold|inventory|ports|root|rootuse|services|space|tweaks) ;;
  fleet) [ "${1:-}" = list ] || refuse "fleet: only fleet list"; second=list; shift ;;
  agents) [ "${1:-}" = account ] || refuse "agents: only agents account"; second=account; shift ;;
  --version|version|help|--help|-h) ;;
  *) refuse "not allowed: $first" ;;
esac
check() {
  while [ $# -gt 0 ]; do
    case $1 in
      -o|--format)
        [ $# -ge 2 ] || refuse "$1 needs json or text"
        case $2 in json|text) ;; *) refuse "$1 takes json or text" ;; esac
        shift 2 ;;
      -d|--device|--part)
        [ $# -ge 2 ] || refuse "$1 needs a name"
        plain "$2" || refuse "$1: not a plain name"
        shift 2 ;;
      --days)
        [ $# -ge 2 ] || refuse "--days needs a number"
        case $2 in ''|*[!0-9]*) refuse "--days takes a number" ;; esac
        shift 2 ;;
      --fleet|--json|-h|--help) shift ;;
      *) refuse "not allowed: $1" ;;
    esac
  done
}
check "$@"
home=$(getent passwd "$(id -un)" | cut -d: -f6)
[ -n "$home" ] && cd "$home" || exit 1
if [ -n "$second" ]; then set -- "$second" "$@"; fi
exec env -i HOME="$home" USER="$(id -un)" LOGNAME="$(id -un)" PATH="$home/.local/bin:/usr/local/bin:/usr/bin:/bin" \
  XDG_RUNTIME_DIR="/run/user/$(id -u)" LANG=C.UTF-8 LMICE_VIA=agent-gate "$lmice" "$first" "$@" </dev/null
`
}
