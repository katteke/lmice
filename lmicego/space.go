// lmice space: what fills a device's disk, and the rebuildable build output,
// tool caches and superseded releases on it; lmice clean removes the ones
// that have not been used for a while.
//
// Moved from Rust (ADR 0104) with the same text and the same JSON
// (linuxmice.space.v1, linuxmice.space.fleet.v1, linuxmice.clean.v1). Each
// machine is read by a probe on it:
//
//   - this device: the probe in Go, in this process (space_probe_linux.go);
//   - a Linux or macOS device or a server: one SSH call that runs
//     `lmice-go probe space -o json` there, and the shell probe
//     (space-probe.sh, the one lmice sent before) where lmice-go is missing,
//     older than the probe, or has no Go probe for that system yet (macOS
//     and WSL; spaceFacts says so);
//   - a Windows PC, over its own SSH or as lmice.exe on it: space-windows.ps1
//     in PowerShell, the drive and every file and folder in the profile
//     (lmice clean has nothing to remove there and says so);
//   - the Windows a WSL device runs on: the same script through WSL's
//     interop, in the device's own SSH call, shown as DEVICE/windows
//     (a PC whose Windows is reached through its WSL device).
//
// Only folders a build tool or a tool's cache recreates are listed, and a
// build folder only beside its project file (kind_of in space-common.sh):
// `target/` next to `Cargo.toml` (or tagged with `CACHEDIR.TAG`) and each
// incremental session in it, `node_modules/`, `.next` and `.turbo` next to
// `package.json`, Python virtualenvs (`pyvenv.cfg`), `.dart_tool` and
// Flutter's `build/` next to `pubspec.yaml`, all under ~/Documents. A
// project a running process works in counts as in use. clean removes with
// clean.sh on the device, which re-checks every folder right before it goes
// and never follows a link; a Rust target goes with `cargo clean`.
//
// An agent's own git worktree (a linked worktree in a repository's
// .claude/worktrees folder) piles up a whole build of its own, 2 to 15 GB
// for a Rust one (about twenty of them once filled a server's disk).
// The Go probe reports each one, with its last change, the size of its
// checkout and whether its work is in the repository's main branch: once it
// is finished (merged, or unchanged for 6 hours) its build output counts as
// unused whatever its age, and one changed in the last 30 minutes (an agent
// at work) is never touched. A checkout whose branch is merged into main,
// with nothing uncommitted or untracked, not locked and not at work, is
// removed too, as git worktree remove does (never --force). Its branch,
// like any merged local branch nothing has checked out and whose tip is a
// day old, then goes with git branch -d (kind branch, spacebranch.go); a
// branch not merged is only listed. --emergency leaves checkouts and
// branches alone: it clears rebuildable output only.
//
// clean --emergency is for a disk short of room (emergency.go): rebuildable
// output oldest first, whatever its age, until the larger of 20 GB and 15%
// of the disk is free.
//
// Old program copies in ~/.local/share/linuxmice/retired (kind retired) are
// listed too and go after 30 days there by their own rule (retired.go).
//
//	lmice space [-d D]... [--fleet] [--older-than DAYS] [-o json]
//	lmice clean [-d D] [--kind K]... [--older-than DAYS] [-y|-n] [-o json]
//	lmice clean --emergency [--auto] [-d D] [-y|-n] [-o json]
package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
)

//go:embed space-common.sh
var spaceCommonShell string

//go:embed space-probe.sh
var spaceProbeShell string

//go:embed clean.sh
var cleanShell string

// spaceSystemShell reads what fills a machine outside its build output
// (the Go module cache, superseded versions, disk images, Docker, the
// journal, agents' scratchpads); both probes run it.
//
//go:embed space-system.sh
var spaceSystemShell string

const (
	spaceSchema      = "linuxmice.space.v1"
	fleetSpaceSchema = "linuxmice.space.fleet.v1"
	cleanSchema      = "linuxmice.clean.v1"
	// defaultMinAgeDays: what has not been used for this long is
	// reclaimable, and what clean removes.
	defaultMinAgeDays = 14
	// spaceTimeout bounds one machine's answer, as lmice's did: walking a
	// full home folder can take minutes. The Go probe stops its walk
	// earlier, so it still answers with what it measured.
	spaceTimeout    = 10 * time.Minute
	spaceProbeLimit = 9 * time.Minute
	// fullPercent: from this share used (as df counts it) the report leads
	// with the disk, a little before health warns (90% on a disk without
	// room, or under 5 GB).
	fullPercent = 85
	// An agent worktree changed in the last activeSeconds is at work and
	// never touched; one unchanged for idleSeconds, or merged, is finished.
	activeSeconds = 30 * 60
	idleSeconds   = 6 * 3600
	// keptShown is how many ignored files that keep a checkout are named,
	// the rest counted ("and 3 more").
	keptShown = 5
)

const spaceOptions = `The disk the home folder is on (used, size, free), every file and folder
directly in the home folder biggest first, and what lies outside it (the
system, programs, container images). Then what clean can remove: the build
output under ~/Documents (Rust target/ and each incremental cache in it,
node_modules, .next and .turbo beside package.json, Python virtualenvs,
.dart_tool and Flutter build/ beside pubspec.yaml), the npm, pnpm, Go, uv
and pip caches, Playwright browser builds no install lists and superseded
Codex releases, each with its size and when it was last used; a project a
running process works in counts as in use. Also the old program copies in
~/.local/share/linuxmice/retired (kind retired, aged from when each was
moved there), which clean takes after 30 days. And the git worktrees of
each repository under ~/Documents, wherever they lie (an agent's in the
repository's .claude/worktrees folder, one made beside it or in a scratch
folder with git worktree add): their build output by state, the size of
their checkouts, how many clean removes (merged into main, nothing
uncommitted, not locked, not at work) and why the rest stay, with the
ignored files that keep one. And the local git branches of those
repositories: how many clean removes (merged into main, checked out
nowhere, a day old), and each branch not merged into main whose newest
commit is 14 days old or more, with its repository, age and the commits it
has that main lacks (listed, never removed). Outside the build output: the
Go module cache, superseded versions of a tool that keeps its versions side
by side (a folder named versions a link in ~/.local/bin points into),
Docker's images no container uses (each with its own size) and its build
cache no build uses, the systemd journal above its cap, and the scratchpads
agents keep per session in /tmp/NAME-UID/PROJECT/SESSION (a finished
session's is stale at any age; one a process holds, works in or names, or
changed in the last 30 minutes, is in use). Listed only, never cleaned by
themselves: the Docker volumes attached to no container (they can be data)
and the disk images in the home folder and libvirt's folder, 50 MB or more:
VM disks (qcow2, raw, vmdk, vdi) and installer images (iso, dmg), each with
its size, last access and whether a running program holds it; lmice space
data counts an installer image as a download, not data. Walking the home
folder takes up to a few minutes on a full disk.

Options:
  -d, --device D       a fleet device or server instead of this one (repeatable)
      --fleet          every fleet device and server
      --older-than N   count what was not used for N days as reclaimable (default 14)
  -o json              JSON: linuxmice.space.v1, or linuxmice.space.fleet.v1 for several machines

lmice space data [-d D]... [--fleet] [-o json] is a device's data that no
rebuild brings back (lmice fleet capture, fleet rebuild and apply put its
configuration back, not this): the home folder in places, each measured,
less what is rebuildable (every path lmice space lists, and the folders a
tool or lmice setup installs again: toolchains, package stores, game
libraries, cache folders), less each git repository whose every commit is
on a remote with nothing uncommitted, no stash and no ignored file that is
not build output, less lmice's retired copies, and less what a handover
names (handover.toml: its paths, and any place or Docker volume whose name
holds one of its markers; that data leaves the device only through its
handover). What is left counts as data whatever its name, with the
integrations' state folders and the Docker volumes (read as root with
sudo -n; a compose project's volume named with its project). The device's
compose projects (docker compose ls -a) are listed with their compose
files and volumes: lmice fleet capture declares them and a rebuild brings
them up. JSON: linuxmice.space.data.v1 (linuxmice.space.data.fleet.v1).

lmice space data save [-d D] [-y|-n] [-o json] backs that data up before a
wipe, into this machine's ~/Backups/device-data/DEVICE/: one tar.gz of the
home folder's places (the rebuildable and handover paths inside them left
out) and, where sudo -n works on the device, one of the state folders and
volumes, each streamed over the device's SSH into age, encrypted to the
backup key's recipient (vault.toml's backup_recipient), never written in
the clear, then checked as an age file and given a .sha256. Each archive
starts with its list of places (.lmice-places). Refused when this machine
has less room than the data. Nothing on the device changes. JSON:
linuxmice.space.data.save.v1.

lmice space data restore -d NEW --from D [--key-on H] [-y|-n] [-o json]
puts D's newest backup in this machine's ~/Backups/device-data/D on NEW:
each archive checked against its .sha256, opened with the backup key here
(or on H, the device that holds it; the key never moves) and streamed on
into tar on NEW over the fleet's SSH, never written in the clear anywhere
else. Each place goes back where it was; what is there is kept beside it
as PLACE.pre-restore-STAMP, nothing is overwritten or deleted. Docker
volumes are made again with their compose labels, their project's
containers stopped meanwhile and started again, and a compose project
with no containers on NEW is brought up from its compose file. The root
archive needs sudo -n on NEW. JSON: linuxmice.space.data.restore.v1.

lmice space data pull [--from HOST] [-y|-n] [-o json], on the machine
that holds the backup key, copies the backups save made on HOST (the
release host by default) into its own ~/Backups/device-data, each file
checked against its .sha256; the newest 2 of each device stay here, an
older copy goes only while HOST still holds it. lmice backups pull runs it
where the key is, and lmice backups lists the copies. JSON:
linuxmice.space.data.pull.v1.
`

const cleanOptions = `Every folder is re-checked on the device right before it goes: it must
still sit beside its project file and not be a symbolic link, no process may
work in it, no rustc may run for an incremental cache, and no Playwright
install may list a browser build. A Rust target goes with cargo clean
--manifest-path, pinned to that folder; caches are cleared by their own tool
(npm cache clean, go clean -cache, pnpm store prune, uv cache prune, pip
cache purge), looked for in the account's own tool folders too (~/.local/bin,
~/go/bin, ~/.cargo/bin, mise's shims), which an SSH shell does not have on
PATH; the folder of an npm, Go build, pnpm or uv cache whose tool is no longer
installed at all goes as a whole. Builds recreate what was removed. Asks
once; the change is in lmice changes.

A git worktree of a repository under ~/Documents, wherever it lies (an
agent's in the repository's .claude/worktrees folder, or one git worktree
list names elsewhere: beside the repository, in a scratch folder), that is
finished, its branch merged into main with nothing uncommitted or nothing in
it changed for 6 hours, has its build output removed at any age; one changed
in the last 30 minutes is left alone. The checkout itself goes too (kind
worktree) when its branch is merged into main, git status lists nothing
(untracked files count), git worktree list does not say locked, no process
works in it and nothing in it changed in the last 30 minutes: with git
worktree remove, never --force, re-checked on the device right before; git
-C REPO worktree add PATH BRANCH brings it back (the change log names each
one with that command). A worktree of a repository
outside ~/Documents is never removed, nor one moved aside into
~/.local/share/linuxmice/retired. Files git ignores in it go with it,
so only build output may be ignored there: target, node_modules, dist,
build, __pycache__ and the like, and what npx cap sync writes again in a
Capacitor project (the web copy and configuration in android/ and ios/,
the Cordova plugin projects). Anything else (a copied .env, a test run's
data/ or tmp/) keeps the checkout, and the files are named. One that stays
is listed with why. --emergency leaves checkouts alone.

Merged branches (kind branch): a local branch of a repository under
~/Documents (main checkout up to three folders deep) goes with git branch -d
when its changes are in the default branch (main, or master where there is
none): every commit of it, or, for a branch merged with git merge --squash,
what it changed since it left the default branch as one of that branch's
commits (git patch-id; git branch -D then, as -d refuses it), it is not that branch, neither the main checkout nor
any worktree has it checked out (a worktree's checkout that clean removes
in the same run goes first), and its newest commit is a day old or more.
Each is re-checked on the device right before: still at the same commit,
still merged, checked out nowhere. The change log names each with its
commit and the command that brings it back: git -C REPO branch NAME HASH.
A branch not merged into main is never removed; one whose newest commit is
14 days old or more is listed with its repository, age and the commits it
has that main lacks, to merge or delete by hand. A worktree record whose
folder is gone (git worktree list says prunable) still holds its branch:
clean (kind worktree or branch) runs git worktree prune in that repository
first, re-checked on the device (every such record's folder gone; a locked
one stays, as git leaves it), so the branch is judged in the same run.
--emergency leaves branches and worktree records alone.

Old program copies (kind retired): lmice remove, lmice projects tidy and
people move what they replace into ~/.local/share/linuxmice/retired instead
of deleting it. A folder directly in it is a program copy when it holds an
ELF executable: a regular file with an execute bit whose first four bytes
are 7F 45 4C 46 (a Linux program; a script with an execute bit does not
count, a link is never followed). It goes once it has been there 30 days,
whatever --older-than says, counted from its status-change time, which
moving it in sets and nothing can set back (its modification time is the
program's own, and not every name carries a date). Settings, notes and
other copies without a program stay at any age, and so does a handover's
copy (handover-NAME-STAMP: only lmice handover purge deletes it). Each is
re-checked on the device right before it goes: still directly in retired/,
neither it nor retired/ a link, unchanged for 30 days, still holding an ELF
executable, no process working in it. --emergency leaves them alone. A VM
disk image clean --vm-image moved there (vm-image-STAMP-NAME) goes the same
way after 30 days.

Outside the build output, each by its own tool and re-checked right
before: an unused Docker image (kind docker-image: no container, running or
stopped, uses it; docker image rm by its tags, never --force), Docker's
build cache no build uses (docker-cache: docker builder prune --all with
--older-than as its until filter), the Go module cache (go-mod: go clean
-modcache, pinned to that folder), the systemd journal above its cap
(journal: journalctl --vacuum-size, as root through sudo -n; the cap is the
SystemMaxUse journald.conf sets, else a 400th of the journal's disk between
128 MB and 1 GB; --emergency leaves it), an agent's scratchpad of a finished
session (scratchpad: /tmp/NAME-UID/PROJECT/SESSION, a session folder named
by a UUID in a folder of this account's, that no process holds, works in or
names on its command line and nothing in changed for 30 minutes; the
running session's stays), and a superseded version of a tool that keeps its
versions side by side (old-version: a folder named versions that a link in
~/.local/bin points into; the versions links point at and the newest other
stay, and one a process runs). Docker and the journal are taken as this
account, else as root through sudo -n.

What can be data goes only when named, one by one, and nothing else with
it: --docker-volume NAME removes a Docker volume attached to no container
(docker volume rm: its data is gone), --vm-image PATH moves a VM disk image
lmice space lists, and no running program holds, into
~/.local/share/linuxmice/retired on the same disk (clean removes it there
after 30 days), --delete with it removes it at once.

lmice clean journal-cap [SIZE] [--why TEXT] [-d D] [-y|-n] caps the journal
for good: /etc/systemd/journald.conf.d/60-lmice-journal-cap.conf sets
SystemMaxUse (SIZE as journald reads it, 512M or 1G; without it the
device's own default, a 400th of the journal's disk between 128 MB and
1 GB), journald is restarted and keeps the journal under it; the file it
replaces is kept as .bak-DATE, and the tweak journal-cap records it. As
root (sudo -n). JSON: linuxmice.clean.journal-cap.v1.

Options:
  -d, --device D       the fleet device or server to clean instead of this one (one)
      --kind K         only this kind (repeatable): cargo, cargo-inc (incremental build caches), node, python, dart, flutter, or a cache: codex, npm-cache, go-cache, pnpm-store, uv-cache, pip-cache, homebrew-cache (brew cleanup), brave-cache (only with Brave closed), browser-build (Playwright builds no install lists), browser-copy (a Mac browser's leftover app copy), go-mod (go clean -modcache), old-version (superseded versions kept side by side), docker-image (unused images), docker-cache (Docker's unused build cache), journal (the journal above its cap), scratchpad (finished agent sessions' scratchpads in /tmp), retired (old program copies, 30+ days in ~/.local/share/linuxmice/retired), settings-backup (a Windows PC: lmice's own settings files' .bak-DATE copies, 14+ days old, each file's newest kept), worktree (finished agent worktree checkouts), branch (merged local git branches, git branch -d)
      --older-than N   remove what was not used for N days (default 14; 0: everything rebuildable; old program copies keep their 30 days)
      --emergency      a disk short of room: clear rebuildable output oldest first, whatever its age, until the larger of 20 GB and 15% of the disk is free; what changed in the last 30 minutes stays, except Go's build cache, which goes first (go clean -cache is safe while Go builds run); the Go module cache goes last, only when the rest is not enough, and then offline tool releases need go mod download (no --kind or --older-than)
      --auto           with --emergency, as the disk check and Attention run it: only when the disk is critical (health's rule), and not when attention.toml says emergency_clean = false; after a run that freed nothing it waits an hour. Without -d (the disk check's own run) it then removes the old program copies too, once a day, as --kind retired -y would
      --docker-volume NAME  remove this Docker volume attached to no container (repeatable; nothing else then)
      --vm-image PATH  move this VM disk image into ~/.local/share/linuxmice/retired (repeatable; nothing else then)
      --delete         with --vm-image: remove the image at once instead
  -y                   remove without asking
  -n                   list what it would remove, biggest first, and remove nothing
  -o json              JSON: linuxmice.clean.v1

The disk check: lmice clean schedule on|off [-d D] [-y|-n] switches a timer
(lmice-clean.timer) that runs lmice clean --emergency --auto on the device
every 5 minutes, as the person, without the network; it does nothing while
the disk is fine, apart from removing the old program copies once a day
(each removal in lmice changes, with its size). lmice clean shows whether it
is on; lmice schedules lists it.
`

// reinstalledPlaces are home-relative folders a tool, an installer or lmice
// setup makes again: toolchains and their downloads, package stores, game
// libraries, editor extensions and the cache folders (XDG's and macOS's).
// They are not unused output, so clean never removes them; with the paths
// space lists, they are the one list of what is rebuildable, which lmice
// space data leaves out of a device's data (devicedata.go).
var reinstalledPlaces = []string{
	".cache", "Library/Caches", ".npm", ".bun", ".deno", ".nvm", ".pyenv",
	".rustup", ".cargo/registry", ".cargo/git", ".gradle", ".m2/repository",
	"go/pkg", "go/bin", ".pub-cache", ".dartServer", ".local/share/mise",
	".local/share/pnpm", ".local/share/uv", ".local/share/Steam", ".steam",
	".vscode/extensions", ".cursor/extensions", ".codex/packages",
}

// cleanKinds are the kinds space lists and clean takes.
var cleanKinds = []string{"cargo", "cargo-inc", "node", "python", "dart", "flutter", "codex", "npm-cache", "go-cache", "go-mod", "pnpm-store", "uv-cache", "pip-cache", "homebrew-cache", "brave-cache", "browser-build", "browser-copy", "old-version", "docker-image", "docker-cache", "journal", "scratchpad", "retired", "settings-backup", "worktree", "branch"}

// SpaceReport is one machine's space. The field order is the JSON's.
type SpaceReport struct {
	Schema string `json:"schema_version"`
	Device string `json:"device"`
	// Status: ok, full, offline, error or "not for Windows".
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	MinAgeDays uint64 `json:"min_age_days"`
	TotalKiB   uint64 `json:"total_kib"`
	// ReclaimableKiB was not used for at least MinAgeDays: what clean removes.
	ReclaimableKiB uint64       `json:"reclaimable_kib"`
	Entries        []SpaceEntry `json:"entries"`
	// Disk is the disk the home folder is on; measured by lmice space only.
	Disk *DiskUse `json:"disk"`
	// Home is every file and folder directly in the home folder, biggest
	// first (with Disk; empty otherwise).
	Home []HomeItem `json:"home"`
	// Worktrees are the agent worktrees, each with its checkout's size and
	// whether clean takes the checkout (the Go probe's; the shell probe does
	// not look for them).
	Worktrees []AgentWorktree `json:"worktrees,omitempty"`
	// Branches are the local branches of the repositories under
	// ~/Documents other than their default branch, each judged
	// (spacebranch.go; the Go probe's only).
	Branches []GitBranch `json:"branches,omitempty"`
	// StaleWorktrees are the worktree records whose folder is gone, which
	// git worktree prune removes (the Go probe's only).
	StaleWorktrees []StaleWorktree `json:"stale_worktrees,omitempty"`
	// DockerDisk is Docker Desktop's disk file (its images, containers and
	// volumes): data, shown and never cleaned.
	DockerDisk *HomeItem `json:"docker_disk,omitempty"`
	// DockerVolumes are the Docker volumes attached to no container
	// (space-system.sh): they can be data, so they are listed and clean
	// takes one only when named (--docker-volume NAME).
	DockerVolumes []DockerVolume `json:"docker_volumes,omitempty"`
	// DiskImages are the VM disks and installer images found: listed,
	// never cleaned (clean --vm-image PATH moves one aside); lmice space
	// data counts an installer image as rebuildable.
	DiskImages []DiskImage `json:"disk_images,omitempty"`
	// A Windows PC's own view:
	// every fixed drive, the places that grow by themselves, the games by
	// store and the biggest programs as their installers recorded them;
	// each biggest first.
	Drives   []DriveUse   `json:"drives,omitempty"`
	Places   []SpacePlace `json:"places,omitempty"`
	Games    []SpaceGame  `json:"games,omitempty"`
	Programs []HomeItem   `json:"programs,omitempty"`
	// Whole is the whole drive the profile is on, as this PC's lmice.exe
	// reads it (spacewin.go).
	Whole *WindowsSpace `json:"whole_drive,omitempty"`
	// windows is the Windows a WSL device runs on, read through WSL's
	// interop in the same call (lmice space shows it as DEVICE/windows).
	windows *SpaceReport
}

// DriveUse is one drive of a Windows PC (its letter, without the colon).
type DriveUse struct {
	Drive string `json:"drive"`
	DiskUse
}

// SpacePlace is a place that grows by itself: temp, update-cache,
// windows-old, system-file (hibernation, page file), shader-cache,
// virtual-disk (WSL's or Docker's), recycle-bin.
type SpacePlace struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
	KiB  uint64 `json:"kib"`
}

// SpaceGame is an installed game, with its store's own size where the store
// records one (Steam, Epic) and measured otherwise.
type SpaceGame struct {
	Store string `json:"store"`
	Name  string `json:"name"`
	Path  string `json:"path"`
	KiB   uint64 `json:"kib"`
}

// placeHints say what a place is and how it shrinks, for the text.
var placeHints = map[string]string{
	"temp":         "temporary files; Windows' Storage Sense or Disk Cleanup empties them",
	"update-cache": "Windows Update's downloads; Disk Cleanup, Windows Update Cleanup",
	"windows-old":  "the Windows before the last upgrade; Disk Cleanup, Previous Windows installation(s)",
	"system-file":  "hibernation or the page file; powercfg /h off removes hibernation's",
	"shader-cache": "the graphics driver's shader cache; rebuilt as games run",
	"virtual-disk": "a WSL or Docker disk, which only grows; it shrinks after wsl --shutdown and compacting it",
	"recycle-bin":  "the recycle bin",
}

// dockerDisks are where Docker Desktop keeps its disk, home-relative: on
// macOS and on Linux.
var dockerDisks = []string{"Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw", ".docker/desktop/vms/0/data/Docker.raw"}

// AgentWorktree is a linked git worktree of a repository under ~/Documents:
// an agent's own in REPO/.claude/worktrees, or one made anywhere else with
// git worktree add (beside the repository, in a scratch folder).
type AgentWorktree struct {
	// Path is home-relative, or absolute outside the home folder.
	Path string `json:"path"`
	// Repo is its repository's main checkout, written as Path is ("" from
	// a probe older than this field: the folder that holds
	// .claude/worktrees).
	Repo string `json:"repo,omitempty"`
	// LastChange is the newest change in it (its files, the build output in
	// it, its git index and HEAD), or the moment it was read when a process
	// works in it.
	LastChange uint64 `json:"last_change_unix_seconds"`
	// Merged: its HEAD is in the repository's main (or master) branch and
	// nothing in it is uncommitted.
	Merged bool `json:"merged"`
	// State: active (changed in the last 30 minutes: never touched),
	// finished (merged, or unchanged for 6 hours: its build output goes at
	// any age) or working.
	State string `json:"state"`
	// CheckoutKiB is its size without the build output space lists.
	CheckoutKiB uint64 `json:"checkout_kib"`
	// Branch is the branch checked out ("" for none).
	Branch string `json:"branch,omitempty"`
	// Changes: git status lists a change or an untracked file (or could
	// not be read).
	Changes bool `json:"changes,omitempty"`
	// Ignored: git ignores a file in it that is no build output (a copied
	// .env, say); git worktree remove would take it, so the checkout stays.
	Ignored bool `json:"ignored,omitempty"`
	// KeptFiles are those ignored files as git status names them (the
	// first few, then how many more), so the reason it stays can be checked.
	KeptFiles []string `json:"kept_files,omitempty"`
	// Locked: git worktree list says it is locked.
	Locked bool `json:"locked,omitempty"`
	// Unlisted: git worktree list does not name it as a linked worktree.
	Unlisted bool `json:"unlisted,omitempty"`
	// Removable: clean takes the checkout itself (git worktree remove, the
	// branch then judged as any other); Keep says why it stays when it does not.
	Removable bool   `json:"removable"`
	Keep      string `json:"keep,omitempty"`
	// known: its repository is a checkout the fleet file lists for this
	// Windows PC (cleanwinworktrees.go), which stands in for the
	// ~/Documents rule; recent: changed in the last windowsWorktreeIdle
	// there. abs and mainAbs are its folder and its main checkout's.
	known, recent bool
	abs, mainAbs  string
	// Why a Windows PC's clean keeps it, read there (cleanwinworktrees.go):
	// link, a link or junction in it; unreadable, a folder in it it could
	// not read; hidden, a file git status does not show (assume-unchanged
	// or skip-worktree); lost, commits in its HEAD's reflog no branch
	// reaches and main lacks; leftover, an earlier clean's git worktree
	// remove that failed halfway.
	link, unreadable, hidden, lost, leftover string
}

// agentWorktrees is where an agent keeps its own git worktree in a
// repository: Claude Code's subagents and sessions put theirs in
// REPO/.claude/worktrees/NAME.
const agentWorktrees = "/.claude/worktrees/"

// worktreeRoot is the agent worktree a path lies in, or "".
func worktreeRoot(path string) string {
	i := strings.Index(path, agentWorktrees)
	if i < 0 {
		return ""
	}
	name, _, _ := strings.Cut(path[i+len(agentWorktrees):], "/")
	if name == "" || strings.HasPrefix(name, ".") {
		return ""
	}
	return path[:i+len(agentWorktrees)] + name
}

// worktreeKeep is why a worktree's checkout stays, or "" when clean may
// remove it: its repository under ~/Documents, merged into main, nothing
// uncommitted or untracked, not locked, on a branch, not changed in the
// last 30 minutes.
func worktreeKeep(w AgentWorktree) string {
	switch {
	case w.leftover != "":
		return "half removed by an earlier clean (" + w.leftover + "): look at what is left and remove the folder by hand"
	case w.State == "active":
		return "changed in the last 30 minutes, an agent at work"
	case w.recent:
		return "changed in the last 24 hours: an agent's session may still be open"
	case w.Unlisted:
		return "git worktree list does not name it"
	case !w.known && !strings.HasPrefix(worktreeMain(w), "Documents/"):
		return "its repository is not under ~/Documents"
	case strings.HasPrefix(w.Path, retiredRel+"/"):
		// Moved aside there to be kept (lmice projects tidy, a person).
		return "moved aside into ~/" + retiredRel + ", where it is kept"
	case w.Changes:
		return "uncommitted or untracked files"
	case w.hidden != "":
		return "a file git status does not show (assume-unchanged or skip-worktree): " + w.hidden
	case w.Ignored:
		return "files git ignores that are no build output"
	case w.link != "":
		return "holds a link or junction, which git worktree remove does not remove cleanly: " + w.link
	case w.unreadable != "":
		return "a folder in it could not be read: " + w.unreadable
	case !w.Merged:
		return "commits not in main"
	case w.lost != "":
		return w.lost
	case w.Locked:
		return "locked (git worktree unlock)"
	case w.Branch == "":
		return "no branch checked out"
	}
	return ""
}

// cleanBranch: a branch name clean passes to the device, one git accepts
// and that needs no quoting (letters, digits and . _ / - + @).
func cleanBranch(name string) bool {
	return name != "" && !strings.HasPrefix(name, "-") && !strings.Contains(name, "..") && onlyBytes(name, func(c byte) bool {
		return isAlnum(c) || strings.IndexByte("._/-+@", c) >= 0
	})
}

// worktreeMain is the main checkout of the repository a worktree belongs
// to: what the probe read from git worktree list or, for an agent worktree
// read by an older probe, the folder that holds .claude/worktrees.
func worktreeMain(w AgentWorktree) string {
	if w.Repo != "" {
		return w.Repo
	}
	if i := strings.Index(w.Path, agentWorktrees); i >= 0 {
		return w.Path[:i]
	}
	return ""
}

// shownPath is a path as space reads it, for a person: ~/REL in the home
// folder, an absolute one as it is.
func shownPath(path string) string {
	if strings.HasPrefix(path, "/") || len(path) > 2 && path[1] == ':' {
		return path
	}
	return "~/" + path
}

// restoreCommand brings a removed worktree back on its branch: git -C
// ~/REPO worktree add, the worktree's path relative to the repository when
// it lies in it.
func restoreCommand(w AgentWorktree) string {
	repo := worktreeMain(w)
	where, inside := strings.CutPrefix(w.Path, repo+"/")
	if !inside {
		where = shownPath(w.Path)
	}
	return fmt.Sprintf("git -C %s worktree add %s %s", shownPath(repo), where, w.Branch)
}

// SpaceEntry is one folder clean can remove.
type SpaceEntry struct {
	// Path is home-relative; a Mac's browser copy is absolute.
	Path string `json:"path"`
	// Kind: build output cargo, cargo-inc, node, python, dart or flutter;
	// caches codex (superseded releases), npm-cache, go-cache, pnpm-store,
	// uv-cache (uv cache prune), pip-cache (pip cache purge),
	// homebrew-cache (brew cleanup), brave-cache (removed only while no
	// Brave runs; upkeep leaves both), browser-build
	// (a Playwright browser build no installed Playwright lists); macOS
	// browser-copy (a Chromium browser's leftover app copy); retired (an old
	// program copy in ~/.local/share/linuxmice/retired, its last use when
	// it was moved there).
	Kind     string `json:"kind"`
	KiB      uint64 `json:"kib"`
	LastUsed uint64 `json:"last_used_unix_seconds"`
	AgeDays  uint64 `json:"age_days"`
	// Stale: unused for MinAgeDays, or in a finished agent worktree.
	Stale bool `json:"stale"`
	// Changed is the newest change anywhere in it, read while it is
	// measured (the Go probe; 0 from the shell probe), for what changed in
	// the last 30 minutes.
	Changed uint64 `json:"changed_unix_seconds,omitempty"`
	// Why clean plans it, when that is not its age.
	Why string `json:"why,omitempty"`
}

type DiskUse struct {
	UsedKiB uint64 `json:"used_kib"`
	SizeKiB uint64 `json:"size_kib"`
	FreeKiB uint64 `json:"free_kib"`
}

type HomeItem struct {
	Path string `json:"path"`
	KiB  uint64 `json:"kib"`
}

type FleetSpaceReport struct {
	Schema  string        `json:"schema_version"`
	Devices []SpaceReport `json:"devices"`
}

// CleanReport is what clean planned and, once approved, did.
type CleanReport struct {
	Schema     string       `json:"schema_version"`
	Device     string       `json:"device"`
	Executed   bool         `json:"executed"`
	MinAgeDays uint64       `json:"min_age_days"`
	Planned    []SpaceEntry `json:"planned"`
	Removed    []string     `json:"removed"`
	Skipped    []string     `json:"skipped"`
	Failed     []string     `json:"failed"`
	// FailedWhy is why each failed one could not be cleared, where the
	// device said (a cache's tool that cannot run there).
	FailedWhy map[string]string `json:"failed_why,omitempty"`
	FreedKiB  uint64            `json:"freed_kib"`
	// Moved are the VM disk images clean --vm-image moved into retired/,
	// each "PATH -> WHERE" (clean takes them there 30 days later).
	Moved []string `json:"moved,omitempty"`
	// DeleteImages: clean --vm-image --delete removes the images instead.
	DeleteImages bool `json:"delete_images,omitempty"`
	// Schedule is the 5-minute disk check on the device (the clean job):
	// on or off, left out when it was not read (--auto) or could not be.
	Schedule string `json:"schedule,omitempty"`
	// Worktrees are the agent worktrees and how each was judged.
	Worktrees []AgentWorktree `json:"worktrees,omitempty"`
	// Checkouts are the agent worktree checkouts clean removes (git
	// worktree remove), each with the build output in it;
	// RemovedCheckouts are the ones that went.
	Checkouts        []CheckoutPlan `json:"checkouts,omitempty"`
	RemovedCheckouts []string       `json:"removed_checkouts,omitempty"`
	// StaleWorktrees are the worktree records whose folder is gone, pruned
	// (git worktree prune) before the branches; PrunedWorktrees the ones
	// that went.
	StaleWorktrees  []StaleWorktree `json:"stale_worktrees,omitempty"`
	PrunedWorktrees []StaleWorktree `json:"pruned_worktrees,omitempty"`
	// Branches are the merged branches clean removes (git branch -d),
	// after their worktree's checkout; RemovedBranches the ones that went.
	Branches        []BranchPlan `json:"branches,omitempty"`
	RemovedBranches []BranchPlan `json:"removed_branches,omitempty"`
	// LeftoverBranches are the branches not merged into main whose tip is
	// 14 days old or more: listed, never removed.
	LeftoverBranches []GitBranch `json:"leftover_branches,omitempty"`
	// Emergency is what --emergency measured and did.
	Emergency *Emergency `json:"emergency,omitempty"`
	// removedKiB is what each folder in Removed freed, for the change log.
	removedKiB []uint64
	// checkoutIdle is how long a checkout must be unchanged before it goes
	// ("" for 30 minutes; a Windows PC's own clean waits 24 hours).
	checkoutIdle string
}

// CheckoutPlan is an agent worktree checkout clean removes.
type CheckoutPlan struct {
	// Path is home-relative.
	Path   string `json:"path"`
	Branch string `json:"branch"`
	// KiB is the checkout and the build output in it.
	KiB uint64 `json:"kib"`
	// Restore is the command that brings it back.
	Restore string `json:"restore"`
}

// spaceArgs reads space's and clean's own options: --older-than DAYS and,
// for clean, --kind K (repeatable).
func spaceArgs(rest []string, clean bool) (uint64, []string, error) {
	name := "space"
	if clean {
		name = "clean"
	}
	minAge, aged := uint64(defaultMinAgeDays), false
	var kinds []string
	for i := 0; i < len(rest); i++ {
		flag, value, inline := strings.Cut(rest[i], "=")
		if flag != "--older-than" && (flag != "--kind" || !clean) {
			return 0, nil, cli.UsageError(fmt.Sprintf("lmice %s: unexpected %q (lmice %s --help)", name, rest[i], name))
		}
		if !inline {
			if i+1 >= len(rest) {
				return 0, nil, cli.UsageError(flag + " needs a value")
			}
			i++
			value = rest[i]
		}
		if flag == "--kind" {
			if !slices.Contains(cleanKinds, value) {
				return 0, nil, cli.UsageError(fmt.Sprintf("%q is not a kind clean knows: %s", value, strings.Join(cleanKinds, ", ")))
			}
			kinds = append(kinds, value)
			continue
		}
		days, ok := parseUint(value)
		if !ok || aged {
			return 0, nil, cli.UsageError(fmt.Sprintf("--older-than takes one whole number of days, not %q", value))
		}
		minAge, aged = days, true
	}
	return minAge, kinds, nil
}

// cmdSpace is `lmice space` in the command table (main.go): its help and how it runs.
var cmdSpace = Command{
	Name:       "space",
	About:      "What fills a device's disk: how full it is, every file and folder in the home folder biggest first, what lies outside it, and the rebuildable build output, tool caches and old releases lmice clean can remove, and the agent worktrees with their checkouts' size and which ones clean takes, and the git branches clean removes (merged) or lists (not merged for 14+ days), Docker's unused images, build cache and unattached volumes, the journal above its cap, agents' scratchpads, superseded versions and the disk images (VM disks, installer images) (this device; -d D for another, --fleet for every device and server); on a Windows PC the whole drive (Details); `check --need GB` exits 4 when the disk has less free than GB, for an agent before heavy work; `data` is a device's data no rebuild brings back (what is left once the rebuildable, the repositories whose every commit is on a remote and what a handover names are taken out) and `data save` backs it up before a wipe into this machine's ~/Backups/device-data, encrypted to the backup key; `data restore -d NEW --from D` puts the newest backup back on a machine, opened where the backup key is and what is there kept as .pre-restore-DATE; `data pull` copies the backups onto the machine that holds the key",
	Details:    "On a Windows PC (lmice.exe) the whole drive the profile is on: every file and folder directly on it by what it takes on disk, Windows' own parts with their official cleanup (the hibernation and page files, WinSxS with DISM's read-only analysis, Windows Update's downloads, Windows.old), WSL's disks with their size on disk, whether each is sparse and the fix (a stopped distribution is never started), agent worktrees merged or not with their size and age, Go's caches (every packaged app's copy too) and test folders, and the recycle bin; inside a packaged app its copy of AppData is read where it lies and counted once. `trend` is Attention's reader there: it keeps the free space of each run and raises a critical item at once for a fall of more than 10 GB in an hour or running out within 24 hours, naming what grew most.",
	Example:    "lmice space --device D; lmice space --fleet; lmice space --device D -o json; lmice space data -d D; lmice space data save -d D -n; lmice space data save -d D -y; lmice space data restore -d new --from old -n; lmice space data restore -d new --from old --key-on mac1 -y; lmice space data pull -y; lmice space check --need 40",
	Changes:    true,
	Data:       dataShows,
	words:      true,
	options:    spaceOptions,
	run:        runSpace,
	Systems:    []string{"windows", "mac"},
	Controller: true,
}

func runSpace(opts cli.Options, out io.Writer) error {
	if len(opts.Rest) > 0 && opts.Rest[0] == "data" {
		return runSpaceData(opts, out)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "check" {
		return runSpaceCheck(opts, out, opts.Rest[1:])
	}
	if len(opts.Rest) == 1 && opts.Rest[0] == "trend" {
		return runSpaceTrend(opts, out)
	}
	if len(opts.Rest) == 1 && opts.Rest[0] == "worktrees" {
		return runSpaceWorktrees(opts, out)
	}
	minAge, _, err := spaceArgs(opts.Rest, false)
	if err != nil {
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	read := make([]SpaceReport, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			read[i] = readSpace(m, this, true, minAge)
		}()
	}
	wg.Wait()
	// A WSL device's Windows follows it as DEVICE/windows.
	var reports []SpaceReport
	for _, r := range read {
		reports = append(reports, r)
		if r.windows != nil {
			reports = append(reports, *r.windows)
		}
	}
	if opts.Fleet || len(reports) > 1 {
		fleet := FleetSpaceReport{Schema: fleetSpaceSchema, Devices: reports}
		if opts.JSON {
			return cli.WriteJSON(out, fleet)
		}
		_, err = fmt.Fprintln(out, textFleetSpace(fleet))
		return err
	}
	if opts.JSON {
		return cli.WriteJSON(out, reports[0])
	}
	_, err = fmt.Fprintln(out, textSpace(reports[0]))
	return err
}

func emptySpace(device, status, detail string, minAge uint64) SpaceReport {
	return SpaceReport{Schema: spaceSchema, Device: device, Status: status, Detail: detail, MinAgeDays: minAge, Entries: []SpaceEntry{}, Home: []HomeItem{}}
}

// readSpace is one machine's report: its probe's answer, judged here, so a
// fleet halfway through a roll is judged by one set of rules. disk also
// measures the disk and the home folder (lmice space; clean leaves it out).
func readSpace(m Machine, this string, disk bool, minAge uint64) SpaceReport {
	if platform.NativeWindows && disk && strings.EqualFold(m.ID, this) {
		// Overlap the PowerShell/profile probe with the whole-drive walk and
		// rebuildable cache scan so Windows space does not pay both sequentially.
		var (
			answer, status, detail string
			extra                  *windowsBuildOutputData
			wg                     sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			answer, status, detail = spaceAnswer(m, this, disk)
		}()
		go func() {
			defer wg.Done()
			extra = collectWindowsBuildOutput(m.ID)
		}()
		wg.Wait()
		if status != "" {
			return emptySpace(m.ID, status, detail, minAge)
		}
		r := spaceOf(m.ID, answer, minAge, uint64(time.Now().Unix()))
		return applyWindowsBuildOutput(r, minAge, extra)
	}
	answer, status, detail := spaceAnswer(m, this, disk)
	if status != "" {
		return emptySpace(m.ID, status, detail, minAge)
	}
	return spaceOf(m.ID, answer, minAge, uint64(time.Now().Unix()))
}

// spaceOf judges a machine's answer, and on a WSL device the part its
// Windows printed after the mark.
func spaceOf(device, answer string, minAge, now uint64) SpaceReport {
	answer, windows, wsl := strings.Cut(answer, spaceWindowsMark+"\n")
	r := linuxSpace(device, answer, minAge, now)
	if wsl {
		w := parseSpace(device+"/windows", windows, minAge, now)
		if w.Disk == nil {
			w.Status, w.Detail = "error", "Windows did not answer (WSL interop off, no Windows session running WSL, or the reader stopped at its time limit)"
		}
		r.windows = &w
	}
	return r
}

// linuxSpace judges a Linux or macOS probe's answer: the shell probe's
// lines, or the Go probe's JSON.
func linuxSpace(device, answer string, minAge, now uint64) SpaceReport {
	if !strings.HasPrefix(strings.TrimSpace(answer), "{") {
		return parseSpace(device, answer, minAge, now)
	}
	var r SpaceReport
	if err := json.Unmarshal([]byte(answer), &r); err != nil {
		return emptySpace(device, "error", fmt.Sprintf("the probe's answer could not be read: %v", err), minAge)
	}
	judged := judgeSpace(device, r.Entries, r.Disk, r.Home, r.Worktrees, minAge, now)
	judged.StaleWorktrees = r.StaleWorktrees
	judged.Branches = judgeBranches(r.Branches, judged.Worktrees, r.StaleWorktrees, now)
	judged.DockerDisk, judged.DockerVolumes, judged.DiskImages = r.DockerDisk, r.DockerVolumes, r.DiskImages
	return judged
}

// spaceWindowsMark is the line after which a WSL device's probe prints its
// Windows' answer.
const spaceWindowsMark = "@@lmice-space-windows"

// wslSpaceSeconds is what the Windows part of a WSL device gets: its
// profile and every Riot and Xbox game folder are measured file by file.
const wslSpaceSeconds = 300

// spaceWSLWindows is the part of a device's space probe that reads the
// Windows a WSL device runs on (nothing elsewhere). A test whose device is
// a stand-in on this machine sets it, so a suite run in WSL walks no real
// Windows profile.
var spaceWSLWindows = func() string { return wslPowerShell(spaceWindowsMark, spaceWindowsProbe, wslSpaceSeconds) }

// spaceAnswer runs the probe that fits the machine: here in Go, elsewhere
// over SSH. It returns the probe's answer, or a status and why.
func spaceAnswer(m Machine, this string, disk bool) (answer, status, detail string) {
	switch {
	case m.Refused != "":
		return "", "refused", m.Refused
	case m.Kind == "server":
		return serverAnswer(m, runOn(m, this, []string{"sh", "-s"}, shellBlock(spaceRemoteScript(disk)), spaceTimeout))
	case m.Windows && disk:
		answer, err := wholeAnswer(m, this, "", spaceWindowsReader(), spaceTimeout)
		switch {
		case err != nil && strings.EqualFold(m.ID, this):
			return "", "error", err.Error()
		case err != nil:
			return "", "offline", err.Error()
		}
		return answer, "", ""
	case m.Windows:
		return "", "not for Windows", notForWindows(m.ID)
	case m.ID == this:
		return localSpaceAnswer(m, this, disk)
	case m.leftAlone() != "":
		return "", "offline", m.leftAlone()
	}
	script := spaceRemoteScript(disk)
	if disk {
		// On a WSL device, the Windows it runs on too (prints nothing
		// elsewhere).
		script += spaceWSLWindows()
	}
	return spaceDeviceAnswer(runOn(m, this, []string{"sh", "-s"}, shellBlock(script), spaceTimeout))
}

// spaceWindowsProbe is space's reader for a Windows PC.
//
//go:embed space-windows.ps1
var spaceWindowsProbe string

// spaceWindowsHomeLoop is the script's walk of the profile, the slow part
// (one PowerShell call per folder): the PC's own lmice.exe walks it in Go
// instead (probe space-home), and the script runs without it.
const spaceWindowsHomeLoop = `foreach ($e in @(Get-ChildItem -LiteralPath $HOME -Force)) {
  if ($e.Attributes -band 1024) { continue }
  "home=$([int64]((SizeOf $e) / 1KB))|$($e.Name)"
}
`

// spaceWindowsReader is space's read of a Windows PC: its lmice.exe's walk
// of the profile, then the script's other parts; the whole script when
// lmice.exe does not answer (exefirst.go).
func spaceWindowsReader() string {
	return lmiceFirstScript("space-home", spaceWindowsProbe, strings.Replace(spaceWindowsProbe, spaceWindowsHomeLoop, "", 1))
}

// notForWindows is what lmice's fleet exec says on a Windows PC for a
// command that needs Linux.
func notForWindows(device string) string {
	return device + " is a Windows device (PowerShell over SSH, no Linux side): this lmice command needs Linux. On it work: fleet status, exec, send, fetch and join; windows (run, space, ssh); health; hardware; services (logs, restart); ports; inventory; tweaks; intrusion; space; ssh; browsers; schedules"
}

// localSpaceAnswer reads this device with the Go probe, or with the shell
// probe where there is none for this system yet.
func localSpaceAnswer(m Machine, this string, disk bool) (string, string, string) {
	facts, err := spaceFacts(disk, spaceProbeLimit)
	if err == nil {
		return strings.Join(facts, "\n") + "\n", "", ""
	}
	if !errors.As(err, new(noGoProbe)) {
		return "", "error", err.Error()
	}
	r := runOn(m, this, []string{"sh", "-s"}, shellBlock(spaceShellScript(disk)), spaceTimeout)
	if !r.Started {
		return "", "error", r.Err.Error()
	}
	return r.Stdout, "", ""
}

// spaceDeviceAnswer judges a fleet device's run as lmice's fleet exec did
// for space: 255 is SSH failing to reach it; any other end is read, a run
// cut short by its time limit too.
func spaceDeviceAnswer(r ran) (string, string, string) {
	if !r.Started {
		return "", "offline", r.Err.Error()
	}
	if r.Code == 255 {
		return "", "offline", strings.TrimSpace(r.Stderr)
	}
	return r.Stdout, "", ""
}

// spaceShellScript is the shell probe; disk adds the disk and the home
// folder.
func spaceShellScript(disk bool) string {
	whole := ""
	if disk {
		whole = "1"
	}
	return "export LC_ALL=C\nwhole_disk=" + whole + "\n" + spaceCommonShell + "( " + spaceSystemShell + ") &\n" + spaceProbeShell
}

// spaceRemoteScript runs the machine's own lmice-go probe and falls back to
// the shell probe where there is no lmice-go, or one older than the probe
// (a roll reaches devices one by one), or no Go probe for its system.
func spaceRemoteScript(disk bool) string {
	flag := ""
	if disk {
		flag = " --disk"
	}
	return goProbeScript("space"+flag+" -o json", spaceShellScript(disk))
}

// parseSpace reads the facts a probe printed: entry=KIND|KIB|USED|PATH,
// disk=USED|SIZE|FREE and home=KIB|NAME, and from the Go probe
// changed=UNIX|PATH (an entry's newest change),
// worktree=LASTCHANGE|MERGED|CHECKOUTKIB|FLAGS|BRANCH|PATH|REPO (a git
// worktree), worktree_kept=PATH|FILE (an ignored file that keeps it) and
// branch=TIPTIME|MERGED|AHEAD|FLAGS|HASH|NAME|REPO (a local git branch)
// and worktree_stale=PATH|BRANCH|REPO (a worktree record whose folder is
// gone), one a line; other
// lines and entries that do not read are skipped.
func parseSpace(device, output string, minAge, now uint64) SpaceReport {
	entries, home := []SpaceEntry{}, []HomeItem{}
	var worktrees []AgentWorktree
	var branches []GitBranch
	var stale []StaleWorktree
	kept := map[string][]string{}
	changed := map[string]uint64{}
	var disk *DiskUse
	var docker *HomeItem
	var drives []DriveUse
	var places []SpacePlace
	var games []SpaceGame
	var programs []HomeItem
	diskSeen := false
	var system systemReading
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if system.read(line) {
			continue
		}
		if value, ok := strings.CutPrefix(line, "changed="); ok {
			at, path, found := strings.Cut(value, "|")
			if n, okN := parseUint(at); found && okN {
				changed[path] = n
			}
		} else if value, ok := strings.CutPrefix(line, "worktree="); ok {
			// A probe older than REPO prints six fields; no field holds a |.
			f := append(strings.Split(value, "|"), "")
			if len(f) != 7 && len(f) != 8 {
				continue
			}
			last, okL := parseUint(f[0])
			kib, okK := parseUint(f[2])
			if okL && okK && (f[1] == "0" || f[1] == "1") && f[5] != "" {
				worktrees = append(worktrees, AgentWorktree{Path: f[5], Repo: f[6], LastChange: last, Merged: f[1] == "1", CheckoutKiB: kib,
					Changes: strings.Contains(f[3], "c"), Ignored: strings.Contains(f[3], "i"), Locked: strings.Contains(f[3], "l"), Unlisted: strings.Contains(f[3], "u"), Branch: f[4]})
			}
		} else if value, ok := strings.CutPrefix(line, "branch="); ok {
			if b, okB := parseBranch(value); okB {
				branches = append(branches, b)
			}
		} else if value, ok := strings.CutPrefix(line, "worktree_stale="); ok {
			if s, okS := parseStale(value); okS {
				stale = append(stale, s)
			}
		} else if value, ok := strings.CutPrefix(line, "worktree_kept="); ok {
			if path, file, found := strings.Cut(value, "|"); found && file != "" {
				kept[path] = append(kept[path], file)
			}
		} else if value, ok := strings.CutPrefix(line, "entry="); ok {
			f := strings.SplitN(value, "|", 4)
			if len(f) < 4 {
				continue
			}
			kib, okK := parseUint(f[1])
			used, okU := parseUint(f[2])
			if okK && okU {
				entries = append(entries, SpaceEntry{Path: f[3], Kind: f[0], KiB: kib, LastUsed: used})
			}
		} else if value, ok := strings.CutPrefix(line, "disk="); ok && !diskSeen {
			// The first disk line counts, read or not.
			diskSeen = true
			f := append(strings.Split(value, "|"), "", "", "")
			used, ok1 := parseUint(f[0])
			size, ok2 := parseUint(f[1])
			free, ok3 := parseUint(f[2])
			if ok1 && ok2 && ok3 {
				disk = &DiskUse{UsedKiB: used, SizeKiB: size, FreeKiB: free}
			}
		} else if value, ok := strings.CutPrefix(line, "home="); ok {
			kib, path, found := strings.Cut(value, "|")
			if n, okK := parseUint(kib); found && okK {
				home = append(home, HomeItem{Path: path, KiB: n})
			}
		} else if value, ok := strings.CutPrefix(line, "drive="); ok {
			f := append(strings.Split(value, "|"), "", "", "")
			used, ok1 := parseUint(f[1])
			size, ok2 := parseUint(f[2])
			free, ok3 := parseUint(f[3])
			if ok1 && ok2 && ok3 && f[0] != "" {
				drives = append(drives, DriveUse{Drive: f[0], DiskUse: DiskUse{UsedKiB: used, SizeKiB: size, FreeKiB: free}})
			}
		} else if value, ok := strings.CutPrefix(line, "place="); ok {
			f := strings.SplitN(value, "|", 3)
			if n, okK := parseUint(f[0]); okK && len(f) == 3 && n > 0 {
				places = append(places, SpacePlace{Kind: f[1], Path: f[2], KiB: n})
			}
		} else if value, ok := strings.CutPrefix(line, "game="); ok {
			f := strings.SplitN(value, "|", 4)
			if n, okK := parseUint(f[0]); okK && len(f) == 4 && f[2] != "" {
				games = append(games, SpaceGame{Store: f[1], Name: f[2], Path: f[3], KiB: n})
			}
		} else if value, ok := strings.CutPrefix(line, "program="); ok {
			kib, name, found := strings.Cut(value, "|")
			if n, okK := parseUint(kib); found && okK && name != "" {
				programs = append(programs, HomeItem{Path: name, KiB: n})
			}
		} else if value, ok := strings.CutPrefix(line, "docker_disk="); ok && docker == nil {
			kib, path, found := strings.Cut(value, "|")
			if n, okK := parseUint(kib); found && okK {
				docker = &HomeItem{Path: path, KiB: n}
			}
		}
	}
	entries = append(entries, system.entries()...)
	for i := range entries {
		if why := systemWhy[entries[i].Kind]; why != "" && entries[i].Why == "" {
			entries[i].Why = why
		}
	}
	for i := range entries {
		entries[i].Changed = changed[entries[i].Path]
		// A browser's cache: a change deep inside is a use, as a running
		// browser writes two folders down while the top stays weeks old (a
		// Brave open for days read as "unused 24 days"). Build output keeps
		// its top-level age, the same from the shell probe, which reads no
		// deep change; clean.sh skips a Brave cache while Brave runs either way.
		if entries[i].Kind == "brave-cache" && entries[i].Changed > entries[i].LastUsed {
			entries[i].LastUsed = entries[i].Changed
		}
	}
	for i := range worktrees {
		worktrees[i].KeptFiles = kept[worktrees[i].Path]
	}
	r := judgeSpace(device, entries, disk, home, worktrees, minAge, now)
	r.StaleWorktrees = stale
	r.Branches = judgeBranches(branches, r.Worktrees, stale, now)
	r.DockerDisk = docker
	r.DockerVolumes = system.volumes
	r.DiskImages = system.diskImages
	sort.SliceStable(r.DockerVolumes, func(i, j int) bool { return r.DockerVolumes[i].KiB > r.DockerVolumes[j].KiB })
	sort.SliceStable(r.DiskImages, func(i, j int) bool { return r.DiskImages[i].KiB > r.DiskImages[j].KiB })
	sort.SliceStable(places, func(i, j int) bool { return places[i].KiB > places[j].KiB })
	sort.SliceStable(games, func(i, j int) bool { return games[i].KiB > games[j].KiB })
	sort.SliceStable(programs, func(i, j int) bool { return programs[i].KiB > programs[j].KiB })
	r.Drives, r.Places, r.Games, r.Programs = drives, places, games, programs
	return r
}

// worktreeState judges an agent worktree at now: active, finished or
// working.
func worktreeState(w AgentWorktree, now uint64) string {
	switch {
	case w.LastChange+activeSeconds > now:
		return "active"
	case w.Merged || w.LastChange+idleSeconds <= now:
		return "finished"
	}
	return "working"
}

// worktreeFor is the agent worktree a home-relative path lies in, if any.
func worktreeFor(worktrees []AgentWorktree, path string) *AgentWorktree {
	for i := range worktrees {
		if strings.HasPrefix(path, worktrees[i].Path+"/") {
			return &worktrees[i]
		}
	}
	return nil
}

// judgeSpace turns what a probe measured into the report: each agent
// worktree's state, each entry's age and whether it is stale (an entry in
// a finished agent worktree is, whatever its age; one in an active worktree
// never is), biggest first, the totals, and the status.
func judgeSpace(device string, entries []SpaceEntry, disk *DiskUse, home []HomeItem, worktrees []AgentWorktree, minAge, now uint64) SpaceReport {
	r := emptySpace(device, "ok", "", minAge)
	r.Disk = disk
	for _, w := range worktrees {
		w.State = worktreeState(w, now)
		if !cleanBranch(w.Branch) {
			w.Branch = ""
		}
		w.Keep = worktreeKeep(w)
		w.Removable = w.Keep == ""
		r.Worktrees = append(r.Worktrees, w)
	}
	sort.SliceStable(r.Worktrees, func(i, j int) bool { return r.Worktrees[i].Path < r.Worktrees[j].Path })
	for _, e := range entries {
		e.AgeDays = 0
		if now > e.LastUsed {
			e.AgeDays = (now - e.LastUsed) / 86400
		}
		e.Stale = e.AgeDays >= minAge
		if e.Kind == "retired" {
			// An old program copy keeps its own rule, whatever
			// --older-than says (retired.go).
			e.Stale = e.AgeDays >= retiredDays
		}
		if w := worktreeFor(r.Worktrees, e.Path); w != nil {
			e.Stale = w.State == "finished" || e.Stale && w.State != "active"
		}
		r.Entries = append(r.Entries, e)
		r.TotalKiB += e.KiB
		if e.Stale {
			r.ReclaimableKiB += e.KiB
		}
	}
	sort.SliceStable(r.Entries, func(i, j int) bool { return r.Entries[i].KiB > r.Entries[j].KiB })
	r.Home = append(r.Home, home...)
	sort.SliceStable(r.Home, func(i, j int) bool { return r.Home[i].KiB > r.Home[j].KiB })
	build := fmt.Sprintf("%s rebuildable in %d folder(s); %s unused for %d+ days", humanKiB(r.TotalKiB), len(r.Entries), humanKiB(r.ReclaimableKiB), minAge)
	r.Detail = build
	// A full disk leads, with what fills it: build output is often the
	// smaller part ("ok" on a disk 91% full sent a newcomer to a clean
	// that had nothing to take).
	if disk != nil && disk.UsedKiB+disk.FreeKiB > 0 {
		if percent := disk.UsedKiB * 100 / (disk.UsedKiB + disk.FreeKiB); percent >= fullPercent {
			var biggest []string
			for _, item := range r.Home[:min(3, len(r.Home))] {
				biggest = append(biggest, fmt.Sprintf("~/%s %s", item.Path, humanKiB(item.KiB)))
			}
			r.Status = "full"
			r.Detail = fmt.Sprintf("disk %d%% full; biggest in the home folder: %s; %s", percent, strings.Join(biggest, ", "), build)
		}
	}
	return r
}

func textSpace(r SpaceReport) string {
	lines := []string{fmt.Sprintf("%s: %s - %s", r.Device, r.Status, r.Detail)}
	// What fills the disk first: build output is often only part of it.
	if d := r.Disk; d != nil {
		lines = append(lines, fmt.Sprintf("  disk: %s of %s used, %s free", humanKiB(d.UsedKiB), humanKiB(d.SizeKiB), humanKiB(d.FreeKiB)))
		lines = append(lines, "  biggest in the home folder:")
		var homeKiB uint64
		for i, item := range r.Home {
			homeKiB += item.KiB
			if i < 12 {
				lines = append(lines, fmt.Sprintf("  %9s  ~/%s", humanKiB(item.KiB), item.Path))
			}
		}
		if len(r.Home) > 12 {
			var rest uint64
			for _, item := range r.Home[12:] {
				rest += item.KiB
			}
			lines = append(lines, fmt.Sprintf("  %9s  … %d smaller", humanKiB(rest), len(r.Home)-12))
		}
		outside := uint64(0)
		if d.UsedKiB > homeKiB {
			outside = d.UsedKiB - homeKiB
		}
		lines = append(lines, fmt.Sprintf("  %9s  outside the home folder (the system, programs, container images)", humanKiB(outside)))
		if len(r.Entries) > 0 {
			lines = append(lines, "  rebuildable (part of the above):")
		}
	}
	for _, e := range r.Entries[:min(15, len(r.Entries))] {
		// Superseded versions have no last use; they are simply old.
		age := fmt.Sprintf("%dd", e.AgeDays)
		if e.LastUsed == 0 {
			age = "old"
		}
		inUse := ""
		switch {
		case e.Kind == "retired" && !e.Stale:
			inUse = fmt.Sprintf("  (old program copy, kept until %d days)", retiredDays)
		case !e.Stale:
			inUse = "  (in use)"
		}
		lines = append(lines, fmt.Sprintf("  %9s  %-10s %5s  %s%s", humanKiB(e.KiB), e.Kind, age, entryShown(e.Path), inUse))
	}
	if len(r.Entries) > 15 {
		lines = append(lines, fmt.Sprintf("  … and %d smaller", len(r.Entries)-15))
	}
	if line := worktreesLine(r.Worktrees, r.Entries); line != "" {
		lines = append(lines, "  "+line)
	}
	if line := worktreeCheckoutsLine(r.Worktrees, r.Device); line != "" {
		lines = append(lines, "  "+line)
	}
	for _, line := range branchesLine(r.Branches, r.Device, 20) {
		lines = append(lines, "  "+line)
	}
	if len(r.Drives) > 0 {
		lines = append(lines, "  drives:")
		for _, d := range r.Drives {
			lines = append(lines, fmt.Sprintf("  %s:  %s of %s used, %s free", d.Drive, humanKiB(d.UsedKiB), humanKiB(d.SizeKiB), humanKiB(d.FreeKiB)))
		}
	}
	if len(r.Places) > 0 {
		lines = append(lines, "  places that grow by themselves:")
		for _, p := range r.Places {
			lines = append(lines, fmt.Sprintf("  %9s  %s  (%s)", humanKiB(p.KiB), p.Path, placeHints[p.Kind]))
		}
	}
	if len(r.Games) > 0 {
		var all uint64
		for _, g := range r.Games {
			all += g.KiB
		}
		lines = append(lines, fmt.Sprintf("  games: %d, %s:", len(r.Games), humanKiB(all)))
		for _, g := range r.Games[:min(15, len(r.Games))] {
			lines = append(lines, fmt.Sprintf("  %9s  %-6s %s  (%s)", humanKiB(g.KiB), g.Store, g.Name, g.Path))
		}
		if len(r.Games) > 15 {
			lines = append(lines, fmt.Sprintf("  … and %d smaller", len(r.Games)-15))
		}
	}
	if len(r.Programs) > 0 {
		lines = append(lines, "  biggest programs (as their installers recorded them):")
		for _, p := range r.Programs[:min(10, len(r.Programs))] {
			lines = append(lines, fmt.Sprintf("  %9s  %s", humanKiB(p.KiB), p.Path))
		}
	}
	lines = append(lines, windowsSpaceLines(r.Whole, uint64(time.Now().Unix()))...)
	if d := r.DockerDisk; d != nil {
		lines = append(lines, fmt.Sprintf("  Docker Desktop's disk: %s in ~/%s (its images, containers and volumes: data, never cleaned here; Docker's docker system prune frees what is unused)", humanKiB(d.KiB), d.Path))
	}
	device := ""
	if r.Device != "" {
		device = " -d " + r.Device
	}
	lines = append(lines, diskImageLines(r.DiskImages, device)...)
	lines = append(lines, dockerVolumeLines(r.DockerVolumes, device)...)
	if r.ReclaimableKiB > 0 {
		device := ""
		if r.Device != "" {
			device = " --device " + r.Device
		}
		lines = append(lines, fmt.Sprintf("  Free %s with: lmice clean%s", humanKiB(r.ReclaimableKiB), device))
	}
	return strings.Join(lines, "\n")
}

// worktreesLine counts the agent worktrees by state, each with the build
// output in it: "agent worktrees: 3 finished (build output 12.0 GB, clean
// takes it at any age), 1 at work (left alone)".
func worktreesLine(worktrees []AgentWorktree, entries []SpaceEntry) string {
	if len(worktrees) == 0 {
		return ""
	}
	count, kib := map[string]int{}, map[string]uint64{}
	for i := range worktrees {
		count[worktrees[i].State]++
		for _, e := range entries {
			if strings.HasPrefix(e.Path, worktrees[i].Path+"/") {
				kib[worktrees[i].State] += e.KiB
			}
		}
	}
	var parts []string
	for _, s := range [][2]string{{"finished", "clean takes it at any age"}, {"working", "the age rule"}, {"active", "changed in the last 30 minutes: left alone"}} {
		if count[s[0]] > 0 {
			name := s[0]
			if name == "active" {
				name = "at work"
			}
			parts = append(parts, fmt.Sprintf("%d %s (build output %s, %s)", count[s[0]], name, humanKiB(kib[s[0]]), s[1]))
		}
	}
	return "agent worktrees: " + strings.Join(parts, ", ")
}

// worktreeCheckoutsLine is what the agent worktrees' checkouts take and how many
// clean removes: "agent worktree checkouts: 4.8 GB in 105; 103 merged into
// main with nothing uncommitted (4.7 GB): lmice clean removes them with git
// worktree remove; 2 stay (1 commits not in main, 1
// uncommitted or untracked files)".
func worktreeCheckoutsLine(worktrees []AgentWorktree, device string) string {
	if len(worktrees) == 0 {
		return ""
	}
	var all, removable uint64
	n := 0
	keep := map[string]int{}
	var reasons []string
	for _, w := range worktrees {
		all += w.CheckoutKiB
		if w.Removable {
			n++
			removable += w.CheckoutKiB
			continue
		}
		if keep[w.Keep] == 0 {
			reasons = append(reasons, w.Keep)
		}
		keep[w.Keep]++
	}
	line := fmt.Sprintf("agent worktree checkouts: %s in %d", humanKiB(all), len(worktrees))
	if n > 0 {
		dev := ""
		if device != "" {
			dev = " --device " + device
		}
		line += fmt.Sprintf("; %d merged into main with nothing uncommitted (%s): lmice clean%s removes them with git worktree remove", n, humanKiB(removable), dev)
	}
	if stay := len(worktrees) - n; stay > 0 {
		parts := make([]string, len(reasons))
		for i, why := range reasons {
			parts[i] = fmt.Sprintf("%d %s", keep[why], why)
		}
		line += fmt.Sprintf("; %d stay (%s)", stay, strings.Join(parts, ", "))
	}
	return line
}

func textFleetSpace(f FleetSpaceReport) string {
	texts := make([]string, len(f.Devices))
	for i, d := range f.Devices {
		texts[i] = textSpace(d)
	}
	return strings.Join(texts, "\n\n")
}

// cleanFlags are clean's own options.
type cleanFlags struct {
	minAge          uint64
	kinds           []string
	emergency, auto bool
	// volumes and images are what a person named (cleannamed.go).
	volumes, images []string
	deleteImages    bool
}

// cleanArgs reads clean's options: space's, --emergency and --auto.
func cleanArgs(rest []string) (cleanFlags, error) {
	var f cleanFlags
	rest, err := namedArgs(rest, &f)
	if err != nil {
		return f, err
	}
	var other []string
	for _, arg := range rest {
		switch arg {
		case "--emergency":
			f.emergency = true
		case "--auto":
			f.auto = true
		default:
			other = append(other, arg)
		}
	}
	if len(f.volumes)+len(f.images) > 0 && (f.emergency || f.auto) {
		return f, cli.UsageError("--docker-volume and --vm-image remove only what they name: no --emergency with them")
	}
	if f.minAge, f.kinds, err = spaceArgs(other, true); err != nil {
		return f, err
	}
	switch {
	case f.auto && !f.emergency:
		return f, cli.UsageError("--auto goes with --emergency (lmice clean --help)")
	case f.emergency && len(other) > 0:
		return f, cli.UsageError("--emergency picks what to clear itself, oldest first: no --kind or --older-than with it")
	}
	return f, nil
}

// cmdClean is `lmice clean` in the command table (main.go): its help and how it runs.
var cmdClean = Command{
	Name:    "clean",
	About:   "Remove the build output, tool caches and old releases lmice space lists as unused for 14 days, the build output of finished agent worktrees at any age and their checkouts once merged into main with nothing uncommitted (git worktree remove), local git branches merged into main, checked out nowhere and a day old (git branch -d; a branch not merged for 14+ days is listed, never removed), old program copies (a folder holding an ELF executable) 30 days after they were moved into ~/.local/share/linuxmice/retired, Docker images no container uses and its unused build cache, the Go module cache, the systemd journal above its cap, finished agent sessions' scratchpads in /tmp and superseded versions of a tool kept side by side; a Docker volume or a VM disk image only when named (--docker-volume, --vm-image), and `journal-cap` caps the journal for good as a tweak; on this device or one fleet device, each re-checked on the device right before it goes; --emergency on a disk short of room clears rebuildable output oldest first until the larger of 20 GB and 15% is free (Attention runs it on a critical disk); `schedule on` runs that check every 5 minutes on the device (a user timer, no network; nothing while the disk is fine, and the old program copies once a day), and the answer says whether it is on; on a Windows PC see Details",
	Details: "On a Windows PC (lmice.exe) clean also removes the checkout of a linked worktree of the fleet file's checkouts (.claude/worktrees or elsewhere) whose branch is merged into main, with nothing uncommitted or untracked but build output, not locked and unchanged for 24 hours, with git worktree remove (never --force), its branch kept. --emergency clears only Go's test folders left in the temporary folder for an hour, what Go's build cache (its own and every packaged app's copy) did not use for 2 hours, the build output of agent worktrees merged into main with nothing uncommitted, and the recycle bin when lmice.toml's [clean] says empty_recycle_bin = true; never a checkout with work in it or a WSL disk. `schedule on` registers the Task Scheduler task \\LinuxMice\\lmice clean, which runs it every 5 minutes and acts only when the drive is critical or falls fast by Attention's readings, with a notification. `--wsl-sparse DISTRO` makes a stopped WSL distribution's disk sparse and trims it (wsl --manage DISTRO --set-sparse true --allow-unsafe, then fstrim), refused while WSL runs, never on its own.",
	Example: "lmice clean --device D -n; lmice clean --device D -y; lmice clean --older-than 0 -n; lmice clean --emergency --device D -n; lmice clean schedule on -d D -y; lmice clean --kind docker-image -d D -n; lmice clean --vm-image ~/vm/old.qcow2 -d D -n; lmice clean journal-cap -d D -n; lmice clean --wsl-sparse Debian -n",
	Changes: true,
	Data:    dataShows,
	words:   true,
	options: cleanOptions,
	run:     runClean,
	Systems: []string{"windows"},
}

func runClean(opts cli.Options, out io.Writer) (err error) {
	if len(opts.Rest) > 0 && opts.Rest[0] == "schedule" {
		if platform.NativeWindows && len(opts.Devices) == 0 && !opts.Fleet {
			// This PC's own task (cleanwinemergency.go).
			return cleanSchedule(opts, out, opts.Rest[1:])
		}
		if len(opts.Rest) == 1 {
			return scheduleState(opts, out, "clean")
		}
		if len(opts.Rest) != 2 || opts.Rest[1] != "on" && opts.Rest[1] != "off" {
			return cli.UsageError("lmice clean schedule [on|off] [-d D] [-y|-n]: the 5-minute disk check (alone: whether it is on)")
		}
		return scheduleCommand(opts, out, "clean", opts.Rest[1] == "on", cleanJob)
	}
	if len(opts.Rest) > 0 && opts.Rest[0] == "journal-cap" {
		return journalCap(opts, out)
	}
	sparse, rest, err := wslSparseArgs(opts.Rest)
	if err != nil {
		return err
	}
	flags, err := cleanArgs(rest)
	if err != nil {
		return err
	}
	if opts.Fleet || len(opts.Devices) > 1 {
		return cli.UsageError("lmice clean cleans one device at a time: -d D")
	}
	this, approved := "", ""
	defer func() {
		if recordsClean(opts, flags, approved) {
			changes.Record("clean", changes.Command(os.Args[1:]), approved, platform.DeviceName(this), err)
		}
	}()
	if sparse != "" {
		// A WSL distribution's disk made sparse, on this PC (spacewsl.go).
		approved, err = wslSparseClean(opts, out, sparse)
		return err
	}
	this, machines, err := loadMachinesFrom(opts.Config)
	if err != nil {
		return err
	}
	targets, err := machinesFor(this, machines, opts)
	if err != nil {
		return err
	}
	// The disk check's state goes with the answer; --auto is the check
	// itself and does not read it.
	schedule := ""
	if !flags.auto && !targets[0].Windows {
		schedule = jobStateOn(targets[0], this, "clean")
	}
	if len(flags.volumes)+len(flags.images) > 0 {
		approved, err = namedClean(opts, out, targets[0], this, flags)
		return err
	}
	if flags.emergency && platform.NativeWindows && targets[0].ID == this {
		// This PC's own drive (cleanwinemergency.go).
		approved, err = windowsEmergency(opts, out, platform.DeviceName(this), flags.auto, time.Now())
		return err
	}
	if flags.emergency {
		approved, err = emergencyMachine(opts, out, targets[0], this, flags.auto, schedule, time.Now())
		// The clean job's own run (no -d; Attention always names the
		// device) also removes the old program copies, once a day. With
		// -o json its answer goes to stderr: stdout stays one document.
		if err == nil && flags.auto && len(opts.Devices) == 0 {
			w := out
			if opts.JSON {
				w = os.Stderr
			}
			err = retiredDaily(opts, w, targets[0], this, time.Now())
		}
		return err
	}
	approved, err = cleanMachine(opts, out, targets[0], this, flags.minAge, flags.kinds, schedule)
	return err
}

// recordsClean: a clean is recorded as lmice records a change, once
// approved or under -y, with how it ended. Attention's own run (--auto) is
// recorded only when it cleared something, not each time it found nothing
// to do.
func recordsClean(opts cli.Options, flags cleanFlags, approved string) bool {
	return !opts.DryRun && (approved != "" || opts.Yes && !flags.auto)
}

// cleanMachine plans, asks, removes and answers for one machine; it
// returns the question that was approved. schedule is the disk check's
// state there, for the answer.
func cleanMachine(opts cli.Options, out io.Writer, m Machine, this string, minAge uint64, kinds []string, schedule string) (string, error) {
	plan, err := cleanPlan(m, this, minAge, kinds)
	if err != nil {
		return "", err
	}
	plan.Schedule = schedule
	if len(plan.Planned) == 0 && len(plan.Checkouts) == 0 && len(plan.Branches) == 0 && len(plan.StaleWorktrees) == 0 {
		return "", writeClean(opts, out, plan, kinds)
	}
	question := cleanQuestion(plan)
	switch asked := cli.Approve(opts, question); {
	case errors.Is(asked, cli.ErrPlanned):
		return "", writeClean(opts, out, plan, kinds)
	case asked != nil:
		// Without approval the plan is the answer, and the exit says why.
		if err := writeClean(opts, out, plan, kinds); err != nil {
			return "", err
		}
		return "", cli.Answered{Err: asked}
	}
	// Scanned again after a question, as lmice did: what changed while it
	// waited counts (under -y nothing waited). The device re-checks each
	// folder before it goes either way.
	report := plan
	if !opts.Yes {
		report, err = cleanPlan(m, this, minAge, kinds)
		report.Schedule = schedule
	}
	if err == nil {
		err = removeOn(m, this, &report, 0)
	}
	if err != nil {
		return question, err
	}
	if err := writeClean(opts, out, report, kinds); err != nil {
		return question + removedText(report), err
	}
	if len(report.Failed) > 0 {
		// Part of the plan was not done: the exit and the change log say
		// so, with what and why (it said success, exit 0).
		return question + removedText(report), cli.Answered{Err: fmt.Errorf("%s: %d of the planned could not be cleared: %s", report.Device, len(report.Failed), failedText(report))}
	}
	return question + removedText(report), nil
}

// cleanQuestion is the one question before a clean: what goes, how much,
// where, and why it may.
func cleanQuestion(r CleanReport) string {
	if len(r.Checkouts) == 0 && len(r.Branches) == 0 && len(r.StaleWorktrees) == 0 {
		return filesQuestion(r)
	}
	var what, notes []string
	if len(r.Checkouts) > 0 {
		var kib uint64
		for _, c := range r.Checkouts {
			kib += c.KiB
		}
		what = append(what, fmt.Sprintf("%d finished agent worktree checkout(s) (%s, build output in them included) with git worktree remove", len(r.Checkouts), humanKiB(kib)))
		notes = append(notes, "Each checkout's branch is merged into main: git worktree add brings one back.")
	}
	if len(r.StaleWorktrees) > 0 {
		what = append(what, fmt.Sprintf("%d stale worktree record(s) whose folder is gone with git worktree prune", len(r.StaleWorktrees)))
	}
	if len(r.Branches) > 0 {
		what = append(what, fmt.Sprintf("%d merged branch(es) with git branch -d", len(r.Branches)))
		notes = append(notes, "Every commit of each branch is in main, and the change log names its tip: git branch NAME HASH brings one back.")
	}
	list, note := strings.Join(what, ", and "), strings.Join(notes, " ")
	if len(r.Planned) == 0 {
		return fmt.Sprintf("Remove %s on %s? %s", list, r.Device, note)
	}
	// One question up to its "?": that part is what -n says it would do.
	files := filesQuestion(r)
	i := strings.Index(files, "?")
	return fmt.Sprintf("%s, and %s%s %s", files[:i], list, files[i:], note)
}

// filesQuestion is the question for the folders clean.sh removes.
func filesQuestion(r CleanReport) string {
	var builds, copies int
	var total uint64
	var system []SpaceEntry
	for _, e := range r.Planned {
		total += e.KiB
		switch {
		case e.Kind == "retired":
			copies++
		case systemKinds[e.Kind] != "":
			system = append(system, e)
		default:
			builds++
		}
	}
	copiesText := fmt.Sprintf("%d old program copies", copies)
	if copies == 1 {
		copiesText = "1 old program copy"
	}
	if len(system) > 0 {
		// Docker's, the journal, scratchpads, old versions, the Go module
		// cache: named by what they are (systemWhat).
		var what []string
		if builds > 0 {
			what = append(what, fmt.Sprintf("%d folder(s) of build output", builds))
		}
		what = append(what, systemWhat(system))
		if copies > 0 {
			what = append(what, copiesText+" from ~/"+retiredRel)
		}
		return fmt.Sprintf("Remove %s (%s) on %s? Each is rebuildable or no longer used: builds, docker pull and go download them again.", strings.Join(what, ", and "), humanKiB(total), r.Device)
	}
	switch {
	case copies == 0:
		return fmt.Sprintf("Remove %d folder(s) of build output (%s) on %s? Builds recreate them.", builds, humanKiB(total), r.Device)
	case builds == 0:
		return fmt.Sprintf("Remove %s (%s) from ~/%s on %s? Each has been there %d+ days.", copiesText, humanKiB(total), retiredRel, r.Device, retiredDays)
	}
	return fmt.Sprintf("Remove %d folder(s) of build output and %s from ~/%s (%s) on %s? Builds recreate the build output; the program copies have been there %d+ days.", builds, copiesText, retiredRel, humanKiB(total), r.Device, retiredDays)
}

// removedText is each removed folder with what it freed, for the change
// log: " Removed: ~/a (1.7 GB), ~/b (2.0 MB)." ("" when nothing went).
func removedText(r CleanReport) string {
	moved := ""
	if len(r.Moved) > 0 {
		moved = " Moved into retired/: " + strings.Join(r.Moved, ", ") + "."
	}
	return removedFolders(r) + moved + removedCheckouts(r) + prunedWorktrees(r) + removedBranches(r)
}

// removedCheckouts names each agent worktree checkout that went, with its
// branch and the command that brings it back.
func removedCheckouts(r CleanReport) string {
	if len(r.RemovedCheckouts) == 0 {
		return ""
	}
	plans := map[string]CheckoutPlan{}
	for _, c := range r.Checkouts {
		plans[c.Path] = c
	}
	parts := make([]string, len(r.RemovedCheckouts))
	for i, path := range r.RemovedCheckouts {
		c := plans[path]
		parts[i] = fmt.Sprintf("%s (branch %s; back with: %s)", shownPath(path), c.Branch, c.Restore)
	}
	return " Removed agent worktree checkouts: " + strings.Join(parts, ", ") + "."
}

func removedFolders(r CleanReport) string {
	if len(r.Removed) == 0 {
		return ""
	}
	parts := make([]string, len(r.Removed))
	for i, path := range r.Removed {
		path = entryShown(path)
		var kib uint64
		if i < len(r.removedKiB) {
			kib = r.removedKiB[i]
		}
		parts[i] = fmt.Sprintf("%s (%s)", path, humanKiB(kib))
	}
	return " Removed: " + strings.Join(parts, ", ") + "."
}

func writeClean(opts cli.Options, out io.Writer, r CleanReport, kinds []string) error {
	if opts.JSON {
		return cli.WriteJSON(out, r)
	}
	_, err := fmt.Fprintln(out, textClean(r, kinds))
	return err
}

// cleanPlan is what clean would remove on the machine: its build output,
// caches and old releases not used for minAge days (all of it with 0), of
// the kinds asked for (all without).
func cleanPlan(m Machine, this string, minAge uint64, kinds []string) (CleanReport, error) {
	if platform.NativeWindows && m.ID == this {
		// lmice.exe's own PC (cleanwindows.go).
		plan, err := planFrom(windowsCleanSpaceFor(this, minAge, kinds), minAge, kinds)
		plan.checkoutIdle = "24 hours"
		return plan, err
	}
	return planFrom(readSpace(m, this, false, minAge), minAge, kinds)
}

// planFrom picks the plan from a machine's space report: what is stale (a
// finished agent worktree's build output is, at any age), everything with
// --older-than 0 but an old program copy, which keeps its 30 days, and
// never what lies in an agent worktree at work.
func planFrom(space SpaceReport, minAge uint64, kinds []string) (CleanReport, error) {
	if space.Status != "ok" && space.Status != "full" {
		return CleanReport{}, fmt.Errorf("%s: %s", space.Device, space.Detail)
	}
	// A finished agent worktree's checkout goes whole (kind worktree), the
	// build output in it with it.
	var checkouts []CheckoutPlan
	goes := map[string]int{}
	if len(kinds) == 0 || slices.Contains(kinds, "worktree") {
		for _, w := range space.Worktrees {
			if w.Removable {
				goes[w.Path] = len(checkouts)
				checkouts = append(checkouts, CheckoutPlan{Path: w.Path, Branch: w.Branch, KiB: w.CheckoutKiB, Restore: restoreCommand(w)})
			}
		}
	}
	var picked []SpaceEntry
	for _, e := range space.Entries {
		w := worktreeFor(space.Worktrees, e.Path)
		if w != nil && w.State == "active" {
			continue
		}
		if i, ok := goes[worktreeOf(e.Path, w)]; ok {
			checkouts[i].KiB += e.KiB
			continue
		}
		if (minAge == 0 && e.Kind != "retired" || e.Stale) && (len(kinds) == 0 || slices.Contains(kinds, e.Kind)) {
			if w != nil && w.State == "finished" && e.AgeDays < minAge {
				e.Why = "finished agent worktree: unchanged for 6+ hours"
				if w.Merged {
					e.Why = "finished agent worktree: merged into main"
				}
			}
			if e.Kind == "retired" {
				e.Why = fmt.Sprintf("holds a program, moved there %d day(s) ago", e.AgeDays)
			}
			picked = append(picked, e)
		}
	}
	// retired/ holds no agent worktree: a plan of old program copies only
	// does not list them.
	worktrees := space.Worktrees
	if strings.Join(kinds, " ") == "retired" {
		worktrees = nil
	}
	// The worktree records whose folder is gone are pruned (kind worktree
	// or branch), before the branches: one such a record held then goes
	// in the same run.
	var stale []StaleWorktree
	if len(kinds) == 0 || slices.Contains(kinds, "worktree") || slices.Contains(kinds, "branch") {
		stale = space.StaleWorktrees
	}
	// A merged branch goes after its worktree's checkout (kind branch); one
	// not merged is only listed.
	var branches []BranchPlan
	var leftover []GitBranch
	if len(kinds) == 0 || slices.Contains(kinds, "branch") {
		branches = planBranches(space.Branches, goes, len(stale) > 0)
		leftover = leftoverBranches(space.Branches)
	}
	return CleanReport{Schema: cleanSchema, Device: space.Device, MinAgeDays: minAge, Planned: outermost(picked), Removed: []string{}, Skipped: []string{}, Failed: []string{}, Worktrees: worktrees, Checkouts: checkouts, StaleWorktrees: stale, Branches: branches, LeftoverBranches: leftover}, nil
}

// worktreeOf is the path of the agent worktree w, or "" for none.
func worktreeOf(path string, w *AgentWorktree) string {
	if w == nil {
		return ""
	}
	return w.Path
}

// outermost leaves out a folder that lies inside another planned one: it
// goes with that one (listing it too counted it twice). Its
// size is added to the folder that holds it, since space counts a Rust
// target without its incremental caches.
func outermost(planned []SpaceEntry) []SpaceEntry {
	inside := func(path, other string) bool { return path != other && strings.HasPrefix(path, other+"/") }
	kept := []SpaceEntry{}
	for _, e := range planned {
		nested := false
		for _, other := range planned {
			nested = nested || inside(e.Path, other.Path)
		}
		if !nested {
			kept = append(kept, e)
		}
	}
	for _, e := range planned {
		for i := range kept {
			if inside(e.Path, kept[i].Path) {
				kept[i].KiB += e.KiB
				break
			}
		}
	}
	return kept
}

// removeOn removes the planned folders on the machine with clean.sh, in
// their order, which re-checks each one right before it goes, and notes
// what it did. With stopKiB the device stops once that much is free.
func removeOn(m Machine, this string, r *CleanReport, stopKiB uint64) error {
	if platform.NativeWindows && m.ID == this && stopKiB == 0 {
		return removeWindows(r)
	}
	r.Executed = true
	if len(r.Planned) == 0 && len(r.Checkouts) == 0 && len(r.Branches) == 0 && len(r.StaleWorktrees) == 0 {
		return nil
	}
	var paths []string
	var named strings.Builder
	for _, e := range r.Planned {
		switch e.Kind {
		case "docker-volume", "vm-image":
			// What a person named (--docker-volume, --vm-image): its own
			// part of clean.sh.
			line, err := explicitLine(e, r.DeleteImages)
			if err != nil {
				return err
			}
			named.WriteString(line)
		default:
			paths = append(paths, e.Path)
		}
	}
	script, err := cleanScriptWith(paths, r.Checkouts, stopKiB)
	if err != nil {
		return err
	}
	script = fmt.Sprintf("min_age_days=%d\n", r.MinAgeDays) + script
	if named.Len() > 0 {
		i := strings.LastIndex(script, "echo \"free=")
		script = script[:i] + "while IFS='|' read -r action path; do\n  [ -n \"$path\" ] && explicit \"$action\" \"$path\"\ndone <<'LINUXMICE_NAMED'\n" + named.String() + "LINUXMICE_NAMED\n" + script[i:]
	}
	// The stale worktree records, then the branches, after the checkouts,
	// before the last line (free=).
	prunes, err := pruneScript(r.StaleWorktrees)
	if err != nil {
		return err
	}
	branches, err := branchScript(r.Branches)
	if err != nil {
		return err
	}
	if prunes+branches != "" {
		i := strings.LastIndex(script, "echo \"free=")
		script = script[:i] + prunes + branches + script[i:]
	}
	plans := map[string]BranchPlan{}
	for _, b := range r.Branches {
		plans[b.Repo+"|"+b.Name] = b
	}
	stale := map[string]StaleWorktree{}
	for _, s := range r.StaleWorktrees {
		stale[s.Repo+"|"+s.Path] = s
	}
	output, status, detail := answerOn(m, this, runOn(m, this, []string{"sh", "-s"}, shellBlock(script), spaceTimeout))
	if status != "" {
		return fmt.Errorf("%s: %s", r.Device, detail)
	}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if value, ok := strings.CutPrefix(line, "removed="); ok {
			if kib, path, found := strings.Cut(value, "|"); found {
				n, _ := parseUint(kib)
				r.FreedKiB += n
				r.Removed = append(r.Removed, path)
				r.removedKiB = append(r.removedKiB, n)
			}
		} else if value, ok := strings.CutPrefix(line, "checkout_removed="); ok {
			if kib, path, found := strings.Cut(value, "|"); found {
				n, _ := parseUint(kib)
				r.FreedKiB += n
				r.RemovedCheckouts = append(r.RemovedCheckouts, path)
			}
		} else if value, ok := strings.CutPrefix(line, "branch_removed="); ok {
			if b, planned := plans[value]; planned {
				r.RemovedBranches = append(r.RemovedBranches, b)
			}
		} else if value, ok := strings.CutPrefix(line, "worktree_pruned="); ok {
			// A record found stale on the device since the scan went too.
			s, planned := stale[value]
			if !planned {
				repo, path, _ := strings.Cut(value, "|")
				s = StaleWorktree{Repo: repo, Path: path}
			}
			r.PrunedWorktrees = append(r.PrunedWorktrees, s)
		} else if value, ok := strings.CutPrefix(line, "moved="); ok {
			if path, to, found := strings.Cut(value, "|"); found {
				r.Moved = append(r.Moved, entryShown(path)+" -> ~/"+to)
			}
		} else if path, ok := strings.CutPrefix(line, "skipped="); ok {
			r.Skipped = append(r.Skipped, path)
		} else if value, ok := strings.CutPrefix(line, "failed="); ok {
			path, why, _ := strings.Cut(value, "|")
			r.Failed = append(r.Failed, path)
			if why != "" {
				if r.FailedWhy == nil {
					r.FailedWhy = map[string]string{}
				}
				r.FailedWhy[path] = why
			}
		} else if path, ok := strings.CutPrefix(line, "enough="); ok && r.Emergency != nil {
			r.Emergency.NotNeeded = append(r.Emergency.NotNeeded, path)
		} else if free, ok := strings.CutPrefix(line, "free="); ok && r.Emergency != nil {
			r.Emergency.FreeAfterKiB, _ = parseUint(free)
		}
	}
	return nil
}

// answerOn judges a script's run on a machine as space's probe is judged:
// a server's way, this device's (it could not start), or a fleet device's
// (255: SSH could not reach it). It returns the output, or a status and why.
func answerOn(m Machine, this string, run ran) (string, string, string) {
	switch {
	case m.Kind == "server":
		return serverAnswer(m, run)
	case m.ID == this && !run.Started:
		return "", "error", run.Err.Error()
	case m.ID == this:
		return run.Stdout, "", ""
	}
	return spaceDeviceAnswer(run)
}

// cleanScript is clean.sh with the paths to remove, in that order, and the
// free space at which it stops (0: none). Only what space lists can be in
// it: a path under ~/Documents (the device checks it is build output), one
// of the caches or a copy directly in retired/, never one that climbs out
// with "..". It ends with the free space it leaves. A copy in retired/ goes
// only when its status-change time is at least retiredDays old by this
// machine's clock (retired_before).
func cleanScript(paths []string, stopKiB uint64) (string, error) {
	return cleanScriptWith(paths, nil, stopKiB)
}

// cleanScriptWith is cleanScript with the worktree checkouts to remove
// after the folders (worktree_remove in clean.sh), each BRANCH|PATH: a
// home-relative path or an absolute one, never one that climbs out with
// "..", and a branch cleanBranch accepts. The device checks the rest (a
// linked worktree of a repository under ~/Documents, merged, clean).
func cleanScriptWith(paths []string, checkouts []CheckoutPlan, stopKiB uint64) (string, error) {
	var trees strings.Builder
	for _, c := range checkouts {
		if !worktreePathOK(c.Path) || !cleanBranch(c.Branch) {
			return "", fmt.Errorf("refusing to remove the worktree %q (branch %q)", c.Path, c.Branch)
		}
		trees.WriteString(c.Branch + "|" + c.Path + "\n")
	}
	var list strings.Builder
	for _, path := range paths {
		if strings.Contains(path, "\n") || strings.Contains(path, "..") || !(strings.HasPrefix(path, "Documents/") || isCachePath(path)) {
			return "", fmt.Errorf("refusing to clean %q", path)
		}
		list.WriteString(path + "\n")
	}
	head := fmt.Sprintf("stop_kib=%d\nretired_before=%d\nrebuildable_re='%s'\n", stopKiB, retiredBefore(time.Now()), rebuildableRegex())
	script := "set -u\n" + head + spaceCommonShell + cleanShell + list.String() + "LINUXMICE_CLEAN\n"
	if trees.Len() > 0 {
		script += "while IFS='|' read -r branch rel; do\n  [ -n \"$rel\" ] || continue\n  if enough; then echo \"enough=$rel\"; continue; fi\n  worktree_remove \"$branch\" \"$rel\"\ndone <<'LINUXMICE_WORKTREES'\n" + trees.String() + "LINUXMICE_WORKTREES\n"
	}
	return script + "echo \"free=$(free_kib)\"\n", nil
}

// worktreePathOK: a worktree path clean may pass to the device: not the
// home folder or the root, no part "." or ".." or starting with "-", no
// newline, | or quote, no doubled or trailing /.
func worktreePathOK(path string) bool {
	rel := strings.TrimPrefix(path, "/")
	if rel == "" || strings.ContainsAny(path, "\n|'\"\\") {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." || strings.HasPrefix(part, "-") {
			return false
		}
	}
	return true
}

// isCachePath says whether clean may act on this home-relative cache path.
func isCachePath(rel string) bool {
	if isBrowserCopy(rel) || isRetiredCopy(rel) || isSystemCleanPath(rel) {
		return true
	}
	switch rel {
	case ".npm/_cacache", "Library/Caches/go-build", ".cache/go-build", "Library/pnpm/store", ".local/share/pnpm/store", ".cache/uv", ".cache/pip", "Library/Caches/pip",
		"Library/Caches/Homebrew", ".cache/Homebrew", "Library/Caches/BraveSoftware", ".cache/BraveSoftware":
		return true
	}
	parts := strings.Split(rel, "/")
	switch {
	case len(parts) == 3 && parts[0] == ".cache" && parts[1] == "ms-playwright":
		return isBrowserBuild(parts[2])
	case len(parts) == 4 && parts[0] == "Library" && parts[1] == "Caches" && parts[2] == "ms-playwright":
		return isBrowserBuild(parts[3])
	}
	return len(parts) == 5 && parts[0] == ".codex" && parts[1] == "packages" && parts[2] != "" && parts[3] == "releases" && parts[4] != "" && !strings.HasPrefix(parts[4], ".")
}

// isBrowserBuild: a Playwright build folder, chromium-1248,
// chromium_headless_shell-1248, ffmpeg-1013.
func isBrowserBuild(name string) bool {
	i := strings.LastIndexByte(name, '-')
	if i < 0 {
		return false
	}
	browser, revision := name[:i], name[i+1:]
	return browser != "" && revision != "" && onlyBytes(browser, func(c byte) bool { return isAlnum(c) || c == '_' || c == '-' }) && onlyBytes(revision, func(c byte) bool { return c >= '0' && c <= '9' })
}

// isBrowserCopy: a Chromium browser's leftover app copy in the macOS
// per-user temp area,
// /private/var/folders/AA/ID/X/<app>.code_sign_clone/code_sign_clone.XXXXXX.
func isBrowserCopy(path string) bool {
	p := strings.Split(path, "/")
	if len(p) != 9 || p[0] != "" || p[1] != "private" || p[2] != "var" || p[3] != "folders" || p[4] == "" || p[5] == "" || p[6] != "X" {
		return false
	}
	id, ok := strings.CutPrefix(p[8], "code_sign_clone.")
	return strings.HasSuffix(p[7], ".code_sign_clone") && !strings.HasPrefix(p[7], ".") && ok && id != "" && onlyBytes(id, isAlnum)
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func onlyBytes(text string, ok func(byte) bool) bool {
	for i := 0; i < len(text); i++ {
		if !ok(text[i]) {
			return false
		}
	}
	return true
}

// textClean is the report as text; kinds are the ones asked for, for the
// command that does the plan.
func textClean(r CleanReport, kinds []string) string {
	var text string
	if r.Emergency != nil {
		text = textEmergency(r)
	} else {
		text = textCleanPlan(r, kinds)
		trees := len(kinds) == 0 || slices.Contains(kinds, "worktree")
		if lines := checkoutLines(r, kinds); len(lines) > 0 {
			text = strings.TrimPrefix(text+"\n"+strings.Join(lines, "\n"), "\n")
		}
		if lines := append(append(pruneLines(r, kinds), branchPlanLines(r, kinds)...), leftoverLines(r.LeftoverBranches, 0)...); len(lines) > 0 {
			text = strings.TrimPrefix(text+"\n"+strings.Join(lines, "\n"), "\n")
		}
		if lines := worktreeLines(r.Worktrees, uint64(time.Now().Unix()), trees); len(lines) > 0 {
			text += "\n" + strings.Join(lines, "\n")
		}
	}
	if line := scheduleLine(r.Schedule, r.Device); line != "" {
		text += "\n" + line
	}
	return text
}

// scheduleLine says whether the 5-minute disk check is on, and the command
// that switches it.
func scheduleLine(schedule, device string) string {
	switch schedule {
	case "on":
		return fmt.Sprintf("  disk check every 5 minutes: on (a critical disk is cleared on its own; lmice clean schedule off -d %s stops it)", device)
	case "off":
		return fmt.Sprintf("  disk check every 5 minutes: off (lmice clean schedule on -d %s -y clears a critical disk within 5 minutes)", device)
	}
	return ""
}

// worktreeLines are the agent worktrees clean did not take as finished,
// each with why: an agent at work (left alone) or not finished yet; with
// trees (checkouts asked for) also a finished one whose checkout stays.
func worktreeLines(worktrees []AgentWorktree, now uint64, trees bool) []string {
	var lines []string
	for _, w := range worktrees {
		switch {
		case w.State == "active":
			lines = append(lines, fmt.Sprintf("  left alone, an agent at work (changed %s): %s", ago(w.LastChange, now), shownPath(w.Path)))
		case w.State == "working":
			lines = append(lines, fmt.Sprintf("  agent worktree not finished (not merged, changed %s; %s): %s%s", ago(w.LastChange, now), w.Keep, shownPath(w.Path), keptText(w)))
		case trees && !w.Removable:
			lines = append(lines, fmt.Sprintf("  agent worktree checkout stays (%s): %s%s", w.Keep, shownPath(w.Path), keptText(w)))
		}
	}
	return lines
}

// keptText names the ignored files that keep a checkout: " (keeps: data/,
// tmp/)", or "" for none.
func keptText(w AgentWorktree) string {
	if len(w.KeptFiles) == 0 {
		return ""
	}
	return " (keeps: " + strings.Join(w.KeptFiles, ", ") + ")"
}

// checkoutLines are the agent worktree checkouts clean would remove, each
// with its branch, or the ones it removed with the command that brings
// each back.
func checkoutLines(r CleanReport, kinds []string) []string {
	if !r.Executed {
		if len(r.Checkouts) == 0 {
			return nil
		}
		var total uint64
		for _, c := range r.Checkouts {
			total += c.KiB
		}
		idle := r.checkoutIdle
		if idle == "" {
			idle = "30 minutes"
		}
		head := fmt.Sprintf("  would remove %d agent worktree checkout(s), %s with the build output in them, as git worktree remove does (each branch merged into main; nothing uncommitted or untracked, not locked, unchanged for %s):", len(r.Checkouts), humanKiB(total), idle)
		if len(r.Planned) == 0 {
			head = fmt.Sprintf("%s: would remove %d agent worktree checkout(s), %s with the build output in them, as git worktree remove does (each branch merged into main; nothing uncommitted or untracked, not locked, unchanged for %s). Run `%s` to do it.", r.Device, len(r.Checkouts), humanKiB(total), idle, cleanCommand(r, kinds))
		}
		lines := []string{head}
		for _, c := range r.Checkouts {
			lines = append(lines, fmt.Sprintf("  %9s  %s  (branch %s)", humanKiB(c.KiB), shownPath(c.Path), c.Branch))
		}
		return lines
	}
	if len(r.RemovedCheckouts) == 0 {
		return nil
	}
	plans := map[string]CheckoutPlan{}
	for _, c := range r.Checkouts {
		plans[c.Path] = c
	}
	lines := []string{fmt.Sprintf("  removed %d agent worktree checkout(s); each comes back with its command (after git branch NAME HASH when its branch went too):", len(r.RemovedCheckouts))}
	for _, path := range r.RemovedCheckouts {
		lines = append(lines, fmt.Sprintf("  %s: %s", shownPath(path), plans[path].Restore))
	}
	return lines
}

// cleanCommand is the command that does exactly this plan, its age and
// kinds included (a hint without --older-than 0 would have removed
// nothing; without --kind it would remove every kind).
func cleanCommand(r CleanReport, kinds []string) string {
	also := ""
	if r.MinAgeDays != defaultMinAgeDays {
		also = fmt.Sprintf(" --older-than %d", r.MinAgeDays)
	}
	for _, kind := range kinds {
		also += " --kind " + kind
	}
	return fmt.Sprintf("lmice clean --device %s%s -y", r.Device, also)
}

// ago is how long before now a moment was: "4 min ago", "3 h ago", "2
// day(s) ago".
func ago(at, now uint64) string {
	seconds := uint64(0)
	if now > at {
		seconds = now - at
	}
	switch {
	case seconds < 3600:
		return fmt.Sprintf("%d min ago", seconds/60)
	case seconds < 2*86400:
		return fmt.Sprintf("%d h ago", seconds/3600)
	}
	return fmt.Sprintf("%d day(s) ago", seconds/86400)
}

// onlyGitKinds: the kinds asked for are git's alone, worktree or branch.
func onlyGitKinds(kinds []string) bool {
	for _, kind := range kinds {
		if kind != "worktree" && kind != "branch" {
			return false
		}
	}
	return len(kinds) > 0
}

// textCleanPlan is a plan, or what was removed, as text.
func textCleanPlan(r CleanReport, kinds []string) string {
	if len(r.Planned) == 0 && onlyGitKinds(kinds) && !r.Executed {
		if len(r.Checkouts) > 0 || len(r.Branches) > 0 || len(r.StaleWorktrees) > 0 {
			return ""
		}
		var none []string
		if slices.Contains(kinds, "worktree") {
			none = append(none, "finished agent worktree checkout")
		}
		if slices.Contains(kinds, "branch") {
			none = append(none, "merged branch")
		}
		return fmt.Sprintf("%s: no %s to remove.", r.Device, strings.Join(none, " or "))
	}
	if len(r.Planned) == 0 && !r.Executed {
		copies := fmt.Sprintf("no old program copy in ~/%s for %d+ days", retiredRel, retiredDays)
		switch {
		case strings.Join(kinds, " ") == "retired":
			return fmt.Sprintf("%s: %s.", r.Device, copies)
		case len(kinds) == 0 || slices.Contains(kinds, "retired"):
			return fmt.Sprintf("%s: no build output unused for %d+ days, %s.", r.Device, r.MinAgeDays, copies)
		}
		return fmt.Sprintf("%s: no build output unused for %d+ days.", r.Device, r.MinAgeDays)
	}
	if !r.Executed {
		var total uint64
		for _, e := range r.Planned {
			total += e.KiB
		}
		lines := []string{fmt.Sprintf("%s: would remove %d folder(s), %s. Run `%s` to do it.", r.Device, len(r.Planned), humanKiB(total), cleanCommand(r, kinds))}
		// Each folder, biggest first: -n gave the count, not the list.
		planned := append([]SpaceEntry{}, r.Planned...)
		sort.SliceStable(planned, func(i, j int) bool {
			if planned[i].KiB != planned[j].KiB {
				return planned[i].KiB > planned[j].KiB
			}
			return planned[i].Path < planned[j].Path
		})
		for _, e := range planned {
			why := fmt.Sprintf("unused %d day(s)", e.AgeDays)
			if e.Why != "" {
				why = e.Why
			}
			lines = append(lines, fmt.Sprintf("  %9s  %s  (%s, %s)", humanKiB(e.KiB), entryShown(e.Path), e.Kind, why))
		}
		return strings.Join(lines, "\n")
	}
	trees := ""
	if len(r.Checkouts) > 0 {
		trees = fmt.Sprintf(" and %d agent worktree checkout(s)", len(r.RemovedCheckouts))
	}
	if len(r.StaleWorktrees) > 0 {
		trees += fmt.Sprintf(" and %d stale worktree record(s)", len(r.PrunedWorktrees))
	}
	if len(r.Branches) > 0 {
		trees += fmt.Sprintf(" and %d merged branch(es)", len(r.RemovedBranches))
	}
	lines := []string{fmt.Sprintf("%s: removed %d folder(s)%s, freed %s.", r.Device, len(r.Removed), trees, humanKiB(r.FreedKiB))}
	if len(r.Skipped) > 0 {
		lines = append(lines, "  skipped (changed since the scan): "+strings.Join(r.Skipped, ", "))
	}
	if len(r.Failed) > 0 {
		lines = append(lines, "  could not remove: "+failedText(r))
	}
	return strings.Join(lines, "\n")
}

// failedText is each one clean could not clear, with why where the device
// said.
func failedText(r CleanReport) string {
	parts := make([]string, len(r.Failed))
	for i, path := range r.Failed {
		parts[i] = path
		if why := r.FailedWhy[path]; why != "" {
			parts[i] += " (" + why + ")"
		}
	}
	return strings.Join(parts, ", ")
}

// rebuildableParts are folders a build or a tool makes again: a path with
// one of them as a part is build output. dist is Vite's build.outDir
// (vite build writes it again), __pycache__ Python's bytecode cache (PEP
// 3147: written again on import).
var rebuildableParts = []string{"target", "node_modules", "dist", "build", ".next", ".turbo", ".svelte-kit", ".vite", ".parcel-cache", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "coverage", ".gradle"}

// rebuildableEnds are paths in a Capacitor project that npx cap sync
// writes again: cap copy copies the web build and the configuration into
// the native projects, cap update writes the plugin projects (Capacitor's
// CLI reference, capacitorjs.com/docs/cli/commands/sync). They are what
// Capacitor's own android/.gitignore and ios/.gitignore templates ignore
// as copied or generated. A path counts when it is one of them or ends in
// /one of them.
var rebuildableEnds = []string{
	"android/app/src/main/assets/public",
	"android/app/src/main/assets/capacitor.config.json",
	"android/app/src/main/assets/capacitor.plugins.json",
	"android/app/src/main/res/xml/config.xml",
	"android/capacitor-cordova-android-plugins",
	"ios/App/App/public",
	"ios/App/App/capacitor.config.json",
	"ios/App/App/config.xml",
	"ios/capacitor-cordova-ios-plugins",
}

// rebuildableIgnored: an ignored path git status names (a folder ends in /)
// that is build output or a cache a build makes again: one of its parts is
// such a folder (rebuildableParts), it is a file or folder cap sync writes
// again (rebuildableEnds), or it is a compiled Python file. Anything else
// (a .env, a local settings file, a note, a test run's data/ or tmp/) is
// kept by keeping its checkout. clean.sh re-checks with rebuildableRegex,
// the same list.
func rebuildableIgnored(path string) bool {
	path = strings.TrimSuffix(strings.Trim(path, `"`), "/")
	if strings.HasSuffix(path, ".pyc") {
		return true
	}
	for _, end := range rebuildableEnds {
		if path == end || strings.HasSuffix(path, "/"+end) {
			return true
		}
	}
	for _, part := range strings.Split(path, "/") {
		if slices.Contains(rebuildableParts, part) {
			return true
		}
	}
	return false
}

// rebuildableRegex is rebuildableIgnored as an extended regular expression
// for grep -E, for clean.sh's re-check on the device.
func rebuildableRegex() string {
	quote := func(list []string) string {
		q := make([]string, len(list))
		for i, s := range list {
			q[i] = regexp.QuoteMeta(s)
		}
		return strings.Join(q, "|")
	}
	return `(^|/)(` + quote(rebuildableParts) + `)(/|$)|(^|/)(` + quote(rebuildableEnds) + `)$|\.pyc$`
}
