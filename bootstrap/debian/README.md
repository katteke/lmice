# Machine bootstrap

Status: internal pre-package dogfood compatibility tool. It is not the
LinuxMice OS installer and its supported applications or paths are not product
defaults.

This is the additive, declarative first-boot layer for Linux Mint 22.x
(`zena`, Ubuntu `noble` base) with the Cinnamon desktop, and also accepts
Debian 13 (`trixie`). It makes a clean machine feel ready for ordinary
work — Mint-like comfort through Mint/Ubuntu packages — without turning a
workstation into a server or copying private runtime state into LinuxMice.

The commands below run the bootstrap itself. A change needs `-y` (`--yes`
works too); without it a command shows what it would do. `capture -y`
creates a missing profile only. Once desired state exists, edit it explicitly; capture never replaces it from a partial machine observation.

It owns:

- Debian package roles;
- opt-in official repositories for Brave, Tailscale, and mise;
- a mise-managed polyglot toolchain;
- explicit GitHub repository restoration;
- components: each a tool's plain name, installed from its signed release
  through lmice, or by its checkout's own `install.sh`;
- Cinnamon menu and panel pins;
- Cinnamon panel height and window-grouping policy;
- allowlisted shell PATH additions plus GTK theme/icon preferences;
- explicit desktop autostart declarations for tray applications; and
- read-only planning, inventory, and doctor commands.

It does not own application services, databases, `.env` files, browser
profiles, or backups. Plugroot remains the service/state deployment layer.
A separate repository-hygiene tool can guard repositories and never commits or
pushes. Its units install disabled until policy assigns it as the one warning or
fetch scheduler for that user and endpoint.

## Before reinstalling

Never erase both copies of a working environment at once. Git restores only
tracked commits. First make and verify an off-device backup of every declared
`data` path, service database, `.env` file, SSH key, browser profile that is
actually needed, and any repository with no remote or unpushed commits.

Capture a starting profile from an existing machine:

```sh
bootstrap/debian/linuxmice-bootstrap inventory
```

Review it, add the non-Git `data` boundaries, and keep the real profile in the
ignored `private/bootstrap/` directory or another encrypted backup.
Inventory automatically marks dirty repositories and repositories without a
GitHub remote as `data` too, because cloning cannot reproduce their local work.

Check and copy those declared paths to an encrypted mounted disk or an SSH
destination without deleting anything:

```sh
bootstrap/debian/linuxmice-bootstrap data-check private/bootstrap/workstation.profile
bootstrap/debian/linuxmice-bootstrap data-sync \
  private/bootstrap/workstation.profile \
  user@backup-host:machine-backup/ \
  -y
```

The destination receives a home-relative tree such as
`Documents/example-data`. Restore that tree into the new home only after
reviewing it. `data-sync` is a transport copy, not backup retention,
encryption-at-rest, or an application-consistent database snapshot. Use
Plugroot's encrypted emergency export for its service state and stop or
snapshot writable databases as their documentation requires.

On the replacement device, `linuxmice-bootstrap apply PROFILE -y` runs the
declared foundation phases, and `linuxmice-bootstrap data-restore PROFILE
DIRECTORY -y` restores only declared paths. Restore is additive: it never deletes destination entries or
replaces files that already exist on the target. A checksum preflight detects
different existing entries and fails before writing anything so conflicts stay
visible for operator review instead of silently choosing a winner. Declared
source, backup, and target paths may not traverse symbolic links; a directory
containing symlinks needs a narrower reviewed declaration.

## Managed workplace pilot

For a small organization, start with the synthetic
[`profile.enterprise-pilot.example`](profile.enterprise-pilot.example) and copy
it into ignored private state after completing the compatibility review. It
provides a repeatable Cinnamon workstation baseline; it does not enroll a
device, create employee accounts, install a control plane, or configure a
collaboration provider.

The customer-safe sequence is:

1. preserve the existing Windows device and make/verify an off-device backup;
2. install the approved Mint-compatible base on one disposable or replaceable
   endpoint;
3. inspect the profile and apply it with this bootstrap;
4. create a named local desktop account and verify the customer's real browser,
   office, printer, VPN, and line-of-business workflows;
5. install the LinuxMice package set only from the reviewed internal artifact;
6. record the endpoint asset in the fleet file; and
7. repeat on the pilot ring only after backup, recovery, and compatibility
   evidence is accepted.

The pilot's earlier control plane (an enrollment hub and endpoint daemon) is
retired; a fleet is managed from its controller with `lmice fleet`. Do not
present the profile as a finished lmice ISO or enterprise management product:
a pilot passes on the evidence of the steps above, endpoint by endpoint.
When a profile declares private data, `apply -y` refuses to continue without
`--backup`; LinuxMice does not silently build a partial workstation.

## First boot

On a fresh Mint 22.x (or Debian 13) machine, clone LinuxMice, inspect the
profile, and apply one phase at a time. Mint installs the Cinnamon desktop
already; the `system` phase reconciles the remaining role packages:

```sh
bootstrap/debian/linuxmice-bootstrap plan private/bootstrap/workstation.profile
bootstrap/debian/linuxmice-bootstrap apply private/bootstrap/workstation.profile -y --phase system
bootstrap/debian/linuxmice-bootstrap apply private/bootstrap/workstation.profile -y --phase tools
gh auth login
bootstrap/debian/linuxmice-bootstrap apply private/bootstrap/workstation.profile -y --phase repos
bootstrap/debian/linuxmice-bootstrap apply private/bootstrap/workstation.profile -y --phase components
bootstrap/debian/linuxmice-bootstrap apply private/bootstrap/workstation.profile -y --phase desktop
bootstrap/debian/linuxmice-bootstrap doctor private/bootstrap/workstation.profile
```

The same profile is safe to reapply. Existing repositories are kept in place;
non-repository collisions fail closed. Services and secrets require a later,
explicit Plugroot restore/apply.

## Managed user services and workspace mirrors

Long-running user applications (`linuxmice-user-service`) and application
workspaces copied between devices (`linuxmice-workspace-mirror`) have their
own page: [services-and-mirrors.md](services-and-mirrors.md).

## Roles

- `workstation`: Cinnamon desktop, media, office, networking, SSH, snapshots
  (timeshift), firewall (ufw), and desktop basics.
- `development`: compilers, Git/GitHub, Python bootstrap tooling, GUI QA
  dependencies, and operator utilities.
- `laptop`: battery management (tlp) for portable endpoints.
- `server`: native Docker/Compose and headless service basics (Mint/Ubuntu
  `docker.io`).

A mixed-use dogfood endpoint may combine workstation, development, and server
roles. A portable endpoint should generally use `workstation`, `development`,
and `laptop`. Organization profiles select roles explicitly.

## Repositories

`repo <owner>/<name>` clones into `$REPO_ROOT` (the internal schema-1 dogfood
default is `~/Documents/github`; explicit profiles should declare their root)
via `gh`. Repositories from other remotes use a source prefix and clone into
`~/Documents/<source>`:

```sh
repo github/example/project      # ~/Documents/github/project (gh)
repo gitlab/example/project      # ~/Documents/gitlab/project (git@gitlab.com)
repo forgejo/example/project     # ~/Documents/forgejo/project (forgejo-url)
forgejo-url ssh://git@forgejo.example.org:2222
```

`inventory` emits the right form per remote; repositories without a remote
become `data` lines because cloning cannot reproduce them. The forgejo source
has no default: a profile with a `forgejo/` repository names its Forgejo with
`forgejo-url` (`ssh://git@HOST[:PORT]` or `https://HOST[/PATH]`), and clones
`FORGEJO-URL/owner/name.git`. `inventory` reads it back from the remotes of the
checkouts under `~/Documents/forgejo`.

## Pins

`pin <desktop-file-id>` adds an application to the Cinnamon menu favorites and
the grouped-window-list panel. Existing favorites and panel pins are preserved;
LinuxMice appends only missing declared entries. Apply fails when the launcher
or panel applet configuration does not exist rather than claiming a pin that
is not visible.
Any application's launcher file name is accepted (letters, digits, `.`, `_`
and `-`, ending in `.desktop`), such as `nemo.desktop`,
`org.gnome.Terminal.desktop`, `libreoffice-writer.desktop`, `vlc.desktop`,
`firefox.desktop` (Mint/Ubuntu) or `firefox-esr.desktop` (Debian); nothing is
pinned unless the profile says so. `inventory` lists every favorite that is
also pinned in the panel and installed.

Pins are applied per user by the `desktop` phase and remain editable in the
Cinnamon GUI afterwards. `doctor` verifies the launcher, menu favorite, and
persisted grouped-window-list state. The desktop phase does not reload or
restart the live Cinnamon shell; active sessions remain untouched. Updated
panel policy takes effect at the next Cinnamon session start or after a
deliberate operator-controlled Cinnamon restart.

When a profile pins `org.gnome.Terminal.desktop`, the desktop phase also writes
a LinuxMice-owned per-user launcher override under
`~/.local/share/applications/`. It keeps the distro launcher untouched, uses
the absolute `/usr/bin/gnome-terminal` entrypoint, clears inherited
terminal-screen D-Bus context, and disables desktop startup notification for
this launcher. GNOME Terminal is a persistent D-Bus-backed application, and a
Cinnamon session started from a terminal can inherit a stale
`GNOME_TERMINAL_SCREEN` value; clearing that context prevents the requested
window from being sent to a dead screen object or waiting behind a pending
startup notification. The override exposes the same `New Window` action as
the packaged launcher; unmanaged existing files are never overwritten, and
`doctor` reports the handoff state explicitly.

## Desktop policy

`panel-height <pixels>` declares a Cinnamon panel height from 20 through 200
pixels. `group-windows true|false` declares whether the Cinnamon
grouped-window-list combines windows by application. Both are optional so an
organization can preserve its own desktop defaults. `inventory` captures a
single consistent current value and `doctor` verifies the declared state.

`panel-icon-size` controls Cinnamon's left and center full-color icon zones.
Cinnamon accepts `auto`, `16`, `22`, `24`, `32`, or `48`; `auto` asks Cinnamon
to choose its nearest standard size for the current panel height.

`shell-path ~/.local/bin` writes one managed, idempotent shell fragment at
`~/.config/profile.d/linuxmice.sh`. The allowlist is currently
`~/.local/bin`, `~/.bun/bin`, and `~/.grok/bin`; each target directory must
exist for doctor to pass. This centralizes command discovery without owning
aliases, completions, secrets, or vendor-generated shell initialization.
When `external mise` is selected, the tools phase applies the repository-owned
`mise.toml` and locked `mise.lock`, then creates safe, LinuxMice-owned links
for the managed toolchain (`node`, `python`/`python3`, `go`, `bun`, `cargo`,
`rustc`, `flutter`, `dart`, and `uv`, plus available helper commands) under
`~/.local/bin`. A profile that selects mise should therefore include
`shell-path ~/.local/bin`; a conflicting existing path fails closed instead of
being overwritten. The current lockfile targets Linux x64. Adding another
target requires generating and reviewing its locked artifacts before that
target is supported.
Omitting `shell-path` leaves an existing fragment unchanged; an unmanaged
fragment at the target path causes apply to fail rather than overwrite it.

`gtk-theme` and `gtk-icon-theme` set values through the GNOME/GTK compatibility
interface schema, which native GTK applications read on supported Mint and
Debian sessions. The current allowlist is `Mint-Y` and `Adwaita`. These are
configuration views only: they never install themes, change Cinnamon panel
policy, or replace user-owned overrides.

## Components

`component NAME` names a tool by the plain name `lmice tools` lists. A tool
lmice releases is installed from its signed release (`lmice tools install
NAME`, which also keeps it updated); devices install releases and never build
them. Otherwise the repository's own `install.sh` in the checkout root runs,
and a component with neither is skipped with the reason, as are all of them
when lmice is not installed yet (its install line comes first). lmice's own
application launcher is lmice's (`lmice signin app`).

## Tray autostart

`autostart fluttairbar.desktop` explicitly enables the installed fluttAIrbar
release at login. It appears as a small clickable system-tray icon rather than a
grouped-window-list pin. Ordinary fluttAIrbar launches do not silently change
this preference. `autostart-disabled fluttairbar.desktop` writes a standard
per-user `Hidden=true` override instead of deleting a same-named system or user
launcher, and does not terminate an already running process. The profile,
`inventory`, and `doctor` expose the configured state without reading provider
credentials or usage data.


## Extending the bootstrap

Every part of the profile language is a small, stable list:

- **New role**: add `roles/<name>.packages` (one package per line,
  `#` comments allowed). It becomes usable as `role <name>` immediately;
  package availability is verified against the trixie index.
- **New external repository**: add the vendor's official keyring + `.sources`
  as an `install_<name>()` function in `linuxmice-bootstrap`, a `doctor`
  command check, and an allowlist entry in `parse_profile`. Never pipe a
  downloaded script into a shell; install only through the vendor's signed APT
  repository.
- **New pin**: add the desktop-file id (e.g. `my-app.desktop`) to the `pin`
  allowlist. The desktop file must exist at
  `~/.local/share/applications/` or `/usr/share/applications/` for the panel
  to find it.
- **New tray application**: add a narrowly allowlisted `autostart` value, a
  deterministic XDG entry owned by LinuxMice, and a structural `doctor` check.
  Do not treat a tray icon as a grouped-window-list pin.
- **New component**: nothing to add here. A tool with a component file and a
  release recipe in lmice installs through `lmice tools install`; any other
  repository ships an `install.sh`. Services and secrets stay with each
  project's own deployment; an installer's units stay disabled until a policy
  enables them.
- **New toolchain**: edit `mise.toml` (mise minimum version and per-tool
  pins), regenerate and review `mise.lock`, then update the bootstrap's
  command exposure and doctor checks if the tool needs a new entrypoint.
  `external mise` copies both files to the LinuxMice-owned
  `~/.config/mise/` namespace and applies them without replacing a user's
  normal `~/.config/mise/config.toml`.

The profile language itself is intentionally line-oriented; changing it means
editing `parse_profile` plus the `plan`/`doctor` output. Keep it that simple
until the native Rust implementation replaces the Bash bootstrap (0025 review
trigger).

## Agent tools and configuration

`external opencode`, `external pi`, and `external codex` install the OpenCode,
Pi, and official Codex CLI harnesses
through `bootstrap/agents/linuxmice-agent-tools`. `external hermes` is a
vendor-managed Hermes Agent installation: LinuxMice verifies the `hermes`
command and inventories it, but does not execute a remote shell installer or
copy Hermes profiles, credentials, sessions, memories, or skills into the
repository. For the npm-managed harnesses, apply enforces an npm supply-chain
age gate: packages published less than `LINUXMICE_AGENT_MIN_AGE_DAYS` (default
14) days ago are refused unless `--allow-fresh` is passed explicitly. The
installer uses the exact top-level package version whose age passed the gate;
the gate does not inspect transitive dependency ages. Codex is installed from
the official `@openai/codex` package.

Agent configuration is per user, not part of the profile: `opencode.json`
provider options and Pi settings live under `~/.config/opencode` and
`~/.pi`. Declare them with `data` directives if you want them copied to a new
device, but never put auth tokens in profiles — log in per device instead
(`gh auth login`, `opencode auth login`, or `hermes setup`). Hermes Bot Mode is
provided by the installed Hermes Desktop application; LinuxMice only owns the
external-command boundary and leaves the Bot roster and profile data in
Hermes's own per-user state.

LinuxMice installs isolated agent harnesses and may create their minimal
safety defaults, but it does not inventory or rewrite provider keys, sessions,
or other private harness runtime state.

## Safety contract

- `plan`, `doctor`, and `inventory` are read-only; none of them writes files,
  changes desktop settings, stops processes, or reconciles packages.
- `data-check` is read-only; `data-sync` is additive and requires `-y`.
- `apply` requires both an explicit profile and `-y`.
- Apply supports Linux Mint 22.x (noble base) and Debian 13 (trixie), and
  refuses other releases or derivatives.
- No package is purged and no existing checkout is pulled, reset, or deleted.
- External APT repositories are individually opt-in.
- The managed mise toolchain consumes the reviewed `mise.lock`; bootstrap uses
  `mise install --locked` and `mise exec --locked`, so missing or unreviewed
  target artifacts fail closed. Lock generation is a maintainer/release step,
  not an implicit endpoint download.
- Existing vendor keyring and source-list paths are preserved rather than
  overwritten by bootstrap; inspect them before changing an external source.
- Vendor shell installers are not piped into a shell.
- Component installation creates per-user binaries, bundles, and launchers; it
  refuses differing unmanaged paths, does not enable services, and leaves
  user-owned data alone. Desktop autostart remains an explicit profile value.
- Omitted desktop and shell settings remain unchanged; disabled autostart uses a
  standard per-user override rather than deleting or killing an application.
- Desktop apply never calls Cinnamon `ReloadXlet`, restarts the shell, or kills
  a process implicitly. Panel settings are validated and persisted for the next
  session boundary; live shell refresh is an explicit operator action outside
  the default bootstrap path.
- Profiles and tracked examples must not contain credentials or private state.
