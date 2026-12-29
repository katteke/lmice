# Install lmice

Contents: [Quick install](#quick-install) · [1. Build tools](#1-build-tools) · [2. Build and install the packages](#2-build-and-install-the-packages) · [Programs lmice runs](#programs-lmice-runs) · [Arch Linux and Omarchy](#arch-linux-and-omarchy) · [3. The first hour](#3-the-first-hour) · [4. The GUI](#4-the-gui) · [5. Check an install](#5-check-an-install) · [6. What lmice adds to a machine and how to remove it](#6-what-lmice-adds-to-a-machine-and-how-to-remove-it)

This page takes you from a pre-built release or source code to a working lmice and a fleet of two machines.

Status: signed pre-built releases of `lmice` for Linux (`x86_64`), macOS (`arm64`), and Windows (`x86_64`) — plus the optional `micedale` web GUI for Linux (`x86_64`) — are published on [GitHub Releases](https://github.com/katteke/lmice/releases).
The one-line installer downloads only the build for the machine it runs on, verifies its minisign signature against `lmicego/release-signing.pub` and its SHA-256 checksum, and installs into your home folder without root or administrator.
Building from source (Debian 13, Ubuntu 24.04, and Arch Linux tested; [Arch Linux and Omarchy](#arch-linux-and-omarchy)) is documented below.

## Quick install

Linux (Debian, Ubuntu, Arch, WSL) and macOS (Apple silicon):

```sh
curl -fsSL https://lmice.net/install.sh | sh
```

Windows (PowerShell; installs native `lmice.exe` in `%USERPROFILE%\.lmice`, no WSL, no administrator):

```powershell
irm https://lmice.net/install.ps1 | iex
```

To download and verify an archive manually from [GitHub Releases](https://github.com/katteke/lmice/releases):

```sh
minisign -Vm lmice-VERSION-TARGET.tar.gz.sha256 -p lmicego/release-signing.pub
sha256sum -c lmice-VERSION-TARGET.tar.gz.sha256
```

To uninstall a home-folder install later (your settings move into `~/lmice-removed-DATE`):

```sh
lmice uninstall -y        # or: curl -fsSL https://lmice.net/uninstall.sh | sh
```

## 1. Build tools

The CLI needs Go 1.25 or newer. With the default `GOTOOLCHAIN=auto`, the distribution’s Go command downloads the toolchain requested by `lmicego/go.mod` and `micedale/go.mod` on the first build.

On Debian 13, run:

```sh
sudo apt install build-essential ca-certificates curl git golang-go
```

On Ubuntu 24.04, `golang-go` is 1.22, and `golang-1.24-go` is in the archive.
Run:

```sh
sudo apt install build-essential ca-certificates curl git golang-1.24-go
export PATH="/usr/lib/go-1.24/bin:$PATH"
```

## 2. Build and install the packages

Run:

```sh
git clone https://github.com/katteke/lmice && cd lmice
packaging/debian/build-debs.sh --build linuxmice-cli linuxmice-gui
sudo apt install ./dist/linuxmice-cli_1.0.0_*.deb ./dist/linuxmice-gui_1.0.0_*.deb
```

`--build` builds the release binaries first, without this machine's paths in them.
apt installs what the packages depend on (the table in [Programs lmice runs](#programs-lmice-runs)).

| Package | Installs |
|---|---|
| `linuxmice-cli` | `/usr/bin/lmice` and `/usr/bin/lmice-go` (a link to lmice), `/usr/libexec/linuxmice/lmice-root`, the component files and the bootstrap scripts |
| `linuxmice-gui` | `/usr/bin/micedale` (the GUI) and a user unit, `/usr/lib/systemd/user/micedale.service`, off until you turn it on |

To install without packages, run the same `--build`, then:

```sh
install -D -m 755 target/release/lmice-go ~/.local/bin/lmice
ln -s lmice ~/.local/bin/lmice-go
install -D -m 755 -t ~/.local/bin target/release/micedale
```

Then install the programs below with apt yourself.

To remove the packages, run:

```sh
sudo apt remove linuxmice-gui linuxmice-cli
```

What lmice wrote for you stays:

- `~/.config/linuxmice`: the fleet folder, settings, the GUI's token
- `~/.local/state/linuxmice`: its own SSH key, the change log

## Programs lmice runs

`linuxmice-cli` depends on the first five rows and recommends systemd and sudo.
The commands named use the rest.

| Program | Package | Used by |
|---|---|---|
| `ssh`, `ssh-keygen` | openssh-client | everything that reaches another machine; `fleet join` makes lmice's own key |
| `ss` | iproute2 | `ports` and `describe` (what listens) |
| `ps`, `free` | procps | `health`, `services`, `describe`, `space` |
| `git`, `rsync` | git, rsync | `fleet join` checks both on each machine; `sync`, `workspace carry`, `tools` |
| `curl` | curl, ca-certificates | `cve`, `vault http`, the install test |
| `systemctl`, `journalctl` | systemd (recommended) | `services`, schedules, the GUI's user unit |
| `sudo` | sudo (recommended) | changes as root |
| `sshd` | openssh-server | on every machine the fleet reaches; not on the one you run lmice from |
| `age` | age | `vault` (off on a fresh install) |
| `minisign` | minisign | checking and signing releases |
| `docker` | docker.io or Docker's own | containers in `services`, `ports` and `describe` |
| `tailscale` | Tailscale's own | `tailnet`, and the GUI on a tailnet; not needed otherwise |

## Arch Linux and Omarchy

lmice reads and changes an Arch Linux machine, and Omarchy (Arch with Hyprland), as it does a Debian or Ubuntu one.
A machine is of the Arch family when `/etc/os-release` says `ID=arch`, or `arch` is among the words of `ID_LIKE`.
It is Omarchy when its `ID` is `omarchy` or the `omarchy` command is there.
On Arch, `openssh`, `iproute2`, `procps-ng`, `git`, `rsync` and `curl` are the packages of the table above, and `pacman-contrib` brings `checkupdates`.

| Command | On Arch and Omarchy |
|---|---|
| `describe` | Packages asked for by name: the names given to `pacman -S` in `/var/log/pacman.log` after the machine was made, still installed by name (`pacman -Qqe`). Packages from outside the repositories (`pacman -Qqm`). `IgnorePkg` and `IgnoreGroup` from `/etc/pacman.conf`, and its repositories beyond Arch's own. Changed config files: pacman's backup files against the sums in `/var/lib/pacman/local`. Files under `/etc` no package owns: against pacman's file lists. Package changes: pacman's transactions in its log. A reboot is due when no installed kernel is the running one, or Omarchy left `~/.local/state/omarchy/reboot-required`. |
| `tweaks` | A package item is there when `pacman -Q` knows it; an `IgnorePkg` entry is an item of its own. |
| `health` | The waiting reboot as `describe` judges it, since the newest kernel came; held packages are `IgnorePkg`. |
| `cve` | Judged from the CVE record at cveawg.mitre.org, as Arch's own security tracker is not kept up to date: the running kernel against the fixed version the record names for its series, a fixed kernel installed and not booted as a reboot, a package whose pacman name is a product the record names against its versions. |
| `servers`, `servers update` | Pending updates from `checkupdates`, which reads its own copy of the package lists. The update is `omarchy update -y` on Omarchy (its snapshot and migrations; it stops a plain `pacman -Syu`), run as the account itself, and `pacman -Syu` on Arch. |
| `org` | On Omarchy, `org fix security-updates` requires standing passwordless sudo and schedules the full update nightly. A rebuild drill leaves the timer off. The check looks for an enabled `lmice-omarchy-update.timer`. Check the last run separately and plan any required reboot. Plain Arch has no such fix. The screen lock check accepts a running `hypridle` without testing its idle actions. |
| `intrusion` | System programs against their packages with `pacman -Qkk`: a changed size or checksum counts, a backup file or a changed time alone does not. Setuid files against pacman's file lists. |
| `restarts` (in `services logs` and `events`) | Package runs from pacman's log. |
| `https apply` | Installs `nginx` with `pacman -S --needed`; a fresh install gets an `nginx.conf` that reads only `conf.d` (the package's kept as `.bak-DATE`), and an `nginx.conf` without `include /etc/nginx/conf.d/*.conf;` gets that line in its `http` block. `https acme` still installs certbot with apt only. |
| `display` | Under Hyprland the virtual screen follows the real ones with `hyprctl` (see decision 0072). |
| `rootuse` | Judges `pacman` lines (`-Q`, `-Ss`, `-Si` read; `-S`, `-Syu`, `-R`, `-U` change), `checkupdates` as a read and `omarchy update` as a change. |
| `deps` | Arch's own packages are not read: OSV keeps no advisory list for Arch. Apps' packages and containers are read as anywhere. |

lmice never refreshes the package lists without upgrading the system with them (`pacman -Sy` then `pacman -S`): Arch does not support that partial upgrade.
Where an install from the lists as they are fails, the error names the whole update.
`lmice server setup` knows only Linux with apt and says so on Arch.

## 3. The first hour

Run:

```sh
lmice --version
lmice guide            # every task and its command
lmice describe         # this machine: what it is for, who logs in, what runs, what was changed
lmice health
lmice attention        # what needs you; the first run can take a minute
```

`lmice attention` checks once when you run it.
`lmice attention schedule on` makes it check on its own.

A fresh install runs the core only.
Every other part (inventory, backups, servers, the vault, ...) is a module, off until you switch it on.
So is each machine you join.

| Command | Does |
| --- | --- |
| `lmice modules` | lists the modules |
| `lmice modules on ID -n` | shows what one brings: its commands, checks, pages and what runs on its own |
| `lmice modules on ID` | switches it on |

A machine's name in lmice is its host name.
`lmice describe` prints it on its first line, and `-d NAME` (`--device NAME`) means that machine.

### The fleet folder

The fleet folder, `~/.config/linuxmice/fleet`, holds your settings, each machine's description and the record of changes made by hand.
It is a git repository.
A fresh install has none.
Make it once:

```sh
lmice fleet standalone --local -y
```

`--local` marks this machine's data as staying on it: lmice reads and sets the machine, and copies none of its files elsewhere.

The fleet file in that folder is `NAME.toml`, with NAME this machine's name.
It has one `[[device]]` table per machine.
Its `does = "..."` line is the description `lmice describe` shows.
Add a table for a machine you join to describe it too:

```toml
[[device]]
name = "laptop"
does = "The laptop I travel with"
```

### Record a change made by hand

When you change a machine yourself (a config file, a package, a unit), give the change a name and a reason, so `lmice tweaks` explains it later:

```sh
lmice tweaks -d NAME      # what differs from a stock install, and what nobody explained yet
lmice tweaks note motd -d NAME --what "A welcome line in /etc/motd" --why "So a login shows which machine it is" --path /etc/motd -y
```

The note is committed in the fleet folder (`tweaks/NAME.toml`).
Without the fleet folder, `lmice tweaks` still reads the machine, and `note` tells you to make the folder first.

### A second machine

A fresh install is a fleet of one: this machine.
The second machine needs:

- an SSH server running
- an account you can log in to
- `git` and `rsync`; the join checks them and prints the install command when they are missing

Add it:

```sh
lmice fleet join laptop --target USER@HOST   # in a terminal it asks yes, then that account's password once
lmice health --fleet
lmice fleet exec laptop -- uptime
```

The join copies this machine's lmice to `~/.local/bin` there when the machine has none.
It ends with `Verdict: READY`.
It also lists commands for moving your work to the new machine.
Those are for when you want that, not a step of joining.

lmice signs in with its own key (`~/.local/state/linuxmice/fleet/id_ed25519`), not yours.
On a server that takes keys only, the join says so.
Authorize that key first, then join again:

```sh
ssh-copy-id -i ~/.local/state/linuxmice/fleet/id_ed25519.pub USER@HOST
```

Without a terminal (a script, an agent), the join needs `-y` and a key it can already sign in with.

#### Fleet settings applied at join

These `[fleet]` settings in the fleet file act on each machine that joins:

| Setting | Effect at join |
| --- | --- |
| `sleep = "never"` | Keeps the machine awake while it is plugged in (`lmice power sleep never` on Windows, macOS or a supported Linux desktop), so a PC without a monitor or keyboard does not drop off the network asleep. Linux needs an active supported desktop session; an unsupported system gives a warning. |
| `screen_minutes = 5` | Turns the screen off after five minutes while plugged in. Values from 1 to 1440 set the timeout; zero or an absent setting leaves it alone. Locking stays separate. |
| `debloat = "essential"` | On a Windows PC, applies that `lmice debloat` level (`lmice debloat apply --level essential`): telemetry, ads and promoted apps off, and Edge and OneDrive kept from starting at sign-in. Each item is recorded and put back with `lmice debloat undo`. |
| `debloat = "extra"` | Applies the level `extra`. Uninstalling OneDrive is a separate item of that level, which the join applies only when the fleet file names it. |
| `display = "virtual"` | On a Windows PC with no monitor attached, adds a virtual one (`lmice display virtual on`), so a remote desktop shows a full screen. A PC with a monitor attached gets none, since a second, virtual screen would extend its desktop; the join gives the command for when the monitor is gone. |

- At join, Linux and Windows skip the display timeout when only virtual screens or no screens are attached. A physical screen alongside a virtual one still gets the system-wide timeout. An unreadable display count gives a warning. macOS uses the configured default. Joining checks once. After attaching a screen later, use the explicit power command.
- Use `lmice power screen -d D -n` to preview the five-minute AC default on an existing device. Supply minutes or `never` to override it. Windows and macOS use the active power plan and pmset respectively. Cinnamon needs a running user session. On a Mac, `lmice power screen --battery -d D` separately selects three minutes on battery.
- Locking is separate. `lmice power lock 5 -d D` enables Cinnamon's five-minute session lock on all power sources. `lmice power lock screen -d D` on an unmanaged Windows desktop with no inactivity policy requests lock on display power-off and a 24-hour input limit after restart. Preview with `-n` and apply with `-y`.
- A device whose own entry says `sleep = "own"`, `debloat = "own"` or `display = "own"` keeps its own settings for that one. Either `sleep = "own"` or `display = "own"` also exempts it from `screen_minutes`.
- On one PC, `lmice debloat apply onedrive-removed` uninstalls OneDrive.
  Its undo reinstalls OneDrive with winget.
  Over SSH winget often does not run; the undo then gives the command to type at the PC.
- The sleep, screen, debloat and display steps cannot fail the join: a step that did not work is a warning with its command.

### Windows machines

A Windows PC joins through the Windows install line, which comes with the first release.
After one administrator prompt, the line:

1. turns on Windows' own OpenSSH Server, keys only
2. lets SSH in only from the fleet's own networks

The fleet's own networks are the fleet file's `[fleet] networks`: private IPv4 networks separated by commas, such as your LAN or the WireGuard network `lmice server` makes:

```toml
[fleet]
networks = "192.168.1.0/24"
```

When that line names none, the PC answers the tailnet's addresses only (Tailscale's `100.64.0.0/10`).
Without Tailscale, set `[fleet] networks` before a Windows PC joins, or the machine you run lmice from cannot reach it.

## 4. The GUI

micedale runs as you and shows your `lmice`.
It listens on loopback only unless told otherwise.

Start it:

```sh
micedale serve                                   # http://127.0.0.1:7347
micedale token                                   # paste it on the sign-in page
systemctl --user enable --now micedale.service   # or as your user service
```

Settings live in `~/.config/linuxmice/micedale.env` (mode 0600, made on first start).

micedale itself always listens on port 7347, on loopback by default.
A front that adds HTTPS (Caddy, nginx, or Tailscale Serve on a tailnet) listens on a port of its own and passes each request on to `127.0.0.1:7347`.
These docs use 7346 for that front, for example:

```sh
sudo tailscale serve --bg --https=7346 http://127.0.0.1:7347
```

Browsers on other machines then open `https://HOST:7346`, and micedale stays on loopback.

- **From another machine:** run `ssh -L 7347:127.0.0.1:7347 HOST`, then open `http://127.0.0.1:7347` here.
  Nothing listens beyond loopback there.
- **On a LAN:** set `MICEDALE_LISTEN=0.0.0.0:7347` in that file.
  micedale then answers loopback and private addresses only (`MICEDALE_SCOPE`), and every view and action needs the token or a signed-in browser.
  Plain HTTP carries the token unencrypted.
  On a shared network, put HTTPS in front (Caddy or nginx on the same machine, to `127.0.0.1:7347`) and keep micedale on loopback.
- **Changes from the GUI** are off until `MICEDALE_ACTIONS=1`.

## 5. Check an install

`tools/install-test.sh` builds the packages and runs everything above in clean `debian:13` and `ubuntu:24.04` containers, one line per check.
`--from-source` builds inside each clean container with the commands of sections 1 and 2 instead.
`tools/install-test-arch.sh` builds this checkout and runs the reads that differ on Arch in two clean `archlinux:latest` containers, one joined to the other.
`tools/install-test-arch-systemd.sh SITE MICEDALE` installs lmice from an install site's signed release with its own `install.sh` in an `archlinux:latest` container with systemd, then checks the systemd user units (linger, the GUI's `micedale.service`, the `lmice-tools` timer) and Omarchy's update with a stand-in `omarchy` command.

## 6. What lmice adds to a machine and how to remove it

An install is small and stays in your home folder; it takes over nothing.
Nothing runs by itself afterwards: no timer, service, login item or scheduled task, and no SSH server is installed, until you turn one on (`lmice schedules on NAME`, `lmice tools schedule on`, `lmice link on`, ...).
Each such switch is a command that says what it starts.

| Way in | What it adds |
|---|---|
| The install line, Linux and macOS (after the first release) | `~/.local/opt/lmice/VERSION` (the programs) and its links `lmice`, `lmice-go` in `~/.local/bin`; with products picked, `~/.local/opt/NAME` and their links the same way |
| The install line, Windows (after the first release) | `%USERPROFILE%\.lmice` (lmice.exe), that folder on your PATH, a Start menu entry and an entry in Settings, Apps |
| Joining a fleet | the fleet's SSH key in `~/.ssh/authorized_keys`; on Windows, after one administrator prompt, the key in Windows' own SSH server and that server where it was missing, or, where it was there, two lines of its `sshd_config` (the file before kept as `sshd_config.bak-DATE`) and its firewall rule narrowed to the fleet's own networks (see [Windows machines](#windows-machines)) |
| Using it | settings and the fleet folder in `~/.config/linuxmice`, keys and the change log in `~/.local/state/linuxmice`, a cache in `~/.cache/linuxmice` |
| Only when you ask | timers and services (`lmice schedules`), lmice's root helper (`lmice root install`), settings of the machine itself (`lmice harden`, `lmice ssh keys-only`; `lmice tweaks` lists each) |

lmice writes down what it added in `~/.local/state/linuxmice/added.txt`: each program it placed and each key it let in.
It finds its jobs by their names.

On Windows the machine's part is in `%ProgramData%\LinuxMice\added.txt`.
It records each key, the SSH server lmice installed, and how the `sshd_config`, the firewall rule and the ssh-agent service were before lmice changed them.
The removal reads it only when an administrator owns the file.
It puts each item back only while it is still as lmice left it.

One command takes lmice off again, the same on every system:

```sh
lmice uninstall -n      # every item it would take off, keep or leave; nothing changes
lmice uninstall -y      # take lmice off this machine
```

After the first release, the install site also offers the same removal without lmice at hand: a `curl ... | sh` line on Linux and macOS, an `irm ... | iex` line on Windows.
On Windows, Settings, Apps, lmice, Uninstall does the same.

The removal:

- stops and turns off lmice's jobs
- removes its programs and links; a file of yours a link replaced goes back
- removes the SSH keys it let in; the file before is kept as `authorized_keys.bak-DATE`
- never deletes your settings: the fleet folder, keys and change log move into one folder, `~/lmice-removed-DATE`, and it prints the one command that deletes that folder
- names, with the command that takes it off, what needs root or lives elsewhere: lmice's root helper, the system package (`sudo apt remove linuxmice-cli`), a deploy key on a repository host, and settings made at your command (`lmice tweaks` names how to take each back)

Run again, it finds nothing.
The GUI shows the same list for each device (What lmice added), read-only: the removal is a command run at the machine itself.
