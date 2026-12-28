# micedale: the lmice GUI

Every `lmice` view and action in a browser. Each page runs one `lmice …
-o json` and shows its answer; changes ask first and run as background
jobs. Go, standard library only (another program served this GUI
until 2026-11-01).

```sh
micedale serve [--listen ADDR]   # default 127.0.0.1:7347
micedale token                   # print this device's token (a person's terminal)
micedale token --new             # replace it; browsers signed in with the old one are signed out
micedale token --set < FILE      # take one (at least 32 characters)
micedale version
```

## Install and run

From the `linuxmice-gui` package (`/usr/bin/micedale`, and a user unit in
`/usr/lib/systemd/user/`), built as [docs/install.md](../docs/install.md)
describes:

```sh
systemctl --user enable --now micedale.service   # serves http://127.0.0.1:7347
micedale token                                   # paste it on the sign-in page
```

micedale itself listens on port 7347, on loopback unless `MICEDALE_LISTEN`
says otherwise. Reach it from another machine through `ssh -L`, on a LAN with
`MICEDALE_LISTEN` and the token, or behind an HTTPS front on the same machine
(Caddy, nginx, or Tailscale Serve on a tailnet), as in
[docs/install.md](../docs/install.md#4-the-gui). An HTTPS front listens on a
port of its own and passes requests to `127.0.0.1:7347`; the examples in
these docs use 7346 for it, for instance
`sudo tailscale serve --bg --https=7346 http://127.0.0.1:7347`. Tailscale is
optional.

Building from source instead, in this folder:

```sh
go build -o ~/.local/bin/micedale .
cp deploy/micedale.service ~/.config/systemd/user/
systemctl --user enable --now micedale.service
```

On a fleet, `lmice tools roll micedale` ships a new build to every machine
that has it.

## The desktop app

`lmice-app` (in `app/`, a Go module of its own) is the one
desktop GUI: it shows this GUI and optional `[bridge.app_tab]` integration UIs
in a native window over the running micedale, a remote URL, or an in-process
server on a free loopback port. `tools/app-build.sh` builds it for Linux,
macOS, and Windows.

## Signing in

Where the password sign-in (`MICEDALE_OIDC_*`) is set up, `/signin` shows
one main action, a Sign in with your password button (Sign in with NAME
when `MICEDALE_OIDC_NAME` names the sign-in service), since only it opens
the vault; the other ways in below sit under Other ways in (for a device or
a terminal). Without the password sign-in, the token comes first.
`/signin?view=VIEW` returns to the GUI's view VIEW after signing in; a name
that is not one of the GUI's own views returns to the default view. A
signed-out GUI page sends its view along.

Paste the device's token on `/signin` and the browser stays signed in for 30
days. Without the token: the page shows a code that `lmice signin CODE` (or
a signed-in browser) allows, and `lmice signin` opens the GUI already signed
in. `lmice signin --window` opens the LinuxMice app window at one address,
`/auth/link#CODE`: the page there takes the one-time code from after the `#`
and redeems it with `POST /auth/link`, so the browser keeps the window's
place from one sign-in to the next and the code is in neither the window's
name nor a server log. A direct loopback request that cannot come from a web page (no proxy
headers, loopback Host and Origin, JSON for changes) needs no sign-in; that
is how `lmice signin` asks for a link over SSH. Requests through Tailscale
Serve or nginx carry `X-Forwarded-For` and always need the session or the
token. Without signing in only the sign-in page, the empty page shell,
`/healthz` and the install site at `/install/` answer (its scripts and signed
builds, GET and HEAD only, the names `lmice tools installer build` writes;
the scripts check every build against lmice's release key).

All of these make a device session: anything running on the device can make
one (a local request, the token in the settings file), so it opens every
view and change but no secret. The vault (`/v1/vault`), allowing the
lmice Passwords extension, and changing the sign-in's password or
authenticator app once that is on need a person session: the password
sign-in (`MICEDALE_OIDC_*`) where the sign-in service's ID token says the
authenticator app was used too (`amr` with `mfa`, which lmidentityd sends),
or any password sign-in of an allowed account with
`MICEDALE_OIDC_PASSWORD_PERSON=1` (ADR 0107's addendum of 2026-12-01).

A closed Vault page says what opens it, with the Sign-in page's own
button. With `MICEDALE_OIDC_PASSWORD_PERSON=1` it says that the vault opens
only after signing in with the password, that the token, a code or `lmice
signin` open the other views but not the vault, and shows the button alone;
refusals name the password only. Otherwise, while the
account has no authenticator app, the sign-in service's own setup step (`lmice sso`'s
reminder, code `setup`) as a command to copy, `lmice identity setup --user
NAME` in a terminal on the device; then the button.
Below it, adding a secret from a terminal: `lmice vault add VAULT/NAME
--domain HOST` needs no authenticator app (it asks its approval, then reads
the secret at a hidden prompt), and a small form fills in the command's
names, never a secret. The page refreshes every 10 seconds and is drawn
again only when what it shows changed.

## Views and their cost

Each view is one `lmice … -o json`, kept in memory and on disk
(`DATA_DIR/views`, with the lmice build and the answer's schema) so a
restart answers at once. A view counts for 60 seconds, one that asks every
device for 5 minutes; an older answer is shown at once, whatever its age,
marked stale, while a fresh one is made in the background, one at a time
per view however many visitors ask. The page says how old the answer is
("updated 3 min ago"), asks for it again, further apart each time, until
it comes or micedale's 3-minute limit for a view passes, and draws it in
place then. A refresh that fails keeps the last answer: the page shows the
failure beside it, and the view is tried again a minute later at the
soonest. An answer an older lmice build kept is shown too, unless the lmice
installed now answers that view with another `schema_version`: then the
page says it is updating and waits for the new answer. lmice's own failure
(`{"error": …}`) is the view's error and hint, never kept. Only a view
never answered before is waited for.

While micedale runs, it makes the main pages' views again on a cycle of
their own (`warmCycle` in `internal/gui/warm.go`): Attention's record
every 5 minutes, the fleet views every 30 or 60 minutes, Attention first,
at most two at once, and nothing but Attention while the machine's load
is above its CPU count. A view answered within its cycle is not made
again, so a restart soon after the last one runs little lmice. On a fleet
of eleven devices the cycle costs about 90 CPU seconds an hour on the
server (about 2.5% of one CPU; `space --fleet`, the workspace map and
`deps --fleet` are two thirds of it). It is no timer of the system's: it
stops with micedale. The page's device name comes from `lmice gui` (about
50 ms). A view goes compact and gzipped to a browser that takes gzip
(Attention, about 190 KB, in about 20 KB), and one view is asked for once
at a time however many parts of the page want it. A kept view is encoded and
gzipped once until it changes (the 1.6 MB packages view in about 1 ms
instead of 130 to 180 ms). The fleet band at the top is served from its
last answer, also when that has expired, and looked up again behind; a
restart starts from the kept one. The sign-in accounts stay in memory
until a sign-in change clears them. The Vault page's
10-second refresh stops while its browser tab is hidden.

A part that cannot be shown says what happened, lmice's hint, Try again,
and its command to copy. A running job shows its command and its seconds
at the foot of the window. With `MICEDALE_ACTIONS` off, a notice at the
top gives the command that turns changes on, and a change's button
becomes its command.

Attention is read from its record: the page and its badge show what the
last regular run listed (`lmice attention last`, about 40 ms, asked again
after 10 seconds), with its age and whether a run is going on. The list
itself asks every device and takes a minute or more, so it runs only on
its 30-minute timer (`lmice attention schedule on`) and on the page's Check
now, which is that run started by hand (`lmice attention notify --wait`, a
change, so `MICEDALE_ACTIONS=1`). One run at a time: a second Check now is
the job already running, and a Check now while the timer's run goes on
waits for that run's record. Without any record the page says so and
offers Check now.

Network comes first on Attention: an item lmice marks `network` (a VPN
that broke or whose kill switch holds the internet off, a device with no
default route) is one sentence with its one button, above Now: Turn the
VPN off (`lmice vpn off -d D -y`, the internet the direct way again, the
VPN's files kept) or Restart the network service that lost the route
(`lmice services restart NetworkManager --device D`). The GUI is reached
over the tailnet, which keeps working while a device's internet does not.

The VPN page is `lmice vpn --fleet`: each device with lmice's VPN, its
state and each check (the internet's route, lmice's rules, the VPN
server's handshake, the LAN, forwarded ports, the tailnet, each other
WireGuard link, DNS) as ok, warn (not known) or broken. On a VPN lmice set
up, the kill switch is an on/off switch that runs `lmice vpn kill-switch
on|off -d D -y` after a confirmation that says the VPN restarts for a few
seconds, and Turn the VPN off runs `lmice vpn off -d D -y`; Read again is
`lmice vpn -d D`. A provider's app on Windows shows its steps. Setting a
VPN up stays a terminal's (`lmice vpn on -d D --config PATH`), since the
config never leaves the device.

The menu shows the pages opened most: Attention, Devices, Services,
Backups and Network. Every other page is under More pages, closed until
opened, grouped as Machines, Network and security, Your work, Hosting and
Organization. A search opens it while it shows matches, and a page under
it opens it when that page is shown. Every page keeps its `#PAGE` route.

The Network page opens with each device's internet: online or off, its
default route (Linux), its VPN and which way the internet goes through it,
and what Attention's last run marked `network` for it, the trouble first.
It reads `lmice health --fleet`, `lmice vpn --fleet` and `lmice attention
last`, and probes nothing itself. lmice's own WireGuard network (`lmice
net`) follows under its own heading, the way in when Tailscale is down.

Devices lists the devices that answer first. A device Tailscale says is
offline, other than the fleet's GUI device and release host, is off: it
is shown muted with the day it was last seen, last in the list, as
Attention's away list judges it. One that should answer and does not stays
red. Add a device is below the table, opened by its button or by
`#devices/add`.

On a device's Services, a service that is inactive while a timer of the
same name starts it says it waits for its timer, a static one that it
waits to be started, and a disabled or masked one that it is off.

The search box at the top of the menu reads `lmice find` once: services,
devices and servers, and lmice's own features, one per task of `lmice
guide` (its command path, what it does and its commands). A feature opens
the page whose view runs its command, from the views' commands that
`/v1/linuxmice/capabilities` lists (`views`); a feature without a page
shows its command. Typing `vpn` finds the VPN page; `network` finds
lmice's network, the tailnet, the LAN and `power recover`.

`/v1/linuxmice/capabilities` never waits for lmice: it uses this node's
last known name and refreshes it in the background. `/fleet` is sent
gzipped (about 630 KB to 168 KB) to a browser that accepts gzip, with its
hash as its ETag: a reload of an unchanged page is a 304 with no body.

## Settings

All from the environment, or from `~/.config/linuxmice/micedale.env` (0600),
which also holds the token:

| Setting | Default | |
|---|---|---|
| `MICEDALE_LISTEN` | `127.0.0.1:7347` | |
| `MICEDALE_ENV_FILE` | `~/.config/linuxmice/micedale.env` | re-read when it changes |
| `MICEDALE_DATA_DIR` | `~/.local/share/linuxmice/micedale` | session hashes |
| `MICEDALE_SCOPE` | `private` | or `tailnet`, `loopback` |
| `MICEDALE_ACTIONS` | off | `1` lets the GUI run changes |
| `MICEDALE_LMICE` | PATH, `~/.local/bin/lmice` | |
| `MICEDALE_LMICE_AT_ONCE` | the CPU count, at least 2 | how many `lmice` commands run at once (views, jobs, vault and sign-in requests alike); a run that finds no free slot within 30 s, or whose request goes away, gets an error saying to try again or raise this; read at the first run, so a change needs a restart |
| `MICEDALE_PUBLIC_URL` | | addresses for sign-in links |
| `MICEDALE_INSTALL_DIR` | `~/.local/share/linuxmice/install` | the install site served at `/install/` (`lmice tools installer build`) |
| `MICEDALE_OIDC_*` | off | optional password sign-in through LinuxMice identity; `lmice sso gui -y` sets it up on the device that runs the sign-in service (client `micedale`, the secret written here unseen) |
| `MICEDALE_OIDC_NAME` | | the sign-in service's name on the sign-in button (Sign in with NAME): a few plain words, at most 40 characters |

The token and the OIDC client secret are taken out of the environment
before micedale starts `lmice`, so the commands it runs never inherit them.

## Layout

- `main.go`: the commands.
- `internal/gui/server.go`: routes, the network check, the sign-in gate.
- `internal/gui/config.go`: settings, the token file, the embedded pages.
- `internal/gui/linuxmice.go`: views and jobs, each a fixed `lmice` command.
- `internal/gui/atonce.go`: the cap on `lmice` commands at once
  (`MICEDALE_LMICE_AT_ONCE`), taken by every run.
- `internal/gui/signin.go`, `oidc.go`, `jwt.go`: sign-in and sessions.
- `internal/gui/vault.go`, `passwords.go`: the Vault page and the LinuxMice
  Passwords extension's API.
- `internal/gui/install.go`: the install site at `/install/`, the one route
  besides sign-in that answers without signing in (`lmice tools installer`).
- `internal/gui/fleet/`, `signin.html`: the pages. The GUI page is cut into
  parts, one per page or shared piece (CSS, helpers, handlers), joined in
  name order when micedale starts (`fleetparts.go`). Each part's first line
  says which page it is and which lmice command it shows, and is left out of
  the page sent.

`go test ./...` runs the tests.
