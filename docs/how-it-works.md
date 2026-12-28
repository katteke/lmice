# How lmice works

Contents: [One command, on every system](#one-command-on-every-system) · [The fleet](#the-fleet) · [Reading and changing](#reading-and-changing) · [Jobs that run on their own](#jobs-that-run-on-their-own) · [Products and components](#products-and-components) · [Who owns what](#who-owns-what) · [The GUI and agents](#the-gui-and-agents) · [Updates](#updates) · [Words lmice uses](#words-lmice-uses)

## One command, on every system

`lmice` is one Go program (`lmicego/`, standard library first) on Linux, macOS and Windows (`lmice.exe`).
A person or an agent only ever types `lmice`.
On Linux, `lmice-go` is linked to `lmice` in the same `bin/` folder for fleet probes and timers that invoke it by that name.
On macOS and Windows, a command that manages other fleet devices runs through a Linux machine of the fleet.

How `lmice` handles a command line on Linux:

- **Modules first.** Before dispatch, `lmice` checks the module of the command (`lmicego/modules.go`, `lmicego/frontdoor.go`).
  A command of a module that is off here is refused with the way to turn it on.
  Running as `lmice-go` (fleet probes and timers) skips the module gate and runs directly.
- **Aliases.** `devices`, `devices check`, `devices status`, `emergency`, `switch` and `map` expand to their canonical command paths before dispatch (`lmicego/frontdoor.go`).
- **Guide, help, version.** `lmice guide`, `lmice`, `lmice help` and `lmice --help` read the command table (`lmicego/main.go`), the integrations' words (`components/`, `lmicego/bridge.go`) and the command risk table (`lmicego/commandrisks.go`).
  `--version` prints the release version and commit time.
- **Attention.** `lmice attention` runs every source check in Go (`attentionsources.go`, `attentionsources_fleet.go`): the command readers as `lmice-go` with `-o json`, and servers, routes, deploys, vault reminders, bridge findings, backup readability, fleet capture, tests and data boundary marks directly in-process.
  A source that fails keeps its items as last seen, never counted as fixed.
  It keeps the regular run's state, pushes what is imminent danger (`internal/attention`), and answers `notify`, `last`, `failed`, `schedule` and `log`.
  A run opens one SSH connection to each Linux or macOS machine and its readers share it.
  A machine's answers to the slow reads are kept 40 minutes and a run a person starts (`lmice attention`, the GUI's page) reuses them and says how old they are; the scheduled run (`lmice attention notify`, every 30 minutes) asks every machine again.
  The Windows PCs are read in one batch whose answers are kept the same way; a PC SSH could not reach is written as `unreached-DEVICE.json` beside the batch, so the other readers of that run do not try it again.
  `LMICE_ATTENTION_TIMES=1 lmice attention` prints on stderr how long each group of checks took.
- **Tools and releases.** `lmice tools` (`lmicego/toolscmd.go`, `toolsrecipes.go`) handles status, `update`, `publish`, `roll`, `install` and `schedule`.
  `lmice upkeep` (`lmicego/upkeep.go`) runs routine device care.
  `lmice tools publish NAME --out DIR` builds a release on this machine into a folder, unsigned and uploaded nowhere, to compare it with a published one.
- **Updates and rollback.** A Linux release carries `bin/lmice`, `bin/lmice-go -> lmice`, `libexec/lmice-root` and `share/linuxmice/components/`.
  One install step links `bin/` into `~/.local/bin`; going back is the same step with the previous release (`lmice tools install lmice --version OLD`, or `lmice tools roll`).

## The fleet

The machine you run lmice on reaches the others over SSH, with a key of its own.
A fresh install is a fleet of one. `lmice fleet join` adds machines.

A command forwarded through a reach list, a link and a backup pull all try devices in list order.
The first device to answer runs the operation once. A failed operation never causes a second attempt on another device.
If no device answers, the first host key error takes precedence over the offline message.

Server copies use the same SSH alias options as server commands.
`lmice fleet list -o json` supplies the `alias_ssh` command.
A copy accepts its `-o` option pairs and stops before starting `scp` if the options are missing or incompatible.

Everything stated about your fleet is in one file, `~/.config/linuxmice/lmice.toml`:

- `[fleet]` and one `[[device]]` per machine: what it is for, what it runs, how to reach it
- `[private] words`: the words that must never leave the fleet
- the settings of the features you turned on, each a part named after the feature

What lmice writes about the fleet itself (what differs from a stock install on each machine and why, `tweaks/`; the pinned SSH keys, `keys.toml`; each machine's capture, `devices/`) is its state, in `~/.local/state/linuxmice/fleet-records`.
Notes for people and agents are a plain folder beside the file: `~/.config/linuxmice/notes.md` and `~/.config/linuxmice/notes/`.
`lmice config notes -d D -y` copies the part coding agents start from (`notes.md`, `notes/agents/`, `notes/skills/`) onto another Linux or macOS device, one way; `lmice skills install --all --device D` then links it there.
The nightly backup holds `~/.config/linuxmice` and `~/.local/state/linuxmice`.

The product holds nothing of your setup. It reads these places.

A fleet folder, `~/.config/linuxmice/fleet` (what `lmice fleet standalone` makes, often a git repository), holds the same things as files: the fleet file `NAME.toml`, `owner-words.txt`, `tweaks/` and the rest; lmice reads it while it is there.
`lmice config move -n` shows where each of its files goes, and `lmice config move -y` moves them, the folder kept aside as `fleet.bak-DATE` (a link alone, its checkout untouched).
After it, `lmice config` names every file that still points at the old folder.

`lmice fleet file` shows what the fleet file declares.
One strict reader in `lmicego/internal/fleetfile` reads it for every command.

- A value no rule allows, or a line that is not TOML, makes the file unreadable.
  lmice then goes on with the last copy that could be read and says so, so a machine never drops out of the fleet unseen.
- A setting lmice has no place for, written by a newer lmice or a typo, is ignored and named (`unknown_settings` in `-o json`).

What lmice writes while it works lives in `~/.local/state/linuxmice`: its SSH
key and the change log (`lmice changes`).

## Reading and changing

Most commands only read: `attention`, `health`, `describe`, `services`, `ports`, `space`, `inventory`.
They read a machine in one SSH round where they can.
They say what they could not read rather than guessing.

A command that changes something builds a plan first, prints it, and acts only on approval (`-y`, or yes at the prompt).

- The change is written to the change log with who started it.
- A replaced file is kept as `.bak-DATE`.
- Running the same command again changes nothing more.

## Jobs that run on their own

Attention's checks, nightly captures and similar jobs run through each
system's own scheduler (systemd user timers on Linux, launchd on macOS,
Task Scheduler on Windows). `lmice schedules` lists every one with its next
run and last result, and switches each on or off; on a Windows device it
lists the tasks and names the command on the PC that switches each.

## Products and components

lmice sets up products it does not contain. Each is described by a component
file, `components/NAME.toml`: what it provides, how it is installed and
checked, where its data lives and who backs it up. A component with a
`[bridge]` table names the product's own command, which lmice runs for
health, setup and the steps it provides. `lmice integrations` lists them and
whether each is installed and healthy, and Attention raises what a product's
health command finds (on Windows and macOS too, where lmice's Go part
answers `lmice integrations` for the machine itself). Nothing in lmice's code names a
product, and a test fails if one does.

## Who owns what

Each area has one owner. A change in an area goes through its owner's command; lmice reads the others through their own CLIs as JSON (`lmice integrations`) and never does their job halfway.

| Area | Owner | Command |
|------|-------|---------|
| Machines: users, SSH, firewall, packages, services, containers, tweaks, backups, vault, rebuilds, the fleet | lmice | `lmice` |
| Git: repositories across devices, each repository's rules, the push check, hygiene | gitdcy | `gitdcy` |
| AI agents: CLI versions and usage, shared instructions, skills, hooks, conversation backups | fluttAIrbar | `fluttairbar-cli` |
| Which files are rebuildable junk and which are private | gitpriv | `gitpriv` |
| Terminals and the agent sessions in them | mobailmux | `mbx` |
| An agent's own sealed desktop | agentdesk | `agentdesk` |
| Sign-in (OpenID Connect) | lmidentityd | `lmidentityd` |
| What leaves a machine | egresswatch | `egresswatch` |
| The home router, read only | routerwatch | `routerwatch` |
| A person's own files encrypted behind a password only they know | KACU | `kacu` |

A product without its own owner in this table is set up by lmice from its component file ([Products and components](#products-and-components)).

## The GUI and agents

micedale, the GUI, runs `lmice ... -o json` for each view and action and shows
the command, so the GUI never knows more than the command line. `lmice mcp`
serves the same commands to AI agents as MCP tools, and `lmice guide` is the
list of every task with its command, for people and agents alike.

The desktop app `lmice-app` (`micedale/app`, Wails v3) renders micedale's own
page in a native OS web view window.

## Updates

Only the release builder compiles.
Each release is one archive per system, signed with minisign.
A machine downloads only its own and checks the signature against the key built into lmice.
Running the install line again installs a newer release or changes nothing.

## Words lmice uses

| Word | Means |
|---|---|
| controller | the machine you run lmice from; it reaches the others over SSH with its own key |
| fleet | every machine lmice knows; a fresh install is a fleet of one |
| lmice.toml | `~/.config/linuxmice/lmice.toml`: everything stated about the fleet and its machines, one part per feature (`lmice config`) |
| fleet file | the fleet's `[fleet]` and `[[device]]` tables: in lmice.toml, or `NAME.toml` in a fleet folder not moved yet |
| fleet records | `~/.local/state/linuxmice/fleet-records`: what lmice writes about the fleet (tweaks, pinned keys, captures) |
| fleet folder | `~/.config/linuxmice/fleet`: all of the above as files, until `lmice config move` |
| standalone | a machine that is a fleet of its own (`lmice fleet standalone`), its settings kept on it |
| `data = "local"` | a machine whose data stays on it: lmice reads and sets the machine but copies or shows none of its files elsewhere |
| tweak | a named change from a stock install, with what it does and why (`lmice tweaks`) |
| change log | every change lmice made, with who started it (`lmice changes`) |
| Attention | the one list of what needs a person, each item with the command that fixes it (`lmice attention`) |
| module | an optional part of lmice (backups, the vault, servers, ...), off until you switch it on (`lmice modules`) |
| component | a file in `components/` describing a product lmice sets up but does not contain |
| bridge | a component's `[bridge]` table: the product's own command, which lmice runs for health, setup and the steps it provides |
| integration | a product with a component file, installed and checked through lmice (`lmice integrations`) |
| micedale | lmice's web GUI, which runs `lmice ... -o json` for every view and action |
| probe | `lmice-probe.service`, which takes root's reads on a Linux machine so lmice needs no sudo to read |
| vault | lmice's secret store, encrypted with age; secrets are used without being shown (`lmice vault`) |
| private store | `lmice private status` shows counts of encrypted items, originals awaiting verification and private path rules. Rules exclude paths without encrypting them. Use `lmice private list` for names and `lmice private verify` as the owner to check the originals. |
| agent box | `lmice agents box` gives a tool one writable project and a model relay. Private path overlaps are refused. Use a disposable copy because any included files can reach the provider. The default requests ZDR. Exclude Safety Retention in the provider account for stricter routing. |
| hold | keeping changes off a machine for a while (`lmice hold`); reads still reach it |
| drill | a rebuild tried on another machine to prove the backups work (`lmice fleet rebuild --drill`), taken down afterwards |
| server | a machine you rent or run as a server, set up step by step with `lmice server` |
| fleet head | a server set up with `lmice server setup --head` to read the fleet for its owner, with fewer rights than the owner |
| reach line | the install line's ending that lets a PC outside the fleet reach it one way: the PC reaches the fleet, the fleet never reaches the PC (`lmice fleet reach`). Comes with the first release. |
| tailnet | a Tailscale network; lmice uses one when it is there, and works without one |
| `-y`, `-n`, exit 3 | approve a change, show its plan only; without a terminal and without `-y` a change exits 3 and does nothing |
