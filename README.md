# lmice

Management system for a whole digital setup: devices, servers, services, backups, security and accounts, from one command — with optional standalone integrations for areas that have their own owner.
It asks before it changes anything, logs every change, and keeps every file it replaces.

Free software, AGPL-3.0-only.


## Layout

- `lmicego/`: The `lmice` command (Go, standard library first) on Linux, macOS and Windows.
- `micedale/`: The web GUI (Go). Each view runs one `lmice ... -o json` command and shows which.
- `components/`: What lmice knows about each product it sets up, as data.
- `adapters/`: Settings and scripts for the third-party programs it sets up (Vaultwarden, ...).
- `specs/`: The formats lmice reads and writes.
- `packaging/`, `bootstrap/`: Debian packages, install scripts.
- `extensions/`: Browser extension for lmice's vault.
- `tools/`: Checks anyone can run, a stranger's install in clean containers among them.
- `docs/`: [Install](docs/install.md), [how it works](docs/how-it-works.md), [security model](docs/security-model.md).


## Status

| System  | Runs lmice | Managed from another machine | Serves the GUI |
|---------|------------|------------------------------|----------------|
| Linux   | Y          | Y (SSH)                      | Y              |
| Windows | Y          | Y (its own OpenSSH)          | N              |
| macOS   | Y          | Y (SSH)                      | N              |

Pre-built signed release archives (Linux `x86_64`, macOS `arm64`, Windows `x86_64`) are published on [GitHub Releases](https://github.com/katteke/lmice/releases), with a one-line installer that checks the minisign signature and SHA-256 checksum before installing into your home folder (see [docs/install.md](docs/install.md)):

```sh
# Linux (Debian, Ubuntu, Arch, WSL) and macOS (Apple silicon)
curl -fsSL https://katteke.github.io/lmice/install.sh | sh
```

```powershell
# Windows (native lmice.exe, no WSL, no administrator)
irm https://katteke.github.io/lmice/install.ps1 | iex
```

You can also build from source or build `.deb` packages ([docs/install.md](docs/install.md)).

Each area has one owner so management systems do not overlap: `lmice` manages machines, OS isolation and the fleet, while areas like AI and Git are managed by standalone tools you add as optional integrations (`components/*.toml`; see [Who owns what](docs/how-it-works.md#who-owns-what)). Without an integration installed, `lmice` stays usable on its own and never duplicates that tool's job:

- **fluttAIrbar** — standalone AI tools & coding-agent manager (CLI versions, usage limits, shared instructions, skills, quiz, conversation backups); optional AI integration for `lmice`.
- **gitdcy** — standalone Git lifecycle manager (repositories across devices, per-repo rules, push checks, checkouts, hygiene); optional Git integration for `lmice`.
- **Other standalone products** `lmice` can add (each its own repository, usable without `lmice`; not public yet, reported as not installed until added): `agentdesk` (a sealed desktop per agent session), `lmidentityd` (OpenID Connect sign-in), `routerwatch` (a home router, read only), `egresswatch` (what leaves a machine, by program).


## Use

```sh
lmice guide                         # every task and its command
lmice describe                      # this machine: purpose, logins, what runs, what changed
lmice attention                     # what needs doing, each with its fix
lmice fleet join NAME --target USER@HOST
lmice fleet exec NAME -- COMMAND    # like ssh, logged
lmice tweaks -d NAME                # every change from a stock install, with its reason
lmice changes                       # what lmice changed, and who started it
```

A command that changes something prints its plan and asks: `-y` approves, `-n` only shows it; with no terminal and no `-y` it exits 3.
Every command takes `-o json`, errors included. Exit codes: 0 done, 1 failed, 2 usage, 3 needs approval, 4 found something.
`lmice mcp` serves the same commands to agents; `lmice help COMMAND` explains one.
Settings live in one file, `~/.config/linuxmice/lmice.toml`.


## Build

```sh
(cd lmicego && go test ./...)
(cd micedale && go test ./...)
tools/install-test.sh     # a stranger's install in clean Debian 13 and Ubuntu 24.04 containers
```


## License

AGPL-3.0-only, see [LICENSE](LICENSE). Issues welcome, pull requests not yet ([CONTRIBUTING.md](CONTRIBUTING.md)). Security flaws: [SECURITY.md](SECURITY.md).
