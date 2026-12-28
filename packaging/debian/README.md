# Debian and Ubuntu package skeleton

These definitions build small, independently installable `.deb` packages. The
builder copies only paths listed in each package's `files.list`; it never stages
repository-private state, runtime databases, credentials, or machine-specific
configuration.

Run a non-building policy and syntax check:

```sh
packaging/debian/build-debs.sh --check
```

Build the release binaries and the packages in one step (all packages, or
the ones named):

```sh
packaging/debian/build-debs.sh --build linuxmice-cli linuxmice-gui
packaging/debian/build-debs.sh --build --version 1.0.0 --output-dir ./dist
```

`--build` builds what the chosen packages stage into `target/release`
(Go builds for `lmice-go`, `lmice-root`, `micedale`, and `lmidentityd`,
with `-trimpath` so the build machine's paths stay out). `lmidentityd` is
a product of its own since 2026-11-13: it is built from its repository
beside this one (`../lmidentityd`), or from `LMIDENTITYD_SOURCE`. Without
`--build` the packages take the binaries already in `target/release`;
`--binary-dir` may point to an isolated binary directory for package smoke
tests. Release publication must use the default audited `target/release`
artifacts.

The fleet tool is two packages: `linuxmice-cli` (in `/usr/bin`: `lmice`
and `lmice-go`, a link to `lmice`; a `link:NAME|/usr/bin/LINK|link` line
in `files.list` makes such a link) and `linuxmice-gui` (`micedale` and a user unit,
`/usr/lib/systemd/user/micedale.service`). The GUI has its own package
without maintainer scripts or a system account because micedale runs as the
person whose `lmice` it shows, and a server needs no web listener.
[docs/install.md](../../docs/install.md) is the newcomer's install, and
`tools/install-test.sh` installs both packages in clean containers. Where
the package is installed, LinuxMice runs its `/usr/bin` programs, on this
machine and when another machine reaches this one, and puts no copy of its
own into `~/.local/bin` beside them (`fleet join`, `tools install`, `roll`
and `update` leave them to apt).

Build and inspect a Debian-shaped local repository from those packages:

```sh
packaging/debian/build-repository.sh --check
packaging/debian/build-repository.sh \
  --package-dir ./dist --output-dir ./dist/repository \
  --source-date-epoch 1720000000
```

Add `--signing-key <release-key>` for an APT channel. The builder emits
`Packages`, `Packages.gz`, `Release`, optional signed `InRelease` and
`Release.gpg`, plus `repository-manifest.json`. An unsigned repository is
local dogfood metadata only; it is not a LinuxMice release channel.

The identity package installs only a non-secret environment-file example. An
operator must create root-owned `/etc/linuxmice/identity.env` separately. The
current units and packages are dogfood-alpha scaffolding, not signed or
certified distribution artifacts.

## Identity first run

The identity package creates the locked `linuxmice-identity` system account and
its mode `0700` state directory. It does not create a signing key, touch a
database, invent credentials, run migrations, or bootstrap an administrator.
Complete those explicit steps before enabling the service:

```sh
sudo install -o root -g root -m 0600 \
  /usr/share/doc/linuxmice-identity/identity.env.example \
  /etc/linuxmice/identity.env
sudoedit /etc/linuxmice/identity.env
sudo -u linuxmice-identity /usr/bin/lmidentityd keygen \
  --output /var/lib/linuxmice-identity/signing-key.pk8.pem
sudo sh -c 'set -a; . /etc/linuxmice/identity.env; set +a; exec runuser -u linuxmice-identity -- /usr/bin/lmidentityd migrate'
sudo sh -c 'set -a; . /etc/linuxmice/identity.env; set +a; exec runuser -u linuxmice-identity -- /usr/bin/lmidentityd bootstrap --organization-slug example --organization-name "Example Organization" --email admin@example.invalid --display-name "Administrator"'
sudo systemctl enable --now lmidentityd.service
```

The bootstrap command prompts for the first administrator password. Do not put
it on the command line. Use `--password-stdin` only with a protected input
source. Back up the SQLite database and the signing key together after bootstrap. The
service deliberately fails until the environment file, key, database schema,
and first organization are provisioned; package installation alone is not a
deploy-ready identity service.

## Meta-package scope and current gaps

`linuxmice-base` is the lean default meta-package: the CLI. Install the
optional GUI, identity, and provider packages separately when they are needed
(the older endpoint and hub packages belong to the archived management plane).
`linuxmice-all` is the complete LinuxMice bundle. Standalone applications such
as GitDCY remain independently installed and cataloged by their own product
packaging.

This skeleton now has a repository metadata builder, but does not yet provide
reverse-proxy/TLS configuration for identity, SQLite
backup automation, package upgrade migrations, or production hardening proof.
Those gaps are intentional and must be closed before a production claim.

Package removal stops each packaged service and reloads systemd before its
binary and unit disappear. It deliberately preserves `/var/lib` data,
`/etc/linuxmice`, keys, and databases; destructive purge policy requires a
separate explicit decision and verified backup.
