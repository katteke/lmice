# LinuxMice application manifest v1 (draft)

Decision owner: Katteke.

An application manifest is non-secret, reviewable metadata for one optional
external application. It is normally authored as TOML and installed in
`/usr/share/linuxmice/applications.d/`. A user manifest with the same ID may be
placed in `$XDG_CONFIG_HOME/linuxmice/applications.d/` (or
`$HOME/.config/linuxmice/applications.d/`). An operator override with the same
ID may be placed in `/etc/linuxmice/applications.d/`.

Precedence is system, then user, then operator override. Missing directories
are treated as empty; an unreadable directory or invalid manifest is reported
as a catalog diagnostic.

The Rust parser in `linuxmice-component` is the executable validation boundary:
unknown fields fail, source revisions are immutable Git hashes, patch and
lockfile paths are safe relative paths, adapters are absolute installed paths,
and runtime state is represented as a user-relative path. The manifest never
contains credentials, tokens, private application data, or machine-specific
facts.

The manifest separates:

- upstream provenance from LinuxMice-owned overlay patches;
- build inputs from the installed runtime;
- LinuxMice policy from application-owned state and credentials;
- application continuity policy from application-owned state and credentials;
- private-network access from provider API egress; and
- an update policy that may permit automatic mutation when its privacy and
  health gates pass.

The first implementation slice is intentionally smaller than a full package
manager. It can list, inspect, plan, and health-check declared applications.
Install, update, open, and remove are delegated to the trusted adapter named by
the manifest. A missing adapter is reported as blocked rather than treated as
an implicit shell command. An automatic update is allowed to run without a
human confirmation prompt, but the adapter must still fail closed when its
privacy, artifact, or health checks do not pass.

The JSON shape is also available in
[`application.schema.json`](application.schema.json) for catalog tooling. The
Rust validation remains authoritative for TOML parsing, and the schema must be
kept aligned with it.

The optional continuity section declares how a replacement target handles
application state. A rebuild-relogin policy recreates the application and asks
the operator to authenticate again; an optional-export policy advertises a
future, application-owned export/restore adapter; unsupported means LinuxMice
reports the boundary and does not copy state. Credentials and private
databases never belong in the manifest.

Licence: AGPL-3.0-only, like the rest of lmice ([`../../README.md`](../../README.md)).
