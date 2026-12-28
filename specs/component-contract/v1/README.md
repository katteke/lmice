# LinuxMice component contract v1 (draft)

Decision owner: Katteke.

This draft defines how independently installable components appear in a local
LinuxMice catalog. It does not make an application depend on the LinuxMice hub,
identity service, or any provider. `capabilities.requires` lists hard runtime
requirements; `capabilities.optional` lists integrations that may be absent.
Every response envelope uses the responding component's exact manifest `id` in
its `component` field; this is the canonical cross-vendor routing identity.

## Discovery and precedence

Package-owned manifests install into
`/usr/share/linuxmice/components.d/*.toml`. An operator may add or replace a
component by ID in `/etc/linuxmice/components.d/*.toml`. The operator layer
wins. Duplicate IDs within one layer and invalid files are explicit diagnostics;
they are never silently accepted. An invalid override does not erase a valid
package-owned declaration.

The implementation also accepts `LINUXMICE_COMPONENT_SYSTEM_DIR` and
`LINUXMICE_COMPONENT_OVERRIDE_DIR` for isolated development and testing. Those
environment variables do not change the installed directory contract.

One-shot provider boundaries use the `stdio-json` mode and the versioned JSON
response envelope. Long-running local boundaries use absolute `unix:` socket
paths or loopback HTTP. Components may also declare a read-only command facade;
none of these modes permit undeclared cross-component database access.

## Health probes

Health checks are optional, fixed, read-only declarations, and a component has
one: `[health]`. The v1 runtime runs commands directly without a shell and
permits HTTP only over loopback. It uses the exact declared arguments, discards
HTTP bodies, and enforces the declared timeout of at most five seconds.
Manifests must not contain tokens, passwords, private configuration, or other
secrets.

`lmice integrations` runs `[health]` on each device for every component with a
`[bridge]` table. `[bridge] health`, arguments to the bridge's own `command`,
is read only when `[health]` is `kind = "none"`; a file that declares both is
refused. A command's `executable` is the absolute path where a package installs
it (`/usr/bin/NAME`); where that file is absent, the same file name is run from
`PATH` or the places lmice's own installs use (`~/.local/bin`,
`/usr/local/bin`), where the bridge's command is found too. A command that
answers in JSON may carry `detail` and `findings`. The result is `active` when
the check passes, `unhealthy` when a command fails or an HTTP endpoint answers
with another status, and `stopped` when nothing answers at the HTTP address
(the program is installed but its service does not run there, which a device
may do by choice).

Before running a command probe from the component catalog
(`probe_loaded_component`), the implementation proves that the target is a
regular executable that is not writable by group or others. Files referenced by
manifests in the installed system and operator directories must also be
root-owned and live under root-owned, non-writable parent directories. If those
checks cannot be completed, the command probe stays disabled and fails closed.

`kind = "none"` is an honest catalog-only state. It produces `unknown`, not a
false healthy result.

A minimal loopback health endpoint may be unauthenticated only when its payload
is deliberately non-sensitive and read-only. Management, configuration, user
data, and secret-bearing APIs still require their declared authentication and
authorization boundary.

After applying operator overrides, the catalog resolves every hard
`capabilities.requires` entry against effective `provides` entries. An unmet
hard requirement is an error and fails closed. Missing optional capabilities
remain non-fatal and preserve standalone operation.

A `[[bridge.tool]]` names its checkout as `repo = "{checkouts}/NAME"`:
`{checkouts}` is the fleet's checkouts folder, the fleet file's
`checkout_root` (`~/Documents/github` when it names none).

## Response envelope

Versioned JSON operations use the fields in `response-envelope.schema.json`.
The `data` payload is operation-specific. `warnings` and `error` remain present
even when empty or null so callers do not need shape guessing.

## Licence

Licence: AGPL-3.0-only, like the rest of lmice ([`../../README.md`](../../README.md)).
