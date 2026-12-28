# LinuxMice application adapter contract v1 (draft)

Decision owner: Katteke.

This contract lets LinuxMice manage software that LinuxMice does not own. The
application manifest is declarative metadata. The adapter is a separately
packaged, reviewed executable that owns the application-specific lifecycle.

The contract is intentionally small:

- `lmice` discovers the manifest, validates policy, creates a deterministic
  plan, asks for approval, and records the outcome.
- The adapter receives one JSON request on stdin and returns one JSON response
  on stdout.
- Adapter diagnostics go to stderr. Stdout must contain no progress text,
  secrets, logs, or more than one response document.
- The adapter may use the application’s documented commands and state boundary,
  but LinuxMice never copies or parses the application’s private database,
  credentials, conversations, sessions, or project contents.
- The application service is user-scoped where the application supports it.
  Runtime data stays outside the LinuxMice repository and outside the host
  profile.

## Operations

| Operation | Approval | Intended effect |
| --- | --- | --- |
| `status` | no | Read service and authenticated-path health. |
| `apply` | yes | Verify the pinned source/overlay, install or activate the application, and verify health. |
| `update` | policy | Activate a privacy-checked staged source revision, preserve the previous artifact, and verify health. Automatic profiles may run without an interactive confirmation. |
| `open` | yes | Create a short-lived private handoff, if the application supports one. |
| `remove` | yes | Stop and remove managed executable/service state while retaining application data by default. |

An adapter must reject a mutating request whose `approved` field is false unless
the manifest explicitly permits automatic updates and the operation is
`update`. It must treat `plan_digest` as the policy binding: the adapter must
not silently apply a different source or policy than the plan it received.
Destructive data purge is not part of `remove` v1.

## Trust boundary

Installed adapters are expected at a root-owned path such as
`/usr/libexec/linuxmice/application/<name>`. `lmice` refuses symbolic links,
non-regular files, executable files writable by group/others, and installed
`/usr` adapters without root ownership. The adapter executable is not taken
from an untrusted manifest field at runtime; the manifest only identifies the
installed path that is checked.

The request includes the local manifest path so the adapter can resolve its
own package-relative overlay files. That path is operational input, not a
license to read unrelated files. An adapter must validate the manifest and
keep all source, patch, lockfile, and artifact paths inside its declared
package/build roots.

The response `handoff` field may be a short-lived private URL or client
instruction. It must never contain a long-lived credential, private key, or
application database content. Callers must treat any pairing material as a
secret even when it is displayed to the operator.

## Resource and failure rules

`lmice` bounds adapter stdout and stderr, isolates the process group, and
terminates it after an operation-specific timeout. A timeout, malformed
response, wrong application ID, wrong operation, or unexpected response
schema is a failed operation. A failed automatic update must leave the previous
artifact available and active whenever the adapter can provide that guarantee.

The adapter contract does not make a provider network optional. A profile
may disable product analytics and hosted identity/relay features while
still requiring direct provider API egress for the operator-selected model
provider.

For operation responses, `failed`, `blocked`, `error`, `unhealthy`,
`degraded`, and `stopped` are unsuccessful states. Other states may describe a
successful, running, or pending handoff; the caller must still inspect the
returned state and warnings.

Licence: AGPL-3.0-only, like the rest of lmice ([`../../README.md`](../../README.md)).
