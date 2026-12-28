# LinuxMice release metadata v1 (draft)

Decision owner: Katteke.

The release builders produce metadata that can be inspected before publication.
Unsigned output is for local dogfood only. A customer-facing channel still
needs a controlled signing key, trust bootstrap, reproducible base inputs,
SBOM/provenance review, and rollback evidence.

## Files

- [`apt-repository-manifest.schema.json`](apt-repository-manifest.schema.json)
  describes the manifest emitted next to a Debian package repository.
- [`iso-manifest.schema.json`](iso-manifest.schema.json) describes the manifest
  emitted next to an installer image.

The schemas record content digests and signing state. They do not themselves
establish trust; consumers must verify the detached or inline signature using
an independently distributed LinuxMice release key.

Licence: AGPL-3.0-only, like the rest of lmice ([`../../README.md`](../../README.md)).
