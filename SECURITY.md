# Security

## Reporting a flaw

Please report a security flaw privately, through GitHub's "Report a
vulnerability" button on this repository's Security tab, never in a public
issue. Say what an attacker can do, what they need for it (network access, an
account, a fleet machine), and the steps to show it.

You get an answer when the report has been read, and a note when a fix is
released. There is no paid bug bounty.

## What is supported

There is no release yet: until the first one, the code on the main branch,
built from source. From then on, the newest release. A fix comes as a new
release; older releases are not patched.

## Checking a release

This applies from the first release on. Every release archive comes with a SHA-256 checksum and a minisign signature
of that checksum. The public key is `lmicego/release-signing.pub` in this
repository, and the install scripts carry the same key and refuse an archive
whose signature does not match:

```sh
minisign -Vm lmice-VERSION-TARGET.tar.gz.sha256 -p lmicego/release-signing.pub
sha256sum -c lmice-VERSION-TARGET.tar.gz.sha256
```

## Hand-written parts

lmice writes no cryptographic primitive of its own except BLAKE2b-512
(RFC 7693), which minisign hashes a file with before signing it. Ed25519,
SHA-2, RSA and ECDSA come from Go's standard library (`crypto/...`). What is
hand-written: BLAKE2b-512 and the minisign format check in `lmicego/minisign.go`
and `lmicego/internal/minisign/` (only prehashed `ED` signatures accepted,
checking the trusted key, its key id and the trusted comment naming the exact
file); the same check in PowerShell in `lmicego/install.ps1` (Ed25519 and BLAKE2b-512 over
.NET's BigInteger, SHA-512 from .NET), used by a first Windows install that
has neither lmice.exe nor minisign.exe, and tried on Windows PowerShell 5.1
against a real release, a changed checksum and RFC 7693's "abc"; and the
JOSE layer of the web GUI's OpenID Connect sign-in
(`micedale/internal/gui/jwt.go`), which accepts only RS256/384/512,
ES256/384/512 and EdDSA, binds each key to one algorithm, refuses `crit`
headers and takes keys only from the provider's key set. Their tests: RFC
7693's BLAKE2b examples plus lengths around the 128-byte block checked
against coreutils `b2sum`; signatures made by the real `minisign` program,
with tampered checksum, comment, key id and legacy-format refusals, and a
fuzz test (`FuzzVerify`); the JWS examples of RFC 7515 (A.2 RS256, A.3
ES256) and RFC 8037 (A.4 EdDSA), and refusals of `none`, HS256 keyed with an
RSA key, a key of the wrong type or algorithm, `crit`, and expired, not yet
valid, foreign-issuer or foreign-audience tokens. The JOSE layer gets an
outside review before an organization's sign-in depends on it.
These are the first parts to read when reviewing lmice's security.

What lmice may do on a machine, and what it never does:
[docs/security-model.md](docs/security-model.md).
