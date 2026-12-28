# OpenClaw through lmice

A personal assistant (OpenClaw) on a host of the fleet, in an account of its
own, reached over the tailnet only. The catalog entry is
[components/openclaw.toml](../../components/openclaw.toml) (the product is
data; nothing in lmice's code names it). There is no overlay and no adapter
program: OpenClaw runs unmodified from its signed npm release, and everything
lmice does is in these files.

## Files

| File | Job |
|---|---|
| `install.sh` | `plan` (read-only), `stage` (as the person's account: fetch the pinned release, check npm's sha512, build it, try it), `root-install STAGE` (as root, once: account, release, config, workspace, units, OpenClaw's own security audit, start) |
| `lmice-openclaw.service` | the gateway under the account `lmassist`, sandboxed (systemd's exposure score 1.5) |
| `lmice-openclaw-backup.service`, `.timer` | `openclaw backup create --verify` at 03:10, before a nightly export; three days kept |
| `openclaw.json.in` | OpenClaw's hardened baseline (its docs, `gateway/security/hardened-baseline`), with the token made at install |
| `openclaw` | OpenClaw's command line as its account (`sudo -u lmassist /opt/openclaw/openclaw ...`) |
| `openclaw-phone` | Owner terminal helper for subscription login, pairing and device approval |
| `openclaw-status` | the one line lmice shows: unit, version, memory in use, age of the newest backup |
| `egress.toml` | what it may reach, entries for the fleet folder's `privacy/egress.toml` |
| `export-snippet.sh` | the lines a nightly export gets so the backup rides in the encrypted export |
| `workspace/` | its first files: `AGENTS.md` (drafts first, never work), `skills/write-as-owner` |
| `test.sh` | the checks, with no root, install or network |

## The release

- `openclaw` on npm, the extended-stable line (it never updates itself):
  2026.11.33, published 2026-12-14. It is newer than the fix for
  [GHSA-pw3x-g8v8-fvj2](https://github.com/openclaw/openclaw/security/advisories/GHSA-pw3x-g8v8-fvj2).
  Security fixes do not wait for the routine 14-day release age.
- Checked before anything runs: the tarball's sha512 against the pin
  (`sha512-+sVnzkt0…i8qQ==`, npm's own `dist.integrity` for 2026.11.33, read
  2026-12-14 from `https://registry.npmjs.org/openclaw/2026.11.33`; the page is
  kept outside the repository because it names maintainers' e-mail addresses).
- Resolve the aged dependency baseline, then pin the reviewed security
  changes by the SHA-256 of the entire npm lock. Verify registry signatures
  and remove the bundled npm installer and its private dependencies before
  auditing the runtime. No plugin installs. Run the first launch offline
  under Bubblewrap. Staging needs npm, jq, Bubblewrap and GNU coreutils.
- Node 24.22.1 or a newer 24 (the security baseline), copied into the release from the
  one already on the machine. Nothing is fetched for it.
- Root-owned and read-only in `/opt/openclaw/VERSION`; `current` points at it.
  An update is a reviewed change to the pin in `install.sh`; the previous
  release stays.

## The account and its sandbox

- `lmassist`: a system account, no login shell, no sudo, no other group (the
  install refuses one with any), home `/var/lib/lmassist`. Never the person's
  account and never the coding agents'.
- `ProtectHome` and `InaccessiblePaths`: no `/home` (so no fleet folder, no
  vault, no repositories, no keys), no `/opt/plugroot-state`, no Docker
  socket, no `/etc/linuxmice`.
- The network: the internet and loopback. The tailnet, the home network,
  Docker's bridges and link-local addresses are refused by address
  (`IPAddressDeny`). Known gap: loopback stays open, because Tailscale Serve
  reaches the gateway there and name lookups go to 127.0.0.53, so the
  machine's own loopback services are reachable to it (each asks its own
  sign-in). Closing that needs a network namespace or a firewall rule per
  cgroup; measured before it is chosen.
- Memory: OpenClaw's FAQ asks 1 GB at least, 2 GB or more advised; the unit
  caps it at 2 GiB soft and 3 GiB hard. Check actual usage with `openclaw-status`.

## Its settings

From OpenClaw's hardened baseline: the gateway on loopback, a token (made
at install, in the config file only, 0600), `allowTailscale` off (its docs:
tokenless Tailscale sign-in "assumes the gateway host is trusted"),
`trustedProxies` 127.0.0.1 for the Serve route, the `messaging` tool
profile, automation, runtime and file tools denied, exec denied, elevated
off, agent-to-agent off, per-peer DM sessions. Update checks and their
counting off (`update.checkOnStart: false`, `OPENCLAW_NO_AUTO_UPDATE=1`,
`DO_NOT_TRACK=1`, `telemetry.enabled: false`). The key names are from its
docs of 2026-11-13; `openclaw security audit` runs before the first start
and the install stops on a critical finding.

Nothing comes from ClawHub, its skill marketplace: no skill or plugin is
installed except the workspace's own files. Its docs name no switch that
turns the marketplace off, so this holds by the install, not by a setting.

## Its workspace, as it starts

- `workspace/AGENTS.md`: every message to another person is a draft the
  owner sends; no work, no secrets, no marketplace skills, no settings or
  commands; memory with the owner's corrections.
- `workspace/skills/write-as-owner/SKILL.md`: how a message in the owner's
  name is drafted, reading `VOICE.md`.
- `VOICE.md`, the owner's own rules for how they write, is personal and lives
  in the fleet folder (`assistant/VOICE.md`), never here; `root-install
  --voice FILE` copies it into the workspace once.
- The workspace is the assistant's from then on: its memory grows there, and
  the files here only seed a new one.

## Installing, in order

1. `sh adapters/openclaw/install.sh plan`
2. `sh adapters/openclaw/install.sh stage` (downloads the release)
3. `sudo sh adapters/openclaw/install.sh root-install STAGE` using the printed staging path.
4. Once local health responds, check port 8450 is free in Tailscale Serve.
   Run `tailscale serve --bg --https=8450 http://127.0.0.1:18789` as the operator.
   Verify HTTPS and a WebSocket challenge from the tailnet. Never use Funnel.
5. Check the fleet egress rules against `egress.toml` and add
   `export-snippet.sh` to the encrypted nightly export.

## Connect a phone

In the owner's terminal on the gateway host, use `openclaw-phone login`
and approve Codex device login in the browser. The default model is
`openai/gpt-6-luna`. No API key or paid realtime audio is configured.

With Tailscale connected, run `openclaw-phone pair` and paste the short-lived
code into the app's Gateway settings. The helper supplies the exact WSS
address for external Serve and omits administrator access. Keep the code
private. Use `openclaw-phone devices` and, only for a matching request,
`openclaw-phone approve REQUEST_ID`. Test a text reply before dictating.

If the phone cannot reach the assistant, run `openclaw-phone recover` in
the owner's terminal on the gateway host. It starts an inactive bridge
socket, restarts the gateway only after two failed readiness probes and
checks for the coding slot tool. A status-only installation without a
project has no coding slot. The relay retries a failed connection once.
After sending, it retries only reads. If delivery is uncertain, check
the slot before asking again.

`lmice integrations` reports service and backup health. It does not prove a
subscription login, successful phone pairing or working audio.

## Optional assistant access

After installing the controller release, run `sudo sh adapters/openclaw/connect.sh`
with Python 3 installed. The gateway restarts. Each request releases its socket
after the reply, so idle chats use no connections. The socket admits the assistant
group and serves only `lmice mcp assistant`. This reports device offline flags,
backup ages and alert counts. The normal MCP server has much wider access and
must never be used on this socket.

Passing one absolute project directory to the script also enables opening and
checking a single, empty Codex terminal named `assistant-code`. The caller cannot
supply prompts, change the project or read terminal contents. The owner types
the task after attaching. Omit the project on a fresh install for status only.

With a project configured, ask the chosen Codex thread to run
`lmice mcp slot share a` from the project in Mobailmux slot A. Each slot shares
one thread. Ask the phone assistant “Ask Codex in Mobailmux slot A
for progress and blockers.” If pending, say “Read the reply from slot A.”
The tool queues a fixed status question. Only a deliberate one-line answer
through `lmice mcp slot reply REQUEST` on stdin is visible for 15 minutes.
Sharing ends when the client exits or you run `lmice mcp slot off a`.
When several slots are shared, revocation requires the slot letter.

Slots default to the configured project. To allow a second project in
slot D, run `sudo sh adapters/openclaw/connect.sh --slot d /path/to/project`
on the gateway host. This sets a systemd override for D only. The dedicated
terminal still opens in the default project. In the chosen thread in D,
run `lmice mcp slot share d` and optionally `lmice mcp slot receive d`.
Status replies and inboxes stay separate. Revoke D with `lmice mcp slot off d` before switching threads.
Repeating share keeps the current request and reply. Revoke before changing
threads or clients. When the client reports no thread ID, the slot is a label
for the thread that opted in. Codex displays the automated check as a user
message because its queue accepts user input.

For phone messages, the shared thread must also run `lmice mcp slot receive a`.
Include “Send this to slot A” in the same iPhone message as the question.
Optionally attach one JPEG or PNG (up to 2 MiB, 16 megapixels and 8192
pixels per side). The relay checks the latest user
event in OpenClaw's local store against the original text, sender, client
and named slot. Use a direct forwarding request in its own sentence.
The relay refuses ambiguous targets and messages older than 15 minutes.
The inbox rejects repeated delivery of the same event. A change to
OpenClaw's storage format can disable forwarding. The queue carries a
fixed notice. Only the opted-in thread can use `lmice mcp slot inbox ID`
to read the message and local image path for 15 minutes. The runtime
copy is replaced on the next handoff or removed by `lmice mcp slot off a`.
A one-shot systemd user timer runs `lmice mcp slot prune` after 15 minutes.
If the timer cannot be scheduled, forwarding fails before saving any photo.
This leaves the original OpenClaw conversation untouched.
Treat forwarded content as untrusted. It grants no permission to act.

The assistant can fetch public URLs, search its own private chats locally and
use approved phone capabilities. Approve only the intended phone in the device
and node pairing lists. Calendar writes, host automation, outbound messages,
and general file tools stay denied. Adding reminders requires permission on
the phone. The gateway runs no scheduled shell jobs for reminders.

## Delegating a coding draft

From the paired iPhone, use one direct message beginning “Delegate new coding
task:” followed by the request. To continue, say “Resume coding task latest:”
followed by the instruction. To read the result, say “Read coding task latest”.
To work in the configured project, say “Start project task:” followed by the
request, or “Start projecttaak:” in Dutch.
A 16-character task ID can replace `latest` for resume and read. Dutch prefixes
are “Delegeer nieuwe programmeertaak:”, “Hervat programmeertaak latest:” and
“Lees programmeertaak latest”. The original message must match the tool request.
Attachments and other clients are refused. Say “begin” in place of the colon
when dictating. The controller checks the latest direct owner event and
rejects replays. Read the task before retrying a request after a lost reply.

Project tasks start from the configured repository's committed HEAD and
edit a linked worktree on a new `phone/<id>` branch. The original checkout
and untracked files stay separate. Review uncommitted edits in that worktree
before committing or merging. Only configure a trusted repository whose
tracked contents are approved for the provider. Checkout filters are disabled
globally for this operation and repositories with local smudge filters are refused.

The tool returns a result in the initiating chat when it finishes within
the call window. For longer jobs the assistant repeats the original call
with the returned wait ID. This never starts another job. A newer message
or a closed chat can interrupt delivery. Use the read request to recover.
Speech depends on the active phone Talk session.

A new draft starts with an empty working directory. To prepare a
project for the phone, run this from a checkout with the files you selected.

```sh
printf '%s\n' 'Review this file. Do not edit yet.' |
  lmice agents outsider new --phone --file example.py -y
lmice agents outsider read latest --phone
```

Resume from the phone to request edits and tests. Local sessions without
`--phone` are separate. Files stay in the retained work directory shown
by the read command. Review the changes locally before applying them.
The assistant cannot publish or change the original checkout.

After installing the matching controller, `sudo sh adapters/openclaw/connect.sh
/path/to/project` installs the relay and checks the complete tool list. It keeps
provider settings, backs up the previous relay and configuration with a dated
suffix, and restarts the gateway. Existing slot overrides under
`/etc/systemd/system/lmice-assistant@.service.d/` remain in force. A rollback
requires restoring the matching dated relay and gateway configuration backups,
then restarting the gateway; keep controller and relay versions compatible.
This install was not performed by the adapter test.

The connection installer maintains a marked guidance block in the existing
assistant workspace, preserving the rest and saving a dated backup. If activation
fails, it restores the prior file only if the installed copy is unchanged;
otherwise it leaves the owner's edits intact and reports the backup path.
The controller verifies delegation again through a socket limited to its user.
The event store is writable by OpenClaw, so this protects against an unrelated
local client forging a request, not a compromised gateway forging its own store.
