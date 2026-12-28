# Security model

What lmice may do on a machine, how it does it, and what it never does.

Contents: [Who lmice is on a machine](#who-lmice-is-on-a-machine) · [What sudo needs](#what-sudo-needs) · [What it never does](#what-it-never-does) · [The record](#the-record) · [Agents](#agents) · [History](#history)

## Who lmice is on a machine

- **Your account.**
  lmice runs as the account that starts it.
  It has no daemon of its own running as root.
- **Its own key.**
  To reach another machine, lmice uses an SSH key of its own, made on the machine that uses it (`~/.local/state/linuxmice/fleet/id_ed25519`).
  It never uses your personal key.
  `lmice fleet join` puts the key's public half on the new machine, through an account there that you can already log in to.
- **Root, to read.**
  On Linux, what only root can read (firewall rules, listening sockets, the SSH server's settings) comes from `lmice-probe.service`.
  The service runs under its own account, in systemd's sandbox, with read capabilities only, and takes a snapshot every 15 minutes.
  lmice reads the snapshot without sudo.
  Installing it is a root step: `lmice root install -d NAME --probe`.
  The same step installs `lmice-disk-wear.service`, which reads each disk's SMART once a day in a sandbox of its own: the disks and no network, with `CAP_SYS_RAWIO` and `CAP_SYS_ADMIN`, which SMART's pass-through commands need.
- **Root, to change.**
  A change that needs root runs through sudo on that machine, after its plan is shown and approved.
  Moving every such change to named systemd units, so that no account needs password-free sudo, is not finished.
  What sudo needs is below.

## What sudo needs

- **Over SSH, or without a terminal** (a timer, an agent, the GUI), lmice runs `sudo -n`, which never asks for a password.
  It works only where the account may use sudo without one.
  Where it may not, the step stops, changes nothing, and prints the command to run yourself.
- **In a terminal on the machine itself**, sudo asks for your password as it always does: `sudo -v` once, then the lmice command.
- **With the password in lmice's vault**, `lmice vault sudo VAULT/NAME -d NAME -y -- lmice COMMAND` runs one lmice command as root on that machine.
  It types the stored password for it, without showing it to you or an agent.
- **Reads need no sudo** once `lmice-probe.service` is installed (above).

To keep sudo password-protected, give the account no `NOPASSWD` rule.
Run root steps yourself in a terminal on the machine, or through `lmice vault sudo`.
`lmice rootuse` lists which commands sudo ran as root on each machine, so you can see what would still need it.

## What it never does

- **Change without approval.**
  A change prints its plan and waits for `-y`.
  Without a terminal and without `-y`, it exits 3 and changes nothing.
- **Delete what a change replaces.**
  A replaced file is kept as `.bak-DATE`, a restored folder as `.pre-restore-DATE`.
  Only two things are removed outright:
  - rebuildable build output (`lmice clean`)
  - a finished git worktree's checkout, of a repository under `~/Documents` (wherever the worktree lies), whose branch is merged into main with nothing uncommitted and no ignored file but build output.
    lmice runs `git worktree remove` without `--force` and keeps the branch, so its work stays in git.
- **Print a secret.**
  `lmice vault` stores secrets encrypted with age and uses them without showing them.
  `vault http` makes a web request with one; `vault code` gives a one-time code.
  Settings files that hold a secret are written with mode 0600.
- **Pass a private key back.**
  Output lmice brings from another machine (`fleet exec`, `windows run`, every MCP tool's answer) has each secret whose shape is unambiguous replaced before it is shown, whatever the command was:
  a PEM or OpenSSH private key block, an age identity (`AGE-SECRET-KEY-1...`, `AGE-SECRET-KEY-PQ-1...`, at least 50 characters after the `1`, so the name in a comment or a test is no key), WireGuard's `PrivateKey =` and `PresharedKey =` values, `wg show`'s private and preshared keys, a line that is only a 32-byte key in base64 (a `.key` file, `wg genkey`, `wg pubkey`), and the providers' tokens the push check refuses (GitHub, Supabase, Anthropic, OpenAI, AWS, Google, Stripe live, Slack, Hugging Face), a stand-in such as `xxxx...` or `EXAMPLE` excepted.
  In its place stands `[secret withheld by lmice: KIND, sha256 FIRST8]`, the first 8 hex digits of the secret's SHA-256, so two keys can be told apart.
  `PublicKey =` lines pass. The exit code stays the command's; one line on stderr counts what was withheld, and `fleet exec -o json` has it as `withheld`.
  The patterns live in one place, `lmicego/redact.go`. lmice prints no key, so a key moves with `cp` or `mv` on the machine (`lmice fleet exec server -- cp A B`) and is used through `lmice vault`.
- **Leave a secret lying unread.**
  `lmice secrets` reads the machine it runs on for secrets outside the vault, with a time budget (`--time`, 60 s by default) and never their values: only the kind, the file (and line), its age and the fix.
  - Where: the cloud-synced folders (OneDrive by its own environment variables and `OneDrive - ORG` folders, Dropbox by its `info.json`, Google Drive, iCloud Drive, a Mac's `~/Library/CloudStorage`), Desktop, Downloads, Documents, `~/.config/linuxmice` and the coding agents' transcripts (`~/.claude/projects`, `~/.codex/sessions`, or where `CLAUDE_CONFIG_DIR` and `CODEX_HOME` point) and prompt histories (`~/.claude/history.jsonl`, `~/.codex/history.jsonl`, where every prompt typed is kept apart from the sessions).
  - What: the shapes above from `redact.go` (a bare 32-byte key aside, as a public key has its shape), a key that needs a passphrase told apart, PuTTY keys, password managers' CSV and JSON exports (`.kdbx` is encrypted and passes), 1Password's `.1pux`, an unlocked folder vault (a `.tar` holding a vault's `NAME-MANIFEST.sha256`), files named like backup or recovery codes (a word such as backup, recovery, herstel or 2FA beside "codes", so postcodes pass) or a password list, Outlook data files and exports (`.pst`, `.ost`, Outlook's own folder `Documents\Outlook Files` included, where an export lands as `backup.pst`) and mailbox exports (`.mbox`, `.olm`), a vault key kept without a passphrase (its fix `lmice vault protect VAULT`, never a delete: the vault's secrets open with it alone; the agents' vault stays plain by design), any other file in the vault's key folder (`VAULT.key.wiping`, the plain key a stopped `vault protect` left, which `vault protect` run again removes, or a stray copy), and in a transcript a message the person typed alone that looks like a password.
    In a prompt history what was typed is each line's prompt: Claude Code's `display` and the text in its `pastedContents`, Codex's `text`.
    Saved web pages (`.html`, `.htm`, `.js`, `.css`) are read too.
  - No finding: a value published for everyone, kept in one list in `lmicego/secretsscan.go` (`secretsPublicExamples`) as the SHA-256 of each value and compared whole, never by a prefix: the example keys of wg(8) and wg-quick(8), and the Supabase CLI's local defaults (its `sb_secret_` and `sb_publishable_` keys and the legacy anon and service_role demo JWTs, the same for every local stack). Each entry names its source.
  - Not read: a file the cloud keeps online only (judged by its name, so nothing is downloaded), a file over 4 MB other than a transcript, a git checkout (the push check's), `testdata` and `fixtures`, rebuildable output; lmice's own keys, as their owners in the code name them (the vault's `VAULT.key`, `VAULT.key.age`, `VAULT.key.bak-DATE.age` and `VAULT.pub`, the fleet and reach key, a release host's signing key); in a transcript, what tools printed.
    In a copy of code without its `.git` (a folder below the place holding `go.mod`, `package.json`, `Cargo.toml` or `pyproject.toml`) a key's shape in source and tests passes; what a file's name says, an export, an unlocked folder vault and the keys in an `.env` or `id_` file are still found.
  - Severity: a private key or a password manager's export in a cloud folder is critical; info, for later: a Google API key (`AIza...`) on a saved web page (`.html`, `.htm`, `.js`, `.css`), as web pages embed browser keys and Google has them restricted to a site and its APIs in the Cloud console rather than kept secret (anywhere else, a transcript included, it is warn: a Gemini key has the same shape and bills its owner), an Outlook data file Outlook holds open now (or an `.ost`, its offline cache; a `.pst` not open may be an export and stays warn, and so does either in a cloud folder, which uploads it), and a token lmice reads from a file in `~/.config/linuxmice` (`github-releases-token`, `forgejo-token`, `forgejo-mirror-token`), outside the vault until lmice reads it from there; the rest warn.
    The exit is 4 when something critical or warn is found, 0 for info alone; Attention on lmice.exe and a Mac carries one item per file, at its worst finding.
  - Cost: a file unchanged since the last run is not read again (`~/.local/state/linuxmice/secrets-scan.json` holds kinds and places, never a value), as long as the rules are the same: the cache names them (a hash of the patterns and a number bumped with the scan's own logic), and a cache of other rules is read again whole, so a new pattern reaches old files.
    A run stopped at its budget writes where it stopped in the same file, per place, so a stopped `lmice secrets PATH` keeps its own and leaves the usual places' one; the next run starts there and goes round to it, so every place is read within a few runs. Every run reads at least one file, even when the passes by name and cache took the whole budget. One file that takes longer than a whole budget needs a longer `--time`.
    Measured 2026-12-07 on a Windows laptop: 5.3 GB of transcripts (1,343 files) in 10.9 s on a warm disk cache, 0.3 s unchanged; a Go install of 15,659 files (2,001 read) in 7.4 s, 0.3 s unchanged.
  - `lmice secrets forget FILE:LINE -y` takes a secret out of a transcript or a prompt history: the values that line holds become `[removed]` there and in every other line where they stand as a word of their own, written as there (an agent's or a tool's repeat of it), never inside a longer word or the session's ids (`id`, `uuid`, and any key ending in `Id`, `ID`, `Uuid` or `_id`: `parentUuid`, `leafUuid`, `sessionId`, `requestId`, `toolUseID`, `session_id` and the like), which hold its chain; on the line itself only inside what was typed (the message's content, a history's prompt), never its `cwd` or another path. Each changed line is checked to still be valid JSON and the number of lines is said.
    It keeps no copy of the file before: that copy would hold exactly the secret it removes, and nothing else could be lost, as only the value becomes `[removed]`. The new file is written beside the old one, synced to disk and renamed over it, so the transcript is never half written; if the rename fails the new file is removed, read-only or not. A copy an earlier forget kept (`FILE.bak-YYYY-MM-DD` or `FILE.bak-YYYY-MM-DD-HHMMSS`, the names it gave them) is removed with it, and said; until then the scan names it. Any other `FILE.bak-*` is left and named as kept.
    A transcript written in the last 10 minutes is refused: its session may still be open and would write over the change. So is one whose size or time changed after it was read, checked again right before the rename.
- **Listen beyond what it must.**
  The GUI listens on 127.0.0.1 unless told otherwise.
  On a LAN, it answers private addresses only, and every view needs a token or a signed-in browser.
  Changes from the GUI stay off until `MICEDALE_ACTIONS=1`.
- **Ask an outside service without a reason.**
  A check that asks one (a vendor's API, a code host) asks only when a local fact says something changed, and keeps the last answer.
- **Install what it did not check.**
  Only the release builder compiles.
  Machines install archives whose minisign signature matches the key built into lmice and its install scripts ([SECURITY.md](../SECURITY.md)).

## The record

| Command | Records |
| --- | --- |
| `lmice changes` | every change lmice made, on every machine, with who started it (a person, a timer, an agent) |
| `lmice tweaks -d NAME` | everything that differs from a stock install on a machine, each with a name and a reason, including changes made by hand (`lmice tweaks note`) |
| `lmice guard` | reads commits for personal data before a push leaves; can limit a repository to the remotes it may go to |

## Agents

An AI agent uses the same commands as a person, with the same approval: it gets exit 3 where a person would be asked.
`lmice mcp` offers the commands as MCP tools.
A tool that changes something is marked as such, so the agent's client asks the person first, and only that approval is passed on as `-y`.
An agent uses a secret through `lmice vault` without seeing it.
A vault can say which uses agents may make of each secret.

**While agents run as your own account, the vault's agent gates are advisory, not a boundary.**

- lmice tells an agent from you by what it can see: an agent's environment, no terminal.
- lmice tells the GUI from anyone else by a random proof the GUI writes at every start into a file only your account may read.
- A process of your account can read that file, your vault's key files and the approval files too.
  An agent that set out to get around the gates could do so.
- The gates stop an agent that follows the rules, and a prompt that asks it not to, from showing or approving a secret.
  They do not stop a program written to get around them.
- What makes them a boundary is running agents in an account of their own, which cannot read your files or the GUI's proof.
  On Windows, lmice.exe has its part of that separation: the vault broker (below); the account itself is made once by an administrator.

### On a Windows PC

lmice.exe keeps a Windows PC's own vault (added 2026-11-26).
The same holds there, with two differences:

- Its key files live in the profile, which Windows lets your account, SYSTEM and the PC's administrators read (on a managed PC, its IT too).
  They are no more private than the profile.
- There is no GUI to approve a use.
  A secret or vault set to ask first is answered only by a person at a terminal, and an agent's use of one is refused.

Where it lives, and its backup:

- Each vault's key is in `~/.config/linuxmice/vault`: `V.key` plain, or `V.key.age` sealed with a passphrase (`lmice vault protect V`), with `V.pub` beside it.
  Its entries are in `~/.local/share/linuxmice/vault/V`: `NAME.age` encrypted, `NAME.toml` the plain part (kind, user, sites).
- `lmice setup save` puts each vault that is sealed with a passphrase and post-quantum into the PC's copy in a cloud-synced folder, as it is on disk, still encrypted: the vault survives a dead disk, a theft or a wipe, and whoever reads the copy needs the passphrase too.
  Only post-quantum sealed vaults are copied; any other stays out (below).
  A vault whose key is plain on disk never goes in: in the copy that key would open it.
  Nothing is opened to make the copy; `save` reads the age headers and refuses a vault whose key is not sealed with a passphrase alone, at age's own scrypt work factor (18) or more.
- `lmice setup restore-vault --from COPYDIR -y` puts a vault back on a new PC, never over a vault that is there.
  It takes only what `save` writes (`V.key.age`, `V.pub`, `data/NAME.age`, `data/NAME.toml`), each checked as `save` checks it, and follows no link or junction; anything else refuses the vault, named.
- A vault's key is post-quantum: `age-keygen -pq` (age 1.3 and later), a hybrid ML-KEM-768 + X25519 key whose public half starts `age1pq1`.
  An X25519 public half (`age1...`) is in every copy of the vault, in `V.pub` and in each entry's header; a quantum computer could later derive the key from it and open every entry without the passphrase.
  So `setup save` copies a vault only when its `V.pub` is `age1pq1` and every entry's recipients are post-quantum; any other is named with its fix (`lmice vault rekey V --pq`; a missing `V.pub`, `lmice vault fix-pub V`), and `setup copy` and Attention say so too.
  An earlier copy of a vault refused as classical is removed from the copy, as it is what a quantum computer could open later; `save` says so, and that the cloud's version history and recycle bin may still keep it, to be deleted there too (named for OneDrive, Dropbox, Google Drive and iCloud Drive when the copy is in one of their folders).
  A rekey and a save each drop the kept answer of `lmice ports kex daily`, so Attention reads the vaults again rather than naming one fixed a day late.
  The same question for one vault is `vaultPostQuantum(V)` in lmicego, for `lmice ports kex` to ask.
  `vault init` and `vault protect` refuse an age older than 1.3, naming the update (`winget upgrade FiloSottile.age`).
- `lmice vault rekey V --pq -y` gives a vault with an X25519 key a new post-quantum one.
  Each entry is decrypted to memory, encrypted again to the new key into a folder beside the vault, read back and opened with the new key; nothing is written plain.
  The folder is then swapped in whole, the old one kept as `V.bak-DATE`, the old key kept as `V.key.bak-DATE.age` (still sealed), and `V.pub` replaced last; a run stopped before the swap leaves the old vault as it was, and one stopped during the swap is finished by running it again, with no passphrase.
  A protected vault is rekeyed only by a person at a terminal: age asks four times, once for the current passphrase, twice for the new one and once to check the new sealed key opens.
  With `--generate` there are two prompts: age asks the current passphrase, and the person types back the new one lmice made and showed once.
  The agents' plain vault is rekeyed without one, its new key plain as before; an agent rekeys it only when the vault's agents policy is `use` (`never` and `ask` refuse it).
  The old folder and key open with the old key alone: remove them once a secret opens with the new one.
- `lmice vault rekey V1 V2... --pq [--generate] -y` (or `--all`) rekeys several vaults in one run, one after the other, each as above, whole or not at all.
  Every check, the one question and every sealed vault's current passphrase (age asks once per vault, naming it) come before the first change, so a wrong passphrase changes nothing anywhere.
  With `--generate` lmice then makes one new passphrase, shows it once and has it typed back once, and seals every new key with it: one prompt per sealed vault and one type-back, where separate commands took two per vault and a new passphrase each.
  A plain vault named with `--generate` is sealed with it too, as `protect` would: its old plain key kept encrypted to the new key, then overwritten and removed, its agents policy `never`.
  The agents' vault is never sealed: named with `--generate` it is refused, under `--all` it stays plain; a plain vault holding a secret agents use is refused before anything, as sealing it would cut them off (`protect` moves those first).
  A vault already post-quantum and sealed is left as it is, its passphrase unchanged; post-quantum means its key is age1pq1 and no entry carries an X25519 stanza, and one whose key is but an entry is not is rekeyed.
  A failure in one vault leaves the vaults before it done and that one as it was (or its swap to finish, with no passphrase), and says so with what to type; a swap that seals a vault is finished only by a person at a terminal.
- `lmice vault copy V/NAME[:field]` puts a value on the clipboard rather than the screen, for a person at a terminal only (an agent, a program or `-o json` is refused, as for `show`), and records the use as `show` does.
  After 30 seconds it empties the clipboard if it still holds the value; Ctrl+C or the window closing empties it sooner, and something copied since is left.
  On Windows the value goes on with the formats Windows reads to keep it out of clipboard history and the cloud clipboard (`CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` 0) and to ask clipboard monitors to leave it (`ExcludeClipboardContentFromMonitorProcessing`); whether the clipboard still holds it is read from the clipboard's sequence number, never by reading the value back.
  On Linux and macOS the desktop's own program puts it there, the value on its stdin (pbcopy, wl-copy, xclip; without one copy is refused before the vault is opened), and it is read back and compared in memory to decide the clearing.
  While it is on the clipboard any program of this account can read it, as any pasted password; a clipboard manager that ignores those formats, or one on Linux, may keep a copy.
  On macOS pbcopy cannot mark the value concealed or local-only (`org.nspasteboard.ConcealedType`), so Universal Clipboard may send it to the account's other Apple devices and a clipboard manager may keep it; on Linux the hint KDE's Klipper reads for a password (`x-kde-passwordManagerHint`) is not set, so Klipper may keep it in its history.
  The window closing ends the wait and clears it as Ctrl+C does (SIGHUP on Linux and macOS, SIGTERM on Windows), listened for before the value is put there; a clipboard that cannot be read back is said to perhaps still hold the value, never taken as copied over.
- One write at a time per vault: `rekey`, `protect`, `add`, `remove`, `uses`, `ask` and `fix-pub` hold the vault's lock, `V.lock` beside its key (made with O_EXCL, the process id inside; a lock whose process is gone is taken over).
  While a rekey has not finished (`V.rekey-commit` or a `*.rekey-new` part is there), every other write refuses and names the fix, `lmice vault rekey V --pq -y`: a write between the rekey's copy and its swap would be lost with the old folder, or encrypted to the old key.
- One change of `vault.toml` at a time, across vaults: every writer (`init`, `agents`, `broker`, `protect`, `rekey`, `setup restore-vault`) holds `vault.toml.lock` beside it (O_EXCL, the process id inside, taken over when that process is gone) while it reads the file as it is now, makes its one change and writes it; another waits up to 10 seconds, then refuses with nothing changed.
  A vault's own lock does not cover another vault's policy in the same file, so without it a rekey of several vaults and `vault agents` on another vault could each write what they read and lose the other's change.
- `--generate` (`vault protect`, `vault rekey`) makes the new passphrase: 8 words of the EFF large wordlist, built into lmice, each picked with crypto/rand, about 103 bits.
  It is shown once, to a person at a terminal, to be stored in a password manager, and typed back once from there to prove it is stored; three wrong tries change nothing.
  It is never left in the terminal that ran the command: an agent can read the terminal panel of the app it runs in, and a terminal's scrollback keeps what it showed.
  On Windows lmice shows it in a console window of its own (`lmice vault passphrase --show-once HANDLE`, the text through an inherited pipe, never a command line or an environment), which waits for Enter, clears itself and closes; the calling terminal says only that a window opened.
  On Linux and macOS it is shown in the calling terminal, and after Enter the screen and its scrollback are cleared (`ESC[2J ESC[3J ESC[H`) before the type-back.
  A clearing does not undo a terminal that logs to a file, a screen recorder, or an agent that read the screen while it showed.
  lmice gives it to age through age's own batchpass plugin (`age -e -j batchpass`), never on a command line or in lmice's environment, and holds it as bytes it wipes after use; the sealed key is the same scrypt file `age -p` writes, at work factor 18, and opens with the passphrase typed at age's prompt.
  - On Linux and macOS it goes through a pipe (`AGE_PASSPHRASE_FD`): age gets the read end as its descriptor 3, the plugin age starts inherits it, and the phrase is in the pipe only until the plugin reads it. A process of the same user could open the pipe through `/proc` and read it first; the plugin would then get nothing, and the seal fails rather than going on.
  - On Windows there is no such way: the plugin reads `AGE_PASSPHRASE_FD` as a handle, and age, a Go program, passes a program it starts only its standard handles. So the phrase is in `AGE_PASSPHRASE`, in age's environment alone, for one seal or one open (seconds); a process of the same user could read age's environment in that time, as it could read lmice's memory. That is the trust a passphrase typed at this terminal has already.
- `lmice vault passphrase [--words N]` shows such a passphrase (6 to 32 words, 8 by default) to a person at a terminal, the same way (a window of its own on Windows, cleared after Enter), and refuses in an agent's shell, a pipe or `-o json`.
  `--into V/NAME -y` stores it as a new secret's password without showing it, never over an existing secret, and refuses a name that reads as that vault's own passphrase (`work/passphrase`, `work/work-vault`): a vault's own passphrase in that vault is locked inside what it opens.
- age encrypts no file to an X25519 and a post-quantum recipient together, so vault.toml's `backup_recipient` must be `age1pq1` once the vault's key is; `rekey` refuses before it changes anything while it is not.
- Adding a secret encrypts it to `V.pub` without the passphrase, so a `V.pub` put there by someone else would make each new secret readable by them.
  Each time a person opens the sealed key, lmice compares the key's public half with `V.pub`, and on a mismatch opens nothing and says so as critical; `lmice vault fix-pub V -y` writes the right `V.pub` and names each secret encrypted to the other key, to be changed where it is used.

The copy in a cloud-synced folder is protected by the passphrase alone.
The cloud's administrators, its retention and its version history can reach every old copy, so a changed passphrase does not take the old copies out of reach: each stays open to the passphrase it was sealed with.
What matters is a long passphrase from the start (16 characters or more, from a password manager), long enough that guessing it from a copy is out of reach.

A review of lmice.exe's vault on 2026-11-26 found three consequences:

- **A secret given the `run` use can be seen by the agent that runs the command.**
  `vault run` strips the value from what the command prints.
  The agent chooses the command, so it can print the value in a form the stripping does not know (hex, one character per line, into a file).
  Give `run` only where the agent may see the secret.
- **"A person at a terminal" is told by the environment and a console on standard input.**
  An agent can start a new console window or a pseudo-console of its own.
  On Windows that test stops an agent that follows the rules, not one set on getting around it.
  The refusal of an agent's shell reads environment variables an agent can unset, so it is advice; for a protected vault the real barrier is age's own passphrase prompt, which only the person who knows the passphrase answers.
- **What holds an agent back is a boundary outside it**, the same for every agent and every tool that runs one.
  That boundary is an account of its own on the machine, which cannot read your vault files or keys (the separation above, not finished).
  lmice relies on no one agent's own permission settings.
  Where an agent's tool has such settings, keeping it away from `~/.config/linuxmice/vault*` and from `age -d` helps.
  Those settings are yours to set, never an agent's.

### The vault broker

`lmice vault serve --socket PATH -y` runs in your account and serves agents that run in an account of their own, which cannot open your profile.
The agents' lmice reaches it over a Unix socket in a folder only the two accounts may open (`lmice vault broker SOCKET -y` in theirs).

- The socket's folder is the boundary, and serve checks it rather than assuming it.
  - **On Windows:** the folder and the socket may let in only you, SYSTEM, the Administrators and one other user, the agents' account. A group (Users, Authenticated Users, Everyone, a domain group), a second account, or an owner other than you, SYSTEM or the Administrators is refused, and the message gives the `icacls` line that closes the folder. A new folder under `C:\` lets Authenticated Users in, so serve makes a missing folder itself, its inheritance off and only you and SYSTEM in; an agents' account is added to it by hand. A Temp folder may let in a sandbox's group.
  - **On Linux and macOS:** the folder is yours and closed to "other"; the agents' account comes in through its group.
- Every caller counts as an agent: the broker never takes its own console for a person, so your gates hold for each use (`vault agents`, `vault uses`; a protected vault never).
  The gates come before anything is opened, so an agent learns nothing of a secret it may not use, not even its sites.
- A web request and a one-time code are made in your account; only the answer goes back, byte for byte.
  - A web request goes only to one of the secret's own sites, `www.` aside. A subdomain goes only when it is listed itself, so a secret of a site many tenants share never reaches another tenant's host.
  - The answer is scrubbed of the secret: as is, Base64, URL-encoded, inside a JSON string and as HTML.
    The scrub is a net, not the boundary: an answer can hold what the request made, such as a new token minted with the secret.
- `run` hands the values to the agents' account, for a secret you gave `run` alone: the command runs there.
  It hands only a password or a user name. A secret's one-time code seed and its note (often recovery codes) go to a person only; a code is `vault code`.
  The command a run names is in your change log as the agent's own words.
- A run takes secrets of the agents' own vaults or of yours, never both. A `vault init` in the agents' account makes vaults of its own, whose names then stay there.
- A secret that asks first is refused, as for any agent on lmice.exe.
- Nothing else crosses: `show`, `uses`, `agents`, `ask`, `protect` and the key files stay yours.
- Every use is in your change log, as "an agent through the vault broker". A run whose values did not reach the agent says so.
- Uses run one at a time.
  A caller that is slow to send or to read holds up no other caller, and a fault in one use ends that use, not the broker.
  An agent waits five minutes. After that, the use may have been made all the same; your change log says.
- You start it at your terminal; an agent or a program may not.
- `--sign VAULT/NAME` is the one grant past those gates, and only you give it, at the broker's start.
  The broker opens that release key once (a protected vault asks for its passphrase there) and keeps it in memory until it stops.
  An agent then signs a release's checksum lines through it (`lmice tools publish`), never anything else and never holding the key; each signature is in your change log.
  Closing the broker locks the key again.

Code an agent writes reaches your account only through git, read before it is merged: a hook or a test from its checkout, run in your account, would run as you.

An agent may not:

- replace a stored secret.
  A blank password keeps the stored one; otherwise a new site of the agent's choosing could take the secret there through `vault http`.
- copy a secret out of Windows Credential Manager.
- add a target a secret is written to.

`vault http` sends only to a site's own https port, with no user part, and never through a proxy.

## History

- 2026-12-08: `vault rekey` takes several vaults (or `--all`) with one new passphrase for all, sealing a plain vault named with `--generate`; `vault copy` puts a value on the clipboard, kept out of Windows' clipboard history, and clears it after 30 seconds.
- 2026-12-08: after a review, one write at a time per vault and none while a rekey has not finished; a generated passphrase shown in a window of its own on Windows and cleared after Enter everywhere; batchpass through a pipe on Linux and macOS; an agent's rekey of the plain vault follows its agents policy; a classical vault's earlier copy removed from the cloud copy; a rekey and a save drop the kept `ports kex` answer; a git remote's host that starts with `-` refused before `ssh -G`.
- 2026-12-08: `--generate` for `vault protect` and `vault rekey`, and `lmice vault passphrase`, from the EFF large wordlist.
- 2026-12-07: a vault's key is post-quantum (`age-keygen -pq`), `lmice vault rekey V --pq` moves an X25519 vault to one, and `setup save` copies only post-quantum vaults: an X25519 copy is open to a quantum computer later, without the passphrase.
- 2026-12-07: after a review of the vault copy, opening a sealed key checks `V.pub` belongs to it (`vault fix-pub` repairs it), `restore-vault` takes only what `save` writes and follows no link or junction, a key below age's scrypt work factor is refused, and a vault whose old copy the sync client holds no longer stops the others.
- 2026-12-07: a sealed vault goes into lmice.exe's daily copy in a cloud-synced folder, still encrypted, and `setup restore-vault` puts it back; until then the vault stayed out of the copy, and a dead disk lost it.
- 2026-12-07: after a further review, a Google API key is info only on a saved web page (a Gemini key has its shape and bills its owner), an Outlook data file in a cloud folder is warn, the coding agents' prompt histories are read, and `secrets forget` refuses a transcript changed since it was read, syncs before its rename, and leaves ids, paths and `.bak-` files it did not write alone. A health command's stderr is read apart from its answer, which is capped at 64 KB.
- 2026-12-07: after the first scan of a real laptop and two reviews, `lmice secrets` no longer reports published example keys (a saved wg(8) manual, a local Supabase stack's defaults), makes a Google browser key info, reads Outlook's own folder, keeps an `.env` in a copy of code, says a leftover plain vault key and lmice's token files, and moves on when its passes by name take the whole budget; `secrets forget` keeps no copy holding the secret it removes and leaves ids and longer words alone.
- 2026-12-07: `lmice secrets` reads a machine for secrets lying outside the vault, after backup codes, unencrypted vault copies, a supplier's login keys and photos of passwords were found in a laptop's cloud and download folders, and a password typed to a coding agent in a transcript kept for 100 years. Providers' tokens joined `redact.go`.
- 2026-12-03: output brought back from another machine has its private keys withheld (`lmicego/redact.go`).
- 2026-11-26: lmice.exe's own vault on Windows; after its review, agents may no longer replace a stored secret, copy one out of Windows Credential Manager or add a target, and `vault http` sends only to a site's own https port.
