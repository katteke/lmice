# Contributing

Thank you for looking.

## Issues: welcome

Open an issue for a bug, an unclear message or a missing feature. A good
report has:

- what you ran, exactly, and what it printed (`-o json` output helps);
- what you expected instead;
- your system and lmice's version (`lmice --version`).

Leave out anything private: your machines' names and addresses, keys,
tokens, paths with your name in them. lmice's own output never prints a
secret, but a log you paste might hold one.

## Maintenance and support

lmice is maintained by Katteke on a best-effort basis: issues
are read and answered when time allows, with no response time promised.
There is no paid support yet; security reports go first ([SECURITY.md](SECURITY.md)).

## Pull requests: not accepted for now

Code contributed under the AGPL stays its author's. Until a contributor
agreement is settled, pull requests are closed without review, so that
everything in lmice can be licensed the same way later. An issue that
describes the change is the way to propose one for now.

## How the code is written

For reading the code, or for a fork:

- Commands are written in Go (`lmicego/`, standard library first), each part
  with its tests.
- A feature is a command first (`-o json`, `-n`, `-y`, exit 3 without
  approval), then a page in the GUI.
- A product lmice sets up is data in `components/NAME.toml`, never code
  inside lmice.
- Tests never reach the real machine: they set their own `HOME` and replace
  notifications, network calls and devices with stand-ins.
- Nothing in the product is about one person's setup: no machine names,
  addresses, accounts or home folders, in code, tests or comments.
- Never destructive: a change keeps what it replaces.

[AGENTS.md](AGENTS.md) has the same rules for coding agents.
