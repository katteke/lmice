# Managed user services and workspace mirrors

Two adapters of the Debian bootstrap ([README.md](README.md)), each run on
its own: one manages long-running user applications, the other copies an
application's workspace between devices.

## Managed user services

Long-running user applications are declared as LinuxMice workload profiles,
not hard-coded into the Mint workstation profile. The reusable manager keeps
service lifecycle, health, and version policy separate from application state:

```sh
bootstrap/debian/linuxmice-user-service --help
```

Use `plan` and `status` for read-only inspection, and approval-gated lifecycle
commands when a declared service should be activated or taken offline. Its
`--help` describes the descriptor and what the manager owns.

## Workspace mirrors

Application-owned copies between devices are declared separately from Git
continuity and backups. The reusable adapter only validates, reports, and
explicitly runs a local sync script; it does not install a scheduler or infer
retention:

```sh
bootstrap/debian/linuxmice-workspace-mirror \
  --manifest ~/.config/linuxmice/workspace-mirrors/example.profile plan
bootstrap/debian/linuxmice-workspace-mirror \
  --manifest ~/.config/linuxmice/workspace-mirrors/example.profile status
bootstrap/debian/linuxmice-workspace-mirror \
  --manifest ~/.config/linuxmice/workspace-mirrors/example.profile run -y
bootstrap/debian/linuxmice-workspace-mirror \
  --manifest ~/.config/linuxmice/workspace-mirrors/example.profile \
  set-mode paused -y
```

For a declared `mirror`, `set-mode` can select `pull`, `push`, `mirror`, or
`paused`; the scheduler must call the manager's `run -y` boundary so the
active mode is enforced. Directional modes hold opposite-side changes rather
than force-overwriting them.

A typical mirror is a conflict-safe two-way laptop ↔ server workspace
mirror over SSH/rsync, coordinated only by the server and scheduled by the
user's hourly crontab. Git metadata is outside this file
mirror. Copy [the descriptor template](workspaces/example-mirror.profile.example)
into ignored user configuration before customizing it.
