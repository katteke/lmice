# Windows compatibility bootstrap

Status: internal pre-package dogfood compatibility tools for Windows 11. These
files do not turn Windows into LinuxMice OS and do not claim general Windows
endpoint-management support.

## Workspace mirrors

The Windows workspace-mirror manager implements the same schema-1 descriptor
and plan/status/run boundary as the Debian compatibility adapter:

```powershell
.\bootstrap\windows\linuxmice-workspace-mirror.ps1 plan `
  -Manifest "$HOME\AppData\Local\LinuxMice\workspace-mirrors\example.profile"

.\bootstrap\windows\linuxmice-workspace-mirror.ps1 status `
  -Manifest "$HOME\AppData\Local\LinuxMice\workspace-mirrors\example.profile"

.\bootstrap\windows\linuxmice-workspace-mirror.ps1 run `
  -Manifest "$HOME\AppData\Local\LinuxMice\workspace-mirrors\example.profile" `
  -Yes
```

The manager only validates, reports, and runs the declared machine-local
PowerShell adapter. Paths must remain below the current user profile. The
adapter must not be a symlink/reparse point or broadly writable through its
Windows ACL. `run` is approval-gated.

Copy
[`workspaces/example-mirror.profile.example`](workspaces/example-mirror.profile.example)
and [`workspaces/example-pull.ps1.example`](workspaces/example-pull.ps1.example)
into ignored user configuration before adding real endpoint paths. The native
[`Invoke-LinuxMiceFileMirror.ps1`](workspaces/Invoke-LinuxMiceFileMirror.ps1)
transport can receive from a local directory or a private SMB/UNC source. It:

- compares file size and modification time before copying;
- prunes excluded directory trees before enumeration;
- includes modified, untracked, and ignored files unless excluded;
- moves overwritten and source-deleted destination files into a timestamped
  trash tree when `deletion-policy backup` is declared;
- serializes runs with a per-user named mutex;
- fails or explicitly skips source reparse points according to policy; and
- removes only timestamped trash generations older than the declared retention
  window.

For a source already exposing normal SSH, a LinuxMice-native SSH transport is
future work. The current Windows compatibility path intentionally uses only
PowerShell and the existing Windows file/SMB facilities; it does not require a
separate transfer product or package manager installation.

Register an hourly per-user task only after `plan` and a manual run succeed:

```powershell
.\bootstrap\windows\Register-LinuxMiceWorkspaceMirrorTask.ps1 `
  -Manager "$env:LINUXMICE_REPOSITORY_ROOT\bootstrap\windows\linuxmice-workspace-mirror.ps1" `
  -Manifest "$HOME\AppData\Local\LinuxMice\workspace-mirrors\example.profile" `
  -IntervalMinutes 60 `
  -Yes
```

The task runs only in the signed-in user's session and stores no Windows
password. A private SMB source should be read-only, require a dedicated
credential, require SMB 3 encryption, and be reachable only through the
declared private network. Tailscale reachability is transport, not
authorization.

This remains a one-way receive mirror. Do not edit the destination expecting
changes to return to the source. With deletion backup enabled, an overwritten
destination edit is retained locally, but conflict resolution and explicit
writer handoff remain separate continuity work.
