[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("plan", "status", "run", "help")]
    [string]$Command = "plan",

    [string]$Manifest = $env:LINUXMICE_WORKSPACE_MIRROR_MANIFEST,

    [switch]$Yes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ProgramName = "linuxmice-workspace-mirror"
$TaskNamePrefix = "LinuxMice Workspace Mirror - "
$IsWindowsHost = $env:OS -eq "Windows_NT"

function Write-Failure {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [int]$ExitCode = 1
    )

    [Console]::Error.WriteLine(("{0}: {1}" -f $ProgramName, $Message))
    exit $ExitCode
}

function Show-Usage {
    @"
Usage: linuxmice-workspace-mirror.ps1 COMMAND -Manifest PATH [-Yes]

Commands:
  plan       Validate and display the declared mirror; read-only.
  status     Inspect Task Scheduler and last-run state; read-only.
  run        Execute the declared local sync adapter (requires -Yes).
  help       Show this help.

The adapter observes and runs an application-owned PowerShell script. It does
not create scheduled tasks, resolve conflicts, commit, push, or infer backup
retention.
"@
}

function Get-UserHome {
    $userHome = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([string]::IsNullOrWhiteSpace($userHome)) {
        $userHome = $HOME
    }
    if ([string]::IsNullOrWhiteSpace($userHome)) {
        Write-Failure "cannot determine the current user profile"
    }
    return [IO.Path]::GetFullPath($userHome)
}

function Resolve-UserPath {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )

    if ($Value.Contains("`r") -or $Value.Contains("`n")) {
        Write-Failure "$Label contains a control character"
    }

    $userHome = Get-UserHome
    $expanded = [Environment]::ExpandEnvironmentVariables($Value)
    if ($expanded -eq "~") {
        $expanded = $userHome
    }
    elseif ($expanded.StartsWith("~/") -or $expanded.StartsWith("~\")) {
        $expanded = Join-Path $userHome $expanded.Substring(2)
    }

    try {
        $fullPath = [IO.Path]::GetFullPath($expanded)
    }
    catch {
        Write-Failure "$Label is not a valid path: $Value"
    }

    $homePrefix = $userHome.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith($homePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        Write-Failure "$Label must remain below the current user profile: $Value"
    }

    if ($IsWindowsHost) {
        $root = [IO.Path]::GetPathRoot($fullPath)
        if ($fullPath.Substring($root.Length).Contains(":")) {
            Write-Failure "$Label must not use an alternate data stream: $Value"
        }
    }

    return $fullPath
}

function Assert-NotReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Failure "$Label must not be a symlink or reparse point: $Path"
    }
}

function Test-BroadWriteAccess {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not $IsWindowsHost) {
        return $false
    }

    $unsafeSids = @(
        "S-1-1-0",       # Everyone
        "S-1-5-11",      # Authenticated Users
        "S-1-5-32-545",  # Builtin Users
        "S-1-5-32-546"   # Builtin Guests
    )
    $writeRights = [Security.AccessControl.FileSystemRights]::Write -bor
        [Security.AccessControl.FileSystemRights]::Modify -bor
        [Security.AccessControl.FileSystemRights]::FullControl -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership

    foreach ($rule in (Get-Acl -LiteralPath $Path).Access) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        try {
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        }
        catch {
            continue
        }
        if ($unsafeSids -contains $sid -and (($rule.FileSystemRights -band $writeRights) -ne 0)) {
            return $true
        }
    }
    return $false
}

function Read-MirrorManifest {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Failure "mirror descriptor is missing: $Path"
    }
    Assert-NotReparsePoint -Path $Path -Label "mirror descriptor"

    $allowedFields = @(
        "schema", "id", "description", "mode", "source-label", "destination",
        "sync-script", "log-file", "scheduler", "schedule", "deletion-policy",
        "desired-state"
    )
    $values = @{}
    $lineNumber = 0

    foreach ($rawLine in [IO.File]::ReadAllLines($Path)) {
        $lineNumber += 1
        $line = $rawLine.Trim()
        if ($line.Length -eq 0 -or $line.StartsWith("#")) {
            continue
        }
        $match = [regex]::Match($line, "^(\S+)\s+(.+)$")
        if (-not $match.Success) {
            Write-Failure "${Path}:${lineNumber}: expected a field and value"
        }
        $key = $match.Groups[1].Value
        $value = $match.Groups[2].Value.Trim()
        if ($allowedFields -notcontains $key) {
            Write-Failure "${Path}:${lineNumber}: unknown descriptor field $key"
        }
        if ($values.ContainsKey($key)) {
            Write-Failure "${Path}:${lineNumber}: duplicate descriptor field $key"
        }
        if ([string]::IsNullOrWhiteSpace($value)) {
            Write-Failure "${Path}:${lineNumber}: missing value for $key"
        }
        $values[$key] = $value
    }

    foreach ($required in $allowedFields) {
        if (-not $values.ContainsKey($required)) {
            Write-Failure "descriptor requires $required"
        }
    }
    if ($values["schema"] -ne "1") {
        Write-Failure "descriptor schema 1 is required"
    }
    if ($values["id"] -notmatch "^[a-z0-9][a-z0-9-]*$") {
        Write-Failure "invalid mirror id: $($values['id'])"
    }
    if ($values["description"].Contains("`r") -or $values["description"].Contains("`n") -or $values["description"].Contains("%")) {
        Write-Failure "description contains a forbidden character"
    }
    if (@("pull", "push", "mirror") -notcontains $values["mode"]) {
        Write-Failure "mode must be pull, push, or mirror"
    }
    if (@("cron", "systemd-user", "task-scheduler", "manual") -notcontains $values["scheduler"]) {
        Write-Failure "scheduler must be cron, systemd-user, task-scheduler, or manual"
    }
    if ($values["schedule"] -notmatch "^[A-Za-z0-9._-]+$") {
        Write-Failure "schedule must be a simple label"
    }
    if (@("backup", "none", "forbid") -notcontains $values["deletion-policy"]) {
        Write-Failure "deletion-policy must be backup, none, or forbid"
    }
    if (@("enabled", "disabled", "manual") -notcontains $values["desired-state"]) {
        Write-Failure "desired-state must be enabled, disabled, or manual"
    }

    $destination = Resolve-UserPath -Value $values["destination"] -Label "destination"
    $syncScript = Resolve-UserPath -Value $values["sync-script"] -Label "sync-script"
    $logFile = Resolve-UserPath -Value $values["log-file"] -Label "log-file"

    Assert-NotReparsePoint -Path $destination -Label "destination"
    Assert-NotReparsePoint -Path $logFile -Label "log-file"
    if (-not (Test-Path -LiteralPath $syncScript -PathType Leaf)) {
        Write-Failure "sync-script is missing: $syncScript"
    }
    Assert-NotReparsePoint -Path $syncScript -Label "sync-script"
    if ([IO.Path]::GetExtension($syncScript) -ne ".ps1") {
        Write-Failure "sync-script must be a PowerShell .ps1 file: $syncScript"
    }
    if (Test-BroadWriteAccess -Path $syncScript) {
        Write-Failure "sync-script is writable by a broad Windows principal: $syncScript"
    }

    return [pscustomobject]@{
        Id = $values["id"]
        Description = $values["description"]
        Mode = $values["mode"]
        SourceLabel = $values["source-label"]
        Destination = $destination
        SyncScript = $syncScript
        LogFile = $logFile
        Scheduler = $values["scheduler"]
        Schedule = $values["schedule"]
        DeletionPolicy = $values["deletion-policy"]
        DesiredState = $values["desired-state"]
    }
}

function Get-SchedulerState {
    param([Parameter(Mandatory = $true)]$Configuration)

    if ($Configuration.Scheduler -eq "manual") {
        return "manual"
    }
    if ($Configuration.Scheduler -ne "task-scheduler" -or -not $IsWindowsHost) {
        return "unsupported-on-this-host"
    }
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        return "unavailable"
    }
    $taskName = $TaskNamePrefix + $Configuration.Id
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($null -eq $task) {
        return "not-configured"
    }
    if ($task.State -eq "Disabled") {
        return "disabled"
    }
    return "configured"
}

function Get-LogState {
    param([Parameter(Mandatory = $true)]$Configuration)

    $result = "no-log"
    $lastAt = ""
    $lastSuccessAt = ""
    if (-not (Test-Path -LiteralPath $Configuration.LogFile -PathType Leaf)) {
        return [pscustomobject]@{ Result = $result; LastAt = $lastAt; LastSuccessAt = $lastSuccessAt }
    }

    $lines = @(Get-Content -LiteralPath $Configuration.LogFile -Tail 200)
    if ($lines.Count -eq 0) {
        return [pscustomobject]@{ Result = $result; LastAt = $lastAt; LastSuccessAt = $lastSuccessAt }
    }
    $lastLine = [string]$lines[-1]
    if ($lastLine -match "\sok$") {
        $result = "ok"
    }
    elseif ($lastLine -match "\sskip:") {
        $result = "skipped"
    }
    elseif ($lastLine -match "\serror:") {
        $result = "error"
    }
    else {
        $result = "unknown"
    }
    if ($lastLine -match "^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})") {
        $lastAt = $matches[1]
    }
    foreach ($line in $lines) {
        if ($line -match "^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*\sok$") {
            $lastSuccessAt = $matches[1]
        }
    }
    return [pscustomobject]@{ Result = $result; LastAt = $lastAt; LastSuccessAt = $lastSuccessAt }
}

function Write-SchedulerLine {
    param([Parameter(Mandatory = $true)]$Configuration)
    $state = Get-SchedulerState -Configuration $Configuration
    "Scheduler: {0} ({1}; {2})" -f $Configuration.Scheduler, $Configuration.Schedule, $state
}

function Invoke-Plan {
    param([Parameter(Mandatory = $true)]$Configuration)

    "LinuxMice workspace-mirror plan"
    "Mirror: $($Configuration.Id)"
    "Description: $($Configuration.Description)"
    "Mode: $($Configuration.Mode)"
    "Source label: $($Configuration.SourceLabel)"
    "Destination: $($Configuration.Destination)"
    "Sync adapter: $($Configuration.SyncScript)"
    "Log: $($Configuration.LogFile)"
    Write-SchedulerLine -Configuration $Configuration
    "Deletion policy: $($Configuration.DeletionPolicy)"
    "Desired state: $($Configuration.DesiredState)"
    "Mutations: none"
}

function Invoke-Status {
    param([Parameter(Mandatory = $true)]$Configuration)

    $schedulerState = Get-SchedulerState -Configuration $Configuration
    $logState = Get-LogState -Configuration $Configuration
    $destinationState = if (Test-Path -LiteralPath $Configuration.Destination -PathType Container) { "present" } else { "absent" }
    $lastResult = "Last result: $($logState.Result)"
    if (-not [string]::IsNullOrWhiteSpace($logState.LastAt)) {
        $lastResult += " at $($logState.LastAt)"
    }

    "LinuxMice workspace-mirror status"
    "Mirror: $($Configuration.Id)"
    "Mode: $($Configuration.Mode)"
    "Source label: $($Configuration.SourceLabel)"
    "Destination: $($Configuration.Destination) ($destinationState)"
    Write-SchedulerLine -Configuration $Configuration
    $lastResult
    "Last successful run: $(if ($logState.LastSuccessAt) { $logState.LastSuccessAt } else { 'not recorded' })"
    "Deletion policy: $($Configuration.DeletionPolicy)"

    if ($Configuration.DesiredState -eq "enabled" -and $schedulerState -ne "configured") {
        "Health: scheduler is not configured"
        exit 4
    }
    if ($logState.Result -eq "error") {
        "Health: last run reported an error"
        exit 4
    }
    "Health: declared mirror is trackable"
}

function Invoke-MirrorRun {
    param([Parameter(Mandatory = $true)]$Configuration)

    if (-not $Yes) {
        Write-Failure "run changes the declared destination; retry with -Yes" -ExitCode 3
    }
    $logParent = Split-Path -Parent $Configuration.LogFile
    New-Item -ItemType Directory -Path $logParent -Force | Out-Null

    $env:LINUXMICE_WORKSPACE_MIRROR_ID = $Configuration.Id
    $env:LINUXMICE_WORKSPACE_MIRROR_MODE = $Configuration.Mode
    $env:LINUXMICE_WORKSPACE_MIRROR_DESTINATION = $Configuration.Destination
    $env:LINUXMICE_WORKSPACE_MIRROR_LOG_FILE = $Configuration.LogFile
    $env:LINUXMICE_WORKSPACE_MIRROR_DELETION_POLICY = $Configuration.DeletionPolicy
    & $Configuration.SyncScript
    if (-not $?) {
        Write-Failure "sync adapter failed: $($Configuration.SyncScript)"
    }
    "Ran workspace mirror $($Configuration.Id)."
}

if ($Command -eq "help") {
    Show-Usage
    exit 0
}
if ([string]::IsNullOrWhiteSpace($Manifest)) {
    Write-Failure "-Manifest is required"
}

try {
    $manifestPath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Manifest))
    $configuration = Read-MirrorManifest -Path $manifestPath
    switch ($Command) {
        "plan" { Invoke-Plan -Configuration $configuration }
        "status" { Invoke-Status -Configuration $configuration }
        "run" { Invoke-MirrorRun -Configuration $configuration }
    }
}
catch {
    Write-Failure $_.Exception.Message
}
