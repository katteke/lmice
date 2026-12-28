[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Manager,
    [Parameter(Mandatory = $true)][string]$Manifest,
    [ValidateRange(15, 1440)][int]$IntervalMinutes = 60,
    [switch]$Yes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
    throw "Windows Task Scheduler is only available on Windows"
}
if (-not $Yes) {
    throw "registering a scheduled task requires -Yes"
}

$managerPath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Manager))
$manifestPath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Manifest))
if (-not (Test-Path -LiteralPath $managerPath -PathType Leaf)) {
    throw "workspace-mirror manager is missing: $managerPath"
}
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "workspace-mirror descriptor is missing: $manifestPath"
}

$idLine = Get-Content -LiteralPath $manifestPath | Where-Object { $_ -match '^\s*id\s+' } | Select-Object -First 1
if ($null -eq $idLine -or $idLine -notmatch '^\s*id\s+([a-z0-9][a-z0-9-]*)\s*$') {
    throw "workspace-mirror descriptor has no valid id"
}
$mirrorId = $matches[1]
$taskName = "LinuxMice Workspace Mirror - $mirrorId"
$powerShell = Join-Path $PSHOME "powershell.exe"
if (-not (Test-Path -LiteralPath $powerShell -PathType Leaf)) {
    $powerShell = (Get-Command powershell.exe -ErrorAction Stop).Source
}

function Quote-WindowsArgument {
    param([Parameter(Mandatory = $true)][string]$Value)
    if ($Value.Contains('"')) {
        throw "paths containing quotes are not supported"
    }
    return '"' + $Value + '"'
}

$arguments = @(
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-File", (Quote-WindowsArgument $managerPath),
    "run",
    "-Manifest", (Quote-WindowsArgument $manifestPath),
    "-Yes"
) -join " "

$action = New-ScheduledTaskAction -Execute $powerShell -Argument $arguments -WorkingDirectory (Split-Path -Parent $managerPath)
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes) `
    -RepetitionDuration (New-TimeSpan -Days 3650)
$principal = New-ScheduledTaskPrincipal `
    -UserId ("{0}\{1}" -f $env:USERDOMAIN, $env:USERNAME) `
    -LogonType Interactive `
    -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Hours 4)
$task = New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings
Register-ScheduledTask -TaskName $taskName -InputObject $task -Force | Out-Null

"Registered $taskName every $IntervalMinutes minutes for the current signed-in user."
