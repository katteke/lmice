[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\.."))
$manager = Join-Path $repositoryRoot "bootstrap\windows\linuxmice-workspace-mirror.ps1"
$adapter = Join-Path $repositoryRoot "bootstrap\windows\workspaces\Invoke-LinuxMiceFileMirror.ps1"
$hostExecutable = if ($env:OS -eq "Windows_NT") {
    Join-Path $PSHOME "powershell.exe"
}
else {
    Join-Path $PSHOME "pwsh"
}
if (-not (Test-Path -LiteralPath $hostExecutable -PathType Leaf)) {
    throw "cannot locate the current PowerShell executable"
}

$testRoot = Join-Path $HOME ("linuxmice workspace mirror test " + $PID)

function Quote-PowerShellLiteral {
    param([Parameter(Mandatory = $true)][string]$Value)
    return "'" + $Value.Replace("'", "''") + "'"
}

function Invoke-Manager {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    $output = & $hostExecutable -NoLogo -NoProfile -File $manager @Arguments 2>&1
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = @($output) -join "`n" }
}

try {
    foreach ($scriptFile in (Get-ChildItem -LiteralPath (Join-Path $repositoryRoot "bootstrap\windows") -Filter "*.ps1" -File -Recurse)) {
        $tokens = $null
        $parseErrors = $null
        [Management.Automation.Language.Parser]::ParseFile($scriptFile.FullName, [ref]$tokens, [ref]$parseErrors) | Out-Null
        if ($parseErrors.Count -gt 0) {
            throw "PowerShell parse failure in $($scriptFile.FullName): $($parseErrors[0].Message)"
        }
    }

    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
    $source = Join-Path $testRoot "source tree"
    $destination = Join-Path $testRoot "destination tree"
    $trash = Join-Path $testRoot "trash tree"
    $configDirectory = Join-Path $testRoot "configuration"
    $log = Join-Path $testRoot "logs\mirror.log"
    $exclude = Join-Path $configDirectory "mirror.exclude"
    $wrapper = Join-Path $configDirectory "sync adapter.ps1"
    $manifest = Join-Path $configDirectory "mirror.profile"

    New-Item -ItemType Directory -Path (Join-Path $source "nested") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $source "node_modules\ignored") -Force | Out-Null
    New-Item -ItemType Directory -Path $configDirectory -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $source "dirty-untracked.txt") -Value "first dirty version" -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $source "nested\tracked.txt") -Value "tracked content" -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $source "node_modules\ignored\package.js") -Value "ignored" -Encoding UTF8
    Set-Content -LiteralPath $exclude -Value "node_modules" -Encoding UTF8

    $wrapperBody = @"
& $(Quote-PowerShellLiteral $adapter) ``
  -Source $(Quote-PowerShellLiteral $source) ``
  -TrashRoot $(Quote-PowerShellLiteral $trash) ``
  -ExcludeFile $(Quote-PowerShellLiteral $exclude) ``
  -RetentionDays 14 ``
  -ReparsePointPolicy fail
"@
    Set-Content -LiteralPath $wrapper -Value $wrapperBody -Encoding UTF8

    $manifestBody = @"
schema 1
id windows-test-mirror
description Windows compatibility mirror test
mode pull
source-label test-source
destination $destination
sync-script $wrapper
log-file $log
scheduler manual
schedule manual
deletion-policy backup
desired-state manual
"@
    Set-Content -LiteralPath $manifest -Value $manifestBody -Encoding UTF8

    $plan = Invoke-Manager -Arguments @("plan", "-Manifest", $manifest)
    if ($plan.ExitCode -ne 0 -or $plan.Output -notmatch "Mirror: windows-test-mirror") {
        throw "workspace-mirror plan failed: $($plan.Output)"
    }
    if ($plan.Output -notmatch "Scheduler: manual \(manual; manual\)") {
        throw "workspace-mirror manual scheduler was not reported"
    }

    $unapproved = Invoke-Manager -Arguments @("run", "-Manifest", $manifest)
    if ($unapproved.ExitCode -ne 3) {
        throw "workspace-mirror run without -Yes returned $($unapproved.ExitCode): $($unapproved.Output)"
    }

    $firstRun = Invoke-Manager -Arguments @("run", "-Manifest", $manifest, "-Yes")
    if ($firstRun.ExitCode -ne 0) {
        throw "first workspace-mirror run failed: $($firstRun.Output)"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $destination "dirty-untracked.txt") -PathType Leaf)) {
        throw "dirty/untracked source file was not copied"
    }
    if (Test-Path -LiteralPath (Join-Path $destination "node_modules\ignored\package.js")) {
        throw "excluded tree was copied"
    }

    Set-Content -LiteralPath (Join-Path $source "dirty-untracked.txt") -Value "second dirty version with changes" -Encoding UTF8
    Remove-Item -LiteralPath (Join-Path $source "nested\tracked.txt")
    Set-Content -LiteralPath (Join-Path $source "new-file.txt") -Value "new content" -Encoding UTF8

    $secondRun = Invoke-Manager -Arguments @("run", "-Manifest", $manifest, "-Yes")
    if ($secondRun.ExitCode -ne 0) {
        throw "second workspace-mirror run failed: $($secondRun.Output)"
    }
    if (Test-Path -LiteralPath (Join-Path $destination "nested\tracked.txt")) {
        throw "source-deleted file remained in destination"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $destination "new-file.txt") -PathType Leaf)) {
        throw "new source file was not copied"
    }
    $retainedNames = @(Get-ChildItem -LiteralPath $trash -File -Recurse | ForEach-Object { $_.Name })
    if ($retainedNames -notcontains "dirty-untracked.txt" -or $retainedNames -notcontains "tracked.txt") {
        throw "overwritten and deleted files were not retained in trash"
    }

    $status = Invoke-Manager -Arguments @("status", "-Manifest", $manifest)
    if ($status.ExitCode -ne 0 -or $status.Output -notmatch "Last result: ok" -or $status.Output -notmatch "Health: declared mirror is trackable") {
        throw "workspace-mirror status failed: $($status.Output)"
    }

    "Windows workspace-mirror compatibility tests passed."
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
