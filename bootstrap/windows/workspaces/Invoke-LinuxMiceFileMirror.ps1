[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$TrashRoot,
    [string]$ExcludeFile,
    [ValidateRange(1, 3650)][int]$RetentionDays = 14,
    [ValidateRange(0, 10)][int]$ClockSkewSeconds = 2,
    [ValidateSet("fail", "skip")][string]$ReparsePointPolicy = "fail"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-RequiredEnvironmentValue {
    param([Parameter(Mandatory = $true)][string]$Name)
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "required environment variable is missing: $Name"
    }
    return $value
}

function Get-UserHome {
    $value = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
    if ([string]::IsNullOrWhiteSpace($value)) {
        $value = $HOME
    }
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "cannot determine the current user profile"
    }
    return [IO.Path]::GetFullPath($value)
}

function Resolve-UserPath {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )

    $userHome = Get-UserHome
    $expanded = [Environment]::ExpandEnvironmentVariables($Value)
    if ($expanded -eq "~") {
        $expanded = $userHome
    }
    elseif ($expanded.StartsWith("~/") -or $expanded.StartsWith("~\")) {
        $expanded = Join-Path $userHome $expanded.Substring(2)
    }
    $fullPath = [IO.Path]::GetFullPath($expanded)
    $homePrefix = $userHome.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith($homePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "$Label must remain below the current user profile: $Value"
    }
    return $fullPath
}

function Get-RootPrefix {
    param([Parameter(Mandatory = $true)][string]$Path)
    return $Path.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
}

function Test-PathOverlap {
    param(
        [Parameter(Mandatory = $true)][string]$First,
        [Parameter(Mandatory = $true)][string]$Second
    )
    $firstFull = [IO.Path]::GetFullPath($First)
    $secondFull = [IO.Path]::GetFullPath($Second)
    $firstPrefix = Get-RootPrefix $firstFull
    $secondPrefix = Get-RootPrefix $secondFull
    return $firstFull.Equals($secondFull, [StringComparison]::OrdinalIgnoreCase) -or
        $firstFull.StartsWith($secondPrefix, [StringComparison]::OrdinalIgnoreCase) -or
        $secondFull.StartsWith($firstPrefix, [StringComparison]::OrdinalIgnoreCase)
}

function Get-RelativeItemPath {
    param(
        [Parameter(Mandatory = $true)][string]$RootPrefix,
        [Parameter(Mandatory = $true)][string]$FullName
    )
    if (-not $FullName.StartsWith($RootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "enumerated path escaped its declared root: $FullName"
    }
    return $FullName.Substring($RootPrefix.Length)
}

function Read-ExcludeRules {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return @()
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "exclude file is missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "exclude file must not be a symlink or reparse point: $Path"
    }
    return @(
        Get-Content -LiteralPath $Path |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and -not $_.StartsWith("#") }
    )
}

function Test-Excluded {
    param(
        [Parameter(Mandatory = $true)][string]$RelativePath,
        [Parameter(Mandatory = $true)][object[]]$Rules
    )

    $normalized = $RelativePath.Replace("\", "/").Trim("/")
    $segments = @($normalized.Split([char[]]@('/'), [StringSplitOptions]::RemoveEmptyEntries))
    foreach ($rawRule in $Rules) {
        $rule = ([string]$rawRule).Replace("\", "/").Trim("/")
        if ($rule.Contains("/")) {
            if ($normalized -like $rule -or $normalized -like ($rule + "/*")) {
                return $true
            }
        }
        else {
            foreach ($segment in $segments) {
                if ($segment -like $rule) {
                    return $true
                }
            }
        }
    }
    return $false
}

function Get-MirrorTree {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][object[]]$Rules,
        [Parameter(Mandatory = $true)][string]$ReparsePolicy
    )

    $rootItem = Get-Item -LiteralPath $Root -Force
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "mirror root must not be a symlink or reparse point: $Root"
    }

    $rootPrefix = Get-RootPrefix $rootItem.FullName
    $files = [Collections.Generic.Dictionary[string, IO.FileInfo]]::new([StringComparer]::OrdinalIgnoreCase)
    $directories = [Collections.Generic.List[string]]::new()
    $skippedReparsePoints = [Collections.Generic.List[string]]::new()
    $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
    $pending.Push([IO.DirectoryInfo]$rootItem)

    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($item in (Get-ChildItem -LiteralPath $directory.FullName -Force -ErrorAction Stop)) {
            $relative = Get-RelativeItemPath -RootPrefix $rootPrefix -FullName $item.FullName
            if (Test-Excluded -RelativePath $relative -Rules $Rules) {
                continue
            }
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                if ($ReparsePolicy -eq "fail") {
                    throw "source contains a symlink or reparse point: $relative"
                }
                $skippedReparsePoints.Add($relative)
                continue
            }
            if ($item.PSIsContainer) {
                $directories.Add($relative)
                $pending.Push([IO.DirectoryInfo]$item)
            }
            else {
                $files.Add($relative, [IO.FileInfo]$item)
            }
        }
    }

    return [pscustomobject]@{
        Files = $files
        Directories = $directories
        SkippedReparsePoints = $skippedReparsePoints
    }
}

function Write-MirrorLog {
    param([Parameter(Mandatory = $true)][string]$Message)
    $line = "{0} {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
}

$mirrorId = Get-RequiredEnvironmentValue "LINUXMICE_WORKSPACE_MIRROR_ID"
$destination = Resolve-UserPath -Value (Get-RequiredEnvironmentValue "LINUXMICE_WORKSPACE_MIRROR_DESTINATION") -Label "destination"
$script:LogFile = Resolve-UserPath -Value (Get-RequiredEnvironmentValue "LINUXMICE_WORKSPACE_MIRROR_LOG_FILE") -Label "log-file"
$deletionPolicy = Get-RequiredEnvironmentValue "LINUXMICE_WORKSPACE_MIRROR_DELETION_POLICY"
if (@("backup", "none", "forbid") -notcontains $deletionPolicy) {
    throw "invalid deletion policy: $deletionPolicy"
}
if ($mirrorId -notmatch "^[a-z0-9][a-z0-9-]*$") {
    throw "invalid mirror id: $mirrorId"
}

$trash = Resolve-UserPath -Value $TrashRoot -Label "trash root"
$excludePath = if ([string]::IsNullOrWhiteSpace($ExcludeFile)) { "" } else { Resolve-UserPath -Value $ExcludeFile -Label "exclude file" }
$sourcePath = [IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Source))
if (Test-PathOverlap -First $destination -Second $trash) {
    throw "destination and trash root must not overlap"
}
if (-not $sourcePath.StartsWith("\\") -and (Test-PathOverlap -First $sourcePath -Second $destination)) {
    throw "source and destination must not overlap"
}

New-Item -ItemType Directory -Path (Split-Path -Parent $script:LogFile) -Force | Out-Null
$mutex = [Threading.Mutex]::new($false, "Local\LinuxMiceWorkspaceMirror-$mirrorId")
$acquired = $false

try {
    try {
        $acquired = $mutex.WaitOne(0)
    }
    catch [Threading.AbandonedMutexException] {
        $acquired = $true
    }
    if (-not $acquired) {
        Write-MirrorLog "skip: already running"
        return
    }

    if (-not (Test-Path -LiteralPath $sourcePath -PathType Container)) {
        Write-MirrorLog "skip: source unavailable"
        return
    }

    $rules = @(Read-ExcludeRules -Path $excludePath)
    Write-MirrorLog "start"
    $sourceTree = Get-MirrorTree -Root $sourcePath -Rules $rules -ReparsePolicy $ReparsePointPolicy

    New-Item -ItemType Directory -Path $destination -Force | Out-Null
    $destinationTree = Get-MirrorTree -Root $destination -Rules $rules -ReparsePolicy "fail"

    $copyPlan = [Collections.Generic.List[object]]::new()
    $extraPlan = [Collections.Generic.List[object]]::new()
    $unchanged = 0
    foreach ($entry in $sourceTree.Files.GetEnumerator()) {
        $relative = $entry.Key
        $sourceFile = $entry.Value
        $destinationFilePath = Join-Path $destination $relative
        if (Test-Path -LiteralPath $destinationFilePath -PathType Container) {
            throw "destination directory collides with a source file: $relative"
        }
        if (Test-Path -LiteralPath $destinationFilePath -PathType Leaf) {
            $destinationFile = Get-Item -LiteralPath $destinationFilePath -Force
            if (($destinationFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "destination contains a symlink or reparse point: $relative"
            }
            $timeDelta = [Math]::Abs(($sourceFile.LastWriteTimeUtc - $destinationFile.LastWriteTimeUtc).TotalSeconds)
            if ($sourceFile.Length -eq $destinationFile.Length -and $timeDelta -le $ClockSkewSeconds) {
                $unchanged += 1
                continue
            }
        }
        $copyPlan.Add([pscustomobject]@{ Relative = $relative; Source = $sourceFile; Destination = $destinationFilePath })
    }

    foreach ($entry in $destinationTree.Files.GetEnumerator()) {
        if (-not $sourceTree.Files.ContainsKey($entry.Key)) {
            $extraPlan.Add([pscustomobject]@{ Relative = $entry.Key; Destination = $entry.Value.FullName })
        }
    }
    if ($deletionPolicy -eq "forbid" -and $extraPlan.Count -gt 0) {
        throw "deletion policy forbids removing $($extraPlan.Count) destination file(s)"
    }

    foreach ($relativeDirectory in $sourceTree.Directories) {
        $targetDirectory = Join-Path $destination $relativeDirectory
        if (Test-Path -LiteralPath $targetDirectory -PathType Leaf) {
            throw "destination file collides with a source directory: $relativeDirectory"
        }
        New-Item -ItemType Directory -Path $targetDirectory -Force | Out-Null
    }

    $backupRoot = ""
    $backedUp = 0
    if ($deletionPolicy -eq "backup" -and ($copyPlan.Count -gt 0 -or $extraPlan.Count -gt 0)) {
        $backupRoot = Join-Path $trash (Get-Date -Format "yyyyMMdd-HHmmssfff")
        New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    }

    foreach ($item in $copyPlan) {
        if (Test-Path -LiteralPath $item.Destination -PathType Leaf) {
            if ($deletionPolicy -eq "backup") {
                $backupPath = Join-Path $backupRoot $item.Relative
                New-Item -ItemType Directory -Path (Split-Path -Parent $backupPath) -Force | Out-Null
                Move-Item -LiteralPath $item.Destination -Destination $backupPath
                $backedUp += 1
            }
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $item.Destination) -Force | Out-Null
        Copy-Item -LiteralPath $item.Source.FullName -Destination $item.Destination -Force
        (Get-Item -LiteralPath $item.Destination -Force).LastWriteTimeUtc = $item.Source.LastWriteTimeUtc
    }

    $removed = 0
    if ($deletionPolicy -eq "backup") {
        foreach ($item in $extraPlan) {
            $backupPath = Join-Path $backupRoot $item.Relative
            New-Item -ItemType Directory -Path (Split-Path -Parent $backupPath) -Force | Out-Null
            Move-Item -LiteralPath $item.Destination -Destination $backupPath
            $backedUp += 1
            $removed += 1
        }
    }

    if (Test-Path -LiteralPath $trash -PathType Container) {
        $cutoff = (Get-Date).ToUniversalTime().AddDays(-$RetentionDays)
        foreach ($retained in (Get-ChildItem -LiteralPath $trash -Directory -Force)) {
            if ($retained.LastWriteTimeUtc -lt $cutoff -and $retained.Name -match '^\d{8}-\d{9}$') {
                Remove-Item -LiteralPath $retained.FullName -Recurse -Force
            }
        }
    }

    Write-MirrorLog ("copied={0} unchanged={1} backed-up={2} removed={3} reparse-skipped={4} ok" -f `
        $copyPlan.Count, $unchanged, $backedUp, $removed, $sourceTree.SkippedReparsePoints.Count)
}
catch {
    Write-MirrorLog ("error: " + $_.Exception.Message)
    throw
}
finally {
    if ($acquired) {
        $mutex.ReleaseMutex()
    }
    $mutex.Dispose()
}
