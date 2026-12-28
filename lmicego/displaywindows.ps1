# lmice display on a plain Windows PC (displaywindows.go fills the @...@
# words): status reads the screens Windows draws; on gives the PC a virtual
# monitor through the Virtual Display Driver (an open-source, user-mode
# Indirect Display driver, MIT), so a remote desktop sees a real, accelerated
# screen with no monitor or dummy plug; off disables that monitor and keeps
# the driver and its files. Answers key=value lines; error=... when it
# refuses.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Windows' own folders, from Windows itself, never from the environment: a
# PowerShell run as administrator gets the account's own variables
# (HKCU\Environment), which every program of that account may write. System32
# as .NET reads it from Windows, ProgramData on its drive as HKLM's
# ProfileList names it, Program Files as HKLM names it (reg.exe: Constrained
# Language Mode refuses .NET's GetFolderPath); set before any cmdlet runs, so
# a cmdlet's module loads from Windows' own folder only, and every program
# started here gets them. The same lines in every script lmice runs as
# administrator (windowsfolders_test.go).
$lmiceSystem = [Environment]::SystemDirectory
$lmiceProgramData = $lmiceSystem.Substring(0, 2) + '\ProgramData'
$lmiceListed = "$(& ($lmiceSystem + '\reg.exe') query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' /v ProgramData 2>$null)"
if ($lmiceListed -match 'REG_(EXPAND_)?SZ\s+(.*\S)' -and ($Matches[2] -replace '%SystemDrive%', $lmiceSystem.Substring(0, 2)).TrimEnd('\') -ne $lmiceProgramData) { "error=folder|$lmiceProgramData|HKLM's ProfileList names ProgramData $($Matches[2]), not $lmiceProgramData on Windows' own drive: lmice uses no other"; return }
$lmiceProgramFiles = ''
$lmiceProgramFilesX86 = ''
foreach ($lmiceLine in @(& ($lmiceSystem + '\reg.exe') query 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion' /reg:64 2>$null)) { if ($lmiceLine -match '^\s+ProgramFilesDir\s+REG_SZ\s+(.*\S)') { $lmiceProgramFiles = $Matches[1] } elseif ($lmiceLine -match '^\s+ProgramFilesDir \(x86\)\s+REG_SZ\s+(.*\S)') { $lmiceProgramFilesX86 = $Matches[1] } }
$env:PSModulePath = $lmiceSystem + '\WindowsPowerShell\v1.0\Modules'
$env:SystemRoot = $lmiceSystem.Substring(0, $lmiceSystem.LastIndexOf('\'))
$env:windir = $env:SystemRoot
$env:SystemDrive = $lmiceSystem.Substring(0, 2)
$env:ProgramData = $lmiceProgramData
$env:ALLUSERSPROFILE = $lmiceProgramData
# lmice's own folder in ProgramData, LinuxMice, and the administrator's
# temporary folder in it, tmp: only SYSTEM and Administrators may change
# them (every account may read LinuxMice, where the asking PowerShell reads
# a step's answer; none may read tmp). Each is made with these permissions
# as it is made. A LinuxMice an older lmice made (with ProgramData's own,
# which let every account add to it) is locked, then everything in it is
# checked (no link, nothing another account owns) and written anew (so no
# hard link stays); one another account made, or holding such a thing, is
# refused, naming the fix. A LinuxMice locked already is checked the same
# way at every run (not written anew), so a refusal, or a run cut short
# after the lock, stays refused. TEMP and TMP point to tmp: what PowerShell
# compiles and loads (Add-Type) and whatever else a step starts writes to
# TEMP (DISM, an installer) is never in a folder
# of the account's own. Only as administrator; the same lines in every
# script lmice runs as administrator that writes (windowsfolders_test.go).
$lmiceData = $lmiceProgramData + '\LinuxMice'
$lmiceTemp = $lmiceData + '\tmp'
$lmiceTrusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
function Test-LmiceAdminFolder([string]$Path) {
  if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) { return "$Path is a link" }
  $acl = [IO.Directory]::GetAccessControl($Path)
  $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($lmiceTrusted -notcontains $owner) { return "$Path is owned by $owner, not by Administrators or SYSTEM" }
  foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ("$($rule.AccessControlType)" -eq 'Allow' -and $lmiceTrusted -notcontains $rule.IdentityReference.Value -and ([int64]$rule.FileSystemRights -band 0x500D0156)) { return "$Path lets $($rule.IdentityReference.Value) add to it or change it" }
  }
  if (-not $acl.AreAccessRulesProtected) { return "$Path takes its permissions from the folder above it" }
  ''
}
function New-LmiceAdminFolder([string]$Path, [string]$Readers) {
  if ([IO.Directory]::Exists($Path) -or [IO.File]::Exists($Path)) { throw "$Path is there already, and lmice makes it new: nothing was changed" }
  $made = [Security.AccessControl.DirectorySecurity]::new()
  $made.SetSecurityDescriptorSddlForm('O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' + $Readers)
  $null = [IO.Directory]::CreateDirectory($Path, $made)
  $why = Test-LmiceAdminFolder $Path
  if ($why) { throw "$why, though lmice just made it: nothing was changed" }
}
function Test-LmiceAdminTree([string]$Path, [bool]$Rewrite) {
  $todo = [Collections.Generic.Queue[string]]::new()
  $todo.Enqueue($Path)
  while ($todo.Count) {
    foreach ($entry in [IO.Directory]::GetFileSystemEntries($todo.Dequeue())) {
      $attributes = [IO.File]::GetAttributes($entry)
      if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return "$entry is a link" }
      if ($attributes -band [IO.FileAttributes]::Directory) { $owner = [IO.Directory]::GetAccessControl($entry).GetOwner([Security.Principal.SecurityIdentifier]).Value }
      else { $owner = [IO.File]::GetAccessControl($entry).GetOwner([Security.Principal.SecurityIdentifier]).Value }
      if ($lmiceTrusted -notcontains $owner) { return "$entry is owned by $owner" }
      if ($attributes -band [IO.FileAttributes]::Directory) { $todo.Enqueue($entry) }
      elseif ($Rewrite) {
        $bytes = [IO.File]::ReadAllBytes($entry)
        [IO.File]::Delete($entry)
        [IO.File]::WriteAllBytes($entry, $bytes)
      }
    }
  }
  ''
}
# Whether this is an administrator's PowerShell: Windows' own answer
# (WindowsPrincipal; Constrained Language Mode refuses it), else whoami's
# integrity level. When neither answers, it refuses rather than run unlocked.
# Every refusal below stops the script whatever $ErrorActionPreference it set
# (SilentlyContinue would let a throw run on): an error=folder line, and
# nothing after it runs.
$lmiceAdmin = $null
try { $lmiceAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $lmiceAdmin = $null }
if ($null -eq $lmiceAdmin) {
  $lmiceGroups = "$(& ($lmiceSystem + '\whoami.exe') /groups 2>$null)"
  if ($lmiceGroups -match 'S-1-16-[0-9]+') { $lmiceAdmin = $lmiceGroups -match 'S-1-16-(12288|16384)\b' }
}
$lmiceStop = ''
if ($null -eq $lmiceAdmin) { $lmiceStop = "whether this PowerShell is an administrator's could not be read (WindowsPrincipal, whoami /groups), so $lmiceData was not checked: nothing was changed" }
elseif ($lmiceAdmin) {
  $lmiceStop = & {
    $ErrorActionPreference = 'Stop'
    try {
      $null = & {
        if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw "PowerShell here is held to Constrained Language Mode, which refuses what makes $lmiceData administrators' alone: nothing was changed" }
        $lmiceRefuse = "another account made it or put something in it, so lmice does not use it. Look at what is in it; then, in an administrator PowerShell: Rename-Item -LiteralPath '$lmiceData' -NewName 'LinuxMice.not-lmice', and run this again"
        if (-not [IO.Directory]::Exists($lmiceData)) { New-LmiceAdminFolder $lmiceData '(A;OICI;0x1200a9;;;BU)' }
        elseif (Test-LmiceAdminFolder $lmiceData) {
          $lmiceAcl = [IO.Directory]::GetAccessControl($lmiceData)
          $lmiceOwner = $lmiceAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
          if (([IO.File]::GetAttributes($lmiceData) -band [IO.FileAttributes]::ReparsePoint) -or @('S-1-5-18', 'S-1-5-32-544') -notcontains $lmiceOwner) { throw "$lmiceData is a link or owned by ${lmiceOwner}: $lmiceRefuse" }
          $lmiceAcl.SetSecurityDescriptorSddlForm('D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)', [Security.AccessControl.AccessControlSections]::Access)
          [IO.Directory]::SetAccessControl($lmiceData, $lmiceAcl)
          $lmiceWhy = Test-LmiceAdminTree $lmiceData $true
          if ($lmiceWhy) { throw "${lmiceWhy}: $lmiceRefuse" }
          if ([IO.Directory]::GetFileSystemEntries($lmiceData).Count) { $lmiceSaid = & { $ErrorActionPreference = 'Continue'; & ($lmiceSystem + '\icacls.exe') ($lmiceData + '\*') /reset /T /C /Q 2>&1 }; if ($LASTEXITCODE -ne 0) { throw "icacls could not give what is in $lmiceData its permissions ($("$lmiceSaid".Trim())): run this again; if it says so again, look at what is in it" } }
          if ([IO.Directory]::Exists($lmiceTemp)) { [IO.Directory]::Delete($lmiceTemp, $true) }
          $lmiceWhy = Test-LmiceAdminFolder $lmiceData
          if ($lmiceWhy) { throw "${lmiceWhy}: $lmiceRefuse" }
        } else {
          $lmiceWhy = Test-LmiceAdminTree $lmiceData $false
          if ($lmiceWhy) { throw "${lmiceWhy}: $lmiceRefuse" }
        }
        if (-not [IO.Directory]::Exists($lmiceTemp)) { New-LmiceAdminFolder $lmiceTemp '' }
        $lmiceWhy = Test-LmiceAdminFolder $lmiceTemp
        if ($lmiceWhy) { throw "${lmiceWhy}: lmice keeps no temporary file there. In an administrator PowerShell: Rename-Item -LiteralPath '$lmiceTemp' -NewName 'tmp.not-lmice', and run this again" }
        $env:TEMP = $lmiceTemp
        $env:TMP = $lmiceTemp
      }
      ''
    } catch { "$($_.Exception.Message)" }
  }
}
if ($lmiceStop) { "error=folder|$lmiceData|$lmiceStop"; return }
$action = '@ACTION@'
$width = @WIDTH@
$height = @HEIGHT@
$url = '@URL@'
$want = '@SHA256@'
$release = '@RELEASE@'
$hwid = 'Root\MttVDD'

function Show-Screens {
  foreach ($v in Get-CimInstance Win32_VideoController) {
    "screen=$($v.Name)|$($v.CurrentHorizontalResolution)x$($v.CurrentVerticalResolution)"
  }
  # Monitors on a cable or a laptop's own panel that Windows has active
  # (lmice fleet join adds a virtual one only where there is none): not
  # Miracast (15) or an indirect (16) or virtual (17) one, by
  # D3DKMDT_VIDEO_OUTPUT_TECHNOLOGY; a panel is 0x80000000, past [int]. With
  # none attached Windows may answer "not supported" instead of an empty
  # list: then no monitor device present means none. The Virtual Display
  # Driver's own monitor says it is on HDMI (5, seen on a headless PC
  # 2026-11-28), so it is told apart by its EDID maker, MTT (DISPLAY\MTT1337).
  try {
    $m = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorConnectionParams | Where-Object { $_.Active -and @(15, 16, 17) -notcontains [int64]$_.VideoOutputTechnology -and $_.InstanceName -notmatch '^DISPLAY\\MTT' })
    "monitors=$($m.Count)"
  } catch {
    if (@(Get-PnpDevice -Class Monitor -PresentOnly -ErrorAction SilentlyContinue).Count -eq 0) { 'monitors=0' } else { 'monitors=unknown' }
  }
  $d = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.HardwareID -contains $hwid } | Select-Object -First 1
  if (-not $d) { 'virtual=absent' } elseif ($d.Status -eq 'OK') { 'virtual=on' } else { "virtual=$($d.Status)".ToLower() }
}

if ($action -eq 'status') { Show-Screens; exit 0 }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { 'error=this needs an administrator (the account lmice logs in with is not one)'; exit 3 }

$device = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.HardwareID -contains $hwid } | Select-Object -First 1

if ($action -eq 'off') {
  if (-not $device) { 'error=no virtual monitor here'; exit 4 }
  if ($device.Status -eq 'OK') { $device | Disable-PnpDevice -Confirm:$false }
  'off=1'
  Show-Screens
  exit 0
}

# The settings file the driver reads: one monitor, the asked size first.
$cfgDir = 'C:\VirtualDisplayDriver'
$cfg = Join-Path $cfgDir 'vdd_settings.xml'
$sizes = @("$width,$height") + (@('1920,1080', '2560,1440', '1600,900', '1366,768', '3840,2160') | Where-Object { $_ -ne "$width,$height" })
$rows = ($sizes | ForEach-Object { $w, $h = $_ -split ','; "    <resolution><width>$w</width><height>$h</height><refresh_rate>60</refresh_rate></resolution>" }) -join "`r`n"
$xml = @"
<?xml version='1.0' encoding='utf-8'?>
<vdd_settings>
  <monitors><count>1</count></monitors>
  <gpu><friendlyname>default</friendlyname></gpu>
  <global><g_refresh_rate>60</g_refresh_rate></global>
  <resolutions>
$rows
  </resolutions>
  <options>
    <CustomEdid>false</CustomEdid><PreventSpoof>false</PreventSpoof><EdidCeaOverride>false</EdidCeaOverride>
    <HardwareCursor>true</HardwareCursor><SDR10bit>false</SDR10bit><HDRPlus>false</HDRPlus>
    <logging>false</logging><debuglogging>false</debuglogging>
  </options>
</vdd_settings>
"@
New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
if ((Test-Path $cfg) -and ((Get-Content $cfg -Raw) -ne $xml)) {
  $bak = "$cfg.bak-$(Get-Date -Format yyyy-MM-dd)"; $i = 1
  while (Test-Path $bak) { $bak = "$cfg.bak-$(Get-Date -Format yyyy-MM-dd)-$i"; $i++ }
  Copy-Item $cfg $bak
}
[IO.File]::WriteAllText($cfg, $xml)

if ($device) {
  # Already installed: read the settings again by restarting the device.
  if ($device.Status -eq 'OK') { $device | Disable-PnpDevice -Confirm:$false }
  $device | Enable-PnpDevice -Confirm:$false
  'installed=already'
} else {
  $base = Join-Path $lmiceProgramData "LinuxMice\vdd-$release"
  New-Item -ItemType Directory -Force -Path $base | Out-Null
  $zip = Join-Path $base 'vdd.zip'
  Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
  $got = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
  if ($got -ne $want) { "error=the download's SHA-256 is $got, not $want; nothing installed"; exit 1 }
  Expand-Archive -Path $zip -DestinationPath $base -Force
  $dir = Join-Path $base 'VirtualDisplayDriver'
  $inf = Join-Path $dir 'MttVDD.inf'
  $sig = Get-AuthenticodeSignature (Join-Path $dir 'mttvdd.cat')
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=SignPath Foundation') {
    "error=the driver's catalog is not validly signed by SignPath Foundation ($($sig.Status)); nothing installed"; exit 1
  }
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class LmiceRootDevice {
  [StructLayout(LayoutKind.Sequential)]
  public struct SP_DEVINFO_DATA { public int cbSize; public Guid ClassGuid; public int DevInst; public IntPtr Reserved; }
  [DllImport("setupapi.dll", SetLastError=true)] static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid g, IntPtr hwnd);
  [DllImport("setupapi.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool SetupDiCreateDeviceInfoW(IntPtr set, string name, ref Guid g, string desc, IntPtr hwnd, int flags, ref SP_DEVINFO_DATA d);
  [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr set, ref SP_DEVINFO_DATA d, int prop, byte[] buf, int size);
  [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiCallClassInstaller(int fn, IntPtr set, ref SP_DEVINFO_DATA d);
  [DllImport("setupapi.dll", SetLastError=true)] static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
  [DllImport("newdev.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr hwnd, string hwid, string inf, int flags, out bool reboot);
  // A root-enumerated device node with this hardware id, as devcon install does.
  public static void Create(string hwid) {
    Guid display = new Guid("4d36e968-e325-11ce-bfc1-08002be10318");
    IntPtr set = SetupDiCreateDeviceInfoList(ref display, IntPtr.Zero);
    try {
      SP_DEVINFO_DATA d = new SP_DEVINFO_DATA(); d.cbSize = Marshal.SizeOf(d);
      if (!SetupDiCreateDeviceInfoW(set, "Display", ref display, null, IntPtr.Zero, 1, ref d)) throw new System.ComponentModel.Win32Exception();
      byte[] id = System.Text.Encoding.Unicode.GetBytes(hwid + "\0\0");
      if (!SetupDiSetDeviceRegistryPropertyW(set, ref d, 1, id, id.Length)) throw new System.ComponentModel.Win32Exception();
      if (!SetupDiCallClassInstaller(0x19, set, ref d)) throw new System.ComponentModel.Win32Exception();
    } finally { SetupDiDestroyDeviceInfoList(set); }
  }
}
'@
  [LmiceRootDevice]::Create($hwid)
  # Windows installs a driver from a publisher outside Microsoft without a
  # prompt only when that publisher is trusted: the catalog's own signing
  # certificate is trusted for this install alone, then taken out again.
  $cert = $sig.SignerCertificate
  $store = New-Object Security.Cryptography.X509Certificates.X509Store('TrustedPublisher', 'LocalMachine')
  $store.Open('ReadWrite')
  $had = @($store.Certificates | Where-Object Thumbprint -eq $cert.Thumbprint).Count -gt 0
  if (-not $had) { $store.Add($cert) }
  $reboot = $false
  try {
    $ok = [LmiceRootDevice]::UpdateDriverForPlugAndPlayDevicesW([IntPtr]::Zero, $hwid, $inf, 1, [ref]$reboot)
    $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  } finally {
    if (-not $had) { $store.Remove($cert) }
    $store.Close()
  }
  if (-not $ok) { 'error=the driver did not install: Win32 error 0x{0:X}' -f $err; exit 1 }
  "installed=$release"
  "signer=$($cert.Thumbprint)"
  if ($reboot) { 'reboot=1' }
}
Start-Sleep -Seconds 3
Show-Screens
