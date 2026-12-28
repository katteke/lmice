# lmice schedules on a Windows PC (schedules.go): lmice's own tasks in Task
# Scheduler, those in its folder \LinuxMice\ and the root's lmice-* (the
# checkouts task), each with whether it is on, when it runs next, when it
# ran last and how that ended. Cmdlets only, no .NET type, so it also runs
# where PowerShell is held to Constrained Language Mode. It prints one JSON
# array; an error goes to stderr.
$ErrorActionPreference = 'Stop'
$tasks = @(Get-ScheduledTask -TaskPath '\LinuxMice\' -ErrorAction SilentlyContinue) +
  @(Get-ScheduledTask -TaskPath '\' -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'lmice-*' })
$when = { param($t) if ($t -and $t.Year -gt 2000) { Get-Date $t -Format 'yyyy-MM-dd HH:mm' } else { '' } }
$out = @(foreach ($t in $tasks) {
  if (-not $t) { continue }
  $i = Get-ScheduledTaskInfo -TaskPath $t.TaskPath -TaskName $t.TaskName -ErrorAction SilentlyContinue
  $code = if ($i) { [int64]$i.LastTaskResult } else { -1 }
  # Task Scheduler's own codes: 0x41303 never ran, 0x41301 running,
  # 0x41306 stopped by a person.
  $result = switch ($code) {
    0 { 'success' }
    267011 { '' }
    267009 { 'running' }
    267014 { 'stopped' }
    -1 { '' }
    default { 'failed (0x' + ('{0:X}' -f $code) + ')' }
  }
  [pscustomobject]@{
    name        = ($t.TaskPath + $t.TaskName)
    about       = [string]$t.Description
    on          = ([string]$t.State -ne 'Disabled')
    next        = (& $when $i.NextRunTime)
    last        = (& $when $i.LastRunTime)
    last_result = $result
  }
})
ConvertTo-Json -InputObject $out -Compress -Depth 3
