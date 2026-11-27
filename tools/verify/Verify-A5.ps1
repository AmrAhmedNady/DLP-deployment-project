<#
.SYNOPSIS
  End-to-end verification of build step A5 (file monitoring) on an elevated TEST machine.

.DESCRIPTION
  Installs the Debug build as a real LocalSystem service under %ProgramFiles%\DlpTest (data in
  %ProgramData%\Dlp, TEST trust material only), then checks from the outside, through
  `dlpctl status` counters and Event Log IDs, the behaviour the unprivileged unit tests cannot
  reach: live change-journal following, exclusions, checkpoint replay across a restart, rescan
  answered from the cache, and optionally journal reset and a USB drive.

  Evidence used: every Confidential file produces one "finding" outbox record, so the outbox
  count in `dlpctl status` rising by one means "the change was seen, the file was read, the
  sandboxed worker labelled it and the result was stored".

  Run on a disposable VM only: it replaces any DlpService, wipes %ProgramData%\Dlp and, with
  -IncludeJournalReset, deletes and recreates the C: change journal.

.PARAMETER Repo
  Repository root (default: two levels above this script).

.PARAMETER UsbDrive
  Optional removable drive letter (for example E:) with a FAT32/exFAT stick inserted.

.PARAMETER IncludeJournalReset
  Also delete and recreate the C: journal and expect event 1612 plus a rescan.

.PARAMETER InitialScanTimeoutMinutes
  How long to wait for the first full walk of C: to finish (default 120; 10 with -Quick).

.PARAMETER Quick
  Limit initial scans and rescans of fixed volumes to the test folder (Debug builds only, through
  the service setting Dlp:VerificationScanRoots and event 1603). Live journal monitoring of the
  whole C: volume is unchanged; only the inventory of existing files is skipped. Run once without
  -Quick before release to measure the full walk.

.PARAMETER Cleanup
  Only remove the test service, install directory, data directory and test folder.

.EXAMPLE
  # From an elevated PowerShell on the VM, after `dotnet build agent\Dlp.Agent.slnx`:
  powershell -ExecutionPolicy Bypass -File tools\verify\Verify-A5.ps1 -UsbDrive E: -IncludeJournalReset

.EXAMPLE
  # Same checks in a few minutes, without inventorying the whole C: drive:
  powershell -ExecutionPolicy Bypass -File tools\verify\Verify-A5.ps1 -Quick -IncludeJournalReset
#>
[CmdletBinding()]
param(
    [string]$Repo,
    [string]$UsbDrive,
    [switch]$IncludeJournalReset,
    [int]$InitialScanTimeoutMinutes = 120,
    [switch]$Quick,
    [switch]$Cleanup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# $PSScriptRoot is not available in param() defaults on Windows PowerShell 5.1.
if (-not $Repo) { $Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path }
if ($Quick -and -not $PSBoundParameters.ContainsKey('InitialScanTimeoutMinutes')) { $InitialScanTimeoutMinutes = 10 }

$ServiceName = 'DlpService'
$InstallDir = Join-Path $env:ProgramFiles 'DlpTest'
$CtlDir = Join-Path $InstallDir 'ctl'
$DataDir = Join-Path $env:ProgramData 'Dlp'
$TestDir = 'C:\DlpA5Test'
$Results = New-Object System.Collections.Generic.List[object]

# Five valid synthetic NIDs (same values as SandboxTests): enough for Confidential.
$NidText = (0..4 | ForEach-Object { "National ID: 2900101123456$_" }) -join "`r`n"

function Write-Step([string]$text) { Write-Host "`n== $text" -ForegroundColor Cyan }

function Add-Result([string]$check, [bool]$passed, [string]$detail) {
    $Results.Add([pscustomobject]@{ Check = $check; Result = $(if ($passed) { 'PASS' } else { 'FAIL' }); Detail = $detail })
    $color = 'Red'; if ($passed) { $color = 'Green' }
    Write-Host ("   {0}: {1} {2}" -f $(if ($passed) { 'PASS' } else { 'FAIL' }), $check, $detail) -ForegroundColor $color
}

function Remove-TestInstall {
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
        Start-Sleep -Seconds 2
    }
    foreach ($dir in @($InstallDir, $DataDir, $TestDir)) {
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Get-Status {
    $text = & (Join-Path $CtlDir 'dlpctl.exe') status 2>&1 | Out-String
    $status = [ordered]@{ Raw = $text; Outbox = -1; Queued = -1; Walking = $true; PendingWalks = -1; Journal = ''; Removable = '' }
    if ($text -match 'outbox (\d+)') { $status.Outbox = [int]$Matches[1] }
    if ($text -match 'scanner\s+:\s+(\d+) queued') { $status.Queued = [int]$Matches[1] }
    if ($text -match 'initial scan\s+:\s+(idle|walking [^,]+), (\d+) pending') {
        $status.Walking = $Matches[1] -ne 'idle'; $status.PendingWalks = [int]$Matches[2]
    }
    if ($text -match 'journal \[([^\]]*)\]') { $status.Journal = $Matches[1] }
    if ($text -match 'removable \[([^\]]*)\]') { $status.Removable = $Matches[1] }
    return [pscustomobject]$status
}

function Wait-Until([scriptblock]$condition, [int]$timeoutSeconds, [int]$pollSeconds = 1) {
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (& $condition) { return $true }
        Start-Sleep -Seconds $pollSeconds
    }
    return [bool](& $condition)
}

function Wait-Idle([int]$timeoutSeconds) {
    Wait-Until { $s = Get-Status; (-not $s.Walking) -and $s.PendingWalks -eq 0 -and $s.Queued -eq 0 } $timeoutSeconds 5
}

function Get-DlpEvents([int[]]$ids, [datetime]$since) {
    # Get-WinEvent throws (not just errors) when the source is not registered yet; the leading
    # comma keeps an empty or single-item array intact, because .Count on $null fails under strict mode.
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Dlp'; Id = $ids; StartTime = $since } -ErrorAction SilentlyContinue)
    }
    catch {
        $events = @()
    }
    , $events
}

function Start-Dlp {
    Start-Service $ServiceName
    $ok = Wait-Until { (Get-Status).Outbox -ge 0 } 60
    if (-not $ok) { throw "Service did not answer dlpctl within 60 s. Check the Application log (source Dlp)." }
}

# ---------------------------------------------------------------------------------------------

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell.'
}

if ($Cleanup) { Remove-TestInstall; Write-Host 'Test installation removed.'; return }

Write-Step 'Install the Debug build as a LocalSystem service'
$serviceBin = Join-Path $Repo 'agent\Dlp.Service\bin\Debug\net10.0-windows'
$ctlBin = Join-Path $Repo 'agent\dlpctl\bin\Debug\net10.0-windows'
foreach ($required in @("$serviceBin\Dlp.Service.exe", "$serviceBin\Dlp.Worker.exe", "$serviceBin\trust\roots.json", "$ctlBin\dlpctl.exe")) {
    if (-not (Test-Path $required)) { throw "Missing $required. Run: dotnet build agent\Dlp.Agent.slnx" }
}
Remove-TestInstall
New-Item -ItemType Directory -Path $InstallDir, $CtlDir, $TestDir -Force | Out-Null
Copy-Item "$serviceBin\*" $InstallDir -Recurse -Force
Copy-Item "$ctlBin\*" $CtlDir -Recurse -Force
New-Service -Name $ServiceName -BinaryPathName "`"$InstallDir\Dlp.Service.exe`"" -StartupType Manual -DisplayName 'DLP Agent (A5 test)' | Out-Null
if ($Quick) {
    # Service-scoped environment (removed with the service): read as configuration Dlp:VerificationScanRoots.
    New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -PropertyType MultiString `
        -Value @("Dlp__VerificationScanRoots__0=$TestDir") -Force | Out-Null
}
$started = Get-Date
Start-Dlp
$status = Get-Status
Write-Host $status.Raw

Add-Result 'Service running as LocalSystem' ((Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").StartName -eq 'LocalSystem') ''
Add-Result 'C: change journal followed' ($status.Journal -match 'C:\\') "journal volumes: [$($status.Journal)]"
Add-Result 'No journal-unavailable event (1610)' ((Get-DlpEvents @(1610) $started).Count -eq 0) ''
Add-Result 'Initial scan started (1600)' (Wait-Until { (Get-DlpEvents @(1600) $started).Count -gt 0 } 60) ''
if ($Quick) {
    Add-Result 'Quick mode: walk limited to the test folder (1603)' ((Get-DlpEvents @(1603) $started).Count -gt 0) ''
}

Write-Step "Wait for the initial walk to finish (up to $InitialScanTimeoutMinutes min)"
$idle = Wait-Idle ($InitialScanTimeoutMinutes * 60)
Add-Result 'Initial scan finished (1601) and queue drained' ($idle -and (Get-DlpEvents @(1601) $started).Count -gt 0) ''
if (-not $idle) { throw 'Initial scan did not finish in time; rerun with a larger -InitialScanTimeoutMinutes.' }
$failures = Get-DlpEvents @(1501) $started
Add-Result 'Worker ran in the sandbox (no worker_failed launches)' (-not ($failures | Where-Object { $_.Message -match '0x80008085|launch:' })) "$($failures.Count) worker warnings total (locked or hostile files may cause some)"

Write-Step 'Live change: a new Confidential file is queued, scanned and reported'
$base = (Get-Status).Outbox
$file = Join-Path $TestDir 'roster.txt'
Set-Content -Path $file -Value $NidText -Encoding UTF8
Add-Result 'New file -> finding within 20 s' (Wait-Until { (Get-Status).Outbox -ge $base + 1 } 20) "outbox $base -> $((Get-Status).Outbox)"

Write-Step 'Modification: appending to the file triggers a rescan'
$base = (Get-Status).Outbox
Add-Content -Path $file -Value 'National ID: 29001011234565'
Add-Result 'Modified file -> new finding within 20 s' (Wait-Until { (Get-Status).Outbox -ge $base + 1 } 20) "outbox $base -> $((Get-Status).Outbox)"

Write-Step 'Exclusions: Office owner files and %windir% are never scanned'
$base = (Get-Status).Outbox
Set-Content -Path (Join-Path $TestDir '~$roster.txt') -Value $NidText -Encoding UTF8
Set-Content -Path (Join-Path $env:windir 'Temp\dlp-a5-excluded.txt') -Value $NidText -Encoding UTF8
Start-Sleep -Seconds 15
Add-Result 'Excluded files produce no finding' ((Get-Status).Outbox -eq $base) "outbox $base -> $((Get-Status).Outbox)"
Remove-Item (Join-Path $env:windir 'Temp\dlp-a5-excluded.txt') -Force

Write-Step 'Restart: a change made while the service is stopped is replayed from the checkpoint'
Wait-Idle 120 | Out-Null
Start-Sleep -Seconds 3   # let the idle checkpoint be written
$base = (Get-Status).Outbox
Stop-Service $ServiceName -Force
Add-Content -Path $file -Value 'National ID: 29001011234566'
$restarted = Get-Date
Start-Dlp
Add-Result 'Offline change -> finding after restart' (Wait-Until { (Get-Status).Outbox -ge $base + 1 } 45) "outbox $base -> $((Get-Status).Outbox)"
Add-Result 'No rescan needed on a clean restart (no 1612)' ((Get-DlpEvents @(1612) $restarted).Count -eq 0) ''

Write-Step 'dlpctl rescan: unchanged files are answered from the cache'
Wait-Idle 120 | Out-Null
$base = (Get-Status).Outbox
$rescanAt = Get-Date
$rescan = & (Join-Path $CtlDir 'dlpctl.exe') rescan 2>&1 | Out-String
Add-Result 'dlpctl rescan accepted' ($rescan -match 'rescan queued : .*C:\\') $rescan.Trim()
Add-Result 'Rescan walk started (1600)' (Wait-Until { (Get-DlpEvents @(1600) $rescanAt).Count -gt 0 } 30) ''
$idle = Wait-Idle ($InitialScanTimeoutMinutes * 60)
Add-Result 'Rescan of unchanged files adds no findings (cache hits)' ($idle -and (Get-Status).Outbox -eq $base) "outbox $base -> $((Get-Status).Outbox)"

if ($IncludeJournalReset) {
    Write-Step 'Journal reset: lost changes are detected and the volume is rescanned'
    Stop-Service $ServiceName -Force
    & fsutil usn deletejournal /d C: | Out-Null
    Wait-Until { (& fsutil usn queryjournal C: 2>&1 | Out-String) -notmatch 'Usn Journal ID' } 300 5 | Out-Null
    & fsutil usn createjournal m=0x2000000 a=0x800000 C: | Out-Null
    $resetAt = Get-Date
    Start-Dlp
    Add-Result 'Journal reset detected (1612)' (Wait-Until { (Get-DlpEvents @(1612) $resetAt).Count -gt 0 } 60) ''
    Add-Result 'Volume rescan started (1600)' (Wait-Until { (Get-DlpEvents @(1600) $resetAt).Count -gt 0 } 60) ''
    Wait-Idle ($InitialScanTimeoutMinutes * 60) | Out-Null
    $base = (Get-Status).Outbox
    Add-Content -Path $file -Value 'National ID: 29001011234567'
    Add-Result 'Monitoring resumes on the new journal' (Wait-Until { (Get-Status).Outbox -ge $base + 1 } 30) "outbox $base -> $((Get-Status).Outbox)"
}

if ($UsbDrive) {
    Write-Step "Removable media on $UsbDrive"
    $root = $UsbDrive.TrimEnd('\') + '\'
    Add-Result 'Removable volume watched' (Wait-Until { (Get-Status).Removable -match [regex]::Escape($root) } 15) "removable: [$((Get-Status).Removable)]"
    Wait-Idle 600 | Out-Null
    $base = (Get-Status).Outbox
    $usbFile = Join-Path $root 'dlp-a5-usb.txt'
    Set-Content -Path $usbFile -Value $NidText -Encoding UTF8
    Add-Result 'File copied to USB -> finding within 20 s' (Wait-Until { (Get-Status).Outbox -ge $base + 1 } 20) "outbox $base -> $((Get-Status).Outbox)"
    Remove-Item $usbFile -Force
}

Write-Step 'Summary'
$Results | Format-Table -AutoSize
$failed = @($Results | Where-Object Result -eq 'FAIL').Count
Write-Host "Logs: $DataDir\logs   Events: Application log, source Dlp (1600-1621, 1500-1502)"
Write-Host "Remove the test installation afterwards: Verify-A5.ps1 -Cleanup"
if ($failed -gt 0) { Write-Host "$failed check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.' -ForegroundColor Green
