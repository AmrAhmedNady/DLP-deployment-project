<#
.SYNOPSIS
  End-to-end verification of build step A5 (file monitoring) on an elevated TEST machine.

.DESCRIPTION
  Installs the Debug build as a real LocalSystem service under %ProgramFiles%\DlpTest (data in
  %ProgramData%\Dlp, TEST trust material only), then checks from the outside, through dlpctl and
  Event Log IDs, the behaviour the unprivileged unit tests cannot reach: the initial inventory,
  live change-journal following, exclusions, checkpoint replay across a restart, rescan answered
  from the cache, and optionally journal reset and a USB drive.

  Evidence used: `dlpctl file <path>` reports whether the label cache holds an entry for the
  current version of one file and its label. "current, Confidential" for the test file means the
  change was seen, the file was read, the sandboxed worker labelled it and the result was stored.
  Global counters (outbox, files) are shown for information only: background activity of Windows
  moves them too.

  Run on a disposable VM only: it replaces any DlpService, wipes %ProgramData%\Dlp (taking
  ownership of the SYSTEM-only directory) and, with -IncludeJournalReset, deletes and recreates
  the C: change journal.

.PARAMETER Repo
  Repository root (default: two levels above this script).

.PARAMETER UsbDrive
  Optional removable drive letter (for example E:) with a writable FAT32/exFAT/NTFS stick.

.PARAMETER IncludeJournalReset
  Also delete and recreate the C: journal while the service is stopped (expect 1612 plus a
  rescan), then delete it while the service runs (expect the service to re-create it, 1614).

.PARAMETER InitialScanTimeoutMinutes
  How long to wait for each walk of C: to finish (default 120; 10 with -Quick).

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
$OutOfScopeDir = 'C:\DlpA5OutOfScope'
$Results = New-Object System.Collections.Generic.List[object]

# Five valid synthetic NIDs (same values as SandboxTests): enough for Confidential.
$NidText = (0..4 | ForEach-Object { "National ID: 2900101123456$_" }) -join "`r`n"

function Write-Step([string]$text) { Write-Host "`n== $text" -ForegroundColor Cyan }

function Add-Result([string]$check, [bool]$passed, [string]$detail) {
    $Results.Add([pscustomobject]@{ Check = $check; Result = $(if ($passed) { 'PASS' } else { 'FAIL' }); Detail = $detail })
    $color = 'Red'; if ($passed) { $color = 'Green' }
    Write-Host ("   {0}: {1} {2}" -f $(if ($passed) { 'PASS' } else { 'FAIL' }), $check, $detail) -ForegroundColor $color
}

function Wait-Until([scriptblock]$condition, [int]$timeoutSeconds, [int]$pollSeconds = 1) {
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (& $condition) { return $true }
        Start-Sleep -Seconds $pollSeconds
    }
    return [bool](& $condition)
}

function Remove-TestInstall {
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
    }
    Wait-Until { -not (Get-Process -Name 'Dlp.Service', 'Dlp.Worker' -ErrorAction SilentlyContinue) } 30 | Out-Null
    if (Test-Path $DataDir) {
        # The data directory is SYSTEM-only by design, so an administrator must take ownership first.
        & takeown.exe /F $DataDir /R /A /D Y 2>&1 | Out-Null
        & icacls.exe $DataDir /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q 2>&1 | Out-Null
    }
    foreach ($dir in @($InstallDir, $DataDir, $TestDir, $OutOfScopeDir)) {
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path $dir) { throw "Could not remove $dir. Close programs using it and rerun." }
    }
}

function Get-Status {
    $text = & (Join-Path $CtlDir 'dlpctl.exe') status 2>&1 | Out-String
    $status = [ordered]@{ Raw = $text; Outbox = -1; Files = -1; Queued = -1; Scanned = -1; Cached = -1; WorkerFailures = -1
        Walked = -1; Walking = $true; PendingWalks = -1; Journal = ''; Removable = '' }
    if ($text -match 'label cache\s+:\s+(\d+) files, outbox (\d+)') { $status.Files = [long]$Matches[1]; $status.Outbox = [long]$Matches[2] }
    if ($text -match 'scanner\s+:\s+(\d+) queued, (\d+) scanned, (\d+) cached') {
        $status.Queued = [long]$Matches[1]; $status.Scanned = [long]$Matches[2]; $status.Cached = [long]$Matches[3]
    }
    if ($text -match '(\d+) worker failures') { $status.WorkerFailures = [long]$Matches[1] }
    if ($text -match 'initial scan\s+:\s+(idle|walking [^,]+), (\d+) pending, (\d+) files queued') {
        $status.Walking = $Matches[1] -ne 'idle'; $status.PendingWalks = [int]$Matches[2]; $status.Walked = [long]$Matches[3]
    }
    if ($text -match 'journal \[([^\]]*)\]') { $status.Journal = $Matches[1] }
    if ($text -match 'removable \[([^\]]*)\]') { $status.Removable = $Matches[1] }
    return [pscustomobject]$status
}

function Get-FileEntry([string]$path) {
    $text = & (Join-Path $CtlDir 'dlpctl.exe') file $path 2>&1 | Out-String
    $entry = [ordered]@{ Open = '?'; Entry = '?'; Label = '' }
    if ($text -match 'open\s+:\s+(\S+)') { $entry.Open = $Matches[1] }
    if ($text -match 'cache entry\s+:\s+(\S+)') { $entry.Entry = $Matches[1] }
    if ($text -match '(?m)^label\s+:\s+(\S+)') { $entry.Label = $Matches[1] }
    return [pscustomobject]$entry
}

function Format-Entry([string]$path) {
    $e = Get-FileEntry $path
    "[open $($e.Open), entry $($e.Entry)$(if ($e.Label) { ', ' + $e.Label })]"
}

# True when the cache holds the current version of the file with a Confidential or higher label.
function Test-Labelled([string]$path) {
    $e = Get-FileEntry $path
    return ($e.Entry -eq 'current' -and @('Confidential', 'Secret') -contains $e.Label)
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

# Initial-scan events (1600 started, 1601 completed) for volume C: only; removable drives have their own.
function Get-WalkEvents([int]$id, [datetime]$since) {
    $events = Get-DlpEvents @($id) $since
    , @($events | Where-Object { $_.Message -match 'volume C:' })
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

Write-Step 'Install the Debug build as a LocalSystem service (clean data directory)'
$serviceBin = Join-Path $Repo 'agent\Dlp.Service\bin\Debug\net10.0-windows'
$ctlBin = Join-Path $Repo 'agent\dlpctl\bin\Debug\net10.0-windows'
foreach ($required in @("$serviceBin\Dlp.Service.exe", "$serviceBin\Dlp.Worker.exe", "$serviceBin\trust\roots.json", "$ctlBin\dlpctl.exe")) {
    if (-not (Test-Path $required)) { throw "Missing $required. Run: dotnet build agent\Dlp.Agent.slnx" }
}
Remove-TestInstall
New-Item -ItemType Directory -Path $InstallDir, $CtlDir, $TestDir, $OutOfScopeDir -Force | Out-Null
Copy-Item "$serviceBin\*" $InstallDir -Recurse -Force
Copy-Item "$ctlBin\*" $CtlDir -Recurse -Force
# Existing before the first start: only the inventory (not the journal) can find them.
$inScopeFile = Join-Path $TestDir 'existing.txt'
$outOfScopeFile = Join-Path $OutOfScopeDir 'existing.txt'
Set-Content -Path $inScopeFile -Value $NidText -Encoding UTF8
Set-Content -Path $outOfScopeFile -Value $NidText -Encoding UTF8
New-Service -Name $ServiceName -BinaryPathName "`"$InstallDir\Dlp.Service.exe`"" -StartupType Manual -DisplayName 'DLP Agent (A5 test)' | Out-Null
# Service-scoped environment (removed with the service), read as configuration: the test folder is
# a configured shared folder (Dlp:SharedFolders); -Quick also replaces the scope with it (Dlp:VerificationScanRoots).
$environment = @("Dlp__SharedFolders__0=$TestDir")
if ($Quick) { $environment += "Dlp__VerificationScanRoots__0=$TestDir" }
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name Environment -PropertyType MultiString `
    -Value $environment -Force | Out-Null
$started = Get-Date
Start-Dlp
$status = Get-Status
Write-Host $status.Raw

Add-Result 'Service running as LocalSystem' ((Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").StartName -eq 'LocalSystem') ''
Add-Result 'C: change journal followed' ($status.Journal -match 'C:\\') "journal volumes: [$($status.Journal)]"
Add-Result 'No journal-unavailable event (1610)' ((Get-DlpEvents @(1610) $started).Count -eq 0) ''
Add-Result 'Initial scan started (1600)' (Wait-Until { (Get-WalkEvents 1600 $started).Count -gt 0 } 60) ''
if ($Quick) {
    Add-Result 'Quick mode: walk limited to the test folder (1603)' ((Get-DlpEvents @(1603) $started).Count -gt 0) ''
}

Write-Step "Initial inventory: wait until every queued file is scanned (up to $InitialScanTimeoutMinutes min)"
$idle = Wait-Idle ($InitialScanTimeoutMinutes * 60)
$minutes = [math]::Round(((Get-Date) - $started).TotalMinutes, 1)
$status = Get-Status
Add-Result 'Initial scan finished (1601) and queue drained' ($idle -and (Get-WalkEvents 1601 $started).Count -gt 0) `
    "$minutes min; walked $($status.Walked), scanned $($status.Scanned), cached $($status.Cached), files $($status.Files), outbox $($status.Outbox)"
if (-not $idle) { throw 'Initial scan did not finish in time; rerun with a larger -InitialScanTimeoutMinutes.' }
Add-Result 'Inventory covers the configured shared folder' (Test-Labelled $inScopeFile) (Format-Entry $inScopeFile)
Add-Result 'Inventory skips folders outside the scope (REV7.2 4.3)' ((Get-FileEntry $outOfScopeFile).Entry -eq 'none') (Format-Entry $outOfScopeFile)
$failures = Get-DlpEvents @(1501) $started
Add-Result 'Worker ran in the sandbox (no worker launch failures)' (-not ($failures | Where-Object { $_.Message -match '0x80008085|launch:' })) "$($failures.Count) worker warnings total (locked or hostile files may cause some)"
$healthy = ($Quick -and $status.Scanned -eq 0) -or ($status.Scanned -gt 0 -and $status.WorkerFailures -le 0.1 * $status.Scanned)
Add-Result 'Most scans succeed (worker failures <= 10% of scanned)' $healthy `
    "scanned $($status.Scanned), worker failures $($status.WorkerFailures)"
if ($failures.Count -gt 0) {
    Write-Host '   Most frequent worker outcomes:'
    $failures | Group-Object Message | Sort-Object Count -Descending | Select-Object -First 3 |
        ForEach-Object { Write-Host ("     {0} x {1}" -f $_.Count, $_.Name) }
}

Write-Step 'Live change: a new Confidential file is queued, scanned and labelled'
$file = Join-Path $TestDir 'roster.txt'
Set-Content -Path $file -Value $NidText -Encoding UTF8
Add-Result 'New file labelled within 30 s' (Wait-Until { Test-Labelled $file } 30) (Format-Entry $file)

Write-Step 'Modification: appending to the file triggers a rescan'
Add-Content -Path $file -Value 'National ID: 29001011234565'
Add-Result 'Modified file re-labelled within 30 s' (Wait-Until { Test-Labelled $file } 30) (Format-Entry $file)

Write-Step 'Exclusions: Office owner files and %windir% are never scanned'
$ownerFile = Join-Path $TestDir '~$roster.txt'
$windirFile = Join-Path $env:windir 'Temp\dlp-a5-excluded.txt'
Set-Content -Path $ownerFile -Value $NidText -Encoding UTF8
Set-Content -Path $windirFile -Value $NidText -Encoding UTF8
Start-Sleep -Seconds 15
$ownerEntry = Get-FileEntry $ownerFile
$windirEntry = Get-FileEntry $windirFile
Add-Result 'Excluded files are never scanned' ($ownerEntry.Entry -eq 'none' -and $windirEntry.Entry -eq 'none') `
    "~`$ file: $($ownerEntry.Entry); %windir% file: $($windirEntry.Entry)"
Remove-Item $windirFile -Force

Write-Step 'Restart: a change made while the service is stopped is replayed from the checkpoint'
Wait-Idle 120 | Out-Null
Start-Sleep -Seconds 10   # the journal checkpoint and the "initial scan done" mark are written when idle
Stop-Service $ServiceName -Force
Add-Content -Path $file -Value 'National ID: 29001011234566'
$restarted = Get-Date
Start-Dlp
Add-Result 'Offline change labelled after restart' (Wait-Until { Test-Labelled $file } 60) (Format-Entry $file)
Add-Result 'No rescan needed on a clean restart (no 1612)' ((Get-DlpEvents @(1612) $restarted).Count -eq 0) ''
Add-Result 'Completed inventory is not repeated after restart (no 1600)' ((Get-WalkEvents 1600 $restarted).Count -eq 0) ''

Write-Step 'dlpctl rescan: unchanged files are answered from the cache'
Wait-Idle 120 | Out-Null
$before = Get-Status
$rescanAt = Get-Date
$rescan = & (Join-Path $CtlDir 'dlpctl.exe') rescan 2>&1 | Out-String
Add-Result 'dlpctl rescan accepted' ($rescan -match 'rescan queued : .*C:\\') $rescan.Trim()
Add-Result 'Rescan walk started (1600)' (Wait-Until { (Get-WalkEvents 1600 $rescanAt).Count -gt 0 } 30) ''
$idle = Wait-Idle ($InitialScanTimeoutMinutes * 60)
$after = Get-Status
$walked = $after.Walked - $before.Walked
$hits = $after.Cached - $before.Cached
$newScans = $after.Scanned - $before.Scanned
$ratio = if ($walked -gt 0) { [math]::Round(100 * $hits / $walked, 1) } else { 0 }
Add-Result 'Rescan answered from the cache (>= 90% hits)' ($idle -and $walked -gt 0 -and $hits -ge 0.9 * $walked) `
    "walked $walked, cache hits $hits ($ratio%), newly scanned $newScans, $([math]::Round(((Get-Date) - $rescanAt).TotalMinutes, 1)) min"
Add-Result 'Test file still current after rescan' (Test-Labelled $file) (Format-Entry $file)

if ($IncludeJournalReset) {
    Write-Step 'Journal reset: lost changes are detected and the volume is rescanned'
    Stop-Service $ServiceName -Force
    & fsutil usn deletejournal /d C: | Out-Null
    Wait-Until { (& fsutil usn queryjournal C: 2>&1 | Out-String) -notmatch 'Usn Journal ID' } 300 5 | Out-Null
    & fsutil usn createjournal m=0x2000000 a=0x800000 C: | Out-Null
    $resetAt = Get-Date
    Start-Dlp
    Add-Result 'Journal reset detected (1612)' (Wait-Until { (Get-DlpEvents @(1612) $resetAt).Count -gt 0 } 60) ''
    Add-Result 'Volume rescan started (1600)' (Wait-Until { (Get-WalkEvents 1600 $resetAt).Count -gt 0 } 60) ''
    Wait-Idle ($InitialScanTimeoutMinutes * 60) | Out-Null
    Add-Content -Path $file -Value 'National ID: 29001011234567'
    Add-Result 'Monitoring resumes on the new journal' (Wait-Until { Test-Labelled $file } 30) (Format-Entry $file)

    Write-Step 'Journal deleted while running: the service re-creates it and keeps monitoring'
    Wait-Idle 600 | Out-Null
    $deletedAt = Get-Date
    & fsutil usn deletejournal /d C: | Out-Null
    # Windows itself often re-creates the C: journal within a second or two (before the service's
    # next poll), so the service may only see the loss (1612). Either path is correct; the detail
    # says which one happened.
    $journalBack = Wait-Until { (& fsutil usn queryjournal C: 2>&1 | Out-String) -match 'Usn Journal ID' } 300 5
    Start-Sleep -Seconds 5
    $created = (Get-DlpEvents @(1614) $deletedAt).Count
    $lost = (Get-DlpEvents @(1612) $deletedAt).Count
    $who = if ($created -gt 0) { 're-created by the service (1614)' } elseif ($lost -gt 0) { 'loss detected (1612); Windows re-created the journal first' } else { 'no 1612/1614 event' }
    Add-Result 'Journal deletion handled (1614, or 1612 if Windows re-created it first)' ($created -gt 0 -or $lost -gt 0) $who
    Add-Result 'C: has a change journal again' $journalBack ''
    Wait-Idle ($InitialScanTimeoutMinutes * 60) | Out-Null
    Add-Content -Path $file -Value 'National ID: 29001011234568'
    Add-Result 'Monitoring resumes on the re-created journal' (Wait-Until { Test-Labelled $file } 30) (Format-Entry $file)
}

if ($UsbDrive) {
    Write-Step "Removable media on $UsbDrive"
    $root = $UsbDrive.TrimEnd('\') + '\'
    if (-not (Test-Path -LiteralPath $root)) {
        Add-Result 'Removable drive present' $false "$root does not exist: attach the stick (VM USB passthrough) and check its letter"
    }
    else {
        Add-Result 'Removable volume watched' (Wait-Until { (Get-Status).Removable -match [regex]::Escape($root) } 15) "removable: [$((Get-Status).Removable)]"
        Wait-Idle 600 | Out-Null
        $usbFile = [IO.Path]::Combine($root, 'dlp-a5-usb.txt')
        Set-Content -Path $usbFile -Value $NidText -Encoding UTF8
        Add-Result 'File copied to USB labelled within 30 s' (Wait-Until { Test-Labelled $usbFile } 30) (Format-Entry $usbFile)
        Remove-Item $usbFile -Force
    }
}

Write-Step 'Summary'
Write-Host (Get-Status).Raw
$Results | Format-Table -AutoSize -Wrap
$failed = @($Results | Where-Object Result -eq 'FAIL').Count
Write-Host "Logs: $DataDir\logs   Events: Application log, source Dlp (1600-1622, 1500-1502)"
Write-Host "Remove the test installation afterwards: Verify-A5.ps1 -Cleanup"
if ($failed -gt 0) { Write-Host "$failed check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.' -ForegroundColor Green
