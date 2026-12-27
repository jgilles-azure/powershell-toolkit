#Requires -Version 5.1
<#
.SYNOPSIS
    Builds a one-page HTML health report for a Windows machine.

.DESCRIPTION
    Read-only first-look check for a "computer is slow / acting up" ticket.
    It collects:

      - OS, build, uptime, last boot
      - CPU load and memory usage
      - Disk space on every fixed drive (WARN < 15% free, CRIT < 10% free)
      - Pending reboot (CBS, Windows Update, pending file renames)
      - Automatic services that are stopped with a non-zero exit code
      - Critical and error events in the System/Application logs
      - Most recent installed update
      - Microsoft Defender status (if Defender is the active AV)

    Writes a styled HTML report and prints a colored summary to the console.

.PARAMETER Hours
    How far back to look for critical and error events. Default: 24.

.PARAMETER OutputPath
    Where to save the HTML report. Default: %TEMP%\SystemHealth_<COMPUTER>_<timestamp>.html

.PARAMETER Open
    Open the report in the default browser when done.

.PARAMETER PassThru
    Output the summary checks as objects.

.EXAMPLE
    .\Get-SystemHealthReport.ps1 -Open

.EXAMPLE
    .\Get-SystemHealthReport.ps1 -Hours 72 -OutputPath C:\Temp\health.html

.NOTES
    Author : Jeff Jean Gilles (github.com/jgilles-azure)
    Safety : Read-only. Queries CIM, the registry and event logs; changes nothing.
    Run as Administrator for complete event log and Defender results.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/powershell-toolkit

[CmdletBinding()]
param(
    [ValidateRange(1, 720)]
    [int]$Hours = 24,

    [string]$OutputPath = (Join-Path $env:TEMP ("SystemHealth_{0}_{1}.html" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))),

    [switch]$Open,

    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$checks = [System.Collections.Generic.List[object]]::new()

function Add-Check {
    param([string]$Area, [ValidateSet('OK', 'WARN', 'CRIT', 'INFO')][string]$Status, [string]$Detail)
    $checks.Add([pscustomobject]@{ Area = $Area; Status = $Status; Detail = $Detail })
}

Write-Host "`nCollecting health data for $env:COMPUTERNAME..." -ForegroundColor Cyan

# --- OS / uptime -------------------------------------------------------------
$os     = Get-CimInstance -ClassName Win32_OperatingSystem
$cs     = Get-CimInstance -ClassName Win32_ComputerSystem
$uptime = (Get-Date) - $os.LastBootUpTime
$uptimeText = '{0}d {1}h {2}m' -f $uptime.Days, $uptime.Hours, $uptime.Minutes
$uptimeStatus = if ($uptime.TotalDays -gt 30) { 'WARN' } else { 'OK' }
Add-Check 'Uptime' $uptimeStatus "$uptimeText (last boot $($os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')))"

# --- CPU / memory ------------------------------------------------------------
$cpuLoad = [math]::Round((Get-CimInstance -ClassName Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average, 0)
$cpuStatus = if ($cpuLoad -ge 90) { 'CRIT' } elseif ($cpuLoad -ge 75) { 'WARN' } else { 'OK' }
Add-Check 'CPU' $cpuStatus "$cpuLoad% load (point-in-time sample)"

$memTotalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
$memFreeGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
$memUsedPct = [math]::Round((1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) * 100, 0)
$memStatus  = if ($memUsedPct -ge 95) { 'CRIT' } elseif ($memUsedPct -ge 85) { 'WARN' } else { 'OK' }
Add-Check 'Memory' $memStatus "$memUsedPct% used ($memFreeGB GB free of $memTotalGB GB)"

# --- Disks -------------------------------------------------------------------
$disks = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | ForEach-Object {
    $pctFree = if ($_.Size) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 1) } else { 0 }
    [pscustomobject]@{
        Drive    = $_.DeviceID
        Label    = $_.VolumeName
        SizeGB   = [math]::Round($_.Size / 1GB, 1)
        FreeGB   = [math]::Round($_.FreeSpace / 1GB, 1)
        PctFree  = $pctFree
        Status   = if ($pctFree -lt 10) { 'CRIT' } elseif ($pctFree -lt 15) { 'WARN' } else { 'OK' }
    }
}
foreach ($d in $disks) { Add-Check "Disk $($d.Drive)" $d.Status "$($d.FreeGB) GB free of $($d.SizeGB) GB ($($d.PctFree)%)" }

# --- Pending reboot ----------------------------------------------------------
$rebootReasons = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $rebootReasons += 'Component Based Servicing' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $rebootReasons += 'Windows Update' }
$pfro = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
if ($pfro -and $pfro.PendingFileRenameOperations) { $rebootReasons += 'Pending file rename operations' }
if ($rebootReasons) { Add-Check 'Pending reboot' 'WARN' ($rebootReasons -join ', ') }
else { Add-Check 'Pending reboot' 'OK' 'None' }

# --- Stopped automatic services ----------------------------------------------
# Only flag services that stopped with a non-zero exit code. Many Automatic
# (Delayed/Trigger) services stop on their own normally with exit code 0.
$badServices = Get-CimInstance -ClassName Win32_Service -Filter "StartMode = 'Auto' AND State <> 'Running'" |
    Where-Object { $_.ExitCode -ne 0 } |
    Select-Object @{n = 'Service'; e = { $_.Name } }, DisplayName, State, ExitCode
if ($badServices) { Add-Check 'Services' 'WARN' "$(@($badServices).Count) automatic service(s) stopped with errors" }
else { Add-Check 'Services' 'OK' 'All automatic services healthy' }

# --- Event log ---------------------------------------------------------------
$since  = (Get-Date).AddHours(-$Hours)
$events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Application'; Level = 1, 2; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue)
$eventSummary = $events |
    Group-Object -Property LogName, ProviderName, Id |
    Sort-Object -Property Count -Descending |
    Select-Object -First 15 @{n = 'Count'; e = { $_.Count } },
        @{n = 'Log'; e = { $_.Group[0].LogName } },
        @{n = 'Source'; e = { $_.Group[0].ProviderName } },
        @{n = 'EventId'; e = { $_.Group[0].Id } },
        @{n = 'Level'; e = { $_.Group[0].LevelDisplayName } },
        @{n = 'LastSeen'; e = { ($_.Group | Sort-Object TimeCreated -Descending)[0].TimeCreated.ToString('yyyy-MM-dd HH:mm') } },
        @{n = 'Message'; e = { $m = ($_.Group[0].Message -split "`r?`n")[0]; if ($m.Length -gt 140) { $m.Substring(0, 140) + '...' } else { $m } } }
$critCount = @($events | Where-Object { $_.Level -eq 1 }).Count
$evtStatus = if ($critCount -gt 0) { 'CRIT' } elseif ($events.Count -gt 50) { 'WARN' } else { 'OK' }
Add-Check 'Event log' $evtStatus "$critCount critical, $($events.Count - $critCount) error events in the last $Hours h"

# --- Updates -----------------------------------------------------------------
$lastHotfix = Get-CimInstance -ClassName Win32_QuickFixEngineering |
    Where-Object { $_.InstalledOn } |
    Sort-Object -Property InstalledOn -Descending |
    Select-Object -First 1
if ($lastHotfix) {
    $daysSince = [int]((Get-Date) - $lastHotfix.InstalledOn).TotalDays
    $hfStatus  = if ($daysSince -gt 60) { 'CRIT' } elseif ($daysSince -gt 35) { 'WARN' } else { 'OK' }
    Add-Check 'Updates' $hfStatus "Last update $($lastHotfix.HotFixID) installed $daysSince day(s) ago"
}
else { Add-Check 'Updates' 'INFO' 'No hotfix install dates available' }

# --- Defender ----------------------------------------------------------------
try {
    $mp = Get-MpComputerStatus
    if (-not $mp.AntivirusEnabled -or -not $mp.RealTimeProtectionEnabled) {
        Add-Check 'Defender' 'INFO' 'Defender real-time protection is off (expected if another AV/EDR is active)'
    }
    else {
        $sigAge   = $mp.AntivirusSignatureAge
        $mpStatus = if ($sigAge -gt 3) { 'WARN' } else { 'OK' }
        Add-Check 'Defender' $mpStatus "Real-time on, signatures $sigAge day(s) old"
    }
}
catch { Add-Check 'Defender' 'INFO' 'Defender status unavailable (third-party AV/EDR or not run as admin)' }

# --- Console summary ---------------------------------------------------------
Write-Host ''
foreach ($c in $checks) {
    $color = switch ($c.Status) { 'OK' { 'Green' } 'WARN' { 'Yellow' } 'CRIT' { 'Red' } default { 'DarkGray' } }
    Write-Host ('  [{0,-4}] {1,-16} {2}' -f $c.Status, $c.Area, $c.Detail) -ForegroundColor $color
}

# --- HTML report -------------------------------------------------------------
$css = @'
<style>
 body { font-family: Segoe UI, Arial, sans-serif; margin: 32px; color: #1f2328; }
 h1 { margin-bottom: 0; } .sub { color: #656d76; margin-top: 4px; }
 h2 { border-bottom: 2px solid #0078D4; padding-bottom: 4px; margin-top: 32px; }
 table { border-collapse: collapse; width: 100%; font-size: 14px; }
 th { background: #0078D4; color: #fff; text-align: left; padding: 6px 10px; }
 td { border-bottom: 1px solid #d0d7de; padding: 6px 10px; vertical-align: top; }
 tr:nth-child(even) td { background: #f6f8fa; }
 .OK { color: #1a7f37; font-weight: 600; } .WARN { color: #9a6700; font-weight: 600; }
 .CRIT { color: #cf222e; font-weight: 700; } .INFO { color: #656d76; font-weight: 600; }
</style>
'@

function ConvertTo-StatusHtml {
    param([string]$Html)
    $Html -replace '<td>(OK|WARN|CRIT|INFO)</td>', '<td class="$1">$1</td>'
}

$system = [pscustomobject]@{
    Computer     = $env:COMPUTERNAME
    OS           = "$($os.Caption) ($($os.Version), build $($os.BuildNumber))"
    Model        = "$($cs.Manufacturer) $($cs.Model)"
    Domain       = $cs.Domain
    Uptime       = $uptimeText
    ReportPeriod = "Last $Hours hours"
}

$sections = @(
    "<h1>System Health Report</h1><p class='sub'>$env:COMPUTERNAME &middot; generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>"
    '<h2>Summary</h2>' + (ConvertTo-StatusHtml ($checks | ConvertTo-Html -Fragment | Out-String))
    '<h2>System</h2>' + ($system | ConvertTo-Html -Fragment -As List | Out-String)
    '<h2>Disks</h2>' + (ConvertTo-StatusHtml ($disks | ConvertTo-Html -Fragment | Out-String))
)
if ($badServices) { $sections += '<h2>Stopped automatic services</h2>' + ($badServices | ConvertTo-Html -Fragment | Out-String) }
if ($eventSummary) { $sections += "<h2>Top critical/error events (last $Hours h)</h2>" + ($eventSummary | ConvertTo-Html -Fragment | Out-String) }

ConvertTo-Html -Head $css -Body ($sections -join "`n") -Title "Health - $env:COMPUTERNAME" |
    Out-File -FilePath $OutputPath -Encoding utf8

Write-Host "`n  Report saved: $OutputPath`n" -ForegroundColor Cyan
if ($Open) { Invoke-Item -Path $OutputPath }
if ($PassThru) { $checks }
