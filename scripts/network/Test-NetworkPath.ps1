#Requires -Version 5.1
<#
.SYNOPSIS
    Tests the full network path to a host: DNS, ICMP, TCP ports and route.

.DESCRIPTION
    Read-only troubleshooting script. It answers the usual first questions on a
    "can't reach X" ticket in one run:

      1. Does the name resolve, and to what?
      2. Does the host answer ping?
      3. Are the TCP ports open, refused, or silently dropped?
      4. Where along the route does traffic stop?

    The TCP check tells REFUSED (the host answered but nothing is listening, so
    it's an application problem) apart from TIMED OUT (something dropped the
    packet, so it's a firewall or routing problem).

    Uses .NET classes directly, so it works the same on Windows PowerShell 5.1
    and PowerShell 7.

.PARAMETER ComputerName
    Hostname, FQDN or IP address to test.

.PARAMETER Port
    One or more TCP ports to test. Default: 443.

.PARAMETER PingCount
    Number of ICMP echo requests. Default: 4.

.PARAMETER TimeoutMs
    Timeout per ping / TCP connect / hop, in milliseconds. Default: 2000.

.PARAMETER SkipTraceRoute
    Skip the route trace (faster).

.PARAMETER MaxHops
    Maximum hops for the route trace. Default: 20.

.PARAMETER PassThru
    Also output the results as objects, for piping or Export-Csv.

.EXAMPLE
    .\Test-NetworkPath.ps1 -ComputerName outlook.office365.com -Port 443,587

.EXAMPLE
    .\Test-NetworkPath.ps1 10.0.0.10 -Port 3389,445 -SkipTraceRoute

.EXAMPLE
    .\Test-NetworkPath.ps1 fileserver01 -Port 445 -PassThru | Export-Csv .\path-test.csv -NoTypeInformation

.NOTES
    Author : Jeff Jean Gilles (github.com/jgilles-azure)
    Safety : Read-only. Sends ping, TCP connect and TTL-limited ping packets only.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/powershell-toolkit

[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$ComputerName,

    [ValidateRange(1, 65535)]
    [int[]]$Port = @(443),

    [ValidateRange(1, 20)]
    [int]$PingCount = 4,

    [ValidateRange(100, 30000)]
    [int]$TimeoutMs = 2000,

    [switch]$SkipTraceRoute,

    [ValidateRange(1, 64)]
    [int]$MaxHops = 20,

    [switch]$PassThru
)

$results = [System.Collections.Generic.List[object]]::new()
$sw      = [System.Diagnostics.Stopwatch]::new()

function Add-Result {
    param([string]$Check, [string]$Status, [string]$Detail)
    $results.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail })
}

Write-Host "`nTesting network path to '$ComputerName'..." -ForegroundColor Cyan

# --- 1. DNS ------------------------------------------------------------------
$targetIp = $null
try {
    $sw.Restart()
    $addresses = [System.Net.Dns]::GetHostAddresses($ComputerName)
    $sw.Stop()
    $ipv4 = @($addresses | Where-Object { $_.AddressFamily -eq 'InterNetwork' })
    $targetIp = if ($ipv4.Count) { $ipv4[0] } else { $addresses[0] }
    $shown = ($addresses | Select-Object -First 3 | ForEach-Object { $_.IPAddressToString }) -join ', '
    if ($addresses.Count -gt 3) { $shown += " (+$($addresses.Count - 3) more)" }
    Add-Result 'DNS' 'PASS' ("{0} -> {1} in {2} ms; testing {3}" -f $ComputerName, $shown, $sw.ElapsedMilliseconds, $targetIp)
}
catch {
    Add-Result 'DNS' 'FAIL' "Could not resolve '$ComputerName'. Check the name, DNS servers (ipconfig /all) and search suffixes."
}

if ($targetIp) {
    $pinger = [System.Net.NetworkInformation.Ping]::new()

    # --- 2. ICMP -------------------------------------------------------------
    $replies = foreach ($i in 1..$PingCount) {
        try { $pinger.Send($targetIp, $TimeoutMs) } catch { $null }
    }
    $ok = @($replies | Where-Object { $_ -and $_.Status -eq 'Success' })
    if ($ok.Count -gt 0) {
        $avg    = [math]::Round(($ok | Measure-Object -Property RoundtripTime -Average).Average, 1)
        $status = if ($ok.Count -eq $PingCount) { 'PASS' } else { 'WARN' }
        Add-Result 'Ping' $status "$($ok.Count)/$PingCount replies, avg $avg ms"
    }
    else {
        Add-Result 'Ping' 'WARN' 'No ICMP replies. ICMP is often blocked by firewalls, so rely on the TCP results.'
    }

    # --- 3. TCP ports --------------------------------------------------------
    foreach ($p in $Port) {
        $client = [System.Net.Sockets.TcpClient]::new()
        try {
            $sw.Restart()
            $task = $client.ConnectAsync($targetIp, $p)
            if ($task.Wait($TimeoutMs) -and $client.Connected) {
                Add-Result "TCP $p" 'PASS' "OPEN ($($sw.ElapsedMilliseconds) ms)"
            }
            else {
                Add-Result "TCP $p" 'FAIL' "TIMED OUT after $TimeoutMs ms (packet dropped: firewall/NSG/routing)"
            }
        }
        catch {
            $base = $_.Exception.GetBaseException()
            if ($base -is [System.Net.Sockets.SocketException] -and $base.SocketErrorCode -eq 'ConnectionRefused') {
                Add-Result "TCP $p" 'FAIL' 'REFUSED (host reachable, nothing listening: check the service)'
            }
            else {
                Add-Result "TCP $p" 'FAIL' "ERROR: $($base.Message)"
            }
        }
        finally {
            $client.Dispose()
        }
    }

    # --- 4. Route ------------------------------------------------------------
    $hops = [System.Collections.Generic.List[object]]::new()
    if (-not $SkipTraceRoute) {
        $buffer = [byte[]]::new(32)
        for ($ttl = 1; $ttl -le $MaxHops; $ttl++) {
            $options = [System.Net.NetworkInformation.PingOptions]::new($ttl, $true)
            $sw.Restart()
            try { $reply = $pinger.Send($targetIp, $TimeoutMs, $buffer, $options) } catch { $reply = $null }
            $sw.Stop()

            $answered = $reply -and $reply.Address -and ($reply.Status -eq 'Success' -or $reply.Status -eq 'TtlExpired')
            $hops.Add([pscustomobject]@{
                Hop     = $ttl
                Address = if ($answered) { $reply.Address.ToString() } else { '*' }
                Ms      = if ($answered) { $sw.ElapsedMilliseconds } else { $null }
            })
            if ($reply -and $reply.Status -eq 'Success') { break }
        }

        $last = $hops[$hops.Count - 1]
        if ($last.Address -eq $targetIp.ToString()) {
            Add-Result 'Route' 'PASS' "Reached $targetIp in $($hops.Count) hops"
        }
        else {
            $lastGood = $hops | Where-Object { $_.Address -ne '*' } | Select-Object -Last 1
            $where    = if ($lastGood) { "last response from hop $($lastGood.Hop) ($($lastGood.Address))" } else { 'no hops responded' }
            Add-Result 'Route' 'WARN' "Did not reach target within $MaxHops hops; $where"
        }
    }

    $pinger.Dispose()
}
else {
    foreach ($c in @('Ping') + ($Port | ForEach-Object { "TCP $_" })) { Add-Result $c 'SKIP' 'DNS failed' }
}

# --- Summary -----------------------------------------------------------------
Write-Host ''
foreach ($r in $results) {
    $color = switch ($r.Status) { 'PASS' { 'Green' } 'WARN' { 'Yellow' } 'FAIL' { 'Red' } default { 'DarkGray' } }
    Write-Host ('  [{0,-4}] {1,-9} {2}' -f $r.Status, $r.Check, $r.Detail) -ForegroundColor $color
}

if ($hops.Count -gt 0) {
    Write-Host "`n  Route:" -ForegroundColor Cyan
    $hops | Format-Table -AutoSize | Out-String | Write-Host
}

$failed = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
$verdict = if ($failed -eq 0) { 'All required checks passed.' } else { "$failed check(s) failed. See details above." }
Write-Host "  $verdict`n" -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })

if ($PassThru) { $results }
