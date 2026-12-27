#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Finds enabled Active Directory users and computers that haven't signed in
    for a given number of days.

.DESCRIPTION
    Read-only report for AD hygiene and security reviews. Stale enabled
    accounts are a common audit finding and an attack path: nobody notices
    when they get used.

    Uses lastLogonTimestamp, which replicates to every DC but can lag the
    real last logon by up to ~14 days. That's fine for a 60/90/180-day
    review. Accounts that never signed in are only flagged if they were
    created before the cutoff, so new hires aren't reported.

    This script never disables, moves or deletes anything. Review the output
    and follow your change process for any cleanup.

.PARAMETER DaysInactive
    Inactivity threshold in days. Default: 90.

.PARAMETER ObjectType
    User, Computer, or All. Default: All.

.PARAMETER SearchBase
    Optional OU distinguished name to limit the search.

.PARAMETER Server
    Optional domain controller to query.

.PARAMETER ExportPath
    Optional CSV path for the results.

.EXAMPLE
    .\Get-StaleADObjects.ps1

.EXAMPLE
    .\Get-StaleADObjects.ps1 -ObjectType Computer -DaysInactive 180 -ExportPath .\stale-computers.csv

.EXAMPLE
    .\Get-StaleADObjects.ps1 -ObjectType User -SearchBase 'OU=Staff,DC=contoso,DC=local'

.NOTES
    Author : Jeff Jean Gilles (github.com/jgilles-azure)
    Safety : Read-only. Requires only Domain Users read access.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/powershell-toolkit

[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$DaysInactive = 90,

    [ValidateSet('User', 'Computer', 'All')]
    [string]$ObjectType = 'All',

    [string]$SearchBase,

    [string]$Server,

    [string]$ExportPath
)

$cutoffDate = (Get-Date).AddDays(-$DaysInactive)
$cutoffFt   = $cutoffDate.ToFileTimeUtc()

# Enabled accounts whose lastLogonTimestamp is older than the cutoff, or that never signed in.
$enabled  = '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
$inactive = "(|(lastLogonTimestamp<=$cutoffFt)(!(lastLogonTimestamp=*)))"

$common = @{ ErrorAction = 'Stop' }
if ($SearchBase) { $common.SearchBase = $SearchBase }
if ($Server)     { $common.Server     = $Server }

$results = [System.Collections.Generic.List[object]]::new()

function ConvertTo-StaleRecord {
    param($AdObject, [string]$Type)
    $lastLogon = if ($AdObject.lastLogonTimestamp) { [datetime]::FromFileTime($AdObject.lastLogonTimestamp) } else { $null }
    [pscustomobject]@{
        Type              = $Type
        Name              = $AdObject.Name
        SamAccountName    = $AdObject.SamAccountName
        LastLogon         = $lastLogon
        DaysSinceLogon    = if ($lastLogon) { [int]((Get-Date) - $lastLogon).TotalDays } else { 'Never' }
        PasswordLastSet   = $AdObject.PasswordLastSet
        Created           = $AdObject.whenCreated
        OperatingSystem   = $AdObject.OperatingSystem
        Description       = $AdObject.Description
        DistinguishedName = $AdObject.DistinguishedName
    }
}

if ($ObjectType -in 'User', 'All') {
    Write-Host 'Searching for stale user accounts...' -ForegroundColor Cyan
    $users = Get-ADUser @common -LDAPFilter "(&(objectCategory=person)(objectClass=user)$enabled$inactive)" `
        -Properties lastLogonTimestamp, PasswordLastSet, whenCreated, Description
    foreach ($u in $users) {
        if (-not $u.lastLogonTimestamp -and $u.whenCreated -gt $cutoffDate) { continue }   # brand-new account
        $results.Add((ConvertTo-StaleRecord -AdObject $u -Type 'User'))
    }
}

if ($ObjectType -in 'Computer', 'All') {
    Write-Host 'Searching for stale computer accounts...' -ForegroundColor Cyan
    $computers = Get-ADComputer @common -LDAPFilter "(&(objectCategory=computer)$enabled$inactive)" `
        -Properties lastLogonTimestamp, PasswordLastSet, whenCreated, Description, OperatingSystem
    foreach ($c in $computers) {
        if (-not $c.lastLogonTimestamp -and $c.whenCreated -gt $cutoffDate) { continue }
        $results.Add((ConvertTo-StaleRecord -AdObject $c -Type 'Computer'))
    }
}

$sorted = $results | Sort-Object -Property Type, LastLogon

$userCount     = @($results | Where-Object { $_.Type -eq 'User' }).Count
$computerCount = @($results | Where-Object { $_.Type -eq 'Computer' }).Count
Write-Host "`nFound $userCount stale user(s) and $computerCount stale computer(s) inactive $DaysInactive+ days (before $($cutoffDate.ToString('yyyy-MM-dd')))." -ForegroundColor Yellow
Write-Host 'Reminder: lastLogonTimestamp can lag by up to ~14 days. Verify before acting.' -ForegroundColor DarkGray

if ($ExportPath) {
    $sorted | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding utf8
    Write-Host "Exported to $ExportPath" -ForegroundColor Green
}

$sorted
