#Requires -Version 5.1
#Requires -Modules ExchangeOnlineManagement
<#
.SYNOPSIS
    Audits Exchange Online for mail forwarding, especially to external
    addresses, which is a common sign of a compromised mailbox.

.DESCRIPTION
    Read-only security check. In business email compromise (BEC), an attacker
    often sets up forwarding or a hidden inbox rule to quietly copy, redirect
    or delete mail. This script reports:

      1. Tenant setting: outbound spam policy auto-forwarding mode
      2. Mailbox-level forwarding (ForwardingSmtpAddress / ForwardingAddress)
      3. Inbox rules that forward or redirect mail          (-IncludeInboxRules)
      4. Inbox rules that delete mail or hide it in RSS Feeds /
         Conversation History / Archive, a classic attacker pattern

    Targets are marked External when their domain isn't one of the tenant's
    accepted domains.

    You must already be connected (Connect-ExchangeOnline). The script shows
    which tenant it's querying so you don't audit the wrong one.

.PARAMETER IncludeInboxRules
    Also scan every mailbox's inbox rules. Slower on large tenants.

.PARAMETER ExportPath
    Optional CSV path for the findings.

.EXAMPLE
    Connect-ExchangeOnline -UserPrincipalName admin@contoso.com
    .\Get-MailboxForwardingAudit.ps1 -IncludeInboxRules

.EXAMPLE
    .\Get-MailboxForwardingAudit.ps1 -IncludeInboxRules -ExportPath .\forwarding-audit.csv

.NOTES
    Author : Jeff Jean Gilles (github.com/jgilles-azure)
    Safety : Read-only. Uses Get-* cmdlets only.
    Roles  : View-Only Organization Management or higher.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/powershell-toolkit

[CmdletBinding()]
param(
    [switch]$IncludeInboxRules,

    [string]$ExportPath
)

$ErrorActionPreference = 'Stop'

# --- Connection check --------------------------------------------------------
$conn = Get-ConnectionInformation -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Connected' } | Select-Object -First 1
if (-not $conn) { throw 'Not connected to Exchange Online. Run Connect-ExchangeOnline first.' }
Write-Host "`nTenant : $($conn.TenantID)" -ForegroundColor Cyan
Write-Host "Account: $($conn.UserPrincipalName)`n" -ForegroundColor Cyan

$acceptedDomains = @(Get-AcceptedDomain | ForEach-Object { $_.DomainName.ToString().ToLower() })
$findings = [System.Collections.Generic.List[object]]::new()

function Test-IsExternal {
    param([string]$Address)
    if (-not $Address -or $Address -notmatch '@') { return $false }
    $domain = ($Address -split '@')[-1].Trim().ToLower()
    return ($acceptedDomains -notcontains $domain)
}

function Add-Finding {
    param($Mailbox, [string]$Type, [string]$Name, [string]$Target, [bool]$External, [string]$Severity, [string]$Detail)
    $findings.Add([pscustomobject]@{
        Mailbox  = $Mailbox
        Type     = $Type
        Name     = $Name
        Target   = $Target
        External = $External
        Severity = $Severity
        Detail   = $Detail
    })
}

# --- 1. Tenant auto-forwarding policy ----------------------------------------
Write-Host 'Checking outbound spam policy auto-forwarding setting...' -ForegroundColor Cyan
foreach ($policy in Get-HostedOutboundSpamFilterPolicy) {
    $mode = $policy.AutoForwardingMode
    $sev  = if ($mode -eq 'On') { 'High' } else { 'Info' }
    $note = switch ($mode) {
        'On'        { 'External auto-forwarding is ALLOWED for users in scope of this policy' }
        'Off'       { 'External auto-forwarding is blocked' }
        'Automatic' { 'System-controlled (Microsoft currently blocks external auto-forwarding)' }
        default     { "Mode: $mode" }
    }
    Add-Finding -Mailbox '(tenant)' -Type 'OutboundPolicy' -Name $policy.Name -Target '' -External $false -Severity $sev -Detail $note
}

# --- 2. Mailbox-level forwarding ---------------------------------------------
Write-Host 'Checking mailbox forwarding...' -ForegroundColor Cyan
$mailboxes = Get-EXOMailbox -ResultSize Unlimited -Properties ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward

foreach ($mb in $mailboxes) {
    if ($mb.ForwardingSmtpAddress) {
        $target = ($mb.ForwardingSmtpAddress -replace '^smtp:', '')
        $ext    = Test-IsExternal $target
        Add-Finding -Mailbox $mb.UserPrincipalName -Type 'ForwardingSmtpAddress' -Name '' -Target $target -External $ext `
            -Severity $(if ($ext) { 'High' } else { 'Low' }) -Detail "Keep copy in mailbox: $($mb.DeliverToMailboxAndForward)"
    }
    if ($mb.ForwardingAddress) {
        try {
            $recipient = Get-EXORecipient -Identity $mb.ForwardingAddress
            $target    = $recipient.PrimarySmtpAddress.ToString()
            $ext       = Test-IsExternal $target
            $kind      = $recipient.RecipientTypeDetails
        }
        catch { $target = "$($mb.ForwardingAddress)"; $ext = $false; $kind = 'Unresolved' }
        Add-Finding -Mailbox $mb.UserPrincipalName -Type 'ForwardingAddress' -Name '' -Target $target -External $ext `
            -Severity $(if ($ext) { 'High' } else { 'Low' }) -Detail "Recipient type: $kind; keep copy: $($mb.DeliverToMailboxAndForward)"
    }
}

# --- 3/4. Inbox rules --------------------------------------------------------
if ($IncludeInboxRules) {
    $hideFolders = 'RSS Feeds|RSS Subscriptions|Conversation History|Archive|Junk Email'
    $i = 0
    foreach ($mb in $mailboxes) {
        $i++
        Write-Progress -Activity 'Scanning inbox rules' -Status $mb.UserPrincipalName -PercentComplete (($i / @($mailboxes).Count) * 100)
        try {
            $rules = Get-InboxRule -Mailbox $mb.UserPrincipalName -WarningAction SilentlyContinue
        }
        catch {
            Write-Warning "Could not read rules for $($mb.UserPrincipalName): $($_.Exception.Message)"
            continue
        }

        foreach ($rule in $rules) {
            $targets = @($rule.ForwardTo) + @($rule.ForwardAsAttachmentTo) + @($rule.RedirectTo) | Where-Object { $_ }
            foreach ($t in $targets) {
                # Values look like: "Display Name" [SMTP:user@domain.com]  or  [EX:/o=...]
                $addr = if ("$t" -match 'SMTP:([^\]]+)') { $Matches[1] } else { "$t" }
                $ext  = Test-IsExternal $addr
                Add-Finding -Mailbox $mb.UserPrincipalName -Type 'InboxRule-Forward' -Name $rule.Name -Target $addr -External $ext `
                    -Severity $(if ($ext) { 'High' } else { 'Low' }) -Detail "Enabled: $($rule.Enabled)"
            }

            $suspicious = @()
            if ($rule.DeleteMessage)                   { $suspicious += 'deletes messages' }
            if ($rule.MoveToFolder -match $hideFolders) { $suspicious += "moves to '$($rule.MoveToFolder)'" }
            if ($rule.MarkAsRead -and $suspicious)     { $suspicious += 'marks as read' }
            if ($suspicious) {
                Add-Finding -Mailbox $mb.UserPrincipalName -Type 'InboxRule-Suspicious' -Name $rule.Name -Target '' -External $false `
                    -Severity 'Medium' -Detail (($suspicious -join ', ') + "; Enabled: $($rule.Enabled)")
            }
        }
    }
    Write-Progress -Activity 'Scanning inbox rules' -Completed
}

# --- Summary -----------------------------------------------------------------
$high   = @($findings | Where-Object { $_.Severity -eq 'High' }).Count
$medium = @($findings | Where-Object { $_.Severity -eq 'Medium' }).Count
Write-Host "`nScanned $(@($mailboxes).Count) mailbox(es). Findings: $high high, $medium medium, $($findings.Count - $high - $medium) low/info." `
    -ForegroundColor $(if ($high) { 'Red' } elseif ($medium) { 'Yellow' } else { 'Green' })
if (-not $IncludeInboxRules) { Write-Host 'Tip: add -IncludeInboxRules to also scan inbox rules.' -ForegroundColor DarkGray }

if ($ExportPath) {
    $findings | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding utf8
    Write-Host "Exported to $ExportPath" -ForegroundColor Green
}

$findings | Sort-Object -Property @{ e = { switch ($_.Severity) { 'High' { 0 } 'Medium' { 1 } 'Low' { 2 } default { 3 } } } }, Mailbox
