#Requires -Version 5.1
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Identity.DirectoryManagement
<#
.SYNOPSIS
    Reports Microsoft 365 license usage and flags wasted paid seats.

.DESCRIPTION
    Read-only license review for a tenant. Produces:

      - SKU summary: purchased, assigned, available, with friendly names
      - Per-user license report
      - Flags for paid licenses assigned to DISABLED accounts
      - (Optional) flags for licensed users with no sign-in in N days

    Common uses: renewal prep, "do we need to buy another license?" tickets,
    and offboarding checks.

    Connects to Microsoft Graph with read-only scopes if no session exists,
    and shows which tenant it's querying.

.PARAMETER IncludeSignInActivity
    Include last sign-in dates. Needs AuditLog.Read.All and an Entra ID P1/P2 license in the tenant.

.PARAMETER InactiveDays
    With -IncludeSignInActivity, flag licensed users with no sign-in for this many days. Default: 60.

.PARAMETER ExportFolder
    Optional folder. Writes LicenseSummary.csv and UserLicenses.csv there.

.EXAMPLE
    .\Get-M365LicenseReport.ps1

.EXAMPLE
    .\Get-M365LicenseReport.ps1 -IncludeSignInActivity -InactiveDays 90 -ExportFolder C:\Temp\licenses

.NOTES
    Author : Jeff Jean Gilles (github.com/jgilles-azure)
    Safety : Read-only. Graph scopes: User.Read.All, Organization.Read.All (+ AuditLog.Read.All).
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/powershell-toolkit

[CmdletBinding()]
param(
    [switch]$IncludeSignInActivity,

    [ValidateRange(1, 365)]
    [int]$InactiveDays = 60,

    [string]$ExportFolder
)

$ErrorActionPreference = 'Stop'

# Friendly names for common SKUs. Unknown SKUs fall back to the part number.
# Full list: https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference
$skuNames = @{
    'O365_BUSINESS_ESSENTIALS'  = 'Microsoft 365 Business Basic'
    'O365_BUSINESS_PREMIUM'     = 'Microsoft 365 Business Standard'
    'SPB'                       = 'Microsoft 365 Business Premium'
    'O365_BUSINESS'             = 'Microsoft 365 Apps for business'
    'OFFICESUBSCRIPTION'        = 'Microsoft 365 Apps for enterprise'
    'STANDARDPACK'              = 'Office 365 E1'
    'ENTERPRISEPACK'            = 'Office 365 E3'
    'ENTERPRISEPREMIUM'         = 'Office 365 E5'
    'SPE_E3'                    = 'Microsoft 365 E3'
    'SPE_E5'                    = 'Microsoft 365 E5'
    'SPE_F1'                    = 'Microsoft 365 F3'
    'DESKLESSPACK'              = 'Office 365 F3'
    'EXCHANGESTANDARD'          = 'Exchange Online (Plan 1)'
    'EXCHANGEENTERPRISE'        = 'Exchange Online (Plan 2)'
    'EXCHANGEDESKLESS'          = 'Exchange Online Kiosk'
    'AAD_PREMIUM'               = 'Microsoft Entra ID P1'
    'AAD_PREMIUM_P2'            = 'Microsoft Entra ID P2'
    'EMS'                       = 'Enterprise Mobility + Security E3'
    'INTUNE_A'                  = 'Microsoft Intune Plan 1'
    'ATP_ENTERPRISE'            = 'Microsoft Defender for Office 365 (Plan 1)'
    'VISIOCLIENT'               = 'Visio Plan 2'
    'PROJECTPROFESSIONAL'       = 'Project Plan 3'
    'POWER_BI_PRO'              = 'Power BI Pro'
    'POWER_BI_STANDARD'         = 'Power BI (free)'
    'FLOW_FREE'                 = 'Power Automate Free'
    'TEAMS_EXPLORATORY'         = 'Teams Exploratory'
    'MCOEV'                     = 'Teams Phone Standard'
    'MCOPSTN1'                  = 'Teams Domestic Calling Plan'
}

# SKUs that cost nothing. Don't flag these as wasted.
$freeSkus = 'FLOW_FREE', 'POWER_BI_STANDARD', 'TEAMS_EXPLORATORY', 'WINDOWS_STORE', 'CCIBOTS_PRIVPREV_VIRAL', 'POWERAPPS_VIRAL', 'STREAM'

# --- Connect -----------------------------------------------------------------
$scopes = @('User.Read.All', 'Organization.Read.All')
if ($IncludeSignInActivity) { $scopes += 'AuditLog.Read.All' }

$ctx = Get-MgContext
$missing = if ($ctx) { $scopes | Where-Object { $ctx.Scopes -notcontains $_ } } else { $scopes }
if (-not $ctx -or $missing) {
    Connect-MgGraph -Scopes $scopes -NoWelcome
    $ctx = Get-MgContext
}
$org = Get-MgOrganization | Select-Object -First 1
Write-Host "`nTenant : $($org.DisplayName) ($($ctx.TenantId))" -ForegroundColor Cyan
Write-Host "Account: $($ctx.Account)`n" -ForegroundColor Cyan

# --- SKU summary -------------------------------------------------------------
$skus = Get-MgSubscribedSku -All
$skuById = @{}
$summary = foreach ($s in $skus) {
    $name = if ($skuNames.ContainsKey($s.SkuPartNumber)) { $skuNames[$s.SkuPartNumber] } else { $s.SkuPartNumber }
    $skuById[$s.SkuId.ToString()] = [pscustomobject]@{ Part = $s.SkuPartNumber; Name = $name }
    [pscustomobject]@{
        License   = $name
        SkuPart   = $s.SkuPartNumber
        Purchased = $s.PrepaidUnits.Enabled
        Assigned  = $s.ConsumedUnits
        Available = $s.PrepaidUnits.Enabled - $s.ConsumedUnits
        Suspended = $s.PrepaidUnits.Suspended
        Warning   = $s.PrepaidUnits.Warning
    }
}
$summary = $summary | Sort-Object -Property License

# --- Users -------------------------------------------------------------------
Write-Host 'Reading users...' -ForegroundColor Cyan
$props = 'Id', 'DisplayName', 'UserPrincipalName', 'AccountEnabled', 'AssignedLicenses', 'UserType', 'CreatedDateTime'
if ($IncludeSignInActivity) { $props += 'SignInActivity' }
$users = Get-MgUser -All -Property $props | Where-Object { $_.AssignedLicenses.Count -gt 0 }

$cutoff = (Get-Date).AddDays(-$InactiveDays)
$userReport = foreach ($u in $users) {
    $licenses = foreach ($l in $u.AssignedLicenses) {
        $k = $l.SkuId.ToString()
        if ($skuById.ContainsKey($k)) { $skuById[$k] } else { [pscustomobject]@{ Part = $k; Name = $k } }
    }
    $paid = @($licenses | Where-Object { $freeSkus -notcontains $_.Part })

    $lastSignIn = $null
    if ($IncludeSignInActivity -and $u.SignInActivity) {
        $lastSignIn = @($u.SignInActivity.LastSignInDateTime, $u.SignInActivity.LastNonInteractiveSignInDateTime) |
            Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
    }

    $flags = @()
    if (-not $u.AccountEnabled -and $paid.Count) { $flags += 'Paid license on DISABLED account' }
    if ($IncludeSignInActivity -and $paid.Count -and $u.AccountEnabled) {
        if (-not $lastSignIn)              { $flags += 'Never signed in' }
        elseif ($lastSignIn -lt $cutoff)   { $flags += "No sign-in for $InactiveDays+ days" }
    }

    [pscustomobject]@{
        DisplayName       = $u.DisplayName
        UserPrincipalName = $u.UserPrincipalName
        Enabled           = $u.AccountEnabled
        UserType          = $u.UserType
        Licenses          = ($licenses.Name -join '; ')
        LastSignIn        = $lastSignIn
        Flags             = ($flags -join '; ')
    }
}
$userReport = $userReport | Sort-Object -Property @{ e = { [string]::IsNullOrEmpty($_.Flags) } }, DisplayName

# --- Output ------------------------------------------------------------------
Write-Host 'License summary' -ForegroundColor Cyan
$summary | Format-Table -Property License, Purchased, Assigned, Available -AutoSize | Out-String | Write-Host

$flagged = @($userReport | Where-Object { $_.Flags })
Write-Host ("{0} licensed user(s). {1} flagged for review." -f @($userReport).Count, $flagged.Count) `
    -ForegroundColor $(if ($flagged.Count) { 'Yellow' } else { 'Green' })
if ($flagged.Count) {
    $flagged | Format-Table -Property DisplayName, UserPrincipalName, Licenses, Flags -AutoSize -Wrap | Out-String | Write-Host
}

if ($ExportFolder) {
    New-Item -ItemType Directory -Path $ExportFolder -Force | Out-Null
    $summary    | Export-Csv -Path (Join-Path $ExportFolder 'LicenseSummary.csv') -NoTypeInformation -Encoding utf8
    $userReport | Export-Csv -Path (Join-Path $ExportFolder 'UserLicenses.csv')   -NoTypeInformation -Encoding utf8
    Write-Host "Exported LicenseSummary.csv and UserLicenses.csv to $ExportFolder" -ForegroundColor Green
}

$userReport
