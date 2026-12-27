# 🧰 PowerShell Toolkit

[![PSScriptAnalyzer](https://github.com/jgilles-azure/powershell-toolkit/actions/workflows/lint.yml/badge.svg)](https://github.com/jgilles-azure/powershell-toolkit/actions/workflows/lint.yml)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE?style=flat-square&logo=powershell&logoColor=white)
![Read-only](https://img.shields.io/badge/Safety-Read--only-2ea44f?style=flat-square)

PowerShell scripts for the troubleshooting I do every day as a systems engineer at a managed service provider, covering Windows endpoints, networking, Active Directory and Microsoft 365.

**Every script is read-only.** They collect evidence and report; they never change, disable or delete anything. You can run them during a live ticket without a change request.

## Scripts

| Area | Script | What it answers |
|---|---|---|
| 🌐 Network | [`Test-NetworkPath.ps1`](scripts/network/Test-NetworkPath.ps1) | *"I can't reach X."* DNS → ping → TCP ports → route, and it tells **refused** (app problem) apart from **timed out** (firewall problem). |
| 🖥️ System | [`Get-SystemHealthReport.ps1`](scripts/system/Get-SystemHealthReport.ps1) | *"My computer is acting up."* Uptime, CPU/RAM, disk space, pending reboot, failed services, top event log errors, patch age, Defender, as an HTML report. |
| 🏢 Active Directory | [`Get-StaleADObjects.ps1`](scripts/active-directory/Get-StaleADObjects.ps1) | *"Which accounts should be cleaned up?"* Enabled users and computers inactive for N days, ignoring brand-new accounts. |
| 📧 Microsoft 365 | [`Get-MailboxForwardingAudit.ps1`](scripts/m365/Get-MailboxForwardingAudit.ps1) | *"Is this mailbox compromised?"* External forwarding, forwarding and redirect inbox rules, and hidden or deleting rules (classic BEC signs). |
| 📊 Microsoft 365 | [`Get-M365LicenseReport.ps1`](scripts/m365/Get-M365LicenseReport.ps1) | *"Do we need more licenses?"* SKU usage with friendly names, plus paid seats wasted on disabled or inactive accounts. |

## Quick start

```powershell
git clone https://github.com/jgilles-azure/powershell-toolkit.git
cd powershell-toolkit

# Network path test (no modules needed)
.\scripts\network\Test-NetworkPath.ps1 -ComputerName outlook.office365.com -Port 443,587

# Local health report, opens in your browser
.\scripts\system\Get-SystemHealthReport.ps1 -Open
```

Every script has full comment-based help:

```powershell
Get-Help .\scripts\network\Test-NetworkPath.ps1 -Full
```

## Requirements

| Script | PowerShell | Module | Permissions |
|---|---|---|---|
| Test-NetworkPath | 5.1 / 7 | none | none |
| Get-SystemHealthReport | 5.1 / 7 (Windows) | none | Run as admin for full event log and Defender data |
| Get-StaleADObjects | 5.1 / 7 (Windows) | `ActiveDirectory` (RSAT) | Domain Users (read) |
| Get-MailboxForwardingAudit | 5.1 / 7 | `ExchangeOnlineManagement` | View-Only Organization Management |
| Get-M365LicenseReport | 5.1 / 7 | `Microsoft.Graph` | `User.Read.All`, `Organization.Read.All` (+ `AuditLog.Read.All`) |

```powershell
Install-PSResource -Name ExchangeOnlineManagement, Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Identity.DirectoryManagement -Scope CurrentUser
```

## Design principles

- **Read-only by default.** Collecting evidence and making changes are separate steps.
- **Shows which tenant you're on.** The M365 scripts print the tenant and account first, so you don't audit the wrong customer.
- **Useful output.** A colored console summary for a person to read, objects on the pipeline, and an optional CSV/HTML export for the ticket.
- **Works on 5.1 and 7.** Uses .NET classes where cmdlets differ between versions.
- **Linted on every push** with PSScriptAnalyzer through GitHub Actions.

## Screenshots

> 📸 Coming soon: example output from each script (with no client data).

## Repository layout

```
powershell-toolkit/
├── scripts/
│   ├── network/            Test-NetworkPath.ps1
│   ├── system/             Get-SystemHealthReport.ps1
│   ├── active-directory/   Get-StaleADObjects.ps1
│   └── m365/               Get-MailboxForwardingAudit.ps1, Get-M365LicenseReport.ps1
├── docs/screenshots/
├── .github/workflows/lint.yml
└── PSScriptAnalyzerSettings.psd1
```

---

© 2026 [Jeff Jean Gilles](https://github.com/jgilles-azure) · [LinkedIn](https://www.linkedin.com/in/jeff-jean-gilles-965297183) · [MIT License](LICENSE): you may reuse this, but keep my copyright notice.

Independent project, not affiliated with or endorsed by Microsoft or any other company named here. Product names belong to their owners.
