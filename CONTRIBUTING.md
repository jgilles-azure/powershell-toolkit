# Contributing to PowerShell Toolkit

Thanks for your interest! This is a personal portfolio project, but issues and pull requests are welcome.

## Before you start

- For anything bigger than a small fix, **open an issue first** so we can agree on the approach.
- Found a security problem? Don't open an issue. See [SECURITY.md](SECURITY.md).
- **Never include real customer, employer or tenant data** (names, IPs, IDs, configs or screenshots) in issues, commits or pull requests. Use Microsoft's fictional names (Contoso, Fabrikam, Northwind) and documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Local setup

```powershell
Install-PSResource PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path .\scripts -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```

## Project rules

- **Read-only only.** Use `Get-*` cmdlets; no `Set-`, `New-`, `Remove-`, `Disable-`.
- Full comment-based help (`.SYNOPSIS`, `.DESCRIPTION`, `.PARAMETER`, `.EXAMPLE`, `.NOTES` with a `Safety:` line).
- Works on Windows PowerShell 5.1 and PowerShell 7 where possible.
- M365 scripts must print the tenant and account before doing anything.
- PSScriptAnalyzer must pass (CI runs it on every push).

## Pull requests

1. Fork the repo and create a branch from `main`.
2. Make your change and keep it focused on one thing.
3. Make sure the checks above pass.
4. Use a clear commit message, for example `Add stale guest account check` or `Fix port range parsing for 80-443`.
5. Open the pull request and describe **what** changed and **why**.

## License

By contributing, you agree your contribution is licensed under this repository's [MIT License](LICENSE).
