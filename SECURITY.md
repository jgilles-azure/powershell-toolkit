# Security Policy

## Reporting a vulnerability

**Please don't open a public issue for security problems.**

Report it privately through GitHub instead: go to the **Security** tab of this repository and click **Report a vulnerability**. Only the maintainer can see the report.

Please include:
- what you found and where (file and line if you can)
- steps to reproduce
- what impact you think it has

I'll acknowledge the report as soon as I can and keep you updated while it's fixed. Please give me a reasonable amount of time to release a fix before you disclose it publicly.

## What counts as a security issue here

- A script that changes, deletes or disables anything (every script here must be read-only)
- Output or exports that leak secrets or more data than the script documents
- Code paths that could run against the wrong tenant without showing it

## Safe use

- All scripts are **read-only by design**. Any change that makes one write, disable or delete is a breaking change and needs its own separate script.
- Exports (CSV/HTML) can contain user and tenant data. Store them like any other sensitive report, and never commit them.
- Never commit real output, tenant names, IPs or hostnames in examples or screenshots.

## Supported versions

Only the latest version on the `main` branch gets security fixes.
